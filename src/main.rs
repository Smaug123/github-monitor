mod config;
mod facts;
mod github;
mod loki;
#[cfg(test)]
mod openapi;
mod remediation;
mod report;
mod rules;
mod types;
mod workflow;

use std::path::PathBuf;
use std::process::ExitCode;

use crate::config::{Config, ConfigError, RepoConfig};
use crate::facts::{
    FactsError, RepoFacts, SnapshotError, gather_repo_facts, load_snapshot, save_snapshot,
};
use crate::github::app_auth::{AppAuthError, GitHubAppCredentials};
use crate::github::auth::GitHubAuth;
use crate::github::client::{GitHubClient, GitHubToken};
use crate::loki::{DEFAULT_JOB_LABEL, LokiPushError};
use crate::remediation::{PlannedFix, RepoFix, execute_repo_fixes, plan_repo_fixes};
use crate::report::{OutputFormat, OutputFormatError, RepoReport, ReportError};
use crate::rules::{evaluate_rules, rules_for_repo, unknown_disabled_rule_ids};
use crate::types::RepoRef;

const GITHUB_TOKEN_ENV: &str = "GITHUB_TOKEN";
const GITHUB_APP_ID_ENV: &str = "GITHUB_APP_ID";
const GITHUB_APP_PRIVATE_KEY_PATH_ENV: &str = "GITHUB_APP_PRIVATE_KEY_PATH";

fn github_auth_from_env(mode: ExecutionMode) -> Result<GitHubAuth, AppError> {
    let app_id = std::env::var(GITHUB_APP_ID_ENV).ok();
    let key_path = std::env::var(GITHUB_APP_PRIVATE_KEY_PATH_ENV).ok();

    match (app_id, key_path) {
        (Some(app_id), Some(key_path)) => {
            let app_id: u64 = app_id
                .parse()
                .map_err(|_| AppError::InvalidGitHubAppId { value: app_id })?;
            let pem =
                std::fs::read(&key_path).map_err(|source| AppError::ReadGitHubAppPrivateKey {
                    path: key_path.clone(),
                    source,
                })?;
            let credentials = GitHubAppCredentials::from_pem(app_id, &pem)
                .map_err(|source| AppError::InvalidGitHubAppPrivateKey { source })?;
            Ok(GitHubAuth::app(credentials, mode))
        }
        (Some(_), None) | (None, Some(_)) => Err(AppError::IncompleteGitHubAppCredentials),
        (None, None) => {
            let token = GitHubToken::from_env(GITHUB_TOKEN_ENV)
                .ok_or(AppError::MissingGitHubCredentials)?;
            Ok(GitHubAuth::token(token))
        }
    }
}

fn main() -> ExitCode {
    match try_main() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{error}");
            error.exit_code()
        }
    }
}

fn try_main() -> Result<ExitCode, MainError> {
    let args = parse_cli_args(std::env::args().skip(1)).map_err(MainError::Cli)?;
    let output = run(args).map_err(MainError::App)?;
    print!("{}", output.rendered);
    Ok(output.exit_code())
}

fn run(args: CliArgs) -> Result<RunOutput, AppError> {
    let config = Config::from_path(&args.config_path)?;
    validate_disabled_rules(&config)?;
    let reports = match args.execution_mode {
        ExecutionMode::Plan => {
            let facts = load_facts(&config, &args.snapshot_mode)?;
            evaluate_repo_reports(facts, &config.repos, build_planned_repo_fixes)
        }
        ExecutionMode::Execute => execute_fix_run(&config, &args.snapshot_mode)?,
    };

    let loki_payload = if args.format == OutputFormat::Loki || args.loki_push_url.is_some() {
        let now_ns = loki::current_time_ns().map_err(|source| AppError::Clock { source })?;
        Some(loki::build_payload(&reports, &args.loki_job, now_ns))
    } else {
        None
    };

    if let (Some(url), Some(payload)) = (&args.loki_push_url, loki_payload.as_ref()) {
        let agent = loki::build_push_agent();
        loki::push(&agent, url, payload).map_err(|source| AppError::LokiPush { source })?;
    }

    let rendered = match args.format {
        OutputFormat::Text | OutputFormat::Json => report::render(args.format, &reports)?,
        OutputFormat::Loki => loki::render(loki_payload.as_ref().expect("computed above")),
    };

    Ok(RunOutput { reports, rendered })
}

/// Rejects any `disabled_rules` entry that names a rule the catalog does not
/// define, before any facts are gathered or fixes planned. A typo would
/// otherwise silently fail to disable the rule — and, worse, `--fix` would
/// mutate the repo for a rule the user believes is off.
fn validate_disabled_rules(config: &Config) -> Result<(), AppError> {
    for repo in &config.repos {
        let unknown = unknown_disabled_rule_ids(repo);
        if !unknown.is_empty() {
            return Err(AppError::UnknownDisabledRules {
                repo: repo.repo_ref(),
                ids: unknown,
            });
        }
    }
    Ok(())
}

fn load_facts(config: &Config, snapshot_mode: &SnapshotMode) -> Result<Vec<RepoFacts>, AppError> {
    let repos = config.repo_refs();

    match snapshot_mode {
        SnapshotMode::Load(snapshot_dir) => repos
            .iter()
            .map(|repo| load_snapshot(snapshot_dir, repo).map_err(AppError::from))
            .collect(),
        SnapshotMode::Save(snapshot_dir) => {
            let facts = gather_facts_from_github(&repos)?;
            for repo_facts in &facts {
                save_snapshot(snapshot_dir, repo_facts)?;
            }
            Ok(facts)
        }
        SnapshotMode::None => gather_facts_from_github(&repos),
    }
}

fn gather_facts_from_github(repos: &[RepoRef]) -> Result<Vec<RepoFacts>, AppError> {
    let auth = github_auth_from_env(ExecutionMode::Plan)?;
    let mut client = GitHubClient::with_auth(auth);
    gather_facts_from_github_with_client(&mut client, repos)
}

fn gather_facts_from_github_with_client(
    client: &mut GitHubClient,
    repos: &[RepoRef],
) -> Result<Vec<RepoFacts>, AppError> {
    let mut facts = Vec::with_capacity(repos.len());

    for repo in repos {
        let repo_facts =
            gather_repo_facts(client, repo.clone()).map_err(|source| AppError::Facts {
                repo: repo.clone(),
                source: Box::new(source),
            })?;
        facts.push(repo_facts);
    }

    Ok(facts)
}

fn execute_fix_run(
    config: &Config,
    snapshot_mode: &SnapshotMode,
) -> Result<Vec<RepoReport>, AppError> {
    let repos = config.repo_refs();
    let auth = github_auth_from_env(ExecutionMode::Execute)?;
    let mut client = GitHubClient::with_auth(auth);
    let initial_facts = gather_facts_from_github_with_client(&mut client, &repos)?;
    let planned_fixes = plan_repo_fix_batches(&initial_facts, &config.repos);

    if planned_fixes.iter().all(Vec::is_empty) {
        save_facts_if_requested(snapshot_mode, &initial_facts)?;
        return Ok(evaluate_repo_reports(
            initial_facts,
            &config.repos,
            |facts, _| vec![Vec::new(); facts.len()],
        ));
    }

    let executed_fixes = planned_fixes
        .iter()
        .map(|fixes| execute_repo_fixes(&mut client, fixes))
        .collect::<Vec<_>>();
    let final_facts = gather_facts_from_github_with_client(&mut client, &repos)?;
    save_facts_if_requested(snapshot_mode, &final_facts)?;

    Ok(evaluate_repo_reports(
        final_facts,
        &config.repos,
        move |_, _| executed_fixes.clone(),
    ))
}

fn save_facts_if_requested(
    snapshot_mode: &SnapshotMode,
    facts: &[RepoFacts],
) -> Result<(), AppError> {
    if let SnapshotMode::Save(snapshot_dir) = snapshot_mode {
        for repo_facts in facts {
            save_snapshot(snapshot_dir, repo_facts)?;
        }
    }

    Ok(())
}

fn evaluate_repo_reports<F>(
    facts: Vec<RepoFacts>,
    repo_configs: &[RepoConfig],
    repo_fixes: F,
) -> Vec<RepoReport>
where
    F: FnOnce(&[RepoFacts], &[RepoConfig]) -> Vec<Vec<RepoFix>>,
{
    assert_eq!(
        facts.len(),
        repo_configs.len(),
        "facts/config length mismatch: {} facts vs {} repo configs — zipping would silently drop repos",
        facts.len(),
        repo_configs.len(),
    );
    let repo_fixes = repo_fixes(&facts, repo_configs);
    assert_eq!(
        facts.len(),
        repo_fixes.len(),
        "facts/fixes length mismatch: {} facts vs {} fix batches — zipping would silently drop repos",
        facts.len(),
        repo_fixes.len(),
    );

    std::iter::zip(facts, repo_configs.iter().zip(repo_fixes))
        .map(|(repo_facts, (repo_config, fixes))| {
            let rules = rules_for_repo(repo_config);
            let outputs = evaluate_rules(&rules, &repo_facts);
            RepoReport::new(repo_facts.repo, outputs, fixes)
        })
        .collect()
}

fn build_planned_repo_fixes(facts: &[RepoFacts], repo_configs: &[RepoConfig]) -> Vec<Vec<RepoFix>> {
    plan_repo_fix_batches(facts, repo_configs)
        .into_iter()
        .map(|fixes| fixes.into_iter().map(|fix| fix.planned_report()).collect())
        .collect()
}

fn plan_repo_fix_batches(facts: &[RepoFacts], repo_configs: &[RepoConfig]) -> Vec<Vec<PlannedFix>> {
    assert_eq!(
        facts.len(),
        repo_configs.len(),
        "facts/config length mismatch: {} facts vs {} repo configs — zipping would silently drop repos",
        facts.len(),
        repo_configs.len(),
    );
    std::iter::zip(facts.iter(), repo_configs.iter())
        .map(|(repo_facts, repo_config)| plan_repo_fixes(&rules_for_repo(repo_config), repo_facts))
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CliArgs {
    config_path: PathBuf,
    snapshot_mode: SnapshotMode,
    format: OutputFormat,
    execution_mode: ExecutionMode,
    loki_job: String,
    loki_push_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SnapshotMode {
    None,
    Save(PathBuf),
    Load(PathBuf),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExecutionMode {
    Plan,
    Execute,
}

fn parse_cli_args<I, S>(args: I) -> Result<CliArgs, CliError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut args = args.into_iter().map(Into::into);
    let mut config_path = None;
    let mut snapshot_save = None;
    let mut snapshot_load = None;
    let mut format = OutputFormat::Text;
    let mut execution_mode = ExecutionMode::Plan;
    let mut loki_job = DEFAULT_JOB_LABEL.to_owned();
    let mut loki_push_url: Option<String> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => {
                config_path = Some(PathBuf::from(next_arg_value(&mut args, "--config")?));
            }
            "--snapshot-save" => {
                snapshot_save = Some(PathBuf::from(next_arg_value(&mut args, "--snapshot-save")?));
            }
            "--snapshot-load" => {
                snapshot_load = Some(PathBuf::from(next_arg_value(&mut args, "--snapshot-load")?));
            }
            "--format" => {
                let raw = next_arg_value(&mut args, "--format")?;
                format = OutputFormat::parse(&raw).map_err(CliError::InvalidFormat)?;
            }
            "--fix" => execution_mode = ExecutionMode::Execute,
            "--loki-job" => {
                loki_job = next_arg_value(&mut args, "--loki-job")?;
            }
            "--push-loki" => {
                loki_push_url = Some(next_arg_value(&mut args, "--push-loki")?);
            }
            other => return Err(CliError::UnknownArgument(other.to_owned())),
        }
    }

    let config_path = config_path.ok_or(CliError::MissingRequiredArgument("--config"))?;

    let snapshot_mode = match (snapshot_save, snapshot_load) {
        (Some(_), Some(_)) => return Err(CliError::ConflictingSnapshotModes),
        (Some(path), None) => SnapshotMode::Save(path),
        (None, Some(path)) => SnapshotMode::Load(path),
        (None, None) => SnapshotMode::None,
    };

    if execution_mode == ExecutionMode::Execute && matches!(snapshot_mode, SnapshotMode::Load(_)) {
        return Err(CliError::FixRequiresLiveGitHub);
    }

    Ok(CliArgs {
        config_path,
        snapshot_mode,
        format,
        execution_mode,
        loki_job,
        loki_push_url,
    })
}

fn next_arg_value<I>(args: &mut I, flag: &'static str) -> Result<String, CliError>
where
    I: Iterator<Item = String>,
{
    args.next().ok_or(CliError::MissingValue(flag))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CliError {
    MissingRequiredArgument(&'static str),
    MissingValue(&'static str),
    ConflictingSnapshotModes,
    FixRequiresLiveGitHub,
    InvalidFormat(OutputFormatError),
    UnknownArgument(String),
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingRequiredArgument(flag) => write!(f, "missing required argument {flag}"),
            Self::MissingValue(flag) => write!(f, "missing value for argument {flag}"),
            Self::ConflictingSnapshotModes => {
                f.write_str("only one of --snapshot-save or --snapshot-load may be provided")
            }
            Self::FixRequiresLiveGitHub => {
                f.write_str("--fix may not be used with --snapshot-load because fixes require live GitHub access")
            }
            Self::InvalidFormat(source) => source.fmt(f),
            Self::UnknownArgument(arg) => write!(f, "unknown argument {arg}"),
        }
    }
}

impl std::error::Error for CliError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidFormat(source) => Some(source),
            Self::MissingRequiredArgument(_)
            | Self::MissingValue(_)
            | Self::ConflictingSnapshotModes
            | Self::FixRequiresLiveGitHub
            | Self::UnknownArgument(_) => None,
        }
    }
}

#[derive(Debug)]
enum AppError {
    Config(Box<ConfigError>),
    MissingGitHubCredentials,
    IncompleteGitHubAppCredentials,
    InvalidGitHubAppId {
        value: String,
    },
    ReadGitHubAppPrivateKey {
        path: String,
        source: std::io::Error,
    },
    InvalidGitHubAppPrivateKey {
        source: AppAuthError,
    },
    Facts {
        repo: RepoRef,
        source: Box<FactsError>,
    },
    Snapshot(Box<SnapshotError>),
    Report(Box<ReportError>),
    LokiPush {
        source: LokiPushError,
    },
    Clock {
        source: std::time::SystemTimeError,
    },
    UnknownDisabledRules {
        repo: RepoRef,
        ids: Vec<String>,
    },
}

impl From<ConfigError> for AppError {
    fn from(source: ConfigError) -> Self {
        Self::Config(Box::new(source))
    }
}

impl From<SnapshotError> for AppError {
    fn from(source: SnapshotError) -> Self {
        Self::Snapshot(Box::new(source))
    }
}

impl From<ReportError> for AppError {
    fn from(source: ReportError) -> Self {
        Self::Report(Box::new(source))
    }
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(source) => source.fmt(f),
            Self::MissingGitHubCredentials => {
                write!(
                    f,
                    "missing GitHub credentials; set {GITHUB_TOKEN_ENV}, or both {GITHUB_APP_ID_ENV} and {GITHUB_APP_PRIVATE_KEY_PATH_ENV}, unless --snapshot-load is used"
                )
            }
            Self::IncompleteGitHubAppCredentials => {
                write!(
                    f,
                    "incomplete GitHub App credentials; both {GITHUB_APP_ID_ENV} and {GITHUB_APP_PRIVATE_KEY_PATH_ENV} must be set together"
                )
            }
            Self::InvalidGitHubAppId { value } => {
                write!(
                    f,
                    "{GITHUB_APP_ID_ENV}={value:?} is not a valid GitHub App ID"
                )
            }
            Self::ReadGitHubAppPrivateKey { path, source } => {
                write!(
                    f,
                    "failed to read GitHub App private key from {path}: {source}"
                )
            }
            Self::InvalidGitHubAppPrivateKey { source } => {
                write!(f, "invalid GitHub App private key: {source}")
            }
            Self::Facts { repo, source } => {
                write!(f, "failed to gather facts for {repo}: {source}")
            }
            Self::Snapshot(source) => source.fmt(f),
            Self::Report(source) => source.fmt(f),
            Self::LokiPush { source } => source.fmt(f),
            Self::Clock { source } => write!(f, "failed to read system clock: {source}"),
            Self::UnknownDisabledRules { repo, ids } => {
                write!(
                    f,
                    "config for {repo} disables unknown rule id(s): {}",
                    ids.join(", ")
                )
            }
        }
    }
}

impl std::error::Error for AppError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Config(source) => Some(source),
            Self::MissingGitHubCredentials
            | Self::IncompleteGitHubAppCredentials
            | Self::InvalidGitHubAppId { .. } => None,
            Self::ReadGitHubAppPrivateKey { source, .. } => Some(source),
            Self::InvalidGitHubAppPrivateKey { source } => Some(source),
            Self::Facts { source, .. } => Some(source),
            Self::Snapshot(source) => Some(source),
            Self::Report(source) => Some(source),
            Self::LokiPush { source } => Some(source),
            Self::Clock { source } => Some(source),
            Self::UnknownDisabledRules { .. } => None,
        }
    }
}

#[derive(Debug)]
enum MainError {
    Cli(CliError),
    App(AppError),
}

impl MainError {
    fn exit_code(&self) -> ExitCode {
        match self {
            Self::Cli(_) => ExitCode::from(2),
            Self::App(_) => ExitCode::from(1),
        }
    }
}

impl std::fmt::Display for MainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cli(source) => source.fmt(f),
            Self::App(source) => source.fmt(f),
        }
    }
}

struct RunOutput {
    reports: Vec<RepoReport>,
    rendered: String,
}

impl RunOutput {
    fn exit_code(&self) -> ExitCode {
        if report::has_failures(&self.reports) || report::has_failed_fixes(&self.reports) {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_path(path: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(path)
    }

    fn cli_defaults() -> CliArgs {
        CliArgs {
            config_path: PathBuf::new(),
            snapshot_mode: SnapshotMode::None,
            format: OutputFormat::Text,
            execution_mode: ExecutionMode::Plan,
            loki_job: DEFAULT_JOB_LABEL.to_owned(),
            loki_push_url: None,
        }
    }

    fn two_repo_facts() -> Vec<RepoFacts> {
        let config = Config::from_path(fixture_path("tests/fixtures/repos.toml")).unwrap();
        let facts =
            load_facts(&config, &SnapshotMode::Load(fixture_path("tests/fixtures"))).unwrap();
        assert_eq!(facts.len(), 2, "fixture is expected to hold two repos");
        facts
    }

    // The `facts`/`repo_configs`/`repo_fixes` slices are zipped together, so a
    // length mismatch silently truncates to the shortest in release builds
    // (`debug_assert` compiled out), dropping repos from the report. These must
    // crash instead — verified under `cargo test --release`, where a plain
    // `debug_assert` would not fire and the `#[should_panic]` would fail.

    fn repo_config_with_disabled(disabled: Option<Vec<String>>) -> RepoConfig {
        RepoConfig {
            owner: "example-org".to_owned(),
            name: "example-repo".to_owned(),
            visibility: crate::config::Visibility::Public,
            require_merge_queue: false,
            disabled_rules: disabled,
        }
    }

    #[test]
    fn validate_disabled_rules_rejects_unknown_ids() {
        let config = Config {
            repos: vec![repo_config_with_disabled(Some(vec![
                "RS001".to_owned(),
                "NOPE".to_owned(),
            ]))],
        };
        let error = validate_disabled_rules(&config).unwrap_err();
        match error {
            AppError::UnknownDisabledRules { ids, .. } => assert_eq!(ids, vec!["NOPE".to_owned()]),
            other => panic!("expected UnknownDisabledRules, got {other:?}"),
        }
    }

    #[test]
    fn validate_disabled_rules_accepts_known_ids() {
        let config = Config {
            repos: vec![repo_config_with_disabled(Some(vec![
                "RS001".to_owned(),
                "ST009".to_owned(),
            ]))],
        };
        assert!(validate_disabled_rules(&config).is_ok());
        assert!(validate_disabled_rules(&Config { repos: vec![] }).is_ok());
    }

    #[test]
    #[should_panic(expected = "facts/config length mismatch")]
    fn evaluate_repo_reports_rejects_facts_config_length_mismatch() {
        let config = Config::from_path(fixture_path("tests/fixtures/repos.toml")).unwrap();
        let facts = two_repo_facts();
        let _ = evaluate_repo_reports(facts, &config.repos[..1], build_planned_repo_fixes);
    }

    #[test]
    #[should_panic(expected = "facts/fixes length mismatch")]
    fn evaluate_repo_reports_rejects_fixes_length_mismatch() {
        let config = Config::from_path(fixture_path("tests/fixtures/repos.toml")).unwrap();
        let facts = two_repo_facts();
        // `repo_configs` matches `facts`, but the fix planner returns one batch too
        // many, so the second length check is the one under test here.
        let _ = evaluate_repo_reports(facts, &config.repos, |facts, _| {
            vec![Vec::new(); facts.len() + 1]
        });
    }

    #[test]
    #[should_panic(expected = "facts/config length mismatch")]
    fn plan_repo_fix_batches_rejects_facts_config_length_mismatch() {
        let config = Config::from_path(fixture_path("tests/fixtures/repos.toml")).unwrap();
        let facts = two_repo_facts();
        let _ = plan_repo_fix_batches(&facts, &config.repos[..1]);
    }

    #[test]
    fn parses_snapshot_load_cli_flags() {
        let args = parse_cli_args([
            "--config",
            "tests/fixtures/repos.toml",
            "--snapshot-load",
            "tests/fixtures",
        ])
        .unwrap();

        assert_eq!(
            args,
            CliArgs {
                config_path: PathBuf::from("tests/fixtures/repos.toml"),
                snapshot_mode: SnapshotMode::Load(PathBuf::from("tests/fixtures")),
                ..cli_defaults()
            }
        );
    }

    #[test]
    fn parses_json_output_format() {
        let args = parse_cli_args([
            "--config",
            "tests/fixtures/repos.toml",
            "--snapshot-load",
            "tests/fixtures",
            "--format",
            "json",
        ])
        .unwrap();

        assert_eq!(
            args,
            CliArgs {
                config_path: PathBuf::from("tests/fixtures/repos.toml"),
                snapshot_mode: SnapshotMode::Load(PathBuf::from("tests/fixtures")),
                format: OutputFormat::Json,
                ..cli_defaults()
            }
        );
    }

    #[test]
    fn parses_fix_cli_flag() {
        let args = parse_cli_args(["--config", "tests/fixtures/repos.toml", "--fix"]).unwrap();

        assert_eq!(
            args,
            CliArgs {
                config_path: PathBuf::from("tests/fixtures/repos.toml"),
                execution_mode: ExecutionMode::Execute,
                ..cli_defaults()
            }
        );
    }

    #[test]
    fn rejects_fix_with_snapshot_load() {
        assert_eq!(
            parse_cli_args([
                "--config",
                "tests/fixtures/repos.toml",
                "--snapshot-load",
                "tests/fixtures",
                "--fix",
            ])
            .unwrap_err()
            .to_string(),
            "--fix may not be used with --snapshot-load because fixes require live GitHub access"
        );
    }

    #[test]
    fn snapshot_load_reads_committed_fixtures() {
        let config = Config::from_path(fixture_path("tests/fixtures/repos.toml")).unwrap();
        let facts =
            load_facts(&config, &SnapshotMode::Load(fixture_path("tests/fixtures"))).unwrap();

        assert_eq!(facts.len(), 2);
        assert_eq!(facts[0].repo, RepoRef::new("example-org", "good-repo"));
        assert_eq!(facts[1].repo, RepoRef::new("example-org", "bad-repo"));
    }

    #[test]
    fn snapshot_run_with_good_repo_only_exits_successfully() {
        let output = run(CliArgs {
            config_path: fixture_path("tests/fixtures/good-repo.toml"),
            snapshot_mode: SnapshotMode::Load(fixture_path("tests/fixtures")),
            ..cli_defaults()
        })
        .unwrap();

        assert_eq!(output.exit_code(), ExitCode::SUCCESS);
        assert!(
            output
                .rendered
                .contains("Repository: example-org/good-repo")
        );
        assert!(output.rendered.contains("PASS    RS001"));
        assert!(output.rendered.contains("SKIP    NX002"));
    }

    #[test]
    fn snapshot_run_with_mixed_repos_returns_failing_exit_code() {
        let output = run(CliArgs {
            config_path: fixture_path("tests/fixtures/repos.toml"),
            snapshot_mode: SnapshotMode::Load(fixture_path("tests/fixtures")),
            ..cli_defaults()
        })
        .unwrap();

        assert_eq!(output.exit_code(), ExitCode::from(1));
        assert!(output.rendered.contains("Repository: example-org/bad-repo"));
        assert!(output.rendered.contains("FAIL    WF003"));
    }

    #[test]
    fn snapshot_run_renders_json_reports() {
        let output = run(CliArgs {
            config_path: fixture_path("tests/fixtures/repos.toml"),
            snapshot_mode: SnapshotMode::Load(fixture_path("tests/fixtures")),
            format: OutputFormat::Json,
            ..cli_defaults()
        })
        .unwrap();

        let decoded: Vec<RepoReport> = serde_json::from_str(&output.rendered).unwrap();

        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].repo, RepoRef::new("example-org", "good-repo"));
        assert_eq!(decoded[1].repo, RepoRef::new("example-org", "bad-repo"));
        assert!(
            decoded[0]
                .rules
                .iter()
                .any(|rule| rule.id.to_string() == "RS001"
                    && matches!(rule.result, crate::rules::RuleResult::Pass))
        );
    }

    #[test]
    fn json_report_top_level_is_vec_repo_report() {
        let output = run(CliArgs {
            config_path: fixture_path("tests/fixtures/good-repo.toml"),
            snapshot_mode: SnapshotMode::Load(fixture_path("tests/fixtures")),
            format: OutputFormat::Json,
            ..cli_defaults()
        })
        .unwrap();

        // Validate the top-level JSON structure directly: an array of objects
        // each containing "repo" and "rules" keys.
        let raw: serde_json::Value = serde_json::from_str(&output.rendered).unwrap();
        let array = raw.as_array().expect("top-level JSON should be an array");
        assert!(!array.is_empty());

        for entry in array {
            let obj = entry.as_object().expect("each entry should be an object");
            assert!(obj.contains_key("repo"), "entry missing 'repo' key");
            assert!(obj.contains_key("rules"), "entry missing 'rules' key");
            assert!(obj.contains_key("fixes"), "entry missing 'fixes' key");
            let rules = obj["rules"].as_array().expect("'rules' should be an array");
            for rule in rules {
                let rule_obj = rule.as_object().expect("each rule should be an object");
                assert!(rule_obj.contains_key("id"), "rule missing 'id' key");
                assert!(rule_obj.contains_key("name"), "rule missing 'name' key");
                assert!(rule_obj.contains_key("result"), "rule missing 'result' key");
            }
        }

        // Also confirm it round-trips through the typed schema.
        let _decoded: Vec<RepoReport> = serde_json::from_str(&output.rendered).unwrap();
    }

    #[test]
    fn snapshot_run_renders_loki_payload() {
        let output = run(CliArgs {
            config_path: fixture_path("tests/fixtures/repos.toml"),
            snapshot_mode: SnapshotMode::Load(fixture_path("tests/fixtures")),
            format: OutputFormat::Loki,
            ..cli_defaults()
        })
        .unwrap();

        let raw: serde_json::Value = serde_json::from_str(output.rendered.trim()).unwrap();
        let streams = raw["streams"].as_array().expect("streams should be array");
        assert!(!streams.is_empty(), "expected at least one stream");
        for stream in streams {
            let labels = stream["stream"].as_object().expect("stream labels");
            assert_eq!(labels["job"].as_str(), Some("github-infra"));
            assert!(labels.contains_key("repo"));
            let run_id = labels
                .get("run_id")
                .and_then(serde_json::Value::as_str)
                .expect("run_id label");
            assert!(run_id.parse::<u128>().is_ok());
            let values = stream["values"].as_array().expect("values should be array");
            for value in values {
                let pair = value.as_array().expect("value pair");
                assert_eq!(pair.len(), 2);
                assert!(pair[0].as_str().unwrap().parse::<u128>().is_ok());
                let line: serde_json::Value =
                    serde_json::from_str(pair[1].as_str().unwrap()).unwrap();
                assert!(line.get("rule_id").is_some());
                assert!(line.get("status").is_some());
            }
        }
    }

    #[test]
    fn snapshot_plan_run_lists_planned_fixes_for_fixable_failures() {
        let output = run(CliArgs {
            config_path: fixture_path("tests/fixtures/repos.toml"),
            snapshot_mode: SnapshotMode::Load(fixture_path("tests/fixtures")),
            ..cli_defaults()
        })
        .unwrap();

        assert!(output.rendered.contains("Fixes:"));
        assert!(output.rendered.contains("PLANNED  ST001"));
        assert!(output.rendered.contains("PLANNED  ST006"));
    }
}
