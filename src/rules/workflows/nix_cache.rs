use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;

use crate::facts::RepoFacts;
use crate::workflow::model::{ActionReference, Step, StepKind, WithValue};

use super::{RuleResult, condition_is_always, excludes_review_events, workflow_has_review_trigger};

// Match the action at the root of the repository, independently of its
// revision. GitHub owner and repository names are case insensitive.
fn uses_action(step: &Step, owner: &str, repository: &str) -> bool {
    matches!(step.uses(), Some(ActionReference::Repository(action))
        if action.owner.to_string().eq_ignore_ascii_case(owner)
            && action.repo.to_string().eq_ignore_ascii_case(repository))
}

pub(super) fn no_magic_nix_cache_in_rust(facts: &RepoFacts) -> RuleResult {
    if !facts.files_present.contains("Cargo.toml") {
        return RuleResult::Skip {
            reason: "no Cargo.toml at the repository root".to_owned(),
        };
    }

    let mut offenders = Vec::new();
    for file in &facts.workflows {
        for (id, job) in &file.workflow.jobs {
            if job
                .steps()
                .iter()
                .any(|step| uses_action(step, "DeterminateSystems", "magic-nix-cache-action"))
            {
                offenders.push(format!("{} job `{id}`", file.path));
            }
        }
    }
    if offenders.is_empty() {
        RuleResult::Pass
    } else {
        RuleResult::Fail {
            reason: format!(
                "remove `DeterminateSystems/magic-nix-cache-action` from {}",
                offenders.join(", ")
            ),
        }
    }
}

pub(super) fn read_only_cachix(facts: &RepoFacts) -> RuleResult {
    let mut found_build = false;
    let mut offenders = Vec::new();
    for file in &facts.workflows {
        let workflow = &file.workflow;
        if !workflow_has_review_trigger(workflow) {
            continue;
        }
        for (id, job) in &workflow.jobs {
            if excludes_review_events(workflow, job.condition.as_deref()) {
                continue;
            }
            let steps = job
                .steps()
                .iter()
                .filter(|step| !excludes_review_events(workflow, step.condition.as_deref()));
            let Some(first_build) = steps
                .clone()
                .position(|step| step.run().is_some_and(|run| shell_command(&NIX_BUILD, run)))
            else {
                continue;
            };
            found_build = true;
            let problems = cache_problems(steps, first_build);
            if !problems.is_empty() {
                offenders.push(format!("{} job `{id}`: {}", file.path, problems.join(", ")));
            }
        }
    }
    if !found_build {
        RuleResult::Skip {
            reason: "no direct `nix build` in PR or merge-group jobs".to_owned(),
        }
    } else if offenders.is_empty() {
        RuleResult::Pass
    } else {
        RuleResult::Fail {
            reason: offenders.join("; "),
        }
    }
}

fn cache_problems<'a>(
    steps: impl Iterator<Item = &'a Step>,
    first_build: usize,
) -> Vec<&'static str> {
    let mut problems = BTreeSet::new();
    let mut reader = false;
    // Even after the first build, a second action could enable uploads.
    for (index, step) in steps.enumerate() {
        let StepKind::Action(action) = &step.kind else {
            if step
                .run()
                .is_some_and(|run| shell_command(&CACHIX_PUSH, run))
            {
                problems.insert("move `cachix push` out of the review job");
            }
            continue;
        };
        if !uses_action(step, "cachix", "cachix-action") {
            continue;
        }
        let mut named = false;
        let mut skip_push = false;
        let mut reads = true;
        for (key, value) in &action.with {
            match key.to_ascii_lowercase().as_str() {
                "authtoken" | "signingkey" => {
                    problems.insert("remove Cachix credentials from the review job");
                }
                "name" => {
                    named = matches!(value, WithValue::String(name) if !name.trim().is_empty())
                }
                "skippush" => skip_push = literal_bool(value) == Some(true),
                "skipaddingsubstituter" => reads = literal_bool(value) == Some(false),
                _ => {}
            }
        }
        if !skip_push {
            problems.insert("set `skipPush: true` on `cachix/cachix-action`");
        }
        let unconditional =
            step.condition.is_none() || condition_is_always(step.condition.as_deref());
        reader |= index < first_build && named && reads && unconditional;
    }
    if !reader {
        problems.insert("configure an unconditional `cachix/cachix-action` reader with `name` and `skipPush: true` before the first `nix build`");
    }
    problems.into_iter().collect()
}

fn literal_bool(value: &WithValue) -> Option<bool> {
    match value {
        WithValue::Bool(value) => Some(*value),
        WithValue::String(value) => value.trim().to_ascii_lowercase().parse().ok(),
        _ => None,
    }
}

// Match direct commands in run blocks, including pipelines and && lists.
// Consume comments and quoted text first so examples aren't counted as builds.
static NIX_BUILD: LazyLock<Regex> = LazyLock::new(|| command_pattern("nix", "build"));
static CACHIX_PUSH: LazyLock<Regex> = LazyLock::new(|| command_pattern("cachix", "push"));

fn command_pattern(program: &str, subcommand: &str) -> Regex {
    Regex::new(&format!(
        r#"(?m)(?:^|[ \t])#[^\n]*|'[^'\n]*'|"[^"\n]*"|(?:^|[;&|]|\$\()[ \t]*({program}[ \t]+{subcommand})(?:$|[\s;&|<>()])"#
    )).expect("static shell command pattern")
}

fn shell_command(pattern: &Regex, run: &str) -> bool {
    pattern
        .captures_iter(run)
        .any(|capture| capture.get(1).is_some())
}
