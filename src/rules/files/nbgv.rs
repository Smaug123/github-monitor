use crate::facts::{RepoFacts, ancestor_files, dotnet_projects, references_ngbv};
use crate::rules::RuleResult;

pub(super) fn evaluate(facts: &RepoFacts) -> RuleResult {
    let mut applicable = false;
    let mut failures = Vec::new();
    for project in dotnet_projects(&facts.files_present) {
        match check_project(facts, project) {
            Ok(Exports::NoPackage) => continue,
            Ok(Exports::Disabled) => (),
            Ok(Exports::Enabled(source)) => failures.push(format!("{project} ({source})")),
            Err(reason) => return RuleResult::Error { reason },
        }
        applicable = true;
    }
    if !applicable {
        RuleResult::Skip {
            reason: "no projects referencing Nerdbank.GitVersioning".into(),
        }
    } else if failures.is_empty() {
        RuleResult::Pass
    } else {
        RuleResult::Fail {
            reason: format!(
                "parallel builds can race writing to $GITHUB_ENV in {}. \
                 Set cloudBuild.setVersionVariables to false and keep cloudBuild.setAllVariables \
                 disabled in each applicable version.json, or override SetCloudBuildVersionVars \
                 with an empty target in Directory.Build.targets",
                failures.join(", ")
            ),
        }
    }
}

enum Exports<'a> {
    NoPackage,
    Disabled,
    Enabled(&'a str),
}

fn source<'a>(facts: &'a RepoFacts, path: &str) -> Result<&'a str, String> {
    facts
        .dotnet_files
        .get(path)
        .map(|s| s.trim_start_matches('\u{feff}'))
        .ok_or_else(|| format!("snapshot lacks {path} contents, refresh the snapshot"))
}

fn disables_target(facts: &RepoFacts, path: &str) -> Result<bool, String> {
    let doc = roxmltree::Document::parse(source(facts, path)?)
        .map_err(|e| format!("cannot parse {path}: {e}"))?;
    // MSBuild uses the last definition. A comment or a nested example is not a target.
    let target = doc.root_element().children().rfind(|node| {
        node.tag_name().name() == "Target"
            && node.attribute("Name") == Some("SetCloudBuildVersionVars")
    });
    Ok(target.is_some_and(|node| {
        node.attributes().len() == 1 && !node.children().any(|child| child.is_element())
    }))
}

fn check_project<'a>(facts: &'a RepoFacts, project: &'a str) -> Result<Exports<'a>, String> {
    let nearest = |name| ancestor_files(&facts.files_present, project, name).next();
    let uses_package = |path: &str| {
        references_ngbv(source(facts, path)?).map_err(|err| format!("cannot parse {path}: {err}"))
    };
    let shared = nearest("Directory.Build.props")
        .map(uses_package)
        .transpose()?;
    if shared != Some(true) && !uses_package(project)? {
        return Ok(Exports::NoPackage);
    }
    if let Some(targets) = nearest("Directory.Build.targets")
        && disables_target(facts, targets)?
    {
        return Ok(Exports::Disabled);
    }

    version_policy(facts, project)
}

fn version_policy<'a>(facts: &'a RepoFacts, project: &'a str) -> Result<Exports<'a>, String> {
    // Each flag inherits independently, and only when the nearer policy opts in.
    let mut version_variables = None;
    let mut all_variables = None;
    let mut policy = None;
    for path in ancestor_files(&facts.files_present, project, "version.json") {
        policy.get_or_insert(path);
        let json: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(source(facts, path)?)
                .map_err(|e| format!("cannot parse {path}: {e}"))?;
        let boolean = |v: &serde_json::Value| {
            v.as_bool()
                .ok_or_else(|| format!("expected a boolean in {path}"))
        };
        if let Some(cloud) = json.get("cloudBuild") {
            let cloud = cloud
                .as_object()
                .ok_or_else(|| format!("expected cloudBuild to be an object in {path}"))?;
            version_variables =
                version_variables.or(cloud.get("setVersionVariables").map(boolean).transpose()?);
            all_variables =
                all_variables.or(cloud.get("setAllVariables").map(boolean).transpose()?);
        }
        if json.get("inherit").map(boolean).transpose()? != Some(true) {
            break;
        }
    }
    Ok(
        if version_variables.unwrap_or(true) || all_variables.unwrap_or(false) {
            Exports::Enabled(policy.unwrap_or("no version.json"))
        } else {
            Exports::Disabled
        },
    )
}
