use crate::facts::RepoFacts;
use crate::workflow::model::{ActionReference, Step};

use super::RuleResult;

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
