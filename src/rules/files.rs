mod nbgv;

use serde::{Deserialize, Serialize};

use crate::facts::RepoFacts;

use super::RuleResult;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileCheck {
    FileExists { path: String },
    NixFlakeExists,
    NixFlakeHasCheck,
    DotnetSdk11,
    NbgvExportsDisabled,
}

pub(super) fn evaluate(rule: &FileCheck, facts: &RepoFacts) -> RuleResult {
    match rule {
        FileCheck::FileExists { path } => {
            if facts.files_present.contains(path) {
                RuleResult::Pass
            } else {
                RuleResult::Fail {
                    reason: format!("required file `{path}` is missing"),
                }
            }
        }
        FileCheck::NbgvExportsDisabled => nbgv::evaluate(facts),
        FileCheck::DotnetSdk11 => dotnet_sdk(facts),
        FileCheck::NixFlakeExists => {
            if facts.files_present.contains("flake.nix") {
                RuleResult::Pass
            } else {
                RuleResult::Fail {
                    reason: "required file `flake.nix` is missing".to_owned(),
                }
            }
        }
        FileCheck::NixFlakeHasCheck => {
            if !facts.files_present.contains("flake.nix") {
                RuleResult::Fail {
                    reason: "cannot observe flake checks because `flake.nix` is missing".to_owned(),
                }
            } else if workflows_run_nix_flake_check(facts) {
                RuleResult::Pass
            } else {
                RuleResult::Skip {
                    reason: "RepoFacts does not yet capture flake outputs; only explicit `nix flake check` workflow steps can prove this rule".to_owned(),
                }
            }
        }
    }
}

fn workflows_run_nix_flake_check(facts: &RepoFacts) -> bool {
    facts.workflows.iter().any(|workflow_file| {
        workflow_file
            .workflow
            .jobs
            .values()
            .flat_map(|job| job.steps().iter())
            .filter_map(|step| step.run())
            .any(|run| run.contains("nix flake check"))
    })
}

// Inspect Nix syntax only. Never evaluate a repository's flake during an audit.
fn dotnet_sdk(facts: &RepoFacts) -> RuleResult {
    let Some(source) = &facts.flake_nix else {
        return if facts.files_present.contains("flake.nix") {
            RuleResult::Error {
                reason: "snapshot lacks flake.nix contents; refresh the snapshot".to_owned(),
            }
        } else {
            RuleResult::Skip {
                reason: "no root flake.nix".to_owned(),
            }
        };
    };
    let parsed = rnix::Root::parse(source);
    if let Some(error) = parsed.errors().first() {
        return RuleResult::Error {
            reason: format!("cannot parse flake.nix: {error}"),
        };
    }
    let mut dotnet = false;
    let mut versions = std::collections::BTreeSet::new();
    for ident in parsed
        .syntax()
        .descendants()
        .filter(|node| node.kind() == rnix::SyntaxKind::NODE_IDENT)
    {
        let name = ident.to_string();
        if !is_reference(&ident) {
            continue;
        }
        dotnet |= matches!(
            name.as_str(),
            "dotnetCorePackages" | "dotnet-sdk" | "dotnet-runtime" | "buildDotnetModule"
        );
        let version = name.strip_prefix("dotnet-sdk_").or_else(|| {
            let version = name.strip_prefix("sdk_")?;
            in_dotnet_packages(&ident).then_some(version)
        });
        if let Some(version) = version {
            dotnet = true;
            if version.split('_').next() == Some("11") {
                return RuleResult::Pass;
            }
            versions.insert(name);
        }
    }
    if !dotnet {
        return RuleResult::Skip {
            reason: "no .NET packages referenced in flake.nix".to_owned(),
        };
    }
    let found = if versions.is_empty() {
        "no versioned SDK".to_owned()
    } else {
        versions.into_iter().collect::<Vec<_>>().join(", ")
    };
    RuleResult::Fail {
        reason: format!(
            "flake.nix must include dotnetCorePackages.sdk_11_0 or dotnet-sdk_11 (found {found})"
        ),
    }
}

fn is_reference(ident: &rnix::SyntaxNode) -> bool {
    use rnix::SyntaxKind::*;
    match ident.parent().map(|parent| parent.kind()) {
        Some(NODE_ATTRPATH) => ident
            .parent()
            .and_then(|p| p.parent())
            .is_some_and(|p| p.kind() == NODE_SELECT),
        Some(NODE_IDENT_PARAM | NODE_PAT_BIND | NODE_PAT_ENTRY) => false,
        _ => true,
    }
}

fn in_dotnet_packages(ident: &rnix::SyntaxNode) -> bool {
    use rnix::SyntaxKind::*;
    let Some(parent) = ident.parent() else {
        return false;
    };
    let namespace = match parent.kind() {
        NODE_ATTRPATH => ident.prev_sibling().or_else(|| parent.prev_sibling()),
        NODE_INHERIT => parent.children().find(|n| n.kind() == NODE_INHERIT_FROM),
        _ => ident
            .ancestors()
            .find(|n| n.kind() == NODE_WITH)
            .and_then(|n| n.first_child()),
    };
    namespace.is_some_and(|node| {
        node.descendants()
            .filter(|n| n.kind() == NODE_IDENT)
            .last()
            .is_some_and(|n| n.text() == "dotnetCorePackages")
    })
}
