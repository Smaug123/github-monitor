use serde::Deserialize;
use serde_json::json;

use super::{GitHubClient, RepoRef, Repository, TokenScope};

const QUERY: &str = r#"
    query MergeSettings($owner: String!, $name: String!) {
        repository(owner: $owner, name: $name) {
            nameWithOwner
            autoMergeAllowed
            deleteBranchOnMerge
            allowUpdateBranch
            mergeCommitAllowed
            rebaseMergeAllowed
            squashMergeAllowed
        }
    }
"#;

fn missing(repo: &Repository) -> bool {
    repo.allow_auto_merge.is_none()
        || repo.delete_branch_on_merge.is_none()
        || repo.allow_update_branch.is_none()
        || repo.allow_merge_commit.is_none()
        || repo.allow_rebase_merge.is_none()
        || repo.allow_squash_merge.is_none()
}

impl GitHubClient {
    // REST can redact all six flags even with Administration read. GitHub
    // GraphQL exposes them with the same token. Never widen the grant.
    pub(super) fn complete_merge_settings(&mut self, repo: &RepoRef, settings: &mut Repository) {
        if !missing(settings) {
            return;
        }
        let request =
            json!({"query": QUERY, "variables": {"owner": repo.owner, "name": repo.name}});
        // This query is supplementary. If unavailable, retain the REST
        // facts and let the affected ST rules report the unknowns as errors.
        if let Ok(response) = self.post_json::<MergeSettingsResponse, _>(
            repo,
            TokenScope::Audit,
            &format!("{}/graphql", self.api_base_url),
            &request,
        ) {
            response.fill_missing(repo, settings);
        }
    }
}

#[derive(Deserialize)]
struct MergeSettingsResponse {
    data: Option<Data>,
    #[serde(default)]
    errors: Vec<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
struct Data {
    repository: Option<MergeSettings>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MergeSettings {
    name_with_owner: String,
    auto_merge_allowed: Option<bool>,
    delete_branch_on_merge: Option<bool>,
    allow_update_branch: Option<bool>,
    merge_commit_allowed: Option<bool>,
    rebase_merge_allowed: Option<bool>,
    squash_merge_allowed: Option<bool>,
}

impl MergeSettingsResponse {
    fn fill_missing(self, repo: &RepoRef, rest: &mut Repository) {
        let Some(settings) = self.data.and_then(|data| data.repository) else {
            return;
        };
        // A GraphQL response can contain both data and errors. Also guard
        // against a repository being renamed between the two requests.
        if !self.errors.is_empty()
            || !settings
                .name_with_owner
                .eq_ignore_ascii_case(&repo.to_string())
        {
            return;
        }
        rest.allow_auto_merge = rest.allow_auto_merge.or(settings.auto_merge_allowed);
        rest.delete_branch_on_merge = rest
            .delete_branch_on_merge
            .or(settings.delete_branch_on_merge);
        rest.allow_update_branch = rest.allow_update_branch.or(settings.allow_update_branch);
        rest.allow_merge_commit = rest.allow_merge_commit.or(settings.merge_commit_allowed);
        rest.allow_rebase_merge = rest.allow_rebase_merge.or(settings.rebase_merge_allowed);
        rest.allow_squash_merge = rest.allow_squash_merge.or(settings.squash_merge_allowed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    fn rest(flags: [Option<bool>; 6]) -> Repository {
        serde_json::from_value(json!({
            "name": "repo", "default_branch": "main",
            "private": false, "archived": false, "disabled": false,
            "allow_auto_merge": flags[0], "delete_branch_on_merge": flags[1],
            "allow_update_branch": flags[2], "allow_merge_commit": flags[3],
            "allow_rebase_merge": flags[4], "allow_squash_merge": flags[5]
        }))
        .unwrap()
    }

    proptest! {
        #[test]
        fn only_missing_values_can_change(
            original in any::<[Option<bool>; 6]>(),
            supplemental in any::<[Option<bool>; 6]>(),
        ) {
            let mut repo = rest(original);
            prop_assert_eq!(missing(&repo), original.contains(&None));
            let response: MergeSettingsResponse = serde_json::from_value(json!({
                "data": {"repository": {
                    "nameWithOwner": "org/repo",
                    "autoMergeAllowed": supplemental[0], "deleteBranchOnMerge": supplemental[1],
                    "allowUpdateBranch": supplemental[2], "mergeCommitAllowed": supplemental[3],
                    "rebaseMergeAllowed": supplemental[4], "squashMergeAllowed": supplemental[5]
                }}
            })).unwrap();
            response.fill_missing(&RepoRef::new("org", "repo"), &mut repo);
            let expected = std::array::from_fn(|i| original[i].or(supplemental[i]));
            prop_assert_eq!(repo, rest(expected));
        }
    }

    #[test]
    fn ignore_graphql_errors_and_unverified_repository_identity() {
        for body in [
            json!({"errors":[{"message":"denied"}],"data":{"repository":{
                "nameWithOwner":"org/repo","autoMergeAllowed":true
            }}}),
            json!({"data":null}),
            json!({"data":{"repository":null}}),
            json!({"data":{"repository":{"nameWithOwner":"other/repo","autoMergeAllowed":true}}}),
        ] {
            let response: MergeSettingsResponse = serde_json::from_value(body).unwrap();
            let mut repo = rest([None; 6]);
            response.fill_missing(&RepoRef::new("org", "repo"), &mut repo);
            assert_eq!(repo, rest([None; 6]));
        }
    }
}
