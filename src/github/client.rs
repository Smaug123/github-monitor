mod merge_settings;

use std::fmt;
#[cfg(test)]
use std::io::{Read, Write};
#[cfg(test)]
use std::net::TcpListener;
use std::thread;
#[cfg(test)]
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde::de::DeserializeOwned;
use ureq::http::Response;
use ureq::http::header::HeaderMap;
use ureq::{Agent, Body, Error as UreqError};

use crate::github::app_auth::{AppAuthError, TokenScope};
use crate::github::auth::GitHubAuth;
use crate::github::types::{
    BranchProtection, CommitRef, CreateGitReference, CreatePullRequest, ForkPrApprovalPermission,
    ForkPrApprovalPolicy, GitReference, GitTree, PullRequest, Repository, RepositoryContents,
    RepositoryDirectoryEntry, RepositoryFileContent, RepositoryUpdate, Ruleset,
    UpdateRepositoryFile, UpdateRulesetRequest, WorkflowPermissions,
};
use crate::types::{BranchName, Gathered, RepoRef};

const GITHUB_API_BASE_URL: &str = "https://api.github.com";
pub(crate) const GITHUB_API_VERSION: &str = "2022-11-28";
pub(crate) const USER_AGENT: &str = concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION"));
const RATE_LIMIT_BUFFER: u32 = 5;
const MAX_RETRIES: u32 = 3;
const INITIAL_RETRY_BACKOFF_MS: u64 = 250;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoPath {
    segments: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonRootRepoPath(RepoPath);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepoPathError {
    EmptySegment,
    RootPathNotAllowed,
}

impl RepoPath {
    pub fn root() -> Self {
        Self {
            segments: Vec::new(),
        }
    }

    pub fn new(path: impl AsRef<str>) -> Result<Self, RepoPathError> {
        let trimmed = path.as_ref().trim_matches('/');
        if trimmed.is_empty() {
            return Ok(Self::root());
        }

        let segments = trimmed.split('/').map(str::to_owned).collect::<Vec<_>>();

        if segments.iter().any(|segment| segment.is_empty()) {
            return Err(RepoPathError::EmptySegment);
        }

        Ok(Self { segments })
    }

    fn is_root(&self) -> bool {
        self.segments.is_empty()
    }

    fn to_api_path(&self) -> String {
        self.segments
            .iter()
            .map(|segment| percent_encode_path_segment(segment))
            .collect::<Vec<_>>()
            .join("/")
    }
}

impl NonRootRepoPath {
    pub fn new(path: impl AsRef<str>) -> Result<Self, RepoPathError> {
        let path = RepoPath::new(path)?;
        if path.is_root() {
            return Err(RepoPathError::RootPathNotAllowed);
        }

        Ok(Self(path))
    }

    fn as_repo_path(&self) -> &RepoPath {
        &self.0
    }
}

impl fmt::Display for RepoPathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySegment => f.write_str("repository paths must not contain empty segments"),
            Self::RootPathNotAllowed => {
                f.write_str("this operation requires a non-root repository path")
            }
        }
    }
}

impl std::error::Error for RepoPathError {}

#[derive(Debug)]
pub struct GitHubClient {
    auth: GitHubAuth,
    rate_limit: RateLimitState,
    agent: Agent,
    api_base_url: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct GitHubToken(String);

impl GitHubToken {
    #[cfg(test)]
    pub fn new(token: impl Into<String>) -> Self {
        Self(token.into())
    }

    pub fn from_env(var_name: &str) -> Option<Self> {
        std::env::var(var_name).ok().map(Self)
    }

    pub(crate) fn as_bearer_header(&self) -> String {
        format!("Bearer {}", self.0)
    }
}

impl fmt::Debug for GitHubToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GitHubToken([REDACTED])")
    }
}

#[allow(dead_code)]
impl GitHubClient {
    pub fn new(token: GitHubToken) -> Self {
        Self::with_auth(GitHubAuth::token(token))
    }

    pub fn with_auth(auth: GitHubAuth) -> Self {
        let agent: Agent = Agent::config_builder()
            .http_status_as_error(false)
            // Never follow redirects. ureq's default follows up to 10 and strips
            // the `Authorization` header on the way, which would silently turn a
            // mutation against a renamed repo (GitHub 301s `/repos/{owner}/{repo}`)
            // into an anonymous request that reports success while writing nothing,
            // reduce `get_branch_protection` to an anonymous 404, and poison the
            // rate-limit state with the 60/hr anonymous headers. With `0`, ureq
            // returns the 3xx response as-is and our non-success handling surfaces
            // it as a hard `UnexpectedStatus` error — fail loud on renames.
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(30)))
            .build()
            .into();

        Self {
            auth,
            rate_limit: RateLimitState::default(),
            agent,
            api_base_url: GITHUB_API_BASE_URL.to_owned(),
        }
    }

    #[cfg(test)]
    pub fn with_base_url(token: GitHubToken, base_url: impl Into<String>) -> Self {
        Self::with_auth_and_base_url(GitHubAuth::token(token), base_url)
    }

    #[cfg(test)]
    pub fn with_auth_and_base_url(auth: GitHubAuth, base_url: impl Into<String>) -> Self {
        Self {
            api_base_url: base_url.into(),
            ..Self::with_auth(auth)
        }
    }

    fn auth_header(
        &mut self,
        repo: &RepoRef,
        scope: TokenScope,
    ) -> Result<String, GitHubClientError> {
        let Self {
            auth,
            agent,
            api_base_url,
            ..
        } = self;
        auth.resolve_bearer(repo, scope, agent, api_base_url, SystemTime::now())
            .map_err(|source| GitHubClientError::Auth { source })
    }

    pub fn get_repo(&mut self, repo: &RepoRef) -> Result<Repository, GitHubClientError> {
        let mut repository = self.get_json(repo, &format!("{}/repos/{repo}", self.api_base_url))?;
        self.complete_merge_settings(repo, &mut repository);
        Ok(repository)
    }

    pub fn list_rulesets(&mut self, repo: &RepoRef) -> Result<Vec<Ruleset>, GitHubClientError> {
        self.get_paginated_json(
            repo,
            &format!("{}/repos/{repo}/rulesets", self.api_base_url),
        )
    }

    pub fn get_ruleset(
        &mut self,
        repo: &RepoRef,
        ruleset_id: u64,
    ) -> Result<Ruleset, GitHubClientError> {
        self.get_json_with_scope(
            repo,
            self.auth.ruleset_scope(),
            &format!("{}/repos/{repo}/rulesets/{ruleset_id}", self.api_base_url),
        )
    }

    pub fn update_ruleset(
        &mut self,
        repo: &RepoRef,
        ruleset_id: u64,
        update: &UpdateRulesetRequest,
    ) -> Result<Ruleset, GitHubClientError> {
        self.put_json(
            repo,
            TokenScope::Administration,
            &format!("{}/repos/{repo}/rulesets/{ruleset_id}", self.api_base_url),
            update,
        )
    }

    pub fn create_ruleset(
        &mut self,
        repo: &RepoRef,
        create: &UpdateRulesetRequest,
    ) -> Result<Ruleset, GitHubClientError> {
        self.post_json(
            repo,
            TokenScope::Administration,
            &format!("{}/repos/{repo}/rulesets", self.api_base_url),
            create,
        )
    }

    pub fn get_branch_protection(
        &mut self,
        repo: &RepoRef,
        branch: &BranchName,
    ) -> Result<Option<BranchProtection>, GitHubClientError> {
        let encoded_branch = percent_encode_path_segment(&branch.to_string());
        self.get_json_optional(
            repo,
            &format!(
                "{}/repos/{repo}/branches/{encoded_branch}/protection",
                self.api_base_url
            ),
        )
    }

    pub fn delete_branch_protection(
        &mut self,
        repo: &RepoRef,
        branch: &BranchName,
    ) -> Result<(), GitHubClientError> {
        let encoded_branch = percent_encode_path_segment(&branch.to_string());
        self.send_delete(
            repo,
            TokenScope::Administration,
            &format!(
                "{}/repos/{repo}/branches/{encoded_branch}/protection",
                self.api_base_url
            ),
        )?;
        Ok(())
    }

    /// Reads the fork-PR contributor-approval policy. GitHub documents only 200
    /// and 404 for this endpoint, and a 200 always carries a policy, so a 404
    /// never means "policy unset" — it means the resource is not accessible (the
    /// token lacks the permission to read it). We therefore surface a 404 as
    /// [`Gathered::Unknown`], never as a definite absence; the rule layer turns
    /// that into an `Error` rather than a spurious non-compliance verdict.
    pub fn get_fork_pr_approval_permission(
        &mut self,
        repo: &RepoRef,
    ) -> Result<Gathered<ForkPrApprovalPolicy>, GitHubClientError> {
        let url = format!(
            "{}/repos/{repo}/actions/permissions/fork-pr-contributor-approval",
            self.api_base_url
        );
        match self.get_json::<ForkPrApprovalPermission>(repo, &url) {
            Ok(permission) => Ok(Gathered::Present(permission.approval_policy)),
            Err(GitHubClientError::UnexpectedStatus { status: 404, .. }) => Ok(Gathered::Unknown),
            Err(other) => Err(other),
        }
    }

    pub fn get_workflow_permissions(
        &mut self,
        repo: &RepoRef,
    ) -> Result<WorkflowPermissions, GitHubClientError> {
        self.get_json(
            repo,
            &format!(
                "{}/repos/{repo}/actions/permissions/workflow",
                self.api_base_url
            ),
        )
    }

    pub fn set_fork_pr_approval_permission(
        &mut self,
        repo: &RepoRef,
        policy: &ForkPrApprovalPolicy,
    ) -> Result<(), GitHubClientError> {
        self.send_put(
            repo,
            TokenScope::Administration,
            &format!(
                "{}/repos/{repo}/actions/permissions/fork-pr-contributor-approval",
                self.api_base_url
            ),
            &ForkPrApprovalPermission {
                approval_policy: policy.clone(),
            },
        )?;
        Ok(())
    }

    pub fn update_repository(
        &mut self,
        repo: &RepoRef,
        update: &RepositoryUpdate,
    ) -> Result<Repository, GitHubClientError> {
        self.patch_json(repo, &format!("{}/repos/{repo}", self.api_base_url), update)
    }

    pub fn resolve_commit_sha(
        &mut self,
        auth_repo: &RepoRef,
        target_repo: &RepoRef,
        reference: &str,
    ) -> Result<String, GitHubClientError> {
        let encoded_reference = percent_encode_path_segment(reference);
        let commit: CommitRef = self.get_json(
            auth_repo,
            &format!(
                "{}/repos/{target_repo}/commits/{encoded_reference}",
                self.api_base_url
            ),
        )?;
        Ok(commit.sha)
    }

    pub fn create_git_reference(
        &mut self,
        repo: &RepoRef,
        create: &CreateGitReference,
    ) -> Result<GitReference, GitHubClientError> {
        self.post_json(
            repo,
            TokenScope::Contents,
            &format!("{}/repos/{repo}/git/refs", self.api_base_url),
            create,
        )
    }

    pub fn delete_git_reference(
        &mut self,
        repo: &RepoRef,
        reference: &str,
    ) -> Result<(), GitHubClientError> {
        let encoded_reference = percent_encode_path(reference);
        self.send_delete(
            repo,
            TokenScope::Contents,
            &format!(
                "{}/repos/{repo}/git/refs/{encoded_reference}",
                self.api_base_url
            ),
        )?;
        Ok(())
    }

    pub fn get_file_contents(
        &mut self,
        repo: &RepoRef,
        path: &NonRootRepoPath,
    ) -> Result<RepositoryFileContent, GitHubClientError> {
        self.get_file_contents_at_reference(repo, path, None)
    }

    pub fn get_file_contents_at_ref(
        &mut self,
        repo: &RepoRef,
        path: &NonRootRepoPath,
        reference: &str,
    ) -> Result<RepositoryFileContent, GitHubClientError> {
        self.get_file_contents_at_reference(repo, path, Some(reference))
    }

    fn get_file_contents_at_reference(
        &mut self,
        repo: &RepoRef,
        path: &NonRootRepoPath,
        reference: Option<&str>,
    ) -> Result<RepositoryFileContent, GitHubClientError> {
        let url = contents_url(&self.api_base_url, repo, path.as_repo_path(), reference);
        match self.get_json::<RepositoryContents>(repo, &url)? {
            RepositoryContents::File(file) => Ok(file),
            RepositoryContents::Directory(_) => Err(GitHubClientError::UnexpectedContentsShape {
                url,
                expected: "file",
            }),
        }
    }

    pub fn list_directory_contents(
        &mut self,
        repo: &RepoRef,
        path: &RepoPath,
    ) -> Result<Vec<RepositoryDirectoryEntry>, GitHubClientError> {
        let url = contents_url(&self.api_base_url, repo, path, None);
        match self.get_json::<RepositoryContents>(repo, &url)? {
            RepositoryContents::Directory(entries) => Ok(entries),
            RepositoryContents::File(_) => Err(GitHubClientError::UnexpectedContentsShape {
                url,
                expected: "directory",
            }),
        }
    }

    pub fn update_file_contents(
        &mut self,
        repo: &RepoRef,
        path: &NonRootRepoPath,
        update: &UpdateRepositoryFile,
    ) -> Result<(), GitHubClientError> {
        let url = contents_url(&self.api_base_url, repo, path.as_repo_path(), None);
        let scope = match path.as_repo_path().segments.as_slice() {
            [github, workflows, ..] if github == ".github" && workflows == "workflows" => {
                TokenScope::Workflows
            }
            _ => TokenScope::Contents,
        };
        self.put_json::<serde_json::Value, _>(repo, scope, &url, update)
            .map(|_| ())
    }

    pub fn create_pull_request(
        &mut self,
        repo: &RepoRef,
        create: &CreatePullRequest,
    ) -> Result<PullRequest, GitHubClientError> {
        self.post_json(
            repo,
            TokenScope::WritePullRequests,
            &format!("{}/repos/{repo}/pulls", self.api_base_url),
            create,
        )
    }

    /// The first open pull request whose head is `head_branch` in this repo,
    /// optionally restricted to those targeting `base_branch`, or `None` if there
    /// is none. Used to keep PR-opening fixes idempotent: a rerun finds the PR it
    /// opened last time instead of opening a duplicate. Pass `Some(base)` to reuse
    /// only a PR targeting the fix's base (a same-head PR retargeted elsewhere is
    /// not the fix for `base`); pass `None` to detect whether the branch backs any
    /// open PR at all before resetting it.
    pub fn find_open_pull_request(
        &mut self,
        repo: &RepoRef,
        head_branch: &str,
        base_branch: Option<&str>,
    ) -> Result<Option<PullRequest>, GitHubClientError> {
        // GitHub's `head` filter is `owner:branch`.
        let head = percent_encode_query_value(&format!("{}:{}", repo.owner, head_branch));
        let mut url = format!(
            "{}/repos/{repo}/pulls?state=open&head={head}",
            self.api_base_url
        );
        if let Some(base_branch) = base_branch {
            url.push_str(&format!(
                "&base={}",
                percent_encode_query_value(base_branch)
            ));
        }
        let pulls: Vec<PullRequest> =
            self.get_json_with_scope(repo, TokenScope::ReadPullRequests, &url)?;
        Ok(pulls.into_iter().next())
    }

    pub fn get_git_tree(
        &mut self,
        repo: &RepoRef,
        sha: &str,
    ) -> Result<GitTree, GitHubClientError> {
        let encoded_sha = percent_encode_path_segment(sha);
        self.get_json(
            repo,
            &format!(
                "{}/repos/{repo}/git/trees/{encoded_sha}?recursive=1",
                self.api_base_url
            ),
        )
    }

    fn get_json<T>(&mut self, repo: &RepoRef, url: &str) -> Result<T, GitHubClientError>
    where
        T: DeserializeOwned,
    {
        self.get_json_with_scope(repo, TokenScope::Audit, url)
    }

    fn get_json_with_scope<T: DeserializeOwned>(
        &mut self,
        repo: &RepoRef,
        scope: TokenScope,
        url: &str,
    ) -> Result<T, GitHubClientError> {
        let mut response = self.send_get(repo, scope, url)?;
        response
            .body_mut()
            .read_json()
            .map_err(|source| GitHubClientError::Request {
                url: url.to_owned(),
                source,
            })
    }

    fn get_json_optional<T>(
        &mut self,
        repo: &RepoRef,
        url: &str,
    ) -> Result<Option<T>, GitHubClientError>
    where
        T: DeserializeOwned,
    {
        match self.get_json(repo, url) {
            Ok(value) => Ok(Some(value)),
            Err(GitHubClientError::UnexpectedStatus { status: 404, .. }) => Ok(None),
            Err(other) => Err(other),
        }
    }

    fn get_paginated_json<T>(
        &mut self,
        repo: &RepoRef,
        first_page_url: &str,
    ) -> Result<Vec<T>, GitHubClientError>
    where
        T: DeserializeOwned,
    {
        let mut values = Vec::new();
        let mut next_page = Some(first_page_url.to_owned());

        while let Some(page_url) = next_page {
            let mut response = self.send_get(repo, TokenScope::Audit, &page_url)?;
            next_page = response
                .headers()
                .get("link")
                .and_then(|value| value.to_str().ok())
                .and_then(parse_next_link);

            let mut page_values: Vec<T> =
                response
                    .body_mut()
                    .read_json()
                    .map_err(|source| GitHubClientError::Request {
                        url: page_url.clone(),
                        source,
                    })?;
            values.append(&mut page_values);
        }

        Ok(values)
    }

    fn patch_json<T, B>(
        &mut self,
        repo: &RepoRef,
        url: &str,
        body: &B,
    ) -> Result<T, GitHubClientError>
    where
        T: DeserializeOwned,
        B: Serialize,
    {
        let mut response = self.send_patch(repo, url, body)?;
        response
            .body_mut()
            .read_json()
            .map_err(|source| GitHubClientError::Request {
                url: url.to_owned(),
                source,
            })
    }

    fn post_json<T, B>(
        &mut self,
        repo: &RepoRef,
        scope: TokenScope,
        url: &str,
        body: &B,
    ) -> Result<T, GitHubClientError>
    where
        T: DeserializeOwned,
        B: Serialize,
    {
        let mut response = self.send_post(repo, scope, url, body)?;
        response
            .body_mut()
            .read_json()
            .map_err(|source| GitHubClientError::Request {
                url: url.to_owned(),
                source,
            })
    }

    fn put_json<T, B>(
        &mut self,
        repo: &RepoRef,
        scope: TokenScope,
        url: &str,
        body: &B,
    ) -> Result<T, GitHubClientError>
    where
        T: DeserializeOwned,
        B: Serialize,
    {
        let mut response = self.send_put(repo, scope, url, body)?;
        response
            .body_mut()
            .read_json()
            .map_err(|source| GitHubClientError::Request {
                url: url.to_owned(),
                source,
            })
    }

    fn send_get(
        &mut self,
        repo: &RepoRef,
        scope: TokenScope,
        url: &str,
    ) -> Result<Response<Body>, GitHubClientError> {
        let mut retries = 0;

        loop {
            self.sleep_for_rate_limit_if_needed();
            let bearer = self.auth_header(repo, scope)?;

            match self.call_once(url, &bearer) {
                Ok(mut response) => {
                    self.update_rate_limit(response.headers());

                    if !response.status().is_success() {
                        if let Some(delay) =
                            retry_delay(retries, RetryTrigger::Status(response.status().as_u16()))
                        {
                            retries += 1;
                            thread::sleep(delay);
                            continue;
                        }

                        let body = response.body_mut().read_to_string().unwrap_or_default();
                        return Err(GitHubClientError::UnexpectedStatus {
                            url: url.to_owned(),
                            status: response.status().as_u16(),
                            body,
                        });
                    }

                    return Ok(response);
                }
                Err(source) => {
                    if is_retryable_transport_error(&source)
                        && let Some(delay) = retry_delay(retries, RetryTrigger::Network)
                    {
                        retries += 1;
                        thread::sleep(delay);
                        continue;
                    }

                    return Err(GitHubClientError::Request {
                        url: url.to_owned(),
                        source,
                    });
                }
            }
        }
    }

    fn send_patch<B>(
        &mut self,
        repo: &RepoRef,
        url: &str,
        body: &B,
    ) -> Result<Response<Body>, GitHubClientError>
    where
        B: Serialize,
    {
        self.send_serialized_mutation(
            repo,
            TokenScope::Administration,
            url,
            body,
            |client, url, bearer, body| client.call_patch_once(url, bearer, body),
        )
    }

    fn send_post<B>(
        &mut self,
        repo: &RepoRef,
        scope: TokenScope,
        url: &str,
        body: &B,
    ) -> Result<Response<Body>, GitHubClientError>
    where
        B: Serialize,
    {
        self.send_serialized_mutation(repo, scope, url, body, |client, url, bearer, body| {
            client.call_post_once(url, bearer, body)
        })
    }

    fn send_put<B>(
        &mut self,
        repo: &RepoRef,
        scope: TokenScope,
        url: &str,
        body: &B,
    ) -> Result<Response<Body>, GitHubClientError>
    where
        B: Serialize,
    {
        self.send_serialized_mutation(repo, scope, url, body, |client, url, bearer, body| {
            client.call_put_once(url, bearer, body)
        })
    }

    fn send_delete(
        &mut self,
        repo: &RepoRef,
        scope: TokenScope,
        url: &str,
    ) -> Result<Response<Body>, GitHubClientError> {
        self.send_mutation(repo, scope, url, |client, url, bearer| {
            client.call_delete_once(url, bearer)
        })
    }

    fn send_serialized_mutation<B, F>(
        &mut self,
        repo: &RepoRef,
        scope: TokenScope,
        url: &str,
        body: &B,
        call: F,
    ) -> Result<Response<Body>, GitHubClientError>
    where
        B: Serialize,
        F: FnOnce(&Self, &str, &str, &B) -> Result<Response<Body>, UreqError>,
    {
        self.sleep_for_rate_limit_if_needed();
        let bearer = self.auth_header(repo, scope)?;

        match call(self, url, &bearer, body) {
            Ok(response) => self.validate_success_response(url, response),
            Err(source) => Err(GitHubClientError::Request {
                url: url.to_owned(),
                source,
            }),
        }
    }

    fn send_mutation<F>(
        &mut self,
        repo: &RepoRef,
        scope: TokenScope,
        url: &str,
        call: F,
    ) -> Result<Response<Body>, GitHubClientError>
    where
        F: FnOnce(&Self, &str, &str) -> Result<Response<Body>, UreqError>,
    {
        self.sleep_for_rate_limit_if_needed();
        let bearer = self.auth_header(repo, scope)?;

        match call(self, url, &bearer) {
            Ok(response) => self.validate_success_response(url, response),
            Err(source) => Err(GitHubClientError::Request {
                url: url.to_owned(),
                source,
            }),
        }
    }

    fn validate_success_response(
        &mut self,
        url: &str,
        mut response: Response<Body>,
    ) -> Result<Response<Body>, GitHubClientError> {
        self.update_rate_limit(response.headers());

        if response.status().is_success() {
            Ok(response)
        } else {
            let body = response.body_mut().read_to_string().unwrap_or_default();
            Err(GitHubClientError::UnexpectedStatus {
                url: url.to_owned(),
                status: response.status().as_u16(),
                body,
            })
        }
    }

    fn call_once(&self, url: &str, bearer: &str) -> Result<Response<Body>, UreqError> {
        self.agent
            .get(url)
            .header("Accept", "application/vnd.github+json")
            .header("Authorization", bearer)
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .header("User-Agent", USER_AGENT)
            .call()
    }

    fn call_patch_once<B>(
        &self,
        url: &str,
        bearer: &str,
        body: &B,
    ) -> Result<Response<Body>, UreqError>
    where
        B: Serialize,
    {
        self.agent
            .patch(url)
            .header("Accept", "application/vnd.github+json")
            .header("Authorization", bearer)
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .header("User-Agent", USER_AGENT)
            .send_json(body)
    }

    fn call_post_once<B>(
        &self,
        url: &str,
        bearer: &str,
        body: &B,
    ) -> Result<Response<Body>, UreqError>
    where
        B: Serialize,
    {
        self.agent
            .post(url)
            .header("Accept", "application/vnd.github+json")
            .header("Authorization", bearer)
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .header("User-Agent", USER_AGENT)
            .send_json(body)
    }

    fn call_put_once<B>(
        &self,
        url: &str,
        bearer: &str,
        body: &B,
    ) -> Result<Response<Body>, UreqError>
    where
        B: Serialize,
    {
        self.agent
            .put(url)
            .header("Accept", "application/vnd.github+json")
            .header("Authorization", bearer)
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .header("User-Agent", USER_AGENT)
            .send_json(body)
    }

    fn call_delete_once(&self, url: &str, bearer: &str) -> Result<Response<Body>, UreqError> {
        self.agent
            .delete(url)
            .header("Accept", "application/vnd.github+json")
            .header("Authorization", bearer)
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .header("User-Agent", USER_AGENT)
            .call()
    }

    fn sleep_for_rate_limit_if_needed(&self) {
        if let Some(delay) = self.rate_limit.sleep_duration() {
            thread::sleep(delay);
        }
    }

    fn update_rate_limit(&mut self, headers: &HeaderMap) {
        let remaining = headers
            .get("x-ratelimit-remaining")
            .and_then(|value| value.to_str().ok());
        let reset = headers
            .get("x-ratelimit-reset")
            .and_then(|value| value.to_str().ok());

        if let Some(parsed) = parse_rate_limit_headers(remaining, reset) {
            self.rate_limit.record(parsed);
        }
    }
}

#[derive(Debug)]
pub enum GitHubClientError {
    Request {
        url: String,
        source: UreqError,
    },
    UnexpectedStatus {
        url: String,
        status: u16,
        body: String,
    },
    UnexpectedContentsShape {
        url: String,
        expected: &'static str,
    },
    Auth {
        source: AppAuthError,
    },
}

impl fmt::Display for GitHubClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Request { url, source } => write!(f, "request to {url} failed: {source}"),
            Self::UnexpectedStatus { url, status, body } => {
                if body.is_empty() {
                    write!(f, "request to {url} returned unexpected status {status}")
                } else {
                    write!(
                        f,
                        "request to {url} returned unexpected status {status}: {body}"
                    )
                }
            }
            Self::UnexpectedContentsShape { url, expected } => {
                write!(
                    f,
                    "request to {url} returned contents that were not a {expected}"
                )
            }
            Self::Auth { source } => write!(f, "GitHub authentication failed: {source}"),
        }
    }
}

impl std::error::Error for GitHubClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Request { source, .. } => Some(source),
            Self::Auth { source } => Some(source),
            Self::UnexpectedStatus { .. } | Self::UnexpectedContentsShape { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct RateLimitState {
    remaining: Option<u32>,
    reset_epoch_seconds: Option<u64>,
}

impl RateLimitState {
    fn record(&mut self, snapshot: RateLimitSnapshot) {
        self.remaining = Some(snapshot.remaining);
        self.reset_epoch_seconds = Some(snapshot.reset_epoch_seconds);
    }

    fn sleep_duration(&self) -> Option<Duration> {
        let remaining = self.remaining?;
        if remaining > RATE_LIMIT_BUFFER {
            return None;
        }

        let reset_epoch_seconds = self.reset_epoch_seconds?;
        let now = unix_time_now();

        if reset_epoch_seconds <= now {
            return None;
        }

        Some(Duration::from_secs(
            reset_epoch_seconds.saturating_sub(now).saturating_add(1),
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RateLimitSnapshot {
    remaining: u32,
    reset_epoch_seconds: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetryTrigger {
    Network,
    Status(u16),
}

fn parse_rate_limit_headers(
    remaining: Option<&str>,
    reset: Option<&str>,
) -> Option<RateLimitSnapshot> {
    let remaining = remaining?.trim().parse().ok()?;
    let reset_epoch_seconds = reset?.trim().parse().ok()?;

    Some(RateLimitSnapshot {
        remaining,
        reset_epoch_seconds,
    })
}

fn parse_next_link(link_header: &str) -> Option<String> {
    for part in link_header.split(',') {
        let mut segments = part.trim().split(';');
        let url = segments
            .next()
            .map(str::trim)
            .and_then(|value| value.strip_prefix('<'))
            .and_then(|value| value.strip_suffix('>'))?;

        let mut is_next = false;

        for segment in segments {
            let (name, value) = match segment.trim().split_once('=') {
                Some(pair) => pair,
                None => continue,
            };

            if name.trim() != "rel" {
                continue;
            }

            let relations = value.trim().trim_matches('"');
            is_next = relations
                .split_whitespace()
                .any(|relation| relation == "next");
        }

        if is_next {
            return Some(url.to_owned());
        }
    }

    None
}

fn retry_delay(retries_so_far: u32, trigger: RetryTrigger) -> Option<Duration> {
    if retries_so_far >= MAX_RETRIES {
        return None;
    }

    let should_retry = match trigger {
        RetryTrigger::Network => true,
        RetryTrigger::Status(status) => (500..=599).contains(&status),
    };

    if !should_retry {
        return None;
    }

    Some(Duration::from_millis(
        INITIAL_RETRY_BACKOFF_MS * (1_u64 << retries_so_far),
    ))
}

fn is_retryable_transport_error(error: &UreqError) -> bool {
    matches!(
        error,
        UreqError::Io(_)
            | UreqError::Timeout(_)
            | UreqError::HostNotFound
            | UreqError::ConnectionFailed
            | UreqError::Protocol(_)
    )
}

fn unix_time_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn contents_url(
    base_url: &str,
    repo: &RepoRef,
    path: &RepoPath,
    reference: Option<&str>,
) -> String {
    let base = format!("{base_url}/repos/{repo}/contents");
    let mut url = if path.is_root() {
        base
    } else {
        format!("{base}/{}", path.to_api_path())
    };

    if let Some(reference) = reference {
        url.push_str("?ref=");
        url.push_str(&percent_encode_query_value(reference));
    }

    url
}

fn percent_encode_path_segment(segment: &str) -> String {
    let mut encoded = String::with_capacity(segment.len());

    for byte in segment.bytes() {
        if is_path_segment_byte_unreserved(byte) {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            encoded.push_str(&format!("{byte:02X}"));
        }
    }

    encoded
}

fn percent_encode_query_value(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());

    for byte in value.bytes() {
        if matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            encoded.push_str(&format!("{byte:02X}"));
        }
    }

    encoded
}

fn percent_encode_path(path: &str) -> String {
    path.split('/')
        .map(percent_encode_path_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn is_path_segment_byte_unreserved(byte: u8) -> bool {
    matches!(
        byte,
        b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'.'
            | b'_'
            | b'~'
            | b'!'
            | b'$'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'*'
            | b'+'
            | b','
            | b';'
            | b'='
            | b':'
            | b'@'
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::RepoRef;
    use proptest::prelude::*;

    fn url_path() -> impl Strategy<Value = String> {
        "[A-Za-z0-9._~/-]{1,40}"
    }

    proptest! {
        #[test]
        fn parses_next_link_for_generated_urls(path in url_path()) {
            let url = format!("https://example.com/{path}");
            let header = format!("<{url}>; rel=\"next\"");

            prop_assert_eq!(parse_next_link(&header), Some(url));
        }

        #[test]
        fn parses_rate_limit_headers_for_generated_values(remaining in any::<u32>(), reset in any::<u64>()) {
            let parsed = parse_rate_limit_headers(
                Some(&remaining.to_string()),
                Some(&reset.to_string()),
            );

            prop_assert_eq!(
                parsed,
                Some(RateLimitSnapshot {
                    remaining,
                    reset_epoch_seconds: reset,
                })
            );
        }
    }

    #[test]
    fn ignores_link_header_without_next_relation() {
        let header =
            "<https://example.com/prev>; rel=\"prev\", <https://example.com/last>; rel=\"last\"";

        assert_eq!(parse_next_link(header), None);
    }

    #[test]
    fn parses_next_link_when_rel_contains_multiple_values() {
        let header = "<https://example.com/prev>; rel=\"prev\", <https://example.com/next>; rel=\"prev next\"";

        assert_eq!(
            parse_next_link(header),
            Some("https://example.com/next".to_owned())
        );
    }

    #[test]
    fn retries_network_failures_up_to_the_bound() {
        assert_eq!(
            retry_delay(0, RetryTrigger::Network),
            Some(Duration::from_millis(250))
        );
        assert_eq!(
            retry_delay(1, RetryTrigger::Network),
            Some(Duration::from_millis(500))
        );
        assert_eq!(
            retry_delay(2, RetryTrigger::Network),
            Some(Duration::from_millis(1000))
        );
        assert_eq!(retry_delay(3, RetryTrigger::Network), None);
    }

    #[test]
    fn retries_only_server_errors() {
        assert_eq!(
            retry_delay(0, RetryTrigger::Status(500)),
            Some(Duration::from_millis(250))
        );
        assert_eq!(
            retry_delay(0, RetryTrigger::Status(503)),
            Some(Duration::from_millis(250))
        );
        assert_eq!(retry_delay(0, RetryTrigger::Status(404)), None);
        assert_eq!(retry_delay(0, RetryTrigger::Status(429)), None);
    }

    #[test]
    fn patch_requests_do_not_retry_server_errors() {
        let server = TestServer::spawn(vec![ExpectedRequest::new(
            "PATCH",
            "/repos/owner/repo",
            500,
            "{}",
        )]);
        let mut client = GitHubClient::with_base_url(GitHubToken::new("token"), server.base_url());

        let error = client
            .update_repository(
                &RepoRef::new("owner", "repo"),
                &RepositoryUpdate {
                    allow_auto_merge: Some(true),
                    ..RepositoryUpdate::default()
                },
            )
            .unwrap_err();

        assert_unexpected_status(error, 500);
    }

    #[test]
    fn post_requests_do_not_retry_server_errors() {
        let server = TestServer::spawn(vec![ExpectedRequest::new(
            "POST",
            "/repos/owner/repo/git/refs",
            500,
            "{}",
        )]);
        let mut client = GitHubClient::with_base_url(GitHubToken::new("token"), server.base_url());

        let error = client
            .create_git_reference(
                &RepoRef::new("owner", "repo"),
                &CreateGitReference {
                    reference: "refs/heads/topic".to_owned(),
                    sha: "abc123".to_owned(),
                },
            )
            .unwrap_err();

        assert_unexpected_status(error, 500);
    }

    #[test]
    fn put_requests_do_not_retry_server_errors() {
        let server = TestServer::spawn(vec![ExpectedRequest::new(
            "PUT",
            "/repos/owner/repo/contents/.github/workflows/ci.yml",
            500,
            "{}",
        )]);
        let mut client = GitHubClient::with_base_url(GitHubToken::new("token"), server.base_url());

        let error = client
            .update_file_contents(
                &RepoRef::new("owner", "repo"),
                &NonRootRepoPath::new(".github/workflows/ci.yml").unwrap(),
                &UpdateRepositoryFile {
                    message: "Pin actions".to_owned(),
                    content: "Y29udGVudA==".to_owned(),
                    sha: Some("blobsha".to_owned()),
                    branch: "topic".to_owned(),
                },
            )
            .unwrap_err();

        assert_unexpected_status(error, 500);
    }

    #[test]
    fn get_branch_protection_returns_none_for_404() {
        let server = TestServer::spawn(vec![ExpectedRequest::new(
            "GET",
            "/repos/owner/repo/branches/main/protection",
            404,
            r#"{"message":"Branch not protected"}"#,
        )]);
        let mut client = GitHubClient::with_base_url(GitHubToken::new("token"), server.base_url());

        let protection = client
            .get_branch_protection(&RepoRef::new("owner", "repo"), &BranchName::new("main"))
            .unwrap();

        assert_eq!(protection, None);
    }

    #[test]
    fn get_branch_protection_returns_some_for_200() {
        let server = TestServer::spawn(vec![ExpectedRequest::new(
            "GET",
            "/repos/owner/repo/branches/main/protection",
            200,
            r#"{"url":"https://api.github.com/repos/owner/repo/branches/main/protection","required_linear_history":{"enabled":true}}"#,
        )]);
        let mut client = GitHubClient::with_base_url(GitHubToken::new("token"), server.base_url());

        let protection = client
            .get_branch_protection(&RepoRef::new("owner", "repo"), &BranchName::new("main"))
            .unwrap()
            .expect("200 response should yield Some");

        assert_eq!(
            protection.required_linear_history,
            Some(crate::github::types::LegacyEnabledFlag { enabled: true })
        );
        assert!(protection.required_status_checks.is_none());
    }

    #[test]
    fn get_fork_pr_approval_permission_returns_unknown_for_404() {
        let server = TestServer::spawn(vec![ExpectedRequest::new(
            "GET",
            "/repos/owner/repo/actions/permissions/fork-pr-contributor-approval",
            404,
            r#"{"message":"Not Found"}"#,
        )]);
        let mut client = GitHubClient::with_base_url(GitHubToken::new("token"), server.base_url());

        let policy = client
            .get_fork_pr_approval_permission(&RepoRef::new("owner", "repo"))
            .unwrap();

        // A 404 means "not readable", never "policy unset": it must be Unknown so
        // the rule layer errors instead of reporting a spurious non-compliance.
        assert_eq!(policy, Gathered::Unknown);
    }

    #[test]
    fn get_fork_pr_approval_permission_returns_present_for_200() {
        let server = TestServer::spawn(vec![ExpectedRequest::new(
            "GET",
            "/repos/owner/repo/actions/permissions/fork-pr-contributor-approval",
            200,
            r#"{"approval_policy":"all_external_contributors"}"#,
        )]);
        let mut client = GitHubClient::with_base_url(GitHubToken::new("token"), server.base_url());

        let policy = client
            .get_fork_pr_approval_permission(&RepoRef::new("owner", "repo"))
            .unwrap();

        assert_eq!(
            policy,
            Gathered::Present(ForkPrApprovalPolicy::AllExternalContributors)
        );
    }

    #[test]
    #[ignore = "requires GITHUB_TOKEN and GITHUB_FORK_PR_UNREADABLE_REPO"]
    fn fork_pr_approval_permission_is_unknown_for_unreadable_repo() {
        // Confirms the live contract the fix relies on — 404 -> Unknown, never
        // Absent and never an abort. Deliberately not hardcoded to a third party's
        // repo: point GITHUB_FORK_PR_UNREADABLE_REPO at a repo *you* choose whose
        // fork-PR policy your token cannot read (e.g. one of your own repos via a
        // deliberately under-scoped token). If this returns `Err` (a non-404 such
        // as 403), the mapping in `get_fork_pr_approval_permission` must cover it.
        let token = GitHubToken::from_env("GITHUB_TOKEN").expect("GITHUB_TOKEN must be set");
        let spec = std::env::var("GITHUB_FORK_PR_UNREADABLE_REPO").expect(
            "set GITHUB_FORK_PR_UNREADABLE_REPO=owner/name to a repo whose fork-PR policy \
             your token cannot read",
        );
        let (owner, name) = spec
            .split_once('/')
            .expect("GITHUB_FORK_PR_UNREADABLE_REPO must be owner/name");
        let mut client = GitHubClient::new(token);

        let policy = client
            .get_fork_pr_approval_permission(&RepoRef::new(owner, name))
            .unwrap();

        assert_eq!(policy, Gathered::Unknown);
    }

    #[test]
    fn get_workflow_permissions_parses_payload() {
        let server = TestServer::spawn(vec![ExpectedRequest::new(
            "GET",
            "/repos/owner/repo/actions/permissions/workflow",
            200,
            r#"{"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}"#,
        )]);
        let mut client = GitHubClient::with_base_url(GitHubToken::new("token"), server.base_url());

        let permissions = client
            .get_workflow_permissions(&RepoRef::new("owner", "repo"))
            .unwrap();

        assert_eq!(
            permissions,
            WorkflowPermissions {
                default_workflow_permissions:
                    crate::github::types::DefaultWorkflowPermissions::Read,
                can_approve_pull_request_reviews: false,
            }
        );
    }

    #[test]
    fn get_branch_protection_percent_encodes_branch_name() {
        let server = TestServer::spawn(vec![ExpectedRequest::new(
            "GET",
            "/repos/owner/repo/branches/release%2Fv1/protection",
            404,
            "{}",
        )]);
        let mut client = GitHubClient::with_base_url(GitHubToken::new("token"), server.base_url());

        let protection = client
            .get_branch_protection(
                &RepoRef::new("owner", "repo"),
                &BranchName::new("release/v1"),
            )
            .unwrap();

        assert_eq!(protection, None);
    }

    #[test]
    fn repo_path_percent_encodes_reserved_characters() {
        let path = RepoPath::new("/dir name/workflow#1?.yml/").unwrap();

        assert_eq!(path.to_api_path(), "dir%20name/workflow%231%3F.yml");
    }

    #[test]
    fn non_root_repo_path_rejects_root() {
        assert_eq!(
            NonRootRepoPath::new("/").unwrap_err(),
            RepoPathError::RootPathNotAllowed
        );
    }

    #[test]
    fn contents_url_encodes_each_path_segment() {
        let repo = RepoRef::new("owner", "repo");
        let path = RepoPath::new("dir name/file#1?.txt").unwrap();

        assert_eq!(
            contents_url(GITHUB_API_BASE_URL, &repo, &path, None),
            "https://api.github.com/repos/owner/repo/contents/dir%20name/file%231%3F.txt"
        );
    }

    #[test]
    fn percent_encode_path_preserves_path_separators() {
        assert_eq!(
            percent_encode_path("heads/github-infra/pin workflow"),
            "heads/github-infra/pin%20workflow"
        );
    }

    #[test]
    fn contents_url_appends_encoded_ref_query_parameter() {
        let repo = RepoRef::new("owner", "repo");
        let path = RepoPath::new(".github/workflows/ci.yml").unwrap();

        assert_eq!(
            contents_url(GITHUB_API_BASE_URL, &repo, &path, Some("release/v1&beta")),
            "https://api.github.com/repos/owner/repo/contents/.github/workflows/ci.yml?ref=release%2Fv1%26beta"
        );
    }

    #[test]
    fn percent_encodes_slashes_in_branch_names() {
        assert_eq!(percent_encode_path_segment("release/v1"), "release%2Fv1");
    }

    #[test]
    fn percent_encode_leaves_unreserved_characters_intact() {
        assert_eq!(percent_encode_path_segment("main"), "main");
        assert_eq!(
            percent_encode_path_segment("my-branch_2.0~rc1"),
            "my-branch_2.0~rc1"
        );
    }

    #[test]
    fn token_debug_is_redacted() {
        let token = GitHubToken::new("ghp_secret_token");

        assert_eq!(format!("{token:?}"), "GitHubToken([REDACTED])");
    }

    #[test]
    fn client_debug_redacts_token() {
        let client = GitHubClient::new(GitHubToken::new("ghp_secret_token"));
        let debug = format!("{client:?}");

        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("ghp_secret_token"));
    }

    #[test]
    #[ignore = "requires GITHUB_TOKEN + network access and GITHUB_PUBLIC_REPO"]
    fn fetches_public_repo_metadata() {
        // Not hardcoded to a third party's repo: point GITHUB_PUBLIC_REPO at any
        // public repo you choose (e.g. one of your own) whose metadata your token
        // can read.
        let token = GitHubToken::from_env("GITHUB_TOKEN").expect("GITHUB_TOKEN must be set");
        let spec = std::env::var("GITHUB_PUBLIC_REPO")
            .expect("set GITHUB_PUBLIC_REPO=owner/name to a public repo you can read");
        let (owner, name) = spec
            .split_once('/')
            .expect("GITHUB_PUBLIC_REPO must be owner/name");
        let mut client = GitHubClient::new(token);
        let repo = client.get_repo(&RepoRef::new(owner, name)).unwrap();

        assert!(!repo.default_branch.to_string().is_empty());
    }

    #[test]
    fn redirect_responses_are_surfaced_as_errors_not_followed() {
        // GitHub 301s `/repos/{owner}/{repo}` after a rename. ureq's defaults
        // would follow the redirect (stripping Authorization), silently turning a
        // mutation into an anonymous request and poisoning rate-limit state. We
        // must surface the 3xx as a hard error instead. The redirect target is an
        // unroutable port, so a client that *did* follow would produce a transport
        // error rather than `UnexpectedStatus { status: 301 }`.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_request(&mut stream);
            let response = "HTTP/1.1 301 Moved Permanently\r\n\
                 Location: http://127.0.0.1:1/moved\r\n\
                 Content-Length: 0\r\nConnection: close\r\n\r\n";
            stream.write_all(response.as_bytes()).unwrap();
        });

        let mut client =
            GitHubClient::with_base_url(GitHubToken::new("token"), format!("http://{address}"));
        let error = client.get_repo(&RepoRef::new("owner", "repo")).unwrap_err();
        handle.join().unwrap();

        assert_unexpected_status(error, 301);
    }

    #[test]
    fn find_open_pull_request_filters_by_head_and_base() {
        let server = TestServer::spawn(vec![ExpectedRequest::new(
            "GET",
            "/repos/owner/repo/pulls?state=open&head=owner%3Agithub-infra%2Fadd-envrc&base=main",
            200,
            r#"[{"number":7,"html_url":"https://example.test/pr/7"}]"#,
        )]);
        let mut client = GitHubClient::with_base_url(GitHubToken::new("token"), server.base_url());

        let pr = client
            .find_open_pull_request(
                &RepoRef::new("owner", "repo"),
                "github-infra/add-envrc",
                Some("main"),
            )
            .unwrap()
            .expect("expected a pull request");
        assert_eq!(pr.number, 7);
    }

    #[test]
    fn find_open_pull_request_omits_base_when_none() {
        let server = TestServer::spawn(vec![ExpectedRequest::new(
            "GET",
            "/repos/owner/repo/pulls?state=open&head=owner%3Agithub-infra%2Fadd-envrc",
            200,
            "[]",
        )]);
        let mut client = GitHubClient::with_base_url(GitHubToken::new("token"), server.base_url());

        let pr = client
            .find_open_pull_request(
                &RepoRef::new("owner", "repo"),
                "github-infra/add-envrc",
                None,
            )
            .unwrap();
        assert!(pr.is_none());
    }

    fn assert_unexpected_status(error: GitHubClientError, expected_status: u16) {
        match error {
            GitHubClientError::UnexpectedStatus { status, .. } => {
                assert_eq!(status, expected_status);
            }
            other => panic!("expected unexpected status error, got {other:?}"),
        }
    }

    struct ExpectedRequest {
        method: &'static str,
        path: &'static str,
        status_code: u16,
        response_body: &'static str,
    }

    impl ExpectedRequest {
        fn new(
            method: &'static str,
            path: &'static str,
            status_code: u16,
            response_body: &'static str,
        ) -> Self {
            Self {
                method,
                path,
                status_code,
                response_body,
            }
        }
    }

    struct TestServer {
        base_url: String,
        handle: Option<JoinHandle<()>>,
    }

    impl TestServer {
        fn spawn(expectations: Vec<ExpectedRequest>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let handle = thread::spawn(move || {
                for expected in expectations {
                    let (mut stream, _) = listener.accept().unwrap();
                    let request = read_request(&mut stream);
                    assert_eq!(request.method, expected.method);
                    assert_eq!(request.path, expected.path);

                    let response = format!(
                        "HTTP/1.1 {} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        expected.status_code,
                        expected.response_body.len(),
                        expected.response_body
                    );
                    stream.write_all(response.as_bytes()).unwrap();
                }
            });

            Self {
                base_url: format!("http://{address}"),
                handle: Some(handle),
            }
        }

        fn base_url(&self) -> String {
            self.base_url.clone()
        }
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            if let Some(handle) = self.handle.take() {
                handle.join().unwrap();
            }
        }
    }

    struct RecordedRequest {
        method: String,
        path: String,
    }

    fn read_request(stream: &mut impl Read) -> RecordedRequest {
        let mut buffer = Vec::new();
        let mut byte = [0_u8; 1];
        while !buffer.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).unwrap();
            buffer.push(byte[0]);
        }

        let header_text = String::from_utf8(buffer).unwrap();
        let mut lines = header_text.split("\r\n");
        let request_line = lines.next().unwrap();
        let mut request_parts = request_line.split_whitespace();

        RecordedRequest {
            method: request_parts.next().unwrap().to_owned(),
            path: request_parts.next().unwrap().to_owned(),
        }
    }
}
