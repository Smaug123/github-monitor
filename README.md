# github-infra

`github-infra` audits one or more GitHub repositories against a fixed set of repository standards.

Today it checks repository settings, branch rulesets, workflow safety, and a small set of required files. It can run either:

- live against the GitHub API, or
- offline from previously saved JSON snapshots

## Quick Start

This repo normally gets its Rust toolchain from the Nix dev shell.

```sh
direnv allow
# or: nix develop
```

Create a config file:

```toml
[[repos]]
owner = "example-org"
name = "service-a"

[[repos]]
owner = "example-org"
name = "service-b"
```

Run against live GitHub data:

```sh
export GITHUB_TOKEN=ghp_your_token_here
cargo run -- --config repos.toml
```

Run against the committed offline fixtures instead:

```sh
cargo run -- --config tests/fixtures/repos.toml --snapshot-load tests/fixtures
```

## What You Need

For live runs, set both `GITHUB_APP_ID` and `GITHUB_APP_PRIVATE_KEY_PATH` to use a GitHub App. Install it on the configured repositories. Keep the PEM file outside the checkout and restrict access to the service account. This CLI needs neither an active webhook nor device flow.

The TOML file selects which repositories to audit. The CLI looks up the installation for each configured repository and requests [installation tokens](https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app) for that repository alone. It caches and renews them separately by repository and permission set. A refused token request fails without retrying with broader permissions.

| Operation | Requested repository permissions |
| --- | --- |
| Audit, including `--snapshot-save` | Administration and Contents read |
| Ruleset details in `--fix`, repository settings and protection changes | Administration write |
| Branch changes and ordinary file edits | Contents write |
| Workflow file edits | Contents and Workflows write |
| Finding or opening a pull request | Pull requests read or write, respectively |

Ordinary audits never request write access. GitHub can [hide ruleset bypass actors](https://docs.github.com/en/rest/repos/rules#get-a-repository-ruleset) without ruleset write access. When that list is missing, RS004 reports unknown as an error (exit code 1) unless a visible bypass already proves failure. Older snapshots can also omit an empty list. An explicit `"bypass_actors": []` records a known empty list. The fixer refuses to replace a ruleset with hidden bypass actors or remove legacy admin enforcement when it cannot verify equivalent protection.

For ST001–ST006, GitHub's REST API can omit merge settings even with Administration read. If any are missing, the CLI makes one [GraphQL repository query](https://docs.github.com/en/graphql/reference/repos#repository) using the same audit permissions. It fills only missing settings and preserves explicit REST values. If the query fails, returns errors or identifies a different repository, unresolved settings remain unknown and their rules report errors. Offline runs use only the saved facts.

Alternatively, set `GITHUB_TOKEN` alone. The CLI uses that token as supplied and cannot narrow its permissions. Use a read-only token for audits. App credentials take precedence.

## CLI Reference

There is no built-in `--help` flag yet. These are the supported arguments:

| Flag | Required | Meaning |
| --- | --- | --- |
| `--config <path>` | yes | TOML file listing repos to audit |
| `--fix` | no | Execute supported repairs and audit again. Requires write access for the affected operations. |
| `--snapshot-load <dir>` | no | Load repo facts from JSON snapshots under `<dir>` instead of calling GitHub |
| `--snapshot-save <dir>` | no | Fetch live repo facts from GitHub and save snapshots under `<dir>` |
| `--format <text\|json\|loki>` | no | Output format. Defaults to `text` |
| `--push-loki <url>` | no | After rendering, POST the Loki push payload to `<url>/loki/api/v1/push` |
| `--loki-job <name>` | no | Override the `job` stream label used for Loki output. Defaults to `github-infra` |

Notes:

- `--snapshot-load` and `--snapshot-save` are mutually exclusive.
- Offline `--snapshot-load` runs require no credentials and cannot be combined with `--fix`.
- `--snapshot-save` still performs a live GitHub audit before writing snapshots.

## Config File Format

The config file is TOML with one `[[repos]]` entry per repository:

```toml
[[repos]]
owner = "example-org"
name = "good-repo"
```

Each repo entry also accepts an optional `visibility` field, used by `ST009` to enforce that the repo's actual public/private status matches the intended one:

```toml
[[repos]]
owner = "example-org"
name = "internal-service"
visibility = "private"
```

`visibility` is `"public"` or `"private"`, and defaults to `"public"` when omitted. Capitalisation or any other string is rejected at parse time.

Set `require_merge_queue = true` on a repository to require a merge queue on its default branch (RS014). Omitting it leaves the choice open. This check is read-only, even under `--fix`.

Queue CI checks follow the active rulesets even when RS014 is omitted. Add `merge_group:` alongside `pull_request:` in CI, or use a separate workflow with the same enforcing job. Regenerate snapshots captured before merge-group support, as the old parser dropped this event.

On queued branches, `--fix` only plans to require the Actions aggregator (RS012) if WF004 verifies it on both events, even when WF004 is disabled in the report. The gate action must be unconditional or use `always()`.

WF004 allows the aggregator to omit the exact job ID `linkcheck` on pull requests and merge groups. This lets a repository report broken links without blocking merges when external sites are down. A repository can still include `linkcheck` in `needs` to require it. The job's display name has no effect on this exception.

WF004 and WF006 recognize simple job restrictions to pushes, manual runs and the main ref. They keep unfamiliar conditions in scope. A main-ref check alone does not exclude `pull_request_target` or a merged PR's `closed` event. WF006 permits the exact `secrets.GITHUB_TOKEN` reference inside ordinary PR and merge-group jobs. It still reports workflow-wide references and those in `pull_request_target` jobs. This check does not verify the token's effective permissions.

The config also accepts an optional `disabled_rules` field listing rule IDs to skip for that repo:

```toml
[[repos]]
owner = "example-org"
name = "example-repo"
disabled_rules = ["NX002"]
```

Disabled rules are excluded from both the audit and `--fix` planning for that repo. Every listed ID must name a real rule (including the per-repo `ST009`); an unknown ID is rejected at startup so a typo can't silently fail to disable a rule.

## Output

### Text Output

The default output is a human-readable report per repository, followed by an overall summary.

Example:

```text
Repository: example-org/good-repo
STATUS  RULE   NAME
PASS    RS001  Rulesets exist
PASS    RS002  CI status check is required
SKIP    NX002  The flake has observable check coverage
        reason: RepoFacts does not yet capture flake outputs; only explicit `nix flake check` workflow steps can prove this rule
Summary: 16 pass, 0 fail, 2 skip, 0 error

Overall: 16 pass, 0 fail, 2 skip, 0 error
```

Status meanings:

- `PASS`: the repository satisfied the rule
- `FAIL`: the repository violated the rule
- `SKIP`: the rule could not be decided from the available facts
- `ERROR`: evaluation failed unexpectedly

Any non-`PASS` result includes a `reason`.

### JSON Output

Use `--format json` for machine-readable output:

```sh
cargo run -- --config repos.toml --format json
```

The top-level JSON value is an array of per-repository reports:

```json
[
  {
    "repo": {
      "owner": "example-org",
      "name": "good-repo"
    },
    "rules": [
      {
        "id": "RS001",
        "name": "Rulesets exist",
        "result": "Pass"
      },
      {
        "id": "NX002",
        "name": "The flake has observable check coverage",
        "result": {
          "Skip": {
            "reason": "RepoFacts does not yet capture flake outputs; only explicit `nix flake check` workflow steps can prove this rule"
          }
        }
      }
    ]
  }
]
```

### Loki Output

Use `--format loki` to emit a Grafana Loki push payload as JSON. Each repo gets one stream labelled `{job="github-infra", repo="<owner>/<name>", run_id="<ns>"}`, with one log line per rule outcome containing `rule_id`, `name`, `status`, and (for non-pass) `reason`.

`run_id` is the run's start time in nanoseconds since the Unix epoch, stringified, and is identical for every stream of a single run. It lives on the stream labels so it can drive Grafana's `label_values` template variable directly:

```logql
label_values({job="github-infra"}, run_id)
```

Panels then constrain their stream selector with `run_id="$run_id"`. The bundled `dashboards/compliance.json` wires this up sorted descending, so the default is the most recent run.

```sh
cargo run -- --config repos.toml --format loki | \
  curl -s -X POST http://localhost:3100/loki/api/v1/push \
       -H 'Content-Type: application/json' --data-binary @-
```

Or push directly:

```sh
cargo run -- --config repos.toml --push-loki http://localhost:3100
```

`--push-loki` is independent of `--format`: you can keep the text report on stdout and still ship results to Loki in one run. A starter Grafana dashboard lives at `dashboards/compliance.json`.

## Exit Codes

- `0`: all evaluated rules passed or were skipped
- `1`: at least one rule failed, at least one rule errored, or the application could not complete a run
- `2`: invalid CLI usage, such as a missing required flag or an unknown argument

## Live Runs And Snapshots

### Live Audit

A normal run fetches facts from GitHub, evaluates rules, and prints a report:

```sh
export GITHUB_TOKEN=ghp_your_token_here
cargo run -- --config repos.toml
```

### Save Snapshots

This mode fetches live GitHub data, writes one JSON snapshot per repository, and evaluates the same run:

```sh
export GITHUB_TOKEN=ghp_your_token_here
cargo run -- --config repos.toml --snapshot-save snapshots
```

Snapshots are written as:

```text
snapshots/<owner>/<repo>.json
```

For example:

```text
snapshots/example-org/service-a.json
```

### Load Snapshots

This mode does not call GitHub. It loads previously saved JSON files and evaluates them locally:

```sh
cargo run -- --config repos.toml --snapshot-load snapshots
```

This is useful for:

- repeatable tests
- offline debugging
- reviewing a known set of repository facts in CI

## Current Rules

The default rule set is currently fixed in code.

| ID | What it checks |
| --- | --- |
| `RS001` | At least one active branch ruleset applies to the default branch |
| `RS002` | An active branch ruleset requires the `ci` status check |
| `RS004` | Organization admins and repository roles cannot bypass active branch rulesets |
| `RS005` | Active branch rulesets require linear history |
| `RS006` | Active branch rulesets prevent force pushes. `--fix` adds `non_fast_forward` to the sole matching ruleset or to the one `RS001` creates. |
| `RS007` | The repo uses rulesets instead of legacy branch protection |
| `RS014` | An active ruleset requires a merge queue on the default branch (opt-in) |
| `WF001` | A workflow runs on default-branch pushes, or, when a queue is active, reports `all-required-checks-complete` on merge groups targeting that branch |
| `WF002` | GitHub Actions and reusable workflow references are pinned to 40-character commit SHAs, and `docker://` actions to sha256 digests |
| `WF003` | `pull_request_target` workflows do not use `actions/checkout` |
| `WF004` | An `all-required-checks-complete` aggregator job reports on every pull request into the default branch and every required merge group, runs `if: always()`, directly needs every other job except `linkcheck`, downstream jobs and jobs restricted to non-review events, and passes `needs-context: ${{ toJSON(needs) }}` to `check-required-lite` |
| `WF005` | No workflow uses the `workflow_run` trigger |
| `WF006` | PR and merge-group jobs do not access custom secrets, dump the secrets context or inherit secrets |
| `NX001` | `flake.nix` exists |
| `NX002` | The flake has observable check coverage |
| `NX003` | Repositories with a root `Cargo.toml` do not use `DeterminateSystems/magic-nix-cache-action` in any job. Other repositories skip this rule. |
| `NX004` | Every PR or merge-group job running `nix build` configures read-only Cachix before the first build, in every language. |
| `NX005` | .NET flakes include SDK 11. Older SDKs may coexist with it. |
| `FL001` | `.envrc` exists |
| `FL002` | `AGENTS.md` exists |
| `FL004` | Projects using Nerdbank.GitVersioning disable cloud variable exports |
| `ST001` | `allow_auto_merge = true` |
| `ST002` | `delete_branch_on_merge = true` |
| `ST003` | `allow_update_branch = true` |
| `ST004` | `allow_merge_commit = false` |
| `ST005` | `allow_rebase_merge = false` |
| `ST006` | `allow_squash_merge = true` |
| `ST009` | Repository visibility matches the `visibility` field in config |
| `ST010` | `default_workflow_permissions = "read"` (GITHUB_TOKEN defaults to read-only) |

### Nerdbank.GitVersioning and parallel builds

FL004 checks for a configuration that can cause concurrent MSBuild nodes to append to
the same `$GITHUB_ENV` file. A build can succeed and still leave the runner unable
to parse that file. The audit checks the configuration without running MSBuild.

For projects that do not need the [cloud variables](https://github.com/dotnet/Nerdbank.GitVersioning/blob/main/docfx/docs/cloudbuild.md),
add `"cloudBuild": { "setVersionVariables": false }` to the applicable `version.json`.
Keep `setAllVariables` false or omitted. A library's version file does not cover sibling
applications or tests. Projects with no version file still export variables by default.

To disable the export for a whole directory tree, put this in `Directory.Build.targets`
(or add the target to its existing `Project` element).

```xml
<Project>
  <Target Name="SetCloudBuildVersionVars" />
</Project>
```

FL004 looks for a literal `PackageReference` in each `.fsproj`, `.csproj` or `.vbproj`
and its nearest `Directory.Build.props`. It recognizes the empty target in the nearest
`Directory.Build.targets` and follows `inherit: true` in ancestor `version.json` files.
It skips repositories without a matching reference. The check assumes standard MSBuild
imports and strict JSON. It does not evaluate conditions or custom imports. Refresh
older snapshots to capture these inputs. This rule is report-only because some
workflows consume the exported variables.

### .NET SDK in Nix flakes

NX005 reads the root `flake.nix` and parses Nix syntax without evaluating the flake.
It looks for SDK selections such as `pkgs.dotnet-sdk_11`, `pkgs.dotnetCorePackages.sdk_11_0`
and `sdk_11_0_1xx` under `dotnetCorePackages`. Comments, string literals and runtime packages do not supply an SDK.
Any matching reference counts, including one in a secondary shell. The rule cannot establish
which SDK a shell selects at runtime or follow imports. A flake without recognizable .NET
package references is skipped. Refresh old snapshots to include flake source.

### Read-only Cachix for review builds

NX004 checks `pull_request`, `pull_request_target` and `merge_group` workflows. Each job that builds with Nix needs its own unconditional reader before its first build. For example, after installing Nix, use these steps for a public cache.

```yaml
- uses: cachix/cachix-action@38b082610b782e7e93e209c35fd730d399dee866 # v17
  with:
    name: smaug123
    skipPush: true
- run: nix build
```

Keep `authToken`, `signingKey` and explicit `cachix push` commands in a separate publishing job restricted to trusted events. Leave `skipAddingSubstituter` unset or false. The same simple push and dispatch guards as WF006 exclude publishing jobs and steps.

The rule recognizes direct commands in workflow `run` blocks, including pipelines and command lists. It skips repositories without a matching build. It cannot inspect external scripts or reusable workflows, evaluate arbitrary shell or Actions expressions, or verify cache hits. Both rules are read-only. Use `disabled_rules` to turn either one off independently.

## Current Limitations

- The rule set is hard-coded. There is no CLI flag for selecting a custom subset of rules, though per-repo `disabled_rules` can turn individual rules off.
- `RS007` may return `SKIP` because the current fact model does not record legacy branch protection state.
- `NX002` may return `SKIP` because the current fact model does not capture full flake outputs.

## Example Offline Run

The repo includes committed fixtures, so you can try the tool without GitHub access:

```sh
cargo run -- --config tests/fixtures/repos.toml --snapshot-load tests/fixtures
```

That example intentionally includes one passing repository and one failing repository, so it should exit with status `1`.
