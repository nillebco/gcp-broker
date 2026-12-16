# gcp-broker

A host-side MCP broker that gives a sandboxed coding agent **focused Google Cloud operations**
without ever handing it a token. The box asks the broker to describe a Cloud Run service, read
logs, plan Terraform or deploy an allow-listed image. The broker runs the command on the host
as the right Google identity and returns the result. Writes need a human click on the host.

It follows the shape of an earlier Azure / Azure DevOps broker: loopback Streamable HTTP, a
per-session bearer token, a policy proposed by the repo and approved on the host, fail-closed
writes and an audit log, with tools chosen from what agents actually ran.
See [docs/analysis.md](docs/analysis.md).

## Why

Injecting `gcloud auth print-access-token` into a box gives it everything your account can do
for an hour. Mounting an `authorized_user` credentials file gives it a refresh token it can
keep. With the broker, the box holds nothing, and:

- **Several identities side by side.** Each *tenant* has its own gcloud config directory
  (`~/.config/gcloud-acme`, `~/.config/gcloud-globex`), so brokers for two identities run at the
  same time and neither depends on which account the host's gcloud has active.
- **Writes are narrow.** A deploy names a service and an image, both on the repo's allow-list.
  The agent cannot change env vars, IAM or anything else through it.
- **Terraform runs from committed code**, in a private workspace, with providers limited to
  allowed registry namespaces and `local-exec` / `external` refused (see below).

## Install

```sh
uv tool install git+https://github.com/nillebco/gcp-broker
mkdir -p ~/.config/gcp-broker/tenants
cp examples/tenants/acme.yaml ~/.config/gcp-broker/tenants/     # edit account / projects
gcp-broker login  --tenant acme    # once: signs in inside ~/.config/gcloud-acme only
gcp-broker status --tenant acme
```

## Use

```sh
# in the repo, once and whenever broker.yaml changes on origin/main
gcp-broker policy approve --repo .

# what a launcher does per session (see examples/varda/vgcp)
GCP_BROKER_BEARER_TOKEN=$(python3 -c 'import secrets;print(secrets.token_urlsafe(32))') \
  gcp-broker serve --tenant acme --repo . --port 8775

# a dev session: no Google Cloud, only git fetch/pull/push with the host's credentials
GCP_BROKER_BEARER_TOKEN=… gcp-broker serve --git-only --repo . --port 8776
```

The agent connects to `http://<host>:8775/mcp` with `Authorization: Bearer <token>`:
`host.microsandbox.internal` from an msb microVM, `host.docker.internal` from docker.

## Tools

| Tool | Kind | What it does |
|---|---|---|
| `gcp_query(command)` | read | Allow-listed gcloud `list`/`describe` (Cloud Run, Build, Artifact Registry, Secret Manager metadata, Scheduler, Functions, Workflows, IAM SAs and workload identity, projects, services, storage, logging sinks, Pub/Sub, Compute, SQL). JSON out; `--account`, `--project`, impersonation and format flags are the broker's. |
| `gcp_logs_read(filter, freshness, limit)` | read | `gcloud logging read` |
| `gcp_rest_get(url)` | read | GET on `https://*.googleapis.com`, projects pinned to the tenant. Never Secret Manager, IAM Credentials, STS or OAuth2; no `alt=media` unless the policy allows it |
| `bq_query(sql)` | read | One `SELECT` / `WITH`, capped by `max_bytes_billed` (default 1 GB) |
| `tf_plan(directory, ref)` | read | Plans committed code at `ref`; returns a `plan_id` |
| `tf_show(plan_id)`, `tf_output(plan_id)` | read | The plan; the outputs, sensitive ones masked |
| `tf_apply(plan_id)` | write | Applies that saved plan, once, after approval |
| `gcp_build_submit(source_dir, image, config?)` | write | Cloud Build from a folder in the repo to an allow-listed image (`--tag`, or an allow-listed config) |
| `gcp_run_deploy(service, image)` | write | Points an allow-listed Cloud Run service at an allow-listed image |
| `gcp_run_job(job, action, image?, args?)` | write | `execute` or `update_image` on an allow-listed job |
| `gcp_function_call(name, data)` | write | Calls an allow-listed Cloud Function |
| `gcp_workflow_run(name, data)` | write | Runs an allow-listed Workflow |
| `gcp_secret_create(name)` | write | Creates an **empty** secret; a human adds the value |
| `gcp_secret_grant_accessor(name, member)` | write | `secretAccessor` for an allow-listed SA on an allow-listed secret |
| `gcp_github_deployer(github_repo, account_id, roles, act_as?)` | write | Keyless CI/CD identity for one GitHub repo: Workload Identity Federation pool + OIDC provider admitting only that repo, a service account with allow-listed `roles` and `act_as`, and the impersonation binding. Idempotent; never rewrites an existing provider |
| `gh_variables_list(repo?)` | GitHub | The repo's Actions variables (host `gh`) |
| `gh_variable_set(name, value, repo?)` | GitHub write | An Actions **variable** (never a secret), names allow-listed |
| `gh_branch_protection(branch, required_checks, require_pr, approvals, repo?)` | GitHub write | Protects an allow-listed branch: checks, PRs, no force push or deletion |
| `git_push` on a protected branch | git write | Only branches the repo's approved policy lists in `git_push: {direct: [main]}` (a knowledge repo published without PRs), or the host passes with `serve --allow-push BRANCH`; fast-forward only |
| `git_push_tag(tag, remote, repo?)` | git write | Pushes a tag created locally in the box. Off unless enabled; names allow-listed (`v*`); an existing remote tag is never moved; approved per push |
| `gdrive_pick(query?)` | Drive (office) | `serve --gdrive-token T` only. Opens the Google Picker in the host's browser, pre-searched, and returns what the human selects: their selection is the approval |
| `gdrive_list(name?, since?, limit?)` | Drive (office) | The files picked (or created by gdrive), newest first. gdrive's `drive.file` scope sees nothing else |
| `gdrive_export(file_id)` | Drive (office) | A picked Google Doc as Markdown, capped at 200k characters |
| `gdrive_upload(path, convert?)` | Drive (office) | A NEW file from the repo in the human's My Drive, shared with no one (they move it to its restricted folder). Approved on the host every time; the snapshot approved (name, size, sha256) is what is uploaded. `convert`: gdoc, gsheet or gslide. 50 MB max |
| `sheet_read(range, spreadsheet_id?)` | Sheets (office) | `serve --gdrive-token T` only. Any spreadsheet the human picked (the pick is the approval, as for Docs); `serve --sheet ID` sets the default. Cells as displayed |
| `sheet_append(range, values, spreadsheet_id?)` | Sheets write | Adds rows after the table, placed by Google: concurrent writers never overwrite each other. Approved per call |
| `sheet_write(range, values, expect?, spreadsheet_id?)` | Sheets write | Overwrites cells; refused if they differ from `expect` (checked before and after the approval). Approved per call |
| `gh_pr_list(state)`, `gh_pr_view(number, diff?)` | GitHub | PRs of the session repo: checks, reviews, comments, files, patch |
| `gh_pr_create(head, title, body, base?, draft?)` | GitHub | Opens a PR from a pushed branch (on by default, like `git_push`) |
| `gh_pr_comment(number, body)` | GitHub | Comments on a PR (on by default) |
| `gh_run_view(number, max_chars?)` | GitHub read | A PR's failed checks and the failed-step logs of their GitHub Actions jobs (`gh run view --job --log-failed`): the last `max_chars` characters (default 20k, at most 100k), at most 5 jobs, 2 minutes per call |
| `gh_pr_review(number, event, body)` | GitHub write | approve / request_changes / comment. GitHub refuses approving your own PR, and the broker acts as your account |
| `gh_pr_merge(number, method, delete_branch)` | GitHub write | Merges a mergeable, non-draft PR into an allow-listed base branch; never `--admin` |
| `git_fetch(branch?, remote, repo?)` | git | `git fetch` into `refs/remotes/<remote>/…`. `repo`: a repo nested in the session folder (a folder of repos), found at startup |
| `git_pull()` | git | `git pull --ff-only` of the current branch |
| `git_push(branch, remote, force_with_lease?)` | git | Publishes one branch. Never `main`, `master`, `develop`, `prod(uction)`, `release/*`, `gh-pages` (add more with `protected:`; restrict to `branch_prefixes:`). Force only with an explicit lease |

The git tools run the host's git with the host's credentials (credential helper, ssh agent), so
the box needs none. The repo is writable by the agent, so every call disables hooks and
fsmonitor, refuses a repo whose `.git/config` sets anything that names a command (or a remote on
another host than origin's), and refuses remotes changed since the broker started. They are on
unless the policy says `enabled: false`, and need no approval.

**Host-only, never exposed:** `gcloud auth *`, service-account key creation, project IAM
bindings (except the allow-listed roles of `gcp_github_deployer`), `secrets versions access`, `services enable`, anything not in the lists above.

## Policy

A repo proposes `broker.yaml` at its root ([example](examples/broker.yaml)). The broker never
reads it from the checkout: `gcp-broker policy approve` shows the diff and, after a yes, copies
it to `~/.config/gcp-broker/approved/<repo>.yaml`, outside every sandbox mount. A running broker
picks up a newly approved file on the next call.

- Read tools are on unless `enabled: false`; `allow_list` narrows them (e.g. `tf_plan` directories).
- Write tools are off unless `enabled: true`, always scoped by `allow_list` (and `images`,
  `configs`, `members` where relevant), and each call asks for approval unless `approve: false`.

## Approvals

`GCP_BROKER_APPROVER=web` (the default on macOS and Windows): the first pending call opens an approval page
on `127.0.0.1` in your browser and posts a notification; the page lists every waiting call with
Approve / Refuse and follows new ones by itself. Boxes can reach the host's loopback, so the page
lives under a random key that exists only on the host (handed to `open`, never logged); without
it nothing is shown or decided, and Host/Origin are checked. A call left unanswered for 5 minutes
is refused. `dialog` shows a native osascript dialog instead; `deny` refuses everything
(headless hosts).

## Terraform safety

The repo is writable from the box, so Terraform never runs in it. `tf_plan`:

1. `git archive`s the commit into `~/.local/state/gcp-broker/plans/<id>/`;
2. refuses a directory whose state is local (no remote `backend`): the apply would write a state
   file in the broker's workspace and the repo's copy would go stale;
3. installs providers only from `registry.terraform.io/hashicorp/{google,google-beta,random,archive,null,time}`
   plus the policy's `tf_plan.providers`, into the broker's own plugin cache;
4. refuses `local-exec` provisioners, `external` data sources and the `local` provider, in the
   code and in fetched modules;
5. plans with `GOOGLE_OAUTH_ACCESS_TOKEN` minted for that call.

## Audit

Every call, refused or not, is a line in `~/.local/state/gcp-broker/audit.jsonl`.

## varda

See [docs/varda.md](docs/varda.md): a launcher that starts a broker per session and a sandbox
and agent config that pass its endpoint and token to Claude and Codex in the box.

## Development

```sh
uv sync && uv run pytest
```
