"""The MCP server: one tenant, one repo, one approved policy per broker process.

Loopback only, Streamable HTTP, a per-session bearer token. Each tool call is checked
against the approved policy (reread when it changes), approved by a human when the tool is
dangerous, run with the tenant's own gcloud config, and written to the audit log.
"""

from __future__ import annotations

import functools
import inspect
import json
import os
import re
import secrets
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

from . import approvals, gcloud, gdrive, git, github, terraform
from .config import GCP_TOOLS, GDRIVE_TOOLS, GH_TOOLS, GIT_TOOLS, SHEET_TOOLS, Policy, PolicyError, Tenant

AUDIT = Path(os.environ.get("GCP_BROKER_STATE", "~/.local/state/gcp-broker")).expanduser() / "audit.jsonl"

INSTRUCTIONS = """\
Google Cloud operations for this repo, run on the host as the tenant's account. You never
hold a token: do not run gcloud, bq or terraform against the cloud in the box; use these tools.
Reads: gcp_query (allow-listed gcloud list/describe), gcp_logs_read, gcp_rest_get, bq_query.
Terraform: commit first, then tf_plan (directory, ref) -> plan_id; tf_show / tf_output; tf_apply(plan_id)
asks the human. Builds and deploys (gcp_build_submit, gcp_run_deploy, gcp_run_job, …) are limited
to the targets in the repo's approved broker policy and each asks the human on the host.
CI/CD setup: gcp_github_deployer creates a keyless deploy identity (Workload Identity Federation)
for one GitHub repo, limited to the roles and accounts the policy lists.
A refusal comes back as {"ok": false, "error": ...}: report it, do not look for a way around it.
"""
GIT_INSTRUCTIONS = """\
git for this repo, run on the host with the host's credentials. The box has none: use git_fetch,
git_pull and git_push instead of `git fetch`, `git pull` and `git push`; commit, branch, merge and
rebase locally as usual. In a folder of repos, pass repo= the nested repo's relative path. git_push publishes one branch, never main/master/release/*.
To ship a change: push a feature branch with git_push, then open the PR yourself with gh_pr_create
(head = that branch). Merges stay with the human: gh_pr_merge, when the policy allows it, waits for
their approval on the host's approval page. A rewritten branch needs force_with_lease.
Tags: create them locally (git tag -a), publish with git_push_tag (allow-listed names, approved).
Pull requests: gh_pr_list, gh_pr_view (checks, reviews, comments), gh_pr_comment; when a check failed,
gh_run_view(number) returns the failed jobs' logs (their last lines). gh_pr_review is also approved per call.
GitHub settings (when the policy allows): gh_variables_list, gh_variable_set (Actions variables, never
secrets), gh_branch_protection.
"""
GDRIVE_INSTRUCTIONS = """\
Google Drive, as the human, limited to the files they pick: gdrive_pick(query) opens the Google
Picker in the human's browser on the host and waits until they select files (tell them first);
gdrive_list(name, since) lists what was picked, newest first; gdrive_export(file_id) returns a Google
Doc as Markdown. Nothing else in their Drive is reachable. Keep exported text out of the repo
unless the human asks to file it. gdrive_upload(path, convert?) puts a NEW file from the repo in the
human's My Drive, shared with no one (they approve it on the host, then move it to its restricted
folder themselves): give them the returned url.
Spreadsheets the human picked (or the host pinned): sheet_read(range, spreadsheet_id?) returns the
cells as displayed; sheet_append(range, values) adds rows (new items: never compute a "first empty
row" yourself); sheet_write(range, values, expect) overwrites cells, refused if they changed since you
read them. Both writes ask the human on the host first. The first pinned spreadsheet is the default;
pass spreadsheet_id for any other. If a read fails as not found, ask the human to gdrive_pick it once.
"""


class Broker:
    def __init__(self, tenant: Optional[Tenant], policy: Policy, repo: Path, drive: Optional[Any] = None,
                 push_branches: Optional[list[str]] = None):
        """`tenant` None: no Google Cloud tools (dev and office sessions). `drive`: a gdrive.Drive
        (office sessions), for the Drive files the human picks."""
        self.tenant, self.policy, self.repo, self.drive = tenant, policy, repo.resolve(), drive
        # Protected branches the host lets this session push (serve --allow-push): fast-forward
        # only, never forced. The repo's approved policy can add its own (git_push.direct).
        self.push_branches = list(push_branches or [])
        self._gits: Optional[dict[str, git.Git]] = None

    def direct_branches(self) -> list[str]:
        """Protected branches git_push may publish, fast-forward only: the host's --allow-push plus
        the approved policy's `git_push: {direct: [...]}` (a knowledge repo published straight to main)."""
        return list(dict.fromkeys(self.push_branches + [str(b) for b in self.policy.rule("git_push").get("direct") or []]))

    @property
    def name(self) -> str:
        return self.tenant.name if self.tenant else ("office" if self.drive else "git")

    def tools(self) -> list[str]:
        offered = (GCP_TOOLS if self.tenant else set()) | GIT_TOOLS | GH_TOOLS | (GDRIVE_TOOLS if self.drive else set())
        if self.drive:
            offered |= SHEET_TOOLS
        return sorted(t for t in offered if self.policy.enabled(t))

    # ------------------------------------------------------------ plumbing

    def _audit(self, tool: str, args: dict[str, Any], outcome: str) -> None:
        AUDIT.parent.mkdir(parents=True, exist_ok=True)
        entry = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "tenant": self.name,
                 "repo": str(self.repo), "tool": tool, "args": args, "outcome": outcome}
        with AUDIT.open("a") as fh:
            fh.write(json.dumps(entry) + "\n")

    def _gate(self, tool: str, details: str) -> None:
        self.policy.reload_if_changed()
        if not self.policy.enabled(tool):
            raise PolicyError(f"{tool} is not enabled by this repo's approved policy")
        if self.policy.needs_approval(tool):
            ok, why = approvals.approve(self.name, tool, details)
            if not ok:
                raise PolicyError(f"{tool}: {why}")

    def _source_dir(self, source_dir: str) -> str:
        path = (self.repo / source_dir).resolve()
        if path != self.repo and self.repo not in path.parents:
            raise PolicyError("source_dir must be inside the repo")
        return str(path)

    # ------------------------------------------------------------ read tools

    def gcp_query(self, command: list[str], project: Optional[str] = None) -> dict:
        """Run an allow-listed read-only gcloud command, e.g. ["run","services","describe","svc","--region=us-central1"]. JSON out."""
        self._gate("gcp_query", " ".join(command))
        return gcloud.query(self.tenant, command, project)

    def gcp_logs_read(self, filter: str, project: Optional[str] = None, freshness: str = "1h", limit: int = 100) -> dict:
        """Cloud Logging entries matching a filter (gcloud logging read), newest first."""
        self._gate("gcp_logs_read", filter)
        return gcloud.logs_read(self.tenant, filter, project, freshness, limit)

    def gcp_rest_get(self, url: str) -> dict:
        """GET a https://*.googleapis.com URL (no Secret Manager payloads, no token endpoints)."""
        self._gate("gcp_rest_get", url)
        return gcloud.rest_get(self.tenant, url, bool(self.policy.rule("gcp_rest_get").get("allow_media")))

    def bq_query(self, sql: str, project: Optional[str] = None, max_rows: int = 1000) -> dict:
        """Run one read-only BigQuery SELECT, capped by the policy's max_bytes_billed (default 1 GB)."""
        self._gate("bq_query", sql)
        cap = int(self.policy.rule("bq_query").get("max_bytes_billed") or 1_000_000_000)
        return gcloud.bq_query(self.tenant, sql, project, max_rows, cap)

    def tf_plan(self, directory: str, ref: str = "HEAD", variables: Optional[dict[str, str]] = None,
                project: Optional[str] = None) -> dict:
        """Plan COMMITTED Terraform in `directory` (relative to the repo) at `ref`, on the host. Returns plan_id."""
        self._gate("tf_plan", directory)
        self.policy.check("tf_plan", directory)
        providers = [str(p) for p in self.policy.rule("tf_plan").get("providers") or []]
        return terraform.plan(self.tenant, self.repo, directory, ref, variables, providers, project)

    def tf_show(self, plan_id: str) -> dict:
        """The human-readable plan for a plan_id from tf_plan."""
        self._gate("tf_show", plan_id)
        return terraform.show(self.tenant, plan_id)

    def tf_output(self, plan_id: str) -> dict:
        """Terraform outputs (sensitive ones masked) for the directory a plan_id was made from."""
        self._gate("tf_output", plan_id)
        return terraform.output(self.tenant, plan_id)

    # ------------------------------------------------------------ write tools

    def tf_apply(self, plan_id: str) -> dict:
        """Apply a saved plan by id. A human approves it on the host first."""
        self.policy.reload_if_changed()
        meta_dir = terraform._plan_dir(plan_id)
        directory = json.loads((meta_dir / "meta.json").read_text())["directory"]
        self.policy.check("tf_apply", directory)
        self._gate("tf_apply", terraform.summary(self.tenant, plan_id))
        return terraform.apply(self.tenant, plan_id)

    def gcp_build_submit(self, source_dir: str, image: str, region: Optional[str] = None,
                         project: Optional[str] = None, config: Optional[str] = None) -> dict:
        """Cloud Build: build `source_dir` (in the repo) into `image` (allow-listed), with --tag or an allow-listed config."""
        self.policy.check("gcp_build_submit", image, "images")
        if config:
            self.policy.check("gcp_build_submit", config, "configs")
        path = self._source_dir(source_dir)
        self._gate("gcp_build_submit", f"build {source_dir}\n-> {image}" + (f"\nconfig {config}" if config else ""))
        return gcloud.build_submit(self.tenant, path, image, region, project, config)

    def gcp_run_deploy(self, service: str, image: str, region: Optional[str] = None, project: Optional[str] = None) -> dict:
        """Point an allow-listed Cloud Run service at a new image (allow-listed). Nothing else about it changes."""
        self.policy.check("gcp_run_deploy", service)
        self.policy.check("gcp_run_deploy", image, "images")
        self._gate("gcp_run_deploy", f"service {service}\nimage {image}")
        return gcloud.run_deploy(self.tenant, service, image, region, project)

    def gcp_run_job(self, job: str, action: str = "execute", image: Optional[str] = None,
                    args: Optional[list[str]] = None, region: Optional[str] = None, project: Optional[str] = None) -> dict:
        """Execute an allow-listed Cloud Run job (optional args), or update its image (action=update_image)."""
        self.policy.check("gcp_run_job", job)
        if image:
            self.policy.check("gcp_run_job", image, "images")
        self._gate("gcp_run_job", f"{action} {job}" + (f"\nimage {image}" if image else "") + (f"\nargs {args}" if args else ""))
        return gcloud.run_job(self.tenant, job, action, image, args, region, project)

    def gcp_function_call(self, name: str, data: str = "{}", region: Optional[str] = None,
                          project: Optional[str] = None) -> dict:
        """Call an allow-listed Cloud Function with a JSON payload."""
        self.policy.check("gcp_function_call", name)
        self._gate("gcp_function_call", f"{name}\n{data[:500]}")
        return gcloud.function_call(self.tenant, name, data, region, project)

    def gcp_workflow_run(self, name: str, data: str = "{}", region: Optional[str] = None,
                         project: Optional[str] = None) -> dict:
        """Run an allow-listed Workflow with a JSON argument and wait for its result."""
        self.policy.check("gcp_workflow_run", name)
        self._gate("gcp_workflow_run", f"{name}\n{data[:500]}")
        return gcloud.workflow_run(self.tenant, name, data, region, project)

    def gcp_secret_create(self, name: str, project: Optional[str] = None) -> dict:
        """Create an EMPTY Secret Manager secret (allow-listed name). A human adds its value."""
        self.policy.check("gcp_secret_create", name)
        self._gate("gcp_secret_create", name)
        return gcloud.secret_create(self.tenant, name, project)

    def gcp_secret_grant_accessor(self, name: str, member: str, project: Optional[str] = None) -> dict:
        """Grant a service account secretAccessor on an allow-listed secret."""
        self.policy.check("gcp_secret_grant_accessor", name)
        self.policy.check("gcp_secret_grant_accessor", member, "members")
        self._gate("gcp_secret_grant_accessor", f"{name}\n-> {member}")
        return gcloud.secret_grant_accessor(self.tenant, name, member, project)

    def gcp_github_deployer(self, github_repo: str, account_id: str, roles: list[str],
                            act_as: Optional[list[str]] = None, pool: str = "github", provider: Optional[str] = None,
                            project: Optional[str] = None) -> dict:
        """Keyless deploy identity for one GitHub repo's Actions (Workload Identity Federation): pool + OIDC
        provider admitting only `github_repo` (owner/repo), service account `account_id` with `roles` on the
        project and serviceAccountUser on each `act_as` (e.g. a function's runtime account). Idempotent.
        Returns workload_identity_provider and service_account: set them as the repo's Actions variables."""
        name = "gcp_github_deployer"
        self.policy.check(name, github_repo)
        self.policy.check(name, account_id, "service_accounts")
        for role in roles:
            self.policy.check(name, role, "roles")
        for sa in act_as or []:
            self.policy.check(name, sa, "act_as")
        provider = provider or re.sub(r"[^a-z0-9-]+", "-", github_repo.split("/")[-1].lower()).strip("-")[:32]
        if len(provider) < 4:
            provider = f"gh-{provider}"[:32]
        self.policy.check(name, pool, "pools") if self.policy.rule(name).get("pools") else None
        self._gate(name, f"GitHub repo {github_repo}\nservice account {account_id}\nroles {', '.join(roles)}\n"
                         f"act as {', '.join(act_as or []) or '-'}\npool {pool} / provider {provider}")
        return gcloud.github_deployer(self.tenant, github_repo, account_id, roles, act_as or [], pool, provider, project)

    # ------------------------------------------------------------ GitHub settings

    def _github_repo(self, repo: Optional[str]) -> str:
        origin = self._repo_git(repo).pinned.get("origin")
        if not origin:
            raise PolicyError(f"{repo or '.'} has no origin remote")
        return github.slug(origin)

    def gh_variables_list(self, repo: Optional[str] = None) -> dict:
        """The GitHub Actions variables of the session repo (or `repo`, a nested repo's relative path)."""
        self._gate("gh_variables_list", repo or ".")
        return github.variables(self._github_repo(repo))

    def gh_variable_set(self, name: str, value: str, repo: Optional[str] = None) -> dict:
        """Create or update a GitHub Actions VARIABLE (not a secret: values are visible) on the session repo
        (or `repo`). Names must be in the policy's allow_list; the human approves each call."""
        self.policy.check("gh_variable_set", name)
        slug = self._github_repo(repo)
        self._gate("gh_variable_set", f"{slug}\n{name} = {value[:300]}")
        return github.variable_set(slug, name, value)

    def gh_branch_protection(self, branch: str, required_checks: Optional[list[str]] = None, require_pr: bool = True,
                             approvals: int = 0, repo: Optional[str] = None) -> dict:
        """Protect `branch` (allow-listed) of the session repo (or `repo`): required status checks (e.g. ["test"]),
        PRs with `approvals` reviews, no force push, no deletion. Admins can still bypass. The human approves."""
        self.policy.check("gh_branch_protection", branch)
        if not 0 <= approvals <= 6:
            raise PolicyError("approvals must be 0..6")
        slug = self._github_repo(repo)
        self._gate("gh_branch_protection", f"{slug} branch {branch}\nchecks {required_checks or []}\n"
                                           f"require PR {require_pr} ({approvals} approvals)")
        return github.branch_protection(slug, branch, required_checks or [], require_pr, approvals)

    def gh_pr_list(self, state: str = "open", limit: int = 30, repo: Optional[str] = None) -> dict:
        """Pull requests of the session repo (or `repo`, a nested repo's relative path). state: open|closed|merged|all."""
        self._gate("gh_pr_list", repo or ".")
        return github.pr_list(self._github_repo(repo), state, limit)

    def gh_pr_view(self, number: int, diff: bool = False, repo: Optional[str] = None) -> dict:
        """One PR: description, checks, reviews, comments, files; `diff` adds the patch."""
        self._gate("gh_pr_view", f"{repo or '.'} #{number}")
        return github.pr_view(self._github_repo(repo), number, diff)

    def gh_pr_create(self, head: str, title: str, body: str = "", base: Optional[str] = None, draft: bool = False,
                     repo: Optional[str] = None) -> dict:
        """Open a PR from `head` (a branch you pushed with git_push) into `base` (default: the repo's default
        branch). Returns its URL."""
        self._gate("gh_pr_create", f"{repo or '.'} {head} -> {base or 'default'}")
        slug = self._github_repo(repo)
        if not base:
            info = github.gh(["repo", "view", slug, "--json", "defaultBranchRef"])
            base = ((info.get("result") or {}).get("defaultBranchRef") or {}).get("name") or "main"
        return github.pr_create(slug, head, base, title, body, draft)

    def gh_run_view(self, number: int, max_chars: int = 20000, repo: Optional[str] = None) -> dict:
        """Why a PR's CI failed: its failed checks and, for GitHub Actions jobs, the log of their failed steps
        (the last `max_chars` characters overall, 1000..100000; at most 5 jobs; within 2 minutes). Read-only."""
        self._gate("gh_run_view", f"{repo or '.'} #{number}")
        return github.run_view(self._github_repo(repo), number, max_chars)

    def gh_pr_comment(self, number: int, body: str, repo: Optional[str] = None) -> dict:
        """Comment on a PR (as the human's GitHub account)."""
        self._gate("gh_pr_comment", f"{repo or '.'} #{number}")
        return github.pr_comment(self._github_repo(repo), number, body)

    def gh_pr_review(self, number: int, event: str, body: str = "", repo: Optional[str] = None) -> dict:
        """Review a PR: event approve | request_changes | comment. GitHub refuses approving your own PR (the
        broker acts as the human's account). The human approves each call."""
        slug = self._github_repo(repo)
        self._gate("gh_pr_review", f"{slug} #{number}: {event}\n{body[:500]}")
        return github.pr_review(slug, number, event, body)

    def gh_pr_merge(self, number: int, method: str = "squash", delete_branch: bool = True,
                    repo: Optional[str] = None) -> dict:
        """Merge a PR (squash | merge | rebase) once GitHub says it is mergeable; only into the base branches the
        policy lists, never bypassing rules. Merging into main may deploy: the human approves each call."""
        slug = self._github_repo(repo)
        pr = github.gh(["pr", "view", str(number), "--repo", slug, "--json", "baseRefName,state,isDraft,mergeable,title,headRefName"])
        info = pr.get("result") or {}
        if not pr["ok"] or not info:
            raise PolicyError(f"no PR #{number} in {slug}")
        self.policy.check("gh_pr_merge", info["baseRefName"])
        if info.get("state") != "OPEN" or info.get("isDraft"):
            raise PolicyError(f"PR #{number} is {info.get('state', '?').lower()}{' (draft)' if info.get('isDraft') else ''}")
        if info.get("mergeable") != "MERGEABLE":
            raise PolicyError(f"PR #{number} is not mergeable ({info.get('mergeable')}): rebase or fix conflicts first")
        self._gate("gh_pr_merge", f"{slug} #{number} {info.get('title', '')}\n{info.get('headRefName')} -> "
                                  f"{info['baseRefName']} ({method})")
        return github.pr_merge(slug, number, method, delete_branch)

    # ------------------------------------------------------------ git tools

    def git_repos(self) -> dict[str, git.Git]:
        """The session repo and the repos nested in it, found (and their remotes pinned) once, at startup.
        Keyed by path relative to the session repo ("." for itself); a repo that fails the safety check is left out."""
        if self._gits is None:
            self._gits, self.git_refused = {}, {}
            candidates = ([self.repo] if (self.repo / ".git").exists() else []) + git.nested_repos(self.repo)
            for path in candidates:
                key = "." if path == self.repo else str(path.relative_to(self.repo))
                try:
                    self._gits[key] = git.Git(path)
                except PolicyError as error:
                    self.git_refused[key] = str(error)
        return self._gits

    def _repo_git(self, repo: Optional[str]) -> git.Git:
        gits = self.git_repos()
        key = (repo or ".").strip("/") or "."
        if key in gits:
            return gits[key]
        if key in self.git_refused:
            raise PolicyError(self.git_refused[key])
        if key == ".":
            raise PolicyError(f"the session folder is not a git repo; pass repo= one of: {', '.join(sorted(gits)) or 'none found'}")
        raise PolicyError(f"{repo!r} is not a git repo the broker found at startup; known: {', '.join(sorted(gits)) or 'none'}")

    def git_fetch(self, branch: Optional[str] = None, remote: str = "origin", repo: Optional[str] = None) -> dict:
        """Use this instead of `git fetch` (the box has no git credentials). Updates refs/remotes/<remote>/*
        (or one branch); no local branch changes. Then rebase or merge locally, e.g. `git rebase origin/main`.
        `repo`: a repo nested in the session folder, as a relative path (e.g. "fieldpulse-etl"); default the folder itself."""
        self._gate("git_fetch", f"{repo or '.'} {remote} {branch or '*'}")
        return self._repo_git(repo).fetch(branch, remote)

    def git_pull(self, repo: Optional[str] = None) -> dict:
        """Use this instead of `git pull`: fast-forward the current branch from its upstream (--ff-only).
        Diverged or dirty: it fails; git_fetch and rebase locally instead. `repo`: as for git_fetch."""
        self._gate("git_pull", repo or ".")
        return self._repo_git(repo).pull()

    def git_push(self, branch: str, remote: str = "origin", force_with_lease: Optional[str] = None,
                 repo: Optional[str] = None) -> dict:
        """Use this instead of `git push`: publish local `branch` to `remote` under the same name.
        Never main/master/develop/release/*. force_with_lease: "refs/heads/<branch>:<expected full commit id>"
        to rewrite a branch you pushed before; no other force. `repo`: as for git_fetch."""
        self._gate("git_push", f"{repo or '.'} {branch}")
        rule = self.policy.rule("git_push")
        prefixes = [str(p) for p in rule.get("branch_prefixes") or []]
        protected = git.PROTECTED + [str(p) for p in rule.get("protected") or []]
        if branch in self.direct_branches():  # allowed by the host or the repo's policy: fast-forward only
            if force_with_lease is not None:
                raise PolicyError(f"{branch!r} is pushed fast-forward only: git_fetch, rebase locally, push again")
            return self._repo_git(repo).push(branch, remote, None, [], [p for p in protected if p != branch])
        return self._repo_git(repo).push(branch, remote, force_with_lease, prefixes, protected)

    def git_push_tag(self, tag: str, remote: str = "origin", repo: Optional[str] = None) -> dict:
        """Push a tag you created locally (`git tag -a v1.2.0 -m "..."`) to `remote`. The name must match the
        policy's allow_list (e.g. "v*"); an existing remote tag is never moved. Tags may trigger releases:
        the human approves each push. `repo`: as for git_fetch."""
        self.policy.check("git_push_tag", tag)
        target = self._repo_git(repo)
        commit = git.run(target.repo, "rev-list", "-n", "1", f"refs/tags/{tag}")["output"].strip()[:12]
        self._gate("git_push_tag", f"{repo or '.'}: tag {tag} -> {remote}\ncommit {commit or '?'}")
        return target.push_tag(tag, remote)

    # ------------------------------------------------------------ wiring

    # ------------------------------------------------------------ Google Drive (office)

    def gdrive_pick(self, query: Optional[str] = None) -> dict:
        """Open the Google Picker in the human's browser on the host, pre-searched for `query` (e.g.
        "Notes by Gemini"), and wait (up to 10 min) until they select files. Tell the human first.
        Picking is permanent: the files stay readable with gdrive_list / gdrive_export."""
        self._gate("gdrive_pick", query or "")
        return self.drive.pick(query)

    def gdrive_list(self, name: Optional[str] = None, since: Optional[str] = None, limit: int = 20) -> dict:
        """The Drive files the human picked (or gdrive created), newest first. `name`: only names
        containing it; `since`: modified on or after YYYY-MM-DD."""
        self._gate("gdrive_list", f"{name or ''} {since or ''}")
        return self.drive.list(name, since, limit)

    def gdrive_export(self, file_id: str) -> dict:
        """A picked Google Doc as Markdown (text capped at 200k characters)."""
        self._gate("gdrive_export", file_id)
        return self.drive.export(file_id)

    def gdrive_upload(self, path: str, convert: Optional[str] = None) -> dict:
        """Upload a file of the repo (`path`, relative to it) to the human's My Drive as a NEW file,
        shared with no one: they move it to the restricted folder it belongs in. `convert`: "gdoc",
        "gsheet" or "gslide" to make it a Google Doc / Sheet / Slides; default the file as is.
        The human approves every upload on the host first. Returns the file's id and url."""
        if convert is not None and convert not in gdrive.CONVERT:
            raise PolicyError(f"convert takes one of {', '.join(gdrive.CONVERT)}")
        source = Path(self._source_dir(path))
        with tempfile.TemporaryDirectory() as tmp:
            snap = self.drive.snapshot(source, tmp)
            self._approve_write("gdrive_upload",
                                f"upload to My Drive (shared with no one)\nfile {source.relative_to(self.repo)}\n"
                                f"size {snap['size']} bytes\nsha256 {snap['sha256']}"
                                + (f"\nconvert to {convert}" if convert else ""))
            return self.drive.upload(snap, convert)

    def sheet_read(self, range: str, spreadsheet_id: Optional[str] = None) -> dict:
        """Read an A1 range of a spreadsheet the human picked (e.g. "Team!A:C", "Tracker!A:O"), as
        displayed. `spreadsheet_id`: default the session's first pinned spreadsheet."""
        sid = self.drive.sheet(spreadsheet_id)
        self.drive.check_range(range)
        self._gate("sheet_read", f"{sid} {range}")
        return self.drive.sheet_read(sid, range)

    def _approve_write(self, tool: str, details: str) -> None:
        """Drive writes: always asked on the host, whatever the policy (an office session has none)."""
        self.policy.reload_if_changed()
        if self.policy.rule(tool).get("enabled", True) is False:
            raise PolicyError(f"{tool} is disabled by this repo's approved policy")
        ok, why = approvals.approve(self.name, tool, details)
        if not ok:
            raise PolicyError(f"{tool}: {why}")

    def _approve_sheet(self, tool: str, sid: str, range: str, rows: list[list]) -> None:
        table = "\n".join(" | ".join("" if v is None else str(v) for v in row) for row in rows)
        self._approve_write(tool, f"spreadsheet {sid}\nrange {range}\n\n{table}")

    def sheet_append(self, range: str, values: list[list], spreadsheet_id: Optional[str] = None) -> dict:
        """Add rows after the last row of a table (e.g. "Tracker!A:N"). Google places them, so two
        people adding rows at once never overwrite each other: use this for new rows, never
        sheet_write on a computed "first empty row". Leave generated cells (IDs) blank if the sheet's
        own script stamps them. The human approves on the host first."""
        sid = self.drive.sheet(spreadsheet_id)
        self.drive.check_range(range)
        rows = self.drive.check_values(values)
        self._approve_sheet("sheet_append", sid, range, rows)
        return self.drive.sheet_append(sid, range, rows)

    def sheet_write(self, range: str, values: list[list], expect: Optional[list[list]] = None,
                    spreadsheet_id: Optional[str] = None) -> dict:
        """Overwrite existing cells (e.g. an item's Status), as if typed; text starting with = + - @
        stays text. `expect`: the cells as you last read them (sheet_read's values for this range);
        if someone changed them since, the write is refused: re-read and retry. The human approves
        every write on the host first."""
        sid = self.drive.sheet(spreadsheet_id)
        self.drive.check_range(range)
        rows = self.drive.check_values(values)
        def unchanged() -> Optional[dict]:
            if expect is None:
                return None
            current = self.drive.sheet_read(sid, range)
            if not current.get("ok"):
                return current
            norm = lambda table: [[("" if v is None else str(v)) for v in row] for row in (table or [])]  # noqa: E731
            if norm(current.get("values")) != norm(expect):
                raise PolicyError(f"{range} changed since you read it (now {current.get('values')}): re-read and retry")
            return None

        failed = unchanged()  # before asking the human, and again after: approval can take minutes
        if failed:
            return failed
        self._approve_sheet("sheet_write", sid, range, rows)
        failed = unchanged()
        if failed:
            return failed
        return self.drive.sheet_write(sid, range, rows)

    def tool(self, name: str):
        """The bound method, wrapped so a refusal or failure is the result, and every call is audited."""
        method = getattr(self, name)

        @functools.wraps(method)
        def call(*args, **kwargs):
            bound = inspect.signature(method).bind(*args, **kwargs)
            try:
                result = method(*args, **kwargs)
                self._audit(name, dict(bound.arguments), "ok" if result.get("ok", True) else "failed")
                return result
            except PolicyError as error:
                self._audit(name, dict(bound.arguments), f"refused: {error}")
                return {"ok": False, "error": str(error)}
            except Exception as error:  # noqa: BLE001 - worded back to the agent
                self._audit(name, dict(bound.arguments), f"error: {error}")
                return {"ok": False, "error": f"{type(error).__name__}: {error}"}

        return call


class _Verifier:
    def __init__(self, token: str):
        self._token = token

    async def verify_token(self, token: str):
        from mcp.server.auth.provider import AccessToken

        if not secrets.compare_digest(token, self._token):
            return None
        return AccessToken(token=token, client_id="gcp-broker-client", scopes=["gcp-broker"])


def session_instructions(broker: Broker) -> str:
    """What the MCP server tells the agent: Google Cloud (tenant sessions), git and GitHub, Drive (office)."""
    return (INSTRUCTIONS + "\n" if broker.tenant else "") + GIT_INSTRUCTIONS + \
        (f"\nThis session may also git_push {', '.join(broker.direct_branches())} directly (fast-forward only: "
         "git_pull or git_fetch + rebase first if it was rejected).\n" if broker.direct_branches() else "") + \
        ("\n" + GDRIVE_INSTRUCTIONS if broker.drive else "")


def serve(broker: Broker, host: str = "127.0.0.1", port: int = 8775) -> None:
    from mcp.server.auth.settings import AuthSettings
    from mcp.server.transport_security import TransportSecuritySettings

    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("gcp-broker binds to loopback only")
    bearer = os.environ.get("GCP_BROKER_BEARER_TOKEN")
    if not bearer:
        raise SystemExit("set GCP_BROKER_BEARER_TOKEN (the launcher mints it; never pass it in argv)")
    url = f"http://{host}:{port}"
    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        # docker boxes dial host.docker.internal, msb microVMs host.microsandbox.internal.
        allowed_hosts=["127.0.0.1:*", "localhost:*", "[::1]:*", "host.docker.internal:*",
                       "host.microsandbox.internal:*"],
    )
    instructions = session_instructions(broker)
    try:  # mcp 2.x
        from mcp.server.mcpserver import MCPServer

        auth = AuthSettings(issuer_url=url, resource_server_url=url, validate_token_resource=False)
        mcp = MCPServer(f"gcp-{broker.name}", instructions=instructions,
                        token_verifier=_Verifier(bearer), auth=auth)
        run_kwargs = {"host": host, "port": port, "transport_security": security}
    except ImportError:  # mcp 1.x
        from mcp.server.fastmcp import FastMCP

        auth = AuthSettings(issuer_url=url, resource_server_url=url)
        mcp = FastMCP(f"gcp-{broker.name}", instructions=instructions, host=host, port=port,
                      token_verifier=_Verifier(bearer), auth=auth, transport_security=security)
        run_kwargs = {}

    listed = broker.tools()
    for name in listed:
        mcp.tool()(broker.tool(name))
    who = f"as {broker.tenant.account}" if broker.tenant else ("git + picked Drive files" if broker.drive else "git only")
    print(f"gcp-broker [{broker.name}] {who} on {url}/mcp, repo {broker.repo}", flush=True)
    print(f"tools: {', '.join(listed)}", flush=True)
    mcp.run(transport="streamable-http", **run_kwargs)
