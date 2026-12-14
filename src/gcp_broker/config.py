"""Tenant and policy files.

A TENANT is one Google identity with its own gcloud config directory, so several tenants
(e.g. two clients) stay signed in side by side and none depends on the host's active
gcloud account. Tenant files live on the host, outside every sandbox mount:

    ~/.config/gcp-broker/tenants/<name>.yaml

A POLICY says what a repo's agent may do. The repo proposes it in `broker.yaml`; the broker
only ever reads the APPROVED copy (`gcp-broker policy approve`), kept next to the tenants:

    ~/.config/gcp-broker/approved/<repo>.yaml
"""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

CONFIG_HOME = Path(os.environ.get("GCP_BROKER_HOME", "~/.config/gcp-broker")).expanduser()

# Tools that only read. On unless the policy says `enabled: false`.
SAFE_TOOLS = {
    "gcp_query",
    "gcp_logs_read",
    "gcp_rest_get",
    "bq_query",
    "tf_plan",
    "tf_show",
    "tf_output",
}
# Tools that change something. Off unless the policy enables them, always scoped by an
# allow_list, and approved by a human per call unless the policy says `approve: false`.
DANGEROUS_TOOLS = {
    "gcp_build_submit",
    "gcp_run_deploy",
    "gcp_run_job",
    "gcp_function_call",
    "gcp_workflow_run",
    "gcp_secret_create",
    "gcp_secret_grant_accessor",
    "gcp_github_deployer",
    "tf_apply",
    "gh_variable_set",
    "gh_branch_protection",
    "gh_pr_review",
    "gh_pr_merge",
    "git_push_tag",
}
# git on the session's repo, with the host's credentials. On unless `enabled: false`; git_push
# never touches a protected branch (main, master, release/*…) and forces only with a lease.
# git_push_tag is also a DANGEROUS_TOOL (tags often trigger releases): allow-listed names, approved.
GIT_TOOLS = {"git_fetch", "git_pull", "git_push", "git_push_tag"}
# The GitHub settings of the session's repos, with the host's `gh`. Offered in every session
# (dev too: they are repo settings, not cloud access); the writes are DANGEROUS_TOOLS above.
# gh_pr_create / gh_pr_comment are on (like git_push: nothing ships); reviews and merges are
# DANGEROUS_TOOLS (merge only into allow-listed base branches, never --admin). gh_run_view only
# reads (a PR's failed CI logs, bounded in size and time).
GH_TOOLS = {"gh_variables_list", "gh_variable_set", "gh_branch_protection",
            "gh_pr_list", "gh_pr_view", "gh_pr_create", "gh_pr_comment", "gh_pr_review", "gh_pr_merge",
            "gh_run_view"}
# Google Drive files the human picks (office sessions, serve --gdrive-token): gdrive's drive.file
# permission reaches only the files picked in the Picker on the host, so no approval is needed.
# gdrive_upload (a new file in the human's My Drive, shared with no one) is approved on the host
# every time, whatever the policy says, like the sheet writes.
GDRIVE_TOOLS = {"gdrive_pick", "gdrive_list", "gdrive_export", "gdrive_upload"}
# The spreadsheets the host pins (serve --sheet ID): read freely, every write approved by the human
# on the host whatever the policy says (an office session has no repo policy to enable it).
SHEET_TOOLS = {"sheet_read", "sheet_append", "sheet_write"}
GCP_TOOLS = (SAFE_TOOLS | DANGEROUS_TOOLS) - GH_TOOLS - GIT_TOOLS - GDRIVE_TOOLS - SHEET_TOOLS
TOOLS = GCP_TOOLS | GIT_TOOLS | GH_TOOLS | GDRIVE_TOOLS | SHEET_TOOLS


class PolicyError(Exception):
    """A call the policy refuses; the message tells the agent why."""


@dataclass
class Tenant:
    name: str
    account: str
    config_dir: Path
    projects: list[str]
    default_project: str
    regions: list[str] = field(default_factory=lambda: ["us-central1"])
    default_region: str = "us-central1"

    def project(self, requested: str | None) -> str:
        project = requested or self.default_project
        if project not in self.projects:
            raise PolicyError(f"project {project!r} is not one of this tenant's: {', '.join(self.projects)}")
        return project

    def region(self, requested: str | None) -> str:
        region = requested or self.default_region
        if region not in self.regions:
            raise PolicyError(f"region {region!r} is not one of this tenant's: {', '.join(self.regions)}")
        return region


def load_tenant(name_or_path: str) -> Tenant:
    path = Path(name_or_path).expanduser()
    if not path.suffix:
        path = CONFIG_HOME / "tenants" / f"{name_or_path}.yaml"
    data = yaml.safe_load(path.read_text()) or {}
    projects = list(data.get("projects") or [])
    if not data.get("account") or not projects:
        raise ValueError(f"{path}: a tenant needs `account` and at least one entry in `projects`")
    regions = list(data.get("regions") or ["us-central1"])
    return Tenant(
        name=data.get("name") or path.stem,
        account=data["account"],
        config_dir=Path(data.get("config_dir") or f"~/.config/gcloud-{path.stem}").expanduser(),
        projects=projects,
        default_project=data.get("default_project") or projects[0],
        regions=regions,
        default_region=data.get("default_region") or regions[0],
    )


@dataclass
class Policy:
    tools: dict[str, dict[str, Any]]
    path: Path | None = None
    mtime: float = 0.0

    def rule(self, tool: str) -> dict[str, Any]:
        return self.tools.get(tool) or {}

    def enabled(self, tool: str) -> bool:
        rule = self.rule(tool)
        if tool in DANGEROUS_TOOLS:
            return rule.get("enabled") is True
        return rule.get("enabled", True) is not False

    def needs_approval(self, tool: str) -> bool:
        return tool in DANGEROUS_TOOLS and self.rule(tool).get("approve", True) is not False

    def check(self, tool: str, target: str, key: str = "allow_list") -> None:
        """Refuse unless `target` matches the tool's `key` list (fnmatch patterns)."""
        if not self.enabled(tool):
            raise PolicyError(f"{tool} is not enabled by this repo's approved policy")
        patterns = [str(p) for p in self.rule(tool).get(key) or []]
        if tool in DANGEROUS_TOOLS or patterns:
            if not any(fnmatch.fnmatchcase(target, p) for p in patterns):
                raise PolicyError(f"{tool}: {target!r} is not in the policy's {key} ({', '.join(patterns) or 'empty'})")

    def reload_if_changed(self) -> None:
        if self.path and self.path.exists() and self.path.stat().st_mtime != self.mtime:
            fresh = load_policy(self.path)
            self.tools, self.mtime = fresh.tools, fresh.mtime


def load_policy(path: str | Path | None) -> Policy:
    if path is None:
        return Policy(tools={})
    path = Path(path).expanduser()
    data = yaml.safe_load(path.read_text()) or {}
    tools = data.get("tools") or {}
    unknown = set(tools) - TOOLS
    if unknown:
        raise ValueError(f"{path}: unknown tools {', '.join(sorted(unknown))}")
    return Policy(tools=tools, path=path, mtime=path.stat().st_mtime)


def check_outside(path: Path, root: Path) -> None:
    """The approved policy must not live where the agent can write (inside the repo)."""
    path, root = path.resolve(), root.resolve()
    if path == root or root in path.parents:
        raise ValueError(f"refusing policy {path}: it is inside the repo {root}, which the agent can write")
