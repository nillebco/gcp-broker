"""GitHub repository settings through the host's `gh` (its own login): Actions variables and
branch protection. The repo is never the agent's choice: it is the GitHub origin of the
session repo (or of a repo nested in it), pinned when the broker started."""

from __future__ import annotations

import json
import os
import re
import subprocess
from typing import Any

from .config import PolicyError

VARIABLE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,99}")


def slug(origin: str) -> str:
    """owner/repo of a github.com remote URL."""
    match = re.fullmatch(r"(?:https://(?:[^@/]+@)?github\.com/|git@github\.com:|ssh://git@github\.com/)"
                         r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?", origin.strip())
    if not match:
        raise PolicyError(f"origin {origin!r} is not a github.com repository")
    return match.group(1)


def gh(args: list[str], payload: dict | None = None) -> dict[str, Any]:
    env = {**os.environ, "GH_PROMPT_DISABLED": "1", "NO_COLOR": "1"}
    proc = subprocess.run(["gh", *args], input=json.dumps(payload) if payload is not None else None,
                          capture_output=True, text=True, timeout=120, env=env)
    out: dict[str, Any] = {"ok": proc.returncode == 0}
    try:
        out["result"] = json.loads(proc.stdout) if proc.stdout.strip() else None
    except json.JSONDecodeError:
        out["output"] = proc.stdout[-4000:]
    if proc.stderr.strip():
        out["stderr"] = proc.stderr[-2000:]
    return out


def variables(repo: str) -> dict[str, Any]:
    return gh(["api", f"repos/{repo}/actions/variables", "--paginate"])


def variable_set(repo: str, name: str, value: str) -> dict[str, Any]:
    if not VARIABLE.fullmatch(name) or name.upper().startswith("GITHUB_"):
        raise PolicyError(f"{name!r} is not an Actions variable name")
    if len(value) > 48_000:
        raise PolicyError("value too long")
    exists = gh(["api", f"repos/{repo}/actions/variables/{name}"])["ok"]
    if exists:
        result = gh(["api", "-X", "PATCH", f"repos/{repo}/actions/variables/{name}", "--input", "-"],
                    {"name": name, "value": value})
    else:
        result = gh(["api", "-X", "POST", f"repos/{repo}/actions/variables", "--input", "-"],
                    {"name": name, "value": value})
    return {"repo": repo, "name": name, "created": not exists, **result}


def branch_protection(repo: str, branch: str, required_checks: list[str], require_pr: bool,
                      approvals: int) -> dict[str, Any]:
    """Protect a branch: required status checks (strict), PRs with `approvals` reviews, no force
    push, no deletion. Admins are not exempt-proofed (enforce_admins false) so a human can still
    fix a broken main."""
    payload = {
        "required_status_checks": {"strict": True, "contexts": required_checks} if required_checks else None,
        "enforce_admins": False,
        "required_pull_request_reviews": {"required_approving_review_count": approvals} if require_pr else None,
        "restrictions": None,
        "allow_force_pushes": False,
        "allow_deletions": False,
    }
    result = gh(["api", "-X", "PUT", f"repos/{repo}/branches/{branch}/protection", "--input", "-"], payload)
    return {"repo": repo, "branch": branch, **result}
