"""GitHub repository settings through the host's `gh` (its own login): Actions variables and
branch protection. The repo is never the agent's choice: it is the GitHub origin of the
session repo (or of a repo nested in it), pinned when the broker started."""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import time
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


# ---------------------------------------------------------------- pull requests

PR_FIELDS = ("number,title,state,isDraft,author,baseRefName,headRefName,url,mergeable,mergeStateStatus,"
             "reviewDecision,statusCheckRollup,createdAt,updatedAt")
MERGE_METHODS = {"squash", "merge", "rebase"}


def _number(number: int) -> str:
    if not isinstance(number, int) or number <= 0:
        raise PolicyError("number must be a positive PR number")
    return str(number)


def _branch(name: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9._/-]{1,200}", name) or name.startswith("-") or ".." in name:
        raise PolicyError(f"{name!r} is not a branch name")
    return name


def pr_list(repo: str, state: str = "open", limit: int = 30) -> dict[str, Any]:
    if state not in ("open", "closed", "merged", "all"):
        raise PolicyError("state is open, closed, merged or all")
    return gh(["pr", "list", "--repo", repo, "--state", state, "--limit", str(max(1, min(limit, 100))),
               "--json", "number,title,state,isDraft,author,baseRefName,headRefName,url,updatedAt"])


def pr_view(repo: str, number: int, diff: bool = False) -> dict[str, Any]:
    out = gh(["pr", "view", _number(number), "--repo", repo, "--json", PR_FIELDS + ",body,comments,reviews,files"])
    if diff and out["ok"]:
        patch = gh(["pr", "diff", _number(number), "--repo", repo])
        out["diff"] = (patch.get("output") or "")[-60_000:]
    return out


def pr_create(repo: str, head: str, base: str, title: str, body: str, draft: bool) -> dict[str, Any]:
    if not title.strip() or len(title) > 256:
        raise PolicyError("title must be 1..256 characters")
    args = ["pr", "create", "--repo", repo, "--head", _branch(head), "--base", _branch(base),
            "--title", title, "--body-file", "-"]
    if draft:
        args.append("--draft")
    proc = subprocess.run(["gh", *args], input=body, capture_output=True, text=True, timeout=120,
                          env={**os.environ, "GH_PROMPT_DISABLED": "1", "NO_COLOR": "1"})
    return {"ok": proc.returncode == 0, "url": proc.stdout.strip(), **({"stderr": proc.stderr[-2000:]} if proc.stderr.strip() else {})}


def _with_body(args: list[str], body: str) -> dict[str, Any]:
    proc = subprocess.run(["gh", *args, "--body-file", "-"], input=body, capture_output=True, text=True, timeout=120,
                          env={**os.environ, "GH_PROMPT_DISABLED": "1", "NO_COLOR": "1"})
    return {"ok": proc.returncode == 0, "output": proc.stdout.strip()[-2000:],
            **({"stderr": proc.stderr[-2000:]} if proc.stderr.strip() else {})}


def pr_comment(repo: str, number: int, body: str) -> dict[str, Any]:
    if not body.strip():
        raise PolicyError("empty comment")
    return _with_body(["pr", "comment", _number(number), "--repo", repo], body)


def pr_review(repo: str, number: int, event: str, body: str) -> dict[str, Any]:
    flag = {"approve": "--approve", "request_changes": "--request-changes", "comment": "--comment"}.get(event)
    if not flag:
        raise PolicyError("event is approve, request_changes or comment")
    if event != "approve" and not body.strip():
        raise PolicyError(f"{event} needs a body")
    return _with_body(["pr", "review", _number(number), "--repo", repo, flag], body)


def pr_merge(repo: str, number: int, method: str, delete_branch: bool) -> dict[str, Any]:
    if method not in MERGE_METHODS:
        raise PolicyError(f"method is one of {sorted(MERGE_METHODS)}")
    args = ["pr", "merge", _number(number), "--repo", repo, f"--{method}"]
    if delete_branch:
        args.append("--delete-branch")
    return gh(args)


# ---------------------------------------------------------------- CI logs

# Check conclusions worth a log; a check still running has none yet.
FAILED = {"FAILURE", "TIMED_OUT", "CANCELLED", "STARTUP_FAILURE", "ACTION_REQUIRED", "ERROR"}
ACTIONS_JOB = re.compile(r"https://github\.com/[^/]+/[^/]+/actions/runs/(\d+)/job(?:s)?/(\d+)")
# `gh run view --log-failed` prefixes each line with "job\tstep\t<ISO timestamp> ": the timestamp goes.
STAMP = re.compile(r"^([^\t\n]*\t[^\t\n]*\t)\d{4}-\d\d-\d\dT[0-9:.]+Z ", re.M)
RUN_VIEW_MAX_CHARS = 100_000   # the most a caller may ask for
RUN_VIEW_MAX_JOBS = 5          # failed jobs whose log is fetched; the others are listed only
RUN_VIEW_DEADLINE = 120        # seconds for the whole call
RUN_VIEW_JOB_TIMEOUT = 60      # seconds for one job's log


def _tail(args: list[str], limit: int, timeout: float) -> dict[str, Any]:
    """Run `gh args`, keep only the last `limit` characters of its output (spooled to a temporary
    file, never all in memory), kill it after `timeout` seconds."""
    env = {**os.environ, "GH_PROMPT_DISABLED": "1", "NO_COLOR": "1", "GH_PAGER": "cat"}
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        proc = subprocess.Popen(["gh", *args], stdout=out, stderr=err, stdin=subprocess.DEVNULL, env=env)
        try:
            code = proc.wait(timeout=max(timeout, 1))
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            return {"ok": False, "error": f"gh timed out after {int(timeout)}s"}
        size = out.seek(0, os.SEEK_END)
        out.seek(max(0, size - limit * 4))      # a character is at most 4 bytes
        text = out.read().decode("utf-8", "replace")
        err.seek(0)
        stderr = err.read()[-2000:].decode("utf-8", "replace").strip()
    result: dict[str, Any] = {"ok": code == 0, "log": text, "truncated": size > limit * 4}
    if stderr:
        result["stderr"] = stderr
    return result


def run_view(repo: str, number: int, max_chars: int = 20_000) -> dict[str, Any]:
    """The logs of a PR's failed GitHub Actions jobs (`gh run view --job J --log-failed`): the last
    `max_chars` characters overall, shared between at most RUN_VIEW_MAX_JOBS jobs, within
    RUN_VIEW_DEADLINE seconds. Failed checks that are not Actions jobs are listed with their link."""
    if not isinstance(max_chars, int) or not 1_000 <= max_chars <= RUN_VIEW_MAX_CHARS:
        raise PolicyError(f"max_chars must be 1000..{RUN_VIEW_MAX_CHARS}")
    started = time.monotonic()
    pr = gh(["pr", "view", _number(number), "--repo", repo, "--json", "headRefName,statusCheckRollup"])
    if not pr["ok"] or not isinstance(pr.get("result"), dict):
        return {"ok": False, "error": f"no PR #{number} in {repo}", **({"stderr": pr["stderr"]} if pr.get("stderr") else {})}
    failed, jobs = [], []
    for check in pr["result"].get("statusCheckRollup") or []:
        conclusion = (check.get("conclusion") or check.get("state") or "").upper()
        if conclusion not in FAILED:
            continue
        link = check.get("detailsUrl") or check.get("targetUrl") or ""
        entry = {"name": check.get("name") or check.get("context") or "?", "workflow": check.get("workflowName") or "",
                 "conclusion": conclusion, "url": link}
        match = ACTIONS_JOB.match(link)
        if match:
            entry.update(run_id=int(match.group(1)), job_id=int(match.group(2)))
            jobs.append(entry)
        else:
            entry["log"] = None
            entry["note"] = "not a GitHub Actions job: no log through gh"
        failed.append(entry)
    out: dict[str, Any] = {"ok": True, "repo": repo, "number": number, "head": pr["result"].get("headRefName"),
                           "failed": failed}
    if not failed:
        out["note"] = "no failed check (a running check has no conclusion yet)"
        return out
    budget = max_chars // max(1, min(len(jobs), RUN_VIEW_MAX_JOBS))
    for i, entry in enumerate(jobs):
        left = RUN_VIEW_DEADLINE - (time.monotonic() - started)
        if i >= RUN_VIEW_MAX_JOBS or left <= 1:
            entry["log"] = None
            entry["note"] = (f"skipped: only the first {RUN_VIEW_MAX_JOBS} failed jobs are fetched" if i >= RUN_VIEW_MAX_JOBS
                             else f"skipped: the call's {RUN_VIEW_DEADLINE}s deadline was reached")
            continue
        got = _tail(["run", "view", "--repo", repo, "--job", str(entry["job_id"]), "--log-failed"], budget,
                    min(RUN_VIEW_JOB_TIMEOUT, left))
        text = STAMP.sub(r"\1", got.get("log") or "")
        truncated = got.get("truncated", False) or len(text) > budget
        entry["log"] = text[-budget:] if text else None
        entry["truncated"] = truncated
        if not got["ok"]:
            entry["error"] = got.get("error") or got.get("stderr") or "gh run view failed"
    return out
