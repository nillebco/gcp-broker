"""git fetch / pull / push for the session's repo, run on the host with the host's credentials.

The box holds no git credential. The broker runs the HOST's git in a repository the agent can
write, so its .git/hooks and .git/config are untrusted: a hook, or a config key that names a
command (core.fsmonitor, core.sshCommand, filter.*, credential.helper, url.*.insteadOf…), would
run agent-written code on the host. Every call therefore disables hooks and fsmonitor, and
`check_repo` refuses a repo whose own config holds anything outside an allow-list, whose git dir
lives outside the repo, or whose remotes point to another host than origin's.
"""

from __future__ import annotations

import fnmatch
import os
import re
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .config import PolicyError

NO_HOOKS = ("-c", f"core.hooksPath={os.devnull}", "-c", "core.fsmonitor=false")
SAFE_CONFIG = re.compile(
    r"""^(
        core\.(repositoryformatversion|filemode|bare|logallrefupdates|ignorecase|precomposeunicode
               |symlinks|autocrlf|eol|safecrlf|longpaths|quotepath|checkstat|trustctime|untrackedcache)
      | remote\..+\.(url|fetch|prune|tagopt|pushurl)
      | branch\..+\.(remote|merge|rebase|description|vscode-merge-base)
      | user\.(name|email)
      | pull\.(rebase|ff)
      | push\.(default|autosetupremote)
      | fetch\.prune
      | init\.defaultbranch
      | extensions\.(objectformat|worktreeconfig)
      | lfs\.repositoryformatversion
    )$""",
    re.X | re.I,
)
URL_CREDENTIALS = re.compile(r"(://)[^/@\s]+@")
# Never pushed by the broker, whatever the policy: these stay a human push or a PR.
PROTECTED = ["main", "master", "develop", "production", "prod", "release/*", "gh-pages"]


def run(repo: Path, *args: str, timeout: int = 300) -> dict[str, Any]:
    """git in `repo` on the host: never prompts, never runs the repo's hooks, scrubs credentials."""
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never"}
    try:
        proc = subprocess.run(["git", *NO_HOOKS, "-C", str(repo), *args], capture_output=True, text=True,
                              timeout=timeout, env=env, check=False)
    except subprocess.TimeoutExpired:
        return {"ok": False, "returncode": -1, "output": f"git {args[0]} timed out after {timeout}s"}
    output = URL_CREDENTIALS.sub(r"\1***@", (proc.stdout + proc.stderr).strip())
    return {"ok": proc.returncode == 0, "returncode": proc.returncode, "output": output[-4000:]}


def _home(url: str) -> str:
    """The host a remote URL points to (https://h/…, ssh://u@h/…, u@h:path)."""
    if "://" in url:
        return urlsplit(url).netloc.rsplit("@", 1)[-1].split(":")[0].lower()
    match = re.match(r"^(?:[^@/]+@)?([^:/]+):", url)
    return match.group(1).lower() if match else ""


def remotes(repo: Path) -> dict[str, str]:
    """Remote name -> URL, after `check_repo`."""
    out = run(repo, "config", "--get-regexp", r"^remote\..*\.url$")
    found = {}
    for line in out["output"].splitlines() if out["ok"] else []:
        key, _, url = line.partition(" ")
        found[key[len("remote."):-len(".url")]] = url
    return found


def check_repo(repo: Path) -> None:
    """Refuse a repo the agent could have turned against the host."""
    dirs = run(repo, "rev-parse", "--path-format=absolute", "--git-dir", "--git-common-dir")
    if not dirs["ok"]:
        raise PolicyError(f"{repo} is not a git repository: {dirs['output']}")
    root = repo.resolve()
    for path in dirs["output"].splitlines():
        real = Path(path).resolve()
        if real != root and root not in real.parents:
            raise PolicyError(f"refusing {repo}: its git dir {path} is outside the repository")
    listing = subprocess.run(["git", *NO_HOOKS, "-C", str(repo), "config", "--show-scope", "--includes", "-z", "--list"],
                             capture_output=True, text=True, timeout=60, check=False)
    if listing.returncode != 0:
        raise PolicyError(f"cannot read the git config of {repo}: {listing.stderr.strip()}")
    fields = listing.stdout.split("\0")
    unsafe, urls, tracked = [], {}, {}
    for scope, item in zip(fields[0::2], fields[1::2]):
        if scope not in ("local", "worktree"):
            continue
        key, _, value = item.partition("\n")
        if not SAFE_CONFIG.match(key):
            unsafe.append(key)
        elif key.lower().startswith("remote.") and key.lower().endswith((".url", ".pushurl")):
            urls[key] = value
        elif key.lower().startswith("branch.") and key.lower().endswith(".remote"):
            tracked[key] = value
    origin = urls.get("remote.origin.url", "")
    # Other remotes (a fork's upstream) are fine on origin's host; a branch tracks a named
    # remote (or "."), never a URL or a path smuggled in as its remote.
    unsafe += [key for key, url in urls.items() if not origin or _home(url) != _home(origin)]
    names = {key[len("remote."):].rsplit(".", 1)[0] for key in urls}
    unsafe += [key for key, value in tracked.items() if value != "." and value not in names]
    if unsafe:
        raise PolicyError(f"refusing {repo}: its git config sets {', '.join(sorted(set(unsafe)))}, which the broker "
                          "will not run host git with. Remove them on the host (git config --unset …) and retry.")


SKIP = {"node_modules", ".venv", "venv", ".terraform", "__pycache__", "dist", "build"}


def nested_repos(root: Path, depth: int = 2) -> list[Path]:
    """Git repos (a `.git` directory) under `root`, `depth` levels down: a folder of repos."""
    found, level = [], [root]
    for _ in range(depth):
        below = []
        for parent in level:
            try:
                entries = sorted(parent.iterdir())
            except OSError:
                continue
            for entry in entries:
                if entry.name.startswith(".") or entry.name in SKIP or entry.is_symlink() or not entry.is_dir():
                    continue
                (found if (entry / ".git").is_dir() else below).append(entry)
        level = below
    return found


class Git:
    """One repo; remotes pinned at startup, so the agent cannot repoint fetches and pushes."""

    def __init__(self, repo: Path):
        self.repo = repo.resolve()
        check_repo(self.repo)
        self.pinned = remotes(self.repo)

    def _remote(self, remote: str) -> None:
        check_repo(self.repo)
        if not re.fullmatch(r"[A-Za-z0-9._-]+", remote or "") or remote.startswith("-"):
            raise PolicyError(f"{remote!r} is not a remote name")
        if remote not in self.pinned:
            raise PolicyError(f"{self.repo} had no remote {remote!r} when the broker started")
        if remotes(self.repo).get(remote) != self.pinned[remote]:
            raise PolicyError(f"remote {remote!r} changed since the broker started")

    def _branch(self, branch: str) -> None:
        if branch.startswith("-") or not run(self.repo, "check-ref-format", "--branch", branch)["ok"]:
            raise PolicyError(f"{branch!r} is not a valid branch name")

    def fetch(self, branch: str | None, remote: str) -> dict:
        self._remote(remote)
        if branch:
            self._branch(branch)
        refspec = f"+refs/heads/{branch or '*'}:refs/remotes/{remote}/{branch or '*'}"
        result = run(self.repo, "fetch", "--no-tags", remote, refspec)
        if branch and result["ok"]:
            result["commit"] = run(self.repo, "rev-parse", f"refs/remotes/{remote}/{branch}")["output"]
        return {"remote": remote, "branch": branch, **result}

    def pull(self) -> dict:
        check_repo(self.repo)
        upstream = run(self.repo, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}")
        if not upstream["ok"]:
            raise PolicyError("the current branch tracks no remote branch: git_fetch, then merge or rebase locally")
        self._remote(upstream["output"].split("/", 1)[0])
        return run(self.repo, "pull", "--ff-only", "--no-rebase")

    def push(self, branch: str, remote: str, force_with_lease: str | None, prefixes: list[str],
             protected: list[str]) -> dict:
        self._remote(remote)
        self._branch(branch)
        if any(fnmatch.fnmatchcase(branch, p) for p in protected):
            raise PolicyError(f"{branch!r} is protected ({', '.join(protected)}): push a feature branch and open a PR")
        if prefixes and not any(branch.startswith(p) and len(branch) > len(p) for p in prefixes):
            raise PolicyError(f"{branch!r} is outside the policy's branch_prefixes {prefixes}")
        local = f"refs/heads/{branch}"
        if not run(self.repo, "rev-parse", "--verify", "--quiet", local)["ok"]:
            raise PolicyError(f"no local branch {branch!r}")
        args = ["push", "--porcelain"]
        if force_with_lease is not None:
            if not re.fullmatch(rf"{re.escape(local)}:(?:[0-9a-fA-F]{{40}}|[0-9a-fA-F]{{64}})", force_with_lease):
                raise PolicyError(f"force_with_lease must be '{local}:<expected full commit id>'")
            args.append(f"--force-with-lease={force_with_lease}")
        result = run(self.repo, *args, remote, f"{local}:{local}")
        return {"branch": branch, "remote": remote, **result}

    def push_tag(self, tag: str, remote: str) -> dict:
        """Push one local tag; never moves or overwrites a tag the remote already has."""
        self._remote(remote)
        if tag.startswith("-") or not run(self.repo, "check-ref-format", f"refs/tags/{tag}")["ok"]:
            raise PolicyError(f"{tag!r} is not a valid tag name")
        ref = f"refs/tags/{tag}"
        local = run(self.repo, "rev-parse", "--verify", "--quiet", ref)
        if not local["ok"]:
            raise PolicyError(f"no local tag {tag!r}: create it first (git tag -a {tag} -m ...)")
        listed = run(self.repo, "ls-remote", "--tags", remote, ref)
        if not listed["ok"]:
            return {"tag": tag, "remote": remote, **listed}
        if listed["output"].strip():
            raise PolicyError(f"{remote} already has tag {tag!r}: tags are never moved; pick a new one")
        commit = run(self.repo, "rev-list", "-n", "1", ref)["output"].strip()
        result = run(self.repo, "push", "--porcelain", remote, f"{ref}:{ref}")
        return {"tag": tag, "remote": remote, "commit": commit, **result}
