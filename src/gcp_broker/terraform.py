"""Terraform plans and applies, run by the broker from COMMITTED code.

The repo is mounted read-write in the box, so the broker never runs Terraform in it: the box
controls `.terraform/` (provider binaries) and could add `local-exec` / `external`, which
would run its code on the host with the tenant's token. Instead each plan:

1. exports the repo at a commit (`git archive`, default HEAD) into a private workspace;
2. refuses local state (the apply would happen in the broker's workspace);
3. installs providers only from the registry namespaces the policy allows (a CLI config with
   `provider_installation { direct { include = [...] } }`), in the broker's own plugin cache;
4. after `init` (so remote modules are fetched too), refuses any `local-exec` provisioner,
   `external` data source or provider outside the allow-list;
5. plans with GOOGLE_OAUTH_ACCESS_TOKEN minted for this call; the agent never sees it.

`tf_apply` applies only a saved plan by id, after a human approves.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
from pathlib import Path
from typing import Any

from . import gcloud
from .config import PolicyError, Tenant

STATE = Path(os.environ.get("GCP_BROKER_STATE", "~/.local/state/gcp-broker")).expanduser()
DEFAULT_PROVIDERS = ["registry.terraform.io/hashicorp/google", "registry.terraform.io/hashicorp/google-beta",
                     "registry.terraform.io/hashicorp/random", "registry.terraform.io/hashicorp/archive",
                     "registry.terraform.io/hashicorp/null", "registry.terraform.io/hashicorp/time"]
FORBIDDEN = [
    (re.compile(r'provisioner\s+"local-exec"'), "a local-exec provisioner"),
    (re.compile(r'data\s+"external"'), "an external data source"),
    (re.compile(r'hashicorp/external\b'), "the external provider"),
    (re.compile(r'hashicorp/local\b'), "the local provider (writes host files)"),
]
_ID = re.compile(r"^[A-Za-z0-9_-]{8,64}$")


def _cli_config(workspace: Path, providers: list[str]) -> Path:
    cache = STATE / "plugin-cache"
    cache.mkdir(parents=True, exist_ok=True)
    includes = ", ".join(json.dumps(p) for p in providers)
    path = workspace / "broker.tfrc"
    path.write_text(
        f'plugin_cache_dir = {json.dumps(str(cache))}\n'
        f'provider_installation {{\n  direct {{\n    include = [{includes}]\n  }}\n}}\n'
    )
    return path


def _scan(root: Path) -> None:
    for path in root.rglob("*"):
        rel = path.relative_to(root)
        if root.name == ".terraform" and rel.parts[:1] == ("providers",):
            continue  # provider binaries, installed from the allowed namespaces only
        if path.suffix not in (".tf", ".json") or not path.is_file():
            continue
        text = path.read_text(errors="ignore")
        for rx, what in FORBIDDEN:
            if rx.search(text):
                raise PolicyError(f"{rel} uses {what}; the broker will not run it on the host")


_BACKEND = re.compile(r'backend\s+"([a-z0-9_]+)"')


def _require_remote_backend(work: Path) -> None:
    """The plan runs in the broker's workspace: with local state, the apply would write a state
    file nobody reads again and the repo's copy would go stale. Refuse it."""
    kinds = {m.group(1) for f in work.glob("*.tf") for m in _BACKEND.finditer(f.read_text(errors="ignore"))}
    if not kinds or kinds == {"local"}:
        raise PolicyError("this Terraform keeps its state locally; move it to a remote backend (gcs) "
                          "before planning through the broker")


def _tf(args: list[str], cwd: Path, tenant: Tenant, tfrc: Path, timeout: int = 1800) -> dict[str, Any]:
    env = {
        "TF_CLI_CONFIG_FILE": str(tfrc),
        "TF_IN_AUTOMATION": "1",
        "TF_INPUT": "0",
        "GOOGLE_OAUTH_ACCESS_TOKEN": gcloud.access_token(tenant),
        "CHECKPOINT_DISABLE": "1",
    }
    return gcloud.run(["terraform", *args], tenant, timeout=timeout, env_extra=env, cwd=str(cwd))


def _plan_dir(plan_id: str) -> Path:
    if not _ID.match(plan_id):
        raise PolicyError("unknown plan id")
    path = STATE / "plans" / plan_id
    if not path.is_dir():
        raise PolicyError(f"no plan {plan_id} (plans live until the broker's state is cleaned)")
    return path


def plan(tenant: Tenant, repo: Path, directory: str, ref: str = "HEAD", variables: dict[str, str] | None = None,
         providers: list[str] | None = None, project: str | None = None) -> dict[str, Any]:
    tenant.project(project)  # the plan targets whatever the code says; this only checks the tenant
    if not re.fullmatch(r"[A-Za-z0-9._/-]+", ref) or ref.startswith("-"):
        raise PolicyError("ref is a commit, branch or tag name")
    if directory.startswith("/") or ".." in Path(directory).parts:
        raise PolicyError("directory is relative to the repo root")
    commit = subprocess.run(["git", "-C", str(repo), "rev-parse", "--verify", f"{ref}^{{commit}}"],
                            capture_output=True, text=True)
    if commit.returncode != 0:
        raise PolicyError(f"{ref} is not a commit in {repo}; commit your Terraform first")
    sha = commit.stdout.strip()
    plan_id = secrets.token_hex(6)
    workspace = STATE / "plans" / plan_id
    src = workspace / "src"
    src.mkdir(parents=True)
    archive = subprocess.run(["git", "-C", str(repo), "archive", "--format=tar", sha],
                             capture_output=True, check=True)
    subprocess.run(["tar", "-x", "-C", str(src)], input=archive.stdout, check=True)
    work = src / directory
    if not work.is_dir():
        shutil.rmtree(workspace)
        raise PolicyError(f"{directory} does not exist at {sha[:10]}")
    _scan(src)
    _require_remote_backend(work)
    tfrc = _cli_config(workspace, (providers or []) + DEFAULT_PROVIDERS)
    init = _tf(["init", "-no-color", "-input=false"], work, tenant, tfrc)
    if not init["ok"]:
        return {"ok": False, "step": "init", **init}
    _scan(work / ".terraform")
    var_args = [f"-var={k}={v}" for k, v in (variables or {}).items()]
    result = _tf(["plan", "-no-color", "-input=false", "-out=broker.tfplan", *var_args], work, tenant, tfrc)
    (workspace / "meta.json").write_text(json.dumps({
        "tenant": tenant.name, "repo": str(repo), "directory": directory, "commit": sha, "ok": result["ok"],
    }))
    result.update(plan_id=plan_id, commit=sha)
    return result


def show(tenant: Tenant, plan_id: str) -> dict[str, Any]:
    workspace = _plan_dir(plan_id)
    meta = json.loads((workspace / "meta.json").read_text())
    work = workspace / "src" / meta["directory"]
    return _tf(["show", "-no-color", "broker.tfplan"], work, tenant, workspace / "broker.tfrc")


def summary(tenant: Tenant, plan_id: str) -> str:
    """One line per change, for the approval dialog."""
    workspace = _plan_dir(plan_id)
    meta = json.loads((workspace / "meta.json").read_text())
    work = workspace / "src" / meta["directory"]
    out = _tf(["show", "-json", "broker.tfplan"], work, tenant, workspace / "broker.tfrc")
    changes = (out.get("result") or {}).get("resource_changes") or []
    lines = [f"{'/'.join(c['change']['actions'])} {c['address']}" for c in changes
             if c["change"]["actions"] != ["no-op"]]
    head = f"{meta['directory']} @ {meta['commit'][:10]}: {len(lines)} change(s)"
    return "\n".join([head, *lines[:25], *(["…"] if len(lines) > 25 else [])])


def apply(tenant: Tenant, plan_id: str) -> dict[str, Any]:
    workspace = _plan_dir(plan_id)
    meta = json.loads((workspace / "meta.json").read_text())
    if meta.get("tenant") != tenant.name:
        raise PolicyError("that plan belongs to another tenant")
    if meta.get("applied"):
        raise PolicyError("that plan was already applied; plan again")
    work = workspace / "src" / meta["directory"]
    result = _tf(["apply", "-no-color", "-input=false", "broker.tfplan"], work, tenant, workspace / "broker.tfrc")
    meta["applied"] = result["ok"]
    (workspace / "meta.json").write_text(json.dumps(meta))
    return result


def output(tenant: Tenant, plan_id: str) -> dict[str, Any]:
    """Outputs as of a plan's workspace (same backend, so: the current state's outputs)."""
    workspace = _plan_dir(plan_id)
    meta = json.loads((workspace / "meta.json").read_text())
    work = workspace / "src" / meta["directory"]
    result = _tf(["output", "-json"], work, tenant, workspace / "broker.tfrc")
    # Outputs marked sensitive come back as values with -json; drop them.
    if isinstance(result.get("result"), dict):
        result["result"] = {k: (v if not v.get("sensitive") else {"sensitive": True})
                            for k, v in result["result"].items()}
    return result

