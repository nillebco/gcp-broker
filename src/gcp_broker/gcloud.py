"""Run the host's gcloud / bq as one tenant, with an argv the broker builds (never a shell).

Every call gets CLOUDSDK_CONFIG = the tenant's own config directory and an explicit
--account / --project, so it never depends on which account the host gcloud has active,
and two tenants can run side by side.

The read allow-list comes from what agents actually ran in real sessions
(docs/analysis.md).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import urllib.request
from typing import Any
from urllib.parse import urlparse

from .config import PolicyError, Tenant

MAX_OUTPUT = 60_000
TIMEOUT = 600

# Read-only gcloud command paths gcp_query may run; the last word must be a read verb.
QUERY_PREFIXES = (
    "run services list", "run services describe",
    "run revisions list", "run revisions describe",
    "run jobs list", "run jobs describe",
    "run jobs executions list", "run jobs executions describe",
    "builds list", "builds describe", "builds log",
    "builds triggers list", "builds triggers describe",
    "artifacts repositories list", "artifacts repositories describe",
    "artifacts docker images list", "artifacts docker images describe",
    "artifacts docker tags list",
    "secrets list", "secrets describe", "secrets get-iam-policy",
    "secrets versions list", "secrets versions describe",
    "scheduler jobs list", "scheduler jobs describe",
    "functions list", "functions describe",
    "workflows list", "workflows describe",
    "workflows executions list", "workflows executions describe",
    "iam service-accounts list", "iam service-accounts describe", "iam service-accounts get-iam-policy",
    "iam workload-identity-pools list", "iam workload-identity-pools describe",
    "iam workload-identity-pools providers list", "iam workload-identity-pools providers describe",
    "projects describe", "projects get-iam-policy",
    "services list",
    "storage buckets list", "storage buckets describe", "storage ls",
    "logging sinks list", "logging sinks describe",
    "pubsub topics list", "pubsub subscriptions list",
    "compute instances list", "compute instances describe",
    "sql instances list", "sql instances describe",
)
READ_VERBS = {"list", "describe", "get-iam-policy", "log", "ls"}
# Flags the agent may not pass: they change who authenticates, where output goes or how
# much gets logged. The broker sets --account / --project / --format itself.
FORBIDDEN_FLAGS = {
    "--account", "--project", "--impersonate-service-account", "--access-token-file",
    "--configuration", "--flags-file", "--format", "--verbosity", "--log-http",
    "--billing-project", "--credential-file-override",
}
# REST reads gcp_rest_get refuses even though they are GETs: they hand out secrets or tokens.
REST_DENY = (
    re.compile(r"^secretmanager\.googleapis\.com$"),  # versions/*:access is a GET
    re.compile(r"^(iamcredentials|sts|oauth2)\.googleapis\.com$"),
)


def exe(name: str) -> str:
    """A command's full path: on Windows gcloud is gcloud.cmd, which CreateProcess does not find by its bare name."""
    return shutil.which(name) or name


def _env(tenant: Tenant) -> dict[str, str]:
    # Windows: gcloud.cmd and its bundled Python need the system variables too.
    keep = ("PATH", "HOME", "LANG", "TMPDIR", "USER", "SystemRoot", "SYSTEMROOT", "windir", "PATHEXT", "COMSPEC",
            "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env["CLOUDSDK_CONFIG"] = str(tenant.config_dir)
    env["CLOUDSDK_CORE_ACCOUNT"] = tenant.account
    env["CLOUDSDK_CORE_DISABLE_PROMPTS"] = "1"
    return env


def run(argv: list[str], tenant: Tenant, timeout: int = TIMEOUT, env_extra: dict[str, str] | None = None,
        cwd: str | None = None) -> dict[str, Any]:
    env = _env(tenant) | (env_extra or {})
    argv = [exe(argv[0]), *argv[1:]]
    proc = subprocess.run(argv, capture_output=True, text=True, env=env, timeout=timeout, cwd=cwd)
    out = proc.stdout
    try:
        parsed: Any = json.loads(out) if out.strip() else None
    except json.JSONDecodeError:
        parsed = None
    result: dict[str, Any] = {"ok": proc.returncode == 0, "exit_code": proc.returncode}
    if parsed is not None and len(out) <= MAX_OUTPUT:
        result["result"] = parsed
    else:
        result["output"] = out[-MAX_OUTPUT:]
    if proc.stderr.strip():
        result["stderr"] = proc.stderr[-8_000:]
    return result


def gcloud(tenant: Tenant, args: list[str], project: str, json_out: bool = True, **kw) -> dict[str, Any]:
    argv = ["gcloud", *args, f"--account={tenant.account}", f"--project={project}", "--quiet"]
    if json_out:
        argv.append("--format=json")
    return run(argv, tenant, **kw)


def access_token(tenant: Tenant) -> str:
    """A ~1h token, used host-side only (REST reads, Terraform). Never returned to the agent."""
    proc = subprocess.run(
        [exe("gcloud"), "auth", "print-access-token", f"--account={tenant.account}"],
        capture_output=True, text=True, env=_env(tenant), timeout=60,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"no token for {tenant.account} in {tenant.config_dir}: on the host, run "
            f"CLOUDSDK_CONFIG={tenant.config_dir} gcloud auth login {tenant.account}"
        )
    return proc.stdout.strip()


def _check_flags(args: list[str]) -> None:
    for arg in args:
        flag = arg.split("=", 1)[0]
        if flag in FORBIDDEN_FLAGS:
            raise PolicyError(f"flag {flag} is set by the broker, not the agent")


# ---------------------------------------------------------------- read tools


def query(tenant: Tenant, command: list[str], project: str | None = None) -> dict[str, Any]:
    if not command or command[0] == "gcloud":
        command = command[1:]
    words = [w for w in command if not w.startswith("-")]
    path = " ".join(words)
    prefix = next((p for p in sorted(QUERY_PREFIXES, key=len, reverse=True)
                   if path == p or path.startswith(p + " ")), None)
    if prefix is None or prefix.split()[-1] not in READ_VERBS:
        raise PolicyError(f"`gcloud {path}` is not an allow-listed read; allowed: {', '.join(QUERY_PREFIXES)}")
    _check_flags(command)
    return gcloud(tenant, command, tenant.project(project))


def logs_read(tenant: Tenant, filter: str, project: str | None = None, freshness: str = "1h",
              limit: int = 100) -> dict[str, Any]:
    if not re.fullmatch(r"\d+[smhd]", freshness):
        raise PolicyError("freshness looks like 30m, 6h or 2d")
    limit = max(1, min(int(limit), 1000))
    return gcloud(tenant, ["logging", "read", filter, f"--freshness={freshness}", f"--limit={limit}"],
                  tenant.project(project))


def rest_get(tenant: Tenant, url: str, allow_media: bool = False) -> dict[str, Any]:
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname or not parsed.hostname.endswith(".googleapis.com"):
        raise PolicyError("gcp_rest_get only reads https://*.googleapis.com")
    if any(rx.match(parsed.hostname) for rx in REST_DENY):
        raise PolicyError(f"{parsed.hostname} hands out secrets or tokens; not readable through the broker")
    if "alt=media" in (parsed.query or "") and not allow_media:
        raise PolicyError("object downloads (alt=media) are off unless the policy sets gcp_rest_get.allow_media")
    named = re.findall(r"/projects/([^/:?]+)", parsed.path)
    outside = [p for p in named if p not in tenant.projects]
    if outside:
        raise PolicyError(f"the URL names project(s) outside this tenant: {', '.join(outside)} (use project ids)")
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {access_token(tenant)}"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310 - https googleapis only
            body = resp.read(MAX_OUTPUT + 1).decode("utf-8", "replace")
            status = resp.status
    except urllib.error.HTTPError as error:
        body, status = error.read(8_000).decode("utf-8", "replace"), error.code
    try:
        return {"ok": status < 400, "status": status, "result": json.loads(body)}
    except json.JSONDecodeError:
        return {"ok": status < 400, "status": status, "output": body[:MAX_OUTPUT]}


_READ_SQL = re.compile(r"^\s*(select|with)\b", re.IGNORECASE)


def bq_query(tenant: Tenant, sql: str, project: str | None = None, max_rows: int = 1000,
             max_bytes_billed: int = 1_000_000_000) -> dict[str, Any]:
    stripped = sql.strip().rstrip(";")
    if not _READ_SQL.match(stripped) or ";" in stripped:
        raise PolicyError("bq_query runs one SELECT (or WITH … SELECT) statement")
    project = tenant.project(project)
    argv = [
        "bq", f"--project_id={project}", "--format=json", "query", "--nouse_legacy_sql",
        f"--max_rows={max(1, min(int(max_rows), 10_000))}", f"--maximum_bytes_billed={int(max_bytes_billed)}",
        stripped,
    ]
    return run(argv, tenant)


# ---------------------------------------------------------------- write tools


def build_submit(tenant: Tenant, source_dir: str, image: str, region: str | None, project: str | None,
                 config: str | None = None) -> dict[str, Any]:
    args = ["builds", "submit", source_dir, f"--region={tenant.region(region)}"]
    args += [f"--config={config}", f"--substitutions=_IMAGE={image}"] if config else [f"--tag={image}"]
    return gcloud(tenant, args, tenant.project(project), json_out=False, timeout=1800)


def run_deploy(tenant: Tenant, service: str, image: str, region: str | None, project: str | None) -> dict[str, Any]:
    return gcloud(tenant, ["run", "deploy", service, f"--image={image}", f"--region={tenant.region(region)}"],
                  tenant.project(project), timeout=900)


def run_job(tenant: Tenant, job: str, action: str, image: str | None, args: list[str] | None,
            region: str | None, project: str | None) -> dict[str, Any]:
    region = tenant.region(region)
    if action == "execute":
        cmd = ["run", "jobs", "execute", job, f"--region={region}"]
        if args:
            cmd.append("--args=" + ",".join(args))
    elif action == "update_image":
        if not image:
            raise PolicyError("update_image needs `image`")
        cmd = ["run", "jobs", "update", job, f"--image={image}", f"--region={region}"]
    else:
        raise PolicyError("action is execute or update_image")
    return gcloud(tenant, cmd, tenant.project(project), timeout=900)


def function_call(tenant: Tenant, name: str, data: str, region: str | None, project: str | None) -> dict[str, Any]:
    return gcloud(tenant, ["functions", "call", name, f"--region={tenant.region(region)}", f"--data={data}"],
                  tenant.project(project), timeout=900)


def workflow_run(tenant: Tenant, name: str, data: str, region: str | None, project: str | None) -> dict[str, Any]:
    return gcloud(tenant, ["workflows", "run", name, f"--location={tenant.region(region)}", f"--data={data}"],
                  tenant.project(project), timeout=1800)


def secret_create(tenant: Tenant, name: str, project: str | None) -> dict[str, Any]:
    """Creates an EMPTY secret: its value is added by a human (fnox / Proton Pass), never the agent."""
    return gcloud(tenant, ["secrets", "create", name, "--replication-policy=automatic"], tenant.project(project))


def secret_grant_accessor(tenant: Tenant, name: str, member: str, project: str | None) -> dict[str, Any]:
    project = tenant.project(project)
    if not re.fullmatch(r"serviceAccount:[a-z0-9-]+@[a-z0-9-]+\.iam\.gserviceaccount\.com", member):
        raise PolicyError("member must be serviceAccount:<name>@<project>.iam.gserviceaccount.com")
    return gcloud(tenant, ["secrets", "add-iam-policy-binding", name, f"--member={member}",
                           "--role=roles/secretmanager.secretAccessor"], project)


# ---------------------------------------------------------------- GitHub deploy identity

WIF_ISSUER = "https://token.actions.githubusercontent.com"
GITHUB_REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
ACCOUNT_ID = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]")
WIF_ID = re.compile(r"[a-z][a-z0-9-]{2,30}[a-z0-9]")


def github_deployer(tenant: Tenant, github_repo: str, account_id: str, roles: list[str], act_as: list[str],
                    pool: str, provider: str, project: str | None) -> dict[str, Any]:
    """A deploy identity for ONE GitHub repo's Actions, without keys (Workload Identity Federation):
    pool + OIDC provider whose attribute condition admits only that repo, a service account with
    `roles` on the project and serviceAccountUser on each `act_as` account, and the binding that
    lets the repo's workflows impersonate it. Idempotent; an existing provider with another
    condition is refused, never rewritten. The caller has checked every value against the policy."""
    project = tenant.project(project)
    if not GITHUB_REPO.fullmatch(github_repo):
        raise PolicyError(f"{github_repo!r} is not owner/repo")
    if not ACCOUNT_ID.fullmatch(account_id):
        raise PolicyError(f"{account_id!r} is not a service account id (6-30 chars, a-z 0-9 -)")
    for wif_id in (pool, provider):
        if not WIF_ID.fullmatch(wif_id) or wif_id.startswith("gcp-"):
            raise PolicyError(f"{wif_id!r} is not a pool/provider id (4-32 chars, a-z 0-9 -)")
    for role in roles:
        if not re.fullmatch(r"roles/[A-Za-z0-9_.]+", role):
            raise PolicyError(f"{role!r} is not a predefined role")
    for sa in act_as:
        if not re.fullmatch(r"[a-z0-9-]+@[a-z0-9.-]+\.gserviceaccount\.com", sa):
            raise PolicyError(f"{sa!r} is not a service account email")
    steps: list[dict[str, Any]] = []

    def step(name: str, result: dict[str, Any]) -> dict[str, Any]:
        steps.append({"step": name, "ok": result["ok"], **({"stderr": result["stderr"][-600:]} if not result["ok"] and result.get("stderr") else {})})
        if not result["ok"]:
            raise RuntimeError(f"{name} failed: {result.get('stderr', '')[-600:]}")
        return result

    number = step("project number", gcloud(tenant, ["projects", "describe", project], project))["result"]["projectNumber"]
    condition = f"assertion.repository=='{github_repo}'"
    where = ["--location=global"]
    if not gcloud(tenant, ["iam", "workload-identity-pools", "describe", pool, *where], project)["ok"]:
        step(f"create pool {pool}", gcloud(tenant, ["iam", "workload-identity-pools", "create", pool, *where,
                                                    "--display-name=GitHub Actions"], project))
    found = gcloud(tenant, ["iam", "workload-identity-pools", "providers", "describe", provider, *where,
                            f"--workload-identity-pool={pool}"], project)
    if found["ok"]:
        existing = (found.get("result") or {}).get("attributeCondition", "")
        if existing != condition:
            raise PolicyError(f"provider {pool}/{provider} exists with condition {existing!r}, not {condition!r}: "
                              "pick another provider id; the broker never rewrites one")
        steps.append({"step": f"provider {provider} exists (same condition)", "ok": True})
    else:
        step(f"create provider {provider}", gcloud(tenant, [
            "iam", "workload-identity-pools", "providers", "create-oidc", provider, *where,
            f"--workload-identity-pool={pool}", f"--issuer-uri={WIF_ISSUER}",
            "--attribute-mapping=google.subject=assertion.sub,attribute.repository=assertion.repository,"
            "attribute.repository_owner=assertion.repository_owner,attribute.ref=assertion.ref",
            f"--attribute-condition={condition}", f"--display-name={github_repo[-32:]}"], project))
    email = f"{account_id}@{project}.iam.gserviceaccount.com"
    if not gcloud(tenant, ["iam", "service-accounts", "describe", email], project)["ok"]:
        step(f"create {email}", gcloud(tenant, ["iam", "service-accounts", "create", account_id,
                                                f"--display-name=GitHub deploy: {github_repo}"[:100]], project))
    member = f"serviceAccount:{email}"
    for role in roles:
        step(f"grant {role} on {project}", gcloud(tenant, ["projects", "add-iam-policy-binding", project,
                                                           f"--member={member}", f"--role={role}", "--condition=None"],
                                                  project))
    for sa in act_as:
        step(f"grant serviceAccountUser on {sa}", gcloud(tenant, ["iam", "service-accounts", "add-iam-policy-binding", sa,
                                                                  f"--member={member}", "--role=roles/iam.serviceAccountUser"],
                                                         project))
    principal = (f"principalSet://iam.googleapis.com/projects/{number}/locations/global/workloadIdentityPools/"
                 f"{pool}/attribute.repository/{github_repo}")
    step("let the repo's workflows impersonate it", gcloud(tenant, [
        "iam", "service-accounts", "add-iam-policy-binding", email, f"--member={principal}",
        "--role=roles/iam.workloadIdentityUser"], project))
    return {"ok": True, "project": project, "service_account": email,
            "workload_identity_provider": f"projects/{number}/locations/global/workloadIdentityPools/{pool}/providers/{provider}",
            "steps": steps}
