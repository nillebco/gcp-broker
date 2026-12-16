import json
import time
import subprocess
from pathlib import Path

import pytest

from gcp_broker import gcloud, terraform
from gcp_broker.config import Policy, PolicyError, Tenant, check_outside, load_policy, load_tenant
from gcp_broker.server import Broker


@pytest.fixture
def tenant(tmp_path):
    return Tenant(name="acme", account="me@example.com", config_dir=tmp_path / "gcloud-acme",
                  projects=["proj-a"], default_project="proj-a")


@pytest.fixture
def calls(monkeypatch):
    seen = []

    def fake_run(argv, tenant, timeout=0, env_extra=None, cwd=None):
        seen.append({"argv": argv, "env": env_extra, "cwd": cwd})
        return {"ok": True, "result": []}

    monkeypatch.setattr(gcloud, "run", fake_run)
    monkeypatch.setattr(gcloud, "access_token", lambda t: "tok")
    return seen


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setattr(terraform, "STATE", tmp_path / "state")
    monkeypatch.setattr("gcp_broker.server.AUDIT", tmp_path / "state" / "audit.jsonl")
    monkeypatch.setenv("GCP_BROKER_APPROVER", "deny")


# ---------------------------------------------------------------- tenant / policy


def test_tenant_pins_projects(tenant):
    assert tenant.project(None) == "proj-a"
    with pytest.raises(PolicyError):
        tenant.project("someone-elses")


def test_load_tenant_defaults(tmp_path):
    f = tmp_path / "globex.yaml"
    f.write_text("account: a@b.c\nprojects: [p1, p2]\n")
    t = load_tenant(str(f))
    assert t.default_project == "p1" and t.config_dir.name == "gcloud-globex"


def test_dangerous_tools_fail_closed():
    p = Policy(tools={})
    assert p.enabled("gcp_query") and not p.enabled("gcp_run_deploy")
    with pytest.raises(PolicyError):
        Policy(tools={"gcp_run_deploy": {"enabled": True}}).check("gcp_run_deploy", "svc")


def test_allow_list_patterns():
    p = Policy(tools={"gcp_run_deploy": {"enabled": True, "allow_list": ["api-*"]}})
    p.check("gcp_run_deploy", "api-dev")
    with pytest.raises(PolicyError):
        p.check("gcp_run_deploy", "billing")


def test_unknown_tool_in_policy(tmp_path):
    f = tmp_path / "p.yaml"
    f.write_text("tools:\n  gcp_delete_everything: {enabled: true}\n")
    with pytest.raises(ValueError):
        load_policy(f)


def test_policy_inside_repo_refused(tmp_path):
    with pytest.raises(ValueError):
        check_outside(tmp_path / "repo" / "broker.yaml", tmp_path / "repo")
    check_outside(tmp_path / "approved.yaml", tmp_path / "repo")


# ---------------------------------------------------------------- gcloud reads


def test_query_allows_reads_and_pins_identity(tenant, calls):
    gcloud.query(tenant, ["gcloud", "run", "services", "describe", "svc", "--region=us-central1"])
    argv = calls[0]["argv"]
    assert argv[:5] == ["gcloud", "run", "services", "describe", "svc"]
    assert "--account=me@example.com" in argv and "--project=proj-a" in argv and "--format=json" in argv


@pytest.mark.parametrize("cmd", [
    ["run", "deploy", "svc"],
    ["secrets", "versions", "access", "latest", "--secret=x"],
    ["auth", "print-access-token"],
    ["iam", "service-accounts", "keys", "create", "k.json"],
    ["projects", "add-iam-policy-binding", "p"],
])
def test_query_refuses_non_reads(tenant, calls, cmd):
    with pytest.raises(PolicyError):
        gcloud.query(tenant, cmd)
    assert not calls


@pytest.mark.parametrize("flag", ["--account=x", "--project=other", "--impersonate-service-account=sa",
                                  "--access-token-file=/t", "--format=yaml"])
def test_query_refuses_identity_flags(tenant, calls, flag):
    with pytest.raises(PolicyError):
        gcloud.query(tenant, ["run", "services", "list", flag])


@pytest.mark.parametrize("url", [
    "http://run.googleapis.com/v2/projects/proj-a/locations/us-central1/services",
    "https://evil.example.com/x",
    "https://secretmanager.googleapis.com/v1/projects/proj-a/secrets/s/versions/latest:access",
    "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/x:generateAccessToken",
    "https://run.googleapis.com/v2/projects/other-proj/locations/us-central1/services",
    "https://storage.googleapis.com/storage/v1/b/bkt/o/obj?alt=media",
])
def test_rest_get_refusals(tenant, url):
    with pytest.raises(PolicyError):
        gcloud.rest_get(tenant, url)


@pytest.mark.parametrize("sql", ["DELETE FROM d.t WHERE true", "select 1; drop table d.t",
                                 "EXPORT DATA OPTIONS(uri='gs://x/*') AS SELECT 1", "CREATE TABLE d.t AS SELECT 1"])
def test_bq_refuses_writes(tenant, calls, sql):
    with pytest.raises(PolicyError):
        gcloud.bq_query(tenant, sql)


def test_bq_caps_bytes(tenant, calls):
    gcloud.bq_query(tenant, "WITH a AS (SELECT 1) SELECT * FROM a;", max_bytes_billed=123)
    assert "--maximum_bytes_billed=123" in calls[0]["argv"]


# ---------------------------------------------------------------- broker gating


def test_write_tool_needs_policy_and_approval(tenant, calls, tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    off = Broker(tenant, Policy(tools={}), repo).tool("gcp_run_deploy")
    assert off(service="svc", image="img")["ok"] is False

    policy = Policy(tools={"gcp_run_deploy": {"enabled": True, "allow_list": ["svc"], "images": ["reg/img:*"]}})
    deploy = Broker(tenant, policy, repo).tool("gcp_run_deploy")
    refused = deploy(service="svc", image="reg/img:1")  # approver = deny
    assert refused["ok"] is False and "approvals are off" in refused["error"]
    assert deploy(service="svc", image="elsewhere/img:1")["ok"] is False
    assert not calls

    monkeypatch.setenv("GCP_BROKER_APPROVER", "allow")
    monkeypatch.setenv("GCP_BROKER_I_KNOW", "1")
    assert deploy(service="svc", image="reg/img:1")["ok"] is True
    assert calls[0]["argv"][:4] == ["gcloud", "run", "deploy", "svc"]
    audit = [json.loads(line) for line in (tmp_path / "state" / "audit.jsonl").read_text().splitlines()]
    assert [a["outcome"].split(":")[0] for a in audit] == ["refused", "refused", "refused", "ok"]


def test_build_source_must_stay_in_repo(tenant, calls, tmp_path, monkeypatch):
    monkeypatch.setenv("GCP_BROKER_APPROVER", "allow")
    monkeypatch.setenv("GCP_BROKER_I_KNOW", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    policy = Policy(tools={"gcp_build_submit": {"enabled": True, "images": ["reg/*"]}})
    build = Broker(tenant, policy, repo).tool("gcp_build_submit")
    assert build(source_dir="../..", image="reg/x")["ok"] is False
    assert build(source_dir=".", image="reg/x")["ok"] is True


# ---------------------------------------------------------------- terraform


GCS = 'terraform {\n  backend "gcs" { bucket = "b" }\n}\n'


def test_tf_plan_refuses_local_state(tenant, calls, tmp_path):
    repo = _git_repo(tmp_path / "repo", {"deploy/main.tf": 'resource "null_resource" "x" {}\n'})
    with pytest.raises(PolicyError, match="locally"):
        terraform.plan(tenant, repo, "deploy")
    assert not calls


def _git_repo(path: Path, files: dict[str, str]) -> Path:
    path.mkdir()
    for name, text in files.items():
        (path / name).parent.mkdir(parents=True, exist_ok=True)
        (path / name).write_text(text)
    for cmd in (["init", "-q"], ["add", "."], ["-c", "user.email=a@b", "-c", "user.name=a", "commit", "-qm", "x"]):
        subprocess.run(["git", "-C", str(path), *cmd], check=True)
    return path


def test_tf_plan_uses_committed_code_and_token(tenant, calls, tmp_path):
    repo = _git_repo(tmp_path / "repo", {"deploy/main.tf": GCS + 'resource "null_resource" "x" {}\n'})
    (repo / "deploy" / "main.tf").write_text('resource "null_resource" "uncommitted" {}\n')
    result = terraform.plan(tenant, repo, "deploy")
    assert result["plan_id"]
    workspace = terraform.STATE / "plans" / result["plan_id"]
    assert "uncommitted" not in (workspace / "src" / "deploy" / "main.tf").read_text()
    init, plan = calls
    assert init["argv"][:2] == ["terraform", "init"] and plan["argv"][:2] == ["terraform", "plan"]
    assert plan["env"]["GOOGLE_OAUTH_ACCESS_TOKEN"] == "tok"
    assert "registry.terraform.io/hashicorp/google" in (workspace / "broker.tfrc").read_text()


@pytest.mark.parametrize("hcl", [
    'resource "null_resource" "x" {\n  provisioner "local-exec" { command = "id" }\n}\n',
    'data "external" "x" { program = ["sh", "-c", "id"] }\n',
])
def test_tf_plan_refuses_host_execution(tenant, calls, tmp_path, hcl):
    repo = _git_repo(tmp_path / "repo", {"deploy/main.tf": hcl})
    with pytest.raises(PolicyError):
        terraform.plan(tenant, repo, "deploy")
    assert not calls


def test_tf_plan_refuses_path_escape(tenant, calls, tmp_path):
    repo = _git_repo(tmp_path / "repo", {"main.tf": ""})
    for bad in ("../x", "/etc"):
        with pytest.raises(PolicyError):
            terraform.plan(tenant, repo, bad)
    with pytest.raises(PolicyError):
        terraform.plan(tenant, repo, ".", ref="--output=/tmp/x")


def test_tf_apply_needs_allow_list_and_approval(tenant, calls, tmp_path, monkeypatch):
    repo = _git_repo(tmp_path / "repo", {"deploy/main.tf": GCS})
    plan_id = terraform.plan(tenant, repo, "deploy")["plan_id"]
    monkeypatch.setattr(terraform, "summary", lambda t, p: "1 change")
    policy = Policy(tools={"tf_apply": {"enabled": True, "allow_list": ["deploy"]}})
    apply = Broker(tenant, policy, repo).tool("tf_apply")
    assert apply(plan_id=plan_id)["ok"] is False  # approver = deny
    monkeypatch.setenv("GCP_BROKER_APPROVER", "allow")
    monkeypatch.setenv("GCP_BROKER_I_KNOW", "1")
    assert apply(plan_id=plan_id)["ok"] is True
    assert calls[-1]["argv"][:2] == ["terraform", "apply"]
    assert apply(plan_id=plan_id)["ok"] is False  # a plan applies once
    assert apply(plan_id="../../etc")["ok"] is False


# ---------------------------------------------------------------- git tools

import subprocess as _sp

from gcp_broker import git as gitmod
from gcp_broker.config import load_policy as _load_policy
from gcp_broker.server import Broker as _Broker


def _g(cwd, *args):
    _sp.run(["git", "-C", str(cwd), *args], check=True, capture_output=True)


def _repos(tmp_path):
    remote = tmp_path / "remote.git"
    _sp.run(["git", "init", "-q", "--bare", "-b", "main", str(remote)], check=True)
    work = tmp_path / "work"
    _sp.run(["git", "clone", "-q", str(remote), str(work)], check=True, capture_output=True)
    _g(work, "-c", "user.email=a@b", "-c", "user.name=a", "commit", "-q", "--allow-empty", "-m", "init")
    _g(work, "push", "-q", "origin", "HEAD:main")
    return remote, work


def test_git_only_broker_offers_only_git_tools(tmp_path):
    _, work = _repos(tmp_path)
    # writes are fail-closed: without a policy only the read of the repo's GitHub variables shows
    assert _Broker(None, _load_policy(None), work).tools() == [
        "gh_pr_comment", "gh_pr_create", "gh_pr_list", "gh_pr_view", "gh_run_view", "gh_variables_list",
        "git_fetch", "git_pull", "git_push"]


def test_git_push_publishes_a_feature_branch_and_refuses_main(tmp_path):
    remote, work = _repos(tmp_path)
    broker = _Broker(None, _load_policy(None), work)
    _g(work, "checkout", "-q", "-b", "feat/items")
    _g(work, "-c", "user.email=a@b", "-c", "user.name=a", "commit", "-q", "--allow-empty", "-m", "x")
    out = broker.tool("git_push")("feat/items")
    assert out["ok"], out
    assert _sp.run(["git", "-C", str(remote), "rev-parse", "feat/items"], capture_output=True).returncode == 0
    refused = broker.tool("git_push")("main")
    assert refused["ok"] is False and "protected" in refused["error"]
    refused = broker.tool("git_push")("release/1.0")
    assert refused["ok"] is False and "protected" in refused["error"]


def test_git_push_force_needs_a_lease(tmp_path):
    _, work = _repos(tmp_path)
    broker = _Broker(None, _load_policy(None), work)
    _g(work, "checkout", "-q", "-b", "feat/x")
    out = broker.tool("git_push")("feat/x", force_with_lease="+feat/x")
    assert out["ok"] is False and "force_with_lease" in out["error"]


def test_git_branch_prefixes_from_policy(tmp_path):
    _, work = _repos(tmp_path)
    policy = tmp_path / "p.yaml"
    policy.write_text("tools:\n  git_push:\n    branch_prefixes: [agent/]\n")
    broker = _Broker(None, _load_policy(policy), work)
    _g(work, "checkout", "-q", "-b", "feat/y")
    out = broker.tool("git_push")("feat/y")
    assert out["ok"] is False and "branch_prefixes" in out["error"]


def test_git_refuses_a_repo_with_command_config(tmp_path):
    _, work = _repos(tmp_path)
    broker = _Broker(None, _load_policy(None), work)
    broker.git_repos()
    _g(work, "config", "core.sshCommand", "touch /tmp/pwned")
    out = broker.tool("git_fetch")()
    assert out["ok"] is False and "core.sshcommand" in out["error"].lower()


def test_git_refuses_a_repointed_origin(tmp_path):
    _, work = _repos(tmp_path)
    broker = _Broker(None, _load_policy(None), work)
    broker.git_repos()
    _g(work, "remote", "set-url", "origin", str(tmp_path / "elsewhere.git"))
    out = broker.tool("git_fetch")()
    assert out["ok"] is False and "changed" in out["error"]


def test_git_never_runs_repo_hooks(tmp_path):
    _, work = _repos(tmp_path)
    marker = tmp_path / "hook-ran"
    hook = work / ".git" / "hooks" / "pre-push"
    hook.write_text(f"#!/bin/sh\ntouch {marker}\n")
    hook.chmod(0o755)
    broker = _Broker(None, _load_policy(None), work)
    _g(work, "checkout", "-q", "-b", "feat/z")
    assert broker.tool("git_push")("feat/z")["ok"]
    assert not marker.exists()


def test_git_fetch_and_pull(tmp_path):
    _, work = _repos(tmp_path)
    broker = _Broker(None, _load_policy(None), work)
    assert broker.tool("git_fetch")("main")["ok"]
    assert broker.tool("git_pull")()["ok"]


def test_remote_home_parsing():
    assert gitmod._home("https://github.com/a/b.git") == "github.com"
    assert gitmod._home("git@github.com:a/b.git") == "github.com"
    assert gitmod._home("ssh://git@github.com/a/b") == "github.com"


def test_git_tools_in_a_folder_of_repos(tmp_path):
    _, work = _repos(tmp_path)
    folder = tmp_path / "folder"
    folder.mkdir()
    work.rename(folder / "svc")
    broker = _Broker(None, _load_policy(None), folder)
    assert broker.tool("git_fetch")("main", repo="svc")["ok"]
    out = broker.tool("git_fetch")("main")
    assert out["ok"] is False and "svc" in out["error"]
    out = broker.tool("git_fetch")("main", repo="../elsewhere")
    assert out["ok"] is False and "not a git repo the broker found" in out["error"]
    (folder / "late").mkdir()
    _g(folder / "late", "init", "-q")
    out = broker.tool("git_fetch")(repo="late")
    assert out["ok"] is False


# ---------------------------------------------------------------- GitHub settings and deploy identity

from gcp_broker import github as ghmod


def _github_repo(tmp_path):
    _, work = _repos(tmp_path)
    _g(work, "remote", "set-url", "origin", "https://github.com/acme/svc.git")
    return work


def test_github_slug():
    assert ghmod.slug("https://github.com/acme/svc.git") == "acme/svc"
    assert ghmod.slug("git@github.com:acme/svc.git") == "acme/svc"
    with pytest.raises(Exception):
        ghmod.slug("https://gitlab.com/acme/svc.git")


def test_gh_writes_are_off_without_a_policy(tmp_path):
    broker = _Broker(None, _load_policy(None), _github_repo(tmp_path))
    out = broker.tool("gh_variable_set")("GCP_PROJECT_ID", "p")
    assert out["ok"] is False and "not enabled" in out["error"]


def test_gh_variable_set_checks_names_and_asks(tmp_path, monkeypatch):
    policy = tmp_path / "p.yaml"
    policy.write_text("tools:\n  gh_variable_set:\n    enabled: true\n    allow_list: [GCP_*]\n")
    broker = _Broker(None, _load_policy(policy), _github_repo(tmp_path))
    calls = []
    monkeypatch.setattr(ghmod, "variable_set", lambda repo, n, v: calls.append((repo, n, v)) or {"ok": True})
    monkeypatch.setenv("GCP_BROKER_APPROVER", "deny")
    out = broker.tool("gh_variable_set")("GCP_PROJECT_ID", "p")
    assert out["ok"] is False and "approvals are off" in out["error"] and not calls
    monkeypatch.setenv("GCP_BROKER_APPROVER", "allow")
    monkeypatch.setenv("GCP_BROKER_I_KNOW", "1")
    assert broker.tool("gh_variable_set")("GCP_PROJECT_ID", "p")["ok"]
    assert calls == [("acme/svc", "GCP_PROJECT_ID", "p")]
    out = broker.tool("gh_variable_set")("OTHER", "x")
    assert out["ok"] is False and "allow_list" in out["error"]


def test_github_deployer_only_with_listed_roles(tmp_path, monkeypatch):
    policy = tmp_path / "p.yaml"
    policy.write_text("tools:\n  gcp_github_deployer:\n    enabled: true\n    allow_list: [acme/svc]\n"
                      "    service_accounts: [svc-deployer]\n    roles: [roles/cloudfunctions.developer]\n"
                      "    act_as: [p@appspot.gserviceaccount.com]\n")
    tenant = Tenant("t", "a@b.c", tmp_path, ["p"], "p")
    broker = _Broker(tenant, _load_policy(policy), _github_repo(tmp_path))
    calls = []
    monkeypatch.setattr(gcloud, "github_deployer", lambda *a: calls.append(a) or {"ok": True})
    monkeypatch.setenv("GCP_BROKER_APPROVER", "allow")
    monkeypatch.setenv("GCP_BROKER_I_KNOW", "1")
    out = broker.tool("gcp_github_deployer")("acme/svc", "svc-deployer", ["roles/owner"])
    assert out["ok"] is False and "roles" in out["error"] and not calls
    out = broker.tool("gcp_github_deployer")("acme/other", "svc-deployer", ["roles/cloudfunctions.developer"])
    assert out["ok"] is False and not calls
    out = broker.tool("gcp_github_deployer")("acme/svc", "svc-deployer", ["roles/cloudfunctions.developer"],
                                              ["p@appspot.gserviceaccount.com"])
    assert out["ok"] and calls[0][1:5] == ("acme/svc", "svc-deployer", ["roles/cloudfunctions.developer"],
                                           ["p@appspot.gserviceaccount.com"])


# ---------------------------------------------------------------- web approver

import threading as _th
import urllib.error
import urllib.request

from gcp_broker import approvals


def _http(url, data=None, origin=None):
    req = urllib.request.Request(url, data=json.dumps(data).encode() if data is not None else None,
                                 headers={"Content-Type": "application/json", **({"Origin": origin} if origin else {})})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, ""


def test_web_approver_needs_the_key_and_the_origin(monkeypatch):
    web = approvals._WebApprover()
    monkeypatch.setattr(web, "_announce", lambda *a: None)
    result = {}
    t = _th.Thread(target=lambda: result.setdefault("r", web.ask("tgg", "gh_variable_set", "acme/svc\nX = 1")))
    t.start()
    base = f"http://127.0.0.1:{web.port}"
    for _ in range(50):
        if web.pending:
            break
        time.sleep(0.05)
    assert _http(f"{base}/pending")[0] == 404                       # no key: nothing
    assert _http(f"{base}/{'x' * 43}/pending")[0] == 404            # wrong key
    code, body = _http(f"{web.url}pending")
    items = json.loads(body)
    assert code == 200 and items[0]["tool"] == "gh_variable_set"
    assert _http(f"{web.url}decide", {"id": items[0]["id"], "approve": True})[0] == 404   # no Origin
    assert _http(f"{web.url}decide", {"id": items[0]["id"], "approve": True}, origin="http://evil.test")[0] == 404
    assert _http(f"{web.url}decide", {"id": items[0]["id"], "approve": True}, origin=base)[0] == 200
    t.join(5)
    assert result["r"][0] is True
    assert json.loads(_http(f"{web.url}pending")[1]) == []
    web.server.shutdown()


def test_web_approver_refuse(monkeypatch):
    web = approvals._WebApprover()
    monkeypatch.setattr(web, "_announce", lambda *a: None)
    result = {}
    t = _th.Thread(target=lambda: result.setdefault("r", web.ask("tgg", "tf_apply", "plan")))
    t.start()
    for _ in range(50):
        if web.pending:
            break
        time.sleep(0.05)
    item = next(iter(web.pending.values()))
    _http(f"{web.url}decide", {"id": item.id, "approve": False}, origin=f"http://127.0.0.1:{web.port}")
    t.join(5)
    assert result["r"] == (False, "refused on the approval page")
    web.server.shutdown()


def test_gh_pr_merge_only_into_listed_bases_and_when_mergeable(tmp_path, monkeypatch):
    policy = tmp_path / "p.yaml"
    policy.write_text("tools:\n  gh_pr_merge:\n    enabled: true\n    allow_list: [main]\n")
    broker = _Broker(None, _load_policy(policy), _github_repo(tmp_path))
    state = {"baseRefName": "main", "state": "OPEN", "isDraft": False, "mergeable": "MERGEABLE",
             "title": "t", "headRefName": "feat/x"}
    merged = []
    monkeypatch.setattr(ghmod, "gh", lambda args, payload=None: {"ok": True, "result": dict(state)})
    monkeypatch.setattr(ghmod, "pr_merge", lambda *a: merged.append(a) or {"ok": True})
    monkeypatch.setenv("GCP_BROKER_APPROVER", "allow")
    monkeypatch.setenv("GCP_BROKER_I_KNOW", "1")
    assert broker.tool("gh_pr_merge")(7)["ok"] and merged == [("acme/svc", 7, "squash", True)]
    state["mergeable"] = "CONFLICTING"
    out = broker.tool("gh_pr_merge")(7)
    assert out["ok"] is False and "not mergeable" in out["error"]
    state.update(mergeable="MERGEABLE", baseRefName="release/1")
    out = broker.tool("gh_pr_merge")(7)
    assert out["ok"] is False and "allow_list" in out["error"]


def test_gh_pr_review_is_off_without_policy(tmp_path):
    broker = _Broker(None, _load_policy(None), _github_repo(tmp_path))
    out = broker.tool("gh_pr_review")(3, "approve")
    assert out["ok"] is False and "not enabled" in out["error"]


def test_git_push_tag_allow_listed_approved_and_never_moved(tmp_path, monkeypatch):
    remote, work = _repos(tmp_path)
    policy = tmp_path / "p.yaml"
    policy.write_text("tools:\n  git_push_tag:\n    enabled: true\n    allow_list: [v*]\n")
    broker = _Broker(None, _load_policy(policy), work)
    _g(work, "-c", "user.email=a@b", "-c", "user.name=a", "tag", "-a", "v1.0.0", "-m", "one")
    _g(work, "tag", "nightly")
    monkeypatch.setenv("GCP_BROKER_APPROVER", "deny")
    out = broker.tool("git_push_tag")("v1.0.0")
    assert out["ok"] is False and "approvals are off" in out["error"]
    monkeypatch.setenv("GCP_BROKER_APPROVER", "allow")
    monkeypatch.setenv("GCP_BROKER_I_KNOW", "1")
    out = broker.tool("git_push_tag")("nightly")
    assert out["ok"] is False and "allow_list" in out["error"]
    out = broker.tool("git_push_tag")("v2.0.0")
    assert out["ok"] is False and "no local tag" in out["error"]
    assert broker.tool("git_push_tag")("v1.0.0")["ok"]
    assert _sp.run(["git", "-C", str(remote), "rev-parse", "v1.0.0"], capture_output=True).returncode == 0
    out = broker.tool("git_push_tag")("v1.0.0")
    assert out["ok"] is False and "never moved" in out["error"]


def test_git_push_tag_off_without_policy(tmp_path):
    _, work = _repos(tmp_path)
    out = _Broker(None, _load_policy(None), work).tool("git_push_tag")("v1")
    assert out["ok"] is False and "not enabled" in out["error"]


# ---------------------------------------------------------------- Google Drive (office)

FAKE_GDRIVE = r'''#!/bin/sh
# records its argv, then answers like gdrive
printf '%s\n' "$@" > "$GDRIVE_ARGS"
case "$1" in
  pick)   echo "Opening the Google Picker"; echo "Granted: 1AbCdEfGhIjK  Acme sync - 2026/12/03 - Notes by Gemini" ;;
  list)   echo '{"id": "1AbCdEfGhIjK", "name": "Acme sync - Notes by Gemini", "modifiedTime": "2026-12-03T10:00:00Z"}' ;;
  export) for a; do last="$a"; done; printf '# Summary\nShip it.\n' > "$last" ;;
  upload) for a; do last="$a"; done; cp "$last" "$GDRIVE_ARGS.uploaded"; echo "1NewUploadIdXYZ" ;;
esac
'''


def _drive(tmp_path, monkeypatch):
    from gcp_broker.gdrive import Drive

    exe = tmp_path / "gdrive"
    exe.write_text(FAKE_GDRIVE)
    exe.chmod(0o755)
    token = tmp_path / "token.json"
    token.write_text("{}")
    monkeypatch.setenv("GDRIVE_ARGS", str(tmp_path / "argv"))
    return Drive(token, "618941667456", str(exe)), tmp_path / "argv"


def test_office_broker_offers_drive_tools(tmp_path, monkeypatch):
    _, work = _repos(tmp_path)
    drive, _ = _drive(tmp_path, monkeypatch)
    broker = Broker(None, load_policy(None), work, drive)
    assert broker.name == "office"
    assert {"gdrive_pick", "gdrive_list", "gdrive_export"} <= set(broker.tools())
    assert "gdrive_pick" not in Broker(None, load_policy(None), work).tools()


def test_gdrive_pick_list_export(tmp_path, monkeypatch):
    _, work = _repos(tmp_path)
    drive, argv = _drive(tmp_path, monkeypatch)
    broker = Broker(None, load_policy(None), work, drive)
    picked = broker.tool("gdrive_pick")("Notes by Gemini")
    assert picked["picked"][0]["id"] == "1AbCdEfGhIjK"
    assert "--query=Notes by Gemini" in argv.read_text().splitlines()
    assert "--app-id=618941667456" in argv.read_text().splitlines()
    listed = broker.tool("gdrive_list")("--evil", "2026-12-03")
    assert listed["files"][0]["name"].endswith("Notes by Gemini")
    args = argv.read_text().splitlines()
    assert args[args.index("--") + 1] == "--evil"  # a name is never read as an option
    assert broker.tool("gdrive_export")("1AbCdEfGhIjK")["markdown"] == "# Summary\nShip it.\n"


def test_gdrive_refuses_bad_input(tmp_path, monkeypatch):
    _, work = _repos(tmp_path)
    drive, _ = _drive(tmp_path, monkeypatch)
    broker = Broker(None, load_policy(None), work, drive)
    assert broker.tool("gdrive_export")("../../etc/passwd")["ok"] is False
    assert broker.tool("gdrive_list")(None, "yesterday")["ok"] is False


def test_gdrive_upload_creates_a_private_copy_after_approval(tmp_path, monkeypatch):
    _, work = _repos(tmp_path)
    drive, argv = _drive(tmp_path, monkeypatch)
    drive.token.write_text('{"token_server": "https://connect.example"}')
    (work / "out").mkdir()
    (work / "out" / "report.docx").write_bytes(b"PK report")
    broker = Broker(None, load_policy(None), work, drive)
    assert "gdrive_upload" in broker.tools()
    monkeypatch.setenv("GCP_BROKER_APPROVER", "deny")
    assert broker.tool("gdrive_upload")("out/report.docx")["ok"] is False  # nothing leaves unapproved
    assert not argv.exists()
    monkeypatch.setenv("GCP_BROKER_APPROVER", "allow")
    monkeypatch.setenv("GCP_BROKER_I_KNOW", "1")
    out = broker.tool("gdrive_upload")("out/report.docx", "gdoc")
    assert out["ok"] is True and out["id"] == "1NewUploadIdXYZ" and out["url"].endswith("1NewUploadIdXYZ")
    args = argv.read_text().splitlines()
    assert args[0] == "upload" and "--destination-mimetype=gdoc" in args
    assert "--token-server=https://connect.example" in args
    assert not any(a.startswith(("--folder-id", "--drive-id", "--overwrite")) for a in args)  # My Drive, new file
    assert args[-1] != str(work / "out" / "report.docx")  # the approved snapshot, not the live repo file
    assert (tmp_path / "argv.uploaded").read_bytes() == b"PK report"


def test_gdrive_upload_refuses_paths_outside_the_repo_and_bad_convert(tmp_path, monkeypatch):
    _, work = _repos(tmp_path)
    drive, argv = _drive(tmp_path, monkeypatch)
    monkeypatch.setenv("GCP_BROKER_APPROVER", "allow")
    monkeypatch.setenv("GCP_BROKER_I_KNOW", "1")
    (tmp_path / "secret.txt").write_text("nope")
    (work / "link.txt").symlink_to(tmp_path / "secret.txt")
    (work / "a.md").write_text("# hi")
    broker = Broker(None, load_policy(None), work, drive)
    assert broker.tool("gdrive_upload")("../secret.txt")["ok"] is False
    assert broker.tool("gdrive_upload")("link.txt")["ok"] is False
    assert broker.tool("gdrive_upload")(".")["ok"] is False
    assert broker.tool("gdrive_upload")("a.md", "pdf")["ok"] is False
    assert not argv.exists()


FAKE_SHEETS = r'''#!/bin/sh
printf '%s\n' "$@" >> "$GDRIVE_ARGS"
case "$1" in
  sheet-read)   cat "$SHEET_STATE" ;;
  sheet-append) echo '{"updatedRange": "Tracker!A43:N43", "updatedRows": 1}' ;;
  sheet-write)  echo '{"updatedRange": "Tracker!J42", "updatedCells": 1}' ;;
esac
'''


def _sheet_broker(tmp_path, monkeypatch, sheets=("1E3rJteHgCQVHrBbzEA9x6ellHJrsnrVNVVdWUIAhOJo",)):
    from gcp_broker.gdrive import Drive

    exe = tmp_path / "gdrive"
    exe.write_text(FAKE_SHEETS)
    exe.chmod(0o755)
    token = tmp_path / "token.json"
    token.write_text("{}")
    state = tmp_path / "state.json"
    state.write_text('{"range": "Tracker!J42", "values": [["Open"]]}')
    monkeypatch.setenv("GDRIVE_ARGS", str(tmp_path / "argv"))
    monkeypatch.setenv("SHEET_STATE", str(state))
    monkeypatch.setenv("GCP_BROKER_APPROVER", "allow")
    monkeypatch.setenv("GCP_BROKER_I_KNOW", "1")
    _, work = _repos(tmp_path)
    return Broker(None, load_policy(None), work, Drive(token, None, str(exe), list(sheets))), state


def test_sheet_tools_with_drive_even_without_a_pinned_sheet(tmp_path, monkeypatch):
    broker, _ = _sheet_broker(tmp_path, monkeypatch)
    assert {"sheet_read", "sheet_append", "sheet_write"} <= set(broker.tools())
    (tmp_path / "b").mkdir()
    bare, _ = _sheet_broker(tmp_path / "b", monkeypatch, sheets=())
    assert "sheet_read" in bare.tools()
    refused = bare.tool("sheet_read")("Team!A:C")  # no default: it must say which one
    assert refused["ok"] is False and "spreadsheet_id" in refused["error"]
    assert bare.tool("sheet_read")("Team!A:C", "1PickedSpreadsheetIdXYZ")["values"] == [["Open"]]


def test_sheet_reads_a_picked_spreadsheet_and_refuses_bad_input(tmp_path, monkeypatch):
    broker, _ = _sheet_broker(tmp_path, monkeypatch)
    assert broker.tool("sheet_read")("Team!A:C", "1PickedSpreadsheetIdXYZ")["values"] == [["Open"]]
    assert "1PickedSpreadsheetIdXYZ" in (tmp_path / "argv").read_text().splitlines()
    assert broker.tool("sheet_read")("Team!A:C", "../../etc/passwd")["ok"] is False
    assert broker.tool("sheet_read")("Team!A:C", "--token=x")["ok"] is False
    assert broker.tool("sheet_read")("Team!A:C; DROP")["ok"] is False
    assert broker.tool("sheet_read")("Team!A:C")["values"] == [["Open"]]


def test_sheet_not_picked_says_to_pick_it(tmp_path, monkeypatch):
    broker, _ = _sheet_broker(tmp_path, monkeypatch)
    (tmp_path / "gdrive").write_text("#!/bin/sh\necho 'HttpError 404: Requested entity was not found.' >&2\nexit 1\n")
    out = broker.tool("sheet_read")("Team!A:C", "1NeverPickedIdXYZ")
    assert out["ok"] is False and "gdrive_pick" in out["error"]


def test_sheet_writes_to_a_picked_spreadsheet_need_approval(tmp_path, monkeypatch):
    broker, _ = _sheet_broker(tmp_path, monkeypatch, sheets=())
    monkeypatch.setenv("GCP_BROKER_APPROVER", "deny")
    assert broker.tool("sheet_append")("Tracker!A:N", [["x"]], "1PickedSpreadsheetIdXYZ")["ok"] is False
    argv = tmp_path / "argv"
    assert not argv.exists() or "sheet-append" not in argv.read_text()  # nothing written unapproved


def test_sheet_write_refuses_when_cells_changed(tmp_path, monkeypatch):
    broker, state = _sheet_broker(tmp_path, monkeypatch)
    assert broker.tool("sheet_write")("Tracker!J42", [["Done"]], [["Open"]])["ok"] is True
    state.write_text('{"range": "Tracker!J42", "values": [["Dropped"]]}')
    refused = broker.tool("sheet_write")("Tracker!J42", [["Done"]], [["Open"]])
    assert refused["ok"] is False and "changed since you read it" in refused["error"]


def test_sheet_append_adds_rows(tmp_path, monkeypatch):
    broker, _ = _sheet_broker(tmp_path, monkeypatch)
    out = broker.tool("sheet_append")("Tracker!A:N", [["", "", "Internal", "Action", "=HYPERLINK()"]])
    assert out["ok"] is True and out["updatedRows"] == 1


def test_approval_page_escapes_numbers_too():
    # the age of a pending call is a number: escaping it as a string broke the whole list
    from gcp_broker import approvals
    assert 'const esc = s => String(s ?? "")' in approvals._PAGE


def test_allow_push_publishes_main_fast_forward_only(tmp_path):
    remote, work = _repos(tmp_path)
    refused = Broker(None, load_policy(None), work).tool("git_push")("main")
    assert refused["ok"] is False and "protected" in refused["error"]
    broker = Broker(None, load_policy(None), work, push_branches=["main"])
    subprocess.run(["git", "-C", str(work), "commit", "-q", "--allow-empty", "-m", "note"], check=True)
    assert broker.tool("git_push")("main")["ok"] is True
    head = "0" * 40
    forced = broker.tool("git_push")("main", "origin", f"refs/heads/main:{head}")
    assert forced["ok"] is False and "fast-forward only" in forced["error"]



# ---------------------------------------------------------------- gh_run_view and the git-only instructions

import os
import sys as _sys

from gcp_broker.server import session_instructions


def _fake_gh(tmp_path, monkeypatch, rollup, log="", sleep=0):
    """A `gh` on PATH that answers `pr view` with `rollup` and `run view` with `log`, recording argv.
    No network, no login: the host's real gh is never run."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    (tmp_path / "rollup.json").write_text(json.dumps({"headRefName": "feat/x", "statusCheckRollup": rollup}))
    (tmp_path / "job.log").write_text(log)
    script = bin_dir / "gh"
    script.write_text(f"""#!{_sys.executable}
import json, sys, time
with open({str(tmp_path / "argv.jsonl")!r}, "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\\n")
if sys.argv[1:3] == ["pr", "view"]:
    print(open({str(tmp_path / "rollup.json")!r}).read())
elif sys.argv[1:3] == ["run", "view"]:
    time.sleep({sleep})
    sys.stdout.write(open({str(tmp_path / "job.log")!r}).read())
else:
    sys.exit("unexpected gh call")
""")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    return lambda: [json.loads(line) for line in (tmp_path / "argv.jsonl").read_text().splitlines()]


def _check(name, conclusion, run=None, job=None, **extra):
    url = f"https://github.com/acme/svc/actions/runs/{run}/job/{job}" if run else extra.pop("url", "")
    return {"__typename": "CheckRun", "name": name, "workflowName": "ci", "status": "COMPLETED",
            "conclusion": conclusion, "detailsUrl": url, **extra}


def test_gh_run_view_returns_the_tail_of_the_failed_jobs_logs(tmp_path, monkeypatch):
    lines = [f"test\tRun pytest\t2026-12-04T10:00:{i % 60:02d}.1234567Z line {i}" for i in range(5000)]
    rollup = [_check("lint", "SUCCESS", 1, 10), _check("test", "FAILURE", 2, 20), _check("build", None, 3, 30),
              {"__typename": "StatusContext", "context": "ext/ci", "state": "ERROR", "targetUrl": "https://ci.example/9"}]
    argv = _fake_gh(tmp_path, monkeypatch, rollup, "\n".join(lines) + "\n")
    broker = _Broker(None, _load_policy(None), _github_repo(tmp_path))
    out = broker.tool("gh_run_view")(7, max_chars=2000)     # no approval needed: the approver denies
    assert out["ok"] and out["head"] == "feat/x"
    assert [f["name"] for f in out["failed"]] == ["test", "ext/ci"]
    test, ext = out["failed"]
    assert test["run_id"] == 2 and test["job_id"] == 20 and test["truncated"]
    assert len(test["log"]) <= 2000 and test["log"].endswith("test\tRun pytest\tline 4999\n")
    assert "2026-12-04T" not in test["log"]
    assert ext["log"] is None and "not a GitHub Actions job" in ext["note"] and ext["url"] == "https://ci.example/9"
    calls = argv()
    assert calls[0][:4] == ["pr", "view", "7", "--repo"] and "acme/svc" in calls[0]
    assert calls[1:] == [["run", "view", "--repo", "acme/svc", "--job", "20", "--log-failed"]]


def test_gh_run_view_without_failures(tmp_path, monkeypatch):
    _fake_gh(tmp_path, monkeypatch, [_check("test", "SUCCESS", 2, 20)])
    out = _Broker(None, _load_policy(None), _github_repo(tmp_path)).tool("gh_run_view")(7)
    assert out["ok"] and out["failed"] == [] and "no failed check" in out["note"]


def test_gh_run_view_is_bounded_in_jobs_size_and_time(tmp_path, monkeypatch):
    rollup = [_check(f"job{i}", "FAILURE", 2, 20 + i) for i in range(7)]
    argv = _fake_gh(tmp_path, monkeypatch, rollup, "x\n" * 10, sleep=5)
    monkeypatch.setattr(ghmod, "RUN_VIEW_JOB_TIMEOUT", 1)
    monkeypatch.setattr(ghmod, "RUN_VIEW_DEADLINE", 3)
    broker = _Broker(None, _load_policy(None), _github_repo(tmp_path))
    started = time.monotonic()
    out = broker.tool("gh_run_view")(7)
    assert time.monotonic() - started < 6
    assert out["ok"] and len(out["failed"]) == 7
    assert "timed out" in out["failed"][0]["error"]
    assert all(f["log"] is None for f in out["failed"])
    assert "deadline" in out["failed"][4]["note"] and "first 5" in out["failed"][6]["note"]
    assert len([c for c in argv() if c[:2] == ["run", "view"]]) < 5
    for bad in (10, 10**6):
        refused = broker.tool("gh_run_view")(7, max_chars=bad)
        assert refused["ok"] is False and "max_chars" in refused["error"]


def test_gh_run_view_can_be_turned_off(tmp_path):
    policy = tmp_path / "p.yaml"
    policy.write_text("tools:\n  gh_run_view:\n    enabled: false\n")
    broker = _Broker(None, _load_policy(policy), _github_repo(tmp_path))
    assert "gh_run_view" not in broker.tools()
    out = broker.tool("gh_run_view")(7)
    assert out["ok"] is False and "not enabled" in out["error"]


def test_git_only_instructions_open_prs_with_gh_pr_create(tmp_path):
    text = session_instructions(_Broker(None, _load_policy(None), _github_repo(tmp_path)))
    assert "ask the human to open the PR" not in text
    assert "push a feature branch with git_push" in text and "gh_pr_create" in text
    assert "Merges stay with the human" in text and "approval page" in text
    assert "gh_run_view" in text
    assert "Google Cloud operations" not in text       # git-only: no cloud instructions

def test_policy_direct_publishes_main_fast_forward_only(tmp_path):
    remote, work = _repos(tmp_path)
    approved = tmp_path / "approved.yaml"
    approved.write_text("tools:\n  git_push:\n    direct: [main]\n")
    broker = Broker(None, load_policy(approved), work)
    subprocess.run(["git", "-C", str(work), "commit", "-q", "--allow-empty", "-m", "note"], check=True)
    assert broker.tool("git_push")("main")["ok"] is True
    assert broker.tool("git_push")("master")["ok"] is False
    forced = broker.tool("git_push")("main", "origin", f"refs/heads/main:{'0' * 40}")
    assert forced["ok"] is False and "fast-forward only" in forced["error"]
