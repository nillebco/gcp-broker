"""gcp-broker CLI.

  gcp-broker login  --tenant acme                 sign the tenant in, in its own gcloud config dir
  gcp-broker status --tenant acme                 can the broker mint a token for it?
  gcp-broker policy approve --repo .             approve the repo's broker.yaml (origin/main by default)
  gcp-broker serve  --tenant acme --repo . [--port 8775]
  gcp-broker serve  --git-only --repo .            git fetch/pull/push only (dev sessions)
  gcp-broker serve  --git-only --gdrive-token T    git + the Drive files the human picks (office sessions)
"""

from __future__ import annotations

import argparse
import difflib
import os
import subprocess
import sys
from pathlib import Path

from . import gcloud
from .config import CONFIG_HOME, check_outside, load_policy, load_tenant


def approved_path(repo: Path) -> Path:
    origin = subprocess.run(["git", "-C", str(repo), "remote", "get-url", "origin"], capture_output=True, text=True)
    name = Path(origin.stdout.strip().rstrip("/")).stem if origin.returncode == 0 else repo.resolve().name
    return CONFIG_HOME / "approved" / f"{name}.yaml"


def cmd_login(args) -> int:
    tenant = load_tenant(args.tenant)
    tenant.config_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    env = os.environ | {"CLOUDSDK_CONFIG": str(tenant.config_dir)}
    flags = ["--no-launch-browser"] if args.manual else []
    rc = subprocess.call([gcloud.exe("gcloud"), "auth", "login", tenant.account, "--update-adc", *flags], env=env)
    if rc == 0:
        subprocess.call([gcloud.exe("gcloud"), "config", "set", "project", tenant.default_project], env=env)
    return rc


def cmd_status(args) -> int:
    tenant = load_tenant(args.tenant)
    try:
        gcloud.access_token(tenant)
    except RuntimeError as error:
        print(f"{tenant.name}: {error}", file=sys.stderr)
        return 1
    print(f"{tenant.name}: ok as {tenant.account} (config {tenant.config_dir}); projects {', '.join(tenant.projects)}")
    return 0


def cmd_policy_approve(args) -> int:
    repo = Path(args.repo).resolve()
    if args.candidate:
        text = Path(args.candidate).read_text()
    else:
        subprocess.run(["git", "-C", str(repo), "fetch", "--quiet", "origin"], check=False)
        shown = subprocess.run(["git", "-C", str(repo), "show", f"{args.ref}:broker.yaml"], capture_output=True, text=True)
        if shown.returncode != 0:
            print(f"no broker.yaml at {args.ref} in {repo}", file=sys.stderr)
            return 1
        text = shown.stdout
    target = approved_path(repo)
    check_outside(target, repo)
    old = target.read_text() if target.exists() else ""
    if old == text:
        print(f"unchanged: {target}")
        return 0
    sys.stdout.writelines(difflib.unified_diff(old.splitlines(True), text.splitlines(True), "approved", "candidate"))
    if input(f"\nApprove this policy for every session of {repo.name}? [y/N] ").strip().lower() not in ("y", "yes"):
        print("not approved")
        return 3
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = target.with_suffix(".tmp")
    tmp.write_text(text)
    load_policy(tmp)  # refuse an invalid file before it replaces the approved one
    tmp.replace(target)
    print(f"approved -> {target}")
    return 0


def cmd_serve(args) -> int:
    from .server import Broker, serve

    repo = Path(args.repo).resolve()
    policy_path = Path(args.policy).expanduser() if args.policy else approved_path(repo)
    if policy_path.exists():
        check_outside(policy_path, repo)
        policy = load_policy(policy_path)
    else:
        print(f"no approved policy at {policy_path}: read tools and git only (run `gcp-broker policy approve`)")
        policy = load_policy(None)
    if bool(args.tenant) == args.git_only:
        raise SystemExit("serve needs --tenant NAME (Google Cloud and git tools) or --git-only (git tools)")
    drive = None
    if args.gdrive_token:
        from .gdrive import Drive
        drive = Drive(Path(args.gdrive_token), args.gdrive_app_id, sheets=args.sheet or [])
    broker = Broker(None if args.git_only else load_tenant(args.tenant), policy, repo, drive,
                    push_branches=args.allow_push or [])
    gits = broker.git_repos()  # pin the remotes now, before the agent can touch .git/config
    print(f"git repos: {', '.join(sorted(gits)) or 'none'}")
    for key, why in broker.git_refused.items():
        print(f"git tools refuse {key}: {why}")
    serve(broker, port=args.port)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="gcp-broker")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("login", help="sign a tenant in, in its own gcloud config dir")
    p.add_argument("--tenant", required=True)
    p.add_argument("--manual", action="store_true", help="print the URL instead of opening a browser")
    p.set_defaults(func=cmd_login)

    p = sub.add_parser("status", help="check the broker can mint a token for a tenant")
    p.add_argument("--tenant", required=True)
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("policy", help="approve a repo's broker.yaml")
    psub = p.add_subparsers(dest="action", required=True)
    a = psub.add_parser("approve")
    a.add_argument("--repo", default=".")
    a.add_argument("--ref", default="origin/main")
    a.add_argument("--candidate", help="a policy file to propose instead of <ref>:broker.yaml")
    a.set_defaults(func=cmd_policy_approve)

    p = sub.add_parser("serve", help="serve the MCP broker for one tenant (or git only) and one repo")
    p.add_argument("--tenant")
    p.add_argument("--git-only", action="store_true", help="no Google Cloud tools: git fetch/pull/push only")
    p.add_argument("--repo", default=".")
    p.add_argument("--policy", help="approved policy file (default ~/.config/gcp-broker/approved/<repo>.yaml)")
    p.add_argument("--port", type=int, default=8775)
    p.add_argument("--gdrive-token", help="gdrive token file: adds gdrive_pick/list/export (the Drive files the human picks)")
    p.add_argument("--gdrive-app-id", help="Cloud project number of gdrive's OAuth client, for the Picker")
    p.add_argument("--allow-push", action="append", metavar="BRANCH",
                   help="a protected branch git_push may publish in this session, fast-forward only (repeatable)")
    p.add_argument("--sheet", action="append", help="a spreadsheet the sheet tools default to (repeatable, the first is the "
                   "default; any other picked spreadsheet works with spreadsheet_id)")
    p.set_defaults(func=cmd_serve)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
