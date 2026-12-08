#!/usr/bin/env python3
"""BlindCore Enterprise CLI: Profiles, MicroVMs, Scoped Keys & `blindcore run`."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
from pathlib import Path
from typing import Any

from .client import connect
from .consts import (
    CLI_DOUBLE_DASH,
    CLI_PROG,
    DEFAULT_ENV,
    DEFAULT_FORK_ENV,
    DEFAULT_FORK_LABEL,
    DEFAULT_KEY_LABEL,
    DEFAULT_ORG_ID,
    DEFAULT_PROFILE_NAME,
    DEFAULT_VM_LABEL,
    JSON_INDENT,
)
from .enums import CliAction, CliGroup
from .profiles import ProfileManager, mask_api_key


def _dump(obj: object) -> None:
    print(json.dumps(obj, indent=JSON_INDENT, sort_keys=True))


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog=CLI_PROG, description="BlindCore Enterprise Vault, MicroVM & Profile CLI")
    ap.add_argument("--profile", default=None, help="Override global profile name")
    ap.add_argument("--project-dir", default=".", help="Project directory for .blindlabs.json lookup")
    ap.add_argument("--global-path", default=None, help="Custom global profiles.json path")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_prof = sub.add_parser(CliGroup.PROFILE, help="Manage Global / Project / Local profiles")
    ps = p_prof.add_subparsers(dest="sub", required=True)
    p_sg = ps.add_parser(CliAction.SET_GLOBAL)
    p_sg.add_argument("name", default=DEFAULT_PROFILE_NAME, nargs="?")
    p_sg.add_argument("--url", required=True)
    p_sg.add_argument("--api-key", required=True)
    p_sg.add_argument("--org", default=DEFAULT_ORG_ID)
    p_sg.add_argument("--partition", default="")
    p_ip = ps.add_parser(CliAction.INIT_PROJECT)
    p_ip.add_argument("project")
    p_ip.add_argument("--org", default=DEFAULT_ORG_ID)
    p_ip.add_argument("--env", default=DEFAULT_ENV)
    p_ip.add_argument("--partition", default="")
    p_sl = ps.add_parser(CliAction.SET_LOCAL)
    p_sl.add_argument("--api-key", default="")
    p_sl.add_argument("--partition", default="")
    p_sl.add_argument("--url", default="")
    ps.add_parser(CliAction.SHOW)

    p_vm = sub.add_parser(CliGroup.VM, help="Manage isolated MicroVM partitions")
    vs = p_vm.add_subparsers(dest="sub", required=True)
    vs.add_parser(CliAction.LIST)
    v_cr = vs.add_parser(CliAction.CREATE)
    v_cr.add_argument("project")
    v_cr.add_argument("--org", default=DEFAULT_ORG_ID)
    v_cr.add_argument("--env", default=DEFAULT_ENV)
    v_cr.add_argument("--label", default=DEFAULT_VM_LABEL)
    v_fk = vs.add_parser(CliAction.FORK)
    v_fk.add_argument("source_partition")
    v_fk.add_argument("--env", default=DEFAULT_FORK_ENV)
    v_fk.add_argument("--label", default=DEFAULT_FORK_LABEL)
    v_fk.add_argument("--no-secrets", action="store_true")

    p_key = sub.add_parser(CliGroup.KEY, help="Provision, rotate, or revoke scoped API keys")
    ks = p_key.add_subparsers(dest="sub", required=True)
    ks.add_parser(CliAction.LIST)
    k_mn = ks.add_parser(CliAction.MINT)
    k_mn.add_argument("--partition", default="")
    k_mn.add_argument("--caps", required=True)
    k_mn.add_argument("--label", default=DEFAULT_KEY_LABEL)
    k_mn.add_argument("--ttl", type=int, default=None)
    k_rv = ks.add_parser(CliAction.REVOKE)
    k_rv.add_argument("key_id")

    p_sec = sub.add_parser(CliGroup.SECRET, help="Encrypted partition secrets")
    ss = p_sec.add_subparsers(dest="sub", required=True)
    s_st = ss.add_parser(CliAction.SET)
    s_st.add_argument("name")
    s_st.add_argument("value")
    s_st.add_argument("--partition", default=None)
    s_gt = ss.add_parser(CliAction.GET)
    s_gt.add_argument("name")
    s_gt.add_argument("--partition", default=None)
    s_ls = ss.add_parser(CliAction.LIST)
    s_ls.add_argument("--partition", default=None)

    p_run = sub.add_parser(CliGroup.RUN, help="Decrypt partition secrets into memory and exec child command")
    p_run.add_argument("--partition", default=None)
    p_run.add_argument("command", nargs=argparse.REMAINDER)
    return ap


def _handle_profile(args: argparse.Namespace, pm: ProfileManager) -> int:
    if args.sub == CliAction.SET_GLOBAL:
        _dump(pm.set_global(args.name, url=args.url, api_key=args.api_key, org=args.org, partition_id=args.partition))
    elif args.sub == CliAction.INIT_PROJECT:
        p = pm.init_project(args.project, org=args.org, env=args.env, partition_id=args.partition, directory=args.project_dir)
        _dump({"written": str(p)})
    elif args.sub == CliAction.SET_LOCAL:
        p = pm.set_local(api_key=args.api_key, partition_id=args.partition, url=args.url, directory=args.project_dir)
        _dump({"written": str(p)})
    elif args.sub == CliAction.SHOW:
        res = pm.resolve(profile=args.profile, project_dir=args.project_dir)
        res["api_key"] = mask_api_key(res.get("api_key", ""))
        _dump(res)
    return 0


def _dispatch_api(args: argparse.Namespace, db: Any) -> int:
    key = (args.cmd, args.sub)
    if key == (CliGroup.VM, CliAction.LIST):
        _dump(db.vms.list())
    elif key == (CliGroup.VM, CliAction.CREATE):
        _dump(db.vms.create(args.project, org_id=args.org, env=args.env, label=args.label))
    elif key == (CliGroup.VM, CliAction.FORK):
        _dump(db.vms.fork(args.source_partition, env=args.env, label=args.label, copy_secrets=not args.no_secrets))
    elif key == (CliGroup.KEY, CliAction.LIST):
        _dump(db.keys.list())
    elif key == (CliGroup.KEY, CliAction.MINT):
        _dump(db.keys.mint(caps=args.caps, partition_id=args.partition, label=args.label, ttl_secs=args.ttl))
    elif key == (CliGroup.KEY, CliAction.REVOKE):
        _dump(db.keys.revoke(args.key_id))
    elif key == (CliGroup.SECRET, CliAction.SET):
        _dump(db.vault.set(args.name, args.value, partition_id=args.partition))
    elif key == (CliGroup.SECRET, CliAction.GET):
        print(db.vault.get(args.name, partition_id=args.partition))
    elif key == (CliGroup.SECRET, CliAction.LIST):
        _dump(db.vault.list(partition_id=args.partition))
    return 0


def _handle_run(args: argparse.Namespace, db: Any, ap: argparse.ArgumentParser) -> int:
    cmd = list(args.command)
    if cmd and cmd[0] == CLI_DOUBLE_DASH:
        cmd = cmd[1:]
    if not cmd:
        ap.error("blindcore run requires a command after --")
    env_map = db.vault.inject_env(partition_id=args.partition, into_os_env=False)
    child_env = os.environ.copy()
    child_env.update(env_map)
    proc = subprocess.run(cmd, env=child_env, check=False)
    return int(proc.returncode)


def main(argv: list[str] | None = None) -> int:
    ap = _build_parser()
    args = ap.parse_args(argv)
    pm = ProfileManager(Path(args.global_path)) if args.global_path else ProfileManager()

    if args.cmd == CliGroup.PROFILE:
        return _handle_profile(args, pm)

    db = connect(profile=args.profile, project_dir=args.project_dir, profile_manager=pm)
    if args.cmd == CliGroup.RUN:
        return _handle_run(args, db, ap)
    return _dispatch_api(args, db)


if __name__ == "__main__":
    raise SystemExit(main())
