#!/usr/bin/env python3
"""Lane 2 live audit orchestrator: Crash Recovery, Hermitage MVCC, 3-Node HA, Mode 2 Wire Forensics."""

from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import shutil
import sys
import tempfile
import time
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from audit1_crash import free_port, run_audit1_crash_and_crypto, spawn_blindcore, stop_proc
from audit2_3_mvcc_ha import run_audit2_hermitage, run_audit3_ha_failover
from mode2_zero_key import run_mode2_audit

BLINDCORE_BIN = Path("blindcore-api")
CUTOVER_BIN = Path("blindcore-cutover")
OUT_JSON = HERE / "crash_mvcc_ha_results.json"


def main() -> int:
    tmpdir = Path(tempfile.mkdtemp(prefix="codex_lane2_"))
    token = secrets.token_hex(24)
    results: dict[str, Any] = {
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "blindcore_bin": str(BLINDCORE_BIN),
        "cutover_bin": str(CUTOVER_BIN),
        "cutover_bin_note": "requested path crates/cutover-bin target cutover-bin does not exist; compiled release binary is target/release/blindcore-cutover",
    }
    try:
        print("[1/4] Running Audit 1: 10-cycle SIGKILL crash recovery + disk-encryption forensics...", flush=True)
        results["audit1_crash_and_crypto"] = run_audit1_crash_and_crypto(BLINDCORE_BIN, tmpdir, token)
        print("  -> Audit 1 complete.", flush=True)

        print("[2/4] Running Audit 2: Hermitage MVCC matrix over real PGWire TCP...", flush=True)
        results["audit2_hermitage_mvcc"] = run_audit2_hermitage(BLINDCORE_BIN, tmpdir, token)
        print("  -> Audit 2 complete.", flush=True)

        print("[3/4] Running Audit 3: 3-node failover & SIGSTOP partition drill behind blindcore-cutover...", flush=True)
        results["audit3_ha_failover"] = run_audit3_ha_failover(BLINDCORE_BIN, CUTOVER_BIN, tmpdir, token)
        print("  -> Audit 3 complete.", flush=True)

        print("[4/4] Running Audit 4: Mode 2 (--zero-key-server) wire-capture & 10k/100k scale bench...", flush=True)
        m2_dir = tmpdir / "audit4_mode2"
        m2_api, m2_pg = free_port(), free_port()
        m2_proc = spawn_blindcore(BLINDCORE_BIN, m2_api, m2_pg, m2_dir, token, aead_key=None, compact_ms=200, zero_key=True)
        try:
            results["audit4_mode2_wire_and_scale"] = run_mode2_audit(m2_api, m2_proc.pid, m2_dir, token)
        finally:
            stop_proc(m2_proc)
        print("  -> Audit 4 complete.", flush=True)

        OUT_JSON.write_text(json.dumps(results, indent=2) + "\n", encoding="ascii")
        print(f"WROTE {OUT_JSON}", flush=True)
        return 0
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
