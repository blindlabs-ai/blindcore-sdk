#!/usr/bin/env python3
"""Audits 2 & 3: Hermitage MVCC matrix over PGWire TCP + 3-node failover behind blindcore-cutover."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
from pathlib import Path
import signal
import subprocess
import threading
import time
from typing import Any

from audit1_crash import free_port, http_req, spawn_blindcore, stop_proc, wait_port
from pgwire_client import PgWireClient


def run_audit2_hermitage(blindcore_bin: Path, tmpdir: Path, token: str) -> dict[str, Any]:
    key = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
    ddir = tmpdir / "audit2_hermitage"
    api_p, pg_p = free_port(), free_port()
    proc = spawn_blindcore(blindcore_bin, api_p, pg_p, ddir, token, aead_key=key, compact_ms=None)
    try:
        def setup_tbl() -> None:
            c = PgWireClient("127.0.0.1", pg_p, "admin", token)
            c.query("DROP TABLE IF EXISTS herm")
            c.query("CREATE TABLE herm (id BIGINT PRIMARY KEY, val BIGINT)")
            c.query("INSERT INTO herm (id, val) VALUES (1, 100)")
            c.query("INSERT INTO herm (id, val) VALUES (2, 100)")
            c.close()

        def val_of(c: PgWireClient, rid: int) -> int | None:
            r = c.query(f"SELECT val FROM herm WHERE id = {rid}")
            if r["ok"] and r["rows"] and r["rows"][0][0] not in (None, ""):
                return int(r["rows"][0][0])
            return None

        tests: dict[str, Any] = {}

        # Probe SCRAM auth method + basic session sanity
        probe = PgWireClient("127.0.0.1", pg_p, "admin", token)
        auth_method = probe.auth_method
        probe.close()

        # G0: Dirty Write
        setup_tbl()
        s1 = PgWireClient("127.0.0.1", pg_p, "admin", token)
        s2 = PgWireClient("127.0.0.1", pg_p, "admin", token)
        g0_s1_b = s1.query("BEGIN")
        g0_s1_u = s1.query("UPDATE herm SET val = 1 WHERE id = 1")
        g0_s2_b = s2.query("BEGIN")
        g0_s2_u = s2.query("UPDATE herm SET val = 2 WHERE id = 1")
        g0_s2_c = s2.query("COMMIT")
        g0_s1_c = s1.query("COMMIT")
        chk = PgWireClient("127.0.0.1", pg_p, "admin", token)
        g0_final = val_of(chk, 1)
        chk.close(); s1.close(); s2.close()
        g0_prevented = (not g0_s1_c["ok"]) and (g0_final == 2)
        tests["G0_dirty_write"] = {
            "outcome": "PREVENTED" if g0_prevented else "ALLOWED_OR_BROKEN",
            "s1_update_ok": g0_s1_u["ok"], "s2_update_ok": g0_s2_u["ok"],
            "s2_commit": g0_s2_c, "s1_commit": g0_s1_c,
            "final_id1": g0_final,
            "observed_sqlstate_on_s1_commit": (g0_s1_c["error"] or {}).get("C") if g0_s1_c["error"] else None,
        }

        # G1a: Aborted Read
        setup_tbl()
        s1 = PgWireClient("127.0.0.1", pg_p, "admin", token)
        s2 = PgWireClient("127.0.0.1", pg_p, "admin", token)
        s1.query("BEGIN")
        s1.query("UPDATE herm SET val = 99 WHERE id = 1")
        s2.query("BEGIN")
        s2_seen = val_of(s2, 1)
        s1.query("ROLLBACK")
        s2_after = val_of(s2, 1)
        s2.query("COMMIT")
        s1.close(); s2.close()
        g1a_prev = (s2_seen == 100 and s2_after == 100)
        tests["G1a_aborted_read"] = {
            "outcome": "PREVENTED" if g1a_prev else "ALLOWED_OR_BROKEN",
            "s2_seen_during_s1_uncommitted": s2_seen,
            "s2_seen_after_s1_rollback": s2_after,
            "expected": 100,
        }

        # G1b: Intermediate Read
        setup_tbl()
        s1 = PgWireClient("127.0.0.1", pg_p, "admin", token)
        s2 = PgWireClient("127.0.0.1", pg_p, "admin", token)
        s1.query("BEGIN")
        s1.query("UPDATE herm SET val = 10 WHERE id = 1")
        s2.query("BEGIN")
        s2_mid = val_of(s2, 1)
        s1.query("UPDATE herm SET val = 20 WHERE id = 1")
        s1_c = s1.query("COMMIT")
        s2_post = val_of(s2, 1)
        s2.query("COMMIT")
        s1.close(); s2.close()
        g1b_prev = (s2_mid != 10)
        tests["G1b_intermediate_read"] = {
            "outcome": "PREVENTED" if g1b_prev else "ALLOWED_OR_BROKEN",
            "s2_mid_read": s2_mid,
            "s2_post_commit_read": s2_post,
            "s1_commit_ok": s1_c["ok"],
        }

        # G1c: Circular Information Flow
        setup_tbl()
        s1 = PgWireClient("127.0.0.1", pg_p, "admin", token)
        s2 = PgWireClient("127.0.0.1", pg_p, "admin", token)
        s1.query("BEGIN"); s2.query("BEGIN")
        s1.query("UPDATE herm SET val = 11 WHERE id = 1")
        s2.query("UPDATE herm SET val = 22 WHERE id = 2")
        s1_r2 = val_of(s1, 2)
        s2_r1 = val_of(s2, 1)
        s1_c = s1.query("COMMIT")
        s2_c = s2.query("COMMIT")
        chk = PgWireClient("127.0.0.1", pg_p, "admin", token)
        f1, f2 = val_of(chk, 1), val_of(chk, 2)
        chk.close(); s1.close(); s2.close()
        g1c_prev = (s1_r2 == 100 and s2_r1 == 100)
        tests["G1c_circular_info_flow"] = {
            "outcome": "PREVENTED" if g1c_prev else "ALLOWED_OR_BROKEN",
            "s1_read_y": s1_r2, "s2_read_x": s2_r1,
            "s1_commit_ok": s1_c["ok"], "s2_commit_ok": s2_c["ok"],
            "final_x": f1, "final_y": f2,
            "s2_commit_error": s2_c["error"],
        }

        # P4: Lost Update
        setup_tbl()
        s1 = PgWireClient("127.0.0.1", pg_p, "admin", token)
        s2 = PgWireClient("127.0.0.1", pg_p, "admin", token)
        s1.query("BEGIN"); s2.query("BEGIN")
        r1 = val_of(s1, 1); r2 = val_of(s2, 1)
        s1.query(f"UPDATE herm SET val = {(r1 or 0) + 1} WHERE id = 1")
        s1_c = s1.query("COMMIT")
        s2.query(f"UPDATE herm SET val = {(r2 or 0) + 1} WHERE id = 1")
        s2_c = s2.query("COMMIT")
        chk = PgWireClient("127.0.0.1", pg_p, "admin", token)
        p4_final = val_of(chk, 1)
        chk.close(); s1.close(); s2.close()
        p4_prev = (s1_c["ok"] and not s2_c["ok"] and p4_final == 101)
        tests["P4_lost_update"] = {
            "outcome": "PREVENTED" if p4_prev else "ALLOWED_OR_BROKEN",
            "s1_read": r1, "s2_read": r2,
            "s1_commit_ok": s1_c["ok"], "s2_commit_ok": s2_c["ok"],
            "observed_sqlstate_on_s2_commit": (s2_c["error"] or {}).get("C") if s2_c["error"] else None,
            "s2_commit_error": s2_c["error"],
            "final_val": p4_final,
        }

        # G2-item: Write Skew (both single-table & disjoint two-table check)
        setup_tbl()
        s1 = PgWireClient("127.0.0.1", pg_p, "admin", token)
        s2 = PgWireClient("127.0.0.1", pg_p, "admin", token)
        s1.query("BEGIN"); s2.query("BEGIN")
        s1_sum = (val_of(s1, 1) or 0) + (val_of(s1, 2) or 0)
        s2_sum = (val_of(s2, 1) or 0) + (val_of(s2, 2) or 0)
        s1.query("UPDATE herm SET val = 0 WHERE id = 1")
        s2.query("UPDATE herm SET val = 0 WHERE id = 2")
        s1_c = s1.query("COMMIT")
        s2_c = s2.query("COMMIT")
        chk = PgWireClient("127.0.0.1", pg_p, "admin", token)
        ws1, ws2 = val_of(chk, 1), val_of(chk, 2)
        chk.close(); s1.close(); s2.close()
        tests["G2_item_write_skew_same_table"] = {
            "outcome": "PREVENTED" if (s1_c["ok"] and not s2_c["ok"]) else "ALLOWED_OR_BROKEN",
            "s1_read_sum": s1_sum, "s2_read_sum": s2_sum,
            "s1_commit_ok": s1_c["ok"], "s2_commit_ok": s2_c["ok"],
            "s2_commit_error": s2_c["error"],
            "final_x": ws1, "final_y": ws2,
        }

        # G2-item on disjoint tables (hx, hy) to distinguish table-level OCC vs true SSI
        c = PgWireClient("127.0.0.1", pg_p, "admin", token)
        c.query("DROP TABLE IF EXISTS hx"); c.query("DROP TABLE IF EXISTS hy")
        c.query("CREATE TABLE hx (id BIGINT PRIMARY KEY, val BIGINT)")
        c.query("CREATE TABLE hy (id BIGINT PRIMARY KEY, val BIGINT)")
        c.query("INSERT INTO hx (id, val) VALUES (1, 100)")
        c.query("INSERT INTO hy (id, val) VALUES (1, 100)")
        c.close()
        s1 = PgWireClient("127.0.0.1", pg_p, "admin", token)
        s2 = PgWireClient("127.0.0.1", pg_p, "admin", token)
        s1.query("BEGIN"); s2.query("BEGIN")
        s1.query("SELECT val FROM hx WHERE id = 1"); s1.query("SELECT val FROM hy WHERE id = 1")
        s2.query("SELECT val FROM hx WHERE id = 1"); s2.query("SELECT val FROM hy WHERE id = 1")
        s1.query("UPDATE hx SET val = 0 WHERE id = 1")
        s2.query("UPDATE hy SET val = 0 WHERE id = 1")
        s1_c = s1.query("COMMIT")
        s2_c = s2.query("COMMIT")
        chk = PgWireClient("127.0.0.1", pg_p, "admin", token)
        hx_f = chk.query("SELECT val FROM hx WHERE id = 1")["rows"]
        hy_f = chk.query("SELECT val FROM hy WHERE id = 1")["rows"]
        chk.close(); s1.close(); s2.close()
        tests["G2_item_write_skew_disjoint_tables"] = {
            "outcome": "ALLOWED_UNDER_SI" if (s1_c["ok"] and s2_c["ok"]) else "PREVENTED_OR_BROKEN",
            "s1_commit_ok": s1_c["ok"], "s2_commit_ok": s2_c["ok"],
            "s2_commit_error": s2_c["error"],
            "final_hx": hx_f, "final_hy": hy_f,
        }

        return {"auth_method": auth_method, "tests": tests}
    finally:
        stop_proc(proc)


def canonical_digest(raw_json: bytes) -> str:
    obj = json.loads(raw_json.decode("utf-8"))
    blob = json.dumps({"columns": obj.get("columns", []), "rows": obj.get("rows", [])}, sort_keys=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(blob).hexdigest()


def run_audit3_ha_failover(blindcore_bin: Path, cutover_bin: Path, tmpdir: Path, token: str) -> dict[str, Any]:
    key = "00112233445566778899aabbccddeeff112233445566778899aabbccddeeff00"
    auth_hdr = {"Authorization": f"Bearer {token}"}
    test_sql = "SELECT region, COUNT(*) AS cnt, SUM(amount_cents) AS total FROM orders GROUP BY region"
    regions = ["us-east", "us-west", "eu-central", "ap-southeast"]
    payload = json.dumps([
        {"id": i + 1, "region": regions[i % 4], "amount_cents": (i + 1) * 137}
        for i in range(2000)
    ], separators=(",", ":")).encode("ascii")

    nodes: list[dict[str, Any]] = []
    procs: list[subprocess.Popen[bytes]] = []
    try:
        for bid, reg in [("primary", "us-east"), ("secondary", "us-west"), ("shadow", "eu-central")]:
            ap, pp = free_port(), free_port()
            dd = tmpdir / f"ha_{bid}"
            p = spawn_blindcore(blindcore_bin, ap, pp, dd, token, aead_key=key, compact_ms=200)
            procs.append(p)
            st, _ = http_req(ap, "POST", "/api/v1/ingest?table=orders&format=json", payload, {**auth_hdr, "Content-Type": "application/json"})
            if st != 200:
                raise RuntimeError(f"HA preload failed on {bid}: {st}")
            nodes.append({"id": bid, "region": reg, "api_port": ap, "pg_port": pp, "ddir": dd, "proc": p})
        time.sleep(0.4)
        expected_digest = canonical_digest(http_req(nodes[0]["api_port"], "POST", "/api/v1/query?format=json", test_sql.encode("ascii"), auth_hdr)[1])

        proxy_port = free_port()
        backends_arg = f"primary:us-east:127.0.0.1:{nodes[0]['api_port']},secondary:us-west:127.0.0.1:{nodes[1]['api_port']}"
        proxy = subprocess.Popen(
            [
                str(cutover_bin), "--bind", f"127.0.0.1:{proxy_port}",
                "--backends", backends_arg, "--shadow", f"127.0.0.1:{nodes[2]['api_port']}",
                "--cooldown-ms", "500",
            ],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        procs.append(proxy)
        wait_port("127.0.0.1", proxy_port)

        stop_ev = threading.Event()
        lock = threading.Lock()
        phase = ["warmup"]
        stats: dict[str, dict[str, int]] = {
            k: {"ok": 0, "err": 0, "corrupt": 0}
            for k in ["warmup", "primary_killed", "secondary_stopped", "recovered"]
        }

        def worker(wid: int) -> None:
            conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=4.0)
            try:
                while not stop_ev.is_set():
                    cur = phase[0]
                    try:
                        conn.request("POST", "/api/v1/query?format=json", body=test_sql.encode("ascii"),
                                     headers={**auth_hdr, "Content-Length": str(len(test_sql)), "X-Shard-Key": f"w{wid}"})
                        resp = conn.getresponse()
                        body = resp.read()
                        with lock:
                            if resp.status == 200:
                                if canonical_digest(body) == expected_digest:
                                    stats[cur]["ok"] += 1
                                else:
                                    stats[cur]["corrupt"] += 1
                            else:
                                stats[cur]["err"] += 1
                    except Exception:
                        with lock:
                            stats[cur]["err"] += 1
                        conn.close()
                        conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=4.0)
            finally:
                conn.close()

        threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(32)]
        for t in threads:
            t.start()
        time.sleep(0.4)

        # Phase 1: SIGKILL Primary
        phase[0] = "primary_killed"
        os.kill(nodes[0]["proc"].pid, signal.SIGKILL)
        nodes[0]["proc"].wait(timeout=3.0)
        time.sleep(0.8)
        _, st_after_kill = http_req(proxy_port, "GET", "/cutover/api/status")
        kill_status = json.loads(st_after_kill.decode("ascii"))

        # Restart Primary on same port/data dir before stopping Secondary
        p_new = spawn_blindcore(blindcore_bin, nodes[0]["api_port"], nodes[0]["pg_port"], nodes[0]["ddir"], token, aead_key=key, compact_ms=200)
        procs.append(p_new)
        nodes[0]["proc"] = p_new
        time.sleep(0.8)

        # Phase 2: SIGSTOP Secondary (simulated network hang/partition)
        phase[0] = "secondary_stopped"
        os.kill(nodes[1]["proc"].pid, signal.SIGSTOP)
        time.sleep(1.5)
        _, st_after_stop = http_req(proxy_port, "GET", "/cutover/api/status")
        stop_status = json.loads(st_after_stop.decode("ascii"))

        # Phase 3: SIGCONT Secondary & observe recovery + fencing/circuit closure
        phase[0] = "recovered"
        os.kill(nodes[1]["proc"].pid, signal.SIGCONT)
        time.sleep(1.5)
        stop_ev.set()
        for t in threads:
            t.join(timeout=5.0)
        _, st_final = http_req(proxy_port, "GET", "/cutover/api/status")
        final_status = json.loads(st_final.decode("ascii"))
        # Direct post-SIGCONT health & parity probe on resumed secondary
        sec_direct_st, sec_direct_raw = http_req(
            nodes[1]["api_port"], "POST", "/api/v1/query?format=json", test_sql.encode("ascii"), auth_hdr, timeout=5.0
        )
        sec_direct_ok = (sec_direct_st == 200 and canonical_digest(sec_direct_raw) == expected_digest)
        final_backends = final_status.get("lb", {}).get("backends") or []
        sec_final_state = next((b for b in final_backends if b.get("id") == "secondary"), None)

        return {
            "expected_digest": expected_digest,
            "concurrency": 32,
            "phase_stats": stats,
            "status_after_primary_kill": kill_status.get("lb", {}).get("backends"),
            "status_after_secondary_stop": stop_status.get("lb", {}).get("backends"),
            "status_after_recovery": final_backends,
            "secondary_post_sigcont_direct_parity_ok": sec_direct_ok,
            "secondary_post_sigcont_circuit_closed": (sec_final_state is not None and not sec_final_state.get("circuit_open", True)),
            "proxy_counters": final_status.get("proxy"),
        }
    finally:
        # Ensure SIGCONT before terminate so nothing hangs
        for n in nodes:
            try:
                if n["proc"].poll() is None:
                    os.kill(n["proc"].pid, signal.SIGCONT)
            except OSError:
                pass
        for p in procs:
            stop_proc(p)
