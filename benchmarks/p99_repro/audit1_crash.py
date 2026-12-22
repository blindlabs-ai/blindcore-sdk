#!/usr/bin/env python3
"""Audits 1-3: SIGKILL crash recovery + disk forensics, Hermitage MVCC, 3-node failover."""

from __future__ import annotations

import collections
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import threading
import time
from typing import Any

from pgwire_client import PgWireClient

CANARY_PREFIX = "CANARY_SECRET_TOKEN_987654321_XYZ"
CANARY_PRECOMPACT = "CANARY_PRECOMPACT_WAL_777888999_ABC"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_port(host: str, port: int, timeout_s: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.25):
                return
        except OSError:
            time.sleep(0.03)
    raise RuntimeError(f"Timed out waiting for {host}:{port}")


def http_req(port: int, method: str, path: str, body: bytes = b"", headers: dict[str, str] | None = None, timeout: float = 10.0) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        hdrs = dict(headers or {})
        hdrs["Content-Length"] = str(len(body))
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def sql_http(port: int, token: str, sql: str, timeout: float = 10.0) -> tuple[int, dict[str, Any]]:
    st, raw = http_req(
        port, "POST", "/api/v1/query?format=json", sql.encode("utf-8"),
        {"Authorization": f"Bearer {token}", "Content-Type": "text/plain"},
        timeout=timeout,
    )
    try:
        return st, json.loads(raw.decode("utf-8", "replace"))
    except json.JSONDecodeError:
        return st, {"raw": raw.decode("utf-8", "replace")[:300]}


def spawn_blindcore(bin_path: Path, api_port: int, pg_port: int, data_dir: Path, token: str, aead_key: str | None = None, compact_ms: int | None = 500, zero_key: bool = False, extra_env: dict[str, str] | None = None) -> subprocess.Popen[bytes]:
    data_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["BLINDCORE_API_TOKEN"] = token
    if aead_key is not None:
        env["BLINDCORE_AEAD_KEY"] = aead_key
    else:
        env.pop("BLINDCORE_AEAD_KEY", None)
    if compact_ms is not None:
        env["BLINDCORE_COMPACT_MS"] = str(compact_ms)
    else:
        env.pop("BLINDCORE_COMPACT_MS", None)
    if extra_env:
        env.update(extra_env)
    cmd = [
        str(bin_path),
        "--api-bind", f"127.0.0.1:{api_port}",
        "--pg-bind", f"127.0.0.1:{pg_port}",
        "--data-dir", str(data_dir),
        "--disk-gb", "1",
    ]
    if zero_key:
        cmd.append("--zero-key-server")
    p = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if p.poll() is not None:
            err = p.stderr.read().decode("utf-8", "replace") if p.stderr else ""
            raise RuntimeError(f"blindcore-api exited early rc={p.returncode}: {err[:400]}")
        try:
            with socket.create_connection(("127.0.0.1", api_port), timeout=0.2):
                break
        except OSError:
            time.sleep(0.03)
    else:
        p.kill()
        raise RuntimeError(f"Timed out waiting for blindcore-api on {api_port}")
    return p


def stop_proc(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=2.0)


def shannon_entropy_bits(data: bytes) -> float:
    if not data:
        return 0.0
    counts = collections.Counter(data)
    n = len(data)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 4)


def _parse_aslb_hdr(head: bytes) -> dict[str, Any] | None:
    if len(head) < 48 or head[:8] != b"BLINDCORE_SLAB_AEAD_V1":
        return None
    slab_id = int.from_bytes(head[8:16], "little")
    tier = head[16]
    ver = head[17]
    epoch = int.from_bytes(head[18:26], "little")
    salt_hex = head[26:42].hex()
    seq48 = int.from_bytes(head[42:48] + b"\x00\x00", "little")
    return {"slab_id": slab_id, "tier": tier, "ver": ver, "epoch": epoch, "salt_hex": salt_hex, "seq48": seq48}


def _scan_dir_forensics(ddir: Path, needles: list[tuple[str, bytes]]) -> dict[str, Any]:
    file_stats: list[dict[str, Any]] = []
    leaks_by_ext: dict[str, int] = {}
    slab_entropies: list[float] = []
    slab_paths: list[Path] = []
    nonce_tuples: list[tuple[int, int, int]] = []
    aslb_headers: list[dict[str, Any]] = []
    for root, _, files in os.walk(ddir):
        for fn in sorted(files):
            p = Path(root) / fn
            sz = p.stat().st_size
            ext = p.suffix or p.name
            hit_map: dict[str, int] = {}
            magic_hex = ""
            ent = None
            aslb_hdr = None
            try:
                with p.open("rb") as fh:
                    head = fh.read(64)
                    magic_hex = head[:8].hex()
                    aslb_hdr = _parse_aslb_hdr(head)
                    fh.seek(0)
                    sample = bytearray()
                    while True:
                        chunk = fh.read(2 * 1024 * 1024)
                        if not chunk:
                            break
                        for lbl, pat in needles:
                            c = chunk.count(pat)
                            if c:
                                hit_map[lbl] = hit_map.get(lbl, 0) + c
                        if aslb_hdr is not None or ext in (".aslb", ".slab"):
                            if len(sample) < 256 * 1024:
                                sample.extend(chunk[:256 * 1024 - len(sample)])
                    if aslb_hdr is not None or ext in (".aslb", ".slab"):
                        ent = shannon_entropy_bits(bytes(sample))
                        slab_entropies.append(ent)
                        slab_paths.append(p)
                        if aslb_hdr is not None:
                            aslb_headers.append(aslb_hdr)
                            nonce_tuples.append((aslb_hdr["epoch"], aslb_hdr["tier"], aslb_hdr["seq48"]))
            except OSError:
                continue
            tot_hits = sum(hit_map.values())
            if tot_hits:
                leaks_by_ext[ext] = leaks_by_ext.get(ext, 0) + tot_hits
            if sz > 0:
                file_stats.append({
                    "rel_path": str(p.relative_to(ddir)),
                    "bytes": sz,
                    "ext": ext,
                    "magic": magic_hex,
                    "canary_plaintext_hits": tot_hits,
                    "canary_hits_by_label": hit_map,
                    "entropy_bits_per_byte": ent,
                    "aslb_hdr": aslb_hdr,
                })
    dup_nonces = len(nonce_tuples) - len(set(nonce_tuples))
    return {
        "files_with_data": len(file_stats),
        "leaks_by_ext": leaks_by_ext,
        "total_canary_plaintext_hits": sum(leaks_by_ext.values()),
        "slab_count": len(slab_paths),
        "slab_paths": slab_paths,
        "slab_entropy_mean": round(sum(slab_entropies) / len(slab_entropies), 4) if slab_entropies else None,
        "aslb_v2_headers_parsed": len(aslb_headers),
        "nonce_tuple_duplicates": dup_nonces,
        "nonce_tuples_unique": (dup_nonces == 0),
        "files_summary": file_stats[:40],
    }


def run_precompact_wal_kill_probe(blindcore_bin: Path, tmpdir: Path, token: str) -> dict[str, Any]:
    key = "223344556677889900aabbccddeeff00112233445566778899aabbccddeeff11"
    ddir = tmpdir / "audit1_precompact_wal"
    api_p, pg_p = free_port(), free_port()
    proc = spawn_blindcore(blindcore_bin, api_p, pg_p, ddir, token, aead_key=key, compact_ms=60000)
    try:
        c = PgWireClient("127.0.0.1", pg_p, "admin", token)
        c.query("CREATE TABLE wal_canary (id BIGINT PRIMARY KEY, secret TEXT)")
        pg_ins = c.query(f"INSERT INTO wal_canary (id, secret) VALUES (1, '{CANARY_PRECOMPACT}_PG')")
        c.close()
        ing_payload = json.dumps([{"id": i + 1, "secret": f"{CANARY_PRECOMPACT}_ING_{i}"} for i in range(16)]).encode("ascii")
        ing_st, _ = http_req(
            api_p, "POST", "/api/v1/ingest?table=wal_canary_ing&format=json", ing_payload,
            {"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        time.sleep(0.08)
        os.kill(proc.pid, signal.SIGKILL)
        proc.wait(timeout=3.0)
        proc = None
        needles = [
            ("pg_canary", (CANARY_PRECOMPACT + "_PG").encode("ascii")),
            ("ingest_canary", (CANARY_PRECOMPACT + "_ING_").encode("ascii")),
        ]
        forensics = _scan_dir_forensics(ddir, needles)
        forensics.pop("slab_paths", None)
        return {
            "compact_ms": 60000,
            "kill_delay_ms": 80,
            "pg_insert_ok": pg_ins["ok"],
            "http_ingest_status": ing_st,
            "forensics": forensics,
        }
    finally:
        stop_proc(proc)


def run_audit1_crash_and_crypto(blindcore_bin: Path, tmpdir: Path, token: str) -> dict[str, Any]:
    precompact_probe = run_precompact_wal_kill_probe(blindcore_bin, tmpdir, token)
    key_good = "11223344556677889900aabbccddeeff00112233445566778899aabbccddeeff"
    key_wrong = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
    ddir = tmpdir / "audit1_data"
    api_p, pg_p = free_port(), free_port()
    proc = spawn_blindcore(blindcore_bin, api_p, pg_p, ddir, token, aead_key=key_good, compact_ms=200)
    try:
        # Schema + 20 accounts x 10000 = 200000 + canary_docs
        c = PgWireClient("127.0.0.1", pg_p, "admin", token)
        r_acc = c.query("CREATE TABLE accounts (id BIGINT PRIMARY KEY, owner TEXT, balance BIGINT)")
        r_can = c.query("CREATE TABLE canary_docs (id BIGINT PRIMARY KEY, secret TEXT)")
        init_ok = r_acc["ok"] and r_can["ok"]
        for i in range(1, 21):
            res = c.query(f"INSERT INTO accounts (id, owner, balance) VALUES ({i}, 'owner_{i}', 10000)")
            if not res["ok"]:
                raise RuntimeError(f"seed accounts failed: {res}")
        # Seed one canary row before crash cycles
        c.query(f"INSERT INTO canary_docs (id, secret) VALUES (1, '{CANARY_PREFIX}_SEED')")
        c.close()

        # Also ingest a canary batch via native /api/v1/ingest so compacted BLINDCORE_SLAB_AEAD_V1 slabs definitely contain canary text
        ing_payload = json.dumps([
            {"id": i + 1, "secret": f"{CANARY_PREFIX}_SLAB_{i:04d}"} for i in range(200)
        ]).encode("ascii")
        ing_st, ing_raw = http_req(
            api_p, "POST", "/api/v1/ingest?table=canary_slabs&format=json", ing_payload,
            {"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        time.sleep(0.5)

        acked_canary_ids: set[int] = {1}
        next_canary_id = 2
        cycles: list[dict[str, Any]] = []
        id_lock = threading.Lock()

        for cyc in range(1, 11):
            stop_ev = threading.Event()
            tx_committed = [0]
            tx_conflicts = [0]
            tx_errors = [0]
            uncommitted_open = [False]
            uncommitted_holder: list[PgWireClient] = []

            def worker(wid: int) -> None:
                nonlocal next_canary_id
                try:
                    wc = PgWireClient("127.0.0.1", pg_p, "admin", token, timeout=5.0)
                except Exception:
                    return
                try:
                    idx = 0
                    while not stop_ev.is_set():
                        a = ((wid * 3 + idx) % 20) + 1
                        b = ((a + 1) % 20) + 1
                        idx += 1
                        try:
                            if not wc.query("BEGIN")["ok"]:
                                tx_errors[0] += 1
                                continue
                            u1 = wc.query(f"UPDATE accounts SET balance = balance - 10 WHERE id = {a}")
                            u2 = wc.query(f"UPDATE accounts SET balance = balance + 10 WHERE id = {b}")
                            if u1["ok"] and u2["ok"]:
                                cm = wc.query("COMMIT")
                                if cm["ok"]:
                                    tx_committed[0] += 1
                                else:
                                    tx_conflicts[0] += 1
                                    wc.query("ROLLBACK")
                            else:
                                wc.query("ROLLBACK")
                                tx_conflicts[0] += 1
                            with id_lock:
                                cid = next_canary_id
                                next_canary_id += 1
                            ins = wc.query(f"INSERT INTO canary_docs (id, secret) VALUES ({cid}, '{CANARY_PREFIX}_C{cyc}_{cid}')")
                            if ins["ok"]:
                                with id_lock:
                                    acked_canary_ids.add(cid)
                        except Exception:
                            break
                finally:
                    wc.close()

            # Start uncommitted poison transaction left open during SIGKILL
            try:
                bad_c = PgWireClient("127.0.0.1", pg_p, "admin", token, timeout=5.0)
                bad_c.query("BEGIN")
                br = bad_c.query("UPDATE accounts SET balance = -999999 WHERE id = 1")
                uncommitted_open[0] = br["ok"]
                uncommitted_holder.append(bad_c)
            except Exception:
                pass

            wthreads = [threading.Thread(target=worker, args=(w,), daemon=True) for w in range(3)]
            for t in wthreads:
                t.start()
            time.sleep(0.25)
            killed_pid = proc.pid
            os.kill(killed_pid, signal.SIGKILL)
            proc.wait(timeout=3.0)
            stop_ev.set()
            for t in wthreads:
                t.join(timeout=2.0)
            for h in uncommitted_holder:
                h.close()

            # Restart on EXACT same data_dir and key
            proc = spawn_blindcore(blindcore_bin, api_p, pg_p, ddir, token, aead_key=key_good, compact_ms=200)
            vc = PgWireClient("127.0.0.1", pg_p, "admin", token, timeout=5.0)
            sum_r = vc.query("SELECT SUM(balance) AS total, MIN(balance) AS mn, COUNT(*) AS cnt FROM accounts")
            can_r = vc.query("SELECT COUNT(*) AS cnt FROM canary_docs")
            slab_r = vc.query("SELECT COUNT(*) AS cnt FROM canary_slabs")
            vc.close()

            total_bal = None
            min_bal = None
            acc_cnt = None
            if sum_r["ok"] and sum_r["rows"]:
                row0 = sum_r["rows"][0]
                total_bal = int(row0[0]) if row0[0] not in (None, "") else None
                min_bal = int(row0[1]) if row0[1] not in (None, "") else None
                acc_cnt = int(row0[2]) if row0[2] not in (None, "") else None
            can_cnt = int(can_r["rows"][0][0]) if (can_r["ok"] and can_r["rows"] and can_r["rows"][0][0] not in (None, "")) else 0
            slab_cnt = int(slab_r["rows"][0][0]) if (slab_r["ok"] and slab_r["rows"] and slab_r["rows"][0][0] not in (None, "")) else 0

            cycles.append({
                "cycle": cyc,
                "killed_pid": killed_pid,
                "restarted_pid": proc.pid,
                "tx_committed_before_kill": tx_committed[0],
                "tx_conflicts_or_aborts": tx_conflicts[0],
                "uncommitted_poison_opened": uncommitted_open[0],
                "sum_query_ok": sum_r["ok"],
                "sum_balance": total_bal,
                "min_balance": min_bal,
                "accounts_row_count": acc_cnt,
                "acked_canary_docs_total": len(acked_canary_ids),
                "recovered_canary_docs_count": can_cnt,
                "lost_canary_docs": max(0, len(acked_canary_ids) - can_cnt),
                "recovered_canary_slabs_count": slab_cnt,
                "sum_error": sum_r["error"],
                "canary_error": can_r["error"],
            })

        # Stop cleanly for disk forensics + wrong-key + bit-flip test
        stop_proc(proc)
        proc = None

        # Disk-encryption forensics across every file in data_dir
        forensics = _scan_dir_forensics(ddir, [("canary_prefix", CANARY_PREFIX.encode("ascii"))])
        slab_paths = forensics.pop("slab_paths", [])

        # Wrong-key restart check
        wrong_key_result: dict[str, Any] = {}
        wk_api, wk_pg = free_port(), free_port()
        try:
            wk_proc = spawn_blindcore(blindcore_bin, wk_api, wk_pg, ddir, token, aead_key=key_wrong, compact_ms=200)
            st_w, j_w = sql_http(wk_api, token, "SELECT COUNT(*) AS cnt FROM canary_slabs")
            wrong_key_result = {
                "startup_refused": False,
                "query_http_status": st_w,
                "query_response": j_w,
                "fail_closed": (st_w != 200 or "error" in j_w),
            }
            stop_proc(wk_proc)
        except Exception as e:
            wrong_key_result = {"startup_refused": True, "error": str(e)[:300], "fail_closed": True}

        # 1-bit flip tamper check on a copy of data_dir
        tamper_result: dict[str, Any] = {"tested": False}
        if slab_paths:
            tdir = tmpdir / "audit1_tamper_copy"
            shutil.copytree(ddir, tdir)
            rel = slab_paths[0].relative_to(ddir)
            target_slab = tdir / rel
            data_b = bytearray(target_slab.read_bytes())
            flip_off = min(len(data_b) - 1, max(64, len(data_b) // 2))
            data_b[flip_off] ^= 0x01
            target_slab.write_bytes(bytes(data_b))
            tp_api, tp_pg = free_port(), free_port()
            try:
                tp_proc = spawn_blindcore(blindcore_bin, tp_api, tp_pg, tdir, token, aead_key=key_good, compact_ms=200)
                st_t, j_t = sql_http(tp_api, token, "SELECT COUNT(*) AS cnt FROM canary_slabs")
                tamper_result = {
                    "tested": True,
                    "flipped_file": str(rel),
                    "flipped_offset": flip_off,
                    "startup_refused": False,
                    "query_http_status": st_t,
                    "query_response": j_t,
                    "fail_closed": (st_t != 200 or "error" in j_t),
                }
                stop_proc(tp_proc)
            except Exception as e:
                tamper_result = {
                    "tested": True,
                    "flipped_file": str(rel),
                    "flipped_offset": flip_off,
                    "startup_refused": True,
                    "error": str(e)[:300],
                    "fail_closed": True,
                }

        return {
            "durability_env_flags": {
                "BLINDCORE_AEAD_KEY": "set (64 hex chars / 256-bit AES-256-GCM)",
                "BLINDCORE_COMPACT_MS": 200,
                "BLINDCORE_SYNC_ON_INGEST": "NOT_PRESENT_IN_BINARY_SOURCE",
                "wal_sync_note": "WalJournal::append_batch(batch, sync_now) uses explicit do_sync flag; lane_wal uses sync_data/O_DSYNC",
            },
            "precompact_wal_kill_probe": precompact_probe,
            "schema_init_ok": init_ok,
            "canary_slab_ingest_http": ing_st,
            "cycles": cycles,
            "disk_forensics": forensics,
            "wrong_key_test": wrong_key_result,
            "bit_flip_tamper_test": tamper_result,
        }
    finally:
        stop_proc(proc)
