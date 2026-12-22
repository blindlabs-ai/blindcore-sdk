#!/usr/bin/env python3
"""Mode 2 (--zero-key-server) BLINDCORE_MODE2_CT_V1 client codec, wire-capture & scale benchmark."""

from __future__ import annotations

import concurrent.futures
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import struct
import threading
import time
from typing import Any

PLWE_MAGIC = b"BLINDCORE_MODE2_CT_V1"
PLWE_VERSION_V1 = 1
PLWE_PROFILE_D0 = 0
PLWE_D0_DIM = 6400
PLWE_Q0 = (1 << 127) - 1
CRT6_M = 890_969_009_638_765_049
D0_EXPANDED_BYTES = (PLWE_D0_DIM + 1) * 16


def _make_crc32c_table() -> list[int]:
    table: list[int] = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = ((c >> 1) ^ 0x82F63B78) if (c & 1) else (c >> 1)
        table.append(c)
    return table


CRC32C_TABLE = _make_crc32c_table()


def crc32c(data: bytes) -> int:
    c = 0xFFFFFFFF
    t = CRC32C_TABLE
    for b in data:
        c = t[(c ^ b) & 0xFF] ^ (c >> 8)
    return c ^ 0xFFFFFFFF


def _plwe_prf_block(domain: bytes, seed: bytes, counter: int) -> bytes:
    return hashlib.sha256(domain + seed + struct.pack("<I", counter)).digest()


def _plwe_sample_cbd21_bytes(b: bytes) -> int:
    w = int.from_bytes(b[:6], "little")
    return (w & 0x1FFFFF).bit_count() - ((w >> 21) & 0x1FFFFF).bit_count()


def generate_sk(seed_bytes: bytes) -> list[int]:
    sk: list[int] = []
    ctr = 0
    while len(sk) < PLWE_D0_DIM:
        blk = _plwe_prf_block(b"BLINDCORE_MODE2_CT_V1-D0-CLIENT-SK", seed_bytes, ctr)
        ctr += 1
        for raw in blk:
            b = raw
            for _ in range(4):
                if len(sk) >= PLWE_D0_DIM:
                    return sk
                sk.append((b & 1) - ((b >> 1) & 1))
                b >>= 2
    return sk


def _expand_pair(seed_a: bytes, ctr: int) -> tuple[int, int]:
    d = hashlib.sha256(b"BLINDCORE_MODE2_CT_V1-D0-A" + seed_a + struct.pack("<I", ctr)).digest()
    v0 = int.from_bytes(d[:16], "little") & PLWE_Q0
    v1 = int.from_bytes(d[16:], "little") & PLWE_Q0
    if v0 == PLWE_Q0:
        v0 = 0
    if v1 == PLWE_Q0:
        v1 = 0
    return v0, v1


def _encrypt_chunk_worker(args: tuple[list[int], list[int], int]) -> list[str]:
    sk, vals, start_idx = args
    sha = hashlib.sha256
    q0 = PLWE_Q0
    ifb = int.from_bytes
    pk = struct.pack
    half = PLWE_D0_DIM // 2
    sk_pairs = [(sk[c * 2], sk[c * 2 + 1]) for c in range(half)]
    out: list[str] = []
    for off, val in enumerate(vals):
        idx = start_idx + off
        seed = pk("<QQQQ", idx + 1, val & 0xFFFFFFFFFFFFFFFF, 0xCAFE202612210002, 0)
        seed_blk = sha(b"BLINDCORE_MODE2_CT_V1-D0-SEED" + seed + b"\x00\x00\x00\x00").digest()
        seed_a = seed_blk[:16]
        err = _plwe_sample_cbd21_bytes(seed_blk[16:22])
        dot = 0
        prefix = b"BLINDCORE_MODE2_CT_V1-D0-A" + seed_a
        for ctr in range(half):
            s0, s1 = sk_pairs[ctr]
            if s0 or s1:
                d = sha(prefix + pk("<I", ctr)).digest()
                if s0:
                    v0 = ifb(d[:16], "little") & q0
                    if v0 == q0:
                        v0 = 0
                    dot += v0 if s0 == 1 else -v0
                if s1:
                    v1 = ifb(d[16:], "little") & q0
                    if v1 == q0:
                        v1 = 0
                    dot += v1 if s1 == 1 else -v1
        p_crt6 = val % CRT6_M
        b = (dot + p_crt6 + err * CRT6_M) % q0
        hdr60 = pk(
            "<8sHBBIQQq16sI",
            PLWE_MAGIC, PLWE_VERSION_V1, PLWE_PROFILE_D0, 1, 1,
            CRT6_M, 1, 1, seed_a, 16,
        )
        payload = b.to_bytes(16, "little")
        crc = crc32c(hdr60 + payload)
        out.append((hdr60 + pk("<I", crc) + payload).hex())
    return out


def encrypt_parallel(sk: list[int], vals: list[int], workers: int = 16) -> list[str]:
    n = len(vals)
    chunks = max(1, workers * 2)
    step = max(1, math.ceil(n / chunks))
    tasks = [(sk, vals[i:i + step], i) for i in range(0, n, step)]
    out: list[str] = []
    with concurrent.futures.ProcessPoolExecutor(max_workers=workers) as ex:
        for res in ex.map(_encrypt_chunk_worker, tasks):
            out.extend(res)
    return out


def decrypt_frame_hex(sk: list[int], ct_hex: str) -> int:
    raw = bytes.fromhex(ct_hex)
    if raw[:8] != PLWE_MAGIC or len(raw) < 64:
        raise ValueError("invalid BLINDCORE_MODE2_CT_V1 header")
    _, _, _, _, _, _, _, seed_a, plen, stored_crc = struct.unpack(
        "<HBB I QQQ 16s II".replace(" ", ""), raw[8:64]
    )
    if len(raw) != 64 + plen:
        raise ValueError(f"payload len mismatch: {len(raw)} vs {64 + plen}")
    if crc32c(raw[:60] + raw[64:]) != stored_crc:
        raise ValueError("crc mismatch")
    payload = raw[64:]
    ifb = int.from_bytes
    if plen == 16:
        b = ifb(payload, "little")
        dot = 0
        for ctr in range(PLWE_D0_DIM // 2):
            v0, v1 = _expand_pair(seed_a, ctr)
            dot += sk[ctr * 2] * v0 + sk[ctr * 2 + 1] * v1
    elif plen == D0_EXPANDED_BYTES:
        dot = 0
        for i in range(PLWE_D0_DIM):
            si = sk[i]
            if si:
                off = i * 16
                ai = ifb(payload[off:off + 16], "little")
                dot += ai if si == 1 else -ai
        b = ifb(payload[PLWE_D0_DIM * 16:], "little")
    else:
        raise ValueError(f"unexpected payload len {plen}")
    diff = (b - dot) % PLWE_Q0
    if diff > PLWE_Q0 // 2:
        rem = (PLWE_Q0 - diff) % CRT6_M
        raw_m = 0 if rem == 0 else (CRT6_M - rem)
    else:
        raw_m = diff % CRT6_M
    return raw_m - CRT6_M if raw_m > CRT6_M // 2 else raw_m


def _pct(vals: list[float], q: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, math.ceil(q * len(s)) - 1))
    return round(s[idx], 3)


def _rss_mib(pid: int) -> float:
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="ascii").splitlines():
            if line.startswith("VmRSS:"):
                return round(int(line.split()[1]) / 1024.0, 2)
    except OSError:
        pass
    return 0.0


def _http_post(port: int, path: str, body: bytes, token: str, timeout: float = 120.0) -> tuple[int, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        hdrs = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Content-Length": str(len(body)),
        }
        conn.request("POST", path, body=body, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def _scan_bytes_for_needles(blob: bytes, needles: list[tuple[str, bytes]]) -> dict[str, int]:
    hits: dict[str, int] = {}
    for label, pat in needles:
        c = blob.count(pat)
        if c:
            hits[label] = hits.get(label, 0) + c
    return hits


def run_mode2_audit(port: int, pid: int, data_dir: Path, token: str) -> dict[str, Any]:
    sk_seed = bytes.fromhex("5a17e2c904b83f11d6a50e729c3b81f4" * 2)
    sk_seed_hex = sk_seed.hex().encode("ascii")
    sk = generate_sk(sk_seed)
    sk_packed = bytes((x + 1) for x in sk)

    # Unmistakable sentinel integers (encoded as decimal ASCII and LE64/BE64 bytes)
    sentinel_vals = [9876543210123, 8192736455463, 7351928460197]
    needles: list[tuple[str, bytes]] = [
        ("sk_seed_raw", sk_seed),
        ("sk_seed_hex", sk_seed_hex),
        ("sk_packed", sk_packed),
    ]
    for idx, sv in enumerate(sentinel_vals):
        needles.append((f"sentinel_{idx}_ascii", str(sv).encode("ascii")))
        needles.append((f"sentinel_{idx}_le64", struct.pack("<q", sv)))
        needles.append((f"sentinel_{idx}_be64", struct.pack(">q", sv)))

    # 1. Fail-closed seal_values check + COUNT op probe
    tbl_check = "m2_check_tbl"
    st, raw = _http_post(port, "/api/v1/blind/table", json.dumps({"table": tbl_check, "columns": [{"name": "amt", "kind": "blind_add"}]}).encode("ascii"), token)
    if st != 200:
        raise RuntimeError(f"Mode2 create check tbl failed: {st} {raw!r}")
    seal_st, seal_raw = _http_post(port, "/api/v1/blind/ingest", json.dumps({"table": tbl_check, "rows": [{"seal_values": {"amt": 42}}]}).encode("ascii"), token)
    count_st, count_raw = _http_post(port, "/api/v1/blind/query", json.dumps({"table": tbl_check, "op": "COUNT", "column": "amt"}).encode("ascii"), token)

    scales: dict[str, Any] = {}
    wire_leaks_total: dict[str, int] = {}
    disk_leaks_total: dict[str, int] = {}
    batch_size = 500
    workers = min(20, os.cpu_count() or 8)

    for n_rows, q_plan in [(10_000, [(1, 20), (16, 48), (64, 128)]), (100_000, [(1, 10), (16, 32), (64, 64)])]:
        print(f"    [Mode2] Preparing n_rows={n_rows} (workers={workers})...", flush=True)
        tbl = f"m2_scale_{n_rows}"
        vals = [(i * 13 + 7) % 10000 for i in range(n_rows)]
        for s_i, sv in enumerate(sentinel_vals):
            vals[s_i * 17] = sv
        expected_sum = sum(vals)

        st, raw = _http_post(port, "/api/v1/blind/table", json.dumps({"table": tbl, "columns": [{"name": "amt", "kind": "blind_add"}]}).encode("ascii"), token)
        if st != 200:
            raise RuntimeError(f"Mode2 create {tbl} failed: {st} {raw!r}")

        t0 = time.perf_counter()
        cts = encrypt_parallel(sk, vals, workers=workers)
        enc_s = round(time.perf_counter() - t0, 3)

        t1 = time.perf_counter()
        wire_bytes = 0
        scale_wire_leaks: dict[str, int] = {}
        for base in range(0, n_rows, batch_size):
            end = min(base + batch_size, n_rows)
            body = json.dumps({"table": tbl, "rows": [{"ciphertexts_hex": {"amt": cts[i]}} for i in range(base, end)]}, separators=(",", ":")).encode("ascii")
            wire_bytes += len(body)
            lh = _scan_bytes_for_needles(body, needles)
            for k, v in lh.items():
                scale_wire_leaks[k] = scale_wire_leaks.get(k, 0) + v
                wire_leaks_total[k] = wire_leaks_total.get(k, 0) + v
            st, raw = _http_post(port, "/api/v1/blind/ingest", body, token)
            if st != 200:
                raise RuntimeError(f"Mode2 ingest {tbl} batch {base} failed: {st} {raw!r}")
            rec = json.loads(raw)
            assert rec.get("plaintext_stored") is False
        ing_s = round(time.perf_counter() - t1, 3)

        # Single SUM parity check + decrypt timing
        q_body = json.dumps({"table": tbl, "op": "SUM", "column": "amt"}).encode("ascii")
        tq = time.perf_counter()
        qst, qraw = _http_post(port, "/api/v1/blind/query", q_body, token)
        single_ms = round((time.perf_counter() - tq) * 1000.0, 3)
        if qst != 200:
            raise RuntimeError(f"Mode2 SUM {tbl} failed: {qst} {qraw!r}")
        j0 = json.loads(qraw)
        td = time.perf_counter()
        dec_sum = decrypt_frame_hex(sk, j0["ct_result_hex"])
        dec_ms = round((time.perf_counter() - td) * 1000.0, 3)
        rows_scanned = int(j0["rows_scanned"])

        # Benchmark SUM at C=1, C=16, C=64
        conc_rows: list[dict[str, Any]] = []
        print(f"    [Mode2] n_rows={n_rows} enc={enc_s}s ing={ing_s}s single_eval={single_ms}ms parity={dec_sum == expected_sum}", flush=True)
        for conc, total_q in q_plan:
            per_w = [total_q // conc + (1 if i < (total_q % conc) else 0) for i in range(conc)]
            lats: list[list[float]] = [[] for _ in range(conc)]
            errs = [0] * conc
            barrier = threading.Barrier(conc)
            t_start = [0.0]

            def _worker(wid: int) -> None:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=180.0)
                try:
                    barrier.wait()
                    if wid == 0:
                        t_start[0] = time.perf_counter()
                    loc_l = lats[wid]
                    loc_e = 0
                    hdrs = {"Authorization": f"Bearer {token}", "Content-Type": "application/json", "Content-Length": str(len(q_body))}
                    for _ in range(per_w[wid]):
                        s0 = time.perf_counter()
                        try:
                            conn.request("POST", "/api/v1/blind/query", body=q_body, headers=hdrs)
                            resp = conn.getresponse()
                            rbytes = resp.read()
                            dt = (time.perf_counter() - s0) * 1000.0
                            if resp.status == 200:
                                loc_l.append(dt)
                            else:
                                loc_e += 1
                        except Exception:
                            loc_e += 1
                            conn.close()
                            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=180.0)
                    errs[wid] = loc_e
                finally:
                    conn.close()

            threads = [threading.Thread(target=_worker, args=(i,), daemon=True) for i in range(conc)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=300)
            elapsed = max(time.perf_counter() - t_start[0], 1e-6)
            all_l = [x for xs in lats for x in xs]
            conc_rows.append({
                "concurrency": conc,
                "queries": total_q,
                "ok": len(all_l),
                "errors": sum(errs),
                "duration_s": round(elapsed, 3),
                "rps": round(len(all_l) / elapsed, 2),
                "p50_ms": _pct(all_l, 0.50),
                "p95_ms": _pct(all_l, 0.95),
                "p99_ms": _pct(all_l, 0.99),
                "max_ms": round(max(all_l), 3) if all_l else 0.0,
            })

        scales[str(n_rows)] = {
            "rows": n_rows,
            "encrypt_s": enc_s,
            "ingest_s": ing_s,
            "wire_bytes_total": wire_bytes,
            "wire_leaks": scale_wire_leaks,
            "single_eval_ms": single_ms,
            "client_decrypt_ms": dec_ms,
            "result_ct_bytes": len(j0["ct_result_hex"]) // 2,
            "rows_scanned": rows_scanned,
            "expected_sum": expected_sum,
            "decrypted_sum": dec_sum,
            "exact_sum_ok": (dec_sum == expected_sum and rows_scanned == n_rows),
            "server_returned_decrypted_aggregate": j0.get("decrypted_aggregate") is not None,
            "server_rss_mib": _rss_mib(pid),
            "concurrency_sweep": conc_rows,
        }

    # Scan server data_dir files for any key or sentinel plaintext
    scanned_files = 0
    for root, _, files in os.walk(data_dir):
        for fn in files:
            p = Path(root) / fn
            try:
                sz = p.stat().st_size
                if sz == 0:
                    continue
                scanned_files += 1
                with p.open("rb") as fh:
                    while True:
                        chunk = fh.read(4 * 1024 * 1024)
                        if not chunk:
                            break
                        lh = _scan_bytes_for_needles(chunk, needles)
                        for k, v in lh.items():
                            disk_leaks_total[k] = disk_leaks_total.get(k, 0) + v
            except OSError:
                continue

    return {
        "seal_values_http_status": seal_st,
        "seal_values_body": seal_raw.decode("utf-8", "replace")[:200],
        "count_op_http_status": count_st,
        "count_op_body": count_raw.decode("utf-8", "replace")[:200],
        "wire_leaks_total": wire_leaks_total,
        "disk_files_scanned": scanned_files,
        "disk_leaks_total": disk_leaks_total,
        "scales": scales,
    }
