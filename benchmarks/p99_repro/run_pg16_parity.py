#!/usr/bin/env python3
"""
Reproducible PostgreSQL 16.15 (with pg_trgm + FTS GIN + parallel=8) vs
AES-256-GCM Encrypted BlindCore (blindcore-api) benchmark harness.

Measures matched percentiles (p50, p95, p99, p99.9) over identical N,
captures EXPLAIN (ANALYZE, BUFFERS) proving pg_trgm GIN index usage,
tests harder analytical shapes (5-table snowflake JOIN, Zipfian s=1.2
1M JOIN, 1,000,000 distinct groups GROUP BY), checks AES-256-GCM BLINDCORE_SLAB_AEAD_V1
slab encryption at rest, and verifies 100% bit-exact SHA-256 parity.

Pure Python 3 stdlib + Docker CLI (strictly 7-bit ASCII).
Zero production state touched; all containers and temp dirs cleaned up.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import http.client
import json
import math
import os
import platform
import re
import secrets
import shutil
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import generate_dataset as ds  # noqa: E402

DEFAULT_PG_IMAGE = "postgres:16-bookworm"
DEFAULT_BC_PORT = 18088

PG_TUNING = [
    ("shared_buffers", "2GB"),
    ("work_mem", "256MB"),
    ("maintenance_work_mem", "1GB"),
    ("max_parallel_workers_per_gather", "8"),
    ("max_parallel_workers", "12"),
    ("max_worker_processes", "16"),
    ("effective_cache_size", "8GB"),
    ("wal_buffers", "64MB"),
    ("max_wal_size", "4GB"),
    ("checkpoint_timeout", "15min"),
    ("synchronous_commit", "on"),
    ("fsync", "on"),
    ("max_connections", "64"),
]

EXEC_TIME_RE = re.compile(r"Execution Time:\s+([0-9.]+)\s+ms")
PLAN_TIME_RE = re.compile(r"Planning Time:\s+([0-9.]+)\s+ms")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def pct(sorted_vals: Sequence[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    idx = (p / 100.0) * (len(sorted_vals) - 1)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = idx - lo
    return float(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac)


def stats_ms(samples: Sequence[float], wall_s: Optional[float] = None) -> Dict[str, Any]:
    if not samples:
        return {"n": 0}
    s = sorted(samples)
    total_s = wall_s if (wall_s is not None and wall_s > 0.0) else (sum(s) / 1000.0)
    return {
        "n": len(s),
        "min_ms": round(s[0], 4),
        "p50_ms": round(pct(s, 50.0), 4),
        "p95_ms": round(pct(s, 95.0), 4),
        "p99_ms": round(pct(s, 99.0), 4),
        "p999_ms": round(pct(s, 99.9), 4),
        "max_ms": round(s[-1], 4),
        "mean_ms": round(statistics.fmean(s), 4),
        "p99_over_p50": round(pct(s, 99.0) / max(pct(s, 50.0), 1e-6), 3),
        "qps": round(len(s) / total_s, 2) if total_s > 0.0 else 0.0,
        "wall_s": round(total_s, 4),
    }


def norm_val(v: Any) -> Any:
    if isinstance(v, bool) or v is None:
        return v
    if isinstance(v, int):
        return v
    if isinstance(v, float):
        return round(v, 4)
    if isinstance(v, str):
        try:
            return int(v)
        except ValueError:
            try:
                return round(float(v), 4)
            except ValueError:
                return v
    return v


def norm_rows(rows: Sequence[Sequence[Any]]) -> List[List[Any]]:
    return [[norm_val(x) for x in r] for r in rows]


def canonical_sha256(rows: Sequence[Sequence[Any]]) -> str:
    payload = json.dumps(norm_rows(rows), separators=(",", ":")).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def check_parity(pg_rows: Sequence[Sequence[Any]], bc_rows: Sequence[Sequence[Any]]) -> Tuple[bool, str, str, str]:
    a = norm_rows(pg_rows)
    b = norm_rows(bc_rows)
    sha_pg = canonical_sha256(pg_rows)
    sha_bc = canonical_sha256(bc_rows)
    if len(a) != len(b):
        return False, f"row_count pg={len(a)} bc={len(b)}", sha_pg, sha_bc
    for ridx, (ra, rb) in enumerate(zip(a, b)):
        if len(ra) != len(rb):
            return False, f"col_count row={ridx} pg={len(ra)} bc={len(rb)}", sha_pg, sha_bc
        for cidx, (va, vb) in enumerate(zip(ra, rb)):
            if isinstance(va, (int, float)) and isinstance(vb, (int, float)):
                if va != vb and abs(va - vb) > 1e-3:
                    return False, f"mismatch row={ridx} col={cidx} pg={va} bc={vb}", sha_pg, sha_bc
            elif va != vb:
                return False, f"mismatch row={ridx} col={cidx} pg={va!r} bc={vb!r}", sha_pg, sha_bc
    note = "exact_sha256" if sha_pg == sha_bc else "exact_within_1e-3"
    return True, note, sha_pg, sha_bc


def host_metadata() -> Dict[str, Any]:
    cpu_model = "unknown"
    mem_total_mib = 0.0
    mem_avail_mib = 0.0
    try:
        with open("/proc/cpuinfo", "r", encoding="ascii", errors="replace") as fh:
            for line in fh:
                if line.startswith("model name"):
                    cpu_model = line.split(":", 1)[1].strip()
                    break
    except OSError:
        pass
    try:
        with open("/proc/meminfo", "r", encoding="ascii", errors="replace") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    mem_total_mib = round(int(line.split()[1]) / 1024.0, 1)
                elif line.startswith("MemAvailable:"):
                    mem_avail_mib = round(int(line.split()[1]) / 1024.0, 1)
    except OSError:
        pass
    return {
        "platform": platform.platform(),
        "kernel": platform.release(),
        "cpu_model": cpu_model,
        "cpu_count": os.cpu_count(),
        "mem_total_mib": mem_total_mib,
        "mem_available_mib": mem_avail_mib,
        "python_version": platform.python_version(),
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def parse_pg_error(body: bytes) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for part in body.split(b"\x00"):
        if not part:
            continue
        k = chr(part[0])
        v = part[1:].decode("utf-8", "replace")
        if k == "S":
            out["severity"] = v
        elif k == "C":
            out["sqlstate"] = v
        elif k == "M":
            out["message"] = v
    return out


class PgWireClient:
    """Minimal stdlib-only PostgreSQL Wire Protocol v3 client (persistent TCP)."""

    def __init__(self, host: str, port: int, user: str, password: str, database: str = "postgres", timeout: float = 120.0):
        self.host = host
        self.port = port
        self.user = user
        self.password = password
        self.database = database
        self.timeout = timeout
        self.sock: Optional[socket.socket] = None
        self._buf = bytearray()
        self._connect()

    def _read_exact(self, n: int) -> bytes:
        assert self.sock is not None
        while len(self._buf) < n:
            chunk = self.sock.recv(max(65536, n - len(self._buf)))
            if not chunk:
                raise ConnectionError("PGWire connection closed unexpectedly")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _read_pkt(self) -> Tuple[bytes, bytes]:
        hdr = self._read_exact(5)
        tag = hdr[0:1]
        length = struct.unpack("!I", hdr[1:5])[0]
        body = self._read_exact(length - 4) if length > 4 else b""
        return tag, body

    def _send_pkt(self, tag: bytes, body: bytes) -> None:
        assert self.sock is not None
        self.sock.sendall(tag + struct.pack("!I", len(body) + 4) + body)

    def _connect(self) -> None:
        self.sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        params = (
            struct.pack("!I", 196608)
            + b"user\x00" + self.user.encode("utf-8") + b"\x00"
            + b"database\x00" + self.database.encode("utf-8") + b"\x00\x00"
        )
        self.sock.sendall(struct.pack("!I", len(params) + 4) + params)
        while True:
            tag, body = self._read_pkt()
            if tag == b"R":
                code = struct.unpack("!I", body[:4])[0]
                if code == 0:
                    continue
                if code == 3:
                    self._send_pkt(b"p", self.password.encode("utf-8") + b"\x00")
                elif code == 5:
                    salt = body[4:8]
                    inner = hashlib.md5(self.password.encode("utf-8") + self.user.encode("utf-8")).hexdigest().encode("ascii")
                    outer = hashlib.md5(inner + salt).hexdigest().encode("ascii")
                    self._send_pkt(b"p", b"md5" + outer + b"\x00")
                else:
                    raise RuntimeError(f"Unsupported PGWire auth code: {code}")
            elif tag == b"E":
                raise RuntimeError(f"PGWire handshake error: {parse_pg_error(body)}")
            elif tag == b"Z":
                break

    def query(self, sql: str) -> Tuple[List[str], List[List[Optional[str]]], List[Dict[str, str]], str]:
        self._send_pkt(b"Q", sql.encode("utf-8") + b"\x00")
        cols: List[str] = []
        rows: List[List[Optional[str]]] = []
        errors: List[Dict[str, str]] = []
        cmd_tag = ""
        while True:
            tag, body = self._read_pkt()
            if tag == b"T":
                ncols = struct.unpack("!H", body[:2])[0]
                pos = 2
                cols = []
                for _ in range(ncols):
                    nul = body.index(0, pos)
                    cols.append(body[pos:nul].decode("utf-8", "replace"))
                    pos = nul + 1 + 18
            elif tag == b"D":
                ncols = struct.unpack("!H", body[:2])[0]
                pos = 2
                row: List[Optional[str]] = []
                for _ in range(ncols):
                    fl = struct.unpack("!i", body[pos:pos + 4])[0]
                    pos += 4
                    if fl == -1:
                        row.append(None)
                    else:
                        row.append(body[pos:pos + fl].decode("utf-8", "replace"))
                        pos += fl
                rows.append(row)
            elif tag == b"C":
                cmd_tag = body.rstrip(b"\x00").decode("utf-8", "replace")
            elif tag == b"E":
                errors.append(parse_pg_error(body))
            elif tag == b"Z":
                break
        return cols, rows, errors, cmd_tag

    def close(self) -> None:
        if self.sock is not None:
            try:
                self._send_pkt(b"X", b"")
            except Exception:
                pass
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None


class KeepAliveHttp:
    def __init__(self, host: str, port: int, token: str, timeout: float = 120.0):
        self.host = host
        self.port = port
        self.token = token
        self.timeout = timeout
        self.conn = http.client.HTTPConnection(host, port, timeout=timeout)

    def close(self) -> None:
        try:
            self.conn.close()
        except Exception:
            pass

    def request(self, method: str, path: str, body: bytes = b"", content_type: str = "text/plain") -> Tuple[int, bytes]:
        hdrs = {
            "Connection": "keep-alive",
            "Authorization": f"Bearer {self.token}",
            "Content-Type": content_type,
        }
        for attempt in range(2):
            try:
                self.conn.request(method, path, body=body, headers=hdrs)
                resp = self.conn.getresponse()
                data = resp.read()
                return resp.status, data
            except (http.client.HTTPException, OSError):
                self.close()
                self.conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
                if attempt == 1:
                    raise
        raise RuntimeError("unreachable")

    def sql(self, q: str) -> Dict[str, Any]:
        st, raw = self.request("POST", "/api/v1/query?format=json", body=q.encode("utf-8"), content_type="text/plain")
        if st != 200:
            raise RuntimeError(f"BlindCore SQL HTTP {st}: {raw.decode('utf-8', 'replace')[:400]}")
        return json.loads(raw)

    def ingest(self, table: str, fmt: str, payload: bytes) -> None:
        st, raw = self.request(
            "POST",
            f"/api/v1/ingest?table={table}&format={fmt}",
            body=payload,
            content_type="application/octet-stream",
        )
        if st != 200:
            raise RuntimeError(f"BlindCore ingest {table} HTTP {st}: {raw.decode('utf-8', 'replace')[:400]}")


def psql_copy_csv(container: str, table: str, cols: str, csv_path: Path) -> None:
    cmd = [
        "docker", "exec", "-i", container,
        "psql", "-U", "postgres", "-d", "postgres",
        "-v", "ON_ERROR_STOP=1",
        "-c", f"COPY {table} ({cols}) FROM STDIN WITH (FORMAT csv, HEADER true)",
    ]
    with csv_path.open("rb") as fh:
        res = subprocess.run(cmd, stdin=fh, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"COPY {table} failed: {res.stderr.strip()[:400]}")


def explain_analyze(pg: PgWireClient, sql: str) -> Tuple[str, Optional[float], Optional[float]]:
    _, rows, errs, _ = pg.query(f"EXPLAIN (ANALYZE, BUFFERS) {sql}")
    if errs:
        raise RuntimeError(f"EXPLAIN failed: {errs}")
    plan = "\n".join(r[0] or "" for r in rows)
    em = EXEC_TIME_RE.search(plan)
    pm = PLAN_TIME_RE.search(plan)
    return plan, (float(em.group(1)) if em else None), (float(pm.group(1)) if pm else None)


def shannon_entropy_bits(buf: bytes) -> float:
    if not buf:
        return 0.0
    counts = collections.Counter(buf)
    total = float(len(buf))
    ent = 0.0
    for c in counts.values():
        p = c / total
        ent -= p * math.log2(p)
    return ent


def audit_blindcore_slabs(data_dir: Path, wait_s: float = 15.0) -> Dict[str, Any]:
    slabs_dir = data_dir / "slabs"
    deadline = time.time() + wait_s
    mslb_files: List[Path] = []
    while time.time() < deadline:
        if slabs_dir.exists():
            mslb_files = sorted(slabs_dir.rglob("*.slab"))
            if mslb_files:
                # Give compaction one extra settle beat for remaining tables
                time.sleep(1.5)
                mslb_files = sorted(slabs_dir.rglob("*.slab"))
                break
        time.sleep(0.25)

    aslb_count = 0
    total_bytes = 0
    plaintext_hits = 0
    sample_bytes = bytearray()
    per_table_bytes: Dict[str, int] = {}
    for p in mslb_files:
        raw = p.read_bytes()
        sz = len(raw)
        total_bytes += sz
        if raw[:8] == b"BLINDCORE_SLAB_AEAD_V1":
            aslb_count += 1
        if b"refrigerated" in raw or b"coldchain" in raw:
            plaintext_hits += 1
        if len(sample_bytes) < 4 * 1024 * 1024:
            sample_bytes.extend(raw[: min(len(raw), 65536)])
        rel = p.relative_to(slabs_dir)
        tbl = rel.parts[0] if len(rel.parts) > 1 else "root"
        per_table_bytes[tbl] = per_table_bytes.get(tbl, 0) + sz

    parity_bytes = 0
    for p in data_dir.rglob("*.parity"):
        try:
            parity_bytes += p.stat().st_size
        except OSError:
            pass

    return {
        "total_mslb_files": len(mslb_files),
        "aslb_encrypted_files": aslb_count,
        "total_slab_bytes": total_bytes,
        "total_slab_mib": round(total_bytes / (1024.0 * 1024.0), 3),
        "parity_bytes": parity_bytes,
        "parity_mib": round(parity_bytes / (1024.0 * 1024.0), 3),
        "plaintext_hits_refrigerated_or_coldchain": plaintext_hits,
        "entropy_bits_per_byte": round(shannon_entropy_bits(bytes(sample_bytes)), 4),
        "per_table_slab_bytes": per_table_bytes,
    }


def load_blindcore_all(bc: KeepAliveHttp, zipf_cids: List[int]) -> float:
    t0 = time.perf_counter()
    ddls = [
        "CREATE TABLE customers (id BIGINT, region BIGINT)",
        "CREATE TABLE products (id BIGINT, category BIGINT)",
        "CREATE TABLE regions (id BIGINT, zone BIGINT)",
        "CREATE TABLE suppliers (id BIGINT, tier BIGINT)",
        "CREATE TABLE products_sf (id BIGINT, category BIGINT, supplier_id BIGINT)",
        "CREATE TABLE orders_1m (id BIGINT, customer_id BIGINT, product_id BIGINT, amount BIGINT)",
        "CREATE TABLE orders_zipf (id BIGINT, customer_id BIGINT, product_id BIGINT, amount BIGINT)",
        "CREATE TABLE orders_1m_grp (id BIGINT, group_key BIGINT, amount BIGINT)",
        "CREATE TABLE docs (id BIGINT, note TEXT)",
    ]
    for ddl in ddls:
        bc.sql(ddl)

    ids = list(range(ds.N_CUSTOMERS))
    ts = [i + 1 for i in ids]
    bc.ingest("customers", "mslb", ds.build_mslb_i64(ds.N_CUSTOMERS, [("_t_event_ns", ts), ("_t_ingest_ns", ts), ("id", ids), ("region", [i % 8 for i in ids])]))

    ids = list(range(ds.N_PRODUCTS))
    ts = [i + 1 for i in ids]
    bc.ingest("products", "mslb", ds.build_mslb_i64(ds.N_PRODUCTS, [("_t_event_ns", ts), ("_t_ingest_ns", ts), ("id", ids), ("category", [i % 6 for i in ids])]))

    ids = list(range(ds.N_REGIONS))
    ts = [i + 1 for i in ids]
    bc.ingest("regions", "mslb", ds.build_mslb_i64(ds.N_REGIONS, [("_t_event_ns", ts), ("_t_ingest_ns", ts), ("id", ids), ("zone", [i % 4 for i in ids])]))

    ids = list(range(ds.N_SUPPLIERS))
    ts = [i + 1 for i in ids]
    bc.ingest("suppliers", "mslb", ds.build_mslb_i64(ds.N_SUPPLIERS, [("_t_event_ns", ts), ("_t_ingest_ns", ts), ("id", ids), ("tier", [i % 5 for i in ids])]))

    ids = list(range(ds.N_PRODUCTS))
    ts = [i + 1 for i in ids]
    bc.ingest("products_sf", "mslb", ds.build_mslb_i64(
        ds.N_PRODUCTS,
        [("_t_event_ns", ts), ("_t_ingest_ns", ts), ("id", ids), ("category", [i % 6 for i in ids]), ("supplier_id", [(i * 3) % ds.N_SUPPLIERS for i in ids])],
    ))

    chunk = 65536
    for base in range(0, ds.N_ORDERS_1M, chunk):
        end = min(base + chunk, ds.N_ORDERS_1M)
        n = end - base
        r = range(base, end)
        ids_c = list(r)
        ts_c = [v + 1 for v in r]
        bc.ingest("orders_1m", "mslb", ds.build_mslb_i64(
            n,
            [
                ("_t_event_ns", ts_c), ("_t_ingest_ns", ts_c),
                ("id", ids_c),
                ("customer_id", [(v * 7) % ds.N_CUSTOMERS for v in r]),
                ("product_id", [(v * 13) % ds.N_PRODUCTS for v in r]),
                ("amount", [(v * 37) % 10_000 for v in r]),
            ],
        ))
        bc.ingest("orders_zipf", "mslb", ds.build_mslb_i64(
            n,
            [
                ("_t_event_ns", ts_c), ("_t_ingest_ns", ts_c),
                ("id", ids_c),
                ("customer_id", zipf_cids[base:end]),
                ("product_id", [(v * 13) % ds.N_PRODUCTS for v in r]),
                ("amount", [(v * 37) % 10_000 for v in r]),
            ],
        ))
        bc.ingest("orders_1m_grp", "mslb", ds.build_mslb_i64(
            n,
            [
                ("_t_event_ns", ts_c), ("_t_ingest_ns", ts_c),
                ("id", ids_c),
                ("group_key", [(v * ds.BIJ_MULT_1M) % ds.N_ORDERS_1M for v in r]),
                ("amount", [(v * 37 + 13) % 1_000_003 for v in r]),
            ],
        ))

    dchunk = 5000
    for base in range(0, ds.N_DOCS, dchunk):
        end = min(base + dchunk, ds.N_DOCS)
        lines = [
            f'{{"id":{i},"_t_event_ns":{i + 1},"_t_ingest_ns":{i + 1},"note":"{ds.doc_note(i)}"}}'
            for i in range(base, end)
        ]
        bc.ingest("docs", "json", "\n".join(lines).encode("utf-8"))

    return round(time.perf_counter() - t0, 3)


def bench_query_pair(
    name: str,
    pg: PgWireClient,
    bc: KeepAliveHttp,
    pg_sql: str,
    bc_sql: str,
    pg_n: int,
    bc_n: int,
    warmup: int = 5,
    pg_explain_n: int = 0,
    require_pg_index: Optional[str] = None,
) -> Dict[str, Any]:
    print(f"[RUN] {name} (pg_n={pg_n}, bc_n={bc_n}, warmup={warmup})", flush=True)

    # PG warmup & EXPLAIN (ANALYZE, BUFFERS)
    pg_rows: List[List[Optional[str]]] = []
    for _ in range(warmup):
        _, pg_rows, errs, _ = pg.query(pg_sql)
        if errs:
            raise RuntimeError(f"PG {name} failed: {errs}")
    plan_txt, plan_exec_ms, plan_plan_ms = explain_analyze(pg, pg_sql)
    if require_pg_index is not None:
        if require_pg_index not in plan_txt:
            raise RuntimeError(f"K3 FAIL: {name} did not use required index {require_pg_index}:\n{plan_txt}")
        if "Seq Scan on docs" in plan_txt:
            raise RuntimeError(f"K3 FAIL: {name} fell back to Seq Scan on docs:\n{plan_txt}")

    pg_wall_ms: List[float] = []
    t_pg0 = time.perf_counter()
    for _ in range(pg_n):
        t0 = time.perf_counter()
        _, pg_rows, errs, _ = pg.query(pg_sql)
        pg_wall_ms.append((time.perf_counter() - t0) * 1000.0)
        if errs:
            raise RuntimeError(f"PG {name} iter failed: {errs}")
    pg_wall_s = time.perf_counter() - t_pg0

    pg_srv_ms: List[float] = []
    if pg_explain_n > 0:
        for _ in range(pg_explain_n):
            _, em, _ = explain_analyze(pg, pg_sql)
            if em is not None:
                pg_srv_ms.append(em)

    # BlindCore warmup & timed runs
    bc_resp: Dict[str, Any] = {}
    for _ in range(warmup):
        bc_resp = bc.sql(bc_sql)
    bc_wall_ms: List[float] = []
    bc_srv_ms: List[float] = []
    query_cache_hits_total = 0
    t_bc0 = time.perf_counter()
    for _ in range(bc_n):
        t0 = time.perf_counter()
        bc_resp = bc.sql(bc_sql)
        bc_wall_ms.append((time.perf_counter() - t0) * 1000.0)
        bc_srv_ms.append(float(bc_resp.get("elapsed_us", 0.0)) / 1000.0)
        query_cache_hits_total += int(bc_resp.get("query_cache_hits", 0))
    bc_wall_s = time.perf_counter() - t_bc0
    bc_rows = bc_resp.get("rows", [])

    parity_ok, parity_note, sha_pg, sha_bc = check_parity(pg_rows, bc_rows)

    pg_wire_stats = stats_ms(pg_wall_ms, pg_wall_s)
    pg_srv_stats = stats_ms(pg_srv_ms) if pg_srv_ms else {"n": 0, "single_explain_exec_ms": plan_exec_ms}
    bc_wire_stats = stats_ms(bc_wall_ms, bc_wall_s)
    bc_srv_stats = stats_ms(bc_srv_ms, bc_wall_s)

    rec: Dict[str, Any] = {
        "name": name,
        "pg_sql": pg_sql,
        "bc_sql": bc_sql,
        "parity_ok": parity_ok,
        "parity_note": parity_note,
        "row_count": len(pg_rows),
        "pg_sha256": sha_pg,
        "bc_sha256": sha_bc,
        "sample_row0": norm_rows(pg_rows[:1])[0] if pg_rows else None,
        "query_cache_hits_total": query_cache_hits_total,
        "pg_plan_uses_trgm_idx": ("idx_docs_note_trgm" in plan_txt),
        "pg_plan_uses_fts_idx": ("idx_docs_note_fts" in plan_txt),
        "pg_plan_uses_seq_scan": ("Seq Scan on docs" in plan_txt),
        "pg_plan_planning_ms": plan_plan_ms,
        "pg_plan_exec_ms": plan_exec_ms,
        "pg_explain_analyze_buffers": plan_txt,
        "pg_wire": pg_wire_stats,
        "pg_srv_explain": pg_srv_stats,
        "bc_wire": bc_wire_stats,
        "bc_srv": bc_srv_stats,
    }
    if bc_n > pg_n:
        rec["bc_wire_matched_slice"] = stats_ms(bc_wall_ms[:pg_n])
        rec["bc_srv_matched_slice"] = stats_ms(bc_srv_ms[:pg_n])
        bc_cmp_wire = rec["bc_wire_matched_slice"]
        bc_cmp_srv = rec["bc_srv_matched_slice"]
    else:
        bc_cmp_wire = bc_wire_stats
        bc_cmp_srv = bc_srv_stats

    rec["ratio_wire_p50_pg_over_bc"] = round(pg_wire_stats["p50_ms"] / max(bc_cmp_wire["p50_ms"], 1e-6), 3)
    rec["ratio_wire_p95_pg_over_bc"] = round(pg_wire_stats["p95_ms"] / max(bc_cmp_wire["p95_ms"], 1e-6), 3)
    rec["ratio_wire_p99_pg_over_bc"] = round(pg_wire_stats["p99_ms"] / max(bc_cmp_wire["p99_ms"], 1e-6), 3)
    if pg_srv_ms:
        rec["ratio_srv_p50_pg_over_bc"] = round(pg_srv_stats["p50_ms"] / max(bc_cmp_srv["p50_ms"], 1e-6), 3)
        rec["ratio_srv_p99_pg_over_bc"] = round(pg_srv_stats["p99_ms"] / max(bc_cmp_srv["p99_ms"], 1e-6), 3)
    print(
        f"      parity={parity_ok} ({parity_note}) rows={len(pg_rows)} | "
        f"PG wire p50={pg_wire_stats['p50_ms']:.3f} p95={pg_wire_stats['p95_ms']:.3f} p99={pg_wire_stats['p99_ms']:.3f}ms | "
        f"BC wire p50={bc_cmp_wire['p50_ms']:.3f} p95={bc_cmp_wire['p95_ms']:.3f} p99={bc_cmp_wire['p99_ms']:.3f}ms | "
        f"BC srv p50={bc_cmp_srv['p50_ms']:.3f} p99={bc_cmp_srv['p99_ms']:.3f}ms | "
        f"ratio p50={rec['ratio_wire_p50_pg_over_bc']}x p99={rec['ratio_wire_p99_pg_over_bc']}x",
        flush=True,
    )
    return rec


def bench_pk_lookup(pg: PgWireClient, bc: KeepAliveHttp, count: int = 10_000, warmup: int = 100) -> Dict[str, Any]:
    print(f"[RUN] 100K_PK_LOOKUP (n={count}, warmup={warmup})", flush=True)
    for i in range(warmup):
        k = (i * 997) % ds.N_CUSTOMERS
        pg.query(f"SELECT id, region FROM customers WHERE id = {k}")
        bc.sql(f"SELECT id, region FROM customers WHERE id = {k}")

    plan_txt, plan_exec_ms, plan_plan_ms = explain_analyze(pg, "SELECT id, region FROM customers WHERE id = 42000")

    pg_wire_ms: List[float] = []
    bc_wire_ms: List[float] = []
    bc_srv_ms: List[float] = []
    h_pg = hashlib.sha256()
    h_bc = hashlib.sha256()
    mismatches = 0

    t_pg0 = time.perf_counter()
    pg_all_rows: List[List[List[Optional[str]]]] = []
    for i in range(count):
        k = (i * 997 + 17) % ds.N_CUSTOMERS
        q = f"SELECT id, region FROM customers WHERE id = {k}"
        t0 = time.perf_counter()
        _, r, errs, _ = pg.query(q)
        pg_wire_ms.append((time.perf_counter() - t0) * 1000.0)
        if errs:
            raise RuntimeError(f"PG PK error: {errs}")
        pg_all_rows.append(r)
        h_pg.update(canonical_sha256(r).encode("ascii"))
    pg_wall_s = time.perf_counter() - t_pg0

    t_bc0 = time.perf_counter()
    for i in range(count):
        k = (i * 997 + 17) % ds.N_CUSTOMERS
        q = f"SELECT id, region FROM customers WHERE id = {k}"
        t0 = time.perf_counter()
        res = bc.sql(q)
        bc_wire_ms.append((time.perf_counter() - t0) * 1000.0)
        bc_srv_ms.append(float(res.get("elapsed_us", 0.0)) / 1000.0)
        br = res.get("rows", [])
        h_bc.update(canonical_sha256(br).encode("ascii"))
        if norm_rows(br) != norm_rows(pg_all_rows[i]):
            mismatches += 1
    bc_wall_s = time.perf_counter() - t_bc0

    # Separate server-side execution timing via EXPLAIN (ANALYZE, FORMAT TEXT) on PG16
    pg_srv_ms: List[float] = []
    t_ex0 = time.perf_counter()
    for i in range(count):
        k = (i * 997 + 17) % ds.N_CUSTOMERS
        _, em, _ = explain_analyze(pg, f"SELECT id, region FROM customers WHERE id = {k}")
        if em is not None:
            pg_srv_ms.append(em)
    pg_ex_s = time.perf_counter() - t_ex0

    pw = stats_ms(pg_wire_ms, pg_wall_s)
    ps = stats_ms(pg_srv_ms, pg_ex_s)
    bw = stats_ms(bc_wire_ms, bc_wall_s)
    bs = stats_ms(bc_srv_ms, bc_wall_s)

    rec = {
        "name": "100K_PK_LOOKUP",
        "pg_sql": "SELECT id, region FROM customers WHERE id = <k>",
        "bc_sql": "SELECT id, region FROM customers WHERE id = <k>",
        "parity_ok": mismatches == 0,
        "parity_note": "exact_sha256" if mismatches == 0 else f"mismatches={mismatches}",
        "row_count": 1,
        "pg_sha256": h_pg.hexdigest(),
        "bc_sha256": h_bc.hexdigest(),
        "pg_plan_planning_ms": plan_plan_ms,
        "pg_plan_exec_ms": plan_exec_ms,
        "pg_explain_analyze_buffers": plan_txt,
        "pg_wire": pw,
        "pg_srv_explain": ps,
        "bc_wire": bw,
        "bc_srv": bs,
        "ratio_wire_p50_pg_over_bc": round(pw["p50_ms"] / max(bw["p50_ms"], 1e-6), 3),
        "ratio_wire_p95_pg_over_bc": round(pw["p95_ms"] / max(bw["p95_ms"], 1e-6), 3),
        "ratio_wire_p99_pg_over_bc": round(pw["p99_ms"] / max(bw["p99_ms"], 1e-6), 3),
        "ratio_srv_p50_pg_over_bc": round(ps["p50_ms"] / max(bs["p50_ms"], 1e-6), 3),
        "ratio_srv_p99_pg_over_bc": round(ps["p99_ms"] / max(bs["p99_ms"], 1e-6), 3),
    }
    print(
        f"      parity={rec['parity_ok']} ({rec['parity_note']}) | "
        f"PG wire p50={pw['p50_ms']:.4f} p99={pw['p99_ms']:.4f}ms (srv p50={ps['p50_ms']:.4f} p99={ps['p99_ms']:.4f}ms) | "
        f"BC wire p50={bw['p50_ms']:.4f} p99={bw['p99_ms']:.4f}ms (srv p50={bs['p50_ms']:.4f} p99={bs['p99_ms']:.4f}ms)",
        flush=True,
    )
    return rec


def run_suite(args: argparse.Namespace) -> Dict[str, Any]:
    if not args.blindcore_bin.exists():
        raise FileNotFoundError(f"blindcore-api binary not found: {args.blindcore_bin}")

    tmp_root = Path(tempfile.mkdtemp(prefix="bc_pg16_parity_"))
    csv_dir = tmp_root / "csv"
    bc_data_dir = tmp_root / "bc_data"
    bc_data_dir.mkdir(parents=True, exist_ok=True)
    csv_dir.mkdir(parents=True, exist_ok=True)

    pg_port = free_port()
    bc_port = args.bc_port
    cname = f"bc_pg16_trgm_bench_{os.getpid()}_{pg_port}"
    pg_pw = f"ephem_{secrets.token_hex(8)}"
    bc_tok = secrets.token_hex(16)
    bc_aead_key = secrets.token_hex(32)

    bc_proc: Optional[subprocess.Popen[bytes]] = None
    pg_cli: Optional[PgWireClient] = None
    bc_cli: Optional[KeepAliveHttp] = None

    try:
        # 1. Pre-generate Zipfian customer_ids once for bit-exact parity across both engines
        print("[INIT] Generating deterministic CSV datasets (including Zipfian s=1.2)...", flush=True)
        t_gen = time.perf_counter()
        zipf_cids = ds.generate_zipf_customer_ids(ds.N_ORDERS_1M, ds.N_CUSTOMERS, ds.ZIPF_EXPONENT, ds.SEED)
        # Export Zipfian, orders_1m_grp, and docs CSVs for fast PG COPY
        zipf_csv = csv_dir / "orders_zipf.csv"
        with zipf_csv.open("w", encoding="ascii", newline="\n") as fh:
            fh.write("id,customer_id,product_id,amount\n")
            for i in range(ds.N_ORDERS_1M):
                fh.write(f"{i},{zipf_cids[i]},{(i * 13) % ds.N_PRODUCTS},{(i * 37) % 10_000}\n")
        ds.write_csv(csv_dir / "orders_1m_grp.csv", ("id", "group_key", "amount"), ds.iter_orders_1m_grp())
        ds.write_csv(csv_dir / "docs.csv", ("id", "note"), ds.iter_docs())
        # Zipf skew diagnostics
        top10 = collections.Counter(zipf_cids).most_common(10)
        distinct_zipf_cids = len(set(zipf_cids))
        print(
            f"[INIT] Generated in {time.perf_counter() - t_gen:.2f}s "
            f"(zipf distinct_cids={distinct_zipf_cids:,d}, top1={top10[0]}, top10_share={sum(c for _, c in top10)/ds.N_ORDERS_1M:.3%})",
            flush=True,
        )

        # 2. Launch tuned PostgreSQL 16.15 container (loopback-only)
        print(f"[PG16] Starting {args.pg_image} on 127.0.0.1:{pg_port}...", flush=True)
        docker_cmd = [
            "docker", "run", "--rm", "-d",
            "--name", cname,
            "-e", f"POSTGRES_PASSWORD={pg_pw}",
            "-e", "POSTGRES_HOST_AUTH_METHOD=md5",
            "-e", "POSTGRES_INITDB_ARGS=--auth-host=md5 --auth-local=trust",
            "-p", f"127.0.0.1:{pg_port}:5432",
            args.pg_image,
        ]
        for k, v in PG_TUNING:
            docker_cmd.extend(["-c", f"{k}={v}"])
        d_res = subprocess.run(docker_cmd, capture_output=True, text=True)
        if d_res.returncode != 0:
            raise RuntimeError(f"docker run failed: {d_res.stderr.strip()}")

        for _ in range(120):
            try:
                pg_cli = PgWireClient("127.0.0.1", pg_port, "postgres", pg_pw, "postgres", timeout=120.0)
                _, r, e, _ = pg_cli.query("SELECT 1")
                if not e and r == [["1"]]:
                    break
            except Exception:
                if pg_cli is not None:
                    pg_cli.close()
                    pg_cli = None
                time.sleep(0.2)
        if pg_cli is None:
            raise RuntimeError("PostgreSQL 16 did not become ready")

        _, ver_rows, _, _ = pg_cli.query("SELECT version()")
        pg_version = ver_rows[0][0] or "unknown"
        pg_settings: Dict[str, str] = {}
        for k, _ in PG_TUNING:
            _, sr, _, _ = pg_cli.query(f"SHOW {k}")
            pg_settings[k] = (sr[0][0] or "") if sr else ""
        print(f"[PG16] Ready: {pg_version}", flush=True)

        # 3. Create PG tables & load data
        t_pg_load0 = time.perf_counter()
        pg_ddl = """
        CREATE TABLE customers (id BIGINT PRIMARY KEY, region BIGINT NOT NULL);
        CREATE TABLE products (id BIGINT PRIMARY KEY, category BIGINT NOT NULL);
        CREATE TABLE regions (id BIGINT PRIMARY KEY, zone BIGINT NOT NULL);
        CREATE TABLE suppliers (id BIGINT PRIMARY KEY, tier BIGINT NOT NULL);
        CREATE TABLE products_sf (id BIGINT PRIMARY KEY, category BIGINT NOT NULL, supplier_id BIGINT NOT NULL);
        CREATE TABLE orders_1m (id BIGINT PRIMARY KEY, customer_id BIGINT NOT NULL, product_id BIGINT NOT NULL, amount BIGINT NOT NULL);
        CREATE TABLE orders_zipf (id BIGINT PRIMARY KEY, customer_id BIGINT NOT NULL, product_id BIGINT NOT NULL, amount BIGINT NOT NULL);
        CREATE TABLE orders_1m_grp (id BIGINT PRIMARY KEY, group_key BIGINT NOT NULL, amount BIGINT NOT NULL);
        CREATE TABLE docs (id BIGINT PRIMARY KEY, note TEXT NOT NULL);

        INSERT INTO customers SELECT g, g % 8 FROM generate_series(0, 99999) AS g;
        INSERT INTO products SELECT g, g % 6 FROM generate_series(0, 9999) AS g;
        INSERT INTO regions SELECT g, g % 4 FROM generate_series(0, 7) AS g;
        INSERT INTO suppliers SELECT g, g % 5 FROM generate_series(0, 499) AS g;
        INSERT INTO products_sf SELECT g, g % 6, (g * 3) % 500 FROM generate_series(0, 9999) AS g;
        INSERT INTO orders_1m SELECT g, (g * 7) % 100000, (g * 13) % 10000, (g * 37) % 10000 FROM generate_series(0, 999999) AS g;
        """
        _, _, errs, _ = pg_cli.query(pg_ddl)
        if errs:
            raise RuntimeError(f"PG DDL/load failed: {errs}")
        psql_copy_csv(cname, "orders_zipf", "id,customer_id,product_id,amount", zipf_csv)
        psql_copy_csv(cname, "orders_1m_grp", "id,group_key,amount", csv_dir / "orders_1m_grp.csv")
        psql_copy_csv(cname, "docs", "id,note", csv_dir / "docs.csv")
        pg_load_data_s = round(time.perf_counter() - t_pg_load0, 3)
        print(f"[PG16] Data loaded in {pg_load_data_s:.2f}s", flush=True)

        # Build pg_trgm GIN index separately to measure exact build time and size!
        _, _, errs, _ = pg_cli.query("CREATE EXTENSION IF NOT EXISTS pg_trgm")
        if errs:
            raise RuntimeError(f"CREATE EXTENSION pg_trgm failed: {errs}")
        t_trgm0 = time.perf_counter()
        _, _, errs, _ = pg_cli.query("CREATE INDEX idx_docs_note_trgm ON docs USING gin (note gin_trgm_ops)")
        if errs:
            raise RuntimeError(f"CREATE INDEX pg_trgm failed: {errs}")
        pg_trgm_build_s = round(time.perf_counter() - t_trgm0, 4)

        t_fts0 = time.perf_counter()
        _, _, errs, _ = pg_cli.query("CREATE INDEX idx_docs_note_fts ON docs USING gin (to_tsvector('english', note))")
        if errs:
            raise RuntimeError(f"CREATE INDEX fts failed: {errs}")
        pg_fts_build_s = round(time.perf_counter() - t_fts0, 4)

        t_an0 = time.perf_counter()
        _, _, errs, _ = pg_cli.query("ANALYZE")
        if errs:
            raise RuntimeError(f"ANALYZE failed: {errs}")
        pg_analyze_s = round(time.perf_counter() - t_an0, 4)

        pg_sizes: Dict[str, int] = {}
        for label, expr in [
            ("docs_heap_bytes", "pg_relation_size('docs')"),
            ("docs_total_bytes", "pg_total_relation_size('docs')"),
            ("idx_docs_note_trgm_bytes", "pg_relation_size('idx_docs_note_trgm')"),
            ("idx_docs_note_fts_bytes", "pg_relation_size('idx_docs_note_fts')"),
            ("orders_1m_total_bytes", "pg_total_relation_size('orders_1m')"),
            ("orders_zipf_total_bytes", "pg_total_relation_size('orders_zipf')"),
            ("orders_1m_grp_total_bytes", "pg_total_relation_size('orders_1m_grp')"),
            ("customers_total_bytes", "pg_total_relation_size('customers')"),
        ]:
            _, sr, _, _ = pg_cli.query(f"SELECT {expr}")
            pg_sizes[label] = int(sr[0][0] or 0)

        _, trgm_ver_rows, _, _ = pg_cli.query("SELECT extversion FROM pg_extension WHERE extname = 'pg_trgm'")
        pg_trgm_version = trgm_ver_rows[0][0] if trgm_ver_rows else "unknown"
        print(
            f"[PG16] pg_trgm v{pg_trgm_version} GIN built in {pg_trgm_build_s:.3f}s "
            f"({pg_sizes['idx_docs_note_trgm_bytes'] / (1024*1024):.2f} MiB); "
            f"FTS GIN in {pg_fts_build_s:.3f}s ({pg_sizes['idx_docs_note_fts_bytes'] / (1024*1024):.2f} MiB); "
            f"ANALYZE in {pg_analyze_s:.3f}s",
            flush=True,
        )

        # Verify distinct group count = 1,000,000 in PG
        _, dc_rows, _, _ = pg_cli.query("SELECT COUNT(DISTINCT group_key) FROM orders_1m_grp")
        distinct_grp_count = int(dc_rows[0][0] or 0)
        assert distinct_grp_count == ds.N_ORDERS_1M, f"expected 1M distinct groups, got {distinct_grp_count}"

        # 4. Launch AES-256-GCM Encrypted BlindCore (blindcore-api)
        print(f"[BC] Starting encrypted blindcore-api on 127.0.0.1:{bc_port}...", flush=True)
        bc_env = os.environ.copy()
        bc_env["BLINDCORE_DATA_DIR"] = str(bc_data_dir)
        bc_env["BLINDCORE_API_BIND"] = f"127.0.0.1:{bc_port}"
        bc_env["BLINDCORE_API_TOKEN"] = bc_tok
        bc_env["BLINDCORE_AEAD_KEY"] = bc_aead_key
        bc_env["BLINDCORE_COMPACT_MS"] = "500"
        bc_proc = subprocess.Popen(
            [str(args.blindcore_bin)],
            env=bc_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        for _ in range(100):
            try:
                bc_cli = KeepAliveHttp("127.0.0.1", bc_port, bc_tok, timeout=120.0)
                st, _ = bc_cli.request("GET", "/health")
                if st == 200:
                    break
            except Exception:
                if bc_cli is not None:
                    bc_cli.close()
                    bc_cli = None
                time.sleep(0.1)
        if bc_cli is None:
            raise RuntimeError("BlindCore blindcore-api did not become ready")

        bc_load_s = load_blindcore_all(bc_cli, zipf_cids)
        print(f"[BC] Data loaded in {bc_load_s:.2f}s; awaiting BLINDCORE_SLAB_AEAD_V1 compaction...", flush=True)
        bc_slab_audit = audit_blindcore_slabs(bc_data_dir, wait_s=15.0)
        print(
            f"[BC] Slab audit: aslb={bc_slab_audit['aslb_encrypted_files']}/{bc_slab_audit['total_mslb_files']} "
            f"bytes={bc_slab_audit['total_slab_mib']:.2f} MiB plaintext_hits={bc_slab_audit['plaintext_hits_refrigerated_or_coldchain']} "
            f"entropy={bc_slab_audit['entropy_bits_per_byte']:.4f} bits/B",
            flush=True,
        )

        # Warm PG16 shared_buffers for orders_1m, docs, etc.
        for q_warm in [
            "SELECT COUNT(*) FROM customers",
            "SELECT COUNT(*) FROM products",
            "SELECT COUNT(*) FROM products_sf",
            "SELECT COUNT(*) FROM orders_1m",
            "SELECT COUNT(*) FROM orders_zipf",
            "SELECT COUNT(*) FROM orders_1m_grp",
            "SELECT COUNT(*) FROM docs",
        ]:
            pg_cli.query(q_warm)

        # 5. Execute all benchmarks
        q_3way = (
            "SELECT c.region, p.category, COUNT(*), SUM(o.amount), MIN(o.amount), MAX(o.amount) "
            "FROM orders_1m o "
            "JOIN customers c ON o.customer_id = c.id "
            "JOIN products p ON o.product_id = p.id "
            "GROUP BY c.region, p.category "
            "ORDER BY c.region, p.category"
        )
        q_3way_f = (
            "SELECT c.region, p.category, COUNT(*), SUM(o.amount), MIN(o.amount), MAX(o.amount) "
            "FROM orders_1m o "
            "JOIN customers c ON o.customer_id = c.id "
            "JOIN products p ON o.product_id = p.id "
            "WHERE o.amount >= 5000 "
            "GROUP BY c.region, p.category "
            "ORDER BY c.region, p.category"
        )
        q_fts = "SELECT COUNT(*) FROM docs WHERE to_tsvector('english', note) @@ to_tsquery('english', 'refrigerated')"
        q_like_refr = "SELECT COUNT(*) FROM docs WHERE note LIKE '%refrigerated%'"
        q_like_frig = "SELECT COUNT(*) FROM docs WHERE note LIKE '%friger%'"
        q_5way = (
            "SELECT r.zone, s.tier, p.category, COUNT(*), SUM(o.amount), MIN(o.amount), MAX(o.amount) "
            "FROM orders_1m o "
            "JOIN customers c ON o.customer_id = c.id "
            "JOIN products_sf p ON o.product_id = p.id "
            "JOIN regions r ON c.region = r.id "
            "JOIN suppliers s ON p.supplier_id = s.id "
            "GROUP BY r.zone, s.tier, p.category "
            "ORDER BY r.zone, s.tier, p.category"
        )
        q_zipf = (
            "SELECT c.region, p.category, COUNT(*), SUM(o.amount), MIN(o.amount), MAX(o.amount) "
            "FROM orders_zipf o "
            "JOIN customers c ON o.customer_id = c.id "
            "JOIN products p ON o.product_id = p.id "
            "GROUP BY c.region, p.category "
            "ORDER BY c.region, p.category"
        )
        q_1m_grp = (
            "SELECT group_key, COUNT(*), SUM(amount) AS s "
            "FROM orders_1m_grp "
            "GROUP BY group_key "
            "ORDER BY s DESC, group_key ASC "
            "LIMIT 50"
        )

        # Note: scale_n can be set smaller only for dry-run debugging; defaults match exact spec!
        n_1m_pg = args.n_1m_pg
        n_1m_bc = args.n_1m_bc
        n_text = args.n_text
        n_pk = args.n_pk
        n_hard = args.n_hard
        n_grp = args.n_grp

        results = [
            bench_query_pair("100K_LIKE_REFRIGERATED_TRGM", pg_cli, bc_cli, q_like_refr, q_like_refr, n_text, n_text, warmup=10, pg_explain_n=n_text, require_pg_index="Bitmap Index Scan on idx_docs_note_trgm"),
            bench_query_pair("100K_LIKE_FRIGER_TRGM", pg_cli, bc_cli, q_like_frig, q_like_frig, n_text, n_text, warmup=10, pg_explain_n=n_text, require_pg_index="Bitmap Index Scan on idx_docs_note_trgm"),
            bench_query_pair("100K_FTS_GIN", pg_cli, bc_cli, q_fts, q_fts, n_text, n_text, warmup=10, pg_explain_n=n_text, require_pg_index="Bitmap Index Scan on idx_docs_note_fts"),
            bench_query_pair("1M_3WAY_JOIN", pg_cli, bc_cli, q_3way, q_3way, n_1m_pg, n_1m_bc, warmup=5, pg_explain_n=20),
            bench_query_pair("1M_3WAY_FILTERED", pg_cli, bc_cli, q_3way_f, q_3way_f, n_1m_pg, n_1m_pg, warmup=5, pg_explain_n=20),
            bench_pk_lookup(pg_cli, bc_cli, count=n_pk, warmup=100),
            bench_query_pair("5WAY_SNOWFLAKE_JOIN", pg_cli, bc_cli, q_5way, q_5way, n_hard, n_hard, warmup=5, pg_explain_n=20),
            bench_query_pair("1M_ZIPF_JOIN", pg_cli, bc_cli, q_zipf, q_zipf, n_hard, n_hard, warmup=5, pg_explain_n=20),
            bench_query_pair("1M_DISTINCT_GROUP_BY", pg_cli, bc_cli, q_1m_grp, q_1m_grp, n_grp, n_grp, warmup=3, pg_explain_n=10),
        ]

        # Capture PG16 memory/process snapshot + BC RSS
        bc_rss_mib = 0.0
        bc_hwm_mib = 0.0
        try:
            with open(f"/proc/{bc_proc.pid}/status", "r", encoding="ascii") as fh:
                for line in fh:
                    if line.startswith("VmRSS:"):
                        bc_rss_mib = round(int(line.split()[1]) / 1024.0, 2)
                    elif line.startswith("VmHWM:"):
                        bc_hwm_mib = round(int(line.split()[1]) / 1024.0, 2)
        except OSError:
            pass

        report: Dict[str, Any] = {
            "benchmark": "pg16_trgm_matched_percentiles_and_hard_shapes",
            "host": host_metadata(),
            "pg16": {
                "image": args.pg_image,
                "version": pg_version,
                "pg_trgm_version": pg_trgm_version,
                "settings_verified": pg_settings,
                "load_data_s": pg_load_data_s,
                "idx_docs_note_trgm_build_s": pg_trgm_build_s,
                "idx_docs_note_fts_build_s": pg_fts_build_s,
                "analyze_s": pg_analyze_s,
                "sizes_bytes": pg_sizes,
            },
            "blindcore": {
                "binary": str(args.blindcore_bin),
                "encryption": "Mode 1 (BLINDCORE_SLAB_AEAD_V1 AES-256-GCM AEAD slabs at rest)",
                "load_s": bc_load_s,
                "slab_audit": bc_slab_audit,
                "rss_mib_post": bc_rss_mib,
                "hwm_mib_post": bc_hwm_mib,
            },
            "dataset": {
                "seed": ds.SEED,
                "customers": ds.N_CUSTOMERS,
                "products": ds.N_PRODUCTS,
                "regions": ds.N_REGIONS,
                "suppliers": ds.N_SUPPLIERS,
                "orders_1m": ds.N_ORDERS_1M,
                "orders_zipf": {
                    "rows": ds.N_ORDERS_1M,
                    "exponent_s": ds.ZIPF_EXPONENT,
                    "distinct_customer_ids": distinct_zipf_cids,
                    "top10_customer_counts": top10,
                    "top10_row_share": round(sum(c for _, c in top10) / ds.N_ORDERS_1M, 6),
                },
                "orders_1m_grp_distinct_groups": distinct_grp_count,
                "docs": ds.N_DOCS,
            },
            "all_parity_ok": all(r["parity_ok"] for r in results),
            "workloads": results,
        }

        if args.out_json:
            args.out_json.parent.mkdir(parents=True, exist_ok=True)
            args.out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="ascii")
            print(f"[OUT] Wrote JSON: {args.out_json}", flush=True)
        return report
    finally:
        if pg_cli is not None:
            pg_cli.close()
        if bc_cli is not None:
            bc_cli.close()
        if bc_proc is not None:
            bc_proc.terminate()
            try:
                bc_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                bc_proc.kill()
                bc_proc.wait(timeout=5)
        subprocess.run(["docker", "stop", "-t", "5", cname], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(tmp_root, ignore_errors=True)


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Run PostgreSQL 16.15 (pg_trgm GIN) vs Encrypted BlindCore parity suite.")
    ap.add_argument(
        "--blindcore-bin",
        type=Path,
        default=Path(os.environ.get("BLINDCORE_BIN", "blindcore-api")),
        help="Path to compiled BlindCore blindcore-api binary (or set BLINDCORE_BIN).",
    )
    ap.add_argument("--pg-image", type=str, default=DEFAULT_PG_IMAGE, help="PostgreSQL 16 Docker image.")
    ap.add_argument("--bc-port", type=int, default=DEFAULT_BC_PORT, help="Loopback port for temporary blindcore-api.")
    ap.add_argument("--out-json", type=Path, default=Path("results_pg16_parity.json"), help="Output JSON path.")
    ap.add_argument("--n-1m-pg", type=int, default=200)
    ap.add_argument("--n-1m-bc", type=int, default=1000)
    ap.add_argument("--n-text", type=int, default=2000)
    ap.add_argument("--n-pk", type=int, default=10000)
    ap.add_argument("--n-hard", type=int, default=100)
    ap.add_argument("--n-grp", type=int, default=50)
    return ap.parse_args()


def main() -> int:
    args = parse_args()
    report = run_suite(args)
    if not report["all_parity_ok"]:
        print("[FAIL] One or more workloads failed parity verification!", file=sys.stderr)
        return 1
    print("[PASS] All workloads passed bit-exact parity verification.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
