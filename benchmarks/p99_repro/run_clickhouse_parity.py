#!/usr/bin/env python3
"""
Portable ClickHouse 27.1 vs AES-256-GCM Encrypted BlindCore (blindcore-api)
same-host parity benchmark (14-workload sweep).

Cleaned from the EPYC 9645 bare-metal benchmark with zero hardcoded IPs,
tokens, or personal paths. Expects running local ClickHouse HTTP endpoint
and BlindCore HTTP endpoint (both loopback-only).

Pure Python 3 stdlib (strictly 7-bit ASCII).
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import platform
import subprocess
import sys
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import generate_dataset as ds  # noqa: E402

CH_DDLS = [
    ("customers", "CREATE TABLE customers (id Int64, region Int64) ENGINE = MergeTree() ORDER BY id"),
    ("products", "CREATE TABLE products (id Int64, category Int64) ENGINE = MergeTree() ORDER BY id"),
    ("orders_1m", "CREATE TABLE orders_1m (id Int64, customer_id Int64, product_id Int64, amount Int64) ENGINE = MergeTree() ORDER BY id"),
    ("orders_10m", "CREATE TABLE orders_10m (id Int64, customer_id Int64, product_id Int64, amount Int64) ENGINE = MergeTree() ORDER BY id"),
    ("telemetry", "CREATE TABLE telemetry (tenant_id Int64, ts_sec Int64, qty_fp Int64) ENGINE = MergeTree() ORDER BY (ts_sec, tenant_id)"),
    ("docs", "CREATE TABLE docs (id Int64, note String) ENGINE = MergeTree() ORDER BY id"),
    (
        "docs_idx",
        "CREATE TABLE docs_idx (id Int64, note String, "
        "INDEX idx_tok note TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 1, "
        "INDEX idx_ng note TYPE ngrambf_v1(4, 32768, 3, 0) GRANULARITY 1) "
        "ENGINE = MergeTree() ORDER BY id",
    ),
]


def pct(samples: Sequence[float], p: float) -> float:
    if not samples:
        return 0.0
    s = sorted(samples)
    idx = (p / 100.0) * (len(s) - 1)
    lo = int(idx)
    hi = min(lo + 1, len(s) - 1)
    frac = idx - lo
    return float(s[lo] * (1.0 - frac) + s[hi] * frac)


def read_proc_rss_mib(pid: int) -> Dict[str, float]:
    rss_kib = 0
    hwm_kib = 0
    try:
        with open(f"/proc/{pid}/status", "r", encoding="ascii") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    rss_kib = int(line.split()[1])
                elif line.startswith("VmHWM:"):
                    hwm_kib = int(line.split()[1])
    except OSError:
        pass
    return {"rss_mib": round(rss_kib / 1024.0, 2), "hwm_mib": round(hwm_kib / 1024.0, 2)}


def dir_size_bytes(path: Optional[Path]) -> int:
    if path is None or not path.exists():
        return 0
    try:
        out = subprocess.check_output(["du", "-sb", str(path)], text=True).strip()
        return int(out.split()[0])
    except Exception:
        return 0


class KeepAliveClient:
    def __init__(self, host: str, port: int, timeout: float = 120.0):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.conn = http.client.HTTPConnection(host, port, timeout=timeout)

    def close(self) -> None:
        try:
            self.conn.close()
        except Exception:
            pass

    def request(self, method: str, path: str, body: bytes = b"", headers: Optional[Dict[str, str]] = None) -> Tuple[int, bytes]:
        hdrs = {"Connection": "keep-alive"}
        if headers:
            hdrs.update(headers)
        for attempt in range(2):
            try:
                self.conn.request(method, path, body=body, headers=hdrs)
                resp = self.conn.getresponse()
                return resp.status, resp.read()
            except (http.client.HTTPException, OSError):
                self.close()
                self.conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
                if attempt == 1:
                    raise
        raise RuntimeError("unreachable")


def ch_exec(cli: KeepAliveClient, sql: str, max_threads: int, fmt: Optional[str] = None) -> bytes:
    params = {"max_threads": str(max_threads), "use_query_cache": "0"}
    if fmt:
        params["default_format"] = fmt
    path = "/?" + urllib.parse.urlencode(params)
    status, data = cli.request("POST", path, body=sql.encode("utf-8"), headers={"Content-Type": "text/plain"})
    if status != 200:
        raise RuntimeError(f"CH HTTP {status}: {data.decode('utf-8', 'replace')[:400]}")
    return data


def bc_sql(cli: KeepAliveClient, token: str, sql: str, fmt: str = "json") -> Tuple[int, bytes]:
    return cli.request(
        "POST",
        f"/api/v1/query?format={fmt}",
        body=sql.encode("utf-8"),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "text/plain"},
    )


def bc_ingest(cli: KeepAliveClient, token: str, table: str, fmt: str, payload: bytes) -> None:
    status, data = cli.request(
        "POST",
        f"/api/v1/ingest?table={table}&format={fmt}",
        body=payload,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/octet-stream"},
    )
    if status != 200:
        raise RuntimeError(f"BC ingest {table} HTTP {status}: {data.decode('utf-8', 'replace')[:400]}")


def norm_val(v: Any) -> Any:
    if isinstance(v, (bool, type(None), int)):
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


def canonical_checksum(rows: Sequence[Sequence[Any]], sort_rows: bool = True) -> str:
    nr = norm_rows(rows)
    if sort_rows:
        nr = sorted(nr, key=lambda r: json.dumps(r, separators=(",", ":")))
    return hashlib.sha256(json.dumps(nr, separators=(",", ":")).encode("ascii")).hexdigest()


def check_parity(ch_rows: Sequence[Sequence[Any]], bc_rows: Sequence[Sequence[Any]]) -> Tuple[bool, str, str, str]:
    a = norm_rows(ch_rows)
    b = norm_rows(bc_rows)
    sha_ch = canonical_checksum(ch_rows, sort_rows=False)
    sha_bc = canonical_checksum(bc_rows, sort_rows=False)
    if len(a) != len(b):
        return False, f"row_count ch={len(a)} bc={len(b)}", sha_ch, sha_bc
    for ridx, (ra, rb) in enumerate(zip(a, b)):
        if len(ra) != len(rb):
            return False, f"col_count row={ridx} ch={len(ra)} bc={len(rb)}", sha_ch, sha_bc
        for cidx, (va, vb) in enumerate(zip(ra, rb)):
            if isinstance(va, (int, float)) and isinstance(vb, (int, float)):
                if abs(va - vb) > 1e-3:
                    return False, f"mismatch row={ridx} col={cidx} ch={va} bc={vb}", sha_ch, sha_bc
            elif va != vb:
                return False, f"mismatch row={ridx} col={cidx} ch={va!r} bc={vb!r}", sha_ch, sha_bc
    return True, ("exact_sha256" if sha_ch == sha_bc else "exact_within_1e-3"), sha_ch, sha_bc


def check_highcard_tiebreak(ch_rows: Sequence[Sequence[Any]], bc_rows: Sequence[Sequence[Any]]) -> Tuple[bool, str, str, str]:
    a = norm_rows(ch_rows)
    b = norm_rows(bc_rows)
    sha_ch = canonical_checksum(ch_rows, sort_rows=False)
    sha_bc = canonical_checksum(bc_rows, sort_rows=False)
    if len(a) != len(b):
        return False, f"row_count ch={len(a)} bc={len(b)}", sha_ch, sha_bc
    if sha_ch == sha_bc:
        return True, "exact_sha256", sha_ch, sha_bc
    if [tuple(r[1:]) for r in a] == [tuple(r[1:]) for r in b]:
        return True, "exact_agg_order_tie_diff", sha_ch, sha_bc
    if sorted(a) == sorted(b):
        return True, "exact_set", sha_ch, sha_bc
    return False, f"agg mismatch row0 ch={a[0]} bc={b[0]}", sha_ch, sha_bc


def load_clickhouse(ch_cli: KeepAliveClient, max_threads: int) -> Dict[str, Any]:
    t0 = time.perf_counter()
    for tbl, _ in CH_DDLS:
        ch_exec(ch_cli, f"DROP TABLE IF EXISTS {tbl}", max_threads)
    for _, ddl in CH_DDLS:
        ch_exec(ch_cli, ddl, max_threads)
    ch_exec(ch_cli, "INSERT INTO customers SELECT toInt64(number), toInt64(number % 8) FROM numbers(100000)", max_threads)
    ch_exec(ch_cli, "INSERT INTO products SELECT toInt64(number), toInt64(number % 6) FROM numbers(10000)", max_threads)
    ch_exec(ch_cli, "INSERT INTO orders_1m SELECT toInt64(number), toInt64((number * 7) % 100000), toInt64((number * 13) % 10000), toInt64((number * 37) % 10000) FROM numbers(1000000)", max_threads)
    ch_exec(ch_cli, "INSERT INTO orders_10m SELECT toInt64(number), toInt64((number * 7) % 100000), toInt64((number * 13) % 10000), toInt64((number * 37) % 10000) FROM numbers(10000000)", max_threads)
    ch_exec(ch_cli, "INSERT INTO telemetry SELECT toInt64((number * 17) % 12000), toInt64(1700000000 + intDiv(number * 42599, 500000)), toInt64((number * 31) % 10000) FROM numbers(500000)", max_threads)
    docs_ins = (
        "SELECT toInt64(number), "
        "if(number % 50 = 0, "
        "concat('shipment ', toString(number), ' priority refrigerated container coldchain'), "
        "concat('shipment ', toString(number), ' standard ambient parcel depot_', toString(number % 100))) "
        "FROM numbers(100000)"
    )
    ch_exec(ch_cli, "INSERT INTO docs " + docs_ins, max_threads)
    ch_exec(ch_cli, "INSERT INTO docs_idx " + docs_ins, max_threads)
    for tbl, _ in CH_DDLS:
        ch_exec(ch_cli, f"OPTIMIZE TABLE {tbl} FINAL", max_threads)
    parts = json.loads(
        ch_exec(
            ch_cli,
            "SELECT table, sum(rows) AS rows, sum(data_compressed_bytes) AS comp_b, "
            "sum(data_uncompressed_bytes) AS uncomp_b, sum(bytes_on_disk) AS disk_b "
            "FROM system.parts WHERE database = 'default' AND active = 1 GROUP BY table ORDER BY table",
            max_threads,
            fmt="JSONCompact",
        )
    )["data"]
    return {"load_s": round(time.perf_counter() - t0, 3), "tables": parts}


def load_blindcore(bc_cli: KeepAliveClient, token: str) -> Dict[str, Any]:
    t0 = time.perf_counter()
    for ddl in [
        "CREATE TABLE customers (id BIGINT, region BIGINT)",
        "CREATE TABLE products (id BIGINT, category BIGINT)",
        "CREATE TABLE orders_1m (id BIGINT, customer_id BIGINT, product_id BIGINT, amount BIGINT)",
        "CREATE TABLE orders_10m (id BIGINT, customer_id BIGINT, product_id BIGINT, amount BIGINT)",
        "CREATE TABLE telemetry (tenant_id BIGINT, ts_sec BIGINT, qty_fp BIGINT)",
        "CREATE TABLE docs (id BIGINT, note TEXT)",
    ]:
        st, body = bc_sql(bc_cli, token, ddl)
        if st != 200:
            raise RuntimeError(f"BC DDL failed ({st}): {body.decode('utf-8', 'replace')}")

    ids = list(range(ds.N_CUSTOMERS))
    ts = [i + 1 for i in ids]
    bc_ingest(bc_cli, token, "customers", "mslb", ds.build_mslb_i64(ds.N_CUSTOMERS, [("_t_event_ns", ts), ("_t_ingest_ns", ts), ("id", ids), ("region", [i % 8 for i in ids])]))

    ids = list(range(ds.N_PRODUCTS))
    ts = [i + 1 for i in ids]
    bc_ingest(bc_cli, token, "products", "mslb", ds.build_mslb_i64(ds.N_PRODUCTS, [("_t_event_ns", ts), ("_t_ingest_ns", ts), ("id", ids), ("category", [i % 6 for i in ids])]))

    chunk = 65536
    for tbl, total in [("orders_1m", ds.N_ORDERS_1M), ("orders_10m", ds.N_ORDERS_10M)]:
        for base in range(0, total, chunk):
            end = min(base + chunk, total)
            r = range(base, end)
            ts_c = [v + 1 for v in r]
            bc_ingest(
                bc_cli, token, tbl, "mslb",
                ds.build_mslb_i64(end - base, [
                    ("_t_event_ns", ts_c), ("_t_ingest_ns", ts_c),
                    ("id", list(r)),
                    ("customer_id", [(v * 7) % ds.N_CUSTOMERS for v in r]),
                    ("product_id", [(v * 13) % ds.N_PRODUCTS for v in r]),
                    ("amount", [(v * 37) % 10_000 for v in r]),
                ]),
            )

    for base in range(0, ds.N_TELEMETRY, chunk):
        end = min(base + chunk, ds.N_TELEMETRY)
        r = range(base, end)
        ts_c = [v + 1 for v in r]
        bc_ingest(
            bc_cli, token, "telemetry", "mslb",
            ds.build_mslb_i64(end - base, [
                ("_t_event_ns", ts_c), ("_t_ingest_ns", ts_c),
                ("tenant_id", [(v * 17) % 12_000 for v in r]),
                ("ts_sec", [1_700_000_000 + (v * 42_599) // ds.N_TELEMETRY for v in r]),
                ("qty_fp", [(v * 31) % 10_000 for v in r]),
            ]),
        )

    for base in range(0, ds.N_DOCS, 5000):
        end = min(base + 5000, ds.N_DOCS)
        lines = [f'{{"id":{i},"_t_event_ns":{i + 1},"_t_ingest_ns":{i + 1},"note":"{ds.doc_note(i)}"}}' for i in range(base, end)]
        bc_ingest(bc_cli, token, "docs", "json", "\n".join(lines).encode("utf-8"))

    return {"load_s": round(time.perf_counter() - t0, 3)}


def bench_pair(
    name: str,
    ch_cli: KeepAliveClient,
    bc_cli: KeepAliveClient,
    token: str,
    max_threads: int,
    ch_q: str,
    bc_q: str,
    warmup: int,
    runs: int,
    check_fn: Optional[Callable] = None,
) -> Dict[str, Any]:
    print(f"[RUN] {name} (warmup={warmup}, runs={runs})", flush=True)
    ch_wall, ch_srv = [], []
    ch_last: Dict[str, Any] = {}
    for _ in range(warmup):
        ch_last = json.loads(ch_exec(ch_cli, ch_q, max_threads, fmt="JSONCompact"))
    for _ in range(runs):
        t0 = time.perf_counter()
        raw = ch_exec(ch_cli, ch_q, max_threads, fmt="JSONCompact")
        ch_wall.append((time.perf_counter() - t0) * 1000.0)
        ch_last = json.loads(raw)
        ch_srv.append(ch_last.get("statistics", {}).get("elapsed", 0.0) * 1000.0)
    ch_rows = ch_last["data"]

    bc_wall, bc_srv = [], []
    bc_last: Dict[str, Any] = {}
    for _ in range(warmup):
        st, raw = bc_sql(bc_cli, token, bc_q, fmt="json")
        if st != 200:
            raise RuntimeError(f"BC HTTP {st}: {raw.decode('utf-8', 'replace')[:300]}")
        bc_last = json.loads(raw)
    for _ in range(runs):
        t0 = time.perf_counter()
        st, raw = bc_sql(bc_cli, token, bc_q, fmt="json")
        bc_wall.append((time.perf_counter() - t0) * 1000.0)
        if st != 200:
            raise RuntimeError(f"BC HTTP {st}: {raw.decode('utf-8', 'replace')[:300]}")
        bc_last = json.loads(raw)
        bc_srv.append(bc_last.get("elapsed_us", 0.0) / 1000.0)
    bc_rows = bc_last["rows"]

    ok, note, sha_ch, sha_bc = (check_fn or check_parity)(ch_rows, bc_rows)
    return {
        "name": name,
        "runs": runs,
        "parity_ok": ok,
        "parity_note": note,
        "ch_sha256": sha_ch,
        "bc_sha256": sha_bc,
        "clickhouse": {
            "rows": len(ch_rows),
            "http_p50_ms": round(pct(ch_wall, 50.0), 3),
            "http_p95_ms": round(pct(ch_wall, 95.0), 3),
            "http_p99_ms": round(pct(ch_wall, 99.0), 3),
            "http_p999_ms": round(pct(ch_wall, 99.9), 3),
            "srv_p50_ms": round(pct(ch_srv, 50.0), 3),
            "srv_p95_ms": round(pct(ch_srv, 95.0), 3),
            "srv_p99_ms": round(pct(ch_srv, 99.0), 3),
        },
        "blindcore": {
            "rows": len(bc_rows),
            "http_p50_ms": round(pct(bc_wall, 50.0), 3),
            "http_p95_ms": round(pct(bc_wall, 95.0), 3),
            "http_p99_ms": round(pct(bc_wall, 99.0), 3),
            "http_p999_ms": round(pct(bc_wall, 99.9), 3),
            "srv_p50_ms": round(pct(bc_srv, 50.0), 3),
            "srv_p95_ms": round(pct(bc_srv, 95.0), 3),
            "srv_p99_ms": round(pct(bc_srv, 99.0), 3),
        },
    }


def bench_pk_lookup(ch_cli: KeepAliveClient, bc_cli: KeepAliveClient, token: str, max_threads: int, count: int) -> Dict[str, Any]:
    print(f"[RUN] 100K_PK_LOOKUP (count={count})", flush=True)
    for _ in range(5):
        ch_exec(ch_cli, "SELECT id, region FROM customers WHERE id = 0", max_threads, fmt="JSONCompact")
        st, _ = bc_sql(bc_cli, token, "SELECT id, region FROM customers WHERE id = 0", fmt="json")
        if st != 200:
            raise RuntimeError("BC warmup failed")

    ch_wall, ch_srv, bc_wall, bc_srv = [], [], [], []
    h_ch, h_bc = hashlib.sha256(), hashlib.sha256()
    mismatches = 0
    for i in range(count):
        k = (i * 997) % ds.N_CUSTOMERS
        q = f"SELECT id, region FROM customers WHERE id = {k}"
        t0 = time.perf_counter()
        j_ch = json.loads(ch_exec(ch_cli, q, max_threads, fmt="JSONCompact"))
        ch_wall.append((time.perf_counter() - t0) * 1000.0)
        ch_srv.append(j_ch.get("statistics", {}).get("elapsed", 0.0) * 1000.0)

        t0 = time.perf_counter()
        st, raw_bc = bc_sql(bc_cli, token, q, fmt="json")
        bc_wall.append((time.perf_counter() - t0) * 1000.0)
        if st != 200:
            raise RuntimeError(f"BC PK HTTP {st}")
        j_bc = json.loads(raw_bc)
        bc_srv.append(j_bc.get("elapsed_us", 0.0) / 1000.0)

        ok, _, sc, sb = check_parity(j_ch["data"], j_bc["rows"])
        h_ch.update(sc.encode("ascii"))
        h_bc.update(sb.encode("ascii"))
        if not ok:
            mismatches += 1

    return {
        "name": "100K_PK_LOOKUP",
        "runs": count,
        "parity_ok": mismatches == 0,
        "parity_note": "exact_sha256" if mismatches == 0 else f"mismatches={mismatches}",
        "ch_sha256": h_ch.hexdigest(),
        "bc_sha256": h_bc.hexdigest(),
        "clickhouse": {
            "rows": 1,
            "http_p50_ms": round(pct(ch_wall, 50.0), 4),
            "http_p95_ms": round(pct(ch_wall, 95.0), 4),
            "http_p99_ms": round(pct(ch_wall, 99.0), 4),
            "http_p999_ms": round(pct(ch_wall, 99.9), 4),
            "srv_p50_ms": round(pct(ch_srv, 50.0), 4),
            "srv_p95_ms": round(pct(ch_srv, 95.0), 4),
            "srv_p99_ms": round(pct(ch_srv, 99.0), 4),
        },
        "blindcore": {
            "rows": 1,
            "http_p50_ms": round(pct(bc_wall, 50.0), 4),
            "http_p95_ms": round(pct(bc_wall, 95.0), 4),
            "http_p99_ms": round(pct(bc_wall, 99.0), 4),
            "http_p999_ms": round(pct(bc_wall, 99.9), 4),
            "srv_p50_ms": round(pct(bc_srv, 50.0), 4),
            "srv_p95_ms": round(pct(bc_srv, 95.0), 4),
            "srv_p99_ms": round(pct(bc_srv, 99.0), 4),
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Portable ClickHouse vs BlindCore 14-workload parity suite.")
    ap.add_argument("--ch-host", default="127.0.0.1")
    ap.add_argument("--ch-port", type=int, default=18123)
    ap.add_argument("--ch-data-dir", type=Path, default=None)
    ap.add_argument("--ch-pid", type=int, default=None)
    ap.add_argument("--ch-threads", type=int, default=8)
    ap.add_argument("--bc-host", default="127.0.0.1")
    ap.add_argument("--bc-port", type=int, default=18080)
    ap.add_argument("--bc-token", default=os.environ.get("BLINDCORE_API_TOKEN", ""))
    ap.add_argument("--bc-data-dir", type=Path, default=None)
    ap.add_argument("--bc-pid", type=int, default=None)
    ap.add_argument("--runs", type=int, default=200)
    ap.add_argument("--runs-10m", type=int, default=50)
    ap.add_argument("--pk-runs", type=int, default=1000)
    ap.add_argument("--skip-load", action="store_true")
    ap.add_argument("--out-json", type=Path, default=Path("results_clickhouse_parity.json"))
    args = ap.parse_args()

    if not args.bc_token:
        raise SystemExit("ERROR: pass --bc-token or set BLINDCORE_API_TOKEN")

    ch_cli = KeepAliveClient(args.ch_host, args.ch_port)
    bc_cli = KeepAliveClient(args.bc_host, args.bc_port)
    ch_ver = ch_exec(ch_cli, "SELECT version()", args.ch_threads, fmt="TabSeparated").decode("utf-8").strip()
    ch_settings = json.loads(
        ch_exec(ch_cli, "SELECT getSetting('max_threads'), getSetting('use_query_cache')", args.ch_threads, fmt="JSONCompact")
    )["data"][0]

    ch_load = None if args.skip_load else load_clickhouse(ch_cli, args.ch_threads)
    bc_load = None if args.skip_load else load_blindcore(bc_cli, args.bc_token)

    workloads = [
        (
            "1M_3WAY_JOIN",
            "SELECT c.region, p.category, count(), sum(o.amount), min(o.amount), max(o.amount) FROM orders_1m AS o JOIN customers AS c ON o.customer_id = c.id JOIN products AS p ON o.product_id = p.id GROUP BY c.region, p.category ORDER BY c.region, p.category",
            "SELECT c.region, p.category, COUNT(*), SUM(o.amount), MIN(o.amount), MAX(o.amount) FROM orders_1m o JOIN customers c ON o.customer_id = c.id JOIN products p ON o.product_id = p.id GROUP BY c.region, p.category ORDER BY c.region, p.category",
            args.runs, None,
        ),
        (
            "1M_3WAY_FILTERED",
            "SELECT c.region, p.category, count(), sum(o.amount), min(o.amount), max(o.amount) FROM orders_1m AS o JOIN customers AS c ON o.customer_id = c.id JOIN products AS p ON o.product_id = p.id WHERE o.amount >= 5000 GROUP BY c.region, p.category ORDER BY c.region, p.category",
            "SELECT c.region, p.category, COUNT(*), SUM(o.amount), MIN(o.amount), MAX(o.amount) FROM orders_1m o JOIN customers c ON o.customer_id = c.id JOIN products p ON o.product_id = p.id WHERE o.amount >= 5000 GROUP BY c.region, p.category ORDER BY c.region, p.category",
            args.runs, None,
        ),
        (
            "10M_3WAY_JOIN",
            "SELECT c.region, p.category, count(), sum(o.amount), min(o.amount), max(o.amount) FROM orders_10m AS o JOIN customers AS c ON o.customer_id = c.id JOIN products AS p ON o.product_id = p.id GROUP BY c.region, p.category ORDER BY c.region, p.category",
            "SELECT c.region, p.category, COUNT(*), SUM(o.amount), MIN(o.amount), MAX(o.amount) FROM orders_10m o JOIN customers c ON o.customer_id = c.id JOIN products p ON o.product_id = p.id GROUP BY c.region, p.category ORDER BY c.region, p.category",
            args.runs_10m, None,
        ),
        (
            "1M_RANGE_30PCT",
            "SELECT count(), sum(amount), avg(amount), min(amount), max(amount) FROM orders_1m WHERE amount >= 3500 AND amount <= 6499",
            "SELECT COUNT(*), SUM(amount), AVG(amount), MIN(amount), MAX(amount) FROM orders_1m WHERE amount >= 3500 AND amount <= 6499",
            args.runs, None,
        ),
        (
            "500K_TS_1M_ROLLUP",
            "SELECT intDiv(ts_sec, 60) AS b, count(), sum(qty_fp), avg(qty_fp) FROM telemetry GROUP BY b ORDER BY b",
            "SELECT ts_sec / 60 AS b, COUNT(*), SUM(qty_fp), AVG(qty_fp) FROM telemetry GROUP BY ts_sec / 60 ORDER BY b",
            args.runs, None,
        ),
        (
            "500K_HIGHCARD_12K",
            "SELECT tenant_id, count(), sum(qty_fp) AS s, min(qty_fp), max(qty_fp) FROM telemetry GROUP BY tenant_id ORDER BY s DESC, tenant_id ASC LIMIT 50",
            "SELECT tenant_id, COUNT(*), SUM(qty_fp), MIN(qty_fp), MAX(qty_fp) FROM telemetry GROUP BY tenant_id ORDER BY SUM(qty_fp) DESC, tenant_id ASC LIMIT 50",
            args.runs, check_highcard_tiebreak,
        ),
        (
            "1M_HIGHCARD_100K",
            "SELECT customer_id, count(), sum(amount) AS s FROM orders_1m GROUP BY customer_id ORDER BY s DESC, customer_id ASC LIMIT 50",
            "SELECT customer_id, COUNT(*), SUM(amount) FROM orders_1m GROUP BY customer_id ORDER BY SUM(amount) DESC, customer_id ASC LIMIT 50",
            args.runs, check_highcard_tiebreak,
        ),
        (
            "1M_COUNT_DISTINCT",
            "SELECT uniqExact(customer_id) FROM orders_1m",
            "SELECT COUNT(DISTINCT customer_id) FROM orders_1m",
            args.runs, None,
        ),
        (
            "100K_LIKE_EXACT",
            "SELECT count() FROM docs WHERE note LIKE '%refrigerated%'",
            "SELECT COUNT(*) FROM docs WHERE note LIKE '%refrigerated%'",
            args.runs, None,
        ),
        (
            "100K_LIKE_EXACT_IDX",
            "SELECT count() FROM docs_idx WHERE note LIKE '%refrigerated%'",
            "SELECT COUNT(*) FROM docs WHERE note LIKE '%refrigerated%'",
            args.runs, None,
        ),
        (
            "100K_FTS_TOKEN",
            "SELECT count() FROM docs WHERE hasToken(note, 'refrigerated')",
            "SELECT COUNT(*) FROM docs WHERE to_tsvector('english', note) @@ to_tsquery('english', 'refrigerated')",
            args.runs, None,
        ),
        (
            "100K_FTS_TOKEN_IDX",
            "SELECT count() FROM docs_idx WHERE hasToken(note, 'refrigerated')",
            "SELECT COUNT(*) FROM docs WHERE to_tsvector('english', note) @@ to_tsquery('english', 'refrigerated')",
            args.runs, None,
        ),
        (
            "100K_FTS_2TOK_20",
            "SELECT id, note FROM docs_idx WHERE hasToken(note, 'refrigerated') AND hasToken(note, 'coldchain') ORDER BY id LIMIT 20",
            "SELECT id, note FROM docs WHERE note @@ 'refrigerated coldchain' ORDER BY id LIMIT 20",
            args.runs, None,
        ),
    ]

    results = [
        bench_pair(name, ch_cli, bc_cli, args.bc_token, args.ch_threads, ch_q, bc_q, 5, rn, chk)
        for name, ch_q, bc_q, rn, chk in workloads
    ]
    results.append(bench_pk_lookup(ch_cli, bc_cli, args.bc_token, args.ch_threads, args.pk_runs))

    report = {
        "benchmark": "clickhouse_vs_blindcore_14_workload_parity",
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "platform": platform.platform(),
        "cpu_count": os.cpu_count(),
        "clickhouse_version": ch_ver,
        "clickhouse_settings_verified": {"max_threads": str(ch_settings[0]), "use_query_cache": str(ch_settings[1])},
        "resources": {
            "clickhouse_load": ch_load,
            "blindcore_load": bc_load,
            "clickhouse_rss": read_proc_rss_mib(args.ch_pid) if args.ch_pid else None,
            "blindcore_rss": read_proc_rss_mib(args.bc_pid) if args.bc_pid else None,
            "clickhouse_disk_bytes": dir_size_bytes(args.ch_data_dir),
            "blindcore_disk_bytes": dir_size_bytes(args.bc_data_dir),
        },
        "all_parity_ok": all(r["parity_ok"] for r in results),
        "workloads": results,
    }
    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="ascii")
    print(f"[OUT] Wrote {args.out_json}")
    return 0 if report["all_parity_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
