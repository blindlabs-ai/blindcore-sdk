#!/usr/bin/env python3
"""Wave 2B: Ryzen 9 PG 16.15 parallel=8, Heavy-Tail SQL, Cold-vs-Warm & PGWire v3 Benchmark."""
from __future__ import annotations

import argparse
import json
import os
import platform
import secrets
import shutil
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pg_ht_clients as cl

BLINDCORE_BIN = Path("blindcore-api")
OUT_DIR = Path("$HOME/blindlabs/benchmarks/codex_audit/pg_heavy_tail")
BC_DATA_DIR = Path("/tmp/bc_pg_ht_data")
CSV_DIR = Path("/tmp/bc_pg_ht_csv")
PG_CONTAINER = "pg16_ht_bench"
PG_IMAGE = "postgres:16-bookworm"
PG_PORT = 55433
BC_API_PORT = 18879
BC_PG_PORT = 15433
SEED = 20261221

N_CUSTOMERS = 100_000
N_PRODUCTS = 10_000
N_ORDERS = 1_000_000
N_ORDER_TAGS = 2_500_000
N_TAGS = 500
N_WIN = 100_000
N_PK = 100_000
CANARIES = [b"CANARY_SECRET_TAG_99X", b"cat_07", b"cat_13"]

PG_TUNING = [
    ("shared_buffers", "2GB"),
    ("work_mem", "256MB"),
    ("maintenance_work_mem", "1GB"),
    ("max_parallel_workers_per_gather", "8"),
    ("max_parallel_workers", "12"),
    ("max_worker_processes", "16"),
    ("effective_cache_size", "8GB"),
    ("synchronous_commit", "on"),
    ("fsync", "on"),
]

SQL_WORKLOADS: List[Tuple[str, str, int]] = [
    ("M2M_BRIDGE_JOIN",
     "SELECT t.category, COUNT(*), SUM(o.amount) FROM orders_1m o "
     "JOIN order_tags ot ON o.id = ot.order_id JOIN tags t ON ot.tag_id = t.id "
     "GROUP BY t.category ORDER BY t.category", 50),
    ("CORRELATED_EXISTS",
     "SELECT COUNT(*) FROM orders_1m o WHERE EXISTS "
     "(SELECT 1 FROM order_tags ot WHERE ot.order_id = o.id AND ot.tag_id < 50)", 50),
    ("CORRELATED_SCALAR_AVG",
     "SELECT COUNT(*) FROM orders_1m o WHERE o.amount > "
     "(SELECT AVG(o2.amount) FROM orders_1m o2 WHERE o2.region = o.region)", 50),
    ("COMPLEX_WINDOWS_100K",
     "SELECT id, region, "
     "ROW_NUMBER() OVER (PARTITION BY region ORDER BY amount DESC, id ASC), "
     "DENSE_RANK() OVER (PARTITION BY region ORDER BY amount DESC), "
     "LAG(amount, 1, 0) OVER (PARTITION BY region ORDER BY id ASC), "
     "SUM(amount) OVER (PARTITION BY region ORDER BY id ASC ROWS BETWEEN 3 PRECEDING AND CURRENT ROW) "
     "FROM win_100k ORDER BY id LIMIT 1000", 50),
    ("LARGE_RESULT_SET_100K",
     "SELECT id, customer_id, product_id, amount, region FROM orders_1m "
     "WHERE amount >= 500 ORDER BY id LIMIT 100000", 50),
    ("1M_3WAY_JOIN_PARALLEL8",
     "SELECT c.region, p.category, COUNT(*), SUM(o.amount), MIN(o.amount), MAX(o.amount) "
     "FROM orders_1m o JOIN customers c ON o.customer_id = c.id JOIN products p ON o.product_id = p.id "
     "GROUP BY c.region, p.category ORDER BY c.region, p.category", 50),
]


def tag_category(tid: int) -> str:
    g = tid % 20
    return "CANARY_SECRET_TAG_99X" if g == 19 else f"cat_{g:02d}"


def gen_datasets(csv_dir: Path) -> Dict[str, Any]:
    csv_dir.mkdir(parents=True, exist_ok=True)
    t0 = time.perf_counter()
    st = SEED

    orders_cids: List[int] = [0] * N_ORDERS
    orders_pids: List[int] = [0] * N_ORDERS
    orders_regs: List[int] = [0] * N_ORDERS
    orders_amts: List[int] = [0] * N_ORDERS
    with (csv_dir / "orders_1m.csv").open("w", encoding="ascii", newline="\n") as fh:
        fh.write("id,customer_id,product_id,region,amount\n")
        lines: List[str] = []
        for i in range(N_ORDERS):
            st, r1 = cl.splitmix64_next(st)
            st, r2 = cl.splitmix64_next(st)
            cid = r1 % N_CUSTOMERS
            pid = (r1 >> 20) % N_PRODUCTS
            reg = (r1 >> 40) % 8
            amt = r2 % 10_000
            orders_cids[i] = cid
            orders_pids[i] = pid
            orders_regs[i] = reg
            orders_amts[i] = amt
            lines.append(f"{i},{cid},{pid},{reg},{amt}\n")
            if len(lines) >= 65536:
                fh.writelines(lines)
                lines.clear()
        if lines:
            fh.writelines(lines)

    ot_oids: List[int] = [0] * N_ORDER_TAGS
    ot_tids: List[int] = [0] * N_ORDER_TAGS
    with (csv_dir / "order_tags.csv").open("w", encoding="ascii", newline="\n") as fh:
        fh.write("order_id,tag_id\n")
        lines = []
        for i in range(N_ORDER_TAGS):
            st, r = cl.splitmix64_next(st)
            oid = r % N_ORDERS
            tid = (r >> 24) % N_TAGS
            ot_oids[i] = oid
            ot_tids[i] = tid
            lines.append(f"{oid},{tid}\n")
            if len(lines) >= 65536:
                fh.writelines(lines)
                lines.clear()
        if lines:
            fh.writelines(lines)

    with (csv_dir / "tags.csv").open("w", encoding="ascii", newline="\n") as fh:
        fh.write("id,category\n")
        for i in range(N_TAGS):
            fh.write(f"{i},{tag_category(i)}\n")

    win_regs: List[int] = [0] * N_WIN
    win_amts: List[int] = [0] * N_WIN
    with (csv_dir / "win_100k.csv").open("w", encoding="ascii", newline="\n") as fh:
        fh.write("id,region,amount\n")
        for i in range(N_WIN):
            st, r = cl.splitmix64_next(st)
            reg = r % 16
            amt = (r >> 16) % 50_000
            win_regs[i] = reg
            win_amts[i] = amt
            fh.write(f"{i},{reg},{amt}\n")

    pk_vals: List[int] = [0] * N_PK
    with (csv_dir / "pk_100k.csv").open("w", encoding="ascii", newline="\n") as fh:
        fh.write("id,val\n")
        for i in range(N_PK):
            st, r = cl.splitmix64_next(st)
            v = r % 10_000_000
            pk_vals[i] = v
            fh.write(f"{i},{v}\n")

    pk_keys: List[int] = []
    for _ in range(10_000):
        st, r = cl.splitmix64_next(st)
        pk_keys.append(r % N_PK)

    dyn_queries: List[Tuple[int, int, int, int]] = []
    for _ in range(1_000):
        st, r1 = cl.splitmix64_next(st)
        st, r2 = cl.splitmix64_next(st)
        lo = r1 % 9000
        hi = lo + 1 + ((r1 >> 20) % (9999 - lo))
        reg = r2 % 8
        mod_val = (r2 >> 16) % 100
        dyn_queries.append((reg, lo, hi, mod_val))

    return {
        "gen_s": round(time.perf_counter() - t0, 3),
        "orders": (orders_cids, orders_pids, orders_regs, orders_amts),
        "order_tags": (ot_oids, ot_tids),
        "win": (win_regs, win_amts),
        "pk_vals": pk_vals,
        "pk_keys": pk_keys,
        "dyn_queries": dyn_queries,
    }


def apply_pg_session_parallel(pg: cl.PgWireClient) -> None:
    for stmt in [
        "SET max_parallel_workers_per_gather = 8",
        "SET parallel_tuple_cost = 0",
        "SET parallel_setup_cost = 0",
        "SET min_parallel_table_scan_size = 0",
        "SET min_parallel_index_scan_size = 0",
    ]:
        _, _, errs, _ = pg.query(stmt)
        if errs:
            raise RuntimeError(f"PG session SET failed ({stmt}): {errs}")


def wait_pg(pw: str) -> cl.PgWireClient:
    for _ in range(150):
        try:
            pg = cl.PgWireClient("127.0.0.1", PG_PORT, "postgres", pw, "postgres", timeout=180.0)
            _, r, e, _ = pg.query("SELECT 1")
            if not e and r == [["1"]]:
                apply_pg_session_parallel(pg)
                return pg
            pg.close()
        except Exception:
            time.sleep(0.2)
    raise RuntimeError("PostgreSQL 16 did not become ready")


def start_blindcore(aead_key: str, token: str) -> Tuple[subprocess.Popen[bytes], cl.KeepAliveHttp]:
    env = os.environ.copy()
    env["BLINDCORE_AEAD_KEY"] = aead_key
    env["BLINDCORE_API_TOKEN"] = token
    env["BLINDCORE_COMPACT_MS"] = "500"
    env["BLINDCORE_PGWIRE_ALLOW_CLEARTEXT"] = "true"
    proc = subprocess.Popen(
        [
            str(BLINDCORE_BIN),
            "--api-bind", f"127.0.0.1:{BC_API_PORT}",
            "--pg-bind", f"127.0.0.1:{BC_PG_PORT}",
            "--data-dir", str(BC_DATA_DIR),
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    for _ in range(150):
        try:
            cli = cl.KeepAliveHttp("127.0.0.1", BC_API_PORT, token, timeout=180.0)
            st, _ = cli.request("GET", "/health")
            if st == 200:
                return proc, cli
            cli.close()
        except Exception:
            time.sleep(0.1)
    proc.terminate()
    raise RuntimeError("blindcore-api did not become ready")


def stop_proc(proc: Optional[subprocess.Popen[bytes]]) -> None:
    if proc is None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=10)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=5)
        except Exception:
            pass


def load_blindcore(bc: cl.KeepAliveHttp, data: Dict[str, Any]) -> float:
    t0 = time.perf_counter()
    for ddl in [
        "CREATE TABLE customers (id BIGINT, region BIGINT)",
        "CREATE TABLE products (id BIGINT, category BIGINT)",
        "CREATE TABLE orders_1m (id BIGINT, customer_id BIGINT, product_id BIGINT, region BIGINT, amount BIGINT)",
        "CREATE TABLE order_tags (order_id BIGINT, tag_id BIGINT)",
        "CREATE TABLE tags (id BIGINT, category TEXT)",
        "CREATE TABLE win_100k (id BIGINT, region BIGINT, amount BIGINT)",
        "CREATE TABLE pk_100k (id BIGINT, val BIGINT)",
    ]:
        bc.sql(ddl)

    ids = list(range(N_CUSTOMERS))
    ts = [i + 1 for i in ids]
    bc.ingest("customers", "mslb", cl.build_mslb_i64(N_CUSTOMERS, [("_t_event_ns", ts), ("_t_ingest_ns", ts), ("id", ids), ("region", [i % 8 for i in ids])]))

    ids = list(range(N_PRODUCTS))
    ts = [i + 1 for i in ids]
    bc.ingest("products", "mslb", cl.build_mslb_i64(N_PRODUCTS, [("_t_event_ns", ts), ("_t_ingest_ns", ts), ("id", ids), ("category", [i % 6 for i in ids])]))

    cids, pids, regs, amts = data["orders"]
    chunk = 65536
    for base in range(0, N_ORDERS, chunk):
        end = min(base + chunk, N_ORDERS)
        r = list(range(base, end))
        tc = [v + 1 for v in r]
        bc.ingest("orders_1m", "mslb", cl.build_mslb_i64(end - base, [
            ("_t_event_ns", tc), ("_t_ingest_ns", tc), ("id", r),
            ("customer_id", cids[base:end]), ("product_id", pids[base:end]),
            ("region", regs[base:end]), ("amount", amts[base:end]),
        ]))

    oids, tids = data["order_tags"]
    for base in range(0, N_ORDER_TAGS, chunk):
        end = min(base + chunk, N_ORDER_TAGS)
        tc = [v + 1 for v in range(base, end)]
        bc.ingest("order_tags", "mslb", cl.build_mslb_i64(end - base, [
            ("_t_event_ns", tc), ("_t_ingest_ns", tc),
            ("order_id", oids[base:end]), ("tag_id", tids[base:end]),
        ]))

    tlines = [f'{{"id":{i},"_t_event_ns":{i+1},"_t_ingest_ns":{i+1},"category":"{tag_category(i)}"}}' for i in range(N_TAGS)]
    bc.ingest("tags", "json", "\n".join(tlines).encode("utf-8"))

    wr, wa = data["win"]
    for base in range(0, N_WIN, chunk):
        end = min(base + chunk, N_WIN)
        r = list(range(base, end))
        tc = [v + 1 for v in r]
        bc.ingest("win_100k", "mslb", cl.build_mslb_i64(end - base, [
            ("_t_event_ns", tc), ("_t_ingest_ns", tc), ("id", r),
            ("region", wr[base:end]), ("amount", wa[base:end]),
        ]))

    pv = data["pk_vals"]
    for base in range(0, N_PK, chunk):
        end = min(base + chunk, N_PK)
        r = list(range(base, end))
        tc = [v + 1 for v in r]
        bc.ingest("pk_100k", "mslb", cl.build_mslb_i64(end - base, [
            ("_t_event_ns", tc), ("_t_ingest_ns", tc), ("id", r), ("val", pv[base:end]),
        ]))
    return round(time.perf_counter() - t0, 3)


def bench_workload(name: str, sql: str, n: int, pg: cl.PgWireClient, bc: cl.KeepAliveHttp, pg_timeout_ms: int = 30000) -> Dict[str, Any]:
    print(f"[SUITE1] {name} (N={n})...", flush=True)
    res: Dict[str, Any] = {"name": name, "sql": sql, "n": n}

    # Always capture non-analyze EXPLAIN first (instant, never hangs)
    pg.query(f"SET statement_timeout = {pg_timeout_ms}")
    _, ex0_rows, ex0_errs, _ = pg.query(f"EXPLAIN {sql}")
    if not ex0_errs:
        res["pg_explain_plan_only"] = "\n".join(r[0] or "" for r in ex0_rows)

    # PG EXPLAIN (ANALYZE, BUFFERS) with bounded statement_timeout
    pg_timed_out = False
    try:
        _, ex_rows, ex_errs, _ = pg.query(f"EXPLAIN (ANALYZE, BUFFERS) {sql}")
        if ex_errs:
            res["pg_error"] = str(ex_errs)
            if any(e.get("C") == "57014" for e in ex_errs):
                pg_timed_out = True
                res["pg_timed_out_ms"] = pg_timeout_ms
        else:
            plan = "\n".join(r[0] or "" for r in ex_rows)
            res["pg_explain"] = cl.parse_explain_workers(plan)
            res["pg_explain_plan"] = plan
    except Exception as exc:
        res["pg_error"] = str(exc)
        pg_timed_out = True

    pg_rows: List[List[Optional[str]]] = []
    bc_rows: List[List[Any]] = []
    pg_ok = False
    bc_ok = False
    if not pg_timed_out:
        try:
            _, pg_rows, pg_errs, _ = pg.query(sql)
            if pg_errs:
                res["pg_error"] = str(pg_errs)
            else:
                pg_ok = True
        except Exception as exc:
            res["pg_error"] = str(exc)

    try:
        bc_resp = bc.sql(sql)
        bc_rows = bc_resp.get("rows", [])
        bc_ok = True
    except Exception as exc:
        res["bc_error"] = str(exc)

    if pg_ok and bc_ok:
        pg_sha = cl.canonical_sha256(pg_rows)
        bc_sha = cl.canonical_sha256(bc_rows)
        res["pg_row_count"] = len(pg_rows)
        res["bc_row_count"] = len(bc_rows)
        res["pg_sha256"] = pg_sha
        res["bc_sha256"] = bc_sha
        res["parity_exact"] = (pg_sha == bc_sha)
        if not res["parity_exact"]:
            res["pg_sample"] = pg_rows[:3]
            res["bc_sample"] = bc_rows[:3]
    else:
        res["parity_exact"] = False
        if bc_ok:
            res["bc_row_count"] = len(bc_rows)
            res["bc_sha256"] = cl.canonical_sha256(bc_rows)
            res["bc_sample"] = bc_rows[:3]

    if pg_ok:
        pg_ms: List[float] = []
        for _ in range(2):
            pg.query(sql)
        for _ in range(n):
            t0 = time.perf_counter()
            _, _, e, _ = pg.query(sql)
            pg_ms.append((time.perf_counter() - t0) * 1000.0)
            if e:
                res["pg_error"] = str(e)
                break
        res["pg_wire_ms"] = cl.stats_ms(pg_ms)

    if bc_ok:
        bc_ms: List[float] = []
        bc_srv_ms: List[float] = []
        query_cache_delta = 0
        for _ in range(2):
            bc.sql(sql)
        for _ in range(n):
            t0 = time.perf_counter()
            resp = bc.sql(sql)
            bc_ms.append((time.perf_counter() - t0) * 1000.0)
            bc_srv_ms.append(float(resp.get("elapsed_us", 0)) / 1000.0)
            query_cache_delta = max(query_cache_delta, int(resp.get("query_cache_hits", 0)))
        res["bc_http_wire_ms"] = cl.stats_ms(bc_ms)
        res["bc_server_ms"] = cl.stats_ms(bc_srv_ms)
        res["bc_query_cache_hits_max"] = query_cache_delta

    if pg_ok and bc_ok:
        res["ratio_pg_over_bc_p50"] = round(res["pg_wire_ms"]["p50"] / max(res["bc_http_wire_ms"]["p50"], 1e-6), 3)
        res["ratio_pg_over_bc_p99"] = round(res["pg_wire_ms"]["p99"] / max(res["bc_http_wire_ms"]["p99"], 1e-6), 3)

    # Immediate progress line
    wl = res.get("pg_explain", {}).get("workers_launched", "n/a")
    wp = res.get("pg_explain", {}).get("workers_planned", "n/a")
    pp50 = res.get("pg_wire_ms", {}).get("p50", f"ERR({res.get('pg_error', '')[:40]})")
    bp50 = res.get("bc_http_wire_ms", {}).get("p50", f"ERR({res.get('bc_error', '')[:40]})")
    print(f"  -> parity={res['parity_exact']} PG(w={wl}/{wp})={pp50}ms BC={bp50}ms", flush=True)
    return res


def run_dynamic_adhoc(dyn_queries: List[Tuple[int, int, int, int]], pg: cl.PgWireClient, bc: cl.KeepAliveHttp) -> Dict[str, Any]:
    print("[SUITE1] DYNAMIC_AD_HOC_1000 (N=1000 distinct queries)...", flush=True)
    seen_sql = set()
    pg_ms: List[float] = []
    bc_ms: List[float] = []
    bc_srv_ms: List[float] = []
    distinct_shas = set()
    matches = 0
    mismatches = 0
    errors = 0
    query_cache_hits = 0
    for idx, (reg, lo, hi, mod_val) in enumerate(dyn_queries):
        sql = (
            f"SELECT COUNT(*), SUM(amount) FROM orders_1m "
            f"WHERE region = {reg} AND amount >= {lo} AND amount <= {hi} AND (id % 100) <> {mod_val}"
        )
        if sql in seen_sql:
            sql += f" AND id >= {idx % 3}"
        seen_sql.add(sql)
        t0 = time.perf_counter()
        _, pr, pe, _ = pg.query(sql)
        pg_ms.append((time.perf_counter() - t0) * 1000.0)
        t1 = time.perf_counter()
        try:
            br_resp = bc.sql(sql)
            bc_ms.append((time.perf_counter() - t1) * 1000.0)
            bc_srv_ms.append(float(br_resp.get("elapsed_us", 0)) / 1000.0)
            query_cache_hits = max(query_cache_hits, int(br_resp.get("query_cache_hits", 0)))
            br = br_resp.get("rows", [])
        except Exception:
            errors += 1
            continue
        if pe:
            errors += 1
            continue
        ps = cl.canonical_sha256(pr)
        bs = cl.canonical_sha256(br)
        distinct_shas.add(ps)
        if ps == bs:
            matches += 1
        else:
            mismatches += 1
    return {
        "n": len(dyn_queries),
        "unique_sql_strings": len(seen_sql),
        "distinct_result_sha256": len(distinct_shas),
        "parity_matches": matches,
        "parity_mismatches": mismatches,
        "errors": errors,
        "pg_wire_ms": cl.stats_ms(pg_ms),
        "bc_http_wire_ms": cl.stats_ms(bc_ms),
        "bc_server_ms": cl.stats_ms(bc_srv_ms),
        "bc_query_cache_hits_max": query_cache_hits,
    }


def run_pk_3way(pk_keys: List[int], pg_pw: str, bc_tok: str, bc_http: cl.KeepAliveHttp) -> Dict[str, Any]:
    print(f"[SUITE2] 100K_PK_LOOKUP 3-way protocol breakdown (N={len(pk_keys)})...", flush=True)
    pg_cli = cl.PgWireClient("127.0.0.1", PG_PORT, "postgres", pg_pw, "postgres", timeout=60.0)
    bc_pg_cli = cl.PgWireClient("127.0.0.1", BC_PG_PORT, "postgres", bc_tok, "postgres", timeout=60.0)
    try:
        for k in pk_keys[:20]:
            q = f"SELECT val FROM pk_100k WHERE id = {k}"
            pg_cli.query(q)
            bc_pg_cli.query(q)
            bc_http.sql(q)

        pg_ms, bc_pg_ms, bc_http_ms = [], [], []
        pg_shas, bc_pg_shas, bc_http_shas = [], [], []
        for k in pk_keys:
            q = f"SELECT val FROM pk_100k WHERE id = {k}"
            t0 = time.perf_counter()
            _, r1, e1, _ = pg_cli.query(q)
            pg_ms.append((time.perf_counter() - t0) * 1000.0)
            if e1:
                raise RuntimeError(f"PG PK error: {e1}")
            pg_shas.append(r1[0][0] if r1 else None)

            t1 = time.perf_counter()
            _, r2, e2, _ = bc_pg_cli.query(q)
            bc_pg_ms.append((time.perf_counter() - t1) * 1000.0)
            if e2:
                raise RuntimeError(f"BC PGWire PK error: {e2}")
            bc_pg_shas.append(r2[0][0] if r2 else None)

            t2 = time.perf_counter()
            r3 = bc_http.sql(q).get("rows", [])
            bc_http_ms.append((time.perf_counter() - t2) * 1000.0)
            bc_http_shas.append(cl.norm_val(r3[0][0]) if r3 else None)

        parity_pg_bc_pg = (pg_shas == bc_pg_shas)
        parity_pg_bc_http = (pg_shas == bc_http_shas)
        return {
            "n": len(pk_keys),
            "parity_pg_vs_bc_pgwire": parity_pg_bc_pg,
            "parity_pg_vs_bc_http": parity_pg_bc_http,
            "pg16_pgwire_ms": cl.stats_ms(pg_ms),
            "bc_native_pgwire_ms": cl.stats_ms(bc_pg_ms),
            "bc_http_json_ms": cl.stats_ms(bc_http_ms),
        }
    finally:
        pg_cli.close()
        bc_pg_cli.close()


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for d in (BC_DATA_DIR, CSV_DIR):
        if d.exists():
            shutil.rmtree(d)
    BC_DATA_DIR.mkdir(parents=True, exist_ok=True)

    subprocess.run(["docker", "rm", "-f", PG_CONTAINER], capture_output=True)
    pg_pw = f"ephem_{secrets.token_hex(8)}"
    bc_tok = secrets.token_hex(16)
    bc_aead_key = secrets.token_hex(32)

    bc_proc: Optional[subprocess.Popen[bytes]] = None
    pg_cli: Optional[cl.PgWireClient] = None
    bc_cli: Optional[cl.KeepAliveHttp] = None

    try:
        print("[INIT] Generating SplitMix64 datasets...", flush=True)
        data = gen_datasets(CSV_DIR)
        print(f"[INIT] Generated in {data['gen_s']}s", flush=True)

        print(f"[PG16] Launching {PG_IMAGE} as {PG_CONTAINER} on 127.0.0.1:{PG_PORT}...", flush=True)
        cmd = [
            "docker", "run", "-d", "--name", PG_CONTAINER, "--shm-size=2g",
            "-e", f"POSTGRES_PASSWORD={pg_pw}",
            "-e", "POSTGRES_HOST_AUTH_METHOD=md5",
            "-e", "POSTGRES_INITDB_ARGS=--auth-host=md5 --auth-local=trust",
            "-p", f"127.0.0.1:{PG_PORT}:5432", PG_IMAGE,
        ]
        for k, v in PG_TUNING:
            cmd.extend(["-c", f"{k}={v}"])
        d_res = subprocess.run(cmd, capture_output=True, text=True)
        if d_res.returncode != 0:
            raise RuntimeError(f"docker run failed: {d_res.stderr}")
        pg_cli = wait_pg(pg_pw)
        _, ver_r, _, _ = pg_cli.query("SELECT version()")
        pg_version = ver_r[0][0] if ver_r else "unknown"
        print(f"[PG16] Ready: {pg_version}", flush=True)

        t_pg = time.perf_counter()
        ddl = """
        CREATE TABLE customers (id BIGINT PRIMARY KEY, region BIGINT NOT NULL);
        CREATE TABLE products (id BIGINT PRIMARY KEY, category BIGINT NOT NULL);
        CREATE TABLE orders_1m (id BIGINT PRIMARY KEY, customer_id BIGINT NOT NULL, product_id BIGINT NOT NULL, region BIGINT NOT NULL, amount BIGINT NOT NULL);
        CREATE TABLE order_tags (order_id BIGINT NOT NULL, tag_id BIGINT NOT NULL);
        CREATE TABLE tags (id BIGINT PRIMARY KEY, category TEXT NOT NULL);
        CREATE TABLE win_100k (id BIGINT PRIMARY KEY, region BIGINT NOT NULL, amount BIGINT NOT NULL);
        CREATE TABLE pk_100k (id BIGINT PRIMARY KEY, val BIGINT NOT NULL);
        INSERT INTO customers SELECT g, g % 8 FROM generate_series(0, 99999) AS g;
        INSERT INTO products SELECT g, g % 6 FROM generate_series(0, 9999) AS g;
        """
        _, _, e, _ = pg_cli.query(ddl)
        if e:
            raise RuntimeError(f"PG DDL failed: {e}")
        cl.psql_copy_csv(PG_CONTAINER, "orders_1m", "id,customer_id,product_id,region,amount", CSV_DIR / "orders_1m.csv")
        cl.psql_copy_csv(PG_CONTAINER, "order_tags", "order_id,tag_id", CSV_DIR / "order_tags.csv")
        cl.psql_copy_csv(PG_CONTAINER, "tags", "id,category", CSV_DIR / "tags.csv")
        cl.psql_copy_csv(PG_CONTAINER, "win_100k", "id,region,amount", CSV_DIR / "win_100k.csv")
        cl.psql_copy_csv(PG_CONTAINER, "pk_100k", "id,val", CSV_DIR / "pk_100k.csv")
        for post in [
            "CREATE INDEX idx_order_tags_order_id ON order_tags (order_id)",
            "CREATE INDEX idx_order_tags_tag_id ON order_tags (tag_id)",
            "ALTER TABLE orders_1m SET (parallel_workers = 8)",
            "ALTER TABLE order_tags SET (parallel_workers = 8)",
            "ANALYZE",
        ]:
            _, _, e, _ = pg_cli.query(post)
            if e:
                raise RuntimeError(f"PG post-load failed ({post}): {e}")
        pg_load_s = round(time.perf_counter() - t_pg, 3)
        print(f"[PG16] Loaded + indexed + ANALYZE in {pg_load_s}s", flush=True)

        print(f"[BC] Starting encrypted blindcore-api on HTTP:{BC_API_PORT} PG:{BC_PG_PORT}...", flush=True)
        bc_proc, bc_cli = start_blindcore(bc_aead_key, bc_tok)
        bc_load_s = load_blindcore(bc_cli, data)
        time.sleep(2.5)
        print(f"[BC] Loaded in {bc_load_s}s", flush=True)

        suite1: List[Dict[str, Any]] = []
        for name, sql, n in SQL_WORKLOADS:
            tmo = 15000 if name == "CORRELATED_SCALAR_AVG" else 60000
            suite1.append(bench_workload(name, sql, n, pg_cli, bc_cli, pg_timeout_ms=tmo))
        # Bonus honest comparison: manually decorrelated equivalent of CORRELATED_SCALAR_AVG
        q_decor = (
            "SELECT COUNT(*) FROM orders_1m o "
            "JOIN (SELECT region, AVG(amount) AS avg_amt FROM orders_1m GROUP BY region) s "
            "ON o.region = s.region WHERE o.amount > s.avg_amt"
        )
        suite1.append(bench_workload("CORRELATED_SCALAR_AVG_DECORRELATED_REF", q_decor, 50, pg_cli, bc_cli, pg_timeout_ms=60000))
        pg_cli.query("SET statement_timeout = 0")
        dyn_res = run_dynamic_adhoc(data["dyn_queries"], pg_cli, bc_cli)
        print(f"  -> DYNAMIC_AD_HOC_1000: unique_sql={dyn_res['unique_sql_strings']} distinct_sha={dyn_res['distinct_result_sha256']} parity={dyn_res['parity_matches']}/{dyn_res['n']} errs={dyn_res['errors']} PG_p50={dyn_res['pg_wire_ms']['p50']}ms BC_p50={dyn_res['bc_http_wire_ms']['p50']}ms", flush=True)

        suite2 = run_pk_3way(data["pk_keys"], pg_pw, bc_tok, bc_cli)
        print(f"  -> PK_3WAY: parity_pg={suite2['parity_pg_vs_bc_pgwire']} parity_http={suite2['parity_pg_vs_bc_http']} PG={suite2['pg16_pgwire_ms']['p50']}ms BC_PG={suite2['bc_native_pgwire_ms']['p50']}ms BC_HTTP={suite2['bc_http_json_ms']['p50']}ms", flush=True)

        # Suite 3: Cold-Restart First-Query vs Warm-Cache Disclosure
        print("[SUITE3] Cold-restart first-query test...", flush=True)
        pg_cli.close()
        pg_cli = None
        bc_cli.close()
        bc_cli = None
        stop_proc(bc_proc)
        bc_proc = None
        time.sleep(0.5)

        r_res = subprocess.run(["docker", "restart", PG_CONTAINER], capture_output=True, text=True)
        if r_res.returncode != 0:
            raise RuntimeError(f"docker restart failed: {r_res.stderr}")
        pg_cli = wait_pg(pg_pw)
        bc_proc, bc_cli = start_blindcore(bc_aead_key, bc_tok)

        cold_results: Dict[str, Any] = {}
        warm_map = {w["name"]: w for w in suite1}
        for cname in ("M2M_BRIDGE_JOIN", "CORRELATED_SCALAR_AVG"):
            csql = warm_map[cname]["sql"]
            pg_cli.query("SET statement_timeout = 15000")
            t0 = time.perf_counter()
            _, pr, pe, _ = pg_cli.query(csql)
            pg_cold_ms = round((time.perf_counter() - t0) * 1000.0, 4)
            pg_cold_err = str(pe) if pe else None
            t1 = time.perf_counter()
            bc_cold_ok = True
            bc_cold_err = None
            bc_cold_ms = None
            try:
                bc_r = bc_cli.sql(csql)
                bc_cold_ms = round((time.perf_counter() - t1) * 1000.0, 4)
                bc_cold_rows = bc_r.get("rows", [])
                cold_parity = (cl.canonical_sha256(pr) == cl.canonical_sha256(bc_cold_rows)) if not pe else None
            except Exception as exc:
                bc_cold_ok = False
                bc_cold_err = str(exc)
                cold_parity = False
            cold_results[cname] = {
                "pg_cold_first_ms": pg_cold_ms if not pe else None,
                "pg_cold_error": pg_cold_err,
                "pg_warm_p50_ms": warm_map[cname].get("pg_wire_ms", {}).get("p50"),
                "bc_cold_first_ms": bc_cold_ms,
                "bc_warm_p50_ms": warm_map[cname].get("bc_http_wire_ms", {}).get("p50"),
                "bc_cold_ok": bc_cold_ok,
                "bc_cold_error": bc_cold_err,
                "cold_parity_exact": cold_parity,
                "note": "PG shared_buffers and BlindCore in-RAM caches flushed via full restart; Linux OS page cache not dropped (no root).",
            }
            print(f"  -> COLD {cname}: PG={cold_results[cname]['pg_cold_first_ms']}ms(err={bool(pe)}) BC={bc_cold_ms}ms parity={cold_parity}", flush=True)
        # Also cold-time the decorrelated scalar AVG query on PG so cold-vs-warm has a finite PG number too
        q_decor_c = warm_map["CORRELATED_SCALAR_AVG_DECORRELATED_REF"]["sql"]
        pg_cli.query("SET statement_timeout = 60000")
        t0 = time.perf_counter()
        _, pr, pe, _ = pg_cli.query(q_decor_c)
        pg_dc_ms = round((time.perf_counter() - t0) * 1000.0, 4)
        cold_results["CORRELATED_SCALAR_AVG_DECORRELATED_REF"] = {
            "pg_cold_first_ms": pg_dc_ms if not pe else None,
            "pg_cold_error": str(pe) if pe else None,
            "pg_warm_p50_ms": warm_map["CORRELATED_SCALAR_AVG_DECORRELATED_REF"].get("pg_wire_ms", {}).get("p50"),
            "bc_warm_p50_ms": warm_map["CORRELATED_SCALAR_AVG_DECORRELATED_REF"].get("bc_http_wire_ms", {}).get("p50"),
        }

        # Suite 4: Full-Directory Disk-Encryption Audit
        print("[SUITE4] Auditing /tmp/bc_pg_ht_data...", flush=True)
        stop_proc(bc_proc)
        bc_proc = None
        time.sleep(0.3)
        disk_audit = cl.audit_data_dir_full(BC_DATA_DIR, CANARIES)

        report = {
            "meta": {
                "utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "host_cpu": platform.processor() or "x86_64",
                "python": platform.python_version(),
                "pg_version": pg_version,
                "pg_tuning": dict(PG_TUNING),
                "seed": SEED,
                "gen_s": data["gen_s"],
                "pg_load_s": pg_load_s,
                "bc_load_s": bc_load_s,
            },
            "suite1_heavy_tail_sql": suite1,
            "suite1_dynamic_adhoc_1000": dyn_res,
            "suite2_pk_lookup_3way": suite2,
            "suite3_cold_vs_warm": cold_results,
            "suite4_disk_encryption_audit": disk_audit,
        }
        out_json = OUT_DIR / "pg_heavy_tail_results.json"
        out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="ascii")
        print(f"[DONE] Wrote {out_json}", flush=True)
    finally:
        if pg_cli is not None:
            pg_cli.close()
        if bc_cli is not None:
            bc_cli.close()
        stop_proc(bc_proc)
        subprocess.run(["docker", "rm", "-f", PG_CONTAINER], capture_output=True)
        for d in (BC_DATA_DIR, CSV_DIR):
            if d.exists():
                shutil.rmtree(d, ignore_errors=True)
        print("[CLEANUP] Stopped servers, removed container and /tmp dirs.", flush=True)


if __name__ == "__main__":
    main()
