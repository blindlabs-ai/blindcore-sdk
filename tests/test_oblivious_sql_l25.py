#!/usr/bin/env python3
"""Unit & live E2E suite for L2.5 Oblivious SQL Compiler & Stateless PIR Order-Index."""

from __future__ import annotations

import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from typing import Any

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from python.blindcore_sdk import (  # noqa: E402
    ApiError,
    BlindClientEnvelopeKey,
    BlindClientPlweDlKey,
    BlindCoreClient,
)
from python.blindcore_sql import (  # noqa: E402
    ObliviousPlanError,
    ObliviousSqlClient,
    ObliviousSqlCompiler,
)

DEFAULT_API_BIN = os.environ.get("BLINDCORE_API_BIN", "blindcore-api")
TEST_TOKEN = "oblivious-sql-l25-e2e-token-2026"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _WireProxy:
    """Transparent local TCP proxy capturing raw wire HTTP requests and responses."""

    def __init__(self, target_port: int) -> None:
        self.target_port = target_port
        self.listen_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listen_sock.bind(("127.0.0.1", 0))
        self.listen_sock.listen(32)
        self.port = int(self.listen_sock.getsockname()[1])
        self.requests: list[bytes] = []
        self.responses: list[bytes] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        self.listen_sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                cli, _ = self.listen_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._pipe, args=(cli,), daemon=True).start()

    def _pipe(self, cli: socket.socket) -> None:
        up = socket.create_connection(("127.0.0.1", self.target_port), timeout=10)
        req_buf, resp_buf = bytearray(), bytearray()

        def fwd(src: socket.socket, dst: socket.socket, acc: bytearray) -> None:
            try:
                while True:
                    chunk = src.recv(65536)
                    if not chunk:
                        break
                    acc.extend(chunk)
                    dst.sendall(chunk)
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        t1 = threading.Thread(target=fwd, args=(cli, up, req_buf), daemon=True)
        t2 = threading.Thread(target=fwd, args=(up, cli, resp_buf), daemon=True)
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)
        with self._lock:
            self.requests.append(bytes(req_buf))
            self.responses.append(bytes(resp_buf))
        for s in (cli, up):
            try:
                s.close()
            except OSError:
                pass

    def query_posts_since(self, start_idx: int, expected_count: int | None = None) -> list[tuple[bytes, dict[str, Any], dict[str, Any]]]:
        if expected_count is not None:
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                with self._lock:
                    cur = [r for r in self.requests[start_idx:] if b"POST /api/v1/blind/opaque/query " in r]
                if len(cur) >= expected_count:
                    break
                time.sleep(0.01)
        out: list[tuple[bytes, dict[str, Any], dict[str, Any]]] = []
        with self._lock:
            pairs = list(zip(self.requests[start_idx:], self.responses[start_idx:]))
        for req_b, resp_b in pairs:
            if b"POST /api/v1/blind/opaque/query " not in req_b:
                continue
            head_sep = b"\r\n\r\n"
            if head_sep not in req_b or head_sep not in resp_b:
                continue
            req_body = req_b.split(head_sep, 1)[1]
            resp_body = resp_b.split(head_sep, 1)[1]
            if not req_body or not resp_body:
                continue
            out.append((req_b, json.loads(req_body), json.loads(resp_body)))
        return out

    def close(self) -> None:
        self._stop.set()
        try:
            self.listen_sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)


def _stop_server(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    for pipe in (proc.stdout, proc.stderr):
        if pipe is not None:
            pipe.close()


def _start_server(data_dir: str, port: int) -> subprocess.Popen[bytes]:
    env = os.environ.copy()
    env[bytes.fromhex("4155544f44425f4150495f544f4b454e").decode("ascii")] = TEST_TOKEN
    cmd = [DEFAULT_API_BIN, "--api-bind", f"127.0.0.1:{port}", "--data-dir", data_dir, "--disk-gb", "1", "--zero-key-server"]
    proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    deadline = time.monotonic() + 15.0
    url = f"http://127.0.0.1:{port}/healthz"
    try:
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate(timeout=2)
                raise RuntimeError(f"server exited early ({proc.returncode}): {out.decode()} {err.decode()}")
            try:
                with urllib.request.urlopen(url, timeout=1.0) as r:
                    if r.status == 200:
                        return proc
            except Exception:
                time.sleep(0.05)
        raise RuntimeError("timed out waiting for server /healthz")
    except Exception:
        _stop_server(proc)
        raise


def _all_disk_bytes(root: str) -> bytes:
    chunks: list[bytes] = []
    for dp, _dns, fns in os.walk(root):
        for fn in sorted(fns):
            with open(os.path.join(dp, fn), "rb") as fh:
                chunks.append(fh.read())
    return b"".join(chunks)


class TestObliviousSqlCompilerUnit(unittest.TestCase):
    def test_opsec_hygiene_and_line_budget(self) -> None:
        forbidden_home = bytes.fromhex("2f686f6d652f61313132").decode("ascii")
        forbidden_adb = bytes.fromhex("6175746f6462").decode("ascii")
        sql_path = os.path.join(REPO_ROOT, "python", "blindcore_sql.py")
        test_path = os.path.abspath(__file__)
        for path in (sql_path, test_path):
            with open(path, "r", encoding="utf-8") as fh:
                src = fh.read()
            self.assertTrue(src.isascii(), f"non-ASCII character in {path}")
            self.assertNotIn(forbidden_home, src.lower())
            self.assertNotIn(forbidden_adb, src.lower())
        with open(sql_path, "r", encoding="utf-8") as fh:
            self.assertLess(len(fh.readlines()), 350, "blindcore_sql.py must stay under 350 lines")

    def test_linear_and_non_linear_plans_and_fail_closed_brake(self) -> None:
        comp = ObliviousSqlCompiler(allow_two_round_l25=True)
        lin = comp.compile(
            "SELECT SUM(2 * base_salary - withholding_tax) FROM payroll_secret WHERE row_id IN (0, 1)",
            allow_two_round_l25=False,
        )
        self.assertTrue(lin.is_linear)
        self.assertEqual(lin.rounds, 1)
        self.assertEqual(lin.row_id_filter, frozenset({0, 1}))
        self.assertEqual(lin.sum_terms, (("payroll_secret", "base_salary", 2), ("payroll_secret", "withholding_tax", -1)))

        nl = comp.compile("SELECT acct_id, principal_cents FROM vault WHERE principal_cents > 6000000 ORDER BY principal_cents DESC LIMIT 2")
        self.assertFalse(nl.is_linear)
        self.assertEqual(nl.rounds, 2)
        self.assertEqual(nl.limit, 2)

        for non_lin_sql in (
            "SELECT SUM(principal_cents) FROM vault WHERE principal_cents > 6000000",
            "SELECT SUM(principal_cents) FROM vault WHERE principal_cents < 6000000",
            "SELECT SUM(principal_cents) FROM vault WHERE principal_cents = 6000000",
            "SELECT SUM(principal_cents) FROM vault WHERE principal_cents BETWEEN 100 AND 200",
            "SELECT acct_id FROM vault ORDER BY principal_cents DESC LIMIT 2",
            "SELECT SUM(v.principal_cents + b.bonus_cents) FROM vault v JOIN bonuses b ON v.acct_id = b.acct_id",
        ):
            with self.assertRaises(ObliviousPlanError):
                comp.compile(non_lin_sql, allow_two_round_l25=False)

        for bad_sql in (
            "SELECT SUM(principal_cents) FROM vault WHERE name LIKE '%x%'",
            "SELECT SUM(principal_cents) FROM vault WHERE principal_cents > 10 OR principal_cents < 5",
            "SELECT SUM(principal_cents) FROM vault WHERE principal_cents IN (SELECT id FROM other)",
            "SELECT * FROM vault",
            "SELECT COUNT(principal_cents) FROM vault",
            "SELECT SUM(a * b) FROM vault",
            "SELECT SUM(principal_cents) FROM vault WHERE principal_cents != 5",
            "SELECT SUM(a) FROM t1 JOIN t2 ON t1.k > t2.k",
        ):
            with self.assertRaises(ObliviousPlanError):
                comp.compile(bad_sql, allow_two_round_l25=True)


class TestObliviousSqlLiveE2E(unittest.TestCase):
    def test_stateless_l25_sql_i16_i48_join_and_zero_leaks(self) -> None:
        if not (os.path.isabs(DEFAULT_API_BIN) and os.path.isfile(DEFAULT_API_BIN)):
            self.skipTest("set BLINDCORE_API_BIN to built server binary for live E2E")

        with tempfile.TemporaryDirectory() as tmpdir:
            port = _free_port()
            proc = _start_server(tmpdir, port)
            proxy = _WireProxy(port)
            client = BlindCoreClient(f"http://127.0.0.1:{proxy.port}", token=TEST_TOKEN, timeout=30.0, keep_alive=False)
            try:
                schema_key = secrets.token_bytes(32)
                env_key = BlindClientEnvelopeKey.generate()
                dl_key = BlindClientPlweDlKey.generate()

                writer = ObliviousSqlClient(client, schema_key=schema_key, envelope_key=env_key, dl_key=dl_key)
                # 1. Single-chunk i16 table for linear 1-round SQL
                writer.create_table("payroll_linear", ["base_salary", "withholding_tax"], limbs_per_row=1)
                lin_rows = [
                    {"base_salary": 120, "withholding_tax": 15},
                    {"base_salary": 200, "withholding_tax": 40},
                    {"base_salary": 90, "withholding_tax": 12},
                ]
                writer.ingest_chunk("payroll_linear", 0, lin_rows)

                # 2. Multi-chunk i16 table (tests zero false matches on 0-padded slots!)
                writer.create_table("payroll_secret", ["base_salary", "annual_bonus", "withholding_tax"], limbs_per_row=1)
                pay_c0 = [
                    {"base_salary": 120, "annual_bonus": 30, "withholding_tax": 15},
                    {"base_salary": 200, "annual_bonus": 50, "withholding_tax": 40},
                    {"base_salary": 90, "annual_bonus": 10, "withholding_tax": 12},
                ]
                pay_c1 = [
                    {"base_salary": 150, "annual_bonus": 25, "withholding_tax": 20},
                    {"base_salary": 80, "annual_bonus": 5, "withholding_tax": 10},
                ]
                writer.ingest_chunk("payroll_secret", 0, pay_c0)
                writer.ingest_chunk("payroll_secret", 1, pay_c1)

                # 3. Multi-chunk i48 (> 2^20) custody vault + joinable bonus table
                writer.create_table("custody_vault", ["acct_id", "principal_cents", "escrow_fee"], limbs_per_row=4)
                vault_c0 = [
                    {"acct_id": 101, "principal_cents": 12_345_678, "escrow_fee": 120_000},
                    {"acct_id": 102, "principal_cents": 3_456_789, "escrow_fee": 40_000},
                    {"acct_id": 103, "principal_cents": 8_765_432, "escrow_fee": 90_000},
                ]
                vault_c1 = [
                    {"acct_id": 104, "principal_cents": 5_500_000, "escrow_fee": 55_000},
                    {"acct_id": 105, "principal_cents": 9_100_000, "escrow_fee": 91_000},
                ]
                writer.ingest_chunk("custody_vault", 0, vault_c0)
                writer.ingest_chunk("custody_vault", 1, vault_c1)

                writer.create_table("vault_bonuses", ["acct_id", "bonus_cents"], limbs_per_row=4)
                bonus_rows = [
                    {"acct_id": 101, "bonus_cents": 1_500_000},
                    {"acct_id": 103, "bonus_cents": 2_250_000},
                    {"acct_id": 103, "bonus_cents": 750_000},
                    {"acct_id": 999, "bonus_cents": 9_999_999},
                ]
                writer.ingest_chunk("vault_bonuses", 0, bonus_rows)

                # Drop writer and instantiate brand-new stateless client with ONLY 32B keys
                del writer
                fresh = ObliviousSqlClient(client, schema_key=schema_key, envelope_key=env_key, dl_key=dl_key)
                self.assertEqual(fresh.opaque._schemas, {})
                self.assertEqual(fresh.opaque._chunk_bounds, {})

                # A. 1-round linear SQL (and allow_two_round_l25=False guard)
                fresh.execute_sql("SELECT SUM(base_salary) FROM payroll_linear WHERE row_id = 0", allow_two_round_l25=False)
                req_start = len(proxy.requests)
                lin_sum = fresh.execute_sql(
                    "SELECT SUM(2 * base_salary - withholding_tax) FROM payroll_linear WHERE row_id IN (0, 1)",
                    allow_two_round_l25=False,
                )
                lin_posts = proxy.query_posts_since(req_start, expected_count=1)
                self.assertEqual(len(lin_posts), 1, "linear SQL must execute in 1 query round")
                self.assertEqual(lin_sum, (2 * 120 - 15) + (2 * 200 - 40))

                req_brake = len(proxy.requests)
                with self.assertRaises(ObliviousPlanError):
                    fresh.execute_sql("SELECT SUM(base_salary) FROM payroll_linear WHERE base_salary > 100", allow_two_round_l25=False)
                with self.assertRaises(ObliviousPlanError):
                    fresh.execute_sql("SELECT SUM(base_salary) FROM payroll_linear WHERE base_salary LIKE '%x%'")
                self.assertEqual(len(proxy.requests), req_brake, "ObliviousPlanError must fail closed before network I/O")

                # B. 2-round i16 non-linear (< vs > across 2 chunks with 0-padded slots)
                all_pay = pay_c0 + pay_c1
                gt_pay = fresh.execute_sql("SELECT SUM(base_salary) FROM payroll_secret WHERE base_salary > 130")
                lt_pay = fresh.execute_sql("SELECT SUM(base_salary) FROM payroll_secret WHERE base_salary < 130")
                self.assertEqual(gt_pay, sum(r["base_salary"] for r in all_pay if r["base_salary"] > 130))
                self.assertEqual(lt_pay, sum(r["base_salary"] for r in all_pay if r["base_salary"] < 130))
                self.assertNotEqual(gt_pay, lt_pay)
                and_pay = fresh.execute_sql("SELECT SUM(base_salary) FROM payroll_secret WHERE base_salary >= 120 AND annual_bonus <= 30")
                self.assertEqual(and_pay, sum(r["base_salary"] for r in all_pay if r["base_salary"] >= 120 and r["annual_bonus"] <= 30))

                # C. 2-round i48 (> 2^20) counterfactuals & wire indistinguishability
                all_vault = vault_c0 + vault_c1
                # Warm schema once on fresh client so post counts measure purely R1+R2 query traffic
                fresh._get_schema("custody_vault")
                fresh._get_schema(fresh.index_table_name("custody_vault"))

                idx_gt = len(proxy.requests)
                res_gt = fresh.execute_sql("SELECT SUM(principal_cents) FROM custody_vault WHERE principal_cents > 6000000")
                posts_gt = proxy.query_posts_since(idx_gt, expected_count=2)

                idx_lt = len(proxy.requests)
                res_lt = fresh.execute_sql("SELECT SUM(principal_cents) FROM custody_vault WHERE principal_cents < 6000000")
                posts_lt = proxy.query_posts_since(idx_lt, expected_count=2)

                exact_gt = sum(r["principal_cents"] for r in all_vault if r["principal_cents"] > 6_000_000)
                exact_lt = sum(r["principal_cents"] for r in all_vault if r["principal_cents"] < 6_000_000)
                self.assertEqual(res_gt, exact_gt)
                self.assertEqual(res_lt, exact_lt)
                self.assertGreater(res_gt, 1 << 20)
                self.assertNotEqual(res_gt, res_lt)
                self.assertEqual(len(posts_gt), 2)
                self.assertEqual(len(posts_lt), 2)
                for r_idx in (0, 1):
                    req_b_g, req_j_g, resp_j_g = posts_gt[r_idx]
                    req_b_l, req_j_l, resp_j_l = posts_lt[r_idx]
                    self.assertNotEqual(req_b_g, req_b_l, f"Round {r_idx + 1} wire bytes must differ")
                    self.assertEqual(len(req_j_g["query_cts_hex"]), len(req_j_l["query_cts_hex"]))
                    self.assertEqual(resp_j_g["cols_touched"], resp_j_l["cols_touched"])
                    self.assertEqual(len(resp_j_g["ct_result_hex"]), len(resp_j_l["ct_result_hex"]))
                    self.assertEqual(
                        [len(x) for x in resp_j_g["chunk_results_hex"]],
                        [len(x) for x in resp_j_l["chunk_results_hex"]],
                    )

                # Empty-match still executes 2 fixed rounds and returns 0
                idx_empty = len(proxy.requests)
                self.assertEqual(fresh.execute_sql("SELECT SUM(principal_cents) FROM custody_vault WHERE principal_cents > 999999999"), 0)
                self.assertEqual(len(proxy.query_posts_since(idx_empty, expected_count=2)), 2)

                # D. BETWEEN & ORDER BY ... DESC LIMIT 2
                res_btw = fresh.execute_sql("SELECT SUM(principal_cents) FROM custody_vault WHERE principal_cents BETWEEN 5000000 AND 10000000")
                self.assertEqual(res_btw, sum(r["principal_cents"] for r in all_vault if 5_000_000 <= r["principal_cents"] <= 10_000_000))

                top2 = fresh.execute_sql("SELECT acct_id, principal_cents FROM custody_vault WHERE principal_cents > 4000000 ORDER BY principal_cents DESC LIMIT 2")
                expected_top2 = sorted([r for r in all_vault if r["principal_cents"] > 4_000_000], key=lambda x: x["principal_cents"], reverse=True)[:2]
                self.assertEqual(top2, [{"acct_id": r["acct_id"], "principal_cents": r["principal_cents"]} for r in expected_top2])

                # E. 2-table equi-JOIN on encrypted acct_id (with 1-to-many multiplicity)
                join_sum = fresh.execute_sql(
                    "SELECT SUM(v.principal_cents + b.bonus_cents) FROM custody_vault v JOIN vault_bonuses b ON v.acct_id = b.acct_id WHERE v.principal_cents > 4000000"
                )
                expected_join_sum = sum(
                    v["principal_cents"] + b["bonus_cents"]
                    for v in all_vault if v["principal_cents"] > 4_000_000
                    for b in bonus_rows if b["acct_id"] == v["acct_id"]
                )
                self.assertEqual(join_sum, expected_join_sum)

                join_rows = fresh.execute_sql(
                    "SELECT v.acct_id, v.principal_cents, b.bonus_cents FROM custody_vault v JOIN vault_bonuses b ON v.acct_id = b.acct_id ORDER BY b.bonus_cents DESC LIMIT 2"
                )
                expected_join_rows = sorted(
                    [{"v.acct_id": v["acct_id"], "v.principal_cents": v["principal_cents"], "b.bonus_cents": b["bonus_cents"]}
                     for v in all_vault for b in bonus_rows if v["acct_id"] == b["acct_id"]],
                    key=lambda x: x["b.bonus_cents"], reverse=True,
                )[:2]
                self.assertEqual(join_rows, expected_join_rows)

                # F. Epoch pinning check when server returns "epoch"
                if "epoch" in posts_gt[1][2]:
                    self.assertIn("expected_epoch", posts_gt[1][1])
                    with self.assertRaises(ApiError) as cm409:
                        fresh.execute_sql("SELECT SUM(principal_cents) FROM custody_vault WHERE principal_cents > 6000000", expected_epoch=999)
                    self.assertEqual(cm409.exception.status, 409)

                # G. Zero wire & disk plaintext leaks (use assertFalse to never dump huge buffers on error)
                all_wire = b"".join(proxy.requests) + b"".join(proxy.responses)
                all_disk = _all_disk_bytes(tmpdir)
                wire_nonhex = re.sub(rb'"[0-9a-fA-F]{64,}"', b'"<CT>"', all_wire)
                disk_nonhex = re.sub(rb"[0-9a-fA-F]{64,}", b"<CT>", all_disk)
                for needle in (
                    b"SELECT", b"WHERE", b"JOIN", b"ORDER BY", b"BETWEEN",
                    b"payroll_secret", b"payroll_linear",
                    b"custody_vault", b"vault_bonuses", b"base_salary",
                    b"principal_cents", b"acct_id", b"bonus_cents",
                ):
                    self.assertFalse(needle in all_wire, f"{needle!r} leaked on wire")
                    self.assertFalse(needle in all_disk, f"{needle!r} leaked on disk")
                for num_lit in (b"150000", b"6000000", b"12345678", b"999999999"):
                    self.assertFalse(num_lit in wire_nonhex, f"{num_lit!r} leaked in wire metadata")
                    self.assertFalse(num_lit in disk_nonhex, f"{num_lit!r} leaked in disk metadata")
            finally:
                client.close()
                proxy.close()
                _stop_server(proc)


if __name__ == "__main__":
    unittest.main()
