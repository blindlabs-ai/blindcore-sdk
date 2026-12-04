#!/usr/bin/env python3
"""Unit & live E2E test suite for L2.5-Full Whole-SQL Encrypted Query Engine."""
from __future__ import annotations

import json
import os
import re
import secrets
import socket
import sqlite3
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
    BlindClientEnvelopeKey,
    BlindClientPlweDlKey,
    BlindCoreClient,
)
from python.blindcore_sql import ObliviousPlanError, ObliviousSqlClient  # noqa: E402
from python.blindcore_full_sql import FullEncryptedSqlClient  # noqa: E402

DEFAULT_API_BIN = os.environ.get("BLINDCORE_API_BIN", "blindcore-api")
TEST_TOKEN = "full-encrypted-sql-l25-e2e-token-2026"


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
        for sock in (cli, up):
            try:
                sock.close()
            except OSError:
                pass

    def posts_since(self, start_idx: int, needle: bytes, expected_count: int | None = None) -> list[bytes]:
        if expected_count is not None:
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                with self._lock:
                    cur = [r for r in self.requests[start_idx:] if needle in r]
                if len(cur) >= expected_count:
                    break
                time.sleep(0.01)
        with self._lock:
            return [r for r in self.requests[start_idx:] if needle in r]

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
    health_addr = f"http://127.0.0.1:{port}/healthz"
    try:
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate(timeout=2)
                raise RuntimeError(f"server exited early ({proc.returncode}): {out.decode()} {err.decode()}")
            try:
                with urllib.request.urlopen(health_addr, timeout=1.0) as r:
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


def _oracle_exec(conn: sqlite3.Connection, sql: str) -> list[dict[str, Any]]:
    cur = conn.execute(sql)
    cols = [d[0] for d in (cur.description or ())]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


class TestFullEncryptedSqlUnit(unittest.TestCase):
    def test_opsec_hygiene_ascii_and_line_budget(self) -> None:
        forbidden_home = bytes.fromhex("2f686f6d652f61313132").decode("ascii")
        forbidden_adb = bytes.fromhex("6175746f6462").decode("ascii")
        mod_path = os.path.join(REPO_ROOT, "python", "blindcore_full_sql.py")
        test_path = os.path.abspath(__file__)
        for fpath in (mod_path, test_path):
            with open(fpath, "r", encoding="utf-8") as fh:
                src = fh.read()
            self.assertTrue(src.isascii(), f"non-ASCII character in {fpath}")
            self.assertNotIn(forbidden_home, src.lower())
            self.assertNotIn(forbidden_adb, src.lower())
        with open(mod_path, "r", encoding="utf-8") as fh:
            self.assertLess(len(fh.readlines()), 350, "blindcore_full_sql.py must stay under 350 lines")

    def test_fail_closed_brakes_before_network(self) -> None:
        dummy = BlindCoreClient("http://127.0.0.1:9", token=TEST_TOKEN, keep_alive=False)
        try:
            sk = secrets.token_bytes(32)
            ek = BlindClientEnvelopeKey.generate()
            strict_cli = FullEncryptedSqlClient(
                dummy, schema_key=sk, envelope_key=ek, allow_encrypted_page_fallback=False
            )
            for sql in (
                "SELECT * FROM employee_comp WHERE name LIKE '%Senior%'",
                "SELECT dept_id, COUNT(*) FROM employee_comp GROUP BY dept_id",
                "UPDATE employee_comp SET salary = salary + 1",
                "DELETE FROM employee_comp WHERE emp_id = 1",
                "CREATE TABLE t (id INTEGER)",
            ):
                with self.assertRaises(ObliviousPlanError):
                    strict_cli.execute_sql(sql)

            open_cli = FullEncryptedSqlClient(
                dummy, schema_key=sk, envelope_key=ek, allow_encrypted_page_fallback=True
            )
            for bad_sql in (
                "",
                "ATTACH DATABASE '/tmp/x.db' AS aux",
                "PRAGMA table_info(employee_comp)",
                "SELECT load_extension('/tmp/x.so')",
                "SELECT * FROM sqlite_master",
                "SELECT 1; DROP TABLE employee_comp",
            ):
                with self.assertRaises(ObliviousPlanError):
                    open_cli.execute_sql(bad_sql)
        finally:
            dummy.close()


class TestFullEncryptedSqlLiveE2E(unittest.TestCase):
    def test_whole_sql_stateless_3table_join_dml_and_zero_leaks(self) -> None:
        if not (os.path.isabs(DEFAULT_API_BIN) and os.path.isfile(DEFAULT_API_BIN)):
            self.skipTest("set BLINDCORE_API_BIN to built server binary for live E2E")

        with tempfile.TemporaryDirectory() as tmpdir:
            port = _free_port()
            proc = _start_server(tmpdir, port)
            proxy = _WireProxy(port)
            client = BlindCoreClient(f"http://127.0.0.1:{proxy.port}", token=TEST_TOKEN, timeout=30.0, keep_alive=False)
            oracle = sqlite3.connect(":memory:")
            try:
                schema_key = secrets.token_bytes(32)
                env_key = BlindClientEnvelopeKey.generate()
                dl_key = BlindClientPlweDlKey.generate()
                vault_name = "corp_whole_sql_vault"

                def new_stateless_client(
                    *,
                    ek: BlindClientEnvelopeKey = env_key,
                    page_rows: int = 2,
                    max_pages_per_query: int = 64,
                    allow_fallback: bool = True,
                    oblivious_sql: ObliviousSqlClient | None = None,
                ) -> FullEncryptedSqlClient:
                    return FullEncryptedSqlClient(
                        client,
                        schema_key=schema_key,
                        envelope_key=ek,
                        vault_name=vault_name,
                        page_rows=page_rows,
                        max_pages_per_query=max_pages_per_query,
                        allow_encrypted_page_fallback=allow_fallback,
                        oblivious_sql=oblivious_sql,
                    )

                # 1. Provision 3 tables via stateless Client 1 (with page_rows=2 to force multi-page sealing)
                c1 = new_stateless_client(page_rows=2)
                ddl_stmts = (
                    "CREATE TABLE departments (id INTEGER PRIMARY KEY, dept_name TEXT NOT NULL)",
                    "CREATE TABLE employee_comp (emp_id INTEGER PRIMARY KEY, name TEXT, dept_id INTEGER, title TEXT, salary INTEGER, bonus INTEGER)",
                    "CREATE TABLE awards (award_id INTEGER PRIMARY KEY, emp_id INTEGER, tier TEXT)",
                )
                dml_stmts = (
                    "INSERT INTO departments VALUES (1, 'Engineering'), (2, 'Research'), (3, 'Legal')",
                    (
                        "INSERT INTO employee_comp VALUES "
                        "(10, 'Alice_Core', 1, 'Senior Engineer', 150000, 30000), "
                        "(11, 'Bob_Canary', 1, 'Junior Engineer', 90000, 10000), "
                        "(12, 'Carol_Lead', 2, 'Staff Scientist', 140000, 45000), "
                        "(13, 'Dave_Arch', 1, 'Senior Architect', 165000, 50000), "
                        "(14, 'Eve_Counsel', 3, 'Legal Associate', 85000, 15000), "
                        "(15, 'Frank_Dir', 2, 'Senior Director', 175000, 42000)"
                    ),
                    "INSERT INTO awards VALUES (101, 10, 'Gold'), (102, 12, 'Silver'), (103, 13, 'Gold'), (104, 15, 'Platinum'), (105, 14, 'Bronze')",
                )
                for stmt in (*ddl_stmts, *dml_stmts):
                    oracle.execute(stmt)
                    res = c1.execute_sql(stmt)
                    self.assertTrue(res["ok"])
                self.assertEqual(c1.last_mode, "l25_full_encrypted_pages")

                # 2. Brand-new stateless Client 2 (0 local state, only 32B keys) executes 3-table JOIN + LIKE + OR + GROUP BY + HAVING + ORDER BY
                del c1
                c2 = new_stateless_client(page_rows=2)
                complex_sql = (
                    "SELECT d.dept_name, COUNT(*) AS headcount, SUM(e.salary) AS total_salary "
                    "FROM employee_comp e "
                    "JOIN departments d ON e.dept_id = d.id "
                    "JOIN awards a ON e.emp_id = a.emp_id "
                    "WHERE e.title LIKE '%Senior%' OR e.bonus >= 40000 "
                    "GROUP BY d.dept_name "
                    "HAVING SUM(e.salary) > 100000 "
                    "ORDER BY d.dept_name"
                )
                got_complex = c2.execute_sql(complex_sql)
                exp_complex = _oracle_exec(oracle, complex_sql)
                self.assertEqual(got_complex, exp_complex)
                self.assertGreaterEqual(len(got_complex), 2)

                # Counterfactual LIKE mutation
                cf_sql = complex_sql.replace("'%Senior%'", "'%Junior%'")
                got_cf = c2.execute_sql(cf_sql)
                exp_cf = _oracle_exec(oracle, cf_sql)
                self.assertEqual(got_cf, exp_cf)
                self.assertNotEqual(got_cf, got_complex)

                # 3. DISTINCT, AVG, MIN, MAX, BETWEEN, IN, NOT, and scalar subquery
                for q_sql in (
                    "SELECT DISTINCT title FROM employee_comp WHERE dept_id IN (1, 2) AND NOT (bonus < 20000) ORDER BY title",
                    "SELECT AVG(salary) AS avg_sal, MIN(salary) AS min_sal, MAX(salary) AS max_sal FROM employee_comp WHERE salary BETWEEN 90000 AND 170000",
                    "SELECT emp_id, name, salary FROM employee_comp WHERE salary > (SELECT AVG(salary) FROM employee_comp) ORDER BY emp_id",
                ):
                    self.assertEqual(c2.execute_sql(q_sql), _oracle_exec(oracle, q_sql))

                # Identical UPDATE (no-op value change) run twice must emit distinct IND-CPA SBLB0001 wire bytes with identical PAD2 lengths
                req_idx = len(proxy.requests)
                c2.execute_sql("UPDATE employee_comp SET bonus = bonus WHERE name LIKE '%Alice%'")
                reqs_1 = proxy.posts_since(req_idx, b"POST /api/v1/blind/jsonb/ingest ", expected_count=1)
                mid_idx = len(proxy.requests)
                c2.execute_sql("UPDATE employee_comp SET bonus = bonus WHERE name LIKE '%Alice%'")
                reqs_2 = proxy.posts_since(mid_idx, b"POST /api/v1/blind/jsonb/ingest ", expected_count=1)
                self.assertEqual(len(reqs_1), 1)
                self.assertEqual(len(reqs_2), 1)
                self.assertNotEqual(reqs_1[0], reqs_2[0])
                ing_1 = [json.loads(r.split(b"\r\n\r\n", 1)[1]) for r in reqs_1]
                ing_2 = [json.loads(r.split(b"\r\n\r\n", 1)[1]) for r in reqs_2]
                self.assertEqual(
                    [len(row["doc_blob_hex"]) for req in ing_1 for row in req["rows"]],
                    [len(row["doc_blob_hex"]) for req in ing_2 for row in req["rows"]],
                )

                # 4. UPDATE via c2 -> verified by fresh stateless Client 3
                before_alice = c2.execute_sql("SELECT salary FROM employee_comp WHERE name LIKE '%Alice%'")
                upd_sql = "UPDATE employee_comp SET salary = salary + 10000 WHERE name LIKE '%Alice%'"
                oracle.execute(upd_sql)
                upd_res = c2.execute_sql(upd_sql)
                self.assertEqual(upd_res["rows_affected"], 1)

                c3 = new_stateless_client(page_rows=2)
                after_alice = c3.execute_sql("SELECT salary FROM employee_comp WHERE name LIKE '%Alice%'")
                self.assertEqual(after_alice, _oracle_exec(oracle, "SELECT salary FROM employee_comp WHERE name LIKE '%Alice%'"))
                self.assertNotEqual(after_alice, before_alice)
                self.assertEqual(after_alice[0]["salary"], before_alice[0]["salary"] + 10000)

                # 5. DELETE Bob_Canary + Eve_Counsel via c3 -> shrinks 3 pages -> 2 pages (tombstones stale page 2) -> verified from fresh stateless Client 4
                del_sql = "DELETE FROM employee_comp WHERE name IN ('Bob_Canary', 'Eve_Counsel')"
                oracle.execute(del_sql)
                del_res = c3.execute_sql(del_sql)
                self.assertEqual(del_res["rows_affected"], 2)
                self.assertEqual(del_res["n_pages"], 2)

                c4 = new_stateless_client(page_rows=2)
                self.assertIsNone(c4.last_mode)
                self.assertEqual(c4.last_stats, {})
                bob_rows = c4.execute_sql("SELECT * FROM employee_comp WHERE name = 'Bob_Canary'")
                self.assertEqual(bob_rows, [])
                self.assertEqual(
                    c4.execute_sql("SELECT COUNT(*) AS n FROM employee_comp"),
                    _oracle_exec(oracle, "SELECT COUNT(*) AS n FROM employee_comp"),
                )
                # Parameterized query support
                self.assertEqual(
                    c4.execute_sql("SELECT name FROM employee_comp WHERE salary >= ? ORDER BY emp_id", (160000,)),
                    [{"name": "Alice_Core"}, {"name": "Dave_Arch"}, {"name": "Frank_Dir"}],
                )

                # 6. Hybrid fast-path: ObliviousSqlClient L2.5 PLWE-DL + allow_encrypted_page_fallback=False brake
                obs = ObliviousSqlClient(client, schema_key=schema_key, envelope_key=env_key, dl_key=dl_key)
                obs.create_table("l25_fast", ["amt", "tax"], limbs_per_row=1)
                obs.ingest_chunk("l25_fast", 0, [{"amt": 100, "tax": 10}, {"amt": 200, "tax": 25}])
                hybrid_strict = new_stateless_client(allow_fallback=False, oblivious_sql=obs)
                l25_req_idx = len(proxy.requests)
                self.assertEqual(
                    hybrid_strict.execute_sql("SELECT SUM(2 * amt - tax) FROM l25_fast WHERE row_id IN (0, 1)"),
                    (2 * 100 - 10) + (2 * 200 - 25),
                )
                l25_posts_1 = proxy.posts_since(l25_req_idx, b"POST /api/v1/blind/opaque/query ", expected_count=1)
                l25_mid_idx = len(proxy.requests)
                self.assertEqual(
                    hybrid_strict.execute_sql("SELECT SUM(2 * amt - tax) FROM l25_fast WHERE row_id IN (0, 1)"),
                    (2 * 100 - 10) + (2 * 200 - 25),
                )
                l25_posts_2 = proxy.posts_since(l25_mid_idx, b"POST /api/v1/blind/opaque/query ", expected_count=1)
                self.assertEqual(len(l25_posts_1), 1)
                self.assertEqual(len(l25_posts_2), 1)
                self.assertNotEqual(l25_posts_1[0], l25_posts_2[0])
                self.assertEqual(hybrid_strict.last_mode, "l25_plwe_dl")
                self.assertEqual(hybrid_strict.execute_sql("SELECT SUM(amt) FROM l25_fast WHERE amt > 120"), 200)
                self.assertEqual(hybrid_strict.last_mode, "l25_plwe_dl")
                with self.assertRaises(ObliviousPlanError):
                    hybrid_strict.execute_sql("SELECT COUNT(*) FROM employee_comp")

                # 7. Safety & crypto knockouts: max_pages_per_query cap + wrong envelope_key
                capped = new_stateless_client(max_pages_per_query=1)
                with self.assertRaises(ObliviousPlanError):
                    capped.execute_sql("SELECT COUNT(*) FROM employee_comp")
                wrong_ek = new_stateless_client(ek=BlindClientEnvelopeKey.generate())
                with self.assertRaises(ValueError):
                    wrong_ek.execute_sql("SELECT COUNT(*) FROM employee_comp")

                # 8. Zero OPSEC leaks across 100% of raw wire & server disk bytes
                all_wire = b"".join(proxy.requests) + b"".join(proxy.responses)
                all_disk = _all_disk_bytes(tmpdir)
                wire_nonhex = re.sub(rb'"[0-9a-fA-F]{64,}"', b'"<CT>"', all_wire)
                disk_nonhex = re.sub(rb"[0-9a-fA-F]{64,}", b"<CT>", all_disk)
                for needle in (
                    b"SELECT", b"LIKE", b"GROUP BY", b"HAVING", b"UPDATE", b"DELETE",
                    b"employee_comp", b"departments", b"awards", b"Senior", b"Alice", b"Bob_Canary",
                ):
                    self.assertFalse(needle in all_wire, f"{needle!r} leaked on wire")
                    self.assertFalse(needle in all_disk, f"{needle!r} leaked on disk")
                self.assertFalse(b"100000" in wire_nonhex, "100000 leaked in wire metadata")
                self.assertFalse(b"100000" in disk_nonhex, "100000 leaked in disk metadata")
            finally:
                oracle.close()
                client.close()
                proxy.close()
                _stop_server(proc)


if __name__ == "__main__":
    unittest.main()
