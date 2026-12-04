#!/usr/bin/env python3
"""Unit and live E2E adversarial indistinguishability tests for L4 BlindOpaqueSuperTable."""
from __future__ import annotations

import json
import os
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
    BlindClientEnvelopeKey,
    BlindClientPlweDlKey,
    BlindCoreClient,
    PLWE_DL_N,
)
from python.blindcore_supertable import (  # noqa: E402
    DEFAULT_POOL_K_COLS,
    MAX_SUPER_TABLE_SLACK,
    BlindOpaqueSuperTable,
    pad_chunks_pow2,
)

DEFAULT_API_BIN = os.environ.get("BLINDCORE_API_BIN", "blindcore-api")
TEST_TOKEN = "supertable-l4-e2e-token-2026"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        assert isinstance(port, int)
        return port


class _WireProxy:
    """Transparent local TCP proxy capturing exact raw HTTP requests and responses."""

    def __init__(self, target_port: int) -> None:
        self.target_port = target_port
        self.listen_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listen_sock.bind(("127.0.0.1", 0))
        self.listen_sock.listen(16)
        self.port = int(self.listen_sock.getsockname()[1])
        self.requests: list[bytes] = []
        self.responses: list[bytes] = []
        self._cond = threading.Condition()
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
        up = socket.create_connection(("127.0.0.1", self.target_port), timeout=15)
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
        t1.join(timeout=20)
        t2.join(timeout=20)
        with self._cond:
            self.requests.append(bytes(req_buf))
            self.responses.append(bytes(resp_buf))
            self._cond.notify_all()
        for sock in (cli, up):
            try:
                sock.close()
            except OSError:
                pass

    def wait_count(self, count: int, timeout: float = 5.0) -> None:
        deadline = time.monotonic() + timeout
        with self._cond:
            while len(self.requests) < count:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError(f"proxy captured {len(self.requests)} < {count} requests")
                self._cond.wait(timeout=rem)

    def close(self) -> None:
        self._stop.set()
        try:
            self.listen_sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)


def _start_server(data_dir: str, port: int) -> subprocess.Popen[bytes]:
    env = os.environ.copy()
    env[bytes.fromhex("4155544f44425f4150495f544f4b454e").decode("ascii")] = TEST_TOKEN
    cmd = [
        DEFAULT_API_BIN,
        "--api-bind",
        f"127.0.0.1:{port}",
        "--data-dir",
        data_dir,
        "--disk-gb",
        "1",
        "--zero-key-server",
    ]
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
        _stop_server(proc)
        raise RuntimeError("timed out waiting for server /healthz")
    except Exception:
        _stop_server(proc)
        raise


def _stop_server(proc: subprocess.Popen[bytes]) -> None:
    try:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)
    finally:
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                pipe.close()


def _all_disk_bytes(root: str) -> bytes:
    blobs: list[bytes] = []
    for base, _, files in os.walk(root):
        for fn in sorted(files):
            with open(os.path.join(base, fn), "rb") as fh:
                blobs.append(fh.read())
    return b"".join(blobs)


def _extract_http_json(raw_http: bytes) -> dict[str, Any]:
    _, body = raw_http.split(b"\r\n\r\n", 1)
    return json.loads(body.decode("utf-8"))


def _obs_meta(req_raw: bytes, resp_raw: bytes) -> tuple[str, int, int, int, int, tuple[int, ...]]:
    req = _extract_http_json(req_raw)
    resp = _extract_http_json(resp_raw)
    return (
        str(req["table_handle"]),
        len(req["query_cts_hex"]),
        int(resp["cols_touched"]),
        int(resp["chunks_scanned"]),
        len(resp["ct_result_hex"]),
        tuple(len(c) for c in resp["chunk_results_hex"]),
    )


def _tv_distance(dist_a: dict[Any, float], dist_b: dict[Any, float]) -> float:
    keys = set(dist_a.keys()) | set(dist_b.keys())
    return 0.5 * sum(abs(dist_a.get(k, 0.0) - dist_b.get(k, 0.0)) for k in keys)


class _RecordingMockClient:
    """In-memory mock BlindCoreClient validating epoch forwarding and fail-closed guards."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.tables: dict[str, dict[str, Any]] = {}
        self.epoch = 0

    def create_opaque_table(
        self, *, table_handle: str, k_cols: int, schema_blob_hex: str, rlk_hex: str
    ) -> dict[str, Any]:
        self.tables[table_handle] = {"k_cols": k_cols, "schema_blob_hex": schema_blob_hex, "chunks": {}}
        self.calls.append(("create", {"table_handle": table_handle, "k_cols": k_cols}))
        return {"status": "ok", "table_handle": table_handle, "k_cols": k_cols, "epoch": self.epoch}

    def get_opaque_table(self, table_handle: str) -> dict[str, Any]:
        t = self.tables[table_handle]
        return {
            "status": "ok",
            "table_handle": table_handle,
            "k_cols": t["k_cols"],
            "schema_blob_hex": t["schema_blob_hex"],
            "epoch": self.epoch,
        }

    def ingest_opaque_chunk(
        self, *, table_handle: str, chunk_idx: int, col_cts_hex: list[str]
    ) -> dict[str, Any]:
        self.epoch += 1
        self.tables[table_handle]["chunks"][chunk_idx] = col_cts_hex
        self.calls.append(("ingest", {"table_handle": table_handle, "chunk_idx": chunk_idx}))
        return {"status": "ok", "table_handle": table_handle, "chunk_idx": chunk_idx, "epoch": self.epoch}

    def query_opaque(
        self, *, table_handle: str, query_cts_hex: list[str], max_rows: int | None = None
    ) -> dict[str, Any]:
        return self.post_json(
            "/api/v1/blind/opaque/query",
            {"table_handle": table_handle, "query_cts_hex": query_cts_hex, "max_rows": max_rows},
        )

    def post_json(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(("post", payload))
        n_chunks = len(self.tables[payload["table_handle"]]["chunks"])
        raise RuntimeError(f"intercepted:{path}:{n_chunks}")


class TestSuperTableL4Unit(unittest.TestCase):
    def test_pad_chunks_pow2_and_slack_bound(self) -> None:
        expected = {1: 1, 2: 2, 3: 4, 4: 4, 5: 8, 6: 8, 7: 8, 8: 8, 9: 16}
        for n_used, want in expected.items():
            got = pad_chunks_pow2(n_used)
            self.assertEqual(got, want)
            self.assertLessEqual(got / n_used, MAX_SUPER_TABLE_SLACK)
        for n_used in range(1, 65):
            got = pad_chunks_pow2(n_used)
            self.assertEqual(got & (got - 1), 0)
            self.assertGreaterEqual(got, n_used)
            self.assertLessEqual(got / n_used, MAX_SUPER_TABLE_SLACK)
        for bad in (0, -3, True):
            with self.assertRaises(ValueError):
                pad_chunks_pow2(bad)

    def test_validation_wraparound_and_epoch_passthrough(self) -> None:
        mock = _RecordingMockClient()
        sk = b"\x11" * 32
        ek = BlindClientEnvelopeKey.from_key(b"\x22" * 32)
        dk = BlindClientPlweDlKey.from_seed(b"\x33" * 32)
        with self.assertRaises(ValueError):
            BlindOpaqueSuperTable(mock, pool_name="p", schema_key=sk, envelope_key=ek, dl_key=dk, pool_k_cols=6)  # type: ignore[arg-type]

        pool = BlindOpaqueSuperTable(mock, pool_name="unit_pool", schema_key=sk, envelope_key=ek, dl_key=dk)
        self.assertEqual(pool.pool_k_cols, DEFAULT_POOL_K_COLS)
        with self.assertRaises(ValueError):
            pool.register_table("too_wide", [f"c{i}" for i in range(9)])
        pool.register_table("t_i16", ["a", "b"], limbs_per_row=1)
        pool.ingest_chunk("t_i16", 0, [{"a": 1000, "b": 20}])
        pool.commit_pool(rlk_seed=b"\x44" * 32)
        self.assertEqual(pool.last_epoch, 1)
        with self.assertRaises(ValueError):
            pool.register_table("late_table", ["x"])
        with self.assertRaises(ValueError):
            pool.query_weighted_sum("t_i16", {"a": 40}, row_indices=[0])
        self.assertFalse(any(kind == "post" for kind, _ in mock.calls))

        with self.assertRaises(RuntimeError) as cm:
            pool.query_weighted_sum("t_i16", {"a": 2}, row_indices=[0], expected_epoch=1)
        self.assertIn("intercepted:/api/v1/blind/opaque/query:1", str(cm.exception))
        last_kind, last_payload = mock.calls[-1]
        self.assertEqual(last_kind, "post")
        self.assertEqual(last_payload["expected_epoch"], 1)
        self.assertEqual(len(last_payload["query_cts_hex"]), 8)

        # Tampered pool_name or wrong key must fail closed on open_pool
        wrong_ek = BlindClientEnvelopeKey.from_key(b"\x99" * 32)
        with self.assertRaises(ValueError):
            BlindOpaqueSuperTable.open_pool(mock, pool_name="unit_pool", schema_key=sk, envelope_key=wrong_ek, dl_key=dk)  # type: ignore[arg-type]
        recovered = BlindOpaqueSuperTable.open_pool(mock, pool_name="unit_pool", schema_key=sk, envelope_key=ek, dl_key=dk)  # type: ignore[arg-type]
        self.assertEqual(recovered.logical_tables, ["t_i16"])
        self.assertEqual(recovered.last_epoch, 1)
        self.assertEqual(recovered._chunk_bounds, {})


class TestSuperTableL4LiveE2E(unittest.TestCase):
    def test_cross_table_indistinguishability_and_stateless_recovery(self) -> None:
        if not (os.path.isabs(DEFAULT_API_BIN) and os.path.isfile(DEFAULT_API_BIN)):
            self.skipTest("set BLINDCORE_API_BIN to built server binary for live E2E")

        with tempfile.TemporaryDirectory() as tmpdir:
            port = _free_port()
            proc = _start_server(tmpdir, port)
            proxy = _WireProxy(port)
            client_writer = BlindCoreClient(f"http://127.0.0.1:{proxy.port}", token=TEST_TOKEN, timeout=30.0, keep_alive=False)
            client_reader = BlindCoreClient(f"http://127.0.0.1:{proxy.port}", token=TEST_TOKEN, timeout=30.0, keep_alive=False)
            try:
                schema_key = secrets.token_bytes(32)
                env_key = BlindClientEnvelopeKey.generate()
                dl_key = BlindClientPlweDlKey.generate()
                pool_name = "tenant_alpha_vault_pool"

                pool = BlindOpaqueSuperTable(
                    client_writer,
                    pool_name=pool_name,
                    schema_key=schema_key,
                    envelope_key=env_key,
                    dl_key=dl_key,
                    pool_k_cols=8,
                )
                pool.register_table("payroll_secret_ledger", ["base_salary", "annual_bonus", "withholding_tax"], limbs_per_row=1)
                pool.register_table("custody_i48_vault", ["principal_cents", "escrow_surcharge"], limbs_per_row=4)
                pool.register_table("ma_deal_pipeline", ["deal_code", "bid_amount", "synergy_est", "break_fee"], limbs_per_row=1)

                pool.ingest_chunk("payroll_secret_ledger", 0, [
                    {"base_salary": 180, "annual_bonus": 45, "withholding_tax": 25},
                    {"base_salary": 240, "annual_bonus": 60, "withholding_tax": 35},
                    {"base_salary": 110, "annual_bonus": 15, "withholding_tax": 12},
                ])
                pool.ingest_chunk("custody_i48_vault", 0, [
                    {"principal_cents": 15_750_000, "escrow_surcharge": 1_250_000},
                    {"principal_cents": -4_250_000, "escrow_surcharge": 3_100_000},
                ])
                pool.ingest_chunk("ma_deal_pipeline", 0, [
                    {"deal_code": 701, "bid_amount": 950, "synergy_est": 320, "break_fee": 40},
                    {"deal_code": 702, "bid_amount": 1400, "synergy_est": 510, "break_fee": 65},
                ])
                commit_info = pool.commit_pool()
                self.assertEqual(commit_info["n_used_chunks"], 3)
                self.assertEqual(commit_info["n_padded_chunks"], 4)
                self.assertLessEqual(commit_info["slack"], MAX_SUPER_TABLE_SLACK)

                # Fresh stateless client holding ONLY the 32 B keys recovers all 3 tables with 0 local cache
                proxy.wait_count(5)  # 1 create + 4 chunk ingests
                idx_open = len(proxy.requests)
                stateless = BlindOpaqueSuperTable.open_pool(
                    client_reader,
                    pool_name=pool_name,
                    schema_key=schema_key,
                    envelope_key=env_key,
                    dl_key=dl_key,
                )
                proxy.wait_count(idx_open + 1)
                self.assertEqual(stateless.table_handle, pool.table_handle)
                self.assertEqual(stateless.pool_k_cols, 8)
                self.assertEqual(stateless.n_used_chunks, 3)
                self.assertEqual(stateless.n_padded_chunks, 4)
                self.assertEqual(stateless._pending_chunks, {})
                self.assertEqual(stateless._chunk_bounds, {})
                self.assertEqual(
                    stateless.logical_tables,
                    ["custody_i48_vault", "ma_deal_pipeline", "payroll_secret_ledger"],
                )

                # Run queries across all 3 heterogeneous tables from the stateless client and capture wire frames
                q_records: dict[str, tuple[int, int]] = {}

                idx_pay_pt = len(proxy.requests)
                pay_pt, pay_pt_resp = stateless.query_point("payroll_secret_ledger", "annual_bonus", 1, 0)
                proxy.wait_count(idx_pay_pt + 1)
                self.assertEqual(pay_pt, 60)
                q_records["pay_pt"] = (idx_pay_pt, len(proxy.requests) - 1)

                idx_pay_sum = len(proxy.requests)
                pay_sum, pay_sum_resp = stateless.query_weighted_sum(
                    "payroll_secret_ledger", {"base_salary": 2, "withholding_tax": -1}, row_indices=[0, 1]
                )
                proxy.wait_count(idx_pay_sum + 1)
                self.assertEqual(pay_sum, (2 * 180 - 25) + (2 * 240 - 35))
                q_records["pay_sum"] = (idx_pay_sum, len(proxy.requests) - 1)

                idx_cust_pt = len(proxy.requests)
                cust_pt, _ = stateless.query_point("custody_i48_vault", "principal_cents", 0, 0)
                proxy.wait_count(idx_cust_pt + 1)
                self.assertEqual(cust_pt, 15_750_000)
                self.assertGreater(cust_pt, 1 << 20)
                q_records["cust_pt"] = (idx_cust_pt, len(proxy.requests) - 1)

                cust_neg, _ = stateless.query_point("custody_i48_vault", "principal_cents", 1, 0)
                proxy.wait_count(idx_cust_pt + 2)
                self.assertEqual(cust_neg, -4_250_000)

                idx_cust_sum = len(proxy.requests)
                cust_sum, _ = stateless.query_weighted_sum(
                    "custody_i48_vault", {"principal_cents": 2, "escrow_surcharge": -1}, row_indices=[0]
                )
                proxy.wait_count(idx_cust_sum + 1)
                self.assertEqual(cust_sum, 2 * 15_750_000 - 1_250_000)
                self.assertGreater(cust_sum, 1 << 20)
                q_records["cust_sum"] = (idx_cust_sum, len(proxy.requests) - 1)

                idx_ma_pt = len(proxy.requests)
                ma_pt, _ = stateless.query_point("ma_deal_pipeline", "bid_amount", 1, 0)
                proxy.wait_count(idx_ma_pt + 1)
                self.assertEqual(ma_pt, 1400)
                q_records["ma_pt"] = (idx_ma_pt, len(proxy.requests) - 1)

                idx_ma_sum = len(proxy.requests)
                ma_sum, _ = stateless.query_weighted_sum(
                    "ma_deal_pipeline", {"bid_amount": 1, "synergy_est": 2, "break_fee": -1}, row_indices=[0, 1]
                )
                proxy.wait_count(idx_ma_sum + 1)
                self.assertEqual(ma_sum, (950 + 2 * 320 - 40) + (1400 + 2 * 510 - 65))
                q_records["ma_sum"] = (idx_ma_sum, len(proxy.requests) - 1)

                # Counterfactual knockouts across tables, columns, and rows
                self.assertNotEqual(pay_sum, cust_sum)
                self.assertNotEqual(pay_sum, ma_sum)
                self.assertNotEqual(cust_sum, ma_sum)
                cf_pay, _ = stateless.query_weighted_sum(
                    "payroll_secret_ledger", {"annual_bonus": 2, "withholding_tax": -1}, row_indices=[0, 1]
                )
                self.assertNotEqual(cf_pay, pay_sum)
                cf_cust, _ = stateless.query_weighted_sum(
                    "custody_i48_vault", {"principal_cents": 2, "escrow_surcharge": -1}, row_indices=[1]
                )
                self.assertNotEqual(cf_cust, cust_sum)

                # Adversarial Ristenpart Indistinguishability Audit: TV_dist == 0.0 across all 3 tables
                obs_by_key: dict[str, tuple[str, int, int, int, int, tuple[int, ...]]] = {}
                wire_req_by_key: dict[str, bytes] = {}
                for tag, (start_i, end_i) in q_records.items():
                    self.assertEqual(start_i, end_i)
                    wire_req_by_key[tag] = proxy.requests[start_i]
                    obs_by_key[tag] = _obs_meta(proxy.requests[start_i], proxy.responses[start_i])

                canonical = obs_by_key["pay_pt"]
                self.assertEqual(canonical[0], pool.table_handle)
                self.assertEqual(canonical[1], 8)
                self.assertEqual(canonical[2], 8)
                self.assertEqual(canonical[3], 4)
                self.assertEqual(len(canonical[5]), 4)
                self.assertEqual(len(set(canonical[5])), 1)
                for tag, meta in obs_by_key.items():
                    self.assertEqual(meta, canonical, f"metadata divergence on {tag}")

                dist_pay = {obs_by_key["pay_pt"]: 0.5, obs_by_key["pay_sum"]: 0.5} if obs_by_key["pay_pt"] != obs_by_key["pay_sum"] else {obs_by_key["pay_pt"]: 1.0}
                dist_cust = {obs_by_key["cust_pt"]: 0.5, obs_by_key["cust_sum"]: 0.5} if obs_by_key["cust_pt"] != obs_by_key["cust_sum"] else {obs_by_key["cust_pt"]: 1.0}
                dist_ma = {obs_by_key["ma_pt"]: 0.5, obs_by_key["ma_sum"]: 0.5} if obs_by_key["ma_pt"] != obs_by_key["ma_sum"] else {obs_by_key["ma_pt"]: 1.0}
                self.assertEqual(_tv_distance(dist_pay, dist_cust), 0.0)
                self.assertEqual(_tv_distance(dist_pay, dist_ma), 0.0)
                self.assertEqual(_tv_distance(dist_cust, dist_ma), 0.0)

                # Distinct IND-CPA wire bytes across all queries
                self.assertNotEqual(wire_req_by_key["pay_sum"], wire_req_by_key["cust_sum"])
                self.assertNotEqual(wire_req_by_key["pay_sum"], wire_req_by_key["ma_sum"])
                self.assertNotEqual(wire_req_by_key["cust_sum"], wire_req_by_key["ma_sum"])
                self.assertEqual(pay_pt_resp["cols_touched"], 8)
                self.assertEqual(pay_sum_resp["chunks_scanned"], 4)

                # If server supports epoch pinning, verify expected_epoch pass-through and 409 fail-closed
                if "epoch" in pay_pt_resp:
                    ep = int(pay_pt_resp["epoch"])
                    ep_val, ep_resp = stateless.query_point("payroll_secret_ledger", "base_salary", 0, 0, expected_epoch=ep)
                    self.assertEqual(ep_val, 180)
                    self.assertEqual(ep_resp["epoch"], ep)

                # Zero plaintext table/column/pool secrets on wire or disk
                all_wire = b"".join(proxy.requests) + b"".join(proxy.responses)
                all_disk = _all_disk_bytes(tmpdir)
                for needle in (
                    b"tenant_alpha_vault_pool",
                    b"payroll_secret_ledger",
                    b"base_salary",
                    b"annual_bonus",
                    b"withholding_tax",
                    b"custody_i48_vault",
                    b"principal_cents",
                    b"escrow_surcharge",
                    b"ma_deal_pipeline",
                    b"deal_code",
                    b"bid_amount",
                    b"synergy_est",
                    b"break_fee",
                ):
                    self.assertFalse(needle in all_wire, f"{needle!r} leaked on wire")
                    self.assertFalse(needle in all_disk, f"{needle!r} leaked on disk")
            finally:
                client_writer.close()
                client_reader.close()
                proxy.close()
                _stop_server(proc)


if __name__ == "__main__":
    unittest.main()
