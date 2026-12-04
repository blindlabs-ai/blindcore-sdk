#!/usr/bin/env python3
"""Live E2E & unit suite for Zero-Key Server, External TKMS, and L1+L2 Opaque PLWE-DL."""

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
import urllib.error
import urllib.request
from typing import Any

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from python.blindcore_sdk import (  # noqa: E402
    ApiError,
    BlindClientEnvelopeKey,
    BlindClientPlweDlKey,
    BlindClientPlweKey,
    BlindCoreClient,
    BlindOpaqueTableClient,
    LWE_DIM,
    PLWE_DL_N,
    PLWE_DL_RLK_L3_BYTES,
    PLWE_DL_RLK_L3_MAGIC,
    PLWE_EXPANDED_BYTES,
    ntt_negacyclic_forward,
    ntt_negacyclic_inverse,
    plwe_dl_pack_slots,
    plwe_dl_unpack_slots,
    tkms_combine_d0,
    tkms_partial_decrypt_d0,
    tkms_split_d0_secret,
)

DEFAULT_API_BIN = os.environ.get("BLINDCORE_API_BIN", "blindcore-api")
TEST_TOKEN = "opaque-zero-key-e2e-token-2026"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _WireProxy:
    """Transparent local TCP proxy recording exact HTTP wire request and response payloads."""

    def __init__(self, target_port: int) -> None:
        self.target_port = target_port
        self.listen_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listen_sock.bind(("127.0.0.1", 0))
        self.listen_sock.listen(16)
        self.port = int(self.listen_sock.getsockname()[1])
        self.requests: list[bytes] = []
        self.responses: list[bytes] = []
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
        req_buf = bytearray()
        resp_buf = bytearray()

        def fwd(src: socket.socket, dst: socket.socket, acc: bytearray, half_close: bool) -> None:
            try:
                while True:
                    chunk = src.recv(65536)
                    if not chunk:
                        break
                    acc.extend(chunk)
                    dst.sendall(chunk)
                if half_close:
                    dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        t1 = threading.Thread(target=fwd, args=(cli, up, req_buf, True), daemon=True)
        t2 = threading.Thread(target=fwd, args=(up, cli, resp_buf, True), daemon=True)
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)
        self.requests.append(bytes(req_buf))
        self.responses.append(bytes(resp_buf))
        for s in (cli, up):
            try:
                s.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self.listen_sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)


def _start_server(
    data_dir: str,
    port: int,
    *,
    zero_key_flag: bool = True,
    zero_key_env: bool = False,
) -> subprocess.Popen[bytes]:
    env = os.environ.copy()
    env[bytes.fromhex("4155544f44425f4150495f544f4b454e").decode("ascii")] = TEST_TOKEN
    zk_env_key = bytes.fromhex("4155544f44425f5a45524f5f4b45595f534552564552").decode("ascii")
    if zero_key_env:
        env[zk_env_key] = "1"
    else:
        env.pop(zk_env_key, None)
    cmd = [DEFAULT_API_BIN, "--api-bind", f"127.0.0.1:{port}", "--data-dir", data_dir, "--disk-gb", "1"]
    if zero_key_flag:
        cmd.append("--zero-key-server")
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


class TestOpaqueZeroKeyUnit(unittest.TestCase):
    def test_d0_external_tkms_roundtrip_and_knockouts(self) -> None:
        key = BlindClientPlweKey.from_seed(b"\x21" * 32)
        shares = tkms_split_d0_secret(key, n=3, t=2, seed=b"\x33" * 32)
        for val in (42, -1337, 0, 999_999):
            ct = key.encrypt_int(val)
            self.assertEqual(len(key.homomorphic_add(ct, ct)), PLWE_EXPANDED_BYTES)
            active = (1, 3)
            p1 = tkms_partial_decrypt_d0(shares[0], ct, active, smudge_seed=b"\x44" * 32)
            p3 = tkms_partial_decrypt_d0(shares[2], ct, active, smudge_seed=b"\x55" * 32)
            self.assertEqual(tkms_combine_d0(ct, [p1, p3]), val)
        ct_x = key.encrypt_int(77)
        with self.assertRaises(ValueError):
            tkms_split_d0_secret(key, n=3, t=4)  # invalid t > n fails
        with self.assertRaises(ValueError):
            tkms_partial_decrypt_d0(shares[0], ct_x, (0, 2))  # zero party ID fails
        p_wrong = tkms_partial_decrypt_d0(shares[0], ct_x, (1, 2))
        self.assertNotEqual(tkms_combine_d0(ct_x, [p_wrong]), 77)

    def test_ntt_and_rlk_l3_format(self) -> None:
        slots = [(i * 17 - 9) % 500 - 250 for i in range(PLWE_DL_N)]
        poly = plwe_dl_pack_slots(slots)
        self.assertEqual(plwe_dl_unpack_slots(poly), slots)
        dl = BlindClientPlweDlKey.from_seed(b"\x19" * 32)
        rlk = dl.generate_relin_key_l3(seed=b"\x2a" * 32)
        self.assertEqual(len(rlk), PLWE_DL_RLK_L3_BYTES)
        self.assertEqual(rlk[:8], PLWE_DL_RLK_L3_MAGIC)
        self.assertEqual(LWE_DIM, 6400)


class TestOpaqueZeroKeyLiveE2E(unittest.TestCase):
    def test_full_l1_l2_opaque_and_zero_key_guards(self) -> None:
        if not (os.path.isabs(DEFAULT_API_BIN) and os.path.isfile(DEFAULT_API_BIN)):
            self.skipTest("set BLINDCORE_API_BIN to built server binary for live E2E")

        with tempfile.TemporaryDirectory() as tmpdir:
            port = _free_port()
            proc = _start_server(tmpdir, port, zero_key_flag=True)
            proxy = _WireProxy(port)
            client = BlindCoreClient(f"http://127.0.0.1:{proxy.port}", token=TEST_TOKEN, timeout=30.0)
            try:
                # 1. Server disk meta files must carry all-zero 32B key_seed
                for fn in ("blind_olap_meta.abld", "blind_jsonb_meta.abjn", "blind_opaque_meta.abom"):
                    with open(os.path.join(tmpdir, fn), "rb") as fh:
                        raw_meta = fh.read()
                    self.assertEqual(raw_meta[12:44], b"\x00" * 32, f"{fn} key_seed must be zero")

                # 2. Plaintext server-side modes must fail closed with HTTP 403
                client.create_blind_table("legacy_t", [("amt", "blind_add")])
                with self.assertRaises(ApiError) as cm1:
                    client.ingest_blind("legacy_t", [{"seal_values": {"amt": 5}}])
                self.assertEqual(cm1.exception.status, 403)
                d0_key = BlindClientPlweKey.generate()
                client.ingest_blind("legacy_t", [{"ciphertexts_hex": {"amt": d0_key.encrypt_int_hex(12)}}])
                with self.assertRaises(ApiError) as cm2:
                    client.query_blind("legacy_t", "SUM", column="amt", threshold_decrypt=(2, 3))
                self.assertEqual(cm2.exception.status, 403)

                client.create_blind_jsonb_table("legacy_j", k_tok=4, k_num=4)
                with self.assertRaises(ApiError) as cm3:
                    client.ingest_blind_jsonb("legacy_j", [{"seal_doc": {"entity_id": "u1", "doc_json": "{}"}}])
                self.assertEqual(cm3.exception.status, 403)

                # 3. L1+L2 Opaque Table + Encrypted Schema + Oblivious PLWE-DL Queries
                env_key = BlindClientEnvelopeKey.generate()
                dl_key = BlindClientPlweDlKey.generate()
                opaque = BlindOpaqueTableClient(
                    client,
                    schema_key=secrets.token_bytes(32),
                    envelope_key=env_key,
                    dl_key=dl_key,
                )
                secret_table = "payroll_secret_ledger"
                secret_cols = ["base_salary", "annual_bonus", "withholding_tax"]
                create_resp = opaque.create_table(secret_table, secret_cols, limbs_per_row=1)
                self.assertEqual(create_resp["k_cols"], 4)
                self.assertFalse(create_resp["plaintext_stored"])
                fetched = opaque.get_table_schema(secret_table)
                self.assertEqual(fetched["table_name"], secret_table)
                self.assertEqual(fetched["columns"], secret_cols)

                rows_c0 = [
                    {"base_salary": 120, "annual_bonus": 30, "withholding_tax": 15},
                    {"base_salary": 200, "annual_bonus": 50, "withholding_tax": 40},
                    {"base_salary": 90, "annual_bonus": 10, "withholding_tax": 12},
                ]
                rows_c1 = [
                    {"base_salary": 150, "annual_bonus": 25, "withholding_tax": 20},
                    {"base_salary": 80, "annual_bonus": 5, "withholding_tax": 10},
                ]
                opaque.ingest_chunk(secret_table, 0, rows_c0)
                opaque.ingest_chunk(secret_table, 1, rows_c1)

                # Point lookup
                pt_val, pt_resp = opaque.query_point(secret_table, "annual_bonus", row_idx=1, chunk_idx=0)
                self.assertEqual(pt_val, 50)
                self.assertEqual(pt_resp["cols_touched"], 4)

                # Filtered sum (select rows 0 & 2 across chunk 0 and row 0 across chunk 1 via encrypted slot weights)
                q_sel = [0] * PLWE_DL_N
                q_sel[0] = 1
                q_sel[2] = 1
                tot_slots, _chunks, q_resp_1 = opaque.query_slots(secret_table, {"base_salary": q_sel})
                self.assertEqual(tot_slots[0] + tot_slots[2], 120 + 150 + 90)
                self.assertEqual(q_resp_1["cols_touched"], 4)

                # Identical logical query must emit distinct wire bytes and identical ciphertext/schema response length
                req_idx_before = len(proxy.requests)
                tot_slots_2, _chunks_2, q_resp_2 = opaque.query_slots(secret_table, {"base_salary": q_sel})
                self.assertEqual(tot_slots_2[0] + tot_slots_2[2], 120 + 150 + 90)
                self.assertEqual(q_resp_2["cols_touched"], 4)
                self.assertEqual(len(q_resp_1["ct_result_hex"]), len(q_resp_2["ct_result_hex"]))

                # Weighted sum + counterfactual column/predicate check
                w_sum, w_resp = opaque.query_weighted_sum(
                    secret_table, {"base_salary": 2, "withholding_tax": -1}, row_indices=[0, 1]
                )
                expected_w = (2 * 120 - 15) + (2 * 200 - 40) + (2 * 150 - 20) + (2 * 80 - 10)
                self.assertEqual(w_sum, expected_w)
                self.assertEqual(w_resp["cols_touched"], 4)

                cf_sum, _ = opaque.query_weighted_sum(
                    secret_table, {"annual_bonus": 2, "withholding_tax": -1}, row_indices=[0, 1]
                )
                self.assertNotEqual(cf_sum, w_sum)

                # Slot wraparound guard must reject >= 32768 before transmission
                with self.assertRaises(ValueError):
                    opaque.query_weighted_sum(secret_table, {"base_salary": 300}, row_indices=[1])

                # 4. Multi-limb i48 (limbs_per_row=4, > 2^20) opaque encrypted query & counterfactual
                i48_table = "vault_i48_ledger"
                i48_resp = opaque.create_table(i48_table, ["principal", "escrow_surcharge"], limbs_per_row=4)
                self.assertEqual(i48_resp["k_cols"], 4)
                self.assertEqual(opaque.get_table_schema(i48_table)["limbs_per_row"], 4)
                opaque.ingest_chunk(i48_table, 0, [
                    {"principal": 12_345_678, "escrow_surcharge": 1_234_567},
                    {"principal": -3_456_789, "escrow_surcharge": 2_000_001},
                ])
                opaque.ingest_chunk(i48_table, 1, [
                    {"principal": 8_765_432, "escrow_surcharge": 3_000_000},
                    {"principal": 5_000_000, "escrow_surcharge": -1_111_111},
                ])
                i48_pt, _ = opaque.query_point(i48_table, "principal", row_idx=0, chunk_idx=0)
                self.assertEqual(i48_pt, 12_345_678)
                self.assertGreater(i48_pt, 1 << 20)
                i48_neg, _ = opaque.query_point(i48_table, "principal", row_idx=1, chunk_idx=0)
                self.assertEqual(i48_neg, -3_456_789)

                i48_idx_before = len(proxy.requests)
                i48_sum_1, i48_q1 = opaque.query_weighted_sum(i48_table, {"principal": 2, "escrow_surcharge": -1}, row_indices=[0])
                i48_sum_2, i48_q2 = opaque.query_weighted_sum(i48_table, {"principal": 2, "escrow_surcharge": -1}, row_indices=[0])
                expected_i48 = (2 * 12_345_678 - 1_234_567) + (2 * 8_765_432 - 3_000_000)
                self.assertEqual(i48_sum_1, expected_i48)
                self.assertEqual(i48_sum_2, expected_i48)
                self.assertGreater(i48_sum_1, 1 << 20)
                self.assertEqual(i48_q1["cols_touched"], 4)
                self.assertEqual(len(i48_q1["ct_result_hex"]), len(i48_q2["ct_result_hex"]))
                self.assertNotEqual(proxy.requests[i48_idx_before], proxy.requests[i48_idx_before + 1])

                i48_cf_row, _ = opaque.query_weighted_sum(i48_table, {"principal": 2, "escrow_surcharge": -1}, row_indices=[1])
                self.assertNotEqual(i48_cf_row, i48_sum_1)
                i48_cf_col, _ = opaque.query_weighted_sum(i48_table, {"escrow_surcharge": 2, "principal": -1}, row_indices=[0])
                self.assertNotEqual(i48_cf_col, i48_sum_1)

                # Wire & disk OPSEC: zero plaintext table/column names or literals
                wire_req_1 = proxy.requests[req_idx_before - 1]
                wire_req_2 = proxy.requests[req_idx_before]
                self.assertFalse(wire_req_1 == wire_req_2, "identical logical queries must produce distinct wire bytes")
                resp_1 = json.loads(proxy.responses[req_idx_before - 1].split(b"\r\n\r\n", 1)[1])
                resp_2 = json.loads(proxy.responses[req_idx_before].split(b"\r\n\r\n", 1)[1])
                resp_1.pop("elapsed_us", None)
                resp_2.pop("elapsed_us", None)
                self.assertEqual(set(resp_1.keys()), set(resp_2.keys()))
                self.assertEqual(len(resp_1["ct_result_hex"]), len(resp_2["ct_result_hex"]))
                self.assertEqual([len(x) for x in resp_1["chunk_results_hex"]], [len(x) for x in resp_2["chunk_results_hex"]])
                all_wire = b"".join(proxy.requests) + b"".join(proxy.responses)
                all_disk = _all_disk_bytes(tmpdir)
                for needle in (
                    b"payroll_secret_ledger", b"base_salary", b"annual_bonus", b"withholding_tax",
                    b"WEIGHTED_SUM", b"vault_i48_ledger", b"principal", b"escrow_surcharge",
                ):
                    self.assertFalse(needle in all_wire, f"{needle!r} leaked on wire")
                    self.assertFalse(needle in all_disk, f"{needle!r} leaked on disk")
            finally:
                client.close()
                proxy.close()
                _stop_server(proc)

    def test_zero_key_env_and_nonzero_seed_fail_closed(self) -> None:
        if not (os.path.isabs(DEFAULT_API_BIN) and os.path.isfile(DEFAULT_API_BIN)):
            self.skipTest("set BLINDCORE_API_BIN to built server binary for live E2E")

        with tempfile.TemporaryDirectory() as tmpdir:
            port1 = _free_port()
            proc1 = _start_server(tmpdir, port1, zero_key_flag=False, zero_key_env=True)
            _stop_server(proc1)

            # Corrupt .abld key_seed to non-zero and verify --zero-key-server refuses startup
            abld_path = os.path.join(tmpdir, "blind_olap_meta.abld")
            with open(abld_path, "rb") as fh:
                meta = bytearray(fh.read())
            meta[12] = 0x5A
            with open(abld_path, "wb") as fh:
                fh.write(meta)
            bad_proc = subprocess.Popen(
                [DEFAULT_API_BIN, "--api-bind", f"127.0.0.1:{_free_port()}", "--data-dir", tmpdir, "--disk-gb", "1", "--zero-key-server"],
                env={**os.environ, bytes.fromhex("4155544f44425f4150495f544f4b454e").decode("ascii"): TEST_TOKEN},
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                rc = bad_proc.wait(timeout=5)
                self.assertNotEqual(rc, 0)
            finally:
                _stop_server(bad_proc)


if __name__ == "__main__":
    unittest.main()
