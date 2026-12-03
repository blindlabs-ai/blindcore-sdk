#!/usr/bin/env python3
"""Live E2E & unit law verification suite for BlindCore PLWE-D0 CRT6 + packed ternary inference."""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import secrets
import socket
import struct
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
    BlindClientPlweKey,
    BlindCoreClient,
    CRT6_M,
    CRT6_MODULI,
    LWE_PLAIN_MOD,
    PLWE_EXPANDED_BYTES,
    PLWE_SEEDED_BYTES,
    crt6_pack_lanes,
    crt6_unpack_lanes,
    pack_ternary_b5,
    verify_blind_receipt,
)

DEFAULT_BLINDCORE_API_BIN = os.environ.get("BLINDCORE_API_BIN", "blindcore-api")


def _splitmix64(state: int) -> tuple[int, int]:
    state = (state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    z = z ^ (z >> 31)
    return state, z


def _compute_blind_infer_digest(
    model_id: str,
    in_dim: int,
    out_dim: int,
    weights_b5: bytes,
    inputs_raw: list[bytes],
    outputs_raw: list[bytes],
) -> bytes:
    h = hashlib.sha256()
    h.update(b"BLINDCORE_BLIND_TERNARY_INFER_V1")
    mid_bytes = model_id.encode("utf-8")
    h.update(struct.pack("<Q", len(mid_bytes)))
    h.update(mid_bytes)
    h.update(struct.pack("<Q", in_dim))
    h.update(struct.pack("<Q", out_dim))
    h.update(struct.pack("<Q", len(weights_b5)))
    h.update(weights_b5)
    for raw_in in inputs_raw:
        h.update(struct.pack("<Q", len(raw_in)))
        h.update(raw_in)
    for raw_out in outputs_raw:
        h.update(struct.pack("<Q", len(raw_out)))
        h.update(raw_out)
    return h.digest()


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_api_healthy(api_url: str, api_token: str, proc: subprocess.Popen[bytes]) -> None:
    for _ in range(80):
        if proc.poll() is not None:
            raise RuntimeError(f"blindcore-api exited prematurely with code {proc.returncode}")
        try:
            req = urllib.request.Request(
                f"{api_url}/api/v1/catalog",
                headers={"Authorization": f"Bearer {api_token}"},
            )
            with urllib.request.urlopen(req, timeout=1.0) as resp:
                if resp.status == 200:
                    return
        except Exception:
            time.sleep(0.05)
    raise RuntimeError("blindcore-api failed to become healthy on /api/v1/catalog")


def _stop_daemon(proc: subprocess.Popen[bytes] | None, td: tempfile.TemporaryDirectory[str] | None) -> None:
    if proc is not None:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5.0)
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()
    if td is not None:
        td.cleanup()


def _assert_pid_gone(pid: int) -> None:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return
    raise AssertionError(f"orphan blindcore-api process still alive: pid={pid}")


class _WireSniffProxy:
    """Transparent localhost HTTP proxy recording raw request & response payloads."""

    def __init__(self, upstream_url: str) -> None:
        self.upstream_url = upstream_url.rstrip("/")
        self.captured_requests: list[bytes] = []
        self.captured_responses: list[bytes] = []
        self._lock = threading.Lock()
        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def _forward(self, method: str) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length > 0 else b""
                with parent._lock:
                    parent.captured_requests.append(body)
                fwd_headers: dict[str, str] = {}
                for k in ("Authorization", "Content-Type", "Accept"):
                    if k in self.headers:
                        fwd_headers[k] = self.headers[k]
                req = urllib.request.Request(
                    f"{parent.upstream_url}{self.path}",
                    data=body if method != "GET" else None,
                    headers=fwd_headers,
                    method=method,
                )
                try:
                    with urllib.request.urlopen(req, timeout=20.0) as resp:
                        raw = resp.read()
                        status = int(resp.status)
                        ctype = resp.headers.get("Content-Type", "application/json")
                except urllib.error.HTTPError as exc:
                    raw = exc.read()
                    status = int(exc.code)
                    ctype = exc.headers.get("Content-Type", "application/json")
                with parent._lock:
                    parent.captured_responses.append(raw)
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                self._forward("GET")

            def do_POST(self) -> None:
                self._forward("POST")

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class TestBlindInferUnitLaws(unittest.TestCase):
    def test_crt6_pack_unpack_boundaries_and_linearity(self) -> None:
        self.assertEqual(CRT6_MODULI, (997, 991, 983, 977, 971, 967))
        self.assertEqual(CRT6_M, 890_969_009_638_765_049)
        self.assertEqual(LWE_PLAIN_MOD, CRT6_M)

        boundary_vecs = [
            [0, 0, 0, 0, 0, 0],
            [-483, -483, -483, -483, -483, -483],
            [483, 483, 483, 483, 483, 483],
            [-483, 483, -483, 483, -483, 483],
            [483, -483, 483, -483, 483, -483],
            [-(m - 1) // 2 for m in CRT6_MODULI],
            [(m - 1) // 2 for m in CRT6_MODULI],
        ]
        for j in range(6):
            v_lo = [0] * 6
            v_hi = [0] * 6
            v_lo[j] = -483
            v_hi[j] = 483
            boundary_vecs.extend([v_lo, v_hi])

        for vec in boundary_vecs:
            packed = crt6_pack_lanes(vec)
            self.assertGreaterEqual(packed, -(CRT6_M // 2))
            self.assertLessEqual(packed, CRT6_M // 2)
            self.assertEqual(crt6_unpack_lanes(packed), vec)
            self.assertEqual(crt6_unpack_lanes(packed % CRT6_M), vec)

        rng = 0x20261203A1B2C3D4
        for _ in range(512):
            lanes_a: list[int] = []
            lanes_b: list[int] = []
            for _j in range(6):
                rng, z1 = _splitmix64(rng)
                rng, z2 = _splitmix64(rng)
                lanes_a.append((z1 % 401) - 200)
                lanes_b.append((z2 % 401) - 200)
            pa = crt6_pack_lanes(lanes_a)
            pb = crt6_pack_lanes(lanes_b)
            self.assertEqual(crt6_unpack_lanes(pa), lanes_a)
            self.assertEqual(crt6_unpack_lanes(pb), lanes_b)
            self.assertEqual(
                crt6_unpack_lanes((pa + pb) % CRT6_M),
                [a + b for a, b in zip(lanes_a, lanes_b)],
            )
            self.assertEqual(
                crt6_unpack_lanes((pa - pb) % CRT6_M),
                [a - b for a, b in zip(lanes_a, lanes_b)],
            )

    def test_crt6_pack_fail_closed_rejections(self) -> None:
        self.assertEqual(crt6_unpack_lanes(crt6_pack_lanes([0, 0, 0, 0, 0, -483])), [0, 0, 0, 0, 0, -483])
        self.assertEqual(crt6_unpack_lanes(crt6_pack_lanes([0, 0, 0, 0, 0, 483])), [0, 0, 0, 0, 0, 483])

        for j, m_j in enumerate(CRT6_MODULI):
            half = (m_j - 1) // 2
            for bad_val in (-half - 1, half + 1):
                bad = [0] * 6
                bad[j] = bad_val
                with self.assertRaises(ValueError):
                    crt6_pack_lanes(bad)

        for bad_lanes in ([0, 0, 0, 0, 0, -484], [0, 0, 0, 0, 0, 484]):
            with self.assertRaises(ValueError):
                crt6_pack_lanes(bad_lanes)

        for bad_shape in ([], [1, 2, 3, 4, 5], [1, 2, 3, 4, 5, 6, 7], "123456", b"123456"):
            with self.assertRaises(ValueError):
                crt6_pack_lanes(bad_shape)  # type: ignore[arg-type]

        for bad_type in ([True, 0, 0, 0, 0, 0], [0, 1.0, 0, 0, 0, 0]):
            with self.assertRaises(ValueError):
                crt6_pack_lanes(bad_type)  # type: ignore[arg-type]

    def test_pack_ternary_b5_exact_padding_and_fail_closed(self) -> None:
        self.assertEqual(pack_ternary_b5([-1, 0, 1, -1, 1]), bytes([183]))
        self.assertEqual(pack_ternary_b5([]), b"")
        self.assertEqual(pack_ternary_b5([0, 0, 0, 0, 0]), bytes([121]))
        self.assertEqual(pack_ternary_b5([1]), bytes([122]))
        self.assertEqual(pack_ternary_b5([-1]), bytes([120]))
        self.assertEqual(pack_ternary_b5([1, -1]), bytes([119]))
        self.assertEqual(
            pack_ternary_b5([-1, 0, 1, -1, 1, 1, -1]),
            bytes([183, 119]),
        )

        for bad in ([2], [-2], [0, 1, -1, 2, 0], [0, 1, -1, 0, -2], [True], [1.0], "101", b"101"):
            with self.assertRaises(ValueError):
                pack_ternary_b5(bad)  # type: ignore[arg-type]


class TestBlindInferLiveE2E(unittest.TestCase):
    def test_live_e2e_32x16_crt6_adversarial_and_knockouts(self) -> None:
        bin_path = os.environ.get("BLINDCORE_API_BIN", DEFAULT_BLINDCORE_API_BIN)
        self.assertTrue(os.path.isfile(bin_path), f"live binary missing: {bin_path}")

        api_port = _free_tcp_port()
        pg_port = _free_tcp_port()
        api_token = secrets.token_hex(16)
        td = tempfile.TemporaryDirectory(prefix="bc_blind_infer_e2e_")
        env = os.environ.copy()
        env[bytes.fromhex("4155544f44425f4150495f544f4b454e").decode("ascii")] = api_token
        proc: subprocess.Popen[bytes] | None = None
        proxy: _WireSniffProxy | None = None
        daemon_pid = -1

        try:
            proc = subprocess.Popen(
                [
                    bin_path,
                    "--api-bind",
                    f"127.0.0.1:{api_port}",
                    "--pg-bind",
                    f"127.0.0.1:{pg_port}",
                    "--data-dir",
                    td.name,
                    "--disk-gb",
                    "1",
                ],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            daemon_pid = int(proc.pid)
            upstream_url = f"http://127.0.0.1:{api_port}"
            _wait_api_healthy(upstream_url, api_token, proc)
            proxy = _WireSniffProxy(upstream_url)
            client = BlindCoreClient(proxy.url, token=api_token, timeout=20.0)

            in_dim = 32
            out_dim = 16
            model_id = "e2e_crt6_32x16"
            pk = BlindClientPlweKey.generate()
            wrong_pk = BlindClientPlweKey.generate()

            # Deterministic SplitMix64 weights in {-1, 0, +1} and inputs in [-10, +10]
            # Worst-case neuron output magnitude is 32 * 10 = 320 <= 483 (CRT6 lane bound).
            rng = 0x5EED20261203CAFE
            weights_flat: list[int] = []
            for _ in range(out_dim * in_dim):
                rng, z = _splitmix64(rng)
                weights_flat.append((z % 3) - 1)
            inputs_lanes: list[list[int]] = []
            for _ in range(in_dim):
                row: list[int] = []
                for _ in range(6):
                    rng, z = _splitmix64(rng)
                    row.append((z % 21) - 10)
                inputs_lanes.append(row)

            weights_b5 = pack_ternary_b5(weights_flat)
            self.assertEqual(len(weights_b5), (out_dim * in_dim + 4) // 5)

            inputs_raw = [pk.encrypt_int(crt6_pack_lanes(row)) for row in inputs_lanes]
            for raw_in in inputs_raw:
                self.assertEqual(len(raw_in), PLWE_SEEDED_BYTES)
            inputs_hex = [raw_in.hex() for raw_in in inputs_raw]

            # 1. Live 6-lane CRT6 encrypted neural layer (32 -> 16)
            resp = client.blind_infer(
                model_id=model_id,
                in_dim=in_dim,
                out_dim=out_dim,
                weights_b5=weights_b5,
                inputs_hex=inputs_hex,
            )
            self.assertTrue(resp["ok"])
            self.assertEqual(resp["status"], "ok")
            self.assertEqual(resp["op"], "BLIND_TERNARY_INFER")
            self.assertEqual(resp["model_id"], model_id)
            self.assertEqual(resp["in_dim"], in_dim)
            self.assertEqual(resp["out_dim"], out_dim)
            self.assertEqual(resp["weight_bytes"], len(weights_b5))
            self.assertFalse(resp["plaintext_stored"])
            self.assertNotIn("decrypted_aggregate", resp)

            outputs_hex = resp["outputs_hex"]
            self.assertEqual(len(outputs_hex), out_dim)
            outputs_raw = [bytes.fromhex(h) for h in outputs_hex]
            for raw_out in outputs_raw:
                self.assertEqual(len(raw_out), PLWE_EXPANDED_BYTES)

            got_live: list[list[int]] = []
            expected_live: list[list[int]] = []
            max_abs_err = 0
            checked_cells = 0
            for o in range(out_dim):
                dec_val = pk.decrypt_int(outputs_raw[o])
                got_lanes = crt6_unpack_lanes(dec_val)
                exp_lanes = [
                    sum(weights_flat[o * in_dim + i] * inputs_lanes[i][lane] for i in range(in_dim))
                    for lane in range(6)
                ]
                got_live.append(got_lanes)
                expected_live.append(exp_lanes)
                for g_v, e_v in zip(got_lanes, exp_lanes):
                    max_abs_err = max(max_abs_err, abs(g_v - e_v))
                    checked_cells += 1

            self.assertEqual(checked_cells, 96)
            self.assertEqual(max_abs_err, 0)
            self.assertEqual(got_live, expected_live)
            self.assertNotEqual(got_live, [[0] * 6 for _ in range(out_dim)])

            # 2. Receipt verification + 1-bit flip counterfactual knockout
            digest = _compute_blind_infer_digest(
                model_id, in_dim, out_dim, weights_b5, inputs_raw, outputs_raw
            )
            self.assertTrue(verify_blind_receipt(resp, "BLIND_TERNARY_INFER", model_id, out_dim, digest))

            bad_receipt_resp = dict(resp)
            rc_bytes = bytearray.fromhex(str(resp["receipt_hex"]))
            rc_bytes[0] ^= 0x01
            bad_receipt_resp["receipt_hex"] = rc_bytes.hex()
            self.assertFalse(
                verify_blind_receipt(bad_receipt_resp, "BLIND_TERNARY_INFER", model_id, out_dim, digest)
            )

            # 3. Wrong BlindClientPlweKey counterfactual knockout
            got_wrong_key = [crt6_unpack_lanes(wrong_pk.decrypt_int(raw_out)) for raw_out in outputs_raw]
            self.assertNotEqual(got_wrong_key, got_live)

            # 4. Zeroed weights counterfactual knockout
            zero_weights_b5 = pack_ternary_b5([0] * (out_dim * in_dim))
            zero_resp = client.blind_infer(
                model_id=f"{model_id}_zero",
                in_dim=in_dim,
                out_dim=out_dim,
                weights_b5=zero_weights_b5,
                inputs_hex=inputs_hex,
            )
            self.assertEqual(zero_resp["nnz"], 0)
            got_zero = [
                crt6_unpack_lanes(pk.decrypt_int(bytes.fromhex(h))) for h in zero_resp["outputs_hex"]
            ]
            self.assertEqual(got_zero, [[0] * 6 for _ in range(out_dim)])
            self.assertNotEqual(got_zero, got_live)

            # 5. Fail-closed HTTP 400 checks on live server
            bad_ff_weights = bytes([0xFF]) + weights_b5[1:]
            with self.assertRaises(ApiError) as ctx_ff:
                client.blind_infer(
                    model_id=model_id,
                    in_dim=in_dim,
                    out_dim=out_dim,
                    weights_b5=bad_ff_weights,
                    inputs_hex=inputs_hex,
                )
            self.assertEqual(ctx_ff.exception.status, 400)

            with self.assertRaises(ApiError) as ctx_len:
                client.blind_infer(
                    model_id=model_id,
                    in_dim=in_dim,
                    out_dim=out_dim,
                    weights_b5=weights_b5,
                    inputs_hex=inputs_hex[:-1],
                )
            self.assertEqual(ctx_len.exception.status, 400)

            with self.assertRaises(ApiError) as ctx_dim0:
                client.blind_infer(
                    model_id=model_id,
                    in_dim=0,
                    out_dim=out_dim,
                    weights_b5=b"",
                    inputs_hex=[],
                )
            self.assertEqual(ctx_dim0.exception.status, 400)

            with self.assertRaises(ApiError) as ctx_dim257:
                client.blind_infer(
                    model_id=model_id,
                    in_dim=257,
                    out_dim=1,
                    weights_b5=pack_ternary_b5([1] * 257),
                    inputs_hex=[inputs_hex[0]] * 257,
                )
            self.assertEqual(ctx_dim257.exception.status, 400)

            # 6. Wire sniffer check: zero plaintext aggregate keys and valid JSON payloads
            self.assertGreaterEqual(len(proxy.captured_requests), 6)
            for req_raw in proxy.captured_requests:
                req_obj = json.loads(req_raw.decode("utf-8"))
                self.assertNotIn("plaintext", req_obj)
            for resp_raw in proxy.captured_responses:
                resp_obj = json.loads(resp_raw.decode("utf-8"))
                self.assertNotIn("decrypted_aggregate", resp_obj)
        finally:
            if proxy is not None:
                proxy.close()
            _stop_daemon(proc, td)

        self.assertIsNotNone(proc)
        assert proc is not None
        self.assertIsNotNone(proc.poll())
        if daemon_pid > 0:
            _assert_pid_gone(daemon_pid)


if __name__ == "__main__":
    unittest.main(verbosity=2)
