"""Unit tests for FVEC0001 VecNamespace, MAAT_BLIND_SQL_V1 E2EE, and compact_rx PLWE-D0."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY_DIR = ROOT / "python"
if str(PY_DIR) not in sys.path:
    sys.path.insert(0, str(PY_DIR))

import blindcore
import blindcore_sdk as sdk
from blindcore import blind_e2ee


class _StubClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict | None]] = []

    def _request(self, method: str, path: str, body_obj: dict | None = None, *, params=None):
        self.calls.append((method, path, body_obj))
        return {"ok": True, "path": path, "body": body_obj}


class TestVecAndE2eeSdk(unittest.TestCase):
    def test_quantize_f32_to_i16_q12_and_counterfactual(self) -> None:
        v1 = [1.0, 0.0, 0.0, 0.0] * 4
        v2 = [0.0, 1.0, 0.0, 0.0] * 4
        q1 = blindcore.quantize_f32_to_i16_q12(v1)
        q2 = blindcore.quantize_f32_to_i16_q12(v2)
        self.assertEqual(len(q1), 16)
        self.assertNotEqual(q1, q2)
        self.assertEqual(q1, sdk.quantize_f32_to_i16_q12(v1))
        self.assertTrue(all(isinstance(x, int) and -32767 <= x <= 32767 for x in q1))

    def test_vec_namespace_validation_and_requests(self) -> None:
        stub = _StubClient()
        vec = blindcore.VecNamespace(stub)  # type: ignore[arg-type]
        vec.status()
        self.assertEqual(stub.calls[-1][0], "GET")
        self.assertEqual(stub.calls[-1][1], "/api/v1/vec/status")

        sample = [100] * 16
        vec.build("bench_col", [sample], k0=16, payload_bytes=24)
        self.assertEqual(stub.calls[-1][1], "/api/v1/vec/build")
        self.assertEqual(stub.calls[-1][2]["collection"], "bench_col")

        vec.search("bench_col", sample, top_k=5, nprobe=8)
        self.assertEqual(stub.calls[-1][1], "/api/v1/vec/search")
        self.assertEqual(stub.calls[-1][2]["top_k"], 5)

        with self.assertRaises(ValueError):
            vec.build("bench_col", [[1.5] * 16])  # type: ignore[list-item]
        with self.assertRaises(ValueError):
            vec.build("../bad", [sample])
        with self.assertRaises(ValueError):
            vec.search("bench_col", [1] * 15)

    def test_blind_e2ee_roundtrip_and_tamper_knockout(self) -> None:
        srv_d, srv_jwk = blind_e2ee.generate_ecdh_keypair()
        wire, ctx = blind_e2ee.seal_blind_request({"sql": "SELECT 42"}, "k-test-1", srv_jwk, compress=True, pad64=True)
        self.assertEqual(wire["protocol"], blind_e2ee.MAAT_BLIND_PROTOCOL)
        self.assertNotIn("SELECT 42", json.dumps(wire))

        # Simulate server unseal + seal response using srv_d
        cx, cy, client_thumb = blind_e2ee.parse_public_jwk(wire["client_pub_jwk"])
        shared = blind_e2ee._smul(srv_d, (cx, cy))
        assert shared is not None
        shared_x = shared[0].to_bytes(32, "big")
        nonce_req = base64.b64decode(wire["nonce_req_b64"])
        nonce_res = b"\x33" * 16
        resp_plain = json.dumps({"rows": [[42]]}, separators=(",", ":")).encode("utf-8")
        okm = blind_e2ee.hkdf_sha256(shared_x, nonce_req + nonce_res, blind_e2ee._RES_INFO + b"k-test-1", 64)
        ct = blind_e2ee._ctr_xor(okm[:32], nonce_res, resp_plain)
        aad = f"{blind_e2ee.MAAT_BLIND_PROTOCOL}|RES|k-test-1|{client_thumb}".encode("ascii")
        tag = hmac.new(okm[32:], nonce_res + aad + ct, hashlib.sha256).digest()
        frame = b"AGQL" + bytes([1, 3, 0]) + struct.pack("<I", len(resp_plain)) + nonce_res + ct + tag
        receipt = hashlib.sha256(blind_e2ee._RECEIPT_INFO + b"k-test-1" + nonce_req + nonce_res + frame).hexdigest()
        wire_resp = {
            "protocol": blind_e2ee.MAAT_BLIND_PROTOCOL,
            "key_id": "k-test-1",
            "nonce_res_b64": base64.b64encode(nonce_res).decode("ascii"),
            "response_envelope_b64": base64.b64encode(frame).decode("ascii"),
            "receipt_sha256": receipt,
        }
        out = blind_e2ee.unseal_blind_response(wire_resp, ctx)
        self.assertEqual(out["rows"], [[42]])

        # Counterfactual tamper knockout
        bad_resp = dict(wire_resp)
        bad_frame = bytearray(frame)
        bad_frame[-1] ^= 0x01
        bad_resp["response_envelope_b64"] = base64.b64encode(bytes(bad_frame)).decode("ascii")
        with self.assertRaises(ValueError):
            blind_e2ee.unseal_blind_response(bad_resp, ctx)

        # BJNB token counterfactual distinctness
        t1 = blind_e2ee.derive_bjnb_containment_token_hex(b"k" * 32, "/role", "admin")
        t2 = blind_e2ee.derive_bjnb_containment_token_hex(b"k" * 32, "/role", "guest")
        self.assertNotEqual(t1, t2)

    def test_compact_rx_ternary_decrypt_parity_and_wrong_key_knockout(self) -> None:
        key = sdk.BlindClientPlweKey.from_seed(hashlib.sha256(b"compact-rx-seed-0001").digest())
        wrong_key = sdk.BlindClientPlweKey.from_seed(hashlib.sha256(b"compact-rx-seed-9999").digest())
        xs = [12, -7, 5, 19, -3, 8]
        inputs_hex = [key.encrypt_int_hex(x) for x in xs]
        w_mat = [
            [1, -1, 0, 1, -1, 1],
            [-1, 0, 1, 1, 1, -1],
        ]
        flat_w = [w for row in w_mat for w in row]
        weights_b5 = sdk.pack_ternary_b5(flat_w)

        # Server-side compact b-only fold
        b_ins = [int.from_bytes(bytes.fromhex(hx)[64:80], "little") for hx in inputs_hex]
        compact_hex: list[str] = []
        for row in w_mat:
            b_acc = 0
            for w, b_i in zip(row, b_ins):
                if w == 1:
                    b_acc = (b_acc + b_i) % sdk.LWE_Q0
                elif w == -1:
                    b_acc = (b_acc - b_i) % sdk.LWE_Q0
            payload = b_acc.to_bytes(16, "little")
            hdr_no_crc = sdk.PLWE_MAGIC + struct.pack(
                "<HBBIQQq16sI", 1, sdk.PLWE_PROFILE_D0, sdk.PLWE_COMPACT_FLAG, 1, sdk.LWE_PLAIN_MOD, 1, 1, b"\x00" * 16, 16
            )
            crc = sdk.crc32c(hdr_no_crc + payload)
            compact_hex.append((hdr_no_crc + struct.pack("<I", crc) + payload).hex())

        dec = key.decrypt_compact_ternary_outputs(inputs_hex, weights_b5, 6, 2, compact_hex)
        expected = [sum(w * x for w, x in zip(row, xs)) for row in w_mat]
        self.assertEqual(dec, expected)

        # Wrong-key counterfactual knockout
        bad_dec = wrong_key.decrypt_compact_ternary_outputs(inputs_hex, weights_b5, 6, 2, compact_hex)
        self.assertNotEqual(bad_dec, expected)


if __name__ == "__main__":
    unittest.main()
