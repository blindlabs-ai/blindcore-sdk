#!/usr/bin/env python3
"""End-to-end verification suite for BlindCore SDK primary zero-rans packaging.

Covers:
1. Native ctypes zero_rans_bridge loading and ABI v1 checks
2. Lossless roundtrip + counterfactual non-degeneracy across MaxRatio and VpnFast
3. Live zero-rans vs xz -9 comparison on structured telemetry and JSON payloads
4. Fail-closed zip-bomb, max_bytes, tamper, and padding knockouts
5. CRIME-resistant ZRE1 compress-then-pad64-then-encrypt AEAD envelopes
6. Bit-exact cross-runtime parity: Python native ctypes <-> Node.js bundled WASM32
"""

from __future__ import annotations

import base64
import json
import lzma
import os
import secrets
import shutil
import struct
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "python"))

import blindcore  # noqa: E402
from blindcore import zrans  # noqa: E402


def make_columnar_32b_payload(rows: int = 2048) -> bytes:
    buf = bytearray()
    for i in range(rows):
        ts = 1_700_000_000_000 + i * 1000
        price_q = 100_000 + (i % 64) * 3 - (i // 32)
        qty_q = 500 + (i % 16) * 10
        flags = i & 7
        buf.extend(struct.pack("<QqqQ", ts, price_q, qty_q, flags))
    return bytes(buf)


def make_json_batch(rows: int = 256) -> bytes:
    items = [
        {
            "table": "firehose_telemetry",
            "tenant": f"org-{i % 4}",
            "node": f"edge-{i % 8:02d}",
            "seq": 10_000 + i,
            "latency_us": 120 + (i % 19),
            "ok": True,
        }
        for i in range(rows)
    ]
    return json.dumps(items, separators=(",", ":")).encode("utf-8")


def test_native_roundtrip_and_counterfactual() -> None:
    assert zrans.is_available(), "native zero-rans library must be built and loadable"
    assert zrans.abi_version() == 1
    assert zrans.library_path() is not None
    assert blindcore.zrans_available() is True

    json_a = make_json_batch(128)
    json_b = json_a.replace(b"edge-00", b"edge-99")
    comp_a = zrans.compress(json_a, profile="max_ratio")
    comp_b = zrans.compress(json_b, profile="max_ratio")
    fast_a = zrans.compress(json_a, profile="fast")

    assert comp_a[:5] == b"ZRANS"
    assert comp_a != comp_b
    assert zrans.decompressed_len(comp_a) == len(json_a)
    assert zrans.decompress(comp_a) == json_a
    assert zrans.decompress(comp_b) == json_b
    assert zrans.decompress(fast_a) == json_a
    assert len(comp_a) < len(json_a) // 10

    for sample in (b"", b"x", b"short ascii payload", secrets.token_bytes(8192)):
        for prof in ("max_ratio", "fast"):
            w = zrans.compress(sample, profile=prof)
            assert zrans.decompressed_len(w) == len(sample)
            assert zrans.decompress(w) == sample


def test_beats_xz9_on_structured_payloads() -> dict[str, int]:
    col32 = make_columnar_32b_payload(2048)
    zrans_col = zrans.compress(col32, profile="max_ratio")
    xz_col = lzma.compress(col32, format=lzma.FORMAT_XZ, preset=9 | lzma.PRESET_EXTREME)
    assert zrans.decompress(zrans_col) == col32
    assert len(zrans_col) < len(xz_col), (
        f"expected zero-rans ({len(zrans_col)} B) < xz -9 ({len(xz_col)} B) on 32B columnar payload"
    )

    json_batch = make_json_batch(256)
    zrans_json = zrans.compress(json_batch, profile="max_ratio")
    xz_json = lzma.compress(json_batch, format=lzma.FORMAT_XZ, preset=9 | lzma.PRESET_EXTREME)
    assert zrans.decompress(zrans_json) == json_batch
    assert len(zrans_json) < len(xz_json), (
        f"expected zero-rans ({len(zrans_json)} B) < xz -9 ({len(xz_json)} B) on JSON telemetry batch"
    )

    return {
        "col32_raw": len(col32),
        "col32_zrans": len(zrans_col),
        "col32_xz9": len(xz_col),
        "json_raw": len(json_batch),
        "json_zrans": len(zrans_json),
        "json_xz9": len(xz_json),
    }


def test_fail_closed_security_knockouts() -> None:
    # 1. Forged ZRANS zip-bomb declaring 64 MiB must be rejected before allocation.
    bomb = b"ZRANS\x00\x80\x80\x80\x20\x00"
    try:
        zrans.decompress(bomb)
        raise AssertionError("zip bomb must fail closed")
    except zrans.ZransError:
        pass

    # 2. Explicit max_bytes guard must fail closed.
    payload = make_json_batch(32)
    comp = zrans.compress(payload)
    try:
        zrans.decompress(comp, max_bytes=128)
        raise AssertionError("max_bytes ceiling must fail closed")
    except zrans.ZransError:
        pass

    # 3. Truncated stream, corrupt magic, and invalid version flags must fail closed.
    for malformed in (comp[:-1], b"XXXX" + comp[4:], comp[:5] + b"\xff" + comp[6:]):
        try:
            zrans.decompress(malformed)
            raise AssertionError("malformed zero-rans stream must fail closed")
        except zrans.ZransError:
            pass


def test_zre1_compress_pad64_encrypt() -> dict[str, int]:
    key = secrets.token_bytes(32)
    other_key = secrets.token_bytes(32)
    aad = b"tenant=acme:route=/api/v1/ingest"
    plain = make_json_batch(256)

    frame = zrans.seal_zre1(plain, key, aad=aad, pad_log2=6)
    assert b"firehose_telemetry" not in frame
    # Header (16) + nonce (12) + padded_body (multiple of 64) + tag (16)
    assert (len(frame) - 44) % 64 == 0
    assert len(frame) < len(plain) // 10
    assert zrans.open_zre1(frame, key, aad=aad) == plain

    # Wrong AAD, wrong key, and 1-bit tamper must all fail closed before decompression.
    for bad_call in (
        lambda: zrans.open_zre1(frame, key, aad=b"wrong"),
        lambda: zrans.open_zre1(frame, other_key, aad=aad),
        lambda: zrans.open_zre1(bytes([frame[0] ^ 1]) + frame[1:], key, aad=aad),
        lambda: zrans.open_zre1(frame[:-1] + bytes([frame[-1] ^ 1]), key, aad=aad),
    ):
        try:
            bad_call()
            raise AssertionError("tampered ZRE1 envelope must fail closed")
        except (ValueError, zrans.ZransError):
            pass

    return {"zre1_plain": len(plain), "zre1_wire": len(frame)}


def test_cross_runtime_python_node_wasm_parity() -> dict[str, str | int]:
    node_bin = shutil.which("node")
    if not node_bin:
        raise RuntimeError("node binary is required for cross-runtime parity verification")

    payload = make_json_batch(128)
    key = secrets.token_bytes(32)
    aad = b"cross-runtime-aad-v1"

    py_comp = zrans.compress(payload, profile="max_ratio")
    py_sealed, py_stage = zrans.seal_agql_envelope(payload, key, aad=aad)
    assert py_stage == "agql+zero-rans-native+aes-256-gcm"
    assert zrans.unseal_agql_envelope(py_sealed, key, aad=aad) == payload

    js_script = r"""
import assert from "node:assert/strict";
import path from "node:path";
import { pathToFileURL } from "node:url";

const req = JSON.parse(process.argv[1]);
const modUrl = pathToFileURL(path.resolve(req.repoRoot, "js", "maat-akasha.mjs")).href;
const sdk = await import(modUrl);

const loaded = await sdk.loadZrans();
assert.equal(loaded, true, "bundled zero_rans_bytes.wasm must auto-load in Node.js");
const status = sdk.getZransStatus();
assert.equal(status.source, "bundled-wasm", "expected bundled-wasm source, got " + status.source);

const raw = Buffer.from(req.payloadB64, "base64");
const pyComp = Buffer.from(req.pyCompB64, "base64");
const pySealed = Buffer.from(req.pySealedB64, "base64");
const keyBytes = Buffer.from(req.keyB64, "base64");
const aadBytes = Buffer.from(req.aadB64, "base64");

// 1. Python native compress -> Node WASM decompress
const decFromPy = await sdk.decompressZrans(pyComp);
assert.equal(Buffer.from(decFromPy).equals(raw), true, "Python->Node raw ZRANS mismatch");

// 2. Node WASM compress -> send back to Python native decompress
const nodeComp = await sdk.compressZrans(raw, "max_ratio");
assert.equal(Buffer.from(nodeComp.subarray(0, 5)).toString("ascii"), "ZRANS");

// 3. Python AGQL+ZRANS+AES-256-GCM -> Node WebCrypto+WASM unseal
const aesKey = await globalThis.crypto.subtle.importKey(
  "raw", keyBytes, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]
);
const openedPy = await sdk.unsealEnvelope(pySealed, aesKey, aadBytes);
assert.equal(Buffer.from(openedPy.payload).equals(raw), true, "Python->Node AGQL E2EE mismatch");

// 4. Node WebCrypto+WASM seal -> send back to Python native unseal
const nodeSealed = await sdk.sealEnvelope(raw, aesKey, aadBytes);
assert.equal(nodeSealed.stage, "agql+zero-rans-wasm+aes-256-gcm");

process.stdout.write(JSON.stringify({
  source: status.source,
  nodeStage: nodeSealed.stage,
  nodeCompB64: Buffer.from(nodeComp).toString("base64"),
  nodeSealedB64: Buffer.from(nodeSealed.wire).toString("base64"),
  nodeSealedLen: nodeSealed.wire.length
}));
"""

    req = {
        "repoRoot": str(REPO_ROOT),
        "payloadB64": base64.b64encode(payload).decode("ascii"),
        "pyCompB64": base64.b64encode(py_comp).decode("ascii"),
        "pySealedB64": base64.b64encode(py_sealed).decode("ascii"),
        "keyB64": base64.b64encode(key).decode("ascii"),
        "aadB64": base64.b64encode(aad).decode("ascii"),
    }
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", js_script, json.dumps(req)],
        capture_output=True,
        text=True,
        check=True,
        timeout=20,
    )
    res = json.loads(proc.stdout)
    node_comp = base64.b64decode(res["nodeCompB64"])
    node_sealed = base64.b64decode(res["nodeSealedB64"])

    assert zrans.decompress(node_comp) == payload
    assert node_comp == py_comp, "deterministic ZRANS output must be bit-identical across WASM32 and native"
    assert zrans.unseal_agql_envelope(node_sealed, key, aad=aad) == payload

    return {
        "wasm_source": res["source"],
        "node_stage": res["nodeStage"],
        "py_stage": py_stage,
        "deterministic_wire_bytes": len(node_comp),
        "node_sealed_bytes": int(res["nodeSealedLen"]),
    }


def main() -> int:
    test_native_roundtrip_and_counterfactual()
    ratio = test_beats_xz9_on_structured_payloads()
    test_fail_closed_security_knockouts()
    zre1 = test_zre1_compress_pad64_encrypt()
    parity = test_cross_runtime_python_node_wasm_parity()
    summary = {"ratio": ratio, "zre1": zre1, "parity": parity}
    print("ALL_ZERO_RANS_SDK_TESTS_PASSED", json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
