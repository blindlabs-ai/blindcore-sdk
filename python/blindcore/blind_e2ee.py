#!/usr/bin/env python3
"""Zero-dependency MAAT_BLIND_SQL_V1 client & BlindJSONB token helpers for BlindLabs Python SDK.

Byte-exact with userland/zero-ui/adapters/maat-akasha-blind.js:
  - Ephemeral NIST P-256 ECDH + RFC 5869 HKDF-SHA256 + SHA256-CTR + HMAC-SHA256
    wrapped inside 11-byte AGQL CODEC_E2EE_SEALED frames.
  - Caller-only response decryption (only the ephemeral private key that sealed
    the request can derive k_res and authenticate/decrypt the server response).
  - Byte-exact BlindCore BJNB0001 RFC 6901 HMAC-SHA256 containment & path tokens.
100% Python 3 stdlib, pure 7-bit ASCII.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
import zlib
from typing import Any, Callable, Dict, Optional, Tuple

MAAT_BLIND_PROTOCOL = "MAAT_BLIND_SQL_V1"
MAAT_BLIND_ALG = "MAAT-AGQL-ECDH-P256-HKDF-SHA256-CTR-HMAC-V1"
FLAG_COMPRESSED = 0x01
FLAG_PAD64 = 0x02
_REQ_INFO = b"MAAT-BLIND-SQL-REQ-V1:"
_RES_INFO = b"MAAT-BLIND-SQL-RES-V1:"
_RECEIPT_INFO = b"MAAT-BLIND-RECEIPT-V1:"
_BJNB_TOK_PREFIX = b"MAAT-BJNB-TOK-V1"
_BJNB_PATH_PREFIX = b"MAAT-BJNB-PATH-V1"

_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_A = _P - 3
_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


def _b64u_enc(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def _b64u_dec(s: str) -> bytes:
    t = s.strip()
    return base64.urlsafe_b64decode((t + ("=" * ((4 - len(t) % 4) % 4))).encode("ascii"))


def _on_curve(x: int, y: int) -> bool:
    return 0 <= x < _P and 0 <= y < _P and (y * y - (x * x * x + _A * x + _B)) % _P == 0


def _jdouble(pt: Tuple[int, int, int]) -> Tuple[int, int, int]:
    x1, y1, z1 = pt
    if z1 == 0 or y1 == 0:
        return (0, 1, 0)
    z2 = (z1 * z1) % _P
    y2 = (y1 * y1) % _P
    s = (4 * x1 * y2) % _P
    m = (3 * (x1 - z2) * (x1 + z2)) % _P
    x3 = (m * m - 2 * s) % _P
    return (x3, (m * (s - x3) - 8 * y2 * y2) % _P, (2 * y1 * z1) % _P)


def _jadd(p1: Tuple[int, int, int], p2: Tuple[int, int, int]) -> Tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    z1_2, z2_2 = (z1 * z1) % _P, (z2 * z2) % _P
    u1, u2 = (x1 * z2_2) % _P, (x2 * z1_2) % _P
    s1, s2 = (y1 * z2_2 * z2) % _P, (y2 * z1_2 * z1) % _P
    if u1 == u2:
        return _jdouble(p1) if s1 == s2 else (0, 1, 0)
    h, r = (u2 - u1) % _P, (s2 - s1) % _P
    h2 = (h * h) % _P
    h3 = (h * h2) % _P
    u1h2 = (u1 * h2) % _P
    x3 = (r * r - h3 - 2 * u1h2) % _P
    return (x3, (r * (u1h2 - x3) - s1 * h3) % _P, (h * z1 * z2) % _P)


def _smul(k: int, pt: Tuple[int, int]) -> Tuple[int, int] | None:
    k = k % _N
    if k == 0:
        return None
    res, add = (0, 1, 0), (pt[0], pt[1], 1)
    while k:
        if k & 1:
            res = _jadd(res, add)
        add = _jdouble(add)
        k >>= 1
    x, y, z = res
    if z == 0:
        return None
    zi = pow(z, _P - 2, _P)
    zi2 = (zi * zi) % _P
    return ((x * zi2) % _P, (y * zi2 * zi) % _P)


_U256_MAX = (1 << 256) - 1
_U32_MAX = 0xFFFFFFFF
_U16_MAX = 0xFFFF
_I64_MIN = -(1 << 63)
_I64_MAX = (1 << 63) - 1


def generate_ecdh_keypair() -> Tuple[int, Dict[str, str]]:
    while True:
        d = secrets.randbelow(_N - 1) + 1
        pt = _smul(d, _G)
        if pt is not None and _on_curve(pt[0], pt[1]):
            px, py = pt[0], pt[1]
            if not (0 <= px <= _U256_MAX and 0 <= py <= _U256_MAX):
                raise ValueError("p256_coord_out_of_range")
            return d, {
                "kty": "EC",
                "crv": "P-256",
                "x": _b64u_enc(px.to_bytes(32, "big")),
                "y": _b64u_enc(py.to_bytes(32, "big")),
            }


def parse_public_jwk(jwk: Any) -> Tuple[int, int, str]:
    if not isinstance(jwk, dict) or "d" in jwk or jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise ValueError("invalid_p256_public_jwk")
    xr, yr = str(jwk.get("x") or ""), str(jwk.get("y") or "")
    xb, yb = _b64u_dec(xr), _b64u_dec(yr)
    if len(xb) != 32 or len(yb) != 32:
        raise ValueError("invalid_p256_coord_len")
    x, y = int.from_bytes(xb, "big"), int.from_bytes(yb, "big")
    if not _on_curve(x, y):
        raise ValueError("p256_point_not_on_curve")
    return x, y, f"{xr.strip()}.{yr.strip()}"


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    s = salt if salt else b"\x00" * 32
    prk = hmac.new(s, ikm, hashlib.sha256).digest()
    out, prev, ctr = bytearray(), b"", 1
    while len(out) < length:
        prev = hmac.new(prk, prev + info + bytes([ctr]), hashlib.sha256).digest()
        out.extend(prev)
        ctr += 1
    return bytes(out[:length])


def _ctr_xor(enc_key: bytes, nonce: bytes, data: bytes) -> bytes:
    out, off, ctr = bytearray(len(data)), 0, 0
    while off < len(data):
        if not (0 <= ctr <= _U32_MAX):
            raise ValueError("ctr_overflow")
        ks = hashlib.sha256(enc_key + nonce + struct.pack(">I", ctr)).digest()
        chunk = data[off : off + 32]
        for i, b in enumerate(chunk):
            out[off + i] = b ^ ks[i]
        off += 32
        ctr += 1
    return bytes(out)


def derive_bjnb_path_token_hex(path_key: bytes, pointer: str) -> str:
    if not pointer.startswith("/") or len(pointer) > 256:
        raise ValueError("invalid_json_pointer")
    pb = pointer.encode("utf-8")
    pb_len = len(pb)
    if not (0 <= pb_len <= _U16_MAX):
        raise ValueError("json_pointer_too_long")
    return hmac.new(path_key, _BJNB_PATH_PREFIX + struct.pack("<H", pb_len) + pb, hashlib.sha256).hexdigest()


def derive_bjnb_containment_token_hex(tok_key: bytes, pointer: str, val: Any, is_array_elem: bool = False) -> str:
    if not pointer.startswith("/") or len(pointer) > 256:
        raise ValueError("invalid_json_pointer")
    pb = pointer.encode("utf-8")
    pb_len = len(pb)
    if not (0 <= pb_len <= _U16_MAX):
        raise ValueError("json_pointer_too_long")
    if val is None:
        tag, vb = 0x01, b""
    elif isinstance(val, bool):
        tag, vb = 0x02, bytes([1 if val else 0])
    elif isinstance(val, int):
        if not (_I64_MIN <= val <= _I64_MAX):
            raise ValueError("bjnb_int_out_of_i64_range")
        tag, vb = 0x03, struct.pack("<q", val)
    elif isinstance(val, float):
        tag, vb = 0x04, struct.pack("<d", 0.0 if val == 0.0 else val)
    else:
        tag, vb = 0x05, str(val).encode("utf-8")
    if is_array_elem:
        tag |= 0x20
    msg = _BJNB_TOK_PREFIX + struct.pack("<H", pb_len) + pb + bytes([0, tag]) + vb
    return hmac.new(tok_key, msg, hashlib.sha256).hexdigest()


def _pad64(data: bytes) -> bytes:
    n_len = len(data)
    if not (0 <= n_len <= _U32_MAX):
        raise ValueError("pad64_data_too_large")
    rem = (n_len + 4) % 64
    pad = (64 - rem) % 64
    return struct.pack("<I", n_len) + data + (b"\x00" * pad)


def _unpad64(buf: bytes) -> bytes:
    if len(buf) < 4:
        raise ValueError("padded_buf_too_short")
    n = struct.unpack("<I", buf[:4])[0]
    if n > len(buf) - 4 or any(b != 0 for b in buf[4 + n :]):
        raise ValueError("invalid_pad64_trailer")
    return buf[4 : 4 + n]


def seal_blind_request(
    query_obj: Dict[str, Any],
    key_id: str,
    server_ecdh_jwk: Dict[str, Any],
    compress: bool = False,
    pad64: bool = False,
    compress_fn: Optional[Callable[[bytes], bytes]] = None,
) -> Tuple[Dict[str, Any], Tuple[str, bytes, bytes, str]]:
    sx, sy, _ = parse_public_jwk(server_ecdh_jwk)
    eph_d, client_jwk = generate_ecdh_keypair()
    _, _, client_thumb = parse_public_jwk(client_jwk)
    shared = _smul(eph_d, (sx, sy))
    if shared is None:
        raise ValueError("ecdh_point_at_infinity")
    sx_shared = shared[0]
    if not (0 <= sx_shared <= _U256_MAX):
        raise ValueError("ecdh_shared_x_out_of_range")
    shared_x = sx_shared.to_bytes(32, "big")
    nonce_req = secrets.token_bytes(16)
    pt = json.dumps(query_obj, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    pt_len = len(pt)
    if not (0 <= pt_len <= _U32_MAX):
        raise ValueError("request_plaintext_too_large")
    flags = 0
    body_pt = pt
    if compress and pt_len >= 16:
        comp = compress_fn(pt) if compress_fn is not None else zlib.compress(pt, 6)
        if len(comp) < pt_len:
            body_pt = comp
            flags |= FLAG_COMPRESSED
    if pad64:
        body_pt = _pad64(body_pt)
        flags |= FLAG_PAD64
    okm = hkdf_sha256(shared_x, nonce_req, _REQ_INFO + key_id.encode("ascii"), 64)
    ct = _ctr_xor(okm[:32], nonce_req, body_pt)
    aad = f"{MAAT_BLIND_PROTOCOL}|REQ|{key_id}|{client_thumb}".encode("ascii")
    tag = hmac.new(okm[32:], nonce_req + aad + ct, hashlib.sha256).digest()
    frame = b"AGQL" + bytes([1, 3, flags]) + struct.pack("<I", pt_len) + nonce_req + ct + tag
    wire = {
        "protocol": MAAT_BLIND_PROTOCOL,
        "alg": MAAT_BLIND_ALG,
        "key_id": key_id,
        "client_pub_jwk": client_jwk,
        "nonce_req_b64": base64.b64encode(nonce_req).decode("ascii"),
        "envelope_b64": base64.b64encode(frame).decode("ascii"),
    }
    return wire, (key_id, shared_x, nonce_req, client_thumb)


def unseal_blind_response(
    wire_resp: Dict[str, Any],
    ctx: Tuple[str, bytes, bytes, str],
    decompress_fn: Optional[Callable[[bytes], bytes]] = None,
) -> Dict[str, Any]:
    key_id, shared_x, nonce_req, client_thumb = ctx
    if wire_resp.get("protocol") != MAAT_BLIND_PROTOCOL or wire_resp.get("key_id") != key_id:
        raise ValueError("blind_response_protocol_mismatch")
    nonce_res = base64.b64decode(str(wire_resp.get("nonce_res_b64") or "").encode("ascii"), validate=True)
    frame = base64.b64decode(str(wire_resp.get("response_envelope_b64") or "").encode("ascii"), validate=True)
    if len(nonce_res) != 16 or len(frame) < 59 or frame[:4] != b"AGQL" or frame[4] != 1 or frame[5] != 3:
        raise ValueError("blind_response_malformed")
    exp_transcript_sha = hashlib.sha256(_RECEIPT_INFO + key_id.encode("ascii") + nonce_req + nonce_res + frame).hexdigest()
    if not hmac.compare_digest(exp_transcript_sha, str(wire_resp.get("receipt_sha256") or "")):
        raise ValueError("blind_receipt_mismatch")
    flags = frame[6]
    orig_len = struct.unpack("<I", frame[7:11])[0]
    body = frame[11:]
    if not hmac.compare_digest(body[:16], nonce_res):
        raise ValueError("blind_nonce_mismatch")
    ct, tag = body[16:-32], body[-32:]
    okm = hkdf_sha256(shared_x, nonce_req + nonce_res, _RES_INFO + key_id.encode("ascii"), 64)
    aad = f"{MAAT_BLIND_PROTOCOL}|RES|{key_id}|{client_thumb}".encode("ascii")
    exp_tag = hmac.new(okm[32:], nonce_res + aad + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(exp_tag, tag):
        raise ValueError("mac_verification_failed")
    plain = _ctr_xor(okm[:32], nonce_res, ct)
    if flags & FLAG_PAD64:
        plain = _unpad64(plain)
    if flags & FLAG_COMPRESSED:
        plain = decompress_fn(plain) if decompress_fn is not None else zlib.decompress(plain)
    if len(plain) != orig_len:
        raise ValueError("plain_len_mismatch")
    out = json.loads(plain.decode("utf-8"))
    if isinstance(out, dict):
        out["_blind"] = {"protocol": MAAT_BLIND_PROTOCOL, "alg": MAAT_BLIND_ALG, "key_id": key_id, "receipt_sha256": exp_transcript_sha}
    return out
