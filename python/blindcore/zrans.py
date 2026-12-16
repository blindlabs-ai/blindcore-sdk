"""Primary zero-rans (ZRANS) compression and compress-then-encrypt E2EE wire codecs.

Loads the bundled zero-dependency Rust C-ABI shared library via Python stdlib `ctypes`
(`python/blindcore/_native/libzero_rans_bridge.{so,dylib,dll}`) and exposes:
- Raw `ZRANS` lossless compression/decompression (`compress`, `decompress`, `decompressed_len`)
- Bit-exact `AGQL` wire framing & AES-256-GCM envelopes interoperable with `js/maat-akasha.mjs`
- CRIME/BREACH-resistant `ZRE1` compress-then-pad64-then-AES-256-GCM envelopes
"""

from __future__ import annotations

import ctypes
import hmac
import os
import platform
import struct
from pathlib import Path

from ._aead import make_aes256_gcm

ABI_VERSION = 1
MAX_DECODE_BYTES = 16 * 1024 * 1024

PROFILE_MAX_RATIO = "max_ratio"
PROFILE_VPN_FAST = "fast"

AGQL_MAGIC = b"AGQL"
AGQL_VERSION_V1 = 1
AGQL_HEADER_BYTES = 11
AGQL_MAX_DECODED_BYTES = 4 * 1024 * 1024
AGQL_RLE_ESCAPE = 0xFF
AGQL_RLE_MIN_RUN = 4
AGQL_RLE_MAX_RUN = 255
AGQL_ZRANS_MIN_BYTES = 64

CODEC_PLAIN_UTF8 = 0
CODEC_DICT_RLE_V1 = 1
CODEC_ZRANS_WRAPPED = 2
CODEC_E2EE_SEALED = 3

ZRE1_MAGIC = b"ZRE1"
ZRE1_VERSION = 1
ZRE1_HEADER_BYTES = 16
ZRE1_CODEC_RAW = 0
ZRE1_CODEC_ZRANS = 1
ZRE1_DEFAULT_PAD_LOG2 = 6
ZRE1_MAX_PAD_LOG2 = 14
GCM_NONCE_BYTES = 12
GCM_TAG_BYTES = 16


class ZransError(RuntimeError):
    """Raised on malformed, truncated, or oversized zero-rans wire payloads."""


class ZransUnavailableError(ZransError):
    """Raised when the native zero-rans shared library has not been built or bundled."""


def _native_lib_filename() -> str:
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        return "libzero_rans_bridge.dylib"
    if sys_name == "windows":
        return "zero_rans_bridge.dll"
    return "libzero_rans_bridge.so"


def find_library() -> Path | None:
    """Locate the native `zero_rans_bridge` shared library."""
    env_override = os.environ.get("BLINDCORE_ZRANS_LIB", "").strip()
    if env_override:
        p = Path(env_override)
        return p if p.is_file() else None
    lib_name = _native_lib_filename()
    pkg_dir = Path(__file__).resolve().parent
    candidates = [
        pkg_dir / "_native" / lib_name,
        pkg_dir.parent.parent / "native" / "zero_rans_bridge" / "target" / "release-native" / lib_name,
        pkg_dir.parent.parent / "native" / "zero_rans_bridge" / "target" / "release" / lib_name,
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


class _NativeBridge:
    def __init__(self, path: Path) -> None:
        self.path = path
        lib = ctypes.CDLL(str(path))
        lib.zrb_version.argtypes = []
        lib.zrb_version.restype = ctypes.c_uint32
        lib.zrb_max_bytes.argtypes = []
        lib.zrb_max_bytes.restype = ctypes.c_size_t
        lib.zrb_max_compressed_len.argtypes = [ctypes.c_size_t]
        lib.zrb_max_compressed_len.restype = ctypes.c_size_t
        lib.zrb_decompressed_len.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        lib.zrb_decompressed_len.restype = ctypes.c_int32
        lib.zrb_compress_profile.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_uint32,
        ]
        lib.zrb_compress_profile.restype = ctypes.c_int32
        lib.zrb_decompress.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        lib.zrb_decompress.restype = ctypes.c_int32
        ver = int(lib.zrb_version())
        if ver != ABI_VERSION:
            raise ZransError(f"unsupported zero_rans_bridge ABI version: {ver}")
        self.lib = lib
        self.version = ver


_BRIDGE_CACHE: _NativeBridge | None = None
_BRIDGE_PATH_CACHE: Path | None = None


def _get_bridge() -> _NativeBridge:
    global _BRIDGE_CACHE, _BRIDGE_PATH_CACHE
    path = find_library()
    if path is None:
        raise ZransUnavailableError(
            "native zero-rans library not found; run `bash scripts/build_zero_rans.sh` "
            "or install a prebuilt blindcore-sdk wheel"
        )
    if _BRIDGE_CACHE is None or _BRIDGE_PATH_CACHE != path:
        _BRIDGE_CACHE = _NativeBridge(path)
        _BRIDGE_PATH_CACHE = path
    return _BRIDGE_CACHE


def is_available() -> bool:
    """Return True if the native zero-rans shared library loads cleanly."""
    try:
        _get_bridge()
        return True
    except ZransError:
        return False


def library_path() -> Path | None:
    """Return the resolved path to the native zero-rans library, or None."""
    return find_library()


def abi_version() -> int:
    """Return the loaded native zero-rans bridge ABI version."""
    return _get_bridge().version


def _to_bytes(data: bytes | bytearray | memoryview | str) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, str):
        return data.encode("utf-8")
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise TypeError("payload must be bytes, bytearray, memoryview, or str")


def _profile_code(profile: str | int) -> int:
    if profile in (0, PROFILE_MAX_RATIO):
        return 0
    if profile in (1, PROFILE_VPN_FAST, "vpn_fast"):
        return 1
    raise ValueError(f"unsupported zero-rans profile: {profile!r}")


def compress(data: bytes | bytearray | memoryview | str, *, profile: str = PROFILE_MAX_RATIO) -> bytes:
    """Compress raw bytes with native zero-rans (`ZRANS` MaxRatio or VpnFast)."""
    raw = _to_bytes(data)
    if len(raw) > MAX_DECODE_BYTES:
        raise ZransError(f"payload exceeds max bridge size ({MAX_DECODE_BYTES} B)")
    bridge = _get_bridge()
    cap = int(bridge.lib.zrb_max_compressed_len(len(raw)))
    if cap <= 0:
        raise ZransError("zero-rans output capacity calculation failed")
    in_buf = (ctypes.c_ubyte * max(len(raw), 1)).from_buffer_copy(raw if raw else b"\x00")
    out_buf = (ctypes.c_ubyte * cap)()
    n = int(
        bridge.lib.zrb_compress_profile(
            ctypes.cast(in_buf, ctypes.c_void_p),
            len(raw),
            ctypes.cast(out_buf, ctypes.c_void_p),
            cap,
            _profile_code(profile),
        )
    )
    if n <= 0:
        raise ZransError(f"zero-rans compress failed with error code {n}")
    return bytes(out_buf[:n])


def decompressed_len(wire: bytes | bytearray | memoryview) -> int:
    """Inspect the exact uncompressed length from a ZRANS, ZRB1, or BRL2 header."""
    raw = _to_bytes(wire)
    if not raw:
        raise ZransError("empty zero-rans frame")
    bridge = _get_bridge()
    in_buf = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
    n = int(bridge.lib.zrb_decompressed_len(ctypes.cast(in_buf, ctypes.c_void_p), len(raw)))
    if n < 0:
        raise ZransError(f"invalid zero-rans header (code {n})")
    return n


def decompress(wire: bytes | bytearray | memoryview, *, max_bytes: int = MAX_DECODE_BYTES) -> bytes:
    """Decompress a ZRANS, BRL2/BRP2, or legacy ZRB1 payload fail-closed."""
    raw = _to_bytes(wire)
    if not raw:
        raise ZransError("empty zero-rans frame")
    limit = min(int(max_bytes), MAX_DECODE_BYTES)
    if limit < 0:
        raise ValueError("max_bytes must be non-negative")
    expected = decompressed_len(raw)
    if expected > limit:
        raise ZransError(f"decompressed length {expected} exceeds max_bytes {limit}")
    bridge = _get_bridge()
    in_buf = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
    out_buf = (ctypes.c_ubyte * max(expected, 1))()
    n = int(
        bridge.lib.zrb_decompress(
            ctypes.cast(in_buf, ctypes.c_void_p),
            len(raw),
            ctypes.cast(out_buf, ctypes.c_void_p),
            expected,
        )
    )
    if n != expected:
        raise ZransError(f"zero-rans decompress failed (got {n}, expected {expected})")
    return bytes(out_buf[:n])


# --- Bit-Exact AGQL Wire Codec + AES-256-GCM (JS/TS maat-akasha.mjs Interop) ---


def _rle_encode(raw: bytes) -> bytes:
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        b = raw[i]
        run = 1
        while i + run < n and raw[i + run] == b and run < AGQL_RLE_MAX_RUN:
            run += 1
        if run >= AGQL_RLE_MIN_RUN or b == AGQL_RLE_ESCAPE:
            out.extend((AGQL_RLE_ESCAPE, run, b))
        else:
            out.extend(raw[i : i + run])
        i += run
    return bytes(out)


def _rle_decode(body: bytes, expected_len: int) -> bytes:
    if expected_len > AGQL_MAX_DECODED_BYTES:
        raise ZransError("agql_decoded_len_exceeds_max")
    out = bytearray()
    i = 0
    n = len(body)
    while i < n:
        b = body[i]
        if b == AGQL_RLE_ESCAPE:
            if i + 2 >= n:
                raise ZransError("agql_truncated_rle")
            count = body[i + 1]
            val = body[i + 2]
            if count == 0 or len(out) + count > expected_len:
                raise ZransError("agql_invalid_rle_run")
            out.extend(bytes([val]) * count)
            i += 3
        else:
            if len(out) >= expected_len:
                raise ZransError("agql_rle_overflow")
            out.append(b)
            i += 1
    if len(out) != expected_len:
        raise ZransError("agql_len_mismatch")
    return bytes(out)


def pack_agql_frame(codec_tag: int, flags: int, orig_len: int, body: bytes) -> bytes:
    if not (0 <= orig_len <= 0xFFFFFFFF):
        raise ZransError("agql_orig_len_out_of_range")
    return (
        AGQL_MAGIC
        + bytes((AGQL_VERSION_V1, codec_tag & 0xFF, flags & 0xFF))
        + struct.pack("<I", orig_len)
        + body
    )


def encode_agql_optimal(payload: bytes | str, flags: int = 0) -> bytes:
    raw = _to_bytes(payload)
    if len(raw) > AGQL_MAX_DECODED_BYTES:
        raise ZransError("agql_payload_too_large")
    comp = _rle_encode(raw)
    if len(comp) < len(raw):
        return pack_agql_frame(CODEC_DICT_RLE_V1, flags, len(raw), comp)
    return pack_agql_frame(CODEC_PLAIN_UTF8, flags, len(raw), raw)


def decode_agql_frame(wire: bytes) -> tuple[int, int, int, bytes]:
    raw = _to_bytes(wire)
    if len(raw) < AGQL_HEADER_BYTES:
        raise ZransError("agql_short_header")
    if raw[:4] != AGQL_MAGIC:
        raise ZransError("agql_bad_magic")
    if raw[4] != AGQL_VERSION_V1:
        raise ZransError("agql_bad_version")
    codec, flags = raw[5], raw[6]
    orig_len = struct.unpack("<I", raw[7:11])[0]
    if orig_len > AGQL_MAX_DECODED_BYTES:
        raise ZransError("agql_orig_len_too_large")
    body = raw[AGQL_HEADER_BYTES:]
    if codec == CODEC_PLAIN_UTF8:
        if len(body) != orig_len:
            raise ZransError("agql_plain_len_mismatch")
        return codec, flags, orig_len, body
    if codec == CODEC_DICT_RLE_V1:
        return codec, flags, orig_len, _rle_decode(body, orig_len)
    if codec in (CODEC_ZRANS_WRAPPED, CODEC_E2EE_SEALED):
        return codec, flags, orig_len, body
    raise ZransError("agql_unknown_codec")


def compress_agql(
    payload: bytes | str,
    *,
    flags: int = 0,
    profile: str = PROFILE_MAX_RATIO,
) -> tuple[bytes, str]:
    """Compress payload into AGQL using native zero-rans primarily."""
    classical = encode_agql_optimal(payload, flags)
    if len(classical) >= AGQL_ZRANS_MIN_BYTES and is_available():
        comp = compress(classical, profile=profile)
        if len(comp) + AGQL_HEADER_BYTES < len(classical):
            return pack_agql_frame(CODEC_ZRANS_WRAPPED, flags, len(classical), comp), "agql+zero-rans-native"
    return classical, "agql-classical"


def decompress_agql(wire: bytes, *, max_bytes: int = AGQL_MAX_DECODED_BYTES) -> bytes:
    """Decompress an AGQL frame (including zero-rans wrapped frames)."""
    codec, _flags, orig_len, payload = decode_agql_frame(wire)
    if codec != CODEC_ZRANS_WRAPPED:
        return payload
    if orig_len > max_bytes:
        raise ZransError("agql_decoded_len_exceeds_max")
    inner = decompress(payload, max_bytes=orig_len)
    if len(inner) != orig_len:
        raise ZransError("zero_rans_decompress_len_mismatch")
    _ic, _if, _il, plain = decode_agql_frame(inner)
    return plain


def seal_agql_envelope(
    payload: bytes | str,
    key32: bytes,
    *,
    aad: bytes = b"",
    flags: int = 0,
    profile: str = PROFILE_MAX_RATIO,
) -> tuple[bytes, str]:
    """Compress with zero-rans then encrypt with AES-256-GCM (bit-exact with maat-akasha.mjs)."""
    wire, stage = compress_agql(payload, flags=flags, profile=profile)
    nonce = os.urandom(GCM_NONCE_BYTES)
    ct = make_aes256_gcm(key32).encrypt(nonce, wire, _to_bytes(aad))
    return pack_agql_frame(CODEC_E2EE_SEALED, flags, len(wire), nonce + ct), f"{stage}+aes-256-gcm"


def unseal_agql_envelope(
    wire: bytes,
    key32: bytes,
    *,
    aad: bytes = b"",
    max_bytes: int = AGQL_MAX_DECODED_BYTES,
) -> bytes:
    """Authenticate AES-256-GCM before decompressing a sealed AGQL envelope."""
    codec, _flags, _orig_len, body = decode_agql_frame(wire)
    if codec != CODEC_E2EE_SEALED or len(body) < GCM_NONCE_BYTES + GCM_TAG_BYTES:
        raise ZransError("agql_not_e2ee_envelope")
    nonce, ct = body[:GCM_NONCE_BYTES], body[GCM_NONCE_BYTES:]
    try:
        inner = make_aes256_gcm(key32).decrypt(nonce, ct, _to_bytes(aad))
    except Exception as exc:
        raise ZransError("agql_aead_auth_failed") from exc
    return decompress_agql(inner, max_bytes=max_bytes)


# --- CRIME/BREACH-Safe ZRE1 Wire Envelope (zero-rans + 2^k Padding + AES-256-GCM) ---


def seal_zre1(
    plaintext: bytes | str,
    key32: bytes,
    *,
    aad: bytes = b"",
    pad_log2: int = ZRE1_DEFAULT_PAD_LOG2,
    profile: str = PROFILE_MAX_RATIO,
) -> bytes:
    """Compress with zero-rans, pad to 2^pad_log2 (default 64 B), then AES-256-GCM encrypt."""
    raw = _to_bytes(plaintext)
    if len(raw) > MAX_DECODE_BYTES:
        raise ZransError(f"plaintext exceeds max size ({MAX_DECODE_BYTES} B)")
    if not (0 <= pad_log2 <= ZRE1_MAX_PAD_LOG2):
        raise ValueError(f"pad_log2 must be in 0..={ZRE1_MAX_PAD_LOG2}")
    codec = ZRE1_CODEC_RAW
    body = raw
    if raw and is_available():
        comp = compress(raw, profile=profile)
        if len(comp) < len(raw):
            codec = ZRE1_CODEC_ZRANS
            body = comp
    quantum = 1 << pad_log2
    padded_len = max(quantum, ((len(body) + quantum - 1) // quantum) * quantum)
    padded = body + bytes(padded_len - len(body))
    orig_len = len(raw)
    body_len = len(body)
    if not (0 <= orig_len <= 0xFFFFFFFF):
        raise ZransError("ZRE1 orig_len out of uint32 range")
    if not (0 <= body_len <= 0xFFFFFFFF):
        raise ZransError("ZRE1 body_len out of uint32 range")
    hdr16 = ZRE1_MAGIC + bytes((ZRE1_VERSION, codec, pad_log2, 0)) + struct.pack("<II", orig_len, body_len)
    nonce = os.urandom(GCM_NONCE_BYTES)
    ct = make_aes256_gcm(key32).encrypt(nonce, padded, _to_bytes(aad) + hdr16)
    return hdr16 + nonce + ct


def open_zre1(
    frame: bytes | bytearray | memoryview,
    key32: bytes,
    *,
    aad: bytes = b"",
    max_bytes: int = MAX_DECODE_BYTES,
) -> bytes:
    """Authenticate ZRE1 AES-256-GCM tag, verify constant-time zero pad, then zero-rans decode."""
    raw = _to_bytes(frame)
    if len(raw) < ZRE1_HEADER_BYTES + GCM_NONCE_BYTES + GCM_TAG_BYTES or raw[:4] != ZRE1_MAGIC:
        raise ZransError("invalid ZRE1 header")
    ver, codec, pad_log2, flags = raw[4], raw[5], raw[6], raw[7]
    if ver != ZRE1_VERSION or flags != 0 or pad_log2 > ZRE1_MAX_PAD_LOG2:
        raise ZransError("unsupported ZRE1 header fields")
    orig_len, body_len = struct.unpack("<II", raw[8:16])
    limit = min(int(max_bytes), MAX_DECODE_BYTES)
    if orig_len > limit or body_len > limit:
        raise ZransError("ZRE1 payload exceeds max_bytes")
    hdr16 = raw[:ZRE1_HEADER_BYTES]
    nonce = raw[ZRE1_HEADER_BYTES : ZRE1_HEADER_BYTES + GCM_NONCE_BYTES]
    ct = raw[ZRE1_HEADER_BYTES + GCM_NONCE_BYTES :]
    try:
        padded = make_aes256_gcm(key32).decrypt(nonce, ct, _to_bytes(aad) + hdr16)
    except Exception as exc:
        raise ZransError("ZRE1 AES-256-GCM authentication failed") from exc
    quantum = 1 << pad_log2
    expected_padded = max(quantum, ((body_len + quantum - 1) // quantum) * quantum)
    if len(padded) != expected_padded or body_len > len(padded):
        raise ZransError("ZRE1 padded length mismatch")
    pad_tail = padded[body_len:]
    if not hmac.compare_digest(pad_tail, bytes(len(pad_tail))):
        raise ZransError("ZRE1 non-zero padding bytes")
    body = padded[:body_len]
    if codec == ZRE1_CODEC_RAW:
        if len(body) != orig_len:
            raise ZransError("ZRE1 raw length mismatch")
        return body
    if codec == ZRE1_CODEC_ZRANS:
        plain = decompress(body, max_bytes=orig_len)
        if len(plain) != orig_len:
            raise ZransError("ZRE1 decompressed length mismatch")
        return plain
    raise ZransError("ZRE1 unknown codec tag")
