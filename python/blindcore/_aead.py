"""Self-contained AES-256-GCM helper for BlindCore Python SDK (zero required deps)."""

from __future__ import annotations

import hmac
import struct
from typing import Any

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _CRYPTO_AESGCM
except Exception:
    _CRYPTO_AESGCM = None

_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40)


def _expand_key(key: bytes) -> list[bytes]:
    w = [list(key[i : i + 4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        t = list(w[i - 1])
        if i % 8 == 0:
            t = [_SBOX[t[1]] ^ _RCON[(i // 8) - 1], _SBOX[t[2]], _SBOX[t[3]], _SBOX[t[0]]]
        elif i % 8 == 4:
            t = [_SBOX[b] for b in t]
        w.append([w[i - 8][j] ^ t[j] for j in range(4)])
    return [bytes(sum(w[r * 4 : (r + 1) * 4], [])) for r in range(15)]


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _encrypt_block(rk: list[bytes], block: bytes) -> bytes:
    s = [block[i] ^ rk[0][i] for i in range(16)]
    for r in range(1, 15):
        s = [_SBOX[b] for b in s]
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        if r != 14:
            ns = [0] * 16
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                t = a0 ^ a1 ^ a2 ^ a3
                ns[c] = a0 ^ t ^ _xtime(a0 ^ a1)
                ns[c + 1] = a1 ^ t ^ _xtime(a1 ^ a2)
                ns[c + 2] = a2 ^ t ^ _xtime(a2 ^ a3)
                ns[c + 3] = a3 ^ t ^ _xtime(a3 ^ a0)
            s = ns
        k = rk[r]
        s = [s[i] ^ k[i] for i in range(16)]
    return bytes(s)


def _gf128_mul(x: int, y: int) -> int:
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        v = ((v >> 1) ^ (0xE1 << 120)) if (v & 1) else (v >> 1)
    return z


def _ghash(h_int: int, aad: bytes, ct: bytes) -> bytes:
    y = 0
    for buf in (aad, ct):
        rem = len(buf) % 16
        padded = buf + (bytes(16 - rem) if rem else b"")
        for off in range(0, len(padded), 16):
            y = _gf128_mul(y ^ int.from_bytes(padded[off : off + 16], "big"), h_int)
    lens = ((len(aad) * 8) << 64) | (len(ct) * 8)
    y = _gf128_mul(y ^ lens, h_int)
    if not (0 <= y <= (1 << 128) - 1):
        raise ValueError("GHASH state out of uint128 range")
    return y.to_bytes(16, "big")


class PureAes256Gcm:
    """Zero-dependency NIST SP 800-38D AES-256-GCM fallback."""

    def __init__(self, key: bytes) -> None:
        if len(key) != 32:
            raise ValueError("AES-256-GCM key must be 32 bytes")
        self._rk = _expand_key(key)
        self._h = int.from_bytes(_encrypt_block(self._rk, bytes(16)), "big")

    def _ctr_xor(self, nonce: bytes, data: bytes) -> bytes:
        out = bytearray(len(data))
        ctr = 2
        for off in range(0, len(data), 16):
            if not (0 <= ctr <= 0xFFFFFFFF):
                raise ValueError("AES-GCM counter out of uint32 range")
            ks = _encrypt_block(self._rk, nonce + struct.pack(">I", ctr))
            chunk = data[off : off + 16]
            out[off : off + len(chunk)] = bytes(a ^ b for a, b in zip(chunk, ks))
            ctr = (ctr + 1) & 0xFFFFFFFF
        return bytes(out)

    def encrypt(self, nonce: bytes, data: bytes, aad: bytes) -> bytes:
        if len(nonce) != 12:
            raise ValueError("AES-GCM nonce must be 12 bytes")
        ct = self._ctr_xor(nonce, data)
        j0 = _encrypt_block(self._rk, nonce + b"\x00\x00\x00\x01")
        tag = bytes(a ^ b for a, b in zip(j0, _ghash(self._h, aad, ct)))
        return ct + tag

    def decrypt(self, nonce: bytes, data: bytes, aad: bytes) -> bytes:
        if len(nonce) != 12 or len(data) < 16:
            raise ValueError("invalid AES-GCM ciphertext or nonce")
        ct, tag = data[:-16], data[-16:]
        j0 = _encrypt_block(self._rk, nonce + b"\x00\x00\x00\x01")
        expected = bytes(a ^ b for a, b in zip(j0, _ghash(self._h, aad, ct)))
        if not hmac.compare_digest(tag, expected):
            raise ValueError("AES-256-GCM authentication tag verification failed")
        return self._ctr_xor(nonce, ct)


def make_aes256_gcm(key32: bytes) -> Any:
    if not isinstance(key32, (bytes, bytearray)) or len(key32) != 32:
        raise ValueError("AES-256-GCM key must be exactly 32 bytes")
    raw = bytes(key32)
    return _CRYPTO_AESGCM(raw) if _CRYPTO_AESGCM is not None else PureAes256Gcm(raw)
