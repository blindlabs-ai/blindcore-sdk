#!/usr/bin/env python3
"""
MCAT0002 + PWAV2 Block Codec, Merkle Catalog Bank, WOTS+ Provenance & LRU Cache.

Part of PAUD-CAT Streaming v2 (PCAT0002 + MCAT0002):
1. PWAV2 (`PWV2`) 4-second block codec for 16-bit and 24-bit PCM (`int32`, `(N, ch)`):
   - 24-bit split: MSB-16 (`x >> 8`, exact `[-32768, 32767]`) + LSB-8 (`x & 0xFF`).
   - Range-guarded lossless stereo M/S + batched Burg LPC (vectorized `int64`
     causal decode with ZERO float ops) + byte-aligned k-split nibble/escape
     residual coding with strict MDL non-expansion (`min(raw, zlib, lzma)`).
   - Fail-closed header + payload CRC32 integrity checks.
2. `MerkleCatalogBank`:
   - Slices tracks into `BLOCK_SEC = 4` s blocks (exact length on final short block),
     content-addressed by 64-hex SHA-256 of `(sr, ch, bit_depth, block_len, pcm_i32_le_bytes)`.
   - Caches read-only `int32` PCM (`flags.writeable = False`) and 10ms RMS Madelung envelopes.
   - Domain-separated binary SHA-256 Merkle tree (`merkle_root`, `merkle_proof`,
     `verify_merkle_proof`) with O(log N) inclusion proofs.
   - `freeze()`, `to_bytes()` (`MCAT0002` + CRC32), `from_bytes()`, `serialized_bytes()`.
3. WOTS+ Winternitz hash-chain segment provenance (`wots_keygen`, `wots_tag_segment`,
   `wots_verify_segment`) using SHA-256 chains with Winternitz checksum digits.
4. `LruBlockCache`: byte-bounded LRU block cache with exact wire-byte accounting.
"""

from __future__ import annotations

import hashlib
import hmac
import lzma
import math
import struct
import zlib
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

import numpy as np

# ---------------------------------------------------------------------------
# Public Constants
# ---------------------------------------------------------------------------

BLOCK_SEC = 4

PWAV2_MAGIC = b"PWV2"
PWAV2_VERSION = 2
# magic(4s), ver(B), bit_depth(B), ch(B), ms_flag(B), sr(I), n_samples(I), hdr_crc(I)
PWAV2_HDR_FMT = "<4sBBBBIII"
PWAV2_HDR_SIZE = struct.calcsize(PWAV2_HDR_FMT)  # 20 bytes
PWAV2_FOOTER_SIZE = 4

MCAT2_MAGIC = b"MCAT0002"
MCAT2_VERSION = 2
# magic(8s), ver(H), flags(H), num_blocks(I), num_tracks(I), merkle_root(32s)
MCAT2_HDR_FMT = "<8sHHII32s"
MCAT2_HDR_SIZE = struct.calcsize(MCAT2_HDR_FMT)  # 52 bytes

# Residual / payload packing tags
PACK_RAW = 0
PACK_ZLIB = 1
PACK_LZMA = 2

# Channel predictor modes for MSB-16 / 16-bit plane
CH_MODE_SILENCE = 0
CH_MODE_CONST = 1
CH_MODE_RAW = 2
CH_MODE_LPC_BLOCK = 3

LPC_BLOCK_FRAME_SIZE = 1024
LPC_ORDER = 12
LPC_MIN_LEN = 64
RICE_PART_SIZE = 256
RICE_Q_ESC = 31

# WOTS+ parameters: w=16 (4-bit nibbles), 64 message digits + 3 checksum digits = 67 chains
WOTS_W = 16
WOTS_MSG_DIGITS = 64
WOTS_CSUM_DIGITS = 3
WOTS_CHAINS = WOTS_MSG_DIGITS + WOTS_CSUM_DIGITS  # 67
WOTS_MAX_STEP = WOTS_W - 1  # 15


# ---------------------------------------------------------------------------
# PCM Normalization & Block Hashing
# ---------------------------------------------------------------------------

def _normalize_pcm_i32(
    pcm_i32: np.ndarray, bit_depth: int, ch: int | None = None
) -> tuple[np.ndarray, int]:
    """Validate and normalize PCM array to contiguous 2D int32 shape `(N, ch)`."""
    if bit_depth not in (16, 24):
        raise ValueError(f"Unsupported bit_depth={bit_depth}; expected 16 or 24")
    arr = np.asarray(pcm_i32)
    if arr.dtype == np.bool_ or not np.issubdtype(arr.dtype, np.integer):
        raise ValueError(f"Expected integer PCM array, got dtype={arr.dtype}")
    if arr.ndim == 1:
        if ch is not None and ch != 1:
            raise ValueError(f"1D PCM requires ch=1, got ch={ch}")
        out_2d = np.ascontiguousarray(arr.reshape(-1, 1), dtype=np.int32)
        n_ch = 1
    elif arr.ndim == 2:
        n_ch = int(arr.shape[1])
        if ch is not None and ch != n_ch:
            raise ValueError(f"PCM has {n_ch} channels, expected ch={ch}")
        if n_ch < 1 or n_ch > 16:
            raise ValueError(f"Unsupported channel count {n_ch}")
        out_2d = np.ascontiguousarray(arr, dtype=np.int32)
    else:
        raise ValueError(f"Expected 1D or 2D PCM array, got shape {arr.shape}")

    if out_2d.size > 0:
        lo = -(1 << (bit_depth - 1))
        hi = (1 << (bit_depth - 1)) - 1
        arr64 = arr.astype(np.int64, copy=False)
        if int(np.min(arr64)) < lo or int(np.max(arr64)) > hi:
            raise ValueError(
                f"PCM sample outside {bit_depth}-bit signed range [{lo}, {hi}]"
            )
    return out_2d, n_ch


def compute_block_id(pcm_2d: np.ndarray, sr: int, bit_depth: int) -> str:
    """Compute canonical 64-hex SHA-256 of `(sr, ch, bit_depth, block_len, pcm_i32_le_bytes)`."""
    n_samples = int(pcm_2d.shape[0])
    ch = int(pcm_2d.shape[1])
    le_bytes = np.ascontiguousarray(pcm_2d, dtype="<i4").tobytes()
    h = hashlib.sha256()
    h.update(struct.pack("<IIII", int(sr), int(ch), int(bit_depth), n_samples))
    h.update(le_bytes)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Generic Byte-Stream Packing (raw / zlib / lzma, non-expanding)
# ---------------------------------------------------------------------------

def _pack_bytes_mdl(raw: bytes, try_lzma: bool = False) -> tuple[int, bytes]:
    """Compress raw bytes via zlib (and optionally lzma) only if strictly smaller."""
    if len(raw) == 0:
        return PACK_RAW, b""
    best_tag = PACK_RAW
    best_payload = raw
    z = zlib.compress(raw, level=4)
    if len(z) < len(best_payload):
        best_tag = PACK_ZLIB
        best_payload = z
    if try_lzma:
        lz = lzma.compress(raw, preset=1)
        if len(lz) < len(best_payload):
            best_tag = PACK_LZMA
            best_payload = lz
    return best_tag, best_payload


def _unpack_bytes_mdl(tag: int, payload: bytes) -> bytes:
    """Decompress MDL-packed bytes. Pure integer/byte ops (0 float ops)."""
    tag_bytes = f"{int(tag)}".encode("ascii")
    if hmac.compare_digest(tag_bytes, f"{PACK_RAW}".encode("ascii")):
        return payload
    if hmac.compare_digest(tag_bytes, f"{PACK_ZLIB}".encode("ascii")):
        try:
            return zlib.decompress(payload)
        except zlib.error as exc:
            raise ValueError("Corrupt zlib stream in PWAV2 block") from exc
    if hmac.compare_digest(tag_bytes, f"{PACK_LZMA}".encode("ascii")):
        try:
            return lzma.decompress(payload)
        except lzma.error as exc:
            raise ValueError("Corrupt lzma stream in PWAV2 block") from exc
    raise ValueError(f"Unknown pack tag {tag}")


def _write_tagged_blob(out: bytearray, tag: int, payload: bytes) -> None:
    out.extend(struct.pack("<BI", tag, len(payload)))
    out.extend(payload)


def _read_tagged_blob(buf: bytes, pos: int, end: int) -> tuple[bytes, int]:
    if pos + 5 > end:
        raise ValueError("Truncated tagged stream header in PWAV2")
    tag, length = struct.unpack("<BI", buf[pos : pos + 5])
    pos += 5
    if pos + length > end:
        raise ValueError("Truncated tagged stream payload in PWAV2")
    raw = _unpack_bytes_mdl(tag, buf[pos : pos + length])
    return raw, pos + length


# ---------------------------------------------------------------------------
# Encoder-Side Batched Burg LPC + Vectorized Split-k Residual Packing
# ---------------------------------------------------------------------------

def _burg_batched(x_frames: np.ndarray, order: int = LPC_ORDER) -> np.ndarray:
    """
    Compute Burg LPC predictor coefficients `A = -a[1..order]` per row of `x_frames`
    (encoder-only float64 reflection math; decoder is 100% integer).
    """
    nf = int(x_frames.shape[0])
    ef = x_frames.astype(np.float64)
    eb = x_frames.astype(np.float64)
    a = np.zeros((nf, order + 1), dtype=np.float64)
    a[:, 0] = 1.0
    for m in range(1, order + 1):
        ef_m = ef[:, 1:]
        eb_m = eb[:, :-1]
        num = -2.0 * np.einsum("ij,ij->i", ef_m, eb_m)
        den = np.einsum("ij,ij->i", ef_m, ef_m) + np.einsum("ij,ij->i", eb_m, eb_m)
        k = np.where(den > 1e-12, num / np.where(den > 1e-12, den, 1.0), 0.0)
        k = np.clip(k, -0.9995, 0.9995)
        a_new = a.copy()
        for j in range(1, m):
            a_new[:, j] = a[:, j] + k * a[:, m - j]
        a_new[:, m] = k
        a = a_new
        ef = ef_m + k[:, None] * eb_m
        eb = eb_m + k[:, None] * ef_m
    return -a[:, 1 : order + 1]


def _pack_zz_rice_vec(zz: np.ndarray, part_sz: int = RICE_PART_SIZE) -> bytes:
    """
    Vectorized partitioned Golomb-Rice encoder (`k = 0..14`, `k = 15` = all-zero
    partition) with `Q_ESC = 31` outlier escape cap.
    """
    n = int(len(zz))
    n_parts = (n + part_sz - 1) // part_sz
    pad = n_parts * part_sz - n
    zz_mat = np.pad(zz, (0, pad)).reshape(n_parts, part_sz)
    part_lens = np.full(n_parts, part_sz, dtype=np.int64)
    if pad > 0:
        part_lens[-1] = part_sz - pad

    sums = np.sum(zz_mat, axis=1)
    is_zero = sums == 0
    means = sums.astype(np.float64) / part_lens.astype(np.float64)
    k0 = np.clip(
        np.floor(np.log2(np.maximum(1.0, means * 0.693147))).astype(np.int64),
        0,
        14,
    )
    best_k = np.empty(n_parts, dtype=np.int64)
    best_cost = np.full(n_parts, 1 << 60, dtype=np.int64)

    for dk in (-1, 0, 1):
        kc = np.clip(k0 + dk, 0, 14)
        q = zz_mat >> kc[:, None]
        over = q >= RICE_Q_ESC
        q_clip = np.where(over, RICE_Q_ESC, q)
        cost = (
            np.sum(q_clip, axis=1)
            + part_lens * (1 + kc)
            + np.sum(over, axis=1) * 16
        )
        if pad > 0:
            cost[-1] -= pad
        better = cost < best_cost
        best_cost = np.where(better, cost, best_cost)
        best_k = np.where(better, kc, best_k)

    best_k = np.where(is_zero, 15, best_k)

    # Pack 4-bit k table (2 partitions per byte)
    k_nib = best_k.astype(np.uint8)
    if len(k_nib) & 1:
        k_nib = np.append(k_nib, np.uint8(0))
    k_bytes = ((k_nib[0::2] << 4) | k_nib[1::2]).astype(np.uint8).tobytes()
    k_tag, k_pay = _pack_bytes_mdl(k_bytes)

    k_per_sample = np.repeat(best_k, part_lens)
    nz_mask = k_per_sample < 15
    zz_nz = zz[nz_mask]
    k_nz = k_per_sample[nz_mask]
    n_nz = int(len(zz_nz))

    out = bytearray(struct.pack("<HI", part_sz, n_nz))
    _write_tagged_blob(out, k_tag, k_pay)

    if n_nz == 0:
        return bytes(out)

    q_nz = zz_nz >> k_nz
    esc_mask = q_nz >= RICE_Q_ESC
    esc_vals = q_nz[esc_mask] - RICE_Q_ESC
    n_esc = int(len(esc_vals))
    q_clip = np.where(esc_mask, RICE_Q_ESC, q_nz)

    ends = np.cumsum(q_clip + 1) - 1
    ubits = np.zeros(int(ends[-1]) + 1, dtype=np.uint8)
    ubits[ends] = 1
    u_bytes = np.packbits(ubits).tobytes()
    uz = zlib.compress(u_bytes, level=1)
    if len(uz) < len(u_bytes):
        _write_tagged_blob(out, PACK_ZLIB, uz)
    else:
        _write_tagged_blob(out, PACK_RAW, u_bytes)

    # Pack k-bit remainders grouped by active k in 1..14
    rem_mask = 0
    rem_chunks: list[tuple[int, bytes]] = []
    for k in range(1, 15):
        mk = k_nz == k
        if np.any(mk):
            rem_mask |= 1 << (k - 1)
            rk = zz_nz[mk] & ((1 << k) - 1)
            if k == 8:
                rem_chunks.append((PACK_RAW, rk.astype(np.uint8).tobytes()))
            elif k == 4:
                r4 = rk.astype(np.uint8)
                if len(r4) & 1:
                    r4 = np.append(r4, np.uint8(0))
                rem_chunks.append((PACK_RAW, ((r4[0::2] << 4) | r4[1::2]).astype(np.uint8).tobytes()))
            elif k == 2:
                r2 = rk.astype(np.uint8)
                p2 = (-len(r2)) & 3
                if p2:
                    r2 = np.pad(r2, (0, p2))
                rp = r2.reshape(-1, 4)
                rem_chunks.append(
                    (PACK_RAW, ((rp[:, 0] << 6) | (rp[:, 1] << 4) | (rp[:, 2] << 2) | rp[:, 3]).astype(np.uint8).tobytes())
                )
            elif k == 1:
                rem_chunks.append((PACK_RAW, np.packbits(rk.astype(np.uint8)).tobytes()))
            else:
                shifts = np.arange(k - 1, -1, -1, dtype=np.int64)
                bits2d = ((rk[:, None] >> shifts) & 1).astype(np.uint8)
                rem_chunks.append((PACK_RAW, np.packbits(bits2d.ravel()).tobytes()))

    if n_esc == 0:
        esc_width = 0
        esc_bytes = b""
    else:
        max_esc = int(np.max(esc_vals))
        if max_esc <= 0xFF:
            esc_width = 1
            esc_bytes = esc_vals.astype(np.uint8).tobytes()
        elif max_esc <= 0xFFFF:
            esc_width = 2
            esc_bytes = esc_vals.astype("<u2").tobytes()
        else:
            esc_width = 4
            esc_bytes = esc_vals.astype("<u4").tobytes()

    out.extend(struct.pack("<HBI", rem_mask, esc_width, n_esc))
    for r_tag, r_pay in rem_chunks:
        _write_tagged_blob(out, r_tag, r_pay)
    if n_esc > 0:
        e_tag, e_pay = _pack_bytes_mdl(esc_bytes)
        _write_tagged_blob(out, e_tag, e_pay)
    return bytes(out)


def _unpack_zz_rice_vec(
    buf: bytes,
    pos: int,
    end: int,
    n_samples: int,
    out_col: np.ndarray | None = None,
) -> tuple[np.ndarray, int]:
    """
    Decode vectorized partitioned Golomb-Rice stream into int32 zigzag array.
    100% pure-integer, low-RAM causal decoder (0 float ops, 0 `/`).
    """
    if pos + 6 > end:
        raise ValueError("Truncated Rice header in PWAV2")
    part_sz, n_nz = struct.unpack("<HI", buf[pos : pos + 6])
    pos += 6
    if part_sz <= 0 or part_sz > 65536:
        raise ValueError(f"Invalid Rice partition size {part_sz}")

    n_parts = (n_samples + part_sz - 1) // part_sz
    k_raw, pos = _read_tagged_blob(buf, pos, end)
    expected_k_bytes = (n_parts + 1) >> 1
    if len(k_raw) != expected_k_bytes:
        raise ValueError("Corrupt Rice k-table byte length")
    kb = np.frombuffer(k_raw, dtype=np.uint8)
    best_k = np.empty(expected_k_bytes * 2, dtype=np.uint8)
    best_k[0::2] = (kb >> 4) & 0x0F
    best_k[1::2] = kb & 0x0F
    best_k = best_k[:n_parts]
    del k_raw, kb

    part_lens = np.full(n_parts, part_sz, dtype=np.int32)
    rem_tail = n_samples - (n_parts - 1) * part_sz
    if n_parts > 0:
        part_lens[-1] = rem_tail

    k_counts = [0] * 16
    for k_val, plen in zip(best_k.tolist(), part_lens.tolist()):
        k_counts[k_val] += plen
    calc_nz = n_samples - k_counts[15]
    if calc_nz != n_nz:
        raise ValueError("Rice non-zero sample count mismatch")

    if n_nz == 0:
        del best_k, part_lens
        if out_col is not None:
            out_col.fill(0)
            return out_col, pos
        return np.zeros(n_samples, dtype=np.int32), pos

    k_per_sample = np.repeat(best_k, part_lens)
    del best_k, part_lens
    nz_mask = (k_per_sample < 15) if n_nz < n_samples else None

    u_raw, pos = _read_tagged_blob(buf, pos, end)
    u_buf = np.frombuffer(u_raw, dtype=np.uint8)
    if n_nz == n_samples and out_col is not None:
        q_nz = out_col
    else:
        q_nz = np.empty(n_nz, dtype=np.int32)
    zeros_carry = 0
    s_pos = 0
    u_len = len(u_buf)
    u_chunk = 16384
    for u_s in range(0, u_len, u_chunk):
        u_e = u_s + u_chunk
        if u_e > u_len:
            u_e = u_len
        cbits = np.unpackbits(u_buf[u_s:u_e])
        cones = np.nonzero(cbits)[0]
        n_c = int(len(cones))
        if n_c == 0:
            zeros_carry += int(len(cbits))
            continue
        if s_pos + n_c > n_nz:
            raise ValueError("Rice unary stop-bit count exceeds expected n_nz")
        q_nz[s_pos] = int(cones[0]) + zeros_carry
        if n_c > 1:
            q_nz[s_pos + 1 : s_pos + n_c] = np.diff(cones) - 1
        zeros_carry = int(len(cbits)) - 1 - int(cones[-1])
        s_pos += n_c
    del u_raw, u_buf
    if s_pos != n_nz:
        raise ValueError("Rice unary stop-bit count mismatch")
    max_q = int(np.max(q_nz))
    if max_q > RICE_Q_ESC:
        raise ValueError("Corrupt Rice unary quotient exceeding escape threshold")

    if pos + 7 > end:
        raise ValueError("Truncated Rice remainder/escape header")
    rem_mask, esc_width, n_esc = struct.unpack("<HBI", buf[pos : pos + 7])
    pos += 7

    if nz_mask is None:
        k_nz = k_per_sample
    else:
        k_nz = k_per_sample[nz_mask]
        del k_per_sample

    if n_esc == 0:
        if max_q == RICE_Q_ESC:
            raise ValueError("Rice escape count mismatch")
        em_idx = np.empty(0, dtype=np.int32)
        k_esc = np.empty(0, dtype=np.uint8)
    else:
        em_idx = np.flatnonzero(q_nz == RICE_Q_ESC).astype(np.int32)
        if int(len(em_idx)) != n_esc:
            raise ValueError("Rice escape count mismatch")
        k_esc = k_nz[em_idx]

    # Shift q_nz in-place in 16384-sample chunks BEFORE unpacking remainders
    # (prevents NumPy from allocating a full-length int64 promotion temporary)
    ls_chunk = 16384
    for s_idx in range(0, n_nz, ls_chunk):
        e_idx = s_idx + ls_chunk
        if e_idx > n_nz:
            e_idx = n_nz
        np.left_shift(q_nz[s_idx:e_idx], k_nz[s_idx:e_idx], out=q_nz[s_idx:e_idx])

    for k in range(1, 15):
        n_k = int(k_counts[k])
        if (rem_mask >> (k - 1)) & 1:
            if n_k == 0:
                raise ValueError(f"Unexpected active Rice k={k} with 0 samples")
            mk = k_nz == k
            rem_raw, pos = _read_tagged_blob(buf, pos, end)
            if k == 8:
                if len(rem_raw) != n_k:
                    raise ValueError("Corrupt Rice k=8 remainder byte length")
                q_nz[mk] |= np.frombuffer(rem_raw, dtype=np.uint8)
            elif k == 4:
                expected_rb = (n_k + 1) >> 1
                if len(rem_raw) != expected_rb:
                    raise ValueError("Corrupt Rice k=4 remainder byte length")
                rb = np.frombuffer(rem_raw, dtype=np.uint8)
                r4 = np.empty(expected_rb * 2, dtype=np.int32)
                r4[0::2] = (rb >> 4) & 0x0F
                r4[1::2] = rb & 0x0F
                q_nz[mk] |= r4[:n_k]
                del rb, r4
            elif k == 2:
                expected_rb = (n_k + 3) >> 2
                if len(rem_raw) != expected_rb:
                    raise ValueError("Corrupt Rice k=2 remainder byte length")
                rb = np.frombuffer(rem_raw, dtype=np.uint8)
                r2 = np.empty(expected_rb * 4, dtype=np.int32)
                r2[0::4] = (rb >> 6) & 3
                r2[1::4] = (rb >> 4) & 3
                r2[2::4] = (rb >> 2) & 3
                r2[3::4] = rb & 3
                q_nz[mk] |= r2[:n_k]
                del rb, r2
            elif k == 1:
                expected_rb = (n_k + 7) >> 3
                if len(rem_raw) != expected_rb:
                    raise ValueError("Corrupt Rice k=1 remainder byte length")
                rbits = np.unpackbits(np.frombuffer(rem_raw, dtype=np.uint8))[:n_k]
                q_nz[mk] |= rbits
                del rbits
            else:
                expected_rb = (n_k * k + 7) >> 3
                if len(rem_raw) != expected_rb:
                    raise ValueError(f"Corrupt Rice k={k} remainder byte length")
                rem_buf = np.frombuffer(rem_raw, dtype=np.uint8)
                rem_tmp = np.empty(n_k, dtype=np.int32)
                chunk_elems = 16384
                for s_idx in range(0, n_k, chunk_elems):
                    cnt = n_k - s_idx
                    if cnt > chunk_elems:
                        cnt = chunk_elems
                    b_start = (s_idx >> 3) * k
                    b_len = (cnt * k + 7) >> 3
                    cbits = np.unpackbits(rem_buf[b_start : b_start + b_len])[: cnt * k]
                    cbits2d = cbits.reshape(cnt, k)
                    val = cbits2d[:, 0].astype(np.int32)
                    for bit_j in range(1, k):
                        val <<= 1
                        val |= cbits2d[:, bit_j]
                    rem_tmp[s_idx : s_idx + cnt] = val
                q_nz[mk] |= rem_tmp
                del rem_buf, rem_tmp
            del rem_raw, mk
        elif n_k != 0:
            raise ValueError(f"Missing Rice remainder stream for k={k}")
    del k_nz

    if n_esc > 0:
        if esc_width not in (1, 2, 4):
            raise ValueError(f"Invalid Rice escape width={esc_width}")
        esc_raw, pos = _read_tagged_blob(buf, pos, end)
        if len(esc_raw) != n_esc * esc_width:
            raise ValueError("Corrupt Rice escape byte length")
        if esc_width == 1:
            esc_arr = np.frombuffer(esc_raw, dtype=np.uint8).astype(np.int32)
        elif esc_width == 2:
            esc_arr = np.frombuffer(esc_raw, dtype="<u2").astype(np.int32)
        else:
            esc_arr = np.frombuffer(esc_raw, dtype="<u4").astype(np.int32)
        q_nz[em_idx] += esc_arr << k_esc
        del esc_raw, esc_arr
    del em_idx, k_esc

    if n_nz == n_samples:
        return q_nz, pos
    if out_col is not None:
        out_col.fill(0)
        out_col[nz_mask] = q_nz
        del q_nz, nz_mask
        return out_col, pos
    zz = np.zeros(n_samples, dtype=np.int32)
    zz[nz_mask] = q_nz
    del q_nz, nz_mask
    return zz, pos


def _encode_i16_channel(x_1d: np.ndarray, sr: int = 0) -> bytes:
    """
    Encode a 1D signed integer channel (16-bit or 17-bit stereo difference)
    to compact PWAV2 channel bytes.
    """
    n = int(len(x_1d))
    if n == 0 or not np.any(x_1d):
        return bytes([CH_MODE_SILENCE])

    x64 = x_1d.astype(np.int64, copy=False)
    first = int(x64[0])
    if np.all(x64 == first):
        return struct.pack("<Bi", CH_MODE_CONST, first)

    if n < LPC_MIN_LEN:
        min_v = int(np.min(x64))
        max_v = int(np.max(x64))
        if min_v >= -32768 and max_v <= 32767:
            raw_width = 2
            raw_bytes = x64.astype("<i2").tobytes()
        else:
            raw_width = 4
            raw_bytes = x64.astype("<i4").tobytes()
        raw_tag, raw_pay = _pack_bytes_mdl(raw_bytes)
        out_raw = bytearray([CH_MODE_RAW, raw_width])
        _write_tagged_blob(out_raw, raw_tag, raw_pay)
        return bytes(out_raw)

    if sr > 0 and (sr % 25 == 0) and (LPC_MIN_LEN <= (sr // 25) <= 65535) and n >= (sr // 25):
        frame_sz = sr // 25
    else:
        frame_sz = LPC_BLOCK_FRAME_SIZE
    order = LPC_ORDER
    nf = (n + frame_sz - 1) // frame_sz
    pad = nf * frame_sz - n
    x_pad = np.pad(x64, (0, pad)) if pad > 0 else x64
    x_mat = x_pad.reshape(nf, frame_sz)

    coeffs = _burg_batched(x_mat, order)
    q_shift = 9
    cq = np.zeros((nf, order), dtype=np.int64)
    for qs in (13, 12, 11, 10, 9, 8):
        cand_cq = np.round(coeffs * float(1 << qs)).astype(np.int64)
        if int(np.max(np.abs(cand_cq))) <= 32767:
            q_shift = qs
            cq = cand_cq
            break

    q_half = 1 << (q_shift - 1)
    pred = np.zeros_like(x_mat)
    for k_tap in range(1, order + 1):
        pred[:, k_tap:] += cq[:, k_tap - 1 : k_tap] * x_mat[:, :-k_tap]
    res = x_mat - ((pred + q_half) >> q_shift)
    res_flat = res.ravel()[:n]
    zz = np.where(res_flat >= 0, res_flat << 1, ((-res_flat) << 1) - 1)

    cq_bytes = cq.astype("<i2").tobytes()
    cq_tag, cq_pay = _pack_bytes_mdl(cq_bytes)
    res_stream = _pack_zz_rice_vec(zz, RICE_PART_SIZE)

    lpc_blob = bytearray(
        struct.pack("<BHB", CH_MODE_LPC_BLOCK, frame_sz, (order << 4) | q_shift)
    )
    _write_tagged_blob(lpc_blob, cq_tag, cq_pay)
    lpc_blob.extend(res_stream)

    if len(lpc_blob) < int(n * 1.85):
        return bytes(lpc_blob)

    min_v = int(np.min(x64))
    max_v = int(np.max(x64))
    if min_v >= -32768 and max_v <= 32767:
        raw_width = 2
        raw_bytes = x64.astype("<i2").tobytes()
    else:
        raw_width = 4
        raw_bytes = x64.astype("<i4").tobytes()
    raw_tag, raw_pay = _pack_bytes_mdl(raw_bytes)
    best_blob = bytearray([CH_MODE_RAW, raw_width])
    _write_tagged_blob(best_blob, raw_tag, raw_pay)
    if len(lpc_blob) < len(best_blob):
        return bytes(lpc_blob)
    return bytes(best_blob)


def _decode_i16_channel(
    buf: bytes,
    pos: int,
    end: int,
    n_samples: int,
    out_col: np.ndarray | None = None,
) -> tuple[np.ndarray, int]:
    """
    Decode one signed integer channel from PWAV2 stream into 1D int32 array
    (or directly into `out_col`). 100% pure-integer, low-RAM causal decoder (0 float ops, 0 `/`).
    """
    if pos >= end:
        raise ValueError("Truncated PWAV2 channel mode")
    mode = buf[pos]
    pos += 1

    if mode == CH_MODE_SILENCE:
        if out_col is not None:
            out_col.fill(0)
            return out_col, pos
        return np.zeros(n_samples, dtype=np.int32), pos

    if mode == CH_MODE_CONST:
        if pos + 4 > end:
            raise ValueError("Truncated PWAV2 constant channel")
        (val,) = struct.unpack("<i", buf[pos : pos + 4])
        if out_col is not None:
            out_col.fill(int(val))
            return out_col, pos + 4
        return np.full(n_samples, int(val), dtype=np.int32), pos + 4

    if mode == CH_MODE_RAW:
        if pos >= end:
            raise ValueError("Truncated PWAV2 raw width")
        raw_width = buf[pos]
        pos += 1
        raw, pos = _read_tagged_blob(buf, pos, end)
        if raw_width == 2:
            if len(raw) != n_samples * 2:
                raise ValueError("Corrupt PWAV2 raw int16 byte length")
            arr = np.frombuffer(raw, dtype="<i2")
            if out_col is not None:
                out_col[:] = arr
                return out_col, pos
            return arr.astype(np.int32), pos
        if raw_width == 4:
            if len(raw) != n_samples * 4:
                raise ValueError("Corrupt PWAV2 raw int32 byte length")
            arr = np.frombuffer(raw, dtype="<i4")
            if out_col is not None:
                out_col[:] = arr
                return out_col, pos
            return arr.copy(), pos
        raise ValueError(f"Invalid PWAV2 raw_width={raw_width}")

    if mode == CH_MODE_LPC_BLOCK:
        if pos + 3 > end:
            raise ValueError("Truncated PWAV2 LPC block header")
        frame_sz, oq = struct.unpack("<HB", buf[pos : pos + 3])
        pos += 3
        order = (oq >> 4) & 0x0F
        q_shift = oq & 0x0F
        if frame_sz <= 0 or order <= 0 or q_shift <= 0 or q_shift > 15:
            raise ValueError(f"Invalid PWAV2 LPC params frame_sz={frame_sz} order={order} q={q_shift}")
        cq_raw, pos = _read_tagged_blob(buf, pos, end)
        nf = (n_samples + frame_sz - 1) // frame_sz
        if len(cq_raw) != nf * order * 2:
            raise ValueError("Corrupt PWAV2 LPC coeff table size")
        cq = np.frombuffer(cq_raw, dtype="<i2").reshape(nf, order)
        cq_mat = np.ascontiguousarray(cq[:, ::-1][:, None, :], dtype=np.int64)
        del cq_raw, cq

        zz, pos = _unpack_zz_rice_vec(buf, pos, end, n_samples, out_col=out_col)
        # Branchless in-place un-zigzag: (zz >> 1) ^ -(zz & 1)
        sign_mask = -(zz & 1)
        zz >>= 1
        zz ^= sign_mask
        del sign_mask

        # Single C-contiguous (frame_sz, nf) int64 buffer so each time-step row
        # is contiguous in L1 cache; x_mat = x_t.T gives F-contiguous (nf, frame_sz)
        x_t = np.zeros((frame_sz, nf), dtype=np.int64)
        full_frames = n_samples // frame_sz
        if full_frames > 0:
            x_t[:, :full_frames] = zz[: full_frames * frame_sz].reshape(full_frames, frame_sz).T
        rem_n = n_samples - full_frames * frame_sz
        if rem_n > 0:
            x_t[:rem_n, full_frames] = zz[full_frames * frame_sz :]
        del zz

        x_mat = x_t.T
        q_half = 1 << (q_shift - 1)
        warmup = order if order < frame_sz else frame_sz
        reduce_add = np.add.reduce
        matmul = np.matmul
        add = np.add
        rshift = np.right_shift
        for i in range(1, warmup):
            acc_w = reduce_add(cq_mat[:, 0, order - i :] * x_mat[:, :i], axis=1)
            x_t[i] += (acc_w + q_half) >> q_shift

        acc = np.empty((nf, 1, 1), dtype=np.int64)
        acc_1d = acc.ravel()
        step = 256
        for b0 in range(warmup, frame_sz, step):
            b1 = b0 + step
            if b1 > frame_sz:
                b1 = frame_sz
            wins = [x_mat[:, i - order : i, None] for i in range(b0, b1)]
            rows = [x_t[i] for i in range(b0, b1)]
            for w, r in zip(wins, rows):
                matmul(cq_mat, w, out=acc)
                add(acc_1d, q_half, out=acc_1d)
                rshift(acc_1d, q_shift, out=acc_1d)
                add(r, acc_1d, out=r)
            del wins, rows
        del cq_mat, acc, acc_1d, x_mat

        out_1d = out_col if out_col is not None else np.empty(n_samples, dtype=np.int32)
        if full_frames > 0:
            out_1d[: full_frames * frame_sz].reshape(full_frames, frame_sz)[:] = x_t[:, :full_frames].T
        if rem_n > 0:
            out_1d[full_frames * frame_sz :] = x_t[:rem_n, full_frames]
        del x_t
        return out_1d, pos

    raise ValueError(f"Unknown PWAV2 channel mode={mode}")


def _select_stereo_frames_i16(
    pcm_i16_2d: np.ndarray,
    sr: int = 0,
) -> tuple[list[np.ndarray], int, bytes]:
    """
    Per-frame adaptive 4-way stereo decorrelation (`LR=0, MS=1, LS=2, SR=3`)
    computed in signed `int64` so 17-bit side differences never clip.
    Returns `(channel_arrays, ms_flag, packed_modes_bytes)`.
    """
    n_samples = int(pcm_i16_2d.shape[0])
    ch = int(pcm_i16_2d.shape[1])
    if ch != 2 or n_samples < LPC_MIN_LEN or not np.any(pcm_i16_2d):
        return [pcm_i16_2d[:, c] for c in range(ch)], 0, b""

    if sr > 0 and (sr % 25 == 0) and (LPC_MIN_LEN <= (sr // 25) <= 65535) and n_samples >= (sr // 25):
        frame_sz = sr // 25
    else:
        frame_sz = LPC_BLOCK_FRAME_SIZE
    nf = (n_samples + frame_sz - 1) // frame_sz
    pad = nf * frame_sz - n_samples
    l_mat = np.pad(pcm_i16_2d[:, 0].astype(np.int64), (0, pad)).reshape(nf, frame_sz)
    r_mat = np.pad(pcm_i16_2d[:, 1].astype(np.int64), (0, pad)).reshape(nf, frame_sz)
    s_mat = l_mat - r_mat
    m_mat = r_mat + (s_mat >> 1)

    d_l = np.sum(np.abs(np.diff(l_mat, axis=1)), axis=1)
    d_r = np.sum(np.abs(np.diff(r_mat, axis=1)), axis=1)
    d_m = np.sum(np.abs(np.diff(m_mat, axis=1)), axis=1)
    d_s = np.sum(np.abs(np.diff(s_mat, axis=1)), axis=1)
    costs = np.vstack([d_l + d_r, d_m + d_s, d_l + d_s, d_s + d_r])
    modes = np.argmin(costs, axis=0).astype(np.uint8)

    if not np.any(modes):
        return [pcm_i16_2d[:, 0], pcm_i16_2d[:, 1]], 0, b""

    m_col = modes[:, None]
    c0_mat = np.where(m_col == 1, m_mat, np.where(m_col == 3, s_mat, l_mat))
    c1_mat = np.where((m_col == 1) | (m_col == 2), s_mat, r_mat)

    pad_m = (-nf) & 3
    m_pad = np.pad(modes, (0, pad_m)) if pad_m > 0 else modes
    mp = m_pad.reshape(-1, 4)
    modes_bytes = (
        (mp[:, 0] << 6) | (mp[:, 1] << 4) | (mp[:, 2] << 2) | mp[:, 3]
    ).astype(np.uint8).tobytes()
    return [c0_mat.ravel()[:n_samples], c1_mat.ravel()[:n_samples]], 2, modes_bytes


# ---------------------------------------------------------------------------
# Public PWAV2 Block Codec (`pwav2_encode_block` / `pwav2_decode_block`)
# ---------------------------------------------------------------------------

def pwav2_encode_block(pcm_i32: np.ndarray, sr: int, bit_depth: int = 16) -> bytes:
    """
    Encode a 4s (or shorter) PCM block (`int32`, `(N, ch)` or `(N,)`) losslessly
    for 16-bit or 24-bit audio into a CRC32-protected `PWV2` blob.
    """
    if not (1 <= int(sr) <= 0xFFFFFFFF):
        raise ValueError(f"Invalid sample rate sr={sr}")
    pcm_2d, ch = _normalize_pcm_i32(pcm_i32, bit_depth)
    n_samples = int(pcm_2d.shape[0])

    if bit_depth == 16:
        msb16_2d = pcm_2d
        lsb8_bytes = b""
    else:
        # Arithmetic right shift splits signed 24-bit [-8388608, 8388607] into
        # exact signed 16-bit MSB [-32768, 32767] + unsigned 8-bit LSB [0, 255].
        msb16_2d = pcm_2d >> 8
        lsb8_bytes = (pcm_2d & 0xFF).astype(np.uint8).tobytes()

    ch_inputs, ms_flag, modes_bytes = _select_stereo_frames_i16(msb16_2d, int(sr))
    payload = bytearray()
    if ms_flag == 2:
        m_tag, m_pay = _pack_bytes_mdl(modes_bytes)
        _write_tagged_blob(payload, m_tag, m_pay)
    for arr in ch_inputs:
        payload.extend(_encode_i16_channel(arr, int(sr)))

    if bit_depth == 24:
        lsb_tag, lsb_pay = _pack_bytes_mdl(lsb8_bytes, try_lzma=False)
        if hmac.compare_digest(f"{int(lsb_tag)}".encode("ascii"), f"{PACK_ZLIB}".encode("ascii")) and len(lsb_pay) < int(len(lsb8_bytes) * 0.90):
            # Also test lzma only when LSB-8 has compressible structure
            lsb_lz = lzma.compress(lsb8_bytes, preset=1)
            if len(lsb_lz) < len(lsb_pay):
                lsb_tag = PACK_LZMA
                lsb_pay = lsb_lz
        _write_tagged_blob(payload, lsb_tag, lsb_pay)

    hdr_prefix = struct.pack(
        "<4sBBBBII",
        PWAV2_MAGIC,
        PWAV2_VERSION,
        int(bit_depth),
        int(ch),
        int(ms_flag),
        int(sr),
        n_samples,
    )
    hdr_crc = zlib.crc32(hdr_prefix) & 0xFFFFFFFF
    header = hdr_prefix + struct.pack("<I", hdr_crc)
    pay_bytes = bytes(payload)
    pay_crc = zlib.crc32(pay_bytes) & 0xFFFFFFFF
    return header + pay_bytes + struct.pack("<I", pay_crc)


def pwav2_decode_block(blob: bytes) -> tuple[np.ndarray, int, int]:
    """
    Decode a `PWV2` blob -> `(pcm_i32_2d, sr, bit_depth)` with shape `(N, ch)`
    and `dtype == np.int32`. 100% pure-integer causal decoder (0 float ops).
    """
    if not isinstance(blob, (bytes, bytearray, memoryview)):
        raise ValueError("PWAV2 blob must be bytes-like")
    data = bytes(blob)
    if len(data) < PWAV2_HDR_SIZE + PWAV2_FOOTER_SIZE:
        raise ValueError("Blob too short for PWAV2")

    magic, ver, bit_depth, ch, ms_flag, sr, n_samples, hdr_crc = struct.unpack(
        PWAV2_HDR_FMT, data[:PWAV2_HDR_SIZE]
    )
    if magic != PWAV2_MAGIC or ver != PWAV2_VERSION:
        raise ValueError(f"Unsupported PWAV2 header: magic={magic!r} ver={ver}")
    if (zlib.crc32(data[: PWAV2_HDR_SIZE - 4]) & 0xFFFFFFFF) != hdr_crc:
        raise ValueError("PWAV2 header CRC32 mismatch")
    if bit_depth not in (16, 24):
        raise ValueError(f"Invalid PWAV2 bit_depth={bit_depth}")
    if ch < 1 or ch > 16:
        raise ValueError(f"Invalid PWAV2 channel count ch={ch}")
    if ms_flag not in (0, 2) or (ms_flag != 0 and ch != 2):
        raise ValueError(f"Invalid PWAV2 ms_flag={ms_flag} for ch={ch}")
    if sr == 0:
        raise ValueError("Invalid PWAV2 sample rate sr=0")

    body_end = len(data) - PWAV2_FOOTER_SIZE
    (expected_crc,) = struct.unpack("<I", data[body_end:])
    calc_crc = zlib.crc32(data[PWAV2_HDR_SIZE:body_end]) & 0xFFFFFFFF
    if calc_crc != expected_crc:
        raise ValueError(
            f"PWAV2 payload CRC32 mismatch: expected {expected_crc:#010x}, got {calc_crc:#010x}"
        )

    pos = PWAV2_HDR_SIZE
    modes_arr: np.ndarray | None = None
    if (sr % 25 == 0) and (LPC_MIN_LEN <= (sr // 25) <= 65535) and n_samples >= (sr // 25):
        frame_sz = sr // 25
    else:
        frame_sz = LPC_BLOCK_FRAME_SIZE
    nf = (n_samples + frame_sz - 1) // frame_sz
    if ms_flag == 2:
        modes_raw, pos = _read_tagged_blob(data, pos, body_end)
        expected_mb = (nf + 3) >> 2
        if len(modes_raw) != expected_mb:
            raise ValueError("Corrupt PWAV2 stereo modes byte length")
        mb = np.frombuffer(modes_raw, dtype=np.uint8)
        modes_arr = np.empty(expected_mb * 4, dtype=np.uint8)
        modes_arr[0::4] = (mb >> 6) & 3
        modes_arr[1::4] = (mb >> 4) & 3
        modes_arr[2::4] = (mb >> 2) & 3
        modes_arr[3::4] = mb & 3
        modes_arr = modes_arr[:nf]

    msb16_2d = np.empty((n_samples, ch), dtype=np.int32)
    for c_idx in range(ch):
        _, pos = _decode_i16_channel(
            data, pos, body_end, n_samples, out_col=msb16_2d[:, c_idx]
        )

    if ms_flag == 2:
        assert modes_arr is not None
        # Inverse 4-way stereo bijection frame-by-frame in-place in int32 (<=4 KiB extra RAM):
        # 0(LR): L=c0, R=c1; 1(MS): R=c0-(c1>>1), L=R+c1;
        # 2(LS): L=c0, R=c0-c1; 3(SR): R=c1, L=c1+c0
        for f_idx in range(nf):
            s_i = f_idx * frame_sz
            e_i = s_i + frame_sz
            if e_i > n_samples:
                e_i = n_samples
            m_val = int(modes_arr[f_idx])
            if m_val == 1:
                c0_sl = msb16_2d[s_i:e_i, 0]
                c1_sl = msb16_2d[s_i:e_i, 1]
                c0_sl -= c1_sl >> 1
                r_tmp = c0_sl.copy()
                c0_sl += c1_sl
                c1_sl[:] = r_tmp
            elif m_val == 2:
                c0_sl = msb16_2d[s_i:e_i, 0]
                c1_sl = msb16_2d[s_i:e_i, 1]
                c1_sl[:] = c0_sl - c1_sl
            elif m_val == 3:
                c0_sl = msb16_2d[s_i:e_i, 0]
                c1_sl = msb16_2d[s_i:e_i, 1]
                c0_sl += c1_sl
        del modes_arr

    if n_samples > 0:
        if int(np.min(msb16_2d)) < -32768 or int(np.max(msb16_2d)) > 32767:
            raise ValueError("Decoded MSB-16 sample outside signed 16-bit range")

    if bit_depth == 16:
        if pos != body_end:
            raise ValueError("Trailing bytes in 16-bit PWAV2 payload")
        return msb16_2d, int(sr), 16

    lsb_raw, pos = _read_tagged_blob(data, pos, body_end)
    if pos != body_end:
        raise ValueError("Trailing bytes in 24-bit PWAV2 payload")
    if len(lsb_raw) != n_samples * ch:
        raise ValueError("Corrupt LSB-8 length in 24-bit PWAV2 payload")

    if n_samples == 0:
        return msb16_2d, int(sr), 24

    lsb8_view = np.frombuffer(lsb_raw, dtype=np.uint8).reshape(n_samples, ch)
    chunk_rows = 16384
    for r_s in range(0, n_samples, chunk_rows):
        r_e = r_s + chunk_rows
        if r_e > n_samples:
            r_e = n_samples
        msb16_2d[r_s:r_e] <<= 8
        msb16_2d[r_s:r_e] |= lsb8_view[r_s:r_e]
    del lsb_raw, lsb8_view
    return msb16_2d, int(sr), 24


# ---------------------------------------------------------------------------
# Merkle Inclusion Tree (Domain-Separated SHA-256)
# ---------------------------------------------------------------------------

def _merkle_leaf_hash(block_id_hex: str) -> bytes:
    return hashlib.sha256(b"\x00" + bytes.fromhex(block_id_hex)).digest()


def _merkle_node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _build_merkle_levels(sorted_ids: list[str]) -> list[list[bytes]]:
    if not sorted_ids:
        return [[hashlib.sha256(b"").digest()]]
    level = [_merkle_leaf_hash(bid) for bid in sorted_ids]
    levels: list[list[bytes]] = [level]
    while len(level) > 1:
        if len(level) & 1:
            level = level + [level[-1]]
            levels[-1] = level
        next_level: list[bytes] = []
        for i in range(0, len(level), 2):
            next_level.append(_merkle_node_hash(level[i], level[i + 1]))
        levels.append(next_level)
        level = next_level
    return levels


def verify_merkle_proof(
    block_id: str, proof: list[tuple[str, int]], root: str
) -> bool:
    """
    Verify an O(log N) domain-separated SHA-256 Merkle inclusion proof.
    Each proof item is `(sibling_hex, side)` where `side == 1` means sibling is
    on the right (`hash(0x01 || cur || sib)`), `side == 0` means sibling is on
    the left (`hash(0x01 || sib || cur)`). Fails closed (returns False) on any
    malformed input or mismatch.
    """
    if not isinstance(block_id, str) or not isinstance(root, str):
        return False
    if len(block_id) != 64 or len(root) != 64:
        return False
    try:
        cur = _merkle_leaf_hash(block_id)
        root_bytes = bytes.fromhex(root)
    except ValueError:
        return False
    if len(root_bytes) != 32:
        return False

    try:
        for item in proof:
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                return False
            sib_hex, side = item
            if not isinstance(sib_hex, str) or len(sib_hex) != 64:
                return False
            if side not in (0, 1):
                return False
            sib = bytes.fromhex(sib_hex)
            if len(sib) != 32:
                return False
            if side == 1:
                cur = _merkle_node_hash(cur, sib)
            else:
                cur = _merkle_node_hash(sib, cur)
    except (ValueError, TypeError):
        return False

    return hmac.compare_digest(cur, root_bytes)


# ---------------------------------------------------------------------------
# Lightweight WOTS+ Segment Provenance (SHA-256 Chains + Winternitz Checksum)
# ---------------------------------------------------------------------------

def _wots_pub_salt(seed: bytes) -> bytes:
    return hashlib.sha256(b"WOTS2-SALT" + seed).digest()


def _wots_chain_step(pub_salt: bytes, chain_idx: int, step: int, val: bytes) -> bytes:
    return hashlib.sha256(
        b"WOTS2-STEP" + pub_salt + struct.pack("<II", chain_idx, step) + val
    ).digest()


def _wots_chain(
    val: bytes, start: int, steps: int, pub_salt: bytes, chain_idx: int
) -> bytes:
    cur = val
    for s in range(start, start + steps):
        cur = _wots_chain_step(pub_salt, chain_idx, s, cur)
    return cur


def _wots_digits(seg_idx: int, seg_sha256: bytes) -> list[int]:
    msg = hashlib.sha256(
        b"WOTS2-MSG" + struct.pack("<Q", int(seg_idx)) + seg_sha256
    ).digest()
    digits: list[int] = []
    csum = 0
    for b in msg:
        hi = (b >> 4) & 0x0F
        lo = b & 0x0F
        digits.append(hi)
        digits.append(lo)
        csum += (WOTS_MAX_STEP - hi) + (WOTS_MAX_STEP - lo)
    # 0 <= csum <= 64 * 15 = 960; encodes into 3 base-16 digits
    digits.append((csum >> 8) & 0x0F)
    digits.append((csum >> 4) & 0x0F)
    digits.append(csum & 0x0F)
    return digits


def wots_keygen(seed: bytes) -> bytes:
    """
    Generate a deterministic 64-byte WOTS+ public commitment
    (`pub_salt (32B) || pk_hash (32B)`) from `seed`.
    """
    if not isinstance(seed, (bytes, bytearray)) or len(seed) == 0:
        raise ValueError("WOTS+ seed must be non-empty bytes")
    seed_b = bytes(seed)
    pub_salt = _wots_pub_salt(seed_b)
    pk_parts: list[bytes] = []
    for idx in range(WOTS_CHAINS):
        sk_i = hashlib.sha256(
            b"WOTS2-SK" + seed_b + struct.pack("<I", idx)
        ).digest()
        pk_parts.append(_wots_chain(sk_i, 0, WOTS_MAX_STEP, pub_salt, idx))
    pk_hash = hashlib.sha256(b"WOTS2-PK" + pub_salt + b"".join(pk_parts)).digest()
    return pub_salt + pk_hash


def wots_tag_segment(seed: bytes, seg_idx: int, seg_sha256: bytes) -> bytes:
    """
    Compute deterministic WOTS+ tag (`67 * 32 = 2144` bytes) binding
    `(seg_idx, seg_sha256)` with Winternitz checksum protection.
    """
    if not isinstance(seed, (bytes, bytearray)) or len(seed) == 0:
        raise ValueError("WOTS+ seed must be non-empty bytes")
    if int(seg_idx) < 0:
        raise ValueError(f"seg_idx must be >= 0, got {seg_idx}")
    if not isinstance(seg_sha256, (bytes, bytearray)) or len(seg_sha256) != 32:
        raise ValueError("seg_sha256 must be 32 bytes")
    seed_b = bytes(seed)
    pub_salt = _wots_pub_salt(seed_b)
    digits = _wots_digits(int(seg_idx), bytes(seg_sha256))
    sig_parts: list[bytes] = []
    for idx, d in enumerate(digits):
        sk_i = hashlib.sha256(
            b"WOTS2-SK" + seed_b + struct.pack("<I", idx)
        ).digest()
        sig_parts.append(_wots_chain(sk_i, 0, d, pub_salt, idx))
    return b"".join(sig_parts)


def wots_verify_segment(
    pub_commit: bytes, seg_idx: int, seg_sha256: bytes, tag: bytes
) -> bool:
    """
    Verify WOTS+ provenance tag against 64-byte `pub_commit`.
    Fails closed (`False`) on any tamper or malformed input.
    """
    if not isinstance(pub_commit, (bytes, bytearray)) or len(pub_commit) != 64:
        return False
    if not isinstance(seg_sha256, (bytes, bytearray)) or len(seg_sha256) != 32:
        return False
    if not isinstance(tag, (bytes, bytearray)) or len(tag) != WOTS_CHAINS * 32:
        return False
    if not isinstance(seg_idx, int) or seg_idx < 0:
        return False

    pub_b = bytes(pub_commit)
    pub_salt = pub_b[:32]
    expected_pk_hash = pub_b[32:]
    tag_b = bytes(tag)
    digits = _wots_digits(seg_idx, bytes(seg_sha256))

    cand_pk_parts: list[bytes] = []
    for idx, d in enumerate(digits):
        sig_i = tag_b[idx * 32 : (idx + 1) * 32]
        cand_pk_parts.append(
            _wots_chain(sig_i, d, WOTS_MAX_STEP - d, pub_salt, idx)
        )
    cand_pk_hash = hashlib.sha256(
        b"WOTS2-PK" + pub_salt + b"".join(cand_pk_parts)
    ).digest()
    return hmac.compare_digest(cand_pk_hash, expected_pk_hash)


# ---------------------------------------------------------------------------
# Content-Addressed MerkleCatalogBank (MCAT0002)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class BlockEntry:
    block_id: str
    sr: int
    ch: int
    bit_depth: int
    block_len: int
    pwav2_blob: bytes


def _compute_madelung_envelope(pcm_2d: np.ndarray, sr: int) -> tuple[int, np.ndarray]:
    """Compute 10ms RMS Madelung envelope sqrt(sum_c x_c^2) for Stage 1 search."""
    hop = max(1, int(sr) // 100)
    n_samples = int(pcm_2d.shape[0])
    n_bins = n_samples // hop
    if n_bins == 0:
        if n_samples == 0:
            env = np.zeros(1, dtype=np.float32)
        else:
            f64 = pcm_2d.astype(np.float64)
            sq = float(np.mean(np.sum(f64 * f64, axis=1)))
            env = np.array([math.sqrt(sq)], dtype=np.float32)
    else:
        trimmed = pcm_2d[: n_bins * hop].astype(np.float64)
        ch_e = np.sum(trimmed * trimmed, axis=1).reshape(n_bins, hop)
        env = np.sqrt(np.mean(ch_e, axis=1)).astype(np.float32)
    env.setflags(write=False)
    return hop, env


class MerkleCatalogBank:
    """
    Content-addressed 4-second block catalog (`MCAT0002`) with SHA-256 Merkle
    inclusion proofs, read-only PCM caching, and 10ms RMS Madelung envelopes.
    """

    def __init__(self) -> None:
        self._entries: dict[str, BlockEntry] = {}
        self._ref_counts: dict[str, int] = {}
        self._tracks: dict[str, list[str]] = {}
        self._pcm_cache: dict[str, np.ndarray] = {}
        self._env_cache: dict[str, tuple[int, np.ndarray]] = {}
        self._frozen: bool = False
        self._merkle_dirty: bool = True
        self._sorted_ids: list[str] = []
        self._id_to_idx: dict[str, int] = {}
        self._merkle_levels: list[list[bytes]] = []

    @property
    def is_frozen(self) -> bool:
        return self._frozen

    def freeze(self) -> None:
        self._ensure_merkle()
        self._frozen = True

    def __len__(self) -> int:
        return len(self._entries)

    def __contains__(self, block_id: str) -> bool:
        return block_id in self._entries

    def block_ids(self) -> tuple[str, ...]:
        self._ensure_merkle()
        return tuple(self._sorted_ids)

    def track_names(self) -> tuple[str, ...]:
        return tuple(self._tracks.keys())

    def track_blocks(self, name: str) -> list[str]:
        if name not in self._tracks:
            raise KeyError(f"Track {name!r} not found in MerkleCatalogBank")
        return list(self._tracks[name])

    def ref_count(self, block_id: str) -> int:
        return int(self._ref_counts.get(block_id, 0))

    def _ensure_merkle(self) -> None:
        if not self._merkle_dirty:
            return
        self._sorted_ids = sorted(self._entries.keys())
        self._id_to_idx = {bid: i for i, bid in enumerate(self._sorted_ids)}
        self._merkle_levels = _build_merkle_levels(self._sorted_ids)
        self._merkle_dirty = False

    def add_track(
        self, name: str, pcm_i32: np.ndarray, sr: int, bit_depth: int = 16
    ) -> list[str]:
        """
        Slice `pcm_i32` into 4s blocks (exact length on final short block),
        compress via `pwav2_encode_block`, cache read-only PCM and 10ms Madelung
        envelope, and return the ordered list of 64-hex `block_id`s.
        """
        if self._frozen:
            raise RuntimeError("MerkleCatalogBank is frozen; cannot mutate after freeze()")
        if not (1 <= int(sr) <= 0xFFFFFFFF):
            raise ValueError(f"Invalid sample rate sr={sr}")
        track_name = str(name)
        if track_name in self._tracks:
            raise ValueError(f"Track {track_name!r} already exists in MerkleCatalogBank")

        pcm_2d, ch = _normalize_pcm_i32(pcm_i32, bit_depth)
        total_samples = int(pcm_2d.shape[0])
        block_samples = int(sr) * BLOCK_SEC
        track_ids: list[str] = []

        for start in range(0, total_samples, block_samples):
            end = min(total_samples, start + block_samples)
            chunk = np.ascontiguousarray(pcm_2d[start:end], dtype=np.int32)
            block_id = compute_block_id(chunk, int(sr), int(bit_depth))
            track_ids.append(block_id)

            if block_id in self._entries:
                self._ref_counts[block_id] += 1
                continue

            blob = pwav2_encode_block(chunk, int(sr), int(bit_depth))
            entry = BlockEntry(
                block_id=block_id,
                sr=int(sr),
                ch=int(ch),
                bit_depth=int(bit_depth),
                block_len=int(end - start),
                pwav2_blob=blob,
            )
            self._entries[block_id] = entry
            self._ref_counts[block_id] = 1
            chunk.setflags(write=False)
            self._pcm_cache[block_id] = chunk
            self._env_cache[block_id] = _compute_madelung_envelope(chunk, int(sr))
            self._merkle_dirty = True

        self._tracks[track_name] = list(track_ids)
        return track_ids

    def get_block_entry(self, block_id: str) -> BlockEntry:
        if block_id not in self._entries:
            raise KeyError(f"Block {block_id} not found in MerkleCatalogBank")
        return self._entries[block_id]

    def get_block_blob(self, block_id: str) -> bytes:
        return self.get_block_entry(block_id).pwav2_blob

    def get_block_pcm(self, block_id: str) -> tuple[np.ndarray, int, int]:
        """Return `(pcm_i32_ro, sr, bit_depth)` with `pcm_i32_ro.flags.writeable == False`."""
        entry = self.get_block_entry(block_id)
        cached = self._pcm_cache.get(block_id)
        if cached is not None:
            return cached, entry.sr, entry.bit_depth

        arr, sr_dec, bd_dec = pwav2_decode_block(entry.pwav2_blob)
        if sr_dec != entry.sr or bd_dec != entry.bit_depth or int(arr.shape[0]) != entry.block_len or int(arr.shape[1]) != entry.ch:
            raise ValueError(f"Metadata mismatch decoding block {block_id}")
        if compute_block_id(arr, sr_dec, bd_dec) != block_id:
            raise ValueError(f"SHA-256 content mismatch decoding block {block_id}")
        arr.setflags(write=False)
        self._pcm_cache[block_id] = arr
        return arr, entry.sr, entry.bit_depth

    def get_madelung_envelope(self, block_id: str) -> tuple[int, np.ndarray]:
        """Return `(hop_samples, env_f32)` 10ms RMS Madelung envelope for block."""
        cached = self._env_cache.get(block_id)
        if cached is not None:
            return cached
        pcm_ro, sr, _ = self.get_block_pcm(block_id)
        hop, env = _compute_madelung_envelope(pcm_ro, sr)
        self._env_cache[block_id] = (hop, env)
        return hop, env

    def merkle_root(self) -> str:
        self._ensure_merkle()
        return self._merkle_levels[-1][0].hex()

    def merkle_proof(self, block_id: str) -> list[tuple[str, int]]:
        """Return O(log N) inclusion proof `[(sibling_hex, side), ...]` for `block_id`."""
        self._ensure_merkle()
        if block_id not in self._id_to_idx:
            raise KeyError(f"Block {block_id} not found in MerkleCatalogBank")
        if len(self._sorted_ids) == 1:
            return []
        idx = self._id_to_idx[block_id]
        proof: list[tuple[str, int]] = []
        for level in self._merkle_levels[:-1]:
            if idx & 1:
                sib_idx = idx - 1
                side = 0  # sibling is on the left
            else:
                sib_idx = idx + 1
                side = 1  # sibling is on the right
            proof.append((level[sib_idx].hex(), side))
            idx >>= 1
        return proof

    def to_bytes(self) -> bytes:
        """Serialize catalog bank into CRC32-protected `MCAT0002` binary format."""
        self._ensure_merkle()
        root_bytes = bytes.fromhex(self.merkle_root())
        out = bytearray()
        out.extend(
            struct.pack(
                MCAT2_HDR_FMT,
                MCAT2_MAGIC,
                MCAT2_VERSION,
                1 if self._frozen else 0,
                len(self._sorted_ids),
                len(self._tracks),
                root_bytes,
            )
        )
        for bid in self._sorted_ids:
            e = self._entries[bid]
            rc = self._ref_counts[bid]
            out.extend(bytes.fromhex(bid))
            out.extend(
                struct.pack(
                    "<IBBIII",
                    e.sr,
                    e.ch,
                    e.bit_depth,
                    e.block_len,
                    rc,
                    len(e.pwav2_blob),
                )
            )
            out.extend(e.pwav2_blob)

        for tname, blk_list in self._tracks.items():
            tb = tname.encode("utf-8")
            if len(tb) > 0xFFFF:
                raise ValueError(f"Track name too long: {len(tb)} bytes")
            out.extend(struct.pack("<HI", len(tb), len(blk_list)))
            out.extend(tb)
            for bid in blk_list:
                out.extend(struct.pack("<I", self._id_to_idx[bid]))

        crc = zlib.crc32(out) & 0xFFFFFFFF
        out.extend(struct.pack("<I", crc))
        return bytes(out)

    def serialized_bytes(self) -> int:
        return len(self.to_bytes())

    @classmethod
    def from_bytes(cls, blob: bytes, freeze: bool = True) -> MerkleCatalogBank:
        """Deserialize and validate `MCAT0002` blob, failing closed on any tamper."""
        if not isinstance(blob, (bytes, bytearray, memoryview)):
            raise ValueError("MCAT0002 blob must be bytes-like")
        data = bytes(blob)
        if len(data) < MCAT2_HDR_SIZE + 4:
            raise ValueError("MCAT0002 blob too short")

        body_end = len(data) - 4
        (expected_crc,) = struct.unpack("<I", data[body_end:])
        calc_crc = zlib.crc32(data[:body_end]) & 0xFFFFFFFF
        if calc_crc != expected_crc:
            raise ValueError(
                f"MCAT0002 CRC32 mismatch: expected {expected_crc:#010x}, got {calc_crc:#010x}"
            )

        magic, ver, flags, num_blocks, num_tracks, root_bytes = struct.unpack(
            MCAT2_HDR_FMT, data[:MCAT2_HDR_SIZE]
        )
        if magic != MCAT2_MAGIC or ver != MCAT2_VERSION:
            raise ValueError(f"Unsupported MCAT0002 header: magic={magic!r} ver={ver}")

        bank = cls()
        pos = MCAT2_HDR_SIZE
        block_hdr_fmt = "<IBBIII"
        block_hdr_sz = struct.calcsize(block_hdr_fmt)
        ordered_ids: list[str] = []

        for _ in range(num_blocks):
            if pos + 32 + block_hdr_sz > body_end:
                raise ValueError("Truncated MCAT0002 block header")
            bid = data[pos : pos + 32].hex()
            pos += 32
            sr, ch, bit_depth, block_len, rc, blen = struct.unpack(
                block_hdr_fmt, data[pos : pos + block_hdr_sz]
            )
            pos += block_hdr_sz
            if bit_depth not in (16, 24) or ch < 1 or ch > 16 or sr == 0:
                raise ValueError("Invalid block metadata in MCAT0002")
            if pos + blen > body_end:
                raise ValueError("Truncated MCAT0002 PWAV2 payload")
            pblob = data[pos : pos + blen]
            pos += blen
            if bid in bank._entries:
                raise ValueError(f"Duplicate block_id {bid} in MCAT0002")
            bank._entries[bid] = BlockEntry(
                block_id=bid,
                sr=int(sr),
                ch=int(ch),
                bit_depth=int(bit_depth),
                block_len=int(block_len),
                pwav2_blob=pblob,
            )
            bank._ref_counts[bid] = int(rc)
            ordered_ids.append(bid)

        for _ in range(num_tracks):
            if pos + 6 > body_end:
                raise ValueError("Truncated MCAT0002 track header")
            name_len, n_tblocks = struct.unpack("<HI", data[pos : pos + 6])
            pos += 6
            if pos + name_len + n_tblocks * 4 > body_end:
                raise ValueError("Truncated MCAT0002 track body")
            tname = data[pos : pos + name_len].decode("utf-8")
            pos += name_len
            idxs = struct.unpack(f"<{n_tblocks}I", data[pos : pos + n_tblocks * 4])
            pos += n_tblocks * 4
            t_bids: list[str] = []
            for idx in idxs:
                if idx >= len(ordered_ids):
                    raise ValueError(f"Track block index {idx} out of range")
                t_bids.append(ordered_ids[idx])
            bank._tracks[tname] = t_bids

        if pos != body_end:
            raise ValueError("Trailing bytes in MCAT0002 blob")

        calc_root = bank.merkle_root()
        if not hmac.compare_digest(bytes.fromhex(calc_root), root_bytes):
            raise ValueError("MCAT0002 Merkle root mismatch")

        if freeze or (flags & 1):
            bank.freeze()
        return bank


# ---------------------------------------------------------------------------
# Client-Side LRU Block Cache
# ---------------------------------------------------------------------------

class LruBlockCache:
    """
    Byte-bounded LRU cache for decoded 4s catalog blocks.
    Returns `(pcm_i32, sr, bit_depth, wire_bytes_fetched)` where cache hits fetch
    0 wire bytes and cache misses fetch `len(pwav2_blob)` wire bytes.
    """

    def __init__(self, max_bytes: int = 512 * 1024 * 1024) -> None:
        if int(max_bytes) < 0:
            raise ValueError(f"max_bytes must be >= 0, got {max_bytes}")
        self._max_bytes: int = int(max_bytes)
        self._current_bytes: int = 0
        self._items: OrderedDict[str, tuple[np.ndarray, int, int, int]] = OrderedDict()
        self._hits: int = 0
        self._misses: int = 0
        self._total_wire_bytes: int = 0

    @property
    def max_bytes(self) -> int:
        return self._max_bytes

    @property
    def current_bytes(self) -> int:
        return self._current_bytes

    @property
    def hits(self) -> int:
        return self._hits

    @property
    def misses(self) -> int:
        return self._misses

    @property
    def total_wire_bytes(self) -> int:
        return self._total_wire_bytes

    def __len__(self) -> int:
        return len(self._items)

    def __contains__(self, block_id: str) -> bool:
        return block_id in self._items

    def clear(self) -> None:
        self._items.clear()
        self._current_bytes = 0

    def fetch(
        self, block_id: str, bank: MerkleCatalogBank
    ) -> tuple[np.ndarray, int, int, int]:
        """
        Fetch block from LRU cache or decode from `bank.get_block_blob(block_id)`.
        Returns `(pcm_i32_ro, sr, bit_depth, wire_bytes_fetched)`.
        """
        cached = self._items.get(block_id)
        if cached is not None:
            self._items.move_to_end(block_id)
            self._hits += 1
            arr, sr, bd, _ = cached
            return arr, sr, bd, 0

        blob = bank.get_block_blob(block_id)
        wire_bytes = len(blob)
        arr, sr, bd = pwav2_decode_block(blob)
        entry = bank.get_block_entry(block_id)
        if sr != entry.sr or bd != entry.bit_depth or int(arr.shape[0]) != entry.block_len or int(arr.shape[1]) != entry.ch:
            raise ValueError(f"Decoded metadata mismatch for block {block_id}")
        if compute_block_id(arr, sr, bd) != block_id:
            raise ValueError(f"Decoded SHA-256 mismatch for block {block_id}")

        arr.setflags(write=False)
        item_bytes = int(arr.nbytes)
        self._misses += 1
        self._total_wire_bytes += wire_bytes

        if item_bytes <= self._max_bytes:
            while self._items and (self._current_bytes + item_bytes > self._max_bytes):
                _, (_, _, _, evicted_bytes) = self._items.popitem(last=False)
                self._current_bytes -= evicted_bytes
            self._items[block_id] = (arr, sr, bd, item_bytes)
            self._current_bytes += item_bytes

        return arr, sr, bd, wire_bytes


# ---------------------------------------------------------------------------
# Self-Test Suite
# ---------------------------------------------------------------------------

def _ast_audit_pure_int_decode() -> None:
    import ast
    from pathlib import Path

    src = Path(__file__).read_text(encoding="ascii")
    tree = ast.parse(src)
    decode_fns = {
        "pwav2_decode_block",
        "_decode_i16_channel",
        "_unpack_zz_rice_vec",
        "_read_tagged_blob",
        "_unpack_bytes_mdl",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name in decode_fns:
            for sub in ast.walk(node):
                if isinstance(sub, ast.Div):
                    raise AssertionError(f"Float division `/` found in {node.name}")
                if isinstance(sub, ast.Constant) and isinstance(sub.value, float):
                    raise AssertionError(f"Float constant {sub.value} found in {node.name}")
                if isinstance(sub, ast.Name) and sub.id in ("float", "float32", "float64"):
                    raise AssertionError(f"Float identifier {sub.id} found in {node.name}")
                if isinstance(sub, ast.Attribute) and sub.attr.startswith("float"):
                    raise AssertionError(f"Float attribute .{sub.attr} found in {node.name}")


def _run_self_test() -> None:
    import subprocess
    import sys
    import tempfile
    import time

    _ast_audit_pure_int_decode()

    rng = np.random.default_rng(20261204)

    # 1. 16-bit & 24-bit bit-exact roundtrip + 1-bit tamper
    sr16 = 44100
    t16 = np.arange(sr16 * BLOCK_SEC, dtype=np.float64) / sr16
    l16 = (
        9000 * np.sin(2 * np.pi * 220 * t16)
        + 5000 * np.sin(2 * np.pi * 330 * t16)
        + 4000 * np.sin(2 * np.pi * 55 * t16)
    ).astype(np.int32)
    r16 = (
        8500 * np.sin(2 * np.pi * 220 * t16 + 0.12)
        + 4800 * np.sin(2 * np.pi * 330 * t16 - 0.15)
        + 4000 * np.sin(2 * np.pi * 55 * t16)
    ).astype(np.int32)
    pcm16_stereo = np.column_stack((l16, r16)).astype(np.int32)

    t0 = time.perf_counter()
    blob16 = pwav2_encode_block(pcm16_stereo, sr16, bit_depth=16)
    t_enc16 = (time.perf_counter() - t0) * 1000.0
    t0 = time.perf_counter()
    dec16, dec_sr16, dec_bd16 = pwav2_decode_block(blob16)
    t_dec16 = (time.perf_counter() - t0) * 1000.0
    assert dec_sr16 == sr16 and dec_bd16 == 16
    assert dec16.dtype == np.int32 and dec16.shape == pcm16_stereo.shape
    err16 = int(np.max(np.abs(dec16.astype(np.int64) - pcm16_stereo.astype(np.int64))))
    assert err16 == 0, f"16-bit err={err16}"

    # Mono 1D normalization + edge cases (short, silence, constant, noise)
    mono16 = l16[:137]
    b_mono16 = pwav2_encode_block(mono16, sr16, bit_depth=16)
    d_mono16, _, _ = pwav2_decode_block(b_mono16)
    assert d_mono16.shape == (137, 1) and np.array_equal(d_mono16[:, 0], mono16)

    # Wideband / out-of-phase 17-bit difference stereo (L=+32000, R=-32000 -> S=+64000)
    anti_l = rng.integers(-32768, 32768, size=4096, dtype=np.int32)
    anti_r = -np.clip(anti_l, -32767, 32767)
    anti_stereo = np.column_stack((anti_l, anti_r)).astype(np.int32)
    b_anti = pwav2_encode_block(anti_stereo, sr16, bit_depth=16)
    d_anti, _, _ = pwav2_decode_block(b_anti)
    assert np.array_equal(d_anti, anti_stereo)

    # Wideband dense residual test (simulates phase-vocoder residual regime)
    wb_l = (6000 * np.sin(2 * np.pi * 220 * t16) + rng.normal(0, 1200, size=len(t16))).clip(-32768, 32767).astype(np.int32)
    wb_r = (5800 * np.sin(2 * np.pi * 220 * t16 + 0.15) + rng.normal(0, 1200, size=len(t16))).clip(-32768, 32767).astype(np.int32)
    wb_stereo = np.column_stack((wb_l, wb_r)).astype(np.int32)
    t0 = time.perf_counter()
    b_wb = pwav2_encode_block(wb_stereo, sr16, bit_depth=16)
    t_enc_wb = (time.perf_counter() - t0) * 1000.0
    t0 = time.perf_counter()
    d_wb, _, _ = pwav2_decode_block(b_wb)
    t_dec_wb = (time.perf_counter() - t0) * 1000.0
    assert np.array_equal(d_wb, wb_stereo), "wideband stereo roundtrip mismatch"

    for edge_arr in (
        np.zeros((0, 2), dtype=np.int32),
        np.zeros((2000, 2), dtype=np.int32),
        np.full((2000, 2), -32768, dtype=np.int32),
        rng.integers(-32768, 32768, size=(4096, 2), dtype=np.int32),
    ):
        be = pwav2_encode_block(edge_arr, sr16, bit_depth=16)
        de, _, _ = pwav2_decode_block(be)
        assert np.array_equal(de, edge_arr)

    # 24-bit studio master with -110 dBFS LSB-8 noise floor + extremes
    sr24 = 48000
    t24 = np.arange(sr24 * BLOCK_SEC, dtype=np.float64) / sr24
    msb24_l = (
        18000 * np.sin(2 * np.pi * 110 * t24)
        + 9000 * np.sin(2 * np.pi * 440 * t24)
    ).astype(np.int32)
    msb24_r = (
        17500 * np.sin(2 * np.pi * 110 * t24 + 0.08)
        + 8800 * np.sin(2 * np.pi * 440 * t24 - 0.05)
    ).astype(np.int32)
    lsb24 = rng.integers(-128, 128, size=(sr24 * BLOCK_SEC, 2), dtype=np.int32)
    pcm24_stereo = ((np.column_stack((msb24_l, msb24_r)) << 8) + lsb24).astype(np.int32)
    pcm24_stereo[0, 0] = -8388608
    pcm24_stereo[1, 0] = -1
    pcm24_stereo[2, 0] = 8388607

    t0 = time.perf_counter()
    blob24 = pwav2_encode_block(pcm24_stereo, sr24, bit_depth=24)
    t_enc24 = (time.perf_counter() - t0) * 1000.0
    t0 = time.perf_counter()
    dec24, dec_sr24, dec_bd24 = pwav2_decode_block(blob24)
    t_dec24 = (time.perf_counter() - t0) * 1000.0
    assert dec_sr24 == sr24 and dec_bd24 == 24
    err24 = int(np.max(np.abs(dec24.astype(np.int64) - pcm24_stereo.astype(np.int64))))
    assert err24 == 0, f"24-bit err={err24}"

    # Verify 1-bit tamper rejection on PWAV2 header and payload
    for pos in (0, 8, 16, len(blob16) // 2, len(blob16) - 1):
        bad = bytearray(blob16)
        bad[pos] ^= 0x01
        try:
            pwav2_decode_block(bytes(bad))
        except ValueError:
            pass
        else:
            raise AssertionError(f"1-bit tamper at byte {pos} did not raise ValueError")

    # 2. MerkleCatalogBank + Merkle proofs + freeze + MCAT0002 roundtrip
    bank = MerkleCatalogBank()
    tr0_len = sr16 * 9 + 1234  # 2 full 4s blocks + 1 short final block
    tr0 = np.vstack((pcm16_stereo, pcm16_stereo, pcm16_stereo[:1234])).astype(np.int32)
    # Modify second 4s slice so all 3 blocks are distinct
    tr0[sr16 * 4 : sr16 * 8, 0] = -tr0[sr16 * 4 : sr16 * 8, 0]
    ids0 = bank.add_track("track_a", tr0, sr16, bit_depth=16)
    assert len(ids0) == 3
    ids1 = bank.add_track("track_b_24", pcm24_stereo[: sr24 * 5] if False else pcm24_stereo, sr24, bit_depth=24)
    assert len(ids1) == 1
    assert len(bank) == 4
    assert bank.track_blocks("track_a") == ids0

    pcm_ro, g_sr, g_bd = bank.get_block_pcm(ids0[2])
    assert pcm_ro.flags.writeable is False and g_sr == sr16 and g_bd == 16
    assert pcm_ro.shape == (1234, 2)
    hop, env = bank.get_madelung_envelope(ids0[0])
    assert hop == 441 and len(env) == 400

    root = bank.merkle_root()
    for bid in bank.block_ids():
        prf = bank.merkle_proof(bid)
        assert verify_merkle_proof(bid, prf, root)
        # 1-bit tamper on block_id, root, and proof sibling
        bad_bid = ("0" if bid[0] != "0" else "1") + bid[1:]
        assert not verify_merkle_proof(bad_bid, prf, root)
        bad_root = ("0" if root[0] != "0" else "1") + root[1:]
        assert not verify_merkle_proof(bid, prf, bad_root)
        if prf:
            s0, side0 = prf[0]
            bad_s0 = ("0" if s0[0] != "0" else "1") + s0[1:]
            assert not verify_merkle_proof(bid, [(bad_s0, side0)] + prf[1:], root)

    # 3. WOTS+ provenance + tamper rejection
    seed = b"paud-cat-v2-label-master-seed-2026"
    pub_commit = wots_keygen(seed)
    assert len(pub_commit) == 64
    seg_digest = hashlib.sha256(b"segment-0-payload").digest()
    tag0 = wots_tag_segment(seed, 0, seg_digest)
    assert wots_verify_segment(pub_commit, 0, seg_digest, tag0)
    assert not wots_verify_segment(pub_commit, 1, seg_digest, tag0)
    bad_digest = bytes([seg_digest[0] ^ 1]) + seg_digest[1:]
    assert not wots_verify_segment(pub_commit, 0, bad_digest, tag0)
    bad_tag = bytes([tag0[0] ^ 1]) + tag0[1:]
    assert not wots_verify_segment(pub_commit, 0, seg_digest, bad_tag)
    bad_pub = bytes([pub_commit[0] ^ 1]) + pub_commit[1:]
    assert not wots_verify_segment(bad_pub, 0, seg_digest, tag0)

    # 4. Freeze + MCAT0002 serialization + fresh subprocess from_bytes
    bank.freeze()
    try:
        bank.add_track("illegal_post_freeze", pcm16_stereo[:100], sr16, 16)
    except RuntimeError:
        pass
    else:
        raise AssertionError("add_track after freeze() did not raise RuntimeError")

    mcat_blob = bank.to_bytes()
    assert mcat_blob[:8] == MCAT2_MAGIC
    assert bank.serialized_bytes() == len(mcat_blob)

    bad_mcat = bytearray(mcat_blob)
    bad_mcat[len(bad_mcat) // 2] ^= 0x01
    try:
        MerkleCatalogBank.from_bytes(bytes(bad_mcat))
    except ValueError:
        pass
    else:
        raise AssertionError("MCAT0002 1-bit tamper did not raise ValueError")

    bank2 = MerkleCatalogBank.from_bytes(mcat_blob)
    assert bank2.merkle_root() == root
    assert bank2.block_ids() == bank.block_ids()
    assert bank2.track_blocks("track_a") == ids0
    dec_sub, _, _ = bank2.get_block_pcm(ids0[0])
    assert np.array_equal(dec_sub, pcm16_stereo)

    with tempfile.NamedTemporaryFile(suffix=".mcat2") as tf:
        tf.write(mcat_blob)
        tf.flush()
        sub_code = (
            "import sys; "
            f"sys.path.insert(0, {repr(str(__import__('pathlib').Path(__file__).resolve().parent))}); "
            "from blindcore_audio_merkle import MerkleCatalogBank, LruBlockCache, verify_merkle_proof; "
            f"blob = open({repr(tf.name)}, 'rb').read(); "
            "b = MerkleCatalogBank.from_bytes(blob); "
            f"assert b.merkle_root() == {repr(root)}; "
            f"arr, sr, bd = b.get_block_pcm({repr(ids1[0])}); "
            "assert sr == 48000 and bd == 24 and arr.flags.writeable is False; "
            f"assert verify_merkle_proof({repr(ids0[0])}, b.merkle_proof({repr(ids0[0])}), b.merkle_root()); "
            "print('SUBPROC_OK')"
        )
        proc = subprocess.run(
            [sys.executable, "-c", sub_code],
            check=True,
            capture_output=True,
            text=True,
        )
        assert "SUBPROC_OK" in proc.stdout

    # 5. LruBlockCache hit/miss & eviction accounting
    # ids0[0] raw int32 = 176400 * 2 * 4 = 1,411,200 B; ids1[0] = 192000 * 2 * 4 = 1,536,000 B
    # Budget 2,000,000 B holds 1 full 4s block and forces LRU eviction on the 2nd.
    cache = LruBlockCache(max_bytes=2_000_000)
    a0, _, _, w0 = cache.fetch(ids0[0], bank2)
    assert w0 == len(bank2.get_block_blob(ids0[0])) and w0 > 0
    a0_hit, _, _, w0_hit = cache.fetch(ids0[0], bank2)
    assert w0_hit == 0 and np.array_equal(a0, a0_hit) and a0_hit.flags.writeable is False
    a1, _, _, w1 = cache.fetch(ids1[0], bank2)
    assert w1 == len(bank2.get_block_blob(ids1[0])) and len(cache) == 1
    assert ids0[0] not in cache and ids1[0] in cache
    # Re-fetch evicted block -> miss again
    _, _, _, w0_miss2 = cache.fetch(ids0[0], bank2)
    assert w0_miss2 == w0 and cache.hits == 1 and cache.misses == 3

    # 6. Peak tracemalloc decode working RAM check (<= 3.5 MiB on 4s 16-bit & 24-bit)
    import tracemalloc

    tracemalloc.start()
    tracemalloc.reset_peak()
    _d16_m, _, _ = pwav2_decode_block(b_wb)
    _, peak16_b = tracemalloc.get_traced_memory()
    del _d16_m
    tracemalloc.reset_peak()
    _d24_m, _, _ = pwav2_decode_block(blob24)
    _, peak24_b = tracemalloc.get_traced_memory()
    del _d24_m
    tracemalloc.stop()
    peak16_mib = peak16_b / (1024.0 * 1024.0)
    peak24_mib = peak24_b / (1024.0 * 1024.0)
    assert peak16_mib <= 3.5, f"16-bit decode peak RAM {peak16_mib:.2f} MiB > 3.5 MiB"
    assert peak24_mib <= 3.5, f"24-bit decode peak RAM {peak24_mib:.2f} MiB > 3.5 MiB"

    ratio16 = pcm16_stereo.shape[0] * 2 * 2 / len(blob16)
    ratio24 = pcm24_stereo.shape[0] * 2 * 3 / len(blob24)
    print(
        f"PASS blindcore_audio_merkle self-test | 16b_4s={len(blob16)}B ({ratio16:.2f}x, "
        f"enc={t_enc16:.1f}ms, dec={t_dec16:.1f}ms, ram={peak16_mib:.2f}MiB) | "
        f"24b_4s={len(blob24)}B ({ratio24:.2f}x, enc={t_enc24:.1f}ms, dec={t_dec24:.1f}ms, "
        f"ram={peak24_mib:.2f}MiB) | mcat={len(mcat_blob)}B | "
        f"blocks={len(bank)} | ast_int_decode=OK | subproc=OK"
    )


if __name__ == "__main__":
    _run_self_test()
