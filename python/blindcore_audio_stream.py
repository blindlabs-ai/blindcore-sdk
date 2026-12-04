#!/usr/bin/env python3
"""
PAUD-CAT Streaming v2 (PCAT0002): O(1) Seekable Lossless Catalog Mix Codec.

Implements:
1. Strict Lamport Reset-Boundary 4s Epochs: every 4s segment is 100% independent
   with zero cross-segment KDA+, LPC, Farrow, or entropy state carry.
2. Causal Pure-Integer Q24 4-Tap Lagrange/Farrow Fractional-Delay Transport
   (_farrow4_transport_q24): 100% pure int64/int32 arithmetic (zero floats, zero
   true-division in causal sample prediction and decoding), supporting 0% pitch
   fast copy AND +/-6% BPM beatmatched pitch-fader tracking.
3. Organic Madelung RMS + Multi-Anchor Pitch-Fader Search: locates up to 2
   simultaneous catalog decks (1..3 contiguous 4s Merkle blocks per deck to
   handle arbitrary shifts and +/-6% boundary straddling), fits Q14 SO(4)
   static stereo/EQ OR Q14 block-causal symmetric KDA+ moving-fader tracking,
   and enforces Kuramoto (r_lock >= 0.50) + MDL (pwav_pure fallback) brakes.
4. O(1) Seekable Pcat2StreamReader: header + 16 B/seg seek table parsed in O(1)
   with zero full-stream copies, per-segment CRC32 + optional WOTS+ provenance
   verification, and chunked pure-integer decode (<= 4 MiB working RAM).
"""

from __future__ import annotations

import hashlib
import lzma
import math
import multiprocessing as mp
import os
import struct
import time
import tracemalloc
import zlib
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from typing import Any

import numpy as np

try:
    from .blindcore_audio_merkle import (
        BLOCK_SEC,
        LruBlockCache,
        MerkleCatalogBank,
        pwav2_decode_block,
        pwav2_encode_block,
        verify_merkle_proof,
        wots_keygen,
        wots_tag_segment,
        wots_verify_segment,
    )
except ImportError:
    from blindcore_audio_merkle import (
        BLOCK_SEC,
        LruBlockCache,
        MerkleCatalogBank,
        pwav2_decode_block,
        pwav2_encode_block,
        verify_merkle_proof,
        wots_keygen,
        wots_tag_segment,
        wots_verify_segment,
    )

# ---------------------------------------------------------------------------
# PCAT0002 Binary Format Constants
# ---------------------------------------------------------------------------

PCAT2_MAGIC = b"PCAT0002"
PCAT2_FIXED_HEADER_FMT = "<8sIHHQII32s"
PCAT2_FIXED_HEADER_SIZE = struct.calcsize(PCAT2_FIXED_HEADER_FMT)  # 64 bytes
PCAT2_SEEK_ENTRY_FMT = "<QII"
PCAT2_SEEK_ENTRY_SIZE = struct.calcsize(PCAT2_SEEK_ENTRY_FMT)  # 16 bytes

SEG_MODE_PWAV_PURE = 0
SEG_MODE_CAT_1DECK_STATIC = 1
SEG_MODE_CAT_1DECK_KDA = 2
SEG_MODE_CAT_2DECK_STATIC = 3
SEG_MODE_CAT_2DECK_KDA = 4

SEG_MODE_NAMES = {
    SEG_MODE_PWAV_PURE: "pwav_pure",
    SEG_MODE_CAT_1DECK_STATIC: "cat_1deck_static",
    SEG_MODE_CAT_1DECK_KDA: "cat_1deck_kda",
    SEG_MODE_CAT_2DECK_STATIC: "cat_2deck_static",
    SEG_MODE_CAT_2DECK_KDA: "cat_2deck_kda",
}

FLAG_HAS_WOTS = 0x08

SUB_1D_DIAG1 = 0
SUB_1D_SO2 = 1
SUB_1D_EQ4 = 2

SUB_2D_PER_CH = 0
SUB_2D_SO4 = 1

RES_PACK_ZERO = 0
RES_PACK_RAW = 1
RES_PACK_ZLIB = 2
RES_PACK_LZMA = 3
RES_PACK_DELTA1_ZLIB = 4
RES_PACK_DELTA1_LZMA = 5

Q24_SHIFT = 24
Q24_ONE = 1 << Q24_SHIFT  # 16777216
Q24_HALF = 1 << (Q24_SHIFT - 1)  # 8388608

Q14_SHIFT = 14
Q14_ONE = 1 << Q14_SHIFT  # 16384
Q14_HALF = 1 << (Q14_SHIFT - 1)  # 8192
Q14_MIN_W = -262144
Q14_MAX_W = 262143

KDA_BLOCK_SIZE = 256
KDA_DEFAULT_SHIFT = 1

KURAMOTO_R_MIN = 0.50
PITCH_GRID_ALPHA_MIN = 0.94
PITCH_GRID_ALPHA_MAX = 1.06
PITCH_GRID_COUNT = 25

DECODE_CHUNK_SAMPLES = 16384
FARROW_CHUNK_SAMPLES = 32768


# ---------------------------------------------------------------------------
# Pure-Integer Causal Sample Predictor & Decoder Primitives (ZERO FLOATS!)
# ---------------------------------------------------------------------------

def _clamp_bounds_for_depth(bit_depth: int) -> tuple[int, int]:
    if bit_depth == 16:
        return -32768, 32767
    if bit_depth == 24:
        return -8388608, 8388607
    return -2147483648, 2147483647


def _farrow4_transport_q24(
    ref_i32: np.ndarray,
    tau0_q24: int,
    alpha_q24: int,
    out_len: int,
    out: np.ndarray | None = None,
) -> np.ndarray:
    """
    Causal pure-integer Q24 4-tap cubic Lagrange/Farrow fractional-delay
    transport on int32 samples. Uses 100% pure int64/int32 arithmetic
    (zero floats, zero true-division).
    """
    if out_len < 0:
        raise ValueError("out_len must be non-negative")
    is_1d = ref_i32.ndim == 1
    if is_1d:
        n_ref = ref_i32.shape[0]
        out_shape = (out_len,)
    elif ref_i32.ndim == 2:
        n_ref = ref_i32.shape[0]
        out_shape = (out_len, ref_i32.shape[1])
    else:
        raise ValueError("ref_i32 must be 1D or 2D")

    if out is None:
        out = np.empty(out_shape, dtype=np.int32)
    elif out.shape != out_shape:
        raise ValueError(f"out shape {out.shape} != expected {out_shape}")

    if out_len == 0 or n_ref == 0:
        out.fill(0)
        return out

    frac_q14_start = (tau0_q24 & 0xFFFFFF) >> 10
    if alpha_q24 == 16777216 and frac_q14_start == 0:
        start = tau0_q24 >> 24
        end = start + out_len
        if start >= 0 and end <= n_ref:
            np.copyto(out, ref_i32[start:end])
            return out
        chunk_cp = 8192
        buf_n = chunk_cp if out_len >= chunk_cp else out_len
        base_idx = np.arange(buf_n, dtype=np.int64)
        idx_buf = np.empty(buf_n, dtype=np.int64)
        for s in range(0, out_len, chunk_cp):
            e = s + chunk_cp
            if e > out_len:
                e = out_len
            m = e - s
            ib = idx_buf[:m]
            np.add(base_idx[:m], start + s, out=ib)
            np.clip(ib, 0, n_ref - 1, out=ib)
            np.take(ref_i32, ib, axis=0, out=out[s:e])
        return out

    s_q14 = 16384
    s2_q14 = 32768
    den = 1572864  # 6 * (1 << 18)
    half_den = 786432
    one_q24 = 16777216
    half_q24 = 8388608
    chunk = 8192
    i32_min = -2147483648
    i32_max = 2147483647

    tau0 = int(tau0_q24)
    alpha = int(alpha_q24)

    buf_n = chunk if out_len >= chunk else out_len
    base_n = np.arange(buf_n, dtype=np.int64)
    u_buf = np.empty(buf_n, dtype=np.int64)
    idx_buf = np.empty(buf_n, dtype=np.int64)
    f_buf = np.empty(buf_n, dtype=np.int64)
    t0_buf = np.empty(buf_n, dtype=np.int64)
    t1_buf = np.empty(buf_n, dtype=np.int64)
    t2_buf = np.empty(buf_n, dtype=np.int64)
    w_m1_buf = np.empty(buf_n, dtype=np.int64)
    w_0_buf = np.empty(buf_n, dtype=np.int64)
    w_1_buf = np.empty(buf_n, dtype=np.int64)
    w_2_buf = np.empty(buf_n, dtype=np.int64)
    i_buf = np.empty(buf_n, dtype=np.int64)
    acc_shape = (buf_n,) if is_1d else (buf_n, ref_i32.shape[1])
    acc_buf = np.empty(acc_shape, dtype=np.int64)
    tap_i32 = np.empty(acc_shape, dtype=np.int32)
    tap_i64 = np.empty(acc_shape, dtype=np.int64)

    for s in range(0, out_len, chunk):
        e = s + chunk
        if e > out_len:
            e = out_len
        m = e - s
        u = u_buf[:m]
        idx = idx_buf[:m]
        f = f_buf[:m]
        fm_s = t0_buf[:m]
        fm_s2 = t1_buf[:m]
        fp_s = t2_buf[:m]
        w_m1 = w_m1_buf[:m]
        w_0 = w_0_buf[:m]
        w_1 = w_1_buf[:m]
        w_2 = w_2_buf[:m]
        ib = i_buf[:m]
        acc = acc_buf[:m]
        ti32 = tap_i32[:m]
        ti64 = tap_i64[:m]

        np.add(base_n[:m], s, out=u)
        np.multiply(u, alpha, out=u)
        np.add(u, tau0, out=u)
        np.right_shift(u, 24, out=idx)
        np.bitwise_and(u, 0xFFFFFF, out=f)
        np.right_shift(f, 10, out=f)

        np.subtract(f, s_q14, out=fm_s)
        np.subtract(f, s2_q14, out=fm_s2)
        np.add(f, s_q14, out=fp_s)

        np.multiply(f, fm_s, out=w_m1)
        np.multiply(w_m1, fm_s2, out=w_m1)
        np.add(w_m1, half_den, out=w_m1)
        np.floor_divide(w_m1, den, out=w_m1)
        np.negative(w_m1, out=w_m1)

        np.multiply(fp_s, -3, out=w_1)
        np.multiply(w_1, f, out=w_1)
        np.multiply(w_1, fm_s2, out=w_1)
        np.add(w_1, half_den, out=w_1)
        np.floor_divide(w_1, den, out=w_1)

        np.negative(fp_s, out=w_2)
        np.multiply(w_2, f, out=w_2)
        np.multiply(w_2, fm_s, out=w_2)
        np.add(w_2, half_den, out=w_2)
        np.floor_divide(w_2, den, out=w_2)
        np.negative(w_2, out=w_2)

        w_0.fill(one_q24)
        np.subtract(w_0, w_m1, out=w_0)
        np.subtract(w_0, w_1, out=w_0)
        np.subtract(w_0, w_2, out=w_0)

        wm1_v = w_m1 if is_1d else w_m1[:, None]
        w0_v = w_0 if is_1d else w_0[:, None]
        w1_v = w_1 if is_1d else w_1[:, None]
        w2_v = w_2 if is_1d else w_2[:, None]

        np.subtract(idx, 1, out=ib)
        np.clip(ib, 0, n_ref - 1, out=ib)
        np.take(ref_i32, ib, axis=0, out=ti32)
        np.copyto(ti64, ti32)
        np.multiply(ti64, wm1_v, out=acc)

        np.clip(idx, 0, n_ref - 1, out=ib)
        np.take(ref_i32, ib, axis=0, out=ti32)
        np.copyto(ti64, ti32)
        np.multiply(ti64, w0_v, out=ti64)
        np.add(acc, ti64, out=acc)

        np.add(idx, 1, out=ib)
        np.clip(ib, 0, n_ref - 1, out=ib)
        np.take(ref_i32, ib, axis=0, out=ti32)
        np.copyto(ti64, ti32)
        np.multiply(ti64, w1_v, out=ti64)
        np.add(acc, ti64, out=acc)

        np.add(idx, 2, out=ib)
        np.clip(ib, 0, n_ref - 1, out=ib)
        np.take(ref_i32, ib, axis=0, out=ti32)
        np.copyto(ti64, ti32)
        np.multiply(ti64, w2_v, out=ti64)
        np.add(acc, ti64, out=acc)

        np.add(acc, half_q24, out=acc)
        np.right_shift(acc, 24, out=acc)
        np.clip(acc, i32_min, i32_max, out=acc)
        np.copyto(out[s:e], acc, casting="unsafe")

    return out


def _predict_1deck_static_q14(
    u0: np.ndarray,
    submode: int,
    weights_q14: list[int],
    bit_depth: int,
    out: np.ndarray | None = None,
) -> np.ndarray:
    """Pure int64 static Q14 prediction for 1 deck (diag1, so2, or eq4)."""
    n_len, ch = u0.shape
    lo, hi = _clamp_bounds_for_depth(bit_depth)
    if out is None:
        out = np.empty((n_len, ch), dtype=np.int32)
    elif out.shape != (n_len, ch):
        raise ValueError(f"out shape {out.shape} != expected {(n_len, ch)}")
    if n_len == 0:
        return out
    chunk = 16384
    buf_n = chunk if n_len >= chunk else n_len

    if submode == SUB_1D_DIAG1:
        is_unity = True
        for c in range(ch):
            if weights_q14[c] != 16384:
                is_unity = False
        if is_unity:
            np.clip(u0, lo, hi, out=out)
            return out
        x_buf = np.empty(buf_n, dtype=np.int64)
        acc_buf = np.empty(buf_n, dtype=np.int64)
        for s in range(0, n_len, chunk):
            e = s + chunk
            if e > n_len:
                e = n_len
            m = e - s
            xb = x_buf[:m]
            acc = acc_buf[:m]
            for c in range(ch):
                w = int(weights_q14[c])
                np.copyto(xb, u0[s:e, c])
                np.multiply(xb, w, out=acc)
                np.add(acc, 8192, out=acc)
                np.right_shift(acc, 14, out=acc)
                np.clip(acc, lo, hi, out=acc)
                np.copyto(out[s:e, c], acc, casting="unsafe")
        return out

    if submode == SUB_1D_SO2:
        ul_buf = np.empty(buf_n, dtype=np.int64)
        ur_buf = np.empty(buf_n, dtype=np.int64)
        acc_buf = np.empty(buf_n, dtype=np.int64)
        tmp_buf = np.empty(buf_n, dtype=np.int64)
        for s in range(0, n_len, chunk):
            e = s + chunk
            if e > n_len:
                e = n_len
            m = e - s
            u_l = ul_buf[:m]
            u_r = ur_buf[:m]
            acc = acc_buf[:m]
            tmp = tmp_buf[:m]
            np.copyto(u_l, u0[s:e, 0])
            if ch > 1:
                np.copyto(u_r, u0[s:e, 1])
            else:
                np.copyto(u_r, u_l)
            for c in range(ch):
                w0 = int(weights_q14[c * 2])
                w1 = int(weights_q14[c * 2 + 1])
                np.multiply(u_l, w0, out=acc)
                np.multiply(u_r, w1, out=tmp)
                np.add(acc, tmp, out=acc)
                np.add(acc, 8192, out=acc)
                np.right_shift(acc, 14, out=acc)
                np.clip(acc, lo, hi, out=acc)
                np.copyto(out[s:e, c], acc, casting="unsafe")
        return out

    if submode == SUB_1D_EQ4:
        x0_buf = np.empty(buf_n, dtype=np.int64)
        x1_buf = np.empty(buf_n, dtype=np.int64)
        x2_buf = np.empty(buf_n, dtype=np.int64)
        x3_buf = np.empty(buf_n, dtype=np.int64)
        acc_buf = np.empty(buf_n, dtype=np.int64)
        tmp_buf = np.empty(buf_n, dtype=np.int64)
        for s in range(0, n_len, chunk):
            e = s + chunk
            if e > n_len:
                e = n_len
            m = e - s
            x0 = x0_buf[:m]
            x1 = x1_buf[:m]
            x2 = x2_buf[:m]
            x3 = x3_buf[:m]
            acc = acc_buf[:m]
            tmp = tmp_buf[:m]
            for c in range(ch):
                base = c * 4
                w0 = int(weights_q14[base])
                w1 = int(weights_q14[base + 1])
                w2 = int(weights_q14[base + 2])
                w3 = int(weights_q14[base + 3])
                np.copyto(x0, u0[s:e, c])
                if s >= 2:
                    np.copyto(x1, u0[s - 1 : e - 1, c])
                    np.copyto(x2, u0[s - 2 : e - 2, c])
                else:
                    x1.fill(0)
                    x2.fill(0)
                    if m > 1:
                        np.copyto(x1[1:], u0[s : e - 1, c])
                    if m > 2:
                        np.copyto(x2[2:], u0[s : e - 2, c])
                other_c = 1 - c if ch == 2 else 0
                np.copyto(x3, u0[s:e, other_c])
                np.multiply(x0, w0, out=acc)
                np.multiply(x1, w1, out=tmp)
                np.add(acc, tmp, out=acc)
                np.multiply(x2, w2, out=tmp)
                np.add(acc, tmp, out=acc)
                np.multiply(x3, w3, out=tmp)
                np.add(acc, tmp, out=acc)
                np.add(acc, 8192, out=acc)
                np.right_shift(acc, 14, out=acc)
                np.clip(acc, lo, hi, out=acc)
                np.copyto(out[s:e, c], acc, casting="unsafe")
        return out

    raise ValueError(f"Unknown 1-deck static submode {submode}")


def _predict_2deck_static_q14(
    u0: np.ndarray,
    u1: np.ndarray,
    submode: int,
    weights_q14: list[int],
    bit_depth: int,
    out: np.ndarray | None = None,
) -> np.ndarray:
    """Pure int64 static Q14 prediction for 2 simultaneous decks."""
    n_len, ch = u0.shape
    lo, hi = _clamp_bounds_for_depth(bit_depth)
    if out is None:
        out = np.empty((n_len, ch), dtype=np.int32)
    elif out.shape != (n_len, ch):
        raise ValueError(f"out shape {out.shape} != expected {(n_len, ch)}")
    if n_len == 0:
        return out
    chunk = 16384
    buf_n = chunk if n_len >= chunk else n_len

    if submode == SUB_2D_PER_CH:
        a_buf = np.empty(buf_n, dtype=np.int64)
        b_buf = np.empty(buf_n, dtype=np.int64)
        acc_buf = np.empty(buf_n, dtype=np.int64)
        tmp_buf = np.empty(buf_n, dtype=np.int64)
        for s in range(0, n_len, chunk):
            e = s + chunk
            if e > n_len:
                e = n_len
            m = e - s
            ab = a_buf[:m]
            bb = b_buf[:m]
            acc = acc_buf[:m]
            tmp = tmp_buf[:m]
            for c in range(ch):
                w0 = int(weights_q14[c * 2])
                w1 = int(weights_q14[c * 2 + 1])
                np.copyto(ab, u0[s:e, c])
                np.copyto(bb, u1[s:e, c])
                np.multiply(ab, w0, out=acc)
                np.multiply(bb, w1, out=tmp)
                np.add(acc, tmp, out=acc)
                np.add(acc, 8192, out=acc)
                np.right_shift(acc, 14, out=acc)
                np.clip(acc, lo, hi, out=acc)
                np.copyto(out[s:e, c], acc, casting="unsafe")
        return out

    if submode == SUB_2D_SO4:
        a0_buf = np.empty(buf_n, dtype=np.int64)
        a1_buf = np.empty(buf_n, dtype=np.int64)
        b0_buf = np.empty(buf_n, dtype=np.int64)
        b1_buf = np.empty(buf_n, dtype=np.int64)
        acc_buf = np.empty(buf_n, dtype=np.int64)
        tmp_buf = np.empty(buf_n, dtype=np.int64)
        for s in range(0, n_len, chunk):
            e = s + chunk
            if e > n_len:
                e = n_len
            m = e - s
            a0 = a0_buf[:m]
            a1 = a1_buf[:m]
            b0 = b0_buf[:m]
            b1 = b1_buf[:m]
            acc = acc_buf[:m]
            tmp = tmp_buf[:m]
            np.copyto(a0, u0[s:e, 0])
            if ch > 1:
                np.copyto(a1, u0[s:e, 1])
            else:
                np.copyto(a1, a0)
            np.copyto(b0, u1[s:e, 0])
            if ch > 1:
                np.copyto(b1, u1[s:e, 1])
            else:
                np.copyto(b1, b0)
            for c in range(ch):
                base = c * 4
                np.multiply(a0, int(weights_q14[base]), out=acc)
                np.multiply(a1, int(weights_q14[base + 1]), out=tmp)
                np.add(acc, tmp, out=acc)
                np.multiply(b0, int(weights_q14[base + 2]), out=tmp)
                np.add(acc, tmp, out=acc)
                np.multiply(b1, int(weights_q14[base + 3]), out=tmp)
                np.add(acc, tmp, out=acc)
                np.add(acc, 8192, out=acc)
                np.right_shift(acc, 14, out=acc)
                np.clip(acc, lo, hi, out=acc)
                np.copyto(out[s:e, c], acc, casting="unsafe")
        return out

    raise ValueError(f"Unknown 2-deck static submode {submode}")


def _kda_norm_params(bit_depth: int, block_len: int) -> tuple[int, int]:
    shift2 = (bit_depth - 16) * 2
    if shift2 < 0:
        shift2 = 0
    thresh = (256 << shift2) * block_len
    reg = (64 << shift2) * block_len
    return thresh, reg


def _kda_clamp_w(w: int) -> int:
    if w > Q14_MAX_W:
        return Q14_MAX_W
    if w < Q14_MIN_W:
        return Q14_MIN_W
    return w


def _kda_1deck_encode_pure_int(
    u0: np.ndarray,
    target_i32: np.ndarray,
    w_init_q14: list[int],
    kda_shift: int,
    kda_block: int,
    bit_depth: int,
) -> np.ndarray:
    """
    Causal pure-integer Q14 block-Kaczmarz (KDA+) 1-deck encoder.
    Bit-identical to _kda_1deck_decode_pure_int. Zero floats, zero ast.Div.
    """
    n_len, ch = target_i32.shape
    lo, hi = _clamp_bounds_for_depth(bit_depth)
    res = np.empty((n_len, ch), dtype=np.int32)
    b_sz = int(kda_block)
    nb = n_len // b_sz
    rem = n_len - nb * b_sz
    macro_blocks = 64

    for c in range(ch):
        w0 = int(w_init_q14[c])
        if nb > 0:
            thresh, reg = _kda_norm_params(bit_depth, b_sz)
            for mb_s in range(0, nb, macro_blocks):
                mb_e = mb_s + macro_blocks
                if mb_e > nb:
                    mb_e = nb
                m_cnt = mb_e - mb_s
                s_idx = mb_s * b_sz
                e_idx = mb_e * b_sz
                a_blk = u0[s_idx:e_idx, c].astype(np.int64).reshape(m_cnt, b_sz)
                x_blk = target_i32[s_idx:e_idx, c].astype(np.int64).reshape(m_cnt, b_sz)
                for b in range(m_cnt):
                    ab = a_blk[b]
                    xb = x_blk[b]
                    pred = (w0 * ab + 8192) >> 14
                    np.clip(pred, lo, hi, out=pred)
                    out_s = s_idx + b * b_sz
                    res[out_s : out_s + b_sz, c] = (xb - pred).astype(np.int32)

                    aa = int(np.dot(ab, ab))
                    if aa > thresh:
                        xa = int(np.dot(xb, ab))
                        den = aa + reg
                        half_den = den >> 1
                        num = ((xa << 14) - w0 * aa) >> kda_shift
                        dw = (num + half_den) // den if num >= 0 else -((-num + half_den) // den)
                        w0 = _kda_clamp_w(w0 + dw)
        if rem > 0:
            s = nb * b_sz
            pred_r = (w0 * u0[s:n_len, c].astype(np.int64) + 8192) >> 14
            np.clip(pred_r, lo, hi, out=pred_r)
            res[s:n_len, c] = (target_i32[s:n_len, c].astype(np.int64) - pred_r).astype(np.int32)

    return res


def _kda_1deck_decode_pure_int(
    u0: np.ndarray,
    res_arr: np.ndarray,
    w_init_q14: list[int],
    kda_shift: int,
    kda_block: int,
    bit_depth: int,
    out_i32: np.ndarray,
    scratch: tuple[np.ndarray, ...] | None = None,
) -> None:
    """
    Causal pure-integer Q14 block-Kaczmarz (KDA+) 1-deck decoder.
    Mutates w_init_q14 in place with final per-channel weights after full blocks.
    Bit-identical to _kda_1deck_encode_pure_int. Zero floats, zero ast.Div.
    """
    n_len, ch = out_i32.shape
    lo, hi = _clamp_bounds_for_depth(bit_depth)
    b_sz = int(kda_block)
    nb = n_len // b_sz
    rem = n_len - nb * b_sz
    macro_blocks = 64

    if nb > 0:
        if scratch is not None:
            a_buf, r_buf, prod_buf, sum_buf, pred_b, xt_b = scratch
        else:
            a_buf = np.empty((macro_blocks, b_sz), dtype=np.int64)
            r_buf = np.empty((macro_blocks, b_sz), dtype=np.int64)
            prod_buf = np.empty((macro_blocks, b_sz), dtype=np.int64)
            sum_buf = np.empty(macro_blocks, dtype=np.int64)
            pred_b = np.empty(b_sz, dtype=np.int64)
            xt_b = np.empty(b_sz, dtype=np.int64)
        thresh, reg = _kda_norm_params(bit_depth, b_sz)

    if rem > 0:
        rem_a = np.empty(rem, dtype=np.int64)
        rem_r = np.empty(rem, dtype=np.int64)

    for c in range(ch):
        w0 = int(w_init_q14[c])
        if nb > 0:
            for mb_s in range(0, nb, macro_blocks):
                mb_e = mb_s + macro_blocks
                if mb_e > nb:
                    mb_e = nb
                m_cnt = mb_e - mb_s
                s_idx = mb_s * b_sz
                e_idx = mb_e * b_sz
                a_blk = a_buf[:m_cnt]
                r_blk = r_buf[:m_cnt]
                np.copyto(a_blk, u0[s_idx:e_idx, c].reshape(m_cnt, b_sz))
                np.copyto(r_blk, res_arr[s_idx:e_idx, c].reshape(m_cnt, b_sz))
                np.multiply(a_blk, a_blk, out=prod_buf[:m_cnt])
                aa_arr = np.sum(prod_buf[:m_cnt], axis=1, out=sum_buf[:m_cnt]).tolist()
                for b in range(m_cnt):
                    ab = a_blk[b]
                    np.multiply(ab, w0, out=pred_b)
                    np.add(pred_b, 8192, out=pred_b)
                    np.right_shift(pred_b, 14, out=pred_b)
                    np.clip(pred_b, lo, hi, out=pred_b)
                    np.add(pred_b, r_blk[b], out=xt_b)
                    out_s = s_idx + b * b_sz
                    np.copyto(out_i32[out_s : out_s + b_sz, c], xt_b, casting="unsafe")

                    aa = aa_arr[b]
                    if aa > thresh:
                        xa = int(np.dot(xt_b, ab))
                        den = aa + reg
                        half_den = den >> 1
                        num = ((xa << 14) - w0 * aa) >> kda_shift
                        dw = (num + half_den) // den if num >= 0 else -((-num + half_den) // den)
                        w0 = _kda_clamp_w(w0 + dw)
        w_init_q14[c] = w0
        if rem > 0:
            s = nb * b_sz
            np.copyto(rem_a, u0[s:n_len, c])
            np.copyto(rem_r, res_arr[s:n_len, c])
            np.multiply(rem_a, w0, out=rem_a)
            np.add(rem_a, 8192, out=rem_a)
            np.right_shift(rem_a, 14, out=rem_a)
            np.clip(rem_a, lo, hi, out=rem_a)
            np.add(rem_a, rem_r, out=rem_a)
            np.copyto(out_i32[s:n_len, c], rem_a, casting="unsafe")


def _kda_2deck_encode_pure_int(
    u0: np.ndarray,
    u1: np.ndarray,
    target_i32: np.ndarray,
    w_init_q14: list[int],
    kda_shift: int,
    kda_block: int,
    bit_depth: int,
) -> np.ndarray:
    """
    Causal pure-integer Q14 block-Kaczmarz (KDA+) 2-deck moving-fader encoder.
    Bit-identical to _kda_2deck_decode_pure_int. Zero floats, zero ast.Div.
    """
    n_len, ch = target_i32.shape
    lo, hi = _clamp_bounds_for_depth(bit_depth)
    res = np.empty((n_len, ch), dtype=np.int32)
    b_sz = int(kda_block)
    nb = n_len // b_sz
    rem = n_len - nb * b_sz
    macro_blocks = 64

    for c in range(ch):
        w0 = int(w_init_q14[c * 2])
        w1 = int(w_init_q14[c * 2 + 1])
        if nb > 0:
            thresh, reg = _kda_norm_params(bit_depth, b_sz)
            for mb_s in range(0, nb, macro_blocks):
                mb_e = mb_s + macro_blocks
                if mb_e > nb:
                    mb_e = nb
                m_cnt = mb_e - mb_s
                s_idx = mb_s * b_sz
                e_idx = mb_e * b_sz
                a_blk = u0[s_idx:e_idx, c].astype(np.int64).reshape(m_cnt, b_sz)
                b_blk = u1[s_idx:e_idx, c].astype(np.int64).reshape(m_cnt, b_sz)
                x_blk = target_i32[s_idx:e_idx, c].astype(np.int64).reshape(m_cnt, b_sz)
                aa_arr = np.sum(a_blk * a_blk, axis=1).tolist()
                bb_arr = np.sum(b_blk * b_blk, axis=1).tolist()
                ab_arr = np.sum(a_blk * b_blk, axis=1).tolist()
                xa_arr = np.sum(x_blk * a_blk, axis=1).tolist()
                xb_arr = np.sum(x_blk * b_blk, axis=1).tolist()

                w0_list = [0] * m_cnt
                w1_list = [0] * m_cnt
                for b in range(m_cnt):
                    w0_list[b] = w0
                    w1_list[b] = w1
                    aa_b = aa_arr[b]
                    bb_b = bb_arr[b]
                    norm2 = aa_b + bb_b
                    if norm2 > thresh:
                        ab_b = ab_arr[b]
                        den = norm2 + reg
                        half_den = den >> 1
                        num0 = ((xa_arr[b] << 14) - w0 * aa_b - w1 * ab_b) >> kda_shift
                        num1 = ((xb_arr[b] << 14) - w0 * ab_b - w1 * bb_b) >> kda_shift
                        dw0 = (num0 + half_den) // den if num0 >= 0 else -((-num0 + half_den) // den)
                        dw1 = (num1 + half_den) // den if num1 >= 0 else -((-num1 + half_den) // den)
                        w0 = _kda_clamp_w(w0 + dw0)
                        w1 = _kda_clamp_w(w1 + dw1)

                w0_col = np.asarray(w0_list, dtype=np.int64)[:, None]
                w1_col = np.asarray(w1_list, dtype=np.int64)[:, None]
                pred = (w0_col * a_blk + w1_col * b_blk + 8192) >> 14
                np.clip(pred, lo, hi, out=pred)
                res[s_idx:e_idx, c] = (x_blk - pred).reshape(-1).astype(np.int32)

        if rem > 0:
            s = nb * b_sz
            pred_r = (
                w0 * u0[s:n_len, c].astype(np.int64)
                + w1 * u1[s:n_len, c].astype(np.int64)
                + 8192
            ) >> 14
            np.clip(pred_r, lo, hi, out=pred_r)
            res[s:n_len, c] = (target_i32[s:n_len, c].astype(np.int64) - pred_r).astype(np.int32)

    return res


def _kda_2deck_decode_pure_int(
    u0: np.ndarray,
    u1: np.ndarray,
    res_arr: np.ndarray,
    w_init_q14: list[int],
    kda_shift: int,
    kda_block: int,
    bit_depth: int,
    out_i32: np.ndarray,
    scratch: tuple[np.ndarray, ...] | None = None,
) -> None:
    """
    Causal pure-integer Q14 block-Kaczmarz (KDA+) 2-deck moving-fader decoder.
    Mutates w_init_q14 in place with final per-channel weights after full blocks.
    Bit-identical to _kda_2deck_encode_pure_int. Zero floats, zero ast.Div.
    """
    n_len, ch = out_i32.shape
    lo, hi = _clamp_bounds_for_depth(bit_depth)
    b_sz = int(kda_block)
    nb = n_len // b_sz
    rem = n_len - nb * b_sz
    macro_blocks = 64

    if nb > 0:
        if scratch is not None:
            a_buf, b_buf, r_buf, prod_buf, sum_buf, pred_b, tmp_b, xt_b = scratch
        else:
            a_buf = np.empty((macro_blocks, b_sz), dtype=np.int64)
            b_buf = np.empty((macro_blocks, b_sz), dtype=np.int64)
            r_buf = np.empty((macro_blocks, b_sz), dtype=np.int64)
            prod_buf = np.empty((macro_blocks, b_sz), dtype=np.int64)
            sum_buf = np.empty(macro_blocks, dtype=np.int64)
            pred_b = np.empty(b_sz, dtype=np.int64)
            tmp_b = np.empty(b_sz, dtype=np.int64)
            xt_b = np.empty(b_sz, dtype=np.int64)
        thresh, reg = _kda_norm_params(bit_depth, b_sz)

    if rem > 0:
        rem_a = np.empty(rem, dtype=np.int64)
        rem_b = np.empty(rem, dtype=np.int64)
        rem_r = np.empty(rem, dtype=np.int64)

    for c in range(ch):
        w0 = int(w_init_q14[c * 2])
        w1 = int(w_init_q14[c * 2 + 1])
        if nb > 0:
            for mb_s in range(0, nb, macro_blocks):
                mb_e = mb_s + macro_blocks
                if mb_e > nb:
                    mb_e = nb
                m_cnt = mb_e - mb_s
                s_idx = mb_s * b_sz
                e_idx = mb_e * b_sz
                a_blk = a_buf[:m_cnt]
                b_blk = b_buf[:m_cnt]
                r_blk = r_buf[:m_cnt]
                np.copyto(a_blk, u0[s_idx:e_idx, c].reshape(m_cnt, b_sz))
                np.copyto(b_blk, u1[s_idx:e_idx, c].reshape(m_cnt, b_sz))
                np.copyto(r_blk, res_arr[s_idx:e_idx, c].reshape(m_cnt, b_sz))
                np.multiply(a_blk, a_blk, out=prod_buf[:m_cnt])
                aa_arr = np.sum(prod_buf[:m_cnt], axis=1, out=sum_buf[:m_cnt]).tolist()
                np.multiply(b_blk, b_blk, out=prod_buf[:m_cnt])
                bb_arr = np.sum(prod_buf[:m_cnt], axis=1, out=sum_buf[:m_cnt]).tolist()
                np.multiply(a_blk, b_blk, out=prod_buf[:m_cnt])
                ab_arr = np.sum(prod_buf[:m_cnt], axis=1, out=sum_buf[:m_cnt]).tolist()

                for b in range(m_cnt):
                    ab = a_blk[b]
                    bb = b_blk[b]
                    np.multiply(ab, w0, out=pred_b)
                    np.multiply(bb, w1, out=tmp_b)
                    np.add(pred_b, tmp_b, out=pred_b)
                    np.add(pred_b, 8192, out=pred_b)
                    np.right_shift(pred_b, 14, out=pred_b)
                    np.clip(pred_b, lo, hi, out=pred_b)
                    np.add(pred_b, r_blk[b], out=xt_b)
                    out_s = s_idx + b * b_sz
                    np.copyto(out_i32[out_s : out_s + b_sz, c], xt_b, casting="unsafe")

                    aa_b = aa_arr[b]
                    bb_b = bb_arr[b]
                    norm2 = aa_b + bb_b
                    if norm2 > thresh:
                        ab_b = ab_arr[b]
                        xa_b = int(np.dot(xt_b, ab))
                        xb_b = int(np.dot(xt_b, bb))
                        den = norm2 + reg
                        half_den = den >> 1
                        num0 = ((xa_b << 14) - w0 * aa_b - w1 * ab_b) >> kda_shift
                        num1 = ((xb_b << 14) - w0 * ab_b - w1 * bb_b) >> kda_shift
                        dw0 = (num0 + half_den) // den if num0 >= 0 else -((-num0 + half_den) // den)
                        dw1 = (num1 + half_den) // den if num1 >= 0 else -((-num1 + half_den) // den)
                        w0 = _kda_clamp_w(w0 + dw0)
                        w1 = _kda_clamp_w(w1 + dw1)
        w_init_q14[c * 2] = w0
        w_init_q14[c * 2 + 1] = w1
        if rem > 0:
            s = nb * b_sz
            np.copyto(rem_a, u0[s:n_len, c])
            np.copyto(rem_b, u1[s:n_len, c])
            np.copyto(rem_r, res_arr[s:n_len, c])
            np.multiply(rem_a, w0, out=rem_a)
            np.multiply(rem_b, w1, out=rem_b)
            np.add(rem_a, rem_b, out=rem_a)
            np.add(rem_a, 8192, out=rem_a)
            np.right_shift(rem_a, 14, out=rem_a)
            np.clip(rem_a, lo, hi, out=rem_a)
            np.add(rem_a, rem_r, out=rem_a)
            np.copyto(out_i32[s:n_len, c], rem_a, casting="unsafe")


# ---------------------------------------------------------------------------
# Pure-Integer Residual Packing / Unpacking
# ---------------------------------------------------------------------------

def _encode_planar_zigzag(arr_2d: np.ndarray) -> bytes:
    flat = np.ascontiguousarray(arr_2d.T).reshape(-1).astype(np.int64)
    zz = np.where(flat >= 0, flat << 1, ((-flat) << 1) - 1)
    max_zz = int(np.max(zz))
    if max_zz <= 0xFF:
        return b"\x01" + zz.astype(np.uint8).tobytes()
    if max_zz <= 0xFFFF:
        return b"\x02" + zz.astype("<u2").tobytes()
    if max_zz <= 0xFFFFFFFF:
        return b"\x04" + zz.astype("<u4").tobytes()
    return b"\x08" + zz.astype("<u8").tobytes()


def _pack_residuals_fast_eval(res_i32: np.ndarray) -> tuple[int, bytes | None, bytes | None]:
    """
    Fast candidate ranking probe using zigzag + zlib(level=1) (zero LZMA calls).
    Returns (estimated_packed_len, raw_bytes, d_raw_bytes).
    """
    n_len, _ch = res_i32.shape
    if n_len == 0:
        return 0, None, None

    res_min = int(np.min(res_i32))
    res_max = int(np.max(res_i32))
    if res_min == 0 and res_max == 0:
        return 0, None, None

    raw_bytes = _encode_planar_zigzag(res_i32)
    best_len = len(raw_bytes)
    z1 = len(zlib.compress(raw_bytes, level=1))
    if z1 < best_len:
        best_len = z1

    d_raw: bytes | None = None
    if n_len >= 4:
        r64 = res_i32.astype(np.int64)
        d1 = np.empty_like(r64)
        d1[0] = r64[0]
        d1[1:] = r64[1:] - r64[:-1]
        d_raw = _encode_planar_zigzag(d1)
        dz1 = len(zlib.compress(d_raw, level=1))
        if dz1 < best_len:
            best_len = dz1

    return best_len, raw_bytes, d_raw


def _pack_residuals_best(
    res_i32: np.ndarray,
    sr: int,
    bit_depth: int,
    pre_raw: bytes | None = None,
    pre_d_raw: bytes | None = None,
) -> tuple[int, bytes]:
    """
    Pack (N, ch) int32 residuals using the smallest of:
      - RES_PACK_ZERO (all zeros -> 0 B)
      - RES_PACK_RAW / ZLIB / LZMA over planar zigzagged integers
      - RES_PACK_DELTA1_ZLIB / DELTA1_LZMA over order-1 time-differenced residuals
    """
    n_len, _ch = res_i32.shape
    if n_len == 0:
        return RES_PACK_ZERO, b""

    if pre_raw is None:
        res_min = int(np.min(res_i32))
        res_max = int(np.max(res_i32))
        if res_min == 0 and res_max == 0:
            return RES_PACK_ZERO, b""
        raw_bytes = _encode_planar_zigzag(res_i32)
    else:
        raw_bytes = pre_raw

    best_codec = RES_PACK_RAW
    best_blob = raw_bytes

    zb = zlib.compress(raw_bytes, level=6)
    if len(zb) < len(best_blob):
        best_codec = RES_PACK_ZLIB
        best_blob = zb

    if len(raw_bytes) <= 800_000:
        lb = lzma.compress(
            raw_bytes,
            format=lzma.FORMAT_XZ,
            filters=[{"id": lzma.FILTER_LZMA2, "preset": 3, "dict_size": 256 * 1024}],
        )
        if len(lb) < len(best_blob):
            best_codec = RES_PACK_LZMA
            best_blob = lb

    # Order-1 temporal difference often decorrelates smooth Q14 gain / Lagrange error
    if n_len >= 4:
        if pre_d_raw is None:
            r64 = res_i32.astype(np.int64)
            d1 = np.empty_like(r64)
            d1[0] = r64[0]
            d1[1:] = r64[1:] - r64[:-1]
            d_raw = _encode_planar_zigzag(d1)
        else:
            d_raw = pre_d_raw
        dz = zlib.compress(d_raw, level=6)
        if len(dz) < len(best_blob):
            best_codec = RES_PACK_DELTA1_ZLIB
            best_blob = dz
        if len(d_raw) <= 800_000:
            dl = lzma.compress(
                d_raw,
                format=lzma.FORMAT_XZ,
                filters=[{"id": lzma.FILTER_LZMA2, "preset": 3, "dict_size": 256 * 1024}],
            )
            if len(dl) < len(best_blob):
                best_codec = RES_PACK_DELTA1_LZMA
                best_blob = dl

    return best_codec, best_blob


def _unpack_zigzag_into_i32_pure_int(
    raw: bytes,
    n_samples: int,
    ch: int,
    is_delta1: bool,
    out_i32: np.ndarray,
) -> None:
    """
    Pure-integer chunked zigzag (+ optional Delta-1) unpacker writing directly
    into preallocated out_i32 (n_samples, ch) so peak temp RAM stays < 1.5 MiB.
    Zero floats, zero ast.Div.
    """
    if len(raw) < 1:
        raise ValueError("Empty unpacked residual stream")
    tag = raw[0]
    payload = memoryview(raw)[1:]
    total_vals = n_samples * ch

    if tag == 1:
        if len(payload) != total_vals:
            raise ValueError("Residual u8 length mismatch")
        dt = np.uint8
    elif tag == 2:
        if len(payload) != total_vals * 2:
            raise ValueError("Residual u16 length mismatch")
        dt = np.dtype("<u2")
    elif tag == 4:
        if len(payload) != total_vals * 4:
            raise ValueError("Residual u32 length mismatch")
        dt = np.dtype("<u4")
    elif tag == 8:
        if len(payload) != total_vals * 8:
            raise ValueError("Residual u64 length mismatch")
        dt = np.dtype("<u8")
    else:
        raise ValueError(f"Unknown residual width tag {tag}")

    flat_view = np.frombuffer(payload, dtype=dt)
    chunk = 16384
    buf_n = chunk if n_samples >= chunk else n_samples
    if buf_n == 0:
        return
    zz_buf = np.empty(buf_n, dtype=np.int64)
    neg_buf = np.empty(buf_n, dtype=np.int64)
    for c in range(ch):
        c_off = c * n_samples
        prev = 0
        for s in range(0, n_samples, chunk):
            e = s + chunk
            if e > n_samples:
                e = n_samples
            m = e - s
            zz = zz_buf[:m]
            neg = neg_buf[:m]
            np.copyto(zz, flat_view[c_off + s : c_off + e], casting="unsafe")
            # In-place zigzag decode: (zz >> 1) ^ -(zz & 1)
            np.bitwise_and(zz, 1, out=neg)
            np.negative(neg, out=neg)
            np.right_shift(zz, 1, out=zz)
            np.bitwise_xor(zz, neg, out=zz)
            if is_delta1:
                np.cumsum(zz, dtype=np.int64, out=zz)
                np.add(zz, prev, out=zz)
                prev = int(zz[-1])
            np.copyto(out_i32[s:e, c], zz, casting="unsafe")


def _unpack_zigzag_stream_pure_int(
    blob: bytes,
    is_zlib: bool,
    n_samples: int,
    ch: int,
    is_delta1: bool,
    out_i32: np.ndarray,
) -> None:
    """
    Streaming pure-integer chunked zigzag (+ optional Delta-1) unpacker for
    zlib/lzma compressed residuals. Avoids allocating the full uncompressed
    residual buffer in RAM. Zero floats, zero ast.Div.
    """
    if is_zlib:
        dec = zlib.decompressobj()
        tail = blob
        tag_buf = bytearray()
        while len(tag_buf) < 1:
            part = dec.decompress(tail, 1 - len(tag_buf))
            tail = dec.unconsumed_tail
            if part:
                tag_buf.extend(part)
            elif len(tail) == 0 or dec.eof:
                raise ValueError("Empty unpacked residual stream")
        tag = tag_buf[0]
    else:
        dec = lzma.LZMADecompressor()
        tag_buf = bytearray(dec.decompress(blob, max_length=1))
        while len(tag_buf) < 1:
            if dec.eof or dec.needs_input:
                raise ValueError("Empty unpacked residual stream")
            part = dec.decompress(b"", max_length=1 - len(tag_buf))
            if part:
                tag_buf.extend(part)
            elif dec.eof or dec.needs_input:
                raise ValueError("Empty unpacked residual stream")
        tag = tag_buf[0]

    if tag == 1:
        dt = np.uint8
        width = 1
    elif tag == 2:
        dt = np.dtype("<u2")
        width = 2
    elif tag == 4:
        dt = np.dtype("<u4")
        width = 4
    elif tag == 8:
        dt = np.dtype("<u8")
        width = 8
    else:
        raise ValueError(f"Unknown residual width tag {tag}")

    chunk = 16384
    buf_n = chunk if n_samples >= chunk else n_samples
    if buf_n > 0:
        zz_buf = np.empty(buf_n, dtype=np.int64)
        neg_buf = np.empty(buf_n, dtype=np.int64)
        for c in range(ch):
            prev = 0
            for s in range(0, n_samples, chunk):
                e = s + chunk
                if e > n_samples:
                    e = n_samples
                m = e - s
                need_bytes = m * width
                if is_zlib:
                    part = dec.decompress(tail, need_bytes)
                    tail = dec.unconsumed_tail
                else:
                    part = dec.decompress(b"", need_bytes)
                if len(part) == need_bytes:
                    raw_chunk: bytes | bytearray = part
                else:
                    buf = bytearray(part)
                    while len(buf) < need_bytes:
                        rem_b = need_bytes - len(buf)
                        if is_zlib:
                            if len(tail) == 0:
                                raise ValueError("Residual length mismatch (truncated zlib stream)")
                            more = dec.decompress(tail, rem_b)
                            tail = dec.unconsumed_tail
                        else:
                            if dec.eof or dec.needs_input:
                                raise ValueError("Residual length mismatch (truncated lzma stream)")
                            more = dec.decompress(b"", rem_b)
                        if not more:
                            raise ValueError("Residual length mismatch (truncated compressed stream)")
                        buf.extend(more)
                    raw_chunk = buf
                view = np.frombuffer(raw_chunk, dtype=dt)
                zz = zz_buf[:m]
                neg = neg_buf[:m]
                np.copyto(zz, view, casting="unsafe")
                np.bitwise_and(zz, 1, out=neg)
                np.negative(neg, out=neg)
                np.right_shift(zz, 1, out=zz)
                np.bitwise_xor(zz, neg, out=zz)
                if is_delta1:
                    np.cumsum(zz, dtype=np.int64, out=zz)
                    np.add(zz, prev, out=zz)
                    prev = int(zz[-1])
                np.copyto(out_i32[s:e, c], zz, casting="unsafe")

    if is_zlib:
        extra = dec.decompress(tail) + dec.flush()
        if len(extra) != 0 or not dec.eof:
            raise ValueError("Residual stream length mismatch (trailing zlib data)")
    else:
        if not dec.eof:
            extra = dec.decompress(b"", max_length=1)
            if len(extra) != 0 or not dec.eof:
                raise ValueError("Residual stream length mismatch (trailing lzma data)")


def _unpack_residuals_into_pure_int(
    codec: int,
    blob: bytes,
    n_samples: int,
    ch: int,
    out_i32: np.ndarray,
) -> None:
    """
    Pure-integer residual unpacker writing directly into out_i32 (n_samples, ch).
    Zero floats, zero ast.Div.
    """
    if codec == RES_PACK_ZERO:
        out_i32.fill(0)
        return
    if codec == RES_PACK_RAW:
        _unpack_zigzag_into_i32_pure_int(blob, n_samples, ch, False, out_i32)
        return
    if codec == RES_PACK_ZLIB:
        _unpack_zigzag_stream_pure_int(blob, True, n_samples, ch, False, out_i32)
        return
    if codec == RES_PACK_LZMA:
        _unpack_zigzag_stream_pure_int(blob, False, n_samples, ch, False, out_i32)
        return
    if codec == RES_PACK_DELTA1_ZLIB:
        _unpack_zigzag_stream_pure_int(blob, True, n_samples, ch, True, out_i32)
        return
    if codec == RES_PACK_DELTA1_LZMA:
        _unpack_zigzag_stream_pure_int(blob, False, n_samples, ch, True, out_i32)
        return

    raise ValueError(f"Unknown residual codec {codec}")


# ---------------------------------------------------------------------------
# Pure-Integer Deck Slicing & Segment Decoder (<= 4 MiB RAM, ZERO FLOATS!)
# ---------------------------------------------------------------------------

def _fetch_block_pure_int(
    block_id: str,
    bank: MerkleCatalogBank,
    cache: LruBlockCache | None,
    wire_counter: list[int],
) -> np.ndarray:
    if cache is not None:
        arr, _sr, _bd, fetched = cache.fetch(block_id, bank)
        wire_counter[0] += fetched
    else:
        arr, _sr, _bd = bank.get_block_pcm(block_id)
        wire_counter[0] += len(bank.get_block_blob(block_id))
    if arr.ndim == 1:
        arr = arr[:, None]
    return arr


def _load_deck_blocks_pure_int(
    block_ids: list[str],
    target_ch: int,
    bank: MerkleCatalogBank,
    cache: LruBlockCache | None,
    wire_counter: list[int],
) -> list[np.ndarray]:
    if len(block_ids) == 0:
        raise ValueError("Deck has zero block_ids")
    blocks: list[np.ndarray] = []
    for bid in block_ids:
        blk = _fetch_block_pure_int(bid, bank, cache, wire_counter)
        if blk.shape[1] == 1 and target_ch == 2:
            blk = np.column_stack([blk[:, 0], blk[:, 0]])
        blocks.append(blk)
    return blocks


def _extract_deck_chunk_farrow_pure_int(
    blocks: list[np.ndarray],
    tau0_q24: int,
    alpha_q24: int,
    seg_offset: int,
    chunk_len: int,
    target_ch: int,
    out_buf: np.ndarray | None = None,
    ref_scratch: np.ndarray | None = None,
) -> np.ndarray:
    """
    Pure-integer chunk extraction of one catalog deck (1..3 contiguous blocks)
    at segment sample offset seg_offset for chunk_len samples via Q24 Farrow.
    Uses 0-copy views and preallocated scratch buffers to avoid heap churn.
    """
    out_target = out_buf[:chunk_len] if out_buf is not None else None
    tau_chunk_q24 = int(tau0_q24) + int(seg_offset) * int(alpha_q24)
    u_start = tau_chunk_q24
    u_end = tau_chunk_q24 + (chunk_len - 1) * int(alpha_q24)
    idx_min = (u_start >> 24) - 1
    if idx_min < 0:
        idx_min = 0
    idx_max = (u_end >> 24) + 2

    if len(blocks) == 1:
        return _farrow4_transport_q24(
            blocks[0], tau_chunk_q24, alpha_q24, chunk_len, out=out_target
        )

    # Check if [idx_min, idx_max] fits completely inside a single block
    blk_offset = 0
    for blk in blocks:
        b_len = blk.shape[0]
        b_end = blk_offset + b_len
        if idx_min >= blk_offset and idx_max < b_end:
            return _farrow4_transport_q24(
                blk,
                tau_chunk_q24 - (blk_offset << 24),
                alpha_q24,
                chunk_len,
                out=out_target,
            )
        blk_offset = b_end

    # Straddling chunk: slice only the tiny boundary window (~chunk_len samples)
    need_len = idx_max - idx_min + 1
    if need_len < 1:
        need_len = 1
    if ref_scratch is not None and ref_scratch.shape[0] >= need_len:
        ref_slice = ref_scratch[:need_len]
        ref_slice.fill(0)
    else:
        ref_slice = np.zeros((need_len, target_ch), dtype=np.int32)
    blk_offset = 0
    write_pos = 0
    for blk in blocks:
        b_len = blk.shape[0]
        b_start = blk_offset
        b_end = blk_offset + b_len
        ov_s = idx_min if idx_min > b_start else b_start
        ov_e = (idx_max + 1) if (idx_max + 1) < b_end else b_end
        if ov_e > ov_s:
            src_s = ov_s - b_start
            src_e = ov_e - b_start
            dst_s = ov_s - idx_min
            dst_e = dst_s + (src_e - src_s)
            np.copyto(ref_slice[dst_s:dst_e], blk[src_s:src_e])
            write_pos = dst_e
        blk_offset = b_end

    if write_pos < need_len and write_pos > 0:
        ref_slice[write_pos:] = ref_slice[write_pos - 1]
    return _farrow4_transport_q24(
        ref_slice,
        tau_chunk_q24 - (idx_min << 24),
        alpha_q24,
        chunk_len,
        out=out_target,
    )


def _decode_segment_pure_int(
    seg_mv: memoryview,
    sr: int,
    ch: int,
    bit_depth: int,
    bank: MerkleCatalogBank,
    cache: LruBlockCache | None,
    wots_pub_commit: bytes,
    seg_idx: int,
) -> tuple[np.ndarray, dict[str, Any]]:
    """
    Pure-integer O(1) segment decoder. Enforces CRC32 + optional WOTS+
    provenance verification and zero cross-segment state carry.
    Chunked in-place decoding keeps working RAM <= 4 MiB.
    ZERO floats, ZERO ast.Div!
    """
    seg_len_bytes = len(seg_mv)
    if seg_len_bytes < 9:
        raise ValueError("Truncated PCAT0002 segment")

    body_mv = seg_mv[:-4]
    expected_crc = struct.unpack_from("<I", seg_mv, seg_len_bytes - 4)[0]
    actual_crc = zlib.crc32(body_mv) & 0xFFFFFFFF
    if actual_crc != expected_crc:
        raise ValueError(
            f"Segment {seg_idx} CRC32 mismatch: got {actual_crc:#010x}, expected {expected_crc:#010x}"
        )

    pos = 0
    seg_flags = body_mv[pos]
    pos += 1
    mode = seg_flags & 0x0F
    has_wots = (seg_flags & 0x10) != 0

    seg_len_samples = struct.unpack_from("<I", body_mv, pos)[0]
    pos += 4

    wire_counter = [0]
    refs: list[str] = []
    alpha_list: list[int] = []

    if mode == SEG_MODE_PWAV_PURE:
        if pos + 4 > len(body_mv):
            raise ValueError("Truncated pwav_pure segment length")
        pwav_len = struct.unpack_from("<I", body_mv, pos)[0]
        pos += 4
        if pos + pwav_len > len(body_mv):
            raise ValueError("Truncated pwav_pure payload")
        pwav_bytes = bytes(body_mv[pos : pos + pwav_len])
        pos += pwav_len
        out_i32, dec_sr, dec_bd = pwav2_decode_block(pwav_bytes)
        if dec_sr != sr or dec_bd != bit_depth:
            raise ValueError("PWAV2 header mismatch inside segment")
        if out_i32.ndim == 1:
            out_i32 = out_i32[:, None]
        if out_i32.shape != (seg_len_samples, ch):
            raise ValueError("PWAV2 sample shape mismatch inside segment")
    elif mode in (
        SEG_MODE_CAT_1DECK_STATIC,
        SEG_MODE_CAT_1DECK_KDA,
        SEG_MODE_CAT_2DECK_STATIC,
        SEG_MODE_CAT_2DECK_KDA,
    ):
        num_decks = body_mv[pos]
        pos += 1
        if num_decks < 1 or num_decks > 2:
            raise ValueError(f"Invalid num_decks {num_decks}")

        decks_meta: list[tuple[list[str], int, int]] = []
        for _d in range(num_decks):
            n_blks = body_mv[pos]
            pos += 1
            if n_blks < 1 or n_blks > 3:
                raise ValueError(f"Invalid block count {n_blks} in deck")
            bids: list[str] = []
            for _b in range(n_blks):
                if pos + 32 > len(body_mv):
                    raise ValueError("Truncated block_id in segment")
                bid = bytes(body_mv[pos : pos + 32]).hex()
                pos += 32
                bids.append(bid)
                if bid not in refs:
                    refs.append(bid)
            tau0_q24, alpha_q24 = struct.unpack_from("<qq", body_mv, pos)
            pos += 16
            decks_meta.append((bids, tau0_q24, alpha_q24))
            alpha_list.append(alpha_q24)

        if mode == SEG_MODE_CAT_1DECK_STATIC:
            submode = body_mv[pos]
            pos += 1
            n_w = ch if submode == SUB_1D_DIAG1 else (ch * 2 if submode == SUB_1D_SO2 else ch * 4)
            weights_q14 = list(struct.unpack_from(f"<{n_w}i", body_mv, pos))
            pos += 4 * n_w
        elif mode == SEG_MODE_CAT_1DECK_KDA:
            kda_shift = body_mv[pos]
            pos += 1
            kda_block = struct.unpack_from("<H", body_mv, pos)[0]
            pos += 2
            weights_q14 = list(struct.unpack_from(f"<{ch}i", body_mv, pos))
            pos += 4 * ch
        elif mode == SEG_MODE_CAT_2DECK_STATIC:
            submode = body_mv[pos]
            pos += 1
            n_w = ch * 2 if submode == SUB_2D_PER_CH else ch * 4
            weights_q14 = list(struct.unpack_from(f"<{n_w}i", body_mv, pos))
            pos += 4 * n_w
        else:
            kda_shift = body_mv[pos]
            pos += 1
            kda_block = struct.unpack_from("<H", body_mv, pos)[0]
            pos += 2
            n_w = ch * 2
            weights_q14 = list(struct.unpack_from(f"<{n_w}i", body_mv, pos))
            pos += 4 * n_w

        res_codec = body_mv[pos]
        pos += 1
        res_len = struct.unpack_from("<I", body_mv, pos)[0]
        pos += 4
        if pos + res_len > len(body_mv):
            raise ValueError("Truncated residual payload")
        res_blob = bytes(body_mv[pos : pos + res_len])
        pos += res_len

        # Unpack residuals directly into out_i32 to avoid holding separate res + out arrays
        out_i32 = np.empty((seg_len_samples, ch), dtype=np.int32)
        _unpack_residuals_into_pure_int(res_codec, res_blob, seg_len_samples, ch, out_i32)
        del res_blob

        chunk = 16384
        b0, tau0, alpha0 = decks_meta[0]
        blocks0 = _load_deck_blocks_pure_int(b0, ch, bank, cache, wire_counter)

        if mode == SEG_MODE_CAT_1DECK_STATIC:
            prev0 = np.zeros((2, ch), dtype=np.int32)
            u0_buf = np.empty((chunk, ch), dtype=np.int32)
            pred_buf = np.empty((chunk, ch), dtype=np.int32)
            ref_scratch0 = np.empty((chunk + 4096, ch), dtype=np.int32) if len(blocks0) > 1 else None
            if submode == SUB_1D_EQ4:
                u0_ext_buf = np.empty((chunk + 2, ch), dtype=np.int32)
                pred_ext_buf = np.empty((chunk + 2, ch), dtype=np.int32)
            for s in range(0, seg_len_samples, chunk):
                e = s + chunk
                if e > seg_len_samples:
                    e = seg_len_samples
                m = e - s
                u0_c = _extract_deck_chunk_farrow_pure_int(
                    blocks0, tau0, alpha0, s, m, ch, out_buf=u0_buf, ref_scratch=ref_scratch0
                )
                if submode == SUB_1D_EQ4 and s > 0:
                    np.copyto(u0_ext_buf[:2], prev0)
                    np.copyto(u0_ext_buf[2 : 2 + m], u0_c)
                    _predict_1deck_static_q14(
                        u0_ext_buf[: 2 + m],
                        submode,
                        weights_q14,
                        bit_depth,
                        out=pred_ext_buf[: 2 + m],
                    )
                    np.add(out_i32[s:e], pred_ext_buf[2 : 2 + m], out=out_i32[s:e])
                else:
                    _predict_1deck_static_q14(
                        u0_c, submode, weights_q14, bit_depth, out=pred_buf[:m]
                    )
                    np.add(out_i32[s:e], pred_buf[:m], out=out_i32[s:e])
                if m >= 2:
                    np.copyto(prev0, u0_c[-2:])
                elif m == 1:
                    np.copyto(prev0[0], prev0[1])
                    np.copyto(prev0[1], u0_c[0])
        elif mode == SEG_MODE_CAT_1DECK_KDA:
            # Align chunk size to integer multiple of kda_block
            k_chunk = kda_block * 64
            w_cur = list(weights_q14)
            u0_buf = np.empty((k_chunk, ch), dtype=np.int32)
            ref_scratch0 = np.empty((k_chunk + 4096, ch), dtype=np.int32) if len(blocks0) > 1 else None
            kda_scratch1 = (
                np.empty((64, kda_block), dtype=np.int64),
                np.empty((64, kda_block), dtype=np.int64),
                np.empty((64, kda_block), dtype=np.int64),
                np.empty(64, dtype=np.int64),
                np.empty(kda_block, dtype=np.int64),
                np.empty(kda_block, dtype=np.int64),
            )
            for s in range(0, seg_len_samples, k_chunk):
                e = s + k_chunk
                if e > seg_len_samples:
                    e = seg_len_samples
                m = e - s
                u0_c = _extract_deck_chunk_farrow_pure_int(
                    blocks0, tau0, alpha0, s, m, ch, out_buf=u0_buf, ref_scratch=ref_scratch0
                )
                _kda_1deck_decode_pure_int(
                    u0_c,
                    out_i32[s:e],
                    w_cur,
                    kda_shift,
                    kda_block,
                    bit_depth,
                    out_i32[s:e],
                    scratch=kda_scratch1,
                )
        elif mode == SEG_MODE_CAT_2DECK_STATIC:
            b1, tau1, alpha1 = decks_meta[1]
            blocks1 = _load_deck_blocks_pure_int(b1, ch, bank, cache, wire_counter)
            u0_buf = np.empty((chunk, ch), dtype=np.int32)
            u1_buf = np.empty((chunk, ch), dtype=np.int32)
            pred_buf = np.empty((chunk, ch), dtype=np.int32)
            ref_scratch0 = np.empty((chunk + 4096, ch), dtype=np.int32) if len(blocks0) > 1 else None
            ref_scratch1 = np.empty((chunk + 4096, ch), dtype=np.int32) if len(blocks1) > 1 else None
            for s in range(0, seg_len_samples, chunk):
                e = s + chunk
                if e > seg_len_samples:
                    e = seg_len_samples
                m = e - s
                u0_c = _extract_deck_chunk_farrow_pure_int(
                    blocks0, tau0, alpha0, s, m, ch, out_buf=u0_buf, ref_scratch=ref_scratch0
                )
                u1_c = _extract_deck_chunk_farrow_pure_int(
                    blocks1, tau1, alpha1, s, m, ch, out_buf=u1_buf, ref_scratch=ref_scratch1
                )
                _predict_2deck_static_q14(
                    u0_c, u1_c, submode, weights_q14, bit_depth, out=pred_buf[:m]
                )
                np.add(out_i32[s:e], pred_buf[:m], out=out_i32[s:e])
        else:
            b1, tau1, alpha1 = decks_meta[1]
            blocks1 = _load_deck_blocks_pure_int(b1, ch, bank, cache, wire_counter)
            k_chunk = kda_block * 64
            w_cur = list(weights_q14)
            u0_buf = np.empty((k_chunk, ch), dtype=np.int32)
            u1_buf = np.empty((k_chunk, ch), dtype=np.int32)
            ref_scratch0 = np.empty((k_chunk + 4096, ch), dtype=np.int32) if len(blocks0) > 1 else None
            ref_scratch1 = np.empty((k_chunk + 4096, ch), dtype=np.int32) if len(blocks1) > 1 else None
            kda_scratch2 = (
                np.empty((64, kda_block), dtype=np.int64),
                np.empty((64, kda_block), dtype=np.int64),
                np.empty((64, kda_block), dtype=np.int64),
                np.empty((64, kda_block), dtype=np.int64),
                np.empty(64, dtype=np.int64),
                np.empty(kda_block, dtype=np.int64),
                np.empty(kda_block, dtype=np.int64),
                np.empty(kda_block, dtype=np.int64),
            )
            for s in range(0, seg_len_samples, k_chunk):
                e = s + k_chunk
                if e > seg_len_samples:
                    e = seg_len_samples
                m = e - s
                u0_c = _extract_deck_chunk_farrow_pure_int(
                    blocks0, tau0, alpha0, s, m, ch, out_buf=u0_buf, ref_scratch=ref_scratch0
                )
                u1_c = _extract_deck_chunk_farrow_pure_int(
                    blocks1, tau1, alpha1, s, m, ch, out_buf=u1_buf, ref_scratch=ref_scratch1
                )
                _kda_2deck_decode_pure_int(
                    u0_c,
                    u1_c,
                    out_i32[s:e],
                    w_cur,
                    kda_shift,
                    kda_block,
                    bit_depth,
                    out_i32[s:e],
                    scratch=kda_scratch2,
                )
    else:
        raise ValueError(f"Unknown segment mode {mode}")

    wots_verified: bool | None = None
    if has_wots:
        if pos + 2 > len(body_mv):
            raise ValueError("Truncated WOTS+ tag length")
        tag_len = struct.unpack_from("<H", body_mv, pos)[0]
        pos += 2
        if pos + tag_len > len(body_mv):
            raise ValueError("Truncated WOTS+ tag")
        wots_tag = bytes(body_mv[pos : pos + tag_len])
        pos += tag_len
        if len(wots_pub_commit) == 0:
            raise ValueError("Segment carries WOTS+ tag but stream header has no wots_pub_commit")
        if out_i32.flags["C_CONTIGUOUS"] and out_i32.dtype == np.dtype("<i4"):
            seg_sha = hashlib.sha256(memoryview(out_i32)).digest()
        else:
            seg_sha = hashlib.sha256(memoryview(np.ascontiguousarray(out_i32, dtype="<i4"))).digest()
        if not wots_verify_segment(wots_pub_commit, seg_idx, seg_sha, wots_tag):
            raise ValueError(f"Segment {seg_idx} WOTS+ provenance verification failed")
        wots_verified = True

    if pos != len(body_mv):
        raise ValueError(f"Segment {seg_idx} trailing bytes ({pos} != {len(body_mv)})")

    meta: dict[str, Any] = {
        "mode": SEG_MODE_NAMES[mode],
        "seg_bytes": seg_len_bytes,
        "wire_block_bytes": wire_counter[0],
        "refs": refs,
        "alpha_q24": alpha_list[0] if alpha_list else 16777216,
        "alphas_q24": alpha_list,
        "wots_verified": wots_verified,
    }
    return out_i32, meta


def _perf_elapsed_ms(t0_ns: int, t1_ns: int) -> float:
    return (t1_ns - t0_ns) / 1e6


# ---------------------------------------------------------------------------
# O(1) Seekable Reader
# ---------------------------------------------------------------------------

class Pcat2StreamReader:
    """
    O(1) seekable PCAT0002 stream reader.
    Parses only the 64-byte header + 16 B/seg seek table + header CRC32 on
    construction with zero full-stream copies or audio decoding.
    """

    def __init__(self, blob: bytes) -> None:
        mv = memoryview(blob)
        if len(mv) < PCAT2_FIXED_HEADER_SIZE + 6:
            raise ValueError("PCAT0002 blob too short")

        magic, sr, ch, bit_depth, total_samples, block_samples, num_segments, root_bytes = (
            struct.unpack_from(PCAT2_FIXED_HEADER_FMT, mv, 0)
        )
        if magic != PCAT2_MAGIC:
            raise ValueError(f"Invalid PCAT0002 magic: {magic!r}")
        if bit_depth not in (16, 24):
            raise ValueError(f"Unsupported bit_depth {bit_depth}")
        if ch < 1 or ch > 2:
            raise ValueError(f"Unsupported channels {ch}")

        seek_start = PCAT2_FIXED_HEADER_SIZE
        seek_bytes = num_segments * PCAT2_SEEK_ENTRY_SIZE
        tail_start = seek_start + seek_bytes
        if tail_start + 6 > len(mv):
            raise ValueError("PCAT0002 seek table truncated")

        seek_table: list[tuple[int, int, int]] = []
        for idx in range(num_segments):
            off, length, flags = struct.unpack_from(
                PCAT2_SEEK_ENTRY_FMT, mv, seek_start + idx * PCAT2_SEEK_ENTRY_SIZE
            )
            seek_table.append((off, length, flags))

        wots_pub_len = struct.unpack_from("<H", mv, tail_start)[0]
        pub_start = tail_start + 2
        crc_pos = pub_start + wots_pub_len
        if crc_pos + 4 > len(mv):
            raise ValueError("PCAT0002 header provenance tail truncated")

        wots_pub_commit = bytes(mv[pub_start:crc_pos])
        expected_hdr_crc = struct.unpack_from("<I", mv, crc_pos)[0]
        actual_hdr_crc = zlib.crc32(mv[:crc_pos]) & 0xFFFFFFFF
        if actual_hdr_crc != expected_hdr_crc:
            raise ValueError("PCAT0002 header CRC32 mismatch")

        self._mv = mv
        self.sr = int(sr)
        self.ch = int(ch)
        self.bit_depth = int(bit_depth)
        self.total_samples = int(total_samples)
        self.block_samples = int(block_samples)
        self.num_segments = int(num_segments)
        self.mcat_merkle_root = root_bytes.hex()
        self.wots_pub_commit = wots_pub_commit
        self.seek_table = seek_table
        self.header_bytes = crc_pos + 4

    def seek_segment(
        self,
        seg_idx: int,
        bank: MerkleCatalogBank,
        cache: LruBlockCache | None = None,
    ) -> tuple[np.ndarray, dict[str, Any]]:
        """Decode ONLY segment seg_idx in O(1) with zero cross-segment carry."""
        if seg_idx < 0 or seg_idx >= self.num_segments:
            raise IndexError(f"seg_idx {seg_idx} out of range [0, {self.num_segments})")
        if bank.merkle_root() != self.mcat_merkle_root:
            raise ValueError("Bank Merkle root does not match PCAT0002 stream header")

        t0_ns = time.perf_counter_ns()
        off, length, _flags = self.seek_table[seg_idx]
        if off < self.header_bytes or off + length > len(self._mv):
            raise ValueError(f"Invalid seek table bounds for segment {seg_idx}")
        seg_mv = self._mv[off : off + length]

        seg_i32, meta = _decode_segment_pure_int(
            seg_mv,
            self.sr,
            self.ch,
            self.bit_depth,
            bank,
            cache,
            self.wots_pub_commit,
            seg_idx,
        )
        t1_ns = time.perf_counter_ns()
        meta["decode_ms"] = _perf_elapsed_ms(t0_ns, t1_ns)
        return seg_i32, meta

    def decode_full(
        self,
        bank: MerkleCatalogBank,
        cache: LruBlockCache | None = None,
    ) -> np.ndarray:
        """Decode all segments into exact (total_samples, ch) int32 PCM."""
        out = np.empty((self.total_samples, self.ch), dtype=np.int32)
        pos = 0
        for seg_idx in range(self.num_segments):
            seg_i32, _meta = self.seek_segment(seg_idx, bank, cache)
            n_seg = seg_i32.shape[0]
            out[pos : pos + n_seg] = seg_i32
            pos += n_seg
        if pos != self.total_samples:
            raise ValueError(f"Decoded sample count {pos} != total_samples {self.total_samples}")
        return out


# ---------------------------------------------------------------------------
# Encoder-Side Search & Optimization (Vectorized Madelung + Multi-Anchor Pitch)
# ---------------------------------------------------------------------------

def _next_fft_len(n: int) -> int:
    try:
        from scipy.fft import next_fast_len  # type: ignore

        return int(next_fast_len(n))
    except Exception:
        return 1 << n.bit_length()


def _fft_xcorr_valid(haystack: np.ndarray, needle: np.ndarray) -> np.ndarray:
    """Fast 1D valid cross-correlation sum_k haystack[t+k] * needle[k]."""
    nh = len(haystack)
    nn = len(needle)
    if nh < nn or nn == 0:
        return np.zeros(0, dtype=np.float64)
    n_fft = _next_fft_len(nh + nn - 1)
    fh = np.fft.rfft(haystack, n=n_fft)
    fn = np.fft.rfft(needle[::-1], n=n_fft)
    conv = np.fft.irfft(fh * fn, n=n_fft)
    return conv[nn - 1 : nh]


def _compute_madelung_env(pcm_i32: np.ndarray, hop: int) -> np.ndarray:
    """Compute 10ms Madelung RMS envelope sqrt(mean(sum_ch x^2))."""
    n = pcm_i32.shape[0]
    nb = n // hop
    if nb == 0:
        f = pcm_i32.astype(np.float64)
        return np.array([math.sqrt(float(np.mean(np.sum(f * f, axis=1))))], dtype=np.float64)
    tr = pcm_i32[: nb * hop].astype(np.float64)
    sq = np.sum(tr * tr, axis=1).reshape(nb, hop)
    return np.sqrt(np.mean(sq, axis=1))


@dataclass
class _TrackEntry:
    name: str
    block_ids: list[str]
    block_lens: list[int]
    block_starts: list[int]
    total_samples: int
    env_10ms: np.ndarray
    env_20ms: np.ndarray
    env_10ms_fft: np.ndarray
    env_10ms_fft_len: int
    env_10ms_cs_sum: np.ndarray
    env_10ms_cs_sq: np.ndarray
    env_20ms_fft: np.ndarray
    env_20ms_fft_len: int
    env_20ms_cs_sum: np.ndarray
    env_20ms_cs_sq: np.ndarray
    dec16_mono: np.ndarray | None = None
    dec16_fft: np.ndarray | None = None
    dec16_fft_len: int = 0
    dec16_cs_sq: np.ndarray | None = None


class _BankSearchIndex:
    """Precomputed vectorized Madelung index over MerkleCatalogBank tracks."""

    def __init__(self, bank: MerkleCatalogBank, sr: int) -> None:
        self.bank = bank
        self.sr = sr
        self.hop_10ms = max(1, sr // 100)
        self.hop_20ms = self.hop_10ms * 2
        self.tracks: list[_TrackEntry] = []
        self.block_pcm_cache: dict[str, np.ndarray] = {}

        track_map = self._discover_tracks(bank)
        for name, bids in track_map:
            envs: list[np.ndarray] = []
            blens: list[int] = []
            bstarts: list[int] = []
            cur = 0
            valid = True
            for bid in bids:
                pcm, b_sr, _bd = bank.get_block_pcm(bid)
                if b_sr != sr:
                    valid = False
                    break
                if pcm.ndim == 1:
                    pcm = pcm[:, None]
                self.block_pcm_cache[bid] = pcm
                blens.append(pcm.shape[0])
                bstarts.append(cur)
                cur += pcm.shape[0]
                e_hop, env_b = bank.get_madelung_envelope(bid)
                if e_hop == self.hop_10ms:
                    envs.append(env_b.astype(np.float64, copy=False))
                else:
                    envs.append(_compute_madelung_env(pcm, self.hop_10ms))
            if not valid or not envs:
                continue

            env_10 = np.concatenate(envs).astype(np.float64)
            n2 = len(env_10) // 2
            if n2 > 0:
                env_20 = np.sqrt(np.mean((env_10[: n2 * 2] ** 2).reshape(n2, 2), axis=1))
            else:
                env_20 = env_10.copy()

            n_q_max = max(400, (sr * BLOCK_SEC) // self.hop_10ms)
            fft_10_len = 1 << (len(env_10) + n_q_max).bit_length()
            fft_10 = np.fft.rfft(env_10, n=fft_10_len)
            cs_sum_10 = np.concatenate(([0.0], np.cumsum(env_10)))
            cs_sq_10 = np.concatenate(([0.0], np.cumsum(env_10 * env_10)))

            n_q2_max = max(240, n_q_max // 2 + 32)
            fft_20_len = 1 << (len(env_20) + n_q2_max).bit_length()
            fft_20 = np.fft.rfft(env_20, n=fft_20_len)
            cs_sum_20 = np.concatenate(([0.0], np.cumsum(env_20)))
            cs_sq_20 = np.concatenate(([0.0], np.cumsum(env_20 * env_20)))

            self.tracks.append(
                _TrackEntry(
                    name=name,
                    block_ids=list(bids),
                    block_lens=blens,
                    block_starts=bstarts,
                    total_samples=cur,
                    env_10ms=env_10,
                    env_20ms=env_20,
                    env_10ms_fft=fft_10,
                    env_10ms_fft_len=fft_10_len,
                    env_10ms_cs_sum=cs_sum_10,
                    env_10ms_cs_sq=cs_sq_10,
                    env_20ms_fft=fft_20,
                    env_20ms_fft_len=fft_20_len,
                    env_20ms_cs_sum=cs_sum_20,
                    env_20ms_cs_sq=cs_sq_20,
                )
            )

    def _discover_tracks(self, bank: MerkleCatalogBank) -> list[tuple[str, list[str]]]:
        if hasattr(bank, "track_names"):
            names = list(bank.track_names())
            return [(n, list(bank.track_blocks(n))) for n in names]
        # Inspect internal track mapping if track_names() is not exposed
        for attr in ("_tracks", "_track_blocks", "_track_to_blocks", "tracks"):
            val = getattr(bank, attr, None)
            if isinstance(val, dict) and val:
                out: list[tuple[str, list[str]]] = []
                for k, v in val.items():
                    if isinstance(v, (list, tuple)) and v and isinstance(v[0], str):
                        out.append((str(k), list(v)))
                if out:
                    return out
        # Fallback: treat each block_id as a standalone single-block track
        return [(bid, [bid]) for bid in bank.block_ids()]

    def ensure_dec16(self, t_idx: int) -> None:
        """Lazily build 16x boxcar-decimated mono waveform FFT for crossfade search."""
        trk = self.tracks[t_idx]
        if trk.dec16_mono is not None:
            return
        parts: list[np.ndarray] = []
        for bid in trk.block_ids:
            pcm = self.block_pcm_cache[bid]
            m = np.mean(pcm.astype(np.float64), axis=1) if pcm.shape[1] > 1 else pcm[:, 0].astype(np.float64)
            parts.append(m)
        full_m = np.concatenate(parts)
        n16 = len(full_m) // 16
        if n16 < 16:
            trk.dec16_mono = np.zeros(0, dtype=np.float64)
            return
        dec = full_m[: n16 * 16].reshape(n16, 16).mean(axis=1)
        n_q16 = max(256, (self.sr * BLOCK_SEC) // 16 + 16)
        flen = 1 << (n16 + n_q16).bit_length()
        trk.dec16_mono = dec
        trk.dec16_fft = np.fft.rfft(dec, n=flen)
        trk.dec16_fft_len = flen
        trk.dec16_cs_sq = np.concatenate(([0.0], np.cumsum(dec * dec)))

    def slice_track_window(
        self,
        t_idx: int,
        start_sample: int,
        end_sample: int,
        target_ch: int,
    ) -> np.ndarray:
        """Extract contiguous int32 window [start_sample : end_sample] from track t_idx."""
        trk = self.tracks[t_idx]
        s_clamped = max(0, start_sample)
        e_clamped = min(trk.total_samples, end_sample)
        if e_clamped <= s_clamped:
            return np.zeros((0, target_ch), dtype=np.int32)
        out = np.empty((e_clamped - s_clamped, target_ch), dtype=np.int32)
        for bid, b_start, b_len in zip(trk.block_ids, trk.block_starts, trk.block_lens):
            b_end = b_start + b_len
            ov_s = max(s_clamped, b_start)
            ov_e = min(e_clamped, b_end)
            if ov_e > ov_s:
                pcm = self.block_pcm_cache[bid]
                src = pcm[ov_s - b_start : ov_e - b_start]
                dst_s = ov_s - s_clamped
                dst_e = ov_e - s_clamped
                if src.shape[1] == 1 and target_ch == 2:
                    out[dst_s:dst_e, 0] = src[:, 0]
                    out[dst_s:dst_e, 1] = src[:, 0]
                elif src.shape[1] == 2 and target_ch == 1:
                    out[dst_s:dst_e, 0] = (
                        (src[:, 0].astype(np.int64) + src[:, 1].astype(np.int64)) >> 1
                    ).astype(np.int32)
                else:
                    out[dst_s:dst_e] = src
        return out

    def map_span_to_blocks(
        self,
        t_idx: int,
        tau0_samples: float,
        alpha: float,
        out_len: int,
    ) -> tuple[list[str], int] | None:
        """
        Map sample span [idx_min - 1, idx_max + 2] on track t_idx to 1..3
        contiguous Merkle block_ids and local tau0 offset relative to block 0.
        """
        trk = self.tracks[t_idx]
        u0 = tau0_samples
        u1 = tau0_samples + (out_len - 1) * alpha
        s_min = max(0, int(math.floor(u0)) - 2)
        s_max = min(trk.total_samples - 1, int(math.ceil(u1)) + 3)
        if s_min >= trk.total_samples or s_max < 0:
            return None

        first_b = -1
        last_b = -1
        for bi, (b_start, b_len) in enumerate(zip(trk.block_starts, trk.block_lens)):
            b_end = b_start + b_len
            if b_end > s_min and b_start <= s_max:
                if first_b == -1:
                    first_b = bi
                last_b = bi

        if first_b == -1:
            return None
        if last_b - first_b + 1 > 3:
            last_b = first_b + 2

        bids = trk.block_ids[first_b : last_b + 1]
        b0_start = trk.block_starts[first_b]
        return bids, b0_start


def _search_zero_pitch_candidates(
    seg_i32: np.ndarray,
    index: _BankSearchIndex,
    max_candidates: int = 6,
    force_uncentered: bool = False,
) -> list[tuple[int, int, float]]:
    """
    Fast 0%-pitch Madelung envelope search + 1-sample Frobenius refinement.
    Returns list of (track_idx, lag_samples, r_lock) sorted descending by r_lock.
    """
    n_q, ch_q = seg_i32.shape
    if n_q == 0 or not index.tracks:
        return []

    env_q = _compute_madelung_env(seg_i32, index.hop_10ms)
    nq_env = len(env_q)
    norm_q = float(np.linalg.norm(env_q))
    if norm_q < 1e-6:
        return []
    env_q_c = env_q - float(np.mean(env_q))
    norm_q_c = float(np.linalg.norm(env_q_c))
    use_centered = (not force_uncentered) and (norm_q_c > 0.05 * norm_q)
    q_vec = env_q_c if use_centered else env_q
    q_norm = norm_q_c if use_centered else norm_q

    coarse: list[tuple[float, int, int]] = []
    for t_idx, trk in enumerate(index.tracks):
        ne = len(trk.env_10ms)
        if ne < nq_env:
            continue
        if nq_env == 1:
            ratios = np.minimum(trk.env_10ms, env_q[0]) / np.maximum(trk.env_10ms, env_q[0] + 1e-9)
            bi = int(np.argmax(ratios))
            coarse.append((float(ratios[bi]), t_idx, bi * index.hop_10ms))
            continue
        if nq_env + ne >= trk.env_10ms_fft_len:
            cc = _fft_xcorr_valid(trk.env_10ms, q_vec)
        else:
            fn = np.fft.rfft(q_vec[::-1], n=trk.env_10ms_fft_len)
            cc = np.fft.irfft(trk.env_10ms_fft * fn, n=trk.env_10ms_fft_len)[nq_env - 1 : ne]
        sum_sq = trk.env_10ms_cs_sq[nq_env:] - trk.env_10ms_cs_sq[:-nq_env]
        if use_centered:
            sum_w = trk.env_10ms_cs_sum[nq_env:] - trk.env_10ms_cs_sum[:-nq_env]
            win_e = np.sqrt(np.maximum(1e-12, sum_sq - (sum_w * sum_w) / float(nq_env)))
        else:
            win_e = np.sqrt(np.maximum(1e-12, sum_sq))
        sims = cc / (win_e * q_norm + 1e-9)

        # Pick top non-overlapping peaks per track
        order = np.argsort(sims)[::-1]
        rad = max(1, nq_env // 2)
        picked: list[int] = []
        max_pk = 6 if force_uncentered else 2
        for idx in order.tolist():
            val = float(sims[idx])
            if val < 0.20:
                break
            if all(abs(idx - p) > rad for p in picked):
                picked.append(idx)
                coarse.append((val, t_idx, idx * index.hop_10ms))
                if len(picked) >= max_pk:
                    break

    # Keep per-track diversity so one track does not crowd out Track B
    by_trk: dict[int, list[tuple[float, int, int]]] = {}
    for item in sorted(coarse, key=lambda x: x[0], reverse=True):
        lst = by_trk.setdefault(item[1], [])
        if len(lst) < (4 if force_uncentered else 2):
            lst.append(item)
    diverse: list[tuple[float, int, int]] = []
    for lst in by_trk.values():
        diverse.extend(lst)
    diverse.sort(key=lambda x: x[0], reverse=True)
    cap_cands = max(max_candidates * 2, 8) if force_uncentered else max(max_candidates, 6)
    coarse = diverse[:cap_cands]

    seg_f = seg_i32.astype(np.float64)
    seg_e = float(np.sum(seg_f * seg_f))
    if seg_e < 1e-6:
        return []

    refined: list[tuple[int, int, float]] = []
    seen: set[tuple[int, int]] = set()
    hop = index.hop_10ms

    w_sub = 32768
    use_sub = n_q > w_sub + 4096
    if use_sub:
        seg_m32 = (
            (seg_f[:, 0] + seg_f[:, 1]).astype(np.float32)
            if ch_q > 1
            else seg_f[:, 0].astype(np.float32)
        )
        offs = (0, n_q // 4, n_q // 2, n_q - w_sub)
        best_off = 0
        best_e = -1.0
        for cand_off in offs:
            sl = seg_m32[cand_off : cand_off + w_sub]
            ee = float(np.dot(sl, sl))
            if ee > best_e:
                best_e = ee
                best_off = cand_off
        seg_sub = seg_m32[best_off : best_off + w_sub]
        seg_sub_e = max(1.0, best_e)
        sub_fft_cache: dict[int, np.ndarray] = {}
    else:
        seg_fft_cache: dict[int, list[np.ndarray]] = {}

    for _sim, t_idx, lag_c in coarse:
        trk = index.tracks[t_idx]
        win_s = max(0, lag_c - 3 * hop)
        win_e = min(trk.total_samples, lag_c + 3 * hop + n_q)
        if win_e - win_s < n_q:
            win_s = max(0, trk.total_samples - n_q)
            win_e = trk.total_samples
        if win_e - win_s < n_q:
            continue

        if use_sub:
            sub_ws = win_s + best_off
            sub_we = (win_e - n_q) + best_off + w_sub
            win_i32 = index.slice_track_window(t_idx, sub_ws, sub_we, ch_q)
            win_m32 = (
                (win_i32[:, 0].astype(np.float32) + win_i32[:, 1].astype(np.float32))
                if ch_q > 1
                else win_i32[:, 0].astype(np.float32)
            )
            nw = win_m32.shape[0]
            n_lags = nw - w_sub + 1
            n_fft = _next_fft_len(nw + w_sub - 1)
            fq = sub_fft_cache.get(n_fft)
            if fq is None:
                fq = np.fft.rfft(seg_sub[::-1], n=n_fft)
                sub_fft_cache[n_fft] = fq
            fw = np.fft.rfft(win_m32, n=n_fft)
            c_xy = np.fft.irfft(fw * fq, n=n_fft)[w_sub - 1 : nw]
            cs_r = np.concatenate(([0.0], np.cumsum(win_m32.astype(np.float64) * win_m32.astype(np.float64))))
            win_e_sq = np.maximum(1.0, cs_r[w_sub:] - cs_r[:-w_sub])
            scores = (c_xy * c_xy) / (win_e_sq * seg_sub_e)
            best_local = int(np.argmax(scores))
            r_sub = math.sqrt(min(1.0, max(0.0, float(scores[best_local]))))
            lag_best = win_s + best_local
            if r_sub >= 0.25:
                ref_full = index.slice_track_window(t_idx, lag_best, lag_best + n_q, ch_q).astype(np.float64)
                cross = np.dot(ref_full.T, seg_f)
                ref_e = max(1.0, float(np.sum(ref_full * ref_full)))
                r_best = math.sqrt(min(1.0, max(0.0, float(np.sum(cross * cross)) / (ref_e * seg_e))))
            else:
                r_best = r_sub
        else:
            win_i32 = index.slice_track_window(t_idx, win_s, win_e, ch_q)
            win_f = win_i32.astype(np.float64)
            nw = win_f.shape[0]
            n_lags = nw - n_q + 1
            n_fft = _next_fft_len(nw + n_q - 1)
            seg_ffts = seg_fft_cache.get(n_fft)
            if seg_ffts is None:
                seg_ffts = [np.fft.rfft(seg_f[::-1, cq], n=n_fft) for cq in range(ch_q)]
                seg_fft_cache[n_fft] = seg_ffts
            win_ffts = [np.fft.rfft(win_f[:, cr], n=n_fft) for cr in range(ch_q)]
            fro_sq = np.zeros(n_lags, dtype=np.float64)
            for cr in range(ch_q):
                fw = win_ffts[cr]
                for cq in range(ch_q):
                    c_xy = np.fft.irfft(fw * seg_ffts[cq], n=n_fft)[n_q - 1 : nw]
                    fro_sq += c_xy * c_xy
            ref_sq = np.sum(win_f * win_f, axis=1)
            cs_r = np.concatenate(([0.0], np.cumsum(ref_sq)))
            win_e_sq = np.maximum(1.0, cs_r[n_q:] - cs_r[:-n_q])
            scores = fro_sq / (win_e_sq * seg_e)
            best_local = int(np.argmax(scores))
            lag_best = win_s + best_local
            r_best = math.sqrt(min(1.0, max(0.0, float(scores[best_local]))))

        if (t_idx, lag_best) not in seen:
            seen.add((t_idx, lag_best))
            refined.append((t_idx, lag_best, r_best))
            if r_best >= 0.92:
                break

    refined.sort(key=lambda x: x[2], reverse=True)
    # Keep best peak per track first so one looping track cannot crowd out others
    best_per_track: dict[int, tuple[int, int, float]] = {}
    extras: list[tuple[int, int, float]] = []
    for item in refined:
        if item[0] not in best_per_track:
            best_per_track[item[0]] = item
        else:
            extras.append(item)
    out_cands = list(best_per_track.values())
    out_cands.sort(key=lambda x: x[2], reverse=True)
    for item in extras:
        if len(out_cands) >= max_candidates:
            break
        out_cands.append(item)
    return out_cands[: max(max_candidates, len(best_per_track))]


def _search_dec16_waveform_candidates(
    seg_i32: np.ndarray,
    index: _BankSearchIndex,
    skip_track: int = -1,
    max_candidates: int = 4,
    refine_target: np.ndarray | None = None,
) -> list[tuple[int, int, float]]:
    """
    16x boxcar-decimated waveform FFT search for crossfade residuals where
    slow fader ramps mask RMS envelope peaks.
    """
    n_q, ch_q = seg_i32.shape
    n16_q = n_q // 16
    if n16_q < 32 or not index.tracks:
        return []

    q_mono = np.mean(seg_i32[: n16_q * 16].astype(np.float64), axis=1) if ch_q > 1 else seg_i32[: n16_q * 16, 0].astype(np.float64)
    q16 = q_mono.reshape(n16_q, 16).mean(axis=1)
    q_norm = float(np.linalg.norm(q16))
    if q_norm < 1e-6:
        return []

    coarse: list[tuple[float, int, int]] = []
    fft_q_cache: dict[int, np.ndarray] = {}
    for t_idx in range(len(index.tracks)):
        if t_idx == skip_track and len(index.tracks) > 1:
            continue
        index.ensure_dec16(t_idx)
        trk = index.tracks[t_idx]
        if trk.dec16_mono is None or len(trk.dec16_mono) < n16_q:
            continue
        n16_t = len(trk.dec16_mono)
        flen = trk.dec16_fft_len
        if n16_q + n16_t >= flen:
            cc = _fft_xcorr_valid(trk.dec16_mono, q16)
        else:
            fq = fft_q_cache.get(flen)
            if fq is None:
                fq = np.fft.rfft(q16[::-1], n=flen)
                fft_q_cache[flen] = fq
            cc = np.fft.irfft(trk.dec16_fft * fq, n=flen)[n16_q - 1 : n16_t]
        win_e = np.sqrt(np.maximum(1.0, trk.dec16_cs_sq[n16_q:] - trk.dec16_cs_sq[:-n16_q]))
        sims = cc / (win_e * q_norm + 1e-9)
        bi = int(np.argmax(sims))
        val = float(sims[bi])
        if val > 0.15:
            coarse.append((val, t_idx, bi * 16))

    if not coarse:
        return []
    coarse.sort(key=lambda x: x[0], reverse=True)

    ref_tgt = refine_target if refine_target is not None else seg_i32
    seg_f = ref_tgt.astype(np.float64)
    seg_e = float(np.sum(seg_f * seg_f))
    if seg_e < 1e-6:
        return []
    seg_f32 = seg_f.astype(np.float32)

    refined: list[tuple[int, int, float]] = []
    seg_fft_cache: dict[int, list[np.ndarray]] = {}
    for _val, t_idx, lag_c in coarse[:min(2, max_candidates)]:
        trk = index.tracks[t_idx]
        win_s = max(0, lag_c - 64)
        win_e = min(trk.total_samples, lag_c + 64 + n_q)
        if win_e - win_s < n_q:
            continue
        win_i32 = index.slice_track_window(t_idx, win_s, win_e, ch_q)
        win_f32 = win_i32.astype(np.float32)
        nw = win_f32.shape[0]
        n_lags = nw - n_q + 1
        n_fft = _next_fft_len(nw + n_q - 1)
        seg_ffts = seg_fft_cache.get(n_fft)
        if seg_ffts is None:
            seg_ffts = [np.fft.rfft(seg_f32[::-1, cq], n=n_fft) for cq in range(ch_q)]
            seg_fft_cache[n_fft] = seg_ffts
        win_ffts = [np.fft.rfft(win_f32[:, cr], n=n_fft) for cr in range(ch_q)]
        fro_sq = np.zeros(n_lags, dtype=np.float64)
        for cr in range(ch_q):
            fw = win_ffts[cr]
            for cq in range(ch_q):
                c_xy = np.fft.irfft(fw * seg_ffts[cq], n=n_fft)[n_q - 1 : nw]
                fro_sq += c_xy * c_xy
        win_f64 = win_i32.astype(np.float64)
        ref_sq = np.sum(win_f64 * win_f64, axis=1)
        cs_r = np.concatenate(([0.0], np.cumsum(ref_sq)))
        win_e_sq = np.maximum(1.0, cs_r[n_q:] - cs_r[:-n_q])
        scores = fro_sq / (win_e_sq * seg_e)
        best_local = int(np.argmax(scores))
        lag_best = win_s + best_local
        r_best = math.sqrt(min(1.0, max(0.0, float(scores[best_local]))))
        refined.append((t_idx, lag_best, r_best))
        if r_best >= 0.90:
            break

    refined.sort(key=lambda x: x[2], reverse=True)
    return refined


def _parabolic_peak(y_m1: float, y_0: float, y_p1: float) -> float:
    denom = y_m1 - 2.0 * y_0 + y_p1
    if abs(denom) < 1e-12:
        return 0.0
    delta = 0.5 * (y_m1 - y_p1) / denom
    if delta > 0.5:
        return 0.5
    if delta < -0.5:
        return -0.5
    return delta


def _xcorr_window_match(
    seg_mono: np.ndarray,
    index: _BankSearchIndex,
    t_idx: int,
    n_start: int,
    w_len: int,
    u_pred: float,
    alpha: float,
    rad: int,
) -> tuple[float, float] | None:
    """
    Correlate seg_mono[n_start : n_start + w_len] against track t_idx around
    u_pred at local tempo alpha within +/- rad samples. Returns (t_meas, r_k).
    """
    trk = index.tracks[t_idx]
    ref_need = int(round(w_len * alpha))
    win_s = max(0, int(math.floor(u_pred)) - rad)
    win_e = min(trk.total_samples, int(math.ceil(u_pred + ref_need)) + rad)
    if win_e - win_s < ref_need + 16:
        return None

    ref_w = index.slice_track_window(t_idx, win_s, win_e, 1)[:, 0].astype(np.float32)
    tgt_w = seg_mono[n_start : n_start + w_len].astype(np.float32)
    tgt_norm = float(np.linalg.norm(tgt_w))
    if tgt_norm < 1e-4:
        return None

    m_grid = int(math.floor((len(ref_w) - 1) / alpha)) + 1
    if m_grid <= w_len:
        return None
    x_idx = np.arange(m_grid, dtype=np.float64) * alpha
    ref_rs = np.interp(x_idx, np.arange(len(ref_w), dtype=np.float64), ref_w).astype(np.float32)

    n_fft = _next_fft_len(len(ref_rs) + w_len - 1)
    cc = np.fft.irfft(
        np.fft.rfft(ref_rs, n=n_fft) * np.fft.rfft(tgt_w[::-1], n=n_fft),
        n=n_fft,
    )[w_len - 1 : len(ref_rs)]
    if len(cc) == 0:
        return None
    cs_rs = np.concatenate(([0.0], np.cumsum(ref_rs.astype(np.float64) * ref_rs.astype(np.float64))))
    rs_norm = np.sqrt(np.maximum(1.0, cs_rs[w_len:] - cs_rs[:-w_len]))
    corrs = cc / (rs_norm * tgt_norm + 1e-9)
    best_i = int(np.argmax(corrs))
    r_k = float(corrs[best_i])
    delta = 0.0
    if 0 < best_i < len(corrs) - 1:
        delta = _parabolic_peak(
            float(corrs[best_i - 1]), float(corrs[best_i]), float(corrs[best_i + 1])
        )
    t_meas = win_s + (best_i + delta) * alpha
    return t_meas, r_k


def _refine_pitch_candidate(
    seg_mono: np.ndarray,
    index: _BankSearchIndex,
    t_idx: int,
    rough_tau: float,
    rough_alpha: float,
) -> tuple[float, float, float] | None:
    """
    Two-stage pitch-fader lock:
      Stage 1: Macro-window (0.5s) head/tail alignment over 5-point local alpha
               bracket to eliminate integer-cycle slipping completely.
      Stage 2: 8-anchor 4096-sample local cross-correlation (rad=24) + robust
               IRLS linear fit to lock (tau0_samples, alpha, r_lock) to < 0.005
               samples across 4s.
    """
    n_q = len(seg_mono)
    if n_q < 512:
        return None

    tau0 = float(rough_tau)
    alpha = float(rough_alpha)

    # Stage 1: Cycle-slip-free macro-window head/tail lock
    w_big = min(22050, max(512, n_q // 3))
    n_h = 0
    n_t = n_q - w_big
    best_stage1: tuple[float, float, float] | None = None  # (score, tau0_1, alpha_1)

    for da in (0.0, -0.002, 0.002, -0.004, 0.004):
        a_try = rough_alpha + da
        if not (0.93 <= a_try <= 1.07):
            continue
        mh = _xcorr_window_match(seg_mono, index, t_idx, n_h, w_big, rough_tau, a_try, 4000)
        mt = _xcorr_window_match(
            seg_mono, index, t_idx, n_t, w_big, rough_tau + n_t * a_try, a_try, 4500
        )
        if mh is not None and mt is not None and mh[1] >= 0.25 and mt[1] >= 0.25:
            a_est = (mt[0] - mh[0]) / float(n_t - n_h)
            if 0.93 <= a_est <= 1.07:
                score = mh[1] + mt[1]
                if best_stage1 is None or score > best_stage1[0]:
                    best_stage1 = (score, mh[0], a_est)
                if mh[1] >= 0.65 and mt[1] >= 0.65:
                    break
        elif mh is not None and mh[1] >= 0.35:
            score = mh[1]
            if best_stage1 is None or score > best_stage1[0]:
                best_stage1 = (score, mh[0], a_try)
        elif mt is not None and mt[1] >= 0.35:
            score = mt[1]
            if best_stage1 is None or score > best_stage1[0]:
                best_stage1 = (score, mt[0] - n_t * a_try, a_try)

    if best_stage1 is None:
        return None
    _, tau0, alpha = best_stage1

    # Stage 2: Tight sub-sample multi-anchor lock (rad=24 prevents cycle slip)
    w_len = min(4096, n_q // 2)
    for rad in (48, 16):
        anchors = np.linspace(0, n_q - w_len, 8, dtype=np.int64)
        meas_n: list[float] = []
        meas_t: list[float] = []
        meas_w: list[float] = []

        for n_k in anchors.tolist():
            m = _xcorr_window_match(
                seg_mono, index, t_idx, int(n_k), w_len, tau0 + n_k * alpha, alpha, rad
            )
            if m is not None and m[1] >= 0.25:
                meas_n.append(float(n_k))
                meas_t.append(m[0])
                meas_w.append(m[1] * m[1])

        if len(meas_n) < 2:
            break

        an = np.asarray(meas_n, dtype=np.float64)
        at = np.asarray(meas_t, dtype=np.float64)
        aw = np.asarray(meas_w, dtype=np.float64)

        for _irls in range(2):
            W = float(np.sum(aw))
            if W <= 0.0:
                break
            n_bar = float(np.sum(aw * an) / W)
            t_bar = float(np.sum(aw * at) / W)
            dn = an - n_bar
            denom = float(np.sum(aw * dn * dn))
            if denom < 1.0:
                break
            alpha_new = float(np.sum(aw * dn * (at - t_bar)) / denom)
            tau0_new = t_bar - alpha_new * n_bar
            if not (0.93 <= alpha_new <= 1.07):
                break
            res_t = np.abs(at - (tau0_new + alpha_new * an))
            keep = res_t <= 1.5
            if np.sum(keep) >= 2 and np.sum(keep) < len(an):
                an = an[keep]
                at = at[keep]
                aw = aw[keep]
            else:
                tau0 = tau0_new
                alpha = alpha_new
                break
            tau0 = tau0_new
            alpha = alpha_new

    if abs(alpha - 1.0) < 5e-5:
        alpha = 1.0

    span = index.map_span_to_blocks(t_idx, tau0, alpha, n_q)
    if span is None:
        return None
    bids, b0_start = span
    tau0_local = tau0 - b0_start
    if tau0_local < 0.0:
        return None

    alpha_q24 = int(round(alpha * Q24_ONE))
    tau0_q24 = int(round(tau0_local * Q24_ONE))

    ref_cat = np.concatenate([index.block_pcm_cache[b] for b in bids], axis=0)
    pred_full = _farrow4_transport_q24(ref_cat, tau0_q24, alpha_q24, n_q)
    pred_m = np.mean(pred_full.astype(np.float64), axis=1)
    p_norm = float(np.linalg.norm(pred_m))
    s_norm = float(np.linalg.norm(seg_mono))
    if p_norm < 1e-6 or s_norm < 1e-6:
        return None
    r_final = float(np.dot(pred_m, seg_mono) / (p_norm * s_norm))
    return tau0, alpha, max(0.0, min(1.0, r_final))


def _search_pitched_candidates(
    seg_i32: np.ndarray,
    index: _BankSearchIndex,
    max_candidates: int = 4,
) -> list[tuple[int, float, float, float]]:
    """
    Search +/-6% BPM pitch-fader candidates via batched 20ms envelope tempo warp
    grid followed by two-stage multi-anchor waveform lock refinement.
    Returns list of (track_idx, tau0_samples, alpha, r_lock).
    """
    n_q, _ch_q = seg_i32.shape
    if n_q < 512 or not index.tracks:
        return []

    env_10 = _compute_madelung_env(seg_i32, index.hop_10ms)
    n2 = len(env_10) // 2
    if n2 < 8:
        return []
    env_20 = np.sqrt(np.mean((env_10[: n2 * 2] ** 2).reshape(n2, 2), axis=1))
    seg_mono = np.mean(seg_i32.astype(np.float64), axis=1)

    alphas = np.linspace(PITCH_GRID_ALPHA_MIN, PITCH_GRID_ALPHA_MAX, PITCH_GRID_COUNT)
    x_src = np.arange(len(env_20), dtype=np.float64)

    # Pre-warp query 20ms envelope across all tempo candidates
    warped_queries: list[tuple[float, np.ndarray, float, bool]] = []
    for alpha in alphas.tolist():
        if abs(alpha - 1.0) < 1e-6:
            continue
        m_len = max(4, int(round(len(env_20) * alpha)))
        xq = np.linspace(0.0, len(env_20) - 1.0, m_len)
        wq = np.interp(xq, x_src, env_20)
        wq_raw_norm = float(np.linalg.norm(wq))
        if wq_raw_norm < 1e-6:
            continue
        wq_c = wq - float(np.mean(wq))
        wq_c_norm = float(np.linalg.norm(wq_c))
        use_c = wq_c_norm > 0.05 * wq_raw_norm
        warped_queries.append((alpha, wq_c if use_c else wq, wq_c_norm if use_c else wq_raw_norm, use_c))

    if not warped_queries:
        return []

    coarse_hits: list[tuple[float, int, float, float]] = []
    # Group FFT batch by track fft_len
    fft_cache_by_len: dict[int, np.ndarray] = {}
    for t_idx, trk in enumerate(index.tracks):
        ne2 = len(trk.env_20ms)
        if ne2 < max(len(q[1]) for q in warped_queries):
            # Fallback to per-alpha when track is shorter than max warp
            valid_qs = [(i, q) for i, q in enumerate(warped_queries) if len(q[1]) <= ne2]
            if not valid_qs:
                continue
        else:
            valid_qs = list(enumerate(warped_queries))

        flen = trk.env_20ms_fft_len
        if flen not in fft_cache_by_len:
            fn_mat = np.zeros((len(warped_queries), flen // 2 + 1), dtype=np.complex128)
            for qi, (_a, wq_v, _wn, _uc) in enumerate(warped_queries):
                if len(wq_v) < flen:
                    fn_mat[qi] = np.fft.rfft(wq_v[::-1], n=flen)
            fft_cache_by_len[flen] = fn_mat

        fn_mat = fft_cache_by_len[flen]
        if all(len(q[1]) < flen and len(q[1]) <= ne2 for _, q in valid_qs) and len(valid_qs) == len(warped_queries):
            cc_all = np.fft.irfft(trk.env_20ms_fft[None, :] * fn_mat, n=flen, axis=1)
        else:
            cc_all = None

        best_for_track: list[tuple[float, float, float]] = []
        for qi, (alpha, wq_v, wq_norm, use_c) in valid_qs:
            mw = len(wq_v)
            if cc_all is not None:
                cc = cc_all[qi, mw - 1 : ne2]
            else:
                cc = _fft_xcorr_valid(trk.env_20ms, wq_v)
            sum_sq = trk.env_20ms_cs_sq[mw:] - trk.env_20ms_cs_sq[:-mw]
            if use_c:
                sum_w = trk.env_20ms_cs_sum[mw:] - trk.env_20ms_cs_sum[:-mw]
                win_e = np.sqrt(np.maximum(1e-12, sum_sq - (sum_w * sum_w) / float(mw)))
            else:
                win_e = np.sqrt(np.maximum(1e-12, sum_sq))
            sims = cc / (win_e * wq_norm + 1e-9)
            order = np.argsort(sims)[::-1]
            rad = max(1, mw // 2)
            picked: list[int] = []
            for bi in order.tolist():
                val = float(sims[bi])
                if val <= 0.25:
                    break
                if all(abs(bi - p) > rad for p in picked):
                    picked.append(bi)
                    best_for_track.append((val, float(bi * index.hop_20ms), alpha))
                    if len(picked) >= 3:
                        break
        best_for_track.sort(key=lambda x: x[0], reverse=True)
        for val, tau_c, a_c in best_for_track[:4]:
            coarse_hits.append((val, t_idx, tau_c, a_c))

    coarse_hits.sort(key=lambda x: x[0], reverse=True)
    refined: list[tuple[int, float, float, float]] = []
    seen_candidates: set[tuple[int, int]] = set()

    for _val, t_idx, tau_c, a_c in coarse_hits[:4]:
        key = (t_idx, int(round(tau_c / 4000.0)))
        if key in seen_candidates:
            continue
        seen_candidates.add(key)
        res = _refine_pitch_candidate(seg_mono, index, t_idx, tau_c, a_c)
        if res is not None:
            tau_f, alpha_f, r_f = res
            refined.append((t_idx, tau_f, alpha_f, r_f))
            if r_f >= 0.88:
                break

    refined.sort(key=lambda x: x[3], reverse=True)
    return refined[:max_candidates]


# ---------------------------------------------------------------------------
# Predictor Fitting & Segment Serialization
# ---------------------------------------------------------------------------

def _lstsq_q14(X: np.ndarray, y: np.ndarray) -> np.ndarray:
    """Solve OLS in float64 (encoder-only) and quantize to clamped Q14 int32."""
    w_f, _, _, _ = np.linalg.lstsq(X, y, rcond=None)
    w_q = np.round(w_f * Q14_ONE).astype(np.int64)
    return np.clip(w_q, Q14_MIN_W, Q14_MAX_W).astype(np.int32)


def _pack_segment_bytes(
    mode: int,
    seg_len_samples: int,
    payload_body: bytes,
    seg_i32: np.ndarray,
    seg_idx: int,
    wots_seed: bytes | None,
) -> tuple[bytes, int]:
    """Assemble segment payload with optional WOTS+ tag and trailing CRC32."""
    has_wots = wots_seed is not None
    flags_byte = (mode & 0x0F) | (0x10 if has_wots else 0x00)
    out = bytearray()
    out.append(flags_byte)
    out.extend(struct.pack("<I", seg_len_samples))
    out.extend(payload_body)

    if has_wots:
        assert wots_seed is not None
        seg_sha = hashlib.sha256(np.ascontiguousarray(seg_i32, dtype="<i4").tobytes()).digest()
        tag = wots_tag_segment(wots_seed, seg_idx, seg_sha)
        out.extend(struct.pack("<H", len(tag)))
        out.extend(tag)

    crc = zlib.crc32(out) & 0xFFFFFFFF
    out.extend(struct.pack("<I", crc))
    seek_flags = (mode & 0x07) | (FLAG_HAS_WOTS if has_wots else 0)
    return bytes(out), seek_flags


def _encode_deck_header(bids: list[str], tau0_local_q24: int, alpha_q24: int) -> bytes:
    buf = bytearray()
    buf.append(len(bids))
    for bid in bids:
        buf.extend(bytes.fromhex(bid))
    buf.extend(struct.pack("<qq", int(tau0_local_q24), int(alpha_q24)))
    return bytes(buf)


def _build_deck_prediction_input(
    index: _BankSearchIndex,
    t_idx: int,
    tau0: float,
    alpha: float,
    n_seg: int,
    ch: int,
) -> tuple[list[str], int, int, np.ndarray] | None:
    span = index.map_span_to_blocks(t_idx, tau0, alpha, n_seg)
    if span is None:
        return None
    bids, b0_start = span
    tau0_local_q24 = int(round((tau0 - b0_start) * Q24_ONE))
    alpha_q24 = Q24_ONE if alpha == 1.0 else int(round(alpha * Q24_ONE))
    if tau0_local_q24 < 0:
        return None

    parts: list[np.ndarray] = []
    for bid in bids:
        pcm = index.block_pcm_cache[bid]
        if pcm.shape[1] == 1 and ch == 2:
            pcm = np.column_stack([pcm[:, 0], pcm[:, 0]])
        parts.append(pcm)
    ref_cat = parts[0] if len(parts) == 1 else np.concatenate(parts, axis=0)
    u = _farrow4_transport_q24(ref_cat, tau0_local_q24, alpha_q24, n_seg)
    return bids, tau0_local_q24, alpha_q24, u


def _try_1deck_modes(
    seg_i32: np.ndarray,
    u0: np.ndarray,
    bids0: list[str],
    tau0_q24: int,
    alpha0_q24: int,
    sr: int,
    bit_depth: int,
) -> tuple[int, bytes, np.ndarray]:
    """
    Evaluate 1-deck static (diag1, so2, eq4) and 1-deck KDA+ predictors,
    ranking candidates with fast zlib(1) probes and invoking full zlib(6)/LZMA
    packing only on the winner. Returns (mode, payload_body_bytes, best_res_i32).
    """
    n_seg, ch = seg_i32.shape
    deck_hdr = _encode_deck_header(bids0, tau0_q24, alpha0_q24)
    tgt_f = seg_i32.astype(np.float64)
    u0_f = u0.astype(np.float64)

    # (est_total_len, mode, hdr_bytes, res_i32, raw_b, d_raw_b)
    candidates: list[tuple[int, int, bytes, np.ndarray, bytes | None, bytes | None]] = []

    # 1. Static diag1
    w_diag: list[int] = []
    for c in range(ch):
        den = float(np.dot(u0_f[:, c], u0_f[:, c]))
        w_f = float(np.dot(tgt_f[:, c], u0_f[:, c]) / den) if den > 1.0 else 1.0
        if abs(w_f - 1.0) < 1e-5:
            w_q = Q14_ONE
        else:
            w_q = int(max(Q14_MIN_W, min(Q14_MAX_W, round(w_f * Q14_ONE))))
        w_diag.append(w_q)
    pred = _predict_1deck_static_q14(u0, SUB_1D_DIAG1, w_diag, bit_depth)
    res_diag = (seg_i32.astype(np.int64) - pred.astype(np.int64)).astype(np.int32)
    est_d, raw_d, d_raw_d = _pack_residuals_fast_eval(res_diag)
    hdr_d = bytearray([1])
    hdr_d.extend(deck_hdr)
    hdr_d.append(SUB_1D_DIAG1)
    hdr_d.extend(struct.pack(f"<{ch}i", *w_diag))
    candidates.append((len(hdr_d) + est_d, SEG_MODE_CAT_1DECK_STATIC, bytes(hdr_d), res_diag, raw_d, d_raw_d))

    diag_energy = float(np.sum(res_diag.astype(np.float64) ** 2))
    tgt_energy = float(np.sum(tgt_f * tgt_f)) + 1.0
    rel_res = math.sqrt(diag_energy / tgt_energy)

    # Skip more complex 1-deck predictors if diag1 already has < 0.2% error
    if rel_res >= 0.002:
        if ch == 2:
            # 2. Static SO2
            w_so2: list[int] = []
            for c in range(2):
                w_so2.extend(_lstsq_q14(u0_f, tgt_f[:, c]).tolist())
            pred_s = _predict_1deck_static_q14(u0, SUB_1D_SO2, w_so2, bit_depth)
            res_s = (seg_i32.astype(np.int64) - pred_s.astype(np.int64)).astype(np.int32)
            est_s, raw_s, d_raw_s = _pack_residuals_fast_eval(res_s)
            hdr_s = bytearray([1])
            hdr_s.extend(deck_hdr)
            hdr_s.append(SUB_1D_SO2)
            hdr_s.extend(struct.pack("<4i", *w_so2))
            candidates.append((len(hdr_s) + est_s, SEG_MODE_CAT_1DECK_STATIC, bytes(hdr_s), res_s, raw_s, d_raw_s))

        # 3. Static EQ4 (3-tap FIR + cross-channel)
        w_eq4: list[int] = []
        for c in range(ch):
            x0 = u0_f[:, c]
            x1 = np.concatenate(([0.0], u0_f[:-1, c]))
            x2 = np.concatenate(([0.0, 0.0], u0_f[:-2, c]))
            x3 = u0_f[:, 1 - c] if ch == 2 else np.zeros(n_seg, dtype=np.float64)
            X_eq = np.column_stack([x0, x1, x2, x3])
            w_eq4.extend(_lstsq_q14(X_eq, tgt_f[:, c]).tolist())
        pred_e = _predict_1deck_static_q14(u0, SUB_1D_EQ4, w_eq4, bit_depth)
        res_e = (seg_i32.astype(np.int64) - pred_e.astype(np.int64)).astype(np.int32)
        est_e, raw_e, d_raw_e = _pack_residuals_fast_eval(res_e)
        hdr_e = bytearray([1])
        hdr_e.extend(deck_hdr)
        hdr_e.append(SUB_1D_EQ4)
        hdr_e.extend(struct.pack(f"<{ch * 4}i", *w_eq4))
        candidates.append((len(hdr_e) + est_e, SEG_MODE_CAT_1DECK_STATIC, bytes(hdr_e), res_e, raw_e, d_raw_e))

        # 4. 1-deck KDA+ if residual energy suggests gain fade
        if rel_res >= 0.04:
            init_len = min(n_seg, max(256, sr // 4))
            w_init_kda: list[int] = []
            for c in range(ch):
                den = float(np.dot(u0_f[:init_len, c], u0_f[:init_len, c]))
                wf = float(np.dot(tgt_f[:init_len, c], u0_f[:init_len, c]) / den) if den > 1.0 else 1.0
                w_init_kda.append(int(max(Q14_MIN_W, min(Q14_MAX_W, round(wf * Q14_ONE)))))
            res_k = _kda_1deck_encode_pure_int(
                u0, seg_i32, w_init_kda, KDA_DEFAULT_SHIFT, KDA_BLOCK_SIZE, bit_depth
            )
            est_k, raw_k, d_raw_k = _pack_residuals_fast_eval(res_k)
            hdr_k = bytearray([1])
            hdr_k.extend(deck_hdr)
            hdr_k.append(KDA_DEFAULT_SHIFT)
            hdr_k.extend(struct.pack("<H", KDA_BLOCK_SIZE))
            hdr_k.extend(struct.pack(f"<{ch}i", *w_init_kda))
            candidates.append((len(hdr_k) + est_k, SEG_MODE_CAT_1DECK_KDA, bytes(hdr_k), res_k, raw_k, d_raw_k))

    candidates.sort(key=lambda item: item[0])
    _est, win_mode, win_hdr, win_res, win_raw, win_d_raw = candidates[0]
    rc, rb = _pack_residuals_best(win_res, sr, bit_depth, pre_raw=win_raw, pre_d_raw=win_d_raw)
    body = bytearray(win_hdr)
    body.append(rc)
    body.extend(struct.pack("<I", len(rb)))
    body.extend(rb)
    return win_mode, bytes(body), win_res


def _try_2deck_modes(
    seg_i32: np.ndarray,
    u0: np.ndarray,
    bids0: list[str],
    tau0_q24: int,
    alpha0_q24: int,
    u1: np.ndarray,
    bids1: list[str],
    tau1_q24: int,
    alpha1_q24: int,
    sr: int,
    bit_depth: int,
) -> tuple[int, bytes]:
    """
    Evaluate 2-deck static (per_ch / SO4) and 2-deck KDA+ moving-fader modes,
    ranking with fast zlib(1) probes and packing only the winning candidate.
    """
    n_seg, ch = seg_i32.shape
    hdr0 = _encode_deck_header(bids0, tau0_q24, alpha0_q24)
    hdr1 = _encode_deck_header(bids1, tau1_q24, alpha1_q24)
    tgt_f = seg_i32.astype(np.float64)
    u0_f = u0.astype(np.float64)
    u1_f = u1.astype(np.float64)

    candidates: list[tuple[int, int, bytes, np.ndarray, bytes | None, bytes | None]] = []

    # 1. Static per-channel 2-deck weights
    w_2ch: list[int] = []
    for c in range(ch):
        X = np.column_stack([u0_f[:, c], u1_f[:, c]])
        w_2ch.extend(_lstsq_q14(X, tgt_f[:, c]).tolist())
    pred_2 = _predict_2deck_static_q14(u0, u1, SUB_2D_PER_CH, w_2ch, bit_depth)
    res_2 = (seg_i32.astype(np.int64) - pred_2.astype(np.int64)).astype(np.int32)
    est_2, raw_2, d_raw_2 = _pack_residuals_fast_eval(res_2)
    hdr_2 = bytearray([2])
    hdr_2.extend(hdr0)
    hdr_2.extend(hdr1)
    hdr_2.append(SUB_2D_PER_CH)
    hdr_2.extend(struct.pack(f"<{ch * 2}i", *w_2ch))
    candidates.append((len(hdr_2) + est_2, SEG_MODE_CAT_2DECK_STATIC, bytes(hdr_2), res_2, raw_2, d_raw_2))

    # 2. Static SO(4) 2-deck stereo matrix
    if ch == 2:
        X_so4 = np.column_stack([u0_f[:, 0], u0_f[:, 1], u1_f[:, 0], u1_f[:, 1]])
        w_so4: list[int] = []
        for c in range(2):
            w_so4.extend(_lstsq_q14(X_so4, tgt_f[:, c]).tolist())
        pred_s = _predict_2deck_static_q14(u0, u1, SUB_2D_SO4, w_so4, bit_depth)
        res_s = (seg_i32.astype(np.int64) - pred_s.astype(np.int64)).astype(np.int32)
        est_s, raw_s, d_raw_s = _pack_residuals_fast_eval(res_s)
        hdr_s = bytearray([2])
        hdr_s.extend(hdr0)
        hdr_s.extend(hdr1)
        hdr_s.append(SUB_2D_SO4)
        hdr_s.extend(struct.pack("<8i", *w_so4))
        candidates.append((len(hdr_s) + est_s, SEG_MODE_CAT_2DECK_STATIC, bytes(hdr_s), res_s, raw_s, d_raw_s))

    # 3. 2-deck KDA+ moving-fader tracking (w_init from first 0.25s)
    init_len = min(n_seg, max(256, sr // 4))
    w_init_kda: list[int] = []
    for c in range(ch):
        X_i = np.column_stack([u0_f[:init_len, c], u1_f[:init_len, c]])
        w_init_kda.extend(_lstsq_q14(X_i, tgt_f[:init_len, c]).tolist())
    res_k = _kda_2deck_encode_pure_int(
        u0, u1, seg_i32, w_init_kda, KDA_DEFAULT_SHIFT, KDA_BLOCK_SIZE, bit_depth
    )
    est_k, raw_k, d_raw_k = _pack_residuals_fast_eval(res_k)
    hdr_k = bytearray([2])
    hdr_k.extend(hdr0)
    hdr_k.extend(hdr1)
    hdr_k.append(KDA_DEFAULT_SHIFT)
    hdr_k.extend(struct.pack("<H", KDA_BLOCK_SIZE))
    hdr_k.extend(struct.pack(f"<{ch * 2}i", *w_init_kda))
    candidates.append((len(hdr_k) + est_k, SEG_MODE_CAT_2DECK_KDA, bytes(hdr_k), res_k, raw_k, d_raw_k))

    candidates.sort(key=lambda item: item[0])
    _est, win_mode, win_hdr, win_res, win_raw, win_d_raw = candidates[0]
    rc, rb = _pack_residuals_best(win_res, sr, bit_depth, pre_raw=win_raw, pre_d_raw=win_d_raw)
    body = bytearray(win_hdr)
    body.append(rc)
    body.extend(struct.pack("<I", len(rb)))
    body.extend(rb)
    return win_mode, bytes(body)


_FORK_ENCODE_CTX: dict[str, Any] | None = None
_FORK_TP_LIMIT_CTX: Any = None


def _fork_worker_init() -> None:
    global _FORK_TP_LIMIT_CTX
    try:
        from threadpoolctl import threadpool_limits  # type: ignore

        _FORK_TP_LIMIT_CTX = threadpool_limits(limits=1)
        _FORK_TP_LIMIT_CTX.__enter__()
    except Exception:
        _FORK_TP_LIMIT_CTX = None


def _encode_single_segment(
    arr: np.ndarray,
    seg_idx: int,
    block_samples: int,
    total_samples: int,
    sr: int,
    ch: int,
    bit_depth: int,
    index: _BankSearchIndex | None,
    wots_seed: bytes | None,
) -> tuple[bytes, int, int, bool]:
    s = seg_idx * block_samples
    e = min(total_samples, s + block_samples)
    seg_i32 = arr[s:e]
    n_seg = seg_i32.shape[0]

    # Always compute standalone PWAV2 baseline for MDL brake
    pwav_blob = pwav2_encode_block(seg_i32, sr, bit_depth)
    pwav_body = struct.pack("<I", len(pwav_blob)) + pwav_blob
    best_mode = SEG_MODE_PWAV_PURE
    best_body = pwav_body
    used_pitch = False

    if index is not None and index.tracks and np.any(seg_i32 != 0):
        # Step 1: Try 0% pitch candidates first
        cands_0 = _search_zero_pitch_candidates(seg_i32, index, max_candidates=4)
        best_r0 = cands_0[0][2] if cands_0 else 0.0

        deck0_info: tuple[int, float, float, float] | None = None
        if best_r0 >= 0.85:
            t_idx0, lag0, r0 = cands_0[0]
            deck0_info = (t_idx0, float(lag0), 1.0, r0)
        else:
            # Step 2: Try +/-6% BPM pitch-fader search
            cands_p = _search_pitched_candidates(seg_i32, index, max_candidates=3)
            best_rp = cands_p[0][3] if cands_p else 0.0
            if best_r0 >= 0.50 and best_r0 + 0.12 >= best_rp:
                t_idx0, lag0, r0 = cands_0[0]
                deck0_info = (t_idx0, float(lag0), 1.0, r0)
            elif best_rp >= KURAMOTO_R_MIN:
                t_idx0, tau0, alpha0, rp = cands_p[0]
                deck0_info = (t_idx0, tau0, alpha0, rp)

        if deck0_info is not None and deck0_info[3] >= KURAMOTO_R_MIN:
            t_idx0, tau0, alpha0, _r_lock = deck0_info
            built0 = _build_deck_prediction_input(index, t_idx0, tau0, alpha0, n_seg, ch)
            if built0 is not None:
                bids0, tau0_q24, alpha0_q24, u0 = built0
                m1, b1, res1 = _try_1deck_modes(
                    seg_i32, u0, bids0, tau0_q24, alpha0_q24, sr, bit_depth
                )
                if len(b1) < len(best_body):
                    best_mode = m1
                    best_body = b1
                    used_pitch = alpha0_q24 != Q24_ONE

                # Check if residual justifies searching for a 2nd deck (crossfade/blend)
                tgt_e = float(np.sum(seg_i32.astype(np.float64) ** 2)) + 1.0
                res_e = float(np.sum(res1.astype(np.float64) ** 2))
                if math.sqrt(res_e / tgt_e) >= 0.06:
                    cands_r0 = _search_zero_pitch_candidates(res1, index, max_candidates=4)
                    # In moving crossfades, slow fader ramps hide envelope peaks: use 16x waveform search
                    if not cands_r0 or cands_r0[0][2] < 0.50:
                        cands_r0.extend(
                            _search_dec16_waveform_candidates(
                                res1,
                                index,
                                skip_track=t_idx0,
                                max_candidates=4,
                                refine_target=seg_i32,
                            )
                        )
                    cands_r0.sort(key=lambda x: x[2], reverse=True)

                    deck1_info: tuple[int, float, float, float] | None = None
                    for ti, lg, rl in cands_r0:
                        if lg >= 0 and (ti != t_idx0 or abs(lg - tau0) > n_seg // 2):
                            deck1_info = (ti, float(lg), 1.0, rl)
                            break
                    if (deck1_info is None or deck1_info[3] < 0.65) and math.sqrt(res_e / tgt_e) >= 0.15:
                        cands_rp = _search_pitched_candidates(res1, index, max_candidates=3)
                        for ti, t1, a1, rl in cands_rp:
                            if (ti != t_idx0 or abs(t1 - tau0) > n_seg // 2) and (
                                deck1_info is None or rl > deck1_info[3]
                            ):
                                deck1_info = (ti, t1, a1, rl)
                                break

                    if deck1_info is not None and deck1_info[3] >= 0.25:
                        t_idx1, tau1, alpha1, _r1 = deck1_info
                        built1 = _build_deck_prediction_input(
                            index, t_idx1, tau1, alpha1, n_seg, ch
                        )
                        if built1 is not None:
                            bids1, tau1_q24, alpha1_q24, u1 = built1
                            m2, b2 = _try_2deck_modes(
                                seg_i32,
                                u0,
                                bids0,
                                tau0_q24,
                                alpha0_q24,
                                u1,
                                bids1,
                                tau1_q24,
                                alpha1_q24,
                                sr,
                                bit_depth,
                            )
                            if len(b2) < len(best_body):
                                best_mode = m2
                                best_body = b2
                                used_pitch = (alpha0_q24 != Q24_ONE) or (alpha1_q24 != Q24_ONE)

    seg_blob, s_flags = _pack_segment_bytes(
        best_mode, n_seg, best_body, seg_i32, seg_idx, wots_seed
    )
    return seg_blob, s_flags, best_mode, used_pitch


def _fork_encode_worker(seg_idx: int) -> tuple[bytes, int, int, bool]:
    ctx = _FORK_ENCODE_CTX
    assert ctx is not None
    return _encode_single_segment(
        ctx["arr"],
        seg_idx,
        ctx["block_samples"],
        ctx["total_samples"],
        ctx["sr"],
        ctx["ch"],
        ctx["bit_depth"],
        ctx["index"],
        ctx["wots_seed"],
    )


def encode_mix_stream(
    pcm_i32: np.ndarray,
    sr: int,
    bit_depth: int,
    bank: MerkleCatalogBank,
    block_sec: int = 4,
    wots_seed: bytes | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """
    Encode a full 16-bit or 24-bit mix PCM array into a seekable PCAT0002
    stream with strict 4s Lamport reset-boundary epochs.
    """
    if bit_depth not in (16, 24):
        raise ValueError(f"Unsupported bit_depth {bit_depth}; expected 16 or 24")
    if sr <= 0 or block_sec <= 0:
        raise ValueError("sr and block_sec must be positive")

    arr = np.asarray(pcm_i32, dtype=np.int32)
    if arr.ndim == 1:
        arr = arr[:, None]
    elif arr.ndim != 2 or arr.shape[1] not in (1, 2):
        raise ValueError(f"Expected (N,) or (N, 1..2) array, got {arr.shape}")

    total_samples, ch = arr.shape
    block_samples = int(sr) * int(block_sec)
    num_segments = (total_samples + block_samples - 1) // block_samples if total_samples > 0 else 0

    root_hex = bank.merkle_root()
    root_bytes = bytes.fromhex(root_hex)
    if len(root_bytes) != 32:
        raise ValueError("Expected 32-byte Merkle root from bank")

    wots_pub_commit = wots_keygen(wots_seed) if wots_seed is not None else b""
    index = _BankSearchIndex(bank, sr) if len(bank) > 0 else None

    segment_blobs: list[bytes] = []
    segment_flags: list[int] = []
    mode_counts: dict[str, int] = {name: 0 for name in SEG_MODE_NAMES.values()}
    pitch_segments = 0

    if num_segments >= 8 and hasattr(os, "fork"):
        if index is not None:
            for ti in range(len(index.tracks)):
                index.ensure_dec16(ti)
        global _FORK_ENCODE_CTX
        _FORK_ENCODE_CTX = {
            "arr": arr,
            "block_samples": block_samples,
            "total_samples": total_samples,
            "sr": sr,
            "ch": ch,
            "bit_depth": bit_depth,
            "index": index,
            "wots_seed": wots_seed,
        }
        try:
            n_workers = min(12, max(1, (os.cpu_count() or 4) // 2), num_segments)
            mp_ctx = mp.get_context("fork")
            chunk_sz = max(1, num_segments // (n_workers * 3))
            with ProcessPoolExecutor(
                max_workers=n_workers,
                mp_context=mp_ctx,
                initializer=_fork_worker_init,
            ) as ex:
                results = list(ex.map(_fork_encode_worker, range(num_segments), chunksize=chunk_sz))
        finally:
            _FORK_ENCODE_CTX = None
    else:
        results = [
            _encode_single_segment(
                arr,
                seg_idx,
                block_samples,
                total_samples,
                sr,
                ch,
                bit_depth,
                index,
                wots_seed,
            )
            for seg_idx in range(num_segments)
        ]

    for seg_blob, s_flags, best_mode, used_pitch in results:
        segment_blobs.append(seg_blob)
        segment_flags.append(s_flags)
        mode_counts[SEG_MODE_NAMES[best_mode]] += 1
        if used_pitch and best_mode != SEG_MODE_PWAV_PURE:
            pitch_segments += 1

    # Assemble PCAT0002 stream with O(1) seek table
    header_tail_size = 2 + len(wots_pub_commit) + 4
    first_seg_offset = (
        PCAT2_FIXED_HEADER_SIZE + num_segments * PCAT2_SEEK_ENTRY_SIZE + header_tail_size
    )

    seek_buf = bytearray()
    cur_off = first_seg_offset
    for seg_blob, s_flags in zip(segment_blobs, segment_flags):
        seek_buf.extend(struct.pack(PCAT2_SEEK_ENTRY_FMT, cur_off, len(seg_blob), s_flags))
        cur_off += len(seg_blob)

    fixed_hdr = struct.pack(
        PCAT2_FIXED_HEADER_FMT,
        PCAT2_MAGIC,
        sr,
        ch,
        bit_depth,
        total_samples,
        block_samples,
        num_segments,
        root_bytes,
    )

    out = bytearray()
    out.extend(fixed_hdr)
    out.extend(seek_buf)
    out.extend(struct.pack("<H", len(wots_pub_commit)))
    out.extend(wots_pub_commit)
    hdr_crc = zlib.crc32(out) & 0xFFFFFFFF
    out.extend(struct.pack("<I", hdr_crc))
    for seg_blob in segment_blobs:
        out.extend(seg_blob)

    raw_bytes = total_samples * ch * (bit_depth // 8)
    blob_bytes = bytes(out)
    info = {
        "sr": sr,
        "ch": ch,
        "bit_depth": bit_depth,
        "total_samples": total_samples,
        "block_samples": block_samples,
        "num_segments": num_segments,
        "mcat_merkle_root": root_hex,
        "wots_pub_commit": wots_pub_commit.hex() if wots_pub_commit else None,
        "raw_pcm_bytes": raw_bytes,
        "stream_bytes": len(blob_bytes),
        "marginal_ratio": raw_bytes / len(blob_bytes) if len(blob_bytes) > 0 else 0.0,
        "mode_counts": mode_counts,
        "pitch_segments": pitch_segments,
    }
    return blob_bytes, info


# ---------------------------------------------------------------------------
# Self-Test Suite
# ---------------------------------------------------------------------------

def _run_self_tests() -> None:
    import ast
    import inspect

    print("Running pcat2_stream.py self-tests...")

    # 1. Pure-integer AST audit on causal sample predictor/decoder functions
    pure_int_fns = [
        _farrow4_transport_q24,
        _predict_1deck_static_q14,
        _predict_2deck_static_q14,
        _kda_1deck_encode_pure_int,
        _kda_1deck_decode_pure_int,
        _kda_2deck_encode_pure_int,
        _kda_2deck_decode_pure_int,
        _unpack_zigzag_into_i32_pure_int,
        _unpack_zigzag_stream_pure_int,
        _unpack_residuals_into_pure_int,
        _load_deck_blocks_pure_int,
        _extract_deck_chunk_farrow_pure_int,
        _decode_segment_pure_int,
        Pcat2StreamReader.seek_segment,
        Pcat2StreamReader.decode_full,
    ]
    for fn in pure_int_fns:
        src = inspect.getsource(fn)
        # Dedent method sources
        lines = src.splitlines()
        indent = len(lines[0]) - len(lines[0].lstrip())
        dedented = "\n".join(line[indent:] if len(line) >= indent else line for line in lines)
        tree = ast.parse(dedented)
        for node in ast.walk(tree):
            if isinstance(node, ast.Div):
                raise AssertionError(f"AST audit failed: ast.Div in {fn.__name__}")
            if isinstance(node, ast.Constant) and isinstance(node.value, float):
                raise AssertionError(f"AST audit failed: float literal in {fn.__name__}")
            if isinstance(node, ast.Name) and node.id == "float":
                raise AssertionError(f"AST audit failed: float() in {fn.__name__}")
            if isinstance(node, ast.Attribute) and str(node.attr).startswith("float"):
                raise AssertionError(f"AST audit failed: .{node.attr} in {fn.__name__}")
    print("  [PASS] Pure-integer AST audit (0 floats, 0 ast.Div)")

    # 2. Build deterministic 16-bit 44.1 kHz catalog with musical chord
    # progression + percussion + realistic harmonic/noise detail
    from scipy.signal import resample_poly

    sr = 44100
    t = np.arange(sr * 16, dtype=np.float64) / sr
    rng_t = np.random.default_rng(7)
    bar_idx = np.floor(t / 2.0).astype(np.int64)
    roots_a = np.array([220.0, 196.0, 174.61, 164.81, 220.0, 246.94, 261.63, 196.0])
    f_a = roots_a[bar_idx % len(roots_a)]
    phase_a = np.cumsum(2.0 * np.pi * f_a / sr)
    beat = (t * 2.0) % 1.0
    kick = 0.32 * np.exp(-beat * 20.0) * np.sin(2 * np.pi * (110 * np.exp(-beat * 10) + 45) * beat)
    hihat = 0.04 * np.exp(-((t * 4.0) % 1.0) * 35.0) * rng_t.normal(0.0, 1.0, len(t))
    trk_a_l = 0.25 * np.sin(phase_a) + 0.18 * np.sin(1.5 * phase_a) + 0.10 * np.sin(2.5 * phase_a) + kick + hihat
    trk_a_r = 0.22 * np.sin(phase_a) + 0.20 * np.sin(2.0 * phase_a) + 0.08 * np.sin(3.0 * phase_a) + 0.9 * kick - hihat
    trk_a = np.clip(np.round(np.column_stack([trk_a_l, trk_a_r]) * 18000), -32768, 32767).astype(np.int32)

    roots_b = np.array([146.83, 164.81, 130.81, 146.83, 174.61, 196.0, 164.81, 146.83])
    f_b = roots_b[bar_idx % len(roots_b)]
    phase_b = np.cumsum(2.0 * np.pi * f_b / sr)
    beat2 = (t * 2.2) % 1.0
    snare = 0.24 * np.exp(-beat2 * 25.0) * (np.sin(2 * np.pi * 190 * beat2) + 0.35 * rng_t.normal(0.0, 1.0, len(t)))
    trk_b_l = 0.28 * np.sin(phase_b) + 0.16 * np.sin(2.5 * phase_b) + snare
    trk_b_r = 0.26 * np.sin(phase_b) + 0.18 * np.sin(3.0 * phase_b) + 0.9 * snare
    trk_b = np.clip(np.round(np.column_stack([trk_b_l, trk_b_r]) * 18000), -32768, 32767).astype(np.int32)

    bank = MerkleCatalogBank()
    bank.add_track("track_a", trk_a, sr, 16)
    bank.add_track("track_b", trk_b, sr, 16)
    bank.freeze()

    n_seg = sr * 4
    # Regimes:
    # seg 0: 0% cut (shifted +5000 samples, -1.5 dB gain)
    seg0 = np.clip(np.round(trk_a[5000 : 5000 + n_seg] * 0.841), -32768, 32767).astype(np.int32)
    # seg 1: +2.0% BPM pitch-fader track (sinc resampled)
    rs_a = resample_poly(trk_a.astype(np.float64), 100, 102, axis=0)
    seg1 = np.clip(np.round(rs_a[44100 : 44100 + n_seg]), -32768, 32767).astype(np.int32)
    # seg 2: 2-track moving cosine crossfade (KDA+)
    fade = np.cos(0.5 * np.pi * np.linspace(0.0, 1.0, n_seg))[:, None]
    seg2 = np.clip(
        np.round(trk_a[n_seg : 2 * n_seg] * fade + trk_b[n_seg : 2 * n_seg] * (1.0 - fade)),
        -32768,
        32767,
    ).astype(np.int32)
    # seg 3: 100% novel noise-modulated synth (pwav_pure kill-switch)
    rng = np.random.default_rng(12345)
    t_nov = np.arange(n_seg, dtype=np.float64) / sr
    nov = (0.3 * np.sin(2 * np.pi * 913.0 * t_nov)[:, None] + 0.15 * rng.normal(0.0, 1.0, (n_seg, 2)))
    seg3 = np.clip(np.round(nov * 16000), -32768, 32767).astype(np.int32)

    mix16 = np.vstack([seg0, seg1, seg2, seg3])
    wots_seed = b"pcat2_stream_self_test_seed_0001"
    blob16, info16 = encode_mix_stream(mix16, sr, 16, bank, block_sec=4, wots_seed=wots_seed)
    print(f"  16-bit mix encoded: {info16['stream_bytes']} B, ratio={info16['marginal_ratio']:.2f}x, modes={info16['mode_counts']}")

    reader = Pcat2StreamReader(blob16)
    cache = LruBlockCache()
    dec_full = reader.decode_full(bank, cache)
    err16 = int(np.max(np.abs(dec_full - mix16)))
    assert err16 == 0, f"16-bit max_sample_err={err16}"
    assert hashlib.sha256(dec_full.tobytes()).digest() == hashlib.sha256(mix16.tobytes()).digest()

    # Check +2.0% pitch segment marginal ratio >= 3.0x (warm seek & cold seek)
    s1_out, meta1 = reader.seek_segment(1, bank, None)
    assert int(np.max(np.abs(s1_out - seg1))) == 0
    raw_seg_bytes = n_seg * 2 * 2
    pitch_ratio = raw_seg_bytes / meta1["seg_bytes"]
    print(f"  +2.0% pitch segment: mode={meta1['mode']}, ratio={pitch_ratio:.2f}x, seek={meta1['decode_ms']:.2f} ms")
    assert pitch_ratio >= 3.0, f"+2.0% pitch ratio {pitch_ratio:.2f}x < 3.0x"
    assert meta1["decode_ms"] < 50.0, f"+2.0% seek {meta1['decode_ms']:.2f} ms >= 50 ms"
    assert meta1["wots_verified"] is True

    # Check novel audio pwav_pure kill-switch
    s3_out, meta3 = reader.seek_segment(3, bank, None)
    assert int(np.max(np.abs(s3_out - seg3))) == 0
    assert meta3["mode"] == "pwav_pure", f"Expected pwav_pure on novel audio, got {meta3['mode']}"
    print(f"  [PASS] Novel audio kill-switch -> mode={meta3['mode']}")

    # Check O(1) cold seek latency < 50 ms (measured without tracemalloc overhead)
    # and peak working RAM <= 4 MiB (measured separately with tracemalloc) on ALL segments
    segs_ref = [seg0, seg1, seg2, seg3]
    for s_idx, s_ref in enumerate(segs_ref):
        s_out, s_meta = reader.seek_segment(s_idx, bank, None)
        assert int(np.max(np.abs(s_out - s_ref))) == 0, f"seg {s_idx} sample mismatch"
        assert s_meta["decode_ms"] < 50.0, f"Cold seek seg {s_idx} {s_meta['decode_ms']:.2f} ms >= 50 ms"

        tracemalloc.start()
        tracemalloc.reset_peak()
        s_mem_out, _ = reader.seek_segment(s_idx, bank, None)
        _curr_mem, peak_mem = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert int(np.max(np.abs(s_mem_out - s_ref))) == 0
        print(
            f"  [PASS] seg {s_idx} cold seek: mode={s_meta['mode']}, "
            f"{s_meta['decode_ms']:.2f} ms, peak_ram={peak_mem / (1024 * 1024):.2f} MiB"
        )
        assert peak_mem <= 4 * 1024 * 1024, f"seg {s_idx} peak working RAM {peak_mem} > 4 MiB"

    # Check 1-bit CRC32 tamper rejection & reset-boundary independence
    off0, len0, _ = reader.seek_table[0]
    tampered = bytearray(blob16)
    tampered[off0 + len0 // 2] ^= 0x01
    r_tamper = Pcat2StreamReader(bytes(tampered))
    try:
        r_tamper.seek_segment(0, bank, None)
        raise AssertionError("1-bit CRC32 tamper was not rejected!")
    except ValueError:
        pass
    # Corrupting seg 0 MUST NOT affect seg 1 (Lamport reset-boundary law!)
    s1_isolated, _ = r_tamper.seek_segment(1, bank, None)
    assert int(np.max(np.abs(s1_isolated - seg1))) == 0
    print("  [PASS] 1-bit CRC32 tamper rejection & Lamport reset-boundary independence")

    # 3. 24-bit / 48 kHz studio master test
    sr24 = 48000
    n24 = sr24 * 8
    t24 = np.arange(n24, dtype=np.float64) / sr24
    rng24 = np.random.default_rng(77)
    noise24 = rng24.normal(0.0, 26.5, (n24, 2))  # ~ -110 dBFS in 24-bit
    sig24 = (
        0.35 * np.sin(2 * np.pi * 220 * t24)[:, None]
        + 0.25 * np.sin(2 * np.pi * 554.37 * t24)[:, None]
    ) * 8000000.0 + noise24
    trk24 = np.clip(np.round(sig24), -8388608, 8388607).astype(np.int32)
    bank24 = MerkleCatalogBank()
    bank24.add_track("studio_24", trk24, sr24, 24)
    bank24.freeze()

    rs24 = resample_poly(trk24.astype(np.float64), 100, 102, axis=0)
    mix24 = np.vstack([
        trk24[: sr24 * 4],
        np.clip(np.round(rs24[: sr24 * 4]), -8388608, 8388607).astype(np.int32),
    ])
    blob24, info24 = encode_mix_stream(mix24, sr24, 24, bank24, block_sec=4)
    r24 = Pcat2StreamReader(blob24)
    dec24 = r24.decode_full(bank24, LruBlockCache())
    err24 = int(np.max(np.abs(dec24 - mix24)))
    assert err24 == 0, f"24-bit max_sample_err={err24}"
    print(f"  [PASS] 24-bit/48kHz studio master: max_sample_err=0, ratio={info24['marginal_ratio']:.2f}x")
    print("ALL pcat2_stream.py SELF-TESTS PASSED!")


if __name__ == "__main__":
    _run_self_tests()
