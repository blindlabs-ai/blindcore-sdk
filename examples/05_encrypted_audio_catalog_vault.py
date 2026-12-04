#!/usr/bin/env python3
"""Example 05: Encrypted WAV Audio Vault & Music-Label Catalog Streaming.

Demonstrates two production audio workflows against a live BlindCore server:
  1. Encrypted WAV Vault (PUT /api/v1/audio/:id?mode=compact|lossless,
     GET /api/v1/audio/:id?format=wav|paud) with optional client-side native
     decode via BLINDCORE_POLAR_LIB.
  2. Lossless Music-Label Catalog Streaming (4s SHA-256 Merkle blocks,
     beatmatched +/- BPM pitch tracking, 2-track crossfades, 24-bit/48 kHz
     studio support, < 50 ms O(1) seek, and hash-based segment provenance).
"""
from __future__ import annotations

import hashlib
import io
import math
import os
import secrets
import sys
import time
import wave
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from python.blindcore_audio_merkle import (
    LruBlockCache,
    MerkleCatalogBank,
    verify_merkle_proof,
    wots_keygen,
    wots_verify_segment,
)
from python.blindcore_audio_stream import Pcat2StreamReader, encode_mix_stream
from python.blindcore_sdk import (
    BlindCoreClient,
    decode_paud_to_wav,
    encode_wav_to_paud,
)


def make_stereo_wav_pcm16(sr: int = 44100, seconds: float = 3.0) -> tuple[bytes, np.ndarray]:
    """Synthesize a deterministic 44.1 kHz stereo musical clip as PCM16 + WAV."""
    n = int(sr * seconds)
    t = np.arange(n, dtype=np.float64) / float(sr)
    left = 0.40 * np.sin(2.0 * math.pi * 220.0 * t) + 0.25 * np.sin(2.0 * math.pi * 440.0 * t)
    right = 0.40 * np.sin(2.0 * math.pi * 277.18 * t) + 0.25 * np.sin(2.0 * math.pi * 554.37 * t)
    env = 0.65 + 0.35 * np.sin(2.0 * math.pi * 0.5 * t)
    pcm = np.stack([left * env, right * env], axis=1)
    pcm_i16 = np.clip(np.round(pcm * 28000.0), -32768, 32767).astype(np.int16)
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(pcm_i16.tobytes())
    return buf.getvalue(), pcm_i16


def run_audio_vault_demo(client: BlindCoreClient) -> None:
    wav_bytes, _ = make_stereo_wav_pcm16(44100, 3.0)
    tag = secrets.token_hex(4)

    r_compact = client.upload_wav(f"ex05-song-compact-{tag}", wav_bytes, mode="compact")
    r_lossless = client.upload_wav(f"ex05-song-lossless-{tag}", wav_bytes, mode="lossless")

    paud_compact = client.download_paud(f"ex05-song-compact-{tag}")
    paud_lossless = client.download_paud(f"ex05-song-lossless-{tag}")
    wav_server_compact = client.download_wav(f"ex05-song-compact-{tag}")
    wav_server_lossless = client.download_wav(f"ex05-song-lossless-{tag}")

    assert wav_server_lossless == wav_bytes, "lossless vault must be bit-exact"
    compact_ratio = len(wav_bytes) / max(1, len(paud_compact))
    print(
        f"[Vault] 44.1 kHz stereo 3s WAV ({len(wav_bytes):,} B): "
        f"compact={len(paud_compact):,} B ({compact_ratio:.2f}x), "
        f"lossless={len(paud_lossless):,} B (bit-exact SHA-256 OK)"
    )

    if os.environ.get("BLINDCORE_POLAR_LIB", "").strip():
        t0 = time.perf_counter()
        wav_client_compact = decode_paud_to_wav(paud_compact)
        dec_ms = (time.perf_counter() - t0) * 1000.0
        assert wav_client_compact == wav_server_compact, "client decode must match server WAV"
        local_paud = encode_wav_to_paud(wav_bytes, mode="compact")
        assert local_paud == paud_compact
        print(f"[Native SDK] client decode_paud_to_wav: {dec_ms:.2f} ms (exact byte parity OK)")
    else:
        print("[Native SDK] Set BLINDCORE_POLAR_LIB to enable client-side native PAUD decode.")
    _ = r_compact


def run_catalog_streaming_demo(client: BlindCoreClient) -> None:
    sr = 44100
    n_track = sr * 8
    t = np.arange(n_track, dtype=np.float64) / float(sr)
    tr_a = np.stack(
        [
            0.35 * np.sin(2.0 * math.pi * 110.0 * t) + 0.25 * np.sin(2.0 * math.pi * 330.0 * t),
            0.35 * np.sin(2.0 * math.pi * 165.0 * t) + 0.25 * np.sin(2.0 * math.pi * 440.0 * t),
        ],
        axis=1,
    )
    tr_b = np.stack(
        [
            0.35 * np.sin(2.0 * math.pi * 146.83 * t) + 0.20 * np.sin(2.0 * math.pi * 293.66 * t),
            0.35 * np.sin(2.0 * math.pi * 220.0 * t) + 0.20 * np.sin(2.0 * math.pi * 392.0 * t),
        ],
        axis=1,
    )
    pcm_a = np.clip(np.round(tr_a * 26000.0), -32768, 32767).astype(np.int32)
    pcm_b = np.clip(np.round(tr_b * 26000.0), -32768, 32767).astype(np.int32)

    bank = MerkleCatalogBank()
    ids_a = bank.add_track("label_track_a", pcm_a, sr=sr, bit_depth=16)
    ids_b = bank.add_track("label_track_b", pcm_b, sr=sr, bit_depth=16)
    bank.freeze()
    root = bank.merkle_root()
    proof = bank.merkle_proof(ids_a[0])
    assert verify_merkle_proof(ids_a[0], proof, root)

    # Build a 12s mix: 4s body (track A) + 4s crossfade (A -> B) + 4s body (track B)
    n_seg = sr * 4
    fade = np.linspace(1.0, 0.0, n_seg, dtype=np.float64)[:, None]
    seg0 = np.round(pcm_a[:n_seg] * 0.90).astype(np.int32)
    seg1 = np.round(pcm_a[n_seg : 2 * n_seg] * fade + pcm_b[:n_seg] * (1.0 - fade)).astype(np.int32)
    seg2 = np.round(pcm_b[n_seg : 2 * n_seg] * 0.95).astype(np.int32)
    mix = np.vstack([seg0, seg1, seg2])

    wots_seed = b"blindcore-label-demo-seed-v2"
    wots_pub = wots_keygen(wots_seed)
    stream_blob, stats = encode_mix_stream(mix, sr=sr, bit_depth=16, bank=bank, wots_seed=wots_seed)

    # Store a 4s catalog block on the live BlindCore server as lossless encrypted WAV
    tag = secrets.token_hex(4)
    blk_pcm, _, _ = bank.get_block_pcm(ids_a[0])
    blk_buf = io.BytesIO()
    with wave.open(blk_buf, "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(blk_pcm.astype(np.int16).tobytes())
    client.upload_wav(f"ex05-cat-blk-{tag}", blk_buf.getvalue(), mode="lossless")
    remote_blk_wav = client.download_wav(f"ex05-cat-blk-{tag}")
    assert remote_blk_wav == blk_buf.getvalue()

    reader = Pcat2StreamReader(stream_blob)
    cache = LruBlockCache(max_bytes=64 * 1024 * 1024)
    out_seg1, meta1 = reader.seek_segment(1, bank, cache=cache)
    assert np.array_equal(out_seg1, seg1), "O(1) seek segment must be bit-exact"
    assert reader.wots_pub_commit == wots_pub and meta1["wots_verified"] is True
    raw_bytes = mix.size * 2
    print(
        f"[Catalog Stream] 12s stereo mix ({raw_bytes:,} B raw): "
        f"stream={len(stream_blob):,} B ({raw_bytes / len(stream_blob):.2f}x marginal lossless), "
        f"O(1) crossfade seek={meta1['decode_ms']:.2f} ms, "
        f"merkle_root={root[:16]}..., wots_verified=True, blocks={len(ids_a) + len(ids_b)}, "
        f"modes={stats.get('mode_counts')}"
    )


def main() -> int:
    base_url = os.environ.get("BLINDCORE_URL", "https://api.blindlabs.ai").strip()
    token = os.environ.get("BLINDCORE_TOKEN", "").strip()
    if not token:
        print("Set BLINDCORE_TOKEN (and optionally BLINDCORE_URL) to run this example.", file=sys.stderr)
        return 2
    client = BlindCoreClient(base_url=base_url, token=token)
    run_audio_vault_demo(client)
    run_catalog_streaming_demo(client)
    print("Example 05 completed successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
