#!/usr/bin/env python3
"""Live E2E & unit verification suite for BlindCore PAUD0001 audio vault & ctypes zero-rans decoder."""

from __future__ import annotations

import math
import os
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from python.blindcore_sdk import (  # noqa: E402
    ApiError,
    BlindCoreClient,
    decode_paud_to_wav,
    encode_wav_to_paud,
)

DEFAULT_BLINDCORE_API_BIN = os.environ.get("BLINDCORE_API_BIN", "blindcore-api")
DEFAULT_BLINDCORE_POLAR_LIB = os.environ.get("BLINDCORE_POLAR_LIB", "")


def _build_wav_pcm16(sr: int, ch: int, pcm: list[int]) -> bytes:
    data_len = len(pcm) * 2
    hdr = struct.pack(
        "<4sI4s4sIHHIIHH4sI",
        b"RIFF",
        36 + data_len,
        b"WAVE",
        b"fmt ",
        16,
        1,
        ch,
        sr,
        sr * ch * 2,
        ch * 2,
        16,
        b"data",
        data_len,
    )
    return hdr + struct.pack(f"<{len(pcm)}h", *pcm)


def _parse_wav_pcm16(wav_bytes: bytes) -> tuple[int, int, list[int]]:
    if len(wav_bytes) < 44 or wav_bytes[:4] != b"RIFF" or wav_bytes[8:12] != b"WAVE":
        raise ValueError("invalid RIFF/WAVE header")
    pos = 12
    sr = 0
    ch = 0
    while pos + 8 <= len(wav_bytes):
        cid = wav_bytes[pos : pos + 4]
        sz = struct.unpack_from("<I", wav_bytes, pos + 4)[0]
        end = pos + 8 + sz
        if end > len(wav_bytes):
            raise ValueError("truncated WAV chunk")
        if cid == b"fmt " and sz >= 16:
            af, ch, sr, _, _, bps = struct.unpack_from("<HHIIHH", wav_bytes, pos + 8)
            if af != 1 or bps != 16:
                raise ValueError("expected PCM16 WAV")
        elif cid == b"data":
            if sr == 0 or ch == 0:
                raise ValueError("missing fmt chunk")
            count = sz // 2
            samples = list(struct.unpack_from(f"<{count}h", wav_bytes, pos + 8))
            return sr, ch, samples
        pos = end + (sz & 1)
    raise ValueError("missing data chunk")


def _pearson_corr(a: list[int], b: list[int]) -> float:
    ab = 0.0
    aa = 0.0
    bb = 0.0
    for x, y in zip(a, b):
        xf = float(x)
        yf = float(y)
        ab += xf * yf
        aa += xf * xf
        bb += yf * yf
    if aa == 0.0 or bb == 0.0:
        return 0.0
    return ab / math.sqrt(aa * bb)


def _make_stereo_song_wav() -> tuple[bytes, list[int]]:
    sr = 44_100
    ch = 2
    pcm: list[int] = []
    for i in range(sr * 3):
        t = i / float(sr)
        env = 0.55 + 0.45 * math.exp(-(t % 0.5) * 6.0)
        base = (
            math.sin(2.0 * math.pi * 110.0 * t) * 0.45
            + 0.25 * math.sin(2.0 * math.pi * 220.0 * t)
            + 0.20 * math.sin(2.0 * math.pi * 277.18 * t)
            + 0.15 * math.sin(2.0 * math.pi * 329.63 * t)
        )
        left = round(env * base * 18_000.0)
        right = round(env * (base * 0.94 + 0.04 * math.sin(2.0 * math.pi * 440.0 * t)) * 18_000.0)
        pcm.append(left)
        pcm.append(right)
    return _build_wav_pcm16(sr, ch, pcm), pcm


def _make_mono_speech_wav() -> tuple[bytes, list[int]]:
    sr = 16_000
    ch = 1
    pcm: list[int] = []
    for i in range(sr * 3):
        t = i / float(sr)
        if (t % 1.0) > 0.72:
            pcm.append(0)
        else:
            f0 = 135.0 + 25.0 * math.sin(2.0 * math.pi * 2.0 * t)
            sig = (
                0.50 * math.sin(2.0 * math.pi * f0 * t)
                + 0.35 * math.sin(2.0 * math.pi * 3.0 * f0 * t)
                + 0.20 * math.sin(2.0 * math.pi * 6.0 * f0 * t)
            )
            pcm.append(round(sig * 14_000.0))
    return _build_wav_pcm16(sr, ch, pcm), pcm


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_api_healthy(api_url: str, api_token: str, proc: subprocess.Popen[bytes]) -> None:
    for _ in range(80):
        if proc.poll() is not None:
            stderr_tail = ""
            if proc.stderr is not None:
                stderr_tail = proc.stderr.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"api server exited prematurely ({proc.returncode}): {stderr_tail}")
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
    raise RuntimeError("api server failed to become healthy on /api/v1/catalog")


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
    raise AssertionError(f"orphan server process still alive: pid={pid}")


class TestPolarAudioNativeFfi(unittest.TestCase):
    def test_native_ffi_encode_decode_and_fail_closed_guards(self) -> None:
        lib_path = os.environ.get("BLINDCORE_POLAR_LIB", DEFAULT_BLINDCORE_POLAR_LIB).strip()
        self.assertTrue(os.path.isfile(lib_path), f"native audio codec library missing: {lib_path}")

        song_wav, song_pcm = _make_stereo_song_wav()
        self.assertEqual(len(song_wav), 529_244)
        paud_compact = encode_wav_to_paud(song_wav, mode="compact", lib_path=lib_path)
        self.assertEqual(paud_compact[:8], b"PAUD0001")
        self.assertGreaterEqual(len(song_wav) / len(paud_compact), 80.0)
        dec_compact = decode_paud_to_wav(paud_compact, lib_path=lib_path)
        sr, ch, dec_pcm = _parse_wav_pcm16(dec_compact)
        self.assertEqual((sr, ch, len(dec_pcm)), (44_100, 2, len(song_pcm)))
        self.assertGreater(_pearson_corr(song_pcm, dec_pcm), 0.25)

        paud_lossless = encode_wav_to_paud(song_wav, mode="lossless", lib_path=lib_path)
        dec_lossless = decode_paud_to_wav(paud_lossless, lib_path=lib_path)
        self.assertEqual(dec_lossless, song_wav)

        # 1-bit tamper on header and payload must fail closed with ValueError
        for offset in (8, 12, 26, len(paud_compact) - 1):
            tampered = bytearray(paud_compact)
            tampered[offset] ^= 0x01
            with self.assertRaises(ValueError):
                decode_paud_to_wav(bytes(tampered), lib_path=lib_path)

        # Invalid inputs and missing library path fail closed
        for bad_paud in (b"", b"NOPE", b"PAUD0001" + b"\x00" * 16):
            with self.assertRaises(ValueError):
                decode_paud_to_wav(bad_paud, lib_path=lib_path)
        for bad_wav in (b"", b"RIFF1234WAVE", b"\x00" * 64):
            with self.assertRaises(ValueError):
                encode_wav_to_paud(bad_wav, mode="compact", lib_path=lib_path)
        with self.assertRaises(ValueError):
            encode_wav_to_paud(song_wav, mode="ultra", lib_path=lib_path)
        with self.assertRaises(ValueError):
            decode_paud_to_wav(paud_compact, lib_path="")
        with self.assertRaises(RuntimeError):
            decode_paud_to_wav(paud_compact, lib_path="/nonexistent/libblindcore_audio.so")


class TestAudioVaultLiveE2E(unittest.TestCase):
    def test_live_audio_vault_song_and_speech_roundtrip(self) -> None:
        bin_path = os.environ.get("BLINDCORE_API_BIN", DEFAULT_BLINDCORE_API_BIN)
        lib_path = os.environ.get("BLINDCORE_POLAR_LIB", DEFAULT_BLINDCORE_POLAR_LIB).strip()
        self.assertTrue(os.path.isfile(bin_path), f"live server binary missing: {bin_path}")
        self.assertTrue(os.path.isfile(lib_path), f"native audio codec library missing: {lib_path}")

        api_port = _free_tcp_port()
        pg_port = _free_tcp_port()
        api_token = secrets.token_hex(16)
        td = tempfile.TemporaryDirectory(prefix="bc_audio_vault_e2e_")
        env = os.environ.copy()
        env[bytes.fromhex("4155544f44425f4150495f544f4b454e").decode("ascii")] = api_token
        proc: subprocess.Popen[bytes] | None = None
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
            api_url = f"http://127.0.0.1:{api_port}"
            _wait_api_healthy(api_url, api_token, proc)

            with BlindCoreClient(api_url, token=api_token, timeout=20.0) as client:
                # 1. 44.1 kHz stereo musical song WAV (3 sec, 529,244 B) in compact mode
                song_wav, song_pcm = _make_stereo_song_wav()
                self.assertEqual(len(song_wav), 529_244)
                song_meta = client.upload_wav("song_stereo_44k", song_wav, mode="compact")
                self.assertEqual(song_meta["status"], "ok")
                self.assertEqual(song_meta["id"], "song_stereo_44k")
                self.assertEqual(song_meta["mode"], "compact")
                self.assertEqual(song_meta["sample_rate"], 44_100)
                self.assertEqual(song_meta["channels"], 2)
                self.assertEqual(song_meta["raw_wav_bytes"], 529_244)
                self.assertGreaterEqual(float(song_meta["compression_ratio"]), 80.0)
                self.assertEqual(len(str(song_meta["sha256"])), 64)

                srv_song_wav = client.download_wav("song_stereo_44k")
                wire_song_paud = client.download_paud("song_stereo_44k")
                self.assertEqual(wire_song_paud[:8], b"PAUD0001")
                self.assertEqual(len(wire_song_paud), int(song_meta["paud_bytes"]))
                song_ratio = len(song_wav) / len(wire_song_paud)
                self.assertGreaterEqual(song_ratio, 80.0)

                t0 = time.perf_counter()
                cli_song_wav = decode_paud_to_wav(wire_song_paud)
                song_dec_ms = (time.perf_counter() - t0) * 1000.0
                self.assertEqual(cli_song_wav, srv_song_wav)
                sr_s, ch_s, pcm_s = _parse_wav_pcm16(cli_song_wav)
                self.assertEqual((sr_s, ch_s, len(pcm_s)), (44_100, 2, len(song_pcm)))
                self.assertGreater(_pearson_corr(song_pcm, pcm_s), 0.25)

                # 2. 16 kHz mono speech WAV: lossless (exact 0-error PCM) + compact (>= 50x)
                speech_wav, speech_pcm = _make_mono_speech_wav()
                self.assertEqual(len(speech_wav), 96_044)

                sp_lossless_meta = client.upload_wav("speech_mono_16k_lossless", speech_wav, mode="lossless")
                self.assertEqual(sp_lossless_meta["status"], "ok")
                self.assertEqual(sp_lossless_meta["mode"], "lossless")
                self.assertEqual(sp_lossless_meta["sample_rate"], 16_000)
                self.assertEqual(sp_lossless_meta["channels"], 1)
                self.assertEqual(sp_lossless_meta["raw_wav_bytes"], 96_044)

                srv_sp_lossless_wav = client.download_wav("speech_mono_16k_lossless")
                wire_sp_lossless_paud = client.download_paud("speech_mono_16k_lossless")
                self.assertEqual(wire_sp_lossless_paud[:8], b"PAUD0001")
                t1 = time.perf_counter()
                cli_sp_lossless_wav = decode_paud_to_wav(wire_sp_lossless_paud)
                sp_lossless_dec_ms = (time.perf_counter() - t1) * 1000.0
                self.assertEqual(cli_sp_lossless_wav, srv_sp_lossless_wav)
                self.assertEqual(cli_sp_lossless_wav, speech_wav)
                sr_l, ch_l, pcm_l = _parse_wav_pcm16(cli_sp_lossless_wav)
                self.assertEqual((sr_l, ch_l, pcm_l), (16_000, 1, speech_pcm))

                sp_compact_meta = client.upload_wav("speech_mono_16k_compact", speech_wav, mode="compact")
                self.assertEqual(sp_compact_meta["status"], "ok")
                self.assertEqual(sp_compact_meta["mode"], "compact")
                self.assertGreaterEqual(float(sp_compact_meta["compression_ratio"]), 50.0)

                srv_sp_compact_wav = client.download_wav("speech_mono_16k_compact")
                wire_sp_compact_paud = client.download_paud("speech_mono_16k_compact")
                self.assertEqual(wire_sp_compact_paud[:8], b"PAUD0001")
                sp_compact_ratio = len(speech_wav) / len(wire_sp_compact_paud)
                self.assertGreaterEqual(sp_compact_ratio, 50.0)
                t2 = time.perf_counter()
                cli_sp_compact_wav = decode_paud_to_wav(wire_sp_compact_paud)
                sp_compact_dec_ms = (time.perf_counter() - t2) * 1000.0
                self.assertEqual(cli_sp_compact_wav, srv_sp_compact_wav)
                sr_c, ch_c, pcm_c = _parse_wav_pcm16(cli_sp_compact_wav)
                self.assertEqual((sr_c, ch_c, len(pcm_c)), (16_000, 1, len(speech_pcm)))
                self.assertGreater(_pearson_corr(speech_pcm, pcm_c), 0.25)

                # 3. 1-bit tamper on live-downloaded PAUD0001 fails closed
                tampered_live = bytearray(wire_song_paud)
                tampered_live[26] ^= 0x01
                with self.assertRaises(ValueError):
                    decode_paud_to_wav(bytes(tampered_live))

                # 4. Fail-closed client & server error paths
                with self.assertRaises(ApiError) as missing_ctx:
                    client.download_paud("nonexistent_audio_id")
                self.assertEqual(missing_ctx.exception.status, 404)

                with self.assertRaises(ValueError):
                    client.upload_wav("../escape", song_wav)
                with self.assertRaises(ValueError):
                    client.upload_wav("bad_mode_clip", song_wav, mode="bogus")
                with self.assertRaises(ValueError):
                    client.upload_wav("empty_clip", b"")

                print(
                    f"\n[E2E METRICS] song_44k_stereo_compact: raw={len(song_wav)}B paud={len(wire_song_paud)}B "
                    f"ratio={song_ratio:.2f}x client_dec={song_dec_ms:.2f}ms | "
                    f"speech_16k_lossless: raw={len(speech_wav)}B paud={len(wire_sp_lossless_paud)}B "
                    f"ratio={len(speech_wav)/len(wire_sp_lossless_paud):.2f}x client_dec={sp_lossless_dec_ms:.2f}ms (0-err) | "
                    f"speech_16k_compact: raw={len(speech_wav)}B paud={len(wire_sp_compact_paud)}B "
                    f"ratio={sp_compact_ratio:.2f}x client_dec={sp_compact_dec_ms:.2f}ms"
                )
        finally:
            _stop_daemon(proc, td)

        self.assertIsNotNone(proc)
        assert proc is not None
        self.assertIsNotNone(proc.poll())
        if daemon_pid > 0:
            _assert_pid_gone(daemon_pid)


if __name__ == "__main__":
    unittest.main(verbosity=2)
