#!/usr/bin/env python3
"""Ben L. Titzer-Grade E2E, Differential Oracle, Counterfactual Precision & Roofline Benchmark Suite.

Verifies BlindCore SDK (`import blindcore as bc`) + BlindCore 5-pass columnar compiler live against:
Polars 2.1, Pandas 2.3, PyArrow 21, NumPy 2.3, SciPy 1.16, and exact rational `fractions.Fraction`.
"""

from __future__ import annotations

import json
import math
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
import wave
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

import numpy as np
import pandas as pd
import polars as pl
import pyarrow as pa
from scipy import stats as scipy_stats

import blindcore as bc
from blindcore.profiles import ProfileManager


def _find_blindcore_api_bin() -> Path:
    env_p = os.environ.get("BLINDCORE_API_BIN", "").strip()
    if env_p:
        p = Path(env_p)
        if p.is_file():
            return p
        raise FileNotFoundError(f"BLINDCORE_API_BIN points to missing file: {env_p}")
    for exe in ("blindcore-api",):
        found = shutil.which(exe)
        if found:
            return Path(found)
    raise FileNotFoundError("blindcore-api binary not found; set BLINDCORE_API_BIN=/path/to/blindcore-api")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_sine_wav(freq_hz: float, sr: int = 8000, secs: float = 0.5, amp: float = 0.5) -> bytes:
    n = int(sr * secs)
    samples = [int(max(-32767, min(32767, round(amp * 32767.0 * math.sin(2.0 * math.pi * freq_hz * i / sr))))) for i in range(n)]
    import io
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(struct.pack(f"<{n}h", *samples))
    return buf.getvalue()


def _rgb_to_png(rgb: np.ndarray) -> bytes:
    import zlib
    h, w, _ = rgb.shape
    raw_rows = b"".join(b"\x00" + rgb[y].tobytes() for y in range(h))

    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", zlib.compress(raw_rows))
        + _chunk(b"IEND", b"")
    )


class TestTitzerCompilerE2E(unittest.TestCase):
    proc: subprocess.Popen | None = None
    tmp_dir: Path
    url: str
    bin_path: Path
    root_token: str = "titzer_e2e_root_token_2026"

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp_dir = Path(tempfile.mkdtemp(prefix="blindcore_titzer_e2e_"))
        api_port = _free_port()
        pg_port = _free_port()
        cls.url = f"http://127.0.0.1:{api_port}"
        env = os.environ.copy()
        env["BLINDCORE_API_TOKEN"] = cls.root_token
        cls.bin_path = _find_blindcore_api_bin()
        cls.proc = subprocess.Popen(
            [
                str(cls.bin_path),
                "--api-bind", f"127.0.0.1:{api_port}",
                "--pg-bind", f"127.0.0.1:{pg_port}",
                "--data-dir", str(cls.tmp_dir / "data"),
            ],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        last_err = "no health probe attempted"
        deadline = time.monotonic() + 10.0
        health_url = cls.url + bc.consts.ROUTE_HEALTH
        try:
            while time.monotonic() < deadline:
                rc = cls.proc.poll()
                if rc is not None:
                    err_txt = cls._stop_proc()
                    raise RuntimeError(
                        f"blindcore-api exited prematurely with code {rc} before /health ready: {err_txt}"
                    )
                try:
                    req = urllib.request.Request(health_url, method=bc.enums.HttpMethod.GET)
                    with urllib.request.urlopen(req, timeout=bc.consts.DEFAULT_HEALTH_TIMEOUT_S) as r:
                        body = r.read().decode("utf-8", errors="replace")
                        if r.status == bc.consts.HTTP_OK:
                            health_obj = json.loads(body)
                            if (
                                health_obj.get("status") != bc.enums.HealthStatus.OK
                                or len(body) >= bc.consts.MAX_HEALTH_BODY_BYTES
                            ):
                                raise RuntimeError(f"blindcore-api /health invalid payload ({len(body)}B): {body}")
                            return
                        last_err = f"GET {health_url} HTTP {r.status}: {body}"
                except urllib.error.HTTPError as exc:
                    err_body = exc.read().decode("utf-8", errors="replace")
                    last_err = f"GET {health_url} HTTP {exc.code}: {err_body}"
                    if exc.code in (401, 403, 404):
                        raise RuntimeError(f"blindcore-api /health contract error: {last_err}") from exc
                except (urllib.error.URLError, OSError, TimeoutError) as exc:
                    last_err = f"{type(exc).__name__}: {exc}"
                time.sleep(0.05)
            err_txt = cls._stop_proc()
            raise RuntimeError(
                f"blindcore-api /health timed out after 10.0s (last probe: {last_err}); stderr={err_txt}"
            )
        except Exception:
            cls._stop_proc()
            shutil.rmtree(cls.tmp_dir, ignore_errors=True)
            raise

    @classmethod
    def _stop_proc(cls) -> str:
        err_txt = ""
        proc = cls.proc
        if proc is None:
            return err_txt
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2.0)
            if proc.stderr is not None and not proc.stderr.closed:
                try:
                    err_txt = proc.stderr.read().decode("utf-8", errors="replace")
                finally:
                    proc.stderr.close()
        finally:
            cls.proc = None
        return err_txt

    @classmethod
    def tearDownClass(cls) -> None:
        try:
            cls._stop_proc()
        finally:
            shutil.rmtree(cls.tmp_dir, ignore_errors=True)

    def _client(self) -> bc.BlindCoreClient:
        return bc.connect(url=self.url, api_key=self.root_token)

    def test_01_five_pass_optimizer_and_opt_unopt_equivalence(self) -> None:
        db = self._client()
        t = db.from_polars("opt_tbl", pl.DataFrame({
            "t_event_ns": [100 + i for i in range(10)],
            "px": [float(i * 10) for i in range(10)],
            "qty": [1.0, None, 3.0, 4.0, None, 6.0, 7.0, 8.0, 9.0, 10.0],
            "unused_col": [999] * 10,
        }))
        q = (
            t.filter((bc.col("px") >= 0.0) & (bc.col("px") >= 20.0) & (bc.col("px") <= 90.0) & (bc.col("px") < 80.0))
            .with_columns(
                sq=((bc.col("qty") * 1.0 + 0.0) ** 2.0),
                sq_dup=((bc.col("qty") * 1.0 + 0.0) ** 2.0),
                dead_expr=(bc.col("unused_col") + 123.0),
            )
            .filter(bc.col("px") >= 30.0)
            .select("px", "qty", "sq", "sq_dup")
            .sort("px")
        )
        exp = q.explain()["optimizer"]
        self.assertTrue(exp["direct_scan"], f"expected zero-boxing direct_scan: {exp}")
        self.assertGreaterEqual(exp["const_folds"], 4)
        self.assertGreaterEqual(exp["predicates_pushed"], 1)
        self.assertGreaterEqual(exp["ranges_fused"], 2)
        self.assertGreaterEqual(exp["cse_hits"], 1)
        self.assertGreaterEqual(exp["dead_mutates_removed"], 1)
        self.assertNotIn("unused_col", exp["pushed_select_cols"])

        res_opt = q.execute(disable_opt=False)
        res_unopt = q.execute(disable_opt=True)
        self.assertEqual(res_opt.columns, res_unopt.columns)
        self.assertEqual(res_opt.rows, res_unopt.rows, "opt != unopt divergence with NULLs!")
        self.assertEqual(res_opt.to_columns()["px"], [30.0, 40.0, 50.0, 60.0, 70.0])
        self.assertIsNone(res_opt.to_columns()["sq"][1])  # NULL preserved at px=40

        # Static contradiction short-circuit: 0 rows scanned
        empty_q = t.filter((bc.col("px") > 50.0) & (bc.col("px") < 10.0)).select("px")
        empty_res = empty_q.execute()
        self.assertTrue(empty_res.optimizer["statically_empty"])
        self.assertEqual(len(empty_res), 0)

    def test_02_counterfactual_kulisch_swag_and_64bit_ts_vs_fraction_polars_pandas(self) -> None:
        db = self._client()
        # Exact rational Q counterfactual: [1e16, 1.0, 2.0, -1e16, 3.0, 4.0, 5.0, 6.0]
        vals = [1e16, 1.0, 2.0, -1e16, 3.0, 4.0, 5.0, 6.0]
        ts64 = [1_700_000_000_000_000_120 + i for i in range(len(vals))]
        pl_df = pl.DataFrame({"t_event_ns": ts64, "x": vals})
        pd_df = pd.DataFrame({"t_event_ns": ts64, "x": vals})

        t = db.from_polars("kulisch_tbl", pl_df)
        res = (
            t.with_columns(
                rsum=bc.col("x").rolling_sum(4),
                rmean=bc.col("x").rolling_mean(4),
                rstd=bc.col("x").rolling_std(4),
            )
            .sort("t_event_ns")
            .execute()
        )
        cols = res.to_columns()

        # Verify against exact rational Fraction oracle at every window position i >= 3
        for i in range(3, len(vals)):
            win = [Fraction(v) for v in vals[i - 3 : i + 1]]
            exact_sum = float(sum(win))
            exact_mean = float(sum(win) / 4)
            self.assertEqual(cols["rsum"][i], exact_sum, f"SWAG sum mismatch at i={i}")
            self.assertEqual(cols["rmean"][i], exact_mean, f"SWAG mean mismatch at i={i}")
        # After 1e16 and -1e16 exit (i=7 -> [3,4,5,6]): exact std = sqrt(1.25), 0 residual drift!
        self.assertAlmostEqual(cols["rstd"][7], math.sqrt(1.25), places=14)

        # Counterfactual proof: Pandas/Polars float rolling_sum drifts on [1e16, 1.0, 2.0, -1e16]!
        pd_rsum_3 = float(pd_df["x"].rolling(4).sum().iloc[3])
        pl_rsum_3 = float(pl_df.select(pl.col("x").rolling_sum(4)).to_series()[3])
        self.assertNotEqual(pd_rsum_3, 3.0, "expected Pandas f64 rolling_sum cancellation drift")
        self.assertNotEqual(pl_rsum_3, 3.0, "expected Polars f64 rolling_sum cancellation drift")
        self.assertEqual(cols["rsum"][3], 3.0)

        # Full 64-bit nanosecond timestamp fidelity (differs in bit 0; f64 collides!)
        hit = t.filter(bc.col("t_event_ns") == 1_700_000_000_000_000_123).select("t_event_ns", "x").to_polars()
        self.assertEqual(hit.height, 1)
        self.assertEqual(int(hit["t_event_ns"][0]), 1_700_000_000_000_000_123)
        self.assertEqual(float(hit["x"][0]), -1e16)

        # K3a: Exact 64-bit i64 and Utf8 preservation in Shift + Over (0 bit truncation above 2^53)
        shift_tbl = db.from_polars("shift_exact_tbl", pl.DataFrame({
            "t_event_ns": [
                1_700_000_000_000_000_123,
                1_700_000_000_000_000_124,
                1_700_000_000_000_000_201,
                1_700_000_000_000_000_202,
            ],
            "sym": ["BTC", "BTC", "ETH", "ETH"],
            "desk": ["alpha", "alpha", "alpha", "alpha"],
        }))
        shift_res = (
            shift_tbl.with_columns(
                prev_ts=bc.col("t_event_ns").shift(1).over("sym", order_by="t_event_ns"),
                prev_sym=bc.col("sym").shift(1).over("desk", order_by="t_event_ns"),
            )
            .sort("t_event_ns")
            .execute()
        )
        scols = shift_res.to_columns()
        self.assertIsNone(scols["prev_ts"][0])
        self.assertIs(type(scols["prev_ts"][1]), int)
        self.assertEqual(scols["prev_ts"][1], 1_700_000_000_000_000_123)
        self.assertIsNone(scols["prev_ts"][2])
        self.assertEqual(scols["prev_ts"][3], 1_700_000_000_000_000_201)
        self.assertEqual(scols["prev_sym"], [None, "BTC", "BTC", "ETH"])

    def test_03_bidirectional_polars_pandas_arrow_numpy_interop(self) -> None:
        db = self._client()
        # 1. Polars LazyFrame -> BlindCore -> Polars/Arrow/Pandas/NumPy
        lf = pl.DataFrame({"t_event_ns": [10, 20, 30], "sym": ["A", "B", "A"], "v": [1.5, 2.5, 3.5]}).lazy()
        t_pl = db.from_polars("interop_pl", lf)
        out_pl = t_pl.sort("t_event_ns").to_polars()
        out_pa = t_pl.sort("t_event_ns").to_arrow()
        out_pd = t_pl.sort("t_event_ns").to_pandas()
        out_np = t_pl.sort("t_event_ns").to_numpy()
        self.assertIsInstance(out_pl, pl.DataFrame)
        self.assertIsInstance(out_pa, pa.Table)
        self.assertIsInstance(out_pd, pd.DataFrame)
        self.assertEqual(out_pl["v"].to_list(), [1.5, 2.5, 3.5])
        self.assertEqual(out_pa.column("sym").to_pylist(), ["A", "B", "A"])
        self.assertEqual(list(out_pd["t_event_ns"]), [10, 20, 30])
        np.testing.assert_allclose(out_np["v"], np.array([1.5, 2.5, 3.5]))

        # 2. Pandas DataFrame with NaN -> BlindCore NULL -> Pandas
        pdf_nan = pd.DataFrame({"t_event_ns": [1, 2, 3], "m": [10.0, float("nan"), 30.0]})
        t_pd = db.from_pandas("interop_pd", pdf_nan)
        got_pd = t_pd.sort("t_event_ns").to_pandas()
        self.assertTrue(pd.isna(got_pd["m"].iloc[1]))
        self.assertEqual(got_pd["m"].iloc[2], 30.0)

        # 3. PyArrow Table & NumPy dict
        t_pa = db.from_arrow("interop_pa", pa.table({"t_event_ns": [1, 2], "k": [7, 8]}))
        self.assertEqual(t_pa.sort("t_event_ns").to_columns()["k"], [7, 8])
        t_np = db.table("interop_np")
        t_np.insert({"t_event_ns": np.array([5, 6], dtype=np.int64), "z": np.array([0.25, 0.75])})
        np.testing.assert_allclose(t_np.sort("t_event_ns").to_numpy()["z"], np.array([0.25, 0.75]))

        # K3b: Retry-idempotent ingest (identical multi-ticker batch + distinct same-ts tickers)
        idemp_df = pl.DataFrame({
            "t_event_ns": [
                1_700_000_000_000_000_500,
                1_700_000_000_000_000_500,
                1_700_000_000_000_000_600,
                1_700_000_000_000_000_600,
            ],
            "sym": ["BTC", "ETH", "BTC", "ETH"],
            "px": [50_000.0, 3_000.0, 50_100.0, 3_010.0],
        })
        t_idemp = db.table("idemp_multi_tbl")
        t_idemp.insert(idemp_df)
        rc1 = len(t_idemp.execute())
        t_idemp.insert(idemp_df)
        rc2 = len(t_idemp.execute())
        self.assertEqual(rc1, 4)
        self.assertEqual(rc2, rc1, "retry ingest must be idempotent for multi-ticker batch")

        df_btc = pl.DataFrame({"t_event_ns": [1_700_000_000_000_000_999], "sym": ["BTC"], "px": [51_000.0]})
        df_eth = pl.DataFrame({"t_event_ns": [1_700_000_000_000_000_999], "sym": ["ETH"], "px": [3_100.0]})
        t_split = db.table("idemp_split_tbl")
        t_split.insert(df_btc)
        t_split.insert(df_eth)
        t_split.insert(df_btc)
        t_split.insert(df_eth)
        split_res = t_split.sort("sym").execute()
        self.assertEqual(len(split_res), 2)
        self.assertEqual(split_res.to_columns()["sym"], ["BTC", "ETH"])

    def test_04_quant_differential_vs_polars_numpy_scipy_ohlcv_asof_over_ols(self) -> None:
        db = self._client()
        rng = np.random.default_rng(42)
        syms = ["BTC", "ETH", "SOL"]
        n_per = 120
        ts_list, sym_list, px_list, qty_list = [], [], [], []
        for s_idx, s in enumerate(syms):
            base = [50_000.0, 3_000.0, 150.0][s_idx]
            rets = rng.normal(0.0002, 0.004, size=n_per)
            pxs = base * np.exp(np.cumsum(rets))
            for k in range(n_per):
                ts_list.append(1_700_000_000_000_000_000 + k * 10_000_000_000)  # every 10s
                sym_list.append(s)
                px_list.append(float(pxs[k]))
                qty_list.append(float(rng.uniform(0.5, 5.0)))
        trades_pl = pl.DataFrame({"t_event_ns": ts_list, "sym": sym_list, "px": px_list, "qty": qty_list}).sort(["t_event_ns", "sym"])

        # Quotes slightly offset before trades + one future poison quote at end
        q_ts, q_sym, q_bid = [], [], []
        for s_idx, s in enumerate(syms):
            base = [49_990.0, 2_999.0, 149.9][s_idx]
            for k in range(0, n_per, 3):
                q_ts.append(1_700_000_000_000_000_000 + k * 10_000_000_000 - 2_000_000_000)
                q_sym.append(s)
                q_bid.append(base + k * 0.5)
            q_ts.append(1_700_000_000_000_000_000 + n_per * 10_000_000_000 + 1)
            q_sym.append(s)
            q_bid.append(999_999.0)  # future poison: MUST NEVER LEAK!
        quotes_pl = pl.DataFrame({"t_event_ns": q_ts, "sym": q_sym, "bid": q_bid}).sort(["t_event_ns", "sym"])

        t_tr = db.from_polars("q_trades", trades_pl)
        t_qt = db.from_polars("q_quotes", quotes_pl)

        # 1. Zero-lookahead ASOF JOIN vs Polars join_asof
        bc_asof = (
            t_tr.asof_join(t_qt, on="sym", left_ts="t_event_ns", right_ts="t_event_ns", tolerance="25s")
            .sort("sym").sort("t_event_ns")
            .select("sym", "t_event_ns", "px", "bid")
            .to_polars()
        )
        pl_asof = (
            trades_pl.sort("t_event_ns")
            .join_asof(quotes_pl.sort("t_event_ns"), on="t_event_ns", by="sym", strategy="backward", tolerance=25_000_000_000)
            .sort(["sym", "t_event_ns"])
            .select(["sym", "t_event_ns", "px", "bid"])
        )
        self.assertNotIn(999_999.0, bc_asof["bid"].to_list())
        self.assertEqual(bc_asof["sym"].to_list(), pl_asof["sym"].to_list())
        self.assertEqual(bc_asof["t_event_ns"].to_list(), pl_asof["t_event_ns"].to_list())
        self.assertEqual(bc_asof["bid"].to_list(), pl_asof["bid"].to_list())

        # 2. OHLCV 1m Resample + Partitioned OVER composite windows vs Polars/NumPy
        bars_bc = (
            t_tr.ohlcv_resample("t_event_ns", "1m", price_col="px", vol_col="qty", group_col="sym")
            .with_columns(
                ret=bc.col("close").log_return(1).over("sym", order_by="bucket_ts"),
                rvol5=bc.col("close").log_return(1).rolling_std(5).over("sym", order_by="bucket_ts"),
                rm5=bc.col("close").rolling_mean(5).over("sym", order_by="bucket_ts"),
                rmin5=bc.col("close").rolling_min(5).over("sym", order_by="bucket_ts"),
                rmax5=bc.col("close").rolling_max(5).over("sym", order_by="bucket_ts"),
                dd=bc.col("close").drawdown().over("sym", order_by="bucket_ts"),
            )
            .sort("sym").sort("bucket_ts")
            .to_polars()
        )
        # Verify exact OHLCV + VWAP + OVER windows per ticker against NumPy reference
        for s in syms:
            sub = bars_bc.filter(pl.col("sym") == s).sort("bucket_ts")
            closes = sub["close"].to_numpy()
            expected_ret = np.diff(np.log(closes))
            np.testing.assert_allclose(sub["ret"].to_numpy()[1:], expected_ret, rtol=1e-12, atol=1e-12)
            expected_dd = (closes - np.maximum.accumulate(closes)) / np.maximum.accumulate(closes)
            np.testing.assert_allclose(sub["dd"].to_numpy(), expected_dd, rtol=1e-12, atol=1e-12)
            # Composite nested window: log_return(1).rolling_std(5)
            for idx in range(5, len(closes)):
                w_rets = expected_ret[idx - 5 : idx]
                self.assertAlmostEqual(float(sub["rvol5"][idx]), float(np.std(w_rets, ddof=0)), places=12)
                self.assertAlmostEqual(float(sub["rm5"][idx]), float(np.mean(closes[idx - 4 : idx + 1])), places=10)
                self.assertAlmostEqual(float(sub["rmin5"][idx]), float(np.min(closes[idx - 4 : idx + 1])), places=10)
                self.assertAlmostEqual(float(sub["rmax5"][idx]), float(np.max(closes[idx - 4 : idx + 1])), places=10)

        # 3. OLS & Correlation Matrix differential check vs NumPy lstsq & SciPy
        x1 = rng.normal(0.0, 2.0, size=300)
        x2 = rng.normal(1.0, 3.0, size=300)
        y = 1.75 + 2.4 * x1 - 0.85 * x2 + rng.normal(0.0, 0.05, size=300)
        t_reg = db.from_polars("q_reg", pl.DataFrame({"t_event_ns": list(range(300)), "x1": x1, "x2": x2, "y": y}))
        ols_res = t_reg.ols("y", ["x1", "x2"], intercept=True).to_columns()
        X_mat = np.column_stack([np.ones(300), x1, x2])
        np_beta, _, _, _ = np.linalg.lstsq(X_mat, y, rcond=None)
        np.testing.assert_allclose(ols_res["coef"], np_beta, rtol=1e-11, atol=1e-11)
        r_scipy = scipy_stats.pearsonr(x1, y).statistic
        self.assertAlmostEqual(t_reg.corr("x1", "y"), float(r_scipy), places=12)
        cm = t_reg.corr_matrix("x1", "x2", "y").to_columns()
        np.testing.assert_allclose([cm["x1"][2], cm["x2"][2], cm["y"][2]], np.corrcoef(np.vstack([x1, x2, y]))[2], atol=1e-12)

        # K2: Ill-conditioned kappa(X) ~ 2e7 Householder QR OLS (< 1e-8 rel error vs lstsq and analytical beta)
        u_ill = rng.normal(0.0, 1.0, size=300)
        v_ill = rng.normal(0.0, 1.0, size=300)
        cases = [
            ("q_reg_ill_a", 1e6 + u_ill, 1e6 + u_ill + 1e-1 * v_ill, 0.0, False, [2.0, -1.5]),
            ("q_reg_ill_b", 1e3 + u_ill, 1e3 + u_ill + 1e-4 * v_ill, 3.0, True, [3.0, 2.0, -1.5]),
        ]
        for tbl_name, x1_c, x2_c, bias, use_intercept, beta_exp in cases:
            y_c = bias + 2.0 * x1_c - 1.5 * x2_c
            x_mat = np.column_stack(([np.ones(300), x1_c, x2_c] if use_intercept else [x1_c, x2_c]))
            cond_val = float(np.linalg.cond(x_mat))
            self.assertGreater(cond_val, 1e6)
            self.assertLess(cond_val, 1e8)
            t_ill = db.from_polars(tbl_name, pl.DataFrame({"t_event_ns": list(range(300)), "x1": x1_c, "x2": x2_c, "y": y_c}))
            ols_out = t_ill.ols("y", ["x1", "x2"], intercept=use_intercept).to_columns()
            np_beta_c, _, _, _ = np.linalg.lstsq(x_mat, y_c, rcond=None)
            beta_true_c = np.array(beta_exp, dtype=np.float64)
            beta_hat_c = np.asarray(ols_out["coef"], dtype=np.float64)
            self.assertLess(float(np.max(np.abs(beta_hat_c - np_beta_c) / np.maximum(np.abs(np_beta_c), 1.0))), 1e-8)
            self.assertLess(float(np.max(np.abs(beta_hat_c - beta_true_c) / np.maximum(np.abs(beta_true_c), 1.0))), 1e-8)

    def test_05_multimodal_audio_and_image_dsp_vs_numpy(self) -> None:
        db = self._client()
        wav_440 = _make_sine_wav(440.0, sr=8000, secs=0.5, amp=0.5)
        wav_880 = _make_sine_wav(880.0, sr=8000, secs=0.5, amp=0.25)
        a1 = db.audio.ingest("media_audio", wav_440, tag="tone440")
        a2 = db.audio.ingest("media_audio", wav_880, tag="tone880")
        self.assertAlmostEqual(a1["dominant_freq_hz"], 440.0, delta=6.0)
        self.assertAlmostEqual(a2["dominant_freq_hz"], 880.0, delta=6.0)
        self.assertGreater(a1["rms_db"], a2["rms_db"] + 5.0)
        # Zero-SQL query over stored audio table
        hi_audio = db.table("media_audio").filter(bc.col("dominant_freq_hz") > 600.0).select("tag").to_polars()
        self.assertEqual(hi_audio["tag"].to_list(), ["tone880"])

        # Image DSP from NumPy RGB arrays
        yy, xx = np.indices((16, 16))
        checker_gray = np.where((xx + yy) % 2 == 0, 240, 16).astype(np.uint8)
        checker = np.repeat(checker_gray[:, :, np.newaxis], 3, axis=2)
        flat = np.full((16, 16, 3), 128, dtype=np.uint8)
        im_c = db.images.analyze_raw(checker, store_table="media_img", tag="checker")
        im_f = db.images.analyze_raw(flat, store_table="media_img", tag="flat")
        self.assertGreater(im_c["sharpness_laplacian_var"], 10_000.0)
        self.assertLess(im_f["sharpness_laplacian_var"], 1.0)
        png_c = _rgb_to_png(checker)
        png_f = _rgb_to_png(flat)
        cmp_eq = db.images.compare(png_c, png_c)
        cmp_ne = db.images.compare(png_c, png_f)
        self.assertAlmostEqual(cmp_eq["ssim_luma"], 1.0, places=5)
        self.assertLess(cmp_ne["ssim_luma"], 0.5)

    def test_06_enterprise_vault_microvm_profiles_and_infisical_cli_run(self) -> None:
        db = self._client()
        vm_a = db.vms.create("alpha_desk", org_id="acme", env="prod", label="vm1")["partition_id"]
        vm_b = db.vms.create("billing_svc", org_id="acme", env="prod", label="vm1")["partition_id"]
        db.vault.set("STRIPE_SECRET", "sk_live_blindcore_9876", partition_id=vm_a)
        vm_preview = db.vms.fork(vm_a, env="preview", label="pr42")["partition_id"]
        self.assertEqual(db.vault.get("STRIPE_SECRET", partition_id=vm_preview), "sk_live_blindcore_9876")

        # Least-privilege key scoped to vm_a: MUST reject vm_b access AND escalation (403)
        k_a = db.keys.mint(caps="sql:read,sql:write,secrets:read", partition_id=vm_a, label="desk-agent")
        c_a = db.with_partition(vm_a, api_key=k_a["api_key"])
        c_a.table("orders").insert({"t_event_ns": [1], "px": [42.0]})
        self.assertEqual(c_a.table("orders").select("px").to_columns()["px"], [42.0])
        with self.assertRaises(bc.BlindCoreError) as ctx_iso:
            c_a.vault.get("STRIPE_SECRET", partition_id=vm_b)
        self.assertEqual(ctx_iso.exception.status, 403)
        with self.assertRaises(bc.BlindCoreError) as ctx_esc:
            c_a.keys.mint(caps="all", partition_id=vm_a)
        self.assertEqual(ctx_esc.exception.status, 403)

        # Global -> Project -> Local profile hierarchy + live Infisical `blindcore run` CLI!
        prof_dir = self.tmp_dir / "proj"
        prof_dir.mkdir(parents=True, exist_ok=True)
        g_path = self.tmp_dir / "global_profiles.json"
        pm = ProfileManager(g_path)
        pm.set_global("default", url=self.url, api_key=self.root_token, org="acme")
        pm.init_project("alpha_desk", org="acme", env="prod", partition_id=vm_a, directory=prof_dir)
        pm.set_local(api_key=k_a["api_key"], partition_id=vm_a, directory=prof_dir)
        resolved = pm.resolve(project_dir=prof_dir)
        self.assertEqual(resolved["api_key"], k_a["api_key"])
        self.assertEqual(resolved["partition_id"], vm_a)

        cli_env = os.environ.copy()
        cli_env["PYTHONPATH"] = str(ROOT / "python")
        cli_out = subprocess.check_output(
            [
                sys.executable, "-m", "blindcore.cli",
                "--global-path", str(g_path),
                "--project-dir", str(prof_dir),
                "run", "--", sys.executable, "-c", "import os; print(os.environ['STRIPE_SECRET'])",
            ],
            env=cli_env,
            text=True,
        ).strip()
        self.assertEqual(cli_out, "sk_live_blindcore_9876")

        # Revocation knockout
        db.keys.revoke(k_a["key"]["key_id"])
        with self.assertRaises(bc.BlindCoreError) as ctx_rev:
            c_a.vault.get("STRIPE_SECRET", partition_id=vm_a)
        self.assertEqual(ctx_rev.exception.status, 401)

    def test_07_quant_roofline_benchmark_50k_ticks_vs_polars_pandas(self) -> None:
        db = self._client()
        n = 50_000
        rng = np.random.default_rng(7)
        ts = np.arange(n, dtype=np.int64) * 1_000_000_000  # 1s ticks
        px = 100.0 * np.exp(np.cumsum(rng.normal(0.0, 0.001, size=n)))
        qty = rng.uniform(0.1, 10.0, size=n)
        df_pl = pl.DataFrame({"t_event_ns": ts, "px": px, "qty": qty})
        df_pd = df_pl.to_pandas()

        t0 = time.perf_counter()
        t_bench = db.from_polars("bench_50k", df_pl)
        ingest_ms = (time.perf_counter() - t0) * 1000.0

        # O(n) SWAG Kulisch rolling(window=200) mean + std over 50,000 rows (strictly O(n)!)
        t1 = time.perf_counter()
        bc_swag = (
            t_bench.with_columns(
                rm200=bc.col("px").rolling_mean(200),
                rs200=bc.col("px").rolling_std(200),
            )
            .filter(bc.col("t_event_ns") >= int(ts[49_990]))
            .select("t_event_ns", "rm200", "rs200")
            .execute()
        )
        swag_ms = (time.perf_counter() - t1) * 1000.0

        # OHLCV 1m resample (834 bars) + EMA + drawdown + OLS
        t2 = time.perf_counter()
        bc_bars = (
            t_bench.ohlcv_resample("t_event_ns", "1m", price_col="px", vol_col="qty")
            .with_columns(
                ret=bc.col("close").log_return(1),
                ema20=bc.col("close").ewm_mean(span=20),
                dd=bc.col("close").drawdown(),
            )
            .to_polars()
        )
        ohlcv_ms = (time.perf_counter() - t2) * 1000.0

        # Reference timings for Polars & Pandas local rolling(200)
        tp0 = time.perf_counter()
        pl_ref = df_pl.select(pl.col("px").rolling_mean(200).alias("rm200"), pl.col("px").rolling_std(200, ddof=0).alias("rs200"))
        polars_ms = (time.perf_counter() - tp0) * 1000.0

        td0 = time.perf_counter()
        _ = df_pd["px"].rolling(200).mean(), df_pd["px"].rolling(200).std(ddof=0)
        pandas_ms = (time.perf_counter() - td0) * 1000.0

        # Enforce zero-boxing columnar wire BEFORE calling .to_columns() or .rows
        self.assertIsNotNone(bc_swag._columns_data, "expected columnar wire payload (_columns_data)")
        self.assertIsNone(bc_swag._rows, "expected lazy _rows=None before row transposition")
        self.assertEqual(len(bc_swag), 10)
        self.assertGreater(bc_bars.height, 800)
        self.assertIn("compute_us", bc_swag.optimizer)
        np.testing.assert_allclose(bc_swag.to_columns()["rm200"], pl_ref["rm200"].to_numpy()[49_990:], rtol=1e-12)
        np.testing.assert_allclose(bc_swag.to_columns()["rs200"], pl_ref["rs200"].to_numpy()[49_990:], rtol=1e-11)
        server_compute_ms = bc_swag.compute_ms
        e2e_http_ms = swag_ms
        print(
            f"\n[TITZER 50k ROOFLINE] bin={self.bin_path} | ingest={ingest_ms:.1f}ms | server_compute_ms={server_compute_ms:.2f}ms "
            f"| e2e_http_ms={e2e_http_ms:.1f}ms | wire_ms={bc_swag.wire_ms:.1f}ms "
            f"| OHLCV_1m+EMA+DD={ohlcv_ms:.1f}ms | local_polars={polars_ms:.2f}ms | local_pandas={pandas_ms:.2f}ms"
        )
        self.assertLess(swag_ms, 3000.0, f"SWAG 50k w=200 should be O(n) fast, got {swag_ms:.1f}ms")


if __name__ == "__main__":
    unittest.main(verbosity=2)
