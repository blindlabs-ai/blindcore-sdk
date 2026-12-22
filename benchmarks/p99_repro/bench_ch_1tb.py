#!/usr/bin/env python3
"""ClickHouse 27.1 cgroup v2 benchmark harness for 1B (100 GB raw) and 1TB (1,024 GB raw)
analytical workloads on AMD Ryzen 9 3900X + WORK_ROOT NVMe.

Writes runtime artifacts inside WORK_ROOT (configurable via BENCH_WORK_ROOT) and JSON/MD
receipts inside OUT_DIR (configurable via BENCH_OUT_DIR).
Enforces hard disk safety cap: never exceed 550 GiB used on WORK_ROOT (>= 170 GiB free).
"""

import argparse
import hashlib
import http.client
import json
import math
import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

WORK_ROOT = os.environ.get("BENCH_WORK_ROOT", "/tmp/bench_1tb")
CH_BIN = os.environ.get("CLICKHOUSE_BIN", os.path.join(WORK_ROOT, "bin", "clickhouse"))
GEN_BIN = os.environ.get("GEN_1TB_BIN", os.path.join(WORK_ROOT, "gen_1tb"))
OUT_DIR = os.environ.get("BENCH_OUT_DIR", os.path.dirname(os.path.abspath(__file__)))
OUT_JSON = os.path.join(OUT_DIR, "ryzen_1b_1tb_ch_results.json")

CH_HOST = "127.0.0.1"
CH_PORT = 18127
CH_TCP_PORT = 19007

SEED_HEX = "0xB11DC0AE20260001"
SEED_INT = 0xB11D_C0AE_2026_0001
CUSTOMERS_ROWS = 1_000_000
PRODUCTS_ROWS = 10_000

# Hard disk safety guardrails for WORK_ROOT (916 GiB total, ~193 GiB pre-existing).
MAX_DATA_USED_GIB = 550.0
MIN_DATA_FREE_GIB = 170.0

# Reference node pricing ($/hr) -- Ryzen 9 3900X recorded SEPARATELY from EPYC reference rate.
RYZEN_NODE_USD_PER_HR = 0.14
RYZEN_NODE_USD_PER_S = RYZEN_NODE_USD_PER_HR / 3600.0
EPYC_REF_USD_PER_HR = 0.20
EPYC_REF_USD_PER_S = EPYC_REF_USD_PER_HR / 3600.0

RYZEN_PRICING_FOOTNOTE = (
    "Ryzen 9 3900X (12C/24T, 128 GiB DDR4, Samsung 970 EVO 1TB NVMe) bare-metal node "
    "pricing modeled at $0.14/hr (~$100/mo dedicated server class, e.g. Hetzner AX-series / "
    "unmanaged bare-metal). Separate from EPYC suite $0.20/hr reference rate (also reported as "
    "epyc_ref_usd_per_1m for apples-to-apples rate normalization)."
)

GIB = 1024 * 1024 * 1024


def splitmix64(z):
    z = (z + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    return (z ^ (z >> 31)) & 0xFFFFFFFFFFFFFFFF


def disk_status(path=WORK_ROOT):
    u = shutil.disk_usage(path)
    return {
        "total_gib": round(u.total / GIB, 2),
        "used_gib": round(u.used / GIB, 2),
        "free_gib": round(u.free / GIB, 2),
    }


def check_disk_safe(label=""):
    st = disk_status(WORK_ROOT)
    if st["used_gib"] > MAX_DATA_USED_GIB or st["free_gib"] < MIN_DATA_FREE_GIB:
        raise RuntimeError(
            f"DISK SAFETY ABORT [{label}]: WORK_ROOT used={st['used_gib']} GiB (> {MAX_DATA_USED_GIB}), "
            f"free={st['free_gib']} GiB (< {MIN_DATA_FREE_GIB})"
        )
    return st


def dir_size_bytes(path):
    total = 0
    if not os.path.exists(path):
        return 0
    for root, _, files in os.walk(path):
        for fn in files:
            fp = os.path.join(root, fn)
            try:
                total += os.path.getsize(fp)
            except OSError:
                pass
    return total


def norm_val(v):
    if v is None:
        return "NULL"
    if isinstance(v, bool):
        return "1" if v else "0"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        if math.isfinite(v) and v == int(v) and abs(v) < 1e15:
            return str(int(v))
        return f"{v:.6f}"
    s = str(v).strip()
    try:
        return str(int(s))
    except ValueError:
        pass
    try:
        fv = float(s)
        if math.isfinite(fv) and fv == int(fv) and abs(fv) < 1e15:
            return str(int(fv))
        return f"{fv:.6f}"
    except ValueError:
        return s


def canonical_checksum(rows):
    h = hashlib.sha256()
    for row in rows:
        h.update(("\t".join(norm_val(c) for c in row) + "\n").encode("utf-8"))
    return h.hexdigest()


def pct_rank(sorted_vals, p):
    n = len(sorted_vals)
    if n == 0:
        return None
    idx = math.ceil(p * n) - 1
    return sorted_vals[max(0, min(n - 1, idx))]


def df_free_bytes(path=WORK_ROOT):
    out = subprocess.check_output(["df", "-B1", "--output=avail", path], text=True).splitlines()
    return int(out[-1].strip())


def du_sb_bytes(path):
    if not os.path.exists(path):
        return 0
    out = subprocess.check_output(["du", "-sb", path], text=True).split()
    return int(out[0])


def cost_usd_per_1m(qps, usd_per_s=RYZEN_NODE_USD_PER_S):
    if qps is None or qps <= 0.0:
        return None
    return round((1_000_000.0 / qps) * usd_per_s, 6)


def dual_denom_metrics(cold_ms_list, warm_ms_list, warm_elapsed_s=None):
    all_ms = list(cold_ms_list) + list(warm_ms_list)
    total_n = len(all_ms)
    total_s = sum(all_ms) / 1000.0
    ci_qps = (total_n / total_s) if total_s > 0.0 else 0.0

    w_n = len(warm_ms_list)
    if warm_elapsed_s is not None and warm_elapsed_s > 0.0:
        w_s = warm_elapsed_s
    else:
        w_s = sum(warm_ms_list) / 1000.0
    sw_qps = (w_n / w_s) if (w_n > 0 and w_s > 0.0) else 0.0

    return {
        "cold_inclusive_n": total_n,
        "cold_inclusive_total_s": round(total_s, 4),
        "cold_inclusive_qps": round(ci_qps, 4),
        "cold_inclusive_usd_per_1m": cost_usd_per_1m(ci_qps, RYZEN_NODE_USD_PER_S),
        "cold_inclusive_epyc_ref_usd_per_1m": cost_usd_per_1m(ci_qps, EPYC_REF_USD_PER_S),
        "steady_state_warm_n": w_n,
        "steady_state_warm_total_s": round(w_s, 4),
        "steady_state_warm_qps": round(sw_qps, 4),
        "steady_state_warm_usd_per_1m": cost_usd_per_1m(sw_qps, RYZEN_NODE_USD_PER_S),
        "steady_state_warm_epyc_ref_usd_per_1m": cost_usd_per_1m(sw_qps, EPYC_REF_USD_PER_S),
    }


def summarize_ms(vals_ms, errors=0, elapsed_s=None):
    n = len(vals_ms)
    if n == 0:
        return {
            "n_ok": 0,
            "errors": errors,
            "p50_ms": None,
            "p95_ms": None,
            "p99_ms": None,
            "min_ms": None,
            "max_ms": None,
            "mean_ms": None,
            "elapsed_s": round(elapsed_s, 4) if elapsed_s is not None else 0.0,
            "qps": 0.0,
            "cost_usd_per_1m_queries": None,
        }
    s = sorted(vals_ms)
    total_ms = sum(s)
    denom_s = elapsed_s if (elapsed_s is not None and elapsed_s > 0.0) else (total_ms / 1000.0)
    qps = (n / denom_s) if denom_s > 0.0 else 0.0
    return {
        "n_ok": n,
        "errors": errors,
        "p50_ms": round(pct_rank(s, 0.50), 3),
        "p95_ms": round(pct_rank(s, 0.95), 3),
        "p99_ms": round(pct_rank(s, 0.99), 3),
        "min_ms": round(s[0], 3),
        "max_ms": round(s[-1], 3),
        "mean_ms": round(total_ms / n, 3),
        "elapsed_s": round(denom_s, 4),
        "qps": round(qps, 4),
        "cost_usd_per_1m_queries": cost_usd_per_1m(qps),
    }


def drop_os_caches():
    subprocess.run(["sudo", "sh", "-c", "sync && echo 3 > /proc/sys/vm/drop_caches"], check=True)
    time.sleep(0.3)


def read_cgroup_stats(cg_dir):
    out = {
        "memory_max_bytes": None,
        "memory_swap_max_bytes": None,
        "memory_swap_current_bytes": None,
        "memory_current_bytes": None,
        "memory_peak_bytes": None,
        "anon_bytes": None,
        "file_bytes": None,
        "kernel_bytes": None,
        "oom_events": 0,
        "oom_kill_events": 0,
        "max_events": 0,
        "high_events": 0,
        "io_rbytes": 0,
        "io_wbytes": 0,
        "io_rios": 0,
        "io_wios": 0,
        "cpu_usage_usec": 0,
        "cpu_user_usec": 0,
        "cpu_system_usec": 0,
    }
    if not cg_dir or not os.path.isdir(cg_dir):
        return out

    def rtext(name):
        try:
            with open(os.path.join(cg_dir, name), "r", encoding="ascii") as f:
                return f.read().strip()
        except OSError:
            return None

    for key, fname in (
        ("memory_max_bytes", "memory.max"),
        ("memory_swap_max_bytes", "memory.swap.max"),
        ("memory_swap_current_bytes", "memory.swap.current"),
        ("memory_current_bytes", "memory.current"),
        ("memory_peak_bytes", "memory.peak"),
    ):
        txt = rtext(fname)
        if txt is not None and txt != "max":
            try:
                out[key] = int(txt)
            except ValueError:
                pass

    mstat = rtext("memory.stat")
    if mstat:
        kv = {}
        for line in mstat.splitlines():
            parts = line.split()
            if len(parts) == 2:
                try:
                    kv[parts[0]] = int(parts[1])
                except ValueError:
                    pass
        out["anon_bytes"] = kv.get("anon")
        out["file_bytes"] = kv.get("file")
        out["kernel_bytes"] = kv.get("kernel")

    mev = rtext("memory.events")
    if mev:
        for line in mev.splitlines():
            parts = line.split()
            if len(parts) == 2:
                try:
                    iv = int(parts[1])
                except ValueError:
                    continue
                if parts[0] == "oom":
                    out["oom_events"] = iv
                elif parts[0] == "oom_kill":
                    out["oom_kill_events"] = iv
                elif parts[0] == "max":
                    out["max_events"] = iv
                elif parts[0] == "high":
                    out["high_events"] = iv

    iostat = rtext("io.stat")
    if iostat:
        for line in iostat.splitlines():
            for tok in line.split()[1:]:
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    try:
                        iv = int(v)
                    except ValueError:
                        continue
                    if k == "rbytes":
                        out["io_rbytes"] += iv
                    elif k == "wbytes":
                        out["io_wbytes"] += iv
                    elif k == "rios":
                        out["io_rios"] += iv
                    elif k == "wios":
                        out["io_wios"] += iv

    cstat = rtext("cpu.stat")
    if cstat:
        for line in cstat.splitlines():
            parts = line.split()
            if len(parts) == 2:
                try:
                    iv = int(parts[1])
                except ValueError:
                    continue
                if parts[0] == "usage_usec":
                    out["cpu_usage_usec"] = iv
                elif parts[0] == "user_usec":
                    out["cpu_user_usec"] = iv
                elif parts[0] == "system_usec":
                    out["cpu_system_usec"] = iv
    return out


class CgroupSampler:
    def __init__(self, cg_dir, interval_s=0.10):
        self.cg_dir = cg_dir
        self.interval_s = interval_s
        self.stop_ev = threading.Event()
        self.peak_total = 0
        self.peak_anon = 0
        self.peak_file = 0
        self.peak_kernel = 0
        self.peak_swap = 0
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _sample(self):
        st = read_cgroup_stats(self.cg_dir)
        for attr, key in (
            ("peak_total", "memory_peak_bytes"),
            ("peak_total", "memory_current_bytes"),
            ("peak_anon", "anon_bytes"),
            ("peak_file", "file_bytes"),
            ("peak_kernel", "kernel_bytes"),
            ("peak_swap", "memory_swap_current_bytes"),
        ):
            v = st.get(key)
            if v is not None and v > getattr(self, attr):
                setattr(self, attr, v)

    def _run(self):
        while not self.stop_ev.is_set():
            self._sample()
            self.stop_ev.wait(self.interval_s)
        self._sample()

    def start(self):
        self._sample()
        self.thread.start()

    def stop(self):
        self.stop_ev.set()
        self.thread.join(timeout=2.0)
        self._sample()
        return {
            "peak_total_mib": round(self.peak_total / (1024 * 1024), 2),
            "peak_anon_mib": round(self.peak_anon / (1024 * 1024), 2),
            "peak_file_mib": round(self.peak_file / (1024 * 1024), 2),
            "peak_kernel_mib": round(self.peak_kernel / (1024 * 1024), 2),
            "peak_swap_bytes": self.peak_swap,
        }


def cgroup_delta(before, after, sampler_peaks):
    cpu_s = max(0, after["cpu_usage_usec"] - before["cpu_usage_usec"]) / 1e6
    swap_max = after["memory_swap_max_bytes"]
    swap_cur = after["memory_swap_current_bytes"]
    peak_swap = sampler_peaks["peak_swap_bytes"]
    return {
        "memory_max_gib": round(after["memory_max_bytes"] / GIB, 3) if after["memory_max_bytes"] else None,
        "memory_swap_max_bytes": swap_max,
        "memory_swap_current_bytes": swap_cur,
        "memory_swap_peak_bytes": peak_swap,
        "swap_strict_zero": (swap_max == 0 and (swap_cur in (0, None)) and peak_swap == 0),
        "peak_total_mib": sampler_peaks["peak_total_mib"],
        "peak_anon_mib": sampler_peaks["peak_anon_mib"],
        "peak_file_mib": sampler_peaks["peak_file_mib"],
        "peak_kernel_mib": sampler_peaks["peak_kernel_mib"],
        "io_read_mib": round(max(0, after["io_rbytes"] - before["io_rbytes"]) / (1024 * 1024), 2),
        "io_write_mib": round(max(0, after["io_wbytes"] - before["io_wbytes"]) / (1024 * 1024), 2),
        "io_rios": max(0, after["io_rios"] - before["io_rios"]),
        "io_wios": max(0, after["io_wios"] - before["io_wios"]),
        "cpu_s": round(cpu_s, 4),
        "oom_events": max(0, after["oom_events"] - before["oom_events"]),
        "oom_kill_events": max(0, after["oom_kill_events"] - before["oom_kill_events"]),
        "max_events": max(0, after["max_events"] - before["max_events"]),
    }


def ch_settings_for_budget(mem_bytes, max_threads, max_exec_s):
    return {
        "max_server_memory_usage": int(0.85 * mem_bytes),
        "max_memory_usage": int(0.65 * mem_bytes),
        "max_bytes_before_external_group_by": int(0.30 * mem_bytes),
        "max_bytes_before_external_sort": int(0.30 * mem_bytes),
        "max_concurrent_queries": 1000,
        "max_connections": 2048,
        "use_query_cache": 0,
        "max_threads": int(max_threads),
        "max_execution_time": int(max_exec_s),
        "keep_alive_timeout": 120,
    }


def write_ch_config(data_dir, cfg_path, mem_bytes, max_threads, max_exec_s, max_merge_bytes=None):
    os.makedirs(data_dir, exist_ok=True)
    os.makedirs(os.path.dirname(cfg_path), exist_ok=True)
    for sub in ("tmp", "user_files", "format_schemas", "logs"):
        os.makedirs(os.path.join(data_dir, sub), exist_ok=True)

    if mem_bytes is None:
        settings = {
            "max_server_memory_usage": 0,
            "max_memory_usage": 40_000_000_000,
            "max_bytes_before_external_group_by": 20_000_000_000,
            "max_bytes_before_external_sort": 20_000_000_000,
            "max_concurrent_queries": 1000,
            "max_connections": 2048,
            "use_query_cache": 0,
            "max_threads": int(max_threads),
            "max_execution_time": int(max_exec_s),
            "keep_alive_timeout": 120,
        }
    else:
        settings = ch_settings_for_budget(mem_bytes, max_threads, max_exec_s)

    merge_xml = ""
    if max_merge_bytes is not None:
        merge_xml = f"""
  <merge_tree>
    <max_bytes_to_merge_at_max_space_in_pool>{int(max_merge_bytes)}</max_bytes_to_merge_at_max_space_in_pool>
    <old_parts_lifetime>30</old_parts_lifetime>
    <max_suspicious_broken_parts>100</max_suspicious_broken_parts>
  </merge_tree>"""
    else:
        merge_xml = """
  <merge_tree>
    <old_parts_lifetime>30</old_parts_lifetime>
  </merge_tree>"""

    xml = f"""<clickhouse>
  <logger>
    <level>warning</level>
    <log>{data_dir}/logs/clickhouse-server.log</log>
    <errorlog>{data_dir}/logs/clickhouse-server.err.log</errorlog>
    <size>50M</size>
    <count>1</count>
  </logger>
  <http_port>{CH_PORT}</http_port>
  <tcp_port>{CH_TCP_PORT}</tcp_port>
  <listen_host>{CH_HOST}</listen_host>
  <path>{data_dir}/</path>
  <tmp_path>{data_dir}/tmp/</tmp_path>
  <user_files_path>{data_dir}/user_files/</user_files_path>
  <format_schema_path>{data_dir}/format_schemas/</format_schema_path>
  <max_connections>{settings['max_connections']}</max_connections>
  <max_concurrent_queries>{settings['max_concurrent_queries']}</max_concurrent_queries>
  <max_server_memory_usage>{settings['max_server_memory_usage']}</max_server_memory_usage>
  <keep_alive_timeout>{settings['keep_alive_timeout']}</keep_alive_timeout>
  <users>
    <default>
      <password></password>
      <networks><ip>127.0.0.1</ip></networks>
      <profile>default</profile>
      <quota>default</quota>
    </default>
  </users>
  <profiles>
    <default>
      <use_query_cache>{settings['use_query_cache']}</use_query_cache>
      <max_threads>{settings['max_threads']}</max_threads>
      <max_memory_usage>{settings['max_memory_usage']}</max_memory_usage>
      <max_bytes_before_external_group_by>{settings['max_bytes_before_external_group_by']}</max_bytes_before_external_group_by>
      <max_bytes_before_external_sort>{settings['max_bytes_before_external_sort']}</max_bytes_before_external_sort>
      <max_execution_time>{settings['max_execution_time']}</max_execution_time>
    </default>
  </profiles>
  <quotas><default/></quotas>{merge_xml}
</clickhouse>
"""
    with open(cfg_path, "w", encoding="ascii") as f:
        f.write(xml)
    return settings


def start_ch(tag, cfg_path, mem_str=None, log_path=None):
    unit = f"ch1tb-{tag}-{int(time.time() * 1000)}"
    inner = f"{CH_BIN} server --config-file={cfg_path}"
    if mem_str is not None:
        cg_dir = f"/sys/fs/cgroup/system.slice/{unit}.scope"
        cmd = (
            f"exec sudo bash -c 'ulimit -n 65536 && exec systemd-run --uid=a112 --gid=a112 --unit={unit} --scope "
            f"-p MemoryMax={mem_str} -p MemorySwapMax=0 -p IOAccounting=yes -p CPUAccounting=yes "
            f"{inner}'"
        )
    else:
        cg_dir = None
        cmd = f"ulimit -n 65536 && exec {inner}"

    out_f = open(log_path, "wb") if log_path else subprocess.DEVNULL
    try:
        proc = subprocess.Popen(["bash", "-c", cmd], stdout=out_f, stderr=out_f)
    finally:
        if log_path and out_f is not subprocess.DEVNULL:
            out_f.close()

    # Wait until HTTP ping returns Ok.
    deadline = time.time() + 90.0
    ready = False
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"ClickHouse exited early with code {proc.returncode} (log: {log_path})")
        try:
            conn = http.client.HTTPConnection(CH_HOST, CH_PORT, timeout=2)
            conn.request("GET", "/ping")
            resp = conn.getresponse()
            body = resp.read()
            conn.close()
            if resp.status == 200 and b"Ok" in body:
                ready = True
                break
        except OSError:
            pass
        time.sleep(0.25)
    if not ready:
        stop_ch(proc, unit)
        raise RuntimeError(f"ClickHouse failed to become ready within 90s (log: {log_path})")
    return proc, unit, cg_dir


def stop_ch(proc, unit):
    if unit:
        subprocess.run(["sudo", "systemctl", "stop", f"{unit}.scope"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if proc is not None and proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=10)
        except Exception:
            try:
                proc.kill()
                proc.wait(timeout=5)
            except Exception:
                pass
    if unit:
        subprocess.run(["sudo", "systemctl", "reset-failed", f"{unit}.scope"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # Give kernel a brief moment to release locks.
    time.sleep(0.4)


def ch_query(sql, fmt="JSONCompact", timeout_s=1800, conn=None):
    full_sql = f"{sql} FORMAT {fmt}" if fmt else sql
    own_conn = conn is None
    if own_conn:
        conn = http.client.HTTPConnection(CH_HOST, CH_PORT, timeout=timeout_s)
    t0 = time.perf_counter()
    try:
        conn.request("POST", "/", body=full_sql.encode("utf-8"), headers={"Content-Type": "text/plain"})
        resp = conn.getresponse()
        body = resp.read()
        dt_ms = (time.perf_counter() - t0) * 1000.0
        if resp.status != 200:
            raise RuntimeError(f"CH HTTP {resp.status}: {body.decode('utf-8', errors='replace')[:800]}")
        return body, dt_ms
    finally:
        if own_conn:
            conn.close()


def ch_ddl(sql):
    ch_query(sql, fmt=None, timeout_s=600)


def load_dataset(name, data_dir, cfg_path, n_rows, payload_len, rand_bytes, streams, gen_threads_per_stream, max_threads, optimize_final, max_merge_bytes):
    check_disk_safe(f"pre-load-{name}")
    if os.path.exists(data_dir):
        shutil.rmtree(data_dir)
    os.makedirs(data_dir, exist_ok=True)

    # KS-2: enforce MemorySwapMax=0 during ingest too via a 64G cgroup v2 scope.
    ingest_mem_bytes = 64 * GIB
    write_ch_config(data_dir, cfg_path, mem_bytes=ingest_mem_bytes, max_threads=max_threads, max_exec_s=3600, max_merge_bytes=max_merge_bytes)
    log_path = os.path.join(WORK_ROOT, f"load_{name}.log")
    proc, unit, cg_dir = start_ch(f"load-{name}", cfg_path, mem_str="64G", log_path=log_path)
    ingest_cg_before = read_cgroup_stats(cg_dir)
    ingest_sampler = CgroupSampler(cg_dir, interval_s=0.50)
    ingest_sampler.start()

    stop_monitor = threading.Event()
    peak_used_gib = [disk_status()["used_gib"]]
    disk_err = [None]

    def monitor_disk():
        while not stop_monitor.is_set():
            st = disk_status()
            if st["used_gib"] > peak_used_gib[0]:
                peak_used_gib[0] = st["used_gib"]
            if st["used_gib"] > MAX_DATA_USED_GIB or st["free_gib"] < MIN_DATA_FREE_GIB:
                disk_err[0] = f"DISK SAFETY TRIGGERED during load {name}: used={st['used_gib']} free={st['free_gib']}"
                stop_monitor.set()
                break
            stop_monitor.wait(2.0)

    mon_t = threading.Thread(target=monitor_disk, daemon=True)
    mon_t.start()

    t_load0 = time.perf_counter()
    try:
        print(f"[{name}] Creating tables...", flush=True)
        ch_ddl("""
            CREATE TABLE events (
                id Int64,
                customer_id Int64,
                product_id Int64,
                region Int64,
                amount Int64,
                ts_ms Int64,
                metric_a Int64,
                metric_b Int64,
                payload String
            ) ENGINE = MergeTree ORDER BY id
        """)
        ch_ddl("CREATE TABLE customers (id Int64, region Int64, tier Int64) ENGINE = MergeTree ORDER BY id")
        ch_ddl("CREATE TABLE products (id Int64, category Int64, price Int64) ENGINE = MergeTree ORDER BY id")

        print(f"[{name}] Loading customers ({CUSTOMERS_ROWS:,}) and products ({PRODUCTS_ROWS:,})...", flush=True)
        subprocess.run(
            f"{GEN_BIN} customers --count {CUSTOMERS_ROWS} | {CH_BIN} client --host {CH_HOST} --port {CH_TCP_PORT} --query='INSERT INTO customers FORMAT RowBinary'",
            shell=True, check=True,
        )
        subprocess.run(
            f"{GEN_BIN} products --count {PRODUCTS_ROWS} | {CH_BIN} client --host {CH_HOST} --port {CH_TCP_PORT} --query='INSERT INTO products FORMAT RowBinary'",
            shell=True, check=True,
        )
        ch_ddl("OPTIMIZE TABLE customers FINAL")
        ch_ddl("OPTIMIZE TABLE products FINAL")

        print(f"[{name}] Loading events ({n_rows:,} rows, P={payload_len}, R={rand_bytes}, streams={streams}, gen_threads={gen_threads_per_stream})...", flush=True)
        chunk = (n_rows + streams - 1) // streams
        ranges = []
        for s_idx in range(streams):
            s = s_idx * chunk
            e = min(n_rows, (s_idx + 1) * chunk)
            if s < e:
                ranges.append((s_idx, s, e))

        def run_stream(item):
            s_idx, s, e = item
            cmd = (
                f"{GEN_BIN} events --seed {SEED_HEX} --start {s} --end {e} "
                f"--payload-len {payload_len} --rand-bytes {rand_bytes} --threads {gen_threads_per_stream} --chunk-rows 16384 | "
                f"{CH_BIN} client --host {CH_HOST} --port {CH_TCP_PORT} "
                f"--max_insert_threads=2 --min_insert_block_size_rows=1048576 --min_insert_block_size_bytes=268435456 "
                f"--query='INSERT INTO events FORMAT RowBinary'"
            )
            t0 = time.perf_counter()
            subprocess.run(cmd, shell=True, check=True)
            dt = time.perf_counter() - t0
            print(f"  [{name}] stream {s_idx} [{s:,}..{e:,}) done in {dt:.1f}s (disk used={disk_status()['used_gib']} GiB, free={disk_status()['free_gib']} GiB)", flush=True)

        with ThreadPoolExecutor(max_workers=streams) as ex:
            futs = [ex.submit(run_stream, r) for r in ranges]
            for f in futs:
                f.result()
                if disk_err[0]:
                    raise RuntimeError(disk_err[0])

        t_insert_s = time.perf_counter() - t_load0

        if optimize_final:
            check_disk_safe(f"pre-optimize-{name}")
            print(f"[{name}] Running OPTIMIZE TABLE events FINAL...", flush=True)
            t_opt0 = time.perf_counter()
            ch_ddl("OPTIMIZE TABLE events FINAL")
            t_opt_s = time.perf_counter() - t_opt0
        else:
            t_opt_s = 0.0

        # Wait briefly for any tiny background merges to settle.
        time.sleep(2.0)

        parts_body, _ = ch_query(
            "SELECT count(), sum(rows), sum(data_uncompressed_bytes), sum(data_compressed_bytes), sum(bytes_on_disk) "
            "FROM system.parts WHERE table = 'events' AND active",
            fmt="JSONCompact",
        )
        p_row = json.loads(parts_body)["data"][0]
        parts_count, rows_loaded, uncomp_b, comp_b, disk_b = [int(x) for x in p_row]
        if rows_loaded != n_rows:
            raise RuntimeError(f"Row count mismatch after load: expected {n_rows}, got {rows_loaded}")

        dim_body, _ = ch_query(
            "SELECT table, sum(rows), sum(bytes_on_disk) FROM system.parts "
            "WHERE table IN ('customers', 'products') AND active GROUP BY table ORDER BY table",
            fmt="JSONCompact",
        )
        dim_stats = {r[0]: {"rows": int(r[1]), "bytes_on_disk": int(r[2])} for r in json.loads(dim_body)["data"]}

        codec_body, _ = ch_query(
            "SELECT default_compression_codec, count(), sum(rows), sum(bytes_on_disk) "
            "FROM system.parts WHERE table = 'events' AND active GROUP BY default_compression_codec ORDER BY sum(bytes_on_disk) DESC",
            fmt="JSONCompact",
        )
        codecs = [
            {"codec": r[0], "parts": int(r[1]), "rows": int(r[2]), "bytes_on_disk": int(r[3])}
            for r in json.loads(codec_body)["data"]
        ]

        # Wait for old_parts_lifetime purge if needed so du -sb reflects steady active footprint.
        time.sleep(35.0)
        dir_bytes = du_sb_bytes(data_dir)
        dst = disk_status()
        df_free_b = df_free_bytes(WORK_ROOT)
        raw_logical_bytes = n_rows * (64 + payload_len)
        total_load_s = time.perf_counter() - t_load0
        ingest_peaks = ingest_sampler.stop()
        ingest_cg_after = read_cgroup_stats(cg_dir)
        ingest_cg_stats = cgroup_delta(ingest_cg_before, ingest_cg_after, ingest_peaks)

        r_lz4_vs_events_disk = round(raw_logical_bytes / max(disk_b, 1), 3)
        r_lz4_vs_du_sb = round(raw_logical_bytes / max(dir_bytes, 1), 3)

        info = {
            "dataset": name,
            "seed": SEED_HEX,
            "rows": rows_loaded,
            "payload_len_bytes": payload_len,
            "rand_hex_bytes": rand_bytes,
            "raw_row_bytes": 64 + payload_len,
            "raw_logical_bytes": raw_logical_bytes,
            "raw_logical_gb": round(raw_logical_bytes / 1e9, 3),
            "raw_logical_gib": round(raw_logical_bytes / GIB, 3),
            "insert_time_s": round(t_insert_s, 2),
            "optimize_final": bool(optimize_final),
            "optimize_time_s": round(t_opt_s, 2),
            "total_load_time_s": round(total_load_s, 2),
            "insert_raw_gb_per_s": round((raw_logical_bytes / 1e9) / max(t_insert_s, 0.001), 3),
            "events_active_parts": parts_count,
            "events_codecs": codecs,
            "events_uncompressed_bytes": uncomp_b,
            "events_compressed_bytes": comp_b,
            "events_bytes_on_disk": disk_b,
            "events_gb_on_disk": round(disk_b / 1e9, 3),
            "events_gib_on_disk": round(disk_b / GIB, 3),
            "du_sb_bytes": dir_bytes,
            "total_data_dir_gib": round(dir_bytes / GIB, 3),
            "compression_ratio_vs_raw_logical": r_lz4_vs_events_disk,
            "compression_ratio_vs_du_sb": r_lz4_vs_du_sb,
            "compression_ratio_vs_ch_uncomp": round(uncomp_b / max(disk_b, 1), 3),
            "dimensions": dim_stats,
            "ingest_cgroup": ingest_cg_stats,
            "peak_mnt_data_used_gib": round(peak_used_gib[0], 2),
            "post_load_df_free_bytes": df_free_b,
            "post_load_disk": dst,
        }
        print(f"[{name}] LOAD DONE: {json.dumps(info, indent=2)}", flush=True)
        return info
    finally:
        stop_monitor.set()
        mon_t.join(timeout=2.0)
        try:
            ingest_sampler.stop()
        except Exception:
            pass
        stop_ch(proc, unit)


def make_pk_keys(n_rows, count=100):
    keys = []
    for i in range(count):
        k = splitmix64(0xCAFE_BABE_1234_5678 ^ (i * 0x9E3779B97F4A7C15)) % n_rows
        keys.append(int(k))
    return keys


def make_queries():
    return [
        ("Q1_COUNT_STAR", "SELECT COUNT(*) FROM events"),
        ("Q2_FILTERED_AGG", "SELECT region, COUNT(*), SUM(amount) FROM events WHERE amount > 500 GROUP BY region ORDER BY region"),
        (
            "Q3_3WAY_JOIN",
            "SELECT c.tier, p.category, COUNT(*), SUM(e.amount) "
            "FROM events e "
            "JOIN customers c ON e.customer_id = c.id "
            "JOIN products p ON e.product_id = p.id "
            "WHERE e.region = 3 "
            "GROUP BY c.tier, p.category "
            "ORDER BY c.tier, p.category",
        ),
        (
            "Q4_1M_GROUPS_TOP50",
            "SELECT customer_id, COUNT(*), SUM(amount) FROM events "
            "GROUP BY customer_id "
            "ORDER BY SUM(amount) DESC, customer_id ASC "
            "LIMIT 50",
        ),
    ]


def run_shape_in_cgroup(suite_name, data_dir, cfg_path, mem_str, mem_bytes, max_threads, max_exec_s, q_name, sql, warm_runs):
    drop_os_caches()
    settings = write_ch_config(data_dir, cfg_path, mem_bytes=mem_bytes, max_threads=max_threads, max_exec_s=max_exec_s)
    log_path = os.path.join(WORK_ROOT, f"run_{suite_name}_{mem_str}_{q_name}.log")
    proc, unit, cg_dir = start_ch(f"{suite_name}-{mem_str}-{q_name}", cfg_path, mem_str=mem_str, log_path=log_path)

    res = {
        "query": q_name,
        "sql": sql,
        "memory_limit": mem_str,
        "memory_limit_bytes": mem_bytes,
        "ch_settings": settings,
        "cold_ms": None,
        "cold_ok": False,
        "cold_error": None,
        "sha256": None,
        "row_count": None,
        "sample_rows": None,
        "warm": None,
        "warm_ms_list": [],
        "cold_cgroup": None,
        "warm_cgroup": None,
        "oom": False,
    }
    try:
        # Cold run
        cg_before = read_cgroup_stats(cg_dir)
        sampler = CgroupSampler(cg_dir, interval_s=0.10)
        sampler.start()
        try:
            raw, dt_ms = ch_query(sql, fmt="JSONCompact", timeout_s=max_exec_s + 30)
            rows = json.loads(raw)["data"]
            res["cold_ms"] = round(dt_ms, 3)
            res["cold_ok"] = True
            res["sha256"] = canonical_checksum(rows)
            res["row_count"] = len(rows)
            res["sample_rows"] = rows[:3]
        except Exception as e:
            res["cold_error"] = str(e)[:500]
        finally:
            peaks = sampler.stop()
            cg_after = read_cgroup_stats(cg_dir)
            res["cold_cgroup"] = cgroup_delta(cg_before, cg_after, peaks)
            if res["cold_cgroup"]["oom_kill_events"] > 0 or proc.poll() is not None:
                res["oom"] = True

        # Warm runs (skip if cold failed or timed out > 120s only do 1 warm unless warm_runs specified)
        if res["cold_ok"] and not res["oom"] and warm_runs > 0:
            actual_warm = warm_runs
            if res["cold_ms"] > 120_000:
                actual_warm = min(warm_runs, 1)
            elif res["cold_ms"] > 30_000:
                actual_warm = min(warm_runs, 2)

            warm_vals = []
            warm_errs = 0
            cg_w_before = read_cgroup_stats(cg_dir)
            w_sampler = CgroupSampler(cg_dir, interval_s=0.10)
            w_sampler.start()
            t_w0 = time.perf_counter()
            conn = http.client.HTTPConnection(CH_HOST, CH_PORT, timeout=max_exec_s + 30)
            try:
                for _ in range(actual_warm):
                    try:
                        w_raw, w_ms = ch_query(sql, fmt="JSONCompact", timeout_s=max_exec_s + 30, conn=conn)
                        w_rows = json.loads(w_raw)["data"]
                        w_sha = canonical_checksum(w_rows)
                        if w_sha != res["sha256"]:
                            raise RuntimeError(f"CHECKSUM DRIFT cold={res['sha256']} warm={w_sha}")
                        warm_vals.append(w_ms)
                    except Exception as e:
                        warm_errs += 1
                        res["warm_error"] = str(e)[:500]
                        break
            finally:
                try:
                    conn.close()
                except Exception:
                    pass
                w_elapsed = time.perf_counter() - t_w0
                w_peaks = w_sampler.stop()
                cg_w_after = read_cgroup_stats(cg_dir)
                res["warm_cgroup"] = cgroup_delta(cg_w_before, cg_w_after, w_peaks)
                if res["warm_cgroup"]["oom_kill_events"] > 0:
                    res["oom"] = True
            res["warm_ms_list"] = [round(x, 3) for x in warm_vals]
            res["warm"] = summarize_ms(warm_vals, errors=warm_errs, elapsed_s=w_elapsed)
            res["dual_denom"] = dual_denom_metrics([res["cold_ms"]], warm_vals, warm_elapsed_s=w_elapsed)
        elif res["cold_ok"] and res["cold_ms"] is not None:
            res["dual_denom"] = dual_denom_metrics([res["cold_ms"]], [], warm_elapsed_s=0.0)
    finally:
        stop_ch(proc, unit)

    print(
        f"  [{suite_name} @ {mem_str}] {q_name}: ok={res['cold_ok']} cold={res['cold_ms']}ms "
        f"warm_p50={res['warm']['p50_ms'] if res['warm'] else None}ms "
        f"peak={res['cold_cgroup']['peak_total_mib']}MiB (anon={res['cold_cgroup']['peak_anon_mib']}, file={res['cold_cgroup']['peak_file_mib']}) "
        f"io_r={res['cold_cgroup']['io_read_mib']}MiB oom={res['oom']} sha={res['sha256'][:12] if res['sha256'] else None}",
        flush=True,
    )
    return res


def run_pk_lookup_in_cgroup(suite_name, data_dir, cfg_path, mem_str, mem_bytes, max_threads, max_exec_s, n_rows, n_keys=100):
    keys = make_pk_keys(n_rows, count=n_keys)
    drop_os_caches()
    settings = write_ch_config(data_dir, cfg_path, mem_bytes=mem_bytes, max_threads=max_threads, max_exec_s=max_exec_s)
    log_path = os.path.join(WORK_ROOT, f"run_{suite_name}_{mem_str}_Q5_PK_LOOKUP.log")
    proc, unit, cg_dir = start_ch(f"{suite_name}-{mem_str}-Q5", cfg_path, mem_str=mem_str, log_path=log_path)

    res = {
        "query": "Q5_PK_LOOKUP",
        "sql_template": "SELECT id, customer_id, product_id, region, amount FROM events WHERE id = <k>",
        "n_keys": n_keys,
        "first_5_keys": keys[:5],
        "memory_limit": mem_str,
        "memory_limit_bytes": mem_bytes,
        "ch_settings": settings,
        "cold_first_ms": None,
        "cold_pass": None,
        "warm_pass": None,
        "sha256": None,
        "row_count": 0,
        "sample_rows": [],
        "cold_cgroup": None,
        "warm_cgroup": None,
        "oom": False,
    }
    try:
        # Cold pass (OS page cache freshly dropped)
        all_rows_cold = []
        cold_ms = []
        cold_errs = 0
        cg_before = read_cgroup_stats(cg_dir)
        sampler = CgroupSampler(cg_dir, interval_s=0.10)
        sampler.start()
        t0 = time.perf_counter()
        conn = http.client.HTTPConnection(CH_HOST, CH_PORT, timeout=60)
        try:
            for k in keys:
                sql = f"SELECT id, customer_id, product_id, region, amount FROM events WHERE id = {k}"
                try:
                    raw, dt_ms = ch_query(sql, fmt="JSONCompact", timeout_s=60, conn=conn)
                    rows = json.loads(raw)["data"]
                    all_rows_cold.extend(rows)
                    cold_ms.append(dt_ms)
                except Exception as e:
                    cold_errs += 1
                    res["cold_error"] = str(e)[:500]
                    break
        finally:
            try:
                conn.close()
            except Exception:
                pass
            c_elapsed = time.perf_counter() - t0
            peaks = sampler.stop()
            cg_after = read_cgroup_stats(cg_dir)
            res["cold_cgroup"] = cgroup_delta(cg_before, cg_after, peaks)
            if res["cold_cgroup"]["oom_kill_events"] > 0:
                res["oom"] = True

        res["cold_first_ms"] = round(cold_ms[0], 3) if cold_ms else None
        res["cold_pass"] = summarize_ms(cold_ms, errors=cold_errs, elapsed_s=c_elapsed)
        res["sha256"] = canonical_checksum(all_rows_cold) if cold_errs == 0 else None
        res["row_count"] = len(all_rows_cold)
        res["sample_rows"] = all_rows_cold[:3]

        # Warm pass (same 100 keys)
        if cold_errs == 0 and not res["oom"]:
            all_rows_warm = []
            warm_ms = []
            warm_errs = 0
            cg_w_before = read_cgroup_stats(cg_dir)
            w_sampler = CgroupSampler(cg_dir, interval_s=0.10)
            w_sampler.start()
            t_w0 = time.perf_counter()
            conn = http.client.HTTPConnection(CH_HOST, CH_PORT, timeout=60)
            try:
                for k in keys:
                    sql = f"SELECT id, customer_id, product_id, region, amount FROM events WHERE id = {k}"
                    try:
                        raw, dt_ms = ch_query(sql, fmt="JSONCompact", timeout_s=60, conn=conn)
                        rows = json.loads(raw)["data"]
                        all_rows_warm.extend(rows)
                        warm_ms.append(dt_ms)
                    except Exception as e:
                        warm_errs += 1
                        res["warm_error"] = str(e)[:500]
                        break
            finally:
                try:
                    conn.close()
                except Exception:
                    pass
                w_elapsed = time.perf_counter() - t_w0
                w_peaks = w_sampler.stop()
                cg_w_after = read_cgroup_stats(cg_dir)
                res["warm_cgroup"] = cgroup_delta(cg_w_before, cg_w_after, w_peaks)
                if res["warm_cgroup"]["oom_kill_events"] > 0:
                    res["oom"] = True

            if warm_errs == 0:
                w_sha = canonical_checksum(all_rows_warm)
                if w_sha != res["sha256"]:
                    raise RuntimeError(f"Q5 CHECKSUM DRIFT cold={res['sha256']} warm={w_sha}")
            res["warm_pass"] = summarize_ms(warm_ms, errors=warm_errs, elapsed_s=w_elapsed)
            res["dual_denom"] = dual_denom_metrics(cold_ms, warm_ms, warm_elapsed_s=w_elapsed)
        elif cold_ms:
            res["dual_denom"] = dual_denom_metrics(cold_ms, [], warm_elapsed_s=0.0)
    finally:
        stop_ch(proc, unit)

    print(
        f"  [{suite_name} @ {mem_str}] Q5_PK_LOOKUP (N={n_keys}): first={res['cold_first_ms']}ms "
        f"cold_p50={res['cold_pass']['p50_ms']}ms p99={res['cold_pass']['p99_ms']}ms "
        f"warm_p50={res['warm_pass']['p50_ms'] if res['warm_pass'] else None}ms "
        f"p99={res['warm_pass']['p99_ms'] if res['warm_pass'] else None}ms "
        f"io_r={res['cold_cgroup']['io_read_mib']}MiB sha={res['sha256'][:12] if res['sha256'] else None}",
        flush=True,
    )
    return res


def save_results(results):
    os.makedirs(OUT_DIR, exist_ok=True)
    tmp = OUT_JSON + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    os.replace(tmp, OUT_JSON)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["all", "1b", "1tb", "bench_only_1b", "bench_only_1tb"], default="all")
    ap.add_argument("--max-threads", type=int, default=24)
    ap.add_argument("--rand-bytes-1b", type=int, default=10)
    ap.add_argument("--rand-bytes-1tb", type=int, default=192)
    ap.add_argument("--streams-1b", type=int, default=6)
    ap.add_argument("--streams-1tb", type=int, default=6)
    ap.add_argument("--keep-1tb-data", action="store_true")
    args = ap.parse_args()

    ver = subprocess.check_output([CH_BIN, "--version"], text=True).strip()
    if os.path.exists(OUT_JSON):
        with open(OUT_JSON, "r", encoding="utf-8") as f:
            results = json.load(f)
    else:
        results = {}

    results.setdefault("meta", {})
    results["meta"].update({
        "clickhouse_version": ver,
        "host_cpu": "AMD Ryzen 9 3900X 12-Core Processor (12C/24T)",
        "host_physical_cores": 12,
        "host_logical_cpus": 24,
        "max_threads": args.max_threads,
        "ryzen_node_usd_per_hr": RYZEN_NODE_USD_PER_HR,
        "epyc_ref_usd_per_hr": EPYC_REF_USD_PER_HR,
        "pricing_footnote": RYZEN_PRICING_FOOTNOTE,
        "seed": SEED_HEX,
        "storage": "<nvme-mount> (Samsung SSD 970 EVO 1TB NVMe)",
        "cgroup_flags": "MemoryMax=<M> MemorySwapMax=0 IOAccounting=yes CPUAccounting=yes drop_caches=3",
        "generator": "gen_1tb.rs",
        "updated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    })

    # === SUITE E: 1B rows (100 GB raw) @ 16G and 32G ===
    if args.mode in ("all", "1b", "bench_only_1b"):
        d1b = os.path.join(WORK_ROOT, "ch_1b_data")
        c1b = os.path.join(WORK_ROOT, "ch_1b_cfg.xml")
        suite_e = results.get("suite_e_1b_100gb", {})

        if args.mode in ("all", "1b"):
            load_info = load_dataset(
                name="1b_100gb",
                data_dir=d1b,
                cfg_path=c1b,
                n_rows=1_000_000_000,
                payload_len=36,
                rand_bytes=args.rand_bytes_1b,
                streams=args.streams_1b,
                gen_threads_per_stream=2,
                max_threads=args.max_threads,
                optimize_final=True,
                max_merge_bytes=None,
            )
            suite_e["load"] = load_info
            results["suite_e_1b_100gb"] = suite_e
            save_results(results)

        suite_e.setdefault("budgets", {})
        for mem_str, mem_bytes in (("16G", 16 * GIB), ("32G", 32 * GIB)):
            print(f"\n=== Suite E (1b_100gb) @ {mem_str} ===", flush=True)
            b_res = {}
            for q_name, sql in make_queries():
                b_res[q_name] = run_shape_in_cgroup(
                    suite_name="1b",
                    data_dir=d1b,
                    cfg_path=c1b,
                    mem_str=mem_str,
                    mem_bytes=mem_bytes,
                    max_threads=args.max_threads,
                    max_exec_s=600,
                    q_name=q_name,
                    sql=sql,
                    warm_runs=5,
                )
            b_res["Q5_PK_LOOKUP"] = run_pk_lookup_in_cgroup(
                suite_name="1b",
                data_dir=d1b,
                cfg_path=c1b,
                mem_str=mem_str,
                mem_bytes=mem_bytes,
                max_threads=args.max_threads,
                max_exec_s=60,
                n_rows=1_000_000_000,
                n_keys=100,
            )
            suite_e["budgets"][mem_str] = b_res
            results["suite_e_1b_100gb"] = suite_e
            save_results(results)

    # === SUITE F: 2B rows (1,024 GB raw = 1.00 TiB) @ 32G ===
    if args.mode in ("all", "1tb", "bench_only_1tb"):
        d1tb = os.path.join(WORK_ROOT, "ch_1tb_data")
        c1tb = os.path.join(WORK_ROOT, "ch_1tb_cfg.xml")
        suite_f = results.get("suite_f_1tb_32gb", {})

        if args.mode in ("all", "1tb"):
            # Cap max background part merge at 30 GiB to keep peak disk safely under 550 GiB.
            load_info = load_dataset(
                name="1tb_32gb",
                data_dir=d1tb,
                cfg_path=c1tb,
                n_rows=2_000_000_000,
                payload_len=448,
                rand_bytes=args.rand_bytes_1tb,
                streams=args.streams_1tb,
                gen_threads_per_stream=2,
                max_threads=args.max_threads,
                optimize_final=False,
                max_merge_bytes=30 * GIB,
            )
            suite_f["load"] = load_info
            results["suite_f_1tb_32gb"] = suite_f
            save_results(results)

        suite_f.setdefault("budgets", {})
        print("\n=== Suite F (1tb_32gb) @ 32G ===", flush=True)
        b_res = {}
        for q_name, sql in make_queries():
            b_res[q_name] = run_shape_in_cgroup(
                suite_name="1tb",
                data_dir=d1tb,
                cfg_path=c1tb,
                mem_str="32G",
                mem_bytes=32 * GIB,
                max_threads=args.max_threads,
                max_exec_s=1800,
                q_name=q_name,
                sql=sql,
                warm_runs=3,
            )
            # Save incrementally after every query on 1TB!
            suite_f["budgets"]["32G"] = b_res
            results["suite_f_1tb_32gb"] = suite_f
            save_results(results)

        b_res["Q5_PK_LOOKUP"] = run_pk_lookup_in_cgroup(
            suite_name="1tb",
            data_dir=d1tb,
            cfg_path=c1tb,
            mem_str="32G",
            mem_bytes=32 * GIB,
            max_threads=args.max_threads,
            max_exec_s=60,
            n_rows=2_000_000_000,
            n_keys=100,
        )
        suite_f["budgets"]["32G"] = b_res
        results["suite_f_1tb_32gb"] = suite_f
        save_results(results)

        # Verify JSON saved before cleaning up 1TB data directory.
        if not args.keep_1tb_data and os.path.exists(OUT_JSON) and os.path.getsize(OUT_JSON) > 1000:
            with open(OUT_JSON, "r", encoding="utf-8") as f:
                verify = json.load(f)
            assert "suite_f_1tb_32gb" in verify and "32G" in verify["suite_f_1tb_32gb"]["budgets"]
            print(f"[cleanup] Removing {d1tb} after verifying {OUT_JSON} ({os.path.getsize(OUT_JSON)} bytes)...", flush=True)
            shutil.rmtree(d1tb)
            results["meta"]["post_cleanup_disk"] = disk_status()
            save_results(results)
            print(f"[cleanup] Done. WORK_ROOT status: {results['meta']['post_cleanup_disk']}", flush=True)


if __name__ == "__main__":
    main()
