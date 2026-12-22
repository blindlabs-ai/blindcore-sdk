#!/usr/bin/env python3
"""Wave 2: Equal-memory cgroup v2 sweep, 10x beyond-RAM 100M curve, and fair C=500 audit."""

import argparse
import asyncio
import hashlib
import http.client
import json
import math
import multiprocessing as mp
import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse

BC_BIN = "/tmp/blindcore-api-cg"
GEN_BIN = "/tmp/gen_data_cg"
CH_BIN = "/root/.clickhouse/versions/27.1.1.1549/clickhouse"
DATA_ROOT = "/var/tmp/cg_bench_data"
CFG_ROOT = "/var/tmp/cg_bench_cfg"

BC_HOST = "127.0.0.1"
BC_PORT = 18981
CH_HOST = "127.0.0.1"
CH_PORT = 18124
CH_TCP_PORT = 19004

BC_TOKEN = "cg_bench_token_2026_epyc"
BC_AEAD_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

CANARY_1 = "BLINDCORE_CG_CANARY_ALPHA_8817"
CANARY_2 = "BLINDCORE_CG_CANARY_BRAVO_6629"

# Transparent EPYC bare-metal node pricing (8 vCPU, 16 GiB RAM, NVMe): $0.20/hr.
NODE_USD_PER_HR = 0.20
NODE_USD_PER_S = NODE_USD_PER_HR / 3600.0
NUM_VCPUS = 8

BUDGETS = [
    ("512M", 512 * 1024 * 1024),
    ("1G", 1024 * 1024 * 1024),
    ("2G", 2 * 1024 * 1024 * 1024),
    ("4G", 4 * 1024 * 1024 * 1024),
    ("8G", 8 * 1024 * 1024 * 1024),
]

SIZES = [
    ("10m", 10_000_000, "orders_10m"),
    ("50m", 50_000_000, "orders_50m"),
    ("100m", 100_000_000, "orders_100m"),
]

CUSTOMERS_ROWS = 1_000_000
PRODUCTS_ROWS = 10_000
OUT_JSON = "/var/tmp/cg_bench_results.json"


def splitmix64(x):
    x = (x + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    z = x
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    return x, (z ^ (z >> 31)) & 0xFFFFFFFFFFFFFFFF


def cost_usd_per_1m(qps):
    if qps is None or qps <= 0.0:
        return None
    return round((1_000_000.0 / qps) * NODE_USD_PER_S, 6)


def pct_rank(sorted_vals, p):
    n = len(sorted_vals)
    if n == 0:
        return None
    idx = math.ceil(p * n) - 1
    if idx < 0:
        idx = 0
    elif idx >= n:
        idx = n - 1
    return sorted_vals[idx]


def summarize_ms(vals_ms, errors=0, elapsed_s=None):
    n = len(vals_ms)
    if n == 0:
        return {
            "n_ok": 0,
            "errors": errors,
            "p50_ms": None,
            "p95_ms": None,
            "p99_ms": None,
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
        "p50_ms": round(pct_rank(s, 0.50), 4),
        "p95_ms": round(pct_rank(s, 0.95), 4),
        "p99_ms": round(pct_rank(s, 0.99), 4),
        "max_ms": round(s[-1], 4),
        "mean_ms": round(total_ms / n, 4),
        "elapsed_s": round(denom_s, 4),
        "qps": round(qps, 3),
        "cost_usd_per_1m_queries": cost_usd_per_1m(qps),
    }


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


def parse_ch_json_compact(raw):
    return json.loads(raw)["data"]


def parse_bc_json(raw):
    return json.loads(raw)["rows"]


def drop_os_caches():
    subprocess.run(["sync"], check=True)
    with open("/proc/sys/vm/drop_caches", "w", encoding="ascii") as f:
        f.write("3\n")


def dir_size_bytes(path):
    total = 0
    if not os.path.isdir(path):
        return 0
    for root, _, files in os.walk(path):
        for fn in files:
            p = os.path.join(root, fn)
            try:
                if os.path.isfile(p):
                    total += os.path.getsize(p)
            except OSError:
                pass
    return total


def file_entropy(buf):
    if not buf:
        return 0.0
    counts = [0] * 256
    for b in buf:
        counts[b] += 1
    n = float(len(buf))
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def audit_encryption(data_dir, needles, max_scan_bytes_per_file=None):
    by_ext = {}
    total_files = 0
    total_bytes = 0
    slab_aead_files = 0
    plaintext_hits = []
    scan_chunk = 8 * 1024 * 1024
    overlap = 256
    for root, _, files in os.walk(data_dir):
        for fn in sorted(files):
            p = os.path.join(root, fn)
            if not os.path.isfile(p):
                continue
            ext = os.path.splitext(fn)[1] or "<none>"
            try:
                sz = os.path.getsize(p)
            except OSError:
                continue
            total_files += 1
            total_bytes += sz
            head = b""
            hit_needles = set()
            read_total = 0
            tail = b""
            try:
                with open(p, "rb") as f:
                    while True:
                        if max_scan_bytes_per_file is not None and read_total >= max_scan_bytes_per_file:
                            break
                        to_read = scan_chunk
                        if max_scan_bytes_per_file is not None:
                            to_read = min(to_read, max_scan_bytes_per_file - read_total)
                        chunk = f.read(to_read)
                        if not chunk:
                            break
                        if not head:
                            head = chunk[:262144]
                        buf = tail + chunk
                        for n in needles:
                            if n in buf:
                                hit_needles.add(n.decode("ascii", "replace"))
                        tail = buf[-overlap:] if len(buf) > overlap else buf
                        read_total += len(chunk)
            except OSError:
                continue
            is_slab_aead = head[:8] == b"BLINDCORE_SLAB_AEAD_V1"
            if is_slab_aead:
                slab_aead_files += 1
            if hit_needles:
                plaintext_hits.append({
                    "file": os.path.relpath(p, data_dir),
                    "needles": sorted(hit_needles),
                    "size_bytes": sz,
                })
            st = by_ext.setdefault(ext, {"files": 0, "bytes": 0, "ent_sum": 0.0, "slab_aead": 0})
            st["files"] += 1
            st["bytes"] += sz
            st["ent_sum"] += file_entropy(head)
            if is_slab_aead:
                st["slab_aead"] += 1
    ext_summary = {}
    for ext, st in sorted(by_ext.items()):
        ext_summary[ext] = {
            "files": st["files"],
            "mib": round(st["bytes"] / (1024.0 * 1024.0), 3),
            "slab_aead_files": st["slab_aead"],
            "mean_entropy_bpb": round(st["ent_sum"] / st["files"], 4) if st["files"] else 0.0,
        }
    return {
        "total_files": total_files,
        "total_mib": round(total_bytes / (1024.0 * 1024.0), 3),
        "slab_aead_files": slab_aead_files,
        "plaintext_hits": plaintext_hits,
        "plaintext_hit_count": len(plaintext_hits),
        "by_extension": ext_summary,
    }


def read_cgroup_stats(cg_dir):
    out = {
        "memory_max_bytes": None,
        "memory_swap_max_bytes": None,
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
                k, v = parts[0], parts[1]
                try:
                    iv = int(v)
                except ValueError:
                    continue
                if k == "oom":
                    out["oom_events"] = iv
                elif k == "oom_kill":
                    out["oom_kill_events"] = iv
                elif k == "max":
                    out["max_events"] = iv
                elif k == "high":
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
                k, v = parts[0], parts[1]
                try:
                    iv = int(v)
                except ValueError:
                    continue
                if k == "usage_usec":
                    out["cpu_usage_usec"] = iv
                elif k == "user_usec":
                    out["cpu_user_usec"] = iv
                elif k == "system_usec":
                    out["cpu_system_usec"] = iv
    return out


def cgroup_delta(before, after, wall_s):
    cpu_usec = max(0, after["cpu_usage_usec"] - before["cpu_usage_usec"])
    cpu_s = cpu_usec / 1_000_000.0
    cpu_pct_8 = (cpu_s / (wall_s * NUM_VCPUS) * 100.0) if wall_s > 0 else 0.0
    return {
        "memory_max_bytes": after["memory_max_bytes"],
        "memory_swap_max_bytes": after["memory_swap_max_bytes"],
        "memory_peak_bytes": after["memory_peak_bytes"],
        "memory_peak_mib": round(after["memory_peak_bytes"] / (1024.0 * 1024.0), 2)
        if after["memory_peak_bytes"] is not None else None,
        "anon_end_bytes": after["anon_bytes"],
        "anon_end_mib": round(after["anon_bytes"] / (1024.0 * 1024.0), 2)
        if after["anon_bytes"] is not None else None,
        "file_end_bytes": after["file_bytes"],
        "file_end_mib": round(after["file_bytes"] / (1024.0 * 1024.0), 2)
        if after["file_bytes"] is not None else None,
        "io_rbytes_delta": max(0, after["io_rbytes"] - before["io_rbytes"]),
        "io_wbytes_delta": max(0, after["io_wbytes"] - before["io_wbytes"]),
        "io_r_mib": round(max(0, after["io_rbytes"] - before["io_rbytes"]) / (1024.0 * 1024.0), 3),
        "io_w_mib": round(max(0, after["io_wbytes"] - before["io_wbytes"]) / (1024.0 * 1024.0), 3),
        "cpu_s": round(cpu_s, 4),
        "cpu_user_s": round(max(0, after["cpu_user_usec"] - before["cpu_user_usec"]) / 1_000_000.0, 4),
        "cpu_sys_s": round(max(0, after["cpu_system_usec"] - before["cpu_system_usec"]) / 1_000_000.0, 4),
        "cpu_pct_of_8vcpu": round(cpu_pct_8, 2),
        "oom_events_delta": max(0, after["oom_events"] - before["oom_events"]),
        "oom_kill_events_delta": max(0, after["oom_kill_events"] - before["oom_kill_events"]),
        "max_events_delta": max(0, after["max_events"] - before["max_events"]),
    }


def read_cgroup_pids(cg_dir):
    try:
        with open(os.path.join(cg_dir, "cgroup.procs"), "r", encoding="ascii") as f:
            return [int(x) for x in f.read().split() if x.isdigit()]
    except OSError:
        return []


def read_peak_anon_file_loop(cg_dir, stop_ev, peak_holder):
    while not stop_ev.is_set():
        if not os.path.isdir(cg_dir):
            break
        st = read_cgroup_stats(cg_dir)
        for k in ("anon_bytes", "file_bytes", "memory_current_bytes", "memory_peak_bytes"):
            v = st.get(k)
            if v is not None and v > peak_holder.get(k, 0):
                peak_holder[k] = v
        if st.get("io_rbytes", 0) >= peak_holder.get("io_rbytes", 0):
            peak_holder["io_rbytes"] = st.get("io_rbytes", 0)
            peak_holder["io_wbytes"] = st.get("io_wbytes", 0)
        if st.get("cpu_usage_usec", 0) >= peak_holder.get("cpu_usage_usec", 0):
            peak_holder["cpu_usage_usec"] = st.get("cpu_usage_usec", 0)
            peak_holder["cpu_user_usec"] = st.get("cpu_user_usec", 0)
            peak_holder["cpu_system_usec"] = st.get("cpu_system_usec", 0)
        for k in ("oom_events", "oom_kill_events", "max_events"):
            v = st.get(k, 0)
            if v > peak_holder.get(k, 0):
                peak_holder[k] = v
        time.sleep(0.05)


class KeepAliveClient:
    def __init__(self, host, port, timeout=125):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.conn = http.client.HTTPConnection(host, port, timeout=timeout)

    def close(self):
        try:
            self.conn.close()
        except Exception:
            pass

    def request(self, method, path, body=b"", headers=None, retries=0):
        hdrs = {"Connection": "keep-alive"}
        if headers:
            hdrs.update(headers)
        for attempt in range(retries + 1):
            try:
                self.conn.request(method, path, body=body, headers=hdrs)
                resp = self.conn.getresponse()
                data = resp.read()
                return resp.status, data
            except (http.client.HTTPException, OSError):
                self.close()
                self.conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
                if attempt >= retries:
                    raise


def ch_exec(cli, sql, fmt=None, max_threads=8, extra_params=None, retries=0):
    params = {"max_threads": str(max_threads), "use_query_cache": "0"}
    if fmt:
        params["default_format"] = fmt
    if extra_params:
        params.update(extra_params)
    path = "/?" + urllib.parse.urlencode(params)
    return cli.request("POST", path, body=sql.encode("utf-8"), headers={"Content-Type": "text/plain"}, retries=retries)


def bc_sql(cli, sql, fmt="json", retries=0):
    path = f"/api/v1/query?format={fmt}"
    return cli.request(
        "POST",
        path,
        body=sql.encode("utf-8"),
        headers={"Authorization": f"Bearer {BC_TOKEN}", "Content-Type": "text/plain"},
        retries=retries,
    )


def ch_settings_for_budget(mem_bytes, queue_max_wait_ms=None):
    s = {
        "max_server_memory_usage": int(0.85 * mem_bytes),
        "max_memory_usage": int(0.65 * mem_bytes),
        "max_bytes_before_external_group_by": int(0.30 * mem_bytes),
        "max_bytes_before_external_sort": int(0.30 * mem_bytes),
        "max_concurrent_queries": 1000,
        "max_connections": 2048,
        "use_query_cache": 0,
        "max_threads": 8,
        "max_execution_time": 120,
        "keep_alive_timeout": 60,
    }
    if queue_max_wait_ms is not None:
        s["queue_max_wait_ms"] = int(queue_max_wait_ms)
    return s


def write_ch_config(data_dir, cfg_path, mem_bytes=None, queue_max_wait_ms=None):
    os.makedirs(data_dir, exist_ok=True)
    os.makedirs(os.path.dirname(cfg_path), exist_ok=True)
    for sub in ("tmp", "user_files", "format_schemas", "logs"):
        os.makedirs(os.path.join(data_dir, sub), exist_ok=True)
    if mem_bytes is None:
        settings = {
            "max_server_memory_usage": 0,
            "max_memory_usage": 10_000_000_000,
            "max_bytes_before_external_group_by": 4_000_000_000,
            "max_bytes_before_external_sort": 4_000_000_000,
            "max_concurrent_queries": 1000,
            "max_connections": 2048,
            "use_query_cache": 0,
            "max_threads": 8,
            "max_execution_time": 300,
            "keep_alive_timeout": 60,
        }
    else:
        settings = ch_settings_for_budget(mem_bytes, queue_max_wait_ms=queue_max_wait_ms)
    queue_xml = ""
    if "queue_max_wait_ms" in settings:
        queue_xml = f"\n      <queue_max_wait_ms>{settings['queue_max_wait_ms']}</queue_max_wait_ms>"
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
  <listen_host>127.0.0.1</listen_host>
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
      <max_execution_time>{settings['max_execution_time']}</max_execution_time>{queue_xml}
    </default>
  </profiles>
  <quotas><default/></quotas>
</clickhouse>
"""
    with open(cfg_path, "w", encoding="ascii") as f:
        f.write(xml)
    return settings


def start_in_cgroup(tag, mem_str, inner_cmd, env=None, log_path=None):
    unit = f"cgbench-{tag}-{int(time.time() * 1000)}"
    cg_dir = f"/sys/fs/cgroup/system.slice/{unit}.scope"
    if mem_str is not None:
        cmd = (
            f"ulimit -n 65536 && exec systemd-run --unit={unit} --scope "
            f"-p MemoryMax={mem_str} -p MemorySwapMax=0 -p IOAccounting=yes -p CPUAccounting=yes "
            f"unshare -m -C bash -c 'mount --make-rprivate / && mount -t cgroup2 none /sys/fs/cgroup && exec {inner_cmd}'"
        )
    else:
        cmd = f"ulimit -n 65536 && exec {inner_cmd}"
        cg_dir = None
    out_f = open(log_path, "wb") if log_path else subprocess.DEVNULL
    try:
        proc = subprocess.Popen(["bash", "-c", cmd], env=env, stdout=out_f, stderr=out_f)
    finally:
        if log_path and out_f is not subprocess.DEVNULL:
            out_f.close()
    return proc, unit, cg_dir


def stop_server(proc, unit, cg_dir):
    if cg_dir and os.path.isdir(cg_dir):
        for pid in read_cgroup_pids(cg_dir):
            try:
                os.kill(pid, 15)
            except ProcessLookupError:
                pass
    elif proc is not None:
        try:
            proc.terminate()
        except ProcessLookupError:
            pass
    if proc is not None:
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            if cg_dir and os.path.isdir(cg_dir):
                for pid in read_cgroup_pids(cg_dir):
                    try:
                        os.kill(pid, 9)
                    except ProcessLookupError:
                        pass
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=5)
            except Exception:
                pass
    if unit and cg_dir:
        subprocess.run(["systemctl", "stop", f"{unit}.scope"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            if not os.path.isdir(cg_dir):
                break
            time.sleep(0.05)


def start_ch(data_dir, tag, mem_str=None, mem_bytes=None, queue_max_wait_ms=None, drop_caches=False):
    cfg_path = os.path.join(CFG_ROOT, f"ch_{tag}.xml")
    settings = write_ch_config(data_dir, cfg_path, mem_bytes=mem_bytes, queue_max_wait_ms=queue_max_wait_ms)
    if drop_caches:
        drop_os_caches()
    log_path = os.path.join(CFG_ROOT, f"ch_{tag}.out")
    inner = f"{CH_BIN} server --config-file={cfg_path}"
    proc, unit, cg_dir = start_in_cgroup(f"ch-{tag}", mem_str, inner, log_path=log_path)
    cli = KeepAliveClient(CH_HOST, CH_PORT, timeout=30)
    ok = False
    ver = None
    for _ in range(150):
        if proc.poll() is not None:
            break
        try:
            st, body = ch_exec(cli, "SELECT version()", fmt="TabSeparated", retries=0)
            if st == 200:
                ver = body.decode("utf-8", "replace").strip()
                ok = True
                break
        except Exception:
            time.sleep(0.15)
    cli.close()
    if not ok:
        stop_server(proc, unit, cg_dir)
        raise RuntimeError(f"ClickHouse failed to start for {tag}")
    return {"engine": "clickhouse", "proc": proc, "unit": unit, "cg_dir": cg_dir, "settings": settings, "version": ver}


def start_bc(data_dir, tag, mem_str=None, drop_caches=False, compact_ms="500"):
    os.makedirs(data_dir, exist_ok=True)
    os.makedirs(CFG_ROOT, exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "BLINDCORE_AEAD_KEY": BC_AEAD_KEY,
        "BLINDCORE_API_TOKEN": BC_TOKEN,
        "BLINDCORE_COMPACT_MS": str(compact_ms),
    }
    cli_args = f"--api-bind {BC_HOST}:{BC_PORT} --data-dir {data_dir}"
    if drop_caches:
        drop_os_caches()
    log_path = os.path.join(CFG_ROOT, f"bc_{tag}.out")
    inner = f"{BC_BIN} {cli_args}"
    proc, unit, cg_dir = start_in_cgroup(f"bc-{tag}", mem_str, inner, env=env, log_path=log_path)
    cli = KeepAliveClient(BC_HOST, BC_PORT, timeout=30)
    ok = False
    for _ in range(150):
        if proc.poll() is not None:
            break
        try:
            st, _ = bc_sql(cli, "SELECT 1", fmt="json", retries=0)
            if st == 200:
                ok = True
                break
        except Exception:
            time.sleep(0.15)
    cli.close()
    if not ok:
        stop_server(proc, unit, cg_dir)
        raise RuntimeError(f"BlindCore failed to start for {tag}")
    logged_env = {
        "BLINDCORE_AEAD_KEY": "<64-hex AES-256-GCM key>",
        "BLINDCORE_API_TOKEN": "<bearer token>",
        "BLINDCORE_COMPACT_MS": str(compact_ms),
    }
    return {"engine": "blindcore", "proc": proc, "unit": unit, "cg_dir": cg_dir, "settings": {"env": logged_env, "cli": cli_args}}


def load_one_size(sz_tag, n_rows, orders_tbl):
    ch_dir = os.path.join(DATA_ROOT, f"ch_{sz_tag}")
    bc_dir = os.path.join(DATA_ROOT, f"bc_{sz_tag}")
    for d in (ch_dir, bc_dir):
        if os.path.exists(d):
            shutil.rmtree(d)
    os.makedirs(ch_dir, exist_ok=True)
    os.makedirs(bc_dir, exist_ok=True)

    print(f"[LOAD] === {sz_tag} ({n_rows} rows) ===", flush=True)
    # 1. ClickHouse load
    t0 = time.perf_counter()
    srv = start_ch(ch_dir, f"load-{sz_tag}", mem_str=None)
    ch_ver = srv["version"]
    ch_active_bytes = None
    ch_uncomp_bytes = None
    cli = KeepAliveClient(CH_HOST, CH_PORT, timeout=300)
    try:
        for ddl in (
            "CREATE TABLE customers (id Int64, region Int64, tier Int64) ENGINE = MergeTree() ORDER BY id",
            "CREATE TABLE products (id Int64, category Int64, price Int64) ENGINE = MergeTree() ORDER BY id",
            f"CREATE TABLE {orders_tbl} (id Int64, customer_id Int64, product_id Int64, region Int64, amount Int64, pad1 Int64, pad2 Int64) ENGINE = MergeTree() ORDER BY id",
        ):
            st, body = ch_exec(cli, ddl, retries=1)
            if st != 200:
                raise RuntimeError(f"CH DDL failed {st}: {body[:300]}")
        for kind, tbl, cnt, ck in (
            ("customers", "customers", CUSTOMERS_ROWS, 196608),
            ("products", "products", PRODUCTS_ROWS, 10000),
            ("orders", orders_tbl, n_rows, 196608),
        ):
            res = subprocess.check_output(
                [GEN_BIN, "ch", f"{CH_HOST}:{CH_PORT}", kind, tbl, str(cnt), str(ck)]
            ).decode("ascii").strip()
            print(f"  CH ingest: {res}", flush=True)
        cli.close()
        cli = KeepAliveClient(CH_HOST, CH_PORT, timeout=300)
        for tbl in ("customers", "products", orders_tbl):
            st, body = ch_exec(cli, f"OPTIMIZE TABLE {tbl} FINAL", retries=1)
            if st != 200:
                raise RuntimeError(f"CH optimize failed {tbl}: {body[:300]}")
        st, body = ch_exec(cli, f"SELECT count() FROM {orders_tbl}", fmt="TabSeparated", retries=1)
        got = int(body.decode("ascii").strip())
        if got != n_rows:
            raise RuntimeError(f"CH row count mismatch {got} != {n_rows}")
        st, body = ch_exec(
            cli,
            "SELECT sum(bytes_on_disk), sum(data_uncompressed_bytes) FROM system.parts WHERE active AND database = 'default'",
            fmt="TabSeparated",
            retries=1,
        )
        parts_row = body.decode("ascii").strip().split("\t")
        if len(parts_row) == 2:
            ch_active_bytes = int(parts_row[0])
            ch_uncomp_bytes = int(parts_row[1])
    finally:
        cli.close()
        stop_server(srv["proc"], srv["unit"], srv["cg_dir"])
    ch_load_s = round(time.perf_counter() - t0, 3)
    ch_disk_bytes = dir_size_bytes(ch_dir)

    # 2. BlindCore load (AES-256-GCM enabled)
    t0 = time.perf_counter()
    srv = start_bc(bc_dir, f"load-{sz_tag}", mem_str=None, compact_ms="5000")
    cli = KeepAliveClient(BC_HOST, BC_PORT, timeout=300)
    try:
        for ddl in (
            "CREATE TABLE customers (id BIGINT, region BIGINT, tier BIGINT)",
            "CREATE TABLE products (id BIGINT, category BIGINT, price BIGINT)",
            f"CREATE TABLE {orders_tbl} (id BIGINT, customer_id BIGINT, product_id BIGINT, region BIGINT, amount BIGINT, pad1 BIGINT, pad2 BIGINT)",
            "CREATE TABLE canary_secrets (id BIGINT, secret TEXT)",
        ):
            st, body = bc_sql(cli, ddl, retries=1)
            if st != 200:
                raise RuntimeError(f"BC DDL failed {st}: {body[:300]}")
        cli.close()
        for kind, tbl, cnt, ck in (
            ("customers", "customers", CUSTOMERS_ROWS, 196608),
            ("products", "products", PRODUCTS_ROWS, 10000),
            ("orders", orders_tbl, n_rows, 196608),
        ):
            res = subprocess.check_output(
                [GEN_BIN, "bc", f"{BC_HOST}:{BC_PORT}", kind, tbl, str(cnt), str(ck), BC_TOKEN]
            ).decode("ascii").strip()
            print(f"  BC ingest: {res}", flush=True)
        cli = KeepAliveClient(BC_HOST, BC_PORT, timeout=300)
        for cid, sec in ((1, CANARY_1), (2, CANARY_2)):
            st, body = bc_sql(cli, f"INSERT INTO canary_secrets (id, secret) VALUES ({cid}, '{sec}')", retries=1)
            if st != 200:
                raise RuntimeError(f"BC canary failed {st}: {body[:200]}")
        # Wait for background compactor to seal slabs cleanly.
        prev_sz = -1
        stable = 0
        for _ in range(40):
            time.sleep(0.5)
            cur_sz = dir_size_bytes(bc_dir)
            if cur_sz == prev_sz:
                stable += 1
                if stable >= 6:
                    break
            else:
                stable = 0
                prev_sz = cur_sz
        st, body = bc_sql(cli, f"SELECT COUNT(*) FROM {orders_tbl}", fmt="json", retries=1)
        if st != 200:
            raise RuntimeError(f"BC count failed {st}: {body[:300]}")
        got = int(parse_bc_json(body)[0][0])
        if got != n_rows:
            raise RuntimeError(f"BC row count mismatch {got} != {n_rows}")
    finally:
        cli.close()
        stop_server(srv["proc"], srv["unit"], srv["cg_dir"])
    bc_load_s = round(time.perf_counter() - t0, 3)
    bc_disk_bytes = dir_size_bytes(bc_dir)

    needles = [CANARY_1.encode("ascii"), CANARY_2.encode("ascii"), b"canary_secrets", b"INSERT INTO canary_secrets"]
    enc_audit = audit_encryption(bc_dir, needles, max_scan_bytes_per_file=None if sz_tag == "10m" else 64 * 1024 * 1024)
    raw_ch_bytes = (n_rows * 7 + CUSTOMERS_ROWS * 3 + PRODUCTS_ROWS * 3) * 8
    raw_bc_bytes = (n_rows * 9 + CUSTOMERS_ROWS * 5 + PRODUCTS_ROWS * 5) * 8

    info = {
        "size_tag": sz_tag,
        "orders_rows": n_rows,
        "orders_table": orders_tbl,
        "customers_rows": CUSTOMERS_ROWS,
        "products_rows": PRODUCTS_ROWS,
        "ch_version": ch_ver,
        "ch_load_s": ch_load_s,
        "bc_load_s": bc_load_s,
        "raw_ch_mib": round(raw_ch_bytes / (1024.0 * 1024.0), 2),
        "raw_bc_mib": round(raw_bc_bytes / (1024.0 * 1024.0), 2),
        "ch_active_disk_mib": round(ch_active_bytes / (1024.0 * 1024.0), 2) if ch_active_bytes is not None else None,
        "ch_uncompressed_mib": round(ch_uncomp_bytes / (1024.0 * 1024.0), 2) if ch_uncomp_bytes is not None else None,
        "ch_disk_mib": round(ch_disk_bytes / (1024.0 * 1024.0), 2),
        "bc_disk_mib": round(bc_disk_bytes / (1024.0 * 1024.0), 2),
        "ch_ratio_vs_raw": round(ch_active_bytes / raw_ch_bytes, 3) if ch_active_bytes is not None else round(ch_disk_bytes / raw_ch_bytes, 3),
        "bc_ratio_vs_raw": round(bc_disk_bytes / raw_bc_bytes, 3),
        "bc_encryption_audit": enc_audit,
    }
    print(
        f"  DONE {sz_tag}: ch={info['ch_disk_mib']} MiB ({ch_load_s}s), "
        f"bc={info['bc_disk_mib']} MiB ({bc_load_s}s), leaks={enc_audit['plaintext_hit_count']}",
        flush=True,
    )
    return info


def make_queries(orders_tbl):
    return {
        "3WAY_JOIN": (
            f"SELECT c.region, p.category, COUNT(*), SUM(o.amount) "
            f"FROM {orders_tbl} o JOIN customers c ON o.customer_id = c.id "
            f"JOIN products p ON o.product_id = p.id "
            f"GROUP BY c.region, p.category ORDER BY c.region, p.category",
            f"SELECT c.region, p.category, count(), sum(o.amount) "
            f"FROM {orders_tbl} AS o JOIN customers AS c ON o.customer_id = c.id "
            f"JOIN products AS p ON o.product_id = p.id "
            f"GROUP BY c.region, p.category ORDER BY c.region, p.category",
        ),
        "FILTERED_AGG": (
            f"SELECT COUNT(*), SUM(amount), MIN(amount), MAX(amount) "
            f"FROM {orders_tbl} WHERE amount >= 200 AND amount <= 800 AND region = 3",
            f"SELECT count(), sum(amount), min(amount), max(amount) "
            f"FROM {orders_tbl} WHERE amount >= 200 AND amount <= 800 AND region = 3",
        ),
        "1M_GROUPS_TOP50": (
            f"SELECT customer_id, COUNT(*), SUM(amount) "
            f"FROM {orders_tbl} GROUP BY customer_id ORDER BY SUM(amount) DESC, customer_id ASC LIMIT 50",
            f"SELECT customer_id, count(), sum(amount) AS s "
            f"FROM {orders_tbl} GROUP BY customer_id ORDER BY s DESC, customer_id ASC LIMIT 50",
        ),
    }


def gen_dynamic_queries(orders_tbl, count=100):
    seed = 0x20261221C0DECAFE
    qs = []
    for _ in range(count):
        seed, r1 = splitmix64(seed)
        seed, r2 = splitmix64(seed)
        seed, r3 = splitmix64(seed)
        lo = r1 % 900
        span = 50 + (r2 % (999 - lo - 49))
        hi = lo + span
        reg = r3 % 10
        bc_q = f"SELECT COUNT(*), SUM(amount) FROM {orders_tbl} WHERE amount >= {lo} AND amount <= {hi} AND region = {reg}"
        ch_q = f"SELECT count(), sum(amount) FROM {orders_tbl} WHERE amount >= {lo} AND amount <= {hi} AND region = {reg}"
        qs.append((bc_q, ch_q))
    return qs


def classify_error(status, body):
    txt = body[:512] if body else b""
    low = txt.lower()
    if status == 429:
        return "http_429"
    if b"241" in txt or b"memory_limit_exceeded" in low or b"memory limit" in low:
        return "code_241"
    if b"oom" in low or b"out of memory" in low:
        return "oom_body"
    if status is not None and 500 <= status < 600:
        return "http_5xx"
    if status is not None and status != 200:
        return f"http_{status}"
    return "conn_or_timeout"


def run_single_shape_in_cgroup(engine, data_dir, tag, mem_str, mem_bytes, query_sql, n_warm, is_dynamic=False, dynamic_qs=None):
    # Cold restart + drop_caches=3 inside a fresh cgroup v2 scope for exact isolated accounting.
    if engine == "blindcore":
        srv = start_bc(data_dir, tag, mem_str=mem_str, drop_caches=True)
        host, port = BC_HOST, BC_PORT
    else:
        srv = start_ch(data_dir, tag, mem_str=mem_str, mem_bytes=mem_bytes, drop_caches=True)
        host, port = CH_HOST, CH_PORT
    cg_dir = srv["cg_dir"]
    proc = srv["proc"]
    cli = KeepAliveClient(host, port, timeout=125)
    cg_before = read_cgroup_stats(cg_dir)
    peak_holder = {
        "anon_bytes": cg_before["anon_bytes"] or 0,
        "file_bytes": cg_before["file_bytes"] or 0,
        "memory_current_bytes": cg_before["memory_current_bytes"] or 0,
    }
    stop_ev = threading.Event()
    sampler = threading.Thread(target=read_peak_anon_file_loop, args=(cg_dir, stop_ev, peak_holder), daemon=True)
    sampler.start()

    cold_ms = None
    cold_err = None
    cold_sha = None
    cold_rows_len = None
    cg_after_cold = None
    warm_lats = []
    err_counts = {}
    dyn_hash = hashlib.sha256()
    t_wall0 = time.perf_counter()
    t_after_cold = None

    def exec_q(sql):
        if engine == "blindcore":
            return bc_sql(cli, sql, fmt="json", retries=0)
        return ch_exec(cli, sql, fmt="JSONCompact", retries=0)

    def parse_rows(body):
        if engine == "blindcore":
            return parse_bc_json(body)
        return parse_ch_json_compact(body)

    try:
        if is_dynamic:
            for idx, (bc_q, ch_q) in enumerate(dynamic_qs):
                q = bc_q if engine == "blindcore" else ch_q
                t0 = time.perf_counter()
                try:
                    st, body = exec_q(q)
                    dt_ms = (time.perf_counter() - t0) * 1000.0
                    if st == 200:
                        rows = parse_rows(body)
                        cs = canonical_checksum(rows)
                        dyn_hash.update((cs + "\n").encode("ascii"))
                        if idx == 0:
                            cold_ms = round(dt_ms, 4)
                            cold_sha = cs
                            cold_rows_len = len(rows)
                            cg_after_cold = read_cgroup_stats(cg_dir)
                            t_after_cold = time.perf_counter()
                        warm_lats.append(dt_ms)
                    else:
                        ek = classify_error(st, body)
                        err_counts[ek] = err_counts.get(ek, 0) + 1
                        if idx == 0:
                            cold_err = f"{ek}: {body[:200].decode('utf-8', 'replace')}"
                            cg_after_cold = read_cgroup_stats(cg_dir)
                            t_after_cold = time.perf_counter()
                except Exception as exc:
                    err_counts["conn_or_timeout"] = err_counts.get("conn_or_timeout", 0) + 1
                    if idx == 0:
                        cold_err = str(exc)[:200]
                        cg_after_cold = read_cgroup_stats(cg_dir)
                        t_after_cold = time.perf_counter()
                    if proc.poll() is not None:
                        break
            cold_sha = dyn_hash.hexdigest()
        else:
            # Cold 1st query
            t0 = time.perf_counter()
            try:
                st, body = exec_q(query_sql)
                dt_ms = (time.perf_counter() - t0) * 1000.0
                if st == 200:
                    rows = parse_rows(body)
                    cold_ms = round(dt_ms, 4)
                    cold_sha = canonical_checksum(rows)
                    cold_rows_len = len(rows)
                else:
                    ek = classify_error(st, body)
                    err_counts[ek] = err_counts.get(ek, 0) + 1
                    cold_err = f"{ek}: {body[:240].decode('utf-8', 'replace')}"
            except Exception as exc:
                err_counts["conn_or_timeout"] = err_counts.get("conn_or_timeout", 0) + 1
                cold_err = str(exc)[:240]
            cg_after_cold = read_cgroup_stats(cg_dir)
            t_after_cold = time.perf_counter()

            # Only run warm iterations if cold succeeded and server is still alive.
            if cold_err is None and proc.poll() is None:
                for idx_w in range(n_warm):
                    if idx_w >= 3 and sum(warm_lats) >= 60_000.0:
                        break
                    t0 = time.perf_counter()
                    try:
                        st, body = exec_q(query_sql)
                        dt_ms = (time.perf_counter() - t0) * 1000.0
                        if st == 200:
                            warm_lats.append(dt_ms)
                        else:
                            ek = classify_error(st, body)
                            err_counts[ek] = err_counts.get(ek, 0) + 1
                    except Exception:
                        err_counts["conn_or_timeout"] = err_counts.get("conn_or_timeout", 0) + 1
                        if proc.poll() is not None:
                            break
    finally:
        wall_s = time.perf_counter() - t_wall0
        stop_ev.set()
        sampler.join(timeout=2.0)
        cg_after = read_cgroup_stats(cg_dir)
        server_rc = proc.poll()
        cli.close()
        stop_server(proc, srv["unit"], cg_dir)

    cg_d = cgroup_delta(cg_before, cg_after, wall_s)
    if cg_d["memory_peak_bytes"] is None and peak_holder.get("memory_peak_bytes", 0) > 0:
        cg_d["memory_peak_bytes"] = peak_holder["memory_peak_bytes"]
        cg_d["memory_peak_mib"] = round(peak_holder["memory_peak_bytes"] / (1024.0 * 1024.0), 2)
    if cg_d["io_rbytes_delta"] == 0 and peak_holder.get("io_rbytes", 0) > cg_before.get("io_rbytes", 0):
        cg_d["io_rbytes_delta"] = peak_holder["io_rbytes"] - cg_before.get("io_rbytes", 0)
        cg_d["io_wbytes_delta"] = max(0, peak_holder.get("io_wbytes", 0) - cg_before.get("io_wbytes", 0))
        cg_d["io_r_mib"] = round(cg_d["io_rbytes_delta"] / (1024.0 * 1024.0), 3)
        cg_d["io_w_mib"] = round(cg_d["io_wbytes_delta"] / (1024.0 * 1024.0), 3)
    if cg_d["cpu_s"] == 0.0 and peak_holder.get("cpu_usage_usec", 0) > cg_before.get("cpu_usage_usec", 0):
        cu = peak_holder["cpu_usage_usec"] - cg_before.get("cpu_usage_usec", 0)
        cg_d["cpu_s"] = round(cu / 1_000_000.0, 4)
        cg_d["cpu_pct_of_8vcpu"] = round((cu / 1_000_000.0) / (wall_s * NUM_VCPUS) * 100.0, 2) if wall_s > 0 else 0.0
    if cg_d["oom_kill_events_delta"] == 0 and peak_holder.get("oom_kill_events", 0) > cg_before.get("oom_kill_events", 0):
        cg_d["oom_kill_events_delta"] = peak_holder["oom_kill_events"] - cg_before.get("oom_kill_events", 0)
    if cg_after_cold is not None and t_after_cold is not None:
        cg_cold = cgroup_delta(cg_before, cg_after_cold, max(0.0001, t_after_cold - t_wall0))
        cg_warm = cgroup_delta(cg_after_cold, cg_after, max(0.0001, wall_s - (t_after_cold - t_wall0)))
        cg_d["cold_io_r_mib"] = cg_cold["io_r_mib"]
        cg_d["cold_io_w_mib"] = cg_cold["io_w_mib"]
        cg_d["cold_cpu_s"] = cg_cold["cpu_s"]
        cg_d["warm_io_r_mib"] = cg_warm["io_r_mib"]
        cg_d["warm_io_w_mib"] = cg_warm["io_w_mib"]
        cg_d["warm_cpu_s"] = cg_warm["cpu_s"]
    cg_d["peak_anon_sampled_mib"] = round(peak_holder["anon_bytes"] / (1024.0 * 1024.0), 2)
    cg_d["peak_file_sampled_mib"] = round(peak_holder["file_bytes"] / (1024.0 * 1024.0), 2)
    total_errors = sum(err_counts.values())
    warm_sum = summarize_ms(warm_lats, errors=total_errors, elapsed_s=(sum(warm_lats) / 1000.0) if warm_lats else wall_s)
    # Note: for total_req error_pct, include cold attempt when not dynamic
    total_attempts = len(warm_lats) + total_errors + (0 if is_dynamic else (1 if cold_err is None else 0))
    err_pct = round((100.0 * total_errors / total_attempts), 4) if total_attempts > 0 else 0.0
    oom_killed = (cg_d["oom_kill_events_delta"] > 0) or (server_rc in (-9, 137))

    return {
        "engine": engine,
        "budget": mem_str,
        "budget_bytes": mem_bytes,
        "settings": srv["settings"],
        "cold_ms": cold_ms,
        "cold_err": cold_err,
        "sha256": cold_sha,
        "rows_len": cold_rows_len,
        "warm": warm_sum,
        "error_breakdown": err_counts,
        "error_pct": err_pct,
        "oom_killed": oom_killed,
        "server_exit_rc": server_rc,
        "cgroup": cg_d,
        "wall_s": round(wall_s, 4),
    }


def run_suite_a(results, save_fn):
    print("\n================ SUITE A: EQUAL-MEMORY CGROUP V2 (10M ROWS) ================", flush=True)
    bc_dir = os.path.join(DATA_ROOT, "bc_10m")
    ch_dir = os.path.join(DATA_ROOT, "ch_10m")
    queries = make_queries("orders_10m")
    dyn_qs = gen_dynamic_queries("orders_10m", count=100)
    plan = [
        ("10M_3WAY_JOIN", queries["3WAY_JOIN"], 30, False),
        ("10M_FILTERED_AGG", queries["FILTERED_AGG"], 50, False),
        ("10M_1M_GROUPS_TOP50", queries["1M_GROUPS_TOP50"], 20, False),
        ("10M_DYNAMIC_UNCACHED", (None, None), 100, True),
    ]
    suite_a = results.setdefault("suite_a", {})
    ref_sha = {}
    for qname, (bc_sql_q, ch_sql_q), n_warm, is_dyn in plan:
        cell = suite_a.setdefault(qname, {})
        for mem_str, mem_bytes in BUDGETS:
            if mem_str in cell and "blindcore" in cell[mem_str] and "clickhouse" in cell[mem_str]:
                print(f"[A] {qname} @ {mem_str}: SKIP (already saved)", flush=True)
                continue
            tag_base = f"a-{qname.lower().replace('_', '-')}-{mem_str.lower()}"
            bc_res = run_single_shape_in_cgroup(
                "blindcore", bc_dir, f"{tag_base}", mem_str, mem_bytes, bc_sql_q, n_warm, is_dyn, dyn_qs
            )
            ch_res = run_single_shape_in_cgroup(
                "clickhouse", ch_dir, f"{tag_base}", mem_str, mem_bytes, ch_sql_q, n_warm, is_dyn, dyn_qs
            )
            parity = None
            if bc_res["sha256"] and ch_res["sha256"]:
                parity = (bc_res["sha256"] == ch_res["sha256"])
            if bc_res["sha256"] and qname not in ref_sha:
                ref_sha[qname] = bc_res["sha256"]
            elif ch_res["sha256"] and qname not in ref_sha:
                ref_sha[qname] = ch_res["sha256"]
            cell[mem_str] = {
                "parity": parity,
                "blindcore": bc_res,
                "clickhouse": ch_res,
            }
            print(
                f"[A] {qname} @ {mem_str}: parity={parity} | "
                f"BC cold={bc_res['cold_ms']}ms p50={bc_res['warm']['p50_ms']}ms peak={bc_res['cgroup']['memory_peak_mib']}MiB oom={bc_res['oom_killed']} err={bc_res['error_breakdown']} | "
                f"CH cold={ch_res['cold_ms']}ms p50={ch_res['warm']['p50_ms']}ms peak={ch_res['cgroup']['memory_peak_mib']}MiB oom={ch_res['oom_killed']} err={ch_res['error_breakdown']}",
                flush=True,
            )
            save_fn()


def run_suite_b(results, save_fn):
    print("\n================ SUITE B: 10X+ BEYOND-RAM CURVE (10M -> 50M -> 100M) ================", flush=True)
    suite_b = results.setdefault("suite_b", {})
    for sz_tag, n_rows, orders_tbl in SIZES:
        bc_dir = os.path.join(DATA_ROOT, f"bc_{sz_tag}")
        ch_dir = os.path.join(DATA_ROOT, f"ch_{sz_tag}")
        queries = make_queries(orders_tbl)
        plan = [
            ("FILTERED_AGG", queries["FILTERED_AGG"], 20),
            ("3WAY_JOIN", queries["3WAY_JOIN"], 15),
            ("1M_GROUPS_TOP50", queries["1M_GROUPS_TOP50"], 10),
        ]
        sz_cell = suite_b.setdefault(sz_tag, {})
        for qname, (bc_sql_q, ch_sql_q), n_warm in plan:
            q_cell = sz_cell.setdefault(qname, {})
            for mem_str, mem_bytes in (("512M", 512 * 1024 * 1024), ("1G", 1024 * 1024 * 1024)):
                # Reuse fresh runs so warm counts match exact Suite B spec (20 / 15 / 10).
                tag_base = f"b-{sz_tag}-{qname.lower().replace('_', '-')}-{mem_str.lower()}"
                bc_res = run_single_shape_in_cgroup(
                    "blindcore", bc_dir, tag_base, mem_str, mem_bytes, bc_sql_q, n_warm
                )
                # Post-spill encryption check for 1M_GROUPS_TOP50 (verify zero plaintext spill/WAL leaks).
                if qname == "1M_GROUPS_TOP50":
                    bc_res["post_spill_canary_leaks"] = audit_encryption(
                        bc_dir, [CANARY_1.encode("ascii"), CANARY_2.encode("ascii")], max_scan_bytes_per_file=16 * 1024 * 1024
                    )["plaintext_hit_count"]
                ch_res = run_single_shape_in_cgroup(
                    "clickhouse", ch_dir, tag_base, mem_str, mem_bytes, ch_sql_q, n_warm
                )
                parity = None
                if bc_res["sha256"] and ch_res["sha256"]:
                    parity = (bc_res["sha256"] == ch_res["sha256"])
                q_cell[mem_str] = {
                    "parity": parity,
                    "blindcore": bc_res,
                    "clickhouse": ch_res,
                }
                print(
                    f"[B] {sz_tag} {qname} @ {mem_str}: parity={parity} | "
                    f"BC cold={bc_res['cold_ms']}ms p50={bc_res['warm']['p50_ms']}ms peak={bc_res['cgroup']['memory_peak_mib']}MiB r={bc_res['cgroup']['io_r_mib']}MiB w={bc_res['cgroup']['io_w_mib']}MiB oom={bc_res['oom_killed']} err={bc_res['error_breakdown']} | "
                    f"CH cold={ch_res['cold_ms']}ms p50={ch_res['warm']['p50_ms']}ms peak={ch_res['cgroup']['memory_peak_mib']}MiB r={ch_res['cgroup']['io_r_mib']}MiB w={ch_res['cgroup']['io_w_mib']}MiB oom={ch_res['oom_killed']} err={ch_res['error_breakdown']}",
                    flush=True,
                )
                save_fn()


def _build_raw_http_post(host, port, path, body, auth_token=None):
    hdrs = [
        f"POST {path} HTTP/1.1",
        f"Host: {host}:{port}",
        "Content-Type: text/plain",
        f"Content-Length: {len(body)}",
        "Connection: keep-alive",
    ]
    if auth_token:
        hdrs.append(f"Authorization: Bearer {auth_token}")
    return ("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii") + body


async def _read_http_response(reader):
    raw_hdr = await reader.readuntil(b"\r\n\r\n")
    lines = raw_hdr.split(b"\r\n")
    status = int(lines[0].split()[1])
    content_len = None
    chunked = False
    close = False
    for ln in lines[1:]:
        if not ln:
            continue
        low = ln.lower()
        if low.startswith(b"content-length:"):
            content_len = int(ln.split(b":", 1)[1].strip())
        elif low.startswith(b"transfer-encoding:") and b"chunked" in low:
            chunked = True
        elif low.startswith(b"connection:") and b"close" in low:
            close = True
    if chunked:
        chunks = []
        while True:
            sz_line = await reader.readline()
            sz = int(sz_line.strip().split(b";")[0], 16)
            if sz == 0:
                await reader.readline()
                break
            chunks.append(await reader.readexactly(sz))
            await reader.readexactly(2)
        body = b"".join(chunks)
    elif content_len is not None:
        body = await reader.readexactly(content_len) if content_len > 0 else b""
    else:
        body = await reader.read()
        close = True
    return status, body, close


def _c500_worker(args):
    host, port, path, req_body, auth_token, n_conns, duration_s, out_q, start_ev = args
    lats = []
    err_counts = {}

    async def runner():
        req_bytes = _build_raw_http_post(host, port, path, req_body.encode("utf-8"), auth_token)
        start_ev.wait()
        t_end = time.monotonic() + duration_s

        async def client_task(cid):
            reader = None
            writer = None
            await asyncio.sleep((cid % 50) * 0.002)
            while time.monotonic() < t_end:
                t0 = time.perf_counter()
                try:
                    if writer is None:
                        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=10.0)
                    writer.write(req_bytes)
                    await asyncio.wait_for(writer.drain(), timeout=15.0)
                    status, body, close = await asyncio.wait_for(_read_http_response(reader), timeout=30.0)
                    dt_ms = (time.perf_counter() - t0) * 1000.0
                    if status == 200:
                        lats.append(dt_ms)
                    else:
                        ek = classify_error(status, body)
                        err_counts[ek] = err_counts.get(ek, 0) + 1
                    if close:
                        writer.close()
                        writer = None
                        reader = None
                except Exception:
                    err_counts["conn_or_timeout"] = err_counts.get("conn_or_timeout", 0) + 1
                    if writer is not None:
                        try:
                            writer.close()
                        except Exception:
                            pass
                    writer = None
                    reader = None
                    await asyncio.sleep(0.01)
            if writer is not None:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

        await asyncio.gather(*(client_task(i) for i in range(n_conns)))

    asyncio.run(runner())
    out_q.put((lats, err_counts))


def run_c500_one(engine, data_dir, tag, mem_str, mem_bytes, sql, duration_s=15.0, total_conns=500, n_procs=5):
    assert total_conns % n_procs == 0
    per_proc = total_conns // n_procs
    if engine == "blindcore":
        srv = start_bc(data_dir, tag, mem_str=mem_str, drop_caches=True)
        host, port, path, tok = BC_HOST, BC_PORT, "/api/v1/query?format=json", BC_TOKEN
    else:
        srv = start_ch(data_dir, tag, mem_str=mem_str, mem_bytes=mem_bytes, queue_max_wait_ms=5000, drop_caches=True)
        q = urllib.parse.urlencode({"max_threads": "8", "use_query_cache": "0", "default_format": "JSONCompact"})
        host, port, path, tok = CH_HOST, CH_PORT, "/?" + q, None
    cg_dir = srv["cg_dir"]
    proc = srv["proc"]
    # Warm up once before starting the 15s C=500 window.
    cli = KeepAliveClient(host, port, timeout=60)
    try:
        if engine == "blindcore":
            bc_sql(cli, sql, fmt="json", retries=0)
        else:
            ch_exec(cli, sql, fmt="JSONCompact", retries=0)
    except Exception:
        pass
    cli.close()

    cg_before = read_cgroup_stats(cg_dir)
    peak_holder = {
        "anon_bytes": cg_before["anon_bytes"] or 0,
        "file_bytes": cg_before["file_bytes"] or 0,
        "memory_current_bytes": cg_before["memory_current_bytes"] or 0,
    }
    stop_ev = threading.Event()
    sampler = threading.Thread(target=read_peak_anon_file_loop, args=(cg_dir, stop_ev, peak_holder), daemon=True)
    sampler.start()

    out_q = mp.Queue()
    start_ev = mp.Event()
    procs = [
        mp.Process(target=_c500_worker, args=((host, port, path, sql, tok, per_proc, duration_s, out_q, start_ev),))
        for _ in range(n_procs)
    ]
    for p in procs:
        p.start()
    t0 = time.monotonic()
    start_ev.set()
    all_lats = []
    err_counts = {}
    for _ in range(n_procs):
        lats, ec = out_q.get()
        all_lats.extend(lats)
        for k, v in ec.items():
            err_counts[k] = err_counts.get(k, 0) + v
    for p in procs:
        p.join()
    elapsed = time.monotonic() - t0
    stop_ev.set()
    sampler.join(timeout=2.0)
    cg_after = read_cgroup_stats(cg_dir)
    server_rc = proc.poll()
    stop_server(proc, srv["unit"], cg_dir)

    cg_d = cgroup_delta(cg_before, cg_after, elapsed)
    cg_d["peak_anon_sampled_mib"] = round(peak_holder["anon_bytes"] / (1024.0 * 1024.0), 2)
    cg_d["peak_file_sampled_mib"] = round(peak_holder["file_bytes"] / (1024.0 * 1024.0), 2)
    total_err = sum(err_counts.values())
    total_req = len(all_lats) + total_err
    s = summarize_ms(all_lats, errors=total_err, elapsed_s=elapsed)
    oom_killed = (cg_d["oom_kill_events_delta"] > 0) or (server_rc in (-9, 137))
    s.update({
        "engine": engine,
        "budget": mem_str,
        "concurrency": total_conns,
        "duration_s": round(elapsed, 3),
        "total_requests": total_req,
        "error_pct": round((100.0 * total_err / total_req), 4) if total_req else 0.0,
        "error_breakdown": err_counts,
        "oom_killed": oom_killed,
        "server_exit_rc": server_rc,
        "settings": srv["settings"],
        "cgroup": cg_d,
    })
    return s


def run_suite_c(results, save_fn):
    print("\n================ SUITE C: FAIR C=500 CONCURRENCY RE-AUDIT (10M ROWS) ================", flush=True)
    bc_dir = os.path.join(DATA_ROOT, "bc_10m")
    ch_dir = os.path.join(DATA_ROOT, "ch_10m")
    bc_agg, ch_agg = make_queries("orders_10m")["FILTERED_AGG"]
    workloads = [
        ("10M_FILTERED_AGG", bc_agg, ch_agg),
        (
            "10M_PK_LOOKUP",
            "SELECT id, customer_id, amount FROM orders_10m WHERE id = 5000000",
            "SELECT id, customer_id, amount FROM orders_10m WHERE id = 5000000",
        ),
    ]
    suite_c = results.setdefault("suite_c", {})
    for wname, bc_q, ch_q in workloads:
        wcell = suite_c.setdefault(wname, {})
        for mem_str, mem_bytes in (("2G", 2 * 1024 * 1024 * 1024), ("4G", 4 * 1024 * 1024 * 1024)):
            tag = f"c-{wname.lower().replace('_', '-')}-{mem_str.lower()}"
            bc_res = run_c500_one("blindcore", bc_dir, tag, mem_str, mem_bytes, bc_q, duration_s=15.0, total_conns=500, n_procs=5)
            ch_res = run_c500_one("clickhouse", ch_dir, tag, mem_str, mem_bytes, ch_q, duration_s=15.0, total_conns=500, n_procs=5)
            wcell[mem_str] = {"blindcore": bc_res, "clickhouse": ch_res}
            print(
                f"[C] {wname} @ {mem_str} (C=500, 15s): "
                f"BC rps={bc_res['qps']} p50={bc_res['p50_ms']}ms p99={bc_res['p99_ms']}ms err={bc_res['error_breakdown']} peak={bc_res['cgroup']['memory_peak_mib']}MiB oom={bc_res['oom_killed']} | "
                f"CH rps={ch_res['qps']} p50={ch_res['p50_ms']}ms p99={ch_res['p99_ms']}ms err={ch_res['error_breakdown']} peak={ch_res['cgroup']['memory_peak_mib']}MiB oom={ch_res['oom_killed']}",
                flush=True,
            )
            save_fn()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--phases", default="load,a,b,c")
    parser.add_argument("--out", default=OUT_JSON)
    args = parser.parse_args()
    phases = [p.strip().lower() for p in args.phases.split(",") if p.strip()]

    os.makedirs(DATA_ROOT, exist_ok=True)
    os.makedirs(CFG_ROOT, exist_ok=True)

    results = {}
    if os.path.exists(args.out):
        try:
            with open(args.out, "r", encoding="ascii") as f:
                results = json.load(f)
        except Exception:
            results = {}

    results["meta"] = {
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": os.uname().nodename,
        "kernel": os.uname().release,
        "vcpus": NUM_VCPUS,
        "pricing_model": {
            "description": "AMD EPYC 9645 8-vCPU 16 GiB RAM NVMe bare-metal cloud node",
            "usd_per_hr": NODE_USD_PER_HR,
            "usd_per_s": round(NODE_USD_PER_S, 8),
        },
        "cgroup_isolation": "systemd-run --scope -p MemoryMax=M -p MemorySwapMax=0 -p IOAccounting=yes -p CPUAccounting=yes + unshare -m -C mount -t cgroup2 none /sys/fs/cgroup",
        "cgroup_note": "BlindCore detect_cgroup_memory_limit_bytes reads /sys/fs/cgroup/memory.max directly; unshare -m -C exposes the scope memory.max identically to Docker/K8s cgroup v2 namespaces.",
        "cold_cache_cmd": "sync && echo 3 > /proc/sys/vm/drop_caches",
        "blindcore_binary": BC_BIN,
        "clickhouse_binary": CH_BIN,
    }

    def save_fn():
        tmp = args.out + ".tmp"
        with open(tmp, "w", encoding="ascii") as f:
            json.dump(results, f, indent=2, sort_keys=False)
        os.replace(tmp, args.out)

    if "load" in phases:
        loads = results.setdefault("datasets", {})
        for sz_tag, n_rows, orders_tbl in SIZES:
            loads[sz_tag] = load_one_size(sz_tag, n_rows, orders_tbl)
            save_fn()

    if "load_ch" in phases:
        loads = results.setdefault("datasets", {})
        for sz_tag, n_rows, orders_tbl in SIZES:
            if sz_tag == "10m" and sz_tag in loads:
                continue
            ch_dir = os.path.join(DATA_ROOT, f"ch_{sz_tag}")
            if os.path.exists(ch_dir):
                shutil.rmtree(ch_dir)
            os.makedirs(ch_dir, exist_ok=True)
            t0 = time.perf_counter()
            srv = start_ch(ch_dir, f"load-{sz_tag}", mem_str=None)
            cli = KeepAliveClient(CH_HOST, CH_PORT, timeout=300)
            ch_active_bytes = None
            ch_uncomp_bytes = None
            try:
                for ddl in (
                    "CREATE TABLE customers (id Int64, region Int64, tier Int64) ENGINE = MergeTree() ORDER BY id",
                    "CREATE TABLE products (id Int64, category Int64, price Int64) ENGINE = MergeTree() ORDER BY id",
                    f"CREATE TABLE {orders_tbl} (id Int64, customer_id Int64, product_id Int64, region Int64, amount Int64, pad1 Int64, pad2 Int64) ENGINE = MergeTree() ORDER BY id",
                ):
                    st, body = ch_exec(cli, ddl, retries=1)
                    if st != 200:
                        raise RuntimeError(f"CH DDL failed {st}: {body[:300]}")
                for kind, tbl, cnt, ck in (
                    ("customers", "customers", CUSTOMERS_ROWS, 262144),
                    ("products", "products", PRODUCTS_ROWS, 10000),
                    ("orders", orders_tbl, n_rows, 262144),
                ):
                    res = subprocess.check_output(
                        [GEN_BIN, "ch", f"{CH_HOST}:{CH_PORT}", kind, tbl, str(cnt), str(ck)]
                    ).decode("ascii").strip()
                    print(f"  CH ingest: {res}", flush=True)
                cli.close()
                cli = KeepAliveClient(CH_HOST, CH_PORT, timeout=300)
                for tbl in ("customers", "products", orders_tbl):
                    st, body = ch_exec(cli, f"OPTIMIZE TABLE {tbl} FINAL", retries=1)
                    if st != 200:
                        raise RuntimeError(f"CH optimize failed {tbl}: {body[:300]}")
                st, body = ch_exec(cli, f"SELECT count() FROM {orders_tbl}", fmt="TabSeparated", retries=1)
                got = int(body.decode("ascii").strip())
                if got != n_rows:
                    raise RuntimeError(f"CH count mismatch {got} != {n_rows}")
                st, body = ch_exec(
                    cli,
                    "SELECT sum(bytes_on_disk), sum(data_uncompressed_bytes) FROM system.parts WHERE active AND database = 'default'",
                    fmt="TabSeparated",
                    retries=1,
                )
                parts_row = body.decode("ascii").strip().split("\t")
                if len(parts_row) == 2:
                    ch_active_bytes = int(parts_row[0])
                    ch_uncomp_bytes = int(parts_row[1])
            finally:
                cli.close()
                stop_server(srv["proc"], srv["unit"], srv["cg_dir"])
            raw_ch_bytes = (n_rows * 7 + CUSTOMERS_ROWS * 3 + PRODUCTS_ROWS * 3) * 8
            ch_disk_bytes = dir_size_bytes(ch_dir)
            loads[sz_tag] = {
                "size_tag": sz_tag,
                "orders_rows": n_rows,
                "orders_table": orders_tbl,
                "ch_version": srv["version"],
                "ch_load_s": round(time.perf_counter() - t0, 3),
                "raw_ch_mib": round(raw_ch_bytes / (1024.0 * 1024.0), 2),
                "ch_active_disk_mib": round(ch_active_bytes / (1024.0 * 1024.0), 2) if ch_active_bytes is not None else None,
                "ch_uncompressed_mib": round(ch_uncomp_bytes / (1024.0 * 1024.0), 2) if ch_uncomp_bytes is not None else None,
                "ch_disk_mib": round(ch_disk_bytes / (1024.0 * 1024.0), 2),
                "ch_ratio_vs_raw": round(ch_active_bytes / raw_ch_bytes, 3) if ch_active_bytes is not None else None,
            }
            print(f"[LOAD_CH] DONE {sz_tag}: active={loads[sz_tag]['ch_active_disk_mib']} MiB ({loads[sz_tag]['ch_load_s']}s)", flush=True)
            save_fn()

    if "a" in phases:
        run_suite_a(results, save_fn)

    if "b" in phases:
        run_suite_b(results, save_fn)

    if "b_ch" in phases:
        print("\n================ SUITE B (CLICKHOUSE 10M -> 50M -> 100M) ================", flush=True)
        suite_b = results.setdefault("suite_b", {})
        for sz_tag, n_rows, orders_tbl in SIZES:
            ch_dir = os.path.join(DATA_ROOT, f"ch_{sz_tag}")
            queries = make_queries(orders_tbl)
            plan = [
                ("FILTERED_AGG", queries["FILTERED_AGG"][1], 20),
                ("3WAY_JOIN", queries["3WAY_JOIN"][1], 15),
                ("1M_GROUPS_TOP50", queries["1M_GROUPS_TOP50"][1], 10),
            ]
            sz_cell = suite_b.setdefault(sz_tag, {})
            for qname, ch_sql_q, n_warm in plan:
                q_cell = sz_cell.setdefault(qname, {})
                for mem_str, mem_bytes in (("512M", 512 * 1024 * 1024), ("1G", 1024 * 1024 * 1024)):
                    tag_base = f"b-ch-{sz_tag}-{qname.lower().replace('_', '-')}-{mem_str.lower()}"
                    ch_res = run_single_shape_in_cgroup(
                        "clickhouse", ch_dir, tag_base, mem_str, mem_bytes, ch_sql_q, n_warm
                    )
                    q_cell.setdefault(mem_str, {})["clickhouse"] = ch_res
                    print(
                        f"[B-CH] {sz_tag} {qname} @ {mem_str}: cold={ch_res['cold_ms']}ms p50={ch_res['warm']['p50_ms']}ms peak={ch_res['cgroup']['memory_peak_mib']}MiB r={ch_res['cgroup']['io_r_mib']}MiB w={ch_res['cgroup']['io_w_mib']}MiB oom={ch_res['oom_killed']} err={ch_res['error_breakdown']}",
                        flush=True,
                    )
                    save_fn()

    if "b_bc_probe" in phases:
        # Safely probe BlindCore 50m load inside MemoryMax=8G so host production services are never threatened.
        print("\n================ SUITE B (BLINDCORE 50M SAFE 8G CGROUP LOAD PROBE) ================", flush=True)
        bc_dir = os.path.join(DATA_ROOT, "bc_50m_probe")
        if os.path.exists(bc_dir):
            shutil.rmtree(bc_dir)
        os.makedirs(bc_dir, exist_ok=True)
        probe = {"budget": "8G", "rows_target": 50_000_000, "compact_ms": 500, "chunk_rows": 131072}
        t0 = time.perf_counter()
        srv = start_bc(bc_dir, "load-50m-8g", mem_str="8G", compact_ms="500")
        cli = KeepAliveClient(BC_HOST, BC_PORT, timeout=60)
        try:
            for ddl in (
                "CREATE TABLE customers (id BIGINT, region BIGINT, tier BIGINT)",
                "CREATE TABLE products (id BIGINT, category BIGINT, price BIGINT)",
                "CREATE TABLE orders_50m (id BIGINT, customer_id BIGINT, product_id BIGINT, region BIGINT, amount BIGINT, pad1 BIGINT, pad2 BIGINT)",
            ):
                st, body = bc_sql(cli, ddl, retries=1)
                if st != 200:
                    raise RuntimeError(f"BC DDL failed {st}: {body[:200]}")
            cli.close()
            for kind, tbl, cnt, ck in (
                ("customers", "customers", CUSTOMERS_ROWS, 131072),
                ("products", "products", PRODUCTS_ROWS, 10000),
                ("orders", "orders_50m", 50_000_000, 131072),
            ):
                p = subprocess.run(
                    [GEN_BIN, "bc", f"{BC_HOST}:{BC_PORT}", kind, tbl, str(cnt), str(ck), BC_TOKEN],
                    capture_output=True, text=True, timeout=600,
                )
                if p.returncode != 0:
                    probe["status"] = "failed_during_ingest"
                    probe["failed_table"] = tbl
                    probe["rc"] = p.returncode
                    probe["stderr"] = (p.stderr or "")[-400:]
                    break
                print(f"  BC 50m probe ingest: {p.stdout.strip()}", flush=True)
            else:
                probe["status"] = "loaded_ok"
                cli = KeepAliveClient(BC_HOST, BC_PORT, timeout=120)
                st, body = bc_sql(cli, "SELECT COUNT(*) FROM orders_50m", fmt="json", retries=0)
                probe["count_status"] = st
                if st == 200:
                    probe["count"] = int(parse_bc_json(body)[0][0])
                cli.close()
        except Exception as exc:
            probe["status"] = "exception"
            probe["error"] = str(exc)[:300]
        finally:
            cg_after = read_cgroup_stats(srv["cg_dir"])
            probe["elapsed_s"] = round(time.perf_counter() - t0, 3)
            probe["cgroup_memory_peak_mib"] = (
                round(cg_after["memory_peak_bytes"] / (1024.0 * 1024.0), 2)
                if cg_after["memory_peak_bytes"] is not None else None
            )
            probe["oom_kill_events"] = cg_after["oom_kill_events"]
            probe["server_exit_rc"] = srv["proc"].poll()
            stop_server(srv["proc"], srv["unit"], srv["cg_dir"])
        results["bc_50m_8g_load_probe"] = probe
        print(f"[B-BC-PROBE] {probe}", flush=True)
        save_fn()

    if "c" in phases:
        run_suite_c(results, save_fn)

    save_fn()
    print(f"\n[DONE] Wrote {args.out}", flush=True)


if __name__ == "__main__":
    main()
