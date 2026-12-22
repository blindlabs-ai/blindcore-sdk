#!/usr/bin/env python3
"""Head-to-head encrypted BlindCore (BLINDCORE_SLAB_COL_AEAD_V3 AES-256-GCM) benchmark on Ryzen 9 3900X
under strict Linux cgroup v2 (MemorySwapMax=0, drop_caches=3, BLINDCORE_MAX_THREADS=24).
Mirrors bench_ch_1tb.py identically for Suite E (1b_100gb @ 16G & 32G) and Suite F (1tb_32gb @ 32G)."""
import argparse, hashlib, http.client, json, math, os, secrets, shutil, subprocess, sys, threading, time

BULK_BIN = os.environ.get("BLINDCORE_BULK_BIN", "/path/to/blindcore-bulk-load")
API_BIN = os.environ.get("BLINDCORE_API_BIN", "/path/to/blindcore-api")
WORK_ROOT = os.environ.get("BENCH_WORK_ROOT", "/tmp/bench_1tb")
OUT_DIR = os.environ.get("BENCH_OUT_DIR", os.path.dirname(os.path.abspath(__file__)))
CH_JSON = os.path.join(OUT_DIR, "ryzen_1b_1tb_ch_results.json")
OUT_JSON = os.path.join(OUT_DIR, "ryzen_1b_1tb_bc_results.json")
BC_HOST, BC_PORT = "127.0.0.1", 18442
SEED_INT = 0xB11DC0AE20260001  # 12762568773134057473 (exact match to gen_1tb.rs / ch_1b_1tb_results.json)
SEED_HEX = "0xB11DC0AE20260001"
GIB = 1024 ** 3
MIN_FREE_GIB = 100.0
RYZEN_USD_HR, EPYC_USD_HR = 0.14, 0.20
RYZEN_USD_S, EPYC_USD_S = RYZEN_USD_HR / 3600.0, EPYC_USD_HR / 3600.0
CANARY_NEEDLES = [
    b"proto=h2", b"blindbench/1.0", b"svc=checkout-api",
    b"e/us-east-1a/", b"content_type=application/json", b"/v2/events/ingest",
]

def splitmix64(z):
    z = (z + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    return (z ^ (z >> 31)) & 0xFFFFFFFFFFFFFFFF

def norm_val(v):
    if v is None: return "NULL"
    if isinstance(v, bool): return "1" if v else "0"
    if isinstance(v, int): return str(v)
    if isinstance(v, float):
        return str(int(v)) if (math.isfinite(v) and v == int(v) and abs(v) < 1e15) else f"{v:.6f}"
    s = str(v).strip()
    try: return str(int(s))
    except ValueError: pass
    try:
        fv = float(s)
        return str(int(fv)) if (math.isfinite(fv) and fv == int(fv) and abs(fv) < 1e15) else f"{fv:.6f}"
    except ValueError:
        return s

def canonical_checksum(rows):
    h = hashlib.sha256()
    for row in rows:
        h.update(("\t".join(norm_val(c) for c in row) + "\n").encode("utf-8"))
    return h.hexdigest()

def pct_rank(sv, p):
    return None if not sv else sv[max(0, min(len(sv) - 1, math.ceil(p * len(sv)) - 1))]

def cost_usd_per_1m(qps, usd_s=RYZEN_USD_S):
    return round((1_000_000.0 / qps) * usd_s, 6) if (qps and qps > 0.0) else None

def dual_denom_metrics(cold_ms, warm_ms, warm_elapsed_s=None):
    all_ms = list(cold_ms) + list(warm_ms)
    ts = sum(all_ms) / 1000.0
    ci_qps = (len(all_ms) / ts) if ts > 0.0 else 0.0
    ws = warm_elapsed_s if (warm_elapsed_s and warm_elapsed_s > 0.0) else (sum(warm_ms) / 1000.0)
    sw_qps = (len(warm_ms) / ws) if (warm_ms and ws > 0.0) else 0.0
    return {
        "cold_inclusive_n": len(all_ms), "cold_inclusive_total_s": round(ts, 4),
        "cold_inclusive_qps": round(ci_qps, 4),
        "cold_inclusive_usd_per_1m": cost_usd_per_1m(ci_qps, RYZEN_USD_S),
        "cold_inclusive_epyc_ref_usd_per_1m": cost_usd_per_1m(ci_qps, EPYC_USD_S),
        "steady_state_warm_n": len(warm_ms), "steady_state_warm_total_s": round(ws, 4),
        "steady_state_warm_qps": round(sw_qps, 4),
        "steady_state_warm_usd_per_1m": cost_usd_per_1m(sw_qps, RYZEN_USD_S),
        "steady_state_warm_epyc_ref_usd_per_1m": cost_usd_per_1m(sw_qps, EPYC_USD_S),
    }

def summarize_ms(vals, errors=0, elapsed_s=None):
    if not vals:
        return {"n_ok": 0, "errors": errors, "p50_ms": None, "p95_ms": None, "p99_ms": None,
                "min_ms": None, "max_ms": None, "mean_ms": None,
                "elapsed_s": round(elapsed_s or 0.0, 4), "qps": 0.0, "cost_usd_per_1m_queries": None}
    s = sorted(vals)
    ds = elapsed_s if (elapsed_s and elapsed_s > 0.0) else (sum(s) / 1000.0)
    qps = len(s) / ds if ds > 0.0 else 0.0
    return {"n_ok": len(s), "errors": errors, "p50_ms": round(pct_rank(s, 0.50), 3),
            "p95_ms": round(pct_rank(s, 0.95), 3), "p99_ms": round(pct_rank(s, 0.99), 3),
            "min_ms": round(s[0], 3), "max_ms": round(s[-1], 3), "mean_ms": round(sum(s) / len(s), 3),
            "elapsed_s": round(ds, 4), "qps": round(qps, 4), "cost_usd_per_1m_queries": cost_usd_per_1m(qps)}

def disk_status(path=WORK_ROOT):
    u = shutil.disk_usage(path)
    return {"total_gib": round(u.total / GIB, 2), "used_gib": round(u.used / GIB, 2), "free_gib": round(u.free / GIB, 2)}

def check_disk_safe(label=""):
    st = disk_status(WORK_ROOT)
    if st["free_gib"] < MIN_FREE_GIB:
        raise RuntimeError(f"DISK SAFETY ABORT [{label}]: free={st['free_gib']} GiB < {MIN_FREE_GIB}")
    return st

def du_sb_bytes(path):
    return int(subprocess.check_output(["du", "-sb", path], text=True).split()[0]) if os.path.exists(path) else 0

def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for ch in iter(lambda: f.read(1 << 20), b""):
            h.update(ch)
    return h.hexdigest()

def drop_os_caches():
    subprocess.run(["sudo", "sh", "-c", "sync && echo 3 > /proc/sys/vm/drop_caches"], check=True)
    time.sleep(0.3)

def read_cg(cg_dir):
    out = {"memory_max_bytes": None, "memory_swap_max_bytes": None, "memory_swap_current_bytes": 0,
           "memory_current_bytes": None, "memory_peak_bytes": None, "anon_bytes": None, "file_bytes": None,
           "kernel_bytes": None, "oom_events": 0, "oom_kill_events": 0, "max_events": 0,
           "io_rbytes": 0, "io_wbytes": 0, "io_rios": 0, "io_wios": 0, "cpu_usage_usec": 0}
    if not cg_dir or not os.path.isdir(cg_dir): return out
    def rt(n):
        try: return open(os.path.join(cg_dir, n), "r", encoding="ascii").read().strip()
        except OSError: return None
    for k, fn in (("memory_max_bytes", "memory.max"), ("memory_swap_max_bytes", "memory.swap.max"),
                  ("memory_swap_current_bytes", "memory.swap.current"), ("memory_current_bytes", "memory.current"),
                  ("memory_peak_bytes", "memory.peak")):
        t = rt(fn)
        if t is not None and t != "max":
            try: out[k] = int(t)
            except ValueError: pass
    for ln in (rt("memory.stat") or "").splitlines():
        p = ln.split()
        if len(p) == 2 and p[0] in ("anon", "file", "kernel"):
            try: out[p[0] + "_bytes"] = int(p[1])
            except ValueError: pass
    for ln in (rt("memory.events") or "").splitlines():
        p = ln.split()
        if len(p) == 2 and p[0] in ("oom", "oom_kill", "max"):
            try: out[p[0] + "_events"] = int(p[1])
            except ValueError: pass
    for ln in (rt("io.stat") or "").splitlines():
        for tok in ln.split()[1:]:
            if "=" in tok:
                k, v = tok.split("=", 1)
                if k in ("rbytes", "wbytes", "rios", "wios"):
                    try: out["io_" + k] += int(v)
                    except ValueError: pass
    for ln in (rt("cpu.stat") or "").splitlines():
        p = ln.split()
        if len(p) == 2 and p[0] == "usage_usec":
            try: out["cpu_usage_usec"] = int(p[1])
            except ValueError: pass
    return out

class CgSampler:
    def __init__(self, cg_dir, interval_s=0.10):
        self.cg_dir, self.interval_s = cg_dir, interval_s
        self.stop_ev = threading.Event()
        self.pt = self.pa = self.pf = self.pk = self.ps = 0
        self.last_live = None
        self.thr = threading.Thread(target=self._run, daemon=True)
    def _sample(self):
        if not self.cg_dir or not os.path.isdir(self.cg_dir): return
        s = read_cg(self.cg_dir)
        if s.get("memory_max_bytes") is not None or s.get("memory_swap_max_bytes") is not None:
            self.last_live = s
        for attr, k in (("pt", "memory_peak_bytes"), ("pt", "memory_current_bytes"),
                        ("pa", "anon_bytes"), ("pf", "file_bytes"), ("pk", "kernel_bytes"),
                        ("ps", "memory_swap_current_bytes")):
            v = s.get(k)
            if v is not None and v > getattr(self, attr): setattr(self, attr, v)
    def _run(self):
        while not self.stop_ev.is_set():
            self._sample(); self.stop_ev.wait(self.interval_s)
        self._sample()
    def start(self): self._sample(); self.thr.start()
    def stop(self):
        self.stop_ev.set(); self.thr.join(timeout=2.0); self._sample()
        mb = 1024.0 * 1024.0
        return {"peak_total_mib": round(self.pt / mb, 2), "peak_anon_mib": round(self.pa / mb, 2),
                "peak_file_mib": round(self.pf / mb, 2), "peak_kernel_mib": round(self.pk / mb, 2),
                "peak_swap_bytes": self.ps, "last_live": self.last_live}

def cg_delta(b, a, pk):
    mb = 1024.0 * 1024.0
    sm, sc, ps = a["memory_swap_max_bytes"], a["memory_swap_current_bytes"], pk["peak_swap_bytes"]
    return {
        "memory_max_gib": round(a["memory_max_bytes"] / GIB, 3) if a["memory_max_bytes"] else None,
        "memory_swap_max_bytes": sm, "memory_swap_current_bytes": sc, "memory_swap_peak_bytes": ps,
        "swap_strict_zero": (sm == 0 and sc in (0, None) and ps == 0),
        "peak_total_mib": pk["peak_total_mib"], "peak_anon_mib": pk["peak_anon_mib"],
        "peak_file_mib": pk["peak_file_mib"], "peak_kernel_mib": pk["peak_kernel_mib"],
        "io_read_mib": round(max(0, a["io_rbytes"] - b["io_rbytes"]) / mb, 2),
        "io_write_mib": round(max(0, a["io_wbytes"] - b["io_wbytes"]) / mb, 2),
        "io_rios": max(0, a["io_rios"] - b["io_rios"]), "io_wios": max(0, a["io_wios"] - b["io_wios"]),
        "cpu_s": round(max(0, a["cpu_usage_usec"] - b["cpu_usage_usec"]) / 1e6, 4),
        "oom_events": max(0, a["oom_events"] - b["oom_events"]),
        "oom_kill_events": max(0, a["oom_kill_events"] - b["oom_kill_events"]),
        "max_events": max(0, a["max_events"] - b["max_events"]),
    }

def entropy_bpb(buf):
    if not buf: return 0.0
    c = [0] * 256
    for b in buf: c[b] += 1
    n = float(len(buf))
    return -sum((x / n) * math.log2(x / n) for x in c if x)

def audit_encryption(data_dir, max_slabs_entropy=128, max_slabs_canary=128):
    slabs, parity_sz, magic_counts, non_v3 = [], 0, {}, 0
    for root, _, files in os.walk(data_dir):
        for fn in sorted(files):
            p = os.path.join(root, fn)
            if fn.endswith(".slab"): slabs.append(p)
            elif fn.endswith(".apq"): parity_sz += os.path.getsize(p)
    slabs.sort()
    for p in slabs:
        with open(p, "rb") as f: m = f.read(8)
        mk = m.decode("ascii", "replace")
        magic_counts[mk] = magic_counts.get(mk, 0) + 1
        if m != b"BLINDCORE_SLAB_COL_AEAD_V3": non_v3 += 1
    step = max(1, len(slabs) // max_slabs_entropy)
    ent_samples = slabs[::step][:max_slabs_entropy]
    ents = []
    for p in ent_samples:
        with open(p, "rb") as f:
            f.seek(256)
            ents.append(entropy_bpb(f.read(262144)))
    c_step = max(1, len(slabs) // max_slabs_canary)
    c_samples = slabs[::c_step][:max_slabs_canary]
    leaks = []
    for p in c_samples:
        with open(p, "rb") as f:
            buf = f.read(8 * 1024 * 1024)
        for nd in CANARY_NEEDLES:
            if nd in buf:
                leaks.append({"file": os.path.relpath(p, data_dir), "needle": nd.decode("ascii")})
    # Also scan manifest files for plaintext needles
    m_dir = os.path.join(data_dir, "manifest")
    if os.path.isdir(m_dir):
        for fn in os.listdir(m_dir):
            fp = os.path.join(m_dir, fn)
            if os.path.isfile(fp):
                with open(fp, "rb") as f: buf = f.read(8 * 1024 * 1024)
                for nd in CANARY_NEEDLES:
                    if nd in buf: leaks.append({"file": f"manifest/{fn}", "needle": nd.decode("ascii")})
    return {
        "encrypted_columnar_slab_count": len(slabs), "encrypted_columnar_v3_count": magic_counts.get("BLINDCORE_SLAB_COL_AEAD_V3", 0),
        "non_encrypted_columnar_v3_count": non_v3, "magic_counts": magic_counts,
        "entropy_sampled_slabs": len(ents),
        "entropy_min_bpb": round(min(ents), 4) if ents else 0.0,
        "entropy_mean_bpb": round(sum(ents) / len(ents), 4) if ents else 0.0,
        "canary_sampled_slabs": len(c_samples), "canary_leak_count": len(leaks), "canary_leaks": leaks[:10],
        "parity_apq_bytes": parity_sz, "parity_file_gib": round(parity_sz / GIB, 3),
        "entropy_pass": bool(ents and min(ents) >= 7.90),
    }

def read_cg_pids(cg_dir):
    try: return [int(x) for x in open(os.path.join(cg_dir, "cgroup.procs")).read().split() if x.isdigit()]
    except OSError: return []

def stop_unit(proc, unit, cg_dir):
    if cg_dir and os.path.isdir(cg_dir):
        for pid in read_cg_pids(cg_dir):
            try: os.kill(pid, 15)
            except OSError: pass
    if proc is not None:
        try: proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            for pid in read_cg_pids(cg_dir):
                try: os.kill(pid, 9)
                except OSError: pass
            try: proc.kill(); proc.wait(timeout=5)
            except Exception: pass
    if unit:
        subprocess.run(["sudo", "systemctl", "stop", f"{unit}.scope"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["sudo", "systemctl", "reset-failed", f"{unit}.scope"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(40):
            if not os.path.isdir(cg_dir): break
            time.sleep(0.05)

def start_bc(tag, data_dir, mem_str, aead_key, token, max_threads=24):
    unit = f"bc1tb-{tag}-{int(time.time()*1000)}"
    cg_dir = f"/sys/fs/cgroup/system.slice/{unit}.scope"
    log_p = os.path.join(WORK_ROOT, f"bc_run_{tag}.log")
    cmd = (f"ulimit -n 65536 && exec sudo systemd-run --unit={unit} --scope -p MemoryMax={mem_str} -p MemorySwapMax=0 "
           f"-p IOAccounting=yes -p CPUAccounting=yes sudo -u a112 "
           f"env BLINDCORE_AEAD_KEY={aead_key} BLINDCORE_API_TOKEN={token} BLINDCORE_MAX_THREADS={max_threads} "
           f"BLINDCORE_SCRUB_INTERVAL_SECS=3600 BLINDCORE_DISK_GB=0 "
           f"{API_BIN} --api-bind {BC_HOST}:{BC_PORT} --data-dir {data_dir} --disk-gb 0")
    lf = open(log_p, "wb")
    proc = subprocess.Popen(["bash", "-c", cmd], stdout=lf, stderr=lf)
    ok = False
    for _ in range(300):
        if proc.poll() is not None: break
        try:
            c = http.client.HTTPConnection(BC_HOST, BC_PORT, timeout=10)
            c.request("POST", "/api/v1/query?format=json", body=b"SELECT 1",
                      headers={"Authorization": f"Bearer {token}", "Content-Type": "text/plain"})
            r = c.getresponse(); r.read(); c.close()
            if r.status == 200: ok = True; break
        except Exception: time.sleep(0.2)
    if not ok:
        lf.close(); stop_unit(proc, unit, cg_dir)
        raise RuntimeError(f"blindcore-api failed to start for {tag}; see {log_p}")
    return proc, unit, cg_dir, lf

def bc_query(conn, sql, token, timeout_s=1800):
    t0 = time.perf_counter()
    conn.request("POST", "/api/v1/query?format=json", body=sql.encode("utf-8"),
                 headers={"Authorization": f"Bearer {token}", "Content-Type": "text/plain", "Connection": "keep-alive"})
    r = conn.getresponse(); body = r.read()
    ms = (time.perf_counter() - t0) * 1000.0
    if r.status != 200:
        raise RuntimeError(f"HTTP {r.status}: {body[:400].decode('utf-8','replace')}")
    return json.loads(body), ms

def make_pk_keys(n_rows, count=100):
    return [int(splitmix64(0xCAFE_BABE_1234_5678 ^ (i * 0x9E3779B97F4A7C15)) % n_rows) for i in range(count)]

def make_queries():
    return [
        ("Q1_COUNT_STAR", "SELECT COUNT(*) FROM events"),
        ("Q2_FILTERED_AGG", "SELECT region, COUNT(*), SUM(amount) FROM events WHERE amount > 500 GROUP BY region ORDER BY region"),
        ("Q3_3WAY_JOIN", "SELECT c.tier, p.category, COUNT(*), SUM(e.amount) FROM events e JOIN customers c ON e.customer_id = c.id JOIN products p ON e.product_id = p.id WHERE e.region = 3 GROUP BY c.tier, p.category ORDER BY c.tier, p.category"),
        ("Q4_1M_GROUPS_TOP50", "SELECT customer_id, COUNT(*), SUM(amount) FROM events GROUP BY customer_id ORDER BY SUM(amount) DESC, customer_id ASC LIMIT 50"),
    ]

def load_bc(name, data_dir, n_rows, pb, rb, aead_key, threads=24, skip_parity=False):
    check_disk_safe(f"pre_load_{name}")
    if os.path.exists(data_dir): shutil.rmtree(data_dir)
    os.makedirs(data_dir, exist_ok=True)
    unit = f"bc1tb-load-{name}-{int(time.time()*1000)}"
    cg_dir = f"/sys/fs/cgroup/system.slice/{unit}.scope"
    log_p = os.path.join(WORK_ROOT, f"bc_load_{name}.log")
    sp_flag = " --skip-parity" if skip_parity else ""
    cmd = (f"ulimit -n 65536 && exec sudo systemd-run --unit={unit} --scope -p MemoryMax=32G -p MemorySwapMax=0 "
           f"-p IOAccounting=yes -p CPUAccounting=yes sudo -u a112 {BULK_BIN} --data-dir {data_dir} --table events "
           f"--rows {n_rows} --payload-bytes {pb} --rand-bytes {rb} --seed {SEED_INT} "
           f"--load-dims --threads {threads} --aead-key-hex {aead_key}{sp_flag}")
    print(f"[LOAD] {name}: rows={n_rows} P={pb} R={rb} skip_parity={skip_parity} mem=32G", flush=True)
    t0 = time.perf_counter()
    with open(log_p, "wb") as lf:
        proc = subprocess.Popen(["bash", "-c", cmd], stdout=lf, stderr=lf)
        while not os.path.isdir(cg_dir) and proc.poll() is None: time.sleep(0.05)
        cg0 = read_cg(cg_dir); samp = CgSampler(cg_dir, 0.25); samp.start()
        peak_used = disk_status()["used_gib"]
        abort_err = None
        while proc.poll() is None:
            st = disk_status()
            if st["used_gib"] > peak_used: peak_used = st["used_gib"]
            if st["free_gib"] < MIN_FREE_GIB:
                abort_err = f"DISK SAFETY ABORT during load {name}: free={st['free_gib']} GiB"
                stop_unit(proc, unit, cg_dir); break
            time.sleep(2.0)
        rc = proc.wait()
        pk = samp.stop()
        cg1 = read_cg(cg_dir)
        if cg1.get("memory_swap_max_bytes") is None and pk.get("last_live"):
            cg1 = pk["last_live"]
    if abort_err: raise RuntimeError(abort_err)
    wall_s = round(time.perf_counter() - t0, 2)
    stop_unit(None, unit, cg_dir)
    cgd = cg_delta(cg0, cg1, pk)
    assert cgd["swap_strict_zero"], f"swap != 0 on load {name}: {cgd}"
    assert cgd["oom_kill_events"] == 0, f"oom_kill != 0 on load {name}: {cgd}"
    txt = open(log_p, "r", encoding="utf-8", errors="replace").read().strip()
    if rc != 0: raise RuntimeError(f"load {name} rc={rc}: {txt[-600:]}")
    loader_json = json.loads(txt.splitlines()[-1])
    du = du_sb_bytes(data_dir)
    enc = audit_encryption(data_dir)
    raw_bytes = n_rows * (100 if name == "1b_100gb" else 512)
    info = {
        "dataset": name, "seed": SEED_HEX, "rows": n_rows, "payload_bytes": pb, "rand_bytes": rb,
        "raw_logical_bytes": raw_bytes, "raw_logical_gb": round(raw_bytes / 1e9, 3),
        "raw_logical_gib": round(raw_bytes / GIB, 3), "skip_parity": skip_parity,
        "wall_time_s": wall_s, "loader_elapsed_ms": loader_json["elapsed_ms"],
        "slabs_disk_bytes": loader_json["disk_bytes"], "slabs_disk_gib": round(loader_json["disk_bytes"] / GIB, 3),
        "du_sb_bytes": du, "du_sb_gib": round(du / GIB, 3),
        "compression_ratio_vs_raw_slabs": round(raw_bytes / loader_json["disk_bytes"], 3),
        "compression_ratio_vs_raw_total": round(raw_bytes / du, 3),
        "ingest_raw_gb_per_s": round((raw_bytes / 1e9) / wall_s, 3),
        "ingest_cgroup": cgd, "peak_mnt_data_used_gib": peak_used,
        "post_load_disk": disk_status(), "encryption_audit": enc,
        "aead_key_sha256_16": hashlib.sha256(aead_key.encode()).hexdigest()[:16],
    }
    print(f"  [LOAD DONE] {name}: wall={wall_s}s slabs={info['slabs_disk_gib']}GiB du={info['du_sb_gib']}GiB "
          f"parity={enc['parity_file_gib']}GiB v3={enc['encrypted_columnar_v3_count']}/{enc['encrypted_columnar_slab_count']} "
          f"ent_min={enc['entropy_min_bpb']} leaks={enc['canary_leak_count']} peak={cgd['peak_total_mib']}MiB", flush=True)
    return info

def run_shape(suite, data_dir, mem_str, q_name, sql, warm_runs, aead_key, token, ch_ref, max_threads=24):
    drop_os_caches()
    proc, unit, cg_dir, lf = start_bc(f"{suite}-{mem_str}-{q_name}", data_dir, mem_str, aead_key, token, max_threads)
    res = {"query": q_name, "sql": sql, "memory_limit": mem_str, "cold_ms": None, "cold_ok": False, "cold_error": None,
           "sha256": None, "parity_vs_ch": False, "ch_sha256": ch_ref["sha256"], "row_count": 0, "sample_rows": [],
           "warm": None, "warm_ms_list": [], "cold_cgroup": None, "warm_cgroup": None, "oom": False}
    try:
        conn = http.client.HTTPConnection(BC_HOST, BC_PORT, timeout=1800)
        cg0 = read_cg(cg_dir); s0 = CgSampler(cg_dir, 0.10); s0.start()
        try:
            obj, cms = bc_query(conn, sql, token)
            rows = obj["rows"]
            res["cold_ms"] = round(cms, 3)
            res["cold_ok"] = True
            res["sha256"] = canonical_checksum(rows)
            res["parity_vs_ch"] = (res["sha256"] == ch_ref["sha256"])
            res["row_count"] = len(rows); res["sample_rows"] = rows[:3]
        except Exception as e:
            res["cold_error"] = str(e)[:400]
        finally:
            pk0 = s0.stop()
            cg1 = read_cg(cg_dir)
            if cg1.get("memory_swap_max_bytes") is None and pk0.get("last_live"): cg1 = pk0["last_live"]
            res["cold_cgroup"] = cg_delta(cg0, cg1, pk0)
            res["oom"] = res["cold_cgroup"]["oom_kill_events"] > 0 or ("RemoteDisconnected" in (res["cold_error"] or ""))
        if res["cold_cgroup"]["memory_swap_max_bytes"] is not None:
            assert res["cold_cgroup"]["swap_strict_zero"], f"swap != 0 on {suite} {mem_str} {q_name}: {res['cold_cgroup']}"
        w_ms = []
        w_el = 0.0
        w_err = 0
        if res["cold_ok"] and not res["oom"]:
            cgw0 = read_cg(cg_dir); sw = CgSampler(cg_dir, 0.10); sw.start()
            t_w0 = time.perf_counter()
            try:
                for _ in range(warm_runs):
                    wo, ms = bc_query(conn, sql, token)
                    assert canonical_checksum(wo["rows"]) == res["sha256"], f"warm drift on {q_name}"
                    w_ms.append(round(ms, 3))
            except Exception as e:
                w_err += 1
                res["warm_error"] = str(e)[:400]
            finally:
                w_el = time.perf_counter() - t_w0
                pkw = sw.stop()
                cgw1 = read_cg(cg_dir)
                if cgw1.get("memory_swap_max_bytes") is None and pkw.get("last_live"): cgw1 = pkw["last_live"]
                res["warm_cgroup"] = cg_delta(cgw0, cgw1, pkw)
                res["oom"] = res["oom"] or (res["warm_cgroup"]["oom_kill_events"] > 0)
            if res["warm_cgroup"]["memory_swap_max_bytes"] is not None:
                assert res["warm_cgroup"]["swap_strict_zero"], f"warm swap != 0 on {suite} {mem_str} {q_name}"
        conn.close()
        res["warm_ms_list"] = w_ms
        res["warm"] = summarize_ms(w_ms, errors=w_err, elapsed_s=w_el)
        if res["cold_ms"] is not None:
            res["dual_denom"] = dual_denom_metrics([res["cold_ms"]], w_ms, warm_elapsed_s=w_el)
    finally:
        lf.close(); stop_unit(proc, unit, cg_dir)
    print(f"  [{suite} @ {mem_str}] {q_name}: ok={res['cold_ok']} cold={res['cold_ms']}ms warm_p50={res['warm']['p50_ms']}ms "
          f"p99={res['warm']['p99_ms']}ms peak={res['cold_cgroup']['peak_total_mib']}MiB "
          f"io_r={res['cold_cgroup']['io_read_mib']}MiB oom={res['oom']} parity={res['parity_vs_ch']} "
          f"sha={res['sha256'][:12] if res['sha256'] else None} err={res['cold_error']}", flush=True)
    return res

def run_pk_lookup(suite, data_dir, mem_str, n_rows, aead_key, token, ch_ref, n_keys=100, max_threads=24):
    keys = make_pk_keys(n_rows, n_keys)
    drop_os_caches()
    proc, unit, cg_dir, lf = start_bc(f"{suite}-{mem_str}-Q5", data_dir, mem_str, aead_key, token, max_threads)
    res = {"query": "Q5_PK_LOOKUP", "n_keys": n_keys, "first_5_keys": keys[:5], "memory_limit": mem_str,
           "cold_first_ms": None, "cold_pass": None, "warm_pass": None, "sha256": None,
           "parity_vs_ch": False, "ch_sha256": ch_ref["sha256"], "row_count": 0, "sample_rows": [],
           "cold_cgroup": None, "warm_cgroup": None, "oom": False}
    try:
        conn = http.client.HTTPConnection(BC_HOST, BC_PORT, timeout=60)
        c_rows, c_ms = [], []
        cg0 = read_cg(cg_dir); s0 = CgSampler(cg_dir, 0.10); s0.start(); t0 = time.perf_counter()
        try:
            for k in keys:
                obj, ms = bc_query(conn, f"SELECT id, customer_id, product_id, region, amount FROM events WHERE id = {k}", token, 60)
                c_rows.extend(obj["rows"]); c_ms.append(round(ms, 3))
        finally:
            c_el = time.perf_counter() - t0; pk0 = s0.stop()
            cg1 = read_cg(cg_dir)
            if cg1.get("memory_swap_max_bytes") is None and pk0.get("last_live"): cg1 = pk0["last_live"]
            res["cold_cgroup"] = cg_delta(cg0, cg1, pk0)
            res["oom"] = res["cold_cgroup"]["oom_kill_events"] > 0
        if res["cold_cgroup"]["memory_swap_max_bytes"] is not None:
            assert res["cold_cgroup"]["swap_strict_zero"], f"swap != 0 on {suite} {mem_str} Q5"
        res["cold_first_ms"] = c_ms[0] if c_ms else None; res["cold_pass"] = summarize_ms(c_ms, 0, c_el)
        res["sha256"] = canonical_checksum(c_rows) if c_rows else None; res["parity_vs_ch"] = (res["sha256"] == ch_ref["sha256"])
        res["row_count"] = len(c_rows); res["sample_rows"] = c_rows[:3]
        w_rows, w_ms = [], []
        cgw0 = read_cg(cg_dir); sw = CgSampler(cg_dir, 0.10); sw.start(); tw0 = time.perf_counter()
        try:
            for k in keys:
                obj, ms = bc_query(conn, f"SELECT id, customer_id, product_id, region, amount FROM events WHERE id = {k}", token, 60)
                w_rows.extend(obj["rows"]); w_ms.append(round(ms, 3))
        finally:
            w_el = time.perf_counter() - tw0; pkw = sw.stop()
            cgw1 = read_cg(cg_dir)
            if cgw1.get("memory_swap_max_bytes") is None and pkw.get("last_live"): cgw1 = pkw["last_live"]
            res["warm_cgroup"] = cg_delta(cgw0, cgw1, pkw)
            res["oom"] = res["oom"] or (res["warm_cgroup"]["oom_kill_events"] > 0)
        if res["warm_cgroup"]["memory_swap_max_bytes"] is not None:
            assert res["warm_cgroup"]["swap_strict_zero"], f"warm swap != 0 on {suite} {mem_str} Q5"
        assert canonical_checksum(w_rows) == res["sha256"], "Q5 warm checksum drift"
        conn.close()
        res["warm_pass"] = summarize_ms(w_ms, 0, w_el)
        res["dual_denom"] = dual_denom_metrics(c_ms, w_ms, warm_elapsed_s=w_el)
    finally:
        lf.close(); stop_unit(proc, unit, cg_dir)
    print(f"  [{suite} @ {mem_str}] Q5_PK_LOOKUP: first={res['cold_first_ms']}ms cold_p50={res['cold_pass']['p50_ms']}ms "
          f"warm_p50={res['warm_pass']['p50_ms']}ms p99={res['warm_pass']['p99_ms']}ms "
          f"io_r={res['cold_cgroup']['io_read_mib']}MiB parity={res['parity_vs_ch']} sha={res['sha256'][:12]}", flush=True)
    return res

def save_results(results):
    tmp = OUT_JSON + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f: json.dump(results, f, indent=2)
    os.replace(tmp, OUT_JSON)

def get_or_create_key(path, force_new=False):
    if (not force_new) and os.path.exists(path):
        return open(path, "r", encoding="ascii").read().strip()
    k = secrets.token_hex(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as f: f.write(k)
    return k

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["all", "1b", "1tb", "bench_only_1b", "bench_only_1tb"], default="1b")
    ap.add_argument("--max-threads", type=int, default=24)
    ap.add_argument("--skip-parity-1tb", action="store_true")
    ap.add_argument("--cleanup-1b", action="store_true")
    ap.add_argument("--keep-1tb-data", action="store_true")
    args = ap.parse_args()
    ch = json.load(open(CH_JSON, "r", encoding="utf-8"))
    results = json.load(open(OUT_JSON, "r", encoding="utf-8")) if os.path.exists(OUT_JSON) else {}
    results.setdefault("meta", {}).update({
        "bulk_bin": BULK_BIN, "bulk_sha256": file_sha256(BULK_BIN),
        "api_bin": API_BIN, "api_sha256": file_sha256(API_BIN),
        "max_threads": args.max_threads, "ryzen_node_usd_per_hr": RYZEN_USD_HR,
        "epyc_ref_usd_per_hr": EPYC_USD_HR, "seed": SEED_HEX,
        "scrub_interval_secs": 3600, "cgroup_flags": "MemoryMax=<M> MemorySwapMax=0 IOAccounting=yes CPUAccounting=yes drop_caches=3",
        "updated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    })
    tok = secrets.token_hex(16)
    if args.mode in ("all", "1b", "bench_only_1b"):
        d1b = os.path.join(WORK_ROOT, "bc_1b_data")
        kp = os.path.join(WORK_ROOT, ".bc_key_1b")
        key = get_or_create_key(kp, force_new=(args.mode in ("all", "1b")))
        se = results.setdefault("suite_e_1b_100gb", {})
        if args.mode in ("all", "1b"):
            se["load"] = load_bc("1b_100gb", d1b, 1_000_000_000, 36, 10, key, args.max_threads, skip_parity=False)
            save_results(results)
        se.setdefault("budgets", {})
        for ms in ("16G", "32G"):
            print(f"\n=== BlindCore Suite E (1b_100gb) @ {ms} ===", flush=True)
            br = {}
            for qn, sql in make_queries():
                br[qn] = run_shape("1b", d1b, ms, qn, sql, 5, key, tok, ch["suite_e_1b_100gb"]["budgets"][ms][qn], args.max_threads)
                se["budgets"][ms] = br; save_results(results)
            br["Q5_PK_LOOKUP"] = run_pk_lookup("1b", d1b, ms, 1_000_000_000, key, tok, ch["suite_e_1b_100gb"]["budgets"][ms]["Q5_PK_LOOKUP"], 100, args.max_threads)
            se["budgets"][ms] = br; save_results(results)
        if args.cleanup_1b and os.path.exists(d1b):
            shutil.rmtree(d1b)
            if os.path.exists(kp): os.remove(kp)
            results["meta"]["post_1b_cleanup_disk"] = disk_status(); save_results(results)
    if args.mode in ("all", "1tb", "bench_only_1tb"):
        d1tb = os.path.join(WORK_ROOT, "bc_1tb_data")
        kp = os.path.join(WORK_ROOT, ".bc_key_1tb")
        key = get_or_create_key(kp, force_new=(args.mode in ("all", "1tb")))
        sf = results.setdefault("suite_f_1tb_32gb", {})
        if args.mode in ("all", "1tb"):
            sf["load"] = load_bc("1tb_32gb", d1tb, 2_000_000_000, 448, 192, key, args.max_threads, skip_parity=args.skip_parity_1tb)
            save_results(results)
        sf.setdefault("budgets", {})
        print("\n=== BlindCore Suite F (1tb_32gb) @ 32G ===", flush=True)
        br = {}
        for qn, sql in make_queries():
            br[qn] = run_shape("1tb", d1tb, "32G", qn, sql, 3, key, tok, ch["suite_f_1tb_32gb"]["budgets"]["32G"][qn], args.max_threads)
            sf["budgets"]["32G"] = br; save_results(results)
        br["Q5_PK_LOOKUP"] = run_pk_lookup("1tb", d1tb, "32G", 2_000_000_000, key, tok, ch["suite_f_1tb_32gb"]["budgets"]["32G"]["Q5_PK_LOOKUP"], 100, args.max_threads)
        sf["budgets"]["32G"] = br; save_results(results)
        if not args.keep_1tb_data and os.path.exists(OUT_JSON):
            v = json.load(open(OUT_JSON))
            assert "suite_f_1tb_32gb" in v and "32G" in v["suite_f_1tb_32gb"]["budgets"]
            shutil.rmtree(d1tb)
            if os.path.exists(kp): os.remove(kp)
            results["meta"]["post_cleanup_disk"] = disk_status(); save_results(results)

if __name__ == "__main__":
    main()
