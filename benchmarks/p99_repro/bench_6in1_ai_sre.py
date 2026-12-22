#!/usr/bin/env python3
"""Sanitized black-box client harness for BlindCore 6-in-1 simultaneous mixed-load
+ security telemetry + built-in AI SRE verification.

Reads target connection parameters strictly from environment variables:
  BLINDCORE_URL      HTTP base URL (default: http://127.0.0.1:18095)
  BLINDCORE_PG_PORT  TCP PGWire v3 port (default: 15495)
  BLINDCORE_TOKEN    Bearer / SCRAM-SHA-256 auth token (required at runtime)
  BLINDCORE_PG_USER  PGWire user (default: admin)
  BLINDCORE_PG_DB    PGWire database (default: blindcore)

Modalities exercised over public HTTP and PGWire v3 routes (zero engine code):
  1. OLAP / telemetry SQL: POST /api/v1/query?format=json
  2. OLTP PGWire v3 (SCRAM-SHA-256): SELECT / INSERT / serialized UPDATE check
  3. Encrypted JSONB store: POST /api/v1/blind/jsonb/{table,ingest,query}
  4. Vector ANN search: POST /api/v1/vec/{build,search}
  5. RESP2 telemetry stream / pub-sub: POST /api/v1/ephemeral/resp
  6. Closed-loop AI SRE agent (4 Hz): SQL anomaly -> vector runbook -> JSONB fetch
"""

import argparse
import base64
import concurrent.futures
import hashlib
import hmac
import http.client
import json
import math
import os
import random
import socket
import struct
import sys
import threading
import time
import urllib.parse

SERVICES = [
    "checkout-api", "auth-svc", "ledger-svc", "search-svc",
    "edge-gw", "billing-svc", "catalog-svc", "notify-svc",
]
REGIONS = ["us-east-1", "us-west-2", "eu-central-1"]
OUTAGE_SVC = "checkout-api"
OUTAGE_REGION = "us-east-1"
OUTAGE_RUNBOOK_ID = 7
OUTAGE_DOC_ID = f"rb-{OUTAGE_RUNBOOK_ID:03d}"


def splitmix64(x):
    x = (x + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    z = ((x ^ (x >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    return (z ^ (z >> 31)) & 0xFFFFFFFFFFFFFFFF


def pcts(samples):
    if not samples:
        return {"count": 0, "min_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "max_ms": 0.0, "mean_ms": 0.0}
    s = sorted(samples)
    n = len(s)
    pick = lambda q: round(s[min(n - 1, max(0, int(math.ceil(q * n)) - 1))], 3)
    return {
        "count": n, "min_ms": round(s[0], 3), "p50_ms": pick(0.50),
        "p95_ms": pick(0.95), "p99_ms": pick(0.99),
        "max_ms": round(s[-1], 3), "mean_ms": round(sum(s) / n, 3),
    }


def encode_resp_cmd(parts):
    out = bytearray(f"*{len(parts)}\r\n".encode("ascii"))
    for p in parts:
        pb = p if isinstance(p, (bytes, bytearray)) else str(p).encode("utf-8")
        out.extend(f"${len(pb)}\r\n".encode("ascii"))
        out.extend(pb)
        out.extend(b"\r\n")
    return bytes(out)


class HttpKeepAlive:
    def __init__(self, url, token, timeout=60):
        u = urllib.parse.urlparse(url)
        self.scheme = u.scheme or "http"
        self.host = u.hostname or "127.0.0.1"
        self.port = u.port or (443 if self.scheme == "https" else 80)
        self.token = token
        self.timeout = timeout
        self.conn = None

    def _connect(self):
        self.close()
        cls = http.client.HTTPSConnection if self.scheme == "https" else http.client.HTTPConnection
        self.conn = cls(self.host, self.port, timeout=self.timeout)

    def req(self, method, path, body=b"", ctype="application/json"):
        for attempt in range(2):
            if self.conn is None:
                self._connect()
            try:
                hdrs = {
                    "Authorization": f"Bearer {self.token}",
                    "Content-Type": ctype,
                    "Connection": "keep-alive",
                }
                self.conn.request(method, path, body=body, headers=hdrs)
                r = self.conn.getresponse()
                data = r.read()
                if r.getheader("Connection", "").lower() == "close":
                    self.close()
                return r.status, data
            except (http.client.HTTPException, OSError):
                self.close()
                if attempt == 1:
                    raise

    def close(self):
        if self.conn is not None:
            try:
                self.conn.close()
            except Exception:
                pass
            self.conn = None


class PgWireClient:
    """Minimal pure-Python PGWire v3 client with RFC 5802 SCRAM-SHA-256 auth."""

    def __init__(self, host, port, token, user="admin", db="blindcore", timeout=15):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.token = token
        self._handshake(user, db)

    @staticmethod
    def _pkt(tag, payload):
        return tag.encode("ascii") + struct.pack("!I", len(payload) + 4) + payload

    def _recv_exact(self, n):
        buf = bytearray()
        while len(buf) < n:
            ch = self.sock.recv(n - len(buf))
            if not ch:
                raise EOFError("PGWire unexpected EOF")
            buf.extend(ch)
        return bytes(buf)

    def _recv_pkt(self):
        hdr = self._recv_exact(5)
        return chr(hdr[0]), self._recv_exact(struct.unpack("!I", hdr[1:])[0] - 4)

    def _handshake(self, user, db):
        params = f"user\0{user}\0database\0{db}\0\0".encode("utf-8")
        body = struct.pack("!I", 196608) + params
        self.sock.sendall(struct.pack("!I", len(body) + 4) + body)
        tag, d = self._recv_pkt()
        if tag != "R" or struct.unpack("!I", d[:4])[0] != 10:
            raise RuntimeError(f"expected SCRAM-SHA-256 challenge, got {tag}")
        c_nonce = base64.b64encode(os.urandom(18)).decode("ascii")
        cf_bare = f"n={user},r={c_nonce}"
        cf = f"n,,{cf_bare}"
        self.sock.sendall(self._pkt("p", b"SCRAM-SHA-256\0" + struct.pack("!i", len(cf)) + cf.encode("utf-8")))
        tag, d = self._recv_pkt()
        if tag != "R" or struct.unpack("!I", d[:4])[0] != 11:
            raise RuntimeError(f"expected SASLContinue, got {tag}")
        sf = d[4:].decode("utf-8")
        kv = dict(x.split("=", 1) for x in sf.split(","))
        salted_pw = hashlib.pbkdf2_hmac("sha256", self.token.encode("utf-8"), base64.b64decode(kv["s"]), int(kv["i"]))
        client_key = hmac.new(salted_pw, b"Client Key", hashlib.sha256).digest()
        stored_key = hashlib.sha256(client_key).digest()
        cf_wo = f"c=biws,r={kv['r']}"
        auth_msg = f"{cf_bare},{sf},{cf_wo}".encode("utf-8")
        client_sig = hmac.new(stored_key, auth_msg, hashlib.sha256).digest()
        proof = base64.b64encode(bytes(a ^ b for a, b in zip(client_key, client_sig))).decode("ascii")
        self.sock.sendall(self._pkt("p", f"{cf_wo},p={proof}".encode("utf-8")))
        while True:
            tag, d = self._recv_pkt()
            if tag == "Z":
                return
            if tag == "E":
                raise RuntimeError(f"PGWire auth error: {d.decode('utf-8', 'replace')}")

    def query(self, sql):
        self.sock.sendall(self._pkt("Q", sql.encode("utf-8") + b"\0"))
        rows, err = [], None
        while True:
            tag, d = self._recv_pkt()
            if tag == "D":
                rows.append(d)
            elif tag == "E":
                err = d.decode("utf-8", "replace")
            elif tag == "Z":
                break
        if err is not None:
            raise RuntimeError(f"PGWire SQL error: {err}")
        return rows

    def close(self):
        for fn in (lambda: self.sock.sendall(self._pkt("X", b"")), self.sock.close):
            try:
                fn()
            except Exception:
                pass


def make_vec(seed, dim, lo=-1800, hi=1800):
    rng = random.Random(seed)
    return [rng.randint(lo, hi) for _ in range(dim)]


def ai_sre_tick(client, outage_query_body):
    t0 = time.perf_counter()
    sql = (
        "SELECT svc, region, COUNT(*), AVG(latency_us), MAX(latency_us) "
        "FROM sec_alerts WHERE status >= 500 GROUP BY svc, region "
        "ORDER BY COUNT(*) DESC LIMIT 5"
    )
    st, b = client.req("POST", "/api/v1/query?format=json", sql.encode("utf-8"), "text/plain")
    sql_ms = (time.perf_counter() - t0) * 1000.0
    if st != 200:
        return {"ok": False, "error": f"SQL {st}", "total_ms": round(sql_ms, 3), "anomaly": False}
    hit = None
    for r in json.loads(b).get("rows", []):
        if int(r[2]) >= 500 and float(r[3]) >= 25000.0:
            hit = {
                "svc": r[0], "region": r[1], "count_5xx": int(r[2]),
                "avg_latency_us": round(float(r[3]), 1), "max_latency_us": round(float(r[4]), 1),
            }
            break
    if hit is None:
        return {"ok": True, "anomaly": False, "sql_ms": round(sql_ms, 3), "total_ms": round(sql_ms, 3)}
    tv0 = time.perf_counter()
    stv, bv = client.req("POST", "/api/v1/vec/search", outage_query_body)
    vec_ms = (time.perf_counter() - tv0) * 1000.0
    if stv != 200:
        return {"ok": False, "error": f"VEC {stv}", "anomaly": True, "root_cause": hit}
    vhits = json.loads(bv).get("hits", [])
    top_doc_id = vhits[0]["doc_id"] if vhits else None
    rb_id = f"rb-{top_doc_id:03d}" if top_doc_id is not None and top_doc_id < 20 else OUTAGE_DOC_ID
    tj0 = time.perf_counter()
    stj, bj = client.req("POST", "/api/v1/blind/jsonb/query", json.dumps({"table": "incidents", "op": "LATEST", "doc_id": rb_id}).encode("utf-8"))
    jsonb_ms = (time.perf_counter() - tj0) * 1000.0
    if stj != 200:
        return {"ok": False, "error": f"JSONB {stj}", "anomaly": True, "root_cause": hit}
    return {
        "ok": True, "anomaly": True, "root_cause": hit,
        "runbook_doc_id": top_doc_id, "runbook_jsonb_id": rb_id,
        "jsonb_found": bool(json.loads(bj).get("found")),
        "sql_ms": round(sql_ms, 3), "vec_ms": round(vec_ms, 3),
        "jsonb_ms": round(jsonb_ms, 3), "total_ms": round((time.perf_counter() - t0) * 1000.0, 3),
    }


def seed_sec_alerts(url, token, n_rows=2400):
    c = HttpKeepAlive(url, token, timeout=30)
    base_ts = 1700000000000000000
    lines = [
        f'{{"id":{i},"svc":"{SERVICES[i % len(SERVICES)]}","region":"{REGIONS[(i // len(SERVICES)) % len(REGIONS)]}",'
        f'"status":{500 if (i % 97 == 0) else 200},"latency_us":{1200 + ((i * 37) % 3000)},'
        f'"bytes":{512 + ((i * 13) % 1024)},"_t_event_ns":{base_ts + i * 1000}}}'
        for i in range(n_rows)
    ]
    st, b = c.req("POST", "/api/v1/ingest?table=sec_alerts&format=json", "\n".join(lines).encode("utf-8"), "application/x-ndjson")
    c.close()
    if st != 200:
        raise RuntimeError(f"sec_alerts seed failed: {st} {b[:200]}")


def inject_outage_burst(url, token, burst_rows=2000):
    c = HttpKeepAlive(url, token, timeout=30)
    ts_base = 1700000050000000000
    lines = [
        f'{{"id":{100000 + i},"svc":"{OUTAGE_SVC}","region":"{OUTAGE_REGION}","status":503,'
        f'"latency_us":{42000 + (i % 8000)},"bytes":256,"_t_event_ns":{ts_base + i * 1000}}}'
        for i in range(burst_rows)
    ]
    t_start = time.perf_counter()
    st, b = c.req("POST", "/api/v1/ingest?table=sec_alerts&format=json", "\n".join(lines).encode("utf-8"), "application/x-ndjson")
    if st != 200:
        raise RuntimeError(f"outage burst ingest failed: {st} {b[:200]}")
    pipe = (
        encode_resp_cmd(["XADD", "tel:stream", "*", "svc", OUTAGE_SVC, "region", OUTAGE_REGION, "status", "503", "burst", str(burst_rows)])
        + encode_resp_cmd(["PUBLISH", "tel:alerts", f"OUTAGE:{OUTAGE_SVC}:{OUTAGE_REGION}:503"])
    )
    st2, b2 = c.req("POST", "/api/v1/ephemeral/resp", pipe, "application/octet-stream")
    c.close()
    if st2 != 200:
        raise RuntimeError(f"outage resp publish failed: {st2} {b2[:200]}")
    return t_start, (time.perf_counter() - t_start) * 1000.0


def run_pool(fn, n_workers, stop_ev):
    lats = [[] for _ in range(n_workers)]
    errs = [[] for _ in range(n_workers)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=n_workers) as ex:
        futs = [ex.submit(fn, w, stop_ev, lats[w], errs[w]) for w in range(n_workers)]
        for f in futs:
            f.result()
    return [x for sub in lats for x in sub], [x for sub in errs for x in sub]


def main():
    ap = argparse.ArgumentParser(description="Black-box 6-in-1 simultaneous mixed-load + AI SRE client harness")
    ap.add_argument("--sim-secs", type=float, default=30.0, help="Simultaneous 6-modality storm duration (s)")
    ap.add_argument("--inject-at", type=float, default=15.0, help="AI SRE outage burst injection offset (s)")
    ap.add_argument("--oltp-rows", type=int, default=25000, help="Row count in preloaded accounts table")
    ap.add_argument("--jsonb-docs", type=int, default=100000, help="Document count in preloaded incidents table")
    ap.add_argument("--vec-dim", type=int, default=64, help="Vector dimension in preloaded runbooks collection")
    ap.add_argument("--out", default="", help="Optional JSON output path")
    args = ap.parse_args()

    url = os.environ.get("BLINDCORE_URL", "http://127.0.0.1:18095")
    pg_port = int(os.environ.get("BLINDCORE_PG_PORT", "15495"))
    pg_user = os.environ.get("BLINDCORE_PG_USER", "admin")
    pg_db = os.environ.get("BLINDCORE_PG_DB", "blindcore")
    token = os.environ.get("BLINDCORE_TOKEN", "")
    if not token:
        sys.exit("BLINDCORE_TOKEN environment variable is required")

    pg_host = urllib.parse.urlparse(url).hostname or "127.0.0.1"
    seed_sec_alerts(url, token)

    outage_proto = make_vec(99000 + OUTAGE_RUNBOOK_ID, args.vec_dim)
    outage_proto[:8] = [3200, -2800, 3100, 2900, -3000, 2700, -2600, 3000]
    rng = random.Random(777)
    noisy_q = [max(-32000, min(32000, v + rng.randint(-180, 180))) for v in outage_proto]
    outage_q_body = json.dumps({"collection": "runbooks", "query": noisy_q, "top_k": 10, "nprobe": 24}).encode("utf-8")
    vec_bodies = [
        json.dumps({"collection": "runbooks", "query": make_vec(1000 + i, args.vec_dim, -1500, 1500), "top_k": 10, "nprobe": 24}).encode("utf-8")
        for i in range(64)
    ]

    q_gb = b"SELECT region, COUNT(*), SUM(amount) FROM events WHERE amount > 500 GROUP BY region ORDER BY region"
    q_j3 = (
        b"SELECT c.tier, p.category, COUNT(*), SUM(e.amount) FROM events e "
        b"JOIN customers c ON e.customer_id = c.id JOIN products p ON e.product_id = p.id "
        b"WHERE e.region = 3 GROUP BY c.tier, p.category ORDER BY c.tier, p.category"
    )

    def olap_w(wid, stop_ev, lat, err):
        c, idx = HttpKeepAlive(url, token, 30), wid
        while not stop_ev.is_set():
            t0 = time.perf_counter()
            st, b = c.req("POST", "/api/v1/query?format=json", q_gb if idx % 2 == 0 else q_j3, "text/plain")
            idx += 1
            lat.append((time.perf_counter() - t0) * 1000.0) if st == 200 else err.append((st, b[:80].decode("latin1", "replace")))
        c.close()

    def oltp_w(wid, stop_ev, lat, err):
        pg = PgWireClient(pg_host, pg_port, token, pg_user, pg_db)
        seed, next_id = 0x12340000 + wid * 997, args.oltp_rows + 100000 + wid * 1000000
        while not stop_ev.is_set():
            seed = splitmix64(seed)
            t0 = time.perf_counter()
            try:
                if wid < 3:
                    rows = pg.query(f"SELECT id, balance, status FROM accounts WHERE id = {int(seed % args.oltp_rows)}")
                    if len(rows) != 1:
                        err.append((-2, f"lookup count {len(rows)}"))
                        continue
                else:
                    pg.query(f"INSERT INTO accounts (id, balance, tier, status) VALUES ({next_id}, {5000 + (seed % 5000)}, {next_id % 4}, 'live')")
                    next_id += 1
                lat.append((time.perf_counter() - t0) * 1000.0)
            except Exception as exc:
                err.append((-1, str(exc)[:80]))
        pg.close()

    def jsonb_w(wid, stop_ev, lat, err):
        c, seed, i = HttpKeepAlive(url, token, 30), 0xABCD0000 + wid * 1009, 0
        while not stop_ev.is_set():
            seed, i = splitmix64(seed), i + 1
            body = json.dumps(
                {"table": "incidents", "op": "LATEST", "doc_id": f"inc-{int(seed % args.jsonb_docs)}"}
                if i % 10 < 6
                else {"table": "incidents", "op": "CONTAINS", "filter": {"path": "/alert_key", "value": f"ak-{int(seed % 2000)}"}}
            ).encode("utf-8")
            t0 = time.perf_counter()
            st, b = c.req("POST", "/api/v1/blind/jsonb/query", body)
            lat.append((time.perf_counter() - t0) * 1000.0) if st == 200 else err.append((st, b[:80].decode("latin1", "replace")))
        c.close()

    def vec_w(wid, stop_ev, lat, err):
        c, seed = HttpKeepAlive(url, token, 30), 0x55AA0000 + wid * 1301
        while not stop_ev.is_set():
            seed = splitmix64(seed)
            t0 = time.perf_counter()
            st, b = c.req("POST", "/api/v1/vec/search", vec_bodies[int(seed % len(vec_bodies))])
            lat.append((time.perf_counter() - t0) * 1000.0) if st == 200 else err.append((st, b[:80].decode("latin1", "replace")))
        c.close()

    resp_cmds = [0]
    resp_lock = threading.Lock()

    def resp_w(wid, stop_ev, lat, err):
        c, idx = HttpKeepAlive(url, token, 30), wid * 1000000
        while not stop_ev.is_set():
            idx += 1
            svc, reg, val = SERVICES[idx % len(SERVICES)], REGIONS[idx % len(REGIONS)], 1200 + (idx % 4000)
            pipe = (
                encode_resp_cmd(["XADD", "tel:stream", "*", "svc", svc, "region", reg, "status", "200", "lat", str(val)])
                + encode_resp_cmd(["PUBLISH", "tel:alerts", f"{svc}:{reg}:ok"])
                + encode_resp_cmd(["INCRBY", "tel:events", "1"])
                + encode_resp_cmd(["ZADD", "tel:lat", str(val), f"ev-{idx % 4096}"])
            )
            t0 = time.perf_counter()
            st, b = c.req("POST", "/api/v1/ephemeral/resp", pipe, "application/octet-stream")
            if st == 200:
                lat.append((time.perf_counter() - t0) * 1000.0)
                with resp_lock:
                    resp_cmds[0] += 4
            else:
                err.append((st, b[:80].decode("latin1", "replace")))
        c.close()

    outage_state = {"injected": False, "t_start": None, "ingest_ms": None, "detected": None, "fp": 0}

    def sre_w(_wid, stop_ev, lat, err):
        c = HttpKeepAlive(url, token, 30)
        while not stop_ev.is_set():
            res = ai_sre_tick(c, outage_q_body)
            lat.append(res["total_ms"])
            if not res["ok"]:
                err.append((-1, res.get("error", "sre error")))
            elif res["anomaly"]:
                if not outage_state["injected"]:
                    outage_state["fp"] += 1
                elif outage_state["detected"] is None:
                    outage_state["detected"] = {"t": time.perf_counter(), **res}
            time.sleep(0.25)
        c.close()

    stop_ev = threading.Event()
    t_begin = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        futs = {
            "olap": ex.submit(run_pool, olap_w, 2, stop_ev),
            "oltp": ex.submit(run_pool, oltp_w, 4, stop_ev),
            "jsonb": ex.submit(run_pool, jsonb_w, 4, stop_ev),
            "vec": ex.submit(run_pool, vec_w, 4, stop_ev),
            "resp": ex.submit(run_pool, resp_w, 4, stop_ev),
            "ai_sre": ex.submit(run_pool, sre_w, 1, stop_ev),
        }
        time.sleep(args.inject_at)
        t_inj, inj_ms = inject_outage_burst(url, token)
        outage_state.update({"injected": True, "t_start": t_inj, "ingest_ms": inj_ms})
        rem = max(0.0, args.sim_secs - (time.perf_counter() - t_begin))
        time.sleep(rem)
        stop_ev.set()
        results = {k: f.result() for k, f in futs.items()}
    elapsed = time.perf_counter() - t_begin

    summary = {"duration_s": round(elapsed, 3), "modalities": {}, "ai_sre_outage_test": {}}
    total_reqs = 0
    for k, (lat, err) in results.items():
        total_reqs += len(lat)
        summary["modalities"][k] = {"rps": round(len(lat) / elapsed, 2), "errors": len(err), "latency": pcts(lat)}
    summary["aggregate_http_pg_ops_per_sec"] = round(total_reqs / elapsed, 2)
    summary["aggregate_logical_events_per_sec"] = round((total_reqs - len(results["resp"][0]) + resp_cmds[0]) / elapsed, 2)
    det = outage_state["detected"]
    summary["ai_sre_outage_test"] = {
        "detected": det is not None,
        "pre_injection_false_positives": outage_state["fp"],
        "inject_ingest_ms": round(outage_state["ingest_ms"] or 0.0, 2),
        "ttd_from_inject_start_ms": round((det["t"] - outage_state["t_start"]) * 1000.0, 2) if det else None,
        "ttd_from_inject_done_ms": round((det["t"] - outage_state["t_start"]) * 1000.0 - outage_state["ingest_ms"], 2) if det else None,
        "root_cause": det["root_cause"] if det else None,
        "runbook_doc_id": det["runbook_doc_id"] if det else None,
        "jsonb_found": det["jsonb_found"] if det else False,
    }
    text = json.dumps(summary, indent=2, ensure_ascii=True)
    if args.out:
        with open(args.out, "w", encoding="ascii") as f:
            f.write(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
