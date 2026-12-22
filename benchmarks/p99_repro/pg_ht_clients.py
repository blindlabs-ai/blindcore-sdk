#!/usr/bin/env python3
"""Pure-stdlib PGWire v3, HTTP/1.1 keep-alive, SplitMix64, MSLB, and audit helpers."""
from __future__ import annotations

import array
import collections
import hashlib
import http.client
import json
import math
import re
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

MASK64 = (1 << 64) - 1
TILE_ROWS = 8192
MSLB_MAGIC = b"BLINDCORE_BATCH_V1"
ASLB_MAGIC = b"BLINDCORE_SLAB_AEAD_V1"
COL_TYPE_I64 = 6
CODEC_STEP_RAW = 0


def splitmix64_next(state: int) -> Tuple[int, int]:
    state = (state + 0x9E3779B97F4A7C15) & MASK64
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
    return state, z ^ (z >> 31)


def pad8(buf: bytearray) -> None:
    rem = len(buf) & 7
    if rem:
        buf.extend(b"\x00" * (8 - rem))


def build_mslb_i64(num_rows: int, cols: Sequence[Tuple[str, Sequence[int]]]) -> bytes:
    blob_arena = bytearray()
    name_arena = bytearray()
    entries = []
    for name, vals in cols:
        nb = name.encode("ascii")
        name_off = len(name_arena)
        name_arena.extend(nb)
        pad8(blob_arena)
        blob_off = len(blob_arena)
        arr = array.array("q", vals)
        if sys.byteorder != "little":
            arr.byteswap()
        raw = arr.tobytes()
        blob_arena.extend(raw)
        entries.append((blob_off, len(raw), CODEC_STEP_RAW, COL_TYPE_I64, name_off, len(nb), 0))
    pad8(blob_arena)
    col_dir_off = len(blob_arena)
    out = bytearray(blob_arena)
    for e in entries:
        out.extend(struct.pack("<IIBBHHH", *e))
    out.extend(name_arena)
    pad8(out)
    num_tiles = (num_rows + TILE_ROWS - 1) // TILE_ROWS
    out.extend(struct.pack("<IIIIHHI8s", col_dir_off, 0, 0, num_rows, len(entries), num_tiles, 0, MSLB_MAGIC))
    return bytes(out)


def norm_val(v: Any) -> str:
    if v is None:
        return "NULL"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        if math.isfinite(v) and v.is_integer():
            return str(int(v))
        return f"{v:.6f}".rstrip("0").rstrip(".") or "0"
    s = str(v).strip()
    if re.fullmatch(r"-?\d+\.\d+", s):
        fv = float(s)
        if math.isfinite(fv) and abs(fv) < 1e15:
            return str(int(fv)) if fv.is_integer() else (f"{fv:.6f}".rstrip("0").rstrip(".") or "0")
    return s


def canonical_sha256(rows: Sequence[Sequence[Any]]) -> str:
    h = hashlib.sha256()
    for row in rows:
        h.update("\x1f".join(norm_val(c) for c in row).encode("utf-8"))
        h.update(b"\x1e")
    return h.hexdigest()


def pct(sorted_vals: Sequence[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    idx = (len(sorted_vals) - 1) * (p / 100.0)
    lo = int(math.floor(idx))
    hi = int(math.ceil(idx))
    if lo == hi:
        return sorted_vals[lo]
    frac = idx - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def stats_ms(samples_ms: Sequence[float]) -> Dict[str, Any]:
    s = sorted(samples_ms)
    n = len(s)
    return {
        "n": n,
        "p50": round(pct(s, 50.0), 4),
        "p95": round(pct(s, 95.0), 4),
        "p99": round(pct(s, 99.0), 4),
        "p99_9": round(pct(s, 99.9), 4) if n >= 2000 else None,
        "max": round(s[-1], 4) if s else 0.0,
        "min": round(s[0], 4) if s else 0.0,
        "mean": round(sum(s) / n, 4) if n else 0.0,
    }


def parse_pg_error(body: bytes) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for part in body.split(b"\x00"):
        if part:
            out[chr(part[0])] = part[1:].decode("utf-8", "replace")
    return out


class PgWireClient:
    def __init__(self, host: str, port: int, user: str, password: str, database: str = "postgres", timeout: float = 180.0):
        self.host, self.port, self.user, self.password, self.database, self.timeout = host, port, user, password, database, timeout
        self.sock: Optional[socket.socket] = None
        self._buf = bytearray()
        self._connect()

    def _read_exact(self, n: int) -> bytes:
        assert self.sock is not None
        while len(self._buf) < n:
            chunk = self.sock.recv(max(65536, n - len(self._buf)))
            if not chunk:
                raise ConnectionError("PGWire connection closed")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _read_pkt(self) -> Tuple[bytes, bytes]:
        hdr = self._read_exact(5)
        length = struct.unpack("!I", hdr[1:5])[0]
        body = self._read_exact(length - 4) if length > 4 else b""
        return hdr[0:1], body

    def _send_pkt(self, tag: bytes, body: bytes) -> None:
        assert self.sock is not None
        self.sock.sendall(tag + struct.pack("!I", len(body) + 4) + body)

    def _connect(self) -> None:
        self.sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        params = (
            struct.pack("!I", 196608)
            + b"user\x00" + self.user.encode("utf-8") + b"\x00"
            + b"database\x00" + self.database.encode("utf-8") + b"\x00\x00"
        )
        self.sock.sendall(struct.pack("!I", len(params) + 4) + params)
        while True:
            tag, body = self._read_pkt()
            if tag == b"R":
                code = struct.unpack("!I", body[:4])[0]
                if code == 0:
                    continue
                if code == 3:
                    self._send_pkt(b"p", self.password.encode("utf-8") + b"\x00")
                elif code == 5:
                    salt = body[4:8]
                    inner = hashlib.md5(self.password.encode("utf-8") + self.user.encode("utf-8")).hexdigest().encode("ascii")
                    outer = hashlib.md5(inner + salt).hexdigest().encode("ascii")
                    self._send_pkt(b"p", b"md5" + outer + b"\x00")
                else:
                    raise RuntimeError(f"Unsupported PGWire auth code: {code}")
            elif tag == b"E":
                raise RuntimeError(f"PGWire handshake error: {parse_pg_error(body)}")
            elif tag == b"Z":
                break

    def query(self, sql: str) -> Tuple[List[str], List[List[Optional[str]]], List[Dict[str, str]], str]:
        self._send_pkt(b"Q", sql.encode("utf-8") + b"\x00")
        cols: List[str] = []
        rows: List[List[Optional[str]]] = []
        errs: List[Dict[str, str]] = []
        cmd_tag = ""
        while True:
            tag, body = self._read_pkt()
            if tag == b"T":
                ncols = struct.unpack("!H", body[:2])[0]
                pos = 2
                cols = []
                for _ in range(ncols):
                    nul = body.index(0, pos)
                    cols.append(body[pos:nul].decode("utf-8", "replace"))
                    pos = nul + 19
            elif tag == b"D":
                ncols = struct.unpack("!H", body[:2])[0]
                pos = 2
                row: List[Optional[str]] = []
                for _ in range(ncols):
                    fl = struct.unpack("!i", body[pos:pos + 4])[0]
                    pos += 4
                    if fl == -1:
                        row.append(None)
                    else:
                        row.append(body[pos:pos + fl].decode("utf-8", "replace"))
                        pos += fl
                rows.append(row)
            elif tag == b"C":
                cmd_tag = body.rstrip(b"\x00").decode("utf-8", "replace")
            elif tag == b"E":
                errs.append(parse_pg_error(body))
            elif tag == b"Z":
                break
        return cols, rows, errs, cmd_tag

    def close(self) -> None:
        if self.sock is not None:
            try:
                self._send_pkt(b"X", b"")
            except Exception:
                pass
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None


class KeepAliveHttp:
    def __init__(self, host: str, port: int, token: str, timeout: float = 180.0):
        self.host, self.port, self.token, self.timeout = host, port, token, timeout
        self.conn = http.client.HTTPConnection(host, port, timeout=timeout)

    def close(self) -> None:
        try:
            self.conn.close()
        except Exception:
            pass

    def request(self, method: str, path: str, body: bytes = b"", content_type: str = "text/plain") -> Tuple[int, bytes]:
        hdrs = {"Connection": "keep-alive", "Authorization": f"Bearer {self.token}", "Content-Type": content_type}
        for attempt in range(2):
            try:
                self.conn.request(method, path, body=body, headers=hdrs)
                resp = self.conn.getresponse()
                return resp.status, resp.read()
            except (http.client.HTTPException, OSError):
                self.close()
                self.conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
                if attempt == 1:
                    raise
        raise RuntimeError("unreachable")

    def sql(self, q: str) -> Dict[str, Any]:
        st, raw = self.request("POST", "/api/v1/query?format=json", body=q.encode("utf-8"), content_type="text/plain")
        if st != 200:
            raise RuntimeError(f"BC HTTP {st}: {raw.decode('utf-8', 'replace')[:400]}")
        return json.loads(raw)

    def ingest(self, table: str, fmt: str, payload: bytes) -> None:
        st, raw = self.request("POST", f"/api/v1/ingest?table={table}&format={fmt}", body=payload, content_type="application/octet-stream")
        if st != 200:
            raise RuntimeError(f"BC ingest {table} HTTP {st}: {raw.decode('utf-8', 'replace')[:400]}")


def psql_copy_csv(container: str, table: str, cols: str, csv_path: Path) -> None:
    cmd = [
        "docker", "exec", "-i", container,
        "psql", "-U", "postgres", "-d", "postgres",
        "-v", "ON_ERROR_STOP=1",
        "-c", f"COPY {table} ({cols}) FROM STDIN WITH (FORMAT csv, HEADER true)",
    ]
    with csv_path.open("rb") as fh:
        res = subprocess.run(cmd, stdin=fh, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"COPY {table} failed: {res.stderr.strip()[:400]}")


def shannon_entropy_bits(buf: bytes) -> float:
    if not buf:
        return 0.0
    counts = collections.Counter(buf)
    total = float(len(buf))
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def parse_explain_workers(plan_text: str) -> Dict[str, Any]:
    planned = [int(x) for x in re.findall(r"Workers Planned:\s*(\d+)", plan_text)]
    launched = [int(x) for x in re.findall(r"Workers Launched:\s*(\d+)", plan_text)]
    m_exec = re.search(r"Execution Time:\s*([0-9.]+)\s*ms", plan_text)
    m_plan = re.search(r"Planning Time:\s*([0-9.]+)\s*ms", plan_text)
    return {
        "workers_planned": max(planned) if planned else 0,
        "workers_launched": max(launched) if launched else 0,
        "all_workers_planned": planned,
        "all_workers_launched": launched,
        "execution_time_ms": float(m_exec.group(1)) if m_exec else None,
        "planning_time_ms": float(m_plan.group(1)) if m_plan else None,
    }


def audit_data_dir_full(data_dir: Path, canaries: Sequence[bytes]) -> Dict[str, Any]:
    counts: Dict[str, int] = {"mslb": 0, "wal": 0, "apq": 0, "manifest": 0, "other": 0}
    sizes: Dict[str, int] = {"mslb": 0, "wal": 0, "apq": 0, "manifest": 0, "other": 0}
    aslb_mslb = 0
    canary_hits_by_type: Dict[str, int] = {"mslb": 0, "wal": 0, "apq": 0, "manifest": 0, "other": 0}
    sample_by_type: Dict[str, bytearray] = {k: bytearray() for k in counts}
    files_detail: List[Dict[str, Any]] = []
    for p in sorted(data_dir.rglob("*")):
        if not p.is_file():
            continue
        name = p.name.lower()
        if p.suffix == ".slab":
            cat = "mslb"
        elif p.suffix == ".wal":
            cat = "wal"
        elif p.suffix == ".parity":
            cat = "apq"
        elif "manifest" in name:
            cat = "manifest"
        else:
            cat = "other"
        raw = p.read_bytes()
        sz = len(raw)
        counts[cat] += 1
        sizes[cat] += sz
        if cat == "mslb" and raw[:8] == ASLB_MAGIC:
            aslb_mslb += 1
        hits = sum(1 for c in canaries if c in raw)
        canary_hits_by_type[cat] += hits
        if len(sample_by_type[cat]) < 4 * 1024 * 1024:
            sample_by_type[cat].extend(raw[: min(sz, 65536)])
        files_detail.append({
            "rel_path": str(p.relative_to(data_dir)),
            "category": cat,
            "bytes": sz,
            "magic_ascii": raw[:8].decode("ascii", "replace") if sz >= 8 else "",
            "canary_hits": hits,
            "entropy_bits": round(shannon_entropy_bits(raw[: min(sz, 65536)]), 4) if sz else 0.0,
        })
    return {
        "file_counts": counts,
        "total_bytes_by_category": sizes,
        "total_files": sum(counts.values()),
        "total_bytes": sum(sizes.values()),
        "mslb_BLINDCORE_SLAB_AEAD_V1_encrypted": aslb_mslb,
        "canary_patterns": [c.decode("ascii") for c in canaries],
        "canary_hits_by_category": canary_hits_by_type,
        "total_canary_hits": sum(canary_hits_by_type.values()),
        "entropy_bits_by_category": {k: round(shannon_entropy_bits(bytes(v)), 4) for k, v in sample_by_type.items()},
        "files_sample": files_detail[:120],
    }
