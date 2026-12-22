#!/usr/bin/env python3
"""Minimal pure-stdlib PostgreSQL Wire Protocol v3 client (SCRAM-SHA-256 & cleartext)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import socket
import struct
from typing import Any


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("PGWire EOF while reading frame")
        buf.extend(chunk)
    return bytes(buf)


def _send_frame(sock: socket.socket, tag: bytes, payload: bytes) -> None:
    sock.sendall(tag + struct.pack("!I", 4 + len(payload)) + payload)


def _read_frame(sock: socket.socket) -> tuple[bytes, bytes]:
    hdr = _recv_exact(sock, 5)
    tag = hdr[:1]
    total = struct.unpack("!I", hdr[1:5])[0]
    if total < 4:
        raise ValueError(f"PGWire invalid frame len {total}")
    body = _recv_exact(sock, total - 4) if total > 4 else b""
    return tag, body


def _parse_error_fields(body: bytes) -> dict[str, str]:
    out: dict[str, str] = {}
    i = 0
    n = len(body)
    while i < n and body[i] != 0:
        code = chr(body[i])
        i += 1
        end = body.find(b"\x00", i)
        if end < 0:
            break
        out[code] = body[i:end].decode("utf-8", "replace")
        i = end + 1
    return out


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


class PgWireClient:
    def __init__(self, host: str, port: int, user: str, password: str, database: str = "blindcore", timeout: float = 10.0) -> None:
        self.host = host
        self.port = port
        self.user = user
        self.password = password
        self.database = database
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.tx_status = "I"
        self.auth_method = "unknown"
        self._handshake()

    def _handshake(self) -> None:
        params = f"user\x00{self.user}\x00database\x00{self.database}\x00\x00".encode("utf-8")
        startup = struct.pack("!I", 196608) + params
        self.sock.sendall(struct.pack("!I", 4 + len(startup)) + startup)

        while True:
            tag, body = _read_frame(self.sock)
            if tag == b"R":
                code = struct.unpack("!I", body[:4])[0]
                if code == 0:
                    self.auth_method = self.auth_method if self.auth_method != "unknown" else "trust"
                elif code == 3:
                    self.auth_method = "cleartext"
                    _send_frame(self.sock, b"p", self.password.encode("utf-8") + b"\x00")
                elif code == 10:
                    self.auth_method = "scram-sha-256"
                    self._do_scram()
                elif code == 12:
                    continue
                else:
                    raise RuntimeError(f"Unsupported PGWire auth code {code}")
            elif tag == b"S":
                continue
            elif tag == b"K":
                continue
            elif tag == b"Z":
                self.tx_status = body.decode("ascii", "replace")
                return
            elif tag == b"E":
                ef = _parse_error_fields(body)
                raise RuntimeError(f"PGWire auth error SQLSTATE={ef.get('C')} msg={ef.get('M')}")
            else:
                raise RuntimeError(f"Unexpected PGWire handshake tag {tag!r}")

    def _do_scram(self) -> None:
        c_nonce = base64.b64encode(secrets.token_bytes(18)).decode("ascii")
        c_first_bare = f"n=,r={c_nonce}"
        gs2_hdr = "n,,"
        c_first = (gs2_hdr + c_first_bare).encode("utf-8")
        mech = b"SCRAM-SHA-256\x00"
        _send_frame(self.sock, b"p", mech + struct.pack("!i", len(c_first)) + c_first)

        tag, body = _read_frame(self.sock)
        if tag == b"E":
            ef = _parse_error_fields(body)
            raise RuntimeError(f"SCRAM step 1 failed SQLSTATE={ef.get('C')} msg={ef.get('M')}")
        if tag != b"R" or struct.unpack("!I", body[:4])[0] != 11:
            raise RuntimeError(f"SCRAM unexpected response {tag!r}")
        s_first = body[4:].decode("utf-8")
        parts = dict(item.split("=", 1) for item in s_first.split(",") if "=" in item)
        full_nonce = parts["r"]
        salt = base64.b64decode(parts["s"])
        iters = int(parts["i"])

        salted_pw = hashlib.pbkdf2_hmac("sha256", self.password.encode("utf-8"), salt, iters)
        client_key = hmac.new(salted_pw, b"Client Key", hashlib.sha256).digest()
        stored_key = hashlib.sha256(client_key).digest()
        gs2_b64 = base64.b64encode(gs2_hdr.encode("ascii")).decode("ascii")
        c_final_wo = f"c={gs2_b64},r={full_nonce}"
        auth_msg = f"{c_first_bare},{s_first},{c_final_wo}".encode("utf-8")
        client_sig = hmac.new(stored_key, auth_msg, hashlib.sha256).digest()
        proof = _xor_bytes(client_key, client_sig)
        proof_b64 = base64.b64encode(proof).decode("ascii")
        c_final = f"{c_final_wo},p={proof_b64}".encode("utf-8")
        _send_frame(self.sock, b"p", c_final)

    def query(self, sql: str) -> dict[str, Any]:
        _send_frame(self.sock, b"Q", sql.encode("utf-8") + b"\x00")
        columns: list[str] = []
        rows: list[list[str | None]] = []
        command_tag = ""
        error: dict[str, str] | None = None
        while True:
            tag, body = _read_frame(self.sock)
            if tag == b"T":
                ncols = struct.unpack("!H", body[:2])[0]
                pos = 2
                columns = []
                for _ in range(ncols):
                    end = body.find(b"\x00", pos)
                    columns.append(body[pos:end].decode("utf-8", "replace"))
                    pos = end + 1 + 18
            elif tag == b"D":
                ncols = struct.unpack("!H", body[:2])[0]
                pos = 2
                row: list[str | None] = []
                for _ in range(ncols):
                    flen = struct.unpack("!i", body[pos:pos + 4])[0]
                    pos += 4
                    if flen < 0:
                        row.append(None)
                    else:
                        row.append(body[pos:pos + flen].decode("utf-8", "replace"))
                        pos += flen
                rows.append(row)
            elif tag == b"C":
                command_tag = body.rstrip(b"\x00").decode("utf-8", "replace")
            elif tag == b"I":
                command_tag = "EMPTY"
            elif tag == b"E":
                error = _parse_error_fields(body)
            elif tag == b"N":
                continue
            elif tag == b"Z":
                self.tx_status = body.decode("ascii", "replace")
                return {
                    "ok": error is None,
                    "columns": columns,
                    "rows": rows,
                    "command_tag": command_tag,
                    "error": error,
                    "tx_status": self.tx_status,
                }
            else:
                raise RuntimeError(f"Unexpected PGWire query frame {tag!r}")

    def close(self) -> None:
        try:
            _send_frame(self.sock, b"X", b"")
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass
