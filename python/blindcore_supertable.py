#!/usr/bin/env python3
"""BlindCore L4 Cross-Table Super-Table Multiplexer & Geometric Chunk Padding."""
from __future__ import annotations

import hashlib
import hmac
from typing import Any, Sequence

try:
    from .blindcore_sdk import (
        BlindClientEnvelopeKey, BlindClientPlweDlKey, BlindCoreClient, BlindOpaqueTableClient,
        PLWE_DL_N, PLWE_DL_T_SLOT, _as_exact_int, _decode_signed_12bit_limbs, _encode_signed_12bit_limbs,
    )
except ImportError:
    from blindcore_sdk import (  # type: ignore[no-redef]
        BlindClientEnvelopeKey, BlindClientPlweDlKey, BlindCoreClient, BlindOpaqueTableClient,
        PLWE_DL_N, PLWE_DL_T_SLOT, _as_exact_int, _decode_signed_12bit_limbs, _encode_signed_12bit_limbs,
    )

VALID_POOL_K_COLS: tuple[int, ...] = (4, 8, 16, 32)
DEFAULT_POOL_K_COLS: int = 8
MAX_SUPER_TABLE_SLACK: float = 2.0


def _require_name(val: Any, label: str) -> str:
    if not isinstance(val, str) or not val or val.strip() != val:
        raise ValueError(f"{label} must be a non-empty trimmed string")
    return val


def _write_row_slots(vec: list[int], row_idx: int, lpr: int, val: int, *, encode_i48: bool) -> None:
    if lpr == 1:
        half = PLWE_DL_T_SLOT // 2
        if val <= -half or val >= half:
            raise ValueError(f"slot value {val} exceeds single-slot range")
        vec[row_idx] = val
    elif encode_i48:
        vec[4 * row_idx : 4 * row_idx + 4] = list(_encode_signed_12bit_limbs(val))
    else:
        vec[4 * row_idx : 4 * row_idx + 4] = [val, val, val, val]


def pad_chunks_pow2(n_used: int) -> int:
    """Return smallest power of 2 >= n_used, enforcing slack <= MAX_SUPER_TABLE_SLACK."""
    n = _as_exact_int(n_used, "n_used")
    if n < 1:
        raise ValueError("n_used must be >= 1")
    padded = 1
    while padded < n:
        padded <<= 1
    if padded > 2 * n:
        raise ValueError(f"chunk slack {padded}/{n} exceeds MAX_SUPER_TABLE_SLACK")
    return padded


class BlindOpaqueSuperTable:
    """L4 Super-Table Pool Multiplexer over BlindOpaqueTableClient."""

    def __init__(
        self, client: BlindCoreClient, *, pool_name: str, schema_key: bytes,
        envelope_key: BlindClientEnvelopeKey, dl_key: BlindClientPlweDlKey,
        pool_k_cols: int = DEFAULT_POOL_K_COLS,
    ) -> None:
        self.pool_name = _require_name(pool_name, "pool_name")
        k_val = _as_exact_int(pool_k_cols, "pool_k_cols")
        if k_val not in VALID_POOL_K_COLS:
            raise ValueError(f"pool_k_cols must be in {VALID_POOL_K_COLS}")
        self.client, self.pool_k_cols = client, k_val
        self._opaque = BlindOpaqueTableClient(client, schema_key=schema_key, envelope_key=envelope_key, dl_key=dl_key)
        self.pool_handle = self._opaque.table_handle(self.pool_name)
        self._tables: dict[str, dict[str, Any]] = {}
        self._pending_chunks: dict[int, list[str]] = {}
        self._chunk_bounds: dict[int, list[list[int]]] = {}
        self._next_chunk_idx, self._n_used_chunks, self._n_padded_chunks = 0, 0, 0
        self._committed = False
        self.last_epoch: int | None = None

    @property
    def table_handle(self) -> str: return self.pool_handle
    @property
    def committed(self) -> bool: return self._committed
    @property
    def logical_tables(self) -> list[str]: return sorted(self._tables.keys())
    @property
    def n_used_chunks(self) -> int: return self._n_used_chunks if self._committed else self._next_chunk_idx
    @property
    def n_padded_chunks(self) -> int:
        return self._n_padded_chunks if self._committed else (pad_chunks_pow2(self._next_chunk_idx) if self._next_chunk_idx > 0 else 0)
    @property
    def slack(self) -> float:
        if self.n_used_chunks <= 0:
            raise ValueError("pool has no active chunks")
        return self.n_padded_chunks / self.n_used_chunks

    def _require_table(self, logical_table: str, *, auto_commit: bool = False) -> dict[str, Any]:
        if auto_commit and not self._committed:
            self.commit_pool()
        if logical_table not in self._tables:
            raise KeyError(f"unknown logical table '{logical_table}'")
        return self._tables[logical_table]

    def get_table_schema(self, logical_table: str) -> dict[str, Any]:
        m = self._require_table(logical_table)
        return {
            "table_name": logical_table, "columns": list(m["columns"]), "col_map": dict(m["col_map"]),
            "chunk_ids": list(m["chunk_ids"]), "limbs_per_row": int(m["limbs_per_row"]),
            "pool_k_cols": self.pool_k_cols, "table_handle": self.pool_handle,
        }

    def register_table(
        self, logical_table: str, columns: Sequence[str], *, limbs_per_row: int = 1, n_chunks: int = 0
    ) -> dict[str, Any]:
        """Register a logical table in the pool before sealing the SBLB0001 manifest."""
        if self._committed:
            raise ValueError("cannot register a new logical table after commit_pool()")
        t_name = _require_name(logical_table, "logical_table")
        if t_name in self._tables:
            raise ValueError(f"logical table '{t_name}' is already registered")
        cols = [str(c) for c in columns]
        if not cols or any(not c for c in cols) or len(set(cols)) != len(cols) or len(cols) > self.pool_k_cols:
            raise ValueError(f"columns must be 1..={self.pool_k_cols} distinct non-empty names")
        lpr = _as_exact_int(limbs_per_row, "limbs_per_row")
        if lpr not in (1, 4):
            raise ValueError("limbs_per_row must be 1 or 4")
        reserved = _as_exact_int(n_chunks, "n_chunks")
        if reserved < 0:
            raise ValueError("n_chunks must be >= 0")
        chunk_ids = list(range(self._next_chunk_idx, self._next_chunk_idx + reserved)) if reserved > 0 else []
        self._next_chunk_idx += reserved
        self._tables[t_name] = {
            "columns": cols, "col_map": {c: i for i, c in enumerate(cols)}, "chunk_ids": chunk_ids, "limbs_per_row": lpr,
        }
        return self.get_table_schema(t_name)

    def ingest_chunk(self, logical_table: str, chunk_idx: int, rows: Sequence[dict[str, int]]) -> dict[str, Any]:
        """Encrypt and stage (or live-ingest post-commit) one logical table chunk."""
        meta = self._require_table(logical_table)
        c_idx = _as_exact_int(chunk_idx, "chunk_idx")
        if c_idx < 0:
            raise ValueError("chunk_idx must be >= 0")
        cols, col_map, lpr = meta["columns"], meta["col_map"], meta["limbs_per_row"]
        if not rows or len(rows) > PLWE_DL_N // lpr:
            raise ValueError(f"rows must be in 1..={PLWE_DL_N // lpr}")
        slots_by_phys: list[list[int]] = [[0] * PLWE_DL_N for _ in range(self.pool_k_cols)]
        for r_idx, row in enumerate(rows):
            for c in cols:
                v = _as_exact_int(row.get(c, 0), f"row[{r_idx}][{c}]")
                _write_row_slots(slots_by_phys[col_map[c]], r_idx, lpr, v, encode_i48=True)

        cts_hex = [self._opaque.dl_key.encrypt_slots_l3_frame(slots_by_phys[j]).hex() for j in range(self.pool_k_cols)]
        chunk_ids: list[int] = meta["chunk_ids"]
        if c_idx < len(chunk_ids):
            pool_chunk_idx = chunk_ids[c_idx]
        elif c_idx == len(chunk_ids) and not self._committed:
            pool_chunk_idx = self._next_chunk_idx
            self._next_chunk_idx += 1
            chunk_ids.append(pool_chunk_idx)
        else:
            raise ValueError(f"chunk_idx={c_idx} invalid for '{logical_table}'")

        self._chunk_bounds[pool_chunk_idx] = [[abs(x) for x in s] for s in slots_by_phys]
        if not self._committed:
            self._pending_chunks[pool_chunk_idx] = cts_hex
            return {"status": "buffered", "table_handle": self.pool_handle, "pool_chunk_idx": pool_chunk_idx}
        resp = self.client.ingest_opaque_chunk(table_handle=self.pool_handle, chunk_idx=pool_chunk_idx, col_cts_hex=cts_hex)
        if "epoch" in resp:
            self.last_epoch = int(resp["epoch"])
        return resp

    def commit_pool(self, *, rlk_seed: bytes | None = None) -> dict[str, Any]:
        """Seal encrypted pool directory into SBLB0001 and ingest active + padded dummy chunks."""
        if self._committed:
            return {
                "status": "ok", "table_handle": self.pool_handle, "pool_k_cols": self.pool_k_cols,
                "n_used_chunks": self._n_used_chunks, "n_padded_chunks": self._n_padded_chunks,
                "slack": self.slack, "epoch": self.last_epoch,
            }
        if not self._tables or self._next_chunk_idx < 1:
            raise ValueError("cannot commit pool without >= 1 registered table and chunk")
        n_used, n_padded = self._next_chunk_idx, pad_chunks_pow2(self._next_chunk_idx)
        manifest = {
            "version": 1, "pool_name": self.pool_name, "pool_k_cols": self.pool_k_cols,
            "n_used_chunks": n_used, "n_padded_chunks": n_padded,
            "tables": {
                name: {"columns": list(m["columns"]), "col_map": dict(m["col_map"]), "chunk_ids": list(m["chunk_ids"]), "limbs_per_row": int(m["limbs_per_row"])}
                for name, m in sorted(self._tables.items())
            },
        }
        schema_blob_hex = self._opaque.envelope_key.seal_json_hex(manifest, aad=self.pool_handle.encode("utf-8"))
        rlk_hex = self._opaque.dl_key.generate_relin_key_l3(seed=rlk_seed).hex()
        c_resp = self.client.create_opaque_table(table_handle=self.pool_handle, k_cols=self.pool_k_cols, schema_blob_hex=schema_blob_hex, rlk_hex=rlk_hex)
        self.last_epoch = int(c_resp["epoch"]) if "epoch" in c_resp else self.last_epoch
        zero_slots = [0] * PLWE_DL_N
        for p_idx in range(n_padded):
            cts_hex = self._pending_chunks.pop(p_idx, None)
            if cts_hex is None:
                cts_hex = [self._opaque.dl_key.encrypt_slots_l3_frame(zero_slots).hex() for _ in range(self.pool_k_cols)]
                self._chunk_bounds.setdefault(p_idx, [[0] * PLWE_DL_N for _ in range(self.pool_k_cols)])
            i_resp = self.client.ingest_opaque_chunk(table_handle=self.pool_handle, chunk_idx=p_idx, col_cts_hex=cts_hex)
            self.last_epoch = int(i_resp["epoch"]) if "epoch" in i_resp else self.last_epoch
        self._n_used_chunks, self._n_padded_chunks, self._committed = n_used, n_padded, True
        return {
            "status": "ok", "table_handle": self.pool_handle, "pool_k_cols": self.pool_k_cols,
            "n_used_chunks": n_used, "n_padded_chunks": n_padded, "slack": n_padded / n_used, "epoch": self.last_epoch,
        }

    @classmethod
    def open_pool(
        cls, client: BlindCoreClient, *, pool_name: str, schema_key: bytes,
        envelope_key: BlindClientEnvelopeKey, dl_key: BlindClientPlweDlKey,
    ) -> "BlindOpaqueSuperTable":
        """Statelessly recover a super-table pool directory from server SBLB0001 state."""
        p_name = _require_name(pool_name, "pool_name")
        if len(schema_key) < 32:
            raise ValueError("schema_key must be >= 32 bytes")
        pool_handle = "t_" + hmac.new(bytes(schema_key), p_name.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
        resp = client.get_opaque_table(pool_handle)
        manifest = envelope_key.open_json(resp["schema_blob_hex"], aad=pool_handle.encode("utf-8"))
        if not isinstance(manifest, dict) or manifest.get("version") != 1 or manifest.get("pool_name") != p_name:
            raise ValueError("invalid or mismatched super-table manifest")
        k_cols = _as_exact_int(manifest.get("pool_k_cols"), "pool_k_cols")
        if k_cols != _as_exact_int(resp.get("k_cols"), "resp.k_cols"):
            raise ValueError("server k_cols mismatch against encrypted pool manifest")
        n_used, n_padded = _as_exact_int(manifest.get("n_used_chunks"), "n_used_chunks"), _as_exact_int(manifest.get("n_padded_chunks"), "n_padded_chunks")
        if n_padded != pad_chunks_pow2(n_used) or not isinstance(manifest.get("tables"), dict) or not manifest["tables"]:
            raise ValueError("invalid chunk padding or empty tables directory in pool manifest")

        inst = cls(client, pool_name=p_name, schema_key=schema_key, envelope_key=envelope_key, dl_key=dl_key, pool_k_cols=k_cols)
        seen_chunks: set[int] = set()
        for t_name, t_meta in manifest["tables"].items():
            cols = [str(c) for c in t_meta["columns"]]
            col_map = {str(k): _as_exact_int(v, f"col_map[{k}]") for k, v in t_meta["col_map"].items()}
            chunk_ids = [_as_exact_int(c, "chunk_id") for c in t_meta["chunk_ids"]]
            lpr = _as_exact_int(t_meta["limbs_per_row"], "limbs_per_row")
            if lpr not in (1, 4) or set(col_map.keys()) != set(cols) or any(not (0 <= i < k_cols) for i in col_map.values()):
                raise ValueError(f"invalid schema metadata for '{t_name}'")
            for cid in chunk_ids:
                if not (0 <= cid < n_used) or cid in seen_chunks:
                    raise ValueError(f"invalid or overlapping chunk_id={cid} for '{t_name}'")
                seen_chunks.add(cid)
            inst._tables[str(t_name)] = {"columns": cols, "col_map": col_map, "chunk_ids": chunk_ids, "limbs_per_row": lpr}
        inst._next_chunk_idx, inst._n_used_chunks, inst._n_padded_chunks, inst._committed = n_used, n_used, n_padded, True
        if "epoch" in resp:
            inst.last_epoch = int(resp["epoch"])
        return inst

    def _guard_chunk_wraparound(self, chunk_ids: Sequence[int], q_by_phys: list[list[int]]) -> None:
        half = PLWE_DL_T_SLOT // 2
        if any(abs(v) >= half for col_vec in q_by_phys for v in col_vec):
            raise ValueError(f"query slot value exceeds signed bound (-{half}, {half})")
        for p_idx in chunk_ids:
            c_bounds = self._chunk_bounds.get(p_idx)
            if c_bounds is None:
                continue
            for s in range(PLWE_DL_N):
                if sum(c_bounds[j][s] * abs(q_by_phys[j][s]) for j in range(self.pool_k_cols)) >= half:
                    raise ValueError(f"slot wraparound guard: chunk {p_idx} slot {s} >= {half}")

    def query_slots(
        self, logical_table: str, col_query_slots: dict[str, Sequence[int]],
        *, max_rows: int | None = None, expected_epoch: int | None = None,
    ) -> tuple[list[int], list[list[int]], dict[str, Any]]:
        """Execute an indistinguishable pool-wide PLWE-DL query and isolate target table chunks."""
        meta = self._require_table(logical_table, auto_commit=True)
        col_map, chunk_ids = meta["col_map"], meta["chunk_ids"]
        if not chunk_ids:
            raise ValueError(f"logical table '{logical_table}' has 0 allocated chunks")
        q_by_phys: list[list[int]] = [[0] * PLWE_DL_N for _ in range(self.pool_k_cols)]
        for col, vec in col_query_slots.items():
            if col not in col_map:
                raise ValueError(f"unknown column '{col}' for logical table '{logical_table}'")
            norm_vec = [_as_exact_int(v, f"query_slots[{col}]") for v in vec]
            if len(norm_vec) != PLWE_DL_N:
                raise ValueError(f"query slot vector for '{col}' must have length {PLWE_DL_N}")
            q_by_phys[col_map[col]] = norm_vec

        self._guard_chunk_wraparound(chunk_ids, q_by_phys)
        dl = self._opaque.dl_key
        q_cts_hex = [dl.encrypt_slots_l3_frame(q_by_phys[j]).hex() for j in range(self.pool_k_cols)]
        if expected_epoch is None:
            resp = self.client.query_opaque(table_handle=self.pool_handle, query_cts_hex=q_cts_hex, max_rows=max_rows)
        else:
            payload: dict[str, Any] = {"table_handle": self.pool_handle, "query_cts_hex": q_cts_hex, "expected_epoch": _as_exact_int(expected_epoch, "expected_epoch")}
            if max_rows is not None:
                payload["max_rows"] = _as_exact_int(max_rows, "max_rows")
            resp = self.client.post_json("/api/v1/blind/opaque/query", payload)
        self.last_epoch = int(resp["epoch"]) if "epoch" in resp else self.last_epoch
        chunk_res_hex = resp.get("chunk_results_hex", [])
        if len(chunk_res_hex) != self._n_padded_chunks:
            raise ValueError(f"expected {self._n_padded_chunks} padded chunks, got {len(chunk_res_hex)}")
        target_chunks = [dl.decrypt_l1_slots(chunk_res_hex[p_idx]) for p_idx in chunk_ids]
        return [sum(c[s] for c in target_chunks) for s in range(PLWE_DL_N)], target_chunks, resp

    def query_point(
        self, logical_table: str, col: str, row_idx: int, chunk_idx: int = 0,
        *, expected_epoch: int | None = None, max_rows: int | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Obliviously retrieve a single logical cell across the unified super-table pool."""
        meta = self._require_table(logical_table, auto_commit=True)
        if col not in meta["col_map"]:
            raise ValueError(f"unknown column '{col}' for logical table '{logical_table}'")
        c_idx = _as_exact_int(chunk_idx, "chunk_idx")
        if not (0 <= c_idx < len(meta["chunk_ids"])):
            raise ValueError(f"chunk_idx={c_idx} out of range for '{logical_table}'")
        lpr, r_idx = meta["limbs_per_row"], _as_exact_int(row_idx, "row_idx")
        if not (0 <= r_idx < PLWE_DL_N // lpr):
            raise ValueError(f"row_idx={r_idx} out of range")
        q = [0] * PLWE_DL_N
        _write_row_slots(q, r_idx, lpr, 1, encode_i48=False)
        _, target_chunks, resp = self.query_slots(logical_table, {col: q}, max_rows=max_rows, expected_epoch=expected_epoch)
        c_slots = target_chunks[c_idx]
        return (c_slots[r_idx] if lpr == 1 else _decode_signed_12bit_limbs(c_slots[4 * r_idx : 4 * r_idx + 4])), resp

    def query_weighted_sum(
        self, logical_table: str, col_weights: dict[str, int], row_indices: Sequence[int] | None = None,
        *, num_rows_in_chunk: int | None = None, expected_epoch: int | None = None, max_rows: int | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Obliviously compute a linear weighted sum across a logical table's chunks."""
        meta = self._require_table(logical_table, auto_commit=True)
        lpr, max_rows_per_chunk = meta["limbs_per_row"], PLWE_DL_N // meta["limbs_per_row"]
        if row_indices is None:
            limit = max_rows_per_chunk if num_rows_in_chunk is None else _as_exact_int(num_rows_in_chunk, "num_rows_in_chunk")
            if not (1 <= limit <= max_rows_per_chunk):
                raise ValueError(f"num_rows_in_chunk must be in 1..={max_rows_per_chunk}")
            indices = list(range(limit))
        else:
            indices = [_as_exact_int(r, "row_idx") for r in row_indices]
            if any(not (0 <= r < max_rows_per_chunk) for r in indices):
                raise ValueError(f"row_indices must be in [0, {max_rows_per_chunk})")

        q_map: dict[str, list[int]] = {}
        for col, w in col_weights.items():
            if col not in meta["col_map"]:
                raise ValueError(f"unknown column '{col}' for logical table '{logical_table}'")
            wi = _as_exact_int(w, f"col_weights[{col}]")
            vec = [0] * PLWE_DL_N
            for r in indices:
                _write_row_slots(vec, r, lpr, wi, encode_i48=False)
            q_map[col] = vec
        _, target_chunks, resp = self.query_slots(logical_table, q_map, max_rows=max_rows, expected_epoch=expected_epoch)
        total = sum(
            c_slots[r] if lpr == 1 else _decode_signed_12bit_limbs(c_slots[4 * r : 4 * r + 4])
            for c_slots in target_chunks for r in indices
        )
        return total, resp
