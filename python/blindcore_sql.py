"""L2.5 Client-Side Oblivious SQL Compiler & 2-Round Stateless PIR Order-Index."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Sequence

try:
    from . import blindcore_sdk as _sdk
except ImportError:
    import blindcore_sdk as _sdk

class ObliviousPlanError(ValueError):
    """Raised when SQL cannot be compiled obliviously without unsafe downgrade."""
@dataclass(frozen=True)
class Predicate:
    table: str | None; col: str; op: str; lo: int; hi: int | None = None
@dataclass(frozen=True)
class ObliviousSqlPlan:
    is_linear: bool; rounds: int; select_kind: str
    sum_terms: tuple[tuple[str | None, str, int], ...]
    select_cols: tuple[tuple[str | None, str, str], ...]
    base_table: str; join_table: str | None; join_left_col: str | None; join_right_col: str | None
    row_id_filter: frozenset[int] | None; predicates: tuple[Predicate, ...]
    order_by: tuple[str | None, str, str] | None; limit: int | None


_FORBIDDEN = frozenset("OR NOT LIKE ILIKE GLOB SIMILAR EXISTS UNION GROUP HAVING DISTINCT OFFSET LEFT RIGHT FULL OUTER CROSS CASE WHEN".split())
_CLAUSES = frozenset("SELECT FROM JOIN INNER ON WHERE ORDER LIMIT".split())
_TOK_RE = re.compile(r"\s*(?:(>=|<=|!=|<>|[(),;*+\-/=<>])|(\d+)|([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?)|('[^']*'|\"[^\"]*\")|(.))")
_PRED_OPS = {">": lambda v, a, _b: v > a, ">=": lambda v, a, _b: v >= a, "<": lambda v, a, _b: v < a,
             "<=": lambda v, a, _b: v <= a, "=": lambda v, a, _b: v == a, "BETWEEN": lambda v, a, b: a <= v <= (b if b is not None else a)}


def _tokenize(sql: str) -> list[tuple[str, str]]:
    toks, pos = [], 0
    while pos < len(sql):
        m = _TOK_RE.match(sql, pos)
        if m is None: raise ObliviousPlanError("malformed SQL token")
        pos = m.end(); op, num, ident, quoted, bad = m.groups()
        if bad is not None or quoted is not None or op in ("!=", "<>", "/"): raise ObliviousPlanError("unsupported literal or operator")
        if op is not None: toks.append(("OP", op))
        elif num is not None: toks.append(("INT", num))
        elif ident is not None:
            if ident.upper() in _FORBIDDEN: raise ObliviousPlanError(f"unsupported SQL keyword '{ident.upper()}'")
            toks.append(("IDENT", ident))
    return toks + [("EOF", "")]

def _split_ref(ref: str) -> tuple[str | None, str]:
    if "." not in ref: return None, ref
    t, c = ref.split(".", 1)
    if not t or not c or "." in c: raise ObliviousPlanError(f"invalid column reference '{ref}'")
    return t, c


class _Cursor:
    def __init__(self, toks: list[tuple[str, str]]) -> None: self.toks, self.i = toks, 0
    def peek(self) -> tuple[str, str]: return self.toks[self.i]
    def pop(self) -> tuple[str, str]: t = self.toks[self.i]; self.i += 1; return t
    def accept(self, kw: str) -> bool:
        k, v = self.peek()
        if k == "IDENT" and v.upper() == kw: self.i += 1; return True
        return False
    def expect_kw(self, kw: str) -> None:
        if not self.accept(kw): raise ObliviousPlanError(f"expected '{kw}'")
    def expect_op(self, op: str) -> None:
        if self.pop() != ("OP", op): raise ObliviousPlanError(f"expected '{op}'")
    def parse_int(self) -> int:
        sign = -1 if self.peek() == ("OP", "-") else 1
        if self.peek() in (("OP", "-"), ("OP", "+")): self.pop()
        k, v = self.pop()
        if k != "INT": raise ObliviousPlanError("expected integer literal")
        return sign * int(v)
    def parse_ident(self) -> str:
        k, v = self.pop()
        if k != "IDENT" or v.upper() in _CLAUSES: raise ObliviousPlanError(f"expected identifier, got '{v}'")
        return v
    def parse_alias(self, default: str) -> str:
        if self.accept("AS"): return self.parse_ident()
        k, v = self.peek()
        return self.parse_ident() if k == "IDENT" and v.upper() not in _CLAUSES else default


class ObliviousSqlCompiler:
    """Zero-dependency recursive-descent compiler for L1/L2/L2.5 oblivious SQL."""
    def __init__(self, *, allow_two_round_l25: bool = True) -> None: self.allow_two_round_l25 = bool(allow_two_round_l25)
    def _parse_sum(self, c: _Cursor) -> list[tuple[str | None, str, int]]:
        terms = []
        while True:
            sign = -1 if c.peek() == ("OP", "-") else 1
            if c.peek() in (("OP", "-"), ("OP", "+")): c.pop()
            elif terms: break
            if c.peek()[0] == "INT":
                coeff = sign * int(c.pop()[1]); c.expect_op("*"); tbl, col = _split_ref(c.parse_ident())
            else:
                ref = c.parse_ident()
                if c.peek() == ("OP", "("): raise ObliviousPlanError("nested functions disallowed in SUM()")
                coeff = sign * (c.parse_int() if c.peek() == ("OP", "*") and c.pop() else 1)
                tbl, col = _split_ref(ref)
            terms.append((tbl, col, coeff))
            if c.peek() not in (("OP", "+"), ("OP", "-")): break
        return terms

    def _parse_where(self, c: _Cursor) -> tuple[frozenset[int] | None, tuple[Predicate, ...]]:
        row_ids, preds = None, []
        if not c.accept("WHERE"): return None, ()
        while True:
            if c.peek() == ("OP", "("): raise ObliviousPlanError("subqueries/parentheses unsupported")
            ref = c.parse_ident(); tbl, col = _split_ref(ref)
            if col.lower() == "row_id" and tbl is None:
                ids: set[int] = set()
                if c.accept("IN"):
                    c.expect_op("(")
                    while True:
                        ids.add(c.parse_int())
                        if c.peek() == ("OP", ","): c.pop()
                        else: break
                    c.expect_op(")")
                else: c.expect_op("="); ids.add(c.parse_int())
                if any(v < 0 for v in ids): raise ObliviousPlanError("row_id must be >= 0")
                row_ids = ids if row_ids is None else (row_ids & ids)
            elif c.accept("BETWEEN"):
                lo = c.parse_int(); c.expect_kw("AND"); preds.append(Predicate(tbl, col, "BETWEEN", lo, c.parse_int()))
            elif c.peek()[0] == "OP" and c.peek()[1] in (">", ">=", "<", "<=", "="):
                preds.append(Predicate(tbl, col, c.pop()[1], c.parse_int()))
            else: raise ObliviousPlanError(f"unsupported WHERE predicate on '{ref}'")
            if not c.accept("AND"): break
        return (frozenset(row_ids) if row_ids is not None else None), tuple(preds)

    def compile(self, sql: str, *, allow_two_round_l25: bool | None = None) -> ObliviousSqlPlan:
        allow_l25 = self.allow_two_round_l25 if allow_two_round_l25 is None else bool(allow_two_round_l25)
        c = _Cursor(_tokenize(sql)); c.expect_kw("SELECT")
        raw_sum, raw_cols = [], []
        if c.peek()[0] == "IDENT" and c.peek()[1].upper() == "SUM":
            c.pop(); c.expect_op("("); raw_sum = self._parse_sum(c); c.expect_op(")"); select_kind = "SUM"
        else:
            if c.peek() == ("OP", "*"): raise ObliviousPlanError("SELECT * is unsupported")
            select_kind = "COLS"
            while True:
                ref = c.parse_ident()
                if c.peek() == ("OP", "("): raise ObliviousPlanError(f"unsupported function '{ref}()'")
                raw_cols.append((*_split_ref(ref), ref))
                if c.peek() == ("OP", ","): c.pop()
                else: break
        c.expect_kw("FROM"); base_tbl = c.parse_ident()
        if "." in base_tbl: raise ObliviousPlanError("qualified table names unsupported")
        base_alias = c.parse_alias(base_tbl); join_tbl = join_alias = jl_raw = jr_raw = None
        if c.accept("INNER") or (c.peek()[0] == "IDENT" and c.peek()[1].upper() == "JOIN"):
            c.expect_kw("JOIN"); join_tbl = c.parse_ident(); join_alias = c.parse_alias(join_tbl); c.expect_kw("ON")
            jl_raw, _, jr_raw = _split_ref(c.parse_ident()), c.expect_op("="), _split_ref(c.parse_ident())
        row_ids, raw_preds = self._parse_where(c)
        raw_order = (c.expect_kw("BY"), *_split_ref(c.parse_ident()), "DESC" if c.accept("DESC") else ("ASC" if c.accept("ASC") else "ASC"))[1:] if c.accept("ORDER") else None
        limit_val = c.parse_int() if c.accept("LIMIT") else None
        if limit_val is not None and limit_val < 0: raise ObliviousPlanError("LIMIT must be >= 0")
        if c.peek() == ("OP", ";"): c.pop()
        if c.peek()[0] != "EOF": raise ObliviousPlanError(f"unexpected trailing token '{c.peek()[1]}'")
        aliases = {base_alias: base_tbl, base_tbl: base_tbl, **({join_alias: join_tbl, join_tbl: join_tbl} if join_tbl and join_alias else {})}
        def res(t: str | None) -> str | None:
            if t is None: return None if join_tbl else base_tbl
            if t not in aliases: raise ObliviousPlanError(f"unknown table/alias '{t}'")
            return aliases[t]
        jl_col = jr_col = None
        if join_tbl and jl_raw and jr_raw:
            lt, rt = res(jl_raw[0]), res(jr_raw[0])
            if {lt, rt} != {base_tbl, join_tbl}: raise ObliviousPlanError("JOIN ON must reference both tables")
            jl_col, jr_col = (jl_raw[1], jr_raw[1]) if lt == base_tbl else (jr_raw[1], jl_raw[1])
        needs_l25 = bool(raw_preds) or (raw_order is not None) or (join_tbl is not None)
        if not allow_l25 and needs_l25: raise ObliviousPlanError("non-linear SQL requires allow_two_round_l25=True (no silent downgrade)")
        return ObliviousSqlPlan(
            is_linear=not needs_l25, rounds=2 if needs_l25 else 1, select_kind=select_kind,
            sum_terms=tuple((res(t), col, w) for t, col, w in raw_sum), select_cols=tuple((res(t), col, lbl) for t, col, lbl in raw_cols),
            base_table=base_tbl, join_table=join_tbl, join_left_col=jl_col, join_right_col=jr_col, row_id_filter=row_ids,
            predicates=tuple(Predicate(res(p.table), p.col, p.op, p.lo, p.hi) for p in raw_preds),
            order_by=(res(raw_order[0]), raw_order[1], raw_order[2]) if raw_order else None, limit=limit_val)


class ObliviousSqlClient:
    """Stateless 2-round L2.5 PIR Order-Index + L1/L2 PLWE-DL SQL Client."""
    _IDX_SUBCHUNKS = 128

    def __init__(self, client: _sdk.BlindCoreClient, *, schema_key: bytes, envelope_key: _sdk.BlindClientEnvelopeKey,
                 dl_key: _sdk.BlindClientPlweDlKey, allow_two_round_l25: bool = True, super_table: Any | None = None) -> None:
        self.client, self.dl_key, self.super_table = client, dl_key, super_table
        self.opaque = _sdk.BlindOpaqueTableClient(client, schema_key=schema_key, envelope_key=envelope_key, dl_key=dl_key)
        self.compiler = ObliviousSqlCompiler(allow_two_round_l25=allow_two_round_l25)
        self._epochs: dict[str, int] = {}; self.last_plan: ObliviousSqlPlan | None = None; self.last_stats: dict[str, Any] = {}

    @staticmethod
    def index_table_name(table_name: str) -> str: return f"{table_name}::__l25_idx__"
    def _rec_ep(self, handle: str, resp: dict[str, Any]) -> None:
        if resp.get("epoch") is not None: self._epochs[handle] = int(resp["epoch"])
    def _get_schema(self, table_name: str) -> dict[str, Any]:
        if self.super_table is not None and not table_name.endswith("::__l25_idx__"): return self.super_table.get_table_schema(table_name)
        if table_name in self.opaque._schemas: return self.opaque._schemas[table_name]
        handle = self.opaque.table_handle(table_name); resp = self.client.get_opaque_table(handle); self._rec_ep(handle, resp)
        doc = self.opaque.envelope_key.open_json(resp["schema_blob_hex"], aad=handle.encode("utf-8"))
        self.opaque._schemas[table_name] = doc; return doc
    def create_table(self, table_name: str, columns: Sequence[str], *, index_columns: Sequence[str] | None = None,
                     k_cols: int | None = None, limbs_per_row: int = 1, rlk_seed: bytes | None = None) -> dict[str, Any]:
        if self.super_table is not None: self.super_table.register_table(table_name, columns, limbs_per_row=limbs_per_row); data_resp: dict[str, Any] = {}
        else:
            data_resp = self.opaque.create_table(table_name, columns, k_cols=k_cols, limbs_per_row=limbs_per_row, rlk_seed=rlk_seed)
            self._rec_ep(self.opaque.table_handle(table_name), data_resp)
        idx_cols = (list(index_columns) if index_columns is not None else list(columns)) + ["__row_ref__"]
        idx_k = next(k for k in (4, 8, 16, 32) if k >= len(idx_cols))
        idx_name, idx_handle = self.index_table_name(table_name), self.opaque.table_handle(self.index_table_name(table_name))
        idx_doc = {"table_name": idx_name, "columns": idx_cols, "k_cols": idx_k, "limbs_per_row": 4}
        idx_resp = self.client.post_json("/api/v1/blind/opaque/table", {"table_handle": idx_handle, "k_cols": idx_k, "slab_kind": "index",
            "schema_blob_hex": self.opaque.envelope_key.seal_json_hex(idx_doc, aad=idx_handle.encode("utf-8")), "rlk_hex": self.dl_key.generate_relin_key_l3(seed=rlk_seed).hex()})
        self.opaque._schemas[idx_name] = idx_doc; self._rec_ep(idx_handle, idx_resp); return data_resp
    def ingest_chunk(self, table_name: str, chunk_idx: int, rows: Sequence[dict[str, int]]) -> dict[str, Any]:
        data_resp = (self.super_table or self.opaque).ingest_chunk(table_name, chunk_idx, rows)
        if self.super_table is None: self._rec_ep(self.opaque.table_handle(table_name), data_resp)
        idx_name = self.index_table_name(table_name); idx_schema = self._get_schema(idx_name)
        idx_cols, idx_k = idx_schema["columns"], idx_schema["k_cols"]; idx_user, slot_block = idx_cols[:-1], _sdk.PLWE_DL_N // idx_k
        cap, idx_handle = slot_block // 4, self.opaque.table_handle(idx_name)
        for sub_start in range(0, len(rows), cap):
            col_slots = [[0] * _sdk.PLWE_DL_N for _ in range(idx_k)]
            for lr, row in enumerate(rows[sub_start : sub_start + cap]):
                for j, col in enumerate(idx_user):
                    b = j * slot_block + 4 * lr; col_slots[j][b : b + 4] = list(_sdk._encode_signed_12bit_limbs(_sdk._as_exact_int(row.get(col, 0), f"idx[{col}]")))
                rb = len(idx_user) * slot_block + 4 * lr; ref_v = (1 << 32) | ((int(chunk_idx) & 0xFFFF) << 16) | ((sub_start + lr) & 0xFFFF)
                col_slots[len(idx_user)][rb : rb + 4] = list(_sdk._encode_signed_12bit_limbs(ref_v))
            idx_resp = self.client.ingest_opaque_chunk(table_handle=idx_handle, chunk_idx=int(chunk_idx) * self._IDX_SUBCHUNKS + (sub_start // cap),
                                                       col_cts_hex=[self.dl_key.encrypt_slots_l3_frame(s).hex() for s in col_slots])
            self._rec_ep(idx_handle, idx_resp)
        return data_resp
    def _query_raw(self, table_name: str, q_map: dict[str, Sequence[int]], *, expected_epoch: int | None = None) -> tuple[list[list[int]], dict[str, Any]]:
        if self.super_table is not None and not table_name.endswith("::__l25_idx__"):
            _tot, chunks, resp = self.super_table.query_slots(table_name, q_map, expected_epoch=expected_epoch); return chunks, resp
        schema = self._get_schema(table_name); cols, k_cols, handle = schema["columns"], schema["k_cols"], self.opaque.table_handle(table_name)
        q_norm = {c: [int(v) for v in q_map.get(c, [0] * _sdk.PLWE_DL_N)] for c in cols}
        half = _sdk.PLWE_DL_T_SLOT // 2
        for cb in self.opaque._chunk_bounds.get(table_name, {}).values():
            for s in range(_sdk.PLWE_DL_N):
                if sum(cb[c][s] * abs(q_norm[c][s]) for c in cols) >= half: raise ValueError(f"slot wraparound guard at slot {s}")
        zeros = [0] * _sdk.PLWE_DL_N
        q_cts = [self.dl_key.encrypt_slots_l3_frame(q_norm[c]).hex() for c in cols] + [self.dl_key.encrypt_slots_l3_frame(zeros).hex() for _ in range(k_cols - len(cols))]
        payload: dict[str, Any] = {"table_handle": handle, "query_cts_hex": q_cts}
        ep = expected_epoch if expected_epoch is not None else self._epochs.get(handle)
        if ep is not None: payload["expected_epoch"] = int(ep)
        resp = self.client.post_json("/api/v1/blind/opaque/query", payload); self._rec_ep(handle, resp)
        return [self.dl_key.decrypt_l1_slots(hx) for hx in resp["chunk_results_hex"]], resp
    def _fetch_idx(self, table_name: str) -> tuple[list[dict[str, int]], dict[str, Any]]:
        idx_schema = self._get_schema(self.index_table_name(table_name)); idx_cols, idx_k = idx_schema["columns"], idx_schema["k_cols"]
        idx_user, slot_block = idx_cols[:-1], _sdk.PLWE_DL_N // idx_k
        chunks, resp = self._query_raw(self.index_table_name(table_name), {c: [1] * _sdk.PLWE_DL_N for c in idx_cols})
        rows, ref_j = [], len(idx_user)
        for cs in chunks:
            for r in range(slot_block // 4):
                rb = ref_j * slot_block + 4 * r; ref = _sdk._decode_signed_12bit_limbs(cs[rb : rb + 4])
                if (ref >> 32) == 1:
                    rows.append({"__chunk__": (ref >> 16) & 0xFFFF, "__row__": ref & 0xFFFF,
                                 **{col: _sdk._decode_signed_12bit_limbs(cs[j * slot_block + 4 * r : j * slot_block + 4 * r + 4]) for j, col in enumerate(idx_user)}})
        return rows, resp
    def _fetch_w(self, table_name: str, weights: dict[str, int], rows: Sequence[int], *, expected_epoch: int | None = None) -> tuple[list[list[int]], dict[str, Any]]:
        schema = self._get_schema(table_name); lpr, q_map = schema["limbs_per_row"], {}
        for col, w in weights.items():
            if col not in schema["columns"]: raise ObliviousPlanError(f"unknown column '{col}' on '{table_name}'")
            vec, wi = [0] * _sdk.PLWE_DL_N, int(w)
            for r in rows:
                if lpr == 1: vec[r] = wi
                else: vec[4 * r : 4 * r + 4] = [wi, wi, wi, wi]
            q_map[col] = vec
        return self._query_raw(table_name, q_map, expected_epoch=expected_epoch)
    @staticmethod
    def _dec(cs: list[int], r: int, lpr: int) -> int: return cs[r] if lpr == 1 else _sdk._decode_signed_12bit_limbs(cs[4 * r : 4 * r + 4])
    @staticmethod
    def _res_col(tbl: str | None, col: str, schemas: dict[str, dict[str, Any]]) -> str:
        if tbl is not None:
            if col not in schemas[tbl]["columns"]: raise ObliviousPlanError(f"unknown column '{col}' on '{tbl}'")
            return tbl
        hits = [t for t, sc in schemas.items() if col in sc["columns"]]
        if len(hits) == 1: return hits[0]
        raise ObliviousPlanError(f"unknown or ambiguous column '{col}'")

    def execute_sql(self, sql: str, *, allow_two_round_l25: bool | None = None, expected_epoch: int | None = None) -> int | list[dict[str, int]]:
        plan = self.compiler.compile(sql, allow_two_round_l25=allow_two_round_l25); self.last_plan = plan
        schemas = {plan.base_table: self._get_schema(plan.base_table)}
        if plan.join_table: schemas[plan.join_table] = self._get_schema(plan.join_table)
        b_lpr, j_lpr = schemas[plan.base_table]["limbs_per_row"], schemas[plan.join_table]["limbs_per_row"] if plan.join_table else 1
        sum_terms: dict[tuple[str, str], int] = {}
        for t, col, w in plan.sum_terms: rt = self._res_col(t, col, schemas); sum_terms[(rt, col)] = sum_terms.get((rt, col), 0) + w
        sum_list = [(t, c, w) for (t, c), w in sum_terms.items() if w != 0]
        sel_cols = [(self._res_col(t, col, schemas), col, lbl) for t, col, lbl in plan.select_cols]
        preds = [Predicate(self._res_col(p.table, p.col, schemas), p.col, p.op, p.lo, p.hi) for p in plan.predicates]
        order_by = (self._res_col(plan.order_by[0], plan.order_by[1], schemas), plan.order_by[1], plan.order_by[2]) if plan.order_by else None

        if plan.is_linear:
            indices = sorted(plan.row_id_filter) if plan.row_id_filter is not None else list(range(_sdk.PLWE_DL_N // b_lpr))
            if plan.select_kind == "SUM":
                chunks, resp = self._fetch_w(plan.base_table, {c: w for _t, c, w in sum_list}, indices, expected_epoch=expected_epoch)
                self.last_stats = {"rounds": 1, "cols_touched": [resp.get("cols_touched")]}
                return sum(self._dec(cs, r, b_lpr) for cs in chunks for r in indices)
            indices = indices[: plan.limit] if plan.limit is not None else indices
            fc, ct_list = {}, []
            for _t, col, lbl in sel_cols:
                fc[lbl], resp = self._fetch_w(plan.base_table, {col: 1}, indices, expected_epoch=expected_epoch); ct_list.append(resp.get("cols_touched"))
            n_ch = len(next(iter(fc.values()))) if fc else 0; self.last_stats = {"rounds": 1, "cols_touched": ct_list}
            out = [{lbl: self._dec(fc[lbl][c], r, b_lpr) for _t, _c, lbl in sel_cols} for c in range(n_ch) for r in indices]
            return out if plan.limit is None else out[: plan.limit]

        ct_list = []
        base_idx, r1_resp = self._fetch_idx(plan.base_table); ct_list.append(r1_resp.get("cols_touched"))
        b_preds = [p for p in preds if p.table == plan.base_table]
        for p in b_preds:
            if base_idx and p.col not in base_idx[0]: raise ObliviousPlanError(f"column '{p.col}' is not indexed")
        left_rows = [r for r in base_idx if (plan.row_id_filter is None or r["__row__"] in plan.row_id_filter) and all(_PRED_OPS[p.op](r[p.col], p.lo, p.hi) for p in b_preds)]
        if plan.join_table:
            join_idx, r1_j = self._fetch_idx(plan.join_table); ct_list.append(r1_j.get("cols_touched"))
            j_preds, rmap = [p for p in preds if p.table == plan.join_table], {}
            for jr in join_idx:
                if all(_PRED_OPS[p.op](jr[p.col], p.lo, p.hi) for p in j_preds): rmap.setdefault(jr[plan.join_right_col or ""], []).append(jr)
            joined = [(lr, rr) for lr in left_rows for rr in rmap.get(lr[plan.join_left_col or ""], ())]
        else: joined = [(lr, None) for lr in left_rows]
        if order_by: joined.sort(key=lambda pr: pr[0][order_by[1]] if order_by[0] == plan.base_table else (pr[1] or {})[order_by[1]], reverse=(order_by[2] == "DESC"))
        if plan.limit is not None: joined = joined[: plan.limit]

        if plan.select_kind == "SUM":
            total = 0
            for tbl, lpr, s_idx in ((plan.base_table, b_lpr, 0),) + (((plan.join_table, j_lpr, 1),) if plan.join_table else ()):
                w_map = {c: w for t, c, w in sum_list if t == tbl}
                if not w_map and tbl != plan.base_table: continue
                mult: dict[tuple[int, int], int] = {}
                for pr in joined:
                    if pr[s_idx] is not None: k = (pr[s_idx]["__chunk__"], pr[s_idx]["__row__"]); mult[k] = mult.get(k, 0) + 1
                chunks, resp = self._fetch_w(tbl, w_map, sorted({r for _c, r in mult}), expected_epoch=expected_epoch); ct_list.append(resp.get("cols_touched"))
                total += sum(m * self._dec(chunks[c], r, lpr) for (c, r), m in mult.items())
            self.last_stats = {"rounds": 2, "cols_touched": ct_list}; return total

        fetched: dict[tuple[str, str], list[list[int]]] = {}
        for tbl, col, _lbl in sel_cols:
            if (tbl, col) not in fetched:
                active = sorted({(lr if tbl == plan.base_table else rr)["__row__"] for lr, rr in joined if (lr if tbl == plan.base_table else rr) is not None})
                fetched[(tbl, col)], resp = self._fetch_w(tbl, {col: 1}, active, expected_epoch=expected_epoch); ct_list.append(resp.get("cols_touched"))
        self.last_stats = {"rounds": 2, "cols_touched": ct_list}
        return [{lbl: self._dec(fetched[(tbl, col)][(lr if tbl == plan.base_table else (rr or {}))["__chunk__"]], (lr if tbl == plan.base_table else (rr or {}))["__row__"], b_lpr if tbl == plan.base_table else j_lpr) for tbl, col, lbl in sel_cols} for lr, rr in joined]
