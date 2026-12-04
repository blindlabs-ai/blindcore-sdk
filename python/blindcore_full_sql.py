#!/usr/bin/env python3
"""BlindCore L2.5-Full Whole-SQL 100% Encrypted Query Engine."""
from __future__ import annotations

import hashlib, hmac, json, os, re, sqlite3, time
from typing import Any, Sequence

try:
    from .blindcore_sdk import ApiError, BlindClientEnvelopeKey, BlindClientPlweKey, BlindCoreClient, SBLB_BUCKETS
    from .blindcore_sql import ObliviousPlanError, ObliviousSqlClient
except ImportError:
    from blindcore_sdk import ApiError, BlindClientEnvelopeKey, BlindClientPlweKey, BlindCoreClient, SBLB_BUCKETS  # type: ignore[no-redef]
    from blindcore_sql import ObliviousPlanError, ObliviousSqlClient  # type: ignore[no-redef]

MAX_PAGE_JSON_BYTES: int = SBLB_BUCKETS[-1] - 4
_FORBIDDEN_SQL_RE = re.compile(
    r"\b(?:ATTACH|DETACH|PRAGMA|VACUUM|REINDEX|LOAD_EXTENSION|SQLITE_(?:MASTER|SCHEMA|TEMP_MASTER|TEMP_SCHEMA))\b",
    re.IGNORECASE,
)
_STMT_HEAD_RE = re.compile(r"^\s*(CREATE|INSERT|UPDATE|DELETE|DROP|SELECT|WITH)\b", re.IGNORECASE)
_TBL_PAT = r'(?:"([^"]+)"|([A-Za-z_][A-Za-z0-9_]*))'
_TBL_RE = {
    "CREATE": re.compile(rf"^\s*CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?{_TBL_PAT}", re.IGNORECASE),
    "DROP": re.compile(rf"^\s*DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?{_TBL_PAT}", re.IGNORECASE),
    "INSERT": re.compile(rf"^\s*INSERT\s+(?:OR\s+(?:ABORT|FAIL|IGNORE|REPLACE|ROLLBACK)\s+)?INTO\s+{_TBL_PAT}", re.IGNORECASE),
    "UPDATE": re.compile(rf"^\s*UPDATE\s+(?:OR\s+(?:ABORT|FAIL|IGNORE|REPLACE|ROLLBACK)\s+)?{_TBL_PAT}", re.IGNORECASE),
    "DELETE": re.compile(rf"^\s*DELETE\s+FROM\s+{_TBL_PAT}", re.IGNORECASE),
}
_IDENT_RE = re.compile(r'"([^"]+)"|([A-Za-z_][A-Za-z0-9_]*)')
_STRIP_RE = re.compile(r"'(?:''|[^'])*'|--[^\n]*|/\*.*?\*/", re.DOTALL)
_ALLOWED_ACTIONS = frozenset({
    sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE,
    sqlite3.SQLITE_DELETE, sqlite3.SQLITE_CREATE_TABLE, sqlite3.SQLITE_DROP_TABLE,
    sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_TRANSACTION,
})


def _validate_and_classify_sql(sql: str) -> tuple[str, str]:
    """Validate SQL safety fail-closed and return (cleaned_sql, leading_keyword)."""
    if not isinstance(sql, str) or not sql.strip():
        raise ObliviousPlanError("SQL query must be a non-empty string")
    stripped = _STRIP_RE.sub(" ", sql)
    if _FORBIDDEN_SQL_RE.search(stripped):
        raise ObliviousPlanError("forbidden SQLite pragma/attach/system clause")
    if len([p for p in stripped.split(";") if p.strip()]) != 1:
        raise ObliviousPlanError("exactly one SQL statement is permitted per call")
    m = _STMT_HEAD_RE.match(stripped)
    if m is None:
        raise ObliviousPlanError("unsupported SQL statement type")
    return sql.strip().rstrip(";").strip(), m.group(1).upper()


def _sql_authorizer(action: int, arg1: str | None, _arg2: str | None, _db: str | None, _ctx: str | None) -> int:
    if action not in _ALLOWED_ACTIONS:
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_FUNCTION and (arg1 or "").lower() == "load_extension":
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


def _parse_table_name(sql: str, head: str) -> str:
    m = _TBL_RE[head].match(sql)
    if m is None:
        raise ObliviousPlanError(f"could not parse target table for {head}")
    return m.group(1) or m.group(2)


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _json_compact_bytes(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _pack_rows_into_pages(rows: Sequence[Sequence[Any]], page_rows: int) -> list[dict[str, Any]]:
    """Split rows into JSON pages respecting both page_rows and SBLB0001 4092 B max."""
    pages: list[dict[str, Any]] = []
    cur: list[list[Any]] = []
    for row in rows:
        row_list = list(row)
        if len(_json_compact_bytes({"rows": [row_list]})) > MAX_PAGE_JSON_BYTES:
            raise ValueError(f"single row exceeds SBLB0001 {MAX_PAGE_JSON_BYTES}-byte page cap")
        cand = cur + [row_list]
        if len(cand) > page_rows or len(_json_compact_bytes({"rows": cand})) > MAX_PAGE_JSON_BYTES:
            if cur:
                pages.append({"rows": cur})
            cur = [row_list]
        else:
            cur = cand
    if cur:
        pages.append({"rows": cur})
    return pages


class FullEncryptedSqlClient:
    """Stateless L2.5-Full Whole-SQL Encrypted Query Engine over --zero-key-server."""

    def __init__(
        self, client: BlindCoreClient, *, schema_key: bytes, envelope_key: BlindClientEnvelopeKey,
        vault_name: str = "default_vault", page_rows: int = 512, max_pages_per_query: int = 64,
        allow_encrypted_page_fallback: bool = True, oblivious_sql: ObliviousSqlClient | None = None,
    ) -> None:
        if not isinstance(schema_key, (bytes, bytearray)) or len(schema_key) != 32:
            raise ValueError("schema_key must be exactly 32 bytes")
        if not isinstance(envelope_key, BlindClientEnvelopeKey):
            raise TypeError("envelope_key must be BlindClientEnvelopeKey")
        if not isinstance(vault_name, str) or not vault_name.strip():
            raise ValueError("vault_name must be a non-empty string")
        if int(page_rows) < 1 or int(max_pages_per_query) < 1:
            raise ValueError("page_rows and max_pages_per_query must be >= 1")
        self.client, self._schema_key, self.envelope_key = client, bytes(schema_key), envelope_key
        self.vault_name = vault_name.strip()
        self.vault_handle = "v_" + hmac.new(
            self._schema_key, f"blindcore:full_sql:vault:{self.vault_name}".encode("utf-8"), hashlib.sha256
        ).hexdigest()[:32]
        self.page_rows, self.max_pages_per_query = int(page_rows), int(max_pages_per_query)
        self.allow_encrypted_page_fallback = bool(allow_encrypted_page_fallback)
        self.oblivious_sql, self._pad_plwe = oblivious_sql, None
        self.last_mode: str | None = None
        self.last_stats: dict[str, Any] = {}

    def _set_stats(self, mode: str, **kwargs: Any) -> None:
        self.last_mode = mode
        self.last_stats = {"mode": mode, **kwargs}

    def _tok_hex(self, label: str) -> str:
        return hmac.new(self._schema_key, f"blindcore:full_sql:tok:{label}".encode("utf-8"), hashlib.sha256).hexdigest()

    def _page_aad(self, table_name: str, page_idx: int) -> bytes:
        return f"{self.vault_handle}:{table_name}:{page_idx}".encode("ascii")

    def _ensure_vault_collection(self) -> None:
        try:
            self.client.create_blind_jsonb_table(self.vault_handle, k_tok=4, k_num=4)
        except ApiError as exc:
            if exc.status != 409:
                raise

    def _make_upsert_row(self, doc_tok_hex: str, obj: Any, aad: bytes, ver_ns: int) -> dict[str, Any]:
        if self._pad_plwe is None:
            self._pad_plwe = BlindClientPlweKey.from_seed(os.urandom(32))
        blob = self.envelope_key.seal(_json_compact_bytes(obj), aad=aad)
        tok_slots = sorted((os.urandom(31) + bytes([i])).hex() for i in range(4))
        ptoks = sorted(os.urandom(31) + bytes([i]) for i in range(4))
        num_slots = [(pt + self._pad_plwe.encrypt_int(0)).hex() for pt in ptoks]
        return {
            "op": "UPSERT", "doc_id_tok_hex": doc_tok_hex, "doc_blob_hex": blob.hex(),
            "doc_nonce_hex": blob[12:24].hex(), "tok_slots_hex": tok_slots,
            "num_slots_hex": num_slots, "version_ts_ns": int(ver_ns),
        }

    def _fetch_latest_json(self, doc_tok_hex: str, aad: bytes) -> tuple[Any, int] | None:
        try:
            resp = self.client.query_blind_jsonb(self.vault_handle, "LATEST", doc_id_tok_hex=doc_tok_hex)
        except ApiError as exc:
            if exc.status == 404:
                return None
            raise
        return self.envelope_key.open_json(resp["doc_blob_hex"], aad=aad), int(resp.get("version_ts_ns", 0))

    def _load_catalog(self) -> tuple[dict[str, Any], int]:
        res = self._fetch_latest_json(self._tok_hex("__catalog__"), self.vault_handle.encode("ascii"))
        if res is None:
            return {"tables": {}}, 0
        cat, ver_ns = res
        return cat, max(ver_ns, int(cat.get("ver_ns", 0)))

    def _load_table_rows(self, table_name: str, meta: dict[str, Any]) -> tuple[list[list[Any]], int]:
        n_pages = int(meta.get("n_pages", 0))
        if n_pages > self.max_pages_per_query:
            raise ObliviousPlanError(f"table '{table_name}' exceeds max_pages_per_query={self.max_pages_per_query}")
        rows: list[list[Any]] = []
        max_ver = 0
        for p_idx in range(n_pages):
            res = self._fetch_latest_json(self._tok_hex(f"page:{table_name}:{p_idx}"), self._page_aad(table_name, p_idx))
            if res is None:
                raise ValueError(f"missing encrypted page {p_idx} for table '{table_name}'")
            page_obj, ver_ns = res
            max_ver = max(max_ver, ver_ns)
            rows.extend(page_obj.get("rows", []))
        return rows, max_ver

    def _referenced_tables(self, sql: str, catalog: dict[str, Any]) -> list[str]:
        by_lower = {name.lower(): name for name in catalog["tables"]}
        seen: dict[str, str] = {}
        for m in _IDENT_RE.finditer(_STRIP_RE.sub(" ", sql)):
            ident = (m.group(1) or m.group(2)).lower()
            if ident in by_lower and ident not in seen:
                seen[ident] = by_lower[ident]
        return list(seen.values())

    def _ingest_batched(self, batch: list[dict[str, Any]]) -> None:
        for i in range(0, len(batch), 256):
            self.client.ingest_blind_jsonb(self.vault_handle, batch[i : i + 256])

    def _hydrate_ephemeral_db(
        self, conn: sqlite3.Connection, tables: Sequence[str], catalog: dict[str, Any]
    ) -> tuple[int, int]:
        total_pages = sum(int(catalog["tables"][t].get("n_pages", 0)) for t in tables)
        if total_pages > self.max_pages_per_query:
            raise ObliviousPlanError(f"query requires {total_pages} pages > max_pages_per_query={self.max_pages_per_query}")
        max_ver = 0
        for tbl in tables:
            meta = catalog["tables"][tbl]
            cols = meta["columns"]
            ddl = meta.get("ddl")
            if isinstance(ddl, str) and ddl.strip():
                conn.execute(ddl)
            else:
                conn.execute(f"CREATE TABLE {_quote_ident(tbl)} (" + ", ".join(f"{_quote_ident(c)} {t}" for c, t in cols) + ")")
            rows, p_ver = self._load_table_rows(tbl, meta)
            max_ver = max(max_ver, p_ver)
            if rows:
                conn.executemany(f"INSERT INTO {_quote_ident(tbl)} VALUES (" + ", ".join("?" for _ in cols) + ")", rows)
        return total_pages, max_ver

    def _try_l25_fast_path(self, sql: str) -> tuple[bool, Any]:
        if self.oblivious_sql is None:
            return False, None
        try:
            plan = self.oblivious_sql.compiler.compile(sql)
            self.oblivious_sql._get_schema(plan.base_table)
            if plan.join_table:
                self.oblivious_sql._get_schema(plan.join_table)
        except (ObliviousPlanError, ApiError) as exc:
            if isinstance(exc, ApiError) and exc.status != 404:
                raise
            return False, None
        res = self.oblivious_sql.execute_sql(sql)
        self._set_stats("l25_plwe_dl", **self.oblivious_sql.last_stats)
        return True, res

    @staticmethod
    def _next_ver_ns(prev_ver: int) -> int:
        return min((1 << 62) - 1, max(time.time_ns(), prev_ver + 1))

    def _exec_create_or_drop(self, sql: str, head: str) -> dict[str, Any]:
        self._ensure_vault_collection()
        catalog, cat_ver = self._load_catalog()
        by_lower = {k.lower(): k for k in catalog["tables"]}
        tbl = _parse_table_name(sql, head)
        if head == "CREATE":
            if tbl.lower() in by_lower:
                if re.match(r"^\s*CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\b", sql, re.IGNORECASE):
                    self._set_stats("l25_full_encrypted_pages", pages_read=0, pages_written=0)
                    return {"ok": True, "op": "CREATE", "table": by_lower[tbl.lower()], "created": False}
                raise sqlite3.OperationalError(f"table {tbl} already exists")
            conn = sqlite3.connect(":memory:")
            try:
                conn.set_authorizer(_sql_authorizer)
                conn.execute(sql)
                conn.set_authorizer(None)
                info = conn.execute(f"PRAGMA table_info({_quote_ident(tbl)})").fetchall()
            finally:
                conn.close()
            cols = [[str(r[1]), str(r[2] or "TEXT")] for r in info]
            ver_ns = self._next_ver_ns(cat_ver)
            catalog["tables"][tbl] = {"columns": cols, "ddl": sql, "n_pages": 0, "version": 1}
            catalog["ver_ns"] = ver_ns
            self._ingest_batched([self._make_upsert_row(self._tok_hex("__catalog__"), catalog, self.vault_handle.encode("ascii"), ver_ns)])
            self._set_stats("l25_full_encrypted_pages", pages_read=0, pages_written=1)
            return {"ok": True, "op": "CREATE", "table": tbl, "created": True}

        canon = by_lower.get(tbl.lower())
        if canon is None:
            if re.match(r"^\s*DROP\s+TABLE\s+IF\s+EXISTS\b", sql, re.IGNORECASE):
                self._set_stats("l25_full_encrypted_pages", pages_read=0, pages_written=0)
                return {"ok": True, "op": "DROP", "table": tbl, "dropped": False}
            raise sqlite3.OperationalError(f"no such table: {tbl}")
        old_pages = int(catalog["tables"].pop(canon).get("n_pages", 0))
        ver_ns = self._next_ver_ns(cat_ver)
        cat_ver_next = ver_ns + old_pages + 1
        catalog["ver_ns"] = cat_ver_next
        batch = [{"op": "TOMBSTONE", "doc_id_tok_hex": self._tok_hex(f"page:{canon}:{p}"), "version_ts_ns": ver_ns + p} for p in range(old_pages)]
        batch.append(self._make_upsert_row(self._tok_hex("__catalog__"), catalog, self.vault_handle.encode("ascii"), cat_ver_next))
        self._ingest_batched(batch)
        self._set_stats("l25_full_encrypted_pages", pages_read=0, pages_written=len(batch))
        return {"ok": True, "op": "DROP", "table": canon, "dropped": True}

    def execute_sql(self, sql: str, params: Sequence[Any] | dict[str, Any] = ()) -> Any:
        """Execute arbitrary SQL over encrypted server vault using ephemeral :memory: SQLite."""
        clean, head = _validate_and_classify_sql(sql)
        if head in ("SELECT", "WITH") and not params:
            handled, fast_res = self._try_l25_fast_path(clean)
            if handled:
                return fast_res
        if not self.allow_encrypted_page_fallback:
            raise ObliviousPlanError("query requires encrypted page vault while allow_encrypted_page_fallback=False")
        if head in ("CREATE", "DROP"):
            return self._exec_create_or_drop(clean, head)

        catalog, cat_ver = self._load_catalog()
        if head in ("SELECT", "WITH"):
            tables = self._referenced_tables(clean, catalog)
            conn = sqlite3.connect(":memory:")
            try:
                pages_read, _ = self._hydrate_ephemeral_db(conn, tables, catalog)
                conn.set_authorizer(_sql_authorizer)
                cur = conn.execute(clean, params)
                cols = [d[0] for d in (cur.description or ())]
                out = [dict(zip(cols, r)) for r in cur.fetchall()]
            finally:
                conn.close()
            self._set_stats("l25_full_encrypted_pages", pages_read=pages_read, pages_written=0, tables=tables)
            return out

        raw_tbl = _parse_table_name(clean, head)
        target = {k.lower(): k for k in catalog["tables"]}.get(raw_tbl.lower())
        if target is None:
            raise sqlite3.OperationalError(f"no such table: {raw_tbl}")
        tables = self._referenced_tables(clean, catalog)
        if target not in tables:
            tables.insert(0, target)
        conn = sqlite3.connect(":memory:")
        try:
            pages_read, max_page_ver = self._hydrate_ephemeral_db(conn, tables, catalog)
            conn.set_authorizer(_sql_authorizer)
            cur = conn.execute(clean, params)
            affected = cur.rowcount
            new_rows = conn.execute(f"SELECT * FROM {_quote_ident(target)}").fetchall()
        finally:
            conn.close()

        old_pages = int(catalog["tables"][target].get("n_pages", 0))
        new_pages = _pack_rows_into_pages(new_rows, self.page_rows)
        if len(new_pages) > self.max_pages_per_query:
            raise ObliviousPlanError(f"write produces {len(new_pages)} pages > max_pages_per_query={self.max_pages_per_query}")
        ver_ns = self._next_ver_ns(max(cat_ver, max_page_ver))
        batch = [
            self._make_upsert_row(self._tok_hex(f"page:{target}:{p}"), obj, self._page_aad(target, p), ver_ns + p)
            for p, obj in enumerate(new_pages)
        ]
        for p in range(len(new_pages), old_pages):
            batch.append({"op": "TOMBSTONE", "doc_id_tok_hex": self._tok_hex(f"page:{target}:{p}"), "version_ts_ns": ver_ns + p})
        cat_ver_next = ver_ns + max(len(new_pages), old_pages) + 1
        catalog["tables"][target]["n_pages"] = len(new_pages)
        catalog["tables"][target]["version"] = int(catalog["tables"][target].get("version", 0)) + 1
        catalog["ver_ns"] = cat_ver_next
        batch.append(self._make_upsert_row(self._tok_hex("__catalog__"), catalog, self.vault_handle.encode("ascii"), cat_ver_next))
        self._ingest_batched(batch)
        self._set_stats("l25_full_encrypted_pages", pages_read=pages_read, pages_written=len(batch), rows_affected=affected)
        return {"ok": True, "op": head, "table": target, "rows_affected": affected, "n_pages": len(new_pages)}
