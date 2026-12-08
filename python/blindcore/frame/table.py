"""Lazy Quant/DataFrame Table Engine with Bidirectional Polars, Pandas, PyArrow & NumPy Interop."""

from __future__ import annotations

import json
import math
import time
from typing import Any

from ..consts import (
    DEFAULT_ASOF_PREFIX,
    DEFAULT_HEAD_LIMIT,
    DEFAULT_OHLCV_BUCKET,
    DEFAULT_PRICE_COL,
    DEFAULT_TS_COL,
    DURATION_SUFFIX_ORDER,
    ROUTE_FRAME_EVAL,
    ROUTE_FRAME_INGEST,
    UNIT_NS,
    US_PER_MS,
)
from ..enums import ExprKind, HttpMethod, WireFormat
from .expr import AggExpr, Expr, resolve_col_name


def parse_duration_ns(bucket: int | str) -> int:
    if isinstance(bucket, int):
        if bucket <= 0:
            raise ValueError("bucket_ns must be > 0")
        return bucket
    s = str(bucket).strip().lower()
    for suf in DURATION_SUFFIX_ORDER:
        if s.endswith(suf) and s[:-len(suf)].isdigit():
            val = int(s[:-len(suf)]) * UNIT_NS[suf]
            if val <= 0:
                raise ValueError("duration must be > 0")
            return val
    raise ValueError(f"invalid duration '{bucket}' (use e.g. '500ms', '1s', '1m', '5m', '1h', or integer ns)")


def _clean_json_val(v: Any) -> Any:
    if v is None or isinstance(v, (bool, int)):
        return v
    if isinstance(v, float):
        return v if math.isfinite(v) else None
    if hasattr(v, "item") and callable(v.item):
        return _clean_json_val(v.item())
    return v


def _clean_col_list(vals: Any) -> list[Any]:
    if hasattr(vals, "tolist") and callable(vals.tolist):
        vals = vals.tolist()
    return [_clean_json_val(v) for v in vals]


def _col_dict_payload(raw: dict[Any, Any]) -> tuple[str, dict[str, list[Any]]]:
    return (str(WireFormat.COLUMNS), {str(k): _clean_col_list(v) for k, v in raw.items()})


def _coerce_ingest_payload(data: Any) -> tuple[str, Any]:
    """Return ('columns', dict[str, list]) for columnar containers or ('rows', list[dict])."""
    if hasattr(data, "collect") and hasattr(data, "explain") and callable(data.collect):
        data = data.collect()
    if hasattr(data, "to_dict") and hasattr(data, "to_dicts") and callable(data.to_dict):
        return _col_dict_payload(data.to_dict(as_series=False))
    if hasattr(data, "to_pydict") and callable(data.to_pydict):
        return _col_dict_payload(data.to_pydict())
    if hasattr(data, "to_dict") and hasattr(data, "columns") and callable(data.to_dict):
        return _col_dict_payload(data.to_dict(orient="list"))
    if isinstance(data, dict):
        return _col_dict_payload(data)
    if isinstance(data, (list, tuple)):
        return (str(WireFormat.ROWS), [{str(k): _clean_json_val(v) for k, v in dict(r).items()} for r in data])
    raise TypeError(f"unsupported table insert type: {type(data).__name__}")


def _col_names(cols: tuple[str | Expr, ...] | list[str | Expr], op_name: str) -> list[str]:
    return [resolve_col_name(c, op_name) for c in cols]


class FrameResult:
    """Materialized result from BlindCore with Polars, Pandas, PyArrow, and NumPy exports."""

    def __init__(
        self,
        columns: list[str],
        rows: list[list[Any]] | None = None,
        plan_summary: str = "",
        optimizer: dict[str, Any] | None = None,
        *,
        columns_data: dict[str, list[Any]] | None = None,
        row_count: int | None = None,
        e2e_http_ms: float | None = None,
    ) -> None:
        self.columns = list(columns)
        self.plan_summary = plan_summary
        self.optimizer = optimizer or {}
        self.e2e_http_ms = float(e2e_http_ms) if e2e_http_ms is not None else 0.0
        if columns_data is not None:
            if list(columns_data.keys()) == self.columns:
                self._columns_data: dict[str, list[Any]] | None = columns_data
            else:
                self._columns_data = {c: list(columns_data.get(c, [])) for c in self.columns}
            self._rows: list[list[Any]] | None = list(rows) if rows is not None else None
            if row_count is not None:
                self._row_count = int(row_count)
            elif self.columns:
                self._row_count = len(self._columns_data[self.columns[0]])
            else:
                self._row_count = 0
        else:
            self._rows = list(rows) if rows is not None else []
            self._columns_data = None
            self._row_count = len(self._rows)

    @property
    def compute_ms(self) -> float:
        return float(self.optimizer.get("compute_us", 0) or 0) / US_PER_MS

    @property
    def wire_ms(self) -> float:
        return max(0.0, self.e2e_http_ms - self.compute_ms)

    @property
    def rows(self) -> list[list[Any]]:
        if self._rows is None:
            cols = self._columns_data or {}
            if self.columns and self._row_count > 0:
                col_lists = [cols.get(c, []) for c in self.columns]
                self._rows = [list(r) for r in zip(*col_lists)]
            else:
                self._rows = []
        return self._rows

    @rows.setter
    def rows(self, value: list[list[Any]]) -> None:
        self._rows = list(value)
        self._columns_data = None
        self._row_count = len(self._rows)

    def __len__(self) -> int:
        return self._row_count

    def to_dicts(self) -> list[dict[str, Any]]:
        if self._rows is None and self._columns_data is not None:
            if not self.columns or self._row_count == 0:
                return []
            col_lists = [self._columns_data.get(c, []) for c in self.columns]
            return [dict(zip(self.columns, r)) for r in zip(*col_lists)]
        return [dict(zip(self.columns, r)) for r in self.rows]

    def to_columns(self) -> dict[str, list[Any]]:
        if self._columns_data is None:
            self._columns_data = {c: [r[i] for r in self.rows] for i, c in enumerate(self.columns)}
        return self._columns_data

    def to_polars(self) -> Any:
        import polars as pl  # type: ignore[import-not-found]
        return pl.DataFrame(self.to_columns())

    def to_arrow(self) -> Any:
        import pyarrow as pa  # type: ignore[import-not-found]
        return pa.table(self.to_columns())

    def to_pandas(self) -> Any:
        import pandas as pd  # type: ignore[import-not-found]
        return pd.DataFrame(self.to_columns(), columns=self.columns)

    def to_numpy(self) -> dict[str, Any]:
        import numpy as np  # type: ignore[import-not-found]
        return {c: np.asarray(vals) for c, vals in self.to_columns().items()}


class GroupedTable:
    def __init__(self, table: "Table", keys: list[str]) -> None:
        self._table = table
        self._keys = keys

    def agg(self, **named_aggs: AggExpr) -> "Table":
        aggs = []
        for alias, expr in named_aggs.items():
            if not isinstance(expr, AggExpr):
                raise TypeError(f"agg '{alias}' must be an AggExpr (e.g. col('x').mean())")
            aggs.append({"alias": alias, "col": expr.col_name, "op": expr.op})
        return self._table._clone(group_by=self._keys, aggs=aggs)


class Table:
    """Lazy DataFrame IR compiled and optimized inside BlindCore (exact 2304-bit summation)."""

    def __init__(
        self,
        client: Any,
        name: str,
        partition_id: str | None = None,
        plan: dict[str, Any] | None = None,
    ) -> None:
        self._client = client
        self._name = name
        self._partition_id = partition_id if partition_id is not None else client.partition_id
        self._plan = dict(plan) if plan is not None else {
            "table": name,
            "filters": [],
            "mutates": [],
            "post_filters": [],
            "group_by": [],
            "aggs": [],
            "select": [],
            "sort_by": [],
        }
        if self._partition_id:
            self._plan["partition_id"] = self._partition_id

    def __getattr__(self, attr: str) -> Expr:
        if attr.startswith("_"):
            raise AttributeError(attr)
        return Expr({"kind": ExprKind.COL, "name": attr}, col_name=attr)

    def __getitem__(self, key: str) -> Expr:
        return Expr({"kind": ExprKind.COL, "name": key}, col_name=key)

    def _clone(self, **updates: Any) -> "Table":
        nxt = json.loads(json.dumps(self._plan))
        for k, v in updates.items():
            nxt[k] = v
        return Table(self._client, self._name, self._partition_id, nxt)

    def insert(self, data: Any) -> dict[str, Any]:
        """Insert Polars DataFrame/LazyFrame, Pandas DataFrame, PyArrow Table, NumPy dict, or rows."""
        key, val = _coerce_ingest_payload(data)
        payload: dict[str, Any] = {"table": self._name, key: val}
        if self._partition_id:
            payload["partition_id"] = self._partition_id
        return self._client._request(HttpMethod.POST, ROUTE_FRAME_INGEST, payload)

    def filter(self, *preds: Expr) -> "Table":
        has_muts = bool(self._plan.get("mutates")) or bool(self._plan.get("ohlcv"))
        key = "post_filters" if has_muts else "filters"
        existing = list(self._plan.get(key, []))
        for p in preds:
            if not isinstance(p, Expr):
                raise TypeError("filter expects Expr predicates like t.price > 100")
            existing.append(p.to_ast())
        return self._clone(**{key: existing})

    def mutate(self, **exprs: Expr) -> "Table":
        muts = list(self._plan.get("mutates", []))
        for name, expr in exprs.items():
            if not isinstance(expr, Expr):
                raise TypeError(f"mutate '{name}' expects an Expr")
            muts.append({"name": name, "expr": expr.to_ast()})
        return self._clone(mutates=muts)

    def with_columns(self, **exprs: Expr) -> "Table":
        """Polars-style alias for `mutate(**exprs)`."""
        return self.mutate(**exprs)

    def ohlcv_resample(
        self,
        ts_col: str = DEFAULT_TS_COL,
        bucket: int | str = DEFAULT_OHLCV_BUCKET,
        price_col: str = DEFAULT_PRICE_COL,
        vol_col: str | None = None,
        group_col: str | None = None,
    ) -> "Table":
        spec: dict[str, Any] = {
            "ts_col": ts_col,
            "bucket_ns": parse_duration_ns(bucket),
            "price_col": price_col,
        }
        if vol_col:
            spec["vol_col"] = vol_col
        if group_col:
            spec["group_col"] = group_col
        return self._clone(ohlcv=spec)

    def asof_join(
        self,
        right: "Table | str",
        *,
        on: str | None = None,
        left_ts: str = DEFAULT_TS_COL,
        right_ts: str | None = None,
        tolerance: int | str | None = None,
        prefix: str = DEFAULT_ASOF_PREFIX,
    ) -> "Table":
        rtbl = right._name if isinstance(right, Table) else str(right)
        spec: dict[str, Any] = {
            "right_table": rtbl,
            "left_ts": left_ts,
            "right_ts": right_ts or left_ts,
            "prefix": prefix,
        }
        if isinstance(right, Table) and right._partition_id:
            spec["right_partition"] = right._partition_id
        if on:
            spec["on_key"] = on
        if tolerance is not None:
            spec["tolerance_ns"] = parse_duration_ns(tolerance)
        return self._clone(asof_join=spec)

    def groupby(self, *cols: str | Expr) -> GroupedTable:
        return GroupedTable(self, _col_names(cols, "groupby"))

    def agg(self, **named_aggs: AggExpr) -> "Table":
        return GroupedTable(self, []).agg(**named_aggs)

    def select(self, *cols: str | Expr) -> "Table":
        return self._clone(select=_col_names(cols, "select"))

    def sort(self, by: str | Expr, desc: bool = False) -> "Table":
        name = resolve_col_name(by, "sort")
        sorts = list(self._plan.get("sort_by", []))
        sorts.append({"col": name, "desc": bool(desc)})
        return self._clone(sort_by=sorts)

    def limit(self, n: int) -> "Table":
        return self._clone(limit=int(n))

    def head(self, n: int = DEFAULT_HEAD_LIMIT) -> FrameResult:
        return self.limit(n).execute()

    def describe(self) -> FrameResult:
        return self._clone(describe=True).execute()

    def corr(self, col_a: str | Expr, col_b: str | Expr) -> float:
        a = resolve_col_name(col_a, "corr")
        b = resolve_col_name(col_b, "corr")
        res = self._clone(corr=[a, b]).execute()
        vals = res.to_columns().get("pearson_r", [])
        if vals:
            return float(vals[0])
        return float(res.rows[0][3]) if res.rows else 0.0

    def corr_matrix(self, *cols: str | Expr) -> FrameResult:
        return self._clone(corr_matrix=_col_names(cols, "corr_matrix")).execute()

    def ols(self, y: str | Expr, x: list[str | Expr], *, intercept: bool = True) -> FrameResult:
        y_name = resolve_col_name(y, "ols")
        x_names = _col_names(x, "ols")
        return self._clone(ols={"y": y_name, "x": x_names, "intercept": bool(intercept)}).execute()

    def explain(self) -> dict[str, Any]:
        data = self._client._request(HttpMethod.POST, ROUTE_FRAME_EVAL, {**self._plan, "explain": True})
        return {
            "plan_summary": data.get("plan_summary", ""),
            "optimizer": data.get("optimizer", {}),
        }

    def execute(self, *, disable_opt: bool = False, columnar: bool = True) -> FrameResult:
        plan = dict(self._plan)
        if disable_opt:
            plan["disable_opt"] = True
        if columnar:
            plan["format"] = WireFormat.COLUMNS
        t0 = time.perf_counter()
        data = self._client._request(HttpMethod.POST, ROUTE_FRAME_EVAL, plan)
        e2e_http_ms = (time.perf_counter() - t0) * US_PER_MS
        cols = list(data.get("columns", []))
        if isinstance(data.get("columns_data"), dict):
            return FrameResult(
                columns=cols,
                rows=None,
                plan_summary=str(data.get("plan_summary", "")),
                optimizer=data.get("optimizer"),
                columns_data=data["columns_data"],
                row_count=data.get("row_count"),
                e2e_http_ms=e2e_http_ms,
            )
        return FrameResult(
            columns=cols,
            rows=list(data.get("rows", [])),
            plan_summary=str(data.get("plan_summary", "")),
            optimizer=data.get("optimizer"),
            e2e_http_ms=e2e_http_ms,
        )

    def collect(self, *, disable_opt: bool = False, columnar: bool = True) -> FrameResult:
        """Polars-style alias for `execute()`."""
        return self.execute(disable_opt=disable_opt, columnar=columnar)

    def to_columns(self) -> dict[str, list[Any]]:
        return self.execute().to_columns()

    def to_polars(self) -> Any:
        return self.execute().to_polars()

    def to_pandas(self) -> Any:
        return self.execute().to_pandas()

    def to_arrow(self) -> Any:
        return self.execute().to_arrow()

    def to_numpy(self) -> dict[str, Any]:
        return self.execute().to_numpy()
