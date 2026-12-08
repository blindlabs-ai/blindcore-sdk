"""Composable Lazy Expression AST Builder with Ibis/Polars expression ergonomics."""

from __future__ import annotations

from typing import Any

from ..enums import AggOp, BinOp, CumOp, EwmOp, ExprKind, RollOp, UnaryOp


def _to_ast(val: Any) -> dict[str, Any]:
    if isinstance(val, Expr):
        return val.to_ast()
    return {"kind": ExprKind.LIT, "value": val}


def resolve_col_name(target: str | Expr, op_name: str) -> str:
    if isinstance(target, Expr):
        return target._req_col(op_name)
    return str(target)


class AggExpr:
    def __init__(self, col_name: str, op: AggOp | str) -> None:
        self.col_name = col_name
        self.op = str(op)


class Expr:
    """Arbitrary composable expression tree compiled and optimized inside BlindCore."""

    def __init__(self, ast: dict[str, Any], col_name: str | None = None) -> None:
        self._ast = ast
        self._col_name = col_name

    def to_ast(self) -> dict[str, Any]:
        return self._ast

    def _req_col(self, op_name: str) -> str:
        if not self._col_name:
            raise TypeError(f"{op_name}() requires a direct column reference (col('name').{op_name}())")
        return self._col_name

    def _bin(self, op: BinOp, other: Any) -> "Expr":
        return Expr({"kind": ExprKind.BINARY, "op": op, "lhs": self._ast, "rhs": _to_ast(other)})

    def _rbin(self, op: BinOp, other: Any) -> "Expr":
        return Expr({"kind": ExprKind.BINARY, "op": op, "lhs": _to_ast(other), "rhs": self._ast})

    def _un(self, op: UnaryOp) -> "Expr":
        return Expr({"kind": ExprKind.UNARY, "op": op, "arg": self._ast})

    def _period_op(self, kind: ExprKind, periods: int) -> "Expr":
        return Expr({"kind": kind, "arg": self._ast, "periods": int(periods)})

    def _cum(self, op: CumOp) -> "Expr":
        return Expr({"kind": ExprKind.CUM, "arg": self._ast, "op": op})

    def _rolling(self, op: RollOp, window: int) -> "Expr":
        return Expr({"kind": ExprKind.ROLLING, "arg": self._ast, "window": int(window), "op": op})

    def _ewm(self, op: EwmOp, *, span: float | None, alpha: float | None) -> "Expr":
        node: dict[str, Any] = {"kind": ExprKind.EWM, "arg": self._ast, "op": op}
        if alpha is not None:
            node["alpha"] = float(alpha)
        elif span is not None:
            node["span"] = float(span)
        else:
            raise ValueError(f"ewm_{op} requires span=... or alpha=...")
        return Expr(node)

    def _agg(self, op: AggOp) -> AggExpr:
        return AggExpr(self._req_col(op), op)

    # Arithmetic
    def __add__(self, other: Any) -> "Expr": return self._bin(BinOp.ADD, other)
    def __radd__(self, other: Any) -> "Expr": return self._rbin(BinOp.ADD, other)
    def __sub__(self, other: Any) -> "Expr": return self._bin(BinOp.SUB, other)
    def __rsub__(self, other: Any) -> "Expr": return self._rbin(BinOp.SUB, other)
    def __mul__(self, other: Any) -> "Expr": return self._bin(BinOp.MUL, other)
    def __rmul__(self, other: Any) -> "Expr": return self._rbin(BinOp.MUL, other)
    def __truediv__(self, other: Any) -> "Expr": return self._bin(BinOp.DIV, other)
    def __rtruediv__(self, other: Any) -> "Expr": return self._rbin(BinOp.DIV, other)
    def __pow__(self, other: Any) -> "Expr": return self._bin(BinOp.POW, other)
    def __neg__(self) -> "Expr": return self._un(UnaryOp.NEG)

    # Comparisons & Boolean Logic
    def __eq__(self, other: Any) -> "Expr": return self._bin(BinOp.EQ, other)  # type: ignore[override]
    def __ne__(self, other: Any) -> "Expr": return self._bin(BinOp.NE, other)  # type: ignore[override]
    def __gt__(self, other: Any) -> "Expr": return self._bin(BinOp.GT, other)
    def __ge__(self, other: Any) -> "Expr": return self._bin(BinOp.GE, other)
    def __lt__(self, other: Any) -> "Expr": return self._bin(BinOp.LT, other)
    def __le__(self, other: Any) -> "Expr": return self._bin(BinOp.LE, other)
    def __and__(self, other: Any) -> "Expr": return self._bin(BinOp.AND, other)
    def __or__(self, other: Any) -> "Expr": return self._bin(BinOp.OR, other)
    def __invert__(self) -> "Expr": return self._un(UnaryOp.NOT)
    def contains(self, sub: str) -> "Expr": return self._bin(BinOp.CONTAINS, sub)
    def is_null(self) -> "Expr": return self._un(UnaryOp.IS_NULL)
    def not_null(self) -> "Expr": return self._un(UnaryOp.NOT_NULL)

    # Math
    def abs(self) -> "Expr": return self._un(UnaryOp.ABS)
    def sqrt(self) -> "Expr": return self._un(UnaryOp.SQRT)
    def log(self) -> "Expr": return self._un(UnaryOp.LOG)
    def log1p(self) -> "Expr": return self._un(UnaryOp.LOG1P)
    def exp(self) -> "Expr": return self._un(UnaryOp.EXP)
    def sin(self) -> "Expr": return self._un(UnaryOp.SIN)
    def cos(self) -> "Expr": return self._un(UnaryOp.COS)

    def clip(self, lo: float, hi: float) -> "Expr":
        return Expr({"kind": ExprKind.CLIP, "arg": self._ast, "lo": float(lo), "hi": float(hi)})

    # Composable Quant & Time-Series Windows
    def shift(self, offset: int = 1) -> "Expr":
        return Expr({"kind": ExprKind.SHIFT, "arg": self._ast, "offset": int(offset)})

    def lag(self, periods: int = 1) -> "Expr": return self.shift(int(periods))
    def lead(self, periods: int = 1) -> "Expr": return self.shift(-int(periods))
    def diff(self, periods: int = 1) -> "Expr": return self._period_op(ExprKind.DIFF, periods)
    def pct_change(self, periods: int = 1) -> "Expr": return self._period_op(ExprKind.PCT_CHANGE, periods)
    def log_return(self, periods: int = 1) -> "Expr": return self._period_op(ExprKind.LOG_RETURN, periods)

    def cumsum(self) -> "Expr": return self._cum(CumOp.SUM)
    def cumprod(self) -> "Expr": return self._cum(CumOp.PROD)
    def cummax(self) -> "Expr": return self._cum(CumOp.MAX)
    def cummin(self) -> "Expr": return self._cum(CumOp.MIN)
    def drawdown(self) -> "Expr": return self._cum(CumOp.DRAWDOWN)

    def rolling_mean(self, window: int) -> "Expr": return self._rolling(RollOp.MEAN, window)
    def rolling_sum(self, window: int) -> "Expr": return self._rolling(RollOp.SUM, window)
    def rolling_std(self, window: int) -> "Expr": return self._rolling(RollOp.STD, window)
    def rolling_min(self, window: int) -> "Expr": return self._rolling(RollOp.MIN, window)
    def rolling_max(self, window: int) -> "Expr": return self._rolling(RollOp.MAX, window)
    def rolling_zscore(self, window: int) -> "Expr": return self._rolling(RollOp.ZSCORE, window)

    def ewm_mean(self, *, span: float | None = None, alpha: float | None = None) -> "Expr":
        return self._ewm(EwmOp.MEAN, span=span, alpha=alpha)

    def ewm_vol(self, *, span: float | None = None, alpha: float | None = None) -> "Expr":
        return self._ewm(EwmOp.VOL, span=span, alpha=alpha)

    def zscore(self) -> "Expr": return Expr({"kind": ExprKind.ZSCORE, "arg": self._ast})

    def rank(self, *, pct: bool = False) -> "Expr":
        return Expr({"kind": ExprKind.RANK, "arg": self._ast, "pct": bool(pct)})

    def over(
        self,
        partition_by: str | Expr | list[str | Expr],
        *,
        order_by: str | Expr | list[str | Expr | tuple[str, bool]] | None = None,
    ) -> "Expr":
        """Partitioned window evaluation (`OVER (PARTITION BY ... ORDER BY ...)`)."""
        p_raw = [partition_by] if isinstance(partition_by, (str, Expr)) else list(partition_by)
        parts = [resolve_col_name(p, ExprKind.OVER) for p in p_raw]
        node: dict[str, Any] = {"kind": ExprKind.OVER, "expr": self._ast, "partition_by": parts}
        if order_by is not None:
            o_raw = [order_by] if isinstance(order_by, (str, Expr)) else list(order_by)
            ords: list[Any] = []
            for item in o_raw:
                if isinstance(item, tuple):
                    ords.append({"col": str(item[0]), "desc": bool(item[1])})
                else:
                    ords.append(resolve_col_name(item, "over.order_by"))
            node["order_by"] = ords
        return Expr(node)

    # Aggregations
    def count(self) -> AggExpr: return self._agg(AggOp.COUNT)
    def sum(self) -> AggExpr: return self._agg(AggOp.SUM)
    def mean(self) -> AggExpr: return self._agg(AggOp.MEAN)
    def min(self) -> AggExpr: return self._agg(AggOp.MIN)
    def max(self) -> AggExpr: return self._agg(AggOp.MAX)
    def std(self) -> AggExpr: return self._agg(AggOp.STD)
    def var(self) -> AggExpr: return self._agg(AggOp.VAR)
    def median(self) -> AggExpr: return self._agg(AggOp.MEDIAN)
    def p95(self) -> AggExpr: return self._agg(AggOp.P95)
    def p99(self) -> AggExpr: return self._agg(AggOp.P99)
    def first(self) -> AggExpr: return self._agg(AggOp.FIRST)
    def last(self) -> AggExpr: return self._agg(AggOp.LAST)
    def skew(self) -> AggExpr: return self._agg(AggOp.SKEW)
    def kurtosis(self) -> AggExpr: return self._agg(AggOp.KURTOSIS)
    def sharpe(self) -> AggExpr: return self._agg(AggOp.SHARPE)
    def max_drawdown(self) -> AggExpr: return self._agg(AggOp.MAX_DRAWDOWN)


def col(name: str) -> Expr:
    return Expr({"kind": ExprKind.COL, "name": name}, col_name=name)


def lit(value: Any) -> Expr:
    return Expr({"kind": ExprKind.LIT, "value": value})


def where(cond: Expr, then_val: Any, else_val: Any) -> Expr:
    return Expr({
        "kind": ExprKind.WHERE,
        "cond": cond.to_ast(),
        "then": _to_ast(then_val),
        "else": _to_ast(else_val),
    })
