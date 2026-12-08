"""String Enum definitions for BlindCore AST, HTTP wire, media, vault, and CLI."""

from __future__ import annotations

from enum import StrEnum


class ExprKind(StrEnum):
    COL = "col"
    LIT = "lit"
    BINARY = "binary"
    UNARY = "unary"
    CLIP = "clip"
    SHIFT = "shift"
    DIFF = "diff"
    PCT_CHANGE = "pct_change"
    LOG_RETURN = "log_return"
    CUM = "cum"
    ROLLING = "rolling"
    EWM = "ewm"
    ZSCORE = "zscore"
    RANK = "rank"
    OVER = "over"
    WHERE = "where"


class BinOp(StrEnum):
    ADD = "add"
    SUB = "sub"
    MUL = "mul"
    DIV = "div"
    POW = "pow"
    EQ = "eq"
    NE = "ne"
    GT = "gt"
    GE = "ge"
    LT = "lt"
    LE = "le"
    AND = "and"
    OR = "or"
    CONTAINS = "contains"


class UnaryOp(StrEnum):
    NEG = "neg"
    NOT = "not"
    IS_NULL = "is_null"
    NOT_NULL = "not_null"
    ABS = "abs"
    SQRT = "sqrt"
    LOG = "log"
    LOG1P = "log1p"
    EXP = "exp"
    SIN = "sin"
    COS = "cos"


class CumOp(StrEnum):
    SUM = "sum"
    PROD = "prod"
    MAX = "max"
    MIN = "min"
    DRAWDOWN = "drawdown"


class RollOp(StrEnum):
    MEAN = "mean"
    SUM = "sum"
    STD = "std"
    MIN = "min"
    MAX = "max"
    ZSCORE = "zscore"


class EwmOp(StrEnum):
    MEAN = "mean"
    VOL = "vol"


class AggOp(StrEnum):
    COUNT = "count"
    SUM = "sum"
    MEAN = "mean"
    MIN = "min"
    MAX = "max"
    STD = "std"
    VAR = "var"
    MEDIAN = "median"
    P95 = "p95"
    P99 = "p99"
    FIRST = "first"
    LAST = "last"
    SKEW = "skew"
    KURTOSIS = "kurtosis"
    SHARPE = "sharpe"
    MAX_DRAWDOWN = "max_drawdown"


class WireFormat(StrEnum):
    COLUMNS = "columns"
    ROWS = "rows"


class HttpMethod(StrEnum):
    GET = "GET"
    POST = "POST"


class HealthStatus(StrEnum):
    OK = "ok"


class CliGroup(StrEnum):
    PROFILE = "profile"
    VM = "vm"
    KEY = "key"
    SECRET = "secret"
    RUN = "run"


class CliAction(StrEnum):
    SET_GLOBAL = "set-global"
    INIT_PROJECT = "init-project"
    SET_LOCAL = "set-local"
    SHOW = "show"
    LIST = "list"
    CREATE = "create"
    FORK = "fork"
    MINT = "mint"
    REVOKE = "revoke"
    SET = "set"
    GET = "get"
