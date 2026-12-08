"""BlindCore SDK: Optimizing Columnar Quant/Multimodal DataFrame Engine, Audio/Image DSP,
Hierarchical Enterprise Profiles, and Infisical-Class Secrets Vault + MicroVM Piloting."""

from __future__ import annotations

from . import consts, enums
from .client import BlindCoreClient, BlindCoreError, connect
from .frame import AggExpr, Expr, FrameResult, GroupedTable, Table, col, lit, parse_duration_ns, where
from .media import AudioNamespace, ImageNamespace
from .profiles import ProfileManager, profiles
from .vault import KeysNamespace, VaultNamespace, VmNamespace

__all__ = [
    "AggExpr",
    "AudioNamespace",
    "BlindCoreClient",
    "BlindCoreError",
    "Expr",
    "Finding",
    "FrameResult",
    "GroupedTable",
    "ImageNamespace",
    "KeysNamespace",
    "ProfileManager",
    "Table",
    "VaultNamespace",
    "VmNamespace",
    "check_ast_module",
    "check_ast_path",
    "col",
    "connect",
    "consts",
    "enums",
    "lit",
    "main",
    "parse_duration_ns",
    "profiles",
    "where",
]


def __getattr__(name: str):
    if name in ("Finding", "check_ast_module", "check_ast_path", "main"):
        from . import zero_check_py
        return getattr(zero_check_py, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
