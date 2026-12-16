"""BlindCore SDK: Optimizing Columnar Quant/Multimodal DataFrame Engine, Audio/Image DSP,
Hierarchical Enterprise Profiles, and Infisical-Class Secrets Vault + MicroVM Piloting."""

from __future__ import annotations

from . import blind_e2ee, consts, enums, zrans
from .blind_e2ee import (
    derive_bjnb_containment_token_hex,
    derive_bjnb_path_token_hex,
    generate_ecdh_keypair,
    parse_public_jwk,
    seal_blind_request,
    unseal_blind_response,
)
from .client import BlindCoreClient, BlindCoreError, connect
from .frame import AggExpr, Expr, FrameResult, GroupedTable, Table, col, lit, parse_duration_ns, where
from .media import AudioNamespace, ImageNamespace
from .profiles import ProfileManager, profiles
from .vault import KeysNamespace, VaultNamespace, VmNamespace
from .vec import VecNamespace, quantize_f32_to_i16_q12
from .zrans import (
    ZransError,
    ZransUnavailableError,
    compress as compress_zrans,
    compress_agql,
    decompress as decompress_zrans,
    decompress_agql,
    is_available as zrans_available,
    open_zre1,
    seal_agql_envelope,
    seal_zre1,
    unseal_agql_envelope,
)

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
    "VecNamespace",
    "VmNamespace",
    "ZransError",
    "ZransUnavailableError",
    "blind_e2ee",
    "check_ast_module",
    "check_ast_path",
    "col",
    "compress_agql",
    "compress_zrans",
    "connect",
    "consts",
    "decompress_agql",
    "decompress_zrans",
    "derive_bjnb_containment_token_hex",
    "derive_bjnb_path_token_hex",
    "enums",
    "generate_ecdh_keypair",
    "lit",
    "main",
    "open_zre1",
    "parse_duration_ns",
    "parse_public_jwk",
    "profiles",
    "quantize_f32_to_i16_q12",
    "seal_agql_envelope",
    "seal_blind_request",
    "seal_zre1",
    "unseal_agql_envelope",
    "unseal_blind_response",
    "where",
    "zrans",
    "zrans_available",
]


def __getattr__(name: str):
    if name in ("Finding", "check_ast_module", "check_ast_path", "main"):
        from . import zero_check_py
        return getattr(zero_check_py, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
