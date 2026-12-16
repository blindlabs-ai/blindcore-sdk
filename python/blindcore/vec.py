"""Pure-integer i16 Q12 FVEC0001 vector index namespace for BlindCoreClient."""

from __future__ import annotations

import math
import re
from typing import TYPE_CHECKING, Any, Sequence

from .consts import ROUTE_VEC_BUILD, ROUTE_VEC_SEARCH, ROUTE_VEC_STATUS
from .enums import HttpMethod

if TYPE_CHECKING:
    from .client import BlindCoreClient

_VALID_COLLECTION_RE = re.compile(r"\A[A-Za-z0-9._-]{1,64}\Z")
MIN_VEC_DIM = 16
MAX_VEC_DIM = 4096
Q12_SCALE = 4096.0


def _validate_collection(collection: str) -> str:
    if not isinstance(collection, str) or not _VALID_COLLECTION_RE.fullmatch(collection.strip()):
        raise ValueError("collection must be 1..64 ASCII chars in [A-Za-z0-9._-]")
    name = collection.strip()
    if name in (".", ".."):
        raise ValueError("collection name must not be '.' or '..'")
    return name


def _validate_i16_vec(vec: Sequence[int], label: str) -> list[int]:
    if isinstance(vec, (str, bytes, bytearray)) or not isinstance(vec, Sequence):
        raise TypeError(f"{label} must be a sequence of int16 coordinates")
    n = len(vec)
    if n < MIN_VEC_DIM or n > MAX_VEC_DIM or (n % 4) != 0:
        raise ValueError(f"{label} dim={n} must be a multiple of 4 in [{MIN_VEC_DIM}, {MAX_VEC_DIM}]")
    out: list[int] = []
    for i, x in enumerate(vec):
        if isinstance(x, bool) or not isinstance(x, int):
            raise ValueError(f"{label}[{i}] must be a pure integer i16 (floats rejected)")
        if x < -32768 or x > 32767:
            raise ValueError(f"{label}[{i}]={x} out of signed i16 range [-32768, 32767]")
        out.append(int(x))
    return out


def quantize_f32_to_i16_q12(vec: Sequence[float]) -> list[int]:
    """L2-normalize a float vector and quantize it to pure-integer i16 Q12 coordinates."""
    if isinstance(vec, (str, bytes, bytearray)) or not isinstance(vec, Sequence) or not vec:
        raise ValueError("vec must be a non-empty sequence of finite floats")
    vals = [float(x) for x in vec]
    for i, x in enumerate(vals):
        if not math.isfinite(x):
            raise ValueError(f"vec[{i}] must be finite")
    norm = math.sqrt(sum(x * x for x in vals))
    if norm <= 0.0:
        return [0] * len(vals)
    scale = Q12_SCALE / norm
    out: list[int] = []
    for x in vals:
        q = int(round(x * scale))
        if q < -32767:
            q = -32767
        elif q > 32767:
            q = 32767
        out.append(q)
    return out


class VecNamespace:
    """Pure-integer FVEC0001 vector index API (/api/v1/vec/{status,build,search})."""

    def __init__(self, client: "BlindCoreClient") -> None:
        self._client = client

    def status(self) -> dict[str, Any]:
        """Return loaded FVEC0001 collections and memory stats (GET /api/v1/vec/status)."""
        return self._client._request(HttpMethod.GET, ROUTE_VEC_STATUS)

    def build(
        self,
        collection: str,
        vectors: Sequence[Sequence[int]],
        *,
        k0: int = 64,
        payload_bytes: int = 34,
    ) -> dict[str, Any]:
        """Train, build, and persist a pure-integer i16 FVEC0001 collection (POST /api/v1/vec/build)."""
        name = _validate_collection(collection)
        if isinstance(vectors, (str, bytes, bytearray)) or not isinstance(vectors, Sequence) or not vectors:
            raise ValueError("vectors must be a non-empty sequence of i16 vectors")
        norm_vecs = [_validate_i16_vec(v, f"vectors[{idx}]") for idx, v in enumerate(vectors)]
        dim = len(norm_vecs[0])
        for idx, v in enumerate(norm_vecs):
            if len(v) != dim:
                raise ValueError(f"ragged vector dim at index {idx}: {len(v)} != {dim}")
        return self._client._request(
            HttpMethod.POST,
            ROUTE_VEC_BUILD,
            {
                "collection": name,
                "vectors": norm_vecs,
                "k0": max(1, int(k0)),
                "payload_bytes": max(8, int(payload_bytes)),
            },
        )

    def search(
        self,
        collection: str,
        query: Sequence[int],
        *,
        top_k: int = 10,
        nprobe: int = 24,
    ) -> dict[str, Any]:
        """Execute a pure-integer i16 vector search (POST /api/v1/vec/search)."""
        name = _validate_collection(collection)
        q_vec = _validate_i16_vec(query, "query")
        k = int(top_k)
        if k < 1 or k > 256:
            raise ValueError("top_k must be in [1, 256]")
        return self._client._request(
            HttpMethod.POST,
            ROUTE_VEC_SEARCH,
            {
                "collection": name,
                "query": q_vec,
                "top_k": k,
                "nprobe": max(1, int(nprobe)),
            },
        )
