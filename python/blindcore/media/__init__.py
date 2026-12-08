"""Native Audio & Image Numerical Analysis SDK sub-package."""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any

from ..enums import HttpMethod
from ..frame import Table


def read_bytes_or_path(src: bytes | bytearray | str | Path) -> bytes:
    if isinstance(src, (bytes, bytearray)):
        return bytes(src)
    return Path(src).read_bytes()


def encode_b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def attach_partition(payload: dict[str, Any], client: Any, partition_id: str | None) -> None:
    pid = partition_id if partition_id is not None else client.partition_id
    if pid:
        payload["partition_id"] = pid


class _BaseMediaNamespace:
    def __init__(self, client: Any) -> None:
        self._client = client

    def __call__(self, table_name: str, partition_id: str | None = None) -> Table:
        return self._client.table(table_name, partition_id=partition_id)

    def _post_blob(
        self,
        route: str,
        blob_key: str,
        src: bytes | bytearray | str | Path,
        *,
        store_table: str = "",
        tag: str = "",
        partition_id: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {blob_key: encode_b64(read_bytes_or_path(src))}
        if store_table:
            payload["store_table"] = store_table
        if tag:
            payload["tag"] = tag
        attach_partition(payload, self._client, partition_id)
        return self._client._request(HttpMethod.POST, route, payload)


from .audio import AudioNamespace  # noqa: E402
from .image import ImageNamespace  # noqa: E402

__all__ = [
    "AudioNamespace",
    "ImageNamespace",
    "attach_partition",
    "encode_b64",
    "read_bytes_or_path",
]
