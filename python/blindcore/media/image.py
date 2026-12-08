"""Image numerical analysis namespace (PNG files, raw bytes, or NumPy RGB arrays)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..consts import (
    DEFAULT_IMAGE_CHANNELS,
    DEFAULT_IMAGE_TAG,
    IMAGE_SHAPE_GRAY_NDIM,
    IMAGE_SHAPE_RGB_NDIM,
    RAW_ARRAY_DTYPE,
    ROUTE_IMAGE_ANALYZE,
    ROUTE_IMAGE_COMPARE,
)
from ..enums import HttpMethod
from . import _BaseMediaNamespace, attach_partition, encode_b64, read_bytes_or_path


class ImageNamespace(_BaseMediaNamespace):
    def analyze(self, png_or_path: bytes | bytearray | str | Path) -> dict[str, Any]:
        return self._post_blob(ROUTE_IMAGE_ANALYZE, "png_b64", png_or_path)

    def analyze_raw(
        self,
        raw_or_ndarray: Any,
        width: int | None = None,
        height: int | None = None,
        channels: int | None = None,
        *,
        store_table: str = "",
        tag: str = DEFAULT_IMAGE_TAG,
        partition_id: str | None = None,
    ) -> dict[str, Any]:
        if hasattr(raw_or_ndarray, "shape") and hasattr(raw_or_ndarray, "tobytes"):
            shp = raw_or_ndarray.shape
            if len(shp) == IMAGE_SHAPE_GRAY_NDIM:
                h, w, ch = int(shp[0]), int(shp[1]), 1
            elif len(shp) == IMAGE_SHAPE_RGB_NDIM:
                h, w, ch = int(shp[0]), int(shp[1]), int(shp[2])
            else:
                raise ValueError(f"expected [H, W] or [H, W, C] array, got shape {shp}")
            raw_bytes = raw_or_ndarray.astype(RAW_ARRAY_DTYPE).tobytes()
        else:
            if width is None or height is None:
                raise ValueError("raw_bytes requires width and height")
            w, h, ch = int(width), int(height), int(channels or DEFAULT_IMAGE_CHANNELS)
            raw_bytes = bytes(raw_or_ndarray)
        payload: dict[str, Any] = {
            "raw_b64": encode_b64(raw_bytes),
            "width": w,
            "height": h,
            "channels": ch,
            "tag": tag,
        }
        if store_table:
            payload["store_table"] = store_table
        attach_partition(payload, self._client, partition_id)
        return self._client._request(HttpMethod.POST, ROUTE_IMAGE_ANALYZE, payload)

    def ingest(
        self,
        table_name: str,
        png_or_path: bytes | bytearray | str | Path,
        *,
        tag: str = DEFAULT_IMAGE_TAG,
        partition_id: str | None = None,
    ) -> dict[str, Any]:
        return self._post_blob(
            ROUTE_IMAGE_ANALYZE,
            "png_b64",
            png_or_path,
            store_table=table_name,
            tag=tag,
            partition_id=partition_id,
        )

    def compare(
        self,
        png_a: bytes | bytearray | str | Path,
        png_b: bytes | bytearray | str | Path,
    ) -> dict[str, Any]:
        return self._client._request(
            HttpMethod.POST,
            ROUTE_IMAGE_COMPARE,
            {
                "png_a_b64": encode_b64(read_bytes_or_path(png_a)),
                "png_b_b64": encode_b64(read_bytes_or_path(png_b)),
            },
        )
