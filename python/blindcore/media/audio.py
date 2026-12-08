"""Audio numerical analysis namespace (WAV files, bytes, or sample arrays)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..consts import (
    DEFAULT_AUDIO_CHANNELS,
    DEFAULT_AUDIO_TAG,
    DEFAULT_SAMPLE_RATE,
    ROUTE_AUDIO_ANALYZE,
)
from ..enums import HttpMethod
from . import _BaseMediaNamespace, attach_partition


class AudioNamespace(_BaseMediaNamespace):
    def analyze(self, wav_or_path: bytes | bytearray | str | Path) -> dict[str, Any]:
        return self._post_blob(ROUTE_AUDIO_ANALYZE, "wav_b64", wav_or_path)

    def analyze_samples(
        self,
        samples: Any,
        *,
        sample_rate: int = DEFAULT_SAMPLE_RATE,
        channels: int = DEFAULT_AUDIO_CHANNELS,
        store_table: str = "",
        tag: str = DEFAULT_AUDIO_TAG,
        partition_id: str | None = None,
    ) -> dict[str, Any]:
        if hasattr(samples, "reshape") and hasattr(samples, "tolist"):
            flat = samples.reshape(-1).tolist()
        else:
            flat = list(samples)
        payload: dict[str, Any] = {
            "samples": [float(x) for x in flat],
            "sample_rate": int(sample_rate),
            "channels": int(channels),
            "tag": tag,
        }
        if store_table:
            payload["store_table"] = store_table
        attach_partition(payload, self._client, partition_id)
        return self._client._request(HttpMethod.POST, ROUTE_AUDIO_ANALYZE, payload)

    def ingest(
        self,
        table_name: str,
        wav_or_path: bytes | bytearray | str | Path,
        *,
        tag: str = DEFAULT_AUDIO_TAG,
        partition_id: str | None = None,
    ) -> dict[str, Any]:
        return self._post_blob(
            ROUTE_AUDIO_ANALYZE,
            "wav_b64",
            wav_or_path,
            store_table=table_name,
            tag=tag,
            partition_id=partition_id,
        )
