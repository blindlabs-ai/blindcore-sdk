"""Unified BlindCore Client (`connect()`)."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .consts import (
    BEARER_PREFIX,
    DEFAULT_HEALTH_TIMEOUT_S,
    DEFAULT_TIMEOUT_S,
    HEADER_ACCEPT,
    HEADER_AUTHORIZATION,
    HEADER_CONTENT_TYPE,
    HTTP_OK,
    HTTP_SERVICE_UNAVAILABLE,
    MAX_HEALTH_BODY_BYTES,
    MIME_JSON,
    ROUTE_HEALTH,
)
from .enums import HealthStatus, HttpMethod
from .frame import Table
from .media import AudioNamespace, ImageNamespace
from .profiles import ProfileManager, profiles
from .vault import KeysNamespace, VaultNamespace, VmNamespace
from .vec import VecNamespace


class BlindCoreError(RuntimeError):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.message = message


def _extract_http_error_message(exc: urllib.error.HTTPError) -> str:
    err_txt = exc.read().decode("utf-8", errors="replace")
    try:
        err_obj = json.loads(err_txt)
        return str(err_obj.get("error") or err_obj.get("detail") or err_txt)
    except (json.JSONDecodeError, ValueError, TypeError):
        return err_txt


class BlindCoreClient:
    def __init__(
        self,
        url: str,
        api_key: str,
        *,
        partition_id: str = "",
        timeout_s: float = DEFAULT_TIMEOUT_S,
    ) -> None:
        self.url = url.rstrip("/")
        self.api_key = api_key
        self.partition_id = partition_id
        self.timeout_s = timeout_s
        self.audio = AudioNamespace(self)
        self.images = ImageNamespace(self)
        self.vms = VmNamespace(self)
        self.keys = KeysNamespace(self)
        self.vault = VaultNamespace(self)
        self.vec = VecNamespace(self)

    def with_partition(self, partition_id: str, api_key: str | None = None) -> "BlindCoreClient":
        return BlindCoreClient(
            self.url,
            api_key if api_key is not None else self.api_key,
            partition_id=partition_id,
            timeout_s=self.timeout_s,
        )

    def table(self, name: str, partition_id: str | None = None) -> Table:
        return Table(self, name, partition_id=partition_id)

    def from_polars(self, name: str, df: Any, *, partition_id: str | None = None) -> Table:
        """Ingest a Polars DataFrame/LazyFrame directly into BlindCore and return a lazy `Table`."""
        tbl = self.table(name, partition_id=partition_id)
        tbl.insert(df)
        return tbl

    def from_pandas(self, name: str, df: Any, *, partition_id: str | None = None) -> Table:
        """Ingest a Pandas DataFrame directly into BlindCore and return a lazy `Table`."""
        tbl = self.table(name, partition_id=partition_id)
        tbl.insert(df)
        return tbl

    def from_arrow(self, name: str, arrow_table: Any, *, partition_id: str | None = None) -> Table:
        """Ingest a PyArrow Table directly into BlindCore and return a lazy `Table`."""
        tbl = self.table(name, partition_id=partition_id)
        tbl.insert(arrow_table)
        return tbl

    def _build_url(self, path: str, params: dict[str, str] | None = None) -> str:
        base = urllib.parse.urlsplit(self.url)
        rel = urllib.parse.urlsplit(path)
        joined_path = base.path.rstrip("/") + "/" + rel.path.lstrip("/")
        query = urllib.parse.urlencode(params) if params is not None else rel.query
        return urllib.parse.urlunsplit((base.scheme, base.netloc, joined_path, query, ""))

    def health(self, *, timeout_s: float = DEFAULT_HEALTH_TIMEOUT_S) -> dict[str, Any]:
        """Probe unauthenticated GET /health with bounded timeout and body cap."""
        req = urllib.request.Request(
            self._build_url(ROUTE_HEALTH),
            headers={HEADER_ACCEPT: MIME_JSON},
            method=HttpMethod.GET,
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                text = resp.read().decode("utf-8")
                if resp.status != HTTP_OK:
                    raise BlindCoreError(resp.status, text)
                if len(text.encode("utf-8")) >= MAX_HEALTH_BODY_BYTES:
                    raise BlindCoreError(
                        HTTP_SERVICE_UNAVAILABLE,
                        f"unexpected /health payload size ({len(text)}B)",
                    )
                data = json.loads(text) if text.strip() else {}
                if data.get("status") != HealthStatus.OK:
                    raise BlindCoreError(HTTP_SERVICE_UNAVAILABLE, f"unexpected /health payload: {text}")
                return data
        except urllib.error.HTTPError as exc:
            raise BlindCoreError(exc.code, exc.read().decode("utf-8", errors="replace")) from exc

    def _request(
        self,
        method: str,
        path: str,
        body_obj: dict[str, Any] | None = None,
        *,
        params: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        full_url = self._build_url(path, params=params)
        raw = json.dumps(body_obj, allow_nan=False).encode("utf-8") if body_obj is not None else None
        headers = {
            HEADER_AUTHORIZATION: f"{BEARER_PREFIX}{self.api_key}",
            HEADER_ACCEPT: MIME_JSON,
        }
        if raw is not None:
            headers[HEADER_CONTENT_TYPE] = MIME_JSON
        req = urllib.request.Request(full_url, data=raw, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                text = resp.read().decode("utf-8")
                return json.loads(text) if text.strip() else {}
        except urllib.error.HTTPError as exc:
            raise BlindCoreError(exc.code, _extract_http_error_message(exc)) from exc


def connect(
    *,
    profile: str | None = None,
    project_dir: str | Path = ".",
    url: str | None = None,
    api_key: str | None = None,
    partition_id: str | None = None,
    profile_manager: ProfileManager | None = None,
) -> BlindCoreClient:
    """Connect automatically using Global -> Per-Project -> Local -> Env profile hierarchy."""
    mgr = profile_manager or profiles
    cfg = mgr.resolve(
        profile=profile,
        project_dir=project_dir,
        url=url,
        api_key=api_key,
        partition_id=partition_id,
    )
    return BlindCoreClient(cfg["url"], cfg["api_key"], partition_id=cfg["partition_id"])
