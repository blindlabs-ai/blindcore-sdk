"""Infisical-class encrypted Secrets Vault, MicroVM Partitioning & Scoped API Key Piloting."""

from __future__ import annotations

import os
from typing import Any

from ..consts import (
    DEFAULT_AUDIT_LIMIT,
    DEFAULT_ENV,
    DEFAULT_FORK_ENV,
    DEFAULT_FORK_LABEL,
    DEFAULT_KEY_LABEL,
    DEFAULT_KEY_SCOPE,
    DEFAULT_ORG_ID,
    DEFAULT_VM_LABEL,
    DEFAULT_VM_MAX_DISK_MB,
    DEFAULT_VM_MAX_MEM_MB,
    DEFAULT_VM_MAX_QPS,
    ROUTE_VAULT_AUDIT,
    ROUTE_VAULT_KEYS,
    ROUTE_VAULT_KEYS_REVOKE,
    ROUTE_VAULT_KEYS_ROTATE,
    ROUTE_VAULT_PARTITIONS,
    ROUTE_VAULT_SECRETS,
    VAULT_BUNDLE_FLAG,
)
from ..enums import HttpMethod


def _fetch_list(
    client: Any,
    route: str,
    key: str,
    params: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    return list(client._request(HttpMethod.GET, route, params=params).get(key, []))


class VmNamespace:
    def __init__(self, client: Any) -> None:
        self._client = client

    def list(self) -> list[dict[str, Any]]:
        return _fetch_list(self._client, ROUTE_VAULT_PARTITIONS, "partitions")

    def create(
        self,
        project_id: str,
        *,
        org_id: str = DEFAULT_ORG_ID,
        env: str = DEFAULT_ENV,
        label: str = DEFAULT_VM_LABEL,
        max_mem_mb: int = DEFAULT_VM_MAX_MEM_MB,
        max_disk_mb: int = DEFAULT_VM_MAX_DISK_MB,
        max_qps: int = DEFAULT_VM_MAX_QPS,
    ) -> dict[str, Any]:
        return self._client._request(
            HttpMethod.POST,
            ROUTE_VAULT_PARTITIONS,
            {
                "org_id": org_id,
                "project_id": project_id,
                "env": env,
                "label": label,
                "max_mem_mb": max_mem_mb,
                "max_disk_mb": max_disk_mb,
                "max_qps": max_qps,
            },
        )["partition"]

    def fork(
        self,
        source_partition_id: str,
        *,
        env: str = DEFAULT_FORK_ENV,
        label: str = DEFAULT_FORK_LABEL,
        copy_secrets: bool = True,
    ) -> dict[str, Any]:
        return self._client._request(
            HttpMethod.POST,
            ROUTE_VAULT_PARTITIONS,
            {
                "fork_from": source_partition_id,
                "env": env,
                "label": label,
                "copy_secrets": bool(copy_secrets),
            },
        )["partition"]


class KeysNamespace:
    def __init__(self, client: Any) -> None:
        self._client = client

    def list(self) -> list[dict[str, Any]]:
        return _fetch_list(self._client, ROUTE_VAULT_KEYS, "keys")

    def mint(
        self,
        *,
        caps: list[str] | str,
        partition_id: str = "",
        scope: str = DEFAULT_KEY_SCOPE,
        org_id: str = "",
        project_id: str = "",
        label: str = DEFAULT_KEY_LABEL,
        ttl_secs: int | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"caps": caps, "label": label, "scope": scope}
        if partition_id:
            payload["partition_id"] = partition_id
        if org_id:
            payload["org_id"] = org_id
        if project_id:
            payload["project_id"] = project_id
        if ttl_secs is not None:
            payload["ttl_secs"] = int(ttl_secs)
        return self._client._request(HttpMethod.POST, ROUTE_VAULT_KEYS, payload)

    def rotate(self, key_id: str) -> dict[str, Any]:
        return self._client._request(HttpMethod.POST, ROUTE_VAULT_KEYS_ROTATE, {"key_id": key_id})

    def revoke(self, key_id: str, *, cascade: bool = True) -> dict[str, Any]:
        return self._client._request(
            HttpMethod.POST,
            ROUTE_VAULT_KEYS_REVOKE,
            {"key_id": key_id, "cascade": bool(cascade)},
        )


class VaultNamespace:
    def __init__(self, client: Any) -> None:
        self._client = client

    def _pid(self, partition_id: str | None) -> str:
        pid = partition_id if partition_id is not None else self._client.partition_id
        if not pid:
            raise ValueError("partition_id is required (pass explicitly or configure in profile)")
        return pid

    def set(self, name: str, value: str, *, partition_id: str | None = None) -> dict[str, Any]:
        return self._client._request(
            HttpMethod.POST,
            ROUTE_VAULT_SECRETS,
            {"partition_id": self._pid(partition_id), "name": name, "value": value},
        )["secret"]

    def get(
        self,
        name: str,
        *,
        partition_id: str | None = None,
        version: int | None = None,
    ) -> str:
        qs = {"partition_id": self._pid(partition_id), "name": name}
        if version is not None:
            qs["version"] = str(int(version))
        res = self._client._request(HttpMethod.GET, ROUTE_VAULT_SECRETS, params=qs)
        return str(res["value"])

    def list(self, *, partition_id: str | None = None) -> list[dict[str, Any]]:
        return _fetch_list(
            self._client,
            ROUTE_VAULT_SECRETS,
            "secrets",
            {"partition_id": self._pid(partition_id)},
        )

    def inject_env(
        self,
        *,
        partition_id: str | None = None,
        into_os_env: bool = False,
    ) -> dict[str, str]:
        qs = {"partition_id": self._pid(partition_id), "bundle": VAULT_BUNDLE_FLAG}
        res = self._client._request(HttpMethod.GET, ROUTE_VAULT_SECRETS, params=qs)
        env_map = {str(k): str(v) for k, v in dict(res.get("env", {})).items()}
        if into_os_env:
            os.environ.update(env_map)
        return env_map

    def audit(self, limit: int = DEFAULT_AUDIT_LIMIT) -> list[dict[str, Any]]:
        return _fetch_list(
            self._client,
            ROUTE_VAULT_AUDIT,
            "entries",
            {"limit": str(int(limit))},
        )
