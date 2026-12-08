"""Hierarchical enterprise profile resolution: Global -> Per-Project -> Local -> Env."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .consts import (
    API_KEY_MASK_ELLIPSIS,
    API_KEY_MASK_SHORT,
    API_KEY_PREVIEW_LEN,
    DEFAULT_ENV,
    DEFAULT_ORG_ID,
    DEFAULT_PROFILE_NAME,
    DEFAULT_SERVER_URL,
    GLOBAL_PROFILE_PATH,
    JSON_INDENT,
    LOCAL_PROFILE_FILE,
    PRIVATE_FILE_MODE,
    PROFILE_ENV_MAP,
    PROFILE_LAYER_FIELDS,
    PROJECT_PROFILE_FILE,
)


def mask_api_key(api_key: str) -> str:
    if len(api_key) > API_KEY_PREVIEW_LEN:
        return api_key[:API_KEY_PREVIEW_LEN] + API_KEY_MASK_ELLIPSIS
    return API_KEY_MASK_SHORT if api_key else ""


def _read_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _write_json(path: Path, data: dict[str, Any], private: bool = False) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=JSON_INDENT, sort_keys=True) + "\n", encoding="utf-8")
    if private:
        try:
            os.chmod(path, PRIVATE_FILE_MODE)
        except OSError:
            pass
    return path


def _find_upward(start: Path, filename: str) -> Path | None:
    cur = start.resolve()
    while True:
        cand = cur / filename
        if cand.is_file():
            return cand
        if cur.parent == cur:
            return None
        cur = cur.parent


class ProfileManager:
    """Enterprise profile resolution across Global, Per-Project, Local override, and Env."""

    def __init__(self, global_path: Path | None = None) -> None:
        self.global_path = global_path or GLOBAL_PROFILE_PATH

    def set_global(
        self,
        name: str = DEFAULT_PROFILE_NAME,
        *,
        url: str,
        api_key: str,
        org: str = DEFAULT_ORG_ID,
        project: str = "",
        partition_id: str = "",
        make_active: bool = True,
    ) -> dict[str, Any]:
        store = _read_json(self.global_path)
        profs = store.get("profiles") if isinstance(store.get("profiles"), dict) else {}
        entry = {
            "url": url.rstrip("/"),
            "api_key": api_key,
            "org": org,
            "project": project,
            "partition_id": partition_id,
        }
        profs[name] = entry
        store["profiles"] = profs
        if make_active or not store.get("active"):
            store["active"] = name
        _write_json(self.global_path, store, private=True)
        return entry

    def use_global(self, name: str) -> dict[str, Any]:
        store = _read_json(self.global_path)
        profs = store.get("profiles") if isinstance(store.get("profiles"), dict) else {}
        if name not in profs:
            raise KeyError(f"global profile '{name}' not found")
        store["active"] = name
        _write_json(self.global_path, store, private=True)
        return profs[name]

    def list_global(self) -> dict[str, Any]:
        store = _read_json(self.global_path)
        profs = store.get("profiles") if isinstance(store.get("profiles"), dict) else {}
        masked = {}
        for k, v in profs.items():
            if isinstance(v, dict):
                ak = str(v.get("api_key", ""))
                masked[k] = {
                    "url": v.get("url", ""),
                    "org": v.get("org", DEFAULT_ORG_ID),
                    "project": v.get("project", ""),
                    "partition_id": v.get("partition_id", ""),
                    "api_key_prefix": mask_api_key(ak),
                }
        return {"active": store.get("active", DEFAULT_PROFILE_NAME), "profiles": masked}

    def init_project(
        self,
        project: str,
        *,
        org: str = DEFAULT_ORG_ID,
        env: str = DEFAULT_ENV,
        partition_id: str = "",
        url: str = "",
        profile: str = "",
        directory: str | Path = ".",
    ) -> Path:
        cfg = {
            "org": org,
            "project": project,
            "env": env,
            "partition_id": partition_id,
            "url": url.rstrip("/") if url else "",
            "profile": profile,
        }
        return _write_json(Path(directory) / PROJECT_PROFILE_FILE, cfg, private=False)

    def set_local(
        self,
        *,
        api_key: str = "",
        partition_id: str = "",
        url: str = "",
        directory: str | Path = ".",
    ) -> Path:
        path = Path(directory) / LOCAL_PROFILE_FILE
        cfg = _read_json(path)
        if api_key:
            cfg["api_key"] = api_key
        if partition_id:
            cfg["partition_id"] = partition_id
        if url:
            cfg["url"] = url.rstrip("/")
        return _write_json(path, cfg, private=True)

    def resolve(
        self,
        *,
        profile: str | None = None,
        project_dir: str | Path = ".",
        url: str | None = None,
        api_key: str | None = None,
        partition_id: str | None = None,
    ) -> dict[str, str]:
        g_store = _read_json(self.global_path)
        g_profs = g_store.get("profiles") if isinstance(g_store.get("profiles"), dict) else {}

        proj_file = _find_upward(Path(project_dir), PROJECT_PROFILE_FILE)
        proj_cfg = _read_json(proj_file) if proj_file else {}
        local_file = _find_upward(Path(project_dir), LOCAL_PROFILE_FILE)
        local_cfg = _read_json(local_file) if local_file else {}

        chosen = profile or proj_cfg.get("profile") or g_store.get("active") or DEFAULT_PROFILE_NAME
        g_cfg = g_profs.get(chosen, {}) if isinstance(g_profs.get(chosen), dict) else {}

        merged: dict[str, str] = {
            "profile": str(chosen),
            "url": "",
            "api_key": "",
            "org": DEFAULT_ORG_ID,
            "project": "",
            "partition_id": "",
        }
        for layer in (g_cfg, proj_cfg, local_cfg):
            for k in PROFILE_LAYER_FIELDS:
                val = layer.get(k)
                if isinstance(val, str) and val.strip():
                    merged[k] = val.strip()

        for env_k, field in PROFILE_ENV_MAP:
            ev = os.environ.get(env_k, "").strip()
            if ev:
                merged[field] = ev

        if url:
            merged["url"] = url.rstrip("/")
        if api_key:
            merged["api_key"] = api_key
        if partition_id is not None:
            merged["partition_id"] = partition_id

        merged["url"] = (merged["url"] or DEFAULT_SERVER_URL).rstrip("/")
        return merged


profiles = ProfileManager()
