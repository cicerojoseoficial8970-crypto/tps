"""Configuracao e armazenamento local do TPS."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

DEFAULT_CONFIG: dict[str, Any] = {
    "nmap": {
        "top_ports": 100,
        "timeout": 240,
        "version_detection": True,
    },
    "llm": {
        "provider": "none",
        "base_url": "http://127.0.0.1:11434",
        "model": "",
        "timeout": 120,
    },
    "web": {
        "timeout": 12,
        "user_agent": "TPS-Security-Audit/0.1 (+defensive; authorized targets only)",
    },
}


def data_dir() -> Path:
    override = os.environ.get("TPS_HOME")
    base = Path(override).expanduser() if override else Path.home() / ".tps"
    return base


def ensure_dirs() -> Path:
    base = data_dir()
    for sub in ("runs", "cache", "scope"):
        (base / sub).mkdir(parents=True, exist_ok=True)
    return base


def _deep_merge(base: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in extra.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_config() -> dict[str, Any]:
    ensure_dirs()
    path = data_dir() / "config.json"
    if not path.exists():
        return json.loads(json.dumps(DEFAULT_CONFIG))
    try:
        user = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return json.loads(json.dumps(DEFAULT_CONFIG))
    return _deep_merge(DEFAULT_CONFIG, user)


def save_config(config: dict[str, Any]) -> Path:
    ensure_dirs()
    path = data_dir() / "config.json"
    path.write_text(json.dumps(config, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
