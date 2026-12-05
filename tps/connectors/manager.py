"""Catalogo de conectores e geracao de configuracao MCP."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .. import config
from ..util import now_iso

REGISTRY_PATH = Path(__file__).parent / "registry.json"
CLIENTS = ("opencode", "claude", "cursor")
MCP_REGISTRY = "https://registry.modelcontextprotocol.io/"

CATEGORY_LABELS = {
    "mensageria": "Mensageria",
    "social": "Social",
    "email": "E-mail",
    "produtividade": "Produtividade",
    "desenvolvimento": "Desenvolvimento",
    "midia": "Midia",
    "automacao": "Automacao",
    "nuvem": "Nuvem",
    "pagamentos": "Pagamentos",
    "monitoramento": "Monitoramento",
    "busca": "Busca",
    "dados": "Dados",
    "navegador": "Navegador",
    "devops": "DevOps",
    "armazenamento": "Armazenamento",
    "local": "Local",
    "generico": "Generico",
}

REQUIRED = ("id", "name", "category", "description", "official_site", "docs", "api", "auth", "capabilities")


class ConnectorError(RuntimeError):
    """Erro de catalogo ou configuracao de conector."""


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConnectorError(f"nao foi possivel ler {path}: {exc}") from exc


def _validate(items: list[dict[str, Any]]) -> None:
    seen: set[str] = set()
    errors: list[str] = []
    for index, item in enumerate(items):
        label = item.get("id") or f"#{index}"
        for key in REQUIRED:
            if not item.get(key):
                errors.append(f"{label}: campo obrigatorio ausente: {key}")
        cid = str(item.get("id", ""))
        if cid in seen:
            errors.append(f"id duplicado: {cid}")
        seen.add(cid)
        for url_key in ("official_site", "docs"):
            url = str(item.get(url_key, ""))
            if url and not url.startswith("https://"):
                errors.append(f"{label}: {url_key} deve usar https")
        mcp = item.get("mcp")
        if mcp is not None:
            for key in ("name", "url", "official", "transport"):
                if key not in mcp:
                    errors.append(f"{label}: mcp sem campo {key}")
            if mcp.get("command") is not None and not isinstance(mcp["command"], list):
                errors.append(f"{label}: mcp.command deve ser lista")
        notify = item.get("notify")
        if notify is not None:
            if notify.get("kind") not in {"telegram", "slack", "discord", "whatsapp", "webhook"}:
                errors.append(f"{label}: notify.kind invalido")
            if not isinstance(notify.get("env"), list) or not notify["env"]:
                errors.append(f"{label}: notify.env deve ser lista nao vazia")
    if errors:
        raise ConnectorError("catalogo invalido:\n- " + "\n- ".join(errors))


def _local_registry_path() -> Path:
    return config.data_dir() / "connectors.local.json"


def load() -> list[dict[str, Any]]:
    """Carrega o catalogo embutido e mescla conectores locais do usuario."""
    data = _read_json(REGISTRY_PATH)
    items = list(data.get("connectors", []))
    local_path = _local_registry_path()
    if local_path.exists():
        local = _read_json(local_path)
        extra = local.get("connectors", local) if isinstance(local, dict) else local
        if not isinstance(extra, list):
            raise ConnectorError("connectors.local.json deve conter uma lista 'connectors'")
        by_id = {item.get("id"): item for item in items}
        for item in extra:
            if not isinstance(item, dict) or not item.get("id"):
                raise ConnectorError("conector local sem id")
            by_id[item["id"]] = {**by_id.get(item["id"], {}), **item}
        items = list(by_id.values())
    _validate(items)
    return sorted(items, key=lambda item: (item.get("category", ""), item.get("name", "")))


def get(connector_id: str) -> dict[str, Any]:
    for item in load():
        if item.get("id") == connector_id:
            return item
    raise ConnectorError(f"conector nao encontrado: {connector_id}")


def filter_connectors(
    category: str | None = None,
    query: str | None = None,
    official_only: bool = False,
    notifier_only: bool = False,
) -> list[dict[str, Any]]:
    items = load()
    if category:
        items = [item for item in items if item.get("category") == category]
    if query:
        needle = query.lower().strip()
        items = [
            item
            for item in items
            if needle in item.get("id", "").lower()
            or needle in item.get("name", "").lower()
            or needle in item.get("description", "").lower()
            or needle in item.get("api", "").lower()
            or any(needle in str(cap).lower() for cap in item.get("capabilities", []))
        ]
    if official_only:
        items = [item for item in items if (item.get("mcp") or {}).get("official") is True]
    if notifier_only:
        items = [item for item in items if item.get("notify")]
    return items


def _state_path() -> Path:
    return config.data_dir() / "connectors.json"


def _load_state() -> dict[str, Any]:
    data = config.read_json(_state_path(), {"enabled": []})
    if not isinstance(data.get("enabled"), list):
        data = {"enabled": []}
    return data


def enabled_ids() -> list[str]:
    return list(dict.fromkeys(_load_state().get("enabled", [])))


def is_enabled(connector_id: str) -> bool:
    return connector_id in enabled_ids()


def enable(connector_id: str) -> list[str]:
    get(connector_id)  # valida existencia
    state = _load_state()
    if connector_id not in state["enabled"]:
        state["enabled"].append(connector_id)
    state["updated"] = now_iso()
    config.write_json(_state_path(), state)
    return enabled_ids()


def disable(connector_id: str) -> list[str]:
    state = _load_state()
    state["enabled"] = [cid for cid in state["enabled"] if cid != connector_id]
    state["updated"] = now_iso()
    config.write_json(_state_path(), state)
    return enabled_ids()


def env_vars(item: dict[str, Any]) -> list[str]:
    variables: list[str] = []
    mcp = item.get("mcp") or {}
    variables.extend(mcp.get("env") or [])
    notify = item.get("notify") or {}
    variables.extend(notify.get("env") or [])
    return list(dict.fromkeys(variables))


def env_status(item: dict[str, Any]) -> dict[str, bool]:
    return {name: bool(os.environ.get(name)) for name in env_vars(item)}


def status() -> list[dict[str, Any]]:
    enabled = set(enabled_ids())
    rows = []
    for item in load():
        if item["id"] not in enabled:
            continue
        env = env_status(item)
        rows.append(
            {
                "id": item["id"],
                "name": item["name"],
                "category": item["category"],
                "env": env,
                "ready": all(env.values()) if env else True,
                "notify": bool(item.get("notify")),
                "mcp": bool(item.get("mcp")),
            }
        )
    return rows


def mcp_search_url(connector_id: str) -> str:
    from urllib.parse import quote

    return f"{MCP_REGISTRY}?q={quote(connector_id)}"


def mcp_snippet(item: dict[str, Any], client: str = "opencode") -> dict[str, Any] | None:
    """Gera um trecho de configuracao pronto para OpenCode, Claude ou Cursor."""
    if client not in CLIENTS:
        raise ConnectorError(f"cliente invalido: {client}. Use: {', '.join(CLIENTS)}")
    mcp = item.get("mcp")
    if not mcp:
        return None
    env = {name: f"${{{name}}}" for name in (mcp.get("env") or [])}
    if mcp.get("endpoint"):
        if client == "opencode":
            entry: dict[str, Any] = {"type": "remote", "url": mcp["endpoint"], "enabled": True}
        else:
            transport = "http" if mcp.get("transport") in {"http", "streamable-http"} else "sse"
            entry = {"type": transport, "url": mcp["endpoint"]}
            if env:
                entry["env"] = env
        key = "mcp" if client == "opencode" else "mcpServers"
        return {key: {item["id"]: entry}}

    command = mcp.get("command")
    if not command:
        return None
    if client == "opencode":
        entry = {"type": "local", "command": list(command), "enabled": True}
        if env:
            entry["environment"] = env
    else:
        entry = {"command": command[0], "args": list(command[1:])}
        if env:
            entry["env"] = env
    key = "mcp" if client == "opencode" else "mcpServers"
    return {key: {item["id"]: entry}}


def export_enabled(client: str = "opencode") -> dict[str, Any]:
    """Mescla os MCPs dos conectores habilitados em um unico JSON."""
    merged: dict[str, Any] = {}
    for item in load():
        if not is_enabled(item["id"]):
            continue
        snippet = mcp_snippet(item, client)
        if not snippet:
            continue
        for root_key, servers in snippet.items():
            merged.setdefault(root_key, {}).update(servers)
    return merged


def format_list(items: list[dict[str, Any]]) -> str:
    if not items:
        return "Nenhum conector encontrado."
    widths = {
        "id": min(22, max(len(item.get("id", "")) for item in items)),
        "name": min(34, max(len(item.get("name", "")) for item in items)),
        "category": min(15, max(len(item.get("category", "")) for item in items)),
    }
    header = (
        f"{'ID':<{widths['id']}}  {'NOME':<{widths['name']}}  "
        f"{'CATEGORIA':<{widths['category']}}  {'MCP':<10}  NOTIFY"
    )
    lines = [header, "-" * len(header)]
    for item in items:
        mcp = item.get("mcp")
        mcp_label = "oficial" if (mcp or {}).get("official") else ("comunidade" if mcp else "-")
        notify = (item.get("notify") or {}).get("kind", "-")
        lines.append(
            f"{item.get('id', ''):<{widths['id']}}  {item.get('name', '')[: widths['name']]:<{widths['name']}}  "
            f"{item.get('category', '')[: widths['category']]:<{widths['category']}}  {mcp_label:<10}  {notify}"
        )
    return "\n".join(lines)
