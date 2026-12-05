"""Envio de relatorios para conectores de mensageria/webhook.

Usa somente APIs oficiais e endpoints configurados pelo usuario via variaveis
de ambiente. Nenhum segredo e gravado em arquivo.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .. import report
from ..util import now_iso

LIMITS = {
    "telegram": 4000,
    "slack": 3900,
    "discord": 1900,
    "whatsapp": 4000,
    "webhook": 20000,
}


class NotifyError(RuntimeError):
    """Falha de configuracao ou envio."""


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 20].rstrip() + "\n\n[... truncado]"


def _env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise NotifyError(f"variavel de ambiente ausente: {name}")
    return value


def telegram_payload(text: str, chat_id: str) -> dict[str, Any]:
    return {"chat_id": chat_id, "text": _truncate(text, LIMITS["telegram"]), "disable_web_page_preview": True}


def slack_payload(text: str) -> dict[str, Any]:
    return {"text": _truncate(text, LIMITS["slack"])}


def discord_payload(text: str) -> dict[str, Any]:
    return {
        "content": _truncate(text, LIMITS["discord"]),
        "allowed_mentions": {"parse": []},
    }


def whatsapp_payload(text: str, to: str) -> dict[str, Any]:
    return {
        "messaging_product": "whatsapp",
        "to": to,
        "type": "text",
        "text": {"body": _truncate(text, LIMITS["whatsapp"]), "preview_url": False},
    }


def webhook_payload(text: str, connector_id: str = "tps") -> dict[str, Any]:
    return {"source": "tps", "connector": connector_id, "sent_at": now_iso(), "report": _truncate(text, LIMITS["webhook"])}


def build_request(item: dict[str, Any], text: str) -> dict[str, Any]:
    """Monta URL, headers e corpo. Nao envia nada."""
    notify = item.get("notify") or {}
    kind = notify.get("kind")
    if kind == "telegram":
        token = _env("TPS_TELEGRAM_BOT_TOKEN")
        chat_id = _env("TPS_TELEGRAM_CHAT_ID")
        return {
            "url": f"https://api.telegram.org/bot{token}/sendMessage",
            "headers": {"Content-Type": "application/json"},
            "body": telegram_payload(text, chat_id),
            "safe_url": "https://api.telegram.org/bot***/sendMessage",
        }
    if kind == "slack":
        return {
            "url": _env("TPS_SLACK_WEBHOOK_URL"),
            "headers": {"Content-Type": "application/json"},
            "body": slack_payload(text),
            "safe_url": "https://hooks.slack.com/***",
        }
    if kind == "discord":
        return {
            "url": _env("TPS_DISCORD_WEBHOOK_URL"),
            "headers": {"Content-Type": "application/json"},
            "body": discord_payload(text),
            "safe_url": "https://discord.com/api/webhooks/***",
        }
    if kind == "whatsapp":
        token = _env("TPS_WHATSAPP_TOKEN")
        phone_id = _env("TPS_WHATSAPP_PHONE_ID")
        to = _env("TPS_WHATSAPP_TO")
        return {
            "url": f"https://graph.facebook.com/v21.0/{phone_id}/messages",
            "headers": {"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
            "body": whatsapp_payload(text, to),
            "safe_url": f"https://graph.facebook.com/v21.0/{phone_id}/messages",
        }
    if kind == "webhook":
        return {
            "url": _env("TPS_WEBHOOK_URL"),
            "headers": {"Content-Type": "application/json"},
            "body": webhook_payload(text, item["id"]),
            "safe_url": "webhook configurado",
        }
    raise NotifyError(f"conector {item.get('id')} nao suporta notificacao")


def _report_text(path: str | None = None) -> str:
    if path:
        file = Path(path).expanduser()
        if not file.is_file():
            raise NotifyError(f"arquivo nao encontrado: {file}")
        return file.read_text(encoding="utf-8")
    folder = report.last_run_path()
    if not folder:
        raise NotifyError("nenhuma execucao anterior; rode audit/scan/web primeiro ou use --file")
    md = folder / "report.md"
    if not md.is_file():
        raise NotifyError(f"relatorio nao encontrado em {folder}")
    return md.read_text(encoding="utf-8")


def send(item: dict[str, Any], text: str | None = None, path: str | None = None, dry_run: bool = False) -> dict[str, Any]:
    if not item.get("notify"):
        raise NotifyError(f"{item.get('id')} nao e um conector de notificacao")
    content = text if text is not None else _report_text(path)
    request = build_request(item, content)
    if dry_run:
        return {
            "connector": item["id"],
            "dry_run": True,
            "url": request["safe_url"],
            "payload": request["body"],
        }

    payload = json.dumps(request["body"]).encode("utf-8")
    http_request = urllib.request.Request(
        request["url"],
        data=payload,
        headers=request["headers"],
        method="POST",
    )
    try:
        with urllib.request.urlopen(http_request, timeout=25) as response:
            status = response.status
            body = response.read(500).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        detail = exc.read(500).decode("utf-8", "replace")
        raise NotifyError(f"HTTP {exc.code} ao enviar para {item['id']}: {detail}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise NotifyError(f"falha de rede ao enviar para {item['id']}: {exc}") from exc

    return {
        "connector": item["id"],
        "status": status,
        "ok": 200 <= status < 300,
        "response": body,
    }
