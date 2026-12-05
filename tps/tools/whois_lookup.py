"""Consulta de registro de dominios e blocos IP via RDAP (fallback whois).

RDAP e o sucessor do whois: dados publicos servidos por HTTPS pelas
autoridades de registro. Nenhum pacote e enviado ao alvo da consulta.
"""

from __future__ import annotations

import ipaddress
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

from .. import config
from ..util import Finding, RunResult, run_cmd, which
from .dnsaudit import clean_domain

TOOL = "whois"
RDAP = "https://rdap.org"


def _get_json(url: str, timeout: int) -> dict[str, Any]:
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/rdap+json, application/json",
            "User-Agent": config.load_config()["web"]["user_agent"],
        },
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        import json

        return json.loads(response.read().decode("utf-8"))


def _kind(value: str) -> tuple[str, str]:
    cleaned = value.strip()
    if cleaned.startswith("[") and "]" in cleaned:
        cleaned = cleaned[1 : cleaned.find("]")]
    elif cleaned.count(":") == 1:
        host, _, port = cleaned.rpartition(":")
        if port.isdigit():
            cleaned = host
    try:
        return "ip", str(ipaddress.ip_address(cleaned))
    except ValueError:
        return "domain", clean_domain(value)


def lookup(value: str, timeout: int = 20) -> tuple[dict[str, Any] | None, str]:
    """Consulta RDAP. Devolve (json, erro)."""
    kind, normalized = _kind(value)
    url = f"{RDAP}/{kind}/{urllib.parse.quote(normalized)}"
    try:
        return _get_json(url, timeout), ""
    except urllib.error.HTTPError as exc:
        return None, f"RDAP respondeu HTTP {exc.code} para {url}"
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        return None, f"falha no RDAP: {exc}"


def _vcard_values(entity: dict[str, Any]) -> dict[str, list[str]]:
    values: dict[str, list[str]] = {}
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return values
    for item in vcard[1]:
        if not isinstance(item, list) or len(item) < 4:
            continue
        key = str(item[0]).lower()
        value = item[3]
        if isinstance(value, list):
            value = " ".join(str(part) for part in value)
        values.setdefault(key, []).append(str(value))
    return values


def _entities(data: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for entity in data.get("entities") or []:
        roles = [str(role).lower() for role in entity.get("roles") or []]
        values = _vcard_values(entity)
        out.append(
            {
                "roles": roles,
                "name": (values.get("fn") or values.get("org") or [""])[0],
                "email": (values.get("email") or [""])[0],
                "handle": entity.get("handle", ""),
            }
        )
    return out


def _event(data: dict[str, Any], action: str) -> str:
    for event in data.get("events") or []:
        if str(event.get("eventAction", "")).lower() == action:
            return str(event.get("eventDate", ""))
    return ""


def _parse_date(value: str) -> datetime | None:
    if not value:
        return None
    text = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _status_text(data: dict[str, Any]) -> list[str]:
    return [str(item) for item in data.get("status") or []]


def _nameservers(data: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for server in data.get("nameservers") or []:
        name = server.get("ldhName") or server.get("unicodeName")
        if name:
            out.append(str(name).rstrip(".").lower())
    return out


def analyze_domain(domain: str, data: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    statuses = _status_text(data)
    entities = _entities(data)
    nameservers = _nameservers(data)
    events = {
        action: _event(data, action)
        for action in ("registration", "expiration", "last changed", "transfer")
    }

    registrar = next((item for item in entities if "registrar" in item["roles"]), None)
    abuse = next((item for item in entities if "abuse" in item["roles"]), None)

    if registrar:
        detail = registrar["name"] or registrar["handle"] or "registrador nao informado"
        if registrar["email"]:
            detail += f" <{registrar['email']}>"
        findings.append(
            Finding(
                title="Registrador do dominio",
                severity="info",
                detail=detail,
            )
        )

    expiration = _parse_date(events.get("expiration", ""))
    if expiration:
        days = (expiration - datetime.now(timezone.utc)).days
        if days < 0:
            findings.append(
                Finding(
                    title="Dominio expirado",
                    severity="high",
                    detail=f"Expirado em {expiration.date().isoformat()}.",
                    recommendation="Renove imediatamente; dominio expirado pode ser registrado por terceiros.",
                )
            )
        elif days <= 30:
            findings.append(
                Finding(
                    title=f"Dominio expira em {days} dia(s)",
                    severity="high",
                    detail=f"Expiracao: {expiration.date().isoformat()}.",
                    recommendation="Renove agora e ative renovacao automatica.",
                )
            )
        elif days <= 90:
            findings.append(
                Finding(
                    title=f"Dominio expira em {days} dias",
                    severity="medium",
                    detail=f"Expiracao: {expiration.date().isoformat()}.",
                    recommendation="Programe a renovacao e confirme o e-mail do registrante.",
                )
            )
        else:
            findings.append(
                Finding(
                    title=f"Dominio registrado ate {expiration.date().isoformat()}",
                    severity="info",
                    detail=f"Faltam {days} dias para expirar.",
                )
            )

    critical_states = {"pending delete", "redemption period", "pending delete restored", "client hold"}
    for status in statuses:
        lowered = status.lower().replace("_", " ")
        if lowered in critical_states or "pending delete" in lowered:
            findings.append(
                Finding(
                    title=f"Status de registro critico: {status}",
                    severity="high",
                    detail="O dominio esta em processo de suspensao/exclusao ou bloqueado.",
                    recommendation="Contate o registrador para regularizar o dominio.",
                )
            )
        elif "prohibited" in lowered and "transfer" in lowered:
            findings.append(
                Finding(
                    title="Transferencia de dominio bloqueada",
                    severity="info",
                    detail=f"Status: {status}. E uma protecao comum contra sequestro de dominio.",
                )
            )
        elif "hold" in lowered:
            findings.append(
                Finding(
                    title=f"Dominio em hold: {status}",
                    severity="high",
                    detail="O dominio pode sair do ar por falta de pagamento ou verificacao.",
                    recommendation="Verifique pendencias no registrador.",
                )
            )

    if abuse and abuse["email"]:
        findings.append(
            Finding(
                title="Contato de abuso do registro",
                severity="info",
                detail=abuse["email"],
            )
        )

    if nameservers:
        findings.append(
            Finding(
                title="Nameservers publicados",
                severity="info",
                evidence="\n".join(nameservers[:8]),
            )
        )

    secure_dns = data.get("secureDNS") or {}
    if secure_dns:
        signed = bool(secure_dns.get("delegationSigned"))
        findings.append(
            Finding(
                title="DNSSEC no registro" + (" (assinado)" if signed else " (nao assinado)"),
                severity="info" if signed else "low",
                detail=(
                    "O registrador publica DS e o dominio usa DNSSEC."
                    if signed
                    else "O dominio nao esta assinado com DNSSEC no registro."
                ),
            )
        )

    for action in ("registration", "last changed"):
        value = _parse_date(events.get(action, ""))
        if value:
            findings.append(
                Finding(
                    title=f"Data de {action}",
                    severity="info",
                    detail=value.date().isoformat(),
                )
            )

    if not statuses:
        findings.append(
            Finding(
                title="Nenhum status de registro retornado",
                severity="info",
                detail="O RDAP nao informou status; pode ser uma limitacao do registrador.",
            )
        )
    return findings


def analyze_ip(address: str, data: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    entities = _entities(data)
    abuse = next((item for item in entities if "abuse" in item["roles"]), None)

    summary = ", ".join(
        part
        for part in (
            f"rede={data.get('name')}" if data.get("name") else "",
            f"pais={data.get('country')}" if data.get("country") else "",
            f"tipo={data.get('type')}" if data.get("type") else "",
            f"handle={data.get('handle')}" if data.get("handle") else "",
        )
        if part
    )
    findings.append(
        Finding(
            title="Bloco de rede",
            severity="info",
            detail=summary or "sem metadados de rede",
            evidence="\n".join(
                part
                for part in (
                    f"faixa: {data.get('startAddress')} - {data.get('endAddress')}"
                    if data.get("startAddress")
                    else "",
                    f"ipVersion: {data.get('ipVersion')}" if data.get("ipVersion") else "",
                )
                if part
            ),
        )
    )
    if abuse and abuse["email"]:
        findings.append(
            Finding(
                title="Contato de abuso da rede",
                severity="info",
                detail=abuse["email"],
                recommendation="Use este contato para reportar atividade maliciosa originada do bloco.",
            )
        )
    else:
        findings.append(
            Finding(
                title="Contato de abuso nao informado",
                severity="info",
                detail="O RDAP nao retornou um contato de abuso para este bloco.",
            )
        )
    return findings


def _whois_fallback(target: str, timeout: int) -> tuple[str, str]:
    if not which("whois"):
        return "", "binario whois nao instalado"
    try:
        proc = run_cmd(["whois", target], timeout=timeout)
        return proc.stdout, proc.stderr
    except Exception as exc:  # noqa: BLE001
        return "", str(exc)


def run(target: str, timeout: int = 20) -> RunResult:
    result = RunResult(tool=TOOL, target=target)
    try:
        kind, normalized = _kind(target)
    except ValueError as exc:
        result.add(Finding(title="Alvo invalido", severity="info", detail=str(exc)))
        return result

    result.target = normalized
    data, error = lookup(normalized, timeout=timeout)
    if data:
        result.raw["rdap"] = {
            "kind": kind,
            "handle": data.get("handle", ""),
            "name": data.get("name", ""),
            "status": data.get("status", []),
            "events": data.get("events", []),
        }
        findings = analyze_domain(normalized, data) if kind == "domain" else analyze_ip(normalized, data)
        for finding in findings:
            result.add(finding)
        result.notes.append("Dados obtidos de RDAP publico via HTTPS; nenhum pacote foi enviado ao alvo.")
        return result

    # Fallback: whois tradicional.
    output, stderr = _whois_fallback(normalized, timeout=timeout)
    if output.strip():
        result.raw["whois"] = output[-6000:]
        interesting = {"domain name", "registrar", "creation date", "expiry date", "name server", "orgname", "netrange", "country"}
        lines = [
            line.strip()
            for line in output.splitlines()
            if ":" in line and line.split(":", 1)[0].strip().lower() in interesting
        ]
        result.add(
            Finding(
                title="Registro obtido via whois",
                severity="info",
                detail=f"Consulta RDAP falhou ({error}); whois tradicional respondeu.",
                evidence="\n".join(lines[:20]),
            )
        )
        result.notes.append("whois tradicional nao tem esquema padronizado; os campos podem variar.")
        return result

    result.add(
        Finding(
            title="Nao foi possivel consultar o registro",
            severity="info",
            detail=(error or "sem resposta") + (f" | whois: {stderr}" if stderr else ""),
            recommendation="Confirme o dominio/IP e a conexao; instale whois com: pkg install whois",
        )
    )
    return result
