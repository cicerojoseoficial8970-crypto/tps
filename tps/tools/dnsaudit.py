"""Auditoria passiva de DNS: registros, e-mail (SPF/DMARC), CAA e DNSSEC.

As consultas usam DNS over HTTPS (Cloudflare com fallback para Google) e,
se necessario, o binario `dig`. Nenhum pacote e enviado diretamente ao alvo:
a consulta vai ao resolver publico, como um navegador faria.
"""

from __future__ import annotations

import ipaddress
import random
import re
import string
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .. import config
from ..util import Finding, RunResult, run_cmd, which

TOOL = "dns"

ENDPOINTS = (
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
)

TYPE_NAMES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    43: "DS",
    46: "RRSIG",
    48: "DNSKEY",
    257: "CAA",
}

DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")


def clean_domain(target: str) -> str:
    value = target.strip().lower()
    if "://" in value:
        value = urllib.parse.urlparse(value).hostname or ""
    value = value.split("/", 1)[0]
    if value.count(":") == 1 and not value.startswith("["):
        host, _, port = value.rpartition(":")
        if port.isdigit():
            value = host
    value = value.rstrip(".")
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    is_ip = False
    try:
        ipaddress.ip_address(value)
        is_ip = True
    except ValueError:
        pass
    if is_ip or not DOMAIN_RE.match(value):
        raise ValueError(f"dominio invalido: {target!r}")
    return value


def _http_json(url: str, timeout: int) -> dict[str, Any]:
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/dns-json",
            "User-Agent": config.load_config()["web"]["user_agent"],
        },
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        import json

        return json.loads(response.read().decode("utf-8"))


def query(name: str, rtype: str, timeout: int = 10) -> dict[str, Any]:
    """Consulta DoH e devolve o JSON cru. Tenta Cloudflare e depois Google."""
    errors: list[str] = []
    params = urllib.parse.urlencode({"name": name, "type": rtype})
    for endpoint in ENDPOINTS:
        try:
            return _http_json(f"{endpoint}?{params}", timeout)
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            errors.append(f"{endpoint}: {exc}")
    # Fallback final: dig, se estiver instalado.
    if which("dig"):
        try:
            proc = run_cmd(["dig", "+short", name, rtype], timeout=timeout)
            answers = [
                {"name": name, "type": rtype, "data": line.strip()}
                for line in proc.stdout.splitlines()
                if line.strip()
            ]
            return {"Status": 0 if answers else 3, "Answer": answers, "_fallback": "dig"}
        except Exception as exc:  # noqa: BLE001
            errors.append(f"dig: {exc}")
    raise RuntimeError("; ".join(errors) or "falha desconhecida")


def _clean_txt(value: str) -> str:
    value = value.strip()
    if re.fullmatch(r'(?:"(?:\\.|[^"\\])*"\s*)+', value):
        parts = re.findall(r'"((?:\\.|[^"\\])*)"', value)
        value = "".join(parts)
    elif len(value) >= 2 and value.startswith('"') and value.endswith('"'):
        value = value[1:-1]
    return value.replace('\\"', '"').replace("\\\\", "\\")


def _answers(data: dict[str, Any], rtype: str) -> list[str]:
    out: list[str] = []
    for answer in data.get("Answer") or []:
        data_value = str(answer.get("data", "")).strip()
        if rtype == "TXT":
            data_value = _clean_txt(data_value)
        if data_value and data_value not in out:
            out.append(data_value)
    return out


def collect(domain: str, timeout: int = 10) -> dict[str, Any]:
    """Coleta os registros relevantes. Falhas individuais viram notes."""
    records: dict[str, Any] = {}
    errors: list[str] = []
    for rtype in ("A", "AAAA", "MX", "NS", "SOA", "TXT", "CAA", "DS", "DNSKEY"):
        try:
            data = query(domain, rtype, timeout=timeout)
            records[rtype] = {
                "status": data.get("Status"),
                "ad": bool(data.get("AD")),
                "answers": _answers(data, rtype),
            }
        except RuntimeError as exc:
            records[rtype] = {"status": None, "ad": False, "answers": [], "error": str(exc)}
            errors.append(f"{rtype}: {exc}")

    for prefix, key in (("_dmarc.", "DMARC"),):
        name = prefix + domain
        try:
            data = query(name, "TXT", timeout=timeout)
            records[key] = {"status": data.get("Status"), "answers": _answers(data, "TXT")}
        except RuntimeError as exc:
            records[key] = {"status": None, "answers": [], "error": str(exc)}

    suffix = "".join(random.choice(string.ascii_lowercase) for _ in range(12))
    wildcard = f"tps-{suffix}.{domain}"
    try:
        data = query(wildcard, "A", timeout=timeout)
        records["wildcard"] = {"status": data.get("Status"), "answers": _answers(data, "A")}
    except RuntimeError:
        records["wildcard"] = {"status": None, "answers": []}
    records["_errors"] = errors
    return records


def _values(records: dict[str, Any], key: str) -> list[str]:
    entry = records.get(key) or {}
    return list(entry.get("answers") or [])


def _is_null_mx(value: str) -> bool:
    parts = value.split()
    if not parts:
        return True
    if len(parts) == 1:
        return parts[0] == "."
    return parts[-1] == "."


def analyze(domain: str, records: dict[str, Any]) -> list[Finding]:
    """Analisa registros ja coletados. Funcao pura, testavel offline."""
    findings: list[Finding] = []
    a = _values(records, "A")
    aaaa = _values(records, "AAAA")
    mx = _values(records, "MX")
    mx_real = [value for value in mx if not _is_null_mx(value)]
    has_mail = bool(mx_real)
    ns = _values(records, "NS")
    soa = _values(records, "SOA")
    txt = _values(records, "TXT")
    dmarc_txt = _values(records, "DMARC")
    caa = _values(records, "CAA")
    ds = _values(records, "DS")
    dnskey = _values(records, "DNSKEY")
    wildcard = _values(records, "wildcard")

    if not a and not aaaa:
        findings.append(
            Finding(
                title="Dominio sem registros A/AAAA",
                severity="info",
                detail="O dominio nao aponta para um host IPv4/IPv6. Pode ser usado apenas para e-mail ou estar inativo.",
            )
        )

    if ns and len(ns) < 2:
        findings.append(
            Finding(
                title="Apenas um servidor DNS autoritativo",
                severity="low",
                detail=f"NS encontrado: {ns[0]}. Sem redundancia, uma indisponibilidade derruba o dominio.",
                recommendation="Configure pelo menos dois nameservers em redes/provedores distintos.",
            )
        )

    if not ns:
        findings.append(
            Finding(
                title="Nenhum registro NS visivel",
                severity="info",
                detail="Nao foi possivel listar os nameservers autoritativos para este dominio.",
            )
        )

    spf = [value for value in txt if value.lower().startswith("v=spf1")]
    if has_mail and not spf:
        findings.append(
            Finding(
                title="SPF ausente com dominio de e-mail ativo",
                severity="medium",
                detail=(
                    f"{domain} possui registros MX, mas nenhum TXT com v=spf1. "
                    "Isso facilita falsificacao de remetente (spoofing)."
                ),
                recommendation="Publique um SPF enxuto, ex: v=spf1 include:SEU_PROVEDOR -all",
                refs=["https://www.rfc-editor.org/rfc/rfc7208"],
            )
        )
    if len(spf) > 1:
        findings.append(
            Finding(
                title="Multiplos registros SPF",
                severity="medium",
                detail=f"Foram encontrados {len(spf)} registros v=spf1. Multiplos SPF causam resultado 'permerror'.",
                evidence="\n".join(spf),
                recommendation="Mantenha exatamente um registro SPF e combine os mecanismos.",
            )
        )
    elif spf:
        lowered = spf[0].lower()
        if "+all" in lowered:
            findings.append(
                Finding(
                    title="SPF permissivo (+all)",
                    severity="high",
                    detail="O SPF autoriza qualquer servidor a enviar e-mail em nome do dominio.",
                    evidence=spf[0],
                    recommendation="Troque +all por -all (ou ~all durante a transicao) e liste apenas remetentes legitimos.",
                )
            )
        elif "?all" in lowered:
            findings.append(
                Finding(
                    title="SPF neutro (?all)",
                    severity="medium",
                    detail="O mecanismo ?all nao define acao para remetentes nao autorizados.",
                    evidence=spf[0],
                    recommendation="Use -all para rejeitar remetentes nao autorizados.",
                )
            )
        elif "~all" in lowered:
            findings.append(
                Finding(
                    title="SPF em softfail (~all)",
                    severity="low",
                    detail="Remetentes nao autorizados sao marcados, mas nao rejeitados.",
                    evidence=spf[0],
                    recommendation="Depois de validar os remetentes legitimos, migre para -all.",
                )
            )
        elif "all" not in lowered:
            findings.append(
                Finding(
                    title="SPF sem mecanismo 'all'",
                    severity="low",
                    detail="Sem um mecanismo final all, o resultado padrao para remetentes desconhecidos e neutro.",
                    evidence=spf[0],
                    recommendation="Termine o SPF com -all.",
                )
            )

    if dmarc_txt:
        dmarc = " ".join(dmarc_txt)
        tags = {}
        for part in dmarc.split(";"):
            if "=" in part:
                key, _, value = part.partition("=")
                tags[key.strip().lower()] = value.strip().lower()
        policy = tags.get("p", "")
        if policy == "none":
            findings.append(
                Finding(
                    title="DMARC em modo monitoramento (p=none)",
                    severity="low",
                    detail="A politica apenas reporta falhas; nao bloqueia e-mails falsificados.",
                    evidence=dmarc,
                    recommendation="Depois de revisar os relatorios, migre para p=quarantine e depois p=reject.",
                )
            )
        elif policy in {"quarantine", "reject"}:
            findings.append(
                Finding(
                    title=f"DMARC ativo (p={policy})",
                    severity="info",
                    detail="Politica de DMARC publicada e restritiva.",
                    evidence=dmarc,
                )
            )
        else:
            findings.append(
                Finding(
                    title="DMARC sem politica valida",
                    severity="medium",
                    detail="O registro DMARC existe, mas nao define p=none/quarantine/reject.",
                    evidence=dmarc,
                    recommendation="Publique v=DMARC1; p=quarantine; rua=mailto:...; pct=100",
                )
            )
        if tags.get("pct") and tags["pct"] != "100":
            findings.append(
                Finding(
                    title=f"DMARC aplicado a apenas {tags['pct']}% das mensagens",
                    severity="low",
                    detail="pct menor que 100 deixa parte do trafego sem a politica.",
                    evidence=dmarc,
                    recommendation="Apos validar, use pct=100.",
                )
            )
        if "rua" not in tags:
            findings.append(
                Finding(
                    title="DMARC sem endereco de relatorios (rua)",
                    severity="low",
                    detail="Sem rua, voce nao recebe relatorios agregados de falhas de autenticacao.",
                    evidence=dmarc,
                    recommendation="Adicione rua=mailto:dmarc@seudominio.",
                )
            )
    else:
        findings.append(
            Finding(
                title="DMARC ausente",
                severity="medium" if has_mail else "low",
                detail=(
                    f"Nao ha registro TXT em _dmarc.{domain}. Sem DMARC, provedores nao sabem "
                    "como tratar e-mails falsificados em nome do dominio."
                ),
                recommendation=(
                    "Comece com v=DMARC1; p=none; rua=mailto:dmarc@seudominio para monitorar "
                    "e depois migre para quarantine/reject."
                ),
                refs=["https://www.rfc-editor.org/rfc/rfc7489"],
            )
        )

    if not caa:
        findings.append(
            Finding(
                title="CAA ausente",
                severity="low",
                detail="Sem CAA, qualquer autoridade certificadora pode emitir certificados para o dominio se conseguir validar o controle.",
                recommendation="Publique CAA autorizando apenas as CAs usadas, ex: 0 issue \"letsencrypt.org\".",
                refs=["https://www.rfc-editor.org/rfc/rfc8659"],
            )
        )

    if not ds and not dnskey:
        findings.append(
            Finding(
                title="DNSSEC nao configurado",
                severity="info",
                detail="O dominio nao publica DS/DNSKEY. Respostas DNS podem ser falsificadas por um atacante na rede.",
                recommendation="Considere habilitar DNSSEC no provedor de DNS; valide antes de ativar em producao.",
            )
        )
    elif ds:
        ad = bool((records.get("A") or {}).get("ad"))
        findings.append(
            Finding(
                title="DNSSEC configurado",
                severity="info",
                detail="Delegacao DS encontrada." + (" O resolver validou a cadeia (AD=1)." if ad else ""),
                evidence="\n".join(ds[:3]),
            )
        )

    if wildcard:
        findings.append(
            Finding(
                title="Wildcard DNS ativo",
                severity="low",
                detail=f"Qualquer subdominio inexistente resolve para {', '.join(wildcard[:3])}.",
                recommendation="Confirme se o wildcard e intencional; ele pode esconder subdominios internos e ampliar a superficie.",
            )
        )

    if mx and not mx_real:
        findings.append(
            Finding(
                title="Null MX: dominio nao recebe e-mail",
                severity="info",
                detail="O registro MX aponta para '.' (RFC 7505), indicando que o dominio nao aceita e-mail.",
                evidence=", ".join(mx),
            )
        )
    elif mx_real:
        findings.append(
            Finding(
                title="Servidores de e-mail identificados",
                severity="info",
                detail=", ".join(mx_real[:8]),
            )
        )
    if soa:
        findings.append(
            Finding(
                title="SOA do dominio",
                severity="info",
                detail=soa[0],
            )
        )
    return findings


def run(target: str) -> RunResult:
    result = RunResult(tool=TOOL, target=target)
    try:
        domain = clean_domain(target)
    except ValueError as exc:
        result.add(Finding(title="Dominio invalido", severity="info", detail=str(exc)))
        return result

    result.target = domain
    timeout = int(config.load_config()["web"].get("timeout", 12))
    try:
        records = collect(domain, timeout=timeout)
    except Exception as exc:  # noqa: BLE001 - falha de rede deve virar achado
        result.add(
            Finding(
                title="Falha ao consultar DNS",
                severity="info",
                detail=str(exc),
                recommendation="Verifique a conexao ou instale dnsutils (pkg install dnsutils).",
            )
        )
        return result

    result.raw["records"] = {
        key: value for key, value in records.items() if not key.startswith("_")
    }
    for finding in analyze(domain, records):
        result.add(finding)

    for error in records.get("_errors") or []:
        result.notes.append(f"Consulta parcial falhou: {error}")

    result.notes.append(
        "Consultas feitas por DNS over HTTPS (Cloudflare/Google) e, se necessario, dig. "
        "Nenhum pacote foi enviado diretamente ao alvo."
    )
    result.notes.append(
        "SPF/DMARC/CAA/DNSSEC sao configuracoes de dominio; valide no provedor antes de alterar."
    )
    return result
