"""Consulta de vulnerabilidades conhecidas na base publica do NVD (NIST).

Somente leitura: busca por palavra-chave e devolve CVEs, CVSS e referencias.
Nao baixa nem executa exploits.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .. import config
from ..util import Finding, RunResult, now_utc

TOOL = "cve"
API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_TTL = 60 * 60 * 24


def _cache_path(key: str):
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
    return config.data_dir() / "cache" / f"nvd-{digest}.json"


def _cached(key: str) -> dict[str, Any] | None:
    path = _cache_path(key)
    if not path.exists():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if time.time() - payload.get("_cached_at", 0) > CACHE_TTL:
        return None
    return payload.get("data")


def query_nvd(query: str, limit: int = 8, timeout: int = 30) -> dict[str, Any]:
    """Consulta o NVD e devolve o JSON bruto. Usa cache local de 24h."""
    key = f"{query}|{limit}"
    cached = _cached(key)
    if cached is not None:
        return cached

    if query.lower().startswith("cpe:2.3:"):
        params = {"virtualMatchString": query, "resultsPerPage": str(limit)}
    else:
        params = {"keywordSearch": query, "resultsPerPage": str(limit)}
    url = f"{API}?{urllib.parse.urlencode(params)}"
    headers = {
        "Accept": "application/json",
        "User-Agent": "TPS-Security-Audit/0.1 (defensive lookup)",
    }
    api_key = os.environ.get("NVD_API_KEY")
    if api_key:
        headers["apiKey"] = api_key

    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 403:
            raise RuntimeError("NVD recusou a consulta (403). Tente novamente mais tarde ou defina NVD_API_KEY.") from exc
        if exc.code == 429:
            raise RuntimeError("limite de consultas do NVD atingido (429). Aguarde ~30s ou defina NVD_API_KEY.") from exc
        raise RuntimeError(f"NVD respondeu HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"falha ao consultar NVD: {exc}") from exc

    config.write_json(_cache_path(key), {"_cached_at": time.time(), "data": data})
    return data


def _pick_metric(metrics: dict[str, Any]) -> dict[str, Any]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        for entry in entries:
            data = entry.get("cvssData", {})
            score = data.get("baseScore")
            if score is None:
                continue
            severity = data.get("baseSeverity") or entry.get("baseSeverity") or _score_to_severity(float(score))
            return {
                "score": float(score),
                "severity": str(severity).lower(),
                "vector": data.get("vectorString", ""),
                "source": entry.get("source", ""),
            }
    return {"score": 0.0, "severity": "info", "vector": "", "source": ""}


def _score_to_severity(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def parse_nvd(data: dict[str, Any]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for vuln in data.get("vulnerabilities", []):
        cve = vuln.get("cve", {})
        cve_id = cve.get("id", "CVE-?")
        descriptions = cve.get("descriptions", [])
        description = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "")
        metric = _pick_metric(cve.get("metrics", {}))
        published = (cve.get("published") or "")[:10]
        refs = [ref.get("url") for ref in cve.get("references", []) if ref.get("url")][:3]
        items.append(
            {
                "id": cve_id,
                "description": description,
                "score": metric["score"],
                "severity": metric["severity"],
                "vector": metric["vector"],
                "published": published,
                "refs": refs,
                "status": cve.get("vulnStatus", ""),
            }
        )
    items.sort(key=lambda item: -item["score"])
    return items


def run(query: str, limit: int = 8) -> RunResult:
    query = query.strip()
    result = RunResult(tool=TOOL, target=query)
    if not query:
        result.add(Finding(title="Consulta vazia", severity="info", detail="Informe produto, versao ou CPE."))
        return result

    try:
        data = query_nvd(query, limit=limit)
    except RuntimeError as exc:
        result.add(
            Finding(
                title="Consulta ao NVD indisponivel",
                severity="info",
                detail=str(exc),
                recommendation="Verifique a conexao ou consulte manualmente em https://nvd.nist.gov/",
            )
        )
        return result

    items = parse_nvd(data)[:limit]
    result.raw["query"] = query
    result.raw["results"] = items
    if not items:
        result.add(
            Finding(
                title="Nenhuma CVE encontrada para a consulta",
                severity="info",
                detail=f"Consulta: {query}. Tente nome do produto sem versao, ou um CPE (cpe:2.3:a:vendor:produto:versao:*:*:*:*:*:*:*).",
            )
        )
        return result

    for item in items:
        result.add(
            Finding(
                title=f"{item['id']} (CVSS {item['score']:.1f})",
                severity=item["severity"],
                detail=(item["description"] or "Sem descricao em ingles.")[:600],
                evidence="\n".join(
                    line
                    for line in (
                        f"publicado: {item['published']}",
                        f"vetor: {item['vector']}" if item["vector"] else "",
                        f"status: {item['status']}" if item["status"] else "",
                    )
                    if line
                ),
                recommendation=(
                    "Atualize o componente para uma versao corrigida. Se nao houver correcao, "
                    "aplique mitigacoes (WAF, restricao de rede, desabilitar recurso afetado)."
                ),
                refs=[*item["refs"], f"https://nvd.nist.gov/vuln/detail/{item['id']}"],
            )
        )
    result.notes.append(
        f"{len(items)} de {data.get('totalResults', len(items))} resultado(s) retornados. "
        "CVEs indicam potencial, nao confirmacao de explorabilidade no seu ambiente."
    )
    return result


def run_from_scan(max_services: int = 3) -> RunResult:
    path = config.data_dir() / "last_scan.json"
    data = config.read_json(path, None)
    result = RunResult(tool=TOOL, target="ultimo scan")
    if not data:
        result.add(
            Finding(
                title="Nenhum scan anterior",
                severity="info",
                detail="Rode `tps scan <alvo>` primeiro para identificar servicos e versoes.",
            )
        )
        return result

    queries: list[str] = []
    for host in (data.get("raw") or {}).get("hosts", []):
        for port in host.get("ports", []):
            service = port.get("service") or {}
            product, version = service.get("product"), service.get("version")
            if product and version:
                query = f"{product} {version}"
                if query not in queries:
                    queries.append(query)
    if not queries:
        result.add(
            Finding(
                title="Scan sem versoes identificadas",
                severity="info",
                detail="Rode o scan com deteccao de versao habilitada (-sV).",
            )
        )
        return result

    for index, query in enumerate(queries[:max_services]):
        if index:
            time.sleep(6)  # respeita o rate limit publico do NVD
        sub = run(query, limit=5)
        result.findings.extend(sub.findings)
        result.raw.setdefault("queries", []).append({"query": query, "results": sub.raw.get("results", [])})
        if any(f.title == "Consulta ao NVD indisponivel" for f in sub.findings):
            result.notes.append("Consulta interrompida por limite/erro do NVD.")
            break

    result.notes.append(
        f"Servicos consultados: {', '.join(queries[:max_services])}. "
        "Confirme a versao exata no servico antes de concluir que a CVE se aplica."
    )
    for index, finding in enumerate(result.findings, start=1):
        finding.id = f"{TOOL}-{index:02d}"
    return result
