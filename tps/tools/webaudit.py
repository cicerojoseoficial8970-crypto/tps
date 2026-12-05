"""Auditoria passiva de HTTP/HTTPS: cabecalhos, cookies e TLS.

Nao envia payloads, nao faz fuzzing, nao tenta login e nao explora nada.
Apenas le a resposta de uma requisicao GET normal, como um navegador.
"""

from __future__ import annotations

import socket
import ssl
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urljoin, urlparse

from .. import config, scope
from ..util import Finding, RunResult

TOOL = "web"

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "CSP",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}


def _as_header_map(items: list[tuple[str, str]]) -> dict[str, list[str]]:
    headers: dict[str, list[str]] = {}
    for key, value in items:
        headers.setdefault(key.lower(), []).append(value)
    return headers


def analyze_headers(headers: dict[str, list[str]], url: str, tls: dict[str, Any] | None = None) -> list[Finding]:
    """Analisa cabecalhos ja coletados. Funcao pura, testavel offline."""
    findings: list[Finding] = []
    is_https = urlparse(url).scheme == "https"

    def has(name: str) -> bool:
        return bool(headers.get(name))

    hsts = headers.get("strict-transport-security", [""])[0] if has("strict-transport-security") else ""
    if is_https:
        if not hsts:
            findings.append(
                Finding(
                    title="HSTS ausente",
                    severity="medium",
                    detail="Sem Strict-Transport-Security, o navegador pode aceitar downgrade para HTTP.",
                    recommendation="Adicione: Strict-Transport-Security: max-age=31536000; includeSubDomains",
                    refs=["https://owasp.org/www-project-secure-headers/"],
                )
            )
        else:
            age = 0
            for part in hsts.split(";"):
                part = part.strip()
                if part.lower().startswith("max-age="):
                    try:
                        age = int(part.split("=", 1)[1])
                    except ValueError:
                        age = 0
            if age < 15552000:
                findings.append(
                    Finding(
                        title="HSTS com max-age curto",
                        severity="low",
                        detail=f"max-age atual: {age}s. Recomendado: >= 15552000 (180 dias).",
                        evidence=hsts,
                        recommendation="Aumente o max-age e considere includeSubDomains apos validar todos os subdominios.",
                    )
                )

    csp = headers.get("content-security-policy", [""])[0]
    if not csp:
        findings.append(
            Finding(
                title="Content-Security-Policy ausente",
                severity="medium",
                detail="Sem CSP, a mitigacao de XSS e injecao de conteudo fica reduzida.",
                recommendation="Defina uma CSP restritiva, comecando em report-only e ajustando fontes permitidas.",
                refs=["https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html"],
            )
        )
    elif "unsafe-inline" in csp or "unsafe-eval" in csp:
        findings.append(
            Finding(
                title="CSP permissiva",
                severity="low",
                detail="A politica inclui 'unsafe-inline' ou 'unsafe-eval', enfraquecendo a protecao contra XSS.",
                evidence=csp[:400],
                recommendation="Remova 'unsafe-inline'/'unsafe-eval' e use nonces ou hashes.",
            )
        )

    if headers.get("x-content-type-options", [""])[0].lower() != "nosniff":
        findings.append(
            Finding(
                title="X-Content-Type-Options ausente ou invalido",
                severity="low",
                detail="Sem 'nosniff', o navegador pode interpretar respostas com MIME type incorreto.",
                recommendation="Envie: X-Content-Type-Options: nosniff",
            )
        )

    xfo = headers.get("x-frame-options", [""])[0].lower()
    frame_ancestors = "frame-ancestors" in csp.lower()
    if xfo not in {"deny", "sameorigin"} and not frame_ancestors:
        findings.append(
            Finding(
                title="Protecao contra clickjacking ausente",
                severity="medium",
                detail="Nem X-Frame-Options valido nem CSP frame-ancestors foram encontrados.",
                recommendation="Use Content-Security-Policy: frame-ancestors 'none' (ou 'self') e X-Frame-Options: DENY.",
            )
        )

    if not has("referrer-policy"):
        findings.append(
            Finding(
                title="Referrer-Policy ausente",
                severity="low",
                detail="A URL pode vazar em cabecalhos Referer para sites de terceiros.",
                recommendation="Envie: Referrer-Policy: strict-origin-when-cross-origin",
            )
        )

    if not has("permissions-policy"):
        findings.append(
            Finding(
                title="Permissions-Policy ausente",
                severity="info",
                detail="Sem politica, recursos como camera, microfone e geolocalizacao ficam com padrao do navegador.",
                recommendation="Desabilite recursos nao usados, ex: Permissions-Policy: geolocation=(), camera=(), microphone=()",
            )
        )

    server = headers.get("server", [""])[0]
    if server:
        findings.append(
            Finding(
                title="Cabecalho Server revela tecnologia",
                severity="info",
                detail=f"Valor: {server}. Banner detalhado facilita fingerprinting.",
                recommendation="Minimize a informacao de versao no cabecalho Server.",
            )
        )
    powered = headers.get("x-powered-by", [""])[0]
    if powered:
        findings.append(
            Finding(
                title="X-Powered-By revela stack",
                severity="low",
                detail=f"Valor: {powered}.",
                recommendation="Remova o cabecalho X-Powered-By na aplicacao ou no proxy.",
            )
        )

    for cookie in headers.get("set-cookie", []):
        name = cookie.split("=", 1)[0].strip()[:60] or "cookie"
        lower = cookie.lower()
        missing = []
        if is_https and "secure" not in lower:
            missing.append("Secure")
        if "httponly" not in lower:
            missing.append("HttpOnly")
        if "samesite" not in lower:
            missing.append("SameSite")
        if missing:
            findings.append(
                Finding(
                    title=f"Cookie {name} sem atributos de protecao",
                    severity="medium" if "HttpOnly" in missing else "low",
                    detail=f"Atributos ausentes: {', '.join(missing)}.",
                    evidence=cookie[:300],
                    recommendation="Use Secure, HttpOnly e SameSite=Lax/Strict em cookies de sessao.",
                )
            )

    if tls:
        if not tls.get("verified"):
            findings.append(
                Finding(
                    title="Certificado TLS nao validado",
                    severity="high",
                    detail=tls.get("error") or "A validacao do certificado falhou.",
                    recommendation="Corrija a cadeia, o nome do host ou a validade do certificado.",
                )
            )
        version = tls.get("version") or ""
        if version in {"TLSv1", "TLSv1.1", "SSLv2", "SSLv3"}:
            findings.append(
                Finding(
                    title=f"Protocolo TLS obsoleto: {version}",
                    severity="high",
                    detail="Protocolos antigos tem falhas conhecidas e nao devem ser usados.",
                    recommendation="Habilite apenas TLS 1.2 e TLS 1.3.",
                )
            )
        cipher = tls.get("cipher") or ""
        bits = int(tls.get("bits") or 0)
        if bits and bits < 128:
            findings.append(
                Finding(
                    title="Cifra TLS fraca",
                    severity="medium",
                    detail=f"{cipher} ({bits} bits).",
                    recommendation="Desabilite cifras fracas e prefira AEAD (AES-GCM/ChaCha20).",
                )
            )
        expires = tls.get("cert_expires")
        if expires:
            try:
                days = int((ssl.cert_time_to_seconds(expires) - time.time()) // 86400)
                if days < 0:
                    findings.append(
                        Finding(
                            title="Certificado TLS expirado",
                            severity="high",
                            detail=f"Expirou em {expires}.",
                            recommendation="Renove o certificado e automatize a renovacao.",
                        )
                    )
                elif days < 30:
                    findings.append(
                        Finding(
                            title="Certificado TLS perto de expirar",
                            severity="medium",
                            detail=f"Expira em {days} dia(s) ({expires}).",
                            recommendation="Renove agora e configure renovacao automatica.",
                        )
                    )
            except (ValueError, OSError):
                pass

    return findings


def inspect_tls(host: str, port: int = 443) -> dict[str, Any]:
    info: dict[str, Any] = {"verified": False, "error": "", "version": "", "cipher": "", "bits": 0}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                info["verified"] = True
                info["version"] = tls.version() or ""
                cipher = tls.cipher()
                if cipher:
                    info["cipher"] = cipher[0]
                    info["bits"] = cipher[2] or 0
                cert = tls.getpeercert()
                if cert:
                    info["cert_expires"] = cert.get("notAfter", "")
        return info
    except ssl.SSLCertVerificationError as exc:
        info["error"] = str(exc)
    except (OSError, ssl.SSLError) as exc:
        info["error"] = f"falha de conexao TLS: {exc}"
        return info

    # Handshake sem validacao apenas para coletar versao/cifra.
    plain = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    plain.check_hostname = False
    plain.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=10) as sock:
            with plain.wrap_socket(sock, server_hostname=host) as tls:
                info["version"] = tls.version() or ""
                cipher = tls.cipher()
                if cipher:
                    info["cipher"] = cipher[0]
                    info["bits"] = cipher[2] or 0
    except (OSError, ssl.SSLError) as exc:
        info["error"] = f"{info['error']}; {exc}".strip("; ")
    return info


def _fetch(url: str, timeout: int, user_agent: str, max_redirects: int = 5, verify: bool = True) -> tuple[str, dict[str, list[str]], int, str]:
    """GET simples com redirecionamentos manuais e checagem de escopo em cada salto."""
    current = url
    for _ in range(max_redirects + 1):
        parsed = urlparse(current)
        if parsed.scheme not in {"http", "https"}:
            raise ValueError("apenas http/https sao suportados")
        scope.check(parsed.hostname or "")
        request = urllib.request.Request(current, method="GET", headers={"User-Agent": user_agent, "Accept": "*/*"})
        handlers: list[urllib.request.BaseHandler] = [_NoRedirect]
        if parsed.scheme == "https" and not verify:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        opener = urllib.request.build_opener(*handlers)
        try:
            with opener.open(request, timeout=timeout) as response:
                body = response.read(65536)
                return current, _as_header_map(list(response.headers.items())), response.status, body.decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            if exc.code in {301, 302, 303, 307, 308}:
                location = exc.headers.get("Location")
                if not location:
                    return current, _as_header_map(list(exc.headers.items())), exc.code, ""
                current = urljoin(current, location)
                continue
            return current, _as_header_map(list(exc.headers.items())), exc.code, ""
    raise ValueError("numero maximo de redirecionamentos excedido")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, D401
        return None


def run(target: str, insecure: bool = False) -> RunResult:
    url = target if "://" in target else f"http://{target}"
    parsed = urlparse(url)
    result = RunResult(tool=TOOL, target=url)
    if not parsed.hostname:
        result.add(Finding(title="URL invalida", severity="info", detail=f"Nao foi possivel interpretar {target!r}."))
        return result

    checked = scope.check(parsed.hostname)
    cfg = config.load_config()["web"]
    timeout = int(cfg.get("timeout", 12))
    user_agent = cfg.get("user_agent", "TPS/0.1")

    try:
        final_url, headers, status, _body = _fetch(url, timeout, user_agent, verify=not insecure)
    except scope.AuthorizationError:
        raise
    except Exception as exc:  # noqa: BLE001 - falha de rede deve virar achado
        result.add(
            Finding(
                title="Falha ao acessar o alvo",
                severity="info",
                detail=str(exc),
                recommendation="Confirme se o host esta no ar e se a URL/porta estao corretas.",
            )
        )
        return result

    result.target = final_url
    result.raw["status"] = status
    result.raw["headers"] = headers
    if status >= 400:
        result.add(
            Finding(
                title=f"Resposta HTTP {status}",
                severity="info",
                detail="A pagina retornou erro; a analise de cabecalhos pode estar incompleta.",
            )
        )

    final_parsed = urlparse(final_url)
    tls = None
    if final_parsed.scheme == "https" and final_parsed.hostname:
        port = final_parsed.port or 443
        tls = inspect_tls(final_parsed.hostname, port)
        result.raw["tls"] = tls

    for finding in analyze_headers(headers, final_url, tls):
        result.add(finding)

    if final_parsed.scheme == "https" and final_parsed.port in (None, 443) and final_parsed.hostname:
        host_netloc = f"[{final_parsed.hostname}]" if ":" in final_parsed.hostname else final_parsed.hostname
        http_url = final_parsed._replace(scheme="http", netloc=host_netloc).geturl()
        try:
            _final, _h, http_status, _b = _fetch(http_url, timeout, user_agent, verify=not insecure)
            if http_status < 400:
                result.add(
                    Finding(
                        title="HTTP nao redireciona para HTTPS",
                        severity="medium",
                        detail="A versao em texto puro continua acessivel, permitindo downgrade/interceptacao.",
                        recommendation="Redirecione todo trafego HTTP para HTTPS com 301.",
                    )
                )
        except Exception:  # noqa: BLE001 - se HTTP falhar, o comportamento e aceitavel
            result.notes.append("A porta 80 nao respondeu em HTTP; considere isso positivo se o servico estiver desabilitado.")

    result.notes.append(
        f"Requisicao passiva GET em {checked.host}; nenhum payload, login ou teste intrusivo foi enviado."
    )
    if insecure:
        result.notes.append(
            "Modo --insecure: a verificacao do certificado foi desligada para permitir a analise em laboratorio. "
            "Nao use em producao."
        )
    return result
