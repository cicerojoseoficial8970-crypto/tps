"""Auditoria de TLS/SSL: certificado, protocolos e cifras.

Faz apenas handshakes TLS normais (como um navegador), sem enviar payload
aplicacional. Alvos publicos precisam estar autorizados no escopo do TPS.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import Any

from .. import scope
from ..util import Finding, RunResult, which

TOOL = "tls"

PROTOCOLS = (
    ("-tls1", "TLS 1.0"),
    ("-tls1_1", "TLS 1.1"),
    ("-tls1_2", "TLS 1.2"),
    ("-tls1_3", "TLS 1.3"),
)


def parse_target(target: str, default_port: int = 443) -> tuple[str, int]:
    value = target.strip()
    if "://" in value:
        parsed = urllib.parse.urlparse(value)
        host = parsed.hostname or ""
        port = parsed.port or default_port
        return host, port
    if value.startswith("["):
        end = value.find("]")
        if end == -1:
            raise ValueError(f"alvo IPv6 invalido: {target!r}")
        host = value[1:end]
        rest = value[end + 1 :]
        port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else default_port
        return host, port
    if value.count(":") == 1:
        host, _, port_text = value.rpartition(":")
        if port_text.isdigit():
            return host, int(port_text)
    return value, default_port


def _name(sequence: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in sequence or ():
        try:
            key, value = item[0]
        except (TypeError, IndexError, ValueError):
            continue
        out.setdefault(str(key), str(value))
    return out


def _decode_der(der: bytes) -> dict[str, Any]:
    if not der:
        return {}
    decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decoder is None:
        return {}
    path = ""
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False, encoding="ascii") as handle:
            handle.write(pem)
            path = handle.name
        return decoder(path)
    except (OSError, ValueError, ssl.SSLError):
        return {}
    finally:
        if path:
            try:
                Path(path).unlink()
            except OSError:
                pass


def _cert_info(cert: dict[str, Any]) -> dict[str, Any]:
    subject = _name(cert.get("subject"))
    issuer = _name(cert.get("issuer"))
    san = [str(value) for _kind, value in cert.get("subjectAltName") or ()]
    return {
        "subject": subject,
        "issuer": issuer,
        "common_name": subject.get("commonName", ""),
        "organization": subject.get("organizationName", ""),
        "issuer_cn": issuer.get("commonName", ""),
        "issuer_org": issuer.get("organizationName", ""),
        "san": san,
        "not_before": cert.get("notBefore", ""),
        "not_after": cert.get("notAfter", ""),
        "serial": cert.get("serialNumber", ""),
    }


def inspect(host: str, port: int = 443, timeout: int = 12) -> dict[str, Any]:
    info: dict[str, Any] = {
        "verified": False,
        "error": "",
        "version": "",
        "cipher": "",
        "bits": 0,
        "alpn": "",
        "cert": {},
        "expires_in_days": None,
    }
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                info["verified"] = True
                info["version"] = tls.version() or ""
                cipher = tls.cipher()
                if cipher:
                    info["cipher"] = cipher[0]
                    info["bits"] = cipher[2] or 0
                info["alpn"] = tls.selected_alpn_protocol() or ""
                info["cert"] = _cert_info(tls.getpeercert() or {})
        return info
    except ssl.SSLCertVerificationError as exc:
        info["error"] = str(exc)
    except (OSError, ssl.SSLError) as exc:
        info["error"] = f"falha de conexao TLS: {exc}"
        return info

    # Handshake sem validacao para coletar certificado e parametros.
    plain = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    plain.check_hostname = False
    plain.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with plain.wrap_socket(sock, server_hostname=host) as tls:
                info["version"] = tls.version() or ""
                cipher = tls.cipher()
                if cipher:
                    info["cipher"] = cipher[0]
                    info["bits"] = cipher[2] or 0
                info["alpn"] = tls.selected_alpn_protocol() or ""
                info["cert"] = _cert_info(_decode_der(tls.getpeercert(binary_form=True) or b""))
    except (OSError, ssl.SSLError) as exc:
        info["error"] = f"{info['error']}; {exc}".strip("; ")
    return info


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def probe_protocol(host: str, port: int, flag: str, timeout: int = 10) -> dict[str, Any]:
    """Testa um protocolo com `openssl s_client`. Ausencia de openssl e tolerada."""
    if not which("openssl"):
        return {"tested": False, "accepted": False, "protocol": "", "cipher": ""}
    connect_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    command = [
        "openssl", "s_client",
        "-connect", f"{connect_host}:{port}",
        flag,
        "-brief",
        "-cipher", "DEFAULT@SECLEVEL=0",
    ]
    if not _is_ip(host):
        command[3:3] = ["-servername", host]
    try:
        proc = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"tested": True, "accepted": False, "protocol": "", "cipher": "", "error": str(exc)}
    output = f"{proc.stdout or ''}\n{proc.stderr or ''}"
    accepted = "CONNECTION ESTABLISHED" in output
    protocol = ""
    cipher = ""
    for line in output.splitlines():
        lowered = line.lower()
        if "protocol version:" in lowered:
            protocol = line.split(":", 1)[1].strip()
        elif lowered.startswith("cipher:") or lowered.startswith("ciphersuite:"):
            cipher = line.split(":", 1)[1].strip()
    return {"tested": True, "accepted": accepted, "protocol": protocol, "cipher": cipher}


def analyze(host: str, info: dict[str, Any], probes: dict[str, dict[str, Any]]) -> list[Finding]:
    findings: list[Finding] = []
    cert = info.get("cert") or {}
    verified = bool(info.get("verified"))
    error = str(info.get("error") or "")

    if error and not verified:
        severity = "high"
        if "hostname mismatch" in error.lower() or "doesn't match" in error.lower():
            title = "Certificado nao corresponde ao nome do host"
        elif "self-signed" in error.lower() or "self signed" in error.lower():
            title = "Certificado autoassinado"
        elif "expired" in error.lower():
            title = "Certificado TLS expirado"
        elif "unable to get local issuer" in error.lower():
            title = "Cadeia de certificados incompleta"
        else:
            title = "Certificado TLS nao validado"
        findings.append(
            Finding(
                title=title,
                severity=severity,
                detail=error[:600],
                recommendation="Corrija a cadeia, o nome do host ou a validade. Navegadores mostrarao aviso ao usuario.",
            )
        )
    elif verified:
        findings.append(
            Finding(
                title="Certificado TLS valido",
                severity="info",
                detail=(
                    f"Emitido por {cert.get('issuer_org') or cert.get('issuer_cn') or '?'} "
                    f"para {cert.get('common_name') or host}."
                ),
            )
        )

    not_after = str(cert.get("not_after") or "")
    if not_after:
        try:
            expires = ssl.cert_time_to_seconds(not_after)
            days = int((expires - time.time()) // 86400)
            info["expires_in_days"] = days
            if days < 0:
                findings.append(
                    Finding(
                        title="Certificado expirado",
                        severity="high",
                        detail=f"Expirou em {not_after}.",
                        recommendation="Renove o certificado e automatize a renovacao.",
                    )
                )
            elif days < 30:
                findings.append(
                    Finding(
                        title=f"Certificado expira em {days} dia(s)",
                        severity="medium",
                        detail=f"Valido ate {not_after}.",
                        recommendation="Renove agora e configure renovacao automatica (ACME).",
                    )
                )
            else:
                findings.append(
                    Finding(
                        title=f"Certificado valido por mais {days} dias",
                        severity="info",
                        detail=f"Valido ate {not_after}.",
                    )
                )
        except (ValueError, OSError):
            pass

    if cert:
        subject = cert.get("subject") or {}
        issuer = cert.get("issuer") or {}
        findings.append(
            Finding(
                title="Detalhes do certificado",
                severity="info",
                evidence="\n".join(
                    line
                    for line in (
                        f"subject: {subject.get('commonName', '?')}" if subject else "",
                        f"organization: {subject.get('organizationName', '')}" if subject.get("organizationName") else "",
                        f"issuer: {issuer.get('commonName', '?')}" if issuer else "",
                        f"serial: {cert.get('serial', '')}" if cert.get("serial") else "",
                        f"SAN: {', '.join(cert.get('san') or [])}" if cert.get("san") else "",
                        f"validade: {cert.get('not_before', '?')} -> {cert.get('not_after', '?')}",
                    )
                    if line
                ),
            )
        )
        if subject and subject == issuer:
            findings.append(
                Finding(
                    title="Certificado autoassinado",
                    severity="high" if verified else "medium",
                    detail="O emissor e o proprio titular do certificado.",
                    recommendation="Use um certificado de uma CA publica ou distribua a CA interna explicitamente.",
                )
            )
        if not cert.get("san"):
            findings.append(
                Finding(
                    title="Certificado sem Subject Alternative Name",
                    severity="low",
                    detail="Navegadores modernos ignoram o CN e exigem SAN.",
                    recommendation="Emita o certificado com pelo menos um SAN correspondente ao host.",
                )
            )

    tested = [item for item in probes.values() if item.get("tested")]
    accepted = {name: item for name, item in probes.items() if item.get("accepted")}
    for name in ("TLS 1.0", "TLS 1.1"):
        if name in accepted:
            findings.append(
                Finding(
                    title=f"Protocolo obsoleto aceito: {name}",
                    severity="high",
                    detail="TLS 1.0/1.1 tem falhas conhecidas e foi descontinuado pelos navegadores.",
                    recommendation="Desabilite TLS 1.0 e 1.1 no servidor; mantenha TLS 1.2 e 1.3.",
                    refs=["https://www.rfc-editor.org/rfc/rfc8996"],
                )
            )
    for name in ("TLS 1.2", "TLS 1.3"):
        if name in accepted:
            findings.append(
                Finding(
                    title=f"{name} disponivel",
                    severity="info",
                    detail=f"Cifra negociada: {accepted[name].get('cipher') or 'nao informada'}.",
                )
            )
    if tested and "TLS 1.2" not in accepted and "TLS 1.3" not in accepted:
        findings.append(
            Finding(
                title="Nenhum protocolo TLS moderno aceito",
                severity="high",
                detail="O servidor nao completou handshake com TLS 1.2/1.3.",
                recommendation="Atualize a configuracao TLS; use apenas TLS 1.2 e 1.3.",
            )
        )

    bits = int(info.get("bits") or 0)
    if bits and bits < 128:
        findings.append(
            Finding(
                title="Cifra TLS fraca",
                severity="medium",
                detail=f"{info.get('cipher')} ({bits} bits).",
                recommendation="Desabilite cifras fracas e prefira AEAD (AES-GCM/ChaCha20).",
            )
        )

    if info.get("version") in {"TLSv1", "TLSv1.1"}:
        findings.append(
            Finding(
                title=f"Versao negociada obsoleta: {info.get('version')}",
                severity="high",
                detail="O handshake padrao negociou um protocolo antigo.",
                recommendation="Desabilite protocolos antigos no servidor.",
            )
        )

    if not tested:
        findings.append(
            Finding(
                title="Teste de protocolos nao executado",
                severity="info",
                detail="OpenSSL nao foi encontrado; a verificacao de TLS 1.0/1.1/1.2/1.3 foi pulada.",
                recommendation="Instale com: pkg install openssl",
            )
        )
    return findings


def run(target: str, port: int | None = None) -> RunResult:
    result = RunResult(tool=TOOL, target=target)
    try:
        host, parsed_port = parse_target(target, default_port=port or 443)
    except ValueError as exc:
        result.add(Finding(title="Alvo invalido", severity="info", detail=str(exc)))
        return result
    if not host:
        result.add(Finding(title="Host vazio", severity="info", detail="Informe host:porta ou uma URL https."))
        return result

    checked = scope.check(host)
    port = port or parsed_port
    result.target = f"{checked.host}:{port}"
    result.raw["host"] = checked.host
    result.raw["ips"] = checked.ips
    result.raw["port"] = port

    info = inspect(checked.host, port)
    result.raw.update({key: value for key, value in info.items() if key != "cert"})
    result.raw["cert"] = info.get("cert", {})

    probes = {name: probe_protocol(checked.host, port, flag) for flag, name in PROTOCOLS}
    result.raw["protocols"] = probes

    for finding in analyze(checked.host, info, probes):
        result.add(finding)

    if info.get("error") and not info.get("version"):
        result.notes.append(
            "Nao foi possivel concluir o handshake. Confirme host/porta e se o servico aceita TLS."
        )
    result.notes.append(
        "Somente handshakes TLS foram feitos; nenhuma requisicao HTTP ou payload de aplicacao foi enviado."
    )
    result.notes.append(
        f"Alvo {checked.host} ({', '.join(checked.ips)}) via {checked.basis}."
    )
    return result
