"""Informacoes da rede local do dispositivo: interfaces, rotas, DNS e sockets.

Somente leitura. Nao envia trafego para a rede, exceto a consulta opcional
de IP publico (servico externo api.ipify.org), desativada por padrao.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from .. import config, scope
from ..util import Finding, RunResult, run_cmd, which
from .hostaudit import parse_ss

TOOL = "netinfo"


def _run(args: list[str], timeout: int = 15) -> str:
    try:
        return run_cmd(args, timeout=timeout).stdout.strip()
    except Exception as exc:  # noqa: BLE001
        return f"(falhou: {exc})"


def _getprop(name: str) -> str:
    if not which("getprop"):
        return ""
    return _run(["getprop", name], timeout=8)


def parse_ifconfig(text: str) -> list[dict[str, Any]]:
    """Interpreta a saida do `ifconfig` como fallback quando netlink esta bloqueado."""
    interfaces: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in text.splitlines():
        if not line.strip():
            continue
        if not line[0].isspace():
            name = line.split(":", 1)[0].split()[0]
            upper = line.upper()
            state = "UP" if "<UP" in upper or ",UP" in upper else "DOWN"
            current = {"name": name, "state": state, "addresses": []}
            interfaces.append(current)
            continue
        if current is None:
            continue
        stripped = line.strip()
        m4 = re.search(r"\binet\s+(?:addr:)?([0-9.]+)(?:.*?\b(?:netmask|Mask:)\s*([0-9.]+))?", stripped)
        if m4:
            addr, mask = m4.group(1), m4.group(2)
            if mask:
                try:
                    prefix = ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
                    addr = f"{addr}/{prefix}"
                except ValueError:
                    pass
            if addr not in current["addresses"]:
                current["addresses"].append(addr)
        m6 = re.search(r"\binet6\s+(?:addr:\s*)?([0-9a-fA-F:]+)(?:/(\d+))?(?:.*?\bprefixlen\s+(\d+))?", stripped)
        if m6:
            addr = m6.group(1)
            prefix = m6.group(2) or m6.group(3)
            formatted = f"{addr}/{prefix}" if prefix else addr
            if formatted not in current["addresses"]:
                current["addresses"].append(formatted)
    return interfaces


def _interfaces() -> list[dict[str, Any]]:
    text = _run(["ip", "-brief", "addr"])
    interfaces: list[dict[str, Any]] = []
    if not text.startswith("(falhou") and text:
        for line in text.splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            name = parts[0]
            state = parts[1]
            addresses = [part for part in parts[2:] if "/" in part or ":" in part]
            interfaces.append({"name": name, "state": state, "addresses": addresses})
        return interfaces
    if which("ifconfig"):
        fallback = _run(["ifconfig"])
        if fallback and not fallback.startswith("(falhou"):
            return parse_ifconfig(fallback)
    return interfaces


def _routes() -> list[str]:
    text = _run(["ip", "route"])
    if text.startswith("(falhou"):
        return []
    return [line for line in text.splitlines() if line.strip()]


def _public_ip(timeout: int = 10) -> tuple[str, str]:
    import urllib.request

    request = urllib.request.Request(
        "https://api.ipify.org?format=json",
        headers={"User-Agent": config.load_config()["web"]["user_agent"]},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            import json

            data = json.loads(response.read().decode("utf-8"))
        return str(data.get("ip", "")), ""
    except Exception as exc:  # noqa: BLE001
        return "", str(exc)


def run(public: bool = False) -> RunResult:
    result = RunResult(tool=TOOL, target="rede local deste dispositivo")

    interfaces = _interfaces()
    routes = _routes()
    result.raw["interfaces"] = interfaces
    result.raw["routes"] = routes

    if not interfaces:
        result.add(
            Finding(
                title="Nao foi possivel ler as interfaces de rede",
                severity="info",
                detail=(
                    "`ip -brief addr` existe, mas retornou vazio. O Android pode restringir "
                    "/proc/net e netlink para apps sem root."
                ),
                recommendation=(
                    "Rode `tps scan 127.0.0.1` para testar sockets locais e `tps discover` "
                    "para a rede; para leitura completa, use root ou um terminal de sistema."
                ),
            )
        )
        if not which("ip"):
            result.notes.append("Instale/atualize iproute2 com: pkg install iproute2")

    private_addresses = [
        address
        for interface in interfaces
        for address in interface["addresses"]
        if address.startswith(("10.", "192.168.", "172.")) or ":" in address
    ]
    if interfaces:
        result.add(
            Finding(
                title=f"{len(interfaces)} interface(s) de rede",
                severity="info",
                evidence="\n".join(
                    f"{item['name']}: {item['state']} {' '.join(item['addresses']) or '-'}"
                    for item in interfaces
                ),
            )
        )

    default_route = next((route for route in routes if route.startswith("default")), "")
    if default_route:
        result.add(
            Finding(
                title="Rota padrao",
                severity="info",
                detail=default_route,
            )
        )
    else:
        result.notes.append("Nenhuma rota padrao visivel; o dispositivo pode estar offline ou sem permissao.")

    if public:
        ip, error = _public_ip()
        result.raw["public_ip"] = ip
        if ip:
            result.add(
                Finding(
                    title="IP publico observado",
                    severity="info",
                    detail=f"{ip}. Se voce nao espera um IP fixo, isso e normal em redes moveis.",
                    recommendation="Evite expor servicos diretamente; use VPN/firewall e verifique o que esta publicado.",
                )
            )
        else:
            result.notes.append(f"Nao foi possivel descobrir o IP publico: {error}")

    if which("ss"):
        sockets = parse_ss(_run(["ss", "-tulnH"], timeout=20))
        if not sockets:
            result.add(
                Finding(
                    title="Nenhum socket local visivel",
                    severity="info",
                    detail=(
                        "`ss` respondeu sem linhas. Em Android sem root, a leitura de sockets "
                        "de outros apps costuma ser bloqueada; isso nao significa que nao ha servicos."
                    ),
                    recommendation="Valide com `tps scan 127.0.0.1` e, se necessario, use root.",
                )
            )
    else:
        sockets = []
        result.notes.append("`ss` indisponivel. Instale com: pkg install iproute2")
    result.raw["listening"] = sockets

    wildcard = [sock for sock in sockets if sock.get("wildcard")]
    local_only = [sock for sock in sockets if not sock.get("wildcard")]
    if local_only:
        result.add(
            Finding(
                title="Sockets restritos a localhost",
                severity="info",
                evidence="\n".join(
                    f"{sock['protocol']} {sock['address']}:{sock['port']}" for sock in local_only[:20]
                ),
            )
        )
    for sock in wildcard:
        risk = scope.RISKY_PORTS.get(sock["port"])
        if risk:
            service, severity = risk
            result.add(
                Finding(
                    title=f"{service} acessivel em todas as interfaces",
                    severity=severity,
                    detail=(
                        f"{sock['protocol']} {sock['address']}:{sock['port']} pode ser alcancado por "
                        "qualquer dispositivo da rede local."
                    ),
                    recommendation=f"Restrinja a porta {sock['port']} por firewall ou vincule a 127.0.0.1.",
                )
            )
        else:
            result.add(
                Finding(
                    title=f"Servico escutando em todas as interfaces: {sock['port']}",
                    severity="low",
                    detail=f"{sock['protocol']} {sock['address']}:{sock['port']}.",
                    recommendation="Confirme se o servico precisa aceitar conexoes externas.",
                )
            )

    dns = [value for value in (_getprop("net.dns1"), _getprop("net.dns2"), _getprop("net.dns3")) if value]
    if dns:
        result.raw["dns"] = dns
        result.add(
            Finding(
                title="Resolvedores DNS do Android",
                severity="info",
                detail=", ".join(dns),
                recommendation="Se usa DNS privado, confirme no Android se o modo e automatico ou hostname.",
            )
        )

    result.notes.append("Leitura local apenas; a consulta de IP publico so ocorre com --public.")
    if private_addresses:
        result.notes.append(f"Enderecos privados detectados: {', '.join(private_addresses[:8])}")
    return result
