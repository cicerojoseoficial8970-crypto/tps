"""Controle de escopo e autorizacao.

O TPS so toca em alvos que sejam:
  * loopback / rede privada / link-local (ambiente local do usuario), ou
  * explicitamente autorizados em ~/.tps/scope/authorized.json.

Qualquer outro destino (IP publico, CGNAT, multicast) e bloqueado antes
de qualquer ferramenta ser executada. A autorizacao registra data, IPs
resolvidos e motivo, para que o relatorio tenha trilha de auditoria.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from . import config
from .util import now_iso

# Redes consideradas do proprio usuario por padrao.
AUTO_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]

# Portas que merecem atencao quando expostas em rede.
RISKY_PORTS: dict[int, tuple[str, str]] = {
    21: ("FTP", "medium"),
    22: ("SSH", "info"),
    23: ("Telnet", "critical"),
    25: ("SMTP", "low"),
    53: ("DNS", "low"),
    111: ("rpcbind", "medium"),
    135: ("MS RPC", "medium"),
    139: ("NetBIOS", "high"),
    445: ("SMB", "high"),
    1433: ("MSSQL", "high"),
    1521: ("Oracle DB", "high"),
    2375: ("Docker API", "critical"),
    2376: ("Docker TLS", "medium"),
    3306: ("MySQL", "high"),
    3389: ("RDP", "high"),
    5432: ("PostgreSQL", "high"),
    5900: ("VNC", "high"),
    6379: ("Redis", "critical"),
    8080: ("HTTP alt", "low"),
    8443: ("HTTPS alt", "low"),
    9200: ("Elasticsearch", "critical"),
    11211: ("Memcached", "critical"),
    27017: ("MongoDB", "critical"),
}


class AuthorizationError(RuntimeError):
    """Alvo fora do escopo autorizado."""


@dataclass
class Target:
    host: str
    ips: list[str]
    basis: str

    def __str__(self) -> str:
        return f"{self.host} ({', '.join(self.ips)})"


def normalize_host(target: str) -> str:
    """Aceita host, host:porta ou URL e devolve apenas o host."""
    value = target.strip()
    if "://" in value:
        value = urlparse(value).hostname or ""
    if not value:
        raise AuthorizationError("alvo vazio")
    # IPv6 literal entre colchetes: [::1]:8080
    if value.startswith("["):
        value = value[1 : value.find("]")] if "]" in value else value[1:]
    elif value.count(":") == 1:
        host, _, port = value.rpartition(":")
        if port.isdigit():
            value = host
    return value.rstrip(".").lower()


def resolve(target: str) -> list[str]:
    """Resolve um host para IPs unicos, preservando a ordem."""
    host = normalize_host(target)
    if "/" in host:
        try:
            network = ipaddress.ip_network(host, strict=False)
        except ValueError as exc:
            raise AuthorizationError(f"CIDR invalido: {host!r}") from exc
        return [str(network.network_address)]
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise AuthorizationError(f"nao foi possivel resolver {host!r}: {exc}") from exc
    ips: list[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise AuthorizationError(f"nenhum IP encontrado para {host!r}")
    return ips


def _address(ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return addr.ipv4_mapped
    return addr


def classify(ip: str) -> str:
    addr = _address(ip)
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link-local"
    if any(addr in net for net in AUTO_NETWORKS if net.version == addr.version):
        return "private" if addr.version == 4 else "unique-local"
    if addr.is_multicast:
        return "multicast"
    if addr.is_unspecified:
        return "unspecified"
    if addr.is_reserved:
        return "reserved"
    return "public"


def is_auto_authorized(ip: str) -> bool:
    return classify(ip) in {"loopback", "private", "unique-local", "link-local"}


def _scope_path():
    return config.data_dir() / "scope" / "authorized.json"


def load_scope() -> dict[str, Any]:
    data = config.read_json(_scope_path(), {"entries": []})
    if not isinstance(data.get("entries"), list):
        data = {"entries": []}
    return data


def save_scope(data: dict[str, Any]) -> None:
    config.write_json(_scope_path(), data)


def _entry_matches(entry: dict[str, Any], host: str, ips: list[str]) -> bool:
    target = str(entry.get("target", "")).strip().lower()
    if not target:
        return False
    if target == host and entry.get("kind") != "ip":
        return True
    if "/" in target:
        try:
            net = ipaddress.ip_network(target, strict=False)
        except ValueError:
            return False
        if not ips:
            return target == host
        return all(_address(ip) in net for ip in ips)
    if target in ips:
        return True
    stored = entry.get("ips") or []
    return bool(stored) and set(stored) == set(ips)


def check(target: str) -> Target:
    """Valida o alvo. Levanta AuthorizationError se estiver fora do escopo."""
    host = normalize_host(target)
    ips = resolve(host)
    if all(is_auto_authorized(ip) for ip in ips):
        return Target(host=host, ips=ips, basis="rede local/loopback")

    for entry in load_scope().get("entries", []):
        if _entry_matches(entry, host, ips):
            reason = entry.get("reason", "sem motivo registrado")
            return Target(host=host, ips=ips, basis=f"autorizado em {entry.get('added_at', '?')}: {reason}")

    blocked = ", ".join(f"{ip} ({classify(ip)})" for ip in ips)
    raise AuthorizationError(
        f"alvo fora do escopo: {host} -> {blocked}.\n"
        "O TPS so opera em loopback/rede privada ou em alvos que voce autorizou.\n"
        f"Se o alvo e seu ou voce tem autorizacao escrita, rode antes:\n"
        f"  tps authorize {host} --reason \"sou o dono / autorizacao escrita\"\n"
        "Nunca use em redes ou sistemas de terceiros sem permissao."
    )


def authorize(target: str, reason: str) -> dict[str, Any]:
    reason = reason.strip()
    if len(reason) < 8:
        raise AuthorizationError("informe um motivo com pelo menos 8 caracteres (ex: 'sou o dono do lab')")
    host = normalize_host(target)
    if "/" in host:
        try:
            net = ipaddress.ip_network(host, strict=False)
        except ValueError as exc:
            raise AuthorizationError(f"faixa CIDR invalida: {host}") from exc
        host = str(net)
        ips: list[str] = []
        kind = "cidr"
    else:
        ips = resolve(host)
        try:
            ipaddress.ip_address(host)
            kind = "ip"
        except ValueError:
            kind = "host"
    if ips and all(is_auto_authorized(ip) for ip in ips):
        raise AuthorizationError(f"{host} ja esta coberto como rede local/loopback")

    scope = load_scope()
    for entry in scope["entries"]:
        if _entry_matches(entry, host, ips):
            entry["reason"] = reason
            entry["added_at"] = now_iso()
            save_scope(scope)
            return entry

    entry = {
        "target": host,
        "kind": kind,
        "ips": ips,
        "reason": reason,
        "added_at": now_iso(),
    }
    scope["entries"].append(entry)
    save_scope(scope)
    return entry


def check_strict(target: str) -> Target:
    """Exige autorizacao explicita em ~/.tps/scope/authorized.json.

    Usado por ferramentas intrusivas. Rede privada sozinha nao basta aqui:
    o usuario precisa registrar o alvo e o motivo.
    """
    host = normalize_host(target)
    ips = resolve(host)
    for entry in load_scope().get("entries", []):
        if _entry_matches(entry, host, ips):
            reason = entry.get("reason", "sem motivo registrado")
            return Target(host=host, ips=ips, basis=f"autorizado em {entry.get('added_at', '?')}: {reason}")
    raise AuthorizationError(
        f"ferramenta intrusiva exige autorizacao explicita para {host}.\n"
        "Rede privada/loopback nao basta para fuzzing, forca bruta ou scanners agressivos.\n"
        f"Se o alvo e seu ou voce tem autorizacao escrita, rode antes:\n"
        f"  tps authorize {host} --reason \"sou o dono do lab / autorizacao escrita\""
    )


def revoke(target: str) -> int:
    host = normalize_host(target)
    candidates = {host, target.strip().lower()}
    if "/" in host:
        try:
            candidates.add(str(ipaddress.ip_network(host, strict=False)))
        except ValueError:
            pass
    scope = load_scope()
    before = len(scope["entries"])
    scope["entries"] = [
        entry
        for entry in scope["entries"]
        if str(entry.get("target", "")).lower() not in candidates
    ]
    save_scope(scope)
    return before - len(scope["entries"])


def check_cidr(cidr: str) -> str:
    """Valida uma faixa para descoberta de hosts (limite de tamanho)."""
    try:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError as exc:
        raise AuthorizationError(f"faixa CIDR invalida: {cidr}") from exc
    max_prefix = 24 if net.version == 4 else 120
    if net.prefixlen < max_prefix:
        raise AuthorizationError(
            f"faixa muito ampla: {net}. Use no maximo /{max_prefix} para descoberta local."
        )
    if all(is_auto_authorized(str(ip)) for ip in net):
        return str(net)

    for entry in load_scope().get("entries", []):
        target = str(entry.get("target", "")).lower()
        if target == str(net) or target == cidr.strip().lower():
            return str(net)
    raise AuthorizationError(
        f"faixa fora do escopo: {net}.\n"
        f"Para autorizar: tps authorize {net} --reason \"minha rede/laboratorio\""
    )


def describe_entry(entry: dict[str, Any]) -> str:
    return (
        f"{entry.get('target')}  [{entry.get('kind', 'host')}]  "
        f"ips={','.join(entry.get('ips') or []) or '-'}  "
        f"{entry.get('added_at', '?')}  motivo={entry.get('reason', '-')}"
    )
