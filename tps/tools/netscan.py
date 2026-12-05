"""Varredura de portas e servicos com nmap (modo connect, nao intrusivo)."""

from __future__ import annotations

import ipaddress
import re
import xml.etree.ElementTree as ET
from typing import Any

from .. import config, scope
from ..util import Finding, RunResult, run_cmd, which

TOOL = "scan"


def _nmap_command(
    ips: list[str],
    ports: str | None,
    top_ports: int,
    version: bool,
    nse_safe: bool,
    ipv6: bool = False,
) -> list[str]:
    cmd = ["nmap", "-sT", "-Pn", "-T3", "--reason", "-oX", "-"]
    if ipv6:
        cmd.append("-6")
    if ports:
        cmd += ["-p", ports]
    else:
        cmd += ["--top-ports", str(top_ports)]
    if version:
        cmd += ["-sV", "--version-light"]
    if nse_safe:
        cmd += ["--script", "safe"]
    cmd += ["--host-timeout", "120s"]
    cmd += ips
    return cmd


def parse_xml(xml_text: str) -> dict[str, Any]:
    """Converte a saida XML do nmap em um dicionario simples."""
    root = ET.fromstring(xml_text)
    hosts: list[dict[str, Any]] = []
    for host in root.findall("host"):
        status_el = host.find("status")
        status = status_el.get("state", "unknown") if status_el is not None else "unknown"
        addresses = [
            {
                "ip": addr.get("addr"),
                "type": addr.get("addrtype"),
                "vendor": addr.get("vendor", ""),
            }
            for addr in host.findall("address")
        ]
        hostnames = [h.get("name") for h in host.findall("hostnames/hostname") if h.get("name")]
        ports: list[dict[str, Any]] = []
        for port in host.findall("ports/port"):
            state_el = port.find("state")
            service_el = port.find("service")
            service = {}
            if service_el is not None:
                service = {
                    "name": service_el.get("name", ""),
                    "product": service_el.get("product", ""),
                    "version": service_el.get("version", ""),
                    "extrainfo": service_el.get("extrainfo", ""),
                    "tunnel": service_el.get("tunnel", ""),
                    "cpe": [c.text for c in service_el.findall("cpe") if c.text],
                }
            scripts = {
                script.get("id", "?"): (script.get("output") or "").strip()
                for script in port.findall("script")
            }
            ports.append(
                {
                    "port": int(port.get("portid", "0")),
                    "protocol": port.get("protocol", "tcp"),
                    "state": state_el.get("state") if state_el is not None else "unknown",
                    "service": service,
                    "scripts": scripts,
                }
            )
        hosts.append(
            {
                "status": status,
                "addresses": addresses,
                "hostnames": hostnames,
                "ports": sorted(ports, key=lambda p: p["port"]),
            }
        )
    return {"hosts": hosts}


def _service_label(service: dict[str, Any]) -> str:
    parts = [service.get("product") or service.get("name") or "desconhecido"]
    if service.get("version"):
        parts.append(service["version"])
    if service.get("extrainfo"):
        parts.append(f"({service['extrainfo']})")
    return " ".join(parts)


def run(target: str, ports: str | None = None, top_ports: int | None = None, nse_safe: bool = False) -> RunResult:
    checked = scope.check(target)
    result = RunResult(tool=TOOL, target=str(checked))

    if ports and not re.fullmatch(r"[0-9,\-]+", ports):
        result.add(
            Finding(
                title="Especificacao de portas invalida",
                severity="info",
                detail="Use apenas numeros, virgulas e hifens (ex: 22,80,443 ou 1-1024).",
            )
        )
        return result

    binary = which("nmap")
    if not binary:
        result.add(
            Finding(
                title="nmap nao encontrado",
                severity="info",
                detail="Instale com: pkg install nmap",
            )
        )
        return result

    cfg = config.load_config()["nmap"]
    top = top_ports or int(cfg.get("top_ports", 100))
    version = bool(cfg.get("version_detection", True))
    timeout = int(cfg.get("timeout", 240))

    v4_ips = [ip for ip in checked.ips if ipaddress.ip_address(ip).version == 4]
    v6_ips = [ip for ip in checked.ips if ipaddress.ip_address(ip).version == 6]
    batches: list[tuple[list[str], bool]] = []
    if v4_ips:
        batches.append((v4_ips, False))
    if v6_ips:
        batches.append((v6_ips, True))

    commands: list[str] = []
    merged_hosts: list[dict[str, Any]] = []
    for batch_ips, is_v6 in batches:
        cmd = _nmap_command(batch_ips, ports, top, version, nse_safe, ipv6=is_v6)
        commands.append(" ".join(cmd))
        try:
            proc = run_cmd(cmd, timeout=timeout)
        except Exception as exc:  # noqa: BLE001 - reportar falha de execucao local
            result.add(Finding(title="falha ao executar nmap", severity="info", detail=str(exc)))
            result.raw["command"] = commands[0]
            return result

        if proc.returncode != 0 and "<nmaprun" not in (proc.stdout or ""):
            result.add(
                Finding(
                    title="nmap falhou",
                    severity="info",
                    detail=(proc.stderr or proc.stdout or "sem saida").strip()[:800],
                )
            )
            result.raw["command"] = commands[-1]
            return result

        merged_hosts.extend(parse_xml(proc.stdout)["hosts"])

    result.raw["command"] = " ; ".join(commands)
    parsed = {"hosts": merged_hosts}
    result.raw.update(parsed)
    all_ips = ", ".join(ip["ip"] for host in parsed["hosts"] for ip in host["addresses"] if ip.get("ip"))
    exposure = "local" if all(scope.classify(ip) in {"loopback", "private", "unique-local", "link-local"} for ip in checked.ips) else "publico"

    if not parsed["hosts"]:
        result.add(
            Finding(
                title="Host sem resposta",
                severity="info",
                detail=f"{all_ips or target} nao respondeu aos testes TCP. Pode estar offline ou filtrando.",
            )
        )

    for host in parsed["hosts"]:
        addresses = ", ".join(
            f"{addr['ip']} ({addr['type']})" for addr in host["addresses"] if addr.get("ip")
        ) or target
        open_ports = [p for p in host["ports"] if p["state"] == "open"]
        if not open_ports:
            continue
        summary = ", ".join(f"{p['port']}/{p['protocol']}" for p in open_ports)
        result.add(
            Finding(
                title=f"Portas abertas em {addresses}",
                severity="info",
                detail=f"{len(open_ports)} porta(s): {summary}",
                evidence="\n".join(
                    f"{p['port']}/{p['protocol']}  {p['state']}  {_service_label(p['service'])}"
                    for p in open_ports
                ),
            )
        )
        for port in open_ports:
            risk = scope.RISKY_PORTS.get(port["port"])
            label = _service_label(port["service"])
            if risk:
                service_name, severity = risk
                result.add(
                    Finding(
                        title=f"{service_name} exposto na porta {port['port']}",
                        severity=severity,
                        detail=(
                            f"Servico {label} acessivel em {addresses}. "
                            f"Superficie de ataque classificada como {exposure}."
                        ),
                        evidence="\n".join(
                            line
                            for line in (
                                f"porta: {port['port']}/{port['protocol']}",
                                f"servico: {label}",
                                f"cpe: {', '.join(port['service'].get('cpe') or [])}" if port['service'].get('cpe') else "",
                                *(f"{sid}: {out[:400]}" for sid, out in port["scripts"].items()),
                            )
                            if line
                        ),
                        recommendation=_recommendation_for(port["port"], service_name),
                        refs=["https://www.cisa.gov/secure-our-world"],
                    )
                )
            elif port["port"] not in {80, 443}:
                result.add(
                    Finding(
                        title=f"Servico adicional na porta {port['port']}",
                        severity="low",
                        detail=f"{label} em {addresses}.",
                        recommendation="Confirme se o servico precisa estar exposto; caso contrario, feche a porta.",
                    )
                )

        for port in open_ports:
            cpe = (port["service"].get("cpe") or [None])[0]
            product = port["service"].get("product")
            version = port["service"].get("version")
            if product and version:
                query = f"{product} {version}"
                result.add(
                    Finding(
                        title=f"Versao identificada: {query}",
                        severity="info",
                        detail="Versoes expostas ajudam o atacante. Verifique vulnerabilidades conhecidas desta versao.",
                        evidence=f"tps cve \"{query}\"",
                        recommendation="Mantenha o servico atualizado e confirme a versao minima segura.",
                        refs=["https://nvd.nist.gov/"],
                    )
                )
                break
            if cpe:
                result.notes.append(f"CPE observado: {cpe}")
                break

    if exposure == "local":
        result.notes.append(
            "Alvo e local/privado: o risco fica restrito a sua rede, mas qualquer dispositivo na mesma rede ainda alcanca esses servicos."
        )
    else:
        result.notes.append("Alvo publico autorizado: trate a exposicao como potencialmente alcancavel pela internet.")

    if nse_safe:
        result.notes.append("Scripts NSE da categoria 'safe' foram usados; nenhum script intrusivo ou de exploracao foi executado.")

    _save_last_scan(result)
    return result


def _recommendation_for(port: int, service: str) -> str:
    mapping = {
        23: "Desative Telnet e use SSH. Telnet transmite credenciais em texto puro.",
        21: "Prefira SFTP/FTPS; se FTP for indispensavel, restrinja por firewall e use TLS.",
        445: "Restrinja SMB a hosts confiaveis; nunca exponha SMB a internet.",
        3389: "Coloque RDP atras de VPN/MFA e limite por firewall.",
        5900: "VNC sem TLS e alvo facil; use tunel SSH/VPN e senha forte.",
        3306: "Banco nao deve escutar em 0.0.0.0; vincule a 127.0.0.1 ou rede interna.",
        5432: "Restrinja pg_hba.conf e o bind_address; use TLS e firewall.",
        6379: "Redis sem autenticacao e critico: bind local, requirepass e firewall.",
        9200: "Elasticsearch exposto permite leitura/exclusao de indices; exija auth e TLS.",
        11211: "Memcached nao tem auth; nunca exponha fora do host local.",
        27017: "MongoDB exposto costuma indicar falta de auth; restrinja bindIp e use auth.",
        2375: "Docker API sem TLS equivale a root no host; nunca exponha.",
    }
    return mapping.get(port, f"Feche a porta {port} ou restrinja o acesso ao servico {service} por firewall/VPN.")


def _save_last_scan(result: RunResult) -> None:
    path = config.data_dir() / "last_scan.json"
    config.write_json(path, result.to_dict())


def discover(cidr: str) -> RunResult:
    """Descoberta de hosts por ping scan em faixa privada/autorizada (max /24)."""
    net = scope.check_cidr(cidr)
    result = RunResult(tool="discover", target=net)
    if not which("nmap"):
        result.add(Finding(title="nmap nao encontrado", severity="info", detail="Instale com: pkg install nmap"))
        return result

    is_v6 = ipaddress.ip_network(net).version == 6
    cmd = ["nmap", *(["-6"] if is_v6 else []), "-sn", "-T3", "-oX", "-", net]
    try:
        proc = run_cmd(cmd, timeout=180)
    except Exception as exc:  # noqa: BLE001
        result.add(Finding(title="Falha ao executar nmap", severity="info", detail=str(exc)))
        return result

    result.raw["command"] = " ".join(cmd)
    if "<nmaprun" not in (proc.stdout or ""):
        result.add(
            Finding(
                title="Descoberta falhou",
                severity="info",
                detail=(proc.stderr or proc.stdout or "sem saida").strip()[:600],
            )
        )
        return result

    parsed = parse_xml(proc.stdout)
    result.raw.update(parsed)
    alive = [host for host in parsed["hosts"] if host.get("status") == "up"]
    lines = []
    for host in alive:
        ip = next((a["ip"] for a in host["addresses"] if a.get("type") in {"ipv4", "ipv6"}), "")
        mac = next((a for a in host["addresses"] if a.get("type") == "mac"), None)
        name = ", ".join(host.get("hostnames") or [])
        parts = [ip or "?"]
        if name:
            parts.append(name)
        if mac:
            parts.append(f"{mac.get('ip')} {mac.get('vendor') or ''}".strip())
        lines.append("  ".join(parts))

    result.add(
        Finding(
            title=f"{len(alive)} dispositivo(s) ativo(s) na faixa",
            severity="info",
            detail=f"Descoberta em {net}. Inventarie o que for desconhecido.",
            evidence="\n".join(lines),
            recommendation="Confirme se cada dispositivo e conhecido; remova convidados/IoT da rede principal.",
        )
    )
    result.notes.append(
        "Ping scan nao encontra dispositivos que bloqueiam ICMP/ARP; ausencia nao prova ausencia do host."
    )
    return result

