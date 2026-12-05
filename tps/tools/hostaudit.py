"""Auditoria local do dispositivo Termux/Android.

Verifica portas escutando, postura do Android, permissoes de chaves SSH e
configuracao do sshd local. Tudo somente leitura, sem alterar o sistema.
"""

from __future__ import annotations

import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .. import scope
from ..util import Finding, RunResult, run_cmd, which

TOOL = "audit"


def parse_ss(text: str) -> list[dict[str, Any]]:
    """Interpreta `ss -tulnH`."""
    sockets: list[dict[str, Any]] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        netid, state, _recv, _send, local = parts[0], parts[1], parts[2], parts[3], parts[4]
        address, port = _split_address(local)
        if port is None:
            continue
        wildcard = address in {"0.0.0.0", "::", "*", ""}
        sockets.append(
            {
                "protocol": netid,
                "state": state,
                "address": address,
                "port": port,
                "wildcard": wildcard,
            }
        )
    return sockets


def _split_address(local: str) -> tuple[str, int | None]:
    if local.startswith("["):
        end = local.find("]")
        if end == -1:
            return local, None
        address = local[1:end]
        rest = local[end + 1 :].lstrip(":")
        port = rest.split(":")[0]
        return address, int(port) if port.isdigit() else None
    host, sep, port = local.rpartition(":")
    if not sep or not port.isdigit():
        return local, None
    return host or "*", int(port)


def _getprop(name: str) -> str:
    if not which("getprop"):
        return ""
    try:
        return run_cmd(["getprop", name], timeout=10).stdout.strip()
    except Exception:  # noqa: BLE001
        return ""


def _android_checks(result: RunResult) -> None:
    patch = _getprop("ro.build.version.security_patch")
    if patch:
        try:
            when = datetime.strptime(patch, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            age = (datetime.now(timezone.utc) - when).days
            if age > 365:
                result.add(
                    Finding(
                        title="Patch de seguranca do Android muito antigo",
                        severity="high",
                        detail=f"Ultimo patch: {patch} ({age} dias).",
                        recommendation="Atualize o sistema pelo fabricante; patches fecham falhas exploradas ativamente.",
                    )
                )
            elif age > 120:
                result.add(
                    Finding(
                        title="Patch de seguranca do Android desatualizado",
                        severity="medium",
                        detail=f"Ultimo patch: {patch} ({age} dias).",
                        recommendation="Verifique atualizacoes do sistema.",
                    )
                )
            else:
                result.add(
                    Finding(
                        title="Patch de seguranca do Android em dia",
                        severity="info",
                        detail=f"Ultimo patch: {patch} ({age} dias).",
                    )
                )
        except ValueError:
            pass

    if _getprop("ro.secure") == "0":
        result.add(
            Finding(
                title="Sistema Android com ro.secure=0",
                severity="critical",
                detail="Indica build insegura/permissiva, tipica de imagem modificada.",
                recommendation="Use uma build oficial e sem modificacoes de seguranca.",
            )
        )
    if _getprop("ro.debuggable") == "1":
        result.add(
            Finding(
                title="Android com depuracao habilitada (ro.debuggable=1)",
                severity="high",
                detail="Build permite depuracao de processos e eleva risco de acesso local indevido.",
                recommendation="Use build de producao; desative depuracao USB quando nao estiver desenvolvendo.",
            )
        )
    tags = _getprop("ro.build.tags")
    if "test-keys" in tags:
        result.add(
            Finding(
                title="Android assinado com test-keys",
                severity="high",
                detail="Build de teste, sem as chaves de producao do fabricante.",
                recommendation="Instale uma build oficial assinada.",
            )
        )
    build_type = _getprop("ro.build.type")
    if build_type in {"userdebug", "eng"}:
        result.add(
            Finding(
                title=f"Build Android do tipo {build_type}",
                severity="medium",
                detail="Builds userdebug/eng expoem recursos de desenvolvimento.",
                recommendation="Prefira build do tipo 'user' no uso diario.",
            )
        )


def _ssh_checks(result: RunResult) -> None:
    ssh_dir = Path.home() / ".ssh"
    if ssh_dir.is_dir():
        mode = stat.S_IMODE(ssh_dir.stat().st_mode)
        if mode & 0o077:
            result.add(
                Finding(
                    title="Diretorio ~/.ssh com permissoes abertas",
                    severity="medium",
                    detail=f"Modo atual: {oct(mode)}. Outros usuarios do dispositivo podem listar as chaves.",
                    recommendation="Execute: chmod 700 ~/.ssh",
                )
            )
        for key_name in ("id_rsa", "id_ecdsa", "id_ed25519", "authorized_keys"):
            key = ssh_dir / key_name
            if not key.exists():
                continue
            mode = stat.S_IMODE(key.stat().st_mode)
            if mode & 0o077:
                severity = "high" if key_name.startswith("id_") else "medium"
                result.add(
                    Finding(
                        title=f"{key_name} com permissoes abertas",
                        severity=severity,
                        detail=f"Modo atual: {oct(mode)}.",
                        recommendation=f"Execute: chmod 600 ~/.ssh/{key_name}",
                    )
                )

    sshd = Path("/data/data/com.termux/files/usr/etc/ssh/sshd_config")
    if sshd.exists():
        try:
            text = sshd.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return
        active = {
            line.split()[0].lower(): " ".join(line.split()[1:])
            for line in text.splitlines()
            if line.strip() and not line.strip().startswith("#") and len(line.split()) > 1
        }
        if active.get("permitrootlogin", "").lower() == "yes":
            result.add(
                Finding(
                    title="sshd permite login direto de root",
                    severity="high",
                    detail="PermitRootLogin yes.",
                    recommendation="Use PermitRootLogin no e entre com usuario comum + sudo.",
                )
            )
        if active.get("passwordauthentication", "").lower() == "yes":
            result.add(
                Finding(
                    title="sshd aceita autenticacao por senha",
                    severity="medium",
                    detail="PasswordAuthentication yes.",
                    recommendation="Prefira chaves SSH; se usar senha, restrinja por firewall e use senha longa.",
                )
            )
        port = active.get("port", "8022")
        result.add(
            Finding(
                title=f"sshd configurado na porta {port}",
                severity="info",
                detail="Confirme se o sshd precisa estar ativo e restrito a rede local.",
                recommendation="Mantenha o sshd desligado quando nao estiver em uso.",
            )
        )


def _updates_check(result: RunResult) -> None:
    if not which("pkg"):
        return
    try:
        proc = run_cmd(["pkg", "list-upgradable"], timeout=90)
        lines = [line for line in proc.stdout.splitlines() if "/" in line]
        if lines:
            result.add(
                Finding(
                    title=f"{len(lines)} pacote(s) Termux desatualizados",
                    severity="medium",
                    detail="Pacotes antigos podem conter vulnerabilidades conhecidas.",
                    evidence="\n".join(lines[:20]),
                    recommendation="Execute: pkg update && pkg upgrade",
                )
            )
    except Exception:  # noqa: BLE001 - consulta de atualizacao e opcional
        result.notes.append("Nao foi possivel consultar pacotes atualizaveis (rede/apt indisponivel).")


def run(include_updates: bool = False) -> RunResult:
    result = RunResult(tool=TOOL, target="localhost (este dispositivo)")

    if which("ss"):
        try:
            proc = run_cmd(["ss", "-tulnH"], timeout=20)
            sockets = parse_ss(proc.stdout)
            if "Permission denied" in (proc.stderr or "") and not sockets:
                result.add(
                    Finding(
                        title="Enumeracao de sockets bloqueada pelo Android",
                        severity="info",
                        detail=(
                            "O Android 16 nega acesso a netlink e /proc/net para apps sem root, "
                            "entao o TPS nao consegue listar todos os servicos escutando."
                        ),
                        recommendation=(
                            "Use `tps scan 127.0.0.1 --ports 1-10000` para descobrir portas locais "
                            "por conexao TCP, e confira manualmente os servicos que voce iniciou no Termux."
                        ),
                    )
                )
                result.notes.append(
                    "Sem root nao ha como enumerar sockets de outros apps. Isso e uma limitacao do Android, "
                    "nao um indicativo de que nao existem portas abertas."
                )
        except Exception as exc:  # noqa: BLE001
            sockets = []
            result.notes.append(f"Falha ao ler sockets com ss: {exc}")
    else:
        sockets = []
        result.notes.append("Comando ss indisponivel; instalacao de iproute2 recomendada.")

    result.raw["listening"] = sockets
    wildcard = [s for s in sockets if s["wildcard"]]
    risky = []
    benign = []
    for sock in wildcard:
        risk = scope.RISKY_PORTS.get(sock["port"])
        if risk:
            service, severity = risk
            risky.append(sock)
            result.add(
                Finding(
                    title=f"{service} escutando em todas as interfaces",
                    severity=severity,
                    detail=(
                        f"{sock['protocol']} {sock['address']}:{sock['port']} esta acessivel por qualquer "
                        "interface de rede, nao apenas localhost."
                    ),
                    recommendation=(
                        f"Vincule o servico a 127.0.0.1 se for uso local, ou restrinja a porta {sock['port']} "
                        "por firewall/VPN."
                    ),
                )
            )
        elif sock["port"] not in {80, 443, 8022}:
            benign.append(sock)

    if benign:
        result.add(
            Finding(
                title="Servicos adicionais expostos em todas as interfaces",
                severity="low",
                detail=", ".join(f"{s['protocol']}:{s['port']}" for s in benign),
                recommendation="Revise se cada servico precisa aceitar conexoes de fora do dispositivo.",
            )
        )

    local_only = [s for s in sockets if not s["wildcard"]]
    if local_only:
        result.add(
            Finding(
                title="Servicos restritos a localhost",
                severity="info",
                detail=", ".join(f"{s['protocol']}:{s['port']}" for s in local_only),
            )
        )

    _android_checks(result)
    _ssh_checks(result)
    if include_updates:
        _updates_check(result)

    if os.geteuid() != 0:
        result.notes.append(
            "Execucao sem root: o TPS pode nao enxergar sockets de outros aplicativos do Android. "
            "Nao e necessario root para esta auditoria."
        )
    return result
