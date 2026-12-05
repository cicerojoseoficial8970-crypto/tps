"""Adaptador opcional para Metasploit em modo somente verificacao.

Regras:
  * apenas modulos auxiliary/scanner/*
  * apenas alvos autorizados (scope.check)
  * apenas o comando `check`; nunca `run`/`exploit`
  * uma thread, sem payload, sem persistencia

Em Termux o Metasploit nao e empacotado oficialmente. Este modulo so
funciona se `msfconsole` existir (ex: proot-distro com Kali), e serve para
confirmar achados em laboratorio.
"""

from __future__ import annotations

import re

from .. import scope
from ..util import Finding, RunResult, run_cmd, which

TOOL = "msf-check"
MODULE_RE = re.compile(r"^auxiliary/scanner/[a-z0-9_]+(/[a-z0-9_]+)*$")


def run(target: str, module: str) -> RunResult:
    checked = scope.check(target)
    result = RunResult(tool=TOOL, target=f"{checked} :: {module}")

    if not MODULE_RE.match(module):
        result.add(
            Finding(
                title="Modulo nao permitido",
                severity="info",
                detail=(
                    "O TPS aceita apenas auxiliary/scanner/*. Modulos de exploit, payload, "
                    "persistencia ou pos-exploracao sao bloqueados por design."
                ),
                recommendation="Exemplo: auxiliary/scanner/ftp/ftp_version",
            )
        )
        return result

    if not which("msfconsole"):
        result.add(
            Finding(
                title="Metasploit nao instalado",
                severity="info",
                detail=(
                    "msfconsole nao foi encontrado neste Termux. O Metasploit nao e empacotado "
                    "oficialmente para Termux/Android."
                ),
                recommendation=(
                    "Use um laboratorio isolado: proot-distro com Kali Linux, uma VM local ou "
                    "uma plataforma de treino (TryHackMe/HackTheBox). O TPS continua util sem ele."
                ),
            )
        )
        return result

    ip = checked.ips[0]
    resource = (
        f"use {module}; "
        f"set RHOSTS {ip}; "
        "set THREADS 1; "
        "set VERBOSE false; "
        "check; "
        "exit -y"
    )
    cmd = ["msfconsole", "-q", "-n", "-x", resource]
    result.raw["command"] = " ".join(cmd)

    try:
        proc = run_cmd(cmd, timeout=240)
    except Exception as exc:  # noqa: BLE001
        result.add(Finding(title="Falha ao executar msfconsole", severity="info", detail=str(exc)))
        return result

    output = (proc.stdout or "") + (proc.stderr or "")
    result.raw["output"] = output[-4000:]
    lowered = output.lower()
    if "the target is vulnerable" in lowered or "appears to be vulnerable" in lowered:
        severity = "high"
        title = f"Verificacao indicou vulnerabilidade ({module})"
    elif "the target is not exploitable" in lowered or "not vulnerable" in lowered:
        severity = "info"
        title = f"Verificacao nao indicou vulnerabilidade ({module})"
    elif "check failed" in lowered or "cannot reliably" in lowered:
        severity = "info"
        title = "Verificacao inconclusiva"
    else:
        severity = "info"
        title = "Saida da verificacao registrada"

    result.add(
        Finding(
            title=title,
            severity=severity,
            detail=f"Modulo auxiliar executado contra {ip} em modo check.",
            evidence=output.strip()[-1200:],
            recommendation=(
                "Se vulneravel, aplique a correcao do fornecedor e revalide. "
                "Este resultado precisa de confirmacao manual; nao e prova de exploracao."
            ),
        )
    )
    result.notes.append("Somente `check` foi executado. Nenhum exploit, payload ou sessao foi usado.")
    return result
