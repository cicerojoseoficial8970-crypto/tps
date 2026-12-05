"""Utilidades compartilhadas: cores, execucao de comandos e modelos de dados."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

_ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[31m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "blue": "\033[34m",
    "magenta": "\033[35m",
    "cyan": "\033[36m",
    "gray": "\033[90m",
}

_SEV_COLOR = {
    "info": "cyan",
    "low": "green",
    "medium": "yellow",
    "high": "red",
    "critical": "magenta",
}


def color_enabled() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TPS_COLOR") == "always":
        return True
    return sys.stdout.isatty()


def paint(text: str, style: str) -> str:
    if not color_enabled():
        return text
    code = _ANSI.get(style)
    return f"{code}{text}{_ANSI['reset']}" if code else text


def severity_tag(severity: str) -> str:
    sev = severity.lower()
    label = f" {sev.upper()} "
    return paint(label, _SEV_COLOR.get(sev, "gray"))


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def now_iso() -> str:
    return now_utc().strftime("%Y-%m-%dT%H:%M:%SZ")


def today_stamp() -> str:
    return now_utc().strftime("%Y%m%d-%H%M%S")


def slugify(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug or "run"


def which(binary: str) -> str | None:
    return shutil.which(binary)


def run_cmd(args: list[str], timeout: int = 60) -> subprocess.CompletedProcess[str]:
    """Executa um comando local e captura saida. Nunca usa shell=True."""
    env = dict(os.environ, LC_ALL="C", LANG="C")
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
        check=False,
    )


@dataclass
class Finding:
    """Um achado de seguranca com severidade e recomendacao."""

    title: str
    severity: str = "info"
    detail: str = ""
    evidence: str = ""
    recommendation: str = ""
    refs: list[str] = field(default_factory=list)
    id: str = ""

    def __post_init__(self) -> None:
        self.severity = self.severity.lower()
        if self.severity not in SEVERITY_ORDER:
            raise ValueError(f"severidade invalida: {self.severity}")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RunResult:
    """Resultado de uma execucao de ferramenta."""

    tool: str
    target: str
    started: str = field(default_factory=now_iso)
    findings: list[Finding] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    artifacts: list[str] = field(default_factory=list)

    def add(self, finding: Finding) -> None:
        finding.id = f"{self.tool}-{len(self.findings) + 1:02d}"
        self.findings.append(finding)

    def sorted_findings(self) -> list[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (-SEVERITY_ORDER[f.severity], f.title),
        )

    def counts(self) -> dict[str, int]:
        counts = {sev: 0 for sev in SEVERITY_ORDER}
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "target": self.target,
            "started": self.started,
            "findings": [f.to_dict() for f in self.findings],
            "raw": self.raw,
            "notes": self.notes,
            "artifacts": self.artifacts,
        }


def print_findings(result: RunResult) -> None:
    counts = result.counts()
    summary = " ".join(
        f"{severity_tag(sev)}={counts[sev]}" for sev in ("critical", "high", "medium", "low", "info")
    )
    print(f"\n{paint('Resumo:', 'bold')} {summary}")
    if not result.findings:
        print(paint("Nenhum achado. Nada relevante na superficie verificada.", "green"))
    else:
        for finding in result.sorted_findings():
            print(f"\n{severity_tag(finding.severity)} {paint(finding.title, 'bold')} [{finding.id}]")
            if finding.detail:
                print(f"  {finding.detail}")
            if finding.evidence:
                for line in finding.evidence.strip().splitlines():
                    print(f"  {paint(line, 'dim')}")
            if finding.recommendation:
                print(f"  {paint('Corrigir:', 'green')} {finding.recommendation}")
    for note in result.notes:
        print(f"\n{paint('Nota:', 'yellow')} {note}")
