"""Persistencia e renderizacao dos relatorios em Markdown/JSON."""

from __future__ import annotations

import json
from pathlib import Path

from . import config
from .util import RunResult, SEVERITY_ORDER, now_iso, slugify

SEVERITY_LABEL = {
    "critical": "Critico",
    "high": "Alto",
    "medium": "Medio",
    "low": "Baixo",
    "info": "Informativo",
}


def render_markdown(result: RunResult) -> str:
    counts = result.counts()
    lines: list[str] = [
        f"# Relatorio TPS - {result.tool}",
        "",
        f"- **Alvo:** `{result.target}`",
        f"- **Ferramenta:** `{result.tool}`",
        f"- **Executado em:** {result.started}",
        f"- **Gerado em:** {now_iso()}",
        f"- **Achados:** {len(result.findings)}",
        "",
        "| Severidade | Quantidade |",
        "|---|---:|",
    ]
    for severity in ("critical", "high", "medium", "low", "info"):
        lines.append(f"| {SEVERITY_LABEL[severity]} | {counts[severity]} |")

    lines += ["", "## Achados", ""]
    if not result.findings:
        lines.append("Nenhum achado na superficie verificada.")
    for finding in result.sorted_findings():
        lines += [
            f"### [{SEVERITY_LABEL[finding.severity]}] {finding.title}",
            "",
            f"`{finding.id}`",
            "",
        ]
        if finding.detail:
            lines += [finding.detail, ""]
        if finding.evidence:
            lines += ["```text", finding.evidence.strip(), "```", ""]
        if finding.recommendation:
            lines += [f"**Recomendacao:** {finding.recommendation}", ""]
        if finding.refs:
            lines += ["**Referencias:**", ""]
            lines += [f"- {ref}" for ref in finding.refs]
            lines.append("")

    if result.notes:
        lines += ["## Notas", ""]
        lines += [f"- {note}" for note in result.notes]
        lines.append("")

    lines += [
        "---",
        "",
        "Relatorio gerado pelo TPS para uso defensivo em alvos proprios ou autorizados. "
        "Achados automaticos nao substituem validacao manual. Nao use este material para "
        "acessar sistemas de terceiros.",
        "",
    ]
    return "\n".join(lines)


def save_run(result: RunResult) -> Path:
    base = config.ensure_dirs()
    folder = base / "runs" / f"{result.started.replace(':', '').replace('-', '')}-{result.tool}-{slugify(result.target)}"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "findings.json").write_text(
        json.dumps(result.to_dict(), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    (folder / "report.md").write_text(render_markdown(result), encoding="utf-8")
    config.write_json(
        base / "last_run.json",
        {
            "path": str(folder),
            "tool": result.tool,
            "target": result.target,
            "started": result.started,
        },
    )
    return folder


def last_run_path() -> Path | None:
    data = config.read_json(config.data_dir() / "last_run.json", None)
    if not data:
        return None
    path = Path(str(data.get("path", "")))
    return path if path.is_dir() else None


def rerender_last() -> Path | None:
    folder = last_run_path()
    if not folder:
        return None
    payload = config.read_json(folder / "findings.json", None)
    if not payload:
        return None
    from .util import Finding

    findings = []
    for item in payload.get("findings", []):
        item = dict(item)
        item.pop("id", None)
        findings.append(Finding(**item))
    result = RunResult(
        tool=payload.get("tool", "?"),
        target=payload.get("target", "?"),
        started=payload.get("started", now_iso()),
        findings=findings,
        raw=payload.get("raw", {}),
        notes=payload.get("notes", []),
    )
    for index, finding in enumerate(result.sorted_findings(), start=1):
        finding.id = f"{result.tool}-{index:02d}"
    (folder / "report.md").write_text(render_markdown(result), encoding="utf-8")
    return folder / "report.md"


def severity_at_least(findings: list, threshold: str) -> bool:
    limit = SEVERITY_ORDER[threshold]
    return any(SEVERITY_ORDER[f.severity] >= limit for f in findings)
