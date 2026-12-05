"""Interface de linha de comando do TPS."""

from __future__ import annotations

import argparse
import json
import platform
import shlex
import subprocess
import sys

from . import __version__, assistant, config, registry, report, scope
from .connectors import manager as connector_manager
from .connectors import notify as connector_notify
from .tools import (
    cve,
    dnsaudit,
    hostaudit,
    msf,
    netinfo,
    netscan,
    tlsaudit,
    webaudit,
    whois_lookup,
)
from .util import RunResult, paint, print_findings, which

BANNER = r"""
  _____ ____  ____
 |_   _|  _ \/ ___|   TPS - Termux Protection Suite
   | | | |_) \___ \   auditoria defensiva e hardening
   | | |  __/ ___) |  uso apenas em alvos proprios/autorizados
   |_| |_|   |____/
"""

LEGAL_NOTE = (
    "O TPS e uma ferramenta defensiva. Use somente em dispositivos e redes que voce possui "
    "ou para os quais tem autorizacao escrita. Acessar sistemas de terceiros sem permissao e "
    "crime (Brasil: Lei 12.737/2012 e art. 154-A do Codigo Penal)."
)


def _common() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--json", action="store_true", help="saida em JSON")
    parser.add_argument(
        "--fail-on",
        choices=["none", "low", "medium", "high", "critical"],
        default="none",
        help="retorna codigo 1 se houver achado nesta severidade ou acima",
    )
    return parser


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tps",
        description="TPS - auditoria defensiva de seguranca para Termux/Android.",
        epilog=LEGAL_NOTE,
    )
    parser.add_argument("--version", action="version", version=f"tps {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    common = _common()

    p = sub.add_parser("init", parents=[common], help="prepara diretorios e verifica dependencias")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("scan", parents=[common], help="varre portas/servicos de um alvo autorizado")
    p.add_argument("target")
    p.add_argument("--ports", help="ex: 22,80,443 ou 1-1024")
    p.add_argument("--top-ports", type=int, help="quantidade de portas mais comuns (padrao 100)")
    p.add_argument("--nse-safe", action="store_true", help="usa scripts NSE da categoria safe")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("discover", parents=[common], help="descobre hosts ativos em faixa privada (/24 ou menor)")
    p.add_argument("cidr", help="ex: 192.168.0.0/24")
    p.set_defaults(func=cmd_discover)

    p = sub.add_parser("dns", parents=[common], help="audita DNS: SPF, DMARC, CAA, DNSSEC e registros")
    p.add_argument("domain")
    p.set_defaults(func=cmd_dns)

    p = sub.add_parser("whois", parents=[common], help="consulta registro de dominio/IP via RDAP (passivo)")
    p.add_argument("target")
    p.set_defaults(func=cmd_whois)

    p = sub.add_parser("tls", parents=[common], help="audita certificado, protocolos e cifras TLS")
    p.add_argument("target", help="host, host:porta ou URL https")
    p.add_argument("--port", type=int, default=None, help="porta (padrao 443)")
    p.set_defaults(func=cmd_tls)

    p = sub.add_parser("web", parents=[common], help="audita cabecalhos, cookies e TLS de uma URL")
    p.add_argument("url")
    p.add_argument("--insecure", action="store_true", help="nao valida o certificado TLS (somente laboratorio)")
    p.set_defaults(func=cmd_web)

    p = sub.add_parser("audit", parents=[common], help="audita o proprio dispositivo Android/Termux")
    p.add_argument("--updates", action="store_true", help="consulta pacotes Termux desatualizados")
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser("netinfo", parents=[common], help="mostra interfaces, rotas, DNS e sockets locais")
    p.add_argument("--public", action="store_true", help="consulta o IP publico (api.ipify.org)")
    p.set_defaults(func=cmd_netinfo)

    p = sub.add_parser("tools", parents=[common], help="lista o catalogo de ferramentas e o que esta instalado")
    p.add_argument("--group", help="grupo: base, recon, web, tls, dns, forensics, password, wireless, hardening, monitoring, lab, privacy, all")
    p.add_argument("--category", choices=sorted(registry.CATEGORIES), help="filtra por categoria")
    p.add_argument("--risk", choices=list(registry.RISK_LEVELS), help="filtra por risco")
    p.add_argument("--installed", action="store_true", help="somente instaladas")
    p.add_argument("--missing", action="store_true", help="somente ausentes")
    p.set_defaults(func=cmd_tools)

    p = sub.add_parser("doctor", parents=[common], help="diagnostico do ambiente e das ferramentas")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("install", parents=[common], help="instala grupos/ferramentas do catalogo (pkg install)")
    p.add_argument("selectors", nargs="+", help="chaves ou grupos (ex: base, web, nmap, whois)")
    p.add_argument("--yes", action="store_true", help="executa os comandos pkg install (demais comandos sao impressos)")
    p.set_defaults(func=cmd_install)

    p = sub.add_parser("cve", parents=[common], help="consulta CVEs no NVD (somente leitura)")
    p.add_argument("query", nargs="?", help="produto, versao ou CPE")
    p.add_argument("--from-scan", action="store_true", help="consulta versoes do ultimo scan")
    p.add_argument("--limit", type=int, default=8, help="maximo de CVEs (padrao 8)")
    p.set_defaults(func=cmd_cve)

    p = sub.add_parser("msf-check", parents=[common], help="check-only com Metasploit (auxiliary/scanner)")
    p.add_argument("target")
    p.add_argument("module", help="ex: auxiliary/scanner/ftp/ftp_version")
    p.set_defaults(func=cmd_msf)

    p = sub.add_parser("ask", parents=[common], help="pergunta ao assistente (conhecimento local + LLM opcional)")
    p.add_argument("question", nargs="+")
    p.add_argument("--no-llm", action="store_true", help="usa somente a base de conhecimento local")
    p.add_argument("--context", type=int, default=4, help="trechos de contexto (padrao 4)")
    p.set_defaults(func=cmd_ask)

    p = sub.add_parser("connect", parents=[common], help="catalogo de conectores (Instagram, WhatsApp, GitHub...)")
    p.add_argument(
        "action",
        choices=["list", "search", "show", "enable", "disable", "status", "mcp", "export", "notify"],
    )
    p.add_argument("target", nargs="?", help="id do conector ou termo de busca")
    p.add_argument("--category", help="filtra por categoria (ex: social, mensageria)")
    p.add_argument("--official", action="store_true", help="somente conectores com MCP oficial")
    p.add_argument("--notifier", action="store_true", help="somente conectores que enviam notificacao")
    p.add_argument("--client", choices=list(connector_manager.CLIENTS), default="opencode", help="formato do config MCP")
    p.add_argument("--file", help="relatorio especifico para enviar (padrao: ultima execucao)")
    p.add_argument("--dry-run", action="store_true", help="mostra o payload sem enviar")
    p.set_defaults(func=cmd_connect)

    p = sub.add_parser("authorize", parents=[common], help="autoriza explicitamente um alvo externo")
    p.add_argument("target")
    p.add_argument("--reason", required=True, help="motivo/base legal da autorizacao")
    p.set_defaults(func=cmd_authorize)

    p = sub.add_parser("revoke", parents=[common], help="remove autorizacao de um alvo")
    p.add_argument("target")
    p.set_defaults(func=cmd_revoke)

    p = sub.add_parser("scope", parents=[common], help="lista alvos autorizados")
    p.set_defaults(func=cmd_scope)

    p = sub.add_parser("report", parents=[common], help="regenera o relatorio da ultima execucao")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("config", parents=[common], help="le ou altera configuracao (ex: llm.provider)")
    p.add_argument("action", choices=["show", "get", "set"])
    p.add_argument("key", nargs="?")
    p.add_argument("value", nargs="?")
    p.set_defaults(func=cmd_config)

    p = sub.add_parser("version", parents=[common], help="mostra versao e dependencias")
    p.set_defaults(func=cmd_version)
    return parser


def _finish(result: RunResult, args: argparse.Namespace, save: bool = True) -> int:
    folder = report.save_run(result) if save else None
    if args.json:
        payload = result.to_dict()
        if folder:
            payload["report"] = str(folder / "report.md")
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print_findings(result)
        if folder:
            print(f"\n{paint('Relatorio:', 'bold')} {folder / 'report.md'}")
    if args.fail_on != "none" and report.severity_at_least(result.findings, args.fail_on):
        return 1
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    base = config.ensure_dirs()
    summary = registry.summary()
    checks = {
        "python": platform.python_version(),
        "sistema": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "nmap": which("nmap") or "ausente (pkg install nmap)",
        "ss": which("ss") or "ausente (pkg install iproute2)",
        "openssl": which("openssl") or "ausente (pkg install openssl)",
        "curl": which("curl") or "ausente (pkg install curl)",
        "msfconsole": which("msfconsole") or "ausente (opcional; nao ha pacote oficial no Termux)",
        "ferramentas": f"{summary['installed']}/{summary['total']} do catalogo instaladas",
    }
    if args.json:
        print(
            json.dumps(
                {"home": str(base), "checks": checks, "tools": summary, "legal": LEGAL_NOTE},
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0
    print(paint(BANNER, "cyan"))
    print(paint("Ambiente:", "bold"))
    for key, value in checks.items():
        print(f"  {key:12} {value}")
    print(f"\n{paint('Dados:', 'bold')} {base}")
    print(f"{paint('Escopo:', 'bold')} {base / 'scope' / 'authorized.json'}")
    print(f"{paint('Relatorios:', 'bold')} {base / 'runs'}")
    print(f"\n{paint('Limite legal:', 'yellow')} {LEGAL_NOTE}")
    print(
        "\nComece com: tps audit | tps tools | tps scan 192.168.0.1 | "
        "tps dns seudominio.com | tps ask \"como endurecer SSH\""
    )
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    result = netscan.run(args.target, ports=args.ports, top_ports=args.top_ports, nse_safe=args.nse_safe)
    return _finish(result, args)


def cmd_web(args: argparse.Namespace) -> int:
    return _finish(webaudit.run(args.url, insecure=args.insecure), args)


def cmd_dns(args: argparse.Namespace) -> int:
    return _finish(dnsaudit.run(args.domain), args)


def cmd_whois(args: argparse.Namespace) -> int:
    return _finish(whois_lookup.run(args.target), args)


def cmd_tls(args: argparse.Namespace) -> int:
    return _finish(tlsaudit.run(args.target, port=args.port), args)


def cmd_discover(args: argparse.Namespace) -> int:
    return _finish(netscan.discover(args.cidr), args)


def cmd_audit(args: argparse.Namespace) -> int:
    return _finish(hostaudit.run(include_updates=args.updates), args)


def cmd_netinfo(args: argparse.Namespace) -> int:
    return _finish(netinfo.run(public=args.public), args)


def _tool_mark(spec: registry.ToolSpec) -> str:
    return paint("[x]", "green") if spec.installed else paint("[ ]", "gray")


def cmd_tools(args: argparse.Namespace) -> int:
    specs = list(registry.TOOLS.values())
    if args.group:
        resolved, unknown = registry.resolve([args.group])
        if unknown:
            print(paint(f"grupo desconhecido: {args.group}", "red"), file=sys.stderr)
            return 2
        specs = resolved
    if args.category:
        specs = [spec for spec in specs if spec.category == args.category]
    if args.risk:
        specs = [spec for spec in specs if spec.risk == args.risk]
    if args.installed:
        specs = [spec for spec in specs if spec.installed]
    if args.missing:
        specs = [spec for spec in specs if not spec.installed]
    specs.sort(key=lambda spec: (spec.category, spec.name.lower()))

    summary = registry.summary()
    if args.json:
        print(
            json.dumps(
                {
                    "tools": [spec.to_dict() for spec in specs],
                    "shown": len(specs),
                    "summary": summary,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0

    if not specs:
        print(paint("Nenhuma ferramenta corresponde ao filtro.", "yellow"))
        return 0

    current = ""
    for spec in specs:
        if spec.category != current:
            current = spec.category
            print(paint(f"\n{registry.CATEGORIES[current]}", "bold"))
        root = paint(" root", "yellow") if spec.root else ""
        note = f"  {paint(spec.note, 'dim')}" if spec.note and spec.risk in {"exploit", "intrusive"} else ""
        print(f"  {_tool_mark(spec)} {spec.key:16} {spec.risk:10} {spec.name}{root}{note}")

    shown_installed = sum(1 for spec in specs if spec.installed)
    print(
        f"\n{paint('Catalogo:', 'bold')} {summary['installed']}/{summary['total']} instaladas | "
        f"filtro: {shown_installed}/{len(specs)}"
    )
    print(f"{paint('Risco:', 'dim')} passive < safe < intrusive < exploit (o TPS nao executa 'exploit')")
    print(f"{paint('Instalar:', 'dim')} tps install base    |    tps install web    |    tps install all")
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    base = config.ensure_dirs()
    summary = registry.summary()
    essential = registry.resolve(["base"])[0]
    missing_essential = [spec for spec in essential if not spec.installed]
    installed = registry.installed()

    if args.json:
        print(
            json.dumps(
                {
                    "python": platform.python_version(),
                    "system": f"{platform.system()} {platform.release()} ({platform.machine()})",
                    "home": str(base),
                    "scope_entries": len(scope.load_scope().get("entries", [])),
                    "llm": config.load_config()["llm"],
                    "summary": summary,
                    "installed": [spec.key for spec in installed],
                    "missing_essential": [spec.key for spec in missing_essential],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0

    print(paint("TPS Doctor", "bold"))
    print(f"  Python       {platform.python_version()}")
    print(f"  Sistema      {platform.system()} {platform.release()} ({platform.machine()})")
    print(f"  Dados        {base}")
    print(f"  Escopo       {len(scope.load_scope().get('entries', []))} alvo(s) autorizado(s)")
    llm = config.load_config()["llm"]
    print(f"  Assistente   provider={llm.get('provider')} model={llm.get('model') or '-'}")

    print(f"\n{paint('Ferramentas', 'bold')} {summary['installed']}/{summary['total']} instaladas")
    for category, total in summary["by_category"].items():
        count = len(registry.by_category(category))
        ready = sum(1 for spec in registry.by_category(category) if spec.installed)
        bar = "#" * (round(12 * ready / count) if count else 0)
        print(f"  {registry.CATEGORIES[category]:38} {ready:2}/{count:<2} {paint(bar, 'green')}")

    if missing_essential:
        print(f"\n{paint('Essenciais ausentes', 'yellow')}")
        for spec in missing_essential:
            hint = spec.install[0] if spec.install else "instale manualmente"
            print(f"  - {spec.key:12} {hint}")
        print(f"\n  Instale com: {paint('tps install base --yes', 'bold')}")
    else:
        print(f"\n{paint('Todos os essenciais estao instalados.', 'green')}")

    if which("pkg") is None:
        print(paint("Aviso: `pkg` nao encontrado; este nao parece ser um Termux.", "yellow"))
    if which("msfconsole") is None:
        print(
            f"\n{paint('Metasploit:', 'dim')} ausente. O TPS usa apenas `auxiliary/scanner` em modo "
            "check. Para laboratorio: proot-distro install kali && proot-distro login kali."
        )
    print("\nProximos passos: tps tools | tps install base | tps audit | tps ask \"...\"")
    return 0


def cmd_install(args: argparse.Namespace) -> int:
    specs, unknown = registry.resolve(args.selectors)
    if unknown:
        print(paint(f"seletor(es) desconhecido(s): {', '.join(unknown)}", "red"), file=sys.stderr)
        print("Use `tps tools` para ver chaves e grupos.", file=sys.stderr)
        return 2

    missing = [spec for spec in specs if not spec.installed]
    if not missing:
        print(paint("Tudo o que foi pedido ja esta instalado.", "green"))
        return 0

    commands = registry.install_commands(missing)
    print(paint("Plano de instalacao:", "bold"))
    for spec in missing:
        hint = spec.install[0] if spec.install else "sem comando automatico"
        print(f"  {spec.key:16} {spec.name:24} {hint}")

    pkg_packages: list[str] = []
    manual: list[str] = []
    for command in commands:
        if command.startswith("pkg install "):
            pkg_packages.extend(shlex.split(command)[2:])
        else:
            manual.append(command)
    pkg_packages = list(dict.fromkeys(pkg_packages))

    if manual:
        print(f"\n{paint('Comandos manuais (pip/go/gem/proot):', 'yellow')}")
        for command in manual:
            print(f"  {command}")

    if not args.yes:
        print(f"\n{paint('Nada foi executado.', 'yellow')} Rode com --yes para instalar os pacotes do Termux.")
        return 0

    if pkg_packages and which("pkg"):
        print(f"\n{paint('Executando:', 'bold')} pkg install -y {' '.join(pkg_packages)}")
        try:
            proc = subprocess.run(["pkg", "install", "-y", *pkg_packages], check=False)
        except OSError as exc:
            print(paint(f"Falha ao executar pkg: {exc}", "red"), file=sys.stderr)
            return 1
        if proc.returncode != 0:
            print(
                paint(
                    "pkg retornou erro (algum pacote pode nao existir neste repositorio). "
                    "Os demais comandos continuam disponiveis.",
                    "yellow",
                ),
                file=sys.stderr,
            )
    elif pkg_packages:
        print(paint("pkg nao encontrado; instale os pacotes manualmente.", "yellow"), file=sys.stderr)

    remaining = [spec for spec in missing if not spec.installed]
    if remaining:
        print(f"\n{paint('Ainda ausentes:', 'yellow')} {', '.join(spec.key for spec in remaining)}")
        print("Veja os comandos manuais acima (pip/go/gem/proot) ou `tps tools --missing`.")
    else:
        print(paint("\nPacotes do Termux instalados. Rode `tps doctor` para conferir.", "green"))
    return 0


def cmd_cve(args: argparse.Namespace) -> int:
    if args.from_scan:
        result = cve.run_from_scan()
    elif args.query:
        result = cve.run(args.query, limit=args.limit)
    else:
        print(paint("Informe uma consulta ou use --from-scan.", "yellow"), file=sys.stderr)
        return 2
    return _finish(result, args)


def cmd_msf(args: argparse.Namespace) -> int:
    return _finish(msf.run(args.target, args.module), args)


def cmd_ask(args: argparse.Namespace) -> int:
    question = " ".join(args.question)
    response = assistant.ask(question, use_llm=not args.no_llm, k=args.context)
    if args.json:
        print(json.dumps(response, indent=2, ensure_ascii=False))
        return 0
    print(paint("\nTPS Assistente", "bold"))
    print(f"{paint('backend:', 'dim')} {response['backend']} {response.get('model') or ''}".rstrip())
    print()
    print(response["answer"])
    commands = response.get("commands") or []
    if commands:
        print(f"\n{paint('Comandos sugeridos:', 'dim')}")
        for command in commands:
            print(f"  {paint(command, 'cyan')}")
    if response["sources"]:
        print(f"\n{paint('Fontes locais:', 'dim')}")
        for source in response["sources"]:
            print(f"  - {source}")
    return 0


def _print_connector(item: dict) -> None:
    print(paint(f"\n{item['name']}", "bold"), paint(f"[{item['id']}]", "dim"))
    print(f"  categoria:  {item['category']}")
    print(f"  descricao:  {item['description']}")
    print(f"  site:       {item['official_site']}")
    print(f"  docs:       {item['docs']}")
    print(f"  API:        {item['api']}")
    print(f"  auth:       {', '.join(item.get('auth') or [])}")
    print(f"  recursos:   {', '.join(item.get('capabilities') or [])}")
    print(f"  risco:      {item.get('risk', '-')}")

    mcp = item.get("mcp")
    if mcp:
        kind = "oficial" if mcp.get("official") else "comunidade"
        print(f"  MCP:        {mcp.get('name')} ({kind}, {mcp.get('transport')})")
        print(f"              {mcp.get('url')}")
        if mcp.get("endpoint"):
            print(f"              endpoint: {mcp['endpoint']}")
        if mcp.get("command"):
            print(f"              comando: {' '.join(mcp['command'])}")
    else:
        print("  MCP:        nenhum catalogado")
        print(f"              registry: {connector_manager.mcp_search_url(item['id'])}")

    notify = item.get("notify")
    if notify:
        print(f"  notificacao: {notify.get('kind')} ({', '.join(notify.get('env') or [])})")

    env = connector_manager.env_status(item)
    if env:
        print(paint("  variaveis de ambiente:", "dim"))
        for name, present in env.items():
            mark = paint("ok", "green") if present else paint("faltando", "yellow")
            print(f"    {name}: {mark}")

    if item.get("notes"):
        print(paint(f"  nota: {item['notes']}", "dim"))


def cmd_connect(args: argparse.Namespace) -> int:
    action = args.action
    try:
        if action in {"list", "search"}:
            query = args.target if action == "search" else None
            if action == "search" and not query:
                print(paint("Informe um termo de busca: tps connect search <termo>", "yellow"), file=sys.stderr)
                return 2
            items = connector_manager.filter_connectors(
                category=args.category,
                query=query,
                official_only=args.official,
                notifier_only=args.notifier,
            )
            if args.json:
                print(json.dumps(items, indent=2, ensure_ascii=False))
                return 0
            print(connector_manager.format_list(items))
            print()
            print(paint(f"{len(items)} conector(es).", "dim"))
            print(paint("Use: tps connect show <id> | enable <id> | mcp <id>", "dim"))
            return 0

        if action == "show":
            if not args.target:
                print(paint("Informe o id: tps connect show <id>", "yellow"), file=sys.stderr)
                return 2
            item = connector_manager.get(args.target)
            if args.json:
                print(json.dumps(item, indent=2, ensure_ascii=False))
                return 0
            _print_connector(item)
            return 0

        if action in {"enable", "disable"}:
            if not args.target:
                print(paint(f"Informe o id: tps connect {action} <id>", "yellow"), file=sys.stderr)
                return 2
            if action == "enable":
                connector_manager.enable(args.target)
            else:
                connector_manager.disable(args.target)
            item = connector_manager.get(args.target)
            if args.json:
                print(json.dumps({"enabled": connector_manager.enabled_ids()}, indent=2, ensure_ascii=False))
                return 0
            verb = "habilitado" if action == "enable" else "desabilitado"
            print(paint(f"{item['name']} {verb}.", "green" if action == "enable" else "yellow"))
            if action == "enable":
                print(paint("Proximos passos:", "dim"))
                print(f"  tps connect mcp {item['id']}")
                print(f"  tps connect export --client {args.client}")
                if item.get("notify"):
                    print(f"  tps connect notify {item['id']} --dry-run")
            return 0

        if action == "status":
            rows = connector_manager.status()
            if args.json:
                print(json.dumps(rows, indent=2, ensure_ascii=False))
                return 0
            print(paint("Conectores habilitados:", "bold"))
            if not rows:
                print("  (nenhum) - use: tps connect list")
                return 0
            for row in rows:
                state = paint("pronto", "green") if row["ready"] else paint("faltando env", "yellow")
                tags = []
                if row["mcp"]:
                    tags.append("MCP")
                if row["notify"]:
                    tags.append("notify")
                print(f"  {row['id']:<18} {row['name'][:32]:<32} {state}  {', '.join(tags) or '-'}")
            return 0

        if action == "mcp":
            if not args.target:
                print(paint("Informe o id: tps connect mcp <id>", "yellow"), file=sys.stderr)
                return 2
            item = connector_manager.get(args.target)
            snippet = connector_manager.mcp_snippet(item, args.client)
            if not snippet:
                print(paint(f"{item['name']} nao tem MCP catalogado.", "yellow"))
                print(f"Procure no registry: {connector_manager.mcp_search_url(item['id'])}")
                print("Prefira a API oficial listada em: tps connect show " + item["id"])
                return 0
            print(json.dumps(snippet, indent=2, ensure_ascii=False))
            return 0

        if action == "export":
            merged = connector_manager.export_enabled(args.client)
            if not merged:
                print(paint("Nenhum conector habilitado com MCP. Use: tps connect enable <id>", "yellow"))
                return 0
            print(json.dumps(merged, indent=2, ensure_ascii=False))
            return 0

        if action == "notify":
            if not args.target:
                print(paint("Informe o id: tps connect notify <id>", "yellow"), file=sys.stderr)
                return 2
            item = connector_manager.get(args.target)
            outcome = connector_notify.send(item, path=args.file, dry_run=args.dry_run)
            if args.json:
                print(json.dumps(outcome, indent=2, ensure_ascii=False))
                return 0
            if outcome.get("dry_run"):
                print(paint("Dry-run (nada enviado):", "cyan"))
                print(f"  destino: {outcome['url']}")
                print(json.dumps(outcome["payload"], indent=2, ensure_ascii=False))
            else:
                print(paint(f"Enviado para {item['name']} (HTTP {outcome['status']}).", "green"))
            return 0

        raise connector_manager.ConnectorError(f"acao desconhecida: {action}")
    except (connector_manager.ConnectorError, connector_notify.NotifyError) as exc:
        print(paint(f"Erro: {exc}", "red"), file=sys.stderr)
        return 2


def cmd_authorize(args: argparse.Namespace) -> int:
    entry = scope.authorize(args.target, args.reason)
    if args.json:
        print(json.dumps(entry, indent=2, ensure_ascii=False))
        return 0
    print(paint("Alvo autorizado:", "green"), scope.describe_entry(entry))
    print(paint("Lembrete:", "yellow"), "a autorizacao vale apenas para este alvo e deve refletir uma permissao real.")
    return 0


def cmd_revoke(args: argparse.Namespace) -> int:
    removed = scope.revoke(args.target)
    print(f"{removed} entrada(s) removida(s)." if removed else "Nenhuma entrada correspondente.")
    return 0


def cmd_scope(args: argparse.Namespace) -> int:
    entries = scope.load_scope().get("entries", [])
    if args.json:
        print(json.dumps(entries, indent=2, ensure_ascii=False))
        return 0
    print(paint("Alvos autorizados explicitamente:", "bold"))
    if not entries:
        print("  (nenhum) - loopback e redes privadas ja sao permitidos por padrao.")
    for entry in entries:
        print(f"  {scope.describe_entry(entry)}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    path = report.rerender_last()
    if not path:
        print(paint("Nenhum relatorio anterior encontrado.", "yellow"), file=sys.stderr)
        return 2
    print(f"Relatorio regenerado: {path}")
    return 0


def _dotted_get(data: dict, key: str):
    current = data
    for part in key.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _dotted_set(data: dict, key: str, value) -> None:
    parts = key.split(".")
    current = data
    for part in parts[:-1]:
        if not isinstance(current.get(part), dict):
            current[part] = {}
        current = current[part]
    current[parts[-1]] = value


def cmd_config(args: argparse.Namespace) -> int:
    cfg = config.load_config()
    if args.action == "show" or (args.action == "get" and not args.key):
        print(json.dumps(cfg, indent=2, ensure_ascii=False))
        return 0
    if args.action == "get":
        value = _dotted_get(cfg, args.key or "")
        if value is None:
            print(paint(f"chave nao encontrada: {args.key}", "yellow"), file=sys.stderr)
            return 2
        print(json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else value)
        return 0
    if not args.key or args.value is None:
        print("Uso: tps config set llm.provider ollama", file=sys.stderr)
        return 2
    value: object = args.value
    if args.value.lower() in {"true", "false"}:
        value = args.value.lower() == "true"
    else:
        try:
            value = int(args.value)
        except ValueError:
            pass
    _dotted_set(cfg, args.key, value)
    path = config.save_config(cfg)
    print(f"Configuracao salva em {path}")
    return 0


def cmd_version(args: argparse.Namespace) -> int:
    summary = registry.summary()
    if args.json:
        print(
            json.dumps(
                {
                    "version": __version__,
                    "python": platform.python_version(),
                    "tools": summary,
                },
                indent=2,
            )
        )
        return 0
    print(f"tps {__version__} | Python {platform.python_version()} | {platform.system()} {platform.machine()}")
    for binary in ("nmap", "ss", "openssl", "curl", "dig", "whois", "msfconsole"):
        print(f"  {binary}: {which(binary) or 'ausente'}")
    print(f"  catalogo: {summary['installed']}/{summary['total']} ferramentas instaladas")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except scope.AuthorizationError as exc:
        print(paint("Escopo bloqueado:", "red"), str(exc), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nInterrompido.", file=sys.stderr)
        return 130
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
