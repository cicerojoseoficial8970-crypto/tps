# TPS - Termux Protection Suite

Assistente de **ciberseguranca defensiva** para Termux/Android. Faz inventario
do proprio dispositivo e de redes autorizadas, identifica configuracoes fracas,
consulta vulnerabilidades conhecidas e gera relatorios de hardening.

> **Limite:** o TPS nao rouba senhas, Wi-Fi, cookies ou contas, nao invade
> sistemas de terceiros e nao automatiza exploracao. Ele foi desenhado para
> voce proteger o que e seu. Uso sem autorizacao e crime.

## O que ele faz

| Comando | Funcao |
|---|---|
| `tps audit` | Audita o Android/Termux: patch de seguranca, `ro.secure`, `ro.debuggable`, chaves SSH, `sshd_config`, portas locais |
| `tps scan <alvo>` | Varredura TCP com nmap em alvo autorizado (rede local, loopback ou allowlist) |
| `tps discover <cidr>` | Descoberta de hosts ativos em faixa privada (/24 ou menor) |
| `tps dns <dominio>` | SPF, DMARC, CAA, DNSSEC, MX, NS e wildcard via DNS over HTTPS |
| `tps whois <dominio/IP>` | Registro de dominio/IP via RDAP, com validade, status e contato de abuso |
| `tps tls <host>` | Certificado, protocolos TLS 1.0/1.1/1.2/1.3 e cifras |
| `tps web <url>` | Analise passiva de HSTS, CSP, cookies, TLS, certificado e vazamento de stack |
| `tps netinfo` | Interfaces, rotas, DNS e sockets locais do aparelho |
| `tps tools` | Catalogo com 100+ ferramentas, status de instalacao e risco |
| `tps doctor` | Diagnostico do ambiente, grupos e ferramentas ausentes |
| `tps install <grupo>` | Instala pacotes do Termux (`base`, `web`, `tls`, `recon`, `all`...) |
| `tps cve <produto versao>` | Consulta CVEs publicas no NVD (somente leitura) |
| `tps cve --from-scan` | Consulta CVEs das versoes identificadas no ultimo scan |
| `tps ask "pergunta"` | Assistente com base de conhecimento local + LLM opcional |
| `tps connect ...` | Catalogo de conectores (WhatsApp, Instagram, GitHub...) e config MCP |
| `tps authorize/revoke/scope` | Gerencia a allowlist de alvos externos |
| `tps report` | Regenera o relatorio Markdown da ultima execucao |
| `tps msf-check <alvo> <modulo>` | Metasploit **somente** `auxiliary/scanner/*` em modo `check` (opcional) |

## O que ele NAO faz

- Nao captura senhas, hashes, cookies, sessoes ou trafego de terceiros.
- Nao quebra autenticacao, nao faz brute force, nao contorna MFA.
- Nao executa exploits, payloads, persistencia ou pos-exploracao.
- Nao instala backdoor, nao se esconde, nao faz evasao.
- Nao opera fora do escopo autorizado: IP publico e bloqueado antes de qualquer comando.

## Instalacao no Termux

```sh
pkg update
pkg install python nmap iproute2

cd ~/TPS
./tps.sh init            # uso direto, sem instalar nada
# ou:
python -m tps init
```

O projeto usa apenas a biblioteca padrao do Python. Se quiser instalar o
comando `tps` no PATH (opcional):

```sh
pkg install python-pip
pip install setuptools
pip install -e .
tps init
```

Sem instalar nada, use `./tps.sh ...` ou `python -m tps ...` na raiz do projeto.

Dependencias de sistema:

- **nmap** - varredura de portas (obrigatorio para `scan`).
- **iproute2** (`ss`) - auditoria local, quando o Android permite.
- **msfconsole** - opcional; nao existe pacote oficial no Termux.

## Uso rapido

```sh
# postura do proprio aparelho
python -m tps audit
python -m tps netinfo

# catalogo e instalacao de ferramentas
python -m tps tools
python -m tps doctor
python -m tps install base --yes

# dominios seus ou com autorizacao (consultas passivas)
python -m tps dns meusite.com
python -m tps whois meusite.com
python -m tps tls meusite.com

# rede de casa (loopback/rede privada ja sao permitidas)
python -m tps discover 192.168.0.0/24
python -m tps scan 192.168.0.1 --top-ports 100
python -m tps scan 192.168.0.10 --ports 1-10000

# site/app seu ou com autorizacao
python -m tps web https://meusite.local

# CVEs de um servico identificado
python -m tps cve "openssh 9.6"
python -m tps cve --from-scan

# conhecimento local (sem LLM)
python -m tps ask "como endurecer SSH no Termux" --no-llm

# conectores e MCP
python -m tps connect list
python -m tps connect show whatsapp
python -m tps connect mcp notion --client claude
python -m tps connect notify telegram --dry-run
```

Saida em JSON para automacao:

```sh
python -m tps scan 192.168.0.1 --json
python -m tps audit --json --fail-on high   # exit 1 se houver achado alto/critico
```

## Modelo de escopo (a trava de seguranca)

O TPS resolve o alvo para IP antes de executar qualquer ferramenta e aplica:

1. **Permitido automaticamente:** loopback (`127.0.0.0/8`, `::1`), redes privadas
   (`10/8`, `172.16/12`, `192.168/16`), link-local e ULA IPv6.
2. **Permitido com autorizacao explicita:** qualquer outro alvo registrado em
   `~/.tps/scope/authorized.json` via `tps authorize`, com motivo e data.
3. **Bloqueado:** todo o resto (IP publico, CGNAT, multicast). O comando falha
   com codigo 2 e explica como autorizar, se for o caso.

```sh
python -m tps authorize lab.exemplo.net --reason "VM do meu laboratorio, autorizacao escrita em 2026-12-05"
python -m tps scope
python -m tps revoke lab.exemplo.net
```

Hostnames sao resolvidos e **todos** os IPs precisam estar no escopo - isso evita
que um DNS malicioso redirecione a varredura para fora da allowlist.

## Catalogo de ferramentas

O TPS inclui um catalogo com mais de 100 ferramentas reais de ciberseguranca,
classificadas por categoria e risco. Comandos:

```sh
python -m tps tools                  # tudo, com [x] instalado / [ ] ausente
python -m tps tools --group web      # grupo especifico
python -m tps tools --installed      # pronto para usar agora
python -m tps tools --risk safe      # passive / safe / intrusive / exploit
python -m tps doctor                 # diagnostico do ambiente
python -m tps install base --yes     # instala o pacote base do Termux
```

Grupos disponiveis: `base`, `recon`, `web`, `tls`, `dns`, `forensics`,
`password`, `wireless`, `hardening`, `monitoring`, `lab`, `privacy`, `all`.

Exemplos de ferramentas no catalogo: nmap, masscan, arp-scan, whois, dig, dnsrecon,
amass, subfinder, httpx, nuclei, whatweb, wafw00f, nikto, gobuster, ffuf, sqlmap,
openssl, sslscan, testssl.sh, sslyze, hydra, john, hashcat, aircrack-ng, bettercap,
tcpdump, tshark, suricata, zeek, lynis, rkhunter, clamav, yara, binwalk, radare2,
metasploit, searchsploit e outros.

Trava importante: ferramentas `intrusive` e `exploit` **nao sao executadas** pelo
TPS. Elas aparecem no catalogo com aviso para uso em laboratorio isolado. O
Metasploit, quando presente, so roda via `tps msf-check` em `auxiliary/scanner/*`
com `check`. Instale-o em um Kali via `proot-distro`, nunca aponte para terceiros.

## Conectores (WhatsApp, Instagram, GitHub...)

O `tps connect` mantem um catalogo de aplicativos com **site oficial**, API,
documentacao e **MCP** (oficial ou da comunidade). Ele tambem gera a
configuracao pronta para OpenCode, Claude e Cursor, e envia o ultimo relatorio
para Telegram, Slack, Discord, WhatsApp Cloud API ou webhook.

```sh
python -m tps connect list                     # catalogo
python -m tps connect list --category social
python -m tps connect list --official          # somente MCPs oficiais
python -m tps connect show instagram           # site, API, MCP e risco
python -m tps connect enable github
python -m tps connect mcp github --client claude
python -m tps connect export --client opencode
python -m tps connect status
```

Notificacao (segredos apenas por variavel de ambiente):

```sh
export TPS_TELEGRAM_BOT_TOKEN="123:abc"
export TPS_TELEGRAM_CHAT_ID="987654321"
python -m tps connect notify telegram --dry-run
python -m tps connect notify telegram
```

Regras: somente APIs oficiais para acessar contas; nada de scraping, sessao
pessoal, senha ou codigo SMS; MCPs da comunidade sao referenciados, nao
executados automaticamente. Instagram/WhatsApp pessoal/X nao permitem automacao
fora das APIs oficiais e o TPS nao contorna isso.

Catalogo completo: [`docs/CONECTORES.md`](docs/CONECTORES.md). Para adicionar um
app proprio, crie `~/.tps/connectors.local.json`.

## API do agente (OpenAPI)

O contrato HTTP do agente esta em [`docs/openapi.yaml`](docs/openapi.yaml)
(OpenAPI 3.1, 24 rotas, 28 schemas). Ele cobre exatamente o que o app Android
vai consumir:

| Area | Rotas |
|---|---|
| Sistema | `GET /health` |
| Escopo | `GET/POST /v1/scope`, `DELETE /v1/scope/{target}` |
| Dispositivo | `POST /v1/audits/device`, `POST /v1/netinfo` |
| Rede | `POST /v1/discover`, `POST /v1/scans` |
| Web/DNS | `POST /v1/web-audits`, `/v1/dns-audits`, `/v1/tls-audits`, `/v1/whois` |
| CVE | `GET /v1/cves` |
| Assistente | `POST /v1/assistant` |
| Ferramentas | `GET /v1/tools` |
| Conectores | `GET /v1/connectors`, `GET /v1/connectors/{id}`, `enable`, `disable`, `mcp`, `notify` |
| Relatorios | `GET /v1/runs`, `/v1/runs/{id}`, `/report`, `/findings` |

Decisoes do contrato:

- `Authorization: Bearer <token>` em tudo, exceto `/health`.
- Bind em `127.0.0.1`; acesso remoto somente por Tailscale/VPN.
- `403 target_out_of_scope` antes de qualquer ferramenta.
- Nenhum endpoint de exploit, brute force ou captura de credenciais.

Para visualizar:

```sh
# Swagger Editor
# abra https://editor.swagger.io e importe docs/openapi.yaml

# Redocly (se tiver Node)
npx @redocly/cli preview-docs docs/openapi.yaml
```

Exemplo de uso futuro:

```sh
curl -H "Authorization: Bearer $TPS_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"cidr":"192.168.0.0/24"}' \
     http://127.0.0.1:8787/v1/discover
```

O contrato esta pronto; o servidor `tps serve` ainda nao foi implementado.

## IA: como o assistente funciona

Treinar um modelo do zero no celular nao e viavel. O TPS usa uma arquitetura
pratica e auditavel:

1. **Base de conhecimento local** (`tps/knowledge/*.md`): metodologia, OWASP Top 10,
   hardening de Android/Termux, cabecalhos/TLS, resposta a incidentes, senhas/MFA,
   segmentacao de rede e etica. A recuperacao e por palavra-chave (sem embeddings).
2. **Prompt de sistema com limites** (`tps/assistant.py`): recusa roubo de
   credenciais, malware e ataques a terceiros; prioriza defesa e laboratorio.
3. **LLM opcional**: Ollama local ou API compativel com OpenAI.

```sh
# Ollama local (se disponivel no seu ambiente)
python -m tps config set llm.provider ollama
python -m tps config set llm.model llama3.2
python -m tps ask "como priorizar os achados do meu scan?"

# API compativel com OpenAI
python -m tps config set llm.provider openai
python -m tps config set llm.base_url https://api.exemplo.com
export TPS_API_KEY=...
python -m tps ask "..."
```

Sem LLM, `tps ask` continua util: devolve os trechos mais relevantes da base local.
Alem da resposta, ele sugere comandos TPS concretos para o pedido (por exemplo,
`tps dns seudominio.com` ou `tps scan 192.168.0.10`), mas **nao executa nada
sozinho**: voce revisa e roda.

## Metasploit e Termux

O Metasploit nao e empacotado oficialmente para Termux/Android. O adaptador
`msf-check`:

- aceita **apenas** `auxiliary/scanner/*`;
- executa **apenas** `check`;
- exige alvo no escopo;
- usa uma thread, sem payload e sem sessao.

Se `msfconsole` nao existir, o comando explica como montar um laboratorio
(proot-distro com Kali, VM local ou plataforma de treino) em vez de tentar
instalar algo inseguro no aparelho.

## Relatorios

Cada execucao gera:

```
~/.tps/runs/<data>-<ferramenta>-<alvo>/
  findings.json
  report.md
```

O `report.md` tem resumo por severidade, evidencia, recomendacao e referencias.
O ultimo caminho fica em `~/.tps/last_run.json`.

Documentacao adicional:

- [`docs/RELATORIO_TPS.md`](docs/RELATORIO_TPS.md) — relatorio tecnico e de produto com arquitetura, telas, API e roadmap para virar aplicativo.
- [`docs/exemplo-relatorio.md`](docs/exemplo-relatorio.md) — exemplo real de relatorio gerado.

## Arquitetura

```
tps/
  cli.py            interface de linha de comando
  scope.py          resolucao de alvo + allowlist (trava principal)
  config.py         configuracao em ~/.tps
  assistant.py      prompt defensivo + Ollama/OpenAI + fallback local
  knowledge.py      recuperacao de trechos por palavra-chave
  report.py         JSON + Markdown
  knowledge/*.md    base de conhecimento
  tools/
    netscan.py      nmap connect + parser XML
    webaudit.py     cabecalhos, cookies, TLS (passivo)
    hostaudit.py    Android, SSH, sockets locais
    cve.py          NVD API 2.0 + cache
    msf.py          check-only para auxiliary/scanner
tests/              suite de testes (unittest, sem rede)
```

## Testes

```sh
python -m unittest discover -s tests -v
```

Os testes cobrem escopo/autorizacao, parser do nmap, analise de cabecalhos,
parser do `ss`, parse do NVD e recuperacao de conhecimento.

## Limitacoes conhecidas

- Android 16 sem root bloqueia `ss`/`/proc/net`; use `tps scan 127.0.0.1` como alternativa.
- nmap sem root usa `-sT` (connect scan), mais lento que SYN scan.
- `-sV` e heuristico: confirme a versao no servico antes de concluir que uma CVE se aplica.
- NVD publico tem rate limit; defina `NVD_API_KEY` para consultas em lote.
- A analise web e passiva: nao substitui teste autenticado ou revisao de codigo.
- O assistente nao substitui profissional de seguranca em decisao critica.

## Etica e legal

Use somente em dispositivos e redes que voce possui ou para os quais tem
autorizacao escrita. No Brasil, acesso nao autorizado a sistema informatizado e
crime (Lei 12.737/2012, art. 154-A do Codigo Penal), alem de poder violar a LGPD.
O TPS registra autorizacoes para dar trilha de auditoria - nao para legitimar uso
indevido.

Se encontrar uma falha em sistema de terceiros: nao explore, procure o canal de
seguranca do dono e faca divulgacao responsavel.
