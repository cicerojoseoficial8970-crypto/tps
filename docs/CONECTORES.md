# Conectores do TPS

Catalogo de integracoes para o TPS enviar relatorios e para conectar o
assistente a outros aplicativos via **MCP** (Model Context Protocol).

Fonte de verdade: [`tps/connectors/registry.json`](../tps/connectors/registry.json).
Para adicionar um conector proprio sem alterar o codigo, crie
`~/.tps/connectors.local.json` (mesmo formato, mesclado pelo `id`).

## Regras do catalogo

- **Somente APIs oficiais** para acessar contas. Nada de scraping, sessao
  pessoal ou engenharia social.
- **MCP oficial** e **MCP da comunidade** ficam marcados. O TPS gera a
  configuracao, mas nao executa MCPs comunitarios automaticamente.
- **Nada de senha, codigo SMS ou token em arquivo.** Segredos vem de variaveis
  de ambiente.
- Instagram, WhatsApp pessoal e X nao permitem automacao de conta pessoal fora
  das APIs oficiais. O TPS so usa os caminhos suportados.

## Comandos

```sh
./tps.sh connect list                     # catalogo completo
./tps.sh connect list --category social  # por categoria
./tps.sh connect search banco             # busca por nome/API/recurso
./tps.sh connect list --official          # somente MCPs oficiais
./tps.sh connect list --notifier          # conectores que enviam relatorio
./tps.sh connect show whatsapp            # detalhes, site, docs, env, risco
./tps.sh connect enable github            # habilita no estado local
./tps.sh connect status                   # habilitados e env faltando
./tps.sh connect mcp notion               # config pronta (OpenCode)
./tps.sh connect mcp github --client claude
./tps.sh connect export --client opencode # todos os habilitados em um JSON
./tps.sh connect disable github
./tps.sh connect notify telegram --dry-run
./tps.sh connect notify slack --file ~/relatorio.md
```

`--client` aceita `opencode`, `claude` e `cursor`.

## Aplicativos catalogados

| Aplicativo | ID | Categoria | Site oficial | API | MCP |
|---|---|---|---|---|---|
| Google Drive | `google_drive` | armazenamento | [link](https://drive.google.com/) | Google Drive API | - |
| Home Assistant | `home_assistant` | automacao | [link](https://www.home-assistant.io/) | Home Assistant REST/WebSocket + MCP Server | [Home Assistant MCP Server](https://www.home-assistant.io/integrations/mcp_server/) (oficial, sse) |
| Brave Search | `brave_search` | busca | [link](https://brave.com/search/) | Brave Search API + MCP oficial | [Brave Search MCP](https://github.com/brave/brave-search-mcp-server) (oficial, stdio) |
| Fetch (web) | `fetch` | busca | [link](https://modelcontextprotocol.io/) | MCP Fetch (referencia oficial) | [Fetch MCP Server](https://github.com/modelcontextprotocol/servers) (oficial, stdio) |
| PostgreSQL | `postgres` | dados | [link](https://www.postgresql.org/) | MCP PostgreSQL (referencia oficial) | [PostgreSQL MCP Server](https://github.com/modelcontextprotocol/servers) (oficial, stdio) |
| SQLite | `sqlite` | dados | [link](https://sqlite.org/) | MCP SQLite (referencia oficial) | [SQLite MCP Server](https://github.com/modelcontextprotocol/servers) (oficial, stdio) |
| GitHub | `github` | desenvolvimento | [link](https://github.com/) | GitHub REST/GraphQL + MCP oficial | [GitHub MCP Server](https://github.com/github/github-mcp-server) (oficial, stdio) |
| Jira / Atlassian | `jira` | desenvolvimento | [link](https://www.atlassian.com/software/jira) | Jira REST API + MCP remoto Atlassian | [Atlassian Remote MCP Server](https://www.atlassian.com/platform/remote-mcp-server) (oficial, sse) |
| Linear | `linear` | desenvolvimento | [link](https://linear.app/) | Linear GraphQL API | - |
| Docker | `docker` | devops | [link](https://www.docker.com/) | Docker API + MCP Gateway oficial | [Docker MCP Gateway](https://github.com/docker/mcp-gateway) (oficial, stdio) |
| Gmail | `gmail` | email | [link](https://mail.google.com/) | Gmail API | [Gmail MCP Server (comunidade)](https://github.com/GongRzhe/Gmail-MCP-Server) (comunidade, stdio) |
| Webhook generico | `webhook` | generico | [link](https://developer.mozilla.org/en-US/docs/Web/HTTP) | HTTP POST | - |
| Sistema de arquivos (local) | `filesystem` | local | [link](https://modelcontextprotocol.io/) | MCP Filesystem (referencia oficial) | [Filesystem MCP Server](https://github.com/modelcontextprotocol/servers) (oficial, stdio) |
| Discord | `discord` | mensageria | [link](https://discord.com/) | Discord Webhooks / Bot API | - |
| Slack | `slack` | mensageria | [link](https://slack.com/) | Slack Web API / Incoming Webhooks | [slack-mcp-server (comunidade)](https://github.com/korotovsky/slack-mcp-server) (comunidade, stdio) |
| Telegram | `telegram` | mensageria | [link](https://telegram.org/) | Telegram Bot API | [telegram-mcp (comunidade)](https://github.com/chigwell/telegram-mcp) (comunidade, stdio) |
| WhatsApp Business (Cloud API) | `whatsapp` | mensageria | [link](https://business.whatsapp.com/products/business-platform) | WhatsApp Cloud API (Meta Graph) | [whatsapp-mcp (comunidade)](https://github.com/lharries/whatsapp-mcp) (comunidade, stdio) |
| Spotify | `spotify` | midia | [link](https://www.spotify.com/) | Spotify Web API | - |
| YouTube | `youtube` | midia | [link](https://www.youtube.com/) | YouTube Data API v3 | - |
| Sentry | `sentry` | monitoramento | [link](https://sentry.io/) | Sentry API + MCP oficial | [Sentry MCP](https://github.com/getsentry/sentry-mcp) (oficial, http) |
| Navegador (Playwright) | `playwright` | navegador | [link](https://playwright.dev/) | Playwright MCP oficial (Microsoft) | [Playwright MCP](https://github.com/microsoft/playwright-mcp) (oficial, stdio) |
| AWS | `aws` | nuvem | [link](https://aws.amazon.com/) | AWS APIs + MCP servers oficiais | [AWS MCP Servers](https://github.com/awslabs/mcp) (oficial, stdio) |
| Cloudflare | `cloudflare` | nuvem | [link](https://www.cloudflare.com/) | Cloudflare API + MCP oficial | [Cloudflare MCP Servers](https://github.com/cloudflare/mcp-server-cloudflare) (oficial, stdio) |
| Stripe | `stripe` | pagamentos | [link](https://stripe.com/) | Stripe API + Agent Toolkit/MCP | [Stripe MCP](https://github.com/stripe/agent-toolkit) (oficial, stdio) |
| Google Calendar | `google_calendar` | produtividade | [link](https://calendar.google.com/) | Google Calendar API | - |
| Notion | `notion` | produtividade | [link](https://www.notion.so/) | Notion API + MCP hospedado | [Notion MCP](https://developers.notion.com/docs/mcp) (oficial, http) |
| Todoist | `todoist` | produtividade | [link](https://todoist.com/) | Todoist REST API | - |
| Trello | `trello` | produtividade | [link](https://trello.com/) | Trello REST API | - |
| Instagram (Graph API) | `instagram` | social | [link](https://business.instagram.com/) | Instagram Graph API | - |
| LinkedIn | `linkedin` | social | [link](https://www.linkedin.com/) | LinkedIn Marketing/Share API | - |
| Reddit | `reddit` | social | [link](https://www.reddit.com/) | Reddit API | - |
| X (Twitter) | `x_twitter` | social | [link](https://x.com/) | X API v2 | - |

## Notificacoes de relatorio

| Conector | Tipo | Variaveis de ambiente |
|---|---|---|
| Webhook generico | webhook | `TPS_WEBHOOK_URL` |
| Discord | discord | `TPS_DISCORD_WEBHOOK_URL` |
| Slack | slack | `TPS_SLACK_WEBHOOK_URL` |
| Telegram | telegram | `TPS_TELEGRAM_BOT_TOKEN`, `TPS_TELEGRAM_CHAT_ID` |
| WhatsApp Business (Cloud API) | whatsapp | `TPS_WHATSAPP_TOKEN`, `TPS_WHATSAPP_PHONE_ID`, `TPS_WHATSAPP_TO` |

Exemplo:

```sh
export TPS_TELEGRAM_BOT_TOKEN="123:abc"
export TPS_TELEGRAM_CHAT_ID="987654321"

./tps.sh connect notify telegram --dry-run   # confere o payload
./tps.sh connect notify telegram             # envia o ultimo relatorio
```

## MCP: o que e gerado

Para MCP local (stdio), o TPS gera o comando e as variaveis esperadas:

```json
{
  "mcp": {
    "github": {
      "type": "local",
      "command": ["docker", "run", "-i", "--rm", "-e", "GITHUB_PERSONAL_ACCESS_TOKEN", "ghcr.io/github/github-mcp-server"],
      "enabled": true,
      "environment": {
        "GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_PERSONAL_ACCESS_TOKEN}"
      }
    }
  }
}
```

Para MCP remoto (HTTP/SSE), gera a URL e o tipo:

```json
{
  "mcp": {
    "notion": {
      "type": "remote",
      "url": "https://mcp.notion.com/mcp",
      "enabled": true
    }
  }
}
```

Cole o bloco no arquivo de configuracao do seu cliente:

- OpenCode: `opencode.json` / `~/.config/opencode/opencode.json`
- Claude Desktop: `claude_desktop_config.json`
- Cursor: `.cursor/mcp.json`

## Onde procurar MCP que nao esta no catalogo

O TPS nao inventa servidores. Se um app nao tem MCP catalogado, use a busca do
registry oficial:

```sh
./tps.sh connect show instagram
# mostra: https://registry.modelcontextprotocol.io/?q=instagram
```

Antes de instalar um MCP da comunidade, verifique autor, permissões e se ele
pede sua senha. Prefira OAuth e escopos minimos.

## Adicionar um conector local

Crie `~/.tps/connectors.local.json`:

```json
{
  "connectors": [
    {
      "id": "meu_app",
      "name": "Meu App",
      "category": "produtividade",
      "description": "Integracao com a API oficial do meu app.",
      "official_site": "https://meuapp.example",
      "docs": "https://meuapp.example/docs",
      "api": "Minha API REST",
      "auth": ["OAuth 2.0"],
      "capabilities": ["ler dados", "criar item"],
      "mcp": null,
      "notify": null,
      "risk": "medio",
      "notes": "Uso apenas na minha conta."
    }
  ]
}
```

O catalogo e validado no carregamento: `id` unico, URLs `https://`, campos
obrigatorios e formato de `notify`/`mcp`.
