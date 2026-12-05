# TPS — Relatório Técnico e de Produto

**Versão:** 1.0
**Data:** 05/12/2026
**Status:** especificação para evolução do CLI para aplicativo
**Base:** código em `~/TPS` (v0.1.0), 18 testes automatizados

---

## 1. Sumário executivo

O TPS é um assistente de **ciberseguranca defensiva** para Android/Termux. Ele
faz inventário do proprio dispositivo e de redes autorizadas, identifica
configuracoes fracas, consulta vulnerabilidades conhecidas (NVD) e produz
relatorios acionaveis de hardening.

O CLI ja esta funcional. Este relatorio descreve como transforma-lo em
aplicativo, com decisoes de arquitetura, telas, modelo de dados, API, roadmap,
riscos e limites legais.

**Decisao central:** o app continua **defensivo e com escopo autorizado**. Nao
entram captura de credenciais, exploracao automatica, persistencia ou ataques a
terceiros. Essa restricao nao e apenas etica: e o que permite publicar, vender e
operar o produto sem violar lei ou politica de loja.

**Recomendacao de arquitetura:** aplicativo como cliente + *agente* TPS rodando
em Termux/PC/servidor via API local. O Android sem root nao permite varredura de
portas confiavel dentro de um app comum; o agente resolve isso sem depender de
root.

---

## 2. Contexto e problema

Usuarios domesticos e pequenos times tecnicos acumulam dispositivos, servicos
expostos e configuracoes padrao sem visibilidade. As consequencias mais comuns
nao sao ataques sofisticados, e sim:

- roteador com senha padrao e WPS ativo;
- banco de dados ou Redis escutando em `0.0.0.0`;
- servico sem patch de seguranca ha meses;
- site sem HSTS/CSP e cookies sem `Secure`/`HttpOnly`;
- chaves SSH com permissao aberta;
- ausencia de backup e de deteccao.

Ferramentas existentes exigem conhecimento de linha de comando, nao explicam o
risco no contexto do usuario e nao organizam a correcao. O TPS preenche essa
lacuna com linguagem simples, priorizacao por risco e trilha de auditoria.

---

## 3. Visao do produto

> "Um assistente que olha para o que e seu, mostra o que esta fraco, explica o
> risco e diz exatamente o que fazer — sem tocar em nada que nao seja seu."

**Proposta de valor**

1. **Clareza:** cada achado tem severidade, evidencia e correcao.
2. **Seguranca por padrao:** bloqueio de alvos fora do escopo antes de executar.
3. **Local-first:** dados ficam no dispositivo; LLM e opcional.
4. **Evolucao:** de relatorio estatico para acompanhamento continuo.

**Nao objetivos**

- Ser kit de invasao.
- Capturar senhas, cookies, sessoes ou trafego de terceiros.
- Executar exploits ou payloads.
- Monitorar pessoas sem consentimento.

---

## 4. Publico-alvo e personas

| Persona | Necessidade | Uso do TPS |
|---|---|---|
| Entusiasta tecnico | Saber se o Android/Termux esta exposto | `audit`, `discover`, `scan` na rede de casa |
| Desenvolvedor solo | Publicar site/app sem falhas obvias | `web`, `cve`, checklist OWASP |
| Pequeno negocio | Inventario e hardening sem consultoria cara | `discover`, `scan`, relatorios periodicos |
| Estudante de seguranca | Aprender metodologia em laboratorio | `ask`, labs, relatorios |
| Responsavel por TI | Evidencia e priorizacao | Exportacao JSON/Markdown, historico |

---

## 5. Funcionalidades

### 5.1 Implementado no CLI (MVP)

| Funcao | Descricao | Estado |
|---|---|---|
| Escopo autorizado | Loopback/privado automatico + allowlist com motivo/data | Pronto |
| `audit` | Patch Android, `ro.secure`, `ro.debuggable`, SSH, `sshd_config`, sockets | Pronto |
| `scan` | nmap connect, deteccao de servico, portas de risco | Pronto |
| `discover` | Descoberta de hosts em faixa /24 ou menor | Pronto |
| `web` | HSTS, CSP, cookies, TLS, certificado, banner | Pronto |
| `cve` | NVD API 2.0 + cache + `--from-scan` | Pronto |
| `msf-check` | Metasploit somente `auxiliary/scanner` + `check` | Pronto (opcional) |
| `ask` | Base local + Ollama/OpenAI + fallback offline | Pronto |
| Relatorios | Markdown + JSON por execucao | Pronto |

### 5.2 App v1 (escopo proposto)

1. **Onboarding** com explicacao legal e confirmacao de propriedade.
2. **Tela inicial** com score de postura e ultimos achados.
3. **Auditoria do dispositivo** em um toque.
4. **Inventario de rede** com descoberta e status por host.
5. **Detalhe do achado** com evidencia, risco e botao "como corrigir".
6. **Historico** com comparacao entre execucoes.
7. **Geracao/exportacao** de relatorio PDF/Markdown.
8. **Assistente** contextual com base local e LLM opcional.
9. **Gerenciador de escopo** com registro de autorizacao.

### 5.3 Futuro

- Agendamento e notificacao de mudancas ("nova porta aberta").
- Baseline por dispositivo e alerta de desvio.
- Integracao com Tailscale/VPN para auditoria remota autorizada.
- Checklists guiados de correcao (roteador, Android, servidor).
- Multiusuario para pequenos times, com papeis.
- Exportacao para ferramentas de ticketing.

---

## 6. Arquitetura

### 6.1 Estado atual (CLI)

```mermaid
flowchart LR
    U[Usuario] --> CLI[tps CLI]
    CLI --> SC[scope.py<br/>resolucao + allowlist]
    SC -->|autorizado| T[Ferramentas]
    SC -->|bloqueado| X[Erro + instrucao]
    T --> N[nmap]
    T --> W[HTTP/TLS passivo]
    T --> A[Android/getprop/ss]
    T --> C[NVD API]
    T --> M[msfconsole check]
    CLI --> K[Base de conhecimento]
    CLI --> L[Ollama/OpenAI opcional]
    CLI --> R[Relatorios JSON/MD]
```

**Caracteristicas**

- Python 3.10+ sem dependencias externas.
- Execucao local, sem telemetria.
- Escopo validado no inicio de cada ferramenta (defesa em profundidade).
- Relatorios em `~/.tps/runs/`.

### 6.2 Arquitetura alvo do aplicativo

```mermaid
flowchart TB
    subgraph Android
        APP[App Kotlin/Compose]
        DB[(Room/SQLite)]
        APP --- DB
    end
    subgraph Agente
        API[API local<br/>FastAPI]
        ENGINE[Motor TPS<br/>scope + ferramentas]
        API --- ENGINE
    end
    APP -->|HTTPS local / Tailscale| API
    ENGINE --> NMAP[nmap]
    ENGINE --> NVD[NVD]
    ENGINE --> LLM[Ollama opcional]
    ENGINE --> FILES[Relatorios]
```

**Por que agente separado?**

- Apps Android comuns nao podem executar nmap nem abrir sockets raw.
- Varredura precisa de rede e de binarios que o sandbox do app bloqueia.
- O agente pode rodar no proprio Termux, em um PC da casa ou em um servidor
  pessoal, sempre com escopo.

### 6.3 Realidade tecnica do Android (decisao critica)

| Abordagem | Viavel? | Observacao |
|---|---|---|
| nmap embutido no APK | Difícil | Exige binario por ABI, `exec`, contorna sandbox; politica de loja restritiva |
| App puro com sockets Java | Parcial | TCP connect funciona, mas sem deteccao de servico e sem raw scan |
| App + agente Termux | **Recomendado** | Mantem o motor atual, sem root, com isolamento |
| App + backend remoto | Sim | Bom para multi-dispositivo; exige consentimento e escopo no servidor |
| Distribuicao so Termux/F-Droid | Sim | Menor alcance, publico mais tecnico |

**Consequencia de produto:** o app deve ser um **cliente de auditoria**, nao um
"scanner portatil" que promete o que o Android nao entrega.

---

## 7. Modelo de dados

### 7.1 Achado (`Finding`)

```json
{
  "id": "web-01",
  "title": "Content-Security-Policy ausente",
  "severity": "medium",
  "detail": "Sem CSP, a mitigacao de XSS fica reduzida.",
  "evidence": "",
  "recommendation": "Defina uma CSP restritiva, comecando em report-only.",
  "refs": ["https://owasp.org/..."]
}
```

Severidades: `critical`, `high`, `medium`, `low`, `info`.

### 7.2 Execucao (`Run`)

```json
{
  "tool": "web",
  "target": "https://meusite.local",
  "started": "2026-12-05T13:10:36Z",
  "findings": [],
  "raw": {},
  "notes": [],
  "artifacts": []
}
```

### 7.3 Escopo autorizado

```json
{
  "target": "lab.exemplo.net",
  "kind": "host",
  "ips": ["203.0.113.10"],
  "reason": "VM do meu laboratorio, autorizacao escrita em 2026-12-05",
  "added_at": "2026-12-05T13:00:00Z"
}
```

### 7.4 Entidades do app

| Entidade | Campos principais |
|---|---|
| `Device` | id, nome, plataforma, ultimo patch, ultima auditoria |
| `Network` | id, cidr, rotulo, autorizada_em |
| `Scan` | id, tipo, alvo, inicio, fim, status, resumo |
| `Finding` | id, scan_id, severidade, titulo, evidencia, correcao, status |
| `ScopeEntry` | alvo, tipo, motivo, criado_em, expira_em |
| `Report` | id, scan_id, formato, caminho, criado_em |
| `ChatMessage` | id, pergunta, resposta, fontes, modelo |

Status do achado: `open`, `accepted_risk`, `fixed`, `false_positive`.

---

## 8. Fluxos principais

### 8.1 Auditoria do dispositivo

1. App verifica se o agente esta acessivel.
2. Usuario toca em "Auditar este dispositivo".
3. Agente coleta `getprop`, permissoes, SSH e sockets (quando possivel).
4. Motor gera achados e score.
5. App mostra resumo e detalhes; usuario pode exportar.

### 8.2 Inventario de rede

1. Usuario informa a faixa (`192.168.0.0/24`) e confirma propriedade.
2. Agente valida faixa (max /24) e executa descoberta.
3. App lista hosts, destaca desconhecidos.
4. Usuario seleciona host e roda scan de portas.
5. Cada servico de risco vira achado com correcao.

### 8.3 Auditoria web

1. Usuario informa URL.
2. Agente confirma escopo do hostname e resolve IPs.
3. Requisicao GET passiva; coleta cabecalhos e TLS.
4. App mostra achados e compara com execucao anterior.

### 8.4 Pergunta ao assistente

1. App envia pergunta + contexto do scan atual.
2. Agente recupera trechos da base local.
3. Se LLM configurado, sintetiza com prompt defensivo.
4. Resposta cita fontes; usuario pode salvar no relatorio.

---

## 9. Seguranca e modelo de ameacas

### 9.1 Ativos

- Dados de auditoria (IPs, servicos, versoes).
- Autorizacoes de escopo.
- Configuracao de LLM e chaves de API.
- Relatorios exportados.

### 9.2 Ameacas e controles

| Ameaca | Controle |
|---|---|
| Uso contra terceiros | Escopo obrigatorio, bloqueio de IP publico, registro de motivo |
| DNS rebinding para fora do escopo | Resolver e validar **todos** os IPs antes de cada requisicao/salto |
| Vazamento de relatorios | Armazenamento privado do app, exportacao explicita, sem telemetria |
| Chave de API exposta | Armazenamento seguro (Keystore), nunca em log |
| Prompt injection no assistente | Prompt de sistema imutavel, contexto tratado como dado, recusa de pedidos ofensivos |
| Agente exposto na rede | Token de dispositivo, bind em loopback/Tailscale, sem porta publica |
| Dados sensiveis em evidencia | Sanitizacao (sem senhas, tokens, cookies) antes de salvar/exportar |

### 9.3 Regras de produto inegociaveis

1. Nenhuma funcao de captura de credenciais.
2. Nenhum exploit ou payload.
3. Nenhuma varredura fora do escopo, nem "modo stealth".
4. Nenhuma coleta silenciosa.
5. Recusa explicita e alternativa defensiva no assistente.

---

## 10. Transformacao em aplicativo

### 10.1 Opcoes de arquitetura

| Opcao | Descricao | Pros | Contras |
|---|---|---|---|
| **A. App + agente local** | App chama API do TPS no Termux/PC | Reutiliza 100% do motor; sem root; simples | Requer agente ativo; configuracao inicial |
| B. App + backend | Servidor faz scans | Multi-dispositivo, historico central | Custo, LGPD, risco de uso contra terceiros |
| C. App nativo limitado | So postura do dispositivo + HTTP | Instalacao simples | Sem nmap; escopo reduzido |
| D. App Termux/F-Droid | Empacota Python+nmap | Poder total | Peso, UX, publico tecnico |

**Recomendacao:** comecar com **A**, oferecer **C** como modo "sem agente" e
avaliar **B** apenas para times, com escopo e auditoria no servidor.

### 10.2 Stack sugerida

**App (recomendado):** Kotlin + Jetpack Compose + Room + WorkManager + Keystore.
**Alternativa multiplataforma:** Flutter ou React Native (se houver equipe web).

**Agente:** Python atual + FastAPI + Uvicorn, empacotado para Termux (`pkg`) e
para PC (binario com PyInstaller opcional). Autenticacao por token local.

**LLM:** Ollama local no agente (padrao) ou API compativel com OpenAI (opt-in).

**Relatorios:** Markdown/JSON no agente; PDF gerado no app (Android PdfDocument)
ou no agente (WeasyPrint, opcional).

### 10.3 Telas e navegacao

```text
[Onboarding] -> [Home] -> [Dispositivo] -> [Achado]
                  |-> [Rede] -> [Host] -> [Scan] -> [Achado]
                  |-> [Web] -> [Resultado] -> [Achado]
                  |-> [Assistente]
                  |-> [Relatorios]
                  |-> [Escopo]
                  |-> [Ajustes]
```

**Home**
```text
+----------------------------------+
| TPS            [status agente]   |
| Postura: 72/100  ^ 4 pontos      |
| -------------------------------- |
| 2 altos  3 medios  5 baixos      |
| [!] Redis exposto na rede        |
| [!] Android sem patch ha 130 dias|
| [Auditar dispositivo] [Nova rede]|
+----------------------------------+
```

**Achado**
```text
+----------------------------------+
| < voltar     [ALTO]              |
| Redis exposto na porta 6379      |
| ---------------------------------|
| O que e: ...                     |
| Evidencia: 192.168.0.12:6379     |
| Risco: leitura/escrita sem senha |
| [Como corrigir]  [Marcar corrigido]|
| [Ver referencia]                 |
+----------------------------------+
```

**Rede**
```text
+----------------------------------+
| 192.168.0.0/24      12 hosts     |
| 192.168.0.1  roteador    [scan]  |
| 192.168.0.12 servidor    [scan]  |
| 192.168.0.30 desconhecido[scan]  |
| [+ Autorizar outra faixa]        |
+----------------------------------+
```

**Escopo**
```text
+----------------------------------+
| Alvos autorizados                |
| lab.local  ate 10/01  [revogar]  |
| 203.0.113.0/24  lab   [revogar]  |
| ---------------------------------|
| [+ Autorizar alvo]               |
| Motivo obrigatorio (min. 8 char) |
+----------------------------------+
```

### 10.4 API sugerida (agente)

Base: `http://127.0.0.1:8787` com `Authorization: Bearer <token>` (rotas com
prefixo `/v1`, exceto `/health`).

> Contrato completo e validavel em [`docs/openapi.yaml`](openapi.yaml) (OpenAPI
> 3.1): inclui todos os endpoints do CLI, os conectores, os schemas de `Run` e
> `Finding`, autenticacao bearer e a politica de escopo.

| Metodo | Rota | Funcao |
|---|---|---|
| GET | `/health` | status e versao |
| GET/POST | `/v1/scope` | lista/autoriza allowlist |
| DELETE | `/v1/scope/{target}` | revoga |
| POST | `/v1/audits/device` | auditoria local |
| POST | `/v1/netinfo` | interfaces, rotas e sockets |
| POST | `/v1/discover` | descoberta de faixa |
| POST | `/v1/scans` | scan de portas/servicos |
| POST | `/v1/web-audits` | auditoria HTTP/TLS |
| POST | `/v1/dns-audits` | SPF, DMARC, DKIM, DNSSEC, CAA |
| POST | `/v1/tls-audits` | certificado, protocolos e cifras |
| POST | `/v1/whois` | WHOIS/RDAP |
| GET | `/v1/cves` | consulta NVD |
| POST | `/v1/assistant` | pergunta |
| GET | `/v1/tools` | catalogo de ferramentas |
| GET | `/v1/connectors` | catalogo de conectores |
| GET | `/v1/connectors/{id}` | detalhe do conector |
| POST | `/v1/connectors/{id}/enable` | habilita |
| POST | `/v1/connectors/{id}/disable` | desabilita |
| GET | `/v1/connectors/{id}/mcp` | config MCP |
| POST | `/v1/connectors/{id}/notify` | envia relatorio |
| GET | `/v1/runs` | historico |
| GET | `/v1/runs/{id}` | detalhe |
| GET | `/v1/runs/{id}/report` | relatorio Markdown |
| GET | `/v1/runs/{id}/findings` | dados JSON |

**Exemplo — criar scan**

```http
POST /v1/scans
Content-Type: application/json

{ "target": "192.168.0.12", "ports": "1-10000", "nse_safe": false }
```

```json
{
  "id": "run_20261205_131500",
  "status": "queued",
  "target": "192.168.0.12",
  "scope_basis": "rede local/loopback"
}
```

**Exemplo — erro de escopo (HTTP 403)**

```json
{
  "error": "target_out_of_scope",
  "message": "Alvo publico sem autorizacao. Use POST /v1/scope com motivo.",
  "target": "203.0.113.50"
}
```

### 10.5 Offline-first

- App guarda historico local em Room.
- Agente mantem a fonte de verdade dos relatorios.
- Sincronizacao por `run_id`; conflito resolve pelo mais recente.
- Sem nuvem por padrao. Exportacao manual.

### 10.6 Notificacoes e automacao

- WorkManager executa auditoria semanal quando o agente esta acessivel.
- Notificacao apenas para mudanca relevante (novo host, nova porta, patch vencido).
- Sem coleta em background sem permissao explicita.

---

## 11. Roadmap

### Fase 0 — Fundacao (1 semana)

- API FastAPI sobre o motor atual.
- Token local, logs, testes de contrato.
- Empacotamento do agente para Termux.

### Fase 1 — App MVP (4-6 semanas)

- Onboarding legal + Home + Dispositivo + Rede + Achado.
- Consumo da API, Room, exportacao Markdown/PDF.
- Escopo com confirmacao e historico.
- Testes em Android 13-16.

### Fase 2 — Beta fechado (3-4 semanas)

- Assistente com contexto do scan.
- Comparacao entre execucoes e baseline.
- Acessibilidade, tema claro/escuro, i18n PT/EN.
- Instrumentacao de erros sem dados sensiveis.

### Fase 3 — Publicacao (2-3 semanas)

- Politica de privacidade e termos.
- Revisao de seguranca do agente (rate limit, bind, token).
- Distribuicao: GitHub/F-Droid para agente; Play Store para app cliente.
- Documentacao e canal de suporte.

**Esforco estimado:** 10-14 semanas com 1 dev Android + 1 dev backend/seguranca
em meio periodo.

---

## 12. Requisitos nao funcionais

| Categoria | Requisito |
|---|---|
| Privacidade | Sem telemetria; dados locais; exportacao explicita |
| Seguranca | Token no Keystore; bind loopback/Tailscale; sem porta publica |
| Desempenho | Home < 1s; scan /24 < 60s; web audit < 15s |
| Robustez | Timeout, retry limitado, estado offline claro |
| Acessibilidade | Contraste AA, fontes escalaveis, labels em botoes |
| Compatibilidade | Android 10+ (API 29+); Termux opcional |
| Idioma | PT-BR padrao; EN como secundario |
| Auditoria | Toda acao em alvo externo registra motivo e data |

---

## 13. Metricas de sucesso

- % de usuarios que corrigem ao menos 1 achado na primeira semana.
- Tempo medio entre "achado" e "corrigido".
- Numero de achados altos/criticos abertos por dispositivo.
- Retencao em 30 dias.
- Taxa de execucoes bloqueadas por escopo (indica que a trava funciona).
- NPS e pedidos de funcionalidade defensiva.

---

## 14. Riscos e mitigacao

| Risco | Probabilidade | Impacto | Mitigacao |
|---|---|---|---|
| Uso indevido contra terceiros | Media | Alto | Escopo obrigatorio, bloqueio, termos, recusa no assistente |
| Rejeicao na loja por "hacking tool" | Media | Alto | Posicionamento defensivo, sem exploits, politicas claras |
| Android limitar execucao | Alta | Medio | Agente externo, modo limitado sem agente |
| Falsos positivos | Media | Medio | Explicar confianca, pedir validacao manual, CVEs com contexto |
| Dependencia de NVD/rate limit | Media | Baixo | Cache, chave de API, modo offline |
| Vazamento de relatorio | Baixa | Alto | Armazenamento privado, sanitizacao, sem nuvem |
| LLM alucinar | Media | Medio | RAG com fontes, aviso, temperatura baixa, resposta citada |

---

## 15. Legal, LGPD e politica de loja

- **Brasil:** acesso nao autorizado a sistema e crime (Lei 12.737/2012, art.
  154-A do Codigo Penal). O produto deve exigir declaracao de propriedade e
  manter registro.
- **LGPD:** relatorios podem conter dados pessoais (IPs, nomes de host). Padrao
  local, sem upload; exportacao sob controle do usuario; retencao configuravel.
- **Play Store:** apps de seguranca sao permitidos, mas ferramentas que facilitam
  acesso nao autorizado podem ser removidas. Evitar linguagem de "hackear",
  "invadir", "roubar senha"; reforcar auditoria do proprio dispositivo.
- **Termux/F-Droid:** canal adequado para o agente, com aviso legal e codigo
  aberto.
- **Divulgacao responsavel:** orientar o usuario a procurar o dono do sistema,
  nunca explorar.

---

## 16. Anexos

### A. Exemplo de relatorio gerado

Ver [`docs/exemplo-relatorio.md`](exemplo-relatorio.md) — relatorio real
produzido por `tps web` contra um servidor local de teste (6 achados).

### B. Comandos atuais

```sh
./tps.sh init
./tps.sh audit
./tps.sh discover 192.168.0.0/24
./tps.sh scan 192.168.0.12 --ports 1-10000
./tps.sh web https://meusite.local
./tps.sh cve "openssh 9.6"
./tps.sh cve --from-scan
./tps.sh ask "como corrigir Redis exposto" --no-llm
./tps.sh authorize lab.local --reason "VM do meu laboratorio"
./tps.sh report
```

### C. Estrutura do codigo atual

```
tps/cli.py          comandos
tps/scope.py        autorizacao e bloqueio
tps/assistant.py    LLM + prompt defensivo
tps/knowledge.py    recuperacao local
tps/report.py       JSON + Markdown
tps/tools/          nmap, web, android, cve, msf
tps/knowledge/      8 documentos de referencia
tests/              18 testes
```

### D. Glossario

- **Escopo:** conjunto de alvos que o usuario pode testar.
- **Achado:** problema de seguranca com severidade e correcao.
- **Hardening:** reducao de superficie de ataque.
- **CVE:** identificador publico de vulnerabilidade.
- **CVSS:** escala de severidade (0-10).
- **HSTS/CSP:** cabecalhos de protecao do navegador.
- **RAG:** recuperacao de conhecimento antes de gerar resposta.
- **Agente:** processo local que executa as ferramentas.

---

**Conclusao:** o TPS ja tem o motor e a postura de seguranca necessarios. O
caminho de menor risco para o aplicativo e um cliente Android bem desenhado
sobre um agente local com API estavel, mantendo o escopo autorizado como
principio de arquitetura — nao como aviso de rodape.
