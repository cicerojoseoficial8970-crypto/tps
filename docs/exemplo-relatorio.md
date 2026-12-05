# Relatorio TPS - web

- **Alvo:** `http://127.0.0.1:8770/`
- **Ferramenta:** `web`
- **Executado em:** 2026-12-05T13:10:36Z
- **Gerado em:** 2026-12-05T13:10:36Z
- **Achados:** 6

| Severidade | Quantidade |
|---|---:|
| Critico | 0 |
| Alto | 0 |
| Medio | 2 |
| Baixo | 2 |
| Informativo | 2 |

## Achados

### [Medio] Content-Security-Policy ausente

`web-01`

Sem CSP, a mitigacao de XSS e injecao de conteudo fica reduzida.

**Recomendacao:** Defina uma CSP restritiva, comecando em report-only e ajustando fontes permitidas.

**Referencias:**

- https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html

### [Medio] Protecao contra clickjacking ausente

`web-03`

Nem X-Frame-Options valido nem CSP frame-ancestors foram encontrados.

**Recomendacao:** Use Content-Security-Policy: frame-ancestors 'none' (ou 'self') e X-Frame-Options: DENY.

### [Baixo] Referrer-Policy ausente

`web-04`

A URL pode vazar em cabecalhos Referer para sites de terceiros.

**Recomendacao:** Envie: Referrer-Policy: strict-origin-when-cross-origin

### [Baixo] X-Content-Type-Options ausente ou invalido

`web-02`

Sem 'nosniff', o navegador pode interpretar respostas com MIME type incorreto.

**Recomendacao:** Envie: X-Content-Type-Options: nosniff

### [Informativo] Cabecalho Server revela tecnologia

`web-06`

Valor: SimpleHTTP/0.6 Python/3.14.10. Banner detalhado facilita fingerprinting.

**Recomendacao:** Minimize a informacao de versao no cabecalho Server.

### [Informativo] Permissions-Policy ausente

`web-05`

Sem politica, recursos como camera, microfone e geolocalizacao ficam com padrao do navegador.

**Recomendacao:** Desabilite recursos nao usados, ex: Permissions-Policy: geolocation=(), camera=(), microphone=()

## Notas

- Requisicao passiva GET em 127.0.0.1; nenhum payload, login ou teste intrusivo foi enviado.

---

Relatorio gerado pelo TPS para uso defensivo em alvos proprios ou autorizados. Achados automaticos nao substituem validacao manual. Nao use este material para acessar sistemas de terceiros.
