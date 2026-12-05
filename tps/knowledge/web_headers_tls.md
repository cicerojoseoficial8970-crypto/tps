# Cabecalhos HTTP e TLS

## HSTS

`Strict-Transport-Security: max-age=31536000; includeSubDomains` forca HTTPS por um ano. Comece com max-age curto, valide subdominios e aumente. Sem HSTS, um ataque de downgrade ou Wi-Fi hostil pode interceptar a primeira requisicao.

## Content-Security-Policy

CSP reduz XSS e injecao de conteudo. Uma base restritiva:

```text
default-src 'self'; script-src 'self' 'nonce-<aleatorio>'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'
```

Evite `unsafe-inline` e `unsafe-eval`. Implante em `Content-Security-Policy-Report-Only` primeiro, colete violacoes e depois bloqueie.

## Cabecalhos de apoio

- `X-Content-Type-Options: nosniff` evita MIME sniffing.
- `X-Frame-Options: DENY` (ou CSP `frame-ancestors`) evita clickjacking.
- `Referrer-Policy: strict-origin-when-cross-origin` limita vazamento de URL.
- `Permissions-Policy` desliga camera, microfone, geolocalizacao nao usados.
- Remova `Server` e `X-Powered-By` detalhados; reduzem fingerprinting.

## Cookies

Cookies de sessao precisam de `Secure`, `HttpOnly` e `SameSite=Lax` ou `Strict`. `HttpOnly` impede leitura por JavaScript; `Secure` evita envio em HTTP; `SameSite` reduz CSRF. Cookies de terceiros devem ser evitados.

## TLS

- Use TLS 1.2 e 1.3; desabilite 1.0/1.1 e SSL.
- Prefira cifras AEAD (AES-GCM, ChaCha20-Poly1305).
- Certificado valido, nome correto, cadeia completa e renovacao automatizada.
- Ative OCSP stapling quando possivel.
- Redirecione HTTP para HTTPS com 301.
- Nao use certificados autoassinados em producao.

## Como validar

O TPS faz uma requisicao GET passiva e analisa a resposta. Para validar manualmente:

```sh
curl -sI https://exemplo.local | sort
openssl s_client -connect exemplo.local:443 -servername exemplo.local </dev/null
```

Compare com a baseline do OWASP Secure Headers Project. Nao use scanners online em alvos que nao sao seus.

## Erros comuns

- CSP presente mas com `unsafe-inline` (quase inutil contra XSS).
- HSTS apenas na pagina inicial, nao no dominio inteiro.
- Cookies de sessao sem `Secure` porque o site "funciona em HTTP".
- Certificado renovado manualmente e esquecido ate expirar.
- Mistura de conteudo HTTP dentro de pagina HTTPS (mixed content).
