# OWASP Top 10 (2021) - resumo defensivo

## A01 Controle de acesso quebrado

O problema mais comum. Verifique autorizacao no servidor em cada requisicao, nao apenas escondendo botoes na interface. Use negacao por padrao, IDs imprevisiveis e testes com dois usuarios diferentes. Em APIs, valide o dono do recurso em toda leitura/escrita.

## A02 Falhas criptograficas

Dados sensiveis em transito e em repouso. Use TLS moderno, hash de senha com Argon2id/bcrypt/scrypt, nunca MD5/SHA1 para senhas, e chaves fora do codigo. Criptografia caseira quase sempre esta errada.

## A03 Injecao

SQL, NoSQL, comando, LDAP, template. A defesa principal e separar dados de codigo: consultas parametrizadas, ORMs bem usados, allowlist de comandos. WAF ajuda, mas nao substitui codigo correto.

## A04 Design inseguro

Regras de negocio precisam de limites: quantidade, preco, sequencia, concorrencia. Modelagem de ameaca no inicio do projeto custa menos que corrigir depois. Pergunte "o que acontece se o usuario pular esta etapa?".

## A05 Configuracao incorreta

Padroes de fabrica, contas de teste, mensagens de erro detalhadas, portas desnecessarias, diretorios listaveis, cloud storage publico. Hardening e inventario continuo resolvem a maior parte.

## A06 Componentes vulneraveis

Mantenha dependencias atualizadas e saiba o que usa (SBOM). Uma biblioteca antiga em producao pode ser o caminho mais facil. O TPS consulta o NVD por produto/versao, mas confirme a versao real do servico.

## A07 Falhas de identificacao e autenticacao

MFA, bloqueio progressivo, senhas longas, verificacao de sessoes, rotacao de tokens. Nao revele se o usuario existe. Recuperacao de senha e tao critica quanto o login.

## A08 Falhas de integridade de software e dados

Assine artefatos, verifique atualizacoes, proteja pipelines CI/CD, use lockfiles. Um atacante que altera o build compromete tudo downstream.

## A09 Falhas de log e monitoramento

Registre autenticacao, autorizacao, erros e mudancas administrativas. Alerta sem ruido. Sem log, um incidente pode durar meses sem ser percebido. Proteja os logs contra alteracao.

## A10 SSRF

Servidor que busca URL fornecida pelo usuario pode alcancar rede interna, metadata de cloud e servicos locais. Valide destino, bloqueie IPs privados/loopback, use allowlist e resolva DNS antes de conectar.

## Prioridade pratica

1. Controle de acesso e autenticacao.
2. Injecao e configuracao.
3. Componentes desatualizados.
4. Logs e deteccao.

Corrija o que e exploravel no seu contexto, com evidencia, e revalide.
