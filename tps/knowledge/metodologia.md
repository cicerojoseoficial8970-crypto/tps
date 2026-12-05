# Metodologia de auditoria

## Ciclo de trabalho defensivo

1. **Inventario** - descubra o que existe antes de testar: hosts, servicos, versoes, donos.
2. **Modelagem de ameaca** - o que importa? Dados, disponibilidade, contas, reputacao.
3. **Verificacao** - confirme configuracao e versoes com ferramentas passivas primeiro (nmap connect, cabecalhos HTTP, `ss`).
4. **Priorizacao** - corrija o que e exploravel e alcancavel, nao apenas o que tem CVSS alto.
5. **Correcao** - aplique patch, restrinja rede, adicione MFA, remova servico desnecessario.
6. **Revalidacao** - repita o teste e registre a evidencia.
7. **Deteccao** - garanta log/alerta para o que nao puder ser eliminado.

## Regra do menor privilegio

Todo servico deve rodar com o menor privilegio possivel, escutando apenas na interface necessaria. Se um banco de dados so precisa ser acessado pela aplicacao no mesmo host, vincule a `127.0.0.1`. Se o SSH so e usado na rede local, restrinja por firewall. Exposicao desnecessaria transforma uma falha media em incidente.

## Priorizacao por risco real

Use a formula pratica: `risco = probabilidade x impacto x exposicao`.

- Servico antigo exposto na internet: alta probabilidade e alta exposicao.
- Servico antigo apenas em localhost: impacto existe, mas exposicao e baixa.
- Credencial padrao em painel administrativo: probabilidade alta mesmo sem CVE.
- CVE critica sem caminho de exploracao no seu desenho: prioridade menor que configuracao fraca.

## Evidencia e relatorio

Um bom relatorio tem: alvo, data, metodo, comando executado, saida relevante, severidade, impacto e correcao. Nao cole dados sensiveis (senhas, tokens, dados pessoais). O TPS salva JSON e Markdown em `~/.tps/runs/` para manter trilha de auditoria.

## O que nao fazer

- Nao rodar varredura agressiva em rede de terceiros.
- Nao testar credenciais de outras pessoas.
- Nao usar tecnicas de evasao, persistencia ou exfiltracao.
- Nao publicar achados sem coordenacao responsavel com o dono.

## Checklist rapido

- [ ] Alvo e meu ou tenho autorizacao escrita?
- [ ] Fiz inventario e sei o que estou testando?
- [ ] Comecei pelo mais passivo?
- [ ] Registrei comandos e resultados?
- [ ] Classifiquei risco pelo contexto?
- [ ] Tenho plano de correcao e revalidacao?
