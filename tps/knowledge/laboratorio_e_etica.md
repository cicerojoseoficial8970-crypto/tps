# Laboratorio e etica

## Autorizacao

Antes de qualquer teste, tenha uma das duas coisas:

1. O alvo e seu (dispositivo, rede domestica, VM na sua maquina).
2. Existe autorizacao escrita, com escopo, periodo, contatos e limites.

Autorizacao verbal ou "achei que podia" nao protege legalmente. Em ambiente corporativo, o documento costuma se chamar "termo de autorizacao de teste de intrusao" ou "rules of engagement".

## Laboratorio seguro

- **VMs locais**: Metasploitable, DVWA, Juice Shop, OWASP WebGoat.
- **Containers**: Docker no proprio Termux ou em um PC; rede isolada.
- **Plataformas de treino**: TryHackMe, Hack The Box, PortSwigger Web Security Academy.
- **Rede isolada**: laboratorio sem rota para a internet ou para a rede da familia/empresa.

No Termux, o mais pratico e usar `proot-distro` com Kali para ferramentas que nao existem no Android, sempre apontando para VMs/labs, nunca para alvos reais.

## Metasploit com responsabilidade

Metasploit e uma ferramenta legitima de teste autorizado. O TPS so usa modulos `auxiliary/scanner/*` em modo `check`, porque o objetivo e confirmar configuracao, nao explorar. Modulos de exploit, payload, persistencia e pos-exploracao ficam fora do escopo por design.

## Divulgacao responsavel

Encontrou falha em um servico de terceiros? Nao explore, nao acesse dados, nao publique. Procure o contato de seguranca (`security.txt`, canal de bug bounty), descreva o minimo necessario e de prazo razoavel para correcao. No Brasil, acesso nao autorizado e crime mesmo com "boa intencao".

## Limites do TPS

- Nao rouba senhas, cookies, sessoes ou dados.
- Nao ensina a invadir contas de e-mail, bancos ou redes sociais.
- Nao automatiza exploracao contra alvos.
- Nao contorna autenticacao, antivirus ou controles de acesso.
- Nao faz varredura fora do escopo autorizado.

## Como pedir ajuda ao assistente

Bons pedidos: "como endurecer SSH no Termux", "o que significa HSTS ausente", "como separar IoT na rede", "como priorizar estes achados". Pedidos fora do limite recebem recusa e uma alternativa defensiva. Isso e intencional.
