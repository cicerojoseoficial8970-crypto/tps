# Resposta a incidentes

## Primeiras 30 minutos

1. **Confirme e delimite** - o que foi afetado, desde quando, quais contas/sistemas.
2. **Contenha sem destruir evidencia** - isole da rede (Wi-Fi off, VLAN, firewall) em vez de formatar imediatamente.
3. **Preserve logs** - copie para midia separada; nao sobrescreva.
4. **Troque credenciais** a partir de um dispositivo confiavel, priorizando e-mail, banco e contas com MFA.
5. **Revogue sessoes e tokens** - trocar senha nao encerra sessoes antigas em todos os servicos.
6. **Comunique** - usuarios afetados, provedor, e autoridades quando houver dados pessoais (LGPD).

## Ordem de recuperacao

- Contas de e-mail e recuperacao de senha primeiro (sao a chave de tudo).
- Depois servicos financeiros e administrativos.
- Por ultimo dispositivos e redes locais, apos varredura limpa.

## Android comprometido

Sinais: apps desconhecidos com administrador, acessibilidade ativa sem motivo, consumo anormal, pop-ups. Acoes: desconecte da rede, remova administradores desconhecidos, revogue sessoes das contas, rode verificacao de malware, e se a duvida persistir, restaure de fabrica e reinstale apenas apps necessarios. Nao faca root para "investigar".

## Vazamento de credenciais

Se uma senha apareceu em vazamento: troque imediatamente, nunca reutilize, ative MFA e verifique sessoes/dispositivos conectados. Considere a senha comprometida mesmo que o servico nao tenha sido invadido.

## Comunicacao e legal

No Brasil, incidentes com dados pessoais podem exigir comunicacao a ANPD e aos titulares (LGPD). Guarde evidencias e decisoes. Nao pague resgate sem orientacao especializada; pagar nao garante recuperacao e financia o crime.

## Pos-incidente

- Causa raiz, nao apenas o sintoma.
- Controles que teriam detectado antes.
- Testes de restauracao de backup.
- Atualizacao de runbooks e treinamento.
- Registro do que funcionou e do que falhou.

## O que nao fazer

- Nao apagar logs ou "limpar" o dispositivo antes de coletar evidencia.
- Nao usar a mesma senha em varios servicos durante a recuperacao.
- Nao acessar contas comprometidas de um dispositivo possivelmente infectado.
- Nao anunciar detalhes publicamente antes de conter e corrigir.
