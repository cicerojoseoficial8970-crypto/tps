# Senhas, MFA e contas

## Senhas

- Use um gerenciador de senhas e senhas unicas por servico.
- Comprimento vence complexidade: 16+ caracteres aleatorios.
- Nunca reutilize a senha do e-mail em nada.
- Nao troque senha periodicamente sem motivo; troque quando houver suspeita ou vazamento.
- Verifique vazamentos conhecidos e troque as senhas afetadas.

## MFA

Priorize MFA resistente a phishing (passkeys/chaves FIDO2). TOTP e aceitavel; SMS e melhor que nada, mas vulneravel a SIM swap. Guarde codigos de recuperacao offline. Nao compartilhe codigos por chat.

## Contas criticas

E-mail e a conta de recuperacao de quase tudo. Proteja primeiro:

1. E-mail principal com MFA e senha unica.
2. Banco e financeiro com MFA.
3. Contas com "login com Google/Apple/Facebook".
4. Administracao de servidores e roteador.

Revise sessoes ativas e dispositivos conectados periodicamente. Remova acessos antigos.

## Wi-Fi

- WPA3 ou WPA2-AES; nunca WEP/WPS.
- Senha longa e unica para a rede.
- Troque credenciais padrao do painel do roteador.
- Desative WPS e administracao remota.
- Atualize firmware.
- Rede de convidados separada para visitantes e IoT.

## Gestao de segredos

Nao guarde senhas em texto puro em scripts, notas ou repositorios. Use variaveis de ambiente com cuidado, cofres (Bitwarden, KeePassXC) e, em servidores, cofres de segredos. Rotacione tokens e chaves. Remova segredos do historico do Git se vazaram.

## Engenharia social

Nenhum suporte legitimo pede sua senha, codigo MFA ou acesso remoto por ligacao surpresa. Desconfie de urgencia, erro de digitacao em dominio e anexos inesperados. Confirme por um canal independente.

## Recuperacao

Mantenha e-mail e telefone de recuperacao atualizados. Codigos de recuperacao impressos e guardados. Se perder acesso, o processo de recuperacao e o ponto mais fragil - proteja-o.
