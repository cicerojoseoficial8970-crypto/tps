# Hardening de Termux e Android

## Atualizacoes

O patch de seguranca do Android e o item mais importante. Verifique com `getprop ro.build.version.security_patch`. Patches com mais de 90-120 dias merecem atencao; acima de um ano, risco alto. No Termux, mantenha pacotes atualizados: `pkg update && pkg upgrade`. Evite builds `userdebug`, `eng` ou assinadas com `test-keys` no uso diario.

## Superficie de rede

Liste o que escuta com `ss -tulnH`. Servicos em `0.0.0.0` ou `::` aceitam conexao de qualquer interface. Se um servico e local, vincule a `127.0.0.1`. Exemplos de risco: Redis sem senha, MongoDB sem auth, Docker API em 2375, Elasticsearch em 9200, VNC em 5900. Em Android, o Termux nao roda como root; ainda assim, qualquer app com permissao de rede na mesma Wi-Fi pode alcancar portas abertas.

## SSH no Termux

O sshd do Termux escuta por padrao na 8022. Recomendacoes:

- `PermitRootLogin no` (quando aplicavel) e `PasswordAuthentication no` se usar chaves.
- Chaves com permissao `600`, diretorio `~/.ssh` com `700`.
- Desligue o sshd quando nao estiver usando (`sshd` sobe sob demanda).
- Nunca exponha a 8022 diretamente na internet; use Tailscale/WireGuard ou tunel.

## Permissoes de arquivos

Arquivos sensiveis nunca devem ser legiveis por grupo/outros. Verifique com `ls -l` e corrija:

```sh
chmod 700 ~/.ssh
chmod 600 ~/.ssh/id_ed25519 ~/.ssh/authorized_keys
chmod 600 ~/.tps/config.json
```

O TPS audita esses caminhos e reporta modo incorreto.

## Apps e permissoes do Android

- Revogue permissoes de acessibilidade, sobreposicao de tela e administrador de dispositivo de apps que nao precisam.
- Instale apps fora da Play Store apenas de fontes confiaveis; APKs modificados sao vetor comum de malware.
- Ative Google Play Protect e verificacao de apps.
- Use bloqueio de tela forte; biometria ajuda, mas PIN/senha longo e a base.
- Criptografia do dispositivo deve estar ativa (padrao em Android moderno).

## Rede

- Troque a senha padrao do roteador e atualize o firmware.
- Use WPA2/WPA3; evite WEP e WPS.
- Separe IoT em rede de convidados.
- Desative administracao remota do roteador pela WAN.
- DNS confiavel e, se possivel, DNS-over-TLS/HTTPS.

## Backup

Backup nao e opcional. Use 3-2-1 (tres copias, duas midias, uma fora). Teste a restauracao. Ransomware e falha de hardware sao mais comuns que invasao sofisticada.

## Sinais de comprometimento

- Bateria/dados consumidos sem explicacao.
- Apps desconhecidos com administrador de dispositivo.
- Pop-ups, redirecionamentos ou proxy configurado sem seu consentimento.
- Acessos estranhos em contas (verifique sessoes ativas).
- Portas abertas que voce nao configurou.

Nesses casos: desconecte da rede, troque senhas de contas importantes a partir de outro dispositivo confiavel, revogue sessoes, rode verificacao de malware e, se necessario, restaure de backup limpo.
