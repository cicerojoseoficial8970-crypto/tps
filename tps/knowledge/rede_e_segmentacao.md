# Rede e segmentacao

## Inventario

Antes de proteger, saiba o que existe. Liste dispositivos, servicos e donos. O TPS faz varredura de portas em rede privada; use `tps scan <ip>` apenas na sua rede. Para descobrir hosts, o proprio roteador costuma ter a lista de clientes DHCP - e a opcao mais passiva.

## Segmentacao

Separe pelo menos tres redes logicas:

- **Confiada**: computadores e celulares pessoais.
- **IoT/convidados**: TV, camera, smart speaker, visitantes. Sem acesso a rede confiada.
- **Laboratorio**: VMs e testes, sem rota para o resto.

Muitos roteadores permitem "rede de convidados" com isolamento de clientes. Ative quando disponivel.

## Firewall

Negue por padrao e libere apenas o necessario. Em servidores, restrinja portas administrativas (SSH, painel) a VPN ou IPs conhecidos. Nao exponha banco de dados, Redis, Docker API ou painel administrativo diretamente na internet.

## VPN e acesso remoto

Prefira WireGuard/Tailscale a abrir portas no roteador. Se precisar de SSH externo, use chave, usuario sem privilegios, Fail2ban e porta nao padrao nao substitui seguranca - MFA e chave sao o que importa.

## DNS

Use resolvedores confiaveis e, se possivel, DNS criptografado. DNS filtrado ajuda contra malware e phishing, mas nao substitui atualizacao e bom senso.

## Wi-Fi

- WPA3 quando possivel; WPA2-AES como minimo.
- Desative WPS e gerenciamento via WAN.
- Senha longa e unica; troque a senha padrao do painel.
- Atualize o firmware do roteador.
- Desligue recursos que nao usa: UPnP, acesso remoto, servidor de midia.

## Monitoramento

Observe conexoes de saida incomuns, picos de trafego e dispositivos desconhecidos. Em casa, consultar a lista de clientes do roteador uma vez por semana ja revela muita coisa. Em servidores, registre autenticacao e mudancas administrativas.

## Exposicao publica

Se o servico precisa ser publico, coloque atras de proxy reverso, WAF e rate limit, mantenha patch em dia e monitore. Faca uma varredura externa somente com autorizacao do provedor/hospedagem e do dono do dominio.

## Checklist

- [ ] Sei quais dispositivos estao na rede?
- [ ] IoT esta isolado?
- [ ] Portas administrativas exigem VPN/MFA?
- [ ] Firmware do roteador atualizado?
- [ ] WPS e UPnP desativados?
- [ ] Tenho backup e sei restaurar?
- [ ] Consigo detectar um dispositivo novo?
