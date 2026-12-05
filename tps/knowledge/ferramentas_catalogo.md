# Catálogo de ferramentas do TPS

O TPS reúne duas camadas: comandos **integrados** (já funcionam só com Python) e um
**catálogo** com mais de 100 ferramentas de cibersegurança que podem ser instaladas
no Termux ou executadas em laboratório. Nada é executado automaticamente: você vê o
plano, instala o que quiser e roda apenas em alvos autorizados.

## Como descobrir o que existe

```sh
tps tools                 # catálogo completo, com [x] instalado e [ ] ausente
tps tools --group web     # só o grupo de aplicações web
tps tools --installed     # o que já está pronto neste aparelho
tps tools --missing       # o que falta instalar
tps tools --risk safe     # filtra por risco
tps doctor                # diagnóstico do ambiente e dos grupos
```

Cada ferramenta tem uma classificação de risco:

- `passive`: consulta dados públicos ou locais, sem tocar no alvo (whois, RDAP, dig).
- `safe`: conexão normal ou varredura não intrusiva (nmap connect, curl, TLS).
- `intrusive`: fuzzing, força bruta ou scanner agressivo. Exige alvo explicitamente
  autorizado e nunca é executado pelo assistente.
- `exploit`: framework de exploração. O TPS **não executa**; serve para estudo e
  laboratório isolado.

## Ferramentas integradas (funcionam sem instalar)

| Comando | O que faz |
|---|---|
| `tps scan <alvo>` | portas e serviços com nmap em modo connect |
| `tps discover <cidr>` | hosts ativos na rede local (/24 ou menor) |
| `tps dns <domínio>` | SPF, DMARC, CAA, DNSSEC, MX, NS e wildcard via DNS over HTTPS |
| `tps whois <domínio/IP>` | registro via RDAP, com validade, status e contato de abuso |
| `tps tls <host>` | certificado, TLS 1.0/1.1/1.2/1.3 e cifras via OpenSSL |
| `tps web <url>` | HSTS, CSP, cookies, clickjacking e TLS |
| `tps audit` | postura do Android/Termux, SSH, portas e patch |
| `tps netinfo` | interfaces, rotas, DNS e sockets locais |
| `tps cve <produto versão>` | CVEs no NVD, somente leitura |
| `tps msf-check <alvo> <módulo>` | Metasploit apenas `auxiliary/scanner` e `check` |
| `tps ask "pergunta"` | assistente com base local e LLM opcional |

## Grupos do catálogo

### base
`nmap`, `curl`, `openssl`, `git`, `jq`, `python`, `whois`, `dig`, `netcat`, `socat`,
`traceroute`, `ping`. É o mínimo para auditoria de rede e DNS.

### recon e dns
`amass`, `subfinder`, `httpx`, `naabu`, `nuclei`, `dnsrecon`, `dnsenum`, `fierce`,
`dnsx`, `theHarvester`, `recon-ng`, `spiderfoot`, `shodan`, `censys`.
Use para inventariar a superfície de ataque do seu próprio domínio. `nuclei` é
`intrusive`: templates podem ser agressivos.

### web
`whatweb`, `wafw00f`, `nikto`, `wpscan`, `joomscan`, `droopescan`, `gobuster`,
`ffuf`, `dirb`, `feroxbuster`, `sqlmap`.
Fingerprint (`whatweb`, `wafw00f`) é seguro; fuzzing e `sqlmap` são `intrusive` ou
`exploit`. O TPS não executa `sqlmap`.

### tls
`openssl`, `sslscan`, `testssl.sh`, `sslyze`, `gnutls-cli`. Verifique protocolos
obsoletos, cifras fracas, cadeia incompleta e expiração.

### password
`john`, `hashcat`, `hydra`, `medusa`, `ncrack`, `cewl`, `crunch`, `seclists`.
Use apenas em hashes e contas suas. Força bruta contra terceiros é crime e pode
derrubar serviços. O TPS não automatiza essas ferramentas.

### wireless
`aircrack-ng`, `bettercap`, `wifite`, `kismet`, `hcxdumptool`, `reaver`.
Quase todas exigem root e adaptador com modo monitor; o Android comum não oferece
isso. Prefira um laboratório com hardware dedicado.

### forensics e malware
`binwalk`, `foremost`, `exiftool`, `steghide`, `zsteg`, `sleuthkit`, `volatility3`,
`radare2`, `ghidra`, `yara`, `clamav`, `chkrootkit`, `rkhunter`.
Para analisar firmware, metadados, binários e possíveis infecções.

### hardening e monitoring
`lynis`, `aide`, `fail2ban`, `ufw`, `nftables`, `iptables`, `tcpdump`, `tshark`,
`zeek`, `suricata`, `snort`, `ossec`.
Auditoria de configuração, integridade, firewall e detecção.

### lab
`metasploit`, `msfvenom`, `searchsploit`, `beef`, `setoolkit`, `routersploit`.
Ficam no grupo de laboratório. O TPS só usa `metasploit` no modo `auxiliary/scanner`
com `check`, jamais `exploit` ou payload. Para instalar Metasploit no Termux use
`proot-distro install kali` e depois `apt install metasploit-framework` dentro do
Kali; não há pacote oficial no Termux.

### privacy
`tor`, `proxychains-ng`, `openvpn`, `gpg`, `age`. Útil para acessar laboratórios
remotos e proteger backups.

## Como instalar um grupo

```sh
tps install base            # mostra o plano, sem executar
tps install base --yes      # roda pkg install dos pacotes do Termux
tps install tls web         # vários grupos
tps install nmap whois      # ferramentas específicas
```

Pacotes do Termux usam `pkg install`. Ferramentas em Go, Python, Ruby ou proot
aparecem como comando manual para você revisar. Exemplos:

```sh
pkg install golang
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

pip install sslyze wafw00f
gem install wpscan

proot-distro install kali
proot-distro login kali -- apt install -y metasploit-framework
```

## Como escolher por objetivo

- **Saber o que está exposto no meu site:** `tps web`, `tps tls`, `tps dns`.
- **Inventariar minha rede:** `tps discover`, `tps scan`, `tps netinfo`.
- **Ver se um serviço tem CVE conhecida:** `tps scan` e depois `tps cve --from-scan`.
- **Endurecer o celular:** `tps audit`, depois `lynis`/`rkhunter` se instalados.
- **Analisar um arquivo suspeito:** `exiftool`, `binwalk`, `yara`, `clamscan`.
- **Aprender exploração com segurança:** laboratório isolado (VM/proot) com
  Metasploit, sem apontar para redes reais.

## Limites importantes

O TPS não faz e não deve ser usado para invasão, roubo de credenciais, persistência,
evasão, negação de serviço ou acesso a contas de terceiros. Ferramentas do catálogo
marcadas como `intrusive` ou `exploit` exigem autorização escrita e ambiente
controlado. A responsabilidade legal pelo uso é de quem executa.
