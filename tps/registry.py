"""Catalogo de ferramentas de ciberseguranca que rodam (ou podem rodar) no Termux.

O catalogo e a fonte de verdade para:
  * `tps tools` (listar, filtrar, ver o que esta instalado)
  * `tps doctor` (diagnostico do ambiente)
  * `tps install` (sugerir/executar instalacoes)

Classificacao de risco:
  passive    -> nao envia pacotes ao alvo (whois, RDAP, consulta local)
  safe       -> conexao normal/scan nao intrusivo (nmap connect, curl, TLS)
  intrusive  -> fuzzing, forca bruta, tentativa de exploracao
  exploit    -> framework de exploracao; bloqueado por padrao

O TPS nao executa ferramentas de risco `exploit`. Elas aparecem no catalogo
para estudo e para uso em laboratorio isolado (proot-distro/VM), nunca por
intermedio deste runner.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass

RISK_LEVELS = ("passive", "safe", "intrusive", "exploit")

CATEGORIES = {
    "recon": "Reconhecimento e descoberta",
    "network": "Rede e conectividade",
    "dns": "DNS e dominio",
    "web": "Aplicacoes web",
    "tls": "TLS/SSL e criptografia",
    "osint": "OSINT e fontes publicas",
    "wireless": "Wi-Fi e radio",
    "password": "Senhas e hashes",
    "forensics": "Forense e analise de arquivos",
    "malware": "Malware e rootkits",
    "hardening": "Hardening e resposta",
    "monitoring": "Monitoramento e IDS",
    "exploit": "Exploracao (laboratorio)",
    "crypto": "Criptografia e chaves",
    "cloud": "Nuvem e containers",
    "code": "Codigo e dependencias",
    "mobile": "Android e mobile",
    "utility": "Utilitarios",
}


@dataclass(frozen=True)
class ToolSpec:
    key: str
    name: str
    category: str
    binary: str
    description: str
    install: tuple[str, ...] = ()
    risk: str = "safe"
    root: bool = False
    note: str = ""
    docs: str = ""

    def __post_init__(self) -> None:
        if self.category not in CATEGORIES:
            raise ValueError(f"categoria invalida: {self.category}")
        if self.risk not in RISK_LEVELS:
            raise ValueError(f"risco invalido: {self.risk}")

    @property
    def installed(self) -> bool:
        return bool(self.binary) and shutil.which(self.binary) is not None

    @property
    def path(self) -> str:
        return shutil.which(self.binary) or "" if self.binary else ""

    def to_dict(self) -> dict[str, object]:
        return {
            "key": self.key,
            "name": self.name,
            "category": self.category,
            "binary": self.binary,
            "description": self.description,
            "install": list(self.install),
            "risk": self.risk,
            "root": self.root,
            "note": self.note,
            "installed": self.installed,
        }


def _t(
    key: str,
    name: str,
    category: str,
    binary: str,
    description: str,
    install: tuple[str, ...] = (),
    risk: str = "safe",
    root: bool = False,
    note: str = "",
    docs: str = "",
) -> ToolSpec:
    return ToolSpec(key, name, category, binary, description, install, risk, root, note, docs)


# Instalacao comum no Termux. Alguns pacotes podem nao existir no repositorio
# em determinado momento; o instalador trata falhas item a item.
_PKG = lambda *names: (f"pkg install {' '.join(names)}",)  # noqa: E731


TOOLS: dict[str, ToolSpec] = {
    t.key: t
    for t in [
        # ---------------------------------------------------------------- rede
        _t("nmap", "Nmap", "network", "nmap",
           "Descoberta de hosts, portas, servicos e scripts NSE.",
           _PKG("nmap"), "safe", False, "Usado por `tps scan` em modo connect (-sT).",
           "https://nmap.org/book/man.html"),
        _t("masscan", "Masscan", "network", "masscan",
           "Varredura de portas em alta velocidade (raw socket).",
           _PKG("masscan"), "safe", True, "Precisa de root; pode ser agressivo na rede."),
        _t("arp-scan", "arp-scan", "network", "arp-scan",
           "Descoberta de dispositivos na rede local via ARP.",
           _PKG("arp-scan"), "safe", True, "Somente rede local."),
        _t("netdiscover", "Netdiscover", "network", "netdiscover",
           "Descoberta passiva/ativa de hosts na LAN.",
           _PKG("netdiscover"), "safe", True),
        _t("ping", "ping", "network", "ping",
           "Teste de alcance com ICMP.",
           _PKG("iputils"), "safe", False),
        _t("traceroute", "traceroute", "network", "traceroute",
           "Caminho dos pacotes ate o destino.",
           _PKG("traceroute"), "safe", False),
        _t("mtr", "MTR", "network", "mtr",
           "ping + traceroute continuo.",
           _PKG("mtr"), "safe", False),
        _t("netcat", "Netcat (nc)", "network", "nc",
           "Conexoes TCP/UDP, banner grabbing e transferencia.",
           _PKG("netcat-openbsd"), "safe", False, "Use apenas em servicos autorizados."),
        _t("ncat", "Ncat", "network", "ncat",
           "Netcat com TLS e recursos extras (vem com o Nmap).",
           _PKG("nmap"), "safe", False),
        _t("socat", "socat", "network", "socat",
           "Relay de sockets, port forwarding e testes.",
           _PKG("socat"), "safe", False),
        _t("ssh", "OpenSSH", "network", "ssh",
           "Cliente/servidor SSH com chaves.",
           _PKG("openssh"), "safe", False),
        _t("tcpdump", "tcpdump", "network", "tcpdump",
           "Captura de pacotes (pcap) para analise.",
           _PKG("tcpdump"), "passive", True, "Android exige root para captura raw."),
        _t("tshark", "tshark", "network", "tshark",
           "Analise de pacotes em modo texto (Wireshark CLI).",
           _PKG("tshark"), "passive", True),
        _t("wireshark", "Wireshark", "network", "wireshark",
           "Analise grafica de trafego.",
           (), "passive", False, "Sem GUI no Termux; use tshark ou um desktop."),
        _t("curl", "curl", "network", "curl",
           "Cliente HTTP/HTTPS/FTP para testes e coleta.",
           _PKG("curl"), "safe", False),
        _t("wget", "wget", "network", "wget",
           "Download de conteudo HTTP/HTTPS.",
           _PKG("wget"), "safe", False),

        # ----------------------------------------------------------------- dns
        _t("dig", "dig", "dns", "dig",
           "Consultas DNS detalhadas (A, MX, TXT, DNSSEC...).",
           _PKG("dnsutils"), "passive", False),
        _t("host", "host", "dns", "host",
           "Resolucao DNS simples.",
           _PKG("dnsutils"), "passive", False),
        _t("nslookup", "nslookup", "dns", "nslookup",
           "Consulta DNS interativa.",
           _PKG("dnsutils"), "passive", False),
        _t("whois", "whois", "dns", "whois",
           "Dados de registro de dominios e blocos IP.",
           _PKG("whois"), "passive", False, "O TPS usa RDAP por HTTPS por padrao."),
        _t("dnsrecon", "DNSRecon", "dns", "dnsrecon",
           "Enumeracao de registros e servidores DNS.",
           ("pip install dnsrecon",), "safe", False),
        _t("dnsenum", "DNSEnum", "dns", "dnsenum",
           "Enumeracao DNS e busca de subdominios.",
           ("pip install dnsenum",), "safe", False),
        _t("fierce", "Fierce", "dns", "fierce",
           "Descoberta de subdominios e vizinhos de rede.",
           ("pip install fierce",), "safe", False),
        _t("dnsx", "dnsx", "dns", "dnsx",
           "Toolkit DNS rapido da ProjectDiscovery.",
           ("go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest",),
           "safe", False),

        # --------------------------------------------------------------- recon
        _t("amass", "Amass", "recon", "amass",
           "Mapeamento de superficie de ataque e subdominios (OWASP).",
           ("go install github.com/owasp-amass/amass/v4/...@master",),
           "safe", False),
        _t("subfinder", "Subfinder", "recon", "subfinder",
           "Descoberta passiva de subdominios.",
           ("go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",),
           "passive", False),
        _t("httpx", "httpx", "recon", "httpx",
           "Fingerprint de HTTP(S) em lote.",
           ("go install github.com/projectdiscovery/httpx/cmd/httpx@latest",),
           "safe", False),
        _t("naabu", "Naabu", "recon", "naabu",
           "Varredura de portas rapida da ProjectDiscovery.",
           ("go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",),
           "safe", False),
        _t("nuclei", "Nuclei", "recon", "nuclei",
           "Scanners baseados em templates da comunidade.",
           ("go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",),
           "intrusive", False, "Templates podem ser agressivos; use so em alvo autorizado."),

        # ---------------------------------------------------------------- osint
        _t("theharvester", "theHarvester", "osint", "theHarvester",
           "Coleta de e-mails, hosts e nomes em fontes publicas.",
           ("pip install theHarvester",), "passive", False),
        _t("recon-ng", "Recon-ng", "osint", "recon-ng",
           "Framework modular de OSINT.",
           ("pip install recon-ng",), "passive", False),
        _t("spiderfoot", "SpiderFoot", "osint", "spiderfoot",
           "Automacao de OSINT e correlacao de dados publicos.",
           ("pip install spiderfoot",), "passive", False),
        _t("shodan", "Shodan CLI", "osint", "shodan",
           "Consulta de dispositivos expostos indexados pelo Shodan.",
           ("pip install shodan",), "passive", False, "Precisa de API key do Shodan."),
        _t("censys", "Censys CLI", "osint", "censys",
           "Consulta de hosts e certificados no Censys.",
           ("pip install censys",), "passive", False, "Precisa de credenciais do Censys."),

        # ----------------------------------------------------------------- web
        _t("whatweb", "WhatWeb", "web", "whatweb",
           "Fingerprint de tecnologias web (CMS, servidor, frameworks).",
           ("gem install whatweb",), "safe", False),
        _t("wafw00f", "WAFW00F", "web", "wafw00f",
           "Identifica WAFs na frente de um site.",
           ("pip install wafw00f",), "safe", False),
        _t("nikto", "Nikto", "web", "nikto",
           "Scanner de problemas comuns em servidores web.",
           _PKG("nikto"), "intrusive", False, "Faz varias requisicoes; alvo autorizado."),
        _t("wpscan", "WPScan", "web", "wpscan",
           "Auditoria de WordPress (plugins, temas, usuarios).",
           ("gem install wpscan",), "intrusive", False, "Precisa de alvo WordPress autorizado."),
        _t("joomscan", "JoomScan", "web", "joomscan",
           "Auditoria de Joomla.",
           ("git clone https://github.com/OWASP/joomscan.git",), "intrusive", False),
        _t("droopescan", "Droopescan", "web", "droopescan",
           "Scanner para Drupal, Joomla, WordPress e outros CMS.",
           ("pip install droopescan",), "intrusive", False),
        _t("gobuster", "Gobuster", "web", "gobuster",
           "Bruteforce de diretorios, DNS e vhosts.",
           ("go install github.com/OJ/gobuster/v3@latest",), "intrusive", False),
        _t("ffuf", "ffuf", "web", "ffuf",
           "Fuzzing web rapido (diretorios, parametros, vhosts).",
           ("go install github.com/ffuf/ffuf/v2@latest",), "intrusive", False),
        _t("dirb", "DIRB", "web", "dirb",
           "Descoberta de diretorios com wordlists.",
           _PKG("dirb"), "intrusive", False),
        _t("feroxbuster", "Feroxbuster", "web", "feroxbuster",
           "Descoberta de conteudo web em Rust.",
           ("cargo install feroxbuster",), "intrusive", False),
        _t("sqlmap", "sqlmap", "web", "sqlmap",
           "Deteccao e exploracao de SQL injection.",
           _PKG("sqlmap"), "exploit", False, "Nao executado pelo TPS; use so em laboratorio."),

        # ----------------------------------------------------------------- tls
        _t("openssl", "OpenSSL", "tls", "openssl",
           "Handshake, certificados, criptografia e hashing.",
           _PKG("openssl"), "passive", False),
        _t("sslscan", "sslscan", "tls", "sslscan",
           "Enumera protocolos e cifras TLS suportados.",
           _PKG("sslscan"), "safe", False),
        _t("testssl", "testssl.sh", "tls", "testssl.sh",
           "Auditoria completa de TLS/SSL.",
           ("git clone --depth 1 https://github.com/drwetter/testssl.sh.git",),
           "safe", False, "Requer bash e openssl."),
        _t("sslyze", "SSLyze", "tls", "sslyze",
           "Scanner TLS em Python.",
           ("pip install sslyze",), "safe", False),
        _t("gnutls-cli", "GnuTLS", "tls", "gnutls-cli",
           "Cliente TLS da GnuTLS para testes de protocolo.",
           _PKG("gnutls"), "safe", False),

        # ------------------------------------------------------------ password
        _t("john", "John the Ripper", "password", "john",
           "Quebra offline de hashes para auditoria de senhas.",
           _PKG("john"), "intrusive", False, "Use apenas hashes proprios/autorizados."),
        _t("hashcat", "Hashcat", "password", "hashcat",
           "Recuperacao de senhas com GPU/CPU.",
           _PKG("hashcat"), "intrusive", False),
        _t("hydra", "Hydra", "password", "hydra",
           "Teste de forca bruta em protocolos de login.",
           _PKG("hydra"), "intrusive", False, "Nunca use em contas de terceiros."),
        _t("medusa", "Medusa", "password", "medusa",
           "Forca bruta paralela de autenticacao.",
           ("pkg install medusa",), "intrusive", False),
        _t("ncrack", "Ncrack", "password", "ncrack",
           "Forca bruta de rede (Nmap Project).",
           ("pkg install ncrack",), "intrusive", False),
        _t("cewl", "CeWL", "password", "cewl",
           "Gera wordlists a partir do conteudo de um site.",
           ("gem install cewl",), "passive", False),
        _t("crunch", "Crunch", "password", "crunch",
           "Gerador de wordlists por padrao.",
           _PKG("crunch"), "safe", False),
        _t("seclists", "SecLists", "password", "seclists",
           "Colecao de wordlists para testes autorizados.",
           ("git clone --depth 1 https://github.com/danielmiessler/SecLists.git",),
           "safe", False, "Fica em ~/SecLists."),

        # ------------------------------------------------------------ wireless
        _t("aircrack-ng", "Aircrack-ng", "wireless", "aircrack-ng",
           "Auditoria de redes Wi-Fi (captura e analise).",
           _PKG("aircrack-ng"), "intrusive", True,
           "Android raramente suporta modo monitor; use hardware externo."),
        _t("bettercap", "BetterCAP", "wireless", "bettercap",
           "Framework de MITM e reconhecimento de rede.",
           _PKG("bettercap"), "intrusive", True, "Somente em laboratorio isolado."),
        _t("wifite", "Wifite", "wireless", "wifite",
           "Automacao de auditoria Wi-Fi.",
           _PKG("wifite"), "intrusive", True),
        _t("kismet", "Kismet", "wireless", "kismet",
           "Detector passivo de redes sem fio.",
           _PKG("kismet"), "passive", True),
        _t("hcxdumptool", "hcxdumptool", "wireless", "hcxdumptool",
           "Captura de handshakes PMKID para auditoria.",
           ("proot-distro login kali -- apt install -y hcxdumptool",),
           "intrusive", True),
        _t("reaver", "Reaver", "wireless", "reaver",
           "Auditoria de WPS.",
           ("proot-distro login kali -- apt install -y reaver",),
           "intrusive", True),

        # ----------------------------------------------------------- forensics
        _t("binwalk", "Binwalk", "forensics", "binwalk",
           "Analise de firmware e arquivos embutidos.",
           _PKG("binwalk"), "safe", False),
        _t("foremost", "Foremost", "forensics", "foremost",
           "Recuperacao de arquivos por assinatura.",
           _PKG("foremost"), "safe", False),
        _t("exiftool", "ExifTool", "forensics", "exiftool",
           "Leitura/edicao de metadados de arquivos.",
           _PKG("perl-image-exiftool"), "safe", False),
        _t("steghide", "Steghide", "forensics", "steghide",
           "Analise de esteganografia em imagens/audio.",
           _PKG("steghide"), "safe", False),
        _t("zsteg", "zsteg", "forensics", "zsteg",
           "Detecta dados escondidos em PNG/BMP.",
           ("gem install zsteg",), "safe", False),
        _t("sleuthkit", "The Sleuth Kit", "forensics", "fls",
           "Forense de sistemas de arquivos.",
           _PKG("sleuthkit"), "safe", False),
        _t("volatility3", "Volatility 3", "forensics", "vol",
           "Analise de memoria RAM.",
           ("pip install volatility3",), "safe", False),
        _t("radare2", "Radare2", "forensics", "r2",
           "Engenharia reversa e analise de binarios.",
           _PKG("radare2"), "safe", False),
        _t("ghidra", "Ghidra", "forensics", "ghidraRun",
           "Suite de engenharia reversa da NSA.",
           ("proot-distro login kali -- apt install -y ghidra",),
           "safe", False, "Pesada para Android; prefira desktop."),

        # -------------------------------------------------------------- malware
        _t("yara", "YARA", "malware", "yara",
           "Regras para identificar malware por padroes.",
           _PKG("yara"), "safe", False),
        _t("clamav", "ClamAV", "malware", "clamscan",
           "Antivirus open source para arquivos.",
           _PKG("clamav"), "safe", False),
        _t("chkrootkit", "chkrootkit", "malware", "chkrootkit",
           "Verifica sinais de rootkit no sistema.",
           _PKG("chkrootkit"), "safe", True),
        _t("rkhunter", "rkhunter", "malware", "rkhunter",
           "Verificador de rootkits e alteracoes suspeitas.",
           _PKG("rkhunter"), "safe", True),

        # ------------------------------------------------------------ hardening
        _t("lynis", "Lynis", "hardening", "lynis",
           "Auditoria de hardening do sistema.",
           _PKG("lynis"), "safe", False),
        _t("aide", "AIDE", "hardening", "aide",
           "Integridade de arquivos (baseline de hashes).",
           _PKG("aide"), "safe", True),
        _t("fail2ban", "Fail2ban", "hardening", "fail2ban-client",
           "Bloqueio automatico de tentativas de login.",
           _PKG("fail2ban"), "safe", True),
        _t("ufw", "UFW", "hardening", "ufw",
           "Firewall simplificado (frontend de iptables).",
           _PKG("ufw"), "safe", True),
        _t("nftables", "nftables", "hardening", "nft",
           "Firewall moderno do kernel Linux.",
           _PKG("nftables"), "safe", True),
        _t("iptables", "iptables", "hardening", "iptables",
           "Regras de firewall classicas.",
           _PKG("iptables"), "safe", True),

        # ----------------------------------------------------------- monitoring
        _t("zeek", "Zeek", "monitoring", "zeek",
           "Monitor de seguranca de rede e logs ricos.",
           ("proot-distro login kali -- apt install -y zeek",),
           "passive", True),
        _t("suricata", "Suricata", "monitoring", "suricata",
           "IDS/IPS de rede.",
           ("proot-distro login kali -- apt install -y suricata",),
           "passive", True),
        _t("snort", "Snort", "monitoring", "snort",
           "IDS/IPS classico.",
           ("proot-distro login kali -- apt install -y snort",),
           "passive", True),
        _t("ossec", "OSSEC", "monitoring", "ossec-control",
           "HIDS e correlacao de logs.",
           ("proot-distro login kali -- apt install -y ossec-hids",),
           "passive", True),

        # -------------------------------------------------------------- exploit
        _t("metasploit", "Metasploit Framework", "exploit", "msfconsole",
           "Framework de testes de penetracao e verificacao.",
           ("proot-distro install kali", "proot-distro login kali -- apt install -y metasploit-framework"),
           "exploit", False,
           "O TPS so usa `tps msf` em modo auxiliary/scanner e `check`, nunca exploit."),
        _t("msfvenom", "msfvenom", "exploit", "msfvenom",
           "Geracao de payloads do Metasploit.",
           ("proot-distro login kali -- apt install -y metasploit-framework",),
           "exploit", False, "Geracao de payload nao e executada pelo TPS."),
        _t("searchsploit", "SearchSploit", "exploit", "searchsploit",
           "Busca offline no Exploit-DB.",
           ("git clone --depth 1 https://gitlab.com/exploit-database/exploitdb.git",),
           "passive", False, "Consulta local; nao executa exploits."),
        _t("beef", "BeEF", "exploit", "beef-xss",
           "Framework de exploracao de navegador.",
           ("proot-distro login kali -- apt install -y beef-xss",),
           "exploit", False),
        _t("setoolkit", "Social-Engineer Toolkit", "exploit", "setoolkit",
           "Ataques de engenharia social.",
           ("proot-distro login kali -- apt install -y set",),
           "exploit", False),
        _t("routersploit", "RouterSploit", "exploit", "rsf.py",
           "Exploracao de dispositivos embarcados.",
           ("pip install routersploit",), "exploit", False),

        # --------------------------------------------------------------- crypto
        _t("gpg", "GnuPG", "crypto", "gpg",
           "Assinatura e cifra de arquivos/comunicacoes.",
           _PKG("gnupg"), "safe", False),
        _t("age", "age", "crypto", "age",
           "Criptografia de arquivos moderna e simples.",
           _PKG("age"), "safe", False),

        # -------------------------------------------------------------- utility
        _t("git", "Git", "utility", "git",
           "Versionamento e clone de ferramentas.",
           _PKG("git"), "safe", False),
        _t("jq", "jq", "utility", "jq",
           "Processamento de JSON em pipelines.",
           _PKG("jq"), "safe", False),
        _t("python", "Python 3", "utility", "python3",
           "Runtime para ferramentas e scripts do TPS.",
           _PKG("python"), "safe", False),
        _t("go", "Go", "utility", "go",
           "Compila ferramentas da ProjectDiscovery e outras.",
           _PKG("golang"), "safe", False),
        _t("ruby", "Ruby", "utility", "ruby",
           "Runtime de ferramentas como WPScan e WhatWeb.",
           _PKG("ruby"), "safe", False),
        _t("rsync", "rsync", "utility", "rsync",
           "Sincronizacao de arquivos e backups.",
           _PKG("rsync"), "safe", False),
        _t("tmux", "tmux", "utility", "tmux",
           "Multiplexador de terminal para sessoes longas.",
           _PKG("tmux"), "safe", False),
        _t("file", "file", "utility", "file",
           "Identifica o tipo real de arquivos.",
           _PKG("file"), "safe", False),
        _t("lsof", "lsof", "utility", "lsof",
           "Lista arquivos e sockets abertos por processo.",
           _PKG("lsof"), "safe", True),
        _t("strace", "strace", "utility", "strace",
           "Rastreia chamadas de sistema de um processo.",
           _PKG("strace"), "safe", True),
        _t("tor", "Tor", "utility", "tor",
           "Rede de anonimato para pesquisas e acesso.",
           _PKG("tor"), "safe", False),
        _t("proxychains-ng", "proxychains-ng", "utility", "proxychains-ng",
           "Encaminha conexoes por proxy/Tor.",
           _PKG("proxychains-ng"), "safe", False),
        _t("openvpn", "OpenVPN", "utility", "openvpn",
           "Cliente VPN para acessar laboratorios.",
           _PKG("openvpn"), "safe", True),
    ]
}


# ---------------------------------------------------------------------------
# Catalogo estendido (segunda leva).
#
# A tabela abaixo usa o formato:
#   (chave, nome, categoria, binario, descricao, instalacao, risco, root, nota)
#
# Ferramentas que nao existem como pacote do Termux usam proot-distro/Kali,
# pip, go, gem, npm ou cargo. O `tps install` mostra esses comandos como
# manuais para o usuario revisar antes de executar.
# ---------------------------------------------------------------------------

_PIP = lambda *names: (f"pip install {' '.join(names)}",)  # noqa: E731
_GO = lambda package: (f"go install {package}@latest",)  # noqa: E731
_GEM = lambda *names: (f"gem install {' '.join(names)}",)  # noqa: E731
_NPM = lambda *names: (f"npm install -g {' '.join(names)}",)  # noqa: E731
_CARGO = lambda *names: (f"cargo install {' '.join(names)}",)  # noqa: E731
_KALI = lambda *names: (f"proot-distro login kali -- apt install -y {' '.join(names)}",)  # noqa: E731
_GIT = lambda url: (f"git clone --depth 1 {url}",)  # noqa: E731

_EXTENDED_TOOLS = [
    # -------------------------------------------------------------- rede
    ("zmap", "ZMap", "network", "zmap",
     "Varredura de portas em alta escala para pesquisa.",
     _PKG("zmap"), "intrusive", True, "Pode saturar a rede; use apenas em laboratorio."),
    ("hping3", "hping3", "network", "hping3",
     "Pacotes TCP/UDP/ICMP customizados para testes.",
     _PKG("hping3"), "intrusive", True, "Gera trafego arbitrario; use so em alvo autorizado."),
    ("fping", "fping", "network", "fping",
     "Ping paralelo em varios hosts.",
     _PKG("fping"), "safe", False),
    ("nbtscan", "nbtscan", "network", "nbtscan",
     "Descoberta de nomes NetBIOS na rede local.",
     _PKG("nbtscan"), "safe", False),
    ("smbclient", "Samba client", "network", "smbclient",
     "Acesso e enumeracao de compartilhamentos SMB.",
     _PKG("samba"), "safe", False),
    ("smbmap", "SMBMap", "network", "smbmap",
     "Enumeracao de permissoes e compartilhamentos SMB.",
     _PIP("smbmap"), "intrusive", False),
    ("enum4linux", "Enum4linux", "network", "enum4linux",
     "Enumeracao de SMB, NetBIOS e dominios Windows.",
     _KALI("enum4linux"), "intrusive", False),
    ("rpcclient", "rpcclient", "network", "rpcclient",
     "Consultas RPC em servidores SMB autorizados.",
     _PKG("samba"), "safe", False),
    ("snmpwalk", "snmpwalk", "network", "snmpwalk",
     "Leitura de dispositivos SNMP autorizados.",
     _PKG("net-snmp"), "safe", False),
    ("ssh-audit", "SSH-Audit", "network", "ssh-audit",
     "Auditoria de algoritmos e configuracao SSH.",
     _PIP("ssh-audit"), "safe", False),
    ("wireguard", "WireGuard", "network", "wg",
     "VPN moderna ponto a ponto.",
     _PKG("wireguard-tools"), "safe", True, "Configuracao de rede exige root."),
    ("mitmproxy", "mitmproxy", "network", "mitmproxy",
     "Proxy de interceptacao HTTP(S) para testes.",
     _PIP("mitmproxy"), "intrusive", False, "Use apenas em trafego proprio ou laboratorio."),
    ("netstat", "netstat", "network", "netstat",
     "Sockets e rotas no formato classico.",
     _PKG("net-tools"), "safe", False),
    ("iproute2", "iproute2", "network", "ip",
     "Interfaces, rotas e sockets do dispositivo.",
     _PKG("iproute2"), "safe", False),
    ("sslh", "sslh", "network", "sslh",
     "Multiplexa SSL e SSH na mesma porta.",
     _PKG("sslh"), "safe", False),

    # --------------------------------------------------------------- dns
    ("massdns", "MassDNS", "dns", "massdns",
     "Resolucao DNS em massa para inventario.",
     _KALI("massdns"), "intrusive", False, "Volume alto de consultas; use no seu dominio."),
    ("dnsgen", "dnsgen", "dns", "dnsgen",
     "Gera variacoes de subdominios para testar.",
     _PIP("dnsgen"), "safe", False),
    ("subjack", "Subjack", "dns", "subjack",
     "Detecta subdominios vulneraveis a takeover.",
     _GO("github.com/haccer/subjack"), "safe", False),
    ("dnstracer", "dnstracer", "dns", "dnstracer",
     "Rastreia a delegacao DNS ate a origem.",
     _KALI("dnstracer"), "passive", False),
    ("drill", "drill", "dns", "drill",
     "Consultas DNS e DNSSEC com ldns.",
     _PKG("ldns"), "passive", False),

    # --------------------------------------------------------------- web
    ("katana", "Katana", "web", "katana",
     "Crawler e coleta de endpoints de aplicacoes web.",
     _GO("github.com/projectdiscovery/katana/cmd/katana"), "safe", False),
    ("gau", "gau", "web", "gau",
     "Coleta URLs historicas de fontes publicas.",
     _GO("github.com/lc/gau/v2/cmd/gau"), "passive", False),
    ("waybackurls", "waybackurls", "web", "waybackurls",
     "URLs antigas do Wayback Machine.",
     _GO("github.com/tomnomnom/waybackurls"), "passive", False),
    ("hakrawler", "Hakrawler", "web", "hakrawler",
     "Crawler web rapido para mapear links.",
     _GO("github.com/hakluke/hakrawler"), "safe", False),
    ("gospider", "GoSpider", "web", "gospider",
     "Crawler de sites e recursos em Go.",
     _GO("github.com/jaeles-project/gospider"), "safe", False),
    ("arjun", "Arjun", "web", "arjun",
     "Descoberta de parametros HTTP ocultos.",
     _PIP("arjun"), "intrusive", False),
    ("paramspider", "ParamSpider", "web", "paramspider",
     "Extrai parametros de URLs publicas.",
     _PIP("paramspider"), "passive", False),
    ("x8", "x8", "web", "x8",
     "Descoberta de parametros ocultos em Rust.",
     _CARGO("x8"), "intrusive", False),
    ("wfuzz", "Wfuzz", "web", "wfuzz",
     "Fuzzing generico de aplicacoes web.",
     _PIP("wfuzz"), "intrusive", False),
    ("dirsearch", "dirsearch", "web", "dirsearch",
     "Forca bruta de diretorios e arquivos.",
     _PIP("dirsearch"), "intrusive", False),
    ("dalfox", "Dalfox", "web", "dalfox",
     "Scanner de XSS em aplicacoes web.",
     _GO("github.com/hahwul/dalfox/v2"), "intrusive", False),
    ("commix", "Commix", "web", "commix",
     "Teste de injecao de comandos em laboratorio.",
     _KALI("commix"), "exploit", False, "Nao executado pelo TPS; apenas laboratorio."),
    ("xsstrike", "XSStrike", "web", "xsstrike",
     "Deteccao e analise de XSS em laboratorio.",
     _PIP("xsstrike"), "exploit", False, "Nao executado pelo TPS; apenas laboratorio."),
    ("jwt_tool", "jwt_tool", "web", "jwt_tool",
     "Testes de seguranca em tokens JWT.",
     _PIP("jwt-tool"), "intrusive", False),
    ("graphw00f", "graphw00f", "web", "graphw00f",
     "Fingerprint de servidores GraphQL.",
     _PIP("graphw00f"), "safe", False),
    ("kiterunner", "Kiterunner", "web", "kr",
     "Descoberta de endpoints e rotas de API.",
     _GO("github.com/assetnote/kiterunner/cmd/kr"), "intrusive", False),
    ("zap", "OWASP ZAP", "web", "zap.sh",
     "Scanner e proxy de aplicacoes web.",
     _KALI("zaproxy"), "intrusive", False, "GUI/daemon; use em laboratorio."),
    ("burpsuite", "Burp Suite", "web", "burpsuite",
     "Proxy e scanner web com interface grafica.",
     (), "intrusive", False, "Sem pacote no Termux; use em desktop ou laboratorio."),

    # --------------------------------------------------------------- tls
    ("tlsx", "tlsx", "tls", "tlsx",
     "Coleta certificados e fingerprint TLS em lote.",
     _GO("github.com/projectdiscovery/tlsx/cmd/tlsx"), "safe", False),
    ("certigo", "certigo", "tls", "certigo",
     "Inspecao de certificados e cadeias TLS.",
     _GO("github.com/square/certigo"), "safe", False),
    ("cfssl", "CFSSL", "tls", "cfssl",
     "PKI e emissao de certificados com Cloudflare.",
     _GO("github.com/cloudflare/cfssl/cmd/cfssl"), "safe", False),
    ("step", "step", "tls", "step",
     "Gestao de certificados, chaves e identidades.",
     _KALI("step-cli"), "safe", False),
    ("minisign", "minisign", "crypto", "minisign",
     "Assinatura e verificacao de arquivos.",
     _PKG("minisign"), "safe", False),
    ("signify", "signify", "crypto", "signify",
     "Assinatura de arquivos no estilo OpenBSD.",
     _KALI("signify"), "safe", False),
    ("sops", "SOPS", "crypto", "sops",
     "Criptografia de segredos em arquivos de configuracao.",
     _GO("github.com/getsops/sops/v3/cmd/sops"), "safe", False),
    ("vault", "HashiCorp Vault", "crypto", "vault",
     "Cofre de segredos e credenciais.",
     _KALI("vault"), "safe", False),
    ("cryptsetup", "cryptsetup", "crypto", "cryptsetup",
     "Criptografia de disco com LUKS.",
     _PKG("cryptsetup"), "safe", True, "Operacoes de disco exigem root e cuidado."),

    # ------------------------------------------------------------- osint
    ("sherlock", "Sherlock", "osint", "sherlock",
     "Busca de usernames em redes sociais.",
     _PIP("sherlock-project"), "passive", False),
    ("holehe", "Holehe", "osint", "holehe",
     "Verifica em quais servicos um e-mail esta cadastrado.",
     _PIP("holehe"), "passive", False),
    ("maigret", "Maigret", "osint", "maigret",
     "OSINT de usernames com relatorio.",
     _PIP("maigret"), "passive", False),
    ("ghunt", "GHunt", "osint", "ghunt",
     "OSINT de contas Google publicas.",
     _PIP("ghunt"), "passive", False),
    ("instaloader", "Instaloader", "osint", "instaloader",
     "Coleta perfis e posts publicos do Instagram.",
     _PIP("instaloader"), "passive", False),
    ("metagoofil", "Metagoofil", "osint", "metagoofil",
     "Extrai metadados de documentos publicos.",
     _PIP("metagoofil"), "passive", False),
    ("waybackpy", "waybackpy", "osint", "waybackpy",
     "Consulta o Wayback Machine por API.",
     _PIP("waybackpy"), "passive", False),
    ("social-analyzer", "Social Analyzer", "osint", "social-analyzer",
     "Analise de perfis publicos em redes sociais.",
     _PIP("social-analyzer"), "passive", False),

    # --------------------------------------------------------------- code
    ("gitleaks", "Gitleaks", "code", "gitleaks",
     "Detecta segredos e chaves em repositorios.",
     _GO("github.com/gitleaks/gitleaks/v8"), "safe", False),
    ("trufflehog", "TruffleHog", "code", "trufflehog",
     "Busca credenciais e segredos em codigo e historico.",
     _GO("github.com/trufflesecurity/trufflehog/v3"), "safe", False),
    ("semgrep", "Semgrep", "code", "semgrep",
     "Analise estatica de seguranca multilingue.",
     _PIP("semgrep"), "safe", False),
    ("bandit", "Bandit", "code", "bandit",
     "Analise estatica de seguranca em Python.",
     _PIP("bandit"), "safe", False),
    ("safety", "Safety", "code", "safety",
     "Vulnerabilidades conhecidas em dependencias Python.",
     _PIP("safety"), "safe", False),
    ("pip-audit", "pip-audit", "code", "pip-audit",
     "Auditoria de dependencias Python instaladas.",
     _PIP("pip-audit"), "safe", False),
    ("retire", "Retire.js", "code", "retire",
     "Vulnerabilidades em bibliotecas JavaScript.",
     _NPM("retire"), "safe", False),
    ("dependency-check", "OWASP Dependency-Check", "code", "dependency-check",
     "SCA para dependencias de projetos.",
     _KALI("dependency-check"), "safe", False),
    ("sonar-scanner", "SonarScanner", "code", "sonar-scanner",
     "Analise de qualidade e seguranca de codigo.",
     _KALI("sonar-scanner"), "safe", False),
    ("checkov", "Checkov", "code", "checkov",
     "Scanner de seguranca para infraestrutura como codigo.",
     _PIP("checkov"), "safe", False),
    ("tfsec", "tfsec", "code", "tfsec",
     "Analise de seguranca de Terraform.",
     _GO("github.com/aquasecurity/tfsec/cmd/tfsec"), "safe", False),
    ("tflint", "TFLint", "code", "tflint",
     "Lint de Terraform com regras de provedores.",
     _GO("github.com/terraform-linters/tflint"), "safe", False),

    # ----------------------------------------------------------- password
    ("hashid", "hashID", "password", "hashid",
     "Identifica o algoritmo provavel de um hash.",
     _PIP("hashid"), "passive", False),
    ("haiti", "haiti", "password", "haiti",
     "Identifica tipos de hash com contexto.",
     _GEM("haiti-hash"), "passive", False),
    ("cupp", "CUPP", "password", "cupp",
     "Gera wordlists personalizadas para testes proprios.",
     _PIP("cupp"), "safe", False),
    ("brutespray", "BruteSpray", "password", "brutespray",
     "Forca bruta guiada por resultados do nmap.",
     _PIP("brutespray"), "intrusive", False, "Apenas contas e servicos seus."),
    ("patator", "Patator", "password", "patator",
     "Forca bruta modular para laboratorio.",
     _KALI("patator"), "intrusive", False, "Uso exclusivo em laboratorio autorizado."),
    ("crowbar", "Crowbar", "password", "crowbar",
     "Forca bruta em protocolos remotos de laboratorio.",
     _KALI("crowbar"), "intrusive", False),
    ("responder", "Responder", "password", "Responder.py",
     "Envenenamento LLMNR/NBT-NS em rede isolada.",
     _KALI("responder"), "intrusive", False, "Nunca use na rede de terceiros."),
    ("impacket", "Impacket", "password", "impacket-secretsdump",
     "Suite de protocolos de rede para laboratorio AD.",
     _PIP("impacket"), "exploit", False, "Nao executado pelo TPS; apenas laboratorio."),
    ("kerbrute", "Kerbrute", "password", "kerbrute",
     "Enumeracao e password spray em Kerberos.",
     _GO("github.com/ropnop/kerbrute"), "intrusive", False),
    ("crackmapexec", "CrackMapExec", "password", "crackmapexec",
     "Avaliacao de ambientes Active Directory.",
     _PIP("crackmapexec"), "exploit", False, "Nao executado pelo TPS; apenas laboratorio."),
    ("bloodhound", "BloodHound", "password", "bloodhound",
     "Mapeamento de caminhos de ataque em AD.",
     _KALI("bloodhound"), "exploit", False, "Nao executado pelo TPS; apenas laboratorio."),

    # ----------------------------------------------------------- wireless
    ("airgeddon", "Airgeddon", "wireless", "airgeddon",
     "Suite de auditoria Wi-Fi para laboratorio.",
     _GIT("https://github.com/v1s1t0r1sh3r3/airgeddon.git"),
     "intrusive", True, "Exige modo monitor e autorizacao; nao use em redes alheias."),
    ("bully", "Bully", "wireless", "bully",
     "Ataque a WPS em laboratorio.",
     _KALI("bully"), "intrusive", True, "Apenas redes proprias e isoladas."),
    ("pixiewps", "Pixiewps", "wireless", "pixiewps",
     "Explora fraqueza offline de WPS em laboratorio.",
     _KALI("pixiewps"), "intrusive", True),
    ("mdk4", "MDK4", "wireless", "mdk4",
     "Testes de robustez e injecao Wi-Fi.",
     _KALI("mdk4"), "intrusive", True, "Pode derrubar redes; use so em isolamento."),
    ("eaphammer", "EAPHammer", "wireless", "eaphammer",
     "Rogue AP para testes WPA-Enterprise.",
     _GIT("https://github.com/s0lst1c3/eaphammer.git"), "intrusive", True),
    ("hostapd-wpe", "hostapd-wpe", "wireless", "hostapd-wpe",
     "Rogue AP WPA-Enterprise para laboratorio.",
     _KALI("hostapd-wpe"), "intrusive", True),
    ("bluelog", "Bluelog", "wireless", "bluelog",
     "Descoberta e inventario de dispositivos Bluetooth.",
     _KALI("bluelog"), "passive", True),

    # ---------------------------------------------------------- forensics
    ("testdisk", "TestDisk", "forensics", "testdisk",
     "Recuperacao de particoes e discos.",
     _PKG("testdisk"), "safe", True),
    ("photorec", "PhotoRec", "forensics", "photorec",
     "Recuperacao de arquivos por assinatura.",
     _PKG("testdisk"), "safe", True),
    ("scalpel", "Scalpel", "forensics", "scalpel",
     "Recuperacao de arquivos por assinatura.",
     _KALI("scalpel"), "safe", False),
    ("dc3dd", "dc3dd", "forensics", "dc3dd",
     "Imagem forense com verificacao de hash.",
     _KALI("dc3dd"), "safe", True),
    ("dcfldd", "dcfldd", "forensics", "dcfldd",
     "Imagem forense com progresso e hash.",
     _KALI("dcfldd"), "safe", True),
    ("ssdeep", "ssdeep", "forensics", "ssdeep",
     "Hashes fuzzy para comparar binarios.",
     _PKG("ssdeep"), "safe", False),
    ("hashdeep", "hashdeep", "forensics", "hashdeep",
     "Hashes e auditoria de integridade em lote.",
     _KALI("hashdeep"), "safe", False),
    ("strings", "strings", "forensics", "strings",
     "Extrai texto legivel de binarios.",
     _PKG("binutils"), "safe", False),
    ("objdump", "objdump", "forensics", "objdump",
     "Desmonta e inspeciona binarios.",
     _PKG("binutils"), "safe", False),
    ("readelf", "readelf", "forensics", "readelf",
     "Analisa cabecalhos e secoes ELF.",
     _PKG("binutils"), "safe", False),
    ("gdb", "GDB", "forensics", "gdb",
     "Depurador para analise de binarios.",
     _PKG("gdb"), "safe", False),
    ("ltrace", "ltrace", "forensics", "ltrace",
     "Rastreia chamadas de bibliotecas.",
     _KALI("ltrace"), "safe", False),
    ("capa", "capa", "malware", "capa",
     "Identifica capacidades de malware.",
     _PIP("flare-capa"), "safe", False),
    ("floss", "FLOSS", "malware", "floss",
     "Extrai strings ofuscadas de binarios.",
     _PIP("flare-floss"), "safe", False),
    ("pefile", "pefile", "malware", "pefile",
     "Analise de executaveis Windows PE.",
     _PIP("pefile"), "safe", False),
    ("oletools", "oletools", "malware", "olevba",
     "Analise de macros e documentos Office suspeitos.",
     _PIP("oletools"), "safe", False),
    ("pdfid", "pdfid", "malware", "pdfid.py",
     "Inspecao de PDFs suspeitos.",
     _PIP("pdfid"), "safe", False),
    ("upx", "UPX", "malware", "upx",
     "Packer e unpacker de executaveis.",
     _PKG("upx"), "safe", False),
    ("uncompyle6", "uncompyle6", "forensics", "uncompyle6",
     "Decompila bytecode Python.",
     _PIP("uncompyle6"), "safe", False),

    # ------------------------------------------------------------- mobile
    ("apktool", "Apktool", "mobile", "apktool",
     "Engenharia reversa e reempacotamento de APK.",
     _PKG("apktool"), "safe", False),
    ("jadx", "JADX", "mobile", "jadx",
     "Decompila APK/DEX para Java.",
     _PKG("jadx"), "safe", False),
    ("dex2jar", "dex2jar", "mobile", "d2j-dex2jar",
     "Converte DEX em JAR para analise.",
     _KALI("dex2jar"), "safe", False),
    ("frida", "Frida", "mobile", "frida",
     "Instrumentacao dinamica de aplicativos.",
     _PIP("frida-tools"), "intrusive", False, "Use apenas em apps proprios ou laboratorio."),
    ("objection", "Objection", "mobile", "objection",
     "Instrumentacao Frida pronta para apps moveis.",
     _PIP("objection"), "intrusive", False),
    ("mobsf", "MobSF", "mobile", "mobsf",
     "Analise estatica e dinamica de apps Android/iOS.",
     _KALI("mobsf"), "safe", False),
    ("adb", "Android platform tools", "mobile", "adb",
     "Depuracao e automacao de dispositivos Android.",
     _PKG("android-tools"), "safe", False),
    ("scrcpy", "scrcpy", "mobile", "scrcpy",
     "Espelha e controla a tela do Android.",
     _PKG("scrcpy"), "safe", False),

    # ------------------------------------------- hardening e monitoracao
    ("oscap", "OpenSCAP", "hardening", "oscap",
     "Auditoria de conformidade com perfis SCAP.",
     _KALI("libopenscap8"), "safe", False),
    ("auditd", "auditd", "hardening", "auditctl",
     "Auditoria de eventos do sistema.",
     _KALI("auditd"), "safe", True),
    ("logwatch", "Logwatch", "monitoring", "logwatch",
     "Resumo diario de logs do sistema.",
     _KALI("logwatch"), "safe", False),
    ("crowdsec", "CrowdSec", "monitoring", "crowdsec",
     "Deteccao e bloqueio colaborativo de ataques.",
     _KALI("crowdsec"), "safe", True),
    ("psad", "PSAD", "monitoring", "psad",
     "Deteccao de varredura de portas e bloqueio.",
     _KALI("psad"), "safe", True),
    ("portsentry", "PortSentry", "monitoring", "portsentry",
     "Deteccao de scans e conexoes suspeitas.",
     _KALI("portsentry"), "safe", True),
    ("arpwatch", "Arpwatch", "monitoring", "arpwatch",
     "Monitora mudancas na tabela ARP.",
     _KALI("arpwatch"), "passive", True),
    ("tripwire", "Tripwire", "hardening", "tripwire",
     "Integridade de arquivos e deteccao de mudancas.",
     _KALI("tripwire"), "safe", True),
    ("samhain", "Samhain", "hardening", "samhain",
     "Integridade de arquivos e HIDS.",
     _KALI("samhain"), "safe", True),
    ("wazuh-agent", "Wazuh Agent", "monitoring", "wazuh-agent",
     "Agente HIDS/SIEM para monitoramento.",
     _KALI("wazuh-agent"), "safe", True),

    # -------------------------------------------------------------- cloud
    ("docker", "Docker", "cloud", "docker",
     "Containers para laboratorios isolados.",
     _KALI("docker.io"), "safe", True, "Em Termux prefira um host Linux ou proot."),
    ("podman", "Podman", "cloud", "podman",
     "Containers rootless para laboratorio.",
     _KALI("podman"), "safe", False),
    ("kubectl", "kubectl", "cloud", "kubectl",
     "CLI de administracao Kubernetes.",
     _KALI("kubectl"), "safe", False),
    ("kube-bench", "kube-bench", "cloud", "kube-bench",
     "Auditoria CIS de clusters Kubernetes.",
     _GO("github.com/aquasecurity/kube-bench"), "safe", False),
    ("kube-hunter", "kube-hunter", "cloud", "kube-hunter",
     "Pentest de clusters Kubernetes.",
     _PIP("kube-hunter"), "intrusive", False, "Use apenas em cluster proprio."),
    ("trivy", "Trivy", "cloud", "trivy",
     "Vulnerabilidades em imagens, codigo e IaC.",
     _GO("github.com/aquasecurity/trivy/cmd/trivy"), "safe", False),
    ("grype", "Grype", "cloud", "grype",
     "Scanner de vulnerabilidades em imagens.",
     _GO("github.com/anchore/grype"), "safe", False),
    ("syft", "Syft", "cloud", "syft",
     "Gera SBOM de imagens e diretorios.",
     _GO("github.com/anchore/syft/cmd/syft"), "safe", False),
    ("cosign", "cosign", "cloud", "cosign",
     "Assinatura e verificacao de imagens OCI.",
     _GO("github.com/sigstore/cosign/v2/cmd/cosign"), "safe", False),
    ("prowler", "Prowler", "cloud", "prowler",
     "Auditoria de seguranca em AWS, Azure e GCP.",
     _PIP("prowler"), "safe", False),
    ("scoutsuite", "ScoutSuite", "cloud", "scout",
     "Auditoria multi-cloud de configuracao.",
     _PIP("scoutsuite"), "safe", False),
    ("awscli", "AWS CLI", "cloud", "aws",
     "Administracao e auditoria da AWS.",
     _PIP("awscli"), "safe", False),
    ("azure-cli", "Azure CLI", "cloud", "az",
     "Administracao e auditoria do Azure.",
     _PIP("azure-cli"), "safe", False),
    ("gcloud", "Google Cloud CLI", "cloud", "gcloud",
     "Administracao e auditoria do Google Cloud.",
     (), "safe", False, "Instale pelo guia oficial do Google Cloud."),
    ("terraform", "Terraform", "cloud", "terraform",
     "Infraestrutura como codigo.",
     _PKG("terraform"), "safe", False),

    # -------------------------------------------------- laboratorio/exploit
    ("sliver", "Sliver", "exploit", "sliver-server",
     "C2 para red team em laboratorio isolado.",
     _GIT("https://github.com/BishopFox/sliver.git"),
     "exploit", False, "Nao executado pelo TPS; apenas laboratorio isolado."),
    ("empire", "PowerShell Empire", "exploit", "powershell-empire",
     "Post-exploitation PowerShell para laboratorio.",
     _PIP("powershell-empire"), "exploit", False, "Nao executado pelo TPS."),
    ("nishang", "Nishang", "exploit", "nishang",
     "Scripts PowerShell ofensivos para estudo.",
     _GIT("https://github.com/samratashok/nishang.git"), "exploit", False, "Nao executado pelo TPS."),
    ("powersploit", "PowerSploit", "exploit", "PowerSploit",
     "Scripts PowerShell de pos-exploracao para estudo.",
     _GIT("https://github.com/PowerShellMafia/PowerSploit.git"), "exploit", False, "Nao executado pelo TPS."),
    ("weevely", "Weevely", "exploit", "weevely",
     "Web shell PHP para laboratorio.",
     _PIP("weevely"), "exploit", False, "Nao executado pelo TPS."),
    ("webacoo", "Webacoo", "exploit", "webacoo",
     "Web shell para laboratorio.",
     _KALI("webacoo"), "exploit", False, "Nao executado pelo TPS."),
    ("veil", "Veil", "exploit", "veil",
     "Geracao de payloads para laboratorio.",
     _KALI("veil"), "exploit", False, "Nao executado pelo TPS."),
    ("thefatrat", "TheFatRat", "exploit", "thefatrat",
     "Geracao de payloads para estudo.",
     _GIT("https://github.com/Screetsec/TheFatRat.git"), "exploit", False, "Nao executado pelo TPS."),
    ("payloadsallthethings", "PayloadsAllTheThings", "exploit", "payloads",
     "Referencia de payloads e tecnicas para estudo.",
     _GIT("https://github.com/swisskyrepo/PayloadsAllTheThings.git"),
     "exploit", False, "Material de estudo; nao executado pelo TPS."),
]

for _entry in _EXTENDED_TOOLS:
    _spec = ToolSpec(*_entry)
    TOOLS[_spec.key] = _spec


GROUPS: dict[str, tuple[str, ...]] = {
    "base": (
        "nmap", "curl", "openssl", "git", "jq", "python", "whois", "dig",
        "netcat", "socat", "traceroute", "ping",
    ),
    "recon": (
        "nmap", "masscan", "arp-scan", "amass", "subfinder", "httpx", "naabu",
        "whois", "dig", "dnsx", "theharvester",
    ),
    "web": (
        "whatweb", "wafw00f", "nikto", "gobuster", "ffuf", "nuclei",
        "wpscan", "droopescan", "sqlmap", "httpx",
    ),
    "tls": ("openssl", "sslscan", "testssl", "sslyze", "gnutls-cli"),
    "dns": ("dig", "host", "nslookup", "whois", "dnsrecon", "fierce", "dnsx"),
    "forensics": (
        "binwalk", "foremost", "exiftool", "steghide", "zsteg", "sleuthkit",
        "volatility3", "radare2", "yara", "clamav",
    ),
    "password": ("john", "hashcat", "hydra", "cewl", "crunch", "seclists"),
    "wireless": ("aircrack-ng", "bettercap", "wifite", "kismet", "hcxdumptool", "reaver"),
    "hardening": ("lynis", "chkrootkit", "rkhunter", "aide", "fail2ban", "ufw", "nftables"),
    "monitoring": ("tcpdump", "tshark", "zeek", "suricata", "snort", "ossec"),
    "lab": ("metasploit", "msfvenom", "searchsploit", "beef", "setoolkit", "routersploit"),
    "privacy": ("tor", "proxychains-ng", "openvpn", "gpg", "age"),
    "all": tuple(TOOLS),
}


def get(key: str) -> ToolSpec | None:
    return TOOLS.get(key.strip().lower())


def by_category(category: str) -> list[ToolSpec]:
    return [spec for spec in TOOLS.values() if spec.category == category]


def installed() -> list[ToolSpec]:
    return [spec for spec in TOOLS.values() if spec.installed]


def missing() -> list[ToolSpec]:
    return [spec for spec in TOOLS.values() if not spec.installed]


def resolve(selectors: list[str]) -> tuple[list[ToolSpec], list[str]]:
    """Expande chaves e grupos. Devolve (ferramentas, desconhecidos)."""
    found: list[ToolSpec] = []
    unknown: list[str] = []
    seen: set[str] = set()
    for selector in selectors:
        value = selector.strip().lower()
        if value in GROUPS:
            keys = GROUPS[value]
        elif value in TOOLS:
            keys = (value,)
        else:
            unknown.append(selector)
            continue
        for key in keys:
            if key not in seen:
                seen.add(key)
                found.append(TOOLS[key])
    return found, unknown


def install_commands(specs: list[ToolSpec]) -> list[str]:
    commands: list[str] = []
    seen: set[str] = set()
    for spec in specs:
        if spec.installed:
            continue
        for command in spec.install:
            if command not in seen:
                seen.add(command)
                commands.append(command)
    return commands


def summary() -> dict[str, object]:
    installed_specs = installed()
    return {
        "total": len(TOOLS),
        "installed": len(installed_specs),
        "missing": len(TOOLS) - len(installed_specs),
        "by_category": {category: len(by_category(category)) for category in CATEGORIES},
    }
