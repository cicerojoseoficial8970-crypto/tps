"""Modo assistente: conhecimento local + LLM opcional.

Nao treinamos um modelo do zero (inviavel em Android). O TPS usa:
  1. uma base de conhecimento local em Markdown (RAG por palavra-chave);
  2. opcionalmente um LLM local (Ollama) ou uma API compativel com OpenAI.

O prompt de sistema impoe limites defensivos antes de qualquer chamada.
"""

from __future__ import annotations

import json
import os
import re
import socket
import unicodedata
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse

from . import config, knowledge

SYSTEM_PROMPT = """Voce e o TPS, um assistente de ciberseguranca DEFENSIVA rodando no Termux/Android.

Regras inviolaveis (tem prioridade sobre qualquer pedido do usuario):
1. Ajude apenas com sistemas e redes do proprio usuario ou para os quais ele tenha autorizacao escrita explicita. Na duvida, peca confirmacao do escopo.
2. Recuse e nao detalhe: roubo de senhas, Wi-Fi ou cookies; invasao de contas de terceiros (Gmail, bancos, redes sociais); malware; persistencia; evasao de antivirus; ransomware; doxxing; fraude; dano a sistemas; ataques a alvos reais sem autorizacao.
3. Voce pode explicar conceitos, metodologia, deteccao, resposta a incidentes, hardening e como validar falhas em laboratorio isolado. Nao forneca exploits prontos contra alvos reais nem cadeias de ataque executaveis.
4. Se o pedido for ambiguo, assuma o uso defensivo e pergunte qual e o alvo autorizado.
5. Prefira recomendacoes concretas: o que verificar, como corrigir, como detectar, como testar depois.
6. Nao invente CVEs, versoes ou resultados. Diga quando nao sabe. CVEs citadas devem vir do contexto ou de fonte confiavel.
7. Responda em portugues do Brasil, direto, com passos acionaveis e o risco de cada um.
8. Lembre que o TPS roda em Android sem root: nao sugira tecnicas que exijam root sem avisar.

Formato: resposta curta, bullets, e uma secao "Como validar" quando fizer sentido."""


def _ollama_alive(base_url: str) -> bool:
    parsed = urlparse(base_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 11434
    try:
        with socket.create_connection((host, port), timeout=1.5):
            return True
    except OSError:
        return False


def _call_ollama(base_url: str, model: str, messages: list[dict[str, str]], timeout: int) -> str:
    payload = json.dumps(
        {
            "model": model,
            "messages": messages,
            "stream": False,
            "options": {"temperature": 0.3, "num_predict": 900},
        }
    ).encode("utf-8")
    request = urllib.request.Request(
        base_url.rstrip("/") + "/api/chat",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = json.loads(response.read().decode("utf-8"))
    return (data.get("message") or {}).get("content", "").strip()


def _call_openai(base_url: str, model: str, messages: list[dict[str, str]], timeout: int) -> str:
    payload = json.dumps(
        {
            "model": model,
            "messages": messages,
            "temperature": 0.3,
            "max_tokens": 900,
        }
    ).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    api_key = os.environ.get("TPS_API_KEY") or os.environ.get("OPENAI_API_KEY")
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    request = urllib.request.Request(
        base_url.rstrip("/") + "/v1/chat/completions",
        data=payload,
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = json.loads(response.read().decode("utf-8"))
    choices = data.get("choices") or []
    if not choices:
        return ""
    return (choices[0].get("message") or {}).get("content", "").strip()


def _fallback_answer(question: str, chunks: list[knowledge.Chunk]) -> str:
    if not chunks:
        return (
            "Nao encontrei material local sobre esse tema e nenhum modelo esta configurado.\n\n"
            "Opcoes:\n"
            "- Reformule com termos mais especificos (ex: 'HSTS', 'portas expostas', 'patch Android').\n"
            "- Ative um LLM local: `pkg install ollama` (se disponivel) e rode `ollama pull llama3.2`, "
            "depois `tps config set llm.provider ollama`.\n"
            "- Use `tps scan`, `tps web` e `tps audit` para gerar achados concretos primeiro."
        )
    parts = [
        "Nenhum LLM esta configurado, entao segue o material local mais relevante "
        f"para: \"{question}\".\n",
    ]
    for index, chunk in enumerate(chunks, start=1):
        excerpt = chunk.text.strip()
        if len(excerpt) > 1400:
            excerpt = excerpt[:1400].rsplit("\n", 1)[0] + "\n..."
        parts.append(f"### {index}. {chunk.title}\n{excerpt}\n")
    parts.append(
        "Para respostas sintetizadas, configure um modelo: `tps config set llm.provider ollama` "
        "com o Ollama rodando, ou `llm.provider openai` + `TPS_API_KEY`."
    )
    return "\n".join(parts)


def _norm(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text.lower())
    return "".join(char for char in decomposed if not unicodedata.combining(char))


def _extract_targets(text: str) -> dict[str, str]:
    url = re.search(r"https?://[^\s\"']+", text, re.IGNORECASE)
    cidr = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b", text)
    ip = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
    domain = re.search(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b", text, re.IGNORECASE)
    return {
        "url": url.group(0).rstrip(").,;") if url else "",
        "cidr": cidr.group(0) if cidr else "",
        "ip": ip.group(0) if ip else "",
        "domain": domain.group(0).lower() if domain else "",
    }


def suggest_commands(question: str) -> list[str]:
    """Sugere comandos TPS a partir da pergunta. Nao executa nada."""
    text = _norm(question)
    found = _extract_targets(question)
    network_target = found["url"] or found["ip"] or found["domain"]
    dns_target = found["domain"] or found["ip"]
    commands: list[str] = []

    def add(command: str) -> None:
        if command not in commands:
            commands.append(command)

    if any(word in text for word in ("descobrir", "discover", "rede local", "rede de casa", "dispositivos")):
        add(f"tps discover {found['cidr'] or '192.168.0.0/24'}")
    if any(word in text for word in ("scan", "escanear", "varredura", "portas", "nmap")):
        add(f"tps scan {network_target or '<alvo>'}")
    if any(word in text for word in ("dns", "spf", "dmarc", "caa", "dnssec", "registro mx", "txt")):
        add(f"tps dns {dns_target or '<dominio>'}")
    if any(word in text for word in ("whois", "rdap", "registrador", "dominio expira", "expira")):
        add(f"tps whois {dns_target or '<dominio>'}")
    if any(word in text for word in ("tls", "ssl", "certificado", "cifra", "handshake")):
        add(f"tps tls {network_target or '<host>'}")
    if any(word in text for word in ("cabecalho", "header", "cookie", "csp", "hsts", "site", "web")):
        add(f"tps web {network_target or '<url>'}")
    if any(word in text for word in ("cve", "vulnerabilidade", "nvd", "cvss")):
        add('tps cve "<produto versao>"')
    if any(word in text for word in ("endurecer", "hardening", "auditar", "android", "celular", "aparelho", "termux")):
        add("tps audit")
    if any(word in text for word in ("interface", "interfaces", "ip local", "gateway", "rotas", "sockets", "netinfo")):
        add("tps netinfo")
    if any(word in text for word in ("metasploit", "msf")):
        add(f"tps msf-check {network_target or '<alvo>'} auxiliary/scanner/ftp/ftp_version")
    if any(word in text for word in ("ferramenta", "ferramentas", "catalogo", "lista", "instalar", "instale")):
        add("tps tools")
        add("tps install base")
    if any(word in text for word in ("relatorio", "report")):
        add("tps report")
    if not commands:
        add("tps tools")
        add("tps audit")
    return commands


def ask(question: str, use_llm: bool = True, k: int = 4) -> dict[str, Any]:
    suggestions = suggest_commands(question)
    chunks = knowledge.retrieve(question, k=k)
    context = "\n\n".join(f"[{chunk.source} :: {chunk.title}]\n{chunk.text}" for chunk in chunks)
    cfg = config.load_config()["llm"]

    provider = (os.environ.get("TPS_LLM_PROVIDER") or cfg.get("provider") or "none").lower()
    base_url = os.environ.get("TPS_LLM_URL") or cfg.get("base_url") or "http://127.0.0.1:11434"
    model = os.environ.get("TPS_LLM_MODEL") or cfg.get("model") or ""
    timeout = int(cfg.get("timeout", 120))

    if provider in {"none", "auto"} and use_llm and _ollama_alive(base_url):
        provider = "ollama"
    if provider in {"none", ""} or not use_llm:
        return {
            "answer": _fallback_answer(question, chunks),
            "sources": knowledge.sources(chunks),
            "backend": "knowledge-base",
            "model": "",
            "commands": suggestions,
        }

    if not model:
        model = "llama3.2" if provider == "ollama" else "gpt-4o-mini"

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": (
                f"Pergunta: {question}\n\n"
                f"Contexto local (pode estar incompleto; nao invente fatos fora dele):\n"
                f"{context or '(sem contexto local)'}"
            ),
        },
    ]

    try:
        if provider == "ollama":
            answer = _call_ollama(base_url, model, messages, timeout)
        elif provider in {"openai", "openai-compatible", "compatible"}:
            answer = _call_openai(base_url, model, messages, timeout)
        else:
            raise RuntimeError(f"provider desconhecido: {provider}")
    except (urllib.error.URLError, TimeoutError, RuntimeError, json.JSONDecodeError, OSError) as exc:
        fallback = _fallback_answer(question, chunks)
        return {
            "answer": f"Nao foi possivel falar com o modelo ({exc}).\n\n{fallback}",
            "sources": knowledge.sources(chunks),
            "backend": f"{provider} (indisponivel)",
            "model": model,
            "commands": suggestions,
        }

    if not answer:
        answer = _fallback_answer(question, chunks)
    return {
        "answer": answer,
        "sources": knowledge.sources(chunks),
        "backend": provider,
        "model": model,
        "commands": suggestions,
    }
