"""Base de conhecimento local e recuperacao simples (RAG sem dependencias).

Os documentos em `knowledge/*.md` sao divididos por secoes de nivel 2 e
ranqueados por sobreposicao de termos. Serve de contexto para o modo
assistente, sem precisar de embeddings ou de um modelo grande.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path

KNOWLEDGE_DIR = Path(__file__).parent / "knowledge"

_STOPWORDS = {
    "a", "o", "e", "de", "da", "do", "das", "dos", "em", "no", "na", "nos", "nas",
    "um", "uma", "uns", "umas", "para", "por", "com", "sem", "que", "se", "como",
    "the", "a", "an", "and", "or", "of", "to", "in", "on", "for", "with", "is",
    "are", "was", "be", "it", "this", "that", "my", "me", "i", "you", "how",
}


@dataclass
class Chunk:
    title: str
    source: str
    text: str
    score: float = 0.0


def _tokens(text: str) -> list[str]:
    normalized = unicodedata.normalize("NFKD", text.lower())
    ascii_text = "".join(ch for ch in normalized if not unicodedata.combining(ch))
    words = re.findall(r"[a-z0-9_]{3,}", ascii_text)
    return [word for word in words if word not in _STOPWORDS]


def load_chunks() -> list[Chunk]:
    chunks: list[Chunk] = []
    if not KNOWLEDGE_DIR.is_dir():
        return chunks
    for path in sorted(KNOWLEDGE_DIR.glob("*.md")):
        try:
            content = path.read_text(encoding="utf-8")
        except OSError:
            continue
        current_title = path.stem.replace("_", " ").title()
        buffer: list[str] = []
        for line in content.splitlines():
            if line.startswith("## "):
                body = "\n".join(buffer).strip()
                if body:
                    chunks.append(Chunk(current_title, path.name, body))
                current_title = line[3:].strip()
                buffer = []
            elif line.startswith("# "):
                continue
            else:
                buffer.append(line)
        body = "\n".join(buffer).strip()
        if body:
            chunks.append(Chunk(current_title, path.name, body))
    return chunks


def retrieve(query: str, k: int = 4) -> list[Chunk]:
    query_tokens = set(_tokens(query))
    if not query_tokens:
        return []
    ranked: list[Chunk] = []
    for chunk in load_chunks():
        body = set(_tokens(chunk.text))
        title = set(_tokens(chunk.title))
        overlap = len(query_tokens & body)
        title_overlap = len(query_tokens & title)
        if not overlap and not title_overlap:
            continue
        # Normaliza pelo tamanho para nao favorecer apenas secoes gigantes.
        score = (overlap + 2.5 * title_overlap) / (len(body) ** 0.5 + 1)
        ranked.append(Chunk(chunk.title, chunk.source, chunk.text, round(score, 4)))
    ranked.sort(key=lambda item: -item.score)
    return ranked[:k]


def sources(chunks: list[Chunk]) -> list[str]:
    seen: list[str] = []
    for chunk in chunks:
        label = f"{chunk.source} :: {chunk.title}"
        if label not in seen:
            seen.append(label)
    return seen
