"""Minimal local RAG: embed markdown knowledge with Ollama, store vectors in
SQLite, retrieve by cosine similarity. Keeps everything on-box.

_embed is the only Ollama touchpoint, so it can be mocked in tests.
"""
from __future__ import annotations

import json
import math
import os
import re
from pathlib import Path

from . import config, db

EMBED_MODEL = os.environ.get("SPECTER_EMBED_MODEL", "nomic-embed-text")
KB_DIR = Path(__file__).resolve().parent.parent / "knowledge"


def _embed(texts: list[str]) -> list[list[float]]:
    """Embed texts with the local Ollama embedding model."""
    import ollama
    cl = ollama.Client(host=config.OLLAMA_HOST)
    out = []
    for tx in texts:
        r = cl.embeddings(model=EMBED_MODEL, prompt=tx)
        out.append(list(r["embedding"]))
    return out


def chunk(text: str, size: int = 800, overlap: int = 150) -> list[str]:
    paras = re.split(r"\n\s*\n", text)
    chunks, cur = [], ""
    for p in paras:
        p = p.strip()
        if not p:
            continue
        if len(cur) + len(p) + 2 <= size:
            cur = (cur + "\n\n" + p) if cur else p
        else:
            if cur:
                chunks.append(cur)
            if len(p) > size:
                for i in range(0, len(p), size - overlap):
                    chunks.append(p[i:i + size])
                cur = ""
            else:
                cur = p
    if cur:
        chunks.append(cur)
    return [c.strip() for c in chunks if c.strip()]


def reindex(folder: Path | None = None) -> dict:
    folder = folder or KB_DIR
    folder.mkdir(exist_ok=True)
    files = sorted(list(folder.glob("**/*.md")) + list(folder.glob("**/*.txt")))
    meta = []
    for f in files:
        rel = str(f.relative_to(folder))
        for i, ch in enumerate(chunk(f.read_text(encoding="utf-8", errors="replace"))):
            meta.append((rel, i, ch))
    if not meta:
        _store([])
        return {"files": 0, "chunks": 0, "model": EMBED_MODEL}
    vecs = _embed([m[2] for m in meta])
    rows = [(m[0], m[1], m[2], json.dumps(v), len(v)) for m, v in zip(meta, vecs)]
    _store(rows)
    return {"files": len(files), "chunks": len(rows), "model": EMBED_MODEL}


def _store(rows: list[tuple]) -> None:
    conn = db.connect()
    with conn:
        conn.execute("DELETE FROM kb")
        if rows:
            conn.executemany(
                "INSERT INTO kb (path,chunk_idx,text,embedding,dim) VALUES (?,?,?,?,?)", rows)
    conn.close()


def _cos(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)


def search(query: str, k: int = 4) -> list[dict]:
    rows = db.query("SELECT path,chunk_idx,text,embedding FROM kb")
    if not rows:
        return []
    qv = _embed([query])[0]
    scored = []
    for r in rows:
        try:
            v = json.loads(r["embedding"])
        except Exception:
            continue
        scored.append((_cos(qv, v), r))
    scored.sort(key=lambda x: x[0], reverse=True)
    return [{"path": r["path"], "chunk": r["chunk_idx"],
             "score": round(s, 3), "text": r["text"]} for s, r in scored[:k]]


def add_note(title: str, text: str) -> dict:
    """Add a single note to the KB: persist as a markdown file (so a future full
    reindex reproduces it) and embed+insert its chunks now."""
    import time
    KB_DIR.mkdir(exist_ok=True)
    notes = KB_DIR / "notes"
    notes.mkdir(exist_ok=True)
    slug = re.sub(r"[^a-z0-9]+", "-", (title or "note").lower()).strip("-")[:40] or "note"
    fpath = notes / f"{int(time.time())}-{slug}.md"
    body = f"# {title}\n\n{text}\n"
    fpath.write_text(body, encoding="utf-8")
    rel = str(fpath.relative_to(KB_DIR))
    chunks = chunk(body)
    vecs = _embed(chunks)
    rows = [(rel, i, c, json.dumps(v), len(v)) for i, (c, v) in enumerate(zip(chunks, vecs))]
    conn = db.connect()
    with conn:
        conn.execute("DELETE FROM kb WHERE path=?", (rel,))
        conn.executemany(
            "INSERT INTO kb (path,chunk_idx,text,embedding,dim) VALUES (?,?,?,?,?)", rows)
    conn.close()
    return {"path": rel, "chunks": len(rows)}


def stats() -> dict:
    n = db.query("SELECT count(*) c FROM kb")[0]["c"]
    paths = db.query("SELECT DISTINCT path FROM kb")
    return {"chunks": n, "files": len(paths), "model": EMBED_MODEL,
            "sources": [p["path"] for p in paths]}
