"""SQLite storage for captured traffic, sessions, and findings.

Tables
  flows     : every request/response seen by the proxy
  sessions  : named auth contexts (admin / user / anon) for multi-session diffing
  findings  : confirmed or suspected issues, with evidence pointers
"""
from __future__ import annotations

import sqlite3
import time
from pathlib import Path
from typing import Any, Iterable

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS flows (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts            REAL NOT NULL,
    session       TEXT,                 -- auth context label, if known
    method        TEXT NOT NULL,
    scheme        TEXT NOT NULL,
    host          TEXT NOT NULL,
    port          INTEGER NOT NULL,
    path          TEXT NOT NULL,
    query         TEXT,
    req_headers   TEXT,                 -- json
    req_body      BLOB,
    status        INTEGER,
    resp_headers  TEXT,                 -- json
    resp_body     BLOB,
    resp_len      INTEGER,
    duration_ms   REAL,
    source        TEXT DEFAULT 'proxy'  -- proxy | replay | fuzz
);
CREATE INDEX IF NOT EXISTS idx_flows_host ON flows(host);
CREATE INDEX IF NOT EXISTS idx_flows_path ON flows(path);
CREATE INDEX IF NOT EXISTS idx_flows_session ON flows(session);

CREATE TABLE IF NOT EXISTS sessions (
    name        TEXT PRIMARY KEY,       -- 'admin', 'user', 'anon'
    note        TEXT,
    cookie      TEXT,                   -- raw Cookie header value
    auth        TEXT,                   -- raw Authorization header value
    created     REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS kb (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    path        TEXT NOT NULL,
    chunk_idx   INTEGER NOT NULL,
    text        TEXT NOT NULL,
    embedding   TEXT NOT NULL,
    dim         INTEGER
);

CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL NOT NULL,
    title       TEXT NOT NULL,
    severity    TEXT NOT NULL,          -- info|low|medium|high|critical
    category    TEXT,                   -- idor|ssrf|xss|authz|secret|...
    flow_id     INTEGER,                -- primary evidence
    extra_flows TEXT,                   -- json list of supporting flow ids
    notes       TEXT,
    status      TEXT DEFAULT 'open',    -- open|confirmed|false_positive
    evidence    TEXT                    -- json snapshot of the request/response
);
"""


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(config.DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


def init() -> None:
    conn = connect()
    with conn:
        conn.executescript(SCHEMA)
        # migrate older DBs that predate the evidence column
        cols = [r[1] for r in conn.execute("PRAGMA table_info(findings)").fetchall()]
        if "evidence" not in cols:
            conn.execute("ALTER TABLE findings ADD COLUMN evidence TEXT")
    conn.close()


def insert_flow(**kw: Any) -> int:
    cols = ["ts", "session", "method", "scheme", "host", "port", "path", "query",
            "req_headers", "req_body", "status", "resp_headers", "resp_body",
            "resp_len", "duration_ms", "source"]
    kw.setdefault("ts", time.time())
    kw.setdefault("source", "proxy")
    vals = [kw.get(c) for c in cols]
    conn = connect()
    with conn:
        cur = conn.execute(
            f"INSERT INTO flows ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
            vals,
        )
        return cur.lastrowid
    conn.close()


def query(sql: str, params: Iterable = ()) -> list[sqlite3.Row]:
    conn = connect()
    try:
        return conn.execute(sql, tuple(params)).fetchall()
    finally:
        conn.close()


def execute(sql: str, params: Iterable = ()) -> int:
    conn = connect()
    with conn:
        cur = conn.execute(sql, tuple(params))
        return cur.lastrowid
