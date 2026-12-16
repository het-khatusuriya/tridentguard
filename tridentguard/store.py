from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from contextlib import contextmanager

DB_PATH = os.environ.get("TRIDENTGUARD_DB", "tridentguard.db")
OSV_TTL = 6 * 3600
REPORT_TTL = 7 * 24 * 3600


_lock = threading.Lock()
_con: sqlite3.Connection | None = None
_con_path: str | None = None


def _connect() -> sqlite3.Connection:
    global _con, _con_path
    if _con is None or _con_path != DB_PATH:
        con = sqlite3.connect(DB_PATH, check_same_thread=False)
        con.execute("pragma journal_mode=wal")
        con.execute("""create table if not exists osv_cache (
            key text primary key, payload text not null, fetched_at real not null)""")
        con.execute("""create table if not exists reports (
            id text primary key, repo text not null, created_at real not null, payload text not null)""")
        _con, _con_path = con, DB_PATH
    return _con


@contextmanager
def db():
    with _lock:
        con = _connect()
        yield con
        con.commit()


def cache_get(key: str, ttl: float = OSV_TTL):
    with db() as con:
        row = con.execute("select payload, fetched_at from osv_cache where key=?", (key,)).fetchone()
    if row and time.time() - row[1] < ttl:
        return json.loads(row[0])
    return None


def cache_put(key: str, payload) -> None:
    with db() as con:
        con.execute("insert or replace into osv_cache values (?,?,?)",
                    (key, json.dumps(payload), time.time()))


def save_report(report_id: str, repo: str, payload: dict) -> None:
    with db() as con:
        con.execute("delete from reports where created_at < ?", (time.time() - REPORT_TTL,))
        con.execute("insert or replace into reports values (?,?,?,?)",
                    (report_id, repo, time.time(), json.dumps(payload)))


def load_report(report_id: str) -> dict | None:
    with db() as con:
        row = con.execute("select payload from reports where id=?", (report_id,)).fetchone()
    return json.loads(row[0]) if row else None


def recent_reports(limit: int = 20) -> list[dict]:
    with db() as con:
        rows = con.execute(
            "select id, repo, created_at, payload from reports order by created_at desc limit ?",
            (limit,)).fetchall()
    out = []
    for rid, repo, ts, payload in rows:
        p = json.loads(payload)
        out.append({"id": rid, "repo": repo, "created_at": ts,
                    "verdict": p.get("verdict"), "score": p.get("score")})
    return out
