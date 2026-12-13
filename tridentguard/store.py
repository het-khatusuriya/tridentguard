from __future__ import annotations

import json
import os
import sqlite3
import time
from contextlib import contextmanager

DB_PATH = os.environ.get("TRIDENTGUARD_DB", "tridentguard.db")
OSV_TTL = 6 * 3600
REPORT_TTL = 7 * 24 * 3600


def _connect() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH)
    con.execute("""create table if not exists osv_cache (
        key text primary key, payload text not null, fetched_at real not null)""")
    con.execute("""create table if not exists reports (
        id text primary key, repo text not null, created_at real not null, payload text not null)""")
    return con


@contextmanager
def db():
    con = _connect()
    try:
        yield con
        con.commit()
    finally:
        con.close()


def osv_get(key: str):
    with db() as con:
        row = con.execute("select payload, fetched_at from osv_cache where key=?", (key,)).fetchone()
    if row and time.time() - row[1] < OSV_TTL:
        return json.loads(row[0])
    return None


def osv_put(key: str, payload) -> None:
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
