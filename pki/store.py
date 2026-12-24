"""SQLite certificate database of the issuing CA (an asset in its own right)."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager

from . import settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS certificates (
    serial            TEXT PRIMARY KEY,        -- hex
    subject           TEXT NOT NULL,
    name              TEXT NOT NULL,           -- CN / SAN used for policy
    profile           TEXT NOT NULL,
    not_before        TEXT NOT NULL,
    not_after         TEXT NOT NULL,
    status            TEXT NOT NULL DEFAULT 'valid',   -- valid | revoked
    revoked_at        TEXT,
    revocation_reason TEXT,
    request_id        INTEGER,
    fingerprint       TEXT NOT NULL,
    pem               TEXT NOT NULL,
    issued_at         TEXT NOT NULL,
    break_glass       INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS requests (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    kind          TEXT NOT NULL,           -- issue | revoke | key-release
    created_at    TEXT NOT NULL,
    requester     TEXT NOT NULL,
    channel       TEXT NOT NULL,           -- e.g. ticket, phone, email, in-person
    profile       TEXT,
    name          TEXT,
    csr_pem       TEXT,
    target_serial TEXT,
    reason        TEXT,
    urgent        INTEGER NOT NULL DEFAULT 0,
    status        TEXT NOT NULL DEFAULT 'pending', -- pending|approved|done|refused
    approvals     TEXT NOT NULL DEFAULT '[]',      -- JSON list of {by, oob_ref, ts}
    note          TEXT
);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS operator_credentials (
    operator          TEXT PRIMARY KEY,
    password_hash     TEXT NOT NULL,
    totp_secret       BLOB NOT NULL,
    enabled           INTEGER NOT NULL DEFAULT 1,
    failed_attempts   INTEGER NOT NULL DEFAULT 0,
    locked_until      TEXT,
    last_totp_counter INTEGER NOT NULL DEFAULT -1,
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS certificates_request_id
    ON certificates(request_id) WHERE request_id IS NOT NULL;
"""


@contextmanager
def connect(*, immediate: bool = False):
    lab = settings.lab()
    lab.issuing_ca.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(lab.ca_db, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA busy_timeout=10000")
    try:
        con.executescript(SCHEMA)
        if immediate:
            con.execute("BEGIN IMMEDIATE")
        yield con
        con.commit()
    except BaseException:
        con.rollback()
        raise
    finally:
        con.close()


def get_meta(key: str, default: str | None = None) -> str | None:
    with connect() as con:
        row = con.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()
        return row["v"] if row else default


def set_meta(key: str, value: str) -> None:
    with connect() as con:
        con.execute("INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, value))


def next_counter(key: str) -> int:
    with connect(immediate=True) as con:
        row = con.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()
        n = int(row["v"]) + 1 if row else 1
        con.execute("INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, str(n)))
        return n


def cert_row(serial_hex: str):
    with connect() as con:
        return con.execute("SELECT * FROM certificates WHERE serial=?", (serial_hex.lower(),)).fetchone()


def all_certs():
    with connect() as con:
        return con.execute("SELECT * FROM certificates ORDER BY issued_at").fetchall()


def request_row(req_id: int):
    with connect() as con:
        return con.execute("SELECT * FROM requests WHERE id=?", (req_id,)).fetchone()


def approvals_of(row) -> list[dict]:
    return json.loads(row["approvals"] or "[]")
