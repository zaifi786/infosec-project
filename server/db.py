"""
SQLite persistence (standard library only).

Two PHYSICALLY SEPARATE database files, so that nothing in one can be joined to the other:

  identity.db   students (id + scrypt hash), issuance log (who got a signature + the blinded
                value the dean saw), signing keys (private key stored passphrase-encrypted)
  ballots.db    spent tokens + anonymous feedback

Anonymity properties of ballots.db:
  * no timestamps, no student identifiers
  * WITHOUT ROWID tables keyed by a random 256-bit hash: the physical order of rows is random,
    so insertion order (arrival time) cannot be read back and compared with signing order
  * the spent-token mark and the ballot are written in ONE transaction (all or nothing)
The issuance log stores only the DAY of issuance, never the time.
"""
from __future__ import annotations

import contextlib
import os
import random
import sqlite3
import time
from pathlib import Path
from typing import Dict, List, Optional

from werkzeug.security import check_password_hash, generate_password_hash

import blindsig as bs

IDENTITY_SCHEMA = """
CREATE TABLE IF NOT EXISTS students (
    student_id    TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS issuance (
    student_id TEXT NOT NULL,
    scope      TEXT NOT NULL,          -- the survey: one signature per student per survey
    key_id     TEXT NOT NULL,
    blinded    TEXT NOT NULL,          -- hex; this is ALL the dean ever saw
    blind_sig  TEXT NOT NULL,          -- hex
    day        TEXT NOT NULL,          -- YYYY-MM-DD only, deliberately coarse
    PRIMARY KEY (student_id, scope)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS keys (
    key_id      TEXT PRIMARY KEY,
    survey_id   TEXT NOT NULL,
    bits        INTEGER NOT NULL,
    created_at  REAL NOT NULL,
    expires_at  REAL NOT NULL,
    revoked     INTEGER NOT NULL DEFAULT 0,
    revoked_at  REAL,
    n           TEXT NOT NULL,         -- public modulus (base64url)
    e           INTEGER NOT NULL,
    private_pem BLOB NOT NULL          -- PKCS#8, encrypted with BLINDSIG_KEY_PASSPHRASE
) WITHOUT ROWID;
"""

BALLOT_SCHEMA = """
CREATE TABLE IF NOT EXISTS spent_tokens (
    token_id TEXT PRIMARY KEY
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS feedback (
    receipt   TEXT PRIMARY KEY,        -- = token id: sha256(survey || nonce)
    survey_id TEXT NOT NULL,
    text      TEXT NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS feedback_by_survey ON feedback(survey_id);
"""


class _Db:
    """One SQLite file. A fresh short-lived connection per operation: simple and thread-safe."""

    def __init__(self, path: Path, schema: str):
        self.path = str(path)
        with self.connect() as conn:
            conn.executescript(schema)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass                                   # e.g. Windows: permissions work differently

    @contextlib.contextmanager
    def connect(self):
        conn = sqlite3.connect(self.path, timeout=15, isolation_level=None)   # autocommit
        try:
            conn.execute("PRAGMA busy_timeout=15000")
            conn.execute("PRAGMA journal_mode=WAL")
            yield conn
        finally:
            conn.close()

    @contextlib.contextmanager
    def tx(self):
        """BEGIN IMMEDIATE ... COMMIT (ROLLBACK on any exception): serialises concurrent writers."""
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            else:
                conn.execute("COMMIT")


# ----------------------------------------------------------------------------- identity.db
class SqliteStudentStore:
    def __init__(self, db: _Db):
        self.db = db
        # verified against when the id is unknown, so response time doesn't reveal which ids exist
        self._dummy = generate_password_hash("dummy-password", method="scrypt")

    def add(self, student_id: str, password: str, overwrite: bool = False) -> None:
        pw_hash = generate_password_hash(password, method="scrypt")     # slow: outside the transaction
        with self.db.tx() as c:
            exists = c.execute("SELECT 1 FROM students WHERE student_id=?", (student_id,)).fetchone()
            if exists and not overwrite:
                raise ValueError("student already exists")
            c.execute("INSERT INTO students(student_id, password_hash) VALUES (?, ?) "
                      "ON CONFLICT(student_id) DO UPDATE SET password_hash=excluded.password_hash",
                      (student_id, pw_hash))

    def verify(self, student_id: str, password: str) -> bool:
        with self.db.connect() as c:
            row = c.execute("SELECT password_hash FROM students WHERE student_id=?", (student_id,)).fetchone()
        ok = check_password_hash(row[0] if row else self._dummy, password)
        return bool(row) and ok

    def exists(self, student_id: str) -> bool:
        with self.db.connect() as c:
            return c.execute("SELECT 1 FROM students WHERE student_id=?", (student_id,)).fetchone() is not None

    def remove(self, student_id: str) -> bool:
        with self.db.tx() as c:
            return c.execute("DELETE FROM students WHERE student_id=?", (student_id,)).rowcount > 0

    def ids(self) -> List[str]:
        with self.db.connect() as c:
            return [r[0] for r in c.execute("SELECT student_id FROM students ORDER BY student_id")]

    def count(self) -> int:
        with self.db.connect() as c:
            return c.execute("SELECT COUNT(*) FROM students").fetchone()[0]


class SqliteIssuanceLog:
    """Same contract as blindsig.IssuanceLog: one signature per (student, survey)."""

    def __init__(self, db: _Db):
        self.db = db

    def issue(self, student_id, scope, key_id, blinded, compute):
        with self.db.tx() as c:
            row = c.execute("SELECT key_id, blinded, blind_sig FROM issuance "
                            "WHERE student_id=? AND scope=?", (student_id, scope)).fetchone()
            if row is not None:
                if row[0] == key_id and int(row[1], 16) == blinded:
                    return int(row[2], 16)             # network retry: same request, same answer
                raise bs.AlreadyIssued("this student already received a signature")
            sig = compute()
            c.execute("INSERT INTO issuance(student_id, scope, key_id, blinded, blind_sig, day) "
                      "VALUES (?, ?, ?, ?, ?, ?)",
                      (student_id, scope, key_id, format(blinded, "x"), format(sig, "x"),
                       time.strftime("%Y-%m-%d", time.gmtime())))
            return sig

    def count(self, scope: str) -> int:
        with self.db.connect() as c:
            return c.execute("SELECT COUNT(*) FROM issuance WHERE scope=?", (scope,)).fetchone()[0]

    def entries(self):
        with self.db.connect() as c:
            rows = c.execute("SELECT student_id, scope, key_id, blinded, blind_sig FROM issuance").fetchall()
        return [((r[0], r[1]), bs._Issued(r[2], int(r[3], 16), int(r[4], 16), 0.0)) for r in rows]


class SqliteKeyStore:
    """Key store for bs.KeyManager: public parts in columns, private key encrypted at rest."""

    def __init__(self, db: _Db):
        self.db = db

    def load_records(self) -> Dict[str, bs.KeyRecord]:
        with self.db.connect() as c:
            rows = c.execute("SELECT key_id, survey_id, bits, created_at, expires_at, revoked, "
                             "revoked_at, n, e FROM keys").fetchall()
        return {r[0]: bs.KeyRecord(key_id=r[0], survey_id=r[1], bits=r[2], created_at=r[3],
                                   expires_at=r[4], revoked=bool(r[5]), revoked_at=r[6], n=r[7], e=r[8])
                for r in rows}

    def save_record(self, rec: bs.KeyRecord, private_pem: Optional[bytes] = None) -> None:
        with self.db.tx() as c:
            if private_pem is not None:
                c.execute("INSERT INTO keys(key_id, survey_id, bits, created_at, expires_at, revoked, "
                          "revoked_at, n, e, private_pem) VALUES (?,?,?,?,?,?,?,?,?,?)",
                          (rec.key_id, rec.survey_id, rec.bits, rec.created_at, rec.expires_at,
                           int(rec.revoked), rec.revoked_at, rec.n, rec.e, private_pem))
            else:
                c.execute("UPDATE keys SET revoked=?, revoked_at=? WHERE key_id=?",
                          (int(rec.revoked), rec.revoked_at, rec.key_id))

    def load_private_pem(self, key_id: str) -> bytes:
        with self.db.connect() as c:
            row = c.execute("SELECT private_pem FROM keys WHERE key_id=?", (key_id,)).fetchone()
        if row is None:
            raise bs.KeyUnavailable("unknown key")
        return bytes(row[0])


# ----------------------------------------------------------------------------- ballots.db
class SqliteBallotBox:
    def __init__(self, db: _Db):
        self.db = db

    def cast(self, receipt: bs.Receipt, text: str) -> None:
        """Mark the token spent AND store the ballot in one transaction (both or neither)."""
        with self.db.tx() as c:
            try:
                c.execute("INSERT INTO spent_tokens(token_id) VALUES (?)", (receipt.token_id,))
            except sqlite3.IntegrityError:
                raise bs.TokenSpent("this signed message was already submitted") from None
            c.execute("INSERT INTO feedback(receipt, survey_id, text) VALUES (?, ?, ?)",
                      (receipt.token_id, receipt.survey_id, text))

    def list(self, survey_id: str) -> List[dict]:
        with self.db.connect() as c:
            rows = c.execute("SELECT receipt, text FROM feedback WHERE survey_id=?", (survey_id,)).fetchall()
        items = [{"receipt": r[0], "text": r[1]} for r in rows]
        random.SystemRandom().shuffle(items)
        return items

    def count(self, survey_id: str) -> int:
        with self.db.connect() as c:
            return c.execute("SELECT COUNT(*) FROM feedback WHERE survey_id=?", (survey_id,)).fetchone()[0]

    def spent_count(self) -> int:
        with self.db.connect() as c:
            return c.execute("SELECT COUNT(*) FROM spent_tokens").fetchone()[0]

    def dump(self) -> str:
        """Everything stored, as SQL text (used by tests/report to show what a leak would reveal)."""
        with self.db.connect() as c:
            return "\n".join(c.iterdump())


class Databases:
    """Opens (and creates) both database files under one data directory."""

    def __init__(self, data_dir):
        d = Path(data_dir)
        d.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
        self.dir = d
        self.identity = _Db(d / "identity.db", IDENTITY_SCHEMA)
        self.ballots = _Db(d / "ballots.db", BALLOT_SCHEMA)
        self.students = SqliteStudentStore(self.identity)
        self.issuance = SqliteIssuanceLog(self.identity)
        self.key_store = SqliteKeyStore(self.identity)
        self.ballot_box = SqliteBallotBox(self.ballots)

    def backup(self, out_dir) -> List[str]:
        """Consistent live copy of both files (SQLite online-backup API)."""
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        written = []
        for db in (self.identity, self.ballots):
            target = out / Path(db.path).name
            with sqlite3.connect(db.path) as src, sqlite3.connect(str(target)) as dst:
                src.backup(dst)
            dst.close()
            written.append(str(target))
        return written
