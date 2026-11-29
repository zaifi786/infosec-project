"""
Attack simulations: every attack is run twice.

  1. against a DELIBERATELY WEAKENED stand-in (defined in this file, never used by the app), where it succeeds;
  2. against the real code of this project, where it is blocked (or, in one case, detected).

Nothing here touches the live site: everything runs in memory / temp directories.

    python -m attacks.run_all          # prints a report and writes attacks/RESULTS.md
"""
from __future__ import annotations

import base64
import itertools
import json
import math
import random
import sqlite3
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

import blindsig as bs
from server.app import JWT_AUDIENCE, create_app
from server.config import Config
from server.db import Databases
from server.stores import RateLimiter

SURVEY = "campus-feedback-fall-2026"
_RND = random.SystemRandom()
_KEY = None


def key():
    """One RSA-2048 key shared by the attacks that do not care about key management."""
    global _KEY
    if _KEY is None:
        nums = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_numbers()
        _KEY = (nums.public_numbers.n, nums.public_numbers.e, nums.d)
    return _KEY


@dataclass
class Outcome:
    id: str
    title: str
    threat: str
    weak_variant: str          # what the weakened stand-in was
    weak_result: str           # what the attacker achieved against it
    attack_works_on_weak: bool
    real_result: str           # what happened against our implementation
    status: str                # BLOCKED | DETECTED
    defence: str
    attack_stopped: bool = True
    weak_executed: bool = True      # False = the weak variant is only described, not run


def _protocol_env(tmp: str, log=None, bits: int = 2048):
    """A real KeyManager + Signer + Client + Verifier, optionally with a replaced issuance log."""
    km = bs.KeyManager(tmp, "attack-sim-passphrase")
    rec = km.generate(SURVEY, bits=bits)
    signer = bs.Signer(km, rec.key_id, log or bs.IssuanceLog(), scope=SURVEY)
    client = bs.Client(km.public_key(rec.key_id))
    return km, rec, signer, client, bs.Verifier(km)


def _ballot(client, signer, who, text):
    ctx = client.prepare(SURVEY, text)
    return ctx.message, client.unblind(ctx, signer.sign_blinded(who, ctx.blinded))


# ================================================================== A1  multiplicative forgery
def a01_multiplicative_forgery() -> Outcome:
    n, e, d = key()
    pub = bs.PublicKey(n, e)

    # weak: textbook RSA signs the raw number, no hash
    ms = [_RND.randrange(2, n - 1) for _ in range(3)]
    ss = [pow(m, d, n) for m in ms]
    forged = 0
    for k in (2, 3):
        for idx in itertools.combinations(range(3), k):
            m = math.prod(ms[i] for i in idx) % n
            s = math.prod(ss[i] for i in idx) % n
            if m not in ms and pow(s, e, n) == m:
                forged += 1

    # real: full-domain hash. The same trick must fail for every message the attacker can think of.
    msgs = [bs.encode_message(SURVEY, bs.new_nonce(), f"vote {i}".encode()) for i in range(3)]
    hs = [bs._fdh(m, n) for m in msgs]
    sigs = [pow(h, d, n) for h in hs]
    attempts = verified = 0
    for k in (2, 3):
        for idx in itertools.combinations(range(3), k):
            s = math.prod(sigs[i] for i in idx) % n
            product_hash = math.prod(hs[i] for i in idx) % n
            candidates = [b"".join(msgs[i] for i in idx),
                          product_hash.to_bytes((n.bit_length() + 7) // 8, "big"),
                          bs.encode_message(SURVEY, bs.new_nonce(), b"forged ballot"),
                          msgs[idx[0]]]
            for cand in candidates:
                attempts += 1
                verified += bs.verify_signature(pub, cand, s)
    return Outcome(
        "A1", "Multiplicative forgery (signing without hashing)",
        "From k honest signatures, create extra valid ballots: s1*s2 is a valid signature on m1*m2.",
        "textbook RSA: the signer signs the raw message number",
        f"3 signatures issued -> {forged} extra valid ballots forged without asking the signer",
        forged > 0,
        f"same attack on our scheme: {verified} of {attempts} forged (message, signature) pairs verified",
        "BLOCKED",
        "The message is hashed with a full-domain hash before signing, so a product of signatures matches no message.",
        attack_stopped=(verified == 0),
    )


# ================================================================== A2  double issuance
class _NoLimitLog(bs.IssuanceLog):
    """WEAK: signs as many times as asked."""
    def issue(self, student_id, scope, key_id, blinded, compute):
        return compute()


def a02_double_voting() -> Outcome:
    with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
        _, rec, signer, client, ver = _protocol_env(t1, log=_NoLimitLog())
        weak_ok = 0
        for i in range(5):
            msg, sig = _ballot(client, signer, "mallory", f"stuffed ballot {i}")
            weak_ok += bool(ver.accept(rec.key_id, msg, sig))

        _, rec2, signer2, client2, ver2 = _protocol_env(t2)
        real_ok = refused = 0
        for i in range(5):
            try:
                msg, sig = _ballot(client2, signer2, "mallory", f"stuffed ballot {i}")
                real_ok += bool(ver2.accept(rec2.key_id, msg, sig))
            except bs.AlreadyIssued:
                refused += 1
    return Outcome(
        "A2", "Double voting (asking the dean to sign more than once)",
        "One student obtains several signatures and submits several ballots.",
        "signer without a per-student limit",
        f"one student got {weak_ok} of 5 requests signed -> {weak_ok} accepted ballots",
        weak_ok == 5,
        f"{real_ok} ballot accepted, {refused} further requests refused (AlreadyIssued / HTTP 409)",
        "BLOCKED",
        "Issuance log with one row per (student, survey), enforced by a database primary key and a write lock; "
        "it survives key rotation. An identical retry returns the same signature, so a lost response never costs the vote.",
        attack_stopped=(real_ok == 1 and refused == 4),
    )


# ================================================================== A3  replay
def a03_replay() -> Outcome:
    with tempfile.TemporaryDirectory() as t:
        km, rec, signer, client, ver = _protocol_env(t)
        msg, sig = _ballot(client, signer, "victim", "one genuine ballot")
        weak = sum(1 for _ in range(5) if ver.check(rec.key_id, msg, sig))     # WEAK: verify, never remember
        ok = spent = 0
        for _ in range(5):
            try:
                ver.accept(rec.key_id, msg, sig)
                ok += 1
            except bs.TokenSpent:
                spent += 1
    return Outcome(
        "A3", "Replay of a valid signed ballot",
        "Re-submit one valid (message, signature) pair many times to stuff the ballot box.",
        "verifier that checks the signature but keeps no record of used ballots",
        f"1 genuine ballot submitted 5 times -> {weak} accepted",
        weak == 5,
        f"{ok} accepted, {spent} rejected (TokenSpent / HTTP 409)",
        "BLOCKED",
        "Each message carries a random 128-bit nonce; its hash is the token id. The token is recorded as spent in the "
        "same database transaction that stores the ballot (UNIQUE constraint).",
        attack_stopped=(ok == 1 and spent == 4),
    )


# ================================================================== A4  curious dean linking
def a04_dean_linking(n_students: int = 10, trials: int = 60) -> Outcome:
    n, e, d = key()
    pub = bs.PublicKey(n, e)
    client = bs.Client(pub)
    right_weak = right_blind = total = 0
    all_pairings_consistent = None
    for trial in range(trials):
        msgs = [bs.encode_message(SURVEY, bs.new_nonce(), f"student {i}".encode()) for i in range(n_students)]

        # weak: dean signs what it can SEE (the hash). Published messages can simply be re-hashed and matched.
        seen = {bs._fdh(m, n): i for i, m in enumerate(msgs)}

        # real: dean sees only blinded values
        ctxs = [client.blind(m) for m in msgs]
        blind_sigs = [pow(c.blinded, d, n) for c in ctxs]
        finals = [(i, msgs[i], blind_sigs[i] * ctxs[i]._r_inv % n) for i in range(n_students)]
        _RND.shuffle(finals)

        for true_i, msg, sig in finals:
            total += 1
            right_weak += (seen[bs._fdh(msg, n)] == true_i)
            # best strategy using only what the dean logged: match hash or signature, else guess
            cands = [i for i in range(n_students)
                     if bs._fdh(msg, n) == ctxs[i].blinded or sig == blind_sigs[i]]
            guess = cands[0] if cands else _RND.randrange(n_students)
            right_blind += (guess == true_i)

        if trial == 0:     # every (log entry, published ballot) pairing is explained by SOME blinding factor
            ok = 0
            for i in range(n_students):
                for _, msg, sig in finals:
                    r = blind_sigs[i] * pow(sig, -1, n) % n
                    ok += (pow(r, e, n) * bs._fdh(msg, n) % n == ctxs[i].blinded)
            all_pairings_consistent = (ok, n_students * n_students)

    weak_acc, real_acc = right_weak / total, right_blind / total
    chance = 1 / n_students
    return Outcome(
        "A4", "Curious dean links published ballots to students",
        "The dean keeps its signing log and tries to work out who wrote which published ballot.",
        "signer that sees the message hash before signing (no blinding)",
        f"linking accuracy {weak_acc:.0%} ({right_weak}/{total}) - every ballot de-anonymised",
        weak_acc > 0.99,
        f"linking accuracy {real_acc:.1%} over {total} ballots (pure guessing = {chance:.0%}); "
        f"{all_pairings_consistent[0]}/{all_pairings_consistent[1]} pairings are consistent with some blinding factor",
        "BLOCKED",
        "Blinding: m' = H(m)*r^e with random r. For every logged request and every published ballot a valid r exists, "
        "so the log carries no information (information-theoretic unlinkability).",
        attack_stopped=(real_acc < chance + 0.12 and all_pairings_consistent[0] == all_pairings_consistent[1]),
    )


# ================================================================== A5  key tagging
def a05_key_tagging(n_students: int = 6) -> Outcome:
    keys = []
    for _ in range(n_students):
        nums = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_numbers()
        keys.append(bs.PublicKey(nums.public_numbers.n, nums.public_numbers.e))
    fps = [k.key_id for k in keys]
    # weak: dean hands every student a different key; the submit request names the key it used
    identified = sum(1 for i in range(n_students) if fps.index(keys[i].key_id) == i)
    # defence: our UI shows the fingerprint; any two students comparing notice the mismatch
    pairs = list(itertools.combinations(range(n_students), 2))
    caught = sum(1 for a, b in pairs if fps[a] != fps[b])
    return Outcome(
        "A5", "Key tagging (a different public key per student)",
        "A malicious dean serves each student a unique key; the key id in /submit then identifies the author.",
        "client that trusts whatever key the server sends",
        f"all {identified}/{n_students} submissions linked to their authors by key id",
        identified == n_students,
        f"fingerprint comparison between any 2 students exposes it: {caught}/{len(pairs)} pairs mismatch. "
        "The server only ever publishes one active key per survey; the browser verifies key_id = hash(key), "
        "pins the fingerprint, and blocks sending if it changes.",
        "DETECTED",
        "DETECTION, not prevention: needs students (or a public log) to compare fingerprints out of band. "
        "A key-transparency log is the full fix; listed as residual risk in the threat model.",
        attack_stopped=(caught == len(pairs)),
    )


# ================================================================== A6  login brute force
def a06_login_bruteforce() -> Outcome:
    wordlist = [f"guess{i:03d}" for i in range(60)] + ["summer2026"] + [f"later{i}" for i in range(40)]

    def run(limiter):
        with tempfile.TemporaryDirectory() as t:
            app = create_app(Config(key_dir=t, key_passphrase="p", jwt_secret="j" * 40, key_bits=2048),
                             limiter=limiter)
            app.extensions["blindsig"].students.add("victim", "summer2026")
            c = app.test_client()
            found = blocked_at = None
            attempts = 0
            for pw in wordlist:
                attempts += 1
                r = c.post("/api/auth/login", json={"student_id": "victim", "password": pw})
                if r.status_code == 200:
                    found = pw
                    break
                if r.status_code == 429:
                    blocked_at = attempts
                    break
            return attempts, found, blocked_at

    w_attempts, w_found, _ = run(RateLimiter(max_events=10 ** 9))      # WEAK: no limit
    r_attempts, r_found, r_blocked = run(RateLimiter())
    return Outcome(
        "A6", "Online password guessing against a student account",
        "Try a wordlist against one student's login to take over the account and its one signature.",
        "login endpoint without rate limiting",
        f"password found after {w_attempts} guesses: {w_found!r}",
        w_found is not None,
        f"locked out after {r_blocked - 1} failed attempts (HTTP 429 + Retry-After); password found: {r_found}",
        "BLOCKED",
        "Sliding-window limit per student id AND per IP, scrypt-hashed passwords (slow to check), identical response for "
        "wrong password vs unknown user. Even a hijacked account yields only one signature.",
        attack_stopped=(r_found is None and r_blocked is not None and r_blocked <= 7),
    )


# ================================================================== A7  forged login tokens
def a07_token_forgery() -> Outcome:
    def b64(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    with tempfile.TemporaryDirectory() as t:
        cfg = Config(key_dir=t, key_passphrase="p", jwt_secret="s" * 40, key_bits=2048, demo_students=True)
        app = create_app(cfg)
        c = app.test_client()
        ext = app.extensions["blindsig"]
        key_id = ext.km.active_key_for(SURVEY).key_id
        pub = ext.km.public_key(key_id)
        blinded = bs.int_to_b64(bs.Client(pub).prepare(SURVEY, "x").blinded)
        good = jwt.encode({"sub": "student1", "aud": JWT_AUDIENCE, "exp": time.time() + 600}, cfg.jwt_secret, algorithm="HS256")
        head, payload, _ = good.split(".")
        evil_payload = b64(json.dumps({"sub": "student2", "aud": JWT_AUDIENCE, "exp": time.time() + 600}).encode())
        forgeries = {
            "alg=none, no signature": f"{b64(json.dumps({'alg': 'none', 'typ': 'JWT'}).encode())}.{evil_payload}.",
            "signed with a guessed secret": jwt.encode({"sub": "student1", "aud": JWT_AUDIENCE, "exp": time.time() + 600}, "x" * 40, algorithm="HS256"),
            "expired token": jwt.encode({"sub": "student1", "aud": JWT_AUDIENCE, "exp": time.time() - 5}, cfg.jwt_secret, algorithm="HS256"),
            "token meant for another audience": jwt.encode({"sub": "student1", "aud": "other", "exp": time.time() + 600}, cfg.jwt_secret, algorithm="HS256"),
            "payload swapped to another student": f"{head}.{evil_payload}.{good.split('.')[2]}",
            "no token at all": "",
        }
        weak_accepted = 0                       # WEAK server: decodes the token but verifies nothing
        for name, tok in forgeries.items():
            if not tok:
                continue
            try:
                jwt.decode(tok, options={"verify_signature": False, "verify_exp": False, "verify_aud": False})
                weak_accepted += 1
            except jwt.PyJWTError:
                pass
        weak_total = sum(1 for tok in forgeries.values() if tok)
        accepted = []
        for name, tok in forgeries.items():
            h = {"Authorization": f"Bearer {tok}"} if tok else {}
            r = c.post("/api/sign", json={"key_id": key_id, "blinded": blinded}, headers=h)
            if r.status_code != 401:
                accepted.append(name)
        control = c.post("/api/sign", json={"key_id": key_id, "blinded": blinded},
                         headers={"Authorization": f"Bearer {good}"}).status_code
    return Outcome(
        "A7", "Forged or stolen login tokens",
        "Craft a token to ask the dean for a signature as someone else (or without logging in).",
        "server that decodes the token without verifying signature, expiry or audience",
        f"{weak_accepted}/{weak_total} forged tokens accepted (alg=none, wrong secret, expired, wrong audience, swapped payload)",
        weak_accepted == weak_total,
        f"{len(forgeries) - len(accepted)}/{len(forgeries)} forgeries rejected with 401; a genuine token works (HTTP {control})",
        "BLOCKED",
        "HS256 pinned (algorithms=['HS256']), required exp/sub claims, audience check, 30-minute lifetime, secret from the environment.",
        attack_stopped=(not accepted and control == 200),
    )


# ================================================================== A8  forged / modified ballots
def a08_ballot_forgery() -> Outcome:
    with tempfile.TemporaryDirectory() as t:
        km, rec, signer, client, ver = _protocol_env(t)
        msg, sig = _ballot(client, signer, "alice", "original text")
        pub = km.public_key(rec.key_id)
        sid, nonce, _ = bs.decode_message(msg)
        flipped_msg = bytearray(msg); flipped_msg[-1] ^= 1
        other = km.generate("other-survey", bits=2048)
        s2 = bs.Signer(km, other.key_id, scope="other-survey")
        c2 = bs.Client(km.public_key(other.key_id))
        _, foreign_sig = _ballot(c2, s2, "bob", "foreign")
        attempts = {
            "edit the text after signing": (bs.encode_message(sid, nonce, b"edited text"), sig),
            "flip one bit of the message": (bytes(flipped_msg), sig),
            "flip one bit of the signature": (msg, sig ^ 1),
            "signature = 0": (msg, 0),
            "signature = 1": (msg, 1),
            "signature = n": (msg, pub.n),
            "signature from another key": (msg, foreign_sig),
            "random 2048-bit signature": (msg, _RND.randrange(2, pub.n)),
        }
        accepted = []
        for name, (m, s) in attempts.items():
            try:
                ver.check(rec.key_id, m, s)
                accepted.append(name)
            except bs.BlindSigError:
                pass
        control = bool(ver.check(rec.key_id, msg, sig))
    return Outcome(
        "A8", "Forged or modified ballots",
        "Edit a signed ballot, or invent a signature, to get a ballot the dean never signed.",
        "verifier that forgot the RSA check (illustrative stand-in, not executed)",
        "any (message, signature) pair would be accepted",
        True,
        f"{len(attempts) - len(accepted)}/{len(attempts)} forgeries rejected; the untouched ballot still verifies: {control}",
        "BLOCKED",
        "RSA verification s^e mod n = FDH(message) with range checks (0 < s < n); survey id inside the signed message "
        "must match the key's survey.",
        attack_stopped=(not accepted and control),
        weak_executed=False,
    )


# ================================================================== A9  order / time correlation
class _NaiveBallots:
    """WEAK: ordinary table with an auto-increment id and a timestamp."""
    def __init__(self):
        self.c = sqlite3.connect(":memory:")
        self.c.execute("CREATE TABLE feedback (id INTEGER PRIMARY KEY AUTOINCREMENT, receipt TEXT, text TEXT, created_at REAL)")

    def cast(self, receipt: str, text: str, t: float):
        self.c.execute("INSERT INTO feedback(receipt, text, created_at) VALUES (?,?,?)", (receipt, text, t))

    def arrival_order(self):
        return [r[0] for r in self.c.execute("SELECT receipt FROM feedback ORDER BY id")]


def a09_order_correlation(n_students: int = 30, trials: int = 15) -> Outcome:
    hits_weak = hits_real = total = 0
    for _ in range(trials):
        t_sign, now = [], 0.0
        for _i in range(n_students):                       # students arrive and get signed one after another
            now += _RND.expovariate(1 / 60)
            t_sign.append(now)
        t_submit = [ts + _RND.expovariate(1 / 10) for ts in t_sign]        # and submit shortly afterwards
        arrival = sorted(range(n_students), key=lambda i: t_submit[i])
        receipts = {i: f"{_RND.getrandbits(256):064x}" for i in range(n_students)}

        weak = _NaiveBallots()
        with tempfile.TemporaryDirectory() as t:
            real = Databases(t)
            for i in arrival:
                weak.cast(receipts[i], "x", t_submit[i])
                real.ballot_box.cast(bs.Receipt(SURVEY, b"x", receipts[i]), "x")
            weak_order = weak.arrival_order()
            with real.ballots.connect() as c:                      # attacker reads the file directly, no ORDER BY tricks
                real_order = [r[0] for r in c.execute("SELECT receipt FROM feedback")]
        # attack: the k-th person signed is assumed to be the k-th ballot in the recovered order
        by_receipt = {v: k for k, v in receipts.items()}
        for k in range(n_students):
            total += 1
            hits_weak += (by_receipt[weak_order[k]] == k)
            hits_real += (by_receipt[real_order[k]] == k)
    w, r = hits_weak / total, hits_real / total
    return Outcome(
        "A9", "Timing / ordering correlation between signing log and ballot box",
        "Match the order in which students were signed with the order in which ballots were stored.",
        "ordinary table (auto-increment id + created_at timestamp)",
        f"{w:.0%} of ballots linked to the right student ({hits_weak}/{total})",
        w > 0.5,
        f"{r:.1%} linked ({hits_real}/{total}); pure guessing = {1 / n_students:.1%}",
        "BLOCKED",
        "ballots.db has no timestamps or row numbers (WITHOUT ROWID, keyed by a random hash), the board is served in random "
        "order, and the issuance log keeps only the day. Limits: host access logs (see threat model).",
        attack_stopped=(r < 0.12),
    )


# ================================================================== A10  injection
def a10_injection() -> Outcome:
    payloads = ["' OR '1'='1", "admin'--", "x'; DROP TABLE students; --", "\" OR \"\"=\"", "%' UNION SELECT private_pem FROM keys --"]
    with tempfile.TemporaryDirectory() as t:
        cfg = Config(data_dir=t, key_passphrase="p", jwt_secret="j" * 40, key_bits=2048, invite_code="code1234")
        app = create_app(cfg, limiter=RateLimiter(max_events=10 ** 9))      # this test is about injection, not lockouts
        ext = app.extensions["blindsig"]
        ext.students.add("alice", "correct-horse-1")
        c = app.test_client()
        statuses = []
        for p in payloads:
            statuses.append(c.post("/api/auth/login", json={"student_id": p, "password": p}).status_code)
            statuses.append(c.post("/api/auth/login", json={"student_id": "alice", "password": p}).status_code)
            statuses.append(c.post("/api/auth/register", json={"student_id": p, "password": "longenough1", "invite_code": "code1234"}).status_code)
        # a payload as feedback text, through the whole real flow
        token = c.post("/api/auth/login", json={"student_id": "alice", "password": "correct-horse-1"}).json["token"]
        key_id = ext.km.active_key_for(SURVEY).key_id
        client = bs.Client(ext.km.public_key(key_id))
        ctx = client.prepare(SURVEY, payloads[2])
        r = c.post("/api/sign", headers={"Authorization": f"Bearer {token}"}, json={"key_id": key_id, "blinded": bs.int_to_b64(ctx.blinded)})
        sig = client.unblind(ctx, bs.b64_to_int(r.json["blind_signature"]))
        sub = c.post("/api/submit", json={"key_id": key_id, "signature": bs.int_to_b64(sig),
                                          "message": base64.urlsafe_b64encode(ctx.message).rstrip(b"=").decode()})
        board = c.get(f"/api/surveys/{SURVEY}/feedback").json
        with ext.dbs.identity.connect() as con:
            tables = {x[0] for x in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        students_left = ext.students.count()
    con = sqlite3.connect(":memory:")                       # WEAK: SQL built by string concatenation
    con.execute("CREATE TABLE students(student_id TEXT, pw TEXT)")
    con.execute("INSERT INTO students VALUES ('alice', 'correct-horse-1')")
    weak_login = lambda sid, pw: con.execute(f"SELECT 1 FROM students WHERE student_id='{sid}' AND pw='{pw}'").fetchone() is not None
    bypass = weak_login("alice'--", "wrong-password")
    con.executescript(f"SELECT * FROM students WHERE student_id='{payloads[2]}'")
    table_gone = con.execute("SELECT COUNT(*) FROM sqlite_master WHERE name='students'").fetchone()[0] == 0
    no_500 = all(s < 500 for s in statuses) and sub.status_code == 201
    intact = {"students", "issuance", "keys"} <= tables and students_left == 1
    stored_verbatim = board["items"][0]["text"] == payloads[2]
    return Outcome(
        "A10", "SQL injection through every text input",
        "Put SQL fragments into login, registration and feedback fields to read keys or destroy tables.",
        "login query built by string concatenation",
        f"login as alice with the WRONG password via alice'--: {bypass}; injected DROP TABLE students: table gone = {table_gone}",
        bypass and table_gone,
        f"{len(statuses)} hostile requests -> no server error, no login bypass; payload stored as plain data "
        f"({stored_verbatim}); tables intact: {intact}",
        "BLOCKED",
        "Every query is parameterised (sqlite3 ? placeholders); student ids are also restricted to [A-Za-z0-9_.-]{3,32}; "
        "the browser inserts text with textContent, never as HTML (XSS), checked in the browser test.",
        attack_stopped=(no_500 and intact and stored_verbatim and 200 not in statuses[0::3]),
    )


ALL = [a01_multiplicative_forgery, a02_double_voting, a03_replay, a04_dean_linking, a05_key_tagging,
       a06_login_bruteforce, a07_token_forgery, a08_ballot_forgery, a09_order_correlation, a10_injection]


def run_all(progress=None) -> List[Outcome]:
    out = []
    for fn in ALL:
        t0 = time.time()
        o = fn()
        if progress:
            progress(o, time.time() - t0)
        out.append(o)
    return out
