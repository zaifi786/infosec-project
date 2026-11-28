"""
blindsig.py - Chaumian blind RSA signatures (Full-Domain-Hash variant)
=======================================================================
CS-3002 Information Security project, Topic 10: Blind Digital Signatures.

Cryptographic core only (no web code). The Flask/FastAPI layer will just call
these classes.

What comes from the library (`cryptography`, which wraps OpenSSL):
    * RSA key generation
    * password-protected PKCS#8 key storage
What this module implements:
    * the blind-signature *protocol* (blind / sign / unblind / verify),
      which is plain modular arithmetic on top of RSA, plus the surrounding
      key lifecycle and anti-abuse logic.

Protocol (m = FDH(message), key = (n, e, d)):
    student  : r  <- random, gcd(r, n) = 1
               m' = m * r^e mod n                    -> sent to the dean
    dean     : s' = (m')^d mod n                     -> sent back
    student  : s  = s' * r^-1 mod n  ( = m^d mod n )
               check s^e mod n == m                  -> submit (message, s)
    server   : check s^e mod n == FDH(message), token not already spent

Roles / classes:
    KeyManager   dean's key lifecycle: generate, encrypt-at-rest, rotate, revoke
    Signer       dean's signing service (one signature per student per key)
    Client       student side: blind / unblind
    Verifier     anonymous submission endpoint: verify + replay protection
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import secrets
import threading
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Callable, Dict, Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

MIN_KEY_BITS = 2048
DEFAULT_KEY_BITS = 3072
PUBLIC_EXPONENT = 65537
MIN_NONCE_BYTES = 16

_FDH_DOMAIN = b"blindsig-fdh-sha256-v1"
_MSG_MAGIC = b"BSMSG1"


# ----------------------------------------------------------------------------
# Errors (the API layer can map each of these to an HTTP status code)
# ----------------------------------------------------------------------------
class BlindSigError(Exception):
    """Base class for all errors raised by this module."""


class InvalidRequest(BlindSigError):
    """Malformed or out-of-range input (HTTP 400)."""


class KeyUnavailable(BlindSigError):
    """Key unknown, revoked or expired (HTTP 403/410)."""


class AlreadyIssued(BlindSigError):
    """This student already received a signature for this key (HTTP 409)."""


class InvalidSignature(BlindSigError):
    """Signature does not verify (HTTP 400/401)."""


class TokenSpent(BlindSigError):
    """This signed message was already submitted (replay) (HTTP 409)."""


class InvalidMessage(BlindSigError):
    """Message is not in the canonical encoding (HTTP 400)."""


# ----------------------------------------------------------------------------
# Small helpers
# ----------------------------------------------------------------------------
def int_to_b64(x: int) -> str:
    """Big integer -> URL-safe base64 string (for JSON / REST)."""
    length = max(1, (x.bit_length() + 7) // 8)
    return base64.urlsafe_b64encode(x.to_bytes(length, "big")).rstrip(b"=").decode()


def b64_to_int(s: str) -> int:
    try:
        pad = "=" * (-len(s) % 4)
        return int.from_bytes(base64.urlsafe_b64decode(s + pad), "big")
    except Exception as exc:
        raise InvalidRequest("not valid base64") from exc


def _fdh(message: bytes, n: int) -> int:
    """
    Full-Domain Hash: SHA-256 in counter mode, expanded to just under the size
    of n so that the result is always < n.  Hashing before signing is what makes
    blind RSA safe against the multiplicative-forgery attack on 'textbook' RSA.
    """
    out_len = (n.bit_length() - 1) // 8
    stream = bytearray()
    counter = 0
    while len(stream) < out_len:
        stream += hashlib.sha256(
            _FDH_DOMAIN + counter.to_bytes(4, "big") + message
        ).digest()
        counter += 1
    return int.from_bytes(stream[:out_len], "big")


def _random_unit(n: int) -> int:
    """Uniform random r in [2, n-2] with gcd(r, n) = 1 (CSPRNG)."""
    while True:
        r = 2 + secrets.randbelow(n - 3)
        if math.gcd(r, n) == 1:
            return r


# ----------------------------------------------------------------------------
# Canonical message format:  survey_id || nonce || payload   (length-prefixed)
# ----------------------------------------------------------------------------
def _lp(b: bytes) -> bytes:
    return len(b).to_bytes(4, "big") + b


def new_nonce() -> bytes:
    return secrets.token_bytes(MIN_NONCE_BYTES)


def encode_message(survey_id: str, nonce: bytes, payload: bytes) -> bytes:
    if len(nonce) < MIN_NONCE_BYTES:
        raise InvalidMessage("nonce too short")
    return _MSG_MAGIC + _lp(survey_id.encode()) + _lp(nonce) + _lp(payload)


def decode_message(message: bytes) -> Tuple[str, bytes, bytes]:
    try:
        if not message.startswith(_MSG_MAGIC):
            raise ValueError("bad magic")
        pos, fields = len(_MSG_MAGIC), []
        for _ in range(3):
            ln = int.from_bytes(message[pos:pos + 4], "big")
            pos += 4
            field = message[pos:pos + ln]
            if len(field) != ln:
                raise ValueError("truncated")
            fields.append(field)
            pos += ln
        if pos != len(message):
            raise ValueError("trailing bytes")
        survey_id, nonce, payload = fields
        if len(nonce) < MIN_NONCE_BYTES:
            raise ValueError("nonce too short")
        return survey_id.decode(), nonce, payload
    except (ValueError, UnicodeDecodeError) as exc:
        raise InvalidMessage(str(exc)) from exc


def token_id(survey_id: str, nonce: bytes) -> str:
    return hashlib.sha256(_lp(survey_id.encode()) + nonce).hexdigest()


# ----------------------------------------------------------------------------
# Public key
# ----------------------------------------------------------------------------
@dataclass(frozen=True)
class PublicKey:
    n: int
    e: int

    @property
    def bits(self) -> int:
        return self.n.bit_length()

    @property
    def key_id(self) -> str:
        der = rsa.RSAPublicNumbers(self.e, self.n).public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return hashlib.sha256(der).hexdigest()[:16]

    def validate(self) -> None:
        """Client-side sanity check of a key received from the server."""
        if self.bits < MIN_KEY_BITS:
            raise InvalidRequest(f"modulus too small ({self.bits} bits)")
        if self.e < PUBLIC_EXPONENT or self.e % 2 == 0:
            raise InvalidRequest("unsafe public exponent")
        if self.n % 2 == 0:
            raise InvalidRequest("modulus is even")

    def to_dict(self) -> dict:
        return {"key_id": self.key_id, "n": int_to_b64(self.n),
                "e": self.e, "bits": self.bits}

    @classmethod
    def from_dict(cls, d: dict) -> "PublicKey":
        pk = cls(n=b64_to_int(d["n"]), e=int(d["e"]))
        if "key_id" in d and d["key_id"] != pk.key_id:
            raise InvalidRequest("key_id does not match key material")
        return pk


# ----------------------------------------------------------------------------
# Key lifecycle: generation, storage, rotation, revocation
# ----------------------------------------------------------------------------
@dataclass
class KeyRecord:
    key_id: str
    survey_id: str
    bits: int
    created_at: float
    expires_at: float
    n: str = ""                      # public modulus (base64url) - public data
    e: int = PUBLIC_EXPONENT
    revoked: bool = False
    revoked_at: Optional[float] = None


class FileKeyStore:
    """
    Default key store: <dir>/<key_id>.pem (passphrase-encrypted PKCS#8) + registry.json.
    The server uses a database-backed store with the same three methods instead.
    """

    def __init__(self, directory: str | os.PathLike):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        self._reg = self.dir / "registry.json"

    def load_records(self) -> Dict[str, "KeyRecord"]:
        if not self._reg.exists():
            return {}
        return {k: KeyRecord(**v) for k, v in json.loads(self._reg.read_text()).items()}

    def save_record(self, rec: "KeyRecord", private_pem: Optional[bytes] = None) -> None:
        """Insert (with the encrypted private key) or update (private_pem=None) a record."""
        if private_pem is not None:
            fd = os.open(self.dir / f"{rec.key_id}.pem", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(private_pem)
        records = self.load_records()
        records[rec.key_id] = rec
        tmp = self._reg.with_suffix(".tmp")
        tmp.write_text(json.dumps({k: asdict(v) for k, v in records.items()}, indent=2))
        os.replace(tmp, self._reg)

    def load_private_pem(self, key_id: str) -> bytes:
        return (self.dir / f"{key_id}.pem").read_bytes()


class KeyManager:
    """
    Keeps one RSA key per survey ("epoch"). Private keys are stored PKCS#8-encrypted with a
    passphrase (taken from an env var / secrets manager in production - never from source code)
    in a key store: a directory by default, or the SQLite store used by the server.
    A registry tracks validity so a leaked or finished key can be revoked.
    """

    def __init__(self, store, passphrase: str):
        if not passphrase:
            raise ValueError("a passphrase is required")
        if isinstance(store, (str, os.PathLike)):
            store = FileKeyStore(store)
        self._store = store
        self._pass = passphrase.encode()
        self._lock = threading.RLock()
        self._records: Dict[str, KeyRecord] = store.load_records()

    # -- lifecycle -----------------------------------------------------------
    def generate(self, survey_id: str, bits: int = DEFAULT_KEY_BITS,
                 valid_for_days: float = 30, now: Optional[float] = None) -> KeyRecord:
        if bits < MIN_KEY_BITS:
            raise ValueError(f"key size must be >= {MIN_KEY_BITS} bits")
        now = time.time() if now is None else now
        priv = rsa.generate_private_key(public_exponent=PUBLIC_EXPONENT, key_size=bits)
        nums = priv.private_numbers().public_numbers
        key_id = PublicKey(nums.n, nums.e).key_id
        pem = priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(self._pass),
        )
        rec = KeyRecord(key_id, survey_id, bits, now, now + valid_for_days * 86400,
                        n=int_to_b64(nums.n), e=nums.e)
        with self._lock:
            self._store.save_record(rec, pem)
            self._records[key_id] = rec
        return rec

    def revoke(self, key_id: str, now: Optional[float] = None) -> None:
        with self._lock:
            rec = self.get_record(key_id)
            rec.revoked, rec.revoked_at = True, (time.time() if now is None else now)
            self._store.save_record(rec)

    def rotate(self, survey_id: str, bits: int = DEFAULT_KEY_BITS,
               valid_for_days: float = 30) -> KeyRecord:
        """Revoke every active key of this survey and issue a fresh one."""
        with self._lock:
            for rec in list(self._records.values()):
                if rec.survey_id == survey_id and not rec.revoked:
                    self.revoke(rec.key_id)
            return self.generate(survey_id, bits, valid_for_days)

    # -- queries -------------------------------------------------------------
    def get_record(self, key_id: str) -> KeyRecord:
        try:
            return self._records[key_id]
        except KeyError:
            raise KeyUnavailable("unknown key") from None

    def records(self) -> list:
        with self._lock:
            return list(self._records.values())

    def is_valid(self, key_id: str, now: Optional[float] = None) -> bool:
        rec = self._records.get(key_id)
        now = time.time() if now is None else now
        return bool(rec and not rec.revoked and rec.created_at <= now < rec.expires_at)

    def active_key_for(self, survey_id: str, now: Optional[float] = None) -> KeyRecord:
        for rec in self._records.values():
            if rec.survey_id == survey_id and self.is_valid(rec.key_id, now):
                return rec
        raise KeyUnavailable("no active key for this survey")

    def load_private(self, key_id: str) -> Tuple[PublicKey, int]:
        """Decrypt the key from the store. Only the Signer should call this."""
        self.get_record(key_id)
        priv = serialization.load_pem_private_key(self._store.load_private_pem(key_id),
                                                  password=self._pass)
        nums = priv.private_numbers()
        return PublicKey(nums.public_numbers.n, nums.public_numbers.e), nums.d

    def public_key(self, key_id: str) -> PublicKey:
        """Public data only (read from the registry, never touches the private
        key) - so the verifier / public API needs no passphrase."""
        rec = self.get_record(key_id)
        return PublicKey(b64_to_int(rec.n), rec.e)

    def public_info(self, key_id: str) -> dict:
        rec = self.get_record(key_id)
        info = self.public_key(key_id).to_dict()
        info.update(survey_id=rec.survey_id, expires_at=rec.expires_at,
                    revoked=rec.revoked)
        return info


# ----------------------------------------------------------------------------
# Dean side: signing service
# ----------------------------------------------------------------------------
@dataclass
class _Issued:
    key_id: str
    blinded: int
    blind_sig: int
    ts: float


class IssuanceLog:
    """
    Remembers WHO got a signature (one per student per *scope*, normally the
    survey) together with the blinded value the dean saw. It deliberately cannot
    be linked to the final anonymous submission - that is the whole point.
    Scoping by survey (not by key) stops a student from voting twice by
    requesting a signature again after a key rotation.
    In the real app this is a DB table with UNIQUE(student_id, scope).
    """

    def __init__(self) -> None:
        self._rows: Dict[Tuple[str, str], _Issued] = {}
        self._lock = threading.Lock()

    def issue(self, student_id: str, scope: str, key_id: str, blinded: int,
              compute: Callable[[], int]) -> int:
        with self._lock:
            row = self._rows.get((student_id, scope))
            if row is not None:
                if row.key_id == key_id and row.blinded == blinded:
                    return row.blind_sig        # network retry: same request
                raise AlreadyIssued("this student already received a signature")
            sig = compute()
            self._rows[(student_id, scope)] = _Issued(key_id, blinded, sig, time.time())
            return sig

    def count(self, scope: str) -> int:
        with self._lock:
            return sum(1 for (_, sc) in self._rows if sc == scope)

    def entries(self):
        return list(self._rows.items())


class Signer:
    def __init__(self, keys: KeyManager, key_id: str,
                 log: Optional[IssuanceLog] = None, scope: Optional[str] = None):
        self._keys = keys
        self.key_id = key_id
        self.scope = scope or key_id
        self.public, self._d = keys.load_private(key_id)
        self.log = log or IssuanceLog()

    def _private_op(self, x: int) -> int:
        """
        x^d mod n with two cheap hardening steps:
          * base blinding (x * rho^e) so timing does not depend on attacker-chosen x
          * verify the result (y^e == x) to catch computation faults before output
        """
        n, e = self.public.n, self.public.e
        rho = _random_unit(n)
        y = pow(x * pow(rho, e, n) % n, self._d, n) * pow(rho, -1, n) % n
        if pow(y, e, n) != x:
            raise RuntimeError("signing fault detected - refusing to output")
        return y

    def sign_blinded(self, student_id: str, blinded: int,
                     now: Optional[float] = None) -> int:
        """Authenticated endpoint. `blinded` is all the dean ever sees."""
        if not self._keys.is_valid(self.key_id, now):
            raise KeyUnavailable("signing key is revoked or expired")
        n = self.public.n
        if not isinstance(blinded, int) or not (1 < blinded < n - 1):
            raise InvalidRequest("blinded value out of range")
        if math.gcd(blinded, n) != 1:
            raise InvalidRequest("blinded value not invertible")
        return self.log.issue(student_id, self.scope, self.key_id, blinded,
                              lambda: self._private_op(blinded))


# ----------------------------------------------------------------------------
# Student side: blind / unblind
# ----------------------------------------------------------------------------
@dataclass
class BlindingContext:
    """Everything the student keeps secret until the signature arrives."""
    message: bytes
    blinded: int          # the only value sent to the dean
    _r_inv: int           # secret blinding inverse - never leaves the client
    public: PublicKey
    r: int                # kept for the demo/visualisation in the UI


class Client:
    def __init__(self, public: PublicKey):
        public.validate()
        self.public = public

    def prepare(self, survey_id: str, feedback: str) -> BlindingContext:
        """Build the canonical message (with a fresh nonce) and blind it."""
        msg = encode_message(survey_id, new_nonce(), feedback.encode())
        return self.blind(msg)

    def blind(self, message: bytes) -> BlindingContext:
        n, e = self.public.n, self.public.e
        m = _fdh(message, n)
        r = _random_unit(n)
        blinded = m * pow(r, e, n) % n
        return BlindingContext(message, blinded, pow(r, -1, n), self.public, r)

    def unblind(self, ctx: BlindingContext, blind_sig: int) -> int:
        """Remove the blinding factor, then CHECK the result before using it."""
        n = self.public.n
        sig = blind_sig * ctx._r_inv % n
        if not verify_signature(self.public, ctx.message, sig):
            raise InvalidSignature("signer returned an invalid signature")
        return sig


# ----------------------------------------------------------------------------
# Verification (anonymous submission endpoint)
# ----------------------------------------------------------------------------
def verify_signature(public: PublicKey, message: bytes, signature: int) -> bool:
    if not isinstance(signature, int) or not (0 < signature < public.n):
        return False
    return pow(signature, public.e, public.n) == _fdh(message, public.n)


class SpentTokenStore:
    """Replay protection. In the real app: UNIQUE constraint on token_id."""

    def __init__(self) -> None:
        self._seen: set[str] = set()
        self._lock = threading.Lock()

    def try_consume(self, tid: str) -> bool:
        with self._lock:
            if tid in self._seen:
                return False
            self._seen.add(tid)
            return True


@dataclass(frozen=True)
class Receipt:
    survey_id: str
    payload: bytes
    token_id: str


class Verifier:
    def __init__(self, keys: KeyManager, spent: Optional[SpentTokenStore] = None):
        self._keys = keys
        self.spent = spent or SpentTokenStore()

    def check(self, key_id: str, message: bytes, signature: int,
              now: Optional[float] = None) -> Receipt:
        """
        Validate everything WITHOUT consuming the token. The caller then records the
        ballot and the spent token atomically (see server BallotBox.cast).
        """
        if not self._keys.is_valid(key_id, now):
            raise KeyUnavailable("key is revoked or expired")
        survey_id, nonce, payload = decode_message(message)
        if survey_id != self._keys.get_record(key_id).survey_id:
            raise InvalidMessage("message belongs to a different survey")
        if not verify_signature(self._keys.public_key(key_id), message, signature):
            raise InvalidSignature("signature does not verify")
        return Receipt(survey_id, payload, token_id(survey_id, nonce))

    def accept(self, key_id: str, message: bytes, signature: int,
               now: Optional[float] = None) -> Receipt:
        """check() + burn the token. Order matters: a failed attempt never uses up a token."""
        receipt = self.check(key_id, message, signature, now)
        if not self.spent.try_consume(receipt.token_id):
            raise TokenSpent("this signed message was already submitted")
        return receipt
