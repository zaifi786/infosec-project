"""
Flask API for the blind-signature feedback system.

  GET  /api/health
  GET  /api/surveys                       public   surveys + current public key
  GET  /api/surveys/<id>/public-key       public   active key of a survey
  GET  /api/keys/<key_id>                 public   any key (to check old ones)
  GET  /api/config                        public   {registration_open}
  POST /api/auth/register                 public   invite-code self-registration (if enabled)
  POST /api/auth/login                    public   student id + password -> JWT
  POST /api/sign                          STUDENT  blinded value -> blind signature
  POST /api/submit                        ANONYMOUS message + signature -> receipt
  GET  /api/surveys/<id>/feedback         public   bulletin board (config flag)
  POST /api/admin/surveys/<id>/rotate     ADMIN
  POST /api/admin/keys/<key_id>/revoke    ADMIN
  GET  /api/admin/surveys/<id>/stats      ADMIN

Anonymity rules enforced here:
  * /submit never reads Authorization, cookies or the client IP, and writes no log line
  * feedback is stored without timestamps and served in random order
  * /sign (identified) and /submit (anonymous) share no identifier
"""
from __future__ import annotations

import base64
import functools
import hmac
import logging
import re
import threading
import time
from types import SimpleNamespace
from typing import Optional

import jwt
from flask import Flask, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException

import blindsig as bs
from .config import Config
from .db import Databases
from .stores import BallotBox, RateLimiter, StudentStore

JWT_AUDIENCE = "blindsig-sign"
MAX_JSON_BYTES = 16 * 1024

_STATUS = (
    (bs.InvalidRequest, 400, "invalid_request"),
    (bs.InvalidMessage, 400, "invalid_message"),
    (bs.InvalidSignature, 400, "invalid_signature"),
    (bs.KeyUnavailable, 403, "key_unavailable"),
    (bs.AlreadyIssued, 409, "already_issued"),
    (bs.TokenSpent, 409, "token_spent"),
)


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, headers: Optional[dict] = None):
        super().__init__(message)
        self.status, self.code, self.message, self.headers = status, code, message, headers or {}


def create_app(config: Config, *, students=None, ballots=None,
               issuance: Optional[bs.IssuanceLog] = None,
               limiter: Optional[RateLimiter] = None) -> Flask:
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = MAX_JSON_BYTES
    logging.getLogger("werkzeug").setLevel(logging.ERROR)   # no per-request access log

    # Storage: SQLite (two separate files) when data_dir is set, otherwise in-memory (tests).
    dbs = Databases(config.data_dir) if config.data_dir else None
    key_store = dbs.key_store if dbs else config.key_dir
    students = students or (dbs.students if dbs else StudentStore())
    ballots = ballots or (dbs.ballot_box if dbs else BallotBox())
    issuance = issuance or (dbs.issuance if dbs else bs.IssuanceLog())

    km = bs.KeyManager(key_store, config.key_passphrase)
    verifier = bs.Verifier(km)
    limiter = limiter or RateLimiter()

    if config.demo_students:
        for i in range(1, 6):
            if not students.exists(f"student{i}"):
                students.add(f"student{i}", config.demo_password)

    for sid in config.surveys:                       # every survey needs an active key
        try:
            km.active_key_for(sid)
        except bs.KeyUnavailable:
            km.generate(sid, config.key_bits, config.key_valid_days)

    signers: dict = {}
    signers_lock = threading.Lock()

    def get_signer(key_id: str) -> bs.Signer:
        rec = km.get_record(key_id)                  # KeyUnavailable if unknown
        with signers_lock:
            if key_id not in signers:
                signers[key_id] = bs.Signer(km, key_id, issuance, scope=rec.survey_id)
            return signers[key_id]

    app.extensions["blindsig"] = SimpleNamespace(
        km=km, students=students, ballots=ballots, issuance=issuance,
        limiter=limiter, config=config, dbs=dbs)

    # ---------------------------------------------------------------- helpers
    def json_body() -> dict:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            raise ApiError(400, "invalid_request", "expected a JSON object body")
        return data

    def str_field(data: dict, name: str, max_len: int) -> str:
        v = data.get(name)
        if not isinstance(v, str) or not v or len(v) > max_len:
            raise ApiError(400, "invalid_request", f"'{name}' missing or invalid")
        return v

    def b64_to_bytes(s: str) -> bytes:
        try:
            return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
        except Exception:
            raise ApiError(400, "invalid_request", "not valid base64") from None

    def require_student(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            auth = request.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                raise ApiError(401, "unauthorized", "login required")
            try:
                claims = jwt.decode(auth[7:], config.jwt_secret, algorithms=["HS256"],
                                    audience=JWT_AUDIENCE, options={"require": ["exp", "sub"]})
            except jwt.PyJWTError:
                raise ApiError(401, "unauthorized", "invalid or expired token") from None
            return fn(claims["sub"], *args, **kwargs)
        return wrapper

    def require_admin(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            given = request.headers.get("X-Admin-Token", "")
            if not config.admin_token or not hmac.compare_digest(given, config.admin_token):
                raise ApiError(403, "forbidden", "admin token required")
            return fn(*args, **kwargs)
        return wrapper

    def known_survey(survey_id: str) -> None:
        if survey_id not in config.surveys:
            raise ApiError(404, "not_found", "unknown survey")

    # ------------------------------------------------------------ public API
    @app.get("/api/health")
    def health():
        return jsonify(status="ok")

    @app.get("/api/surveys")
    def list_surveys():
        out = []
        for sid, meta in config.surveys.items():
            try:
                key = km.public_info(km.active_key_for(sid).key_id)
            except bs.KeyUnavailable:
                key = None
            out.append({"survey_id": sid, **meta, "key": key})
        return jsonify(surveys=out)

    @app.get("/api/surveys/<survey_id>/public-key")
    def survey_key(survey_id):
        known_survey(survey_id)
        return jsonify(km.public_info(km.active_key_for(survey_id).key_id))

    @app.get("/api/keys/<key_id>")
    def key_info(key_id):
        return jsonify(km.public_info(key_id))

    @app.get("/api/config")
    def public_config():
        return jsonify(registration_open=config.registration_open, demo_accounts=config.demo_students)

    @app.post("/api/auth/register")
    def register():
        """Self-service accounts, only when an invite code is configured (class demo / pilot).
        In a real deployment eligibility would come from the university's own login (SSO)."""
        if not config.registration_open:
            raise ApiError(404, "not_found", "registration is disabled")
        data = json_body()
        student_id = str_field(data, "student_id", 32)
        password = str_field(data, "password", 128)
        invite = str_field(data, "invite_code", 128)
        ip_key = f"reg:{request.remote_addr}"
        wait = limiter.retry_after(ip_key)
        if wait:
            raise ApiError(429, "too_many_attempts", "too many failed attempts, try later",
                           {"Retry-After": str(wait)})
        if not hmac.compare_digest(invite.encode(), config.invite_code.encode()):
            limiter.hit(ip_key)
            raise ApiError(403, "invalid_invite", "wrong invite code")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", student_id):
            raise ApiError(400, "invalid_request",
                           "student ID must be 3-32 characters: letters, digits, '.', '_' or '-'")
        if len(password) < 8:
            raise ApiError(400, "weak_password", "password must be at least 8 characters")
        try:
            students.add(student_id, password)
        except ValueError:
            raise ApiError(409, "student_exists", "that student ID is already registered") from None
        return jsonify(student_id=student_id), 201

    @app.post("/api/auth/login")
    def login():
        data = json_body()
        student_id = str_field(data, "student_id", 64)
        password = str_field(data, "password", 256)
        keys = (f"id:{student_id}", f"ip:{request.remote_addr}")
        wait = max(limiter.retry_after(k) for k in keys)
        if wait:
            raise ApiError(429, "too_many_attempts", "too many failed logins, try later",
                           {"Retry-After": str(wait)})
        if not students.verify(student_id, password):
            for k in keys:
                limiter.hit(k)
            raise ApiError(401, "invalid_credentials", "wrong student id or password")
        limiter.reset(f"id:{student_id}")
        now = int(time.time())
        token = jwt.encode({"sub": student_id, "aud": JWT_AUDIENCE, "iat": now,
                            "exp": now + config.jwt_ttl_seconds},
                           config.jwt_secret, algorithm="HS256")
        return jsonify(token=token, expires_in=config.jwt_ttl_seconds)

    # ----------------------------------------- identified: get a signature
    @app.post("/api/sign")
    @require_student
    def sign(student_id):
        data = json_body()
        key_id = str_field(data, "key_id", 64)
        blinded = bs.b64_to_int(str_field(data, "blinded", 1400))
        sig = get_signer(key_id).sign_blinded(student_id, blinded)
        return jsonify(key_id=key_id, blind_signature=bs.int_to_b64(sig))

    # ------------------------------------------ anonymous: submit feedback
    @app.post("/api/submit")
    def submit():
        # NOTE: no Authorization header, cookie, IP or timestamp is read or stored here.
        data = json_body()
        key_id = str_field(data, "key_id", 64)
        message = b64_to_bytes(str_field(data, "message", 12000))
        signature = bs.b64_to_int(str_field(data, "signature", 1400))

        # validate content BEFORE the token is consumed, so a bad request never burns it
        _, _, payload = bs.decode_message(message)
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError:
            raise bs.InvalidMessage("feedback is not valid UTF-8") from None
        if not text.strip() or len(text) > config.max_feedback_chars:
            raise bs.InvalidMessage(f"feedback must be 1-{config.max_feedback_chars} characters")
        if any(ord(c) < 32 and c not in "\n\t" for c in text):
            raise bs.InvalidMessage("feedback contains control characters")

        receipt = verifier.check(key_id, message, signature)     # verifies, burns nothing
        ballots.cast(receipt, text)                              # token + ballot stored atomically
        return jsonify(receipt=receipt.token_id), 201

    @app.get("/api/surveys/<survey_id>/feedback")
    def bulletin_board(survey_id):
        known_survey(survey_id)
        if not config.public_results:
            require_admin(lambda: None)()
        items = ballots.list(survey_id)
        return jsonify(survey_id=survey_id, count=len(items), items=items)

    # ------------------------------------------------------------------ admin
    @app.post("/api/admin/surveys/<survey_id>/rotate")
    @require_admin
    def rotate(survey_id):
        known_survey(survey_id)
        old = [r.key_id for r in km.records() if r.survey_id == survey_id and not r.revoked]
        rec = km.rotate(survey_id, config.key_bits, config.key_valid_days)
        with signers_lock:
            for k in old:
                signers.pop(k, None)
        return jsonify(km.public_info(rec.key_id)), 201

    @app.post("/api/admin/keys/<key_id>/revoke")
    @require_admin
    def revoke(key_id):
        km.revoke(key_id)
        with signers_lock:
            signers.pop(key_id, None)
        return jsonify(key_id=key_id, revoked=True)

    @app.get("/api/admin/surveys/<survey_id>/stats")
    @require_admin
    def stats(survey_id):
        known_survey(survey_id)
        keys = [{"key_id": r.key_id, "bits": r.bits, "revoked": r.revoked,
                 "valid": km.is_valid(r.key_id), "expires_at": r.expires_at}
                for r in km.records() if r.survey_id == survey_id]
        return jsonify(survey_id=survey_id, signatures_issued=issuance.count(survey_id),
                       submissions_accepted=ballots.count(survey_id), keys=keys)

    # --------------------------------------------------------- static frontend
    @app.get("/")
    def index():
        return send_from_directory(config.static_dir, "index.html")

    @app.get("/<path:filename>")
    def static_files(filename):
        if filename.startswith("api/"):
            raise ApiError(404, "not_found", "no such endpoint")
        return send_from_directory(config.static_dir, filename)

    # ------------------------------------------------------- errors + headers
    @app.errorhandler(ApiError)
    def on_api_error(e: ApiError):
        return jsonify(error=e.code, message=e.message), e.status, e.headers

    @app.errorhandler(bs.BlindSigError)
    def on_core_error(e: bs.BlindSigError):
        for cls, status, code in _STATUS:
            if isinstance(e, cls):
                return jsonify(error=code, message=str(e)), status
        return jsonify(error="invalid_request", message=str(e)), 400

    @app.errorhandler(HTTPException)
    def on_http_error(e: HTTPException):
        return jsonify(error=(e.name or "error").lower().replace(" ", "_"),
                       message=e.description), e.code

    @app.errorhandler(Exception)
    def on_unexpected(e: Exception):
        app.logger.error("unhandled %s", type(e).__name__)   # class only: never request data
        return jsonify(error="internal_error", message="something went wrong"), 500

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    return app
