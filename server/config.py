"""Configuration. Secrets come from environment variables, never from source."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class Config:
    data_dir: Optional[str] = None      # set -> SQLite databases + keys in the DB; None -> in-memory (tests)
    key_dir: str = "keys"               # only used when data_dir is None (file-based key store)
    key_passphrase: str = ""            # encrypts the RSA private keys at rest
    jwt_secret: str = ""                # signs student login tokens
    admin_token: str = ""               # protects /api/admin/*; empty = admin disabled
    surveys: dict = field(default_factory=lambda: {
        "campus-feedback-fall-2026": {
            "title": "Campus Feedback - Fall 2026",
            "description": "Anonymous feedback on facilities, teaching and services.",
        }
    })
    key_bits: int = 3072
    key_valid_days: int = 30
    jwt_ttl_seconds: int = 1800
    max_feedback_chars: int = 2000
    public_results: bool = True         # public bulletin board so students can verify inclusion
    invite_code: str = ""               # non-empty -> classmates can self-register with this code
    demo_students: bool = False         # seed student1..student5 (development only)
    demo_password: str = "demo123"
    static_dir: str = str(Path(__file__).resolve().parent.parent / "static")   # absolute: works from any cwd

    @property
    def registration_open(self) -> bool:
        return bool(self.invite_code)

    @classmethod
    def from_env(cls) -> "Config":
        dev = os.environ.get("BLINDSIG_DEV") == "1"
        cfg = cls(
            data_dir=os.environ.get("BLINDSIG_DATA_DIR", "data"),
            invite_code=os.environ.get("BLINDSIG_INVITE_CODE", ""),
            key_passphrase=os.environ.get("BLINDSIG_KEY_PASSPHRASE", ""),
            jwt_secret=os.environ.get("BLINDSIG_JWT_SECRET", ""),
            admin_token=os.environ.get("BLINDSIG_ADMIN_TOKEN", ""),
            key_bits=int(os.environ.get("BLINDSIG_KEY_BITS", "3072")),
            public_results=os.environ.get("BLINDSIG_PUBLIC_RESULTS", "1") == "1",
            demo_students=os.environ.get("BLINDSIG_DEMO", "0") == "1",
            demo_password=os.environ.get("BLINDSIG_DEMO_PASSWORD", "demo123"),
        )
        if dev:   # convenience defaults, never for deployment
            cfg.key_passphrase = cfg.key_passphrase or "dev-only-passphrase"
            cfg.jwt_secret = cfg.jwt_secret or secrets.token_hex(32)
            cfg.admin_token = cfg.admin_token or "dev-admin"
            cfg.demo_students = True
        missing = [n for n, v in (("BLINDSIG_KEY_PASSPHRASE", cfg.key_passphrase),
                                  ("BLINDSIG_JWT_SECRET", cfg.jwt_secret)) if not v]
        if missing:
            raise RuntimeError("missing required environment variables: " + ", ".join(missing))
        return cfg
