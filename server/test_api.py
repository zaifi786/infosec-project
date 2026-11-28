"""Run from the project root:  python -m unittest -v server.test_api"""
import base64
import tempfile
import time
import unittest

import jwt

import blindsig as bs
from server.app import JWT_AUDIENCE, create_app
from server.config import Config
from server.stores import RateLimiter

SURVEY = "campus-feedback-fall-2026"
ADMIN = {"X-Admin-Token": "admin-secret"}


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class ApiTestBase:
    """Mixin: concrete TestCases are generated for each storage backend at the bottom of the file."""
    public_results = True
    backend = "memory"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        storage = ({"data_dir": self.tmp.name} if self.backend == "sqlite" else {"key_dir": self.tmp.name})
        self.cfg = Config(key_passphrase="pass", jwt_secret="j" * 40,
                          admin_token="admin-secret", key_bits=2048, demo_students=True,
                          public_results=self.public_results, invite_code="class-invite", **storage)
        self.app = create_app(self.cfg, limiter=RateLimiter(max_events=3, window=60))
        self.c = self.app.test_client()
        self.ext = self.app.extensions["blindsig"]

    def tearDown(self):
        self.tmp.cleanup()

    # --- helpers that behave like the browser will
    def login(self, student="student1", password="demo123"):
        r = self.c.post("/api/auth/login", json={"student_id": student, "password": password})
        return r

    def auth(self, student="student1", password="demo123"):
        return {"Authorization": "Bearer " + self.login(student, password).json["token"]}

    def key(self):
        return bs.PublicKey.from_dict(self.c.get(f"/api/surveys/{SURVEY}/public-key").json)

    def get_signature(self, student, text, password="demo123"):
        pub = self.key()
        client = bs.Client(pub)
        ctx = client.prepare(SURVEY, text)
        r = self.c.post("/api/sign", headers=self.auth(student, password),
                        json={"key_id": pub.key_id, "blinded": bs.int_to_b64(ctx.blinded)})
        self.assertEqual(r.status_code, 200, r.json)
        sig = client.unblind(ctx, bs.b64_to_int(r.json["blind_signature"]))
        return pub, ctx, sig

    def submit(self, pub, ctx, sig, **override):
        body = {"key_id": pub.key_id, "message": b64(ctx.message), "signature": bs.int_to_b64(sig)}
        body.update(override)
        return self.c.post("/api/submit", json=body)   # NOTE: no Authorization header


class FullFlowTests(ApiTestBase):
    def test_public_endpoints(self):
        self.assertEqual(self.c.get("/api/health").json, {"status": "ok"})
        s = self.c.get("/api/surveys").json["surveys"][0]
        self.assertEqual(s["survey_id"], SURVEY)
        self.assertEqual(s["key"]["bits"], 2048)
        self.assertEqual(self.c.get(f"/api/keys/{s['key']['key_id']}").json["key_id"], s["key"]["key_id"])
        self.assertEqual(self.c.get("/api/surveys/nope/public-key").status_code, 404)

    def test_end_to_end(self):
        pub, ctx, sig = self.get_signature("student1", "More power sockets in the library.")
        r = self.submit(pub, ctx, sig)
        self.assertEqual(r.status_code, 201, r.json)
        _, nonce, _ = bs.decode_message(ctx.message)
        self.assertEqual(r.json["receipt"], bs.token_id(SURVEY, nonce))   # student can recompute it
        board = self.c.get(f"/api/surveys/{SURVEY}/feedback").json
        self.assertEqual(board["count"], 1)
        self.assertEqual(board["items"][0], {"receipt": r.json["receipt"],
                                             "text": "More power sockets in the library."})

    def test_many_students_all_accepted(self):
        for i in range(1, 6):
            pub, ctx, sig = self.get_signature(f"student{i}", f"feedback {i}")
            self.assertEqual(self.submit(pub, ctx, sig).status_code, 201)
        self.assertEqual(self.c.get(f"/api/surveys/{SURVEY}/feedback").json["count"], 5)


class AuthTests(ApiTestBase):
    def test_sign_requires_valid_token(self):
        pub = self.key()
        body = {"key_id": pub.key_id, "blinded": "AQID"}
        self.assertEqual(self.c.post("/api/sign", json=body).status_code, 401)
        self.assertEqual(self.c.post("/api/sign", json=body,
                                     headers={"Authorization": "Bearer garbage"}).status_code, 401)
        wrong_secret = jwt.encode({"sub": "student1", "aud": JWT_AUDIENCE, "exp": time.time() + 99},
                                  "x" * 40, algorithm="HS256")
        self.assertEqual(self.c.post("/api/sign", json=body,
                                     headers={"Authorization": f"Bearer {wrong_secret}"}).status_code, 401)
        expired = jwt.encode({"sub": "student1", "aud": JWT_AUDIENCE, "exp": time.time() - 10},
                             self.cfg.jwt_secret, algorithm="HS256")
        self.assertEqual(self.c.post("/api/sign", json=body,
                                     headers={"Authorization": f"Bearer {expired}"}).status_code, 401)
        wrong_aud = jwt.encode({"sub": "student1", "aud": "other", "exp": time.time() + 99},
                               self.cfg.jwt_secret, algorithm="HS256")
        self.assertEqual(self.c.post("/api/sign", json=body,
                                     headers={"Authorization": f"Bearer {wrong_aud}"}).status_code, 401)

    def test_alg_none_token_rejected(self):
        import json
        h = b64(json.dumps({"alg": "none", "typ": "JWT"}).encode())
        p = b64(json.dumps({"sub": "student1", "aud": JWT_AUDIENCE, "exp": time.time() + 99}).encode())
        r = self.c.post("/api/sign", json={"key_id": self.key().key_id, "blinded": "AQID"},
                        headers={"Authorization": f"Bearer {h}.{p}."})
        self.assertEqual(r.status_code, 401)

    def test_login_wrong_password_and_unknown_user_look_identical(self):
        a = self.login("student1", "wrong")
        b = self.login("nobody", "wrong")
        self.assertEqual((a.status_code, a.json), (b.status_code, b.json))
        self.assertEqual(a.status_code, 401)

    def test_login_is_rate_limited(self):
        for _ in range(3):
            self.assertEqual(self.login("student2", "bad").status_code, 401)
        r = self.login("student2", "bad")
        self.assertEqual(r.status_code, 429)
        self.assertIn("Retry-After", r.headers)
        self.assertEqual(self.login("student2", "demo123").status_code, 429)   # even the right one

    def test_bad_json_bodies(self):
        self.assertEqual(self.c.post("/api/auth/login", data="not json",
                                     content_type="application/json").status_code, 400)
        self.assertEqual(self.c.post("/api/auth/login", json=["x"]).status_code, 400)
        self.assertEqual(self.c.post("/api/auth/login", json={"student_id": 5, "password": "x"}).status_code, 400)

    def test_oversized_body_rejected(self):
        r = self.c.post("/api/submit", data=b"x" * 40000, content_type="application/json")
        self.assertEqual(r.status_code, 413)
        self.assertEqual(r.json["error"], "request_entity_too_large")


class SignEndpointTests(ApiTestBase):
    def test_second_signature_conflicts_but_retry_is_idempotent(self):
        pub = self.key()
        client = bs.Client(pub)
        ctx = client.prepare(SURVEY, "first")
        body = {"key_id": pub.key_id, "blinded": bs.int_to_b64(ctx.blinded)}
        h = self.auth("student3")
        r1 = self.c.post("/api/sign", json=body, headers=h)
        r2 = self.c.post("/api/sign", json=body, headers=h)               # lost-response retry
        self.assertEqual((r1.status_code, r2.status_code), (200, 200))
        self.assertEqual(r1.json, r2.json)
        ctx2 = client.prepare(SURVEY, "second ballot")
        r3 = self.c.post("/api/sign", headers=h,
                         json={"key_id": pub.key_id, "blinded": bs.int_to_b64(ctx2.blinded)})
        self.assertEqual((r3.status_code, r3.json["error"]), (409, "already_issued"))

    def test_invalid_inputs(self):
        h, kid = self.auth(), self.key().key_id
        for blinded in ("AA", "AQ", b64(b"\xff" * 400), "!!!"):
            r = self.c.post("/api/sign", json={"key_id": kid, "blinded": blinded}, headers=h)
            self.assertEqual(r.status_code, 400, blinded)
        r = self.c.post("/api/sign", json={"key_id": "deadbeef", "blinded": "AQID"}, headers=h)
        self.assertEqual((r.status_code, r.json["error"]), (403, "key_unavailable"))
        self.assertEqual(self.c.post("/api/sign", json={"blinded": "AQID"}, headers=h).status_code, 400)


class SubmitEndpointTests(ApiTestBase):
    def test_replay_conflicts(self):
        pub, ctx, sig = self.get_signature("student1", "hello")
        self.assertEqual(self.submit(pub, ctx, sig).status_code, 201)
        r = self.submit(pub, ctx, sig)
        self.assertEqual((r.status_code, r.json["error"]), (409, "token_spent"))
        self.assertEqual(self.c.get(f"/api/surveys/{SURVEY}/feedback").json["count"], 1)

    def test_tampered_or_forged_rejected(self):
        pub, ctx, sig = self.get_signature("student1", "original text")
        sid, nonce, _ = bs.decode_message(ctx.message)
        tampered = bs.encode_message(sid, nonce, b"edited text")
        r = self.submit(pub, ctx, sig, message=b64(tampered))
        self.assertEqual((r.status_code, r.json["error"]), (400, "invalid_signature"))
        r = self.submit(pub, ctx, 424242)
        self.assertEqual((r.status_code, r.json["error"]), (400, "invalid_signature"))
        self.assertEqual(self.submit(pub, ctx, sig).status_code, 201)      # token not burned by failures

    def test_malformed_requests(self):
        pub, ctx, sig = self.get_signature("student1", "ok")
        self.assertEqual(self.submit(pub, ctx, sig, message="!!!").status_code, 400)
        self.assertEqual(self.submit(pub, ctx, sig, message=b64(b"garbage")).status_code, 400)
        self.assertEqual(self.submit(pub, ctx, sig, signature="???").status_code, 400)
        self.assertEqual(self.submit(pub, ctx, sig, key_id="nope").status_code, 403)

    def test_content_validation_does_not_burn_token(self):
        # build a signature for an over-long message, then check the token is untouched
        pub = self.key()
        client = bs.Client(pub)
        ctx = client.prepare(SURVEY, "y" * 2001)
        r = self.c.post("/api/sign", headers=self.auth("student4"),
                        json={"key_id": pub.key_id, "blinded": bs.int_to_b64(ctx.blinded)})
        sig = client.unblind(ctx, bs.b64_to_int(r.json["blind_signature"]))
        r = self.submit(pub, ctx, sig)
        self.assertEqual((r.status_code, r.json["error"]), (400, "invalid_message"))
        self.assertEqual(self.ext.ballots.spent_count(), 0)

    def test_other_survey_rejected(self):
        pub = self.key()
        client = bs.Client(pub)
        ctx = client.prepare("some-other-survey", "x")
        r = self.c.post("/api/sign", headers=self.auth("student5"),
                        json={"key_id": pub.key_id, "blinded": bs.int_to_b64(ctx.blinded)})
        sig = client.unblind(ctx, bs.b64_to_int(r.json["blind_signature"]))
        self.assertEqual(self.submit(pub, ctx, sig).status_code, 400)


class AnonymityTests(ApiTestBase):
    def test_submit_ignores_identity_headers_and_stores_nothing_identifying(self):
        pub, ctx, sig = self.get_signature("student1", "who am I?")
        body = {"key_id": pub.key_id, "message": b64(ctx.message), "signature": bs.int_to_b64(sig)}
        r = self.c.post("/api/submit", json=body, headers=self.auth("student1"),
                        environ_overrides={"REMOTE_ADDR": "203.0.113.77"})
        self.assertEqual(r.status_code, 201)
        stored = self.ext.ballots.dump()
        for needle in ("student1", "203.0.113.77", "Bearer"):
            self.assertNotIn(needle, stored)
        item = self.c.get(f"/api/surveys/{SURVEY}/feedback").json["items"][0]
        self.assertEqual(set(item), {"receipt", "text"})                  # no timestamp, no id

    def test_dean_side_log_cannot_be_matched_to_submissions(self):
        done = []
        for i in range(1, 5):
            pub, ctx, sig = self.get_signature(f"student{i}", f"fb {i}")
            self.assertEqual(self.submit(pub, ctx, sig).status_code, 201)
            done.append((ctx.message, sig))
        n, e = pub.n, pub.e
        for _, row in self.ext.issuance.entries():
            for msg, sig in done:   # every pairing is explainable by some blinding factor
                r = row.blind_sig * pow(sig, -1, n) % n
                self.assertEqual(pow(r, e, n) * bs._fdh(msg, n) % n, row.blinded)

    def test_board_is_shuffled(self):
        for i in range(1, 6):
            pub, ctx, sig = self.get_signature(f"student{i}", f"fb {i:02d}")
            self.submit(pub, ctx, sig)
        orders = {tuple(x["text"] for x in self.c.get(f"/api/surveys/{SURVEY}/feedback").json["items"])
                  for _ in range(12)}
        self.assertGreater(len(orders), 1)


class AdminTests(ApiTestBase):
    def test_admin_requires_token(self):
        for method, url in (("get", f"/api/admin/surveys/{SURVEY}/stats"),
                            ("post", f"/api/admin/surveys/{SURVEY}/rotate"),
                            ("post", f"/api/admin/keys/{self.key().key_id}/revoke")):
            self.assertEqual(getattr(self.c, method)(url).status_code, 403)
            self.assertEqual(getattr(self.c, method)(url, headers={"X-Admin-Token": "wrong"}).status_code, 403)

    def test_stats(self):
        pub, ctx, sig = self.get_signature("student1", "one")
        self.submit(pub, ctx, sig)
        self.get_signature("student2", "issued but not submitted")
        s = self.c.get(f"/api/admin/surveys/{SURVEY}/stats", headers=ADMIN).json
        self.assertEqual((s["signatures_issued"], s["submissions_accepted"]), (2, 1))

    def test_revoke_blocks_signing_and_submitting(self):
        pub, ctx, sig = self.get_signature("student1", "before revoke")
        r = self.c.post(f"/api/admin/keys/{pub.key_id}/revoke", headers=ADMIN)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.submit(pub, ctx, sig).status_code, 403)
        r = self.c.post("/api/sign", headers=self.auth("student2"),
                        json={"key_id": pub.key_id, "blinded": "AQID"})
        self.assertEqual(r.status_code, 403)

    def test_rotate_new_key_and_no_double_voting(self):
        pub1, ctx1, sig1 = self.get_signature("student1", "vote under old key")
        self.assertEqual(self.submit(pub1, ctx1, sig1).status_code, 201)
        r = self.c.post(f"/api/admin/surveys/{SURVEY}/rotate", headers=ADMIN)
        self.assertEqual(r.status_code, 201)
        pub2 = self.key()
        self.assertNotEqual(pub1.key_id, pub2.key_id)
        client = bs.Client(pub2)
        ctx = client.prepare(SURVEY, "second vote attempt")
        r = self.c.post("/api/sign", headers=self.auth("student1"),
                        json={"key_id": pub2.key_id, "blinded": bs.int_to_b64(ctx.blinded)})
        self.assertEqual((r.status_code, r.json["error"]), (409, "already_issued"))
        # a student who has not voted yet can use the new key
        pub, c2, s2 = self.get_signature("student2", "vote under new key")
        self.assertEqual(pub.key_id, pub2.key_id)
        self.assertEqual(self.submit(pub, c2, s2).status_code, 201)
        # old-key signatures that were not yet submitted are dead
        self.assertEqual(self.c.get(f"/api/keys/{pub1.key_id}").json["revoked"], True)


class PrivateBoardTests(ApiTestBase):
    public_results = False

    def test_board_needs_admin_when_not_public(self):
        url = f"/api/surveys/{SURVEY}/feedback"
        self.assertEqual(self.c.get(url).status_code, 403)
        self.assertEqual(self.c.get(url, headers=ADMIN).status_code, 200)


class HeadersAndErrorsTests(ApiTestBase):
    def test_security_headers_and_no_store(self):
        r = self.c.get("/api/health")
        self.assertEqual(r.headers["Cache-Control"], "no-store")
        self.assertEqual(r.headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("default-src 'self'", r.headers["Content-Security-Policy"])
        self.assertEqual(r.headers["Referrer-Policy"], "no-referrer")

    def test_unknown_api_route_is_json_404(self):
        r = self.c.get("/api/nothing-here")
        self.assertEqual(r.status_code, 404)
        self.assertEqual(r.json["error"], "not_found")

    def test_unexpected_error_does_not_leak_details(self):
        @self.app.get("/api/boom")
        def boom():
            raise ValueError("secret internal detail")
        self.app.config["PROPAGATE_EXCEPTIONS"] = False
        r = self.c.get("/api/boom")
        self.assertEqual(r.status_code, 500)
        self.assertNotIn("secret internal detail", r.get_data(as_text=True))


class RegistrationTests(ApiTestBase):
    def reg(self, sid="newstudent", pw="longenough1", code="class-invite"):
        return self.c.post("/api/auth/register", json={"student_id": sid, "password": pw, "invite_code": code})

    def test_config_and_happy_path(self):
        self.assertEqual(self.c.get("/api/config").json, {"registration_open": True, "demo_accounts": True})
        self.assertEqual(self.reg().status_code, 201)
        self.assertEqual(self.login("newstudent", "longenough1").status_code, 200)
        pub, ctx, sig = self.get_signature("newstudent", "feedback from a self-registered student", "longenough1")
        self.assertEqual(self.submit(pub, ctx, sig).status_code, 201)

    def test_validation_and_conflicts(self):
        self.assertEqual(self.reg().status_code, 201)
        r = self.reg()
        self.assertEqual((r.status_code, r.json["error"]), (409, "student_exists"))
        self.assertEqual(self.reg("student1").status_code, 409)                       # demo account
        self.assertEqual(self.reg("a b").status_code, 400)
        self.assertEqual(self.reg("ab").status_code, 400)
        self.assertEqual(self.reg("../../etc").status_code, 400)
        r = self.reg("shortpw", "1234567")
        self.assertEqual((r.status_code, r.json["error"]), (400, "weak_password"))
        self.assertEqual(self.c.post("/api/auth/register", json={"student_id": "x" * 40, "password": "longenough1",
                                                                  "invite_code": "class-invite"}).status_code, 400)

    def test_wrong_invite_is_rejected_and_rate_limited(self):
        for _ in range(3):
            r = self.reg(code="guess")
            self.assertEqual((r.status_code, r.json["error"]), (403, "invalid_invite"))
        r = self.reg(code="class-invite")                                             # now even the right code waits
        self.assertEqual(r.status_code, 429)
        self.assertIn("Retry-After", r.headers)
        self.assertFalse(self.ext.students.exists("newstudent"))

    def test_disabled_without_invite_code(self):
        cfg = Config(**{**self.cfg.__dict__, "invite_code": "", "data_dir": None,
                        "key_dir": tempfile.mkdtemp()})
        c = create_app(cfg).test_client()
        self.assertEqual(c.get("/api/config").json, {"registration_open": False, "demo_accounts": True})
        r = c.post("/api/auth/register", json={"student_id": "newstudent", "password": "longenough1",
                                                "invite_code": ""})
        self.assertEqual(r.status_code, 404)


class PersistenceTests(ApiTestBase, unittest.TestCase):
    """SQLite only: everything must survive a server restart."""
    backend = "sqlite"

    def test_everything_survives_a_restart(self):
        pub, ctx, sig = self.get_signature("student1", "persist me")
        receipt = self.submit(pub, ctx, sig).json["receipt"]
        blinded_b64 = bs.int_to_b64(ctx.blinded)

        c2 = create_app(self.cfg, limiter=RateLimiter(max_events=3, window=60)).test_client()   # "restart"

        self.assertEqual(c2.get(f"/api/surveys/{SURVEY}/public-key").json["key_id"], pub.key_id)   # same key reloaded
        board = c2.get(f"/api/surveys/{SURVEY}/feedback").json
        self.assertEqual([i["receipt"] for i in board["items"]], [receipt])
        r = c2.post("/api/submit", json={"key_id": pub.key_id, "message": b64(ctx.message),
                                         "signature": bs.int_to_b64(sig)})
        self.assertEqual((r.status_code, r.json["error"]), (409, "token_spent"))                    # replay still blocked
        token = c2.post("/api/auth/login", json={"student_id": "student1", "password": "demo123"}).json["token"]
        h = {"Authorization": "Bearer " + token}
        again = c2.post("/api/sign", headers=h, json={"key_id": pub.key_id, "blinded": blinded_b64})
        self.assertEqual(again.status_code, 200)                                                    # idempotent retry works
        other = bs.Client(pub).prepare(SURVEY, "second vote")
        r = c2.post("/api/sign", headers=h, json={"key_id": pub.key_id, "blinded": bs.int_to_b64(other.blinded)})
        self.assertEqual((r.status_code, r.json["error"]), (409, "already_issued"))                 # double vote still blocked
        stats = c2.get(f"/api/admin/surveys/{SURVEY}/stats", headers=ADMIN).json
        self.assertEqual((stats["signatures_issued"], stats["submissions_accepted"]), (1, 1))

    def test_revocation_and_registrations_survive_a_restart(self):
        self.c.post("/api/auth/register", json={"student_id": "persisted", "password": "longenough1",
                                                 "invite_code": "class-invite"})
        key_id = self.key().key_id
        self.c.post(f"/api/admin/keys/{key_id}/revoke", headers=ADMIN)
        c2 = create_app(self.cfg).test_client()                                # restart: must not resurrect the key
        self.assertEqual(c2.post("/api/auth/login", json={"student_id": "persisted",
                                                           "password": "longenough1"}).status_code, 200)
        info = c2.get(f"/api/keys/{key_id}").json
        self.assertTrue(info["revoked"])
        active = c2.get(f"/api/surveys/{SURVEY}/public-key").json
        self.assertNotEqual(active["key_id"], key_id)                          # a fresh key was created for the survey


def _both_backends(*classes):
    for cls in classes:
        for backend in ("memory", "sqlite"):
            name = f"{cls.__name__}_{backend}"
            globals()[name] = type(name, (cls, unittest.TestCase), {"backend": backend})


_both_backends(FullFlowTests, AuthTests, SignEndpointTests, SubmitEndpointTests, AnonymityTests,
               AdminTests, PrivateBoardTests, HeadersAndErrorsTests, RegistrationTests)


if __name__ == "__main__":
    unittest.main()
