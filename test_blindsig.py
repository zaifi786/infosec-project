"""Run with:  python -m unittest -v test_blindsig   (pytest also works)"""
import math
import tempfile
import unittest

import blindsig as bs


class BlindSigTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.km = bs.KeyManager(cls.tmp.name, "correct horse battery staple")
        cls.rec = cls.km.generate("survey-2026-fall", bits=2048)
        cls.pub = cls.km.public_key(cls.rec.key_id)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        # fresh signer/verifier state for every test
        self.signer = bs.Signer(self.km, self.rec.key_id)
        self.verifier = bs.Verifier(self.km)
        self.client = bs.Client(self.pub)

    def _full_flow(self, student="s1", text="The cafeteria is too expensive."):
        ctx = self.client.prepare("survey-2026-fall", text)
        blind_sig = self.signer.sign_blinded(student, ctx.blinded)
        sig = self.client.unblind(ctx, blind_sig)
        return ctx, sig

    # --- correctness -------------------------------------------------------
    def test_roundtrip(self):
        ctx, sig = self._full_flow()
        self.assertTrue(bs.verify_signature(self.pub, ctx.message, sig))
        rcpt = self.verifier.accept(self.rec.key_id, ctx.message, sig)
        self.assertEqual(rcpt.payload, b"The cafeteria is too expensive.")

    def test_unblinded_sig_equals_plain_rsa_signature(self):
        ctx, sig = self._full_flow()
        m = bs._fdh(ctx.message, self.pub.n)
        self.assertEqual(pow(m, self.signer._d, self.pub.n), sig)

    # --- blindness / unlinkability ----------------------------------------
    def test_blinded_value_differs_from_hash_and_is_fresh(self):
        msg = bs.encode_message("survey-2026-fall", bs.new_nonce(), b"hi")
        c1, c2 = self.client.blind(msg), self.client.blind(msg)
        self.assertNotEqual(c1.blinded, c2.blinded)
        self.assertNotEqual(c1.blinded, bs._fdh(msg, self.pub.n))

    def test_dean_cannot_link_any_pairing(self):
        """For EVERY (logged request, final submission) pair a valid blinding
        factor exists, so the dean's logs prove nothing about who wrote what."""
        finals = []
        for i in range(4):
            ctx, sig = self._full_flow(student=f"student{i}", text=f"feedback {i}")
            finals.append((ctx.message, sig))
        n, e = self.pub.n, self.pub.e
        for _, row in self.signer.log.entries():
            for message, sig in finals:
                r = row.blind_sig * pow(sig, -1, n) % n
                self.assertEqual(pow(r, e, n) * bs._fdh(message, n) % n, row.blinded)

    # --- abuse cases -------------------------------------------------------
    def test_tampered_payload_rejected(self):
        ctx, sig = self._full_flow()
        sid, nonce, _ = bs.decode_message(ctx.message)
        forged = bs.encode_message(sid, nonce, b"I changed the text")
        with self.assertRaises(bs.InvalidSignature):
            self.verifier.accept(self.rec.key_id, forged, sig)

    def test_random_signature_rejected(self):
        ctx, _ = self._full_flow()
        with self.assertRaises(bs.InvalidSignature):
            self.verifier.accept(self.rec.key_id, ctx.message, 123456789)

    def test_signature_from_other_key_rejected(self):
        other = self.km.generate("survey-2026-fall", bits=2048)
        signer2 = bs.Signer(self.km, other.key_id)
        pub2 = self.km.public_key(other.key_id)
        c = bs.Client(pub2).prepare("survey-2026-fall", "x")
        sig = bs.Client(pub2).unblind(c, signer2.sign_blinded("a", c.blinded))
        with self.assertRaises(bs.InvalidSignature):
            self.verifier.accept(self.rec.key_id, c.message, sig)
        self.km.revoke(other.key_id)

    def test_replay_rejected(self):
        ctx, sig = self._full_flow()
        self.verifier.accept(self.rec.key_id, ctx.message, sig)
        with self.assertRaises(bs.TokenSpent):
            self.verifier.accept(self.rec.key_id, ctx.message, sig)

    def test_failed_attempt_does_not_burn_token(self):
        ctx, sig = self._full_flow()
        with self.assertRaises(bs.InvalidSignature):
            self.verifier.accept(self.rec.key_id, ctx.message, sig + 1)
        self.verifier.accept(self.rec.key_id, ctx.message, sig)  # still works

    def test_second_signature_for_same_student_refused(self):
        self._full_flow(student="mallory")
        c2 = self.client.prepare("survey-2026-fall", "second vote")
        with self.assertRaises(bs.AlreadyIssued):
            self.signer.sign_blinded("mallory", c2.blinded)

    def test_scope_blocks_double_issue_across_key_rotation(self):
        km = bs.KeyManager(self.tmp.name, "correct horse battery staple")
        k1 = km.generate("survey-scope", bits=2048)
        log = bs.IssuanceLog()
        s1 = bs.Signer(km, k1.key_id, log, scope="survey-scope")
        c1 = bs.Client(km.public_key(k1.key_id)).prepare("survey-scope", "vote 1")
        s1.sign_blinded("dana", c1.blinded)
        k2 = km.rotate("survey-scope", bits=2048)
        s2 = bs.Signer(km, k2.key_id, log, scope="survey-scope")
        c2 = bs.Client(km.public_key(k2.key_id)).prepare("survey-scope", "vote 2")
        with self.assertRaises(bs.AlreadyIssued):
            s2.sign_blinded("dana", c2.blinded)
        self.assertEqual(log.count("survey-scope"), 1)

    def test_check_does_not_consume_the_token(self):
        ctx, sig = self._full_flow()
        r1 = self.verifier.check(self.rec.key_id, ctx.message, sig)
        r2 = self.verifier.check(self.rec.key_id, ctx.message, sig)       # still fine: nothing burned
        self.assertEqual(r1, r2)
        self.assertEqual(self.verifier.accept(self.rec.key_id, ctx.message, sig), r1)
        with self.assertRaises(bs.TokenSpent):
            self.verifier.accept(self.rec.key_id, ctx.message, sig)

    def test_identical_retry_is_idempotent(self):
        ctx = self.client.prepare("survey-2026-fall", "retry me")
        a = self.signer.sign_blinded("bob", ctx.blinded)
        b = self.signer.sign_blinded("bob", ctx.blinded)
        self.assertEqual(a, b)

    def test_bad_blinded_values_rejected(self):
        n = self.pub.n
        for bad in (0, 1, n - 1, n, n + 5, -3):
            with self.assertRaises(bs.InvalidRequest):
                self.signer.sign_blinded(f"x{bad}", bad)

    def test_non_invertible_blinded_value_rejected(self):
        # a multiple of one prime factor of n (the test reads p from the key file)
        from cryptography.hazmat.primitives import serialization
        pem = self.km._store.load_private_pem(self.rec.key_id)
        p = serialization.load_pem_private_key(
            pem, password=self.km._pass).private_numbers().p
        with self.assertRaises(bs.InvalidRequest):
            self.signer.sign_blinded("nonunit", p)

    def test_message_for_other_survey_rejected(self):
        c = self.client.prepare("some-other-survey", "x")
        sig = self.client.unblind(c, self.signer.sign_blinded("z", c.blinded))
        with self.assertRaises(bs.InvalidMessage):
            self.verifier.accept(self.rec.key_id, c.message, sig)

    def test_malicious_signer_detected_by_client(self):
        ctx = self.client.prepare("survey-2026-fall", "x")
        with self.assertRaises(bs.InvalidSignature):
            self.client.unblind(ctx, 987654321)

    # --- key lifecycle -----------------------------------------------------
    def test_revoked_key_refuses_signing_and_verifying(self):
        ctx, sig = self._full_flow()
        rec = self.km.generate("survey-revoke-test", bits=2048)
        signer = bs.Signer(self.km, rec.key_id)
        self.km.revoke(rec.key_id)
        with self.assertRaises(bs.KeyUnavailable):
            signer.sign_blinded("q", 12345)
        with self.assertRaises(bs.KeyUnavailable):
            self.verifier.accept(rec.key_id, ctx.message, sig)

    def test_expired_key(self):
        rec = self.km.generate("survey-expiry-test", bits=2048, valid_for_days=1, now=1000.0)
        self.assertTrue(self.km.is_valid(rec.key_id, now=1000.0 + 3600))
        self.assertFalse(self.km.is_valid(rec.key_id, now=1000.0 + 2 * 86400))

    def test_rotate_revokes_old_key(self):
        a = self.km.generate("survey-rotate", bits=2048)
        b = self.km.rotate("survey-rotate", bits=2048)
        self.assertFalse(self.km.is_valid(a.key_id))
        self.assertTrue(self.km.is_valid(b.key_id))
        self.assertEqual(self.km.active_key_for("survey-rotate").key_id, b.key_id)

    def test_registry_survives_restart_and_private_key_needs_passphrase(self):
        km2 = bs.KeyManager(self.tmp.name, "correct horse battery staple")
        self.assertEqual(km2.public_key(self.rec.key_id), self.pub)
        self.assertEqual(km2.load_private(self.rec.key_id)[0], self.pub)
        bad = bs.KeyManager(self.tmp.name, "wrong passphrase")
        self.assertEqual(bad.public_key(self.rec.key_id), self.pub)   # public: no secret needed
        with self.assertRaises(Exception):
            bad.load_private(self.rec.key_id)                         # private: passphrase required

    def test_client_rejects_weak_public_key(self):
        with self.assertRaises(bs.InvalidRequest):
            bs.Client(bs.PublicKey(n=(1 << 1023) + 1, e=65537))
        with self.assertRaises(bs.InvalidRequest):
            bs.Client(bs.PublicKey(n=self.pub.n, e=3))

    def test_public_key_json_roundtrip_and_id_check(self):
        d = self.pub.to_dict()
        self.assertEqual(bs.PublicKey.from_dict(d), self.pub)
        d["key_id"] = "deadbeefdeadbeef"
        with self.assertRaises(bs.InvalidRequest):
            bs.PublicKey.from_dict(d)

    # --- encoding ----------------------------------------------------------
    def test_message_encoding_roundtrip_and_malformed(self):
        nonce = bs.new_nonce()
        msg = bs.encode_message("s", nonce, b"payload")
        self.assertEqual(bs.decode_message(msg), ("s", nonce, b"payload"))
        for bad in (b"", b"garbage", msg[:-1], msg + b"x"):
            with self.assertRaises(bs.InvalidMessage):
                bs.decode_message(bad)

    def test_int_b64_roundtrip(self):
        for x in (1, 255, 256, self.pub.n):
            self.assertEqual(bs.b64_to_int(bs.int_to_b64(x)), x)


if __name__ == "__main__":
    unittest.main()
