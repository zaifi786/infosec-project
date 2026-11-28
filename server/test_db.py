"""Run from the project root:  python -m unittest -v server.test_db"""
import contextlib
import csv
import io
import os
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

import blindsig as bs
import manage
from server.db import Databases


def receipt(n: int, survey="s1") -> bs.Receipt:
    return bs.Receipt(survey, b"payload", f"{n:064x}")


class DbCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dbs = Databases(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()


class PrivacyStructureTests(DbCase):
    def tables(self, db):
        with db.connect() as c:
            return {r[0]: r[1] for r in c.execute("SELECT name, sql FROM sqlite_master WHERE type='table'")}

    def columns(self, db, table):
        with db.connect() as c:
            return [r[1] for r in c.execute(f"PRAGMA table_info({table})")]

    def test_identity_and_ballots_are_separate_files_with_disjoint_tables(self):
        self.assertTrue((Path(self.tmp.name) / "identity.db").exists())
        self.assertTrue((Path(self.tmp.name) / "ballots.db").exists())
        ident, ballots = set(self.tables(self.dbs.identity)), set(self.tables(self.dbs.ballots))
        self.assertEqual(ident, {"students", "issuance", "keys"})
        self.assertEqual(ballots, {"spent_tokens", "feedback"})

    def test_ballot_tables_have_no_identity_or_time_columns(self):
        self.assertEqual(self.columns(self.dbs.ballots, "feedback"), ["receipt", "survey_id", "text"])
        self.assertEqual(self.columns(self.dbs.ballots, "spent_tokens"), ["token_id"])
        self.assertEqual(self.columns(self.dbs.identity, "issuance"),
                         ["student_id", "scope", "key_id", "blinded", "blind_sig", "day"])   # a DAY, never a time

    def test_ballot_tables_keep_no_insertion_order(self):
        for name, sql in self.tables(self.dbs.ballots).items():
            self.assertIn("WITHOUT ROWID", sql, name)
        with self.dbs.ballots.connect() as c:
            with self.assertRaises(sqlite3.OperationalError):
                c.execute("SELECT rowid FROM feedback")           # no row numbers to read arrival order from

    def test_physical_order_is_by_random_hash_not_arrival(self):
        order = [5, 1, 9, 3, 7]
        for n in order:
            self.dbs.ballot_box.cast(receipt(n), f"t{n}")
        with self.dbs.ballots.connect() as c:
            stored = [r[0] for r in c.execute("SELECT receipt FROM feedback")]
        self.assertEqual(stored, sorted(stored))                  # key order, not insertion order
        self.assertNotEqual(stored, [f"{n:064x}" for n in order])

    def test_full_dump_of_ballots_contains_nothing_identifying(self):
        self.dbs.students.add("alice01", "password-one")
        self.dbs.issuance.issue("alice01", "s1", "k1", 12345, lambda: 99)
        self.dbs.ballot_box.cast(receipt(1), "great cafeteria")
        dump = self.dbs.ballot_box.dump()
        self.assertIn("great cafeteria", dump)
        for needle in ("alice01", "password", "12345", "3039"):    # id, secrets, the blinded value (dec/hex)
            self.assertNotIn(needle, dump)
        with self.dbs.identity.connect() as c:
            ident_dump = "\n".join(c.iterdump())
        self.assertNotIn("great cafeteria", ident_dump)

    def test_issuance_day_is_coarse(self):
        self.dbs.issuance.issue("bob", "s1", "k1", 7, lambda: 8)
        with self.dbs.identity.connect() as c:
            day = c.execute("SELECT day FROM issuance").fetchone()[0]
        self.assertRegex(day, r"^\d{4}-\d{2}-\d{2}$")

    @unittest.skipUnless(os.name == "posix", "POSIX permissions only")
    def test_database_files_are_private(self):
        for name in ("identity.db", "ballots.db"):
            self.assertEqual((Path(self.tmp.name) / name).stat().st_mode & 0o077, 0, name)


class AtomicityAndConcurrencyTests(DbCase):
    def test_failed_ballot_insert_rolls_back_the_spent_token(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.dbs.ballot_box.cast(receipt(1), None)            # violates NOT NULL on feedback.text
        self.assertEqual(self.dbs.ballot_box.spent_count(), 0)    # the token was NOT burned
        self.dbs.ballot_box.cast(receipt(1), "now it works")
        self.assertEqual(self.dbs.ballot_box.count("s1"), 1)

    def test_replay_is_rejected(self):
        self.dbs.ballot_box.cast(receipt(1), "first")
        with self.assertRaises(bs.TokenSpent):
            self.dbs.ballot_box.cast(receipt(1), "again")
        self.assertEqual(self.dbs.ballot_box.count("s1"), 1)
        self.assertEqual(self.dbs.ballot_box.spent_count(), 1)

    def _race(self, fn, n=8):
        results, barrier = [], threading.Barrier(n)

        def worker(i):
            barrier.wait()
            try:
                results.append(("ok", fn(i)))
            except Exception as exc:
                results.append(("err", exc))
        threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        return results

    def test_concurrent_double_vote_requests_yield_exactly_one_signature(self):
        res = self._race(lambda i: self.dbs.issuance.issue("mallory", "s1", "k1", 1000 + i, lambda: 5))
        self.assertEqual(sum(1 for k, _ in res if k == "ok"), 1)
        self.assertTrue(all(isinstance(v, bs.AlreadyIssued) for k, v in res if k == "err"))
        self.assertEqual(self.dbs.issuance.count("s1"), 1)

    def test_concurrent_submission_of_the_same_ballot_is_stored_once(self):
        res = self._race(lambda i: self.dbs.ballot_box.cast(receipt(42), f"copy {i}"))
        self.assertEqual(sum(1 for k, _ in res if k == "ok"), 1)
        self.assertTrue(all(isinstance(v, bs.TokenSpent) for k, v in res if k == "err"))
        self.assertEqual(self.dbs.ballot_box.count("s1"), 1)

    def test_idempotent_retry_returns_the_same_signature(self):
        a = self.dbs.issuance.issue("carol", "s1", "k1", 77, lambda: 4242)
        b = self.dbs.issuance.issue("carol", "s1", "k1", 77, lambda: 1)       # compute must NOT run again
        self.assertEqual((a, b), (4242, 4242))
        with self.assertRaises(bs.AlreadyIssued):
            self.dbs.issuance.issue("carol", "s1", "k2", 77, lambda: 1)       # other key: refused


class StudentStoreTests(DbCase):
    def test_add_verify_overwrite_remove(self):
        st = self.dbs.students
        st.add("dave", "password-1")
        self.assertTrue(st.verify("dave", "password-1"))
        self.assertFalse(st.verify("dave", "password-2"))
        self.assertFalse(st.verify("nobody", "password-1"))
        with self.assertRaises(ValueError):
            st.add("dave", "other-pass")
        st.add("dave", "password-2", overwrite=True)
        self.assertTrue(st.verify("dave", "password-2"))
        self.assertFalse(st.verify("dave", "password-1"))
        self.assertEqual((st.ids(), st.count(), st.exists("dave")), (["dave"], 1, True))
        self.assertTrue(st.remove("dave"))
        self.assertFalse(st.remove("dave"))

    def test_only_hashes_are_stored(self):
        self.dbs.students.add("erin", "very-secret-pw")
        with self.dbs.identity.connect() as c:
            stored = c.execute("SELECT password_hash FROM students").fetchone()[0]
            dump = "\n".join(c.iterdump())
        self.assertTrue(stored.startswith("scrypt:"))
        self.assertNotIn("very-secret-pw", dump)


class KeyStoreTests(DbCase):
    def test_keys_persist_are_encrypted_and_revocation_sticks(self):
        km = bs.KeyManager(self.dbs.key_store, "right-passphrase")
        rec = km.generate("s1", bits=2048)
        km2 = bs.KeyManager(Databases(self.tmp.name).key_store, "right-passphrase")      # "restart"
        self.assertEqual(km2.get_record(rec.key_id), rec)
        pub, d = km2.load_private(rec.key_id)
        self.assertEqual(pub, km.public_key(rec.key_id))
        with self.assertRaises(Exception):
            bs.KeyManager(self.dbs.key_store, "wrong-passphrase").load_private(rec.key_id)
        km2.revoke(rec.key_id)
        self.assertTrue(bs.KeyManager(self.dbs.key_store, "right-passphrase").get_record(rec.key_id).revoked)
        with self.dbs.identity.connect() as c:
            pem = bytes(c.execute("SELECT private_pem FROM keys").fetchone()[0])
        self.assertIn(b"BEGIN ENCRYPTED PRIVATE KEY", pem)
        self.assertNotIn(b"BEGIN PRIVATE KEY", pem)

    def test_unknown_key(self):
        with self.assertRaises(bs.KeyUnavailable):
            self.dbs.key_store.load_private_pem("nope")


class BackupTests(DbCase):
    def test_backup_is_a_consistent_copy(self):
        self.dbs.students.add("frank", "password-1")
        self.dbs.ballot_box.cast(receipt(1), "backed up")
        out = Path(self.tmp.name) / "bk"
        written = self.dbs.backup(out)
        self.assertEqual({Path(p).name for p in written}, {"identity.db", "ballots.db"})
        copy = Databases(out)
        self.assertEqual(copy.students.ids(), ["frank"])
        self.assertEqual(copy.ballot_box.count("s1"), 1)


class ManageCliTests(DbCase):
    def run_cli(self, *args):
        buf, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
            manage.main(["--data-dir", self.tmp.name, *args])
        return buf.getvalue()

    def test_import_csv_skips_existing_and_validates(self):
        csv_path = Path(self.tmp.name) / "in.csv"
        csv_path.write_text("student_id,password\ngina01,password-g1\nhank02,password-h2\n", encoding="utf-8")
        self.assertIn("imported 2", self.run_cli("import-students", str(csv_path)))
        self.assertIn("imported 0 students (2 already existed", self.run_cli("import-students", str(csv_path)))
        self.assertTrue(self.dbs.students.verify("gina01", "password-g1"))
        bad = Path(self.tmp.name) / "bad.csv"
        bad.write_text("student_id,password\nx,short\n", encoding="utf-8")
        with self.assertRaises(SystemExit):
            self.run_cli("import-students", str(bad))

    def test_generate_writes_working_credentials_once(self):
        out = Path(self.tmp.name) / "creds.csv"
        self.run_cli("generate-students", "--count", "3", "--prefix", "cs", "--out", str(out))
        with out.open(encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        self.assertEqual([r["student_id"] for r in rows], ["cs001", "cs002", "cs003"])
        for r in rows:
            self.assertGreaterEqual(len(r["password"]), 12)
            self.assertTrue(self.dbs.students.verify(r["student_id"], r["password"]))
        with self.assertRaises(SystemExit):
            self.run_cli("generate-students", "--count", "1", "--out", str(out))        # refuses to overwrite

    def test_generate_from_ids_file_list_remove_stats_backup(self):
        ids = Path(self.tmp.name) / "ids.txt"
        ids.write_text("21k-0001\n21k-0002\n\n", encoding="utf-8")
        out = Path(self.tmp.name) / "c.csv"
        self.run_cli("generate-students", "--ids-file", str(ids), "--out", str(out))
        self.assertEqual(self.run_cli("list-students").split(), ["21k-0001", "21k-0002"])
        self.assertIn("removed", self.run_cli("remove-student", "21k-0001"))
        self.assertIn("students:           1", self.run_cli("stats"))
        self.assertIn("identity.db", self.run_cli("backup", "--out", str(Path(self.tmp.name) / "b")))


if __name__ == "__main__":
    unittest.main()
