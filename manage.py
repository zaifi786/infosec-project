"""
Admin tool for the identity side of the database (students) and for backups.

    python manage.py add-student s2024001                  # prompts for a password
    python manage.py import-students students.csv          # CSV columns: student_id,password
    python manage.py generate-students --count 40 --prefix cs --out credentials.csv
    python manage.py generate-students --ids-file roll_numbers.txt --out credentials.csv
    python manage.py list-students
    python manage.py remove-student s2024001
    python manage.py stats                                 # counts only
    python manage.py backup --out backups/                 # consistent live copy of both DB files

The data directory is --data-dir, else $BLINDSIG_DATA_DIR, else ./data.
Passwords are only ever stored as salted scrypt hashes; generate-students prints them once, to the CSV.
"""
from __future__ import annotations

import argparse
import csv
import getpass
import os
import re
import secrets
import sys
import time
from pathlib import Path

from server.db import Databases

ID_RE = re.compile(r"[A-Za-z0-9_.-]{3,32}")


def _check(student_id: str, password: str) -> None:
    if not ID_RE.fullmatch(student_id):
        raise SystemExit(f"invalid student id {student_id!r}: use 3-32 letters, digits, '.', '_' or '-'")
    if len(password) < 8:
        raise SystemExit(f"password for {student_id!r} must be at least 8 characters")


def cmd_add(db: Databases, a) -> None:
    password = a.password or getpass.getpass("Password: ")
    _check(a.student_id, password)
    db.students.add(a.student_id, password, overwrite=a.overwrite)
    print(f"added {a.student_id}")


def cmd_import(db: Databases, a) -> None:
    added = skipped = 0
    with open(a.csv_file, newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            sid, pw = (row.get("student_id") or "").strip(), row.get("password") or ""
            _check(sid, pw)
            if db.students.exists(sid) and not a.overwrite:
                skipped += 1
                continue
            db.students.add(sid, pw, overwrite=True)
            added += 1
    print(f"imported {added} students ({skipped} already existed and were skipped)")


def cmd_generate(db: Databases, a) -> None:
    if a.ids_file:
        ids = [ln.strip() for ln in Path(a.ids_file).read_text(encoding="utf-8").splitlines() if ln.strip()]
    elif a.count:
        ids = [f"{a.prefix}{i:03d}" for i in range(1, a.count + 1)]
    else:
        raise SystemExit("give --count N or --ids-file FILE")
    out = Path(a.out)
    if out.exists() and not a.force:
        raise SystemExit(f"{out} already exists (use --force to overwrite)")
    rows = []
    for sid in ids:
        pw = secrets.token_urlsafe(9)                 # 12 characters
        _check(sid, pw)
        if db.students.exists(sid) and not a.force:
            print(f"skipping {sid}: already exists (use --force to reset its password)")
            continue
        db.students.add(sid, pw, overwrite=True)
        rows.append((sid, pw))
    with open(out, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["student_id", "password"])
        w.writerows(rows)
    try:
        os.chmod(out, 0o600)
    except OSError:
        pass
    print(f"created {len(rows)} accounts; passwords written ONLY to {out}. Hand them out, then delete the file.")


def cmd_list(db: Databases, a) -> None:
    ids = db.students.ids()
    print("\n".join(ids))
    print(f"-- {len(ids)} students", file=sys.stderr)


def cmd_remove(db: Databases, a) -> None:
    print("removed" if db.students.remove(a.student_id) else "no such student")


def cmd_stats(db: Databases, a) -> None:
    # counts only: nothing here can link a student to a ballot
    print(f"students:           {db.students.count()}")
    with db.identity.connect() as c:
        for scope, n in c.execute("SELECT scope, COUNT(*) FROM issuance GROUP BY scope"):
            print(f"signatures issued:  {n}  ({scope})")
    with db.ballots.connect() as c:
        for survey, n in c.execute("SELECT survey_id, COUNT(*) FROM feedback GROUP BY survey_id"):
            print(f"ballots accepted:   {n}  ({survey})")


def cmd_backup(db: Databases, a) -> None:
    out = Path(a.out) / time.strftime("%Y%m%d-%H%M%S")
    for path in db.backup(out):
        print("wrote", path)
    print("Keep these files private: identity.db contains the passphrase-encrypted signing keys.")


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data-dir", default=os.environ.get("BLINDSIG_DATA_DIR", "data"))
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("add-student"); p.add_argument("student_id"); p.add_argument("--password")
    p.add_argument("--overwrite", action="store_true", help="reset the password if the student exists")
    p.set_defaults(fn=cmd_add)

    p = sub.add_parser("import-students"); p.add_argument("csv_file")
    p.add_argument("--overwrite", action="store_true"); p.set_defaults(fn=cmd_import)

    p = sub.add_parser("generate-students"); p.add_argument("--count", type=int)
    p.add_argument("--prefix", default="student"); p.add_argument("--ids-file")
    p.add_argument("--out", required=True); p.add_argument("--force", action="store_true")
    p.set_defaults(fn=cmd_generate)

    sub.add_parser("list-students").set_defaults(fn=cmd_list)
    p = sub.add_parser("remove-student"); p.add_argument("student_id"); p.set_defaults(fn=cmd_remove)
    sub.add_parser("stats").set_defaults(fn=cmd_stats)
    p = sub.add_parser("backup"); p.add_argument("--out", default="backups"); p.set_defaults(fn=cmd_backup)

    args = ap.parse_args(argv)
    args.fn(Databases(args.data_dir), args)


if __name__ == "__main__":
    main()
