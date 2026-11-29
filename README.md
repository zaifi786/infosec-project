# Anonymous Campus Feedback with Blind Signatures (CS-3002, Topic 10)

Chaumian blind RSA (full-domain-hash variant): the dean signs a student's feedback **without seeing it**,
so the server can verify "a real student wrote this" but cannot tell *which* student.

    pip install -r requirements.txt

    ./run_tests.sh                             # every suite below in one go (needs bash)

    python -m unittest -v test_blindsig        # crypto core                         (25 tests)
    python -m unittest -v server.test_api      # HTTP API, on BOTH storage backends  (64 tests)
    python -m unittest -v server.test_db       # SQLite layer, privacy, races, CLI   (20 tests)
    node --test frontend_tests/*.test.mjs      # JS crypto vs Python + live end-to-end (19 tests)
    python frontend_tests/ui_browser.py URL    # real browser (Playwright), see run_tests.sh (15 checks)
    python -m unittest -v attacks.test_attacks # attack simulations must succeed on weak variants, fail on ours (4 tests)
    python -m attacks.run_all                  # run the 10 attack simulations and write attacks/RESULTS.md
    python demo.py --bench                     # protocol walkthrough, attacks, timings

    BLINDSIG_DEV=1 python run.py               # Linux/Mac: app on http://127.0.0.1:5000
    $env:BLINDSIG_DEV="1"; python run.py       # Windows PowerShell (same thing)
    python cli_client.py student1 demo123 "Your feedback text"   # same flow from the command line

Deploying: see **DEPLOY.md** (step by step, PythonAnywhere free tier).
Design documents: **docs/architecture.md** (diagrams, data model) and **docs/threat-model.md** (threats, attack surface,
residual risks, trade-offs). Attack evidence: **attacks/RESULTS.md**.

## Layout
| Path | Purpose |
|---|---|
| `blindsig.py` | crypto core: KeyManager (+ key stores), Signer, Client, Verifier |
| `server/app.py` | Flask API (routes, auth, registration, error mapping, headers) |
| `server/db.py` | SQLite persistence: `identity.db` and `ballots.db` (two separate files) |
| `server/stores.py` | in-memory stores with the same API (used by tests) + rate limiter |
| `server/config.py` | settings from environment variables |
| `manage.py` | admin CLI: students (add / import CSV / generate), stats, backup |
| `run.py`, `Procfile`, `gunicorn.conf.py`, `deploy/` | entry point and hosting files |
| `static/` | the single-page UI (no inline scripts or styles: strict CSP) |
| `static/js/blind.js` | browser-side blind RSA (BigInt + Web Crypto), byte-compatible with `blindsig.py` |
| `static/js/flow.js` | the student protocol with no DOM code: blind, sign, unblind, submit, resume |
| `frontend_tests/` | cross-language vectors, Node tests, real-browser test |
| `attacks/` | ten attack simulations: each runs against a weakened stand-in, then against our code |
| `docs/` | architecture and threat-model documents (Mermaid diagrams render on GitHub) |
| `demo.py`, `cli_client.py` | protocol walkthrough with attack simulations; scripted student client |

## Storage design
Two physically separate SQLite files, with no column that joins them:

| File | Tables | Holds |
|---|---|---|
| `identity.db` | `students`, `issuance`, `keys` | who may sign in (scrypt hashes), who received a signature and the *blinded* value the dean saw, the signing keys (private key passphrase-encrypted) |
| `ballots.db` | `spent_tokens`, `feedback` | anonymous feedback and replay protection |

* `ballots.db` has no timestamps, no identifiers and no row numbers (`WITHOUT ROWID`, keyed by a random hash), so
  arrival order cannot be recovered from the file. The board is also served in random order.
* The spent-token mark and the ballot are written in **one transaction**; a crash can never burn a token without
  storing the ballot.
* `issuance` stores only the *day* a signature was issued, never the time; one signature per student per survey
  (it survives key rotation).
* Writers are serialised with `BEGIN IMMEDIATE`; tests race 8 threads against double-voting and double-casting.
* Run **one** server worker (the key cache and rate limiter live in the process).

## API
| Endpoint | Who | Purpose |
|---|---|---|
| `GET /api/surveys`, `GET /api/surveys/<id>/public-key`, `GET /api/keys/<key_id>` | public | surveys and public keys |
| `GET /api/config` | public | `{registration_open, demo_accounts}` |
| `POST /api/auth/register` | public (invite code) | create an account; only if `BLINDSIG_INVITE_CODE` is set |
| `POST /api/auth/login` | public | student id + password -> short-lived JWT (rate limited) |
| `POST /api/sign` | student JWT | `{key_id, blinded}` -> `{blind_signature}` (one per student per survey) |
| `POST /api/submit` | **anonymous** | `{key_id, message, signature}` -> `{receipt}` |
| `GET /api/surveys/<id>/feedback` | public (flag) | bulletin board: receipt + text, random order, no timestamps |
| `POST /api/admin/surveys/<id>/rotate`, `POST /api/admin/keys/<id>/revoke`, `GET /api/admin/surveys/<id>/stats` | `X-Admin-Token` | key lifecycle and turnout |

Errors are JSON `{error, message}`: 400 invalid input/signature, 401 auth, 403 key revoked/expired, bad invite or not
admin, 404, 409 already issued / replay / duplicate id, 413 body too large, 429 rate limit.

## Environment variables
`BLINDSIG_KEY_PASSPHRASE`, `BLINDSIG_JWT_SECRET` (required), `BLINDSIG_ADMIN_TOKEN`, `BLINDSIG_INVITE_CODE`,
`BLINDSIG_DATA_DIR` (default `data`), `BLINDSIG_KEY_BITS` (default 3072), `BLINDSIG_PUBLIC_RESULTS` (1/0),
`BLINDSIG_DEV=1` (development only: weak defaults + demo students `student1..student5`, password `demo123`).
See `.env.example`.

## Anonymity rules built into the server
* `/api/submit` never reads Authorization, cookies or the client IP and writes no log line.
* Feedback is stored without timestamps or row order and listed in random order.
* Run gunicorn with no access log (`gunicorn.conf.py` does); a normal access log records IP + time.
  Note that a hosting provider keeps its own logs (see DEPLOY.md section 6).
* The identified step (`/sign`) and the anonymous step (`/submit`) share no identifier.
* Rotating a key does **not** allow a second vote: issuance is tracked per survey, not per key.

## Frontend notes
* **Blinding runs in the browser.** The server and the dean only ever receive the blinded value.
* **The key is checked client-side:** size, exponent and that `key_id` really is the hash of the key bytes.
  The fingerprint is remembered per survey; if it changes the user is warned and sending is blocked until they confirm
  (defence against a dean tagging users with different keys).
* **No lost votes:** the blinded request is saved locally *before* it is sent, and the signature right after it
  arrives. A reload, crash or dropped response shows an "unfinished submission" card with **Resume**.
  Resuming a signature that is already issued needs no login at all.
* **Anonymous request:** the login token is dropped first; `/api/submit` is sent with no `Authorization` header and
  `credentials: "omit"`. The UI shows the exact request.
* **Safe rendering:** all server data is inserted with `textContent`, never as HTML.

## Windows notes
* PowerShell sets variables with `$env:NAME="value"` (not `NAME=value command`); they last for that window only.
* `run_tests.sh` needs bash (Git Bash or WSL). In plain PowerShell run the suites one by one (listed at the top).
* The JS end-to-end test starts the server with `python` on Windows; set `$env:PYTHON="py"` if your command differs.
* `gunicorn` is for Linux hosting only; locally just use `python run.py`.
