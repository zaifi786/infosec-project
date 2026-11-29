# Architecture

Anonymous campus feedback built on **Chaumian blind RSA signatures** (full-domain-hash variant).
A student proves eligibility to the dean, gets a *blind* signature on a hidden message, then submits the
message and the unblinded signature without any identity. The server can verify "a real student wrote this"
but cannot tell which student.

## 1. Components and trust zones

```mermaid
flowchart LR
  subgraph Browser["Student browser: the only place blinding happens"]
    UI["ui.js, tour.js: interface"]
    FLOW["flow.js: blind, sign, unblind, submit, resume"]
    BLIND["blind.js: BigInt RSA and SHA-256"]
    LS[("localStorage: unfinished ballot, receipts, pinned key id")]
  end
  subgraph Server["Flask server run by the dean"]
    API["app.py: REST API, auth, validation"]
    CORE["blindsig.py: KeyManager, Signer, Verifier"]
    subgraph IDDB["identity.db: identified side"]
      ST[("students: id and scrypt hash")]
      IS[("issuance: who got a signature, blinded value, day")]
      KY[("keys: public parts and encrypted private key")]
    end
    subgraph BDB["ballots.db: anonymous side"]
      SP[("spent_tokens")]
      FB[("feedback: receipt, survey, text")]
    end
  end
  UI --> FLOW
  FLOW --> BLIND
  FLOW <--> LS
  FLOW -->|"HTTPS POST /api/sign, identified"| API
  FLOW -->|"HTTPS POST /api/submit, anonymous"| API
  API --> CORE
  API --> ST
  CORE --> IS
  CORE --> KY
  API --> SP
  API --> FB
```

The two database files share **no column that can be joined**. The identified step (`/api/sign`) and the anonymous
step (`/api/submit`) share no identifier.

## 2. The protocol, message by message

```mermaid
sequenceDiagram
  autonumber
  participant S as Student browser
  participant D as Dean server, identified side
  participant B as Ballot box, anonymous side
  S->>D: GET public key for the survey
  D-->>S: n, e, key id
  Note over S: check key id equals SHA-256 of the key, pin the fingerprint
  S->>D: POST login with student id and password
  D-->>S: JWT valid 30 minutes
  Note over S: m = FDH of survey, random nonce, text. Pick random r. Compute m' = m times r to the e, mod n
  S->>D: POST sign with JWT, key id, m'
  Note over D: one signature per student per survey. Dean sees only m'
  D-->>S: s' = m' to the d, mod n
  Note over S: s = s' times r inverse. Check s to the e equals m. Drop the JWT
  S->>B: POST submit with key id, message, s. No identity header, no cookie
  Note over B: verify, then mark token spent and store the ballot in ONE transaction
  B-->>S: receipt (token id)
```

What each party learns:

| Party | Learns | Never learns |
|---|---|---|
| Dean server (`/sign`) | student id, blinded value `m'`, the day | the text, the nonce, `r`, the final signature |
| Ballot box (`/submit`) | key id, message (text + nonce), signature | who the student is (no token, cookie, or IP is read) |
| Anyone with both databases | which students were signed, and all ballots | any link between the two (blinding factor `r` is random) |

## 3. Data flow diagram with trust boundaries

```mermaid
flowchart TB
  STU(["Student"])
  DEAN(["Dean / admin"])
  subgraph TB1["Trust boundary: identified zone"]
    P1["P1 Authenticate: password check, rate limit, JWT"]
    P2["P2 Blind-sign: validate m', enforce one per student, sign"]
    P5["P5 Key management: generate, rotate, revoke"]
    D1[("D1 students")]
    D2[("D2 issuance")]
    D3[("D3 keys")]
  end
  subgraph TB2["Trust boundary: anonymous zone"]
    P3["P3 Verify and record: check signature, spend token, store ballot"]
    P4["P4 Publish bulletin board: random order, no timestamps"]
    D4[("D4 spent tokens")]
    D5[("D5 feedback")]
  end
  STU -->|"id, password"| P1
  P1 <--> D1
  P1 -->|"JWT"| STU
  STU -->|"JWT, m'"| P2
  P2 <--> D2
  P2 -->|"signs with private key"| D3
  P2 -->|"s'"| STU
  STU -->|"message, s, no identity"| P3
  P3 -->|"public key"| D3
  P3 <--> D4
  P3 --> D5
  P3 -->|"receipt"| STU
  D5 --> P4
  P4 -->|"ballots"| STU
  DEAN -->|"admin token"| P5
  P5 <--> D3
```

## 4. Key lifecycle

```mermaid
stateDiagram-v2
  [*] --> Active: generate RSA key, private key encrypted at rest
  Active --> Revoked: admin revokes or rotates
  Active --> Expired: validity period ends
  Revoked --> [*]
  Expired --> [*]
```

* **Generation:** RSA-3072 by default (2048 minimum), public exponent 65537, OpenSSL via the `cryptography` library.
* **Storage:** PKCS#8 encrypted with `BLINDSIG_KEY_PASSPHRASE` inside `identity.db`; public parts are plain columns.
  The verifier and the public API read only the public columns and never need the passphrase.
* **Distribution:** `GET /api/surveys/<id>/public-key`; browsers verify `key_id = SHA-256(DER key)[:16]`, show the
  fingerprint, remember it, and block sending if it changes.
* **Rotation / revocation:** admin-only. Revoking makes unsubmitted signatures unusable. Rotating does **not** allow a
  second vote, because issuance is tracked per survey, not per key.

## 4b. Data model

| File | Table | Columns | Notes |
|---|---|---|---|
| `identity.db` | `students` | `student_id`, `password_hash` | scrypt, salted |
| | `issuance` | `student_id`, `scope`, `key_id`, `blinded`, `blind_sig`, `day` | PK (student, survey); only the *day* |
| | `keys` | `key_id`, `survey_id`, `bits`, `created_at`, `expires_at`, `revoked`, `revoked_at`, `n`, `e`, `private_pem` | `private_pem` is encrypted |
| `ballots.db` | `spent_tokens` | `token_id` | `WITHOUT ROWID`, random hash key |
| | `feedback` | `receipt`, `survey_id`, `text` | `WITHOUT ROWID`; no timestamp, no row number |

## 5. Code map

| Concern | File |
|---|---|
| Blind RSA, key manager, signer, verifier | `blindsig.py` |
| REST API, JWT auth, registration, headers, error mapping | `server/app.py` |
| SQLite persistence (two files), atomic ballot casting | `server/db.py` |
| In-memory twins of the stores (tests), rate limiter | `server/stores.py` |
| Browser-side blinding (BigInt + Web Crypto) | `static/js/blind.js` |
| Student protocol, resume logic | `static/js/flow.js` |
| Interface, guided tour | `static/js/ui.js`, `static/js/tour.js`, `static/index.html` |
| Admin tool (accounts, backup) | `manage.py` |
| Attack simulations | `attacks/` |

## 6. Deployment

```mermaid
flowchart LR
  B["Browser, HTTPS"] --> W["PythonAnywhere web server"]
  W --> A["Flask app, one worker"]
  A --> F[("persistent disk: identity.db and ballots.db")]
```

One worker is required: the key cache, rate limiter and signer cache live in the process. The access log is disabled in
`gunicorn.conf.py`; the hosting provider keeps its own logs (see the threat model).
