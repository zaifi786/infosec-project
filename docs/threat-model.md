# Threat model

## 1. Scope

The system is an anonymous campus feedback service. Students authenticate, obtain a **blind** signature from the
dean's server on a message the server cannot read, and later submit the message and the signature anonymously.
In scope: the browser client, the Flask API, the two SQLite databases, key management, the deployment. Out of scope:
the student's device being compromised, the university's real identity system, network-level anonymity (IP addresses).

## 2. Security goals

| # | Goal | Meaning |
|---|---|---|
| G1 | Eligibility | only a registered student can obtain a signature |
| G2 | One person, one ballot | an account can obtain one signature per survey; a signed ballot counts once |
| G3 | Ballot integrity | a ballot cannot be forged or altered; only the dean's key creates valid ballots |
| G4 | **Anonymity / unlinkability** | nobody, including the dean, can link a published ballot to the student who wrote it |
| G5 | Verifiability | a student can check that their ballot was counted (receipt on the public bulletin board) |
| G6 | Secret protection | private keys, passwords and admin credentials are not exposed |
| G7 | Basic availability | no trivial way to lock out students or stuff/destroy the ballot box |

## 3. Assets

| Asset | Why it matters | Where |
|---|---|---|
| RSA private signing key | whoever holds it can mint valid ballots | `identity.db`, encrypted with the passphrase |
| Student passwords | account takeover gives one signature | `identity.db`, scrypt hashes |
| Link between student and ballot | the secret G4 protects | does not exist anywhere by design |
| Ballot box | integrity of the result | `ballots.db` |
| Admin token, JWT secret, key passphrase | control of the service | environment variables, never in the repository |

## 4. Adversaries

| Adversary | Capabilities | Typical goal |
|---|---|---|
| **Curious dean (honest-but-curious)** | runs the server, reads both databases and all logs, follows the protocol | work out who wrote which ballot |
| **Malicious dean** | additionally changes server behaviour (different keys per user, extra signatures, modified JavaScript) | tag students, stuff the box |
| **Malicious student** | valid account, modified client, scripts | vote twice, forge or replay ballots, take over accounts |
| **External attacker** | network access to the public site only | brute force, injection, token forgery, DoS |
| **Hosting operator** | web-server access logs (IP + time), disk access | correlate submission times with signing times |
| **Eavesdropper** | passive network observer | read or link traffic (mitigated by HTTPS) |

## 5. Trust assumptions

* RSA with a 3072-bit modulus is hard to invert; SHA-256-based full-domain hashing behaves like a random oracle.
* Web Crypto and the browser's CSPRNG are sound; TLS protects data in transit.
* The student's device and browser are not compromised.
* The student runs the **unmodified** JavaScript (see residual risk R1).
* Password hashing (scrypt) and the OS-provided randomness are sound.

## 6. Trust boundaries

1. **Student browser:** holds the blinding factor `r`, the text and the final signature. Nothing secret leaves it except
   the blinded value `m'` (identified step) and the message plus signature (anonymous step).
2. **Identified zone (server):** knows who asked for a signature and the blinded value.
3. **Anonymous zone (server):** knows ballots, never identities. Separate database file, no timestamps, no row order.
4. **Network:** HTTPS only on the hosted site.

## 7. Attack surface

| Entry point | Caller | Input | Main protections | Evidence |
|---|---|---|---|---|
| `POST /api/auth/login` | anyone | id, password | per-id and per-IP rate limit, scrypt, identical errors | A6, `test_login_is_rate_limited` |
| `POST /api/auth/register` | invite-code holders | id, password, code | constant-time code check, rate limit, id regex, min length | `RegistrationTests` |
| `POST /api/sign` | logged-in student | key id, `m'` | JWT (HS256 pinned, exp, audience), range and invertibility checks, one per student | A2, A7, `AuthTests`, `SignEndpointTests` |
| `POST /api/submit` | **anyone, anonymous** | key id, message, signature | signature check, nonce replay protection, content validation before the token is spent, atomic store | A3, A8, A10, `SubmitEndpointTests` |
| `GET .../feedback` | anyone (flag) | none | random order, no timestamps, text served as data | A9 |
| `/api/admin/*` | dean | admin token | constant-time token compare, disabled if unset | `AdminTests` |
| Static files | anyone | none | strict CSP (no inline script/style), nosniff, frame-deny, no referrer | `HeadersAndErrorsTests`, browser test (0 CSP violations) |
| `manage.py` | server shell only | files | local access required | `ManageCliTests` |

## 8. Threats (STRIDE) and mitigations

| ID | Threat | Category | Mitigation | Evidence |
|---|---|---|---|---|
| T1 | Dean links ballots to students using its signing log | Information disclosure | blinding with random `r`; any (log entry, ballot) pairing is explained by some `r` | A4 (about 10% = pure chance, vs 100% without blinding), `test_dean_cannot_link_any_pairing` |
| T2 | Student gets several signatures | Elevation / tampering | one row per (student, survey), DB primary key, write lock; survives rotation; idempotent retry | A2, `test_concurrent_double_vote_requests_yield_exactly_one_signature` |
| T3 | Replay of a valid ballot | Tampering | random 128-bit nonce, token id recorded in the same transaction as the ballot | A3, `test_concurrent_submission_of_the_same_ballot_is_stored_once` |
| T4 | Forged signature or modified ballot | Spoofing / tampering | RSA verification with range checks; survey id inside the signed message | A8, `test_tampered_or_forged_rejected` |
| T5 | Product-of-signatures forgery | Spoofing | full-domain hash before signing | A1 |
| T6 | Ordering/timing correlation between signing and storage | Information disclosure | no timestamps, no row order, random board order, issuance keeps only the day | A9 (about 3% = pure chance, vs 80-90% on an ordinary table) |
| T7 | Dean serves a different key to each student (tagging) | Information disclosure | one key per survey; client verifies `key_id = hash(key)`, shows the fingerprint, pins it, blocks sending on change. **Detection only** | A5, browser test "key rotation" |
| T8 | Password guessing / account takeover | Spoofing | rate limit, scrypt, same error for unknown user and wrong password; a stolen account yields one signature | A6 |
| T9 | Forged or stolen login token | Spoofing | HS256 pinned, exp/sub required, audience, 30-minute lifetime | A7, `test_alg_none_token_rejected` |
| T10 | SQL injection / XSS through text fields | Tampering | parameterised queries, id regex, `textContent` rendering, CSP | A10, browser test (injected `<b>` shown as text) |
| T11 | Fault or timing leak when signing | Information disclosure | result verified before output (`y^e = x`), base-blinding of the private operation | `Signer._private_op`; see R4 |
| T12 | Lost signature response costs the voter their only signature | Denial of service | blinded request saved locally before sending, signature saved on arrival; idempotent server retry; **Resume** flow | browser tests "sign response lost", "submit failed" |
| T13 | Private key theft from a backup or disk | Information disclosure | PKCS#8 encrypted with a passphrase from the environment; separate from the ballots file | `KeyStoreTests` |
| T14 | Stolen admin token | Elevation | long random token, constant-time compare, only affects keys/stats (cannot read who wrote a ballot) | `AdminTests` |
| T15 | Oversized or malformed requests | DoS | 16 KB body cap, strict field validation, JSON errors that never leak internals | `AuthTests`, `HeadersAndErrorsTests` |

Reproduce all attack numbers with `python -m attacks.run_all` (results in `attacks/RESULTS.md`).
Nine of the ten attacks are run against a deliberately weakened stand-in and then against the real code; A8 is a
control test (the weak variant is described, not executed).

## 9. Residual risks and limits (stated honestly)

| ID | Risk | Why it remains | What a real deployment would do |
|---|---|---|---|
| R1 | **The dean serves the JavaScript.** A malicious dean could ship a modified `blind.js` that leaks `r` or the text. | Browser apps are delivered by the party we distrust. | audited open source, subresource integrity, a signed native app or browser extension |
| R2 | **Eligibility = account.** With invite-code registration one person can create many accounts and vote many times. | Class-demo convenience. | university SSO (one account per real student) or admin-provisioned accounts (`manage.py generate-students`) with registration closed |
| R3 | **A malicious dean can mint ballots** (it holds the private key). Blind signatures protect voters' privacy, not against a dishonest signer. | Inherent to the scheme. | publish eligible-voter counts and compare with ballots; threshold or multi-party signing |
| R4 | **Timing side channels.** Python big-integer arithmetic is not constant time; base-blinding reduces but does not prove resistance. | Language runtime. | constant-time library (OpenSSL / HSM) for the private operation |
| R5 | **Network metadata.** The hosting provider's access logs record IP and time of every request, including `/submit`. | Outside application control. | Tor or a VPN for students, batching, submitting later (the signed ballot is stored locally and can be sent at any time) |
| R6 | **Small anonymity set.** If only 3 students vote, "anonymous" is weak, and unusual text can identify its author. | Statistical, not cryptographic. | minimum-participation threshold before publishing |
| R7 | **Key tagging is detected, not prevented** (T7). | Needs out-of-band comparison. | key-transparency log or gossip of key fingerprints |
| R8 | **Single worker and free-tier limits** (CPU quota, one-month expiry). | Hosting constraints. | paid hosting with a managed database |
| R9 | **No audit log of admin actions.** | Time. | append-only audit trail |
| R10 | **FDH, not RFC 9474.** The hashing step is our own full-domain construction rather than the standardised RSABSSA-PSS. | Time; sound under standard assumptions but not the published specification. | migrate to RFC 9474 (Informational RFC, IRTF, 2023) and verify against its test vectors |

## 10. Security vs usability trade-offs

| Decision | Security gain | Usability cost | Where we landed |
|---|---|---|---|
| RSA-3072 vs 2048 | larger security margin | signing about 3-4x slower, signature 384 vs 256 bytes (measured in our test environment, run `python demo.py --bench`) | 3072 by default, 2048 selectable for CPU-limited hosts |
| One signature per student | G2, no double voting | a lost response could strand a voter | idempotent retry + local save + Resume |
| Block sending when the key fingerprint changes | stops tagging on later visits | friction after a legitimate rotation | one click "I checked it, trust this key" |
| Public bulletin board | verifiability (G5) | feedback text is public | switchable with `BLINDSIG_PUBLIC_RESULTS=0` |
| No timestamps, random order | removes the ordering side channel | no chronological view, no moderation by time | privacy first |
| Rate-limited login | stops guessing | a mistyped password five times locks that ID for minutes | limit is per window, not permanent |
| 30-minute login token, kept in memory only | small theft window | re-login after a reload | acceptable: signing takes seconds |
| Invite-code registration | easy class demo | weaker eligibility (R2) | disabled by default; documented |
| Receipts and unfinished ballots in `localStorage` | convenience, survives reloads | readable by others on a shared device | local data only, never sent anywhere |
