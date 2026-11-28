"""
demo.py - end-to-end walkthrough of the blind-signature core.

    python demo.py            # protocol flow + attack simulations + unlinkability
    python demo.py --bench    # also time 2048 vs 3072-bit keys (security vs latency)
"""
import argparse
import os
import statistics
import tempfile
import time

import blindsig as bs

SURVEY = "campus-feedback-fall-2026"


def hr(title):
    print(f"\n{'=' * 8} {title} {'=' * (60 - len(title))}")


def short(x, w=24):
    s = hex(x)[2:]
    return f"{s[:w]}...({x.bit_length()} bits)"


def expect_error(label, exc_type, fn):
    try:
        fn()
    except exc_type as exc:
        print(f"  [BLOCKED] {label:<46} -> {type(exc).__name__}: {exc}")
    else:
        print(f"  [!!! NOT BLOCKED] {label}")


def protocol_flow(km, key_id):
    hr("1. Normal flow")
    signer = bs.Signer(km, key_id)
    verifier = bs.Verifier(km)
    pub = bs.PublicKey.from_dict(km.public_info(key_id))     # what GET /public-key returns
    print(f"public key id : {pub.key_id}  ({pub.bits} bits, e={pub.e})")

    client = bs.Client(pub)
    ctx = client.prepare(SURVEY, "The library should open on Sundays.")
    print(f"student  H(m)        : {short(bs._fdh(ctx.message, pub.n))}")
    print(f"student  r (secret)  : {short(ctx.r)}")
    print(f"student  m' (sent)   : {short(ctx.blinded)}   <- all the dean sees")

    blind_sig = signer.sign_blinded("student-001", ctx.blinded)
    print(f"dean     s' = m'^d   : {short(blind_sig)}")

    sig = client.unblind(ctx, blind_sig)
    print(f"student  s = s'/r    : {short(sig)}")

    receipt = verifier.accept(key_id, ctx.message, sig)
    print(f"server   accepted    : {receipt.payload.decode()!r}  (token {receipt.token_id[:12]}...)")
    return signer, verifier, client, ctx, sig


def attacks(km, key_id, signer, verifier, client, ctx, sig):
    hr("2. Simulated attacks and countermeasures")
    sid, nonce, _ = bs.decode_message(ctx.message)

    forged = bs.encode_message(sid, nonce, b"I edited the feedback after signing")
    expect_error("tamper with signed feedback", bs.InvalidSignature,
                 lambda: verifier.accept(key_id, forged, sig))
    expect_error("forge a signature without the key", bs.InvalidSignature,
                 lambda: verifier.accept(key_id, ctx.message, 0xC0FFEE))
    expect_error("replay an already-accepted submission", bs.TokenSpent,
                 lambda: verifier.accept(key_id, ctx.message, sig))

    c2 = client.prepare(SURVEY, "second ballot from the same student")
    expect_error("same student asks for a 2nd signature", bs.AlreadyIssued,
                 lambda: signer.sign_blinded("student-001", c2.blinded))
    expect_error("blinded value 0 / out of range", bs.InvalidRequest,
                 lambda: signer.sign_blinded("student-002", 0))

    other = client.prepare("some-other-survey", "x")
    sig_o = client.unblind(other, signer.sign_blinded("student-003", other.blinded))
    expect_error("signature reused for a different survey", bs.InvalidMessage,
                 lambda: verifier.accept(key_id, other.message, sig_o))

    expect_error("dean returns a garbage signature", bs.InvalidSignature,
                 lambda: client.unblind(client.prepare(SURVEY, "y"), 424242))

    rec = km.generate("demo-revoked", bits=2048)
    s2 = bs.Signer(km, rec.key_id)
    km.revoke(rec.key_id)
    expect_error("sign with a revoked key", bs.KeyUnavailable,
                 lambda: s2.sign_blinded("student-004", 12345))


def unlinkability(km, key_id):
    hr("3. Why the dean cannot link submissions to students")
    signer = bs.Signer(km, key_id)
    client = bs.Client(km.public_key(key_id))
    pub = client.public
    finals = []
    for i in range(3):
        ctx = client.prepare(SURVEY, f"anonymous feedback #{i}")
        sig = client.unblind(ctx, signer.sign_blinded(f"student-{chr(65 + i)}", ctx.blinded))
        finals.append((f"feedback #{i}", ctx.message, sig))

    rows = signer.log.entries()
    print("Dean's log (student, blinded value)  vs  public submissions.")
    print("Cell = 'a valid blinding factor r exists that links this pair':\n")
    print(" " * 14 + "".join(f"{name:<14}" for name, _, _ in finals))
    for (student, _), row in rows:
        cells = []
        for _, msg, sig in finals:
            r = row.blind_sig * pow(sig, -1, pub.n) % pub.n
            ok = pow(r, pub.e, pub.n) * bs._fdh(msg, pub.n) % pub.n == row.blinded
            cells.append(f"{str(ok):<14}")
        print(f"{student:<14}" + "".join(cells))
    print("\nEvery pairing is equally consistent -> the log is useless for de-anonymisation.")


def benchmark(rounds=5):
    hr("4. Security vs latency (key size)")
    for bits in (2048, 3072):
        with tempfile.TemporaryDirectory() as d:
            km = bs.KeyManager(d, "bench")
            t0 = time.perf_counter()
            rec = km.generate("bench", bits=bits)
            gen = time.perf_counter() - t0
            pub = km.public_key(rec.key_id)
            client = bs.Client(pub)
            tb, ts, tu, tv = [], [], [], []
            for i in range(rounds):
                signer = bs.Signer(km, rec.key_id)
                verifier = bs.Verifier(km)
                t = time.perf_counter(); ctx = client.prepare("bench", f"m{i}"); tb.append(time.perf_counter() - t)
                t = time.perf_counter(); bsig = signer.sign_blinded("s", ctx.blinded); ts.append(time.perf_counter() - t)
                t = time.perf_counter(); sig = client.unblind(ctx, bsig); tu.append(time.perf_counter() - t)
                t = time.perf_counter(); verifier.accept(rec.key_id, ctx.message, sig); tv.append(time.perf_counter() - t)
            ms = lambda xs: f"{statistics.median(xs) * 1000:8.2f} ms"
            print(f"RSA-{bits}: keygen {gen:5.2f}s | blind {ms(tb)} | sign {ms(ts)} | "
                  f"unblind+check {ms(tu)} | verify {ms(tv)} | signature {bits // 8} bytes")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bench", action="store_true")
    args = ap.parse_args()

    passphrase = os.environ.get("BLINDSIG_KEY_PASSPHRASE", "demo-only-passphrase")
    with tempfile.TemporaryDirectory() as d:
        km = bs.KeyManager(d, passphrase)
        rec = km.generate(SURVEY, bits=bs.DEFAULT_KEY_BITS)
        signer, verifier, client, ctx, sig = protocol_flow(km, rec.key_id)
        attacks(km, rec.key_id, signer, verifier, client, ctx, sig)
        unlinkability(km, rec.key_id)
    if args.bench:
        benchmark()


if __name__ == "__main__":
    main()
