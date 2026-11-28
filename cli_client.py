"""
Command-line student client: runs the whole protocol against a live server.

    python cli_client.py student1 demo123 "The canteen needs more vegetarian options."
    python cli_client.py --server http://127.0.0.1:5000 student2 demo123 "Wi-Fi is slow in block C."

Blinding happens HERE, on the client. The server only ever sees the blinded value.
"""
import argparse
import base64
import json
import urllib.error
import urllib.request

import blindsig as bs


def call(server, path, body=None, token=None):
    req = urllib.request.Request(server + path, method="POST" if body is not None else "GET")
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    data = json.dumps(body).encode() if body is not None else None
    try:
        with urllib.request.urlopen(req, data) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default="http://127.0.0.1:5000")
    ap.add_argument("--survey", default="campus-feedback-fall-2026")
    ap.add_argument("student_id")
    ap.add_argument("password")
    ap.add_argument("feedback")
    a = ap.parse_args()

    st, pk = call(a.server, f"/api/surveys/{a.survey}/public-key")
    assert st == 200, pk
    pub = bs.PublicKey.from_dict(pk)
    print(f"1. got public key {pub.key_id} ({pub.bits} bits)")

    st, login = call(a.server, "/api/auth/login", {"student_id": a.student_id, "password": a.password})
    assert st == 200, login
    print("2. logged in")

    client = bs.Client(pub)
    ctx = client.prepare(a.survey, a.feedback)
    print(f"3. blinded locally; server will only see m' = {hex(ctx.blinded)[2:18]}...")

    st, resp = call(a.server, "/api/sign", {"key_id": pub.key_id, "blinded": bs.int_to_b64(ctx.blinded)},
                    login["token"])
    assert st == 200, resp
    sig = client.unblind(ctx, bs.b64_to_int(resp["blind_signature"]))
    print("4. got blind signature, unblinded and verified it locally")

    # anonymous request: NO Authorization header
    st, resp = call(a.server, "/api/submit", {
        "key_id": pub.key_id,
        "message": base64.urlsafe_b64encode(ctx.message).rstrip(b"=").decode(),
        "signature": bs.int_to_b64(sig)})
    assert st == 201, resp
    print(f"5. submitted anonymously -> receipt {resp['receipt'][:16]}...")


if __name__ == "__main__":
    main()
