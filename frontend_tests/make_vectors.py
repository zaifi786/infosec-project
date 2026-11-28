"""Generate cross-language test vectors from the Python reference implementation."""
import json
import sys

from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, ".")
import blindsig as bs

priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
nums = priv.private_numbers()
n, e, d = nums.public_numbers.n, nums.public_numbers.e, nums.d
pub = bs.PublicKey(n, e)

texts = ["The library should open on Sundays.",
         "کینٹین میں مزید سبزیاں ہونی چاہئیں ✓ 🍛",          # non-ASCII + emoji: UTF-8 handling
         "x" * 1500]                                          # long message: several hash blocks
vectors = []
for i, text in enumerate(texts):
    nonce = bytes(range(i, i + 16))
    msg = bs.encode_message("campus-feedback-fall-2026", nonce, text.encode())
    r = 0x1234567890ABCDEF * (i + 7) ** 20 % n | 1
    while __import__("math").gcd(r, n) != 1:
        r += 2
    m = bs._fdh(msg, n)
    blinded = m * pow(r, e, n) % n
    blind_sig = pow(blinded, d, n)
    sig = blind_sig * pow(r, -1, n) % n
    assert bs.verify_signature(pub, msg, sig)
    vectors.append({
        "text": text, "nonce_hex": nonce.hex(), "message_b64": bs.int_to_b64(int.from_bytes(msg, "big")),
        "message_hex": msg.hex(), "r": hex(r), "hash": hex(m), "blinded": hex(blinded),
        "blind_sig": hex(blind_sig), "sig": hex(sig),
        "token_id": bs.token_id("campus-feedback-fall-2026", nonce),
    })

json.dump({"key": pub.to_dict(), "n": hex(n), "e": e, "key_id": pub.key_id,
           "survey_id": "campus-feedback-fall-2026", "vectors": vectors},
          open("frontend_tests/vectors.json", "w"), indent=1)
print("wrote", len(vectors), "vectors; key_id", pub.key_id)
