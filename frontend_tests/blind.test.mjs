// node --test frontend_tests/     (checks the JS crypto against Python-generated vectors)
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as B from "../static/js/blind.js";

const V = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url)));
const hexToBytes = (h) => Uint8Array.from(h.match(/../g).map((x) => parseInt(x, 16)));
const enc = new TextEncoder();

test("public key: parse, key_id (DER SPKI hash) matches Python", async () => {
  const pub = await B.parsePublicKey(V.key);
  assert.equal(pub.keyId, V.key_id);
  assert.equal(pub.n, BigInt(V.n));
  assert.equal(pub.bits, 2048);
});

test("public key: rejects tampered key_id, weak modulus, bad exponent", async () => {
  await assert.rejects(B.parsePublicKey({ ...V.key, key_id: "deadbeefdeadbeef" }), /key_id/);
  await assert.rejects(B.parsePublicKey({ ...V.key, n: B.intToB64((1n << 1023n) + 1n), key_id: undefined }), /too small/);
  await assert.rejects(B.parsePublicKey({ ...V.key, e: 3 }), /exponent/);
  await assert.rejects(B.parsePublicKey({ ...V.key, e: 65538 }), /exponent/);
});

for (const [i, v] of V.vectors.entries()) {
  test(`vector ${i}: message encoding, FDH, blinding, unblinding, token id match Python`, async () => {
    const pub = await B.parsePublicKey(V.key);
    const msg = B.encodeMessage(V.survey_id, hexToBytes(v.nonce_hex), enc.encode(v.text));
    assert.equal(B.toHex(msg), v.message_hex);
    assert.equal(await B.fdh(msg, pub.n), BigInt(v.hash));

    const r = BigInt(v.r);
    const ctx = await B.blindMessage(pub, msg, { r, inv: B.modInv(r, pub.n) });
    assert.equal(ctx.blinded, BigInt(v.blinded));

    const sig = await B.unblindSignature(pub, msg, ctx.rInv, BigInt(v.blind_sig));   // Python-signed
    assert.equal(sig, BigInt(v.sig));
    assert.ok(await B.verifySignature(pub, msg, sig));

    const d = B.decodeMessage(msg);
    assert.equal(await B.tokenId(d.surveyId, d.nonce), v.token_id);
    assert.equal(new TextDecoder().decode(d.payload), v.text);
  });
}

test("verify rejects tampered message, wrong/zero/out-of-range signatures", async () => {
  const pub = await B.parsePublicKey(V.key);
  const v = V.vectors[0];
  const msg = hexToBytes(v.message_hex);
  const sig = BigInt(v.sig);
  assert.ok(await B.verifySignature(pub, msg, sig));
  const tampered = msg.slice(); tampered[tampered.length - 1] ^= 1;
  assert.equal(await B.verifySignature(pub, tampered, sig), false);
  for (const bad of [0n, 1n, sig + 1n, pub.n, pub.n + sig]) assert.equal(await B.verifySignature(pub, msg, bad), false);
});

test("unblind rejects a garbage signature from a cheating signer", async () => {
  const pub = await B.parsePublicKey(V.key);
  const msg = hexToBytes(V.vectors[0].message_hex);
  const ctx = await B.blindMessage(pub, msg);
  await assert.rejects(B.unblindSignature(pub, msg, ctx.rInv, 987654321n), /invalid signature/);
});

test("random blinding: fresh each time, always invertible, blinded != hash", async () => {
  const pub = await B.parsePublicKey(V.key);
  const msg = hexToBytes(V.vectors[0].message_hex);
  const a = await B.blindMessage(pub, msg), b = await B.blindMessage(pub, msg);
  assert.notEqual(a.blinded, b.blinded);
  assert.notEqual(a.blinded, a.hash);
  assert.equal((a.r * a.rInv) % pub.n, 1n);
  assert.ok(a.r >= 2n && a.r <= pub.n - 2n);
});

test("base64url int/bytes roundtrip incl. edge values (matches Python helpers)", () => {
  for (const x of [0n, 1n, 255n, 256n, 2n ** 64n, BigInt(V.n)]) assert.equal(B.b64ToInt(B.intToB64(x)), x);
  assert.equal(B.intToB64(0n), "AA");
  assert.equal(B.intToB64(255n), "_w");
});

test("message decoder rejects malformed input", () => {
  const good = hexToBytes(V.vectors[0].message_hex);
  assert.throws(() => B.decodeMessage(enc.encode("garbage")), /bad magic/);
  assert.throws(() => B.decodeMessage(good.slice(0, -1)), /truncated/);
  assert.throws(() => B.decodeMessage(B.concat(good, Uint8Array.of(1))), /trailing/);
  assert.throws(() => B.encodeMessage("s", new Uint8Array(8), new Uint8Array(1)), /nonce/);
});
