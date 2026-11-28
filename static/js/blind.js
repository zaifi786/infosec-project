// blind.js - browser-side blind RSA (Chaumian, Full-Domain-Hash variant).
// Must stay byte-for-byte compatible with blindsig.py (see frontend_tests/).
// Uses only BigInt + Web Crypto (SHA-256, CSPRNG); no external libraries.

const enc = new TextEncoder();
const DOMAIN = enc.encode("blindsig-fdh-sha256-v1");
const MSG_MAGIC = enc.encode("BSMSG1");

export const MIN_KEY_BITS = 2048;
export const MIN_NONCE_BYTES = 16;
export const MAX_E = 65537n;

// ---------------------------------------------------------------- byte helpers
export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}
export function toHex(bytes) {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}
export function bytesToBig(bytes) { return bytes.length ? BigInt("0x" + toHex(bytes)) : 0n; }
export function bigToBytes(x) {
  let hex = x.toString(16);
  if (hex.length % 2) hex = "0" + hex;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}
export function bitLength(x) { return x === 0n ? 0 : x.toString(2).length; }
export const hexOf = (x) => x.toString(16);

export function b64urlEncode(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
export function b64urlDecode(s) {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
export const intToB64 = (x) => b64urlEncode(bigToBytes(x));
export const b64ToInt = (s) => bytesToBig(b64urlDecode(s));

const u32be = (n) => Uint8Array.of((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
const lp = (bytes) => concat(u32be(bytes.length), bytes);

async function sha256(bytes) { return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)); }

// ---------------------------------------------------------------- modular math
export function modPow(base, exp, mod) {
  let result = 1n;
  base %= mod;
  while (exp > 0n) {
    if (exp & 1n) result = (result * base) % mod;
    exp >>= 1n;
    base = (base * base) % mod;
  }
  return result;
}
function egcd(a, b) {            // returns [gcd, x] with a*x = gcd (mod b)
  let [oldR, r] = [a, b];
  let [oldS, s] = [1n, 0n];
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  return [oldR, oldS];
}
export function modInv(a, m) {   // null when not invertible
  const [g, x] = egcd(((a % m) + m) % m, m);
  return g === 1n ? ((x % m) + m) % m : null;
}
function randomBelow(limit) {    // uniform in [0, limit), rejection sampling
  const bits = bitLength(limit);
  const nBytes = Math.ceil(bits / 8);
  const topMask = (1 << (bits - 8 * (nBytes - 1))) - 1;
  for (;;) {
    const buf = crypto.getRandomValues(new Uint8Array(nBytes));
    buf[0] &= topMask;
    const v = bytesToBig(buf);
    if (v < limit) return v;
  }
}
// r uniform in [2, n-2] with gcd(r, n) = 1; returns the inverse as well
export function randomUnit(n) {
  for (;;) {
    const r = 2n + randomBelow(n - 3n);
    const inv = modInv(r, n);
    if (inv !== null) return { r, inv };
  }
}

// ---------------------------------------------------------------- hashing
// Full-Domain Hash: SHA-256 in counter mode, expanded to just below the size of n.
export async function fdh(message, n) {
  const outLen = Math.floor((bitLength(n) - 1) / 8);
  const chunks = [];
  let have = 0;
  for (let counter = 0; have < outLen; counter++) {
    const d = await sha256(concat(DOMAIN, u32be(counter), message));
    chunks.push(d);
    have += d.length;
  }
  return bytesToBig(concat(...chunks).subarray(0, outLen));
}

// ---------------------------------------------------------------- messages
export function newNonce() { return crypto.getRandomValues(new Uint8Array(MIN_NONCE_BYTES)); }

export function encodeMessage(surveyId, nonce, payload) {
  if (nonce.length < MIN_NONCE_BYTES) throw new Error("nonce too short");
  return concat(MSG_MAGIC, lp(enc.encode(surveyId)), lp(nonce), lp(payload));
}
export function decodeMessage(msg) {
  const fail = (why) => { throw new Error("invalid message: " + why); };
  for (let i = 0; i < MSG_MAGIC.length; i++) if (msg[i] !== MSG_MAGIC[i]) fail("bad magic");
  let pos = MSG_MAGIC.length;
  const fields = [];
  for (let k = 0; k < 3; k++) {
    if (pos + 4 > msg.length) fail("truncated");
    const len = (msg[pos] * 2 ** 24) + (msg[pos + 1] << 16) + (msg[pos + 2] << 8) + msg[pos + 3];
    pos += 4;
    if (pos + len > msg.length) fail("truncated");
    fields.push(msg.subarray(pos, pos + len));
    pos += len;
  }
  if (pos !== msg.length) fail("trailing bytes");
  return { surveyId: new TextDecoder().decode(fields[0]), nonce: fields[1], payload: fields[2] };
}
// the receipt the server returns: sha256(lp(survey_id) || nonce)
export async function tokenId(surveyId, nonce) {
  return toHex(await sha256(concat(lp(enc.encode(surveyId)), nonce)));
}

// ---------------------------------------------------------------- public key
function derLen(len) {
  if (len < 128) return [len];
  const b = [];
  for (let l = len; l > 0; l = Math.floor(l / 256)) b.unshift(l % 256);
  return [0x80 | b.length, ...b];
}
const der = (tag, content) => concat(Uint8Array.of(tag, ...derLen(content.length)), content);
function derInt(x) {
  let b = bigToBytes(x);
  if (b[0] & 0x80) b = concat(Uint8Array.of(0), b);
  return der(0x02, b);
}
// rsaEncryption AlgorithmIdentifier: SEQUENCE { OID 1.2.840.113549.1.1.1, NULL }
const RSA_ALG_ID = Uint8Array.from([0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00]);

// SHA-256 of the DER SubjectPublicKeyInfo, first 16 hex chars (same as PublicKey.key_id in Python)
export async function keyFingerprint(n, e) {
  const rsaKey = der(0x30, concat(derInt(n), derInt(e)));
  const spki = der(0x30, concat(RSA_ALG_ID, der(0x03, concat(Uint8Array.of(0), rsaKey))));
  return toHex(await sha256(spki)).slice(0, 16);
}

// Parse + sanity-check a public key received from the server; never trust its claimed key_id.
export async function parsePublicKey(info) {
  const n = b64ToInt(info.n);
  const e = BigInt(info.e);
  const bits = bitLength(n);
  if (bits < MIN_KEY_BITS) throw new Error(`modulus too small (${bits} bits)`);
  if (e < MAX_E || e % 2n === 0n) throw new Error("unsafe public exponent");
  if (n % 2n === 0n) throw new Error("modulus is even");
  const keyId = await keyFingerprint(n, e);
  if (info.key_id && info.key_id !== keyId) throw new Error("key_id does not match key material");
  return { n, e, bits, keyId };
}

// ---------------------------------------------------------------- protocol
export async function verifySignature(pub, message, sig) {
  if (!(sig > 0n && sig < pub.n)) return false;
  return modPow(sig, pub.e, pub.n) === (await fdh(message, pub.n));
}

// m' = H(m) * r^e mod n.  `unit` ({r, inv}) can be injected for deterministic tests.
export async function blindMessage(pub, message, unit = randomUnit(pub.n)) {
  const hash = await fdh(message, pub.n);
  const blinded = (hash * modPow(unit.r, pub.e, pub.n)) % pub.n;
  return { message, hash, r: unit.r, rInv: unit.inv, blinded };
}

// s = s' * r^-1 mod n, then CHECK it before using it (catches a cheating signer)
export async function unblindSignature(pub, message, rInv, blindSig) {
  const sig = (blindSig * rInv) % pub.n;
  if (!(await verifySignature(pub, message, sig))) throw new Error("the signer returned an invalid signature");
  return sig;
}
