// flow.js - the student-side protocol, with no DOM code (so it can be tested in Node).
//
//   blindAndSign : blind locally -> POST /sign (identified) -> unblind + verify locally
//   submitSigned : POST /submit with NO identity -> receipt
//
// The unfinished state is saved after each stage, so a reload or a lost response never
// costs the student their one signature.

import * as B from "./blind.js";

export const MAX_CHARS = 2000;
const enc = new TextEncoder();

export function validateFeedback(text) {
  if (!text || !text.trim()) return "Please write some feedback first.";
  if (text.length > MAX_CHARS) return `Feedback is limited to ${MAX_CHARS} characters.`;
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u0008\u000b-\u001f]/.test(text)) return "Feedback contains unsupported control characters.";
  return null;
}

const noop = () => {};
const noPause = async () => {};

export async function blindAndSign({ api, store, pub, surveyId, text, token, onStep = noop, pause = noPause }) {
  const problem = validateFeedback(text);
  if (problem) throw new Error(problem);

  const message = B.encodeMessage(surveyId, B.newNonce(), enc.encode(text));
  const ctx = await B.blindMessage(pub, message);
  onStep("blinded", { hash: ctx.hash, r: ctx.r, blinded: ctx.blinded });

  const pending = {
    surveyId, keyId: pub.keyId, stage: "blinded",
    message: B.b64urlEncode(message),
    blinded: B.intToB64(ctx.blinded),
    rInv: B.intToB64(ctx.rInv),
  };
  store.setPending(surveyId, pending);          // saved BEFORE the network call
  await pause();
  return signPending({ api, store, pub, pending, token, onStep, pause });
}

// Also used to RESUME: re-sending the same blinded value is idempotent on the server.
export async function signPending({ api, store, pub, pending, token, onStep = noop, pause = noPause }) {
  if (pub.keyId !== pending.keyId) throw new Error("This unfinished submission belongs to an older key.");
  const resp = await api.sign(token, pending.keyId, pending.blinded);
  const blindSig = B.b64ToInt(resp.blind_signature);
  onStep("signed", { blindSig });
  await pause();

  const message = B.b64urlDecode(pending.message);
  const sig = await B.unblindSignature(pub, message, B.b64ToInt(pending.rInv), blindSig);   // checks s^e = H(m)
  const signed = { ...pending, stage: "signed", signature: B.intToB64(sig) };
  store.setPending(pending.surveyId, signed);
  onStep("unblinded", { sig, verified: true });
  return signed;
}

// The anonymous step: the caller must already have thrown away the login token.
export async function submitSigned({ api, store, pending }) {
  const body = { key_id: pending.keyId, message: pending.message, signature: pending.signature };
  const resp = await api.submit(body);
  store.addReceipt(pending.surveyId, resp.receipt);
  store.clearPending(pending.surveyId);
  return { receipt: resp.receipt, request: body };
}

export function pendingText(pending) {
  try { return new TextDecoder().decode(B.decodeMessage(B.b64urlDecode(pending.message)).payload); }
  catch { return ""; }
}

export async function receiptFor(pending) {
  const d = B.decodeMessage(B.b64urlDecode(pending.message));
  return B.tokenId(d.surveyId, d.nonce);
}
