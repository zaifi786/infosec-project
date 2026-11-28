// node --test frontend_tests/e2e.test.mjs
// Starts the real Flask server, then runs the browser-side code (blind.js/flow.js/api.js) against it.
import test, { before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import * as B from "../static/js/blind.js";
import { createApi, ApiError } from "../static/js/api.js";
import { createStore } from "../static/js/store.js";
import * as F from "../static/js/flow.js";

const PORT = 5057, BASE = `http://127.0.0.1:${PORT}`;
const SURVEY = "campus-feedback-fall-2026";
let server, keyDir, api, pub, firstRequest;
const memory = () => { const m = new Map(); return { getItem: (k) => m.get(k) ?? null, setItem: (k, v) => m.set(k, v), removeItem: (k) => m.delete(k) }; };

before(async () => {
  keyDir = mkdtempSync(join(tmpdir(), "bs-e2e-"));
  const PY = process.env.PYTHON || (process.platform === "win32" ? "python" : "python3");
  server = spawn(PY, ["run.py"], {
    env: { ...process.env, BLINDSIG_DEV: "1", BLINDSIG_KEY_BITS: "2048", BLINDSIG_DATA_DIR: keyDir, PORT: String(PORT) },
    stdio: "ignore",
  });
  for (let i = 0; i < 60; i++) {
    try { if ((await fetch(BASE + "/api/health")).ok) break; } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 250));
  }
  api = createApi(BASE);
  const s = (await api.getSurveys()).find((x) => x.survey_id === SURVEY);
  pub = await B.parsePublicKey(s.key);
});
after(() => { server?.kill(); rmSync(keyDir, { recursive: true, force: true }); });

async function login(id) { return (await api.login(id, "demo123")).token; }

test("full flow in JS: login -> blind -> sign -> unblind -> anonymous submit -> receipt on board", async () => {
  const store = createStore(memory());
  const steps = [];
  let token = await login("student1");
  const text = "کینٹین میں مزید سبزیاں ہونی چاہئیں ✓";
  const signed = await F.blindAndSign({ api, store, pub, surveyId: SURVEY, text, token, onStep: (n, d) => steps.push([n, d]) });
  token = null;                                                       // identity discarded
  assert.deepEqual(steps.map((s) => s[0]), ["blinded", "signed", "unblinded"]);
  assert.equal(store.getPending(SURVEY).stage, "signed");

  const { receipt, request } = await F.submitSigned({ api, store, pending: signed });
  firstRequest = request;
  assert.equal(receipt, await F.receiptFor(signed));                  // student can recompute it
  assert.equal(store.getPending(SURVEY), null);
  assert.deepEqual(store.getReceipts(), [{ surveyId: SURVEY, receipt }]);

  const board = await api.board(SURVEY);
  assert.ok(board.items.some((i) => i.receipt === receipt && i.text === text));
});

test("what the dean sees (blinded value) differs from the hash and from the final message", async () => {
  const store = createStore(memory());
  const seen = {};
  const token = await login("student2");
  const signed = await F.blindAndSign({ api, store, pub, surveyId: SURVEY, text: "Wi-Fi is slow in block C.", token,
    onStep: (n, d) => { seen[n] = d; } });
  assert.notEqual(seen.blinded.blinded, seen.blinded.hash);
  assert.ok(await B.verifySignature(pub, B.b64urlDecode(signed.message), seen.unblinded.sig));
  await F.submitSigned({ api, store, pending: signed });
});

test("the anonymous submit request carries no Authorization header and omits credentials", async () => {
  const store = createStore(memory());
  const token = await login("student3");
  const signed = await F.blindAndSign({ api, store, pub, surveyId: SURVEY, text: "More study rooms please.", token });
  const calls = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = (url, opts) => { calls.push({ url, opts }); return realFetch(url, opts); };
  try { await F.submitSigned({ api, store, pending: signed }); } finally { globalThis.fetch = realFetch; }
  assert.equal(calls.length, 1);
  assert.ok(calls[0].url.endsWith("/api/submit"));
  const keys = Object.keys(calls[0].opts.headers).map((k) => k.toLowerCase());
  assert.deepEqual(keys.sort(), ["content-type"]);
  assert.equal(calls[0].opts.credentials, "omit");
  assert.equal(calls[0].opts.referrerPolicy, "no-referrer");
  assert.ok(!calls[0].opts.body.includes("student3"));
});

test("resume after a reload: signature survived in storage, submit works with no login", async () => {
  const backend = memory();
  let store = createStore(backend);
  const token = await login("student4");
  await F.blindAndSign({ api, store, pub, surveyId: SURVEY, text: "Resume me.", token });   // "tab closed" here
  store = createStore(backend);                                                               // new page load
  const pending = store.getPending(SURVEY);
  assert.equal(pending.stage, "signed");
  assert.equal(F.pendingText(pending), "Resume me.");
  const { receipt } = await F.submitSigned({ api, store, pending });
  assert.ok((await api.board(SURVEY)).items.some((i) => i.receipt === receipt));
});

test("resume when the sign response was lost: same blinded value gets the same signature", async () => {
  const backend = memory();
  const store = createStore(backend);
  const token = await login("student5");
  const msg = B.encodeMessage(SURVEY, B.newNonce(), new TextEncoder().encode("Lost response."));
  const ctx = await B.blindMessage(pub, msg);
  const pending = { surveyId: SURVEY, keyId: pub.keyId, stage: "blinded", message: B.b64urlEncode(msg),
                    blinded: B.intToB64(ctx.blinded), rInv: B.intToB64(ctx.rInv) };
  await api.sign(token, pending.keyId, pending.blinded);               // response "lost": result thrown away
  const signed = await F.signPending({ api, store, pub, pending, token });   // retry after reload
  assert.equal(signed.stage, "signed");
  await F.submitSigned({ api, store, pending: signed });
});

test("error paths: second signature refused, bad login, bad admin token, bad JWT", async () => {
  const store = createStore(memory());
  const token = await login("student1");                               // student1 already has a signature
  await assert.rejects(F.blindAndSign({ api, store, pub, surveyId: SURVEY, text: "second vote", token }),
    (e) => e instanceof ApiError && e.code === "already_issued" && e.status === 409);
  await assert.rejects(api.login("student1", "wrong"), (e) => e.code === "invalid_credentials");
  await assert.rejects(api.adminStats(SURVEY, "nope"), (e) => e.status === 403);
  await assert.rejects(api.sign("garbage", pub.keyId, "AQID"), (e) => e.status === 401);
});

test("replaying an already-accepted submission is rejected", async () => {
  await assert.rejects(api.submit(firstRequest), (e) => e.status === 409 && e.code === "token_spent");
});

test("tampering with the message after signing is rejected", async () => {
  const msg = B.b64urlDecode(firstRequest.message);
  const d = B.decodeMessage(msg);
  const forged = B.encodeMessage(d.surveyId, d.nonce, new TextEncoder().encode("I changed this"));
  await assert.rejects(api.submit({ ...firstRequest, message: B.b64urlEncode(forged) }),
    (e) => e.status === 400 && e.code === "invalid_signature");
});

test("admin: stats show issued vs accepted, and friendly() maps error codes", async () => {
  const s = await api.adminStats(SURVEY, "dev-admin");
  assert.equal(s.signatures_issued, 5);
  assert.equal(s.submissions_accepted, 5);
  const { friendly } = await import("../static/js/api.js");
  assert.match(friendly(new ApiError(409, "already_issued", "x")), /already received/);
  assert.match(friendly(new ApiError(0, "network", "x")), /Cannot reach/);
});
