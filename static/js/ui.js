// ui.js - wires the page to the (separately tested) protocol code.
// All dynamic text goes through textContent / text nodes: nothing from the server is ever parsed as HTML.

import * as B from "./blind.js";
import { createApi, ApiError, friendly } from "./api.js";
import { createStore } from "./store.js";
import * as F from "./flow.js";
import { startTour } from "./tour.js";

const api = createApi();
const store = createStore();
const $ = (sel, root = document) => root.querySelector(sel);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const state = {
  surveys: [], surveyId: null, pub: null, keyTrusted: true,
  token: null, studentId: null, resuming: false, busy: false, slow: false,
  admin: "", board: null, registrationOpen: false, demoAccounts: false,
};

function h(tag, props = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  return el;
}
const tip = (term, text) => h("abbr", { class: "tip", tabindex: "0", "data-tip": text, text: term });
const show = (sel) => { $(sel).hidden = false; };
const hide = (sel) => { $(sel).hidden = true; };
function showError(sel, msg) { const el = $(sel); el.textContent = msg; el.hidden = false; }
function clearError(sel) { const el = $(sel); el.textContent = ""; el.hidden = true; }
function banner(msg, isError = false) {
  const b = $("#banner");
  b.textContent = msg; b.className = "banner" + (isError ? " error" : ""); b.hidden = !msg;
}
const shortHex = (x, head = 20, tail = 8) => { const s = B.hexOf(x); return s.length <= head + tail + 1 ? s : `${s.slice(0, head)}…${s.slice(-tail)}`; };
const trunc = (s, n = 40) => (s.length > n ? `${s.slice(0, n)}… (${s.length} chars)` : s);

// =========================================================== tabs
function showTab(name) {
  for (const t of document.querySelectorAll(".tab")) {
    const on = t.dataset.tab === name;
    t.setAttribute("aria-selected", String(on));
    t.tabIndex = on ? 0 : -1;
    $("#panel-" + t.dataset.tab).hidden = !on;
  }
  if (name === "board") loadBoard();
}
function wireTabs() {
  const tabs = [...document.querySelectorAll(".tab")];
  tabs.forEach((t, i) => {
    t.addEventListener("click", () => showTab(t.dataset.tab));
    t.addEventListener("keydown", (e) => {
      if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
      const next = tabs[(i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length];
      next.focus(); showTab(next.dataset.tab);
    });
  });
}

// =========================================================== process rows
const WHERE = { browser: "your browser", sent: "sent to dean", dean: "dean's server", anon: "anonymous" };
const ROWS = [
  { id: "hash", where: "browser", label: "Fingerprint of your feedback", math: "H(m)",
    note: [tip("Hash", "A fingerprint of your text: change one letter and you get a completely different number."), " of your message. Stays on your device."] },
  { id: "r", where: "browser", label: "Secret blinding factor", math: "r",
    note: ["A random number only you know. It never leaves your browser."] },
  { id: "blinded", where: "sent", label: "Blinded value sent to the dean", math: "m′ = H(m)·rᵉ mod n",
    note: ["Looks like random noise. This is ", h("strong", { text: "all" }), " the dean sees."] },
  { id: "blindsig", where: "dean", label: "Dean's blind signature", math: "s′ = (m′)ᵈ mod n",
    note: ["The dean signed it without knowing what it says."] },
  { id: "unblind", where: "browser", label: "Your real signature", math: "s = s′·r⁻¹ mod n",
    note: ["Dividing out r leaves an ordinary RSA signature on your message."] },
  { id: "verify", where: "browser", label: "Local signature check", math: "sᵉ mod n = H(m)",
    note: ["Your browser makes sure the dean didn't cheat, before anything is submitted."] },
  { id: "anon", where: "anon", label: "Anonymous submission", math: "POST /api/submit",
    note: ["Your login token is thrown away first. No identity, cookies, IP address or timestamp is stored."] },
];

function buildProcess() {
  const ol = $("#process");
  ol.replaceChildren(...ROWS.map((r) =>
    h("li", { class: "row", id: "row-" + r.id, "data-state": "idle" },
      h("span", { class: "icon", "aria-hidden": "true" }),
      h("div", {},
        h("div", { class: "row-head" },
          h("span", { class: "row-label", text: r.label }),
          h("code", { class: "row-math", text: r.math }),
          h("span", { class: `where where-${r.where}`, text: WHERE[r.where] })),
        h("div", { class: "row-value", id: "val-" + r.id, hidden: true }),
        h("p", { class: "row-note" }, r.note)))));
}
function setRow(id, st, value) {
  $("#row-" + id).dataset.state = st;
  const box = $("#val-" + id);
  if (value === undefined) return;
  if (value === null) { box.hidden = true; box.replaceChildren(); return; }
  const full = B.hexOf(value), short = `${shortHex(value)}  (${B.bitLength(value)} bits)`;
  const txt = h("span", { text: short });
  const btn = h("button", { class: "link", type: "button", text: "show full" });
  let expanded = false;
  btn.addEventListener("click", () => { expanded = !expanded; txt.textContent = expanded ? full : short; btn.textContent = expanded ? "show less" : "show full"; });
  box.replaceChildren(txt, " ", btn);
  box.hidden = false;
}
function resetProcess() {
  for (const r of ROWS) { setRow(r.id, "idle", null); }
  clearError("#process-error");
  $("#dean-blinded").textContent = "(waiting)";
  $("#pub-text").textContent = "(waiting)";
  $("#pub-sig").textContent = "(waiting)";
}
function setStep(n) {
  for (const li of document.querySelectorAll("#stepper li")) {
    const k = Number(li.dataset.step);
    li.className = k < n ? "done" : k === n ? "current" : "";
  }
}

// =========================================================== key card
function renderKey() {
  $("#key-fp").textContent = state.pub.keyId.match(/.{4}/g).join(" ");
  $("#key-bits").textContent = `${state.pub.bits}-bit RSA`;
  const pinned = store.getPinnedKey(state.surveyId);
  const note = $("#key-note");
  note.className = "note";
  state.keyTrusted = true;
  hide("#trust-key");
  if (!pinned) {
    store.pinKey(state.surveyId, state.pub.keyId);
    note.textContent = "First visit: this device remembered the fingerprint and will warn you if it ever changes unexpectedly.";
    note.classList.add("ok"); note.hidden = false;
  } else if (pinned !== state.pub.keyId) {
    state.keyTrusted = false;
    note.textContent = `Warning: the dean's key changed since your last visit (was ${pinned}, now ${state.pub.keyId}). ` +
      "A planned key rotation explains this. Otherwise the dean might be handing different keys to different people. " +
      "Compare the fingerprint with other students before continuing.";
    note.hidden = false; show("#trust-key");
  } else {
    note.hidden = true;
  }
}

// =========================================================== entry state (login / write / resume / done)
function renderEntry({ focus = false } = {}) {
  const pending = store.getPending(state.surveyId);
  const receipt = store.getReceipts().find((r) => r.surveyId === state.surveyId);
  hide("#login-form"); hide("#write-form"); hide("#resume-card"); hide("#done-card"); hide("#register-form");

  if (pending) {
    $("#resume-text").textContent = F.pendingText(pending);
    $("#resume-detail").textContent = pending.stage === "signed"
      ? "The dean already signed it. You can finish without signing in again: the submission is anonymous."
      : "It was blinded on this device but the dean's signature was not received. Sign in to retrieve it (the dean's reply is the same if you ask again).";
    show("#resume-card");
    setStep(pending.stage === "signed" ? 4 : 3);
  } else if (receipt && !state.token) {
    showDone(receipt.receipt, null, { fromStorage: true });
  } else if (state.token) {
    $("#who").textContent = state.studentId;
    show("#write-form"); setStep(2);
    if (focus) $("#feedback").focus();
  } else {
    show("#login-form"); setStep(1);
    $("#register-hint").hidden = !state.registrationOpen;
    $("#demo-hint").hidden = !state.demoAccounts;
    if (focus) $("#student-id").focus();
  }
}

function showDone(receipt, request, { fromStorage = false } = {}) {
  hide("#login-form"); hide("#write-form"); hide("#resume-card");
  $("#receipt").textContent = receipt;
  const dump = $("#request-dump");
  dump.textContent = request
    ? JSON.stringify({
        request: "POST /api/submit",
        headers: { "Content-Type": "application/json" },
        "NOT sent": ["Authorization", "cookies", "student id"],
        body: { key_id: request.key_id, message: trunc(request.message), signature: trunc(request.signature) },
      }, null, 2)
    : "(this device submitted earlier; the request is not kept)";
  $("#done-card").hidden = false;
  setStep(5);
  if (fromStorage) banner("This device already submitted for this survey. Each student can submit once.");
}

// =========================================================== protocol
function handleStep(name, d) {
  if (name === "blinded") {
    setRow("hash", "done", d.hash); setRow("r", "done", d.r); setRow("blinded", "done", d.blinded);
    $("#dean-blinded").textContent = shortHex(d.blinded, 24, 6);
    setRow("blindsig", "working");
  } else if (name === "signed") {
    setRow("blindsig", "done", d.blindSig); setRow("unblind", "working");
  } else if (name === "unblinded") {
    setRow("unblind", "done", d.sig); setRow("verify", "done");
    $("#pub-sig").textContent = shortHex(d.sig, 24, 6);
  }
}

function fail(err) {
  state.busy = false;
  const working = document.querySelector('.row[data-state="working"]');
  if (working) working.dataset.state = "error";
  showError("#process-error", friendly(err));
  const code = err instanceof ApiError ? err.code : "";
  // These can never succeed on retry, so the saved attempt would only get the student stuck.
  if (["already_issued", "key_unavailable", "token_spent", "invalid_signature", "invalid_message"].includes(code)) {
    store.clearPending(state.surveyId);
  }
  if (err instanceof ApiError && err.status === 401) { state.token = null; state.studentId = null; }
  $("#send-btn").disabled = false; $("#feedback").readOnly = false;
  renderEntry();
}

async function finishAnonymously(signed, text) {
  state.token = null;                        // identity is discarded BEFORE the anonymous request
  setStep(4);
  setRow("anon", "working");
  if (state.slow) await sleep(1100);
  try {
    const { receipt, request } = await F.submitSigned({ api, store, pending: signed });
    setRow("anon", "done");
    $("#pub-text").textContent = text ?? F.pendingText(signed);
    state.studentId = null; state.busy = false;
    showDone(receipt, request);
    $("#feedback").value = ""; $("#counter").textContent = "0 / 2000";
  } catch (err) { fail(err); }
}

async function onSend(e) {
  e.preventDefault();
  if (state.busy) return;
  clearError("#write-error");
  if (!state.keyTrusted) return showError("#write-error", "Please confirm the dean's key fingerprint first (see the key card).");
  const text = $("#feedback").value;
  const problem = F.validateFeedback(text);
  if (problem) return showError("#write-error", problem);

  state.busy = true;
  $("#send-btn").disabled = true; $("#feedback").readOnly = true;
  resetProcess(); setStep(3); setRow("hash", "working");
  const pause = state.slow ? () => sleep(1100) : undefined;
  let signed;
  try {
    signed = await F.blindAndSign({ api, store, pub: state.pub, surveyId: state.surveyId, text, token: state.token, onStep: handleStep, pause });
  } catch (err) { return fail(err); }
  await finishAnonymously(signed, text);
}

async function onResume() {
  const pending = store.getPending(state.surveyId);
  if (!pending) return renderEntry();
  resetProcess();
  hide("#resume-card");
  if (pending.stage === "signed") {
    for (const id of ["hash", "r", "blinded", "blindsig", "unblind", "verify"]) setRow(id, "done");
    state.busy = true;
    return finishAnonymously(pending);
  }
  if (pending.keyId !== state.pub.keyId) {
    store.clearPending(state.surveyId);
    showError("#process-error", "That unfinished attempt belongs to an older key and can't be completed.");
    return renderEntry();
  }
  state.resuming = true;                     // needs a login to ask the dean again
  setRow("hash", "done"); setRow("r", "done");
  setRow("blinded", "done", B.b64ToInt(pending.blinded));
  show("#login-form"); setStep(1);
  $("#student-id").focus();
}

async function resumeSigning() {
  const pending = store.getPending(state.surveyId);
  state.busy = true; hide("#login-form");
  setStep(3); setRow("blindsig", "working");
  try {
    const signed = await F.signPending({ api, store, pub: state.pub, pending, token: state.token, onStep: handleStep,
                                         pause: state.slow ? () => sleep(1100) : undefined });
    await finishAnonymously(signed);
  } catch (err) { fail(err); }
}

async function afterLogin(res, id) {
  state.token = res.token; state.studentId = id;
  $("#dean-id").textContent = id;
  if (state.resuming) { state.resuming = false; await resumeSigning(); } else renderEntry({ focus: true });
}

async function onLogin(e) {
  e.preventDefault();
  clearError("#login-error");
  const id = $("#student-id").value.trim(), pw = $("#password").value;
  $("#login-btn").disabled = true;
  let res;
  try {
    res = await api.login(id, pw);
    $("#password").value = "";
  } catch (err) {
    showError("#login-error", friendly(err));
    return;
  } finally { $("#login-btn").disabled = false; }
  await afterLogin(res, id);
}

async function onRegister(e) {
  e.preventDefault();
  clearError("#register-error");
  const id = $("#reg-id").value.trim(), pw = $("#reg-pw").value, invite = $("#reg-invite").value;
  $("#register-btn").disabled = true;
  let res;
  try {
    await api.register(id, pw, invite);
    res = await api.login(id, pw);
    $("#reg-pw").value = ""; $("#reg-invite").value = "";
  } catch (err) {
    showError("#register-error", friendly(err));
    return;
  } finally { $("#register-btn").disabled = false; }
  await afterLogin(res, id);
}

function onSignOut() { state.token = null; state.studentId = null; $("#dean-id").textContent = "(waiting)"; renderEntry({ focus: true }); }

function onDiscard() {
  if (!window.confirm("Discard this unfinished submission?\n\nIf the dean already signed it, you will NOT be able to vote again.")) return;
  store.clearPending(state.surveyId);
  state.resuming = false;
  resetProcess();
  renderEntry({ focus: true });
}

// =========================================================== bulletin board
async function loadBoard() {
  clearError("#board-error");
  try {
    state.board = await api.board(state.surveyId, state.admin || undefined);
  } catch (err) {
    state.board = null;
    showError("#board-error", err.status === 403
      ? "This board is private. Enter the admin token in the Dean console first." : friendly(err));
    $("#board-list").replaceChildren(); $("#board-count").textContent = "";
    return renderMyReceipts();
  }
  const mine = new Set(store.getReceipts().filter((r) => r.surveyId === state.surveyId).map((r) => r.receipt));
  $("#board-count").textContent = `${state.board.count} anonymous answer${state.board.count === 1 ? "" : "s"}`;
  $("#board-list").replaceChildren(...state.board.items.map((it) =>
    h("li", { class: mine.has(it.receipt) ? "mine" : "" },
      h("span", { class: "rc", text: `receipt ${it.receipt.slice(0, 16)}…${mine.has(it.receipt) ? "  ·  yours" : ""}` }),
      h("span", { class: "tx", text: it.text }))));
  renderMyReceipts();
}
function renderMyReceipts() {
  const ids = new Set((state.board?.items || []).map((i) => i.receipt));
  const mine = store.getReceipts().filter((r) => r.surveyId === state.surveyId);
  $("#my-receipts").replaceChildren(...(mine.length ? mine.map((r) =>
    h("li", {}, h("code", { text: r.receipt.slice(0, 24) + "…" }),
      state.board ? h("span", { class: ids.has(r.receipt) ? "status-ok" : "status-bad", text: ids.has(r.receipt) ? "counted ✓" : "not on the board" }) : null))
    : [h("li", { class: "muted", text: "No receipts saved on this device." })]));
}
function onCheckReceipt(e) {
  e.preventDefault();
  const v = $("#receipt-input").value.trim().toLowerCase();
  const out = $("#receipt-result");
  out.hidden = false;
  if (!state.board) { out.className = "note"; out.textContent = "Load the board first."; return; }
  const found = state.board.items.some((i) => i.receipt === v);
  out.className = "note" + (found ? " ok" : "");
  out.textContent = found ? "Found: that answer is on the bulletin board and was counted." : "Not found on the board.";
}

// =========================================================== dean console
async function onAdminLoad(e) {
  e.preventDefault();
  clearError("#admin-error");
  const token = $("#admin-token").value;
  try {
    const s = await api.adminStats(state.surveyId, token);
    state.admin = token;
    renderStats(s);
  } catch (err) {
    state.admin = ""; hide("#admin-out");
    showError("#admin-error", friendly(err));
  }
}
function renderStats(s) {
  $("#st-issued").textContent = s.signatures_issued;
  $("#st-accepted").textContent = s.submissions_accepted;
  $("#key-list").replaceChildren(...s.keys.map((k) =>
    h("li", {},
      h("span", {}, h("code", { text: k.key_id }), `  ${k.bits}-bit  `,
        h("span", { class: k.valid ? "status-ok" : "status-bad", text: k.valid ? "active" : k.revoked ? "revoked" : "expired" })),
      k.valid ? h("button", { class: "btn small danger", type: "button", text: "Revoke", onclick: () => onRevoke(k.key_id) }) : null)));
  show("#admin-out");
}
async function refreshAdmin() { renderStats(await api.adminStats(state.surveyId, state.admin)); }
async function onRotate() {
  if (!window.confirm("Rotate the signing key?\n\nThe current key is revoked. Signatures that students haven't submitted yet become unusable.")) return;
  try {
    const info = await api.adminRotate(state.surveyId, state.admin);
    store.pinKey(state.surveyId, info.key_id);               // the dean knowingly rotated: trust the new key here
    await reloadSurveys(); await refreshAdmin();
  } catch (err) { showError("#admin-error", friendly(err)); }
}
async function onRevoke(keyId) {
  if (!window.confirm(`Revoke key ${keyId}? This cannot be undone.`)) return;
  try { await api.adminRevoke(keyId, state.admin); await reloadSurveys().catch(() => {}); await refreshAdmin(); }
  catch (err) { showError("#admin-error", friendly(err)); }
}

// =========================================================== surveys / init
async function reloadSurveys() {
  state.surveys = await api.getSurveys();
  const sel = $("#survey-select");
  sel.replaceChildren(...state.surveys.map((s) => h("option", { value: s.survey_id, text: s.title || s.survey_id })));
  if (!state.surveys.some((s) => s.survey_id === state.surveyId)) state.surveyId = state.surveys[0]?.survey_id ?? null;
  sel.value = state.surveyId;
  await selectSurvey(state.surveyId);
}

async function selectSurvey(id) {
  state.surveyId = id; state.pub = null;
  const s = state.surveys.find((x) => x.survey_id === id);
  if (!s || !s.key) { banner("This survey has no active signing key. Ask the dean to rotate or create one.", true); return; }
  try {
    state.pub = await B.parsePublicKey(s.key);
  } catch (err) {
    banner("Security check failed: the key sent by the server was rejected (" + err.message + "). Do not continue.", true);
    return;
  }
  banner("");
  renderKey(); resetProcess(); clearError("#write-error"); hide("#done-card");
  renderEntry();
}

function wireForms() {
  $("#login-form").addEventListener("submit", onLogin);
  $("#write-form").addEventListener("submit", onSend);
  $("#signout").addEventListener("click", onSignOut);
  $("#register-form").addEventListener("submit", onRegister);
  $("#show-register").addEventListener("click", () => { hide("#login-form"); show("#register-form"); $("#reg-id").focus(); });
  $("#back-to-login").addEventListener("click", () => { hide("#register-form"); show("#login-form"); $("#student-id").focus(); });
  $("#resume-btn").addEventListener("click", onResume);
  $("#discard-btn").addEventListener("click", onDiscard);
  $("#trust-key").addEventListener("click", () => { store.pinKey(state.surveyId, state.pub.keyId); renderKey(); });
  $("#feedback").addEventListener("input", (e) => { $("#counter").textContent = `${e.target.value.length} / ${F.MAX_CHARS}`; });
  $("#slow").addEventListener("change", (e) => { state.slow = e.target.checked; });
  $("#survey-select").addEventListener("change", (e) => selectSurvey(e.target.value));
  $("#go-board").addEventListener("click", () => showTab("board"));
  $("#copy-receipt").addEventListener("click", async () => {
    const text = $("#receipt").textContent;
    try { await navigator.clipboard.writeText(text); $("#copy-receipt").textContent = "Copied"; setTimeout(() => { $("#copy-receipt").textContent = "Copy"; }, 1500); }
    catch { window.getSelection().selectAllChildren($("#receipt")); }
  });
  $("#board-refresh").addEventListener("click", loadBoard);
  $("#receipt-form").addEventListener("submit", onCheckReceipt);
  $("#admin-form").addEventListener("submit", onAdminLoad);
  $("#rotate-btn").addEventListener("click", onRotate);
  $("#tour-btn").addEventListener("click", runTour);
}

// =========================================================== guided tour
function runTour() {
  startTour([
    { title: "Welcome", before: () => showTab("submit"),
      body: "Only verified students can submit feedback here, yet nobody, not even the dean, can tell who wrote what. That works through blind RSA signatures. This short tour shows where each piece happens." },
    { selector: "[data-tour=key]", title: "The dean's public key",
      body: "Your browser checks this key itself and remembers its fingerprint. Everyone should see the same one. If it changes unexpectedly you'll be warned, which protects against the dean tagging people with different keys." },
    { selector: "[data-tour=steps]", title: "Sign in, then write",
      body: "Signing in is the only step that knows who you are. It proves you're eligible so the dean will sign. Each student can get exactly one signature per survey." },
    { selector: "[data-tour=process]", title: "Blind, sign, unblind",
      body: "Your browser hides your message behind a secret random number r. The dean signs the disguised value without seeing the text. Your browser then removes r, leaving a normal valid signature, and checks it. Green 'your browser' steps never leave your device." },
    { selector: "[data-tour=privacy]", title: "Who sees what?",
      body: "The dean gets your ID and a random-looking number. The public board gets your text and signature. Nothing connects the two. Your login token is thrown away before the anonymous request is sent." },
    { selector: "[data-tour=tabs]", title: "Bulletin board and Dean console",
      body: "After submitting, find your receipt on the bulletin board to verify your answer was counted. The Dean console shows turnout and manages signing keys." },
    { title: "You're ready", before: () => showTab("submit"),
      body: "Tip: tick 'Slow mode' on the writing step to watch each stage pause. You can reopen this tour any time from the top right." },
  ], { onClose: () => store.setTourSeen() });
}

async function init() {
  wireTabs(); wireForms(); buildProcess(); setStep(1);
  try {
    const cfg = await api.getConfig();
    state.registrationOpen = cfg.registration_open === true;
    state.demoAccounts = cfg.demo_accounts === true;
  } catch { /* older server: neither shown */ }
  try { await reloadSurveys(); }
  catch (err) { banner(friendly(err), true); return; }
  if (!store.tourSeen()) setTimeout(runTour, 400);
}
init();
