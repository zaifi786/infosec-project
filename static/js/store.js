// store.js - small localStorage wrapper (falls back to memory if storage is blocked).
// Holds ONLY this device's own data: an unfinished submission, receipts, the pinned key id.

function memoryBackend() {
  const m = new Map();
  return { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k) };
}
function safeLocalStorage() {
  try {
    localStorage.setItem("__t", "1");
    localStorage.removeItem("__t");
    return localStorage;
  } catch { return memoryBackend(); }
}

export function createStore(backend = safeLocalStorage()) {
  const read = (k, d) => { try { const v = backend.getItem("bs:" + k); return v === null ? d : JSON.parse(v); } catch { return d; } };
  const write = (k, v) => { try { backend.setItem("bs:" + k, JSON.stringify(v)); return true; } catch { return false; } };
  const del = (k) => { try { backend.removeItem("bs:" + k); } catch { /* ignore */ } };

  return {
    getPending: (surveyId) => read("pending:" + surveyId, null),
    setPending: (surveyId, p) => write("pending:" + surveyId, p),
    clearPending: (surveyId) => del("pending:" + surveyId),

    getReceipts: () => read("receipts", []),
    addReceipt(surveyId, receipt) {
      const all = read("receipts", []);
      if (!all.some((r) => r.receipt === receipt)) all.push({ surveyId, receipt });
      write("receipts", all);
    },

    getPinnedKey: (surveyId) => read("key:" + surveyId, null),
    pinKey: (surveyId, keyId) => write("key:" + surveyId, keyId),

    tourSeen: () => read("tourSeen", false),
    setTourSeen: () => write("tourSeen", true),
  };
}
