// tour.js - guided walkthrough (spotlight + popover). Accessible: dialog role, keyboard, reduced motion.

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

export function startTour(steps, { onClose } = {}) {
  const layer = document.getElementById("tour-layer");
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  let index = 0, target = null;

  const pop = h("div", { class: "tour-pop", role: "dialog", "aria-modal": "false", "aria-labelledby": "tour-title" });
  layer.replaceChildren(pop);
  layer.hidden = false;

  function clearTarget() { if (target) target.classList.remove("tour-target"); target = null; }

  function place() {
    const margin = 12;
    if (!target) {                                       // centred welcome / closing card
      pop.style.left = "50%"; pop.style.top = "50%"; pop.style.transform = "translate(-50%, -50%)";
      return;
    }
    pop.style.transform = "none";
    const r = target.getBoundingClientRect();
    const pw = pop.offsetWidth, ph = pop.offsetHeight;
    let top = r.bottom + margin;
    if (top + ph > window.innerHeight - margin) top = Math.max(margin, r.top - ph - margin);
    if (top + ph > window.innerHeight - margin) top = window.innerHeight - ph - margin;   // narrow screens: pin low
    let left = Math.min(Math.max(margin, r.left), window.innerWidth - pw - margin);
    pop.style.top = `${Math.max(margin, top)}px`;
    pop.style.left = `${left}px`;
  }

  function render() {
    const s = steps[index];
    clearTarget();
    if (s.before) s.before();
    target = s.selector ? document.querySelector(s.selector) : null;
    if (target && target.offsetParent === null) target = null;          // hidden element: fall back to centred
    if (target) {
      target.classList.add("tour-target");
      target.scrollIntoView({ block: "center", behavior: reduce ? "auto" : "smooth" });
    }
    const last = index === steps.length - 1;
    pop.replaceChildren(
      h("h3", { id: "tour-title", text: s.title }),
      h("p", { text: s.body }),
      h("div", { class: "tour-foot" },
        h("span", { class: "tour-count", text: `${index + 1} / ${steps.length}` }),
        h("span", { class: "btn-row" },
          h("button", { class: "btn small ghost", type: "button", onclick: close, text: last ? "Close" : "Skip" }),
          index > 0 && h("button", { class: "btn small", type: "button", onclick: () => go(-1), text: "Back" }),
          h("button", { class: "btn small primary", type: "button", id: "tour-next", onclick: () => (last ? close() : go(1)), text: last ? "Done" : "Next" }))));
    setTimeout(() => { place(); pop.querySelector("#tour-next")?.focus({ preventScroll: true }); }, reduce ? 0 : 250);
    place();
  }

  function go(d) { index = Math.min(Math.max(0, index + d), steps.length - 1); render(); }
  function onKey(e) {
    if (e.key === "Escape") close();
    else if (e.key === "ArrowRight") go(1);
    else if (e.key === "ArrowLeft") go(-1);
  }
  function close() {
    clearTarget();
    layer.hidden = true; layer.replaceChildren();
    document.removeEventListener("keydown", onKey);
    window.removeEventListener("resize", place);
    onClose?.();
  }

  document.addEventListener("keydown", onKey);
  window.addEventListener("resize", place);
  render();
  return { close };
}
