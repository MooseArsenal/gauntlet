/* White-label (L2): apply the organisation's branding to any page. The page's
 * own sub-label (Console, Run day, Members…) stays; the name, accent and logo
 * change. The safety line in the banner strip is never rebranded. */
(() => {
  "use strict";
  function token() { try { return sessionStorage.getItem("gauntlet-token") || ""; } catch (e) { return ""; } }

  // ---- session tokens ---------------------------------------------------- //
  // This file is the first script on every signed-in page, so the token
  // housekeeping lives here. Tokens are kept in sessionStorage: they are gone
  // when the last tab closes, so a copied browser profile or a script on a
  // later visit finds nothing to reuse.
  const SESSION_KEYS = ["gauntlet-token", "gauntlet-refresh", "gauntlet-partner-token"];
  // One-time move of tokens an earlier version left in localStorage. They are
  // deleted from localStorage whether or not the copy succeeds.
  SESSION_KEYS.forEach((k) => {
    let old = null;
    try { old = localStorage.getItem(k); } catch (e) { return; }
    if (old === null) return;
    try { if (!sessionStorage.getItem(k)) sessionStorage.setItem(k, old); } catch (e) { /* noop */ }
    try { localStorage.removeItem(k); } catch (e) { /* noop */ }
  });
  // sessionStorage is per tab, but the console opens second-screen views (Run
  // day, Replay) in new tabs and rotates its tokens while they are open. Tabs
  // of this origin that are open at the same time therefore pass the current
  // tokens to each other over a BroadcastChannel (same-origin, in memory,
  // nothing written to disk); a tab that starts without a token asks for one.
  const hadToken = !!token();
  let channel = null;
  function snapshot() {
    const out = {};
    SESSION_KEYS.forEach((k) => { try { out[k] = sessionStorage.getItem(k) || ""; } catch (e) { out[k] = ""; } });
    return out;
  }
  function publish() { if (channel) { try { channel.postMessage({ type: "tokens", tokens: snapshot() }); } catch (e) { /* noop */ } } }
  function receive(m) {
    if (!m || typeof m !== "object") return;
    if (m.type === "hello") { if (token()) publish(); return; }
    if (m.type !== "tokens" || !m.tokens || typeof m.tokens !== "object") return;
    SESSION_KEYS.forEach((k) => {
      const v = m.tokens[k];
      if (typeof v !== "string") return;
      try { v ? sessionStorage.setItem(k, v) : sessionStorage.removeItem(k); } catch (e) { /* noop */ }
    });
    // A tab that loaded signed-out and has just been handed a session starts over signed-in.
    if (!hadToken && token()) location.reload();
  }
  try {
    if (typeof BroadcastChannel === "function") {
      channel = new BroadcastChannel("gauntlet-session");
      channel.onmessage = (ev) => receive(ev && ev.data);
      if (!hadToken) channel.postMessage({ type: "hello" });
    }
  } catch (e) { channel = null; }
  window.GauntletSession = { publish };
  async function apply() {
    let b;
    try {
      const t = token();
      const res = await fetch("/api/branding", { headers: t ? { Authorization: `Bearer ${t}` } : {} });
      if (!res.ok) return;
      b = await res.json();
    } catch (e) { return; }
    if (!b || !b.custom) return;
    document.querySelectorAll(".brand b").forEach((el) => { el.textContent = b.name; });
    if (b.accent) {
      document.documentElement.style.setProperty("--accent", b.accent);
      document.documentElement.style.setProperty("--accent2", b.accent);
      document.documentElement.style.setProperty("--crit", b.accent);
    }
    if (b.logo) {
      document.querySelectorAll(".brand .mark").forEach((el) => {
        el.innerHTML = ""; const img = document.createElement("img"); img.src = b.logo; img.alt = b.name; img.className = "brand-logo"; el.appendChild(img); el.style.display = "inline-flex";
      });
    }
    if (b.tagline) document.querySelectorAll(".strip span:first-child").forEach((el) => { el.textContent = el.textContent.replace(/^Exercise control/i, b.tagline); });
    if (document.title.startsWith("Gauntlet")) document.title = document.title.replace(/^Gauntlet/, b.name);
    // partner mode: show where you are acting
    let partner = ""; try { partner = sessionStorage.getItem("gauntlet-partner-token") || ""; } catch (e) { /* noop */ }
    if (partner && !document.getElementById("partnerBar")) {
      const bar = document.createElement("div"); bar.id = "partnerBar"; bar.className = "partner-bar";
      bar.innerHTML = `<span>Acting for <b></b> via your partner account.</span><button class="btn ghost small" id="btnPartnerReturn">Return to partner console</button>`;
      bar.querySelector("b").textContent = b.name;  // org-controlled text: never parsed as HTML
      document.body.insertBefore(bar, document.body.firstChild.nextSibling);
      document.getElementById("btnPartnerReturn").addEventListener("click", () => {
        try { sessionStorage.setItem("gauntlet-token", partner); sessionStorage.removeItem("gauntlet-partner-token"); sessionStorage.removeItem("gauntlet-refresh"); } catch (e) { /* noop */ }
        publish();
        location.href = "/partner.html";
      });
    }
  }
  window.GauntletBrand = { apply };
  document.addEventListener("DOMContentLoaded", apply);
})();
