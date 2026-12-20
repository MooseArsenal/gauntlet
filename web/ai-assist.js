/* Gauntlet AI assist — an additive panel over /api/ai/*.
 *
 * Self-contained: it adds one button to the page and builds its own panel, so
 * the console's markup and styles are untouched. Two rules hold throughout:
 *
 *   1. Anything a model wrote is put on the page with textContent or as a form
 *      field's value — never innerHTML. (This file does not use innerHTML.)
 *   2. Nothing a model wrote is applied by this file on its own. Saving an AAR
 *      edit, adding a proposed inject, confirming a score and saving an
 *      environment are each a button the facilitator presses.
 */
(() => {
  "use strict";

  const token = () => { try { return sessionStorage.getItem("gauntlet-token") || ""; } catch (e) { return ""; } };

  async function api(path, method = "GET", body) {
    const headers = { "Content-Type": "application/json" };
    const t = token();
    if (t) headers["Authorization"] = `Bearer ${t}`;
    const res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    if (res.status === 204) return null;
    let data = null;
    try { data = await res.json(); } catch (e) { /* no body */ }
    if (!res.ok) {
      const d = data && data.detail;
      throw new Error(typeof d === "string" ? d : `Request failed (${res.status})`);
    }
    return data;
  }

  // ---- tiny DOM helpers: text only ---------------------------------------- //
  function el(tag, text, cls) {
    const n = document.createElement(tag);
    if (text !== undefined && text !== null) n.textContent = String(text);
    if (cls) n.className = cls;
    return n;
  }
  function button(label, onClick, cls) {
    const b = el("button", label, cls || "btn ghost small");
    b.type = "button";
    b.addEventListener("click", async () => {
      b.disabled = true;
      try { await onClick(); } catch (e) { say(e.message); } finally { b.disabled = false; }
    });
    return b;
  }
  function field(tag, value, rows) {
    const f = document.createElement(tag);
    if (tag === "textarea") f.rows = rows || 3; else f.type = "text";
    f.value = value === undefined || value === null ? "" : String(value);
    f.style.width = "100%";
    f.style.boxSizing = "border-box";
    return f;
  }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
  function row(...nodes) {
    const d = el("div");
    d.style.display = "flex"; d.style.gap = ".4rem"; d.style.flexWrap = "wrap"; d.style.margin = ".4rem 0";
    nodes.forEach((n) => d.appendChild(n));
    return d;
  }

  let panel, statusLine, sessionSel, out, message;
  function say(text) { if (message) message.textContent = text || ""; }
  function sid() { return sessionSel && sessionSel.value ? Number(sessionSel.value) : null; }
  function needSession() { const s = sid(); if (!s) throw new Error("Choose an exercise first."); return s; }

  const AI_LABEL = "AI-drafted — review before use";
  function badge(aiDrafted, extra) {
    const b = el("p", (aiDrafted ? AI_LABEL : "Deterministic (no model used)") + (extra ? ` · ${extra}` : ""), "hint");
    b.style.fontWeight = "700";
    return b;
  }

  // ---- after-action report ------------------------------------------------ //
  const SECTIONS = [["summary", "Summary"], ["went_well", "What went well"], ["gaps", "Gaps"],
                    ["recommendations", "Recommendations"]];

  function renderAar(draft) {
    clear(out);
    out.appendChild(badge(true, `${draft.status}${draft.dropped_claims ? ` · ${draft.dropped_claims} ungrounded claim(s) dropped` : ""}`));
    const inputs = {};
    SECTIONS.forEach(([key, title]) => {
      out.appendChild(el("p", title, "eyebrow"));
      inputs[key] = [];
      (draft.content[key] || []).forEach((claim) => {
        const text = field("textarea", claim.text, 2);
        const ids = field("input", (claim.event_ids || []).join(", "));
        ids.title = "Timeline event ids this claim rests on";
        const wrap = el("div");
        wrap.style.marginBottom = ".5rem";
        wrap.appendChild(text);
        const meta = row(el("span", "events:", "hint"), ids);
        let prio = null;
        if (key === "recommendations") {
          prio = document.createElement("select");
          ["low", "medium", "high"].forEach((p) => { const o = el("option", p); o.value = p; prio.appendChild(o); });
          prio.value = claim.priority || "medium";
          meta.appendChild(prio);
        }
        wrap.appendChild(meta);
        out.appendChild(wrap);
        inputs[key].push({ text, ids, prio });
      });
      if (!inputs[key].length) out.appendChild(el("p", "(nothing)", "hint"));
    });
    const collect = () => {
      const content = {};
      SECTIONS.forEach(([key]) => {
        content[key] = inputs[key].filter((i) => i.text.value.trim()).map((i) => {
          const c = { text: i.text.value.trim(),
                      event_ids: i.ids.value.split(",").map((x) => parseInt(x.trim(), 10)).filter((x) => Number.isInteger(x)) };
          if (i.prio) c.priority = i.prio.value;
          return c;
        });
      });
      return content;
    };
    out.appendChild(row(
      button("Save my edits", async () => { renderAar(await api(`/api/ai/aar/${draft.id}`, "PATCH", { content: collect() })); say("Saved."); }, "btn small"),
      button("Discard draft", async () => { await api(`/api/ai/aar/${draft.id}`, "DELETE"); clear(out); say("Draft discarded."); })));
  }

  async function draftAar() { say("Drafting…"); renderAar(await api(`/api/ai/sessions/${needSession()}/aar`, "POST")); say(""); refreshStatus(); }
  async function latestAar() {
    const drafts = await api(`/api/ai/sessions/${needSession()}/aar`);
    if (!drafts.length) { clear(out); say("No stored draft for this exercise."); return; }
    renderAar(drafts[0]); say("");
  }

  // ---- adaptive red cell -------------------------------------------------- //
  function renderRed(p) {
    clear(out);
    out.appendChild(badge(p.ai_drafted, "a proposal — it enters the exercise only if you add it"));
    if (p.notice) out.appendChild(el("p", p.notice, "hint"));
    if (p.rationale) out.appendChild(el("p", `Why: ${p.rationale}`));
    const title = field("input", p.inject.title);
    const narrative = field("textarea", p.inject.narrative, 5);
    const actions = field("textarea", (p.inject.expected_actions || []).join("\n"), 3);
    out.appendChild(el("p", "Title", "eyebrow")); out.appendChild(title);
    out.appendChild(el("p", "Narrative", "eyebrow")); out.appendChild(narrative);
    out.appendChild(el("p", "Expected actions (one per line)", "eyebrow")); out.appendChild(actions);
    out.appendChild(el("p", `Channel: ${p.inject.channel} · visible to: ${(p.inject.visible_to || []).join(", ")} · techniques: ${(p.inject.attack_techniques || []).join(", ") || "none"}`, "hint"));
    const accept = async (fire) => {
      const inject = Object.assign({}, p.inject, {
        title: title.value, narrative: narrative.value,
        expected_actions: actions.value.split("\n").map((x) => x.trim()).filter(Boolean) });
      await api(`/api/sessions/${needSession()}/propose/accept`, "POST", { inject, fire });
      clear(out); say(fire ? "Added and fired." : "Added as a branch; not fired.");
    };
    out.appendChild(row(button("Add to exercise (do not fire)", () => accept(false), "btn small"),
                        button("Add and fire now", () => accept(true)),
                        button("Discard", async () => { clear(out); say("Discarded."); })));
  }

  // ---- grading ------------------------------------------------------------ //
  function renderGrade(answer, g, host) {
    clear(host);
    host.appendChild(badge(g.ai_drafted, "advisory — no score is recorded until you confirm one"));
    if (g.notice) host.appendChild(el("p", g.notice, "hint"));
    if (g.instruction_attempt) host.appendChild(el("p", "Note: this answer contains text addressed to the grader.", "hint"));
    if (g.consistent === false) host.appendChild(el("p", `Note: the model's own overall mark (${g.model_score}) disagrees with its per-criterion verdicts.`, "hint"));
    (g.criteria || []).forEach((c) => host.appendChild(el("p", `${c.index}. ${c.criterion} — ${c.verdict}: ${c.rationale}`)));
    if (g.summary) host.appendChild(el("p", g.summary));
    const score = field("input", g.score);
    score.type = "number"; score.min = g.range.min; score.max = g.range.max; score.step = "0.05"; score.style.width = "6rem";
    const note = field("input", "");
    note.placeholder = "Note (optional)";
    host.appendChild(row(el("span", `Suggested ${g.score} (range ${g.range.min}–${g.range.max}). Your score:`, "hint"), score, note,
      button("Confirm score", async () => {
        await api(`/api/ai/sessions/${needSession()}/grade/confirm`, "POST", {
          response_seq: answer.seq, score: Number(score.value), note: note.value,
          source: Number(score.value) === g.score ? (g.ai_drafted ? "ai" : "deterministic") : "manual" });
        clear(host); host.appendChild(el("p", `Score ${score.value} recorded.`, "hint"));
      }, "btn small")));
  }

  async function loadAnswers() {
    const s = needSession();
    const t = await api(`/api/sessions/${s}/responses`);
    clear(out);
    const answers = t.free_text || [];
    if (!answers.length) { say("No free-text answers on the current inject."); return; }
    say("");
    answers.forEach((a) => {
      const box = el("div");
      box.style.borderTop = "1px solid var(--line-strong, #bbb)"; box.style.padding = ".5rem 0";
      box.appendChild(el("p", `${a.cell || "cell"} · answer #${a.seq}${a.score !== null && a.score !== undefined ? ` · score ${a.score}` : ""}`, "eyebrow"));
      box.appendChild(el("p", a.text));
      const host = el("div");
      if (a.score === null || a.score === undefined) {
        box.appendChild(row(
          button("Suggest a score", async () => renderGrade(a, await api(`/api/ai/sessions/${s}/grade`, "POST", { response_seq: a.seq }), host)),
          button("Deterministic only", async () => renderGrade(a, await api(`/api/ai/sessions/${s}/grade`, "POST", { response_seq: a.seq, use_ai: false }), host))));
      }
      box.appendChild(host);
      out.appendChild(box);
    });
  }

  // ---- environment intake ------------------------------------------------- //
  function renderIntakeForm() {
    clear(out);
    out.appendChild(el("p", "Paste a description of the environment (tools, network, crown jewels). Remove passwords, keys and tokens first; e-mail addresses are stripped before anything is sent.", "hint"));
    const text = field("textarea", "", 8);
    text.maxLength = 20000;
    const result = el("div");
    out.appendChild(text);
    out.appendChild(row(button("Structure it", async () => {
      say("Working…");
      const d = await api("/api/ai/environment/normalise", "POST", { text: text.value });
      say(""); refreshStatus();
      clear(result);
      result.appendChild(badge(d.ai_drafted, "not saved"));
      result.appendChild(el("p", d.notice, "hint"));
      const json = field("textarea", JSON.stringify(d.environment, null, 2), 16);
      json.style.fontFamily = "var(--mono, monospace)";
      result.appendChild(json);
      result.appendChild(row(button("Save as a new environment", async () => {
        let env;
        try { env = JSON.parse(json.value); } catch (e) { throw new Error("That is not valid JSON."); }
        const saved = await api("/api/environments", "POST", env);
        say(`Saved as environment #${saved.id}.`);
      }, "btn small")));
    }, "btn small")));
    out.appendChild(result);
  }

  // ---- panel -------------------------------------------------------------- //
  async function refreshStatus() {
    const st = await api("/api/ai/status");
    statusLine.textContent = st.available
      ? `Model: ${st.model} · today: ${st.usage.calls}/${st.usage.call_limit} calls`
      : `${st.reason} Deterministic fallbacks are used where they exist.`;
    return st;
  }

  async function build() {
    panel = el("div");
    panel.setAttribute("role", "dialog");
    panel.setAttribute("aria-label", "AI assist");
    Object.assign(panel.style, { position: "fixed", right: "1rem", bottom: "3.6rem", width: "min(34rem, calc(100vw - 2rem))",
      maxHeight: "75vh", overflow: "auto", background: "var(--surface, #fff)", color: "var(--ink, #111)",
      border: "1px solid var(--rule, #111)", padding: ".8rem", zIndex: "55", display: "none" });
    panel.appendChild(el("p", "AI assist", "eyebrow"));
    statusLine = el("p", "", "hint");
    panel.appendChild(statusLine);

    sessionSel = document.createElement("select");
    const none = el("option", "Choose an exercise…"); none.value = "";
    sessionSel.appendChild(none);
    try {
      (await api("/api/sessions")).forEach((s) => {
        const o = el("option", `#${s.id} ${s.name} (${s.status})`); o.value = String(s.id); sessionSel.appendChild(o);
      });
    } catch (e) { /* the list is a convenience; the panel still opens */ }
    panel.appendChild(row(sessionSel));

    const brief = field("input", "");
    brief.placeholder = "Steer for the red cell (optional)"; brief.maxLength = 4000;
    panel.appendChild(row(
      button("Draft after-action report", draftAar),
      button("Open stored draft", latestAar),
      button("Grade free-text answers", loadAnswers),
      button("Environment from text", async () => renderIntakeForm())));
    panel.appendChild(row(brief, button("Propose red-cell move", async () => {
      say("Proposing…");
      renderRed(await api(`/api/ai/sessions/${needSession()}/red-cell`, "POST", { brief: brief.value }));
      say(""); refreshStatus();
    })));
    message = el("p", "", "hint");
    panel.appendChild(message);
    out = el("div");
    panel.appendChild(out);
    document.body.appendChild(panel);
  }

  async function init() {
    let st;
    try { st = await api("/api/ai/status"); } catch (e) { return; }   // signed out, or not staff: no button
    if (!st) return;
    const open = el("button", "AI assist", "btn small");
    open.type = "button";
    Object.assign(open.style, { position: "fixed", right: "1rem", bottom: "1rem", zIndex: "55" });
    open.addEventListener("click", async () => {
      if (!panel) await build();
      panel.style.display = panel.style.display === "none" ? "block" : "none";
      if (panel.style.display === "block") refreshStatus().catch((e) => say(e.message));
    });
    document.body.appendChild(open);
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();
})();
