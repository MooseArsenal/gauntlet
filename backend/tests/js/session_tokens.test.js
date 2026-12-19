/* Drives web/brand.js (the session-token housekeeping) in a bare VM with fake
 * storage and a fake BroadcastChannel. Run: node session_tokens.test.js <path to web/> */
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const assert = require("assert");

const src = fs.readFileSync(path.join(process.argv[2], "brand.js"), "utf8");

function storage(initial) {
  const m = new Map(Object.entries(initial || {}));
  return {
    getItem: (k) => (m.has(k) ? m.get(k) : null),
    setItem: (k, v) => { m.set(k, String(v)); },
    removeItem: (k) => { m.delete(k); },
    dump: () => Object.fromEntries(m),
  };
}

function bus() {
  const tabs = [];
  return class Channel {
    constructor(name) { this.name = name; this.onmessage = null; tabs.push(this); }
    postMessage(data) {              // delivered to every OTHER tab, like the real thing
      const copy = JSON.parse(JSON.stringify(data));
      tabs.filter((t) => t !== this && t.name === this.name && t.onmessage).forEach((t) => t.onmessage({ data: copy }));
    }
  };
}

function tab(Channel, local, session) {
  const t = { local: storage(local), session: storage(session), reloads: 0 };
  const sandbox = {
    localStorage: t.local, sessionStorage: t.session, BroadcastChannel: Channel,
    location: { reload: () => { t.reloads += 1; } },
    document: { addEventListener: () => {}, querySelectorAll: () => [], getElementById: () => null },
    fetch: () => Promise.reject(new Error("no network in tests")),
  };
  sandbox.window = sandbox;
  vm.runInNewContext(src, sandbox);
  t.publish = () => sandbox.GauntletSession.publish();
  return t;
}

// 1. tokens left in localStorage by an older version move across once and are removed
{
  const t = tab(bus(), { "gauntlet-token": "A1", "gauntlet-refresh": "R1", "gauntlet-theme": "dark" }, {});
  assert.deepStrictEqual(t.session.dump(), { "gauntlet-token": "A1", "gauntlet-refresh": "R1" });
  assert.deepStrictEqual(t.local.dump(), { "gauntlet-theme": "dark" });   // preferences stay, tokens are gone
}
// 2. a token already in this tab wins; the stale localStorage copy is still deleted
{
  const t = tab(bus(), { "gauntlet-token": "OLD" }, { "gauntlet-token": "CUR" });
  assert.strictEqual(t.session.getItem("gauntlet-token"), "CUR");
  assert.strictEqual(t.local.getItem("gauntlet-token"), null);
}
// 3. localStorage is cleared even when sessionStorage refuses the write
{
  const Channel = bus();
  const local = storage({ "gauntlet-token": "A1" });
  const session = storage({});
  session.setItem = () => { throw new Error("quota"); };
  const sandbox = { localStorage: local, sessionStorage: session, BroadcastChannel: Channel, location: { reload() {} },
    document: { addEventListener() {}, querySelectorAll: () => [], getElementById: () => null } };
  sandbox.window = sandbox;
  vm.runInNewContext(src, sandbox);
  assert.strictEqual(local.getItem("gauntlet-token"), null);
}
// 4. a second tab opened signed-out is handed the live session and reloads once
{
  const Channel = bus();
  const a = tab(Channel, {}, { "gauntlet-token": "A1", "gauntlet-refresh": "R1" });
  const b = tab(Channel, {}, {});
  assert.deepStrictEqual(b.session.dump(), { "gauntlet-token": "A1", "gauntlet-refresh": "R1" });
  assert.strictEqual(b.reloads, 1);
  assert.strictEqual(a.reloads, 0);
  assert.deepStrictEqual(b.local.dump(), {});                              // never written to disk storage
  // 5. rotation in one tab reaches the other
  a.session.setItem("gauntlet-token", "A2"); a.session.setItem("gauntlet-refresh", "R2"); a.publish();
  assert.strictEqual(b.session.getItem("gauntlet-token"), "A2");
  assert.strictEqual(b.session.getItem("gauntlet-refresh"), "R2");
  // 6. sign-out in one tab signs the other out
  a.session.removeItem("gauntlet-token"); a.session.removeItem("gauntlet-refresh"); a.publish();
  assert.deepStrictEqual(b.session.dump(), {});
}
// 7. a tab that was already signed in does not reload when a peer publishes
{
  const Channel = bus();
  const a = tab(Channel, {}, { "gauntlet-token": "A1" });
  const b = tab(Channel, {}, { "gauntlet-token": "A1" });
  a.session.setItem("gauntlet-token", "A2"); a.publish();
  assert.strictEqual(b.session.getItem("gauntlet-token"), "A2");
  assert.strictEqual(b.reloads, 0);
}
// 8. signed-out tabs do not answer each other, and junk messages are ignored
{
  const Channel = bus();
  const a = tab(Channel, {}, {});
  const b = tab(Channel, {}, {});
  new Channel("gauntlet-session").postMessage({ type: "tokens", tokens: { "gauntlet-token": 42, "other-key": "x" } });
  new Channel("gauntlet-session").postMessage("nonsense");
  assert.deepStrictEqual(a.session.dump(), {});
  assert.deepStrictEqual(b.session.dump(), {});
  assert.strictEqual(a.reloads + b.reloads, 0);
}
// 9. no BroadcastChannel (old browser): still migrates, publish is a no-op
{
  const local = storage({ "gauntlet-token": "A1" });
  const session = storage({});
  const sandbox = { localStorage: local, sessionStorage: session, location: { reload() {} },
    document: { addEventListener() {}, querySelectorAll: () => [], getElementById: () => null } };
  sandbox.window = sandbox;
  vm.runInNewContext(src, sandbox);
  sandbox.GauntletSession.publish();
  assert.strictEqual(session.getItem("gauntlet-token"), "A1");
}
console.log("ok");
