#!/usr/bin/env node
/**
 * Example 07: Maat Akasha App State, Input Validation, Realtime Pub-Sub, KV & React Hooks
 *
 * Shows how one zero-dependency ES Module handles everyday app wiring:
 *   1. API key and payload validation (defineContract): prefix/length checks,
 *      allowed action names, single-writer UI container guards, and encryption flags.
 *   2. App state updates and reactive signals (createAkasha).
 *   3. End-to-end encrypted realtime pub-sub channels (createRealtimeClient).
 *   4. Ephemeral KV, distributed locks, and server scripts (createEphemeralClient).
 *   5. React 18/19 useSyncExternalStore hooks (createAkashaHooks).
 *
 * Usage:
 *   node examples/07_akasha_typed_app_contracts.mjs
 */
import assert from "node:assert/strict";
import {
  createAkasha,
  createAkashaHooks,
  createEphemeralClient,
  createRealtimeClient,
  defineContract
} from "../js/maat-akasha.mjs";

// 1. Define a typed runtime contract for tokens, messages, and UI writers
const contract = defineContract({
  tokens: {
    apiKey: { prefix: "bl_live_", minLength: 24, maxLength: 72, pattern: "^bl_live_[0-9a-f]+$" },
    passKey: { prefix: "bp1_", minLength: 16, maxLength: 68 }
  },
  messages: ["INC", "SET_STATUS", "FEED_EVENT"],
  writers: {
    "#ordersTable": "ordersRenderer",
    "#auditLog": "auditRenderer"
  },
  e2eeRequired: true
});

assert.equal(contract.validateToken("apiKey", "bl_live_0123456789abcdef0123"), true);
assert.equal(contract.validateToken("apiKey", "short_bad_key"), false);
assert.equal(contract.assertWriter("#ordersTable", "ordersRenderer"), true);
assert.throws(() => contract.assertWriter("#ordersTable", "conflictingScript"), /slot_writer_conflict/);

// 2. Deterministic state machine bound to the contract's allowed message set
const ak = createAkasha();
const app = ak.program({
  init: { count: 0, status: "ready", events: [] },
  contract,
  subscriptions: {
    "alerts:ops": "FEED_EVENT"
  },
  update(model, msg) {
    if (msg.type === "INC") return { ...model, count: model.count + Number(msg.payload || 1) };
    if (msg.type === "SET_STATUS") return { ...model, status: String(msg.payload) };
    if (msg.type === "FEED_EVENT") return { ...model, events: model.events.concat([msg.payload]) };
    return model;
  }
});

app.dispatch("INC", 5);
app.dispatch("SET_STATUS", "live");
ak.publish("alerts:ops", { id: "ev-1", level: "info" });
assert.equal(app.getModel().count, 5);
assert.equal(app.getModel().status, "live");
assert.equal(app.getModel().events.length, 1);

// Undeclared message names fail closed immediately
assert.throws(() => app.dispatch("UNDECLARED_MUTATION", {}), /unknown_msg/);

// 3. End-to-end encrypted realtime pub-sub channel (AES-256-GCM)
const rtA = createRealtimeClient({ secret: "shared-channel-secret-2026", e2ee: true }, ak);
const rtB = createRealtimeClient({ secret: "shared-channel-secret-2026", e2ee: true }, ak);
const received = [];
const chB = rtB.subscribe("orders");
chB.bind("order.filled", (payload) => received.push(payload));
await rtA.trigger("orders", "order.filled", { orderId: "ord_901", qty: 12 });
await new Promise((r) => setTimeout(r, 25));
assert.equal(received.length, 1);
assert.equal(received[0].orderId, "ord_901");
rtA.disconnect();
rtB.disconnect();

// 4. Ephemeral KV & distributed lock client (Upstash / Redis HTTP compatible)
const kvLog = [];
const kv = createEphemeralClient({
  url: "https://api.blindlabs.ai",
  token: "demo_token",
  fetch: async (url, init) => {
    kvLog.push(url);
    const cmd = JSON.parse(init.body);
    return { ok: true, status: 200, json: async () => ({ result: cmd[0] === "LOCK" ? 42 : cmd }) };
  }
});
const fenceToken = await kv.lock("/jobs/reconcile", "worker-1", 15000);
assert.equal(fenceToken, 42);
await kv.set("session:user1", { role: "admin" }, { ex: 300 });
await kv.unlock("/jobs/reconcile", "worker-1", fenceToken);

// 5. React 18/19 useSyncExternalStore binding check
const hooks = createAkashaHooks({
  useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot) {
    assert.equal(typeof subscribe, "function");
    assert.equal(typeof getServerSnapshot, "function");
    return getSnapshot();
  }
}, ak);
ak.setSignal("metrics:latency_ms", 1.8);
const latency = hooks.useAkashaSignal("metrics:latency_ms", 0);
assert.equal(latency, 1.8);

app.destroy();
console.log(JSON.stringify({
  ok: true,
  contractEnforced: true,
  programModel: app.getModel(),
  encryptedRealtimeDelivered: received.length,
  kvCalls: kvLog.length,
  reactSignalValue: latency
}, null, 2));
