#!/usr/bin/env node
/**
 * Comprehensive verification suite for the default Maat Akasha TypeScript/JavaScript SDK
 * in blindcore-sdk (js/maat-akasha.mjs, js/maat-akasha.d.ts, js/blindcore-web.js,
 * package.json, and runnable examples 06..08).
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");

const akashaMod = await import(path.join(repoRoot, "js", "maat-akasha.mjs"));
const legacyMod = await import(path.join(repoRoot, "js", "blindcore-web.js"));

// 1. package.json default ESM + TypeScript entry verification
const pkg = JSON.parse(fs.readFileSync(path.join(repoRoot, "package.json"), "utf8"));
assert.equal(pkg.type, "module");
assert.equal(pkg.main, "./js/maat-akasha.mjs");
assert.equal(pkg.types, "./js/maat-akasha.d.ts");
assert.equal(pkg.exports["."].import, "./js/maat-akasha.mjs");
assert.equal(pkg.exports["."].types, "./js/maat-akasha.d.ts");
assert.equal(pkg.exports["./legacy"].import, "./js/blindcore-web.js");

// 2. Runtime <-> TypeScript .d.ts export parity
const dts = fs.readFileSync(path.join(repoRoot, "js", "maat-akasha.d.ts"), "utf8");
const requiredExports = [
  "BLIND_PROTOCOL", "BLIND_ALG", "CodecTag", "Crypto", "akasha",
  "createAkasha", "createBlindClient", "createDataClient", "createSignClient",
  "createFeedClient", "createMailClient", "createAkashaHooks",
  "createRealtimeClient", "createEphemeralClient", "defineContract",
  "deriveVaultKeys", "deriveContainmentTokenHex", "derivePathTokenHex",
  "shredBlindTerms", "sealZeroKeyDoc", "unsealZeroKeyDoc",
  "configureZrans", "loadZrans", "getZransStatus",
  "compressZrans", "decompressZrans", "compressWithZrans", "decompressWithZrans",
  "sealEnvelope", "unsealEnvelope",
  "PaymentRequiredError", "parsePaymentChallenge"
];
for (const name of requiredExports) {
  assert.ok(name in akashaMod, "missing runtime export in maat-akasha.mjs: " + name);
  assert.ok(dts.includes(name), "missing TypeScript declaration in maat-akasha.d.ts: " + name);
}

// 3. Backwards compatibility: blindcore-web.js keeps legacy classes AND re-exports Akasha
for (const legacySym of ["BlindCoreClient", "BlindSignClient", "BlindFeedClient", "BlindMailClient", "BlindCrypto"]) {
  assert.ok(legacySym in legacyMod, "missing legacy export: " + legacySym);
}
for (const bridgeSym of ["createAkasha", "createBlindClient", "createDataClient", "defineContract", "deriveVaultKeys"]) {
  assert.ok(bridgeSym in legacyMod, "missing Akasha re-export in blindcore-web.js: " + bridgeSym);
}

// 4. Static hygiene: 100% 7-bit ASCII, zero unsafe DOM sinks, zero internal jargon in new public files
const CHECK_FILES = [
  "package.json",
  "pyproject.toml",
  "js/maat-akasha.mjs",
  "js/maat-akasha.d.ts",
  "native/zero_rans_bridge/Cargo.toml",
  "native/zero_rans_bridge/src/lib.rs",
  "python/blindcore/_aead.py",
  "python/blindcore/zrans.py",
  "scripts/build_zero_rans.sh",
  "scripts/package_python_wheel.py",
  ".github/workflows/build-and-release-sdk.yml",
  "examples/06_akasha_encrypted_vault_and_rpc.mjs",
  "examples/07_akasha_typed_app_contracts.mjs",
  "examples/08_akasha_data_x402_and_apps.ts",
  "examples/custom-frontend.html"
];
const FORBIDDEN_SINK = "inner" + "HTML";
const FORBIDDEN_JARGON = ["ontology", "platonic", "topos", "alethon", "transcendental"];
for (const rel of CHECK_FILES) {
  const txt = fs.readFileSync(path.join(repoRoot, rel), "utf8");
  assert.equal(/[^\x00-\x7F]/.test(txt), false, rel + " must be 100% 7-bit ASCII");
  assert.equal(txt.includes(FORBIDDEN_SINK), false, rel + " must not use unsafe DOM sink");
  const low = txt.toLowerCase();
  for (const term of FORBIDDEN_JARGON) {
    assert.equal(low.includes(term), false, rel + " must not contain internal jargon: " + term);
  }
}

// 5. Execute runnable JS/ESM examples end-to-end
const out06 = execFileSync(process.execPath, [path.join(repoRoot, "examples", "06_akasha_encrypted_vault_and_rpc.mjs")], {
  encoding: "utf8",
  timeout: 15000
});
const res06 = JSON.parse(out06);
assert.equal(res06.zeroPlaintextOnWire, true);
assert.equal(res06.decryptedTitle, "Enterprise Cluster Pricing");
assert.equal(res06.receiptPrefix.length, 16);

const out07 = execFileSync(process.execPath, [path.join(repoRoot, "examples", "07_akasha_typed_app_contracts.mjs")], {
  encoding: "utf8",
  timeout: 15000
});
const res07 = JSON.parse(out07);
assert.equal(res07.ok, true);
assert.equal(res07.contractEnforced, true);
assert.equal(res07.encryptedRealtimeDelivered, 1);
assert.equal(res07.reactSignalValue, 1.8);

// 6. Bundled primary zero-rans WASM32 verification (auto-loaded offline in Node.js)
{
  const ok = await akashaMod.loadZrans();
  assert.equal(ok, true, "bundled js/zero_rans_bytes.wasm must auto-load");
  const st = akashaMod.getZransStatus();
  assert.equal(st.enabled, true);
  assert.equal(st.loaded, true);
  assert.equal(st.source, "bundled-wasm");

  const sampleObj = Array.from({ length: 128 }, (_, i) => ({
    table: "telemetry",
    node: "edge-" + (i % 4),
    seq: 1000 + i,
    ok: true
  }));
  const raw = new TextEncoder().encode(JSON.stringify(sampleObj));
  const rawB = new TextEncoder().encode(JSON.stringify(sampleObj).replace("edge-0", "edge-9"));

  const compMax = await akashaMod.compressZrans(raw, "max_ratio");
  const compFast = await akashaMod.compressZrans(raw, "fast");
  const compB = await akashaMod.compressZrans(rawB, "max_ratio");
  assert.equal(Buffer.from(compMax.subarray(0, 5)).toString("ascii"), "ZRANS");
  assert.notEqual(Buffer.compare(Buffer.from(compMax), Buffer.from(compB)), 0);
  assert.ok(compMax.length < raw.length / 8, "zero-rans must compress structured JSON >8x");
  assert.deepEqual(await akashaMod.decompressZrans(compMax), raw);
  assert.deepEqual(await akashaMod.decompressZrans(compFast), raw);

  const aesKey = await globalThis.crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
  );
  const sealed = await akashaMod.sealEnvelope(raw, aesKey, "aad-test");
  assert.equal(sealed.stage, "agql+zero-rans-wasm+aes-256-gcm");
  assert.ok(sealed.wire.length < raw.length / 6, "compressed E2EE envelope must be >6x smaller");
  assert.equal(Buffer.from(sealed.wire).includes(Buffer.from("telemetry")), false);
  const opened = await akashaMod.unsealEnvelope(sealed.wire, aesKey, "aad-test");
  assert.deepEqual(opened.payload, raw);
}

console.log("ALL_AKASHA_SDK_TESTS_PASSED (6 suites, 0 failures)");
