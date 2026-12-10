#!/usr/bin/env node
/**
 * Example 06: Maat Akasha End-to-End Encrypted Vault & Caller-Only RPC (Zero Dependencies)
 *
 * Demonstrates:
 *   1. Client-side Zero-Key document vault: encrypts notes locally with AES-256-GCM
 *      and indexes them using keyed HMAC-SHA256 containment tokens.
 *   2. Caller-only encrypted queries (ephemeral P-256 ECDH + HKDF-SHA256):
 *      the request has zero plaintext fields on the wire, and the server seals
 *      the response strictly to this request's ephemeral P-256 public key.
 *   3. Cryptographic receipt verification and counterfactual wrong-key rejection.
 *
 * Usage:
 *   node examples/06_akasha_encrypted_vault_and_rpc.mjs                # local loopback demo
 *   node examples/06_akasha_encrypted_vault_and_rpc.mjs --live https://blindlabs.ai/ai/api/blind
 */
import assert from "node:assert/strict";
import {
  BLIND_PROTOCOL,
  createAkasha,
  createBlindClient,
  deriveVaultKeys,
  sealZeroKeyDoc,
  unsealZeroKeyDoc
} from "../js/maat-akasha.mjs";

async function runLocalDemo() {
  const ak = createAkasha();
  const subtle = globalThis.crypto.subtle;
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  // Ephemeral server P-256 keypair (simulating the remote encrypted query endpoint)
  const serverKp = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const srvRaw = await subtle.exportKey("jwk", serverKp.publicKey);
  const srvPubJwk = { kty: "EC", crv: "P-256", x: srvRaw.x, y: srvRaw.y };
  const serverKeyId = "demo_srv_key_001";
  const opaqueVault = new Map();
  const capturedWire = [];

  async function sha256CtrXor(keyBytes, nonce, data) {
    const out = new Uint8Array(data.length);
    const ctrBuf = new Uint8Array(4);
    const dv = new DataView(ctrBuf.buffer);
    let ctr = 0;
    for (let off = 0; off < data.length; off += 32) {
      dv.setUint32(0, ctr >>> 0, false);
      const ks = new Uint8Array(await subtle.digest("SHA-256", Buffer.concat([keyBytes, nonce, ctrBuf])));
      const end = Math.min(data.length, off + 32);
      for (let i = off; i < end; i += 1) out[i] = data[i] ^ ks[i - off];
      ctr += 1;
    }
    return out;
  }

  async function hkdf(ikm, salt, info, len) {
    const sKey = await subtle.importKey("raw", salt, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const prk = new Uint8Array(await subtle.sign("HMAC", sKey, ikm));
    const prkKey = await subtle.importKey("raw", prk, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const out = new Uint8Array(len);
    let prev = new Uint8Array(0);
    let off = 0;
    let ctr = 1;
    while (off < len) {
      prev = new Uint8Array(await subtle.sign("HMAC", prkKey, Buffer.concat([prev, info, Uint8Array.of(ctr)])));
      const take = Math.min(prev.length, len - off);
      out.set(prev.subarray(0, take), off);
      off += take;
      ctr += 1;
    }
    return out;
  }

  const loopbackFetch = async (url, init) => {
    if (url.endsWith("/pubkey")) {
      return {
        ok: true,
        status: 200,
        json: async () => ({ ok: true, protocol: BLIND_PROTOCOL, key_id: serverKeyId, server_ecdh_jwk: srvPubJwk })
      };
    }
    const wireReq = JSON.parse(init.body);
    assert.equal(Object.prototype.hasOwnProperty.call(wireReq, "prompt"), false);

    // Server unseals request using its P-256 private key + caller ephemeral public key
    const cPub = await subtle.importKey("jwk", wireReq.client_pub_jwk, { name: "ECDH", namedCurve: "P-256" }, false, []);
    const sharedX = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: cPub }, serverKp.privateKey, 256));
    const nonceReq = new Uint8Array(Buffer.from(wireReq.nonce_req_b64, "base64"));
    const frame = ak.decodeAgqlFrame(new Uint8Array(Buffer.from(wireReq.envelope_b64, "base64")));
    const ct = frame.payload.subarray(16, frame.payload.length - 32);
    const reqOkm = await hkdf(sharedX, nonceReq, enc.encode("MAAT-BLIND-SQL-REQ-V1:" + serverKeyId), 64);
    const reqObj = JSON.parse(dec.decode(await sha256CtrXor(reqOkm.subarray(0, 32), nonceReq, ct)));

    let respObj;
    if (reqObj.op === "BLIND_JSONB_UPSERT") {
      // Server stores ONLY opaque ciphertext blob + blind HMAC tokens
      opaqueVault.set(reqObj.doc_id_tok_hex, reqObj);
      respObj = { ok: true, stored: true, doc_id_tok_hex: reqObj.doc_id_tok_hex };
    } else {
      const hits = [];
      for (const rec of opaqueVault.values()) {
        if ((reqObj.blind_tokens_hex || []).some((t) => (rec.tok_slots_hex || []).includes(t))) hits.push(rec);
      }
      respObj = { ok: true, answer: "Matched " + hits.length + " encrypted vault record(s).", blind_kb_blobs: hits };
    }

    // Server seals response strictly to the caller's ephemeral session key
    const nonceRes = new Uint8Array(16);
    globalThis.crypto.getRandomValues(nonceRes);
    const resOkm = await hkdf(sharedX, Buffer.concat([nonceReq, nonceRes]), enc.encode("MAAT-BLIND-SQL-RES-V1:" + serverKeyId), 64);
    const resPt = enc.encode(JSON.stringify(respObj));
    const resCt = await sha256CtrXor(resOkm.subarray(0, 32), nonceRes, resPt);
    const cThumb = wireReq.client_pub_jwk.x + "." + wireReq.client_pub_jwk.y;
    const aadRes = enc.encode(BLIND_PROTOCOL + "|RES|" + serverKeyId + "|" + cThumb);
    const macK = await subtle.importKey("raw", resOkm.subarray(32, 64), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const resTag = new Uint8Array(await subtle.sign("HMAC", macK, Buffer.concat([nonceRes, aadRes, resCt])));
    const hdr = new Uint8Array(11);
    hdr.set([0x41, 0x47, 0x51, 0x4c, 1, 3, 0], 0);
    new DataView(hdr.buffer).setUint32(7, resPt.length, true);
    const resFrame = Buffer.concat([hdr, nonceRes, resCt, resTag]);
    const receipt = Buffer.from(
      await subtle.digest("SHA-256", Buffer.concat([enc.encode("MAAT-BLIND-RECEIPT-V1:" + serverKeyId), nonceReq, nonceRes, resFrame]))
    ).toString("hex");
    const wireResp = {
      ok: true,
      protocol: BLIND_PROTOCOL,
      key_id: serverKeyId,
      nonce_res_b64: Buffer.from(nonceRes).toString("base64"),
      response_envelope_b64: resFrame.toString("base64"),
      receipt_sha256: receipt
    };
    capturedWire.push({ req: init.body, res: JSON.stringify(wireResp), wireResp });
    return { ok: true, status: 200, json: async () => wireResp };
  };

  // Client holds its own vault secret locally; server never sees it
  const client = createBlindClient({
    url: "https://loopback.local/api/blind",
    vaultSecret: "client-device-secret-2026",
    vaultNamespace: "team-demo",
    fetch: loopbackFetch
  }, ak);

  await client.upsertZeroKeyDoc("personal_kb", "deal-01", {
    title: "Enterprise Cluster Pricing",
    content: "Annual enterprise tier is 4800 USD per region with SLA 99.95%.",
    tags: ["pricing", "enterprise"]
  });

  const reply = await client.askEncrypted("What is our enterprise pricing tier?");
  assert.equal(reply.ok, true);
  assert.equal(reply.decrypted_blind_kb.length, 1);
  assert.ok(reply.decrypted_blind_kb[0].content.includes("4800 USD"));

  // Confirm zero plaintext leaked on either wire request or wire response
  for (const frame of capturedWire) {
    assert.equal(frame.req.includes("4800 USD"), false);
    assert.equal(frame.res.includes("4800 USD"), false);
  }

  // Counterfactual check: a different vault key cannot decrypt the stored blob
  const vkAlice = await deriveVaultKeys("client-device-secret-2026", "team-demo");
  const vkMallory = await deriveVaultKeys("wrong-secret-key", "team-demo");
  const sealed = await sealZeroKeyDoc(vkAlice, "personal_kb", "deal-02", { title: "Secret", content: "Top secret" }, "", ak);
  const opened = await unsealZeroKeyDoc(vkAlice, "personal_kb", sealed, ak);
  assert.equal(opened.content, "Top secret");
  await assert.rejects(() => unsealZeroKeyDoc(vkMallory, "personal_kb", sealed, ak));

  console.log(JSON.stringify({
    mode: "local_loopback",
    protocol: BLIND_PROTOCOL,
    zeroPlaintextOnWire: true,
    decryptedTitle: reply.decrypted_blind_kb[0].title,
    receiptPrefix: reply._blind.receipt_sha256.slice(0, 16)
  }, null, 2));
}

async function runLiveDemo(liveUrl) {
  const client = createBlindClient({
    url: liveUrl,
    headers: { "X-Chat-User": "sdk_example_demo" }
  });
  const reply = await client.askEncrypted("What color is the sky on a rainy day?", {
    extra: null
  });
  console.log(JSON.stringify({
    mode: "live_https",
    url: liveUrl,
    ok: reply.ok,
    receiptPrefix: reply._blind && reply._blind.receipt_sha256.slice(0, 16),
    answerPreview: String(reply.answer || "").slice(0, 160)
  }, null, 2));
}

const liveIdx = process.argv.indexOf("--live");
if (liveIdx !== -1 && process.argv[liveIdx + 1]) {
  await runLiveDemo(process.argv[liveIdx + 1]);
} else {
  await runLocalDemo();
}
