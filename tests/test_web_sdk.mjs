import assert from "node:assert/strict";
import {
  BlindCrypto,
  BlindCoreClient,
  BlindSignClient,
  BlindFeedClient,
  BlindMailClient,
  PaymentRequiredError
} from "../js/blindcore-web.js";

function makeMockFetch(handler) {
  const calls = [];
  const fn = async (url, init = {}) => {
    let body = undefined;
    if (init.body !== undefined) {
      try {
        body = JSON.parse(init.body);
      } catch {
        body = init.body;
      }
    }
    calls.push({ url, method: init.method || "GET", headers: init.headers || {}, body });
    const res = await handler(url, init, calls.length);
    const status = res.status ?? 200;
    const headersMap = new Map(
      Object.entries(res.headers || {}).map(([k, v]) => [k.toLowerCase(), v])
    );
    const textBody = res.body !== undefined ? JSON.stringify(res.body) : "";
    return {
      ok: status >= 200 && status < 300,
      status,
      headers: { get: (k) => headersMap.get(k.toLowerCase()) || null },
      async json() {
        return res.body;
      },
      async text() {
        return textBody;
      }
    };
  };
  fn.calls = calls;
  return fn;
}

async function runTests() {
  // 1. PAD2 power-of-2 sizing and roundtrip
  {
    const sample = "BlindCore zero-knowledge payload";
    const padded = BlindCrypto.pad2(sample, 256);
    assert.equal(padded.length, 256);
    assert.equal(padded.length & (padded.length - 1), 0);
    const unpadded = BlindCrypto.unpad2(padded);
    assert.equal(BlindCrypto.decodeUtf8(unpadded), sample);

    const big = new Uint8Array(300).fill(0x42);
    const paddedBig = BlindCrypto.pad2(big, 256);
    assert.equal(paddedBig.length, 512);
    assert.deepEqual(BlindCrypto.unpad2(paddedBig), big);
  }

  // 2. AES-256-GCM roundtrip + tamper knockout
  {
    const key = BlindCrypto.generateAesKey();
    assert.equal(key.length, 32);
    const msg = "Confidential agreement #42";
    const env = await BlindCrypto.encryptAesGcm(msg, key, { pad: true });
    assert.equal(env.alg, "AES-256-GCM");
    assert.equal(env.pad, "PAD2");

    const plain = await BlindCrypto.decryptAesGcm(env, key);
    assert.equal(BlindCrypto.decodeUtf8(plain), msg);

    // Tamper knockout: flip 1 byte in ciphertext
    const ctBytes = BlindCrypto.fromBase64Url(env.ciphertext);
    ctBytes[0] ^= 0xff;
    const tampered = { ...env, ciphertext: BlindCrypto.toBase64Url(ctBytes) };
    await assert.rejects(() => BlindCrypto.decryptAesGcm(tampered, key));
  }

  // 3. CNSA 1.0 ECDSA P-384 default sign/verify + 1-bit tamper knockout
  {
    const kp = await BlindCrypto.generateSigningKeyPair();
    assert.equal(kp.publicJwk.crv, "P-384");
    assert.equal(kp.privateJwk.crv, "P-384");
    assert.notEqual(kp.publicJwk.crv, "P-256");

    const payload = "envelope-123:deadbeef";
    const sig = await BlindCrypto.signBytes(kp.privateKey, payload);
    const sigBytes = BlindCrypto.fromBase64Url(sig);
    assert.equal(sigBytes.length, 96);
    assert.equal(await BlindCrypto.verifyBytes(kp.publicKey, payload, sig), true);
    assert.equal(await BlindCrypto.verifyBytes(kp.publicJwk, payload, sig), true);

    const sigFromJwk = await BlindCrypto.signBytes(kp.privateJwk, payload);
    assert.equal(BlindCrypto.fromBase64Url(sigFromJwk).length, 96);
    assert.equal(await BlindCrypto.verifyBytes(kp.publicJwk, payload, sigFromJwk), true);

    // 1-bit tamper knockouts (payload and signature)
    assert.equal(await BlindCrypto.verifyBytes(kp.publicKey, payload + "!", sig), false);
    const badSig = new Uint8Array(sigBytes);
    badSig[0] ^= 0x01;
    assert.equal(await BlindCrypto.verifyBytes(kp.publicKey, payload, badSig), false);

    // Legacy ECDSA P-256 backward compatibility (64-byte sig, SHA-256 auto-detect)
    const kp256 = await BlindCrypto.generateSigningKeyPair({ curve: "P-256" });
    assert.equal(kp256.publicJwk.crv, "P-256");
    const sig256 = await BlindCrypto.signBytes(kp256.privateJwk, payload);
    assert.equal(BlindCrypto.fromBase64Url(sig256).length, 64);
    assert.equal(await BlindCrypto.verifyBytes(kp256.publicKey, payload, sig256), true);
    assert.equal(await BlindCrypto.verifyBytes(kp256.publicJwk, payload, sig256), true);
    assert.equal(await BlindCrypto.verifyBytes(kp256.publicKey, payload + "!", sig256), false);

    // Cross-curve signature must fail verification
    assert.equal(await BlindCrypto.verifyBytes(kp.publicKey, payload, sig256), false);
  }

  // 4. CNSA 1.0 ECDH P-384 default shared secret + legacy P-256 + fail-closed knockouts
  {
    const alice = await BlindCrypto.generateEcdhKeyPair();
    const bob = await BlindCrypto.generateEcdhKeyPair();
    assert.equal(alice.publicJwk.crv, "P-384");
    assert.equal(bob.publicJwk.crv, "P-384");
    assert.notEqual(alice.publicJwk.crv, "P-256");

    const secretAlice = await BlindCrypto.deriveSharedKey(alice.privateKey, bob.publicJwk, "dm-v1");
    const secretBob = await BlindCrypto.deriveSharedKey(bob.privateKey, alice.publicJwk, "dm-v1");
    assert.deepEqual(secretAlice, secretBob);
    assert.equal(secretAlice.length, 32);

    const saltedAlice = await BlindCrypto.deriveSharedKey(alice.privateKey, bob.publicKey, "dm-v1", "salt-v1");
    const saltedBob = await BlindCrypto.deriveSharedKey(bob.privateJwk, alice.publicJwk, "dm-v1", "salt-v1");
    assert.deepEqual(saltedAlice, saltedBob);
    assert.equal(saltedAlice.length, 32);
    assert.notDeepEqual(saltedAlice, secretAlice);

    const dmEnv = await BlindCrypto.encryptAesGcm("Meet at 09:00 UTC", secretAlice, { pad: true });
    const dmPlain = BlindCrypto.decodeUtf8(await BlindCrypto.decryptAesGcm(dmEnv, secretBob));
    assert.equal(dmPlain, "Meet at 09:00 UTC");

    // Legacy ECDH P-256 backward compatibility (HKDF-SHA-256 auto-detect)
    const alice256 = await BlindCrypto.generateEcdhKeyPair({ curve: "P-256" });
    const bob256 = await BlindCrypto.generateEcdhKeyPair({ curve: "P-256" });
    assert.equal(alice256.publicJwk.crv, "P-256");
    const secretAlice256 = await BlindCrypto.deriveSharedKey(alice256.privateJwk, bob256.publicJwk, "dm-v1");
    const secretBob256 = await BlindCrypto.deriveSharedKey(bob256.privateKey, alice256.publicKey, "dm-v1");
    assert.deepEqual(secretAlice256, secretBob256);
    assert.equal(secretAlice256.length, 32);

    const dm256Env = await BlindCrypto.encryptAesGcm("Legacy P-256 DM", secretAlice256, { pad: true });
    const dm256Plain = BlindCrypto.decodeUtf8(await BlindCrypto.decryptAesGcm(dm256Env, secretBob256));
    assert.equal(dm256Plain, "Legacy P-256 DM");

    // Fail-closed knockouts: curve mismatch & unsupported curves
    await assert.rejects(() => BlindCrypto.deriveSharedKey(alice.privateKey, bob256.publicJwk));
    await assert.rejects(() => BlindCrypto.deriveSharedKey(alice256.privateKey, bob.publicKey));
    await assert.rejects(() => BlindCrypto.generateSigningKeyPair({ curve: "P-192" }));
    await assert.rejects(() => BlindCrypto.generateSigningKeyPair({ curve: "P-521" }));
    await assert.rejects(() => BlindCrypto.generateSigningKeyPair({ curve: "" }));
    await assert.rejects(() => BlindCrypto.generateEcdhKeyPair({ curve: "secp256k1" }));
    await assert.rejects(() => BlindCrypto.importSigningPublicKey({ ...alice.publicJwk, crv: "P-192" }));
    await assert.rejects(() => BlindCrypto.importEcdhPublicKey({ ...alice.publicJwk, crv: "P-521" }));
  }

  // 5. SHA-256 known vector
  {
    const hex = await BlindCrypto.sha256Hex("abc");
    assert.equal(
      hex,
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
  }

  // 6. BlindCoreClient + HTTP 402 (x402 v2 / L402 / sBTC) automatic retry hook
  {
    const mockFetch = makeMockFetch((url, init, attempt) => {
      if (attempt === 1) {
        return {
          status: 402,
          headers: {
            "WWW-Authenticate": 'L402 macaroon="mac1", invoice="lnbc1"',
            "X-Payment-Required": "x402-v2"
          },
          body: { x402Version: 2, sbtcAddress: "SP2EXAMPLE" }
        };
      }
      assert.equal(init.headers["X-PAYMENT"], "proof-xyz");
      return { status: 200, body: { rows: [{ id: 1 }] } };
    });

    let seenProtocols = [];
    const core = new BlindCoreClient({
      token: "demo-tok",
      fetchImpl: mockFetch,
      onPaymentRequired: async (challenge) => {
        seenProtocols = challenge.protocols;
        return { "X-PAYMENT": "proof-xyz" };
      }
    });
    assert.equal(core.baseUrl, "https://api.blindlabs.ai");

    const res = await core.queryJsonb("events", { type: "click" });
    assert.deepEqual(res, { rows: [{ id: 1 }] });
    assert.deepEqual(seenProtocols, ["x402", "L402", "sBTC"]);
    assert.equal(mockFetch.calls.length, 2);
    assert.equal(mockFetch.calls[0].url, "https://api.blindlabs.ai/v1/jsonb/query");

    // Without hook, 402 throws PaymentRequiredError & parses PAYMENT-REQUIRED + X-Stacks-Payment-Required
    // while NOT reporting L402 when extensions.lightning_l402.enabled is false
    const live402Fetch = makeMockFetch(() => ({
      status: 402,
      headers: {
        "PAYMENT-REQUIRED": "eyJ4NDAyVmVyc2lvbiI6Mn0=",
        "X-Stacks-Payment-Required": "eyJuZXR3b3JrIjoic3RhY2tzOm1haW5uZXQifQ=="
      },
      body: {
        x402Version: 2,
        extensions: {
          lightning_l402: { enabled: false, invoice: "", macaroon: "", paymentHash: "", sats: 2 },
          stacks_sbtc: { network: "stacks:mainnet", amountSats: 2 }
        }
      }
    }));
    const coreNoHook = new BlindCoreClient({ fetchImpl: live402Fetch });
    let caughtErr = null;
    try {
      await coreNoHook.queryBlindJsonb({ table: "t", op: "CONTAINS" });
    } catch (err) {
      caughtErr = err;
    }
    assert.ok(caughtErr instanceof PaymentRequiredError);
    assert.deepEqual(caughtErr.challenge.protocols, ["x402", "sBTC"]);
    assert.equal(caughtErr.challenge.paymentRequired, "eyJ4NDAyVmVyc2lvbiI6Mn0=");
    assert.equal(caughtErr.challenge.xPaymentRequired, "eyJ4NDAyVmVyc2lvbiI6Mn0=");
    assert.equal(caughtErr.challenge.stacksPaymentRequired, "eyJuZXR3b3JrIjoic3RhY2tzOm1haW5uZXQifQ==");
    assert.equal(live402Fetch.calls[0].url, "https://api.blindlabs.ai/api/v1/blind/jsonb/query");

    // Live /api/v1/query?format=json helper with PAYMENT-SIGNATURE retry
    const sqlFetch = makeMockFetch((url, init, attempt) => {
      if (attempt === 1) {
        return {
          status: 402,
          headers: { "PAYMENT-REQUIRED": "eyJ4NDAyVmVyc2lvbiI6Mn0=" },
          body: { x402Version: 2, extensions: { lightning_l402: { enabled: true } } }
        };
      }
      assert.equal(init.headers["PAYMENT-SIGNATURE"], "x402-sig-ok");
      return { status: 200, body: { rows: [[1]] } };
    });
    let sqlProtocols = [];
    const coreSql = new BlindCoreClient({
      fetchImpl: sqlFetch,
      onPaymentRequired: async (ch) => {
        sqlProtocols = ch.protocols;
        return { "PAYMENT-SIGNATURE": "x402-sig-ok" };
      }
    });
    const sqlRes = await coreSql.queryJson("SELECT 1");
    assert.deepEqual(sqlRes, { rows: [[1]] });
    assert.deepEqual(sqlProtocols, ["x402", "L402"]);
    assert.equal(sqlFetch.calls[0].url, "https://api.blindlabs.ai/api/v1/query?format=json");
  }

  // 7. BlindSignClient, BlindFeedClient, BlindMailClient request construction
  {
    const mockFetch = makeMockFetch((url) => {
      if (url.endsWith("/v1/sign/envelopes")) return { status: 201, body: { envelope_id: "env_99" } };
      if (url.endsWith("/v1/vault/shares")) return { status: 201, body: { share_id: "sh_77" } };
      return { status: 200, body: { ok: true } };
    });
    const core = new BlindCoreClient({ fetchImpl: mockFetch });
    const sign = new BlindSignClient(core);
    const feed = new BlindFeedClient(core);
    const mail = new BlindMailClient(core);

    const kp = await BlindCrypto.generateSigningKeyPair();
    assert.equal(kp.publicJwk.crv, "P-384");
    const envRes = await sign.createEnvelope({
      fileBytes: "NDA contents",
      fileName: "nda.txt",
      title: "NDA",
      signers: ["alice@example.com"],
      signingPrivateKey: kp.privateKey
    });
    assert.equal(envRes.envelopeId, "env_99");
    assert.match(envRes.inviteLink, /^https:\/\/blindlabs\.ai\/sign\/#env=env_99&k=[A-Za-z0-9_-]+$/);
    assert.equal(BlindCrypto.fromBase64Url(mockFetch.calls[0].body.signature).length, 96);

    await sign.countersignEnvelope({
      envelopeId: "env_99",
      digestHex: envRes.digestHex,
      signingPrivateKey: kp.privateKey,
      signerId: "alice"
    });
    await sign.shredEnvelope("env_99");
    await sign.storeVaultItem({ itemBytes: "secret-key", label: "backup" });
    const shareRes = await sign.createTempShare({ itemId: "item_1", keyBase64Url: envRes.keyBase64Url });
    assert.match(shareRes.shareLink, /^https:\/\/blindlabs\.ai\/sign\/#share=sh_77&k=/);

    const aliceEcdh = await BlindCrypto.generateEcdhKeyPair();
    const bobEcdh = await BlindCrypto.generateEcdhKeyPair();
    assert.equal(aliceEcdh.publicJwk.crv, "P-384");
    assert.equal(bobEcdh.publicJwk.crv, "P-384");
    await feed.registerProfile({
      handle: "alice",
      displayName: "Alice",
      signingPublicJwk: kp.publicJwk,
      ecdhPublicJwk: aliceEcdh.publicJwk
    });
    await feed.createSignedPost({ authorId: "alice", body: "Hello ZK world", signingPrivateKey: kp.privateKey });
    await feed.sendEncryptedDm({
      senderId: "alice",
      recipientId: "bob",
      plaintext: "Secret DM",
      senderEcdhPrivateKey: aliceEcdh.privateKey,
      recipientEcdhPublicKey: bobEcdh.publicJwk
    });
    await feed.createGroup({ name: "Core", creatorId: "alice" });
    await feed.addGroupMember({ groupId: "g1", memberId: "bob", wrappedGroupKey: { alg: "AES-256-GCM", pad: "PAD2", iv: "a", ciphertext: "b" } });
    await feed.removeGroupMemberAndRotate({ groupId: "g1", removeMemberId: "bob", rotatedWrappedKeys: {} });
    await feed.grantTempGroupAccess({ groupId: "g1", guestId: "carol", wrappedGroupKey: { alg: "AES-256-GCM", pad: "PAD2", iv: "a", ciphertext: "b" } });
    await feed.submitDatingSwipe({ actorId: "alice", targetId: "bob", direction: "right" });

    await mail.sendMail({ from: "a@example.com", to: "b@example.com", subject: "Hi", body: "Hello" });
    await mail.requestMagicLink({ email: "a@example.com", redirectUrl: "https://app.example.com" });
    await mail.verifyMagicLink({ token: "tok123" });
    await mail.getDnsRecords("example.com");

    assert.equal(mockFetch.calls.length, 17);
  }

  // 8. BlindCoreClient L1/L2 opaque encrypted schema & oblivious query endpoints
  {
    const mockFetch = makeMockFetch((url, init) => {
      if (url.endsWith("/api/v1/blind/opaque/table") && init.method === "POST") {
        return { status: 200, body: { ok: true, table_handle: "t_deadbeef", k_cols: 4, plaintext_stored: false } };
      }
      if (url.endsWith("/api/v1/blind/opaque/table?handle=t_deadbeef") && init.method === "GET") {
        return { status: 200, body: { table_handle: "t_deadbeef", k_cols: 4, schema_blob_hex: "aa" } };
      }
      if (url.endsWith("/api/v1/blind/opaque/ingest")) {
        return { status: 200, body: { ok: true, table_handle: "t_deadbeef", chunk_idx: 0 } };
      }
      if (url.endsWith("/api/v1/blind/opaque/query")) {
        return { status: 200, body: { ok: true, cols_touched: 4, ct_result_hex: "bb" } };
      }
      return { status: 404, body: { error: "unexpected" } };
    });
    const core = new BlindCoreClient({ baseUrl: "http://127.0.0.1:3001", token: "zk-tok", fetchImpl: mockFetch });
    const created = await core.createBlindOpaqueTable({ table_handle: "t_deadbeef", k_cols: 4, schema_blob_hex: "aa", rlk_hex: "cc" });
    assert.equal(created.plaintext_stored, false);
    const meta = await core.getBlindOpaqueTable("t_deadbeef");
    assert.equal(meta.k_cols, 4);
    const ing = await core.ingestBlindOpaque({ table_handle: "t_deadbeef", chunk_idx: 0, col_cts_hex: ["00", "01", "02", "03"] });
    assert.equal(ing.chunk_idx, 0);
    const q = await core.queryBlindOpaque({ table_handle: "t_deadbeef", query_cts_hex: ["10", "11", "12", "13"] });
    assert.equal(q.cols_touched, 4);
    assert.equal(mockFetch.calls.length, 4);
    assert.notEqual(mockFetch.calls[0].url, mockFetch.calls[3].url);
  }

  console.log("ALL_WEB_SDK_TESTS_PASSED (8 suites, 0 failures)");
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
