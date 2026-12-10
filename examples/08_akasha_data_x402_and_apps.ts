/**
 * Example 08: TypeScript End-to-End Walkthrough (Maat Akasha Default SDK)
 *
 * Demonstrates full static typing with js/maat-akasha.d.ts across:
 *   - Typed client contracts (defineContract)
 *   - Caller-only encrypted RPC & zero-key vaults (createBlindClient)
 *   - SQL, BlindJSONB, BlindOpaque, Assets & HTTP 402 payment negotiation (createDataClient)
 *   - Zero-knowledge e-signatures, signed feeds, and transactional mail helpers
 *   - WebCrypto AES-256-GCM + PAD2 + ECDSA P-384 + ECDH P-384 (Crypto)
 */
import {
  Crypto,
  PaymentRequiredError,
  createBlindClient,
  createDataClient,
  createFeedClient,
  createMailClient,
  createSignClient,
  defineContract,
  type BlindClient,
  type ClientContract,
  type DataClient,
  type PaymentChallenge
} from "../js/maat-akasha.mjs";

interface PrivateNote extends Record<string, unknown> {
  title: string;
  content: string;
  tags: string[];
}

export async function runTypedWorkflow(apiToken: string, deviceSecret: string): Promise<void> {
  // 1. Typed runtime + compile-time contract
  const contract: ClientContract = defineContract({
    tokens: {
      apiKey: { prefix: "bl_live_", minLength: 24, maxLength: 72, pattern: "^bl_live_[0-9a-f]+$" }
    },
    messages: ["SYNC_VAULT", "ASK_AI"],
    writers: { "#resultsPanel": "resultsController" },
    e2eeRequired: true
  });

  if (!contract.validateToken("apiKey", apiToken)) {
    throw new Error("Invalid API key format");
  }

  // 2. Unified data client with automatic HTTP 402 negotiation (x402 v2 / L402 / sBTC)
  const data: DataClient = createDataClient({
    baseUrl: "https://api.blindlabs.ai",
    token: apiToken,
    onPaymentRequired: async (challenge: PaymentChallenge) => {
      console.log("HTTP 402 rails:", challenge.protocols);
      return null;
    }
  });

  // 3. Caller-only encrypted queries & zero-key personal document vault
  const blind: BlindClient = createBlindClient({
    url: "https://blindlabs.ai/ai/api/blind",
    token: apiToken,
    vaultSecret: deviceSecret,
    vaultNamespace: "org-alpha"
  });

  await blind.upsertZeroKeyDoc<PrivateNote>("personal_kb", "q4-plan", {
    title: "Q4 Architecture Plan",
    content: "Migrate public JS/TS clients to Maat Akasha ESM.",
    tags: ["sdk", "typescript"]
  });

  const answer = await blind.askEncrypted("Summarize our Q4 architecture plan");
  console.log("Verified receipt:", answer._blind?.receipt_sha256);

  // 4. Client-side AES-256-GCM + PAD2 encryption and ECDSA P-384 signing
  const aesKey = Crypto.generateAesKey();
  const sealed = await Crypto.encryptAesGcm("Confidential NDA", aesKey, { pad: true });
  const signer = await Crypto.generateSigningKeyPair({ curve: "P-384" });
  const sig = await Crypto.signBytes(signer.privateKey, sealed.ciphertext);
  const valid = await Crypto.verifyBytes(signer.publicKey, sealed.ciphertext, sig);
  console.log("Signature verified:", valid);

  // 5. Composable Sign, Feed, and Mail clients over the same DataClient
  const sign = createSignClient(data);
  const feed = createFeedClient(data);
  const mail = createMailClient(data);
  void sign;
  void feed;
  void mail;

  try {
    await data.queryJson("SELECT 1");
  } catch (err) {
    if (err && typeof err === "object" && "status" in err && (err as { status: number }).status === 402) {
      const payErr = err as ReturnType<typeof PaymentRequiredError>;
      console.log("Payment required:", payErr.challenge.protocols);
    }
  }
}
