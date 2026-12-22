// Maat Akasha Unified TypeScript Definitions (Zero External Dependencies)
// Covers reactive state/signals, encrypted SQL & caller-only RPC, zero-key
// document vaults, HTTP 402 payment negotiation, typed client contracts,
// React 18/19 hooks, realtime channels, and ephemeral KV/scripts.

export type BytesInput = Uint8Array | ArrayBuffer | ArrayBufferView | string;
export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface CodecTagMap {
  readonly PlainUtf8: 0;
  readonly DictRleV1: 1;
  readonly ZransWrapped: 2;
  readonly E2eeSealed: 3;
}

export interface AgqlFrame {
  codec: number;
  flags: number;
  origLen: number;
  payload: Uint8Array;
}

export interface SealedWireResult {
  wire: Uint8Array;
  stage: string;
}

export interface BusOptions {
  /** Keep publish/subscribe local to this tab (ignore BroadcastChannel cross-tab sync). */
  local?: boolean;
}

export type SignalEvent<T = unknown> = {
  readonly topic: string;
  readonly payload: T;
  readonly fromBus: boolean;
} & (T extends Record<string, unknown> ? Readonly<Partial<T>> : unknown);

export interface ProgramSpec<TModel, TMsgType extends string = string, TPayload = unknown> {
  init: TModel | (() => TModel);
  update: (
    model: TModel,
    msg: { type: TMsgType; payload?: TPayload }
  ) => TModel | [TModel, ((dispatch: (type: TMsgType, payload?: TPayload) => TModel) => void) | null];
  view?: (model: TModel, dispatch: (type: TMsgType, payload?: TPayload) => TModel) => void;
  subscriptions?: Record<string, TMsgType>;
  contract?: { hasMessage(name: string): boolean };
}

export interface ProgramHandle<TModel, TMsgType extends string = string> {
  dispatch<TPayload = unknown>(msgName: TMsgType, payload?: TPayload): TModel;
  getModel(): TModel;
  getHistory(): Array<{ type: string; ts: number }>;
  destroy(): void;
}

export type ZransProfile = "max_ratio" | "fast";

export interface ZransOptions {
  enabled?: boolean;
  url?: string;
  fallbackUrl?: string;
  bytes?: BytesInput | null;
  profile?: ZransProfile;
}

export interface ZransStatus {
  readonly enabled: boolean;
  readonly loaded: boolean;
  readonly url: string;
  readonly source: string;
  readonly profile: ZransProfile;
}

export interface AkashaRuntime {
  installSidecar(spec: Record<string, unknown>): unknown;
  listSidecars(): Array<Record<string, unknown>>;
  subscribe<T = unknown>(topic: string, handler: (ev: SignalEvent<T>, payload: T) => void, opts?: BusOptions): () => void;
  publish<T = unknown>(topic: string, payload: T, opts?: BusOptions): void;
  setSignal<T = unknown>(key: string, value: T): T;
  getSignal<T = unknown>(key: string): T | undefined;
  bindSignal(el: HTMLElement, key: string): () => void;
  execute<T = unknown>(doc: string, vars?: Record<string, unknown>): Promise<{ data: T }>;
  program<TModel, TMsgType extends string = string>(spec: ProgramSpec<TModel, TMsgType>): ProgramHandle<TModel, TMsgType>;
  hydrate(container: ParentNode, prog?: ProgramHandle<unknown, string>): () => void;
  encodeAgqlOptimal(payload: BytesInput, flags?: number): Uint8Array;
  decodeAgqlFrame(wire: BytesInput): AgqlFrame;
  configureZrans(opts?: ZransOptions): ZransStatus;
  loadZrans(opts?: ZransOptions): Promise<boolean>;
  getZransStatus(): ZransStatus;
  compressZrans(payload: BytesInput, opts?: ZransProfile | { profile?: ZransProfile }): Promise<Uint8Array>;
  decompressZrans(wire: BytesInput, maxBytes?: number): Promise<Uint8Array>;
  compressWithZrans(payload: BytesInput, flags?: number): Promise<SealedWireResult>;
  decompressWithZrans(wire: BytesInput): Promise<AgqlFrame>;
  sealSecretAndUntrusted(secret: BytesInput, untrusted: BytesInput, opts?: { profile?: number | string; nonceSeed?: number | bigint | [number, number] }): Promise<Uint8Array>;
  openZpe2Pair(wire: BytesInput, maxBytes?: number): Promise<{ secret: Uint8Array; untrusted: Uint8Array }>;
  setTunnelDomain(domainLo: number, domainHi?: number): Promise<void>;
  domainTunnelEncode(domainLo: number, domainHi: number, payload: BytesInput): Promise<Uint8Array>;
  domainTunnelDecode(wire: BytesInput, maxBytes?: number): Promise<Uint8Array>;
  sealEnvelopeZpe2(secret: BytesInput, untrusted: BytesInput, aesKey: CryptoKey, aad?: BytesInput, opts?: { profile?: number | string; nonceSeed?: number | bigint | [number, number]; flags?: number }): Promise<SealedWireResult>;
  unsealEnvelopeZpe2(wire: BytesInput, aesKey: CryptoKey, aad?: BytesInput, maxBytes?: number): Promise<{ secret: Uint8Array; untrusted: Uint8Array }>;
  sealEnvelope(payload: BytesInput, aesKey: CryptoKey, aad?: BytesInput, flags?: number): Promise<SealedWireResult>;
  unsealEnvelope(wire: BytesInput, aesKey: CryptoKey, aad?: BytesInput): Promise<AgqlFrame>;
  readonly CodecTag: CodecTagMap;
}

export interface EcPublicJwk {
  kty: "EC";
  crv: "P-256" | "P-384";
  x: string;
  y: string;
}

export interface BlindPubkeyInfo {
  keyId: string;
  serverJwk: EcPublicJwk;
  protocol: string;
}

export interface BlindVaultKeys {
  readonly namespace: string;
  readonly aesKey: CryptoKey;
  readonly tokKey: Uint8Array;
  readonly pathKey: Uint8Array;
  readonly docIdKey: Uint8Array;
}

export interface ZeroKeyDocEnvelope {
  table: string;
  doc_id_tok_hex: string;
  version_ts_ns: number;
  tok_slots_hex: string[];
  sealed_blob_b64: string;
}

export interface BlindMetaReceipt {
  protocol: string;
  alg: string;
  key_id: string;
  receipt_sha256: string;
}

export type BlindResponse<T = Record<string, unknown>> = T & {
  ok?: boolean;
  _blind?: BlindMetaReceipt;
};

export interface BlindClientOptions {
  url: string;
  pubkeyPath?: string;
  queryPath?: string;
  token?: string;
  credentials?: RequestCredentials;
  headers?:
    | Record<string, string>
    | ((bodyStr: string, pathSuffix: string) => Record<string, string> | Promise<Record<string, string>>);
  fetch?: FetchLike;
  vaultKeys?: BlindVaultKeys;
  vaultSecret?: BytesInput;
  vaultNamespace?: string;
}

export interface BlindClient {
  readonly PROTOCOL: string;
  readonly ALG: string;
  fetchPubkey(force?: boolean): Promise<BlindPubkeyInfo>;
  sealRequest(queryObj: Record<string, unknown>, pubInfo: BlindPubkeyInfo): Promise<{
    wireBody: Record<string, unknown>;
    state: { keyId: string; sharedX: Uint8Array; nonceReq: Uint8Array; clientThumb: string };
  }>;
  unsealResponse<T = Record<string, unknown>>(
    wireResp: Record<string, unknown>,
    state: { keyId: string; sharedX: Uint8Array; nonceReq: Uint8Array; clientThumb: string }
  ): Promise<BlindResponse<T>>;
  query<T = Record<string, unknown>>(
    queryObj: Record<string, unknown>,
    extraHeaders?: Record<string, string>
  ): Promise<BlindResponse<T>>;
  blindSql<T = Record<string, unknown>>(
    op: string,
    table: string,
    params?: Record<string, unknown>,
    extraHeaders?: Record<string, string>
  ): Promise<BlindResponse<T>>;
  upsertZeroKeyDoc<TDoc extends Record<string, unknown>>(
    table: string,
    docId: string,
    docObj: TDoc,
    extraTerms?: string
  ): Promise<BlindResponse<{ stored: boolean; doc_id_tok_hex: string }>>;
  containsZeroKeyDocs<TDoc = Record<string, unknown>>(
    table: string,
    queryTextOrTerms: string | string[]
  ): Promise<BlindResponse<{ docs: Array<TDoc & { doc_id_tok_hex: string; zero_key: true }>; matched_count: number }>>;
  listZeroKeyDocs<TDoc = Record<string, unknown>>(
    table: string
  ): Promise<BlindResponse<{ docs: Array<TDoc & { doc_id_tok_hex: string; zero_key: true; locked?: boolean }> }>>;
  deleteZeroKeyDoc(table: string, docIdTokHex: string): Promise<BlindResponse<{ deleted: boolean }>>;
  askEncrypted<T = Record<string, unknown>>(
    prompt: string,
    opts?: {
      op?: string;
      table?: string;
      mode?: string;
      thread_id?: string;
      extra?: Record<string, unknown> | null;
      headers?: Record<string, string>;
    }
  ): Promise<BlindResponse<T & { answer?: string; decrypted_blind_kb?: Array<Record<string, unknown>> }>>;
}

export interface AesGcmEnvelope {
  alg: "AES-256-GCM";
  pad: "PAD2" | "NONE";
  iv: string;
  ciphertext: string;
}

export interface KeyPairBundle {
  publicKey: CryptoKey;
  privateKey: CryptoKey;
  publicJwk: JsonWebKey;
  privateJwk: JsonWebKey;
}

export interface PaymentChallenge {
  status: 402;
  protocols: Array<"x402" | "L402" | "sBTC">;
  wwwAuthenticate: string;
  paymentRequired: string;
  xPaymentRequired: string;
  stacksPaymentRequired: string;
  body: unknown;
}

export interface TokenRule {
  prefix?: string;
  minLength?: number;
  maxLength?: number;
  pattern?: string;
}

export interface ClientContractSpec {
  tokens?: Record<string, TokenRule>;
  messages?: string[];
  writers?: Record<string, string>;
  e2eeRequired?: boolean;
}

export interface ClientContract {
  readonly tokens: Readonly<Record<string, TokenRule>>;
  readonly writers: Readonly<Record<string, string>>;
  readonly e2eeRequired: boolean;
  hasMessage(name: string): boolean;
  validateToken(role: string, value: string): boolean;
  assertWriter(slotId: string, ownerName: string): true;
}

export interface DataClientOptions {
  baseUrl?: string;
  url?: string;
  token?: string | null;
  blindPrefix?: string;
  vaultSecret?: BytesInput;
  vaultNamespace?: string;
  headers?: Record<string, string>;
  fetch?: FetchLike;
  fetchImpl?: FetchLike;
  onPaymentRequired?: (
    challenge: PaymentChallenge,
    requestInfo: { url: string; method: string; headers: Record<string, string>; body?: BodyInit | null }
  ) => Promise<Record<string, string> | null> | Record<string, string> | null;
}

export interface DataClient {
  readonly baseUrl: string;
  readonly blind: BlindClient | null;
  request<T = unknown>(
    path: string,
    opts?: { method?: string; body?: unknown; headers?: Record<string, string> }
  ): Promise<T>;
  health(): Promise<Record<string, unknown>>;
  pricing(): Promise<Record<string, unknown>>;
  queryJson<T = Record<string, unknown>>(sql: string): Promise<T>;
  queryBlind<T = Record<string, unknown>>(payload: Record<string, unknown>): Promise<T>;
  queryBlindJsonb<T = Record<string, unknown>>(payload: Record<string, unknown>): Promise<T>;
  ingestBlindJsonb<T = Record<string, unknown>>(payload: Record<string, unknown>): Promise<T>;
  createBlindOpaqueTable<T = Record<string, unknown>>(payload: Record<string, unknown>): Promise<T>;
  getBlindOpaqueTable<T = Record<string, unknown>>(handle: string): Promise<T>;
  ingestBlindOpaque<T = Record<string, unknown>>(payload: Record<string, unknown>): Promise<T>;
  queryBlindOpaque<T = Record<string, unknown>>(payload: Record<string, unknown>): Promise<T>;
  queryJsonb<T = Record<string, unknown>>(collection: string, filter?: Record<string, unknown>, opts?: Record<string, unknown>): Promise<T>;
  ingestJsonb<T = Record<string, unknown>>(collection: string, documents: Array<Record<string, unknown>>, opts?: Record<string, unknown>): Promise<T>;
  sklearnMnb<T = Record<string, unknown>>(payload: Record<string, unknown>): Promise<T>;
  putAsset(collection: string, id: string, data: BytesInput, opts?: { contentType?: string; kind?: string; enc?: string }): Promise<Record<string, unknown>>;
  getAsset(collection: string, id: string, opts?: { metaOnly?: false }): Promise<Uint8Array>;
  getAsset(collection: string, id: string, opts: { metaOnly: true }): Promise<Record<string, unknown>>;
  evolveCollection(collection: string, opts?: { minBytes?: number; topN?: number }): Promise<Record<string, unknown>>;
}

export interface RealtimeChannel {
  readonly name: string;
  bind<T = unknown>(eventName: string, fn: (payload: T, meta: { channel: string; event: string; ts: number; fromBus: boolean }) => void): RealtimeChannel;
  unbind(eventName?: string, fn?: (...args: unknown[]) => void): RealtimeChannel;
  trigger<T = unknown>(eventName: string, payload: T): Promise<void>;
  unsubscribe(): void;
}

export interface RealtimeClient {
  subscribe(channelName: string): RealtimeChannel;
  unsubscribe(channelName: string): void;
  trigger<T = unknown>(channelName: string, eventName: string, payload: T): Promise<void>;
  disconnect(): void;
}

export interface EphemeralClient {
  command<T = unknown>(args: Array<string | number>): Promise<T>;
  exec<T = unknown>(args: Array<string | number>): Promise<T>;
  ping(): Promise<string>;
  get(key: string): Promise<string | null>;
  set(key: string, value: unknown, opts?: { ex?: number; px?: number; nx?: boolean; xx?: boolean }): Promise<unknown>;
  del(...keys: Array<string | string[]>): Promise<number>;
  exists(...keys: Array<string | string[]>): Promise<number>;
  expire(key: string, ttlSec: number): Promise<number>;
  ttl(key: string): Promise<number>;
  incr(key: string): Promise<number>;
  incrby(key: string, delta: number): Promise<number>;
  lpush(key: string, ...vals: Array<string | string[]>): Promise<number>;
  rpop(key: string): Promise<string | null>;
  zadd(key: string, scoreOrEntry: number | { score: number; member: string }, member?: string): Promise<number>;
  lock(path: string, owner: string, ttlMs?: number): Promise<number>;
  unlock(path: string, owner: string, token: number): Promise<unknown>;
  evalScript<T = Record<string, unknown>>(source: string): Promise<T>;
  stats(): Promise<Record<string, unknown>>;
}

export const BLIND_PROTOCOL: string;
export const BLIND_ALG: string;
export const CodecTag: CodecTagMap;
export const akasha: AkashaRuntime;
export const Crypto: {
  pad2(bytes: BytesInput, minBlock?: number): Uint8Array;
  unpad2(paddedBytes: BytesInput): Uint8Array;
  generateAesKey(): Uint8Array;
  encryptAesGcm(plaintext: BytesInput, keyBytes: Uint8Array | string, opts?: { pad?: boolean; minBlock?: number; aad?: BytesInput | null }): Promise<AesGcmEnvelope>;
  decryptAesGcm(envelope: AesGcmEnvelope, keyBytes: Uint8Array | string, opts?: { aad?: BytesInput | null }): Promise<Uint8Array>;
  generateSigningKeyPair(opts?: { curve?: "P-256" | "P-384" }): Promise<KeyPairBundle>;
  importSigningPublicKey(jwk: JsonWebKey): Promise<CryptoKey>;
  importSigningPrivateKey(jwk: JsonWebKey): Promise<CryptoKey>;
  signBytes(privateKey: CryptoKey | JsonWebKey, data: BytesInput): Promise<string>;
  verifyBytes(publicKey: CryptoKey | JsonWebKey, data: BytesInput, signatureBase64Url: string): Promise<boolean>;
  generateEcdhKeyPair(opts?: { curve?: "P-256" | "P-384" }): Promise<KeyPairBundle>;
  importEcdhPublicKey(jwk: JsonWebKey): Promise<CryptoKey>;
  importEcdhPrivateKey(jwk: JsonWebKey): Promise<CryptoKey>;
  deriveSharedKey(privateKey: CryptoKey | JsonWebKey, peerPublicKey: CryptoKey | JsonWebKey, info?: string): Promise<Uint8Array>;
  sha256Hex(data: BytesInput): Promise<string>;
  toBase64Url(bytes: BytesInput): string;
  fromBase64Url(str: string): Uint8Array;
  toHex(bytes: BytesInput): string;
  fromHex(hex: string): Uint8Array;
};

export function createAkasha(opts?: { endpoint?: string; fetch?: FetchLike }): AkashaRuntime;
export function configureZrans(opts?: ZransOptions): ZransStatus;
export function loadZrans(opts?: ZransOptions): Promise<boolean>;
export function getZransStatus(): ZransStatus;
export function compressZrans(payload: BytesInput, opts?: ZransProfile | { profile?: ZransProfile }): Promise<Uint8Array>;
export function decompressZrans(wire: BytesInput, maxBytes?: number): Promise<Uint8Array>;
export function compressWithZrans(payload: BytesInput, flags?: number): Promise<SealedWireResult>;
export function decompressWithZrans(wire: BytesInput): Promise<AgqlFrame>;
export function sealSecretAndUntrusted(secret: BytesInput, untrusted: BytesInput, opts?: { profile?: number | string; nonceSeed?: number | bigint | [number, number] }): Promise<Uint8Array>;
export function openZpe2Pair(wire: BytesInput, maxBytes?: number): Promise<{ secret: Uint8Array; untrusted: Uint8Array }>;
export function setTunnelDomain(domainLo: number, domainHi?: number): Promise<void>;
export function domainTunnelEncode(domainLo: number, domainHi: number, payload: BytesInput): Promise<Uint8Array>;
export function domainTunnelDecode(wire: BytesInput, maxBytes?: number): Promise<Uint8Array>;
export function sealEnvelopeZpe2(secret: BytesInput, untrusted: BytesInput, aesKey: CryptoKey, aad?: BytesInput, opts?: { profile?: number | string; nonceSeed?: number | bigint | [number, number]; flags?: number }): Promise<SealedWireResult>;
export function unsealEnvelopeZpe2(wire: BytesInput, aesKey: CryptoKey, aad?: BytesInput, maxBytes?: number): Promise<{ secret: Uint8Array; untrusted: Uint8Array }>;
export function sealEnvelope(payload: BytesInput, aesKey: CryptoKey, aad?: BytesInput, flags?: number): Promise<SealedWireResult>;
export function unsealEnvelope(wire: BytesInput, aesKey: CryptoKey, aad?: BytesInput): Promise<AgqlFrame>;
export function createBlindClient(opts: BlindClientOptions, ak?: AkashaRuntime): BlindClient;
export function createDataClient(opts?: DataClientOptions, ak?: AkashaRuntime): DataClient;
export function createSignClient(dataClient: DataClient): {
  createEnvelope(p: { fileBytes: BytesInput; fileName?: string; mimeType?: string; title?: string; signers?: string[]; signingPrivateKey?: CryptoKey | JsonWebKey; appOrigin?: string }): Promise<{ envelopeId: string; keyBase64Url: string; digestHex: string; inviteLink: string; response: unknown }>;
  countersignEnvelope(p: { envelopeId: string; digestHex: string; signingPrivateKey: CryptoKey | JsonWebKey; signerId: string }): Promise<unknown>;
  shredEnvelope(id: string, reason?: string): Promise<unknown>;
  storeVaultItem(p: { itemBytes: BytesInput; label?: string; keyBytes?: BytesInput | null; metadata?: Record<string, unknown> }): Promise<{ keyBase64Url: string; response: unknown }>;
};
export function createFeedClient(dataClient: DataClient): {
  registerProfile(p: { handle: string; displayName: string; signingPublicJwk: JsonWebKey; ecdhPublicJwk: JsonWebKey; bio?: string }): Promise<unknown>;
  createSignedPost(p: { authorId: string; body: string; mediaRefs?: string[]; signingPrivateKey: CryptoKey | JsonWebKey }): Promise<unknown>;
  sendEncryptedDm(p: { senderId: string; recipientId: string; plaintext: BytesInput; senderEcdhPrivateKey: CryptoKey | JsonWebKey; recipientEcdhPublicKey: CryptoKey | JsonWebKey }): Promise<unknown>;
};
export function createMailClient(dataClient: DataClient): {
  getHealth(): Promise<unknown>;
  getZkSalt(address: string): Promise<unknown>;
  zkRegister(p: Record<string, unknown>): Promise<unknown>;
  zkLogin(address: string, authVerifierB64: string): Promise<unknown>;
  sessionSync(signedHeaders?: Record<string, string>): Promise<unknown>;
  logout(): Promise<unknown>;
  getInbox(address: string, signedHeaders?: Record<string, string>): Promise<unknown>;
  getBlindPubkey(): Promise<unknown>;
  sendMail(p: { from: string; to: string | string[]; subject: string; text?: string; html?: string }): Promise<unknown>;
  requestMagicLink(email: string): Promise<unknown>;
  verifyMagicLink(tokenVal: string): Promise<unknown>;
  getDnsRecords(): Promise<unknown>;
};
export function createAkashaHooks(reactLib: Record<string, unknown>, ak?: AkashaRuntime): {
  useAkashaSignal<T>(key: string, initialValue: T): T;
  useAkashaTopic<T>(topic: string, initialValue: T): T;
  useAkashaProgram<TModel, TMsgType extends string = string>(spec: ProgramSpec<TModel, TMsgType>): [TModel, (msgName: TMsgType, payload?: unknown) => TModel];
  setSignal: AkashaRuntime["setSignal"];
  publish: AkashaRuntime["publish"];
};
export function createRealtimeClient(opts?: { prefix?: string; secret?: BytesInput; aesKey?: CryptoKey; e2ee?: boolean; onError?: (err: Error, channel: string) => void }, ak?: AkashaRuntime): RealtimeClient;
export function createEphemeralClient(opts: { url: string; token?: string; credentials?: RequestCredentials; headers?: Record<string, string>; fetch?: FetchLike }): EphemeralClient;
export function defineContract(spec: ClientContractSpec): ClientContract;
export function deriveVaultKeys(secretInput: BytesInput, namespace?: string): Promise<BlindVaultKeys>;
export function deriveContainmentTokenHex(tokKey: Uint8Array, pointer: string, val: unknown, isArrayElem?: boolean): Promise<string>;
export function derivePathTokenHex(pathKey: Uint8Array, pointer: string): Promise<string>;
export function shredBlindTerms(text: string, tokKey: Uint8Array, maxTerms?: number): Promise<string[]>;
export function sealZeroKeyDoc<TDoc extends Record<string, unknown>>(vaultKeys: BlindVaultKeys, table: string, docId: string, docObj: TDoc, extraTerms?: string, ak?: AkashaRuntime): Promise<ZeroKeyDocEnvelope>;
export function unsealZeroKeyDoc<TDoc = Record<string, unknown>>(vaultKeys: BlindVaultKeys, table: string, rec: Pick<ZeroKeyDocEnvelope, "doc_id_tok_hex" | "version_ts_ns" | "sealed_blob_b64"> & { table?: string }, ak?: AkashaRuntime): Promise<TDoc>;
export function PaymentRequiredError(message: string, challenge: PaymentChallenge): Error & { status: 402; challenge: PaymentChallenge };
export function parsePaymentChallenge(response: Response, body: unknown): PaymentChallenge;

declare const MaatAkasha: {
  readonly akasha: AkashaRuntime;
  readonly Crypto: typeof Crypto;
  readonly CodecTag: CodecTagMap;
  readonly defineContract: typeof defineContract;
  readonly createAkasha: typeof createAkasha;
  readonly createBlindClient: typeof createBlindClient;
  readonly createDataClient: typeof createDataClient;
  readonly createSignClient: typeof createSignClient;
  readonly createFeedClient: typeof createFeedClient;
  readonly createMailClient: typeof createMailClient;
  readonly createAkashaHooks: typeof createAkashaHooks;
  readonly createRealtimeClient: typeof createRealtimeClient;
  readonly createEphemeralClient: typeof createEphemeralClient;
  readonly PaymentRequiredError: typeof PaymentRequiredError;
  readonly parsePaymentChallenge: typeof parsePaymentChallenge;
};
export default MaatAkasha;
