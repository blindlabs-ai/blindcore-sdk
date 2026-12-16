# BlindCore Developer SDK & Evaluation Kit

Official zero-dependency **TypeScript/JavaScript (Maat Akasha ESM)** and **Python 3** client SDK, Model Context Protocol (`MCP`) server, Coinbase AgentKit action provider, Tri-Rail `HTTP 402` payment gateway, L2 state-root anchor contracts, interactive evaluation notebooks, and end-to-end confidential compute applications for **BlindCore** by [Blind Labs](https://blindlabs.ai).

| Property | Specification |
| :--- | :--- |
| **Website** | https://blindlabs.ai |
| **Repository** | https://github.com/blindlabs-ai/blindcore-sdk |
| **Default JS/TS SDK** | `js/maat-akasha.mjs` + `js/maat-akasha.d.ts` (`https://blindlabs.ai/cdn/maat-akasha.mjs`, ESM + strict TypeScript types) |
| **Runtime Dependencies** | `0` external packages (standard WebCrypto & Fetch API + Python 3 stdlib) |
| **Client Cryptography** | Ephemeral `ECDH P-256` caller-only RPC (`MAAT_BLIND_SQL_V1`), Zero-Key `AES-256-GCM` + `HMAC-SHA256` vaults, `AES-256-GCM` + `PAD2`, `ECDSA P-384` (`SHA-384`), `ECDH P-384` + `HKDF-SHA-256`, `SHA-256` |
| **HTTP 402 Payment Rails** | Base L2 `USDC` (`x402 v2`), Bitcoin Lightning (`L402`), Stacks `sBTC`, Prepaid Sessions |
| **License** | Apache License, Version 2.0 ([LICENSE](LICENSE) & [NOTICE](NOTICE)) |

---

## Why BlindCore SDK?

- **TypeScript/JavaScript First (`Maat Akasha` SDK):** Import `js/maat-akasha.mjs` with `js/maat-akasha.d.ts` (the default `package.json` entry) in browsers, React 18/19, Next.js, Vite, Cloudflare Workers, Deno, or Node.js 20+ for client-side encryption (`createBlindClient`), encrypted vaults (`upsertZeroKeyDoc` / `containsZeroKeyDocs`), API key and action checks (`defineContract`), app state (`createAkasha`), encrypted realtime pub-sub (`createRealtimeClient`), KV locks (`createEphemeralClient`), and SQL/HTTP 402 data access (`createDataClient`).
- **Zero Supply-Chain Surface:** Both `js/maat-akasha.mjs` (plus legacy `js/blindcore-web.js`) and `python/blindcore_sdk.py` run purely on standard WebCrypto/Fetch and Python stdlib primitives with `0` third-party `npm` or `pip` runtime dependencies.
- **End-to-End Client Envelope Security:** Built-in `AES-256-GCM` encryption with `PAD2` power-of-2 length-hiding padding, CNSA 1.0 `ECDSA P-384` (`SHA-384`) detached document and post signatures, and `ECDH P-384` + `HKDF-SHA-384` shared-key derivation (with automatic legacy `P-256` JWK auto-detection and fail-closed curve-mismatch guards) for encrypted direct messages and group key rotation.
- **Full BlindCore Surface in One Kit:** Unified `BlindCoreClient` (SQL, Blind Homomorphic OLAP, BlindJSONB Encrypted NoSQL, encrypted `SKLEARN_MNB` scoring, NDJSON streaming, RFC 6455 live WebSockets), `BlindSignClient`, `BlindFeedClient`, and `BlindMailClient`.
- **Native AI Agent & Tri-Rail `HTTP 402` Monetization:** Ships a zero-dependency JSON-RPC 2.0 `MCP` stdio server (`mcp/mcp_server.py`), a Coinbase AgentKit provider (`mcp/agentkit_provider.py`), a reference Tri-Rail `HTTP 402` gateway (`gate/blindcore_trirail_gate.py`), and a zero-dependency Cloudflare Worker `x402 v2` edge proxy (`cloudflare-worker-x402/`).
- **Verifiable State-Root Anchoring & Reproducible Benchmarks:** Includes Base L2 Solidity (`BlindCoreRootAnchor.sol`) and Stacks Clarity (`blindcore-root-anchor.clar`) state-root anchors, `4` standalone Mode 2 confidential compute sample apps (`apps/`), a full zero-key encrypted `scikit-learn` estimator suite (`sklearn_blind/`, `23` estimators across `8` families with `16.42x` live batch-accelerated `BlindMultinomialNB` E2E speedup), a zero-SQL lazy Pandas/Polars/Arrow DataFrame API (`import blindcore as bc`, `db.from_pandas(...) -> .to_pandas()`), and `16` reproducible Jupyter notebooks (`notebooks/`), including the [4-Pillar Encrypted Storage, Query, ML & Client-Side Zero-Knowledge Benchmark](notebooks/10_encrypted_storage_compression_benchmark.ipynb), the [Encrypted `scikit-learn` Suite Benchmark](notebooks/11_encrypted_sklearn_suite_benchmark.ipynb), the [Encrypted Neural & BI Inference Benchmark](notebooks/12_encrypted_neural_bi_inference_benchmark.ipynb), the [Zero-Key Encrypted Schemas, L2.5/Full Oblivious SQL & L4 Super-Tables Proof](notebooks/13_fully_encrypted_schemas_and_oblivious_queries.ipynb), the [Encrypted Audio Vault & Lossless Catalog Streaming Benchmark](notebooks/14_encrypted_audio_catalog_streaming_benchmark.ipynb), the [Live ARM64 Vector SIMD & Compact RX Benchmark](notebooks/15_live_arm64_vector_simd_and_compact_rx_benchmark.ipynb), and the [Pandas DataFrame Zero-SQL & Zero-Key Encrypted Compute E2E Notebook](notebooks/16_pandas_dataframe_zero_sql_and_encrypted_compute.ipynb).

---

## Cryptographic Operating Modes (Mode 1 vs. Mode 2)

BlindCore supports two explicit, auditable key-custody modes so security reviewers can match key boundaries to their threat model:

| Mode | Who Holds Secret Keys | Wire Payloads | Use Cases |
| :--- | :--- | :--- | :--- |
| **Mode 1: Server-Managed Enclave / At-Rest AEAD** | Server / TEE / HSM / `2-of-3` TKMS enclave | TLS-protected SQL/JSON or server-assisted `"seal_doc"` + `"threshold_decrypt"` | Compressed `AES-256-GCM` on-disk slabs (`7.999+ bits/B`), encrypted SQL (`SUM`, `WHERE`), in-engine `ML_LINEAR_SCORE`, and threshold-enclave `SKLEARN_MNB` (Notebook 10 Pillars 1-3) |
| **Mode 2: Pure Client-Side Zero-Knowledge Compute** | **Client holds `100%` of keys** (`BlindClientPlweKey` + `BlindClientEnvelopeKey` + external `t`-of-`n` TKMS); **server holds `0` keys** | Strictly randomized IND-CPA `80 B` `PLWE0001` ciphertexts + `SBLB0001` (`PAD2` + `AES-256-GCM`) envelopes; **zero** `"seal_*"` / `"threshold_decrypt"` | Zero-trust homomorphic `SUM` and `WEIGHTED_SUM` returning `102,480 B` post-quantum expanded `PLWE0001` ciphertexts (`1281.0x` upload compression) + `NSAU0001` receipts with `"decrypted_aggregate"` absent, decrypted locally on client with `0` integer error (Notebook 10 Pillar 4, `apps/app01..app04`, `tests/test_live_zero_knowledge_audit.py`) |
| **Zero-Key L1+L2+L2.5+L4 & Whole-SQL** | **Client holds `100%` of keys** (`BlindOpaqueTableClient`, `ObliviousSqlClient`, `BlindOpaqueSuperTable`, `FullEncryptedSqlClient`, `BlindClientPlweDlKey`); `--zero-key-server` holds `[00..00]` disk sentinels and fails closed (`HTTP 403`) on plaintext ops | Keyed opaque handles (`t_<hmac>` / `v_<hmac>`), power-of-2 padded columns (`c_0..c_{k-1}`), client-sealed `SBLB0001` (`PAD2`) schemas & pages, randomized `PLWE-DL` oblivious circuits | Full schema, query, volume & whole-SQL confidentiality: `i16`/`i48` oblivious queries (`0` error), 2-round PIR non-linear SQL (`>`/`<`/`BETWEEN`/`ORDER BY`/`JOIN` + `HTTP 409` epoch pinning), L4 super-table pooling (`TV_dist == 0.0` across 3 heterogeneous tables padded to `4 = 2^2` chunks), and stateless whole-SQL (`LIKE`, `OR`, `GROUP BY`, `HAVING`, 3-table `JOIN`, `UPDATE`, `DELETE`) with `0` wire/disk leaks across `158.4 MB` audited traffic (Notebook 13, `tests/test_opaque_blind_e2e.py`, `tests/test_oblivious_sql_l25.py`, `tests/test_supertable_l4.py`, `tests/test_full_encrypted_sql.py`) |

---

## Safe-Compute Acceleration & Formal Verification Stack

BlindCore pairs zero-dependency client cryptography with Blind Labs' open-source native compilation and static verification toolchain so encrypted workloads run fast without expanding the trusted computing base:

| Component | Repository / Entrypoint | Architecture & Verified Evidence |
| :--- | :--- | :--- |
| **`zero-rans`** | [blindlabs-ai/zero-rans](https://github.com/blindlabs-ai/zero-rans) | Primary lossless compression engine bundled into both JS/TS (`js/zero_rans_bytes.wasm`, auto-loaded offline) and Python (`python/blindcore/zrans.py` via native `ctypes`), beating `xz -9` on `20/20` structured/binary corpora (`ZransProfile::MaxRatio`) with a low-latency `fast` (`VpnFast`) tier. |
| **`zero`** | [blindlabs-ai/zero](https://github.com/blindlabs-ai/zero) | Unified Cargo-free Rust compiler and built-in static verifier (`0` external crates, `13/13` Agda proofs): direct `AVX2`/`WASM32` codegen (`3.58x-40.44x` on Qdrant & Zed vs safe `rustc -O3`) plus relational static verification (`4/4` memory defects in `1.91 ms` vs Miri `0/4`). |
| **`zero_check_py`** | `PYTHONPATH=python python3 -m blindcore.zero_check_py` | Zero-dependency pure-Python `ast` interval & taint verifier (`0` Rust<>Python FFI) shipping directly inside this SDK (`python/blindcore/zero_check_py.py`). |

- **Continuous Defensive Vulnerability Discovery:** `zero` powers Blind Labs' internal continuous taint and domain-invariant verification engine across critical open-source infrastructure, surfacing real arithmetic, URL/parser, and boundary defects responsibly reported upstream (`oven-sh/bun#49579`, `lightningdevkit/rust-lightning#4767`, `payjoin/rust-payjoin#2082`, `rust-bitcoin/rust-bitcoin#7266`, and coordinated private advisory `GHSA-3946-9jcq-jwqq`).
- **Pure-Python SDK & Domain Verification (`zero_check_py`):** Runs with zero native extensions or FFI to enforce fixed-width wire-pack bounds (`PY-WIDTH-01`), Bitcoin/PLWE numeric and consensus domain limits (`PY-MSAT-02`, `PY-PLWE-03`, `PY-FLOAT-04`), URI/host, weak-crypto, constant-time MAC, and CSRF guards (`PY-URI-05`..`PY-CSRF-08`), and Merkle/Hensel structural invariants (`PY-MERKLE-09`).
- **Dogfooded to Zero Findings:** Running `zero_check_py` against this repository immediately caught and sealed `5` genuine `PY-WIDTH-01` pack-width bounds guards in `python/blindcore_sdk.py`, bringing the entire SDK (`python/` + `sklearn_blind/`) to `0` findings under `--domain all`.

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=python python3 -m blindcore.zero_check_py --domain all python sklearn_blind
```

---

## Quickstart

### 0. Zero-SQL Pandas / DataFrame API (`import blindcore as bc`)

Run lazy DataFrame queries, exact rational Kulisch rolling windows, `ohlcv_resample`, `asof_join`, `ols`, and zero-key encrypted DataFrame compute directly from `pandas.DataFrame` without writing SQL (see [Notebook 16](notebooks/16_pandas_dataframe_zero_sql_and_encrypted_compute.ipynb)):

```python
import pandas as pd
import blindcore as bc

db = bc.connect(url="https://api.blindlabs.ai", api_key="<your-api-key>")
t = db.from_pandas("orders", pd.DataFrame({
    "t_event_ns": [1_700_000_000_000_000_120 + i for i in range(4)],
    "sym": ["BTC", "BTC", "ETH", "ETH"],
    "px": [1e16, 1.0, 2.0, -1e16],
    "qty": [10.0, 20.0, 30.0, 40.0],
}))

# 5-pass columnar optimizer + exact rational SWAG rolling_sum (no f64 drift) -> Pandas
out_df = (
    t.with_columns(rsum=bc.col("px").rolling_sum(4), notional=bc.col("px") * bc.col("qty"))
    .sort("t_event_ns")
    .to_pandas()
)
```

### 1. Default JavaScript / TypeScript SDK (`js/maat-akasha.mjs` + `js/maat-akasha.d.ts`)

Use the unified zero-dependency ES Module SDK (`https://blindlabs.ai/cdn/maat-akasha.mjs` + `https://blindlabs.ai/cdn/maat-akasha.d.ts`) for client-side encrypted queries with caller-only response decryption, encrypted vaults, input validation, automatic HTTP 402 payment negotiation, realtime pub-sub, React 18/19 hooks, and KV/scripts. Existing `js/blindcore-web.js` imports remain 100% backwards-compatible and re-export all new helpers.

```ts
import {
  createDataClient,
  createBlindClient,
  defineContract,
  PaymentRequiredError
} from "./js/maat-akasha.mjs";

const contract = defineContract({
  tokens: { apiKey: { prefix: "key_", minLength: 16, maxLength: 72 } },
  e2eeRequired: true
});

// Caller-only encrypted RPC + zero-key client-side document vault
const blind = createBlindClient({
  url: "https://blindlabs.ai/ai/api/blind",
  vaultSecret: localDeviceSecret,
  vaultNamespace: "team-1"
});
await blind.upsertZeroKeyDoc("personal_kb", "note-1", { title: "Roadmap", content: "Private plan" });
const answer = await blind.askEncrypted("What is on our roadmap?");

// SQL, BlindJSONB, BlindOpaque, Assets & HTTP 402 negotiation
const core = createDataClient({
  baseUrl: "https://api.blindlabs.ai",
  onPaymentRequired: async (challenge) => {
    // Negotiate x402 v2 (Base USDC) or Stacks sBTC and return retry headers:
    // Base USDC (x402 v2): return { "PAYMENT-SIGNATURE": signedPaymentHeader };
    // Stacks sBTC:         return { "X-Stacks-Payment-Tx": stacksTxId };
    return null;
  }
});

// Live discovery endpoints: GET /health and GET /api/v1/pricing
const health = await core.health();
const pricing = await core.pricing();

// Metered encrypted BlindJSONB query: POST /api/v1/blind/jsonb/query
try {
  const res = await core.queryBlindJsonb({
    table: "private_records",
    op: "CONTAINS",
    path: "/tags",
    value: "priority"
  });
  console.log("BlindJSONB result:", res);
} catch (err) {
  if (err instanceof PaymentRequiredError) {
    console.log("Protocols:", err.challenge.protocols);
    console.log("x402 header:", Boolean(err.challenge.paymentRequired));
    console.log("Stacks header:", Boolean(err.challenge.stacksPaymentRequired));
  }
}

const sign = new BlindSignClient(core);
// Defaults to CNSA 1.0 ECDSA P-384 + SHA-384 (pass { curve: "P-256" } for legacy keys)
const signer = await BlindCrypto.generateSigningKeyPair();

const { envelopeId, inviteLink } = await sign.createEnvelope({
  fileBytes: "Mutual NDA v1.0",
  fileName: "nda.txt",
  title: "Mutual NDA",
  signers: ["partner@example.com"],
  signingPrivateKey: signer.privateKey
});

console.log("Envelope:", envelopeId, "Zero-knowledge invite:", inviteLink);
```

See runnable TypeScript/JavaScript examples:
- [examples/06_akasha_encrypted_vault_and_rpc.mjs](examples/06_akasha_encrypted_vault_and_rpc.mjs) -- Client-side encrypted vault and caller-only P-256 ECDH queries (local loopback and `--live` HTTPS mode).
- [examples/07_akasha_typed_app_contracts.mjs](examples/07_akasha_typed_app_contracts.mjs) -- API key validation (`defineContract`), app state updates, E2EE realtime pub-sub, KV locks, and React 18/19 hooks.
- [examples/08_akasha_data_x402_and_apps.ts](examples/08_akasha_data_x402_and_apps.ts) -- Strict TypeScript walkthrough covering `DataClient`, `BlindClient`, `Crypto`, `HTTP 402`, Sign, Feed, and Mail.
- [examples/custom-frontend.html](examples/custom-frontend.html) -- Single-file zero-knowledge browser starter using `js/maat-akasha.mjs`.

### 2. Python 3 (`python/blindcore_sdk.py`)

```python
from python.blindcore_sdk import (
    BlindCoreClient,
    PaymentRequiredError,
    pad2,
    sha256_hex,
)

core = BlindCoreClient(
    base_url="https://api.blindlabs.ai",
    # Optional free-tier developer key (bl_live_*) for /api/v1/query & /api/v1/pricing:
    # token="bl_live_...",
    # Optional HTTP 402 payment hook returning {"PAYMENT-SIGNATURE": ...} or {"X-Stacks-Payment-Tx": ...}:
    # on_payment_required=my_payment_hook,
)

# Live discovery routes: GET /health and GET /api/v1/pricing
health = core.get_json("/health", auth=False)
pricing = core.get_json("/api/v1/pricing", auth=False)

# SQL (POST /api/v1/query?format=json) & BlindJSONB (POST /api/v1/blind/jsonb/query)
# Paid routes raise PaymentRequiredError when no payment header or hook is provided:
try:
    res = core.query_blind_jsonb(
        table="private_records",
        op="CONTAINS",
        path="/tags",
        value="priority",
    )
except PaymentRequiredError as exc:
    # Parses PAYMENT-REQUIRED (x402 v2), X-Stacks-Payment-Required (sBTC), and WWW-Authenticate (L402)
    print("402 protocols:", exc.challenge["protocols"])
    print("x402 header present:", bool(exc.challenge["payment_required"]))
    print("sBTC header present:", bool(exc.challenge["stacks_payment_required"]))

# Blind Homomorphic OLAP (POST /api/v1/blind/query) & read-only SQL (POST /api/v1/query)
# olap = core.query_blind(table="private_ledger", op="SUM", column="amount")
# rows = core.query_json("SELECT 1")

# Encrypted Progressive Image Enclave (PUT/GET /api/v1/assets/* + SQL catalog_assets)
# put_res = core.put_asset("sku-001", png_bytes, mode="pft1", collection="catalog")
# slab_thumb = core.get_asset("sku-001", lod="thumb", wire="slab")   # zero-transcode encrypted prefix
# zrans_full = core.get_asset("sku-001", lod="full", wire="zrans")   # native ZRANS fast raster stream
# png_full   = core.get_asset("sku-001", lod="full", wire="png")     # canonical PNG export
# assets_sql = core.query_json("SELECT sku_id, codec_mode, stored_bytes FROM catalog_assets")

# Power-of-2 length-hiding PAD2 framing
padded = pad2(b"confidential payload", min_block=256)
digest = sha256_hex(padded)
```

### 3. AI Agents (`MCP` Stdio Server & Tri-Rail `HTTP 402` Gateway)

```bash
# Launch the zero-dependency JSON-RPC 2.0 MCP server over stdio
BLINDCORE_URL="https://api.blindlabs.ai" python3 mcp/mcp_server.py

# Inspect CLI options for the Tri-Rail HTTP 402 payment gateway & live evaluator
python3 gate/blindcore_trirail_gate.py --help
python3 eval_blindcore.py --help
```

---

## Repository Layout

```text
python/blindcore_sdk.py           # Zero-dep Python 3 SDK (SQL, Blind OLAP/JSONB, Opaque L1+L2, WS, Sign, Feed, Mail)
python/blindcore_sql.py           # L2.5 client-side oblivious SQL compiler & 2-round stateless PIR order-index
python/blindcore_supertable.py    # L4 cross-table super-table pool multiplexer & power-of-2 chunk padding
python/blindcore_full_sql.py      # L2.5-Full whole-SQL 100% encrypted engine (SBLB0001 pages + ephemeral :memory:)
python/blindcore_audio_merkle.py  # Encrypted SHA-256 Merkle-leaf audio catalog & WOTS+ provenance
python/blindcore_audio_stream.py  # Encrypted multi-regime lossless/compact audio catalog streamer
python/blindcore/zero_check_py.py # Zero-dep Python AST linter (width, msat, PLWE0001, URI, MAC, CSRF, Merkle)
sklearn_blind/                    # Encrypted scikit-learn suite (23 estimators across 8 families, radix-B packing)
js/maat-akasha.mjs                # Default zero-dep ESM SDK (state, contracts, E2EE RPC, zero-key vault, 402, realtime, KV, React)
js/maat-akasha.d.ts               # Full TypeScript definitions for js/maat-akasha.mjs
js/zero_rans_bytes.wasm           # Bundled primary zero-rans (ZRANS) WASM32 binary (auto-loaded in Node & browsers)
js/blindcore-web.js               # Backwards-compatible ESM client (re-exports Akasha primitives + legacy classes)
js/blindcore-web.d.ts             # TypeScript definitions for blindcore-web.js
native/zero_rans_bridge/          # Zero-dep Rust WASM32 + C-ABI bridge crate exposing zero-rans (ZRANS)
scripts/build_zero_rans.sh        # Reproducible local/CI build script for WASM32 + native Python ctypes library
scripts/package_python_wheel.py   # Platform-tagged Python wheel packager bundling native zero-rans
.github/workflows/                # Multi-OS CI/CD matrix (Linux x86_64/arm64, macOS arm64/x86_64, Windows x86_64) + releases
package.json                      # Zero-dep ESM package entry (default "." -> js/maat-akasha.mjs + types)
mcp/mcp_server.py                 # Zero-dep JSON-RPC 2.0 Model Context Protocol (MCP) stdio server
mcp/agentkit_provider.py          # Coinbase AgentKit BlindCoreActionProvider (Tri-Rail HTTP 402)
gate/blindcore_trirail_gate.py    # Reference Tri-Rail HTTP 402 payment gateway (x402 v2, L402, sBTC)
gate/test_trirail_gate.py         # Unit & integration test suite for Tri-Rail HTTP 402 verification
gate/test_trirail_redteam_fuzz.py # Deterministic 12,221-probe red-team & replay fuzz suite
apps/app01..app04_*.py            # Confidential compute sample apps (Brain, Darkpool, Fraud, Nostr)
examples/01..05_*.py              # Base x402, Lightning L402, Stacks sBTC, Image Enclave, and Audio Vault (Python)
examples/06..08_akasha_*.{mjs,ts} # Client-side encrypted vault, app state/realtime/React hooks, and strict TypeScript walkthrough
examples/custom-frontend.html     # Single-file zero-knowledge browser starter (uses js/maat-akasha.mjs)
notebooks/01..14_*.ipynb          # Reproducible notebooks (HIPAA, Fraud, Defense, Blind OLAP/JSONB, 4-Pillar, sklearn, Neural BI, Zero-Key L1..L4/Full-SQL & Audio)
cloudflare-worker-x402/           # Zero-dep Cloudflare Worker x402 v2 edge scoring proxy
contracts/base/                   # Base L2 Solidity state-root anchor (BlindCoreRootAnchor.sol)
contracts/stacks/                 # Stacks Clarity state-root anchor (blindcore-root-anchor.clar)
tools/ui_self_test.py             # Headless UI contract & security self-test harness
eval_blindcore.py                 # Live BlindCore endpoint parity & latency evaluation harness
tests/                            # Python SDK, encrypted sklearn, live ZK audit, Web ESM SDK, and UI test suites
LICENSE                           # Apache License, Version 2.0
NOTICE                            # Attribution, trademark reservation, and server-side scope notice
```

---

## Zero-SQL Quant/Multimodal DataFrame Compiler & Enterprise Vault (`import blindcore as bc`)

Install locally with `0` required pip dependencies (`pyproject.toml`):

```bash
pip install -e . --no-build-isolation --no-deps
```

Build lazy analytical pipelines without writing SQL, stream directly to/from **Polars**, **Pandas**, **PyArrow**, and **NumPy**, run native **Audio/Image DSP**, isolate apps in **MicroVM partitions**, and inject encrypted partition secrets like Infisical:

```python
import polars as pl
import blindcore as bc

# Automatic Global -> Per-Project (.blindlabs.json) -> Local (.blindlabs.local.json) -> Env profile resolution
db = bc.connect()

# 1. Isolate app into a Neon-style MicroVM partition + mint least-privilege agent key
vm = db.vms.create("quant_desk", org_id="acme", env="prod", label="alpha")
pid = vm["partition"]["partition_id"]
agent_key = db.keys.mint(caps="sql:read,sql:write,media:analyze", partition_id=pid)["api_key"]
db.vault.set("EXCHANGE_API_KEY", "sk_live_secret", partition_id=pid)

app = db.with_partition(pid, api_key=agent_key)

# 2. Zero-SQL Quant Pipeline (Polars/Arrow/Pandas/NumPy in & out, exact 2304-bit Kulisch math)
trades = app.from_polars("trades", pl.DataFrame({
    "t_event_ns": [1_000_000_000, 2_000_000_000, 61_000_000_000],
    "sym": ["BTC", "BTC", "BTC"],
    "px": [100.0, 102.0, 101.5],
    "qty": [1.5, 2.0, 1.0],
}))
bars_pl = (
    trades
    .ohlcv_resample("t_event_ns", "1m", price_col="px", vol_col="qty", group_col="sym")
    .with_columns(
        ret=bc.col("close").log_return(1).over("sym", order_by="bucket_ts"),
        ema20=bc.col("close").ewm_mean(span=20).over("sym", order_by="bucket_ts"),
        dd=bc.col("close").drawdown().over("sym", order_by="bucket_ts"),
    )
    .to_polars()
)

# 3. Native Audio (FFT/RMS/spectral bands) & Image (Laplacian/entropy/PSNR/SSIM) analysis
audio_stats = app.audio.analyze("clip.wav", store_table="audio_lab", tag="clip01")
img_stats = app.images.analyze("frame.png", store_table="img_lab", tag="frame01")
```

Run any process with decrypted partition secrets injected purely in memory (Infisical drop-in):

```bash
blindcore profile set-global default --url https://api.blindlabs.ai --api-key "$BLINDLABS_API_KEY"
blindcore run --partition acme_quant_desk_prod_alpha -- python3 worker.py
```

---

## Primary `zero-rans` Packaging & Build Pipeline

`blindcore-sdk` packages [`zero-rans`](https://github.com/blindlabs-ai/zero-rans) (`ZRANS` `MaxRatio` + `VpnFast`) directly as the primary client-side compression engine before encryption across both TypeScript/JavaScript and Python:

- **TypeScript / JavaScript (`js/maat-akasha.mjs` + `js/zero_rans_bytes.wasm`):** Auto-loads the sibling `js/zero_rans_bytes.wasm` offline in Node.js 20+ and browsers (zero CDN calls required), compressing payloads before `AES-256-GCM` encryption in `sealEnvelope` / `sealZeroKeyDoc` and exposing standalone `compressZrans` / `decompressZrans`.
- **Python 3 (`python/blindcore/zrans.py` + `python/blindcore/_native/`):** Loads the compiled native `zero_rans_bridge` shared library via stdlib `ctypes` (`0` pip dependencies), providing `compress` / `decompress`, CRIME-resistant `ZRE1` (`zero-rans` + 64-byte quantum padding + `AES-256-GCM`), and bit-exact cross-runtime `AGQL` E2EE interoperability with `js/maat-akasha.mjs`.
- **Local Build & CI/CD Pipeline:**
  - Build both WASM32 and host native shared libraries locally (with SHA-256 manifests and cross-runtime parity verification):
    ```bash
    bash scripts/build_zero_rans.sh
    # Offline override using a local blindlabs-ai/zero-rans checkout:
    bash scripts/build_zero_rans.sh --zero-rans-path /path/to/zero-rans --offline
    ```
  - Package a platform-tagged Python wheel (`py3-none-<platform>`) bundling the native `zero-rans` shared library:
    ```bash
    python3 scripts/package_python_wheel.py
    ```
  - GitHub Actions (`.github/workflows/build-and-release-sdk.yml`) builds `js/zero_rans_bytes.wasm` plus native shared libraries and wheels for Linux (`x86_64`, `aarch64`), macOS (`arm64`, `x86_64`), and Windows (`x86_64`), runs Rust/Python/Node cross-runtime parity and `zero_check_py` gates, packs the `npm` tarball and Python `sdist`, and publishes `SHA256SUMS`-verified assets on `v*` tags.

---

## Verification & Test Suite

Run the complete local verification suite with zero network calls and zero bytecode cache side effects:

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=python python3 tests/test_zero_rans_sdk.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests/test_sdk.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=python python3 -m unittest tests/test_titzer_compiler_e2e.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests/test_zero_check_py.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=python python3 -m blindcore.zero_check_py --domain all sklearn_blind/
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests/test_live_zero_knowledge_audit.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests/test_opaque_blind_e2e.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests/test_oblivious_sql_l25.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests/test_supertable_l4.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests/test_full_encrypted_sql.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests/test_blind_infer_e2e.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests/test_audio_vault_e2e.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests/test_sklearn_blind.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests/test_ui_self_test.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest apps/test_apps_1_2.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest gate/test_trirail_gate.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest gate/test_trirail_redteam_fuzz.py
node tests/test_web_sdk.mjs
node tests/test_akasha_sdk.mjs
node examples/06_akasha_encrypted_vault_and_rpc.mjs
node examples/07_akasha_typed_app_contracts.mjs
```

---

## Acknowledgments

Special thanks and a public shoutout to the **Ripwire** team for building deterministic, zero-dependency static analysis, AST lint checks, ranked symbol mapping, and structural clone/duplication detection tooling. Ripwire's zero-bloat engineering discipline directly shaped how we audit, deduplicate, and ship clean client SDKs and verification harnesses at Blind Labs.

---

## License

Licensed under the Apache License, Version 2.0 ([LICENSE](LICENSE)). The linked `zero-rans` compression engine ([blindlabs-ai/zero-rans](https://github.com/blindlabs-ai/zero-rans)) is licensed under `PolyForm-Noncommercial-1.0.0` (commercial licensing available from Blind Labs). See [NOTICE](NOTICE) for attribution, trademark reservations, and proprietary server-side scope boundaries.

Copyright 2026 Blind Labs (https://blindlabs.ai).

---

## Live Blind Labs Ecosystem

- **Blind Labs Platform:** [https://blindlabs.ai/](https://blindlabs.ai/) | [Drop-In Engine](https://blindlabs.ai/dropin/) | [Managed Hosting](https://blindlabs.ai/host/) | [Engineering Blog](https://blindlabs.ai/blog/)
- **BlindVPN (Powered by Zero-Dependency Rust):** [https://blindvpn.lol/](https://blindvpn.lol/) | [Guides & Benchmarks](https://blindvpn.lol/guides/) | [Linux VPN](https://blindvpn.lol/guides/linux-vpn/) | [Post-Quantum VPN](https://blindvpn.lol/guides/post-quantum-vpn/) | [WASM Lab](https://blindvpn.lol/lab)
