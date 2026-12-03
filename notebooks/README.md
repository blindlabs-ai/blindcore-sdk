# BlindCore Notebooks Index (Mode 1 Encrypted-at-Rest SQL vs. Mode 2 Pure Client-Side Zero-Knowledge)

For years, engineering, security, and finance teams were forced into an unfair tradeoff: keep sensitive data locked in silos where analytics and AI stall, ship plaintext to cloud servers and absorb breach and compliance liability, or pay legacy homomorphic encryption penalties that turn millisecond queries into 30-second bills. **You never had to choose between privacy, speed, and cost because your teams lacked skill -- legacy infrastructure simply couldn't compute on encrypted data fast and losslessly.**

This directory contains executable Jupyter notebooks comparing **Mode 1 (TLS / AES-256-GCM Encrypted-at-Rest SQL Engine, `/api/v1/query`)** against **Mode 2 (Pure Client-Side Encrypted Zero-Knowledge Compute, `/api/v1/blind/*` and `/api/v1/blind/jsonb/*`)** on live BlindCore Rust silicon.

## How Client-Side Encryption Works (Mode 2 Zero-Knowledge Contract)

Every notebook (`01` through `09`, plus `10` Pillar 4, `11`, and `12`) runs an explicit Mode 1 vs. Mode 2 security boundary and interposes a live localhost wire sniffer (`_Mode2WireSniffer` / `WireSniffProxy`) enforcing six hostile-auditor invariants:

1. **100% Client Key Custody:** Your client application generates and holds the secret decryption keys locally -- they never leave your machine. Every number is encrypted locally into a randomized `80 B` IND-CPA ciphertext before hitting the network, and every JSON payload is sealed locally in a length-hiding, authenticated AES-256-GCM encrypted envelope. Zero calls to `seal_values`, `seal_doc`, or `threshold_decrypt`, and zero `decrypted_aggregate` fields ever cross the wire.
2. **Zero Deterministic Binary-Class Tokens:** Sensitive class membership (sepsis, fraud, anomaly, high-acuity, phishing, bid/ask, watch-list, WoT trust) is encoded strictly as randomized IND-CPA `{0, 1}` and `{0, value}` indicators summed unconditionally across all rows, eliminating row-partition frequency analysis. Keyed `32 B` HMAC-SHA256 tokens (`blind_token` / `tok_slots_hex`) are reserved strictly for high-cardinality exact-match handles with fixed dummy-padded slots hiding arity.
3. **IND-CPA & Calibrated Shannon Entropy:** Every notebook verifies that encrypting the same integer twice produces distinct ciphertexts (`encrypt_int(42) != encrypt_int(42)`) and that variable ciphertext bytes exceed `7.95 bits/B` Shannon entropy (`N = 256`).
4. **Counterfactual Wrong-Key & AEAD Tamper Knockouts:** A freshly generated unauthorized client key fails to decrypt any aggregate, and flipping 1 bit of a sealed AES-256-GCM envelope deterministically raises `ValueError`.
5. **Cryptographic Integrity Receipt (`NSAU0001` SHA-256) & 1-Bit Tamper Knockout:** Every encrypted query or inference response passes local `NSAU0001` SHA-256 cryptographic receipt verification (`== True`), and flipping 1 bit of `receipt_hex` deterministically fails (`== False`).
6. **100% Lossless Zero-Error Parity:** Every Mode 2 client-decrypted aggregate (`SUM`, masked cohort `SUM`, `WEIGHTED_SUM`, sparse `CONTAINS`, `LATEST`, and neural/ML inference) matches the unencrypted plaintext oracle with `0.00e+00` error (`max_abs_err == 0`).

## Live Silicon Benchmark Matrix (`01` .. `09`)

Measured live against local `blindcore-api` with 100% raw wire capture (`0` plaintext leaks across `> 3.0 MB` total Mode 2 wire traffic, `0` execution errors, `100%` 7-bit ASCII, single-line embedded PNG figures):

| # | Notebook | Domain & Mode 2 Engine | Size | Mode 1 SQL (Ingest / Queries / Wire) | Mode 2 Client-Side Encrypted (Encrypt / Ingest / Blind Queries [Engine] / Decrypt / Wire) | Entropy (`b/B`) | Parity & Audit |
| :-: | :--- | :--- | :---: | :--- | :--- | :---: | :--- |
| 01 | `01_hospital_hipaa_sklearn_pipeline.ipynb` | Hospital ICU Sepsis Cohort (Blind OLAP) | 200 rows | `36.89 ms` / `3.21 ms` / `9.6 KB` | `268.52 ms` / `25.79 ms` / `29.83 ms` (`25.51 ms`) / `9.34 ms` / `203.0 KB` | `7.9765` | `0.00e+00`, `0` leaks / `341,708 B`, PASS |
| 02 | `02_banking_fraud_sklearn_pipeline.ipynb` | Banking Payment Fraud Ledger (Blind OLAP) | 200 rows | `44.19 ms` / `6.83 ms` / `10.1 KB` | `281.66 ms` / `28.79 ms` / `29.28 ms` (`23.52 ms`) / `7.83 ms` / `203.4 KB` | `7.9809` | `0.00e+00`, `0` leaks / `342,145 B`, PASS |
| 03 | `03_defense_telemetry_sklearn_pipeline.ipynb` | Defense UAV Sensor Telemetry (Blind OLAP) | 200 rows | `37.19 ms` / `2.62 ms` / `9.6 KB` | `227.28 ms` / `21.02 ms` / `26.61 ms` (`22.22 ms`) / `8.04 ms` / `203.2 KB` | `7.9808` | `0.00e+00`, `0` leaks / `341,923 B`, PASS |
| 04 | `04_homomorphic_blind_compute_demo.ipynb` | Hospital Claims OLAP + Blind Ridge (Blind OLAP) | 250 rows | `64.34 ms` / `3.00 ms` / `12.4 KB` | `267.59 ms` / `28.17 ms` / `35.72 ms` (`31.65 ms`) / `7.89 ms` / `253.2 KB` | `7.9790` | `0.00e+00`, `0` leaks / `393,295 B`, PASS |
| 05 | `05_blind_jsonb_nosql_demo.ipynb` | Email Security Store + Blind MNB (BlindJSONB) | 160 docs | `37.21 ms` / `3.75 ms` / `9.9 KB` | `173.29 ms` / `20.75 ms` / `14.52 ms` (`10.03 ms`) / `2.23 ms` / `260.4 KB` | `7.9814` | `0.00e+00`, `0` leaks / `304,320 B`, PASS |
| 06 | `06_agent_private_brain.ipynb` | AI Agent Private Brain (App 01 + BlindJSONB) | 160 docs | `45.86 ms` / `3.12 ms` / `10.0 KB` | `231.45 ms` / `16.93 ms` / `12.13 ms` (`9.44 ms`) / `2.43 ms` / `260.4 KB` | `7.9813` | `0.00e+00`, `0` leaks / `304,320 B`, PASS |
| 07 | `07_sealed_bid_darkpool.ipynb` | Sealed-Bid OTC Dark Pool (App 02 + Blind OLAP) | 200 rows | `37.33 ms` / `2.90 ms` / `9.4 KB` | `241.64 ms` / `23.20 ms` / `24.72 ms` (`20.63 ms`) / `9.35 ms` / `204.6 KB` | `7.9794` | `0.00e+00`, `0` leaks / `343,431 B`, PASS |
| 08 | `08_consortium_fraud_credit.ipynb` | Consortium Fraud & Credit (App 03 + Blind OLAP) | 200 rows | `40.26 ms` / `4.05 ms` / `10.6 KB` | `267.58 ms` / `23.74 ms` / `25.53 ms` (`21.34 ms`) / `9.23 ms` / `204.2 KB` | `7.9774` | `0.00e+00`, `0` leaks / `342,999 B`, PASS |
| 09 | `09_nostr_blind_relay.ipynb` | Decentralized Nostr Blind Relay (App 04 + BlindJSONB) | 160 docs | `46.32 ms` / `3.30 ms` / `9.8 KB` | `188.56 ms` / `18.21 ms` / `11.46 ms` (`8.04 ms`) / `3.16 ms` / `260.4 KB` | `7.9813` | `0.00e+00`, `0` leaks / `304,320 B`, PASS |

## Benchmark & AI Suites (`10` .. `12`)

- `10_encrypted_storage_compression_benchmark.ipynb`: 4-pillar live benchmark proving **9.85x - 11.59x smaller encrypted storage** (`677,680 B` vs. `6.67 MB - 7.86 MB` in PostgreSQL/MongoDB/ClickHouse), **11.4x - 140.2x faster encrypted queries** vs. unencrypted SQLite & PostgreSQL 16 (`0.00e+00` Exact-Q error), **20.3x faster** in-engine ML scoring, and Mode 2 zero-knowledge client compute.
- `11_encrypted_sklearn_suite_benchmark.ipynb`: Drop-in encrypted `scikit-learn` (`sklearn_blind/`) across all `8` estimator families (`23/23` live estimators PASS vs. stock `scikit-learn 1.8.0`), **11.99x faster** batch-accelerated `BlindMultinomialNB` (`350.44 ms` vs. `4,202.90 ms`, `Max |dP| = 5.37e-06`, `100.0%` argmax match), and hostile MITM wire audit (`185,565 B` over `11` requests, `0` leaks, `7.9782 bits/B`, `NSAU0001` receipt + 1-bit tamper + wrong-key knockouts PASS).
- `12_encrypted_neural_bi_inference_benchmark.ipynb`: Live Mode 2 client-side encrypted AI inference via `POST /api/v1/blind/infer` delivering **100% lossless accuracy (`max_abs_err == 0`)** across four turnkey enterprise workloads -- **Encrypted LLM Q&A & Business Reasoning** (trained `496,604`-param Looped Mini Transformer `models/looped_mini_v2_r4_lsl.pt` on 6 live business & acquisition queries: `10,828.5 tok/s` CPU backbone, **`924.8` encrypted tok/s server / `164.1` E2E tok/s**, `10.0x` readout compression `10,036 B` vs. `100,352 B` FP16, `100.0%` token parity, `max_abs_err == 0`, and clean `INSUFFICIENT SIGNAL` abstention on noisy input), **Encrypted Voice & Meeting Text Transcription** (real `openai/whisper-tiny`, `37,760,640` params on `6` real `16 kHz` business WAV clips: `151.0 MB` FP32 / `75.5 MB` FP16 -> **`32.3 MB` compressed**, `2.34x` vs FP16 / `4.68x` vs FP32 with **`6/6` exact match / `0.0 WER` vs FP32**, `69.2 tok/s` quantized CPU decode at `RTF 0.028`, plus live encrypted `6`-clip audio readout and `30`-token decoder stream at **`427.4` encrypted tok/s server / `37.1` E2E tok/s**, `max_abs_err == 0`), **Encrypted JEV Decision Model**, and **Encrypted Image Classification** -- at **`$0.0123` per 1M inferences** on commodity CPUs (`1,813` inf/sec, `16.05x` 6-tenant batch speedup, `10.855 ms` vs. `174.261 ms`) compared to `$0.18` on cloud A100 GPUs and `$53.33` for legacy FHE. Hostile MITM wire audit: `28,613,184 B` across `27` live requests, `0` plaintext leaks, `7.9789 bits/B` Shannon entropy, IND-CPA, wrong-key, zero-model, and `NSAU0001` + 1-bit tamper knockouts PASS.

## Next Step: 30-Day Live Shadow Proof (Zero Risk)

Keep your existing database, `scikit-learn` pipelines, and security perimeter untouched. Point a shadow copy of one real workload at BlindCore for 30 days, run the wire sniffer yourself, and verify zero plaintext leaks, lossless accuracy, and hard cloud/GPU savings before changing a single production workflow.

## Running Locally

```bash
export BLINDCORE_URL="http://127.0.0.1:3001"
export BLINDCORE_TOKEN="<your-api-token>"
jupyter nbconvert --to notebook --execute --inplace notebooks/01_hospital_hipaa_sklearn_pipeline.ipynb
```
