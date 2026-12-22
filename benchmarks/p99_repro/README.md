# BlindCore Black-Box Adversarial Benchmark & Verification Kit

Self-contained, black-box reproduction harness, deterministic SplitMix64 data generators,
exact SQL query suites, `EXPLAIN (ANALYZE, BUFFERS)` logs, Hermitage ACID isolation probes,
10-cycle `SIGKILL` crash-recovery & full-directory encryption forensics, and raw measured JSON receipts.

BlindCore's database engine remains proprietary and closed-source (stripped Linux evaluation binary
available from Blind Labs); every benchmark harness, schema, query, checksum, and raw JSON receipt
in this directory is publicly inspectable and directly runnable against PostgreSQL 16.15 and ClickHouse 27.1.

## Cryptographic Operating Modes (Explicit Separation)

- **Mode 1 (Encrypted At-Rest Storage + Full SQL):** Every persisted WAL frame and storage slab
  is sealed with AES-256-GCM (per-frame CSPRNG salt + HKDF; `0` plaintext canary hits across WAL,
  slabs, and parity stripes even on pre-compaction `SIGKILL` at 80 ms). Full SQL joins, windows,
  and subqueries execute in trusted server / enclave RAM. Sections 1, 2, 4, and 5 below run in Mode 1.
- **Mode 2 (Zero-Server-Key Homomorphic Analytics, `--zero-key-server`):** The server holds `0`
  customer decryption keys (`enclave_required = false`, `0` wire/disk plaintext canary hits) and
  executes exact encrypted `COUNT`, additive/weighted `SUM`/`AVG`, `GROUP BY`, `BRC` range-filtered
  aggregates, blinded `HMAC-SHA256` trigram `LIKE`, blinded 3-way equi-join, and client-side Top-K
  over packed Ring-LWE (`N = 8192`) ciphertexts. See Section 6 for the explicit L1/L2 leakage profile.

## 1. Same-Host EPYC 9645: Encrypted BlindCore vs. ClickHouse 27.1 (Heavy-Tail Hard SQL)

Source: `results_2026-12-21_clickhouse_heavy_tail.json` (query cache OFF, persistent HTTP/1.1,
exact SHA-256 parity on every query; `p99.9` suppressed whenever `N < 2000`).

| Workload | N | BlindCore ENC p50 / p99 (ms) | ClickHouse 27.1 p50 / p99 (ms) | p50 Win | p99 Win | Parity |
| :--- | ---: | :---: | :---: | :---: | :---: | :---: |
| `M2M_BRIDGE_JOIN` | 100 | 5.40 / 6.80 | 20.63 / 24.76 | 3.82x | 3.64x | True |
| `CORRELATED_EXISTS` | 100 | 5.00 / 5.49 | 10.58 / 13.32 | 2.12x | 2.43x | True |
| `CORRELATED_SCALAR_AVG` | 100 | 4.53 / 6.86 | 8.14 / 9.99 | 1.80x | 1.46x | True |
| `COMPLEX_WINDOWS_100K` | 50 | 3.35 / 4.41 | 11.19 / 11.67 | 3.34x | 2.65x | True |
| `LARGE_RESULT_SET_100K` | 50 | 18.04 / 20.77 | 4.37 / 5.63 | 0.24x | 0.27x | True |
| `DYNAMIC_AD_HOC_1000` | 1000 | 1.84 / 2.97 | 4.16 / 5.87 | 2.26x | 1.98x | True |

### Scale, Cold-Start, C=1,000 Concurrency & 180s Continuous Soak

- **Full-Directory Encryption Audit (`drop_caches=3`):** `0` plaintext canary hits across `104` files (`2086.0 MiB`), WAL entropy `7.9998 bits/B`.
- **`C = 1,000` `1M_AGG` (15 s):** BlindCore `2342.9 RPS` (`0.00%` err, peak `490.2 MiB`) vs ClickHouse `1326.9 RPS` (`0.00%` err, peak `92.0 MiB`).
- **`C = 1,000` `1M_PK_LOOKUP` (15 s):** BlindCore `13763.0 RPS` of `200 OK` (`0` OOM, `0` 5xx, peak `794.9 MiB`, `p50=0.25 ms`; excess single-IP burst shed via intentional `HTTP 429`) vs ClickHouse `3158.7 RPS` (`p50=166.52 ms`).
- **180s Continuous Mixed Soak (`16R + 2W + live backups + 500ms compaction`):** `60235` reads, `545500` rows written, `5` live full-dir backups, `0` errors, `fd_delta = 0` (`39 -> 39`).
- **Large-N (`N = 10,000`), Open-Loop Zero-CO, 5-Table Snowflake & Mixed `32R + 4W`:** See `results_2026-12-21_clickhouse_scale.json`.

## 2. Same-Host Ryzen 9: Encrypted BlindCore vs. PostgreSQL 16.15 (`Workers Launched: 8/8` + `pg_trgm` GIN)

Sources: `results_2026-12-21_pg16_heavy_tail.json` (true `ALTER TABLE ... SET (parallel_workers = 8)` verified in `EXPLAIN (ANALYZE, BUFFERS)`) and `results_2026-12-21_pg16_trgm.json` (`pg_trgm 1.6` GIN `Bitmap Index Scan`, `0` `Seq Scan`).

| Workload | N | BlindCore ENC p50 / p99 (ms) | PG 16.15 p50 / p99 (ms) | p50 Win | p99 Win |
| :--- | ---: | :---: | :---: | :---: | :---: |
| `M2M_BRIDGE_JOIN` | 50 | 8.89 / 11.90 | 228.84 / 252.82 | 25.73x | 21.25x |
| `CORRELATED_EXISTS` | 50 | 4.51 / 8.29 | 68.47 / 71.90 | 15.19x | 8.68x |
| `CORRELATED_SCALAR_AVG` | 50 | 9.69 / 11.24 | > 15,000 (57014) | > 1,500x | > 1,300x |
| `COMPLEX_WINDOWS_100K` | 50 | 6.14 / 35.77 | 204.01 / 232.68 | 33.24x | 6.50x |
| `LARGE_RESULT_SET_100K` | 50 | 138.81 / 253.51 | 414.81 / 521.58 | 2.99x | 2.06x |
| `1M_3WAY_JOIN_PARALLEL8` | 50 | 2.97 / 4.78 | 77.53 / 86.71 | 26.09x | 18.14x |
| `DYNAMIC_AD_HOC_1000` (1000 unique SQL) | 1000 | 1.94 / 2.88 | 32.03 / 36.55 | 16.53x | 12.67x |
| `100K_PK_LOOKUP` (Native PGWire v3) | 10000 | 0.0479 / 0.0662 | 0.1221 / 0.1552 | 2.55x | 2.34x |
| `100K_LIKE_REFRIGERATED_TRGM` | 2000 | 0.48 / 0.64 | 1.51 / 2.19 | 3.14x | 3.44x |
| `5WAY_SNOWFLAKE_JOIN` | 100 | 10.66 / 13.23 | 240.89 / 256.23 | 22.60x | 19.36x |
| `1M_ZIPF_JOIN` | 100 | 2.35 / 2.51 | 167.42 / 175.19 | 71.24x | 69.71x |
| `1M_DISTINCT_GROUP_BY` | 50 | 77.04 / 88.62 | 685.83 / 740.29 | 8.90x | 8.35x |

## 3. Crash Durability, Hermitage MVCC Matrix, 3-Node Failover & Baseline Mode 2 Wire Forensics

Source: `results_2026-12-21_crash_mvcc_ha.json`.

- **10-Cycle `SIGKILL` Crash Recovery + Pre-Compaction WAL Encryption:** `10/10` cycles conserved `SUM(balance) == 200000`, `0` lost acknowledged writes, **`0` plaintext hits** in uncompacted WAL, **`0` plaintext hits** post-10-cycle across ALL disk files; wrong-key (`refused=True`), missing-key (`refused=True`), and 1-bit WAL flip (`refused=True`) all fail closed.
- **Hermitage MVCC Matrix (Live TCP PGWire `SCRAM-SHA-256`):** `G0=PREVENTED`, `G1a=PREVENTED`, `G1b=PREVENTED`, `G1c=PREVENTED`, `P4=PREVENTED`, `G2-item (same table)=PREVENTED`, `G2-item (disjoint tables)=ALLOWED_UNDER_SI` (honest Snapshot Isolation boundary).
- **3-Node Failover (`SIGKILL` + `SIGSTOP` + `SIGCONT` behind Cutover LB, `C=32`):** `19492 / 19492` OK, `0` errors, `0` SHA-256 corruptions.
- **Baseline Mode 2 (`--zero-key-server`, `K_server == empty`):** `COUNT` `HTTP 200`, exact encrypted `SUM` on `10k` and `100k` rows, `{}` wire leaks across `21 MB` captured payloads, `{}` disk leaks across `21` files.

## 4. EPYC 9645 Equal-Memory Cgroup v2 (`512M..8G`): Wave 6.1 `37/37` Clean Sweep

Source: `epyc_cgroup_equal_ram_results.json` (`systemd-run --scope -p MemoryMax=M -p MemorySwapMax=0`,
`BLINDCORE_MAX_THREADS=8`, `drop_caches=3`, `0` OOM kills, `0` swap, `0` plaintext leaks, `100%` SHA-256 parity
vs ClickHouse `27.1.1.1549`; pricing `$0.20/hr` EPYC 8-vCPU NVMe bare-metal reference).

- **Sweep Scorecard:** **Suite A `20/20`** (`10M`, warm p50 + warm `$/1M` + cold-inclusive `$/1M`), **Suite B `12/12`** (`50M` & `100M` beyond-RAM), **Suite C `4/4`** (fair `C=500` @ `2G` & `4G`), **Suite D `1/1`** (`TSV_100K`) = **`37/37` clean sweep**.

### Suite A: `10M` Equal-Memory Matrix (`20/20` Wins on p50, Warm `$/1M`, & Cold-Incl `$/1M`)

| Query | Budget | BC Cold (ms) | BC Warm p50 | CH Warm p50 | Speedup | BC/CH Warm $/1M | BC/CH Cold-Incl $/1M | Peak / Anon (MiB) | Parity |
| :--- | :--- | ---: | ---: | ---: | ---: | :---: | :---: | :---: | :---: |
| `10M_3WAY_JOIN` | `512M` | 227.35 | 98.14 | 499.53 | 5.09x | $5.475 / $27.966 | $5.705 / $28.160 | 187.3 / 97.9 | True |
| `10M_3WAY_JOIN` | `1G` | 234.81 | 87.60 | 489.13 | 5.58x | $4.871 / $27.346 | $5.134 / $27.488 | 185.2 / 98.3 | True |
| `10M_3WAY_JOIN` | `2G` | 216.56 | 17.79 | 510.12 | 28.67x | $1.010 / $28.495 | $1.366 / $28.591 | 373.4 / 288.3 | True |
| `10M_3WAY_JOIN` | `4G` | 202.94 | 16.30 | 132.74 | 8.14x | $0.948 / $7.316 | $1.281 / $7.327 | 373.4 / 288.3 | True |
| `10M_3WAY_JOIN` | `8G` | 206.41 | 20.27 | 55.44 | 2.74x | $1.075 / $3.179 | $1.410 / $3.320 | 373.6 / 288.3 | True |
| `10M_FILTERED_AGG` | `512M` | 77.41 | 46.37 | 65.99 | 1.42x | $2.618 / $3.733 | $2.651 / $3.777 | 67.2 / 18.3 | True |
| `10M_FILTERED_AGG` | `1G` | 86.30 | 4.53 | 65.64 | 14.49x | $0.262 / $3.702 | $0.351 / $3.716 | 208.1 / 160.3 | True |
| `10M_FILTERED_AGG` | `2G` | 89.93 | 4.35 | 65.86 | 15.15x | $0.258 / $3.732 | $0.351 / $3.755 | 208.0 / 160.0 | True |
| `10M_FILTERED_AGG` | `4G` | 93.70 | 4.27 | 11.00 | 2.57x | $0.253 / $0.655 | $0.350 / $0.671 | 208.2 / 160.3 | True |
| `10M_FILTERED_AGG` | `8G` | 84.64 | 5.75 | 8.08 | 1.40x | $0.318 / $0.503 | $0.404 / $0.534 | 208.1 / 160.3 | True |
| `10M_1M_GROUPS_TOP50` | `512M` | 195.03 | 140.02 | 282.85 | 2.02x | $7.809 / $16.158 | $7.953 / $18.061 | 173.7 / 119.5 | True |
| `10M_1M_GROUPS_TOP50` | `1G` | 121.85 | 27.18 | 279.94 | 10.30x | $1.544 / $15.706 | $1.793 / $16.056 | 298.2 / 244.7 | True |
| `10M_1M_GROUPS_TOP50` | `2G` | 123.23 | 33.41 | 288.37 | 8.63x | $1.855 / $16.363 | $2.093 / $16.642 | 297.1 / 243.5 | True |
| `10M_1M_GROUPS_TOP50` | `4G` | 143.85 | 35.10 | 80.79 | 2.30x | $2.044 / $4.649 | $2.327 / $4.672 | 296.7 / 243.0 | True |
| `10M_1M_GROUPS_TOP50` | `8G` | 124.90 | 33.06 | 38.74 | 1.17x | $1.821 / $2.316 | $2.065 / $2.519 | 297.9 / 244.3 | True |
| `10M_DYNAMIC_UNCACHED` | `512M` | 82.93 | 48.11 | 67.53 | 1.40x | $2.745 / $3.823 | $2.764 / $3.847 | 67.8 / 19.6 | True |
| `10M_DYNAMIC_UNCACHED` | `1G` | 91.07 | 4.23 | 66.64 | 15.74x | $0.254 / $3.724 | $0.302 / $3.733 | 208.2 / 160.3 | True |
| `10M_DYNAMIC_UNCACHED` | `2G` | 91.16 | 4.47 | 64.95 | 14.54x | $0.261 / $3.653 | $0.309 / $3.664 | 208.1 / 160.0 | True |
| `10M_DYNAMIC_UNCACHED` | `4G` | 93.17 | 4.04 | 10.57 | 2.62x | $0.225 / $0.619 | $0.274 / $0.628 | 208.4 / 160.3 | True |
| `10M_DYNAMIC_UNCACHED` | `8G` | 95.69 | 5.26 | 7.85 | 1.49x | $0.271 / $0.469 | $0.322 / $0.484 | 208.1 / 160.3 | True |

### Suite B (`50M` & `100M` Beyond-RAM, `12/12`), Suite C (`C=500`, `4/4`) & Suite D (`TSV_100K`, `1/1`)

| Suite / Workload | Budget | BlindCore | ClickHouse 27.1 | Win | BC Peak / Anon (MiB) | CH Peak (MiB) | Notes |
| :--- | :--- | ---: | ---: | :---: | :---: | :---: | :--- |
| `B: 50M FILTERED_AGG` | `512M` / `1G` | 184.64 / 183.82 ms | 309.09 / 314.10 ms | 1.67x / 1.71x | 237.2 / 50.1 | 512.0 / 880.5 | Parity True, 0 OOM |
| `B: 50M 3WAY_JOIN` | `512M` / `1G` | 510.35 / 528.45 ms | 2680.58 / 2630.33 ms | 5.25x / 4.98x | 502.9 / 136.8 | 512.0 / 1024.0 | Parity True, 0 OOM |
| `B: 50M 1M_GROUPS_TOP50` | `512M` / `1G` | 608.91 / 614.78 ms | 1434.61 / 1375.47 ms | 2.36x / 2.24x | 377.4 / 162.4 | 512.0 / 1024.0 | Parity True, 0 OOM |
| `B: 100M FILTERED_AGG` | `512M` / `1G` | 458.37 / 499.41 ms | 765.89 / 615.16 ms | 1.67x / 1.23x | 389.4 / 22.1 | 512.0 / 988.1 | Parity True, 0 OOM |
| `B: 100M 3WAY_JOIN` | `512M` / `1G` | 1730.55 / 1133.79 ms | 5239.79 / 5207.64 ms | 3.03x / 4.59x | 512.0 / 101.4 | 512.0 / 1024.0 | Parity True, 0 OOM |
| `B: 100M 1M_GROUPS_TOP50` | `512M` / `1G` | 1449.60 / 1136.37 ms | 2876.31 / 2704.88 ms | 1.98x / 2.38x | 512.0 / 125.2 | 512.0 / 1024.0 | Parity True, 0 OOM |
| `C: 10M_FILTERED_AGG (C=500)` | `2G` | 337.65 RPS (0.14% err) | 51.13 RPS (96.66% err) | 6.60x | 263.09 / 199.33 | 2048.21 | 0 OOM, 0 swap |
| `C: 10M_FILTERED_AGG (C=500)` | `4G` | 319.36 RPS (0.11% err) | 271.36 RPS (0.00% err) | 1.18x | 263.89 / 200.07 | 4002.59 | 0 OOM, 0 swap |
| `C: 10M_PK_LOOKUP (C=500)` | `2G` | 7140.04 RPS (0.00% err) | 1134.46 RPS (81.93% err) | 6.29x | 63.10 / 31.66 | 2048.24 | 0 OOM, 0 swap |
| `C: 10M_PK_LOOKUP (C=500)` | `4G` | 6874.89 RPS (0.00% err) | 3152.42 RPS (0.01% err) | 2.18x | 1664.75 / 1399.28 | 4095.96 | 0 OOM, 0 swap |
| `D: TSV_100K (orders_1m)` | `4G` | 3.79 ms (263.01 QPS) | 4.37 ms (CH ref) | 1.15x | - | - | 100,001 lines, 2,422,269 B |

## 5. Ryzen 9 3900X (`16G`/`32G`): `1B (100 GB)` & `1.00 TiB (32G)` Head-to-Head vs. ClickHouse `27.1.1.1636`

Sources: `ryzen_1b_1tb_ch_results.json`, `ryzen_1b_1tb_bc_results.json`, generator `gen_1tb.rs`,
and harnesses `bench_ch_1tb.py` / `bench_bc_1tb.py` (seed `0xB11DC0AE20260001`, `MemorySwapMax=0`,
`drop_caches=3`, `max_threads=24`, bare-metal pricing `$0.14/hr`).
Result: **`15/15` exact SHA-256 parity**, **`0` OOM kills**, **`0` swap** across both loads and all 15 query cells,
`0` canary leaks, min entropy `7.9991 bits/B`.

| Dataset | Engine | Rows / Raw Logical | Load Wall (s) | Ingest Cap | Total Disk GiB | Parity File | Security | Swap=0 / OOM |
| :--- | :--- | :--- | ---: | :--- | ---: | :--- | :--- | :---: |
| `1b_100gb` | BlindCore W6.2 | 1B / 100.0 GB | 273.43 (1.63x faster) | `32G` | 25.217 | 2.808 GiB | AES-256-GCM, 3820/3820, min 7.9991 bpb, 0 leaks | True / 0 |
| `1b_100gb` | ClickHouse 27.1.1 | 1B / 100.0 GB | 446.26 | `64G` | 63.488 | none | Unencrypted `ZSTD(3)` | True / 0 |
| `1tb_32gb` | BlindCore W6.2 | 2B / 1,024.0 GB | 2603.19 | `32G` | 308.327 (9.64x RAM) | 34.275 GiB | AES-256-GCM, 7635/7635, min 7.9992 bpb, 0 leaks | True / 0 |
| `1tb_32gb` | ClickHouse 27.1.1 | 2B / 1,024.0 GB | 1999.52 | `64G` | 290.741 | none | Unencrypted `ZSTD(3)` | True / 0 |

### `1.00 TiB` (`1tb_32gb`, `32G` cgroup v2, `4/5` Warm p50 Wins, `5/5` Exact SHA-256 Parity)

| Query | BC Cold (ms) | BC Warm p50 / p99 (ms) | CH Warm p50 / p99 (ms) | Warm p50 Winner | BC/CH Warm $/1M | BC Peak / Anon (MiB) | IO R (MiB) | Parity |
| :--- | ---: | :---: | :---: | :---: | :---: | :---: | ---: | :---: |
| `Q1_COUNT_STAR` | 103.314 | 3.854 / 4.093 | 4.177 / 6.884 | **1.08x BC** | $0.1548 / $0.1978 | 187.96 / 38.36 | 122.40 | True |
| `Q2_FILTERED_AGG` | 4682.059 | 4242.615 / 4264.996 | 2884.306 / 3579.335 | 1.47x CH* | $165.0156 / $109.4371 | 5479.04 / 125.76 | 5308.62 | True |
| `Q3_3WAY_JOIN` | 11770.430 | 10902.127 / 11080.727 | 11762.768 / 12437.295 | **1.08x BC** | $423.5665 / $428.7224 | 14538.25 / 304.18 | 14193.43 | True |
| `Q4_1M_GROUPS_TOP50` | 15714.141 | 12739.689 / 13028.669 | 33933.112 / 53648.687 | **2.66x BC** | $498.7341 / $1702.9899 | 10905.96 / 451.75 | 10405.09 | True |
| `Q5_PK_LOOKUP` | 211.438 | 0.241 / 0.290 | 28.154 / 32.787 | **116.82x BC** | $0.0105 / $1.1070 | 1380.24 / 1033.71 | 316.69 | True |

\*Honest disclosure: on `Q2_FILTERED_AGG`, unencrypted ClickHouse `ZSTD(3)` (no AEAD, no P+Q parity)
is faster on warm p50 (`1.47x` at `1 TB @ 32G`, `3.10x` at `1B @ 16G`, `2.25x` at `1B @ 32G`), while
BlindCore cold `Q2` at `1 TB` is `4682.1 ms` vs `4437.1 ms` (`1.06x`). Full `1B @ 16G` and `1B @ 32G`
cells (including `Q4_1M_GROUPS_TOP50` `2.26x`/`2.31x` and `Q5_PK_LOOKUP` `19.49x`/`29.92x` wins) are
recorded in `ryzen_1b_1tb_ch_results.json` and `ryzen_1b_1tb_bc_results.json`.

## 6. Mode 2 (`--zero-key-server`): Hosted Zero-Key Ring-LWE (`N=8192`) & Narrow-Waist SQL

Sources: `mode2_zero_key_results.json` and `mode2_narrow_waist_results.json` (AMD Ryzen 9 3900X,
`RLWE-BGV-ADD-V1-P50`, `N = 8192`, `q0 = 1125899906826241`, `t_mod = 1073741824`, `CBD21` `sigma = 3.2404`,
`max_l1_weight_sum = 24966`, zero-waste 50-bit packing, `server_secret_keys = 0`, `enclave_required = false`).

### 6.1 Hosted Zero-Key Ring-LWE (`100k` / `1M` / `10M` Rows, `100%` Exact Parity, `0` Canary Hits)

- Footprint: `100k` -> `10.25 B/row` (`25.20 MiB` RSS, entropy `7.9946 bpb`), `1M` -> `6.66 B/row` (`86.10 MiB` RSS, `7.9993 bpb`), `10M` -> `6.30 B/row` (`429.08 MiB` RSS, `7.9993 bpb`, `60.91 MiB` on disk).
- Fail-closed guards: `seal_values` returns `HTTP 403`; weight above noise bound returns `HTTP 422`.

| Operation (`10M` rows) | HTTP p50 (ms) | HTTP p99 (ms) | Client Dec (ms) | E2E p50 (ms) | QPS (HTTP p50) | Resp (B) | Exact |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `COUNT` | 0.0544 | 0.1347 | 0.0000 | 0.0544 | 18382.02 | 48 | True |
| `SUM_AVG_ROLLUP` | 1.0731 | 5.0131 | 1.7736 | 2.8467 | 931.88 | 102496 | True |
| `SUM_AVG_SCAN` | 58.7323 | 519.3563 | 1.9234 | 60.6557 | 17.03 | 102496 | True |
| `WHERE_EQ_ROLLUP` | 0.3591 | 3.5154 | 1.7295 | 2.0886 | 2785.07 | 102496 | True |
| `GROUP_BY_REGION_ROLLUP` | 3.4136 | 143.4592 | 19.7664 | 23.1799 | 292.95 | 1024528 | True |
| `GROUP_BY_CUSTOMER_ROLLUP` | 0.2548 | 4.1008 | 1.4472 | 1.7020 | 3924.55 | 102496 | True |
| `PK_LOOKUP_ENCRYPTED_BLOB_V1` | 0.0462 | 0.0612 | 0.0158 | 0.0621 | 21635.19 | 156 | True |

### 6.2 Unified Zero-Key Narrow-Waist SQL (Peak RSS `413.91 MiB`, `0` Canary Hits)

| Workload | Rows | Server p50 / p99 (ms) | Client p50 / p99 (ms) | E2E p50 / p99 (ms) | Resp (B) | Exact |
| :--- | ---: | :---: | :---: | :---: | ---: | :---: |
| `BRC_RANGE_FILTERED_AGG` | 100,000 | 0.394 / 0.694 | 4.155 / 6.866 | 4.555 / 7.029 | 204800 | True |
| `BRC_RANGE_FILTERED_AGG` | 1,000,000 | 0.285 / 0.588 | 3.673 / 6.851 | 3.986 / 7.088 | 204800 | True |
| `BRC_RANGE_FILTERED_AGG` | 10,000,000 | 0.427 / 0.665 | 4.415 / 6.280 | 4.842 / 6.531 | 204800 | True |
| `BLIND_TRIGRAM_LIKE_REFRIGERATED` | 100,000 | 0.193 / 0.285 | 13.114 / 432.877 | 13.308 / 433.130 | 396736 | True |
| `BLIND_TRIGRAM_LIKE_FRIGER` | 100,000 | 0.153 / 1.157 | 9.609 / 86.303 | 9.723 / 86.395 | 396736 | True |
| `BLIND_TRIGRAM_LIKE_REFRIGERATED` | 1,000,000 | 2.282 / 7.279 | 203.588 / 695.458 | 205.388 / 698.626 | 3995264 | True |
| `BLIND_3WAY_JOIN` | 100,000 | 3.836 / 11.514 | 1.645 / 3.954 | 5.779 / 12.999 | 102616 | True |
| `BLIND_3WAY_JOIN` | 1,000,000 | 5.722 / 331.294 | 1.615 / 2.648 | 7.283 / 332.909 | 102616 | True |
| `BLIND_3WAY_JOIN` | 10,000,000 | 15.603 / 153.953 | 1.571 / 1.768 | 17.173 / 155.474 | 102616 | True |
| `BLIND_GROUPBY_CLIENT_TOPK` | 100,000 | 0.038 / 0.094 | 4.601 / 5.798 | 4.628 / 5.832 | 134400 | True |
| `BLIND_GROUPBY_CLIENT_TOPK` | 1,000,000 | 0.032 / 0.078 | 1.621 / 1.866 | 1.655 / 1.899 | 134400 | True |
| `BLIND_GROUPBY_CLIENT_TOPK` | 10,000,000 | 0.020 / 0.060 | 1.723 / 2.165 | 1.746 / 2.191 | 134400 | True |

### Explicit Mode 2 Leakage Profile (Structured Encryption, Non-ORAM)

- **Server never learns:** `rlwe_secret_s`, `k_brc`, `k_trgm`, `k_join`, `k_grp`, `k_doc`, plaintext `amounts`, leaf range endpoints, document plaintext, entity IDs, or group sum ordering (`server_order_leakage = false`).
- **Server learns (L1/L2):** `brc_dyadic_bucket_membership`, `brc_query_node_count`, `trigram_posting_lengths`, `trigram_cooccurrence`, `blinded_join_equality_pattern`, `blinded_group_membership_and_counts`, `row_counts_and_volume`, and `encrypted_blob_pad2_bucket_sizes`.
- **Flags:** `oram = false`, `ope_used = false`, `plaintext_stored = false`, `external_crypto_audit = false`, `fips_cmvp = false`.
- **Join partition disclosure:** Full row-level blinded HMAC 3-way equi-join executes for `COUNT(*)`; `SUM(amount)` uses packed Ring-LWE ciphertexts partitioned by blinded `(region_tok, tier_tok, cat_tok)` tokens.

## Quick Start

```bash
# Build the standalone SplitMix64 1B/1TB data generator (zero engine code)
rustc -O --edition 2021 gen_1tb.rs -o gen_1tb

# Run 1B/1TB cgroup v2 ClickHouse baseline and BlindCore head-to-head
BENCH_WORK_ROOT=/tmp/bench_1tb CLICKHOUSE_BIN=/path/to/clickhouse GEN_1TB_BIN=./gen_1tb python3 bench_ch_1tb.py --help
BENCH_WORK_ROOT=/tmp/bench_1tb BLINDCORE_BULK_BIN=/path/to/blindcore-bulk-load BLINDCORE_API_BIN=/path/to/blindcore-api python3 bench_bc_1tb.py --help

# Run PostgreSQL 16.15 pg_trgm + hard-shapes parity suite
python3 run_pg16_parity.py --blindcore-bin /path/to/blindcore-api

# Run PostgreSQL 16.15 parallel=8 heavy-tail SQL + PGWire v3 suite
python3 run_pg16_heavy_tail.py --blindcore-bin /path/to/blindcore-api

# Run 10-cycle SIGKILL, Hermitage MVCC, 3-node failover & Mode 2 forensics
python3 run_crash_mvcc_ha_audit.py --blindcore-bin /path/to/blindcore-api --cutover-bin /path/to/blindcore-cutover
```
