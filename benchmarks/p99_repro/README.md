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
  and subqueries execute in trusted server / enclave RAM. All SQL tables below run in Mode 1.
- **Mode 2 (Zero-Server-Key Homomorphic Analytics, `--zero-key-server`):** The server holds `0`
  customer decryption keys (`0` wire key/plaintext leaks across `21 MB` captured HTTP payloads, `0`
  disk leaks) and executes exact encrypted `COUNT` and additive `SUM` decrypted client-side.
  General multi-table SQL joins do NOT execute in Mode 2.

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
| `M2M_BRIDGE_JOIN` | 50 | 8.47 / 12.06 | 228.36 / 238.48 | 26.95x | 19.77x |
| `CORRELATED_EXISTS` | 50 | 4.69 / 8.98 | 69.30 / 76.63 | 14.77x | 8.53x |
| `CORRELATED_SCALAR_AVG` | 50 | 9.76 / 10.99 | > 15,000 (57014) | > 1,500x | > 1,300x |
| `COMPLEX_WINDOWS_100K` | 50 | 5.68 / 38.24 | 203.51 / 241.53 | 35.85x | 6.32x |
| `LARGE_RESULT_SET_100K` | 50 | 148.88 / 264.83 | 407.48 / 513.19 | 2.74x | 1.94x |
| `1M_3WAY_JOIN_PARALLEL8` | 50 | 2.52 / 3.44 | 79.20 / 88.27 | 31.38x | 25.64x |
| `DYNAMIC_AD_HOC_1000` (1000 unique SQL) | 1000 | 1.78 / 2.68 | 32.66 / 35.82 | 18.30x | 13.36x |
| `100K_PK_LOOKUP` (Native PGWire v3) | 10000 | 0.0447 / 0.0686 | 0.1233 / 0.1734 | 2.76x | 2.53x |
| `100K_LIKE_REFRIGERATED_TRGM` | 2000 | 0.48 / 0.64 | 1.51 / 2.19 | 3.14x | 3.44x |
| `5WAY_SNOWFLAKE_JOIN` | 100 | 10.66 / 13.23 | 240.89 / 256.23 | 22.60x | 19.36x |
| `1M_ZIPF_JOIN` | 100 | 2.35 / 2.51 | 167.42 / 175.19 | 71.24x | 69.71x |
| `1M_DISTINCT_GROUP_BY` | 50 | 77.04 / 88.62 | 685.83 / 740.29 | 8.90x | 8.35x |

## 3. Crash Durability, Hermitage MVCC Matrix, 3-Node Failover & Mode 2 Wire Forensics

Source: `results_2026-12-21_crash_mvcc_ha.json`.

- **10-Cycle `SIGKILL` Crash Recovery + Pre-Compaction WAL Encryption:** `10/10` cycles conserved `SUM(balance) == 200000`, `0` lost acknowledged writes, **`0` plaintext hits** in uncompacted WAL, **`0` plaintext hits** post-10-cycle across ALL disk files; wrong-key (`refused=True`), missing-key (`refused=True`), and 1-bit WAL flip (`refused=True`) all fail closed.
- **Hermitage MVCC Matrix (Live TCP PGWire `SCRAM-SHA-256`):** `G0=PREVENTED`, `G1a=PREVENTED`, `G1b=PREVENTED`, `G1c=PREVENTED`, `P4=PREVENTED`, `G2-item (same table)=PREVENTED`, `G2-item (disjoint tables)=ALLOWED_UNDER_SI` (honest Snapshot Isolation boundary).
- **3-Node Failover (`SIGKILL` + `SIGSTOP` + `SIGCONT` behind Cutover LB, `C=32`):** `19492 / 19492` OK, `0` errors, `0` SHA-256 corruptions.
- **Mode 2 (`--zero-key-server`, `K_server == empty`):** `COUNT` `HTTP 200`, exact encrypted `SUM` on `10k` and `100k` rows, `{}` wire leaks across `21 MB` captured payloads, `{}` disk leaks across `21` files.

## 4. Equal-Memory Linux Cgroup v2 (512 MiB..8 GiB), 100M-Row Beyond-RAM & Fair C=500

Source: `results_2026-12-21_cgroup_equal_ram.json` (`systemd-run --scope -p MemoryMax=M -p MemorySwapMax=0`,
`42/42` PASS, `0` OOM kills, `0` plaintext leaks, `100%` SHA-256 parity vs fairly configured ClickHouse 27.1).

- **O(1) Constant `anon` Memory Across `10M -> 50M -> 100M` Rows:** Bulk ingest `anon` grew only `+8.08 MiB` (`246.0 -> 253.1 -> 254.1 MiB`); on `100M` encrypted rows (`6.95 GiB` raw, `14.1x` > `512 MiB` cgroup), BlindCore used `72.3 MiB` `anon` on `FILTERED_AGG` (vs CH `167.2 MiB`) and `152.8 MiB` `anon` on `3WAY_JOIN` (vs CH `247.3 MiB`).
- **`10M_3WAY_JOIN` Beats ClickHouse at EVERY Equal Memory Budget (`512M..8G`):** `512M` `122.6` vs `499.5 ms` (`4.08x`), `1G` `126.0` vs `489.1 ms` (`3.88x`), `2G` `118.7` vs `510.1 ms` (`4.30x`), `4G` `19.75` vs `132.7 ms` (`6.72x`, `$1.19` vs `$7.32/1M`), `8G` `29.4` vs `55.4 ms` (`1.89x`).
- **`10M_1M_GROUPS_TOP50 @ 4G`:** BlindCore `58.1 ms` vs ClickHouse `80.8 ms` (`1.39x`); `@ 2G` `331.0 ms` vs `288.4 ms` (`0` OOM).
- **Honest ClickHouse Leads at Tight Cgroups:** ClickHouse leads un-projected `100M` beyond-RAM single-table scan latency (`0.62-0.77 s` vs `11.87-12.15 s` on `100M FILTERED_AGG`, `5.21 s` vs `11.89 s` on `100M 3WAY_JOIN`, `2.70 s` vs `12.54 s` on `100M 1M_GROUPS`) because ClickHouse reads individual column files on disk without decrypting whole multi-column AEAD slab envelopes, and leads fair `C=500` `10M` throughput (`271.4` vs `91.0 RPS` @ `4G` on `FILTERED_AGG`, both `0` OOM).

## Quick Start

```bash
# Verify README tables match raw JSON receipts with zero drift
python3 render_readme.py --check

# Run PostgreSQL 16.15 pg_trgm + hard-shapes parity suite
python3 run_pg16_parity.py --blindcore-bin /path/to/blindcore-api

# Run PostgreSQL 16.15 parallel=8 heavy-tail SQL + PGWire v3 suite
python3 run_pg16_heavy_tail.py --blindcore-bin /path/to/blindcore-api

# Run 10-cycle SIGKILL, Hermitage MVCC, 3-node failover & Mode 2 forensics
python3 run_crash_mvcc_ha_audit.py --blindcore-bin /path/to/blindcore-api --cutover-bin /path/to/blindcore-cutover
```
