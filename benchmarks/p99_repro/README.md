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

## 3. Crash Durability, Hermitage MVCC Matrix, 3-Node Failover & Mode 2 Wire Forensics

Source: `results_2026-12-21_crash_mvcc_ha.json`.

- **10-Cycle `SIGKILL` Crash Recovery + Pre-Compaction WAL Encryption:** `10/10` cycles conserved `SUM(balance) == 200000`, `0` lost acknowledged writes, **`0` plaintext hits** in uncompacted WAL, **`0` plaintext hits** post-10-cycle across ALL disk files; wrong-key (`refused=True`), missing-key (`refused=True`), and 1-bit WAL flip (`refused=True`) all fail closed.
- **Hermitage MVCC Matrix (Live TCP PGWire `SCRAM-SHA-256`):** `G0=PREVENTED`, `G1a=PREVENTED`, `G1b=PREVENTED`, `G1c=PREVENTED`, `P4=PREVENTED`, `G2-item (same table)=PREVENTED`, `G2-item (disjoint tables)=ALLOWED_UNDER_SI` (honest Snapshot Isolation boundary).
- **3-Node Failover (`SIGKILL` + `SIGSTOP` + `SIGCONT` behind Cutover LB, `C=32`):** `19492 / 19492` OK, `0` errors, `0` SHA-256 corruptions.
- **Mode 2 (`--zero-key-server`, `K_server == empty`):** `COUNT` `HTTP 200`, exact encrypted `SUM` on `10k` and `100k` rows, `{}` wire leaks across `21 MB` captured payloads, `{}` disk leaks across `21` files.

## 4. Equal-Memory Linux Cgroup v2 (512 MiB..8 GiB), 100M-Row Beyond-RAM & Fair C=500 (Wave 5 Clean Sweep)

Source: `results_2026-12-21_cgroup_equal_ram.json` (`systemd-run --scope -p MemoryMax=M -p MemorySwapMax=0`,
`0` OOM kills, `0` plaintext leaks, `100%` SHA-256 parity vs fairly configured ClickHouse 27.1).

- **O(1) Constant `anon` Memory & Header-Only `COUNT(*)` (`10M -> 50M -> 100M`):** `SELECT COUNT(*)` ran in `2.32 ms` (`10M`), `8.16 ms` (`50M`), and `11.26 ms` (`100M`); `100M` encrypted disk `2.33 GiB` vs CH unencrypted `2.11 GiB`.
- **`10M` Equal-Memory Matrix (`512M..8G` -- `19/20` p50 Wins, `20/20` `$/1M` Wins):** `10M_3WAY_JOIN` `5/5` (`2.18x-5.60x`), `10M_FILTERED_AGG` `5/5` (`1.35x-3.08x`, `3.57` vs `11.0 ms` @ `4G`, `3.81` vs `8.08 ms` @ `8G`), `10M_DYNAMIC_UNCACHED` `5/5` (`1.43x-2.60x`, `3.35` vs `7.85 ms` @ `8G`), `10M_1M_GROUPS_TOP50` `4/5` p50 & `5/5` $/1M (`1.83x-2.26x` across `512M..4G`; `8G` `39.8` vs `38.7 ms`, `$2.25` vs `$2.32/1M`).
- **`50M` & `100M` Beyond-RAM (`14.1x` > `512 MiB` Cgroup) -- `12/12` CLEAN SWEEP:** `50M` beats CH on Agg (`1.67x-1.71x`), 3-Way Join (`4.98x-5.25x`), and 1M-Groups (`2.24x-2.36x`). `100M` beats CH on Agg (`458` vs `766 ms` `1.67x` @ `512M`, `22.1 MiB` anon, `9.9x` less disk read; `499` vs `615 ms` `1.23x` @ `1G`), 3-Way Join (`1.73s` vs `5.24s` `3.03x` @ `512M`; `1.13s` vs `5.21s` `4.59x` @ `1G`, `9.7x` less disk read), and 1M-Groups (`1.45s` vs `2.88s` `1.98x` @ `512M`; `1.14s` vs `2.70s` `2.38x` @ `1G`, `9.7x` less disk read).
- **Fair `C = 500 @ 4G` (`2/2` Clean Sweep) & `100k` TSV:** `10M_FILTERED_AGG @ 4G` **`336.8 RPS`** (`1.24x` CH `271.4`, `2.41x` less RAM); `10M_PK_LOOKUP @ 4G` **`6,944.9 RPS`, `0.00%` err** (`2.20x` CH `3,152.4`, `2.47x` less RAM); `LARGE_RESULT_SET_100K` TSV **`3.79 ms`** (`1.15x` faster than CH `4.37 ms`; `3.65 ms` = `113.6x` faster than PG 16.15); PG `CORRELATED_SCALAR_AVG_DECOR_REF` derived join **`4.43 ms`** (`61.0x` faster than PG `270.3 ms`).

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
