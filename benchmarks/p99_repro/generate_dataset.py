#!/usr/bin/env python3
"""
Deterministic dataset generator for BlindCore p99 reproducibility benchmarks.

Pure Python 3 stdlib (zero third-party dependencies, strictly 7-bit ASCII).
Can be imported by run_pg16_parity.py / run_clickhouse_parity.py or executed
as a CLI to export CSV files into an output directory.

Tables produced (seed=20261221):
  - customers    (100,000 rows): id, region (0..7)
  - products      (10,000 rows): id, category (0..5)
  - regions            (8 rows): id, zone (0..3)
  - suppliers        (500 rows): id, tier (0..4)
  - products_sf   (10,000 rows): id, category (0..5), supplier_id (0..499)
  - orders_1m  (1,000,000 rows): id, customer_id, product_id, amount
  - orders_zipf(1,000,000 rows): id, customer_id (Zipf s=1.2), product_id, amount
  - orders_1m_grp(1,000,000 rows): id, group_key (1M distinct bijection), amount
  - telemetry    (500,000 rows): tenant_id (0..11999), ts_sec, qty_fp
  - docs         (100,000 rows): id, note (2,000 exact 'refrigerated' / 'coldchain')
  - orders_10m(10,000,000 rows): optional (--include-10m)
"""

from __future__ import annotations

import argparse
import array
import bisect
import math
import os
import struct
import sys
import time
from pathlib import Path
from typing import Iterator, List, Sequence, Tuple

SEED = 20261221
N_CUSTOMERS = 100_000
N_PRODUCTS = 10_000
N_REGIONS = 8
N_SUPPLIERS = 500
N_ORDERS_1M = 1_000_000
N_ORDERS_10M = 10_000_000
N_TELEMETRY = 500_000
N_DOCS = 100_000
ZIPF_EXPONENT = 1.2
BIJ_MULT_1M = 2_654_435_761  # gcd(2654435761, 1_000_000) == 1

TILE_ROWS = 8192
MSLB_MAGIC = b"BLINDCORE_BATCH_V1"
COL_TYPE_I64 = 6
CODEC_STEP_RAW = 0

MASK64 = (1 << 64) - 1


def splitmix64_next(state: int) -> Tuple[int, int]:
    """Deterministic SplitMix64 PRNG step returning (new_state, u64)."""
    state = (state + 0x9E3779B97F4A7C15) & MASK64
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
    z = z ^ (z >> 31)
    return state, z


def pad8(buf: bytearray) -> None:
    rem = len(buf) & 7
    if rem:
        buf.extend(b"\x00" * (8 - rem))


def build_mslb_i64(num_rows: int, cols: Sequence[Tuple[str, Sequence[int]]]) -> bytes:
    """Build a valid BLINDCORE_BATCH_V1 single-table columnar slab using raw LE int64 columns."""
    blob_arena = bytearray()
    name_arena = bytearray()
    entries = []
    for name, vals in cols:
        nb = name.encode("ascii")
        name_off = len(name_arena)
        name_arena.extend(nb)
        pad8(blob_arena)
        blob_off = len(blob_arena)
        arr = array.array("q", vals)
        if sys.byteorder != "little":
            arr.byteswap()
        raw = arr.tobytes()
        blob_arena.extend(raw)
        entries.append((blob_off, len(raw), CODEC_STEP_RAW, COL_TYPE_I64, name_off, len(nb), 0))
    pad8(blob_arena)
    col_dir_off = len(blob_arena)
    out = bytearray(blob_arena)
    for e in entries:
        out.extend(struct.pack("<IIBBHHH", *e))
    out.extend(name_arena)
    pad8(out)
    num_tiles = (num_rows + TILE_ROWS - 1) // TILE_ROWS
    footer = struct.pack(
        "<IIIIHHI8s",
        col_dir_off,
        0,
        0,
        num_rows,
        len(entries),
        num_tiles,
        0,
        MSLB_MAGIC,
    )
    out.extend(footer)
    return bytes(out)


def build_zipf_cdf(n_keys: int = N_CUSTOMERS, s: float = ZIPF_EXPONENT) -> Tuple[List[float], float]:
    """Build normalized Zipfian CDF over rank 1..n_keys with exponent s."""
    weights = [0.0] * n_keys
    total = 0.0
    for k in range(1, n_keys + 1):
        w = 1.0 / (k ** s)
        total += w
        weights[k - 1] = total
    inv = 1.0 / total
    cdf = [w * inv for w in weights]
    cdf[-1] = 1.0
    return cdf, total


def iter_customers() -> Iterator[Tuple[int, int]]:
    for i in range(N_CUSTOMERS):
        yield (i, i % 8)


def iter_products() -> Iterator[Tuple[int, int]]:
    for i in range(N_PRODUCTS):
        yield (i, i % 6)


def iter_regions() -> Iterator[Tuple[int, int]]:
    for i in range(N_REGIONS):
        yield (i, i % 4)


def iter_suppliers() -> Iterator[Tuple[int, int]]:
    for i in range(N_SUPPLIERS):
        yield (i, i % 5)


def iter_products_sf() -> Iterator[Tuple[int, int, int]]:
    for i in range(N_PRODUCTS):
        yield (i, i % 6, (i * 3) % N_SUPPLIERS)


def iter_orders(total: int) -> Iterator[Tuple[int, int, int, int]]:
    for i in range(total):
        yield (i, (i * 7) % N_CUSTOMERS, (i * 13) % N_PRODUCTS, (i * 37) % 10_000)


def generate_zipf_customer_ids(total: int = N_ORDERS_1M, n_keys: int = N_CUSTOMERS, s: float = ZIPF_EXPONENT, seed: int = SEED) -> List[int]:
    """Generate deterministic Zipfian customer_ids in [0, n_keys) using SplitMix64 + binary search."""
    cdf, _ = build_zipf_cdf(n_keys, s)
    bisect_left = bisect.bisect_left
    state = seed & MASK64
    scale = 1.0 / 9007199254740992.0  # 2^53
    out = [0] * total
    for i in range(total):
        state, z = splitmix64_next(state)
        u = (z >> 11) * scale
        rank = bisect_left(cdf, u)
        if rank >= n_keys:
            rank = n_keys - 1
        out[i] = rank
    return out


def iter_orders_1m_grp() -> Iterator[Tuple[int, int, int]]:
    """1M rows with 1M distinct unsorted group_key values via bijection mod 1,000,000."""
    for i in range(N_ORDERS_1M):
        yield (i, (i * BIJ_MULT_1M) % N_ORDERS_1M, (i * 37 + 13) % 1_000_003)


def iter_telemetry() -> Iterator[Tuple[int, int, int]]:
    for i in range(N_TELEMETRY):
        yield ((i * 17) % 12_000, 1_700_000_000 + (i * 42_599) // N_TELEMETRY, (i * 31) % 10_000)


def doc_note(i: int) -> str:
    if i % 50 == 0:
        return f"shipment {i} priority refrigerated container coldchain"
    return f"shipment {i} standard ambient parcel depot_{i % 100}"


def iter_docs() -> Iterator[Tuple[int, str]]:
    for i in range(N_DOCS):
        yield (i, doc_note(i))


def write_csv(path: Path, header: Sequence[str], rows: Iterator[Tuple]) -> int:
    count = 0
    with path.open("w", encoding="ascii", newline="\n") as fh:
        fh.write(",".join(header) + "\n")
        for r in rows:
            fh.write(",".join(str(x) for x in r) + "\n")
            count += 1
    return count


def export_all(out_dir: Path, include_10m: bool = False) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    t0 = time.perf_counter()
    print(f"[GEN] Writing deterministic datasets (seed={SEED}) to {out_dir}")
    print(f"  customers.csv:     {write_csv(out_dir / 'customers.csv', ('id', 'region'), iter_customers()):,d} rows")
    print(f"  products.csv:      {write_csv(out_dir / 'products.csv', ('id', 'category'), iter_products()):,d} rows")
    print(f"  regions.csv:       {write_csv(out_dir / 'regions.csv', ('id', 'zone'), iter_regions()):,d} rows")
    print(f"  suppliers.csv:     {write_csv(out_dir / 'suppliers.csv', ('id', 'tier'), iter_suppliers()):,d} rows")
    print(f"  products_sf.csv:   {write_csv(out_dir / 'products_sf.csv', ('id', 'category', 'supplier_id'), iter_products_sf()):,d} rows")
    print(f"  orders_1m.csv:     {write_csv(out_dir / 'orders_1m.csv', ('id', 'customer_id', 'product_id', 'amount'), iter_orders(N_ORDERS_1M)):,d} rows")

    z_cids = generate_zipf_customer_ids(N_ORDERS_1M, N_CUSTOMERS, ZIPF_EXPONENT, SEED)
    def zipf_rows() -> Iterator[Tuple[int, int, int, int]]:
        for i in range(N_ORDERS_1M):
            yield (i, z_cids[i], (i * 13) % N_PRODUCTS, (i * 37) % 10_000)
    print(f"  orders_zipf.csv:   {write_csv(out_dir / 'orders_zipf.csv', ('id', 'customer_id', 'product_id', 'amount'), zipf_rows()):,d} rows")
    print(f"  orders_1m_grp.csv: {write_csv(out_dir / 'orders_1m_grp.csv', ('id', 'group_key', 'amount'), iter_orders_1m_grp()):,d} rows")
    print(f"  telemetry.csv:     {write_csv(out_dir / 'telemetry.csv', ('tenant_id', 'ts_sec', 'qty_fp'), iter_telemetry()):,d} rows")
    print(f"  docs.csv:          {write_csv(out_dir / 'docs.csv', ('id', 'note'), iter_docs()):,d} rows")
    if include_10m:
        print(f"  orders_10m.csv:    {write_csv(out_dir / 'orders_10m.csv', ('id', 'customer_id', 'product_id', 'amount'), iter_orders(N_ORDERS_10M)):,d} rows")
    print(f"[GEN] Done in {time.perf_counter() - t0:.2f}s")


def verify_seed_perturbation(total: int = 10_000, n_keys: int = N_CUSTOMERS, s: float = ZIPF_EXPONENT) -> dict:
    """Counterfactual check: seed=42 vs seed=99 MUST yield distinct Zipfian checksums."""
    import hashlib
    import json

    a = generate_zipf_customer_ids(total=total, n_keys=n_keys, s=s, seed=42)
    b = generate_zipf_customer_ids(total=total, n_keys=n_keys, s=s, seed=99)
    sha_a = hashlib.sha256(json.dumps(a, separators=(",", ":")).encode("ascii")).hexdigest()
    sha_b = hashlib.sha256(json.dumps(b, separators=(",", ":")).encode("ascii")).hexdigest()
    assert sha_a != sha_b, f"counterfactual failure: seed=42 and seed=99 produced identical checksum {sha_a}"
    return {
        "rows_tested": total,
        "seed_42_sha256": sha_a,
        "seed_99_sha256": sha_b,
        "divergent": True,
        "sum_42": sum(a),
        "sum_99": sum(b),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate deterministic BlindCore p99 benchmark CSV datasets.")
    ap.add_argument("--out-dir", type=Path, required=False, default=None, help="Output directory for CSV files.")
    ap.add_argument("--include-10m", action="store_true", help="Also write orders_10m.csv (10M rows).")
    ap.add_argument("--verify-seed-perturbation", action="store_true", help="Verify seed=42 vs seed=99 produces distinct checksums.")
    args = ap.parse_args()
    if args.verify_seed_perturbation:
        import json
        res = verify_seed_perturbation()
        print(json.dumps(res, indent=2))
        if args.out_dir is None:
            return 0
    if args.out_dir is None:
        ap.error("--out-dir is required unless --verify-seed-perturbation is passed alone")
    export_all(args.out_dir, include_10m=args.include_10m)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
