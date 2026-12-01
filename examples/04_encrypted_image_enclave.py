#!/usr/bin/env python3
"""Example 04: Encrypted progressive image enclave (PUT/GET/evolve + SQL catalog_assets).

Stores lossless and PFT1-420T encrypted image slabs in BlindCore, queries metadata via SQL,
and reads prefix-bounded zero-transcode slabs (`wire=slab`), native ZRANS rasters (`wire=zrans`),
and canonical PNG (`wire=png`) over authenticated HTTP/TLS.
"""
from __future__ import annotations

import os
import struct
import sys
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from python.blindcore_sdk import BlindCoreClient


def make_test_png(width: int = 64, height: int = 64, seed: int = 0) -> bytes:
    """Builds a minimal valid RGB PNG using Python stdlib only."""
    if not (1 <= width <= 4096 and 1 <= height <= 4096):
        raise ValueError("width and height must be in [1, 4096]")
    rows = bytearray()
    for y in range(height):
        rows.append(0)
        for x in range(width):
            rows.extend(((x * 4 + seed * 17) & 0xFF, (y * 4 + seed * 9) & 0xFF, ((x + y) * 2) & 0xFF))

    def chunk(tag: bytes, data: bytes) -> bytes:
        n = len(data)
        if n > 0xFFFFFFFF:
            raise ValueError("PNG chunk too large")
        return struct.pack(">I", n) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width & 0xFFFFFFFF, height & 0xFFFFFFFF, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(rows), 6)) + chunk(b"IEND", b"")


def main() -> int:
    base_url = os.environ.get("BLINDCORE_URL", "https://api.blindlabs.ai").strip()
    token = os.environ.get("BLINDCORE_TOKEN", "").strip()
    if not token:
        print("Set BLINDCORE_TOKEN (and optionally BLINDCORE_URL) to run this example.", file=sys.stderr)
        return 2

    client = BlindCoreClient(base_url=base_url, token=token)
    png_a, png_b = make_test_png(64, 64, 1), make_test_png(64, 64, 2)

    r_lossless = client.put_asset("demo-sku-lossless", png_a, mode="lossless", collection="demo-img")
    r_pft1 = client.put_asset("demo-sku-pft1", png_b, mode="pft1", collection="demo-img")
    print("PUT lossless:", r_lossless)
    print("PUT pft1:    ", r_pft1)

    slab_thumb = client.get_asset("demo-sku-pft1", lod="thumb", wire="slab")
    slab_full = client.get_asset("demo-sku-pft1", lod="full", wire="slab")
    zrans_full = client.get_asset("demo-sku-pft1", lod="full", wire="zrans")
    png_full = client.get_asset("demo-sku-pft1", lod="full", wire="png")
    print(
        f"GET bytes | slab thumb={len(slab_thumb)} < slab full={len(slab_full)} | "
        f"zrans={len(zrans_full)} (magic={zrans_full[:5]!r}) | png={len(png_full)}"
    )

    evo = client.evolve_collection("demo-img")
    print("EVOLVE:      ", evo)

    rows = client.query_json(
        "SELECT sku_id, collection, codec_mode, width, height, stored_bytes, tier0_bytes "
        "FROM catalog_assets WHERE collection = 'demo-img'"
    )
    print("SQL catalog_assets:", rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
