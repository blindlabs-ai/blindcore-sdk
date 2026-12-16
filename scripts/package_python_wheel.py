#!/usr/bin/env python3
"""Build a platform-tagged py3-none-<platform> wheel bundling native zero-rans.

Because BlindCore loads `zero_rans_bridge` through Python stdlib `ctypes`
(zero CPython C-API ABI coupling), a single `py3-none-<platform>` wheel serves
all Python 3.10+ interpreters on that OS/architecture.
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import io
import platform
import subprocess
import sys
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
NATIVE_DIR = REPO_ROOT / "python" / "blindcore" / "_native"


def default_platform_tag() -> str:
    sys_name = platform.system().lower()
    arch = platform.machine().lower()
    if sys_name == "linux":
        if arch in ("aarch64", "arm64"):
            return "manylinux2014_aarch64"
        return "manylinux2014_x86_64"
    if sys_name == "darwin":
        if arch in ("arm64", "aarch64"):
            return "macosx_11_0_arm64"
        return "macosx_10_15_x86_64"
    if sys_name == "windows":
        return "win_amd64"
    return "any"


def expected_native_lib_for_tag(plat_tag: str) -> str:
    low = plat_tag.lower()
    if "win" in low:
        return "zero_rans_bridge.dll"
    if "macosx" in low:
        return "libzero_rans_bridge.dylib"
    return "libzero_rans_bridge.so"


def retag_wheel(src_whl: Path, plat_tag: str) -> Path:
    parts = src_whl.stem.split("-")
    if len(parts) < 5:
        raise RuntimeError(f"unexpected wheel filename: {src_whl.name}")
    parts[-1] = plat_tag
    dst_whl = src_whl.with_name("-".join(parts) + ".whl")

    entries: list[tuple[str, bytes]] = []
    dist_info_dir = ""
    with zipfile.ZipFile(src_whl, "r") as zin:
        for info in zin.infolist():
            data = zin.read(info.filename)
            if info.filename.endswith(".dist-info/WHEEL"):
                dist_info_dir = info.filename.rsplit("/", 1)[0]
                lines = []
                for line in data.decode("utf-8").splitlines():
                    if line.startswith("Root-Is-Purelib:"):
                        lines.append("Root-Is-Purelib: false")
                    elif line.startswith("Tag:"):
                        lines.append(f"Tag: py3-none-{plat_tag}")
                    else:
                        lines.append(line)
                data = ("\n".join(lines) + "\n").encode("utf-8")
            if info.filename.endswith(".dist-info/RECORD"):
                continue
            entries.append((info.filename, data))

    if not dist_info_dir:
        raise RuntimeError("wheel missing .dist-info/WHEEL")

    record_path = f"{dist_info_dir}/RECORD"
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    with zipfile.ZipFile(dst_whl, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for name, data in entries:
            zout.writestr(name, data)
            digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
            writer.writerow([name, f"sha256={digest}", str(len(data))])
        writer.writerow([record_path, "", ""])
        zout.writestr(record_path, buf.getvalue().encode("utf-8"))

    if dst_whl != src_whl:
        src_whl.unlink()
    return dst_whl


def main() -> int:
    parser = argparse.ArgumentParser(description="Build platform wheel with bundled native zero-rans.")
    parser.add_argument("--platform-tag", default=default_platform_tag(), help="PEP 425 platform tag")
    parser.add_argument("--out-dir", default=str(REPO_ROOT / "dist" / "wheels"), help="Output directory")
    args = parser.parse_args()

    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    expected_lib = expected_native_lib_for_tag(args.platform_tag)
    native_path = NATIVE_DIR / expected_lib
    if not native_path.is_file():
        raise SystemExit(
            f"error: expected native zero-rans library missing: {native_path}\n"
            "Run `bash scripts/build_zero_rans.sh --native-only` first."
        )

    before = set(out_dir.glob("*.whl"))
    subprocess.run(
        [sys.executable, "-m", "build", "--wheel", "--no-isolation", "--outdir", str(out_dir)],
        cwd=str(REPO_ROOT),
        check=True,
    )
    created = sorted(set(out_dir.glob("*.whl")) - before)
    if not created:
        created = sorted(out_dir.glob("blindcore_sdk-*.whl"), key=lambda p: p.stat().st_mtime)
    if not created:
        raise SystemExit("error: python -m build did not emit a wheel")

    raw_whl = created[-1]
    final_whl = retag_wheel(raw_whl, args.platform_tag)

    expected_member = f"blindcore/_native/{expected_lib}"
    with zipfile.ZipFile(final_whl, "r") as zf:
        names = set(zf.namelist())
        if expected_member not in names:
            raise SystemExit(f"error: wheel {final_whl.name} is missing {expected_member}")

    sha = hashlib.sha256(final_whl.read_bytes()).hexdigest()
    print(f"[wheel] ready: {final_whl} ({final_whl.stat().st_size} B, sha256={sha})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
