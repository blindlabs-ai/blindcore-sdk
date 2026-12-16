#!/usr/bin/env bash
# Reproducible build & cross-runtime parity script for the BlindCore SDK
# zero-rans (ZRANS) WASM32 module and native Python ctypes shared library.
#
# Usage:
#   bash scripts/build_zero_rans.sh [options]
#
# Options:
#   --wasm-only              Build only js/zero_rans_bytes.wasm
#   --native-only            Build only python/blindcore/_native/libzero_rans_bridge.{so,dylib,dll}
#   --target <triple>        Explicit Rust target triple for native build
#   --zero-rans-path <dir>   Local checkout override for blindlabs-ai/zero-rans
#   --offline                Pass --offline to cargo
#   --out-dir <dir>          Copy built artifacts + SHA256SUMS to staging directory
#   --no-verify              Skip cargo test and cross-runtime parity verification
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
BRIDGE_DIR="${REPO_ROOT}/native/zero_rans_bridge"
JS_WASM_OUT="${REPO_ROOT}/js/zero_rans_bytes.wasm"
JS_WASM_SHA="${REPO_ROOT}/js/zero_rans_bytes.wasm.sha256"
PY_NATIVE_DIR="${REPO_ROOT}/python/blindcore/_native"

BUILD_WASM=1
BUILD_NATIVE=1
RUST_TARGET=""
ZERO_RANS_PATH="${ZERO_RANS_PATH:-}"
OFFLINE_FLAG=""
OUT_DIR=""
RUN_VERIFY=1

while [ "$#" -gt 0 ]; do
  case "$1" in
    --wasm-only)
      BUILD_WASM=1
      BUILD_NATIVE=0
      ;;
    --native-only)
      BUILD_WASM=0
      BUILD_NATIVE=1
      ;;
    --target)
      shift
      RUST_TARGET="${1:?--target requires a Rust target triple}"
      ;;
    --zero-rans-path)
      shift
      ZERO_RANS_PATH="${1:?--zero-rans-path requires a directory path}"
      ;;
    --offline)
      OFFLINE_FLAG="--offline"
      ;;
    --out-dir)
      shift
      OUT_DIR="${1:?--out-dir requires a directory path}"
      ;;
    --no-verify)
      RUN_VERIFY=0
      ;;
    -h|--help)
      sed -n '2,18p' "${BASH_SOURCE[0]}"
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      exit 2
      ;;
  esac
  shift
done

CARGO_BIN="cargo"
if command -v zero >/dev/null 2>&1; then
  CARGO_BIN="zero"
fi

run_cargo() {
  local remap_flags="--remap-path-prefix=${HOME}=/src --remap-path-prefix=${REPO_ROOT}=/sdk"
  if [ "${CARGO_BIN}" = "zero" ]; then
    env RUSTFLAGS="${remap_flags}" zero cargo "$@"
  else
    env RUSTFLAGS="${remap_flags}" cargo "$@"
  fi
}

CARGO_ARGS=()
if [ -n "${OFFLINE_FLAG}" ]; then
  CARGO_ARGS+=("${OFFLINE_FLAG}")
fi
if [ -n "${ZERO_RANS_PATH}" ]; then
  if [ ! -f "${ZERO_RANS_PATH}/Cargo.toml" ]; then
    echo "error: --zero-rans-path does not contain Cargo.toml: ${ZERO_RANS_PATH}" >&2
    exit 2
  fi
  ABS_ZRANS="$(cd "${ZERO_RANS_PATH}" && pwd)"
  CARGO_ARGS+=(--config "patch.\"https://github.com/blindlabs-ai/zero-rans.git\".zero-rans.path=\"${ABS_ZRANS}\"")
fi

sha256_file() {
  local target_file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${target_file}" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${target_file}" | awk '{print $1}'
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "${target_file}"
  else
    python -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "${target_file}"
  fi
}

detect_native_lib_name() {
  local triple="$1"
  case "${triple}" in
    *windows*)
      echo "zero_rans_bridge.dll"
      ;;
    *apple-darwin*)
      echo "libzero_rans_bridge.dylib"
      ;;
    *linux*|*bsd*|*unix*)
      echo "libzero_rans_bridge.so"
      ;;
    "")
      case "$(uname -s)" in
        Darwin) echo "libzero_rans_bridge.dylib" ;;
        MINGW*|MSYS*|CYGWIN*) echo "zero_rans_bridge.dll" ;;
        *) echo "libzero_rans_bridge.so" ;;
      esac
      ;;
    *)
      echo "libzero_rans_bridge.so"
      ;;
  esac
}

if [ -n "${OUT_DIR}" ]; then
  mkdir -p "${OUT_DIR}"
fi

BUILT_ARTIFACTS=()

if [ "${BUILD_WASM}" -eq 1 ]; then
  echo "[zero-rans] building wasm32-unknown-unknown (${CARGO_BIN}) -> ${JS_WASM_OUT}"
  (
    cd "${BRIDGE_DIR}"
    run_cargo build --profile release --target wasm32-unknown-unknown "${CARGO_ARGS[@]}"
  )
  WASM_SRC="${BRIDGE_DIR}/target/wasm32-unknown-unknown/release/zero_rans_bridge.wasm"
  cp "${WASM_SRC}" "${JS_WASM_OUT}"
  if command -v wasm-opt >/dev/null 2>&1; then
    wasm-opt -Os "${JS_WASM_OUT}" -o "${JS_WASM_OUT}.opt" && mv "${JS_WASM_OUT}.opt" "${JS_WASM_OUT}"
  fi
  WASM_SHA="$(sha256_file "${JS_WASM_OUT}")"
  WASM_BYTES="$(wc -c < "${JS_WASM_OUT}" | tr -d ' ')"
  printf "%s  zero_rans_bytes.wasm\n" "${WASM_SHA}" > "${JS_WASM_SHA}"
  echo "[zero-rans] wasm ready: ${WASM_BYTES} B  sha256=${WASM_SHA}"
  BUILT_ARTIFACTS+=("${JS_WASM_OUT}")
  if [ -n "${OUT_DIR}" ]; then
    cp "${JS_WASM_OUT}" "${OUT_DIR}/zero_rans_bytes.wasm"
    cp "${JS_WASM_SHA}" "${OUT_DIR}/zero_rans_bytes.wasm.sha256"
  fi
fi

if [ "${BUILD_NATIVE}" -eq 1 ]; then
  mkdir -p "${PY_NATIVE_DIR}"
  LIB_NAME="$(detect_native_lib_name "${RUST_TARGET}")"
  echo "[zero-rans] building native C-ABI (${RUST_TARGET:-host}, ${CARGO_BIN}) -> ${PY_NATIVE_DIR}/${LIB_NAME}"
  (
    cd "${BRIDGE_DIR}"
    if [ -n "${RUST_TARGET}" ]; then
      run_cargo build --profile release-native --target "${RUST_TARGET}" "${CARGO_ARGS[@]}"
    else
      run_cargo build --profile release-native "${CARGO_ARGS[@]}"
    fi
  )
  if [ -n "${RUST_TARGET}" ]; then
    NATIVE_SRC="${BRIDGE_DIR}/target/${RUST_TARGET}/release-native/${LIB_NAME}"
  else
    NATIVE_SRC="${BRIDGE_DIR}/target/release-native/${LIB_NAME}"
  fi
  if [ ! -f "${NATIVE_SRC}" ]; then
    echo "error: expected native library not found: ${NATIVE_SRC}" >&2
    exit 1
  fi
  NATIVE_DEST="${PY_NATIVE_DIR}/${LIB_NAME}"
  cp "${NATIVE_SRC}" "${NATIVE_DEST}"
  NATIVE_SHA="$(sha256_file "${NATIVE_DEST}")"
  NATIVE_BYTES="$(wc -c < "${NATIVE_DEST}" | tr -d ' ')"
  printf "%s  %s\n" "${NATIVE_SHA}" "${LIB_NAME}" > "${PY_NATIVE_DIR}/SHA256SUMS"
  echo "[zero-rans] native ready: ${NATIVE_BYTES} B  sha256=${NATIVE_SHA}"
  BUILT_ARTIFACTS+=("${NATIVE_DEST}")
  if [ -n "${OUT_DIR}" ]; then
    TAG="${RUST_TARGET:-$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)}"
    cp "${NATIVE_DEST}" "${OUT_DIR}/${LIB_NAME}"
    printf "%s  %s (%s)\n" "${NATIVE_SHA}" "${LIB_NAME}" "${TAG}" >> "${OUT_DIR}/SHA256SUMS"
  fi
fi

if [ "${RUN_VERIFY}" -eq 1 ]; then
  if [ -z "${RUST_TARGET}" ]; then
    echo "[zero-rans] running Rust bridge unit tests (${CARGO_BIN})..."
    (
      cd "${BRIDGE_DIR}"
      run_cargo test "${CARGO_ARGS[@]}"
    )
  fi
  if [ "${BUILD_WASM}" -eq 1 ] && [ "${BUILD_NATIVE}" -eq 1 ] && [ -z "${RUST_TARGET}" ]; then
    if command -v python3 >/dev/null 2>&1 && command -v node >/dev/null 2>&1; then
      if [ -f "${REPO_ROOT}/tests/test_zero_rans_sdk.py" ]; then
        echo "[zero-rans] running Python <-> Node.js WASM cross-runtime parity suite..."
        PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="${REPO_ROOT}/python" python3 "${REPO_ROOT}/tests/test_zero_rans_sdk.py"
      fi
    fi
  fi
fi

echo "[zero-rans] build complete (${#BUILT_ARTIFACTS[@]} artifact(s))."
