//! Zero-dependency WASM32 + C-ABI bridge exposing `zero-rans` (`ZRANS`)
//! to BlindCore JavaScript/TypeScript (`js/zero_rans_bytes.wasm`) and
//! Python (`ctypes` shared library) SDKs.
//!
//! Wire format:
//! - Primary output: native `ZRANS` (`MAGIC_ZRANS = *b"ZRANS"`), defaulting to
//!   `ZransProfile::MaxRatio` (or `ZransProfile::VpnFast` when `profile == 1`).
//! - Fail-closed decoder accepts `ZRANS`, direct `BRL2`/`BRP2`, and legacy
//!   `ZRB1` envelopes while enforcing `MAX_BRIDGE_BYTES` (`16 MiB`) before
//!   allocating decode buffers.

use std::alloc::{alloc, dealloc, Layout};
use std::ptr;
use std::slice;

use zero_rans::zrans::filters::is_incompressible_fast;
use zero_rans::zrans::rans8::{decode_varint, encode_varint};
use zero_rans::zrans::{
    compress_stream, decompress_stream, ZransEncoder, ZransProfile, FAST_BLOCK_SIZE, MAGIC_ZRANS,
    MODE_BWT, MODE_OPT_LZ, MODE_RANS0, MODE_STRIDE_LZ, ZRANS_WIRE_VERSION,
};
use zero_rans::{decompress_socket_lz2d_with_limit, MAGIC_PARALLEL_BLOCKS, MAGIC_SOCKET_LZ2D};

/// Bridge ABI version returned by `zrb_version()`.
pub const ABI_VERSION: u32 = 1;
/// Hard uncompressed payload ceiling (`16 MiB`) enforced fail-closed against zip bombs.
pub const MAX_BRIDGE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum wire headroom allowed for framing overhead (`128 KiB`).
pub const MAX_WIRE_HEADROOM: usize = 128 * 1024;
/// Maximum accepted wire buffer length.
pub const MAX_WIRE_BYTES: usize = MAX_BRIDGE_BYTES + MAX_WIRE_HEADROOM;
/// Allocation alignment for C/WASM heap buffers.
const ALLOC_ALIGN: usize = 8;

/// Legacy 4-byte wrapper magic (`ZRB1` + `orig_len: u32 LE` + `comp_len: u32 LE`).
const MAGIC_ZRB1: [u8; 4] = *b"ZRB1";
const ZRB1_HEADER_BYTES: usize = 12;

/// Profile selector: `ZransProfile::MaxRatio` (maximum lossless compression ratio).
pub const PROFILE_MAX_RATIO: u32 = 0;
/// Profile selector: `ZransProfile::VpnFast` (low-latency real-time streaming).
pub const PROFILE_VPN_FAST: u32 = 1;

/// Negative error return codes across the C/WASM ABI.
pub const ERR_NULL_PTR: i32 = -1;
pub const ERR_TOO_LARGE: i32 = -2;
pub const ERR_OUT_TOO_SMALL: i32 = -3;
pub const ERR_INVALID_DATA: i32 = -4;
pub const ERR_INVALID_PROFILE: i32 = -5;

fn alloc_layout(len: usize) -> Option<Layout> {
    let actual = if len == 0 { 1 } else { len };
    if actual > MAX_WIRE_BYTES {
        return None;
    }
    Layout::from_size_align(actual, ALLOC_ALIGN).ok()
}

fn profile_from_u32(profile: u32) -> Option<ZransProfile> {
    match profile {
        PROFILE_MAX_RATIO => Some(ZransProfile::MaxRatio),
        PROFILE_VPN_FAST => Some(ZransProfile::VpnFast),
        _ => None,
    }
}

fn peek_zrans_len(wire: &[u8]) -> Option<usize> {
    if wire.len() < 7 || wire[..5] != MAGIC_ZRANS {
        return None;
    }
    let hdr = wire[5];
    if (hdr & 0x0F) != ZRANS_WIRE_VERSION || (hdr >> 6) != 0 || ((hdr >> 4) & 3) > 2 {
        return None;
    }
    let (total_len, _used) = decode_varint(&wire[6..])?;
    if total_len > MAX_BRIDGE_BYTES {
        return None;
    }
    Some(total_len)
}

fn peek_brl2_len(wire: &[u8]) -> Option<usize> {
    if wire.len() < 14 || wire[..4] != MAGIC_SOCKET_LZ2D {
        return None;
    }
    let orig_len = u32::from_le_bytes([wire[6], wire[7], wire[8], wire[9]]) as usize;
    if orig_len > MAX_BRIDGE_BYTES {
        return None;
    }
    Some(orig_len)
}

fn peek_wire_len(wire: &[u8]) -> Option<usize> {
    if wire.len() >= 7 && wire[..5] == MAGIC_ZRANS {
        return peek_zrans_len(wire);
    }
    if wire.len() >= ZRB1_HEADER_BYTES && wire[..4] == MAGIC_ZRB1 {
        let orig_len = u32::from_le_bytes([wire[4], wire[5], wire[6], wire[7]]) as usize;
        let comp_len = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]) as usize;
        if orig_len <= MAX_BRIDGE_BYTES && ZRB1_HEADER_BYTES.checked_add(comp_len) == Some(wire.len()) {
            return Some(orig_len);
        }
        return None;
    }
    if wire.len() >= 14 && wire[..4] == MAGIC_SOCKET_LZ2D {
        return peek_brl2_len(wire);
    }
    None
}

fn decode_payload(wire: &[u8], limit: usize) -> Result<Vec<u8>, i32> {
    let cap = if limit < MAX_BRIDGE_BYTES {
        limit
    } else {
        MAX_BRIDGE_BYTES
    };
    if wire.len() >= 7 && wire[..5] == MAGIC_ZRANS {
        let declared = peek_zrans_len(wire).ok_or(ERR_INVALID_DATA)?;
        if declared > cap {
            return Err(ERR_OUT_TOO_SMALL);
        }
        let decoded = decompress_stream(wire).ok_or(ERR_INVALID_DATA)?;
        if decoded.len() != declared || decoded.len() > cap {
            return Err(ERR_INVALID_DATA);
        }
        return Ok(decoded);
    }
    if wire.len() >= ZRB1_HEADER_BYTES && wire[..4] == MAGIC_ZRB1 {
        let orig_len = u32::from_le_bytes([wire[4], wire[5], wire[6], wire[7]]) as usize;
        let comp_len = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]) as usize;
        if ZRB1_HEADER_BYTES.checked_add(comp_len) != Some(wire.len()) {
            return Err(ERR_INVALID_DATA);
        }
        if orig_len > MAX_BRIDGE_BYTES {
            return Err(ERR_TOO_LARGE);
        }
        if orig_len > cap {
            return Err(ERR_OUT_TOO_SMALL);
        }
        let inner = &wire[ZRB1_HEADER_BYTES..];
        let decoded = decode_payload(inner, orig_len)?;
        if decoded.len() != orig_len {
            return Err(ERR_INVALID_DATA);
        }
        return Ok(decoded);
    }
    if wire.len() >= 4 && (wire[..4] == MAGIC_SOCKET_LZ2D || wire[..4] == MAGIC_PARALLEL_BLOCKS) {
        if wire[..4] == MAGIC_SOCKET_LZ2D {
            if let Some(declared) = peek_brl2_len(wire) {
                if declared > cap {
                    return Err(ERR_OUT_TOO_SMALL);
                }
            }
        }
        let decoded = decompress_socket_lz2d_with_limit(wire, None, 0, cap).map_err(|err| {
            if matches!(err, zero_rans::Error::OutputTooLarge) {
                ERR_OUT_TOO_SMALL
            } else {
                ERR_INVALID_DATA
            }
        })?;
        return Ok(decoded);
    }
    Err(ERR_INVALID_DATA)
}

/// Returns the ABI version (`1`).
#[no_mangle]
pub extern "C" fn zrb_version() -> u32 {
    ABI_VERSION
}

/// Returns the hard uncompressed payload cap in bytes (`16 MiB`).
#[no_mangle]
pub extern "C" fn zrb_max_bytes() -> usize {
    MAX_BRIDGE_BYTES
}

/// Returns a safe output buffer capacity in bytes for compressing `in_len` bytes.
#[no_mangle]
pub extern "C" fn zrb_max_compressed_len(in_len: usize) -> usize {
    if in_len > MAX_BRIDGE_BYTES {
        return 0;
    }
    in_len.saturating_add(in_len / 64).saturating_add(65_536)
}

/// Allocates `len` bytes inside the module heap (`len == 0` allocates 1 byte).
#[no_mangle]
pub extern "C" fn zrb_alloc(len: usize) -> *mut u8 {
    let Some(layout) = alloc_layout(len) else {
        return ptr::null_mut();
    };
    // SAFETY: `layout` has non-zero size and power-of-two alignment.
    unsafe { alloc(layout) }
}

/// Releases a buffer previously returned by `zrb_alloc(len)`.
///
/// # Safety
/// `ptr` must be null or a live pointer returned by `zrb_alloc` with the same `len`.
#[no_mangle]
pub unsafe extern "C" fn zrb_free(ptr_raw: *mut u8, len: usize) {
    if ptr_raw.is_null() {
        return;
    }
    if let Some(layout) = alloc_layout(len) {
        dealloc(ptr_raw, layout);
    }
}

/// Peeks the exact uncompressed byte length from a `ZRANS`, `ZRB1`, or `BRL2` header.
/// Returns `>= 0` on success, or a negative `ERR_*` code on malformed/oversized frames.
///
/// # Safety
/// When `in_len > 0`, `in_ptr` must be valid for reads of `in_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn zrb_decompressed_len(in_ptr: *const u8, in_len: usize) -> i32 {
    if in_len == 0 || in_ptr.is_null() {
        return ERR_NULL_PTR;
    }
    if in_len > MAX_WIRE_BYTES {
        return ERR_TOO_LARGE;
    }
    let wire = slice::from_raw_parts(in_ptr, in_len);
    match peek_wire_len(wire) {
        Some(n) if n <= i32::MAX as usize => n as i32,
        _ => ERR_INVALID_DATA,
    }
}

fn encode_single_zrans_block(
    enc: &mut ZransEncoder,
    src: &[u8],
    mode: u8,
    fast_mode: bool,
    enable_perm16: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len() / 2 + 32);
    out.extend_from_slice(&MAGIC_ZRANS);
    out.push(ZRANS_WIRE_VERSION);
    encode_varint(src.len(), &mut out);
    enc.encode_block_forced(src, &[], 0, mode, fast_mode, enable_perm16, None, &mut out);
    out
}

fn compress_best_zrans(src: &[u8], prof: ZransProfile) -> Vec<u8> {
    let mut best = compress_stream(src, prof);
    if src.len() < 64 || is_incompressible_fast(src) {
        return best;
    }
    if matches!(prof, ZransProfile::VpnFast) {
        if src.len() <= FAST_BLOCK_SIZE && best.len() > src.len() / 2 {
            // Guard against Order-0 fallback on structured payloads in VpnFast mode.
            if let Some((_, used)) = decode_varint(&best[6..]) {
                if best.get(6 + used).copied() == Some(MODE_RANS0) {
                    let mut enc = ZransEncoder::new();
                    let cand = encode_single_zrans_block(&mut enc, src, MODE_STRIDE_LZ, true, true);
                    if cand.len() < best.len() {
                        best = cand;
                    }
                }
            }
        }
        return best;
    }
    // MaxRatio: guarantee strict dominance across all canonical ZRANS modes on SDK payloads.
    if src.len() <= FAST_BLOCK_SIZE {
        let mut enc = ZransEncoder::new();
        for &(mode, perm16) in &[
            (MODE_STRIDE_LZ, true),
            (MODE_BWT, false),
            (MODE_OPT_LZ, false),
        ] {
            let cand = encode_single_zrans_block(&mut enc, src, mode, false, perm16);
            if cand.len() < best.len() {
                best = cand;
            }
        }
    } else if src.len() <= 262_144 {
        let fast = compress_stream(src, ZransProfile::VpnFast);
        if fast.len() < best.len() {
            best = fast;
        }
    }
    best
}

/// Compresses `in_ptr[..in_len]` into `out_ptr[..out_cap]` using the selected profile:
/// `0` = `MaxRatio` (default), `1` = `VpnFast`.
/// Returns written wire bytes (`>= 0`) or a negative `ERR_*` code.
///
/// # Safety
/// `in_ptr` must be valid for `in_len` reads (when `in_len > 0`) and `out_ptr` must be
/// valid for `out_cap` writes (when `out_cap > 0`) and non-overlapping with `in_ptr`.
#[no_mangle]
pub unsafe extern "C" fn zrb_compress_profile(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
    profile: u32,
) -> i32 {
    if (in_len > 0 && in_ptr.is_null()) || (out_cap > 0 && out_ptr.is_null()) {
        return ERR_NULL_PTR;
    }
    if in_len > MAX_BRIDGE_BYTES {
        return ERR_TOO_LARGE;
    }
    let Some(prof) = profile_from_u32(profile) else {
        return ERR_INVALID_PROFILE;
    };
    let src = if in_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(in_ptr, in_len)
    };
    let wire = compress_best_zrans(src, prof);
    if wire.len() > out_cap {
        return ERR_OUT_TOO_SMALL;
    }
    if wire.len() > i32::MAX as usize {
        return ERR_TOO_LARGE;
    }
    if !wire.is_empty() {
        ptr::copy_nonoverlapping(wire.as_ptr(), out_ptr, wire.len());
    }
    wire.len() as i32
}

/// Compresses `in_ptr[..in_len]` with `ZransProfile::MaxRatio` (v1 ABI entrypoint).
///
/// # Safety
/// Same pointer validity requirements as `zrb_compress_profile`.
#[no_mangle]
pub unsafe extern "C" fn zrb_compress(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    zrb_compress_profile(in_ptr, in_len, out_ptr, out_cap, PROFILE_MAX_RATIO)
}

/// Decompresses a `ZRANS`, `BRL2`/`BRP2`, or legacy `ZRB1` frame into `out_ptr[..out_cap]`.
/// Returns written uncompressed bytes (`>= 0`) or a negative `ERR_*` code.
///
/// # Safety
/// `in_ptr` must be valid for `in_len` reads (when `in_len > 0`) and `out_ptr` must be
/// valid for `out_cap` writes (when `out_cap > 0`) and non-overlapping with `in_ptr`.
#[no_mangle]
pub unsafe extern "C" fn zrb_decompress(
    in_ptr: *const u8,
    in_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if in_len == 0 || in_ptr.is_null() || (out_cap > 0 && out_ptr.is_null()) {
        return ERR_NULL_PTR;
    }
    if in_len > MAX_WIRE_BYTES {
        return ERR_TOO_LARGE;
    }
    let wire = slice::from_raw_parts(in_ptr, in_len);
    let decoded = match decode_payload(wire, out_cap) {
        Ok(bytes) => bytes,
        Err(code) => return code,
    };
    if decoded.len() > out_cap {
        return ERR_OUT_TOO_SMALL;
    }
    if decoded.len() > i32::MAX as usize {
        return ERR_TOO_LARGE;
    }
    if !decoded.is_empty() {
        ptr::copy_nonoverlapping(decoded.as_ptr(), out_ptr, decoded.len());
    }
    decoded.len() as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip_profile(src: &[u8], profile: u32) -> Vec<u8> {
        let cap = zrb_max_compressed_len(src.len());
        let mut comp = vec![0u8; cap];
        let n = unsafe {
            zrb_compress_profile(src.as_ptr(), src.len(), comp.as_mut_ptr(), comp.len(), profile)
        };
        assert!(n > 0, "compress failed with code {n}");
        comp.truncate(n as usize);
        assert_eq!(&comp[..5], &MAGIC_ZRANS);

        let peek = unsafe { zrb_decompressed_len(comp.as_ptr(), comp.len()) };
        assert_eq!(peek as usize, src.len());

        let mut out = vec![0u8; src.len()];
        let m = unsafe { zrb_decompress(comp.as_ptr(), comp.len(), out.as_mut_ptr(), out.len()) };
        assert_eq!(m as usize, src.len());
        assert_eq!(out, src);
        comp
    }

    #[test]
    fn roundtrip_max_ratio_and_fast_plus_counterfactual() {
        let json_a =
            br#"{"table":"telemetry","sensor":"node-01","status":"ok","value":123456}\n"#.repeat(128);
        let json_b =
            br#"{"table":"telemetry","sensor":"node-99","status":"warn","value":987654}\n"#.repeat(128);
        let comp_a = roundtrip_profile(&json_a, PROFILE_MAX_RATIO);
        let comp_b = roundtrip_profile(&json_b, PROFILE_MAX_RATIO);
        let fast_a = roundtrip_profile(&json_a, PROFILE_VPN_FAST);
        assert_ne!(comp_a, comp_b);
        assert!(comp_a.len() < json_a.len() / 10);
        assert!(fast_a.len() < json_a.len() / 10);
        let _ = roundtrip_profile(b"", PROFILE_MAX_RATIO);
        let _ = roundtrip_profile(b"hello zero-rans", PROFILE_VPN_FAST);
    }

    #[test]
    fn legacy_zrb1_and_brl2_decode_compat() {
        let src = br#"{"event":"compat","id":42,"ok":true}"#.repeat(32);
        let brl2 = zero_rans::compress(&src).expect("brl2 compress");
        let mut out = vec![0u8; src.len()];
        let n1 = unsafe { zrb_decompress(brl2.as_ptr(), brl2.len(), out.as_mut_ptr(), out.len()) };
        assert_eq!(n1 as usize, src.len());
        assert_eq!(out, src);

        let mut zrb1 = Vec::with_capacity(ZRB1_HEADER_BYTES + brl2.len());
        zrb1.extend_from_slice(&MAGIC_ZRB1);
        zrb1.extend_from_slice(&(src.len() as u32).to_le_bytes());
        zrb1.extend_from_slice(&(brl2.len() as u32).to_le_bytes());
        zrb1.extend_from_slice(&brl2);
        let mut out2 = vec![0u8; src.len()];
        let n2 = unsafe { zrb_decompress(zrb1.as_ptr(), zrb1.len(), out2.as_mut_ptr(), out2.len()) };
        assert_eq!(n2 as usize, src.len());
        assert_eq!(out2, src);
    }

    #[test]
    fn fail_closed_zip_bomb_and_corruption_knockouts() {
        // Forged ZRANS header declaring 64 MiB (> MAX_BRIDGE_BYTES) must fail before allocating.
        let mut bomb = Vec::new();
        bomb.extend_from_slice(&MAGIC_ZRANS);
        bomb.push(0x00);
        // LEB128 for 67,108,864 (0x0400_0000): 0x80, 0x80, 0x80, 0x20
        bomb.extend_from_slice(&[0x80, 0x80, 0x80, 0x20, 0x00]);
        let peek = unsafe { zrb_decompressed_len(bomb.as_ptr(), bomb.len()) };
        assert!(peek < 0);
        let mut out = vec![0u8; 64];
        let rc = unsafe { zrb_decompress(bomb.as_ptr(), bomb.len(), out.as_mut_ptr(), out.len()) };
        assert!(rc < 0);

        // Invalid profile & short output buffer fail closed.
        let src = b"abcdef0123456789".repeat(16);
        let rc_prof = unsafe { zrb_compress_profile(src.as_ptr(), src.len(), out.as_mut_ptr(), out.len(), 9) };
        assert_eq!(rc_prof, ERR_INVALID_PROFILE);
        let mut tiny = [0u8; 4];
        let rc_small = unsafe { zrb_compress(src.as_ptr(), src.len(), tiny.as_mut_ptr(), tiny.len()) };
        assert_eq!(rc_small, ERR_OUT_TOO_SMALL);
    }
}
