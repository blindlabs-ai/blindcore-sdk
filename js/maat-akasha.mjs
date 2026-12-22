// Maat Akasha Unified ES Module SDK (Zero Dependencies, Pure 7-bit ASCII)
// Generated deterministically from maat-akasha.js + adapters/maat-akasha-*.js.
const _maatRoot = typeof window !== "undefined" ? window : (typeof globalThis !== "undefined" ? globalThis : { Maat: {} });
if (!_maatRoot.Maat) _maatRoot.Maat = {};
const _bundledZransUrl = (() => {
  try {
    return new URL("./zero_rans_bytes.wasm", import.meta.url).href;
  } catch (_e) {
    return "";
  }
})();

const _akasha = (() => {
  const module = { exports: {} };
  const exports = module.exports;
  const window = _maatRoot;
// Maat Akasha: Zero-Dep Elm + HTMX + Pub-Sub GraphQL + Sidecars
// + IP-Safe Classical AGQL Codec + zero-rans WASM + AES-256-GCM E2EE.
// Pure 7-bit ASCII, Safe-DOM only (0 unsafe sinks, 0 external deps).
(function (root) {
  "use strict";

  var AGQL_MAGIC_0 = 0x41;
  var AGQL_MAGIC_1 = 0x47;
  var AGQL_MAGIC_2 = 0x51;
  var AGQL_MAGIC_3 = 0x4c;
  var AGQL_VERSION_V1 = 1;
  var AGQL_HEADER_BYTES = 11;
  var RLE_ESCAPE_TAG = 0xff;
  var RLE_MIN_RUN = 4;
  var RLE_MAX_RUN = 255;
  var MAX_DECODED_BYTES = 4 * 1024 * 1024;
  var ZRANS_MIN_BYTES = 64;
  var ZRANS_HEADROOM = 65536;
  var GCM_IV_BYTES = 12;
  var GCM_MIN_ENV_BYTES = 28;
  var MAX_HISTORY_LEN = 256;
  var AKASHA_BUS_NAME = "maat-akasha";
  var ZRANS_WASM_URL = "/cdn/zero_rans_bytes.wasm";
  var ZRANS_FALLBACK_URL = "/shared/mesh/v1/zero_rans_bytes.wasm?v=1";
  var PINNED_ZRANS_WASM_SHA256 = "4b9b2867913169c7040402ceab01288ae2322f21a0c7517cb1cda42eacce5e2c";
  var zransConfig = {
    enabled: true,
    url: _bundledZransUrl || ZRANS_WASM_URL,
    fallbackUrl: _bundledZransUrl ? ZRANS_WASM_URL : ZRANS_FALLBACK_URL,
    secondaryFallbackUrl: ZRANS_FALLBACK_URL,
    bytes: null,
    profile: "max_ratio",
    customUrl: false,
    expectedSha256: PINNED_ZRANS_WASM_SHA256
  };
  var zransLoaded = false;
  var zransSource = "none";

  var CODEC_PLAIN_UTF8 = 0;
  var CODEC_DICT_RLE_V1 = 1;
  var CODEC_ZRANS_WRAPPED = 2;
  var CODEC_E2EE_SEALED = 3;

  var ATTR_QUERY = "data-akasha-query";
  var ATTR_MUT = "data-akasha-mut";
  var ATTR_SUB = "data-akasha-sub";
  var ATTR_BIND = "data-akasha-bind";
  var ATTR_MSG = "data-akasha-msg";

  var CodecTag = Object.freeze({
    PlainUtf8: CODEC_PLAIN_UTF8,
    DictRleV1: CODEC_DICT_RLE_V1,
    ZransWrapped: CODEC_ZRANS_WRAPPED,
    E2eeSealed: CODEC_E2EE_SEALED
  });

  var enc = new TextEncoder();
  var dec = new TextDecoder();
  var zransPromise = null;

  function toU8(data) {
    if (data instanceof Uint8Array) return data;
    if (typeof data === "string") return enc.encode(data);
    return new Uint8Array(data);
  }

  // --- 1. Classical IP-Safe Optimal Wire Codec (byte-exact with Rust AGQL & C11 ABI) ---

  function rleEncode(input) {
    var out = [];
    var i = 0;
    while (i < input.length) {
      var b = input[i];
      var run = 1;
      while (i + run < input.length && input[i + run] === b && run < RLE_MAX_RUN) {
        run += 1;
      }
      if (run >= RLE_MIN_RUN || b === RLE_ESCAPE_TAG) {
        out.push(RLE_ESCAPE_TAG, run, b);
      } else {
        for (var k = 0; k < run; k += 1) out.push(b);
      }
      i += run;
    }
    return new Uint8Array(out);
  }

  function rleDecode(input, expectedLen) {
    if (expectedLen > MAX_DECODED_BYTES) throw new Error("agql_decoded_len_exceeds_max");
    var out = new Uint8Array(expectedLen);
    var i = 0;
    var o = 0;
    while (i < input.length) {
      var b = input[i];
      if (b === RLE_ESCAPE_TAG) {
        if (i + 2 >= input.length) throw new Error("agql_truncated_rle");
        var count = input[i + 1];
        var val = input[i + 2];
        if (count === 0 || o + count > expectedLen) throw new Error("agql_invalid_rle_run");
        out.fill(val, o, o + count);
        o += count;
        i += 3;
      } else {
        if (o >= expectedLen) throw new Error("agql_rle_overflow");
        out[o] = b;
        o += 1;
        i += 1;
      }
    }
    if (o !== expectedLen) throw new Error("agql_len_mismatch");
    return out;
  }

  function packAgqlFrame(codecTag, flags, origLen, bodyBytes) {
    var body = toU8(bodyBytes);
    var frame = new Uint8Array(AGQL_HEADER_BYTES + body.length);
    frame[0] = AGQL_MAGIC_0;
    frame[1] = AGQL_MAGIC_1;
    frame[2] = AGQL_MAGIC_2;
    frame[3] = AGQL_MAGIC_3;
    frame[4] = AGQL_VERSION_V1;
    frame[5] = codecTag & 0xff;
    frame[6] = flags & 0xff;
    new DataView(frame.buffer).setUint32(7, origLen >>> 0, true);
    frame.set(body, AGQL_HEADER_BYTES);
    return frame;
  }

  function encodeAgqlOptimal(payload, flags) {
    var fl = flags || 0;
    var raw = toU8(payload);
    if (raw.length > MAX_DECODED_BYTES) throw new Error("agql_payload_too_large");
    var comp = rleEncode(raw);
    if (comp.length < raw.length) {
      return packAgqlFrame(CODEC_DICT_RLE_V1, fl, raw.length, comp);
    }
    return packAgqlFrame(CODEC_PLAIN_UTF8, fl, raw.length, raw);
  }

  function decodeAgqlFrame(wire) {
    var u8 = toU8(wire);
    if (u8.length < AGQL_HEADER_BYTES) throw new Error("agql_short_header");
    if (u8[0] !== AGQL_MAGIC_0 || u8[1] !== AGQL_MAGIC_1 ||
        u8[2] !== AGQL_MAGIC_2 || u8[3] !== AGQL_MAGIC_3) {
      throw new Error("agql_bad_magic");
    }
    if (u8[4] !== AGQL_VERSION_V1) throw new Error("agql_bad_version");
    var codec = u8[5];
    var flags = u8[6];
    var origLen = new DataView(u8.buffer, u8.byteOffset, u8.byteLength).getUint32(7, true);
    if (origLen > MAX_DECODED_BYTES) throw new Error("agql_orig_len_too_large");
    var body = u8.subarray(AGQL_HEADER_BYTES);
    if (codec === CODEC_PLAIN_UTF8) {
      if (body.length !== origLen) throw new Error("agql_plain_len_mismatch");
      return { codec: codec, flags: flags, origLen: origLen, payload: body.slice() };
    }
    if (codec === CODEC_DICT_RLE_V1) {
      return { codec: codec, flags: flags, origLen: origLen, payload: rleDecode(body, origLen) };
    }
    if (codec === CODEC_ZRANS_WRAPPED || codec === CODEC_E2EE_SEALED) {
      return { codec: codec, flags: flags, origLen: origLen, payload: body.slice() };
    }
    throw new Error("agql_unknown_codec");
  }

  // --- 2. Primary Bundled zero-rans WASM Layer (ZRANS MaxRatio / VpnFast) ---

  function normalizeZransProfile(profile) {
    if (profile === 1 || profile === "fast" || profile === "vpn_fast") return "fast";
    return "max_ratio";
  }

  function zransProfileCode(profile) {
    return normalizeZransProfile(profile) === "fast" ? 1 : 0;
  }

  function configureZrans(opts) {
    var cfg = opts || {};
    if (typeof cfg.enabled === "boolean") zransConfig.enabled = cfg.enabled;
    if (typeof cfg.url === "string" && cfg.url.trim()) {
      zransConfig.url = cfg.url.trim();
      zransConfig.customUrl = true;
    }
    if (typeof cfg.fallbackUrl === "string") zransConfig.fallbackUrl = cfg.fallbackUrl.trim();
    if (cfg.bytes !== undefined) zransConfig.bytes = cfg.bytes ? toU8(cfg.bytes) : null;
    if (cfg.profile !== undefined) zransConfig.profile = normalizeZransProfile(cfg.profile);
    if (typeof cfg.expectedSha256 === "string" && cfg.expectedSha256.trim()) {
      zransConfig.expectedSha256 = cfg.expectedSha256.trim().toLowerCase();
    }
    zransPromise = null;
    zransLoaded = false;
    zransSource = "none";
    return getZransStatus();
  }

  function getZransStatus() {
    return Object.freeze({
      enabled: Boolean(zransConfig.enabled),
      loaded: Boolean(zransLoaded),
      url: zransConfig.url,
      source: zransSource,
      profile: zransConfig.profile,
      expectedSha256: zransConfig.expectedSha256
    });
  }

  async function verifyZransSha256(rawBytes) {
    var expected = zransConfig.expectedSha256;
    if (!expected) return false;
    var subtle = typeof crypto !== "undefined" && crypto.subtle ? crypto.subtle : null;
    if (!subtle) return false;
    var u8 = toU8(rawBytes);
    var dig = new Uint8Array(await subtle.digest("SHA-256", u8));
    var hex = "";
    for (var i = 0; i < dig.length; i++) hex += dig[i].toString(16).padStart(2, "0");
    if (hex.length !== expected.length) return false;
    var diff = 0;
    for (var j = 0; j < hex.length; j++) diff |= hex.charCodeAt(j) ^ expected.charCodeAt(j);
    return diff === 0;
  }

  async function instantiateZransBytes(rawBytes, label) {
    try {
      var u8 = toU8(rawBytes);
      if (!(await verifyZransSha256(u8))) return null;
      var inst = (await WebAssembly.instantiate(u8, {})).instance;
      var ver = inst && inst.exports && typeof inst.exports.zrb_version === "function" ? inst.exports.zrb_version() : 0;
      var ex = ver >= 1 && ver <= 4 ? inst.exports : null;
      if (ex) {
        zransLoaded = true;
        zransSource = label;
      }
      return ex;
    } catch (_eb) {
      return null;
    }
  }

  async function instantiateZransFromFileUrl(fileUrl, label) {
    if (!fileUrl || !fileUrl.startsWith("file:")) return null;
    try {
      var fsMod = await import("node:fs/promises");
      var urlMod = await import("node:url");
      var buf = await fsMod.readFile(urlMod.fileURLToPath(fileUrl));
      return await instantiateZransBytes(buf, label);
    } catch (_ef) {
      return null;
    }
  }

  async function instantiateZransFromUrl(url, label) {
    if (!url) return null;
    if (url.startsWith("file:")) {
      return instantiateZransFromFileUrl(url, label || "bundled-wasm");
    }
    if (typeof fetch === "undefined") return null;
    try {
      var resp = await fetch(url, { credentials: "same-origin" });
      if (!resp.ok) return null;
      var buf = new Uint8Array(await resp.arrayBuffer());
      return await instantiateZransBytes(buf, label || "url");
    } catch (_e2) {
      return null;
    }
  }

  function loadZransExports() {
    if (!zransConfig.enabled) return Promise.resolve(null);
    if (!zransConfig.bytes && !zransConfig.customUrl && root && root.BlindZrans && typeof root.BlindZrans.ready === "function") {
      return root.BlindZrans.ready().then(function (ex) {
        if (ex) {
          zransLoaded = true;
          zransSource = "global";
        }
        return ex;
      });
    }
    if (!zransPromise) {
      zransPromise = (async function () {
        if (typeof WebAssembly === "undefined") return null;
        if (zransConfig.bytes) {
          return instantiateZransBytes(zransConfig.bytes, "bytes");
        }
        var primaryLabel = (!zransConfig.customUrl && _bundledZransUrl && zransConfig.url === _bundledZransUrl)
          ? "bundled-wasm"
          : "url";
        var ex = await instantiateZransFromUrl(zransConfig.url, primaryLabel);
        if (!ex && zransConfig.fallbackUrl && zransConfig.fallbackUrl !== zransConfig.url) {
          ex = await instantiateZransFromUrl(zransConfig.fallbackUrl, "fallback-url");
        }
        if (!ex && zransConfig.secondaryFallbackUrl &&
            zransConfig.secondaryFallbackUrl !== zransConfig.url &&
            zransConfig.secondaryFallbackUrl !== zransConfig.fallbackUrl) {
          ex = await instantiateZransFromUrl(zransConfig.secondaryFallbackUrl, "fallback-url");
        }
        return ex;
      })();
    }
    return zransPromise;
  }

  async function loadZrans(opts) {
    if (opts && typeof opts === "object") configureZrans(opts);
    var ex = await loadZransExports();
    return Boolean(ex);
  }

  function callZrbCompress(ex, raw, profile) {
    var outCap = typeof ex.zrb_max_compressed_len === "function"
      ? ex.zrb_max_compressed_len(raw.length)
      : (raw.length + ZRANS_HEADROOM);
    if (!outCap || outCap < raw.length + 64) outCap = raw.length + ZRANS_HEADROOM;
    var inPtr = ex.zrb_alloc(raw.length);
    var outPtr = ex.zrb_alloc(outCap);
    if (!inPtr || !outPtr) {
      if (inPtr) ex.zrb_free(inPtr, raw.length);
      if (outPtr) ex.zrb_free(outPtr, outCap);
      return null;
    }
    try {
      if (raw.length > 0) {
        new Uint8Array(ex.memory.buffer, inPtr, raw.length).set(raw);
      }
      var pcode = zransProfileCode(profile);
      var n = typeof ex.zrb_compress_profile === "function"
        ? ex.zrb_compress_profile(inPtr, raw.length, outPtr, outCap, pcode)
        : ex.zrb_compress(inPtr, raw.length, outPtr, outCap);
      if (n <= 0) return null;
      return new Uint8Array(ex.memory.buffer, outPtr, n).slice();
    } finally {
      ex.zrb_free(inPtr, raw.length);
      ex.zrb_free(outPtr, outCap);
    }
  }

  async function compressZrans(payload, opts) {
    var raw = toU8(payload);
    var ex = await loadZransExports();
    if (!ex) throw new Error("zero_rans_wasm_unavailable");
    var prof = (opts && typeof opts === "object" && opts.profile !== undefined)
      ? opts.profile
      : (typeof opts === "string" || typeof opts === "number" ? opts : zransConfig.profile);
    var comp = callZrbCompress(ex, raw, prof);
    if (!comp) throw new Error("zero_rans_compress_failed");
    return comp;
  }

  async function decompressZrans(wire, maxBytes) {
    var raw = toU8(wire);
    if (raw.length === 0) throw new Error("zero_rans_empty_wire");
    var ex = await loadZransExports();
    if (!ex) throw new Error("zero_rans_wasm_unavailable");
    var limit = typeof maxBytes === "number" && maxBytes > 0 ? maxBytes : MAX_DECODED_BYTES;
    var inPtr = ex.zrb_alloc(raw.length);
    if (!inPtr) throw new Error("zero_rans_oom");
    var outPtr = 0;
    var expectedLen = 0;
    try {
      new Uint8Array(ex.memory.buffer, inPtr, raw.length).set(raw);
      if (typeof ex.zrb_decompressed_len !== "function") {
        throw new Error("zero_rans_decompressed_len_unavailable");
      }
      expectedLen = ex.zrb_decompressed_len(inPtr, raw.length);
      if (expectedLen < 0) throw new Error("zero_rans_invalid_header");
      if (expectedLen > limit) throw new Error("zero_rans_decoded_len_exceeds_max");
      outPtr = ex.zrb_alloc(expectedLen);
      if (!outPtr) throw new Error("zero_rans_oom");
      var n = ex.zrb_decompress(inPtr, raw.length, outPtr, expectedLen);
      if (n !== expectedLen) throw new Error("zero_rans_decompress_len_mismatch");
      return new Uint8Array(ex.memory.buffer, outPtr, n).slice();
    } finally {
      ex.zrb_free(inPtr, raw.length);
      if (outPtr) ex.zrb_free(outPtr, expectedLen);
    }
  }

  async function compressWithZrans(payload, flags) {
    var fl = flags || 0;
    var classical = encodeAgqlOptimal(payload, fl);
    var ex = await loadZransExports();
    if (!ex || classical.length < ZRANS_MIN_BYTES) {
      return { wire: classical, stage: "agql-classical" };
    }
    var comp = callZrbCompress(ex, classical, zransConfig.profile);
    if (comp && comp.length + AGQL_HEADER_BYTES < classical.length) {
      return {
        wire: packAgqlFrame(CODEC_ZRANS_WRAPPED, fl, classical.length, comp),
        stage: "agql+zero-rans-wasm"
      };
    }
    return { wire: classical, stage: "agql-classical" };
  }

  async function decompressWithZrans(wire) {
    var outer = decodeAgqlFrame(wire);
    if (outer.codec !== CODEC_ZRANS_WRAPPED) return outer;
    var ex = await loadZransExports();
    if (!ex) throw new Error("zero_rans_wasm_unavailable");
    var inPtr = ex.zrb_alloc(outer.payload.length);
    var outPtr = ex.zrb_alloc(outer.origLen);
    if (!inPtr || !outPtr) {
      if (inPtr) ex.zrb_free(inPtr, outer.payload.length);
      if (outPtr) ex.zrb_free(outPtr, outer.origLen);
      throw new Error("zero_rans_oom");
    }
    try {
      new Uint8Array(ex.memory.buffer, inPtr, outer.payload.length).set(outer.payload);
      var n = ex.zrb_decompress(inPtr, outer.payload.length, outPtr, outer.origLen);
      if (n !== outer.origLen) throw new Error("zero_rans_decompress_len_mismatch");
      var inner = new Uint8Array(ex.memory.buffer, outPtr, n).slice();
      return decodeAgqlFrame(inner);
    } finally {
      ex.zrb_free(inPtr, outer.payload.length);
      ex.zrb_free(outPtr, outer.origLen);
    }
  }

  function zransNoncePair(nonceSeed) {
    if (Array.isArray(nonceSeed) || ArrayBuffer.isView(nonceSeed)) {
      return [(nonceSeed[0] || 0) >>> 0, (nonceSeed[1] || 0) >>> 0];
    }
    if (typeof nonceSeed === "bigint") {
      return [Number(nonceSeed & 0xffffffffn) >>> 0, Number((nonceSeed >> 32n) & 0xffffffffn) >>> 0];
    }
    if (typeof nonceSeed === "number") {
      return [nonceSeed >>> 0, Math.floor(nonceSeed / 4294967296) >>> 0];
    }
    var rnd = new Uint32Array(2);
    if (globalThis.crypto && typeof globalThis.crypto.getRandomValues === "function") {
      globalThis.crypto.getRandomValues(rnd);
    }
    return [rnd[0] >>> 0, rnd[1] >>> 0];
  }

  async function sealSecretAndUntrusted(secret, untrusted, opts) {
    var sec = toU8(secret);
    var untr = toU8(untrusted);
    var ex = await loadZransExports();
    if (!ex || typeof ex.zrb_seal_secret_and_untrusted !== "function") {
      throw new Error("zero_rans_abi_v4_unavailable");
    }
    var o = opts && typeof opts === "object" ? opts : {};
    var pcode = o.profile !== undefined ? zransProfileCode(o.profile) : 2;
    var pair = zransNoncePair(o.nonceSeed);
    var totalLen = sec.length + untr.length;
    var outCap = typeof ex.zrb_max_compressed_len === "function"
      ? ex.zrb_max_compressed_len(totalLen) + 128
      : (totalLen + ZRANS_HEADROOM);
    var secPtr = ex.zrb_alloc(sec.length);
    var untrPtr = ex.zrb_alloc(untr.length);
    var outPtr = ex.zrb_alloc(outCap);
    if (!secPtr || !untrPtr || !outPtr) {
      if (secPtr) ex.zrb_free(secPtr, sec.length);
      if (untrPtr) ex.zrb_free(untrPtr, untr.length);
      if (outPtr) ex.zrb_free(outPtr, outCap);
      throw new Error("zero_rans_oom");
    }
    try {
      if (sec.length > 0) new Uint8Array(ex.memory.buffer, secPtr, sec.length).set(sec);
      if (untr.length > 0) new Uint8Array(ex.memory.buffer, untrPtr, untr.length).set(untr);
      var n = ex.zrb_seal_secret_and_untrusted(
        secPtr, sec.length, untrPtr, untr.length, outPtr, outCap, pcode, pair[0], pair[1]
      );
      if (n <= 0) throw new Error("zero_rans_zpe2_seal_failed:" + n);
      return new Uint8Array(ex.memory.buffer, outPtr, n).slice();
    } finally {
      ex.zrb_free(secPtr, sec.length);
      ex.zrb_free(untrPtr, untr.length);
      ex.zrb_free(outPtr, outCap);
    }
  }

  async function openZpe2Pair(wire, maxBytes) {
    var raw = toU8(wire);
    if (raw.length === 0) throw new Error("zero_rans_empty_wire");
    var ex = await loadZransExports();
    if (!ex || typeof ex.zrb_open_zpe2_pair !== "function") {
      throw new Error("zero_rans_abi_v4_unavailable");
    }
    var limit = typeof maxBytes === "number" && maxBytes > 0 ? maxBytes : MAX_DECODED_BYTES;
    var inPtr = ex.zrb_alloc(raw.length);
    if (!inPtr) throw new Error("zero_rans_oom");
    var secOutPtr = 0;
    var untrOutPtr = 0;
    var secLenPtr = 0;
    var totalLen = 0;
    try {
      new Uint8Array(ex.memory.buffer, inPtr, raw.length).set(raw);
      totalLen = ex.zrb_decompressed_len(inPtr, raw.length);
      if (totalLen < 0) throw new Error("zero_rans_invalid_zpe2_header");
      if (totalLen > limit) throw new Error("zero_rans_decoded_len_exceeds_max");
      secOutPtr = ex.zrb_alloc(totalLen);
      untrOutPtr = ex.zrb_alloc(totalLen);
      secLenPtr = ex.zrb_alloc(4);
      if (!secOutPtr || !untrOutPtr || !secLenPtr) throw new Error("zero_rans_oom");
      var untrLen = ex.zrb_open_zpe2_pair(
        inPtr, raw.length, secOutPtr, totalLen, untrOutPtr, totalLen, secLenPtr
      );
      if (untrLen < 0) throw new Error("zero_rans_zpe2_open_failed:" + untrLen);
      var secLen = new DataView(ex.memory.buffer, secLenPtr, 4).getUint32(0, true);
      if (secLen + untrLen !== totalLen) throw new Error("zero_rans_zpe2_len_mismatch");
      return {
        secret: new Uint8Array(ex.memory.buffer, secOutPtr, secLen).slice(),
        untrusted: new Uint8Array(ex.memory.buffer, untrOutPtr, untrLen).slice()
      };
    } finally {
      ex.zrb_free(inPtr, raw.length);
      if (secOutPtr) ex.zrb_free(secOutPtr, totalLen);
      if (untrOutPtr) ex.zrb_free(untrOutPtr, totalLen);
      if (secLenPtr) ex.zrb_free(secLenPtr, 4);
    }
  }

  async function setTunnelDomain(domainLo, domainHi) {
    var ex = await loadZransExports();
    if (!ex || typeof ex.zrb_tunnel_set_domain !== "function") {
      throw new Error("zero_rans_abi_v4_unavailable");
    }
    ex.zrb_tunnel_set_domain(domainLo >>> 0, (domainHi || 0) >>> 0);
  }

  async function domainTunnelEncode(domainLo, domainHi, payload) {
    var raw = toU8(payload);
    var ex = await loadZransExports();
    if (!ex || typeof ex.zrb_domain_tunnel_encode !== "function") {
      throw new Error("zero_rans_abi_v4_unavailable");
    }
    var outCap = raw.length + ZRANS_HEADROOM;
    var inPtr = ex.zrb_alloc(raw.length);
    var outPtr = ex.zrb_alloc(outCap);
    if (!inPtr || !outPtr) {
      if (inPtr) ex.zrb_free(inPtr, raw.length);
      if (outPtr) ex.zrb_free(outPtr, outCap);
      throw new Error("zero_rans_oom");
    }
    try {
      if (raw.length > 0) new Uint8Array(ex.memory.buffer, inPtr, raw.length).set(raw);
      var n = ex.zrb_domain_tunnel_encode(domainLo >>> 0, (domainHi || 0) >>> 0, inPtr, raw.length, outPtr, outCap);
      if (n <= 0) throw new Error("zero_rans_domain_tunnel_encode_failed:" + n);
      return new Uint8Array(ex.memory.buffer, outPtr, n).slice();
    } finally {
      ex.zrb_free(inPtr, raw.length);
      ex.zrb_free(outPtr, outCap);
    }
  }

  async function domainTunnelDecode(wire, maxBytes) {
    var raw = toU8(wire);
    if (raw.length === 0) throw new Error("zero_rans_empty_wire");
    var ex = await loadZransExports();
    if (!ex || typeof ex.zrb_domain_tunnel_decode !== "function") {
      throw new Error("zero_rans_abi_v4_unavailable");
    }
    var cap = typeof maxBytes === "number" && maxBytes > 0 ? maxBytes : MAX_DECODED_BYTES;
    var inPtr = ex.zrb_alloc(raw.length);
    var outPtr = ex.zrb_alloc(cap);
    if (!inPtr || !outPtr) {
      if (inPtr) ex.zrb_free(inPtr, raw.length);
      if (outPtr) ex.zrb_free(outPtr, cap);
      throw new Error("zero_rans_oom");
    }
    try {
      new Uint8Array(ex.memory.buffer, inPtr, raw.length).set(raw);
      var n = ex.zrb_domain_tunnel_decode(inPtr, raw.length, outPtr, cap);
      if (n < 0) throw new Error("zero_rans_domain_tunnel_decode_failed:" + n);
      return new Uint8Array(ex.memory.buffer, outPtr, n).slice();
    } finally {
      ex.zrb_free(inPtr, raw.length);
      ex.zrb_free(outPtr, cap);
    }
  }

  async function sealEnvelopeZpe2(secret, untrusted, aesKey, aad, opts) {
    var subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (!subtle) throw new Error("webcrypto_unavailable");
    var zpe2 = await sealSecretAndUntrusted(secret, untrusted, opts);
    var iv = new Uint8Array(GCM_IV_BYTES);
    globalThis.crypto.getRandomValues(iv);
    var alg = aad ? { name: "AES-GCM", iv: iv, additionalData: toU8(aad) } : { name: "AES-GCM", iv: iv };
    var ct = new Uint8Array(await subtle.encrypt(alg, aesKey, zpe2));
    var body = new Uint8Array(GCM_IV_BYTES + ct.length);
    body.set(iv, 0);
    body.set(ct, GCM_IV_BYTES);
    return {
      wire: packAgqlFrame(CODEC_E2EE_SEALED, (opts && opts.flags) || 0, zpe2.length, body),
      stage: "zpe2-crime-shield+aes-256-gcm"
    };
  }

  async function unsealEnvelopeZpe2(wire, aesKey, aad, maxBytes) {
    var subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (!subtle) throw new Error("webcrypto_unavailable");
    var env = decodeAgqlFrame(wire);
    if (env.codec !== CODEC_E2EE_SEALED || env.payload.length < GCM_MIN_ENV_BYTES) {
      throw new Error("agql_not_e2ee_envelope");
    }
    var iv = env.payload.subarray(0, GCM_IV_BYTES);
    var ct = env.payload.subarray(GCM_IV_BYTES);
    var alg = aad ? { name: "AES-GCM", iv: iv, additionalData: toU8(aad) } : { name: "AES-GCM", iv: iv };
    var zpe2 = new Uint8Array(await subtle.decrypt(alg, aesKey, ct));
    return openZpe2Pair(zpe2, maxBytes);
  }

  // --- 3. Compress-Then-Encrypt E2EE Envelope (AES-256-GCM, 0 Server Plaintext) ---

  async function sealEnvelope(payload, aesKey, aad, flags) {
    var subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (!subtle) throw new Error("webcrypto_unavailable");
    var res = await compressWithZrans(payload, flags || 0);
    var iv = new Uint8Array(GCM_IV_BYTES);
    globalThis.crypto.getRandomValues(iv);
    var alg = aad ? { name: "AES-GCM", iv: iv, additionalData: toU8(aad) } : { name: "AES-GCM", iv: iv };
    var ct = new Uint8Array(await subtle.encrypt(alg, aesKey, res.wire));
    var body = new Uint8Array(GCM_IV_BYTES + ct.length);
    body.set(iv, 0);
    body.set(ct, GCM_IV_BYTES);
    return {
      wire: packAgqlFrame(CODEC_E2EE_SEALED, flags || 0, res.wire.length, body),
      stage: res.stage + "+aes-256-gcm"
    };
  }

  async function unsealEnvelope(wire, aesKey, aad) {
    var subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (!subtle) throw new Error("webcrypto_unavailable");
    var env = decodeAgqlFrame(wire);
    if (env.codec !== CODEC_E2EE_SEALED || env.payload.length < GCM_MIN_ENV_BYTES) {
      throw new Error("agql_not_e2ee_envelope");
    }
    var iv = env.payload.subarray(0, GCM_IV_BYTES);
    var ct = env.payload.subarray(GCM_IV_BYTES);
    var alg = aad ? { name: "AES-GCM", iv: iv, additionalData: toU8(aad) } : { name: "AES-GCM", iv: iv };
    var innerWire = new Uint8Array(await subtle.decrypt(alg, aesKey, ct));
    return decompressWithZrans(innerWire);
  }

  // --- 4. Akasha Runtime: Elm Program + HTMX Hypermedia + Pub-Sub GraphQL + Sidecars ---

  function topicMatches(pattern, topic) {
    if (pattern === topic) return true;
    if (pattern.endsWith("*")) return topic.startsWith(pattern.slice(0, -1));
    return false;
  }

  function createAkasha(opts) {
    var cfg = opts || {};
    var endpoint = cfg.endpoint || "/api/v1/graphql";
    var sidecars = new Map();
    var subs = new Map();
    var signals = new Map();
    var bus = null;

    function getBus() {
      if (!bus && typeof BroadcastChannel !== "undefined") {
        try {
          bus = new BroadcastChannel(AKASHA_BUS_NAME);
          if (typeof bus.unref === "function") bus.unref();
          bus.onmessage = function (ev) {
            var m = ev && ev.data;
            if (!m || typeof m !== "object") return;
            if (m.type === "pub" && typeof m.topic === "string") dispatchLocal(m.topic, m.payload, true);
            else if (m.type === "sig" && typeof m.key === "string") setSignal(m.key, m.value, true);
          };
        } catch (e) {
          bus = null;
        }
      }
      return bus;
    }

    function makeEvent(topic, payload, fromBus) {
      var meta = {
        topic: { value: topic, enumerable: true },
        payload: { value: payload, enumerable: true },
        fromBus: { value: Boolean(fromBus), enumerable: true }
      };
      if (payload && typeof payload === "object" && !Array.isArray(payload) && !ArrayBuffer.isView(payload)) {
        return Object.create(payload, meta);
      }
      return Object.defineProperties({}, meta);
    }

    function dispatchLocal(topic, payload, fromBus) {
      var isBus = Boolean(fromBus);
      var ev = makeEvent(topic, payload, isBus);
      subs.forEach(function (listeners, pattern) {
        if (!topicMatches(pattern, topic)) return;
        listeners.forEach(function (entry) {
          if (isBus && entry.local) return;
          try { entry.fn(ev, payload); } catch (e) {}
        });
      });
    }

    function installSidecar(appId, manifest) {
      var m = manifest || {};
      var clean = {
        app_id: String(appId || "maat-app"),
        version: String(m.version || "1.0.0"),
        subscriptions: Array.isArray(m.subscriptions) ? m.subscriptions.map(String) : [],
        queries: m.queries || {},
        e2ee_required: m.e2ee_required === false ? false : true,
        installed_at: Date.now()
      };
      sidecars.set(clean.app_id, clean);
      getBus();
      return clean;
    }

    function subscribe(pattern, handler, opts) {
      var pat = String(pattern);
      var entry = { fn: handler, local: Boolean(opts && opts.local) };
      if (!subs.has(pat)) subs.set(pat, new Set());
      subs.get(pat).add(entry);
      if (!entry.local) getBus();
      return function () {
        var set = subs.get(pat);
        if (set) {
          set.delete(entry);
          if (set.size === 0) subs.delete(pat);
        }
      };
    }

    function publish(topic, payload, opts) {
      var t = String(topic);
      dispatchLocal(t, payload, false);
      if (opts && opts.local) return;
      var b = getBus();
      if (b) b.postMessage({ type: "pub", topic: t, payload: payload });
    }

    function setSignal(key, value, fromBus) {
      var slot = signals.get(key);
      if (!slot) {
        slot = { value: value, listeners: new Set() };
        signals.set(key, slot);
      } else {
        slot.value = value;
      }
      slot.listeners.forEach(function (fn) {
        try { fn(value); } catch (e) {}
      });
      if (!fromBus) {
        var b = getBus();
        if (b) b.postMessage({ type: "sig", key: key, value: value });
      }
    }

    function bindSignal(node, key, fmt) {
      var render = function (val) {
        if (node) node.textContent = fmt ? String(fmt(val)) : String(val === undefined || val === null ? "" : val);
      };
      var slot = signals.get(key);
      if (!slot) {
        slot = { value: undefined, listeners: new Set() };
        signals.set(key, slot);
      }
      slot.listeners.add(render);
      if (slot.value !== undefined) render(slot.value);
      return function () { slot.listeners.delete(render); };
    }

    async function execute(gqlDoc, reqOpts) {
      var o = reqOpts || {};
      var saraswati = o.saraswati || (root && root.Maat && root.Maat.saraswati) || null;
      if (saraswati && o.opName) {
        var op = saraswati.getOp(o.opName);
        if (!op) throw new Error("saraswati_unknown_op:" + o.opName);
        if (op.input && o.input !== undefined) {
          var chk = saraswati.validateModel(op.input, o.input);
          if (!chk.ok) throw new Error("saraswati_invalid_input:" + chk.error);
        }
      }
      var headers = Object.assign(
        { "Content-Type": "text/plain; charset=utf-8", Accept: "application/octet-stream" },
        o.headers || {}
      );
      var resp = await fetch(o.endpoint || endpoint, {
        method: "POST",
        headers: headers,
        credentials: "same-origin",
        body: String(gqlDoc)
      });
      if (!resp.ok) throw new Error("akasha_http_" + resp.status);
      var ctype = (resp.headers.get("content-type") || "").toLowerCase();
      var text = ctype.indexOf("application/octet-stream") >= 0
        ? dec.decode((await decompressWithZrans(new Uint8Array(await resp.arrayBuffer()))).payload)
        : await resp.text();
      var parsed = JSON.parse(text);
      if (Array.isArray(parsed.published_topics)) {
        for (var i = 0; i < parsed.published_topics.length; i += 1) {
          publish(parsed.published_topics[i], parsed.data);
        }
      }
      return parsed;
    }

    // Elm-inspired deterministic Model-Update-View program validated by Saraswati
    function program(spec) {
      var model = typeof spec.init === "function" ? spec.init() : spec.init;
      var saraswati = spec.contract || spec.saraswati || (root && root.Maat && root.Maat.saraswati) || null;
      var history = [];
      var unsubs = [];

      function render() {
        if (typeof spec.view === "function") spec.view(model, dispatch);
      }

      function dispatch(msgName, payload) {
        if (saraswati && typeof saraswati.hasMessage === "function" && !saraswati.hasMessage(msgName)) {
          throw new Error("saraswati_unknown_msg:" + msgName);
        }
        var next = spec.update(model, { type: msgName, payload: payload });
        var cmd = null;
        if (Array.isArray(next)) {
          model = next[0];
          cmd = next[1] || null;
        } else {
          model = next;
        }
        if (history.length >= MAX_HISTORY_LEN) history.shift();
        history.push({ type: msgName, ts: Date.now() });
        render();
        if (typeof cmd === "function") cmd(dispatch);
        return model;
      }

      if (spec.subscriptions && typeof spec.subscriptions === "object") {
        Object.keys(spec.subscriptions).forEach(function (topic) {
          var msgName = spec.subscriptions[topic];
          unsubs.push(subscribe(topic, function (ev) { dispatch(msgName, ev.payload); }));
        });
      }
      render();
      return Object.freeze({
        dispatch: dispatch,
        getModel: function () { return model; },
        getHistory: function () { return history.slice(); },
        destroy: function () {
          while (unsubs.length) unsubs.pop()();
        }
      });
    }

    // HTMX-inspired zero-tooling declarative HTML attribute hydrator (Safe-DOM textContent only)
    function hydrate(container, prog) {
      if (!container || typeof container.querySelectorAll !== "function") return function () {};
      var cleanups = [];

      var bound = container.querySelectorAll("[" + ATTR_BIND + "]");
      for (var i = 0; i < bound.length; i += 1) {
        var elB = bound[i];
        var sigKey = elB.getAttribute(ATTR_BIND);
        if (sigKey) cleanups.push(bindSignal(elB, sigKey));
      }

      var subEls = container.querySelectorAll("[" + ATTR_SUB + "]");
      for (var s = 0; s < subEls.length; s += 1) {
        (function (elS) {
          var topic = elS.getAttribute(ATTR_SUB);
          if (!topic) return;
          cleanups.push(subscribe(topic, function (ev) {
            elS.textContent = typeof ev.payload === "string" ? ev.payload : JSON.stringify(ev.payload);
          }));
        })(subEls[s]);
      }

      var msgEls = container.querySelectorAll("[" + ATTR_MSG + "]");
      for (var m = 0; m < msgEls.length; m += 1) {
        (function (elM) {
          var msgName = elM.getAttribute(ATTR_MSG);
          if (!msgName || !prog) return;
          var onClick = function () { prog.dispatch(msgName, elM.getAttribute("data-akasha-val") || null); };
          elM.addEventListener("click", onClick);
          cleanups.push(function () { elM.removeEventListener("click", onClick); });
        })(msgEls[m]);
      }

      var actEls = container.querySelectorAll("[" + ATTR_QUERY + "],[" + ATTR_MUT + "]");
      for (var a = 0; a < actEls.length; a += 1) {
        (function (elA) {
          var doc = elA.getAttribute(ATTR_QUERY) || elA.getAttribute(ATTR_MUT);
          if (!doc) return;
          var onAct = function () {
            execute(doc).then(function (res) {
              var targetSig = elA.getAttribute(ATTR_BIND);
              if (targetSig) setSignal(targetSig, JSON.stringify(res.data));
            }).catch(function () {});
          };
          elA.addEventListener("click", onAct);
          cleanups.push(function () { elA.removeEventListener("click", onAct); });
        })(actEls[a]);
      }

      return function () {
        while (cleanups.length) cleanups.pop()();
      };
    }

    return Object.freeze({
      installSidecar: installSidecar,
      listSidecars: function () { return Array.from(sidecars.values()); },
      subscribe: subscribe,
      publish: publish,
      setSignal: setSignal,
      getSignal: function (k) { return signals.has(k) ? signals.get(k).value : undefined; },
      bindSignal: bindSignal,
      execute: execute,
      program: program,
      hydrate: hydrate,
      encodeAgqlOptimal: encodeAgqlOptimal,
      decodeAgqlFrame: decodeAgqlFrame,
      configureZrans: configureZrans,
      loadZrans: loadZrans,
      getZransStatus: getZransStatus,
      compressZrans: compressZrans,
      decompressZrans: decompressZrans,
      compressWithZrans: compressWithZrans,
      decompressWithZrans: decompressWithZrans,
      sealSecretAndUntrusted: sealSecretAndUntrusted,
      openZpe2Pair: openZpe2Pair,
      setTunnelDomain: setTunnelDomain,
      domainTunnelEncode: domainTunnelEncode,
      domainTunnelDecode: domainTunnelDecode,
      sealEnvelopeZpe2: sealEnvelopeZpe2,
      unsealEnvelopeZpe2: unsealEnvelopeZpe2,
      sealEnvelope: sealEnvelope,
      unsealEnvelope: unsealEnvelope,
      CodecTag: CodecTag
    });
  }

  var BUS_SYM = typeof Symbol === "function" ? Symbol.for("maat.akasha.v1") : "__maat_akasha_v1__";
  var existing = (root && root[BUS_SYM] && typeof root[BUS_SYM].subscribe === "function")
    ? root[BUS_SYM]
    : ((root && root.Maat && root.Maat.akasha && typeof root.Maat.akasha.subscribe === "function")
      ? root.Maat.akasha
      : ((root && root.Akasha && typeof root.Akasha.subscribe === "function") ? root.Akasha : null));
  var api = existing || Object.freeze(Object.assign({ create: createAkasha }, createAkasha()));

  if (root) {
    if (!root[BUS_SYM]) root[BUS_SYM] = api;
    if (!root.Maat) root.Maat = {};
    if (!root.Maat.akasha) root.Maat.akasha = api;
    if (!root.Akasha) root.Akasha = api;
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(typeof window !== "undefined" ? window : globalThis);

  return module.exports;
})();
if (!_maatRoot.Maat.akasha) _maatRoot.Maat.akasha = _akasha;
if (!_maatRoot.Akasha) _maatRoot.Akasha = _akasha;

const _blind = (() => {
  const module = { exports: {} };
  const exports = module.exports;
  const window = _maatRoot;
// Maat Akasha Drop-In Blind Encrypted SQL & Sealed RPC Adapter (MAAT_BLIND_SQL_V1)
// Bidirectional ephemeral ECDH-P256 + HKDF-SHA256 + AGQL CODEC_E2EE_SEALED transport
// plus Zero-Key BlindJSONB (AES-256-GCM + RFC 6901 HMAC-SHA256 containment tokens).
// Pure 7-bit ASCII, zero external dependencies, zero unsafe DOM sinks.
(function (root) {
  "use strict";

  var PROTOCOL = "MAAT_BLIND_SQL_V1";
  var ALG = "MAAT-AGQL-ECDH-P256-HKDF-SHA256-CTR-HMAC-V1";
  var REQ_HKDF_PREFIX = "MAAT-BLIND-SQL-REQ-V1:";
  var RES_HKDF_PREFIX = "MAAT-BLIND-SQL-RES-V1:";
  var RECEIPT_PREFIX = "MAAT-BLIND-RECEIPT-V1:";
  var BJNB_TOK_PREFIX = "MAAT-BJNB-TOK-V1";
  var BJNB_PATH_PREFIX = "MAAT-BJNB-PATH-V1";
  var ZK_DOC_AAD_PREFIX = "MAAT-ZK-DOC-V1|";
  var AGQL_HDR_LEN = 11;
  var CODEC_E2EE_SEALED = 3;
  var NONCE_BYTES = 16;
  var TAG_BYTES = 32;
  var GCM_IV_BYTES = 12;
  var TOK_TYPE_NULL = 0x01;
  var TOK_TYPE_BOOL = 0x02;
  var TOK_TYPE_INT64 = 0x03;
  var TOK_TYPE_FLOAT64 = 0x04;
  var TOK_TYPE_STR = 0x05;
  var TOK_FLAG_ARRAY = 0x20;
  var STOPWORDS = {
    a: 1, an: 1, and: 1, are: 1, as: 1, at: 1, be: 1, by: 1, for: 1, from: 1,
    has: 1, have: 1, how: 1, in: 1, is: 1, it: 1, my: 1, of: 1, on: 1, or: 1,
    our: 1, that: 1, the: 1, this: 1, to: 1, was: 1, we: 1, what: 1, where: 1,
    which: 1, who: 1, with: 1, you: 1, your: 1
  };
  var enc = new TextEncoder();
  var dec = new TextDecoder();

  function getSubtle() {
    var subtle = globalThis.crypto && globalThis.crypto.subtle;
    if (!subtle) throw new Error("webcrypto_unavailable");
    return subtle;
  }

  function toU8(v) {
    if (v instanceof Uint8Array) return v;
    if (ArrayBuffer.isView(v)) return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
    if (v instanceof ArrayBuffer) return new Uint8Array(v);
    if (typeof v === "string") return enc.encode(v);
    throw new Error("blind_invalid_bytes");
  }

  function concatU8(parts) {
    var total = 0;
    for (var i = 0; i < parts.length; i += 1) total += parts[i].length;
    var out = new Uint8Array(total);
    var off = 0;
    for (var j = 0; j < parts.length; j += 1) {
      out.set(parts[j], off);
      off += parts[j].length;
    }
    return out;
  }

  function toHex(bytes) {
    var hex = "";
    for (var i = 0; i < bytes.length; i += 1) {
      hex += bytes[i].toString(16).padStart(2, "0");
    }
    return hex;
  }

  function toB64(bytes) {
    if (typeof Buffer !== "undefined") return Buffer.from(bytes).toString("base64");
    var bin = "";
    for (var i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  function fromB64(str) {
    if (typeof str !== "string" || !str.length) throw new Error("blind_invalid_b64");
    if (typeof Buffer !== "undefined") return new Uint8Array(Buffer.from(str, "base64"));
    var bin = atob(str);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  }

  function ctEqual(a, b) {
    if (!a || !b || a.length !== b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i += 1) diff |= (a[i] ^ b[i]);
    return diff === 0;
  }

  function randomBytes(n) {
    var out = new Uint8Array(n);
    globalThis.crypto.getRandomValues(out);
    return out;
  }

  async function sha256(data) {
    return new Uint8Array(await getSubtle().digest("SHA-256", toU8(data)));
  }

  async function hmacSha256(keyBytes, msgBytes) {
    var subtle = getSubtle();
    var k = await subtle.importKey("raw", toU8(keyBytes), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return new Uint8Array(await subtle.sign("HMAC", k, toU8(msgBytes)));
  }

  async function hkdfSha256(ikm, salt, info, length) {
    var s = salt && salt.length ? toU8(salt) : new Uint8Array(32);
    var prk = await hmacSha256(s, toU8(ikm));
    var infoB = toU8(info);
    var out = new Uint8Array(length);
    var prev = new Uint8Array(0);
    var off = 0;
    var ctr = 1;
    while (off < length) {
      prev = await hmacSha256(prk, concatU8([prev, infoB, new Uint8Array([ctr])]));
      var take = Math.min(prev.length, length - off);
      out.set(prev.subarray(0, take), off);
      off += take;
      ctr += 1;
    }
    return out;
  }

  async function sha256CtrXor(encKey, nonce, data) {
    var out = new Uint8Array(data.length);
    var ctrBuf = new Uint8Array(4);
    var dv = new DataView(ctrBuf.buffer);
    var ctr = 0;
    for (var off = 0; off < data.length; off += 32) {
      dv.setUint32(0, ctr >>> 0, false);
      var ks = await sha256(concatU8([encKey, nonce, ctrBuf]));
      var end = Math.min(data.length, off + 32);
      for (var i = off; i < end; i += 1) out[i] = data[i] ^ ks[i - off];
      ctr += 1;
    }
    return out;
  }

  function packAgqlE2ee(origLen, body) {
    var frame = new Uint8Array(AGQL_HDR_LEN + body.length);
    frame[0] = 0x41; frame[1] = 0x47; frame[2] = 0x51; frame[3] = 0x4c;
    frame[4] = 1; frame[5] = CODEC_E2EE_SEALED; frame[6] = 0;
    new DataView(frame.buffer).setUint32(7, origLen >>> 0, true);
    frame.set(body, AGQL_HDR_LEN);
    return frame;
  }

  function unpackAgqlE2ee(wire, akasha) {
    if (akasha && typeof akasha.decodeAgqlFrame === "function") {
      var decFrame = akasha.decodeAgqlFrame(wire);
      if (decFrame.codec !== CODEC_E2EE_SEALED) throw new Error("blind_not_e2ee_frame");
      return decFrame;
    }
    var u8 = toU8(wire);
    if (u8.length < AGQL_HDR_LEN || u8[0] !== 0x41 || u8[1] !== 0x47 || u8[2] !== 0x51 || u8[3] !== 0x4c) {
      throw new Error("blind_bad_agql_magic");
    }
    if (u8[4] !== 1 || u8[5] !== CODEC_E2EE_SEALED) throw new Error("blind_not_e2ee_frame");
    var origLen = new DataView(u8.buffer, u8.byteOffset, u8.byteLength).getUint32(7, true);
    return { codec: u8[5], flags: u8[6], origLen: origLen, payload: u8.subarray(AGQL_HDR_LEN) };
  }

  function validatePublicJwk(jwk) {
    if (!jwk || typeof jwk !== "object") throw new Error("blind_invalid_jwk");
    if (Object.prototype.hasOwnProperty.call(jwk, "d")) throw new Error("blind_private_jwk_rejected");
    if (jwk.kty !== "EC" || jwk.crv !== "P-256" || typeof jwk.x !== "string" || typeof jwk.y !== "string") {
      throw new Error("blind_invalid_jwk_curve");
    }
    return { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y };
  }

  function jwkThumbprint(jwk) {
    var pub = validatePublicJwk(jwk);
    return pub.x + "." + pub.y;
  }

  function u16le(n) {
    var b = new Uint8Array(2);
    new DataView(b.buffer).setUint16(0, n & 0xffff, true);
    return b;
  }

  function validatePointer(pointer) {
    if (typeof pointer !== "string" || !pointer.length || pointer.charCodeAt(0) !== 47 || pointer.length > 256) {
      throw new Error("blind_invalid_json_pointer");
    }
    return enc.encode(pointer);
  }

  async function deriveVaultKeys(secretInput, namespace) {
    var ns = String(namespace || "default");
    var ikm = toU8(secretInput);
    var salt = enc.encode("MAAT-BLIND-VAULT-V1:" + ns);
    var okm = await hkdfSha256(ikm, salt, enc.encode("MAAT-BLIND-KEYS-V1"), 128);
    var aesKey = await getSubtle().importKey("raw", okm.subarray(0, 32), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    return Object.freeze({
      namespace: ns,
      aesKey: aesKey,
      tokKey: okm.subarray(32, 64),
      pathKey: okm.subarray(64, 96),
      docIdKey: okm.subarray(96, 128)
    });
  }

  async function derivePathTokenHex(pathKey, pointer) {
    var pBytes = validatePointer(pointer);
    var msg = concatU8([enc.encode(BJNB_PATH_PREFIX), u16le(pBytes.length), pBytes]);
    return toHex(await hmacSha256(pathKey, msg));
  }

  async function deriveContainmentTokenHex(tokKey, pointer, val, isArrayElem) {
    var pBytes = validatePointer(pointer);
    var tag = TOK_TYPE_STR;
    var valBytes;
    if (val === null || val === undefined) {
      tag = TOK_TYPE_NULL;
      valBytes = new Uint8Array(0);
    } else if (typeof val === "boolean") {
      tag = TOK_TYPE_BOOL;
      valBytes = new Uint8Array([val ? 1 : 0]);
    } else if (typeof val === "number") {
      if (Number.isInteger(val)) {
        tag = TOK_TYPE_INT64;
        valBytes = new Uint8Array(8);
        new DataView(valBytes.buffer).setBigInt64(0, BigInt(val), true);
      } else {
        tag = TOK_TYPE_FLOAT64;
        valBytes = new Uint8Array(8);
        new DataView(valBytes.buffer).setFloat64(0, val === 0 ? 0 : val, true);
      }
    } else {
      tag = TOK_TYPE_STR;
      valBytes = enc.encode(String(val));
    }
    if (isArrayElem) tag |= TOK_FLAG_ARRAY;
    var msg = concatU8([enc.encode(BJNB_TOK_PREFIX), u16le(pBytes.length), pBytes, new Uint8Array([0, tag]), valBytes]);
    return toHex(await hmacSha256(tokKey, msg));
  }

  function tokenizeTerms(text, maxTerms) {
    var raw = String(text || "").toLowerCase().match(/[a-z0-9][a-z0-9_-]{1,31}/g) || [];
    var seen = {};
    var out = [];
    var cap = maxTerms || 28;
    for (var i = 0; i < raw.length && out.length < cap; i += 1) {
      var w = raw[i];
      if (STOPWORDS[w] || seen[w]) continue;
      seen[w] = 1;
      out.push(w);
    }
    return out;
  }

  async function shredBlindTerms(text, tokKey, maxTerms) {
    var terms = tokenizeTerms(text, maxTerms || 28);
    var toks = [];
    for (var i = 0; i < terms.length; i += 1) {
      toks.push(await deriveContainmentTokenHex(tokKey, "/terms", terms[i], true));
    }
    toks.sort();
    return toks;
  }

  async function deriveDocIdTokenHex(docIdKey, table, docId) {
    return toHex(await hmacSha256(docIdKey, enc.encode("MAAT-ZK-DOCID-V1|" + String(table) + "|" + String(docId))));
  }

  async function sealZeroKeyDoc(vaultKeys, table, docId, docObj, extraTerms, akasha) {
    var tbl = String(table || "personal_kb");
    var docIdTok = await deriveDocIdTokenHex(vaultKeys.docIdKey, tbl, docId);
    var versionTsNs = Date.now() * 1000000;
    var aad = enc.encode(ZK_DOC_AAD_PREFIX + tbl + "|" + docIdTok + "|" + String(versionTsNs));
    var plain = enc.encode(JSON.stringify(docObj));
    var wire;
    if (akasha && typeof akasha.sealEnvelope === "function") {
      wire = (await akasha.sealEnvelope(plain, vaultKeys.aesKey, aad)).wire;
    } else {
      var iv = randomBytes(GCM_IV_BYTES);
      var ct = new Uint8Array(await getSubtle().encrypt({ name: "AES-GCM", iv: iv, additionalData: aad }, vaultKeys.aesKey, plain));
      wire = packAgqlE2ee(plain.length, concatU8([iv, ct]));
    }
    var termSrc = [docObj && docObj.title, docObj && docObj.content, Array.isArray(docObj && docObj.tags) ? docObj.tags.join(" ") : "", extraTerms || ""].join(" ");
    var tokSlots = await shredBlindTerms(termSrc, vaultKeys.tokKey, 32);
    return {
      table: tbl,
      doc_id_tok_hex: docIdTok,
      version_ts_ns: versionTsNs,
      tok_slots_hex: tokSlots,
      sealed_blob_b64: toB64(wire)
    };
  }

  async function unsealZeroKeyDoc(vaultKeys, table, rec, akasha) {
    var tbl = String(table || (rec && rec.table) || "personal_kb");
    var aad = enc.encode(ZK_DOC_AAD_PREFIX + tbl + "|" + String(rec.doc_id_tok_hex) + "|" + String(rec.version_ts_ns));
    var wire = fromB64(rec.sealed_blob_b64);
    var plainBytes;
    if (akasha && typeof akasha.unsealEnvelope === "function") {
      try {
        plainBytes = (await akasha.unsealEnvelope(wire, vaultKeys.aesKey, aad)).payload;
      } catch (_err) {
        var fFallback = unpackAgqlE2ee(wire, null);
        var ivF = fFallback.payload.subarray(0, GCM_IV_BYTES);
        var ctF = fFallback.payload.subarray(GCM_IV_BYTES);
        plainBytes = new Uint8Array(await getSubtle().decrypt({ name: "AES-GCM", iv: ivF, additionalData: aad }, vaultKeys.aesKey, ctF));
      }
    } else {
      var fr = unpackAgqlE2ee(wire, null);
      var iv = fr.payload.subarray(0, GCM_IV_BYTES);
      var ct = fr.payload.subarray(GCM_IV_BYTES);
      plainBytes = new Uint8Array(await getSubtle().decrypt({ name: "AES-GCM", iv: iv, additionalData: aad }, vaultKeys.aesKey, ct));
    }
    return JSON.parse(dec.decode(plainBytes));
  }

  function createBlindClient(akasha, opts) {
    var cfg = opts || {};
    var ak = akasha || (root && root.Maat && root.Maat.akasha) || (root && root.Akasha) || null;
    var baseUrl = String(cfg.url || "").replace(/\/+$/, "");
    var pubkeyPath = cfg.pubkeyPath || "/pubkey";
    var queryPath = cfg.queryPath || "/query";
    var credentials = cfg.credentials || "same-origin";
    var cachedPub = null;
    var vaultPromise = null;

    function resolveFetch() {
      if (typeof cfg.fetch === "function") return cfg.fetch;
      if (typeof globalThis.fetch === "function") return globalThis.fetch;
      throw new Error("blind_fetch_unavailable");
    }

    async function resolveHeaders(extra, bodyStr, pathSuffix) {
      var hdrs = { "Content-Type": "application/json", Accept: "application/json" };
      if (cfg.token) hdrs.Authorization = "Bearer " + String(cfg.token);
      var src = typeof cfg.headers === "function" ? await cfg.headers(bodyStr, pathSuffix) : cfg.headers;
      if (src && typeof src === "object") {
        Object.keys(src).forEach(function (k) { hdrs[k] = src[k]; });
      }
      if (extra && typeof extra === "object") {
        Object.keys(extra).forEach(function (k) { hdrs[k] = extra[k]; });
      }
      return hdrs;
    }

    async function resolveVaultKeys() {
      if (cfg.vaultKeys) return cfg.vaultKeys;
      if (!cfg.vaultSecret) return null;
      if (!vaultPromise) vaultPromise = deriveVaultKeys(cfg.vaultSecret, cfg.vaultNamespace || "default");
      return vaultPromise;
    }

    async function fetchPubkey(force) {
      if (cachedPub && !force) return cachedPub;
      var fetchFn = resolveFetch();
      var hdrs = await resolveHeaders(null, "", pubkeyPath);
      var resp = await fetchFn(baseUrl + pubkeyPath, { method: "GET", headers: hdrs, credentials: credentials });
      var data = await resp.json();
      if (!resp.ok || !data || !data.server_ecdh_jwk || !data.key_id) {
        throw new Error((data && data.error) ? String(data.error) : ("blind_pubkey_http_" + resp.status));
      }
      cachedPub = {
        keyId: String(data.key_id),
        serverJwk: validatePublicJwk(data.server_ecdh_jwk),
        protocol: String(data.protocol || PROTOCOL)
      };
      return cachedPub;
    }

    async function sealRequest(queryObj, pubInfo) {
      var subtle = getSubtle();
      var srvKey = await subtle.importKey("jwk", pubInfo.serverJwk, { name: "ECDH", namedCurve: "P-256" }, false, []);
      var eph = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
      var rawPub = await subtle.exportKey("jwk", eph.publicKey);
      var clientPubJwk = validatePublicJwk(rawPub);
      var clientThumb = jwkThumbprint(clientPubJwk);
      var sharedX = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: srvKey }, eph.privateKey, 256));
      var nonceReq = randomBytes(NONCE_BYTES);
      var okm = await hkdfSha256(sharedX, nonceReq, enc.encode(REQ_HKDF_PREFIX + pubInfo.keyId), 64);
      var pt = enc.encode(JSON.stringify(queryObj));
      var ct = await sha256CtrXor(okm.subarray(0, 32), nonceReq, pt);
      var aadReq = enc.encode(PROTOCOL + "|REQ|" + pubInfo.keyId + "|" + clientThumb);
      var tag = await hmacSha256(okm.subarray(32, 64), concatU8([nonceReq, aadReq, ct]));
      var frame = packAgqlE2ee(pt.length, concatU8([nonceReq, ct, tag]));
      return {
        wireBody: {
          protocol: PROTOCOL,
          alg: ALG,
          key_id: pubInfo.keyId,
          client_pub_jwk: clientPubJwk,
          nonce_req_b64: toB64(nonceReq),
          envelope_b64: toB64(frame)
        },
        state: { keyId: pubInfo.keyId, sharedX: sharedX, nonceReq: nonceReq, clientThumb: clientThumb }
      };
    }

    async function unsealResponse(wireResp, st) {
      if (!wireResp || wireResp.protocol !== PROTOCOL || wireResp.key_id !== st.keyId) {
        throw new Error("blind_response_protocol_mismatch");
      }
      var nonceRes = fromB64(wireResp.nonce_res_b64);
      var frameBytes = fromB64(wireResp.response_envelope_b64);
      if (nonceRes.length !== NONCE_BYTES) throw new Error("blind_bad_response_nonce");
      var expReceipt = toHex(await sha256(concatU8([enc.encode(RECEIPT_PREFIX + st.keyId), st.nonceReq, nonceRes, frameBytes])));
      if (!ctEqual(enc.encode(expReceipt), enc.encode(String(wireResp.receipt_sha256 || "")))) {
        throw new Error("blind_receipt_mismatch");
      }
      var fr = unpackAgqlE2ee(frameBytes, ak);
      if (fr.payload.length < NONCE_BYTES + TAG_BYTES) throw new Error("blind_truncated_response");
      var frameNonce = fr.payload.subarray(0, NONCE_BYTES);
      if (!ctEqual(frameNonce, nonceRes)) throw new Error("blind_nonce_mismatch");
      var ct = fr.payload.subarray(NONCE_BYTES, fr.payload.length - TAG_BYTES);
      var tag = fr.payload.subarray(fr.payload.length - TAG_BYTES);
      var okm = await hkdfSha256(st.sharedX, concatU8([st.nonceReq, nonceRes]), enc.encode(RES_HKDF_PREFIX + st.keyId), 64);
      var aadRes = enc.encode(PROTOCOL + "|RES|" + st.keyId + "|" + st.clientThumb);
      var expTag = await hmacSha256(okm.subarray(32, 64), concatU8([nonceRes, aadRes, ct]));
      if (!ctEqual(expTag, tag)) throw new Error("mac_verification_failed");
      var plain = await sha256CtrXor(okm.subarray(0, 32), nonceRes, ct);
      if (plain.length !== fr.origLen) throw new Error("blind_plain_len_mismatch");
      var out = JSON.parse(dec.decode(plain));
      if (out && typeof out === "object") {
        out._blind = { protocol: PROTOCOL, alg: ALG, key_id: st.keyId, receipt_sha256: expReceipt };
      }
      return out;
    }

    async function query(queryObj, extraHeaders) {
      var fetchFn = resolveFetch();
      for (var attempt = 0; attempt < 2; attempt += 1) {
        var pubInfo = await fetchPubkey(attempt > 0);
        var sealed = await sealRequest(queryObj, pubInfo);
        var bodyStr = JSON.stringify(sealed.wireBody);
        var hdrs = await resolveHeaders(extraHeaders, bodyStr, queryPath);
        var resp = await fetchFn(baseUrl + queryPath, {
          method: "POST",
          headers: hdrs,
          credentials: credentials,
          body: bodyStr
        });
        var data = await resp.json();
        if (resp.status === 409 && attempt === 0 && data && data.error === "key_id_rotated") {
          cachedPub = null;
          continue;
        }
        if (!resp.ok) {
          throw new Error((data && data.error) ? String(data.error) : ("blind_query_http_" + resp.status));
        }
        return unsealResponse(data, sealed.state);
      }
      throw new Error("blind_query_retry_exhausted");
    }

    async function upsertZeroKeyDoc(table, docId, docObj, extraTerms) {
      var vk = await resolveVaultKeys();
      if (!vk) throw new Error("blind_vault_secret_required");
      var sealedDoc = await sealZeroKeyDoc(vk, table, docId, docObj, extraTerms, ak);
      return query(Object.assign({ op: "BLIND_JSONB_UPSERT" }, sealedDoc));
    }

    async function containsZeroKeyDocs(table, queryTextOrTerms) {
      var vk = await resolveVaultKeys();
      if (!vk) throw new Error("blind_vault_secret_required");
      var text = Array.isArray(queryTextOrTerms) ? queryTextOrTerms.join(" ") : String(queryTextOrTerms || "");
      var toks = await shredBlindTerms(text, vk.tokKey, 16);
      if (!toks.length) return { ok: true, docs: [], matched_count: 0 };
      var res = await query({ op: "BLIND_JSONB_CONTAINS", table: String(table || "personal_kb"), contains_tokens_hex: toks });
      var outDocs = [];
      var rawDocs = Array.isArray(res && res.docs) ? res.docs : [];
      for (var i = 0; i < rawDocs.length; i += 1) {
        var decObj = await unsealZeroKeyDoc(vk, table, rawDocs[i], ak);
        outDocs.push(Object.assign({ doc_id_tok_hex: rawDocs[i].doc_id_tok_hex, version_ts_ns: rawDocs[i].version_ts_ns, zero_key: true }, decObj));
      }
      return { ok: true, docs: outDocs, matched_count: outDocs.length, _blind: res._blind };
    }

    async function listZeroKeyDocs(table) {
      var vk = await resolveVaultKeys();
      if (!vk) throw new Error("blind_vault_secret_required");
      var res = await query({ op: "BLIND_JSONB_LIST", table: String(table || "personal_kb") });
      var outDocs = [];
      var rawDocs = Array.isArray(res && res.docs) ? res.docs : [];
      for (var i = 0; i < rawDocs.length; i += 1) {
        try {
          var decObj = await unsealZeroKeyDoc(vk, table, rawDocs[i], ak);
          outDocs.push(Object.assign({ doc_id_tok_hex: rawDocs[i].doc_id_tok_hex, version_ts_ns: rawDocs[i].version_ts_ns, zero_key: true }, decObj));
        } catch (_locked) {
          outDocs.push({ doc_id_tok_hex: rawDocs[i].doc_id_tok_hex, version_ts_ns: rawDocs[i].version_ts_ns, zero_key: true, locked: true, title: "Encrypted Document (Key Locked)" });
        }
      }
      return { ok: true, docs: outDocs, _blind: res._blind };
    }

    async function deleteZeroKeyDoc(table, docIdTokHex) {
      return query({ op: "BLIND_JSONB_DELETE", table: String(table || "personal_kb"), doc_id_tok_hex: String(docIdTokHex) });
    }

    async function askEncrypted(prompt, askOpts) {
      var ao = askOpts || {};
      var vk = await resolveVaultKeys();
      var blindToks = vk ? await shredBlindTerms(prompt, vk.tokKey, 16) : [];
      var res = await query({
        op: ao.op || "BLIND_AGENT_ASK",
        table: ao.table || "personal_kb",
        prompt: String(prompt || ""),
        mode: ao.mode || "auto",
        thread_id: ao.thread_id || "",
        blind_tokens_hex: blindToks,
        extra: ao.extra || null
      }, ao.headers);
      if (vk && Array.isArray(res && res.blind_kb_blobs) && res.blind_kb_blobs.length) {
        var decrypted = [];
        for (var i = 0; i < res.blind_kb_blobs.length; i += 1) {
          try {
            var decDoc = await unsealZeroKeyDoc(vk, ao.table || "personal_kb", res.blind_kb_blobs[i], ak);
            decrypted.push(decDoc);
          } catch (_e) {}
        }
        res.decrypted_blind_kb = decrypted;
      }
      return res;
    }

    return Object.freeze({
      PROTOCOL: PROTOCOL,
      ALG: ALG,
      fetchPubkey: fetchPubkey,
      sealRequest: sealRequest,
      unsealResponse: unsealResponse,
      query: query,
      blindSql: function (op, table, params, extraHeaders) {
        return query(Object.assign({ op: String(op), table: String(table || "") }, params || {}), extraHeaders);
      },
      upsertZeroKeyDoc: upsertZeroKeyDoc,
      containsZeroKeyDocs: containsZeroKeyDocs,
      listZeroKeyDocs: listZeroKeyDocs,
      deleteZeroKeyDoc: deleteZeroKeyDoc,
      askEncrypted: askEncrypted
    });
  }

  var api = Object.freeze({
    PROTOCOL: PROTOCOL,
    ALG: ALG,
    createBlindClient: createBlindClient,
    deriveVaultKeys: deriveVaultKeys,
    deriveContainmentTokenHex: deriveContainmentTokenHex,
    derivePathTokenHex: derivePathTokenHex,
    shredBlindTerms: shredBlindTerms,
    sealZeroKeyDoc: sealZeroKeyDoc,
    unsealZeroKeyDoc: unsealZeroKeyDoc,
    jwkThumbprint: jwkThumbprint,
    hkdfSha256: hkdfSha256,
    sha256CtrXor: sha256CtrXor,
    packAgqlE2ee: packAgqlE2ee,
    unpackAgqlE2ee: unpackAgqlE2ee
  });

  if (root && root.Maat) {
    if (root.Maat.akasha && !Object.isFrozen(root.Maat.akasha)) root.Maat.akasha.blind = api;
    root.Maat.blind = api;
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else if (root) {
    root.MaatAkashaBlind = api;
  }
})(typeof window !== "undefined" ? window : globalThis);

  return module.exports;
})();
if (!_maatRoot.Maat.blind) _maatRoot.Maat.blind = _blind;
if (!_maatRoot.MaatAkashaBlind) _maatRoot.MaatAkashaBlind = _blind;

const _core = (() => {
  const module = { exports: {} };
  const exports = module.exports;
  const window = _maatRoot;
// Maat Akasha Data, Crypto, Payment (HTTP 402), Contract & App Client Adapter
// Pure 7-bit ASCII, zero external dependencies, zero unsafe DOM sinks.
(function (root) {
  "use strict";

  var textEnc = new TextEncoder();
  var IDENT_RE = /^[A-Za-z0-9_.:-]{1,128}$/;

  function getCrypto() {
    if (!globalThis.crypto || !globalThis.crypto.subtle) throw new Error("webcrypto_unavailable");
    return globalThis.crypto;
  }

  function toU8(input) {
    if (input instanceof Uint8Array) return input;
    if (input instanceof ArrayBuffer) return new Uint8Array(input);
    if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    if (typeof input === "string") return textEnc.encode(input);
    throw new TypeError("expected_bytes_or_string");
  }

  function toBase64Url(bytes) {
    var arr = toU8(bytes);
    var b64;
    if (typeof Buffer !== "undefined") {
      b64 = Buffer.from(arr).toString("base64");
    } else {
      var bin = "";
      for (var i = 0; i < arr.length; i += 0x8000) {
        bin += String.fromCharCode.apply(null, Array.from(arr.subarray(i, i + 0x8000)));
      }
      b64 = btoa(bin);
    }
    return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function fromBase64Url(str) {
    if (typeof str !== "string") throw new TypeError("expected_base64url_string");
    var norm = str.replace(/-/g, "+").replace(/_/g, "/");
    var pad = "=".repeat((4 - (norm.length % 4)) % 4);
    if (typeof Buffer !== "undefined") return new Uint8Array(Buffer.from(norm + pad, "base64"));
    var bin = atob(norm + pad);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  }

  function toHex(bytes) {
    var arr = toU8(bytes);
    var out = "";
    for (var i = 0; i < arr.length; i += 1) out += arr[i].toString(16).padStart(2, "0");
    return out;
  }

  function fromHex(hex) {
    if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
      throw new TypeError("invalid_hex_string");
    }
    var out = new Uint8Array(hex.length / 2);
    for (var i = 0; i < out.length; i += 1) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return out;
  }

  function normCurve(curve, fallback) {
    var c = curve || fallback || "P-384";
    if (c !== "P-256" && c !== "P-384") throw new Error("unsupported_ec_curve:" + String(c));
    return c;
  }

  function ecdsaHash(key) {
    return key && key.algorithm && key.algorithm.namedCurve === "P-256" ? "SHA-256" : "SHA-384";
  }

  function pad2(bytes, minBlock) {
    var raw = toU8(bytes);
    var total = 4 + raw.length;
    var bucket = Math.max(16, minBlock || 256);
    while (bucket < total) bucket *= 2;
    var out = new Uint8Array(bucket);
    new DataView(out.buffer).setUint32(0, raw.length, false);
    out.set(raw, 4);
    return out;
  }

  function unpad2(paddedBytes) {
    var arr = toU8(paddedBytes);
    if (arr.length < 4) throw new Error("invalid_pad2_buffer");
    var len = new DataView(arr.buffer, arr.byteOffset, arr.byteLength).getUint32(0, false);
    if (4 + len > arr.length) throw new Error("corrupted_pad2_length");
    return arr.slice(4, 4 + len);
  }

  function generateAesKey() {
    var k = new Uint8Array(32);
    getCrypto().getRandomValues(k);
    return k;
  }

  async function encryptAesGcm(plaintext, keyBytes, options) {
    var cfg = options || {};
    var pad = cfg.pad !== false;
    var rawKey = typeof keyBytes === "string" ? fromBase64Url(keyBytes) : toU8(keyBytes);
    if (rawKey.length !== 32) throw new Error("aes256_key_must_be_32_bytes");
    var iv = new Uint8Array(12);
    getCrypto().getRandomValues(iv);
    var payload = pad ? pad2(plaintext, cfg.minBlock || 256) : toU8(plaintext);
    var ck = await getCrypto().subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, ["encrypt"]);
    var params = cfg.aad !== undefined && cfg.aad !== null
      ? { name: "AES-GCM", iv: iv, additionalData: toU8(cfg.aad) }
      : { name: "AES-GCM", iv: iv };
    var ct = new Uint8Array(await getCrypto().subtle.encrypt(params, ck, payload));
    return { alg: "AES-256-GCM", pad: pad ? "PAD2" : "NONE", iv: toBase64Url(iv), ciphertext: toBase64Url(ct) };
  }

  async function decryptAesGcm(envelope, keyBytes, options) {
    var cfg = options || {};
    var rawKey = typeof keyBytes === "string" ? fromBase64Url(keyBytes) : toU8(keyBytes);
    if (rawKey.length !== 32) throw new Error("aes256_key_must_be_32_bytes");
    var iv = fromBase64Url(envelope.iv);
    var ct = fromBase64Url(envelope.ciphertext);
    var ck = await getCrypto().subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, ["decrypt"]);
    var params = cfg.aad !== undefined && cfg.aad !== null
      ? { name: "AES-GCM", iv: iv, additionalData: toU8(cfg.aad) }
      : { name: "AES-GCM", iv: iv };
    var plain = new Uint8Array(await getCrypto().subtle.decrypt(params, ck, ct));
    return envelope.pad === "PAD2" ? unpad2(plain) : plain;
  }

  async function generateSigningKeyPair(options) {
    var crv = normCurve(options && options.curve, "P-384");
    var kp = await getCrypto().subtle.generateKey({ name: "ECDSA", namedCurve: crv }, true, ["sign", "verify"]);
    return {
      publicKey: kp.publicKey,
      privateKey: kp.privateKey,
      publicJwk: await getCrypto().subtle.exportKey("jwk", kp.publicKey),
      privateJwk: await getCrypto().subtle.exportKey("jwk", kp.privateKey)
    };
  }

  function importSigningPublicKey(jwk) {
    return getCrypto().subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: normCurve(jwk && jwk.crv, "P-384") }, true, ["verify"]);
  }

  function importSigningPrivateKey(jwk) {
    return getCrypto().subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: normCurve(jwk && jwk.crv, "P-384") }, true, ["sign"]);
  }

  async function signBytes(privateKey, data) {
    var key = privateKey instanceof CryptoKey ? privateKey : await importSigningPrivateKey(privateKey);
    var sig = await getCrypto().subtle.sign({ name: "ECDSA", hash: ecdsaHash(key) }, key, toU8(data));
    return toBase64Url(new Uint8Array(sig));
  }

  async function verifyBytes(publicKey, data, signatureBase64Url) {
    var key = publicKey instanceof CryptoKey ? publicKey : await importSigningPublicKey(publicKey);
    return getCrypto().subtle.verify({ name: "ECDSA", hash: ecdsaHash(key) }, key, fromBase64Url(signatureBase64Url), toU8(data));
  }

  async function generateEcdhKeyPair(options) {
    var crv = normCurve(options && options.curve, "P-384");
    var kp = await getCrypto().subtle.generateKey({ name: "ECDH", namedCurve: crv }, true, ["deriveBits", "deriveKey"]);
    return {
      publicKey: kp.publicKey,
      privateKey: kp.privateKey,
      publicJwk: await getCrypto().subtle.exportKey("jwk", kp.publicKey),
      privateJwk: await getCrypto().subtle.exportKey("jwk", kp.privateKey)
    };
  }

  function importEcdhPublicKey(jwk) {
    return getCrypto().subtle.importKey("jwk", jwk, { name: "ECDH", namedCurve: normCurve(jwk && jwk.crv, "P-384") }, true, []);
  }

  function importEcdhPrivateKey(jwk) {
    return getCrypto().subtle.importKey("jwk", jwk, { name: "ECDH", namedCurve: normCurve(jwk && jwk.crv, "P-384") }, true, ["deriveBits", "deriveKey"]);
  }

  async function deriveSharedKey(privateKey, peerPublicKey, info) {
    var priv = privateKey instanceof CryptoKey ? privateKey : await importEcdhPrivateKey(privateKey);
    var pub = peerPublicKey instanceof CryptoKey ? peerPublicKey : await importEcdhPublicKey(peerPublicKey);
    var curve = normCurve(priv.algorithm && priv.algorithm.namedCurve, "P-384");
    var bits = await getCrypto().subtle.deriveBits({ name: "ECDH", public: pub }, priv, curve === "P-256" ? 256 : 384);
    var hkdfKey = await getCrypto().subtle.importKey("raw", bits, "HKDF", false, ["deriveBits"]);
    var out = await getCrypto().subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: toU8(info || "akasha-e2ee-v1") },
      hkdfKey,
      256
    );
    return new Uint8Array(out);
  }

  async function sha256Hex(data) {
    return toHex(new Uint8Array(await getCrypto().subtle.digest("SHA-256", toU8(data))));
  }

  function PaymentRequiredError(message, challenge) {
    var err = new Error(message);
    err.name = "PaymentRequiredError";
    err.status = 402;
    err.challenge = challenge;
    return err;
  }

  function parsePaymentChallenge(response, body) {
    var hdrs = response && response.headers;
    var wwwAuth = (hdrs && hdrs.get && hdrs.get("www-authenticate")) || "";
    var payReq = (hdrs && hdrs.get && (hdrs.get("payment-required") || hdrs.get("x-payment-required"))) || "";
    var stacksReq = (hdrs && hdrs.get && hdrs.get("x-stacks-payment-required")) || "";
    var obj = body && typeof body === "object" ? body : {};
    var ext = obj.extensions && typeof obj.extensions === "object" ? obj.extensions : {};
    var protocols = [];
    if (payReq || obj.x402Version || /x402/i.test(wwwAuth)) protocols.push("x402");
    if (/L402/i.test(wwwAuth) || obj.macaroon || obj.invoice || Boolean(ext.lightning_l402 && ext.lightning_l402.enabled)) protocols.push("L402");
    if (stacksReq || /sBTC/i.test(wwwAuth) || obj.sbtcAddress || obj.sbtc || Boolean(ext.stacks_sbtc)) protocols.push("sBTC");
    return { status: 402, protocols: protocols, wwwAuthenticate: wwwAuth, paymentRequired: payReq, xPaymentRequired: payReq, stacksPaymentRequired: stacksReq, body: body };
  }

  // Declarative typed client contract helper (tokens, actions, writers, encryption)
  function defineContract(spec) {
    var cfg = spec || {};
    var tokens = cfg.tokens && typeof cfg.tokens === "object" ? cfg.tokens : {};
    var messages = Array.isArray(cfg.messages) ? cfg.messages.slice() : null;
    var e2eeRequired = cfg.e2eeRequired !== false;
    var writers = cfg.writers && typeof cfg.writers === "object" ? cfg.writers : {};

    function validateToken(role, value) {
      var rule = tokens[role];
      if (!rule) throw new Error("unknown_token_role:" + String(role));
      var s = String(value || "");
      if (rule.prefix && s.indexOf(rule.prefix) !== 0) return false;
      if (typeof rule.minLength === "number" && s.length < rule.minLength) return false;
      if (typeof rule.maxLength === "number" && s.length > rule.maxLength) return false;
      if (rule.pattern && !(new RegExp(rule.pattern)).test(s)) return false;
      return true;
    }

    return Object.freeze({
      tokens: Object.freeze(Object.assign({}, tokens)),
      writers: Object.freeze(Object.assign({}, writers)),
      e2eeRequired: e2eeRequired,
      hasMessage: function (name) {
        return !messages || messages.indexOf(String(name)) !== -1;
      },
      validateToken: validateToken,
      assertWriter: function (slotId, ownerName) {
        var expected = writers[slotId];
        if (expected && expected !== ownerName) {
          throw new Error("slot_writer_conflict:" + String(slotId) + ":" + String(ownerName));
        }
        return true;
      }
    });
  }

  function createDataClient(akasha, options) {
    var cfg = options || {};
    var ak = akasha || (root && root.Maat && root.Maat.akasha) || (root && root.Akasha) || null;
    var baseUrl = String(cfg.baseUrl || cfg.url || "").replace(/\/+$/, "");
    var token = cfg.token !== undefined && cfg.token !== null ? String(cfg.token) : "";
    var fetchImpl = typeof cfg.fetch === "function" ? cfg.fetch : (typeof cfg.fetchImpl === "function" ? cfg.fetchImpl : globalThis.fetch);
    var onPaymentRequired = typeof cfg.onPaymentRequired === "function" ? cfg.onPaymentRequired : null;
    if (typeof fetchImpl !== "function") throw new Error("fetch_unavailable");

    async function handleResponse(resp) {
      var ct = (resp.headers && resp.headers.get && resp.headers.get("content-type")) || "";
      var body = ct.indexOf("application/json") !== -1 ? await resp.json().catch(function () { return null; }) : await resp.text();
      if (!resp.ok) {
        var msg = typeof body === "string" ? body : (body && (body.error || body.message)) || ("http_" + resp.status);
        var err = new Error("request_failed_" + resp.status + ":" + String(msg));
        err.status = resp.status;
        err.body = body;
        throw err;
      }
      return body;
    }

    async function request(path, reqOpts) {
      var o = reqOpts || {};
      var method = o.method || "GET";
      var p = String(path || "");
      var url = baseUrl + (p.charAt(0) === "/" ? p : ("/" + p));
      var headers = Object.assign({ Accept: "application/json" }, o.headers || {});
      if (token && !headers.Authorization) headers.Authorization = "Bearer " + token;
      var wireBody = o.body;
      if (wireBody !== undefined && typeof wireBody === "object" && !(wireBody instanceof Uint8Array) && !(wireBody instanceof ArrayBuffer)) {
        headers["Content-Type"] = headers["Content-Type"] || "application/json";
        wireBody = JSON.stringify(wireBody);
      }
      var resp = await fetchImpl(url, { method: method, headers: headers, body: wireBody });
      if (resp.status === 402) {
        var body402 = await resp.json().catch(function () { return {}; });
        var challenge = parsePaymentChallenge(resp, body402);
        if (onPaymentRequired) {
          var payHeaders = await onPaymentRequired(challenge, { url: url, method: method, headers: headers, body: wireBody });
          if (payHeaders && typeof payHeaders === "object") {
            var retryResp = await fetchImpl(url, { method: method, headers: Object.assign({}, headers, payHeaders), body: wireBody });
            return handleResponse(retryResp);
          }
        }
        throw PaymentRequiredError("http_402_payment_required", challenge);
      }
      return handleResponse(resp);
    }

    function checkIdent(raw, name) {
      var v = String(raw || "").trim();
      if (!IDENT_RE.test(v)) throw new Error("invalid_" + name);
      return encodeURIComponent(v);
    }

    var blindSdk = (root && root.Maat && root.Maat.blind) || (root && root.MaatAkashaBlind) || null;
    var blindInst = blindSdk && typeof blindSdk.createBlindClient === "function"
      ? blindSdk.createBlindClient(ak, {
          url: baseUrl + (cfg.blindPrefix || "/ai/api/blind"),
          token: token,
          headers: cfg.headers,
          fetch: fetchImpl,
          vaultSecret: cfg.vaultSecret,
          vaultNamespace: cfg.vaultNamespace
        })
      : null;

    var client = {
      baseUrl: baseUrl,
      request: request,
      blind: blindInst,
      health: function () { return request("/health", { method: "GET" }); },
      pricing: function () { return request("/api/v1/pricing", { method: "GET" }); },
      queryJson: function (sql) { return request("/api/v1/query?format=json", { method: "POST", headers: { "Content-Type": "text/plain; charset=utf-8" }, body: String(sql) }); },
      queryBlind: function (payload) { return request("/api/v1/blind/query", { method: "POST", body: payload }); },
      queryBlindJsonb: function (payload) { return request("/api/v1/blind/jsonb/query", { method: "POST", body: payload }); },
      ingestBlindJsonb: function (payload) { return request("/api/v1/blind/jsonb/ingest", { method: "POST", body: payload }); },
      createBlindOpaqueTable: function (payload) { return request("/api/v1/blind/opaque/table", { method: "POST", body: payload }); },
      getBlindOpaqueTable: function (handle) { return request("/api/v1/blind/opaque/table?handle=" + encodeURIComponent(String(handle || "").trim()), { method: "GET" }); },
      ingestBlindOpaque: function (payload) { return request("/api/v1/blind/opaque/ingest", { method: "POST", body: payload }); },
      queryBlindOpaque: function (payload) { return request("/api/v1/blind/opaque/query", { method: "POST", body: payload }); },
      queryJsonb: function (collection, filter, opts) { return request("/v1/jsonb/query", { method: "POST", body: Object.assign({ collection: collection, filter: filter || {} }, opts || {}) }); },
      ingestJsonb: function (collection, documents, opts) { return request("/v1/jsonb/ingest", { method: "POST", body: Object.assign({ collection: collection, documents: documents }, opts || {}) }); },
      sklearnMnb: function (payload) { return request("/v1/ml/sklearn-mnb", { method: "POST", body: payload }); },
      putAsset: async function (collection, id, data, opts) {
        var o = opts || {};
        var hdrs = { "Content-Type": "application/octet-stream" };
        if (o.contentType) hdrs["X-Asset-Content-Type"] = o.contentType;
        if (o.kind) hdrs["X-Asset-Kind"] = o.kind;
        if (o.enc) hdrs["X-Asset-Enc"] = o.enc;
        return request("/api/v1/assets/" + checkIdent(collection, "collection") + "/" + checkIdent(id, "id"), { method: "PUT", headers: hdrs, body: toU8(data) });
      },
      getAsset: async function (collection, id, opts) {
        var o = opts || {};
        var url = baseUrl + "/api/v1/assets/" + checkIdent(collection, "collection") + "/" + checkIdent(id, "id") + (o.metaOnly ? "?meta=1" : "");
        var hdrs = {};
        if (token) hdrs.Authorization = "Bearer " + token;
        var resp = await fetchImpl(url, { method: "GET", headers: hdrs });
        if (!resp.ok) throw new Error("get_asset_failed_" + resp.status);
        return o.metaOnly ? resp.json() : new Uint8Array(await resp.arrayBuffer());
      },
      evolveCollection: function (collection, opts) {
        var o = opts || {};
        return request("/api/v1/assets/evolve", { method: "POST", body: { collection: collection, min_bytes: o.minBytes || 2048, top_n: o.topN || 256 } });
      }
    };

    return Object.freeze(client);
  }

  function createSignClient(dataClient) {
    return Object.freeze({
      createEnvelope: async function (p) {
        var raw = toU8(p.fileBytes);
        var keyBytes = generateAesKey();
        var keyB64 = toBase64Url(keyBytes);
        var digestHex = await sha256Hex(raw);
        var encrypted = await encryptAesGcm(raw, keyBytes, { pad: true });
        var title = p.title || "Untitled Envelope";
        var signature = p.signingPrivateKey ? await signBytes(p.signingPrivateKey, title + ":" + digestHex) : null;
        var response = await dataClient.request("/v1/sign/envelopes", {
          method: "POST",
          body: { title: title, file_name: p.fileName || "document.bin", mime_type: p.mimeType || "application/octet-stream", digest_sha256: digestHex, signers: p.signers || [], signature: signature, encrypted_blob: encrypted }
        });
        var envId = (response && (response.envelope_id || response.id)) || "";
        var origin = String(p.appOrigin || "").replace(/\/+$/, "");
        var inviteLink = (origin ? (origin + "/") : "") + "#env=" + encodeURIComponent(envId) + "&k=" + keyB64;
        return { envelopeId: envId, keyBase64Url: keyB64, digestHex: digestHex, inviteLink: inviteLink, response: response };
      },
      countersignEnvelope: async function (p) {
        var sig = await signBytes(p.signingPrivateKey, String(p.envelopeId) + ":" + String(p.digestHex));
        return dataClient.request("/v1/sign/envelopes/" + encodeURIComponent(p.envelopeId) + "/countersign", { method: "POST", body: { signer_id: p.signerId, digest_sha256: p.digestHex, signature: sig } });
      },
      shredEnvelope: function (id, reason) {
        return dataClient.request("/v1/sign/envelopes/" + encodeURIComponent(id), { method: "DELETE", body: { reason: reason || "user_requested" } });
      },
      storeVaultItem: async function (p) {
        var key = p.keyBytes ? toU8(p.keyBytes) : generateAesKey();
        var encrypted = await encryptAesGcm(p.itemBytes, key, { pad: true });
        var response = await dataClient.request("/v1/vault/items", { method: "POST", body: { label: p.label || "vault-item", metadata: p.metadata || {}, encrypted_blob: encrypted } });
        return { keyBase64Url: toBase64Url(key), response: response };
      }
    });
  }

  function createFeedClient(dataClient) {
    return Object.freeze({
      registerProfile: function (p) {
        return dataClient.request("/v1/feed/profiles", { method: "POST", body: { handle: p.handle, display_name: p.displayName, signing_public_jwk: p.signingPublicJwk, ecdh_public_jwk: p.ecdhPublicJwk, bio: p.bio || "" } });
      },
      createSignedPost: async function (p) {
        var ts = new Date().toISOString();
        var sig = await signBytes(p.signingPrivateKey, String(p.authorId) + ":" + ts + ":" + String(p.body));
        return dataClient.request("/v1/feed/posts", { method: "POST", body: { author_id: p.authorId, body: p.body, media_refs: p.mediaRefs || [], created_at: ts, signature: sig } });
      },
      sendEncryptedDm: async function (p) {
        var shared = await deriveSharedKey(p.senderEcdhPrivateKey, p.recipientEcdhPublicKey, "akasha-dm:" + p.senderId + ":" + p.recipientId);
        var enc = await encryptAesGcm(p.plaintext, shared, { pad: true });
        return dataClient.request("/v1/feed/dms", { method: "POST", body: { sender_id: p.senderId, recipient_id: p.recipientId, encrypted_blob: enc } });
      }
    });
  }

  function createMailClient(dataClient) {
    return Object.freeze({
      getHealth: function () { return dataClient.request("/health", { method: "GET" }); },
      getZkSalt: function (address) { return dataClient.request("/api/v1/auth/zk-salt?address=" + encodeURIComponent(String(address || "").trim().toLowerCase()), { method: "GET" }); },
      zkRegister: function (p) { return dataClient.request("/api/v1/auth/zk-register", { method: "POST", body: p }); },
      zkLogin: function (address, authVerifierB64) { return dataClient.request("/api/v1/auth/zk-login", { method: "POST", body: { address: address, auth_verifier_b64: authVerifierB64 } }); },
      sessionSync: function (signedHeaders) { return dataClient.request("/api/v1/auth/session-sync", { method: "POST", headers: signedHeaders || {}, body: {} }); },
      logout: function () { return dataClient.request("/api/v1/auth/logout", { method: "POST", body: {} }); },
      getInbox: function (address, signedHeaders) { return dataClient.request("/api/v1/mailboxes/" + encodeURIComponent(String(address || "").trim().toLowerCase()) + "/inbox", { method: "GET", headers: signedHeaders || {} }); },
      getBlindPubkey: function () { return dataClient.request("/api/v1/blind/pubkey", { method: "GET" }); },
      sendMail: function (p) {
        return dataClient.request("/api/v1/mail/send", { method: "POST", body: { from: p.from, to: p.to, subject: p.subject, text: p.text, html: p.html } });
      },
      requestMagicLink: function (email) { return dataClient.request("/api/v1/auth/magic-link", { method: "POST", body: { email: email } }); },
      verifyMagicLink: function (tokenVal) { return dataClient.request("/api/v1/auth/verify", { method: "POST", body: { token: tokenVal } }); },
      getDnsRecords: function () { return dataClient.request("/api/v1/dns-records", { method: "GET" }); }
    });
  }

  var Crypto = Object.freeze({
    pad2: pad2, unpad2: unpad2, generateAesKey: generateAesKey, encryptAesGcm: encryptAesGcm, decryptAesGcm: decryptAesGcm,
    generateSigningKeyPair: generateSigningKeyPair, importSigningPublicKey: importSigningPublicKey, importSigningPrivateKey: importSigningPrivateKey,
    signBytes: signBytes, verifyBytes: verifyBytes, generateEcdhKeyPair: generateEcdhKeyPair, importEcdhPublicKey: importEcdhPublicKey,
    importEcdhPrivateKey: importEcdhPrivateKey, deriveSharedKey: deriveSharedKey, sha256Hex: sha256Hex,
    toBase64Url: toBase64Url, fromBase64Url: fromBase64Url, toHex: toHex, fromHex: fromHex
  });

  var api = Object.freeze({
    Crypto: Crypto,
    PaymentRequiredError: PaymentRequiredError,
    parsePaymentChallenge: parsePaymentChallenge,
    defineContract: defineContract,
    createDataClient: createDataClient,
    createSignClient: createSignClient,
    createFeedClient: createFeedClient,
    createMailClient: createMailClient
  });

  if (root && root.Maat) root.Maat.core = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else if (root) root.MaatAkashaCore = api;
})(typeof window !== "undefined" ? window : globalThis);

  return module.exports;
})();
if (!_maatRoot.Maat.core) _maatRoot.Maat.core = _core;
if (!_maatRoot.MaatAkashaCore) _maatRoot.MaatAkashaCore = _core;

const _react = (() => {
  const module = { exports: {} };
  const exports = module.exports;
  const window = _maatRoot;
// Maat Akasha React 18/19 Zero-Dep Hook Factory
// Uses React.useSyncExternalStore with SSR getServerSnapshot and strict cleanup.
// Pure 7-bit ASCII, zero external dependencies, zero unsafe DOM sinks.
(function (root) {
  "use strict";

  function noop() {}

  function createAkashaHooks(React, akasha) {
    if (!React || typeof React.useSyncExternalStore !== "function") {
      throw new Error("akasha_react_requires_useSyncExternalStore");
    }
    var ak = akasha || (root && root.Maat && root.Maat.akasha) || (root && root.Akasha);
    if (!ak || typeof ak.getSignal !== "function" || typeof ak.bindSignal !== "function" ||
        typeof ak.subscribe !== "function" || typeof ak.program !== "function") {
      throw new Error("akasha_runtime_missing");
    }

    var hasUseRef = typeof React.useRef === "function";
    var hasUseCallback = typeof React.useCallback === "function";
    var hasUseEffect = typeof React.useEffect === "function";

    var fallbackTopics = new Map();
    var fallbackProgramObj = typeof WeakMap === "function" ? new WeakMap() : null;
    var fallbackProgramByKey = new Map();

    function useCallbackCompat(fn, deps) {
      return hasUseCallback ? React.useCallback(fn, deps) : fn;
    }

    function useAkashaSignal(key, initialValue) {
      var sigKey = String(key);

      var subscribe = useCallbackCompat(function (onStoreChange) {
        var active = false;
        var sink = { textContent: "" };
        var unsub = ak.bindSignal(sink, sigKey, function () {
          if (active) onStoreChange();
          return "";
        });
        active = true;
        return unsub;
      }, [sigKey]);

      function getSnapshot() {
        var v = ak.getSignal(sigKey);
        return v === undefined ? initialValue : v;
      }

      function getServerSnapshot() {
        var v = ak.getSignal(sigKey);
        return v === undefined ? initialValue : v;
      }

      return React.useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
    }

    function getTopicSlot(pattern, initialValue) {
      if (hasUseRef) {
        var ref = React.useRef(null);
        if (!ref.current || ref.current.pattern !== pattern) {
          ref.current = { pattern: pattern, value: initialValue };
        }
        return ref.current;
      }
      var slot = fallbackTopics.get(pattern);
      if (!slot) {
        slot = { pattern: pattern, value: initialValue };
        fallbackTopics.set(pattern, slot);
      }
      return slot;
    }

    function useAkashaTopic(pattern, initialValue) {
      var pat = String(pattern);
      var slot = getTopicSlot(pat, initialValue);

      var subscribe = useCallbackCompat(function (onStoreChange) {
        return ak.subscribe(pat, function (ev) {
          var next = ev && Object.prototype.hasOwnProperty.call(ev, "payload") ? ev.payload : ev;
          slot.value = next;
          onStoreChange();
        });
      }, [pat, slot]);

      function getSnapshot() {
        return slot.value;
      }

      function getServerSnapshot() {
        return initialValue;
      }

      return React.useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
    }

    function getProgramCell(spec) {
      var initVal = typeof spec.init === "function" ? spec.init() : spec.init;
      function makeCell() {
        return {
          spec: spec,
          prog: null,
          listeners: new Set(),
          snapshot: null,
          serverSnapshot: [initVal, noop]
        };
      }
      if (hasUseRef) {
        var ref = React.useRef(null);
        if (!ref.current || ref.current.spec !== spec) {
          ref.current = makeCell();
        }
        return ref.current;
      }
      if (fallbackProgramObj && typeof spec === "object") {
        var existing = fallbackProgramObj.get(spec);
        if (!existing) {
          existing = makeCell();
          fallbackProgramObj.set(spec, existing);
        }
        return existing;
      }
      var key = String(spec.id || "default");
      var cell = fallbackProgramByKey.get(key);
      if (!cell || cell.spec !== spec) {
        cell = makeCell();
        fallbackProgramByKey.set(key, cell);
      }
      return cell;
    }

    function useAkashaProgram(spec) {
      if (!spec || typeof spec.update !== "function") {
        throw new Error("akasha_program_invalid_spec");
      }
      var cell = getProgramCell(spec);

      function ensureProgram() {
        if (cell.prog) return cell.prog;
        var origView = spec.view;
        var wrappedSpec = Object.assign({}, spec, {
          view: function (model, dispatchFn) {
            cell.snapshot = [model, dispatchFn];
            cell.listeners.forEach(function (fn) {
              try { fn(); } catch (_) {}
            });
            if (typeof origView === "function") origView(model, dispatchFn);
          }
        });
        cell.prog = ak.program(wrappedSpec);
        if (!cell.snapshot) {
          cell.snapshot = [cell.prog.getModel(), cell.prog.dispatch];
        }
        return cell.prog;
      }

      if (hasUseEffect) {
        React.useEffect(function () {
          ensureProgram();
          return function () {
            if (cell.prog) {
              cell.prog.destroy();
              cell.prog = null;
            }
          };
        }, [cell]);
      }

      var subscribe = useCallbackCompat(function (onStoreChange) {
        ensureProgram();
        cell.listeners.add(onStoreChange);
        return function () {
          cell.listeners.delete(onStoreChange);
          if (cell.listeners.size === 0 && cell.prog && !hasUseEffect) {
            cell.prog.destroy();
            cell.prog = null;
          }
        };
      }, [cell]);

      function getSnapshot() {
        ensureProgram();
        return cell.snapshot;
      }

      function getServerSnapshot() {
        return cell.serverSnapshot;
      }

      return React.useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
    }

    return Object.freeze({
      useAkashaSignal: useAkashaSignal,
      useAkashaTopic: useAkashaTopic,
      useAkashaProgram: useAkashaProgram,
      setSignal: function (k, v) { ak.setSignal(String(k), v); },
      publish: function (t, p) { ak.publish(String(t), p); },
      akasha: ak
    });
  }

  var api = Object.freeze({
    createAkashaHooks: createAkashaHooks
  });

  if (root && root.Maat) {
    root.Maat.akashaReact = api;
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else if (root) {
    root.MaatAkashaReact = api;
    root.AkashaReact = api;
  }
})(typeof window !== "undefined" ? window : globalThis);

  return module.exports;
})();

const _realtime = (() => {
  const module = { exports: {} };
  const exports = module.exports;
  const window = _maatRoot;
// Maat Akasha Drop-In Realtime Client (Pusher / Ably Compatible Surface)
// Routes channel events over Maat.akasha + AGQL + zero-rans WASM + AES-256-GCM E2EE.
// Pure 7-bit ASCII, zero external dependencies, zero unsafe DOM sinks.
(function (root) {
  "use strict";

  var DEFAULT_PREFIX = "rt:";
  var KEY_DOMAIN_PREFIX = "maat-akasha-rt-v1:";
  var textEnc = new TextEncoder();
  var textDec = new TextDecoder();

  function toBytes(val) {
    if (val instanceof Uint8Array) return val;
    if (ArrayBuffer.isView(val)) return new Uint8Array(val.buffer, val.byteOffset, val.byteLength);
    if (val instanceof ArrayBuffer) return new Uint8Array(val);
    if (typeof val === "string") return textEnc.encode(val);
    return null;
  }

  function createRealtimeClient(akasha, opts) {
    var cfg = opts || {};
    var ak = akasha || (root && root.Maat && root.Maat.akasha) || (root && root.Akasha);
    if (!ak || typeof ak.subscribe !== "function" || typeof ak.publish !== "function" ||
        typeof ak.compressWithZrans !== "function" || typeof ak.decompressWithZrans !== "function") {
      throw new Error("akasha_runtime_missing");
    }

    var prefix = typeof cfg.prefix === "string" ? cfg.prefix : DEFAULT_PREFIX;
    var channels = new Map();
    var keyPromise = null;
    var connState = "connected";
    var connListeners = new Map();

    function resolveKey() {
      if (cfg.aesKey) return Promise.resolve(cfg.aesKey);
      if (cfg.secret === undefined && cfg.e2ee !== true) return Promise.resolve(null);
      if (!keyPromise) {
        keyPromise = (async function () {
          var subtle = globalThis.crypto && globalThis.crypto.subtle;
          if (!subtle) throw new Error("webcrypto_unavailable");
          if (cfg.secret !== undefined) {
            var secretBytes = typeof cfg.secret === "string"
              ? textEnc.encode(KEY_DOMAIN_PREFIX + cfg.secret)
              : toBytes(cfg.secret);
            if (!secretBytes) throw new Error("realtime_invalid_secret");
            var rawKey = new Uint8Array(await subtle.digest("SHA-256", secretBytes));
            return subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
          }
          return subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
        })();
      }
      return keyPromise;
    }

    async function decodeWire(channelName, rawWire) {
      var wire = toBytes(rawWire);
      if (!wire) throw new Error("realtime_invalid_wire_frame");
      var frame = ak.decodeAgqlFrame(wire);
      var inner;
      if (frame.codec === ak.CodecTag.E2eeSealed) {
        var key = await resolveKey();
        if (!key) throw new Error("realtime_e2ee_key_missing");
        inner = await ak.unsealEnvelope(wire, key, channelName);
      } else {
        if (cfg.e2ee === true || cfg.aesKey || cfg.secret !== undefined) {
          throw new Error("realtime_unencrypted_frame_rejected");
        }
        inner = await ak.decompressWithZrans(wire);
      }
      var msg = JSON.parse(textDec.decode(inner.payload));
      if (!msg || msg.channel !== channelName || typeof msg.event !== "string") {
        throw new Error("realtime_channel_mismatch");
      }
      return msg;
    }

    function dispatchEvent(channelRec, eventName, payload, meta) {
      var direct = channelRec.events.get(eventName);
      if (direct) {
        direct.forEach(function (fn) {
          try { fn(payload, meta); } catch (_) {}
        });
      }
      var wild = channelRec.events.get("*");
      if (wild) {
        wild.forEach(function (fn) {
          try { fn(payload, meta); } catch (_) {}
        });
      }
    }

    function subscribe(channelName) {
      var name = String(channelName || "").trim();
      if (!name) throw new Error("realtime_empty_channel");
      if (channels.has(name)) return channels.get(name).handle;

      var events = new Map();
      var rec = { name: name, events: events, unsub: null, handle: null };

      rec.unsub = ak.subscribe(prefix + name, function (ev) {
        var wire = ev && ev.payload !== undefined ? ev.payload : ev;
        decodeWire(name, wire).then(function (msg) {
          dispatchEvent(rec, msg.event, msg.payload, {
            channel: name,
            event: msg.event,
            ts: msg.ts,
            fromBus: Boolean(ev && ev.fromBus)
          });
        }).catch(function (err) {
          if (typeof cfg.onError === "function") cfg.onError(err, name);
        });
      });

      var handle = {
        name: name,
        bind: function (eventName, fn) {
          var evName = String(eventName);
          if (typeof fn !== "function") throw new Error("realtime_handler_not_fn");
          if (!events.has(evName)) events.set(evName, new Set());
          events.get(evName).add(fn);
          return handle;
        },
        unbind: function (eventName, fn) {
          if (eventName === undefined) {
            events.clear();
            return handle;
          }
          var evName = String(eventName);
          var set = events.get(evName);
          if (!set) return handle;
          if (typeof fn === "function") {
            set.delete(fn);
            if (set.size === 0) events.delete(evName);
          } else {
            events.delete(evName);
          }
          return handle;
        },
        trigger: function (eventName, payload) {
          return trigger(name, eventName, payload);
        },
        unsubscribe: function () {
          unsubscribe(name);
        }
      };

      rec.handle = Object.freeze(handle);
      channels.set(name, rec);
      return rec.handle;
    }

    async function trigger(channelName, eventName, payload) {
      var name = String(channelName || "").trim();
      var evName = String(eventName || "").trim();
      if (!name || !evName) throw new Error("realtime_invalid_trigger_args");

      var envelope = JSON.stringify({
        v: 1,
        channel: name,
        event: evName,
        payload: payload === undefined ? null : payload,
        ts: Date.now()
      });
      var raw = textEnc.encode(envelope);
      var key = await resolveKey();
      var packed = key
        ? await ak.sealEnvelope(raw, key, name)
        : await ak.compressWithZrans(raw);

      ak.publish(prefix + name, packed.wire);
      if (typeof cfg.transport === "function") {
        await cfg.transport({
          channel: name,
          event: evName,
          wire: packed.wire,
          stage: packed.stage,
          rawBytes: raw.length,
          wireBytes: packed.wire.length
        });
      }
      return {
        ok: true,
        channel: name,
        event: evName,
        stage: packed.stage,
        rawBytes: raw.length,
        wireBytes: packed.wire.length
      };
    }

    function unsubscribe(channelName) {
      var name = String(channelName || "").trim();
      var rec = channels.get(name);
      if (!rec) return false;
      if (typeof rec.unsub === "function") rec.unsub();
      rec.events.clear();
      channels.delete(name);
      return true;
    }

    function disconnect() {
      Array.from(channels.keys()).forEach(unsubscribe);
      connState = "disconnected";
      var set = connListeners.get("disconnected");
      if (set) set.forEach(function (fn) { try { fn(); } catch (_) {} });
    }

    var connection = {
      get state() { return connState; },
      bind: function (ev, fn) {
        var name = String(ev);
        if (typeof fn !== "function") return connection;
        if (!connListeners.has(name)) connListeners.set(name, new Set());
        connListeners.get(name).add(fn);
        if (name === connState) {
          try { fn(); } catch (_) {}
        }
        return connection;
      }
    };

    return Object.freeze({
      subscribe: subscribe,
      trigger: trigger,
      unsubscribe: unsubscribe,
      channel: function (name) {
        var rec = channels.get(String(name || "").trim());
        return rec ? rec.handle : null;
      },
      listChannels: function () { return Array.from(channels.keys()); },
      connection: connection,
      disconnect: disconnect,
      destroy: disconnect
    });
  }

  var api = Object.freeze({
    createRealtimeClient: createRealtimeClient
  });

  if (root && root.Maat) {
    root.Maat.akashaRealtime = api;
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else if (root) {
    root.MaatAkashaRealtime = api;
    root.AkashaRealtime = api;
  }
})(typeof window !== "undefined" ? window : globalThis);

  return module.exports;
})();

const _upstash = (() => {
  const module = { exports: {} };
  const exports = module.exports;
  const window = _maatRoot;
// Maat Akasha Drop-In Ephemeral Client (Upstash / Redis HTTP + Server Scripts)
// Targets POST /api/v1/ephemeral/upstash and POST /api/v1/script/eval.
// Pure 7-bit ASCII, zero external dependencies, zero unsafe DOM sinks.
(function (root) {
  "use strict";

  var ROUTE_UPSTASH = "/api/v1/ephemeral/upstash";
  var ROUTE_SCRIPT_EVAL = "/api/v1/script/eval";
  var ROUTE_STATS = "/api/v1/ephemeral/stats";
  var DEFAULT_LOCK_TTL_MS = 30000;

  function flattenStrings(items) {
    var out = [];
    for (var i = 0; i < items.length; i += 1) {
      var item = items[i];
      if (Array.isArray(item)) {
        for (var j = 0; j < item.length; j += 1) out.push(String(item[j]));
      } else if (item !== undefined && item !== null) {
        out.push(String(item));
      }
    }
    return out;
  }

  function serializeValue(val) {
    if (typeof val === "string") return val;
    if (typeof val === "number" || typeof val === "boolean") return String(val);
    return JSON.stringify(val);
  }

  function createEphemeralClient(opts) {
    var cfg = opts || {};
    var baseUrl = String(cfg.url || "").replace(/\/+$/, "");
    var token = cfg.token !== undefined && cfg.token !== null ? String(cfg.token) : "";
    var credentials = cfg.credentials || "same-origin";

    function resolveFetch() {
      if (typeof cfg.fetch === "function") return cfg.fetch;
      if (typeof globalThis.fetch === "function") return globalThis.fetch;
      throw new Error("ephemeral_fetch_unavailable");
    }

    function buildHeaders(contentType) {
      var headers = {
        "Content-Type": contentType,
        Accept: "application/json"
      };
      if (token) headers.Authorization = "Bearer " + token;
      if (cfg.headers && typeof cfg.headers === "object") {
        Object.keys(cfg.headers).forEach(function (k) {
          headers[k] = cfg.headers[k];
        });
      }
      return headers;
    }

    async function command(args) {
      if (!Array.isArray(args) || args.length === 0) {
        throw new Error("ephemeral_empty_command");
      }
      var fetchFn = resolveFetch();
      var wireArgs = args.map(function (a) { return String(a); });
      var resp = await fetchFn(baseUrl + ROUTE_UPSTASH, {
        method: "POST",
        headers: buildHeaders("application/json"),
        credentials: credentials,
        body: JSON.stringify(wireArgs)
      });
      var data = await resp.json();
      if (!resp.ok) {
        throw new Error(data && data.error ? String(data.error) : ("ephemeral_http_" + resp.status));
      }
      if (data && Object.prototype.hasOwnProperty.call(data, "error") && data.error) {
        throw new Error(String(data.error));
      }
      return data && Object.prototype.hasOwnProperty.call(data, "result") ? data.result : data;
    }

    async function evalScript(source) {
      if (typeof source !== "string" || !source.trim()) {
        throw new Error("ephemeral_empty_script");
      }
      var fetchFn = resolveFetch();
      var resp = await fetchFn(baseUrl + ROUTE_SCRIPT_EVAL, {
        method: "POST",
        headers: buildHeaders("text/plain; charset=utf-8"),
        credentials: credentials,
        body: source
      });
      var data = await resp.json();
      if (!resp.ok) {
        throw new Error(data && data.error ? String(data.error) : ("script_http_" + resp.status));
      }
      return data;
    }

    async function stats() {
      var fetchFn = resolveFetch();
      var resp = await fetchFn(baseUrl + ROUTE_STATS, {
        method: "GET",
        headers: buildHeaders("application/json"),
        credentials: credentials
      });
      if (!resp.ok) throw new Error("ephemeral_stats_http_" + resp.status);
      return resp.json();
    }

    return Object.freeze({
      command: command,
      exec: command,
      ping: function () { return command(["PING"]); },
      get: function (key) { return command(["GET", String(key)]); },
      set: function (key, value, setOpts) {
        var args = ["SET", String(key), serializeValue(value)];
        if (setOpts && typeof setOpts === "object") {
          if (setOpts.ex !== undefined) args.push("EX", String(setOpts.ex));
          else if (setOpts.px !== undefined) args.push("PX", String(setOpts.px));
          if (setOpts.nx) args.push("NX");
          else if (setOpts.xx) args.push("XX");
        }
        return command(args);
      },
      del: function () {
        var keys = flattenStrings(arguments);
        if (!keys.length) throw new Error("ephemeral_del_requires_key");
        return command(["DEL"].concat(keys));
      },
      exists: function () {
        var keys = flattenStrings(arguments);
        if (!keys.length) throw new Error("ephemeral_exists_requires_key");
        return command(["EXISTS"].concat(keys));
      },
      expire: function (key, ttlSec) {
        return command(["EXPIRE", String(key), String(ttlSec)]);
      },
      ttl: function (key) {
        return command(["TTL", String(key)]);
      },
      incr: function (key) {
        return command(["INCR", String(key)]);
      },
      incrby: function (key, delta) {
        return command(["INCRBY", String(key), String(delta)]);
      },
      lpush: function (key) {
        var vals = flattenStrings(Array.prototype.slice.call(arguments, 1));
        if (!vals.length) throw new Error("ephemeral_lpush_requires_value");
        return command(["LPUSH", String(key)].concat(vals));
      },
      rpop: function (key) {
        return command(["RPOP", String(key)]);
      },
      zadd: function (key, scoreOrEntry, member) {
        if (scoreOrEntry && typeof scoreOrEntry === "object") {
          return command([
            "ZADD",
            String(key),
            String(scoreOrEntry.score),
            String(scoreOrEntry.member)
          ]);
        }
        return command(["ZADD", String(key), String(scoreOrEntry), String(member)]);
      },
      zrangebyscore: function (key, min, max) {
        return command(["ZRANGEBYSCORE", String(key), String(min), String(max)]);
      },
      xadd: function (topic, payload) {
        return command(["XADD", String(topic), serializeValue(payload)]);
      },
      xread: function (topic, offset, count) {
        var args = ["XREAD", String(topic), String(offset === undefined ? 0 : offset)];
        if (count !== undefined) args.push(String(count));
        return command(args);
      },
      lock: function (path, owner, ttlMs) {
        return command(["LOCK", String(path), String(owner), String(ttlMs || DEFAULT_LOCK_TTL_MS)]);
      },
      renew: function (path, owner, fencingToken, ttlMs) {
        return command([
          "RENEW",
          String(path),
          String(owner),
          String(fencingToken),
          String(ttlMs || DEFAULT_LOCK_TTL_MS)
        ]);
      },
      unlock: function (path, owner, fencingToken) {
        return command(["UNLOCK", String(path), String(owner), String(fencingToken)]);
      },
      pipeline: function (commands) {
        if (!Array.isArray(commands)) throw new Error("ephemeral_pipeline_requires_array");
        return Promise.all(commands.map(command));
      },
      evalScript: evalScript,
      stats: stats
    });
  }

  var api = Object.freeze({
    createEphemeralClient: createEphemeralClient
  });

  if (root && root.Maat) {
    root.Maat.akashaUpstash = api;
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else if (root) {
    root.MaatAkashaUpstash = api;
    root.AkashaUpstash = api;
  }
})(typeof window !== "undefined" ? window : globalThis);

  return module.exports;
})();

export const createAkasha = _akasha.create;
export const CodecTag = _akasha.CodecTag;
export const encodeAgqlOptimal = _akasha.encodeAgqlOptimal;
export const decodeAgqlFrame = _akasha.decodeAgqlFrame;
export const configureZrans = _akasha.configureZrans;
export const loadZrans = _akasha.loadZrans;
export const getZransStatus = _akasha.getZransStatus;
export const compressZrans = _akasha.compressZrans;
export const decompressZrans = _akasha.decompressZrans;
export const compressWithZrans = _akasha.compressWithZrans;
export const decompressWithZrans = _akasha.decompressWithZrans;
export const sealSecretAndUntrusted = _akasha.sealSecretAndUntrusted;
export const openZpe2Pair = _akasha.openZpe2Pair;
export const setTunnelDomain = _akasha.setTunnelDomain;
export const domainTunnelEncode = _akasha.domainTunnelEncode;
export const domainTunnelDecode = _akasha.domainTunnelDecode;
export const sealEnvelopeZpe2 = _akasha.sealEnvelopeZpe2;
export const unsealEnvelopeZpe2 = _akasha.unsealEnvelopeZpe2;
export const sealEnvelope = _akasha.sealEnvelope;
export const unsealEnvelope = _akasha.unsealEnvelope;
export const akasha = _akasha;

export const BLIND_PROTOCOL = _blind.PROTOCOL;
export const BLIND_ALG = _blind.ALG;
export const createBlindClient = (opts, ak) => _blind.createBlindClient(ak || _akasha, opts);
export const deriveVaultKeys = _blind.deriveVaultKeys;
export const deriveContainmentTokenHex = _blind.deriveContainmentTokenHex;
export const derivePathTokenHex = _blind.derivePathTokenHex;
export const shredBlindTerms = _blind.shredBlindTerms;
export const sealZeroKeyDoc = _blind.sealZeroKeyDoc;
export const unsealZeroKeyDoc = _blind.unsealZeroKeyDoc;
export const blind = _blind;

export const Crypto = _core.Crypto;
export const PaymentRequiredError = _core.PaymentRequiredError;
export const parsePaymentChallenge = _core.parsePaymentChallenge;
export const defineContract = _core.defineContract;
export const createDataClient = (opts, ak) => _core.createDataClient(ak || _akasha, opts);
export const createSignClient = _core.createSignClient;
export const createFeedClient = _core.createFeedClient;
export const createMailClient = _core.createMailClient;
export const core = _core;

export const createAkashaHooks = (reactLib, ak) => _react.createAkashaHooks(reactLib, ak || _akasha);
export const createRealtimeClient = (opts, ak) => _realtime.createRealtimeClient(ak || _akasha, opts);
export const createEphemeralClient = _upstash.createEphemeralClient;

const MaatAkasha = Object.freeze({
  akasha: _akasha,
  blind: _blind,
  core: _core,
  Crypto: _core.Crypto,
  CodecTag: _akasha.CodecTag,
  defineContract: _core.defineContract,
  createAkasha: _akasha.create,
  createBlindClient,
  createDataClient,
  createSignClient: _core.createSignClient,
  createFeedClient: _core.createFeedClient,
  createMailClient: _core.createMailClient,
  createAkashaHooks,
  createRealtimeClient,
  createEphemeralClient: _upstash.createEphemeralClient,
  PaymentRequiredError: _core.PaymentRequiredError,
  parsePaymentChallenge: _core.parsePaymentChallenge
});
export default MaatAkasha;
