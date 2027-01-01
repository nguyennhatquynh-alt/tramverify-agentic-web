/**
 * Browser & Node dual-engine Ed25519 exact-SHA receipt verifier.
 * Byte-for-byte parity with Python tram_receipt_verifier.py (Apache-2.0).
 */
import { verifyEd25519Fallback } from "./ed25519-fallback.js";

export const SHA40_RE = /^[0-9a-f]{40}$/;

export const REQUIRED_PAYLOAD_FIELDS = [
  "schema_version",
  "receipt_id",
  "repository",
  "base_sha",
  "head_sha",
  "task_id",
  "lease_fence",
  "suite",
  "status",
  "tests_collected",
  "tests_passed",
  "tests_failed",
  "tests_skipped",
  "issued_at_utc",
  "key_id",
];

const SPKI_ED25519_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

function escapeAsciiString(str) {
  let out = '"';
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code === 0x22) out += '\\"';
    else if (code === 0x5c) out += "\\\\";
    else if (code === 0x08) out += "\\b";
    else if (code === 0x0c) out += "\\f";
    else if (code === 0x0a) out += "\\n";
    else if (code === 0x0d) out += "\\r";
    else if (code === 0x09) out += "\\t";
    else if (code < 0x20 || code > 0x7e) {
      out += "\\u" + code.toString(16).padStart(4, "0");
    } else {
      out += str[i];
    }
  }
  return out + '"';
}

function canonicalJsonString(val) {
  if (val === null) return "null";
  if (typeof val === "boolean") return val ? "true" : "false";
  if (typeof val === "number") {
    if (!Number.isFinite(val)) throw new Error("Non-finite number in JSON");
    return String(val);
  }
  if (typeof val === "string") return escapeAsciiString(val);
  if (Array.isArray(val)) {
    return "[" + val.map(canonicalJsonString).join(",") + "]";
  }
  if (typeof val === "object") {
    const keys = Object.keys(val).sort();
    return (
      "{" +
      keys.map((k) => escapeAsciiString(k) + ":" + canonicalJsonString(val[k])).join(",") +
      "}"
    );
  }
  throw new Error(`Unsupported JSON type: ${typeof val}`);
}

/**
 * Exact equivalent of Python json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8").
 */
export function canonicalPayloadBytes(payload) {
  return new TextEncoder().encode(canonicalJsonString(payload));
}

export function decodeBase64Strict(b64) {
  if (typeof b64 !== "string") throw new Error("Base64 input must be a string");
  const clean = b64.replace(/\s+/g, "");
  if (clean.length === 0 || clean.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(clean)) {
    throw new Error("Invalid base64 encoding");
  }
  if (typeof atob === "function") {
    const bin = atob(clean);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  return new Uint8Array(Buffer.from(clean, "base64"));
}

/**
 * Parse PEM (RFC 8410 SPKI) or raw 32-byte base64 Ed25519 public key into 32 raw bytes.
 */
export function parseEd25519PublicKey(keyMaterial) {
  if (typeof keyMaterial !== "string") throw new Error("Key material must be a string");
  const text = keyMaterial.trim();
  if (text.startsWith("-----BEGIN PUBLIC KEY-----")) {
    const b64 = text
      .replace("-----BEGIN PUBLIC KEY-----", "")
      .replace("-----END PUBLIC KEY-----", "")
      .replace(/\s+/g, "");
    const der = decodeBase64Strict(b64);
    if (der.length !== 44) {
      throw new Error(`Expected 44-byte SPKI Ed25519 DER, got ${der.length} bytes`);
    }
    for (let i = 0; i < SPKI_ED25519_PREFIX.length; i++) {
      if (der[i] !== SPKI_ED25519_PREFIX[i]) {
        throw new Error("PEM key is not Ed25519");
      }
    }
    return der.slice(12);
  }
  const raw = decodeBase64Strict(text);
  if (raw.length !== 32) {
    throw new Error(`Expected 32-byte raw Ed25519 key, got ${raw.length} bytes`);
  }
  return raw;
}

async function verifySignatureDualEngine(sigBytes, msgBytes, rawPubKey) {
  if (globalThis.crypto && globalThis.crypto.subtle) {
    try {
      const cryptoKey = await globalThis.crypto.subtle.importKey(
        "raw",
        rawPubKey,
        { name: "Ed25519" },
        false,
        ["verify"]
      );
      const valid = await globalThis.crypto.subtle.verify(
        { name: "Ed25519" },
        cryptoKey,
        sigBytes,
        msgBytes
      );
      return { valid, engine: "webcrypto-ed25519" };
    } catch {
      // Fall through to RFC 8032 pure-JS fallback
    }
  }
  const valid = await verifyEd25519Fallback(sigBytes, msgBytes, rawPubKey);
  return { valid, engine: "rfc8032-js-fallback" };
}

async function sha256HexBytes(bytes) {
  if (globalThis.crypto && globalThis.crypto.subtle) {
    const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
  }
  return null;
}

function isNonNegInt(val) {
  return typeof val === "number" && Number.isInteger(val) && val >= 0;
}

/**
 * Verify an Ed25519-signed Tram receipt with exact Python parity.
 */
export async function verifyReceipt(
  receipt,
  trustedKeys,
  {
    expectedHeadSha = null,
    expectedRepository = null,
    expectedTaskId = null,
    minLeaseFence = null,
    requirePass = true,
  } = {}
) {
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    return { ok: false, reason: "invalid_receipt_container", receipt_id: null, head_sha: null, key_id: null };
  }

  const payload = receipt.payload;
  const signatureB64 = receipt.signature_ed25519_b64;
  if (!payload || typeof payload !== "object" || Array.isArray(payload) || typeof signatureB64 !== "string") {
    return { ok: false, reason: "missing_payload_or_signature", receipt_id: null, head_sha: null, key_id: null };
  }

  const missing = REQUIRED_PAYLOAD_FIELDS.filter((f) => !(f in payload));
  if (missing.length > 0) {
    return { ok: false, reason: `missing_fields:${missing.join(",")}`, receipt_id: null, head_sha: null, key_id: null };
  }

  if (payload.schema_version !== "tram.receipt.v1") {
    return { ok: false, reason: "unsupported_schema_version", receipt_id: null, head_sha: null, key_id: null };
  }

  for (const shaField of ["base_sha", "head_sha"]) {
    const val = payload[shaField];
    if (typeof val !== "string" || !SHA40_RE.test(val)) {
      return { ok: false, reason: `invalid_${shaField}`, receipt_id: null, head_sha: null, key_id: null };
    }
  }

  const keyId = String(payload.key_id);
  const receiptId = String(payload.receipt_id);
  const headSha = String(payload.head_sha);

  if (!trustedKeys || typeof trustedKeys !== "object" || !Object.prototype.hasOwnProperty.call(trustedKeys, keyId)) {
    return { ok: false, reason: "untrusted_key_id", receipt_id: receiptId, head_sha: headSha, key_id: keyId };
  }

  let rawPub;
  let sig;
  try {
    rawPub = parseEd25519PublicKey(trustedKeys[keyId]);
    sig = decodeBase64Strict(signatureB64);
    if (sig.length !== 64) {
      return { ok: false, reason: "invalid_signature_length", receipt_id: null, head_sha: null, key_id: keyId };
    }
  } catch (err) {
    return { ok: false, reason: `malformed_crypto_material:${err.message}`, receipt_id: null, head_sha: null, key_id: keyId };
  }

  const canonicalBytes = canonicalPayloadBytes(payload);
  const { valid, engine } = await verifySignatureDualEngine(sig, canonicalBytes, rawPub);
  if (!valid) {
    return { ok: false, reason: "invalid_ed25519_signature", receipt_id: receiptId, head_sha: headSha, key_id: keyId, crypto_engine: engine };
  }

  if (expectedHeadSha !== null && expectedHeadSha !== "" && headSha !== expectedHeadSha) {
    return { ok: false, reason: "stale_head_sha_mismatch", receipt_id: receiptId, head_sha: headSha, key_id: keyId, crypto_engine: engine };
  }

  if (expectedRepository !== null && expectedRepository !== "" && payload.repository !== expectedRepository) {
    return { ok: false, reason: "repository_mismatch", receipt_id: receiptId, head_sha: headSha, key_id: keyId, crypto_engine: engine };
  }

  if (expectedTaskId !== null && expectedTaskId !== "" && payload.task_id !== expectedTaskId) {
    return { ok: false, reason: "task_id_mismatch", receipt_id: receiptId, head_sha: headSha, key_id: keyId, crypto_engine: engine };
  }

  const leaseFence = payload.lease_fence;
  if (typeof leaseFence !== "number" || !Number.isInteger(leaseFence) || leaseFence < 1) {
    return { ok: false, reason: "invalid_lease_fence", receipt_id: null, head_sha: null, key_id: keyId, crypto_engine: engine };
  }

  if (minLeaseFence !== null && leaseFence < minLeaseFence) {
    return { ok: false, reason: "stale_lease_fence_replay", receipt_id: receiptId, head_sha: headSha, key_id: keyId, crypto_engine: engine };
  }

  const collected = payload.tests_collected;
  const passed = payload.tests_passed;
  const failed = payload.tests_failed;
  const skipped = payload.tests_skipped;
  const errors = "tests_errors" in payload ? payload.tests_errors : 0;

  if (![collected, passed, failed, skipped, errors].every(isNonNegInt)) {
    return { ok: false, reason: "invalid_test_counts", receipt_id: receiptId, head_sha: headSha, key_id: keyId, crypto_engine: engine };
  }

  if (collected !== passed + failed + skipped + errors) {
    return { ok: false, reason: "inconsistent_test_counts", receipt_id: receiptId, head_sha: headSha, key_id: keyId, crypto_engine: engine };
  }

  if (requirePass) {
    if (payload.status !== "DAT") {
      return { ok: false, reason: "receipt_status_not_dat", receipt_id: receiptId, head_sha: headSha, key_id: keyId, crypto_engine: engine };
    }
    if (failed !== 0 || errors !== 0) {
      return { ok: false, reason: "nonzero_test_failures", receipt_id: receiptId, head_sha: headSha, key_id: keyId, crypto_engine: engine };
    }
    if (passed <= 0) {
      return { ok: false, reason: "zero_tests_passed", receipt_id: receiptId, head_sha: headSha, key_id: keyId, crypto_engine: engine };
    }
  }

  const keyFingerprint = await sha256HexBytes(rawPub);
  return {
    ok: true,
    reason: "HOP_LE",
    require_pass: Boolean(requirePass),
    receipt_id: receiptId,
    head_sha: headSha,
    key_id: keyId,
    key_fingerprint_sha256: keyFingerprint,
    crypto_engine: engine,
  };
}
