/**
 * Pure-JS RFC 8032 Ed25519 signature verifier (zero external dependencies).
 * Used as automatic fallback when WebCrypto Ed25519 is unavailable.
 */

const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const D = (-121665n * modInverse(121666n, P) % P + P) % P;
const I = modPow(2n, (P - 1n) / 4n, P);

const Bx = 15112221349535400772501151409588531511454012693041857206046113283949847762202n;
const By = 46316835694926478169428394003475163141307993866256225615783033603165251855960n;
const B = [Bx % P, By % P, 1n, (Bx * By) % P];

function mod(a, m = P) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modPow(base, exp, m) {
  let result = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return result;
}

function modInverse(a, m) {
  return modPow(a, m - 2n, m);
}

function pointAdd(p1, p2) {
  const [x1, y1, z1, t1] = p1;
  const [x2, y2, z2, t2] = p2;
  const a = mod((y1 - x1) * (y2 - x2));
  const b = mod((y1 + x1) * (y2 + x2));
  const c = mod(2n * t1 * t2 * D);
  const d = mod(2n * z1 * z2);
  const e = mod(b - a);
  const f = mod(d - c);
  const g = mod(d + c);
  const h = mod(b + a);
  return [mod(e * f), mod(g * h), mod(f * g), mod(e * h)];
}

function scalarMult(point, scalar) {
  let q = [0n, 1n, 1n, 0n];
  let p = point;
  let n = scalar;
  while (n > 0n) {
    if (n & 1n) q = pointAdd(q, p);
    p = pointAdd(p, p);
    n >>= 1n;
  }
  return q;
}

function pointEqual(p1, p2) {
  return mod(p1[0] * p2[2] - p2[0] * p1[2]) === 0n &&
         mod(p1[1] * p2[2] - p2[1] * p1[2]) === 0n;
}

function bytesToBigIntLE(bytes) {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    n = (n << 8n) | BigInt(bytes[i]);
  }
  return n;
}

function decodePoint(bytes) {
  if (bytes.length !== 32) return null;
  const copy = new Uint8Array(bytes);
  const sign = (copy[31] >> 7) & 1;
  copy[31] &= 0x7f;
  const y = bytesToBigIntLE(copy);
  if (y >= P) return null;
  const y2 = mod(y * y);
  const u = mod(y2 - 1n);
  const v = mod(D * y2 + 1n);
  const v3 = mod(v * v * v);
  const v7 = mod(v3 * v3 * v);
  let x = mod(u * v3 * modPow(mod(u * v7), (P - 5n) / 8n, P));
  const check = mod(v * x * x);
  if (check === mod(-u)) {
    x = mod(x * I);
  } else if (check !== u) {
    return null;
  }
  if (x === 0n && sign === 1) return null;
  if (Number(x & 1n) !== sign) x = mod(-x);
  return [x, y, 1n, mod(x * y)];
}

async function sha512(bytes) {
  if (globalThis.crypto && globalThis.crypto.subtle) {
    const digest = await globalThis.crypto.subtle.digest("SHA-512", bytes);
    return new Uint8Array(digest);
  }
  const { createHash } = await import("node:crypto");
  return new Uint8Array(createHash("sha512").update(bytes).digest());
}

export async function verifyEd25519Fallback(sig64, msg, pub32) {
  if (!(sig64 instanceof Uint8Array) || sig64.length !== 64) return false;
  if (!(pub32 instanceof Uint8Array) || pub32.length !== 32) return false;
  const A = decodePoint(pub32);
  if (!A) return false;
  const RBytes = sig64.subarray(0, 32);
  const SBytes = sig64.subarray(32, 64);
  const R = decodePoint(RBytes);
  if (!R) return false;
  const s = bytesToBigIntLE(SBytes);
  if (s >= L) return false;

  const hInput = new Uint8Array(64 + msg.length);
  hInput.set(RBytes, 0);
  hInput.set(pub32, 32);
  hInput.set(msg, 64);
  const hDigest = await sha512(hInput);
  const k = mod(bytesToBigIntLE(hDigest), L);

  const lhs = scalarMult(B, s);
  const rhs = pointAdd(R, scalarMult(A, k));
  return pointEqual(lhs, rhs);
}
