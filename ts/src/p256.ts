// P-256 (FIPS 186-5): the curve's points and ECDSA verification with
// SHA-256, for the `p256` key type of Controller Binding v0 (CB §3.3, §4.1)
// and the witness directory's key check (spki.ts). Verification only, with
// public inputs only: nothing here is constant-time, and nothing here signs.
// It is plain bigint arithmetic, so it gives the same answer in every runtime
// and never rejects a promise the way a WebCrypto import of a bad point can.

import { sha256 } from "./sha256.js";

// y^2 = x^3 - 3x + b over GF(p), with a base point G of prime order n.
const P = 2n ** 256n - 2n ** 224n + 2n ** 192n + 2n ** 96n - 1n;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const G: Point = [
  0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
  0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
];

type Point = readonly [bigint, bigint] | null;

const mod = (a: bigint, m: bigint): bigint => ((a % m) + m) % m;
const big = (bytes: Uint8Array): bigint =>
  bytes.reduce((value, byte) => (value << 8n) | BigInt(byte), 0n);

function modPow(base: bigint, exponent: bigint, m: bigint): bigint {
  let result = 1n;
  let b = mod(base, m);
  for (let e = exponent; e > 0n; e >>= 1n) {
    if (e & 1n) result = (result * b) % m;
    b = (b * b) % m;
  }
  return result;
}

// m is prime here (p or n), so a^(m-2) is the inverse of a.
const invert = (a: bigint, m: bigint): bigint => modPow(a, m - 2n, m);

const rhs = (x: bigint): bigint => mod(x * x * x - 3n * x + B, P);

function add(a: Point, b: Point): Point {
  if (a === null) return b;
  if (b === null) return a;
  const [x1, y1] = a;
  const [x2, y2] = b;
  if (x1 === x2 && mod(y1 + y2, P) === 0n) return null;
  const lambda =
    x1 === x2
      ? mod((3n * x1 * x1 - 3n) * invert(2n * y1, P), P)
      : mod((y2 - y1) * invert(x2 - x1, P), P);
  const x3 = mod(lambda * lambda - x1 - x2, P);
  return [x3, mod(lambda * (x1 - x3) - y1, P)];
}

function multiply(point: Point, scalar: bigint): Point {
  let result: Point = null;
  let addend = point;
  for (let k = scalar; k > 0n; k >>= 1n) {
    if (k & 1n) result = add(result, addend);
    addend = add(addend, addend);
  }
  return result;
}

/** Whether a SEC 1 point (uncompressed or compressed) is on P-256. */
export function onP256(point: Uint8Array): boolean {
  if (point[0] === 0x04 && point.length === 65) {
    const x = big(point.subarray(1, 33)),
      y = big(point.subarray(33));
    return x < P && y < P && (y * y) % P === rhs(x);
  }
  if ((point[0] === 0x02 || point[0] === 0x03) && point.length === 33)
    return decompress(point) !== null;
  return false;
}

/**
 * The point a SEC 1 compressed key names (SEC 1 §2.3.4), or null when the
 * octets are not one: a wrong length or prefix, x >= p (never reduced), or an
 * x with no point.
 */
function decompress(key: Uint8Array): Point {
  if (key.length !== 33 || (key[0] !== 0x02 && key[0] !== 0x03)) return null;
  const x = big(key.subarray(1));
  if (x >= P) return null;
  const value = rhs(x);
  const y = modPow(value, (P + 1n) / 4n, P); // p = 3 mod 4
  if ((y * y) % P !== value) return null;
  return [x, (y & 1n) === BigInt(key[0]! - 2) ? y : mod(-y, P)];
}

/**
 * A `p256` signature (CB §4.1): ECDSA on P-256 with SHA-256 over `message`,
 * under the SEC 1 compressed `key`, with `signature` r || s in 64 octets,
 * 1 <= r < n and 1 <= s <= n/2 (low-S).
 */
export function verifyP256(
  key: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): boolean {
  const q = decompress(key);
  return q !== null && verifyEcdsa(q, message, signature, true);
}

/**
 * The P-256 point (x, y) given as two 32-octet big-endian integers, or null
 * when it is not on the curve (x or y >= p included), for a JSON Web Key
 * (CB §3.4).
 */
export function p256Point(x: Uint8Array, y: Uint8Array): Point {
  if (x.length !== 32 || y.length !== 32) return null;
  const px = big(x),
    py = big(y);
  return px < P && py < P && (py * py) % P === rhs(px) ? [px, py] : null;
}

/** The SEC 1 compressed form of a point, as lowercase hex (CB §3.3). */
export function compressP256(point: readonly [bigint, bigint]): string {
  return (
    (point[1] & 1n ? "03" : "02") + point[0].toString(16).padStart(64, "0")
  );
}

/**
 * A JWT binding's ES256 signature (CB §3.4): ECDSA on P-256 with SHA-256
 * over `message` under `point`, r || s in 64 octets, 1 <= r, s < n. Unlike
 * a `p256` signature, the high-S encoding is accepted.
 */
export function verifyEs256(
  point: readonly [bigint, bigint],
  message: Uint8Array,
  signature: Uint8Array,
): boolean {
  return verifyEcdsa(point, message, signature, false);
}

function verifyEcdsa(
  q: readonly [bigint, bigint],
  message: Uint8Array,
  signature: Uint8Array,
  lowS: boolean,
): boolean {
  if (signature.length !== 64) return false;
  const r = big(signature.subarray(0, 32));
  const s = big(signature.subarray(32));
  if (r < 1n || r >= N || s < 1n || s >= N || (lowS && s > N / 2n))
    return false;
  const e = big(sha256(message)); // 256 bits: no truncation
  const w = invert(s, N);
  const sum = add(multiply(G, (e * w) % N), multiply(q, (r * w) % N));
  // x(R) is reduced mod n before the comparison: it may lie in [n, p).
  return sum !== null && sum[0] % N === r;
}
