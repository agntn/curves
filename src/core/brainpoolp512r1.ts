/**
 * brainpoolP512r1 in RFC 5639, section 3.7: y^2 = x^3 + ax + b over the prime field of p, cofactor
 * 1, with a and b derived from a seed instead of picked for speed. OpenPGP (RFC 9580) and TLS
 * (RFC 7027) both list it. Points and ECDSA run on the SEC 1 code in `sec1.ts` with
 * the formulas for any a, as on brainpoolP256r1, only at 64 bytes a number.
 */

import { fromDer as decodeDer, toDer as encodeDer, type DerOptions } from "./der.ts";
import { CURVE_HASHES } from "./nonce-hashes.ts";
import * as sec1 from "./sec1.ts";
import {
  anyAFormulas,
  sec1Curve,
  type LiftedPoints,
  type PointEncodingOptions,
  type RecoverOptions,
  type Scalar,
  type Signature,
  type SignOptions,
  type VerifyOptions,
} from "./sec1.ts";

export type { DerOptions } from "./der.ts";
export type {
  LiftedPoints,
  NonceHash,
  PointEncodingOptions,
  RecoverOptions,
  Scalar,
  Signature,
  SignOptions,
  VerifyOptions,
} from "./sec1.ts";

/** The domain parameters: the curve, its generator and the order of the generator. */
export const brainpoolP512r1 = Object.freeze({
  a: 0x7830a3318b603b89e2327145ac234cc594cbdd8d3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94can,
  b: 0x3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94cadc083e67984050b75ebae5dd2809bd638016f723n,
  p: 0xaadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca703308717d4d9b009bc66842aecda12ae6a380e62881ff2f2d82c68528aa6056583a48f3n,
  n: 0xaadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca70330870553e5c414ca92619418661197fac10471db1d381085ddaddb58796829ca90069n,
  h: 1n,
  g: Object.freeze({
    x: 0x81aee4bdd82ed9645a21322e9c4c6a9385ed9f70b5d916c1b43b62eef4d0098eff3b1f78e2d0d48d50d1687b93b97d5f7c6d5047406a5e688b352209bcb9f822n,
    y: 0x7dde385d566332ecc0eabfa9cf7822fdf209f70024a57b1aa000c55b881f8111b2dcde494a5f485e5bca4bd88a2763aed1ca2b2fa8f0540678cd1e0f3ad80892n,
  }),
});

/** The one refusal for text that isn't a SEC1 point of the curve. */
export const INVALID_POINT = "Invalid SEC1 brainpoolP512r1 public key";

const curve = /* @__PURE__ */ sec1Curve(brainpoolP512r1, {
  name: "brainpoolP512r1",
  formulas: anyAFormulas,
  hash: CURVE_HASHES.brainpoolP512r1,
});

/**
 * Add two points.
 * @param a - SEC1 hex, compressed or uncompressed
 * @param b - SEC1 hex, compressed or uncompressed
 * @param options - Output encoding; compressed by default
 * @returns {string} The sum as SEC1 hex
 * @throws {RangeError} When b is the negation of a, since the sum is the point at infinity
 */
export function addPoints(a: string, b: string, options: PointEncodingOptions = {}): string {
  return sec1.addPoints(curve, a, b, options);
}

/**
 * Subtract point b from point a.
 * @param a - SEC1 hex, compressed or uncompressed
 * @param b - SEC1 hex, compressed or uncompressed
 * @param options - Output encoding; compressed by default
 * @returns {string} The difference as SEC1 hex
 * @throws {RangeError} When a equals b, since the difference is the point at infinity
 */
export function subtractPoints(a: string, b: string, options: PointEncodingOptions = {}): string {
  return sec1.subtractPoints(curve, a, b, options);
}

/**
 * Negate a point: same x, the other y.
 * @param point - SEC1 hex, compressed or uncompressed
 * @param options - Output encoding; compressed by default
 * @returns {string} The negated point as SEC1 hex
 */
export function negatePoint(point: string, options: PointEncodingOptions = {}): string {
  return sec1.negatePoint(curve, point, options);
}

/**
 * Multiply a point by a scalar, in the same steps for every scalar.
 * @param point - SEC1 hex, compressed or uncompressed
 * @param scalar - From 1 to the curve order minus 1
 * @param options - Output encoding; compressed by default
 * @returns {string} The product as SEC1 hex
 */
export function multiplyPoint(
  point: string,
  scalar: Scalar,
  options: PointEncodingOptions = {},
): string {
  return sec1.multiplyPoint(curve, point, scalar, options);
}

/**
 * Multiply the generator by a scalar, which for a private key is its public key.
 * @param scalar - From 1 to the curve order minus 1
 * @param options - Output encoding; compressed by default
 * @returns {string} The product as SEC1 hex
 */
export function multiplyGenerator(scalar: Scalar, options: PointEncodingOptions = {}): string {
  return sec1.multiplyGenerator(curve, scalar, options);
}

/**
 * Find both points above an x coordinate.
 * @param x - 128 hex digits without 0x
 * @param options - Output encoding; compressed by default
 * @returns {LiftedPoints} The even and odd point as SEC1 hex
 * @throws {RangeError} When x is not 128 hex digits, or no point of the curve has it
 */
export function liftX(x: string, options: PointEncodingOptions = {}): LiftedPoints {
  return sec1.liftX(curve, x, options);
}

/**
 * Check that a SEC1 point lies on the curve.
 * @param point - Compressed or uncompressed SEC1 hex
 * @returns {boolean} False for a point off the curve, or a compressed x that no point has
 * @throws {Error} When the value is not SEC1 hex at all, since there is no point to check
 */
export function isOnCurve(point: string): boolean {
  return sec1.isOnCurve(curve, point);
}

/**
 * Write a point in the other SEC1 encoding, or check and lowercase it in the same one.
 * @param point - Compressed or uncompressed SEC1 hex
 * @param options - Output encoding; compressed by default
 * @returns {string} The same point as SEC1 hex
 * @throws {Error} When the value is not a SEC1 point of the curve
 */
export function convertPoint(point: string, options: PointEncodingOptions = {}): string {
  return sec1.convertPoint(curve, point, options);
}

/**
 * ECDSA by SEC 1 v2 section 4.1.3, k from RFC 6979, low s. kG takes the same steps for any k, the
 * math mod n doesn't promise that.
 * @param secret - The private key, from 1 to the curve order minus 1
 * @param options - The digest and the hash that made it, SHA-512 unless named
 * @returns {Signature} The signature as r then s, and its recovery id
 * @throws {RangeError} When the secret, the digest or the hash is malformed or out of range
 * @throws {TypeError} When options is not an object
 */
export function sign(secret: Scalar, options: SignOptions): Signature {
  return sec1.sign(curve, secret, options);
}

/**
 * The k `sign` draws for this digest, as secret as the key.
 * @param secret - The private key, from 1 to the curve order minus 1
 * @param options - What `sign` takes
 * @returns {string} k as 128 hex digits
 * @throws {RangeError} When the secret, the digest or the hash is malformed or out of range
 * @throws {TypeError} When options is not an object
 */
export function signingNonce(secret: Scalar, options: SignOptions): string {
  return sec1.signingNonce(curve, secret, options);
}

/**
 * Unpack DER for `verify` or `recoverPublicKey`.
 * @param der - Hex without a hash type byte
 * @param options - Strict by default, lax for historical Bitcoin data
 * @returns {string} Fixed width r then s, as hex
 * @throws {RangeError} For malformed input or oversized integers
 */
export function fromDer(der: string, options: DerOptions = {}): string {
  return decodeDer(curve, der, options);
}

/**
 * Write DER without changing high s.
 * @param signature - Fixed width r then s, as hex
 * @returns {string} DER hex without a hash type byte
 * @throws {RangeError} For malformed input or oversized integers
 */
export function toDer(signature: string): string {
  return encodeDer(curve, signature);
}

/**
 * Verify an ECDSA signature over a digest, SEC 1 v2 section 4.1.4. Hash the message first: n has
 * 512 bits, so a SHA-512 digest counts whole.
 * Use `fromDer` for DER. Unpack OpenPGP's two MPIs separately.
 * @param signature - 256 hex digits, r then s
 * @param options - The digest, the public key and the low-S rule
 * @returns {boolean} Whether the key signed the digest, false for r or s outside 1 to n minus 1 too
 * @throws {RangeError} When the signature or the digest is no hex of its length
 * @throws {Error} When the public key is no SEC1 point of the curve
 */
export function verify(signature: string, options: VerifyOptions): boolean {
  return sec1.verify(curve, signature, options);
}

/**
 * Recover the key behind an ECDSA signature, SEC 1 v2 section 4.1.6. Compare it with yours.
 * @param signature - 256 hex digits, r then s
 * @param options - The digest, the recovery id and the output encoding, compressed by default
 * @returns {string} The public key as SEC1 hex, one the signature verifies under whatever it is
 * @throws {RangeError} When an argument is malformed, r or s is out of range, or R does not exist
 */
export function recoverPublicKey(signature: string, options: RecoverOptions): string {
  return sec1.recoverPublicKey(curve, signature, options);
}
