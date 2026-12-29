/** Ecdsa-Sig-Value (RFC 3279 §2.2.3), without Bitcoin's hash type byte. */

import { readHex, requireOptions } from "./arguments.ts";
import { bytesToHex } from "./bytes.ts";
import { MAX_DER_BYTES } from "./limits.ts";
import type { Sec1Curve } from "./sec1.ts";

/** Strict DER unless reading historical Bitcoin signatures. */
export interface DerOptions {
  /** Ignore the sequence length, sign and extra padding as before BIP66. */
  readonly lax?: boolean;
}

/**
 * A P-521 scalar gets one bit in its first byte.
 * @param curve - The curve
 * @param value - Unsigned magnitude
 */
function checkWidth(curve: Sec1Curve, value: Uint8Array): void {
  const width = curve.digits / 2;
  const topBits = Number(curve.bits) - 8 * (width - 1);
  if (value.length > width || (value.length === width && (value[0] ?? 0) >= 2 ** topBits)) {
    throw new RangeError(`Signature integer exceeds ${curve.bits} bits on ${curve.name}`);
  }
}

/**
 * Only the two widest curves need a long sequence length.
 * @param bytes - Signature bytes
 * @param lax - Skip the length without trusting it
 * @returns {number} Offset of r's tag
 */
function sequenceStart(bytes: Uint8Array, lax: boolean): number {
  const [tag, length] = bytes;
  if (tag !== 0x30 || length === undefined) throw new RangeError("Expected a DER sequence");
  if (lax) return 2 + Math.max(0, length - 128);
  if (length < 128 && length === bytes.length - 2) return 2;
  if (length === 0x81 && bytes.length - 3 >= 128 && bytes[2] === bytes.length - 3) return 3;
  throw new RangeError("Invalid DER sequence length; omit any hash type byte");
}

/**
 * Pre-BIP66 signatures can spell short lengths the long way.
 * @param bytes - Signature bytes
 * @param offset - First length byte
 * @param lax - Accept long integer lengths
 * @returns {[number, number]} First content byte and length
 */
function integerLength(bytes: Uint8Array, offset: number, lax: boolean): [number, number] {
  const first = bytes[offset] ?? 0;
  if (first < 128) return [offset + 1, first];
  if (!lax) throw new RangeError("DER integer needs a short length");
  const start = offset + 1 + (first - 128);
  let length = 0;
  for (let i = offset + 1; i < start; i++) {
    length = length * 256 + (bytes[i] ?? 0);
    if (length > bytes.length) throw new RangeError("Truncated DER integer");
  }
  return [start, length];
}

/**
 * DER integers are signed. ECDSA's are never negative.
 * @param value - Nonempty integer contents
 */
function checkSign(value: Uint8Array): void {
  const [first, second] = value;
  if ((first ?? 0) >= 128) throw new RangeError("Negative DER integer");
  if (first === 0 && second !== undefined && second < 128) {
    throw new RangeError("Unnecessary leading zero in DER integer");
  }
}

/**
 * Read one unsigned magnitude without reducing it modulo n.
 * @param bytes - Signature bytes
 * @param offset - Integer tag
 * @param lax - Treat the contents as unsigned even without a sign byte
 * @returns {[Uint8Array, number]} Magnitude and next offset
 */
function readInteger(bytes: Uint8Array, offset: number, lax: boolean): [Uint8Array, number] {
  if (bytes[offset] !== 0x02) throw new RangeError("Expected a DER integer");
  const [start, length] = integerLength(bytes, offset + 1, lax);
  const end = start + length;
  if (length === 0 || end > bytes.length) throw new RangeError("Empty or truncated DER integer");
  const value = bytes.subarray(start, end);
  if (!lax) checkSign(value);
  let digits = 0;
  while (value[digits] === 0) digits++;
  return [digits === 0 ? value : value.subarray(digits), end];
}

/**
 * Read the encoding. `verify` checks the values.
 * @param curve - The curve
 * @param der - DER hex
 * @param options - Historical decoding rules
 * @returns {string} Fixed width r then s
 */
export function fromDer(curve: Sec1Curve, der: string, options: DerOptions): string {
  requireOptions(options, "fromDer(der, { lax })");
  const { lax = false } = options;
  if (typeof lax !== "boolean") throw new TypeError("lax must be a boolean");
  if (typeof der === "string" && der.length > MAX_DER_BYTES * 2) {
    throw new RangeError(`DER signature exceeds ${MAX_DER_BYTES} bytes`);
  }
  const bytes = readHex(
    der,
    undefined,
    "DER signature must be hex without 0x, two digits per byte",
  );
  const [r, next] = readInteger(bytes, sequenceStart(bytes, lax), lax);
  const [s, end] = readInteger(bytes, next, lax);
  if (!lax && end !== bytes.length) throw new RangeError("Trailing bytes after DER signature");
  checkWidth(curve, r);
  checkWidth(curve, s);
  return bytesToHex(r).padStart(curve.digits, "0") + bytesToHex(s).padStart(curve.digits, "0");
}

/**
 * Keep one zero for zero, or to protect the sign.
 * @param value - Fixed width unsigned integer
 * @returns {string} DER integer as hex
 */
function writeInteger(value: Uint8Array): string {
  let start = 0;
  while (start < value.length - 1 && value[start] === 0) start++;
  const sign = (value[start] ?? 0) >= 128 ? "00" : "";
  const digits = sign + bytesToHex(value.subarray(start));
  return `02${(digits.length / 2).toString(16).padStart(2, "0")}${digits}`;
}

/**
 * Write canonical DER without changing high s.
 * @param curve - The curve
 * @param signature - Compact hex
 * @returns {string} DER hex
 */
export function toDer(curve: Sec1Curve, signature: string): string {
  const bytes = readHex(
    signature,
    curve.digits,
    `Signature must be ${2 * curve.digits} hex digits without 0x, r then s`,
  );
  const r = bytes.subarray(0, curve.digits / 2);
  const s = bytes.subarray(curve.digits / 2);
  checkWidth(curve, r);
  checkWidth(curve, s);
  const body = writeInteger(r) + writeInteger(s);
  const length = body.length / 2;
  return `30${length >= 128 ? "81" : ""}${length.toString(16).padStart(2, "0")}${body}`;
}
