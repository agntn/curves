import { sha256, sha384, sha512 } from "@agntn/hashes/sha2";
import { describe, expect, it } from "vite-plus/test";
import * as secp256k1 from "../src/secp256k1.ts";
import * as p256 from "../src/p256.ts";
import * as p384 from "../src/p384.ts";
import * as p521 from "../src/p521.ts";
import * as brainpoolp256r1 from "../src/brainpoolp256r1.ts";
import * as brainpoolp384r1 from "../src/brainpoolp384r1.ts";
import * as brainpoolp512r1 from "../src/brainpoolp512r1.ts";
import { highS } from "./fixtures/ecdsa.ts";
import { p256Rfc6979 } from "./fixtures/p256.ts";
import { p384Rfc6979 } from "./fixtures/p384.ts";
import { p521Rfc6979 } from "./fixtures/p521.ts";
import { brainpoolP256r1Signature } from "./fixtures/brainpoolp256r1.ts";
import { brainpoolP384r1Signature } from "./fixtures/brainpoolp384r1.ts";
import { brainpoolP512r1Signature } from "./fixtures/brainpoolp512r1.ts";
import { derSignatures } from "./fixtures/der.ts";

const hashes = { sha256, sha384, sha512 };

function sample(
  vector: typeof p256Rfc6979 | typeof p384Rfc6979 | typeof p521Rfc6979,
  hash: keyof typeof hashes,
) {
  const item = vector.signatures.find((row) => row.hash === hash && row.message === "sample");
  if (!item) throw new Error(`Missing RFC 6979 sample for ${hash}`);
  const digest = Buffer.from(hashes[hash](Buffer.from(item.message))).toString("hex");
  return { signature: item.signature, publicKey: vector.publicKey, digest };
}

const vectors = [
  [secp256k1, derSignatures.secp256k1, highS],
  [p256, derSignatures.p256, sample(p256Rfc6979, "sha256")],
  [p384, derSignatures.p384, sample(p384Rfc6979, "sha384")],
  [p521, derSignatures.p521, sample(p521Rfc6979, "sha512")],
  [brainpoolp256r1, derSignatures.brainpoolp256r1, brainpoolP256r1Signature],
  [brainpoolp384r1, derSignatures.brainpoolp384r1, brainpoolP384r1Signature],
  [brainpoolp512r1, derSignatures.brainpoolp512r1, brainpoolP512r1Signature],
] as const;

const one = "01".padStart(64, "0");
const two = "02".padStart(64, "0");
const topBit = "80".padStart(64, "0");

describe("ECDSA signature encoding", () => {
  it("matches OpenSSL in both directions and feeds each curve's verifier", () => {
    for (const [curve, der, { signature, publicKey, digest }] of vectors) {
      const compact = curve.fromDer(der.toUpperCase());
      expect(compact).toBe(signature);
      expect(curve.toDer(signature.toUpperCase())).toBe(der);
      expect(curve.verify(compact, { publicKey, digest })).toBe(true);
    }
  });

  it("leaves the low-S decision to verify", () => {
    const compact = secp256k1.fromDer(derSignatures.secp256k1);
    expect(secp256k1.verify(compact, { ...highS, lowS: true })).toBe(false);
    expect(secp256k1.recoverPublicKey(compact, highS)).toBe(highS.publicKey);
  });

  it("keeps zero as one DER byte even though it cannot verify", () => {
    const zeros = "00".repeat(64);
    expect(secp256k1.toDer(zeros)).toBe("3006020100020100");
    expect(secp256k1.fromDer("3006020100020100")).toBe(zeros);
    expect(secp256k1.verify(zeros, highS)).toBe(false);
  });

  it("switches to long form at 128 bytes, not at a particular curve", () => {
    const s = "01".repeat(62);
    for (const [size, prefix] of [
      [61, "307f023d"],
      [62, "308180023e"],
    ] as const) {
      const r = "01".repeat(size);
      const der = `${prefix}${r}023e${s}`;
      const compact = r.padStart(132, "0") + s.padStart(132, "0");
      expect(p521.toDer(compact)).toBe(der);
      expect(p521.fromDer(der)).toBe(compact);
      const body = der.slice(prefix.length - 4);
      const length = (body.length / 2).toString(16);
      expect(() => p521.fromDer(`308200${length}${body}`)).toThrow(RangeError);
    }
  });

  it("allows a sign byte on an entire scalar, never an extra magnitude byte", () => {
    const magnitude = `80${"00".repeat(31)}`;
    const encoded = `3026022100${magnitude}020101`;
    expect(secp256k1.fromDer(encoded)).toBe(magnitude + one);
    expect(secp256k1.toDer(magnitude + one)).toBe(encoded);
    for (const der of [`3026022101${magnitude}020101`, `3026020101022101${magnitude}`]) {
      expect(() => secp256k1.fromDer(der)).toThrow(/256 bits/u);
      expect(() => secp256k1.fromDer(der, { lax: true })).toThrow(/256 bits/u);
    }
    const tooWide = `02${"00".repeat(65)}`;
    expect(() => p521.fromDer(`30470242${tooWide}020101`)).toThrow(/521 bits/u);
    expect(() => p521.toDer(tooWide + one.padStart(132, "0"))).toThrow(/521 bits/u);
  });

  it("only reads pre-BIP66 forms on request and always writes canonical DER", () => {
    for (const [der, compact, canonical] of [
      ["3006020180020101", topBit + one, "300702020080020101"],
      ["3006020101020180", one + topBit, "300702010102020080"],
      ["30080203000001020102", one + two, "3006020101020102"],
      ["300702010102020002", one + two, "3006020101020102"],
      ["308106020101020102", one + two, "3006020101020102"],
      ["3009028200010102810102", one + two, "3006020101020102"],
      ["3000020101020102", one + two, "3006020101020102"],
      ["30080201010201020000", one + two, "3006020101020102"],
      ["300602010102010201", one + two, "3006020101020102"],
    ] as const) {
      expect(() => secp256k1.fromDer(der), der).toThrow(RangeError);
      const decoded = secp256k1.fromDer(der, { lax: true });
      expect(decoded).toBe(compact);
      expect(secp256k1.toDer(decoded)).toBe(canonical);
    }
  });

  it("still needs a sequence with two complete, nonempty integers in lax mode", () => {
    for (const der of [
      "",
      "30",
      "30ff",
      "3106020101020102",
      "3006030101020102",
      "3006020101030102",
      "30050200020102",
      "30050201010200",
      "3006020101020202",
      "300602010102ff02",
      "300902840100000101020102",
      "0x3006020101020102",
      "300602010102010",
      "30060201010201zz",
    ]) {
      for (const lax of [true, false]) {
        expect(() => secp256k1.fromDer(der, { lax }), der).toThrow(RangeError);
      }
    }
  });

  it("refuses oversized inputs and compact signatures of the wrong shape", () => {
    const padded = `3006020101020102${"00".repeat(512)}`;
    expect(secp256k1.fromDer(padded, { lax: true })).toBe(one + two);
    expect(() => secp256k1.fromDer(`${padded}00`, { lax: true })).toThrow(/520 bytes/u);
    for (const compact of [one, one + two + "00", "gg".repeat(64), `0x${one}${two}`]) {
      expect(() => secp256k1.toDer(compact)).toThrow(/128 hex digits/u);
    }
  });

  it("does not turn a truthy typo into lax decoding", () => {
    for (const options of [true, null, { lax: "false" }]) {
      for (const der of ["", "3006020180020101"]) {
        expect(() => {
          Reflect.apply(secp256k1.fromDer, undefined, [der, options]);
        }).toThrow(TypeError);
      }
    }
  });
});
