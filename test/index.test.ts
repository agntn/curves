import { describe, expect, it } from "vite-plus/test";
import * as bip340 from "../src/bip340.ts";
import * as ed25519 from "../src/ed25519.ts";
import * as ed448 from "../src/ed448.ts";
import * as root from "../src/index.ts";
import * as p256 from "../src/p256.ts";
import * as p384 from "../src/p384.ts";
import * as p521 from "../src/p521.ts";
import * as brainpoolP256r1 from "../src/brainpoolp256r1.ts";
import * as brainpoolP384r1 from "../src/brainpoolp384r1.ts";
import * as brainpoolP512r1 from "../src/brainpoolp512r1.ts";
import * as ristretto255 from "../src/ristretto255.ts";
import * as secp256k1 from "../src/secp256k1.ts";
import * as sr25519 from "../src/sr25519.ts";
import manifest from "../package.json" with { type: "json" };

describe("@agntn/curves", () => {
  it("exports the version of the manifest", () => {
    expect(root.version).toBe(manifest.version);
  });

  it("keeps its public names, the generic curve code at the root", () => {
    expect(Object.keys(root).toSorted()).toEqual([
      "MAX_COUNTED_PRIME",
      "MAX_FILTERED_PRIME",
      "MAX_INTERVAL_TABLE",
      "MAX_LOG_ORDER",
      "MAX_ORDER_PRIME",
      "addPoints",
      "countPoints",
      "crt",
      "defineCurve",
      "determinant",
      "discreteLog",
      "discreteLogInInterval",
      "doublePoint",
      "invert",
      "isOnCurve",
      "isPrime",
      "jacobi",
      "liftX",
      "linearCongruence",
      "listPoints",
      "matrixRank",
      "mod",
      "multiplyPoint",
      "negatePoint",
      "nullspace",
      "pointOrder",
      "power",
      "solveLinearSystem",
      "squareRoot",
      "squareRootMod",
      "version",
    ]);
  });

  it("keeps secp256k1 in its own entry", () => {
    expect(Object.keys(secp256k1).toSorted()).toEqual([
      "INVALID_POINT",
      "addPoints",
      "addScalars",
      "convertPoint",
      "fromDer",
      "invertScalar",
      "isOnCurve",
      "liftX",
      "multiplyGenerator",
      "multiplyPoint",
      "multiplyScalars",
      "negatePoint",
      "recoverPublicKey",
      "secp256k1",
      "sign",
      "signingNonce",
      "subtractPoints",
      "subtractScalars",
      "toDer",
      "verify",
    ]);
  });

  it("keeps P-256 in its own entry, points and ECDSA", () => {
    expect(Object.keys(p256).toSorted()).toEqual([
      "INVALID_POINT",
      "addPoints",
      "convertPoint",
      "fromDer",
      "isOnCurve",
      "liftX",
      "multiplyGenerator",
      "multiplyPoint",
      "negatePoint",
      "p256",
      "recoverPublicKey",
      "sign",
      "signingNonce",
      "subtractPoints",
      "toDer",
      "verify",
    ]);
  });

  it("keeps P-384 in its own entry, with the same names as P-256", () => {
    expect(Object.keys(p384).toSorted()).toEqual(
      Object.keys(p256)
        .map((name) => (name === "p256" ? "p384" : name))
        .toSorted(),
    );
  });

  it("keeps P-521 in its own entry, with the same names as P-256", () => {
    expect(Object.keys(p521).toSorted()).toEqual(
      Object.keys(p256)
        .map((name) => (name === "p256" ? "p521" : name))
        .toSorted(),
    );
  });

  it("keeps brainpoolP256r1 in its own entry, with the same names as P-256", () => {
    expect(Object.keys(brainpoolP256r1).toSorted()).toEqual(
      Object.keys(p256)
        .map((name) => (name === "p256" ? "brainpoolP256r1" : name))
        .toSorted(),
    );
  });

  it("keeps brainpoolP384r1 in its own entry, with the same names as P-384", () => {
    expect(Object.keys(brainpoolP384r1).toSorted()).toEqual(
      Object.keys(p384)
        .map((name) => (name === "p384" ? "brainpoolP384r1" : name))
        .toSorted(),
    );
  });

  it("keeps brainpoolP512r1 in its own entry, with the same names as P-521", () => {
    expect(Object.keys(brainpoolP512r1).toSorted()).toEqual(
      Object.keys(p521)
        .map((name) => (name === "p521" ? "brainpoolP512r1" : name))
        .toSorted(),
    );
  });

  it("keeps BIP340 in its own entry", () => {
    expect(Object.keys(bip340)).toEqual(["getPublicKey", "sign", "verify"]);
  });

  it("keeps ed25519 in its own entry", () => {
    expect(Object.keys(ed25519).toSorted()).toEqual([
      "INVALID_POINT",
      "addPoints",
      "ed25519",
      "getPublicKey",
      "isIdentity",
      "isTorsionFree",
      "isValidPoint",
      "multiplyGenerator",
      "multiplyPoint",
      "negatePoint",
      "reduceScalar",
      "sign",
      "subtractPoints",
      "verify",
    ]);
  });

  it("keeps Ed448 in its own entry", () => {
    expect(Object.keys(ed448).toSorted()).toEqual(["ed448", "verify"]);
  });

  it("keeps ristretto255 and sr25519 in entries of their own", () => {
    expect(Object.keys(ristretto255).toSorted()).toEqual([
      "INVALID_POINT",
      "addPoints",
      "isValidPoint",
      "multiplyGenerator",
      "multiplyPoint",
      "negatePoint",
      "ristretto255",
      "subtractPoints",
    ]);
    expect(Object.keys(sr25519).toSorted()).toEqual([
      "INVALID_PUBLIC_KEY",
      "SIGNING_CONTEXT",
      "deriveHard",
      "deriveHardSeed",
      "derivePublic",
      "deriveSoft",
      "expandSeed",
      "getPublicKey",
      "sign",
      "verify",
    ]);
  });
});
