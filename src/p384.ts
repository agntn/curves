/** `@agntn/curves/p384`: SEC1 points and ECDSA, on NIST P-384 alone. */

export {
  addPoints,
  convertPoint,
  fromDer,
  INVALID_POINT,
  isOnCurve,
  liftX,
  multiplyGenerator,
  multiplyPoint,
  negatePoint,
  p384,
  recoverPublicKey,
  sign,
  signingNonce,
  subtractPoints,
  toDer,
  verify,
} from "./core/p384.ts";
export type {
  DerOptions,
  LiftedPoints,
  NonceHash,
  PointEncodingOptions,
  RecoverOptions,
  Scalar,
  Signature,
  SignOptions,
  VerifyOptions,
} from "./core/p384.ts";
