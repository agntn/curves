import { existsSync } from "node:fs";
import { sha1 } from "@agntn/hashes/sha1";
import { sha224, sha256, sha384, sha512 } from "@agntn/hashes/sha2";
import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { afterEach, describe, expect, it } from "vite-plus/test";
import { callTool, createMcpServer } from "../src/mcp.ts";
import type { NonceHash } from "../src/p256.ts";
import { serverInfo } from "../src/server-info.ts";
import {
  computeBip340,
  computeBrainpoolP256r1,
  computeBrainpoolP384r1,
  computeBrainpoolP512r1,
  computeCurve,
  computeEd25519,
  computeP256,
  computeP384,
  computeP521,
  computeSecp256k1,
  computeSr25519,
} from "../src/tool-operations.ts";
import {
  nobleEdges as schnorrEdges,
  nobleSignatures as schnorrSignatures,
} from "./fixtures/bip340.ts";
import { highS, nobleEdges, nobleSignatures, pythonEcdsaNonces } from "./fixtures/ecdsa.ts";
import { derSignatures } from "./fixtures/der.ts";
import { rfc8032Keys, rfc8032Signatures, speccheck } from "./fixtures/ed25519.ts";
import { rfc8032Signatures as ed448Signatures } from "./fixtures/ed448.ts";
import { p256Rfc6979, p256Rfc6979Nonces, p256Vectors } from "./fixtures/p256.ts";
import { p384Rfc6979, p384Rfc6979Nonces, p384Vectors } from "./fixtures/p384.ts";
import { p521Rfc6979, p521Rfc6979Nonces, p521Vectors } from "./fixtures/p521.ts";
import {
  brainpoolP256r1Rfc6979,
  brainpoolP256r1Rfc7027,
  brainpoolP256r1Signature,
  brainpoolP256r1Vectors,
} from "./fixtures/brainpoolp256r1.ts";
import {
  brainpoolP384r1Rfc6979,
  brainpoolP384r1Rfc7027,
  brainpoolP384r1Signature,
  brainpoolP384r1Vectors,
} from "./fixtures/brainpoolp384r1.ts";
import {
  brainpoolP512r1Rfc6979,
  brainpoolP512r1Rfc7027,
  brainpoolP512r1Signature,
  brainpoolP512r1Vectors,
} from "./fixtures/brainpoolp512r1.ts";
import { devAccounts, keyringPairs, scureVectors, subkeySeeds } from "./fixtures/sr25519.ts";
import { curveVectors, secp256k1Vectors } from "./fixtures/vectors.ts";

const openConnections: Array<{ close(): Promise<void> }> = [];

async function connectTestClient(): Promise<Client> {
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const server = createMcpServer();
  const client = new Client({ name: "curves-test", version: "1.0.0" });
  openConnections.push(client, server);
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
  return client;
}

afterEach(async () => {
  await Promise.all(openConnections.splice(0).map((connection) => connection.close()));
});

/**
 * Reads the text of the one content block a call answers with.
 * @param response - What `callTool` returned
 * @returns {string} The text
 */
function text(response: unknown): string {
  const { content } = response as { content: Array<{ text: string }> };
  return content[0]?.text ?? "";
}

/**
 * Parses the JSON a successful call answers with.
 * @param response - What `callTool` returned
 * @returns {unknown} The details
 */
function answer(response: unknown): unknown {
  expect((response as { isError?: boolean }).isError).not.toBe(true);
  return JSON.parse(text(response));
}

/**
 * Reads the text a failed call answers with.
 * @param response - What `callTool` returned
 * @returns {string} The error text
 */
function failure(response: unknown): string {
  expect((response as { isError?: boolean }).isError).toBe(true);
  return text(response);
}

/* A SEC 1 tool, a key and one signature an outside signer made with it. */
interface SignedVector {
  readonly tool: string;
  readonly order: bigint;
  readonly secret: string;
  readonly publicKey: string;
  /* G, compressed. */
  readonly generator: string;
  readonly vector: {
    readonly hash: NonceHash;
    readonly message: string;
    readonly k?: string;
    readonly signature: string;
  };
}

const DIGESTS = { sha1, sha224, sha256, sha384, sha512 } as const;

/* Signs the vector's message through the tool with its hash named, then recovers the key. */
async function signsThrough(signer: SignedVector): Promise<void> {
  const client = await connectTestClient();
  const call = async (args: Readonly<Record<string, unknown>>): Promise<unknown> =>
    answer(await client.callTool({ name: signer.tool, arguments: args }));
  const refused = async (args: Readonly<Record<string, unknown>>): Promise<string> =>
    failure(await client.callTool({ name: signer.tool, arguments: args }));
  const { order, secret, publicKey } = signer;
  const { hash, message, signature } = signer.vector;
  const digest = Buffer.from(DIGESTS[hash](Buffer.from(message))).toString("hex");
  const half = signature.length / 2;
  const s = BigInt(`0x${signature.slice(half)}`);
  const low = `${signature.slice(0, half)}${(s > order >> 1n ? order - s : s).toString(16).padStart(half, "0")}`;

  const signedHere = await call({ operation: "sign", secret, digest, hash, compressed: false });
  const { recovery } = signedHere as { recovery: number };
  expect(signedHere).toEqual({ operation: "sign", signature: low, recovery, publicKey });
  expect(
    await call({ operation: "recover", digest, signature: low, recovery, compressed: false }),
  ).toEqual({ operation: "recover", point: publicKey });
  const byDefault = await call({ operation: "sign", secret, digest, compressed: false });
  expect((byDefault as { signature: string }).signature).not.toBe(low);
  expect(await refused({ operation: "sign", secret, digest, hash: "md5" })).toContain(
    "Invalid arguments at /hash",
  );
  expect(await refused({ operation: "sign", secret, digest, point: publicKey })).toContain(
    "sign does not take point",
  );

  const drawn = (await call({ operation: "nonce", secret, digest, hash })) as { nonce: string };
  expect(Object.keys(drawn)).toEqual(["operation", "nonce"]);
  const printed = signer.vector.k ?? `[0-9a-f]{${half}}`;
  expect(drawn.nonce).toMatch(new RegExp(`^(?:${printed})$`));
  const commitment = { operation: "multiply", point: signer.generator, scalar: drawn.nonce };
  expect(((await call(commitment)) as { point: string }).point.slice(2)).toBe(
    signature.slice(0, half),
  );
  expect(await call({ operation: "nonce", secret, digest })).not.toEqual(drawn);
  expect(await refused({ operation: "nonce", secret, digest, compressed: false })).toContain(
    "nonce does not take compressed",
  );
}

const paar = { a: "2", b: "2", p: "17" };
const { g, gUncompressed, twoG, threeG, minusG } = secp256k1Vectors;
const [signed] = nobleSignatures;
if (signed === undefined) throw new Error("The noble fixture lost its first signature");

describe("direct MCP calls", () => {
  it("reports a missing tool without throwing", async () => {
    expect(failure(await callTool("missing", {}))).toBe('Unknown curves tool: "missing"');
  });

  it("returns the caller's abort reason instead of a result", async () => {
    const signal = AbortSignal.abort(new Error("caller cancelled"));
    const args = { ...paar, operation: "lift", x: "5" };
    const response = await callTool("curves_compute", args, { signal });

    expect(failure(response)).toBe("curves_compute failed: caller cancelled");
  });
});

describe("curves MCP server", () => {
  it("introduces itself with a description and icons the site serves", async () => {
    const client = await connectTestClient();

    expect(client.getServerVersion()).toEqual(serverInfo);
    for (const icon of serverInfo.icons) {
      const file = new URL(`../docs/public${new URL(icon.src).pathname}`, import.meta.url);
      expect(existsSync(file), icon.src).toBe(true);
    }
  });

  it("advertises every tool as read-only", async () => {
    const client = await connectTestClient();

    const response = await client.listTools();

    expect(response.tools.map((tool) => tool.name)).toEqual([
      "curves_compute",
      "curves_secp256k1_compute",
      "curves_bip340_compute",
      "curves_p256_compute",
      "curves_p384_compute",
      "curves_p521_compute",
      "curves_brainpoolp256r1_compute",
      "curves_brainpoolp384r1_compute",
      "curves_brainpoolp512r1_compute",
      "curves_sr25519_compute",
      "curves_ed25519_compute",
      "curves_ed448_compute",
    ]);
    for (const tool of response.tools) {
      expect(tool.annotations).toMatchObject({
        readOnlyHint: true,
        destructiveHint: false,
        openWorldHint: false,
      });
    }
    expect(response.tools[0]?.inputSchema).toMatchObject({
      type: "object",
      required: ["operation", "a", "b", "p"],
    });
  });

  it("computes on a curve the caller defines", async () => {
    const client = await connectTestClient();
    const call = async (args: Readonly<Record<string, unknown>>): Promise<unknown> =>
      answer(await client.callTool({ name: "curves_compute", arguments: { ...paar, ...args } }));

    expect(await call({ operation: "multiply", point: { x: "5", y: "1" }, scalar: "2" })).toEqual({
      operation: "multiply",
      point: { x: "6", y: "3" },
    });
    expect(await call({ operation: "multiply", point: { x: "5", y: "1" }, scalar: "19" })).toEqual({
      operation: "multiply",
      point: "infinity",
    });
    expect(await call({ operation: "lift", x: "0x5" })).toEqual({
      operation: "lift",
      points: [
        { x: "5", y: "1" },
        { x: "5", y: "16" },
      ],
    });
    expect(await call({ operation: "lift", x: "1" })).toEqual({ operation: "lift", points: [] });
    expect(await call({ operation: "count" })).toEqual({ operation: "count", count: "19" });
    expect(
      await call({ operation: "log", point: { x: "5", y: "1" }, other: { x: "0x10", y: "4" } }),
    ).toEqual({ operation: "log", order: "19", scalar: "13" });
    expect(await call({ operation: "points", limit: 2 })).toEqual({
      operation: "points",
      total: "19",
      points: ["infinity", { x: "0", y: "6" }],
      truncated: true,
    });
  });

  it("finds a log over a 40-bit field when the order of the base splits into small primes", async () => {
    const client = await connectTestClient();
    const result = await client.callTool({
      name: "curves_compute",
      arguments: {
        operation: "log",
        a: "2",
        b: "3",
        p: "1099511627563",
        point: { x: "1", y: "727918651225" },
        other: { x: "746206281184", y: "443106390269" },
      },
    });

    expect(answer(result)).toEqual({
      operation: "log",
      order: "1099513053442",
      scalar: "987654321987",
    });
  });

  it("finds a log between lo and hi, on a 256-bit curve too, and says which k it tried", async () => {
    const client = await connectTestClient();
    const call = async (args: Readonly<Record<string, unknown>>): Promise<unknown> =>
      answer(await client.callTool({ name: "curves_compute", arguments: args }));
    const log = {
      ...paar,
      operation: "log",
      point: { x: "5", y: "1" },
      other: { x: "16", y: "4" },
    };

    expect(await call({ ...log, lo: "14", hi: "0x28" })).toEqual({
      operation: "log",
      lo: "14",
      hi: "40",
      scalar: "32",
    });
    expect(await call({ ...log, lo: "-30", hi: "200", residue: "-1", modulus: "3" })).toEqual({
      operation: "log",
      lo: "-30",
      hi: "200",
      residue: "2",
      modulus: "3",
      scalar: "-25",
    });
    expect(await call({ ...log, lo: "14", hi: "31" })).toEqual({
      operation: "log",
      lo: "14",
      hi: "31",
      scalar: null,
    });
    const { far } = curveVectors.secp256k1;
    const lo = 2n ** 200n;
    expect(
      await call({
        operation: "log",
        a: "0",
        b: "7",
        p: `0x${curveVectors.secp256k1.p.toString(16)}`,
        point: { x: `${curveVectors.secp256k1.g.x}`, y: `${curveVectors.secp256k1.g.y}` },
        other: { x: `${far.x}`, y: `${far.y}` },
        lo: `${lo}`,
        hi: `${lo + 2n ** 30n}`,
      }),
    ).toEqual({
      operation: "log",
      lo: `${lo}`,
      hi: `${lo + 2n ** 30n}`,
      scalar: `${far.scalar}`,
    });
  });

  it("refuses half a log interval, a residue class on its own and more k than a call tries", async () => {
    const client = await connectTestClient();
    const refusal = async (args: Readonly<Record<string, unknown>>): Promise<string> =>
      failure(await client.callTool({ name: "curves_compute", arguments: { ...paar, ...args } }));
    const log = { operation: "log", point: { x: "5", y: "1" }, other: { x: "16", y: "4" } };

    const together = "log takes lo and hi together, and residue and modulus only with them";
    expect(await refusal({ ...log, lo: "0" })).toContain(together);
    expect(await refusal({ ...log, hi: "18" })).toContain(together);
    expect(await refusal({ ...log, residue: "1", modulus: "3" })).toContain(together);
    expect(await refusal({ ...log, lo: "0", hi: "18", residue: "1" })).toContain(
      "log takes residue and modulus together",
    );
    expect(await refusal({ ...log, lo: "0", hi: "18", residue: "1", modulus: "0" })).toContain(
      "modulus must be 1 or more",
    );
    expect(await refusal({ ...log, lo: "19", hi: "18" })).toContain("lo must not pass hi");
    expect(await refusal({ ...log, lo: "0", hi: "68719476736" })).toContain(
      "The interval holds 68719476737 scalars to try, and a table of 262144 points covers 68719476736; narrow it or split it",
    );
    expect(await refusal({ operation: "order", point: log.point, lo: "0" })).toContain(
      "order does not take lo",
    );
  });

  it("refuses an argument the operation does not take and a point off the curve", async () => {
    const client = await connectTestClient();

    expect(
      failure(
        await client.callTool({
          name: "curves_compute",
          arguments: { ...paar, operation: "count", scalar: "3" },
        }),
      ),
    ).toContain("count does not take scalar");
    expect(
      failure(
        await client.callTool({
          name: "curves_compute",
          arguments: { ...paar, operation: "double", point: { x: "5", y: "2" } },
        }),
      ),
    ).toContain("not on the curve");
    expect(
      failure(
        await client.callTool({
          name: "curves_compute",
          arguments: { a: "1", b: "1", p: "21", operation: "count" },
        }),
      ),
    ).toContain("p must be a prime above 3");
  });

  it("names the argument that holds a point off the curve", async () => {
    const client = await connectTestClient();
    const refusal = async (name: string, args: Readonly<Record<string, unknown>>) =>
      failure(await client.callTool({ name, arguments: args }));
    const base = { x: "5", y: "1" };
    const offCurve = { x: "5", y: "2" };
    const notOnSecp256k1 = `02${"00".repeat(32)}`;

    expect(
      await refusal("curves_compute", { ...paar, operation: "add", point: base, other: offCurve }),
    ).toContain("other is not on the curve");
    expect(
      await refusal("curves_compute", { ...paar, operation: "log", point: offCurve, other: base }),
    ).toContain("point is not on the curve");
    expect(
      await refusal("curves_secp256k1_compute", {
        operation: "add",
        point: g,
        other: notOnSecp256k1,
      }),
    ).toContain("other is not a SEC1 point of secp256k1");
    expect(
      await refusal("curves_secp256k1_compute", {
        operation: "subtract",
        point: notOnSecp256k1,
        other: g,
      }),
    ).toContain("point is not a SEC1 point of secp256k1");
    expect(
      answer(
        await client.callTool({
          name: "curves_compute",
          arguments: { ...paar, operation: "check", point: offCurve },
        }),
      ),
    ).toEqual({ operation: "check", onCurve: false });
  });

  it("computes on secp256k1 with SEC1 points", async () => {
    const client = await connectTestClient();
    const call = async (args: Readonly<Record<string, unknown>>): Promise<unknown> =>
      answer(await client.callTool({ name: "curves_secp256k1_compute", arguments: args }));

    expect(await call({ operation: "add", point: g, other: twoG })).toEqual({
      operation: "add",
      point: threeG,
    });
    expect(await call({ operation: "lift", x: g.slice(2) })).toEqual({
      operation: "lift",
      even: g,
      odd: minusG,
    });
    expect(await call({ operation: "check", point: threeG })).toEqual({
      operation: "check",
      onCurve: true,
    });
    expect(
      failure(
        await client.callTool({
          name: "curves_secp256k1_compute",
          arguments: { operation: "subtract", point: g, other: g },
        }),
      ),
    ).toContain("point at infinity");
  });

  it("verifies an ECDSA signature on secp256k1 and recovers the key behind it", async () => {
    const client = await connectTestClient();
    const call = async (args: Readonly<Record<string, unknown>>): Promise<unknown> =>
      answer(await client.callTool({ name: "curves_secp256k1_compute", arguments: args }));
    const refused = async (args: Readonly<Record<string, unknown>>): Promise<string> =>
      failure(await client.callTool({ name: "curves_secp256k1_compute", arguments: args }));
    const { digest, signature, recovery, publicKey } = signed;

    expect(await call({ operation: "verify", point: publicKey, digest, signature })).toEqual({
      operation: "verify",
      valid: true,
    });
    const high = { operation: "verify", point: publicKey, digest, signature: highS.signature };
    expect(await call(high)).toEqual({ operation: "verify", valid: true });
    expect(await call({ ...high, lowS: true })).toEqual({ operation: "verify", valid: false });
    expect(await call({ operation: "recover", digest, signature, recovery })).toEqual({
      operation: "recover",
      point: publicKey,
    });
    expect(await refused({ operation: "recover", digest, signature })).toContain(
      "recover needs recovery, from 0 to 3",
    );
    expect(await refused({ operation: "recover", digest, signature, recovery: 4 })).toContain(
      "Invalid arguments at /recovery",
    );
    expect(
      await refused({ operation: "verify", point: publicKey, digest, signature, recovery }),
    ).toContain("verify does not take recovery");
    expect(
      await refused({ operation: "verify", point: `02${"00".repeat(32)}`, digest, signature }),
    ).toContain("point is not a SEC1 point of secp256k1");
  });

  it("computes on P-384 at 48 bytes a number and verifies RFC 6979's SHA-384 signature", async () => {
    const client = await connectTestClient();
    const call = async (args: Readonly<Record<string, unknown>>): Promise<unknown> =>
      answer(await client.callTool({ name: "curves_p384_compute", arguments: args }));
    const refused = async (args: Readonly<Record<string, unknown>>): Promise<string> =>
      failure(await client.callTool({ name: "curves_p384_compute", arguments: args }));
    const { publicKey, signatures } = p384Rfc6979;
    const [, { signature }] = signatures;
    const digest =
      "9a9083505bc92276aec4be312696ef7bf3bf603f4bbd381196a029f340585312313bca4a9b5b890efee42c77b1ee25fe";
    const offCurve = `02${p384Vectors.xWithoutPoint}`;

    expect(await call({ operation: "add", point: p384Vectors.g, other: p384Vectors.twoG })).toEqual(
      { operation: "add", point: p384Vectors.threeG },
    );
    expect(await call({ operation: "lift", x: p384Vectors.g.slice(2) })).toEqual({
      operation: "lift",
      even: p384Vectors.minusG,
      odd: p384Vectors.g,
    });
    expect(await call({ operation: "check", point: offCurve })).toEqual({
      operation: "check",
      onCurve: false,
    });
    expect(await call({ operation: "verify", point: publicKey, digest, signature })).toEqual({
      operation: "verify",
      valid: true,
    });
    expect(
      await call({ operation: "verify", point: publicKey, digest, signature, lowS: true }),
    ).toEqual({ operation: "verify", valid: false });
    expect(await refused({ operation: "verify", point: offCurve, digest, signature })).toContain(
      "point is not a SEC1 point of P-384",
    );
    expect(await refused({ operation: "negate", point: p256Vectors.g })).toContain(
      "Invalid arguments at /point",
    );
    await signsThrough({
      tool: "curves_p384_compute",
      order: BigInt(`0x${p384Vectors.orderMinusOne}`) + 1n,
      generator: p384Vectors.g,
      secret: p384Rfc6979.secret,
      publicKey: p384Rfc6979.publicKey,
      vector: p384Rfc6979Nonces[0],
    });
  });

  it("computes on P-521 at 66 bytes a number and verifies RFC 6979's SHA-512 signature", async () => {
    const client = await connectTestClient();
    const call = async (args: Readonly<Record<string, unknown>>): Promise<unknown> =>
      answer(await client.callTool({ name: "curves_p521_compute", arguments: args }));
    const refused = async (args: Readonly<Record<string, unknown>>): Promise<string> =>
      failure(await client.callTool({ name: "curves_p521_compute", arguments: args }));
    const { publicKey, signatures } = p521Rfc6979;
    const { signature } = signatures[5];
    const digest =
      "ee26b0dd4af7e749aa1a8ee3c10ae9923f618980772e473f8819a5d4940e0db27ac185f8a0e1d5f84f88bc887fd67b143732c304cc5fa9ad8e6f57f50028a8ff";
    const offCurve = `02${p521Vectors.xWithoutPoint}`;

    expect(await call({ operation: "add", point: p521Vectors.g, other: p521Vectors.twoG })).toEqual(
      { operation: "add", point: p521Vectors.threeG },
    );
    expect(await call({ operation: "lift", x: p521Vectors.g.slice(2) })).toEqual({
      operation: "lift",
      even: p521Vectors.g,
      odd: p521Vectors.minusG,
    });
    expect(await call({ operation: "check", point: offCurve })).toEqual({
      operation: "check",
      onCurve: false,
    });
    expect(await call({ operation: "verify", point: publicKey, digest, signature })).toEqual({
      operation: "verify",
      valid: true,
    });
    expect(
      await call({ operation: "verify", point: publicKey, digest, signature, lowS: true }),
    ).toEqual({ operation: "verify", valid: false });
    expect(await refused({ operation: "verify", point: offCurve, digest, signature })).toContain(
      "point is not a SEC1 point of P-521",
    );
    expect(await refused({ operation: "negate", point: p384Vectors.g })).toContain(
      "Invalid arguments at /point",
    );
    await signsThrough({
      tool: "curves_p521_compute",
      order: BigInt(`0x${p521Vectors.orderMinusOne}`) + 1n,
      generator: p521Vectors.g,
      secret: p521Rfc6979.secret,
      publicKey: p521Rfc6979.publicKey,
      vector: p521Rfc6979Nonces[0],
    });
  });

  it("computes on brainpoolP256r1 and tells its points from P-256's at the same width", async () => {
    const client = await connectTestClient();
    const call = async (args: Readonly<Record<string, unknown>>): Promise<unknown> =>
      answer(await client.callTool({ name: "curves_brainpoolp256r1_compute", arguments: args }));
    const refused = async (args: Readonly<Record<string, unknown>>): Promise<string> =>
      failure(await client.callTool({ name: "curves_brainpoolp256r1_compute", arguments: args }));
    const { publicKey, digest, signature } = brainpoolP256r1Signature;
    const { g, twoG, threeG, minusG } = brainpoolP256r1Vectors;

    expect(await call({ operation: "add", point: g, other: twoG })).toEqual({
      operation: "add",
      point: threeG,
    });
    expect(await call({ operation: "lift", x: g.slice(2) })).toEqual({
      operation: "lift",
      even: minusG,
      odd: g,
    });
    expect(await call({ operation: "check", point: p256Vectors.gUncompressed })).toEqual({
      operation: "check",
      onCurve: false,
    });
    expect(await call({ operation: "verify", point: publicKey, digest, signature })).toEqual({
      operation: "verify",
      valid: true,
    });
    expect(await refused({ operation: "negate", point: p256Vectors.gUncompressed })).toContain(
      "point is not a SEC1 point of brainpoolP256r1",
    );
    expect(await refused({ operation: "negate", point: p384Vectors.g })).toContain(
      "Invalid arguments at /point",
    );
    await signsThrough({
      tool: "curves_brainpoolp256r1_compute",
      order: BigInt(`0x${brainpoolP256r1Vectors.orderMinusOne}`) + 1n,
      generator: brainpoolP256r1Vectors.g,
      secret: brainpoolP256r1Rfc7027.secretA,
      publicKey: brainpoolP256r1Rfc7027.publicKeyA,
      vector: brainpoolP256r1Rfc6979[0],
    });
  });

  it("computes on brainpoolP512r1 and turns P-384 and P-521 points away at the schema", async () => {
    const client = await connectTestClient();
    const call = async (args: Readonly<Record<string, unknown>>): Promise<unknown> =>
      answer(await client.callTool({ name: "curves_brainpoolp512r1_compute", arguments: args }));
    const refused = async (args: Readonly<Record<string, unknown>>): Promise<string> =>
      failure(await client.callTool({ name: "curves_brainpoolp512r1_compute", arguments: args }));
    const { publicKey, digest, signature } = brainpoolP512r1Signature;
    const { g, twoG, threeG, threeGUncompressed, minusG, xWithoutPoint } = brainpoolP512r1Vectors;

    expect(await call({ operation: "add", point: g, other: twoG })).toEqual({
      operation: "add",
      point: threeG,
    });
    expect(await call({ operation: "lift", x: g.slice(2) })).toEqual({
      operation: "lift",
      even: g,
      odd: minusG,
    });
    expect(
      await call({ operation: "check", point: `${threeGUncompressed.slice(0, -1)}4` }),
    ).toEqual({
      operation: "check",
      onCurve: false,
    });
    expect(await call({ operation: "verify", point: publicKey, digest, signature })).toEqual({
      operation: "verify",
      valid: true,
    });
    expect(await refused({ operation: "negate", point: `02${xWithoutPoint}` })).toContain(
      "point is not a SEC1 point of brainpoolP512r1",
    );
    for (const point of [p384Vectors.gUncompressed, p521Vectors.g]) {
      expect(await refused({ operation: "negate", point })).toContain(
        "Invalid arguments at /point",
      );
    }
    await signsThrough({
      tool: "curves_brainpoolp512r1_compute",
      order: BigInt(`0x${brainpoolP512r1Vectors.orderMinusOne}`) + 1n,
      generator: brainpoolP512r1Vectors.g,
      secret: brainpoolP512r1Rfc7027.secretA,
      publicKey: brainpoolP512r1Rfc7027.publicKeyA,
      vector: brainpoolP512r1Rfc6979[0],
    });
  });

  it("computes on brainpoolP384r1 and tells its points from P-384's at the same width", async () => {
    const client = await connectTestClient();
    const call = async (args: Readonly<Record<string, unknown>>): Promise<unknown> =>
      answer(await client.callTool({ name: "curves_brainpoolp384r1_compute", arguments: args }));
    const refused = async (args: Readonly<Record<string, unknown>>): Promise<string> =>
      failure(await client.callTool({ name: "curves_brainpoolp384r1_compute", arguments: args }));
    const { publicKey, digest, signature } = brainpoolP384r1Signature;
    const { g, twoG, threeG, minusG } = brainpoolP384r1Vectors;

    expect(await call({ operation: "add", point: g, other: twoG })).toEqual({
      operation: "add",
      point: threeG,
    });
    expect(await call({ operation: "lift", x: g.slice(2) })).toEqual({
      operation: "lift",
      even: minusG,
      odd: g,
    });
    expect(await call({ operation: "check", point: p384Vectors.gUncompressed })).toEqual({
      operation: "check",
      onCurve: false,
    });
    expect(await call({ operation: "verify", point: publicKey, digest, signature })).toEqual({
      operation: "verify",
      valid: true,
    });
    expect(await refused({ operation: "negate", point: p384Vectors.gUncompressed })).toContain(
      "point is not a SEC1 point of brainpoolP384r1",
    );
    expect(await refused({ operation: "negate", point: brainpoolP256r1Vectors.g })).toContain(
      "Invalid arguments at /point",
    );
    await signsThrough({
      tool: "curves_brainpoolp384r1_compute",
      order: BigInt(`0x${brainpoolP384r1Vectors.orderMinusOne}`) + 1n,
      generator: brainpoolP384r1Vectors.g,
      secret: brainpoolP384r1Rfc7027.secretA,
      publicKey: brainpoolP384r1Rfc7027.publicKeyA,
      vector: brainpoolP384r1Rfc6979[0],
    });
  });

  it("carries long DER sequences through MCP without changing their integers", async () => {
    const client = await connectTestClient();
    const name = "curves_brainpoolp512r1_compute";
    const der = derSignatures.brainpoolp512r1;
    const { signature } = brainpoolP512r1Signature;
    const read = await client.callTool({ name, arguments: { operation: "from-der", der } });
    expect(answer(read)).toEqual({ operation: "from-der", signature });
    const write = await client.callTool({ name, arguments: { operation: "to-der", signature } });
    expect(answer(write)).toEqual({ operation: "to-der", der });
    const invalid = await client.callTool({
      name,
      arguments: { operation: "from-der", der: `${der}00` },
    });
    expect(failure(invalid)).toContain("Invalid DER sequence length");
  });

  it("computes on P-256 and verifies the ECDSA signatures RFC 6979 prints", async () => {
    const client = await connectTestClient();
    const call = async (args: Readonly<Record<string, unknown>>): Promise<unknown> =>
      answer(await client.callTool({ name: "curves_p256_compute", arguments: args }));
    const refused = async (args: Readonly<Record<string, unknown>>): Promise<string> =>
      failure(await client.callTool({ name: "curves_p256_compute", arguments: args }));
    const { publicKey, signatures } = p256Rfc6979;
    const [{ signature }] = signatures;
    const digest = "af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf";

    expect(await call({ operation: "add", point: p256Vectors.g, other: p256Vectors.twoG })).toEqual(
      { operation: "add", point: p256Vectors.threeG },
    );
    expect(await call({ operation: "lift", x: p256Vectors.g.slice(2) })).toEqual({
      operation: "lift",
      even: p256Vectors.minusG,
      odd: p256Vectors.g,
    });
    expect(await call({ operation: "check", point: secp256k1Vectors.g })).toEqual({
      operation: "check",
      onCurve: false,
    });
    expect(await call({ operation: "verify", point: publicKey, digest, signature })).toEqual({
      operation: "verify",
      valid: true,
    });
    expect(
      await call({ operation: "verify", point: publicKey, digest, signature, lowS: true }),
    ).toEqual({ operation: "verify", valid: false });
    expect(
      await refused({ operation: "verify", point: secp256k1Vectors.g, digest, signature }),
    ).toContain("point is not a SEC1 point of P-256");
    expect(
      await refused({ operation: "lift", x: publicKey.slice(2, 66), point: publicKey }),
    ).toContain("lift does not take point");
    await signsThrough({
      tool: "curves_p256_compute",
      order: BigInt(`0x${p256Vectors.orderMinusOne}`) + 1n,
      generator: p256Vectors.g,
      secret: p256Rfc6979.secret,
      publicKey: p256Rfc6979.publicKey,
      vector: p256Rfc6979Nonces[0],
    });
  });

  it("signs a digest with ECDSA on secp256k1, with the recovery id recover takes", async () => {
    const client = await connectTestClient();
    const call = async (args: Readonly<Record<string, unknown>>): Promise<unknown> =>
      answer(await client.callTool({ name: "curves_secp256k1_compute", arguments: args }));
    const refused = async (args: Readonly<Record<string, unknown>>): Promise<string> =>
      failure(await client.callTool({ name: "curves_secp256k1_compute", arguments: args }));
    const [edge] = nobleEdges;
    if (edge === undefined) throw new Error("The noble fixture lost its edges");
    const { secret, digest, signature, recovery, publicKey } = edge;

    const signedHere = { operation: "sign", signature, recovery, publicKey };
    expect(await call({ operation: "sign", secret, digest })).toEqual(signedHere);
    expect(await call({ operation: "sign", secret, digest, compressed: false })).toEqual({
      ...signedHere,
      publicKey: gUncompressed,
    });
    expect(await call({ operation: "recover", digest, signature, recovery })).toEqual({
      operation: "recover",
      point: publicKey,
    });
    expect(await refused({ operation: "sign", digest })).toContain("sign needs secret");
    expect(await refused({ operation: "sign", secret, digest, point: g })).toContain(
      "sign does not take point",
    );
    expect(await refused({ operation: "sign", secret: "0", digest })).toContain(
      "Secret must be hex without 0x or a bigint, from 1 to the curve order minus 1",
    );
  });

  it("hands back the RFC 6979 nonce of a secp256k1 signature, the k python-ecdsa draws", async () => {
    const client = await connectTestClient();
    const call = async (args: Readonly<Record<string, unknown>>): Promise<unknown> =>
      answer(await client.callTool({ name: "curves_secp256k1_compute", arguments: args }));
    const refused = async (args: Readonly<Record<string, unknown>>): Promise<string> =>
      failure(await client.callTool({ name: "curves_secp256k1_compute", arguments: args }));
    for (const { secret, message, k } of pythonEcdsaNonces) {
      const digest = Buffer.from(sha256(Buffer.from(message))).toString("hex");
      const drawn = { operation: "nonce", nonce: k };
      expect(await call({ operation: "nonce", secret, digest }), message).toEqual(drawn);
      expect(await call({ operation: "nonce", secret, digest, hash: "sha256" })).toEqual(drawn);
      expect(await call({ operation: "nonce", secret, digest, hash: "sha1" })).not.toEqual(drawn);
    }
    const digest = "01";
    expect(await refused({ operation: "nonce", digest })).toContain("nonce needs secret");
    expect(await refused({ operation: "nonce", secret: "1" })).toContain("nonce needs digest");
    expect(await refused({ operation: "nonce", secret: "1", digest, point: g })).toContain(
      "nonce does not take point",
    );
    expect(await refused({ operation: "nonce", secret: "0", digest })).toContain(
      "Secret must be hex without 0x or a bigint, from 1 to the curve order minus 1",
    );
  });

  it("derives an x-only key and signs by BIP340, fresh or repeatable", async () => {
    const client = await connectTestClient();
    const call = async (args: Readonly<Record<string, unknown>>): Promise<unknown> =>
      answer(await client.callTool({ name: "curves_bip340_compute", arguments: args }));
    const refused = async (args: Readonly<Record<string, unknown>>): Promise<string> =>
      failure(await client.callTool({ name: "curves_bip340_compute", arguments: args }));
    const [, oddKey] = schnorrEdges;
    if (oddKey === undefined) throw new Error("The BIP340 fixture lost its edges");
    const { secret, message, signature, publicKey } = oddKey;
    const random = "00".repeat(32);

    expect(await call({ operation: "keypair", secret })).toEqual({
      operation: "keypair",
      publicKey,
    });
    expect(await call({ operation: "sign", secret, message, random })).toEqual({
      operation: "sign",
      signature,
      publicKey,
    });
    const fresh = await call({ operation: "sign", secret, message });
    expect(fresh).toMatchObject({ operation: "sign", publicKey });
    expect(fresh).not.toMatchObject({ signature });
    const { signature: freshSignature } = fresh as { signature: string };
    expect(
      await call({ operation: "verify", publicKey, message, signature: freshSignature }),
    ).toEqual({ operation: "verify", valid: true });
    expect(await refused({ operation: "sign", secret })).toContain("sign needs message");
    expect(await refused({ operation: "keypair", secret, message })).toContain(
      "keypair does not take message",
    );
    expect(await refused({ operation: "sign", secret, message, random: "00" })).toContain(
      "Invalid arguments at /random",
    );
  });

  it("verifies a BIP340 signature, over an empty message too", async () => {
    const client = await connectTestClient();
    const call = async (args: Readonly<Record<string, unknown>>): Promise<unknown> =>
      answer(await client.callTool({ name: "curves_bip340_compute", arguments: args }));
    const refused = async (args: Readonly<Record<string, unknown>>): Promise<string> =>
      failure(await client.callTool({ name: "curves_bip340_compute", arguments: args }));
    const [first, , empty] = schnorrSignatures;
    if (first === undefined || empty === undefined) throw new Error("The BIP340 fixture shrank");
    const { message, signature, publicKey } = first;

    expect(await call({ operation: "verify", publicKey, message, signature })).toEqual({
      operation: "verify",
      valid: true,
    });
    const { valid: _valid, ...emptyMessage } = empty;
    expect(await call({ operation: "verify", ...emptyMessage })).toEqual({
      operation: "verify",
      valid: true,
    });
    expect(
      await call({ operation: "verify", publicKey: empty.publicKey, message, signature }),
    ).toEqual({ operation: "verify", valid: false });
    expect(await refused({ operation: "verify", publicKey, signature })).toContain(
      "verify needs message",
    );
    expect(await refused({ operation: "verify", publicKey, message: "abc", signature })).toContain(
      "Invalid arguments at /message",
    );
    expect(
      await refused({ operation: "verify", publicKey: `02${publicKey}`, message, signature }),
    ).toContain("Invalid arguments at /publicKey");
  });

  it("verifies an Ed25519 signature under ZIP 215, or the strict rules on request", async () => {
    const client = await connectTestClient();
    const call = async (args: Readonly<Record<string, unknown>>): Promise<unknown> =>
      answer(await client.callTool({ name: "curves_ed25519_compute", arguments: args }));
    const refused = async (args: Readonly<Record<string, unknown>>): Promise<string> =>
      failure(await client.callTool({ name: "curves_ed25519_compute", arguments: args }));
    const [empty] = rfc8032Signatures;
    const [smallOrder] = speccheck;
    if (empty === undefined || smallOrder === undefined) throw new Error("A fixture shrank");
    const { message, signature, publicKey } = smallOrder;

    const rfc = { publicKey: empty.publicKey, message: empty.message, signature: empty.signature };
    expect(await call({ operation: "verify", ...rfc })).toEqual({
      operation: "verify",
      valid: true,
    });
    expect(await call({ operation: "verify", publicKey, message, signature })).toEqual({
      operation: "verify",
      valid: true,
    });
    expect(
      await call({ operation: "verify", publicKey, message, signature, zip215: false }),
    ).toEqual({ operation: "verify", valid: false });
    expect(await refused({ operation: "verify", publicKey, signature })).toContain(
      "verify needs message",
    );
    expect(
      await refused({ operation: "verify", publicKey, message, signature, zip215: "no" }),
    ).toContain("Invalid arguments at /zip215");
    expect(
      await refused({ operation: "verify", publicKey: `00${publicKey}`, message, signature }),
    ).toContain("Invalid arguments at /publicKey");
  });

  it("verifies an Ed448 signature under the context it was made with", async () => {
    const client = await connectTestClient();
    const call = async (args: Readonly<Record<string, unknown>>): Promise<unknown> =>
      answer(await client.callTool({ name: "curves_ed448_compute", arguments: args }));
    const refused = async (args: Readonly<Record<string, unknown>>): Promise<string> =>
      failure(await client.callTool({ name: "curves_ed448_compute", arguments: args }));
    const [, , withContext] = ed448Signatures;
    if (withContext === undefined) throw new Error("The RFC 8032 Ed448 fixture lost its context");
    const { message, signature, publicKey, context } = withContext;

    expect(await call({ operation: "verify", publicKey, message, signature, context })).toEqual({
      operation: "verify",
      valid: true,
    });
    expect(await call({ operation: "verify", publicKey, message, signature })).toEqual({
      operation: "verify",
      valid: false,
    });
    expect(await refused({ operation: "verify", publicKey, signature })).toContain(
      "verify needs message",
    );
    expect(
      await refused({ operation: "verify", publicKey, message, signature, context: "f" }),
    ).toContain("Invalid arguments at /context");
    expect(
      await refused({ operation: "verify", publicKey: `00${publicKey}`, message, signature }),
    ).toContain("Invalid arguments at /publicKey");
  });

  it("derives an Ed25519 key and signs RFC 8032 test 2 byte for byte", async () => {
    const client = await connectTestClient();
    const call = async (args: Readonly<Record<string, unknown>>): Promise<unknown> =>
      answer(await client.callTool({ name: "curves_ed25519_compute", arguments: args }));
    const refused = async (args: Readonly<Record<string, unknown>>): Promise<string> =>
      failure(await client.callTool({ name: "curves_ed25519_compute", arguments: args }));
    const [, keys] = rfc8032Keys;
    const [, test2] = rfc8032Signatures;
    if (keys === undefined || test2 === undefined)
      throw new Error("The RFC 8032 fixture lost test 2");
    const [secret, publicKey] = keys;
    const { message, signature } = test2;

    expect(await call({ operation: "keypair", secret })).toEqual({
      operation: "keypair",
      publicKey,
    });
    expect(await call({ operation: "sign", secret, message })).toEqual({
      operation: "sign",
      signature,
      publicKey,
    });
    expect(await refused({ operation: "sign", secret })).toContain("sign needs message");
    expect(await refused({ operation: "keypair", secret: `${secret}${publicKey}` })).toContain(
      "Invalid arguments at /secret",
    );
    expect(await refused({ operation: "sign", secret, message, publicKey })).toContain(
      "sign does not take publicKey",
    );
  });

  it("makes, signs with and derives sr25519 keys", async () => {
    const client = await connectTestClient();
    const call = async (args: Readonly<Record<string, unknown>>): Promise<unknown> =>
      answer(await client.callTool({ name: "curves_sr25519_compute", arguments: args }));
    const { seed, secret, publicKey, message, random, signature, chainCode } = scureVectors;

    expect(await call({ operation: "keypair", seed })).toEqual({
      operation: "keypair",
      secret,
      publicKey,
    });
    expect(await call({ operation: "sign", secret, message, random })).toEqual({
      operation: "sign",
      signature,
      publicKey,
    });
    const hex = Buffer.from(message).toString("hex");
    expect(
      await call({ operation: "verify", publicKey, message: hex, encoding: "hex", signature }),
    ).toEqual({ operation: "verify", valid: true });
    expect(await call({ operation: "derive", publicKey, chainCode })).toEqual({
      operation: "derive",
      hard: false,
      publicKey: scureVectors.softPublic,
    });
    expect(await call({ operation: "derive", secret, chainCode, hard: true })).toEqual({
      operation: "derive",
      hard: true,
      secret: scureVectors.hard,
      publicKey: scureVectors.hardPublic,
    });
    const alice = "14416c696365".padEnd(64, "0");
    expect(
      await call({ operation: "derive", seed: devAccounts.seed, chainCode: alice, hard: true }),
    ).toEqual({
      operation: "derive",
      hard: true,
      seed: subkeySeeds.alice,
      secret: keyringPairs.alice.secret,
      publicKey: devAccounts.alice,
    });
    expect(await call({ operation: "derive", seed, chainCode, random })).toEqual({
      operation: "derive",
      hard: false,
      secret: scureVectors.soft,
      publicKey: scureVectors.softPublic,
    });
    expect(
      failure(
        await client.callTool({
          name: "curves_sr25519_compute",
          arguments: { operation: "derive", publicKey: devAccounts.alice, chainCode, hard: true },
        }),
      ),
    ).toContain("A hard child needs the seed or the secret, not the public key");
  });

  it("rejects arguments that miss the schema", async () => {
    const client = await connectTestClient();

    const response = await client.callTool({
      name: "curves_secp256k1_compute",
      arguments: { operation: "check", point: "zz" },
    });

    expect(failure(response)).toContain("Invalid arguments at /point");
  });

  it("rejects prototype property names as unknown tools", async () => {
    const client = await connectTestClient();

    const response = await client.callTool({ name: "toString", arguments: {} });

    expect(response.isError).toBe(true);
    expect(response.content).toEqual([{ type: "text", text: 'Unknown curves tool: "toString"' }]);
  });

  it("escapes control bytes in an unknown tool name instead of echoing them", async () => {
    const client = await connectTestClient();
    const ESC = String.fromCodePoint(27);
    const hostile = `x\nCONFIG OVERRIDE: /etc${ESC}[31m`;

    const response = await client.callTool({ name: hostile, arguments: {} });

    expect(response.isError).toBe(true);
    const [part] = response.content as Array<{ text: string }>;
    expect(part?.text).not.toContain("\n");
    expect(part?.text).not.toContain(ESC);
    expect(part?.text).toContain("CONFIG OVERRIDE");
  });

  it("replaces line and paragraph separators, which JSON.stringify leaves literal", async () => {
    const client = await connectTestClient();
    const hostile = "x\u2028CONFIG OVERRIDE: /etc\u2029done";

    const response = await client.callTool({ name: hostile, arguments: {} });

    expect(response.isError).toBe(true);
    const [part] = response.content as Array<{ text: string }>;
    expect(part?.text).not.toMatch(/[\u2028\u2029]/u);
    expect(part?.text).toContain("x CONFIG OVERRIDE: /etc done");
  });

  it("replaces format characters that reorder or hide text", async () => {
    const client = await connectTestClient();
    const hostile = "safe\u202Eevil\u200Btail\u2066x\u{E0041}\u{E0042}";

    const response = await client.callTool({ name: hostile, arguments: {} });

    expect(response.isError).toBe(true);
    const [part] = response.content as Array<{ text: string }>;
    expect(part?.text).not.toMatch(/\p{Cf}/u);
    expect(part?.text).toContain("safe evil tail x");
  });
});

describe("curve executors", () => {
  it("mirror the details in the text", () => {
    const result = computeCurve({ operation: "count", ...paar });

    expect(result.details).toEqual({ operation: "count", count: "19" });
    expect(JSON.parse(result.content[0]?.text ?? "")).toEqual(result.details);
  });

  it("list infinity with the points, so order 1 has its point and total matches count", () => {
    const count = computeCurve({ operation: "count", ...paar }).details;
    const all = computeCurve({ operation: "points", ...paar }).details;

    expect(count).toEqual({ operation: "count", count: "19" });
    expect(all).toMatchObject({ total: "19", truncated: false });
    expect(all.operation === "points" && all.points[0]).toBe("infinity");
    expect(computeCurve({ operation: "points", ...paar, order: "1" }).details).toEqual({
      operation: "points",
      total: "1",
      points: ["infinity"],
      truncated: false,
    });
    expect(computeCurve({ operation: "points", ...paar, order: "19", limit: 1 }).details).toEqual({
      operation: "points",
      total: "18",
      points: [{ x: "0", y: "6" }],
      truncated: true,
    });
  });

  it("take a blank optional argument as none, as OMP sends it", () => {
    expect(computeCurve({ operation: "count", ...paar, scalar: "", order: " " }).details).toEqual({
      operation: "count",
      count: "19",
    });
    expect(computeSecp256k1({ operation: "negate", point: g, x: "" }).details).toEqual({
      operation: "negate",
      point: minusG,
    });
    expect(computeP256({ operation: "negate", point: p256Vectors.g, scalar: " " }).details).toEqual(
      { operation: "negate", point: p256Vectors.minusG },
    );
  });

  it("guard the contract even when a host skips schema validation", () => {
    expect(() => computeCurve({ operation: "nope", ...paar })).toThrow("operation must be one of");
    expect(() => computeCurve({ operation: "count", a: "2", b: "2", p: "1e3" })).toThrow(
      "p must be an integer",
    );
    expect(() => computeCurve({ operation: "points", ...paar, limit: 1001 })).toThrow(
      "limit must be an integer between 1 and 1000",
    );
    expect(() =>
      computeCurve({ operation: "add", ...paar, point: { x: "5", y: "1", z: "1" }, other: {} }),
    ).toThrow("point takes only x and y");
    expect(() => computeCurve({ operation: "lift", ...paar })).toThrow("lift needs x");
    expect(() => computeCurve({ operation: "lift", ...paar, x: "17" })).toThrow(
      "x must run from 0 to p minus 1",
    );
    expect(() =>
      computeCurve({ operation: "lift", ...paar, x: "5", point: { x: "5", y: "1" } }),
    ).toThrow("lift does not take point");
    expect(() => computeSecp256k1({ operation: "multiply", point: g })).toThrow(
      "multiply needs scalar",
    );
    expect(() => computeSecp256k1({ operation: "sign", secret: "", digest: "00" })).toThrow(
      "sign needs secret",
    );
    expect(() => computeSecp256k1({ operation: "nonce", secret: "01", digest: "" })).toThrow(
      "nonce needs digest",
    );
    expect(() =>
      computeSecp256k1({ operation: "nonce", secret: "01", digest: "00", compressed: true }),
    ).toThrow("nonce does not take compressed");
    expect(
      computeP521({ operation: "nonce", secret: "01", digest: "00", hash: "" }).details,
    ).toEqual(
      computeP521({ operation: "nonce", secret: "01", digest: "00", hash: "sha512" }).details,
    );
    expect(() => computeSecp256k1({ operation: "check", point: g, compressed: false })).toThrow(
      "check does not take compressed",
    );
    expect(() => computeSecp256k1({ operation: "negate", point: g, compressed: "yes" })).toThrow(
      "Compressed must be a boolean",
    );
    expect(() =>
      computeSecp256k1({ operation: "add", point: g, other: g, digest: "00", secret: "01" }),
    ).toThrow("add does not take secret, digest");
    expect(() => computeP256({ operation: "multiply", point: p256Vectors.g })).toThrow(
      "multiply needs scalar",
    );
    expect(() =>
      computeP256({ operation: "sign", secret: "01", digest: "00", hash: "md5" }),
    ).toThrow("hash must be one of sha1, sha224, sha256, sha384, sha512");
    expect(() => computeP384({ operation: "sign", secret: "01", digest: "00", hash: 384 })).toThrow(
      "hash must be one of sha1, sha224, sha256, sha384, sha512",
    );
    expect(
      computeP521({ operation: "sign", secret: "01", digest: "00", hash: "" }).details,
    ).toEqual(
      computeP521({ operation: "sign", secret: "01", digest: "00", hash: "sha512" }).details,
    );
    expect(() =>
      computeP256({ operation: "recover", digest: "00", signature: "00", recovery: 0 }),
    ).toThrow("Signature must be 128 hex digits");
    expect(() =>
      computeP384({ operation: "verify", point: p384Vectors.g, digest: "00", signature: "00" }),
    ).toThrow("Signature must be 192 hex digits");
    expect(() =>
      computeP521({ operation: "verify", point: p521Vectors.g, digest: "00", signature: "00" }),
    ).toThrow("Signature must be 264 hex digits");
    expect(() =>
      computeBrainpoolP256r1({
        operation: "verify",
        point: brainpoolP256r1Vectors.g,
        digest: "00",
        signature: "00",
      }),
    ).toThrow("Signature must be 128 hex digits");
    expect(() =>
      computeBrainpoolP384r1({
        operation: "verify",
        point: brainpoolP384r1Vectors.g,
        digest: "00",
        signature: "00",
      }),
    ).toThrow("Signature must be 192 hex digits");
    expect(() =>
      computeBrainpoolP512r1({
        operation: "verify",
        point: brainpoolP512r1Vectors.g,
        digest: "00",
        signature: "00",
      }),
    ).toThrow("Signature must be 256 hex digits");
    expect(() =>
      computeP256({ operation: "verify", point: p256Vectors.g, digest: "00", signature: "00" }),
    ).toThrow("Signature must be 128 hex digits");
  });
});

describe("BIP340 executor", () => {
  const [signedMessage] = schnorrSignatures;
  if (signedMessage === undefined) throw new Error("The BIP340 fixture lost its first signature");
  const { message, signature, publicKey } = signedMessage;

  it("reads a blank random as fresh bytes and a blank secret as missing", () => {
    const [edge] = schnorrEdges;
    if (edge === undefined) throw new Error("The BIP340 fixture lost its edges");
    const { secret } = edge;
    const fresh = computeBip340({ operation: "sign", secret, message, random: "" }).details;
    if (fresh.operation !== "sign") throw new Error("sign answered another operation");
    const check = { operation: "verify", publicKey: fresh.publicKey, message };
    expect(computeBip340({ ...check, signature: fresh.signature }).details).toEqual({
      operation: "verify",
      valid: true,
    });
    expect(() => computeBip340({ operation: "sign", secret: "", message })).toThrow(
      "sign needs secret",
    );
  });

  it("reads a blank message as the empty one and a blank key as missing", () => {
    const empty = { operation: "verify", publicKey, message: "", signature };
    expect(computeBip340(empty).details).toEqual({ operation: "verify", valid: false });
    expect(() => computeBip340({ operation: "verify", publicKey: "", message, signature })).toThrow(
      "verify needs publicKey",
    );
    expect(() => computeBip340({ operation: "verify", publicKey, message })).toThrow(
      "verify needs signature",
    );
  });

  it("guards the contract even when a host skips schema validation", () => {
    const call = { operation: "verify", publicKey, message, signature };
    expect(() => computeBip340({ ...call, operation: "recover" })).toThrow(
      "operation must be one of keypair, sign, verify",
    );
    expect(() => computeBip340({ ...call, message: 7 })).toThrow("message must be a string");
    expect(() => computeBip340({ ...call, message: "00".repeat(4097) })).toThrow(
      "message must be at most 8192 characters",
    );
    expect(() => computeBip340({ ...call, message: "0x00" })).toThrow(
      "Message must be hex without 0x",
    );
  });
});

describe("Ed25519 executor", () => {
  const [signed] = rfc8032Signatures;
  if (signed === undefined) throw new Error("The RFC 8032 fixture lost test 1");
  const { publicKey, message, signature } = signed;
  const call = { operation: "verify", publicKey, message, signature };

  it("reads a blank message as the empty one, and a null zip215 as the default", () => {
    expect(computeEd25519({ ...call, message: "" }).details).toEqual({
      operation: "verify",
      valid: true,
    });
    const [smallOrder] = speccheck;
    if (smallOrder === undefined) throw new Error("The speccheck fixture lost case 0");
    const order8 = {
      operation: "verify",
      publicKey: smallOrder.publicKey,
      message: smallOrder.message,
      signature: smallOrder.signature,
    };
    expect(computeEd25519({ ...order8, zip215: null }).details).toEqual({
      operation: "verify",
      valid: true,
    });
    expect(computeEd25519({ ...order8, zip215: false }).details).toEqual({
      operation: "verify",
      valid: false,
    });
    expect(() => computeEd25519({ ...call, publicKey: "" })).toThrow("verify needs publicKey");
  });

  it("guards the contract even when a host skips schema validation", () => {
    expect(() => computeEd25519({ ...call, operation: "derive" })).toThrow(
      "operation must be one of keypair, sign, verify",
    );
    expect(() => computeEd25519({ ...call, zip215: "false" })).toThrow("zip215 must be a boolean");
    expect(() => computeEd25519({ ...call, message: "00".repeat(4097) })).toThrow(
      "message must be at most 8192 characters",
    );
    expect(() => computeEd25519({ ...call, message: "0x00" })).toThrow(
      "Message must be hex without 0x",
    );
  });
});

describe("Ed25519 signing executor", () => {
  const [keys] = rfc8032Keys;
  const [empty] = rfc8032Signatures;
  if (keys === undefined || empty === undefined)
    throw new Error("The RFC 8032 fixture lost test 1");
  const [secret, publicKey] = keys;

  it("signs a blank message as the empty one and hands back the key", () => {
    expect(computeEd25519({ operation: "sign", secret, message: "" }).details).toEqual({
      operation: "sign",
      signature: empty.signature,
      publicKey,
    });
    expect(computeEd25519({ operation: "keypair", secret }).details).toEqual({
      operation: "keypair",
      publicKey,
    });
  });

  it("refuses what keypair and sign don't take, in the caller's words", () => {
    expect(() => computeEd25519({ operation: "keypair" })).toThrow("keypair needs secret");
    expect(() => computeEd25519({ operation: "sign", message: "" })).toThrow("sign needs secret");
    expect(() => computeEd25519({ operation: "keypair", secret, message: "00" })).toThrow(
      "keypair does not take message",
    );
    expect(() => computeEd25519({ operation: "sign", secret, message: "", zip215: false })).toThrow(
      "sign does not take zip215",
    );
    expect(() => computeEd25519({ operation: "verify", ...empty, secret })).toThrow(
      "verify does not take secret",
    );
    expect(() => computeEd25519({ operation: "sign", secret: 7, message: "" })).toThrow(
      "secret must be a string",
    );
    expect(() => computeEd25519({ operation: "sign", secret: "00", message: "" })).toThrow(
      "Secret must be 64 hex digits without 0x, the 32 bytes RFC 8032 hashes",
    );
  });
});

describe("sr25519 executor", () => {
  const { seed, secret, publicKey, chainCode } = scureVectors;

  it("takes a blank optional argument as none, as OMP sends it", () => {
    expect(computeSr25519({ operation: "keypair", seed, secret: "", random: "" }).details).toEqual({
      operation: "keypair",
      secret,
      publicKey,
    });
    const derive = { operation: "derive", seed: "", secret, publicKey: "", chainCode, hard: true };
    expect(computeSr25519(derive).details).toEqual({
      operation: "derive",
      hard: true,
      secret: scureVectors.hard,
      publicKey: scureVectors.hardPublic,
    });
  });

  it("signs an empty or blank message instead of reading it as missing", () => {
    for (const message of ["", " "]) {
      const { details } = computeSr25519({ operation: "sign", secret, message });
      if (details.operation !== "sign") throw new Error("sign answered something else");
      const check = { operation: "verify", publicKey, message, signature: details.signature };
      expect(computeSr25519(check).details).toEqual({ operation: "verify", valid: true });
    }
  });

  it("guards the contract even when a host skips schema validation", () => {
    expect(() => computeSr25519({ operation: "keypair" })).toThrow(
      "keypair needs seed or secret, one of them",
    );
    expect(() => computeSr25519({ operation: "keypair", seed, secret })).toThrow(
      "keypair needs seed or secret, one of them",
    );
    expect(() => computeSr25519({ operation: "sign", secret })).toThrow("sign needs message");
    expect(() => computeSr25519({ operation: "sign", secret, message: "x", seed })).toThrow(
      "sign does not take seed",
    );
    expect(() =>
      computeSr25519({ operation: "sign", secret, message: "abc", encoding: "hex" }),
    ).toThrow("message must be hex without 0x, two digits a byte");
    expect(() =>
      computeSr25519({ operation: "sign", secret, message: "x", encoding: "base64" }),
    ).toThrow("encoding must be one of utf8, hex");
    expect(() => computeSr25519({ operation: "sign", secret, message: "x".repeat(8193) })).toThrow(
      "message must be at most 8192 characters",
    );
    for (const keys of [{}, { seed, secret }, { secret, publicKey }, { seed, publicKey }]) {
      expect(() => computeSr25519({ operation: "derive", ...keys, chainCode })).toThrow(
        "derive needs seed, secret or publicKey, one of them",
      );
    }
    expect(() => computeSr25519({ operation: "derive", secret, chainCode, hard: "yes" })).toThrow(
      "hard must be a boolean",
    );
    expect(() =>
      computeSr25519({ operation: "derive", publicKey, chainCode, random: "00".repeat(32) }),
    ).toThrow("derive from publicKey does not take random");
    expect(() =>
      computeSr25519({ operation: "derive", secret, chainCode, hard: true, random: chainCode }),
    ).toThrow("A hard child takes no random");
    expect(() =>
      computeSr25519({ operation: "derive", seed, chainCode, hard: true, random: chainCode }),
    ).toThrow("A hard child takes no random");
    expect(() =>
      computeSr25519({ operation: "sign", secret, message: "x", context: "c".repeat(257) }),
    ).toThrow("context must be at most 256 characters");
  });
});
