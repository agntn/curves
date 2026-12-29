import type { ToolkitTool } from "@agntn/tools/toolkit";
import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { Client as SiteClient } from "../docs/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js";
import { InMemoryTransport as SiteTransport } from "../docs/node_modules/@modelcontextprotocol/sdk/dist/esm/inMemory.js";
import { McpServer } from "../docs/node_modules/@modelcontextprotocol/sdk/dist/esm/server/mcp.js";
import type { CallToolResult } from "../docs/node_modules/@modelcontextprotocol/sdk/dist/esm/types.js";
import { afterEach, describe, expect, it, vi } from "vite-plus/test";
import { createMcpServer, toolListings } from "../src/mcp.ts";
import { speccheck } from "./fixtures/ed25519.ts";
import { rfc8032Signatures as ed448Signatures } from "./fixtures/ed448.ts";
import { p256Vectors } from "./fixtures/p256.ts";
import { p384Vectors } from "./fixtures/p384.ts";
import { p521Vectors } from "./fixtures/p521.ts";
import { brainpoolP256r1Vectors } from "./fixtures/brainpoolp256r1.ts";
import { brainpoolP384r1Vectors } from "./fixtures/brainpoolp384r1.ts";
import { brainpoolP512r1Vectors } from "./fixtures/brainpoolp512r1.ts";
import { devAccounts } from "./fixtures/sr25519.ts";
import { secp256k1Vectors } from "./fixtures/vectors.ts";

/* The toolkit's entry pulls in Nitro, so the handler gets its page tools and options here. */
vi.mock(
  "../docs/node_modules/@nuxtjs/mcp-toolkit/dist/runtime/server/mcp/definitions/index.js",
  () => ({
    defineMcpHandler: (options: unknown) => options,
    getMcpTools: async () => [{ name: "list-pages" }, { name: "get-page" }],
  }),
);

const openConnections: Array<{ close(): Promise<void> }> = [];

afterEach(async () => {
  await Promise.all(openConnections.splice(0).map((connection) => connection.close()));
});

/**
 * What `docs/server/mcp/index.ts` serves for one request, Docus page tools included.
 * @returns {Promise<readonly ToolkitTool[]>} The tools in the order the toolkit gets them.
 */
async function docsTools(): Promise<readonly ToolkitTool[]> {
  const { default: handler } = await import("../docs/server/mcp/index.ts");
  const { tools } = handler;
  if (typeof tools !== "function") throw new TypeError("the handler should resolve its tools");
  return (await tools(undefined as never)) as ToolkitTool[];
}

/**
 * Connects an SDK client to every curve tool, through the same SDK copy the worker runs.
 * @returns {Promise<SiteClient>} The connected client.
 */
async function siteClient(): Promise<SiteClient> {
  const server = new McpServer({ name: "curves-docs", version: "0.0.0" });
  for (const tool of await docsTools()) {
    if (!tool.name.startsWith("curves_")) continue;
    const handler = tool.handler as (args: unknown) => Promise<CallToolResult>;
    server.registerTool(tool.name, tool as never, handler);
  }
  const [clientTransport, serverTransport] = SiteTransport.createLinkedPair();
  const client = new SiteClient({ name: "curves-docs-test", version: "0.0.0" });
  openConnections.push(client, server);
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
  return client;
}

/**
 * Connects a client to `curves mcp` as stdio serves it.
 * @returns {Promise<Client>} The connected client.
 */
async function stdioClient(): Promise<Client> {
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const server = createMcpServer();
  const client = new Client({ name: "curves-docs-test", version: "1.0.0" });
  openConnections.push(client, server);
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
  return client;
}

const { g } = secp256k1Vectors;
const { seed } = devAccounts;
const paar = { a: "2", b: "2", p: "17" };
/** r = 1 and s = 1: false under G as the key, while recover still lifts x = 1 to some key. */
const SIGNATURE = `${"1".padStart(64, "0")}${"1".padStart(64, "0")}`;
const [caseZero] = speccheck;
if (caseZero === undefined) throw new Error("The speccheck fixture lost case 0");
/** Speccheck case 0, a key of order 8: true under ZIP 215, false once zip215 is false. */
const smallOrder = {
  publicKey: caseZero.publicKey,
  message: caseZero.message,
  signature: caseZero.signature,
};
const [, , ed448Context] = ed448Signatures;
if (ed448Context === undefined) throw new Error("The RFC 8032 Ed448 fixture lost its context");
/** RFC 8032's Ed448 test with the context foo: true with it, false without. */
const ed448WithContext = {
  publicKey: ed448Context.publicKey,
  message: ed448Context.message,
  signature: ed448Context.signature,
  context: ed448Context.context,
};

/** Calls that cover a plain answer, a refusal of the library and a schema miss. */
const CALLS: ReadonlyArray<[string, Record<string, unknown>]> = [
  [
    "curves_compute",
    { ...paar, operation: "log", point: { x: "5", y: "1" }, other: { x: "16", y: "4" } },
  ],
  [
    "curves_compute",
    {
      ...paar,
      operation: "log",
      point: { x: "5", y: "1" },
      other: { x: "16", y: "4" },
      lo: "14",
      hi: "40",
    },
  ],
  ["curves_compute", { ...paar, operation: "double", point: { x: "5", y: "2" } }],
  ["curves_compute", { ...paar, operation: "count", scalre: "3" }],
  ["curves_secp256k1_compute", { operation: "lift", x: g.slice(2) }],
  ["curves_secp256k1_compute", { operation: "from-der", der: "300702020001020101", lax: true }],
  ["curves_secp256k1_compute", { operation: "from-der", der: "300702020001020101" }],
  ["curves_p256_compute", { operation: "to-der", signature: SIGNATURE }],
  ["curves_secp256k1_compute", { operation: "subtract", point: g, other: g }],
  [
    "curves_secp256k1_compute",
    { operation: "verify", point: g, digest: "01", signature: SIGNATURE },
  ],
  [
    "curves_secp256k1_compute",
    { operation: "recover", digest: "01", signature: SIGNATURE, recovery: 1 },
  ],
  ["curves_secp256k1_compute", { operation: "sign", secret: seed, digest: "01" }],
  ["curves_secp256k1_compute", { operation: "nonce", secret: seed, digest: "01" }],
  [
    "curves_secp256k1_compute",
    { operation: "nonce", secret: seed, digest: "01", compressed: true },
  ],
  [
    "curves_bip340_compute",
    { operation: "verify", publicKey: seed, message: "", signature: SIGNATURE },
  ],
  ["curves_bip340_compute", { operation: "keypair", secret: seed }],
  ["curves_bip340_compute", { operation: "sign", secret: seed, message: "", random: seed }],
  ["curves_p256_compute", { operation: "lift", x: p256Vectors.g.slice(2) }],
  ["curves_p256_compute", { operation: "subtract", point: p256Vectors.g, other: p256Vectors.g }],
  [
    "curves_p256_compute",
    { operation: "verify", point: p256Vectors.g, digest: "01", signature: SIGNATURE },
  ],
  ["curves_p384_compute", { operation: "lift", x: p384Vectors.g.slice(2) }],
  ["curves_p384_compute", { operation: "subtract", point: p384Vectors.g, other: p384Vectors.g }],
  ["curves_p384_compute", { operation: "check", point: p256Vectors.g }],
  ["curves_p521_compute", { operation: "lift", x: p521Vectors.g.slice(2) }],
  ["curves_p521_compute", { operation: "subtract", point: p521Vectors.g, other: p521Vectors.g }],
  ["curves_p521_compute", { operation: "check", point: p384Vectors.g }],
  [
    "curves_brainpoolp256r1_compute",
    { operation: "lift", x: brainpoolP256r1Vectors.xWithoutPoint },
  ],
  [
    "curves_brainpoolp256r1_compute",
    { operation: "add", point: brainpoolP256r1Vectors.g, other: brainpoolP256r1Vectors.twoG },
  ],
  ["curves_brainpoolp256r1_compute", { operation: "check", point: p256Vectors.gUncompressed }],
  [
    "curves_brainpoolp384r1_compute",
    { operation: "lift", x: brainpoolP384r1Vectors.xWithoutPoint },
  ],
  [
    "curves_brainpoolp384r1_compute",
    { operation: "add", point: brainpoolP384r1Vectors.g, other: brainpoolP384r1Vectors.twoG },
  ],
  ["curves_brainpoolp384r1_compute", { operation: "check", point: p384Vectors.gUncompressed }],
  [
    "curves_brainpoolp512r1_compute",
    { operation: "lift", x: brainpoolP512r1Vectors.xWithoutPoint },
  ],
  [
    "curves_brainpoolp512r1_compute",
    { operation: "add", point: brainpoolP512r1Vectors.g, other: brainpoolP512r1Vectors.twoG },
  ],
  ["curves_brainpoolp512r1_compute", { operation: "negate", point: p521Vectors.g }],
  ["curves_sr25519_compute", { operation: "keypair", seed }],
  ["curves_sr25519_compute", { operation: "derive", publicKey: seed, chainCode: seed, hard: true }],
  ["curves_ed25519_compute", { operation: "sign", secret: seed, message: "" }],
  ["curves_ed25519_compute", { operation: "verify", ...smallOrder, zip215: false }],
  ["curves_ed25519_compute", { operation: "verify", ...smallOrder, signature: "00" }],
  ["curves_ed448_compute", { operation: "verify", ...ed448WithContext }],
  ["curves_ed448_compute", { operation: "verify", ...ed448WithContext, context: "" }],
  ["curves_ed448_compute", { operation: "verify", ...ed448WithContext, context: "00".repeat(256) }],
];

describe("docs MCP tools", () => {
  it("serves every tool `curves mcp` lists after the Docus page tools", async () => {
    expect((await docsTools()).map((tool) => tool.name)).toEqual([
      "list-pages",
      "get-page",
      ...toolListings.map((tool) => tool.name),
    ]);
    const listed = (await (await siteClient()).listTools()).tools;
    /* SDK v1 adds `execution` and a `$schema`; the rest is what stdio lists, field for field. */
    expect(
      listed.map(({ inputSchema, ...tool }) => ({
        ...tool,
        execution: undefined,
        inputSchema: { ...inputSchema, $schema: undefined },
      })),
    ).toEqual((await (await stdioClient()).listTools()).tools);
  });

  it("answer like stdio, bare calls too", async () => {
    const site = await siteClient();
    const stdio = await stdioClient();
    for (const [name, args] of CALLS) {
      expect(await site.callTool({ name, arguments: args }), name).toEqual(
        await stdio.callTool({ name, arguments: args }),
      );
    }
    const bare = await site.callTool({ name: "curves_compute" });
    expect(bare.isError).toBe(true);
    expect(bare).toEqual(await stdio.callTool({ name: "curves_compute" }));
  });
});
