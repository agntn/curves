import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";

const env = { ...process.env, NO_COLOR: "1", CI: "1" };
for (const key of ["HOST", "NUXT_HOST", "NITRO_HOST"]) delete env[key];

const server = spawn(process.execPath, ["node_modules/nuxt/bin/nuxt.mjs", "dev", "--port", "0"], {
  env,
  stdio: ["ignore", "pipe", "inherit"],
  timeout: 90_000,
});

async function readyURL() {
  for await (const line of createInterface({ input: server.stdout })) {
    const url = line.match(/Ready .*?(http:\/\/localhost:\d+)/u)?.[1];
    if (url) return url;
  }
  throw new Error("Nuxt stopped before serving the docs");
}

try {
  const url = await readyURL();
  const response = await fetch(url, { signal: AbortSignal.timeout(60_000) });
  assert.equal(response.status, 200);
  assert.match(await response.text(), /<title>[^<]*curves/iu);
  console.log(`Docs served at ${url}`);
} finally {
  server.kill();
}
