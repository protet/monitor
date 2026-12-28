const test = require("node:test");
const assert = require("node:assert");
const http = require("node:http");

process.env.PROTET_HTTP_TIMEOUT_MS = "200";
const { requestJSON } = require("../src/http");

test("a server that accepts and never answers fails the request instead of hanging", async () => {
  const server = http.createServer(() => {});
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    const url = `http://127.0.0.1:${server.address().port}/x`;
    await assert.rejects(requestJSON("GET", url, {}), /request timed out/);
    await assert.rejects(requestJSON("POST", url, {}, "{}"), /request timed out/);
  } finally {
    server.closeAllConnections();
    server.close();
  }
});

test("a normal response resolves with status and body", async () => {
  const server = http.createServer((_, res) => res.end("ok"));
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    const r = await requestJSON("GET", `http://127.0.0.1:${server.address().port}/`, {});
    assert.deepStrictEqual(r, { status: 200, body: "ok" });
  } finally {
    server.close();
  }
});
