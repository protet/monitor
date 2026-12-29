const test = require("node:test");
const assert = require("node:assert");
const http = require("node:http");
const { TokenProvider } = require("../src/token");
const { watchFeed } = require("../src/verdict-feed");

function fakeServer({ finding }) {
  const seen = { refreshes: 0, streamAuth: [] };
  const server = http.createServer((req, res) => {
    if (req.url === "/v1/ingest/refresh" && req.method === "POST") {
      assert.strictEqual(req.headers.authorization, "Bearer refresh-secret");
      seen.refreshes += 1;
      res.setHeader("content-type", "application/json");
      return res.end(JSON.stringify({ token: `access-${seen.refreshes}`, expires_in: 3600 }));
    }
    if (req.url.startsWith("/v1/findings/stream")) {
      seen.streamAuth.push(req.headers.authorization);
      if (req.headers.authorization !== "Bearer access-2") { res.statusCode = 401; return res.end(); }
      res.setHeader("content-type", "text/event-stream");
      res.write(`data: ${JSON.stringify({ enrichments: [{ name: "pod_uid", value: "other" }] })}\n\n`);
      res.write(`data: ${JSON.stringify(finding)}\n\n`);
      return;
    }
    res.statusCode = 404; res.end();
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ server, seen, url: `http://127.0.0.1:${server.address().port}` })));
}

const waitFor = async (cond, ms = 3000) => { const t = Date.now(); while (!cond() && Date.now() - t < ms) await new Promise((r) => setTimeout(r, 20)); };

test("refresh token is exchanged, stream 401 triggers one refresh and reconnect", async () => {
  const finding = { enrichments: [{ name: "pod_uid", value: "s1" }, { name: "finding_kind", value: "pod" }, { name: "verdict", value: "benign" }] };
  const { server, seen, url } = await fakeServer({ finding });
  try {
    const tokens = new TokenProvider(url, "refresh-secret");
    const w = watchFeed({ gatewayUrl: url, session: "s1", tokens });
    await waitFor(() => w.found.length > 0);
    w.close();
    assert.strictEqual(w.found.length, 1);
    assert.strictEqual(w.error(), null);
    assert.deepStrictEqual(seen.streamAuth, ["Bearer access-1", "Bearer access-2"]);
    assert.strictEqual(seen.refreshes, 2);
  } finally { server.close(); }
});

test("access token is cached and reused until near expiry", async () => {
  const { server, seen, url } = await fakeServer({ finding: {} });
  try {
    const tokens = new TokenProvider(url, "refresh-secret");
    assert.strictEqual(await tokens.authorization(), "Bearer access-1");
    assert.strictEqual(await tokens.authorization(), "Bearer access-1");
    assert.strictEqual(seen.refreshes, 1);
    await tokens.forceRefresh();
    assert.strictEqual(await tokens.authorization(), "Bearer access-2");
  } finally { server.close(); }
});

test("a token the refresh endpoint rejects falls back to the raw token", async () => {
  const server = http.createServer((req, res) => { res.statusCode = 401; res.end(); });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    const tokens = new TokenProvider(`http://127.0.0.1:${server.address().port}`, "legacy");
    assert.strictEqual(await tokens.authorization(), "Bearer legacy");
  } finally { server.close(); }
});

test("an unreachable or failing stream is reported as an error, not silence", async () => {
  const server = http.createServer((req, res) => { res.statusCode = 500; res.end(); });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${server.address().port}`;
  try {
    const w = watchFeed({ gatewayUrl: url, session: "s1", tokens: { authorization: async () => "Bearer x", forceRefresh: async () => {} }, backoff: { baseMs: 5, maxMs: 10, maxAttempts: 2 }, log: () => {} });
    await waitFor(() => w.error());
    w.close();
    assert.match(w.error(), /HTTP 500/);
  } finally { server.close(); }
});

test("every access token from a refresh is masked in the log", async () => {
  const { server, url } = await fakeServer({ finding: {} });
  try {
    const masked = [];
    const tokens = new TokenProvider(url, "refresh-secret", { mask: (v) => masked.push(v) });
    await tokens.authorization();
    await tokens.forceRefresh();
    assert.deepStrictEqual(masked, ["access-1", "access-2"]);
  } finally { server.close(); }
});
