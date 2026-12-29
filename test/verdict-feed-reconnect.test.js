const test = require("node:test");
const assert = require("node:assert");
const http = require("node:http");
const { watchFeed, backoffDelay } = require("../src/verdict-feed");
const { isFinal } = require("../src/finding");
const { startFakeGateway, podFinding } = require("./helpers/fake-gateway");

const SESSION = "gh-7-1-job-cc33dd44";
const tokens = { authorization: async () => "Bearer access-1", forceRefresh: async () => {} };
const FAST = { baseMs: 10, maxMs: 40, maxAttempts: 6 };
const waitFor = async (cond, ms = 4000) => { const t = Date.now(); while (!cond() && Date.now() - t < ms) await new Promise((r) => setTimeout(r, 10)); };
const interim = (session) => ({ enrichments: [{ name: "finding_kind", value: "window" }, { name: "pod_uid", value: session }] });
const eventFor = (id, session, verdict) => `id: ${id}\ndata: ${JSON.stringify(podFinding(session, verdict))}\n\n`;

function watch(url, extra = {}) {
  const logged = [];
  const w = watchFeed({ gatewayUrl: url, session: SESSION, tokens, backoff: FAST, log: (m) => logged.push(m), ...extra });
  return { w, logged };
}

async function scripted(handler) {
  const requests = [];
  const server = http.createServer((req, res) => {
    requests.push({ url: req.url, resumeAfter: req.headers["last-event-id"] });
    handler(req, res, requests.length);
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  return { requests, url: `http://127.0.0.1:${server.address().port}`, close: () => { server.closeAllConnections(); server.close(); } };
}

test("a connection killed mid-stream reconnects, resumes after the last id, and still gets the final verdict", async () => {
  const gw = await startFakeGateway();
  const { w, logged } = watch(gw.url);
  try {
    await waitFor(() => gw.streamRequests.length === 1);
    gw.emit(SESSION, interim(SESSION));
    await waitFor(() => w.found.length === 1);
    gw.dropStreams(SESSION);
    gw.emit(SESSION, podFinding(SESSION, "malicious"));
    await waitFor(() => isFinal(w.found));

    assert.strictEqual(w.found.length, 2, "nothing dropped, nothing duplicated");
    assert.ok(isFinal(w.found));
    assert.strictEqual(w.error(), null);
    assert.strictEqual(gw.streamRequests.length, 2);
    assert.strictEqual(gw.streamRequests[0].resumeAfter, undefined);
    assert.match(gw.streamRequests[1].resumeAfter, /^\d+-0$/);
    assert.ok(logged.some((m) => /connection lost.*reconnecting in \d+ ms \(attempt 1 of 6\)/.test(m)), logged.join("|"));
    assert.ok(logged.includes("Protet: verdict feed reconnected"));
  } finally { w.close(); gw.close(); }
});

test("repeated drops each resume from the newest id", async () => {
  const gw = await startFakeGateway();
  const { w } = watch(gw.url);
  try {
    for (let i = 1; i <= 3; i++) {
      await waitFor(() => gw.streamRequests.length === i);
      gw.emit(SESSION, interim(SESSION));
      await waitFor(() => w.found.length === i);
      gw.dropStreams(SESSION);
    }
    await waitFor(() => gw.streamRequests.length === 4);
    gw.emit(SESSION, podFinding(SESSION, "benign"));
    await waitFor(() => isFinal(w.found));
    assert.strictEqual(w.found.length, 4);
    assert.deepStrictEqual(gw.streamRequests.slice(1).map((r) => Boolean(r.resumeAfter)), [true, true, true]);
    assert.strictEqual(new Set(gw.streamRequests.map((r) => r.resumeAfter)).size, 4);
  } finally { w.close(); gw.close(); }
});

test("a server that replays everything on reconnect does not produce duplicates", async () => {
  const s = await scripted((req, res, n) => {
    res.setHeader("content-type", "text/event-stream");
    res.write(eventFor("5-0", SESSION, "unverified"));
    if (n === 1) return setTimeout(() => res.destroy(), 30);
    res.write(eventFor("6-0", SESSION, "benign"));
  });
  const { w } = watch(s.url);
  try {
    await waitFor(() => w.found.length >= 2);
    await new Promise((r) => setTimeout(r, 100));
    assert.strictEqual(w.found.length, 2);
    assert.strictEqual(s.requests[1].resumeAfter, "5-0");
  } finally { w.close(); s.close(); }
});

test("an event cut off by the drop is delivered whole after the resume, never half", async () => {
  const whole = podFinding(SESSION, "benign");
  const s = await scripted((req, res, n) => {
    res.setHeader("content-type", "text/event-stream");
    if (n === 1) {
      res.write(`id: 9-0\ndata: ${JSON.stringify(whole).slice(0, 25)}`);
      return setTimeout(() => res.destroy(), 30);
    }
    res.write(eventFor("9-0", SESSION, "benign"));
  });
  const { w } = watch(s.url);
  try {
    await waitFor(() => w.found.length === 1);
    await new Promise((r) => setTimeout(r, 100));
    assert.deepStrictEqual(w.found, [whole]);
    assert.strictEqual(s.requests[1].resumeAfter, undefined, "the cut-off event never moved the cursor");
  } finally { w.close(); s.close(); }
});

test("a server that closes the stream cleanly is reconnected too", async () => {
  const s = await scripted((req, res, n) => {
    res.setHeader("content-type", "text/event-stream");
    if (n === 1) return res.end(": bye\n\n");
    res.write(eventFor("3-0", SESSION, "benign"));
  });
  const { w } = watch(s.url);
  try {
    await waitFor(() => isFinal(w.found));
    assert.strictEqual(w.found.length, 1);
    assert.strictEqual(w.error(), null);
  } finally { w.close(); s.close(); }
});

test("a throttled or failing reconnect is retried, a refusal is not", async () => {
  const s = await scripted((req, res, n) => {
    if (n === 1) { res.statusCode = 429; return res.end(); }
    if (n === 2) { res.statusCode = 502; return res.end(); }
    res.setHeader("content-type", "text/event-stream");
    res.write(eventFor("1-0", SESSION, "benign"));
  });
  const { w } = watch(s.url);
  try {
    await waitFor(() => isFinal(w.found));
    assert.strictEqual(s.requests.length, 3);
    assert.strictEqual(w.error(), null);
  } finally { w.close(); s.close(); }
  const refused = await scripted((req, res) => { res.statusCode = 403; res.end(); });
  const second = watch(refused.url);
  try {
    await waitFor(() => second.w.error());
    assert.match(second.w.error(), /HTTP 403/);
    await new Promise((r) => setTimeout(r, 80));
    assert.strictEqual(refused.requests.length, 1);
  } finally { second.w.close(); refused.close(); }
});

test("an outage that outlasts the budget ends in an error after a bounded number of attempts", async () => {
  const s = await scripted((req, res) => { res.statusCode = 503; res.end(); });
  const { w, logged } = watch(s.url, { backoff: { baseMs: 5, maxMs: 10, maxAttempts: 3 } });
  try {
    await waitFor(() => w.error());
    assert.match(w.error(), /HTTP 503.*gave up after 3 reconnect attempts/);
    await new Promise((r) => setTimeout(r, 80));
    assert.strictEqual(s.requests.length, 4);
    assert.strictEqual(logged.length, 3);
  } finally { w.close(); s.close(); }
});

test("a connection that goes silent is dropped and reopened", async () => {
  const s = await scripted((req, res, n) => {
    res.setHeader("content-type", "text/event-stream");
    res.write(": open\n\n");
    if (n >= 2) res.write(eventFor("4-0", SESSION, "benign"));
  });
  const { w, logged } = watch(s.url, { idleMs: 80 });
  try {
    await waitFor(() => isFinal(w.found));
    assert.ok(s.requests.length >= 2);
    assert.ok(logged.some((m) => /no data for/.test(m)));
  } finally { w.close(); s.close(); }
});

test("close() stops reconnecting", async () => {
  const s = await scripted((req, res) => { res.statusCode = 503; res.end(); });
  const { w } = watch(s.url, { backoff: { baseMs: 30, maxMs: 30, maxAttempts: 50 } });
  await waitFor(() => s.requests.length >= 1);
  w.close();
  const seen = s.requests.length;
  await new Promise((r) => setTimeout(r, 150));
  s.close();
  assert.strictEqual(s.requests.length, seen);
});

test("backoff doubles, is capped, and the jitter stays within half to full of the step", () => {
  const policy = { baseMs: 500, maxMs: 15000 };
  assert.strictEqual(backoffDelay(1, policy, () => 1), 500);
  assert.strictEqual(backoffDelay(1, policy, () => 0), 250);
  assert.strictEqual(backoffDelay(3, policy, () => 1), 2000);
  assert.strictEqual(backoffDelay(10, policy, () => 1), 15000);
  assert.strictEqual(backoffDelay(10, policy, () => 0), 7500);
  for (let n = 1; n <= 12; n++) {
    const d = backoffDelay(n, policy, Math.random);
    const step = Math.min(15000, 500 * 2 ** (n - 1));
    assert.ok(d >= step / 2 && d <= step);
  }
});
