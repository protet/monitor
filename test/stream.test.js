const test = require("node:test");
const assert = require("node:assert");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const fx = require("./helpers/fixture");
const { startFakeGateway } = require("./helpers/fake-gateway");

const STREAM = path.join(__dirname, "..", "src", "stream.js");
const waitFor = async (cond, ms = 8000) => { const t = Date.now(); while (!cond() && Date.now() - t < ms) await new Promise((r) => setTimeout(r, 25)); };

async function runStream({ gateway, exportLines, rt, scope, extraEnv = {} }) {
  const exportFile = path.join(rt, "tetragon.jsonl");
  fs.writeFileSync(exportFile, exportLines.map((l) => l + "\n").join(""));
  const child = spawn(process.execPath, [STREAM], {
    env: {
      PATH: process.env.PATH, RUNNER_TEMP: rt, PROTET_RT: rt, PROTET_SESSION: "gh-9-1-job-aa11bb22",
      PROTET_GATEWAY: gateway.url, PROTET_APP: gateway.url, PROTET_TOKEN: "refresh-secret", PROTET_EXPORT: exportFile,
      PROTET_NODE: "n", PROTET_SCOPE: JSON.stringify(scope), PROTET_FLUSH_MS: "20", PROTET_SETTLE_MS: "100", PROTET_KEEPALIVE_MS: "150",
      ...extraEnv,
    },
    stdio: "ignore",
  });
  const exited = new Promise((r) => child.on("exit", r));
  return { child, exited, exportFile };
}

test("streams the in-scope export verbatim, keeps the session alive, ends with control:end", async () => {
  const rt = fs.mkdtempSync(path.join(os.tmpdir(), "stream-"));
  const gw = await startFakeGateway();
  const scope = { subtree: fx.ROOT, exclude: [] };
  try {
    const { child, exited } = await runStream({ gateway: gw, exportLines: fx.lines(), rt, scope });
    await waitFor(() => gw.events.some((e) => e.event_type === "control:keepalive"));
    child.kill("SIGTERM");
    await exited;

    const data = gw.events.filter((e) => !e.event_type.startsWith("control:"));
    const exported = new Set(fx.lines());
    assert.ok(data.length > 100);
    for (const e of data) assert.ok(exported.has(e.raw), "sent raw is byte-identical to an exported line");
    for (const e of gw.events) {
      assert.strictEqual(e.format, "tetragon/v1");
      assert.strictEqual(e.lifecycle, "explicit");
      assert.deepStrictEqual(e.scope, scope);
      assert.strictEqual(e.pod_uid, "gh-9-1-job-aa11bb22");
    }
    assert.deepStrictEqual(gw.rejections, []);
    assert.strictEqual(gw.events[gw.events.length - 1].event_type, "control:end");
    assert.ok(gw.events.filter((e) => e.event_type === "control:end").length === 1);

    const done = JSON.parse(fs.readFileSync(path.join(rt, "protet_done.json"), "utf8"));
    assert.strictEqual(done.delivered, data.length);
    assert.strictEqual(done.undelivered, 0);
  } finally {
    gw.close();
  }
});

test("lines appended while it runs are picked up, and a half-written line waits for its newline", async () => {
  const rt = fs.mkdtempSync(path.join(os.tmpdir(), "stream-"));
  const gw = await startFakeGateway();
  const lines = fx.lines();
  const inside = lines.filter((l) => l.includes('"process_exec"') && !l.includes("procFS")).slice(0, 2);
  try {
    const { child, exited, exportFile } = await runStream({ gateway: gw, exportLines: lines.slice(0, 45), rt, scope: { subtree: fx.ROOT } });
    await new Promise((r) => setTimeout(r, 200));
    const half = inside[0].slice(0, 40);
    fs.appendFileSync(exportFile, half);
    await new Promise((r) => setTimeout(r, 200));
    fs.appendFileSync(exportFile, inside[0].slice(40) + "\n");
    await waitFor(() => gw.events.some((e) => e.raw === inside[0]));
    child.kill("SIGTERM");
    await exited;
    assert.ok(!lines.slice(0, 45).includes(inside[0]), "the appended line is not in the initial export");
    assert.strictEqual(gw.events.filter((e) => e.raw === inside[0]).length, 1);
    assert.deepStrictEqual(gw.rejections, []);
  } finally {
    gw.close();
  }
});

test("a gateway that refuses the events for good is reported as undelivered, with its code", async () => {
  const rt = fs.mkdtempSync(path.join(os.tmpdir(), "stream-"));
  const gw = await startFakeGateway();
  try {
    const { child, exited } = await runStream({ gateway: gw, exportLines: fx.lines().slice(0, 80), rt, scope: { subtree: "" } });
    await new Promise((r) => setTimeout(r, 300));
    child.kill("SIGTERM");
    await exited;
    const done = JSON.parse(fs.readFileSync(path.join(rt, "protet_done.json"), "utf8"));
    assert.strictEqual(done.rejection, "invalid_scope");
  } finally {
    gw.close();
  }
});

test("an unreachable gateway spills, never drops silently", async () => {
  const rt = fs.mkdtempSync(path.join(os.tmpdir(), "stream-"));
  const gw = await startFakeGateway();
  const url = gw.url;
  gw.close();
  const dead = { url, events: [] };
  const { child, exited } = await runStream({
    gateway: dead, exportLines: fx.lines(), rt, scope: { subtree: fx.ROOT },
    extraEnv: { PROTET_FINAL_DEADLINE_MS: "300" },
  });
  await new Promise((r) => setTimeout(r, 400));
  child.kill("SIGTERM");
  await exited;
  const done = JSON.parse(fs.readFileSync(path.join(rt, "protet_done.json"), "utf8"));
  assert.strictEqual(done.delivered, 0);
  assert.ok(done.undelivered > 100);
  assert.ok(fs.existsSync(path.join(rt, "protet_spill.ndjson")));
});

test("a gateway that accepts connections and never answers cannot stall the streamer", async () => {
  const rt = fs.mkdtempSync(path.join(os.tmpdir(), "stream-"));
  const sockets = [];
  const hole = require("node:http").createServer(() => {});
  hole.on("connection", (s) => sockets.push(s));
  await new Promise((r) => hole.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${hole.address().port}`;
  try {
    const { child, exited } = await runStream({
      gateway: { url }, exportLines: fx.lines(), rt, scope: { subtree: fx.ROOT },
      extraEnv: { PROTET_HTTP_TIMEOUT_MS: "200", PROTET_FINAL_DEADLINE_MS: "1500" },
    });
    await new Promise((r) => setTimeout(r, 500));
    child.kill("SIGTERM");
    const t0 = Date.now();
    await exited;
    assert.ok(Date.now() - t0 < 8000, "the final pass is bounded");
    const done = JSON.parse(fs.readFileSync(path.join(rt, "protet_done.json"), "utf8"));
    assert.strictEqual(done.delivered, 0);
    assert.ok(done.undelivered > 100);
  } finally {
    sockets.forEach((s) => s.destroy());
    hole.close();
  }
});
