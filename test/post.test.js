const test = require("node:test");
const assert = require("node:assert");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { startFakeGateway, podFinding } = require("./helpers/fake-gateway");
const { explanationFinding } = require("./helpers/explanation");
const { resolveEndpoints } = require("../src/cloud");
const { fakeBin } = require("./helpers/fakebin");

const POST = path.join(__dirname, "..", "src", "post.js");
const MAIN = path.join(__dirname, "..", "src", "main.js");

function run(script, { rt, env = {} }) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [script], {
      env: { PATH: process.env.PATH, RUNNER_TEMP: rt, ...env },
      cwd: os.tmpdir(),
    });
    let out = "";
    child.stdout.on("data", (c) => (out += c));
    child.on("exit", (code) => resolve({ code, out }));
  });
}
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "post-"));
const writeJson = (rt, name, v) => fs.writeFileSync(path.join(rt, name), JSON.stringify(v));

test("empty token: main writes a state and the post step prints an unverified verdict", async () => {
  const rt = tmp();
  const m = await run(MAIN, { rt, env: { INPUT_TOKEN: "" } });
  const state = JSON.parse(fs.readFileSync(path.join(rt, "protet_state.json"), "utf8"));
  assert.strictEqual(m.code, 0);
  assert.ok(state.unverified || state.unsupported);
  const p = await run(POST, { rt, env: { INPUT_TOKEN: "" } });
  assert.match(p.out, /Unverified|Unsupported/);
  assert.doesNotMatch(p.out, /Benign/);
});

test("empty token on a supported runner reads unverified (state file path)", async () => {
  const rt = tmp();
  writeJson(rt, "protet_state.json", { unverified: "no Protet token was provided" });
  const p = await run(POST, { rt, env: { INPUT_TOKEN: "" } });
  assert.match(p.out, /Unverified/);
  assert.match(p.out, /no Protet token was provided/);
  assert.strictEqual(p.code, 0);
});

test("unverified and unsupported never fail the job, even with fail-on-malicious", async () => {
  const rt = tmp();
  writeJson(rt, "protet_state.json", { unsupported: "Tetragon did not become ready in time on this runner" });
  assert.strictEqual((await run(POST, { rt, env: { INPUT_TOKEN: "", "INPUT_FAIL-ON-MALICIOUS": "true" } })).code, 0);
  writeJson(rt, "protet_state.json", { unverified: "no Protet token was provided" });
  assert.strictEqual((await run(POST, { rt, env: { INPUT_TOKEN: "", "INPUT_FAIL-ON-MALICIOUS": "true" } })).code, 0);
});

test("a missing state file is unverified, with a summary", async () => {
  const rt = tmp();
  const gh = githubFiles(rt);
  const p = await run(POST, { rt, env: { INPUT_TOKEN: "", ...gh.env } });
  assert.strictEqual(p.code, 0);
  assert.match(gh.summary(), /Unverified/);
});

test("an internal error in the post step is unverified, never benign", async () => {
  const rt = tmp();
  const gh = githubFiles(rt);
  writeJson(rt, "protet_state.json", { session: "s-1", gateway: 5, app: "http://127.0.0.1:1" });
  writeJson(rt, "protet_done.json", { delivered: 12, undelivered: 0 });
  const p = await run(POST, { rt, env: { INPUT_TOKEN: "t", ...gh.env } });
  assert.match(p.out, /post step error/);
  assert.match(gh.summary(), /Unverified/);
  assert.doesNotMatch(gh.summary() + p.out, /Benign/);
});

test("a streamer that never finished is unverified, not an empty capture", async () => {
  const rt = tmp();
  writeJson(rt, "protet_state.json", { session: "s-1", gateway: "http://127.0.0.1:1", app: "http://127.0.0.1:1" });
  const p = await run(POST, { rt, env: { INPUT_TOKEN: "t", PROTET_DONE_WAIT_MS: "300" } });
  assert.match(p.out, /Unverified/);
  assert.match(p.out, /did not finish/);
  assert.doesNotMatch(p.out, /no process events were captured/);
});

function githubFiles(rt) {
  const summary = path.join(rt, "summary.md");
  const read = (f) => (fs.existsSync(f) ? fs.readFileSync(f, "utf8") : "");
  return { env: { GITHUB_STEP_SUMMARY: summary }, summary: () => read(summary) };
}

async function postAgainst(gw, { done, waitMs = "2000", env = {}, endpoints = { gateway: gw.url, app: gw.url } }) {
  const rt = tmp();
  const gh = githubFiles(rt);
  writeJson(rt, "protet_state.json", { session: "s-1", ...endpoints });
  writeJson(rt, "protet_done.json", done);
  const p = await run(POST, { rt, env: { INPUT_TOKEN: "refresh-secret", PROTET_VERDICT_WAIT_MS: waitMs, ...gh.env, ...env } });
  return { ...p, summary: gh.summary() };
}

test("only gateway-url set: refresh, ingest and read-back all go to that gateway", async () => {
  const gw = await startFakeGateway({ finding: (s) => podFinding(s, "benign") });
  try {
    const endpoints = resolveEndpoints({ gatewayUrl: gw.url + "/" });
    assert.deepStrictEqual(endpoints, { gateway: gw.url, app: gw.url });
    await fetchEnd(gw, "s-1");
    const p = await postAgainst(gw, { done: { delivered: 12, undelivered: 0 }, endpoints });
    assert.match(p.out, /Benign/);
    assert.ok(gw.requests.includes("POST /v1/ingest/refresh"), "the token was refreshed at the gateway's origin");
    assert.ok(gw.requests.some((r) => r.startsWith("GET /v1/findings/stream?session=s-1")));
  } finally { gw.close(); }
});

test("benign: summary and delivery", async () => {
  const gw = await startFakeGateway({ finding: (s) => podFinding(s, "benign") });
  try {
    await fetchEnd(gw, "s-1");
    const p = await postAgainst(gw, { done: { delivered: 12, undelivered: 0 } });
    assert.strictEqual(p.code, 0);
    assert.match(p.summary, /Benign/);
    assert.match(p.summary, /12 events delivered/);
    assert.doesNotMatch(p.summary, /Flagged commands/);
  } finally { gw.close(); }
});

test("malicious: the summary shows the flagged commands, escaped and redacted, and no scores", async () => {
  const gw = await startFakeGateway({
    finding: (s) => [podFinding(s, "malicious", [{ name: "window_score", value: "7.2209" }]), explanationFinding(s)],
  });
  try {
    await fetchEnd(gw, "s-1");
    const p = await postAgainst(gw, { done: { delivered: 40, undelivered: 0 }, env: { "INPUT_FAIL-ON-MALICIOUS": "true" } });
    assert.strictEqual(p.code, 1);
    assert.match(p.summary, /Malicious/);
    assert.match(p.summary, /Malicious/);
    assert.match(p.summary, /Flagged commands/);
    assert.match(p.summary, /node scripts\/postinstall\.js/);
    assert.match(p.summary, /connect sink\.example/);
    assert.ok(!p.summary.includes("ghp_0123") && !p.summary.includes("abcdefghijklmnopqrstu"));
    assert.ok(!p.summary.includes("::") && !/@octocat/.test(p.summary));
    assert.doesNotMatch(p.summary + p.out, /7\.22|6\.048|score|threshold|window/i);
  } finally { gw.close(); }
});

test("malicious without an explanation in time still reports malicious", async () => {
  const gw = await startFakeGateway({ finding: (s) => podFinding(s, "malicious") });
  try {
    await fetchEnd(gw, "s-1");
    const p = await postAgainst(gw, { done: { delivered: 40, undelivered: 0 }, env: { PROTET_EXPLANATION_WAIT_MS: "500" } });
    assert.match(p.summary, /Malicious/);
    assert.match(p.summary, /not available in time/);
  } finally { gw.close(); }
});

test("comment on a fork pull request is skipped with a note in the summary", async () => {
  const gw = await startFakeGateway({ finding: (s) => podFinding(s, "benign") });
  const dir = tmp();
  const eventPath = path.join(dir, "event.json");
  fs.writeFileSync(eventPath, JSON.stringify({
    pull_request: { number: 3, base: { repo: { full_name: "acme/app" } }, head: { repo: { full_name: "someone/app", fork: true } } },
  }));
  const prEnv = { GITHUB_EVENT_NAME: "pull_request", GITHUB_EVENT_PATH: eventPath, GITHUB_REPOSITORY: "acme/app", "INPUT_GITHUB-TOKEN": "x" };
  try {
    await fetchEnd(gw, "s-1");
    const off = await postAgainst(gw, { done: { delivered: 1, undelivered: 0 }, env: prEnv });
    assert.doesNotMatch(off.summary, /fork/, "comment is off by default");
    const on = await postAgainst(gw, { done: { delivered: 1, undelivered: 0 }, env: { ...prEnv, INPUT_COMMENT: "true" } });
    assert.match(on.summary, /skipped: this pull request comes from a fork/);
    assert.match(on.summary, /Benign/);
  } finally { gw.close(); }
});

test("a zero-rendered session's unverified finding ends the wait early and shows its message", async () => {
  const gw = await startFakeGateway({
    finding: (s) => podFinding(s, "unverified", [{ name: "unverified_reason", value: "no_supported_activity" }]),
  });
  try {
    const t0 = Date.now();
    await fetchEnd(gw, "s-1");
    const p = await postAgainst(gw, { done: { delivered: 12, undelivered: 0 }, waitMs: "20000" });
    assert.match(p.out, /Unverified/);
    assert.match(p.out, /no supported activity was observed/);
    assert.ok(Date.now() - t0 < 10000, "isFinal stopped the wait early");
  } finally { gw.close(); }
});

test("no finding before the timeout reads unverified, never benign", async () => {
  const gw = await startFakeGateway();
  try {
    const p = await postAgainst(gw, { done: { delivered: 12, undelivered: 0 }, waitMs: "800" });
    assert.match(p.out, /Unverified/);
    assert.match(p.out, /timeout/);
    assert.doesNotMatch(p.out, /Benign/);
  } finally { gw.close(); }
});

async function fetchEnd(gw, session) {
  const { postJSON } = require("../src/http");
  const now = new Date().toISOString();
  await postJSON(`${gw.url}/v1/ingest`, { "content-type": "application/json", authorization: "Bearer access-1" }, JSON.stringify({ events: [{
    event_type: "control:end", node: "n", pod_uid: session, pod_name: session, namespace: "github-actions", container_id: "ci-job",
    pid: 0, ts: now, collected_at: now, format: "tetragon/v1", scope: { subtree: "r" }, lifecycle: "explicit",
  }] }));
}

test("main: no passwordless sudo is unsupported; a failed Tetragon download is unverified", async () => {
  if (process.platform !== "linux" || process.arch !== "x64") return;
  const noSudo = tmp();
  await run(MAIN, { rt: noSudo, env: { INPUT_TOKEN: "t-1", PATH: fakeBin({ sudo: "exit 1" }).PATH } });
  const a = JSON.parse(fs.readFileSync(path.join(noSudo, "protet_state.json"), "utf8"));
  assert.match(a.unsupported || "", /passwordless sudo/);
  const noDownload = tmp();
  const m = await run(MAIN, { rt: noDownload, env: { INPUT_TOKEN: "t-1", PATH: fakeBin({ sudo: "exit 0", curl: "exit 22" }).PATH } });
  const b = JSON.parse(fs.readFileSync(path.join(noDownload, "protet_state.json"), "utf8"));
  assert.strictEqual(b.unsupported, undefined);
  assert.match(b.unverified, /downloading Tetragon failed on this runner/);
  assert.match(m.out, /could not be checked/);
  const p = await run(POST, { rt: noDownload, env: { INPUT_TOKEN: "t-1" } });
  assert.match(p.out, /Unverified/);
});

test("main masks the token right after reading it, and prints it nowhere else", async () => {
  if (process.platform !== "linux" || process.arch !== "x64") return;
  const token = "pt_refresh_9f8e7d6c5b4a";
  const m = await run(MAIN, { rt: tmp(), env: { INPUT_TOKEN: token, PATH: fakeBin({ sudo: "exit 0", curl: "exit 22" }).PATH } });
  const lines = m.out.split("\n").filter((l) => l.includes(token));
  assert.deepStrictEqual(lines, [`::add-mask::${token}`]);
  assert.ok(m.out.indexOf("::add-mask::") < m.out.indexOf("starting Tetragon"));
});

test("the post step stops Tetragon on every path", async () => {
  for (const state of [null, { unverified: "no Protet token was provided" }, { unsupported: "x" }]) {
    const rt = tmp();
    if (state) writeJson(rt, "protet_state.json", state);
    const bin = fakeBin({ sudo: "exit 0" });
    await run(POST, { rt, env: { INPUT_TOKEN: "", PATH: bin.PATH } });
    assert.strictEqual(bin.calls().match(/pkill -TERM/g).length, 1, `stopped once for ${JSON.stringify(state)}`);
  }
  const gw = await startFakeGateway({ finding: (s) => podFinding(s, "benign") });
  try {
    await fetchEnd(gw, "s-1");
    const bin = fakeBin({ sudo: "exit 0" });
    const p = await postAgainst(gw, { done: { delivered: 3, undelivered: 0 }, env: { PATH: bin.PATH } });
    assert.match(p.out, /Benign/);
    assert.strictEqual(bin.calls().match(/pkill -TERM/g).length, 1);
  } finally { gw.close(); }
});

test("the post step masks the access token and never prints either token", async () => {
  const gw = await startFakeGateway({ finding: (s) => podFinding(s, "benign") });
  try {
    await fetchEnd(gw, "s-1");
    const p = await postAgainst(gw, { done: { delivered: 3, undelivered: 0 } });
    const lines = p.out.split("\n");
    assert.ok(lines.includes("::add-mask::access-1"));
    assert.deepStrictEqual(lines.filter((l) => l.includes("access-1")), ["::add-mask::access-1"]);
    assert.ok(!(p.out + p.summary).includes("refresh-secret"));
  } finally { gw.close(); }
});

test("a server rejection reason is neutralized in the summary and the log", async () => {
  const gw = await startFakeGateway();
  try {
    const p = await postAgainst(gw, {
      done: { delivered: 5, undelivered: 3, rejection: "bad\n::error::pwned @octocat ##[group]x" },
      waitMs: "300",
    });
    assert.match(p.summary, /Unverified/);
    assert.match(p.summary, /could not be delivered/);
    for (const text of [p.summary, p.out]) {
      assert.ok(!text.includes("::error::pwned"), "no workflow command");
      assert.ok(!/@octocat/.test(text), "no live mention");
      assert.ok(!text.includes("##[group]"));
    }
    assert.ok(!p.out.split("\n").some((l) => l.startsWith("::error")));
  } finally { gw.close(); }
});

test("main prints the product link in its banner, and the signup link when the token is missing", async () => {
  const rt = tmp();
  const m = await run(MAIN, { rt, env: { INPUT_TOKEN: "" } });
  assert.match(m.out, /Protet for GitLab runners: https:\/\/protet\.io\/gitlab\?utm_source=github-action&utm_medium=log/);
  const state = JSON.parse(fs.readFileSync(path.join(rt, "protet_state.json"), "utf8"));
  if (state.unverified) {
    assert.strictEqual(state.noToken, true);
    assert.match(m.out, /https:\/\/protet\.io\/signup\?utm_source=github-action&utm_medium=log/);
    const gh = githubFiles(rt);
    await run(POST, { rt, env: { INPUT_TOKEN: "", ...gh.env } });
    assert.match(gh.summary(), /To get a verdict, add a Protet token/);
    assert.match(gh.summary(), /utm_medium=summary/);
  }
});
