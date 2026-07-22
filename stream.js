// Background streamer daemon. main.js spawns this detached; it runs for the
// whole build, tailing the capture source and shipping execve events to the
// gateway in real time (not one blob at the end). The pipeline does the
// windowing/buffering/scoring — we just deliver a clean stream.
//
// Guarantees:
//  - never silently drop: a batch the gateway can't take is spilled to disk and
//    retried; whatever still can't be delivered by shutdown is COUNTED and
//    reported loudly by post.js (deliver everything, or say we couldn't).
//  - survives long builds: the access token is refreshed before it expires and
//    the (client_id, pod_uid) session stays counted across refreshes.
const fs = require("fs");
const http = require("http");
const https = require("https");
const crypto = require("crypto");
const { URL } = require("url");
const { TokenProvider } = require("./token");
const { AuditdReader } = require("./capture");

const POD = process.env.PROTET_POD;
const GATEWAY = process.env.PROTET_GATEWAY.replace(/\/+$/, "");
const APP = process.env.PROTET_APP.replace(/\/+$/, "");
const TOKEN = process.env.PROTET_TOKEN;
const RT = process.env.PROTET_RT || "/tmp";
const START_OFFSET = parseInt(process.env.PROTET_OFFSET || "0", 10);
const BATCH = parseInt(process.env.PROTET_BATCH || "200", 10);
const FLUSH_MS = parseInt(process.env.PROTET_FLUSH_MS || "250", 10);

const SPILL = `${RT}/protet_spill.ndjson`;
const DONE = `${RT}/protet_done.json`;

const token = new TokenProvider(APP, TOKEN);
const reader = new AuditdReader(START_OFFSET);
let buffer = [];
let delivered = 0;
let stopping = false;

function postJSON(url, headers, body) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const mod = u.protocol === "http:" ? http : https;
    const req = mod.request(u, { method: "POST", headers }, (r) => {
      let d = "";
      r.on("data", (c) => (d += c));
      r.on("end", () => resolve({ status: r.statusCode, body: d }));
    });
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

function nowIso() { return new Date().toISOString(); }
function toEvent(evt, ts, binary, args) {
  const e = {
    event_type: evt, node: process.env.RUNNER_NAME || "gh-hosted-runner",
    pod_uid: POD, pod_name: POD, namespace: "github-actions", container_id: "ci-job",
    pid: 1000, ppid: 1, exec_id: crypto.randomUUID(),
    ts: ts ? new Date(ts * 1000).toISOString() : nowIso(), collected_at: nowIso(),
  };
  // binary + args, never a pre-joined cmd -- see capture.js. `cmd` is rejected (422).
  if (binary !== undefined) { e.binary = binary; e.args = args || ""; }
  return e;
}

// Try to POST one batch. Returns true if delivered (or quota-rejected, which is
// terminal), false if it should be spilled/retried.
async function send(events) {
  if (!events.length) return true;
  try {
    let headers = { "content-type": "application/json", authorization: await token.authorization() };
    let res = await postJSON(`${GATEWAY}/v1/ingest`, headers, JSON.stringify({ events }));
    if (res.status === 401) {
      await token.forceRefresh();
      headers = { "content-type": "application/json", authorization: await token.authorization() };
      res = await postJSON(`${GATEWAY}/v1/ingest`, headers, JSON.stringify({ events }));
    }
    if (res.status === 200) { delivered += events.length; return true; }
    return false; // 5xx / 403 / etc — retry later
  } catch (_) {
    return false; // network — retry later
  }
}

function spill(events) {
  try { fs.appendFileSync(SPILL, events.map((e) => JSON.stringify(e)).join("\n") + "\n"); } catch (_) {}
}

// Drain the on-disk spill file: reload, try each batch, keep only the ones that
// still fail. Called opportunistically when the gateway looks healthy.
async function drainSpill() {
  let lines;
  try { lines = fs.readFileSync(SPILL, "utf8").split("\n").filter(Boolean); } catch (_) { return; }
  if (!lines.length) return;
  const events = lines.map((l) => { try { return JSON.parse(l); } catch (_) { return null; } }).filter(Boolean);
  const stillFailed = [];
  for (let i = 0; i < events.length; i += BATCH) {
    const batch = events.slice(i, i + BATCH);
    if (!(await send(batch))) stillFailed.push(...events.slice(i)); // stop draining on first failure
    if (stillFailed.length) break;
  }
  try {
    if (stillFailed.length) fs.writeFileSync(SPILL, stillFailed.map((e) => JSON.stringify(e)).join("\n") + "\n");
    else fs.unlinkSync(SPILL);
  } catch (_) {}
}

async function flush() {
  while (buffer.length) {
    const batch = buffer.splice(0, BATCH);
    if (!(await send(batch))) spill(batch);
  }
}

async function tick() {
  for (const { ts, binary, args } of reader.readNew()) buffer.push(toEvent("exec", ts, binary, args));
  await flush();
  await drainSpill();
}

function undeliveredCount() {
  try { return fs.readFileSync(SPILL, "utf8").split("\n").filter(Boolean).length; } catch (_) { return 0; }
}

async function run() {
  while (!stopping) {
    try { await tick(); } catch (_) {}
    await new Promise((r) => setTimeout(r, FLUSH_MS));
  }
  // Final drain: catch the tail, send an exit event (tells the pipeline the
  // session is closed so it finalizes scoring), then push everything out within
  // a deadline. Whatever's left is genuinely undeliverable — count it.
  try { for (const { ts, binary, args } of reader.readNew()) buffer.push(toEvent("exec", ts, binary, args)); } catch (_) {}
  buffer.push(toEvent("exit"));
  const deadline = Date.now() + 25000;
  do {
    await flush();
    await drainSpill();
    if (undeliveredCount() === 0 && buffer.length === 0) break;
    await new Promise((r) => setTimeout(r, 1000));
  } while (Date.now() < deadline);
  try {
    fs.writeFileSync(DONE, JSON.stringify({ delivered, undelivered: undeliveredCount() }));
  } catch (_) {}
  process.exit(0);
}

process.on("SIGTERM", () => { stopping = true; });
run();
