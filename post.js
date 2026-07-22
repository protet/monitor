// Protet monitor — post step. Runs after every build step. The streamer daemon
// (started in main.js) has been shipping events all along; this stops it, waits
// for delivery to finish, reads the verdict for this session, and reports.
const fs = require("fs");
const http = require("http");
const https = require("https");
const { URL } = require("url");
const capture = require("./capture");

const T = process.env.RUNNER_TEMP || "/tmp";
const inp = (n) => (process.env["INPUT_" + n.toUpperCase()] || "").trim();
const NOW = () => new Date().toISOString();

let state;
try {
  state = JSON.parse(fs.readFileSync(`${T}/protet_state.json`, "utf8"));
} catch (_) {
  console.log("::warning::Protet: no session state — monitoring did not start");
  process.exit(0);
}
const POD = state.pod;
const APP = (state.app || "").replace(/\/+$/, "");
const INGEST = inp("token");
const FAIL_ON_MAL = /^(1|true|yes)$/i.test(inp("fail-on-malicious"));

function httpsJSON(method, url, headers, body) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const mod = u.protocol === "http:" ? http : https;
    const req = mod.request(u, { method, headers }, (r) => {
      let d = ""; r.on("data", (c) => (d += c)); r.on("end", () => resolve({ status: r.statusCode, body: d }));
    });
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

function enr(f, name) { for (const e of f.enrichments || []) if (e.name === name) return e.value; }
function podOf(f) { return enr(f, "pod_uid") || (f.container && f.container.pod_name) || ""; }
// The deep chain (chain_command_1..N) is emitted in window/execution order, so
// rendering it in that order is chronological — and it already contains hit1 at
// its real position. Only when there's no deep chain (shallow tier / quota spent)
// do we fall back to the single hit1 command.
function chainOf(f) {
  const chain = [];
  for (let i = 1; i <= 24; i++) { const v = enr(f, "chain_command_" + i); if (v) chain.push(v); }
  if (chain.length) return chain;
  const h = enr(f, "hit1_command");
  return h ? [h] : [];
}

// Durable, session-filtered verdict feed. Resumes from the retained window, so
// findings the pipeline emitted *while the build ran* are here too.
function startFindingsWatch() {
  const found = [];
  const u = new URL(`${APP}/v1/findings/stream?session=${encodeURIComponent(POD)}`);
  const mod = u.protocol === "http:" ? http : https;
  const req = mod.get(u, { headers: { authorization: `Bearer ${INGEST}`, accept: "text/event-stream" } }, (r) => {
    r.setEncoding("utf8");
    let buf = "";
    r.on("data", (chunk) => {
      buf += chunk; let i;
      while ((i = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1);
        if (line.startsWith("data:")) {
          try { const f = JSON.parse(line.slice(5).trim()); if (podOf(f) === POD) found.push(f); } catch (_) {}
        }
      }
    });
  });
  req.on("error", () => {});
  const timer = setTimeout(() => { try { req.destroy(); } catch (_) {} }, 120000);
  if (timer.unref) timer.unref();
  return { found, close: () => { try { req.destroy(); } catch (_) {} } };
}

async function readDone(deadlineMs) {
  while (Date.now() < deadlineMs) {
    try { return JSON.parse(fs.readFileSync(`${T}/protet_done.json`, "utf8")); } catch (_) {}
    await new Promise((r) => setTimeout(r, 500));
  }
  return null;
}

function writeJobSummary(md) {
  const p = process.env.GITHUB_STEP_SUMMARY;
  if (p) { try { fs.appendFileSync(p, md + "\n"); } catch (_) {} }
}

// Sticky PR comment. Only a malicious verdict *creates* a comment — a clean run
// leaves the PR quiet (createIfMissing false). But if a prior run already left a
// comment, we always update it, so a build that went 🔴→🟢 resolves in place
// instead of stranding a stale red comment.
const MARKER = "<!-- protet-runtime-monitor -->";
async function stickyPrComment(body, { createIfMissing = true } = {}) {
  const token = inp("github-token");
  if (!token || process.env.GITHUB_EVENT_NAME !== "pull_request") return;
  try {
    const ev = JSON.parse(fs.readFileSync(process.env.GITHUB_EVENT_PATH, "utf8"));
    const num = ev.pull_request && ev.pull_request.number;
    const repo = process.env.GITHUB_REPOSITORY;
    if (!num || !repo) return;
    const h = { authorization: `Bearer ${token}`, "content-type": "application/json", "user-agent": "protet-monitor", accept: "application/vnd.github+json" };
    const full = `${MARKER}\n${body}`;
    const list = await httpsJSON("GET", `https://api.github.com/repos/${repo}/issues/${num}/comments?per_page=100`, h);
    const existing = (JSON.parse(list.body) || []).find((c) => (c.body || "").includes(MARKER));
    if (existing) {
      await httpsJSON("PATCH", `https://api.github.com/repos/${repo}/issues/comments/${existing.id}`, h, JSON.stringify({ body: full }));
    } else if (createIfMissing) {
      await httpsJSON("POST", `https://api.github.com/repos/${repo}/issues/${num}/comments`, h, JSON.stringify({ body: full }));
    }
  } catch (_) {}
}

async function main() {
  // Start listening before we finalize, so we don't miss the closing verdict.
  const watch = startFindingsWatch();

  // Tell the streamer to flush the tail + send the session-closed event, then
  // exit. It writes protet_done.json with delivery counts.
  try { if (state.pid) process.kill(state.pid, "SIGTERM"); } catch (_) {}
  const done = await readDone(Date.now() + 32000) || { delivered: 0, undelivered: 0 };
  capture.disarm();

  // Wait for findings now that the session is closed. The pipeline emits the
  // score-bearing `window` finding first, then the `explanation` finding
  // (command attribution) from the downstream service — which can lag the verdict
  // by tens of seconds under load. The findings feed is durable, so we can afford
  // to wait: stop as soon as we have the *deep* chain; if only a shallow
  // explanation (hit1, no chain) has arrived, give the deep one a short window to
  // catch up, then proceed; a benign build (no findings) just uses the full time.
  const deadline = Date.now() + 90000;
  const SHALLOW_SETTLE_MS = 12000;
  let shallowAt = 0;
  while (Date.now() < deadline) {
    const haveWindow = watch.found.some((f) => enr(f, "window_score") != null);
    const haveChain = watch.found.some((f) => enr(f, "chain_command_1"));
    const haveHit1 = watch.found.some((f) => enr(f, "hit1_command"));
    if (haveWindow && haveChain) break;
    if (haveWindow && haveHit1) {
      if (!shallowAt) shallowAt = Date.now();
      if (Date.now() - shallowAt > SHALLOW_SETTLE_MS) break;
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
  watch.close();

  const found = watch.found;
  // The pipeline emits two finding kinds per flagged window: a `window` finding
  // (carries window_score → the verdict) and a separate `explanation` finding
  // (carries hit1_command + chain_command_N → the attribution). Read each from
  // its own kind; don't assume found[0] is either one.
  const windows = found.filter((f) => enr(f, "window_score") != null);
  // A window can be explained more than once (at-least-once redelivery: a shallow
  // fallback plus the full deep chain). Prefer the richest attribution — the
  // explanation finding with the longest chain.
  const explain = found
    .filter((f) => enr(f, "finding_kind") === "explanation" || enr(f, "hit1_command"))
    .sort((a, b) => chainOf(b).length - chainOf(a).length)[0];
  const alert = windows.slice().sort((a, b) => parseFloat(enr(b, "window_score") || 0) - parseFloat(enr(a, "window_score") || 0))[0];
  const top = windows.reduce((m, f) => Math.max(m, parseFloat(enr(f, "window_score") || 0)), 0);
  const malicious = windows.length > 0;
  const delivery = done.undelivered > 0
    ? `⚠️ ${done.undelivered} event(s) could not be delivered`
    : `${done.delivered} events delivered`;

  // Honest verdict. A no-finding result is only "benign" when delivery actually
  // succeeded — otherwise it's "couldn't confirm", never a false green.
  let verdict, line, severity;
  if (done.delivered === 0 && done.undelivered === 0) {
    severity = "nocapture";
    verdict = "⚠️ **No events captured** — verdict unavailable (auditd may be unavailable on this runner).";
    line = "⚠️ Protet: no execve captured — couldn't score this build.";
  } else if (done.undelivered > 0 && !malicious) {
    severity = "incomplete";
    verdict = `⚠️ **Verdict incomplete** — ${done.undelivered} event(s) undelivered; check your Protet dashboard.`;
    line = `⚠️ Protet: ${done.undelivered} events undelivered — verdict incomplete, see dashboard.`;
  } else if (malicious) {
    severity = "malicious";
    verdict = `🔴 **Malicious** — max window score \`${top.toFixed(4)}\` across ${windows.length} finding(s).`;
    line = `🛡️ **Protet: 🔴 malicious** — max window score \`${top.toFixed(4)}\` across ${windows.length} finding(s).`;
  } else {
    severity = "benign";
    verdict = "🟢 **Benign** — no window crossed the alert threshold.";
    line = `🛡️ **Protet: 🟢 benign** — ${done.delivered} process events scored, nothing crossed the threshold.`;
  }

  // Attribution: the alert's own title/desc, and the flagged command chain from
  // the explanation finding (hit1 always present; full chain on entitled tiers).
  const info = (alert && alert.finding_info) || (explain && explain.finding_info);
  const chain = explain ? chainOf(explain) : [];
  const md = [
    "### 🛡️ Protet Runtime Monitor",
    "",
    `**Verdict:** ${verdict}`,
    "",
    `**Delivery:** ${delivery}`,
    "",
  ];
  if (info) md.push(`> **${info.title}**`, ">", `> ${info.desc}`, "");
  if (chain.length) md.push("**Flagged command chain:**", "```", ...chain, "```", "");
  writeJobSummary(md.join("\n"));

  console.log("\n" + "═".repeat(58));
  console.log(verdict.replace(/\*\*/g, "").replace(/`/g, ""));
  if (chain.length) { console.log("  chain:"); chain.forEach((c) => console.log("    " + c)); }
  console.log(`  ${delivery}`);
  console.log("═".repeat(58));

  const commentBody = chain.length
    ? `${line}\n\n<details><summary>flagged command chain</summary>\n\n\`\`\`\n${chain.join("\n")}\n\`\`\`\n</details>`
    : line;
  // Only a malicious verdict creates a PR comment; other states update an
  // existing one (to resolve a prior 🔴) but never post fresh noise on a clean PR.
  await stickyPrComment(commentBody, { createIfMissing: severity === "malicious" });

  if (malicious && FAIL_ON_MAL) {
    console.log("::error::Protet detected malicious activity in this build session");
    process.exit(1);
  }
}

main().catch((e) => console.log("::warning::Protet post step error: " + (e.message || e)));
