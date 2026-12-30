const fs = require("fs");
const tetragon = require("./tetragon");
const { TokenProvider } = require("./token");
const { watchFeed } = require("./verdict-feed");
const { isFinal } = require("./finding");
const { isExplanation, renderFlagged, neutralize } = require("./explanation");
const { footer, MALICIOUS_NOTE, noTokenHelp } = require("./funnel");
const { resolveVerdict, shouldFail, TEXT } = require("./verdict");
const { appendJobSummary, readEvent, commentPlan, upsertPullRequestComment, repositoryIsPrivate } = require("./github");
const { inputValue, isEnabled, tempDir, stateFile, doneFile } = require("./runtime");

const dir = tempDir();
const DONE_WAIT_MS = parseInt(process.env.PROTET_DONE_WAIT_MS || "45000", 10);
const VERDICT_WAIT_MS = parseInt(process.env.PROTET_VERDICT_WAIT_MS || "300000", 10);
const EXPLANATION_WAIT_MS = parseInt(process.env.PROTET_EXPLANATION_WAIT_MS || "180000", 10);
const POLL_MS = 500;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

let tetragonStopped = false;
function stopTetragon() {
  if (tetragonStopped) return;
  tetragonStopped = true;
  try {
    tetragon.stop();
  } catch (_) {}
}

function readState() {
  try {
    return JSON.parse(fs.readFileSync(stateFile(dir), "utf8"));
  } catch (_) {
    return null;
  }
}

async function readDelivery(deadlineMs) {
  while (Date.now() < deadlineMs) {
    try {
      return JSON.parse(fs.readFileSync(doneFile(dir), "utf8"));
    } catch (_) {}
    await sleep(POLL_MS);
  }
  return null;
}

async function waitFor(watch, ready, ms) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline && !ready() && !watch.error()) await sleep(POLL_MS);
}

async function checkSession(state) {
  const tokens = new TokenProvider(state.app, inputValue("token"));
  const watch = watchFeed({
    gatewayUrl: state.gateway,
    session: state.session,
    tokens,
    timeoutMs: DONE_WAIT_MS + VERDICT_WAIT_MS + EXPLANATION_WAIT_MS + 10000,
  });

  try {
    if (state.pid) process.kill(state.pid, "SIGTERM");
  } catch (_) {}
  const delivery = await readDelivery(Date.now() + DONE_WAIT_MS);
  stopTetragon();
  if (!delivery) {
    watch.close();
    return {
      verdict: resolveVerdict({ unverified: "the event streamer did not finish, so delivery is unknown" }),
      deliverySummary: "unknown",
    };
  }

  await waitFor(watch, () => isFinal(watch.found), VERDICT_WAIT_MS);
  const verdict = resolveVerdict({ ...delivery, findings: watch.found, streamFailed: Boolean(watch.error()) });
  let explanation = null;
  if (verdict.state === "malicious") {
    console.log("Protet: malicious verdict; waiting for the flagged commands");
    await waitFor(watch, () => watch.found.some(isExplanation), EXPLANATION_WAIT_MS);
    explanation = watch.found.find(isExplanation) || null;
  }
  watch.close();
  const deliverySummary =
    delivery.undelivered > 0
      ? `⚠️ ${delivery.undelivered} event(s) could not be delivered`
      : `${delivery.delivered} events delivered`;
  return { verdict, deliverySummary, explanation };
}

function summaryMarkdown({ verdict, deliverySummary, explanation, notes = [], noToken = false }) {
  const text = TEXT[verdict.state];
  const reason = verdict.reason ? ` (${neutralize(verdict.reason)})` : "";
  const lines = ["### 🛡️ Protet Monitor", "", `**Verdict:** ${text.badge}${reason}`, "", `**Delivery:** ${deliverySummary}`, ""];
  if (verdict.state === "malicious") lines.push("**Flagged commands**", "", renderFlagged(explanation), "", MALICIOUS_NOTE, "");
  if (noToken) lines.push(noTokenHelp("summary"), "");
  for (const note of notes) lines.push(`_${note}_`, "");
  lines.push("---", "", footer("summary"), "");
  return lines.join("\n");
}

function commentBody({ verdict, explanation }, { showCommands = false, runUrl = "" } = {}) {
  const text = TEXT[verdict.state];
  const parts = [text.pr];
  if (verdict.state === "malicious") {
    if (showCommands) parts.push("", renderFlagged(explanation));
    else parts.push("", runUrl ? `The flagged commands are in the [workflow run](${runUrl}).` : "The flagged commands are in the workflow run.");
  }
  parts.push("", footer("comment"));
  return parts.join("\n");
}

async function report(result) {
  const { verdict, deliverySummary } = result;
  const notes = [];
  if (isEnabled("comment")) {
    const plan = commentPlan(readEvent());
    if (plan.note) notes.push(plan.note);
    const showCommands = plan.post && (await repositoryIsPrivate(inputValue("github-token"), process.env.GITHUB_REPOSITORY));
    if (plan.post && !(await upsertPullRequestComment(commentBody(result, { showCommands, runUrl: plan.runUrl }), plan))) {
      notes.push("The pull request comment could not be posted. The comment needs pull-requests: write.");
    }
  }
  appendJobSummary(summaryMarkdown({ ...result, notes }));

  const reason = verdict.reason ? ` (${neutralize(verdict.reason)})` : "";
  console.log("\n" + "═".repeat(58));
  console.log(TEXT[verdict.state].badge.replace(/\*\*/g, "") + reason);
  console.log(`  ${deliverySummary}`);
  console.log("═".repeat(58));

  if (shouldFail(verdict.state, { failOnMalicious: isEnabled("fail-on-malicious") })) {
    console.log(`::error::Protet verdict for this build: ${verdict.state}`);
    process.exitCode = 1;
  }
}

async function main() {
  const state = readState();
  if (!state) {
    stopTetragon();
    console.log("::warning::Protet: no session state, monitoring did not start");
    return report({ verdict: resolveVerdict({ unverified: "monitoring did not start" }), deliverySummary: "nothing sent" });
  }
  if (!state.session) stopTetragon();
  if (state.unsupported) return report({ verdict: resolveVerdict({ unsupported: state.unsupported }), deliverySummary: "not applicable" });
  if (state.unverified) {
    return report({ verdict: resolveVerdict({ unverified: state.unverified }), deliverySummary: "nothing sent", noToken: Boolean(state.noToken) });
  }
  try {
    return report(await checkSession(state));
  } finally {
    stopTetragon();
  }
}

async function onError(e) {
  console.log("::warning::Protet post step error: " + ((e && e.message) || e));
  stopTetragon();
  try {
    await report({ verdict: resolveVerdict({ unverified: "the monitor hit an internal error" }), deliverySummary: "unknown" });
  } catch (_) {
    console.log("Protet: unverified (the monitor hit an internal error)");
  }
}

if (require.main === module) main().catch(onError);

module.exports = { summaryMarkdown, commentBody };
