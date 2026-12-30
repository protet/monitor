const test = require("node:test");
const assert = require("node:assert");
const { summaryMarkdown, commentBody } = require("../src/post");
const { footer, noTokenHelp, MALICIOUS_NOTE } = require("../src/funnel");
const { explanationFinding } = require("./helpers/explanation");

const SUMMARY_LINK = "https://protet.io/gitlab?utm_source=github-action&utm_medium=summary";
const COMMENT_LINK = "https://protet.io/gitlab?utm_source=github-action&utm_medium=comment";
const SIGNUP_LINK = "https://protet.io/signup?utm_source=github-action&utm_medium=summary";
const BANNED = /detonat|sandbox|runtime security|!|\bAI\b/i;

const verdicts = {
  malicious: { state: "malicious" },
  benign: { state: "benign" },
  unverified: { state: "unverified", reason: "no verdict was received before the timeout" },
  unsupported: { state: "unsupported", reason: "this runner OS is not supported (Linux required)" },
};

test("the summary ends with the footer and its link on every verdict", () => {
  for (const verdict of Object.values(verdicts)) {
    const md = summaryMarkdown({ verdict, deliverySummary: "3 events delivered", explanation: explanationFinding("s") });
    const lines = md.trimEnd().split("\n");
    assert.strictEqual(lines[lines.length - 1], footer("summary"), verdict.state);
    assert.strictEqual(lines[lines.length - 3], "---");
    assert.ok(md.includes(`[protet.io/gitlab](${SUMMARY_LINK})`));
    assert.strictEqual(md.split(SUMMARY_LINK).length, 2, "one link");
  }
});

test("a malicious summary adds one line about the full product after the flagged commands", () => {
  const md = summaryMarkdown({ verdict: verdicts.malicious, deliverySummary: "x", explanation: explanationFinding("s") });
  const fenceEnd = md.lastIndexOf("```");
  assert.ok(md.indexOf(MALICIOUS_NOTE) > fenceEnd);
  for (const verdict of [verdicts.benign, verdicts.unverified, verdicts.unsupported]) {
    assert.ok(!summaryMarkdown({ verdict, deliverySummary: "x" }).includes(MALICIOUS_NOTE));
  }
});

test("the no-token summary says how to get a token, with the signup link", () => {
  const md = summaryMarkdown({ verdict: { state: "unverified", reason: "no Protet token was provided" }, deliverySummary: "nothing sent", noToken: true });
  assert.ok(md.includes(`[protet.io/signup](${SIGNUP_LINK})`));
  assert.ok(md.includes("`PROTET_TOKEN`"));
  assert.ok(md.indexOf(noTokenHelp("summary")) < md.indexOf(footer("summary")));
  assert.ok(!md.includes("::"), "no workflow command");
  assert.ok(!/(^|\s)@\w/.test(md), "no mention");
  assert.strictEqual((md.match(/`/g) || []).length % 2, 0, "backticks are balanced");
  assert.ok(!summaryMarkdown({ verdict: verdicts.unverified, deliverySummary: "x" }).includes("protet.io/signup"));
});

test("the pull request comment carries the same footer, tagged as a comment", () => {
  for (const verdict of Object.values(verdicts)) {
    const body = commentBody({ verdict, explanation: explanationFinding("s") }, { showCommands: true });
    assert.ok(body.trimEnd().endsWith(footer("comment")));
    assert.ok(body.includes(COMMENT_LINK));
    assert.ok(!body.includes("utm_medium=summary"));
  }
});

const RUN = "https://github.com/acme/app/actions/runs/123";

test("a public repository comment carries the verdict and a link, never the commands", () => {
  const body = commentBody({ verdict: verdicts.malicious, explanation: explanationFinding("s") }, { showCommands: false, runUrl: RUN });
  assert.ok(body.includes("malicious"));
  assert.ok(body.includes(`[workflow run](${RUN})`));
  assert.ok(body.trimEnd().endsWith(footer("comment")));
  for (const leaked of ["postinstall", "sink.example", "curl", "```", "$ ", "203.0.113.7", "Where the suspicious activity"]) assert.ok(!body.includes(leaked), leaked);
});

test("a comment without an explicit show-commands choice is the public one", () => {
  const body = commentBody({ verdict: verdicts.malicious, explanation: explanationFinding("s") });
  assert.ok(!body.includes("postinstall"));
  assert.ok(body.includes("workflow run"));
});

test("a private repository comment keeps the flagged commands", () => {
  const body = commentBody({ verdict: verdicts.malicious, explanation: explanationFinding("s") }, { showCommands: true, runUrl: RUN });
  assert.ok(body.includes("node scripts/postinstall.js"));
  assert.ok(!body.includes("[workflow run]"));
});

test("non-malicious verdicts read the same in a public comment", () => {
  for (const verdict of [verdicts.benign, verdicts.unverified, verdicts.unsupported]) {
    const text = commentBody({ verdict, explanation: null }, { showCommands: true });
    assert.strictEqual(commentBody({ verdict, explanation: null }, { showCommands: false, runUrl: RUN }), text);
  }
});

test("funnel copy is calm and uses no banned words", () => {
  for (const text of [footer("summary"), footer("comment"), noTokenHelp("summary"), MALICIOUS_NOTE]) {
    assert.doesNotMatch(text.replace(/\(https:[^)]*\)/g, ""), BANNED);
  }
});
