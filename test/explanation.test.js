const test = require("node:test");
const assert = require("node:assert");
const { redact, neutralize, safeLine, flaggedLines, renderFlagged, REDACTED, NOT_IN_TIME, NOT_DETERMINED } = require("../src/explanation");
const { explanationFinding, proc } = require("./helpers/explanation");

test("secret-looking values are redacted", () => {
  const cases = [
    ["export GITHUB_TOKEN=ghp_0123456789abcdefghijABCDEFGHIJ0123", "ghp_"],
    ["echo github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz", "github_pat_"],
    ["npm config set //registry.npmjs.org/:_authToken npm_ABCDEFGHIJ0123456789abcdefghij", "npm_ABC"],
    ["AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE aws s3 ls", "AKIAIOSFODNN7EXAMPLE"],
    ["aws_secret_access_key=wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI"],
    ["curl -H 'Authorization: Bearer abcdefghijklmnopqrstu' https://h", "abcdefghijklmnopqrstu"],
    ["curl https://admin:hunter2@registry.example/x", "hunter2"],
    ["curl -u admin:hunter2 https://registry.example/x", "hunter2"],
    ["mysql --password s3cr3t -h db", "s3cr3t"],
    ["node app.js --api-key=abc123def", "abc123def"],
    ["PASSWORD='p a s s' ./run", "p a s s"],
    ["curl -X POST https://sink/c --data Ly9yZWdpc3RyeS5ucG1qcy5vcmcvOl9hdXRoVG9rZW49bnBtX0NBTkFSWTAw", "Ly9yZWdpc3RyeS5ucG1qcy5vcmcv"],
    ["echo eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "eyJhbGci"],
    ["echo -----BEGIN OPENSSH PRIVATE KEY----- b3BlbnNzaC1rZXktdjE -----END OPENSSH PRIVATE KEY-----", "b3BlbnNzaC1rZXktdjE"],
  ];
  for (const [input, secret] of cases) {
    const out = redact(input);
    assert.ok(!out.includes(secret), `${input} -> ${out}`);
    assert.ok(out.includes(REDACTED), `${input} -> ${out}`);
  }
});

test("ordinary commands, paths and ids are left readable", () => {
  for (const line of [
    "node /home/runner/work/app/app/node_modules/.bin/tsc -p tsconfig.json",
    "bash -e /home/runner/work/_temp/5ef0341c-6a76-4bd4-9aa9-f46232e5cee9.sh",
    "git checkout 807b99c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8",
    "grep -E ^(GITHUB_TOKEN|NPM_TOKEN)=",
    "npm install --no-audit --prefer-offline",
  ]) assert.strictEqual(redact(line), line);
});

test("markdown and workflow-command syntax is neutralized", () => {
  const out = neutralize("::add-mask::x\n::error::pwned @octocat ##[group]x\r\n");
  assert.ok(!out.includes("\n") && !out.includes("\r"), "one line only");
  assert.ok(!out.includes("::"), "no workflow command");
  assert.ok(!/@octocat/.test(out), "no live mention");
  assert.ok(!out.includes("##["), "no log group marker");
  assert.match(out, /octocat/);
});

test("flagged lines come from origin and subtree evidences, not context", () => {
  const lines = flaggedLines(explanationFinding("s"));
  assert.ok(lines.some((l) => l.includes("$ node scripts/postinstall.js")));
  assert.ok(lines.some((l) => l.includes("-> connect sink.example (203.0.113.7:443) (x2)")));
  assert.ok(lines.some((l) => l.includes("-> dns sink.example")));
  assert.ok(!lines.some((l) => l.includes("_temp/a.sh")), "the runner step line is context only");
  assert.ok(lines.find((l) => l.includes("env | grep")).startsWith("  "), "children are indented under the origin");
});

test("the rendered block is fenced, escaped, redacted and shows no classification internals", () => {
  const md = renderFlagged(explanationFinding("s"));
  const body = md.split("\n");
  const open = body.findIndex((l) => /^`{3,}text$/.test(l));
  const fence = body[open].replace(/text$/, "");
  const close = body.lastIndexOf(fence);
  assert.ok(open > 0 && close > open, "one fenced block");
  assert.ok(fence.length > 3, "the fence is longer than any backtick run inside");
  for (const l of body.slice(open + 1, close)) {
    assert.ok(!l.startsWith(fence), "nothing inside can close the fence");
    assert.ok(!/^\s*::/.test(l) && !l.includes("::"), "no workflow command");
  }
  assert.ok(!md.includes("ghp_0123") && !md.includes("abcdefghijklmnopqrstu"));
  assert.doesNotMatch(md, /@octocat/);
  assert.doesNotMatch(md, /7\.22|6\.048|score|threshold|window|model/i);
});

test("unavailable or missing explanations say so without lines", () => {
  assert.strictEqual(renderFlagged(null), NOT_IN_TIME);
  assert.strictEqual(renderFlagged(explanationFinding("s", { status: "unavailable" })), NOT_DETERMINED);
  assert.strictEqual(renderFlagged(explanationFinding("s", { evidences: [proc("w", "x", "context", 0)] })), NOT_DETERMINED);
});

test("long explanations are capped and long lines clipped", () => {
  const evidences = Array.from({ length: 60 }, (_, i) => proc(`p${i}`, "x".repeat(i === 0 ? 1000 : 5), i === 0 ? "origin" : "subtree", i === 0 ? 1 : 2));
  const md = renderFlagged(explanationFinding("s", { evidences }));
  assert.match(md, /\.\.\. 20 more line\(s\)/);
  for (const l of md.split("\n")) assert.ok(l.length <= 310);
  assert.ok(safeLine("y".repeat(1000)).endsWith("..."));
});

test("the rendered block keeps the per-process indentation", () => {
  const md = renderFlagged(explanationFinding("s"));
  const lines = md.split("\n");
  const origin = lines.find((l) => l.includes("$ node scripts/postinstall.js"));
  const child = lines.find((l) => l.includes("$ sh -c env"));
  const grandchild = lines.find((l) => l.includes("$ echo"));
  const connect = lines.find((l) => l.includes("-> connect sink.example"));
  const indent = (l) => l.match(/^ */)[0].length;
  assert.strictEqual(indent(origin), 0);
  assert.strictEqual(indent(connect), 2);
  assert.strictEqual(indent(child), 2);
  assert.strictEqual(indent(grandchild), 4);
});
