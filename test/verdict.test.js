const test = require("node:test");
const assert = require("node:assert");
const { resolveVerdict, shouldFail, TEXT, STATES } = require("../src/verdict");
const { isFinal } = require("../src/finding");

const f = (...pairs) => ({ enrichments: pairs.map(([name, value]) => ({ name, value })) });
const podBenign = f(["finding_kind", "pod"], ["verdict", "benign"]);
const podMalicious = f(["finding_kind", "pod"], ["verdict", "malicious"]);
const flagged = f(["finding_kind", "window"], ["window_score", "0.9"]);
const ok = { delivered: 10, undelivered: 0 };

test("malicious: flagged finding or malicious closed-session finding", () => {
  assert.strictEqual(resolveVerdict({ ...ok, findings: [flagged] }).state, "malicious");
  assert.strictEqual(resolveVerdict({ ...ok, findings: [podMalicious] }).state, "malicious");
});

test("benign only with a benign closed-session finding and full delivery", () => {
  assert.strictEqual(resolveVerdict({ ...ok, findings: [podBenign] }).state, "benign");
});

test("unverified is never benign: no finding, timeout, stream failure, undelivered, nothing captured", () => {
  const cases = [
    { ...ok, findings: [] },
    { ...ok, findings: [], streamFailed: true },
    { delivered: 10, undelivered: 2, findings: [podBenign] },
    { delivered: 0, undelivered: 0, findings: [podBenign] },
    { ...ok, findings: [f(["finding_kind", "no_signal"])] },
  ];
  for (const c of cases) assert.strictEqual(resolveVerdict(c).state, "unverified");
});

test("unsupported runner wins over everything", () => {
  assert.strictEqual(resolveVerdict({ unsupported: true, findings: [flagged] }).state, "unsupported");
});

test("isFinal only for closed-session verdicts", () => {
  assert.strictEqual(isFinal([]), false);
  assert.strictEqual(isFinal([podBenign]), true);
});

test("fail flags: the default never fails; fail-on-malicious covers malicious only", () => {
  for (const state of ["malicious", "benign", "unverified", "unsupported"]) assert.strictEqual(shouldFail(state, {}), false);
  assert.strictEqual(shouldFail("malicious", { failOnMalicious: true }), true);
  for (const state of ["benign", "unverified", "unsupported"]) assert.strictEqual(shouldFail(state, { failOnMalicious: true }), false);
});

test("exactly four verdict states", () => {
  assert.deepStrictEqual(STATES, ["malicious", "benign", "unverified", "unsupported"]);
});

test("unverified copy never reads as benign", () => {
  assert.doesNotMatch(TEXT.unverified.badge + TEXT.unverified.pr, /benign/i);
  assert.match(TEXT.unverified.badge, /not a clean result/);
});

const podUnverified = f(["finding_kind", "pod"], ["verdict", "unverified"], ["unverified_reason", "no_supported_activity"]);

test("a closed session the service could read nothing from is final and unverified, with its reason", () => {
  assert.strictEqual(isFinal([podUnverified]), true);
  const v = resolveVerdict({ ...ok, findings: [podUnverified] });
  assert.strictEqual(v.state, "unverified");
  assert.match(v.reason, /no supported activity was observed/);
  assert.doesNotMatch(v.reason, /no_supported_activity/);
});

test("an unknown reason code still reads unverified, with a generic message", () => {
  const v = resolveVerdict({ ...ok, findings: [f(["finding_kind", "pod"], ["verdict", "unverified"], ["unverified_reason", "x"])] });
  assert.strictEqual(v.state, "unverified");
  assert.match(v.reason, /could not verify/);
});

test("a control:end with no rows yields no finding: the timeout path reads unverified", () => {
  const v = resolveVerdict({ ...ok, findings: [] });
  assert.strictEqual(v.state, "unverified");
  assert.match(v.reason, /timeout/);
});

test("states decided before sending carry their own reason", () => {
  assert.deepStrictEqual(resolveVerdict({ unverified: "no Protet token was provided" }), { state: "unverified", reason: "no Protet token was provided" });
  assert.deepStrictEqual(resolveVerdict({ unsupported: "Tetragon did not become ready in time on this runner" }).state, "unsupported");
});

test("a refusal by the service is named in the reason", () => {
  const v = resolveVerdict({ delivered: 0, undelivered: 5, rejection: "invalid_scope", findings: [] });
  assert.match(v.reason, /5 event\(s\) could not be delivered; the service refused them \(invalid_scope\)/);
});

test("verdict copy names no ecosystem", () => {
  for (const t of Object.values(TEXT)) assert.doesNotMatch(t.badge + t.pr, /npm/i);
});
