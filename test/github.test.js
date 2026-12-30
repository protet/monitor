const test = require("node:test");
const assert = require("node:assert");
const { commentPlan, repositoryIsPrivate, FORK_NOTE } = require("../src/github");

const env = { GITHUB_EVENT_NAME: "pull_request", GITHUB_REPOSITORY: "acme/app" };
const pr = (head, extra = {}) => ({
  pull_request: { number: 7, base: { repo: { full_name: "acme/app" } }, head: { repo: head }, ...extra },
});

test("a same-repo pull request gets a comment", () => {
  assert.deepStrictEqual(commentPlan(pr({ full_name: "acme/app", fork: false }), env), { post: true, number: 7, repo: "acme/app", note: "", runUrl: "" });
});

const same = { full_name: "acme/app", fork: false };
const answer = (status, body) => async () => ({ status, body: typeof body === "string" ? body : JSON.stringify(body) });

test("a comment shows flagged commands only when the API says the repository is private", async () => {
  assert.strictEqual(await repositoryIsPrivate("t", "acme/app", answer(200, { private: true })), true);
  assert.strictEqual(await repositoryIsPrivate("t", "acme/app", answer(200, { private: false })), false);
});

test("any failure to learn the visibility reads as public", async () => {
  const boom = async () => { throw new Error("network down"); };
  for (const request of [boom, answer(403, { private: true }), answer(404, "{}"), answer(200, "not json"), answer(200, {}), answer(200, { private: "true" }), answer(200, null)]) {
    assert.strictEqual(await repositoryIsPrivate("t", "acme/app", request), false);
  }
  assert.strictEqual(await repositoryIsPrivate("", "acme/app", answer(200, { private: true })), false);
  assert.strictEqual(await repositoryIsPrivate("t", "", answer(200, { private: true })), false);
  assert.strictEqual(await repositoryIsPrivate("t", "../x", answer(200, { private: true })), false);
});

test("the visibility request goes to the repository endpoint with the token, and the event file plays no part", async () => {
  let seen;
  await repositoryIsPrivate("tok", "acme/app", async (method, url, headers) => { seen = { method, url, auth: headers.authorization }; return { status: 200, body: "{}" }; });
  assert.deepStrictEqual(seen, { method: "GET", url: "https://api.github.com/repos/acme/app", auth: "Bearer tok" });
  assert.ok(!("showCommands" in commentPlan({ ...pr(same), repository: { private: true } }, env)));
});

test("the comment links the workflow run", () => {
  const url = commentPlan(pr(same), { ...env, GITHUB_SERVER_URL: "https://github.com/", GITHUB_RUN_ID: "123" }).runUrl;
  assert.strictEqual(url, "https://github.com/acme/app/actions/runs/123");
  assert.strictEqual(commentPlan(pr(same), { ...env, GITHUB_RUN_ID: "12/../3" }).runUrl, "");
});

test("fork pull requests are skipped with a note", () => {
  assert.deepStrictEqual(commentPlan(pr({ full_name: "someone/app", fork: true }), env), { post: false, note: FORK_NOTE });
  assert.deepStrictEqual(commentPlan(pr(null), env), { post: false, note: FORK_NOTE });
  assert.deepStrictEqual(commentPlan(pr({ full_name: "acme/app", fork: true }), env), { post: false, note: FORK_NOTE });
});

test("no pull request, no comment and no note", () => {
  assert.deepStrictEqual(commentPlan({}, { GITHUB_EVENT_NAME: "push" }), { post: false, note: "" });
  assert.deepStrictEqual(commentPlan(pr({ full_name: "acme/app" }), { GITHUB_EVENT_NAME: "push" }), { post: false, note: "" });
  assert.deepStrictEqual(commentPlan(null, env), { post: false, note: "" });
});
