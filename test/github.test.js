const test = require("node:test");
const assert = require("node:assert");
const { commentPlan, FORK_NOTE } = require("../src/github");

const env = { GITHUB_EVENT_NAME: "pull_request", GITHUB_REPOSITORY: "acme/app" };
const pr = (head, extra = {}) => ({
  pull_request: { number: 7, base: { repo: { full_name: "acme/app" } }, head: { repo: head }, ...extra },
});

test("a same-repo pull request gets a comment", () => {
  assert.deepStrictEqual(commentPlan(pr({ full_name: "acme/app", fork: false }), env), { post: true, number: 7, repo: "acme/app", note: "" });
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
