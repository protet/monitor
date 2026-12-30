const fs = require("fs");
const { requestJSON } = require("./http");
const { inputValue } = require("./runtime");

const API = "https://api.github.com";
const COMMENT_MARKER = "<!-- protet-monitor -->";
const LEGACY_COMMENT_MARKER = "<!-- protet-runtime-monitor -->";const PR_EVENTS = new Set(["pull_request", "pull_request_target"]);
const FORK_NOTE = "The pull request comment was skipped: this pull request comes from a fork, and its token cannot write comments.";

function appendJobSummary(markdown) {
  const file = process.env.GITHUB_STEP_SUMMARY;
  if (!file) return;
  try {
    fs.appendFileSync(file, markdown + "\n");
  } catch (_) {}
}

function readEvent(env = process.env) {
  try {
    return JSON.parse(fs.readFileSync(env.GITHUB_EVENT_PATH, "utf8"));
  } catch (_) {
    return null;
  }
}

async function repositoryIsPrivate(token, repo, request = requestJSON) {
  if (!token || !/^[A-Za-z0-9][\w.-]*\/(?!\.\.?$)[\w.-]+$/.test(repo || "")) return false;
  const headers = {
    authorization: `Bearer ${token}`,
    "user-agent": "protet-monitor",
    accept: "application/vnd.github+json",
  };
  try {
    const res = await request("GET", `${API}/repos/${repo}`, headers);
    return res.status === 200 && JSON.parse(res.body).private === true;
  } catch (_) {
    return false;
  }
}

function runUrl(env = process.env) {
  const server = (env.GITHUB_SERVER_URL || "https://github.com").replace(/\/+$/, "");
  if (!env.GITHUB_REPOSITORY || !/^\d+$/.test(env.GITHUB_RUN_ID || "")) return "";
  return `${server}/${env.GITHUB_REPOSITORY}/actions/runs/${env.GITHUB_RUN_ID}`;
}

function commentPlan(event, env = process.env) {
  if (!PR_EVENTS.has(env.GITHUB_EVENT_NAME) || !event || !event.pull_request) return { post: false, note: "" };
  const pr = event.pull_request;
  const base = (pr.base && pr.base.repo && pr.base.repo.full_name) || env.GITHUB_REPOSITORY || "";
  const head = pr.head && pr.head.repo ? pr.head.repo.full_name : "";
  if (!head || head !== base || (pr.head.repo && pr.head.repo.fork)) return { post: false, note: FORK_NOTE };
  return { post: true, number: pr.number, repo: base, note: "", runUrl: runUrl(env) };
}

async function upsertPullRequestComment(body, plan) {
  const token = inputValue("github-token");
  if (!token || !plan.post || !plan.number || !plan.repo) return false;
  const headers = {
    authorization: `Bearer ${token}`,
    "content-type": "application/json",
    "user-agent": "protet-monitor",
    accept: "application/vnd.github+json",
  };
  const payload = JSON.stringify({ body: `${COMMENT_MARKER}\n${body}` });
  try {
    const listed = await requestJSON("GET", `${API}/repos/${plan.repo}/issues/${plan.number}/comments?per_page=100`, headers);
    const existing = (JSON.parse(listed.body) || []).find((c) => (c.body || "").includes(COMMENT_MARKER) || (c.body || "").includes(LEGACY_COMMENT_MARKER));
    const res = existing
      ? await requestJSON("PATCH", `${API}/repos/${plan.repo}/issues/comments/${existing.id}`, headers, payload)
      : await requestJSON("POST", `${API}/repos/${plan.repo}/issues/${plan.number}/comments`, headers, payload);
    return res.status >= 200 && res.status < 300;
  } catch (_) {
    return false;
  }
}

module.exports = { appendJobSummary, readEvent, commentPlan, upsertPullRequestComment, repositoryIsPrivate, runUrl, FORK_NOTE, COMMENT_MARKER };
