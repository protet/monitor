const crypto = require("crypto");

const SESSION_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const MAX_LENGTH = 128;

const clean = (value) => String(value || "").replace(/[^A-Za-z0-9._:-]/g, "_");

function sessionId(env = process.env, suffix = crypto.randomBytes(4).toString("hex")) {
  const head = `gh-${clean(env.GITHUB_RUN_ID) || "0"}-${clean(env.GITHUB_RUN_ATTEMPT) || "1"}-${clean(env.GITHUB_JOB) || "job"}`;
  const id = `${head.slice(0, MAX_LENGTH - suffix.length - 1)}-${suffix}`;
  if (!SESSION_ID.test(id)) throw new Error(`invalid session id ${id}`);
  return id;
}

module.exports = { sessionId, SESSION_ID };
