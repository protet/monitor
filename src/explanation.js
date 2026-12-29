const { enrichment } = require("./finding");

const MAX_LINES = 40;
const MAX_ACTIVITIES_PER_PROCESS = 5;
const MAX_LINE_CHARS = 300;
const MAX_INDENT = 6;
const REDACTED = "[REDACTED]";
const ZWSP = "\u{200b}";
const REPORTED_ROLES = new Set(["origin", "subtree"]);

const SECRET_KEY = "(?:pass(?:word|wd)?|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|auth(?:orization)?|credentials?|cookie|session[-_]?id)";
const PATTERNS = [
  [/\b([a-z][a-z0-9+.-]*:\/\/)[^\s/@:]+:[^\s/@]+@/gi, "$1" + REDACTED + "@"],
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)/g, REDACTED],
  [/\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16})\b/g, REDACTED],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}/g, REDACTED],
  [/((?:^|\s)(?:-u|--user|--proxy-user)(?:\s+|=))(?:"[^"]*"|'[^']*'|[^\s:]+:[^\s]+)/g, "$1" + REDACTED],
  [/\b(bearer|basic|token)(\s+)[A-Za-z0-9._~+\/=-]{8,}/gi, "$1$2" + REDACTED],
  [new RegExp("((?:^|[\\s\"'&?;,{(])[\\w.-]*" + SECRET_KEY + "[\\w.-]*[\"']?\\s*[=:]\\s*)(\"[^\"]*\"|'[^']*'|[^\\s&\"',;)}]+)", "gi"), "$1" + REDACTED],
  [new RegExp("((?:^|\\s)--?[\\w-]*" + SECRET_KEY + "[\\w-]*\\s+)(\"[^\"]*\"|'[^']*'|[^\\s-][^\\s]*)", "gi"), "$1" + REDACTED],
];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const OPAQUE = /[A-Za-z0-9+_=-]{32,}/g;
const looksOpaque = (s) => !UUID.test(s) && /[A-Z]/.test(s) && /[a-z]/.test(s) && /[0-9]/.test(s);
const CONTROL = /[\u{0}-\u{1f}\u{7f}\u{2028}\u{2029}]+/gu;

function redact(text) {
  let out = String(text == null ? "" : text);
  for (const [pattern, replacement] of PATTERNS) out = out.replace(pattern, replacement);
  return out.replace(OPAQUE, (s) => (looksOpaque(s) ? REDACTED : s));
}

function neutralize(text) {
  const flat = String(text).replace(CONTROL, " ").replace(/ {2,}/g, " ").trim();
  return flat.replace(/@/g, "@" + ZWSP).replace(/::/g, ":" + ZWSP + ":").replace(/##\[/g, "#" + ZWSP + "#[");
}

function clip(text) {
  return text.length <= MAX_LINE_CHARS ? text : text.slice(0, MAX_LINE_CHARS - 3) + "...";
}

const safeLine = (text) => clip(neutralize(redact(text)));

function activityText(evidence) {
  const d = evidence.data || {};
  const times = d.count > 1 ? ` (x${d.count})` : "";
  if (evidence.dst_endpoint) {
    const ep = evidence.dst_endpoint;
    const where = ep.hostname ? `${ep.hostname} (${ep.ip || "?"}:${ep.port || "?"})` : `${ep.ip || "?"}:${ep.port || "?"}`;
    return `-> connect ${where}${times}`;
  }
  if (evidence.query && evidence.query.hostname) return `-> dns ${evidence.query.hostname}${times}`;
  if (evidence.file && evidence.file.path) return `-> open ${evidence.file.path}${times}`;
  return "";
}

const isExplanation = (finding) => enrichment(finding, "finding_kind") === "explanation";
const isExplanationAvailable = (finding) => isExplanation(finding) && enrichment(finding, "explanation_status") === "available";

function flaggedLines(finding) {
  const evidences = Array.isArray(finding && finding.evidences) ? finding.evidences : [];
  const reported = (e) => e && e.process && e.data && REPORTED_ROLES.has(e.data.role);
  const procs = evidences.filter((e) => reported(e) && !activityText(e));
  if (!procs.length) return [];
  const top = Math.min(...procs.map((p) => Number(p.data.depth) || 0));
  const activities = new Map();
  for (const e of evidences) {
    const text = reported(e) ? activityText(e) : "";
    if (!text) continue;
    activities.set(e.process.uid, [...(activities.get(e.process.uid) || []), text]);
  }
  const lines = [];
  for (const p of procs) {
    const indent = "  ".repeat(Math.min(MAX_INDENT, Math.max(0, (Number(p.data.depth) || 0) - top)));
    lines.push(indent + "$ " + (p.process.cmd_line || p.process.name || "?"));
    const acts = activities.get(p.process.uid) || [];
    for (const a of acts.slice(0, MAX_ACTIVITIES_PER_PROCESS)) lines.push(indent + "  " + a);
    if (acts.length > MAX_ACTIVITIES_PER_PROCESS) lines.push(indent + `  -> ${acts.length - MAX_ACTIVITIES_PER_PROCESS} more`);
  }
  return lines;
}

function fenceFor(lines) {
  let longest = 0;
  for (const line of lines) for (const run of line.match(/`+/g) || []) longest = Math.max(longest, run.length);
  return "`".repeat(Math.max(3, longest + 1));
}

const NOT_IN_TIME = "The flagged commands were not available in time.";
const NOT_DETERMINED = "The flagged commands could not be determined for this build.";

function renderFlagged(finding) {
  if (!finding) return NOT_IN_TIME;
  if (!isExplanationAvailable(finding)) return NOT_DETERMINED;
  const raw = flaggedLines(finding);
  if (!raw.length) return NOT_DETERMINED;
  const shown = raw.slice(0, MAX_LINES).map((line) => {
    const indent = line.match(/^ */)[0];
    return indent + safeLine(line.slice(indent.length));
  });
  if (raw.length > MAX_LINES) shown.push(`... ${raw.length - MAX_LINES} more line(s)`);
  const fence = fenceFor(shown);
  return ["Where the suspicious activity started, and what it ran:", "", fence + "text", ...shown, fence].join("\n");
}

module.exports = { redact, neutralize, safeLine, flaggedLines, renderFlagged, isExplanation, isExplanationAvailable, REDACTED, NOT_IN_TIME, NOT_DETERMINED };
