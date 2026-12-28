const { enrichment, isMalicious, isBenign, isUnverified } = require("./finding");

const UNVERIFIED_REASONS = {
  no_supported_activity: "no supported activity was observed in this build",
};

const TEXT = {
  malicious: {
    badge: "🔴 **Malicious** — suspicious activity detected in this build.",
    pr: "🛡️ **Protet: 🔴 malicious** — suspicious activity detected in this build.",
  },
  benign: {
    badge: "🟢 **Benign** — no suspicious activity detected in this npm build.",
    pr: "🛡️ **Protet: 🟢 benign** — nothing suspicious in this npm build.",
  },
  unverified: {
    badge: "⚠️ **Unverified** — Protet could not confirm a verdict for this build. This is not a clean result.",
    pr: "⚠️ **Protet: unverified** — no verdict for this build; this is not a clean result.",
  },
  unsupported: {
    badge: "⚪ **Unsupported** — this build was not checked.",
    pr: "⚪ **Protet: unsupported** — this build was not checked.",
  },
};

const unverified = (reason) => ({ state: "unverified", reason });

const unverifiedReason = (finding) =>
  UNVERIFIED_REASONS[enrichment(finding, "unverified_reason")] || "the service could not verify this build";

function resolveVerdict({
  unsupported = "",
  unverified: decidedUnverified = "",
  delivered = 0,
  undelivered = 0,
  rejection = "",
  findings = [],
  streamFailed = false,
}) {
  if (unsupported) return { state: "unsupported", reason: unsupported };
  if (decidedUnverified) return unverified(decidedUnverified);
  if (findings.some(isMalicious)) return { state: "malicious" };
  if (delivered === 0 && undelivered === 0) return unverified("no process events were captured");
  if (undelivered > 0) {
    const refused = rejection ? `; the service refused them (${rejection})` : "";
    return unverified(`${undelivered} event(s) could not be delivered${refused}`);
  }
  if (findings.some(isBenign)) return { state: "benign" };
  const unreadable = findings.find(isUnverified);
  if (unreadable) return unverified(unverifiedReason(unreadable));
  if (streamFailed) return unverified("the verdict service could not be reached");
  return unverified("no verdict was received before the timeout");
}

const STATES = Object.keys(TEXT);

const shouldFail = (state, { failOnMalicious = false } = {}) => state === "malicious" && failOnMalicious;

module.exports = { resolveVerdict, shouldFail, TEXT, STATES };
