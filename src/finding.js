const enrichment = (finding, name) => {
  for (const entry of finding.enrichments || []) if (entry.name === name) return entry.value;
};

const isSessionVerdict = (finding, verdict) =>
  enrichment(finding, "finding_kind") === "pod" && enrichment(finding, "verdict") === verdict;

const isMalicious = (finding) => enrichment(finding, "window_score") != null || isSessionVerdict(finding, "malicious");
const isBenign = (finding) => isSessionVerdict(finding, "benign");
const isUnverified = (finding) => isSessionVerdict(finding, "unverified");
const isFinal = (findings) => findings.some((f) => isMalicious(f) || isBenign(f) || isUnverified(f));

const sessionOf = (finding) =>
  enrichment(finding, "pod_uid") || (finding.container && finding.container.pod_name) || "";

module.exports = { enrichment, isMalicious, isBenign, isUnverified, isFinal, sessionOf };
