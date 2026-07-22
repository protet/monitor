// Pluggable capture source. Today: auditd (system-wide execve via the kernel
// audit subsystem). The streamer only depends on the small interface at the
// bottom (arm / currentSize / a reader with readNew()), so an eBPF source can
// drop in later behind the same shape without touching stream.js.
const { execSync } = require("child_process");

const AUDIT_LOG = process.env.PROTET_AUDIT_LOG || "/var/log/audit/audit.log";
// The monitor's own tooling + the runner agent must never masquerade as build
// commands. Conservative: real build commands don't contain these tokens.
const NOISE = /\b(auditctl|ausearch|auditd|Runner\.Worker|Runner\.Listener)\b|\/var\/log\/audit/;
// Our own streamer/helpers run `node <this dir>/stream.js` etc., which auditd
// captures system-wide. Exclude anything invoking a file under our own action
// directory so the monitor never scores its own machinery. A user's build files
// never live here (the action installs under _actions/… or a job-local checkout).
const SELF_DIR = __dirname;
function isSelf(cmd) { return SELF_DIR.length > 1 && cmd.includes(SELF_DIR); }

function sh(cmd) {
  try {
    return execSync(cmd, { encoding: "utf8", maxBuffer: 256 * 1024 * 1024 });
  } catch (e) {
    return (e.stdout || "").toString();
  }
}

// ---- pure parser (unit-tested) -------------------------------------------
// Feed audit-log text; accumulate partial records in `ev` (seq -> record) and
// remember already-emitted seqs in `emitted` (both persist across calls). Emit
// a command once a record has its EXECVE argv. Returns the new commands.
function parseAudit(text, ev, emitted) {
  const out = [];
  for (const line of text.split("\n")) {
    const m = line.match(/msg=audit\((\d+(?:\.\d+)?):(\d+)\)/);
    if (!m) continue;
    const seq = m[2];
    if (emitted.has(seq)) continue;
    const e = ev[seq] || (ev[seq] = { ts: parseFloat(m[1]) });
    if (line.startsWith("type=SYSCALL")) {
      const exe = line.match(/\bexe="([^"]*)"/);
      if (exe) e.exe = exe[1];
      const key = line.match(/\bkey="([^"]*)"/);
      if (key) e.key = key[1];
    } else if (line.startsWith("type=EXECVE")) {
      const argc = parseInt((line.match(/\bargc=(\d+)/) || [])[1] || "0", 10);
      const argv = [];
      for (let i = 0; i < argc; i++) {
        const q = line.match(new RegExp(`\\ba${i}="([^"]*)"`));
        if (q) { argv.push(q[1]); continue; }
        const h = line.match(new RegExp(`\\ba${i}=([0-9A-Fa-f]+)(?:\\s|$)`));
        if (h) { try { argv.push(Buffer.from(h[1], "hex").toString("utf8")); } catch (_) {} }
      }
      e.argv = argv;
    }
  }
  // Emit any record that now has argv and a build-relevant key.
  for (const seq of Object.keys(ev)) {
    const e = ev[seq];
    if (!e.argv || (e.key !== "protet" && e.key !== undefined)) continue;
    const bin = e.exe || e.argv[0] || "";
    const args = e.argv.slice(1).join(" ");
    // Emitted APART, never joined: the ingest contract takes binary + args separately so
    // the pipeline can normalize exactly as the detector was trained (basename the
    // executable, unwrap `sh -c`, spot build tooling by full path). A joined string can't
    // be split back reliably, and the gateway rejects it with a 422.
    const cmd = (bin + (args ? " " + args : "")).trim();  // local only: for the filters below
    emitted.add(seq);
    delete ev[seq];
    if (cmd && !NOISE.test(cmd) && !isSelf(cmd)) out.push({ ts: e.ts, binary: bin, args });
  }
  return out;
}

class AuditdReader {
  constructor(startOffset = 0) {
    this._offset = startOffset;
    this._ev = {};
    this._emitted = new Set();
  }
  // Return commands captured since the last call, advancing only past complete
  // lines (the incomplete tail is re-read next time via the byte offset).
  readNew() {
    const chunk = sh(`sudo tail -c +${this._offset + 1} ${AUDIT_LOG} 2>/dev/null || true`);
    if (!chunk) return [];
    const lastNL = chunk.lastIndexOf("\n");
    if (lastNL < 0) return [];
    const complete = chunk.slice(0, lastNL + 1);
    this._offset += Buffer.byteLength(complete, "utf8");
    return parseAudit(complete, this._ev, this._emitted);
  }
}

// ---- capture interface ----------------------------------------------------
function currentSize() {
  const out = sh(`sudo wc -c ${AUDIT_LOG} 2>/dev/null || echo 0`);
  return parseInt((out.trim().split(/\s+/)[0]) || "0", 10) || 0;
}

// Arm system-wide execve capture. Returns { ok, offset } — offset is where the
// reader should start (end of the log now, so we only see this job's events).
function arm() {
  try {
    sh("sudo apt-get update -qq");
    execSync("sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq auditd", { stdio: "ignore" });
  } catch (_) {}
  try { sh("sudo systemctl start auditd"); } catch (_) {}
  try { sh("sudo service auditd start"); } catch (_) {}
  sh("sudo auditctl -D || true");
  sh("sudo auditctl -a always,exit -F arch=b64 -S execve -k protet");
  try { sh("sudo auditctl -a always,exit -F arch=b32 -S execve -k protet"); } catch (_) {}
  const rules = sh("sudo auditctl -l");
  return { ok: /protet/.test(rules), offset: currentSize() };
}

// Stop capture (called at the end so a re-run doesn't double-count).
function disarm() {
  sh("sudo auditctl -D || true");
}

module.exports = { arm, disarm, currentSize, AuditdReader, parseAudit, NOISE };
