const { execFileSync, spawn } = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const net = require("net");
const os = require("os");
const path = require("path");
const { ExportTailer } = require("./tail");
const { parseRow, KPROBE } = require("./rows");
const { discoverRoots } = require("./scope");
const { DIR: POLICY_DIR, POLICY_FILES } = require("./policy");

const VERSION = "1.7.0";
const ARCHIVE = `tetragon-v${VERSION}-amd64.tar.gz`;
const URL = `https://github.com/cilium/tetragon/releases/download/v${VERSION}/${ARCHIVE}`;
const SHA256 = "67fe2cad1fbf601a3617eb441423f7e3a01a5cefc8ef56045406c60a68d0f772";
const HOME = "/opt/protet-tetragon";
const READY_TIMEOUT_MS = 30000;
const READY_POLL_MS = 250;
const PROBE_TIMEOUT_MS = 500;

class TetragonError extends Error {
  constructor(message, { unsupported = false } = {}) {
    super(message);
    this.unsupported = unsupported;
  }
}

const unsupported = (message) => new TetragonError(message, { unsupported: true });

function checkPlatform(platform = process.platform, arch = process.arch) {
  if (platform !== "linux") throw unsupported("this runner OS is not supported (Linux required)");
  if (arch !== "x64") throw unsupported(`this runner architecture (${arch}) is not supported (x86_64 required)`);
}

const sha256File = (file) => crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");

function verifyArchive(file, expected = SHA256) {
  if (sha256File(file) !== expected) throw new TetragonError("the downloaded Tetragon archive failed its checksum");
}

function startArgs({ home = HOME, exportFile }) {
  return [
    `--bpf-lib=${home}/bpf/`,
    "--server-address=127.0.0.1:54321",
    `--tracing-policy-dir=${home}/tp.d`,
    "--enable-process-cred",
    "--enable-process-ns",
    "--event-queue-size=1000000",
    "--metrics-server=127.0.0.1:2112",
    `--export-filename=${exportFile}`,
    "--export-file-perm=644",
    "--export-file-max-size-mb=400",
  ];
}

function run(command, args, what, options = {}) {
  try {
    return execFileSync(command, args, { stdio: ["ignore", "pipe", "pipe"], encoding: "utf8" });
  } catch (_) {
    throw new TetragonError(`${what} failed`, options);
  }
}

const sudo = (args, what, options) => run("sudo", ["-n", ...args], what, options);

function install({ tmp }) {
  sudo(["true"], "passwordless sudo (required to run Tetragon)", { unsupported: true });
  const dir = fs.mkdtempSync(path.join(tmp, "tetragon-"));
  const archive = path.join(dir, ARCHIVE);
  run("curl", ["-fsSL", "--retry", "3", "-o", archive, URL], "downloading Tetragon");
  verifyArchive(archive);
  run("tar", ["-xzf", archive, "-C", dir], "unpacking Tetragon");
  const release = path.join(dir, `tetragon-v${VERSION}-amd64`);
  sudo(["mkdir", "-p", `${HOME}/tp.d`], "creating the Tetragon directory");
  sudo(["install", "-m", "755", path.join(release, "usr/local/bin/tetragon"), `${HOME}/tetragon`], "installing Tetragon");
  sudo(["rm", "-rf", `${HOME}/bpf`], "installing Tetragon");
  sudo(["cp", "-r", path.join(release, "usr/local/lib/tetragon/bpf"), `${HOME}/bpf`], "installing Tetragon");
  for (const file of POLICY_FILES) {
    sudo(["install", "-m", "644", path.join(POLICY_DIR, file), `${HOME}/tp.d/${file}`], "installing the policy");
  }
}

function start({ exportFile, logFile }) {
  try {
    fs.unlinkSync(exportFile);
  } catch (_) {}
  const log = fs.openSync(logFile, "a");
  const child = spawn("sudo", ["-n", `${HOME}/tetragon`, ...startArgs({ exportFile })], {
    detached: true,
    stdio: ["ignore", log, log],
  });
  child.unref();
  return child;
}

function probeConnect() {
  const socket = net.connect(1, "127.0.0.1");
  socket.on("error", () => {});
  socket.on("connect", () => socket.destroy());
  socket.setTimeout(PROBE_TIMEOUT_MS, () => socket.destroy());
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function waitReady({ exportFile, child, pid = process.pid, ppid = process.ppid, timeoutMs = READY_TIMEOUT_MS }) {
  const tail = new ExportTailer(exportFile);
  const rows = [];
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (child && child.exitCode !== null) throw new TetragonError("Tetragon exited while starting");
    probeConnect();
    await sleep(READY_POLL_MS);
    for (const line of tail.readLines()) {
      const row = parseRow(line);
      if (row) rows.push(row);
    }
    const roots = discoverRoots(rows, { pid, ppid });
    const networkHookLive = rows.some((r) => r.kind === KPROBE && r.pid === pid && r.fn.includes("tcp_connect"));
    if (roots && networkHookLive) return { ...roots, node: roots.node || os.hostname() };
  }
  throw new TetragonError("Tetragon did not become ready in time");
}

function stop() {
  try {
    execFileSync("sudo", ["-n", "pkill", "-TERM", "-f", `^${HOME}/tetragon `], { stdio: "ignore" });
  } catch (_) {}
}

module.exports = { VERSION, URL, SHA256, TetragonError, checkPlatform, verifyArchive, startArgs, install, start, waitReady, stop };
