const fs = require("fs");
const { TokenProvider } = require("./token");
const { ExportTailer } = require("./tail");
const { SubtreeScope } = require("./scope");
const { makeCollector } = require("./collector");
const { Sender } = require("./sender");
const { controlEvent, CONTROL_KEEPALIVE, CONTROL_END } = require("./envelope");
const { doneFile, spillFile } = require("./runtime");

const env = process.env;
const dir = env.PROTET_RT || "/tmp";
const intFromEnv = (name, fallback) => parseInt(env[name] || fallback, 10);
const FLUSH_MS = intFromEnv("PROTET_FLUSH_MS", "250");
const KEEPALIVE_MS = intFromEnv("PROTET_KEEPALIVE_MS", "10000");
const SETTLE_MS = intFromEnv("PROTET_SETTLE_MS", "2000");
const FINAL_DEADLINE_MS = intFromEnv("PROTET_FINAL_DEADLINE_MS", "20000");
const RETRY_MS = 1000;

const wireScope = JSON.parse(env.PROTET_SCOPE);
const scope = new SubtreeScope(wireScope.subtree, wireScope.exclude);
const ctx = { session: env.PROTET_SESSION, node: env.PROTET_NODE || "gh-hosted-runner", scope: scope.wire() };
const collector = makeCollector({ scope, ctx });
const tail = new ExportTailer(env.PROTET_EXPORT);
const sender = new Sender({
  gatewayUrl: env.PROTET_GATEWAY,
  tokens: new TokenProvider(env.PROTET_APP, env.PROTET_TOKEN),
  spillPath: spillFile(dir),
});

let stopping = false;
let lastKeepalive = Date.now();
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function collectNewLines() {
  for (const line of tail.readLines()) {
    const event = collector.accept(line);
    if (event) sender.push(event);
  }
}

async function deliver() {
  await sender.flush();
  await sender.drain();
}

async function tick() {
  collectNewLines();
  await deliver();
  if (Date.now() - lastKeepalive >= KEEPALIVE_MS) {
    lastKeepalive = Date.now();
    await sender.sendNow(controlEvent(CONTROL_KEEPALIVE, ctx));
  }
}

async function finish() {
  await sleep(SETTLE_MS);
  collectNewLines();
  sender.push(controlEvent(CONTROL_END, ctx));
  const deadline = Date.now() + FINAL_DEADLINE_MS;
  do {
    await deliver();
    if (sender.pending() === 0) break;
    await sleep(RETRY_MS);
  } while (Date.now() < deadline);
  const summary = {
    delivered: sender.delivered,
    undelivered: sender.undelivered(),
    rejection: sender.rejectionCode,
    rows: collector.stats,
  };
  try {
    fs.writeFileSync(doneFile(dir), JSON.stringify(summary));
  } catch (_) {}
  console.log("protet stream finished: " + JSON.stringify(summary));
  process.exit(0);
}

async function run() {
  while (!stopping) {
    try {
      await tick();
    } catch (e) {
      console.log("protet stream error: " + (e.message || e));
    }
    await sleep(FLUSH_MS);
  }
  await finish();
}

process.on("SIGTERM", () => {
  stopping = true;
});
run();
