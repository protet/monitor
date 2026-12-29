const { spawn } = require("child_process");
const fs = require("fs");
const path = require("path");
const tetragon = require("./tetragon");
const { sessionId } = require("./session");
const { SubtreeScope } = require("./scope");
const { resolveEndpoints, EndpointError } = require("./cloud");
const { bannerLine, noTokenLogLine } = require("./funnel");
const { inputValue, tempDir, stateFile, streamLogFile, captureDir } = require("./runtime");

const dir = tempDir();

const writeState = (state) => fs.writeFileSync(stateFile(dir), JSON.stringify(state));

function markUnverified(reason) {
  writeState({ unverified: reason });
  console.log(`::warning title=Protet::${reason}, so this build could not be checked`);
}

function markUnsupported(reason) {
  writeState({ unsupported: reason });
  console.log(`::warning title=Protet::${reason} — this build is not checked`);
}

async function startTetragon(exportFile, logFile) {
  console.log("◆ Protet: starting Tetragon…");
  const startedAt = Date.now();
  tetragon.install({ tmp: dir });
  const child = tetragon.start({ exportFile, logFile });
  const roots = await tetragon.waitReady({ exportFile, child });
  console.log(`◆ Protet: Tetragon ready in ${((Date.now() - startedAt) / 1000).toFixed(1)} s`);
  return roots;
}

function startStreamer({ session, endpoints, token, exportFile, roots }) {
  const scope = new SubtreeScope(roots.rootExecId, [roots.selfExecId]);
  const log = fs.openSync(streamLogFile(dir), "a");
  const child = spawn(process.execPath, [path.join(__dirname, "stream.js")], {
    detached: true,
    stdio: ["ignore", log, log],
    env: {
      ...process.env,
      PROTET_SESSION: session,
      PROTET_GATEWAY: endpoints.gateway,
      PROTET_APP: endpoints.app,
      PROTET_TOKEN: token,
      PROTET_RT: dir,
      PROTET_EXPORT: exportFile,
      PROTET_NODE: roots.node,
      PROTET_SCOPE: JSON.stringify(scope.wire()),
    },
  });
  child.unref();
  return child;
}

async function main() {
  console.log("◆ Protet Monitor");
  console.log(bannerLine());
  let endpoints;
  try {
    endpoints = resolveEndpoints({ gatewayUrl: inputValue("gateway-url"), appUrl: inputValue("app-url") });
  } catch (e) {
    if (!(e instanceof EndpointError)) throw e;
    writeState({ unverified: e.message });
    console.log(`::warning::Protet: ${e.message}, monitoring disabled for this job`);
    return;
  }

  try {
    tetragon.checkPlatform();
  } catch (e) {
    return markUnsupported(e.message);
  }
  const token = inputValue("token");
  if (token) console.log(`::add-mask::${token}`);
  if (!token) {
    writeState({ unverified: "no Protet token was provided", noToken: true });
    console.log("::warning::Protet: no token provided — monitoring disabled for this job");
    console.log(noTokenLogLine());
    return;
  }

  const capture = captureDir(dir);
  fs.mkdirSync(capture, { recursive: true });
  const exportFile = path.join(capture, "tetragon.jsonl");
  let roots;
  try {
    roots = await startTetragon(exportFile, path.join(capture, "tetragon.log"));
  } catch (e) {
    if (!(e instanceof tetragon.TetragonError)) throw e;
    tetragon.stop();
    if (e.unsupported) return markUnsupported(`${e.message} on this runner`);
    return markUnverified(`${e.message} on this runner`);
  }

  const session = sessionId();
  const streamer = startStreamer({ session, endpoints, token, exportFile, roots });
  writeState({ session, pid: streamer.pid, gateway: endpoints.gateway, app: endpoints.app });
  console.log(`◆ Protet monitoring active — session ${session}, streaming live to the cloud.`);
  console.log("  Every process this job launches is observed and shipped as it happens. Your build runs unchanged.");
}

main().catch((e) => {
  try {
    writeState({ unverified: "monitoring could not start" });
  } catch (_) {}
  console.log("::warning::Protet monitoring could not start: " + (e.message || e));
});
