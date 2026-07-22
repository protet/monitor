// Protet monitor — main step. Arms system-wide execve capture and starts a
// detached streamer that ships events to the cloud *as the build runs* (not one
// blob at the end). Returns immediately; the user's build steps run unchanged.
const { spawn } = require("child_process");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const capture = require("./capture");

const inp = (n) => (process.env["INPUT_" + n.toUpperCase()] || "").trim();
const CLOUDS = {
  // Prod app is served at the apex (https://protet.io); the ingress host is
  // separate and does not serve the app.
  prod: { gw: "https://ingress.protet.io", app: "https://protet.io" },
};
const cloud = CLOUDS[(inp("environment") || "prod").toLowerCase()] || CLOUDS.prod;
const GATEWAY = (inp("gateway-url") || cloud.gw).replace(/\/+$/, "");
const APP = (inp("app-url") || cloud.app).replace(/\/+$/, "");
const TOKEN = inp("token");
const T = process.env.RUNNER_TEMP || "/tmp";

try {
  if (!TOKEN) {
    console.log("::warning::Protet: no token provided — monitoring disabled for this job");
    process.exit(0);
  }
  console.log("◆ Protet: arming system-wide execve capture…");
  const { ok, offset } = capture.arm();
  if (!ok) {
    console.log("::warning::Protet: execve audit rule not confirmed — capture may be incomplete on this runner image");
  }

  // Session id: unique per run/attempt/matrix-leg. GITHUB_RUN_ID + GITHUB_JOB
  // collide across a matrix and across re-runs, so a random suffix disambiguates.
  const pod = `gh-${process.env.GITHUB_RUN_ID || "0"}-${process.env.GITHUB_RUN_ATTEMPT || "1"}-${crypto.randomUUID().slice(0, 8)}`;

  const out = fs.openSync(`${T}/protet_stream.log`, "a");
  const child = spawn(process.execPath, [path.join(__dirname, "stream.js")], {
    detached: true,
    stdio: ["ignore", out, out],
    // Config (incl. the token) goes to the child via env, not a file on disk.
    env: {
      ...process.env,
      PROTET_POD: pod, PROTET_GATEWAY: GATEWAY, PROTET_APP: APP,
      PROTET_TOKEN: TOKEN, PROTET_RT: T, PROTET_OFFSET: String(offset),
    },
  });
  child.unref();

  // State for the post step (no secret here — post.js reads the token from its
  // own input).
  fs.writeFileSync(
    `${T}/protet_state.json`,
    JSON.stringify({ pod, pid: child.pid, gateway: GATEWAY, app: APP, start: Date.now() / 1000 })
  );

  console.log(`◆ Protet monitoring active — session ${pod}, streaming live to the cloud.`);
  console.log("  Every process this job launches is observed and shipped as it happens. Your build runs unchanged.");
} catch (e) {
  // Never break the user's build because monitoring failed to arm.
  console.log("::warning::Protet monitoring could not start: " + (e.message || e));
}
