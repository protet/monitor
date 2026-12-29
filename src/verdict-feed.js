const { transportFor } = require("./http");
const { sessionOf } = require("./finding");

const DEFAULT_TIMEOUT_MS = 120000;
const DEFAULT_BACKOFF = { baseMs: 500, maxMs: 15000, maxAttempts: 10 };
const DEFAULT_IDLE_MS = 60000;

const retryableStatus = (code) => code >= 500 || code === 429 || code === 408;

function backoffDelay(attempt, { baseMs, maxMs }, random) {
  const ceiling = Math.min(maxMs, baseMs * 2 ** (attempt - 1));
  return Math.round(ceiling / 2 + (random() * ceiling) / 2);
}

function watchFeed({
  gatewayUrl,
  session,
  tokens,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  backoff = {},
  idleMs = DEFAULT_IDLE_MS,
  random = Math.random,
  log = console.log,
}) {
  const policy = { ...DEFAULT_BACKOFF, ...backoff };
  const found = [];
  const seen = new Set();
  let lastId = "";
  let failure = null;
  let req = null;
  let closed = false;
  let attempts = 0;
  let retryTimer = null;
  let idleTimer = null;
  let everConnected = false;
  const url = `${gatewayUrl.replace(/\/+$/, "")}/v1/findings/stream?session=${encodeURIComponent(session)}`;

  function keepIfForSession(id, json) {
    const key = id || json;
    if (seen.has(key)) return;
    try {
      const finding = JSON.parse(json);
      if (sessionOf(finding) === session) found.push(finding);
    } catch (_) {
      return;
    }
    seen.add(key);
    if (id) lastId = id;
  }

  function collect(res, lost) {
    res.setEncoding("utf8");
    let buffered = "";
    let id = "";
    let data = [];
    const dispatch = () => {
      if (data.length) keepIfForSession(id, data.join("\n"));
      id = "";
      data = [];
    };
    const touch = () => {
      clearTimeout(idleTimer);
      idleTimer = setTimeout(() => {
        lost(`no data for ${Math.round(idleMs / 1000)} s`);
        res.destroy();
      }, idleMs);
      if (idleTimer.unref) idleTimer.unref();
    };
    touch();
    res.on("data", (chunk) => {
      touch();
      buffered += chunk;
      let newline;
      while ((newline = buffered.indexOf("\n")) >= 0) {
        const line = buffered.slice(0, newline).replace(/\r$/, "");
        buffered = buffered.slice(newline + 1);
        if (line === "") dispatch();
        else if (line.startsWith("id:")) id = line.slice(3).trim();
        else if (line.startsWith("data:")) data.push(line.slice(5).trim());
      }
    });
    res.on("error", (e) => lost(`stream: ${e.message}`));
    res.on("aborted", () => lost("stream: connection reset"));
    res.on("close", () => lost("stream closed by the server"));
  }

  function fail(message) {
    clearTimeout(idleTimer);
    if (!closed && !failure) failure = message;
  }

  function retryLater(reason) {
    clearTimeout(idleTimer);
    if (closed || failure) return;
    attempts += 1;
    if (attempts > policy.maxAttempts) return fail(`${reason} (gave up after ${policy.maxAttempts} reconnect attempts)`);
    const wait = backoffDelay(attempts, policy, random);
    log(`Protet: verdict feed connection lost (${reason}); reconnecting in ${wait} ms (attempt ${attempts} of ${policy.maxAttempts})`);
    retryTimer = setTimeout(() => {
      retryTimer = null;
      connect(true);
    }, wait);
  }

  async function onResponse(res, retryOnUnauthorized, lost, settle) {
    if (closed) return res.resume();
    if (res.statusCode === 401 && retryOnUnauthorized) {
      settle();
      res.resume();
      try {
        await tokens.forceRefresh();
      } catch (e) {
        return retryLater(`auth: ${e.message}`);
      }
      return connect(false);
    }
    if (res.statusCode !== 200) {
      settle();
      res.resume();
      const reason = `stream HTTP ${res.statusCode}`;
      return retryableStatus(res.statusCode) ? retryLater(reason) : fail(reason);
    }
    attempts = 0;
    if (everConnected) log("Protet: verdict feed reconnected");
    everConnected = true;
    collect(res, lost);
  }

  async function connect(retryOnUnauthorized) {
    let headers;
    try {
      headers = { authorization: await tokens.authorization(), accept: "text/event-stream" };
    } catch (e) {
      return retryLater(`auth: ${e.message}`);
    }
    if (closed) return;
    if (lastId) headers["last-event-id"] = lastId;
    const target = new URL(url);
    let settled = false;
    const settle = () => (settled = true);
    const lost = (reason) => {
      if (settled) return;
      settled = true;
      retryLater(reason);
    };
    const mine = transportFor(target).get(target, { headers }, (res) => onResponse(res, retryOnUnauthorized, lost, settle));
    req = mine;
    mine.on("error", (e) => lost(`stream: ${e.message}`));
  }

  const close = () => {
    closed = true;
    clearTimeout(timer);
    clearTimeout(retryTimer);
    clearTimeout(idleTimer);
    try {
      req && req.destroy();
    } catch (_) {}
  };
  const timer = setTimeout(close, timeoutMs);
  if (timer.unref) timer.unref();
  connect(true);
  return { found, error: () => failure, close };
}

module.exports = { watchFeed, backoffDelay, DEFAULT_BACKOFF };
