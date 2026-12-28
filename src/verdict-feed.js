const { transportFor } = require("./http");
const { sessionOf } = require("./finding");

const DEFAULT_TIMEOUT_MS = 120000;

function watchFeed({ gatewayUrl, session, tokens, timeoutMs = DEFAULT_TIMEOUT_MS }) {
  const found = [];
  let failure = null;
  let req = null;
  let closed = false;
  const url = `${gatewayUrl.replace(/\/+$/, "")}/v1/findings/stream?session=${encodeURIComponent(session)}`;

  function collect(res) {
    res.setEncoding("utf8");
    let buffered = "";
    res.on("data", (chunk) => {
      buffered += chunk;
      let newline;
      while ((newline = buffered.indexOf("\n")) >= 0) {
        const line = buffered.slice(0, newline).trim();
        buffered = buffered.slice(newline + 1);
        if (line.startsWith("data:")) keepIfForSession(line.slice(5).trim());
      }
    });
  }

  function keepIfForSession(json) {
    try {
      const finding = JSON.parse(json);
      if (sessionOf(finding) === session) found.push(finding);
    } catch (_) {}
  }

  async function onResponse(res, retryOnUnauthorized) {
    if (res.statusCode === 401 && retryOnUnauthorized) {
      res.resume();
      try {
        await tokens.forceRefresh();
      } catch (e) {
        failure = `auth: ${e.message}`;
        return;
      }
      return connect(false);
    }
    if (res.statusCode !== 200) {
      failure = `stream HTTP ${res.statusCode}`;
      res.resume();
      return;
    }
    collect(res);
  }

  async function connect(retryOnUnauthorized) {
    let headers;
    try {
      headers = { authorization: await tokens.authorization(), accept: "text/event-stream" };
    } catch (e) {
      failure = `auth: ${e.message}`;
      return;
    }
    if (closed) return;
    const target = new URL(url);
    req = transportFor(target).get(target, { headers }, (res) => onResponse(res, retryOnUnauthorized));
    req.on("error", (e) => {
      if (!closed) failure = `stream: ${e.message}`;
    });
  }

  const close = () => {
    closed = true;
    clearTimeout(timer);
    try {
      req && req.destroy();
    } catch (_) {}
  };
  const timer = setTimeout(close, timeoutMs);
  if (timer.unref) timer.unref();
  connect(true);
  return { found, error: () => failure, close };
}

module.exports = { watchFeed };
