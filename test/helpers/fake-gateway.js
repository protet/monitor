const http = require("node:http");
const fs = require("node:fs");

const SESSION_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const CONTROL = new Set(["control:keepalive", "control:end"]);

function scopeOk(s) {
  if (!s || typeof s !== "object" || typeof s.subtree !== "string" || !s.subtree) return false;
  return Object.keys(s).every((k) => k === "subtree" || k === "exclude") &&
    (s.exclude === undefined || (Array.isArray(s.exclude) && s.exclude.every((x) => typeof x === "string" && x)));
}

function rejection(e) {
  if (!SESSION_ID.test(e.pod_uid || "")) return "invalid_session";
  if (e.lifecycle && !["process", "explicit"].includes(e.lifecycle)) return "unknown_lifecycle";
  if (e.scope !== undefined && e.scope !== null && !scopeOk(e.scope)) return "invalid_scope";
  for (const f of ["event_type", "node", "pod_uid", "pod_name", "namespace", "container_id", "ts", "collected_at"]) {
    if (typeof e[f] !== "string") return `missing_${f}`;
  }
  if (!Number.isInteger(e.pid)) return "missing_pid";
  if (String(e.event_type).startsWith("control:")) return CONTROL.has(e.event_type) ? null : "unknown_control";
  if ((e.format || "tetragon/v1") !== "tetragon/v1") return "unknown_format";
  if (!e.raw) return "raw_required";
  let body;
  try { body = JSON.parse(e.raw); } catch (_) { return "raw_not_json"; }
  if (!body || typeof body !== "object" || Array.isArray(body)) return "raw_not_json";
  return body.time ? null : "raw_no_time";
}

async function startFakeGateway({ finding = null, eventsFile = null, requireToken = "access-1", port = 0 } = {}) {
  const events = [];
  const requests = [];
  const rejections = [];
  const streams = new Map();
  const retained = new Map();
  const streamRequests = [];
  let nextId = 1;

  const emit = (session, one) => {
    const entry = { id: `${1000 + nextId++}-0`, json: JSON.stringify(one) };
    retained.set(session, [...(retained.get(session) || []), entry]);
    for (const res of streams.get(session) || []) res.write(`id: ${entry.id}\ndata: ${entry.json}\n\n`);
  };
  const publish = (session) => {
    const f = finding && finding(session, events.filter((e) => e.pod_uid === session));
    if (!f) return;
    for (const one of [].concat(f)) emit(session, one);
  };
  const dropStreams = (session) => {
    for (const res of streams.get(session) || []) res.destroy();
    streams.set(session, []);
  };

  const server = http.createServer((req, res) => {
    requests.push(`${req.method} ${req.url}`);
    if (req.url === "/v1/ingest/refresh" && req.method === "POST") {
      res.setHeader("content-type", "application/json");
      return res.end(JSON.stringify({ token: requireToken, expires_in: 3600 }));
    }
    if (req.url === "/v1/ingest" && req.method === "POST") {
      let b = "";
      req.on("data", (c) => (b += c));
      return req.on("end", () => {
        if (req.headers.authorization !== `Bearer ${requireToken}`) { res.statusCode = 401; return res.end(); }
        const batch = JSON.parse(b).events;
        const bad = batch.map(rejection).find(Boolean);
        if (bad) {
          rejections.push(bad);
          res.statusCode = 422;
          return res.end(JSON.stringify({ detail: { code: bad } }));
        }
        for (const e of batch) {
          events.push(e);
          if (eventsFile) fs.appendFileSync(eventsFile, JSON.stringify(e) + "\n");
          if (e.event_type === "control:end") publish(e.pod_uid);
        }
        res.end(JSON.stringify({ accepted: batch.length }));
      });
    }
    if (req.url.startsWith("/v1/findings/stream")) {
      const session = new URL(req.url, "http://x").searchParams.get("session");
      if (req.headers.authorization !== `Bearer ${requireToken}`) { res.statusCode = 401; return res.end(); }
      res.setHeader("content-type", "text/event-stream");
      res.write(": open\n\n");
      const resumeAfter = req.headers["last-event-id"];
      streamRequests.push({ session, resumeAfter });
      const all = retained.get(session) || [];
      const from = resumeAfter ? all.findIndex((x) => x.id === resumeAfter) + 1 : 0;
      for (const x of all.slice(from)) res.write(`id: ${x.id}\ndata: ${x.json}\n\n`);
      streams.set(session, [...(streams.get(session) || []), res]);
      return;
    }
    res.statusCode = 404;
    res.end();
  });
  await new Promise((r) => server.listen(port, "127.0.0.1", r));
  const url = `http://127.0.0.1:${server.address().port}`;
  return { url, events, requests, rejections, emit, dropStreams, streamRequests, close: () => { for (const rs of streams.values()) rs.forEach((r) => r.destroy()); server.close(); }, port: server.address().port };
}

const podFinding = (session, verdict, extra = []) => ({
  enrichments: [
    { name: "finding_kind", value: "pod" }, { name: "verdict", value: verdict },
    { name: "pod_uid", value: session }, ...extra,
  ],
});

module.exports = { startFakeGateway, rejection, podFinding };
