const fs = require("fs");
const { postJSON } = require("./http");

const RETRYABLE_CLIENT_ERRORS = new Set([401, 408, 429]);
const isControl = (event) => String(event.event_type).startsWith("control:");
const toNdjson = (events) => events.map((e) => JSON.stringify(e)).join("\n") + "\n";

function rejectionCodeOf(body) {
  try {
    const detail = JSON.parse(body).detail;
    return detail && typeof detail === "object" && detail.code ? String(detail.code) : "";
  } catch (_) {
    return "";
  }
}

class Sender {
  constructor({ gatewayUrl, tokens, spillPath, batch = 200, post = postJSON }) {
    this._url = `${gatewayUrl.replace(/\/+$/, "")}/v1/ingest`;
    this._tokens = tokens;
    this._spillPath = spillPath;
    this._batch = batch;
    this._post = post;
    this._buffer = [];
    this.delivered = 0;
    this.rejected = 0;
    this.rejectionCode = "";
  }

  push(event) {
    this._buffer.push(event);
  }

  async flush() {
    while (this._buffer.length) {
      const batch = this._buffer.splice(0, this._batch);
      const outcome = await this._deliver(batch);
      this._count(batch, outcome);
      if (outcome === "retry") this._spill(batch);
    }
  }

  async drain() {
    const events = this._spilledEvents();
    if (!events.length) return;
    let next = 0;
    for (; next < events.length; next += this._batch) {
      const batch = events.slice(next, next + this._batch);
      const outcome = await this._deliver(batch);
      this._count(batch, outcome);
      if (outcome === "retry") break;
    }
    this._keepSpilled(events.slice(next));
  }

  async sendNow(event) {
    return (await this._deliver([event])) === "ok";
  }

  pending() {
    return this._buffer.length + this._spilledEvents().length;
  }

  undelivered() {
    return [...this._buffer, ...this._spilledEvents()].filter((e) => !isControl(e)).length + this.rejected;
  }

  async _deliver(events) {
    try {
      let res = await this._request(events);
      if (res.status === 401) {
        await this._tokens.forceRefresh();
        res = await this._request(events);
      }
      if (res.status === 200) return "ok";
      if (res.status >= 400 && res.status < 500 && !RETRYABLE_CLIENT_ERRORS.has(res.status)) {
        this.rejectionCode = rejectionCodeOf(res.body) || `HTTP ${res.status}`;
        return "rejected";
      }
      return "retry";
    } catch (_) {
      return "retry";
    }
  }

  async _request(events) {
    const headers = { "content-type": "application/json", authorization: await this._tokens.authorization() };
    return this._post(this._url, headers, JSON.stringify({ events }));
  }

  _count(events, outcome) {
    const dataEvents = events.filter((e) => !isControl(e)).length;
    if (outcome === "ok") this.delivered += dataEvents;
    if (outcome === "rejected") this.rejected += dataEvents;
  }

  _spill(events) {
    try {
      fs.appendFileSync(this._spillPath, toNdjson(events));
    } catch (_) {}
  }

  _keepSpilled(events) {
    try {
      if (events.length) fs.writeFileSync(this._spillPath, toNdjson(events));
      else fs.unlinkSync(this._spillPath);
    } catch (_) {}
  }

  _spilledEvents() {
    try {
      return fs.readFileSync(this._spillPath, "utf8").split("\n").filter(Boolean).map((line) => JSON.parse(line));
    } catch (_) {
      return [];
    }
  }
}

module.exports = { Sender };
