// Ingest-token provider for the streamer. The gateway accepts only short-lived
// ACCESS tokens; the dashboard hands out a long-lived REFRESH token. This trades
// the refresh token for access tokens at codeshield-app's /v1/ingest/refresh,
// caches the current one, and refreshes shortly before it expires so a build
// longer than the access-token TTL keeps streaming without interruption.
//
// Legacy fallback: if the endpoint rejects the token (it's an old static
// access/ingest token, not a refresh token), the raw token is used as-is.
const https = require("https");
const { URL } = require("url");

function httpsPost(url, headers) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const req = https.request(u, { method: "POST", headers }, (r) => {
      let d = "";
      r.on("data", (c) => (d += c));
      r.on("end", () => resolve({ status: r.statusCode, body: d }));
    });
    req.on("error", reject);
    req.end();
  });
}

class TokenProvider {
  // appUrl: control-plane base (…/v1/ingest/refresh). token: the configured
  // secret (a refresh token, or a legacy static token). skewMs: refresh this
  // long before expiry.
  constructor(appUrl, token, { skewMs = 300000, post = httpsPost } = {}) {
    this._refreshUrl = `${appUrl.replace(/\/+$/, "")}/v1/ingest/refresh`;
    this._refreshHeaders = { authorization: `Bearer ${token}` };
    this._rawAuth = `Bearer ${token}`;
    this._skewMs = skewMs;
    this._post = post;
    this._access = null;
    this._expiresAtMs = 0;
    this._legacy = false; // set once we learn the token isn't a refresh token
    this._inflight = null;
  }

  async authorization() {
    if (this._legacy) return this._rawAuth;
    const nearExpiry = this._access === null || Date.now() >= this._expiresAtMs - this._skewMs;
    if (nearExpiry) {
      if (!this._inflight) this._inflight = this._refresh().finally(() => (this._inflight = null));
      try {
        await this._inflight;
      } catch (e) {
        // Keep a still-valid token if we have one; otherwise surface upstream.
        if (this._access === null || Date.now() >= this._expiresAtMs) throw e;
      }
    }
    return this._legacy ? this._rawAuth : `Bearer ${this._access}`;
  }

  async forceRefresh() {
    if (this._legacy) return;
    this._inflight = this._refresh().finally(() => (this._inflight = null));
    await this._inflight;
  }

  async _refresh() {
    const r = await this._post(this._refreshUrl, this._refreshHeaders);
    if (r.status === 200) {
      const data = JSON.parse(r.body);
      this._access = data.token;
      this._expiresAtMs = Date.now() + (parseInt(data.expires_in, 10) || 3600) * 1000;
      return;
    }
    if (r.status === 400 || r.status === 401 || r.status === 404) {
      // Not a refresh token (legacy static token, or wrong endpoint) — use the
      // raw token directly from now on.
      this._legacy = true;
      return;
    }
    throw new Error(`ingest token refresh failed: HTTP ${r.status}`);
  }
}

module.exports = { TokenProvider, httpsPost };
