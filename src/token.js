const { postJSON } = require("./http");

const DEFAULT_EXPIRES_IN_SECONDS = 3600;
const NOT_A_REFRESH_TOKEN = new Set([400, 401, 404]);

const maskInLog = (value) => console.log(`::add-mask::${value}`);

class TokenProvider {
  constructor(appUrl, token, { skewMs = 300000, post = postJSON, mask = maskInLog } = {}) {
    this._refreshUrl = `${appUrl.replace(/\/+$/, "")}/v1/ingest/refresh`;
    this._refreshHeaders = { authorization: `Bearer ${token}` };
    this._rawAuthorization = `Bearer ${token}`;
    this._skewMs = skewMs;
    this._post = post;
    this._mask = mask;
    this._access = null;
    this._expiresAtMs = 0;
    this._usesRawToken = false;
    this._inflight = null;
  }

  async authorization() {
    if (this._usesRawToken) return this._rawAuthorization;
    if (this._access === null || Date.now() >= this._expiresAtMs - this._skewMs) await this._refreshIfNeeded();
    return this._usesRawToken ? this._rawAuthorization : `Bearer ${this._access}`;
  }

  async forceRefresh() {
    if (this._usesRawToken) return;
    await this._startRefresh();
  }

  async _refreshIfNeeded() {
    try {
      await (this._inflight || this._startRefresh());
    } catch (e) {
      if (this._access === null || Date.now() >= this._expiresAtMs) throw e;
    }
  }

  _startRefresh() {
    this._inflight = this._refresh().finally(() => (this._inflight = null));
    return this._inflight;
  }

  async _refresh() {
    const res = await this._post(this._refreshUrl, this._refreshHeaders);
    if (res.status === 200) {
      const data = JSON.parse(res.body);
      this._access = data.token;
      if (data.token) this._mask(data.token);
      this._expiresAtMs = Date.now() + (parseInt(data.expires_in, 10) || DEFAULT_EXPIRES_IN_SECONDS) * 1000;
      return;
    }
    if (NOT_A_REFRESH_TOKEN.has(res.status)) {
      this._usesRawToken = true;
      return;
    }
    throw new Error(`ingest token refresh failed: HTTP ${res.status}`);
  }
}

module.exports = { TokenProvider };
