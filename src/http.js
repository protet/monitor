const http = require("http");
const https = require("https");

const DEFAULT_TIMEOUT_MS = "8000";

const transportFor = (url) => (url.protocol === "http:" ? http : https);
const timeoutMs = () => parseInt(process.env.PROTET_HTTP_TIMEOUT_MS || DEFAULT_TIMEOUT_MS, 10);

function requestJSON(method, url, headers, body) {
  return new Promise((resolve, reject) => {
    const target = new URL(url);
    const req = transportFor(target).request(target, { method, headers }, (res) => {
      let data = "";
      res.on("data", (chunk) => (data += chunk));
      res.on("end", () => resolve({ status: res.statusCode, body: data }));
    });
    req.on("error", reject);
    req.setTimeout(timeoutMs(), () => req.destroy(new Error("request timed out")));
    if (body) req.write(body);
    req.end();
  });
}

const postJSON = (url, headers, body) => requestJSON("POST", url, headers, body);

module.exports = { postJSON, requestJSON, transportFor };
