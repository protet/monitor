const PROD = { gateway: "https://ingress.protet.io", app: "https://protet.io" };

class EndpointError extends Error {}

const withoutTrailingSlashes = (url) => url.replace(/\/+$/, "");

function parsed(name, value) {
  let url;
  try {
    url = new URL(value);
  } catch (_) {
    throw new EndpointError(`${name} is not a valid URL`);
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") throw new EndpointError(`${name} must be an http(s) URL`);
  return url;
}

function resolveEndpoints({ gatewayUrl = "", appUrl = "" } = {}) {
  if (gatewayUrl) parsed("gateway-url", gatewayUrl);
  if (appUrl) parsed("app-url", appUrl);
  const gateway = withoutTrailingSlashes(gatewayUrl || PROD.gateway);
  if (appUrl) return { gateway, app: withoutTrailingSlashes(appUrl) };
  if (gatewayUrl) return { gateway, app: parsed("gateway-url", gatewayUrl).origin };
  return { gateway, app: PROD.app };
}

module.exports = { resolveEndpoints, EndpointError, PROD };
