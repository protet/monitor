const test = require("node:test");
const assert = require("node:assert");
const { resolveEndpoints, EndpointError } = require("../src/cloud");

test("prod is the default", () => {
  assert.deepStrictEqual(resolveEndpoints({}), { gateway: "https://ingress.protet.io", app: "https://protet.io" });
  assert.deepStrictEqual(resolveEndpoints(), { gateway: "https://ingress.protet.io", app: "https://protet.io" });
});

test("explicit urls win and lose trailing slashes", () => {
  const endpoints = resolveEndpoints({ gatewayUrl: "https://gw.example/", appUrl: "https://app.example//" });
  assert.deepStrictEqual(endpoints, { gateway: "https://gw.example", app: "https://app.example" });
});

test("only gateway-url set: app-url defaults to the gateway's origin, never protet.io", () => {
  assert.deepStrictEqual(resolveEndpoints({ gatewayUrl: "https://gw.example" }), { gateway: "https://gw.example", app: "https://gw.example" });
  assert.deepStrictEqual(resolveEndpoints({ gatewayUrl: "https://gw.example:8443/protet/ingress/" }), {
    gateway: "https://gw.example:8443/protet/ingress",
    app: "https://gw.example:8443",
  });
  assert.deepStrictEqual(resolveEndpoints({ gatewayUrl: "http://10.0.0.5:8080" }), { gateway: "http://10.0.0.5:8080", app: "http://10.0.0.5:8080" });
  for (const gatewayUrl of ["https://gw.example", "https://gw.example:8443/x", "http://10.0.0.5"]) {
    assert.doesNotMatch(resolveEndpoints({ gatewayUrl }).app, /protet\.io/);
  }
});

test("only app-url set: the gateway stays on prod", () => {
  assert.deepStrictEqual(resolveEndpoints({ appUrl: "https://app.example" }), { gateway: "https://ingress.protet.io", app: "https://app.example" });
});

test("an invalid url is an error, not a silent fallback to prod", () => {
  assert.throws(() => resolveEndpoints({ gatewayUrl: "gw.example" }), EndpointError);
  assert.throws(() => resolveEndpoints({ gatewayUrl: "ftp://gw.example" }), EndpointError);
  assert.throws(() => resolveEndpoints({ gatewayUrl: "https://gw.example", appUrl: "not a url" }), EndpointError);
});
