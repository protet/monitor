const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const { COMMENT_MARKER } = require("../src/github");

const root = path.join(__dirname, "..");
const read = (f) => fs.readFileSync(path.join(root, f), "utf8");

test("the Action is named Protet Monitor everywhere users read it", () => {
  for (const f of ["action.yml", "README.md", "package.json"]) assert.doesNotMatch(read(f), /runtime/i, f);
  assert.doesNotMatch(COMMENT_MARKER, /runtime/i);
  assert.match(read("action.yml"), /^name: "Protet Monitor"/m);
});

test("the README does not promise a slow verdict", () => {
  assert.doesNotMatch(read("README.md"), /few minutes|can take/i);
});
