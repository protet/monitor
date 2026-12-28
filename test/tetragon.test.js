const test = require("node:test");
const assert = require("node:assert");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const T = require("../src/tetragon");

test("Tetragon is pinned to 1.7.0 with a checksum", () => {
  assert.strictEqual(T.VERSION, "1.7.0");
  assert.match(T.URL, /\/v1\.7\.0\/tetragon-v1\.7\.0-amd64\.tar\.gz$/);
  assert.match(T.SHA256, /^[0-9a-f]{64}$/);
});

test("archive verification passes on the pinned bytes and fails on any other", () => {
  const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "tg-")), "a.tgz");
  fs.writeFileSync(f, "not tetragon");
  assert.throws(() => T.verifyArchive(f), /checksum/);
  assert.doesNotThrow(() => T.verifyArchive(f, crypto.createHash("sha256").update(fs.readFileSync(f)).digest("hex")));
});

test("start flags: default ring buffer, world-readable export, bundled policy dir", () => {
  const args = T.startArgs({ exportFile: "/x/tetragon.jsonl" });
  assert.ok(args.includes("--export-file-perm=644"));
  assert.ok(args.includes("--export-filename=/x/tetragon.jsonl"));
  assert.ok(args.includes("--tracing-policy-dir=/opt/protet-tetragon/tp.d"));
  assert.ok(!args.some((a) => a.startsWith("--rb-size")), "the default ring buffer is used");
});

test("only Linux x86_64 is supported; anything else is a TetragonError", () => {
  assert.doesNotThrow(() => T.checkPlatform("linux", "x64"));
  for (const [p, a] of [["darwin", "arm64"], ["win32", "x64"], ["linux", "arm64"]]) {
    assert.throws(() => T.checkPlatform(p, a), T.TetragonError);
  }
});
