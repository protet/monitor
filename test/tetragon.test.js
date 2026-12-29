const test = require("node:test");
const assert = require("node:assert");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const T = require("../src/tetragon");
const { fakeBin } = require("./helpers/fakebin");

function installWith(scripts) {
  const bin = fakeBin(scripts);
  const saved = process.env.PATH;
  process.env.PATH = bin.PATH;
  try {
    T.install({ tmp: fs.mkdtempSync(path.join(os.tmpdir(), "tg-")) });
    return null;
  } catch (e) {
    return e;
  } finally {
    process.env.PATH = saved;
  }
}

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

test("an unsupported platform is marked unsupported", () => {
  for (const [p, a] of [["darwin", "arm64"], ["linux", "arm64"]]) {
    try {
      T.checkPlatform(p, a);
      assert.fail("no error");
    } catch (e) {
      assert.strictEqual(e.unsupported, true);
    }
  }
});

test("no passwordless sudo is unsupported", () => {
  const e = installWith({ sudo: "exit 1" });
  assert.ok(e instanceof T.TetragonError);
  assert.match(e.message, /passwordless sudo/);
  assert.strictEqual(e.unsupported, true);
});

test("download, checksum and unpack failures are not unsupported", () => {
  const download = installWith({ sudo: "exit 0", curl: "exit 22" });
  assert.match(download.message, /downloading Tetragon failed/);
  assert.strictEqual(download.unsupported, false);
  const checksum = installWith({ sudo: "exit 0", curl: 'while [ "$1" != "-o" ]; do shift; done; echo junk > "$2"' });
  assert.match(checksum.message, /checksum/);
  assert.strictEqual(checksum.unsupported, false);
});

test("not becoming ready in time is not unsupported", async () => {
  const exportFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "tg-")), "e.jsonl");
  await assert.rejects(T.waitReady({ exportFile, timeoutMs: 300 }), (e) => /did not become ready/.test(e.message) && e.unsupported === false);
});
