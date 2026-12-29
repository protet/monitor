const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

function fakeBin(scripts) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fakebin-"));
  const log = path.join(dir, "calls.log");
  for (const [name, body] of Object.entries(scripts)) {
    const file = path.join(dir, name);
    fs.writeFileSync(file, `#!/bin/sh\necho "${name} $*" >> "${log}"\n${body}\n`);
    fs.chmodSync(file, 0o755);
  }
  const calls = () => (fs.existsSync(log) ? fs.readFileSync(log, "utf8") : "");
  return { dir, PATH: `${dir}:${process.env.PATH}`, calls };
}

module.exports = { fakeBin };
