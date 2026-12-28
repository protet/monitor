const fs = require("node:fs");
const path = require("node:path");
const { parseRow } = require("../../src/rows");

const FILE = path.join(__dirname, "..", "fixtures", "runner_ubuntu-24.04.jsonl");
const ROOT = "cnVubmVydm04azNiNjozMDIyMDAwMDAwMDoxODY4";

const lines = () => fs.readFileSync(FILE, "utf8").split("\n").filter(Boolean);
const rows = () => lines().map(parseRow);

module.exports = { FILE, ROOT, lines, rows };
