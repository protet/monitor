const path = require("path");

const tempDir = () => process.env.RUNNER_TEMP || "/tmp";
const inRuntimeDir = (name) => (dir) => path.join(dir, name);

const inputValue = (name) => (process.env["INPUT_" + name.toUpperCase()] || "").trim();
const isEnabled = (name) => /^(1|true|yes)$/i.test(inputValue(name));

module.exports = {
  tempDir,
  inputValue,
  isEnabled,
  stateFile: inRuntimeDir("protet_state.json"),
  doneFile: inRuntimeDir("protet_done.json"),
  streamLogFile: inRuntimeDir("protet_stream.log"),
  spillFile: inRuntimeDir("protet_spill.ndjson"),
  captureDir: inRuntimeDir("protet-capture"),
};
