const path = require("path");

const DIR = path.join(__dirname, "..", "policy");
const POLICY_FILES = ["socket.yaml", "dns.yaml"];

module.exports = { DIR, POLICY_FILES };
