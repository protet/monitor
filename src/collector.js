const path = require("path");
const { parseRow, EXEC, KPROBE } = require("./rows");
const { qname } = require("./dns");
const { eventFor } = require("./envelope");

const OWN_SCRIPTS = new Set(["main.js", "stream.js", "post.js"].map((file) => path.join(__dirname, file)));

const unquoted = (token) => token.replace(/^["']+|["']+$/g, "");

function scriptPaths(row) {
  const cwd = row.cwd && path.isAbsolute(row.cwd) ? row.cwd : "";
  const paths = [];
  for (const token of row.args.split(/\s+/).map(unquoted).filter(Boolean)) {
    if (path.isAbsolute(token)) paths.push(path.resolve(token));
    else if (cwd) paths.push(path.resolve(cwd, token));
  }
  return paths;
}

const isOwnExec = (row) => row.kind === EXEC && scriptPaths(row).some((p) => OWN_SCRIPTS.has(p));

function bytesArgument(row) {
  const arg = (row.body.args || []).find((a) => a && typeof a === "object" && "bytes_arg" in a);
  return arg && typeof arg.bytes_arg === "string" ? Buffer.from(arg.bytes_arg, "base64") : Buffer.alloc(0);
}

const isNonDnsSendto = (row) =>
  row.kind === KPROBE && row.fn.endsWith("sys_sendto") && qname(bytesArgument(row)) === "";

function makeCollector({ scope, ctx }) {
  const stats = { rows: 0, sent: 0, unparsed: 0, no_time: 0, out_of_scope: 0, non_dns_sendto: 0 };
  const drop = (reason) => {
    stats[reason] += 1;
    return null;
  };

  function accept(line) {
    stats.rows += 1;
    const row = parseRow(line);
    if (!row) return drop("unparsed");
    scope.observe(row);
    if (isOwnExec(row)) scope.excludeLocally(row.execId);
    if (!scope.admits(row)) return drop("out_of_scope");
    if (!row.time) return drop("no_time");
    if (isNonDnsSendto(row)) return drop("non_dns_sendto");
    stats.sent += 1;
    return eventFor(row, line, ctx);
  }

  return { accept, stats };
}

module.exports = { makeCollector, isNonDnsSendto };
