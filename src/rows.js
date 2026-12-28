const EXEC = "process_exec";
const EXIT = "process_exit";
const KPROBE = "process_kprobe";

const isObject = (value) => Boolean(value) && typeof value === "object";

function parseRow(line) {
  let event;
  try {
    event = JSON.parse(line);
  } catch (_) {
    return null;
  }
  if (!isObject(event)) return null;
  const kind = Object.keys(event).find((key) => isObject(event[key]) && event[key].process);
  if (!kind) return null;
  const body = event[kind];
  const proc = body.process;
  return {
    kind,
    body,
    pid: Number.isInteger(proc.pid) ? proc.pid : 0,
    ppid: body.parent && Number.isInteger(body.parent.pid) ? body.parent.pid : null,
    execId: proc.exec_id || "",
    parentExecId: proc.parent_exec_id || "",
    parent: body.parent || null,
    binary: proc.binary || "",
    args: proc.arguments || "",
    cwd: proc.cwd || "",
    fn: body.function_name || "",
    node: event.node_name || "",
    time: event.time || "",
  };
}

module.exports = { parseRow, EXEC, EXIT, KPROBE };
