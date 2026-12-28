const { EXEC, EXIT } = require("./rows");

const FORMAT = "tetragon/v1";
const LIFECYCLE = "explicit";
const CONTROL_KEEPALIVE = "control:keepalive";
const CONTROL_END = "control:end";

const now = () => new Date().toISOString();

function baseFields(ctx, extra) {
  return {
    node: ctx.node,
    pod_uid: ctx.session,
    pod_name: ctx.session,
    namespace: "github-actions",
    container_id: "ci-job",
    collected_at: now(),
    format: FORMAT,
    scope: ctx.scope,
    lifecycle: LIFECYCLE,
    ...extra,
  };
}

function eventType(row) {
  if (row.kind === EXEC) return "exec";
  if (row.kind === EXIT) return "exit";
  return row.kind.replace(/^process_/, "");
}

const modalityOf = (row) => (row.fn.includes("tcp_connect") ? "net" : "dns");

function eventFor(row, line, ctx) {
  const type = eventType(row);
  const event = baseFields(ctx, {
    event_type: type,
    node: row.node || ctx.node,
    pid: row.pid,
    exec_id: row.execId,
    ts: row.time,
    raw: line,
  });
  if (row.ppid !== null) event.ppid = row.ppid;
  if (type === "kprobe") event.modality = modalityOf(row);
  return event;
}

const controlEvent = (kind, ctx) => baseFields(ctx, { event_type: kind, pid: 0, ts: now() });

module.exports = { eventFor, controlEvent, CONTROL_KEEPALIVE, CONTROL_END };
