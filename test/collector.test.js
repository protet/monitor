const test = require("node:test");
const assert = require("node:assert");
const path = require("node:path");
const fx = require("./helpers/fixture");
const { parseRow } = require("../src/rows");
const { SubtreeScope, discoverRoots } = require("../src/scope");
const { makeCollector, isNonDnsSendto } = require("../src/collector");
const { qname } = require("../src/dns");
const { sessionId, SESSION_ID } = require("../src/session");
const { rejection } = require("./helpers/fake-gateway");

const ctx = (scope) => ({ session: "gh-1-1-job-ab12cd34", node: "n", scope: scope.wire() });
const collect = (scope, lines = fx.lines()) => {
  const c = makeCollector({ scope, ctx: ctx(scope) });
  const events = lines.map(c.accept).filter(Boolean);
  return { events, stats: c.stats };
};
const rows = fx.rows();
const sudoTetragon = rows.find((r) => r.kind === "process_exec" && r.binary.endsWith("/sudo") && r.args.includes("tetragon"));

test("sent raw is byte-identical to the exported line", () => {
  const { events } = collect(new SubtreeScope(fx.ROOT));
  const exported = new Set(fx.lines());
  assert.ok(events.length > 100);
  for (const e of events) assert.ok(exported.has(e.raw), "raw differs from every exported line");
});

test("only rows in the Runner.Worker subtree are sent", () => {
  const { events, stats } = collect(new SubtreeScope(fx.ROOT));
  const sc = new SubtreeScope(fx.ROOT);
  rows.forEach((r) => sc.observe(r));
  const inside = rows.filter((r) => sc.admits(r)).length;
  assert.ok(stats.out_of_scope > 0 && stats.out_of_scope === rows.length - inside);
  for (const e of events) assert.ok(sc.admits(parseRow(e.raw)));
});

test("processes under an excluded root (Tetragon's launcher) are not sent", () => {
  assert.ok(sudoTetragon, "fixture has the sudo tetragon launcher");
  const withExclude = collect(new SubtreeScope(fx.ROOT, [sudoTetragon.execId])).events;
  const without = collect(new SubtreeScope(fx.ROOT)).events;
  assert.ok(withExclude.length < without.length);
  assert.ok(!withExclude.some((e) => /\/opt\/tetra\/tetragon/.test(e.raw) && e.event_type === "exec"));
});

test("sys_sendto rows that are not DNS are dropped; DNS ones are kept", () => {
  const { events, stats } = collect(new SubtreeScope(fx.ROOT));
  const sent = events.filter((e) => e.raw.includes("sys_sendto"));
  assert.ok(stats.non_dns_sendto > 0);
  assert.ok(sent.length > 0, "the DNS sendto rows survive");
  for (const e of sent) {
    const row = parseRow(e.raw);
    assert.ok(!isNonDnsSendto(row));
    const payload = row.body.args.find((a) => a.bytes_arg).bytes_arg;
    assert.ok(qname(Buffer.from(payload, "base64")).length > 0);
  }
  const names = sent.map((e) => qname(Buffer.from(parseRow(e.raw).body.args[0].bytes_arg, "base64")));
  assert.deepStrictEqual(names.sort(), ["example.com", "registry.npmjs.org"]);
});

test("exec, exit, tcp_connect and the DNS socket row all go through", () => {
  const types = new Set(collect(new SubtreeScope(fx.ROOT)).events.map((e) => e.event_type));
  for (const t of ["exec", "exit", "kprobe"]) assert.ok(types.has(t), t);
});

test("every event carries the explicit envelope and passes the gateway checks", () => {
  const scope = new SubtreeScope(fx.ROOT, [sudoTetragon.execId]);
  for (const e of collect(scope).events) {
    assert.strictEqual(e.format, "tetragon/v1");
    assert.strictEqual(e.lifecycle, "explicit");
    assert.deepStrictEqual(e.scope, { subtree: fx.ROOT, exclude: [sudoTetragon.execId] });
    assert.strictEqual(rejection(e), null);
  }
});

test("envelope fields are read off the line", () => {
  const e = collect(new SubtreeScope(fx.ROOT)).events.find((x) => x.event_type === "exec" && /npm/.test(x.raw));
  const row = parseRow(e.raw);
  assert.strictEqual(e.pid, row.pid);
  assert.strictEqual(e.ts, row.time);
  assert.strictEqual(e.node, row.node);
  assert.strictEqual(e.exec_id, row.execId);
});

test("a row without a time or a line that is not a process row is not sent", () => {
  const scope = new SubtreeScope("root");
  const noTime = JSON.stringify({ process_exit: { process: { exec_id: "child", parent_exec_id: "root", pid: 1 } } });
  const { events, stats } = collect(scope, [noTime, "not json", "{}"]);
  assert.strictEqual(events.length, 0);
  assert.strictEqual(stats.no_time, 1);
  assert.strictEqual(stats.unparsed, 2);
});

test("the Action's own scripts and what they start are excluded as they appear", () => {
  const post = path.join(__dirname, "..", "src", "post.js");
  const proc = (id, parent, args) => ({ exec_id: id, parent_exec_id: parent, pid: 7, binary: "/usr/bin/node", arguments: args });
  const line = (kind, process, extra = {}) => JSON.stringify({ [kind]: { process, ...extra }, node_name: "n", time: "2026-10-23T10:00:00Z" });
  const lines = [
    line("process_exec", proc("root", "", "x")),
    line("process_exec", proc("post", "root", post)),
    line("process_exec", proc("child", "post", "sh")),
    line("process_exec", proc("build", "root", "npm install")),
  ];
  const { events } = collect(new SubtreeScope("root"), lines);
  assert.deepStrictEqual(events.map((e) => e.exec_id), ["build"]);

  const dotted = post.replace(/\/([^/]+)\/post\.js$/, "/./$1/post.js");
  const second = collect(new SubtreeScope("root"), [lines[0], line("process_exec", proc("post2", "root", dotted))]).events;
  assert.deepStrictEqual(second.map((e) => e.exec_id), []);
});

test("the post step is outside the scored scope in every invocation form, with its connects and children", () => {
  const src = path.join(__dirname, "..", "src");
  const action = path.dirname(src);
  const proc = (id, parent, args, cwd = "/home/runner/work/app/app") => ({
    exec_id: id,
    parent_exec_id: parent,
    pid: 7,
    cwd,
    binary: "/usr/bin/node",
    arguments: args,
  });
  const line = (kind, process, extra = {}) => JSON.stringify({ [kind]: { process, ...extra }, node_name: "n", time: "2026-10-23T10:00:00Z" });
  const forms = [
    [path.join(src, "post.js"), undefined],
    [path.join(src, ".", "post.js").replace(/post\.js$/, "./post.js"), undefined],
    ["src/post.js", action],
    ["./src/post.js", action],
    ["../" + path.basename(action) + "/src/post.js", action],
    [`"${path.join(src, "post.js")}"`, "/"],
    ["--enable-source-maps " + path.relative("/tmp", path.join(src, "post.js")), "/tmp"],
  ];
  for (const [args, cwd] of forms) {
    const post = proc("post", "root", args, cwd);
    const lines = [
      line("process_exec", proc("root", "", "x")),
      line("process_exec", post),
      line("process_kprobe", post, { function_name: "tcp_connect", args: [{ sock_arg: { daddr: "127.0.0.1", dport: 4000 } }] }),
      line("process_kprobe", post, { function_name: "tcp_connect", args: [{ sock_arg: { daddr: "203.0.113.7", dport: 443 } }] }),
      line("process_exec", proc("pkill", "post", "-n pkill -TERM -f ^/opt/protet-tetragon/tetragon ")),
      line("process_exit", post),
      line("process_exec", proc("build", "root", "npm install")),
    ];
    const { events } = collect(new SubtreeScope("root"), lines);
    assert.deepStrictEqual(events.map((e) => e.exec_id), ["build"], `post.js invoked as ${args} reached the session`);
  }
});

test("a build script that only shares the name post.js is still sent", () => {
  const proc = (id, parent, args, cwd) => ({ exec_id: id, parent_exec_id: parent, pid: 7, cwd, binary: "/usr/bin/node", arguments: args });
  const line = (kind, process) => JSON.stringify({ [kind]: { process }, node_name: "n", time: "2026-10-23T10:00:00Z" });
  const lines = [
    line("process_exec", proc("root", "", "x", "/")),
    line("process_exec", proc("theirs", "root", "src/post.js", "/home/runner/work/app/app")),
    line("process_exec", proc("theirs2", "root", "scripts/post.js --flag", "/home/runner/work/app/app")),
  ];
  const { events } = collect(new SubtreeScope("root"), lines);
  assert.deepStrictEqual(events.map((e) => e.exec_id), ["theirs", "theirs2"]);
});

test("discoverRoots finds Runner.Worker and the Action's own process from the pids", () => {
  const worker = rows.find((r) => r.execId === fx.ROOT);
  const step = rows.find((r) => r.parentExecId === fx.ROOT && r.kind === "process_exec");
  const found = discoverRoots(rows, { pid: step.pid, ppid: worker.pid });
  assert.deepStrictEqual(found, { rootExecId: fx.ROOT, selfExecId: step.execId, node: step.node });
  assert.strictEqual(discoverRoots(rows, { pid: step.pid, ppid: step.pid }), null);
  assert.strictEqual(discoverRoots([], { pid: 1, ppid: 2 }), null);
});

test("session ids satisfy the gateway rule, including odd job names and matrix legs", () => {
  const id = sessionId({ GITHUB_RUN_ID: "123", GITHUB_RUN_ATTEMPT: "2", GITHUB_JOB: "build (18.x, ubuntu)" }, "deadbeef");
  assert.strictEqual(id, "gh-123-2-build__18.x__ubuntu_-deadbeef");
  assert.match(id, SESSION_ID);
  const long = sessionId({ GITHUB_RUN_ID: "1", GITHUB_RUN_ATTEMPT: "1", GITHUB_JOB: "j".repeat(500) }, "deadbeef");
  assert.ok(long.length <= 128 && SESSION_ID.test(long) && long.endsWith("-deadbeef"));
  assert.notStrictEqual(sessionId({}), sessionId({}));
});

test("the job root's own rows are dropped; children and grandchildren are kept", () => {
  const proc = (id, parent) => ({ exec_id: id, parent_exec_id: parent, pid: 7, binary: "/usr/bin/node", arguments: "x" });
  const line = (kind, process, extra = {}) => JSON.stringify({ [kind]: { process, ...extra }, node_name: "n", time: "2026-10-23T10:00:00Z" });
  const lines = [
    line("process_exec", proc("root", "")),
    line("process_kprobe", proc("root", ""), { function_name: "tcp_connect" }),
    line("process_exit", proc("root", "")),
    line("process_exec", proc("child", "root")),
    line("process_exec", proc("grandchild", "child")),
  ];
  const { events, stats } = collect(new SubtreeScope("root"), lines);
  assert.deepStrictEqual(events.map((e) => e.exec_id), ["child", "grandchild"]);
  assert.strictEqual(stats.out_of_scope, 3);
});
