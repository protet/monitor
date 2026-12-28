const { EXEC } = require("./rows");

const RUNNER_WORKER_BINARY = /(^|\/)Runner\.Worker$/;

class SubtreeScope {
  constructor(rootExecId, excludeExecIds = []) {
    this.root = rootExecId;
    this.exclude = [...excludeExecIds];
    this._excluded = new Set(excludeExecIds);
    this._parentOf = new Map();
    this._admitted = new Map();
  }

  observe(row) {
    if (row.execId) this._parentOf.set(row.execId, row.parentExecId || null);
    if (row.parent && row.parent.exec_id) this._parentOf.set(row.parent.exec_id, row.parent.parent_exec_id || null);
  }

  excludeLocally(execId) {
    this._excluded.add(execId);
    this._admitted.clear();
  }

  admits(row) {
    if (row.execId === this.root) return false;
    const chain = [];
    let admitted = false;
    let id = row.execId;
    while (id && !chain.includes(id)) {
      if (this._admitted.has(id)) {
        admitted = this._admitted.get(id);
        break;
      }
      if (this._excluded.has(id)) break;
      chain.push(id);
      if (id === this.root) {
        admitted = true;
        break;
      }
      id = this._parentOf.get(id);
    }
    if (id === undefined) return false;
    for (const visited of chain) this._admitted.set(visited, admitted);
    return admitted;
  }

  wire() {
    return { subtree: this.root, exclude: this.exclude };
  }
}

function discoverRoots(rows, { pid, ppid }) {
  const execs = rows.filter((r) => r.kind === EXEC);
  const self = execs.filter((r) => r.pid === pid).pop();
  const root = execs.filter((r) => r.pid === ppid && RUNNER_WORKER_BINARY.test(r.binary)).pop();
  if (!self || !root || self.parentExecId !== root.execId) return null;
  return { rootExecId: root.execId, selfExecId: self.execId, node: self.node };
}

module.exports = { SubtreeScope, discoverRoots };
