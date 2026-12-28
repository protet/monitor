const fs = require("fs");

const NEWLINE = 0x0a;
const CHUNK_BYTES = 8 * 1024 * 1024;

class ExportTailer {
  constructor(file) {
    this._file = file;
    this._offset = 0;
    this._partial = Buffer.alloc(0);
  }

  readLines() {
    let fd;
    try {
      fd = fs.openSync(this._file, "r");
    } catch (_) {
      return [];
    }
    const lines = [];
    try {
      const size = fs.fstatSync(fd).size;
      if (size < this._offset) this._restart();
      while (this._offset < size) {
        const buf = Buffer.alloc(Math.min(CHUNK_BYTES, size - this._offset));
        const read = fs.readSync(fd, buf, 0, buf.length, this._offset);
        if (read <= 0) break;
        this._offset += read;
        this._partial = this._takeLines(Buffer.concat([this._partial, buf.subarray(0, read)]), lines);
      }
    } finally {
      fs.closeSync(fd);
    }
    return lines;
  }

  _restart() {
    this._offset = 0;
    this._partial = Buffer.alloc(0);
  }

  _takeLines(data, lines) {
    let newline;
    while ((newline = data.indexOf(NEWLINE)) >= 0) {
      if (newline > 0) lines.push(data.subarray(0, newline).toString("utf8"));
      data = data.subarray(newline + 1);
    }
    return data;
  }
}

module.exports = { ExportTailer };
