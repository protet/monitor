const VALID_DOMAIN = /^(?=.{1,253}$)(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)+[A-Za-z0-9-]{2,63}$/;
const HEADER_LENGTH = 12;
const MIN_MESSAGE_LENGTH = HEADER_LENGTH + 1;
const MAX_LABELS = 64;
const COMPRESSION_MASK = 0xc0;

function isSingleQuestionQuery(buf) {
  if (buf.length < MIN_MESSAGE_LENGTH) return false;
  const opcode = (buf.readUInt16BE(2) >> 11) & 0x0f;
  if (opcode !== 0) return false;
  return buf.readUInt16BE(4) === 1;
}

const asciiOrReplacement = (bytes) => Array.from(bytes, (b) => (b < 128 ? String.fromCharCode(b) : "�")).join("");

function qname(buf) {
  if (!isSingleQuestionQuery(buf)) return "";
  const labels = [];
  let i = HEADER_LENGTH;
  while (i < buf.length && labels.length < MAX_LABELS) {
    const length = buf[i];
    if (length === 0) break;
    if (length & COMPRESSION_MASK) return "";
    i += 1;
    if (i + length > buf.length) return "";
    labels.push(asciiOrReplacement(buf.subarray(i, i + length)));
    i += length;
  }
  const name = labels.join(".");
  return VALID_DOMAIN.test(name) ? name : "";
}

module.exports = { qname };
