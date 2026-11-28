'use strict';
const readline = require('node:readline');

let lineIter = null;

/** Ask a question. With hidden=true the typed characters are not echoed. Works with piped stdin too. */
async function ask(question, { hidden = false } = {}) {
  if (!process.stdin.isTTY) {
    if (!lineIter) lineIter = readline.createInterface({ input: process.stdin })[Symbol.asyncIterator]();
    process.stdout.write(question);
    const { value } = await lineIter.next();
    process.stdout.write('\n');
    return value ?? '';
  }
  if (!hidden) {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    return new Promise((res) => rl.question(question, (a) => { rl.close(); res(a); }));
  }
  return new Promise((resolve) => {
    const stdin = process.stdin;
    let buf = '';
    process.stdout.write(question);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');
    const done = () => { stdin.setRawMode(false); stdin.pause(); stdin.removeListener('data', onData); process.stdout.write('\n'); };
    const onData = (chunk) => {
      for (const c of chunk) {
        if (c === '\r' || c === '\n' || c === '\u0004') { done(); return resolve(buf); }
        if (c === '\u0003') { done(); process.exit(130); }
        if (c === '\u007f' || c === '\b') buf = buf.slice(0, -1);
        else buf += c;
      }
    };
    stdin.on('data', onData);
  });
}

module.exports = { ask };
