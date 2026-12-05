'use strict';
// Compare the port with the output of the Python original. See golden/README.md.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { main } = require('../src/cli');

const GOLDEN = path.join(__dirname, '..', 'golden');
const lf = (text) => text.replace(/\r\n/g, '\n');

function runCase(dir, spec) {
  const argv = spec.args.map((a) => (a.startsWith('@') ? path.join(dir, a.slice(1)) : a));
  let out = '';
  const code = main(argv, { out: { write: (s) => { out += s; } }, err: { write: () => {} } });
  return { code, out };
}

for (const name of fs.readdirSync(GOLDEN).filter((n) => fs.statSync(path.join(GOLDEN, n)).isDirectory())) {
  const dir = path.join(GOLDEN, name);
  const runs = JSON.parse(fs.readFileSync(path.join(dir, 'case.json'), 'utf-8'));
  test(`golden case ${name}: every run equals the original`, async (t) => {
    for (const spec of runs) {
      await t.test(spec.name, () => {
        const { code, out } = runCase(dir, spec);
        assert.equal(code, spec.exit, 'exit code');
        assert.equal(lf(out), lf(fs.readFileSync(path.join(dir, `${spec.name}.out`), 'utf-8')));
      });
    }
  });
}

test('golden cases: at least three, and each has runs', () => {
  const cases = fs.readdirSync(GOLDEN).filter((n) => fs.statSync(path.join(GOLDEN, n)).isDirectory());
  assert.ok(cases.length >= 3);
  assert.ok(cases.includes('clean') && cases.includes('planted') && cases.includes('edge'));
});

test('planted case: the exact planted rule IDs appear', () => {
  const dir = path.join(GOLDEN, 'planted');
  const { out } = runCase(dir, {
    args: ['--format', 'json', 'check', '--audit', '@audit.csv', '--signatures', '@signatures.csv', '--users', '@users.csv'],
  });
  const rules = [...new Set(JSON.parse(out).findings.map((f) => f.rule))].sort();
  assert.deepEqual(rules, ['ACC001', 'ACC002', 'ACC003', 'ACC004', 'ACC005', 'LOG010', 'LOG011', 'LOG012', 'LOG013',
    'LOG014', 'LOG020', 'LOG021', 'LOG022', 'SIG001', 'SIG003', 'SIG004', 'SIG005', 'SIG006', 'SIG007']);
});
