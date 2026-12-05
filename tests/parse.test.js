'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { parseTimestamp, parseInteger, loadAudit, AUDIT_COLUMNS } = require('../src/inputs');
const { parseCsv, formatCsv } = require('../src/csv');
const { ev, baseTrail, withWorkspace } = require('./helpers');

test('timestamps with Z, +00:00 and -05:00 give the same instant', () => {
  const a = parseTimestamp('2026-03-02T08:15:07-05:00');
  assert.equal(a.ms, parseTimestamp('2026-03-02T13:15:07Z').ms);
  assert.equal(a.ms, parseTimestamp('2026-03-02T13:15:07+00:00').ms);
  assert.equal(a.wall, '2026-03-02T08:15');
  assert.equal(a.date, '2026-03-02');
});

test('timestamps without an offset, or with a bad date, are rejected', () => {
  assert.equal(parseTimestamp('2026-03-02T08:15:07'), null);
  assert.equal(parseTimestamp('03/02/2026 08:15'), null);
  assert.equal(parseTimestamp('2026-02-30T10:00:00Z'), null);
  assert.equal(parseTimestamp('2026-03-02T25:00:00Z'), null);
});

test('timestamps accept fractions, basic format and half-hour offsets', () => {
  assert.equal(parseTimestamp('2026-03-02T18:31:00.250+05:30').ms - parseTimestamp('2026-03-02T13:01:00Z').ms, 250);
  assert.equal(parseTimestamp('20260302T131507+0000').ms, parseTimestamp('2026-03-02T13:15:07Z').ms);
});

test('integers: signed and plain digits only', () => {
  assert.equal(parseInteger('1041'), 1041);
  assert.equal(parseInteger('+7'), 7);
  assert.equal(parseInteger('7x'), null);
  assert.equal(parseInteger('1.5'), null);
});

test('CSV reader: quotes, embedded commas and newlines, CRLF, blank lines', () => {
  assert.deepEqual(parseCsv('a,b\r\n"x,1","he said ""hi"""\r\n\r\n"line\nbreak",\r\n'),
    [['a', 'b'], ['x,1', 'he said "hi"'], ['line\nbreak', '']]);
});

test('CSV writer quotes only when needed', () => {
  assert.equal(formatCsv([['a', 'b,c', 'd"e', 7, null]]), 'a,"b,c","d""e",7,\n');
});

test('a UTF-8 byte order mark in the header is accepted', withWorkspace((w) => {
  const file = w.write('audit.csv', AUDIT_COLUMNS, baseTrail(), { bom: true });
  const { name, rows } = loadAudit(file);
  assert.deepEqual([name, rows.length, rows[0].seq], ['audit.csv', 3, '1']);
}));

test('extra columns are ignored and row numbers skip the header', withWorkspace((w) => {
  const file = w.writeText('audit.csv', AUDIT_COLUMNS.concat(['note']).join(',') + '\n'
    + AUDIT_COLUMNS.map((c) => (c === 'seq' ? '5' : '')).join(',') + ',x\n');
  const { rows } = loadAudit(file);
  assert.deepEqual([rows.length, rows[0].row, rows[0].n], [1, 1, 5]);
}));

test('a missing column gives exit code 2 and names the column', withWorkspace((w) => {
  const cols = AUDIT_COLUMNS.slice(0, -1);
  const file = w.write('audit.csv', cols, [ev(1, 0)]);
  const r = w.cli('check', '--audit', file);
  assert.equal(r.code, 2);
  assert.match(r.err, /missing column\(s\): reason/);
}));
