'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { ev, baseTrail, user, withWorkspace, USER_COLUMNS } = require('./helpers');

const cols = Object.keys(ev(1, 0));
const auditOf = (w, rows) => w.write('audit.csv', cols, rows);
const ROOT = path.join(__dirname, '..');

test('exit 0 when clean', withWorkspace((w) => {
  const r = w.cli('check', '--audit', auditOf(w, baseTrail()));
  assert.equal(r.code, 0);
  assert.match(r.out, /0 errors, 0 warnings/);
}));

test('exit 1 on an ERROR finding', withWorkspace((w) => {
  const r = w.cli('check', '--audit', auditOf(w, baseTrail().concat([ev(9, 5)])));
  assert.equal(r.code, 1);
  assert.match(r.out, /audit\.csv:4: LOG010 ERROR seq gap: 4-8 missing/);
}));

test('exit 0 with WARN findings only', withWorkspace((w) => {
  const warn = ev(4, 3, { action: 'modify', rec: 'BR-DEMO-0001', field: 'fill_weight', old: '10.2', new: '10.2' });
  assert.equal(w.cli('check', '--audit', auditOf(w, baseTrail().concat([warn]))).code, 0);
}));

test('exit 2: missing file, missing option, unknown record, bad option, bad command', withWorkspace((w) => {
  assert.equal(w.cli('check', '--audit', path.join(w.dir, 'nope.csv')).code, 2);
  assert.equal(w.cli('check').code, 2);
  assert.equal(w.cli('history', '--audit', auditOf(w, baseTrail()), '--record', 'X-1').code, 2);
  assert.equal(w.cli('check', '--audit', auditOf(w, baseTrail()), '--bogus', 'x').code, 2);
  assert.equal(w.cli('--format', 'xml', 'check', '--audit', auditOf(w, baseTrail())).code, 2);
  assert.equal(w.cli('frobnicate').code, 2);
  assert.equal(w.cli().code, 2);
}));

test('exit 2: an empty file and a bad user date', withWorkspace((w) => {
  assert.equal(w.cli('check', '--audit', w.writeText('empty.csv', '')).code, 2);
  const users = w.write('users.csv', USER_COLUMNS, [user('u.demo01', { start: '02/03/2026' })]);
  const r = w.cli('check', '--audit', auditOf(w, baseTrail()), '--users', users);
  assert.equal(r.code, 2);
  assert.match(r.err, /is not a date \(YYYY-MM-DD\)/);
}));

test('the JSON report has the documented shape', withWorkspace((w) => {
  const warn = ev(4, 3, { action: 'modify', rec: 'BR-DEMO-0001', field: 'fill_weight', old: '10.2', new: '10.2' });
  const audit = auditOf(w, baseTrail().concat([warn]));
  const { code, doc } = w.cliJson('check', '--audit', audit);
  assert.equal(code, 0);
  assert.deepEqual(Object.keys(doc), ['findings', 'summary']);
  assert.deepEqual(Object.keys(doc.findings[0]), ['file', 'row', 'rule', 'severity', 'message']);
  const f = doc.findings.find((x) => x.rule === 'LOG020');
  assert.deepEqual([f.file, f.row, f.severity], ['audit.csv', 4, 'WARN']);
  assert.deepEqual(Object.keys(doc.summary), ['events', 'signatures', 'accounts', 'errors', 'warnings', 'skipped']);
  assert.equal(doc.summary.signatures, null);
  assert.equal(w.cli('check', '--audit', audit, '--format', 'json').out.startsWith('{'), true);
}));

test('JSON output escapes non-ASCII characters as the original does', withWorkspace((w) => {
  const row = ev(1, 0, { action: 'create', rec: 'BR-DEMO-0001' });
  row.user_id = 'u.café';
  const r = w.cli('--format', 'json', 'check', '--audit', auditOf(w, [row]), '--users',
    w.write('users.csv', USER_COLUMNS, [user('u.demo01')]));
  assert.match(r.out, /u\.caf\\u00e9 is not in the user list/);
}));

test('the CSV report has a header and one line per finding', withWorkspace((w) => {
  const r = w.cli('check', '--audit', auditOf(w, baseTrail().concat([ev(9, 5)])), '--format', 'csv');
  const lines = r.out.trimEnd().split('\n');
  assert.equal(lines[0], 'file,row,rule,severity,message');
  assert.equal(lines.length, 1 + 1 + 2); // LOG010 plus the two SKIP lines
}));

test('options work before and after the command, and with = syntax', withWorkspace((w) => {
  const audit = auditOf(w, baseTrail());
  const a = w.cli('--format', 'json', 'check', '--audit', audit).out;
  assert.equal(w.cli('check', '--audit', audit, '--format', 'json').out, a);
  assert.equal(w.cli('check', `--audit=${audit}`, '--format=json').out, a);
}));

test('without --users and --signatures the skipped rules are listed once', withWorkspace((w) => {
  const r = w.cli('check', '--audit', auditOf(w, baseTrail()));
  assert.deepEqual(r.out.split('\n').filter((l) => l.includes(' SKIP ')),
    ['-:0: SKIP INFO ACC001-ACC005 skipped: no --users file', '-:0: SKIP INFO SIG001-SIG008 skipped: no --signatures file']);
  assert.equal(r.code, 0);
}));

test('the accounts command counts actions per account', withWorkspace((w) => {
  const users = w.write('users.csv', USER_COLUMNS, [user('u.demo01'), user('u.demo02')]);
  const { code, doc } = w.cliJson('accounts', '--audit', auditOf(w, baseTrail()), '--users', users);
  assert.equal(code, 0);
  assert.deepEqual(doc.accounts.map((a) => a.user_id), ['u.demo01', 'u.demo02']);
  assert.deepEqual(doc.accounts[0].counts, { create: 1, modify: 1, delete: 0, sign: 1, login: 0, logout: 0, failed_login: 0, view: 0 });
}));

test('sample-data writes the three sample files', withWorkspace((w) => {
  const out = path.join(w.dir, 'out');
  const r = w.cli('sample-data', '--out', out);
  assert.equal(r.code, 0);
  assert.deepEqual(fs.readdirSync(out).sort(), ['audit.csv', 'signatures.csv', 'users.csv']);
  assert.equal(r.out.trimEnd().split('\n').length, 3);
}));

test('the demo exits 0 and prints the summary lines', () => {
  const r = spawnSync(process.execPath, [path.join(ROOT, 'bin', 'cli.js'), 'demo'], { encoding: 'utf-8' });
  assert.equal(r.status, 0);
  assert.match(r.stdout, /^Audit trail: 200 events, 30 signatures, 8 accounts\n/);
  assert.match(r.stdout, /12 errors, 7 warnings\n\(check exit code 1\)\n\nHistory BR-DEMO-0007\n/);
});

test('the command line exits with code 1 when findings exist and 2 on a usage error', () => {
  const bin = path.join(ROOT, 'bin', 'cli.js');
  const samples = path.join(ROOT, 'samples');
  const check = spawnSync(process.execPath, [bin, 'check', '--audit', path.join(samples, 'audit.csv')], { encoding: 'utf-8' });
  assert.equal(check.status, 1);
  assert.equal(spawnSync(process.execPath, [bin, 'check'], { encoding: 'utf-8' }).status, 2);
});
