'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { DEFAULT_PROFILE, loadProfile, loadAudit, loadSignatures, AUDIT_COLUMNS, SIG_COLUMNS } = require('../src/inputs');
const { applyVersions, order } = require('../src/rules');
const { historySteps } = require('../src/cli');
const { ev, sig, baseTrail, withWorkspace } = require('./helpers');

const REC = 'BR-DEMO-0001';

test('the default profile loads with compiled generic patterns', () => {
  const p = loadProfile();
  for (const [k, v] of Object.entries(DEFAULT_PROFILE)) assert.deepEqual(p[k], v);
  assert.equal(p._generic_re.length, 5);
});

test('a profile key replaces the default', withWorkspace((w) => {
  const file = w.writeText('profile.json', JSON.stringify({ reason_required: ['delete'] }));
  const trail = baseTrail().concat([ev(4, 3, { action: 'modify', rec: REC, field: 'fill_weight', old: '10.2', new: '10.4', reason: '' })]);
  assert.deepEqual(w.rules(trail), ['LOG021']);
  assert.deepEqual(w.rules(trail, null, null, loadProfile(file)), []);
}));

test('a bad regex, unknown key, wrong type, or bad burst gives exit code 2', withWorkspace((w) => {
  const audit = w.write('audit.csv', AUDIT_COLUMNS, baseTrail());
  const cases = [
    [{ generic_patterns: ['^admin', '(unclosed'] }, /bad generic_patterns regex/],
    [{ nope: 1 }, /unknown profile key\(s\): nope/],
    [{ clock_tolerance_s: 'x' }, /wrong type/],
    [{ failed_login_burst: [0, 5] }, /two positive integers/],
    [{ required_signatures: { batch_record: {} } }, /needs before\.field/],
  ];
  for (const [profile, pattern] of cases) {
    const file = w.writeText('profile.json', JSON.stringify(profile));
    const r = w.cli('--profile', file, 'check', '--audit', audit);
    assert.equal(r.code, 2, JSON.stringify(profile));
    assert.match(r.err, pattern);
  }
  assert.equal(w.cli('--profile', path.join(w.dir, 'missing.json'), 'check', '--audit', audit).code, 2);
}));

test('record versions: v1 on create, plus 1 on each modify', withWorkspace((w) => {
  const trail = baseTrail().concat([ev(4, 3, { action: 'modify', rec: REC, field: 'fill_weight', old: '10.2', new: '10.4' }), ev(5, 4, { rec: REC })]);
  const { rows } = loadAudit(w.write('audit.csv', AUDIT_COLUMNS, trail));
  applyVersions(order(rows));
  assert.deepEqual(rows.map((e) => e.version), [1, 2, 2, 3, 3]);
}));

test('a signature version above the trail gives SIG008, an equal one does not', withWorkspace((w) => {
  assert.deepEqual(w.rules(baseTrail(), [sig('S1', 2, { version: 2 })]), []);
  assert.deepEqual(w.rules(baseTrail(), [sig('S1', 2, { version: 3 })]), ['SIG008']);
}));

test('history puts signatures in time order between events', withWorkspace((w) => {
  const audit = loadAudit(w.write('audit.csv', AUDIT_COLUMNS, baseTrail().concat([ev(4, 9, { rec: REC })])));
  const sigs = loadSignatures(w.write('signatures.csv', SIG_COLUMNS,
    [sig('S1', 5, { version: 2 }), sig('S0', 2, { meaning: 'authorship', version: 2 })]));
  const steps = historySteps(audit, sigs, REC);
  assert.deepEqual(steps.map((s) => [s.kind[0], s.seq || s.meaning]),
    [['e', 1], ['e', 2], ['e', 3], ['s', 'authorship'], ['s', 'review'], ['e', 4]]);
  assert.deepEqual(steps.map((s) => s.version), [1, 2, 2, 2, 2, 2]);
}));

test('history text shows an empty old value and a signature without a name', withWorkspace((w) => {
  const audit = w.write('audit.csv', AUDIT_COLUMNS, baseTrail());
  const signatures = w.write('signatures.csv', SIG_COLUMNS, [sig('S1', 2, { name: '', version: 2 })]);
  const r = w.cli('history', '--audit', audit, '--signatures', signatures, '--record', REC);
  assert.match(r.out, /2 2026-03-02T08:01 u\.demo01 modify fill_weight \(empty\) -> 10\.2 \(v2\)/);
  assert.match(r.out, /---- 2026-03-02T08:02 SIGN review by \(no name\) \(v2\)/);
}));
