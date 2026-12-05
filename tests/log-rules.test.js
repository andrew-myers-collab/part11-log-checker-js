'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { ev, baseTrail, withWorkspace } = require('./helpers');

const REC = 'BR-DEMO-0001';
const mod = (seq, minute, old, nw, o = {}) => ev(seq, minute, { action: 'modify', rec: REC, field: 'fill_weight', old, new: nw, ...o });

test('clean trail is silent', withWorkspace((w) => {
  assert.deepEqual(w.rules(baseTrail().concat([mod(4, 3, '10.2', '10.4')])), []);
}));

test('LOG001 fires on an empty required cell and not on a login without a record', withWorkspace((w) => {
  assert.deepEqual(w.runRules([ev(1, 0, { user: '' })]), [['LOG001', 1]]);
  assert.deepEqual(w.rules(baseTrail().concat([mod(4, 3, '10.2', '')])), ['LOG001']);
  assert.deepEqual(w.rules([ev(1, 0, { action: 'login' })]), []);
}));

test('LOG001 fires on a seq that is not an integer', withWorkspace((w) => {
  assert.deepEqual(w.rules([ev('1a', 0)]), ['LOG001']);
}));

test('LOG002 fires on a timestamp without a UTC offset', withWorkspace((w) => {
  assert.deepEqual(w.rules([ev(1, 0, { ts: '2026-03-02T08:15:07' })]), ['LOG002']);
  assert.deepEqual(w.rules([ev(1, 0, { ts: '2026-03-02T13:15:07Z' })]), []);
}));

test('LOG003 fires on an unknown action', withWorkspace((w) => {
  assert.deepEqual(w.rules([ev(1, 0, { action: 'approve' })]), ['LOG003']);
}));

test('LOG010 names the missing range', withWorkspace((w) => {
  assert.deepEqual(w.runRules(baseTrail().concat([ev(7, 5, { rec: REC })])), [['LOG010', 4]]);
  assert.deepEqual(w.rules(baseTrail().concat([ev(4, 5, { rec: REC })])), []);
  const r = w.cli('check', '--audit', w.write('a.csv', Object.keys(ev(1, 0)), baseTrail().concat([ev(5, 5, { rec: REC })])));
  assert.match(r.out, /LOG010 ERROR seq gap: 4 missing/);
}));

test('LOG011 fires on a duplicate seq', withWorkspace((w) => {
  assert.deepEqual(w.runRules(baseTrail().concat([ev(3, 5, { rec: REC })])), [['LOG011', 4]]);
}));

test('LOG012 fires beyond the clock tolerance only', withWorkspace((w) => {
  assert.deepEqual(w.rules(baseTrail().concat([ev(4, 0, { rec: REC, ts: '2026-03-02T07:50:00-05:00' })])), ['LOG012']);
  assert.deepEqual(w.rules(baseTrail().concat([ev(4, 1, { rec: REC })])), []);
}));

test('LOG013 fires before create and on a second create', withWorkspace((w) => {
  const shifted = baseTrail().map((e) => ({ ...e, seq: e.seq + 1 }));
  assert.deepEqual(w.runRules([ev(1, 0, { rec: REC })].concat(shifted)), [['LOG013', 1]]);
  assert.deepEqual(w.rules(baseTrail().concat([ev(4, 3, { action: 'create', rec: REC })])), ['LOG013']);
}));

test('LOG014 fires on a change after delete, not on a view', withWorkspace((w) => {
  const del = ev(4, 3, { action: 'delete', rec: REC });
  assert.deepEqual(w.rules(baseTrail().concat([del, ev(5, 4, { action: 'sign', rec: REC })])), ['LOG014']);
  assert.deepEqual(w.rules(baseTrail().concat([del, ev(5, 4, { rec: REC })])), []);
}));

test('LOG020 fires when a modify does not change the value', withWorkspace((w) => {
  assert.deepEqual(w.rules(baseTrail().concat([mod(4, 3, '10.2', '10.2')])), ['LOG020']);
}));

test('LOG021 fires for modify and delete without a reason, not for a view', withWorkspace((w) => {
  assert.deepEqual(w.rules(baseTrail().concat([mod(4, 3, '10.2', '10.4', { reason: '' })])), ['LOG021']);
  assert.deepEqual(w.rules(baseTrail().concat([ev(4, 3, { action: 'delete', rec: REC, reason: '' })])), ['LOG021']);
  assert.deepEqual(w.rules(baseTrail().concat([ev(4, 3, { rec: REC, reason: '' })])), []);
}));

test('LOG022 fires when an entry is missing, per field', withWorkspace((w) => {
  assert.deepEqual(w.rules(baseTrail().concat([mod(4, 3, '10.3', '10.4')])), ['LOG022']);
  const other = ev(4, 3, { action: 'modify', rec: REC, field: 'lot_number', old: '', new: 'LOT-DEMO-1' });
  assert.deepEqual(w.rules(baseTrail().concat([other])), []);
}));

test('rows are sorted by seq, so file order does not matter', withWorkspace((w) => {
  assert.deepEqual(w.rules(baseTrail().reverse()), []);
}));
