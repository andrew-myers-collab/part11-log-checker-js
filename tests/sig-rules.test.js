'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { ev, sig, baseTrail, withWorkspace } = require('./helpers');

const REC = 'BR-DEMO-0001';
const mod = (seq, minute, old, nw, o = {}) => ev(seq, minute, { action: 'modify', rec: REC, field: 'fill_weight', old, new: nw, ...o });

// Clean data, a sign event for each meaning, then status -> released.
function releaseTrail(meanings) {
  const trail = baseTrail().slice(0, 2).concat([mod(3, 2, '', 'in_review', { field: 'status' })]);
  const sigs = [];
  meanings.forEach((m, n) => {
    trail.push(ev(4 + n, 3 + n, { user: `u.demo0${n + 2}`, action: 'sign', rec: REC }));
    sigs.push(sig(`S${n}`, 3 + n, { user: `u.demo0${n + 2}`, name: `Demo User ${n + 2}`, meaning: m, version: 3 }));
  });
  trail.push(mod(4 + meanings.length, 9, 'in_review', 'released', { field: 'status', user: 'u.demo02' }));
  return { trail, sigs };
}

test('signature rules are silent on clean data', withWorkspace((w) => {
  assert.deepEqual(w.rules(baseTrail(), [sig('S1', 2, { version: 2 })]), []);
}));

test('SIG001 fires on an empty printed name', withWorkspace((w) => {
  assert.deepEqual(w.runRules(baseTrail(), [sig('S1', 2, { name: '', version: 2 })]), [['SIG001', 1]]);
}));

test('SIG002 fires on a meaning outside the profile', withWorkspace((w) => {
  assert.deepEqual(w.rules(baseTrail(), [sig('S1', 2, { meaning: 'witness', version: 2 })]), ['SIG002']);
}));

test('SIG003 fires when the record changes after the signature', withWorkspace((w) => {
  assert.deepEqual(w.rules(baseTrail().concat([mod(4, 5, '10.2', '10.4')]), [sig('S1', 2, { version: 2 })]), ['SIG003']);
}));

test('SIG003 does not count the guarded release change', withWorkspace((w) => {
  const { trail, sigs } = releaseTrail(['review', 'approval']);
  assert.deepEqual(w.rules(trail, sigs), []);
}));

test('SIG004 fires when a required meaning is not signed before release', withWorkspace((w) => {
  const { trail, sigs } = releaseTrail(['approval']);
  assert.deepEqual(w.runRules(trail, sigs), [['SIG004', trail.length]]);
}));

test('SIG005 fires without a matching sign event, and outside the window', withWorkspace((w) => {
  assert.deepEqual(w.rules(baseTrail().slice(0, 2), [sig('S1', 2, { version: 2 })]), ['SIG005']);
  assert.deepEqual(w.rules(baseTrail(), [sig('S1', 2, { version: 2, ts: '2026-03-02T07:59:00-05:00' })]), ['SIG005']);
}));

test('SIG006 fires for segregated meanings by one user', withWorkspace((w) => {
  const trail = baseTrail().concat([ev(4, 3, { action: 'sign', rec: REC })]);
  const sigs = [sig('S1', 2, { meaning: 'authorship', version: 2 }), sig('S2', 3, { meaning: 'approval', version: 2 })];
  assert.deepEqual(w.runRules(trail, sigs), [['SIG006', 2]]);
  sigs[1].meaning = 'review';
  assert.deepEqual(w.rules(trail, sigs), []);
}));

test('SIG007 fires for one user with two names and for one name with two users', withWorkspace((w) => {
  const trail = baseTrail().concat([ev(4, 3, { action: 'sign', rec: REC }), ev(5, 3, { user: 'u.demo02', action: 'sign', rec: REC })]);
  const twoNames = [sig('S1', 2, { version: 2 }), sig('S2', 3, { name: 'D. User One', meaning: 'approval', version: 2 })];
  assert.deepEqual(w.runRules(trail, twoNames), [['SIG007', 2]]);
  const twoUsers = [sig('S1', 2, { version: 2 }), sig('S2', 3, { user: 'u.demo02', meaning: 'approval', version: 2 })];
  assert.deepEqual(w.runRules(trail, twoUsers), [['SIG007', 2]]);
}));

test('SIG008 fires when the signed version is above the trail', withWorkspace((w) => {
  assert.deepEqual(w.rules(baseTrail(), [sig('S1', 2, { version: 3 })]), ['SIG008']);
}));
