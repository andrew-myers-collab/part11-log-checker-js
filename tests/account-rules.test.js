'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { ev, baseTrail, user, withWorkspace } = require('./helpers');

const REC = 'BR-DEMO-0001';
const USERS = [user('u.demo01'), user('admin01', { kind: 'generic' }), user('svc-demo', { kind: 'service' })];

test('account rules are silent on clean data', withWorkspace((w) => {
  const trail = [ev(1, 0, { action: 'login' })].concat(baseTrail().map((e) => ({ ...e, seq: e.seq + 1 })),
    [ev(5, 4, { action: 'logout' })]);
  assert.deepEqual(w.rules(trail, null, USERS), []);
}));

test('ACC001 fires for a user that is not listed', withWorkspace((w) => {
  assert.deepEqual(w.runRules(baseTrail().concat([ev(4, 3, { user: 'u.demo99', rec: REC })]), null, USERS), [['ACC001', 4]]);
}));

test('ACC002 fires for generic accounts, by type or by pattern, not for a view', withWorkspace((w) => {
  const change = ev(4, 3, { user: 'admin01', action: 'modify', rec: REC, field: 'fill_weight', old: '10.2', new: '10.4' });
  assert.deepEqual(w.rules(baseTrail().concat([change]), null, USERS), ['ACC002']);
  const qa = baseTrail().concat([ev(4, 3, { user: 'qa', action: 'sign', rec: REC }), ev(5, 4, { user: 'admin01', rec: REC })]);
  assert.deepEqual(w.rules(qa, null, USERS.concat([user('qa')])), ['ACC002']);
}));

test('ACC003 fires on overlapping sessions on two workstations', withWorkspace((w) => {
  assert.deepEqual(w.rules(baseTrail().concat([ev(4, 10, { rec: REC, ws: 'WS-DEMO-02' })]), null, USERS), ['ACC003']);
  const short = [ev(1, 0, { action: 'create', rec: REC }), ev(2, 1, { action: 'logout' }), ev(3, 2, { rec: REC, ws: 'WS-DEMO-02' })];
  assert.deepEqual(w.rules(short, null, USERS), []);
}));

test('ACC003 message rounds a half minute to the even number', withWorkspace((w) => {
  const trail = [ev(1, 0, { action: 'login', ws: 'WS-A', ts: '2026-03-02T10:00:00Z' }),
    ev(2, 0, { rec: '', ws: 'WS-B', ts: '2026-03-02T10:23:30Z' })];
  const r = w.cli('check', '--audit', w.write('a.csv', Object.keys(trail[0]), trail), '--users', w.write('u.csv', Object.keys(user('x')), USERS));
  assert.match(r.out, /at the same time for 6 min from 2026-03-02T10:23/);
}));

test('ACC004 fires before active_from and after active_to', withWorkspace((w) => {
  assert.deepEqual(w.rules(baseTrail().slice(0, 1), null, [user('u.demo01', { end: '2026-02-15' })]), ['ACC004']);
  assert.deepEqual(w.rules(baseTrail().slice(0, 1), null, [user('u.demo01', { start: '2026-03-03' })]), ['ACC004']);
  assert.deepEqual(w.rules(baseTrail().slice(0, 1), null, [user('u.demo01', { end: '2026-03-02' })]), []);
}));

test('ACC005 fires at n failed logins within m minutes', withWorkspace((w) => {
  const fails = (step) => [1, 2, 3, 4, 5].map((i) => ev(i, i * step, { action: 'failed_login' }));
  assert.deepEqual(w.runRules(fails(2), null, USERS), [['ACC005', 5]]);
  assert.deepEqual(w.rules(fails(2).slice(0, 4), null, USERS), []);
  assert.deepEqual(w.rules(fails(3), null, USERS), []);
}));
