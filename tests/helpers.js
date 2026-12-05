'use strict';
// Build small CSV inputs in a temp folder and run the checker on them.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { main } = require('../src/cli');
const { AUDIT_COLUMNS, SIG_COLUMNS, USER_COLUMNS, loadAudit, loadProfile, loadSignatures, loadUsers } = require('../src/inputs');
const { check } = require('../src/rules');

const T0 = (minute) => `2026-03-02T08:${String(minute).padStart(2, '0')}:00-05:00`;

function ev(seq, minute, o = {}) {
  const rec = o.rec || '';
  return {
    seq, timestamp: o.ts || T0(minute), user_id: o.user ?? 'u.demo01', workstation: o.ws || 'WS-DEMO-01',
    action: o.action || 'view', record_type: rec.startsWith('DEV') ? 'deviation' : (rec ? 'batch_record' : ''),
    record_id: rec, field: o.field || '', old_value: o.old || '', new_value: o.new || '', reason: o.reason ?? 'r',
  };
}

function sig(id, minute, o = {}) {
  const rec = o.rec || 'BR-DEMO-0001';
  return {
    sig_id: id, timestamp: o.ts || T0(minute), user_id: o.user || 'u.demo01', printed_name: o.name ?? 'Demo User One',
    meaning: o.meaning || 'review', record_type: rec.startsWith('DEV') ? 'deviation' : 'batch_record',
    record_id: rec, record_version: o.version ?? 1,
  };
}

const user = (id, o = {}) => ({
  user_id: id, display_name: o.name || 'Demo User', account_type: o.kind || 'named',
  active_from: o.start || '2025-01-01', active_to: o.end || '',
});

// A clean record: create, one change, sign event. Version 2 at the end.
const baseTrail = () => [
  ev(1, 0, { action: 'create', rec: 'BR-DEMO-0001' }),
  ev(2, 1, { action: 'modify', rec: 'BR-DEMO-0001', field: 'fill_weight', old: '', new: '10.2' }),
  ev(3, 2, { action: 'sign', rec: 'BR-DEMO-0001' }),
];

const csvCell = (v) => (/[",\n]/.test(String(v)) ? `"${String(v).replace(/"/g, '""')}"` : String(v));

class Workspace {
  constructor() {
    this.dir = fs.mkdtempSync(path.join(os.tmpdir(), 'p11-'));
  }

  cleanup() {
    fs.rmSync(this.dir, { recursive: true, force: true });
  }

  write(name, columns, rows, { bom = false } = {}) {
    const lines = [columns.join(',')].concat(rows.map((r) => columns.map((c) => csvCell(r[c] ?? '')).join(',')));
    const file = path.join(this.dir, name);
    fs.writeFileSync(file, (bom ? '﻿' : '') + lines.join('\n') + '\n', 'utf-8');
    return file;
  }

  writeText(name, text) {
    const file = path.join(this.dir, name);
    fs.writeFileSync(file, text, 'utf-8');
    return file;
  }

  // Return the findings as [rule, row] pairs, SKIP lines left out.
  runRules(audit, sigs, users, profile) {
    const a = loadAudit(this.write('audit.csv', AUDIT_COLUMNS, audit));
    const s = sigs ? loadSignatures(this.write('signatures.csv', SIG_COLUMNS, sigs)) : null;
    const u = users ? loadUsers(this.write('users.csv', USER_COLUMNS, users)) : null;
    return check(a, s, u, profile || loadProfile())
      .filter((f) => f.rule !== 'SKIP').map((f) => [f.rule, f.row]);
  }

  rules(...args) {
    return this.runRules(...args).map(([r]) => r);
  }

  cli(...argv) {
    let out = '';
    let err = '';
    const code = main(argv.map(String), { out: { write: (s) => { out += s; } }, err: { write: (s) => { err += s; } } });
    return { code, out, err };
  }

  cliJson(...argv) {
    const r = this.cli('--format', 'json', ...argv);
    return { code: r.code, doc: JSON.parse(r.out) };
  }
}

// Make a workspace for one test and remove it afterwards.
function withWorkspace(fn) {
  return async () => {
    const w = new Workspace();
    try {
      await fn(w);
    } finally {
      w.cleanup();
    }
  };
}

module.exports = { ev, sig, user, baseTrail, withWorkspace, AUDIT_COLUMNS, SIG_COLUMNS, USER_COLUMNS };
