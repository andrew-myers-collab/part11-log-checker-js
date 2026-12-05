'use strict';
// Read the CSV exports and the JSON profile. Inputs are files only; nothing is written back.
const fs = require('node:fs');
const path = require('node:path');
const { parseCsv } = require('./csv');

const AUDIT_COLUMNS = ['seq', 'timestamp', 'user_id', 'workstation', 'action', 'record_type',
  'record_id', 'field', 'old_value', 'new_value', 'reason'];
const SIG_COLUMNS = ['sig_id', 'timestamp', 'user_id', 'printed_name', 'meaning', 'record_type',
  'record_id', 'record_version'];
const USER_COLUMNS = ['user_id', 'display_name', 'account_type', 'active_from', 'active_to'];
const ACTIONS = ['create', 'modify', 'delete', 'sign', 'login', 'logout', 'failed_login', 'view'];

const DEFAULT_PROFILE = {
  reason_required: ['modify', 'delete'],
  meanings: ['authorship', 'review', 'approval', 'responsibility'],
  required_signatures: {
    batch_record: { before: { field: 'status', new_value: 'released' }, meanings: ['review', 'approval'] },
  },
  segregate_meanings: [['authorship', 'approval']],
  generic_patterns: ['^admin', '^test', '^user\\d*$', '^shared', '^qa$'],
  clock_tolerance_s: 120,
  sign_match_s: 60,
  failed_login_burst: [5, 10],
  session_overlap_min: 5,
};

// Bad command line, file, column, or profile. The CLI exits with code 2.
class UsageError extends Error {}

// Return {ms, wall, date} for ISO 8601 text with a UTC offset, or null.
// ms is the instant in epoch milliseconds. wall and date use the offset of the text.
const TS_PATTERN = new RegExp(
  '^(\\d{4})(?:-(\\d{2})-(\\d{2})|(\\d{2})(\\d{2}))[Tt ]' +
  '(\\d{2})(?::?(\\d{2})(?::?(\\d{2})(?:[.,](\\d+))?)?)?' +
  '(Z|[+-]\\d{2}(?::?\\d{2}(?::?\\d{2}(?:\\.\\d+)?)?)?)$');

function parseTimestamp(text) {
  const m = TS_PATTERN.exec(text);
  if (!m) return null;
  // Groups: 1 year, 2-3 or 4-5 month and day, 6 hour, 7 minute, 8 second, 9 fraction, 10 offset.
  const [year, month, day] = [m[1], m[2] || m[4], m[3] || m[5]].map(Number);
  const [hour, minute, second] = [m[6], m[7] || '0', m[8] || '0'].map(Number);
  if (month < 1 || month > 12 || hour > 24 || minute > 59 || second > 59 || year < 1) return null;
  if (hour === 24 && (minute || second || (m[9] && Number(m[9])))) return null;
  const base = new Date(0);
  base.setUTCFullYear(year, month - 1, day);
  if (base.getUTCMonth() !== month - 1 || base.getUTCDate() !== day) return null;
  base.setUTCHours(hour, minute, second, 0);
  let offsetMs = 0;
  if (m[10] !== 'Z') {
    const digits = m[10].slice(1).replace(/:/g, '');
    const [oh, om] = [Number(digits.slice(0, 2)), Number(digits.slice(2, 4) || '0')];
    const os = Number(digits.slice(4, 6) || '0');
    if (oh > 23 || om > 59 || os > 59) return null;
    offsetMs = (m[10][0] === '-' ? -1 : 1) * ((oh * 60 + om) * 60 + os) * 1000;
  }
  const fraction = m[9] ? Number('0.' + m[9].slice(0, 6)) * 1000 : 0;
  const local = base.toISOString(); // wall clock of the text; hour 24 has rolled to the next day
  return { ms: base.getTime() + fraction - offsetMs, wall: local.slice(0, 16), date: local.slice(0, 10) };
}

// Return an integer, or null.
function parseInteger(text) {
  return /^[+-]?\d+(?:_\d+)*$/.test(text) ? Number(text.replace(/_/g, '')) : null;
}

// Return {name, rows}. Each row has the columns and a 1-based `row` number.
function readTable(file, columns) {
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(fs.readFileSync(file));
  } catch (e) {
    throw new UsageError(`${file}: cannot read: ${e.message}`);
  }
  const table = parseCsv(text);
  const header = (table[0] || []).map((h) => h.trim());
  const missing = columns.filter((c) => !header.includes(c));
  if (missing.length) throw new UsageError(`${file}: missing column(s): ${missing.join(', ')}`);
  const rows = table.slice(1).map((cells, i) => {
    const byName = {};
    header.forEach((h, k) => { byName[h] = cells[k] === undefined ? '' : cells[k]; });
    const row = { row: i + 1 };
    for (const c of columns) row[c] = byName[c].trim();
    return row;
  });
  return { name: path.basename(file), rows };
}

function loadAudit(file) {
  const { name, rows } = readTable(file, AUDIT_COLUMNS);
  for (const e of rows) {
    e.n = parseInteger(e.seq);
    e.ts = e.timestamp ? parseTimestamp(e.timestamp) : null;
    e.version = 0;
  }
  return { name, rows };
}

function loadSignatures(file) {
  const { name, rows } = readTable(file, SIG_COLUMNS);
  for (const s of rows) {
    s.ts = s.timestamp ? parseTimestamp(s.timestamp) : null;
    s.version = parseInteger(s.record_version);
  }
  return { name, rows };
}

function parseDate(text, where) {
  if (!text) return null;
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(text);
  const d = m && new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3])));
  if (!m || d.getUTCFullYear() !== Number(m[1]) || d.getUTCMonth() !== Number(m[2]) - 1
      || d.getUTCDate() !== Number(m[3]) || Number(m[1]) < 1) {
    throw new UsageError(`${where}: '${text}' is not a date (YYYY-MM-DD)`);
  }
  return text; // ISO dates compare as text
}

// Return {name, users}. users is a Map of user_id to user (a later row replaces an earlier one).
function loadUsers(file) {
  const { name, rows } = readTable(file, USER_COLUMNS);
  const users = new Map();
  for (const u of rows) {
    u.start = parseDate(u.active_from, `${name}:${u.row}`);
    u.end = parseDate(u.active_to, `${name}:${u.row}`);
    users.set(u.user_id, u);
  }
  return { name, users };
}

function kindOf(v) {
  if (Array.isArray(v)) return 'list';
  if (v === null) return 'null';
  if (typeof v === 'number') return Number.isInteger(v) ? 'int' : 'float';
  return typeof v === 'object' ? 'dict' : typeof v;
}

// Return the default profile with the keys from `file` on top. Bad keys or values raise UsageError.
function loadProfile(file) {
  const profile = JSON.parse(JSON.stringify(DEFAULT_PROFILE));
  if (file) {
    let data;
    try {
      data = JSON.parse(fs.readFileSync(file, 'utf-8').replace(/^﻿/, ''));
    } catch (e) {
      throw new UsageError(`${file}: cannot read profile: ${e.message}`);
    }
    if (kindOf(data) !== 'dict') throw new UsageError(`${file}: profile must be a JSON object`);
    const unknown = Object.keys(data).filter((k) => !Object.hasOwn(DEFAULT_PROFILE, k)).sort();
    if (unknown.length) throw new UsageError(`${file}: unknown profile key(s): ${unknown.join(', ')}`);
    for (const [key, value] of Object.entries(data)) {
      if (kindOf(value) !== kindOf(DEFAULT_PROFILE[key])) {
        throw new UsageError(`${file}: profile key '${key}' has the wrong type`);
      }
    }
    Object.assign(profile, data);
  }
  const burst = profile.failed_login_burst;
  if (burst.length !== 2 || !burst.every((x) => Number.isInteger(x) && x > 0)) {
    throw new UsageError('profile: failed_login_burst must be two positive integers [n, minutes]');
  }
  for (const rule of Object.values(profile.required_signatures)) {
    const before = rule && kindOf(rule) === 'dict' ? rule.before : null;
    if (kindOf(before) !== 'dict' || !Object.hasOwn(before, 'field') || !Object.hasOwn(before, 'new_value')
        || !Array.isArray(rule.meanings)) {
      throw new UsageError('profile: each required_signatures entry needs before.field, '
        + 'before.new_value, and meanings');
    }
  }
  try {
    profile._generic_re = profile.generic_patterns.map((p) => {
      if (typeof p !== 'string') throw new TypeError('pattern must be a string');
      return new RegExp(p);
    });
  } catch (e) {
    throw new UsageError(`profile: bad generic_patterns regex: ${e.message}`);
  }
  return profile;
}

module.exports = {
  AUDIT_COLUMNS, SIG_COLUMNS, USER_COLUMNS, ACTIONS, DEFAULT_PROFILE, UsageError,
  parseTimestamp, parseInteger, loadAudit, loadSignatures, loadUsers, loadProfile,
};
