'use strict';
// Field, order, change, account, and signature rules. The rules read data and return findings only.
const { ACTIONS } = require('./inputs');

const RECORD_ACTIONS = new Set(['create', 'modify', 'delete', 'sign']);
const SESSION_TAIL_MS = 30 * 60 * 1000;
const ACCOUNT_RULES = 'ACC001-ACC005';
const SIGNATURE_RULES = 'SIG001-SIG008';

const finding = (file, row, rule, severity, message) => ({ file, row, rule, severity, message });
const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

// Sort order of findings: file, row, rule, severity, message.
function compareFindings(a, b) {
  return cmp(a.file, b.file) || cmp(a.row, b.row) || cmp(a.rule, b.rule)
    || cmp(a.severity, b.severity) || cmp(a.message, b.message);
}

const key = (item) => `${item.record_type}\u0000${item.record_id}`;
const label = (e) => (e.field ? `${e.record_id}.${e.field}` : e.record_id);

// Format a number with no decimals. Ties go to the even number, as in Python.
function round0(x) {
  const r = Math.round(x);
  return String(Math.abs(x % 1) === 0.5 && r % 2 !== 0 ? r - 1 : r);
}

// Return the events with a valid seq, sorted by seq (file order breaks ties).
function order(events) {
  return events.filter((e) => e.n !== null).sort((a, b) => a.n - b.n || a.row - b.row);
}

// Set e.version (record version after the event). Return a Map of record key to events in seq order.
function applyVersions(ordered) {
  const current = new Map();
  const byRecord = new Map();
  for (const e of ordered) {
    if (!e.record_id) continue;
    const k = key(e);
    if (e.action === 'create') {
      if (!current.has(k)) current.set(k, 1);
    } else if (e.action === 'modify') {
      current.set(k, (current.get(k) || 0) + 1);
    }
    e.version = current.get(k) || 0;
    if (!byRecord.has(k)) byRecord.set(k, []);
    byRecord.get(k).push(e);
  }
  return byRecord;
}

// True if the event is the change that a required_signatures rule guards (for example status -> released).
function isTrigger(e, profile) {
  if (!Object.hasOwn(profile.required_signatures, e.record_type)) return false;
  const rule = profile.required_signatures[e.record_type];
  return e.action === 'modify' && e.field === rule.before.field && e.new_value === rule.before.new_value;
}

function logRules(fname, events, ordered, profile) {
  const out = [];
  const add = (e, rule, sev, msg) => out.push(finding(fname, e.row, rule, sev, msg));

  // Per-row rules: LOG001-LOG003, LOG020, LOG021.
  for (const e of events) {
    let need = ['seq', 'timestamp', 'user_id', 'action'];
    if (RECORD_ACTIONS.has(e.action)) need = need.concat(['record_type', 'record_id']);
    if (e.action === 'modify') need = need.concat(['field', 'new_value']);
    const empty = need.filter((c) => !e[c]);
    if (empty.length) add(e, 'LOG001', 'ERROR', `empty required cell(s): ${empty.join(', ')}`);
    if (e.seq && e.n === null) add(e, 'LOG001', 'ERROR', `seq '${e.seq}' is not an integer`);
    if (e.timestamp && e.ts === null) {
      add(e, 'LOG002', 'ERROR', `timestamp '${e.timestamp}' is not ISO 8601 with a UTC offset`);
    }
    if (e.action && !ACTIONS.includes(e.action)) add(e, 'LOG003', 'ERROR', `unknown action '${e.action}'`);
    if (e.action === 'modify' && e.old_value === e.new_value) {
      add(e, 'LOG020', 'WARN', `modify of ${label(e)} does not change the value ('${e.old_value}')`);
    }
    if (profile.reason_required.includes(e.action) && !e.reason) {
      add(e, 'LOG021', 'ERROR', `${e.action} of ${label(e)} has no reason`);
    }
  }

  // Order rules: LOG010-LOG012.
  const tolerance = profile.clock_tolerance_s;
  const firstRow = new Map();
  let prev = null;
  let lastTimed = null;
  for (const e of ordered) {
    if (prev !== null) {
      if (e.n === prev.n) {
        add(e, 'LOG011', 'ERROR', `duplicate seq ${e.n} (first at row ${firstRow.get(e.n)})`);
      } else if (e.n > prev.n + 1) {
        const gap = e.n === prev.n + 2 ? String(prev.n + 1) : `${prev.n + 1}-${e.n - 1}`;
        add(e, 'LOG010', 'ERROR', `seq gap: ${gap} missing`);
      }
    }
    if (!firstRow.has(e.n)) firstRow.set(e.n, e.row);
    prev = e;
    if (e.ts === null) continue;
    if (lastTimed !== null) {
      const back = (lastTimed.ts.ms - e.ts.ms) / 1000;
      if (back > tolerance) {
        add(e, 'LOG012', 'WARN',
          `timestamp is ${round0(back / 60)} min earlier than seq ${lastTimed.n} (clock went back)`);
      }
    }
    lastTimed = e;
  }

  // Record rules: LOG013, LOG014, LOG022.
  const state = new Map();
  const createdAt = new Map();
  const deletedAt = new Map();
  const lastValue = new Map();
  for (const e of ordered) {
    if (!e.record_id) continue;
    const k = key(e);
    const st = state.get(k);
    if (e.action === 'create') {
      if (st !== undefined) {
        add(e, 'LOG013', 'ERROR', `second create of ${e.record_id} (first at seq ${createdAt.get(k)})`);
      } else {
        state.set(k, 'created');
        createdAt.set(k, e.n);
      }
    } else if (st === undefined) {
      add(e, 'LOG013', 'ERROR', `${e.action} of ${e.record_id} before its create`);
    } else if (st === 'deleted' && e.action !== 'view') {
      add(e, 'LOG014', 'ERROR', `${e.action} of ${e.record_id} after its delete at seq ${deletedAt.get(k)}`);
    }
    if (e.action === 'delete' && st === 'created') {
      state.set(k, 'deleted');
      deletedAt.set(k, e.n);
    }
    if (e.action === 'modify' && e.field) {
      const fk = `${k}\u0000${e.field}`;
      const last = lastValue.get(fk);
      if (last && last.value !== e.old_value) {
        add(e, 'LOG022', 'WARN', `${label(e)} old value '${e.old_value}' does not match the last new `
          + `value '${last.value}' at seq ${last.n}; an entry may be missing`);
      }
      lastValue.set(fk, { value: e.new_value, n: e.n });
    }
  }
  return out;
}

// Return a Map of user to sessions [{start, end, ws, row}]. A session runs from login to logout,
// or from any event to 30 min after the last event.
function sessions(events) {
  const perStation = new Map();
  const timed = events.filter((e) => e.ts && e.user_id && e.workstation && e.action !== 'failed_login');
  for (const e of timed.sort((a, b) => a.ts.ms - b.ts.ms)) {
    const k = `${e.user_id}\u0000${e.workstation}`;
    if (!perStation.has(k)) perStation.set(k, []);
    perStation.get(k).push(e);
  }
  const out = new Map();
  for (const evs of perStation.values()) {
    const user = evs[0].user_id;
    const ws = evs[0].workstation;
    if (!out.has(user)) out.set(user, []);
    const done = out.get(user);
    let cur = null;
    const close = () => done.push({ start: cur.start, end: cur.end, ws, row: cur.row });
    for (const e of evs) {
      if (e.action === 'login' || cur === null || (!cur.explicit && e.ts.ms > cur.end.ms)) {
        if (e.action === 'logout') continue;
        if (cur) close();
        cur = { start: e.ts, end: { ms: e.ts.ms + SESSION_TAIL_MS }, row: e.row, explicit: e.action === 'login' };
      } else if (e.action === 'logout') {
        cur.end = e.ts;
        close();
        cur = null;
      } else if (e.ts.ms + SESSION_TAIL_MS > cur.end.ms) {
        cur.end = { ms: e.ts.ms + SESSION_TAIL_MS };
      }
    }
    if (cur) close();
  }
  return out;
}

const compareSessions = (a, b) => a.start.ms - b.start.ms || a.end.ms - b.end.ms
  || cmp(a.ws, b.ws) || a.row - b.row;

function accountRules(fname, events, users, profile) {
  const out = [];
  const add = (e, rule, sev, msg) => out.push(finding(fname, e.row, rule, sev, msg));

  for (const e of events) {
    if (!e.user_id) continue;
    const u = users.get(e.user_id);
    if (u === undefined) add(e, 'ACC001', 'ERROR', `user ${e.user_id} is not in the user list`);
    const generic = (u !== undefined && u.account_type === 'generic')
      || profile._generic_re.some((p) => p.test(e.user_id));
    if (generic && RECORD_ACTIONS.has(e.action)) {
      add(e, 'ACC002', 'ERROR', `generic account ${e.user_id} does ${e.action} on ${e.record_id}`);
    }
    if (u !== undefined && e.ts !== null) {
      const d = e.ts.date;
      if (u.start && d < u.start) {
        add(e, 'ACC004', 'ERROR', `${e.user_id} acts on ${d}, before active_from ${u.start}`);
      } else if (u.end && d > u.end) {
        add(e, 'ACC004', 'ERROR', `${e.user_id} acts on ${d}, after active_to ${u.end}`);
      }
    }
  }

  const limitMs = profile.session_overlap_min * 60 * 1000;
  for (const [user, list] of sessions(events)) {
    list.sort(compareSessions);
    list.forEach((a, i) => {
      for (const b of list.slice(i + 1)) {
        const overlap = Math.min(a.end.ms, b.end.ms) - b.start.ms;
        if (a.ws !== b.ws && overlap > limitMs) {
          out.push(finding(fname, b.row, 'ACC003', 'WARN',
            `${user} is on ${a.ws} and ${b.ws} at the same time for ${round0(overlap / 60000)} min `
            + `from ${b.start.wall}`));
        }
      }
    });
  }

  const [n, minutes] = profile.failed_login_burst;
  const fails = new Map();
  for (const e of events.filter((x) => x.action === 'failed_login' && x.ts).sort((a, b) => a.ts.ms - b.ts.ms)) {
    if (!fails.has(e.user_id)) fails.set(e.user_id, []);
    fails.get(e.user_id).push(e);
  }
  for (const [user, evs] of fails) {
    let i = 0;
    evs.forEach((e, j) => {
      while (e.ts.ms - evs[i].ts.ms > minutes * 60000) i++;
      if (j - i + 1 >= n) {
        add(e, 'ACC005', 'WARN', `${j - i + 1} failed logins for ${user} within ${minutes} min`);
        i = j + 1;
      }
    });
  }
  return out;
}

function signatureRules(sname, aname, sigs, byRecord, profile) {
  const out = [];
  const add = (s, rule, sev, msg, fname = sname) => out.push(finding(fname, s.row, rule, sev, msg));

  const nameOf = new Map();
  const userOf = new Map();
  const meaningsOf = new Map();
  for (const s of sigs) {
    const empty = ['printed_name', 'timestamp', 'meaning', 'record_version'].filter((c) => !s[c]);
    if (empty.length) add(s, 'SIG001', 'ERROR', `signature ${s.sig_id} has empty ${empty.join(', ')}`);
    if (s.timestamp && s.ts === null) {
      add(s, 'SIG001', 'ERROR', `signature ${s.sig_id} timestamp '${s.timestamp}' is not ISO 8601 with a UTC offset`);
    }
    if (s.record_version && s.version === null) {
      add(s, 'SIG001', 'ERROR', `signature ${s.sig_id} record_version '${s.record_version}' is not an integer`);
    }
    if (s.meaning && !profile.meanings.includes(s.meaning)) {
      add(s, 'SIG002', 'ERROR', `meaning '${s.meaning}' is not in the profile meanings`);
    }

    const name = s.printed_name.split(/\s+/).filter(Boolean).join(' ');
    if (s.user_id && name) {
      if (nameOf.has(s.user_id) && nameOf.get(s.user_id) !== name) {
        add(s, 'SIG007', 'ERROR', `${s.user_id} signs as '${name}' and as '${nameOf.get(s.user_id)}'`);
      } else if (userOf.has(name) && userOf.get(name) !== s.user_id) {
        add(s, 'SIG007', 'ERROR', `printed name '${name}' is used by ${userOf.get(name)} and ${s.user_id}`);
      }
      if (!nameOf.has(s.user_id)) nameOf.set(s.user_id, name);
      if (!userOf.has(name)) userOf.set(name, s.user_id);
    }

    const seenKey = `${key(s)}\u0000${s.user_id}`;
    if (!meaningsOf.has(seenKey)) meaningsOf.set(seenKey, new Set());
    const seen = meaningsOf.get(seenKey);
    for (const pair of profile.segregate_meanings) {
      if (pair.includes(s.meaning) && !seen.has(s.meaning)
          && pair.some((m) => m !== s.meaning && seen.has(m))) {
        add(s, 'SIG006', 'WARN', `${s.user_id} signs both ${pair.join(' and ')} on ${s.record_id}`);
      }
    }
    seen.add(s.meaning);

    const events = byRecord.get(key(s)) || [];
    if (s.version !== null) {
      const top = Math.max(0, ...events.map((e) => e.version));
      if (s.version > top) {
        add(s, 'SIG008', 'ERROR', `${s.record_id} signed at v${s.version}, but the audit trail shows only up to v${top}`);
      }
    }
    if (s.ts === null) continue;
    const window = profile.sign_match_s;
    if (!events.some((e) => e.action === 'sign' && e.user_id === s.user_id && e.ts
        && Math.abs(e.ts.ms - s.ts.ms) / 1000 <= window)) {
      add(s, 'SIG005', 'WARN',
        `no sign event by ${s.user_id} on ${s.record_id} within ${window} s of signature ${s.sig_id}`);
    }
    if (s.version !== null) {
      const late = events.find((e) => e.action === 'modify' && e.ts && e.ts.ms > s.ts.ms
        && e.version > s.version && !isTrigger(e, profile));
      if (late) {
        add(s, 'SIG003', 'ERROR',
          `${s.record_id} signed at v${s.version} (${s.meaning}), modified to v${late.version} at seq ${late.n}`);
      }
    }
  }

  // SIG004: the guarded change needs each required meaning signed on the version before it.
  for (const [k, events] of byRecord) {
    for (const e of events.filter((x) => isTrigger(x, profile))) {
      const signed = new Set(sigs.filter((s) => key(s) === k && s.version === e.version - 1
        && (s.ts === null || e.ts === null || s.ts.ms <= e.ts.ms)).map((s) => s.meaning));
      for (const m of profile.required_signatures[e.record_type].meanings) {
        if (!signed.has(m)) {
          add(e, 'SIG004', 'ERROR', `${e.record_id} ${e.field} -> ${e.new_value} at seq ${e.n} `
            + `without a ${m} signature on v${e.version - 1}`, aname);
        }
      }
    }
  }
  return out;
}

// Run every rule whose inputs are present. Return sorted findings.
// audit is {name, rows}; sigs is {name, rows} or null; users is {name, users} or null.
function check(audit, sigs, users, profile) {
  const ordered = order(audit.rows);
  const byRecord = applyVersions(ordered);
  const findings = logRules(audit.name, audit.rows, ordered, profile);
  if (users === null) findings.push(finding('-', 0, 'SKIP', 'INFO', `${ACCOUNT_RULES} skipped: no --users file`));
  else findings.push(...accountRules(audit.name, audit.rows, users.users, profile));
  if (sigs === null) findings.push(finding('-', 0, 'SKIP', 'INFO', `${SIGNATURE_RULES} skipped: no --signatures file`));
  else findings.push(...signatureRules(sigs.name, audit.name, sigs.rows, byRecord, profile));
  return findings.sort(compareFindings);
}

module.exports = {
  ACCOUNT_RULES, SIGNATURE_RULES, compareFindings, round0, order, applyVersions, accountRules, check,
};
