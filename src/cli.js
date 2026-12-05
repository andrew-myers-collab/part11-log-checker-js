'use strict';
// Command line: check, history, accounts, sample-data, demo.
const fs = require('node:fs');
const path = require('node:path');
const { formatCsv } = require('./csv');
const {
  ACTIONS, UsageError, loadAudit, loadProfile, loadSignatures, loadUsers,
} = require('./inputs');
const {
  ACCOUNT_RULES, accountRules, applyVersions, check, compareFindings, order,
} = require('./rules');

const SAMPLES_DIR = path.join(__dirname, '..', 'samples');
const SAMPLE_FILES = ['audit.csv', 'signatures.csv', 'users.csv'];

// Options per command. Both --format and --profile are valid anywhere.
const COMMANDS = {
  check: { required: ['audit'], optional: ['signatures', 'users'] },
  history: { required: ['audit', 'record'], optional: ['signatures'] },
  accounts: { required: ['audit', 'users'], optional: [] },
  'sample-data': { required: ['out'], optional: [] },
  demo: { required: [], optional: [] },
};
const USAGE = `usage: p11lint [--format text|json|csv] [--profile FILE] <command> [options]
commands:
  check --audit A.csv [--signatures S.csv] [--users U.csv]
  history --audit A.csv [--signatures S.csv] --record ID
  accounts --audit A.csv --users U.csv
  sample-data --out DIR
  demo
`;

class HelpRequested extends Error {}

// Parse the arguments. The global options can go before or after the command.
function parseArgs(argv) {
  const args = { command: null, format: 'text', profile: null };
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === '-h' || token === '--help') throw new HelpRequested();
    if (token.startsWith('--') && token.length > 2) {
      const eq = token.indexOf('=');
      const name = (eq < 0 ? token : token.slice(0, eq)).slice(2);
      const allowed = ['format', 'profile'].concat(args.command ? COMMANDS[args.command].required
        .concat(COMMANDS[args.command].optional) : []);
      if (!allowed.includes(name)) throw new UsageError(`unrecognized arguments: ${token}`);
      let value;
      if (eq >= 0) {
        value = token.slice(eq + 1);
      } else {
        value = argv[++i];
        if (value === undefined || (/^-./.test(value) && !/^-\d+(\.\d+)?$/.test(value))) {
          throw new UsageError(`argument --${name}: expected one argument`);
        }
      }
      args[name] = value;
    } else if (token.startsWith('-') && token.length > 1 && !/^-\d/.test(token)) {
      throw new UsageError(`unrecognized arguments: ${token}`);
    } else if (args.command === null) {
      if (!Object.hasOwn(COMMANDS, token)) {
        throw new UsageError(`argument command: invalid choice: '${token}' (choose from ${Object.keys(COMMANDS).join(', ')})`);
      }
      args.command = token;
    } else {
      throw new UsageError(`unrecognized arguments: ${token}`);
    }
  }
  if (args.command === null) throw new UsageError('the following arguments are required: command');
  const missing = COMMANDS[args.command].required.filter((n) => args[n] === undefined).map((n) => `--${n}`);
  if (missing.length) throw new UsageError(`the following arguments are required: ${missing.join(', ')}`);
  if (!['text', 'json', 'csv'].includes(args.format)) {
    throw new UsageError(`argument --format: invalid choice: '${args.format}' (choose from text, json, csv)`);
  }
  return args;
}

// Python json.dump(indent=2) with ensure_ascii: escape every character above 0x7e.
function toJson(doc) {
  return JSON.stringify(doc, null, 2).replace(/[\u007f-￿]/g, (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0')) + '\n';
}

function summary(findings) {
  const count = (sev) => findings.filter((f) => f.severity === sev).length;
  return {
    errors: count('ERROR'),
    warnings: count('WARN'),
    skipped: findings.filter((f) => f.rule === 'SKIP').map((f) => f.message),
  };
}

const textLine = (f) => `${f.file}:${f.row}: ${f.rule} ${f.severity} ${f.message}`;
const hasError = (findings) => findings.some((f) => f.severity === 'ERROR');

function printFindings(findings, format, out, header, extra) {
  if (format === 'json') {
    out.write(toJson({ findings, summary: { ...extra, ...summary(findings) } }));
  } else if (format === 'csv') {
    out.write(formatCsv([['file', 'row', 'rule', 'severity', 'message']]
      .concat(findings.map((f) => [f.file, f.row, f.rule, f.severity, f.message]))));
  } else {
    if (header) out.write(`${header}\n`);
    for (const f of findings) out.write(`${textLine(f)}\n`);
    const s = summary(findings);
    out.write(`${s.errors} errors, ${s.warnings} warnings\n`);
  }
}

function cmdCheck(args, profile, out) {
  const audit = loadAudit(args.audit);
  const sigs = args.signatures ? loadSignatures(args.signatures) : null;
  const users = args.users ? loadUsers(args.users) : null;
  const findings = check(audit, sigs, users, profile);
  const counts = {
    events: audit.rows.length,
    signatures: sigs ? sigs.rows.length : null,
    accounts: users ? users.users.size : null,
  };
  const header = `Audit trail: ${counts.events} events`
    + ['signatures', 'accounts'].filter((k) => counts[k] !== null).map((k) => `, ${counts[k]} ${k}`).join('');
  printFindings(findings, args.format, out, header, counts);
  return hasError(findings) ? 1 : 0;
}

// Return the time-ordered steps of one record: audit events in seq order, signatures inline.
function historySteps(audit, sigs, record) {
  const ordered = order(audit.rows);
  const events = ordered.filter((e) => e.record_id === record);
  applyVersions(ordered);
  const own = (sigs ? sigs.rows : []).filter((s) => s.record_id === record);
  const pending = own.filter((s) => s.ts).sort((a, b) => a.ts.ms - b.ts.ms).concat(own.filter((s) => !s.ts));
  if (!events.length && !pending.length) throw new UsageError(`record ${record} is not in the inputs`);

  const sigStep = (s) => ({
    kind: 'signature', seq: null, time: s.ts ? s.ts.wall : '?', user: s.user_id, action: 'SIGN',
    meaning: s.meaning, printed_name: s.printed_name, field: '', old: '', new: '', version: s.version,
  });
  const steps = [];
  for (const e of events) {
    while (pending.length && pending[0].ts && e.ts && pending[0].ts.ms < e.ts.ms) {
      steps.push(sigStep(pending.shift()));
    }
    steps.push({
      kind: 'event', seq: e.n, time: e.ts ? e.ts.wall : '?', user: e.user_id, action: e.action,
      meaning: '', printed_name: '', field: e.field, old: e.old_value, new: e.new_value, version: e.version,
    });
  }
  return steps.concat(pending.map(sigStep));
}

function stepText(st) {
  if (st.kind === 'signature') {
    return `  ---- ${st.time} SIGN ${st.meaning} by ${st.printed_name || '(no name)'} (v${st.version === null ? 'None' : st.version})`;
  }
  const change = st.action === 'modify' ? ` ${st.field} ${st.old || '(empty)'} -> ${st.new}` : '';
  return `  ${st.seq} ${st.time} ${st.user} ${st.action}${change} (v${st.version})`;
}

function cmdHistory(args, profile, out) {
  const audit = loadAudit(args.audit);
  const sigs = args.signatures ? loadSignatures(args.signatures) : null;
  const steps = historySteps(audit, sigs, args.record);
  if (args.format === 'json') {
    out.write(toJson({ record: args.record, steps }));
  } else if (args.format === 'csv') {
    const cols = Object.keys(steps[0]);
    out.write(formatCsv([cols].concat(steps.map((st) => cols.map((c) => st[c])))));
  } else {
    out.write(`History ${args.record}\n`);
    for (const st of steps) out.write(`${stepText(st)}\n`);
  }
  return 0;
}

function cmdAccounts(args, profile, out) {
  const audit = loadAudit(args.audit);
  const { users } = loadUsers(args.users);
  const findings = accountRules(audit.name, audit.rows, users, profile).sort(compareFindings);
  const extra = [...new Set(audit.rows.map((e) => e.user_id).filter((id) => id && !users.has(id)))].sort();
  const rows = [...users.keys(), ...extra].map((uid) => {
    const u = users.get(uid);
    const counts = {};
    for (const a of ACTIONS) counts[a] = audit.rows.filter((e) => e.user_id === uid && e.action === a).length;
    const rules = [...new Set(findings.filter((f) => `${f.message} `.includes(`${uid} `)).map((f) => f.rule))].sort();
    return {
      user_id: uid, display_name: u ? u.display_name : '', account_type: u ? u.account_type : '(not in list)',
      active_from: u ? u.active_from : '', active_to: u ? u.active_to : '', counts, rules,
    };
  });
  if (args.format === 'json') {
    out.write(toJson({ accounts: rows, findings, summary: summary(findings) }));
  } else if (args.format === 'csv') {
    out.write(formatCsv([['user_id', 'display_name', 'account_type', 'active_from', 'active_to', ...ACTIONS, 'rules']]
      .concat(rows.map((r) => [r.user_id, r.display_name, r.account_type, r.active_from, r.active_to,
        ...Object.values(r.counts), r.rules.join(' ')]))));
  } else {
    out.write(`Accounts: ${rows.length} (${users.size} in the user list); rules ${ACCOUNT_RULES}\n`);
    for (const r of rows) {
      const counts = Object.entries(r.counts).filter(([, n]) => n).map(([a, n]) => `${a}=${n}`).join(' ');
      const flags = r.rules.length ? `  [${r.rules.join(' ')}]` : '';
      out.write(`  ${r.user_id.padEnd(10)} ${r.account_type.padEnd(13)} ${counts || '(no events)'}${flags}\n`);
    }
    printFindings(findings, 'text', out);
  }
  return hasError(findings) ? 1 : 0;
}

// The original builds the samples from a seeded generator. The port copies the committed files.
function cmdSampleData(args, profile, out) {
  fs.mkdirSync(args.out, { recursive: true });
  for (const name of SAMPLE_FILES) {
    const target = path.join(args.out, name);
    fs.copyFileSync(path.join(SAMPLES_DIR, name), target);
    out.write(`wrote ${target}\n`);
  }
  return 0;
}

function cmdDemo(args, profile, out) {
  const ns = {
    format: 'text', audit: path.join(SAMPLES_DIR, 'audit.csv'), signatures: path.join(SAMPLES_DIR, 'signatures.csv'),
    users: path.join(SAMPLES_DIR, 'users.csv'), record: 'BR-DEMO-0007',
  };
  const code = cmdCheck(ns, profile, out);
  out.write(`(check exit code ${code})\n\n`);
  cmdHistory(ns, profile, out);
  return 0;
}

const HANDLERS = {
  check: cmdCheck, history: cmdHistory, accounts: cmdAccounts, 'sample-data': cmdSampleData, demo: cmdDemo,
};

// Run the CLI. io = {out: {write}, err: {write}}. Return the exit code.
function main(argv, io) {
  try {
    const args = parseArgs(argv);
    return HANDLERS[args.command](args, loadProfile(args.profile), io.out);
  } catch (e) {
    if (e instanceof HelpRequested) {
      io.out.write(USAGE);
      return 0;
    }
    if (!(e instanceof UsageError)) throw e;
    io.err.write(`p11lint: error: ${e.message}\n`);
    return 2;
  }
}

module.exports = { main, parseArgs, historySteps, toJson };
