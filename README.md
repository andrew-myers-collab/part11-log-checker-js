# part11-log-checker-js

[![ci](https://github.com/andrew-myers-collab/part11-log-checker-js/actions/workflows/ci.yml/badge.svg)](https://github.com/andrew-myers-collab/part11-log-checker-js/actions/workflows/ci.yml)

## Problem

Quality, validation, and data integrity reviewers read audit trail and electronic signature exports by eye, and gaps are easy to miss: a change with no reason, a gap in the sequence numbers, a clock that runs backward, a generic account that edits records, or a record changed after it was signed. `p11lint` reads these exports as CSV files and lists such gaps by rule ID, in the style of the 21 CFR Part 11 controls. It reads files only and changes no data.

This project is the JavaScript (Node 22, no dependencies) port of `part11-log-checker`, which is written in Python. It has the same rules, rule IDs, messages, option names, and exit codes, so a reader can compare the two. Golden files made from the Python original check that both give the same output.

**This tool does not make a system or a record Part 11 compliant.** It reports which checks found what.

## Quick start

Node 20 or later (built and tested on Node 22). No install step and no dependency.

```
node bin/cli.js demo
node bin/cli.js check --audit samples/audit.csv --signatures samples/signatures.csv --users samples/users.csv
node bin/cli.js history --audit samples/audit.csv --signatures samples/signatures.csv --record BR-DEMO-0007
node bin/cli.js accounts --audit samples/audit.csv --users samples/users.csv
node bin/cli.js --format json check --audit samples/audit.csv
node --test
```

`npm run demo` and `npm test` run the same commands.

| Command | What it does |
|---|---|
| `check --audit A.csv [--signatures S.csv] [--users U.csv]` | Runs all rules whose inputs are present. |
| `history --audit A.csv [--signatures S.csv] --record ID` | Shows the events and signatures of one record in time order, with the record version at each step. |
| `accounts --audit A.csv --users U.csv` | Runs the account rules only; one line per account with counts per action. |
| `sample-data --out DIR` | Writes the synthetic sample exports (a copy of the committed files, see below). |
| `demo` | Runs `check` on the samples, then `history` for BR-DEMO-0007. |

Global options: `--format text|json|csv` and `--profile FILE`. They can go before or after the command.

Exit codes: `0` no ERROR finding, `1` one or more ERROR findings, `2` usage error, file that cannot be read, missing column, or bad profile. The `demo` command exits `0` when it runs; it prints the exit code that `check` gives (`1` for the samples).

## Sample output (real)

`node bin/cli.js demo`:

```
Audit trail: 200 events, 30 signatures, 8 accounts
audit.csv:20: ACC003 WARN u.demo08 is on WS-DEMO-08 and WS-DEMO-02 at the same time for 30 min from 2026-03-04T09:00
audit.csv:35: ACC002 ERROR generic account admin01 does modify on BR-DEMO-0002
audit.csv:51: LOG021 ERROR modify of BR-DEMO-0003.fill_weight has no reason
audit.csv:54: ACC001 ERROR user u.demo99 is not in the user list
audit.csv:77: ACC004 ERROR u.demo09 acts on 2026-03-10, after active_to 2026-02-15
audit.csv:92: ACC005 WARN 5 failed logins for u.demo05 within 10 min
audit.csv:100: LOG010 ERROR seq gap: 1100-1102 missing
audit.csv:108: SIG004 ERROR BR-DEMO-0004 status -> released at seq 1111 without a review signature on v5
audit.csv:110: LOG013 ERROR view of DEV-DEMO-0003 before its create
audit.csv:113: LOG020 WARN modify of BR-DEMO-0005.lot_number does not change the value ('LOT-DEMO-705')
audit.csv:129: LOG022 WARN BR-DEMO-0006.fill_weight old value '10.4' does not match the last new value '10.6' at seq 1127; an entry may be missing
audit.csv:143: LOG011 ERROR duplicate seq 1145 (first at row 142)
audit.csv:175: LOG014 ERROR modify of DEV-DEMO-0004 after its delete at seq 1174
audit.csv:193: LOG012 WARN timestamp is 10 min earlier than seq 1194 (clock went back)
signatures.csv:6: SIG006 WARN u.demo05 signs both authorship and approval on DEV-DEMO-0001
signatures.csv:15: SIG005 WARN no sign event by u.demo03 on DEV-DEMO-0002 within 60 s of signature SIG-DEMO-015
signatures.csv:24: SIG001 ERROR signature SIG-DEMO-024 has empty printed_name
signatures.csv:26: SIG003 ERROR BR-DEMO-0007 signed at v3 (approval), modified to v4 at seq 1186
signatures.csv:30: SIG007 ERROR u.demo02 signs as 'D. User Two' and as 'Demo User Two'
12 errors, 7 warnings
(check exit code 1)

History BR-DEMO-0007
  1154 2026-03-18T08:19 u.demo07 create (v1)
  1155 2026-03-18T08:48 u.demo07 modify fill_weight (empty) -> 10.2 (v2)
  1157 2026-03-18T10:22 u.demo07 modify fill_weight 10.2 -> 10.4 (v3)
  1162 2026-03-18T11:20 u.demo02 sign (v3)
  ---- 2026-03-18T11:20 SIGN approval by Demo User Two (v3)
  1179 2026-03-23T08:02 svc-demo view (v3)
  1186 2026-03-24T09:16 u.demo07 modify lot_number (empty) -> LOT-DEMO-707 (v4)
  1200 2026-03-30T09:44 svc-demo view (v4)
```

Without `--users` and `--signatures`, `check` runs the LOG rules only and lists the skipped rules once:

```
-:0: SKIP INFO ACC001-ACC005 skipped: no --users file
-:0: SKIP INFO SIG001-SIG008 skipped: no --signatures file
```

Text line format: `<file>:<row>: <RULE> <SEVERITY> <message>`. `row` is the 1-based data row (the header is not counted). JSON format: `{"findings": [{"file", "row", "rule", "severity", "message"}], "summary": {...}}`. Findings sort by file, row, and rule.

## Export formats

Each file is CSV with a header row. A UTF-8 byte order mark is accepted. Extra columns are ignored; a missing column stops the run with exit code 2.

`audit.csv`: `seq, timestamp, user_id, workstation, action, record_type, record_id, field, old_value, new_value, reason`. `action` is one of `create, modify, delete, sign, login, logout, failed_login, view`. `timestamp` is ISO 8601 with a UTC offset (`Z`, `+00:00`, `-05:00`).

```
1041,2026-03-02T08:15:07-05:00,u.demo07,WS-DEMO-03,modify,batch_record,BR-DEMO-0007,fill_weight,10.2,10.4,scale recalibrated
```

`signatures.csv`: `sig_id, timestamp, user_id, printed_name, meaning, record_type, record_id, record_version`.

```
SIG-DEMO-001,2026-03-03T11:16:06-05:00,u.demo07,Demo User Seven,authorship,batch_record,BR-DEMO-0001,5
```

`users.csv`: `user_id, display_name, account_type, active_from, active_to`. `account_type` is `named`, `generic`, or `service`. Dates are `YYYY-MM-DD`; an empty `active_to` means the account is still active.

```
u.demo09,Demo User Nine,named,2025-01-06,2026-02-15
```

Record version: a record starts at v1 on `create`, and each `modify` of that record adds 1. A signature signs the `record_version` in its row.

## Profile keys

`--profile FILE` reads a JSON object. Its keys replace the defaults below. An unknown key, a wrong type, or a bad regex stops the run with exit code 2.

| Key | Default | Use |
|---|---|---|
| `reason_required` | `["modify", "delete"]` | Actions that need a `reason` (LOG021). |
| `meanings` | `["authorship", "review", "approval", "responsibility"]` | Allowed signature meanings (SIG002). |
| `required_signatures` | `{"batch_record": {"before": {"field": "status", "new_value": "released"}, "meanings": ["review", "approval"]}}` | Per record type: the guarded change and the meanings that must be signed before it (SIG004). |
| `segregate_meanings` | `[["authorship", "approval"]]` | Meaning pairs that one user must not both sign on one record (SIG006). |
| `generic_patterns` | `["^admin", "^test", "^user\\d*$", "^shared", "^qa$"]` | Regexes that mark a user ID as generic (ACC002). |
| `clock_tolerance_s` | `120` | Allowed backward clock step in seconds (LOG012). |
| `sign_match_s` | `60` | Window between a signature and its `sign` audit event (SIG005). |
| `failed_login_burst` | `[5, 10]` | n failed logins within m minutes (ACC005). |
| `session_overlap_min` | `5` | Allowed session overlap on two workstations, in minutes (ACC003). |

## Rules

Order rules use the events sorted by `seq`. A session runs from `login` to `logout`, or from any event to 30 minutes after the last event. Account rules need `--users`; signature rules need `--signatures`.

| ID | Sev | Fires when | Part 11 topic |
|---|---|---|---|
| LOG001 | ERROR | A required cell is empty: `seq, timestamp, user_id, action` always; `record_type, record_id` for create/modify/delete/sign; `field, new_value` for modify. | 11.10(e) audit trail |
| LOG002 | ERROR | `timestamp` is not ISO 8601, or has no UTC offset. | 11.10(e) audit trail |
| LOG003 | ERROR | Unknown `action`. | 11.10(e) audit trail |
| LOG010 | ERROR | Gap in `seq` (the message gives the missing range). | 11.10(e) audit trail |
| LOG011 | ERROR | Duplicate `seq`. | 11.10(e) audit trail |
| LOG012 | WARN | A higher `seq` has a timestamp earlier than the one before it by more than `clock_tolerance_s`. | 11.10(e) audit trail |
| LOG013 | ERROR | Event on a record before its `create`, or a second `create` of the same record. | 11.10(e) audit trail |
| LOG014 | ERROR | Event other than `view` on a record after its `delete`. | 11.10(e) audit trail |
| LOG020 | WARN | `modify` with `old_value == new_value`. | 11.10(e) audit trail |
| LOG021 | ERROR | An action in `reason_required` has an empty `reason`. | 11.10(e) audit trail |
| LOG022 | WARN | `modify` whose `old_value` differs from the last `new_value` of the same record and field (an entry is likely missing). | 11.10(e) audit trail |
| ACC001 | ERROR | `user_id` is not in the user list. | 11.10(d) and (g) access |
| ACC002 | ERROR | A `generic` account, or a user ID that matches `generic_patterns`, does create/modify/delete/sign. | 11.100(a) unique to one person; 11.300 |
| ACC003 | WARN | One `user_id` has sessions on two workstations that overlap by more than `session_overlap_min`. | 11.10(d) access; 11.300 |
| ACC004 | ERROR | Event before `active_from` or after `active_to` of the account. | 11.10(d) and (g) access; 11.300 |
| ACC005 | WARN | n or more `failed_login` for one account within m minutes (`failed_login_burst`). | 11.300 controls for identification codes |
| SIG001 | ERROR | Signature with empty `printed_name`, `timestamp`, `meaning`, or `record_version`. | 11.50 signature manifestation |
| SIG002 | ERROR | `meaning` is not in the profile `meanings`. | 11.50 signature manifestation |
| SIG003 | ERROR | The record is modified after the signature, so the signature does not cover the final content. | 11.70 linking |
| SIG004 | ERROR | The guarded change of a `required_signatures` rule occurs, and a required meaning has no signature on the version current at that time. | 11.10(g) authority checks |
| SIG005 | WARN | No `sign` audit event by the same user on the same record within `sign_match_s` of the signature time. | 11.10(e) audit trail; 11.70 linking |
| SIG006 | WARN | One user signs two meanings that `segregate_meanings` lists together, on the same record. | 11.10(g) authority checks |
| SIG007 | ERROR | One `user_id` signs with two different printed names, or two user IDs share one printed name. | 11.100(a) unique to one person; 11.50 |
| SIG008 | ERROR | `record_version` is greater than the highest version that the audit trail shows for that record. | 11.70 linking |

The "Part 11 topic" column names the section that the rule topic comes from. A finding is not a citation of a violation.

## Design notes

- No dependency: only `node:fs`, `node:path`, and the built-in `TextDecoder`. A small CSV reader and writer in `src/csv.js` follows the quoting rules of the Python `csv` module. No network or database code.
- Layout: `src/inputs.js` reads files and the profile, `src/rules.js` holds the rules (plain functions that return findings and do not change the input), `src/cli.js` has the commands and the argument parser, `bin/cli.js` is the entry point.
- Record versions come from the audit trail only: v1 on `create`, +1 on each `modify`. `history` and SIG003, SIG004, and SIG008 use these versions.
- SIG003 does not count the guarded change of a `required_signatures` rule (for example `status -> released`). That change follows the signatures by design; SIG004 checks it instead, against the version before the change.
- Sessions use the event time as an instant, so events from different time zones compare correctly. `failed_login` events do not start a session.
- SIG007 takes the first printed name of a user (in file order) as the reference.
- Output is made to match the original byte for byte: sort order of findings, Python-style rounding of minutes (a tie goes to the even number), and JSON with two-space indent and `\uXXXX` escapes for non-ASCII characters.
- The golden tests compare the full text of each output with the output of the Python original (see `golden/README.md`).

## Differences from the original

- `sample-data` and `demo` use the committed files in `samples/`. The Python original builds them with a seeded random generator (`scripts/make_samples.py`); the generator is not ported, because the Node random generator gives other numbers. The sample files are byte copies of the original files. The generator test of the original has no equal here.
- The original runs on Python 3.11 or later. The timestamp reader here accepts the common ISO 8601 forms with a UTC offset (extended and basic format, fractions, `Z`, `+hh`, `+hh:mm`, `+hhmm`). It does not accept ISO week dates, a space before the offset, or offset seconds with a fraction, which Python accepts.
- Profile regular expressions use the JavaScript syntax. Python-only syntax (for example `(?i)` or `(?P<name>...)`) gives exit code 2 here. `\d` matches ASCII digits only.
- A profile number such as `120.0` is read as the integer `120`, because JSON in JavaScript does not keep the difference.
- The text of OS-level read errors on stderr is from Node, not from Python. The exit code is the same.
- The argument parser is hand written. It does not accept shortened option names (for example `--aud`) and prints a short usage text for `-h`.
- Not ported: nothing else. The original has no HTML, SVG, or web output.

## What it does not check

- Live systems or databases. The inputs are files only.
- Validation of the source system.
- Password or token rules.
- Biometric signatures.
- Cryptographic sealing of the trail.
- Hybrid paper records.
- Whether a system "is Part 11 compliant".
- Personal data beyond synthetic user IDs and names.

## Limits

- It sees only what the export contains. A deleted or filtered row that left no trace cannot be found.
- Rules about required signatures and reasons come from the profile; the default profile is an example, not a requirement.
- A record that was created before the export window gives LOG013 for its first event. Export a window that starts with the `create`, or review these findings.
- The account file gives one active period per account.
- The files are read whole into memory.

## No compliance claim

This tool does not make a system or a record Part 11 compliant. A clean result means only that these checks found nothing in these files. A person must review the findings against the procedures and predicate rules that apply.

## References

- 21 CFR Part 11, Electronic Records; Electronic Signatures (eCFR; latest amendment of any section 2023-03-02, section 11.100). Sections 11.10(d), (e), (g), 11.50, 11.70, 11.100, and 11.300 are the source of the rule topics.
- FDA guidance "Part 11, Electronic Records; Electronic Signatures - Scope and Application", August 2003. Background only.
- FDA guidance "Data Integrity and Compliance With Drug CGMP: Questions and Answers", December 2018. Background for audit trail review only.

The original project is `part11-log-checker` (Python).

## Data

All data is synthetic. The user IDs, names, workstations, and record numbers (`u.demo07`, `Demo User Seven`, `WS-DEMO-07`, `BR-DEMO-0007`) are fake.

## License

MIT. See `LICENSE`.
