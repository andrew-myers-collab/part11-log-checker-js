"""Make the golden cases: run the Python original on the inputs and save its output.

Usage: python tools/make_golden.py PATH_TO_ORIGINAL_REPOSITORY
All inputs are synthetic. The original is only read and run.
"""
import csv
import io
import json
import os
import shutil
import sys
from contextlib import redirect_stderr
from pathlib import Path

ORIGINAL = Path(sys.argv[1]).resolve()
sys.dont_write_bytecode = True
sys.path.insert(0, str(ORIGINAL))
from p11lint.cli import main  # noqa: E402
from p11lint.inputs import AUDIT_COLUMNS, SIG_COLUMNS, USER_COLUMNS  # noqa: E402

GOLDEN = Path(__file__).resolve().parent.parent / "golden"
TZ = "-05:00"


def write_csv(path, columns, rows, bom=False, eol="\n", extra=None):
    cols = list(columns) + (extra or [])
    with open(path, "w", newline="", encoding="utf-8-sig" if bom else "utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols, lineterminator=eol, restval="")
        w.writeheader()
        w.writerows(rows)


def ev(seq, ts, user, action, rec="", field="", old="", new="", reason="r", ws="WS-EDGE-01"):
    rtype = "batch_record" if rec.startswith("BR") else ""
    return dict(seq=seq, timestamp=ts, user_id=user, workstation=ws, action=action, record_type=rtype,
                record_id=rec, field=field, old_value=old, new_value=new, reason=reason)


def sg(sig_id, ts, user, name, meaning, rec, version):
    return dict(sig_id=sig_id, timestamp=ts, user_id=user, printed_name=name, meaning=meaning,
                record_type="batch_record", record_id=rec, record_version=version)


def us(uid, name, kind="named", start="2025-01-01", end=""):
    return dict(user_id=uid, display_name=name, account_type=kind, active_from=start, active_to=end)


def make_clean(d):
    t = "2026-03-02T{}:00-05:00"
    rec = "BR-CLEAN-0001"
    write_csv(d / "audit.csv", AUDIT_COLUMNS, [
        ev(1, t.format("08:00"), "u.clean01", "login", ws="WS-CLEAN-01"),
        ev(2, t.format("08:01"), "u.clean01", "create", rec, ws="WS-CLEAN-01"),
        ev(3, t.format("08:02"), "u.clean01", "modify", rec, "fill_weight", "", "10.2", "initial entry", "WS-CLEAN-01"),
        ev(4, t.format("08:05"), "u.clean02", "sign", rec, ws="WS-CLEAN-02"),
        ev(5, t.format("08:10"), "u.clean01", "logout", ws="WS-CLEAN-01"),
    ])
    write_csv(d / "signatures.csv", SIG_COLUMNS, [
        sg("SIG-CLEAN-001", "2026-03-02T08:05:10-05:00", "u.clean02", "Clean User Two", "approval", rec, 2)])
    write_csv(d / "users.csv", USER_COLUMNS, [us("u.clean01", "Clean User One"), us("u.clean02", "Clean User Two")])
    return [
        ("check-text", ["check", "--audit", "@audit.csv", "--signatures", "@signatures.csv", "--users", "@users.csv"]),
        ("check-json", ["--format", "json", "check", "--audit", "@audit.csv", "--signatures", "@signatures.csv",
                        "--users", "@users.csv"]),
        ("check-csv", ["check", "--audit", "@audit.csv", "--format", "csv"]),
        ("history-text", ["history", "--audit", "@audit.csv", "--signatures", "@signatures.csv", "--record", rec]),
        ("accounts-text", ["accounts", "--audit", "@audit.csv", "--users", "@users.csv"]),
    ]


def make_planted(d):
    for name in ("audit.csv", "signatures.csv", "users.csv"):
        shutil.copyfile(ORIGINAL / "samples" / name, d / name)
    (d / "profile.json").write_text(json.dumps({
        "reason_required": ["delete"], "failed_login_burst": [3, 10], "clock_tolerance_s": 900,
        "segregate_meanings": [], "generic_patterns": ["^svc"]}, indent=2) + "\n", encoding="utf-8")
    full = ["--audit", "@audit.csv", "--signatures", "@signatures.csv", "--users", "@users.csv"]
    return [
        ("check-text", ["check", *full]),
        ("check-json", ["check", *full, "--format", "json"]),
        ("check-csv", ["--format", "csv", "check", *full]),
        ("check-log-only", ["check", "--audit", "@audit.csv"]),
        ("check-profile", ["--profile", "@profile.json", "check", *full]),
        ("history-text", ["history", "--audit", "@audit.csv", "--signatures", "@signatures.csv", "--record", "BR-DEMO-0007"]),
        ("history-json", ["history", "--audit", "@audit.csv", "--signatures", "@signatures.csv", "--record", "BR-DEMO-0004",
                          "--format", "json"]),
        ("history-csv", ["history", "--audit", "@audit.csv", "--record", "DEV-DEMO-0002", "--format", "csv"]),
        ("accounts-text", ["accounts", "--audit", "@audit.csv", "--users", "@users.csv"]),
        ("accounts-json", ["--format", "json", "accounts", "--audit", "@audit.csv", "--users", "@users.csv"]),
        ("accounts-csv", ["accounts", "--audit", "@audit.csv", "--users", "@users.csv", "--format", "csv"]),
        ("demo", ["demo"]),
    ]


def make_edge(d):
    z = "2026-03-02T{}Z"
    rec = "BR-EDGE-0001"
    rows = [
        ev(1, z.format("10:00:00"), "u.edge03", "login", ws="WS-EDGE-A"),
        ev(2, z.format("13:00:00"), "u.edge01", "create", rec),
        ev(3, z.format("13:05:00"), "u.edge01", "modify", rec, "fill_weight", "", "10,5", "scale, recalibrated"),
        ev(4, z.format("13:06:00"), "u.edge01", "modify", rec, "notes", "", 'Café "checked"', "r"),
        ev(5, "2026-03-02T18:31:00.250+05:30", "u.edge01", "view", rec),
        ev(6, z.format("13:40:00"), "u.edge02", "sign", rec, ws="WS-EDGE-02"),
        ev(7, z.format("13:29:30"), "u.edge01", "view", rec),
        ev("8x", z.format("13:50:00"), "u.edge01", "view", rec),
        ev(9, "2026-03-02T14:00:00", "u.edge01", "view", rec),
        ev(10, z.format("14:05:00"), "user12", "modify", rec, "fill_weight", "10.9", "11.0", ""),
        ev(11, z.format("14:06:00"), "u.edge01", "approve", rec),
        ev(12, "20260302T141000+0000", "u.edge01", "view", rec),
        ev(13, z.format("10:23:30"), "u.edge03", "view", rec, ws="WS-EDGE-B"),
        ev(14, z.format("14:20:00"), "u.edge02", "delete", "BR-EDGE-0002", reason="cleanup"),
    ]
    rows[7]["seq"] = "8x"
    write_csv(d / "audit.csv", AUDIT_COLUMNS, rows, bom=True, eol="\r\n", extra=["note"])
    with open(d / "audit.csv", "a", newline="", encoding="utf-8") as f:
        f.write("\r\n15,2026-03-02T14:30:00Z,u.edge01\r\n")  # a blank line, then a short row
    write_csv(d / "signatures.csv", SIG_COLUMNS, [
        sg("SIG-EDGE-001", z.format("13:40:05"), "u.edge02", "Edge  User   Two", "approval", rec, "4"),
        sg("SIG-EDGE-002", z.format("13:41:00"), "u.edge02", "Zoë Édge", "review", rec, "4"),
        sg("SIG-EDGE-003", "not a time", "u.edge01", "Edge User One", "witness", rec, "abc"),
        sg("SIG-EDGE-004", "", "u.edge01", "Edge User One", "authorship", rec, "2"),
        sg("SIG-EDGE-005", z.format("15:00:00"), "u.edge09", "Edge User One", "authorship", "BR-EDGE-0099", "1"),
    ], bom=True)
    write_csv(d / "users.csv", USER_COLUMNS, [
        us("u.edge01", "Edge User One"), us("u.edge02", "Edge User Two", start="2026-03-03"),
        us("u.edge03", "Edge User Three"), us("u.edge01", "Edge User One Again", end="2026-03-01"),
    ])
    bad_users = d / "users_bad_date.csv"
    write_csv(bad_users, USER_COLUMNS, [us("u.edge01", "Edge User One", start="02/03/2026")])
    (d / "profile_bad.json").write_text('{"unknown_key": 1}\n', encoding="utf-8")
    (d / "empty.csv").write_text("", encoding="utf-8")
    full = ["--audit", "@audit.csv", "--signatures", "@signatures.csv", "--users", "@users.csv"]
    return [
        ("check-text", ["check", *full]),
        ("check-json", ["check", *full, "--format", "json"]),
        ("check-csv", ["check", *full, "--format", "csv"]),
        ("history-text", ["history", "--audit", "@audit.csv", "--signatures", "@signatures.csv", "--record", rec]),
        ("history-json", ["history", "--audit", "@audit.csv", "--signatures", "@signatures.csv", "--record", rec,
                          "--format", "json"]),
        ("history-csv", ["history", "--audit", "@audit.csv", "--signatures", "@signatures.csv", "--record", rec,
                         "--format", "csv"]),
        ("accounts-text", ["accounts", "--audit", "@audit.csv", "--users", "@users.csv"]),
        ("accounts-json", ["accounts", "--audit", "@audit.csv", "--users", "@users.csv", "--format", "json"]),
        ("accounts-csv", ["accounts", "--audit", "@audit.csv", "--users", "@users.csv", "--format", "csv"]),
        ("error-bad-date", ["check", "--audit", "@audit.csv", "--users", "@users_bad_date.csv"]),
        ("error-empty-file", ["check", "--audit", "@empty.csv"]),
        ("error-bad-profile", ["--profile", "@profile_bad.json", "check", "--audit", "@audit.csv"]),
        ("error-unknown-record", ["history", "--audit", "@audit.csv", "--record", "NOPE-1"]),
    ]


def run(case_dir, runs):
    manifest = []
    old = os.getcwd()
    os.chdir(case_dir)
    try:
        for name, args in runs:
            argv = [a[1:] if a.startswith("@") else a for a in args]
            out, err = io.StringIO(), io.StringIO()
            with redirect_stderr(err):
                try:
                    code = main(argv, out=out)
                except SystemExit as e:
                    code = e.code
            (case_dir / f"{name}.out").write_text(out.getvalue(), encoding="utf-8", newline="")
            manifest.append({"name": name, "args": args, "exit": code})
    finally:
        os.chdir(old)
    (case_dir / "case.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(case_dir.name, [(m["name"], m["exit"]) for m in manifest])


for name, maker in (("clean", make_clean), ("planted", make_planted), ("edge", make_edge)):
    d = GOLDEN / name
    shutil.rmtree(d, ignore_errors=True)
    d.mkdir(parents=True)
    run(d, maker(d))
