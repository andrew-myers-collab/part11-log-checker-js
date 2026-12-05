# Golden cases

Each folder is one case: synthetic input files, `case.json` (the commands and the expected exit codes),
and one `<run>.out` file per command with the exact stdout of the Python original `part11-log-checker`.
In `case.json`, an argument that starts with `@` is a file in the case folder.

- `clean`: a small clean trail with no finding (exit 0).
- `planted`: the sample exports of the original with planted defects, every command and format, a profile
  override, and the demo.
- `edge`: byte order mark, CRLF, quoted cells, non-ASCII text, mixed UTC offsets, fractions of a second,
  a blank line, a short row, bad values, a half-minute rounding tie, and the exit code 2 cases.

The tests in `tests/golden.test.js` run the port on each command and compare the full text with the file.
To make the files again: `python tools/make_golden.py PATH_TO_ORIGINAL`. The script only reads and runs the original.
