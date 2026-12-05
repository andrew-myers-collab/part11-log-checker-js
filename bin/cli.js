#!/usr/bin/env node
'use strict';
const { main } = require('../src/cli');

process.exitCode = main(process.argv.slice(2), {
  out: { write: (s) => process.stdout.write(s) },
  err: { write: (s) => process.stderr.write(s) },
});
