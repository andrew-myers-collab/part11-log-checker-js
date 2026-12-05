'use strict';
// Small CSV reader and writer. The rules follow the Python csv module (default dialect).

// Return the rows as arrays of strings. Empty lines give no row.
function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = '';
  let state = 'start'; // start | field | quoted | quote-in-quoted
  const endField = () => { row.push(field); field = ''; };
  const endRow = () => {
    if (state !== 'start' || row.length > 0) { endField(); rows.push(row); }
    row = [];
    state = 'start';
  };
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (state === 'quoted') {
      if (c === '"') state = 'quote-in-quoted';
      else field += c;
    } else if (state === 'quote-in-quoted' && c === '"') {
      field += '"';
      state = 'quoted';
    } else if (c === '\r' || c === '\n') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      endRow();
    } else if (c === ',') {
      endField();
      state = 'start';
    } else if (c === '"' && state === 'start') {
      state = 'quoted';
    } else {
      field += c;
      state = 'field';
    }
  }
  if (state !== 'start' || row.length > 0) { endField(); rows.push(row); }
  return rows;
}

function quoteField(value) {
  const s = value === null || value === undefined ? '' : String(value);
  return /[",\r\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}

// Return CSV text with LF line ends.
function formatCsv(rows) {
  return rows.map((r) => (r.length === 1 && quoteField(r[0]) === '' ? '""' : r.map(quoteField).join(','))).join('\n') + (rows.length ? '\n' : '');
}

module.exports = { parseCsv, formatCsv };
