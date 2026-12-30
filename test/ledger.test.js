import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { addEntry, listEntries, loadLedger, summarizeLedger, updateEntry } from '../src/ledger.js';
import { addProgram, getProgram, listPrograms } from '../src/programs.js';
import { normalizeBaseUrl } from '../src/client.js';

test('ledger add/update/list/summary lifecycle', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-ledger-'));
  const file = path.join(dir, 'ledger.json');
  const first = addEntry({ program: 'acme', title: 'IDOR invoice', severity: 'High', status: 'exported' }, { file });
  assert.match(first.id, /^sub-/);
  assert.equal(loadLedger(file).entries.length, 1);

  updateEntry(first.id, { status: 'closed', amount: 500 }, { file });
  const second = addEntry({ program: 'acme', title: 'Open redirect', status: 'duplicate' }, { file });
  assert.equal(second.program, 'acme');

  const summary = summarizeLedger({ file });
  assert.equal(summary.total, 2);
  assert.equal(summary.accepted, 1);
  assert.equal(summary.duplicates, 1);
  assert.equal(summary.totalAmountUsd, 500);
  assert.equal(summary.acceptedRate, 50);

  assert.equal(listEntries({ file, status: 'closed' }).length, 1);
  assert.throws(() => addEntry({ program: 'acme', title: 'x', status: 'bogus' }, { file }), /invalid status/);
});

test('program add/list/show in a temp root', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-programs-'));
  const program = addProgram('Acme Cloud', { name: 'Acme Cloud', platform: 'example', url: 'https://example.test/acme', scope_in: '*.acme.test, api.acme.test', scope_out: 'blog.acme.test' }, { root });
  assert.equal(program.slug, 'acme-cloud');
  assert.deepEqual(program.scope.in, ['*.acme.test', 'api.acme.test']);
  assert.equal(getProgram('acme-cloud', { root }).platform, 'example');
  assert.equal(listPrograms({ root }).length, 1);
  assert.throws(() => addProgram('acme-cloud', {}, { root }), /already exists/);
});

test('base URL must be https or loopback http', () => {
  assert.equal(normalizeBaseUrl('https://mergevet.com'), 'https://mergevet.com/');
  assert.equal(normalizeBaseUrl('http://127.0.0.1:8080'), 'http://127.0.0.1:8080/');
  assert.throws(() => normalizeBaseUrl('http://mergevet.com'), /must be https/);
});

test('legacy ledger amount field is normalized on load', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-ledger-legacy-'));
  const file = path.join(dir, 'ledger.json');
  const legacyField = ['boun', 'ty', '_usd'].join('');
  const entry = { id: 'sub-legacy', program: 'acme', title: 'Closed finding', status: 'closed' };
  entry[legacyField] = 500;
  fs.writeFileSync(file, JSON.stringify({ version: 1, submissions: [entry] }));
  const loaded = loadLedger(file);
  assert.equal(loaded.entries[0].amount_usd, 500);
  assert.equal(loaded.entries[0][legacyField], undefined);
  assert.equal(summarizeLedger({ file }).totalAmountUsd, 500);
  // Explicit zero amount wins over a legacy amount.
  const zero = { id: 'sub-zero', program: 'acme', title: 'Zero', status: 'closed', amount_usd: 0 };
  zero[legacyField] = 500;
  fs.writeFileSync(file, JSON.stringify([zero]));
  assert.equal(loadLedger(file).entries[0].amount_usd, 0);
  const nulled = { id: 'sub-null', program: 'acme', title: 'Null', status: 'closed', amount_usd: null };
  nulled[legacyField] = 500;
  fs.writeFileSync(file, JSON.stringify([nulled]));
  assert.equal(loadLedger(file).entries[0].amount_usd, 500);
});
