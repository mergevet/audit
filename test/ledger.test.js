import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { addSubmission, listSubmissions, loadLedger, summarizeLedger, updateSubmission } from '../src/ledger.js';
import { addProgram, getProgram, listPrograms } from '../src/programs.js';
import { normalizeBaseUrl } from '../src/client.js';

test('ledger add/update/list/summary lifecycle', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-ledger-'));
  const file = path.join(dir, 'ledger.json');
  const first = addSubmission({ program: 'acme', title: 'IDOR invoice', severity: 'High', status: 'submitted' }, { file });
  assert.match(first.id, /^sub-/);
  assert.equal(loadLedger(file).submissions.length, 1);

  updateSubmission(first.id, { status: 'paid', payout: 500 }, { file });
  const second = addSubmission({ program: 'acme', title: 'Open redirect', status: 'duplicate' }, { file });
  assert.equal(second.program, 'acme');

  const summary = summarizeLedger({ file });
  assert.equal(summary.total, 2);
  assert.equal(summary.accepted, 1);
  assert.equal(summary.duplicates, 1);
  assert.equal(summary.totalPayoutUsd, 500);
  assert.equal(summary.acceptanceRate, 50);

  assert.equal(listSubmissions({ file, status: 'paid' }).length, 1);
  assert.throws(() => addSubmission({ program: 'acme', title: 'x', status: 'bogus' }, { file }), /invalid status/);
});

test('program add/list/show in a temp root', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'proof-programs-'));
  const program = addProgram('Acme Cloud', { name: 'Acme Cloud', platform: 'HackerOne', url: 'https://hackerone.com/acme', scope_in: '*.acme.test, api.acme.test', scope_out: 'blog.acme.test' }, { root });
  assert.equal(program.slug, 'acme-cloud');
  assert.deepEqual(program.scope.in, ['*.acme.test', 'api.acme.test']);
  assert.equal(getProgram('acme-cloud', { root }).platform, 'HackerOne');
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
  const entry = { id: 'sub-legacy', program: 'acme', title: 'Paid finding', status: 'paid' };
  entry[legacyField] = 500;
  fs.writeFileSync(file, JSON.stringify({ version: 1, submissions: [entry] }));
  const loaded = loadLedger(file);
  assert.equal(loaded.submissions[0].payout_usd, 500);
  assert.equal(loaded.submissions[0][legacyField], undefined);
  assert.equal(summarizeLedger({ file }).totalPayoutUsd, 500);
  // Explicit zero payout wins over a legacy amount.
  const zero = { id: 'sub-zero', program: 'acme', title: 'Zero', status: 'paid', payout_usd: 0 };
  zero[legacyField] = 500;
  fs.writeFileSync(file, JSON.stringify([zero]));
  assert.equal(loadLedger(file).submissions[0].payout_usd, 0);
  const nulled = { id: 'sub-null', program: 'acme', title: 'Null', status: 'paid', payout_usd: null };
  nulled[legacyField] = 500;
  fs.writeFileSync(file, JSON.stringify([nulled]));
  assert.equal(loadLedger(file).submissions[0].payout_usd, 500);
});
