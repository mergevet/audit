import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import {
  addEntry,
  exportEntries,
  listEntries,
  loadLedger,
  saveLedger,
  summarizeByProgram,
  updateEntry,
} from '../src/ledger.js';

const ledgerModuleUrl = new URL('../src/ledger.js', import.meta.url).href;

function tempLedger() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-ledger-extra-'));
  return { dir, file: path.join(dir, 'ledger.json') };
}

test('summarizeByProgram aggregates per program', () => {
  const { dir, file } = tempLedger();
  try {
    assert.deepEqual(summarizeByProgram({ file }), {});

    addEntry({ program: 'acme', title: 'Draft one', status: 'draft' }, { file });
    const closed = addEntry({ program: 'acme', title: 'Closed IDOR', status: 'exported' }, { file });
    updateEntry(closed.id, { status: 'closed', amount: 500 }, { file });
    addEntry({ program: 'acme', title: 'Duplicate', status: 'duplicate' }, { file });
    const accepted = addEntry({ program: 'beta', title: 'Accepted XSS', status: 'accepted', amount: 125.5 }, { file });
    updateEntry(accepted.id, { status: 'accepted' }, { file });

    const summary = summarizeByProgram({ file });
    assert.deepEqual(Object.keys(summary).sort(), ['acme', 'beta']);
    assert.deepEqual(summary.acme, {
      total: 3,
      nonDraft: 2,
      accepted: 1,
      duplicates: 1,
      amountUsd: 500,
      byStatus: { draft: 1, closed: 1, duplicate: 1 },
    });
    assert.equal(summary.beta.total, 1);
    assert.equal(summary.beta.accepted, 1);
    assert.equal(summary.beta.amountUsd, 125.5);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('exportEntries csv escapes fields and filters by status/program', () => {
  const { dir, file } = tempLedger();
  try {
    addEntry(
      {
        program: 'acme',
        title: 'IDOR, invoice "v2"',
        asset: 'api.acme.test',
        severity: 'High',
        status: 'exported',
        amount: 0,
        report: 'reports/a.md',
        notes: 'line1\nline2',
      },
      { file },
    );
    const second = addEntry({ program: 'beta', title: 'XSS', status: 'closed', amount: 300 }, { file });
    updateEntry(second.id, { notes: 'with "quotes"' }, { file });

    const csv = exportEntries({ file });
    const lines = csv.trim().split('\n');
    assert.equal(
      lines[0],
      'id,program,title,asset,severity,status,amount_usd,recorded_at,updated_at,report,notes',
    );
    assert.equal(lines.length, 4, 'newline in notes keeps a quoted CSV record across lines');
    assert.ok(csv.includes('"IDOR, invoice ""v2"""'));
    assert.ok(csv.includes('"line1\nline2"'));
    assert.ok(csv.includes('"with ""quotes"""'));
    assert.ok(/^sub-/.test(lines[1]));

    const filtered = exportEntries({ file, status: 'closed' });
    const filteredLines = filtered.trim().split('\n');
    assert.equal(filteredLines.length, 2);
    assert.ok(filteredLines[1].includes(',beta,XSS,'));

    const byProgram = exportEntries({ file, program: 'acme' });
    assert.ok(byProgram.includes('IDOR, invoice'));
    assert.ok(!byProgram.includes('XSS'));

    assert.throws(() => exportEntries({ file, format: 'xml' }), /unsupported export format/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('exportEntries csv neutralizes formula-leading cells', () => {
  const { dir, file } = tempLedger();
  try {
    const cells = ['=1+1', '+cmd', '-2+3', '@SUM(A1)', '\ttab', '\rcr', ' =1+1', '  @SUM(A1)', ' -2+3', '\t=1+1'];
    for (const title of cells) {
      addEntry({ program: 'acme', title, status: 'exported' }, { file });
    }
    const csv = exportEntries({ file });
    for (const cell of cells) {
      assert.ok(csv.includes(`'${cell}`), `expected neutralized cell ${JSON.stringify(cell)}`);
    }
    assert.ok(!/(^|,)(=1\+1|\+cmd|-2\+3|@SUM)/.test(csv), 'formula cells must not start a field directly');
    assert.ok(!/(^|,)\s+[=+\-@]/.test(csv), 'whitespace-prefixed formulas must be neutralized');
    assert.ok(csv.includes("' =1+1"), 'leading space formula gets an apostrophe');
    assert.ok(csv.includes("'  @SUM(A1)"), 'multiple leading spaces formula gets an apostrophe');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('addEntry and updateEntry reject invalid amount values', () => {
  const { dir, file } = tempLedger();
  try {
    const omitted = addEntry({ program: 'acme', title: 'No amount' }, { file });
    assert.equal(omitted.amount_usd, 0);

    const stringAmount = addEntry({ program: 'acme', title: 'String amount', amount: '250.5' }, { file });
    assert.equal(stringAmount.amount_usd, 250.5);

    for (const bad of ['abc', NaN, -1, Infinity, -Infinity, '', '  ']) {
      assert.throws(
        () => addEntry({ program: 'acme', title: 'Bad amount', amount: bad }, { file }),
        (err) => err instanceof Error && /invalid amount/.test(err.message),
        `expected throw for amount ${String(bad)}`,
      );
      assert.throws(
        () => addEntry({ program: 'acme', title: 'Bad amount_usd', amount_usd: bad }, { file }),
        (err) => err instanceof Error && /invalid amount_usd/.test(err.message),
        `expected throw for amount_usd ${String(bad)}`,
      );
      assert.throws(
        () => updateEntry(omitted.id, { amount: bad }, { file }),
        (err) => err instanceof Error && /invalid amount/.test(err.message),
      );
    }
    assert.equal(loadLedger(file).entries.length, 2, 'invalid adds must not be persisted');
    assert.equal(updateEntry(omitted.id, { amount_usd: 75 }, { file }).amount_usd, 75);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('exportEntries markdown renders a table and escapes pipes', () => {
  const { dir, file } = tempLedger();
  try {
    const entry = addEntry({ program: 'acme', title: 'A | B', status: 'exported' }, { file });
    const markdown = exportEntries({ file, format: 'markdown' });
    const lines = markdown.trim().split('\n');
    assert.equal(
      lines[0],
      '| id | program | title | asset | severity | status | amount_usd | recorded_at | updated_at | report | notes |',
    );
    assert.equal(lines[1], '| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |');
    assert.equal(lines.length, 3);
    assert.ok(lines[2].includes(entry.id));
    assert.ok(lines[2].includes('A \\| B'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('saveLedger replaces the ledger atomically and cleans up temp files', () => {
  const { dir, file } = tempLedger();
  try {
    addEntry({ program: 'acme', title: 'Original', status: 'exported' }, { file });
    assert.deepEqual(fs.readdirSync(dir), ['ledger.json']);

    assert.throws(() => saveLedger({ version: 1, entries: [], bad: 1n }, file));
    assert.equal(loadLedger(file).entries.length, 1, 'failed save must not truncate the ledger');
    assert.deepEqual(fs.readdirSync(dir), ['ledger.json'], 'no temp or lock files should remain');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('addEntry recovers from a stale lock file', () => {
  const { dir, file } = tempLedger();
  try {
    const lockPath = `${file}.lock`;
    fs.writeFileSync(lockPath, '999999\n');
    const old = new Date(Date.now() - 60_000);
    fs.utimesSync(lockPath, old, old);

    addEntry({ program: 'acme', title: 'After stale lock' }, { file });
    assert.equal(listEntries({ file }).length, 1);
    assert.equal(fs.existsSync(lockPath), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('loadLedger rejects invalid structures and normalizes top-level arrays', () => {
  const { dir, file } = tempLedger();
  try {
    assert.deepEqual(loadLedger(file), { version: 1, entries: [] });

    fs.writeFileSync(file, '');
    assert.deepEqual(loadLedger(file), { version: 1, entries: [] });

    const entries = [{ id: 'sub-1', program: 'acme', title: 'From array', status: 'draft' }];
    fs.writeFileSync(file, JSON.stringify(entries));
    assert.deepEqual(loadLedger(file), { version: 1, entries: entries });

    const standard = { version: 1, entries: entries, extra: true };
    fs.writeFileSync(file, JSON.stringify(standard));
    assert.deepEqual(loadLedger(file), { version: 1, entries: entries });

    const invalidValues = [
      { version: 1, entries: 'x' },
      { version: 1 },
      {},
      null,
      'a string',
      42,
    ];
    for (const value of invalidValues) {
      const raw = JSON.stringify(value);
      fs.writeFileSync(file, raw);
      assert.throws(
        () => loadLedger(file),
        (err) => err instanceof Error && /invalid ledger file/.test(err.message) && /entries array/.test(err.message),
        `expected invalid shape error for ${raw}`,
      );
      assert.throws(
        () => addEntry({ program: 'acme', title: 'Should not overwrite' }, { file }),
        /invalid ledger file/,
      );
      assert.equal(fs.readFileSync(file, 'utf8'), raw, 'invalid ledger must not be overwritten');
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('concurrent addEntry calls across processes do not lose updates', async () => {  const { dir, file } = tempLedger();
  try {
    const script = `
      import { addEntry } from ${JSON.stringify(ledgerModuleUrl)};
      const input = JSON.parse(process.env.PROOF_TEST_INPUT);
      addEntry({ program: 'acme', title: input.title }, { file: input.file });
    `;
    const spawnAdd = (title) =>
      new Promise((resolve, reject) => {
        const child = spawn(process.execPath, ['--input-type=module', '-e', script], {
          env: { ...process.env, PROOF_TEST_INPUT: JSON.stringify({ file, title }) },
          stdio: ['ignore', 'ignore', 'pipe'],
        });
        let stderr = '';
        child.stderr.on('data', (chunk) => {
          stderr += chunk;
        });
        child.on('error', reject);
        child.on('exit', (code) => {
          if (code === 0) resolve();
          else reject(new Error(`child process failed (${code}): ${stderr}`));
        });
      });

    const titles = Array.from({ length: 6 }, (_, i) => `concurrent-${i}`);
    await Promise.all(titles.map(spawnAdd));

    const entries = listEntries({ file });
    assert.equal(entries.length, titles.length);
    assert.deepEqual(entries.map((s) => s.title).sort(), [...titles].sort());
    assert.equal(new Set(entries.map((s) => s.id)).size, titles.length);
    assert.equal(fs.existsSync(`${file}.lock`), false);
    assert.deepEqual(fs.readdirSync(dir), ['ledger.json']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
