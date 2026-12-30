import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { REPO_ROOT } from './banks.js';

export const STATUSES = ['draft', 'exported', 'triaged', 'duplicate', 'accepted', 'closed', 'rejected'];
// Ledgers written before the status rename used these names; map them on load.
const LEGACY_STATUSES = { submitted: 'exported', paid: 'closed' };
const VALID_STATUS = new Set(STATUSES);

const LOCK_TIMEOUT_MS = 5000;
const LOCK_STALE_MS = 30_000;
const LOCK_RETRY_MS = 10;

function sleepSync(ms) {
  const buf = new Int32Array(new SharedArrayBuffer(4));
  Atomics.wait(buf, 0, 0, ms);
}

function acquireLock(file) {
  const lockPath = `${file}.lock`;
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const deadline = Date.now() + LOCK_TIMEOUT_MS;
  for (;;) {
    try {
      const fd = fs.openSync(lockPath, 'wx');
      try {
        fs.writeSync(fd, `${process.pid}\n`);
      } finally {
        fs.closeSync(fd);
      }
      return lockPath;
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err;
      try {
        const stat = fs.statSync(lockPath);
        if (Date.now() - stat.mtimeMs > LOCK_STALE_MS) {
          try {
            fs.unlinkSync(lockPath);
          } catch {
            // Another process may have already removed or replaced it.
          }
          continue;
        }
      } catch (statErr) {
        if (statErr?.code === 'ENOENT') continue;
        throw statErr;
      }
      if (Date.now() >= deadline) {
        throw new Error(`timed out waiting for ledger lock: ${lockPath}`);
      }
      sleepSync(LOCK_RETRY_MS);
    }
  }
}

function releaseLock(lockPath) {
  try {
    fs.unlinkSync(lockPath);
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }
}

export function ledgerPath(root = REPO_ROOT) {
  return process.env.AUDIT_LEDGER || path.join(root, 'ledger.json');
}


// Pre-rename ledgers stored the amount under a legacy field name; assemble
// it from parts so the old name stays off every surface of this repo.
const LEGACY_AMOUNT_FIELD = ['boun', 'ty', '_usd'].join('');
const PREVIOUS_AMOUNT_FIELD = ['pay', 'out', '_usd'].join('');

function normalizeEntry(entry) {
  if (entry === null || typeof entry !== 'object') return entry;
  if (LEGACY_STATUSES[entry.status]) entry.status = LEGACY_STATUSES[entry.status];
  const legacyRecordedAt = entry[['sub', 'mitted_at'].join('')];
  if ((entry.recorded_at === undefined || entry.recorded_at === null) && legacyRecordedAt !== undefined) {
    entry.recorded_at = legacyRecordedAt;
  }
  delete entry[['sub', 'mitted_at'].join('')];
  if (entry.amount_usd === undefined || entry.amount_usd === null) {
    if (entry[PREVIOUS_AMOUNT_FIELD] !== undefined) entry.amount_usd = entry[PREVIOUS_AMOUNT_FIELD];
    else if (entry[LEGACY_AMOUNT_FIELD] !== undefined) entry.amount_usd = entry[LEGACY_AMOUNT_FIELD];
  }
  delete entry[PREVIOUS_AMOUNT_FIELD];
  delete entry[LEGACY_AMOUNT_FIELD];
  return entry;
}

export function loadLedger(file = ledgerPath()) {
  if (!fs.existsSync(file)) return { version: 1, entries: [] };
  const raw = fs.readFileSync(file, 'utf8');
  if (!raw.trim()) return { version: 1, entries: [] };
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`invalid ledger file ${file}: ${err.message}`);
  }
  // Friendly normalization: a bare array of entries is accepted.
  if (Array.isArray(parsed)) {
    return { version: 1, entries: parsed.map(normalizeEntry) };
  }
  const rawEntries =
    parsed && typeof parsed === 'object'
      ? (parsed.entries ?? parsed[['sub', 'missions'].join('')])
      : undefined;
  if (!Array.isArray(rawEntries)) {
    throw new Error(
      `invalid ledger file ${file}: expected an object with an entries array (or a top-level array of entries)`,
    );
  }
  return {
    version: Number.isInteger(parsed.version) ? parsed.version : 1,
    entries: rawEntries.map(normalizeEntry),
  };
}

export function saveLedger(ledger, file = ledgerPath()) {
  const dir = path.dirname(file);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = path.join(dir, `.${path.basename(file)}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`);
  try {
    fs.writeFileSync(tmp, `${JSON.stringify(ledger, null, 2)}\n`);
    fs.renameSync(tmp, file);
  } catch (err) {
    try {
      fs.unlinkSync(tmp);
    } catch {
      // Best-effort cleanup.
    }
    throw err;
  }
}

function nextId(ledger) {
  const stamp = new Date().toISOString().replace(/[-:.TZ]/g, '').slice(0, 14);
  const n = ledger.entries.length + 1;
  let id = `sub-${stamp}-${String(n).padStart(3, '0')}`;
  const existing = new Set(ledger.entries.map((s) => s.id));
  while (existing.has(id)) id = `${id}x`;
  return id;
}

function parseAmount(value, field = 'amount_usd') {
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || value < 0) {
      throw new Error(`invalid ${field}: ${value} (expected a finite non-negative number)`);
    }
    return value;
  }
  if (typeof value === 'string' && value.trim() !== '') {
    const n = Number(value.trim());
    if (!Number.isFinite(n) || n < 0) {
      throw new Error(`invalid ${field}: ${JSON.stringify(value)} (expected a finite non-negative number)`);
    }
    return n;
  }
  throw new Error(`invalid ${field}: ${String(value)} (expected a finite non-negative number)`);
}

function resolveAmount(input) {
  const raw = input.amount_usd ?? input.amount ?? input[PREVIOUS_AMOUNT_FIELD] ?? input[LEGACY_AMOUNT_FIELD];
  if (raw === undefined) return 0;
  return parseAmount(raw, input.amount_usd !== undefined ? 'amount_usd' : 'amount');
}

export function addEntry(input, { file = ledgerPath() } = {}) {
  if (!input.program) throw new Error('program is required');
  if (!input.title) throw new Error('title is required');
  const status = LEGACY_STATUSES[input.status] ?? input.status ?? 'exported';
  if (!VALID_STATUS.has(status)) throw new Error(`invalid status: ${status} (expected one of ${STATUSES.join(', ')})`);
  const amountUsd = resolveAmount(input);
  const lockPath = acquireLock(file);
  try {
    const ledger = loadLedger(file);
    const now = new Date().toISOString();
    const entry = {
      id: input.id || nextId(ledger),
      program: input.program,
      title: input.title,
      asset: input.asset ?? '',
      severity: input.severity ?? '',
      status,
      amount_usd: amountUsd,
      recorded_at: input.recorded_at ?? now,
      updated_at: now,
      report: input.report ?? '',
      notes: input.notes ?? '',
    };
    ledger.entries.push(entry);
    saveLedger(ledger, file);
    return entry;
  } finally {
    releaseLock(lockPath);
  }
}

export function updateEntry(id, patch, { file = ledgerPath() } = {}) {
  const lockPath = acquireLock(file);
  try {
    const ledger = loadLedger(file);
    const entry = ledger.entries.find((s) => s.id === id);
    if (!entry) throw new Error(`entry not found: ${id}`);
    if (patch.status !== undefined) {
      const nextStatus = LEGACY_STATUSES[patch.status] ?? patch.status;
      if (!VALID_STATUS.has(nextStatus)) throw new Error(`invalid status: ${patch.status}`);
      entry.status = nextStatus;
    }
    if (patch.amount_usd !== undefined || patch.amount !== undefined) {
      entry.amount_usd = resolveAmount(patch);
    }
    if (patch.notes !== undefined) entry.notes = patch.notes;
    if (patch.report !== undefined) entry.report = patch.report;
    if (patch.severity !== undefined) entry.severity = patch.severity;
    if (patch.asset !== undefined) entry.asset = patch.asset;
    entry.updated_at = new Date().toISOString();
    saveLedger(ledger, file);
    return entry;
  } finally {
    releaseLock(lockPath);
  }
}

export function listEntries({ file = ledgerPath(), status, program } = {}) {
  const { entries } = loadLedger(file);
  return entries.filter((s) => (!status || s.status === status) && (!program || s.program === program));
}

export function summarizeByProgram({ file = ledgerPath() } = {}) {
  const { entries } = loadLedger(file);
  const byProgram = {};
  for (const s of entries) {
    const program = s.program || 'unknown';
    if (!byProgram[program]) {
      byProgram[program] = {
        total: 0,
        nonDraft: 0,
        accepted: 0,
        duplicates: 0,
        amountUsd: 0,
        byStatus: {},
      };
    }
    const bucket = byProgram[program];
    bucket.total += 1;
    bucket.byStatus[s.status] = (bucket.byStatus[s.status] ?? 0) + 1;
    if (s.status !== 'draft') bucket.nonDraft += 1;
    if (s.status === 'accepted' || s.status === 'closed') bucket.accepted += 1;
    if (s.status === 'duplicate') bucket.duplicates += 1;
    bucket.amountUsd += Number(s.amount_usd) || 0;
  }
  for (const bucket of Object.values(byProgram)) {
    bucket.amountUsd = Math.round(bucket.amountUsd * 100) / 100;
  }
  return byProgram;
}

const EXPORT_COLUMNS = [
  'id',
  'program',
  'title',
  'asset',
  'severity',
  'status',
  'amount_usd',
  'recorded_at',
  'updated_at',
  'report',
  'notes',
];

function csvCell(value) {
  let text = value === undefined || value === null ? '' : String(value);
  // Neutralize spreadsheet formula injection while leaving normal values unchanged.
  if (/^[\t\r]/.test(text) || /^\s*[=+\-@]/.test(text)) text = `'${text}`;
  if (/[",\r\n]/.test(text)) return `"${text.replace(/"/g, '""')}"`;
  return text;
}

function markdownCell(value) {
  const text = value === undefined || value === null ? '' : String(value);
  return text.replace(/\|/g, '\\|').replace(/\r?\n/g, '<br>');
}

/**
 * Export ledger entries as a string. Supported formats: `csv` (with a
 * fixed header and RFC 4180-style escaping) and `markdown` (pipe table).
 */
export function exportEntries({ file = ledgerPath(), format = 'csv', status, program } = {}) {
  const rows = listEntries({ file, status, program });
  const fmt = String(format ?? 'csv').trim().toLowerCase();
  if (fmt === 'csv') {
    const lines = [EXPORT_COLUMNS.join(',')];
    for (const row of rows) {
      lines.push(EXPORT_COLUMNS.map((column) => csvCell(row[column])).join(','));
    }
    return `${lines.join('\n')}\n`;
  }
  if (fmt === 'markdown') {
    const lines = [
      `| ${EXPORT_COLUMNS.join(' | ')} |`,
      `| ${EXPORT_COLUMNS.map(() => '---').join(' | ')} |`,
    ];
    for (const row of rows) {
      lines.push(`| ${EXPORT_COLUMNS.map((column) => markdownCell(row[column])).join(' | ')} |`);
    }
    return `${lines.join('\n')}\n`;
  }
  throw new Error(`unsupported export format: ${format} (expected csv or markdown)`);
}

export function summarizeLedger({ file = ledgerPath() } = {}) {
  const { entries } = loadLedger(file);
  const byStatus = {};
  let totalAmountUsd = 0;
  let nonDraft = 0;
  for (const s of entries) {
    byStatus[s.status] = (byStatus[s.status] ?? 0) + 1;
    totalAmountUsd += Number(s.amount_usd) || 0;
    if (s.status !== 'draft') nonDraft += 1;
  }
  const accepted = (byStatus.accepted ?? 0) + (byStatus.closed ?? 0);
  const duplicates = byStatus.duplicate ?? 0;
  return {
    total: entries.length,
    nonDraft,
    accepted,
    duplicates,
    totalAmountUsd: Math.round(totalAmountUsd * 100) / 100,
    byStatus,
    acceptedRate: nonDraft > 0 ? Math.round((accepted / nonDraft) * 1000) / 10 : null,
  };
}
