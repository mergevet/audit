import { readFileSync, readdirSync, statSync } from 'node:fs';
import { basename, extname, join, resolve } from 'node:path';

const TOKEN_RE = /[a-z0-9]+/g;
const MIN_TOKEN_LENGTH = 2;

// Short, conservative English stopword list. Words that carry signal in
// security reports (e.g. "not", "no", "only") are intentionally kept.
const STOPWORDS = new Set([
  'a', 'an', 'and', 'are', 'as', 'at', 'be', 'been', 'but', 'by', 'can', 'could',
  'do', 'does', 'for', 'from', 'had', 'has', 'have', 'in', 'into', 'is', 'it',
  'its', 'may', 'might', 'must', 'of', 'on', 'or', 'our', 'per', 'should', 'so',
  'such', 'than', 'that', 'the', 'their', 'them', 'then', 'there', 'these',
  'they', 'this', 'those', 'to', 'was', 'we', 'were', 'when', 'where', 'which',
  'while', 'who', 'will', 'with', 'would', 'you', 'your',
]);

const DRAFT_FIELDS = ['title', 'program', 'asset', 'summary', 'impact', 'root_cause', 'steps', 'evidence', 'cwe', 'text'];

/** Lowercase alphanumeric tokens, dropping stopwords and 1-char tokens. */
export function tokens(text) {
  const out = [];
  for (const tok of String(text ?? '').toLowerCase().match(TOKEN_RE) ?? []) {
    if (tok.length < MIN_TOKEN_LENGTH || STOPWORDS.has(tok)) continue;
    out.push(tok);
  }
  return out;
}

function toTokenSet(value) {
  if (value instanceof Set) return value;
  if (Array.isArray(value)) return new Set(value.map((tok) => String(tok).toLowerCase()));
  if (typeof value === 'string') return new Set(tokens(value));
  return new Set();
}

/**
 * Combined token similarity in 0..1:
 *   0.5 * Jaccard(A, B) + 0.5 * containment(smaller set in larger set).
 * Returns 0 when either side is empty. Deterministic and offline.
 */
export function similarity(a, b) {
  const setA = toTokenSet(a);
  const setB = toTokenSet(b);
  if (setA.size === 0 || setB.size === 0) return 0;
  let inter = 0;
  for (const tok of setA) {
    if (setB.has(tok)) inter += 1;
  }
  if (inter === 0) return 0;
  const union = setA.size + setB.size - inter;
  const jaccard = inter / union;
  const containment = inter / Math.min(setA.size, setB.size);
  return 0.5 * jaccard + 0.5 * containment;
}

function round4(value) {
  return Math.round((value + Number.EPSILON) * 1e4) / 1e4;
}

function textOf(value) {
  if (value === undefined || value === null) return '';
  if (Array.isArray(value)) {
    return value
      .map((item) => (typeof item === 'string' ? item : JSON.stringify(item)))
      .filter(Boolean)
      .join('\n');
  }
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

function firstLineTitle(text) {
  const h1 = String(text ?? '').match(/^\s*#\s+(.+?)\s*#*\s*$/m);
  if (h1) return h1[1].trim();
  for (const line of String(text ?? '').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed) return trimmed;
  }
  return '';
}

/** Normalize any raw corpus record to { id, title, program?, asset?, summary?, text, source? }. */
export function normalizeEntry(entry, fallback = {}) {
  const raw = entry && typeof entry === 'object' && !Array.isArray(entry) ? entry : { text: String(entry ?? '') };
  const text = textOf(raw.text ?? raw.body ?? raw.description ?? raw.content ?? raw.summary ?? '');
  const id = raw.id ?? raw._id ?? raw.slug ?? fallback.id ?? '';
  let title = textOf(raw.title ?? raw.name ?? '').trim();
  if (!title) title = firstLineTitle(text);
  const out = {
    id: String(id),
    title,
    text,
  };
  const program = textOf(raw.program ?? '').trim();
  const asset = textOf(raw.asset ?? '').trim();
  const summary = textOf(raw.summary ?? '').trim();
  const source = textOf(raw.source ?? fallback.source ?? '').trim();
  if (program) out.program = program;
  if (asset) out.asset = asset;
  if (summary) out.summary = summary;
  if (source) out.source = source;
  return out;
}

function loadJson(content, filename) {
  let parsed;
  try {
    parsed = JSON.parse(content);
  } catch {
    return [];
  }
  let list;
  let isList = false;
  if (Array.isArray(parsed)) {
    list = parsed;
    isList = true;
  } else if (parsed && typeof parsed === 'object' && Array.isArray(parsed.reports)) {
    list = parsed.reports;
    isList = true;
  } else if (parsed && typeof parsed === 'object') {
    list = [parsed];
  } else {
    return [];
  }
  return list.map((item, index) => {
    const fallbackId = isList ? `${filename}#${index + 1}` : filename;
    return normalizeEntry(item, { id: fallbackId, source: filename });
  });
}

function loadJsonl(content, filename) {
  const out = [];
  const lines = String(content).split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].trim();
    if (!line) continue;
    let parsed;
    try {
      parsed = JSON.parse(line);
    } catch {
      continue;
    }
    if (!parsed || typeof parsed !== 'object') continue;
    out.push(normalizeEntry(parsed, { id: `${filename}:${i + 1}`, source: filename }));
  }
  return out;
}

function loadMarkdown(content, filename) {
  return [{
    id: filename,
    title: firstLineTitle(content) || filename,
    text: content,
    source: filename,
  }];
}

function loadFile(file) {
  const ext = extname(file).toLowerCase();
  const name = basename(file);
  let content;
  try {
    content = readFileSync(file, 'utf8');
  } catch {
    return [];
  }
  if (ext === '.json') return loadJson(content, name);
  if (ext === '.jsonl') return loadJsonl(content, name);
  if (ext === '.md' || ext === '.markdown') return loadMarkdown(content, name);
  return [];
}

function loadDirectory(dir) {
  let names;
  try {
    names = readdirSync(dir);
  } catch {
    return [];
  }
  names.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const out = [];
  for (const name of names) {
    const full = join(dir, name);
    let stats;
    try {
      stats = statSync(full);
    } catch {
      continue;
    }
    if (stats.isDirectory()) out.push(...loadDirectory(full));
    else if (stats.isFile()) out.push(...loadFile(full));
  }
  return out;
}

/**
 * Load a dedupe corpus from an array of report objects, a file path, or a
 * directory (recursive, sorted by name). Supports .json (array or
 * { reports: [] }), .jsonl (one object per line) and .md/.markdown.
 * Unreadable or malformed files are ignored.
 */
export function loadCorpus(input) {
  if (Array.isArray(input)) {
    return input.map((entry, index) => normalizeEntry(entry, { id: `report-${index + 1}` }));
  }
  if (typeof input !== 'string' || !input.trim()) return [];
  const root = resolve(input);
  let stats;
  try {
    stats = statSync(root);
  } catch {
    return [];
  }
  if (stats.isDirectory()) return loadDirectory(root);
  if (stats.isFile()) return loadFile(root);
  return [];
}

/**
 * Flatten a report draft (object) or string to searchable text. The title is
 * included twice so it carries extra weight in body-scoring as well.
 */
export function draftToText(draftOrString) {
  if (draftOrString === undefined || draftOrString === null) return '';
  if (typeof draftOrString === 'string') return draftOrString;
  const draft = typeof draftOrString === 'object' ? draftOrString : { text: String(draftOrString) };
  const parts = [];
  const title = textOf(draft.title ?? '').trim();
  if (title) {
    parts.push(title);
    parts.push(title);
  }
  for (const field of DRAFT_FIELDS) {
    if (field === 'title') continue;
    const value = textOf(draft[field] ?? '').trim();
    if (value) parts.push(value);
  }
  return parts.join('\n');
}

function compareIds(a, b) {
  const idA = String(a ?? '');
  const idB = String(b ?? '');
  return idA < idB ? -1 : idA > idB ? 1 : 0;
}

/**
 * Rank existing corpus entries against a draft query.
 * Score = 0.6 * similarity(query title, entry title)
 *       + 0.4 * similarity(query body, entry text) when a query title exists,
 * else plain similarity on the full text. Scores are rounded to 4 decimals;
 * results below `threshold` are dropped, sorted desc then id asc.
 */
export function findDuplicates(query, corpus, { top = 5, threshold = 0.3 } = {}) {
  const entries = (Array.isArray(corpus) ? corpus : []).map((entry, index) => normalizeEntry(entry, { id: `entry-${index + 1}` }));
  const isObjectQuery = query !== null && typeof query === 'object';
  const queryTitle = isObjectQuery ? textOf(query.title ?? '').trim() : '';
  const queryBody = isObjectQuery ? draftToText(query) : String(query ?? '');
  const titleTokens = queryTitle ? new Set(tokens(queryTitle)) : null;
  const bodyTokens = new Set(tokens(queryBody));

  const results = [];
  for (const entry of entries) {
    const entryBodyTokens = new Set(tokens(entry.text || entry.title));
    let score;
    if (titleTokens && titleTokens.size > 0) {
      const entryTitleTokens = new Set(tokens(entry.title));
      score = 0.6 * similarity(titleTokens, entryTitleTokens) + 0.4 * similarity(bodyTokens, entryBodyTokens);
    } else {
      score = similarity(bodyTokens, entryBodyTokens);
    }
    const rounded = round4(score);
    if (rounded >= threshold) results.push({ score: rounded, entry });
  }
  results.sort((x, y) => y.score - x.score || compareIds(x.entry.id, y.entry.id));
  const max = Number.isFinite(Number(top)) && Number(top) > 0 ? Math.floor(Number(top)) : 5;
  return results.slice(0, max);
}

/** Thin wrapper over MergeVetClient#dedupeAdvisory. */
export async function checkWithMergeVet(client, payload) {
  if (!client || typeof client.dedupeAdvisory !== 'function') {
    throw new Error('checkWithMergeVet requires a client with dedupeAdvisory(payload)');
  }
  return client.dedupeAdvisory(payload);
}

/**
 * Best-effort online duplicate check backed by a web-search client. Never throws:
 * a missing client, empty query, rejected search or unexpected payload all
 * resolve to `{ ok: false, error, matches: [] }`.
 */
export async function checkOnlineSearch({ query = '', search, limit = 5, timeoutMs } = {}) {
  if (!search || typeof search.search !== 'function') {
    return { ok: false, error: 'web search is not configured', matches: [] };
  }
  const queryText = String(query ?? '');
  if (!queryText.trim()) {
    return { ok: false, error: 'query is required', matches: [] };
  }
  const n = Number(limit);
  const safeLimit = Number.isFinite(n) && n > 0 ? Math.floor(n) : 5;
  try {
    const options = { limit: safeLimit };
    if (timeoutMs !== undefined) options.timeoutMs = timeoutMs;
    const payload = await search.search(queryText, options);
    const results = Array.isArray(payload?.results) ? payload.results : [];
    const matches = [];
    for (const item of results) {
      if (!item || typeof item !== 'object') continue;
      const title = String(item.title ?? '');
      const url = String(item.url ?? '');
      if (!title && !url) continue;
      const match = {
        title,
        url,
        snippet: String(item.snippet ?? item.description ?? ''),
      };
      if (item.published_at) match.published_at = String(item.published_at);
      matches.push(match);
      if (matches.length >= safeLimit) break;
    }
    return { ok: true, matches };
  } catch (err) {
    return { ok: false, error: err?.message || String(err), matches: [] };
  }
}
