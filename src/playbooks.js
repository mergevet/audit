/**
 * Curated audit playbooks (schema v2).
 *
 * A playbook is a compact, reproducible test recipe for one surface:
 * web, api, network, mobile, agent or mcp. Playbooks are stored as JSONL under
 * `packs/playbooks/*.jsonl` and are validated when loaded.
 *
 * Required fields:
 *   id, surface ("web"|"api"|"network"|"mobile"|"agent"|"mcp"),
 *   title, category, language (or "*"), preconditions, test_steps (string[]),
 *   payload_template, expected_signal, guard, trap, verification,
 *   evidence_requirements (string[]), fix_guidance,
 *   provenance { source }
 *
 * Optional fields: tags (string[]).
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const DEFAULT_PLAYBOOKS_DIR = path.join(REPO_ROOT, 'packs', 'playbooks');

export const SURFACES = ['web', 'api', 'network', 'mobile', 'agent', 'mcp'];

export const REQUIRED_PLAYBOOK_FIELDS = [
  'id',
  'surface',
  'title',
  'category',
  'language',
  'preconditions',
  'test_steps',
  'payload_template',
  'expected_signal',
  'guard',
  'trap',
  'verification',
  'evidence_requirements',
  'fix_guidance',
  'provenance',
];

const STRING_FIELDS = [
  'id',
  'surface',
  'title',
  'category',
  'language',
  'preconditions',
  'payload_template',
  'expected_signal',
  'guard',
  'trap',
  'verification',
  'fix_guidance',
];

const LIST_FIELDS = ['test_steps', 'evidence_requirements'];

const LANGUAGE_ALIASES = {
  js: 'javascript',
  jsx: 'javascript',
  javascript: 'javascript',
  ts: 'typescript',
  tsx: 'typescript',
  typescript: 'typescript',
  py: 'python',
  python: 'python',
  golang: 'go',
  go: 'go',
  rb: 'ruby',
  ruby: 'ruby',
  rs: 'rust',
  rust: 'rust',
  php: 'php',
  java: 'java',
  kt: 'kotlin',
  kotlin: 'kotlin',
  swift: 'swift',
  objc: 'objective-c',
  'objective-c': 'objective-c',
  csharp: 'c#',
  'c#': 'c#',
  cs: 'c#',
};

function fail(file, line, message) {
  throw new Error(`${file}:${line}: ${message}`);
}

function normalizeList(value, field, file, line) {
  if (typeof value === 'string') value = [value];
  if (!Array.isArray(value) || value.length === 0) {
    fail(file, line, `field "${field}" must be a non-empty array of strings`);
  }
  return value.map((item, index) => {
    if (typeof item !== 'string' || item.trim() === '') {
      fail(file, line, `field "${field}" item ${index} must be a non-empty string`);
    }
    return item.trim();
  });
}

function validatePlaybook(raw, file, line) {
  for (const field of REQUIRED_PLAYBOOK_FIELDS) {
    if (!(field in raw)) fail(file, line, `missing required field "${field}"`);
  }
  for (const field of STRING_FIELDS) {
    const value = raw[field];
    if (typeof value !== 'string' || value.trim() === '') {
      fail(file, line, `missing required field "${field}"`);
    }
  }
  const surface = raw.surface.trim().toLowerCase();
  if (!SURFACES.includes(surface)) {
    fail(file, line, `invalid surface "${raw.surface}" (expected one of ${SURFACES.join(', ')})`);
  }
  const lists = {};
  for (const field of LIST_FIELDS) {
    lists[field] = normalizeList(raw[field], field, file, line);
  }
  const prov = raw.provenance;
  if (!prov || typeof prov !== 'object' || Array.isArray(prov) || typeof prov.source !== 'string' || prov.source.trim() === '') {
    fail(file, line, 'field "provenance" must be an object with a non-empty "source"');
  }
  const out = {
    id: raw.id.trim(),
    surface,
    title: raw.title.trim(),
    category: raw.category.trim().toLowerCase(),
    language: raw.language.trim(),
    preconditions: raw.preconditions.trim(),
    test_steps: lists.test_steps,
    payload_template: raw.payload_template.trim(),
    expected_signal: raw.expected_signal.trim(),
    guard: raw.guard.trim(),
    trap: raw.trap.trim(),
    verification: raw.verification.trim(),
    evidence_requirements: lists.evidence_requirements,
    fix_guidance: raw.fix_guidance.trim(),
    provenance: { ...prov, source: prov.source.trim() },
  };
  if (raw.tags !== undefined) {
    if (!Array.isArray(raw.tags) || raw.tags.some((tag) => typeof tag !== 'string')) {
      fail(file, line, 'field "tags" must be an array of strings');
    }
    out.tags = raw.tags.map((tag) => tag.trim()).filter(Boolean);
  }
  return out;
}

/**
 * Load every `*.jsonl` file in dir (default: repo `packs/playbooks/`) and
 * return validated playbooks sorted by id. Malformed lines, missing fields,
 * invalid surfaces and duplicate ids throw with `file:line` in the message.
 */
export function loadPlaybooks(dir = DEFAULT_PLAYBOOKS_DIR) {
  const playbooksDir = dir ?? DEFAULT_PLAYBOOKS_DIR;
  if (!fs.existsSync(playbooksDir)) return [];
  const files = fs
    .readdirSync(playbooksDir)
    .filter((name) => name.endsWith('.jsonl'))
    .sort();

  const entries = [];
  const seen = new Map();
  for (const name of files) {
    const file = path.join(playbooksDir, name);
    const text = fs.readFileSync(file, 'utf8');
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i].trim();
      if (!line) continue;
      const lineNo = i + 1;
      let raw;
      try {
        raw = JSON.parse(line);
      } catch (err) {
        fail(file, lineNo, `invalid JSON: ${err.message}`);
      }
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        fail(file, lineNo, 'expected a JSON object');
      }
      const playbook = validatePlaybook(raw, file, lineNo);
      if (seen.has(playbook.id)) {
        fail(file, lineNo, `duplicate id "${playbook.id}" (first seen at ${seen.get(playbook.id)})`);
      }
      seen.set(playbook.id, `${file}:${lineNo}`);
      entries.push(playbook);
    }
  }
  entries.sort((a, b) => a.id.localeCompare(b.id));
  return entries;
}

function tokenize(text) {
  return String(text ?? '').toLowerCase().match(/[a-z0-9]+/g) ?? [];
}

function uniqueQueryTokens(query) {
  const tokens = new Set();
  for (const token of tokenize(query)) {
    if (token.length >= 2) tokens.add(token);
  }
  return [...tokens];
}

function toList(value) {
  if (value === undefined || value === null || value === '') return null;
  const raw = Array.isArray(value) ? value : String(value).split(',');
  const out = raw.map((item) => String(item).trim().toLowerCase()).filter(Boolean);
  return out.length > 0 ? out : null;
}

function normalizeLanguage(value) {
  const lang = String(value ?? '').trim().toLowerCase();
  if (!lang) return '';
  return LANGUAGE_ALIASES[lang] ?? lang;
}

function playbookFields(playbook) {
  const tags = Array.isArray(playbook.tags) ? playbook.tags.join(' ') : '';
  return [
    [4, `${playbook.id} ${playbook.title} ${playbook.category} ${playbook.surface} ${tags}`],
    [2, `${playbook.preconditions} ${playbook.expected_signal} ${playbook.guard} ${playbook.trap} ${playbook.verification}`],
    [
      1,
      `${(playbook.test_steps ?? []).join(' ')} ${playbook.payload_template ?? ''} ${
        playbook.fix_guidance ?? ''
      } ${(playbook.evidence_requirements ?? []).join(' ')}`,
    ],
  ];
}

function scorePlaybook(playbook, queryTokens, phrase) {
  if (queryTokens.length === 0) return 0;
  const fields = playbookFields(playbook).map(([weight, text]) => [weight, new Set(tokenize(text))]);
  let total = 0;
  for (const token of queryTokens) {
    let best = 0;
    for (const [weight, set] of fields) {
      if (set.has(token) && weight > best) best = weight;
    }
    total += best;
  }
  let score = total / (queryTokens.length * 4);
  if (phrase) {
    const haystack = `${playbook.id} ${playbook.title} ${playbook.category} ${playbook.surface} ${
      Array.isArray(playbook.tags) ? playbook.tags.join(' ') : ''
    }`.toLowerCase();
    if (haystack.includes(phrase)) score += 0.5;
  }
  return score;
}

/**
 * Filter and rank playbooks.
 *
 * filter: { surface?, category?, language?, query? }
 *   - surface/category/language accept a string, comma-separated list or array.
 *   - language "*" in an entry matches every requested language; filter
 *     language "*" means no language restriction.
 *   - query ranks by weighted token overlap and phrase bonus; entries with no
 *     overlap are dropped.
 *
 * options: { dir?, playbooks? } (playbooks allows passing a preloaded list or
 * a custom directory; a string options value is treated as dir).
 */
export function playbooksFor(filter = {}, options = {}) {
  const f = filter ?? {};
  const opts = typeof options === 'string' ? { dir: options } : options ?? {};
  const dir = opts.dir ?? f.dir ?? DEFAULT_PLAYBOOKS_DIR;
  const all = Array.isArray(opts.playbooks) ? opts.playbooks : loadPlaybooks(dir);

  const surfaces = toList(f.surface);
  const categories = toList(f.category);
  let languages = toList(f.language);
  if (languages && languages.includes('*')) languages = null;
  if (languages) languages = [...new Set(languages.map(normalizeLanguage).filter(Boolean))];

  const filtered = all.filter((playbook) => {
    if (surfaces && !surfaces.includes(String(playbook.surface ?? '').toLowerCase())) return false;
    if (categories && !categories.includes(String(playbook.category ?? '').toLowerCase())) return false;
    if (languages) {
      const entryLang = normalizeLanguage(playbook.language);
      if (entryLang !== '*' && !languages.includes(entryLang)) return false;
    }
    return true;
  });

  const query = String(f.query ?? '').trim();
  if (!query) {
    return filtered.slice().sort((a, b) => a.id.localeCompare(b.id));
  }
  const tokens = uniqueQueryTokens(query);
  if (tokens.length === 0) return [];
  const phrase = query.toLowerCase().replace(/\s+/g, ' ');
  const scored = filtered
    .map((playbook) => ({ playbook, score: scorePlaybook(playbook, tokens, phrase) }))
    .filter((item) => item.score > 0);
  scored.sort((a, b) => b.score - a.score || a.playbook.id.localeCompare(b.playbook.id));
  return scored.map((item) => item.playbook);
}

function asList(value) {
  if (Array.isArray(value)) return value;
  if (value === undefined || value === null || value === '') return [];
  return [String(value)];
}

/** Render a playbook as readable markdown for prompts, reports or review. */
export function formatPlaybook(playbook) {
  if (!playbook || typeof playbook !== 'object' || Array.isArray(playbook)) {
    throw new Error('formatPlaybook requires a playbook object');
  }
  const lines = [];
  lines.push(`# ${playbook.title ?? playbook.id ?? 'Playbook'} [${playbook.id ?? 'unknown'}]`);
  lines.push(`Surface: ${playbook.surface ?? '*'}`);
  lines.push(`Category: ${playbook.category ?? 'uncategorized'}`);
  lines.push(`Language: ${playbook.language ?? '*'}`);
  if (Array.isArray(playbook.tags) && playbook.tags.length > 0) {
    lines.push(`Tags: ${playbook.tags.join(', ')}`);
  }
  lines.push('');
  lines.push(`Preconditions: ${playbook.preconditions ?? ''}`);
  lines.push('');
  lines.push('Test steps:');
  const steps = asList(playbook.test_steps);
  if (steps.length === 0) lines.push('1. (none)');
  steps.forEach((step, index) => lines.push(`${index + 1}. ${step}`));
  lines.push('');
  lines.push('Payload template:');
  lines.push(String(playbook.payload_template ?? ''));
  lines.push('');
  lines.push(`Expected signal: ${playbook.expected_signal ?? ''}`);
  lines.push('');
  lines.push(`Guard: ${playbook.guard ?? ''}`);
  lines.push('');
  lines.push(`Trap: ${playbook.trap ?? ''}`);
  lines.push('');
  lines.push(`Verification: ${playbook.verification ?? ''}`);
  lines.push('');
  lines.push('Evidence requirements:');
  const evidence = asList(playbook.evidence_requirements);
  if (evidence.length === 0) lines.push('- (none)');
  evidence.forEach((item) => lines.push(`- ${item}`));
  lines.push('');
  lines.push(`Fix guidance: ${playbook.fix_guidance ?? ''}`);
  lines.push('');
  const prov = playbook.provenance;
  if (prov && typeof prov === 'object') {
    const extra = Object.entries(prov)
      .filter(([key, value]) => key !== 'source' && value !== undefined && value !== null && value !== '')
      .map(([key, value]) => `${key}=${typeof value === 'string' ? value : JSON.stringify(value)}`)
      .join(', ');
    lines.push(`Provenance: ${prov.source ?? 'unknown'}${extra ? ` (${extra})` : ''}`);
  }
  return lines.join('\n');
}
