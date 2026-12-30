import fs from 'node:fs';
import path from 'node:path';
import { REPO_ROOT } from './banks.js';
import { SEVERITIES, scoreVector } from './cvss.js';

export const DEFAULT_TEMPLATE = path.join(REPO_ROOT, 'templates', 'report.md');

export const REPORT_FORMATS = ['markdown', 'export'];

const FORMAT_TEMPLATES = {
  markdown: DEFAULT_TEMPLATE,
  export: path.join(REPO_ROOT, 'templates', 'report-export.md'),
};

const VALID_SEVERITY = new Set(SEVERITIES.map((s) => s.toLowerCase()));

const DEFAULTS = {
  title: '',
  program: '',
  asset: '',
  severity: 'Medium',
  cvss: '',
  cvss_vector: '',
  cwe: '',
  status: 'draft',
  date: new Date().toISOString().slice(0, 10),
  researcher: '',
  summary: '',
  steps: '',
  evidence: '',
  impact: '',
  root_cause: '',
  remediation: '',
  references: '',
  pattern_ids: '',
};

export function loadTemplate(templatePath = DEFAULT_TEMPLATE) {
  return fs.readFileSync(templatePath, 'utf8');
}

export function templateForFormat(format = 'markdown') {
  const key = String(format ?? 'markdown').trim().toLowerCase();
  const templatePath = FORMAT_TEMPLATES[key];
  if (!templatePath) {
    throw new Error(`unsupported report format: ${format} (expected one of ${REPORT_FORMATS.join(', ')})`);
  }
  return templatePath;
}

/**
 * Normalize report variables: join `*_ids` arrays, compute `cvss` from
 * `cvss_vector` when not explicitly provided, and derive `severity` from the
 * score when neither severity nor an explicit one is set.
 */
export function enrichDraft(draft = {}) {
  const vars = { ...(draft ?? {}) };
  for (const key of Object.keys(vars)) {
    if (key.endsWith('_ids') && Array.isArray(vars[key])) vars[key] = vars[key].join(', ');
  }
  const rawVector = typeof vars.cvss_vector === 'string' ? vars.cvss_vector.trim() : vars.cvss_vector;
  if (rawVector) {
    const scored = scoreVector(String(rawVector));
    vars.cvss_vector = scored.vector;
    if (vars.cvss === undefined || vars.cvss === null || String(vars.cvss).trim() === '') {
      vars.cvss = `${scored.baseScore.toFixed(1)} (${scored.severity})`;
    }
    if (vars.severity === undefined || vars.severity === null || String(vars.severity).trim() === '') {
      vars.severity = scored.severity;
    }
  }
  return vars;
}

/** Replace {{key}} placeholders; arrays become newline-joined lists. */
export function renderReport(template, vars) {
  const merged = { ...DEFAULTS, ...enrichDraft(vars) };
  if (merged.severity === undefined || merged.severity === null || String(merged.severity).trim() === '') {
    merged.severity = DEFAULTS.severity;
  }
  return template.replace(/\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g, (_match, key) => {
    const value = merged[key];
    if (value === undefined || value === null) return '';
    if (Array.isArray(value)) return value.map((v) => String(v)).join('\n');
    return String(value);
  });
}

export function renderReportFromDraft(draft, { templatePath = DEFAULT_TEMPLATE } = {}) {
  const template = loadTemplate(templatePath);
  return renderReport(template, draft ?? {});
}

export function renderFormattedReport(draft, format = 'markdown', { templatePath } = {}) {
  const fallback = templateForFormat(format);
  return renderReportFromDraft(draft, { templatePath: templatePath ?? fallback });
}

export function skeletonDraft({ slug, program = '', title = '' } = {}) {
  return {
    slug: slug || 'report-slug',
    title: title || '',
    program,
    asset: '',
    severity: '',
    cvss: '',
    cvss_vector: '',
    cwe: '',
    status: 'draft',
    date: new Date().toISOString().slice(0, 10),
    researcher: '',
    summary: '',
    steps: ['1. ', '2. ', '3. '],
    evidence: '',
    impact: '',
    root_cause: '',
    remediation: '',
    references: '',
    pattern_ids: [],
  };
}

export function validateDraft(draft) {
  const warnings = [];
  const d = draft ?? {};
  const required = ['title', 'program', 'asset', 'severity', 'summary', 'steps', 'impact'];
  for (const field of required) {
    const value = d[field];
    const empty = value === undefined || value === null || (Array.isArray(value) ? value.length === 0 : String(value).trim() === '');
    if (empty) warnings.push(`missing field: ${field}`);
  }

  const severity = d.severity;
  if (severity !== undefined && severity !== null && String(severity).trim() !== '') {
    if (!VALID_SEVERITY.has(String(severity).trim().toLowerCase())) {
      warnings.push(`invalid severity: ${severity} (expected one of ${SEVERITIES.join(', ')})`);
    }
  }

  const steps = Array.isArray(d.steps) ? d.steps : String(d.steps ?? '').split(/\r?\n/);
  const nonEmptySteps = steps.filter((item) => String(item ?? '').trim() !== '');
  if (nonEmptySteps.length < 2) {
    warnings.push('too few steps: provide at least 2 non-empty steps');
  }

  if (d.cvss_vector !== undefined && d.cvss_vector !== null && String(d.cvss_vector).trim() !== '') {
    try {
      scoreVector(String(d.cvss_vector).trim());
    } catch (err) {
      warnings.push(`invalid cvss_vector: ${err.message}`);
    }
  }

  return warnings;
}
