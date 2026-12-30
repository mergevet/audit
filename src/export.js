import { scoreVector, severityFromScore } from './cvss.js';

/**
 * Report export: render a finding report as JSON or Markdown, or POST it to
 * a webhook the user controls. No third-party submission flow is built in;
 * where a report goes after export is the user's decision.
 */
export const EXPORT_FORMATS = ['json', 'markdown', 'webhook'];

const SEVERITY_MAP = {
  none: 'none',
  info: 'none',
  informational: 'none',
  low: 'low',
  medium: 'medium',
  moderate: 'medium',
  high: 'high',
  critical: 'critical',
};

/** Normalize a report severity (any case, CVSS-style names) to a rating. */
const NUMERIC_SEVERITY_MAP = { 1: 'critical', 2: 'high', 3: 'medium', 4: 'low', 5: 'none' };

export function normalizeSeverity(severity) {
  const key = String(severity ?? '').trim().toLowerCase();
  if (Object.hasOwn(NUMERIC_SEVERITY_MAP, key)) return NUMERIC_SEVERITY_MAP[key];
  return Object.hasOwn(SEVERITY_MAP, key) ? SEVERITY_MAP[key] : 'medium';
}

function toText(value) {
  if (value === undefined || value === null) return '';
  if (Array.isArray(value)) return value.map((item) => String(item)).join('\n').trim();
  return String(value).trim();
}

function firstText(...values) {
  for (const value of values) {
    const text = toText(value);
    if (text) return text;
  }
  return '';
}

function validateWebhookUrl(raw) {
  const value = String(raw ?? '').trim();
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error(`webhook URL is invalid: ${value}`);
  }
  const loopback = ['localhost', '127.0.0.1', '::1', '[::1]'].includes(parsed.hostname.toLowerCase());
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && loopback)) {
    throw new Error(`webhook URL must be https (or http on loopback): ${value}`);
  }
  return value;
}

/**
 * Parse a credential file's text for report export.
 * - JSON object -> trimmed key/value object (webhookUrl/url, token aliases)
 * - a single http(s) URL line -> `{ webhookUrl }`
 * - any other single value -> `{ token }`
 */
export function parseCredentialText(text) {
  const raw = typeof text === 'string' ? text : text === undefined || text === null ? '' : String(text);
  const trimmed = raw.trim();
  if (!trimmed) return {};
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new Error('Invalid JSON credential text');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Credential JSON must be an object');
    }
    const result = {};
    const webhookUrl = firstText(parsed.webhookUrl, parsed.webhook_url, parsed.url);
    const token = firstText(parsed.token, parsed.apiToken, parsed.api_token);
    if (webhookUrl) result.webhookUrl = webhookUrl;
    if (token) result.token = token;
    return result;
  }
  const line = raw.split(/\r?\n/).map((item) => item.trim()).find(Boolean) || '';
  if (/^https?:\/\//i.test(line)) return { webhookUrl: line };
  return line ? { token: line } : {};
}

function deriveSeverityFromCvss(report = {}) {
  for (const value of [report.cvss_vector, report.cvss]) {
    const text = toText(value);
    if (!text) continue;
    try {
      return scoreVector(text).severity;
    } catch {
      if (/^\d+(?:\.\d+)?$/.test(text)) {
        try {
          return severityFromScore(Number(text));
        } catch {
          // Invalid score; try the next source.
        }
      }
    }
  }
  return '';
}

function resolveReportSeverity(report = {}) {
  const explicit = toText(report.severity);
  if (explicit) return explicit;
  return deriveSeverityFromCvss(report);
}

function markdownSection(title, value) {
  const text = toText(value);
  if (!text) return '';
  return `## ${title}\n\n${text}`;
}

/** Compose the Markdown body of a report from its structured fields. */
export function composeReportBody(report = {}) {
  if (typeof report.body === 'string' && report.body.trim()) return report.body;
  if (typeof report.vulnerability_information === 'string' && report.vulnerability_information.trim()) {
    return report.vulnerability_information;
  }
  return [
    markdownSection('Summary', report.summary),
    markdownSection('Asset', report.asset),
    markdownSection('Steps to Reproduce', report.steps),
    markdownSection('Impact', report.impact),
    markdownSection('Evidence', report.evidence),
    markdownSection('Root Cause', report.root_cause),
    markdownSection('CVSS Vector', toText(report.cvss_vector) || report.cvss),
    markdownSection('CWE', report.cwe),
    markdownSection('Remediation', report.remediation),
    markdownSection('References', report.references),
  ]
    .filter(Boolean)
    .join('\n\n');
}

/** Structured, transport-neutral view of a report for export. */
export function exportReportData(report = {}) {
  return {
    title: report.title || '',
    program: report.program || '',
    asset: report.asset || '',
    severity: normalizeSeverity(resolveReportSeverity(report)),
    cvss: report.cvss || '',
    cvss_vector: report.cvss_vector || '',
    cwe: report.cwe || '',
    summary: toText(report.summary),
    impact: toText(report.impact),
    body: composeReportBody(report),
    exported_at: new Date().toISOString(),
  };
}

/**
 * Build an export payload. `json` and `markdown` return `{ format, content }`
 * for the caller to write or print; `webhook` returns a POST request object
 * for a URL the user controls.
 */
export function buildExportPayload(format, report = {}, credentials = {}) {
  const name = String(format ?? '').trim().toLowerCase();
  if (!EXPORT_FORMATS.includes(name)) {
    throw new Error(`Unknown export format: ${format}. Supported formats: ${EXPORT_FORMATS.join(', ')}`);
  }
  const data = exportReportData(report);
  if (name === 'json') {
    return { format: name, content: `${JSON.stringify(data, null, 2)}\n` };
  }
  if (name === 'markdown') {
    const hasHeading = /^#\s+/.test(data.body.trimStart());
    const header = data.title && !hasHeading ? `# ${data.title}\n\n` : '';
    return { format: name, content: `${header}${data.body}\n` };
  }
  const rawWebhookUrl = credentials.webhookUrl || credentials.url;
  if (!rawWebhookUrl) {
    throw new Error('webhook export requires credentials.webhookUrl (or credentials.url)');
  }
  const headers = { 'Content-Type': 'application/json' };
  if (credentials.token) headers.Authorization = `Bearer ${credentials.token}`;
  return {
    format: name,
    url: validateWebhookUrl(rawWebhookUrl),
    method: 'POST',
    headers,
    body: data,
  };
}

/**
 * Export a report. JSON/Markdown resolve locally with no network access.
 * Webhook POSTs to the user's URL unless `dryRun` is set, in which case the
 * request that would be sent is returned instead.
 */
export async function exportReport({
  format = 'json',
  report = {},
  credentials = {},
  fetchImpl = fetch,
  dryRun = false,
} = {}) {
  const payload = buildExportPayload(format, report, credentials);
  if (payload.format !== 'webhook') {
    return { format: payload.format, dryRun: Boolean(dryRun), content: payload.content };
  }
  if (dryRun) {
    return { format: payload.format, dryRun: true, request: payload };
  }
  const res = await fetchImpl(payload.url, {
    method: payload.method,
    headers: payload.headers,
    body: JSON.stringify(payload.body),
  });
  const raw = typeof res.text === 'function' ? await res.text() : '';
  let response = null;
  if (raw) {
    try {
      response = JSON.parse(raw);
    } catch {
      response = raw;
    }
  }
  const ok = typeof res.ok === 'boolean' ? res.ok : res.status >= 200 && res.status < 300;
  if (!ok) {
    const snippet = raw.length > 500 ? `${raw.slice(0, 500)}...` : raw;
    const error = new Error(
      `webhook export failed with status ${res.status}${snippet ? `: ${snippet}` : ''}`,
    );
    error.format = payload.format;
    error.status = res.status;
    error.body = response;
    throw error;
  }
  return { format: payload.format, dryRun: false, status: res.status, response };
}
