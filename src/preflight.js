/**
 * Report preflight quality gate.
 *
 * Runs a small set of checks before a report is exported or shared:
 *   1. cleanliness  - final body/title/impact are free of template
 *                     artifacts, placeholders and duplicate sections
 *   2. scope        - report asset is inside the saved program's scope
 *   3. duplicates   - local corpus similarity + optional online web search
 *
 * Zero runtime dependencies; network access only happens in the optional
 * online duplicate check (injectable for tests). No function throws on
 * malformed reports/inputs where a warning result is more useful.
 */

import { checkOnlineSearch, findDuplicates, loadCorpus } from './dedupe.js';
import { matchScope } from './scope.js';
import { normalizeSeverity } from './export.js';
import { scoreVector, severityFromScore } from './cvss.js';

const TITLE_MAX = 200;
const VALID_SEVERITIES = new Set([
  'none',
  'info',
  'informational',
  'low',
  'medium',
  'moderate',
  'high',
  'critical',
]);
// Placeholders emitted by the bundled report templates. Restricting the check
// to these avoids flagging literal SSTI proof strings such as {{7*7}}.
const TEMPLATE_PLACEHOLDERS = new Set([
  'asset',
  'cvss',
  'cvss_vector',
  'cwe',
  'date',
  'evidence',
  'impact',
  'program',
  'references',
  'remediation',
  'researcher',
  'root_cause',
  'severity',
  'steps',
  'summary',
  'title',
]);

function hasTemplatePlaceholder(value) {
  const re = /\{\{\s*([a-z_][a-z0-9_]*)\s*\}\}/gi;
  let match;
  while ((match = re.exec(String(value ?? ''))) !== null) {
    if (TEMPLATE_PLACEHOLDERS.has(match[1].toLowerCase())) return true;
  }
  return false;
}

function reportSeverity(report) {
  const explicit = toText(report?.severity);
  if (explicit) return normalizeSeverity(explicit);
  for (const value of [report?.cvss_vector, report?.cvss]) {
    const text = toText(value);
    if (!text) continue;
    try {
      return String(scoreVector(text).severity).toLowerCase();
    } catch {
      if (/^\d+(?:\.\d+)?$/.test(text)) {
        try {
          return String(severityFromScore(Number(text))).toLowerCase();
        } catch {
          // Try the next CVSS source.
        }
      }
    }
  }
  return 'medium';
}

function toText(value) {
  if (value === undefined || value === null) return '';
  if (Array.isArray(value)) return value.map((item) => String(item)).join('\n').trim();
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value).trim();
}

function issue(level, code, message) {
  return { level, code, message };
}

function result(name, issues, passMessage) {
  const list = Array.isArray(issues) ? issues : [];
  const fails = list.filter((item) => item.level === 'fail');
  const warns = list.filter((item) => item.level === 'warn');
  let status = 'pass';
  if (fails.length > 0) status = 'fail';
  else if (warns.length > 0) status = 'warn';
  let message = passMessage;
  if (status === 'fail') message = `${fails.length} issue(s): ${fails[0].message}`;
  else if (status === 'warn') message = `${warns.length} warning(s): ${warns[0].message}`;
  return { name, status, message: message ?? status, issues: list };
}

function markdownSection(title, value) {
  const text = toText(value);
  if (!text) return '';
  return `## ${title}\n\n${text}`;
}

function composeBody(report = {}) {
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
    markdownSection('CVSS Vector', report.cvss_vector || report.cvss),
    markdownSection('CWE', report.cwe),
    markdownSection('Remediation', report.remediation),
    markdownSection('References', report.references),
  ]
    .filter(Boolean)
    .join('\n\n');
}

function countImpactHeadings(markdown) {
  let fence = null;
  let count = 0;
  for (const line of String(markdown ?? '').split(/\r?\n/)) {
    const match = line.match(/^\s*(`{3,}|~{3,})/);
    if (!fence) {
      if (match) {
        fence = { char: match[1][0], length: match[1].length };
        continue;
      }
    } else {
      if (match && match[1][0] === fence.char && match[1].length >= fence.length && line.trim() === match[1]) {
        fence = null;
      }
      continue;
    }
    if (/^#{1,6}\s+impact\b/i.test(line)) count += 1;
  }
  return count;
}

function hasHeading(markdown, names) {
  for (const name of names) {
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const re = new RegExp(`(?:^|\\n)\\s*(?:#{1,6}\\s+|\\*{1,2})?${escaped}\\b`, 'i');
    if (re.test(String(markdown ?? ''))) return true;
  }
  return false;
}

function finalReportView(report) {
  const safeReport = report && typeof report === 'object' ? report : {};
  const body = composeBody(safeReport);
  return {
    title: safeReport.title === undefined || safeReport.title === null ? '' : String(safeReport.title),
    body,
    impact: toText(safeReport.impact) || toText(safeReport.summary),
    sourceBody: body,
  };
}

export function checkReportCleanliness(report = {}) {
  const view = finalReportView(report);
  const safeReport = report && typeof report === 'object' ? report : {};
  const issues = [];
  const combined = [view.title, view.body, view.impact].join('\n');

  if (!view.title.trim()) {
    issues.push(issue('fail', 'title-missing', 'report title is missing'));
  } else {
    if (view.title.length > TITLE_MAX) {
      issues.push(issue('fail', 'title-too-long', `report title is ${view.title.length} chars (limit ${TITLE_MAX})`));
    }
    if (view.title !== view.title.trim() || /[\r\n]/.test(view.title)) {
      issues.push(issue('warn', 'title-whitespace', 'title has leading/trailing whitespace or newlines'));
    }
  }

  if (!view.body) {
    issues.push(issue('fail', 'body-missing', 'report body is empty'));
  } else if (view.body.length < 80) {
    issues.push(issue('fail', 'body-too-short', `report body is only ${view.body.length} chars`));
  }

  if (hasTemplatePlaceholder(combined)) {
    issues.push(issue('fail', 'placeholder', 'unfilled template placeholder ({{...}}) remains in the report'));
  }
  if (/\bbank patterns\b/i.test(combined)) {
    issues.push(issue('fail', 'artifact-bank-patterns', 'internal "Bank patterns" artifact is present in the report'));
  }
  if (/(?:^|\n)\s*(?:[-*]\s*)?(?:\*\*|__)?status(?:\*\*|__)?\s*:\s*draft\b/i.test(combined)) {
    issues.push(issue('fail', 'artifact-status-draft', 'internal "Status: draft" artifact is present in the report'));
  } else if (/(?:^|\n)\s*(?:[-*]\s*)?(?:\*\*|__)?status(?:\*\*|__)?\s*:/i.test(combined)) {
    issues.push(issue('warn', 'artifact-status', 'a Status: line is present in the report'));
  }
  if (/\b(?:TODO|TBD|FIXME)\b/.test(combined)) {
    issues.push(issue('warn', 'todo-marker', 'TODO/TBD/FIXME marker remains in the report'));
  }

  if (!toText(safeReport.impact)) {
    issues.push(issue('fail', 'impact-missing', 'report has no impact field'));
  }
  if (countImpactHeadings(view.body) > 1) {
    issues.push(issue('fail', 'impact-duplicate', 'report body has more than one Impact heading'));
  }

  if (!view.body || view.body.length < 80) {
    // Missing body already reported; avoid noisy section warnings.
  } else {
    if (!hasHeading(view.body, ['Summary'])) {
      issues.push(issue('warn', 'section-summary', 'missing Summary section'));
    }
    if (!hasHeading(view.body, ['Steps to Reproduce', 'Steps', 'Reproduction'])) {
      issues.push(issue('warn', 'section-steps', 'missing Steps to Reproduce section'));
    }
    if (!hasHeading(view.body, ['Evidence', 'Proof', 'PoC'])) {
      issues.push(issue('warn', 'section-evidence', 'missing Evidence section'));
    }
    if (!hasHeading(view.body, ['Impact'])) {
      issues.push(issue('warn', 'section-impact', 'missing Impact section'));
    }
  }

  if (!toText(safeReport.asset)) {
    issues.push(issue('warn', 'asset-missing', 'asset field is empty; scope cannot be checked'));
  }
  const severity = toText(safeReport.severity).toLowerCase();
  if (!severity) {
    issues.push(issue('warn', 'severity-missing', 'severity is empty'));
  } else if (!VALID_SEVERITIES.has(severity) && !/^[1-5]$/.test(severity)) {
    issues.push(issue('warn', 'severity-invalid', `unrecognised severity: ${safeReport.severity}`));
  }

  return result('cleanliness', issues, 'report body is clean');
}

// --- tolerant scope matching -------------------------------------------------
// `matchScope` intentionally rejects path-scoped entries and throws on some
// annotated local program files. For the gate we first try matchScope and fall
// back to a small URL/host parser so GitHub source-code scopes still work.

function hostnameMatches(pattern, host) {
  const p = String(pattern ?? '').toLowerCase().replace(/:\d+$/, '');
  const h = String(host ?? '').toLowerCase().replace(/:\d+$/, '');
  if (!p || !h) return false;
  if (p === '*') return true;
  if (p.startsWith('*.')) {
    const base = p.slice(2);
    return h === base || h.endsWith(`.${base}`);
  }
  return h === p;
}

function pathMatches(patternPath, assetPath) {
  const p = String(patternPath ?? '').replace(/\/+$/, '');
  if (!p) return true;
  const a = String(assetPath ?? '').replace(/\/+$/, '');
  if (!a) return false;
  return a === p || a.startsWith(`${p}/`);
}

// True when needle occurs in container on path-segment boundaries (so
// /src/admin does not match /src/administrator).
function pathContains(container, needle) {
  const c = String(container ?? '');
  const n = String(needle ?? '');
  if (!n) return false;
  return c === n || c.startsWith(`${n}/`) || c.includes(`${n}/`) || c.endsWith(n);
}

function parseTargetSpec(value) {
  const raw = toText(value);
  if (!raw) return null;
  const urlMatch = raw.match(/[a-z][a-z0-9+.-]*:\/\/[^\s,()]+/i);
  const token = urlMatch ? urlMatch[0] : raw.split(/[\s,()]+/).find(Boolean) ?? '';
  if (!token) return null;
  let host = '';
  let path = '';
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(token)) {
    try {
      const parsed = new URL(token);
      host = parsed.hostname.toLowerCase();
      path = parsed.pathname.replace(/\/+$/, '');
    } catch {
      return null;
    }
  } else {
    const slash = token.indexOf('/');
    const authority = slash === -1 ? token : token.slice(0, slash);
    const bareHost = authority.split(':')[0].toLowerCase();
    const hostLike =
      bareHost === '*' ||
      bareHost.startsWith('*.') ||
      bareHost === 'localhost' ||
      /^\d{1,3}(?:\.\d{1,3}){3}$/.test(bareHost) ||
      /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(bareHost);
    if (hostLike) {
      host = bareHost;
      path = slash === -1 ? '' : token.slice(slash).replace(/\/+$/, '');
    } else {
      path = `/${token.replace(/^\/+|\/+$/g, '')}`;
    }
  }
  if (host) host = host.replace(/:\d+$/, '');
  return { raw, token, host, path };
}

function splitAssetLine(line) {
  const trimmed = String(line ?? '').trim();
  if (!trimmed) return [];
  const parts = [];
  let depth = 0;
  let current = '';
  for (const char of trimmed) {
    if (char === '(') depth += 1;
    if (char === ')') depth = Math.max(0, depth - 1);
    if (char === ',' && depth === 0) {
      if (current.trim()) parts.push(current.trim());
      current = '';
      continue;
    }
    current += char;
  }
  if (current.trim()) parts.push(current.trim());
  return parts.length > 0 ? parts : [trimmed];
}

function splitAssets(value) {
  const raw = toText(value);
  if (!raw) return [];
  const out = [];
  for (const line of raw.split(/\r?\n/)) {
    for (const part of splitAssetLine(line)) out.push(part);
  }
  return out;
}

function extractPathLike(value) {
  const matches = String(value ?? '').match(/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)+/g) ?? [];
  return matches.map((item) => `/${item.replace(/^\/+|\/+$/g, '')}`);
}

function tolerantScopeMatch(program, rawAsset) {
  const scopeIn = Array.isArray(program?.scope?.in) ? program.scope.in : [];
  const scopeOut = Array.isArray(program?.scope?.out) ? program.scope.out : [];
  const asset = parseTargetSpec(rawAsset);
  if (!asset) return { inScope: false, matchedIn: null, matchedOut: null, reason: 'invalid_asset', host: '' };
  const annotationPaths = extractPathLike(rawAsset);
  const matches = (entry) => {
    const pattern = parseTargetSpec(entry);
    if (!pattern) return false;
    if (pattern.host) {
      if (!asset.host || !hostnameMatches(pattern.host, asset.host)) return false;
      return pathMatches(pattern.path, asset.path);
    }
    if (!pattern.path) return false;
    if (asset.path && (asset.path === pattern.path || asset.path.startsWith(`${pattern.path}/`))) return true;
    if (annotationPaths.some((item) => item === pattern.path || item.startsWith(`${pattern.path}/`))) return true;
    return pattern.path.includes('/') && pathContains(asset.path, pattern.path);
  };
  const matchedOut = scopeOut.find(matches) ?? null;
  const matchedIn = scopeIn.find(matches) ?? null;
  if (matchedOut) {
    return { inScope: false, host: asset.host, matchedIn, matchedOut, reason: 'out_of_scope' };
  }
  if (scopeIn.length === 0) {
    return { inScope: false, host: asset.host, matchedIn: null, matchedOut: null, reason: 'no_in_scope' };
  }
  if (matchedIn) {
    return { inScope: true, host: asset.host, matchedIn, matchedOut: null, reason: 'in_scope' };
  }
  return { inScope: false, host: asset.host, matchedIn: null, matchedOut: null, reason: 'not_in_scope' };
}

function checkOneAsset(program, rawAsset) {
  const asset = parseTargetSpec(rawAsset);
  if (!asset) {
    return { inScope: false, host: '', matchedIn: null, matchedOut: null, reason: 'invalid_asset' };
  }
  try {
    const direct = matchScope(program, asset.token);
    if (direct && direct.inScope && !direct.matchedOut) {
      const tolerant = tolerantScopeMatch(program, rawAsset);
      return tolerant.matchedOut ? tolerant : direct;
    }
    if (direct && direct.matchedOut) return direct;
  } catch {
    // Fall through to tolerant matching for path-scoped / annotated entries.
  }
  return tolerantScopeMatch(program, rawAsset);
}

export function checkReportScope(report = {}, { program } = {}) {
  if (!program || typeof program !== 'object') {
    return { name: 'scope', status: 'skip', message: 'program not provided', issues: [] };
  }
  const inScope = Array.isArray(program?.scope?.in) ? program.scope.in : [];
  if (inScope.length === 0) {
    return {
      name: 'scope',
      status: 'skip',
      message: 'program has no in-scope entries',
      issues: [],
    };
  }
  const issues = [];
  const assets = splitAssets(report?.asset);
  if (assets.length === 0) {
    issues.push(issue('warn', 'asset-missing', 'asset is empty; cannot verify scope'));
    return result('scope', issues, 'scope verified');
  }
  for (const rawAsset of assets) {
    const match = checkOneAsset(program, rawAsset);
    if (match.inScope) continue;
    const suffix = match.matchedOut ? ` (matched out-of-scope: ${toText(match.matchedOut)})` : '';
    issues.push(
      issue('fail', 'out-of-scope', `asset "${toText(rawAsset)}" is not in scope (host=${match.host || '?'}, reason=${match.reason}${suffix})`),
    );
  }
  return result('scope', issues, `all ${assets.length} asset(s) in scope`);
}

// --- duplicate risk ----------------------------------------------------------

function duplicateQuery(report) {
  const parts = [];
  for (const value of [report?.title, report?.summary, report?.impact]) {
    const text = toText(value);
    if (text) parts.push(text);
  }
  if (parts.length === 0 && typeof report?.body === 'string') parts.push(report.body.slice(0, 300));
  return parts.join(' ').slice(0, 300);
}

export async function checkDuplicateRisk(
  report = {},
  { corpus, online = false, search, limit = 5, threshold = 0.3, timeoutMs } = {},
) {
  const corpusList = typeof corpus === 'string' ? loadCorpus(corpus) : Array.isArray(corpus) ? corpus : [];
  const details = {};
  const issues = [];
  let evaluated = false;

  if (corpusList.length > 0) {
    evaluated = true;
    const matches = findDuplicates(report, corpusList, { top: limit, threshold });
    details.local = matches.map((match) => ({
      score: match.score,
      id: match.entry.id,
      title: match.entry.title,
    }));
    for (const match of matches) {
      const level = match.score >= 0.5 ? 'fail' : 'warn';
      issues.push(
        issue(
          level,
          level === 'fail' ? 'duplicate-local' : 'duplicate-local-similar',
          `local corpus match ${match.score.toFixed(3)}: ${match.entry.title || match.entry.id} (${match.entry.id})`,
        ),
      );
    }
  }

  if (online) {
    evaluated = true;
    const query = duplicateQuery(report);
    if (!query) {
      issues.push(issue('warn', 'duplicate-query-empty', 'report has no title/summary/impact text for online search'));
    } else if (!search) {
      issues.push(issue('warn', 'search-not-configured', 'web search is not configured; online search skipped'));
    } else {
      const options = { limit };
      if (timeoutMs !== undefined) options.timeoutMs = timeoutMs;
      const searchResult = await checkOnlineSearch({ query, search, ...options });
      details.onlineSearch = searchResult;
      if (!searchResult.ok) {
        issues.push(issue('warn', 'online-search-failed', `web search failed: ${searchResult.error}`));
      } else {
        for (const match of searchResult.matches) {
          issues.push(
            issue(
              'warn',
              'duplicate-online-search',
              `web search match: ${match.title || '(untitled)'}${match.url ? ` ${match.url}` : ''}`,
            ),
          );
        }
      }
    }
  }

  if (!evaluated) {
    return { name: 'duplicates', status: 'skip', message: 'no local corpus and online search is off', issues: [] };
  }
  const response = result('duplicates', issues, 'no duplicate risk detected');
  return { ...response, details };
}

// --- gate runner / formatter -------------------------------------------------

export async function runPreflightGate({
  report = {},
  program,
  corpus,
  online = false,
  search,
  limit = 5,
  threshold = 0.3,
  skip = [],
} = {}) {
  const skipSet = new Set(
    (Array.isArray(skip) ? skip : [])
      .map((item) => String(item).trim().toLowerCase())
      .filter(Boolean),
  );
  const checks = [];
  const skipped = (checkName, message = 'skipped by request') => ({
    name: checkName,
    status: 'skip',
    message,
    issues: [],
  });
  const runCheck = async (checkName, fn) => {
    if (skipSet.has(checkName)) return skipped(checkName);
    try {
      return await fn();
    } catch (err) {
      const message = `${checkName} check failed: ${err?.message ?? err}`;
      return {
        name: checkName,
        status: 'warn',
        message,
        issues: [issue('warn', 'check-error', message)],
      };
    }
  };

  checks.push(await runCheck('cleanliness', () => checkReportCleanliness(report)));
  checks.push(await runCheck('scope', () => checkReportScope(report, { program })));
  checks.push(
    await runCheck('duplicates', () =>
      checkDuplicateRisk(report, { corpus, online, search, limit, threshold }),
    ),
  );

  const summary = { pass: 0, warn: 0, fail: 0, skip: 0 };
  const issues = [];
  for (const check of checks) {
    const key = check.status in summary ? check.status : 'warn';
    summary[key] += 1;
    for (const item of check.issues ?? []) issues.push({ ...item, check: check.name });
  }
  return { ok: summary.fail === 0, checks, summary, issues };
}

export function formatPreflightGate(result) {
  const gate = result && typeof result === 'object' ? result : {};
  const summary = gate.summary ?? { pass: 0, warn: 0, fail: 0, skip: 0 };
  const lines = [
    `preflight gate: ${gate.ok ? 'PASS' : 'FAIL'}  (pass ${summary.pass ?? 0}, warn ${summary.warn ?? 0}, fail ${summary.fail ?? 0}, skip ${summary.skip ?? 0})`,
  ];
  for (const check of gate.checks ?? []) {
    lines.push(`  [${String(check.status ?? 'skip').toUpperCase()}] ${check.name} — ${check.message ?? ''}`);
    for (const item of check.issues ?? []) {
      lines.push(`      ${item.level}: ${item.message}`);
    }
  }
  return lines.join('\n');
}
