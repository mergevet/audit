import test from 'node:test';
import assert from 'node:assert/strict';
import {
  EXPORT_FORMATS,
  buildExportPayload,
  composeReportBody,
  exportReport,
  normalizeSeverity,
  parseCredentialText,
} from '../src/export.js';

const REPORT = {
  title: 'IDOR in invoice API',
  program: 'acme-cloud',
  asset: 'api.acme.test',
  severity: 'High',
  cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
  cwe: 'CWE-862',
  summary: 'Any user can read any invoice.',
  steps: ['1. Log in as user A', '2. Request invoice of user B'],
  impact: 'Invoice data of other users is exposed.',
  evidence: 'GET /invoices/2 returned 200 with another user invoice.',
  root_cause: 'Missing ownership check.',
  remediation: 'Check ownership before returning the invoice.',
  references: 'https://example.test/advisory',
};

test('EXPORT_FORMATS lists the generic export formats', () => {
  assert.deepEqual(EXPORT_FORMATS, ['json', 'markdown', 'webhook']);
});

test('normalizeSeverity maps names and falls back to medium', () => {
  assert.equal(normalizeSeverity('Critical'), 'critical');
  assert.equal(normalizeSeverity('informational'), 'none');
  assert.equal(normalizeSeverity('moderate'), 'medium');
  assert.equal(normalizeSeverity(''), 'medium');
  assert.equal(normalizeSeverity('nonsense'), 'medium');
  assert.equal(normalizeSeverity('constructor'), 'medium');
  assert.equal(normalizeSeverity(1), 'critical');
  assert.equal(normalizeSeverity('5'), 'none');
});

test('composeReportBody prefers an explicit body and otherwise joins sections', () => {
  assert.equal(composeReportBody({ body: 'ready body' }), 'ready body');
  const body = composeReportBody(REPORT);
  assert.match(body, /## Summary/);
  assert.match(body, /## Impact/);
  assert.match(body, /Missing ownership check/);
});

test('json export is structured and carries normalized severity', () => {
  const payload = buildExportPayload('json', REPORT);
  assert.equal(payload.format, 'json');
  const data = JSON.parse(payload.content);
  assert.equal(data.title, REPORT.title);
  assert.equal(data.severity, 'high');
  assert.match(data.body, /## Steps to Reproduce/);
  assert.ok(data.exported_at);
});

test('markdown export starts with the title heading', () => {
  const payload = buildExportPayload('markdown', REPORT);
  assert.ok(payload.content.startsWith('# IDOR in invoice API\n'));
  assert.match(payload.content, /## Evidence/);
});

test('severity is derived from the CVSS vector when not explicit', () => {
  const payload = buildExportPayload('json', { ...REPORT, severity: '' });
  assert.equal(JSON.parse(payload.content).severity, 'critical');
});

test('unknown export format throws', () => {
  assert.throws(() => buildExportPayload('carrier-pigeon', REPORT), /Unknown export format/);
});

test('webhook export builds a POST request for the user URL', () => {
  const payload = buildExportPayload('webhook', REPORT, {
    webhookUrl: 'https://hooks.example.test/report',
    token: 'secret-token',
  });
  assert.equal(payload.method, 'POST');
  assert.equal(payload.url, 'https://hooks.example.test/report');
  assert.equal(payload.headers.Authorization, 'Bearer secret-token');
  assert.equal(payload.body.title, REPORT.title);
});

test('webhook export requires a valid http(s) URL', () => {
  assert.throws(() => buildExportPayload('webhook', REPORT, {}), /requires credentials\.webhookUrl/);
  assert.throws(
    () => buildExportPayload('webhook', REPORT, { webhookUrl: 'ftp://example.test/x' }),
    /must be https/,
  );
  assert.throws(
    () => buildExportPayload('webhook', REPORT, { webhookUrl: 'http://hooks.example.test/report' }),
    /must be https/,
  );
  assert.equal(
    buildExportPayload('webhook', REPORT, { webhookUrl: 'http://127.0.0.1:9999/report' }).url,
    'http://127.0.0.1:9999/report',
  );
});

test('exportReport resolves json locally without network', async () => {
  const result = await exportReport({ format: 'json', report: REPORT });
  assert.equal(result.format, 'json');
  assert.equal(result.dryRun, false);
  assert.equal(JSON.parse(result.content).asset, 'api.acme.test');
  const dry = await exportReport({ format: 'markdown', report: REPORT, dryRun: true });
  assert.equal(dry.dryRun, true);
  assert.match(dry.content, /IDOR in invoice API/);
});

test('exportReport dry-run returns the webhook request without sending', async () => {
  let called = false;
  const result = await exportReport({
    format: 'webhook',
    report: REPORT,
    credentials: { webhookUrl: 'https://hooks.example.test/report' },
    dryRun: true,
    fetchImpl: async () => {
      called = true;
      throw new Error('must not be called');
    },
  });
  assert.equal(called, false);
  assert.equal(result.dryRun, true);
  assert.equal(result.request.url, 'https://hooks.example.test/report');
});

test('exportReport posts to the webhook and reports the status', async () => {
  const calls = [];
  const result = await exportReport({
    format: 'webhook',
    report: REPORT,
    credentials: { webhookUrl: 'https://hooks.example.test/report' },
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      return { ok: true, status: 202, text: async () => '{"queued":true}' };
    },
  });
  assert.equal(result.status, 202);
  assert.deepEqual(result.response, { queued: true });
  assert.equal(JSON.parse(calls[0].init.body).title, REPORT.title);
});

test('exportReport throws with status on webhook failure', async () => {
  await assert.rejects(
    exportReport({
      format: 'webhook',
      report: REPORT,
      credentials: { webhookUrl: 'https://hooks.example.test/report' },
      fetchImpl: async () => ({ ok: false, status: 500, text: async () => 'boom' }),
    }),
    /webhook export failed with status 500/,
  );
});

test('parseCredentialText handles JSON, URL, token and empty input', () => {
  assert.deepEqual(parseCredentialText(''), {});
  assert.deepEqual(parseCredentialText('https://hooks.example.test/x'), {
    webhookUrl: 'https://hooks.example.test/x',
  });
  assert.deepEqual(parseCredentialText('plain-token'), { token: 'plain-token' });
  assert.deepEqual(
    parseCredentialText('{"webhook_url":"https://hooks.example.test/y","api_token":"t"}'),
    { webhookUrl: 'https://hooks.example.test/y', token: 't' },
  );
  assert.throws(() => parseCredentialText('{not json'), /Invalid JSON/);
  assert.throws(() => parseCredentialText('[1,2]'), /must be an object/);
});
