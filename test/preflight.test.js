import test from 'node:test';
import assert from 'node:assert/strict';
import {
  checkDuplicateRisk,
  checkReportCleanliness,
  checkReportScope,
  formatPreflightGate,
  runPreflightGate,
} from '../src/preflight.js';

const CLEAN_DRAFT = {
  slug: 'idor-demo',
  title: 'IDOR in invoice API',
  program: 'acme',
  asset: 'api.acme.test',
  severity: 'High',
  summary: 'Invoices can be read by changing the numeric invoice id.',
  steps: ['1. Log in as user A', '2. GET /api/invoices/42 with A session'],
  evidence: 'HTTP 200 returns user B invoice with email and billing address.',
  impact: 'Cross-tenant disclosure of billing details and customer PII.',
  remediation: 'Scope invoice lookup to the session tenant.',
  root_cause: 'Missing tenant check on invoice lookup.',
  references: 'https://example.test/id-docs',
  pattern_ids: [],
};

const SCOPE_PROGRAM = {
  slug: 'acme',
  scope: {
    in: ['*.acme.test', 'acme.test'],
    out: ['admin.acme.test', 'blog.acme.test'],
  },
};

test('clean draft passes cleanliness', () => {
  const res = checkReportCleanliness(CLEAN_DRAFT);
  assert.equal(res.name, 'cleanliness');
  assert.equal(res.status, 'pass', JSON.stringify(res.issues));
  assert.deepEqual(res.issues.filter((i) => i.level === 'fail'), []);
});

test('cleanliness flags template artifacts, placeholders and missing impact', () => {
  const dirty = {
    ...CLEAN_DRAFT,
    body: [
      '# IDOR in invoice API',
      '',
      'Status: draft',
      'Bank patterns: BUG-001',
      '',
      '## Summary',
      'Short {{summary}}',
      '## Steps to Reproduce',
      '1. step',
      '## Impact',
      'A',
      '## Impact',
      'B',
    ].join('\n'),
    impact: '',
  };
  const res = checkReportCleanliness(dirty);
  assert.equal(res.status, 'fail');
  const codes = new Set(res.issues.map((i) => i.code));
  for (const code of [
    'artifact-status-draft',
    'artifact-bank-patterns',
    'placeholder',
    'impact-missing',
    'impact-duplicate',
  ]) {
    assert.ok(codes.has(code), `missing ${code} in ${[...codes].join(',')}`);
  }
});

test('cleanliness rejects titles over 200 chars and reports suggestions as warnings', () => {
  const res = checkReportCleanliness(
    {
      ...CLEAN_DRAFT,
      title: 'A'.repeat(201),
      severity: 'severe',
      asset: '',
      steps: [],
      summary: '',
    }
  );
  assert.equal(res.status, 'fail');
  assert.ok(res.issues.some((i) => i.code === 'title-too-long' && i.level === 'fail'));
  assert.ok(res.issues.some((i) => i.code === 'severity-invalid'));
  assert.ok(res.issues.some((i) => i.code === 'asset-missing'));
});

test('cleanliness validates the raw title length and whitespace before trimming', () => {
  const res = checkReportCleanliness(
    { ...CLEAN_DRAFT, title: `${'A'.repeat(200)} ` }
  );
  assert.equal(res.status, 'fail');
  assert.ok(res.issues.some((i) => i.code === 'title-too-long' && i.level === 'fail'));
  assert.ok(res.issues.some((i) => i.code === 'title-whitespace' && i.level === 'warn'));
});

test('cleanliness handles malformed input without throwing', () => {
  const res = checkReportCleanliness(null);
  assert.equal(res.name, 'cleanliness');
  assert.equal(res.status, 'fail');
  assert.ok(res.issues.some((i) => i.code === 'title-missing'));
  assert.doesNotThrow(() => checkReportCleanliness('not-an-object'));
});

test('cleanliness checks body for artifacts and Impact section', () => {
  const res = checkReportCleanliness(
    {
      ...CLEAN_DRAFT,
      body: '## Summary\n\nA report body long enough to pass the minimum length check with Bank patterns: x\n\nSome more detail about the invoice API IDOR for the reviewer to read.\n',
    }
  );
  assert.equal(res.status, 'fail');
  assert.ok(res.issues.some((i) => i.code === 'artifact-bank-patterns'));
  assert.ok(res.issues.some((i) => i.code === 'section-impact' || i.level === 'warn'));
});

test('scope passes for in-scope wildcard and fails out-of-scope / excluded hosts', () => {
  const pass = checkReportScope({ asset: 'api.acme.test' }, { program: SCOPE_PROGRAM });
  assert.equal(pass.status, 'pass', JSON.stringify(pass.issues));

  const wildcard = checkReportScope({ asset: 'https://deep.api.acme.test/v1' }, { program: SCOPE_PROGRAM });
  assert.equal(wildcard.status, 'pass');

  const excluded = checkReportScope({ asset: 'admin.acme.test' }, { program: SCOPE_PROGRAM });
  assert.equal(excluded.status, 'fail');
  assert.ok(excluded.issues.some((i) => i.code === 'out-of-scope'));

  const outside = checkReportScope({ asset: 'evil.test' }, { program: SCOPE_PROGRAM });
  assert.equal(outside.status, 'fail');
});

test('scope skips without program and warns on missing asset', () => {
  assert.equal(checkReportScope({ asset: 'api.acme.test' }, {}).status, 'skip');
  const missing = checkReportScope({ asset: '' }, { program: SCOPE_PROGRAM });
  assert.equal(missing.status, 'warn');
  assert.ok(missing.issues.some((i) => i.code === 'asset-missing'));
});

test('scope checks multiple comma-separated assets', () => {
  const res = checkReportScope(
    { asset: 'api.acme.test, admin.acme.test' },
    { program: SCOPE_PROGRAM },
  );
  assert.equal(res.status, 'fail');
  assert.ok(res.issues.some((i) => i.code === 'out-of-scope' && i.message.includes('admin.acme.test')));
});

test('scope splits comma-separated assets inside multi-line asset fields', () => {
  const res = checkReportScope(
    { asset: 'api.acme.test, admin.acme.test\napi.acme.test' },
    { program: SCOPE_PROGRAM },
  );
  assert.equal(res.status, 'fail');
  assert.ok(res.issues.some((i) => i.code === 'out-of-scope' && i.message.includes('admin.acme.test')));
});

test('cleanliness ignores Impact headings inside fenced code evidence', () => {
  const body = [
    '# Webhook SSRF',
    '',
    '## Summary',
    'The webhook preview fetches arbitrary URLs and leaks the response body.',
    '',
    '## Steps to Reproduce',
    '1. Create a webhook pointing to an internal URL',
    '2. Observe the preview response',
    '',
    '## Evidence',
    '```markdown',
    '## Impact',
    'quoted output from the target',
    '```',
    '',
    '## Impact',
    'Internal network access.',
  ].join('\n');
  const res = checkReportCleanliness({ ...CLEAN_DRAFT, body });
  assert.equal(res.status, 'pass', JSON.stringify(res.issues));
  assert.ok(!res.issues.some((i) => i.code === 'impact-duplicate'));
});

test('scope tolerates path-scoped GitHub and annotated local program entries', () => {
  const malachite = {
    scope: {
      in: ['https://github.com/example/malachite (partial scope: code/crates minus starknet and test folders)'],
      out: ['code/crates/starknet', 'code/crates/test', 'everything outside code/crates (out of scope)'],
    },
  };
  const pass = checkReportScope(
    { asset: 'https://github.com/example/malachite (code/crates)' },
    { program: malachite },
  );
  assert.equal(pass.status, 'pass', JSON.stringify(pass.issues));

  const omarchy = { scope: { in: ['https://github.com/omacom/omarchy'], out: [] } };
  assert.equal(checkReportScope({ asset: 'https://github.com/omacom/omarchy' }, { program: omarchy }).status, 'pass');
  assert.equal(checkReportScope({ asset: 'https://github.com/other/omarchy' }, { program: omarchy }).status, 'fail');

  const pathOut = { scope: { in: ['github.com/org/repo'], out: ['src/admin'] } };
  const out = checkReportScope(
    { asset: 'https://github.com/org/repo/blob/main/src/admin/secret.js' },
    { program: pathOut },
  );
  assert.equal(out.status, 'fail');
  const sibling = checkReportScope(
    { asset: 'https://github.com/org/repo/blob/main/src/administrator/readme.md' },
    { program: pathOut },
  );
  assert.equal(sibling.status, 'pass', JSON.stringify(sibling.issues));

  // Path hinted in the asset annotation still triggers an out-of-scope match.
  const annotationOut = checkReportScope(
    { asset: 'https://github.com/example/malachite (code/crates/starknet)' },
    { program: malachite },
  );
  assert.equal(annotationOut.status, 'fail');
});

test('cleanliness allows literal SSTI proof strings while rejecting template fields', () => {
  const literal = checkReportCleanliness(
    {
      ...CLEAN_DRAFT,
      evidence: 'Request payload `{{7*7}}` returned 49 in the response body.',
    }
  );
  assert.equal(literal.status, 'pass', JSON.stringify(literal.issues));

  const unresolved = checkReportCleanliness(
    { ...CLEAN_DRAFT, evidence: 'Response contained {{impact}} value.' }
  );
  assert.equal(unresolved.status, 'fail');
  assert.ok(unresolved.issues.some((i) => i.code === 'placeholder'));
});

test('duplicate risk is skipped when no corpus and online is off', async () => {
  const res = await checkDuplicateRisk(CLEAN_DRAFT, {});
  assert.equal(res.status, 'skip');
});

test('duplicate risk fails on high local similarity and passes on unrelated corpus', async () => {
  const dup = await checkDuplicateRisk(CLEAN_DRAFT, {
    corpus: [{ id: 'old-1', title: CLEAN_DRAFT.title, text: `${CLEAN_DRAFT.summary} ${CLEAN_DRAFT.impact}` }],
  });
  assert.equal(dup.status, 'fail');
  assert.equal(dup.details.local[0].id, 'old-1');

  const clean = await checkDuplicateRisk(CLEAN_DRAFT, {
    corpus: [{ id: 'other', title: 'Cache poisoning on marketing pages', text: 'cdn cache key' }],
    threshold: 0.6,
  });
  assert.equal(clean.status, 'pass');
});

test('duplicate risk warns for intermediate local scores', async () => {
  const res = await checkDuplicateRisk(CLEAN_DRAFT, {
    corpus: [{ id: 'weak', title: 'Invoice API documentation', text: 'invoice api documentation and fields' }],
    threshold: 0.01,
  });
  assert.equal(res.details.local.length, 1);
  assert.ok(res.details.local[0].score < 0.5, `expected intermediate score, got ${res.details.local[0].score}`);
  assert.equal(res.status, 'warn');
  assert.ok(res.issues.length > 0 && res.issues.every((i) => i.level === 'warn'));
});

test('duplicate risk online check uses web search and warns on matches', async () => {
  const search = {
    search: async () => ({ results: [{ title: 'Invoice IDOR writeup', url: 'https://blog.example/idor' }] }),
  };
  const res = await checkDuplicateRisk(CLEAN_DRAFT, { online: true, search });
  assert.equal(res.status, 'warn');
  assert.equal(res.details.onlineSearch.ok, true);
  assert.ok(res.issues.some((i) => i.code === 'duplicate-online-search'));

  const missing = await checkDuplicateRisk(CLEAN_DRAFT, { online: true });
  assert.ok(missing.issues.some((i) => i.code === 'search-not-configured'));

  const failing = {
    search: async () => {
      throw new Error('network down');
    },
  };
  const failure = await checkDuplicateRisk(CLEAN_DRAFT, { online: true, search: failing });
  assert.equal(failure.status, 'warn');
  assert.ok(failure.issues.some((i) => i.code === 'online-search-failed'));
});

test('runPreflightGate composes checks, honors skip list and never throws', async () => {
  const gate = await runPreflightGate({
    report: CLEAN_DRAFT,
    program: SCOPE_PROGRAM,
  });
  assert.equal(gate.ok, true);
  assert.deepEqual(gate.checks.map((c) => c.name), ['cleanliness', 'scope', 'duplicates']);
  assert.equal(gate.summary.pass, 2);
  assert.equal(gate.summary.skip, 1);

  const skipped = await runPreflightGate({
    report: CLEAN_DRAFT,
    program: SCOPE_PROGRAM,
    skip: ['cleanliness', 'duplicates'],
  });
  assert.equal(skipped.ok, true);
  assert.deepEqual(
    skipped.checks.filter((c) => c.status === 'skip').map((c) => c.name),
    ['cleanliness', 'duplicates'],
  );

  const safe = await runPreflightGate({ report: null });
  assert.equal(safe.ok, false);
  assert.equal(safe.summary.fail, 1);
});

test('formatPreflightGate renders header, checks and issues', async () => {
  const gate = await runPreflightGate({
    report: { ...CLEAN_DRAFT, impact: '' },
    program: SCOPE_PROGRAM,
  });
  const text = formatPreflightGate(gate);
  assert.match(text, /^preflight gate: FAIL/);
  assert.match(text, /\[FAIL\] cleanliness/);
  assert.match(text, /fail: report has no impact field/);
});
