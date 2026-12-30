import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  DEFAULT_PLAYBOOKS_DIR,
  REQUIRED_PLAYBOOK_FIELDS,
  SURFACES,
  formatPlaybook,
  loadPlaybooks,
  playbooksFor,
} from '../src/playbooks.js';

function tempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'audit-playbooks-'));
}

function sample(overrides = {}) {
  return {
    id: 'pb-test-sample',
    surface: 'api',
    title: 'Sample object access check',
    category: 'access-control',
    language: '*',
    preconditions: 'Two accounts exist and one object is owned by each.',
    test_steps: ['Send a request with the other account identifier.', 'Compare status and body.'],
    payload_template: 'GET /api/items/{id} with account A session',
    expected_signal: 'HTTP 200 containing another account object.',
    guard: 'The handler compares the session subject with the stored owner.',
    trap: 'A 403 for one identifier does not prove enforcement.',
    verification: 'Repeat with two identifiers and show the other account data.',
    evidence_requirements: ['Request with account A session', 'Response with account B data'],
    fix_guidance: 'Scope the lookup by owner and verify ownership before returning.',
    provenance: { source: 'curated', note: 'test fixture' },
    ...overrides,
  };
}

function writeJsonl(dir, name, rows) {
  const file = path.join(dir, name);
  const text = rows.map((row) => (typeof row === 'string' ? row : JSON.stringify(row))).join('\n');
  fs.writeFileSync(file, `${text}\n`);
  return file;
}

test('core.jsonl loads 40-60 validated playbooks across all surfaces', () => {
  assert.equal(DEFAULT_PLAYBOOKS_DIR, path.resolve(DEFAULT_PLAYBOOKS_DIR));
  const playbooks = loadPlaybooks();
  assert.ok(
    playbooks.length >= 40 && playbooks.length <= 60,
    `expected 40-60 playbooks, got ${playbooks.length}`,
  );

  const counts = {};
  for (const playbook of playbooks) {
    counts[playbook.surface] = (counts[playbook.surface] ?? 0) + 1;
  }
  for (const surface of SURFACES) {
    assert.ok((counts[surface] ?? 0) >= 5, `surface ${surface} has only ${counts[surface] ?? 0} playbooks`);
  }

  const ids = new Set();
  for (const playbook of playbooks) {
    assert.ok(!ids.has(playbook.id), `duplicate id ${playbook.id}`);
    ids.add(playbook.id);
    for (const field of REQUIRED_PLAYBOOK_FIELDS) {
      assert.ok(field in playbook, `${playbook.id} missing ${field}`);
    }
    for (const field of [
      'id',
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
    ]) {
      assert.equal(typeof playbook[field], 'string', `${playbook.id}.${field}`);
      assert.ok(playbook[field].trim().length > 0, `${playbook.id}.${field} empty`);
    }
    for (const field of ['test_steps', 'evidence_requirements']) {
      assert.ok(Array.isArray(playbook[field]) && playbook[field].length > 0, `${playbook.id}.${field}`);
      for (const item of playbook[field]) {
        assert.equal(typeof item, 'string');
        assert.ok(item.trim().length > 0);
      }
    }
    assert.ok(SURFACES.includes(playbook.surface));
    assert.equal(typeof playbook.provenance, 'object');
    assert.equal(typeof playbook.provenance.source, 'string');
    assert.ok(playbook.provenance.source.trim().length > 0);
    assert.ok(!/claude|bughunter/i.test(JSON.stringify(playbook)), `${playbook.id} mentions an external product`);
  }

  const sortedIds = playbooks.map((playbook) => playbook.id).sort((a, b) => a.localeCompare(b));
  assert.deepEqual(playbooks.map((playbook) => playbook.id), sortedIds);
});

test('malformed lines, missing fields, bad surfaces and bad lists include file:line', () => {
  const dir = tempDir();
  const broken = path.join(dir, 'broken.jsonl');
  fs.writeFileSync(broken, `${JSON.stringify(sample())}\n{not json}\n`);
  assert.throws(() => loadPlaybooks(dir), /broken\.jsonl:2: invalid JSON/);

  const dir2 = tempDir();
  writeJsonl(dir2, 'missing.jsonl', [
    (() => {
      const entry = sample();
      delete entry.trap;
      return entry;
    })(),
  ]);
  assert.throws(() => loadPlaybooks(dir2), /missing\.jsonl:1: missing required field "trap"/);

  const dir3 = tempDir();
  writeJsonl(dir3, 'surface.jsonl', [sample({ surface: 'desktop' })]);
  assert.throws(() => loadPlaybooks(dir3), /surface\.jsonl:1: invalid surface "desktop"/);

  const dir4 = tempDir();
  writeJsonl(dir4, 'empty.jsonl', [sample({ category: '   ' })]);
  assert.throws(() => loadPlaybooks(dir4), /empty\.jsonl:1: missing required field "category"/);

  const dir5 = tempDir();
  writeJsonl(dir5, 'prov.jsonl', [sample({ provenance: {} })]);
  assert.throws(() => loadPlaybooks(dir5), /prov\.jsonl:1: field "provenance" must be an object/);

  const dir6 = tempDir();
  writeJsonl(dir6, 'steps.jsonl', [sample({ test_steps: [] })]);
  assert.throws(() => loadPlaybooks(dir6), /steps\.jsonl:1: field "test_steps" must be a non-empty array/);

  const dir7 = tempDir();
  writeJsonl(dir7, 'evidence.jsonl', [sample({ evidence_requirements: ['ok', 7] })]);
  assert.throws(() => loadPlaybooks(dir7), /evidence\.jsonl:1: field "evidence_requirements" item 1/);

  const dir8 = tempDir();
  writeJsonl(dir8, 'tags.jsonl', [sample({ tags: 'not-array' })]);
  assert.throws(() => loadPlaybooks(dir8), /tags\.jsonl:1: field "tags" must be an array/);

  const dir9 = tempDir();
  fs.writeFileSync(path.join(dir9, 'object.jsonl'), '[1,2,3]\n');
  assert.throws(() => loadPlaybooks(dir9), /object\.jsonl:1: expected a JSON object/);
});

test('duplicate ids across files throw and blank lines are skipped', () => {
  const dir = tempDir();
  fs.writeFileSync(path.join(dir, 'a.jsonl'), `\n${JSON.stringify(sample({ id: 'pb-dup' }))}\n\n`);
  writeJsonl(dir, 'b.jsonl', [sample({ id: 'pb-dup' })]);
  assert.throws(() => loadPlaybooks(dir), /b\.jsonl:1: duplicate id "pb-dup" \(first seen at .*a\.jsonl:2\)/);

  const dir2 = tempDir();
  writeJsonl(dir2, 'z.jsonl', [sample({ id: 'pb-z', surface: 'Web', category: ' Access-Control ' })]);
  writeJsonl(dir2, 'a.jsonl', [sample({ id: 'pb-a', surface: 'API' })]);
  const loaded = loadPlaybooks(dir2);
  assert.deepEqual(loaded.map((entry) => entry.id), ['pb-a', 'pb-z']);
  assert.equal(loaded[0].surface, 'api');
  assert.equal(loaded[1].surface, 'web');
  assert.equal(loaded[1].category, 'access-control');
  assert.equal(loaded[0].provenance.source, 'curated');
});

test('missing directory returns an empty list and string steps are normalized', () => {
  const dir = tempDir();
  assert.deepEqual(loadPlaybooks(path.join(dir, 'does-not-exist')), []);

  const dir2 = tempDir();
  writeJsonl(dir2, 'single.jsonl', [
    sample({ id: 'pb-single', test_steps: 'Only one step', evidence_requirements: 'One artifact' }),
  ]);
  const [entry] = loadPlaybooks(dir2);
  assert.deepEqual(entry.test_steps, ['Only one step']);
  assert.deepEqual(entry.evidence_requirements, ['One artifact']);
});

test('playbooksFor filters by surface, category, language and accepts lists', () => {
  const all = loadPlaybooks();
  const api = playbooksFor({ surface: 'api' });
  assert.ok(api.length > 0);
  assert.equal(api.length, all.filter((entry) => entry.surface === 'api').length);
  assert.ok(api.every((entry) => entry.surface === 'api'));

  const accessControl = playbooksFor({ surface: 'api', category: 'ACCESS-CONTROL' });
  assert.ok(accessControl.length > 0);
  assert.ok(accessControl.every((entry) => entry.surface === 'api' && entry.category === 'access-control'));

  const csvSurfaces = playbooksFor({ surface: 'web,mcp' });
  assert.ok(csvSurfaces.some((entry) => entry.surface === 'web'));
  assert.ok(csvSurfaces.some((entry) => entry.surface === 'mcp'));
  assert.ok(csvSurfaces.every((entry) => ['web', 'mcp'].includes(entry.surface)));

  const arrayCategories = playbooksFor({ category: ['csrf', 'redirect'] });
  assert.ok(arrayCategories.length >= 2);
  assert.ok(arrayCategories.every((entry) => ['csrf', 'redirect'].includes(entry.category)));

  const dir = tempDir();
  writeJsonl(dir, 'langs.jsonl', [
    sample({ id: 'pb-python', language: 'Python', category: 'injection' }),
    sample({ id: 'pb-js', language: 'JavaScript', category: 'xss' }),
    sample({ id: 'pb-any', language: '*', category: 'access-control' }),
  ]);
  assert.deepEqual(playbooksFor({ language: 'py' }, { dir }).map((entry) => entry.id), ['pb-any', 'pb-python']);
  assert.deepEqual(playbooksFor({ language: 'JavaScript' }, { dir }).map((entry) => entry.id), ['pb-any', 'pb-js']);
  assert.deepEqual(playbooksFor({ language: '*' }, { dir }).map((entry) => entry.id), ['pb-any', 'pb-js', 'pb-python']);
  assert.deepEqual(playbooksFor({}, { dir }).map((entry) => entry.id), ['pb-any', 'pb-js', 'pb-python']);
});

test('query search ranks relevant playbooks and combines with filters', () => {
  const top = (query, filter = {}) => {
    const results = playbooksFor({ ...filter, query });
    assert.ok(results.length > 0, `no results for ${query}`);
    return results[0].id;
  };
  assert.equal(top('JWT alg none'), 'api-jwt-alg-none');
  assert.equal(top('race condition coupon redeem'), 'api-race-coupon-redeem');
  assert.equal(top('password reset host header poisoning'), 'web-password-reset-host-poisoning');
  assert.equal(top('dangling CNAME takeover'), 'network-dns-dangling-cname');
  assert.equal(top('exported activity intent'), 'mobile-android-exported-activity');
  assert.equal(top('cross tenant tool data'), 'mcp-cross-tenant-tool-data');
  assert.equal(top('GraphQL batching rate limit'), 'api-graphql-batching-ratelimit');

  const filtered = playbooksFor({ surface: 'api', query: 'GraphQL batching' });
  assert.ok(filtered.length > 0);
  assert.ok(filtered.every((entry) => entry.surface === 'api'));

  assert.deepEqual(playbooksFor({ query: 'zzzzqqqq nonexistent' }), []);
  assert.deepEqual(playbooksFor({ query: '!!!' }), []);
  assert.equal(playbooksFor({ query: '   ' }).length, loadPlaybooks().length);
});

test('formatPlaybook renders every section for prompts and reports', () => {
  const [playbook] = loadPlaybooks().filter((entry) => entry.id === 'api-idor-sequential-object-id');
  const text = formatPlaybook(playbook);
  assert.match(text, /# Sequential object identifiers expose another account record \[api-idor-sequential-object-id\]/);
  assert.match(text, /Surface: api/);
  assert.match(text, /Category: access-control/);
  assert.match(text, /Language: \*/);
  assert.match(text, /Preconditions: /);
  assert.match(text, /Test steps:\n1\. Capture a request/);
  assert.match(text, /Payload template:\nGET \/api\/orders\/\{id\}/);
  assert.match(text, /Expected signal: /);
  assert.match(text, /Guard: /);
  assert.match(text, /Trap: /);
  assert.match(text, /Verification: /);
  assert.match(text, /Evidence requirements:\n- Redacted request/);
  assert.match(text, /Fix guidance: /);
  assert.match(text, /Provenance: curated/);
  assert.ok(!text.includes('[object Object]'));
  assert.throws(() => formatPlaybook(null), /playbook object/);
});
