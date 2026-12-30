import test from 'node:test';
import assert from 'node:assert/strict';
import { createProviders, providerStatus } from '../src/providers/index.js';

test('providerStatus reports configured flags and env var names without values', () => {
  const status = providerStatus({
    AUDIT_FETCH_API_KEY: 'fc-supersecret-value',
    AUDIT_FETCH_API_URL: 'https://fetch.example.test',
    AUDIT_SANDBOX_API_KEY: 'sandbox-supersecret-value',
  });
  assert.deepEqual(status, {
    fetch: { configured: true, envVar: 'AUDIT_FETCH_API_KEY + AUDIT_FETCH_API_URL' },
    search: { configured: false, envVar: 'AUDIT_SEARCH_API_KEY + AUDIT_SEARCH_API_URL' },
    sandbox: {
      configured: false,
      envVar: 'AUDIT_SANDBOX_API_KEY + AUDIT_SANDBOX_API_URL + AUDIT_SANDBOX_RUNTIME_URL',
    },
  });
  const serialized = JSON.stringify(status);
  assert.ok(!serialized.includes('fc-supersecret-value'));
  assert.ok(!serialized.includes('sandbox-supersecret-value'));

  assert.deepEqual(providerStatus({}), {
    fetch: { configured: false, envVar: 'AUDIT_FETCH_API_KEY + AUDIT_FETCH_API_URL' },
    search: { configured: false, envVar: 'AUDIT_SEARCH_API_KEY + AUDIT_SEARCH_API_URL' },
    sandbox: {
      configured: false,
      envVar: 'AUDIT_SANDBOX_API_KEY + AUDIT_SANDBOX_API_URL + AUDIT_SANDBOX_RUNTIME_URL',
    },
  });
  const all = providerStatus({
    AUDIT_FETCH_API_KEY: 'k',
    AUDIT_FETCH_API_URL: 'https://fetch.example.test',
    AUDIT_SEARCH_API_KEY: 'k',
    AUDIT_SEARCH_API_URL: 'https://search.example.test',
    AUDIT_SANDBOX_API_KEY: 'k',
    AUDIT_SANDBOX_API_URL: 'https://sandbox.example.test',
    AUDIT_SANDBOX_RUNTIME_URL: 'https://sandbox-runtime.example.test',
  });
  assert.equal(all.fetch.configured, true);
  assert.equal(all.search.configured, true);
  assert.equal(all.sandbox.configured, true);
});

test('createProviders returns null for unconfigured providers and client objects for configured ones', () => {
  const none = createProviders({ env: {} });
  assert.deepEqual(none, { fetch: null, search: null, sandbox: null });

  const fetchImpl = async () => {
    throw new Error('createProviders must not call fetch');
  };
  const onlySearch = createProviders({
    env: { AUDIT_SEARCH_API_KEY: 'kn-key', AUDIT_SEARCH_API_URL: 'https://search.example.test' },
    fetchImpl,
  });
  assert.equal(onlySearch.fetch, null);
  assert.equal(onlySearch.sandbox, null);
  assert.equal(typeof onlySearch.search, 'object');
  assert.equal(typeof onlySearch.search.search, 'function');
  assert.equal(typeof onlySearch.search.createMonitor, 'function');

  const all = createProviders({
    env: {
      AUDIT_FETCH_API_KEY: 'fc-key',
      AUDIT_FETCH_API_URL: 'https://fetch.test',
      AUDIT_SEARCH_API_KEY: 'kn-key',
      AUDIT_SEARCH_API_URL: 'https://search.test',
      AUDIT_SANDBOX_API_KEY: 'sandbox-key',
      AUDIT_SANDBOX_API_URL: 'https://sandbox.test',
      AUDIT_SANDBOX_RUNTIME_URL: 'https://sandbox-runtime.test',
      AUDIT_SANDBOX_TEMPLATE_ID: 'poc-template',
    },
    fetchImpl,
  });
  for (const name of ['fetch', 'search', 'sandbox']) {
    assert.equal(typeof all[name], 'object');
  }
  assert.equal(typeof all.fetch.scrape, 'function');
  assert.equal(typeof all.fetch.crawl, 'function');
  assert.equal(typeof all.search.search, 'function');
  assert.equal(typeof all.sandbox.createSandbox, 'function');
  assert.equal(typeof all.sandbox.runPoC, 'function');
  assert.equal(typeof all.sandbox.runCode, 'function');
  assert.equal(typeof all.sandbox.killSandbox, 'function');
});

test('createProviders isolates supplied env from conflicting process.env values', async () => {
  const keys = [
    'AUDIT_FETCH_API_KEY',
    'AUDIT_FETCH_API_URL',
    'AUDIT_SEARCH_API_KEY',
    'AUDIT_SEARCH_API_URL',
    'AUDIT_SANDBOX_API_KEY',
    'AUDIT_SANDBOX_API_URL',
    'AUDIT_SANDBOX_RUNTIME_URL',
    'AUDIT_SANDBOX_TEMPLATE_ID',
  ];
  const saved = {};
  for (const key of keys) saved[key] = process.env[key];
  try {
    process.env.AUDIT_FETCH_API_KEY = 'process-fc-key';
    process.env.AUDIT_FETCH_API_URL = 'https://process.fetch.test';
    process.env.AUDIT_SEARCH_API_KEY = 'process-kn-key';
    process.env.AUDIT_SEARCH_API_URL = 'https://process.search.test';
    process.env.AUDIT_SANDBOX_API_KEY = 'process-sandbox-key';
    process.env.AUDIT_SANDBOX_API_URL = 'https://process.sandbox.test';
    process.env.AUDIT_SANDBOX_RUNTIME_URL = 'https://process.runtime.test';
    process.env.AUDIT_SANDBOX_TEMPLATE_ID = 'process-template';

    const requests = [];
    const fetchImpl = async (url, init) => {
      const href = String(url);
      requests.push({ url: href, init });
      if (href.endsWith('/v2/sandboxes')) {
        return {
          ok: true,
          status: 200,
          text: async () => JSON.stringify({ sandboxID: 'sbx-1', runtimeAccessToken: 'tok' }),
        };
      }
      if (href.startsWith('https://sandbox.')) {
        return { ok: true, status: 200, text: async () => '' };
      }
      return { ok: true, status: 200, text: async () => JSON.stringify({ success: true, data: {}, results: [] }) };
    };

    const providers = createProviders({
      env: {
        AUDIT_FETCH_API_KEY: 'fc-key',
        AUDIT_FETCH_API_URL: 'https://fetch.example.test',
        AUDIT_SEARCH_API_KEY: 'kn-key',
        AUDIT_SEARCH_API_URL: 'https://search.example.test',
        AUDIT_SANDBOX_API_KEY: 'sandbox-key',
        AUDIT_SANDBOX_API_URL: 'https://sandbox.example.test',
        AUDIT_SANDBOX_RUNTIME_URL: 'https://sandbox-runtime.example.test',
      },
      fetchImpl,
    });

    await providers.fetch.scrape('https://target.test/');
    await providers.search.search('example');
    await providers.sandbox.createSandbox();
    await providers.sandbox.runCode('sbx-1', { code: 'print(1)' });

    const urls = requests.map((request) => request.url);
    assert.equal(urls[0], 'https://fetch.example.test/v2/scrape');
    assert.equal(urls[1], 'https://search.example.test/v1/search');
    assert.equal(urls[2], 'https://sandbox.example.test/v2/sandboxes');
    assert.ok(urls[3].startsWith('https://sandbox-runtime.example.test/'));
    assert.ok(urls.every((url) => !url.includes('process.fetch')
      && !url.includes('process.search')
      && !url.includes('process.sandbox')
      && !url.includes('process.runtime')));

    assert.equal(requests[0].init.headers.Authorization, 'Bearer fc-key');
    assert.equal(requests[1].init.headers['X-API-Key'], 'kn-key');
    assert.equal(requests[2].init.headers['X-API-Key'], 'sandbox-key');
    assert.equal(JSON.parse(requests[2].init.body).templateID, 'base');
  } finally {
    for (const key of keys) {
      if (saved[key] === undefined) delete process.env[key];
      else process.env[key] = saved[key];
    }
  }
});
