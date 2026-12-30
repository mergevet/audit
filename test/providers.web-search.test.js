import test from 'node:test';
import assert from 'node:assert/strict';
import {
  WebSearchError,
  buildSearchRequest,
  createWebSearchClient,
  isConfigured,
} from '../src/providers/web-search.js';

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

test('search buildSearchRequest produces deterministic URL, auth header and body', () => {
  const req = buildSearchRequest('kn-key', 'https://search.example.test/', {
    query: 'ssrf',
    max_results: 3,
  });
  assert.equal(req.url, 'https://search.example.test/v1/search');
  assert.equal(req.init.method, 'POST');
  assert.equal(req.init.headers['X-API-Key'], 'kn-key');
  assert.equal(req.init.headers['Content-Type'], 'application/json');
  assert.deepEqual(JSON.parse(req.init.body), { query: 'ssrf', max_results: 3 });
});

test('search search maps options and normalizes results', async () => {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    return jsonResponse({
      query: 'ssrf',
      mode: 'pro',
      results: [
        {
          title: 'A',
          url: 'https://a.test',
          snippet: 'snippet a',
          published_at: '2026-01-01T00:00:00Z',
          acquired_at: '2026-01-02T00:00:00Z',
        },
        { title: 'B', url: 'https://b.test', description: 'description b' },
      ],
    });
  };
  const client = createWebSearchClient({ apiKey: 'kn-secret', fetchImpl , baseUrl: 'https://search.example.test'});
  const result = await client.search('ssrf', {
    limit: 5,
    site: 'example.com',
    freshness: 'week',
    timeoutMs: 1234,
  });

  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://search.example.test/v1/search');
  assert.equal(calls[0].init.method, 'POST');
  assert.equal(calls[0].init.headers['X-API-Key'], 'kn-secret');
  assert.ok(calls[0].init.signal instanceof AbortSignal);
  assert.deepEqual(JSON.parse(calls[0].init.body), {
    query: 'ssrf',
    max_results: 5,
    site: 'example.com',
    published_after: '7d',
  });
  assert.deepEqual(result, {
    query: 'ssrf',
    results: [
      { title: 'A', url: 'https://a.test', snippet: 'snippet a', publishedAt: '2026-01-01T00:00:00Z' },
      { title: 'B', url: 'https://b.test', snippet: 'description b' },
    ],
  });
});

test('search search accepts defensive response shapes and maps freshness aliases', async () => {
  const shapes = [
    { data: { results: [{ title: 'T', url: 'https://t.test', snippet: 'S' }] } },
    { items: [{ title: 'T', url: 'https://t.test', snippet: 'S' }] },
    { web: { results: [{ title: 'T', url: 'https://t.test', snippet: 'S' }] } },
    { data: [{ title: 'T', url: 'https://t.test', snippet: 'S' }] },
    { query: 'q', results: [] },
  ];
  for (const payload of shapes) {
    const client = createWebSearchClient({
      apiKey: 'k',
      baseUrl: 'https://search.example.test/',
      fetchImpl: async () => jsonResponse(payload),
    });
    const result = await client.search('q');
    assert.equal(result.query, 'q');
    if (Array.isArray(payload.results) && payload.results.length === 0) {
      assert.deepEqual(result.results, []);
    } else {
      assert.deepEqual(result.results, [{ title: 'T', url: 'https://t.test', snippet: 'S' }]);
    }
  }

  let seenBody;
  const aliasClient = createWebSearchClient({
    apiKey: 'k',
    baseUrl: 'https://search.example.test',
    fetchImpl: async (url, init) => {
      seenBody = JSON.parse(init.body);
      return jsonResponse({ query: 'q', results: [] });
    },
  });
  await aliasClient.search('q', { freshness: 'day' });
  assert.equal(seenBody.published_after, '1d');
  await aliasClient.search('q', { freshness: '36h' });
  assert.equal(seenBody.published_after, '36h');
  await aliasClient.search('q', { excludeDomains: ['pinterest.com'], snippetMaxLength: 200, mode: 'realtime' });
  assert.deepEqual(seenBody, {
    query: 'q',
    max_results: 10,
    exclude_domains: ['pinterest.com'],
    snippet_max_length: 200,
    mode: 'realtime',
  });
});

test('search search handles empty object response and non-2xx errors', async () => {
  const empty = createWebSearchClient({
    apiKey: 'k',
    baseUrl: 'https://search.example.test',
    fetchImpl: async () => jsonResponse({}),
  });
  assert.deepEqual(await empty.search('q'), { query: 'q', results: [] });

  const failing = createWebSearchClient({
    apiKey: 'kn-super-secret',
    baseUrl: 'https://search.example.test',
    fetchImpl: async () => jsonResponse({ error: 'Unauthorized', message: 'missing key' }, 401),
  });
  await assert.rejects(
    () => failing.search('q'),
    (err) => {
      assert.ok(err instanceof WebSearchError);
      assert.equal(err.name, 'WebSearchError');
      assert.equal(err.status, 401);
      assert.deepEqual(err.body, { error: 'Unauthorized', message: 'missing key' });
      assert.match(err.message, /401/);
      assert.match(err.message, /missing key/);
      assert.ok(!err.message.includes('kn-super-secret'));
      return true;
    },
  );
});

test('search throws a clear error when AUDIT_SEARCH_API_KEY is missing', async () => {
  let called = false;
  const client = createWebSearchClient({
    apiKey: '',
    baseUrl: 'https://search.example.test',
    fetchImpl: async () => {
      called = true;
      return jsonResponse({});
    },
  });
  await assert.rejects(() => client.search('q'), /AUDIT_SEARCH_API_KEY is not set/);
  await assert.rejects(() => client.createMonitor('q'), /AUDIT_SEARCH_API_KEY is not set/);
  assert.equal(called, false);
  assert.equal(isConfigured({ AUDIT_SEARCH_API_KEY: 'x', AUDIT_SEARCH_API_URL: 'https://example.test' }), true);
  assert.equal(isConfigured({ AUDIT_SEARCH_API_KEY: 'x' }), false);
  assert.equal(isConfigured({}), false);
});

test('search monitors create, list, check and trigger shapes follow v2 API', async () => {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    if (url.endsWith('/v2/monitors') && init.method === 'POST') {
      const body = JSON.parse(init.body);
      if (body.monitors) return jsonResponse({ monitors: body.monitors.map((m, i) => ({ id: `mon_${i}`, ...m })) }, 201);
      return jsonResponse({ id: 'mon_1', status: 'active', ...body }, 201);
    }
    if (url.includes('/v2/monitors?') && init.method === 'GET') {
      return jsonResponse({
        data: [{ id: 'mon_1', status: 'active', search: { query: 'breaches' } }],
        has_more: true,
        next_cursor: 'cursor_2',
      });
    }
    if (url.includes('/deliveries') && init.method === 'GET') {
      return jsonResponse({
        data: [
          {
            id: 'dlv_1',
            delivered_at: '2026-12-07T08:00:00Z',
            results: [
              {
                title: 'Breach',
                url: 'https://news.test/breach',
                snippet: 'x',
                published_at: '2026-12-06T00:00:00Z',
                importance: 'major',
              },
            ],
          },
        ],
        has_more: false,
      });
    }
    if (url.endsWith('/trigger') && init.method === 'POST') {
      return jsonResponse({ id: 'mon_1', status: 'active' }, 202);
    }
    return jsonResponse({ error: 'not found' }, 404);
  };
  const client = createWebSearchClient({ apiKey: 'kn-key', fetchImpl , baseUrl: 'https://search.example.test'});

  const created = await client.createMonitor('breaches', {
    limit: 5,
    live: true,
    name: 'Breaches',
    minImportance: 'notable',
  });
  assert.equal(created.id, 'mon_1');
  assert.equal(calls[0].url, 'https://search.example.test/v2/monitors');
  assert.equal(calls[0].init.headers['X-API-Key'], 'kn-key');
  assert.deepEqual(JSON.parse(calls[0].init.body), {
    search: { query: 'breaches' },
    name: 'Breaches',
    schedule: 'live',
    max_results: 5,
    min_importance: 'notable',
  });

  const bulk = await client.createMonitor(['a', 'b'], { limit: 3 });
  assert.equal(bulk.monitors.length, 2);
  assert.deepEqual(JSON.parse(calls[1].init.body), {
    monitors: [
      { search: { query: 'a' }, max_results: 3 },
      { search: { query: 'b' }, max_results: 3 },
    ],
  });

  const live = await client.liveMonitor('zero-days', { limit: 2 });
  assert.equal(live.schedule, 'live');
  assert.deepEqual(JSON.parse(calls[2].init.body), {
    search: { query: 'zero-days' },
    schedule: 'live',
    max_results: 2,
  });

  const listed = await client.listMonitors({ status: 'active', limit: 10 });
  assert.equal(calls[3].url, 'https://search.example.test/v2/monitors?status=active&limit=10');
  assert.equal(calls[3].init.method, 'GET');
  assert.equal(calls[3].init.headers['X-API-Key'], 'kn-key');
  assert.equal(listed.monitors.length, 1);
  assert.equal(listed.hasMore, true);
  assert.equal(listed.nextCursor, 'cursor_2');
  assert.equal(listed.raw.next_cursor, 'cursor_2');

  const checked = await client.checkMonitor('mon_1', { limit: 5, order: 'desc' });
  assert.equal(calls[4].url, 'https://search.example.test/v2/monitors/mon_1/deliveries?limit=5&order=desc');
  assert.equal(calls[4].init.method, 'GET');
  assert.deepEqual(checked, {
    monitorId: 'mon_1',
    deliveries: [
      {
        id: 'dlv_1',
        deliveredAt: '2026-12-07T08:00:00Z',
        results: [
          {
            title: 'Breach',
            url: 'https://news.test/breach',
            snippet: 'x',
            publishedAt: '2026-12-06T00:00:00Z',
            importance: 'major',
          },
        ],
      },
    ],
    hasMore: false,
    raw: checked.raw,
  });
  assert.equal(checked.raw.data[0].id, 'dlv_1');

  const triggered = await client.triggerMonitor('mon_1');
  assert.equal(triggered.id, 'mon_1');
  assert.equal(calls[5].url, 'https://search.example.test/v2/monitors/mon_1/trigger');
  assert.equal(calls[5].init.method, 'POST');
  assert.equal(calls[5].init.headers['X-API-Key'], 'kn-key');

  await client.createMonitor('unlimited', { limit: null });
  assert.deepEqual(JSON.parse(calls[6].init.body), {
    search: { query: 'unlimited' },
    max_results: null,
  });

  await client.createMonitor('default-limit');
  assert.deepEqual(JSON.parse(calls[7].init.body), {
    search: { query: 'default-limit' },
    max_results: 10,
  });
});

test('search monitor ids are URL-encoded in deliveries and trigger paths', async () => {
  const calls = [];
  const client = createWebSearchClient({
    apiKey: 'kn-key',
    baseUrl: 'https://search.example.test',
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      return jsonResponse({ data: [] });
    },
  });
  const id = 'mon/../1?x=2#frag';
  await client.checkMonitor(id);
  await client.triggerMonitor(id);
  const encoded = encodeURIComponent(id);
  assert.equal(calls[0].url, `https://search.example.test/v2/monitors/${encoded}/deliveries`);
  assert.equal(calls[1].url, `https://search.example.test/v2/monitors/${encoded}/trigger`);
});

test('search monitor API errors are WebSearchError', async () => {
  const client = createWebSearchClient({
    apiKey: 'k',
    baseUrl: 'https://search.example.test',
    fetchImpl: async () => jsonResponse({ message: 'monitor not found' }, 404),
  });
  await assert.rejects(
    () => client.checkMonitor('mon_missing'),
    (err) => {
      assert.ok(err instanceof WebSearchError);
      assert.equal(err.status, 404);
      assert.deepEqual(err.body, { message: 'monitor not found' });
      assert.match(err.message, /404/);
      return true;
    },
  );
});
