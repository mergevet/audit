import test from 'node:test';
import assert from 'node:assert/strict';
import { checkOnlineSearch } from '../src/dedupe.js';

test('checkOnlineSearch returns normalized limited matches', async () => {
  const calls = [];
  const search = {
    async search(query, options) {
      calls.push({ query, options });
      return {
        query,
        results: [
          { title: 'First', url: 'https://one.test', snippet: 'first snippet', published_at: '2026-01-01' },
          { title: 'Second', url: 'https://two.test', description: 'second snippet' },
          { title: 'Third', url: 'https://three.test', snippet: 'third' },
          { foo: 'bar' },
        ],
      };
    },
  };

  const result = await checkOnlineSearch({ query: 'ssrf', search, limit: 2 });
  assert.deepEqual(calls, [{ query: 'ssrf', options: { limit: 2 } }]);
  assert.deepEqual(result, {
    ok: true,
    matches: [
      { title: 'First', url: 'https://one.test', snippet: 'first snippet', published_at: '2026-01-01' },
      { title: 'Second', url: 'https://two.test', snippet: 'second snippet' },
    ],
  });
});

test('checkOnlineSearch floors limits, forwards timeoutMs and skips empty matches', async () => {
  const calls = [];
  const search = {
    async search(query, options) {
      calls.push({ query, options });
      return {
        results: [
          { title: '', url: '', snippet: 'orphan' },
          { title: 'Only title' },
          { url: 'https://only-url.test' },
          { title: 'Later', url: 'https://later.test', snippet: 'later' },
        ],
      };
    },
  };

  const result = await checkOnlineSearch({ query: 'ssrf', search, limit: 2.9, timeoutMs: 1234 });
  assert.deepEqual(calls[0], { query: 'ssrf', options: { limit: 2, timeoutMs: 1234 } });
  assert.deepEqual(result, {
    ok: true,
    matches: [
      { title: 'Only title', url: '', snippet: '' },
      { title: '', url: 'https://only-url.test', snippet: '' },
    ],
  });
});

test('checkOnlineSearch falls back to limit 5 for invalid limits and handles empty results', async () => {
  for (const limit of [0, -1, 'abc', null, undefined]) {
    let seen;
    const result = await checkOnlineSearch({
      query: 'ssrf',
      limit,
      search: {
        async search(_query, options) {
          seen = options;
          return { results: [] };
        },
      },
    });
    assert.equal(seen.limit, 5);
    assert.deepEqual(result, { ok: true, matches: [] });
  }

  const missing = await checkOnlineSearch({
    query: 'ssrf',
    search: { async search() { return {}; } },
  });
  assert.deepEqual(missing, { ok: true, matches: [] });
});

test('checkOnlineSearch fails open when search throws or rejects', async () => {
  const rejected = await checkOnlineSearch({
    query: 'ssrf',
    search: {
      async search() {
        throw new Error('upstream boom');
      },
    },
  });
  assert.deepEqual(rejected, { ok: false, error: 'upstream boom', matches: [] });

  const syncThrow = await checkOnlineSearch({
    query: 'ssrf',
    search: {
      search() {
        throw new Error('sync boom');
      },
    },
  });
  assert.deepEqual(syncThrow, { ok: false, error: 'sync boom', matches: [] });

  const nonError = await checkOnlineSearch({
    query: 'ssrf',
    search: {
      async search() {
        throw 'plain failure';
      },
    },
  });
  assert.deepEqual(nonError, { ok: false, error: 'plain failure', matches: [] });
});

test('checkOnlineSearch reports configuration errors without throwing', async () => {
  for (const search of [undefined, null, {}, { search: 'nope' }]) {
    const result = await checkOnlineSearch({ query: 'ssrf', search });
    assert.deepEqual(result, { ok: false, error: 'web search is not configured', matches: [] });
  }
});

test('checkOnlineSearch requires a non-empty query', async () => {
  let called = false;
  const search = {
    async search() {
      called = true;
      return { results: [] };
    },
  };
  for (const query of ['', '   ', null, undefined]) {
    const result = await checkOnlineSearch({ query, search });
    assert.deepEqual(result, { ok: false, error: 'query is required', matches: [] });
  }
  assert.equal(called, false);
});
