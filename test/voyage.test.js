import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_EMBED_MODEL,
  DEFAULT_RERANK_MODEL,
  DEFAULT_VOYAGE_API_URL,
  VoyageError,
  embed,
  isVoyageConfigured,
  rerank,
  resolveVoyageConfig,
} from '../src/voyage.js';

function fakeFetch(handler) {
  const calls = [];
  const fetch = async (url, init = {}) => {
    const parsed = init.body ? JSON.parse(init.body) : null;
    calls.push({ url, init, body: parsed });
    const reply = (await handler(url, init, parsed)) ?? {};
    const status = reply.status ?? 200;
    const text =
      reply.text !== undefined ? reply.text : JSON.stringify(reply.json ?? {});
    return {
      ok: reply.ok ?? (status >= 200 && status < 300),
      status,
      text: async () => text,
    };
  };
  return { fetch, calls };
}

const ENV = {
  AUDIT_VOYAGE_API_KEY: 'test-voyage-key',
  AUDIT_VOYAGE_API_URL: 'https://api.voyage.test/v1',
};

test('isVoyageConfigured and resolveVoyageConfig handle env objects and functions', () => {
  assert.equal(isVoyageConfigured({}), false);
  assert.equal(isVoyageConfigured({ AUDIT_VOYAGE_API_KEY: '   ' }), false);
  assert.equal(isVoyageConfigured(ENV), true);
  assert.equal(isVoyageConfigured((name) => (name === 'AUDIT_VOYAGE_API_KEY' ? 'k' : '')), true);
  assert.equal(isVoyageConfigured(() => undefined), false);

  const defaults = resolveVoyageConfig({ AUDIT_VOYAGE_API_KEY: ' k ' });
  assert.equal(defaults.apiKey, 'k');
  assert.equal(defaults.apiUrl, DEFAULT_VOYAGE_API_URL);
  assert.equal(defaults.embedModel, DEFAULT_EMBED_MODEL);
  assert.equal(defaults.rerankModel, DEFAULT_RERANK_MODEL);
  assert.equal(defaults.configured, true);

  const custom = resolveVoyageConfig({
    AUDIT_VOYAGE_API_KEY: 'k',
    AUDIT_VOYAGE_API_URL: 'https://example.test/api///',
    AUDIT_VOYAGE_EMBED_MODEL: 'embed-x',
    AUDIT_VOYAGE_RERANK_MODEL: 'rerank-x',
  });
  assert.equal(custom.apiUrl, 'https://example.test/api');
  assert.equal(custom.embedModel, 'embed-x');
  assert.equal(custom.rerankModel, 'rerank-x');
});

test('embed sends a Voyage embeddings request and restores input order', async () => {
  const { fetch, calls } = fakeFetch(() => ({
    json: {
      object: 'list',
      model: 'voyage-3',
      data: [
        { object: 'embedding', index: 1, embedding: [0.2, 0.4] },
        { object: 'embedding', index: 0, embedding: [0.1, 0.3] },
      ],
      usage: { total_tokens: 7 },
    },
  }));
  const result = await embed(['first', 'second'], {
    env: ENV,
    fetch,
    inputType: 'query',
  });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://api.voyage.test/v1/embeddings');
  assert.equal(calls[0].init.method, 'POST');
  assert.equal(calls[0].init.headers.Authorization, 'Bearer test-voyage-key');
  assert.equal(calls[0].init.headers['Content-Type'], 'application/json');
  assert.equal(calls[0].init.headers.Accept, 'application/json');
  assert.deepEqual(calls[0].body, {
    model: DEFAULT_EMBED_MODEL,
    input: ['first', 'second'],
    input_type: 'query',
  });
  assert.deepEqual(result.embeddings, [
    [0.1, 0.3],
    [0.2, 0.4],
  ]);
  assert.equal(result.model, 'voyage-3');
  assert.deepEqual(result.usage, { total_tokens: 7 });
  assert.ok(result.raw.data);
});

test('embed honors per-call model/inputType and env model, omits input_type when unset', async () => {
  const { fetch, calls } = fakeFetch((url, init, body) => ({
    json: {
      data: body.input.map((_, index) => ({ index, embedding: [index] })),
      model: body.model,
    },
  }));
  await embed(['a'], { env: { ...ENV, AUDIT_VOYAGE_EMBED_MODEL: 'env-embed' }, fetch });
  assert.equal(calls[0].body.model, 'env-embed');
  assert.equal('input_type' in calls[0].body, false);

  await embed(['a'], {
    env: ENV,
    fetch,
    model: 'custom-embed',
    inputType: 'document',
  });
  assert.equal(calls[1].body.model, 'custom-embed');
  assert.equal(calls[1].body.input_type, 'document');

  // fetchImpl alias also works.
  const alias = fakeFetch(() => ({ json: { data: [{ index: 0, embedding: [1] }] } }));
  await embed(['x'], { env: ENV, fetchImpl: alias.fetch, inputType: undefined });
  assert.equal(alias.calls.length, 1);
  assert.equal('input_type' in alias.calls[0].body, false);
});

test('embed returns early for empty input without calling fetch', async () => {
  const { fetch, calls } = fakeFetch(() => {
    throw new Error('should not be called');
  });
  const result = await embed([], { env: ENV, fetch });
  assert.deepEqual(result.embeddings, []);
  assert.equal(result.usage, null);
  assert.equal(calls.length, 0);
});

test('embed validates input, configuration and response shape', async () => {
  await assert.rejects(() => embed('not-array', { env: ENV, fetch: async () => {} }), VoyageError);
  await assert.rejects(
    () => embed([1], { env: ENV, fetch: async () => {} }),
    /text at index 0 must be a string/,
  );
  await assert.rejects(
    () => embed(['a'], { env: ENV, fetch: async () => {}, inputType: 'other' }),
    /unsupported inputType/,
  );
  await assert.rejects(
    () => embed(['a'], { env: {}, fetch: async () => {} }),
    /Voyage is not configured/,
  );
  await assert.rejects(
    () => embed(['a'], { env: ENV, apiUrl: 'http://api.voyage.test/v1', fetch: async () => {} }),
    /must use https/,
  );
  await assert.rejects(
    () => embed(['a'], { env: ENV, apiUrl: 'not a url', fetch: async () => {} }),
    /invalid Voyage API URL/,
  );

  const missingData = fakeFetch(() => ({ json: { model: 'm' } }));
  await assert.rejects(() => embed(['a'], { env: ENV, fetch: missingData.fetch }), /missing data/);

  const wrongCount = fakeFetch(() => ({ json: { data: [{ index: 0, embedding: [1] }] } }));
  await assert.rejects(
    () => embed(['a', 'b'], { env: ENV, fetch: wrongCount.fetch }),
    /returned 1 embeddings for 2 inputs/,
  );

  const badItem = fakeFetch(() => ({ json: { data: [{ index: 0 }] } }));
  await assert.rejects(() => embed(['a'], { env: ENV, fetch: badItem.fetch }), /malformed/);

  const badIndex = fakeFetch(() => ({ json: { data: [{ index: 5, embedding: [1] }] } }));
  await assert.rejects(() => embed(['a'], { env: ENV, fetch: badIndex.fetch }), /out of range/);

  const duplicateIndex = fakeFetch(() => ({
    json: { data: [{ index: 0, embedding: [1] }, { index: 0, embedding: [2] }] },
  }));
  await assert.rejects(
    () => embed(['a', 'b'], { env: ENV, fetch: duplicateIndex.fetch }),
    /missing index 1/,
  );
});

test('embed surfaces HTTP, network and non-JSON errors as VoyageError', async () => {
  const errFetch = fakeFetch(() => ({
    status: 401,
    json: { message: 'invalid api key' },
  }));
  await assert.rejects(
    () => embed(['a'], { env: ENV, fetch: errFetch.fetch }),
    (err) => {
      assert.ok(err instanceof VoyageError);
      assert.equal(err.status, 401);
      assert.match(err.message, /HTTP 401/);
      assert.match(err.message, /invalid api key/);
      return true;
    },
  );

  const network = async () => {
    throw new Error('socket closed');
  };
  await assert.rejects(
    () => embed(['a'], { env: ENV, fetch: network }),
    /Voyage request failed: socket closed/,
  );

  const nonJson = fakeFetch(() => ({ text: '<html>ok</html>', status: 200 }));
  await assert.rejects(() => embed(['a'], { env: ENV, fetch: nonJson.fetch }), /not a JSON object/);
});

test('rerank sends a Voyage rerank request, sorts and maps documents', async () => {
  const { fetch, calls } = fakeFetch(() => ({
    json: {
      model: 'rerank-2',
      data: [
        { index: 0, relevance_score: 0.15 },
        { index: 2, relevance_score: 0.9 },
        { index: 1, relevance_score: 0.5 },
      ],
      usage: { total_tokens: 12 },
    },
  }));
  const docs = ['alpha', 'beta', 'gamma'];
  const result = await rerank('find beta', docs, {
    env: ENV,
    fetch,
    topK: 2,
  });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://api.voyage.test/v1/rerank');
  assert.equal(calls[0].init.method, 'POST');
  assert.equal(calls[0].init.headers.Authorization, 'Bearer test-voyage-key');
  assert.deepEqual(calls[0].body, {
    query: 'find beta',
    documents: docs,
    model: DEFAULT_RERANK_MODEL,
    top_k: 2,
  });
  assert.deepEqual(result.results, [
    { index: 2, score: 0.9, document: 'gamma' },
    { index: 1, score: 0.5, document: 'beta' },
  ]);
  assert.equal(result.model, 'rerank-2');
  assert.deepEqual(result.usage, { total_tokens: 12 });
});

test('rerank honors options/env models and omits top_k when absent', async () => {
  const { fetch, calls } = fakeFetch((url, init, body) => ({
    json: {
      data: body.documents.map((_, index) => ({ index, relevance_score: index / 10 })),
      model: body.model,
    },
  }));
  await rerank('q', ['a', 'b'], {
    env: { ...ENV, AUDIT_VOYAGE_RERANK_MODEL: 'env-rerank' },
    fetch,
  });
  assert.equal(calls[0].body.model, 'env-rerank');
  assert.equal('top_k' in calls[0].body, false);
  assert.deepEqual(
    calls[0].body.documents,
    ['a', 'b'],
  );

  await rerank('q', ['a'], { env: ENV, fetch, model: 'custom-rerank', topK: 1 });
  assert.equal(calls[1].body.model, 'custom-rerank');
  assert.equal(calls[1].body.top_k, 1);
});

test('rerank returns early for empty documents and validates arguments', async () => {
  const { fetch, calls } = fakeFetch(() => {
    throw new Error('should not be called');
  });
  const empty = await rerank('q', [], { env: ENV, fetch });
  assert.deepEqual(empty.results, []);
  assert.equal(calls.length, 0);

  await assert.rejects(() => rerank('', ['a'], { env: ENV, fetch }), /non-empty query/);
  await assert.rejects(() => rerank('q', 'nope', { env: ENV, fetch }), /array of documents/);
  await assert.rejects(() => rerank('q', [1], { env: ENV, fetch }), /document at index 0/);
  await assert.rejects(() => rerank('q', ['a'], { env: ENV, fetch, topK: 0 }), /topK/);
  await assert.rejects(() => rerank('q', ['a'], { env: ENV, fetch, topK: 1.5 }), /topK/);
  await assert.rejects(() => rerank('q', ['a'], { env: {}, fetch }), /not configured/);
  await assert.rejects(
    () => rerank('q', ['a'], { env: ENV, apiUrl: 'http://api.voyage.test', fetch }),
    /must use https/,
  );
});

test('rerank surfaces HTTP and response shape errors', async () => {
  const errFetch = fakeFetch(() => ({ status: 429, json: { error: 'rate limited' } }));
  await assert.rejects(
    () => rerank('q', ['a'], { env: ENV, fetch: errFetch.fetch }),
    (err) => err instanceof VoyageError && err.status === 429 && /rate limited/.test(err.message),
  );

  const noData = fakeFetch(() => ({ json: {} }));
  await assert.rejects(() => rerank('q', ['a'], { env: ENV, fetch: noData.fetch }), /missing data/);

  const badIndex = fakeFetch(() => ({ json: { data: [{ index: 9, relevance_score: 1 }] } }));
  await assert.rejects(
    () => rerank('q', ['a'], { env: ENV, fetch: badIndex.fetch }),
    /out of range/,
  );

  const badItem = fakeFetch(() => ({ json: { data: [null] } }));
  await assert.rejects(() => rerank('q', ['a'], { env: ENV, fetch: badItem.fetch }), /malformed/);
});

test('adapter is optional and does not read process.env when an env is supplied', () => {
  const before = process.env.AUDIT_VOYAGE_API_KEY;
  try {
    process.env.AUDIT_VOYAGE_API_KEY = 'from-process';
    assert.equal(isVoyageConfigured({}), false);
    assert.equal(isVoyageConfigured(), true);
  } finally {
    if (before === undefined) delete process.env.AUDIT_VOYAGE_API_KEY;
    else process.env.AUDIT_VOYAGE_API_KEY = before;
  }
});
