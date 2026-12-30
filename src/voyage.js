/**
 * Optional Voyage embedding/rerank adapter (zero runtime dependencies).
 *
 * Configuration comes from the environment:
 *   AUDIT_VOYAGE_API_KEY        bearer token (required; presence enables adapter)
 *   AUDIT_VOYAGE_API_URL        API base URL (default https://api.voyageai.com/v1)
 *   AUDIT_VOYAGE_EMBED_MODEL    default embedding model (default voyage-3)
 *   AUDIT_VOYAGE_RERANK_MODEL   default rerank model (default rerank-2)
 *
 * The API URL must use HTTPS so the bearer token is never sent in cleartext.
 * Callers may inject a fetch implementation and per-call overrides, which
 * keeps the adapter fully testable and optional.
 *
 * Endpoints:
 *   POST {apiUrl}/embeddings  { model, input, input_type? }
 *     -> { model, data: [{ index, embedding }], usage }
 *   POST {apiUrl}/rerank      { query, documents, model, top_k? }
 *     -> { model, data: [{ index, relevance_score }], usage }
 */

export const DEFAULT_VOYAGE_API_URL = 'https://ai.mongodb.com/v1';
export const DEFAULT_EMBED_MODEL = 'voyage-code-4';
export const DEFAULT_RERANK_MODEL = 'rerank-3-lite';
export const DEFAULT_TIMEOUT_MS = 30000;

export class VoyageError extends Error {
  constructor(message, { status, body, cause } = {}) {
    super(message);
    this.name = 'VoyageError';
    this.status = status ?? null;
    this.body = body ?? null;
    if (cause !== undefined) this.cause = cause;
  }
}

function envValue(env, name) {
  if (typeof env === 'function') {
    try {
      return env(name);
    } catch {
      return undefined;
    }
  }
  const source = env ?? process.env;
  return source ? source[name] : undefined;
}

/** Resolve Voyage configuration from an env object or lookup function. */
export function resolveVoyageConfig(env = process.env) {
  const apiKey = String(envValue(env, 'AUDIT_VOYAGE_API_KEY') ?? envValue(env, 'AUDIT_EMBED_API_KEY') ?? '').trim();
  const rawUrl = String(envValue(env, 'AUDIT_VOYAGE_API_URL') ?? envValue(env, 'AUDIT_EMBED_API_URL') ?? '').trim();
  const apiUrl = (rawUrl || DEFAULT_VOYAGE_API_URL).replace(/\/+$/, '');
  const embedModel =
    String(envValue(env, 'AUDIT_VOYAGE_EMBED_MODEL') ?? envValue(env, 'AUDIT_EMBED_MODEL') ?? '').trim() ||
    DEFAULT_EMBED_MODEL;
  const rerankModel =
    String(envValue(env, 'AUDIT_VOYAGE_RERANK_MODEL') ?? envValue(env, 'AUDIT_RERANK_MODEL') ?? '').trim() ||
    DEFAULT_RERANK_MODEL;
  return { apiKey, apiUrl, embedModel, rerankModel, configured: Boolean(apiKey) };
}

/** True when AUDIT_VOYAGE_API_KEY is present. The adapter is otherwise unused. */
export function isVoyageConfigured(env = process.env) {
  return Boolean(resolveVoyageConfig(env).apiKey);
}

function normalizeApiUrl(raw) {
  const value = String(raw ?? '').trim().replace(/\/+$/, '');
  if (!value) throw new VoyageError('Voyage API URL is empty');
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new VoyageError(`invalid Voyage API URL: ${value}`);
  }
  if (parsed.protocol !== 'https:') {
    throw new VoyageError(`Voyage API URL must use https: ${value}`);
  }
  if (!parsed.hostname) {
    throw new VoyageError(`Voyage API URL is missing a host: ${value}`);
  }
  return value;
}

function resolveContext(options = {}) {
  const env = options.env ?? process.env;
  const config = resolveVoyageConfig(env);
  const apiKey = String(options.apiKey ?? config.apiKey).trim();
  if (!apiKey) {
    throw new VoyageError('Voyage is not configured: set AUDIT_VOYAGE_API_KEY');
  }
  const apiUrl = normalizeApiUrl(options.apiUrl ?? options.baseUrl ?? config.apiUrl);
  const fetchImpl = options.fetch ?? options.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== 'function') {
    throw new VoyageError('fetch is not available; pass options.fetch');
  }
  const timeoutMs = Number.isFinite(options.timeoutMs) ? Number(options.timeoutMs) : DEFAULT_TIMEOUT_MS;
  return { apiKey, apiUrl, fetchImpl, timeoutMs };
}

function authHeaders(apiKey) {
  return {
    'Content-Type': 'application/json',
    Accept: 'application/json',
    Authorization: `Bearer ${apiKey}`,
  };
}

async function postJson(ctx, path, payload) {
  const url = `${ctx.apiUrl}${path}`;
  const init = {
    method: 'POST',
    headers: authHeaders(ctx.apiKey),
    body: JSON.stringify(payload),
  };
  if (
    ctx.timeoutMs > 0 &&
    typeof AbortSignal !== 'undefined' &&
    typeof AbortSignal.timeout === 'function'
  ) {
    init.signal = AbortSignal.timeout(ctx.timeoutMs);
  }
  let res;
  try {
    res = await ctx.fetchImpl(url, init);
  } catch (err) {
    throw new VoyageError(`Voyage request failed: ${err?.message ?? err}`, { cause: err });
  }
  let text = '';
  try {
    text = typeof res?.text === 'function' ? await res.text() : '';
  } catch (err) {
    throw new VoyageError(`Voyage response could not be read: ${err?.message ?? err}`, {
      status: res?.status,
      cause: err,
    });
  }
  let body = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = text;
  }
  const ok = res?.ok ?? (Number(res?.status) >= 200 && Number(res?.status) < 300);
  if (!ok) {
    const detail =
      typeof body === 'string'
        ? body
        : body?.message ?? body?.error ?? (body ? JSON.stringify(body) : text);
    const snippet = String(detail ?? '')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 300);
    throw new VoyageError(`Voyage request failed: HTTP ${res?.status}${snippet ? ` ${snippet}` : ''}`, {
      status: res?.status,
      body,
    });
  }
  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    throw new VoyageError('Voyage response was not a JSON object', {
      status: res?.status,
      body,
    });
  }
  return body;
}

/**
 * Embed texts with Voyage. Returns embeddings in the same order as the input
 * texts: `{ model, embeddings, usage, raw }`.
 *
 * options: { model?, inputType?, fetch?, fetchImpl?, env?, apiKey?, apiUrl?, timeoutMs? }
 */
export async function embed(texts, options = {}) {
  if (!Array.isArray(texts)) {
    throw new VoyageError('embed requires an array of texts');
  }
  const input = texts.map((text, index) => {
    if (typeof text !== 'string') {
      throw new VoyageError(`embed text at index ${index} must be a string`);
    }
    return text;
  });
  const opts = options ?? {};
  const envConfig = resolveVoyageConfig(opts.env ?? process.env);
  const model = String(opts.model ?? '').trim() || envConfig.embedModel;
  let inputType = opts.inputType ?? opts.input_type;
  if (inputType !== undefined && inputType !== null && String(inputType).trim() !== '') {
    inputType = String(inputType).trim().toLowerCase();
    if (inputType !== 'query' && inputType !== 'document') {
      throw new VoyageError(
        `unsupported inputType ${JSON.stringify(opts.inputType)} (want "query" or "document")`,
      );
    }
  } else {
    inputType = '';
  }
  const ctx = resolveContext(opts);
  if (input.length === 0) {
    return { model, embeddings: [], usage: null, raw: null };
  }
  const payload = {
    model,
    input,
    ...(inputType ? { input_type: inputType } : {}),
  };
  const body = await postJson(ctx, '/embeddings', payload);
  if (!Array.isArray(body.data)) {
    throw new VoyageError('Voyage embeddings response is missing data', { body });
  }
  const indexed = body.data.map((item, position) => {
    if (!item || typeof item !== 'object' || !Array.isArray(item.embedding)) {
      throw new VoyageError(`Voyage embedding item at position ${position} is malformed`, { body });
    }
    const index = Number.isInteger(item.index) ? item.index : position;
    if (index < 0 || index >= input.length) {
      throw new VoyageError(`Voyage embedding index ${index} is out of range`, { body });
    }
    return { index, embedding: item.embedding };
  });
  indexed.sort((a, b) => a.index - b.index);
  if (indexed.length !== input.length) {
    throw new VoyageError(
      `Voyage returned ${indexed.length} embeddings for ${input.length} inputs`,
      { body },
    );
  }
  for (let i = 0; i < indexed.length; i += 1) {
    if (indexed[i].index !== i) {
      throw new VoyageError(`Voyage embeddings are missing index ${i}`, { body });
    }
  }
  return {
    model: typeof body.model === 'string' && body.model ? body.model : model,
    embeddings: indexed.map((item) => item.embedding),
    usage: body.usage ?? null,
    raw: body,
  };
}

/**
 * Rerank documents for a query. Results are sorted by descending score and
 * sliced to topK when provided:
 *   `{ model, results: [{ index, score, document }], usage, raw }`.
 *
 * options: { model?, topK?, fetch?, fetchImpl?, env?, apiKey?, apiUrl?, timeoutMs? }
 */
export async function rerank(query, documents, options = {}) {
  if (typeof query !== 'string' || query.trim() === '') {
    throw new VoyageError('rerank requires a non-empty query string');
  }
  if (!Array.isArray(documents)) {
    throw new VoyageError('rerank requires an array of documents');
  }
  const docs = documents.map((doc, index) => {
    if (typeof doc !== 'string') {
      throw new VoyageError(`rerank document at index ${index} must be a string`);
    }
    return doc;
  });
  const opts = options ?? {};
  const envConfig = resolveVoyageConfig(opts.env ?? process.env);
  const model = String(opts.model ?? '').trim() || envConfig.rerankModel;
  let topK;
  if (opts.topK !== undefined && opts.topK !== null) {
    topK = Number(opts.topK);
    if (!Number.isInteger(topK) || topK < 1) {
      throw new VoyageError('rerank topK must be a positive integer');
    }
  }
  const ctx = resolveContext(opts);
  if (docs.length === 0) {
    return { model, results: [], usage: null, raw: null };
  }
  const payload = {
    query,
    documents: docs,
    model,
    ...(topK !== undefined ? { top_k: topK } : {}),
  };
  const body = await postJson(ctx, '/rerank', payload);
  if (!Array.isArray(body.data)) {
    throw new VoyageError('Voyage rerank response is missing data', { body });
  }
  const results = body.data.map((item, position) => {
    if (!item || typeof item !== 'object') {
      throw new VoyageError(`Voyage rerank item at position ${position} is malformed`, { body });
    }
    const index = Number.isInteger(item.index) ? item.index : -1;
    if (index < 0 || index >= docs.length) {
      throw new VoyageError(`Voyage rerank index ${index} is out of range`, { body });
    }
    const parsedScore = Number(item.relevance_score ?? item.score ?? 0);
    return {
      index,
      score: Number.isFinite(parsedScore) ? parsedScore : 0,
      document: docs[index],
    };
  });
  results.sort((a, b) => b.score - a.score || a.index - b.index);
  const limited = topK !== undefined ? results.slice(0, topK) : results;
  return {
    model: typeof body.model === 'string' && body.model ? body.model : model,
    results: limited,
    usage: body.usage ?? null,
    raw: body,
  };
}
