/**
 * Optional external service registry. Never exposes API key values.
 *
 * Each service is configured entirely by the user: an API key plus the
 * base URL of the service they use. No endpoint is bundled.
 */

import { createWebFetchClient } from './web-fetch.js';
import { createWebSearchClient } from './web-search.js';
import { createSandboxClient } from './sandbox.js';

const DEFAULT_SANDBOX_TEMPLATE_ID = 'base';

export function providerStatus(env = process.env) {
  return {
    fetch: {
      configured: Boolean(env.AUDIT_FETCH_API_KEY && env.AUDIT_FETCH_API_URL),
      envVar: 'AUDIT_FETCH_API_KEY + AUDIT_FETCH_API_URL',
    },
    search: {
      configured: Boolean(env.AUDIT_SEARCH_API_KEY && env.AUDIT_SEARCH_API_URL),
      envVar: 'AUDIT_SEARCH_API_KEY + AUDIT_SEARCH_API_URL',
    },
    sandbox: {
      configured: Boolean(
        env.AUDIT_SANDBOX_API_KEY && env.AUDIT_SANDBOX_API_URL && env.AUDIT_SANDBOX_RUNTIME_URL,
      ),
      envVar: 'AUDIT_SANDBOX_API_KEY + AUDIT_SANDBOX_API_URL + AUDIT_SANDBOX_RUNTIME_URL',
    },
  };
}

export function createProviders({ env = process.env, fetchImpl = fetch } = {}) {
  const sourceEnv = env ?? {};
  const webFetch =
    sourceEnv.AUDIT_FETCH_API_KEY && sourceEnv.AUDIT_FETCH_API_URL
      ? createWebFetchClient({
          apiKey: sourceEnv.AUDIT_FETCH_API_KEY,
          baseUrl: sourceEnv.AUDIT_FETCH_API_URL,
          fetchImpl,
        })
      : null;
  const search =
    sourceEnv.AUDIT_SEARCH_API_KEY && sourceEnv.AUDIT_SEARCH_API_URL
      ? createWebSearchClient({
          apiKey: sourceEnv.AUDIT_SEARCH_API_KEY,
          baseUrl: sourceEnv.AUDIT_SEARCH_API_URL,
          fetchImpl,
        })
      : null;
  const sandbox =
    sourceEnv.AUDIT_SANDBOX_API_KEY &&
    sourceEnv.AUDIT_SANDBOX_API_URL &&
    sourceEnv.AUDIT_SANDBOX_RUNTIME_URL
      ? createSandboxClient({
          apiKey: sourceEnv.AUDIT_SANDBOX_API_KEY,
          baseUrl: sourceEnv.AUDIT_SANDBOX_API_URL,
          runtimeBaseUrl: sourceEnv.AUDIT_SANDBOX_RUNTIME_URL,
          templateId: sourceEnv.AUDIT_SANDBOX_TEMPLATE_ID || DEFAULT_SANDBOX_TEMPLATE_ID,
          fetchImpl,
        })
      : null;
  return { fetch: webFetch, search, sandbox };
}
