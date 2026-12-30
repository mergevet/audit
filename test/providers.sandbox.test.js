import test from 'node:test';
import assert from 'node:assert/strict';
import {
  SandboxError,
  buildCreateSandboxRequest,
  buildKillSandboxRequest,
  buildRunCodeRequest,
  createSandboxClient,
  isConfigured,
} from '../src/providers/sandbox.js';

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function encodeFrame(payload, flags = 0) {
  const data = Buffer.from(JSON.stringify(payload), 'utf8');
  const frame = Buffer.alloc(5 + data.length);
  frame[0] = flags;
  frame.writeUInt32BE(data.length, 1);
  data.copy(frame, 5);
  return frame;
}

function connectResponse(events, { endFrame } = {}) {
  const frames = events.map((event) => encodeFrame({ event }));
  frames.push(encodeFrame(endFrame ?? {}, 2));
  return new Response(Buffer.concat(frames), {
    status: 200,
    headers: { 'content-type': 'application/connect+json' },
  });
}

function decodeConnectRequestBody(body) {
  const buffer = Buffer.isBuffer(body) ? body : Buffer.from(body);
  assert.equal(buffer[0], 0);
  const length = buffer.readUInt32BE(1);
  return JSON.parse(buffer.subarray(5, 5 + length).toString('utf8'));
}

test('sandbox builders produce expected URLs, headers, JSON bodies and Connect frames', () => {
  const create = buildCreateSandboxRequest('sandbox_key', 'https://sandbox.example.test/', {
    templateId: 'base',
    timeoutMs: 90000,
    allowInternet: true,
    allowedDomains: ['api.example.com', ' *.example.org '],
    envVars: { TOKEN: 'abc', COUNT: 1 },
  });
  assert.equal(create.url, 'https://sandbox.example.test/v2/sandboxes');
  assert.equal(create.init.method, 'POST');
  assert.equal(create.init.headers['X-API-Key'], 'sandbox_key');
  assert.equal(create.init.headers['Content-Type'], 'application/json');
  assert.ok(create.init.signal instanceof AbortSignal);
  assert.deepEqual(JSON.parse(create.init.body), {
    templateID: 'base',
    timeout: 90,
    allow_internet_access: true,
    network: { allowOut: ['api.example.com', '*.example.org'], denyOut: ['0.0.0.0/0'] },
    envVars: { TOKEN: 'abc', COUNT: '1' },
  });

  const createDefault = buildCreateSandboxRequest('k', 'https://sandbox.example.test', {});
  assert.deepEqual(JSON.parse(createDefault.init.body), {
    templateID: 'base',
    timeout: 60,
    allow_internet_access: false,
  });

  const createAllowlistOnly = buildCreateSandboxRequest('k', 'https://sandbox.example.test', {
    allowInternet: false,
    allowedDomains: ['api.example.com'],
  });
  const allowlistBody = JSON.parse(createAllowlistOnly.init.body);
  assert.equal(allowlistBody.allow_internet_access, true);
  assert.deepEqual(allowlistBody.network, {
    allowOut: ['api.example.com'],
    denyOut: ['0.0.0.0/0'],
  });

  const run = buildRunCodeRequest('sandbox_key', 'https://sandbox.example.test', 'sbx_1', {
    code: 'print(1)',
    language: 'python',
    timeoutMs: 5000,
    accessToken: 'runtime_tok',
    runtimeBaseUrl: 'https://sandbox-runtime.example.test',
    envs: { FOO: 'bar' },
    cwd: '/home/user',
  });
  assert.equal(run.url, 'https://sandbox-runtime.example.test/process.Process/Start');
  assert.equal(run.init.method, 'POST');
  assert.equal(run.init.headers['Content-Type'], 'application/connect+json');
  assert.equal(run.init.headers['Connect-Protocol-Version'], '1');
  assert.equal(run.init.headers['Connect-Timeout-Ms'], '5000');
  assert.equal(run.init.headers['E2b-Sandbox-Id'], 'sbx_1');
  assert.equal(run.init.headers['E2b-Sandbox-Port'], '49983');
  assert.equal(run.init.headers['X-Access-Token'], 'runtime_tok');
  assert.equal(run.init.headers['X-API-Key'], 'sandbox_key');
  assert.ok(run.init.signal instanceof AbortSignal);
  assert.deepEqual(decodeConnectRequestBody(run.init.body), {
    process: { cmd: 'python3', args: ['-c', 'print(1)'], cwd: '/home/user', envs: { FOO: 'bar' } },
    stdin: false,
  });

  const runJs = buildRunCodeRequest('k', 'https://sandbox.example.test', 'sbx_1', {
    code: 'console.log(1)',
    language: 'javascript',
    accessToken: 't',
    runtimeBaseUrl: 'https://sandbox-runtime.example.test',
  });
  assert.deepEqual(decodeConnectRequestBody(runJs.init.body).process, {
    cmd: 'node',
    args: ['-e', 'console.log(1)'],
  });

  const runCommand = buildRunCodeRequest('k', 'https://sandbox.example.test', 'sbx_1', {
    command: 'ls -la',
    accessToken: 't',
    runtimeBaseUrl: 'https://sandbox-runtime.example.test',
  });
  assert.deepEqual(decodeConnectRequestBody(runCommand.init.body).process, {
    cmd: 'bash',
    args: ['-lc', 'ls -la'],
  });

  const kill = buildKillSandboxRequest('sandbox_key', 'https://sandbox.example.test/', 'sbx_1');
  assert.equal(kill.url, 'https://sandbox.example.test/sandboxes/sbx_1');
  assert.equal(kill.init.method, 'DELETE');
  assert.equal(kill.init.headers['X-API-Key'], 'sandbox_key');
  assert.ok(kill.init.signal instanceof AbortSignal);
});

test('sandbox create -> runCode -> kill sequence, normalization and headers', async () => {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url: String(url), init });
    if (url.endsWith('/v2/sandboxes')) {
      return jsonResponse({
        sandboxID: 'sbx_123',
        templateID: 'base',
        runtimeAccessToken: 'runtime_tok',
        clientID: 'c1',
        runtimeVersion: '1.0.0',
      }, 201);
    }
    if (url.endsWith('/process.Process/Start')) {
      return connectResponse([
        { start: { pid: 42 } },
        { data: { stdout: Buffer.from('hello ').toString('base64') } },
        {
          data: {
            stdout: Buffer.from('world\n').toString('base64'),
            stderr: Buffer.from('warn\n').toString('base64'),
          },
        },
        { end: { exitCode: 0, exited: true, status: 'ok', error: null } },
      ]);
    }
    if (url.endsWith('/sandboxes/sbx_123')) {
      return new Response(null, { status: 204 });
    }
    return jsonResponse({ message: 'not found' }, 404);
  };
  const client = createSandboxClient({ apiKey: 'sandbox-secret', baseUrl: 'https://sandbox.example.test/', runtimeBaseUrl: 'https://sandbox-runtime.example.test', fetchImpl });

  const created = await client.createSandbox({
    templateId: 'base',
    timeoutMs: 90000,
    allowInternet: true,
    allowedDomains: ['api.example.com'],
  });
  assert.deepEqual(Object.keys(created).sort(), ['raw', 'sandboxId']);
  assert.equal(created.sandboxId, 'sbx_123');
  assert.equal(created.raw.runtimeAccessToken, 'runtime_tok');

  const run = await client.runCode(created.sandboxId, {
    code: 'print("hi")',
    language: 'python',
    timeoutMs: 5000,
  });
  assert.equal(run.stdout, 'hello world\n');
  assert.equal(run.stderr, 'warn\n');
  assert.equal(run.exitCode, 0);
  assert.equal(run.error, undefined);
  assert.ok(Array.isArray(run.raw.frames));

  const killed = await client.killSandbox(created.sandboxId);
  assert.equal(killed, true);

  assert.deepEqual(calls.map((call) => `${call.init.method} ${call.url}`), [
    'POST https://sandbox.example.test/v2/sandboxes',
    'POST https://sandbox-runtime.example.test/process.Process/Start',
    'DELETE https://sandbox.example.test/sandboxes/sbx_123',
  ]);
  assert.equal(calls[0].init.headers['X-API-Key'], 'sandbox-secret');
  const createBody = JSON.parse(calls[0].init.body);
  assert.equal(createBody.templateID, 'base');
  assert.equal(createBody.timeout, 90);
  assert.equal(createBody.allow_internet_access, true);
  assert.deepEqual(createBody.network, {
    allowOut: ['api.example.com'],
    denyOut: ['0.0.0.0/0'],
  });

  assert.equal(calls[1].init.headers['X-Access-Token'], 'runtime_tok');
  assert.equal(calls[1].init.headers['E2b-Sandbox-Id'], 'sbx_123');
  assert.equal(calls[1].init.headers['E2b-Sandbox-Port'], '49983');
  assert.equal(calls[1].init.headers['Connect-Timeout-Ms'], '5000');
  assert.ok(calls[1].init.signal instanceof AbortSignal);
  assert.equal(decodeConnectRequestBody(calls[1].init.body).process.cmd, 'python3');
  assert.equal(calls[2].init.headers['X-API-Key'], 'sandbox-secret');
});

test('sandbox runCode normalizes end error and throws on Connect stream error frame', async () => {
  const client = createSandboxClient({
    apiKey: 'k',
    baseUrl: 'https://sandbox.example.test',
    runtimeBaseUrl: 'https://sandbox-runtime.example.test',
    fetchImpl: async (url) => {
      if (url.endsWith('/process.Process/Start')) {
        return connectResponse([
          { data: { stdout: Buffer.from('out').toString('base64') } },
          { end: { exitCode: 1, exited: true, status: 'error', error: 'boom' } },
        ]);
      }
      return jsonResponse({ sandboxID: 'sbx_1', runtimeAccessToken: 't' }, 201);
    },
  });
  const created = await client.createSandbox({});
  const result = await client.runCode(created.sandboxId, { code: 'raise SystemExit(1)' });
  assert.equal(result.stdout, 'out');
  assert.equal(result.exitCode, 1);
  assert.equal(result.error, 'boom');
  assert.equal(result.stderr, '');

  const failedStream = createSandboxClient({
    apiKey: 'k',
    baseUrl: 'https://sandbox.example.test',
    runtimeBaseUrl: 'https://sandbox-runtime.example.test',
    fetchImpl: async (url) => {
      if (url.endsWith('/v2/sandboxes')) {
        return jsonResponse({ sandboxID: 'sbx_2', runtimeAccessToken: 't2' }, 201);
      }
      return connectResponse([], { endFrame: { error: { code: 'internal', message: 'rpc failed' } } });
    },
  });
  const created2 = await failedStream.createSandbox({});
  await assert.rejects(
    () => failedStream.runCode(created2.sandboxId, { code: 'print(1)' }),
    (err) => {
      assert.ok(err instanceof SandboxError);
      assert.match(err.message, /rpc failed/);
      return true;
    },
  );
});

test('sandbox runCode fetches runtime access token for pre-existing sandboxes', async () => {
  const calls = [];
  const client = createSandboxClient({
    apiKey: 'sandbox-secret',
    baseUrl: 'https://sandbox.example.test',
    runtimeBaseUrl: 'https://sandbox-runtime.example.test',
    fetchImpl: async (url, init) => {
      calls.push({ url: String(url), init });
      if (url.endsWith('/sandboxes/sbx_9')) {
        return jsonResponse({ sandboxID: 'sbx_9', runtimeAccessToken: 'fetched_tok' });
      }
      if (url.endsWith('/process.Process/Start')) {
        return connectResponse([
          { data: { stdout: Buffer.from('ok').toString('base64') } },
          { end: { exitCode: 0, exited: true } },
        ]);
      }
      return jsonResponse({ message: 'not found' }, 404);
    },
  });
  const result = await client.runCode('sbx_9', { code: 'print(1)', timeoutMs: 2000 });
  assert.equal(result.stdout, 'ok');
  assert.equal(result.exitCode, 0);
  assert.equal(calls[0].init.method, 'GET');
  assert.equal(calls[0].url, 'https://sandbox.example.test/sandboxes/sbx_9');
  assert.equal(calls[0].init.headers['X-API-Key'], 'sandbox-secret');
  assert.equal(calls[1].init.headers['X-Access-Token'], 'fetched_tok');
});

test('sandbox runCommand uses bash -lc and normalizes output', async () => {
  let processPayload = null;
  const client = createSandboxClient({
    apiKey: 'k',
    baseUrl: 'https://sandbox.example.test',
    runtimeBaseUrl: 'https://sandbox-runtime.example.test',
    fetchImpl: async (url, init) => {
      if (url.endsWith('/v2/sandboxes')) {
        return jsonResponse({ sandboxID: 'sbx_c', runtimeAccessToken: 'tok' }, 201);
      }
      if (url.endsWith('/process.Process/Start')) {
        processPayload = decodeConnectRequestBody(init.body);
        return connectResponse([
          { data: { stdout: Buffer.from('list\n').toString('base64') } },
          { end: { exitCode: 0, exited: true } },
        ]);
      }
      return new Response(null, { status: 204 });
    },
  });
  const created = await client.createSandbox({});
  const result = await client.runCommand(created.sandboxId, 'ls -la', { cwd: '/tmp', timeoutMs: 1000 });
  assert.deepEqual(processPayload.process, { cmd: 'bash', args: ['-lc', 'ls -la'], cwd: '/tmp' });
  assert.equal(result.stdout, 'list\n');
  assert.equal(result.exitCode, 0);
});

test('sandbox runPoC sends allowlist, runs create/run/kill in order and returns normalized result', async () => {
  const calls = [];
  const client = createSandboxClient({
    apiKey: 'sandbox-secret',
    baseUrl: 'https://sandbox.example.test',
    runtimeBaseUrl: 'https://sandbox-runtime.example.test',
    fetchImpl: async (url, init) => {
      calls.push({ url: String(url), init });
      if (url.endsWith('/v2/sandboxes')) {
        return jsonResponse({ sandboxID: 'sbx_poc', runtimeAccessToken: 'tok_poc' }, 201);
      }
      if (url.endsWith('/process.Process/Start')) {
        return connectResponse([
          { data: { stdout: Buffer.from('poc ok\n').toString('base64') } },
          { end: { exitCode: 0, exited: true } },
        ]);
      }
      if (url.endsWith('/sandboxes/sbx_poc')) {
        return new Response(null, { status: 204 });
      }
      return jsonResponse({ message: 'not found' }, 404);
    },
  });

  const result = await client.runPoC({
    code: 'print("poc")',
    language: 'python',
    timeoutMs: 5000,
    allowedDomains: ['api.target.test'],
  });

  assert.deepEqual(calls.map((call) => `${call.init.method} ${call.url}`), [
    'POST https://sandbox.example.test/v2/sandboxes',
    'POST https://sandbox-runtime.example.test/process.Process/Start',
    'DELETE https://sandbox.example.test/sandboxes/sbx_poc',
  ]);
  const createBody = JSON.parse(calls[0].init.body);
  assert.equal(createBody.allow_internet_access, true);
  assert.deepEqual(createBody.network, {
    allowOut: ['api.target.test'],
    denyOut: ['0.0.0.0/0'],
  });
  assert.equal(result.sandboxId, 'sbx_poc');
  assert.equal(result.stdout, 'poc ok\n');
  assert.equal(result.stderr, '');
  assert.equal(result.exitCode, 0);
  assert.equal(result.allowInternet, true);
  assert.deepEqual(result.allowedDomains, ['api.target.test']);
  assert.equal(typeof result.durationMs, 'number');
});

test('sandbox runPoC bounds runCode timeout by the created sandbox TTL', async () => {
  for (const timeoutMs of [5000, 100000]) {
    const calls = [];
    const client = createSandboxClient({
      apiKey: 'sandbox-secret',
      baseUrl: 'https://sandbox.example.test',
      runtimeBaseUrl: 'https://sandbox-runtime.example.test',
      fetchImpl: async (url, init) => {
        calls.push({ url: String(url), init });
        if (url.endsWith('/v2/sandboxes')) {
          return jsonResponse({ sandboxID: 'sbx_ttl', runtimeAccessToken: 'tok_ttl' }, 201);
        }
        if (url.endsWith('/process.Process/Start')) {
          return connectResponse([{ end: { exitCode: 0, exited: true } }]);
        }
        return new Response(null, { status: 204 });
      },
    });

    await client.runPoC({ code: 'print(1)', timeoutMs });

    const createBody = JSON.parse(calls[0].init.body);
    const ttlMs = createBody.timeout * 1000;
    const runTimeoutMs = Number(calls[1].init.headers['Connect-Timeout-Ms']);
    assert.equal(createBody.timeout, Math.ceil(Math.max(timeoutMs + 30000, 60000) / 1000));
    assert.ok(runTimeoutMs <= timeoutMs);
    assert.ok(runTimeoutMs + 5000 <= ttlMs, `run ${runTimeoutMs} + overhead must fit in ttl ${ttlMs}`);
    assert.equal(calls.at(-1).init.method, 'DELETE');
  }
});

test('sandbox runPoC without domains keeps internet off and still kills sandbox on run failure', async () => {
  const calls = [];
  const client = createSandboxClient({
    apiKey: 'k',
    baseUrl: 'https://sandbox.example.test',
    runtimeBaseUrl: 'https://sandbox-runtime.example.test',
    fetchImpl: async (url, init) => {
      calls.push({ url: String(url), init });
      if (url.endsWith('/v2/sandboxes')) {
        return jsonResponse({ sandboxID: 'sbx_fail', runtimeAccessToken: 'tok_fail' }, 201);
      }
      if (url.endsWith('/process.Process/Start')) {
        return jsonResponse({ message: 'execution failed' }, 500);
      }
      if (url.endsWith('/sandboxes/sbx_fail')) {
        return new Response(null, { status: 204 });
      }
      return jsonResponse({ message: 'not found' }, 404);
    },
  });

  await assert.rejects(
    () => client.runPoC({ code: 'print(1)' }),
    (err) => {
      assert.ok(err instanceof SandboxError);
      assert.equal(err.status, 500);
      assert.match(err.message, /execution failed/);
      return true;
    },
  );
  assert.equal(calls.length, 3);
  assert.equal(calls[0].init.method, 'POST');
  assert.equal(JSON.parse(calls[0].init.body).allow_internet_access, false);
  assert.equal(JSON.parse(calls[0].init.body).network, undefined);
  assert.equal(calls[2].init.method, 'DELETE');
  assert.equal(calls[2].url, 'https://sandbox.example.test/sandboxes/sbx_fail');
});

test('sandbox non-2xx create throws SandboxError and killSandbox swallows errors', async () => {
  const failingCreate = createSandboxClient({
    apiKey: 'sandbox-super-secret',
    baseUrl: 'https://sandbox.example.test',
    runtimeBaseUrl: 'https://sandbox-runtime.example.test',
    fetchImpl: async () => jsonResponse({ code: 401, message: 'authorization header is missing' }, 401),
  });
  await assert.rejects(
    () => failingCreate.createSandbox({}),
    (err) => {
      assert.ok(err instanceof SandboxError);
      assert.equal(err.name, 'SandboxError');
      assert.equal(err.status, 401);
      assert.deepEqual(err.body, { code: 401, message: 'authorization header is missing' });
      assert.match(err.message, /401/);
      assert.match(err.message, /authorization header is missing/);
      assert.ok(!err.message.includes('sandbox-super-secret'));
      return true;
    },
  );

  const failingKill = createSandboxClient({
    apiKey: 'k',
    baseUrl: 'https://sandbox.example.test',
    runtimeBaseUrl: 'https://sandbox-runtime.example.test',
    fetchImpl: async () => jsonResponse({ message: 'boom' }, 500),
  });
  assert.equal(await failingKill.killSandbox('sbx_x'), false);

  const throwingKill = createSandboxClient({
    apiKey: 'k',
    baseUrl: 'https://sandbox.example.test',
    runtimeBaseUrl: 'https://sandbox-runtime.example.test',
    fetchImpl: async () => {
      throw new Error('network down');
    },
  });
  assert.equal(await throwingKill.killSandbox('sbx_x'), false);
});

test('sandbox methods throw a clear error when AUDIT_SANDBOX_API_KEY is missing', async () => {
  let called = false;
  const client = createSandboxClient({
    apiKey: '',
    baseUrl: 'https://sandbox.example.test',
    runtimeBaseUrl: 'https://sandbox-runtime.example.test',
    fetchImpl: async () => {
      called = true;
      return jsonResponse({});
    },
  });
  await assert.rejects(() => client.createSandbox({}), /AUDIT_SANDBOX_API_KEY is not set/);
  await assert.rejects(() => client.runCode('sbx_1', { code: 'print(1)' }), /AUDIT_SANDBOX_API_KEY is not set/);
  await assert.rejects(() => client.runPoC({ code: 'print(1)' }), /AUDIT_SANDBOX_API_KEY is not set/);
  assert.equal(called, false);
  assert.equal(await client.killSandbox('sbx_1'), false);
  assert.equal(
    isConfigured({
      AUDIT_SANDBOX_API_KEY: 'x',
      AUDIT_SANDBOX_API_URL: 'https://example.test',
      AUDIT_SANDBOX_RUNTIME_URL: 'https://runtime.example.test',
    }),
    true,
  );
  assert.equal(isConfigured({ AUDIT_SANDBOX_API_KEY: 'x' }), false);
  assert.equal(isConfigured({}), false);
});
