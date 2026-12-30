import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { engineBinPath, isEngineAvailable, runEngine, runEngineJson } from '../src/engine-bridge.js';

test('engineBinPath honors AUDIT_ENGINE_BIN and default layout', () => {
  const previous = process.env.AUDIT_ENGINE_BIN;
  try {
    process.env.AUDIT_ENGINE_BIN = '/tmp/custom-engine';
    assert.equal(engineBinPath('/repo'), '/tmp/custom-engine');
    delete process.env.AUDIT_ENGINE_BIN;
    assert.equal(engineBinPath('/repo'), path.join('/repo', 'engine', 'bin', process.platform === 'win32' ? 'audit-engine.exe' : 'audit-engine'));
  } finally {
    if (previous === undefined) delete process.env.AUDIT_ENGINE_BIN;
    else process.env.AUDIT_ENGINE_BIN = previous;
  }
});

test('isEngineAvailable checks executable presence and runEngine can degrade with allowMissing', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-bridge-'));
  try {
    const previous = process.env.AUDIT_ENGINE_BIN;
    process.env.AUDIT_ENGINE_BIN = path.join(root, 'missing-engine');
    assert.equal(isEngineAvailable({ root }), false);
    assert.equal(runEngine(['version'], { root, allowMissing: true }), null);
    assert.throws(() => runEngine(['version'], { root }), /audit engine binary not found/);
  } finally {
    if (process.env.AUDIT_ENGINE_BIN === undefined) delete process.env.AUDIT_ENGINE_BIN;
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('runEngine and runEngineJson execute a real stub binary', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-bridge-'));
  const bin = path.join(root, 'engine-bin');
  try {
    fs.writeFileSync(bin, '#!/usr/bin/env bash\nif [ "$1" = "json" ]; then printf \'{"ok":true,"echo":"%s"}\' "$2"; else echo "args:$*"; fi\n', { mode: 0o755 });
    const previous = process.env.AUDIT_ENGINE_BIN;
    process.env.AUDIT_ENGINE_BIN = bin;
    assert.equal(isEngineAvailable({ root }), true);
    const result = runEngine(['one', 'two'], { root });
    assert.equal(result.status, 0);
    assert.equal(result.stdout.trim(), 'args:one two');
    const json = runEngineJson(['json', 'hello'], { root });
    assert.deepEqual(json.data, { ok: true, echo: 'hello' });
  } finally {
    if (process.env.AUDIT_ENGINE_BIN === undefined) delete process.env.AUDIT_ENGINE_BIN;
    fs.rmSync(root, { recursive: true, force: true });
  }
});
