/**
 * Bridge between the Node `audit` CLI and the optional Go engine binary.
 *
 * The engine is built separately (`scripts/build-engine.sh`); when it is not
 * present, callers can degrade gracefully or print a build hint.
 */
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export function engineBinPath(root = REPO_ROOT) {
  const configured = process.env.AUDIT_ENGINE_BIN;
  if (configured) return configured;
  const name = process.platform === 'win32' ? 'audit-engine.exe' : 'audit-engine';
  return path.join(root, 'engine', 'bin', name);
}

export function isEngineAvailable({ root = REPO_ROOT } = {}) {
  const bin = engineBinPath(root);
  if (!bin) return false;
  try {
    fs.accessSync(bin, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

export function runEngine(args = [], options = {}) {
  const {
    root = REPO_ROOT,
    input,
    env,
    timeoutMs = 0,
    cwd = root,
    allowMissing = false,
  } = options;
  const bin = engineBinPath(root);
  if (!isEngineAvailable({ root })) {
    if (allowMissing) return null;
    throw new Error(`audit engine binary not found at ${bin}; run scripts/build-engine.sh or set AUDIT_ENGINE_BIN`);
  }
  const result = spawnSync(bin, args, {
    cwd,
    input: input === undefined ? undefined : typeof input === 'string' ? input : JSON.stringify(input),
    encoding: 'utf8',
    env: { ...process.env, ...(env || {}) },
    timeout: timeoutMs || undefined,
    maxBuffer: 64 * 1024 * 1024,
  });
  if (result.error) {
    if (allowMissing && result.error.code === 'ENOENT') return null;
    throw result.error;
  }
  return {
    status: result.status,
    stdout: result.stdout || '',
    stderr: result.stderr || '',
    signal: result.signal,
  };
}

export function runEngineJson(args = [], options = {}) {
  const result = runEngine(args, { ...options, allowMissing: false });
  let data = null;
  const text = (result.stdout || '').trim();
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  return { ...result, data };
}
