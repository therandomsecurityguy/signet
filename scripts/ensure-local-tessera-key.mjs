#!/usr/bin/env node
/**
 * Ensure a stable local-development signed-note key pair for the native
 * Tessera companion log.
 *
 * Usage:
 *   node scripts/ensure-local-tessera-key.mjs [dir] [--origin signet-tessera.local]
 *
 * Writes (never prints secrets):
 *   <dir>/note-key       PRIVATE+KEY+... signer key (mode 0600, gitignored)
 *   <dir>/note-verifier  public verifier key (TESSERA_LOG_NOTE_VERIFIER)
 *
 * Existing pair is reused only when both files parse, the signer derives the
 * verifier public key and spec key hash for the requested origin, and the
 * hash segments match. Permissions are enforced on every run. The local
 * moto S3 store is in-memory, so recreating its container resets the local
 * log state even though this key pair is stable across runs.
 */

import { execFileSync } from 'node:child_process';
import { createHash, createPrivateKey, createPublicKey } from 'node:crypto';
import { chmod, mkdir, readFile, writeFile } from 'node:fs/promises';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(scriptDir, '..');
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

function fail(message) {
  console.error(`error: ${message}`);
  process.exit(1);
}

const args = process.argv.slice(2);
let dirArg;
let origin = 'signet-tessera.local';
for (let i = 0; i < args.length; i += 1) {
  const arg = args[i];
  if (arg === '--origin') {
    const next = args[i + 1];
    if (!next) fail('--origin requires a value');
    origin = next;
    i += 1;
    continue;
  }
  if (arg.startsWith('--')) fail(`unknown option: ${arg}`);
  if (dirArg) fail(`unexpected argument: ${arg}`);
  dirArg = arg;
}
if (!/^\S+$/u.test(origin) || origin.includes('+')) {
  fail('origin must be non-empty with no spaces or "+" characters');
}

const targetDir = dirArg ? path.resolve(dirArg) : path.join(repoRoot, 'data/tessera');
const keyPath = path.join(targetDir, 'note-key');
const verifierPath = path.join(targetDir, 'note-verifier');

function parseKeyParts(value, prefix) {
  const rest = value.startsWith(prefix) ? value.slice(prefix.length) : '';
  if (!rest) return null;
  const first = rest.indexOf('+');
  if (first <= 0) return null;
  const second = rest.indexOf('+', first + 1);
  if (second <= first + 1) return null;
  const name = rest.slice(0, first);
  const hash = rest.slice(first + 1, second);
  const encoded = rest.slice(second + 1);
  if (!/^[0-9a-f]{8}$/u.test(hash) || !encoded) return null;
  const raw = Buffer.from(encoded, 'base64');
  if (raw.length !== 33 || raw[0] !== 0x01 || raw.toString('base64') !== encoded) return null;
  return { name, hash, raw };
}

function validatePair(key, verifier) {
  const signer = parseKeyParts(key, 'PRIVATE+KEY+');
  const publicKey = parseKeyParts(verifier, '');
  if (!signer || !publicKey) return false;
  if (signer.name !== origin || publicKey.name !== origin) return false;
  if (signer.hash !== publicKey.hash) return false;
  try {
    const privateKey = createPrivateKey({
      key: Buffer.concat([ED25519_PKCS8_PREFIX, signer.raw.subarray(1)]),
      format: 'der',
      type: 'pkcs8',
    });
    const spki = createPublicKey(privateKey).export({ format: 'der', type: 'spki' });
    const derivedPublic = spki.subarray(spki.length - 32);
    if (!derivedPublic.equals(publicKey.raw.subarray(1))) return false;
    const expectedHash = createHash('sha256')
      .update(origin)
      .update('\n')
      .update(Buffer.concat([Buffer.from([0x01]), derivedPublic]))
      .digest()
      .subarray(0, 4)
      .toString('hex');
    return signer.hash === expectedHash && publicKey.hash === expectedHash;
  } catch {
    return false;
  }
}

async function readExisting() {
  try {
    const [key, verifier] = await Promise.all([
      readFile(keyPath, 'utf8').then((value) => value.trim()),
      readFile(verifierPath, 'utf8').then((value) => value.trim()),
    ]);
    return validatePair(key, verifier) ? { key, verifier } : null;
  } catch {
    return null;
  }
}

const existing = await readExisting();
let pair = existing;
let generated = false;
if (!pair) {
  let raw;
  try {
    raw = execFileSync(
      process.execPath,
      [path.join(scriptDir, 'make-tessera-note-key.mjs'), origin, '--json'],
      { encoding: 'utf8' },
    );
  } catch (err) {
    fail(`failed to generate note key: ${err instanceof Error ? err.message : String(err)}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    fail('key generator returned invalid JSON');
  }
  if (typeof parsed.signer_key !== 'string' || typeof parsed.verifier_key !== 'string') {
    fail('key generator response was missing keys');
  }
  if (!validatePair(parsed.signer_key, parsed.verifier_key)) {
    fail('key generator produced an inconsistent key pair');
  }
  pair = { key: parsed.signer_key, verifier: parsed.verifier_key };
  generated = true;
}

await mkdir(targetDir, { recursive: true, mode: 0o700 });
await chmod(targetDir, 0o700);
if (generated) {
  await writeFile(keyPath, pair.key, { mode: 0o600 });
  await writeFile(verifierPath, pair.verifier, { mode: 0o644 });
}
await chmod(keyPath, 0o600);
await chmod(verifierPath, 0o644);

console.log(
  JSON.stringify(
    {
      ok: true,
      origin,
      generated,
      key_file: path.relative(repoRoot, keyPath),
      verifier_file: path.relative(repoRoot, verifierPath),
    },
    null,
    2,
  ),
);
