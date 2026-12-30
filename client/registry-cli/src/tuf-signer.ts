import {
  constants as cryptoConstants,
  createHash,
  createPrivateKey,
  sign as signBytes,
  type KeyObject,
} from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { readFile } from 'node:fs/promises';

import { canonicalJsonString } from './tuf-verify.js';

export const TUF_SIGNER_PROTOCOL = 'signet-tuf-signer-v1' as const;
const SHA256_HEX = /^[0-9a-f]{64}$/;
const REPOSITORY_ID_PATTERN = /^[a-z][a-z0-9-]{2,62}$/;
const REQUEST_ID_PATTERN = /^[A-Za-z0-9._:-]{1,200}$/;
const EXPIRY_PATTERN = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/;
function isSafeKeyRef(value: string): boolean {
  if (value.length < 1 || value.length > 200) return false;
  for (const character of value) {
    const code = character.codePointAt(0)!;
    if (code < 0x20 || code === 0x7f) return false;
  }
  return true;
}
export const TUF_LOCAL_SIGNER_MAX_BODY_BYTES = 1024 * 1024;

export type TufLocalSignerOptions = {
  keyFilePath: string;
  keyid: string;
  repositoryIds: readonly string[];
  keyRef?: string;
  maxBodyBytes?: number;
};

export type TufLocalSigner = {
  keyid: string;
  algorithm: string;
  keyRef: string;
  repositoryIds: string[];
  signRequest(request: unknown): Promise<Record<string, unknown>>;
};

type LoadedSigningKey = {
  key: KeyObject;
  algorithm: string;
  sign(bytes: Buffer): Buffer;
};

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value) as object | null;
  return prototype === Object.prototype || prototype === null;
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

function loadSigningKey(privateKey: KeyObject): LoadedSigningKey {
  const type = privateKey.asymmetricKeyType;
  if (type === 'ed25519' || type === 'ed448' || type === 'ml-dsa-44' || type === 'ml-dsa-65' || type === 'ml-dsa-87') {
    return {
      key: privateKey,
      algorithm: type,
      sign: (bytes) => signBytes(null, bytes, privateKey),
    };
  }
  if (type === 'ec') {
    const curve = privateKey.asymmetricKeyDetails?.namedCurve;
    if (curve === 'prime256v1') {
      return {
        key: privateKey,
        algorithm: 'ecdsa-p256',
        sign: (bytes) => signBytes('sha256', bytes, privateKey),
      };
    }
    if (curve === 'secp384r1') {
      return {
        key: privateKey,
        algorithm: 'ecdsa-p384',
        sign: (bytes) => signBytes('sha384', bytes, privateKey),
      };
    }
    throw new Error('Local TUF signer only supports P-256 or P-384 ECDSA keys.');
  }
  if (type === 'rsa') {
    const modulusLength = privateKey.asymmetricKeyDetails?.modulusLength;
    if (typeof modulusLength !== 'number' || modulusLength < 2048 || modulusLength > 8192) {
      throw new Error('Local TUF signer RSA keys must be between 2048 and 8192 bits.');
    }
    return {
      key: privateKey,
      algorithm: 'rsa-pss-sha256',
      sign: (bytes) =>
        signBytes('sha256', bytes, {
          key: privateKey,
          padding: cryptoConstants.RSA_PKCS1_PSS_PADDING,
          saltLength: cryptoConstants.RSA_PSS_SALTLEN_DIGEST,
        }),
    };
  }
  throw new Error('Local TUF signer key type is not supported.');
}

function validateRequest(
  request: unknown,
  options: {
    keyid: string;
    repositoryIds: readonly string[];
  },
): {
  protocol: typeof TUF_SIGNER_PROTOCOL;
  request_id: string;
  repository_id: string;
  role: 'timestamp';
  signed: Record<string, unknown>;
  signed_sha256: string;
  expires: string;
} {
  if (!isPlainRecord(request)) {
    throw new Error('TUF signer request must be a JSON object.');
  }
  const allowed = new Set([
    'protocol',
    'request_id',
    'repository_id',
    'role',
    'signed',
    'signed_sha256',
    'expires',
    'keyids',
    'threshold',
    'require_pqc',
  ]);
  if (Object.keys(request).some((key) => !allowed.has(key))) {
    throw new Error('TUF signer request contains an unsupported field.');
  }
  if (request['protocol'] !== TUF_SIGNER_PROTOCOL) {
    throw new Error('TUF signer request protocol is invalid.');
  }
  const requestId = request['request_id'];
  if (typeof requestId !== 'string' || !REQUEST_ID_PATTERN.test(requestId)) {
    throw new Error('TUF signer request_id is invalid.');
  }
  const repositoryId = request['repository_id'];
  if (
    typeof repositoryId !== 'string' ||
    !REPOSITORY_ID_PATTERN.test(repositoryId) ||
    !options.repositoryIds.includes(repositoryId)
  ) {
    throw new Error('TUF signer repository is not authorized for this local signer.');
  }
  if (request['role'] !== 'timestamp') {
    throw new Error('Local TUF signer currently supports the timestamp role only.');
  }
  const signed = request['signed'];
  if (!isPlainRecord(signed)) {
    throw new Error('TUF signer request signed payload must be an object.');
  }
  if (signed['_type'] !== 'timestamp') {
    throw new Error('TUF signer request signed payload has the wrong role.');
  }
  const signet = signed['signet'];
  if (
    !isPlainRecord(signet) ||
    signet['repository_id'] !== repositoryId ||
    typeof signet['root_sha256'] !== 'string' ||
    !SHA256_HEX.test(signet['root_sha256']) ||
    !Number.isSafeInteger(signet['root_version'])
  ) {
    throw new Error('TUF signer request signed payload binding is invalid.');
  }
  const expires = request['expires'];
  if (typeof expires !== 'string' || !EXPIRY_PATTERN.test(expires) || signed['expires'] !== expires) {
    throw new Error('TUF signer request expiry is invalid.');
  }
  const signedSha = request['signed_sha256'];
  if (typeof signedSha !== 'string' || !SHA256_HEX.test(signedSha)) {
    throw new Error('TUF signer request signed_sha256 is invalid.');
  }
  const keyids = request['keyids'];
  if (
    !Array.isArray(keyids) ||
    keyids.length < 1 ||
    keyids.length > 64 ||
    keyids.some((keyid) => typeof keyid !== 'string' || !SHA256_HEX.test(keyid))
  ) {
    throw new Error('TUF signer request keyids are invalid.');
  }
  if (!keyids.includes(options.keyid)) {
    throw new Error('Configured local signer keyid is not authorized by the request.');
  }
  const threshold = request['threshold'];
  if (!Number.isSafeInteger(threshold) || (threshold as number) < 1) {
    throw new Error('TUF signer request threshold is invalid.');
  }
  if (typeof request['require_pqc'] !== 'boolean') {
    throw new Error('TUF signer request require_pqc must be a boolean.');
  }
  const canonicalBytes = Buffer.from(canonicalJsonString(signed), 'utf8');
  if (sha256Hex(canonicalBytes) !== signedSha) {
    throw new Error('TUF signer request signed_sha256 does not match the canonical signed payload.');
  }
  return {
    protocol: TUF_SIGNER_PROTOCOL,
    request_id: requestId,
    repository_id: repositoryId,
    role: 'timestamp',
    signed,
    signed_sha256: signedSha,
    expires,
  };
}

export async function createTufLocalSigner(
  options: TufLocalSignerOptions,
): Promise<TufLocalSigner> {
  if (typeof options.keyid !== 'string' || !SHA256_HEX.test(options.keyid)) {
    throw new Error('Local TUF signer keyid must be 64 lowercase hex characters.');
  }
  const repositoryIds = [...new Set(options.repositoryIds)];
  if (
    repositoryIds.length < 1 ||
    repositoryIds.length > 200 ||
    repositoryIds.some((id) => !REPOSITORY_ID_PATTERN.test(id))
  ) {
    throw new Error('Local TUF signer requires 1-200 valid repository IDs.');
  }
  const keyRef = options.keyRef ?? 'local-dev-key-file';
  if (!isSafeKeyRef(keyRef)) {
    throw new Error('Local TUF signer key ref contains unsupported characters.');
  }
  const maxBodyBytes = options.maxBodyBytes ?? TUF_LOCAL_SIGNER_MAX_BODY_BYTES;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1024 || maxBodyBytes > TUF_LOCAL_SIGNER_MAX_BODY_BYTES) {
    throw new Error('Local TUF signer max body bytes is invalid.');
  }
  const keyBytes = await readFile(options.keyFilePath);
  if (keyBytes.byteLength > TUF_LOCAL_SIGNER_MAX_BODY_BYTES) {
    throw new Error('Local TUF signer key file exceeds the size limit.');
  }
  let privateKey: KeyObject;
  try {
    privateKey = createPrivateKey(keyBytes.toString('utf8'));
  } catch {
    throw new Error('Unable to load local TUF signer private key file.');
  }
  const loaded = loadSigningKey(privateKey);
  return {
    keyid: options.keyid,
    algorithm: loaded.algorithm,
    keyRef,
    repositoryIds,
    async signRequest(rawRequest: unknown): Promise<Record<string, unknown>> {
      const request = validateRequest(rawRequest, {
        keyid: options.keyid,
        repositoryIds,
      });
      const signedBytes = Buffer.from(canonicalJsonString(request.signed), 'utf8');
      const signature = loaded.sign(signedBytes);
      return {
        protocol: TUF_SIGNER_PROTOCOL,
        request_id: request.request_id,
        signatures: [{ keyid: options.keyid, sig: signature.toString('hex') }],
        signer: {
          key_refs: [keyRef],
          algorithms: [loaded.algorithm],
          signed_at: new Date().toISOString(),
        },
      };
    },
  };
}

function writeJson(
  response: ServerResponse,
  status: number,
  body: unknown,
): void {
  const text = JSON.stringify(body);
  response.writeHead(status, {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(text, 'utf8'),
    'cache-control': 'no-store',
  });
  response.end(text);
}

async function readRequestBody(
  request: IncomingMessage,
  maxBytes: number,
): Promise<string> {
  const declared = request.headers['content-length'];
  if (declared !== undefined) {
    const length = Number(declared);
    if (!Number.isFinite(length) || length < 0 || length > maxBytes) {
      throw new Error('TUF signer request body exceeds the byte limit.');
    }
  }
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of request) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += bytes.byteLength;
    if (total > maxBytes) {
      throw new Error('TUF signer request body exceeds the byte limit.');
    }
    chunks.push(bytes);
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, total));
  } catch {
    throw new Error('TUF signer request body must be valid UTF-8.');
  }
}

export async function startTufLocalSignerServer(
  options: TufLocalSignerOptions & {
    host?: string;
    port?: number;
  },
): Promise<{
  url: string;
  host: string;
  port: number;
  signer: TufLocalSigner;
  close: () => Promise<void>;
}> {
  const host = options.host ?? '127.0.0.1';
  if (host !== '127.0.0.1' && host !== '::1' && host !== 'localhost') {
    throw new Error('Local TUF signer only binds to loopback hosts (127.0.0.1, ::1, localhost).');
  }
  const port = options.port ?? 0;
  if (!Number.isSafeInteger(port) || port < 0 || port > 65535) {
    throw new Error('Local TUF signer port must be between 0 and 65535.');
  }
  const signer = await createTufLocalSigner(options);
  const maxBodyBytes = options.maxBodyBytes ?? TUF_LOCAL_SIGNER_MAX_BODY_BYTES;
  const server = createServer(async (request, response) => {
    try {
      if (request.url !== '/sign') {
        writeJson(response, 404, { error: { code: 'NOT_FOUND', message: 'Not found.' } });
        return;
      }
      if (request.method !== 'POST') {
        writeJson(response, 405, { error: { code: 'METHOD_NOT_ALLOWED', message: 'POST required.' } });
        return;
      }
      const contentType = request.headers['content-type'] ?? '';
      if (!contentType.toLowerCase().startsWith('application/json')) {
        writeJson(response, 415, {
          error: { code: 'UNSUPPORTED_MEDIA_TYPE', message: 'application/json required.' },
        });
        return;
      }
      const text = await readRequestBody(request, maxBodyBytes);
      let parsed: unknown;
      try {
        parsed = JSON.parse(text);
      } catch {
        throw new Error('TUF signer request body must be valid JSON.');
      }
      const signed = await signer.signRequest(parsed);
      writeJson(response, 200, signed);
    } catch (error) {
      writeJson(response, 400, {
        error: {
          code: 'TUF_SIGNER_INVALID_REQUEST',
          message: error instanceof Error ? error.message : 'Invalid signer request.',
        },
      });
    }
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.off('error', reject);
      resolve();
    });
  });
  const address = server.address();
  if (address === null || typeof address === 'string') {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    throw new Error('Unable to determine local TUF signer listening address.');
  }
  const actualPort = address.port;
  const urlHost = host === '::1' ? '[::1]' : host;
  return {
    url: `http://${urlHost}:${actualPort}/sign`,
    host,
    port: actualPort,
    signer,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
