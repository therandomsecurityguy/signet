import { RegistryCoreError } from '../errors/registry-core-error.js';
import {
  TUF_SIGNER_PROTOCOL,
  type TufSigner,
  type TufSignerMetadata,
  type TufSignerRequest,
  type TufSignerResponse,
  type TufSignerSignature,
} from '../ports/tuf-signer.js';

export const TUF_HTTP_SIGNER_MAX_RESPONSE_BYTES = 64 * 1024;
const SHA256_HEX = /^[0-9a-f]{64}$/;
const HEX_SIGNATURE = /^(?:[0-9a-f]{2}){1,4627}$/;
function isSafeSignerLabel(value: string): boolean {
  if (value.length < 1 || value.length > 500) return false;
  for (const character of value) {
    const code = character.codePointAt(0)!;
    if (code < 0x20 || code === 0x7f) return false;
  }
  return true;
}
const SAFE_ALGORITHM = /^[A-Za-z0-9._+-]{1,100}$/;
const SIGNED_AT_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;

export type HttpTufSignerConfig = {
  url: string;
  allowed_origins?: readonly string[];
  token?: string;
  timeout_ms?: number;
  max_attempts?: number;
  allow_http?: boolean;
  fetch_impl?: typeof fetch;
};

function signerError(code: string, message: string): RegistryCoreError {
  return new RegistryCoreError(code, message);
}

export function normalizeTufSignerAllowedOrigins(
  raw: string | undefined,
): string[] {
  if (raw === undefined || raw.trim() === '') return [];
  const origins: string[] = [];
  for (const entry of raw.split(',')) {
    const trimmed = entry.trim();
    if (trimmed === '') continue;
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new Error('TUF_SIGNER_ALLOWED_ORIGINS entries must be exact URL origins.');
    }
    if (
      (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') ||
      parsed.username !== '' ||
      parsed.password !== '' ||
      parsed.pathname !== '/' ||
      parsed.search !== '' ||
      parsed.hash !== ''
    ) {
      throw new Error('TUF_SIGNER_ALLOWED_ORIGINS entries must be exact http(s) origins without paths or credentials.');
    }
    origins.push(parsed.origin);
  }
  return [...new Set(origins)];
}

export function validateTufSignerUrl(
  raw: string,
  options: { allow_http?: boolean; allowed_origins?: readonly string[] } = {},
): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error('TUF_SIGNER_URL must be a valid URL.');
  }
  if (url.username !== '' || url.password !== '') {
    throw new Error('TUF_SIGNER_URL must not include embedded credentials.');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new Error('TUF_SIGNER_URL must use https.');
  }
  if (url.protocol === 'http:' && options.allow_http !== true) {
    throw new Error('TUF_SIGNER_URL must use https unless TUF_SIGNER_ALLOW_HTTP=true (dev/test only).');
  }
  if (url.hash !== '') {
    throw new Error('TUF_SIGNER_URL must not include a fragment.');
  }
  if (options.allowed_origins !== undefined && options.allowed_origins.length > 0) {
    if (!options.allowed_origins.includes(url.origin)) {
      throw new Error('TUF_SIGNER_URL origin is not in TUF_SIGNER_ALLOWED_ORIGINS.');
    }
  }
  return url;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value) as object | null;
  return prototype === Object.prototype || prototype === null;
}

function parseSignerMetadata(value: unknown): TufSignerMetadata | undefined {
  if (value === undefined) return undefined;
  if (!isPlainRecord(value)) {
    throw signerError('TUF_SIGNER_RESPONSE_INVALID', 'TUF signer metadata must be an object.');
  }
  const allowed = new Set(['key_refs', 'algorithms', 'signed_at']);
  if (Object.keys(value).some((key) => !allowed.has(key))) {
    throw signerError('TUF_SIGNER_RESPONSE_INVALID', 'TUF signer metadata contains an unsupported field.');
  }
  const parseList = (
    raw: unknown,
    label: string,
    predicate: (entry: string) => boolean,
  ): string[] | undefined => {
    if (raw === undefined) return undefined;
    if (!Array.isArray(raw) || raw.length > 64) {
      throw signerError('TUF_SIGNER_RESPONSE_INVALID', `TUF signer ${label} must be an array with at most 64 entries.`);
    }
    const result: string[] = [];
    for (const entry of raw) {
      if (typeof entry !== 'string' || !predicate(entry)) {
        throw signerError('TUF_SIGNER_RESPONSE_INVALID', `TUF signer ${label} contains an invalid entry.`);
      }
      result.push(entry);
    }
    return result;
  };
  const keyRefs = parseList(value['key_refs'], 'key_refs', (entry) => isSafeSignerLabel(entry));
  const algorithms = parseList(value['algorithms'], 'algorithms', (entry) => SAFE_ALGORITHM.test(entry));
  const signedAt = value['signed_at'];
  if (
    signedAt !== undefined &&
    (typeof signedAt !== 'string' || !SIGNED_AT_PATTERN.test(signedAt))
  ) {
    throw signerError('TUF_SIGNER_RESPONSE_INVALID', 'TUF signer signed_at must be a UTC timestamp.');
  }
  return {
    ...(keyRefs !== undefined ? { key_refs: keyRefs } : {}),
    ...(algorithms !== undefined ? { algorithms } : {}),
    ...(signedAt !== undefined ? { signed_at: signedAt as string } : {}),
  };
}

/** Validate untrusted signer protocol output and strip extension fields. */
export function parseTufSignerResponse(
  value: unknown,
  expectedRequestId: string,
): TufSignerResponse {
  if (!isPlainRecord(value)) {
    throw signerError('TUF_SIGNER_RESPONSE_INVALID', 'TUF signer response must be a JSON object.');
  }
  const allowed = new Set(['protocol', 'request_id', 'signatures', 'signer']);
  if (Object.keys(value).some((key) => !allowed.has(key))) {
    throw signerError('TUF_SIGNER_RESPONSE_INVALID', 'TUF signer response contains an unsupported field.');
  }
  if (value['protocol'] !== TUF_SIGNER_PROTOCOL) {
    throw signerError('TUF_SIGNER_RESPONSE_INVALID', 'TUF signer response protocol is invalid.');
  }
  if (value['request_id'] !== expectedRequestId) {
    throw signerError('TUF_SIGNER_RESPONSE_INVALID', 'TUF signer response request_id does not match the request.');
  }
  const rawSignatures = value['signatures'];
  if (!Array.isArray(rawSignatures) || rawSignatures.length < 1 || rawSignatures.length > 64) {
    throw signerError('TUF_SIGNER_RESPONSE_INVALID', 'TUF signer response must contain between 1 and 64 signatures.');
  }
  const signatures: TufSignerSignature[] = [];
  const seen = new Set<string>();
  for (const rawSignature of rawSignatures) {
    if (!isPlainRecord(rawSignature)) {
      throw signerError('TUF_SIGNER_RESPONSE_INVALID', 'TUF signer signature entries must be objects.');
    }
    if (Object.keys(rawSignature).some((key) => key !== 'keyid' && key !== 'sig')) {
      throw signerError('TUF_SIGNER_RESPONSE_INVALID', 'TUF signer signature entries contain unsupported fields.');
    }
    const keyid = rawSignature['keyid'];
    const sig = rawSignature['sig'];
    if (typeof keyid !== 'string' || !SHA256_HEX.test(keyid)) {
      throw signerError('TUF_SIGNER_RESPONSE_INVALID', 'TUF signer signature keyid is invalid.');
    }
    if (typeof sig !== 'string' || !HEX_SIGNATURE.test(sig)) {
      throw signerError('TUF_SIGNER_RESPONSE_INVALID', 'TUF signer signature bytes are invalid.');
    }
    if (seen.has(keyid)) {
      throw signerError('TUF_SIGNER_RESPONSE_INVALID', 'TUF signer response contains duplicate key IDs.');
    }
    seen.add(keyid);
    signatures.push({ keyid, sig });
  }
  const signer = parseSignerMetadata(value['signer']);
  return {
    protocol: TUF_SIGNER_PROTOCOL,
    request_id: expectedRequestId,
    signatures,
    ...(signer !== undefined ? { signer } : {}),
  };
}

async function readBoundedResponseText(response: Response, maxBytes: number): Promise<string> {
  const body = response.body;
  if (!body) return '';
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw signerError('TUF_SIGNER_RESPONSE_INVALID', 'TUF signer response exceeds the byte limit.');
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(combined);
  } catch {
    throw signerError('TUF_SIGNER_RESPONSE_INVALID', 'TUF signer response must be valid UTF-8.');
  }
}

/**
 * External HTTP(S) TUF signer adapter. The endpoint receives the strict
 * `signet-tuf-signer-v1` JSON request and returns detached signatures; the
 * bearer token (when configured) stays in deployment secrets and is never
 * logged or recorded.
 */
export class HttpTufSigner implements TufSigner {
  private readonly url: URL;
  private readonly token: string | undefined;
  private readonly timeoutMs: number;
  private readonly maxAttempts: number;
  private readonly fetchImpl: typeof fetch;

  constructor(config: HttpTufSignerConfig) {
    const allowedOrigins = config.allowed_origins ?? [];
    this.url = validateTufSignerUrl(config.url, {
      allow_http: config.allow_http === true,
      allowed_origins: allowedOrigins,
    });
    if (config.token !== undefined && (typeof config.token !== 'string' || config.token.length === 0)) {
      throw new Error('TUF_SIGNER_TOKEN must be a non-empty string when provided.');
    }
    this.token = config.token;
    const timeoutMs = config.timeout_ms ?? 5000;
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 30_000) {
      throw new Error('TUF_SIGNER_TIMEOUT_MS must be an integer between 100 and 30000.');
    }
    this.timeoutMs = timeoutMs;
    const maxAttempts = config.max_attempts ?? 2;
    if (!Number.isSafeInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 5) {
      throw new Error('TUF_SIGNER_MAX_ATTEMPTS must be an integer between 1 and 5.');
    }
    this.maxAttempts = maxAttempts;
    this.fetchImpl = config.fetch_impl ?? fetch;
  }

  async sign(request: TufSignerRequest): Promise<TufSignerResponse> {
    const body = JSON.stringify(request);
    let lastError: RegistryCoreError | undefined;
    for (let attempt = 1; attempt <= this.maxAttempts; attempt += 1) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);
      let response: Response;
      try {
        response = await this.fetchImpl(this.url, {
          method: 'POST',
          headers: {
            accept: 'application/json',
            'content-type': 'application/json',
            ...(this.token ? { authorization: `Bearer ${this.token}` } : {}),
          },
          body,
          redirect: 'error',
          signal: controller.signal,
        });
      } catch (error) {
        const aborted =
          controller.signal.aborted ||
          (error instanceof Error && (error.name === 'AbortError' || error.name === 'TimeoutError'));
        lastError = aborted
          ? signerError('TUF_SIGNER_TIMEOUT', 'TUF signer request timed out.')
          : signerError('TUF_SIGNER_UNAVAILABLE', 'TUF signer request failed.');
        if (attempt < this.maxAttempts) {
          await new Promise((resolve) => setTimeout(resolve, 50 * attempt));
          continue;
        }
        throw lastError;
      } finally {
        clearTimeout(timer);
      }
      if (!response.ok) {
        await response.body?.cancel().catch(() => undefined);
        lastError = signerError(
          'TUF_SIGNER_UNAVAILABLE',
          `TUF signer returned HTTP ${response.status}.`,
        );
        if ((response.status >= 500 || response.status === 429 || response.status === 408) && attempt < this.maxAttempts) {
          await new Promise((resolve) => setTimeout(resolve, 50 * attempt));
          continue;
        }
        throw lastError;
      }
      const text = await readBoundedResponseText(response, TUF_HTTP_SIGNER_MAX_RESPONSE_BYTES);
      let parsed: unknown;
      try {
        parsed = JSON.parse(text);
      } catch {
        throw signerError('TUF_SIGNER_RESPONSE_INVALID', 'TUF signer response must be valid JSON.');
      }
      return parseTufSignerResponse(parsed, request.request_id);
    }
    throw lastError ?? signerError('TUF_SIGNER_UNAVAILABLE', 'TUF signer request failed.');
  }
}
