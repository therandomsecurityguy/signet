import { describe, expect, it } from 'vitest';

import {
  HttpTufSigner,
  TUF_HTTP_SIGNER_MAX_RESPONSE_BYTES,
  normalizeTufSignerAllowedOrigins,
  parseTufSignerResponse,
  validateTufSignerUrl,
} from '../../../registry/application/services/tuf-http-signer.js';
import {
  TUF_SIGNER_PROTOCOL,
  type TufSignerRequest,
} from '../../../registry/application/ports/tuf-signer.js';

function sampleRequest(overrides: Partial<TufSignerRequest> = {}): TufSignerRequest {
  return {
    protocol: TUF_SIGNER_PROTOCOL,
    request_id: 'tuf-timestamp-abc123',
    repository_id: 'signet-test',
    role: 'timestamp',
    signed: { _type: 'timestamp', version: 1, expires: '2030-01-01T00:00:00Z' },
    signed_sha256: 'a'.repeat(64),
    expires: '2030-01-01T00:00:00Z',
    keyids: ['b'.repeat(64)],
    threshold: 1,
    require_pqc: true,
    ...overrides,
  };
}

function validResponse(requestId = 'tuf-timestamp-abc123') {
  return {
    protocol: TUF_SIGNER_PROTOCOL,
    request_id: requestId,
    signatures: [{ keyid: 'b'.repeat(64), sig: 'abcd' }],
    signer: {
      key_refs: ['kms://signet/timestamp-key'],
      algorithms: ['ml-dsa-65'],
      signed_at: '2026-12-30T12:00:00Z',
    },
  };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

describe('TUF HTTP signer configuration', () => {
  it('accepts https signer URLs and exact origin allowlists', () => {
    expect(validateTufSignerUrl('https://signer.example.test/sign').origin).toBe(
      'https://signer.example.test',
    );
    expect(normalizeTufSignerAllowedOrigins('https://a.example, https://b.example:8443')).toEqual([
      'https://a.example',
      'https://b.example:8443',
    ]);
    expect(() => validateTufSignerUrl('https://other.example/sign', {
      allowed_origins: ['https://signer.example.test'],
    })).toThrow(/TUF_SIGNER_ALLOWED_ORIGINS/);
  });

  it('refuses insecure, credential-bearing, and malformed signer URLs', () => {
    expect(() => validateTufSignerUrl('http://signer.example.test/sign')).toThrow(/https/);
    expect(() => validateTufSignerUrl('https://user:pass@signer.example.test/sign')).toThrow(/credentials/);
    expect(() => validateTufSignerUrl('https://signer.example.test/sign#frag')).toThrow(/fragment/);
    expect(() => normalizeTufSignerAllowedOrigins('https://a.example/path')).toThrow(/origins/);
    expect(
      validateTufSignerUrl('http://127.0.0.1:8080/sign', { allow_http: true }).origin,
    ).toBe('http://127.0.0.1:8080');
    expect(
      () => new HttpTufSigner({ url: 'https://signer.example.test/sign', timeout_ms: 50 }),
    ).toThrow(/TUF_SIGNER_TIMEOUT_MS/);
    expect(
      () => new HttpTufSigner({ url: 'https://signer.example.test/sign', max_attempts: 6 }),
    ).toThrow(/TUF_SIGNER_MAX_ATTEMPTS/);
  });
});

describe('TUF HTTP signer protocol', () => {
  it('sends the strict request with bearer auth and redirect refusal, and parses signatures', async () => {
    const calls: Array<{ url: string; init: RequestInit | undefined }> = [];
    const signer = new HttpTufSigner({
      url: 'https://signer.example.test/sign',
      allowed_origins: ['https://signer.example.test'],
      token: 'signer-secret-token',
      timeout_ms: 1000,
      max_attempts: 1,
      fetch_impl: async (input, init) => {
        calls.push({ url: String(input), init });
        const body = JSON.parse(String(init?.body)) as TufSignerRequest;
        expect(body).toEqual(sampleRequest());
        return jsonResponse(validResponse(body.request_id));
      },
    });
    const response = await signer.sign(sampleRequest());
    expect(response).toEqual(validResponse());
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toBe('https://signer.example.test/sign');
    expect(calls[0]!.init?.method).toBe('POST');
    expect(calls[0]!.init?.redirect).toBe('error');
    const headers = new Headers(calls[0]!.init?.headers);
    expect(headers.get('authorization')).toBe('Bearer signer-secret-token');
    expect(headers.get('content-type')).toBe('application/json');
  });

  it('retries bounded 5xx failures and succeeds on a later attempt', async () => {
    let attempts = 0;
    const signer = new HttpTufSigner({
      url: 'https://signer.example.test/sign',
      max_attempts: 2,
      timeout_ms: 1000,
      fetch_impl: async () => {
        attempts += 1;
        return attempts === 1
          ? jsonResponse({ error: 'overloaded' }, 503)
          : jsonResponse(validResponse());
      },
    });
    await expect(signer.sign(sampleRequest())).resolves.toEqual(validResponse());
    expect(attempts).toBe(2);
  });

  it('fails closed for non-OK responses, timeouts, and network errors without leaking tokens', async () => {
    const token = 'super-secret-signer-token';
    const unavailable = new HttpTufSigner({
      url: 'https://signer.example.test/sign',
      token,
      max_attempts: 1,
      timeout_ms: 1000,
      fetch_impl: async () => new Response('bad', { status: 400 }),
    });
    await expect(unavailable.sign(sampleRequest())).rejects.toMatchObject({
      code: 'TUF_SIGNER_UNAVAILABLE',
    });
    try {
      await unavailable.sign(sampleRequest());
    } catch (error) {
      expect(String(error)).not.toContain(token);
    }

    const timeout = new HttpTufSigner({
      url: 'https://signer.example.test/sign',
      max_attempts: 1,
      timeout_ms: 100,
      fetch_impl: async (_input, init) =>
        await new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            const abortError = new Error('aborted');
            abortError.name = 'AbortError';
            reject(abortError);
          });
        }),
    });
    await expect(timeout.sign(sampleRequest())).rejects.toMatchObject({
      code: 'TUF_SIGNER_TIMEOUT',
    });

    const network = new HttpTufSigner({
      url: 'https://signer.example.test/sign',
      max_attempts: 1,
      timeout_ms: 1000,
      fetch_impl: async () => {
        throw new TypeError('fetch failed');
      },
    });
    await expect(network.sign(sampleRequest())).rejects.toMatchObject({
      code: 'TUF_SIGNER_UNAVAILABLE',
    });
  });

  it('rejects malformed, mismatched, duplicate, unknown-field, and oversized signer responses', async () => {
    expect(() => parseTufSignerResponse(validResponse('wrong-request'), 'expected')).toThrow(
      /request_id/,
    );
    expect(() =>
      parseTufSignerResponse({ ...validResponse(), extra: true }, 'tuf-timestamp-abc123'),
    ).toThrow(/unsupported field/);
    expect(() =>
      parseTufSignerResponse(
        {
          ...validResponse(),
          signatures: [
            { keyid: 'b'.repeat(64), sig: 'abcd' },
            { keyid: 'b'.repeat(64), sig: 'abcd' },
          ],
        },
        'tuf-timestamp-abc123',
      ),
    ).toThrow(/duplicate/);
    expect(() =>
      parseTufSignerResponse(
        { ...validResponse(), signatures: [{ keyid: 'B'.repeat(64), sig: 'abcd' }] },
        'tuf-timestamp-abc123',
      ),
    ).toThrow(/keyid/);
    expect(() =>
      parseTufSignerResponse(
        { ...validResponse(), signatures: [{ keyid: 'b'.repeat(64), sig: 'abc' }] },
        'tuf-timestamp-abc123',
      ),
    ).toThrow(/signature bytes/);
    expect(() =>
      parseTufSignerResponse(
        {
          ...validResponse(),
          signer: { key_refs: ['bad\nref'], algorithms: ['ml-dsa-65'] },
        },
        'tuf-timestamp-abc123',
      ),
    ).toThrow(/key_refs/);

    const oversized = new HttpTufSigner({
      url: 'https://signer.example.test/sign',
      max_attempts: 1,
      timeout_ms: 1000,
      fetch_impl: async () =>
        new Response('x'.repeat(TUF_HTTP_SIGNER_MAX_RESPONSE_BYTES + 1), { status: 200 }),
    });
    await expect(oversized.sign(sampleRequest())).rejects.toMatchObject({
      code: 'TUF_SIGNER_RESPONSE_INVALID',
    });
  });
});
