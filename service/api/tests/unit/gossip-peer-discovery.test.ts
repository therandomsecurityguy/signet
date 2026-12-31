import {
  generateKeyPairSync,
  sign as signBytes,
  type KeyObject,
} from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import {
  buildGossipPeerAnnouncementMessage,
  type GossipPeerAnnouncementPayload,
} from '../../../registry/application/services/gossip-peer-announcements.js';
import {
  canonicalGossipJsonString,
  loadGossipPeersFromRegistryAnnouncements,
  loadSignedGossipPeersFromDirectory,
  parseGossipPeerDirectoryKeys,
  parseGossipPeerTokenRefs,
  verifySignedGossipPeerDirectory,
} from '../../../tessera-sidecar/src/gossip.js';

async function buildTestApp() {
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
  });
  const deps = buildAppDependencies(env);
  await deps.ready();
  const { token } = await deps.apiKeys.create({ owner_label: 'Gossip Discovery Writer' });
  return { app: buildApp(deps), token, deps };
}

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

function signDirectory(directory: Record<string, unknown>, privateKey: KeyObject, keyId = 'directory-key-1') {
  const signature = signBytes(
    null,
    Buffer.from(canonicalGossipJsonString(directory), 'utf8'),
    privateKey,
  ).toString('base64');
  return {
    directory,
    signature: {
      key_id: keyId,
      algorithm: 'ed25519',
      signature,
    },
  };
}

describe('signed gossip peer directories (sidecar)', () => {
  const pair = generateKeyPairSync('ed25519');
  const publicKeyPem = pair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const trustedKeys = {
    'directory-key-1': {
      algorithm: 'ed25519' as const,
      public_key_pem: publicKeyPem,
    },
  };
  const nowMs = Date.parse('2026-12-30T12:00:00.000Z');
  const baseDirectory = () => ({
    version: 'signet-peer-directory-v1',
    sequence: 3,
    issued_at: '2026-12-30T11:00:00.000Z',
    expires_at: '2026-12-30T13:00:00.000Z',
    peers: [
      {
        log_id: 'log-a',
        tiles_base_url: 'https://peer-a.example/tiles/log-a',
        witness_ids: ['w-2', 'w-1', 'w-1'],
      },
      {
        log_id: 'log-b',
        tiles_base_url: 'https://peer-b.example/tiles/log-b',
        token_ref: 'peer-b',
      },
    ],
  });

  it('parses trusted key and token-ref config strictly', () => {
    expect(
      parseGossipPeerDirectoryKeys(
        JSON.stringify({ 'directory-key-1': { algorithm: 'ed25519', public_key_pem: publicKeyPem } }),
      ),
    ).toEqual(trustedKeys);
    expect(() => parseGossipPeerDirectoryKeys('not-json')).toThrow(/JSON object/);
    expect(() => parseGossipPeerDirectoryKeys('{}')).toThrow(/1\.\.16/);
    expect(() =>
      parseGossipPeerDirectoryKeys(
        JSON.stringify({ k: { algorithm: 'ed25519', public_key_pem: '-----BEGIN PRIVATE KEY-----' } }),
      ),
    ).toThrow(/public key/);
    expect(() => parseGossipPeerDirectoryKeys(
      JSON.stringify({ k: { algorithm: 'rsa-sha256', public_key_pem: publicKeyPem } }),
    )).toThrow(/unsupported/);
    expect(parseGossipPeerTokenRefs(JSON.stringify({ 'peer-b': 'tok' }))).toEqual({ 'peer-b': 'tok' });
    expect(() => parseGossipPeerTokenRefs('[]')).toThrow(/JSON object/);
    expect(() => parseGossipPeerTokenRefs(JSON.stringify({ 'peer-b': 'bad\n' }))).toThrow(/invalid/);
  });

  it('verifies signatures, validity windows, sequence monotonicity, URL policy, and token refs', () => {
    const directory = baseDirectory();
    const envelope = signDirectory(directory, pair.privateKey);
    const verified = verifySignedGossipPeerDirectory({
      body: envelope,
      trustedKeys,
      nowMs,
      previousSequence: 3,
      tokenRefs: { 'peer-b': 'resolved-token' },
    });
    expect(verified.directory.peers).toEqual([
      {
        logId: 'log-a',
        tilesBaseUrl: 'https://peer-a.example/tiles/log-a',
        witnessIds: ['w-1', 'w-2'],
      },
      {
        logId: 'log-b',
        tilesBaseUrl: 'https://peer-b.example/tiles/log-b',
        token: 'resolved-token',
      },
    ]);
    expect(verified.key_id).toBe('directory-key-1');
    expect(verified.canonical_sha256).toMatch(/^[0-9a-f]{64}$/);

    const tampered = structuredClone(envelope);
    (tampered.directory as { peers: Array<{ tiles_base_url: string }> }).peers[0]!.tiles_base_url =
      'https://evil.example/tiles/log-a';
    expect(() =>
      verifySignedGossipPeerDirectory({ body: tampered, trustedKeys, nowMs }),
    ).toThrow(/signature is invalid/);

    expect(() =>
      verifySignedGossipPeerDirectory({ body: envelope, trustedKeys, nowMs, previousSequence: 4 }),
    ).toThrow(/sequence downgrade/);
    expect(() =>
      verifySignedGossipPeerDirectory({ body: envelope, trustedKeys, nowMs: Date.parse('2026-12-30T14:00:00.000Z') }),
    ).toThrow(/expired/);
    expect(() =>
      verifySignedGossipPeerDirectory({ body: envelope, trustedKeys, nowMs }),
    ).toThrow(/token_ref/);
    expect(() =>
      verifySignedGossipPeerDirectory({
        body: signDirectory(
          { ...directory, peers: [{ log_id: 'log-a', tiles_base_url: 'http://peer.example/tiles/log-a' }] },
          pair.privateKey,
        ),
        trustedKeys,
        nowMs,
      }),
    ).toThrow(/tiles base URL/);
    expect(
      verifySignedGossipPeerDirectory({
        body: signDirectory(
          { ...directory, peers: [{ log_id: 'log-a', tiles_base_url: 'http://peer.example/tiles/log-a' }] },
          pair.privateKey,
        ),
        trustedKeys,
        nowMs,
        allowInsecureHttp: true,
      }).directory.peers[0]?.tilesBaseUrl,
    ).toBe('http://peer.example/tiles/log-a');
    expect(() =>
      verifySignedGossipPeerDirectory({
        body: signDirectory(
          { ...directory, peers: [{ log_id: 'log-a', tiles_base_url: 'https://127.0.0.1/tiles/log-a' }] },
          pair.privateKey,
        ),
        trustedKeys,
        nowMs,
      }),
    ).toThrow(/tiles base URL/);
    expect(() =>
      verifySignedGossipPeerDirectory({
        body: signDirectory(
          { ...directory, peers: [{ log_id: 'log-a', tiles_base_url: 'https://localhost/tiles/log-a' }] },
          pair.privateKey,
        ),
        trustedKeys,
        nowMs,
      }),
    ).toThrow(/tiles base URL/);
    expect(() =>
      verifySignedGossipPeerDirectory({
        body: signDirectory(
          { ...directory, peers: [{ log_id: 'log-a', tiles_base_url: 'https://peer.example/tiles/log-a', token: 'inline' }] },
          pair.privateKey,
        ),
        trustedKeys,
        nowMs,
      }),
    ).toThrow(/invalid signed gossip peer directory entry field token/);
    expect(() =>
      verifySignedGossipPeerDirectory({
        body: signDirectory(directory, pair.privateKey, 'unknown-key'),
        trustedKeys,
        nowMs,
      }),
    ).toThrow(/not trusted/);
  });

  it('fetches and verifies a signed directory under byte and peer bounds', async () => {
    const envelope = signDirectory(baseDirectory(), pair.privateKey);
    const calls: string[] = [];
    const fetchImpl = (async (input: string | URL, init?: RequestInit) => {
      calls.push(`${String(input)}|${((init?.headers ?? {}) as Record<string, string>)['authorization'] ?? ''}`);
      return new Response(JSON.stringify(envelope), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }) as typeof fetch;
    const loaded = await loadSignedGossipPeersFromDirectory({
      url: 'https://monitor.example/peer-directory.json',
      token: 'dir-token',
      trustedKeys,
      nowMs,
      tokenRefs: { 'peer-b': 'resolved-token' },
      fetchImpl,
    });
    expect(loaded.sequence).toBe(3);
    expect(loaded.peers).toHaveLength(2);
    expect(calls).toEqual(['https://monitor.example/peer-directory.json|Bearer dir-token']);
    await expect(
      loadSignedGossipPeersFromDirectory({
        url: 'https://monitor.example/peer-directory.json',
        trustedKeys,
        nowMs,
        maxBytes: 10,
        fetchImpl,
      }),
    ).rejects.toThrow(/exceeds 10 bytes/);
    await expect(
      loadSignedGossipPeersFromDirectory({
        url: 'http://monitor.example/peer-directory.json',
        trustedKeys,
        nowMs,
        fetchImpl,
      }),
    ).rejects.toThrow(/invalid gossip peer directory URL/);
  });
});

describe('registry gossip peer announcements and dialer discovery', () => {
  async function setup() {
    const { app, token, deps } = await buildTestApp();
    const pair = generateKeyPairSync('ed25519');
    const publicKeyPem = pair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const keyRef = 'kms://test/gossip-announcement-key';
    const keyResponse = await app.request('/v1/public-keys', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        key_ref: keyRef,
        algorithm: 'ed25519',
        public_key_pem: publicKeyPem,
        owner: 'operator',
      }),
    });
    expect(keyResponse.status).toBe(201);
    const logResponse = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        log_id: 'gossip-log',
        origin: 'gossip-log',
        checkpoint_key_ref: keyRef,
      }),
    });
    expect(logResponse.status).toBe(201);
    return { app, token, deps, privateKey: pair.privateKey, keyRef };
  }

  function announcementPayload(overrides: Partial<GossipPeerAnnouncementPayload> = {}): GossipPeerAnnouncementPayload {
    return {
      log_id: 'gossip-log',
      tiles_base_url: 'https://peer.example/tiles/gossip-log',
      witness_ids: ['w-1'],
      valid_from: new Date(Date.now() - 60_000).toISOString(),
      valid_until: new Date(Date.now() + 86_400_000).toISOString(),
      sequence: 1,
      ...overrides,
    };
  }

  function signedBody(
    payload: GossipPeerAnnouncementPayload,
    privateKey: KeyObject,
    keyRef: string,
    algorithm = 'ed25519',
  ) {
    const message = buildGossipPeerAnnouncementMessage(payload);
    const signature = signBytes(null, Buffer.from(message, 'utf8'), privateKey).toString('base64');
    return {
      tiles_base_url: payload.tiles_base_url,
      ...(payload.witness_ids.length > 0 ? { witness_ids: payload.witness_ids } : {}),
      valid_from: payload.valid_from,
      valid_until: payload.valid_until,
      sequence: payload.sequence,
      signature: {
        key_ref: keyRef,
        algorithm,
        signature: `base64:${signature}`,
      },
    };
  }

  it('requires signed announcement records, enforces monotonic sequences, and lists active peers', async () => {
    const { app, token, privateKey, keyRef } = await setup();
    const firstPayload = announcementPayload();
    const firstBody = signedBody(firstPayload, privateKey, keyRef);
    const createFirst = await app.request('/v1/transparency-logs/gossip-log/gossip-peer-announcements', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify(firstBody),
    });
    expect(createFirst.status).toBe(201);
    const first = (await createFirst.json()) as {
      announcement: {
        sequence: number;
        status: string;
        witness_ids: string[];
        announcement_artifact_urn: string;
        announcement_sha256: string;
        signer_key_ref: string;
      };
      created: boolean;
    };
    expect(first.created).toBe(true);
    expect(first.announcement).toMatchObject({
      sequence: 1,
      status: 'active',
      witness_ids: ['w-1'],
      signer_key_ref: keyRef,
    });
    expect(first.announcement.announcement_artifact_urn).toBe(
      `urn:sg:artifact:sha256:${first.announcement.announcement_sha256}`,
    );

    const replay = await app.request('/v1/transparency-logs/gossip-log/gossip-peer-announcements', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify(firstBody),
    });
    expect(replay.status).toBe(200);
    await expect(replay.json()).resolves.toMatchObject({ created: false });

    // Same sequence with different signed content conflicts.
    const changed = signedBody(
      { ...firstPayload, tiles_base_url: 'https://peer-other.example/tiles/gossip-log' },
      privateKey,
      keyRef,
    );
    const changedResponse = await app.request('/v1/transparency-logs/gossip-log/gossip-peer-announcements', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify(changed),
    });
    expect(changedResponse.status).toBe(409);
    await expect(changedResponse.json()).resolves.toMatchObject({
      error: { code: 'GOSSIP_PEER_ANNOUNCEMENT_CONFLICT' },
    });

    // A higher sequence supersedes the first announcement.
    const secondPayload = announcementPayload({
      tiles_base_url: 'https://peer2.example/tiles/gossip-log',
      sequence: 2,
    });
    const createSecond = await app.request('/v1/transparency-logs/gossip-log/gossip-peer-announcements', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify(signedBody(secondPayload, privateKey, keyRef)),
    });
    expect(createSecond.status).toBe(201);

    // A lower sequence is refused after a higher sequence exists.
    const lowerPayload = announcementPayload({ sequence: 1, tiles_base_url: 'https://peer3.example/tiles/gossip-log' });
    // Sequence 1 already exists with different content -> conflict; use sequence 1 with same URL? conflict on content.
    const lowerResponse = await app.request('/v1/transparency-logs/gossip-log/gossip-peer-announcements', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify(signedBody(lowerPayload, privateKey, keyRef)),
    });
    expect(lowerResponse.status).toBe(409);

    const listAll = await app.request('/v1/transparency-logs/gossip-log/gossip-peer-announcements');
    expect(listAll.status).toBe(200);
    const all = (await listAll.json()) as { announcements: Array<{ sequence: number; status: string }> };
    expect(all.announcements.map((entry) => [entry.sequence, entry.status])).toEqual([
      [2, 'active'],
      [1, 'superseded'],
    ]);

    const active = await app.request('/v1/transparency-logs/gossip-peer-announcements?active_only=true');
    expect(active.status).toBe(200);
    await expect(active.json()).resolves.toMatchObject({
      announcements: [
        { log_id: 'gossip-log', sequence: 2, status: 'active', tiles_base_url: 'https://peer2.example/tiles/gossip-log' },
      ],
    });

    // A new lower sequence than the current maximum is refused.
    const sequenceFour = announcementPayload({ sequence: 4, tiles_base_url: 'https://peer4.example/tiles/gossip-log' });
    expect(
      (
        await app.request('/v1/transparency-logs/gossip-log/gossip-peer-announcements', {
          method: 'POST',
          headers: authHeaders(token),
          body: JSON.stringify(signedBody(sequenceFour, privateKey, keyRef)),
        })
      ).status,
    ).toBe(201);
    const sequenceThree = announcementPayload({ sequence: 3, tiles_base_url: 'https://peer3b.example/tiles/gossip-log' });
    const sequenceConflict = await app.request('/v1/transparency-logs/gossip-log/gossip-peer-announcements', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify(signedBody(sequenceThree, privateKey, keyRef)),
    });
    expect(sequenceConflict.status).toBe(409);
    await expect(sequenceConflict.json()).resolves.toMatchObject({
      error: { code: 'GOSSIP_PEER_ANNOUNCEMENT_SEQUENCE_CONFLICT' },
    });

    // Sidecar announcement loader consumes only active announcements.
    const fetchImpl = (async (input: string | URL, init?: RequestInit) => {
      expect(String(input)).toBe('https://registry.example/v1/transparency-logs/gossip-peer-announcements?active_only=true');
      expect(((init?.headers ?? {}) as Record<string, string>)['authorization']).toBe('Bearer read-token');
      return new Response(JSON.stringify({
        announcements: [
          {
            log_id: 'gossip-log',
            tiles_base_url: 'https://peer2.example/tiles/gossip-log',
            witness_ids: ['w-1'],
            status: 'active',
          },
          {
            log_id: 'old-log',
            tiles_base_url: 'https://old.example/tiles/old-log',
            witness_ids: [],
            status: 'superseded',
          },
        ],
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    }) as typeof fetch;
    await expect(
      loadGossipPeersFromRegistryAnnouncements({
        apiOrigin: 'https://registry.example',
        token: 'read-token',
        fetchImpl,
      }),
    ).resolves.toEqual([
      {
        logId: 'gossip-log',
        tilesBaseUrl: 'https://peer2.example/tiles/gossip-log',
        witnessIds: ['w-1'],
      },
    ]);
    await expect(
      loadGossipPeersFromRegistryAnnouncements({
        apiOrigin: 'https://registry.example',
        fetchImpl: (async () =>
          new Response(JSON.stringify({
            announcements: [{ log_id: 'gossip-log', tiles_base_url: 'http://peer2.example/tiles/gossip-log', witness_ids: [], status: 'active' }],
          }), { status: 200 })) as typeof fetch,
      }),
    ).rejects.toThrow(/tiles base URL/);
  });

  it('rejects invalid signatures, untrusted keys, bad windows/URLs, and missing logs', async () => {
    const { app, token, privateKey, keyRef } = await setup();
    const payload = announcementPayload();
    const body = signedBody(payload, privateKey, keyRef);

    const badSignature = await app.request('/v1/transparency-logs/gossip-log/gossip-peer-announcements', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({ ...body, signature: { ...body.signature, signature: `base64:${Buffer.alloc(64).toString('base64')}` } }),
    });
    expect(badSignature.status).toBe(400);
    await expect(badSignature.json()).resolves.toMatchObject({
      error: { code: 'GOSSIP_PEER_ANNOUNCEMENT_SIGNATURE_INVALID' },
    });

    const untrusted = await app.request('/v1/transparency-logs/gossip-log/gossip-peer-announcements', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify(signedBody(payload, privateKey, 'kms://test/unknown')),
    });
    expect(untrusted.status).toBe(400);
    await expect(untrusted.json()).resolves.toMatchObject({
      error: { code: 'GOSSIP_PEER_ANNOUNCEMENT_KEY_UNTRUSTED' },
    });

    for (const invalid of [
      announcementPayload({ tiles_base_url: 'http://peer.example/tiles/gossip-log' }),
      announcementPayload({ tiles_base_url: 'https://127.0.0.1/tiles/gossip-log' }),
      announcementPayload({ valid_until: new Date(Date.now() - 1_000).toISOString() }),
      announcementPayload({ valid_from: new Date(Date.now() + 10_000).toISOString(), valid_until: new Date(Date.now() + 5_000).toISOString() }),
    ]) {
      const response = await app.request('/v1/transparency-logs/gossip-log/gossip-peer-announcements', {
        method: 'POST',
        headers: authHeaders(token),
        body: JSON.stringify(signedBody({ ...invalid, log_id: 'gossip-log' }, privateKey, keyRef)),
      });
      expect(response.status).toBe(400);
      await expect(response.json()).resolves.toMatchObject({
        error: { code: 'GOSSIP_PEER_ANNOUNCEMENT_INVALID' },
      });
    }

    const missingLog = await app.request('/v1/transparency-logs/missing-log/gossip-peer-announcements', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify(signedBody(payload, privateKey, keyRef)),
    });
    expect(missingLog.status).toBe(404);
    await expect(missingLog.json()).resolves.toMatchObject({
      error: { code: 'TRANSPARENCY_LOG_NOT_FOUND' },
    });

    // Write scope is required; anonymous POST is rejected (existing auth gate).
    const anonymous = await app.request('/v1/transparency-logs/gossip-log/gossip-peer-announcements', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
    expect(anonymous.status).toBe(401);
  });
});
