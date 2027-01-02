import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  sign as signBytes,
  verify as verifyBytes,
  type KeyObject,
} from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import {
  buildWitnessCosignatureSignedNote,
  runWitnessAgent,
  type WitnessAgentResult,
} from '../../../tessera-sidecar/src/witness-agent.js';

async function buildTestApp() {
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
  });
  const deps = buildAppDependencies(env);
  await deps.ready();
  const { token } = await deps.apiKeys.create({ owner_label: 'Witness Policy Writer' });
  return { app: buildApp(deps), token };
}

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

async function setupTransparentLog() {
  const { app, token } = await buildTestApp();
  const checkpointPair = generateKeyPairSync('ed25519');
  const witnessPair = generateKeyPairSync('ed25519');
  const otherWitnessPair = generateKeyPairSync('ed25519');
  const registerKey = async (keyRef: string, publicKey: KeyObject) => {
    const response = await app.request('/v1/public-keys', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        key_ref: keyRef,
        algorithm: 'ed25519',
        public_key_pem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
        owner: 'operator',
      }),
    });
    expect(response.status).toBe(201);
  };
  await registerKey('kms://test/checkpoint', checkpointPair.publicKey);
  await registerKey('kms://test/witness-a', witnessPair.publicKey);
  await registerKey('kms://test/witness-b', otherWitnessPair.publicKey);
  const logResponse = await app.request('/v1/transparency-logs', {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      log_id: 'policy-log',
      origin: 'policy-log',
      checkpoint_key_ref: 'kms://test/checkpoint',
      witness_quorum: 1,
    }),
  });
  expect(logResponse.status).toBe(201);
  const attach = await app.request('/v1/transparency-logs/policy-log/witnesses', {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      witness_id: 'witness-a',
      key_ref: 'kms://test/witness-a',
      witness_type: 'witness',
    }),
  });
  expect(attach.status).toBe(201);
  const leaf = createHash('sha256')
    .update(Buffer.concat([Buffer.from([0x00]), Buffer.from('policy-entry', 'utf8')]))
    .digest();
  const root = `base64:${leaf.toString('base64')}`;
  const body = `policy-log\n1\n${root}\n`;
  const checkpointSig = `base64:${signBytes(null, Buffer.from(body, 'utf8'), checkpointPair.privateKey).toString('base64')}`;
  const witnessSig = `base64:${signBytes(null, Buffer.from(body, 'utf8'), witnessPair.privateKey).toString('base64')}`;
  const checkpoint = await app.request('/v1/transparency-logs/policy-log/checkpoints', {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      checkpoint_body: body,
      checkpoint_signature: checkpointSig,
      witness_attestations: [{ witness_id: 'witness-a', signature: witnessSig }],
    }),
  });
  expect(checkpoint.status).toBe(200);
  return {
    app,
    token,
    checkpointPair,
    witnessPair,
    witnessKeyPem: witnessPair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
}

describe('transparency witness policy', () => {
  it('stores monotonic immutable policy versions and evaluates verification policy blocks', async () => {
    const { app, token } = await setupTransparentLog();

    const empty = await app.request('/v1/transparency-logs/policy-log/witness-policy');
    expect(empty.status).toBe(200);
    await expect(empty.json()).resolves.toEqual({
      log_id: 'policy-log',
      current_policy: null,
      history: [],
    });

    const first = await app.request('/v1/transparency-logs/policy-log/witness-policy', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        expected_version: 0,
        policy: {
          required_quorum: 1,
          allowed_witness_ids: ['witness-a'],
          allowed_witness_algorithms: ['ed25519'],
          max_checkpoint_age_seconds: 3600,
        },
      }),
    });
    expect(first.status).toBe(201);
    const firstBody = (await first.json()) as {
      witness_policy: { policy_version: number; sha256: string; policy: Record<string, unknown> };
      created: boolean;
    };
    expect(firstBody.created).toBe(true);
    expect(firstBody.witness_policy).toMatchObject({
      policy_version: 1,
      log_id: 'policy-log',
      policy: {
        required_quorum: 1,
        allowed_witness_ids: ['witness-a'],
        allowed_witness_algorithms: ['ed25519'],
        max_checkpoint_age_seconds: 3600,
      },
    });
    expect(firstBody.witness_policy.sha256).toMatch(/^[0-9a-f]{64}$/);

    // Exact replay with the original expected_version is idempotent.
    const replay = await app.request('/v1/transparency-logs/policy-log/witness-policy', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        expected_version: 0,
        policy: {
          required_quorum: 1,
          max_checkpoint_age_seconds: 3600,
          allowed_witness_algorithms: ['ed25519'],
          allowed_witness_ids: ['witness-a'],
        },
      }),
    });
    expect(replay.status).toBe(200);
    await expect(replay.json()).resolves.toMatchObject({ created: false, witness_policy: { policy_version: 1 } });

    // Stale/different update conflicts.
    const conflict = await app.request('/v1/transparency-logs/policy-log/witness-policy', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        expected_version: 0,
        policy: { required_quorum: 2 },
      }),
    });
    expect(conflict.status).toBe(409);
    await expect(conflict.json()).resolves.toMatchObject({
      error: { code: 'TRANSPARENCY_WITNESS_POLICY_CONFLICT' },
    });

    const verification = await app.request('/v1/transparency-logs/policy-log/verification');
    expect(verification.status).toBe(200);
    const verified = (await verification.json()) as {
      verification_status: string;
      witness_policy: {
        policy_version: number;
        eligible_witness_ids: string[];
        eligible_witness_count: number;
        satisfied: boolean;
        violations: string[];
      };
    };
    expect(verified.verification_status).toBe('verified');
    expect(verified.witness_policy).toMatchObject({
      policy_version: 1,
      eligible_witness_ids: ['witness-a'],
      eligible_witness_count: 1,
      satisfied: true,
      violations: [],
    });

    // A stricter policy excludes the only verified witness and fails closed.
    const second = await app.request('/v1/transparency-logs/policy-log/witness-policy', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        expected_version: 1,
        policy: {
          required_quorum: 1,
          allowed_witness_ids: ['witness-b'],
        },
      }),
    });
    expect(second.status).toBe(201);
    const stricter = await app.request('/v1/transparency-logs/policy-log/verification');
    const stricterBody = (await stricter.json()) as {
      verification_status: string;
      witness_policy: {
        policy_version: number;
        eligible_witness_ids: string[];
        satisfied: boolean;
        violations: string[];
      };
    };
    expect(stricterBody.verification_status).toBe('witness_policy_unmet');
    expect(stricterBody.witness_policy).toMatchObject({
      policy_version: 2,
      eligible_witness_ids: [],
      satisfied: false,
      violations: ['witness_policy_quorum_unmet'],
    });

    const details = await app.request('/v1/transparency-logs/policy-log');
    const detailsBody = (await details.json()) as {
      witness_policy: { policy_version: number };
    };
    expect(detailsBody.witness_policy.policy_version).toBe(2);
    const historyResponse = await app.request('/v1/transparency-logs/policy-log/witness-policy');
    const historyBody = (await historyResponse.json()) as {
      current_policy: { policy_version: number };
      history: Array<{ policy_version: number }>;
    };
    expect(historyBody.current_policy.policy_version).toBe(2);
    expect(historyBody.history.map((entry) => entry.policy_version)).toEqual([1, 2]);

    // Invalid policy payloads and missing logs fail closed.
    for (const policy of [
      { required_quorum: 0 },
      { required_quorum: 1, allowed_witness_algorithms: ['bogus-algorithm'] },
      { required_quorum: 1, max_checkpoint_age_seconds: 0 },
      { required_quorum: 1, extra: true },
    ]) {
      const invalid = await app.request('/v1/transparency-logs/policy-log/witness-policy', {
        method: 'POST',
        headers: authHeaders(token),
        body: JSON.stringify({ expected_version: 2, policy }),
      });
      expect(invalid.status).toBe(400);
    }
    const missing = await app.request('/v1/transparency-logs/missing-log/witness-policy');
    expect(missing.status).toBe(404);
    await expect(missing.json()).resolves.toMatchObject({
      error: { code: 'TRANSPARENCY_LOG_NOT_FOUND' },
    });
  });
});

describe('sidecar witness agent', () => {
  const pair = generateKeyPairSync('ed25519');
  const privateKeyPem = pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const publicKeyPem = pair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const body = 'policy-log\n7\nbase64:root\n';
  const witnessCheck = (verificationStatus: 'verified' | 'cryptographic_failure' = 'cryptographic_failure') => ({
    witness_id: 'witness-agent',
    trusted_witness_resolved: true,
    trusted_key_resolved: true,
    signature_valid: verificationStatus === 'verified',
    verification_status: verificationStatus,
  });
  const verificationPayload = (overrides: Record<string, unknown> = {}) => ({
    verification_status: 'witness_quorum_unmet',
    checkpoint_signature_valid: true,
    checkpoint_consistency_verified: true,
    trusted_checkpoint_key_resolved: true,
    witness_checks: [witnessCheck()],
    transparency_log: {
      transparency_log: {
        urn: 'urn:sg:transparency-log:policy-log',
        properties: { trust_status: 'trusted' },
      },
      current_checkpoint: {
        checkpoint_artifact_urn: 'urn:sg:artifact:sha256:new-checkpoint',
        checkpoint_body: body,
        checkpoint_signature: 'base64:sig',
        tree_size: 7,
      },
    },
    ...overrides,
  });

  it('submits a verifiable witness attestation and skips already-witnessed logs', async () => {
    const requests: Array<{ url: string; method: string; body?: Record<string, unknown> }> = [];
    let submitted = false;
    const fetchImpl = (async (input: string | URL, init?: RequestInit) => {
      const url = String(input);
      requests.push({
        url,
        method: init?.method ?? 'GET',
        ...(init?.body ? { body: JSON.parse(String(init.body)) as Record<string, unknown> } : {}),
      });
      if (url.endsWith('/verification')) {
        return new Response(
          JSON.stringify(
            verificationPayload(
              submitted ? { witness_checks: [witnessCheck('verified')] } : {},
            ),
          ),
          {
            status: 200,
            headers: { 'content-type': 'application/json' },
          },
        );
      }
      submitted = true;
      return new Response(JSON.stringify({ checkpoint_artifact_urn: 'urn:sg:artifact:sha256:new-checkpoint' }), {
        status: 200,
      });
    }) as typeof fetch;

    const results = await runWitnessAgent({
      apiOrigin: 'https://registry.example',
      apiToken: 'write-token',
      witnessId: 'witness-agent',
      privateKeyPem,
      logIds: ['policy-log'],
      fetchImpl,
    });
    expect(results).toEqual([
      { logId: 'policy-log', status: 'attested', detail: 'attested checkpoint at tree size 7', treeSize: 7 },
    ]);
    expect(requests[0]).toMatchObject({
      url: 'https://registry.example/v1/transparency-logs/policy-log/verification',
      method: 'GET',
    });
    expect(requests[1]).toMatchObject({
      url: 'https://registry.example/v1/transparency-logs/policy-log/checkpoints',
      method: 'POST',
    });
    const attestations = requests[1]?.body?.['witness_attestations'] as Array<{ witness_id: string; signature: string }>;
    expect(attestations[0]?.witness_id).toBe('witness-agent');
    const signature = Buffer.from(attestations[0]!.signature.replace(/^base64:/, ''), 'base64');
    expect(verifyBytes(null, Buffer.from(body, 'utf8'), publicKeyPem, signature)).toBe(true);

    const already = await runWitnessAgent({
      apiOrigin: 'https://registry.example',
      apiToken: 'write-token',
      witnessId: 'witness-agent',
      privateKeyPem,
      logIds: ['policy-log'],
      fetchImpl: (async () =>
        new Response(
          JSON.stringify(
            verificationPayload({
              witness_checks: [witnessCheck('verified')],
            }),
          ),
          { status: 200 },
        )) as typeof fetch,
    });
    expect(already[0]?.status).toBe('already_witnessed');
  });

  it('fails closed on untrusted/revoked logs and policy exclusion', async () => {
    const makeFetch = (payload: Record<string, unknown>) =>
      (async () =>
        new Response(JSON.stringify(payload), { status: 200 })) as typeof fetch;
    const run = async (payload: Record<string, unknown>): Promise<WitnessAgentResult[]> =>
      await runWitnessAgent({
        apiOrigin: 'https://registry.example',
        apiToken: 'write-token',
        witnessId: 'witness-agent',
        privateKeyPem,
        logIds: ['policy-log'],
        fetchImpl: makeFetch(payload),
      });
    expect((await run(verificationPayload({ verification_status: 'log_revoked' })))[0]).toMatchObject({
      status: 'failed',
    });
    expect(
      (
        await run(
          verificationPayload({
            transparency_log: {
              transparency_log: { urn: 'urn:sg:transparency-log:policy-log', properties: { trust_status: 'revoked' } },
              current_checkpoint: { checkpoint_body: body, checkpoint_signature: 'base64:sig', tree_size: 7 },
            },
          }),
        )
      )[0],
    ).toMatchObject({ status: 'failed' });
    const policyExcluded = await run(
      verificationPayload({
        witness_policy: {
          allowed_witness_ids: ['other-witness'],
          allowed_witness_algorithms: [],
        },
      }),
    );
    expect(policyExcluded[0]).toMatchObject({ status: 'skipped' });
    const algorithmExcluded = await run(
      verificationPayload({
        witness_policy: {
          allowed_witness_ids: [],
          allowed_witness_algorithms: ['ml-dsa-65'],
        },
      }),
    );
    expect(algorithmExcluded[0]).toMatchObject({ status: 'skipped' });

    await expect(
      runWitnessAgent({
        apiOrigin: 'https://registry.example',
        apiToken: 'write-token',
        witnessId: 'witness-agent',
        privateKeyPem: 'not a key',
        logIds: ['policy-log'],
        fetchImpl: makeFetch(verificationPayload()),
      }),
    ).rejects.toThrow(/private key/);
  });

  it('fails closed when the configured witness is unattached, untrusted, or not confirmed by the registry', async () => {
    let postCount = 0;
    const runWithPayload = async (payload: Record<string, unknown>) =>
      await runWitnessAgent({
        apiOrigin: 'https://registry.example',
        apiToken: 'write-token',
        witnessId: 'witness-agent',
        privateKeyPem,
        logIds: ['policy-log'],
        fetchImpl: (async (input: string | URL, init?: RequestInit) => {
          if (String(input).endsWith('/checkpoints') && (init?.method ?? 'GET') === 'POST') postCount += 1;
          return new Response(JSON.stringify(payload), { status: 200 });
        }) as typeof fetch,
      });

    const unattached = await runWithPayload(verificationPayload({ witness_checks: [] }));
    expect(unattached[0]).toMatchObject({ status: 'failed' });
    expect(unattached[0]?.detail).toContain('not attached');
    const untrusted = await runWithPayload(
      verificationPayload({
        witness_checks: [{ ...witnessCheck(), trusted_witness_resolved: false }],
      }),
    );
    expect(untrusted[0]).toMatchObject({ status: 'failed' });
    expect(untrusted[0]?.detail).toContain('not currently trusted');
    const missingKey = await runWithPayload(
      verificationPayload({
        witness_checks: [
          {
            ...witnessCheck(),
            trusted_key_resolved: false,
            verification_status: 'missing_key',
          },
        ],
      }),
    );
    expect(missingKey[0]).toMatchObject({ status: 'failed' });
    expect(missingKey[0]?.detail).toContain('not currently trusted');
    expect(postCount).toBe(0);

    const requests: string[] = [];
    const unconfirmed = await runWitnessAgent({
      apiOrigin: 'https://registry.example',
      apiToken: 'write-token',
      witnessId: 'witness-agent',
      privateKeyPem,
      logIds: ['policy-log'],
      gossipTargets: { 'policy-log': ['witness-b'] },
      fetchImpl: (async (input: string | URL, init?: RequestInit) => {
        const url = String(input);
        requests.push(`${init?.method ?? 'GET'} ${url}`);
        if (url.endsWith('/verification')) {
          return new Response(
            JSON.stringify(
              verificationPayload({
                transparency_log: {
                  transparency_log: {
                    urn: 'urn:sg:transparency-log:policy-log',
                    properties: { trust_status: 'trusted' },
                  },
                  current_checkpoint: {
                    checkpoint_artifact_urn: `urn:sg:artifact:sha256:${
                      requests.filter((entry) => entry.includes('/checkpoints')).length > 0
                        ? 'new-checkpoint'
                        : 'old-checkpoint'
                    }`,
                    checkpoint_body: body,
                    checkpoint_signature: 'base64:sig',
                    tree_size: 7,
                  },
                },
              }),
            ),
            { status: 200 },
          );
        }
        if (url.endsWith('/checkpoints')) {
          return new Response(JSON.stringify({ checkpoint_artifact_urn: 'urn:sg:artifact:sha256:new-checkpoint' }), {
            status: 200,
          });
        }
        throw new Error('gossip must not be emitted for unconfirmed evidence');
      }) as typeof fetch,
    });
    expect(unconfirmed[0]).toMatchObject({ status: 'failed' });
    expect(unconfirmed[0]?.detail).toContain('did not confirm');
    expect(requests.some((entry) => entry.includes('/gossip-events'))).toBe(false);

    const missingSubmissionUrn = await runWitnessAgent({
      apiOrigin: 'https://registry.example',
      apiToken: 'write-token',
      witnessId: 'witness-agent',
      privateKeyPem,
      logIds: ['policy-log'],
      gossipTargets: { 'policy-log': ['witness-b'] },
      fetchImpl: (async (input: string | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.endsWith('/verification')) {
          return new Response(JSON.stringify(verificationPayload()), { status: 200 });
        }
        if (url.endsWith('/checkpoints') && (init?.method ?? 'GET') === 'POST') {
          return new Response(JSON.stringify({}), { status: 200 });
        }
        throw new Error('unexpected request');
      }) as typeof fetch,
    });
    expect(missingSubmissionUrn[0]).toMatchObject({ status: 'failed' });
    expect(missingSubmissionUrn[0]?.detail).toContain('missing checkpoint_artifact_urn');

    const mismatchRequests: string[] = [];
    const mismatchedUrn = await runWitnessAgent({
      apiOrigin: 'https://registry.example',
      apiToken: 'write-token',
      witnessId: 'witness-agent',
      privateKeyPem,
      logIds: ['policy-log'],
      gossipTargets: { 'policy-log': ['witness-b'] },
      fetchImpl: (async (input: string | URL, init?: RequestInit) => {
        const url = String(input);
        mismatchRequests.push(`${init?.method ?? 'GET'} ${url}`);
        if (url.endsWith('/verification')) {
          const postHappened = mismatchRequests.some((entry) => entry.includes('/checkpoints'));
          return new Response(
            JSON.stringify(
              verificationPayload({
                ...(postHappened ? { witness_checks: [witnessCheck('verified')] } : {}),
                transparency_log: {
                  transparency_log: {
                    urn: 'urn:sg:transparency-log:policy-log',
                    properties: { trust_status: 'trusted' },
                  },
                  current_checkpoint: {
                    checkpoint_artifact_urn: postHappened
                      ? 'urn:sg:artifact:sha256:other-checkpoint'
                      : 'urn:sg:artifact:sha256:old-checkpoint',
                    checkpoint_body: body,
                    checkpoint_signature: 'base64:sig',
                    tree_size: 7,
                  },
                },
              }),
            ),
            { status: 200 },
          );
        }
        if (url.endsWith('/checkpoints') && (init?.method ?? 'GET') === 'POST') {
          return new Response(
            JSON.stringify({ checkpoint_artifact_urn: 'urn:sg:artifact:sha256:new-checkpoint' }),
            { status: 200 },
          );
        }
        throw new Error('unexpected request');
      }) as typeof fetch,
    });
    expect(mismatchedUrn[0]).toMatchObject({ status: 'failed' });
    expect(mismatchedUrn[0]?.detail).toContain('different checkpoint');
    expect(mismatchRequests.some((entry) => entry.includes('/gossip-events'))).toBe(false);
  });

  it('emits signed-note witness cosignatures and configured witness gossip', async () => {
    const existingNoteLine = Buffer.concat([Buffer.from([0, 0, 0, 1]), Buffer.alloc(64, 7)]).toString('base64');
    const signedNote = `${body}\n— policy-log ${existingNoteLine}\n`;
    const requests: Array<{ url: string; method: string; body?: Record<string, unknown> }> = [];
    const makeFetch = (gossipFailure = false) => {
      let submitted = false;
      return (async (input: string | URL, init?: RequestInit) => {
        const url = String(input);
        requests.push({
          url,
          method: init?.method ?? 'GET',
          ...(init?.body ? { body: JSON.parse(String(init.body)) as Record<string, unknown> } : {}),
        });
        if (url.endsWith('/verification')) {
          return new Response(
            JSON.stringify(
              verificationPayload({
                ...(submitted ? { witness_checks: [witnessCheck('verified')] } : {}),
                transparency_log: {
                  transparency_log: {
                    urn: 'urn:sg:transparency-log:policy-log',
                    properties: { trust_status: 'trusted' },
                  },
                  current_checkpoint: {
                    checkpoint_artifact_urn: submitted
                      ? 'urn:sg:artifact:sha256:new-checkpoint'
                      : 'urn:sg:artifact:sha256:old-checkpoint',
                    checkpoint_body: body,
                    checkpoint_signature: 'base64:sig',
                    tree_size: 7,
                    signed_note: signedNote,
                    note_format: 'raw_signed_note',
                  },
                },
              }),
            ),
            {
              status: 200,
              headers: { 'content-type': 'application/json' },
            },
          );
        }
        if (url.endsWith('/checkpoints')) {
          submitted = true;
          return new Response(JSON.stringify({ checkpoint_artifact_urn: 'urn:sg:artifact:sha256:new-checkpoint' }), {
            status: 200,
          });
        }
        if (url.endsWith('/gossip-events')) {
          if (gossipFailure) {
            return new Response(
              JSON.stringify({
                error: { code: 'TRANSPARENCY_GOSSIP_UNTRUSTED_WITNESS', message: 'not attached' },
              }),
              { status: 409 },
            );
          }
          return new Response(JSON.stringify({ gossip_event_urn: 'urn:sg:transparency-gossip-event:event-1' }), {
            status: 200,
          });
        }
        throw new Error(`unexpected request ${url}`);
      }) as typeof fetch;
    };
    const fetchImpl = makeFetch();

    const cosigned = await runWitnessAgent({
      apiOrigin: 'https://registry.example',
      apiToken: 'write-token',
      witnessId: 'witness-agent',
      privateKeyPem,
      logIds: ['policy-log'],
      signatureMode: 'cosignature',
      fetchImpl: makeFetch(),
    });
    expect(cosigned).toEqual([
      { logId: 'policy-log', status: 'cosigned', detail: 'cosigned checkpoint at tree size 7', treeSize: 7 },
    ]);
    const cosignSubmit = requests.find((request) => request.url.endsWith('/checkpoints'));
    expect(Object.keys(cosignSubmit?.body ?? {})).toEqual(['signed_note']);
    const cosignedNote = String(cosignSubmit?.body?.['signed_note']);
    expect(cosignedNote.startsWith(signedNote)).toBe(true);
    const lastLine = cosignedNote.trimEnd().split('\n').at(-1)!;
    expect(lastLine).toMatch(/^— witness-agent /u);
    const blob = Buffer.from(lastLine.split(' ')[2]!, 'base64');
    const publicDer = createPublicKey(privateKeyPem).export({ type: 'spki', format: 'der' }) as Buffer;
    const keyData = Buffer.concat([Buffer.from([0x01]), publicDer.subarray(publicDer.length - 32)]);
    const expectedHint = createHash('sha256').update('witness-agent').update('\n').update(keyData).digest().subarray(0, 4);
    expect(blob.subarray(0, 4).equals(expectedHint)).toBe(true);
    expect(verifyBytes(null, Buffer.from(body, 'utf8'), publicKeyPem, blob.subarray(4))).toBe(true);

    requests.length = 0;
    const both = await runWitnessAgent({
      apiOrigin: 'https://registry.example',
      apiToken: 'write-token',
      witnessId: 'witness-agent',
      privateKeyPem,
      logIds: ['policy-log'],
      signatureMode: 'both',
      gossipTargets: { 'policy-log': ['witness-b'] },
      fetchImpl: makeFetch(),
    });
    expect(both).toEqual([
      {
        logId: 'policy-log',
        status: 'attested_and_cosigned',
        detail: 'attested and cosigned checkpoint at tree size 7',
        treeSize: 7,
        gossip: [
          {
            targetWitnessId: 'witness-b',
            status: 'gossiped',
            gossipEventUrn: 'urn:sg:transparency-gossip-event:event-1',
          },
        ],
      },
    ]);
    const bothSubmit = requests.find((request) => request.url.endsWith('/checkpoints'));
    expect(bothSubmit?.body?.['signed_note']).toEqual(expect.any(String));
    const attestations = bothSubmit?.body?.['witness_attestations'] as Array<{ witness_id: string; signature: string }>;
    expect(attestations[0]?.witness_id).toBe('witness-agent');
    expect(
      verifyBytes(
        null,
        Buffer.from(body, 'utf8'),
        publicKeyPem,
        Buffer.from(attestations[0]!.signature.replace(/^base64:/, ''), 'base64'),
      ),
    ).toBe(true);
    const gossipRequest = requests.find((request) => request.url.endsWith('/gossip-events'));
    expect(gossipRequest?.body).toEqual({
      from_witness_id: 'witness-agent',
      to_witness_id: 'witness-b',
      checkpoint_artifact_urn: 'urn:sg:artifact:sha256:new-checkpoint',
      source_channel: 'witness_agent',
    });

    requests.length = 0;
    const missingNote = await runWitnessAgent({
      apiOrigin: 'https://registry.example',
      apiToken: 'write-token',
      witnessId: 'witness-agent',
      privateKeyPem,
      logIds: ['policy-log'],
      signatureMode: 'cosignature',
      fetchImpl: (async () => new Response(JSON.stringify(verificationPayload()), { status: 200 })) as typeof fetch,
    });
    expect(missingNote[0]).toMatchObject({ status: 'failed' });
    expect(missingNote[0]?.detail).toContain('signed_note');

    const gossipFailure = await runWitnessAgent({
      apiOrigin: 'https://registry.example',
      apiToken: 'write-token',
      witnessId: 'witness-agent',
      privateKeyPem,
      logIds: ['policy-log'],
      gossipTargets: { 'policy-log': ['witness-b'] },
      fetchImpl: makeFetch(true),
    });
    expect(gossipFailure[0]).toMatchObject({
      status: 'failed',
      gossip: [{ targetWitnessId: 'witness-b', status: 'failed' }],
    });
    expect(gossipFailure[0]?.detail).toContain('gossip failed for witness-b');
    expect(gossipFailure[0]?.gossip?.[0]?.detail).toContain('TRANSPARENCY_GOSSIP_UNTRUSTED_WITNESS');

    await expect(
      runWitnessAgent({
        apiOrigin: 'https://registry.example',
        apiToken: 'write-token',
        witnessId: 'witness-agent',
        privateKeyPem,
        logIds: ['policy-log'],
        signatureMode: 'bogus' as never,
        fetchImpl,
      }),
    ).rejects.toThrow(/signature mode/);
    await expect(
      runWitnessAgent({
        apiOrigin: 'https://registry.example',
        apiToken: 'write-token',
        witnessId: 'witness-agent',
        privateKeyPem,
        logIds: ['policy-log'],
        gossipTargets: { 'other-log': ['witness-b'] },
        fetchImpl,
      }),
    ).rejects.toThrow(/not present in logIds/);
    await expect(
      runWitnessAgent({
        apiOrigin: 'https://registry.example',
        apiToken: 'write-token',
        witnessId: 'witness-agent',
        privateKeyPem,
        logIds: ['policy-log'],
        gossipTargets: { 'policy-log': ['witness-agent'] },
        fetchImpl,
      }),
    ).rejects.toThrow(/must differ/);

    // Direct helper validation for the signed-note path.
    const signer = generateKeyPairSync('ed25519');
    const helperNote = buildWitnessCosignatureSignedNote({
      signedNote,
      checkpointBody: body,
      witnessId: 'witness-agent',
      privateKey: signer.privateKey,
      algorithm: 'ed25519',
    });
    expect(helperNote.startsWith(signedNote)).toBe(true);
    expect(() =>
      buildWitnessCosignatureSignedNote({
        signedNote,
        checkpointBody: `${body}mismatch`,
        witnessId: 'witness-agent',
        privateKey: signer.privateKey,
        algorithm: 'ed25519',
      }),
    ).toThrow(/does not match/);
    expect(() =>
      buildWitnessCosignatureSignedNote({
        signedNote: helperNote,
        checkpointBody: body,
        witnessId: 'witness-agent',
        privateKey: signer.privateKey,
        algorithm: 'ed25519',
      }),
    ).toThrow(/already contains/);
    expect(() =>
      buildWitnessCosignatureSignedNote({
        signedNote,
        checkpointBody: body,
        witnessId: 'witness agent',
        privateKey: signer.privateKey,
        algorithm: 'ed25519',
      }),
    ).toThrow(/witness id/);
    const spacedSignerNote = `${body}\n— policy log ${existingNoteLine}\n`;
    const spacedSigned = buildWitnessCosignatureSignedNote({
      signedNote: spacedSignerNote,
      checkpointBody: body,
      witnessId: 'witness-agent',
      privateKey: signer.privateKey,
      algorithm: 'ed25519',
    });
    expect(spacedSigned.startsWith(spacedSignerNote)).toBe(true);
    const ecPair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    expect(() =>
      buildWitnessCosignatureSignedNote({
        signedNote,
        checkpointBody: body,
        witnessId: 'witness-agent',
        privateKey: ecPair.privateKey,
        algorithm: 'ed25519',
      }),
    ).toThrow(/does not match ed25519/);
    const ecNote = buildWitnessCosignatureSignedNote({
      signedNote,
      checkpointBody: body,
      witnessId: 'witness-agent',
      privateKey: ecPair.privateKey,
      algorithm: 'ecdsa-p256-sha256',
    });
    const ecLine = ecNote.trimEnd().split('\n').at(-1)!;
    const ecBlob = Buffer.from(ecLine.split(' ')[2]!, 'base64');
    const ecPublicDer = createPublicKey(ecPair.privateKey).export({ type: 'spki', format: 'der' }) as Buffer;
    const expectedEcHint = createHash('sha256').update(ecPublicDer).digest().subarray(0, 4);
    expect(ecBlob.subarray(0, 4).equals(expectedEcHint)).toBe(true);
    expect(verifyBytes('sha256', Buffer.from(body, 'utf8'), ecPair.publicKey, ecBlob.subarray(4))).toBe(true);
  });

  it('submits registry-accepted signed-note cosignatures and witness gossip end to end', async () => {
    const { app, token } = await buildTestApp();
    const checkpointPair = generateKeyPairSync('ed25519');
    const witnessPair = generateKeyPairSync('ed25519');
    const targetWitnessPair = generateKeyPairSync('ed25519');
    const registerKey = async (keyRef: string, publicKey: KeyObject) => {
      const response = await app.request('/v1/public-keys', {
        method: 'POST',
        headers: authHeaders(token),
        body: JSON.stringify({
          key_ref: keyRef,
          algorithm: 'ed25519',
          public_key_pem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
          owner: 'operator',
        }),
      });
      expect(response.status).toBe(201);
    };
    await registerKey('kms://test/checkpoint', checkpointPair.publicKey);
    await registerKey('kms://test/witness-a', witnessPair.publicKey);
    await registerKey('kms://test/witness-b', targetWitnessPair.publicKey);
    const createLog = await app.request('/v1/transparency-logs', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        log_id: 'policy-log',
        origin: 'policy-log',
        checkpoint_key_ref: 'kms://test/checkpoint',
        witness_quorum: 2,
      }),
    });
    expect(createLog.status).toBe(201);
    for (const [witnessId, keyRef] of [
      ['witness-a', 'kms://test/witness-a'],
      ['witness-b', 'kms://test/witness-b'],
    ] as const) {
      const attach = await app.request('/v1/transparency-logs/policy-log/witnesses', {
        method: 'POST',
        headers: authHeaders(token),
        body: JSON.stringify({ witness_id: witnessId, key_ref: keyRef, witness_type: 'witness' }),
      });
      expect(attach.status).toBe(201);
    }
    const leaf = createHash('sha256')
      .update(Buffer.concat([Buffer.from([0x00]), Buffer.from('witness-agent-entry', 'utf8')]))
      .digest();
    const body = `policy-log\n1\nbase64:${leaf.toString('base64')}\n`;
    const logSignature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), checkpointPair.privateKey).toString('base64')}`;
    const logPublicDer = createPublicKey(checkpointPair.privateKey).export({ type: 'spki', format: 'der' }) as Buffer;
    const logKeyData = Buffer.concat([Buffer.from([0x01]), logPublicDer.subarray(logPublicDer.length - 32)]);
    const logHint = createHash('sha256').update('policy-log').update('\n').update(logKeyData).digest().subarray(0, 4);
    const logBlob = Buffer.concat([logHint, Buffer.from(logSignature.replace(/^base64:/, ''), 'base64')]);
    const signedNote = `${body}\n— policy-log ${logBlob.toString('base64')}\n`;
    const targetWitnessSignature = `base64:${signBytes(null, Buffer.from(body, 'utf8'), targetWitnessPair.privateKey).toString('base64')}`;
    const createCheckpoint = await app.request('/v1/transparency-logs/policy-log/checkpoints', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        signed_note: signedNote,
        witness_attestations: [{ witness_id: 'witness-b', signature: targetWitnessSignature }],
      }),
    });
    expect(createCheckpoint.status).toBe(200);
    const verification = await app.request('/v1/transparency-logs/policy-log/verification');
    expect(verification.status).toBe(200);
    const verified = (await verification.json()) as {
      transparency_log: { current_checkpoint?: { signed_note?: string; note_format?: string } };
      checkpoint_history: Array<Record<string, unknown>>;
    };
    expect(verified.transparency_log.current_checkpoint).toMatchObject({
      signed_note: signedNote,
      note_format: 'raw_signed_note',
    });
    expect(verified.checkpoint_history[0]).not.toHaveProperty('signed_note');
    expect(verified.checkpoint_history[0]).not.toHaveProperty('signatures');
    const logDetails = await app.request('/v1/transparency-logs/policy-log');
    expect(logDetails.status).toBe(200);
    const logDetailsBody = (await logDetails.json()) as {
      current_checkpoint?: Record<string, unknown>;
      checkpoints: Array<Record<string, unknown>>;
    };
    expect(logDetailsBody.current_checkpoint).toMatchObject({ signed_note: signedNote });
    expect(logDetailsBody.checkpoints[0]).not.toHaveProperty('signed_note');
    expect(logDetailsBody.checkpoints[0]).not.toHaveProperty('signatures');

    const appFetch = (async (input: string | URL, init?: RequestInit) => {
      const url = new URL(String(input));
      return await app.request(`${url.pathname}${url.search}`, {
        method: init?.method ?? 'GET',
        ...(init?.headers ? { headers: init.headers as Record<string, string> } : {}),
        ...(typeof init?.body === 'string' ? { body: init.body } : {}),
      });
    }) as typeof fetch;
    const results = await runWitnessAgent({
      apiOrigin: 'https://registry.example',
      apiToken: token,
      witnessId: 'witness-a',
      privateKeyPem: witnessPair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
      logIds: ['policy-log'],
      signatureMode: 'cosignature',
      gossipTargets: { 'policy-log': ['witness-b'] },
      fetchImpl: appFetch,
    });
    expect(results).toHaveLength(1);
    expect(results[0]).toMatchObject({
      logId: 'policy-log',
      status: 'cosigned',
      gossip: [{ targetWitnessId: 'witness-b', status: 'gossiped' }],
    });
    const after = await app.request('/v1/transparency-logs/policy-log/verification');
    expect(after.status).toBe(200);
    const afterBody = (await after.json()) as {
      verification_status: string;
      witness_quorum_met: boolean;
      witness_checks: Array<Record<string, unknown>>;
      gossip_events: Array<Record<string, unknown>>;
      disagreements: Array<Record<string, unknown>>;
    };
    expect(afterBody.verification_status).toBe('verified');
    expect(afterBody.witness_quorum_met).toBe(true);
    expect(afterBody.disagreements).not.toEqual(
      expect.arrayContaining([expect.objectContaining({ kind: 'quorum_drift' })]),
    );
    expect(afterBody.witness_checks).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          witness_id: 'witness-a',
          note_cosignature_verified: true,
          verification_status: 'verified',
        }),
        expect.objectContaining({
          witness_id: 'witness-b',
          signature_valid: true,
          verification_status: 'verified',
        }),
      ]),
    );
    expect(afterBody.gossip_events).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          from_witness_id: 'witness-a',
          to_witness_id: 'witness-b',
          source_channel: 'witness_agent',
        }),
      ]),
    );
    expect(
      afterBody.gossip_events.filter(
        (event) => event['from_witness_id'] === 'witness-a' && event['to_witness_id'] === 'witness-b',
      ),
    ).toHaveLength(1);

    // A repeated scheduled run sees already-verified evidence and reuses the
    // existing gossip event instead of growing checkpoint/gossip history.
    const repeated = await runWitnessAgent({
      apiOrigin: 'https://registry.example',
      apiToken: token,
      witnessId: 'witness-a',
      privateKeyPem: witnessPair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
      logIds: ['policy-log'],
      signatureMode: 'cosignature',
      gossipTargets: { 'policy-log': ['witness-b'] },
      fetchImpl: appFetch,
    });
    expect(repeated).toHaveLength(1);
    expect(repeated[0]).toMatchObject({
      logId: 'policy-log',
      status: 'already_witnessed',
      gossip: [{ targetWitnessId: 'witness-b', status: 'gossiped' }],
    });
    const afterRepeat = await app.request('/v1/transparency-logs/policy-log/verification');
    expect(afterRepeat.status).toBe(200);
    const afterRepeatBody = (await afterRepeat.json()) as {
      verification_status: string;
      gossip_events: Array<Record<string, unknown>>;
    };
    expect(afterRepeatBody.verification_status).toBe('verified');
    expect(
      afterRepeatBody.gossip_events.filter(
        (event) => event['from_witness_id'] === 'witness-a' && event['to_witness_id'] === 'witness-b',
      ),
    ).toHaveLength(1);
  });
});
