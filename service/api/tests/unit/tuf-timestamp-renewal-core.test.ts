import { afterEach, describe, expect, it } from 'vitest';
import { createHash, sign as signBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';

import type { RegistryService } from '../../../registry/application/ports/registry-service.js';
import type { TufSigner } from '../../../registry/application/ports/tuf-signer.js';
import { TufMetadataService } from '../../../registry/application/services/tuf-metadata-service.js';
import { canonicalJsonString } from '../../../registry/application/services/canonical-json.js';
import { FsCasArtifactStore } from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import { InMemoryGraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import {
  TUF_REPOSITORY_ID,
  createRootDocument,
  createSnapshotDocument,
  createTargetsDocument,
  createTimestampDocument,
  createTufKey,
} from '../helpers/tuf-fixtures.js';

const tempDirs: string[] = [];
afterEach(async () => {
  for (const dir of tempDirs.splice(0)) await rm(dir, { recursive: true, force: true });
});

function fixtureWithExpiries(expires: {
  root: string;
  targets: string;
  snapshot: string;
  timestamp: string;
}) {
  const rootKey = createTufKey();
  const targetsKey = createTufKey();
  const snapshotKey = createTufKey();
  const timestampKey = createTufKey();
  const root = createRootDocument({
    root_keys: [rootKey],
    targets_keys: [targetsKey],
    snapshot_keys: [snapshotKey],
    timestamp_keys: [timestampKey],
    expires: expires.root,
  });
  const targets = createTargetsDocument({
    root,
    targets_keys: [targetsKey],
    expires: expires.targets,
  });
  const snapshot = createSnapshotDocument({
    root,
    targets,
    snapshot_keys: [snapshotKey],
    expires: expires.snapshot,
  });
  const timestamp = createTimestampDocument({
    root,
    snapshot,
    timestamp_keys: [timestampKey],
    expires: expires.timestamp,
  });
  return { rootKey, targetsKey, snapshotKey, timestampKey, root, targets, snapshot, timestamp };
}

async function buildService(input: {
  now: () => Date;
  withSigner?: boolean;
  fixture?: ReturnType<typeof fixtureWithExpiries>;
  timestampRenewal?: {
    default_lifetime_seconds?: number;
    max_lifetime_seconds?: number;
    expiring_within_seconds?: number;
  };
}) {
  const fixture = input.fixture ?? fixtureWithExpiries({
    root: '2030-01-01T02:00:00Z',
    targets: '2030-01-01T01:30:00Z',
    snapshot: '2030-01-01T01:00:00Z',
    timestamp: '2029-12-31T23:30:00Z',
  });
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-renew-core-'));
  tempDirs.push(tmp);
  const calls: string[] = [];
  const signer: TufSigner | undefined =
    input.withSigner === false
      ? undefined
      : {
          async sign(request) {
            calls.push(request.request_id);
            const signature = signBytes(
              null,
              Buffer.from(canonicalJsonString(request.signed), 'utf8'),
              fixture.timestampKey.privateKey,
            ).toString('hex');
            return {
              protocol: 'signet-tuf-signer-v1',
              request_id: request.request_id,
              signatures: [{ keyid: fixture.timestampKey.keyid, sig: signature }],
              signer: {
                key_refs: ['test-kms://timestamp'],
                algorithms: ['ed25519'],
                signed_at: '2026-12-30T12:00:00Z',
              },
            };
          },
        };
  const service = new TufMetadataService({
    graph: new InMemoryGraphStore(),
    cas: new FsCasArtifactStore(path.join(tmp, 'objects')),
    registry: {} as RegistryService,
    config: {
      enabled: true,
      require_pqc: false,
      bootstrap_root_sha256: {
        [TUF_REPOSITORY_ID]: createHash('sha256')
          .update(Buffer.from(fixture.root.text, 'utf8'))
          .digest('hex'),
      },
      now: input.now,
      ...(signer !== undefined ? { signer } : {}),
      ...(input.timestampRenewal !== undefined
        ? { timestamp_renewal: input.timestampRenewal }
        : {}),
    },
  });
  return { service, fixture, calls };
}

async function seed(
  service: TufMetadataService,
  fixture: ReturnType<typeof fixtureWithExpiries>,
  includeTimestamp = true,
) {
  await service.bootstrap({
    repository_id: TUF_REPOSITORY_ID,
    document: Buffer.from(fixture.root.text, 'utf8'),
    actor: 'operator',
    request_id: 'bootstrap',
  });
  await service.submitTargets({
    repository_id: TUF_REPOSITORY_ID,
    document: Buffer.from(fixture.targets.text, 'utf8'),
    actor: 'operator',
    request_id: 'targets',
  });
  await service.submitSnapshot({
    repository_id: TUF_REPOSITORY_ID,
    document: Buffer.from(fixture.snapshot.text, 'utf8'),
    actor: 'operator',
    request_id: 'snapshot',
  });
  if (includeTimestamp) {
    await service.submitTimestamp({
      repository_id: TUF_REPOSITORY_ID,
      document: Buffer.from(fixture.timestamp.text, 'utf8'),
      actor: 'operator',
      request_id: 'timestamp',
    });
  }
}

describe('TUF timestamp renewal core bounds', () => {
  it('renews an expired current timestamp, clamps expiry to the snapshot window, and reports posture', async () => {
    let current = new Date('2029-12-31T22:00:00.000Z');
    const { service, fixture } = await buildService({
      now: () => current,
      timestampRenewal: {
        default_lifetime_seconds: 3600,
        max_lifetime_seconds: 7200,
        expiring_within_seconds: 1800,
      },
    });
    await seed(service, fixture);

    // Before the initial expiry, the timestamp is expiring (30 minutes left).
    current = new Date('2029-12-31T23:00:00.000Z');
    await expect(service.getStatus(TUF_REPOSITORY_ID)).resolves.toMatchObject({
      timestamp_valid: true,
      expiry_posture: {
        timestamp: {
          expires: '2029-12-31T23:30:00Z',
          state: 'expiring',
        },
        snapshot: { expires: '2030-01-01T01:00:00Z', state: 'ok' },
      },
    });

    // Current timestamp is expired, but root/snapshot remain valid: renewal works.
    current = new Date('2030-01-01T00:00:00.000Z');
    await expect(service.getStatus(TUF_REPOSITORY_ID)).resolves.toMatchObject({
      timestamp_valid: false,
      expiry_posture: { timestamp: { state: 'expired' } },
    });
    const renewed = await service.renewTimestamp({
      repository_id: TUF_REPOSITORY_ID,
      actor: 'renewer',
      request_id: 'renew-v2',
      lifetime_seconds: 7200,
    });
    expect(renewed).toMatchObject({
      renewed: true,
      skipped: false,
      created: true,
      reason: 'renewed',
      previous_version: 1,
      version: 2,
      expires: '2030-01-01T01:00:00Z',
      root_version: 1,
      root_sha256: fixture.root.document_sha256,
      snapshot_version: 1,
      snapshot_sha256: fixture.snapshot.document_sha256,
      requested_lifetime_seconds: 7200,
      lifetime_seconds: 7200,
      max_lifetime_seconds: 7200,
      clamped_by_snapshot: true,
      clamped_by_root: false,
      remaining_seconds: 3600,
    });
    await expect(service.getStatus(TUF_REPOSITORY_ID)).resolves.toMatchObject({
      timestamp_valid: true,
      expiry_posture: {
        timestamp: {
          expires: '2030-01-01T01:00:00Z',
          state: 'ok',
        },
      },
    });

    const skipped = await service.renewTimestamp({
      repository_id: TUF_REPOSITORY_ID,
      actor: 'renewer',
      request_id: 'renew-skip',
      min_remaining_seconds: 1800,
    });
    expect(skipped).toMatchObject({
      renewed: false,
      skipped: true,
      reason: 'timestamp_fresh',
      previous_version: 2,
      version: 2,
      expires: '2030-01-01T01:00:00Z',
      remaining_seconds: 3600,
    });
    expect(skipped.signer).toBeUndefined();
  });

  it('fails closed when the snapshot/root chain cannot support renewal and validates bounds', async () => {
    let current = new Date('2029-12-31T22:00:00.000Z');
    const { service, fixture, calls } = await buildService({ now: () => current });
    await seed(service, fixture, false);

    await expect(
      service.renewTimestamp({
        repository_id: TUF_REPOSITORY_ID,
        actor: 'renewer',
        request_id: 'bad-min',
        min_remaining_seconds: -1,
      }),
    ).rejects.toMatchObject({ code: 'TUF_TIMESTAMP_RENEWAL_INVALID' });
    await expect(
      service.renewTimestamp({
        repository_id: TUF_REPOSITORY_ID,
        actor: 'renewer',
        request_id: 'bad-lifetime',
        lifetime_seconds: 999_999_999,
      }),
    ).rejects.toMatchObject({ code: 'TUF_TIMESTAMP_RENEWAL_INVALID' });
    expect(calls).toHaveLength(0);

    current = new Date('2030-01-01T01:00:00.000Z');
    await expect(
      service.renewTimestamp({
        repository_id: TUF_REPOSITORY_ID,
        actor: 'renewer',
        request_id: 'expired-snapshot',
      }),
    ).rejects.toMatchObject({ code: 'TUF_METADATA_EXPIRED' });
    expect(calls).toHaveLength(0);
  });

  it('requires a configured signer and rejects invalid renewal lifetime configuration', async () => {
    let current = new Date('2029-12-31T22:00:00.000Z');
    const { service, fixture } = await buildService({
      now: () => current,
      withSigner: false,
    });
    await seed(service, fixture);
    await expect(
      service.renewTimestamp({
        repository_id: TUF_REPOSITORY_ID,
        actor: 'renewer',
        request_id: 'no-signer',
      }),
    ).rejects.toMatchObject({ code: 'TUF_SIGNER_NOT_CONFIGURED' });

    const tmp = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-config-'));
    tempDirs.push(tmp);
    expect(
      () =>
        new TufMetadataService({
          graph: new InMemoryGraphStore(),
          cas: new FsCasArtifactStore(path.join(tmp, 'objects')),
          registry: {} as RegistryService,
          config: {
            enabled: true,
            bootstrap_root_sha256: {},
            timestamp_renewal: {
              default_lifetime_seconds: 7200,
              max_lifetime_seconds: 3600,
            },
          },
        }),
    ).toThrow(/default_lifetime_seconds/);
  });
});
