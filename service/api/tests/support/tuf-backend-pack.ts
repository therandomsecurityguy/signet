import assert from 'node:assert/strict';
import { sign as signBytes } from 'node:crypto';

import type { RegistryService } from '../../../registry/application/ports/registry-service.js';
import type { TufSigner } from '../../../registry/application/ports/tuf-signer.js';
import { TufClientStateService } from '../../../registry/application/services/tuf-client-state-service.js';
import { TufMetadataService } from '../../../registry/application/services/tuf-metadata-service.js';
import {
  canonicalJsonString,
} from '../../../registry/application/services/canonical-json.js';
import {
  wrapArtifactStoreWithWriteGate,
  wrapGraphStoreWithWriteGate,
  type GraphWriteGate,
} from '../../../registry/application/services/graph-write-gate.js';
import {
  sha256Hex,
  type ArtifactStore,
} from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import type { GraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import {
  tufMetadataUrn,
  tufRepositoryUrn,
} from '../../../registry/domain/signet/db/graph/freeform/registry/urn.js';
import {
  TUF_ROOT_EXPIRES,
  TUF_SNAPSHOT_EXPIRES,
  TUF_TARGET_EXPIRES,
  TUF_TIMESTAMP_EXPIRES,
  createMirrorsDocument,
  createPublicationTarget,
  createRootDocument,
  createSnapshotDocument,
  createTargetsDocument,
  createTimestampDocument,
  createTufKey,
} from '../helpers/tuf-fixtures.js';

const ROTATED_ROOT_EXPIRES = '2099-01-03T03:04:05Z';
const NOW = '2026-12-15T12:00:00.000Z';

export type TufBackendPackOptions = {
  /** Label used for ids/content so failures identify the backend run. */
  label: string;
  graph: GraphStore;
  cas: ArtifactStore;
  /**
   * Optional reopen hook simulating a new adapter/process over the same
   * durable backend. The pack re-reads root/targets/snapshot/timestamp/
   * mirrors claims, layout metadata, and client-state custody through fresh
   * core services over the reopened graph.
   */
  reopen?: () => Promise<GraphStore>;
  /** Optional shared write gate to exercise the serialized composition path. */
  write_gate?: GraphWriteGate;
};

export type TufBackendPackSummary = {
  repository_id: string;
  repository_urn: string;
  root_urn: string;
  original_root_sha256: string;
  rotated_root_sha256: string;
  targets_sha256: string;
  snapshot_sha256: string;
  timestamp_sha256: string;
  mirrors_sha256: string;
  client_state_sha256: string;
  client_state_revision: number;
  nested_target_path: string;
  nested_target_sha256: string;
};

/**
 * Reusable persistence/conformance scenario for the bounded Signet TUF
 * profile: consistent-snapshot bootstrap, all five top-level roles, immutable
 * metadata versions, dual-threshold root rotation, reissued roles under the
 * new root, consistent-snapshot layout reads, and owner-scoped client-state
 * custody with CAS snapshots and optimistic revisions. Optional reopen checks
 * durable graph/CAS persistence through fresh service instances.
 */
export async function runTufBackendPack(
  options: TufBackendPackOptions,
): Promise<TufBackendPackSummary> {
  const suffix = options.label.replace(/[^A-Za-z0-9_-]/g, '-').slice(0, 40) || 'backend';
  const repositoryId = `pack-tuf-${suffix}`;
  const rootKey = createTufKey();
  const targetsKey = createTufKey();
  const snapshotKey = createTufKey();
  const timestampKey = createTufKey();
  const mirrorsKey = createTufKey();
  const newRootKey = createTufKey();
  const owner = { owner_type: 'pack', owner_id: `owner-${suffix}` };

  const rootV1 = createRootDocument({
    repository_id: repositoryId,
    expires: TUF_ROOT_EXPIRES,
    root_keys: [rootKey],
    targets_keys: [targetsKey],
    snapshot_keys: [snapshotKey],
    timestamp_keys: [timestampKey],
    mirrors_keys: [mirrorsKey],
    consistent_snapshot: true,
  });
  const targetsV1 = createTargetsDocument({ root: rootV1, targets_keys: [targetsKey] });
  const mirrorsV1 = createMirrorsDocument({ root: rootV1, mirrors_keys: [mirrorsKey] });
  const snapshotV1 = createSnapshotDocument({
    root: rootV1,
    targets: targetsV1,
    snapshot_keys: [snapshotKey],
  });
  const timestampV1 = createTimestampDocument({
    root: rootV1,
    snapshot: snapshotV1,
    timestamp_keys: [timestampKey],
  });

  const rootV2 = createRootDocument({
    repository_id: repositoryId,
    version: 2,
    expires: ROTATED_ROOT_EXPIRES,
    root_keys: [newRootKey],
    targets_keys: [targetsKey],
    snapshot_keys: [snapshotKey],
    timestamp_keys: [timestampKey],
    mirrors_keys: [mirrorsKey],
    consistent_snapshot: true,
    signers: [rootKey, newRootKey],
  });
  const nestedTargetPath = 'nested/dir/skill-publication.json';
  const nestedTargetPublicationUrn = 'urn:sg:skill-version:skill:pack-tuf-nested@v1';
  const nestedTargetBytes = Buffer.from(
    JSON.stringify({ publication_urn: nestedTargetPublicationUrn, nested: true }),
    'utf8',
  );
  const nestedTargetSha256 = sha256Hex(nestedTargetBytes);
  const nestedTarget = createPublicationTarget({
    repository_id: repositoryId,
    publication_urn: nestedTargetPublicationUrn,
    publication_version: 1,
    envelope_sha256: nestedTargetSha256,
    envelope_length: nestedTargetBytes.byteLength,
    artifact_sha256: [],
  });
  const nestedTargetCas = await (options.write_gate
    ? wrapArtifactStoreWithWriteGate(options.cas, options.write_gate)
    : options.cas).put({
    bytes: nestedTargetBytes,
    media_type: 'application/json',
    original_path: 'pack-tuf/nested-publication-envelope.json',
  });
  assert.equal(nestedTargetCas.sha256, nestedTargetSha256);
  const targetsV2 = createTargetsDocument({
    root: rootV2,
    version: 2,
    targets_keys: [targetsKey],
    targets: { [nestedTargetPath]: nestedTarget },
  });
  const mirrorsV2 = createMirrorsDocument({
    root: rootV2,
    version: 2,
    mirrors_keys: [mirrorsKey],
  });
  const snapshotV2 = createSnapshotDocument({
    root: rootV2,
    version: 2,
    targets: targetsV2,
    snapshot_keys: [snapshotKey],
  });
  const timestampV2 = createTimestampDocument({
    root: rootV2,
    version: 2,
    snapshot: snapshotV2,
    timestamp_keys: [timestampKey],
  });

  const buildStores = (graph: GraphStore) => ({
    graph: options.write_gate
      ? wrapGraphStoreWithWriteGate(graph, options.write_gate)
      : graph,
    cas: options.write_gate
      ? wrapArtifactStoreWithWriteGate(options.cas, options.write_gate)
      : options.cas,
  });
  const fakeRegistry = {
    async getSkillPublicationEnvelope() {
      return {
        entity_type: 'SKILL_VERSION',
        publication_urn: nestedTargetPublicationUrn,
        publication_envelope_sha256: nestedTargetSha256,
        artifacts: [],
      };
    },
  } as unknown as RegistryService;
  const timestampSigner: TufSigner = {
    async sign(request) {
      assert.equal(request.protocol, 'signet-tuf-signer-v1');
      assert.equal(request.repository_id, repositoryId);
      assert.equal(request.role, 'timestamp');
      assert.ok(request.keyids.includes(timestampKey.keyid));
      return {
        protocol: 'signet-tuf-signer-v1',
        request_id: request.request_id,
        signatures: [
          {
            keyid: timestampKey.keyid,
            sig: signBytes(
              null,
              Buffer.from(canonicalJsonString(request.signed), 'utf8'),
              timestampKey.privateKey,
            ).toString('hex'),
          },
        ],
      };
    },
  };
  const buildTuf = (graph: GraphStore) => {
    const stores = buildStores(graph);
    return new TufMetadataService({
      graph: stores.graph,
      cas: stores.cas,
      registry: fakeRegistry,
      config: {
        enabled: true,
        require_pqc: false,
        bootstrap_root_sha256: {
          [repositoryId]: rootV1.document_sha256,
        },
        now: () => new Date(NOW),
        signer: timestampSigner,
        timestamp_renewal: {
          default_lifetime_seconds: 3600,
          max_lifetime_seconds: 7200,
          expiring_within_seconds: 1800,
        },
      },
    });
  };
  const buildClientState = (graph: GraphStore) => {
    const stores = buildStores(graph);
    return new TufClientStateService({
      graph: stores.graph,
      cas: stores.cas,
      config: {
        enabled: true,
        now: () => new Date(NOW),
      },
    });
  };

  const tuf = buildTuf(options.graph);
  let renewalTuf = tuf;
  const clientState = buildClientState(options.graph);
  const submitInput = (requestId: string, document: string) => ({
    repository_id: repositoryId,
    document: Buffer.from(document, 'utf8'),
    actor: 'pack-operator',
    request_id: `pack-${suffix}-${requestId}`,
  });

  const bootstrapped = await tuf.bootstrap(submitInput('bootstrap', rootV1.text));
  assert.equal(bootstrapped.created, true);
  assert.equal(bootstrapped.details.version, 1);
  assert.equal(bootstrapped.details.document_sha256, rootV1.document_sha256);

  const targetsAccepted = await tuf.submitTargets(submitInput('targets-v1', targetsV1.text));
  assert.equal(targetsAccepted.created, true);
  assert.equal(targetsAccepted.details.version, 1);
  const mirrorsAccepted = await tuf.submitMirrors(submitInput('mirrors-v1', mirrorsV1.text));
  assert.equal(mirrorsAccepted.created, true);
  assert.equal(mirrorsAccepted.details.version, 1);
  const snapshotAccepted = await tuf.submitSnapshot(submitInput('snapshot-v1', snapshotV1.text));
  assert.equal(snapshotAccepted.created, true);
  assert.equal(snapshotAccepted.details.version, 1);
  const timestampAccepted = await tuf.submitTimestamp(submitInput('timestamp-v1', timestampV1.text));
  assert.equal(timestampAccepted.created, true);
  assert.equal(timestampAccepted.details.version, 1);

  const statusV1 = await tuf.getStatus(repositoryId);
  assert.equal(statusV1.consistent_snapshot, true);
  assert.equal(statusV1.root_valid, true);
  assert.equal(statusV1.targets_valid, true);
  assert.equal(statusV1.snapshot_valid, true);
  assert.equal(statusV1.timestamp_valid, true);
  assert.equal(statusV1.mirrors_valid, true);
  assert.equal(statusV1.root?.version, 1);
  assert.equal(statusV1.targets?.version, 1);
  assert.equal(statusV1.snapshot?.version, 1);
  assert.equal(statusV1.timestamp?.version, 1);
  assert.equal(statusV1.mirrors?.version, 1);

  assert.equal(
    (await tuf.getRepositoryMetadata({ repository_id: repositoryId, filename: '1.root.json' })).text,
    rootV1.text,
  );
  assert.equal(
    (await tuf.getRepositoryMetadata({ repository_id: repositoryId, filename: '1.targets.json' })).text,
    targetsV1.text,
  );
  assert.equal(
    (await tuf.getRepositoryMetadata({ repository_id: repositoryId, filename: '1.snapshot.json' })).text,
    snapshotV1.text,
  );
  assert.equal(
    (await tuf.getRepositoryMetadata({ repository_id: repositoryId, filename: '1.timestamp.json' })).text,
    timestampV1.text,
  );
  assert.equal(
    (await tuf.getRepositoryMetadata({ repository_id: repositoryId, filename: '1.mirrors.json' })).text,
    mirrorsV1.text,
  );
  assert.equal(
    (await tuf.getRepositoryMetadata({ repository_id: repositoryId, filename: 'timestamp.json' })).text,
    timestampV1.text,
  );

  const initialClientState = {
    state_version: 1,
    repository_id: repositoryId,
    root_sha256: rootV1.document_sha256,
    root_version: 1,
    consistent_snapshot: true,
    targets: {
      version: 1,
      sha256: targetsV1.document_sha256,
      length: Buffer.byteLength(targetsV1.text, 'utf8'),
      expires: TUF_TARGET_EXPIRES,
    },
    snapshot: {
      version: 1,
      sha256: snapshotV1.document_sha256,
      length: Buffer.byteLength(snapshotV1.text, 'utf8'),
      expires: TUF_SNAPSHOT_EXPIRES,
    },
    timestamp: {
      version: 1,
      sha256: timestampV1.document_sha256,
      length: Buffer.byteLength(timestampV1.text, 'utf8'),
      expires: TUF_TIMESTAMP_EXPIRES,
    },
  };
  const initialClientStateSha = sha256Hex(
    Buffer.from(canonicalJsonString(initialClientState), 'utf8'),
  );
  const putInitial = await clientState.put({
    repository_id: repositoryId,
    owner,
    state: initialClientState,
  });
  assert.equal(putInitial.created, true);
  assert.equal(putInitial.value.revision, 1);
  assert.equal(putInitial.value.state_sha256, initialClientStateSha);

  const rotated = await tuf.submitRoot(submitInput('root-v2', rootV2.text));
  assert.equal(rotated.created, true);
  assert.equal(rotated.details.version, 2);
  assert.equal(rotated.details.document_sha256, rootV2.document_sha256);

  const targetsV2Accepted = await tuf.submitTargets(submitInput('targets-v2', targetsV2.text));
  assert.equal(targetsV2Accepted.created, true);
  assert.equal(targetsV2Accepted.details.version, 2);

  const mirrorsV2Accepted = await tuf.submitMirrors(submitInput('mirrors-v2', mirrorsV2.text));
  assert.equal(mirrorsV2Accepted.created, true);
  assert.equal(mirrorsV2Accepted.details.version, 2);
  const snapshotV2Accepted = await tuf.submitSnapshot(submitInput('snapshot-v2', snapshotV2.text));
  assert.equal(snapshotV2Accepted.created, true);
  assert.equal(snapshotV2Accepted.details.version, 2);
  const timestampV2Accepted = await tuf.submitTimestamp(submitInput('timestamp-v2', timestampV2.text));
  assert.equal(timestampV2Accepted.created, true);
  assert.equal(timestampV2Accepted.details.version, 2);
  // Nested target paths use the real TUF hash-prefixed basename layout and
  // remain readable through the repository layout route.
  const nestedLayoutFilename = `nested/dir/${nestedTargetSha256}.skill-publication.json`;
  const nestedTargetRead = await tuf.getRepositoryTargetBytes({
    repository_id: repositoryId,
    filename: nestedLayoutFilename,
  });
  assert.equal(nestedTargetRead.filename, nestedLayoutFilename);
  assert.equal(nestedTargetRead.target_sha256, nestedTargetSha256);
  assert.deepEqual(Buffer.from(nestedTargetRead.text, 'utf8'), nestedTargetBytes);


  const statusV2 = await tuf.getStatus(repositoryId);
  assert.equal(statusV2.consistent_snapshot, true);
  assert.equal(statusV2.root_valid, true);
  assert.equal(statusV2.targets_valid, true);
  assert.equal(statusV2.snapshot_valid, true);
  assert.equal(statusV2.timestamp_valid, true);
  assert.equal(statusV2.mirrors_valid, true);
  assert.equal(statusV2.root?.version, 2);
  assert.equal(statusV2.root?.document_sha256, rootV2.document_sha256);
  assert.equal(statusV2.targets?.version, 2);
  assert.equal(statusV2.snapshot?.version, 2);
  assert.equal(statusV2.timestamp?.version, 2);
  assert.equal(statusV2.mirrors?.version, 2);

  const updatedClientState = {
    ...initialClientState,
    root_sha256: rootV2.document_sha256,
    root_version: 2,
    targets: {
      ...initialClientState.targets,
      version: 2,
      sha256: targetsV2.document_sha256,
      length: Buffer.byteLength(targetsV2.text, 'utf8'),
    },
    snapshot: {
      ...initialClientState.snapshot,
      version: 2,
      sha256: snapshotV2.document_sha256,
      length: Buffer.byteLength(snapshotV2.text, 'utf8'),
    },
    timestamp: {
      ...initialClientState.timestamp,
      version: 2,
      sha256: timestampV2.document_sha256,
      length: Buffer.byteLength(timestampV2.text, 'utf8'),
    },
  };
  const updatedClientStateSha = sha256Hex(
    Buffer.from(canonicalJsonString(updatedClientState), 'utf8'),
  );
  const updated = await clientState.put({
    repository_id: repositoryId,
    owner,
    state: updatedClientState,
    expected_revision: 1,
  });
  assert.equal(updated.created, false);
  assert.equal(updated.value.revision, 2);
  assert.equal(updated.value.state_sha256, updatedClientStateSha);

  const cleared = await clientState.clear({
    repository_id: repositoryId,
    owner,
    expected_revision: 2,
  });
  assert.equal(cleared.cleared, true);
  assert.equal(cleared.revision, 3);
  assert.equal(
    await clientState.get({ repository_id: repositoryId, owner }),
    null,
  );
  await assert.rejects(
    () =>
      clientState.put({
        repository_id: repositoryId,
        owner,
        state: updatedClientState,
        expected_revision: 2,
      }),
    (error: unknown) =>
      typeof error === 'object' &&
      error !== null &&
      'code' in error &&
      (error as { code?: unknown }).code === 'TUF_CLIENT_STATE_CONFLICT',
  );
  const recreated = await clientState.put({
    repository_id: repositoryId,
    owner,
    state: updatedClientState,
    expected_revision: 3,
  });
  assert.equal(recreated.created, true);
  assert.equal(recreated.value.revision, 4);
  assert.equal(recreated.value.state_sha256, updatedClientStateSha);

  const rootUrn = tufMetadataUrn(repositoryId, 'root', 2);
  const repositoryUrn = tufRepositoryUrn(repositoryId);
  const snapshots = [
    {
      role: 'targets' as const,
      version: 2,
      sha256: targetsV2.document_sha256,
    },
    {
      role: 'snapshot' as const,
      version: 2,
      sha256: snapshotV2.document_sha256,
    },
    {
      role: 'timestamp' as const,
      version: 2,
      sha256: timestampV2.document_sha256,
    },
    {
      role: 'mirrors' as const,
      version: 2,
      sha256: mirrorsV2.document_sha256,
    },
  ];

  if (options.reopen) {
    const reopenedGraph = await options.reopen();
    const reopenedTuf = buildTuf(reopenedGraph);
    renewalTuf = reopenedTuf;
    const reopenedClientState = buildClientState(reopenedGraph);

    const persistedStatus = await reopenedTuf.getStatus(repositoryId);
    assert.equal(persistedStatus.consistent_snapshot, true);
    assert.equal(persistedStatus.root_valid, true);
    assert.equal(persistedStatus.targets_valid, true);
    assert.equal(persistedStatus.snapshot_valid, true);
    assert.equal(persistedStatus.timestamp_valid, true);
    assert.equal(persistedStatus.mirrors_valid, true);
    assert.equal(persistedStatus.root?.version, 2);
    assert.equal(persistedStatus.targets?.version, 2);
    assert.equal(persistedStatus.snapshot?.version, 2);
    assert.equal(persistedStatus.timestamp?.version, 2);
    assert.equal(persistedStatus.mirrors?.version, 2);

    const reopenedNestedTarget = await reopenedTuf.getRepositoryTargetBytes({
      repository_id: repositoryId,
      filename: nestedLayoutFilename,
    });
    assert.equal(reopenedNestedTarget.filename, nestedLayoutFilename);
    assert.equal(reopenedNestedTarget.target_sha256, nestedTargetSha256);
    assert.deepEqual(Buffer.from(reopenedNestedTarget.text, 'utf8'), nestedTargetBytes);

    assert.equal(
      (await reopenedTuf.getMetadata({ repository_id: repositoryId, role: 'root' })).text,
      rootV2.text,
    );
    assert.equal(
      (await reopenedTuf.getMetadata({ repository_id: repositoryId, role: 'root', version: 1 })).text,
      rootV1.text,
    );
    assert.equal(
      (await reopenedTuf.getRepositoryMetadata({ repository_id: repositoryId, filename: '2.root.json' })).text,
      rootV2.text,
    );
    assert.equal(
      (await reopenedTuf.getRepositoryMetadata({ repository_id: repositoryId, filename: 'timestamp.json' })).text,
      timestampV2.text,
    );
    for (const entry of snapshots) {
      assert.equal(
        (await reopenedTuf.getMetadata({
          repository_id: repositoryId,
          role: entry.role,
        })).details.document_sha256,
        entry.sha256,
      );
    }

    const persistedClientState = await reopenedClientState.get({
      repository_id: repositoryId,
      owner,
    });
    assert.ok(persistedClientState);
    assert.equal(persistedClientState.revision, 4);
    assert.equal(persistedClientState.state_sha256, updatedClientStateSha);
    assert.deepEqual(persistedClientState.state, updatedClientState);
    const persistedStateBytes = await options.cas.getBySha256(updatedClientStateSha);
    assert.equal(persistedStateBytes?.digest_verified, true);
    assert.equal(
      Buffer.from(persistedStateBytes?.bytes ?? []).toString('utf8'),
      canonicalJsonString(updatedClientState),
    );
    await assert.rejects(
      () =>
        reopenedClientState.put({
          repository_id: repositoryId,
          owner,
          state: initialClientState,
          expected_revision: 1,
        }),
      (error: unknown) =>
        typeof error === 'object' &&
        error !== null &&
        'code' in error &&
        (error as { code?: unknown }).code === 'TUF_CLIENT_STATE_CONFLICT',
    );
  }

  const renewedTimestamp = await renewalTuf.renewTimestamp({
    repository_id: repositoryId,
    actor: 'pack-operator',
    request_id: `pack-${suffix}-timestamp-renew`,
  });
  assert.equal(renewedTimestamp.renewed, true);
  assert.equal(renewedTimestamp.previous_version, 2);
  assert.equal(renewedTimestamp.version, 3);
  assert.equal(renewedTimestamp.details.role, 'timestamp');
  assert.equal(renewedTimestamp.details.actor, 'pack-operator');
  assert.equal(renewedTimestamp.expires, TUF_TIMESTAMP_EXPIRES);
  const renewedStatus = await renewalTuf.getStatus(repositoryId);
  assert.equal(renewedStatus.timestamp_valid, true);
  assert.equal(renewedStatus.timestamp?.version, 3);
  assert.equal(renewedStatus.expiry_posture?.timestamp?.state, 'ok');
  assert.equal(
    (
      await renewalTuf.getRepositoryMetadata({
        repository_id: repositoryId,
        filename: 'timestamp.json',
      })
    ).text,
    (await renewalTuf.getMetadata({ repository_id: repositoryId, role: 'timestamp' })).text,
  );

  return {
    repository_id: repositoryId,
    repository_urn: repositoryUrn,
    root_urn: rootUrn,
    original_root_sha256: rootV1.document_sha256,
    rotated_root_sha256: rootV2.document_sha256,
    targets_sha256: targetsV2.document_sha256,
    snapshot_sha256: snapshotV2.document_sha256,
    timestamp_sha256: timestampV2.document_sha256,
    mirrors_sha256: mirrorsV2.document_sha256,
    client_state_sha256: updatedClientStateSha,
    client_state_revision: 4,
    nested_target_path: nestedTargetPath,
    nested_target_sha256: nestedTargetSha256,
  };
}
