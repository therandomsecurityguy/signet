import type { ArtifactStore } from '../../domain/signet/db/graph/freeform/registry/artifact-store.js';
import { sha256Hex } from '../../domain/signet/db/graph/freeform/registry/artifact-store.js';
import type { GraphNode, GraphStore } from '../../domain/signet/db/graph/freeform/registry/graph-store.js';
import {
  artifactUrn,
  tufMetadataUrn,
  tufRepositoryUrn,
} from '../../domain/signet/db/graph/freeform/registry/urn.js';
import { RegistryCoreError } from '../errors/registry-core-error.js';
import type { RegistryService } from '../ports/registry-service.js';
import {
  TUF_PROFILE,
  TUF_ROLES,
  type ParsedTufMetadata,
  type TufDelegatedTargetsStatus,
  type TufDelegationRole,
  type TufDelegations,
  type TufKey,
  type TufMetaFileEntry,
  type TufMetadataDetails,
  type TufRepositoryStatus,
  type TufRole,
  type TufSignetTarget,
  type TufTarget,
  type TufTargetsSigned,
  type TufTargetVerification,
  type TufThresholdVerdict,
} from '../ports/tuf-metadata.js';
import { canonicalJsonString } from './canonical-json.js';
import {
  TUF_METADATA_LIMITS,
  assertTufTargetPath,
  decodeTufMetadataBytes,
  isValidTufDelegatedRoleName,
  parseTufMetadataBytes,
  parseTufMetadataDocument,
  tufDelegationMatchesPath,
} from './tuf-metadata-format.js';
import { verifyTufThreshold } from './tuf-metadata-verifier.js';

const REPOSITORY_ID_PATTERN = /^[a-z][a-z0-9-]{2,62}$/;

export type TufMetadataServiceConfig = {
  enabled: boolean;
  bootstrap_root_sha256: Readonly<Record<string, string>>;
  /** Require every role threshold to be met by valid ML-DSA-65 signatures alone (default true). */
  require_pqc?: boolean;
  now?: () => Date;
};

export type TufSubmitInput = {
  repository_id: string;
  /** Exact request bytes, retained for bootstrap pinning and immutable CAS storage. */
  document: Uint8Array;
  actor: string;
  request_id: string;
  /** Set only for delegated targets submissions. */
  role_name?: string;
};

export type TufMetadataAccepted = {
  details: TufMetadataDetails;
  created: boolean;
  revoked_publications?: string[];
};

export type TufMetadataRead = {
  bytes: Uint8Array;
  text: string;
  details: TufMetadataDetails;
};

export type TufTargetBytes = {
  bytes: Uint8Array;
  text: string;
  target_sha256: string;
  length: number;
};

export type TufLayoutMetadataRead = TufMetadataRead & { filename: string };
export type TufLayoutTargetBytes = TufTargetBytes & { filename: string };

type LoadedRootMetadata = {
  parsed: Extract<ParsedTufMetadata, { role: 'root' }>;
  bytes: Uint8Array;
  text: string;
  details: TufMetadataDetails;
  verdict: TufThresholdVerdict;
};

type LoadedTargetsMetadata = {
  parsed: Extract<ParsedTufMetadata, { role: 'targets' }>;
  bytes: Uint8Array;
  text: string;
  details: TufMetadataDetails;
  verdict?: TufThresholdVerdict;
  root?: LoadedRootMetadata;
};

type LoadedMirrorsMetadata = {
  parsed: Extract<ParsedTufMetadata, { role: 'mirrors' }>;
  bytes: Uint8Array;
  text: string;
  details: TufMetadataDetails;
  verdict?: TufThresholdVerdict;
  root?: LoadedRootMetadata;
};

type VerifiedDelegatedRole = {
  role_name: string;
  delegation: TufDelegationRole;
  parent_role: string;
  loaded: LoadedTargetsMetadata;
  verdict: TufThresholdVerdict;
};

type ResolvedTufTarget = {
  record: TufTarget;
  targets_role: string;
  targets_version: number;
};

export class TufMetadataService {
  constructor(
    private readonly deps: {
      graph: GraphStore;
      cas: ArtifactStore;
      registry: RegistryService;
      config: TufMetadataServiceConfig;
    },
  ) {}

  async bootstrap(input: TufSubmitInput): Promise<TufMetadataAccepted> {
    this.assertEnabled();
    this.assertRepositoryId(input.repository_id);
    const expected = Object.prototype.hasOwnProperty.call(this.deps.config.bootstrap_root_sha256, input.repository_id)
      ? this.deps.config.bootstrap_root_sha256[input.repository_id]
      : undefined;
    if (!expected) {
      throw new RegistryCoreError('TUF_BOOTSTRAP_NOT_CONFIGURED', 'No out-of-band bootstrap root is configured for this repository.');
    }
    const bytes = this.documentBytes(input.document);
    const documentSha256 = sha256Hex(bytes);
    if (documentSha256 !== expected) {
      throw new RegistryCoreError('TUF_BOOTSTRAP_DIGEST_MISMATCH', 'Root document does not match the configured bootstrap digest.');
    }
    const parsed = parseTufMetadataBytes(bytes, input.repository_id, 'root');
    const verdict = this.verifyThreshold(parsed.envelope, parsed.signed, parsed.signed.roles.root, 'root');
    this.assertThreshold(verdict);
    this.assertFutureExpiry(parsed.signed.expires, 'TUF_METADATA_EXPIRED');

    const current = await this.currentClaim(input.repository_id, 'root');
    if (current) {
      if (this.claimSha(current) === documentSha256 && current.properties['version'] === parsed.signed.version) {
        const loaded = await this.loadClaimDocument(current);
        return { details: loaded.details, created: false };
      }
      // Bootstrap is an out-of-band trust-anchor installation seam, not a
      // second root-rotation path. Rotating through it would bypass the old
      // root's threshold and the monotonic-expiry checks enforced below.
      throw new RegistryCoreError(
        'TUF_REPOSITORY_ALREADY_BOOTSTRAPPED',
        'Repository already has a bootstrap root; use the dual-threshold root rotation endpoint.',
      );
    }
    return await this.accept(input, parsed, bytes, verdict);
  }

  async submitRoot(input: TufSubmitInput): Promise<TufMetadataAccepted> {
    this.assertEnabled();
    this.assertRepositoryId(input.repository_id);
    const bytes = this.documentBytes(input.document);
    const parsed = parseTufMetadataBytes(bytes, input.repository_id, 'root');
    const current = await this.currentClaim(input.repository_id, 'root');
    if (!current) {
      throw new RegistryCoreError('TUF_REPOSITORY_NOT_BOOTSTRAPPED', 'Repository has no accepted bootstrap root.');
    }
    const replay = this.replayIfIdentical(current, parsed.signed.version, sha256Hex(bytes));
    if (replay) {
      const loaded = await this.loadClaimDocument(current);
      return { details: loaded.details, created: false };
    }

    const newVerdict = this.verifyThreshold(parsed.envelope, parsed.signed, parsed.signed.roles.root, 'root');
    this.assertThreshold(newVerdict);
    if (parsed.signed.version !== this.claimVersion(current) + 1) {
      throw new RegistryCoreError('TUF_VERSION_ROLLBACK', 'Root versions must advance by exactly one.');
    }
    const now = this.nowMs();
    this.assertFutureExpiry(parsed.signed.expires, 'TUF_METADATA_EXPIRED', now);
    if (this.expiryMs(parsed.signed.expires) <= this.claimExpiry(current)) {
      throw new RegistryCoreError('TUF_ROOT_EXPIRY_REGRESSION', 'A new root must not shorten the root validity window.');
    }
    const oldRoot = await this.loadClaimDocument(current);
    const oldParsed = oldRoot.parsed.role === 'root' ? oldRoot.parsed : null;
    if (!oldParsed) throw new RegistryCoreError('TUF_STATE_INVALID', 'Current root claim has the wrong role.');
    if (oldParsed.signed.consistent_snapshot === true && parsed.signed.consistent_snapshot !== true) {
      throw new RegistryCoreError(
        'TUF_CONSISTENT_SNAPSHOT_DOWNGRADE',
        'A repository with consistent_snapshot enabled cannot rotate back to unversioned snapshots.',
      );
    }
    const oldVerdict = this.verifyThreshold(
      oldParsed.envelope,
      oldParsed.signed,
      oldParsed.signed.roles.root,
      'root',
    );
    this.assertThreshold(oldVerdict);
    // A rotation must be authorized by the trust anchor it replaces: verify
    // the new root bytes against the old root's keys and threshold as well as
    // the new root's own role definition.
    const oldThresholdVerdict = this.verifyThreshold(
      parsed.envelope,
      parsed.signed,
      oldParsed.signed.roles.root,
      'root',
      oldParsed.signed.keys,
    );
    this.assertThreshold(oldThresholdVerdict);
    return await this.accept(input, parsed, bytes, newVerdict);
  }

  async submitTargets(input: TufSubmitInput): Promise<TufMetadataAccepted> {
    this.assertEnabled();
    this.assertRepositoryId(input.repository_id);
    const bytes = this.documentBytes(input.document);
    const parsed = parseTufMetadataBytes(bytes, input.repository_id, 'targets');
    if (parsed.role !== 'targets') throw new RegistryCoreError('TUF_STATE_INVALID', 'Targets metadata has the wrong role.');
    this.assertTargetsRoleName(parsed, null);
    const rootClaim = await this.currentClaim(input.repository_id, 'root');
    if (!rootClaim) {
      throw new RegistryCoreError('TUF_REPOSITORY_NOT_BOOTSTRAPPED', 'Repository has no accepted bootstrap root.');
    }
    const root = await this.loadClaimDocument(rootClaim);
    if (root.parsed.role !== 'root') throw new RegistryCoreError('TUF_STATE_INVALID', 'Current root claim has the wrong role.');
    const rootVerdict = this.verifyThreshold(root.parsed.envelope, root.parsed.signed, root.parsed.signed.roles.root, 'root');
    this.assertThreshold(rootVerdict);
    if (this.expiryMs(root.parsed.signed.expires) <= this.nowMs()) {
      throw new RegistryCoreError('TUF_ROOT_EXPIRED', 'The current root metadata is expired.');
    }
    if (
      parsed.signed.signet.root_version !== root.parsed.signed.version ||
      parsed.signed.signet.root_sha256 !== root.details.document_sha256
    ) {
      throw new RegistryCoreError('TUF_TARGETS_ROOT_MISMATCH', 'Targets metadata is bound to a different root version or digest.');
    }
    const targetsVerdict = this.verifyThreshold(
      parsed.envelope,
      parsed.signed,
      root.parsed.signed.roles.targets,
      'targets',
      root.parsed.signed.keys,
    );
    this.assertThreshold(targetsVerdict);
    const now = this.nowMs();
    this.assertFutureExpiry(parsed.signed.expires, 'TUF_METADATA_EXPIRED', now);
    if (this.expiryMs(parsed.signed.expires) > this.expiryMs(root.parsed.signed.expires)) {
      throw new RegistryCoreError('TUF_TARGETS_EXPIRY_INVALID', 'Targets metadata cannot outlive its signing root.');
    }
    if (
      parsed.signed.delegations &&
      !(root.parsed.signed.roles.snapshot && root.parsed.signed.roles.timestamp)
    ) {
      throw new RegistryCoreError(
        'TUF_SNAPSHOT_ROLE_NOT_CONFIGURED',
        'Delegated targets require a root with paired snapshot and timestamp roles.',
      );
    }

    const current = await this.currentClaim(input.repository_id, 'targets');
    let previousTargets: TufTargetsSigned | null = null;
    if (current) {
      const replay = this.replayIfIdentical(current, parsed.signed.version, sha256Hex(bytes));
      if (replay) {
        const loaded = await this.loadClaimDocument(current);
        const previous = await this.previousClaim(
          input.repository_id,
          'targets',
          parsed.signed.version,
        );
        const revoked = await this.revokeRemovedTargetPublications(input, {
          beforeTopLevel: previous ? await this.loadTargetsSignedIfPresent(previous) : null,
          afterTopLevel: parsed.signed,
          acceptedVersion: parsed.signed.version,
        });
        return {
          details: loaded.details,
          created: false,
          ...(revoked.length > 0 ? { revoked_publications: revoked } : {}),
        };
      }
      if (parsed.signed.version !== this.claimVersion(current) + 1) {
        throw new RegistryCoreError('TUF_VERSION_ROLLBACK', 'Targets versions must advance by exactly one.');
      }
      previousTargets = await this.loadTargetsSignedIfPresent(current);
    }

    for (const targetPath of Object.keys(parsed.signed.targets)) {
      await this.assertPublicationBinding(input.repository_id, parsed.signed.targets[targetPath]!);
    }
    const accepted = await this.accept(input, parsed, bytes, targetsVerdict, {
      root_version: root.parsed.signed.version,
      root_sha256: root.details.document_sha256,
    });
    const revoked = await this.revokeRemovedTargetPublications(input, {
      beforeTopLevel: previousTargets,
      afterTopLevel: parsed.signed,
      acceptedVersion: parsed.signed.version,
    });
    return {
      ...accepted,
      ...(revoked.length > 0 ? { revoked_publications: revoked } : {}),
    };
  }

  async submitMirrors(input: TufSubmitInput): Promise<TufMetadataAccepted> {
    this.assertEnabled();
    this.assertRepositoryId(input.repository_id);
    const bytes = this.documentBytes(input.document);
    const parsed = parseTufMetadataBytes(bytes, input.repository_id, 'mirrors');
    if (parsed.role !== 'mirrors') throw new RegistryCoreError('TUF_STATE_INVALID', 'Mirrors metadata has the wrong role.');
    const root = await this.verifiedRoot(input.repository_id);
    if (root.parsed.role !== 'root') throw new RegistryCoreError('TUF_STATE_INVALID', 'Current root claim has the wrong role.');
    const mirrorsRole = root.parsed.signed.roles.mirrors;
    if (!mirrorsRole) {
      throw new RegistryCoreError(
        'TUF_MIRRORS_ROLE_NOT_CONFIGURED',
        'Current root does not configure a mirrors role.',
      );
    }
    if (
      parsed.signed.signet.root_version !== root.details.version ||
      parsed.signed.signet.root_sha256 !== root.details.document_sha256
    ) {
      throw new RegistryCoreError(
        'TUF_MIRRORS_ROOT_MISMATCH',
        'Mirrors metadata is bound to a different root version or digest.',
      );
    }
    const verdict = this.verifyThreshold(
      parsed.envelope,
      parsed.signed,
      mirrorsRole,
      'mirrors',
      root.parsed.signed.keys,
    );
    this.assertThreshold(verdict);
    const now = this.nowMs();
    this.assertFutureExpiry(parsed.signed.expires, 'TUF_METADATA_EXPIRED', now);
    if (this.expiryMs(parsed.signed.expires) > this.expiryMs(root.parsed.signed.expires)) {
      throw new RegistryCoreError(
        'TUF_MIRRORS_EXPIRY_INVALID',
        'Mirrors metadata cannot outlive its signing root.',
      );
    }
    const current = await this.currentClaim(input.repository_id, 'mirrors');
    if (current) {
      const replay = this.replayIfIdentical(current, parsed.signed.version, sha256Hex(bytes));
      if (replay) {
        const loaded = await this.loadClaimDocument(current);
        return { details: loaded.details, created: false };
      }
      if (parsed.signed.version !== this.claimVersion(current) + 1) {
        throw new RegistryCoreError('TUF_VERSION_ROLLBACK', 'Mirrors versions must advance by exactly one.');
      }
    }
    return await this.accept(input, parsed, bytes, verdict, {
      root_version: root.parsed.signed.version,
      root_sha256: root.details.document_sha256,
    });
  }

  async submitDelegatedTargets(
    input: TufSubmitInput & { role_name: string },
  ): Promise<TufMetadataAccepted> {
    this.assertEnabled();
    this.assertRepositoryId(input.repository_id);
    if (!isValidTufDelegatedRoleName(input.role_name)) {
      throw new RegistryCoreError(
        'TUF_DELEGATION_ROLE_INVALID',
        'Delegated targets role_name must be 1-64 lowercase letters, digits, underscores, or dashes and must not name a top-level role.',
      );
    }
    const bytes = this.documentBytes(input.document);
    const parsed = parseTufMetadataBytes(bytes, input.repository_id, 'targets');
    if (parsed.role !== 'targets') throw new RegistryCoreError('TUF_STATE_INVALID', 'Delegated targets metadata has the wrong role.');
    this.assertTargetsRoleName(parsed, input.role_name);
    const root = await this.verifiedRoot(input.repository_id);
    if (!(root.parsed.signed.roles.snapshot && root.parsed.signed.roles.timestamp)) {
      throw new RegistryCoreError(
        'TUF_SNAPSHOT_ROLE_NOT_CONFIGURED',
        'Delegated targets require a root with paired snapshot and timestamp roles.',
      );
    }
    if (
      parsed.signed.signet.root_version !== root.details.version ||
      parsed.signed.signet.root_sha256 !== root.details.document_sha256
    ) {
      throw new RegistryCoreError(
        'TUF_DELEGATED_ROOT_MISMATCH',
        'Delegated targets metadata is bound to a different root version or digest.',
      );
    }
    const targets = await this.loadVerifiedTargetsForRoot(root);
    const authorization = await this.findDelegationAuthorization(root, targets, input.role_name);
    if (!authorization) {
      throw new RegistryCoreError(
        'TUF_DELEGATED_ROLE_NOT_AUTHORIZED',
        `No active delegation authorizes targets role ${input.role_name}.`,
      );
    }
    const verdict = this.verifyThreshold(
      parsed.envelope,
      parsed.signed,
      authorization.role,
      'targets',
      authorization.keys,
    );
    this.assertThreshold(verdict);
    const now = this.nowMs();
    this.assertFutureExpiry(parsed.signed.expires, 'TUF_METADATA_EXPIRED', now);
    if (
      this.expiryMs(parsed.signed.expires) > this.expiryMs(root.parsed.signed.expires) ||
      this.expiryMs(parsed.signed.expires) > this.expiryMs(authorization.parentExpires)
    ) {
      throw new RegistryCoreError(
        'TUF_DELEGATED_EXPIRY_INVALID',
        'Delegated targets metadata cannot outlive its signing root or delegating targets metadata.',
      );
    }
    const current = await this.currentClaim(input.repository_id, 'targets', input.role_name);
    let previousDelegated: TufTargetsSigned | null = null;
    if (current) {
      const replay = this.replayIfIdentical(current, parsed.signed.version, sha256Hex(bytes));
      if (replay) {
        const loaded = await this.loadClaimDocument(current);
        const previous = await this.previousClaim(
          input.repository_id,
          'targets',
          parsed.signed.version,
          input.role_name,
        );
        const previousDelegatedSigned = previous
          ? await this.loadTargetsSignedIfPresent(previous)
          : null;
        const revoked = await this.revokeRemovedTargetPublications(input, {
          beforeTopLevel: targets.parsed.signed,
          afterTopLevel: targets.parsed.signed,
          ...(previousDelegatedSigned
            ? {
                beforeDelegatedRole: {
                  role_name: input.role_name,
                  signed: previousDelegatedSigned,
                },
              }
            : {}),
          afterDelegatedRole: { role_name: input.role_name, signed: parsed.signed },
          acceptedVersion: parsed.signed.version,
        });
        return {
          details: loaded.details,
          created: false,
          ...(revoked.length > 0 ? { revoked_publications: revoked } : {}),
        };
      }
      if (parsed.signed.version !== this.claimVersion(current) + 1) {
        throw new RegistryCoreError('TUF_VERSION_ROLLBACK', 'Delegated targets versions must advance by exactly one.');
      }
      previousDelegated = await this.loadTargetsSignedIfPresent(current);
    }
    for (const targetPath of Object.keys(parsed.signed.targets)) {
      await this.assertPublicationBinding(input.repository_id, parsed.signed.targets[targetPath]!);
    }
    const accepted = await this.accept(
      { ...input, role_name: input.role_name },
      parsed,
      bytes,
      verdict,
      {
        root_version: root.details.version,
        root_sha256: root.details.document_sha256,
      },
    );
    const revoked = await this.revokeRemovedTargetPublications(input, {
      beforeTopLevel: targets.parsed.signed,
      afterTopLevel: targets.parsed.signed,
      ...(previousDelegated
        ? {
            beforeDelegatedRole: {
              role_name: input.role_name,
              signed: previousDelegated,
            },
          }
        : {}),
      afterDelegatedRole: { role_name: input.role_name, signed: parsed.signed },
      acceptedVersion: parsed.signed.version,
    });
    return {
      ...accepted,
      ...(revoked.length > 0 ? { revoked_publications: revoked } : {}),
    };
  }

  async submitSnapshot(input: TufSubmitInput): Promise<TufMetadataAccepted> {
    this.assertEnabled();
    this.assertRepositoryId(input.repository_id);
    const bytes = this.documentBytes(input.document);
    const parsed = parseTufMetadataBytes(bytes, input.repository_id, 'snapshot');
    const root = await this.verifiedRoot(input.repository_id);
    if (root.parsed.role !== 'root') throw new RegistryCoreError('TUF_STATE_INVALID', 'Current root claim has the wrong role.');
    const snapshotRole = root.parsed.signed.roles.snapshot;
    if (!snapshotRole) {
      throw new RegistryCoreError('TUF_SNAPSHOT_ROLE_NOT_CONFIGURED', 'Current root does not configure a snapshot role.');
    }
    if (
      parsed.signed.signet.root_version !== root.details.version ||
      parsed.signed.signet.root_sha256 !== root.details.document_sha256
    ) {
      throw new RegistryCoreError('TUF_SNAPSHOT_ROOT_MISMATCH', 'Snapshot metadata is bound to a different root version or digest.');
    }
    const verdict = this.verifyThreshold(
      parsed.envelope,
      parsed.signed,
      snapshotRole,
      'snapshot',
      root.parsed.signed.keys,
    );
    this.assertThreshold(verdict);
    const now = this.nowMs();
    this.assertFutureExpiry(parsed.signed.expires, 'TUF_METADATA_EXPIRED', now);
    if (this.expiryMs(parsed.signed.expires) > this.expiryMs(root.parsed.signed.expires)) {
      throw new RegistryCoreError('TUF_SNAPSHOT_EXPIRY_INVALID', 'Snapshot metadata cannot outlive its signing root.');
    }
    const targets = await this.loadVerifiedTargetsForRoot(root);
    const delegatedGraph = await this.loadVerifiedDelegationGraph(root, targets);
    this.assertSnapshotBindsDelegationGraph(parsed.signed.meta, targets, delegatedGraph);

    const current = await this.currentClaim(input.repository_id, 'snapshot');
    if (current) {
      const replay = this.replayIfIdentical(current, parsed.signed.version, sha256Hex(bytes));
      if (replay) {
        const loaded = await this.loadClaimDocument(current);
        return { details: loaded.details, created: false };
      }
      if (parsed.signed.version !== this.claimVersion(current) + 1) {
        throw new RegistryCoreError('TUF_VERSION_ROLLBACK', 'Snapshot versions must advance by exactly one.');
      }
    }
    return await this.accept(input, parsed, bytes, verdict, {
      root_version: root.details.version,
      root_sha256: root.details.document_sha256,
    });
  }

  async submitTimestamp(input: TufSubmitInput): Promise<TufMetadataAccepted> {
    this.assertEnabled();
    this.assertRepositoryId(input.repository_id);
    const bytes = this.documentBytes(input.document);
    const parsed = parseTufMetadataBytes(bytes, input.repository_id, 'timestamp');
    const root = await this.verifiedRoot(input.repository_id);
    if (root.parsed.role !== 'root') throw new RegistryCoreError('TUF_STATE_INVALID', 'Current root claim has the wrong role.');
    const timestampRole = root.parsed.signed.roles.timestamp;
    if (!timestampRole) {
      throw new RegistryCoreError('TUF_TIMESTAMP_ROLE_NOT_CONFIGURED', 'Current root does not configure a timestamp role.');
    }
    if (
      parsed.signed.signet.root_version !== root.details.version ||
      parsed.signed.signet.root_sha256 !== root.details.document_sha256
    ) {
      throw new RegistryCoreError('TUF_TIMESTAMP_ROOT_MISMATCH', 'Timestamp metadata is bound to a different root version or digest.');
    }
    const verdict = this.verifyThreshold(
      parsed.envelope,
      parsed.signed,
      timestampRole,
      'timestamp',
      root.parsed.signed.keys,
    );
    this.assertThreshold(verdict);
    const now = this.nowMs();
    this.assertFutureExpiry(parsed.signed.expires, 'TUF_METADATA_EXPIRED', now);
    if (this.expiryMs(parsed.signed.expires) > this.expiryMs(root.parsed.signed.expires)) {
      throw new RegistryCoreError('TUF_TIMESTAMP_EXPIRY_INVALID', 'Timestamp metadata cannot outlive its signing root.');
    }
    const snapshot = await this.loadVerifiedSnapshotForRoot(root);
    if (this.expiryMs(parsed.signed.expires) > this.expiryMs(snapshot.parsed.signed.expires)) {
      throw new RegistryCoreError('TUF_TIMESTAMP_EXPIRY_INVALID', 'Timestamp metadata cannot outlive its bound snapshot.');
    }
    const meta = parsed.signed.meta['snapshot.json'];
    if (
      meta.version !== snapshot.details.version ||
      meta.length !== snapshot.details.length ||
      meta.hashes.sha256 !== snapshot.details.document_sha256
    ) {
      throw new RegistryCoreError('TUF_TIMESTAMP_SNAPSHOT_MISMATCH', 'Timestamp metadata must bind the current snapshot version, length, and digest.');
    }

    const current = await this.currentClaim(input.repository_id, 'timestamp');
    if (current) {
      const replay = this.replayIfIdentical(current, parsed.signed.version, sha256Hex(bytes));
      if (replay) {
        const loaded = await this.loadClaimDocument(current);
        return { details: loaded.details, created: false };
      }
      if (parsed.signed.version !== this.claimVersion(current) + 1) {
        throw new RegistryCoreError('TUF_VERSION_ROLLBACK', 'Timestamp versions must advance by exactly one.');
      }
    }
    return await this.accept(input, parsed, bytes, verdict, {
      root_version: root.details.version,
      root_sha256: root.details.document_sha256,
    });
  }

  async getStatus(repositoryId: string): Promise<TufRepositoryStatus> {
    this.assertEnabled();
    this.assertRepositoryId(repositoryId);
    const rootClaim = await this.currentClaim(repositoryId, 'root');
    const targetsClaim = await this.currentClaim(repositoryId, 'targets');
    const snapshotClaim = await this.currentClaim(repositoryId, 'snapshot');
    const timestampClaim = await this.currentClaim(repositoryId, 'timestamp');
    const mirrorsClaim = await this.currentClaim(repositoryId, 'mirrors');
    const delegatedClaims = await this.currentDelegatedClaims(repositoryId);
    let rootValid = false;
    let targetsValid = false;
    let snapshotValid = false;
    let timestampValid = false;
    let mirrorsValid = false;
    let consistentSnapshot = false;
    const validDelegated = new Set<string>();
    if (rootClaim) {
      const rootDetails = this.claimDetails(rootClaim);
      try {
        const parsedRoot = await this.loadClaimDocument(rootClaim);
        if (parsedRoot.parsed.role === 'root') {
          consistentSnapshot = parsedRoot.parsed.signed.consistent_snapshot === true;
        }
      } catch {
        // Leave consistent_snapshot false if the current root bytes are unreadable.
      }
      const delegatedStatus = (): TufDelegatedTargetsStatus[] =>
        [...delegatedClaims]
          .sort((left, right) => {
            const leftValid = validDelegated.has(left.role_name) ? 0 : 1;
            const rightValid = validDelegated.has(right.role_name) ? 0 : 1;
            if (leftValid !== rightValid) return leftValid - rightValid;
            return left.role_name.localeCompare(right.role_name);
          })
          .slice(0, TUF_METADATA_LIMITS.max_delegated_roles)
          .map(({ role_name, claim }) => ({
            role_name,
            valid: validDelegated.has(role_name),
            details: this.claimDetails(claim),
          }));
      try {
        const root = await this.verifiedRoot(repositoryId);
        rootValid = true;
        rootDetails.expires = root.details.expires;
        const hasSnapshotRoles = Boolean(
          root.parsed.role === 'root' &&
          root.parsed.signed.roles.snapshot &&
          root.parsed.signed.roles.timestamp,
        );
        let targets: Awaited<ReturnType<TufMetadataService['loadVerifiedTargetsForRoot']>> | null = null;
        if (targetsClaim) {
          try {
            targets = await this.loadVerifiedTargetsForRoot(root);
            targetsValid = true;
          } catch {
            targetsValid = false;
          }
        }
        let delegatedGraph: Map<string, VerifiedDelegatedRole> | null = null;
        if (targets) {
          if (targets.parsed.signed.delegations && !hasSnapshotRoles) {
            targetsValid = false;
          } else {
            try {
              delegatedGraph = await this.loadVerifiedDelegationGraph(root, targets);
              for (const roleName of delegatedGraph.keys()) validDelegated.add(roleName);
            } catch {
              targetsValid = false;
              delegatedGraph = null;
            }
          }
        }
        if (mirrorsClaim && root.parsed.role === 'root' && root.parsed.signed.roles.mirrors) {
          try {
            await this.loadVerifiedMirrorsForRoot(root);
            mirrorsValid = true;
          } catch {
            mirrorsValid = false;
          }
        }
        if (hasSnapshotRoles && targets && delegatedGraph && snapshotClaim) {
          try {
            const snapshot = await this.loadVerifiedSnapshotForRoot(root, targets);
            snapshotValid = true;
            if (timestampClaim) {
              try {
                await this.loadVerifiedTimestampForRoot(root, snapshot);
                timestampValid = true;
              } catch {
                timestampValid = false;
              }
            }
          } catch {
            snapshotValid = false;
          }
        }
      } catch {
        // Status is a read-only posture report: invalid/expired metadata is
        // represented as false, while raw history remains available.
      }
      return {
        repository_id: repositoryId,
        profile: TUF_PROFILE,
        consistent_snapshot: consistentSnapshot,
        root: rootDetails,
        ...(targetsClaim ? { targets: this.claimDetails(targetsClaim) } : {}),
        ...(snapshotClaim ? { snapshot: this.claimDetails(snapshotClaim) } : {}),
        ...(timestampClaim ? { timestamp: this.claimDetails(timestampClaim) } : {}),
        ...(mirrorsClaim ? { mirrors: this.claimDetails(mirrorsClaim) } : {}),
        ...(delegatedClaims.length > 0 ? { delegated_targets: delegatedStatus() } : {}),
        root_valid: rootValid,
        targets_valid: targetsValid,
        snapshot_valid: snapshotValid,
        timestamp_valid: timestampValid,
        mirrors_valid: mirrorsValid,
      };
    }
    return {
      repository_id: repositoryId,
      profile: TUF_PROFILE,
      consistent_snapshot: false,
      ...(targetsClaim ? { targets: this.claimDetails(targetsClaim) } : {}),
      ...(snapshotClaim ? { snapshot: this.claimDetails(snapshotClaim) } : {}),
      ...(timestampClaim ? { timestamp: this.claimDetails(timestampClaim) } : {}),
      ...(mirrorsClaim ? { mirrors: this.claimDetails(mirrorsClaim) } : {}),
      ...(delegatedClaims.length > 0
        ? {
            delegated_targets: [...delegatedClaims]
              .sort((left, right) => left.role_name.localeCompare(right.role_name))
              .slice(0, TUF_METADATA_LIMITS.max_delegated_roles)
              .map(({ role_name, claim }) => ({
                role_name,
                valid: false,
                details: this.claimDetails(claim),
              })),
          }
        : {}),
      root_valid: false,
      targets_valid: false,
      snapshot_valid: false,
      timestamp_valid: false,
      mirrors_valid: false,
    };
  }

  async getMetadata(input: {
    repository_id: string;
    role: TufRole;
    version?: number;
    role_name?: string;
  }): Promise<TufMetadataRead> {
    this.assertEnabled();
    this.assertRepositoryId(input.repository_id);
    if (input.role_name !== undefined) {
      if (input.role !== 'targets') {
        throw new RegistryCoreError('TUF_ROLE_INVALID', 'Delegated metadata role_name requires role targets.');
      }
      if (!isValidTufDelegatedRoleName(input.role_name)) {
        throw new RegistryCoreError('TUF_DELEGATION_ROLE_INVALID', 'Invalid delegated targets role_name.');
      }
    }
    const claim = input.version === undefined
      ? await this.currentClaim(input.repository_id, input.role, input.role_name)
      : await this.deps.graph.getNode(
          tufMetadataUrn(input.repository_id, input.role, input.version, input.role_name),
        );
    if (!claim || claim.entity_type !== 'TUF_METADATA') {
      throw new RegistryCoreError('TUF_METADATA_NOT_FOUND', 'TUF metadata version was not found.');
    }
    const loaded = await this.loadClaimDocument(claim);
    return { bytes: loaded.bytes, text: loaded.text, details: loaded.details };
  }

  async getRepositoryMetadata(input: {
    repository_id: string;
    filename: string;
  }): Promise<TufLayoutMetadataRead> {
    this.assertEnabled();
    this.assertRepositoryId(input.repository_id);
    const filename = input.filename;
    assertSafeLayoutSegment(filename);
    const consistent = await this.repositoryConsistentSnapshot(input.repository_id);
    if (filename === 'timestamp.json') {
      const read = await this.getMetadata({ repository_id: input.repository_id, role: 'timestamp' });
      return { ...read, filename };
    }
    const match = /^(?:(\d{1,10})\.)?([a-z][a-z0-9_-]{0,63})\.json$/.exec(filename);
    if (!match) throw invalidLayoutPath();
    const versionText = match[1];
    const base = match[2]!;
    const topLevel =
      base === 'root' || base === 'targets' || base === 'snapshot' || base === 'timestamp' || base === 'mirrors';
    if (!topLevel && !isValidTufDelegatedRoleName(base)) throw invalidLayoutPath();
    if (consistent) {
      if (versionText === undefined) {
        throw new RegistryCoreError(
          'TUF_LAYOUT_PATH_INVALID',
          'Consistent snapshot metadata filenames require a version prefix (for example 2.targets.json).',
        );
      }
      const version = parseLayoutVersion(versionText);
      const read = await this.getMetadata({
        repository_id: input.repository_id,
        role: topLevel ? (base as TufRole) : 'targets',
        version,
        ...(topLevel ? {} : { role_name: base }),
      });
      return { ...read, filename };
    }
    if (versionText !== undefined) {
      throw new RegistryCoreError(
        'TUF_LAYOUT_PATH_INVALID',
        'Version-prefixed metadata filenames require consistent_snapshot to be enabled.',
      );
    }
    const read = await this.getMetadata({
      repository_id: input.repository_id,
      role: topLevel ? (base as TufRole) : 'targets',
      ...(topLevel ? {} : { role_name: base }),
    });
    return { ...read, filename };
  }

  async getRepositoryTargetBytes(input: {
    repository_id: string;
    filename: string;
  }): Promise<TufLayoutTargetBytes> {
    this.assertEnabled();
    this.assertRepositoryId(input.repository_id);
    const filename = input.filename;
    assertSafeLayoutSegment(filename);
    const consistent = await this.repositoryConsistentSnapshot(input.repository_id);
    if (consistent) {
      const match = /^([0-9a-f]{64})\.(.+)$/.exec(filename);
      if (!match) {
        throw new RegistryCoreError(
          'TUF_LAYOUT_PATH_INVALID',
          'Consistent snapshot target filenames must be <sha256>.<targetPath>.',
        );
      }
      const expectedSha256 = match[1]!;
      const targetPath = match[2]!;
      assertTufTargetPath(targetPath);
      const target = await this.getTargetBytes({ repository_id: input.repository_id, target_path: targetPath });
      if (target.target_sha256 !== expectedSha256) {
        throw new RegistryCoreError(
          'TUF_TARGET_DIGEST_MISMATCH',
          'Consistent snapshot target filename digest does not match signed targets metadata.',
        );
      }
      return { ...target, filename };
    }
    assertTufTargetPath(filename);
    const target = await this.getTargetBytes({ repository_id: input.repository_id, target_path: filename });
    return { ...target, filename };
  }

  async getTargetBytes(input: { repository_id: string; target_path: string }): Promise<TufTargetBytes> {
    this.assertEnabled();
    this.assertRepositoryId(input.repository_id);
    const targets = await this.verifiedTargets(input.repository_id);
    if (targets.parsed.role !== 'targets') throw new RegistryCoreError('TUF_STATE_INVALID', 'Current targets claim has the wrong role.');
    const resolved = this.resolveTargetRecord(targets, input.target_path);
    return await this.loadTargetBytes(resolved.record);
  }

  async verifyTarget(input: { repository_id: string; target_path: string }): Promise<TufTargetVerification> {
    this.assertEnabled();
    this.assertRepositoryId(input.repository_id);
    let targets: Awaited<ReturnType<TufMetadataService['verifiedTargets']>>;
    try {
      targets = await this.verifiedTargets(input.repository_id);
    } catch (err) {
      return { repository_id: input.repository_id, target_path: input.target_path, valid: false, reason: errorCode(err) };
    }
    if (targets.parsed.role !== 'targets') {
      return { repository_id: input.repository_id, target_path: input.target_path, valid: false, reason: 'TUF_STATE_INVALID' };
    }
    const root = targets.root;
    if (!root) {
      return { repository_id: input.repository_id, target_path: input.target_path, valid: false, reason: 'TUF_STATE_INVALID' };
    }
    const resolved = this.resolveTargetRecord(targets, input.target_path);
    const record = resolved.record;
    const custom = record.custom.signet;
    let bytes: Uint8Array;
    try {
      await this.assertPublicationBinding(input.repository_id, record);
      bytes = (await this.loadTargetBytes(record)).bytes;
    } catch (err) {
      return { repository_id: input.repository_id, target_path: input.target_path, valid: false, reason: errorCode(err) };
    }

    let envelope: { publication_urn?: unknown; publication_envelope_sha256?: unknown; artifacts?: unknown; revocation_refs?: unknown };
    try {
      const envelopeJson = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
      envelope = JSON.parse(envelopeJson) as typeof envelope;
    } catch {
      return { repository_id: input.repository_id, target_path: input.target_path, valid: false, reason: 'TUF_TARGET_DIGEST_MISMATCH' };
    }
    if (envelope.publication_urn !== custom.publication_urn) {
      return { repository_id: input.repository_id, target_path: input.target_path, valid: false, reason: 'TUF_PUBLICATION_BINDING_INVALID', publication_urn: custom.publication_urn };
    }
    const verification = await this.deps.registry.getPublicationVerification({ publication_urn: custom.publication_urn });
    if (!verification) {
      return { repository_id: input.repository_id, target_path: input.target_path, valid: false, reason: 'TUF_PUBLICATION_NOT_FOUND', publication_urn: custom.publication_urn };
    }
    const revoked = Boolean(verification.envelope.revocation_refs?.revoked_at);
    if (revoked) {
      return { repository_id: input.repository_id, target_path: input.target_path, valid: false, reason: 'TUF_PUBLICATION_REVOKED', publication_urn: custom.publication_urn, publication_verification_status: verification.verification_status };
    }
    // Do not inherit the legacy empty-signature `every()` convenience: a TUF
    // target allowlist still requires a real verified Signet publication
    // signature (trusted-key or verified keyless), not a zero-check pass.
    if (
      verification.verification_status !== 'verified' ||
      verification.signature_checks.length === 0 ||
      !verification.all_detached_signatures_verified
    ) {
      return { repository_id: input.repository_id, target_path: input.target_path, valid: false, reason: 'TUF_PUBLICATION_NOT_VERIFIED', publication_urn: custom.publication_urn, publication_verification_status: verification.verification_status };
    }

    const artifactChecks: Array<{ sha256: string; valid: boolean }> = [];
    for (const digest of custom.artifact_sha256) {
      let valid = false;
      try {
        const artifact = await this.deps.registry.getArtifactBytes({ sha256: digest });
        valid = Boolean(artifact?.digest_verified && sha256Hex(artifact.bytes) === digest);
      } catch {
        valid = false;
      }
      artifactChecks.push({ sha256: digest, valid });
    }
    const valid = artifactChecks.every((check) => check.valid);
    return {
      repository_id: input.repository_id,
      target_path: input.target_path,
      valid,
      reason: valid ? 'verified' : 'TUF_ARTIFACT_DIGEST_MISMATCH',
      root_version: root.details.version,
      targets_role: resolved.targets_role,
      targets_version: resolved.targets_version,
      target_sha256: record.hashes.sha256,
      publication_urn: custom.publication_urn,
      publication_verification_status: verification.verification_status,
      artifact_digest_checks: artifactChecks,
    };
  }

  private async accept(
    input: TufSubmitInput,
    parsed: ParsedTufMetadata,
    bytes: Uint8Array,
    verdict: TufThresholdVerdict,
    rootBinding?: { root_version: number; root_sha256: string },
  ): Promise<TufMetadataAccepted> {
    const documentSha256 = sha256Hex(bytes);
    const signedSha256 = sha256Hex(Buffer.from(canonicalJsonString(parsed.signed), 'utf8'));
    const delegatedRoleName = parsed.role === 'targets' ? input.role_name : undefined;
    const artifact = await this.deps.cas.put({
      bytes,
      media_type: 'application/json',
      original_path: `tuf/${input.repository_id}/${parsed.role}${delegatedRoleName ? `-${delegatedRoleName}` : ''}-v${parsed.signed.version}.json`,
    });
    if (artifact.sha256 !== documentSha256) {
      throw new RegistryCoreError('TUF_ARTIFACT_DIGEST_MISMATCH', 'Stored TUF metadata digest did not match its content.');
    }
    await this.deps.graph.upsertNode({
      urn: artifactUrn(documentSha256),
      entity_type: 'ARTIFACT',
      properties: {
        sha256: documentSha256,
        size_bytes: artifact.size_bytes,
        media_type: 'application/json',
        original_path: artifact.original_path,
        governance_role: 'tuf_metadata',
        repository_id: input.repository_id,
        role: parsed.role,
        version: parsed.signed.version,
        ...(delegatedRoleName ? { role_name: delegatedRoleName } : {}),
      },
    });
    const repository = await this.ensureRepository(input.repository_id, input);
    if (!repository) throw new RegistryCoreError('TUF_STATE_INVALID', 'Failed to create TUF repository.');
    const claim: GraphNode = {
      urn: tufMetadataUrn(input.repository_id, parsed.role, parsed.signed.version, delegatedRoleName),
      entity_type: 'TUF_METADATA',
      properties: {
        repository_id: input.repository_id,
        role: parsed.role,
        version: parsed.signed.version,
        ...(delegatedRoleName ? { role_name: delegatedRoleName } : {}),
        document_sha256: documentSha256,
        signed_sha256: signedSha256,
        length: bytes.byteLength,
        expires: parsed.signed.expires,
        accepted_at: this.nowIso(),
        actor: input.actor,
        request_id: input.request_id,
        valid_signature_count: verdict.valid_key_ids.length,
        threshold: verdict.threshold,
        ...(rootBinding ? { root_version: rootBinding.root_version, root_sha256: rootBinding.root_sha256 } : {}),
      },
    };
    const allocation = await this.deps.graph.insertNodeIfAbsent(claim);
    if (!allocation.created) {
      const existing = allocation.node;
      if (existing.entity_type === 'TUF_METADATA' && existing.properties['document_sha256'] === documentSha256) {
        return { details: this.claimDetails(existing), created: false };
      }
      throw new RegistryCoreError('TUF_VERSION_CONFLICT', 'A different TUF metadata document already owns this version.');
    }
    await this.deps.graph.upsertEdge({
      from_urn: claim.urn,
      to_urn: artifactUrn(documentSha256),
      predicate: 'sg:definedBy',
      properties: {},
    });
    return { details: this.claimDetails(claim), created: true };
  }

  private async ensureRepository(repositoryId: string, input: TufSubmitInput): Promise<GraphNode | null> {
    await this.deps.graph.insertNodeIfAbsent({
      urn: tufRepositoryUrn(repositoryId),
      entity_type: 'TUF_REPOSITORY',
      properties: {
        repository_id: repositoryId,
        profile: TUF_PROFILE,
        created_at: this.nowIso(),
        created_by: input.actor,
        created_request_id: input.request_id,
      },
    });
    return await this.deps.graph.getNode(tufRepositoryUrn(repositoryId));
  }

  private async verifiedRoot(repositoryId: string): Promise<LoadedRootMetadata> {
    const claim = await this.currentClaim(repositoryId, 'root');
    if (!claim) throw new RegistryCoreError('TUF_REPOSITORY_NOT_BOOTSTRAPPED', 'Repository has no accepted bootstrap root.');
    const loaded = await this.loadClaimDocument(claim);
    const parsed = loaded.parsed;
    if (parsed.role !== 'root') throw new RegistryCoreError('TUF_STATE_INVALID', 'Current root claim has the wrong role.');
    const verdict = this.verifyThreshold(parsed.envelope, parsed.signed, parsed.signed.roles.root, 'root');
    this.assertThreshold(verdict);
    if (this.expiryMs(parsed.signed.expires) <= this.nowMs()) {
      throw new RegistryCoreError('TUF_ROOT_EXPIRED', 'The current root metadata is expired.');
    }
    return { ...loaded, parsed, verdict };
  }

  private async verifiedTargets(repositoryId: string) {
    const root = await this.verifiedRoot(repositoryId);
    const targets = await this.loadVerifiedTargetsForRoot(root);
    const hasSnapshotRoles = Boolean(
      root.parsed.role === 'root' &&
      root.parsed.signed.roles.snapshot &&
      root.parsed.signed.roles.timestamp,
    );
    if (!hasSnapshotRoles) {
      if (targets.parsed.signed.delegations) {
        throw new RegistryCoreError(
          'TUF_SNAPSHOT_ROLE_NOT_CONFIGURED',
          'Delegated targets require a root with paired snapshot and timestamp roles.',
        );
      }
      return targets;
    }
    const snapshot = await this.loadVerifiedSnapshotForRoot(root, targets);
    const timestamp = await this.loadVerifiedTimestampForRoot(root, snapshot);
    return { ...targets, root, snapshot, timestamp, delegated: snapshot.delegated };
  }

  private async loadVerifiedTargetsForRoot(root: LoadedRootMetadata): Promise<LoadedTargetsMetadata> {
    if (root.parsed.role !== 'root') throw new RegistryCoreError('TUF_STATE_INVALID', 'Current root claim has the wrong role.');
    const claim = await this.currentClaim(root.details.repository_id, 'targets');
    if (!claim) throw new RegistryCoreError('TUF_METADATA_NOT_FOUND', 'Targets metadata was not found.');
    const loaded = await this.loadClaimDocument(claim);
    const parsed = loaded.parsed;
    if (parsed.role !== 'targets') throw new RegistryCoreError('TUF_STATE_INVALID', 'Current targets claim has the wrong role.');
    this.assertTargetsRoleName(parsed, null);
    if (
      parsed.signed.signet.root_version !== root.details.version ||
      parsed.signed.signet.root_sha256 !== root.details.document_sha256
    ) {
      throw new RegistryCoreError('TUF_TARGETS_ROOT_MISMATCH', 'Current targets metadata is not bound to the current root.');
    }
    const verdict = this.verifyThreshold(
      parsed.envelope,
      parsed.signed,
      root.parsed.signed.roles.targets,
      'targets',
      root.parsed.signed.keys,
    );
    this.assertThreshold(verdict);
    if (this.expiryMs(parsed.signed.expires) <= this.nowMs()) {
      throw new RegistryCoreError('TUF_METADATA_EXPIRED', 'The current targets metadata is expired.');
    }
    return { ...loaded, parsed, verdict, root };
  }

  private async loadVerifiedMirrorsForRoot(root: LoadedRootMetadata): Promise<LoadedMirrorsMetadata> {
    if (root.parsed.role !== 'root') {
      throw new RegistryCoreError('TUF_STATE_INVALID', 'Current root claim has the wrong role.');
    }
    const mirrorsRole = root.parsed.signed.roles.mirrors;
    if (!mirrorsRole) {
      throw new RegistryCoreError(
        'TUF_MIRRORS_ROLE_NOT_CONFIGURED',
        'Current root does not configure a mirrors role.',
      );
    }
    const claim = await this.currentClaim(root.details.repository_id, 'mirrors');
    if (!claim) throw new RegistryCoreError('TUF_METADATA_NOT_FOUND', 'Mirrors metadata was not found.');
    const loaded = await this.loadClaimDocument(claim);
    const parsed = loaded.parsed;
    if (parsed.role !== 'mirrors') {
      throw new RegistryCoreError('TUF_STATE_INVALID', 'Current mirrors claim has the wrong role.');
    }
    if (
      parsed.signed.signet.root_version !== root.details.version ||
      parsed.signed.signet.root_sha256 !== root.details.document_sha256
    ) {
      throw new RegistryCoreError(
        'TUF_MIRRORS_ROOT_MISMATCH',
        'Current mirrors metadata is not bound to the current root.',
      );
    }
    const verdict = this.verifyThreshold(
      parsed.envelope,
      parsed.signed,
      mirrorsRole,
      'mirrors',
      root.parsed.signed.keys,
    );
    this.assertThreshold(verdict);
    if (this.expiryMs(parsed.signed.expires) <= this.nowMs()) {
      throw new RegistryCoreError('TUF_METADATA_EXPIRED', 'The current mirrors metadata is expired.');
    }
    if (this.expiryMs(parsed.signed.expires) > this.expiryMs(root.parsed.signed.expires)) {
      throw new RegistryCoreError(
        'TUF_MIRRORS_EXPIRY_INVALID',
        'Mirrors metadata cannot outlive its signing root.',
      );
    }
    return { ...loaded, parsed, verdict, root };
  }

  private async loadVerifiedSnapshotForRoot(
    root: LoadedRootMetadata,
    verifiedTargets?: LoadedTargetsMetadata,
  ) {
    if (root.parsed.role !== 'root') throw new RegistryCoreError('TUF_STATE_INVALID', 'Current root claim has the wrong role.');
    const snapshotRole = root.parsed.signed.roles.snapshot;
    if (!snapshotRole || !root.parsed.signed.roles.timestamp) {
      throw new RegistryCoreError('TUF_SNAPSHOT_ROLE_NOT_CONFIGURED', 'Current root does not configure snapshot and timestamp roles.');
    }
    const targets = verifiedTargets ?? await this.loadVerifiedTargetsForRoot(root);
    const delegated = await this.loadVerifiedDelegationGraph(root, targets);
    const claim = await this.currentClaim(root.details.repository_id, 'snapshot');
    if (!claim) throw new RegistryCoreError('TUF_SNAPSHOT_METADATA_NOT_FOUND', 'Snapshot metadata was not found.');
    const loaded = await this.loadClaimDocument(claim);
    if (loaded.parsed.role !== 'snapshot') throw new RegistryCoreError('TUF_STATE_INVALID', 'Current snapshot claim has the wrong role.');
    if (
      loaded.parsed.signed.signet.root_version !== root.details.version ||
      loaded.parsed.signed.signet.root_sha256 !== root.details.document_sha256
    ) {
      throw new RegistryCoreError('TUF_SNAPSHOT_ROOT_MISMATCH', 'Current snapshot metadata is not bound to the current root.');
    }
    const verdict = this.verifyThreshold(
      loaded.parsed.envelope,
      loaded.parsed.signed,
      snapshotRole,
      'snapshot',
      root.parsed.signed.keys,
    );
    this.assertThreshold(verdict);
    const now = this.nowMs();
    if (this.expiryMs(loaded.parsed.signed.expires) <= now) {
      throw new RegistryCoreError('TUF_METADATA_EXPIRED', 'The current snapshot metadata is expired.');
    }
    if (this.expiryMs(loaded.parsed.signed.expires) > this.expiryMs(root.parsed.signed.expires)) {
      throw new RegistryCoreError('TUF_SNAPSHOT_EXPIRY_INVALID', 'Snapshot metadata cannot outlive its signing root.');
    }
    this.assertSnapshotBindsDelegationGraph(loaded.parsed.signed.meta, targets, delegated);
    return { ...loaded, verdict, root, targets, delegated };
  }

  private async loadVerifiedTimestampForRoot(
    root: LoadedRootMetadata,
    snapshot: Awaited<ReturnType<TufMetadataService['loadVerifiedSnapshotForRoot']>>,
  ) {
    if (root.parsed.role !== 'root') throw new RegistryCoreError('TUF_STATE_INVALID', 'Current root claim has the wrong role.');
    const timestampRole = root.parsed.signed.roles.timestamp;
    if (!timestampRole) {
      throw new RegistryCoreError('TUF_TIMESTAMP_ROLE_NOT_CONFIGURED', 'Current root does not configure a timestamp role.');
    }
    const claim = await this.currentClaim(root.details.repository_id, 'timestamp');
    if (!claim) throw new RegistryCoreError('TUF_TIMESTAMP_METADATA_NOT_FOUND', 'Timestamp metadata was not found.');
    const loaded = await this.loadClaimDocument(claim);
    if (loaded.parsed.role !== 'timestamp') throw new RegistryCoreError('TUF_STATE_INVALID', 'Current timestamp claim has the wrong role.');
    if (
      loaded.parsed.signed.signet.root_version !== root.details.version ||
      loaded.parsed.signed.signet.root_sha256 !== root.details.document_sha256
    ) {
      throw new RegistryCoreError('TUF_TIMESTAMP_ROOT_MISMATCH', 'Current timestamp metadata is not bound to the current root.');
    }
    const verdict = this.verifyThreshold(
      loaded.parsed.envelope,
      loaded.parsed.signed,
      timestampRole,
      'timestamp',
      root.parsed.signed.keys,
    );
    this.assertThreshold(verdict);
    const now = this.nowMs();
    if (this.expiryMs(loaded.parsed.signed.expires) <= now) {
      throw new RegistryCoreError('TUF_METADATA_EXPIRED', 'The current timestamp metadata is expired.');
    }
    if (this.expiryMs(loaded.parsed.signed.expires) > this.expiryMs(root.parsed.signed.expires)) {
      throw new RegistryCoreError('TUF_TIMESTAMP_EXPIRY_INVALID', 'Timestamp metadata cannot outlive its signing root.');
    }
    if (this.expiryMs(loaded.parsed.signed.expires) > this.expiryMs(snapshot.parsed.signed.expires)) {
      throw new RegistryCoreError('TUF_TIMESTAMP_EXPIRY_INVALID', 'Timestamp metadata cannot outlive its bound snapshot.');
    }
    const meta = loaded.parsed.signed.meta['snapshot.json'];
    if (
      meta.version !== snapshot.details.version ||
      meta.length !== snapshot.details.length ||
      meta.hashes.sha256 !== snapshot.details.document_sha256
    ) {
      throw new RegistryCoreError('TUF_TIMESTAMP_SNAPSHOT_MISMATCH', 'Current timestamp metadata is not bound to the current snapshot metadata.');
    }
    return { ...loaded, verdict, root, snapshot };
  }

  private async loadVerifiedDelegationGraph(
    root: LoadedRootMetadata,
    topLevel: LoadedTargetsMetadata,
  ): Promise<Map<string, VerifiedDelegatedRole>> {
    const repositoryId = root.details.repository_id;
    const roles = new Map<string, VerifiedDelegatedRole>();
    const seen = new Set<string>();
    const active = new Set<string>();
    const walk = async (
      parentRoleName: string,
      parentExpires: string,
      delegations: TufDelegations | undefined,
      depth: number,
    ): Promise<void> => {
      if (!delegations) return;
      if (depth >= TUF_METADATA_LIMITS.max_delegation_depth) {
        throw new RegistryCoreError(
          'TUF_DELEGATION_DEPTH_EXCEEDED',
          `TUF delegation depth exceeds the limit of ${TUF_METADATA_LIMITS.max_delegation_depth}.`,
        );
      }
      for (const roleDef of delegations.roles) {
        if (active.has(roleDef.name)) {
          throw new RegistryCoreError('TUF_DELEGATION_CYCLE', `TUF delegation cycle detected at role ${roleDef.name}.`);
        }
        if (seen.has(roleDef.name)) {
          throw new RegistryCoreError('TUF_DELEGATION_ROLE_AMBIGUOUS', `TUF delegated role ${roleDef.name} is declared more than once.`);
        }
        if (roles.size >= TUF_METADATA_LIMITS.max_delegated_roles) {
          throw new RegistryCoreError(
            'TUF_DELEGATION_ROLE_LIMIT',
            `At most ${TUF_METADATA_LIMITS.max_delegated_roles} delegated roles are allowed.`,
          );
        }
        const claim = await this.currentClaim(repositoryId, 'targets', roleDef.name);
        if (!claim) {
          throw new RegistryCoreError(
            'TUF_DELEGATED_METADATA_NOT_FOUND',
            `Delegated targets metadata was not found for role ${roleDef.name}.`,
          );
        }
        const verified = await this.verifyDelegatedRole(
          root,
          claim,
          roleDef.name,
          roleDef,
          delegations.keys,
          parentExpires,
        );
        roles.set(roleDef.name, {
          role_name: roleDef.name,
          delegation: roleDef,
          parent_role: parentRoleName,
          loaded: verified.loaded,
          verdict: verified.verdict,
        });
        seen.add(roleDef.name);
        active.add(roleDef.name);
        await walk(
          roleDef.name,
          verified.loaded.parsed.signed.expires,
          verified.loaded.parsed.signed.delegations,
          depth + 1,
        );
        active.delete(roleDef.name);
      }
    };
    await walk('targets', topLevel.parsed.signed.expires, topLevel.parsed.signed.delegations, 0);
    return roles;
  }

  private async findDelegationAuthorization(
    root: LoadedRootMetadata,
    topLevel: LoadedTargetsMetadata,
    targetRoleName: string,
  ): Promise<{
    role: TufDelegationRole;
    keys: Record<string, TufKey>;
    parentRoleName: string;
    parentExpires: string;
  } | null> {
    const repositoryId = root.details.repository_id;
    const matches: Array<{
      role: TufDelegationRole;
      keys: Record<string, TufKey>;
      parentRoleName: string;
      parentExpires: string;
    }> = [];
    const seen = new Set<string>();
    const active = new Set<string>();
    const walk = async (
      parentRoleName: string,
      parentExpires: string,
      delegations: TufDelegations | undefined,
      depth: number,
    ): Promise<void> => {
      if (!delegations) return;
      if (depth >= TUF_METADATA_LIMITS.max_delegation_depth) {
        throw new RegistryCoreError(
          'TUF_DELEGATION_DEPTH_EXCEEDED',
          `TUF delegation depth exceeds the limit of ${TUF_METADATA_LIMITS.max_delegation_depth}.`,
        );
      }
      for (const roleDef of delegations.roles) {
        if (roleDef.name === targetRoleName) {
          matches.push({
            role: roleDef,
            keys: delegations.keys,
            parentRoleName,
            parentExpires,
          });
          continue;
        }
        if (active.has(roleDef.name)) {
          throw new RegistryCoreError('TUF_DELEGATION_CYCLE', `TUF delegation cycle detected at role ${roleDef.name}.`);
        }
        if (seen.has(roleDef.name)) {
          throw new RegistryCoreError('TUF_DELEGATION_ROLE_AMBIGUOUS', `TUF delegated role ${roleDef.name} is declared more than once.`);
        }
        const claim = await this.currentClaim(repositoryId, 'targets', roleDef.name);
        if (!claim) continue;
        const verified = await this.verifyDelegatedRole(
          root,
          claim,
          roleDef.name,
          roleDef,
          delegations.keys,
          parentExpires,
        );
        seen.add(roleDef.name);
        active.add(roleDef.name);
        await walk(
          roleDef.name,
          verified.loaded.parsed.signed.expires,
          verified.loaded.parsed.signed.delegations,
          depth + 1,
        );
        active.delete(roleDef.name);
      }
    };
    await walk('targets', topLevel.parsed.signed.expires, topLevel.parsed.signed.delegations, 0);
    if (matches.length > 1) {
      throw new RegistryCoreError(
        'TUF_DELEGATION_ROLE_AMBIGUOUS',
        `TUF delegated role ${targetRoleName} is declared more than once.`,
      );
    }
    return matches[0] ?? null;
  }

  private async verifyDelegatedRole(
    root: LoadedRootMetadata,
    claim: GraphNode,
    roleName: string,
    roleDef: TufDelegationRole,
    delegationKeys: Record<string, TufKey>,
    parentExpires: string,
  ): Promise<{ loaded: LoadedTargetsMetadata; verdict: TufThresholdVerdict }> {
    const loaded = await this.loadClaimDocument(claim);
    const parsed = loaded.parsed;
    if (parsed.role !== 'targets') {
      throw new RegistryCoreError('TUF_STATE_INVALID', 'Delegated targets claim has the wrong role.');
    }
    this.assertTargetsRoleName(parsed, roleName);
    if (loaded.details.role_name !== roleName) {
      throw new RegistryCoreError('TUF_DELEGATED_ROLE_MISMATCH', 'Delegated targets claim is stored under a different role name.');
    }
    if (
      parsed.signed.signet.root_version !== root.details.version ||
      parsed.signed.signet.root_sha256 !== root.details.document_sha256
    ) {
      throw new RegistryCoreError(
        'TUF_DELEGATED_ROOT_MISMATCH',
        'Delegated targets metadata is bound to a different root version or digest.',
      );
    }
    const verdict = this.verifyThreshold(
      parsed.envelope,
      parsed.signed,
      roleDef,
      'targets',
      delegationKeys,
    );
    this.assertThreshold(verdict);
    const now = this.nowMs();
    if (this.expiryMs(parsed.signed.expires) <= now) {
      throw new RegistryCoreError('TUF_METADATA_EXPIRED', `Delegated targets metadata for role ${roleName} is expired.`);
    }
    if (
      this.expiryMs(parsed.signed.expires) > this.expiryMs(root.parsed.signed.expires) ||
      this.expiryMs(parsed.signed.expires) > this.expiryMs(parentExpires)
    ) {
      throw new RegistryCoreError(
        'TUF_DELEGATED_EXPIRY_INVALID',
        'Delegated targets metadata cannot outlive its signing root or delegating targets metadata.',
      );
    }
    return { loaded: { ...loaded, parsed, verdict, root }, verdict };
  }

  private assertSnapshotBindsDelegationGraph(
    meta: Record<string, TufMetaFileEntry>,
    topLevel: LoadedTargetsMetadata,
    delegated: Map<string, VerifiedDelegatedRole>,
  ): void {
    const expected = ['targets.json', ...[...delegated.keys()].map((name) => `${name}.json`)].sort();
    const actual = Object.keys(meta).sort();
    if (expected.length !== actual.length || expected.some((name, index) => name !== actual[index])) {
      throw new RegistryCoreError(
        'TUF_SNAPSHOT_ROLE_SET_MISMATCH',
        'Snapshot metadata meta entries must bind targets.json and exactly the active delegated targets roles.',
      );
    }
    const targetsMeta = meta['targets.json'];
    if (
      !targetsMeta ||
      targetsMeta.version !== topLevel.details.version ||
      targetsMeta.length !== topLevel.details.length ||
      targetsMeta.hashes.sha256 !== topLevel.details.document_sha256
    ) {
      throw new RegistryCoreError('TUF_SNAPSHOT_TARGETS_MISMATCH', 'Snapshot metadata is not bound to the current targets metadata.');
    }
    for (const [roleName, role] of delegated) {
      const entry = meta[`${roleName}.json`];
      if (
        !entry ||
        entry.version !== role.loaded.details.version ||
        entry.length !== role.loaded.details.length ||
        entry.hashes.sha256 !== role.loaded.details.document_sha256
      ) {
        throw new RegistryCoreError(
          'TUF_SNAPSHOT_DELEGATED_MISMATCH',
          `Snapshot metadata is not bound to the current delegated targets metadata for role ${roleName}.`,
        );
      }
    }
  }

  private resolveTargetRecord(
    verified: {
      parsed: Extract<ParsedTufMetadata, { role: 'targets' }>;
      delegated?: Map<string, VerifiedDelegatedRole>;
    },
    targetPath: string,
  ): ResolvedTufTarget {
    if (Object.prototype.hasOwnProperty.call(verified.parsed.signed.targets, targetPath)) {
      return {
        record: verified.parsed.signed.targets[targetPath]!,
        targets_role: 'targets',
        targets_version: verified.parsed.signed.version,
      };
    }
    const delegated = verified.delegated ?? new Map<string, VerifiedDelegatedRole>();
    const visited = new Set<string>();
    const search = (
      delegations: TufDelegations | undefined,
      depth: number,
    ): ResolvedTufTarget | 'terminated' | null => {
      if (!delegations) return null;
      if (depth >= TUF_METADATA_LIMITS.max_delegation_depth) {
        throw new RegistryCoreError(
          'TUF_DELEGATION_DEPTH_EXCEEDED',
          `TUF delegation depth exceeds the limit of ${TUF_METADATA_LIMITS.max_delegation_depth}.`,
        );
      }
      for (const roleDef of delegations.roles) {
        if (!tufDelegationMatchesPath(roleDef, targetPath)) continue;
        if (visited.has(roleDef.name)) continue;
        const role = delegated.get(roleDef.name);
        if (!role) {
          throw new RegistryCoreError(
            'TUF_DELEGATED_METADATA_NOT_FOUND',
            `Delegated targets metadata was not found for role ${roleDef.name}.`,
          );
        }
        visited.add(roleDef.name);
        const signed = role.loaded.parsed.signed;
        if (Object.prototype.hasOwnProperty.call(signed.targets, targetPath)) {
          return {
            record: signed.targets[targetPath]!,
            targets_role: role.role_name,
            targets_version: role.loaded.details.version,
          };
        }
        const nested = search(signed.delegations, depth + 1);
        // A terminating delegation stops the whole search when it (or any of
        // its descendants) yields no target, regardless of whether an ancestor
        // delegation was terminating.
        if (nested === 'terminated') return 'terminated';
        if (nested) return nested;
        if (roleDef.terminating) return 'terminated';
      }
      return null;
    };
    const found = search(verified.parsed.signed.delegations, 0);
    if (!found || found === 'terminated') {
      throw new RegistryCoreError('TUF_TARGET_NOT_FOUND', 'Target path is not present in current targets metadata.');
    }
    return found;
  }

  private async repositoryConsistentSnapshot(repositoryId: string): Promise<boolean> {
    const rootClaim = await this.currentClaim(repositoryId, 'root');
    if (!rootClaim) {
      throw new RegistryCoreError('TUF_REPOSITORY_NOT_BOOTSTRAPPED', 'Repository has no accepted bootstrap root.');
    }
    const rootDoc = await this.loadClaimDocument(rootClaim);
    if (rootDoc.parsed.role !== 'root') {
      throw new RegistryCoreError('TUF_STATE_INVALID', 'Current root claim has the wrong role.');
    }
    return rootDoc.parsed.signed.consistent_snapshot === true;
  }

  private async currentDelegatedClaims(
    repositoryId: string,
  ): Promise<Array<{ role_name: string; claim: GraphNode }>> {
    const latest = new Map<string, GraphNode>();
    for (const node of await this.deps.graph.listNodesByType('TUF_METADATA')) {
      if (
        node.entity_type !== 'TUF_METADATA' ||
        node.properties['repository_id'] !== repositoryId ||
        node.properties['role'] !== 'targets'
      ) {
        continue;
      }
      const roleName = node.properties['role_name'];
      if (typeof roleName !== 'string' || !isValidTufDelegatedRoleName(roleName)) continue;
      const existing = latest.get(roleName);
      if (!existing || this.claimVersion(node) > this.claimVersion(existing)) {
        latest.set(roleName, node);
      }
    }
    return [...latest.entries()]
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([role_name, claim]) => ({ role_name, claim }));
  }

  private assertTargetsRoleName(
    parsed: Extract<ParsedTufMetadata, { role: 'targets' }>,
    expected: string | null,
  ): void {
    const actual = parsed.signed.signet.role_name;
    if (expected === null) {
      if (actual !== undefined) {
        throw new RegistryCoreError(
          'TUF_TARGETS_ROLE_MISMATCH',
          'Top-level targets metadata must not declare a Signet role_name.',
        );
      }
      return;
    }
    if (actual !== expected) {
      throw new RegistryCoreError(
        'TUF_DELEGATED_ROLE_MISMATCH',
        'Delegated targets metadata role_name must match the delegated role.',
      );
    }
  }

  private async loadTargetBytes(record: TufTarget | undefined): Promise<TufTargetBytes> {
    if (!record) throw new RegistryCoreError('TUF_TARGET_NOT_FOUND', 'Target path is not present in current targets metadata.');
    const artifact = await this.readCas(record.hashes.sha256, 'TUF_TARGET_NOT_FOUND');
    if (artifact.bytes.byteLength !== record.length) {
      throw new RegistryCoreError('TUF_TARGET_LENGTH_MISMATCH', 'Target byte length does not match signed targets metadata.');
    }
    return {
      bytes: artifact.bytes,
      text: new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(artifact.bytes),
      target_sha256: record.hashes.sha256,
      length: record.length,
    };
  }

  private async assertPublicationBinding(repositoryId: string, target: TufTarget): Promise<void> {
    const custom = target.custom.signet;
    const envelope = await this.getPublicationEnvelope(custom);
    if (!envelope || envelope.entity_type !== custom.entity_type || envelope.publication_urn !== custom.publication_urn) {
      throw new RegistryCoreError('TUF_PUBLICATION_BINDING_INVALID', 'Target does not bind to the declared Signet publication.');
    }
    if (
      custom.publication_envelope_sha256 !== target.hashes.sha256 ||
      !envelope.publication_envelope_sha256 ||
      envelope.publication_envelope_sha256 !== target.hashes.sha256
    ) {
      throw new RegistryCoreError('TUF_PUBLICATION_BINDING_INVALID', 'Target digest is not the publication frozen-envelope digest.');
    }
    const stored = await this.readCas(target.hashes.sha256, 'TUF_PUBLICATION_BINDING_INVALID');
    if (stored.bytes.byteLength !== target.length) {
      throw new RegistryCoreError('TUF_TARGET_LENGTH_MISMATCH', 'Target byte length does not match the frozen publication envelope.');
    }
    const expectedArtifacts = [...new Set(envelope.artifacts.map((entry) => entry.sha256).filter((value): value is string => Boolean(value)))].sort();
    const declaredArtifacts = [...new Set(custom.artifact_sha256)].sort();
    if (JSON.stringify(expectedArtifacts) !== JSON.stringify(declaredArtifacts)) {
      throw new RegistryCoreError('TUF_PUBLICATION_BINDING_INVALID', 'Target artifact digest set does not match the Signet publication.');
    }
    // Repository is embedded in every target by the parser; this local check
    // keeps the binding explicit at the service boundary as well.
    if (custom.repository_id !== repositoryId) {
      throw new RegistryCoreError('TUF_TARGETS_REPOSITORY_MISMATCH', 'Target belongs to a different repository.');
    }
  }

  private async getPublicationEnvelope(custom: TufSignetTarget) {
    const match = /^urn:sg:(skill|agent)-version:(.+)@v([1-9][0-9]*)$/.exec(custom.publication_urn);
    if (!match) throw new RegistryCoreError('TUF_PUBLICATION_BINDING_INVALID', 'Target publication URN is invalid.');
    const version = Number(match[3]);
    if (!Number.isSafeInteger(version) || version !== custom.publication_version) {
      throw new RegistryCoreError('TUF_PUBLICATION_BINDING_INVALID', 'Target publication version does not match its URN.');
    }
    const envelope = match[1] === 'skill'
      ? await this.deps.registry.getSkillPublicationEnvelope({ skill_key: match[2]!, version })
      : await this.deps.registry.getAgentPublicationEnvelope({ agent_key: match[2]!, version });
    return envelope;
  }

  private async loadClaimDocument(claim: GraphNode): Promise<{
    parsed: ParsedTufMetadata;
    bytes: Uint8Array;
    text: string;
    details: TufMetadataDetails;
  }> {
    const repositoryId = stringProp(claim, 'repository_id');
    const role = claim.properties['role'];
    const version = claim.properties['version'];
    const documentSha = stringProp(claim, 'document_sha256');
    const signedSha = stringProp(claim, 'signed_sha256');
    const roleName = claim.properties['role_name'];
    if (
      !(TUF_ROLES as readonly unknown[]).includes(role) ||
      typeof version !== 'number' ||
      !Number.isSafeInteger(version) ||
      (roleName !== undefined && (role !== 'targets' || typeof roleName !== 'string' || !isValidTufDelegatedRoleName(roleName)))
    ) {
      throw new RegistryCoreError('TUF_STATE_INVALID', 'TUF metadata claim is malformed.');
    }
    const parsedRole = role as TufRole;
    const artifact = await this.readCas(documentSha, 'TUF_METADATA_NOT_FOUND');
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(artifact.bytes);
    const parsed = parseTufMetadataDocument(text, repositoryId, parsedRole);
    if (parsedRole === 'targets' && parsed.role === 'targets') {
      if (roleName !== undefined) {
        if (parsed.signed.signet.role_name !== roleName) {
          throw new RegistryCoreError(
            'TUF_DELEGATED_ROLE_MISMATCH',
            'Delegated targets metadata role_name does not match its immutable claim.',
          );
        }
      } else if (parsed.signed.signet.role_name !== undefined) {
        throw new RegistryCoreError(
          'TUF_TARGETS_ROLE_MISMATCH',
          'Top-level targets metadata must not declare a Signet role_name.',
        );
      }
    }
    const actualSignedSha = sha256Hex(Buffer.from(canonicalJsonString(parsed.signed), 'utf8'));
    if (parsed.signed.version !== version || actualSignedSha !== signedSha || artifact.bytes.byteLength !== claim.properties['length']) {
      throw new RegistryCoreError('TUF_STATE_INVALID', 'TUF metadata bytes do not match their immutable claim.');
    }
    return {
      parsed,
      bytes: artifact.bytes,
      text,
      details: this.claimDetails(claim),
    };
  }

  private async readCas(sha256: string, missingCode: string) {
    let artifact;
    try {
      artifact = await this.deps.cas.getBySha256(sha256);
    } catch {
      throw new RegistryCoreError('TUF_ARTIFACT_DIGEST_MISMATCH', 'TUF CAS bytes failed digest verification.');
    }
    if (!artifact) throw new RegistryCoreError(missingCode, 'TUF CAS object was not found.');
    if (!artifact.digest_verified || artifact.computed_sha256 !== sha256) {
      throw new RegistryCoreError('TUF_ARTIFACT_DIGEST_MISMATCH', 'TUF CAS bytes failed digest verification.');
    }
    return artifact;
  }

  private async currentClaim(
    repositoryId: string,
    role: TufRole,
    roleName?: string,
  ): Promise<GraphNode | null> {
    const claims = (await this.deps.graph.listNodesByType('TUF_METADATA'))
      .filter((node) => {
        if (
          node.entity_type !== 'TUF_METADATA' ||
          node.properties['repository_id'] !== repositoryId ||
          node.properties['role'] !== role
        ) {
          return false;
        }
        const claimRoleName = node.properties['role_name'];
        if (roleName === undefined) return claimRoleName === undefined;
        return claimRoleName === roleName;
      })
      .sort((left, right) => this.claimVersion(right) - this.claimVersion(left));
    return claims[0] ?? null;
  }

  private async previousClaim(
    repositoryId: string,
    role: TufRole,
    version: number,
    roleName?: string,
  ): Promise<GraphNode | null> {
    if (!Number.isSafeInteger(version) || version <= 1) return null;
    return await this.deps.graph.getNode(
      tufMetadataUrn(repositoryId, role, version - 1, roleName),
    );
  }

  private async loadTargetsSignedIfPresent(claim: GraphNode): Promise<TufTargetsSigned | null> {
    try {
      const loaded = await this.loadClaimDocument(claim);
      return loaded.parsed.role === 'targets' ? loaded.parsed.signed : null;
    } catch {
      return null;
    }
  }

  private async collectReachableTargetPublications(
    repositoryId: string,
    topLevel: TufTargetsSigned | null,
    overrides?: ReadonlyMap<string, TufTargetsSigned>,
  ): Promise<Set<string>> {
    const publications = new Set<string>();
    if (!topLevel) return publications;
    const collect = (signed: TufTargetsSigned): void => {
      for (const target of Object.values(signed.targets)) {
        publications.add(target.custom.signet.publication_urn);
      }
    };
    const visited = new Set<string>();
    const walk = async (delegations: TufDelegations | undefined, depth: number): Promise<void> => {
      if (!delegations || depth >= TUF_METADATA_LIMITS.max_delegation_depth) return;
      for (const roleDef of delegations.roles) {
        if (visited.has(roleDef.name)) continue;
        visited.add(roleDef.name);
        let signed = overrides?.get(roleDef.name) ?? null;
        if (!signed) {
          const claim = await this.currentClaim(repositoryId, 'targets', roleDef.name);
          if (!claim) continue;
          signed = await this.loadTargetsSignedIfPresent(claim);
        }
        if (!signed) continue;
        collect(signed);
        await walk(signed.delegations, depth + 1);
      }
    };
    collect(topLevel);
    await walk(topLevel.delegations, 0);
    return publications;
  }

  private parseTargetPublicationUrn(
    publicationUrn: string,
  ): { entityType: 'SKILL_VERSION' | 'AGENT_VERSION'; logicalKey: string; version: number } | null {
    const match = /^urn:sg:(skill|agent)-version:(.+)@v([1-9][0-9]*)$/.exec(publicationUrn);
    if (!match) return null;
    const version = Number(match[3]);
    if (!Number.isSafeInteger(version)) return null;
    return {
      entityType: match[1] === 'skill' ? 'SKILL_VERSION' : 'AGENT_VERSION',
      logicalKey: match[2]!,
      version,
    };
  }

  private async publicationLifecycleStatus(
    parsed: { entityType: 'SKILL_VERSION' | 'AGENT_VERSION'; logicalKey: string; version: number },
  ): Promise<string | null> {
    const properties = parsed.entityType === 'SKILL_VERSION'
      ? (await this.deps.registry.getSkillVersion({
          skill_key: parsed.logicalKey,
          version: parsed.version,
        }))?.skill_version.properties
      : (await this.deps.registry.getAgentVersion({
          agent_key: parsed.logicalKey,
          version: parsed.version,
        }))?.agent_version.properties;
    const status = properties?.['lifecycle_status'];
    return typeof status === 'string' ? status : null;
  }

  private async ensureRemovedTargetPublicationRevoked(
    publicationUrn: string,
    actor: string,
    note: string,
  ): Promise<boolean> {
    const parsed = this.parseTargetPublicationUrn(publicationUrn);
    if (!parsed) return false;
    let status = await this.publicationLifecycleStatus(parsed);
    if (status === 'revoked') return true;
    if (status !== 'published' && status !== 'certified' && status !== 'deprecated') return false;
    try {
      if (parsed.entityType === 'SKILL_VERSION') {
        await this.deps.registry.revokeSkillVersion({
          skill_key: parsed.logicalKey,
          version: parsed.version,
          author: actor,
          note,
        });
      } else {
        await this.deps.registry.revokeAgentVersion({
          agent_key: parsed.logicalKey,
          version: parsed.version,
          author: actor,
          note,
        });
      }
      return true;
    } catch (err) {
      if (
        err instanceof RegistryCoreError &&
        (err.code === 'SKILL_VERSION_REVOKE_CONFLICT' ||
          err.code === 'AGENT_VERSION_REVOKE_CONFLICT')
      ) {
        status = await this.publicationLifecycleStatus(parsed);
        return status === 'revoked';
      }
      throw err;
    }
  }

  private async revokeRemovedTargetPublications(
    input: TufSubmitInput & { role_name?: string },
    transition: {
      beforeTopLevel: TufTargetsSigned | null;
      afterTopLevel: TufTargetsSigned;
      beforeDelegatedRole?: { role_name: string; signed: TufTargetsSigned };
      afterDelegatedRole?: { role_name: string; signed: TufTargetsSigned };
      acceptedVersion: number;
    },
  ): Promise<string[]> {
    const beforeOverrides = new Map<string, TufTargetsSigned>();
    if (transition.beforeDelegatedRole) {
      beforeOverrides.set(
        transition.beforeDelegatedRole.role_name,
        transition.beforeDelegatedRole.signed,
      );
    }
    const afterOverrides = new Map<string, TufTargetsSigned>();
    if (transition.afterDelegatedRole) {
      afterOverrides.set(
        transition.afterDelegatedRole.role_name,
        transition.afterDelegatedRole.signed,
      );
    }
    const before = await this.collectReachableTargetPublications(
      input.repository_id,
      transition.beforeTopLevel,
      beforeOverrides.size > 0 ? beforeOverrides : undefined,
    );
    const after = await this.collectReachableTargetPublications(
      input.repository_id,
      transition.afterTopLevel,
      afterOverrides.size > 0 ? afterOverrides : undefined,
    );
    const removed = [...before].filter((publicationUrn) => !after.has(publicationUrn)).sort();
    if (removed.length === 0) return [];
    const roleLabel = input.role_name ? `delegated role ${input.role_name}` : 'targets';
    const note = `auto-revoked: TUF target removed from repository ${input.repository_id} (${roleLabel} v${transition.acceptedVersion})`;
    const revoked: string[] = [];
    for (const publicationUrn of removed) {
      try {
        if (await this.ensureRemovedTargetPublicationRevoked(publicationUrn, input.actor, note)) {
          revoked.push(publicationUrn);
        }
      } catch (err) {
        throw new RegistryCoreError(
          'TUF_AUTO_REVOCATION_FAILED',
          `TUF metadata was accepted, but automatic revocation of removed target publication ${publicationUrn} failed${
            err instanceof RegistryCoreError ? ` (${err.code})` : ''
          }. Retrying this exact request is safe and idempotent.`,
        );
      }
    }
    return revoked;
  }

  private replayIfIdentical(current: GraphNode, version: number, documentSha: string): boolean {
    if (current.properties['version'] !== version) return false;
    if (this.claimSha(current) === documentSha) return true;
    throw new RegistryCoreError('TUF_VERSION_CONFLICT', 'A different TUF metadata document already owns this version.');
  }

  private claimVersion(claim: GraphNode): number {
    const version = claim.properties['version'];
    if (typeof version !== 'number' || !Number.isSafeInteger(version) || version <= 0) {
      throw new RegistryCoreError('TUF_STATE_INVALID', 'TUF metadata claim version is invalid.');
    }
    return version;
  }

  private claimSha(claim: GraphNode): string {
    return stringProp(claim, 'document_sha256');
  }

  private claimExpiry(claim: GraphNode): number {
    const expires = stringProp(claim, 'expires');
    return this.expiryMs(expires);
  }

  private claimDetails(claim: GraphNode): TufMetadataDetails {
    return {
      repository_id: stringProp(claim, 'repository_id'),
      role: claim.properties['role'] as TufRole,
      version: this.claimVersion(claim),
      document_sha256: stringProp(claim, 'document_sha256'),
      signed_sha256: stringProp(claim, 'signed_sha256'),
      length: numericProp(claim, 'length'),
      expires: stringProp(claim, 'expires'),
      accepted_at: stringProp(claim, 'accepted_at'),
      actor: stringProp(claim, 'actor'),
      request_id: stringProp(claim, 'request_id'),
      valid_signature_count: numericProp(claim, 'valid_signature_count'),
      threshold: numericProp(claim, 'threshold'),
      ...(claim.properties['role_name'] !== undefined ? { role_name: stringProp(claim, 'role_name') } : {}),
      ...(claim.properties['root_version'] !== undefined ? { root_version: numericProp(claim, 'root_version') } : {}),
      ...(claim.properties['root_sha256'] !== undefined ? { root_sha256: stringProp(claim, 'root_sha256') } : {}),
    };
  }

  private verifyThreshold(
    envelope: Parameters<typeof verifyTufThreshold>[0],
    signed: Parameters<typeof verifyTufThreshold>[1],
    roleDefinition: Parameters<typeof verifyTufThreshold>[2],
    role: Parameters<typeof verifyTufThreshold>[3],
    keys?: Parameters<typeof verifyTufThreshold>[4],
  ): TufThresholdVerdict {
    return verifyTufThreshold(
      envelope,
      signed,
      roleDefinition,
      role,
      keys,
      { requirePqc: this.deps.config.require_pqc !== false },
    );
  }

  private assertThreshold(verdict: TufThresholdVerdict): void {
    if (!verdict.verified || verdict.valid_key_ids.length < verdict.threshold) {
      throw new RegistryCoreError('TUF_THRESHOLD_NOT_MET', `TUF ${verdict.role} signature threshold was not met.`);
    }
  }

  private assertFutureExpiry(expires: string, code: string, now = this.nowMs()): void {
    if (this.expiryMs(expires) <= now) throw new RegistryCoreError(code, 'TUF metadata is expired.');
  }

  private expiryMs(value: string): number {
    if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value)) {
      throw new RegistryCoreError('TUF_METADATA_INVALID', 'TUF expiration must be a UTC timestamp.');
    }
    const ms = Date.parse(value);
    if (!Number.isFinite(ms)) throw new RegistryCoreError('TUF_METADATA_INVALID', 'TUF expiration is invalid.');
    return ms;
  }

  private documentBytes(document: Uint8Array): Uint8Array {
    if (!(document instanceof Uint8Array) || document.byteLength === 0) {
      throw new RegistryCoreError('TUF_DOCUMENT_INVALID', 'TUF metadata document is empty.');
    }
    if (document.byteLength > TUF_METADATA_LIMITS.max_document_bytes) {
      throw new RegistryCoreError('TUF_DOCUMENT_TOO_LARGE', 'TUF metadata document exceeds the size limit.');
    }
    return new Uint8Array(document);
  }

  private assertRepositoryId(repositoryId: string): void {
    if (!REPOSITORY_ID_PATTERN.test(repositoryId)) {
      throw new RegistryCoreError('TUF_REPOSITORY_INVALID', 'Invalid TUF repository ID.');
    }
  }

  private assertEnabled(): void {
    if (!this.deps.config.enabled) throw new RegistryCoreError('TUF_DISABLED', 'TUF metadata is not enabled.');
  }

  private nowMs(): number {
    return (this.deps.config.now?.() ?? new Date()).getTime();
  }

  private nowIso(): string {
    return (this.deps.config.now?.() ?? new Date()).toISOString();
  }
}

function assertSafeLayoutSegment(filename: string): void {
  if (
    typeof filename !== 'string' ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,299}$/.test(filename) ||
    filename.includes('..') ||
    filename.endsWith('.')
  ) {
    throw invalidLayoutPath();
  }
}

function parseLayoutVersion(value: string): number {
  if (!/^[1-9][0-9]{0,9}$/.test(value)) throw invalidLayoutPath();
  const version = Number(value);
  if (!Number.isSafeInteger(version) || version < 1 || version > 2_147_483_647) {
    throw invalidLayoutPath();
  }
  return version;
}

function invalidLayoutPath(): RegistryCoreError {
  return new RegistryCoreError(
    'TUF_LAYOUT_PATH_INVALID',
    'TUF repository layout paths must be safe single-segment metadata or target filenames.',
  );
}

function stringProp(claim: GraphNode, key: string): string {
  const value = claim.properties[key];
  if (typeof value !== 'string' || value.length === 0) throw new RegistryCoreError('TUF_STATE_INVALID', `TUF metadata claim is missing ${key}.`);
  return value;
}

function numericProp(claim: GraphNode, key: string): number {
  const value = claim.properties[key];
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) throw new RegistryCoreError('TUF_STATE_INVALID', `TUF metadata claim has an invalid ${key}.`);
  return value;
}

function errorCode(err: unknown): string {
  return err instanceof RegistryCoreError ? err.code : 'TUF_VERIFICATION_FAILED';
}

/** Deployment-owned out-of-band trust anchors; never learned from a PUT body. */
export function parseTufBootstrapRoots(raw: string): Record<string, string> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw || '{}') as unknown;
  } catch {
    throw new Error('TUF_ROOT_BOOTSTRAP must be a JSON object mapping repository IDs to root SHA-256 digests.');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('TUF_ROOT_BOOTSTRAP must be a JSON object mapping repository IDs to root SHA-256 digests.');
  }
  const roots: Record<string, string> = {};
  for (const [repositoryId, digest] of Object.entries(parsed as Record<string, unknown>)) {
    if (!REPOSITORY_ID_PATTERN.test(repositoryId) || typeof digest !== 'string' || !/^[0-9a-f]{64}$/.test(digest)) {
      throw new Error('TUF_ROOT_BOOTSTRAP contains an invalid repository ID or root SHA-256 digest.');
    }
    roots[repositoryId] = digest;
  }
  return roots;
}
