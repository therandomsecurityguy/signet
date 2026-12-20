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
  type ParsedTufMetadata,
  type TufMetadataDetails,
  type TufRepositoryStatus,
  type TufRole,
  type TufSignetTarget,
  type TufTarget,
  type TufTargetVerification,
  type TufThresholdVerdict,
} from '../ports/tuf-metadata.js';
import { canonicalJsonString } from './canonical-json.js';
import {
  TUF_METADATA_LIMITS,
  decodeTufMetadataBytes,
  parseTufMetadataBytes,
  parseTufMetadataDocument,
} from './tuf-metadata-format.js';
import { verifyTufThreshold } from './tuf-metadata-verifier.js';

const REPOSITORY_ID_PATTERN = /^[a-z][a-z0-9-]{2,62}$/;

export type TufMetadataServiceConfig = {
  enabled: boolean;
  bootstrap_root_sha256: Readonly<Record<string, string>>;
  now?: () => Date;
};

export type TufSubmitInput = {
  repository_id: string;
  /** Exact request bytes, retained for bootstrap pinning and immutable CAS storage. */
  document: Uint8Array;
  actor: string;
  request_id: string;
};

export type TufMetadataAccepted = {
  details: TufMetadataDetails;
  created: boolean;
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
    const verdict = verifyTufThreshold(parsed.envelope, parsed.signed, parsed.signed.roles.root, 'root');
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

    const newVerdict = verifyTufThreshold(parsed.envelope, parsed.signed, parsed.signed.roles.root, 'root');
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
    const oldVerdict = verifyTufThreshold(
      oldParsed.envelope,
      oldParsed.signed,
      oldParsed.signed.roles.root,
      'root',
    );
    this.assertThreshold(oldVerdict);
    // A rotation must be authorized by the trust anchor it replaces: verify
    // the new root bytes against the old root's keys and threshold as well as
    // the new root's own role definition.
    const oldThresholdVerdict = verifyTufThreshold(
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
    const rootClaim = await this.currentClaim(input.repository_id, 'root');
    if (!rootClaim) {
      throw new RegistryCoreError('TUF_REPOSITORY_NOT_BOOTSTRAPPED', 'Repository has no accepted bootstrap root.');
    }
    const root = await this.loadClaimDocument(rootClaim);
    if (root.parsed.role !== 'root') throw new RegistryCoreError('TUF_STATE_INVALID', 'Current root claim has the wrong role.');
    const rootVerdict = verifyTufThreshold(root.parsed.envelope, root.parsed.signed, root.parsed.signed.roles.root, 'root');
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
    const targetsVerdict = verifyTufThreshold(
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

    const current = await this.currentClaim(input.repository_id, 'targets');
    if (current) {
      const replay = this.replayIfIdentical(current, parsed.signed.version, sha256Hex(bytes));
      if (replay) {
        const loaded = await this.loadClaimDocument(current);
        return { details: loaded.details, created: false };
      }
      if (parsed.signed.version !== this.claimVersion(current) + 1) {
        throw new RegistryCoreError('TUF_VERSION_ROLLBACK', 'Targets versions must advance by exactly one.');
      }
    }

    for (const targetPath of Object.keys(parsed.signed.targets)) {
      await this.assertPublicationBinding(input.repository_id, parsed.signed.targets[targetPath]!);
    }
    return await this.accept(input, parsed, bytes, targetsVerdict, {
      root_version: root.parsed.signed.version,
      root_sha256: root.details.document_sha256,
    });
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
    const verdict = verifyTufThreshold(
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
    const meta = parsed.signed.meta['targets.json'];
    if (
      meta.version !== targets.details.version ||
      meta.length !== targets.details.length ||
      meta.hashes.sha256 !== targets.details.document_sha256
    ) {
      throw new RegistryCoreError('TUF_SNAPSHOT_TARGETS_MISMATCH', 'Snapshot metadata must bind the current targets version, length, and digest.');
    }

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
    const verdict = verifyTufThreshold(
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
    let rootValid = false;
    let targetsValid = false;
    let snapshotValid = false;
    let timestampValid = false;
    if (rootClaim) {
      const rootDetails = this.claimDetails(rootClaim);
      try {
        const root = await this.verifiedRoot(repositoryId);
        rootValid = true;
        rootDetails.expires = root.details.expires;
        let targets: Awaited<ReturnType<TufMetadataService['loadVerifiedTargetsForRoot']>> | null = null;
        if (targetsClaim) {
          try {
            targets = await this.loadVerifiedTargetsForRoot(root);
            targetsValid = true;
          } catch {
            targetsValid = false;
          }
        }
        const hasSnapshotRoles = Boolean(
          root.parsed.role === 'root' &&
          root.parsed.signed.roles.snapshot &&
          root.parsed.signed.roles.timestamp,
        );
        if (hasSnapshotRoles && targets && snapshotClaim) {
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
        root: rootDetails,
        ...(targetsClaim ? { targets: this.claimDetails(targetsClaim) } : {}),
        ...(snapshotClaim ? { snapshot: this.claimDetails(snapshotClaim) } : {}),
        ...(timestampClaim ? { timestamp: this.claimDetails(timestampClaim) } : {}),
        root_valid: rootValid,
        targets_valid: targetsValid,
        snapshot_valid: snapshotValid,
        timestamp_valid: timestampValid,
      };
    }
    return {
      repository_id: repositoryId,
      profile: TUF_PROFILE,
      ...(targetsClaim ? { targets: this.claimDetails(targetsClaim) } : {}),
      ...(snapshotClaim ? { snapshot: this.claimDetails(snapshotClaim) } : {}),
      ...(timestampClaim ? { timestamp: this.claimDetails(timestampClaim) } : {}),
      root_valid: false,
      targets_valid: false,
      snapshot_valid: false,
      timestamp_valid: false,
    };
  }

  async getMetadata(input: {
    repository_id: string;
    role: TufRole;
    version?: number;
  }): Promise<TufMetadataRead> {
    this.assertEnabled();
    this.assertRepositoryId(input.repository_id);
    const claim = input.version === undefined
      ? await this.currentClaim(input.repository_id, input.role)
      : await this.deps.graph.getNode(tufMetadataUrn(input.repository_id, input.role, input.version));
    if (!claim || claim.entity_type !== 'TUF_METADATA') {
      throw new RegistryCoreError('TUF_METADATA_NOT_FOUND', 'TUF metadata version was not found.');
    }
    const loaded = await this.loadClaimDocument(claim);
    return { bytes: loaded.bytes, text: loaded.text, details: loaded.details };
  }

  async getTargetBytes(input: { repository_id: string; target_path: string }): Promise<TufTargetBytes> {
    this.assertEnabled();
    this.assertRepositoryId(input.repository_id);
    const targets = await this.verifiedTargets(input.repository_id);
    if (targets.parsed.role !== 'targets') throw new RegistryCoreError('TUF_STATE_INVALID', 'Current targets claim has the wrong role.');
    if (!Object.prototype.hasOwnProperty.call(targets.parsed.signed.targets, input.target_path)) {
      throw new RegistryCoreError('TUF_TARGET_NOT_FOUND', 'Target path is not present in current targets metadata.');
    }
    return await this.loadTargetBytes(targets.parsed.signed.targets[input.target_path]);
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
    if (!Object.prototype.hasOwnProperty.call(targets.parsed.signed.targets, input.target_path)) {
      throw new RegistryCoreError('TUF_TARGET_NOT_FOUND', 'Target path is not present in current targets metadata.');
    }
    const record = targets.parsed.signed.targets[input.target_path];
    if (!record) throw new RegistryCoreError('TUF_TARGET_NOT_FOUND', 'Target path is not present in current targets metadata.');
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
      targets_version: targets.details.version,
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
    const artifact = await this.deps.cas.put({
      bytes,
      media_type: 'application/json',
      original_path: `tuf/${input.repository_id}/${parsed.role}-v${parsed.signed.version}.json`,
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
      },
    });
    const repository = await this.ensureRepository(input.repository_id, input);
    if (!repository) throw new RegistryCoreError('TUF_STATE_INVALID', 'Failed to create TUF repository.');
    const claim: GraphNode = {
      urn: tufMetadataUrn(input.repository_id, parsed.role, parsed.signed.version),
      entity_type: 'TUF_METADATA',
      properties: {
        repository_id: input.repository_id,
        role: parsed.role,
        version: parsed.signed.version,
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

  private async verifiedRoot(repositoryId: string) {
    const claim = await this.currentClaim(repositoryId, 'root');
    if (!claim) throw new RegistryCoreError('TUF_REPOSITORY_NOT_BOOTSTRAPPED', 'Repository has no accepted bootstrap root.');
    const loaded = await this.loadClaimDocument(claim);
    if (loaded.parsed.role !== 'root') throw new RegistryCoreError('TUF_STATE_INVALID', 'Current root claim has the wrong role.');
    const verdict = verifyTufThreshold(loaded.parsed.envelope, loaded.parsed.signed, loaded.parsed.signed.roles.root, 'root');
    this.assertThreshold(verdict);
    if (this.expiryMs(loaded.parsed.signed.expires) <= this.nowMs()) {
      throw new RegistryCoreError('TUF_ROOT_EXPIRED', 'The current root metadata is expired.');
    }
    return { ...loaded, verdict };
  }

  private async verifiedTargets(repositoryId: string) {
    const root = await this.verifiedRoot(repositoryId);
    const targets = await this.loadVerifiedTargetsForRoot(root);
    const hasSnapshotRoles = Boolean(
      root.parsed.role === 'root' &&
      root.parsed.signed.roles.snapshot &&
      root.parsed.signed.roles.timestamp,
    );
    if (!hasSnapshotRoles) return targets;
    const snapshot = await this.loadVerifiedSnapshotForRoot(root, targets);
    const timestamp = await this.loadVerifiedTimestampForRoot(root, snapshot);
    return { ...targets, root, snapshot, timestamp };
  }

  private async loadVerifiedTargetsForRoot(
    root: Awaited<ReturnType<TufMetadataService['verifiedRoot']>>,
  ) {
    if (root.parsed.role !== 'root') throw new RegistryCoreError('TUF_STATE_INVALID', 'Current root claim has the wrong role.');
    const claim = await this.currentClaim(root.details.repository_id, 'targets');
    if (!claim) throw new RegistryCoreError('TUF_METADATA_NOT_FOUND', 'Targets metadata was not found.');
    const loaded = await this.loadClaimDocument(claim);
    if (loaded.parsed.role !== 'targets') throw new RegistryCoreError('TUF_STATE_INVALID', 'Current targets claim has the wrong role.');
    if (
      loaded.parsed.signed.signet.root_version !== root.details.version ||
      loaded.parsed.signed.signet.root_sha256 !== root.details.document_sha256
    ) {
      throw new RegistryCoreError('TUF_TARGETS_ROOT_MISMATCH', 'Current targets metadata is not bound to the current root.');
    }
    const verdict = verifyTufThreshold(
      loaded.parsed.envelope,
      loaded.parsed.signed,
      root.parsed.signed.roles.targets,
      'targets',
      root.parsed.signed.keys,
    );
    this.assertThreshold(verdict);
    if (this.expiryMs(loaded.parsed.signed.expires) <= this.nowMs()) {
      throw new RegistryCoreError('TUF_METADATA_EXPIRED', 'The current targets metadata is expired.');
    }
    return { ...loaded, verdict, root };
  }

  private async loadVerifiedSnapshotForRoot(
    root: Awaited<ReturnType<TufMetadataService['verifiedRoot']>>,
    verifiedTargets?: Awaited<ReturnType<TufMetadataService['loadVerifiedTargetsForRoot']>>,
  ) {
    if (root.parsed.role !== 'root') throw new RegistryCoreError('TUF_STATE_INVALID', 'Current root claim has the wrong role.');
    const snapshotRole = root.parsed.signed.roles.snapshot;
    if (!snapshotRole || !root.parsed.signed.roles.timestamp) {
      throw new RegistryCoreError('TUF_SNAPSHOT_ROLE_NOT_CONFIGURED', 'Current root does not configure snapshot and timestamp roles.');
    }
    const targets = verifiedTargets ?? await this.loadVerifiedTargetsForRoot(root);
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
    const verdict = verifyTufThreshold(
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
    const meta = loaded.parsed.signed.meta['targets.json'];
    if (
      meta.version !== targets.details.version ||
      meta.length !== targets.details.length ||
      meta.hashes.sha256 !== targets.details.document_sha256
    ) {
      throw new RegistryCoreError('TUF_SNAPSHOT_TARGETS_MISMATCH', 'Current snapshot metadata is not bound to the current targets metadata.');
    }
    return { ...loaded, verdict, root, targets };
  }

  private async loadVerifiedTimestampForRoot(
    root: Awaited<ReturnType<TufMetadataService['verifiedRoot']>>,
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
    const verdict = verifyTufThreshold(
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
    if (
      (role !== 'root' && role !== 'targets' && role !== 'snapshot' && role !== 'timestamp') ||
      typeof version !== 'number' ||
      !Number.isSafeInteger(version)
    ) {
      throw new RegistryCoreError('TUF_STATE_INVALID', 'TUF metadata claim is malformed.');
    }
    const artifact = await this.readCas(documentSha, 'TUF_METADATA_NOT_FOUND');
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(artifact.bytes);
    const parsed = parseTufMetadataDocument(text, repositoryId, role);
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

  private async currentClaim(repositoryId: string, role: TufRole): Promise<GraphNode | null> {
    const claims = (await this.deps.graph.listNodesByType('TUF_METADATA'))
      .filter((node) => node.entity_type === 'TUF_METADATA' && node.properties['repository_id'] === repositoryId && node.properties['role'] === role)
      .sort((left, right) => this.claimVersion(right) - this.claimVersion(left));
    return claims[0] ?? null;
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
      ...(claim.properties['root_version'] !== undefined ? { root_version: numericProp(claim, 'root_version') } : {}),
      ...(claim.properties['root_sha256'] !== undefined ? { root_sha256: stringProp(claim, 'root_sha256') } : {}),
    };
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
