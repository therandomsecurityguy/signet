import type { ArtifactStore } from '../../domain/signet/db/graph/freeform/registry/artifact-store.js';
import { sha256Hex } from '../../domain/signet/db/graph/freeform/registry/artifact-store.js';
import type { GraphNode, GraphStore } from '../../domain/signet/db/graph/freeform/registry/graph-store.js';
import {
  agentUrn,
  artifactUrn,
  skillUrn,
  tufMetadataUrn,
  tufRepositoryUrn,
  tufRevocationUrn,
} from '../../domain/signet/db/graph/freeform/registry/urn.js';
import { effectiveNamespaceId } from '../../domain/signet/db/graph/freeform/registry/namespaces.js';
import { RegistryCoreError } from '../errors/registry-core-error.js';
import type { RegistryService } from '../ports/registry-service.js';
import {
  TUF_PROFILE,
  TUF_ROLES,
  TUF_SPEC_VERSION,
  type ParsedTufMetadata,
  type TufDelegatedTargetsStatus,
  type TufDelegationRole,
  type TufDelegations,
  type TufEnvelope,
  type TufKey,
  type TufMetaFileEntry,
  type TufMetadataDetails,
  type TufRepositoryStatus,
  type TufRole,
  type TufRoleDefinition,
  type TufRootSigned,
  type TufSignetTarget,
  type TufTarget,
  type TufTargetsSigned,
  type TufTargetVerification,
  type TufThresholdVerdict,
  type TufTimestampSigned,
  type TufExpiryPosture,
} from '../ports/tuf-metadata.js';
import {
  TUF_SIGNER_PROTOCOL,
  type TufSigner,
  type TufSignerResponse,
} from '../ports/tuf-signer.js';
import { parseTufSignerResponse } from './tuf-http-signer.js';
import { canonicalJsonString } from './canonical-json.js';
import {
  TUF_METADATA_LIMITS,
  assessTufExternalUpdaterCompatibility,
  assertTufTargetPath,
  decodeTufMetadataBytes,
  isValidTufDelegatedRoleName,
  parseTufMetadataBytes,
  parseTufMetadataDocument,
  tufConsistentTargetFilename,
  tufDelegationMatchesPath,
  tufRootMirrorsRoleDefinition,
} from './tuf-metadata-format.js';
import { computeStandardTufKeyId, verifyTufThreshold } from './tuf-metadata-verifier.js';

const REPOSITORY_ID_PATTERN = /^[a-z][a-z0-9-]{2,62}$/;

export type TufTimestampRenewalConfig = {
  default_lifetime_seconds?: number;
  max_lifetime_seconds?: number;
  expiring_within_seconds?: number;
};

export type TufMetadataServiceConfig = {
  enabled: boolean;
  bootstrap_root_sha256: Readonly<Record<string, string>>;
  /** Require every role threshold to be met by valid ML-DSA-44/65/87 signatures alone (default true). */
  require_pqc?: boolean;
  now?: () => Date;
  /** Optional external signer/key-custody seam. Disabled when omitted. */
  signer?: TufSigner;
  /** Bounded online timestamp renewal configuration. */
  timestamp_renewal?: TufTimestampRenewalConfig;
};

export type TufRevocationAuthority = {
  can_revoke_skill: boolean;
  can_revoke_agent: boolean;
  namespace_enforcement: boolean;
  allowed_namespaces: readonly string[];
};

export type TufSubmitInput = {
  repository_id: string;
  /** Exact request bytes, retained for bootstrap pinning and immutable CAS storage. */
  document: Uint8Array;
  actor: string;
  request_id: string;
  /** Set only for delegated targets submissions. */
  role_name?: string;
  /**
   * Request-local lifecycle revocation capabilities. Automatic target-removal
   * revocation is refused before metadata acceptance unless the submitter may
   * revoke every affected publication in its entity scope and namespace.
   */
  revocation_authority?: TufRevocationAuthority;
};

export type TufMetadataAccepted = {
  details: TufMetadataDetails;
  created: boolean;
  revoked_publications?: string[];
};

export type TufTimestampRenewalInput = {
  repository_id: string;
  actor: string;
  request_id: string;
  min_remaining_seconds?: number;
  lifetime_seconds?: number;
};

export type TufTimestampRenewalResult = {
  repository_id: string;
  renewed: boolean;
  skipped: boolean;
  created?: boolean;
  reason: 'renewed' | 'replayed' | 'timestamp_fresh';
  details: TufMetadataDetails;
  previous_version: number | null;
  version: number;
  expires: string;
  root_version: number;
  root_sha256: string;
  snapshot_version: number;
  snapshot_sha256: string;
  requested_lifetime_seconds?: number;
  lifetime_seconds: number;
  max_lifetime_seconds: number;
  clamped_by_root: boolean;
  clamped_by_snapshot: boolean;
  remaining_seconds?: number;
  signer?: {
    request_id: string;
    key_refs: string[];
    algorithms: string[];
    signed_at?: string;
    valid_signature_count: number;
    threshold: number;
  };
};

/**
 * A TUF write failure with an explicit acceptance boundary, so the API can
 * audit post-accept revocation failures as accepted (not denied) mutations.
 */
export class TufAutoRevocationError extends RegistryCoreError {
  constructor(
    code: string,
    message: string,
    readonly metadata_accepted: boolean,
  ) {
    super(code, message);
    this.name = 'TufAutoRevocationError';
  }
}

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
  delegation_keys: Record<string, TufKey>;
  parent_role: string;
  loaded: LoadedTargetsMetadata;
  verdict: TufThresholdVerdict;
};

type ResolvedTufTarget = {
  record: TufTarget;
  targets_role: string;
  targets_version: number;
};

type ReachabilityTargetsDocument = {
  envelope: TufEnvelope<TufTargetsSigned>;
  signed: TufTargetsSigned;
};

type ReachabilityDelegatedRole = {
  signed: TufTargetsSigned;
  delegation: TufDelegationRole;
};

type ReachabilitySnapshot = {
  topLevel: TufTargetsSigned;
  roles: Map<string, ReachabilityDelegatedRole | null>;
  candidatePaths: Set<string>;
};

type TufRevocationOutcome = 'revoked' | 'already_revoked' | 'skipped';

export class TufMetadataService {
  private readonly timestampRenewalConfig: Required<TufTimestampRenewalConfig>;

  constructor(
    private readonly deps: {
      graph: GraphStore;
      cas: ArtifactStore;
      registry: RegistryService;
      config: TufMetadataServiceConfig;
    },
  ) {
    const raw = deps.config.timestamp_renewal ?? {};
    const maxLifetime = raw.max_lifetime_seconds ?? 7 * 24 * 60 * 60;
    const defaultLifetime =
      raw.default_lifetime_seconds ?? Math.min(24 * 60 * 60, maxLifetime);
    const expiringWithin = raw.expiring_within_seconds ?? 24 * 60 * 60;
    for (const [name, value, min] of [
      ['max_lifetime_seconds', maxLifetime, 1],
      ['default_lifetime_seconds', defaultLifetime, 1],
      ['expiring_within_seconds', expiringWithin, 1],
    ] as const) {
      if (
        !Number.isSafeInteger(value) ||
        value < min ||
        value > 31_536_000
      ) {
        throw new Error(`Invalid TUF timestamp renewal ${name}.`);
      }
    }
    if (defaultLifetime > maxLifetime) {
      throw new Error(
        'TUF timestamp default_lifetime_seconds cannot exceed max_lifetime_seconds.',
      );
    }
    this.timestampRenewalConfig = {
      default_lifetime_seconds: defaultLifetime,
      max_lifetime_seconds: maxLifetime,
      expiring_within_seconds: expiringWithin,
    };
  }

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
        await this.drainPendingAutoRevocations(input.repository_id, { accepted: true });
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
      await this.drainPendingAutoRevocations(input.repository_id, { accepted: true });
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
    await this.drainPendingAutoRevocations(input.repository_id, { accepted: false });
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
    const verifiedRoot: LoadedRootMetadata = { ...root, parsed: root.parsed, verdict: rootVerdict };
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
    let previousTargets: ReachabilityTargetsDocument | null = null;
    if (current) {
      const replay = this.replayIfIdentical(current, parsed.signed.version, sha256Hex(bytes));
      if (replay) {
        await this.drainPendingAutoRevocations(input.repository_id, { accepted: true });
        const loaded = await this.loadClaimDocument(current);
        const revoked = await this.completedAutoRevocations(current);
        return {
          details: loaded.details,
          created: false,
          ...(revoked.length > 0 ? { revoked_publications: revoked } : {}),
        };
      }
      if (parsed.signed.version !== this.claimVersion(current) + 1) {
        throw new RegistryCoreError('TUF_VERSION_ROLLBACK', 'Targets versions must advance by exactly one.');
      }
      previousTargets = await this.loadTargetsDocumentStrict(current);
    }

    for (const targetPath of Object.keys(parsed.signed.targets)) {
      await this.assertPublicationBinding(input.repository_id, parsed.signed.targets[targetPath]!);
    }
    const beforeRoot = previousTargets
      ? await this.rootForTargetsReachability(
          input.repository_id,
          verifiedRoot,
          previousTargets.signed,
        )
      : null;
    const beforePublications = previousTargets && beforeRoot
      ? await this.reachablePublicationsForState({
          root: beforeRoot,
          topLevel: previousTargets,
          requireValidTopLevel: false,
        })
      : new Set<string>();
    const afterPublications = await this.reachablePublicationsForState({
      root: verifiedRoot,
      topLevel: { envelope: parsed.envelope, signed: parsed.signed },
      requireValidTopLevel: true,
    });
    const removed = [...beforePublications]
      .filter((publicationUrn) => !afterPublications.has(publicationUrn))
      .sort();
    const authorizedRemovals = await this.authorizeRemovedTargetPublications(input, removed);
    await this.drainPendingAutoRevocations(input.repository_id, { accepted: false });

    const accepted = await this.accept(
      input,
      parsed,
      bytes,
      targetsVerdict,
      {
        root_version: root.parsed.signed.version,
        root_sha256: root.details.document_sha256,
      },
      authorizedRemovals.length > 0 ? { auto_revoke_publications: authorizedRemovals } : undefined,
    );
    let revokedResponse: string[];
    try {
      if (authorizedRemovals.length > 0) {
        await this.drainPendingAutoRevocations(input.repository_id, { accepted: true });
      }
      revokedResponse = await this.completedAutoRevocationsForUrn(
        input.repository_id,
        tufMetadataUrn(input.repository_id, 'targets', parsed.signed.version),
        authorizedRemovals,
      );
    } catch (err) {
      if (err instanceof TufAutoRevocationError && err.metadata_accepted) throw err;
      throw this.postAcceptAutoRevocationError(err);
    }
    return {
      ...accepted,
      ...(revokedResponse.length > 0 ? { revoked_publications: revokedResponse } : {}),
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
    const mirrorsRole = tufRootMirrorsRoleDefinition(root.parsed.signed);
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
        await this.drainPendingAutoRevocations(input.repository_id, { accepted: true });
        const loaded = await this.loadClaimDocument(current);
        return { details: loaded.details, created: false };
      }
      if (parsed.signed.version !== this.claimVersion(current) + 1) {
        throw new RegistryCoreError('TUF_VERSION_ROLLBACK', 'Mirrors versions must advance by exactly one.');
      }
    }
    await this.drainPendingAutoRevocations(input.repository_id, { accepted: false });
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
    let previousDelegated: ReachabilityTargetsDocument | null = null;
    if (current) {
      const replay = this.replayIfIdentical(current, parsed.signed.version, sha256Hex(bytes));
      if (replay) {
        await this.drainPendingAutoRevocations(input.repository_id, { accepted: true });
        const loaded = await this.loadClaimDocument(current);
        const revoked = await this.completedAutoRevocations(current);
        return {
          details: loaded.details,
          created: false,
          ...(revoked.length > 0 ? { revoked_publications: revoked } : {}),
        };
      }
      if (parsed.signed.version !== this.claimVersion(current) + 1) {
        throw new RegistryCoreError('TUF_VERSION_ROLLBACK', 'Delegated targets versions must advance by exactly one.');
      }
      previousDelegated = await this.loadTargetsDocumentStrict(current);
    }

    for (const targetPath of Object.keys(parsed.signed.targets)) {
      await this.assertPublicationBinding(input.repository_id, parsed.signed.targets[targetPath]!);
    }
    const topLevel: ReachabilityTargetsDocument = {
      envelope: targets.parsed.envelope,
      signed: targets.parsed.signed,
    };
    const beforePublications = await this.reachablePublicationsForState({
      root,
      topLevel,
      ...(previousDelegated
        ? { overrides: new Map([[input.role_name, previousDelegated]]) }
        : {}),
      requireValidTopLevel: true,
    });
    const afterPublications = await this.reachablePublicationsForState({
      root,
      topLevel,
      overrides: new Map([[input.role_name, {
        envelope: parsed.envelope,
        signed: parsed.signed,
      }]]),
      requireValidTopLevel: true,
    });
    const removed = [...beforePublications]
      .filter((publicationUrn) => !afterPublications.has(publicationUrn))
      .sort();
    const authorizedRemovals = await this.authorizeRemovedTargetPublications(input, removed);
    await this.drainPendingAutoRevocations(input.repository_id, { accepted: false });

    const accepted = await this.accept(
      { ...input, role_name: input.role_name },
      parsed,
      bytes,
      verdict,
      {
        root_version: root.details.version,
        root_sha256: root.details.document_sha256,
      },
      authorizedRemovals.length > 0 ? { auto_revoke_publications: authorizedRemovals } : undefined,
    );
    let revokedResponse: string[];
    try {
      if (authorizedRemovals.length > 0) {
        await this.drainPendingAutoRevocations(input.repository_id, { accepted: true });
      }
      revokedResponse = await this.completedAutoRevocationsForUrn(
        input.repository_id,
        tufMetadataUrn(input.repository_id, 'targets', parsed.signed.version, input.role_name),
        authorizedRemovals,
      );
    } catch (err) {
      if (err instanceof TufAutoRevocationError && err.metadata_accepted) throw err;
      throw this.postAcceptAutoRevocationError(err);
    }
    return {
      ...accepted,
      ...(revokedResponse.length > 0 ? { revoked_publications: revokedResponse } : {}),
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
        await this.drainPendingAutoRevocations(input.repository_id, { accepted: true });
        const loaded = await this.loadClaimDocument(current);
        return { details: loaded.details, created: false };
      }
      if (parsed.signed.version !== this.claimVersion(current) + 1) {
        throw new RegistryCoreError('TUF_VERSION_ROLLBACK', 'Snapshot versions must advance by exactly one.');
      }
    }
    await this.drainPendingAutoRevocations(input.repository_id, { accepted: false });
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
        await this.drainPendingAutoRevocations(input.repository_id, { accepted: true });
        const loaded = await this.loadClaimDocument(current);
        return { details: loaded.details, created: false };
      }
      if (parsed.signed.version !== this.claimVersion(current) + 1) {
        throw new RegistryCoreError('TUF_VERSION_ROLLBACK', 'Timestamp versions must advance by exactly one.');
      }
    }
    await this.drainPendingAutoRevocations(input.repository_id, { accepted: false });
    return await this.accept(input, parsed, bytes, verdict, {
      root_version: root.details.version,
      root_sha256: root.details.document_sha256,
    });
  }

  async renewTimestamp(
    input: TufTimestampRenewalInput,
  ): Promise<TufTimestampRenewalResult> {
    this.assertEnabled();
    this.assertRepositoryId(input.repository_id);
    const minRemaining = input.min_remaining_seconds;
    if (
      minRemaining !== undefined &&
      (typeof minRemaining !== 'number' ||
        !Number.isSafeInteger(minRemaining) ||
        minRemaining < 0 ||
        minRemaining > 31_536_000)
    ) {
      throw new RegistryCoreError(
        'TUF_TIMESTAMP_RENEWAL_INVALID',
        'min_remaining_seconds must be an integer between 0 and 31536000.',
      );
    }
    const lifetimeSeconds =
      input.lifetime_seconds ?? this.timestampRenewalConfig.default_lifetime_seconds;
    if (
      typeof lifetimeSeconds !== 'number' ||
      !Number.isSafeInteger(lifetimeSeconds) ||
      lifetimeSeconds < 1 ||
      lifetimeSeconds > this.timestampRenewalConfig.max_lifetime_seconds
    ) {
      throw new RegistryCoreError(
        'TUF_TIMESTAMP_RENEWAL_INVALID',
        `lifetime_seconds must be an integer between 1 and ${this.timestampRenewalConfig.max_lifetime_seconds}.`,
      );
    }
    const signer = this.deps.config.signer;
    if (!signer) {
      throw new RegistryCoreError(
        'TUF_SIGNER_NOT_CONFIGURED',
        'No external TUF signer is configured for online timestamp renewal.',
      );
    }

    const root = await this.verifiedRoot(input.repository_id);
    const timestampRole = root.parsed.signed.roles.timestamp;
    if (!timestampRole) {
      throw new RegistryCoreError(
        'TUF_TIMESTAMP_ROLE_NOT_CONFIGURED',
        'Current root does not configure a timestamp role.',
      );
    }
    const snapshot = await this.loadVerifiedSnapshotForRoot(root);
    const now = this.nowMs();
    const nowSec = Math.floor(now / 1000) * 1000;
    const snapshotExpiryMs = this.expiryMs(snapshot.parsed.signed.expires);
    const rootExpiryMs = this.expiryMs(root.parsed.signed.expires);

    let currentVersion = 0;
    let currentExpiryMs: number | null = null;
    let currentDetails: TufMetadataDetails | undefined;
    const currentClaim = await this.currentClaim(input.repository_id, 'timestamp');
    if (currentClaim) {
      const loaded = await this.loadClaimDocument(currentClaim);
      if (loaded.parsed.role !== 'timestamp') {
        throw new RegistryCoreError(
          'TUF_STATE_INVALID',
          'Current timestamp claim has the wrong role.',
        );
      }
      if (
        loaded.parsed.signed.signet.root_version !== root.details.version ||
        loaded.parsed.signed.signet.root_sha256 !== root.details.document_sha256
      ) {
        throw new RegistryCoreError(
          'TUF_TIMESTAMP_ROOT_MISMATCH',
          'Current timestamp metadata is not bound to the current root.',
        );
      }
      const verdict = this.verifyThreshold(
        loaded.parsed.envelope,
        loaded.parsed.signed,
        timestampRole,
        'timestamp',
        root.parsed.signed.keys,
      );
      this.assertThreshold(verdict);
      currentExpiryMs = this.expiryMs(loaded.parsed.signed.expires);
      if (currentExpiryMs > rootExpiryMs) {
        throw new RegistryCoreError(
          'TUF_TIMESTAMP_EXPIRY_INVALID',
          'Current timestamp metadata outlives its signing root.',
        );
      }
      if (currentExpiryMs > snapshotExpiryMs) {
        throw new RegistryCoreError(
          'TUF_TIMESTAMP_EXPIRY_INVALID',
          'Current timestamp metadata outlives its bound snapshot.',
        );
      }
      const meta = loaded.parsed.signed.meta['snapshot.json'];
      if (
        meta.version !== snapshot.details.version ||
        meta.length !== snapshot.details.length ||
        meta.hashes.sha256 !== snapshot.details.document_sha256
      ) {
        throw new RegistryCoreError(
          'TUF_TIMESTAMP_SNAPSHOT_MISMATCH',
          'Current timestamp metadata is not bound to the current snapshot metadata.',
        );
      }
      currentVersion = loaded.parsed.signed.version;
      currentDetails = this.claimDetails(currentClaim);
      const remainingMs = currentExpiryMs - now;
      if (
        minRemaining !== undefined &&
        remainingMs >= minRemaining * 1000
      ) {
        return {
          repository_id: input.repository_id,
          renewed: false,
          skipped: true,
          reason: 'timestamp_fresh',
          details: currentDetails,
          previous_version: currentVersion,
          version: currentVersion,
          expires: currentDetails.expires,
          root_version: root.details.version,
          root_sha256: root.details.document_sha256,
          snapshot_version: snapshot.details.version,
          snapshot_sha256: snapshot.details.document_sha256,
          ...(input.lifetime_seconds !== undefined
            ? { requested_lifetime_seconds: input.lifetime_seconds }
            : {}),
          lifetime_seconds: lifetimeSeconds,
          max_lifetime_seconds: this.timestampRenewalConfig.max_lifetime_seconds,
          clamped_by_root: false,
          clamped_by_snapshot: false,
          remaining_seconds: Math.max(0, Math.floor(remainingMs / 1000)),
        };
      }
    }

    const nextVersion = currentVersion + 1;
    if (!Number.isSafeInteger(nextVersion) || nextVersion > 2_147_483_647) {
      throw new RegistryCoreError(
        'TUF_TIMESTAMP_RENEWAL_INVALID',
        'Timestamp metadata version limit reached.',
      );
    }
    const desiredExpiryMs = nowSec + lifetimeSeconds * 1000;
    const clampedBySnapshot = desiredExpiryMs > snapshotExpiryMs;
    const clampedByRoot = desiredExpiryMs > rootExpiryMs;
    let expiryMs = Math.min(desiredExpiryMs, snapshotExpiryMs, rootExpiryMs);
    if (currentExpiryMs !== null && expiryMs < currentExpiryMs) {
      expiryMs = currentExpiryMs;
    }
    if (!Number.isFinite(expiryMs) || expiryMs <= now) {
      throw new RegistryCoreError(
        'TUF_TIMESTAMP_RENEWAL_BLOCKED',
        'No future timestamp validity window remains before snapshot/root expiry.',
      );
    }
    const expires = new Date(expiryMs).toISOString().replace(/\.\d{3}Z$/, 'Z');
    const signed: TufTimestampSigned = {
      _type: 'timestamp',
      spec_version: TUF_SPEC_VERSION,
      version: nextVersion,
      expires,
      meta: {
        'snapshot.json': {
          version: snapshot.details.version,
          length: snapshot.details.length,
          hashes: { sha256: snapshot.details.document_sha256 },
        },
      },
      signet: {
        profile: TUF_PROFILE,
        repository_id: input.repository_id,
        root_version: root.details.version,
        root_sha256: root.details.document_sha256,
      },
    };
    const signedBytes = Buffer.from(canonicalJsonString(signed), 'utf8');
    const signedSha256 = sha256Hex(signedBytes);
    const keyids = [...timestampRole.keyids].sort();
    const signerRequestId = `tuf-timestamp-${sha256Hex(
      Buffer.from(
        canonicalJsonString({
          protocol: TUF_SIGNER_PROTOCOL,
          repository_id: input.repository_id,
          role: 'timestamp',
          signed_sha256: signedSha256,
          expires,
          keyids,
        }),
        'utf8',
      ),
    ).slice(0, 40)}`;
    const signerRequest = {
      protocol: TUF_SIGNER_PROTOCOL,
      request_id: signerRequestId,
      repository_id: input.repository_id,
      role: 'timestamp' as const,
      signed: signed as unknown as Record<string, unknown>,
      signed_sha256: signedSha256,
      expires,
      keyids,
      threshold: timestampRole.threshold,
      require_pqc: this.deps.config.require_pqc !== false,
    };
    let rawResponse: TufSignerResponse;
    try {
      rawResponse = await signer.sign(signerRequest);
    } catch (error) {
      if (error instanceof RegistryCoreError) throw error;
      throw new RegistryCoreError(
        'TUF_SIGNER_UNAVAILABLE',
        'TUF signer request failed.',
      );
    }
    const response = parseTufSignerResponse(rawResponse, signerRequestId);
    const signatures = [...response.signatures].sort((left, right) =>
      left.keyid < right.keyid ? -1 : left.keyid > right.keyid ? 1 : 0,
    );
    const documentBytes = Buffer.from(
      canonicalJsonString({ signed, signatures }),
      'utf8',
    );
    if (documentBytes.byteLength > TUF_METADATA_LIMITS.max_document_bytes) {
      throw new RegistryCoreError(
        'TUF_DOCUMENT_TOO_LARGE',
        'TUF metadata document exceeds the size limit.',
      );
    }
    const accepted = await this.submitTimestamp({
      repository_id: input.repository_id,
      document: new Uint8Array(documentBytes),
      actor: input.actor,
      request_id: input.request_id,
    });
    return {
      repository_id: input.repository_id,
      renewed: true,
      skipped: false,
      created: accepted.created,
      reason: accepted.created ? 'renewed' : 'replayed',
      details: accepted.details,
      previous_version: currentVersion > 0 ? currentVersion : null,
      version: nextVersion,
      expires,
      root_version: root.details.version,
      root_sha256: root.details.document_sha256,
      snapshot_version: snapshot.details.version,
      snapshot_sha256: snapshot.details.document_sha256,
      ...(input.lifetime_seconds !== undefined
        ? { requested_lifetime_seconds: input.lifetime_seconds }
        : {}),
      lifetime_seconds: lifetimeSeconds,
      max_lifetime_seconds: this.timestampRenewalConfig.max_lifetime_seconds,
      clamped_by_root: clampedByRoot,
      clamped_by_snapshot: clampedBySnapshot,
      remaining_seconds: Math.max(0, Math.floor((expiryMs - now) / 1000)),
      signer: {
        request_id: response.request_id,
        key_refs: response.signer?.key_refs ?? [],
        algorithms: response.signer?.algorithms ?? [],
        ...(response.signer?.signed_at !== undefined
          ? { signed_at: response.signer.signed_at }
          : {}),
        valid_signature_count: accepted.details.valid_signature_count,
        threshold: accepted.details.threshold,
      },
    };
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
    const nowMs = this.nowMs();
    const expiryPosture: NonNullable<TufRepositoryStatus['expiry_posture']> = {};
    const timestampPosture = this.expiryPostureForClaim(timestampClaim, nowMs);
    if (timestampPosture) expiryPosture.timestamp = timestampPosture;
    const snapshotPosture = this.expiryPostureForClaim(snapshotClaim, nowMs);
    if (snapshotPosture) expiryPosture.snapshot = snapshotPosture;
    const expiryPostureField =
      Object.keys(expiryPosture).length > 0
        ? { expiry_posture: expiryPosture }
        : {};
    let rootValid = false;
    let targetsValid = false;
    let snapshotValid = false;
    let timestampValid = false;
    let mirrorsValid = false;
    let standardCanonicalCompatible = true;
    let consistentSnapshot = false;
    let rootSignedForCompatibility: TufRootSigned | null = null;
    const compatibilityKeys: TufKey[] = [];
    const validDelegated = new Set<string>();
    if (rootClaim) {
      const rootDetails = this.claimDetails(rootClaim);
      try {
        const parsedRoot = await this.loadClaimDocument(rootClaim);
        if (parsedRoot.parsed.role === 'root') {
          consistentSnapshot = parsedRoot.parsed.signed.consistent_snapshot === true;
          rootSignedForCompatibility = parsedRoot.parsed.signed;
          compatibilityKeys.push(...Object.values(parsedRoot.parsed.signed.keys));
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
        if (root.parsed.role === 'root') {
          rootSignedForCompatibility = root.parsed.signed;
          if (
            !this.isStandardCanonicalThreshold(
              root.parsed.envelope,
              root.parsed.signed,
              root.parsed.signed.roles.root,
              'root',
              root.parsed.signed.keys,
            ) ||
            !this.hasStandardKeyIds(root.parsed.signed.keys)
          ) {
            standardCanonicalCompatible = false;
          }
        }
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
            if (
              !this.isStandardCanonicalThreshold(
                targets.parsed.envelope,
                targets.parsed.signed,
                root.parsed.signed.roles.targets,
                'targets',
                root.parsed.signed.keys,
              )
            ) {
              standardCanonicalCompatible = false;
            }
            if (targets.parsed.signed.delegations) {
              compatibilityKeys.push(...Object.values(targets.parsed.signed.delegations.keys));
              if (!this.hasStandardKeyIds(targets.parsed.signed.delegations.keys)) {
                standardCanonicalCompatible = false;
              }
            }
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
              for (const delegated of delegatedGraph.values()) {
                if (
                  !this.isStandardCanonicalThreshold(
                    delegated.loaded.parsed.envelope,
                    delegated.loaded.parsed.signed,
                    delegated.delegation,
                    'targets',
                    delegated.delegation_keys,
                  )
                ) {
                  standardCanonicalCompatible = false;
                }
                if (delegated.loaded.parsed.role === 'targets' && delegated.loaded.parsed.signed.delegations) {
                  compatibilityKeys.push(...Object.values(delegated.loaded.parsed.signed.delegations.keys));
                  if (!this.hasStandardKeyIds(delegated.loaded.parsed.signed.delegations.keys)) {
                    standardCanonicalCompatible = false;
                  }
                }
              }
            } catch {
              targetsValid = false;
              delegatedGraph = null;
            }
          }
        }
        if (
          mirrorsClaim &&
          root.parsed.role === 'root' &&
          tufRootMirrorsRoleDefinition(root.parsed.signed)
        ) {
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
            if (
              !this.isStandardCanonicalThreshold(
                snapshot.parsed.envelope,
                snapshot.parsed.signed,
                root.parsed.signed.roles.snapshot!,
                'snapshot',
                root.parsed.signed.keys,
              )
            ) {
              standardCanonicalCompatible = false;
            }
            if (timestampClaim) {
              try {
                const timestamp = await this.loadVerifiedTimestampForRoot(root, snapshot);
                timestampValid = true;
                if (
                  !this.isStandardCanonicalThreshold(
                    timestamp.parsed.envelope,
                    timestamp.parsed.signed,
                    root.parsed.signed.roles.timestamp!,
                    'timestamp',
                    root.parsed.signed.keys,
                  )
                ) {
                  standardCanonicalCompatible = false;
                }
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
      const externalUpdater = assessTufExternalUpdaterCompatibility({
        repository_id: repositoryId,
        consistent_snapshot: consistentSnapshot,
        root: rootSignedForCompatibility,
        keys: compatibilityKeys,
        root_valid: rootValid,
        targets_valid: targetsValid,
        snapshot_valid: snapshotValid,
        timestamp_valid: timestampValid,
        canonicalization_compatible: standardCanonicalCompatible,
      });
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
        ...expiryPostureField,
        external_updater: externalUpdater,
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
      ...expiryPostureField,
      external_updater: assessTufExternalUpdaterCompatibility({
        repository_id: repositoryId,
        consistent_snapshot: false,
        root: null,
        keys: [],
        root_valid: false,
        targets_valid: false,
        snapshot_valid: false,
        timestamp_valid: false,
        canonicalization_compatible: true,
      }),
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
    if (
      typeof filename !== 'string' ||
      filename.length === 0 ||
      filename.length > 600 ||
      filename.includes('\\') ||
      filename.includes('\0') ||
      filename.startsWith('/') ||
      filename.endsWith('/')
    ) {
      throw invalidLayoutPath();
    }
    const consistent = await this.repositoryConsistentSnapshot(input.repository_id);
    if (consistent) {
      const slash = filename.lastIndexOf('/');
      const directoryPrefix = slash === -1 ? '' : filename.slice(0, slash + 1);
      const basename = slash === -1 ? filename : filename.slice(slash + 1);
      const match = /^([0-9a-f]{64})\.(.+)$/.exec(basename);
      if (!match) {
        throw new RegistryCoreError(
          'TUF_LAYOUT_PATH_INVALID',
          'Consistent snapshot target filenames must be <sha256>.<basename> with canonical parent directories.',
        );
      }
      const expectedSha256 = match[1]!;
      const targetPath = `${directoryPrefix}${match[2]!}`;
      assertTufTargetPath(targetPath);
      if (filename !== tufConsistentTargetFilename(expectedSha256, targetPath)) {
        throw invalidLayoutPath();
      }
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
    extraProperties?: Record<string, unknown>,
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
        ...(extraProperties ?? {}),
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
    const mirrorsRole = tufRootMirrorsRoleDefinition(root.parsed.signed);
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
          delegation_keys: delegations.keys,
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

  private verifyDelegatedTargetsDocument(
    root: LoadedRootMetadata,
    parsed: Extract<ParsedTufMetadata, { role: 'targets' }>,
    roleName: string,
    roleDef: TufDelegationRole,
    delegationKeys: Record<string, TufKey>,
    parentExpires: string,
    nowMs = this.nowMs(),
  ): TufThresholdVerdict {
    this.assertTargetsRoleName(parsed, roleName);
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
    if (this.expiryMs(parsed.signed.expires) <= nowMs) {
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
    return verdict;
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
    if (loaded.details.role_name !== roleName) {
      throw new RegistryCoreError('TUF_DELEGATED_ROLE_MISMATCH', 'Delegated targets claim is stored under a different role name.');
    }
    const verdict = this.verifyDelegatedTargetsDocument(
      root,
      parsed,
      roleName,
      roleDef,
      delegationKeys,
      parentExpires,
    );
    return { loaded: { ...loaded, parsed, verdict, root }, verdict };
  }

  private isTargetsDocumentValidForReachability(input: {
    root: LoadedRootMetadata;
    document: ReachabilityTargetsDocument;
    roleDef: TufRoleDefinition;
    keys: Record<string, TufKey>;
    roleName: string | null;
    parentExpires?: string;
  }): boolean {
    const { root, document, roleName } = input;
    try {
      this.assertTargetsRoleName(document, roleName);
      if (
        document.signed.signet.root_version !== root.details.version ||
        document.signed.signet.root_sha256 !== root.details.document_sha256
      ) {
        throw new RegistryCoreError(
          roleName === null ? 'TUF_TARGETS_ROOT_MISMATCH' : 'TUF_DELEGATED_ROOT_MISMATCH',
          'TUF targets metadata is bound to a different root version or digest.',
        );
      }
      if (
        roleName === null &&
        document.signed.delegations &&
        !(root.parsed.signed.roles.snapshot && root.parsed.signed.roles.timestamp)
      ) {
        throw new RegistryCoreError(
          'TUF_SNAPSHOT_ROLE_NOT_CONFIGURED',
          'Delegated targets require a root with paired snapshot and timestamp roles.',
        );
      }
      const verdict = this.verifyThreshold(
        document.envelope,
        document.signed,
        input.roleDef,
        'targets',
        input.keys,
      );
      this.assertThreshold(verdict);
      const expiresMs = this.expiryMs(document.signed.expires);
      if (expiresMs > this.expiryMs(root.parsed.signed.expires)) {
        throw new RegistryCoreError(
          roleName === null ? 'TUF_TARGETS_EXPIRY_INVALID' : 'TUF_DELEGATED_EXPIRY_INVALID',
          'TUF targets metadata cannot outlive its signing root.',
        );
      }
      if (
        input.parentExpires !== undefined &&
        expiresMs > this.expiryMs(input.parentExpires)
      ) {
        throw new RegistryCoreError(
          'TUF_DELEGATED_EXPIRY_INVALID',
          'Delegated targets metadata cannot outlive its delegating targets metadata.',
        );
      }
      return true;
    } catch (err) {
      if (err instanceof RegistryCoreError) return false;
      throw err;
    }
  }

  private async rootForTargetsReachability(
    repositoryId: string,
    currentRoot: LoadedRootMetadata,
    signed: TufTargetsSigned,
  ): Promise<LoadedRootMetadata | null> {
    if (
      signed.signet.root_version === currentRoot.details.version &&
      signed.signet.root_sha256 === currentRoot.details.document_sha256
    ) {
      return currentRoot;
    }
    const claim = await this.deps.graph.getNode(
      tufMetadataUrn(repositoryId, 'root', signed.signet.root_version),
    );
    if (!claim || claim.entity_type !== 'TUF_METADATA') return null;
    const loaded = await this.loadClaimDocument(claim);
    if (
      loaded.parsed.role !== 'root' ||
      loaded.details.document_sha256 !== signed.signet.root_sha256
    ) {
      return null;
    }
    try {
      const verdict = this.verifyThreshold(
        loaded.parsed.envelope,
        loaded.parsed.signed,
        loaded.parsed.signed.roles.root,
        'root',
      );
      this.assertThreshold(verdict);
      return {
        ...loaded,
        parsed: loaded.parsed,
        verdict,
      };
    } catch (err) {
      if (err instanceof RegistryCoreError) return null;
      throw err;
    }
  }

  private async reachablePublicationsForState(input: {
    root: LoadedRootMetadata;
    topLevel: ReachabilityTargetsDocument;
    overrides?: ReadonlyMap<string, ReachabilityTargetsDocument>;
    requireValidTopLevel: boolean;
  }): Promise<Set<string>> {
    const { root, topLevel } = input;
    if (root.parsed.role !== 'root') {
      throw new RegistryCoreError('TUF_STATE_INVALID', 'Current root claim has the wrong role.');
    }
    if (!this.isTargetsDocumentValidForReachability({
      root,
      document: topLevel,
      roleDef: root.parsed.signed.roles.targets,
      keys: root.parsed.signed.keys,
      roleName: null,
    })) {
      if (input.requireValidTopLevel) {
        throw new RegistryCoreError(
          'TUF_STATE_INVALID',
          'Targets metadata is not valid for the current root.',
        );
      }
      return new Set();
    }

    const roles = new Map<string, ReachabilityDelegatedRole | null>();
    const candidatePaths = new Set<string>(Object.keys(topLevel.signed.targets));
    const seen = new Set<string>();
    const active = new Set<string>();
    const walk = async (
      delegations: TufDelegations | undefined,
      parentExpires: string,
      depth: number,
    ): Promise<void> => {
      if (!delegations) return;
      if (depth >= TUF_METADATA_LIMITS.max_delegation_depth) return;
      for (const roleDef of delegations.roles) {
        // Reachability is a bounded binding comparison, not graph acceptance:
        // cycles, duplicate declarations, excessive depth/role counts, and
        // unavailable roles contribute no recursive role declarations instead
        // of erasing otherwise valid top-level or sibling targets. Normal
        // reads/snapshot writes still reject structurally invalid graphs.
        if (active.has(roleDef.name)) continue;
        if (seen.has(roleDef.name)) continue;
        if (roles.size >= TUF_METADATA_LIMITS.max_delegated_roles) continue;
        let state: ReachabilityDelegatedRole | null = null;
        const override = input.overrides?.get(roleDef.name);
        if (override) {
          if (this.isTargetsDocumentValidForReachability({
            root,
            document: override,
            roleDef,
            keys: delegations.keys,
            roleName: roleDef.name,
            parentExpires,
          })) {
            state = { signed: override.signed, delegation: roleDef };
          }
        } else {
          const claim = await this.currentClaim(root.details.repository_id, 'targets', roleDef.name);
          if (claim) {
            const loaded = await this.loadClaimDocument(claim);
            if (loaded.parsed.role !== 'targets') {
              throw new RegistryCoreError('TUF_STATE_INVALID', 'Delegated targets claim has the wrong role.');
            }
            if (loaded.details.role_name !== roleDef.name) {
              throw new RegistryCoreError(
                'TUF_DELEGATED_ROLE_MISMATCH',
                'Delegated targets claim is stored under a different role name.',
              );
            }
            if (this.isTargetsDocumentValidForReachability({
              root,
              document: { envelope: loaded.parsed.envelope, signed: loaded.parsed.signed },
              roleDef,
              keys: delegations.keys,
              roleName: roleDef.name,
              parentExpires,
            })) {
              state = { signed: loaded.parsed.signed, delegation: roleDef };
            }
          }
        }
        roles.set(roleDef.name, state);
        seen.add(roleDef.name);
        if (state) {
          for (const targetPath of Object.keys(state.signed.targets)) {
            candidatePaths.add(targetPath);
          }
          active.add(roleDef.name);
          await walk(state.signed.delegations, state.signed.expires, depth + 1);
          active.delete(roleDef.name);
        }
      }
    };
    await walk(topLevel.signed.delegations, topLevel.signed.expires, 0);
    return this.publicationsFromReachabilitySnapshot({
      topLevel: topLevel.signed,
      roles,
      candidatePaths,
    });
  }

  private publicationsFromReachabilitySnapshot(
    snapshot: ReachabilitySnapshot,
  ): Set<string> {
    const resolve = (targetPath: string): TufTarget | null => {
      if (Object.prototype.hasOwnProperty.call(snapshot.topLevel.targets, targetPath)) {
        return snapshot.topLevel.targets[targetPath]!;
      }
      const visited = new Set<string>();
      const search = (
        delegations: TufDelegations | undefined,
        depth: number,
      ): TufTarget | 'terminated' | null => {
        if (!delegations) return null;
        if (depth >= TUF_METADATA_LIMITS.max_delegation_depth) return null;
        for (const roleDef of delegations.roles) {
          if (!tufDelegationMatchesPath(roleDef, targetPath)) continue;
          if (visited.has(roleDef.name)) continue;
          const role = snapshot.roles.get(roleDef.name);
          if (!role) continue;
          visited.add(roleDef.name);
          if (Object.prototype.hasOwnProperty.call(role.signed.targets, targetPath)) {
            return role.signed.targets[targetPath]!;
          }
          const nested = search(role.signed.delegations, depth + 1);
          if (nested === 'terminated') return 'terminated';
          if (nested) return nested;
          if (roleDef.terminating) return 'terminated';
        }
        return null;
      };
      const found = search(snapshot.topLevel.delegations, 0);
      return found && found !== 'terminated' ? found : null;
    };
    const publications = new Set<string>();
    for (const targetPath of [...snapshot.candidatePaths].sort()) {
      const target = resolve(targetPath);
      if (target) publications.add(target.custom.signet.publication_urn);
    }
    return publications;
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
    parsed: { signed: TufTargetsSigned },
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

  private async loadTargetsDocumentStrict(claim: GraphNode): Promise<ReachabilityTargetsDocument> {
    const loaded = await this.loadClaimDocument(claim);
    if (loaded.parsed.role !== 'targets') {
      throw new RegistryCoreError('TUF_STATE_INVALID', 'TUF targets claim has the wrong role.');
    }
    if (claim.properties['role_name'] !== undefined && loaded.details.role_name !== claim.properties['role_name']) {
      throw new RegistryCoreError('TUF_DELEGATED_ROLE_MISMATCH', 'Delegated targets claim role_name does not match its claim.');
    }
    return {
      envelope: loaded.parsed.envelope,
      signed: loaded.parsed.signed,
    };
  }

  private autoRevokePublications(claim: GraphNode): string[] {
    const raw = claim.properties['auto_revoke_publications'];
    if (raw === undefined) return [];
    if (!Array.isArray(raw) || !raw.every((entry) => typeof entry === 'string')) {
      throw new RegistryCoreError('TUF_STATE_INVALID', 'TUF metadata claim auto_revoke_publications is malformed.');
    }
    return [...new Set(raw)].sort();
  }

  private tufRevocationKey(claimUrn: string, publicationUrn: string): string {
    return sha256Hex(Buffer.from(`${claimUrn}\0${publicationUrn}`, 'utf8'));
  }

  private tufRevocationUrnFor(claim: GraphNode, publicationUrn: string): ReturnType<typeof tufRevocationUrn> {
    const repositoryId = stringProp(claim, 'repository_id');
    return tufRevocationUrn(
      repositoryId,
      this.tufRevocationKey(claim.urn, publicationUrn),
    );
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

  private async publicationVersionProperties(
    parsed: { entityType: 'SKILL_VERSION' | 'AGENT_VERSION'; logicalKey: string; version: number },
  ): Promise<Record<string, unknown> | null> {
    return parsed.entityType === 'SKILL_VERSION'
      ? (await this.deps.registry.getSkillVersion({
          skill_key: parsed.logicalKey,
          version: parsed.version,
        }))?.skill_version.properties ?? null
      : (await this.deps.registry.getAgentVersion({
          agent_key: parsed.logicalKey,
          version: parsed.version,
        }))?.agent_version.properties ?? null;
  }

  private async publicationLifecycleStatus(
    parsed: { entityType: 'SKILL_VERSION' | 'AGENT_VERSION'; logicalKey: string; version: number },
  ): Promise<string | null> {
    const properties = await this.publicationVersionProperties(parsed);
    const status = properties?.['lifecycle_status'];
    return typeof status === 'string' ? status : null;
  }

  private isRevocableLifecycleStatus(status: string | null): boolean {
    return status === 'published' || status === 'certified' || status === 'deprecated';
  }

  private async authorizeRemovedTargetPublications(
    input: TufSubmitInput,
    removed: string[],
  ): Promise<string[]> {
    const authorized: string[] = [];
    for (const publicationUrn of [...removed].sort()) {
      const parsed = this.parseTargetPublicationUrn(publicationUrn);
      if (!parsed) continue;
      const status = await this.publicationLifecycleStatus(parsed);
      if (!this.isRevocableLifecycleStatus(status)) continue;
      const authority = input.revocation_authority;
      if (!authority) {
        throw new RegistryCoreError(
          'TUF_AUTO_REVOCATION_FORBIDDEN',
          'Automatic revocation requires lifecycle revoke authority (scope and namespace) for every affected publication.',
        );
      }
      const scopeAllowed = parsed.entityType === 'SKILL_VERSION'
        ? authority.can_revoke_skill
        : authority.can_revoke_agent;
      if (!scopeAllowed) {
        throw new RegistryCoreError(
          'TUF_AUTO_REVOCATION_FORBIDDEN',
          'Automatic revocation requires lifecycle revoke scope for every affected publication type.',
        );
      }
      if (authority.namespace_enforcement) {
        const logicalUrn = parsed.entityType === 'SKILL_VERSION'
          ? skillUrn(parsed.logicalKey)
          : agentUrn(parsed.logicalKey);
        const logicalRoot = await this.deps.graph.getNode(logicalUrn);
        if (!logicalRoot) {
          throw new RegistryCoreError(
            'TUF_AUTO_REVOCATION_FORBIDDEN',
            'Automatic revocation cannot verify the publication namespace.',
          );
        }
        const namespace = effectiveNamespaceId(logicalRoot.properties);
        if (!authority.allowed_namespaces.includes(namespace)) {
          throw new RegistryCoreError(
            'TUF_AUTO_REVOCATION_FORBIDDEN',
            'Automatic revocation requires namespace write authority for every affected publication.',
          );
        }
      }
      authorized.push(publicationUrn);
    }
    return authorized.sort();
  }

  private async revokeRemovedTargetPublication(
    publicationUrn: string,
    actor: string,
    note: string,
  ): Promise<TufRevocationOutcome> {
    const parsed = this.parseTargetPublicationUrn(publicationUrn);
    if (!parsed) return 'skipped';
    let status = await this.publicationLifecycleStatus(parsed);
    if (status === 'revoked') return 'already_revoked';
    if (!this.isRevocableLifecycleStatus(status)) return 'skipped';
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
      return 'revoked';
    } catch (err) {
      if (
        err instanceof RegistryCoreError &&
        (err.code === 'SKILL_VERSION_REVOKE_CONFLICT' ||
          err.code === 'AGENT_VERSION_REVOKE_CONFLICT')
      ) {
        status = await this.publicationLifecycleStatus(parsed);
        if (status === 'revoked') return 'already_revoked';
        if (!this.isRevocableLifecycleStatus(status)) return 'skipped';
      }
      throw err;
    }
  }

  private postAcceptAutoRevocationError(err: unknown): TufAutoRevocationError {
    const detail = err instanceof RegistryCoreError ? ` (${err.code})` : '';
    return new TufAutoRevocationError(
      'TUF_AUTO_REVOCATION_FAILED',
      `TUF metadata was accepted, but automatic revocation processing failed${detail}. Pending revocations are durable; retrying this request or any later TUF write for this repository is safe and idempotent.`,
      true,
    );
  }

  private async drainPendingAutoRevocations(
    repositoryId: string,
    options: { accepted: boolean },
  ): Promise<void> {
    let firstError: unknown = null;
    let claims: GraphNode[] = [];
    try {
      claims = (await this.deps.graph.listNodesByType('TUF_METADATA'))
        .filter((node) =>
          node.entity_type === 'TUF_METADATA' &&
          node.properties['repository_id'] === repositoryId &&
          node.properties['role'] === 'targets' &&
          node.properties['auto_revoke_publications'] !== undefined,
        )
        .sort((left, right) => left.urn.localeCompare(right.urn));
    } catch (err) {
      firstError = err;
    }

    for (const claim of claims) {
      try {
        const publications = this.autoRevokePublications(claim);
        const repository = stringProp(claim, 'repository_id');
        const roleName = typeof claim.properties['role_name'] === 'string'
          ? claim.properties['role_name']
          : undefined;
        const metadataVersion = this.claimVersion(claim);
        const actor = stringProp(claim, 'actor');
        const roleLabel = roleName !== undefined ? `delegated role ${roleName}` : 'targets';
        const note = `auto-revoked: TUF target removed from repository ${repository} (${roleLabel} v${metadataVersion})`;
        for (const publicationUrn of publications) {
          try {
            const completionUrn = this.tufRevocationUrnFor(claim, publicationUrn);
            const existing = await this.deps.graph.getNode(completionUrn);
            if (existing) {
              if (existing.entity_type !== 'TUF_REVOCATION') {
                throw new RegistryCoreError('TUF_STATE_INVALID', 'TUF revocation completion node has the wrong type.');
              }
              continue;
            }
            const outcome = await this.revokeRemovedTargetPublication(publicationUrn, actor, note);
            await this.deps.graph.upsertNode({
              urn: completionUrn,
              entity_type: 'TUF_REVOCATION',
              properties: {
                repository_id: repository,
                revocation_key: this.tufRevocationKey(claim.urn, publicationUrn),
                publication_urn: publicationUrn,
                metadata_urn: claim.urn,
                role: 'targets',
                ...(roleName !== undefined ? { role_name: roleName } : {}),
                metadata_version: metadataVersion,
                actor,
                note,
                outcome,
                completed_at: this.nowIso(),
              },
            });
          } catch (err) {
            firstError ??= err;
          }
        }
      } catch (err) {
        firstError ??= err;
      }
    }

    if (firstError) {
      const code = options.accepted
        ? 'TUF_AUTO_REVOCATION_FAILED'
        : 'TUF_AUTO_REVOCATION_PENDING_FAILED';
      const detail = firstError instanceof RegistryCoreError ? ` (${firstError.code})` : '';
      throw new TufAutoRevocationError(
        code,
        options.accepted
          ? `TUF metadata was accepted, but automatic revocation of removed target publications failed${detail}. Pending revocations are durable; retrying this request or any later TUF write for this repository is safe and idempotent.`
          : `Pending automatic revocation of previously removed TUF target publications failed${detail}. No new TUF metadata was accepted; retrying any TUF write for this repository is safe and idempotent.`,
        options.accepted,
      );
    }
  }

  private async completedAutoRevocations(claim: GraphNode): Promise<string[]> {
    const publications = this.autoRevokePublications(claim);
    const revoked: string[] = [];
    for (const publicationUrn of publications) {
      const completion = await this.deps.graph.getNode(this.tufRevocationUrnFor(claim, publicationUrn));
      if (
        completion?.entity_type === 'TUF_REVOCATION' &&
        (completion.properties['outcome'] === 'revoked' ||
          completion.properties['outcome'] === 'already_revoked')
      ) {
        revoked.push(publicationUrn);
      }
    }
    return revoked.sort();
  }

  private async completedAutoRevocationsForUrn(
    repositoryId: string,
    metadataUrn: string,
    publications: string[],
  ): Promise<string[]> {
    const claim = await this.deps.graph.getNode(metadataUrn);
    if (!claim || claim.entity_type !== 'TUF_METADATA') return [];
    if (claim.properties['repository_id'] !== repositoryId) return [];
    const expected = new Set(this.autoRevokePublications(claim));
    const candidates = publications.filter((publicationUrn) => expected.has(publicationUrn));
    return await this.completedAutoRevocations({
      ...claim,
      properties: {
        ...claim.properties,
        auto_revoke_publications: candidates,
      },
    });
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

  private hasStandardKeyIds(keys: Record<string, TufKey>): boolean {
    try {
      return Object.entries(keys).every(
        ([declaredKeyId, key]) => computeStandardTufKeyId(key) === declaredKeyId,
      );
    } catch {
      return false;
    }
  }

  private isStandardCanonicalThreshold(
    envelope: Parameters<typeof verifyTufThreshold>[0],
    signed: Parameters<typeof verifyTufThreshold>[1],
    roleDefinition: Parameters<typeof verifyTufThreshold>[2],
    role: Parameters<typeof verifyTufThreshold>[3],
    keys?: Parameters<typeof verifyTufThreshold>[4],
  ): boolean {
    try {
      const verdict = verifyTufThreshold(envelope, signed, roleDefinition, role, keys, {
        requirePqc: this.deps.config.require_pqc !== false,
        canonicalization: 'securesystemslib',
      });
      return verdict.verified && verdict.valid_key_ids.length >= verdict.threshold;
    } catch {
      return false;
    }
  }

  private assertThreshold(verdict: TufThresholdVerdict): void {
    if (!verdict.verified || verdict.valid_key_ids.length < verdict.threshold) {
      throw new RegistryCoreError('TUF_THRESHOLD_NOT_MET', `TUF ${verdict.role} signature threshold was not met.`);
    }
  }

  private assertFutureExpiry(expires: string, code: string, now = this.nowMs()): void {
    if (this.expiryMs(expires) <= now) throw new RegistryCoreError(code, 'TUF metadata is expired.');
  }

  private expiryPostureForClaim(
    claim: GraphNode | null | undefined,
    nowMs: number,
  ): TufExpiryPosture | undefined {
    if (!claim) return undefined;
    try {
      const expires = stringProp(claim, 'expires');
      const remainingSeconds = Math.floor((this.expiryMs(expires) - nowMs) / 1000);
      return {
        expires,
        remaining_seconds: remainingSeconds,
        state:
          remainingSeconds <= 0
            ? 'expired'
            : remainingSeconds <= this.timestampRenewalConfig.expiring_within_seconds
              ? 'expiring'
              : 'ok',
      };
    } catch {
      return undefined;
    }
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
    'TUF repository layout paths must be canonical relative metadata or target filenames.',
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
