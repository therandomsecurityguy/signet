/** Signet's bounded TUF-style root/targets profile with snapshot/timestamp, mirrors, consistent snapshots, and delegated targets. Not a full TUF repository. */
export const TUF_PROFILE = 'signet-root-targets-v1' as const;
export const TUF_SPEC_VERSION = '1.0.37' as const;
export const TUF_ROLES = ['root', 'targets', 'snapshot', 'timestamp', 'mirrors'] as const;
export type TufRole = (typeof TUF_ROLES)[number];

export type TufKeyType =
  | 'ed25519'
  | 'ed448'
  | 'ecdsa'
  | 'rsa'
  | 'ml-dsa-44'
  | 'ml-dsa-65'
  | 'ml-dsa-87'
  | 'ml-dsa';

export type TufKeyScheme =
  | 'ed25519'
  | 'ed448'
  | 'ecdsa-sha2-nistp256'
  | 'ecdsa-sha2-nistp384'
  | 'rsassa-pss-sha256'
  | 'ml-dsa-44'
  | 'ml-dsa-65'
  | 'ml-dsa-87'
  | 'ml-dsa-44/1'
  | 'ml-dsa-65/1'
  | 'ml-dsa-87/1';

export type TufKey = {
  keytype: TufKeyType;
  scheme: TufKeyScheme;
  keyval: { public: string; [key: string]: unknown };
  [key: string]: unknown;
};

export type TufRoleDefinition = {
  keyids: string[];
  threshold: number;
  [key: string]: unknown;
};

export type TufRootSigned = {
  _type: 'root';
  spec_version: typeof TUF_SPEC_VERSION;
  version: number;
  expires: string;
  consistent_snapshot?: boolean;
  keys: Record<string, TufKey>;
  roles: {
    root: TufRoleDefinition;
    targets: TufRoleDefinition;
    snapshot?: TufRoleDefinition;
    timestamp?: TufRoleDefinition;
    mirrors?: TufRoleDefinition;
    [key: string]: unknown;
  };
  signet: {
    profile: typeof TUF_PROFILE;
    repository_id: string;
    /** Standard-client-safe alternative to the Signet-only `roles.mirrors` role. */
    mirrors_role?: TufRoleDefinition;
    [key: string]: unknown;
  };
  [key: string]: unknown;
};

export type TufMetaFileEntry = {
  version: number;
  length: number;
  hashes: { sha256: string; [key: string]: string };
  [key: string]: unknown;
};

export type TufSignetTarget = {
  profile: typeof TUF_PROFILE;
  repository_id: string;
  publication_urn: string;
  entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
  publication_version: number;
  publication_envelope_sha256: string;
  artifact_sha256: string[];
  [key: string]: unknown;
};

export type TufTarget = {
  length: number;
  hashes: { sha256: string; [key: string]: string };
  custom: { signet: TufSignetTarget; [key: string]: unknown };
  [key: string]: unknown;
};

export type TufDelegationRole = {
  name: string;
  keyids: string[];
  threshold: number;
  terminating: boolean;
  paths?: string[];
  path_hash_prefixes?: string[];
  [key: string]: unknown;
};

export type TufDelegations = {
  keys: Record<string, TufKey>;
  roles: TufDelegationRole[];
  [key: string]: unknown;
};

export type TufTargetsSigned = {
  _type: 'targets';
  spec_version: typeof TUF_SPEC_VERSION;
  version: number;
  expires: string;
  targets: Record<string, TufTarget>;
  delegations?: TufDelegations;
  signet: {
    profile: typeof TUF_PROFILE;
    repository_id: string;
    root_version: number;
    root_sha256: string;
    role_name?: string;
    [key: string]: unknown;
  };
  [key: string]: unknown;
};

export type TufSnapshotSigned = {
  _type: 'snapshot';
  spec_version: typeof TUF_SPEC_VERSION;
  version: number;
  expires: string;
  meta: { 'targets.json': TufMetaFileEntry; [key: string]: TufMetaFileEntry };
  signet: {
    profile: typeof TUF_PROFILE;
    repository_id: string;
    root_version: number;
    root_sha256: string;
    [key: string]: unknown;
  };
  [key: string]: unknown;
};

export type TufTimestampSigned = {
  _type: 'timestamp';
  spec_version: typeof TUF_SPEC_VERSION;
  version: number;
  expires: string;
  meta: { 'snapshot.json': TufMetaFileEntry; [key: string]: unknown };
  signet: {
    profile: typeof TUF_PROFILE;
    repository_id: string;
    root_version: number;
    root_sha256: string;
    [key: string]: unknown;
  };
  [key: string]: unknown;
};

export type TufMirrorEntry = {
  urlbase: string;
  metapath: string;
  targetspath: string;
  metacontent: string[];
  targetscontent: string[];
  custom?: Record<string, unknown>;
  [key: string]: unknown;
};

export type TufMirrorsSigned = {
  _type: 'mirrors';
  spec_version: typeof TUF_SPEC_VERSION;
  version: number;
  expires: string;
  mirrors: TufMirrorEntry[];
  signet: {
    profile: typeof TUF_PROFILE;
    repository_id: string;
    root_version: number;
    root_sha256: string;
    [key: string]: unknown;
  };
  [key: string]: unknown;
};

export type TufSignature = {
  keyid: string;
  sig: string;
  [key: string]: unknown;
};

export type TufEnvelope<S> = {
  signed: S;
  signatures: TufSignature[];
  [key: string]: unknown;
};

export type TufSignatureVerdict = {
  keyid: string;
  status: 'valid' | 'invalid' | 'unknown';
  reason?: string;
};

export type TufThresholdVerdict = {
  role: TufRole;
  threshold: number;
  valid_key_ids: string[];
  signatures: TufSignatureVerdict[];
  verified: boolean;
};

export type ParsedTufMetadata =
  | { role: 'root'; envelope: TufEnvelope<TufRootSigned>; signed: TufRootSigned }
  | { role: 'targets'; envelope: TufEnvelope<TufTargetsSigned>; signed: TufTargetsSigned }
  | { role: 'snapshot'; envelope: TufEnvelope<TufSnapshotSigned>; signed: TufSnapshotSigned }
  | { role: 'timestamp'; envelope: TufEnvelope<TufTimestampSigned>; signed: TufTimestampSigned }
  | { role: 'mirrors'; envelope: TufEnvelope<TufMirrorsSigned>; signed: TufMirrorsSigned };

export type TufMetadataDetails = {
  repository_id: string;
  role: TufRole;
  version: number;
  document_sha256: string;
  signed_sha256: string;
  length: number;
  expires: string;
  accepted_at: string;
  actor: string;
  request_id: string;
  valid_signature_count: number;
  threshold: number;
  role_name?: string;
  root_version?: number;
  root_sha256?: string;
};

export type TufDelegatedTargetsStatus = {
  role_name: string;
  valid: boolean;
  details: TufMetadataDetails;
};

export type TufExpiryPostureState = 'ok' | 'expiring' | 'expired';

export type TufExpiryPosture = {
  expires: string;
  /** Whole seconds until expiry (negative when already expired). */
  remaining_seconds: number;
  state: TufExpiryPostureState;
};

export const TUF_EXTERNAL_UPDATER_BLOCKERS = [
  'root_invalid',
  'targets_invalid',
  'snapshot_invalid',
  'timestamp_invalid',
  'missing_snapshot_timestamp_roles',
  'mirrors_role_present',
  'unsupported_key_algorithm',
  'canonicalization_incompatible',
] as const;
export type TufExternalUpdaterBlocker = (typeof TUF_EXTERNAL_UPDATER_BLOCKERS)[number];

export type TufExternalUpdaterCompatibility = {
  compatible: boolean;
  blockers: TufExternalUpdaterBlocker[];
  metadata_base_path: string;
  target_base_path: string;
  target_filename_style: 'hash_prefixed_basename' | 'logical_path';
};

export type TufRepositoryStatus = {
  repository_id: string;
  profile: typeof TUF_PROFILE;
  consistent_snapshot: boolean;
  root?: TufMetadataDetails;
  targets?: TufMetadataDetails;
  snapshot?: TufMetadataDetails;
  timestamp?: TufMetadataDetails;
  mirrors?: TufMetadataDetails;
  delegated_targets?: TufDelegatedTargetsStatus[];
  root_valid: boolean;
  targets_valid: boolean;
  snapshot_valid: boolean;
  timestamp_valid: boolean;
  mirrors_valid: boolean;
  /** Read-only expiry warnings for timestamp/snapshot metadata when recorded. */
  expiry_posture?: {
    timestamp?: TufExpiryPosture;
    snapshot?: TufExpiryPosture;
  };
  /** Advisory posture for standard TUF 1.0 updaters (for example python-tuf). */
  external_updater: TufExternalUpdaterCompatibility;
};

export type TufTargetVerification = {
  repository_id: string;
  target_path: string;
  valid: boolean;
  reason: string;
  root_version?: number;
  targets_role?: string;
  targets_version?: number;
  target_sha256?: string;
  publication_urn?: string;
  publication_verification_status?: string;
  artifact_digest_checks?: Array<{ sha256: string; valid: boolean }>;
};
