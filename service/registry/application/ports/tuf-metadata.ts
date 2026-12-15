/** Signet's bounded TUF-style root/targets profile. Not a full TUF repository. */
export const TUF_PROFILE = 'signet-root-targets-v1' as const;
export const TUF_SPEC_VERSION = '1.0.37' as const;
export const TUF_ROLES = ['root', 'targets'] as const;
export type TufRole = (typeof TUF_ROLES)[number];

export type TufKey = {
  keytype: 'ed25519' | 'ecdsa';
  scheme: 'ed25519' | 'ecdsa-sha2-nistp256';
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
  keys: Record<string, TufKey>;
  roles: { root: TufRoleDefinition; targets: TufRoleDefinition; [key: string]: unknown };
  signet: { profile: typeof TUF_PROFILE; repository_id: string; [key: string]: unknown };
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

export type TufTargetsSigned = {
  _type: 'targets';
  spec_version: typeof TUF_SPEC_VERSION;
  version: number;
  expires: string;
  targets: Record<string, TufTarget>;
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
  | { role: 'targets'; envelope: TufEnvelope<TufTargetsSigned>; signed: TufTargetsSigned };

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
  root_version?: number;
  root_sha256?: string;
};

export type TufRepositoryStatus = {
  repository_id: string;
  profile: typeof TUF_PROFILE;
  root?: TufMetadataDetails;
  targets?: TufMetadataDetails;
  root_valid: boolean;
  targets_valid: boolean;
};

export type TufTargetVerification = {
  repository_id: string;
  target_path: string;
  valid: boolean;
  reason: string;
  root_version?: number;
  targets_version?: number;
  target_sha256?: string;
  publication_urn?: string;
  publication_verification_status?: string;
  artifact_digest_checks?: Array<{ sha256: string; valid: boolean }>;
};
