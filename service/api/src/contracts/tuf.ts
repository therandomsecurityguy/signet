import { z } from 'zod';

const Sha256Schema = z.string().regex(/^[0-9a-f]{64}$/);
const RepositoryIdSchema = z.string().regex(/^[a-z][a-z0-9-]{2,62}$/);
const WINDOWS_RESERVED_TARGET_NAMES = new Set([
  'CON', 'PRN', 'AUX', 'NUL',
  ...Array.from({ length: 10 }, (_, index) => `COM${index + 1}`),
  ...Array.from({ length: 10 }, (_, index) => `LPT${index + 1}`),
]);
const TARGET_PATH_SEGMENT_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/;
function isValidTargetPath(path: string): boolean {
  if (
    path.length === 0 ||
    path.length > 512 ||
    path.includes('\\') ||
    path.includes('\0')
  ) {
    return false;
  }
  const segments = path.split('/');
  if (segments.length < 1 || segments.length > 16) return false;
  return segments.every(
    (segment) =>
      TARGET_PATH_SEGMENT_PATTERN.test(segment) &&
      !segment.includes('..') &&
      !segment.endsWith('.') &&
      !WINDOWS_RESERVED_TARGET_NAMES.has(segment.split('.')[0]!.toUpperCase()),
  );
}
const TargetPathSchema = z.string()
  .refine(isValidTargetPath, {
    message:
      'Target path must be 1-16 unambiguous relative segments of 1-200 ASCII letters, digits, dots, underscores, or dashes (total length at most 512, no "..", no trailing ".", no Windows reserved device stem).',
  })
  .describe('Canonical target path (1-16 safe segments). In URL path parameters encode the entire value as one segment (slashes as %2F); it is decoded once and validated before use.');
const VersionSchema = z.coerce.number().int().positive().max(2_147_483_647);
const DelegatedRoleNameSchema = z.string()
  .regex(/^[a-z][a-z0-9_-]{0,63}$/)
  .refine(
    (name) => !['root', 'targets', 'snapshot', 'timestamp', 'mirrors'].includes(name),
    { message: 'Delegated role name must not be a top-level role name.' },
  );
const LayoutFilenameSchema = z.string()
  .regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,299}$/)
  .refine(
    (filename) => !filename.includes('..') && !filename.endsWith('.'),
    { message: 'Layout filename must be one safe path segment.' },
  );
const TargetLayoutFilenameSchema = z.string()
  .max(600)
  .refine(
    (filename) =>
      !filename.includes('\\') &&
      !filename.includes('\0') &&
      !filename.startsWith('/') &&
      !filename.endsWith('/') &&
      filename.split('/').length >= 1 &&
      filename.split('/').length <= 16 &&
      filename.split('/').every(
        (segment) =>
          /^[A-Za-z0-9][A-Za-z0-9._-]{0,299}$/.test(segment) &&
          !segment.includes('..') &&
          !segment.endsWith('.'),
      ),
    { message: 'Target layout path must be a canonical relative path.' },
  )
  .describe('Canonical target layout path. Nested paths may be sent as literal slash-separated URL path segments (standard TUF updater request style) or as one percent-encoded segment; either form is decoded once and validated against the repository consistent-snapshot layout before use.');

const TufAcceptedMetadataDetailsSchema = z.object({
  repository_id: RepositoryIdSchema,
  role: z.enum(['root', 'targets', 'snapshot', 'timestamp', 'mirrors']),
  version: z.number().int().positive(),
  document_sha256: Sha256Schema,
  signed_sha256: Sha256Schema,
  length: z.number().int().nonnegative(),
  expires: z.string(),
  accepted_at: z.string(),
  actor: z.string(),
  request_id: z.string(),
  valid_signature_count: z.number().int().nonnegative(),
  threshold: z.number().int().positive(),
  role_name: DelegatedRoleNameSchema.optional(),
  root_version: z.number().int().positive().optional(),
  root_sha256: Sha256Schema.optional(),
});

export const TufMetadataAcceptedSchema = z.object({
  details: TufAcceptedMetadataDetailsSchema,
  created: z.boolean(),
});

export const TufTargetsMetadataAcceptedSchema = TufMetadataAcceptedSchema.extend({
  revoked_publications: z.array(
    z.string().regex(/^urn:sg:(?:skill|agent)-version:\S+@v[1-9][0-9]*$/),
  ).optional().describe('Sorted publication URNs whose removals from accepted targets metadata were automatically revoked.'),
});

const TufExpiryPostureStateSchema = z.enum(['ok', 'expiring', 'expired']);

export const TufExpiryPostureSchema = z.object({
  expires: z.string(),
  remaining_seconds: z.number().int(),
  state: TufExpiryPostureStateSchema,
});

export const TufExternalUpdaterBlockerSchema = z.enum([
  'root_invalid',
  'targets_invalid',
  'snapshot_invalid',
  'timestamp_invalid',
  'missing_snapshot_timestamp_roles',
  'mirrors_role_present',
  'unsupported_key_algorithm',
  'canonicalization_incompatible',
]);

export const TufExternalUpdaterCompatibilitySchema = z.object({
  compatible: z.boolean(),
  blockers: z.array(TufExternalUpdaterBlockerSchema),
  metadata_base_path: z.string(),
  target_base_path: z.string(),
  target_filename_style: z.enum(['hash_prefixed_basename', 'logical_path']),
});

export const TufRepositoryStatusSchema = z.object({
  repository_id: RepositoryIdSchema,
  profile: z.literal('signet-root-targets-v1'),
  consistent_snapshot: z.boolean(),
  root: TufAcceptedMetadataDetailsSchema.optional(),
  targets: TufAcceptedMetadataDetailsSchema.optional(),
  snapshot: TufAcceptedMetadataDetailsSchema.optional(),
  timestamp: TufAcceptedMetadataDetailsSchema.optional(),
  mirrors: TufAcceptedMetadataDetailsSchema.optional(),
  delegated_targets: z.array(z.object({
    role_name: DelegatedRoleNameSchema,
    valid: z.boolean(),
    details: TufAcceptedMetadataDetailsSchema,
  })).optional(),
  root_valid: z.boolean(),
  targets_valid: z.boolean(),
  snapshot_valid: z.boolean(),
  timestamp_valid: z.boolean(),
  mirrors_valid: z.boolean(),
  expiry_posture: z.object({
    timestamp: TufExpiryPostureSchema.optional(),
    snapshot: TufExpiryPostureSchema.optional(),
  }).optional(),
  external_updater: TufExternalUpdaterCompatibilitySchema,
});

export const TufTimestampRenewalInputSchema = z.object({
  min_remaining_seconds: z.number().int().min(0).max(31_536_000).optional(),
  lifetime_seconds: z.number().int().min(1).max(31_536_000).optional(),
}).strict();

export const TufTimestampRenewalSchema = z.object({
  repository_id: RepositoryIdSchema,
  renewed: z.boolean(),
  skipped: z.boolean(),
  created: z.boolean().optional(),
  reason: z.enum(['renewed', 'replayed', 'timestamp_fresh']),
  details: TufAcceptedMetadataDetailsSchema,
  previous_version: z.number().int().positive().nullable(),
  version: z.number().int().positive(),
  expires: z.string(),
  root_version: z.number().int().positive(),
  root_sha256: Sha256Schema,
  snapshot_version: z.number().int().positive(),
  snapshot_sha256: Sha256Schema,
  requested_lifetime_seconds: z.number().int().positive().optional(),
  lifetime_seconds: z.number().int().positive(),
  max_lifetime_seconds: z.number().int().positive(),
  clamped_by_root: z.boolean(),
  clamped_by_snapshot: z.boolean(),
  remaining_seconds: z.number().int().optional(),
  signer: z.object({
    request_id: z.string(),
    key_refs: z.array(z.string()),
    algorithms: z.array(z.string()),
    signed_at: z.string().optional(),
    valid_signature_count: z.number().int().nonnegative(),
    threshold: z.number().int().positive(),
  }).optional(),
});

export const TufTargetVerificationSchema = z.object({
  repository_id: RepositoryIdSchema,
  target_path: TargetPathSchema,
  valid: z.boolean(),
  reason: z.string(),
  root_version: z.number().int().positive().optional(),
  targets_role: z.union([z.literal('targets'), DelegatedRoleNameSchema]).optional(),
  targets_version: z.number().int().positive().optional(),
  target_sha256: Sha256Schema.optional(),
  publication_urn: z.string().optional(),
  publication_verification_status: z.string().optional(),
  artifact_digest_checks: z.array(z.object({ sha256: Sha256Schema, valid: z.boolean() })).optional(),
});

// The parser intentionally validates the complete TUF document in the core;
// OpenAPI documents it as an object without narrowing extension fields.
export const TufDocumentSchema = z.record(z.string(), z.unknown());

export const TufRepositoryParamsSchema = z.object({ repositoryId: RepositoryIdSchema });
export const TufMetadataVersionParamsSchema = TufRepositoryParamsSchema.extend({ version: VersionSchema });
export const TufTargetContentParamsSchema = TufRepositoryParamsSchema.extend({ targetPath: TargetPathSchema });
export const TufVerifyTargetParamsSchema = TufRepositoryParamsSchema.extend({ targetPath: TargetPathSchema });
export const TufDelegatedRoleParamsSchema = TufRepositoryParamsSchema.extend({ roleName: DelegatedRoleNameSchema });
export const TufDelegatedVersionParamsSchema = TufDelegatedRoleParamsSchema.extend({ version: VersionSchema });
export const TufRepositoryMetadataParamsSchema = TufRepositoryParamsSchema.extend({ filename: LayoutFilenameSchema });
export const TufRepositoryTargetParamsSchema = TufRepositoryParamsSchema.extend({ filename: TargetLayoutFilenameSchema });

export type TufMetadataAccepted = z.infer<typeof TufMetadataAcceptedSchema>;
export type TufTargetsMetadataAccepted = z.infer<typeof TufTargetsMetadataAcceptedSchema>;
export type TufRepositoryStatus = z.infer<typeof TufRepositoryStatusSchema>;
export type TufTimestampRenewal = z.infer<typeof TufTimestampRenewalSchema>;
export type TufTimestampRenewalInput = z.infer<typeof TufTimestampRenewalInputSchema>;
export type TufTargetVerification = z.infer<typeof TufTargetVerificationSchema>;
