import { z } from 'zod';

export const Sha256Schema = z.string().regex(/^[0-9a-f]{64}$/);

export const TufRepositoryIdSchema = z.string().regex(/^[a-z][a-z0-9-]{2,62}$/);

export const TufRoleSchema = z.enum(['root', 'targets', 'snapshot', 'timestamp', 'mirrors']);

export const TufDelegatedRoleNameSchema = z
  .string()
  .regex(/^[a-z][a-z0-9_-]{0,63}$/)
  .refine(
    (name) => !['root', 'targets', 'snapshot', 'timestamp', 'mirrors'].includes(name),
    { message: 'Delegated role name must not be a top-level role name.' },
  );

export const TufVersionSchema = z.number().int().positive().max(2_147_483_647);

const WINDOWS_RESERVED_TARGET_NAMES = new Set([
  'CON',
  'PRN',
  'AUX',
  'NUL',
  ...Array.from({ length: 10 }, (_, index) => `COM${index + 1}`),
  ...Array.from({ length: 10 }, (_, index) => `LPT${index + 1}`),
]);

const TUF_TARGET_PATH_SEGMENT_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/;
export const TufTargetPathSchema = z
  .string()
  .refine(
    (path) => {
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
          TUF_TARGET_PATH_SEGMENT_PATTERN.test(segment) &&
          !segment.includes('..') &&
          !segment.endsWith('.') &&
          !WINDOWS_RESERVED_TARGET_NAMES.has(segment.split('.')[0]!.toUpperCase()),
      );
    },
    {
      message:
        'Target path must be 1-16 unambiguous relative segments of 1-200 ASCII letters, digits, dots, underscores, or dashes (total length at most 512, no "..", no trailing ".", no Windows reserved device stem).',
    },
  );

export const TufMetadataDetailsSchema = z.object({
  repository_id: TufRepositoryIdSchema,
  role: TufRoleSchema,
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
  role_name: TufDelegatedRoleNameSchema.optional(),
  root_version: z.number().int().positive().optional(),
  root_sha256: Sha256Schema.optional(),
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
  repository_id: TufRepositoryIdSchema,
  profile: z.literal('signet-root-targets-v1'),
  consistent_snapshot: z.boolean(),
  root: TufMetadataDetailsSchema.optional(),
  targets: TufMetadataDetailsSchema.optional(),
  snapshot: TufMetadataDetailsSchema.optional(),
  timestamp: TufMetadataDetailsSchema.optional(),
  mirrors: TufMetadataDetailsSchema.optional(),
  delegated_targets: z
    .array(
      z.object({
        role_name: TufDelegatedRoleNameSchema,
        valid: z.boolean(),
        details: TufMetadataDetailsSchema,
      }),
    )
    .optional(),
  root_valid: z.boolean(),
  targets_valid: z.boolean(),
  snapshot_valid: z.boolean(),
  timestamp_valid: z.boolean(),
  mirrors_valid: z.boolean(),
  expiry_posture: z
    .object({
      timestamp: z
        .object({
          expires: z.string(),
          remaining_seconds: z.number().int(),
          state: z.enum(['ok', 'expiring', 'expired']),
        })
        .optional(),
      snapshot: z
        .object({
          expires: z.string(),
          remaining_seconds: z.number().int(),
          state: z.enum(['ok', 'expiring', 'expired']),
        })
        .optional(),
    })
    .optional(),
  external_updater: TufExternalUpdaterCompatibilitySchema,
});

export const TufDocumentSchema = z.record(z.string(), z.unknown());

export const TufTargetVerificationSchema = z.object({
  repository_id: TufRepositoryIdSchema,
  target_path: TufTargetPathSchema,
  valid: z.boolean(),
  reason: z.string(),
  root_version: z.number().int().positive().optional(),
  targets_role: z.union([z.literal('targets'), TufDelegatedRoleNameSchema]).optional(),
  targets_version: z.number().int().positive().optional(),
  target_sha256: Sha256Schema.optional(),
  publication_urn: z.string().optional(),
  publication_verification_status: z.string().optional(),
  artifact_digest_checks: z
    .array(z.object({ sha256: Sha256Schema, valid: z.boolean() }))
    .optional(),
});

export type TufMetadataDetails = z.infer<typeof TufMetadataDetailsSchema>;
export type TufRepositoryStatus = z.infer<typeof TufRepositoryStatusSchema>;
export type TufTargetVerification = z.infer<typeof TufTargetVerificationSchema>;
