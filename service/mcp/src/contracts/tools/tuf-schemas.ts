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

export const TufTargetPathSchema = z
  .string()
  .regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/)
  .refine(
    (path) =>
      !path.includes('..') &&
      !path.endsWith('.') &&
      !WINDOWS_RESERVED_TARGET_NAMES.has(path.split('.')[0]!.toUpperCase()),
    { message: 'Target path must be one unambiguous relative segment.' },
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
