import { z } from 'zod';

const Sha256Schema = z.string().regex(/^[0-9a-f]{64}$/);
const RepositoryIdSchema = z.string().regex(/^[a-z][a-z0-9-]{2,62}$/);
const WINDOWS_RESERVED_TARGET_NAMES = new Set([
  'CON', 'PRN', 'AUX', 'NUL',
  ...Array.from({ length: 10 }, (_, index) => `COM${index + 1}`),
  ...Array.from({ length: 10 }, (_, index) => `LPT${index + 1}`),
]);
const TargetPathSchema = z.string()
  .regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/)
  .refine((path) => (
    !path.includes('..') &&
    !path.endsWith('.') &&
    !WINDOWS_RESERVED_TARGET_NAMES.has(path.split('.')[0]!.toUpperCase())
  ), { message: 'Target path must be one unambiguous relative segment.' });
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

export const TufMetadataAcceptedSchema = z.object({
  details: z.object({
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
  }),
  created: z.boolean(),
  revoked_publications: z.array(
    z.string().regex(/^urn:sg:(?:skill|agent)-version:\S+@v[1-9][0-9]*$/),
  ).optional(),
});

export const TufRepositoryStatusSchema = z.object({
  repository_id: RepositoryIdSchema,
  profile: z.literal('signet-root-targets-v1'),
  consistent_snapshot: z.boolean(),
  root: TufMetadataAcceptedSchema.shape.details.optional(),
  targets: TufMetadataAcceptedSchema.shape.details.optional(),
  snapshot: TufMetadataAcceptedSchema.shape.details.optional(),
  timestamp: TufMetadataAcceptedSchema.shape.details.optional(),
  mirrors: TufMetadataAcceptedSchema.shape.details.optional(),
  delegated_targets: z.array(z.object({
    role_name: DelegatedRoleNameSchema,
    valid: z.boolean(),
    details: TufMetadataAcceptedSchema.shape.details,
  })).optional(),
  root_valid: z.boolean(),
  targets_valid: z.boolean(),
  snapshot_valid: z.boolean(),
  timestamp_valid: z.boolean(),
  mirrors_valid: z.boolean(),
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
export const TufRepositoryTargetParamsSchema = TufRepositoryParamsSchema.extend({ filename: LayoutFilenameSchema });

export type TufMetadataAccepted = z.infer<typeof TufMetadataAcceptedSchema>;
export type TufRepositoryStatus = z.infer<typeof TufRepositoryStatusSchema>;
export type TufTargetVerification = z.infer<typeof TufTargetVerificationSchema>;
