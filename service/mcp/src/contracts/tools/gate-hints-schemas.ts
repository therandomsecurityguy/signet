import { z } from 'zod';

export const GateHintSchema = z.object({
  gate: z.enum([
    'require_human_review',
    'require_validation',
    'require_signature',
    'require_trusted_publisher',
    'require_build_provenance',
    'require_sbom',
    'require_pqc_signature',
    'required_ontology_version',
  ]),
  operation: z.enum(['publish', 'certify']),
  applicable: z.boolean(),
  satisfied: z.boolean(),
  reason: z.string(),
});

export const PublicationGateHintsSchema = z.object({
  publication_urn: z.string(),
  policy_version: z.string().nullable(),
  gates: z.array(GateHintSchema),
  would_publish: z.boolean(),
  would_certify: z.boolean(),
});

export type GateHint = z.infer<typeof GateHintSchema>;
export type PublicationGateHints = z.infer<typeof PublicationGateHintsSchema>;
