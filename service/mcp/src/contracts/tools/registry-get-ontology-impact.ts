import { z } from 'zod';

import {
  OntologyImpactKindSchema,
  OntologyImpactLifecycleScopeSchema,
  OntologyRecertificationImpactCountsSchema,
  OntologyRecertificationImpactCurrentSchema,
  OntologyRecertificationImpactDriftReportSchema,
  OntologyRecertificationImpactItemSchema,
} from './ontology-schemas.js';

export const RegistryGetOntologyImpactInputSchema = z.object({
  ontology_kind: OntologyImpactKindSchema.optional(),
  lifecycle: OntologyImpactLifecycleScopeSchema.optional(),
  entity_type: z.enum(['skill', 'agent', 'all']).optional(),
  base_ontology_version: z.string().min(1).max(200).optional(),
  limit: z.number().int().positive().max(200).optional(),
  offset: z.number().int().nonnegative().optional(),
});

export const RegistryGetOntologyImpactOutputSchema = z.object({
  advisory: z.literal(true),
  read_only: z.literal(true),
  automatic_recertification: z.literal(false),
  evaluated: z.boolean(),
  ontology_kind: OntologyImpactKindSchema,
  lifecycle: OntologyImpactLifecycleScopeSchema,
  base_ontology_version: z.string().nullable(),
  current: OntologyRecertificationImpactCurrentSchema,
  counts: OntologyRecertificationImpactCountsSchema,
  items: z.array(OntologyRecertificationImpactItemSchema),
  drift_reports: z.array(OntologyRecertificationImpactDriftReportSchema),
  total: z.number().int(),
  limit: z.number().int(),
  offset: z.number().int(),
});

export type RegistryGetOntologyImpactInput = z.infer<typeof RegistryGetOntologyImpactInputSchema>;
export type RegistryGetOntologyImpactOutput = z.infer<typeof RegistryGetOntologyImpactOutputSchema>;
