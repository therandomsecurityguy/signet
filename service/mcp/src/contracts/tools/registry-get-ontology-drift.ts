import { z } from 'zod';

import { OntologyDriftReportSchema } from './ontology-schemas.js';

export const RegistryGetOntologyDriftInputSchema = z.object({
  base_ontology_version: z.string().min(1).max(200),
  target_ontology_version: z.string().min(1).max(200).optional(),
});

export const RegistryGetOntologyDriftOutputSchema = OntologyDriftReportSchema;

export type RegistryGetOntologyDriftInput = z.infer<typeof RegistryGetOntologyDriftInputSchema>;
export type RegistryGetOntologyDriftOutput = z.infer<typeof RegistryGetOntologyDriftOutputSchema>;
