import { z } from 'zod';

import { OntologyCurrentStatusSchema } from './ontology-schemas.js';

export const RegistryGetOntologyCurrentInputSchema = z.object({});

export const RegistryGetOntologyCurrentOutputSchema = z.object({
  ontology_current: z.array(OntologyCurrentStatusSchema),
});

export type RegistryGetOntologyCurrentInput = z.infer<typeof RegistryGetOntologyCurrentInputSchema>;
export type RegistryGetOntologyCurrentOutput = z.infer<typeof RegistryGetOntologyCurrentOutputSchema>;
