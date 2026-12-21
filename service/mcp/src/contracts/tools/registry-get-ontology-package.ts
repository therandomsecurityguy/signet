import { z } from 'zod';

import { OntologyPackageDetailsSchema } from './ontology-package-schemas.js';

export const RegistryGetOntologyPackageInputSchema = z.object({
  ontology_version: z.string().min(1).max(200),
});

export const RegistryGetOntologyPackageOutputSchema = OntologyPackageDetailsSchema;

export type RegistryGetOntologyPackageInput = z.infer<
  typeof RegistryGetOntologyPackageInputSchema
>;
export type RegistryGetOntologyPackageOutput = z.infer<
  typeof RegistryGetOntologyPackageOutputSchema
>;
