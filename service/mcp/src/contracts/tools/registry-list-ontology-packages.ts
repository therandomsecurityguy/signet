import { z } from 'zod';

import { OntologyPackageDetailsSchema } from './ontology-package-schemas.js';

export const RegistryListOntologyPackagesInputSchema = z.object({});

export const RegistryListOntologyPackagesOutputSchema = z.object({
  ontology_packages: z.array(OntologyPackageDetailsSchema),
});

export type RegistryListOntologyPackagesInput = z.infer<
  typeof RegistryListOntologyPackagesInputSchema
>;
export type RegistryListOntologyPackagesOutput = z.infer<
  typeof RegistryListOntologyPackagesOutputSchema
>;
