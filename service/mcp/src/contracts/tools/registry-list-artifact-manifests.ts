import { z } from 'zod';

import { TimeAwareSummarySchema } from './time-aware-schemas.js';

export const RegistryListArtifactManifestsInputSchema = z.object({});

export const RegistryListArtifactManifestsOutputSchema = z.object({
  manifests: z.array(TimeAwareSummarySchema),
});

export type RegistryListArtifactManifestsInput = z.infer<
  typeof RegistryListArtifactManifestsInputSchema
>;
export type RegistryListArtifactManifestsOutput = z.infer<
  typeof RegistryListArtifactManifestsOutputSchema
>;
