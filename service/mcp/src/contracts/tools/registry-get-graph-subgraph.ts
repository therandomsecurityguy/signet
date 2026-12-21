import { z } from 'zod';

export const RegistryGetGraphSubgraphInputSchema = z.object({
  root_urn: z.string().min(1),
  depth: z.number().int().min(1).max(5).default(3),
});

export const RegistryGetGraphSubgraphNodeSchema = z.object({
  id: z.string(),
  urn: z.string(),
  entity_type: z.string(),
  label: z.string(),
  properties: z.record(z.string(), z.unknown()),
});

export const RegistryGetGraphSubgraphEdgeSchema = z.object({
  id: z.string(),
  from_urn: z.string(),
  to_urn: z.string(),
  predicate: z.string(),
  label: z.string(),
});

export const RegistryGetGraphSubgraphOutputSchema = z.object({
  root_urn: z.string(),
  depth: z.number().int().min(1).max(5),
  nodes: z.array(RegistryGetGraphSubgraphNodeSchema),
  edges: z.array(RegistryGetGraphSubgraphEdgeSchema),
});

export type RegistryGetGraphSubgraphInput = z.infer<
  typeof RegistryGetGraphSubgraphInputSchema
>;
export type RegistryGetGraphSubgraphOutput = z.infer<
  typeof RegistryGetGraphSubgraphOutputSchema
>;
