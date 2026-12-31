import { z } from 'zod';

export const OntologyDriftPackageSchema = z.object({
  artifact_urn: z.string(),
  sha256: z.string(),
  ontology_version: z.string(),
  ontology_kind: z.enum(['registry_shape', 'skill_area']),
  ontology_format: z.enum(['legacy-json-v1', 'owl-turtle']),
  canonical_rdf_sha256: z.string(),
});

export const OntologyDriftClassExpressionSchema = z.discriminatedUnion('type', [
  z.object({ type: z.literal('class'), id: z.string() }),
  z.object({ type: z.literal('union'), members: z.array(z.string()) }),
  z.object({ type: z.literal('intersection'), members: z.array(z.string()) }),
  z.object({ type: z.literal('complement'), id: z.string() }),
  z.object({
    type: z.literal('restriction'),
    property: z.string(),
    quantifier: z.enum(['some', 'all']),
    target: z.string(),
  }),
]);

export const OntologyDriftPropertyDefinitionSchema = z.object({
  id: z.string(),
  label: z.string().nullable(),
  super_properties: z.array(z.string()),
  domain: z.array(z.string()),
  range: z.array(z.string()),
});

export const OntologyDriftEquivalenceSchema = z.object({
  class_id: z.string(),
  expression: OntologyDriftClassExpressionSchema,
});

export const OntologyDriftSubclassExpressionSchema = z.object({
  class_id: z.string(),
  expression: OntologyDriftClassExpressionSchema,
});

export const OntologyDriftChangesSchema = z.object({
  added_concepts: z.array(z.string()),
  removed_concepts: z.array(z.string()),
  label_changes: z.array(
    z.object({
      concept_id: z.string(),
      base_label: z.string().nullable(),
      target_label: z.string().nullable(),
    }),
  ),
  added_parent_relationships: z.array(
    z.object({
      concept_id: z.string(),
      parent_id: z.string(),
    }),
  ),
  removed_parent_relationships: z.array(
    z.object({
      concept_id: z.string(),
      parent_id: z.string(),
    }),
  ),
  added_disjoint_pairs: z.array(z.tuple([z.string(), z.string()])),
  removed_disjoint_pairs: z.array(z.tuple([z.string(), z.string()])),
  added_equivalences: z.array(OntologyDriftEquivalenceSchema).optional(),
  removed_equivalences: z.array(OntologyDriftEquivalenceSchema).optional(),
  added_subclass_expressions: z.array(OntologyDriftSubclassExpressionSchema).optional(),
  removed_subclass_expressions: z.array(OntologyDriftSubclassExpressionSchema).optional(),
  added_properties: z.array(OntologyDriftPropertyDefinitionSchema).optional(),
  removed_properties: z.array(OntologyDriftPropertyDefinitionSchema).optional(),
  changed_properties: z
    .array(
      z.object({
        property_id: z.string(),
        base: OntologyDriftPropertyDefinitionSchema,
        target: OntologyDriftPropertyDefinitionSchema,
      }),
    )
    .optional(),
});

export const OntologyDriftChangeCountsSchema = z.object({
  added_concepts: z.number().int().nonnegative(),
  removed_concepts: z.number().int().nonnegative(),
  label_changes: z.number().int().nonnegative(),
  added_parent_relationships: z.number().int().nonnegative(),
  removed_parent_relationships: z.number().int().nonnegative(),
  added_disjoint_pairs: z.number().int().nonnegative(),
  removed_disjoint_pairs: z.number().int().nonnegative(),
  added_equivalences: z.number().int().nonnegative().optional(),
  removed_equivalences: z.number().int().nonnegative().optional(),
  added_subclass_expressions: z.number().int().nonnegative().optional(),
  removed_subclass_expressions: z.number().int().nonnegative().optional(),
  added_properties: z.number().int().nonnegative().optional(),
  removed_properties: z.number().int().nonnegative().optional(),
  changed_properties: z.number().int().nonnegative().optional(),
});

export const OntologyDriftReportSchema = z.object({
  advisory: z.literal(true),
  read_only: z.literal(true),
  ontology_kind: z.enum(['registry_shape', 'skill_area']),
  status: z.enum(['compared', 'undeclared', 'cleared', 'invalid']),
  base_ontology: OntologyDriftPackageSchema,
  target_ontology: OntologyDriftPackageSchema.nullable(),
  target_source: z.enum(['explicit', 'current']).nullable(),
  current_declaration_sha256: z.string().nullable(),
  authoring_format_changed: z.boolean().nullable(),
  reasoning_profile_changed: z.boolean().optional(),
  semantic_digest_changed: z.boolean().nullable(),
  drift_detected: z.boolean().nullable(),
  changes: OntologyDriftChangesSchema.nullable(),
  changes_truncated: z.boolean(),
  change_counts: OntologyDriftChangeCountsSchema.nullable(),
  changes_sha256: z.string().nullable(),
  reason: z.string().optional(),
});

export const OntologyDriftQuerySchema = z.object({
  target_ontology_version: z.string().min(1).max(200).optional(),
});
