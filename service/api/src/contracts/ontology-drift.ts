import { z } from 'zod';

export const OntologyDriftPackageSchema = z.object({
  artifact_urn: z.string(),
  sha256: z.string(),
  ontology_version: z.string(),
  ontology_kind: z.enum(['registry_shape', 'skill_area']),
  ontology_format: z.enum(['legacy-json-v1', 'owl-turtle']),
  canonical_rdf_sha256: z.string(),
});

export type OntologyDriftClassExpression =
  | { type: 'class'; id: string }
  | { type: 'union'; members: string[] }
  | { type: 'union'; operands: OntologyDriftClassExpression[] }
  | { type: 'intersection'; members: string[] }
  | { type: 'intersection'; operands: OntologyDriftClassExpression[] }
  | { type: 'complement'; id: string }
  | { type: 'complement'; operand: OntologyDriftClassExpression }
  | {
      type: 'restriction';
      property: string;
      quantifier: 'some' | 'all';
      target: string;
    }
  | {
      type: 'restriction';
      property: string;
      quantifier: 'some' | 'all';
      operand: OntologyDriftClassExpression;
    }
  | { type: 'hasSelf'; property: string }
  | {
      type: 'cardinality';
      property: string;
      kind: 'min' | 'max' | 'exact';
      value: number;
      target?: string;
    }
  | {
      type: 'dataRestriction';
      property: string;
      quantifier: 'some' | 'all';
      datatype: string;
    }
  | { type: 'dataHasValue'; property: string; value: string; datatype: string }
  | {
      type: 'dataCardinality';
      property: string;
      kind: 'min' | 'max' | 'exact';
      value: number;
      datatype?: string;
    }
  | { type: 'objectHasValue'; property: string; individual: string }
  | { type: 'oneOf'; individuals: string[] };

// OpenAPI's Zod transformer cannot traverse recursive z.lazy schemas; nested
// operands are opaque here while reading/serving validated ontology artifacts.
// The MCP schema carries the full recursive runtime schema.
export const OntologyDriftClassExpressionSchema = z.union([
  z.object({ type: z.literal('class'), id: z.string() }),
  z.object({ type: z.literal('union'), members: z.array(z.string()) }),
  z.object({ type: z.literal('union'), operands: z.array(z.unknown()) }),
  z.object({ type: z.literal('intersection'), members: z.array(z.string()) }),
  z.object({ type: z.literal('intersection'), operands: z.array(z.unknown()) }),
  z.object({ type: z.literal('complement'), id: z.string() }),
  z.object({ type: z.literal('complement'), operand: z.unknown() }),
  z.object({
    type: z.literal('restriction'),
    property: z.string(),
    quantifier: z.enum(['some', 'all']),
    target: z.string(),
  }),
  z.object({
    type: z.literal('restriction'),
    property: z.string(),
    quantifier: z.enum(['some', 'all']),
    operand: z.unknown(),
  }),
  z.object({ type: z.literal('hasSelf'), property: z.string() }),
  z.object({
    type: z.literal('cardinality'),
    property: z.string(),
    kind: z.enum(['min', 'max', 'exact']),
    value: z.number().int().nonnegative(),
    target: z.string().optional(),
  }),
  z.object({
    type: z.literal('dataRestriction'),
    property: z.string(),
    quantifier: z.enum(['some', 'all']),
    datatype: z.string(),
  }),
  z.object({
    type: z.literal('dataHasValue'),
    property: z.string(),
    value: z.string(),
    datatype: z.string(),
  }),
  z.object({
    type: z.literal('dataCardinality'),
    property: z.string(),
    kind: z.enum(['min', 'max', 'exact']),
    value: z.number().int().nonnegative(),
    datatype: z.string().optional(),
  }),
  z.object({
    type: z.literal('objectHasValue'),
    property: z.string(),
    individual: z.string(),
  }),
  z.object({
    type: z.literal('oneOf'),
    individuals: z.array(z.string()),
  }),
]);

export const OntologyDriftPropertyCharacteristicSchema = z.enum([
  'functional',
  'inverse_functional',
  'transitive',
  'symmetric',
  'asymmetric',
  'reflexive',
  'irreflexive',
]);

export const OntologyDriftPropertyDefinitionSchema = z.object({
  id: z.string(),
  kind: z.enum(['object', 'data']).optional(),
  label: z.string().nullable(),
  super_properties: z.array(z.string()),
  equivalent_properties: z.array(z.string()).optional(),
  inverse_of: z.string().optional(),
  characteristics: z.array(OntologyDriftPropertyCharacteristicSchema).optional(),
  disjoint_properties: z.array(z.string()).optional(),
  property_chains: z.array(z.array(z.string())).optional(),
  domain: z.array(z.string()),
  range: z.array(z.string()),
});

export const OntologyDriftIndividualDefinitionSchema = z.object({
  id: z.string(),
  types: z.array(z.string()),
});

export const OntologyDriftObjectAssertionSchema = z.object({
  subject: z.string(),
  property: z.string(),
  object: z.string(),
});

export const OntologyDriftDataAssertionSchema = z.object({
  subject: z.string(),
  property: z.string(),
  value: z.string(),
  datatype: z.string(),
});

export const OntologyDriftClassKeySchema = z.object({
  class_id: z.string(),
  properties: z.array(z.string()),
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
  alias_changes: z
    .array(
      z.object({
        concept_id: z.string(),
        base_aliases: z.array(z.string()),
        target_aliases: z.array(z.string()),
      }),
    )
    .optional(),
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
  added_individuals: z.array(OntologyDriftIndividualDefinitionSchema).optional(),
  removed_individuals: z.array(OntologyDriftIndividualDefinitionSchema).optional(),
  changed_individuals: z
    .array(
      z.object({
        individual_id: z.string(),
        base: OntologyDriftIndividualDefinitionSchema,
        target: OntologyDriftIndividualDefinitionSchema,
      }),
    )
    .optional(),
  added_individual_same_as: z.array(z.tuple([z.string(), z.string()])).optional(),
  removed_individual_same_as: z.array(z.tuple([z.string(), z.string()])).optional(),
  added_individual_different_from: z.array(z.tuple([z.string(), z.string()])).optional(),
  removed_individual_different_from: z.array(z.tuple([z.string(), z.string()])).optional(),
  added_object_property_assertions: z.array(OntologyDriftObjectAssertionSchema).optional(),
  removed_object_property_assertions: z.array(OntologyDriftObjectAssertionSchema).optional(),
  added_data_property_assertions: z.array(OntologyDriftDataAssertionSchema).optional(),
  removed_data_property_assertions: z.array(OntologyDriftDataAssertionSchema).optional(),
  added_class_keys: z.array(OntologyDriftClassKeySchema).optional(),
  removed_class_keys: z.array(OntologyDriftClassKeySchema).optional(),
});

export const OntologyDriftChangeCountsSchema = z.object({
  added_concepts: z.number().int().nonnegative(),
  removed_concepts: z.number().int().nonnegative(),
  label_changes: z.number().int().nonnegative(),
  added_parent_relationships: z.number().int().nonnegative(),
  removed_parent_relationships: z.number().int().nonnegative(),
  alias_changes: z.number().int().nonnegative().optional(),
  added_disjoint_pairs: z.number().int().nonnegative(),
  removed_disjoint_pairs: z.number().int().nonnegative(),
  added_equivalences: z.number().int().nonnegative().optional(),
  removed_equivalences: z.number().int().nonnegative().optional(),
  added_subclass_expressions: z.number().int().nonnegative().optional(),
  removed_subclass_expressions: z.number().int().nonnegative().optional(),
  added_properties: z.number().int().nonnegative().optional(),
  removed_properties: z.number().int().nonnegative().optional(),
  changed_properties: z.number().int().nonnegative().optional(),
  added_individuals: z.number().int().nonnegative().optional(),
  removed_individuals: z.number().int().nonnegative().optional(),
  changed_individuals: z.number().int().nonnegative().optional(),
  added_individual_same_as: z.number().int().nonnegative().optional(),
  removed_individual_same_as: z.number().int().nonnegative().optional(),
  added_individual_different_from: z.number().int().nonnegative().optional(),
  removed_individual_different_from: z.number().int().nonnegative().optional(),
  added_object_property_assertions: z.number().int().nonnegative().optional(),
  removed_object_property_assertions: z.number().int().nonnegative().optional(),
  added_data_property_assertions: z.number().int().nonnegative().optional(),
  removed_data_property_assertions: z.number().int().nonnegative().optional(),
  added_class_keys: z.number().int().nonnegative().optional(),
  removed_class_keys: z.number().int().nonnegative().optional(),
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
