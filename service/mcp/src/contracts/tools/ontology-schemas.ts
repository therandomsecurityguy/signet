import { z } from 'zod';

const Sha256Schema = z.string().regex(/^[0-9a-f]{64}$/);

export const OntologyCurrentKindSchema = z.enum(['registry_shape', 'skill_area']);
export const OntologyPackageFormatSchema = z.enum(['legacy-json-v1', 'owl-turtle']);

export const OntologyCurrentTargetSchema = z.object({
  artifact_urn: z.string(),
  sha256: z.string(),
  ontology_version: z.string(),
  ontology_kind: OntologyCurrentKindSchema,
  ontology_format: OntologyPackageFormatSchema,
  canonical_rdf_sha256: z.string(),
});

export const OntologyCurrentDeclarationSchema = z.object({
  declaration_id: z.string().min(1).max(200),
  declaration_urn: z.string(),
  declaration_sha256: Sha256Schema,
  generation: z.number().int().positive(),
  ontology_kind: OntologyCurrentKindSchema,
  action: z.enum(['declare', 'clear']),
  declared_by: z.string(),
  declared_by_type: z.string(),
  declared_at: z.string(),
  rationale: z.string(),
  previous_declaration_sha256: Sha256Schema.nullable(),
  ontology_package: OntologyCurrentTargetSchema.nullable(),
});

export const OntologyCurrentStatusSchema = z.object({
  ontology_kind: OntologyCurrentKindSchema,
  status: z.enum(['undeclared', 'declared', 'cleared', 'invalid']),
  current_declaration: OntologyCurrentDeclarationSchema.nullable(),
  current_ontology: OntologyCurrentTargetSchema.nullable(),
  history: z.array(OntologyCurrentDeclarationSchema),
  reason: z.string().optional(),
});

export const OntologyDriftPackageSchema = z.object({
  artifact_urn: z.string(),
  sha256: z.string(),
  ontology_version: z.string(),
  ontology_kind: OntologyCurrentKindSchema,
  ontology_format: OntologyPackageFormatSchema,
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
      target?: string | undefined;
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
      datatype?: string | undefined;
    }
  | { type: 'objectHasValue'; property: string; individual: string }
  | { type: 'oneOf'; individuals: string[] };

export const OntologyDriftClassExpressionSchema: z.ZodType<OntologyDriftClassExpression> =
  z.lazy(() =>
    z.union([
      z.object({ type: z.literal('class'), id: z.string() }),
      z.object({ type: z.literal('union'), members: z.array(z.string()) }),
      z.object({
        type: z.literal('union'),
        operands: z.array(OntologyDriftClassExpressionSchema),
      }),
      z.object({ type: z.literal('intersection'), members: z.array(z.string()) }),
      z.object({
        type: z.literal('intersection'),
        operands: z.array(OntologyDriftClassExpressionSchema),
      }),
      z.object({ type: z.literal('complement'), id: z.string() }),
      z.object({
        type: z.literal('complement'),
        operand: OntologyDriftClassExpressionSchema,
      }),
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
        operand: OntologyDriftClassExpressionSchema,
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
    ]),
  );

export const OntologyPropertyCharacteristicSchema = z.enum([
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
  characteristics: z.array(OntologyPropertyCharacteristicSchema).optional(),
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
  ontology_kind: OntologyCurrentKindSchema,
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

export const OntologyImpactLifecycleScopeSchema = z.enum(['certified', 'deprecated', 'all']);
export const OntologyImpactKindSchema = z.enum(['registry_shape', 'skill_area']);

const OntologyRecertificationImpactCurrentBaseSchema = z.object({
  status: z.enum(['undeclared', 'declared', 'cleared', 'invalid']),
  declaration_sha256: z.string().nullable(),
  ontology_package: OntologyDriftPackageSchema.nullable(),
  reason: z.string().optional(),
});

export const OntologyRecertificationImpactCurrentSchema =
  OntologyRecertificationImpactCurrentBaseSchema.extend({
    ontology_kind: OntologyImpactKindSchema,
  });

export const SkillAreaOntologyImpactCurrentSchema =
  OntologyRecertificationImpactCurrentBaseSchema.extend({
    ontology_kind: z.literal('skill_area'),
  });

export const OntologyRecertificationImpactCountsSchema = z.object({
  scanned_count: z.number().int().nonnegative(),
  skipped_count: z.number().int().nonnegative(),
  unbound_count: z.number().int().nonnegative(),
  evidence_invalid_count: z.number().int().nonnegative(),
  evidence_mismatch_count: z.number().int().nonnegative(),
  aligned_count: z.number().int().nonnegative(),
  impacted_count: z.number().int().nonnegative(),
  unreadable_count: z.number().int().nonnegative(),
});

export const OntologyRecertificationImpactDriftRefSchema = z.object({
  bound_ontology_version: z.string(),
  changes_sha256: z.string().nullable(),
});

export const OntologyRecertificationImpactDriftReportSchema = z.object({
  bound_ontology_version: z.string(),
  report: OntologyDriftReportSchema,
});

export const OntologyRecertificationImpactItemSchema = z.object({
  publication_urn: z.string(),
  entity_type: z.enum(['SKILL_VERSION', 'AGENT_VERSION']),
  logical_key: z.string(),
  version: z.number().int(),
  lifecycle_status: z.enum(['certified', 'deprecated']),
  certified_at: z.string().nullable(),
  certification_expires_at: z.string().nullable(),
  version_ontology_version: z.string().nullable(),
  certification_ontology_version: z.string().nullable(),
  bound_ontology_version: z.string(),
  certification_policy_version: z.string().nullable(),
  certification_evidence_artifact_urn: z.string(),
  certification_evidence_sha256: z.string(),
  binding_source: z.literal('exact_certification_snapshot'),
  assessment: z.enum(['drift_detected', 'ontology_unreadable', 'evidence_mismatch']),
  reasons: z.array(z.string()),
  drift_ref: OntologyRecertificationImpactDriftRefSchema.nullable(),
  reason: z.string().optional(),
});

export const PublishedOntologyImpactItemSchema = z.object({
  publication_urn: z.string(),
  entity_type: z.enum(['SKILL_VERSION', 'AGENT_VERSION']),
  logical_key: z.string(),
  version: z.number().int(),
  lifecycle_status: z.enum(['published', 'deprecated']),
  published_at: z.string().nullable(),
  version_ontology_version: z.string().nullable(),
  version_policy_version: z.string().nullable(),
  validation_policy_version: z.string(),
  validation_policy_package_artifact_urn: z.string(),
  validation_policy_package_sha256: z.string(),
  bound_ontology_version: z.string(),
  validated_at: z.string(),
  validation_evidence_artifact_urn: z.string(),
  validation_evidence_sha256: z.string(),
  binding_source: z.literal('exact_validation_report_snapshot'),
  assessment: z.enum(['drift_detected', 'ontology_unreadable', 'evidence_mismatch']),
  reasons: z.array(z.string()),
  drift_ref: OntologyRecertificationImpactDriftRefSchema.nullable(),
  reason: z.string().optional(),
});
