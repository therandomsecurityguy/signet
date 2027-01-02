import { z } from 'zod';

export const OntologyPackageFormatSchema = z.enum(['legacy-json-v1', 'owl-turtle']);
export const OntologyReasoningProfileSchema = z.enum([
  'signet-owl-profile-v1',
  'signet-owl-profile-v2',
  'signet-owl-profile-v3',
  'signet-owl-profile-v4',
  'signet-owl-profile-v5',
  'signet-owl-profile-v6',
  'signet-owl-profile-v7',
  'signet-owl-profile-v8',
  'signet-owl-profile-v9',
  'signet-owl-profile-v10',
  'signet-owl-profile-v11',
  'signet-owl-profile-v12',
]);

export const OntologyNormalizedAxiomCountsSchema = z.object({
  concepts: z.number().int().nonnegative(),
  subclass_relationships: z.number().int().nonnegative(),
  disjoint_pairs: z.number().int().nonnegative(),
  equivalences: z.number().int().nonnegative(),
  subclass_expressions: z.number().int().nonnegative(),
  properties: z.number().int().nonnegative().optional(),
  property_restrictions: z.number().int().nonnegative().optional(),
  individuals: z.number().int().nonnegative().optional(),
  individual_assertions: z.number().int().nonnegative().optional(),
  class_keys: z.number().int().nonnegative().optional(),
});

export const CreateOntologyPackageInputSchema = z
  .object({
    ontology_version: z.string().min(1).max(200),
    supersedes_ontology_version: z.string().min(1).max(200).optional(),
    author: z.string().min(1).max(200),
    ontology: z.unknown(),
    /**
     * Omit for the legacy JSON ontology document format (the kind lives
     * inside the document). Set to "owl-turtle" to register authored OWL
     * Turtle; the registry kind is then an envelope field.
     */
    ontology_format: z.literal('owl-turtle').optional(),
    ontology_kind: z.enum(['registry_shape', 'skill_area']).optional(),
    /** Authored OWL profile version (v1 default; v2 class axioms, v3 local imports, v4 object properties/restrictions, v5 SKOS mapping, v6 imported IRI resolution/equivalentProperty, v7 bounded nested expressions, v8 property characteristics/owl:inverseOf, v9 propertyDisjointWith/propertyChainAxiom, v10 object cardinality/hasSelf, v11 bounded data properties/data restrictions, v12 bounded named individuals/assertions/owl:sameAs/owl:differentFrom/owl:AllDifferent/object hasValue/owl:oneOf/owl:disjointUnionOf/owl:hasKey). */
    reasoning_profile: OntologyReasoningProfileSchema.optional(),
    description: z.string().min(1).max(2_000).optional(),
  })
  .superRefine((value, ctx) => {
    if (value.ontology_format === 'owl-turtle') {
      if (typeof value.ontology !== 'string') {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['ontology'],
          message: 'ontology must be a Turtle string when ontology_format is "owl-turtle".',
        });
      }
      if (value.ontology_kind === undefined) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['ontology_kind'],
          message: 'ontology_kind is required when ontology_format is "owl-turtle".',
        });
      }
    } else {
      if (value.ontology_kind !== undefined) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['ontology_kind'],
          message: 'ontology_kind is only accepted with ontology_format "owl-turtle".',
        });
      }
      if (value.reasoning_profile !== undefined) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['reasoning_profile'],
          message: 'reasoning_profile is only accepted with ontology_format "owl-turtle".',
        });
      }
    }
  });

export const OntologyPackageDetailsSchema = z.object({
  artifact_urn: z.string(),
  sha256: z.string(),
  ontology_version: z.string(),
  supersedes_ontology_version: z.string().optional(),
  superseded_by_ontology_versions: z.array(z.string()),
  ontology_kind: z.enum(['registry_shape', 'skill_area']),
  ontology_format: OntologyPackageFormatSchema,
  reasoning_profile: OntologyReasoningProfileSchema,
  normalized_axiom_counts: OntologyNormalizedAxiomCountsSchema,
  /** Direct local package imports (profile v3/v4; empty in v1/v2). */
  imports: z.array(z.string()),
  /** RDFC-1.0 canonical digest over the ontology's semantic projection (format-independent). */
  canonical_rdf_sha256: z.string(),
  canonical_rdf_artifact_urn: z.string(),
  created_by: z.string(),
  created_at: z.string(),
  description: z.string().optional(),
  ontology: z.unknown(),
});

export const ListOntologyPackagesOutputSchema = z.object({
  ontology_packages: z.array(OntologyPackageDetailsSchema),
});

export type CreateOntologyPackageInput = z.infer<typeof CreateOntologyPackageInputSchema>;
