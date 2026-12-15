import { z } from 'zod';

const Sha256Schema = z.string().regex(/^[0-9a-f]{64}$/);

const OntologyCurrentKindSchema = z.enum(['registry_shape', 'skill_area']);

export const OntologyCurrentTargetSchema = z.object({
  artifact_urn: z.string(),
  sha256: z.string(),
  ontology_version: z.string(),
  ontology_kind: OntologyCurrentKindSchema,
  ontology_format: z.enum(['legacy-json-v1', 'owl-turtle']),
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

export const ListOntologyCurrentOutputSchema = z.object({
  ontology_current: z.array(OntologyCurrentStatusSchema),
});

const createOntologyCurrentCommon = {
  declaration_id: z.string().min(1).max(200),
  ontology_kind: OntologyCurrentKindSchema,
  expected_current_declaration_sha256: Sha256Schema.nullable(),
  rationale: z.string().min(1).max(2_000),
};

export const CreateOntologyCurrentInputSchema = z.discriminatedUnion('action', [
  z.object({
    ...createOntologyCurrentCommon,
    action: z.literal('declare'),
    ontology_version: z.string().min(1).max(200),
  }),
  z.object({
    ...createOntologyCurrentCommon,
    action: z.literal('clear'),
  }).strict(),
]);

export const CreateOntologyCurrentOutputSchema = z.object({
  ontology_current: z.array(OntologyCurrentStatusSchema),
  declaration: OntologyCurrentDeclarationSchema,
  created: z.boolean(),
});

export type CreateOntologyCurrentInput = z.infer<typeof CreateOntologyCurrentInputSchema>;
