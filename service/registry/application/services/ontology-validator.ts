/**
 * Ontology validation for capability claims.
 *
 * Ontology packages are versioned, content-addressed documents in two
 * kinds, kept architecturally separate per the governance model:
 * - `registry_shape`: governs lifecycle, publication, evidence, and
 *   certification vocabulary (registered for governance evidence; not
 *   executed against capability claims)
 * - `skill_area`: describes domain concepts that skill/agent capability
 *   claims must bind to, plus prohibited semantic combinations
 *
 * Ontology validation ensures semantic coherence beyond structural
 * shape: every capability claim must bind to a known concept in the
 * resolved normative skill-area ontology, and no claim set may contain
 * concepts declared disjoint (directly or through normalized
 * equivalences/class expressions). Unmapped claims are reported as de
 * facto vocabulary candidates (evidence for future normative promotion).
 *
 * Violations reuse the SHACL result vocabulary from the SHACL-like
 * policy layer so all validation layers share one report format.
 */

import type { ValidationViolation } from './shacl-like-validator.js';
import {
  normalizeOntologyDocument,
  ONTOLOGY_MAX_ALIASES,
  ONTOLOGY_MAX_NESTED_EXPRESSION_DEPTH,
  ONTOLOGY_MAX_NESTED_EXPRESSION_NODES,
  ONTOLOGY_MAX_OBJECT_CARDINALITY,
  ONTOLOGY_MAX_PROPERTIES,
  ONTOLOGY_MAX_PROPERTY_CHAIN_AXIOMS,
  ONTOLOGY_MAX_PROPERTY_CHAIN_LENGTH,
  type NormalizedOntology,
} from './normalized-ontology.js';
import {
  normalizeOntologyImportRef,
  ONTOLOGY_MAX_DIRECT_IMPORTS,
  type OntologyImportRef,
} from './ontology-imports.js';
import {
  ONTOLOGY_REASONING_PROFILES,
  ontologyProfileSupportsClassExpressions,
  ontologyProfileSupportsDataProperties,
  ontologyProfileSupportsEquivalentProperty,
  ontologyProfileSupportsImports,
  ontologyProfileSupportsHasSelf,
  ontologyProfileSupportsInverseOf,
  ontologyProfileSupportsObjectCardinality,
  ontologyProfileSupportsPropertyCharacteristics,
  ontologyProfileSupportsPropertyChains,
  ontologyProfileSupportsPropertyDisjointWith,
  ontologyProfileSupportsNestedExpressions,
  ontologyProfileSupportsObjectProperties,
  ontologyProfileSupportsSkosMapping,
  type OntologyReasoningProfile,
} from './ontology-profiles.js';
import {
  normalizeOntologyDataLiteral,
  OntologyDataError,
  requireOntologyDataDatatype,
} from './ontology-data.js';

export type { OntologyReasoningProfile } from './ontology-profiles.js';
export { ONTOLOGY_REASONING_PROFILES } from './ontology-profiles.js';

export type OntologyKind = 'registry_shape' | 'skill_area';

export type OntologyConcept = {
  id: string;
  label?: string;
  aliases?: string[];
  parents?: string[];
};

/**
 * Bounded class expressions accepted by profiles v2–v7. Flat forms for v2+
 * use declared named class ids; v7 adds recursive `operands`/`operand` forms
 * bounded by depth and node limits. Union/intersection operands are
 * commutative and canonicalized deterministically.
 */
export const ONTOLOGY_CARDINALITY_KINDS = ['min', 'max', 'exact'] as const;
export type OntologyCardinalityKind = (typeof ONTOLOGY_CARDINALITY_KINDS)[number];

export type OntologyClassExpression =
  | { type: 'class'; id: string }
  | { type: 'union'; members: string[] }
  | { type: 'intersection'; members: string[] }
  | { type: 'union'; operands: OntologyClassExpression[] }
  | { type: 'intersection'; operands: OntologyClassExpression[] }
  | { type: 'complement'; id: string }
  | { type: 'complement'; operand: OntologyClassExpression }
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
      operand: OntologyClassExpression;
    }
  | { type: 'hasSelf'; property: string }
  | {
      type: 'cardinality';
      property: string;
      kind: OntologyCardinalityKind;
      value: number;
      target?: string;
    }
  | {
      type: 'dataRestriction';
      property: string;
      quantifier: 'some' | 'all';
      datatype: string;
    }
  | {
      type: 'dataHasValue';
      property: string;
      value: string;
      datatype: string;
    }
  | {
      type: 'dataCardinality';
      property: string;
      kind: OntologyCardinalityKind;
      value: number;
      datatype?: string;
    };

export const ONTOLOGY_PROPERTY_CHARACTERISTICS = [
  'functional',
  'inverse_functional',
  'transitive',
  'symmetric',
  'asymmetric',
  'reflexive',
  'irreflexive',
] as const;

export type OntologyPropertyCharacteristic =
  (typeof ONTOLOGY_PROPERTY_CHARACTERISTICS)[number];

export type OntologyPropertyKind = 'object' | 'data';

export type OntologyPropertyDefinition = {
  id: string;
  /** Absent means `object` (legacy/object property); `data` marks a v11 datatype property. */
  kind?: 'data';
  label?: string;
  super_properties?: string[];
  equivalent_properties?: string[];
  domain?: string[];
  /** Class ids for object properties; bounded XSD datatype IRIs for data properties. */
  range?: string[];
  inverse_of?: string;
  characteristics?: OntologyPropertyCharacteristic[];
  disjoint_properties?: string[];
  property_chains?: string[][];
};

export type OntologyEquivalence = {
  class_id: string;
  expression: OntologyClassExpression;
};

export type OntologySubclassExpression = {
  class_id: string;
  expression: OntologyClassExpression;
};

export type OntologyDocument = {
  kind: OntologyKind;
  concepts: OntologyConcept[];
  disjoint: Array<[string, string]>;
  /** Absent means `signet-owl-profile-v1` for legacy JSON documents. */
  reasoning_profile?: OntologyReasoningProfile;
  /** Profile v2 only: named/simple-expression equivalences. */
  equivalences?: OntologyEquivalence[];
  /** Profile v2/v3: `class_id rdfs:subClassOf <expression>`. */
  subclass_expressions?: OntologySubclassExpression[];
  /** Profile v3+: exact local immutable package imports. */
  imports?: OntologyImportRef[];
  /** Profile v4+: bounded object-property declarations/axioms. */
  properties?: OntologyPropertyDefinition[];
};

export class OntologyDocumentError extends Error {
  constructor(
    message: string,
    readonly code: string = 'ONTOLOGY_DOCUMENT_INVALID',
  ) {
    super(message);
    this.name = 'OntologyDocumentError';
  }
}

export function parseOntologyDocument(raw: unknown): OntologyDocument {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new OntologyDocumentError('Ontology document must be a JSON object.');
  }
  const record = raw as Record<string, unknown>;
  const kind = record['kind'];
  if (kind !== 'registry_shape' && kind !== 'skill_area') {
    throw new OntologyDocumentError('Ontology document kind must be registry_shape or skill_area.');
  }
  const rawProfile = record['reasoning_profile'];
  let reasoningProfile: OntologyReasoningProfile | undefined;
  if (rawProfile !== undefined) {
    if (
      typeof rawProfile !== 'string' ||
      !ONTOLOGY_REASONING_PROFILES.includes(rawProfile as OntologyReasoningProfile)
    ) {
      throw new OntologyDocumentError(
        `Ontology document reasoning_profile must be one of: ${ONTOLOGY_REASONING_PROFILES.join(', ')}.`,
      );
    }
    reasoningProfile = rawProfile as OntologyReasoningProfile;
  }
  const profile = reasoningProfile ?? 'signet-owl-profile-v1';
  const concepts = record['concepts'];
  if (!Array.isArray(concepts) || concepts.length === 0) {
    throw new OntologyDocumentError('Ontology document must contain a non-empty concepts array.');
  }
  const parsedConcepts = concepts.map((concept, index) =>
    parseConcept(concept, index, profile),
  );
  const ids = new Set<string>();
  for (const concept of parsedConcepts) {
    if (ids.has(concept.id)) {
      throw new OntologyDocumentError(`Duplicate concept id: ${concept.id}`);
    }
    ids.add(concept.id);
  }
  for (const concept of parsedConcepts) {
    for (const parent of concept.parents ?? []) {
      if (!ids.has(parent)) {
        throw new OntologyDocumentError(`Concept ${concept.id} references unknown parent concept: ${parent}`);
      }
    }
  }
  const disjoint = record['disjoint'];
  if (disjoint !== undefined && !Array.isArray(disjoint)) {
    throw new OntologyDocumentError('Ontology document disjoint must be an array of concept id pairs.');
  }
  const parsedDisjoint: Array<[string, string]> = (disjoint ?? []).map((pair, index) => {
    if (!Array.isArray(pair) || pair.length !== 2 || typeof pair[0] !== 'string' || typeof pair[1] !== 'string') {
      throw new OntologyDocumentError(`Disjoint entry at index ${index} must be a pair of concept ids.`);
    }
    for (const id of pair as string[]) {
      if (!ids.has(id)) {
        throw new OntologyDocumentError(`Disjoint entry references unknown concept: ${id}`);
      }
    }
    return [pair[0] as string, pair[1] as string];
  });

  const hasV2Fields =
    record['equivalences'] !== undefined || record['subclass_expressions'] !== undefined;
  const hasPropertyFields = record['properties'] !== undefined;
  const supportsClassExpressions = ontologyProfileSupportsClassExpressions(profile);
  if (!supportsClassExpressions) {
    if (hasV2Fields) {
      throw new OntologyDocumentError(
        'Ontology document equivalences/subclass_expressions require reasoning_profile "signet-owl-profile-v2" or later.',
      );
    }
    if (record['imports'] !== undefined) {
      throw new OntologyDocumentError(
        'Ontology document imports require reasoning_profile "signet-owl-profile-v3" or later.',
      );
    }
    if (hasPropertyFields) {
      throw new OntologyDocumentError(
        'Ontology document properties require reasoning_profile "signet-owl-profile-v4" or later.',
      );
    }
    // Absent profile or explicit v1 both preserve the historical v1 shape.
    return { kind, concepts: parsedConcepts, disjoint: parsedDisjoint };
  }
  if (!ontologyProfileSupportsObjectProperties(profile) && hasPropertyFields) {
    throw new OntologyDocumentError(
      'Ontology document properties require reasoning_profile "signet-owl-profile-v4" or later.',
    );
  }
  const properties = ontologyProfileSupportsObjectProperties(profile)
    ? parseProperties(record['properties'], ids, profile)
    : [];
  const propertyIds = new Set(properties.map((property) => property.id));
  const propertyKinds = new Map<string, OntologyPropertyKind>(
    properties.map((property) => [property.id, property.kind === 'data' ? 'data' : 'object']),
  );
  const allowRestrictions = ontologyProfileSupportsObjectProperties(profile);
  const allowNested = ontologyProfileSupportsNestedExpressions(profile);
  const allowCardinality = ontologyProfileSupportsObjectCardinality(profile);
  const allowHasSelf = ontologyProfileSupportsHasSelf(profile);
  const allowDataProperties = ontologyProfileSupportsDataProperties(profile);
  const expressionBudget = { nodes: 0 };
  const equivalences = parseEquivalenceList(
    record['equivalences'],
    ids,
    'equivalences',
    allowRestrictions,
    propertyIds,
    allowNested,
    allowCardinality,
    allowHasSelf,
    expressionBudget,
    propertyKinds,
    allowDataProperties,
  );
  const subclassExpressions = parseSubclassExpressionList(
    record['subclass_expressions'],
    ids,
    'subclass_expressions',
    allowRestrictions,
    propertyIds,
    allowNested,
    allowCardinality,
    allowHasSelf,
    expressionBudget,
    propertyKinds,
    allowDataProperties,
  );
  if (!ontologyProfileSupportsImports(profile)) {
    if (record['imports'] !== undefined) {
      throw new OntologyDocumentError(
        'Ontology document imports require reasoning_profile "signet-owl-profile-v3" or later.',
      );
    }
    return {
      kind,
      concepts: parsedConcepts,
      disjoint: parsedDisjoint,
      reasoning_profile: profile,
      equivalences,
      subclass_expressions: subclassExpressions,
    };
  }
  const imports = parseImportList(record['imports']);
  return {
    kind,
    concepts: parsedConcepts,
    disjoint: parsedDisjoint,
    reasoning_profile: profile,
    equivalences,
    subclass_expressions: subclassExpressions,
    imports,
    ...(ontologyProfileSupportsObjectProperties(profile) ? { properties } : {}),
  };
}

function parseImportList(raw: unknown): OntologyImportRef[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw)) {
    throw new OntologyDocumentError('Ontology document imports must be an array of local import references.');
  }
  if (raw.length > ONTOLOGY_MAX_DIRECT_IMPORTS) {
    throw new OntologyDocumentError(
      `Ontology document may declare at most ${ONTOLOGY_MAX_DIRECT_IMPORTS} direct imports.`,
    );
  }
  const byKey = new Map<string, OntologyImportRef>();
  try {
    for (const entry of raw) {
      const ref = normalizeOntologyImportRef(entry);
      byKey.set(`${ref.ontology_version}\u0000${ref.sha256}`, ref);
    }
  } catch (err) {
    throw new OntologyDocumentError(err instanceof Error ? err.message : 'Invalid ontology import reference.');
  }
  return [...byKey.values()].sort((left, right) =>
    left.ontology_version === right.ontology_version
      ? left.sha256 < right.sha256
        ? -1
        : left.sha256 > right.sha256
          ? 1
          : 0
      : left.ontology_version < right.ontology_version
        ? -1
        : 1,
  );
}

function parseProperties(
  raw: unknown,
  conceptIds: Set<string>,
  profile: OntologyReasoningProfile,
): OntologyPropertyDefinition[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.length > ONTOLOGY_MAX_PROPERTIES) {
    throw new OntologyDocumentError(
      `Ontology document properties must be an array of at most ${ONTOLOGY_MAX_PROPERTIES} property definitions.`,
    );
  }
  const supportsEquivalent = ontologyProfileSupportsEquivalentProperty(profile);
  const supportsInverseOf = ontologyProfileSupportsInverseOf(profile);
  const supportsCharacteristics = ontologyProfileSupportsPropertyCharacteristics(profile);
  const supportsPropertyDisjointWith = ontologyProfileSupportsPropertyDisjointWith(profile);
  const supportsPropertyChains = ontologyProfileSupportsPropertyChains(profile);
  const supportsDataProperties = ontologyProfileSupportsDataProperties(profile);
  let totalPropertyChains = 0;
  const parsed = raw.map((entry, index) => {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new OntologyDocumentError(`Property at index ${index} must be an object.`);
    }
    const record = entry as Record<string, unknown>;
    const id = record['id'];
    if (typeof id !== 'string' || id.length === 0 || /[\x00-\x1f\x7f]/.test(id)) {
      throw new OntologyDocumentError(`Property at index ${index} requires a non-empty string id.`);
    }
    if (record['label'] !== undefined && typeof record['label'] !== 'string') {
      throw new OntologyDocumentError(`Property ${id} label must be a string.`);
    }
    const rawKind = record['kind'];
    let propertyKind: OntologyPropertyKind = 'object';
    if (rawKind !== undefined) {
      if (rawKind !== 'object' && rawKind !== 'data') {
        throw new OntologyDocumentError(
          `Property ${id} kind must be "object" or "data".`,
        );
      }
      if (!supportsDataProperties) {
        throw new OntologyDocumentError(
          `Ontology document property kind requires reasoning_profile "signet-owl-profile-v11" or later.`,
          'OWL_PROPERTY_AXIOM_UNSUPPORTED',
        );
      }
      propertyKind = rawKind;
    }
    if (propertyKind === 'data') {
      if (record['inverse_of'] !== undefined) {
        throw new OntologyDocumentError(
          `Property ${id} is a data property; inverse_of is only supported on object properties.`,
          'OWL_PROPERTY_AXIOM_UNSUPPORTED',
        );
      }
      for (const field of [
        'equivalent_properties',
        'disjoint_properties',
        'property_chains',
      ] as const) {
        const value = record[field];
        if (Array.isArray(value) && value.length > 0) {
          throw new OntologyDocumentError(
            `Property ${id} is a data property; ${field} is only supported on object properties.`,
            'OWL_PROPERTY_AXIOM_UNSUPPORTED',
          );
        }
      }
    }
    if (record['inverse_of'] !== undefined) {
      if (!supportsInverseOf) {
        throw new OntologyDocumentError(
          `Ontology document property inverse_of requires reasoning_profile "signet-owl-profile-v8" or later.`,
          'OWL_PROPERTY_AXIOM_UNSUPPORTED',
        );
      }
      if (
        typeof record['inverse_of'] !== 'string' ||
        record['inverse_of'].length === 0 ||
        /[\x00-\x1f\x7f]/.test(record['inverse_of'])
      ) {
        throw new OntologyDocumentError(`Property ${id} inverse_of must be a non-empty string id.`);
      }
    }
    if (record['characteristics'] !== undefined) {
      if (!supportsCharacteristics) {
        throw new OntologyDocumentError(
          `Ontology document property characteristics require reasoning_profile "signet-owl-profile-v8" or later.`,
          'OWL_PROPERTY_AXIOM_UNSUPPORTED',
        );
      }
      const rawCharacteristics = record['characteristics'];
      if (
        !Array.isArray(rawCharacteristics) ||
        rawCharacteristics.some(
          (value) =>
            typeof value !== 'string' ||
            !(ONTOLOGY_PROPERTY_CHARACTERISTICS as readonly string[]).includes(value),
        )
      ) {
        throw new OntologyDocumentError(
          `Property ${id} characteristics must be an array of ${ONTOLOGY_PROPERTY_CHARACTERISTICS.join(', ')}.`,
        );
      }
      if (
        propertyKind === 'data' &&
        rawCharacteristics.some((value) => value !== 'functional')
      ) {
        throw new OntologyDocumentError(
          `Data property ${id} only supports the functional characteristic.`,
          'OWL_PROPERTY_AXIOM_UNSUPPORTED',
        );
      }
    }
    if (record['disjoint_properties'] !== undefined) {
      if (!supportsPropertyDisjointWith) {
        throw new OntologyDocumentError(
          `Ontology document property disjoint_properties requires reasoning_profile "signet-owl-profile-v9" or later.`,
          'OWL_PROPERTY_AXIOM_UNSUPPORTED',
        );
      }
      const rawDisjoint = record['disjoint_properties'];
      if (
        !Array.isArray(rawDisjoint) ||
        rawDisjoint.some((value) => typeof value !== 'string' || value.length === 0)
      ) {
        throw new OntologyDocumentError(
          `Property ${id} disjoint_properties must be an array of non-empty property id strings.`,
        );
      }
      if (rawDisjoint.length > ONTOLOGY_MAX_PROPERTIES) {
        throw new OntologyDocumentError(
          `Property ${id} disjoint_properties exceeds the limit of ${ONTOLOGY_MAX_PROPERTIES} entries.`,
          'OWL_LIMIT_EXCEEDED',
        );
      }
    }
    if (record['property_chains'] !== undefined) {
      if (!supportsPropertyChains) {
        throw new OntologyDocumentError(
          `Ontology document property property_chains requires reasoning_profile "signet-owl-profile-v9" or later.`,
          'OWL_PROPERTY_AXIOM_UNSUPPORTED',
        );
      }
      const rawChains = record['property_chains'];
      if (!Array.isArray(rawChains)) {
        throw new OntologyDocumentError(
          `Property ${id} property_chains must be an array of property-id chains.`,
          'OWL_PROPERTY_CHAIN_INVALID',
        );
      }
      for (const chain of rawChains) {
        if (
          !Array.isArray(chain) ||
          chain.length < 1 ||
          chain.some((value) => typeof value !== 'string' || value.length === 0)
        ) {
          throw new OntologyDocumentError(
            `Property ${id} property_chains entries must be non-empty arrays of property ids.`,
            'OWL_PROPERTY_CHAIN_INVALID',
          );
        }
        if (chain.length > ONTOLOGY_MAX_PROPERTY_CHAIN_LENGTH) {
          throw new OntologyDocumentError(
            `Property ${id} property chain exceeds the length limit of ${ONTOLOGY_MAX_PROPERTY_CHAIN_LENGTH}.`,
            'OWL_LIMIT_EXCEEDED',
          );
        }
        totalPropertyChains += 1;
        if (totalPropertyChains > ONTOLOGY_MAX_PROPERTY_CHAIN_AXIOMS) {
          throw new OntologyDocumentError(
            `Ontology document exceeds the property-chain axiom limit of ${ONTOLOGY_MAX_PROPERTY_CHAIN_AXIOMS}.`,
            'OWL_LIMIT_EXCEEDED',
          );
        }
      }
    }
    for (const field of ['super_properties', 'equivalent_properties', 'domain', 'range'] as const) {
      if (field === 'equivalent_properties' && !supportsEquivalent) {
        if (record[field] !== undefined) {
          throw new OntologyDocumentError(
            `Ontology document property equivalent_properties requires reasoning_profile "signet-owl-profile-v6" or later.`,
          );
        }
        continue;
      }
      const value = record[field];
      if (value !== undefined && (!Array.isArray(value) || value.some((ref) => typeof ref !== 'string'))) {
        throw new OntologyDocumentError(`Property ${id} ${field} must be an array of string ids.`);
      }
    }
    for (const ref of (record['domain'] as string[] | undefined) ?? []) {
      if (!conceptIds.has(ref)) {
        throw new OntologyDocumentError(`Property ${id} domain references unknown concept: ${ref}`);
      }
    }
    for (const ref of (record['range'] as string[] | undefined) ?? []) {
      if (propertyKind === 'data') {
        try {
          requireOntologyDataDatatype(ref, `Property ${id} range`);
        } catch (err) {
          if (err instanceof OntologyDataError) {
            throw new OntologyDocumentError(err.message, err.code);
          }
          throw err;
        }
      } else if (!conceptIds.has(ref)) {
        throw new OntologyDocumentError(`Property ${id} range references unknown concept: ${ref}`);
      }
    }
    return {
      id,
      ...(propertyKind === 'data' ? { kind: 'data' as const } : {}),
      ...(typeof record['label'] === 'string' ? { label: record['label'] } : {}),
      ...(record['super_properties'] ? { super_properties: record['super_properties'] as string[] } : {}),
      ...(record['equivalent_properties'] && supportsEquivalent
        ? { equivalent_properties: record['equivalent_properties'] as string[] }
        : {}),
      ...(record['domain'] ? { domain: record['domain'] as string[] } : {}),
      ...(record['range'] ? { range: record['range'] as string[] } : {}),
      ...(typeof record['inverse_of'] === 'string' && supportsInverseOf
        ? { inverse_of: record['inverse_of'] }
        : {}),
      ...(Array.isArray(record['characteristics']) && supportsCharacteristics
        ? {
            characteristics: [
              ...new Set(record['characteristics'] as OntologyPropertyCharacteristic[]),
            ].sort(),
          }
        : {}),
      ...(Array.isArray(record['disjoint_properties']) && supportsPropertyDisjointWith
        ? {
            disjoint_properties: [
              ...new Set(record['disjoint_properties'] as string[]),
            ].sort(),
          }
        : {}),
      ...(Array.isArray(record['property_chains']) && supportsPropertyChains
        ? {
            property_chains: [
              ...new Map(
                (record['property_chains'] as string[][]).map((chain) => [
                  JSON.stringify(chain),
                  [...chain],
                ]),
              ).entries(),
            ]
              .sort((left, right) => (left[0] < right[0] ? -1 : left[0] > right[0] ? 1 : 0))
              .map(([, chain]) => chain),
          }
        : {}),
    };
  });
  const propertyIds = new Set(parsed.map((property) => property.id));
  if (propertyIds.size !== parsed.length) {
    throw new OntologyDocumentError('Ontology document contains duplicate property id.');
  }
  const propertyKinds = new Map<string, OntologyPropertyKind>(
    parsed.map((property) => [property.id, property.kind === 'data' ? 'data' : 'object']),
  );
  const requireSameKind = (property: OntologyPropertyDefinition, target: string, field: string): void => {
    if (!propertyIds.has(target)) {
      throw new OntologyDocumentError(
        `Property ${property.id} ${field} references unknown property: ${target}`,
      );
    }
    const ownKind = propertyKinds.get(property.id)!;
    if (propertyKinds.get(target) !== ownKind) {
      throw new OntologyDocumentError(
        `OWL_PROPERTY_KIND_MISMATCH: Property ${property.id} ${field} references ${ownKind === 'data' ? 'an object' : 'a data'} property: ${target}.`,
        'OWL_PROPERTY_KIND_MISMATCH',
      );
    }
  };
  const requireObjectTarget = (
    property: OntologyPropertyDefinition,
    target: string,
    field: string,
  ): void => {
    if (!propertyIds.has(target)) {
      throw new OntologyDocumentError(
        `Property ${property.id} ${field} references unknown property: ${target}`,
      );
    }
    if (propertyKinds.get(target) !== 'object') {
      throw new OntologyDocumentError(
        `OWL_PROPERTY_KIND_MISMATCH: Property ${property.id} ${field} requires an object property: ${target}.`,
        'OWL_PROPERTY_KIND_MISMATCH',
      );
    }
  };
  for (const property of parsed) {
    for (const parent of property.super_properties ?? []) {
      requireSameKind(property, parent, 'super_properties');
    }
    for (const equivalent of property.equivalent_properties ?? []) {
      requireObjectTarget(property, equivalent, 'equivalent_properties');
      if (equivalent === property.id) {
        throw new OntologyDocumentError(
          `OWL_PROPERTY_CYCLE: Property ${property.id} cannot be equivalent to itself.`,
          'OWL_PROPERTY_CYCLE',
        );
      }
    }
    if (property.inverse_of !== undefined) {
      requireObjectTarget(property, property.inverse_of, 'inverse_of');
    }
    for (const disjoint of property.disjoint_properties ?? []) {
      requireObjectTarget(property, disjoint, 'disjoint_properties');
    }
    for (const chain of property.property_chains ?? []) {
      for (const member of chain) {
        requireObjectTarget(property, member, 'property_chain');
      }
    }
  }
  return parsed;
}

function parseEquivalenceList(
  raw: unknown,
  ids: Set<string>,
  field: string,
  allowRestrictions = false,
  propertyIds: Set<string> = new Set(),
  allowNested = false,
  allowCardinality = false,
  allowHasSelf = false,
  budget: { nodes: number } = { nodes: 0 },
  propertyKinds: ReadonlyMap<string, OntologyPropertyKind> = new Map(),
  allowDataProperties = false,
): OntologyEquivalence[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw)) {
    throw new OntologyDocumentError(`Ontology document ${field} must be an array.`);
  }
  return raw.map((entry, index) => {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new OntologyDocumentError(`${field} entry at index ${index} must be an object.`);
    }
    const record = entry as Record<string, unknown>;
    const classId = record['class_id'];
    if (typeof classId !== 'string' || !ids.has(classId)) {
      throw new OntologyDocumentError(`${field} entry at index ${index} references unknown class: ${String(classId)}`);
    }
    return {
      class_id: classId,
      expression: parseClassExpression(
        record['expression'],
        ids,
        `${field}[${index}]`,
        allowRestrictions,
        propertyIds,
        allowNested,
        allowCardinality,
        allowHasSelf,
        0,
        budget,
        propertyKinds,
        allowDataProperties,
      ),
    };
  });
}

function parseSubclassExpressionList(
  raw: unknown,
  ids: Set<string>,
  field: string,
  allowRestrictions = false,
  propertyIds: Set<string> = new Set(),
  allowNested = false,
  allowCardinality = false,
  allowHasSelf = false,
  budget: { nodes: number } = { nodes: 0 },
  propertyKinds: ReadonlyMap<string, OntologyPropertyKind> = new Map(),
  allowDataProperties = false,
): OntologySubclassExpression[] {
  return parseEquivalenceList(
    raw,
    ids,
    field,
    allowRestrictions,
    propertyIds,
    allowNested,
    allowCardinality,
    allowHasSelf,
    budget,
    propertyKinds,
    allowDataProperties,
  );
}

function parseClassExpression(
  raw: unknown,
  ids: Set<string>,
  context: string,
  allowRestrictions = false,
  propertyIds: Set<string> = new Set(),
  allowNested = false,
  allowCardinality = false,
  allowHasSelf = false,
  depth = 0,
  budget: { nodes: number } = { nodes: 0 },
  propertyKinds: ReadonlyMap<string, OntologyPropertyKind> = new Map(),
  allowDataProperties = false,
): OntologyClassExpression {
  budget.nodes += 1;
  if (budget.nodes > ONTOLOGY_MAX_NESTED_EXPRESSION_NODES) {
    throw new OntologyDocumentError(
      `Ontology class expressions exceed the total node limit of ${ONTOLOGY_MAX_NESTED_EXPRESSION_NODES}.`,
    );
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new OntologyDocumentError(`${context} expression must be an object.`);
  }
  const record = raw as Record<string, unknown>;
  const type = record['type'];
  if (type === 'class') {
    const id = record['id'];
    if (typeof id !== 'string' || !ids.has(id)) {
      throw new OntologyDocumentError(`${context} class expression references unknown class: ${String(id)}`);
    }
    return { type, id };
  }
  if (depth > ONTOLOGY_MAX_NESTED_EXPRESSION_DEPTH) {
    throw new OntologyDocumentError(
      `${context} nested class expression depth exceeds ${ONTOLOGY_MAX_NESTED_EXPRESSION_DEPTH}.`,
    );
  }
  if (type === 'complement') {
    const hasId = record['id'] !== undefined;
    const hasOperand = record['operand'] !== undefined;
    if (hasId === hasOperand) {
      throw new OntologyDocumentError(
        `${context} complement expression requires exactly one of id or operand.`,
      );
    }
    if (hasId) {
      const id = record['id'];
      if (typeof id !== 'string' || !ids.has(id)) {
        throw new OntologyDocumentError(`${context} complement expression references unknown class: ${String(id)}`);
      }
      return { type, id };
    }
    if (!allowNested) {
      throw new OntologyDocumentError(
        `${context} nested complement expression requires reasoning_profile "signet-owl-profile-v7".`,
      );
    }
    return {
      type,
      operand: parseClassExpression(
        record['operand'],
        ids,
        `${context}.operand`,
        allowRestrictions,
        propertyIds,
        allowNested,
        allowCardinality,
        allowHasSelf,
        depth + 1,
        budget,
        propertyKinds,
        allowDataProperties,
      ),
    };
  }
  if (type === 'union' || type === 'intersection') {
    const hasMembers = record['members'] !== undefined;
    const hasOperands = record['operands'] !== undefined;
    if (hasMembers && hasOperands) {
      throw new OntologyDocumentError(
        `${context} ${type} expression must use either members or operands, not both.`,
      );
    }
    if (hasMembers) {
      const members = record['members'];
      if (
        !Array.isArray(members) ||
        members.length === 0 ||
        members.some((member) => typeof member !== 'string' || !ids.has(member))
      ) {
        throw new OntologyDocumentError(
          `${context} ${type} expression members must be a non-empty array of declared class ids.`,
        );
      }
      return type === 'union'
        ? { type: 'union', members: members as string[] }
        : { type: 'intersection', members: members as string[] };
    }
    if (!hasOperands) {
      throw new OntologyDocumentError(
        `${context} ${type} expression requires a non-empty members or operands array.`,
      );
    }
    if (!allowNested) {
      throw new OntologyDocumentError(
        `${context} nested ${type} expression requires reasoning_profile "signet-owl-profile-v7".`,
      );
    }
    const operands = record['operands'];
    if (!Array.isArray(operands) || operands.length === 0) {
      throw new OntologyDocumentError(
        `${context} ${type} expression operands must be a non-empty array of class expressions.`,
      );
    }
    const parsedOperands = operands.map((operand, index) =>
      parseClassExpression(
        operand,
        ids,
        `${context}.operands[${index}]`,
        allowRestrictions,
        propertyIds,
        allowNested,
        allowCardinality,
        allowHasSelf,
        depth + 1,
        budget,
        propertyKinds,
        allowDataProperties,
      ),
    );
    return type === 'union'
      ? { type: 'union', operands: parsedOperands }
      : { type: 'intersection', operands: parsedOperands };
  }
  const requireExpressionProperty = (
    property: unknown,
    label: string,
    expectedKind: OntologyPropertyKind,
  ): string => {
    if (typeof property !== 'string' || !propertyIds.has(property)) {
      throw new OntologyDocumentError(
        `${context} ${label} references unknown property: ${String(property)}`,
      );
    }
    if (propertyKinds.get(property) !== expectedKind) {
      throw new OntologyDocumentError(
        `OWL_PROPERTY_KIND_MISMATCH: ${context} ${label} requires a${
          expectedKind === 'object' ? 'n object' : ' data'
        } property: ${property}.`,
        'OWL_PROPERTY_KIND_MISMATCH',
      );
    }
    return property;
  };
  const parseDataLiteral = (
    rawValue: unknown,
    rawDatatype: unknown,
    label: string,
  ): { value: string; datatype: string } => {
    if (typeof rawDatatype !== 'string') {
      throw new OntologyDocumentError(
        `${context} ${label} requires a datatype IRI string.`,
        'OWL_DATA_VALUE_INVALID',
      );
    }
    try {
      return normalizeOntologyDataLiteral(rawValue, rawDatatype, `${context} ${label}`);
    } catch (err) {
      if (err instanceof OntologyDataError) {
        throw new OntologyDocumentError(err.message, err.code);
      }
      throw err;
    }
  };
  const requireDataDatatype = (rawDatatype: unknown, label: string): string => {
    try {
      return requireOntologyDataDatatype(rawDatatype, `${context} ${label}`);
    } catch (err) {
      if (err instanceof OntologyDataError) {
        throw new OntologyDocumentError(err.message, err.code);
      }
      throw err;
    }
  };
  if (type === 'restriction') {
    if (!allowRestrictions) {
      throw new OntologyDocumentError(
        `Restriction class expressions require reasoning_profile "signet-owl-profile-v4" or later.`,
      );
    }
    const quantifier = record['quantifier'];
    const property = requireExpressionProperty(record['property'], 'restriction', 'object');
    if (quantifier !== 'some' && quantifier !== 'all') {
      throw new OntologyDocumentError(`${context} restriction quantifier must be some or all.`);
    }
    const hasTarget = record['target'] !== undefined;
    const hasOperand = record['operand'] !== undefined;
    if (hasTarget === hasOperand) {
      throw new OntologyDocumentError(
        `${context} restriction expression requires exactly one of target or operand.`,
      );
    }
    if (hasTarget) {
      const target = record['target'];
      if (typeof target !== 'string' || !ids.has(target)) {
        throw new OntologyDocumentError(`${context} restriction references unknown target class: ${String(target)}`);
      }
      return { type: 'restriction', property, quantifier, target };
    }
    if (!allowNested) {
      throw new OntologyDocumentError(
        `${context} nested restriction expression requires reasoning_profile "signet-owl-profile-v7".`,
      );
    }
    return {
      type: 'restriction',
      property,
      quantifier,
      operand: parseClassExpression(
        record['operand'],
        ids,
        `${context}.operand`,
        allowRestrictions,
        propertyIds,
        allowNested,
        allowCardinality,
        allowHasSelf,
        depth + 1,
        budget,
        propertyKinds,
        allowDataProperties,
      ),
    };
  }
  if (type === 'hasSelf') {
    if (!allowHasSelf) {
      throw new OntologyDocumentError(
        `${context} hasSelf expression requires reasoning_profile "signet-owl-profile-v10" or later.`,
        'OWL_RESTRICTION_UNSUPPORTED',
      );
    }
    const property = requireExpressionProperty(record['property'], 'hasSelf', 'object');
    return { type: 'hasSelf', property };
  }
  if (type === 'cardinality') {
    if (!allowCardinality) {
      throw new OntologyDocumentError(
        `${context} cardinality expression requires reasoning_profile "signet-owl-profile-v10" or later.`,
        'OWL_RESTRICTION_UNSUPPORTED',
      );
    }
    const property = requireExpressionProperty(record['property'], 'cardinality', 'object');
    const kind = record['kind'];
    if (
      kind !== 'min' &&
      kind !== 'max' &&
      kind !== 'exact'
    ) {
      throw new OntologyDocumentError(`${context} cardinality kind must be min, max, or exact.`);
    }
    const value = record['value'];
    if (typeof value !== 'number' || !Number.isInteger(value) || value < 0) {
      throw new OntologyDocumentError(`${context} cardinality value must be a non-negative integer.`);
    }
    if (value > ONTOLOGY_MAX_OBJECT_CARDINALITY) {
      throw new OntologyDocumentError(
        `${context} cardinality value exceeds the limit of ${ONTOLOGY_MAX_OBJECT_CARDINALITY}.`,
        'OWL_LIMIT_EXCEEDED',
      );
    }
    const target = record['target'];
    if (target !== undefined) {
      if (typeof target !== 'string' || !ids.has(target)) {
        throw new OntologyDocumentError(`${context} cardinality references unknown target class: ${String(target)}`);
      }
    }
    return {
      type: 'cardinality',
      property,
      kind,
      value,
      ...(typeof target === 'string' ? { target } : {}),
    };
  }
  if (
    type === 'dataRestriction' ||
    type === 'dataHasValue' ||
    type === 'dataCardinality'
  ) {
    if (!allowDataProperties) {
      throw new OntologyDocumentError(
        `${context} data property expression requires reasoning_profile "signet-owl-profile-v11" or later.`,
        'OWL_RESTRICTION_UNSUPPORTED',
      );
    }
    const rejectUnexpectedDataExpressionFields = (
      allowed: readonly string[],
    ): void => {
      for (const key of Object.keys(record)) {
        if (!allowed.includes(key)) {
          if (key === 'language') {
            throw new OntologyDocumentError(
              `${context} ${type} language-tagged literals are not supported.`,
              'OWL_DATA_VALUE_INVALID',
            );
          }
          throw new OntologyDocumentError(
            `${context} ${type} expression has unexpected field ${key}.`,
            'OWL_RESTRICTION_INVALID',
          );
        }
      }
    };
    if (type === 'dataRestriction') {
      rejectUnexpectedDataExpressionFields(['type', 'property', 'quantifier', 'datatype']);
      const property = requireExpressionProperty(record['property'], 'dataRestriction', 'data');
      const quantifier = record['quantifier'];
      if (quantifier !== 'some' && quantifier !== 'all') {
        throw new OntologyDocumentError(`${context} dataRestriction quantifier must be some or all.`);
      }
      const datatype = requireDataDatatype(record['datatype'], 'dataRestriction');
      return { type: 'dataRestriction', property, quantifier, datatype };
    }
    if (type === 'dataHasValue') {
      rejectUnexpectedDataExpressionFields(['type', 'property', 'value', 'datatype']);
      const property = requireExpressionProperty(record['property'], 'dataHasValue', 'data');
      const literal = parseDataLiteral(record['value'], record['datatype'], 'dataHasValue');
      return {
        type: 'dataHasValue',
        property,
        value: literal.value,
        datatype: literal.datatype,
      };
    }
    rejectUnexpectedDataExpressionFields(['type', 'property', 'kind', 'value', 'datatype']);
    const property = requireExpressionProperty(record['property'], 'dataCardinality', 'data');
    const kind = record['kind'];
    if (kind !== 'min' && kind !== 'max' && kind !== 'exact') {
      throw new OntologyDocumentError(`${context} dataCardinality kind must be min, max, or exact.`);
    }
    const value = record['value'];
    if (typeof value !== 'number' || !Number.isInteger(value) || value < 0) {
      throw new OntologyDocumentError(`${context} dataCardinality value must be a non-negative integer.`);
    }
    if (value > ONTOLOGY_MAX_OBJECT_CARDINALITY) {
      throw new OntologyDocumentError(
        `${context} dataCardinality value exceeds the limit of ${ONTOLOGY_MAX_OBJECT_CARDINALITY}.`,
        'OWL_LIMIT_EXCEEDED',
      );
    }
    if (record['target'] !== undefined) {
      throw new OntologyDocumentError(
        `${context} dataCardinality uses datatype for qualified restrictions, not target.`,
      );
    }
    const rawDatatype = record['datatype'];
    const datatype =
      rawDatatype === undefined
        ? undefined
        : requireDataDatatype(rawDatatype, 'dataCardinality');
    return {
      type: 'dataCardinality',
      property,
      kind,
      value,
      ...(datatype !== undefined ? { datatype } : {}),
    };
  }
  throw new OntologyDocumentError(
    `${context} expression type must be class, union, intersection, complement${allowRestrictions ? ', restriction' : ''}${allowHasSelf ? ', hasSelf' : ''}${allowCardinality ? ', or cardinality' : ''}${allowDataProperties ? ', or a data restriction expression' : ''}.`,
  );
}

function parseConcept(
  raw: unknown,
  index: number,
  profile: OntologyReasoningProfile,
): OntologyConcept {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new OntologyDocumentError(`Concept at index ${index} must be an object.`);
  }
  const record = raw as Record<string, unknown>;
  const id = record['id'];
  if (typeof id !== 'string' || id.length === 0) {
    throw new OntologyDocumentError(`Concept at index ${index} requires a non-empty string id.`);
  }
  const parents = record['parents'];
  if (parents !== undefined && (!Array.isArray(parents) || parents.some((p) => typeof p !== 'string'))) {
    throw new OntologyDocumentError(`Concept ${id} parents must be an array of concept ids.`);
  }
  let aliases: string[] | undefined;
  if (record['aliases'] !== undefined) {
    if (!ontologyProfileSupportsSkosMapping(profile)) {
      throw new OntologyDocumentError(
        'Ontology document concept aliases require reasoning_profile "signet-owl-profile-v5" or later.',
      );
    }
    const rawAliases = record['aliases'];
    if (
      !Array.isArray(rawAliases) ||
      rawAliases.length > ONTOLOGY_MAX_ALIASES ||
      rawAliases.some(
        (alias) =>
          typeof alias !== 'string' ||
          alias.trim().length === 0 ||
          alias.length > 1000,
      )
    ) {
      throw new OntologyDocumentError(
        `Concept ${id} aliases must be an array of at most ${ONTOLOGY_MAX_ALIASES} non-empty strings of at most 1000 characters.`,
      );
    }
    aliases = rawAliases as string[];
  }
  return {
    id,
    ...(typeof record['label'] === 'string' ? { label: record['label'] } : {}),
    ...(aliases !== undefined ? { aliases } : {}),
    ...(parents ? { parents: parents as string[] } : {}),
  };
}

export type OntologyValidationResult = {
  violations: ValidationViolation[];
  de_facto_candidates: string[];
};

/**
 * Validate capability claims against a normative skill-area ontology.
 * Claims that bind to no known concept are Violations (normative
 * ontologies govern publication decisions) and are also reported as de
 * facto vocabulary candidates. Claim sets containing disjoint concept
 * pairs fail even when every claim binds — and disjointness is
 * SUBCLASS-AWARE: a claim on a subclass of one disjoint concept combined
 * with a claim on a subclass of the other is the same conflict, reported
 * with the claims and the disjoint ancestor pair that produced it. A
 * single multiply-derived claim covering both sides of a pair is an
 * ontology-inconsistency question, not a claim combination, and is not
 * flagged here.
 *
 * For profile v2 documents the normalized subclass closure (equivalences,
 * union/intersection/complement consequences) is used, and union-constraint
 * interactions are additionally checked for pairs of claims.
 */
export function validateCapabilityClaims(input: {
  focus_urn: string;
  claims: string[];
  document: OntologyDocument;
  ontology_version: string;
  /** Optional pre-computed normalized model (avoids duplicate reasoning). */
  normalized_ontology?: NormalizedOntology;
}): OntologyValidationResult {
  const violations: ValidationViolation[] = [];
  const known = new Map(input.document.concepts.map((concept) => [concept.id, concept]));
  const deFactoCandidates: string[] = [];
  const normalized =
    input.normalized_ontology ?? normalizeOntologyDocument(input.document);

  for (const claim of input.claims) {
    if (!known.has(claim)) {
      deFactoCandidates.push(claim);
      violations.push({
        focusNode: input.focus_urn,
        resultPath: 'capability_claims',
        sourceConstraintComponent: 'OntologyBindingConstraintComponent',
        sourceShape: `ontology:${input.ontology_version}`,
        message: `capability claim does not bind to a known concept: ${claim}`,
        severity: 'Violation',
      });
    }
  }

  // Ancestor closure per bound claim from the normalized model: exact
  // binding plus every normalized superclass, so disjointness propagates
  // through subclasses, equivalences, and class-expression consequences.
  const closureByClaim = new Map<string, Set<string>>();
  for (const claim of input.claims) {
    if (!known.has(claim)) continue;
    closureByClaim.set(claim, new Set(normalized.ancestors[claim] ?? [claim]));
  }
  const orderedClaims = [...closureByClaim.keys()];

  const reportedClaimPairs = new Set<string>();
  for (const [left, right] of normalized.disjoint_pairs) {
    const leftClaim = orderedClaims.find((claim) => (closureByClaim.get(claim) as Set<string>).has(left));
    if (!leftClaim) continue;
    const rightClaim = orderedClaims.find(
      (claim) => claim !== leftClaim && (closureByClaim.get(claim) as Set<string>).has(right),
    );
    if (!rightClaim) continue;
    // Exact pairs keep the historical message byte-for-byte; subclass
    // witnesses append the disjoint ancestor pair for evidence.
    const viaDetail = leftClaim === left && rightClaim === right ? '' : ` (via ${left} + ${right})`;
    violations.push({
      focusNode: input.focus_urn,
      resultPath: 'capability_claims',
      sourceConstraintComponent: 'OntologyDisjointConstraintComponent',
      sourceShape: `ontology:${input.ontology_version}`,
      message: `capability claims combine disjoint concepts: ${leftClaim} + ${rightClaim}${viaDetail}`,
      severity: 'Violation',
    });
    reportedClaimPairs.add(claimPairKey(leftClaim, rightClaim));
  }

  // Profile v2+: union-constraint interactions can make two otherwise
  // non-unsatisfiable claims incompatible (e.g. C <= A or B with C
  // disjoint A and D disjoint B). Only pairs whose conflict genuinely
  // involves a union constraint are added so historical v1 messages and
  // the single multiply-derived claim rule are unchanged.
  const unsatSet = new Set(normalized.unsatisfiable_classes);
  if (normalized.union_constraints.length > 0) {
    for (let leftIndex = 0; leftIndex < orderedClaims.length; leftIndex += 1) {
      const leftClaim = orderedClaims[leftIndex]!;
      if (unsatSet.has(leftClaim)) continue;
      for (let rightIndex = leftIndex + 1; rightIndex < orderedClaims.length; rightIndex += 1) {
        const rightClaim = orderedClaims[rightIndex]!;
        if (unsatSet.has(rightClaim)) continue;
        if (reportedClaimPairs.has(claimPairKey(leftClaim, rightClaim))) continue;
        const incompatibility = normalized.incompatibility(leftClaim, rightClaim);
        if (!incompatibility.conflict || !incompatibility.via_union) continue;
        violations.push({
          focusNode: input.focus_urn,
          resultPath: 'capability_claims',
          sourceConstraintComponent: 'OntologyDisjointConstraintComponent',
          sourceShape: `ontology:${input.ontology_version}`,
          message: `capability claims combine disjoint concepts: ${leftClaim} + ${rightClaim}`,
          severity: 'Violation',
        });
        reportedClaimPairs.add(claimPairKey(leftClaim, rightClaim));
      }
    }
  }

  // Profile v7 nested expressions: compiled expression nodes can induce
  // pairwise or joint incompatibilities that are not visible as direct
  // declared-class disjoint pairs. Use the full normalized model for
  // pairwise checks and a synthetic conjunction class for multi-claim sets.
  const profile = input.document.reasoning_profile ?? 'signet-owl-profile-v1';
  if (
    ontologyProfileSupportsNestedExpressions(profile) &&
    orderedClaims.length > 1
  ) {
    for (let leftIndex = 0; leftIndex < orderedClaims.length; leftIndex += 1) {
      const leftClaim = orderedClaims[leftIndex]!;
      for (let rightIndex = leftIndex + 1; rightIndex < orderedClaims.length; rightIndex += 1) {
        const rightClaim = orderedClaims[rightIndex]!;
        if (reportedClaimPairs.has(claimPairKey(leftClaim, rightClaim))) continue;
        const incompatibility = normalized.incompatibility(leftClaim, rightClaim);
        if (!incompatibility.conflict) continue;
        violations.push({
          focusNode: input.focus_urn,
          resultPath: 'capability_claims',
          sourceConstraintComponent: 'OntologyDisjointConstraintComponent',
          sourceShape: `ontology:${input.ontology_version}`,
          message: `capability claims combine disjoint concepts: ${leftClaim} + ${rightClaim}`,
          severity: 'Violation',
        });
        reportedClaimPairs.add(claimPairKey(leftClaim, rightClaim));
      }
    }
    const hasDisjointViolation = violations.some(
      (violation) =>
        violation.sourceConstraintComponent === 'OntologyDisjointConstraintComponent',
    );
    if (!hasDisjointViolation) {
      let syntheticId = '__sg_claim_conjunction__';
      let suffix = 1;
      while (known.has(syntheticId)) {
        syntheticId = `__sg_claim_conjunction__:${suffix}`;
        suffix += 1;
      }
      try {
        const conjunctionDocument: OntologyDocument = {
          ...input.document,
          concepts: [
            ...input.document.concepts,
            { id: syntheticId, parents: [...orderedClaims].sort() },
          ],
          imports: [],
        };
        const conjunctionNormalized = normalizeOntologyDocument(conjunctionDocument);
        if (conjunctionNormalized.unsatisfiable_classes.includes(syntheticId)) {
          violations.push({
            focusNode: input.focus_urn,
            resultPath: 'capability_claims',
            sourceConstraintComponent: 'OntologyDisjointConstraintComponent',
            sourceShape: `ontology:${input.ontology_version}`,
            message: `capability claims are jointly incompatible: ${[...orderedClaims].sort().join(' + ')}`,
            severity: 'Violation',
          });
        }
      } catch {
        violations.push({
          focusNode: input.focus_urn,
          resultPath: 'capability_claims',
          sourceConstraintComponent: 'OntologyDisjointConstraintComponent',
          sourceShape: `ontology:${input.ontology_version}`,
          message:
            'capability claim compatibility could not be evaluated within bounded ontology reasoning limits',
          severity: 'Violation',
        });
      }
    }
  }

  return { violations, de_facto_candidates: deFactoCandidates };
}

function claimPairKey(left: string, right: string): string {
  return left < right ? `${left}\u0000${right}` : `${right}\u0000${left}`;
}
