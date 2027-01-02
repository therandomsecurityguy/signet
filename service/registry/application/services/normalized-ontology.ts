/**
 * Normalized ontology model shared by legacy JSON and authored OWL profiles.
 *
 * The normalized model keeps the authored class hierarchy, named/expression
 * equivalences and subclass class expressions, expands `owl:AllDisjointClasses`
 * (lowered to pairwise disjointness by parsers) and complement axioms to
 * effective disjoint pairs, and computes a bounded deterministic normalized
 * subclass closure:
 * - named equivalences (and classes equivalent to the same expression) are
 *   bidirectional subclass links;
 * - `C <= union(M)` and `C == union(M)` produce union constraints (the latter
 *   also gives `m <= C` for each member);
 * - `C <= intersection(M)` / `C == intersection(M)` give `C <= m`; an
 *   equivalence additionally derives `X <= C` for any class `X` already
 *   below every member;
 * - complement equivalences are normalized through a parity graph over
 *   equivalence groups (deriving even-parity equivalences and disjointness
 *   between the two sides);
 * - complement subclass axioms (`C <= not A`) are disjointness.
 *
 * The closure is a deterministic bounded fixpoint (cycle-safe BFS with a
 * step/round budget). It is NOT a full OWL 2 DL reasoner and rejects axioms
 * outside the bounded profile at parse/registration time. Unsatisfiable
 * classes are detected fail-closed at registration.
 */

import { createHash } from 'node:crypto';

import { canonicalJsonString } from './canonical-json.js';
import { formatOntologyImportRef } from './ontology-imports.js';
import {
  isWellFormedUnicode,
  ontologyDatatypeFamily,
  ontologyDatatypeIntersection,
  ontologyDatatypeSubtype,
  ontologyLiteralFamily,
  ontologyLiteralSatisfiesDatatype,
  ontologyDataLiteralValueKey,
  normalizeOntologyDataLiteral,
  requireOntologyDataDatatype,
  OntologyDataError,
  XSD_BOOLEAN_DATATYPE,
  XSD_DECIMAL_DATATYPE,
  XSD_INTEGER_DATATYPE,
  XSD_STRING_DATATYPE,
  type OntologyDataDatatype,
  type OntologyDataLiteral,
} from './ontology-data.js';
import {
  ontologyProfileSupportsDataProperties,
  ontologyProfileSupportsEquivalentProperty,
  ontologyProfileSupportsHasSelf,
  ontologyProfileSupportsIndividuals,
  ontologyProfileSupportsInverseOf,
  ontologyProfileSupportsNestedExpressions,
  ontologyProfileSupportsObjectCardinality,
  ontologyProfileSupportsObjectProperties,
  ontologyProfileSupportsPropertyCharacteristics,
  ontologyProfileSupportsPropertyChains,
  ontologyProfileSupportsPropertyDisjointWith,
  ontologyProfileSupportsSkosMapping,
  type OntologyReasoningProfile,
} from './ontology-profiles.js';
import {
  ONTOLOGY_PROPERTY_CHARACTERISTICS,
  type OntologyClassExpression,
  type OntologyClassKey,
  type OntologyConcept,
  type OntologyDataAssertion,
  type OntologyDocument,
  type OntologyEquivalence,
  type OntologyIndividual,
  type OntologyObjectAssertion,
  type OntologyPropertyCharacteristic,
  type OntologyPropertyDefinition,
  type OntologyPropertyKind,
  type OntologySubclassExpression,
} from './ontology-validator.js';

export const ONTOLOGY_MAX_CONCEPTS = 4096;
export const ONTOLOGY_MAX_EXPRESSIONS = 1024;
export const ONTOLOGY_MAX_PROPERTIES = 512;
export const ONTOLOGY_MAX_ALIASES = 64;
export const ONTOLOGY_MAX_NESTED_EXPRESSION_DEPTH = 4;
export const ONTOLOGY_MAX_NESTED_EXPRESSION_NODES = 4096;
export const ONTOLOGY_MAX_DISJOINT_PAIRS = 100_000;
export const ONTOLOGY_MAX_DERIVED_PROPERTY_FACTS = 4_096;
export const ONTOLOGY_MAX_PROPERTY_CHAIN_LENGTH = 8;
export const ONTOLOGY_MAX_PROPERTY_CHAIN_AXIOMS = 256;
export const ONTOLOGY_MAX_PROPERTY_DISJOINT_PAIRS = 50_000;
export const ONTOLOGY_MAX_OBJECT_CARDINALITY = 100;
export const ONTOLOGY_MAX_DATA_FACTS_PER_CLASS = 8192;
export const ONTOLOGY_MAX_INDIVIDUALS = 512;
export const ONTOLOGY_MAX_INDIVIDUAL_ASSERTIONS = 8192;
export const ONTOLOGY_MAX_INDIVIDUAL_EDGES = 8192;
export const ONTOLOGY_MAX_CLASS_KEYS = 256;
export const ONTOLOGY_MAX_KEY_PROPERTIES = 16;
export const ONTOLOGY_MAX_INDIVIDUAL_ROUNDS = 1024;
export const ONTOLOGY_MAX_FIXPOINT_ROUNDS = 512;
export const ONTOLOGY_MAX_REASONING_STEPS = 2_000_000;

export type NormalizedOntologyAxiomCounts = {
  concepts: number;
  subclass_relationships: number;
  disjoint_pairs: number;
  equivalences: number;
  subclass_expressions: number;
  properties?: number;
  property_restrictions?: number;
  individuals?: number;
  individual_assertions?: number;
  class_keys?: number;
};

export type NormalizedOntologyProperty = {
  id: string;
  kind?: 'data';
  label?: string;
  super_properties: string[];
  equivalent_properties?: string[];
  inverse_of?: string;
  characteristics?: OntologyPropertyCharacteristic[];
  disjoint_properties?: string[];
  property_chains?: string[][];
  domain: string[];
  range: string[];
};

export type OntologyUnionConstraint = {
  owner: string;
  members: string[];
};

export type OntologyIncompatibility = {
  conflict: boolean;
  via_union: boolean;
};

export type NormalizedOntologyIndividual = {
  id: string;
  types: string[];
};

export type NormalizedOntology = {
  reasoning_profile: OntologyReasoningProfile;
  kind: OntologyDocument['kind'];
  concepts: OntologyConcept[];
  equivalences: OntologyEquivalence[];
  subclass_expressions: OntologySubclassExpression[];
  properties: NormalizedOntologyProperty[];
  /** Profile v12+: normalized named individuals and individual axioms. */
  individuals?: NormalizedOntologyIndividual[];
  individual_same_as?: Array<[string, string]>;
  individual_different_from?: Array<[string, string]>;
  object_property_assertions?: OntologyObjectAssertion[];
  data_property_assertions?: OntologyDataAssertion[];
  class_keys?: OntologyClassKey[];
  /** Direct local import refs (profile v3/v4), formatted deterministically. */
  imports: string[];
  equivalence_groups: string[][];
  /** Direct superclass edges (authored plus definite derived edges). */
  direct_parents: Record<string, string[]>;
  /** Reflexive transitive superclass closure (includes equivalent classes). */
  ancestors: Record<string, string[]>;
  /** Base disjoint pairs (authored, AllDisjoint, complement-derived). */
  disjoint_pairs: Array<[string, string]>;
  union_constraints: OntologyUnionConstraint[];
  unsatisfiable_classes: string[];
  unsatisfiable_reasons: Record<string, string>;
  axiom_counts: NormalizedOntologyAxiomCounts;
  /** True when the two declared classes cannot share an instance. */
  areDisjoint: (left: string, right: string) => boolean;
  /** Pairwise incompatibility with whether a union constraint contributed. */
  incompatibility: (left: string, right: string) => OntologyIncompatibility;
};

export class OntologyNormalizationError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(`${code}: ${message}`);
    this.name = 'OntologyNormalizationError';
  }
}

export function ontologyHasV2Axioms(document: OntologyDocument): boolean {
  return (
    (document.reasoning_profile !== undefined &&
      document.reasoning_profile !== 'signet-owl-profile-v1') ||
    (document.equivalences !== undefined && document.equivalences.length > 0) ||
    (document.subclass_expressions !== undefined && document.subclass_expressions.length > 0) ||
    (document.properties !== undefined && document.properties.length > 0) ||
    (document.individuals !== undefined && document.individuals.length > 0) ||
    (document.individual_same_as !== undefined && document.individual_same_as.length > 0) ||
    (document.individual_different_from !== undefined &&
      document.individual_different_from.length > 0) ||
    (document.object_property_assertions !== undefined &&
      document.object_property_assertions.length > 0) ||
    (document.data_property_assertions !== undefined &&
      document.data_property_assertions.length > 0) ||
    (document.class_keys !== undefined && document.class_keys.length > 0) ||
    (document.disjoint_unions !== undefined && document.disjoint_unions.length > 0) ||
    document.concepts.some(
      (concept) => (concept.aliases !== undefined && concept.aliases.length > 0),
    )
  );
}

export type NormalizeClassExpressionOptions = {
  allowNested?: boolean;
  allowCardinality?: boolean;
  allowHasSelf?: boolean;
  allowDataProperties?: boolean;
  knownDataProperties?: ReadonlySet<string>;
  allowIndividuals?: boolean;
  knownIndividuals?: ReadonlySet<string>;
  depth?: number;
  nodeBudget?: { nodes: number };
};

function isFlatMembersExpression(
  expression: OntologyClassExpression,
): expression is
  | { type: 'union'; members: string[] }
  | { type: 'intersection'; members: string[] } {
  return (
    (expression.type === 'union' || expression.type === 'intersection') &&
    'members' in expression
  );
}

function isNestedOperandsExpression(
  expression: OntologyClassExpression,
): expression is
  | { type: 'union'; operands: OntologyClassExpression[] }
  | { type: 'intersection'; operands: OntologyClassExpression[] } {
  return (
    (expression.type === 'union' || expression.type === 'intersection') &&
    'operands' in expression
  );
}

export function classExpressionNodeCount(expression: OntologyClassExpression): number {
  let count = 0;
  const stack: OntologyClassExpression[] = [expression];
  while (stack.length > 0) {
    const current = stack.pop()!;
    count += 1;
    if (current.type === 'class') continue;
    if (current.type === 'complement') {
      if ('id' in current) count += 1;
      else stack.push(current.operand);
      continue;
    }
    if (current.type === 'restriction') {
      if ('target' in current) count += 1;
      else stack.push(current.operand);
      continue;
    }
    if (current.type === 'hasSelf') continue;
    if (current.type === 'cardinality') {
      if (current.target !== undefined) count += 1;
      continue;
    }
    if (
      current.type === 'dataRestriction' ||
      current.type === 'dataHasValue' ||
      current.type === 'dataCardinality' ||
      current.type === 'objectHasValue' ||
      current.type === 'oneOf'
    ) {
      continue;
    }
    if ('members' in current) {
      count += current.members.length;
    } else {
      for (const operand of current.operands) stack.push(operand);
    }
  }
  return count;
}

export function classExpressionNestingDepth(expression: OntologyClassExpression): number {
  let maxDepth = 0;
  const stack: Array<[OntologyClassExpression, number]> = [[expression, 0]];
  while (stack.length > 0) {
    const [current, level] = stack.pop()!;
    if (current.type === 'class') continue;
    if (level > maxDepth) maxDepth = level;
    if (current.type === 'complement') {
      if ('operand' in current) stack.push([current.operand, level + 1]);
      continue;
    }
    if (current.type === 'restriction') {
      if ('operand' in current) stack.push([current.operand, level + 1]);
      continue;
    }
    if (
      current.type === 'hasSelf' ||
      current.type === 'cardinality' ||
      current.type === 'dataRestriction' ||
      current.type === 'dataHasValue' ||
      current.type === 'dataCardinality' ||
      current.type === 'objectHasValue' ||
      current.type === 'oneOf'
    ) {
      continue;
    }
    if ('operands' in current) {
      for (const operand of current.operands) stack.push([operand, level + 1]);
    }
  }
  return maxDepth;
}

export function classExpressionContainsRestriction(expression: OntologyClassExpression): boolean {
  if (
    expression.type === 'restriction' ||
    expression.type === 'hasSelf' ||
    expression.type === 'cardinality' ||
    expression.type === 'dataRestriction' ||
    expression.type === 'dataHasValue' ||
    expression.type === 'dataCardinality' ||
    expression.type === 'objectHasValue'
  ) {
    return true;
  }
  if (expression.type === 'class' || expression.type === 'oneOf') return false;
  if (expression.type === 'complement') {
    return !('id' in expression) && classExpressionContainsRestriction(expression.operand);
  }
  if (isFlatMembersExpression(expression)) return false;
  return expression.operands.some(classExpressionContainsRestriction);
}

export function classExpressionRestrictionCount(expression: OntologyClassExpression): number {
  if (expression.type === 'restriction') {
    return 1 + ('operand' in expression ? classExpressionRestrictionCount(expression.operand) : 0);
  }
  if (
    expression.type === 'hasSelf' ||
    expression.type === 'cardinality' ||
    expression.type === 'dataRestriction' ||
    expression.type === 'dataHasValue' ||
    expression.type === 'dataCardinality' ||
    expression.type === 'objectHasValue'
  ) {
    return 1;
  }
  if (expression.type === 'class' || expression.type === 'oneOf') return 0;
  if (expression.type === 'complement') {
    return 'operand' in expression ? classExpressionRestrictionCount(expression.operand) : 0;
  }
  if (isFlatMembersExpression(expression)) return 0;
  return expression.operands.reduce(
    (sum, operand) => sum + classExpressionRestrictionCount(operand),
    0,
  );
}

export function classExpressionHasNestedForm(expression: OntologyClassExpression): boolean {
  if (expression.type === 'class') return false;
  if (expression.type === 'complement') {
    return 'operand' in expression;
  }
  if (expression.type === 'restriction') {
    return 'operand' in expression;
  }
  if (
    expression.type === 'hasSelf' ||
    expression.type === 'cardinality' ||
    expression.type === 'dataRestriction' ||
    expression.type === 'dataHasValue' ||
    expression.type === 'dataCardinality' ||
    expression.type === 'objectHasValue' ||
    expression.type === 'oneOf'
  ) {
    return false;
  }
  return 'operands' in expression;
}

export function normalizeClassExpression(
  expression: OntologyClassExpression,
  known: ReadonlySet<string>,
  knownProperties: ReadonlySet<string> = new Set(),
  options: NormalizeClassExpressionOptions = {},
): OntologyClassExpression {
  const allowNested = options.allowNested === true;
  const depth = options.depth ?? 0;
  if (options.nodeBudget) {
    options.nodeBudget.nodes += 1;
    if (options.nodeBudget.nodes > ONTOLOGY_MAX_NESTED_EXPRESSION_NODES) {
      throw new OntologyNormalizationError(
        'OWL_LIMIT_EXCEEDED',
        `Ontology class expressions exceed the total node limit of ${ONTOLOGY_MAX_NESTED_EXPRESSION_NODES}.`,
      );
    }
  }
  if (expression.type === 'class') {
    if (typeof expression.id !== 'string' || !known.has(expression.id)) {
      throw new OntologyNormalizationError(
        'OWL_UNKNOWN_CONCEPT',
        `Class expression references unknown class: ${String(expression.id)}`,
      );
    }
    return { type: 'class', id: expression.id };
  }
  if (depth > ONTOLOGY_MAX_NESTED_EXPRESSION_DEPTH) {
    throw new OntologyNormalizationError(
      'OWL_LIMIT_EXCEEDED',
      `Nested class expression depth exceeds ${ONTOLOGY_MAX_NESTED_EXPRESSION_DEPTH}.`,
    );
  }
  const nestedOptions: NormalizeClassExpressionOptions = {
    allowNested,
    ...(options.allowCardinality ? { allowCardinality: true } : {}),
    ...(options.allowHasSelf ? { allowHasSelf: true } : {}),
    ...(options.allowDataProperties ? { allowDataProperties: true } : {}),
    ...(options.knownDataProperties
      ? { knownDataProperties: options.knownDataProperties }
      : {}),
    ...(options.allowIndividuals ? { allowIndividuals: true } : {}),
    ...(options.knownIndividuals ? { knownIndividuals: options.knownIndividuals } : {}),
    depth: depth + 1,
    ...(options.nodeBudget ? { nodeBudget: options.nodeBudget } : {}),
  };
  const knownDataProperties = options.knownDataProperties ?? new Set<string>();
  const knownIndividuals = options.knownIndividuals ?? new Set<string>();
  const requireObjectProperty = (property: unknown, label: string): string => {
    if (typeof property !== 'string' || !knownProperties.has(property)) {
      throw new OntologyNormalizationError(
        'OWL_UNKNOWN_PROPERTY',
        `${label} references unknown property: ${String(property)}`,
      );
    }
    if (knownDataProperties.has(property)) {
      throw new OntologyNormalizationError(
        'OWL_PROPERTY_KIND_MISMATCH',
        `${label} requires an object property: ${property}`,
      );
    }
    return property;
  };
  const requireDataProperty = (property: unknown, label: string): string => {
    if (typeof property !== 'string' || !knownProperties.has(property)) {
      throw new OntologyNormalizationError(
        'OWL_UNKNOWN_PROPERTY',
        `${label} references unknown property: ${String(property)}`,
      );
    }
    if (!knownDataProperties.has(property)) {
      throw new OntologyNormalizationError(
        'OWL_PROPERTY_KIND_MISMATCH',
        `${label} requires a data property: ${property}`,
      );
    }
    return property;
  };
  if (expression.type === 'hasSelf') {
    if (options.allowHasSelf !== true) {
      throw new OntologyNormalizationError(
        'OWL_RESTRICTION_UNSUPPORTED',
        'hasSelf restrictions require reasoning_profile "signet-owl-profile-v10" or later.',
      );
    }
    const property = requireObjectProperty(expression.property, 'hasSelf');
    return { type: 'hasSelf', property };
  }
  if (expression.type === 'cardinality') {
    if (options.allowCardinality !== true) {
      throw new OntologyNormalizationError(
        'OWL_RESTRICTION_UNSUPPORTED',
        'Cardinality restrictions require reasoning_profile "signet-owl-profile-v10" or later.',
      );
    }
    const property = requireObjectProperty(expression.property, 'Cardinality restriction');
    if (expression.kind !== 'min' && expression.kind !== 'max' && expression.kind !== 'exact') {
      throw new OntologyNormalizationError(
        'OWL_RESTRICTION_INVALID',
        'Cardinality restriction kind must be min, max, or exact.',
      );
    }
    if (
      typeof expression.value !== 'number' ||
      !Number.isInteger(expression.value) ||
      expression.value < 0
    ) {
      throw new OntologyNormalizationError(
        'OWL_RESTRICTION_INVALID',
        'Cardinality restriction value must be a non-negative integer.',
      );
    }
    if (expression.value > ONTOLOGY_MAX_OBJECT_CARDINALITY) {
      throw new OntologyNormalizationError(
        'OWL_LIMIT_EXCEEDED',
        `Cardinality restriction exceeds the limit of ${ONTOLOGY_MAX_OBJECT_CARDINALITY}.`,
      );
    }
    if (expression.target !== undefined) {
      if (typeof expression.target !== 'string' || !known.has(expression.target)) {
        throw new OntologyNormalizationError(
          'OWL_UNKNOWN_CONCEPT',
          `Cardinality restriction references unknown target class: ${String(expression.target)}`,
        );
      }
    }
    return {
      type: 'cardinality',
      property,
      kind: expression.kind,
      value: expression.value,
      ...(expression.target !== undefined ? { target: expression.target } : {}),
    };
  }
  if (
    expression.type === 'dataRestriction' ||
    expression.type === 'dataHasValue' ||
    expression.type === 'dataCardinality'
  ) {
    if (options.allowDataProperties !== true) {
      throw new OntologyNormalizationError(
        'OWL_RESTRICTION_UNSUPPORTED',
        'Data property restrictions require reasoning_profile "signet-owl-profile-v11" or later.',
      );
    }
    if (expression.type === 'dataRestriction') {
      const property = requireDataProperty(expression.property, 'Data restriction');
      if (expression.quantifier !== 'some' && expression.quantifier !== 'all') {
        throw new OntologyNormalizationError(
          'OWL_RESTRICTION_INVALID',
          'Data restriction quantifier must be some or all.',
        );
      }
      let datatype: OntologyDataDatatype;
      try {
        datatype = requireOntologyDataDatatype(expression.datatype, 'Data restriction');
      } catch (err) {
        if (err instanceof OntologyDataError) {
          throw new OntologyNormalizationError(err.code, err.message);
        }
        throw err;
      }
      return {
        type: 'dataRestriction',
        property,
        quantifier: expression.quantifier,
        datatype,
      };
    }
    if (expression.type === 'dataHasValue') {
      const property = requireDataProperty(expression.property, 'Data hasValue restriction');
      let literal: OntologyDataLiteral;
      try {
        literal = normalizeOntologyDataLiteral(
          expression.value,
          expression.datatype,
          'Data hasValue restriction',
        );
      } catch (err) {
        if (err instanceof OntologyDataError) {
          throw new OntologyNormalizationError(err.code, err.message);
        }
        throw err;
      }
      return {
        type: 'dataHasValue',
        property,
        value: literal.value,
        datatype: literal.datatype,
      };
    }
    const property = requireDataProperty(expression.property, 'Data cardinality restriction');
    if (expression.kind !== 'min' && expression.kind !== 'max' && expression.kind !== 'exact') {
      throw new OntologyNormalizationError(
        'OWL_RESTRICTION_INVALID',
        'Data cardinality restriction kind must be min, max, or exact.',
      );
    }
    if (
      typeof expression.value !== 'number' ||
      !Number.isInteger(expression.value) ||
      expression.value < 0
    ) {
      throw new OntologyNormalizationError(
        'OWL_RESTRICTION_INVALID',
        'Data cardinality restriction value must be a non-negative integer.',
      );
    }
    if (expression.value > ONTOLOGY_MAX_OBJECT_CARDINALITY) {
      throw new OntologyNormalizationError(
        'OWL_LIMIT_EXCEEDED',
        `Data cardinality restriction exceeds the limit of ${ONTOLOGY_MAX_OBJECT_CARDINALITY}.`,
      );
    }
    let datatype: OntologyDataDatatype | undefined;
    if (expression.datatype !== undefined) {
      try {
        datatype = requireOntologyDataDatatype(expression.datatype, 'Data cardinality restriction');
      } catch (err) {
        if (err instanceof OntologyDataError) {
          throw new OntologyNormalizationError(err.code, err.message);
        }
        throw err;
      }
    }
    return {
      type: 'dataCardinality',
      property,
      kind: expression.kind,
      value: expression.value,
      ...(datatype !== undefined ? { datatype } : {}),
    };
  }
  if (expression.type === 'objectHasValue' || expression.type === 'oneOf') {
    if (options.allowIndividuals !== true) {
      throw new OntologyNormalizationError(
        expression.type === 'oneOf' ? 'OWL_ONE_OF_UNSUPPORTED' : 'OWL_RESTRICTION_UNSUPPORTED',
        `${expression.type === 'oneOf' ? 'oneOf' : 'objectHasValue'} expressions require reasoning_profile "signet-owl-profile-v12" or later.`,
      );
    }
    if (expression.type === 'objectHasValue') {
      const property = requireObjectProperty(expression.property, 'Object hasValue restriction');
      if (
        typeof expression.individual !== 'string' ||
        !knownIndividuals.has(expression.individual)
      ) {
        throw new OntologyNormalizationError(
          'OWL_UNKNOWN_INDIVIDUAL',
          `Object hasValue restriction references unknown individual: ${String(expression.individual)}`,
        );
      }
      return {
        type: 'objectHasValue',
        property,
        individual: expression.individual,
      };
    }
    if (!Array.isArray(expression.individuals) || expression.individuals.length === 0) {
      throw new OntologyNormalizationError(
        'OWL_ONE_OF_UNSUPPORTED',
        'oneOf class expression requires at least one individual.',
      );
    }
    if (expression.individuals.length > ONTOLOGY_MAX_INDIVIDUALS) {
      throw new OntologyNormalizationError(
        'OWL_LIMIT_EXCEEDED',
        `oneOf class expression exceeds the individual limit of ${ONTOLOGY_MAX_INDIVIDUALS}.`,
      );
    }
    const individuals: string[] = [];
    for (const individual of expression.individuals) {
      if (typeof individual !== 'string' || !knownIndividuals.has(individual)) {
        throw new OntologyNormalizationError(
          'OWL_UNKNOWN_INDIVIDUAL',
          `oneOf class expression references unknown individual: ${String(individual)}`,
        );
      }
      individuals.push(individual);
    }
    return {
      type: 'oneOf',
      individuals: [...new Set(individuals)].sort(compareText),
    };
  }
  if (expression.type === 'complement') {
    if ('id' in expression) {
      if (typeof expression.id !== 'string' || !known.has(expression.id)) {
        throw new OntologyNormalizationError(
          'OWL_UNKNOWN_CONCEPT',
          `Class expression references unknown class: ${String(expression.id)}`,
        );
      }
      return { type: 'complement', id: expression.id };
    }
    if (!allowNested) {
      throw new OntologyNormalizationError(
        'OWL_NESTED_EXPRESSION_UNSUPPORTED',
        'Nested class expressions require reasoning_profile "signet-owl-profile-v7".',
      );
    }
    const operand = normalizeClassExpression(expression.operand, known, knownProperties, nestedOptions);
    if (operand.type === 'class') return { type: 'complement', id: operand.id };
    return { type: 'complement', operand };
  }
  if (expression.type === 'restriction') {
    const property = requireObjectProperty(expression.property, 'Restriction');
    if (expression.quantifier !== 'some' && expression.quantifier !== 'all') {
      throw new OntologyNormalizationError(
        'OWL_RESTRICTION_INVALID',
        'Restriction quantifier must be some or all.',
      );
    }
    if ('target' in expression) {
      if (typeof expression.target !== 'string' || !known.has(expression.target)) {
        throw new OntologyNormalizationError(
          'OWL_UNKNOWN_CONCEPT',
          `Restriction references unknown target class: ${String(expression.target)}`,
        );
      }
      return {
        type: 'restriction',
        property,
        quantifier: expression.quantifier,
        target: expression.target,
      };
    }
    if (!allowNested) {
      throw new OntologyNormalizationError(
        'OWL_NESTED_EXPRESSION_UNSUPPORTED',
        'Nested class expressions require reasoning_profile "signet-owl-profile-v7".',
      );
    }
    const operand = normalizeClassExpression(expression.operand, known, knownProperties, nestedOptions);
    if (operand.type === 'class') {
      return {
        type: 'restriction',
        property,
        quantifier: expression.quantifier,
        target: operand.id,
      };
    }
    return {
      type: 'restriction',
      property,
      quantifier: expression.quantifier,
      operand,
    };
  }
  if (isFlatMembersExpression(expression)) {
    if (!Array.isArray(expression.members) || expression.members.length === 0) {
      throw new OntologyNormalizationError(
        'OWL_EXPRESSION_ARITY_INVALID',
        `${expression.type} class expression requires at least one member.`,
      );
    }
    for (const member of expression.members) {
      if (typeof member !== 'string' || !known.has(member)) {
        throw new OntologyNormalizationError(
          'OWL_UNKNOWN_CONCEPT',
          `${expression.type} class expression references unknown class: ${String(member)}`,
        );
      }
    }
    const members = [...new Set(expression.members)].sort(compareText);
    if (members.length === 1) return { type: 'class', id: members[0]! };
    return expression.type === 'union'
      ? { type: 'union', members }
      : { type: 'intersection', members };
  }
  if (isNestedOperandsExpression(expression)) {
    if (!allowNested) {
      throw new OntologyNormalizationError(
        'OWL_NESTED_EXPRESSION_UNSUPPORTED',
        'Nested class expressions require reasoning_profile "signet-owl-profile-v7".',
      );
    }
    if (!Array.isArray(expression.operands) || expression.operands.length === 0) {
      throw new OntologyNormalizationError(
        'OWL_EXPRESSION_ARITY_INVALID',
        `${expression.type} class expression requires at least one operand.`,
      );
    }
    const byKey = new Map<string, OntologyClassExpression>();
    for (const operand of expression.operands) {
      const normalized = normalizeClassExpression(
        operand,
        known,
        knownProperties,
        nestedOptions,
      );
      byKey.set(classExpressionKey(normalized), normalized);
    }
    const operands = [...byKey.entries()]
      .sort((left, right) => compareText(left[0], right[0]))
      .map(([, value]) => value);
    if (operands.length === 1) return operands[0]!;
    if (operands.every((operand) => operand.type === 'class')) {
      const members = operands
        .map((operand) => (operand as { type: 'class'; id: string }).id)
        .sort(compareText);
      return expression.type === 'union'
        ? { type: 'union', members }
        : { type: 'intersection', members };
    }
    return expression.type === 'union'
      ? { type: 'union', operands }
      : { type: 'intersection', operands };
  }
  throw new OntologyNormalizationError(
    'OWL_EXPRESSION_INVALID',
    'Class expression type must be class, union, intersection, complement, restriction, hasSelf, cardinality, or a data restriction expression.',
  );
}

export function classExpressionKey(expression: OntologyClassExpression): string {
  return canonicalJsonString(expression);
}

function compareText(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function comparePairs(left: [string, string], right: [string, string]): number {
  return compareText(left[0], right[0]) || compareText(left[1], right[1]);
}


function transformInverseCharacteristic(
  characteristic: OntologyPropertyCharacteristic,
): OntologyPropertyCharacteristic {
  if (characteristic === 'functional') return 'inverse_functional';
  if (characteristic === 'inverse_functional') return 'functional';
  return characteristic;
}

function roleDisplayName(role: string): string {
  return role.startsWith('~') ? `inverse of ${role.slice(1)}` : role;
}

function canonicalPair(left: string, right: string): [string, string] {
  return left <= right ? [left, right] : [right, left];
}

function pairKey(left: string, right: string): string {
  const [a, b] = canonicalPair(left, right);
  return `${a}\u0000${b}`;
}

class UnionFind {
  private readonly parent = new Map<string, string>();

  constructor(private readonly isLowerPriority?: (id: string) => boolean) {}

  find(id: string): string {
    let root = id;
    while (true) {
      const next = this.parent.get(root);
      if (next === undefined || next === root) break;
      root = next;
    }
    let current = id;
    while (current !== root) {
      const next = this.parent.get(current);
      if (next === undefined) break;
      this.parent.set(current, root);
      current = next;
    }
    return root;
  }

  union(left: string, right: string): void {
    const leftRoot = this.find(left);
    const rightRoot = this.find(right);
    if (leftRoot === rightRoot) return;
    const leftLower = this.isLowerPriority?.(leftRoot) === true;
    const rightLower = this.isLowerPriority?.(rightRoot) === true;
    if (leftLower !== rightLower) {
      if (leftLower) this.parent.set(leftRoot, rightRoot);
      else this.parent.set(rightRoot, leftRoot);
      return;
    }
    // Deterministic representative: lexicographically smallest id.
    if (leftRoot < rightRoot) {
      this.parent.set(rightRoot, leftRoot);
    } else {
      this.parent.set(leftRoot, rightRoot);
    }
  }
}

function addParent(parents: Map<string, string[]>, child: string, parent: string): void {
  const list = parents.get(child);
  if (!list) {
    parents.set(child, [parent]);
    return;
  }
  if (!list.includes(parent)) list.push(parent);
}

function dedupePreserve(values: readonly string[]): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const value of values) {
    if (seen.has(value)) continue;
    seen.add(value);
    result.push(value);
  }
  return result;
}

function computeAncestorSets(
  ids: readonly string[],
  directParents: Map<string, string[]>,
  known: ReadonlySet<string>,
): Map<string, Set<string>> {
  const result = new Map<string, Set<string>>();
  for (const id of ids) {
    const seen = new Set<string>([id]);
    const queue: string[] = [id];
    for (let index = 0; index < queue.length; index += 1) {
      const current = queue[index]!;
      for (const parent of directParents.get(current) ?? []) {
        if (!known.has(parent)) {
          throw new OntologyNormalizationError(
            'OWL_UNKNOWN_CONCEPT',
            `Concept ${current} references unknown parent concept: ${parent}`,
          );
        }
        if (seen.has(parent)) continue;
        seen.add(parent);
        queue.push(parent);
        if (seen.size > ONTOLOGY_MAX_CONCEPTS) {
          throw new OntologyNormalizationError(
            'OWL_LIMIT_EXCEEDED',
            'Ontology subclass closure exceeded the concept limit.',
          );
        }
      }
    }
    result.set(id, seen);
  }
  return result;
}

type CompiledNestedExpressions = {
  syntheticConcepts: OntologyConcept[];
  syntheticIds: Set<string>;
  internalEquivalences: OntologyEquivalence[];
  internalSubclassExpressions: OntologySubclassExpression[];
  publicEquivalences: OntologyEquivalence[];
  publicSubclassExpressions: OntologySubclassExpression[];
};

function rawExpressionHasNestedForm(raw: unknown): boolean {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return false;
  const record = raw as Record<string, unknown>;
  if (record['operand'] !== undefined) return true;
  if (record['operands'] !== undefined) return true;
  return false;
}

function compileNestedOntologyExpressions(input: {
  rawEquivalences: OntologyEquivalence[];
  rawSubclassExpressions: OntologySubclassExpression[];
  known: ReadonlySet<string>;
  knownProperties: ReadonlySet<string>;
  knownDataProperties: ReadonlySet<string>;
  knownIndividuals: ReadonlySet<string>;
  allowCardinality: boolean;
  allowHasSelf: boolean;
  allowDataProperties: boolean;
  allowIndividuals: boolean;
}): CompiledNestedExpressions {
  const syntheticConcepts: OntologyConcept[] = [];
  const syntheticEquivalences: OntologyEquivalence[] = [];
  const syntheticIds = new Set<string>();
  const syntheticIdByKey = new Map<string, string>();

  function compileFlat(expression: OntologyClassExpression): OntologyClassExpression {
    if (expression.type === 'class') return { type: 'class', id: expression.id };
    if (expression.type === 'hasSelf') {
      return { type: 'hasSelf', property: expression.property };
    }
    if (expression.type === 'cardinality') {
      return {
        type: 'cardinality',
        property: expression.property,
        kind: expression.kind,
        value: expression.value,
        ...(expression.target !== undefined ? { target: expression.target } : {}),
      };
    }
    if (expression.type === 'dataRestriction') {
      return {
        type: 'dataRestriction',
        property: expression.property,
        quantifier: expression.quantifier,
        datatype: expression.datatype,
      };
    }
    if (expression.type === 'dataHasValue') {
      return {
        type: 'dataHasValue',
        property: expression.property,
        value: expression.value,
        datatype: expression.datatype,
      };
    }
    if (expression.type === 'dataCardinality') {
      return {
        type: 'dataCardinality',
        property: expression.property,
        kind: expression.kind,
        value: expression.value,
        ...(expression.datatype !== undefined ? { datatype: expression.datatype } : {}),
      };
    }
    if (expression.type === 'objectHasValue') {
      return {
        type: 'objectHasValue',
        property: expression.property,
        individual: expression.individual,
      };
    }
    if (expression.type === 'oneOf') {
      return {
        type: 'oneOf',
        individuals: [...expression.individuals],
      };
    }
    if (expression.type === 'complement') {
      if ('id' in expression) return { type: 'complement', id: expression.id };
      return { type: 'complement', id: compileTerm(expression.operand) };
    }
    if (expression.type === 'restriction') {
      if ('target' in expression) {
        return {
          type: 'restriction',
          property: expression.property,
          quantifier: expression.quantifier,
          target: expression.target,
        };
      }
      return {
        type: 'restriction',
        property: expression.property,
        quantifier: expression.quantifier,
        target: compileTerm(expression.operand),
      };
    }
    const terms = isFlatMembersExpression(expression)
      ? [...new Set(expression.members)].sort(compareText)
      : [...new Set(expression.operands.map((operand) => compileTerm(operand)))].sort(compareText);
    if (terms.length === 1) return { type: 'class', id: terms[0]! };
    return expression.type === 'union'
      ? { type: 'union', members: terms }
      : { type: 'intersection', members: terms };
  }

  function compileTerm(expression: OntologyClassExpression): string {
    if (expression.type === 'class') return expression.id;
    const key = classExpressionKey(expression);
    const existing = syntheticIdByKey.get(key);
    if (existing) return existing;
    const digest = createHash('sha256').update(key, 'utf8').digest('hex').slice(0, 32);
    const base = `urn:sg:internal-expression:${digest}`;
    let candidate = base;
    let suffix = 1;
    while (input.known.has(candidate) || syntheticIds.has(candidate)) {
      candidate = `${base}:${suffix}`;
      suffix += 1;
    }
    syntheticIdByKey.set(key, candidate);
    syntheticIds.add(candidate);
    syntheticConcepts.push({ id: candidate });
    const flat = compileFlat(expression);
    syntheticEquivalences.push({ class_id: candidate, expression: flat });
    return candidate;
  }

  const nodeBudget = { nodes: 0 };
  const publicEquivalences: OntologyEquivalence[] = [];
  const internalEquivalences: OntologyEquivalence[] = [];
  const publicSubclassExpressions: OntologySubclassExpression[] = [];
  const internalSubclassExpressions: OntologySubclassExpression[] = [];

  for (const raw of input.rawEquivalences) {
    if (!raw || typeof raw.class_id !== 'string' || !input.known.has(raw.class_id)) {
      throw new OntologyNormalizationError(
        'OWL_UNKNOWN_CONCEPT',
        `Equivalence references unknown class: ${String(raw?.class_id)}`,
      );
    }
    const expression = normalizeClassExpression(
      raw.expression,
      input.known,
      input.knownProperties,
      {
        allowNested: true,
        allowCardinality: input.allowCardinality,
        allowHasSelf: input.allowHasSelf,
        allowDataProperties: input.allowDataProperties,
        knownDataProperties: input.knownDataProperties,
        allowIndividuals: input.allowIndividuals,
        knownIndividuals: input.knownIndividuals,
        depth: 0,
        nodeBudget,
      },
    );
    publicEquivalences.push({ class_id: raw.class_id, expression });
    internalEquivalences.push({ class_id: raw.class_id, expression: compileFlat(expression) });
  }
  for (const raw of input.rawSubclassExpressions) {
    if (!raw || typeof raw.class_id !== 'string' || !input.known.has(raw.class_id)) {
      throw new OntologyNormalizationError(
        'OWL_UNKNOWN_CONCEPT',
        `Subclass expression references unknown class: ${String(raw?.class_id)}`,
      );
    }
    const expression = normalizeClassExpression(
      raw.expression,
      input.known,
      input.knownProperties,
      {
        allowNested: true,
        allowCardinality: input.allowCardinality,
        allowHasSelf: input.allowHasSelf,
        allowDataProperties: input.allowDataProperties,
        knownDataProperties: input.knownDataProperties,
        allowIndividuals: input.allowIndividuals,
        knownIndividuals: input.knownIndividuals,
        depth: 0,
        nodeBudget,
      },
    );
    publicSubclassExpressions.push({ class_id: raw.class_id, expression });
    internalSubclassExpressions.push({
      class_id: raw.class_id,
      expression: compileFlat(expression),
    });
  }
  return {
    syntheticConcepts,
    syntheticIds,
    internalEquivalences: [...internalEquivalences, ...syntheticEquivalences],
    internalSubclassExpressions: [...internalSubclassExpressions],
    publicEquivalences,
    publicSubclassExpressions,
  };
}

export function normalizeOntologyDocument(document: OntologyDocument): NormalizedOntology {
  const reasoningProfile: OntologyReasoningProfile =
    document.reasoning_profile ?? 'signet-owl-profile-v1';
  const inputConcepts = document.concepts;
  if (!Array.isArray(inputConcepts) || inputConcepts.length === 0) {
    throw new OntologyNormalizationError(
      'OWL_CLASS_REQUIRED',
      'Ontology must declare at least one concept.',
    );
  }
  if (inputConcepts.length > ONTOLOGY_MAX_CONCEPTS) {
    throw new OntologyNormalizationError(
      'OWL_LIMIT_EXCEEDED',
      `Ontology exceeds the normalized concept limit of ${ONTOLOGY_MAX_CONCEPTS}.`,
    );
  }
  const rawEquivalences = [...(document.equivalences ?? [])];
  const rawSubclassExpressions = document.subclass_expressions ?? [];
  if (
    !Array.isArray(rawEquivalences) ||
    !Array.isArray(rawSubclassExpressions) ||
    rawEquivalences.length + rawSubclassExpressions.length > ONTOLOGY_MAX_EXPRESSIONS
  ) {
    throw new OntologyNormalizationError(
      'OWL_LIMIT_EXCEEDED',
      `Ontology exceeds the normalized class-expression limit of ${ONTOLOGY_MAX_EXPRESSIONS}.`,
    );
  }

  const conceptById = new Map<string, OntologyConcept>();
  for (const concept of inputConcepts) {
    if (
      !concept ||
      typeof concept.id !== 'string' ||
      concept.id.length === 0 ||
      /[\x00-\x1f\x7f]/.test(concept.id) ||
      !isWellFormedUnicode(concept.id)
    ) {
      throw new OntologyNormalizationError('OWL_CONCEPT_ID_INVALID', 'Concept requires a non-empty string id.');
    }
    if (conceptById.has(concept.id)) {
      throw new OntologyNormalizationError(
        'OWL_DUPLICATE_CONCEPT',
        `Ontology contains duplicate concept id: ${concept.id}`,
      );
    }
    if (concept.label !== undefined) {
      if (typeof concept.label !== 'string' || !isWellFormedUnicode(concept.label)) {
        throw new OntologyNormalizationError(
          'OWL_AXIOM_UNSUPPORTED',
          `Concept ${concept.id} label must be well-formed Unicode.`,
        );
      }
    }
    for (const alias of concept.aliases ?? []) {
      if (typeof alias !== 'string' || !isWellFormedUnicode(alias)) {
        throw new OntologyNormalizationError(
          'OWL_AXIOM_UNSUPPORTED',
          `Concept ${concept.id} aliases must be well-formed Unicode strings.`,
        );
      }
    }
    conceptById.set(concept.id, concept);
  }
  const realIds = [...conceptById.keys()].sort(compareText);
  const realKnown = new Set(realIds);
  for (const concept of conceptById.values()) {
    for (const parent of concept.parents ?? []) {
      if (!realKnown.has(parent)) {
        throw new OntologyNormalizationError(
          'OWL_UNKNOWN_CONCEPT',
          `Concept ${concept.id} references unknown parent concept: ${parent}`,
        );
      }
    }
  }
  for (const [left, right] of document.disjoint ?? []) {
    for (const id of [left, right]) {
      if (!realKnown.has(id)) {
        throw new OntologyNormalizationError(
          'OWL_UNKNOWN_CONCEPT',
          `Disjoint entry references unknown concept: ${id}`,
        );
      }
    }
  }
  const loweredDisjointUnions: Array<[string, string]> = [];
  if (document.disjoint_unions !== undefined) {
    if (!ontologyProfileSupportsIndividuals(reasoningProfile)) {
      throw new OntologyNormalizationError(
        'OWL_DISJOINT_UNION_UNSUPPORTED',
        'Ontology disjoint_unions requires reasoning_profile "signet-owl-profile-v12" or later.',
      );
    }
    if (!Array.isArray(document.disjoint_unions)) {
      throw new OntologyNormalizationError(
        'OWL_DISJOINT_UNION_INVALID',
        'Ontology disjoint_unions must be an array.',
      );
    }
    const seenDisjointUnions = new Set<string>();
    for (const entry of document.disjoint_unions) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        throw new OntologyNormalizationError(
          'OWL_DISJOINT_UNION_INVALID',
          'Disjoint union must be an object.',
        );
      }
      for (const key of Object.keys(entry)) {
        if (key !== 'class_id' && key !== 'members') {
          throw new OntologyNormalizationError(
            'OWL_DISJOINT_UNION_UNSUPPORTED',
            `Disjoint union has unexpected field ${key}.`,
          );
        }
      }
      const classId = entry.class_id;
      if (typeof classId !== 'string' || !realKnown.has(classId)) {
        throw new OntologyNormalizationError(
          'OWL_UNKNOWN_CONCEPT',
          `Disjoint union references unknown class: ${String(classId)}`,
        );
      }
      const rawMembers = entry.members;
      if (!Array.isArray(rawMembers) || rawMembers.length < 2) {
        throw new OntologyNormalizationError(
          'OWL_DISJOINT_UNION_INVALID',
          `Disjoint union for ${classId} requires at least two member classes.`,
        );
      }
      if (rawMembers.length > ONTOLOGY_MAX_CONCEPTS) {
        throw new OntologyNormalizationError(
          'OWL_LIMIT_EXCEEDED',
          `Disjoint union for ${classId} exceeds the member limit of ${ONTOLOGY_MAX_CONCEPTS}.`,
        );
      }
      const members: string[] = [];
      for (const member of rawMembers) {
        if (typeof member !== 'string' || !realKnown.has(member)) {
          throw new OntologyNormalizationError(
            'OWL_UNKNOWN_CONCEPT',
            `Disjoint union for ${classId} references unknown class: ${String(member)}`,
          );
        }
        members.push(member);
      }
      const unique = [...new Set(members)].sort(compareText);
      if (unique.length < 2 || unique.length !== members.length || unique.includes(classId)) {
        throw new OntologyNormalizationError(
          'OWL_DISJOINT_UNION_INVALID',
          `Disjoint union for ${classId} requires at least two distinct member classes and cannot include itself.`,
        );
      }
      const disjointUnionKey = `${classId}\u0000${unique.join('\u0000')}`;
      if (seenDisjointUnions.has(disjointUnionKey)) continue;
      seenDisjointUnions.add(disjointUnionKey);
      if (seenDisjointUnions.size > ONTOLOGY_MAX_CLASS_KEYS) {
        throw new OntologyNormalizationError(
          'OWL_LIMIT_EXCEEDED',
          `Ontology exceeds the class key/disjoint-union limit of ${ONTOLOGY_MAX_CLASS_KEYS}.`,
        );
      }
      if (rawEquivalences.length + 1 + rawSubclassExpressions.length > ONTOLOGY_MAX_EXPRESSIONS) {
        throw new OntologyNormalizationError(
          'OWL_LIMIT_EXCEEDED',
          `Ontology exceeds the normalized class-expression limit of ${ONTOLOGY_MAX_EXPRESSIONS}.`,
        );
      }
      const pairCount = (unique.length * (unique.length - 1)) / 2;
      if (loweredDisjointUnions.length + pairCount > ONTOLOGY_MAX_DISJOINT_PAIRS) {
        throw new OntologyNormalizationError(
          'OWL_LIMIT_EXCEEDED',
          `Ontology exceeds the disjoint-pair limit of ${ONTOLOGY_MAX_DISJOINT_PAIRS}.`,
        );
      }
      rawEquivalences.push({
        class_id: classId,
        expression: { type: 'union', members: unique },
      });
      for (let leftIndex = 0; leftIndex < unique.length; leftIndex += 1) {
        for (let rightIndex = leftIndex + 1; rightIndex < unique.length; rightIndex += 1) {
          loweredDisjointUnions.push([unique[leftIndex]!, unique[rightIndex]!]);
        }
      }
    }
    if (rawEquivalences.length + rawSubclassExpressions.length > ONTOLOGY_MAX_EXPRESSIONS) {
      throw new OntologyNormalizationError(
        'OWL_LIMIT_EXCEEDED',
        `Ontology exceeds the normalized class-expression limit of ${ONTOLOGY_MAX_EXPRESSIONS}.`,
      );
    }
  }
  let ids = [...realIds];
  let known = new Set(realKnown);
  let reasoningSteps = 0;
  const chargeStep = (): void => {
    reasoningSteps += 1;
    if (reasoningSteps > ONTOLOGY_MAX_REASONING_STEPS) {
      throw new OntologyNormalizationError(
        'OWL_REASONING_BUDGET_EXCEEDED',
        `Ontology reasoning exceeded ${ONTOLOGY_MAX_REASONING_STEPS} steps.`,
      );
    }
  };
  const supportsIndividuals = ontologyProfileSupportsIndividuals(reasoningProfile);
  if (!supportsIndividuals) {
    for (const [field, value] of [
      ['individuals', document.individuals],
      ['individual_same_as', document.individual_same_as],
      ['individual_different_from', document.individual_different_from],
      ['object_property_assertions', document.object_property_assertions],
      ['data_property_assertions', document.data_property_assertions],
      ['class_keys', document.class_keys],
    ] as const) {
      if (value !== undefined) {
        throw new OntologyNormalizationError(
          field === 'class_keys'
            ? 'OWL_PROPERTY_AXIOM_UNSUPPORTED'
            : 'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
          `Ontology ${field} requires reasoning_profile "signet-owl-profile-v12" or later.`,
        );
      }
    }
  }
  const rawIndividuals = document.individuals ?? [];
  if (!Array.isArray(rawIndividuals)) {
    throw new OntologyNormalizationError(
      'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
      'Ontology individuals must be an array.',
    );
  }
  if (rawIndividuals.length > ONTOLOGY_MAX_INDIVIDUALS) {
    throw new OntologyNormalizationError(
      'OWL_LIMIT_EXCEEDED',
      `Ontology exceeds the individual limit of ${ONTOLOGY_MAX_INDIVIDUALS}.`,
    );
  }
  const individualById = new Map<string, { id: string; types: string[] }>();
  for (const individual of rawIndividuals) {
    if (
      !individual ||
      typeof individual.id !== 'string' ||
      individual.id.trim().length === 0 ||
      /[\x00-\x1f\x7f]/.test(individual.id) ||
      !isWellFormedUnicode(individual.id)
    ) {
      throw new OntologyNormalizationError(
        'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
        'Individual requires a non-empty string id without control characters.',
      );
    }
    if (individualById.has(individual.id)) {
      throw new OntologyNormalizationError(
        'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
        `Ontology contains duplicate individual id: ${individual.id}`,
      );
    }
    const rawTypes = individual.types ?? [];
    if (!Array.isArray(rawTypes)) {
      throw new OntologyNormalizationError(
        'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
        `Individual ${individual.id} types must be an array of class ids.`,
      );
    }
    const types = [...new Set(rawTypes)].sort(compareText);
    for (const type of types) {
      if (typeof type !== 'string' || !realKnown.has(type)) {
        throw new OntologyNormalizationError(
          'OWL_UNKNOWN_CONCEPT',
          `Individual ${individual.id} type references unknown concept: ${String(type)}`,
        );
      }
    }
    individualById.set(individual.id, { id: individual.id, types });
  }
  const knownIndividuals = new Set(individualById.keys());
  const rawIndividualSameAs = document.individual_same_as ?? [];
  const rawIndividualDifferentFrom = document.individual_different_from ?? [];
  const rawObjectAssertions = document.object_property_assertions ?? [];
  const rawDataAssertions = document.data_property_assertions ?? [];
  const rawClassKeys = document.class_keys ?? [];
  if (supportsIndividuals) {
    for (const [field, value] of [
      ['individual_same_as', rawIndividualSameAs],
      ['individual_different_from', rawIndividualDifferentFrom],
      ['object_property_assertions', rawObjectAssertions],
      ['data_property_assertions', rawDataAssertions],
      ['class_keys', rawClassKeys],
    ] as const) {
      if (!Array.isArray(value)) {
        throw new OntologyNormalizationError(
          'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
          `Ontology ${field} must be an array.`,
        );
      }
    }
  }
  const rawProperties = document.properties ?? [];
  if (rawProperties.length > 0 && !ontologyProfileSupportsObjectProperties(reasoningProfile)) {
    throw new OntologyNormalizationError(
      'OWL_UNKNOWN_PROPERTY',
      'Ontology properties require reasoning_profile "signet-owl-profile-v4" or later.',
    );
  }
  const supportsPropertyCharacteristics =
    ontologyProfileSupportsPropertyCharacteristics(reasoningProfile);
  const supportsInverseOf = ontologyProfileSupportsInverseOf(reasoningProfile);
  const supportsPropertyDisjointWith =
    ontologyProfileSupportsPropertyDisjointWith(reasoningProfile);
  const supportsPropertyChains = ontologyProfileSupportsPropertyChains(reasoningProfile);
  const propertyById = new Map<string, OntologyPropertyDefinition>();
  const supportsDataProperties = ontologyProfileSupportsDataProperties(reasoningProfile);
  for (const property of rawProperties) {
    if (
      !property ||
      typeof property.id !== 'string' ||
      property.id.length === 0 ||
      /[\x00-\x1f\x7f]/.test(property.id) ||
      !isWellFormedUnicode(property.id)
    ) {
      throw new OntologyNormalizationError('OWL_PROPERTY_ID_INVALID', 'Property requires a non-empty string id.');
    }
    if (property.kind !== undefined && property.kind !== 'data') {
      throw new OntologyNormalizationError(
        'OWL_PROPERTY_AXIOM_UNSUPPORTED',
        `Unknown property kind for property ${property.id}.`,
      );
    }
    if (property.kind === 'data' && !supportsDataProperties) {
      throw new OntologyNormalizationError(
        'OWL_PROPERTY_AXIOM_UNSUPPORTED',
        'Data properties require reasoning_profile "signet-owl-profile-v11" or later.',
      );
    }
    if (property.label !== undefined) {
      if (typeof property.label !== 'string' || !isWellFormedUnicode(property.label)) {
        throw new OntologyNormalizationError(
          'OWL_AXIOM_UNSUPPORTED',
          `Property ${property.id} label must be well-formed Unicode.`,
        );
      }
    }
    if (propertyById.has(property.id)) {
      throw new OntologyNormalizationError(
        'OWL_DUPLICATE_PROPERTY',
        `Ontology contains duplicate property id: ${property.id}`,
      );
    }
    propertyById.set(property.id, property);
  }
  const allPropertyIds = [...propertyById.keys()].sort(compareText);
  const dataPropertyIds = new Set(
    allPropertyIds.filter((id) => propertyById.get(id)!.kind === 'data'),
  );
  const knownDataProperties = dataPropertyIds;
  const propertyIds = allPropertyIds.filter((id) => !dataPropertyIds.has(id));
  const knownProperties = new Set(allPropertyIds);
  const requireObjectPropertyRef = (
    owner: string,
    target: string,
    field: string,
  ): void => {
    if (!propertyById.has(target)) {
      throw new OntologyNormalizationError(
        'OWL_UNKNOWN_PROPERTY',
        `Property ${owner} ${field} references unknown property: ${target}`,
      );
    }
    if (dataPropertyIds.has(target)) {
      throw new OntologyNormalizationError(
        'OWL_PROPERTY_KIND_MISMATCH',
        `Property ${owner} ${field} requires an object property: ${target}`,
      );
    }
  };
  const requireDataPropertyRef = (
    owner: string,
    target: string,
    field: string,
  ): void => {
    if (!propertyById.has(target)) {
      throw new OntologyNormalizationError(
        'OWL_UNKNOWN_PROPERTY',
        `Property ${owner} ${field} references unknown property: ${target}`,
      );
    }
    if (!dataPropertyIds.has(target)) {
      throw new OntologyNormalizationError(
        'OWL_PROPERTY_KIND_MISMATCH',
        `Property ${owner} ${field} requires a data property: ${target}`,
      );
    }
  };
  const dataPropertyBase = new Map<
    string,
    {
      label?: string;
      superProperties: string[];
      domain: string[];
      range: string[];
      functional: boolean;
    }
  >();
  for (const id of [...dataPropertyIds].sort(compareText)) {
    const property = propertyById.get(id)!;
    if (property.inverse_of !== undefined) {
      throw new OntologyNormalizationError(
        'OWL_PROPERTY_AXIOM_UNSUPPORTED',
        `Data property ${id} does not support inverse_of.`,
      );
    }
    if ((property.equivalent_properties?.length ?? 0) > 0) {
      throw new OntologyNormalizationError(
        'OWL_PROPERTY_AXIOM_UNSUPPORTED',
        `Data property ${id} does not support equivalent_properties.`,
      );
    }
    if ((property.disjoint_properties?.length ?? 0) > 0) {
      throw new OntologyNormalizationError(
        'OWL_PROPERTY_AXIOM_UNSUPPORTED',
        `Data property ${id} does not support disjoint_properties.`,
      );
    }
    if ((property.property_chains?.length ?? 0) > 0) {
      throw new OntologyNormalizationError(
        'OWL_PROPERTY_AXIOM_UNSUPPORTED',
        `Data property ${id} does not support property_chains.`,
      );
    }
    const superProperties = dedupePreserve(property.super_properties ?? []);
    for (const superProperty of superProperties) {
      requireDataPropertyRef(id, superProperty, 'super_properties');
    }
    const domain = dedupePreserve(property.domain ?? []);
    for (const target of domain) {
      if (!known.has(target)) {
        throw new OntologyNormalizationError(
          'OWL_UNKNOWN_CONCEPT',
          `Property ${id} domain references unknown concept: ${target}`,
        );
      }
    }
    const range = dedupePreserve(property.range ?? []);
    const normalizedRange: OntologyDataDatatype[] = [];
    for (const target of range) {
      try {
        normalizedRange.push(requireOntologyDataDatatype(target, `Property ${id} range`));
      } catch (err) {
        if (err instanceof OntologyDataError) {
          throw new OntologyNormalizationError(err.code, err.message);
        }
        throw err;
      }
    }
    const rawCharacteristics = property.characteristics ?? [];
    let functional = false;
    for (const characteristic of rawCharacteristics) {
      if (!(ONTOLOGY_PROPERTY_CHARACTERISTICS as readonly string[]).includes(characteristic)) {
        throw new OntologyNormalizationError(
          'OWL_PROPERTY_AXIOM_UNSUPPORTED',
          `Unknown property characteristic: ${String(characteristic)}`,
        );
      }
      if (characteristic !== 'functional') {
        throw new OntologyNormalizationError(
          'OWL_PROPERTY_AXIOM_UNSUPPORTED',
          `Data property ${id} only supports the functional characteristic.`,
        );
      }
      functional = true;
    }
    dataPropertyBase.set(id, {
      ...(property.label !== undefined ? { label: property.label } : {}),
      superProperties: superProperties.sort(compareText),
      domain: domain.sort(compareText),
      range: [...new Set(normalizedRange)].sort(compareText),
      functional,
    });
  }
  const dataPropertyAdjacency = new Map<string, Set<string>>();
  for (const id of dataPropertyIds) dataPropertyAdjacency.set(id, new Set());
  for (const id of [...dataPropertyIds].sort(compareText)) {
    const entry = dataPropertyBase.get(id)!;
    for (const superProperty of entry.superProperties) {
      if (superProperty === id) {
        throw new OntologyNormalizationError(
          'OWL_PROPERTY_CYCLE',
          `Property ${id} participates in a cyclic rdfs:subPropertyOf hierarchy.`,
        );
      }
      dataPropertyAdjacency.get(id)!.add(superProperty);
    }
  }
  const dataPropertyVisitState = new Map<string, 'visiting' | 'visited'>();
  const visitDataProperty = (id: string): void => {
    const state = dataPropertyVisitState.get(id);
    if (state === 'visited') return;
    if (state === 'visiting') {
      throw new OntologyNormalizationError(
        'OWL_PROPERTY_CYCLE',
        `Property ${id} participates in a cyclic rdfs:subPropertyOf hierarchy.`,
      );
    }
    dataPropertyVisitState.set(id, 'visiting');
    for (const next of [...(dataPropertyAdjacency.get(id) ?? [])].sort(compareText)) {
      visitDataProperty(next);
    }
    dataPropertyVisitState.set(id, 'visited');
  };
  for (const id of [...dataPropertyIds].sort(compareText)) visitDataProperty(id);
  const dataPropertySuperClosure = new Map<string, Set<string>>();
  for (const id of dataPropertyIds) {
    const seen = new Set<string>([id]);
    const queue = [id];
    for (let index = 0; index < queue.length; index += 1) {
      const current = queue[index]!;
      for (const parent of [...(dataPropertyAdjacency.get(current) ?? [])].sort(compareText)) {
        if (seen.has(parent)) continue;
        seen.add(parent);
        queue.push(parent);
      }
    }
    dataPropertySuperClosure.set(id, seen);
  }
  const dataPropertySubPropertiesOf = new Map<string, string[]>();
  for (const id of dataPropertyIds) {
    for (const superProperty of dataPropertySuperClosure.get(id) ?? [id]) {
      const subs = dataPropertySubPropertiesOf.get(superProperty) ?? [];
      subs.push(id);
      dataPropertySubPropertiesOf.set(superProperty, subs);
    }
  }
  for (const subs of dataPropertySubPropertiesOf.values()) subs.sort(compareText);
  const dataCardinalityExpansionCache = new Map<
    string,
    Array<{
      property: string;
      kind: 'min' | 'max' | 'exact';
      value: number;
      datatype?: OntologyDataDatatype;
    }>
  >();
  const expandDataCardinalityFact = (
    property: string,
    kind: 'min' | 'max' | 'exact',
    value: number,
    datatype?: OntologyDataDatatype,
  ): Array<{
    property: string;
    kind: 'min' | 'max' | 'exact';
    value: number;
    datatype?: OntologyDataDatatype;
  }> => {
    const cacheKey = `${property}\u0000${kind}\u0000${String(value)}\u0000${datatype ?? ''}`;
    const cached = dataCardinalityExpansionCache.get(cacheKey);
    if (cached) return cached;
    const entries = new Map<
      string,
      {
        property: string;
        kind: 'min' | 'max' | 'exact';
        value: number;
        datatype?: OntologyDataDatatype;
      }
    >();
    const push = (targetProperty: string, targetKind: 'min' | 'max' | 'exact'): void => {
      chargeStep();
      const key = `${targetProperty}\u0000${targetKind}\u0000${String(value)}\u0000${datatype ?? ''}`;
      if (entries.has(key)) return;
      entries.set(key, {
        property: targetProperty,
        kind: targetKind,
        value,
        ...(datatype !== undefined ? { datatype } : {}),
      });
    };
    const supers = dataPropertySuperClosure.get(property) ?? new Set<string>([property]);
    const subs = dataPropertySubPropertiesOf.get(property) ?? [property];
    if (kind === 'min') {
      for (const superProperty of supers) push(superProperty, 'min');
    } else if (kind === 'max') {
      for (const subProperty of subs) push(subProperty, 'max');
    } else {
      push(property, 'exact');
      for (const superProperty of supers) {
        if (superProperty !== property) push(superProperty, 'min');
      }
      for (const subProperty of subs) {
        if (subProperty !== property) push(subProperty, 'max');
      }
    }
    const result = [...entries.values()];
    dataCardinalityExpansionCache.set(cacheKey, result);
    return result;
  };
  const dataPropertyEffectiveDomains = new Map<string, string[]>();
  const dataPropertyEffectiveRangeConstraints = new Map<string, OntologyDataDatatype[]>();
  const dataPropertyEffectiveFunctional = new Map<string, boolean>();
  for (const id of dataPropertyIds) {
    const domains = new Set<string>();
    const rangeConstraints = new Set<OntologyDataDatatype>();
    let functional = false;
    for (const superProperty of dataPropertySuperClosure.get(id) ?? [id]) {
      const base = dataPropertyBase.get(superProperty)!;
      for (const target of base.domain) domains.add(target);
      for (const datatype of base.range) rangeConstraints.add(datatype as OntologyDataDatatype);
      if (base.functional) functional = true;
    }
    dataPropertyEffectiveDomains.set(id, [...domains].sort(compareText));
    dataPropertyEffectiveRangeConstraints.set(id, [...rangeConstraints].sort(compareText));
    dataPropertyEffectiveFunctional.set(id, functional);
  }
  const requireNormalizedIndividualPairList = (
    raw: unknown,
    field: string,
  ): Array<[string, string]> => {
    if (!Array.isArray(raw)) {
      throw new OntologyNormalizationError(
        'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
        `Ontology ${field} must be an array of individual pairs.`,
      );
    }
    const byKey = new Map<string, [string, string]>();
    for (const pair of raw) {
      if (!Array.isArray(pair) || pair.length !== 2) {
        throw new OntologyNormalizationError(
          'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
          `${field} entries must be pairs of individual ids.`,
        );
      }
      const [left, right] = pair as [unknown, unknown];
      if (typeof left !== 'string' || !knownIndividuals.has(left)) {
        throw new OntologyNormalizationError(
          'OWL_UNKNOWN_INDIVIDUAL',
          `${field} references unknown individual: ${String(left)}`,
        );
      }
      if (typeof right !== 'string' || !knownIndividuals.has(right)) {
        throw new OntologyNormalizationError(
          'OWL_UNKNOWN_INDIVIDUAL',
          `${field} references unknown individual: ${String(right)}`,
        );
      }
      if (field === 'individual_same_as' && left === right) continue;
      const pairValue = canonicalPair(left, right);
      byKey.set(`${pairValue[0]}\u0000${pairValue[1]}`, pairValue);
    }
    if (byKey.size > ONTOLOGY_MAX_INDIVIDUAL_ASSERTIONS) {
      throw new OntologyNormalizationError(
        'OWL_LIMIT_EXCEEDED',
        `Ontology ${field} exceeds the limit of ${ONTOLOGY_MAX_INDIVIDUAL_ASSERTIONS} pairs.`,
      );
    }
    return [...byKey.entries()].sort(([a], [b]) => compareText(a, b)).map(([, pair]) => pair);
  };
  const normalizedIndividualSameAs = requireNormalizedIndividualPairList(
    rawIndividualSameAs,
    'individual_same_as',
  );
  const normalizedIndividualDifferentFrom = requireNormalizedIndividualPairList(
    rawIndividualDifferentFrom,
    'individual_different_from',
  );
  const classLevelIndividualSameAs = new UnionFind();
  for (const [left, right] of normalizedIndividualSameAs) {
    classLevelIndividualSameAs.union(left, right);
  }
  const classLevelIndividualRep = (id: string): string => classLevelIndividualSameAs.find(id);
  const classLevelExplicitDifferent = new Set<string>();
  for (const [left, right] of normalizedIndividualDifferentFrom) {
    const leftGroup = classLevelIndividualRep(left);
    const rightGroup = classLevelIndividualRep(right);
    if (leftGroup === rightGroup) {
      throw new OntologyNormalizationError(
        'OWL_INDIVIDUAL_INCONSISTENT',
        `Individual ${left} is both sameAs and differentFrom ${right}.`,
      );
    }
    classLevelExplicitDifferent.add(pairKey(leftGroup, rightGroup));
  }
  const normalizedObjectAssertions: OntologyObjectAssertion[] = [];
  const normalizedDataAssertions: OntologyDataAssertion[] = [];
  if (supportsIndividuals) {
    if (rawObjectAssertions.length > ONTOLOGY_MAX_INDIVIDUAL_ASSERTIONS) {
      throw new OntologyNormalizationError(
        'OWL_LIMIT_EXCEEDED',
        `Ontology object_property_assertions exceeds the limit of ${ONTOLOGY_MAX_INDIVIDUAL_ASSERTIONS}.`,
      );
    }
    const objectAssertionMap = new Map<string, OntologyObjectAssertion>();
    for (const raw of rawObjectAssertions) {
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        throw new OntologyNormalizationError(
          'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
          'Object property assertion must be an object.',
        );
      }
      const record = raw as Record<string, unknown>;
      for (const key of Object.keys(record)) {
        if (key !== 'subject' && key !== 'property' && key !== 'object') {
          throw new OntologyNormalizationError(
            'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
            `Object property assertion has unexpected field ${key}.`,
          );
        }
      }
      const subject = record['subject'];
      const property = record['property'];
      const object = record['object'];
      if (typeof subject !== 'string' || !knownIndividuals.has(subject)) {
        throw new OntologyNormalizationError(
          'OWL_UNKNOWN_INDIVIDUAL',
          `Object property assertion references unknown subject individual: ${String(subject)}`,
        );
      }
      if (typeof object !== 'string' || !knownIndividuals.has(object)) {
        throw new OntologyNormalizationError(
          'OWL_UNKNOWN_INDIVIDUAL',
          `Object property assertion references unknown object individual: ${String(object)}`,
        );
      }
      if (typeof property !== 'string' || !propertyById.has(property)) {
        throw new OntologyNormalizationError(
          'OWL_UNKNOWN_PROPERTY',
          `Object property assertion references unknown property: ${String(property)}`,
        );
      }
      if (dataPropertyIds.has(property)) {
        throw new OntologyNormalizationError(
          'OWL_PROPERTY_KIND_MISMATCH',
          `Object property assertion requires an object property: ${property}.`,
        );
      }
      const assertion: OntologyObjectAssertion = { subject, property, object };
      objectAssertionMap.set(`${subject}\u0000${property}\u0000${object}`, assertion);
    }
    normalizedObjectAssertions.push(
      ...[...objectAssertionMap.entries()]
        .sort(([a], [b]) => compareText(a, b))
        .map(([, assertion]) => assertion),
    );
    if (rawDataAssertions.length > ONTOLOGY_MAX_INDIVIDUAL_ASSERTIONS) {
      throw new OntologyNormalizationError(
        'OWL_LIMIT_EXCEEDED',
        `Ontology data_property_assertions exceeds the limit of ${ONTOLOGY_MAX_INDIVIDUAL_ASSERTIONS}.`,
      );
    }
    const dataAssertionMap = new Map<string, OntologyDataAssertion>();
    for (const raw of rawDataAssertions) {
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        throw new OntologyNormalizationError(
          'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
          'Data property assertion must be an object.',
        );
      }
      const record = raw as Record<string, unknown>;
      for (const key of Object.keys(record)) {
        if (
          key !== 'subject' &&
          key !== 'property' &&
          key !== 'value' &&
          key !== 'datatype'
        ) {
          throw new OntologyNormalizationError(
            key === 'language' ? 'OWL_DATA_VALUE_INVALID' : 'OWL_INDIVIDUAL_AXIOM_UNSUPPORTED',
            key === 'language'
              ? 'Language-tagged data assertion literals are not supported.'
              : `Data property assertion has unexpected field ${key}.`,
          );
        }
      }
      const subject = record['subject'];
      const property = record['property'];
      if (typeof subject !== 'string' || !knownIndividuals.has(subject)) {
        throw new OntologyNormalizationError(
          'OWL_UNKNOWN_INDIVIDUAL',
          `Data property assertion references unknown subject individual: ${String(subject)}`,
        );
      }
      if (typeof property !== 'string' || !propertyById.has(property)) {
        throw new OntologyNormalizationError(
          'OWL_UNKNOWN_PROPERTY',
          `Data property assertion references unknown property: ${String(property)}`,
        );
      }
      if (!dataPropertyIds.has(property)) {
        throw new OntologyNormalizationError(
          'OWL_PROPERTY_KIND_MISMATCH',
          `Data property assertion requires a data property: ${property}.`,
        );
      }
      let literal: { value: string; datatype: string };
      try {
        literal = normalizeOntologyDataLiteral(
          record['value'],
          record['datatype'],
          'Data property assertion',
        );
      } catch (err) {
        if (err instanceof OntologyDataError) {
          throw new OntologyNormalizationError(err.code, err.message);
        }
        throw err;
      }
      const assertion: OntologyDataAssertion = {
        subject,
        property,
        value: literal.value,
        datatype: literal.datatype,
      };
      dataAssertionMap.set(
        `${subject}\u0000${property}\u0000${literal.datatype}\u0000${literal.value}`,
        assertion,
      );
    }
    normalizedDataAssertions.push(
      ...[...dataAssertionMap.entries()]
        .sort(([a], [b]) => compareText(a, b))
        .map(([, assertion]) => assertion),
    );
    if (
      normalizedObjectAssertions.length + normalizedDataAssertions.length >
      ONTOLOGY_MAX_INDIVIDUAL_ASSERTIONS
    ) {
      throw new OntologyNormalizationError(
        'OWL_LIMIT_EXCEEDED',
        `Ontology exceeds the individual assertion limit of ${ONTOLOGY_MAX_INDIVIDUAL_ASSERTIONS}.`,
      );
    }
  }
  const normalizedClassKeys: OntologyClassKey[] = [];
  if (supportsIndividuals) {
    const keyMap = new Map<string, OntologyClassKey>();
    for (const raw of rawClassKeys) {
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        throw new OntologyNormalizationError(
          'OWL_PROPERTY_AXIOM_UNSUPPORTED',
          'Class key must be an object.',
        );
      }
      const record = raw as Record<string, unknown>;
      for (const key of Object.keys(record)) {
        if (key !== 'class_id' && key !== 'properties') {
          throw new OntologyNormalizationError(
            'OWL_PROPERTY_AXIOM_UNSUPPORTED',
            `Class key has unexpected field ${key}.`,
          );
        }
      }
      const classId = record['class_id'];
      if (typeof classId !== 'string' || !realKnown.has(classId)) {
        throw new OntologyNormalizationError(
          'OWL_UNKNOWN_CONCEPT',
          `Class key references unknown class: ${String(classId)}`,
        );
      }
      const properties = record['properties'];
      if (!Array.isArray(properties) || properties.length === 0) {
        throw new OntologyNormalizationError(
          'OWL_KEY_INVALID',
          `Class key for ${classId} requires a non-empty properties array.`,
        );
      }
      if (properties.length > ONTOLOGY_MAX_KEY_PROPERTIES) {
        throw new OntologyNormalizationError(
          'OWL_LIMIT_EXCEEDED',
          `Class key for ${classId} exceeds the limit of ${ONTOLOGY_MAX_KEY_PROPERTIES} properties.`,
        );
      }
      const normalizedProperties: string[] = [];
      for (const property of properties) {
        if (typeof property !== 'string' || !propertyById.has(property)) {
          throw new OntologyNormalizationError(
            'OWL_UNKNOWN_PROPERTY',
            `Class key for ${classId} references unknown property: ${String(property)}`,
          );
        }
        normalizedProperties.push(property);
      }
      const key: OntologyClassKey = {
        class_id: classId,
        properties: [...new Set(normalizedProperties)].sort(compareText),
      };
      keyMap.set(`${classId}\u0000${key.properties.join('\u0000')}`, key);
      if (keyMap.size > ONTOLOGY_MAX_CLASS_KEYS) {
        throw new OntologyNormalizationError(
          'OWL_LIMIT_EXCEEDED',
          `Ontology exceeds the class key limit of ${ONTOLOGY_MAX_CLASS_KEYS}.`,
        );
      }
    }
    normalizedClassKeys.push(
      ...[...keyMap.entries()]
        .sort(([a], [b]) => compareText(a, b))
        .map(([, key]) => key),
    );
  }
  const propertyEquivalence = new UnionFind();
  for (const id of propertyIds) {
    const property = propertyById.get(id)!;
    const equivalents = dedupePreserve(property.equivalent_properties ?? []);
    if (equivalents.length > 0 && !ontologyProfileSupportsEquivalentProperty(reasoningProfile)) {
      throw new OntologyNormalizationError(
        'OWL_PROPERTY_AXIOM_UNSUPPORTED',
        'Property equivalent_properties requires reasoning_profile "signet-owl-profile-v6" or later.',
      );
    }
    for (const equivalent of equivalents) {
      requireObjectPropertyRef(id, equivalent, 'equivalent_properties');
      if (equivalent === id) {
        throw new OntologyNormalizationError(
          'OWL_PROPERTY_CYCLE',
          `Property ${id} cannot be equivalent to itself.`,
        );
      }
      propertyEquivalence.union(id, equivalent);
    }
  }
  const propertyGroupMembers = new Map<string, string[]>();
  for (const id of propertyIds) {
    const root = propertyEquivalence.find(id);
    const members = propertyGroupMembers.get(root) ?? [];
    members.push(id);
    propertyGroupMembers.set(root, members);
  }
  const groups = new Map<string, string[]>();
  const propertyGroupKeyOf = new Map<string, string>();
  for (const members of propertyGroupMembers.values()) {
    members.sort(compareText);
    const canonical = members[0]!;
    groups.set(canonical, members);
    for (const member of members) propertyGroupKeyOf.set(member, canonical);
  }
  const groupKeys = [...groups.keys()].sort(compareText);

  // Validate per-property fields and collect normalized declared definitions.
  const propertyBase = new Map<
    string,
    {
      label?: string;
      superProperties: string[];
      domain: string[];
      range: string[];
      equivalentProperties: string[];
    }
  >();
  const rawGroupCharacteristics = new Map<string, Set<OntologyPropertyCharacteristic>>();
  for (const groupKey of groupKeys) rawGroupCharacteristics.set(groupKey, new Set());
  const rawGroupDisjointPairs: Array<[string, string]> = [];
  const rawGroupChains = new Map<string, Map<string, string[]>>();
  for (const groupKey of groupKeys) rawGroupChains.set(groupKey, new Map());
  const inverseGroupRequest = new Map<string, string>();
  const selfInverseGroups = new Set<string>();
  let rawPropertyChainAxiomCount = 0;
  for (const id of propertyIds) {
    const property = propertyById.get(id)!;
    const superProperties = dedupePreserve(property.super_properties ?? []);
    for (const superProperty of superProperties) {
      requireObjectPropertyRef(id, superProperty, 'super_properties');
    }
    const domain = dedupePreserve(property.domain ?? []);
    for (const target of domain) {
      if (!known.has(target)) {
        throw new OntologyNormalizationError(
          'OWL_UNKNOWN_CONCEPT',
          `Property ${id} domain references unknown concept: ${target}`,
        );
      }
    }
    const range = dedupePreserve(property.range ?? []);
    for (const target of range) {
      if (!known.has(target)) {
        throw new OntologyNormalizationError(
          'OWL_UNKNOWN_CONCEPT',
          `Property ${id} range references unknown concept: ${target}`,
        );
      }
    }
    const rawCharacteristics = property.characteristics ?? [];
    if (rawCharacteristics.length > 0 && !supportsPropertyCharacteristics) {
      throw new OntologyNormalizationError(
        'OWL_PROPERTY_AXIOM_UNSUPPORTED',
        'Property characteristics require reasoning_profile "signet-owl-profile-v8" or later.',
      );
    }
    const groupKey = propertyGroupKeyOf.get(id)!;
    for (const characteristic of rawCharacteristics) {
      if (!(ONTOLOGY_PROPERTY_CHARACTERISTICS as readonly string[]).includes(characteristic)) {
        throw new OntologyNormalizationError(
          'OWL_PROPERTY_AXIOM_UNSUPPORTED',
          `Unknown property characteristic: ${String(characteristic)}`,
        );
      }
      rawGroupCharacteristics.get(groupKey)!.add(characteristic);
    }
    if (property.inverse_of !== undefined) {
      if (!supportsInverseOf) {
        throw new OntologyNormalizationError(
          'OWL_PROPERTY_AXIOM_UNSUPPORTED',
          'Property inverse_of requires reasoning_profile "signet-owl-profile-v8" or later.',
        );
      }
      requireObjectPropertyRef(id, property.inverse_of, 'inverse_of');
      const inverseGroup = propertyGroupKeyOf.get(property.inverse_of)!;
      if (inverseGroup === groupKey) {
        selfInverseGroups.add(groupKey);
      } else {
        const existing = inverseGroupRequest.get(groupKey);
        if (existing !== undefined && existing !== inverseGroup) {
          throw new OntologyNormalizationError(
            'OWL_PROPERTY_INVERSE_CONFLICT',
            `Property ${id} maps to conflicting inverse property groups ${existing} and ${inverseGroup}.`,
          );
        }
        const existingInverse = inverseGroupRequest.get(inverseGroup);
        if (existingInverse !== undefined && existingInverse !== groupKey) {
          throw new OntologyNormalizationError(
            'OWL_PROPERTY_INVERSE_CONFLICT',
            `Inverse property group ${inverseGroup} maps to conflicting properties ${existingInverse} and ${groupKey}.`,
          );
        }
        inverseGroupRequest.set(groupKey, inverseGroup);
        inverseGroupRequest.set(inverseGroup, groupKey);
      }
    }
    const rawDisjoint = property.disjoint_properties ?? [];
    if (rawDisjoint.length > 0 && !supportsPropertyDisjointWith) {
      throw new OntologyNormalizationError(
        'OWL_PROPERTY_AXIOM_UNSUPPORTED',
        'Property disjoint_properties requires reasoning_profile "signet-owl-profile-v9" or later.',
      );
    }
    if (rawDisjoint.length > ONTOLOGY_MAX_PROPERTIES) {
      throw new OntologyNormalizationError(
        'OWL_LIMIT_EXCEEDED',
        `Property ${id} disjoint_properties exceeds the limit of ${ONTOLOGY_MAX_PROPERTIES} entries.`,
      );
    }
    for (const disjointId of rawDisjoint) {
      if (typeof disjointId !== 'string') {
        throw new OntologyNormalizationError(
          'OWL_UNKNOWN_PROPERTY',
          `Property ${id} disjoint_properties references unknown property: ${String(disjointId)}`,
        );
      }
      requireObjectPropertyRef(id, disjointId, 'disjoint_properties');
      const targetGroup = propertyGroupKeyOf.get(disjointId)!;
      rawGroupDisjointPairs.push(canonicalPair(groupKey, targetGroup));
    }
    const rawChains = property.property_chains ?? [];
    if (rawChains.length > 0 && !supportsPropertyChains) {
      throw new OntologyNormalizationError(
        'OWL_PROPERTY_AXIOM_UNSUPPORTED',
        'Property property_chains requires reasoning_profile "signet-owl-profile-v9" or later.',
      );
    }
    const groupChainMap = rawGroupChains.get(groupKey)!;
    for (const chain of rawChains) {
      rawPropertyChainAxiomCount += 1;
      if (rawPropertyChainAxiomCount > ONTOLOGY_MAX_PROPERTY_CHAIN_AXIOMS) {
        throw new OntologyNormalizationError(
          'OWL_LIMIT_EXCEEDED',
          `Ontology exceeds the property-chain axiom limit of ${ONTOLOGY_MAX_PROPERTY_CHAIN_AXIOMS}.`,
        );
      }
      if (
        !Array.isArray(chain) ||
        chain.length === 0 ||
        chain.some((member) => typeof member !== 'string' || member.length === 0)
      ) {
        throw new OntologyNormalizationError(
          'OWL_PROPERTY_CHAIN_INVALID',
          `Property ${id} property_chains entries must be non-empty arrays of property ids.`,
        );
      }
      if (chain.length > ONTOLOGY_MAX_PROPERTY_CHAIN_LENGTH) {
        throw new OntologyNormalizationError(
          'OWL_LIMIT_EXCEEDED',
          `Property ${id} property chain exceeds the length limit of ${ONTOLOGY_MAX_PROPERTY_CHAIN_LENGTH}.`,
        );
      }
      const canonicalChain = chain.map((member) => {
        requireObjectPropertyRef(id, member, 'property_chain');
        return propertyGroupKeyOf.get(member)!;
      });
      groupChainMap.set(JSON.stringify(canonicalChain), canonicalChain);
    }
    propertyBase.set(id, {
      ...(property.label !== undefined ? { label: property.label } : {}),
      superProperties: superProperties.sort(compareText),
      domain: domain.sort(compareText),
      range: range.sort(compareText),
      equivalentProperties: groups
        .get(groupKey)!
        .filter((member) => member !== id)
        .sort(compareText),
    });
  }

  const effectiveGroupChains = new Map<string, string[][]>();
  let totalEffectiveChains = 0;
  for (const groupKey of groupKeys) {
    const chains = [...rawGroupChains.get(groupKey)!.values()].sort((left, right) => {
      const leftKey = JSON.stringify(left);
      const rightKey = JSON.stringify(right);
      return compareText(leftKey, rightKey);
    });
    totalEffectiveChains += chains.length;
    if (totalEffectiveChains > ONTOLOGY_MAX_PROPERTY_CHAIN_AXIOMS) {
      throw new OntologyNormalizationError(
        'OWL_LIMIT_EXCEEDED',
        `Ontology exceeds the property-chain axiom limit of ${ONTOLOGY_MAX_PROPERTY_CHAIN_AXIOMS}.`,
      );
    }
    effectiveGroupChains.set(groupKey, chains);
  }

  // Inverse role graph: every named equivalence group has a role key; inverse
  // groups are named groups when declared or deterministic synthetic keys.
  const invRole = new Map<string, string>();
  const namedRoleKeys = new Set(groupKeys);
  for (const groupKey of groupKeys) {
    const rawChars = rawGroupCharacteristics.get(groupKey)!;
    const requested = inverseGroupRequest.get(groupKey);
    if (rawChars.has('symmetric') && requested !== undefined && requested !== groupKey) {
      throw new OntologyNormalizationError(
        'OWL_PROPERTY_INVERSE_CONFLICT',
        `Symmetric property group ${groupKey} cannot also declare a distinct inverse property group ${requested}.`,
      );
    }
    if (requested !== undefined && requested !== groupKey) {
      invRole.set(groupKey, requested);
      continue;
    }
    if (requested === groupKey || selfInverseGroups.has(groupKey) || rawChars.has('symmetric')) {
      invRole.set(groupKey, groupKey);
      continue;
    }
    const synthetic = `~${groupKey}`;
    invRole.set(groupKey, synthetic);
    invRole.set(synthetic, groupKey);
  }
  const allRoles = [...invRole.keys()].sort(compareText);
  const rawRoleCharacteristics = new Map<string, Set<OntologyPropertyCharacteristic>>();
  for (const role of allRoles) rawRoleCharacteristics.set(role, new Set());
  for (const groupKey of groupKeys) {
    rawRoleCharacteristics.set(groupKey, new Set(rawGroupCharacteristics.get(groupKey)!));
  }
  const effectiveRoleCharacteristics = new Map<string, Set<OntologyPropertyCharacteristic>>();
  for (const role of allRoles) {
    const own = rawRoleCharacteristics.get(role)!;
    const inverseOwn = rawRoleCharacteristics.get(invRole.get(role)!)!;
    const chars = new Set<OntologyPropertyCharacteristic>(own);
    for (const characteristic of inverseOwn) {
      chars.add(transformInverseCharacteristic(characteristic));
    }
    if (invRole.get(role) === role) {
      chars.add('symmetric');
    }
    effectiveRoleCharacteristics.set(role, chars);
  }

  // Role superproperty graph, including inverse-of-subproperty edges and
  // length-one property-chain axioms (R <= S).
  const roleSuperAdjacency = new Map<string, Set<string>>();
  for (const role of allRoles) roleSuperAdjacency.set(role, new Set());
  const addRoleSuperEdge = (fromRole: string, toRole: string): void => {
    if (fromRole === toRole) return;
    roleSuperAdjacency.get(fromRole)!.add(toRole);
    const inverseFrom = invRole.get(fromRole)!;
    const inverseTo = invRole.get(toRole)!;
    if (inverseFrom !== inverseTo) {
      roleSuperAdjacency.get(inverseFrom)!.add(inverseTo);
    }
  };
  for (const id of propertyIds) {
    const property = propertyById.get(id)!;
    const fromRole = propertyGroupKeyOf.get(id)!;
    for (const superProperty of property.super_properties ?? []) {
      if (superProperty === id) {
        throw new OntologyNormalizationError(
          'OWL_PROPERTY_CYCLE',
          `Property ${id} participates in a cyclic rdfs:subPropertyOf hierarchy.`,
        );
      }
      const toRole = propertyGroupKeyOf.get(superProperty)!;
      addRoleSuperEdge(fromRole, toRole);
    }
  }
  const propertyChainReasoningAxioms: Array<{ subjectRole: string; roles: string[] }> = [];
  const chainReasoningKeys = new Set<string>();
  const queueChainAxiom = (subjectRole: string, roles: string[]): void => {
    if (roles.length < 2) return;
    const key = JSON.stringify([subjectRole, roles]);
    if (chainReasoningKeys.has(key)) return;
    chainReasoningKeys.add(key);
    propertyChainReasoningAxioms.push({ subjectRole, roles });
  };
  for (const groupKey of groupKeys) {
    for (const chain of effectiveGroupChains.get(groupKey) ?? []) {
      if (chain.length === 1) {
        addRoleSuperEdge(chain[0]!, groupKey);
      } else {
        queueChainAxiom(groupKey, chain);
        const inverseSubject = invRole.get(groupKey)!;
        const inverseRoles = [...chain].reverse().map((role) => invRole.get(role)!);
        queueChainAxiom(inverseSubject, inverseRoles);
      }
    }
  }
  const roleVisitState = new Map<string, 'visiting' | 'visited'>();
  const visitRole = (role: string): void => {
    const state = roleVisitState.get(role);
    if (state === 'visited') return;
    if (state === 'visiting') {
      throw new OntologyNormalizationError(
        'OWL_PROPERTY_CYCLE',
        `Property ${role} participates in a cyclic rdfs:subPropertyOf hierarchy.`,
      );
    }
    roleVisitState.set(role, 'visiting');
    for (const next of [...(roleSuperAdjacency.get(role) ?? [])].sort(compareText)) {
      visitRole(next);
    }
    roleVisitState.set(role, 'visited');
  };
  for (const role of allRoles) visitRole(role);

  const roleSuperClosure = new Map<string, Set<string>>();
  for (const role of allRoles) {
    const seen = new Set<string>([role]);
    const queue = [role];
    for (let index = 0; index < queue.length; index += 1) {
      const current = queue[index]!;
      for (const parent of [...(roleSuperAdjacency.get(current) ?? [])].sort(compareText)) {
        if (seen.has(parent)) continue;
        seen.add(parent);
        queue.push(parent);
      }
    }
    roleSuperClosure.set(role, seen);
  }
  const roleSubRolesOf = new Map<string, string[]>();
  for (const role of allRoles) {
    for (const superRole of roleSuperClosure.get(role) ?? [role]) {
      const subs = roleSubRolesOf.get(superRole) ?? [];
      subs.push(role);
      roleSubRolesOf.set(superRole, subs);
    }
  }
  for (const subs of roleSubRolesOf.values()) subs.sort(compareText);
  const objectCardinalityExpansionCache = new Map<
    string,
    Array<{
      role: string;
      kind: 'min' | 'max' | 'exact';
      value: number;
      target?: string;
    }>
  >();
  const expandObjectCardinalityFact = (
    role: string,
    kind: 'min' | 'max' | 'exact',
    value: number,
    target?: string,
  ): Array<{
    role: string;
    kind: 'min' | 'max' | 'exact';
    value: number;
    target?: string;
  }> => {
    const cacheKey = `${role}\u0000${kind}\u0000${String(value)}\u0000${target ?? ''}`;
    const cached = objectCardinalityExpansionCache.get(cacheKey);
    if (cached) return cached;
    const entries = new Map<
      string,
      {
        role: string;
        kind: 'min' | 'max' | 'exact';
        value: number;
        target?: string;
      }
    >();
    const push = (targetRole: string, targetKind: 'min' | 'max' | 'exact'): void => {
      chargeStep();
      const key = `${targetRole}\u0000${targetKind}\u0000${String(value)}\u0000${target ?? ''}`;
      if (entries.has(key)) return;
      entries.set(key, {
        role: targetRole,
        kind: targetKind,
        value,
        ...(target !== undefined ? { target } : {}),
      });
    };
    const supers = roleSuperClosure.get(role) ?? new Set<string>([role]);
    const subs = roleSubRolesOf.get(role) ?? [role];
    if (kind === 'min') {
      for (const superRole of supers) push(superRole, 'min');
    } else if (kind === 'max') {
      for (const subRole of subs) push(subRole, 'max');
    } else {
      push(role, 'exact');
      for (const superRole of supers) {
        if (superRole !== role) push(superRole, 'min');
      }
      for (const subRole of subs) {
        if (subRole !== role) push(subRole, 'max');
      }
    }
    const result = [...entries.values()];
    objectCardinalityExpansionCache.set(cacheKey, result);
    return result;
  };

  // Characteristic inheritance: functional/inverse-functional/asymmetric/
  // irreflexive pass to subproperties; reflexive passes to superproperties.
  const characteristicsBeforeInheritance = new Map(
    [...effectiveRoleCharacteristics.entries()].map(([role, chars]) => [role, new Set(chars)]),
  );
  for (const role of allRoles) {
    const chars = effectiveRoleCharacteristics.get(role)!;
    for (const superRole of roleSuperClosure.get(role) ?? [role]) {
      const superChars = characteristicsBeforeInheritance.get(superRole)!;
      for (const inherited of [
        'functional',
        'inverse_functional',
        'asymmetric',
        'irreflexive',
      ] as const) {
        if (superChars.has(inherited)) chars.add(inherited);
      }
    }
    for (const subRole of roleSubRolesOf.get(role) ?? [role]) {
      if (characteristicsBeforeInheritance.get(subRole)!.has('reflexive')) {
        chars.add('reflexive');
      }
    }
  }

  // v9 role disjointness: declared/equivalence/inverse-mirrored property
  // disjointness plus asymmetric roles being disjoint with their inverses.
  const disjointRolePairMap = new Map<string, [string, string]>();
  const addDisjointRolePair = (left: string, right: string): void => {
    const key = pairKey(left, right);
    if (disjointRolePairMap.has(key)) return;
    if (disjointRolePairMap.size >= ONTOLOGY_MAX_PROPERTY_DISJOINT_PAIRS) {
      throw new OntologyNormalizationError(
        'OWL_LIMIT_EXCEEDED',
        `Ontology exceeds the normalized property-disjointness pair limit of ${ONTOLOGY_MAX_PROPERTY_DISJOINT_PAIRS}.`,
      );
    }
    disjointRolePairMap.set(key, canonicalPair(left, right));
  };
  for (const [left, right] of rawGroupDisjointPairs) {
    addDisjointRolePair(left, right);
    addDisjointRolePair(invRole.get(left)!, invRole.get(right)!);
  }
  if (supportsPropertyDisjointWith) {
    for (const role of allRoles) {
      if (effectiveRoleCharacteristics.get(role)!.has('asymmetric')) {
        addDisjointRolePair(role, invRole.get(role)!);
      }
    }
  }
  const disjointAdjacency = new Map<string, Set<string>>();
  for (const [left, right] of disjointRolePairMap.values()) {
    const leftSet = disjointAdjacency.get(left) ?? new Set<string>();
    leftSet.add(right);
    disjointAdjacency.set(left, leftSet);
    const rightSet = disjointAdjacency.get(right) ?? new Set<string>();
    rightSet.add(left);
    disjointAdjacency.set(right, rightSet);
  }

  // Empty-role analysis: symmetric+asymmetric relations (and subrelations)
  // are empty; roles below two disjoint superroles are empty;
  // reflexive+asymmetric/irreflexive is an ontology inconsistency.
  const emptyRoles = new Set<string>();
  const propertyGlobalConflictReasons: string[] = [];
  for (const role of allRoles) {
    const chars = effectiveRoleCharacteristics.get(role)!;
    if (chars.has('asymmetric') && chars.has('symmetric')) emptyRoles.add(role);
    if (chars.has('reflexive') && (chars.has('asymmetric') || chars.has('irreflexive'))) {
      emptyRoles.add(role);
      propertyGlobalConflictReasons.push(
        `reflexive property role ${roleDisplayName(role)} cannot be asymmetric/irreflexive`,
      );
    }
  }
  for (const role of allRoles) {
    const superRoles = roleSuperClosure.get(role) ?? new Set([role]);
    let belowDisjointPair = false;
    for (const superRole of superRoles) {
      const neighbors = disjointAdjacency.get(superRole);
      if (!neighbors) continue;
      for (const neighbor of neighbors) {
        chargeStep();
        if (superRoles.has(neighbor)) {
          belowDisjointPair = true;
          break;
        }
      }
      if (belowDisjointPair) break;
    }
    if (belowDisjointPair) emptyRoles.add(role);
  }
  for (const role of allRoles) {
    const inverse = invRole.get(role)!;
    if (emptyRoles.has(role) || emptyRoles.has(inverse)) emptyRoles.add(role);
  }
  for (const role of allRoles) {
    for (const superRole of roleSuperClosure.get(role) ?? [role]) {
      if (emptyRoles.has(superRole)) {
        emptyRoles.add(role);
        break;
      }
    }
  }
  for (const role of allRoles) {
    if (emptyRoles.has(role) && effectiveRoleCharacteristics.get(role)!.has('reflexive')) {
      const reason = `reflexive property role ${roleDisplayName(role)} is forced empty by conflicting property characteristics`;
      if (!propertyGlobalConflictReasons.includes(reason)) {
        propertyGlobalConflictReasons.push(reason);
      }
    }
  }
  const propertyGlobalConflictReason =
    propertyGlobalConflictReasons.length > 0
      ? `ontology property axioms are inconsistent: ${propertyGlobalConflictReasons.sort(compareText).join('; ')}`
      : null;

  // Declared/effective property domains and ranges on role keys. Inverse pairs
  // swap domains and ranges; symmetric roles receive both directions.
  const groupDeclaredDomains = new Map<string, Set<string>>();
  const groupDeclaredRanges = new Map<string, Set<string>>();
  for (const groupKey of groupKeys) {
    groupDeclaredDomains.set(groupKey, new Set());
    groupDeclaredRanges.set(groupKey, new Set());
  }
  for (const id of propertyIds) {
    const base = propertyBase.get(id)!;
    const groupKey = propertyGroupKeyOf.get(id)!;
    for (const target of base.domain) groupDeclaredDomains.get(groupKey)!.add(target);
    for (const target of base.range) groupDeclaredRanges.get(groupKey)!.add(target);
  }
  const rawRoleDomains = new Map<string, Set<string>>();
  const rawRoleRanges = new Map<string, Set<string>>();
  for (const role of allRoles) {
    const rawDomains = new Set<string>();
    const rawRanges = new Set<string>();
    if (namedRoleKeys.has(role)) {
      for (const target of groupDeclaredDomains.get(role) ?? []) rawDomains.add(target);
      for (const target of groupDeclaredRanges.get(role) ?? []) rawRanges.add(target);
      const inverse = invRole.get(role)!;
      if (namedRoleKeys.has(inverse)) {
        for (const target of groupDeclaredRanges.get(inverse) ?? []) rawDomains.add(target);
        for (const target of groupDeclaredDomains.get(inverse) ?? []) rawRanges.add(target);
      }
    } else {
      const baseGroup = role.slice(1);
      for (const target of groupDeclaredRanges.get(baseGroup) ?? []) rawDomains.add(target);
      for (const target of groupDeclaredDomains.get(baseGroup) ?? []) rawRanges.add(target);
    }
    rawRoleDomains.set(role, rawDomains);
    rawRoleRanges.set(role, rawRanges);
  }
  const roleEffectiveDomains = new Map<string, string[]>();
  const roleEffectiveRanges = new Map<string, string[]>();
  for (const role of allRoles) {
    const domains = new Set<string>();
    const ranges = new Set<string>();
    for (const superRole of roleSuperClosure.get(role) ?? [role]) {
      for (const target of rawRoleDomains.get(superRole) ?? []) domains.add(target);
      for (const target of rawRoleRanges.get(superRole) ?? []) ranges.add(target);
    }
    roleEffectiveDomains.set(role, [...domains].sort(compareText));
    roleEffectiveRanges.set(role, [...ranges].sort(compareText));
  }
  const reflexiveRoleConstraints = new Set<string>();
  for (const role of allRoles) {
    if (!effectiveRoleCharacteristics.get(role)!.has('reflexive')) continue;
    for (const target of roleEffectiveDomains.get(role) ?? []) reflexiveRoleConstraints.add(target);
    for (const target of roleEffectiveRanges.get(role) ?? []) reflexiveRoleConstraints.add(target);
  }

  const namedDisjointMembersByGroup = new Map<string, string[]>();
  for (const groupKey of groupKeys) {
    const members = new Set<string>();
    for (const neighbor of disjointAdjacency.get(groupKey) ?? []) {
      if (!namedRoleKeys.has(neighbor)) continue;
      for (const member of groups.get(neighbor) ?? []) members.add(member);
    }
    namedDisjointMembersByGroup.set(groupKey, [...members].sort(compareText));
  }
  const objectNormalizedProperties: NormalizedOntologyProperty[] = propertyIds.map((id) => {
    const base = propertyBase.get(id)!;
    const groupKey = propertyGroupKeyOf.get(id)!;
    const inverse = invRole.get(groupKey)!;
    const inverseOf =
      inverse !== groupKey && namedRoleKeys.has(inverse) ? inverse : undefined;
    const characteristics = [...effectiveRoleCharacteristics.get(groupKey)!].sort(compareText);
    const disjointProperties = namedDisjointMembersByGroup.get(groupKey) ?? [];
    const propertyChains = effectiveGroupChains.get(groupKey) ?? [];
    return {
      id,
      ...(base.label !== undefined ? { label: base.label } : {}),
      super_properties: base.superProperties,
      ...(base.equivalentProperties.length > 0
        ? { equivalent_properties: base.equivalentProperties }
        : {}),
      ...(inverseOf !== undefined ? { inverse_of: inverseOf } : {}),
      ...(characteristics.length > 0
        ? { characteristics: characteristics as OntologyPropertyCharacteristic[] }
        : {}),
      ...(disjointProperties.length > 0
        ? { disjoint_properties: disjointProperties }
        : {}),
      ...(propertyChains.length > 0
        ? { property_chains: propertyChains.map((chain) => [...chain]) }
        : {}),
      domain: base.domain,
      range: base.range,
    };
  });
  const dataNormalizedProperties: NormalizedOntologyProperty[] = [...dataPropertyIds]
    .sort(compareText)
    .map((id) => {
      const base = dataPropertyBase.get(id)!;
      return {
        id,
        kind: 'data' as const,
        ...(base.label !== undefined ? { label: base.label } : {}),
        super_properties: base.superProperties,
        ...(dataPropertyEffectiveFunctional.get(id) === true
          ? { characteristics: ['functional' as const] }
          : {}),
        domain: base.domain,
        range: base.range,
      };
    });
  const normalizedProperties: NormalizedOntologyProperty[] = [
    ...objectNormalizedProperties,
    ...dataNormalizedProperties,
  ].sort((left, right) => compareText(left.id, right.id));

  const propertyRoleKeyOf = (propertyId: string): string => {
    if (dataPropertyIds.has(propertyId)) {
      throw new OntologyNormalizationError(
        'OWL_PROPERTY_KIND_MISMATCH',
        `Expected an object property but got data property: ${propertyId}`,
      );
    }
    const role = propertyGroupKeyOf.get(propertyId);
    if (!role) {
      throw new OntologyNormalizationError(
        'OWL_UNKNOWN_PROPERTY',
        `Unknown property: ${propertyId}`,
      );
    }
    return role;
  };
  const dataPropertyKeyOf = (propertyId: string): string => {
    if (!dataPropertyIds.has(propertyId)) {
      throw new OntologyNormalizationError(
        propertyById.has(propertyId)
          ? 'OWL_PROPERTY_KIND_MISMATCH'
          : 'OWL_UNKNOWN_PROPERTY',
        propertyById.has(propertyId)
          ? `Expected a data property but got object property: ${propertyId}`
          : `Unknown property: ${propertyId}`,
      );
    }
    return propertyId;
  };

  const hasNestedExpressions =
    rawEquivalences.some(
      (entry) =>
        entry &&
        typeof entry === 'object' &&
        rawExpressionHasNestedForm((entry as { expression?: unknown }).expression),
    ) ||
    rawSubclassExpressions.some(
      (entry) =>
        entry &&
        typeof entry === 'object' &&
        rawExpressionHasNestedForm((entry as { expression?: unknown }).expression),
    );
  const supportsCardinality = ontologyProfileSupportsObjectCardinality(reasoningProfile);
  const supportsHasSelf = ontologyProfileSupportsHasSelf(reasoningProfile);
  let compiledExpressions: CompiledNestedExpressions | null = null;
  let internalEquivalences: OntologyEquivalence[] = rawEquivalences;
  let internalSubclassExpressions: OntologySubclassExpression[] = rawSubclassExpressions;
  if (hasNestedExpressions) {
    if (!ontologyProfileSupportsNestedExpressions(reasoningProfile)) {
      throw new OntologyNormalizationError(
        'OWL_NESTED_EXPRESSION_UNSUPPORTED',
        'Nested class expressions require reasoning_profile "signet-owl-profile-v7".',
      );
    }
    compiledExpressions = compileNestedOntologyExpressions({
      rawEquivalences,
      rawSubclassExpressions,
      known: realKnown,
      knownProperties,
      knownDataProperties,
      knownIndividuals,
      allowCardinality: supportsCardinality,
      allowHasSelf: supportsHasSelf,
      allowDataProperties: supportsDataProperties,
      allowIndividuals: supportsIndividuals,
    });
    for (const syntheticConcept of compiledExpressions.syntheticConcepts) {
      conceptById.set(syntheticConcept.id, syntheticConcept);
    }
    if (conceptById.size > ONTOLOGY_MAX_CONCEPTS) {
      throw new OntologyNormalizationError(
        'OWL_LIMIT_EXCEEDED',
        `Ontology exceeds the normalized concept limit of ${ONTOLOGY_MAX_CONCEPTS} including compiled nested expressions.`,
      );
    }
    ids = [...conceptById.keys()].sort(compareText);
    known = new Set(ids);
    internalEquivalences = compiledExpressions.internalEquivalences;
    internalSubclassExpressions = compiledExpressions.internalSubclassExpressions;
  }

  const normalizedConcepts: OntologyConcept[] = ids.map((id) => {
    const concept = conceptById.get(id)!;
    const parents = dedupePreserve(concept.parents ?? []);
    for (const parent of parents) {
      if (!known.has(parent)) {
        throw new OntologyNormalizationError(
          'OWL_UNKNOWN_CONCEPT',
          `Concept ${id} references unknown parent concept: ${parent}`,
        );
      }
    }
    const rawAliases = concept.aliases;
    if (
      rawAliases !== undefined &&
      rawAliases.length > 0 &&
      !ontologyProfileSupportsSkosMapping(reasoningProfile)
    ) {
      throw new OntologyNormalizationError(
        'OWL_ALIAS_INVALID',
        'Concept aliases require reasoning_profile "signet-owl-profile-v5" or later.',
      );
    }
    if (rawAliases !== undefined) {
      if (!Array.isArray(rawAliases)) {
        throw new OntologyNormalizationError(
          'OWL_ALIAS_INVALID',
          `Concept ${id} aliases must be an array of non-empty strings.`,
        );
      }
      if (rawAliases.length > ONTOLOGY_MAX_ALIASES) {
        throw new OntologyNormalizationError(
          'OWL_LIMIT_EXCEEDED',
          `Concept ${id} exceeds the alias limit of ${ONTOLOGY_MAX_ALIASES}.`,
        );
      }
      for (const alias of rawAliases) {
        if (typeof alias !== 'string' || alias.trim().length === 0 || alias.length > 1000) {
          throw new OntologyNormalizationError(
            'OWL_ALIAS_INVALID',
            `Concept ${id} aliases must be non-empty strings of at most 1000 characters.`,
          );
        }
      }
    }
    const aliases = rawAliases ? [...new Set(rawAliases)].sort(compareText) : [];
    return {
      id,
      ...(concept.label !== undefined ? { label: concept.label } : {}),
      ...(aliases.length > 0 ? { aliases } : {}),
      ...(parents.length > 0 ? { parents } : {}),
    };
  });

  const authoredSubclassKeys = new Set<string>();
  for (const concept of normalizedConcepts) {
    for (const parent of concept.parents ?? []) {
      authoredSubclassKeys.add(`${concept.id}\u0000${parent}`);
    }
  }

  const syntheticIds = compiledExpressions?.syntheticIds ?? new Set<string>();
  const uf = new UnionFind((id) => syntheticIds.has(id));
  const classValuedSubclassParents: Array<[string, string]> = [];
  const expressionEquivalencesRaw: OntologyEquivalence[] = [];
  const subclassExpressionsRaw: OntologySubclassExpression[] = [];
  const complementEquivalenceEdges: Array<[string, string]> = [];

  for (const raw of internalEquivalences) {
    if (!raw || typeof raw.class_id !== 'string' || !known.has(raw.class_id)) {
      throw new OntologyNormalizationError(
        'OWL_UNKNOWN_CONCEPT',
        `Equivalence references unknown class: ${String(raw?.class_id)}`,
      );
    }
    const expression = normalizeClassExpression(raw.expression, known, knownProperties, {
      allowNested: ontologyProfileSupportsNestedExpressions(reasoningProfile),
      allowCardinality: supportsCardinality,
      allowHasSelf: supportsHasSelf,
      allowDataProperties: supportsDataProperties,
      knownDataProperties,
      allowIndividuals: supportsIndividuals,
      knownIndividuals,
      depth: 0,
    });
    if (expression.type === 'class') {
      if (expression.id !== raw.class_id) uf.union(raw.class_id, expression.id);
      continue;
    }
    expressionEquivalencesRaw.push({ class_id: raw.class_id, expression });
    if (expression.type === 'complement' && 'id' in expression) {
      complementEquivalenceEdges.push([raw.class_id, expression.id]);
    }
  }

  for (const raw of internalSubclassExpressions) {
    if (!raw || typeof raw.class_id !== 'string' || !known.has(raw.class_id)) {
      throw new OntologyNormalizationError(
        'OWL_UNKNOWN_CONCEPT',
        `Subclass expression references unknown class: ${String(raw?.class_id)}`,
      );
    }
    const expression = normalizeClassExpression(raw.expression, known, knownProperties, {
      allowNested: ontologyProfileSupportsNestedExpressions(reasoningProfile),
      allowCardinality: supportsCardinality,
      allowHasSelf: supportsHasSelf,
      allowDataProperties: supportsDataProperties,
      knownDataProperties,
      allowIndividuals: supportsIndividuals,
      knownIndividuals,
      depth: 0,
    });
    if (expression.type === 'class') {
      classValuedSubclassParents.push([raw.class_id, expression.id]);
      authoredSubclassKeys.add(`${raw.class_id}\u0000${expression.id}`);
      continue;
    }
    subclassExpressionsRaw.push({ class_id: raw.class_id, expression });
  }

  // Mirror a class-valued subclass expression into authored concept parents
  // for search/closure consistency (counted above once).
  for (const [child, parent] of classValuedSubclassParents) {
    const concept = normalizedConcepts.find((entry) => entry.id === child);
    if (!concept) continue;
    const parents = concept.parents ?? [];
    if (!parents.includes(parent)) {
      concept.parents = [...parents, parent];
    }
  }

  // Complement equivalences: parity graph over current equivalence groups.
  // Nodes are group representatives; an edge means the two groups are
  // complements. Even-parity groups are equivalent; odd-parity groups are
  // equivalent to each other and disjoint from the even side.
  const complementDerivedDisjointPairs: Array<[string, string]> = [];
  const parityAdjacency = new Map<string, Set<string>>();
  for (const [owner, target] of complementEquivalenceEdges) {
    const left = uf.find(owner);
    const right = uf.find(target);
    const leftSet = parityAdjacency.get(left) ?? new Set<string>();
    leftSet.add(right);
    parityAdjacency.set(left, leftSet);
    const rightSet = parityAdjacency.get(right) ?? new Set<string>();
    rightSet.add(left);
    parityAdjacency.set(right, rightSet);
  }
  const paritySeen = new Set<string>();
  const parityRoots = [...parityAdjacency.keys()].sort(compareText);
  for (const start of parityRoots) {
    if (paritySeen.has(start)) continue;
    const parity = new Map<string, 0 | 1>();
    const queue: string[] = [start];
    parity.set(start, 0);
    let conflict = false;
    const component: string[] = [];
    for (let index = 0; index < queue.length; index += 1) {
      const current = queue[index]!;
      paritySeen.add(current);
      component.push(current);
      const currentParity = parity.get(current)!;
      for (const neighbor of [...(parityAdjacency.get(current) ?? [])].sort(compareText)) {
        const expected = (currentParity === 0 ? 1 : 0) as 0 | 1;
        const existing = parity.get(neighbor);
        if (existing === undefined) {
          parity.set(neighbor, expected);
          queue.push(neighbor);
        } else if (existing !== expected) {
          conflict = true;
        }
      }
    }
    component.sort(compareText);
    if (conflict) {
      for (const node of component) uf.union(component[0]!, node);
      const root = uf.find(component[0]!);
      complementDerivedDisjointPairs.push([root, root]);
      continue;
    }
    const even = component.filter((node) => parity.get(node) === 0);
    const odd = component.filter((node) => parity.get(node) === 1);
    for (const node of even) uf.union(even[0]!, node);
    for (const node of odd) uf.union(odd[0]!, node);
    if (even.length > 0 && odd.length > 0) {
      complementDerivedDisjointPairs.push([uf.find(even[0]!), uf.find(odd[0]!)]);
    }
  }

  // Classes equivalent to the same normalized expression are equivalent.
  const ownersByExpression = new Map<string, string[]>();
  for (const entry of expressionEquivalencesRaw) {
    const key = classExpressionKey(entry.expression);
    const owners = ownersByExpression.get(key) ?? [];
    owners.push(entry.class_id);
    ownersByExpression.set(key, owners);
  }
  for (const key of [...ownersByExpression.keys()].sort(compareText)) {
    const owners = dedupePreserve(ownersByExpression.get(key)!.sort(compareText));
    for (const owner of owners) uf.union(owners[0]!, owner);
  }

  // Final equivalence groups.
  const groupsByRoot = new Map<string, string[]>();
  for (const id of ids) {
    const root = uf.find(id);
    const group = groupsByRoot.get(root) ?? [];
    group.push(id);
    groupsByRoot.set(root, group);
  }
  const equivalenceGroups = [...groupsByRoot.values()]
    .filter((group) => group.length > 1)
    .map((group) => [...group].sort(compareText))
    .sort((left, right) => compareText(left[0]!, right[0]!));

  // Canonicalize expression owners to their equivalence-group representative.
  const equivalenceMap = new Map<string, OntologyEquivalence>();
  for (const entry of expressionEquivalencesRaw) {
    const owner = uf.find(entry.class_id);
    const key = `${owner}\u0000${classExpressionKey(entry.expression)}`;
    equivalenceMap.set(key, { class_id: owner, expression: entry.expression });
  }
  const normalizedExpressionEquivalences = [...equivalenceMap.values()].sort(
    (left, right) =>
      compareText(left.class_id, right.class_id) ||
      compareText(classExpressionKey(left.expression), classExpressionKey(right.expression)),
  );
  const internalEquivalenceEntries: OntologyEquivalence[] = [];
  for (const group of equivalenceGroups) {
    const representative = group[0]!;
    for (const member of group.slice(1)) {
      internalEquivalenceEntries.push({
        class_id: representative,
        expression: { type: 'class', id: member },
      });
    }
  }
  internalEquivalenceEntries.push(...normalizedExpressionEquivalences);
  internalEquivalenceEntries.sort(
    (left, right) =>
      compareText(left.class_id, right.class_id) ||
      compareText(classExpressionKey(left.expression), classExpressionKey(right.expression)),
  );

  const subclassExpressionMap = new Map<string, OntologySubclassExpression>();
  for (const entry of subclassExpressionsRaw) {
    const owner = uf.find(entry.class_id);
    const key = `${owner}\u0000${classExpressionKey(entry.expression)}`;
    subclassExpressionMap.set(key, { class_id: owner, expression: entry.expression });
  }
  const normalizedSubclassExpressions = [...subclassExpressionMap.values()].sort(
    (left, right) =>
      compareText(left.class_id, right.class_id) ||
      compareText(classExpressionKey(left.expression), classExpressionKey(right.expression)),
  );

  const realIdSet = new Set(realIds);
  let publicEquivalenceGroups = equivalenceGroups;
  let outputEquivalenceEntries = internalEquivalenceEntries;
  let outputSubclassExpressions = normalizedSubclassExpressions;
  if (compiledExpressions) {
    const publicGroupMap = new Map<string, string[]>();
    for (const group of equivalenceGroups) {
      const realGroup = group.filter((id) => realIdSet.has(id));
      if (realGroup.length < 2) continue;
      const key = realGroup.join('\u0000');
      publicGroupMap.set(key, realGroup);
    }
    publicEquivalenceGroups = [...publicGroupMap.values()].sort((left, right) =>
      compareText(left[0]!, right[0]!),
    );
    const publicEquivalenceEntryMap = new Map<string, OntologyEquivalence>();
    for (const group of publicEquivalenceGroups) {
      const representative = group[0]!;
      for (const member of group.slice(1)) {
        const entry: OntologyEquivalence = {
          class_id: representative,
          expression: { type: 'class', id: member },
        };
        publicEquivalenceEntryMap.set(
          `${entry.class_id}\u0000${classExpressionKey(entry.expression)}`,
          entry,
        );
      }
    }
    for (const entry of compiledExpressions.publicEquivalences) {
      const expression = normalizeClassExpression(entry.expression, realKnown, knownProperties, {
        allowNested: true,
        allowCardinality: supportsCardinality,
        allowHasSelf: supportsHasSelf,
        allowDataProperties: supportsDataProperties,
        knownDataProperties,
        allowIndividuals: supportsIndividuals,
        knownIndividuals,
      });
      if (expression.type === 'class') continue;
      const owner = uf.find(entry.class_id);
      const mapped: OntologyEquivalence = { class_id: owner, expression };
      publicEquivalenceEntryMap.set(
        `${mapped.class_id}\u0000${classExpressionKey(mapped.expression)}`,
        mapped,
      );
    }
    outputEquivalenceEntries = [...publicEquivalenceEntryMap.values()].sort(
      (left, right) =>
        compareText(left.class_id, right.class_id) ||
        compareText(classExpressionKey(left.expression), classExpressionKey(right.expression)),
    );
    const publicSubclassMap = new Map<string, OntologySubclassExpression>();
    for (const entry of compiledExpressions.publicSubclassExpressions) {
      const expression = normalizeClassExpression(entry.expression, realKnown, knownProperties, {
        allowNested: true,
        allowCardinality: supportsCardinality,
        allowHasSelf: supportsHasSelf,
        allowDataProperties: supportsDataProperties,
        knownDataProperties,
        allowIndividuals: supportsIndividuals,
        knownIndividuals,
      });
      if (expression.type === 'class') continue;
      const owner = uf.find(entry.class_id);
      const mapped: OntologySubclassExpression = { class_id: owner, expression };
      publicSubclassMap.set(
        `${mapped.class_id}\u0000${classExpressionKey(mapped.expression)}`,
        mapped,
      );
    }
    outputSubclassExpressions = [...publicSubclassMap.values()].sort(
      (left, right) =>
        compareText(left.class_id, right.class_id) ||
        compareText(classExpressionKey(left.expression), classExpressionKey(right.expression)),
    );
  }

  // Direct parent edges.
  const directParents = new Map<string, string[]>();
  for (const id of ids) directParents.set(id, []);
  for (const concept of normalizedConcepts) {
    for (const parent of concept.parents ?? []) addParent(directParents, concept.id, parent);
  }
  for (const group of equivalenceGroups) {
    for (const member of group) {
      for (const other of group) {
        if (other !== member) addParent(directParents, member, other);
      }
    }
  }
  for (const entry of normalizedExpressionEquivalences) {
    const expression = entry.expression;
    if (
      (expression.type === 'cardinality' || expression.type === 'dataCardinality') &&
      expression.kind === 'min' &&
      expression.value === 0
    ) {
      for (const id of ids) {
        chargeStep();
        if (id !== entry.class_id) addParent(directParents, id, entry.class_id);
      }
    }
  }
  if (ids.length * reflexiveRoleConstraints.size > ONTOLOGY_MAX_REASONING_STEPS) {
    throw new OntologyNormalizationError(
      'OWL_REASONING_BUDGET_EXCEEDED',
      'Reflexive property domain/range constraints exceed the bounded ontology reasoning budget.',
    );
  }
  for (const target of [...reflexiveRoleConstraints].sort(compareText)) {
    for (const id of ids) {
      if (id !== target) addParent(directParents, id, target);
    }
  }

  const unionConstraintMap = new Map<string, { owner: string; members: string[] }>();
  const pushUnionConstraint = (owner: string, members: string[]): void => {
    const key = `${owner}\u0000${members.join('\u0000')}`;
    unionConstraintMap.set(key, { owner, members: [...members] });
  };
  for (const entry of normalizedExpressionEquivalences) {
    const expression = entry.expression;
    if (expression.type === 'union' && 'members' in expression) {
      for (const member of expression.members) {
        if (member !== entry.class_id) addParent(directParents, member, entry.class_id);
      }
      pushUnionConstraint(entry.class_id, expression.members);
    } else if (expression.type === 'intersection' && 'members' in expression) {
      for (const member of expression.members) addParent(directParents, entry.class_id, member);
    }
  }
  const complementSubclassPairs: Array<[string, string]> = [];
  for (const entry of normalizedSubclassExpressions) {
    const expression = entry.expression;
    if (expression.type === 'union' && 'members' in expression) {
      pushUnionConstraint(entry.class_id, expression.members);
    } else if (expression.type === 'intersection' && 'members' in expression) {
      for (const member of expression.members) addParent(directParents, entry.class_id, member);
    } else if (expression.type === 'complement' && 'id' in expression) {
      complementSubclassPairs.push([entry.class_id, expression.id]);
    }
  }

  const oneOfGroupKey = (individuals: readonly string[]): string => {
    const groups: string[] = [];
    for (const individual of individuals) {
      chargeStep();
      groups.push(classLevelIndividualRep(individual));
    }
    return [...new Set(groups)].sort(compareText).join('\u0000');
  };
  const oneOfConstraintsByOwner = new Map<string, string[][]>();
  const pushOneOfConstraintFact = (
    owner: string,
    individuals: readonly string[],
  ): void => {
    const groupKey = oneOfGroupKey(individuals);
    if (groupKey.length === 0) return;
    const entries = oneOfConstraintsByOwner.get(owner) ?? [];
    if (
      !entries.some((entry) => {
        chargeStep();
        return oneOfGroupKey(entry) === groupKey;
      })
    ) {
      entries.push([...individuals].sort(compareText));
      oneOfConstraintsByOwner.set(owner, entries);
    }
  };
  const oneOfEquivalenceFacts: Array<{ owner: string; individuals: string[] }> = [];
  for (const entry of normalizedExpressionEquivalences) {
    chargeStep();
    if (entry.expression.type !== 'oneOf') continue;
    const individuals = [...entry.expression.individuals].sort(compareText);
    oneOfEquivalenceFacts.push({ owner: entry.class_id, individuals });
    pushOneOfConstraintFact(entry.class_id, individuals);
  }
  const oneOfSubclassFacts: Array<{ owner: string; individuals: string[] }> = [];
  for (const entry of normalizedSubclassExpressions) {
    chargeStep();
    if (entry.expression.type !== 'oneOf') continue;
    const individuals = [...entry.expression.individuals].sort(compareText);
    oneOfSubclassFacts.push({ owner: entry.class_id, individuals });
    pushOneOfConstraintFact(entry.class_id, individuals);
  }
  const oneOfSourceFacts = [...oneOfEquivalenceFacts, ...oneOfSubclassFacts];
  for (const source of oneOfSourceFacts) {
    chargeStep();
    const sourceGroups = new Set<string>();
    for (const individual of source.individuals) {
      chargeStep();
      sourceGroups.add(classLevelIndividualRep(individual));
    }
    if (sourceGroups.size === 0) continue;
    for (const target of oneOfEquivalenceFacts) {
      chargeStep();
      if (target.owner === source.owner) continue;
      const targetGroups = new Set<string>();
      for (const individual of target.individuals) {
        chargeStep();
        targetGroups.add(classLevelIndividualRep(individual));
      }
      let subset = true;
      for (const group of sourceGroups) {
        chargeStep();
        if (!targetGroups.has(group)) {
          subset = false;
          break;
        }
      }
      if (subset) addParent(directParents, source.owner, target.owner);
    }
  }
  const unionConstraints = [...unionConstraintMap.values()].sort(
    (left, right) =>
      compareText(left.owner, right.owner) ||
      compareText(left.members.join('\u0000'), right.members.join('\u0000')),
  );

  type RestrictionAxiomFact = {
    owner: string;
    property: string;
    quantifier: 'some' | 'all';
    target: string;
  };
  const restrictionFacts: RestrictionAxiomFact[] = [];
  const restrictionReverseEquivalences: RestrictionAxiomFact[] = [];
  for (const entry of normalizedExpressionEquivalences) {
    if (entry.expression.type !== 'restriction' || !('target' in entry.expression)) continue;
    const fact: RestrictionAxiomFact = {
      owner: entry.class_id,
      property: propertyRoleKeyOf(entry.expression.property),
      quantifier: entry.expression.quantifier,
      target: entry.expression.target,
    };
    restrictionFacts.push(fact);
    restrictionReverseEquivalences.push(fact);
  }
  for (const entry of normalizedSubclassExpressions) {
    if (entry.expression.type !== 'restriction' || !('target' in entry.expression)) continue;
    restrictionFacts.push({
      owner: entry.class_id,
      property: propertyRoleKeyOf(entry.expression.property),
      quantifier: entry.expression.quantifier,
      target: entry.expression.target,
    });
  }
  type CardinalityAxiomFact = {
    owner: string;
    role: string;
    kind: 'min' | 'max' | 'exact';
    value: number;
    target?: string;
  };
  const cardinalityAxioms: CardinalityAxiomFact[] = [];
  const cardinalityReverseEquivalences: CardinalityAxiomFact[] = [];
  const hasSelfAxioms: Array<{ owner: string; role: string }> = [];
  const hasSelfReverseEquivalences: Array<{ owner: string; role: string }> = [];
  type ObjectHasValueAxiomFact = {
    owner: string;
    role: string;
    individual: string;
  };
  const objectHasValueAxioms: ObjectHasValueAxiomFact[] = [];
  const objectHasValueReverseEquivalences: ObjectHasValueAxiomFact[] = [];
  const collectExpressionFacts = (
    entries: Array<{ class_id: string; expression: OntologyClassExpression }>,
    includeReverse: boolean,
  ): void => {
    for (const entry of entries) {
      const expression = entry.expression;
      if (expression.type === 'cardinality') {
        const fact: CardinalityAxiomFact = {
          owner: entry.class_id,
          role: propertyRoleKeyOf(expression.property),
          kind: expression.kind,
          value: expression.value,
          ...(expression.target !== undefined ? { target: expression.target } : {}),
        };
        cardinalityAxioms.push(fact);
        if (includeReverse) cardinalityReverseEquivalences.push(fact);
      } else if (expression.type === 'hasSelf') {
        const fact = { owner: entry.class_id, role: propertyRoleKeyOf(expression.property) };
        hasSelfAxioms.push(fact);
        if (includeReverse) hasSelfReverseEquivalences.push(fact);
      } else if (expression.type === 'objectHasValue') {
        const fact: ObjectHasValueAxiomFact = {
          owner: entry.class_id,
          role: propertyRoleKeyOf(expression.property),
          individual: expression.individual,
        };
        objectHasValueAxioms.push(fact);
        if (includeReverse) objectHasValueReverseEquivalences.push(fact);
      }
    }
  };
  collectExpressionFacts(normalizedExpressionEquivalences, true);
  collectExpressionFacts(normalizedSubclassExpressions, false);

  type DataRestrictionAxiomFact = {
    owner: string;
    property: string;
    quantifier: 'some' | 'all';
    datatype: OntologyDataDatatype;
  };
  type DataHasValueAxiomFact = {
    owner: string;
    property: string;
    literal: OntologyDataLiteral;
  };
  type DataCardinalityAxiomFact = {
    owner: string;
    property: string;
    kind: 'min' | 'max' | 'exact';
    value: number;
    datatype?: OntologyDataDatatype;
  };
  const dataRestrictionFacts: DataRestrictionAxiomFact[] = [];
  const dataRestrictionReverseEquivalences: DataRestrictionAxiomFact[] = [];
  const dataHasValueAxioms: DataHasValueAxiomFact[] = [];
  const dataHasValueReverseEquivalences: DataHasValueAxiomFact[] = [];
  const dataCardinalityAxioms: DataCardinalityAxiomFact[] = [];
  const dataCardinalityReverseEquivalences: DataCardinalityAxiomFact[] = [];
  const collectDataExpressionFacts = (
    entries: Array<{ class_id: string; expression: OntologyClassExpression }>,
    includeReverse: boolean,
  ): void => {
    for (const entry of entries) {
      const expression = entry.expression;
      if (expression.type === 'dataRestriction') {
        const fact: DataRestrictionAxiomFact = {
          owner: entry.class_id,
          property: dataPropertyKeyOf(expression.property),
          quantifier: expression.quantifier,
          datatype: expression.datatype as OntologyDataDatatype,
        };
        dataRestrictionFacts.push(fact);
        if (includeReverse) dataRestrictionReverseEquivalences.push(fact);
      } else if (expression.type === 'dataHasValue') {
        const fact: DataHasValueAxiomFact = {
          owner: entry.class_id,
          property: dataPropertyKeyOf(expression.property),
          literal: {
            value: expression.value,
            datatype: expression.datatype as OntologyDataDatatype,
          },
        };
        dataHasValueAxioms.push(fact);
        if (includeReverse) dataHasValueReverseEquivalences.push(fact);
      } else if (expression.type === 'dataCardinality') {
        const fact: DataCardinalityAxiomFact = {
          owner: entry.class_id,
          property: dataPropertyKeyOf(expression.property),
          kind: expression.kind,
          value: expression.value,
          ...(expression.datatype !== undefined
            ? { datatype: expression.datatype as OntologyDataDatatype }
            : {}),
        };
        dataCardinalityAxioms.push(fact);
        if (includeReverse) dataCardinalityReverseEquivalences.push(fact);
      }
    }
  };
  collectDataExpressionFacts(normalizedExpressionEquivalences, true);
  collectDataExpressionFacts(normalizedSubclassExpressions, false);

  type DerivedExistentialFact = {
    owner: string;
    role: string;
    target: string;
  };
  type NormalizedCardinalityFact = {
    role: string;
    kind: 'min' | 'max' | 'exact';
    value: number;
    target?: string;
  };
  const directCardinalityFactsByOwner = new Map<string, NormalizedCardinalityFact[]>();
  {
    const byOwner = new Map<string, Map<string, NormalizedCardinalityFact>>();
    for (const axiom of cardinalityAxioms) {
      chargeStep();
      let ownerMap = byOwner.get(axiom.owner);
      if (!ownerMap) {
        ownerMap = new Map();
        byOwner.set(axiom.owner, ownerMap);
      }
      for (const fact of expandObjectCardinalityFact(
        axiom.role,
        axiom.kind,
        axiom.value,
        axiom.target,
      )) {
        const key = `${fact.role}\u0000${fact.kind}\u0000${String(fact.value)}\u0000${fact.target ?? ''}`;
        if (!ownerMap.has(key)) ownerMap.set(key, fact);
      }
    }
    for (const [owner, factMap] of byOwner) {
      directCardinalityFactsByOwner.set(
        owner,
        [...factMap.values()].sort(
          (left, right) =>
            compareText(left.role, right.role) ||
            compareText(left.kind, right.kind) ||
            left.value - right.value ||
            compareText(left.target ?? '', right.target ?? ''),
        ),
      );
    }
  }
  const inheritedCardinalityFactsCache = new Map<string, NormalizedCardinalityFact[]>();
  const cardinalityExistentialBySignature = new Map<
    string,
    Array<{ property: string; target: string }>
  >();
  const directUniversalFactsByOwner = new Map<
    string,
    Array<{ property: string; target: string }>
  >();
  {
    const byOwner = new Map<string, Map<string, { property: string; target: string }>>();
    for (const fact of restrictionFacts) {
      if (fact.quantifier !== 'all') continue;
      chargeStep();
      let ownerMap = byOwner.get(fact.owner);
      if (!ownerMap) {
        ownerMap = new Map();
        byOwner.set(fact.owner, ownerMap);
      }
      for (const propagated of roleSubRolesOf.get(fact.property) ?? [fact.property]) {
        const key = JSON.stringify([propagated, fact.target]);
        if (!ownerMap.has(key)) {
          ownerMap.set(key, { property: propagated, target: fact.target });
        }
      }
    }
    for (const [owner, factMap] of byOwner) {
      directUniversalFactsByOwner.set(
        owner,
        [...factMap.values()].sort(
          (left, right) =>
            compareText(left.property, right.property) ||
            compareText(left.target, right.target),
        ),
      );
    }
  }
  const inheritedUniversalFactsCache = new Map<
    string,
    Array<{ property: string; target: string }>
  >();
  const directSomeFactsByOwner = new Map<
    string,
    Array<{ property: string; target: string }>
  >();
  {
    const byOwner = new Map<string, Map<string, { property: string; target: string }>>();
    for (const fact of restrictionFacts) {
      if (fact.quantifier !== 'some') continue;
      chargeStep();
      let ownerMap = byOwner.get(fact.owner);
      if (!ownerMap) {
        ownerMap = new Map();
        byOwner.set(fact.owner, ownerMap);
      }
      for (const propagated of roleSuperClosure.get(fact.property) ?? [fact.property]) {
        const key = JSON.stringify([propagated, fact.target]);
        if (!ownerMap.has(key)) {
          ownerMap.set(key, { property: propagated, target: fact.target });
        }
      }
    }
    for (const [owner, factMap] of byOwner) {
      directSomeFactsByOwner.set(
        owner,
        [...factMap.values()].sort(
          (left, right) =>
            compareText(left.property, right.property) ||
            compareText(left.target, right.target),
        ),
      );
    }
  }
  const someRestrictionOwnerList = [...directSomeFactsByOwner.keys()].sort(compareText);
  const inheritedSomeFactsCache = new Map<
    string,
    Array<{ property: string; target: string }>
  >();
  const directObjectHasValueFactsByOwner = new Map<
    string,
    Array<{ role: string; individual: string }>
  >();
  {
    const byOwner = new Map<
      string,
      Map<string, { role: string; individual: string }>
    >();
    for (const axiom of objectHasValueAxioms) {
      chargeStep();
      let ownerMap = byOwner.get(axiom.owner);
      if (!ownerMap) {
        ownerMap = new Map();
        byOwner.set(axiom.owner, ownerMap);
      }
      for (const propagated of roleSuperClosure.get(axiom.role) ?? [axiom.role]) {
        const key = JSON.stringify([propagated, axiom.individual]);
        if (!ownerMap.has(key)) {
          ownerMap.set(key, { role: propagated, individual: axiom.individual });
        }
      }
    }
    for (const [owner, factMap] of byOwner) {
      directObjectHasValueFactsByOwner.set(
        owner,
        [...factMap.values()].sort(
          (left, right) =>
            compareText(left.role, right.role) ||
            compareText(left.individual, right.individual),
        ),
      );
    }
  }
  const objectHasValueOwnerList = [
    ...directObjectHasValueFactsByOwner.keys(),
  ].sort(compareText);
  const inheritedObjectHasValueFactsCache = new Map<
    string,
    Array<{ role: string; individual: string }>
  >();
  const directSelfRolesByOwner = new Map<string, Set<string>>();
  {
    const byOwner = new Map<string, Set<string>>();
    for (const axiom of hasSelfAxioms) {
      chargeStep();
      let roles = byOwner.get(axiom.owner);
      if (!roles) {
        roles = new Set();
        byOwner.set(axiom.owner, roles);
      }
      for (const propagated of roleSuperClosure.get(axiom.role) ?? [axiom.role]) {
        roles.add(propagated);
      }
      const inverse = invRole.get(axiom.role)!;
      for (const propagated of roleSuperClosure.get(inverse) ?? [inverse]) {
        roles.add(propagated);
      }
    }
    for (const [owner, roles] of byOwner) {
      directSelfRolesByOwner.set(owner, roles);
    }
  }
  const selfRolesOwnerList = [...directSelfRolesByOwner.keys()].sort(compareText);
  const inheritedSelfRolesCache = new Map<string, Set<string>>();
  const derivedExistentialFacts: DerivedExistentialFact[] = [];
  const derivedExistentialKeys = new Set<string>();
  const collectPropertyFacts = (ancestorMap: Map<string, Set<string>>) => {
    const existential = new Map<string, Array<{ property: string; target: string }>>();
    const universal = new Map<string, Array<{ property: string; target: string }>>();
    const selfRoles = new Map<string, Set<string>>();
    const cardinalityFacts = new Map<string, NormalizedCardinalityFact[]>();
    const objectHasValues = new Map<string, Array<{ role: string; individual: string }>>();
    const existentialKeysById = new Map<string, Set<string>>();
    const sharedExistentialArrays = new WeakSet<object>();
    const addFact = (
      _map: Map<string, Array<{ property: string; target: string }>>,
      id: string,
      property: string,
      target: string,
    ): void => {
      chargeStep();
      const key = JSON.stringify([property, target]);
      const existing = existential.get(id);
      if (!existing) {
        const keys = new Set<string>([key]);
        existentialKeysById.set(id, keys);
        existential.set(id, [{ property, target }]);
        return;
      }
      let entries = existing;
      let keys = existentialKeysById.get(id);
      if (sharedExistentialArrays.has(entries) || !keys) {
        keys = new Set<string>();
        for (const fact of entries) keys.add(JSON.stringify([fact.property, fact.target]));
        existentialKeysById.set(id, keys);
        if (sharedExistentialArrays.has(entries)) {
          entries = [...entries];
          existential.set(id, entries);
        }
      }
      if (keys.has(key)) return;
      keys.add(key);
      entries.push({ property, target });
    };
    const seedExistentialFacts = (
      id: string,
      facts: ReadonlyArray<{ property: string; target: string }>,
    ): void => {
      if (facts.length === 0) return;
      const existing = existential.get(id);
      if (!existing) {
        existential.set(id, facts as Array<{ property: string; target: string }>);
        sharedExistentialArrays.add(facts);
        return;
      }
      if (existing === facts) return;
      let entries = existing;
      let keys = existentialKeysById.get(id);
      if (sharedExistentialArrays.has(entries) || !keys) {
        keys = new Set<string>();
        for (const fact of entries) keys.add(JSON.stringify([fact.property, fact.target]));
        existentialKeysById.set(id, keys);
        if (sharedExistentialArrays.has(entries)) {
          entries = [...entries];
          existential.set(id, entries);
        }
      }
      for (const fact of facts) {
        const key = JSON.stringify([fact.property, fact.target]);
        if (keys.has(key)) continue;
        keys.add(key);
        entries.push(fact);
      }
    };
    const derivedByOwner = new Map<string, DerivedExistentialFact[]>();
    for (const fact of derivedExistentialFacts) {
      const entries = derivedByOwner.get(fact.owner) ?? [];
      entries.push(fact);
      derivedByOwner.set(fact.owner, entries);
    }
    for (const id of ids) {
      chargeStep();
      const classAncestors = ancestorMap.get(id)!;
      if (directSomeFactsByOwner.size > 0) {
        const contributingOwners: string[] = [];
        for (const owner of someRestrictionOwnerList) {
          chargeStep();
          if (classAncestors.has(owner)) contributingOwners.push(owner);
        }
        if (contributingOwners.length > 0) {
          const signature = JSON.stringify(contributingOwners);
          let factsForClass = inheritedSomeFactsCache.get(signature);
          if (!factsForClass) {
            const merged = new Map<string, { property: string; target: string }>();
            for (const owner of contributingOwners) {
              for (const fact of directSomeFactsByOwner.get(owner) ?? []) {
                chargeStep();
                const key = JSON.stringify([fact.property, fact.target]);
                if (!merged.has(key)) merged.set(key, fact);
              }
            }
            factsForClass = [...merged.values()].sort(
              (left, right) =>
                compareText(left.property, right.property) ||
                compareText(left.target, right.target),
            );
            inheritedSomeFactsCache.set(signature, factsForClass);
          }
          seedExistentialFacts(id, factsForClass);
        }
      }
      if (directUniversalFactsByOwner.size > 0) {
        const contributingOwners: string[] = [];
        for (const owner of directUniversalFactsByOwner.keys()) {
          chargeStep();
          if (classAncestors.has(owner)) contributingOwners.push(owner);
        }
        if (contributingOwners.length > 0) {
          contributingOwners.sort(compareText);
          const signature = JSON.stringify(contributingOwners);
          let factsForClass = inheritedUniversalFactsCache.get(signature);
          if (!factsForClass) {
            const merged = new Map<string, { property: string; target: string }>();
            for (const owner of contributingOwners) {
              for (const fact of directUniversalFactsByOwner.get(owner) ?? []) {
                chargeStep();
                const key = JSON.stringify([fact.property, fact.target]);
                if (!merged.has(key)) merged.set(key, fact);
              }
            }
            factsForClass = [...merged.values()].sort(
              (left, right) =>
                compareText(left.property, right.property) ||
                compareText(left.target, right.target),
            );
            inheritedUniversalFactsCache.set(signature, factsForClass);
          }
          if (factsForClass.length > 0) universal.set(id, factsForClass);
        }
      }
      if (derivedByOwner.size > 0) {
        for (const owner of classAncestors) {
          const entries = derivedByOwner.get(owner);
          if (!entries) continue;
          for (const fact of entries) {
            chargeStep();
            for (const propagated of roleSuperClosure.get(fact.role) ?? [fact.role]) {
              addFact(existential, id, propagated, fact.target);
            }
          }
        }
      }
      if (directSelfRolesByOwner.size > 0) {
        const contributingOwners: string[] = [];
        for (const owner of selfRolesOwnerList) {
          chargeStep();
          if (classAncestors.has(owner)) contributingOwners.push(owner);
        }
        if (contributingOwners.length > 0) {
          const signature = JSON.stringify(contributingOwners);
          let roles = inheritedSelfRolesCache.get(signature);
          if (!roles) {
            roles = new Set<string>();
            for (const owner of contributingOwners) {
              for (const role of directSelfRolesByOwner.get(owner) ?? []) {
                chargeStep();
                roles.add(role);
              }
            }
            inheritedSelfRolesCache.set(signature, roles);
          }
          if (roles.size > 0) {
            selfRoles.set(id, roles);
            for (const role of roles) {
              addFact(existential, id, role, id);
            }
          }
        }
      }
      if (directObjectHasValueFactsByOwner.size > 0) {
        const contributingOwners: string[] = [];
        for (const owner of objectHasValueOwnerList) {
          chargeStep();
          if (classAncestors.has(owner)) contributingOwners.push(owner);
        }
        if (contributingOwners.length > 0) {
          const signature = JSON.stringify(contributingOwners);
          let factsForClass = inheritedObjectHasValueFactsCache.get(signature);
          if (!factsForClass) {
            const merged = new Map<string, { role: string; individual: string }>();
            for (const owner of contributingOwners) {
              for (const fact of directObjectHasValueFactsByOwner.get(owner) ?? []) {
                chargeStep();
                const key = JSON.stringify([fact.role, fact.individual]);
                if (!merged.has(key)) merged.set(key, fact);
              }
            }
            factsForClass = [...merged.values()].sort(
              (left, right) =>
                compareText(left.role, right.role) ||
                compareText(left.individual, right.individual),
            );
            inheritedObjectHasValueFactsCache.set(signature, factsForClass);
          }
          if (factsForClass.length > 0) objectHasValues.set(id, factsForClass);
        }
      }
      if (directCardinalityFactsByOwner.size > 0) {
        const contributingOwners: string[] = [];
        for (const owner of directCardinalityFactsByOwner.keys()) {
          chargeStep();
          if (classAncestors.has(owner)) contributingOwners.push(owner);
        }
        if (contributingOwners.length > 0) {
          contributingOwners.sort(compareText);
          const signature = JSON.stringify(contributingOwners);
          let factsForClass = inheritedCardinalityFactsCache.get(signature);
          if (!factsForClass) {
            const merged = new Map<string, NormalizedCardinalityFact>();
            for (const owner of contributingOwners) {
              for (const fact of directCardinalityFactsByOwner.get(owner) ?? []) {
                chargeStep();
                const key = `${fact.role}\u0000${fact.kind}\u0000${String(fact.value)}\u0000${fact.target ?? ''}`;
                if (!merged.has(key)) merged.set(key, fact);
              }
            }
            factsForClass = [...merged.values()].sort(
              (left, right) =>
                compareText(left.role, right.role) ||
                compareText(left.kind, right.kind) ||
                left.value - right.value ||
                compareText(left.target ?? '', right.target ?? ''),
            );
            inheritedCardinalityFactsCache.set(signature, factsForClass);
          }
          if (factsForClass.length > 0) {
            cardinalityFacts.set(id, factsForClass);
            let contributions = cardinalityExistentialBySignature.get(signature);
            if (!contributions) {
              const mergedContributions = new Map<
                string,
                { property: string; target: string }
              >();
              for (const fact of factsForClass) {
                if (
                  (fact.kind !== 'min' && fact.kind !== 'exact') ||
                  fact.value <= 0 ||
                  fact.target === undefined
                ) {
                  continue;
                }
                for (const propagated of roleSuperClosure.get(fact.role) ?? [fact.role]) {
                  chargeStep();
                  const key = JSON.stringify([propagated, fact.target]);
                  if (!mergedContributions.has(key)) {
                    mergedContributions.set(key, {
                      property: propagated,
                      target: fact.target,
                    });
                  }
                }
              }
              contributions = [...mergedContributions.values()].sort(
                (left, right) =>
                  compareText(left.property, right.property) ||
                  compareText(left.target, right.target),
              );
              cardinalityExistentialBySignature.set(signature, contributions);
            }
            seedExistentialFacts(id, contributions);
          }
        }
      }
    }
    for (const entries of existential.values()) {
      if (sharedExistentialArrays.has(entries)) continue;
      entries.sort(
        (left, right) =>
          compareText(left.property, right.property) ||
          compareText(left.target, right.target),
      );
    }
    return { existential, universal, selfRoles, cardinalityFacts, objectHasValues };
  };

  type NormalizedDataRestrictionFact = {
    property: string;
    datatype: OntologyDataDatatype;
  };
  type NormalizedDataHasValueFact = {
    property: string;
    literal: OntologyDataLiteral;
  };
  type NormalizedDataCardinalityFact = {
    property: string;
    kind: 'min' | 'max' | 'exact';
    value: number;
    datatype?: OntologyDataDatatype;
  };
  const directDataCardinalityFactsByOwner = new Map<
    string,
    NormalizedDataCardinalityFact[]
  >();
  {
    const byOwner = new Map<string, Map<string, NormalizedDataCardinalityFact>>();
    for (const axiom of dataCardinalityAxioms) {
      chargeStep();
      let ownerMap = byOwner.get(axiom.owner);
      if (!ownerMap) {
        ownerMap = new Map();
        byOwner.set(axiom.owner, ownerMap);
      }
      for (const fact of expandDataCardinalityFact(
        axiom.property,
        axiom.kind,
        axiom.value,
        axiom.datatype,
      )) {
        const key = `${fact.property}\u0000${fact.kind}\u0000${String(fact.value)}\u0000${fact.datatype ?? ''}`;
        if (!ownerMap.has(key)) ownerMap.set(key, fact);
      }
    }
    for (const [owner, factMap] of byOwner) {
      directDataCardinalityFactsByOwner.set(
        owner,
        [...factMap.values()].sort(
          (left, right) =>
            compareText(left.property, right.property) ||
            compareText(left.kind, right.kind) ||
            left.value - right.value ||
            compareText(left.datatype ?? '', right.datatype ?? ''),
        ),
      );
    }
  }
  const inheritedDataCardinalityFactsCache = new Map<
    string,
    NormalizedDataCardinalityFact[]
  >();
  const dataCardinalityRestrictionBySignature = new Map<
    string,
    Array<{ property: string; datatype: OntologyDataDatatype }>
  >();
  const directDataRestrictionFactsByOwner = new Map<
    string,
    {
      some: Array<{ property: string; datatype: OntologyDataDatatype }>;
      all: Array<{ property: string; datatype: OntologyDataDatatype }>;
    }
  >();
  {
    const byOwner = new Map<
      string,
      {
        some: Map<string, { property: string; datatype: OntologyDataDatatype }>;
        all: Map<string, { property: string; datatype: OntologyDataDatatype }>;
      }
    >();
    for (const fact of dataRestrictionFacts) {
      chargeStep();
      let entry = byOwner.get(fact.owner);
      if (!entry) {
        entry = { some: new Map(), all: new Map() };
        byOwner.set(fact.owner, entry);
      }
      const propagatedRoles =
        fact.quantifier === 'some'
          ? (dataPropertySuperClosure.get(fact.property) ?? [fact.property])
          : (dataPropertySubPropertiesOf.get(fact.property) ?? [fact.property]);
      const targetMap = fact.quantifier === 'some' ? entry.some : entry.all;
      for (const propagated of propagatedRoles) {
        const key = JSON.stringify([propagated, fact.datatype]);
        if (!targetMap.has(key)) {
          targetMap.set(key, { property: propagated, datatype: fact.datatype });
        }
      }
    }
    const sortFacts = (
      facts: Map<string, { property: string; datatype: OntologyDataDatatype }>,
    ): Array<{ property: string; datatype: OntologyDataDatatype }> =>
      [...facts.values()].sort(
        (left, right) =>
          compareText(left.property, right.property) ||
          compareText(left.datatype, right.datatype),
      );
    for (const [owner, entry] of byOwner) {
      directDataRestrictionFactsByOwner.set(owner, {
        some: sortFacts(entry.some),
        all: sortFacts(entry.all),
      });
    }
  }
  const dataRestrictionOwnerList = [
    ...directDataRestrictionFactsByOwner.keys(),
  ].sort(compareText);
  const inheritedDataRestrictionsCache = new Map<
    string,
    {
      some: Array<{ property: string; datatype: OntologyDataDatatype }>;
      all: Array<{ property: string; datatype: OntologyDataDatatype }>;
    }
  >();
  const collectDataPropertyFacts = (ancestorMap: Map<string, Set<string>>) => {
    const existential = new Map<string, NormalizedDataRestrictionFact[]>();
    const universal = new Map<string, NormalizedDataRestrictionFact[]>();
    const hasValues = new Map<string, NormalizedDataHasValueFact[]>();
    const cardinality = new Map<string, NormalizedDataCardinalityFact[]>();
    const restrictionKeys = { some: new Set<string>(), all: new Set<string>() };
    const factCounts = new Map<string, number>();
    const addFactCount = (id: string, added: number): void => {
      if (added <= 0) return;
      const count = (factCounts.get(id) ?? 0) + added;
      if (count > ONTOLOGY_MAX_DATA_FACTS_PER_CLASS) {
        throw new OntologyNormalizationError(
          'OWL_REASONING_BUDGET_EXCEEDED',
          `Ontology data property reasoning exceeded ${ONTOLOGY_MAX_DATA_FACTS_PER_CLASS} materialized facts for class ${id}.`,
        );
      }
      factCounts.set(id, count);
    };
    const recordFact = (id: string): void => {
      addFactCount(id, 1);
    };
    const addRestrictionFact = (
      mode: 'some' | 'all',
      id: string,
      property: string,
      datatype: OntologyDataDatatype,
    ): void => {
      chargeStep();
      const key = `${property}\u0000${datatype}`;
      const keys = mode === 'some' ? restrictionKeys.some : restrictionKeys.all;
      const globalKey = `${id}\u0000${key}`;
      if (keys.has(globalKey)) return;
      keys.add(globalKey);
      recordFact(id);
      const map = mode === 'some' ? existential : universal;
      const entries = map.get(id) ?? [];
      entries.push({ property, datatype });
      map.set(id, entries);
    };
    for (const id of ids) {
      chargeStep();
      const classAncestors = ancestorMap.get(id)!;
      if (dataRestrictionOwnerList.length > 0) {
        const contributingOwners: string[] = [];
        for (const owner of dataRestrictionOwnerList) {
          chargeStep();
          if (classAncestors.has(owner)) contributingOwners.push(owner);
        }
        if (contributingOwners.length > 0) {
          const signature = JSON.stringify(contributingOwners);
          let inherited = inheritedDataRestrictionsCache.get(signature);
          if (!inherited) {
            const someMerged = new Map<
              string,
              { property: string; datatype: OntologyDataDatatype }
            >();
            const allMerged = new Map<
              string,
              { property: string; datatype: OntologyDataDatatype }
            >();
            for (const owner of contributingOwners) {
              const ownerFacts = directDataRestrictionFactsByOwner.get(owner);
              if (!ownerFacts) continue;
              for (const fact of ownerFacts.some) {
                chargeStep();
                const key = JSON.stringify([fact.property, fact.datatype]);
                if (!someMerged.has(key)) someMerged.set(key, fact);
              }
              for (const fact of ownerFacts.all) {
                chargeStep();
                const key = JSON.stringify([fact.property, fact.datatype]);
                if (!allMerged.has(key)) allMerged.set(key, fact);
              }
            }
            const sortFacts = (
              map: Map<string, { property: string; datatype: OntologyDataDatatype }>,
            ) =>
              [...map.values()].sort(
                (left, right) =>
                  compareText(left.property, right.property) ||
                  compareText(left.datatype, right.datatype),
              );
            inherited = {
              some: sortFacts(someMerged),
              all: sortFacts(allMerged),
            };
            inheritedDataRestrictionsCache.set(signature, inherited);
          }
          const seedRestrictions = (
            mode: 'some' | 'all',
            facts: ReadonlyArray<{ property: string; datatype: OntologyDataDatatype }>,
          ): void => {
            if (facts.length === 0) return;
            const keys = mode === 'some' ? restrictionKeys.some : restrictionKeys.all;
            const entries = (mode === 'some' ? existential : universal).get(id) ?? [];
            let added = 0;
            for (const fact of facts) {
              const globalKey = `${id}\u0000${fact.property}\u0000${fact.datatype}`;
              if (keys.has(globalKey)) continue;
              keys.add(globalKey);
              entries.push(fact);
              added += 1;
            }
            if (entries.length > 0) {
              (mode === 'some' ? existential : universal).set(id, entries);
            }
            addFactCount(id, added);
          };
          seedRestrictions('some', inherited.some);
          seedRestrictions('all', inherited.all);
        }
      }
      if (dataHasValueAxioms.length > 0) {
        const valueEntries: NormalizedDataHasValueFact[] = [];
        const seenValues = new Set<string>();
        for (const axiom of dataHasValueAxioms) {
          chargeStep();
          if (!classAncestors.has(axiom.owner)) continue;
          const valueKey = ontologyDataLiteralValueKey(axiom.literal);
          for (const propagated of dataPropertySuperClosure.get(axiom.property) ??
            [axiom.property]) {
            chargeStep();
            const key = `${propagated}\u0000${valueKey}\u0000${axiom.literal.datatype}`;
            if (seenValues.has(key)) continue;
            seenValues.add(key);
            recordFact(id);
            valueEntries.push({ property: propagated, literal: axiom.literal });
          }
        }
        if (valueEntries.length > 0) hasValues.set(id, valueEntries);
      }
      if (directDataCardinalityFactsByOwner.size > 0) {
        const contributingOwners: string[] = [];
        for (const owner of directDataCardinalityFactsByOwner.keys()) {
          chargeStep();
          if (classAncestors.has(owner)) contributingOwners.push(owner);
        }
        if (contributingOwners.length > 0) {
          contributingOwners.sort(compareText);
          const signature = JSON.stringify(contributingOwners);
          let cardEntries = inheritedDataCardinalityFactsCache.get(signature);
          if (!cardEntries) {
            const merged = new Map<string, NormalizedDataCardinalityFact>();
            for (const owner of contributingOwners) {
              for (const fact of directDataCardinalityFactsByOwner.get(owner) ?? []) {
                chargeStep();
                const key = `${fact.property}\u0000${fact.kind}\u0000${String(fact.value)}\u0000${fact.datatype ?? ''}`;
                if (!merged.has(key)) merged.set(key, fact);
              }
            }
            cardEntries = [...merged.values()].sort(
              (left, right) =>
                compareText(left.property, right.property) ||
                compareText(left.kind, right.kind) ||
                left.value - right.value ||
                compareText(left.datatype ?? '', right.datatype ?? ''),
            );
            inheritedDataCardinalityFactsCache.set(signature, cardEntries);
          }
          if (cardEntries.length > 0) {
            const count = (factCounts.get(id) ?? 0) + cardEntries.length;
            if (count > ONTOLOGY_MAX_DATA_FACTS_PER_CLASS) {
              throw new OntologyNormalizationError(
                'OWL_REASONING_BUDGET_EXCEEDED',
                `Ontology data property reasoning exceeded ${ONTOLOGY_MAX_DATA_FACTS_PER_CLASS} materialized facts for class ${id}.`,
              );
            }
            factCounts.set(id, count);
            cardinality.set(id, cardEntries);
            let restrictionContributions = dataCardinalityRestrictionBySignature.get(signature);
            if (!restrictionContributions) {
              restrictionContributions = [];
              for (const fact of cardEntries) {
                if (
                  (fact.kind === 'min' || fact.kind === 'exact') &&
                  fact.value > 0 &&
                  fact.datatype !== undefined
                ) {
                  restrictionContributions.push({
                    property: fact.property,
                    datatype: fact.datatype,
                  });
                }
              }
              dataCardinalityRestrictionBySignature.set(signature, restrictionContributions);
            }
            for (const contribution of restrictionContributions) {
              addRestrictionFact('some', id, contribution.property, contribution.datatype);
            }
          }
        }
      }
    }
    const chargedSort = <T>(
      entries: T[],
      compare: (left: T, right: T) => number,
    ): void => {
      for (let index = 0; index < entries.length; index += 1) chargeStep();
      entries.sort(compare);
    };
    for (const entries of existential.values()) {
      chargedSort(
        entries,
        (left, right) =>
          compareText(left.property, right.property) ||
          compareText(left.datatype, right.datatype),
      );
    }
    for (const entries of universal.values()) {
      chargedSort(
        entries,
        (left, right) =>
          compareText(left.property, right.property) ||
          compareText(left.datatype, right.datatype),
      );
    }
    for (const entries of hasValues.values()) {
      chargedSort(
        entries,
        (left, right) =>
          compareText(left.property, right.property) ||
          compareText(
            ontologyDataLiteralValueKey(left.literal),
            ontologyDataLiteralValueKey(right.literal),
          ) ||
          compareText(left.literal.datatype, right.literal.datatype),
      );
    }
    return { existential, universal, hasValues, cardinality };
  };

  // Base disjoint pairs (authored order preserved for legacy parity).
  const disjointPairs: Array<[string, string]> = [];
  const seenDisjoint = new Set<string>();
  const pushDisjointPair = (left: string, right: string): void => {
    if (!known.has(left) || !known.has(right)) {
      throw new OntologyNormalizationError(
        'OWL_UNKNOWN_CONCEPT',
        `Disjoint entry references unknown concept: ${!known.has(left) ? left : right}`,
      );
    }
    const key = pairKey(left, right);
    if (seenDisjoint.has(key)) return;
    if (seenDisjoint.size >= ONTOLOGY_MAX_DISJOINT_PAIRS) {
      throw new OntologyNormalizationError(
        'OWL_LIMIT_EXCEEDED',
        `Ontology exceeds the normalized disjoint-pair limit of ${ONTOLOGY_MAX_DISJOINT_PAIRS}.`,
      );
    }
    seenDisjoint.add(key);
    disjointPairs.push([left, right]);
  };
  for (const [left, right] of document.disjoint ?? []) pushDisjointPair(left, right);
  for (const [left, right] of loweredDisjointUnions) pushDisjointPair(left, right);
  for (const [left, right] of complementDerivedDisjointPairs) pushDisjointPair(left, right);
  for (const [left, right] of complementSubclassPairs) pushDisjointPair(left, right);

  // Bounded deterministic class-level fixpoint:
  // 1. intersection-equivalence reverse closure: if C == (A and B) and
  //    X <= A and X <= B then X <= C;
  // 2. union elimination: if X <= A or B and X is disjoint from all members
  //    except one, then X <= that remaining member.
  const intersectionEquivalences = normalizedExpressionEquivalences
    .filter(
      (entry): entry is OntologyEquivalence & {
        expression: { type: 'intersection'; members: string[] };
      } => entry.expression.type === 'intersection' && 'members' in entry.expression,
    )
    .map((entry) => ({ owner: entry.class_id, members: entry.expression.members }));

  const baseConflictWith = (
    ancestors: Map<string, Set<string>>,
    left: string,
    right: string,
  ): boolean => {
    const leftAncestors = ancestors.get(left);
    const rightAncestors = ancestors.get(right);
    if (!leftAncestors || !rightAncestors) return false;
    for (const [first, second] of disjointPairs) {
      if (
        (leftAncestors.has(first) && rightAncestors.has(second)) ||
        (leftAncestors.has(second) && rightAncestors.has(first))
      ) {
        return true;
      }
    }
    return false;
  };

  let ancestorSets = computeAncestorSets(ids, directParents, known);
  let rounds = 0;
  const hasDataFactReasoning =
    dataRestrictionFacts.length > 0 ||
    dataHasValueAxioms.length > 0 ||
    dataCardinalityAxioms.length > 0;
  const hasFactReasoning =
    restrictionFacts.length > 0 ||
    cardinalityAxioms.length > 0 ||
    hasSelfAxioms.length > 0 ||
    objectHasValueAxioms.length > 0 ||
    propertyChainReasoningAxioms.length > 0 ||
    hasDataFactReasoning;
  if (
    intersectionEquivalences.length > 0 ||
    unionConstraints.length > 0 ||
    hasFactReasoning
  ) {
    while (true) {
      let changed = false;
      for (const equivalence of intersectionEquivalences) {
        for (const id of ids) {
          chargeStep();
          if (id === equivalence.owner) continue;
          const ancestors = ancestorSets.get(id)!;
          if (ancestors.has(equivalence.owner)) continue;
          if (equivalence.members.every((member) => ancestors.has(member))) {
            addParent(directParents, id, equivalence.owner);
            changed = true;
          }
        }
      }
      if (!changed) {
        for (const constraint of unionConstraints) {
          for (const id of ids) {
            chargeStep();
            const ancestors = ancestorSets.get(id)!;
            if (!ancestors.has(constraint.owner)) continue;
            const remaining = constraint.members.filter(
              (member) => !baseConflictWith(ancestorSets, id, member),
            );
            if (remaining.length !== 1) continue;
            const member = remaining[0]!;
            if (id === member || ancestors.has(member)) continue;
            addParent(directParents, id, member);
            changed = true;
          }
        }
      }
      if (!changed && compiledExpressions && unionConstraints.length > 0) {
        // v7 nested-expression unions: if every member of a union constraint
        // is a subclass of X, the owning class is also a subclass of X.
        for (const constraint of unionConstraints) {
          if (constraint.members.length === 0) continue;
          let common: Set<string> | null = null;
          for (const member of constraint.members) {
            const memberAncestors = ancestorSets.get(member);
            if (!memberAncestors) {
              common = null;
              break;
            }
            if (common === null) {
              common = new Set(memberAncestors);
            } else {
              for (const ancestor of [...common]) {
                if (!memberAncestors.has(ancestor)) common.delete(ancestor);
              }
            }
            if (common.size === 0) break;
          }
          if (!common || common.size === 0) continue;
          for (const id of ids) {
            chargeStep();
            const ancestors = ancestorSets.get(id)!;
            if (!ancestors.has(constraint.owner)) continue;
            for (const ancestor of common) {
              if (ancestors.has(ancestor)) continue;
              addParent(directParents, id, ancestor);
              changed = true;
            }
          }
        }
      }
      if (!changed && hasFactReasoning) {
        const facts = collectPropertyFacts(ancestorSets);
        for (const id of ids) {
          chargeStep();
          const ancestors = ancestorSets.get(id)!;
          for (const fact of facts.existential.get(id) ?? []) {
            for (const domain of roleEffectiveDomains.get(fact.property) ?? []) {
              if (id === domain || ancestors.has(domain)) continue;
              addParent(directParents, id, domain);
              changed = true;
            }
          }
          for (const fact of facts.objectHasValues.get(id) ?? []) {
            for (const domain of roleEffectiveDomains.get(fact.role) ?? []) {
              if (id === domain || ancestors.has(domain)) continue;
              addParent(directParents, id, domain);
              changed = true;
            }
          }
          for (const role of facts.selfRoles.get(id) ?? []) {
            chargeStep();
            for (const domain of roleEffectiveDomains.get(role) ?? []) {
              if (id === domain || ancestors.has(domain)) continue;
              addParent(directParents, id, domain);
              changed = true;
            }
            for (const range of roleEffectiveRanges.get(role) ?? []) {
              if (id === range || ancestors.has(range)) continue;
              addParent(directParents, id, range);
              changed = true;
            }
          }
          for (const cardinality of facts.cardinalityFacts.get(id) ?? []) {
            if (
              (cardinality.kind === 'min' || cardinality.kind === 'exact') &&
              cardinality.value > 0
            ) {
              for (const domain of roleEffectiveDomains.get(cardinality.role) ?? []) {
                if (id === domain || ancestors.has(domain)) continue;
                addParent(directParents, id, domain);
                changed = true;
              }
            }
          }
        }
        if (!changed) {
          for (const equivalence of restrictionReverseEquivalences) {
            for (const id of ids) {
              chargeStep();
              const ancestors = ancestorSets.get(id)!;
              if (ancestors.has(equivalence.owner)) continue;
              const factsFor =
                equivalence.quantifier === 'some'
                  ? facts.existential.get(id)
                  : facts.universal.get(id);
              if (!factsFor) continue;
              const matches = factsFor.some(
                (fact) =>
                  fact.property === equivalence.property &&
                  (ancestorSets.get(fact.target)?.has(equivalence.target) ?? false),
              );
              if (matches) {
                addParent(directParents, id, equivalence.owner);
                changed = true;
              }
            }
          }
        }
        if (!changed && cardinalityReverseEquivalences.length > 0) {
          for (const equivalence of cardinalityReverseEquivalences) {
            for (const id of ids) {
              chargeStep();
              const ancestors = ancestorSets.get(id)!;
              if (ancestors.has(equivalence.owner)) continue;
              const matches = (facts.cardinalityFacts.get(id) ?? []).some(
                (fact) =>
                  fact.role === equivalence.role &&
                  fact.kind === equivalence.kind &&
                  fact.value === equivalence.value &&
                  (fact.target ?? '') === (equivalence.target ?? ''),
              );
              if (matches) {
                addParent(directParents, id, equivalence.owner);
                changed = true;
              }
            }
          }
        }
        if (!changed && hasSelfReverseEquivalences.length > 0) {
          for (const equivalence of hasSelfReverseEquivalences) {
            for (const id of ids) {
              chargeStep();
              const ancestors = ancestorSets.get(id)!;
              if (ancestors.has(equivalence.owner)) continue;
              if (facts.selfRoles.get(id)?.has(equivalence.role) === true) {
                addParent(directParents, id, equivalence.owner);
                changed = true;
              }
            }
          }
        }
        if (!changed && objectHasValueReverseEquivalences.length > 0) {
          for (const equivalence of objectHasValueReverseEquivalences) {
            const equivalenceIndividual = classLevelIndividualRep(equivalence.individual);
            for (const id of ids) {
              chargeStep();
              const ancestors = ancestorSets.get(id)!;
              if (ancestors.has(equivalence.owner)) continue;
              const matches = (facts.objectHasValues.get(id) ?? []).some(
                (fact) =>
                  fact.role === equivalence.role &&
                  classLevelIndividualRep(fact.individual) === equivalenceIndividual,
              );
              if (!matches) continue;
              addParent(directParents, id, equivalence.owner);
              changed = true;
            }
          }
        }
        if (!changed) {
          // hasSelf universal and single-witness consequences: C <= forall R.T
          // with hasSelf(R) implies C <= T; functional/maxCardinality-1 roles
          // force any R-witness to equal the subject itself (C <= T).
          for (const id of ids) {
            const ancestors = ancestorSets.get(id)!;
            const selfRoles = facts.selfRoles.get(id);
            if (!selfRoles || selfRoles.size === 0) continue;
            for (const universal of facts.universal.get(id) ?? []) {
              if (!selfRoles.has(universal.property)) continue;
              chargeStep();
              if (ancestors.has(universal.target)) continue;
              addParent(directParents, id, universal.target);
              changed = true;
            }
            for (const selfRole of selfRoles) {
              const cardinalitiesForRole = (facts.cardinalityFacts.get(id) ?? []).filter(
                (fact) => fact.role === selfRole,
              );
              const unqualifiedMaxOne =
                effectiveRoleCharacteristics.get(selfRole)?.has('functional') === true ||
                cardinalitiesForRole.some(
                  (fact) =>
                    (fact.kind === 'max' || fact.kind === 'exact') &&
                    fact.target === undefined &&
                    fact.value === 1,
                );
              const qualifiedMaxOne = cardinalitiesForRole
                .filter(
                  (fact) =>
                    (fact.kind === 'max' || fact.kind === 'exact') &&
                    fact.target !== undefined &&
                    fact.value === 1,
                )
                .map((fact) => fact.target!);
              for (const existential of facts.existential.get(id) ?? []) {
                if (existential.property !== selfRole) continue;
                if (unqualifiedMaxOne) {
                  chargeStep();
                  if (!ancestors.has(existential.target)) {
                    addParent(directParents, id, existential.target);
                    changed = true;
                  }
                  continue;
                }
                for (const qualifiedTarget of qualifiedMaxOne) {
                  if (!ancestors.has(qualifiedTarget)) continue;
                  if (!(ancestorSets.get(existential.target)?.has(qualifiedTarget) ?? false)) {
                    continue;
                  }
                  chargeStep();
                  if (!ancestors.has(existential.target)) {
                    addParent(directParents, id, existential.target);
                    changed = true;
                  }
                }
              }
            }
          }
        }
        if (!changed) {
          // Inverse universal propagation: C <= exists S.T and T <= forall
          // inv(S).U implies C <= U (subrole/universe propagation includes
          // inverse roles and symmetric properties).
          for (const id of ids) {
            const ancestors = ancestorSets.get(id)!;
            for (const fact of facts.existential.get(id) ?? []) {
              const inverse = invRole.get(fact.property)!;
              for (const universal of facts.universal.get(fact.target) ?? []) {
                if (universal.property !== inverse) continue;
                chargeStep();
                if (ancestors.has(universal.target)) continue;
                addParent(directParents, id, universal.target);
                changed = true;
              }
            }
          }
        }
        if (!changed) {
          // Functional inverse-role witness propagation: if R is functional,
          // C <= exists inv(R).T and T <= exists R.U imply C <= U (the
          // inverse-role edge back to C and T's R-witness must coincide).
          for (const id of ids) {
            const ancestors = ancestorSets.get(id)!;
            for (const fact of facts.existential.get(id) ?? []) {
              const inverse = invRole.get(fact.property)!;
              if (!effectiveRoleCharacteristics.get(inverse)?.has('functional')) continue;
              for (const targetFact of facts.existential.get(fact.target) ?? []) {
                if (targetFact.property !== inverse) continue;
                chargeStep();
                if (ancestors.has(targetFact.target)) continue;
                addParent(directParents, id, targetFact.target);
                changed = true;
              }
            }
          }
        }
        if (!changed) {
          // Transitive property propagation: C <= exists R.T and
          // T <= exists R.U derive C <= exists R.U for transitive role R.
          for (const id of ids) {
            for (const fact of facts.existential.get(id) ?? []) {
              if (!effectiveRoleCharacteristics.get(fact.property)?.has('transitive')) continue;
              for (const targetFact of facts.existential.get(fact.target) ?? []) {
                if (targetFact.property !== fact.property) continue;
                chargeStep();
                const key = `${id}\u0000${fact.property}\u0000${targetFact.target}`;
                if (derivedExistentialKeys.has(key)) continue;
                if (derivedExistentialFacts.length >= ONTOLOGY_MAX_DERIVED_PROPERTY_FACTS) {
                  throw new OntologyNormalizationError(
                    'OWL_REASONING_BUDGET_EXCEEDED',
                    `Ontology property reasoning exceeded ${ONTOLOGY_MAX_DERIVED_PROPERTY_FACTS} derived existential facts.`,
                  );
                }
                const alreadyKnown = (facts.existential.get(id) ?? []).some(
                  (entry) =>
                    entry.property === fact.property && entry.target === targetFact.target,
                );
                if (alreadyKnown) continue;
                derivedExistentialFacts.push({
                  owner: id,
                  role: fact.property,
                  target: targetFact.target,
                });
                derivedExistentialKeys.add(key);
                changed = true;
              }
            }
          }
        }
        if (!changed && propertyChainReasoningAxioms.length > 0) {
          // Property-chain propagation: R1 o ... o Rn <= S; path of
          // existential facts across the chain roles derives C <= exists S.U.
          for (const chain of propertyChainReasoningAxioms) {
            for (const id of ids) {
              chargeStep();
              let frontier = new Set<string>([id]);
              let possible = true;
              for (const role of chain.roles) {
                const next = new Set<string>();
                for (const owner of frontier) {
                  chargeStep();
                  for (const fact of facts.existential.get(owner) ?? []) {
                    chargeStep();
                    if (fact.property === role) next.add(fact.target);
                  }
                }
                frontier = next;
                if (frontier.size === 0) {
                  possible = false;
                  break;
                }
              }
              if (!possible) continue;
              for (const target of [...frontier].sort(compareText)) {
                chargeStep();
                const existing = (facts.existential.get(id) ?? []).some(
                  (fact) => fact.property === chain.subjectRole && fact.target === target,
                );
                if (existing) continue;
                const key = `${id}\u0000${chain.subjectRole}\u0000${target}`;
                if (derivedExistentialKeys.has(key)) continue;
                if (derivedExistentialFacts.length >= ONTOLOGY_MAX_DERIVED_PROPERTY_FACTS) {
                  throw new OntologyNormalizationError(
                    'OWL_REASONING_BUDGET_EXCEEDED',
                    `Ontology property reasoning exceeded ${ONTOLOGY_MAX_DERIVED_PROPERTY_FACTS} derived existential facts.`,
                  );
                }
                derivedExistentialFacts.push({
                  owner: id,
                  role: chain.subjectRole,
                  target,
                });
                derivedExistentialKeys.add(key);
                changed = true;
              }
            }
          }
        }
        if (!changed) {
          // Reflexive universal restrictions: C <= forall R.T with reflexive
          // R implies C <= T (every individual has an R self-edge).
          for (const id of ids) {
            const ancestors = ancestorSets.get(id)!;
            for (const universal of facts.universal.get(id) ?? []) {
              if (!effectiveRoleCharacteristics.get(universal.property)?.has('reflexive')) continue;
              chargeStep();
              if (ancestors.has(universal.target)) continue;
              addParent(directParents, id, universal.target);
              changed = true;
            }
          }
        }
      }
      if (!changed && hasDataFactReasoning) {
        const dataFacts = collectDataPropertyFacts(ancestorSets);
        const dataParentSets = new Map<string, Set<string>>();
        const addDataParent = (id: string, parent: string): boolean => {
          let parents = dataParentSets.get(id);
          if (!parents) {
            parents = new Set(directParents.get(id) ?? []);
            dataParentSets.set(id, parents);
          }
          if (parents.has(parent)) return false;
          parents.add(parent);
          directParents.get(id)!.push(parent);
          return true;
        };
        const addDataDomains = (id: string, ancestors: Set<string>, property: string): void => {
          for (const domain of dataPropertyEffectiveDomains.get(property) ?? []) {
            chargeStep();
            if (id === domain || ancestors.has(domain)) continue;
            if (addDataParent(id, domain)) changed = true;
          }
        };
        for (const id of ids) {
          const ancestors = ancestorSets.get(id)!;
          for (const fact of dataFacts.existential.get(id) ?? []) {
            chargeStep();
            addDataDomains(id, ancestors, fact.property);
          }
          for (const fact of dataFacts.hasValues.get(id) ?? []) {
            chargeStep();
            addDataDomains(id, ancestors, fact.property);
          }
          for (const fact of dataFacts.cardinality.get(id) ?? []) {
            if (fact.kind !== 'min' && fact.kind !== 'exact') continue;
            if (fact.value <= 0) continue;
            chargeStep();
            addDataDomains(id, ancestors, fact.property);
          }
        }
        if (!changed) {
          for (const equivalence of dataRestrictionReverseEquivalences) {
            for (const id of ids) {
              chargeStep();
              const ancestors = ancestorSets.get(id)!;
              if (ancestors.has(equivalence.owner)) continue;
              const matches =
                equivalence.quantifier === 'some'
                  ? (dataFacts.existential.get(id) ?? []).some((fact) => {
                      chargeStep();
                      return (
                        fact.property === equivalence.property &&
                        ontologyDatatypeSubtype(fact.datatype, equivalence.datatype)
                      );
                    }) ||
                    (dataFacts.hasValues.get(id) ?? []).some((fact) => {
                      chargeStep();
                      return (
                        fact.property === equivalence.property &&
                        ontologyLiteralSatisfiesDatatype(fact.literal, equivalence.datatype)
                      );
                    })
                  : (dataFacts.universal.get(id) ?? []).some((fact) => {
                      chargeStep();
                      return (
                        fact.property === equivalence.property &&
                        ontologyDatatypeSubtype(fact.datatype, equivalence.datatype)
                      );
                    });
              if (!matches) continue;
              if (addDataParent(id, equivalence.owner)) changed = true;
            }
          }
        }
        if (!changed && dataHasValueReverseEquivalences.length > 0) {
          for (const equivalence of dataHasValueReverseEquivalences) {
            const targetKey = ontologyDataLiteralValueKey(equivalence.literal);
            for (const id of ids) {
              chargeStep();
              const ancestors = ancestorSets.get(id)!;
              if (ancestors.has(equivalence.owner)) continue;
              const matches = (dataFacts.hasValues.get(id) ?? []).some((fact) => {
                chargeStep();
                return (
                  fact.property === equivalence.property &&
                  ontologyDataLiteralValueKey(fact.literal) === targetKey
                );
              });
              if (!matches) continue;
              if (addDataParent(id, equivalence.owner)) changed = true;
            }
          }
        }
        if (!changed && dataCardinalityReverseEquivalences.length > 0) {
          for (const equivalence of dataCardinalityReverseEquivalences) {
            for (const id of ids) {
              chargeStep();
              const ancestors = ancestorSets.get(id)!;
              if (ancestors.has(equivalence.owner)) continue;
              const matches = (dataFacts.cardinality.get(id) ?? []).some((fact) => {
                chargeStep();
                return (
                  fact.property === equivalence.property &&
                  fact.kind === equivalence.kind &&
                  fact.value === equivalence.value &&
                  (fact.datatype ?? '') === (equivalence.datatype ?? '')
                );
              });
              if (!matches) continue;
              if (addDataParent(id, equivalence.owner)) changed = true;
            }
          }
        }
      }
      if (!changed) break;
      rounds += 1;
      if (rounds > ONTOLOGY_MAX_FIXPOINT_ROUNDS) {
        throw new OntologyNormalizationError(
          'OWL_REASONING_BUDGET_EXCEEDED',
          `Ontology normalization exceeded ${ONTOLOGY_MAX_FIXPOINT_ROUNDS} fixpoint rounds.`,
        );
      }
      ancestorSets = computeAncestorSets(ids, directParents, known);
    }
  }

  // Internal conflict helpers use the full expanded model (including any
  // v7 compiled nested-expression class nodes); public records are filtered
  // to declared concepts before return.
  const baseConflict = (left: string, right: string): boolean =>
    baseConflictWith(ancestorSets, left, right);
  const unionConflict = (
    left: string,
    right: string,
    stack: Set<string>,
    memo: Map<string, boolean>,
  ): OntologyIncompatibility => {
    chargeStep();
    if (baseConflict(left, right)) return { conflict: true, via_union: false };
    const key = pairKey(left, right);
    if (stack.has(key)) return { conflict: false, via_union: false };
    const cached = memo.get(key);
    if (cached !== undefined) {
      return cached ? { conflict: true, via_union: true } : { conflict: false, via_union: false };
    }
    stack.add(key);
    let conflict = false;
    const leftAncestors = ancestorSets.get(left)!;
    for (const constraint of unionConstraints) {
      if (!leftAncestors.has(constraint.owner)) continue;
      let all = true;
      for (const member of constraint.members) {
        if (!unionConflict(member, right, stack, memo).conflict) {
          all = false;
          break;
        }
      }
      if (all) {
        conflict = true;
        break;
      }
    }
    if (!conflict) {
      const rightAncestors = ancestorSets.get(right)!;
      for (const constraint of unionConstraints) {
        if (!rightAncestors.has(constraint.owner)) continue;
        let all = true;
        for (const member of constraint.members) {
          if (!unionConflict(left, member, stack, memo).conflict) {
            all = false;
            break;
          }
        }
        if (all) {
          conflict = true;
          break;
        }
      }
    }
    stack.delete(key);
    memo.set(key, conflict);
    return { conflict, via_union: conflict };
  };

  const classLevelIndividualInferredTypes = new Map<string, Set<string>>();
  if (supportsIndividuals && individualById.size > 0) {
    const extraTypesByIndividual = new Map<string, Set<string>>();
    const addExtraType = (individualId: string, type: string): void => {
      const types = extraTypesByIndividual.get(individualId) ?? new Set<string>();
      types.add(type);
      extraTypesByIndividual.set(individualId, types);
    };
    for (const assertion of normalizedObjectAssertions) {
      chargeStep();
      const role = propertyGroupKeyOf.get(assertion.property);
      if (!role) continue;
      for (const domain of roleEffectiveDomains.get(role) ?? []) {
        chargeStep();
        addExtraType(assertion.subject, domain);
      }
      for (const range of roleEffectiveRanges.get(role) ?? []) {
        chargeStep();
        addExtraType(assertion.object, range);
      }
    }
    for (const assertion of normalizedDataAssertions) {
      chargeStep();
      for (const domain of dataPropertyEffectiveDomains.get(assertion.property) ?? []) {
        chargeStep();
        addExtraType(assertion.subject, domain);
      }
    }
    const addTypeWithAncestors = (closure: Set<string>, type: string): void => {
      chargeStep();
      for (const ancestor of ancestorSets.get(type) ?? []) {
        chargeStep();
        closure.add(ancestor);
      }
    };
    for (const individualId of individualById.keys()) {
      chargeStep();
      const closure = new Set<string>();
      for (const type of individualById.get(individualId)?.types ?? []) {
        chargeStep();
        addTypeWithAncestors(closure, type);
      }
      for (const type of extraTypesByIndividual.get(individualId) ?? []) {
        chargeStep();
        addTypeWithAncestors(closure, type);
      }
      classLevelIndividualInferredTypes.set(individualId, closure);
    }
  }
  const makeOneOfGroupsCompatible = (
    individualTypes: ReadonlyMap<string, ReadonlySet<string>>,
    groupRepOf: (individualId: string) => string,
    explicitDifferent: ReadonlySet<string>,
  ): ((left: string, right: string) => boolean) => {
    const oneOfGroupTypesCache = new Map<string, Set<string>>();
    const oneOfGroupTypes = (groupRep: string): Set<string> => {
      const cached = oneOfGroupTypesCache.get(groupRep);
      if (cached) return cached;
      const types = new Set<string>();
      for (const [individualId, closure] of individualTypes) {
        chargeStep();
        if (groupRepOf(individualId) !== groupRep) continue;
        for (const type of closure) {
          chargeStep();
          types.add(type);
        }
      }
      oneOfGroupTypesCache.set(groupRep, types);
      return types;
    };
    const oneOfGroupCompatibilityCache = new Map<string, boolean>();
    return (left: string, right: string): boolean => {
      if (left === right) return true;
      const key = pairKey(left, right);
      const cached = oneOfGroupCompatibilityCache.get(key);
      if (cached !== undefined) return cached;
      let compatible = true;
      if (explicitDifferent.has(key)) {
        compatible = false;
      } else {
        const leftTypes = [...oneOfGroupTypes(left)].sort(compareText);
        const rightTypes = [...oneOfGroupTypes(right)].sort(compareText);
        for (const type of leftTypes) {
          chargeStep();
          if (
            baseConflictWith(ancestorSets, type, type) ||
            unionConflict(type, type, new Set<string>(), new Map<string, boolean>()).conflict
          ) {
            compatible = false;
            break;
          }
        }
        if (compatible) {
          for (const type of rightTypes) {
            chargeStep();
            if (
              baseConflictWith(ancestorSets, type, type) ||
              unionConflict(type, type, new Set<string>(), new Map<string, boolean>()).conflict
            ) {
              compatible = false;
              break;
            }
          }
        }
        if (compatible) {
          outerTypePairs: for (const leftType of leftTypes) {
            for (const rightType of rightTypes) {
              chargeStep();
              if (
                baseConflictWith(ancestorSets, leftType, rightType) ||
                unionConflict(
                  leftType,
                  rightType,
                  new Set<string>(),
                  new Map<string, boolean>(),
                ).conflict
              ) {
                compatible = false;
                break outerTypePairs;
              }
            }
          }
        }
      }
      oneOfGroupCompatibilityCache.set(key, compatible);
      return compatible;
    };
  };
  const oneOfGroupsCompatible = makeOneOfGroupsCompatible(
    classLevelIndividualInferredTypes,
    classLevelIndividualRep,
    classLevelExplicitDifferent,
  );
  const unsatisfiableReasons = new Map<string, string>();
  const findOneOfEnumerationClassConflict = (
    id: string,
    groupsCompatible: (left: string, right: string) => boolean,
    groupRepOf: (individualId: string) => string,
  ): string | null => {
    if (oneOfConstraintsByOwner.size === 0) return null;
    const ancestors = ancestorSets.get(id);
    if (!ancestors) return null;
    const constraintsByKey = new Map<string, string[]>();
    for (const ancestor of [...ancestors].sort(compareText)) {
      const constraints = oneOfConstraintsByOwner.get(ancestor);
      if (!constraints) continue;
      for (const members of constraints) {
        chargeStep();
        const groupSet = new Set<string>();
        for (const individual of members) {
          chargeStep();
          groupSet.add(groupRepOf(individual));
        }
        const groups = [...groupSet].sort(compareText);
        if (groups.length === 0) continue;
        constraintsByKey.set(groups.join('\u0000'), groups);
      }
    }
    const constraintLists = [...constraintsByKey.values()].sort(
      (left, right) =>
        left.length - right.length ||
        compareText(left.join('\u0000'), right.join('\u0000')),
    );
    if (constraintLists.length <= 1) return null;
    const canSatisfy = (index: number, chosen: string[]): boolean => {
      if (index === constraintLists.length) return true;
      for (const candidate of constraintLists[index]!) {
        chargeStep();
        let ok = true;
        for (const previous of chosen) {
          chargeStep();
          if (!groupsCompatible(candidate, previous)) {
            ok = false;
            break;
          }
        }
        if (!ok) continue;
        chosen.push(candidate);
        if (canSatisfy(index + 1, chosen)) {
          chosen.pop();
          return true;
        }
        chosen.pop();
      }
      return false;
    };
    if (!canSatisfy(0, [])) {
      return `class ${id} has no consistent equal owl:oneOf enumeration choice under differentFrom/type disjointness`;
    }
    return null;
  };
  const findObjectHasValueClassConflict = (
    id: string,
    facts: {
      objectHasValues: ReadonlyMap<
        string,
        ReadonlyArray<{ role: string; individual: string }>
      >;
      cardinalityFacts: ReadonlyMap<
        string,
        ReadonlyArray<{
          role: string;
          kind: 'min' | 'max' | 'exact';
          value: number;
          target?: string;
        }>
      >;
    },
    individualTypes: ReadonlyMap<string, ReadonlySet<string>>,
    groupRepOf: (individualId: string) => string,
    explicitDifferent: ReadonlySet<string>,
    universalByProperty: ReadonlyMap<string, string[]>,
  ): string | null => {
    const objectHasValueFacts = facts.objectHasValues.get(id) ?? [];
    if (objectHasValueFacts.length === 0) return null;
    const cardinalityFactsForClass = facts.cardinalityFacts.get(id) ?? [];
    const targetConflict = (target: string): boolean =>
      unsatisfiableReasons.has(target) ||
      baseConflictWith(ancestorSets, target, target) ||
      unionConflict(target, target, new Set<string>(), new Map<string, boolean>()).conflict;
    const targetsConflict = (targets: string[]): boolean =>
      targets.some((target) => targetConflict(target)) ||
      targets.some((left, index) =>
        targets
          .slice(index + 1)
          .some(
            (right) =>
              baseConflictWith(ancestorSets, left, right) ||
              unionConflict(left, right, new Set<string>(), new Map<string, boolean>()).conflict,
          ),
      );
    const classesIncompatible = (left: string, right: string): boolean => {
      if (left === right) return false;
      if (unsatisfiableReasons.has(left) || unsatisfiableReasons.has(right)) return true;
      return (
        baseConflictWith(ancestorSets, left, right) ||
        unionConflict(left, right, new Set<string>(), new Map<string, boolean>()).conflict
      );
    };
    let reason: string | null = null;
    const byRole = new Map<string, Set<string>>();
    for (const fact of objectHasValueFacts) {
      chargeStep();
      if (emptyRoles.has(fact.role)) {
        reason = `class ${id} has owl:hasValue on empty property role ${roleDisplayName(fact.role)}`;
        break;
      }
      const groups = byRole.get(fact.role) ?? new Set<string>();
      groups.add(groupRepOf(fact.individual));
      byRole.set(fact.role, groups);
    }
    if (reason) return reason;
    for (const role of [...byRole.keys()].sort(compareText)) {
      chargeStep();
      const roleCards = cardinalityFactsForClass.filter((fact) => fact.role === role);
      const constraints = [
        ...new Set([
          ...(roleEffectiveRanges.get(role) ?? []),
          ...(universalByProperty.get(role) ?? []),
        ]),
      ].sort(compareText);
      if (targetsConflict(constraints)) {
        return `class ${id} has owl:hasValue on property ${role} with incompatible range/universal constraints (${constraints.join(', ')})`;
      }
      let maxTotal = effectiveRoleCharacteristics.get(role)?.has('functional')
        ? 1
        : Number.POSITIVE_INFINITY;
      const qualifiedMax = new Map<string, number>();
      for (const card of roleCards) {
        chargeStep();
        if (card.kind !== 'max' && card.kind !== 'exact') continue;
        if (card.target === undefined) {
          maxTotal = Math.min(maxTotal, card.value);
        } else {
          qualifiedMax.set(
            card.target,
            Math.min(
              qualifiedMax.get(card.target) ?? Number.POSITIVE_INFINITY,
              card.value,
            ),
          );
        }
      }
      const groupIds = [...(byRole.get(role) ?? new Set<string>())].sort(compareText);
      const memberTypesByGroup = new Map<string, Set<string>>();
      for (const groupId of groupIds) {
        chargeStep();
        const types = new Set<string>();
        for (const memberId of individualById.keys()) {
          chargeStep();
          if (groupRepOf(memberId) !== groupId) continue;
          for (const type of individualTypes.get(memberId) ?? []) {
            types.add(type);
            chargeStep();
            for (const constraint of constraints) {
              if (classesIncompatible(type, constraint)) {
                return `class ${id} has owl:hasValue on property ${role} targeting an individual whose class ${type} is incompatible with constraint ${constraint}`;
              }
            }
          }
        }
        memberTypesByGroup.set(groupId, types);
      }
      const canEqual = (left: string, right: string): boolean => {
        if (explicitDifferent.has(pairKey(left, right))) return false;
        const leftTypes = memberTypesByGroup.get(left) ?? new Set<string>();
        const rightTypes = memberTypesByGroup.get(right) ?? new Set<string>();
        for (const leftType of leftTypes) {
          for (const rightType of rightTypes) {
            chargeStep();
            if (classesIncompatible(leftType, rightType)) return false;
          }
        }
        return true;
      };
      const selected: string[] = [];
      for (const groupId of groupIds) {
        chargeStep();
        if (
          selected.every((other) => {
            chargeStep();
            return !canEqual(groupId, other);
          })
        ) {
          selected.push(groupId);
        }
      }
      if (selected.length > maxTotal) {
        return `class ${id} violates owl:hasValue cardinality for property ${role}: requires at least ${selected.length} distinct values but allows at most ${maxTotal}`;
      }
      for (const [targetClass, maxValue] of [...qualifiedMax.entries()].sort((a, b) =>
        compareText(a[0], b[0]),
      )) {
        chargeStep();
        const inTarget: string[] = [];
        for (const groupId of groupIds) {
          chargeStep();
          if (memberTypesByGroup.get(groupId)?.has(targetClass) === true) {
            inTarget.push(groupId);
          }
        }
        if (inTarget.length === 0) continue;
        if (maxValue === 0) {
          return `class ${id} violates qualified owl:hasValue cardinality 0 on property ${role} and class ${targetClass}`;
        }
        const selectedInTarget: string[] = [];
        for (const groupId of inTarget) {
          chargeStep();
          if (
            selectedInTarget.every((other) => {
              chargeStep();
              return !canEqual(groupId, other);
            })
          ) {
            selectedInTarget.push(groupId);
          }
        }
        if (selectedInTarget.length > maxValue) {
          return `class ${id} violates qualified owl:hasValue cardinality ${maxValue} on property ${role} and class ${targetClass}: requires at least ${selectedInTarget.length} distinct values`;
        }
      }
    }
    return null;
  };
  for (const id of ids) {
    const ancestors = ancestorSets.get(id)!;
    let reason: string | null = null;
    for (const [left, right] of disjointPairs) {
      if (!(ancestors.has(left) && ancestors.has(right))) continue;
      reason =
        left === right
          ? `class ${id} is disjoint with itself via ${left}`
          : `class ${id} is a subclass of disjoint concepts ${left} and ${right}`;
      break;
    }
    if (!reason && unionConstraints.length > 0) {
      const memo = new Map<string, boolean>();
      for (const constraint of unionConstraints) {
        if (!ancestors.has(constraint.owner)) continue;
        let all = true;
        for (const member of constraint.members) {
          if (!unionConflict(id, member, new Set<string>(), memo).conflict) {
            all = false;
            break;
          }
        }
        if (all) {
          reason = `class ${id} is disjoint from every member of its union constraint on ${constraint.owner} (${constraint.members.join(', ')})`;
          break;
        }
      }
    }
    if (!reason) {
      reason = findOneOfEnumerationClassConflict(
        id,
        oneOfGroupsCompatible,
        classLevelIndividualRep,
      );
    }
    if (reason) unsatisfiableReasons.set(id, reason);
  }
  if (propertyGlobalConflictReason) {
    for (const id of ids) {
      if (!unsatisfiableReasons.has(id)) {
        unsatisfiableReasons.set(id, propertyGlobalConflictReason);
      }
    }
  }
  if (hasDataFactReasoning) {
    const finalDataFacts = collectDataPropertyFacts(ancestorSets);
    for (const id of ids) {
      if (unsatisfiableReasons.has(id)) continue;
      chargeStep();
      const exFacts = finalDataFacts.existential.get(id) ?? [];
      const univFacts = finalDataFacts.universal.get(id) ?? [];
      const hasValueFacts = finalDataFacts.hasValues.get(id) ?? [];
      const cardFacts = finalDataFacts.cardinality.get(id) ?? [];
      if (
        exFacts.length === 0 &&
        univFacts.length === 0 &&
        hasValueFacts.length === 0 &&
        cardFacts.length === 0
      ) {
        continue;
      }
      const exByProperty = new Map<string, Set<OntologyDataDatatype>>();
      const univByProperty = new Map<string, Set<OntologyDataDatatype>>();
      const hasValuesByProperty = new Map<string, NormalizedDataHasValueFact[]>();
      const cardsByProperty = new Map<string, NormalizedDataCardinalityFact[]>();
      for (const fact of exFacts) {
        chargeStep();
        const set = exByProperty.get(fact.property) ?? new Set<OntologyDataDatatype>();
        set.add(fact.datatype);
        exByProperty.set(fact.property, set);
      }
      for (const fact of univFacts) {
        chargeStep();
        const set = univByProperty.get(fact.property) ?? new Set<OntologyDataDatatype>();
        set.add(fact.datatype);
        univByProperty.set(fact.property, set);
      }
      for (const fact of hasValueFacts) {
        chargeStep();
        const entries = hasValuesByProperty.get(fact.property) ?? [];
        entries.push(fact);
        hasValuesByProperty.set(fact.property, entries);
      }
      for (const fact of cardFacts) {
        chargeStep();
        const entries = cardsByProperty.get(fact.property) ?? [];
        entries.push(fact);
        cardsByProperty.set(fact.property, entries);
      }
      const properties = [
        ...new Set([
          ...exByProperty.keys(),
          ...univByProperty.keys(),
          ...hasValuesByProperty.keys(),
          ...cardsByProperty.keys(),
        ]),
      ].sort((left, right) => {
        chargeStep();
        return compareText(left, right);
      });
      let reason: string | null = null;
      for (const property of properties) {
        chargeStep();
        const ranges = dataPropertyEffectiveRangeConstraints.get(property) ?? [];
        const universals = [...(univByProperty.get(property) ?? new Set())].sort(compareText);
        const constraints = [...new Set([...ranges, ...universals])].sort(compareText);
        const constraintIntersection =
          constraints.length > 0 ? ontologyDatatypeIntersection(constraints) : null;
        const rangeEmpty = constraints.length > 0 && constraintIntersection === null;
        const hasValuesForProperty = hasValuesByProperty.get(property) ?? [];
        const exDatatypes = [...(exByProperty.get(property) ?? new Set())].sort(compareText);
        const cards = cardsByProperty.get(property) ?? [];
        for (const fact of hasValuesForProperty) {
          chargeStep();
          for (const constraint of constraints) {
            chargeStep();
            if (!ontologyLiteralSatisfiesDatatype(fact.literal, constraint)) {
              reason = `class ${id} has a data value for property ${property} incompatible with its range/universal constraints`;
              break;
            }
          }
          if (reason) break;
        }
        if (reason) break;
        for (const datatype of exDatatypes) {
          chargeStep();
          if (ontologyDatatypeIntersection([datatype, ...constraints]) === null) {
            reason = `class ${id} requires a ${datatype} value for data property ${property} incompatible with its range/universal constraints`;
            break;
          }
        }
        if (reason) break;
        let minTotalNumeric = 0;
        let maxTotal =
          dataPropertyEffectiveFunctional.get(property) === true
            ? 1
            : Number.POSITIVE_INFINITY;
        const qualifiedMinByDatatype = new Map<OntologyDataDatatype, number>();
        const qualifiedMaxByDatatype = new Map<OntologyDataDatatype, number>();
        for (const card of cards) {
          chargeStep();
          if (card.kind === 'min' || card.kind === 'exact') {
            minTotalNumeric = Math.max(minTotalNumeric, card.value);
            if (card.datatype !== undefined && card.value > 0) {
              qualifiedMinByDatatype.set(
                card.datatype,
                Math.max(qualifiedMinByDatatype.get(card.datatype) ?? 0, card.value),
              );
            }
          }
          if (card.kind === 'max' || card.kind === 'exact') {
            if (card.datatype === undefined) {
              maxTotal = Math.min(maxTotal, card.value);
            } else {
              qualifiedMaxByDatatype.set(
                card.datatype,
                Math.min(
                  qualifiedMaxByDatatype.get(card.datatype) ?? Number.POSITIVE_INFINITY,
                  card.value,
                ),
              );
            }
          }
        }
        if (minTotalNumeric > 0 && rangeEmpty) {
          reason = `class ${id} requires a data value for property ${property} but its range/universal constraints are incompatible`;
          break;
        }
        const valueGroups = new Map<string, OntologyDataLiteral[]>();
        for (const fact of hasValuesForProperty) {
          chargeStep();
          const key = ontologyDataLiteralValueKey(fact.literal);
          const list = valueGroups.get(key) ?? [];
          list.push(fact.literal);
          valueGroups.set(key, list);
        }
        const groupSatisfies = (
          literals: readonly OntologyDataLiteral[],
          datatype: OntologyDataDatatype,
        ): boolean =>
          literals.some((literal) => ontologyLiteralSatisfiesDatatype(literal, datatype));
        let numericGroupCount = 0;
        let integerGroupCount = 0;
        let stringGroupCount = 0;
        let booleanGroupCount = 0;
        for (const literals of valueGroups.values()) {
          chargeStep();
          const family = ontologyLiteralFamily(literals[0]!);
          if (family === 'numeric') {
            numericGroupCount += 1;
            if (groupSatisfies(literals, XSD_INTEGER_DATATYPE)) integerGroupCount += 1;
          } else if (family === 'string') {
            stringGroupCount += 1;
          } else {
            booleanGroupCount += 1;
          }
        }
        let reqInt = qualifiedMinByDatatype.get(XSD_INTEGER_DATATYPE) ?? 0;
        let reqDec = qualifiedMinByDatatype.get(XSD_DECIMAL_DATATYPE) ?? 0;
        let reqStr = qualifiedMinByDatatype.get(XSD_STRING_DATATYPE) ?? 0;
        let reqBool = qualifiedMinByDatatype.get(XSD_BOOLEAN_DATATYPE) ?? 0;
        for (const datatype of exDatatypes) {
          chargeStep();
          if (datatype === XSD_INTEGER_DATATYPE) reqInt = Math.max(reqInt, 1);
          else if (datatype === XSD_DECIMAL_DATATYPE) reqDec = Math.max(reqDec, 1);
          else if (datatype === XSD_STRING_DATATYPE) reqStr = Math.max(reqStr, 1);
          else if (datatype === XSD_BOOLEAN_DATATYPE) reqBool = Math.max(reqBool, 1);
        }
        const integerDeficit = Math.max(0, reqInt - integerGroupCount);
        const decimalDeficit = Math.max(0, reqDec - numericGroupCount);
        const numericLower =
          numericGroupCount + Math.max(integerDeficit, decimalDeficit);
        const stringLower = Math.max(stringGroupCount, reqStr);
        const booleanLower = Math.max(booleanGroupCount, reqBool);
        const lowerBound = Math.max(
          minTotalNumeric,
          numericLower + stringLower + booleanLower,
        );
        if (lowerBound > maxTotal) {
          reason = `class ${id} violates max data cardinality for property ${property}: requires at least ${lowerBound} but allows at most ${maxTotal}`;
          break;
        }
        const allValuesIn = (datatype: OntologyDataDatatype): boolean =>
          constraints.length > 0 &&
          constraintIntersection !== null &&
          ontologyDatatypeSubtype(constraintIntersection, datatype);
        const familyCaps: Record<'numeric' | 'string' | 'boolean', number> = {
          numeric: Number.POSITIVE_INFINITY,
          string: Number.POSITIVE_INFINITY,
          boolean: Number.POSITIVE_INFINITY,
        };
        if (constraints.length > 0) {
          if (constraintIntersection === null) {
            familyCaps.numeric = 0;
            familyCaps.string = 0;
            familyCaps.boolean = 0;
          } else {
            const forcedFamily = ontologyDatatypeFamily(constraintIntersection);
            if (forcedFamily === 'numeric') {
              familyCaps.string = 0;
              familyCaps.boolean = 0;
            } else if (forcedFamily === 'string') {
              familyCaps.numeric = 0;
              familyCaps.boolean = 0;
            } else {
              familyCaps.numeric = 0;
              familyCaps.string = 0;
            }
          }
        }
        const decimalMax = qualifiedMaxByDatatype.get(XSD_DECIMAL_DATATYPE);
        if (decimalMax !== undefined) {
          familyCaps.numeric = Math.min(familyCaps.numeric, decimalMax);
        }
        if (allValuesIn(XSD_INTEGER_DATATYPE)) {
          const integerMax = qualifiedMaxByDatatype.get(XSD_INTEGER_DATATYPE);
          if (integerMax !== undefined) {
            familyCaps.numeric = Math.min(familyCaps.numeric, integerMax);
          }
        }
        const stringMax = qualifiedMaxByDatatype.get(XSD_STRING_DATATYPE);
        if (stringMax !== undefined) {
          familyCaps.string = Math.min(familyCaps.string, stringMax);
        }
        const booleanMax = qualifiedMaxByDatatype.get(XSD_BOOLEAN_DATATYPE);
        if (booleanMax !== undefined) {
          familyCaps.boolean = Math.min(familyCaps.boolean, booleanMax);
        }
        const combinedCap =
          familyCaps.numeric + familyCaps.string + familyCaps.boolean;
        if (Number.isFinite(combinedCap) && lowerBound > combinedCap) {
          reason = `class ${id} violates combined qualified max data cardinality for property ${property}: requires at least ${lowerBound} but allows at most ${combinedCap}`;
          break;
        }
        const qualifiedLowerFor = (datatype: OntologyDataDatatype): number => {
          let value: number;
          if (datatype === XSD_INTEGER_DATATYPE) {
            value = Math.max(integerGroupCount, reqInt);
          } else if (datatype === XSD_DECIMAL_DATATYPE) {
            value = numericLower;
          } else if (datatype === XSD_STRING_DATATYPE) {
            value = stringLower;
          } else {
            value = booleanLower;
          }
          if (allValuesIn(datatype)) value = Math.max(value, lowerBound);
          return value;
        };
        for (const [datatype, maxValue] of [...qualifiedMaxByDatatype.entries()].sort(
          (left, right) => compareText(left[0], right[0]),
        )) {
          chargeStep();
          const lowerQualified = qualifiedLowerFor(datatype);
          if (lowerQualified > maxValue) {
            reason = `class ${id} violates qualified max data cardinality for property ${property} and datatype ${datatype}: requires at least ${lowerQualified} but allows at most ${maxValue}`;
            break;
          }
        }
        if (reason) break;
      }
      if (reason) unsatisfiableReasons.set(id, reason);
    }
  }
  if (hasFactReasoning) {
    const finalFacts = collectPropertyFacts(ancestorSets);
    const emptyObjectFacts: Array<{ property: string; target: string }> = [];
    const emptySelfRoles = new Set<string>();
    const emptyCardFacts: NormalizedCardinalityFact[] = [];
    const emptyHasValueFacts: Array<{ role: string; individual: string }> = [];
    let nextFactCacheId = 1;
    const factCacheIds = new WeakMap<object, number>();
    const factIdentity = (value: object): number => {
      let id = factCacheIds.get(value);
      if (id === undefined) {
        id = nextFactCacheId;
        nextFactCacheId += 1;
        factCacheIds.set(value, id);
      }
      return id;
    };
    const cachedSubjectPrefix = '__SUBJECT_CLASS__';
    const factResultCache = new Map<string, string | null>();
    let cachedUnsatSize = unsatisfiableReasons.size;
    let propertyChanged = true;
    while (propertyChanged) {
      propertyChanged = false;
      if (unsatisfiableReasons.size !== cachedUnsatSize) {
        cachedUnsatSize = unsatisfiableReasons.size;
        factResultCache.clear();
      }
      for (const id of ids) {
        if (unsatisfiableReasons.has(id)) continue;
        const existentialFacts = finalFacts.existential.get(id) ?? emptyObjectFacts;
        const selfRoles = finalFacts.selfRoles.get(id) ?? emptySelfRoles;
        const cardinalityFactsForClass =
          finalFacts.cardinalityFacts.get(id) ?? emptyCardFacts;
        const objectHasValueFacts =
          finalFacts.objectHasValues.get(id) ?? emptyHasValueFacts;
        const universalFacts = finalFacts.universal.get(id) ?? emptyObjectFacts;
        if (
          existentialFacts.length === 0 &&
          selfRoles.size === 0 &&
          cardinalityFactsForClass.length === 0 &&
          objectHasValueFacts.length === 0
        ) {
          continue;
        }
        const factCacheKey = `${factIdentity(existentialFacts)}:${factIdentity(universalFacts)}:${factIdentity(cardinalityFactsForClass)}:${factIdentity(selfRoles)}:${factIdentity(objectHasValueFacts)}`;
        if (factResultCache.has(factCacheKey)) {
          const cachedReason = factResultCache.get(factCacheKey)!;
          if (cachedReason === null) continue;
          unsatisfiableReasons.set(
            id,
            cachedReason.startsWith(cachedSubjectPrefix)
              ? `class ${id}${cachedReason.slice(cachedSubjectPrefix.length)}`
              : cachedReason,
          );
          propertyChanged = true;
          continue;
        }
        const universalByProperty = new Map<string, string[]>();
        for (const fact of universalFacts) {
          const targets = universalByProperty.get(fact.property) ?? [];
          if (!targets.includes(fact.target)) targets.push(fact.target);
          universalByProperty.set(fact.property, targets);
        }
        let reason: string | null = null;
        const targetConflict = (target: string): boolean =>
          unsatisfiableReasons.has(target) ||
          baseConflictWith(ancestorSets, target, target) ||
          unionConflict(target, target, new Set<string>(), new Map<string, boolean>()).conflict;
        const targetsConflict = (targets: string[]): boolean =>
          targets.some((target) => targetConflict(target)) ||
          targets.some((left, index) =>
            targets
              .slice(index + 1)
              .some(
                (right) =>
                  baseConflictWith(ancestorSets, left, right) ||
                  unionConflict(left, right, new Set<string>(), new Map<string, boolean>()).conflict,
              ),
          );
        const classesIncompatible = (left: string, right: string): boolean => {
          if (left === right) return false;
          if (unsatisfiableReasons.has(left) || unsatisfiableReasons.has(right)) return true;
          return (
            baseConflictWith(ancestorSets, left, right) ||
            unionConflict(left, right, new Set<string>(), new Map<string, boolean>()).conflict
          );
        };
        if (selfRoles.size > 0) {
          const sortedSelfRoles = [...selfRoles].sort(compareText);
          for (const role of sortedSelfRoles) {
            chargeStep();
            if (emptyRoles.has(role)) {
              reason = `class ${id} has owl:hasSelf on empty property role ${roleDisplayName(role)}`;
              break;
            }
            const roleChars = effectiveRoleCharacteristics.get(role);
            if (roleChars?.has('asymmetric') || roleChars?.has('irreflexive')) {
              reason = `class ${id} has owl:hasSelf on asymmetric/irreflexive property role ${roleDisplayName(role)}`;
              break;
            }
          }
          if (!reason) {
            for (const role of sortedSelfRoles) {
              const neighbors = disjointAdjacency.get(role);
              if (!neighbors) continue;
              for (const neighbor of [...neighbors].sort(compareText)) {
                chargeStep();
                if (selfRoles.has(neighbor)) {
                  reason = `class ${id} has owl:hasSelf on disjoint property roles ${roleDisplayName(role)} and ${roleDisplayName(neighbor)}`;
                  break;
                }
              }
              if (reason) break;
            }
          }
        }
        if (!reason && objectHasValueFacts.length > 0) {
          const byRole = new Map<string, Set<string>>();
          for (const fact of objectHasValueFacts) {
            chargeStep();
            if (emptyRoles.has(fact.role)) {
              reason = `class ${id} has owl:hasValue on empty property role ${roleDisplayName(fact.role)}`;
              break;
            }
            const groups = byRole.get(fact.role) ?? new Set<string>();
            groups.add(classLevelIndividualRep(fact.individual));
            byRole.set(fact.role, groups);
          }
          if (!reason) {
            for (const role of [...byRole.keys()].sort(compareText)) {
              chargeStep();
              const roleCards = cardinalityFactsForClass.filter((fact) => fact.role === role);
              const constraints = [
                ...new Set([
                  ...(roleEffectiveRanges.get(role) ?? []),
                  ...(universalByProperty.get(role) ?? []),
                ]),
              ].sort(compareText);
              if (targetsConflict(constraints)) {
                reason = `class ${id} has owl:hasValue on property ${role} with incompatible range/universal constraints (${constraints.join(', ')})`;
                break;
              }
              let maxTotal = effectiveRoleCharacteristics.get(role)?.has('functional')
                ? 1
                : Number.POSITIVE_INFINITY;
              const qualifiedMax = new Map<string, number>();
              for (const card of roleCards) {
                chargeStep();
                if (card.kind !== 'max' && card.kind !== 'exact') continue;
                if (card.target === undefined) {
                  maxTotal = Math.min(maxTotal, card.value);
                } else {
                  qualifiedMax.set(
                    card.target,
                    Math.min(
                      qualifiedMax.get(card.target) ?? Number.POSITIVE_INFINITY,
                      card.value,
                    ),
                  );
                }
              }
              const groupIds = [...(byRole.get(role) ?? new Set<string>())].sort(compareText);
              const memberTypesByGroup = new Map<string, Set<string>>();
              for (const groupId of groupIds) {
                chargeStep();
                const types = new Set<string>();
                for (const memberId of individualById.keys()) {
                  chargeStep();
                  if (classLevelIndividualRep(memberId) !== groupId) continue;
                  for (const type of classLevelIndividualInferredTypes.get(memberId) ?? []) {
                    types.add(type);
                    chargeStep();
                    for (const constraint of constraints) {
                      if (classesIncompatible(type, constraint)) {
                        reason = `class ${id} has owl:hasValue on property ${role} targeting an individual whose class ${type} is incompatible with constraint ${constraint}`;
                        break;
                      }
                    }
                    if (reason) break;
                  }
                  if (reason) break;
                }
                if (reason) break;
                memberTypesByGroup.set(groupId, types);
              }
              if (reason) break;
              const canEqual = (left: string, right: string): boolean => {
                if (classLevelExplicitDifferent.has(pairKey(left, right))) return false;
                const leftTypes = memberTypesByGroup.get(left) ?? new Set<string>();
                const rightTypes = memberTypesByGroup.get(right) ?? new Set<string>();
                for (const leftType of leftTypes) {
                  for (const rightType of rightTypes) {
                    chargeStep();
                    if (classesIncompatible(leftType, rightType)) return false;
                  }
                }
                return true;
              };
              const selected: string[] = [];
              for (const groupId of groupIds) {
                chargeStep();
                if (
                  selected.every((other) => {
                    chargeStep();
                    return !canEqual(groupId, other);
                  })
                ) {
                  selected.push(groupId);
                }
              }
              if (selected.length > maxTotal) {
                reason = `class ${id} violates owl:hasValue cardinality for property ${role}: requires at least ${selected.length} distinct values but allows at most ${maxTotal}`;
                break;
              }
              for (const [targetClass, maxValue] of [...qualifiedMax.entries()].sort((a, b) =>
                compareText(a[0], b[0]),
              )) {
                chargeStep();
                const inTarget: string[] = [];
                for (const groupId of groupIds) {
                  chargeStep();
                  if (memberTypesByGroup.get(groupId)?.has(targetClass) === true) {
                    inTarget.push(groupId);
                  }
                }
                if (inTarget.length === 0) continue;
                if (maxValue === 0) {
                  reason = `class ${id} violates qualified owl:hasValue cardinality 0 on property ${role} and class ${targetClass}`;
                  break;
                }
                const selectedInTarget: string[] = [];
                for (const groupId of inTarget) {
                  chargeStep();
                  if (
                    selectedInTarget.every((other) => {
                      chargeStep();
                      return !canEqual(groupId, other);
                    })
                  ) {
                    selectedInTarget.push(groupId);
                  }
                }
                if (selectedInTarget.length > maxValue) {
                  reason = `class ${id} violates qualified owl:hasValue cardinality ${maxValue} on property ${role} and class ${targetClass}: requires at least ${selectedInTarget.length} distinct values`;
                  break;
                }
              }
              if (reason) break;
            }
          }
        }
        if (!reason) {
          for (const existential of existentialFacts) {
            chargeStep();
            if (emptyRoles.has(existential.property)) {
              reason = `class ${id} has an existential restriction on empty property role ${roleDisplayName(existential.property)}`;
              break;
            }
            const targets = [
              ...new Set([
                existential.target,
                ...(roleEffectiveRanges.get(existential.property) ?? []),
                ...(universalByProperty.get(existential.property) ?? []),
              ]),
            ].sort(compareText);
            if (targetsConflict(targets)) {
              reason = `class ${id} has incompatible property restriction/range targets for property ${existential.property} (${targets.join(', ')})`;
              break;
            }
          }
        }
        if (!reason && existentialFacts.length > 0) {
          // Functional property roles share one witness across every
          // existential restriction of the same class/role, so all targets
          // plus ranges/universal restrictions must be jointly compatible.
          const targetsByRole = new Map<string, Set<string>>();
          for (const existential of existentialFacts) {
            if (!effectiveRoleCharacteristics.get(existential.property)?.has('functional')) continue;
            const roleTargets = targetsByRole.get(existential.property) ?? new Set<string>();
            roleTargets.add(existential.target);
            targetsByRole.set(existential.property, roleTargets);
          }
          for (const [role, roleTargets] of [...targetsByRole.entries()].sort((left, right) =>
            compareText(left[0], right[0]),
          )) {
            chargeStep();
            for (const target of roleEffectiveRanges.get(role) ?? []) roleTargets.add(target);
            for (const target of universalByProperty.get(role) ?? []) roleTargets.add(target);
            const combined = [...roleTargets].sort(compareText);
            if (targetsConflict(combined)) {
              reason = `class ${id} has incompatible functional property targets for property ${role} (${combined.join(', ')})`;
              break;
            }
          }
        }
        if (!reason && (cardinalityFactsForClass.length > 0 || selfRoles.size > 0)) {
          const cardsByRole = new Map<string, typeof cardinalityFactsForClass>();
          for (const fact of cardinalityFactsForClass) {
            const entries = cardsByRole.get(fact.role) ?? [];
            entries.push(fact);
            cardsByRole.set(fact.role, entries);
          }
          const existentialByRole = new Map<string, Set<string>>();
          for (const fact of existentialFacts) {
            const targets = existentialByRole.get(fact.property) ?? new Set<string>();
            targets.add(fact.target);
            existentialByRole.set(fact.property, targets);
          }
          const rolesToCheck = [
            ...new Set([
              ...cardsByRole.keys(),
              ...existentialByRole.keys(),
              ...selfRoles,
            ]),
          ].sort(compareText);
          const isSubclassClass = (child: string, parent: string): boolean =>
            ancestorSets.get(child)?.has(parent) ?? false;
          for (const role of rolesToCheck) {
            chargeStep();
            const cards = cardsByRole.get(role) ?? [];
            const exTargets = [...(existentialByRole.get(role) ?? [])].sort(compareText);
            const universals = [...new Set(universalByProperty.get(role) ?? [])].sort(compareText);
            const ranges = roleEffectiveRanges.get(role) ?? [];
            const roleChars = effectiveRoleCharacteristics.get(role);
            const greedyDistinctCount = (fillers: string[]): number => {
              const selected: string[] = [];
              for (const filler of [...new Set(fillers)].sort(compareText)) {
                chargeStep();
                if (selected.every((other) => classesIncompatible(filler, other))) {
                  selected.push(filler);
                }
              }
              return selected.length;
            };
            let totalMinNumeric = 0;
            let maxTotal = roleChars?.has('functional') ? 1 : Number.POSITIVE_INFINITY;
            const qualifiedMin: Array<{ target: string; value: number }> = [];
            const qualifiedMax: Array<{ target: string; value: number }> = [];
            for (const fact of cards) {
              if (fact.kind === 'min' || fact.kind === 'exact') {
                totalMinNumeric = Math.max(totalMinNumeric, fact.value);
                if (fact.target !== undefined && fact.value > 0) {
                  qualifiedMin.push({ target: fact.target, value: fact.value });
                }
              }
              if (fact.kind === 'max' || fact.kind === 'exact') {
                if (fact.target === undefined) {
                  maxTotal = Math.min(maxTotal, fact.value);
                } else {
                  qualifiedMax.push({ target: fact.target, value: fact.value });
                }
              }
            }
            const forcedTotal = greedyDistinctCount(exTargets);
            const allValuesIn = (target: string): boolean =>
              ranges.some((entry) => isSubclassClass(entry, target)) ||
              universals.some((entry) => isSubclassClass(entry, target));
            const forcedQualified = (target: string): number =>
              allValuesIn(target)
                ? forcedTotal
                : greedyDistinctCount(exTargets.filter((entry) => isSubclassClass(entry, target)));
            if (totalMinNumeric > 0 && emptyRoles.has(role)) {
              reason = `class ${id} has a positive cardinality restriction on empty property role ${roleDisplayName(role)}`;
              break;
            }
            if (totalMinNumeric > 0 || forcedTotal > 0) {
              const constraintClasses = [...new Set([...ranges, ...universals])].sort(compareText);
              if (constraintClasses.length > 0 && targetsConflict(constraintClasses)) {
                reason = `class ${id} requires a property value incompatible with role constraints for property ${role} (${constraintClasses.join(', ')})`;
                break;
              }
            }
            if (totalMinNumeric > maxTotal) {
              reason = `class ${id} violates max cardinality for property ${role}: requires at least ${totalMinNumeric} but allows at most ${maxTotal}`;
              break;
            }
            if (forcedTotal > maxTotal) {
              reason = `class ${id} violates max cardinality for property ${role}: disjoint witnesses require at least ${forcedTotal} but allow at most ${maxTotal}`;
              break;
            }
            for (const maxFact of qualifiedMax) {
              let lowerQualified = forcedQualified(maxFact.target);
              for (const minFact of qualifiedMin) {
                if (
                  minFact.value > 0 &&
                  isSubclassClass(minFact.target, maxFact.target)
                ) {
                  lowerQualified = Math.max(lowerQualified, minFact.value);
                }
              }
              if (allValuesIn(maxFact.target)) {
                lowerQualified = Math.max(lowerQualified, totalMinNumeric);
              }
              if (lowerQualified > maxFact.value) {
                reason = `class ${id} violates qualified max cardinality for property ${role} and class ${maxFact.target}: requires at least ${lowerQualified} but allows at most ${maxFact.value}`;
                break;
              }
            }
            if (reason) break;
          }
        }
        if (reason) {
          unsatisfiableReasons.set(id, reason);
          propertyChanged = true;
          const subjectPrefix = `class ${id}`;
          if (reason.startsWith(subjectPrefix)) {
            factResultCache.set(
              factCacheKey,
              `${cachedSubjectPrefix}${reason.slice(subjectPrefix.length)}`,
            );
          }
        } else {
          factResultCache.set(factCacheKey, null);
        }
      }
    }
  }
  let unsatisfiableClasses = [...unsatisfiableReasons.keys()].sort(compareText);

  const areDisjoint = (left: string, right: string): boolean => {
    if (!known.has(left) || !known.has(right)) return false;
    if (left === right) return unsatisfiableReasons.has(left);
    if (unsatisfiableReasons.has(left) || unsatisfiableReasons.has(right)) return true;
    if (baseConflict(left, right)) return true;
    return unionConflict(left, right, new Set<string>(), new Map<string, boolean>()).conflict;
  };
  const incompatibility = (left: string, right: string): OntologyIncompatibility => {
    if (!known.has(left) || !known.has(right)) return { conflict: false, via_union: false };
    if (left === right) {
      return { conflict: unsatisfiableReasons.has(left), via_union: false };
    }
    if (baseConflict(left, right)) return { conflict: true, via_union: false };
    if (unsatisfiableReasons.has(left) || unsatisfiableReasons.has(right)) {
      return { conflict: true, via_union: false };
    }
    return unionConflict(left, right, new Set<string>(), new Map<string, boolean>());
  };

  let finalIndividualTypeClosures: Map<string, Set<string>> | null = null;
  let finalIndividualGroupInfo: {
    repById: Map<string, string>;
    explicitDifferent: Set<string>;
  } | null = null;
  if (supportsIndividuals && individualById.size > 0) {
    const failIndividual = (message: string): never => {
      throw new OntologyNormalizationError('OWL_INDIVIDUAL_INCONSISTENT', message);
    };
    const individualIdsList = [...individualById.keys()].sort(compareText);
    const individualFind = new UnionFind();
    for (const [left, right] of normalizedIndividualSameAs) {
      chargeStep();
      individualFind.union(left, right);
    }
    const differentAdjacency = new Map<string, Set<string>>();
    for (const [left, right] of normalizedIndividualDifferentFrom) {
      chargeStep();
      const leftSet = differentAdjacency.get(left) ?? new Set<string>();
      leftSet.add(right);
      differentAdjacency.set(left, leftSet);
      const rightSet = differentAdjacency.get(right) ?? new Set<string>();
      rightSet.add(left);
      differentAdjacency.set(right, rightSet);
    }
    const assertIndividualFindConsistent = (): void => {
      for (const [left, right] of normalizedIndividualDifferentFrom) {
        chargeStep();
        if (individualFind.find(left) === individualFind.find(right)) {
          failIndividual(`Individual ${left} is both sameAs and differentFrom ${right}.`);
        }
      }
    };
    assertIndividualFindConsistent();
    const membersByRep = new Map<string, string[]>();
    const rebuildMembers = (): void => {
      membersByRep.clear();
      for (const id of individualIdsList) {
        chargeStep();
        const rep = individualFind.find(id);
        const members = membersByRep.get(rep) ?? [];
        members.push(id);
        membersByRep.set(rep, members);
      }
    };
    rebuildMembers();
    const groupsExplicitlyDifferent = (left: string, right: string): boolean => {
      if (left === right) return false;
      const leftMembers = membersByRep.get(left) ?? [left];
      const rightMembers = membersByRep.get(right) ?? [right];
      for (const leftMember of leftMembers) {
        const neighbors = differentAdjacency.get(leftMember);
        if (!neighbors) continue;
        for (const rightMember of rightMembers) {
          chargeStep();
          if (neighbors.has(rightMember)) return true;
        }
      }
      return false;
    };
    const mergeIndividualGroups = (left: string, right: string): boolean => {
      const leftRep = individualFind.find(left);
      const rightRep = individualFind.find(right);
      if (leftRep === rightRep) return false;
      if (groupsExplicitlyDifferent(leftRep, rightRep)) {
        failIndividual(`Key/cardinality axioms require merging individuals that are declared different (${leftRep}, ${rightRep}).`);
      }
      individualFind.union(leftRep, rightRep);
      const mergedRep = individualFind.find(leftRep);
      const mergedMembers = [
        ...(membersByRep.get(leftRep) ?? [leftRep]),
        ...(membersByRep.get(rightRep) ?? [rightRep]),
      ];
      membersByRep.delete(leftRep);
      membersByRep.delete(rightRep);
      membersByRep.set(mergedRep, mergedRep === leftRep || mergedRep === rightRep
        ? mergedMembers
        : mergedMembers);
      // Rebuild for deterministic grouping after any union.
      rebuildMembers();
      assertIndividualFindConsistent();
      return true;
    };
    const baseAssertedTypes = new Map<string, Set<string>>();
    for (const id of individualIdsList) {
      chargeStep();
      baseAssertedTypes.set(id, new Set(individualById.get(id)!.types));
    }
    const baseObjectAssertionsByRole = normalizedObjectAssertions.map((assertion) => {
      chargeStep();
      return {
        subject: assertion.subject,
        role: propertyGroupKeyOf.get(assertion.property)!,
        object: assertion.object,
      };
    });
    if (
      baseObjectAssertionsByRole.some((assertion) => {
        chargeStep();
        return assertion.role === undefined;
      })
    ) {
      failIndividual('Object assertion references an unmapped object property role.');
    }
    const baseDataAssertionsTyped = normalizedDataAssertions.map((assertion) => {
      chargeStep();
      return {
        subject: assertion.subject,
        property: assertion.property,
        literal: {
          value: assertion.value,
          datatype: assertion.datatype as OntologyDataDatatype,
        } satisfies OntologyDataLiteral,
      };
    });
    const objectUniversalByOwner = new Map<string, Array<{ role: string; target: string }>>();
    for (const fact of restrictionFacts) {
      chargeStep();
      if (fact.quantifier !== 'all') continue;
      const entries = objectUniversalByOwner.get(fact.owner) ?? [];
      entries.push({ role: fact.property, target: fact.target });
      objectUniversalByOwner.set(fact.owner, entries);
    }
    const hasSelfByOwner = new Map<string, string[]>();
    for (const fact of hasSelfAxioms) {
      chargeStep();
      const entries = hasSelfByOwner.get(fact.owner) ?? [];
      entries.push(fact.role);
      hasSelfByOwner.set(fact.owner, entries);
    }
    const objectHasValueByOwner = new Map<
      string,
      Array<{ role: string; individual: string }>
    >();
    for (const fact of objectHasValueAxioms) {
      chargeStep();
      const entries = objectHasValueByOwner.get(fact.owner) ?? [];
      entries.push({ role: fact.role, individual: fact.individual });
      objectHasValueByOwner.set(fact.owner, entries);
    }
    const objectCardinalityByOwner = new Map<
      string,
      Array<{ role: string; kind: 'min' | 'max' | 'exact'; value: number; target?: string }>
    >();
    for (const fact of cardinalityAxioms) {
      chargeStep();
      const entries = objectCardinalityByOwner.get(fact.owner) ?? [];
      for (const expanded of expandObjectCardinalityFact(
        fact.role,
        fact.kind,
        fact.value,
        fact.target,
      )) {
        entries.push(expanded);
      }
      objectCardinalityByOwner.set(fact.owner, entries);
    }
    const objectExistentialByOwner = new Map<
      string,
      Array<{ role: string; target: string }>
    >();
    const pushObjectExistential = (
      owner: string,
      role: string,
      target: string,
    ): void => {
      const entries = objectExistentialByOwner.get(owner) ?? [];
      if (
        !entries.some((entry) => {
          chargeStep();
          return entry.role === role && entry.target === target;
        })
      ) {
        entries.push({ role, target });
      }
      objectExistentialByOwner.set(owner, entries);
    };
    for (const fact of restrictionFacts) {
      chargeStep();
      if (fact.quantifier !== 'some') continue;
      pushObjectExistential(fact.owner, fact.property, fact.target);
    }
    for (const fact of cardinalityAxioms) {
      chargeStep();
      if (
        (fact.kind === 'min' || fact.kind === 'exact') &&
        fact.value > 0 &&
        fact.target !== undefined
      ) {
        pushObjectExistential(fact.owner, fact.role, fact.target);
      }
    }
    const dataExistentialByOwner = new Map<
      string,
      Array<{ property: string; datatype: OntologyDataDatatype; minCount: number }>
    >();
    const pushDataExistential = (
      owner: string,
      property: string,
      datatype: OntologyDataDatatype,
      minCount: number,
    ): void => {
      const entries = dataExistentialByOwner.get(owner) ?? [];
      const existing = entries.find((entry) => {
        chargeStep();
        return entry.property === property && entry.datatype === datatype;
      });
      if (existing) {
        existing.minCount = Math.max(existing.minCount, minCount);
      } else {
        entries.push({ property, datatype, minCount });
      }
      dataExistentialByOwner.set(owner, entries);
    };
    for (const fact of dataRestrictionFacts) {
      chargeStep();
      if (fact.quantifier !== 'some') continue;
      pushDataExistential(fact.owner, fact.property, fact.datatype, 1);
    }
    for (const fact of dataCardinalityAxioms) {
      chargeStep();
      if (
        (fact.kind === 'min' || fact.kind === 'exact') &&
        fact.value > 0 &&
        fact.datatype !== undefined
      ) {
        pushDataExistential(fact.owner, fact.property, fact.datatype, fact.value);
      }
    }
    const directDataUniversalFactsByOwner = new Map<
      string,
      Array<{ property: string; datatype: OntologyDataDatatype }>
    >();
    {
      const byOwner = new Map<
        string,
        Map<string, { property: string; datatype: OntologyDataDatatype }>
      >();
      for (const fact of dataRestrictionFacts) {
        chargeStep();
        if (fact.quantifier !== 'all') continue;
        let ownerMap = byOwner.get(fact.owner);
        if (!ownerMap) {
          ownerMap = new Map();
          byOwner.set(fact.owner, ownerMap);
        }
        for (const propagated of
          dataPropertySubPropertiesOf.get(fact.property) ?? [fact.property]) {
          const key = JSON.stringify([propagated, fact.datatype]);
          if (!ownerMap.has(key)) {
            ownerMap.set(key, { property: propagated, datatype: fact.datatype });
          }
        }
      }
      for (const [owner, factMap] of byOwner) {
        directDataUniversalFactsByOwner.set(
          owner,
          [...factMap.values()].sort(
            (left, right) =>
              compareText(left.property, right.property) ||
              compareText(left.datatype, right.datatype),
          ),
        );
      }
    }
    const dataUniversalOwnerList = [...directDataUniversalFactsByOwner.keys()].sort(
      compareText,
    );
    const dataHasValueByOwner = new Map<
      string,
      Array<{ property: string; literal: OntologyDataLiteral }>
    >();
    for (const fact of dataHasValueAxioms) {
      chargeStep();
      const entries = dataHasValueByOwner.get(fact.owner) ?? [];
      entries.push({ property: fact.property, literal: fact.literal });
      dataHasValueByOwner.set(fact.owner, entries);
    }
    const dataCardinalityByOwner = new Map<
      string,
      Array<{
        property: string;
        kind: 'min' | 'max' | 'exact';
        value: number;
        datatype?: OntologyDataDatatype;
      }>
    >();
    for (const fact of dataCardinalityAxioms) {
      chargeStep();
      const entries = dataCardinalityByOwner.get(fact.owner) ?? [];
      for (const expanded of expandDataCardinalityFact(
        fact.property,
        fact.kind,
        fact.value,
        fact.datatype,
      )) {
        entries.push(expanded);
      }
      dataCardinalityByOwner.set(fact.owner, entries);
    }
    const oneOfEquivalenceByOwner = new Map<string, string[][]>();
    const oneOfConstraintByOwner = new Map<string, string[][]>();
    const pushOneOf = (
      map: Map<string, string[][]>,
      owner: string,
      individuals: string[],
    ): void => {
      const entries = map.get(owner) ?? [];
      const canonical = [...new Set(individuals)].sort(compareText);
      for (const individual of canonical) {
        chargeStep();
        void individual;
      }
      const key = canonical.join('\u0000');
      if (
        !entries.some((entry) => {
          chargeStep();
          return entry.join('\u0000') === key;
        })
      ) {
        entries.push(canonical);
      }
      map.set(owner, entries);
    };
    for (const entry of normalizedExpressionEquivalences) {
      chargeStep();
      if (entry.expression.type !== 'oneOf') continue;
      pushOneOf(oneOfEquivalenceByOwner, entry.class_id, entry.expression.individuals);
      pushOneOf(oneOfConstraintByOwner, entry.class_id, entry.expression.individuals);
    }
    for (const entry of normalizedSubclassExpressions) {
      chargeStep();
      if (entry.expression.type !== 'oneOf') continue;
      pushOneOf(oneOfConstraintByOwner, entry.class_id, entry.expression.individuals);
    }
    const objectUniversalOwnerList = [
      ...directUniversalFactsByOwner.keys(),
    ].sort(compareText);
    const objectUniversalTargetsByOwnerSignatureCache = new Map<
      string,
      Map<string, Set<string>>
    >();
    const dataUniversalDatatypesByOwnerSignatureCache = new Map<
      string,
      Map<string, Set<OntologyDataDatatype>>
    >();
    const universalTargetsStringByOwnerSignatureCache = new Map<
      string,
      Map<string, string[]>
    >();
    const dataUniversalFactsByPropertyByOwnerSignatureCache = new Map<
      string,
      Map<string, Array<{ property: string; datatype: OntologyDataDatatype }>>
    >();
    let outerRounds = 0;
    while (true) {
      outerRounds += 1;
      if (outerRounds > ONTOLOGY_MAX_INDIVIDUAL_ROUNDS) {
        throw new OntologyNormalizationError(
          'OWL_REASONING_BUDGET_EXCEEDED',
          `Ontology individual reasoning exceeded ${ONTOLOGY_MAX_INDIVIDUAL_ROUNDS} rounds.`,
        );
      }
      rebuildMembers();
      const groupReps = [...membersByRep.keys()].sort(compareText);
      const groupIndexByRep = new Map<string, number>(
        groupReps.map((rep, index) => [rep, index]),
      );
      const assertedTypesByGroup = new Map<string, Set<string>>();
      const typeClosureByGroup = new Map<string, Set<string>>();
      const edgeMap = new Map<string, { src: string; role: string; dst: string }>([
      ]);
      const edgeKey = (src: string, role: string, dst: string): string =>
        JSON.stringify([src, role, dst]);
      for (const rep of groupReps) {
        chargeStep();
        const types = new Set<string>();
        for (const member of membersByRep.get(rep) ?? [rep]) {
          chargeStep();
          for (const type of baseAssertedTypes.get(member) ?? []) {
            chargeStep();
            types.add(type);
          }
        }
        assertedTypesByGroup.set(rep, types);
        typeClosureByGroup.set(rep, new Set<string>());
      }
      const addGroupType = (rep: string, type: string): boolean => {
        chargeStep();
        const types = assertedTypesByGroup.get(rep);
        if (!types || types.has(type)) return false;
        types.add(type);
        return true;
      };
      const addGroupEdge = (src: string, role: string, dst: string): boolean => {
        const key = edgeKey(src, role, dst);
        if (edgeMap.has(key)) return false;
        if (edgeMap.size >= ONTOLOGY_MAX_INDIVIDUAL_EDGES) {
          throw new OntologyNormalizationError(
            'OWL_REASONING_BUDGET_EXCEEDED',
            `Ontology individual reasoning exceeded ${ONTOLOGY_MAX_INDIVIDUAL_EDGES} materialized edges.`,
          );
        }
        chargeStep();
        edgeMap.set(key, { src, role, dst });
        return true;
      };
      const dataFacts = new Map<
        string,
        Map<string, Map<string, OntologyDataLiteral>>
      >();
      const dataFactCounts = new Map<string, number>();
      const addGroupDataFact = (rep: string, property: string, literal: OntologyDataLiteral): boolean => {
        let byProperty = dataFacts.get(rep);
        if (!byProperty) {
          byProperty = new Map();
          dataFacts.set(rep, byProperty);
        }
        let byEntry = byProperty.get(property);
        if (!byEntry) {
          byEntry = new Map();
          byProperty.set(property, byEntry);
        }
        const entryKey = `${ontologyDataLiteralValueKey(literal)}\u0000${literal.datatype}`;
        if (byEntry.has(entryKey)) return false;
        const count = (dataFactCounts.get(rep) ?? 0) + 1;
        if (count > ONTOLOGY_MAX_DATA_FACTS_PER_CLASS) {
          throw new OntologyNormalizationError(
            'OWL_REASONING_BUDGET_EXCEEDED',
            `Ontology individual reasoning exceeded ${ONTOLOGY_MAX_DATA_FACTS_PER_CLASS} materialized data facts for individual ${rep}.`,
          );
        }
        dataFactCounts.set(rep, count);
        chargeStep();
        byEntry.set(entryKey, literal);
        return true;
      };
      for (const axiom of oneOfEquivalenceByOwner) {
        const [owner, constraints] = axiom;
        for (const individuals of constraints) {
          for (const individual of individuals) {
            addGroupType(individualFind.find(individual), owner);
          }
        }
      }
      for (const assertion of baseObjectAssertionsByRole) {
        const src = individualFind.find(assertion.subject);
        const dst = individualFind.find(assertion.object);
        addGroupEdge(src, assertion.role, dst);
      }
      for (const assertion of baseDataAssertionsTyped) {
        addGroupDataFact(
          individualFind.find(assertion.subject),
          assertion.property,
          assertion.literal,
        );
      }
      let objectCardsByRoleByRep = new Map<
        string,
        Map<
          string,
          Array<{ role: string; kind: 'min' | 'max' | 'exact'; value: number; target?: string }>
        >
      >();
      let objectUniversalTargetsByRoleByRep = new Map<
        string,
        Map<string, Set<string>>
      >();
      const objectUniversalTargetsForRep = (
        rep: string,
      ): Map<string, Set<string>> => {
        const cached = objectUniversalTargetsByRoleByRep.get(rep);
        if (cached) return cached;
        const closure = typeClosureByGroup.get(rep) ?? new Set<string>();
        const contributingOwners = objectUniversalOwnerList.filter((owner) =>
          closure.has(owner),
        );
        const signature = JSON.stringify(contributingOwners);
        let byRole = objectUniversalTargetsByOwnerSignatureCache.get(signature);
        if (!byRole) {
          byRole = new Map<string, Set<string>>();
          for (const owner of contributingOwners) {
            for (const fact of directUniversalFactsByOwner.get(owner) ?? []) {
              chargeStep();
              const targets = byRole.get(fact.property) ?? new Set<string>();
              targets.add(fact.target);
              byRole.set(fact.property, targets);
            }
          }
          objectUniversalTargetsByOwnerSignatureCache.set(signature, byRole);
        }
        objectUniversalTargetsByRoleByRep.set(rep, byRole);
        return byRole;
      };
      let dataUniversalDatatypesByPropertyByRep = new Map<
        string,
        Map<string, Set<OntologyDataDatatype>>
      >();
      const dataUniversalDatatypesForRep = (
        rep: string,
      ): Map<string, Set<OntologyDataDatatype>> => {
        const cached = dataUniversalDatatypesByPropertyByRep.get(rep);
        if (cached) return cached;
        const closure = typeClosureByGroup.get(rep) ?? new Set<string>();
        const contributingOwners = dataUniversalOwnerList.filter((owner) =>
          closure.has(owner),
        );
        const signature = JSON.stringify(contributingOwners);
        let byProperty = dataUniversalDatatypesByOwnerSignatureCache.get(signature);
        if (!byProperty) {
          byProperty = new Map<string, Set<OntologyDataDatatype>>();
          for (const owner of contributingOwners) {
            for (const fact of directDataUniversalFactsByOwner.get(owner) ?? []) {
              chargeStep();
              const datatypes =
                byProperty.get(fact.property) ?? new Set<OntologyDataDatatype>();
              datatypes.add(fact.datatype);
              byProperty.set(fact.property, datatypes);
            }
          }
          dataUniversalDatatypesByOwnerSignatureCache.set(signature, byProperty);
        }
        dataUniversalDatatypesByPropertyByRep.set(rep, byProperty);
        return byProperty;
      };
      const objectCardsForRep = (
        rep: string,
      ): Map<
        string,
        Array<{ role: string; kind: 'min' | 'max' | 'exact'; value: number; target?: string }>
      > => {
        const cached = objectCardsByRoleByRep.get(rep);
        if (cached) return cached;
        const byRole = new Map<
          string,
          Array<{ role: string; kind: 'min' | 'max' | 'exact'; value: number; target?: string }>
        >();
        for (const type of typeClosureByGroup.get(rep) ?? new Set<string>()) {
          chargeStep();
          for (const card of objectCardinalityByOwner.get(type) ?? []) {
            chargeStep();
            const entries = byRole.get(card.role) ?? [];
            entries.push(card);
            byRole.set(card.role, entries);
          }
        }
        objectCardsByRoleByRep.set(rep, byRole);
        return byRole;
      };
      const objectCardinalityBoundsForRep = (
        rep: string,
        role: string,
      ): {
        minTotalNumeric: number;
        maxTotal: number;
        qualifiedMax: Map<string, number>;
        qualifiedMin: Map<string, number>;
      } => {
        let minTotalNumeric = 0;
        let maxTotal = effectiveRoleCharacteristics.get(role)?.has('functional')
          ? 1
          : Number.POSITIVE_INFINITY;
        const qualifiedMax = new Map<string, number>();
        const qualifiedMin = new Map<string, number>();
        for (const card of objectCardsForRep(rep).get(role) ?? []) {
          chargeStep();
          if (card.kind === 'min' || card.kind === 'exact') {
            minTotalNumeric = Math.max(minTotalNumeric, card.value);
            if (card.target !== undefined && card.value > 0) {
              qualifiedMin.set(
                card.target,
                Math.max(qualifiedMin.get(card.target) ?? 0, card.value),
              );
            }
          }
          if (card.kind === 'max' || card.kind === 'exact') {
            if (card.target === undefined) {
              maxTotal = Math.min(maxTotal, card.value);
            } else {
              qualifiedMax.set(
                card.target,
                Math.min(
                  qualifiedMax.get(card.target) ?? Number.POSITIVE_INFINITY,
                  card.value,
                ),
              );
            }
          }
        }
        const universalTargets = objectUniversalTargetsForRep(rep).get(role);
        const coveringTargets = [
          ...(roleEffectiveRanges.get(role) ?? []),
          ...(universalTargets ?? []),
        ];
        if (coveringTargets.length > 0) {
          for (const [targetClass, maxValue] of qualifiedMax) {
            chargeStep();
            for (const coveringTarget of coveringTargets) {
              chargeStep();
              if (ancestorSets.get(coveringTarget)?.has(targetClass) === true) {
                maxTotal = Math.min(maxTotal, maxValue);
                break;
              }
            }
          }
        }
        return { minTotalNumeric, maxTotal, qualifiedMax, qualifiedMin };
      };
      const individualGroupsCanBeEqual = (left: string, right: string): boolean => {
        if (left === right) return true;
        if (groupsExplicitlyDifferent(left, right)) return false;
        const leftTypes = typeClosureByGroup.get(left) ?? new Set<string>();
        const rightTypes = typeClosureByGroup.get(right) ?? new Set<string>();
        for (const type of leftTypes) {
          chargeStep();
          if (incompatibility(type, type).conflict) return false;
        }
        for (const type of rightTypes) {
          chargeStep();
          if (incompatibility(type, type).conflict) return false;
        }
        for (const leftType of leftTypes) {
          for (const rightType of rightTypes) {
            chargeStep();
            if (incompatibility(leftType, rightType).conflict) return false;
          }
        }
        return true;
      };
      const forcedDistinctIndividualCount = (
        targets: Iterable<string>,
      ): number => {
        const selected: string[] = [];
        for (const target of [...new Set(targets)].sort(compareText)) {
          chargeStep();
          let distinct = true;
          for (const other of selected) {
            chargeStep();
            if (individualGroupsCanBeEqual(target, other)) {
              distinct = false;
              break;
            }
          }
          if (distinct) selected.push(target);
        }
        return selected.length;
      };
      let universalTargetsByGroup = new Map<string, Map<string, string[]>>();
      let innerRounds = 0;
      let innerChanged = true;
      while (innerChanged) {
        chargeStep();
        innerChanged = false;
        innerRounds += 1;
        if (innerRounds > ONTOLOGY_MAX_INDIVIDUAL_ROUNDS) {
          throw new OntologyNormalizationError(
            'OWL_REASONING_BUDGET_EXCEEDED',
            'Ontology individual closure exceeded the bounded round limit.',
          );
        }
        for (const rep of groupReps) {
          chargeStep();
          const closure = new Set<string>();
          for (const type of assertedTypesByGroup.get(rep) ?? []) {
            const typeAncestors = ancestorSets.get(type);
            if (!typeAncestors) {
              throw new OntologyNormalizationError(
                'OWL_INDIVIDUAL_INCONSISTENT',
                `Individual ${rep} references an internal class not in the normalized graph: ${type}.`,
              );
            }
            for (const ancestor of typeAncestors) {
              chargeStep();
              closure.add(ancestor);
            }
          }
          typeClosureByGroup.set(rep, closure);
        }
        objectCardsByRoleByRep = new Map();
        objectUniversalTargetsByRoleByRep = new Map();
        dataUniversalDatatypesByPropertyByRep = new Map();
        universalTargetsByGroup = new Map<string, Map<string, string[]>>();
        for (const rep of groupReps) {
          chargeStep();
          const closure = typeClosureByGroup.get(rep) ?? new Set<string>();
          const contributingOwners = objectUniversalOwnerList.filter((owner) =>
            closure.has(owner),
          );
          const signature = JSON.stringify(contributingOwners);
          let groupedTargets = universalTargetsStringByOwnerSignatureCache.get(signature);
          if (!groupedTargets) {
            const byRole = objectUniversalTargetsForRep(rep);
            groupedTargets = new Map(
              [...byRole.entries()].map(([role, targets]) => [
                role,
                [...targets].sort(compareText),
              ]),
            );
            universalTargetsStringByOwnerSignatureCache.set(signature, groupedTargets);
          }
          universalTargetsByGroup.set(rep, groupedTargets);
        }
        for (const rep of groupReps) {
          for (const role of allRoles) {
            if (effectiveRoleCharacteristics.get(role)?.has('reflexive') !== true) continue;
            chargeStep();
            if (addGroupEdge(rep, role, rep)) innerChanged = true;
          }
        }
        const edgesSnapshot = [...edgeMap.values()];
        for (const edge of edgesSnapshot) {
          chargeStep();
          for (const superRole of roleSuperClosure.get(edge.role) ?? [edge.role]) {
            chargeStep();
            if (addGroupEdge(edge.src, superRole, edge.dst)) innerChanged = true;
          }
          const inverse = invRole.get(edge.role)!;
          if (addGroupEdge(edge.dst, inverse, edge.src)) innerChanged = true;
          for (const domain of roleEffectiveDomains.get(edge.role) ?? []) {
            chargeStep();
            if (addGroupType(edge.src, domain)) innerChanged = true;
          }
          for (const range of roleEffectiveRanges.get(edge.role) ?? []) {
            chargeStep();
            if (addGroupType(edge.dst, range)) innerChanged = true;
          }
          for (const universalTarget of universalTargetsByGroup.get(edge.src)?.get(edge.role) ?? []) {
            chargeStep();
            if (addGroupType(edge.dst, universalTarget)) innerChanged = true;
          }
          if (effectiveRoleCharacteristics.get(edge.role)?.has('transitive')) {
            for (const second of edgesSnapshot) {
              chargeStep();
              if (second.src !== edge.dst || second.role !== edge.role) continue;
              if (addGroupEdge(edge.src, edge.role, second.dst)) innerChanged = true;
            }
          }
        }
        for (const chain of propertyChainReasoningAxioms) {
          for (const source of groupReps) {
            chargeStep();
            let frontier = new Set<string>([source]);
            let possible = true;
            for (const role of chain.roles) {
              chargeStep();
              const next = new Set<string>();
              for (const current of frontier) {
                for (const edge of edgesSnapshot) {
                  chargeStep();
                  if (edge.src === current && edge.role === role) next.add(edge.dst);
                }
              }
              frontier = next;
              if (frontier.size === 0) {
                possible = false;
                break;
              }
            }
            if (!possible) continue;
            for (const target of [...frontier].sort(compareText)) {
              chargeStep();
              if (addGroupEdge(source, chain.subjectRole, target)) innerChanged = true;
            }
          }
        }
        for (const rep of groupReps) {
          chargeStep();
          const closure = typeClosureByGroup.get(rep)!;
          const repOutgoing = new Map<string, Set<string>>();
          for (const edge of edgesSnapshot) {
            chargeStep();
            if (edge.src !== rep) continue;
            const targets = repOutgoing.get(edge.role) ?? new Set<string>();
            targets.add(edge.dst);
            repOutgoing.set(edge.role, targets);
          }
          for (const type of closure) {
            chargeStep();
            for (const role of hasSelfByOwner.get(type) ?? []) {
              chargeStep();
              if (addGroupEdge(rep, role, rep)) innerChanged = true;
            }
            for (const fact of objectHasValueByOwner.get(type) ?? []) {
              chargeStep();
              const targetRep = individualFind.find(fact.individual);
              if (addGroupEdge(rep, fact.role, targetRep)) innerChanged = true;
            }
            for (const fact of dataHasValueByOwner.get(type) ?? []) {
              chargeStep();
              for (const property of dataPropertySuperClosure.get(fact.property) ?? [
                fact.property,
              ]) {
                chargeStep();
                if (addGroupDataFact(rep, property, fact.literal)) innerChanged = true;
                for (const domain of dataPropertyEffectiveDomains.get(property) ?? []) {
                  chargeStep();
                  if (addGroupType(rep, domain)) innerChanged = true;
                }
              }
            }
          }
          for (const fact of objectHasValueReverseEquivalences) {
            chargeStep();
            const targetRep = individualFind.find(fact.individual);
            if (repOutgoing.get(fact.role)?.has(targetRep) === true) {
              if (addGroupType(rep, fact.owner)) innerChanged = true;
            }
          }
          for (const equivalence of restrictionReverseEquivalences) {
            chargeStep();
            if (equivalence.quantifier !== 'some') continue;
            const targets = repOutgoing.get(equivalence.property);
            if (!targets || targets.size === 0) continue;
            for (const target of targets) {
              chargeStep();
              if (typeClosureByGroup.get(target)?.has(equivalence.target) !== true) continue;
              if (addGroupType(rep, equivalence.owner)) innerChanged = true;
              break;
            }
          }
          for (const equivalence of cardinalityReverseEquivalences) {
            chargeStep();
            if (equivalence.value < 0) continue;
            const targets = repOutgoing.get(equivalence.role);
            const qualifyingTargets = targets
              ? [...targets].filter((target) => {
                  chargeStep();
                  return (
                    equivalence.target === undefined ||
                    typeClosureByGroup.get(target)?.has(equivalence.target) === true
                  );
                })
              : [];
            if (equivalence.kind === 'min') {
              if (equivalence.value === 0) {
                if (addGroupType(rep, equivalence.owner)) innerChanged = true;
                continue;
              }
              if (qualifyingTargets.length === 0) continue;
              const feasible =
                equivalence.value === 1 ||
                forcedDistinctIndividualCount(qualifyingTargets) >= equivalence.value;
              if (feasible && addGroupType(rep, equivalence.owner)) {
                innerChanged = true;
              }
            } else if (equivalence.kind === 'exact' || equivalence.kind === 'max') {
              const bounds = objectCardinalityBoundsForRep(rep, equivalence.role);
              let upperBound = bounds.maxTotal;
              if (equivalence.target !== undefined) {
                for (const [targetClass, maxValue] of bounds.qualifiedMax) {
                  chargeStep();
                  if (ancestorSets.get(equivalence.target)?.has(targetClass) === true) {
                    upperBound = Math.min(upperBound, maxValue);
                  }
                }
              }
              if (equivalence.kind === 'max') {
                if (
                  Number.isFinite(upperBound) &&
                  upperBound <= equivalence.value &&
                  addGroupType(rep, equivalence.owner)
                ) {
                  innerChanged = true;
                }
                continue;
              }
              const lowerBound =
                equivalence.value === 0
                  ? 0
                  : equivalence.value === 1
                    ? qualifyingTargets.length > 0
                      ? 1
                      : 0
                    : forcedDistinctIndividualCount(qualifyingTargets);
              if (
                Number.isFinite(upperBound) &&
                upperBound <= equivalence.value &&
                lowerBound >= equivalence.value &&
                addGroupType(rep, equivalence.owner)
              ) {
                innerChanged = true;
              }
            }
          }
          for (const equivalence of hasSelfReverseEquivalences) {
            chargeStep();
            if (repOutgoing.get(equivalence.role)?.has(rep) === true) {
              if (addGroupType(rep, equivalence.owner)) innerChanged = true;
            }
          }
          const repDataFacts = dataFacts.get(rep);
          if (repDataFacts) {
            for (const equivalence of dataRestrictionReverseEquivalences) {
              chargeStep();
              if (equivalence.quantifier !== 'some') continue;
              const entries = repDataFacts.get(equivalence.property);
              if (!entries) continue;
              let matches = false;
              for (const literal of entries.values()) {
                chargeStep();
                if (ontologyLiteralSatisfiesDatatype(literal, equivalence.datatype)) {
                  matches = true;
                  break;
                }
              }
              if (matches && addGroupType(rep, equivalence.owner)) innerChanged = true;
            }
            for (const equivalence of dataHasValueReverseEquivalences) {
              chargeStep();
              const entries = repDataFacts.get(equivalence.property);
              if (!entries) continue;
              const targetKey = ontologyDataLiteralValueKey(equivalence.literal);
              let matches = false;
              for (const literal of entries.values()) {
                chargeStep();
                if (ontologyDataLiteralValueKey(literal) === targetKey) {
                  matches = true;
                  break;
                }
              }
              if (matches && addGroupType(rep, equivalence.owner)) innerChanged = true;
            }
          }
          for (const equivalence of dataCardinalityReverseEquivalences) {
            chargeStep();
            if (equivalence.value < 0) continue;
            const entries = repDataFacts?.get(equivalence.property);
            const distinct = new Set<string>();
            for (const literal of entries?.values() ?? []) {
              chargeStep();
              if (
                equivalence.datatype === undefined ||
                ontologyLiteralSatisfiesDatatype(literal, equivalence.datatype)
              ) {
                distinct.add(ontologyDataLiteralValueKey(literal));
              }
            }
            if (equivalence.kind === 'min') {
              if (equivalence.value === 0) {
                if (addGroupType(rep, equivalence.owner)) innerChanged = true;
                continue;
              }
              if (distinct.size === 0) continue;
              const feasible =
                equivalence.value === 1 || distinct.size >= equivalence.value;
              if (feasible && addGroupType(rep, equivalence.owner)) {
                innerChanged = true;
              }
            } else if (equivalence.kind === 'exact' || equivalence.kind === 'max') {
              let upperBound =
                dataPropertyEffectiveFunctional.get(equivalence.property) === true
                  ? 1
                  : Number.POSITIVE_INFINITY;
              const universalDatatypes = new Set<OntologyDataDatatype>([
                ...(dataPropertyEffectiveRangeConstraints.get(equivalence.property) ?? []),
                ...(dataUniversalDatatypesForRep(rep).get(equivalence.property) ?? []),
              ]);
              for (const type of closure) {
                chargeStep();
                for (const card of dataCardinalityByOwner.get(type) ?? []) {
                  chargeStep();
                  if (card.property !== equivalence.property) continue;
                  if (card.kind !== 'max' && card.kind !== 'exact') continue;
                  if (card.datatype === undefined) {
                    upperBound = Math.min(upperBound, card.value);
                  } else if (
                    (equivalence.datatype !== undefined &&
                      ontologyDatatypeSubtype(equivalence.datatype, card.datatype)) ||
                    [...(universalDatatypes ?? [])].some((datatype) => {
                      chargeStep();
                      return ontologyDatatypeSubtype(datatype, card.datatype!);
                    })
                  ) {
                    upperBound = Math.min(upperBound, card.value);
                  }
                }
              }
              if (equivalence.kind === 'max') {
                if (
                  Number.isFinite(upperBound) &&
                  upperBound <= equivalence.value &&
                  addGroupType(rep, equivalence.owner)
                ) {
                  innerChanged = true;
                }
                continue;
              }
              const lowerBound =
                equivalence.value === 0 ? 0 : distinct.size;
              if (
                Number.isFinite(upperBound) &&
                upperBound <= equivalence.value &&
                lowerBound >= equivalence.value &&
                addGroupType(rep, equivalence.owner)
              ) {
                innerChanged = true;
              }
            }
          }
          for (const type of closure) {
            chargeStep();
            for (const existential of objectExistentialByOwner.get(type) ?? []) {
              chargeStep();
              const bounds = objectCardinalityBoundsForRep(rep, existential.role);
              if (bounds.maxTotal !== 1) continue;
              const targetGroups = [...(repOutgoing.get(existential.role) ?? new Set<string>())];
              if (targetGroups.length !== 1) continue;
              if (addGroupType(targetGroups[0]!, existential.target)) innerChanged = true;
            }
          }
          for (const [property, entries] of repDataFacts ?? []) {
            for (const literal of entries.values()) {
              chargeStep();
              for (const superProperty of dataPropertySuperClosure.get(property) ?? [
                property,
              ]) {
                chargeStep();
                if (addGroupDataFact(rep, superProperty, literal)) innerChanged = true;
              }
              for (const domain of dataPropertyEffectiveDomains.get(property) ?? []) {
                chargeStep();
                if (addGroupType(rep, domain)) innerChanged = true;
              }
            }
          }
        }
      }
      // Recompute final closures after inner closure stabilizes.
      for (const rep of groupReps) {
        chargeStep();
        const closure = new Set<string>();
        for (const type of assertedTypesByGroup.get(rep) ?? []) {
          for (const ancestor of ancestorSets.get(type) ?? []) {
            chargeStep();
            closure.add(ancestor);
          }
        }
        typeClosureByGroup.set(rep, closure);
      }
      const edges = [...edgeMap.values()];
      const outgoingByGroup = new Map<string, Map<string, Set<string>>>();
      for (const rep of groupReps) outgoingByGroup.set(rep, new Map());
      for (const edge of edges) {
        chargeStep();
        const byRole = outgoingByGroup.get(edge.src) ?? new Map<string, Set<string>>();
        const targets = byRole.get(edge.role) ?? new Set<string>();
        targets.add(edge.dst);
        byRole.set(edge.role, targets);
        outgoingByGroup.set(edge.src, byRole);
      }
      const groupCanMerge = (left: string, right: string): boolean => {
        if (left === right) return true;
        if (groupsExplicitlyDifferent(left, right)) return false;
        const leftTypes = assertedTypesByGroup.get(left) ?? new Set<string>();
        const rightTypes = assertedTypesByGroup.get(right) ?? new Set<string>();
        for (const type of [...leftTypes, ...rightTypes]) {
          chargeStep();
          if (unsatisfiableReasons.has(type) || incompatibility(type, type).conflict) {
            return false;
          }
        }
        for (const leftType of leftTypes) {
          for (const rightType of rightTypes) {
            chargeStep();
            if (incompatibility(leftType, rightType).conflict) return false;
          }
        }
        return true;
      };
      const forcedDistinctCount = (targets: string[]): number => {
        const selected: string[] = [];
        for (const target of [...new Set(targets)].sort(compareText)) {
          chargeStep();
          if (
            selected.every((other) => {
              chargeStep();
              return !groupCanMerge(target, other);
            })
          ) {
            selected.push(target);
          }
        }
        return selected.length;
      };
      const pendingMerges: Array<[string, string]> = [];
      const pendingMergeKeys = new Set<string>();
      const queueMerge = (left: string, right: string): boolean => {
        const leftRep = individualFind.find(left);
        const rightRep = individualFind.find(right);
        if (leftRep === rightRep) return false;
        const pair = canonicalPair(leftRep, rightRep);
        const key = `${pair[0]}\u0000${pair[1]}`;
        if (pendingMergeKeys.has(key)) return false;
        pendingMergeKeys.add(key);
        pendingMerges.push(pair);
        return true;
      };
      const applyPendingMerges = (): boolean => {
        let merged = false;
        for (const [left, right] of pendingMerges) {
          chargeStep();
          if (mergeIndividualGroups(left, right)) merged = true;
        }
        pendingMerges.length = 0;
        pendingMergeKeys.clear();
        return merged;
      };
      // Type compatibility per individual group.
      for (const rep of groupReps) {
        const types = [...(assertedTypesByGroup.get(rep) ?? new Set<string>())].sort(compareText);
        for (let index = 0; index < types.length; index += 1) {
          chargeStep();
          if (
            unsatisfiableReasons.has(types[index]!) ||
            incompatibility(types[index]!, types[index]!).conflict
          ) {
            failIndividual(
              `Individual ${rep} is typed with an unsatisfiable class: ${types[index]}`,
            );
          }
          for (let other = index + 1; other < types.length; other += 1) {
            chargeStep();
            if (incompatibility(types[index]!, types[other]!).conflict) {
              failIndividual(
                `Individual ${rep} is typed with incompatible classes ${types[index]} and ${types[other]}.`,
              );
            }
          }
        }
      }
      // Object edge consistency and forced merges.
      for (const edge of edges) {
        chargeStep();
        if (emptyRoles.has(edge.role)) {
          failIndividual(
            `Individual assertion uses empty property role ${roleDisplayName(edge.role)}.`,
          );
        }
        const chars = effectiveRoleCharacteristics.get(edge.role);
        if (edge.src === edge.dst && (chars?.has('irreflexive') || chars?.has('asymmetric'))) {
          failIndividual(
            `Individual ${edge.src} has a self-edge on asymmetric/irreflexive role ${roleDisplayName(edge.role)}.`,
          );
        }
        for (const neighbor of [...(disjointAdjacency.get(edge.role) ?? [])].sort(compareText)) {
          chargeStep();
          if (edgeMap.has(edgeKey(edge.src, neighbor, edge.dst))) {
            failIndividual(
              `Individual assertion has a pair in disjoint property roles ${roleDisplayName(edge.role)} and ${roleDisplayName(neighbor)}.`,
            );
          }
        }
      }
      // Functional/inverse-functional edge merging (batched per round).
      const functionalGroups = new Map<
        string,
        { role: string; values: Set<string> }
      >();
      const inverseFunctionalGroups = new Map<
        string,
        { role: string; values: Set<string> }
      >();
      for (const edge of edges) {
        chargeStep();
        const chars = effectiveRoleCharacteristics.get(edge.role);
        if (chars?.has('functional')) {
          const key = `${edge.role}\u0000${edge.src}`;
          const entry = functionalGroups.get(key) ?? {
            role: edge.role,
            values: new Set<string>(),
          };
          entry.values.add(edge.dst);
          functionalGroups.set(key, entry);
        }
        if (chars?.has('inverse_functional')) {
          const key = `${edge.role}\u0000${edge.dst}`;
          const entry = inverseFunctionalGroups.get(key) ?? {
            role: edge.role,
            values: new Set<string>(),
          };
          entry.values.add(edge.src);
          inverseFunctionalGroups.set(key, entry);
        }
      }
      for (const entry of functionalGroups.values()) {
        const targets = [...entry.values].sort(compareText);
        for (let index = 1; index < targets.length; index += 1) {
          chargeStep();
          const baseTarget = individualFind.find(targets[0]!);
          const otherTarget = individualFind.find(targets[index]!);
          if (baseTarget === otherTarget) continue;
          if (!groupCanMerge(baseTarget, otherTarget)) {
            failIndividual(
              `Functional property ${roleDisplayName(entry.role)} connects individual ${baseTarget} to distinct/incompatible values.`,
            );
          }
          queueMerge(baseTarget, otherTarget);
        }
      }
      for (const entry of inverseFunctionalGroups.values()) {
        const sources = [...entry.values].sort(compareText);
        for (let index = 1; index < sources.length; index += 1) {
          chargeStep();
          const baseSource = individualFind.find(sources[0]!);
          const otherSource = individualFind.find(sources[index]!);
          if (baseSource === otherSource) continue;
          if (!groupCanMerge(baseSource, otherSource)) {
            failIndividual(
              `Inverse-functional property ${roleDisplayName(entry.role)} links distinct/incompatible subjects to one value.`,
            );
          }
          queueMerge(baseSource, otherSource);
        }
      }
      if (pendingMerges.length > 0) {
        applyPendingMerges();
        continue;
      }

      // Object/property class cardinality constraints per individual group.
      const groupCompatibleWithClass = (rep: string, targetClass: string): boolean => {
        if (unsatisfiableReasons.has(targetClass)) return false;
        if (incompatibility(targetClass, targetClass).conflict) return false;
        if (typeClosureByGroup.get(rep)?.has(targetClass) === true) return true;
        for (const type of assertedTypesByGroup.get(rep) ?? []) {
          chargeStep();
          if (incompatibility(type, targetClass).conflict) return false;
        }
        return true;
      };
      // Object/property class cardinality constraints per individual group.
      let cardinalityMergeQueued = false;
      for (const rep of groupReps) {
        if (cardinalityMergeQueued) break;
        const closure = typeClosureByGroup.get(rep)!;
        const outgoing = outgoingByGroup.get(rep) ?? new Map<string, Set<string>>();
        const roles = new Set<string>([
          ...outgoing.keys(),
          ...objectCardsForRep(rep).keys(),
        ]);
        for (const role of [...roles].sort(compareText)) {
          chargeStep();
          const targets = [...(outgoing.get(role) ?? new Set<string>())].sort(compareText);
          const bounds = objectCardinalityBoundsForRep(rep, role);
          const { minTotalNumeric, maxTotal, qualifiedMax, qualifiedMin } = bounds;
          if (minTotalNumeric > maxTotal) {
            failIndividual(
              `Individual ${rep} violates cardinality bounds on role ${roleDisplayName(role)}: requires at least ${minTotalNumeric} but allows at most ${maxTotal}.`,
            );
          }
          if (targets.length === 0) {
            if (minTotalNumeric > 0 && emptyRoles.has(role)) {
              failIndividual(
                `Individual ${rep} requires a value on empty property role ${roleDisplayName(role)}.`,
              );
            }
            continue;
          }
          if (emptyRoles.has(role)) {
            failIndividual(
              `Individual ${rep} has ${roleDisplayName(role)} values on an empty property role.`,
            );
          }
          if (maxTotal === 0) {
            failIndividual(
              `Individual ${rep} has ${roleDisplayName(role)} values but is restricted to max cardinality 0.`,
            );
          }
          if (maxTotal === 1 && targets.length > 1) {
            for (let index = 1; index < targets.length; index += 1) {
              chargeStep();
              const baseTarget = individualFind.find(targets[0]!);
              const otherTarget = individualFind.find(targets[index]!);
              if (baseTarget === otherTarget) continue;
              if (!groupCanMerge(baseTarget, otherTarget)) {
                failIndividual(
                  `Individual ${rep} has distinct/incompatible ${roleDisplayName(role)} values under max cardinality 1.`,
                );
              }
              queueMerge(baseTarget, otherTarget);
            }
            cardinalityMergeQueued = true;
            break;
          }
          if (Number.isFinite(maxTotal) && maxTotal > 1) {
            const selected: string[] = [];
            for (const target of targets) {
              chargeStep();
              if (
                selected.every((other) => {
                  chargeStep();
                  return !groupCanMerge(target, other);
                })
              ) {
                selected.push(target);
              }
            }
            if (selected.length > maxTotal) {
              failIndividual(
                `Individual ${rep} violates max cardinality ${maxTotal} on role ${roleDisplayName(role)} with at least ${selected.length} distinct values.`,
              );
            }
          }
          for (const [targetClass, maxValue] of [...qualifiedMax.entries()].sort((a, b) =>
            compareText(a[0], b[0]),
          )) {
            chargeStep();
            const inTarget: string[] = [];
            for (const target of targets) {
              chargeStep();
              if (typeClosureByGroup.get(target)?.has(targetClass)) inTarget.push(target);
            }
            if (inTarget.length === 0) continue;
            if (maxValue === 0) {
              failIndividual(
                `Individual ${rep} violates qualified max cardinality 0 on role ${roleDisplayName(role)} and class ${targetClass}.`,
              );
            }
            if (maxValue === 1 && inTarget.length > 1) {
              for (let index = 1; index < inTarget.length; index += 1) {
                chargeStep();
                const baseTarget = individualFind.find(inTarget[0]!);
                const otherTarget = individualFind.find(inTarget[index]!);
                if (baseTarget === otherTarget) continue;
                if (!groupCanMerge(baseTarget, otherTarget)) {
                  failIndividual(
                    `Individual ${rep} violates qualified max cardinality 1 on role ${roleDisplayName(role)} and class ${targetClass}.`,
                  );
                }
                queueMerge(baseTarget, otherTarget);
              }
              cardinalityMergeQueued = true;
              break;
            }
            if (maxValue > 1) {
              const selected: string[] = [];
              for (const target of inTarget) {
                chargeStep();
                if (
                  selected.every((other) => {
                    chargeStep();
                    return !groupCanMerge(target, other);
                  })
                ) {
                  selected.push(target);
                }
              }
              if (selected.length > maxValue) {
                failIndividual(
                  `Individual ${rep} violates qualified max cardinality ${maxValue} on role ${roleDisplayName(role)} and class ${targetClass}.`,
                );
              }
            }
          }
          if (cardinalityMergeQueued) break;
          for (const [targetClass, minValue] of [...qualifiedMin.entries()].sort((a, b) =>
            compareText(a[0], b[0]),
          )) {
            chargeStep();
            if (minValue <= 0) continue;
            if (Number.isFinite(maxTotal)) {
              let compatibleCount = 0;
              for (const target of targets) {
                chargeStep();
                if (groupCompatibleWithClass(target, targetClass)) compatibleCount += 1;
              }
              const newNeeded = Math.max(0, minValue - compatibleCount);
              const freeOptimistic = Math.max(0, maxTotal - forcedDistinctCount(targets));
              if (newNeeded > freeOptimistic) {
                failIndividual(
                  `Individual ${rep} violates qualified min cardinality ${minValue} on role ${roleDisplayName(role)} and class ${targetClass}: cardinality bound leaves no room for enough compatible values.`,
                );
              }
            }
          }
        }
      }
      if (cardinalityMergeQueued) {
        applyPendingMerges();
        continue;
      }
      // Object existential restriction consistency per individual group.
      for (const rep of groupReps) {
        const closure = typeClosureByGroup.get(rep)!;
        const outgoing = outgoingByGroup.get(rep) ?? new Map<string, Set<string>>();
        for (const type of closure) {
          for (const existential of objectExistentialByOwner.get(type) ?? []) {
            chargeStep();
            const role = existential.role;
            const target = existential.target;
            if (emptyRoles.has(role)) {
              failIndividual(
                `Individual ${rep} has an existential restriction on empty property role ${roleDisplayName(role)}.`,
              );
            }
            if (
              unsatisfiableReasons.has(target) ||
              incompatibility(target, target).conflict
            ) {
              failIndividual(
                `Individual ${rep} has an existential restriction targeting an unsatisfiable class ${target}.`,
              );
            }
            const constraints = [
              ...new Set([
                ...(roleEffectiveRanges.get(role) ?? []),
                ...(universalTargetsByGroup.get(rep)?.get(role) ?? []),
              ]),
            ].sort(compareText);
            for (const constraint of constraints) {
              chargeStep();
              if (
                unsatisfiableReasons.has(constraint) ||
                incompatibility(constraint, constraint).conflict ||
                incompatibility(target, constraint).conflict
              ) {
                failIndividual(
                  `Individual ${rep} has an existential restriction on ${roleDisplayName(role)} incompatible with role constraint ${constraint}.`,
                );
              }
            }
            for (let leftIndex = 0; leftIndex < constraints.length; leftIndex += 1) {
              for (
                let rightIndex = leftIndex + 1;
                rightIndex < constraints.length;
                rightIndex += 1
              ) {
                chargeStep();
                if (
                  incompatibility(constraints[leftIndex]!, constraints[rightIndex]!).conflict
                ) {
                  failIndividual(
                    `Individual ${rep} has incompatible role constraints ${constraints[leftIndex]} and ${constraints[rightIndex]} on ${roleDisplayName(role)}.`,
                  );
                }
              }
            }
            const bounds = objectCardinalityBoundsForRep(rep, role);
            if (bounds.maxTotal === 0) {
              failIndividual(
                `Individual ${rep} has an existential restriction on ${roleDisplayName(role)} but max cardinality is 0.`,
              );
            }
            for (const [targetClass, maxValue] of bounds.qualifiedMax) {
              chargeStep();
              if (
                maxValue === 0 &&
                (ancestorSets.get(target)?.has(targetClass) ?? false)
              ) {
                failIndividual(
                  `Individual ${rep} has an existential restriction on ${roleDisplayName(role)} targeting ${target}, which is within qualified max cardinality 0 for ${targetClass}.`,
                );
              }
            }
            const targets = [...(outgoing.get(role) ?? new Set<string>())].sort(compareText);
            if (
              Number.isFinite(bounds.maxTotal) &&
              forcedDistinctCount(targets) >= bounds.maxTotal &&
              !targets.some((value) => {
                chargeStep();
                return groupCompatibleWithClass(value, target);
              })
            ) {
              failIndividual(
                `Individual ${rep} has an existential restriction on ${roleDisplayName(role)} targeting ${target}, but its existing values are incompatible and cardinality leaves no room for another value.`,
              );
            }
          }
        }
      }
      // Data fact range/universal/cardinality consistency per individual group.
      const dataConstraintsCache = new Map<
        string,
        {
          cardsByProperty: Map<
            string,
            Array<{
              property: string;
              kind: 'min' | 'max' | 'exact';
              value: number;
              datatype?: OntologyDataDatatype;
            }>
          >;
          universalsByProperty: Map<
            string,
            Array<{ property: string; datatype: OntologyDataDatatype }>
          >;
          existentialsByProperty: Map<
            string,
            Array<{ property: string; datatype: OntologyDataDatatype; minCount: number }>
          >;
        }
      >();
      const dataConstraintsForRep = (rep: string) => {
        const cached = dataConstraintsCache.get(rep);
        if (cached) return cached;
        const cardsByProperty = new Map<
          string,
          Array<{
            property: string;
            kind: 'min' | 'max' | 'exact';
            value: number;
            datatype?: OntologyDataDatatype;
          }>
        >();
        const existentialsByProperty = new Map<
          string,
          Array<{ property: string; datatype: OntologyDataDatatype; minCount: number }>
        >();
        const closure = typeClosureByGroup.get(rep) ?? new Set<string>();
        for (const type of closure) {
          chargeStep();
          for (const card of dataCardinalityByOwner.get(type) ?? []) {
            chargeStep();
            const entries = cardsByProperty.get(card.property) ?? [];
            entries.push(card);
            cardsByProperty.set(card.property, entries);
          }
          for (const existential of dataExistentialByOwner.get(type) ?? []) {
            chargeStep();
            const entries = existentialsByProperty.get(existential.property) ?? [];
            entries.push(existential);
            existentialsByProperty.set(existential.property, entries);
          }
        }
        const contributingOwners = dataUniversalOwnerList.filter((owner) =>
          closure.has(owner),
        );
        const signature = JSON.stringify(contributingOwners);
        let universalsByProperty =
          dataUniversalFactsByPropertyByOwnerSignatureCache.get(signature);
        if (!universalsByProperty) {
          const byProperty = new Map<
            string,
            Array<{ property: string; datatype: OntologyDataDatatype }>
          >();
          const seenUniversals = new Set<string>();
          for (const owner of contributingOwners) {
            for (const fact of directDataUniversalFactsByOwner.get(owner) ?? []) {
              chargeStep();
              const key = JSON.stringify([fact.property, fact.datatype]);
              if (seenUniversals.has(key)) continue;
              seenUniversals.add(key);
              const entries = byProperty.get(fact.property) ?? [];
              entries.push(fact);
              byProperty.set(fact.property, entries);
            }
          }
          for (const entries of byProperty.values()) {
            entries.sort(
              (left, right) =>
                compareText(left.property, right.property) ||
                compareText(left.datatype, right.datatype),
            );
          }
          universalsByProperty = byProperty;
          dataUniversalFactsByPropertyByOwnerSignatureCache.set(
            signature,
            universalsByProperty,
          );
        }
        const index = { cardsByProperty, universalsByProperty, existentialsByProperty };
        dataConstraintsCache.set(rep, index);
        return index;
      };
      for (const rep of groupReps) {
        chargeStep();
        const dataByProperty = dataFacts.get(rep) ?? new Map<string, Map<string, OntologyDataLiteral>>();
        const classDataConstraints = dataConstraintsForRep(rep);
        const properties = new Set<string>([
          ...dataByProperty.keys(),
          ...classDataConstraints.cardsByProperty.keys(),
          ...classDataConstraints.existentialsByProperty.keys(),
        ]);
        for (const property of [...properties].sort(compareText)) {
          chargeStep();
          const entries = dataByProperty.get(property) ?? new Map<string, OntologyDataLiteral>();
          const literals = [...entries.values()];
          const superClosure =
            dataPropertySuperClosure.get(property) ?? new Set<string>([property]);
          const effectiveUniversalDatatypes = new Set<OntologyDataDatatype>();
          for (const universal of classDataConstraints.universalsByProperty.get(property) ?? []) {
            chargeStep();
            if (superClosure.has(universal.property)) {
              effectiveUniversalDatatypes.add(universal.datatype);
            }
          }
          const propertyConstraints = [
            ...new Set([
              ...(dataPropertyEffectiveRangeConstraints.get(property) ?? []),
              ...effectiveUniversalDatatypes,
            ]),
          ].sort(compareText);
          for (const literal of literals) {
            chargeStep();
            for (const datatype of dataPropertyEffectiveRangeConstraints.get(property) ?? []) {
              chargeStep();
              if (!ontologyLiteralSatisfiesDatatype(literal, datatype)) {
                failIndividual(
                  `Individual ${rep} has data property ${property} value incompatible with its effective range (${datatype}).`,
                );
              }
            }
            for (const datatype of effectiveUniversalDatatypes) {
              chargeStep();
              if (!ontologyLiteralSatisfiesDatatype(literal, datatype)) {
                failIndividual(
                  `Individual ${rep} has data property ${property} value incompatible with universal datatype ${datatype}.`,
                );
              }
            }
          }
          let minTotalNumeric = 0;
          let maxTotal = dataPropertyEffectiveFunctional.get(property) === true
            ? 1
            : Number.POSITIVE_INFINITY;
          const qualifiedMax = new Map<OntologyDataDatatype, number>();
          const qualifiedMin = new Map<OntologyDataDatatype, number>();
          for (const card of classDataConstraints.cardsByProperty.get(property) ?? []) {
            chargeStep();
            if (card.kind === 'min' || card.kind === 'exact') {
              minTotalNumeric = Math.max(minTotalNumeric, card.value);
              if (card.datatype !== undefined && card.value > 0) {
                qualifiedMin.set(
                  card.datatype,
                  Math.max(qualifiedMin.get(card.datatype) ?? 0, card.value),
                );
              }
            }
            if (card.kind !== 'max' && card.kind !== 'exact') continue;
            if (card.datatype === undefined) maxTotal = Math.min(maxTotal, card.value);
            else {
              qualifiedMax.set(
                card.datatype,
                Math.min(
                  qualifiedMax.get(card.datatype) ?? Number.POSITIVE_INFINITY,
                  card.value,
                ),
              );
            }
          }
          if (minTotalNumeric > maxTotal) {
            failIndividual(
              `Individual ${rep} violates data cardinality bounds on property ${property}: requires at least ${minTotalNumeric} but allows at most ${maxTotal}.`,
            );
          }
          if (literals.length > 0 && maxTotal === 0) {
            failIndividual(
              `Individual ${rep} has data property ${property} values but max cardinality is 0.`,
            );
          }
          const distinctValueKeys = new Set(
            literals.map((literal) => ontologyDataLiteralValueKey(literal)),
          );
          if (distinctValueKeys.size > maxTotal) {
            failIndividual(
              `Individual ${rep} violates max data cardinality ${maxTotal} for property ${property} with ${distinctValueKeys.size} distinct values.`,
            );
          }
          for (const [datatype, maxValue] of [...qualifiedMax.entries()].sort((a, b) =>
            compareText(a[0], b[0]),
          )) {
            const inType = new Map<string, OntologyDataLiteral>();
            for (const literal of literals) {
              chargeStep();
              if (!ontologyLiteralSatisfiesDatatype(literal, datatype)) continue;
              inType.set(ontologyDataLiteralValueKey(literal), literal);
            }
            if (inType.size > maxValue) {
              failIndividual(
                `Individual ${rep} violates qualified max data cardinality ${maxValue} for property ${property} and datatype ${datatype}.`,
              );
            }
          }
          const requiredMinimums = new Map<OntologyDataDatatype, number>(qualifiedMin);
          for (const existential of
            classDataConstraints.existentialsByProperty.get(property) ?? []) {
            chargeStep();
            requiredMinimums.set(
              existential.datatype,
              Math.max(
                requiredMinimums.get(existential.datatype) ?? 0,
                existential.minCount,
              ),
            );
          }
          if (Number.isFinite(maxTotal) && requiredMinimums.size > 0) {
            const literalsByValue = new Map<string, OntologyDataLiteral[]>();
            for (const literal of literals) {
              chargeStep();
              const key = ontologyDataLiteralValueKey(literal);
              const existing = literalsByValue.get(key) ?? [];
              existing.push(literal);
              literalsByValue.set(key, existing);
            }
            const countSatisfying = (datatype: OntologyDataDatatype): number => {
              let count = 0;
              for (const values of literalsByValue.values()) {
                chargeStep();
                for (const literal of values) {
                  chargeStep();
                  if (ontologyLiteralSatisfiesDatatype(literal, datatype)) {
                    count += 1;
                    break;
                  }
                }
              }
              return count;
            };
            const requiredFor = (datatype: OntologyDataDatatype): number =>
              requiredMinimums.get(datatype) ?? 0;
            const newString = Math.max(
              0,
              requiredFor(XSD_STRING_DATATYPE) - countSatisfying(XSD_STRING_DATATYPE),
            );
            const newBoolean = Math.max(
              0,
              requiredFor(XSD_BOOLEAN_DATATYPE) - countSatisfying(XSD_BOOLEAN_DATATYPE),
            );
            const newInteger = Math.max(
              0,
              requiredFor(XSD_INTEGER_DATATYPE) - countSatisfying(XSD_INTEGER_DATATYPE),
            );
            const newDecimal = Math.max(
              0,
              requiredFor(XSD_DECIMAL_DATATYPE) - countSatisfying(XSD_DECIMAL_DATATYPE),
            );
            const newValuesNeeded =
              newString + newBoolean + Math.max(newInteger, newDecimal);
            const freeSlots = Math.max(0, maxTotal - distinctValueKeys.size);
            if (newValuesNeeded > freeSlots) {
              failIndividual(
                `Individual ${rep} requires at least ${newValuesNeeded} additional distinct data values for property ${property} across disjoint datatype families, but only ${freeSlots} cardinality slot(s) remain.`,
              );
            }
          }
          for (const [datatype, minCount] of [...requiredMinimums.entries()].sort((a, b) =>
            compareText(a[0], b[0]),
          )) {
            chargeStep();
            if (minCount <= 0) continue;
            if (
              ontologyDatatypeIntersection([datatype, ...propertyConstraints]) === null
            ) {
              failIndividual(
                `Individual ${rep} requires a ${datatype} value for data property ${property} incompatible with its effective range/universal constraints.`,
              );
            }
            const existingSatisfying = new Set<string>();
            for (const literal of literals) {
              chargeStep();
              if (ontologyLiteralSatisfiesDatatype(literal, datatype)) {
                existingSatisfying.add(ontologyDataLiteralValueKey(literal));
              }
            }
            if (Number.isFinite(maxTotal)) {
              const available =
                existingSatisfying.size +
                Math.max(0, maxTotal - distinctValueKeys.size);
              if (available < minCount) {
                failIndividual(
                  `Individual ${rep} requires at least ${minCount} distinct ${datatype} values for data property ${property} but its cardinality/values allow at most ${available}.`,
                );
              }
            }
          }
        }
      }
      // OneOf membership constraints and forced merges/inconsistencies.
      for (const rep of groupReps) {
        const closure = typeClosureByGroup.get(rep)!;
        for (const type of closure) {
          chargeStep();
          for (const members of oneOfConstraintByOwner.get(type) ?? []) {
            chargeStep();
            const memberGroups = [
              ...new Set(
                members.map((individual) => {
                  chargeStep();
                  return individualFind.find(individual);
                }),
              ),
            ].sort(compareText);
            if (memberGroups.includes(rep)) continue;
            const possible = memberGroups.filter((member) => {
              chargeStep();
              return groupCanMerge(rep, member);
            });
            if (possible.length === 0) {
              failIndividual(
                `Individual ${rep} is typed with ${type} but cannot equal any enumerated individual.`,
              );
            }
            if (possible.length === 1) {
              queueMerge(rep, possible[0]!);
            }
          }
        }
      }
      if (pendingMerges.length > 0) {
        applyPendingMerges();
        continue;
      }
      // Class key inference/consistency.
      const dataEntriesForProperty = (
        map: Map<string, Map<string, OntologyDataLiteral>> | undefined,
        property: string,
      ): Array<[string, OntologyDataLiteral]> =>
        [...(map?.get(property) ?? new Map<string, OntologyDataLiteral>()).entries()];
      for (const keyAxiom of normalizedClassKeys) {
        const members = groupReps.filter((rep) => {
          chargeStep();
          return typeClosureByGroup.get(rep)?.has(keyAxiom.class_id) === true;
        });
        if (members.length < 2) continue;
        const valuesByGroup = new Map<
          string,
          Map<string, { objectGroups: Set<string>; dataValues: Set<string> }>
        >();
        for (const rep of members) {
          chargeStep();
          const perProperty = new Map<
            string,
            { objectGroups: Set<string>; dataValues: Set<string> }
          >();
          for (const property of keyAxiom.properties) {
            chargeStep();
            if (dataPropertyIds.has(property)) {
              const dataValues = new Set<string>();
              for (const [, literal] of dataEntriesForProperty(dataFacts.get(rep), property)) {
                chargeStep();
                dataValues.add(ontologyDataLiteralValueKey(literal));
              }
              perProperty.set(property, { objectGroups: new Set(), dataValues });
            } else {
              const role = propertyGroupKeyOf.get(property);
              if (!role) continue;
              const objectGroups = new Set<string>();
              for (const target of outgoingByGroup.get(rep)?.get(role) ?? []) {
                chargeStep();
                objectGroups.add(individualFind.find(target));
              }
              perProperty.set(property, { objectGroups, dataValues: new Set() });
            }
          }
          valuesByGroup.set(rep, perProperty);
        }
        for (let leftIndex = 0; leftIndex < members.length; leftIndex += 1) {
          for (let rightIndex = leftIndex + 1; rightIndex < members.length; rightIndex += 1) {
            chargeStep();
            const left = members[leftIndex]!;
            const right = members[rightIndex]!;
            if (left === right) continue;
            let matches = true;
            for (const property of keyAxiom.properties) {
              chargeStep();
              const leftValues = valuesByGroup.get(left)?.get(property);
              const rightValues = valuesByGroup.get(right)?.get(property);
              if (!leftValues || !rightValues) {
                matches = false;
                break;
              }
              if (dataPropertyIds.has(property)) {
                if (leftValues.dataValues.size === 0 || rightValues.dataValues.size === 0) {
                  matches = false;
                  break;
                }
                let common = false;
                for (const value of leftValues.dataValues) {
                  chargeStep();
                  if (rightValues.dataValues.has(value)) {
                    common = true;
                    break;
                  }
                }
                if (!common) {
                  matches = false;
                  break;
                }
              } else {
                if (leftValues.objectGroups.size === 0 || rightValues.objectGroups.size === 0) {
                  matches = false;
                  break;
                }
                let common = false;
                for (const value of leftValues.objectGroups) {
                  chargeStep();
                  if (rightValues.objectGroups.has(value)) {
                    common = true;
                    break;
                  }
                }
                if (!common) {
                  matches = false;
                  break;
                }
              }
            }
            if (!matches) continue;
            if (!groupCanMerge(left, right)) {
              failIndividual(
                `Class key on ${keyAxiom.class_id} forces distinct/incompatible individuals ${left} and ${right} to be equal.`,
              );
            }
            queueMerge(left, right);
          }
        }
      }
      if (pendingMerges.length > 0) {
        applyPendingMerges();
        continue;
      }
      finalIndividualTypeClosures = new Map<string, Set<string>>();
      for (const rep of groupReps) {
        const closure = typeClosureByGroup.get(rep) ?? new Set<string>();
        for (const member of membersByRep.get(rep) ?? [rep]) {
          finalIndividualTypeClosures.set(member, new Set(closure));
        }
      }
      const finalRepById = new Map<string, string>();
      for (const id of individualIdsList) {
        chargeStep();
        finalRepById.set(id, individualFind.find(id));
      }
      const finalExplicitDifferent = new Set<string>();
      for (const [left, right] of normalizedIndividualDifferentFrom) {
        chargeStep();
        const leftRep = finalRepById.get(left) ?? left;
        const rightRep = finalRepById.get(right) ?? right;
        finalExplicitDifferent.add(pairKey(leftRep, rightRep));
      }
      finalIndividualGroupInfo = {
        repById: finalRepById,
        explicitDifferent: finalExplicitDifferent,
      };
      break;
    }
  }
  if (supportsIndividuals && finalIndividualTypeClosures !== null) {
    const finalClassFacts = hasFactReasoning
      ? collectPropertyFacts(ancestorSets)
      : null;
    const finalTypes = finalIndividualTypeClosures;
    const finalGroupRepOf = (individualId: string): string =>
      finalIndividualGroupInfo?.repById.get(individualId) ??
      classLevelIndividualRep(individualId);
    const finalExplicitDifferent =
      finalIndividualGroupInfo?.explicitDifferent ?? classLevelExplicitDifferent;
    const finalOneOfCompatible = makeOneOfGroupsCompatible(
      finalTypes,
      finalGroupRepOf,
      finalExplicitDifferent,
    );
    const lateUniversalByPropertyByClass = new Map<string, Map<string, string[]>>();
    if (finalClassFacts) {
      const emptyUniversalByProperty = new Map<string, string[]>();
      const universalByFactsArray = new WeakMap<object, Map<string, string[]>>();
      for (const id of ids) {
        chargeStep();
        const facts = finalClassFacts.universal.get(id) ?? [];
        if (facts.length === 0) {
          lateUniversalByPropertyByClass.set(id, emptyUniversalByProperty);
          continue;
        }
        let universalByProperty = universalByFactsArray.get(facts);
        if (!universalByProperty) {
          universalByProperty = new Map<string, string[]>();
          for (const universal of facts) {
            chargeStep();
            const targets = universalByProperty.get(universal.property) ?? [];
            if (!targets.includes(universal.target)) targets.push(universal.target);
            universalByProperty.set(universal.property, targets);
          }
          universalByFactsArray.set(facts, universalByProperty);
        }
        lateUniversalByPropertyByClass.set(id, universalByProperty);
      }
    }
    const lateFacts = finalClassFacts ?? {
      objectHasValues: new Map<string, ReadonlyArray<{ role: string; individual: string }>>(),
      cardinalityFacts: new Map<
        string,
        ReadonlyArray<{
          role: string;
          kind: 'min' | 'max' | 'exact';
          value: number;
          target?: string;
        }>
      >(),
    };
    const emptyUniversalIndex: ReadonlyMap<string, string[]> = new Map();
    const findLateFactConflict = (id: string): string | null => {
      if (!finalClassFacts) return null;
      const universalByProperty =
        lateUniversalByPropertyByClass.get(id) ?? emptyUniversalIndex;
      const targetsConflict = (targets: string[]): boolean => {
        for (const target of targets) {
          chargeStep();
          if (incompatibility(target, target).conflict) return true;
        }
        for (let leftIndex = 0; leftIndex < targets.length; leftIndex += 1) {
          for (let rightIndex = leftIndex + 1; rightIndex < targets.length; rightIndex += 1) {
            chargeStep();
            if (incompatibility(targets[leftIndex]!, targets[rightIndex]!).conflict) {
              return true;
            }
          }
        }
        return false;
      };
      for (const fact of finalClassFacts.existential.get(id) ?? []) {
        chargeStep();
        if (emptyRoles.has(fact.property)) {
          return `class ${id} has an existential restriction on empty property role ${roleDisplayName(fact.property)}`;
        }
        const targets = [
          ...new Set([
            fact.target,
            ...(roleEffectiveRanges.get(fact.property) ?? []),
            ...(universalByProperty.get(fact.property) ?? []),
          ]),
        ];
        if (targetsConflict(targets)) {
          return `class ${id} has an existential restriction whose target/role constraints are unsatisfiable`;
        }
      }
      for (const card of finalClassFacts.cardinalityFacts.get(id) ?? []) {
        if (
          (card.kind !== 'min' && card.kind !== 'exact') ||
          card.value <= 0
        ) {
          continue;
        }
        chargeStep();
        if (emptyRoles.has(card.role)) {
          return `class ${id} has a positive cardinality restriction on empty property role ${roleDisplayName(card.role)}`;
        }
        const targets = [
          ...new Set([
            ...(card.target !== undefined ? [card.target] : []),
            ...(roleEffectiveRanges.get(card.role) ?? []),
            ...(universalByProperty.get(card.role) ?? []),
          ]),
        ];
        if (targetsConflict(targets)) {
          return `class ${id} has a positive cardinality restriction whose target/role constraints are unsatisfiable`;
        }
      }
      return null;
    };
    let addedLateUnsatisfiable = false;
    for (const id of ids) {
      chargeStep();
      if (unsatisfiableReasons.has(id)) continue;
      const reason =
        findOneOfEnumerationClassConflict(id, finalOneOfCompatible, finalGroupRepOf) ??
        findObjectHasValueClassConflict(
          id,
          lateFacts,
          finalTypes,
          finalGroupRepOf,
          finalExplicitDifferent,
          lateUniversalByPropertyByClass.get(id) ?? emptyUniversalIndex,
        );
      if (reason) {
        unsatisfiableReasons.set(id, reason);
        addedLateUnsatisfiable = true;
      }
    }
    if (addedLateUnsatisfiable) {
      let changed = true;
      let lateRounds = 0;
      while (changed) {
        changed = false;
        lateRounds += 1;
        if (lateRounds > ONTOLOGY_MAX_FIXPOINT_ROUNDS) {
          throw new OntologyNormalizationError(
            'OWL_REASONING_BUDGET_EXCEEDED',
            `Ontology normalization exceeded ${ONTOLOGY_MAX_FIXPOINT_ROUNDS} fixpoint rounds.`,
          );
        }
        for (const id of ids) {
          chargeStep();
          if (unsatisfiableReasons.has(id)) continue;
          const reason =
            findOneOfEnumerationClassConflict(
              id,
              finalOneOfCompatible,
              finalGroupRepOf,
            ) ??
            findObjectHasValueClassConflict(
              id,
              lateFacts,
              finalTypes,
              finalGroupRepOf,
              finalExplicitDifferent,
              lateUniversalByPropertyByClass.get(id) ?? emptyUniversalIndex,
            ) ??
            findLateFactConflict(id);
          if (reason) {
            unsatisfiableReasons.set(id, reason);
            changed = true;
          }
        }
      }
    }
    if (addedLateUnsatisfiable || unsatisfiableReasons.size > 0) {
      for (const [individualId, typeSet] of finalTypes) {
        chargeStep();
        for (const type of typeSet) {
          if (unsatisfiableReasons.has(type)) {
            throw new OntologyNormalizationError(
              'OWL_INDIVIDUAL_INCONSISTENT',
              `Individual ${individualId} is typed with an unsatisfiable class: ${type}.`,
            );
          }
        }
      }
    }
    if (addedLateUnsatisfiable) {
      unsatisfiableClasses = [...unsatisfiableReasons.keys()].sort(compareText);
    }
  }

  let outputConcepts = normalizedConcepts;
  let outputDirectParentsRecord: Record<string, string[]> = Object.fromEntries(
    ids.map((id) => [id, [...(directParents.get(id) ?? [])]]),
  );
  let outputAncestorsRecord: Record<string, string[]> = Object.fromEntries(
    ids.map((id) => [id, [...ancestorSets.get(id)!].sort(compareText)]),
  );
  let outputDisjointPairs = disjointPairs;
  let outputUnionConstraints = unionConstraints;
  let outputUnsatisfiableClasses = unsatisfiableClasses;
  let outputUnsatisfiableReasons = unsatisfiableReasons;
  if (compiledExpressions) {
    outputConcepts = normalizedConcepts.filter((concept) => realIdSet.has(concept.id));
    outputAncestorsRecord = Object.fromEntries(
      realIds.map((id) => [
        id,
        [...new Set([...(ancestorSets.get(id) ?? new Set<string>())].filter((entry) => realIdSet.has(entry)))].sort(
          compareText,
        ),
      ]),
    );
    outputDirectParentsRecord = Object.fromEntries(
      realIds.map((id) => {
        const direct = new Set<string>();
        const visited = new Set<string>();
        const queue = [...(directParents.get(id) ?? [])];
        for (let index = 0; index < queue.length; index += 1) {
          const current = queue[index]!;
          if (current === id || visited.has(current)) continue;
          visited.add(current);
          if (realIdSet.has(current)) {
            direct.add(current);
            continue;
          }
          for (const parent of directParents.get(current) ?? []) {
            if (!visited.has(parent)) queue.push(parent);
          }
        }
        return [id, [...direct].sort(compareText)];
      }),
    );
    outputDisjointPairs = disjointPairs.filter(
      ([left, right]) => realIdSet.has(left) && realIdSet.has(right),
    );
    outputUnionConstraints = unionConstraints.filter(
      (constraint) =>
        realIdSet.has(constraint.owner) &&
        constraint.members.every((member) => realIdSet.has(member)),
    );
    outputUnsatisfiableClasses = unsatisfiableClasses.filter((id) => realIdSet.has(id));
    outputUnsatisfiableReasons = new Map(
      outputUnsatisfiableClasses.map((id) => [id, unsatisfiableReasons.get(id)!]),
    );
  }
  const outputSubclassKeys = new Set<string>();
  for (const concept of outputConcepts) {
    for (const parent of concept.parents ?? []) {
      outputSubclassKeys.add(`${concept.id}\u0000${parent}`);
    }
  }
  const propertyRestrictionCount = ontologyProfileSupportsObjectProperties(reasoningProfile)
    ? [...outputEquivalenceEntries, ...outputSubclassExpressions].reduce(
        (sum, entry) => sum + classExpressionRestrictionCount(entry.expression),
        0,
      )
    : 0;
  const normalizedIndividuals: NormalizedOntologyIndividual[] = supportsIndividuals
    ? [...individualById.values()]
        .map((individual) => ({
          id: individual.id,
          types: [...individual.types].sort(compareText),
        }))
        .sort((left, right) => compareText(left.id, right.id))
    : [];
  return {
    reasoning_profile: reasoningProfile,
    kind: document.kind,
    concepts: outputConcepts,
    equivalences: outputEquivalenceEntries,
    subclass_expressions: outputSubclassExpressions,
    properties: normalizedProperties,
    ...(supportsIndividuals
      ? {
          individuals: normalizedIndividuals,
          individual_same_as: normalizedIndividualSameAs,
          individual_different_from: normalizedIndividualDifferentFrom,
          object_property_assertions: normalizedObjectAssertions,
          data_property_assertions: normalizedDataAssertions,
          class_keys: normalizedClassKeys,
        }
      : {}),
    imports: [...new Set((document.imports ?? []).map(formatOntologyImportRef))].sort(compareText),
    equivalence_groups: publicEquivalenceGroups,
    direct_parents: outputDirectParentsRecord,
    ancestors: outputAncestorsRecord,
    disjoint_pairs: outputDisjointPairs,
    union_constraints: outputUnionConstraints,
    unsatisfiable_classes: outputUnsatisfiableClasses,
    unsatisfiable_reasons: Object.fromEntries(
      outputUnsatisfiableClasses.map((id) => [id, outputUnsatisfiableReasons.get(id)!]),
    ),
    axiom_counts: {
      concepts: outputConcepts.length,
      subclass_relationships: outputSubclassKeys.size,
      disjoint_pairs: outputDisjointPairs.length,
      equivalences: outputEquivalenceEntries.length,
      subclass_expressions: outputSubclassExpressions.length,
      ...(ontologyProfileSupportsObjectProperties(reasoningProfile)
        ? {
            properties: normalizedProperties.length,
            property_restrictions: propertyRestrictionCount,
          }
        : {}),
      ...(supportsIndividuals
        ? {
            individuals: normalizedIndividuals.length,
            individual_assertions:
              normalizedObjectAssertions.length + normalizedDataAssertions.length,
            class_keys: normalizedClassKeys.length,
          }
        : {}),
    },
    areDisjoint,
    incompatibility,
  };
}

export function assertOntologySatisfiable(document: OntologyDocument): NormalizedOntology {
  const normalized = normalizeOntologyDocument(document);
  if (normalized.unsatisfiable_classes.length > 0) {
    const first = normalized.unsatisfiable_classes[0]!;
    const more =
      normalized.unsatisfiable_classes.length > 1
        ? ` (and ${normalized.unsatisfiable_classes.length - 1} more)`
        : '';
    throw new OntologyNormalizationError(
      'OWL_ONTOLOGY_UNSATISFIABLE',
      `Ontology has unsatisfiable classes: ${normalized.unsatisfiable_reasons[first]}${more}`,
    );
  }
  return normalized;
}

/** Deterministic semantic signature over the normalized model. */
export function normalizedModelSemanticSignature(normalized: NormalizedOntology): string {
  const canonicalPairs = [
    ...new Map(
      normalized.disjoint_pairs.map(([left, right]) => {
        const pair = canonicalPair(left, right);
        return [JSON.stringify(pair), pair] as const;
      }),
    ).values(),
  ].sort(comparePairs);
  const sortedRecord = (record: Record<string, string[]>): Record<string, string[]> =>
    Object.fromEntries(
      Object.keys(record)
        .sort(compareText)
        .map((key) => [key, [...record[key]!].sort(compareText)]),
    );
  return canonicalJsonString({
    kind: normalized.kind,
    concepts: normalized.concepts
      .map((concept) => ({
        id: concept.id,
        label: concept.label ? concept.label : null,
        ...(concept.aliases && concept.aliases.length > 0
          ? { aliases: concept.aliases }
          : {}),
      }))
      .sort((left, right) => compareText(left.id, right.id)),
    equivalences: normalized.equivalences,
    subclass_expressions: normalized.subclass_expressions,
    ...(ontologyProfileSupportsObjectProperties(normalized.reasoning_profile)
      ? { properties: normalized.properties }
      : {}),
    ...(ontologyProfileSupportsIndividuals(normalized.reasoning_profile)
      ? {
          individuals: normalized.individuals ?? [],
          individual_same_as: normalized.individual_same_as ?? [],
          individual_different_from: normalized.individual_different_from ?? [],
          object_property_assertions: normalized.object_property_assertions ?? [],
          data_property_assertions: normalized.data_property_assertions ?? [],
          class_keys: normalized.class_keys ?? [],
        }
      : {}),
    imports: normalized.imports,
    equivalence_groups: normalized.equivalence_groups,
    direct_parents: sortedRecord(normalized.direct_parents),
    ancestors: sortedRecord(normalized.ancestors),
    disjoint_pairs: canonicalPairs,
    unsatisfiable_classes: normalized.unsatisfiable_classes,
  });
}

export function normalizedOntologySemanticSignature(document: OntologyDocument): string {
  return normalizedModelSemanticSignature(normalizeOntologyDocument(document));
}

export function normalizedModelSha256(normalized: NormalizedOntology): string {
  return createHash('sha256')
    .update(normalizedModelSemanticSignature(normalized), 'utf8')
    .digest('hex');
}
