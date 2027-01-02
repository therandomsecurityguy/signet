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
  type OntologyConcept,
  type OntologyDocument,
  type OntologyEquivalence,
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

export type NormalizedOntology = {
  reasoning_profile: OntologyReasoningProfile;
  kind: OntologyDocument['kind'];
  concepts: OntologyConcept[];
  equivalences: OntologyEquivalence[];
  subclass_expressions: OntologySubclassExpression[];
  properties: NormalizedOntologyProperty[];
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
      current.type === 'dataCardinality'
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
      current.type === 'dataCardinality'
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
    expression.type === 'dataCardinality'
  ) {
    return true;
  }
  if (expression.type === 'class') return false;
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
    expression.type === 'dataCardinality'
  ) {
    return 1;
  }
  if (expression.type === 'class') return 0;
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
    expression.type === 'dataCardinality'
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
    depth: depth + 1,
    ...(options.nodeBudget ? { nodeBudget: options.nodeBudget } : {}),
  };
  const knownDataProperties = options.knownDataProperties ?? new Set<string>();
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
  allowCardinality: boolean;
  allowHasSelf: boolean;
  allowDataProperties: boolean;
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
  const rawEquivalences = document.equivalences ?? [];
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
    if (!concept || typeof concept.id !== 'string' || concept.id.length === 0) {
      throw new OntologyNormalizationError('OWL_CONCEPT_ID_INVALID', 'Concept requires a non-empty string id.');
    }
    if (conceptById.has(concept.id)) {
      throw new OntologyNormalizationError(
        'OWL_DUPLICATE_CONCEPT',
        `Ontology contains duplicate concept id: ${concept.id}`,
      );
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
    if (!property || typeof property.id !== 'string' || property.id.length === 0 || /[\x00-\x1f\x7f]/.test(property.id)) {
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
      allowCardinality: supportsCardinality,
      allowHasSelf: supportsHasSelf,
      allowDataProperties: supportsDataProperties,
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
  const derivedExistentialFacts: DerivedExistentialFact[] = [];
  const derivedExistentialKeys = new Set<string>();
  const collectPropertyFacts = (ancestorMap: Map<string, Set<string>>) => {
    const existential = new Map<string, Array<{ property: string; target: string }>>();
    const universal = new Map<string, Array<{ property: string; target: string }>>();
    const selfRoles = new Map<string, Set<string>>();
    const cardinalityFacts = new Map<string, NormalizedCardinalityFact[]>();
    const addFact = (
      map: Map<string, Array<{ property: string; target: string }>>,
      id: string,
      property: string,
      target: string,
    ): void => {
      const entries = map.get(id) ?? [];
      if (!entries.some((entry) => entry.property === property && entry.target === target)) {
        entries.push({ property, target });
        map.set(id, entries);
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
      for (const fact of restrictionFacts) {
        if (!classAncestors.has(fact.owner)) continue;
        if (fact.quantifier === 'some') {
          for (const propagated of roleSuperClosure.get(fact.property) ?? [fact.property]) {
            addFact(existential, id, propagated, fact.target);
          }
        } else {
          for (const propagated of roleSubRolesOf.get(fact.property) ?? [fact.property]) {
            addFact(universal, id, propagated, fact.target);
          }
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
      if (hasSelfAxioms.length > 0) {
        const roles = new Set<string>();
        for (const axiom of hasSelfAxioms) {
          chargeStep();
          if (!classAncestors.has(axiom.owner)) continue;
          for (const propagated of roleSuperClosure.get(axiom.role) ?? [axiom.role]) {
            roles.add(propagated);
          }
          const inverse = invRole.get(axiom.role)!;
          for (const propagated of roleSuperClosure.get(inverse) ?? [inverse]) {
            roles.add(propagated);
          }
        }
        if (roles.size > 0) {
          selfRoles.set(id, roles);
          for (const role of roles) {
            addFact(existential, id, role, id);
          }
        }
      }
      if (cardinalityAxioms.length > 0) {
        const factsForClass: NormalizedCardinalityFact[] = [];
        const seenFacts = new Set<string>();
        for (const axiom of cardinalityAxioms) {
          chargeStep();
          if (!classAncestors.has(axiom.owner)) continue;
          const key = `${axiom.role}\u0000${axiom.kind}\u0000${String(axiom.value)}\u0000${axiom.target ?? ''}`;
          if (seenFacts.has(key)) continue;
          seenFacts.add(key);
          const fact: NormalizedCardinalityFact = {
            role: axiom.role,
            kind: axiom.kind,
            value: axiom.value,
            ...(axiom.target !== undefined ? { target: axiom.target } : {}),
          };
          factsForClass.push(fact);
          if (
            (axiom.kind === 'min' || axiom.kind === 'exact') &&
            axiom.value > 0 &&
            axiom.target !== undefined
          ) {
            for (const propagated of roleSuperClosure.get(axiom.role) ?? [axiom.role]) {
              addFact(existential, id, propagated, axiom.target);
            }
          }
        }
        if (factsForClass.length > 0) {
          factsForClass.sort(
            (left, right) =>
              compareText(left.role, right.role) ||
              compareText(left.kind, right.kind) ||
              left.value - right.value ||
              compareText(left.target ?? '', right.target ?? ''),
          );
          cardinalityFacts.set(id, factsForClass);
        }
      }
    }
    for (const entries of existential.values()) {
      entries.sort((left, right) => compareText(left.property, right.property) || compareText(left.target, right.target));
    }
    for (const entries of universal.values()) {
      entries.sort((left, right) => compareText(left.property, right.property) || compareText(left.target, right.target));
    }
    return { existential, universal, selfRoles, cardinalityFacts };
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
  const collectDataPropertyFacts = (ancestorMap: Map<string, Set<string>>) => {
    const existential = new Map<string, NormalizedDataRestrictionFact[]>();
    const universal = new Map<string, NormalizedDataRestrictionFact[]>();
    const hasValues = new Map<string, NormalizedDataHasValueFact[]>();
    const cardinality = new Map<string, NormalizedDataCardinalityFact[]>();
    const restrictionKeys = { some: new Set<string>(), all: new Set<string>() };
    const factCounts = new Map<string, number>();
    const recordFact = (id: string): void => {
      const count = (factCounts.get(id) ?? 0) + 1;
      if (count > ONTOLOGY_MAX_DATA_FACTS_PER_CLASS) {
        throw new OntologyNormalizationError(
          'OWL_REASONING_BUDGET_EXCEEDED',
          `Ontology data property reasoning exceeded ${ONTOLOGY_MAX_DATA_FACTS_PER_CLASS} materialized facts for class ${id}.`,
        );
      }
      factCounts.set(id, count);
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
      for (const fact of dataRestrictionFacts) {
        chargeStep();
        if (!classAncestors.has(fact.owner)) continue;
        const propagatedRoles =
          fact.quantifier === 'some'
            ? (dataPropertySuperClosure.get(fact.property) ?? [fact.property])
            : (dataPropertySubPropertiesOf.get(fact.property) ?? [fact.property]);
        for (const propagated of propagatedRoles) {
          addRestrictionFact(fact.quantifier, id, propagated, fact.datatype);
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
      if (dataCardinalityAxioms.length > 0) {
        const cardEntries: NormalizedDataCardinalityFact[] = [];
        const seenCards = new Set<string>();
        const addCard = (
          propagated: string,
          kind: 'min' | 'max' | 'exact',
          value: number,
          datatype: OntologyDataDatatype | undefined,
        ): void => {
          chargeStep();
          const key = `${propagated}\u0000${kind}\u0000${String(value)}\u0000${datatype ?? ''}`;
          if (seenCards.has(key)) return;
          seenCards.add(key);
          recordFact(id);
          cardEntries.push({
            property: propagated,
            kind,
            value,
            ...(datatype !== undefined ? { datatype } : {}),
          });
          if ((kind === 'min' || kind === 'exact') && value > 0 && datatype !== undefined) {
            addRestrictionFact('some', id, propagated, datatype);
          }
        };
        for (const axiom of dataCardinalityAxioms) {
          chargeStep();
          if (!classAncestors.has(axiom.owner)) continue;
          const supers = dataPropertySuperClosure.get(axiom.property) ?? [axiom.property];
          const subs = dataPropertySubPropertiesOf.get(axiom.property) ?? [axiom.property];
          if (axiom.kind === 'min') {
            for (const propagated of supers) {
              addCard(propagated, 'min', axiom.value, axiom.datatype);
            }
          } else if (axiom.kind === 'max') {
            for (const propagated of subs) {
              addCard(propagated, 'max', axiom.value, axiom.datatype);
            }
          } else {
            addCard(axiom.property, 'exact', axiom.value, axiom.datatype);
            for (const propagated of supers) {
              if (propagated !== axiom.property) {
                addCard(propagated, 'min', axiom.value, axiom.datatype);
              }
            }
            for (const propagated of subs) {
              if (propagated !== axiom.property) {
                addCard(propagated, 'max', axiom.value, axiom.datatype);
              }
            }
          }
        }
        if (cardEntries.length > 0) cardinality.set(id, cardEntries);
      }
    }
    const chargedSort = <T>(
      entries: T[],
      compare: (left: T, right: T) => number,
    ): void => {
      for (let index = 0; index < entries.length; index += 1) chargeStep();
      entries.sort((left, right) => {
        chargeStep();
        return compare(left, right);
      });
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
    for (const entries of cardinality.values()) {
      chargedSort(
        entries,
        (left, right) =>
          compareText(left.property, right.property) ||
          compareText(left.kind, right.kind) ||
          left.value - right.value ||
          compareText(left.datatype ?? '', right.datatype ?? ''),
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

  const unsatisfiableReasons = new Map<string, string>();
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
    let propertyChanged = true;
    while (propertyChanged) {
      propertyChanged = false;
      for (const id of ids) {
        if (unsatisfiableReasons.has(id)) continue;
        const existentialFacts = finalFacts.existential.get(id) ?? [];
        const selfRoles = finalFacts.selfRoles.get(id) ?? new Set<string>();
        const cardinalityFactsForClass = finalFacts.cardinalityFacts.get(id) ?? [];
        if (
          existentialFacts.length === 0 &&
          selfRoles.size === 0 &&
          cardinalityFactsForClass.length === 0
        ) {
          continue;
        }
        const universalByProperty = new Map<string, string[]>();
        for (const fact of finalFacts.universal.get(id) ?? []) {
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
        }
      }
    }
  }
  const unsatisfiableClasses = [...unsatisfiableReasons.keys()].sort(compareText);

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
  return {
    reasoning_profile: reasoningProfile,
    kind: document.kind,
    concepts: outputConcepts,
    equivalences: outputEquivalenceEntries,
    subclass_expressions: outputSubclassExpressions,
    properties: normalizedProperties,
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
