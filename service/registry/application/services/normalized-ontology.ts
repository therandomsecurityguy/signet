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
import type {
  OntologyClassExpression,
  OntologyConcept,
  OntologyDocument,
  OntologyEquivalence,
  OntologyPropertyDefinition,
  OntologyReasoningProfile,
  OntologySubclassExpression,
} from './ontology-validator.js';

export const ONTOLOGY_MAX_CONCEPTS = 4096;
export const ONTOLOGY_MAX_EXPRESSIONS = 1024;
export const ONTOLOGY_MAX_PROPERTIES = 512;
export const ONTOLOGY_MAX_DISJOINT_PAIRS = 100_000;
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
  label?: string;
  super_properties: string[];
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
    document.reasoning_profile === 'signet-owl-profile-v2' ||
    document.reasoning_profile === 'signet-owl-profile-v3' ||
    document.reasoning_profile === 'signet-owl-profile-v4' ||
    (document.equivalences !== undefined && document.equivalences.length > 0) ||
    (document.subclass_expressions !== undefined && document.subclass_expressions.length > 0) ||
    (document.properties !== undefined && document.properties.length > 0)
  );
}

export function normalizeClassExpression(
  expression: OntologyClassExpression,
  known: ReadonlySet<string>,
  knownProperties: ReadonlySet<string> = new Set(),
): OntologyClassExpression {
  if (expression.type === 'class' || expression.type === 'complement') {
    if (typeof expression.id !== 'string' || !known.has(expression.id)) {
      throw new OntologyNormalizationError(
        'OWL_UNKNOWN_CONCEPT',
        `Class expression references unknown class: ${String(expression.id)}`,
      );
    }
    return expression.type === 'class'
      ? { type: 'class', id: expression.id }
      : { type: 'complement', id: expression.id };
  }
  if (expression.type === 'restriction') {
    if (typeof expression.property !== 'string' || !knownProperties.has(expression.property)) {
      throw new OntologyNormalizationError(
        'OWL_UNKNOWN_PROPERTY',
        `Restriction references unknown property: ${String(expression.property)}`,
      );
    }
    if (expression.quantifier !== 'some' && expression.quantifier !== 'all') {
      throw new OntologyNormalizationError(
        'OWL_RESTRICTION_INVALID',
        'Restriction quantifier must be some or all.',
      );
    }
    if (typeof expression.target !== 'string' || !known.has(expression.target)) {
      throw new OntologyNormalizationError(
        'OWL_UNKNOWN_CONCEPT',
        `Restriction references unknown target class: ${String(expression.target)}`,
      );
    }
    return {
      type: 'restriction',
      property: expression.property,
      quantifier: expression.quantifier,
      target: expression.target,
    };
  }
  if (expression.type === 'union' || expression.type === 'intersection') {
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
    return { type: expression.type, members };
  }
  throw new OntologyNormalizationError(
    'OWL_EXPRESSION_INVALID',
    'Class expression type must be class, union, intersection, or complement.',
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

function canonicalPair(left: string, right: string): [string, string] {
  return left <= right ? [left, right] : [right, left];
}

function pairKey(left: string, right: string): string {
  const [a, b] = canonicalPair(left, right);
  return `${a}\u0000${b}`;
}

class UnionFind {
  private readonly parent = new Map<string, string>();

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

export function normalizeOntologyDocument(document: OntologyDocument): NormalizedOntology {
  const reasoningProfile: OntologyReasoningProfile =
    document.reasoning_profile === 'signet-owl-profile-v4'
      ? 'signet-owl-profile-v4'
      : document.reasoning_profile === 'signet-owl-profile-v3'
        ? 'signet-owl-profile-v3'
        : document.reasoning_profile === 'signet-owl-profile-v2'
          ? 'signet-owl-profile-v2'
          : 'signet-owl-profile-v1';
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
  const ids = [...conceptById.keys()].sort(compareText);
  const known = new Set(ids);
  const rawProperties = document.properties ?? [];
  if (rawProperties.length > 0 && reasoningProfile !== 'signet-owl-profile-v4') {
    throw new OntologyNormalizationError(
      'OWL_UNKNOWN_PROPERTY',
      'Ontology properties require reasoning_profile "signet-owl-profile-v4".',
    );
  }
  const propertyById = new Map<string, OntologyPropertyDefinition>();
  for (const property of rawProperties) {
    if (!property || typeof property.id !== 'string' || property.id.length === 0 || /[\x00-\x1f\x7f]/.test(property.id)) {
      throw new OntologyNormalizationError('OWL_PROPERTY_ID_INVALID', 'Property requires a non-empty string id.');
    }
    if (propertyById.has(property.id)) {
      throw new OntologyNormalizationError(
        'OWL_DUPLICATE_PROPERTY',
        `Ontology contains duplicate property id: ${property.id}`,
      );
    }
    propertyById.set(property.id, property);
  }
  const propertyIds = [...propertyById.keys()].sort(compareText);
  const knownProperties = new Set(propertyIds);
  const normalizedProperties: NormalizedOntologyProperty[] = propertyIds.map((id) => {
    const property = propertyById.get(id)!;
    const superProperties = dedupePreserve(property.super_properties ?? []);
    for (const superProperty of superProperties) {
      if (!knownProperties.has(superProperty)) {
        throw new OntologyNormalizationError(
          'OWL_UNKNOWN_PROPERTY',
          `Property ${id} references unknown super property: ${superProperty}`,
        );
      }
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
    return {
      id,
      ...(property.label !== undefined ? { label: property.label } : {}),
      super_properties: superProperties.sort(compareText),
      domain: domain.sort(compareText),
      range: range.sort(compareText),
    };
  });

  const normalizedPropertyById = new Map(normalizedProperties.map((property) => [property.id, property]));
  const propertyVisitState = new Map<string, 'visiting' | 'visited'>();
  const visitProperty = (propertyId: string): void => {
    const state = propertyVisitState.get(propertyId);
    if (state === 'visited') return;
    if (state === 'visiting') {
      throw new OntologyNormalizationError(
        'OWL_PROPERTY_CYCLE',
        `Property ${propertyId} participates in a cyclic rdfs:subPropertyOf hierarchy.`,
      );
    }
    propertyVisitState.set(propertyId, 'visiting');
    for (const superProperty of normalizedPropertyById.get(propertyId)?.super_properties ?? []) {
      visitProperty(superProperty);
    }
    propertyVisitState.set(propertyId, 'visited');
  };
  for (const propertyId of propertyIds) visitProperty(propertyId);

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
    return {
      id,
      ...(concept.label !== undefined ? { label: concept.label } : {}),
      ...(parents.length > 0 ? { parents } : {}),
    };
  });

  const authoredSubclassKeys = new Set<string>();
  for (const concept of normalizedConcepts) {
    for (const parent of concept.parents ?? []) {
      authoredSubclassKeys.add(`${concept.id}\u0000${parent}`);
    }
  }

  const uf = new UnionFind();
  const classValuedSubclassParents: Array<[string, string]> = [];
  const expressionEquivalencesRaw: OntologyEquivalence[] = [];
  const subclassExpressionsRaw: OntologySubclassExpression[] = [];
  const complementEquivalenceEdges: Array<[string, string]> = [];

  for (const raw of rawEquivalences) {
    if (!raw || typeof raw.class_id !== 'string' || !known.has(raw.class_id)) {
      throw new OntologyNormalizationError(
        'OWL_UNKNOWN_CONCEPT',
        `Equivalence references unknown class: ${String(raw?.class_id)}`,
      );
    }
    const expression = normalizeClassExpression(raw.expression, known, knownProperties);
    if (expression.type === 'class') {
      if (expression.id !== raw.class_id) uf.union(raw.class_id, expression.id);
      continue;
    }
    expressionEquivalencesRaw.push({ class_id: raw.class_id, expression });
    if (expression.type === 'complement') {
      complementEquivalenceEdges.push([raw.class_id, expression.id]);
    }
  }

  for (const raw of rawSubclassExpressions) {
    if (!raw || typeof raw.class_id !== 'string' || !known.has(raw.class_id)) {
      throw new OntologyNormalizationError(
        'OWL_UNKNOWN_CONCEPT',
        `Subclass expression references unknown class: ${String(raw?.class_id)}`,
      );
    }
    const expression = normalizeClassExpression(raw.expression, known, knownProperties);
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
  const normalizedEquivalenceEntries: OntologyEquivalence[] = [];
  for (const group of equivalenceGroups) {
    const representative = group[0]!;
    for (const member of group.slice(1)) {
      normalizedEquivalenceEntries.push({
        class_id: representative,
        expression: { type: 'class', id: member },
      });
    }
  }
  normalizedEquivalenceEntries.push(...normalizedExpressionEquivalences);
  normalizedEquivalenceEntries.sort(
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

  const unionConstraintMap = new Map<string, { owner: string; members: string[] }>();
  const pushUnionConstraint = (owner: string, members: string[]): void => {
    const key = `${owner}\u0000${members.join('\u0000')}`;
    unionConstraintMap.set(key, { owner, members: [...members] });
  };
  for (const entry of normalizedExpressionEquivalences) {
    const expression = entry.expression;
    if (expression.type === 'union') {
      for (const member of expression.members) {
        if (member !== entry.class_id) addParent(directParents, member, entry.class_id);
      }
      pushUnionConstraint(entry.class_id, expression.members);
    } else if (expression.type === 'intersection') {
      for (const member of expression.members) addParent(directParents, entry.class_id, member);
    }
  }
  const complementSubclassPairs: Array<[string, string]> = [];
  for (const entry of normalizedSubclassExpressions) {
    const expression = entry.expression;
    if (expression.type === 'union') {
      pushUnionConstraint(entry.class_id, expression.members);
    } else if (expression.type === 'intersection') {
      for (const member of expression.members) addParent(directParents, entry.class_id, member);
    } else if (expression.type === 'complement') {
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
    if (entry.expression.type !== 'restriction') continue;
    const fact: RestrictionAxiomFact = {
      owner: entry.class_id,
      property: entry.expression.property,
      quantifier: entry.expression.quantifier,
      target: entry.expression.target,
    };
    restrictionFacts.push(fact);
    restrictionReverseEquivalences.push(fact);
  }
  for (const entry of normalizedSubclassExpressions) {
    if (entry.expression.type !== 'restriction') continue;
    restrictionFacts.push({
      owner: entry.class_id,
      property: entry.expression.property,
      quantifier: entry.expression.quantifier,
      target: entry.expression.target,
    });
  }
  const superPropertyClosure = new Map<string, Set<string>>();
  for (const propertyId of propertyIds) {
    const seen = new Set<string>([propertyId]);
    const queue = [propertyId];
    for (let index = 0; index < queue.length; index += 1) {
      const current = queue[index]!;
      for (const parent of normalizedPropertyById.get(current)?.super_properties ?? []) {
        if (seen.has(parent)) continue;
        seen.add(parent);
        queue.push(parent);
      }
    }
    superPropertyClosure.set(propertyId, seen);
  }
  const subPropertiesOf = new Map<string, string[]>();
  for (const propertyId of propertyIds) {
    for (const superProperty of superPropertyClosure.get(propertyId) ?? []) {
      const subs = subPropertiesOf.get(superProperty) ?? [];
      subs.push(propertyId);
      subPropertiesOf.set(superProperty, subs);
    }
  }
  for (const subs of subPropertiesOf.values()) subs.sort(compareText);
  const effectiveDomains = new Map<string, string[]>();
  const effectiveRanges = new Map<string, string[]>();
  for (const propertyId of propertyIds) {
    const domains = new Set<string>();
    const ranges = new Set<string>();
    for (const superProperty of superPropertyClosure.get(propertyId) ?? [propertyId]) {
      const definition = normalizedPropertyById.get(superProperty);
      for (const domain of definition?.domain ?? []) domains.add(domain);
      for (const range of definition?.range ?? []) ranges.add(range);
    }
    effectiveDomains.set(propertyId, [...domains].sort(compareText));
    effectiveRanges.set(propertyId, [...ranges].sort(compareText));
  }
  const collectPropertyFacts = (ancestorMap: Map<string, Set<string>>) => {
    const existential = new Map<string, Array<{ property: string; target: string }>>();
    const universal = new Map<string, Array<{ property: string; target: string }>>();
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
    for (const id of ids) {
      chargeStep();
      const classAncestors = ancestorMap.get(id)!;
      for (const fact of restrictionFacts) {
        if (!classAncestors.has(fact.owner)) continue;
        if (fact.quantifier === 'some') {
          for (const propagated of superPropertyClosure.get(fact.property) ?? [fact.property]) {
            addFact(existential, id, propagated, fact.target);
          }
        } else {
          for (const propagated of subPropertiesOf.get(fact.property) ?? [fact.property]) {
            addFact(universal, id, propagated, fact.target);
          }
        }
      }
    }
    for (const entries of existential.values()) {
      entries.sort((left, right) => compareText(left.property, right.property) || compareText(left.target, right.target));
    }
    for (const entries of universal.values()) {
      entries.sort((left, right) => compareText(left.property, right.property) || compareText(left.target, right.target));
    }
    return { existential, universal };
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
  const intersectionEquivalences = normalizedExpressionEquivalences
    .filter(
      (entry): entry is OntologyEquivalence & {
        expression: { type: 'intersection'; members: string[] };
      } => entry.expression.type === 'intersection',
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
  if (
    intersectionEquivalences.length > 0 ||
    unionConstraints.length > 0 ||
    restrictionFacts.length > 0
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
      if (!changed && restrictionFacts.length > 0) {
        const facts = collectPropertyFacts(ancestorSets);
        for (const id of ids) {
          chargeStep();
          const ancestors = ancestorSets.get(id)!;
          for (const fact of facts.existential.get(id) ?? []) {
            for (const domain of effectiveDomains.get(fact.property) ?? []) {
              if (id === domain || ancestors.has(domain)) continue;
              addParent(directParents, id, domain);
              changed = true;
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

  // Records. Object.fromEntries creates own data properties, so concept ids
  // such as "__proto__" cannot mutate object prototypes.
  const directParentsRecord: Record<string, string[]> = Object.fromEntries(
    ids.map((id) => [id, [...(directParents.get(id) ?? [])]]),
  );
  const ancestorsRecord: Record<string, string[]> = Object.fromEntries(
    ids.map((id) => [id, [...ancestorSets.get(id)!].sort(compareText)]),
  );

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
  if (restrictionFacts.length > 0) {
    const finalFacts = collectPropertyFacts(ancestorSets);
    let propertyChanged = true;
    while (propertyChanged) {
      propertyChanged = false;
      for (const id of ids) {
        if (unsatisfiableReasons.has(id)) continue;
        const existentialFacts = finalFacts.existential.get(id) ?? [];
        if (existentialFacts.length === 0) continue;
        const universalByProperty = new Map<string, string[]>();
        for (const fact of finalFacts.universal.get(id) ?? []) {
          const targets = universalByProperty.get(fact.property) ?? [];
          targets.push(fact.target);
          universalByProperty.set(fact.property, targets);
        }
        let reason: string | null = null;
        for (const existential of existentialFacts) {
          chargeStep();
          const targets = [
            ...new Set([
              existential.target,
              ...(effectiveRanges.get(existential.property) ?? []),
              ...(universalByProperty.get(existential.property) ?? []),
            ]),
          ].sort(compareText);
          const targetConflict = (target: string): boolean =>
            unsatisfiableReasons.has(target) ||
            baseConflictWith(ancestorSets, target, target) ||
            unionConflict(target, target, new Set<string>(), new Map<string, boolean>()).conflict;
          const conflict =
            targets.some((target) => targetConflict(target)) ||
            targets.some((left, index) =>
              targets
                .slice(index + 1)
                .some(
                  (right) =>
                    baseConflictWith(ancestorSets, left, right) ||
                    unionConflict(left, right, new Set<string>(), new Map<string, boolean>())
                      .conflict,
                ),
            );
          if (conflict) {
            reason = `class ${id} has incompatible property restriction/range targets for property ${existential.property} (${targets.join(', ')})`;
            break;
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

  return {
    reasoning_profile: reasoningProfile,
    kind: document.kind,
    concepts: normalizedConcepts,
    equivalences: normalizedEquivalenceEntries,
    subclass_expressions: normalizedSubclassExpressions,
    properties: normalizedProperties,
    imports: [...new Set((document.imports ?? []).map(formatOntologyImportRef))].sort(compareText),
    equivalence_groups: equivalenceGroups,
    direct_parents: directParentsRecord,
    ancestors: ancestorsRecord,
    disjoint_pairs: disjointPairs,
    union_constraints: unionConstraints,
    unsatisfiable_classes: unsatisfiableClasses,
    unsatisfiable_reasons: Object.fromEntries(
      unsatisfiableClasses.map((id) => [id, unsatisfiableReasons.get(id)!]),
    ),
    axiom_counts: {
      concepts: normalizedConcepts.length,
      subclass_relationships: authoredSubclassKeys.size,
      disjoint_pairs: disjointPairs.length,
      equivalences: normalizedEquivalenceEntries.length,
      subclass_expressions: normalizedSubclassExpressions.length,
      ...(reasoningProfile === 'signet-owl-profile-v4'
        ? {
            properties: normalizedProperties.length,
            property_restrictions:
              normalizedExpressionEquivalences.filter(
                (entry) => entry.expression.type === 'restriction',
              ).length +
              normalizedSubclassExpressions.filter(
                (entry) => entry.expression.type === 'restriction',
              ).length,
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
      }))
      .sort((left, right) => compareText(left.id, right.id)),
    equivalences: normalized.equivalences,
    subclass_expressions: normalized.subclass_expressions,
    ...(normalized.reasoning_profile === 'signet-owl-profile-v4'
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
