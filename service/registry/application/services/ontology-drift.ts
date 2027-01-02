import { createHash } from 'node:crypto';

import type {
  OntologyDriftChangeCounts,
  OntologyDriftChanges,
  OntologyDriftPackage,
  RegistryOntologyDriftReport,
} from '../ports/registry-service.js';
import { canonicalJsonString } from './canonical-json.js';
import {
  classExpressionKey,
  normalizeOntologyDocument,
  ontologyHasV2Axioms,
} from './normalized-ontology.js';
import { ontologyProfileRank } from './ontology-profiles.js';
import type {
  NormalizedOntologyProperty,
} from './normalized-ontology.js';
import type {
  OntologyDriftClassExpression,
  OntologyDriftPropertyDefinition,
} from '../ports/registry-service.js';
import type {
  OntologyClassExpression,
  OntologyConcept,
  OntologyDocument,
  OntologyEquivalence,
  OntologyReasoningProfile,
  OntologySubclassExpression,
} from './ontology-validator.js';

const MAX_DISPLAY_CHANGES_PER_CATEGORY = 200;
const MAX_DISPLAY_TEXT_LENGTH = 500;

export type OntologyDriftPackageSnapshot = {
  package: OntologyDriftPackage;
  document: OntologyDocument;
};

type NormalizedConcept = {
  label: string | null;
  aliases: string[];
  parents: Set<string>;
};

function reasoningProfileOf(document: OntologyDocument): OntologyReasoningProfile {
  return document.reasoning_profile ?? 'signet-owl-profile-v1';
}

/**
 * Deterministic semantic difference between two normalized ontology packages.
 * Concept order, parent order/duplicates, and disjoint-pair order/direction are
 * not semantic drift. Empty labels normalize to absent because that is how the
 * canonical RDF projection already treats them.
 *
 * When either document uses profile v2, normalized equivalences and subclass
 * class expressions are diffed as additional categories; legacy v1 responses
 * keep their exact historical shape.
 */
export function diffOntologyDocuments(
  base: OntologyDocument,
  target: OntologyDocument,
): OntologyDriftChanges {
  if (base.kind !== target.kind) {
    throw new Error('Ontology drift comparison requires the same ontology_kind.');
  }
  const baseConcepts = normalizeConcepts(base.concepts);
  const targetConcepts = normalizeConcepts(target.concepts);
  const baseIds = new Set(baseConcepts.keys());
  const targetIds = new Set(targetConcepts.keys());

  const added_concepts = [...targetIds].filter((id) => !baseIds.has(id)).sort(compareText);
  const removed_concepts = [...baseIds].filter((id) => !targetIds.has(id)).sort(compareText);
  const commonIds = [...baseIds].filter((id) => targetIds.has(id)).sort(compareText);
  const label_changes: OntologyDriftChanges['label_changes'] = [];
  const alias_changes: Array<{
    concept_id: string;
    base_aliases: string[];
    target_aliases: string[];
  }> = [];
  const added_parent_relationships: OntologyDriftChanges['added_parent_relationships'] = [];
  const removed_parent_relationships: OntologyDriftChanges['removed_parent_relationships'] = [];

  for (const conceptId of commonIds) {
    const before = baseConcepts.get(conceptId)!;
    const after = targetConcepts.get(conceptId)!;
    if (before.label !== after.label) {
      label_changes.push({
        concept_id: conceptId,
        base_label: before.label,
        target_label: after.label,
      });
    }
    if (before.aliases.join('\u0000') !== after.aliases.join('\u0000')) {
      alias_changes.push({
        concept_id: conceptId,
        base_aliases: [...before.aliases],
        target_aliases: [...after.aliases],
      });
    }
    for (const parent of [...after.parents].sort(compareText)) {
      if (!before.parents.has(parent)) {
        added_parent_relationships.push({ concept_id: conceptId, parent_id: parent });
      }
    }
    for (const parent of [...before.parents].sort(compareText)) {
      if (!after.parents.has(parent)) {
        removed_parent_relationships.push({ concept_id: conceptId, parent_id: parent });
      }
    }
  }

  const baseDisjoint = normalizeDisjoint(base.disjoint);
  const targetDisjoint = normalizeDisjoint(target.disjoint);
  const added_disjoint_pairs = [...targetDisjoint.entries()]
    .filter(([key]) => !baseDisjoint.has(key))
    .map(([, pair]) => pair)
    .sort(comparePairs);
  const removed_disjoint_pairs = [...baseDisjoint.entries()]
    .filter(([key]) => !targetDisjoint.has(key))
    .map(([, pair]) => pair)
    .sort(comparePairs);

  const changes: OntologyDriftChanges = {
    added_concepts,
    removed_concepts,
    label_changes,
    added_parent_relationships,
    removed_parent_relationships,
    added_disjoint_pairs,
    removed_disjoint_pairs,
  };
  const includeAliases =
    (base.reasoning_profile !== undefined &&
      ontologyProfileRank(base.reasoning_profile) >= 5) ||
    (target.reasoning_profile !== undefined &&
      ontologyProfileRank(target.reasoning_profile) >= 5) ||
    base.concepts.some((concept) => (concept.aliases?.length ?? 0) > 0) ||
    target.concepts.some((concept) => (concept.aliases?.length ?? 0) > 0);
  if (includeAliases) {
    changes.alias_changes = alias_changes;
  }

  if (ontologyHasV2Axioms(base) || ontologyHasV2Axioms(target)) {
    const baseNormalized = normalizeOntologyDocument(base);
    const targetNormalized = normalizeOntologyDocument(target);
    const equivalenceDiff = diffEntries(
      baseNormalized.equivalences,
      targetNormalized.equivalences,
      equivalenceKey,
    );
    const subclassExpressionDiff = diffEntries(
      baseNormalized.subclass_expressions,
      targetNormalized.subclass_expressions,
      subclassExpressionKey,
    );
    changes.added_equivalences = equivalenceDiff.added;
    changes.removed_equivalences = equivalenceDiff.removed;
    changes.added_subclass_expressions = subclassExpressionDiff.added;
    changes.removed_subclass_expressions = subclassExpressionDiff.removed;
  }

  if (
    ontologyProfileRank(reasoningProfileOf(base)) >= 4 ||
    ontologyProfileRank(reasoningProfileOf(target)) >= 4 ||
    (base.properties?.length ?? 0) > 0 ||
    (target.properties?.length ?? 0) > 0
  ) {
    const baseProperties = normalizeOntologyDocument(base).properties.map(propertyDriftView);
    const targetProperties = normalizeOntologyDocument(target).properties.map(propertyDriftView);
    const baseById = new Map(baseProperties.map((property) => [property.id, property]));
    const targetById = new Map(targetProperties.map((property) => [property.id, property]));
    const addedProperties = targetProperties
      .filter((property) => !baseById.has(property.id))
      .sort((left, right) => compareText(left.id, right.id));
    const removedProperties = baseProperties
      .filter((property) => !targetById.has(property.id))
      .sort((left, right) => compareText(left.id, right.id));
    const changedProperties = [...baseById.keys()]
      .filter((id) => targetById.has(id))
      .sort(compareText)
      .filter(
        (id) =>
          canonicalJsonString(baseById.get(id)!) !== canonicalJsonString(targetById.get(id)!),
      )
      .map((id) => ({
        property_id: id,
        base: baseById.get(id)!,
        target: targetById.get(id)!,
      }));
    changes.added_properties = addedProperties;
    changes.removed_properties = removedProperties;
    changes.changed_properties = changedProperties;
  }

  return changes;
}

function propertyDriftView(property: NormalizedOntologyProperty): OntologyDriftPropertyDefinition {
  return {
    id: property.id,
    ...(property.kind === 'data' ? { kind: 'data' as const } : {}),
    label: property.label ?? null,
    super_properties: [...property.super_properties],
    ...(property.equivalent_properties && property.equivalent_properties.length > 0
      ? { equivalent_properties: [...property.equivalent_properties] }
      : {}),
    ...(property.inverse_of ? { inverse_of: property.inverse_of } : {}),
    ...(property.characteristics && property.characteristics.length > 0
      ? { characteristics: [...property.characteristics] }
      : {}),
    ...(property.disjoint_properties && property.disjoint_properties.length > 0
      ? { disjoint_properties: [...property.disjoint_properties] }
      : {}),
    ...(property.property_chains && property.property_chains.length > 0
      ? { property_chains: property.property_chains.map((chain) => [...chain]) }
      : {}),
    domain: [...property.domain],
    range: [...property.range],
  };
}

function diffEntries<T>(
  baseEntries: readonly T[],
  targetEntries: readonly T[],
  keyOf: (entry: T) => string,
): { added: T[]; removed: T[] } {
  const baseKeys = new Set(baseEntries.map(keyOf));
  const targetKeys = new Set(targetEntries.map(keyOf));
  const added = targetEntries.filter((entry) => !baseKeys.has(keyOf(entry)));
  const removed = baseEntries.filter((entry) => !targetKeys.has(keyOf(entry)));
  return { added, removed };
}

function equivalenceKey(entry: OntologyEquivalence): string {
  return `${entry.class_id}\u0000${classExpressionKey(entry.expression)}`;
}

function subclassExpressionKey(entry: OntologySubclassExpression): string {
  return `${entry.class_id}\u0000${classExpressionKey(entry.expression)}`;
}

export function hasOntologyDriftChanges(changes: OntologyDriftChanges): boolean {
  return (
    changes.added_concepts.length > 0 ||
    changes.removed_concepts.length > 0 ||
    changes.label_changes.length > 0 ||
    changes.added_parent_relationships.length > 0 ||
    changes.removed_parent_relationships.length > 0 ||
    (changes.alias_changes?.length ?? 0) > 0 ||
    changes.added_disjoint_pairs.length > 0 ||
    changes.removed_disjoint_pairs.length > 0 ||
    (changes.added_equivalences?.length ?? 0) > 0 ||
    (changes.removed_equivalences?.length ?? 0) > 0 ||
    (changes.added_subclass_expressions?.length ?? 0) > 0 ||
    (changes.removed_subclass_expressions?.length ?? 0) > 0 ||
    (changes.added_properties?.length ?? 0) > 0 ||
    (changes.removed_properties?.length ?? 0) > 0 ||
    (changes.changed_properties?.length ?? 0) > 0
  );
}

export function buildOntologyDriftReport(
  base: OntologyDriftPackageSnapshot,
  target: OntologyDriftPackageSnapshot,
  context: { target_source: 'explicit' | 'current'; current_declaration_sha256: string | null },
): RegistryOntologyDriftReport {
  if (base.package.ontology_kind !== target.package.ontology_kind) {
    throw new Error('Ontology drift comparison requires the same ontology_kind.');
  }
  const changes = diffOntologyDocuments(base.document, target.document);
  const summary = summarizeOntologyDriftChanges(changes);
  const semanticDigestChanged = base.package.canonical_rdf_sha256 !== target.package.canonical_rdf_sha256;
  const includeV2 =
    ontologyHasV2Axioms(base.document) || ontologyHasV2Axioms(target.document);
  return {
    advisory: true,
    read_only: true,
    ontology_kind: base.package.ontology_kind,
    status: 'compared',
    base_ontology: base.package,
    target_ontology: target.package,
    target_source: context.target_source,
    current_declaration_sha256: context.current_declaration_sha256,
    authoring_format_changed: base.package.ontology_format !== target.package.ontology_format,
    ...(includeV2
      ? {
          reasoning_profile_changed:
            reasoningProfileOf(base.document) !== reasoningProfileOf(target.document),
        }
      : {}),
    semantic_digest_changed: semanticDigestChanged,
    drift_detected: semanticDigestChanged || hasOntologyDriftChanges(changes),
    changes: summary.changes,
    changes_truncated: summary.changes_truncated,
    change_counts: summary.change_counts,
    changes_sha256: summary.changes_sha256,
  };
}

/** Bounded display projection with complete counts and a full-change digest. */
export function summarizeOntologyDriftChanges(changes: OntologyDriftChanges): {
  changes: OntologyDriftChanges;
  changes_truncated: boolean;
  change_counts: OntologyDriftChangeCounts;
  changes_sha256: string;
} {
  let truncated = false;
  const text = (value: string): string => {
    if (value.length <= MAX_DISPLAY_TEXT_LENGTH) return value;
    truncated = true;
    const end = MAX_DISPLAY_TEXT_LENGTH - 1;
    const candidate = value.slice(0, end);
    const safeCandidate =
      /[\uD800-\uDBFF]$/.test(candidate) && /^[\uDC00-\uDFFF]/.test(value.slice(end))
        ? candidate.slice(0, -1)
        : candidate;
    return `${safeCandidate}…`;
  };
  const slice = <T>(values: T[]): T[] => {
    if (values.length <= MAX_DISPLAY_CHANGES_PER_CATEGORY) return values;
    truncated = true;
    return values.slice(0, MAX_DISPLAY_CHANGES_PER_CATEGORY);
  };
  const boundExpression = (
    expression: OntologyDriftClassExpression,
  ): OntologyDriftClassExpression => {
    if (expression.type === 'class') return { type: 'class', id: text(expression.id) };
    if (expression.type === 'hasSelf') return { type: 'hasSelf', property: text(expression.property) };
    if (expression.type === 'cardinality') {
      return {
        type: 'cardinality',
        property: text(expression.property),
        kind: expression.kind,
        value: expression.value,
        ...(expression.target !== undefined ? { target: text(expression.target) } : {}),
      };
    }
    if (expression.type === 'dataRestriction') {
      return {
        type: 'dataRestriction',
        property: text(expression.property),
        quantifier: expression.quantifier,
        datatype: text(expression.datatype),
      };
    }
    if (expression.type === 'dataHasValue') {
      return {
        type: 'dataHasValue',
        property: text(expression.property),
        value: text(expression.value),
        datatype: text(expression.datatype),
      };
    }
    if (expression.type === 'dataCardinality') {
      return {
        type: 'dataCardinality',
        property: text(expression.property),
        kind: expression.kind,
        value: expression.value,
        ...(expression.datatype !== undefined ? { datatype: text(expression.datatype) } : {}),
      };
    }
    if (expression.type === 'complement') {
      return 'id' in expression
        ? { type: 'complement', id: text(expression.id) }
        : { type: 'complement', operand: boundExpression(expression.operand) };
    }
    if (expression.type === 'restriction') {
      const base = {
        type: 'restriction' as const,
        property: text(expression.property),
        quantifier: expression.quantifier,
      };
      return 'target' in expression
        ? { ...base, target: text(expression.target) }
        : { ...base, operand: boundExpression(expression.operand) };
    }
    if ('members' in expression) {
      const members: string[] = (expression as { members: string[] }).members;
      return expression.type === 'union'
        ? { type: 'union', members: slice(members).map((value) => text(value)) }
        : { type: 'intersection', members: slice(members).map((value) => text(value)) };
    }
    return expression.type === 'union'
      ? { type: 'union', operands: slice(expression.operands).map(boundExpression) }
      : {
          type: 'intersection',
          operands: slice(expression.operands).map(boundExpression),
        };
  };
  const boundEquivalences = (entries: OntologyEquivalence[]): OntologyEquivalence[] =>
    slice(entries).map((entry) => ({
      class_id: text(entry.class_id),
      expression: boundExpression(entry.expression),
    }));
  const boundSubclassExpressions = (
    entries: OntologySubclassExpression[],
  ): OntologySubclassExpression[] =>
    slice(entries).map((entry) => ({
      class_id: text(entry.class_id),
      expression: boundExpression(entry.expression),
    }));

  const displayChanges: OntologyDriftChanges = {
    added_concepts: slice(changes.added_concepts).map(text),
    removed_concepts: slice(changes.removed_concepts).map(text),
    label_changes: slice(changes.label_changes).map((change) => ({
      concept_id: text(change.concept_id),
      base_label: change.base_label === null ? null : text(change.base_label),
      target_label: change.target_label === null ? null : text(change.target_label),
    })),
    added_parent_relationships: slice(changes.added_parent_relationships).map((relationship) => ({
      concept_id: text(relationship.concept_id),
      parent_id: text(relationship.parent_id),
    })),
    removed_parent_relationships: slice(changes.removed_parent_relationships).map((relationship) => ({
      concept_id: text(relationship.concept_id),
      parent_id: text(relationship.parent_id),
    })),
    added_disjoint_pairs: slice(changes.added_disjoint_pairs).map(([left, right]): [string, string] => [text(left), text(right)]),
    removed_disjoint_pairs: slice(changes.removed_disjoint_pairs).map(([left, right]): [string, string] => [text(left), text(right)]),
  };
  const includeAliases = changes.alias_changes !== undefined;
  if (includeAliases) {
    displayChanges.alias_changes = slice(changes.alias_changes ?? []).map((change) => ({
      concept_id: text(change.concept_id),
      base_aliases: slice(change.base_aliases).map(text),
      target_aliases: slice(change.target_aliases).map(text),
    }));
  }
  const includeV2 =
    changes.added_equivalences !== undefined ||
    changes.removed_equivalences !== undefined ||
    changes.added_subclass_expressions !== undefined ||
    changes.removed_subclass_expressions !== undefined;
  if (includeV2) {
    displayChanges.added_equivalences = boundEquivalences(changes.added_equivalences ?? []);
    displayChanges.removed_equivalences = boundEquivalences(changes.removed_equivalences ?? []);
    displayChanges.added_subclass_expressions = boundSubclassExpressions(
      changes.added_subclass_expressions ?? [],
    );
    displayChanges.removed_subclass_expressions = boundSubclassExpressions(
      changes.removed_subclass_expressions ?? [],
    );
  }
  const includeProperties =
    changes.added_properties !== undefined ||
    changes.removed_properties !== undefined ||
    changes.changed_properties !== undefined;
  const boundProperty = (
    property: OntologyDriftPropertyDefinition,
  ): OntologyDriftPropertyDefinition => ({
    id: text(property.id),
    ...(property.kind !== undefined ? { kind: property.kind } : {}),
    label: property.label === null ? null : text(property.label),
    super_properties: slice(property.super_properties).map(text),
    ...(property.equivalent_properties !== undefined
      ? { equivalent_properties: slice(property.equivalent_properties).map(text) }
      : {}),
    ...(property.inverse_of !== undefined ? { inverse_of: text(property.inverse_of) } : {}),
    ...(property.characteristics !== undefined
      ? { characteristics: [...property.characteristics] }
      : {}),
    ...(property.disjoint_properties !== undefined
      ? { disjoint_properties: slice(property.disjoint_properties).map(text) }
      : {}),
    ...(property.property_chains !== undefined
      ? {
          property_chains: slice(property.property_chains).map((chain) =>
            slice(chain).map(text),
          ),
        }
      : {}),
    domain: slice(property.domain).map(text),
    range: slice(property.range).map(text),
  });
  if (includeProperties) {
    displayChanges.added_properties = slice(changes.added_properties ?? []).map(boundProperty);
    displayChanges.removed_properties = slice(changes.removed_properties ?? []).map(boundProperty);
    displayChanges.changed_properties = slice(changes.changed_properties ?? []).map((change) => ({
      property_id: text(change.property_id),
      base: boundProperty(change.base),
      target: boundProperty(change.target),
    }));
  }

  const changeCounts: OntologyDriftChangeCounts = {
    added_concepts: changes.added_concepts.length,
    removed_concepts: changes.removed_concepts.length,
    label_changes: changes.label_changes.length,
    added_parent_relationships: changes.added_parent_relationships.length,
    removed_parent_relationships: changes.removed_parent_relationships.length,
    ...(includeAliases ? { alias_changes: changes.alias_changes?.length ?? 0 } : {}),
    added_disjoint_pairs: changes.added_disjoint_pairs.length,
    removed_disjoint_pairs: changes.removed_disjoint_pairs.length,
    ...(includeV2
      ? {
          added_equivalences: changes.added_equivalences?.length ?? 0,
          removed_equivalences: changes.removed_equivalences?.length ?? 0,
          added_subclass_expressions: changes.added_subclass_expressions?.length ?? 0,
          removed_subclass_expressions: changes.removed_subclass_expressions?.length ?? 0,
        }
      : {}),
    ...(includeProperties
      ? {
          added_properties: changes.added_properties?.length ?? 0,
          removed_properties: changes.removed_properties?.length ?? 0,
          changed_properties: changes.changed_properties?.length ?? 0,
        }
      : {}),
  };

  return {
    changes: displayChanges,
    changes_truncated: truncated,
    change_counts: changeCounts,
    changes_sha256: createHash('sha256').update(canonicalJsonString(changes), 'utf8').digest('hex'),
  };
}

function normalizeConcepts(concepts: OntologyConcept[]): Map<string, NormalizedConcept> {
  const normalized = new Map<string, NormalizedConcept>();
  for (const concept of concepts) {
    const aliases = [...new Set((concept.aliases ?? []).filter((alias) => alias.length > 0))].sort(
      compareText,
    );
    normalized.set(concept.id, {
      label: concept.label ? concept.label : null,
      aliases,
      parents: new Set(concept.parents ?? []),
    });
  }
  return normalized;
}

function normalizeDisjoint(disjoint: Array<[string, string]>): Map<string, [string, string]> {
  const normalized = new Map<string, [string, string]>();
  for (const [left, right] of disjoint) {
    const pair: [string, string] = left < right ? [left, right] : [right, left];
    normalized.set(JSON.stringify(pair), pair);
  }
  return normalized;
}

function compareText(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function comparePairs(left: [string, string], right: [string, string]): number {
  return compareText(left[0], right[0]) || compareText(left[1], right[1]);
}
