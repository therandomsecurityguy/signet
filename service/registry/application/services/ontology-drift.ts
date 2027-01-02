import { createHash } from 'node:crypto';

import type {
  OntologyDriftChangeCounts,
  OntologyDriftChanges,
  OntologyDriftClassKey,
  OntologyDriftDataAssertion,
  OntologyDriftIndividualDefinition,
  OntologyDriftObjectAssertion,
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

  const includeV12 =
    ontologyProfileRank(reasoningProfileOf(base)) >= 12 ||
    ontologyProfileRank(reasoningProfileOf(target)) >= 12 ||
    (base.individuals?.length ?? 0) > 0 ||
    (target.individuals?.length ?? 0) > 0 ||
    (base.object_property_assertions?.length ?? 0) > 0 ||
    (target.object_property_assertions?.length ?? 0) > 0 ||
    (base.data_property_assertions?.length ?? 0) > 0 ||
    (target.data_property_assertions?.length ?? 0) > 0 ||
    (base.class_keys?.length ?? 0) > 0 ||
    (target.class_keys?.length ?? 0) > 0 ||
    (base.disjoint_unions?.length ?? 0) > 0 ||
    (target.disjoint_unions?.length ?? 0) > 0;
  if (includeV12) {
    const baseNormalized = normalizeOntologyDocument(base);
    const targetNormalized = normalizeOntologyDocument(target);
    const individualView = (individual: { id: string; types?: string[] }): OntologyDriftIndividualDefinition => ({
      id: individual.id,
      types: [...(individual.types ?? [])].sort(compareText),
    });
    const baseIndividuals = new Map(
      (baseNormalized.individuals ?? []).map((individual) => [
        individual.id,
        individualView(individual),
      ]),
    );
    const targetIndividuals = new Map(
      (targetNormalized.individuals ?? []).map((individual) => [
        individual.id,
        individualView(individual),
      ]),
    );
    const addedIndividuals = [...targetIndividuals.values()]
      .filter((individual) => !baseIndividuals.has(individual.id))
      .sort((left, right) => compareText(left.id, right.id));
    const removedIndividuals = [...baseIndividuals.values()]
      .filter((individual) => !targetIndividuals.has(individual.id))
      .sort((left, right) => compareText(left.id, right.id));
    const changedIndividuals = [...baseIndividuals.values()]
      .filter((individual) => targetIndividuals.has(individual.id))
      .sort((left, right) => compareText(left.id, right.id))
      .filter(
        (individual) =>
          canonicalJsonString(individual) !==
          canonicalJsonString(targetIndividuals.get(individual.id)!),
      )
      .map((individual) => ({
        individual_id: individual.id,
        base: individual,
        target: targetIndividuals.get(individual.id)!,
      }));
    const pairDiff = (
      basePairs: Array<[string, string]>,
      targetPairs: Array<[string, string]>,
    ): { added: Array<[string, string]>; removed: Array<[string, string]> } => {
      const normalizePairs = (pairs: Array<[string, string]>): Map<string, [string, string]> => {
        const map = new Map<string, [string, string]>();
        for (const [left, right] of pairs) {
          const pair: [string, string] = left < right ? [left, right] : [right, left];
          map.set(JSON.stringify(pair), pair);
        }
        return map;
      };
      const baseMap = normalizePairs(basePairs);
      const targetMap = normalizePairs(targetPairs);
      return {
        added: [...targetMap.entries()]
          .filter(([key]) => !baseMap.has(key))
          .sort(([left], [right]) => compareText(left, right))
          .map(([, pair]) => pair),
        removed: [...baseMap.entries()]
          .filter(([key]) => !targetMap.has(key))
          .sort(([left], [right]) => compareText(left, right))
          .map(([, pair]) => pair),
      };
    };
    const sameAsDiff = pairDiff(
      baseNormalized.individual_same_as ?? [],
      targetNormalized.individual_same_as ?? [],
    );
    const differentFromDiff = pairDiff(
      baseNormalized.individual_different_from ?? [],
      targetNormalized.individual_different_from ?? [],
    );
    const objectAssertionView = (assertion: {
      subject: string;
      property: string;
      object: string;
    }): OntologyDriftObjectAssertion => ({
      subject: assertion.subject,
      property: assertion.property,
      object: assertion.object,
    });
    const objectAssertionMap = (
      assertions: Array<{ subject: string; property: string; object: string }>,
    ): Map<string, OntologyDriftObjectAssertion> => {
      const map = new Map<string, OntologyDriftObjectAssertion>();
      for (const assertion of assertions) {
        const view = objectAssertionView(assertion);
        map.set(
          `${view.subject}\u0000${view.property}\u0000${view.object}`,
          view,
        );
      }
      return map;
    };
    const baseObjectAssertions = objectAssertionMap(
      baseNormalized.object_property_assertions ?? [],
    );
    const targetObjectAssertions = objectAssertionMap(
      targetNormalized.object_property_assertions ?? [],
    );
    const dataAssertionView = (assertion: {
      subject: string;
      property: string;
      value: string;
      datatype: string;
    }): OntologyDriftDataAssertion => ({
      subject: assertion.subject,
      property: assertion.property,
      value: assertion.value,
      datatype: assertion.datatype,
    });
    const dataAssertionMap = (
      assertions: Array<{
        subject: string;
        property: string;
        value: string;
        datatype: string;
      }>,
    ): Map<string, OntologyDriftDataAssertion> => {
      const map = new Map<string, OntologyDriftDataAssertion>();
      for (const assertion of assertions) {
        const view = dataAssertionView(assertion);
        map.set(
          `${view.subject}\u0000${view.property}\u0000${view.datatype}\u0000${view.value}`,
          view,
        );
      }
      return map;
    };
    const baseDataAssertions = dataAssertionMap(
      baseNormalized.data_property_assertions ?? [],
    );
    const targetDataAssertions = dataAssertionMap(
      targetNormalized.data_property_assertions ?? [],
    );
    const classKeyView = (key: { class_id: string; properties: string[] }): OntologyDriftClassKey => ({
      class_id: key.class_id,
      properties: [...key.properties].sort(compareText),
    });
    const classKeyMap = (
      keys: Array<{ class_id: string; properties: string[] }>,
    ): Map<string, OntologyDriftClassKey> => {
      const map = new Map<string, OntologyDriftClassKey>();
      for (const key of keys) {
        const view = classKeyView(key);
        map.set(`${view.class_id}\u0000${view.properties.join('\u0000')}`, view);
      }
      return map;
    };
    const baseClassKeys = classKeyMap(baseNormalized.class_keys ?? []);
    const targetClassKeys = classKeyMap(targetNormalized.class_keys ?? []);
    changes.added_individuals = addedIndividuals;
    changes.removed_individuals = removedIndividuals;
    changes.changed_individuals = changedIndividuals;
    changes.added_individual_same_as = sameAsDiff.added;
    changes.removed_individual_same_as = sameAsDiff.removed;
    changes.added_individual_different_from = differentFromDiff.added;
    changes.removed_individual_different_from = differentFromDiff.removed;
    changes.added_object_property_assertions = [...targetObjectAssertions.entries()]
      .filter(([key]) => !baseObjectAssertions.has(key))
      .sort(([left], [right]) => compareText(left, right))
      .map(([, assertion]) => assertion);
    changes.removed_object_property_assertions = [...baseObjectAssertions.entries()]
      .filter(([key]) => !targetObjectAssertions.has(key))
      .sort(([left], [right]) => compareText(left, right))
      .map(([, assertion]) => assertion);
    changes.added_data_property_assertions = [...targetDataAssertions.entries()]
      .filter(([key]) => !baseDataAssertions.has(key))
      .sort(([left], [right]) => compareText(left, right))
      .map(([, assertion]) => assertion);
    changes.removed_data_property_assertions = [...baseDataAssertions.entries()]
      .filter(([key]) => !targetDataAssertions.has(key))
      .sort(([left], [right]) => compareText(left, right))
      .map(([, assertion]) => assertion);
    changes.added_class_keys = [...targetClassKeys.entries()]
      .filter(([key]) => !baseClassKeys.has(key))
      .sort(([left], [right]) => compareText(left, right))
      .map(([, key]) => key);
    changes.removed_class_keys = [...baseClassKeys.entries()]
      .filter(([key]) => !targetClassKeys.has(key))
      .sort(([left], [right]) => compareText(left, right))
      .map(([, key]) => key);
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
    (changes.changed_properties?.length ?? 0) > 0 ||
    (changes.added_individuals?.length ?? 0) > 0 ||
    (changes.removed_individuals?.length ?? 0) > 0 ||
    (changes.changed_individuals?.length ?? 0) > 0 ||
    (changes.added_individual_same_as?.length ?? 0) > 0 ||
    (changes.removed_individual_same_as?.length ?? 0) > 0 ||
    (changes.added_individual_different_from?.length ?? 0) > 0 ||
    (changes.removed_individual_different_from?.length ?? 0) > 0 ||
    (changes.added_object_property_assertions?.length ?? 0) > 0 ||
    (changes.removed_object_property_assertions?.length ?? 0) > 0 ||
    (changes.added_data_property_assertions?.length ?? 0) > 0 ||
    (changes.removed_data_property_assertions?.length ?? 0) > 0 ||
    (changes.added_class_keys?.length ?? 0) > 0 ||
    (changes.removed_class_keys?.length ?? 0) > 0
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
    if (expression.type === 'objectHasValue') {
      return {
        type: 'objectHasValue',
        property: text(expression.property),
        individual: text(expression.individual),
      };
    }
    if (expression.type === 'oneOf') {
      return {
        type: 'oneOf',
        individuals: slice(expression.individuals).map(text),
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
  const includeIndividuals =
    changes.added_individuals !== undefined ||
    changes.removed_individuals !== undefined ||
    changes.changed_individuals !== undefined ||
    changes.added_individual_same_as !== undefined ||
    changes.removed_individual_same_as !== undefined ||
    changes.added_individual_different_from !== undefined ||
    changes.removed_individual_different_from !== undefined ||
    changes.added_object_property_assertions !== undefined ||
    changes.removed_object_property_assertions !== undefined ||
    changes.added_data_property_assertions !== undefined ||
    changes.removed_data_property_assertions !== undefined ||
    changes.added_class_keys !== undefined ||
    changes.removed_class_keys !== undefined;
  const boundIndividual = (
    individual: OntologyDriftIndividualDefinition,
  ): OntologyDriftIndividualDefinition => ({
    id: text(individual.id),
    types: slice(individual.types).map(text),
  });
  const boundPair = ([left, right]: [string, string]): [string, string] => [
    text(left),
    text(right),
  ];
  const boundObjectAssertion = (
    assertion: OntologyDriftObjectAssertion,
  ): OntologyDriftObjectAssertion => ({
    subject: text(assertion.subject),
    property: text(assertion.property),
    object: text(assertion.object),
  });
  const boundDataAssertion = (
    assertion: OntologyDriftDataAssertion,
  ): OntologyDriftDataAssertion => ({
    subject: text(assertion.subject),
    property: text(assertion.property),
    value: text(assertion.value),
    datatype: text(assertion.datatype),
  });
  const boundClassKey = (key: OntologyDriftClassKey): OntologyDriftClassKey => ({
    class_id: text(key.class_id),
    properties: slice(key.properties).map(text),
  });
  if (includeIndividuals) {
    displayChanges.added_individuals = slice(changes.added_individuals ?? []).map(
      boundIndividual,
    );
    displayChanges.removed_individuals = slice(changes.removed_individuals ?? []).map(
      boundIndividual,
    );
    displayChanges.changed_individuals = slice(changes.changed_individuals ?? []).map(
      (change) => ({
        individual_id: text(change.individual_id),
        base: boundIndividual(change.base),
        target: boundIndividual(change.target),
      }),
    );
    displayChanges.added_individual_same_as = slice(
      changes.added_individual_same_as ?? [],
    ).map(boundPair);
    displayChanges.removed_individual_same_as = slice(
      changes.removed_individual_same_as ?? [],
    ).map(boundPair);
    displayChanges.added_individual_different_from = slice(
      changes.added_individual_different_from ?? [],
    ).map(boundPair);
    displayChanges.removed_individual_different_from = slice(
      changes.removed_individual_different_from ?? [],
    ).map(boundPair);
    displayChanges.added_object_property_assertions = slice(
      changes.added_object_property_assertions ?? [],
    ).map(boundObjectAssertion);
    displayChanges.removed_object_property_assertions = slice(
      changes.removed_object_property_assertions ?? [],
    ).map(boundObjectAssertion);
    displayChanges.added_data_property_assertions = slice(
      changes.added_data_property_assertions ?? [],
    ).map(boundDataAssertion);
    displayChanges.removed_data_property_assertions = slice(
      changes.removed_data_property_assertions ?? [],
    ).map(boundDataAssertion);
    displayChanges.added_class_keys = slice(changes.added_class_keys ?? []).map(
      boundClassKey,
    );
    displayChanges.removed_class_keys = slice(changes.removed_class_keys ?? []).map(
      boundClassKey,
    );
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
    ...(includeIndividuals
      ? {
          added_individuals: changes.added_individuals?.length ?? 0,
          removed_individuals: changes.removed_individuals?.length ?? 0,
          changed_individuals: changes.changed_individuals?.length ?? 0,
          added_individual_same_as: changes.added_individual_same_as?.length ?? 0,
          removed_individual_same_as: changes.removed_individual_same_as?.length ?? 0,
          added_individual_different_from: changes.added_individual_different_from?.length ?? 0,
          removed_individual_different_from: changes.removed_individual_different_from?.length ?? 0,
          added_object_property_assertions:
            changes.added_object_property_assertions?.length ?? 0,
          removed_object_property_assertions:
            changes.removed_object_property_assertions?.length ?? 0,
          added_data_property_assertions:
            changes.added_data_property_assertions?.length ?? 0,
          removed_data_property_assertions:
            changes.removed_data_property_assertions?.length ?? 0,
          added_class_keys: changes.added_class_keys?.length ?? 0,
          removed_class_keys: changes.removed_class_keys?.length ?? 0,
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
