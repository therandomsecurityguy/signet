import { createHash } from 'node:crypto';

import type {
  OntologyDriftChangeCounts,
  OntologyDriftChanges,
  OntologyDriftPackage,
  RegistryOntologyDriftReport,
} from '../ports/registry-service.js';
import { canonicalJsonString } from './canonical-json.js';
import type { OntologyConcept, OntologyDocument } from './ontology-validator.js';

const MAX_DISPLAY_CHANGES_PER_CATEGORY = 200;
const MAX_DISPLAY_TEXT_LENGTH = 500;

export type OntologyDriftPackageSnapshot = {
  package: OntologyDriftPackage;
  document: OntologyDocument;
};

type NormalizedConcept = {
  label: string | null;
  parents: Set<string>;
};

/**
 * Deterministic semantic difference between two normalized ontology packages.
 * Concept order, parent order/duplicates, and disjoint-pair order/direction are
 * not semantic drift. Empty labels normalize to absent because that is how the
 * canonical RDF projection already treats them.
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

  return {
    added_concepts,
    removed_concepts,
    label_changes,
    added_parent_relationships,
    removed_parent_relationships,
    added_disjoint_pairs,
    removed_disjoint_pairs,
  };
}

export function hasOntologyDriftChanges(changes: OntologyDriftChanges): boolean {
  return (
    changes.added_concepts.length > 0 ||
    changes.removed_concepts.length > 0 ||
    changes.label_changes.length > 0 ||
    changes.added_parent_relationships.length > 0 ||
    changes.removed_parent_relationships.length > 0 ||
    changes.added_disjoint_pairs.length > 0 ||
    changes.removed_disjoint_pairs.length > 0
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
  return {
    changes: {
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
    },
    changes_truncated: truncated,
    change_counts: {
      added_concepts: changes.added_concepts.length,
      removed_concepts: changes.removed_concepts.length,
      label_changes: changes.label_changes.length,
      added_parent_relationships: changes.added_parent_relationships.length,
      removed_parent_relationships: changes.removed_parent_relationships.length,
      added_disjoint_pairs: changes.added_disjoint_pairs.length,
      removed_disjoint_pairs: changes.removed_disjoint_pairs.length,
    },
    changes_sha256: createHash('sha256').update(canonicalJsonString(changes), 'utf8').digest('hex'),
  };
}

function normalizeConcepts(concepts: OntologyConcept[]): Map<string, NormalizedConcept> {
  const normalized = new Map<string, NormalizedConcept>();
  for (const concept of concepts) {
    normalized.set(concept.id, {
      label: concept.label ? concept.label : null,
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
