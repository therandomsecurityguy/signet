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
  type NormalizedOntology,
} from './normalized-ontology.js';
import {
  normalizeOntologyImportRef,
  ONTOLOGY_MAX_DIRECT_IMPORTS,
  type OntologyImportRef,
} from './ontology-imports.js';

export type OntologyKind = 'registry_shape' | 'skill_area';

export type OntologyReasoningProfile =
  | 'signet-owl-profile-v1'
  | 'signet-owl-profile-v2'
  | 'signet-owl-profile-v3';

export const ONTOLOGY_REASONING_PROFILES: readonly OntologyReasoningProfile[] = [
  'signet-owl-profile-v1',
  'signet-owl-profile-v2',
  'signet-owl-profile-v3',
];

export type OntologyConcept = {
  id: string;
  label?: string;
  parents?: string[];
};

/**
 * Bounded class expressions accepted by profile v2. Expressions are flat
 * (members are declared named classes), commutative (union/intersection
 * members are order-independent), and never nest.
 */
export type OntologyClassExpression =
  | { type: 'class'; id: string }
  | { type: 'union'; members: string[] }
  | { type: 'intersection'; members: string[] }
  | { type: 'complement'; id: string };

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
  /** Profile v3 only: exact local immutable package imports. */
  imports?: OntologyImportRef[];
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
  const concepts = record['concepts'];
  if (!Array.isArray(concepts) || concepts.length === 0) {
    throw new OntologyDocumentError('Ontology document must contain a non-empty concepts array.');
  }
  const parsedConcepts = concepts.map((concept, index) => parseConcept(concept, index));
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

  const rawProfile = record['reasoning_profile'];
  let reasoningProfile: OntologyReasoningProfile | undefined;
  if (rawProfile !== undefined) {
    if (
      rawProfile !== 'signet-owl-profile-v1' &&
      rawProfile !== 'signet-owl-profile-v2' &&
      rawProfile !== 'signet-owl-profile-v3'
    ) {
      throw new OntologyDocumentError(
        'Ontology document reasoning_profile must be signet-owl-profile-v1, signet-owl-profile-v2, or signet-owl-profile-v3.',
      );
    }
    reasoningProfile = rawProfile;
  }
  const hasV2Fields =
    record['equivalences'] !== undefined || record['subclass_expressions'] !== undefined;
  if (reasoningProfile !== 'signet-owl-profile-v2' && reasoningProfile !== 'signet-owl-profile-v3') {
    if (hasV2Fields) {
      throw new OntologyDocumentError(
        'Ontology document equivalences/subclass_expressions require reasoning_profile "signet-owl-profile-v2" or "signet-owl-profile-v3".',
      );
    }
    if (record['imports'] !== undefined) {
      throw new OntologyDocumentError(
        'Ontology document imports require reasoning_profile "signet-owl-profile-v3".',
      );
    }
    // Absent profile or explicit v1 both preserve the historical v1 shape.
    return { kind, concepts: parsedConcepts, disjoint: parsedDisjoint };
  }

  const equivalences = parseEquivalenceList(record['equivalences'], ids, 'equivalences');
  const subclassExpressions = parseSubclassExpressionList(
    record['subclass_expressions'],
    ids,
    'subclass_expressions',
  );
  if (reasoningProfile === 'signet-owl-profile-v2') {
    if (record['imports'] !== undefined) {
      throw new OntologyDocumentError(
        'Ontology document imports require reasoning_profile "signet-owl-profile-v3".',
      );
    }
    return {
      kind,
      concepts: parsedConcepts,
      disjoint: parsedDisjoint,
      reasoning_profile: 'signet-owl-profile-v2',
      equivalences,
      subclass_expressions: subclassExpressions,
    };
  }
  const imports = parseImportList(record['imports']);
  return {
    kind,
    concepts: parsedConcepts,
    disjoint: parsedDisjoint,
    reasoning_profile: 'signet-owl-profile-v3',
    equivalences,
    subclass_expressions: subclassExpressions,
    imports,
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

function parseEquivalenceList(
  raw: unknown,
  ids: Set<string>,
  field: string,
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
      expression: parseClassExpression(record['expression'], ids, `${field}[${index}]`),
    };
  });
}

function parseSubclassExpressionList(
  raw: unknown,
  ids: Set<string>,
  field: string,
): OntologySubclassExpression[] {
  return parseEquivalenceList(raw, ids, field);
}

function parseClassExpression(
  raw: unknown,
  ids: Set<string>,
  context: string,
): OntologyClassExpression {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new OntologyDocumentError(`${context} expression must be an object.`);
  }
  const record = raw as Record<string, unknown>;
  const type = record['type'];
  if (type === 'class' || type === 'complement') {
    const id = record['id'];
    if (typeof id !== 'string' || !ids.has(id)) {
      throw new OntologyDocumentError(`${context} ${type} expression references unknown class: ${String(id)}`);
    }
    return { type, id };
  }
  if (type === 'union' || type === 'intersection') {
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
    return { type, members: members as string[] };
  }
  throw new OntologyDocumentError(
    `${context} expression type must be class, union, intersection, or complement.`,
  );
}

function parseConcept(raw: unknown, index: number): OntologyConcept {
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
  return {
    id,
    ...(typeof record['label'] === 'string' ? { label: record['label'] } : {}),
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

  // Profile v2: union-constraint interactions can make two otherwise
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

  return { violations, de_facto_candidates: deFactoCandidates };
}

function claimPairKey(left: string, right: string): string {
  return left < right ? `${left}\u0000${right}` : `${right}\u0000${left}`;
}
