// Deterministic semantic matching for registry search.
//
// Signals are ones the registry already produces: capability claims
// (ontology concept ids), display names, descriptions, interfaces,
// constraints, and source paths. No embeddings are required — the scorer is
// pure and explainable, and every match exposes its components so ordering
// is never a black box. An embedding retriever can layer on later behind
// the same result shape.
//
// Scoring (all deterministic):
//   +5   full-query phrase match in display_name/description
//   +4   per capability claim whose concept-id tokens are fully covered by
//        the query (cap 12) — "PII handling workflows" covers pii-handling
//   +3/+2/+2/+1/+0.5 per query token found in name/description/claims/
//        interface+constraint tokens/source path
//   +1   per prefix match (query token >= 4 chars is a prefix of a doc
//        token, or vice versa) for morphology (processor ~ processing), cap 5
//
// A document matches when its score is > 0.
//
// When a bound skill-area ontology is supplied as context, semantic discovery
// additionally resolves the query against concept ids/labels and traverses the
// subclass hierarchy. The expansion is ADDITIVE and BOUNDED; the legacy score
// remains visible as base_score, and every expanded claim carries relation/path
// evidence. Keyword search and advisory duplicate detection keep using the
// legacy scorer without this context.

export type SemanticSearchDocument = {
  logical_key: string;
  display_name?: string;
  description?: string;
  source_path?: string;
  capability_claims: string[];
  interfaces?: { inputs: string[]; outputs: string[] };
  constraints?: string[];
  /** Additional free-text tokens, e.g. an agent's harness name. */
  extra_terms?: string[];
};

export type OntologyExpansionMatch = {
  claim_id: string;
  query_concept_id: string;
  matched_text: string;
  matched_surface: 'concept_id' | 'label';
  relation: 'equivalent' | 'claim_is_subclass_of_query' | 'claim_is_superclass_of_query';
  distance: number;
  path: string[];
  points: number;
};

export type OntologyExpansionEvidence = {
  applied: boolean;
  reason?: 'unresolved' | 'no_matches' | 'matched';
  ontology_version?: string;
  ontology_sha256?: string | null;
  canonical_rdf_sha256?: string | null;
  matches: OntologyExpansionMatch[];
  truncated: boolean;
};

export type SemanticMatch = {
  score: number;
  /** Exact legacy score; ontology expansion never rewrites this. */
  base_score: number;
  /** Additive ontology-only contribution (bounded). */
  expansion_score: number;
  matched_claims: string[];
  matched_terms: string[];
  phrase_match: boolean;
  /** Claims that matched only through ontology expansion (not lexically). */
  expanded_claims?: string[];
  /** Query surfaces (concept ids / labels) responsible for expansion. */
  expanded_terms?: string[];
  ontology_expansion?: OntologyExpansionEvidence;
};

const CLAIM_BONUS = 4;
const CLAIM_BONUS_CAP = 12;
const PHRASE_BONUS = 5;
const PREFIX_BONUS = 1;
const PREFIX_BONUS_CAP = 5;

export const ONTOLOGY_EXPANSION_MAX_SCORE = 6;
export const ONTOLOGY_EXPANSION_MAX_MATCHES = 3;
export const ONTOLOGY_EXPANSION_MAX_QUERY_CONCEPTS = 32;
export const ONTOLOGY_EXPANSION_MAX_RELATION_LOOKUPS = 128;
export const ONTOLOGY_EXPANSION_MAX_VISITED = 64;
export const ONTOLOGY_EXPANSION_MAX_DEPTH = 8;

export type OntologySearchContext = {
  ontology_version: string;
  ontology_sha256?: string | null;
  canonical_rdf_sha256?: string | null;
  /** Null when the requested version does not resolve to a skill-area ontology. */
  document: OntologyDocument | null;
};

/**
 * Duplicate-advisory similarity threshold (build-plan 1.2c): a candidate at
 * or above this score is surfaced as a possible duplicate when a version is
 * validated. Chosen so that a shared concept alone (4) is not enough, while
 * concept + phrase or concept + several overlapping terms is — advisory
 * only, never blocking.
 */
import { normalizeOntologyDocument } from './normalized-ontology.js';
import type { OntologyDocument } from './ontology-validator.js';

export const DEDUPE_SIMILARITY_THRESHOLD = 10;

/** Upper bound on duplicate candidates reported per validation. */
export const DEDUPE_MAX_CANDIDATES = 3;

export function tokenize(text: string): string[] {
  const tokens = text
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((token) => token.length >= 2);
  return Array.from(new Set(tokens));
}

export function scoreSemanticMatch(
  query: string,
  doc: SemanticSearchDocument,
  ontology?: OntologySearchContext,
): SemanticMatch {
  const queryTokens = tokenize(query);
  if (queryTokens.length === 0) {
    return finalizeSemanticMatch(
      query,
      doc.capability_claims,
      new Set(),
      { score: 0, matched_claims: [], matched_terms: [], phrase_match: false },
      ontology,
    );
  }

  const nameTokens = new Set(tokenize(doc.display_name ?? ''));
  const descriptionTokens = new Set(tokenize(doc.description ?? ''));
  const claimTokenSets = doc.capability_claims.map((claim) => ({ claim, tokens: new Set(tokenize(claim)) }));
  const claimTokens = new Set<string>();
  for (const entry of claimTokenSets) {
    for (const token of entry.tokens) claimTokens.add(token);
  }
  const interfaceTokens = new Set(
    tokenize([...(doc.interfaces?.inputs ?? []), ...(doc.interfaces?.outputs ?? []), ...(doc.constraints ?? [])].join(' ')),
  );
  const sourceTokens = new Set(tokenize(doc.source_path ?? ''));
  const extraTokens = new Set(tokenize((doc.extra_terms ?? []).join(' ')));

  const queryTokenSet = new Set(queryTokens);
  let score = 0;
  const matchedTerms = new Set<string>();

  // Full-query phrase match over the human-facing text.
  const normalizedQuery = query.trim().toLowerCase();
  const haystackPhrase = `${doc.display_name ?? ''}\n${doc.description ?? ''}`.toLowerCase();
  const phraseMatch = normalizedQuery.length > 0 && haystackPhrase.includes(normalizedQuery);
  if (phraseMatch) {
    score += PHRASE_BONUS;
  }

  // Capability claims fully covered by the query — the concept-aware signal.
  const matchedClaims: string[] = [];
  for (const entry of claimTokenSets) {
    if (entry.tokens.size === 0) continue;
    const covered = Array.from(entry.tokens).every((token) => queryTokenSet.has(token));
    if (covered) {
      matchedClaims.push(entry.claim);
    }
  }
  matchedClaims.sort();
  score += Math.min(matchedClaims.length * CLAIM_BONUS, CLAIM_BONUS_CAP);

  // Weighted token overlap.
  for (const token of queryTokens) {
    if (nameTokens.has(token)) {
      score += 3;
      matchedTerms.add(token);
    } else if (descriptionTokens.has(token)) {
      score += 2;
      matchedTerms.add(token);
    } else if (claimTokens.has(token)) {
      score += 2;
      matchedTerms.add(token);
    } else if (interfaceTokens.has(token)) {
      score += 1;
      matchedTerms.add(token);
    } else if (extraTokens.has(token)) {
      score += 2;
      matchedTerms.add(token);
    } else if (sourceTokens.has(token)) {
      score += 0.5;
      matchedTerms.add(token);
    }
  }

  // Prefix (morphology) matches for longer tokens.
  let prefixBonus = 0;
  const morphologyCandidates = new Set<string>([...nameTokens, ...descriptionTokens, ...claimTokens]);
  for (const token of queryTokens) {
    if (token.length < 4 || matchedTerms.has(token)) continue;
    for (const candidate of morphologyCandidates) {
      if (candidate.length < 4) continue;
      if (candidate.startsWith(token) || token.startsWith(candidate)) {
        prefixBonus += PREFIX_BONUS;
        matchedTerms.add(token);
        break;
      }
    }
  }
  score += Math.min(prefixBonus, PREFIX_BONUS_CAP);

  return finalizeSemanticMatch(
    query,
    doc.capability_claims,
    new Set(matchedClaims),
    {
      score,
      matched_claims: matchedClaims,
      matched_terms: Array.from(matchedTerms).sort(),
      phrase_match: phraseMatch,
    },
    ontology,
  );
}

function finalizeSemanticMatch(
  query: string,
  claims: string[],
  directClaims: Set<string>,
  legacy: Pick<SemanticMatch, 'score' | 'matched_claims' | 'matched_terms' | 'phrase_match'>,
  ontology: OntologySearchContext | undefined,
): SemanticMatch {
  const baseScore = round4(legacy.score);
  const base = {
    base_score: baseScore,
    matched_claims: legacy.matched_claims,
    matched_terms: legacy.matched_terms,
    phrase_match: legacy.phrase_match,
  };
  if (!ontology) return { score: baseScore, expansion_score: 0, ...base };
  if (!ontology.document) {
    return { score: baseScore, expansion_score: 0, ...base, ontology_expansion: unresolvedEvidence(ontology) };
  }
  const expansion = expandOntologyClaims(
    query,
    tokenize(query),
    claims,
    directClaims,
    ontology,
  );
  const expansionScore = expansion.matches.reduce((sum, match) => sum + match.points, 0);
  return {
    score: round4(baseScore + expansionScore),
    expansion_score: expansionScore,
    ...base,
    ...(expansion.matches.length > 0 ? { expanded_claims: expansion.expandedClaims } : {}),
    ...(expansion.matches.length > 0 ? { expanded_terms: expansion.expandedTerms } : {}),
    ontology_expansion: {
      applied: true,
      reason: expansion.matches.length > 0 ? 'matched' : 'no_matches',
      ontology_version: ontology.ontology_version,
      ontology_sha256: ontology.ontology_sha256 ?? null,
      canonical_rdf_sha256: ontology.canonical_rdf_sha256 ?? null,
      matches: expansion.matches,
      truncated: expansion.truncated,
    },
  };
}

type ResolvedQueryConcept = {
  id: string;
  matched_text: string;
  matched_surface: 'concept_id' | 'label';
};

type ClaimRelation = {
  relation: OntologyExpansionMatch['relation'];
  distance: number;
  path: string[];
  points: number;
};

function expandOntologyClaims(
  query: string,
  queryTokens: string[],
  claims: string[],
  directClaims: Set<string>,
  ontology: OntologySearchContext,
): { matches: OntologyExpansionMatch[]; expandedClaims: string[]; expandedTerms: string[]; truncated: boolean } {
  const document = ontology.document!;
  const normalized = normalizeOntologyDocument(document);
  const queryConcepts = resolveQueryConcepts(query, queryTokens, document);
  const conceptById = new Map(
    normalized.concepts.map((concept) => [
      concept.id,
      { ...concept, parents: normalized.direct_parents[concept.id] ?? [] },
    ]),
  );
  const conceptIdByLower = new Map(normalized.concepts.map((concept) => [concept.id.toLowerCase(), concept.id]));
  const equivalenceGroupOf = new Map<string, string>();
  for (const group of normalized.equivalence_groups) {
    const key = group[0]!;
    for (const member of group) equivalenceGroupOf.set(member, key);
  }
  const children = new Map<string, string[]>();
  for (const concept of normalized.concepts) {
    for (const parent of normalized.direct_parents[concept.id] ?? []) {
      const siblings = children.get(parent) ?? [];
      siblings.push(concept.id);
      children.set(parent, siblings);
    }
  }
  for (const siblings of children.values()) siblings.sort();

  let truncated = queryConcepts.truncated;
  const candidates: Array<{ match: OntologyExpansionMatch; claimOrder: number }> = [];
  const seenClaimQuery = new Set<string>();
  let relationLookups = 0;
  claimLoop: for (const [claimOrder, claim] of claims.entries()) {
    if (directClaims.has(claim)) continue;
    const claimConceptId = conceptIdByLower.get(claim.trim().toLowerCase());
    if (!claimConceptId) continue;
    for (const queryConcept of queryConcepts.concepts) {
      relationLookups += 1;
      if (relationLookups > ONTOLOGY_EXPANSION_MAX_RELATION_LOOKUPS) {
        truncated = true;
        break claimLoop;
      }
      const pairKey = `${claimConceptId}\u0000${queryConcept.id}`;
      if (seenClaimQuery.has(pairKey)) continue;
      const relation = findClaimRelation(
        claimConceptId,
        queryConcept.id,
        conceptById,
        children,
        equivalenceGroupOf,
      );
      if (!relation) continue;
      seenClaimQuery.add(pairKey);
      candidates.push({
        claimOrder,
        match: {
          claim_id: claimConceptId,
          query_concept_id: queryConcept.id,
          matched_text: queryConcept.matched_text,
          matched_surface: queryConcept.matched_surface,
          ...relation,
        },
      });
    }
  }

  candidates.sort(
    (left, right) =>
      right.match.points - left.match.points ||
      surfacePriority(left.match.matched_surface) - surfacePriority(right.match.matched_surface) ||
      left.match.distance - right.match.distance ||
      left.match.path.join('>').localeCompare(right.match.path.join('>')) ||
      left.match.claim_id.localeCompare(right.match.claim_id) ||
      left.claimOrder - right.claimOrder,
  );

  const matches: OntologyExpansionMatch[] = [];
  const expandedClaims = new Set<string>();
  const expandedTerms = new Set<string>();
  let score = 0;
  const seenClaims = new Set<string>();
  for (const candidate of candidates) {
    if (matches.length >= ONTOLOGY_EXPANSION_MAX_MATCHES) {
      truncated = true;
      break;
    }
    if (seenClaims.has(candidate.match.claim_id)) continue;
    if (score + candidate.match.points > ONTOLOGY_EXPANSION_MAX_SCORE) {
      truncated = true;
      break;
    }
    matches.push(candidate.match);
    seenClaims.add(candidate.match.claim_id);
    expandedClaims.add(candidate.match.claim_id);
    expandedTerms.add(candidate.match.matched_text);
    score += candidate.match.points;
  }
  return {
    matches,
    expandedClaims: [...expandedClaims].sort(),
    expandedTerms: [...expandedTerms].sort(),
    truncated,
  };
}

function resolveQueryConcepts(
  query: string,
  queryTokens: string[],
  document: OntologyDocument,
): { concepts: ResolvedQueryConcept[]; truncated: boolean } {
  const normalizedQuery = query.trim().toLowerCase();
  const queryTokenSet = new Set(queryTokens);
  const resolved = new Map<string, ResolvedQueryConcept>();
  let truncated = false;
  for (const concept of [...document.concepts].sort((left, right) => left.id.localeCompare(right.id))) {
    const idLower = concept.id.toLowerCase();
    const idTokens = tokenize(concept.id);
    const label = concept.label?.trim();
    const labelCandidates: string[] = [];
    if (label) labelCandidates.push(label);
    for (const alias of [...(concept.aliases ?? [])].sort()) {
      const trimmed = alias.trim();
      if (trimmed.length > 0 && !labelCandidates.includes(trimmed)) labelCandidates.push(trimmed);
    }
    let matchedLabel: string | null = null;
    for (const candidate of labelCandidates) {
      const candidateLower = candidate.toLowerCase();
      const candidateTokens = tokenize(candidate);
      if (
        normalizedQuery === candidateLower ||
        (candidateTokens.length > 0 && candidateTokens.every((token) => queryTokenSet.has(token)))
      ) {
        matchedLabel = candidate;
        break;
      }
    }
    const conceptIdMatch =
      normalizedQuery === idLower ||
      (idTokens.length > 0 && idTokens.every((token) => queryTokenSet.has(token)));
    const match = conceptIdMatch
      ? { id: concept.id, matched_text: concept.id, matched_surface: 'concept_id' as const }
      : matchedLabel
        ? { id: concept.id, matched_text: matchedLabel, matched_surface: 'label' as const }
        : null;
    if (!match) continue;
    const existing = resolved.get(match.id);
    if (!existing || surfacePriority(match.matched_surface) < surfacePriority(existing.matched_surface)) {
      resolved.set(match.id, match);
    }
    if (resolved.size > ONTOLOGY_EXPANSION_MAX_QUERY_CONCEPTS) {
      truncated = true;
      break;
    }
  }
  return {
    concepts: [...resolved.values()].sort(
      (left, right) =>
        surfacePriority(left.matched_surface) - surfacePriority(right.matched_surface) || left.id.localeCompare(right.id),
    ),
    truncated,
  };
}

function findClaimRelation(
  claimId: string,
  queryConceptId: string,
  conceptById: Map<string, { id: string; label?: string; parents?: string[] }>,
  children: Map<string, string[]>,
  equivalenceGroupOf: Map<string, string>,
): ClaimRelation | null {
  if (claimId === queryConceptId) {
    return { relation: 'equivalent', distance: 0, path: [claimId], points: 2 };
  }
  const claimGroup = equivalenceGroupOf.get(claimId);
  if (claimGroup !== undefined && claimGroup === equivalenceGroupOf.get(queryConceptId)) {
    return {
      relation: 'equivalent',
      distance: 1,
      path: [queryConceptId, claimId],
      points: 2,
    };
  }
  const descendant = shortestPath(
    queryConceptId,
    claimId,
    (id) => children.get(id) ?? [],
    conceptById,
  );
  if (descendant) {
    return {
      relation: 'claim_is_subclass_of_query',
      distance: descendant.length - 1,
      path: descendant,
      points: 3,
    };
  }
  const ancestor = shortestPath(
    queryConceptId,
    claimId,
    (id) => conceptById.get(id)?.parents ?? [],
    conceptById,
  );
  if (ancestor) {
    return {
      relation: 'claim_is_superclass_of_query',
      distance: ancestor.length - 1,
      path: ancestor,
      points: 1,
    };
  }
  return null;
}

function shortestPath(
  start: string,
  target: string,
  neighbors: (id: string) => string[],
  conceptById: Map<string, { id: string; label?: string; parents?: string[] }>,
): string[] | null {
  const queue: Array<{ id: string; path: string[] }> = [{ id: start, path: [start] }];
  const visited = new Set<string>([start]);
  for (let index = 0; index < queue.length && visited.size <= ONTOLOGY_EXPANSION_MAX_VISITED; index += 1) {
    const current = queue[index]!;
    if (current.path.length - 1 >= ONTOLOGY_EXPANSION_MAX_DEPTH) continue;
    for (const neighbor of neighbors(current.id)) {
      if (visited.has(neighbor) || !conceptById.has(neighbor)) continue;
      const path = [...current.path, neighbor];
      if (neighbor === target) return path;
      visited.add(neighbor);
      queue.push({ id: neighbor, path });
    }
  }
  return null;
}

function surfacePriority(surface: OntologyExpansionMatch['matched_surface']): number {
  return surface === 'concept_id' ? 0 : 1;
}

function unresolvedEvidence(ontology: OntologySearchContext): OntologyExpansionEvidence {
  return {
    applied: false,
    reason: 'unresolved',
    ontology_version: ontology.ontology_version,
    ontology_sha256: ontology.ontology_sha256 ?? null,
    canonical_rdf_sha256: ontology.canonical_rdf_sha256 ?? null,
    matches: [],
    truncated: false,
  };
}

function round4(value: number): number {
  return Math.round(value * 10_000) / 10_000;
}
