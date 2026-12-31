/**
 * Canonical RDF projection of ontology packages (both authoring formats and
 * both versioned profiles).
 *
 * One deterministic projection from the parsed `OntologyDocument` into the
 * registry's ontology vocabulary:
 * - `urn:sg:ontology` — `owl:Ontology` with the package kind as an
 *   `urn:sg:property:kind` literal
 * - concepts — `urn:sg:concept:{encodeURIComponent(id)}` typed `owl:Class`,
 *   with `rdfs:label`, `rdfs:subClassOf` per normalized parent and a single
 *   normalized `owl:disjointWith` per pair
 * - profile v2 additionally projects named equivalences (`owl:equivalentClass`),
 *   expression equivalences/subclass expressions and deterministic skolem
 *   IRIs for anonymous class expressions and RDF lists (`urn:sg:class-expression:*`,
 *   `urn:sg:rdf-list:*`), because the shared RDF triple model is IRI-only.
 *   The skolem IRIs are derived solely from the normalized expression, so
 *   semantically identical legacy JSON and authored OWL documents digest
 *   IDENTICALLY.
 *
 * Historical v1 projection bytes are unchanged. The canonical N-Quads are
 * stored as a content-addressed artifact at registration and referenced from
 * ontology package details and the validation report's ontology layer.
 */

import { createHash } from 'node:crypto';

import {
  classExpressionKey,
  normalizeOntologyDocument,
  ontologyHasV2Axioms,
} from './normalized-ontology.js';
import { formatOntologyImportRef } from './ontology-imports.js';
import { computeCanonicalRdf } from './rdf-projection.js';
import { dedupeAndSortTriples, triplesToNQuads, RDF_TYPE_IRI, type RdfTriple } from './rdf-triples.js';
import type { OntologyClassExpression, OntologyDocument } from './ontology-validator.js';

const OWL_NS = 'http://www.w3.org/2002/07/owl#';
const RDFS_NS = 'http://www.w3.org/2000/01/rdf-schema#';
const RDF_NS = 'http://www.w3.org/1999/02/22-rdf-syntax-ns#';
const SG_ONTOLOGY_IRI = 'urn:sg:ontology';
const SG_KIND_PREDICATE = 'urn:sg:property:kind';
const RDF_FIRST = `${RDF_NS}first`;
const RDF_REST = `${RDF_NS}rest`;
const RDF_NIL = `${RDF_NS}nil`;

export function ontologyConceptIri(id: string): string {
  return `urn:sg:concept:${encodeURIComponent(id)}`;
}

export function ontologyPropertyIri(id: string): string {
  return `urn:sg:property-definition:${encodeURIComponent(id)}`;
}

function classExpressionSkolemIri(expression: OntologyClassExpression): string {
  const digest = createHash('sha256')
    .update(classExpressionKey(expression), 'utf8')
    .digest('hex');
  return `urn:sg:class-expression:${digest}`;
}

function listIri(members: readonly string[]): string {
  const digest = createHash('sha256')
    .update(members.map((member) => ontologyConceptIri(member)).join('\n'), 'utf8')
    .digest('hex');
  return `urn:sg:rdf-list:${digest}`;
}

function pushExpressionTriples(
  expression: OntologyClassExpression,
  triples: RdfTriple[],
): void {
  if (expression.type === 'class') return;
  const expressionIri = classExpressionSkolemIri(expression);
  if (expression.type === 'restriction') {
    triples.push({
      subject: expressionIri,
      predicate: RDF_TYPE_IRI,
      object: { kind: 'iri', value: `${OWL_NS}Restriction` },
    });
    triples.push({
      subject: expressionIri,
      predicate: `${OWL_NS}onProperty`,
      object: { kind: 'iri', value: ontologyPropertyIri(expression.property) },
    });
    triples.push({
      subject: expressionIri,
      predicate:
        expression.quantifier === 'some'
          ? `${OWL_NS}someValuesFrom`
          : `${OWL_NS}allValuesFrom`,
      object: { kind: 'iri', value: ontologyConceptIri(expression.target) },
    });
    return;
  }
  triples.push({
    subject: expressionIri,
    predicate: RDF_TYPE_IRI,
    object: { kind: 'iri', value: `${OWL_NS}Class` },
  });
  if (expression.type === 'complement') {
    triples.push({
      subject: expressionIri,
      predicate: `${OWL_NS}complementOf`,
      object: { kind: 'iri', value: ontologyConceptIri(expression.id) },
    });
    return;
  }
  const predicate = expression.type === 'union' ? `${OWL_NS}unionOf` : `${OWL_NS}intersectionOf`;
  const pushList = (members: readonly string[]): string => {
    const headIri = listIri(members);
    triples.push({
      subject: headIri,
      predicate: RDF_FIRST,
      object: { kind: 'iri', value: ontologyConceptIri(members[0]!) },
    });
    if (members.length === 1) {
      triples.push({
        subject: headIri,
        predicate: RDF_REST,
        object: { kind: 'iri', value: RDF_NIL },
      });
    } else {
      const tail = pushList(members.slice(1));
      triples.push({
        subject: headIri,
        predicate: RDF_REST,
        object: { kind: 'iri', value: tail },
      });
    }
    return headIri;
  };
  const head = pushList(expression.members);
  triples.push({
    subject: expressionIri,
    predicate,
    object: { kind: 'iri', value: head },
  });
}

function buildLegacyV1OntologyTriples(document: OntologyDocument): RdfTriple[] {
  const triples: RdfTriple[] = [
    { subject: SG_ONTOLOGY_IRI, predicate: RDF_TYPE_IRI, object: { kind: 'iri', value: `${OWL_NS}Ontology` } },
    { subject: SG_ONTOLOGY_IRI, predicate: SG_KIND_PREDICATE, object: { kind: 'literal', value: document.kind } },
  ];

  for (const concept of [...document.concepts].sort((a, b) => a.id.localeCompare(b.id))) {
    const iri = ontologyConceptIri(concept.id);
    triples.push({ subject: iri, predicate: RDF_TYPE_IRI, object: { kind: 'iri', value: `${OWL_NS}Class` } });
    if (concept.label) {
      triples.push({ subject: iri, predicate: `${RDFS_NS}label`, object: { kind: 'literal', value: concept.label } });
    }
    for (const parent of [...(concept.parents ?? [])].sort()) {
      triples.push({
        subject: iri,
        predicate: `${RDFS_NS}subClassOf`,
        object: { kind: 'iri', value: ontologyConceptIri(parent) },
      });
    }
  }

  const disjointKeys = new Set<string>();
  for (const [left, right] of document.disjoint) {
    const pair: [string, string] = left < right ? [left, right] : [right, left];
    disjointKeys.add(JSON.stringify(pair));
  }
  for (const key of [...disjointKeys].sort()) {
    const [left, right] = JSON.parse(key) as [string, string];
    triples.push({
      subject: ontologyConceptIri(left),
      predicate: `${OWL_NS}disjointWith`,
      object: { kind: 'iri', value: ontologyConceptIri(right) },
    });
  }

  return dedupeAndSortTriples(triples);
}

function buildV2OntologyTriples(document: OntologyDocument): RdfTriple[] {
  const normalized = normalizeOntologyDocument(document);
  const triples: RdfTriple[] = [
    { subject: SG_ONTOLOGY_IRI, predicate: RDF_TYPE_IRI, object: { kind: 'iri', value: `${OWL_NS}Ontology` } },
    { subject: SG_ONTOLOGY_IRI, predicate: SG_KIND_PREDICATE, object: { kind: 'literal', value: document.kind } },
  ];
  for (const ref of document.imports ?? []) {
    triples.push({
      subject: SG_ONTOLOGY_IRI,
      predicate: 'urn:sg:property:import',
      object: { kind: 'literal', value: formatOntologyImportRef(ref) },
    });
  }

  for (const property of normalized.properties) {
    const iri = ontologyPropertyIri(property.id);
    triples.push({
      subject: iri,
      predicate: RDF_TYPE_IRI,
      object: { kind: 'iri', value: `${OWL_NS}ObjectProperty` },
    });
    if (property.label) {
      triples.push({
        subject: iri,
        predicate: `${RDFS_NS}label`,
        object: { kind: 'literal', value: property.label },
      });
    }
    for (const parent of property.super_properties) {
      triples.push({
        subject: iri,
        predicate: `${RDFS_NS}subPropertyOf`,
        object: { kind: 'iri', value: ontologyPropertyIri(parent) },
      });
    }
    for (const target of property.domain) {
      triples.push({
        subject: iri,
        predicate: `${RDFS_NS}domain`,
        object: { kind: 'iri', value: ontologyConceptIri(target) },
      });
    }
    for (const target of property.range) {
      triples.push({
        subject: iri,
        predicate: `${RDFS_NS}range`,
        object: { kind: 'iri', value: ontologyConceptIri(target) },
      });
    }
  }

  for (const concept of normalized.concepts) {
    const iri = ontologyConceptIri(concept.id);
    triples.push({ subject: iri, predicate: RDF_TYPE_IRI, object: { kind: 'iri', value: `${OWL_NS}Class` } });
    if (concept.label) {
      triples.push({ subject: iri, predicate: `${RDFS_NS}label`, object: { kind: 'literal', value: concept.label } });
    }
    for (const parent of [...new Set(normalized.direct_parents[concept.id] ?? [])].sort()) {
      triples.push({
        subject: iri,
        predicate: `${RDFS_NS}subClassOf`,
        object: { kind: 'iri', value: ontologyConceptIri(parent) },
      });
    }
  }

  const projectedExpressions = new Set<string>();
  for (const equivalence of normalized.equivalences) {
    const ownerIri = ontologyConceptIri(equivalence.class_id);
    if (equivalence.expression.type === 'class') {
      triples.push({
        subject: ownerIri,
        predicate: `${OWL_NS}equivalentClass`,
        object: { kind: 'iri', value: ontologyConceptIri(equivalence.expression.id) },
      });
      continue;
    }
    const expressionIri = classExpressionSkolemIri(equivalence.expression);
    triples.push({
      subject: ownerIri,
      predicate: `${OWL_NS}equivalentClass`,
      object: { kind: 'iri', value: expressionIri },
    });
    if (!projectedExpressions.has(expressionIri)) {
      projectedExpressions.add(expressionIri);
      pushExpressionTriples(equivalence.expression, triples);
    }
  }
  for (const subclassExpression of normalized.subclass_expressions) {
    const ownerIri = ontologyConceptIri(subclassExpression.class_id);
    if (subclassExpression.expression.type === 'class') continue;
    const expressionIri = classExpressionSkolemIri(subclassExpression.expression);
    triples.push({
      subject: ownerIri,
      predicate: `${RDFS_NS}subClassOf`,
      object: { kind: 'iri', value: expressionIri },
    });
    if (!projectedExpressions.has(expressionIri)) {
      projectedExpressions.add(expressionIri);
      pushExpressionTriples(subclassExpression.expression, triples);
    }
  }

  const disjointKeys = new Set<string>();
  for (const [left, right] of normalized.disjoint_pairs) {
    const pair: [string, string] = left < right ? [left, right] : [right, left];
    disjointKeys.add(JSON.stringify(pair));
  }
  for (const key of [...disjointKeys].sort()) {
    const [left, right] = JSON.parse(key) as [string, string];
    triples.push({
      subject: ontologyConceptIri(left),
      predicate: `${OWL_NS}disjointWith`,
      object: { kind: 'iri', value: ontologyConceptIri(right) },
    });
  }

  return dedupeAndSortTriples(triples);
}

export function buildOntologyTriples(document: OntologyDocument): RdfTriple[] {
  return ontologyHasV2Axioms(document)
    ? buildV2OntologyTriples(document)
    : buildLegacyV1OntologyTriples(document);
}

/** RDFC-1.0 canonical N-Quads + digest for an ontology document. */
export async function canonicalizeOntologyDocument(
  document: OntologyDocument,
): Promise<{ nquads: string; sha256: string }> {
  return await computeCanonicalRdf(triplesToNQuads(buildOntologyTriples(document)));
}
