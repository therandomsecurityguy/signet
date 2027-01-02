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
 * - profile v2+ additionally projects named equivalences (`owl:equivalentClass`),
 *   expression equivalences/subclass expressions and deterministic skolem
 *   IRIs for anonymous class expressions and RDF lists (`urn:sg:class-expression:*`,
 *   `urn:sg:rdf-list:*`), because the shared RDF triple model is IRI-only.
 *   The skolem IRIs are derived solely from the normalized expression, so
 *   semantically identical legacy JSON and authored OWL documents digest
 *   IDENTICALLY. v4+ adds property/restriction definitions, v5 adds
 *   `skos:altLabel` aliases, v6 adds `owl:equivalentProperty`, and v7
 *   projects nested expressions recursively.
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
import { ontologyProfileSupportsIndividuals } from './ontology-profiles.js';
import { computeCanonicalRdf } from './rdf-projection.js';
import { dedupeAndSortTriples, triplesToNQuads, RDF_TYPE_IRI, type RdfTriple } from './rdf-triples.js';
import type { OntologyClassExpression, OntologyDocument } from './ontology-validator.js';

const OWL_NS = 'http://www.w3.org/2002/07/owl#';
const RDFS_NS = 'http://www.w3.org/2000/01/rdf-schema#';
const RDF_NS = 'http://www.w3.org/1999/02/22-rdf-syntax-ns#';
const SKOS_NS = 'http://www.w3.org/2004/02/skos/core#';
const PROPERTY_CHARACTERISTIC_IRIS: Record<string, string> = {
  functional: `${OWL_NS}FunctionalProperty`,
  inverse_functional: `${OWL_NS}InverseFunctionalProperty`,
  transitive: `${OWL_NS}TransitiveProperty`,
  symmetric: `${OWL_NS}SymmetricProperty`,
  asymmetric: `${OWL_NS}AsymmetricProperty`,
  reflexive: `${OWL_NS}ReflexiveProperty`,
  irreflexive: `${OWL_NS}IrreflexiveProperty`,
};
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

export function ontologyIndividualIri(id: string): string {
  return `urn:sg:individual:${encodeURIComponent(id)}`;
}

function classExpressionSkolemIri(expression: OntologyClassExpression): string {
  const digest = createHash('sha256')
    .update(classExpressionKey(expression), 'utf8')
    .digest('hex');
  return `urn:sg:class-expression:${digest}`;
}

function listIri(memberIris: readonly string[]): string {
  const digest = createHash('sha256')
    .update(memberIris.join('\n'), 'utf8')
    .digest('hex');
  return `urn:sg:rdf-list:${digest}`;
}

function listIriForJoined(joined: string): string {
  const digest = createHash('sha256').update(joined, 'utf8').digest('hex');
  return `urn:sg:rdf-list:${digest}`;
}

function pushIriListTriples(memberIris: readonly string[], triples: RdfTriple[]): string {
  const suffixIris: string[] = new Array(memberIris.length);
  let suffixJoined = '';
  for (let index = memberIris.length - 1; index >= 0; index -= 1) {
    suffixJoined =
      suffixJoined === '' ? memberIris[index]! : `${memberIris[index]!}\n${suffixJoined}`;
    suffixIris[index] = listIriForJoined(suffixJoined);
  }
  for (let index = 0; index < memberIris.length; index += 1) {
    const headIri = suffixIris[index]!;
    triples.push({
      subject: headIri,
      predicate: RDF_FIRST,
      object: { kind: 'iri', value: memberIris[index]! },
    });
    triples.push({
      subject: headIri,
      predicate: RDF_REST,
      object: {
        kind: 'iri',
        value: index + 1 < memberIris.length ? suffixIris[index + 1]! : RDF_NIL,
      },
    });
  }
  return suffixIris[0]!;
}

function pushExpressionTriples(
  expression: OntologyClassExpression,
  triples: RdfTriple[],
  projected: Set<string>,
): void {
  if (expression.type === 'class') return;
  const expressionIri = classExpressionSkolemIri(expression);
  if (
    expression.type === 'hasSelf' ||
    expression.type === 'cardinality' ||
    expression.type === 'dataRestriction' ||
    expression.type === 'dataHasValue' ||
    expression.type === 'dataCardinality'
  ) {
    if (projected.has(expressionIri)) return;
    projected.add(expressionIri);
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
    if (expression.type === 'hasSelf') {
      triples.push({
        subject: expressionIri,
        predicate: `${OWL_NS}hasSelf`,
        object: { kind: 'literal', value: true },
      });
      return;
    }
    if (expression.type === 'dataRestriction') {
      triples.push({
        subject: expressionIri,
        predicate:
          expression.quantifier === 'some'
            ? `${OWL_NS}someValuesFrom`
            : `${OWL_NS}allValuesFrom`,
        object: { kind: 'iri', value: expression.datatype },
      });
      return;
    }
    if (expression.type === 'dataHasValue') {
      triples.push({
        subject: expressionIri,
        predicate: `${OWL_NS}hasValue`,
        object: {
          kind: 'literal',
          value: expression.value,
          datatype: expression.datatype,
        },
      });
      return;
    }
    const qualified =
      expression.type === 'cardinality'
        ? expression.target !== undefined
        : expression.datatype !== undefined;
    const predicate =
      expression.kind === 'min'
        ? qualified
          ? `${OWL_NS}minQualifiedCardinality`
          : `${OWL_NS}minCardinality`
        : expression.kind === 'max'
          ? qualified
            ? `${OWL_NS}maxQualifiedCardinality`
            : `${OWL_NS}maxCardinality`
          : qualified
            ? `${OWL_NS}qualifiedCardinality`
            : `${OWL_NS}cardinality`;
    triples.push({
      subject: expressionIri,
      predicate,
      object: { kind: 'literal', value: expression.value },
    });
    if (expression.type === 'cardinality' && expression.target !== undefined) {
      triples.push({
        subject: expressionIri,
        predicate: `${OWL_NS}onClass`,
        object: { kind: 'iri', value: ontologyConceptIri(expression.target) },
      });
    } else if (expression.type === 'dataCardinality' && expression.datatype !== undefined) {
      triples.push({
        subject: expressionIri,
        predicate: `${OWL_NS}onDataRange`,
        object: { kind: 'iri', value: expression.datatype },
      });
    }
    return;
  }
  if (projected.has(expressionIri)) return;
  projected.add(expressionIri);
  const termIri = (term: OntologyClassExpression): string => {
    if (term.type === 'class') return ontologyConceptIri(term.id);
    pushExpressionTriples(term, triples, projected);
    return classExpressionSkolemIri(term);
  };
  if (expression.type === 'objectHasValue') {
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
      predicate: `${OWL_NS}hasValue`,
      object: { kind: 'iri', value: ontologyIndividualIri(expression.individual) },
    });
    return;
  }
  if (expression.type === 'oneOf') {
    triples.push({
      subject: expressionIri,
      predicate: RDF_TYPE_IRI,
      object: { kind: 'iri', value: `${OWL_NS}Class` },
    });
    const headIri = pushIriListTriples(
      expression.individuals.map((individual) => ontologyIndividualIri(individual)),
      triples,
    );
    triples.push({
      subject: expressionIri,
      predicate: `${OWL_NS}oneOf`,
      object: { kind: 'iri', value: headIri },
    });
    return;
  }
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
      object: {
        kind: 'iri',
        value:
          'target' in expression
            ? ontologyConceptIri(expression.target)
            : termIri(expression.operand),
      },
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
      object: {
        kind: 'iri',
        value: 'id' in expression ? ontologyConceptIri(expression.id) : termIri(expression.operand),
      },
    });
    return;
  }
  if (expression.type !== 'union' && expression.type !== 'intersection') {
    return;
  }
  const predicate = expression.type === 'union' ? `${OWL_NS}unionOf` : `${OWL_NS}intersectionOf`;
  const memberIris = 'members' in expression
    ? expression.members.map((member) => ontologyConceptIri(member))
    : expression.operands.map((operand) => termIri(operand));
  // Iterative list projection preserves the historical suffix-hash IRIs
  // without recursion proportional to the member count.
  const suffixIris: string[] = new Array(memberIris.length);
  let suffixJoined = '';
  for (let index = memberIris.length - 1; index >= 0; index -= 1) {
    suffixJoined =
      suffixJoined === '' ? memberIris[index]! : `${memberIris[index]!}\n${suffixJoined}`;
    suffixIris[index] = listIriForJoined(suffixJoined);
  }
  for (let index = 0; index < memberIris.length; index += 1) {
    const headIri = suffixIris[index]!;
    triples.push({
      subject: headIri,
      predicate: RDF_FIRST,
      object: { kind: 'iri', value: memberIris[index]! },
    });
    triples.push({
      subject: headIri,
      predicate: RDF_REST,
      object: {
        kind: 'iri',
        value: index + 1 < memberIris.length ? suffixIris[index + 1]! : RDF_NIL,
      },
    });
  }
  const head = suffixIris[0]!;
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
      object: {
        kind: 'iri',
        value: property.kind === 'data' ? `${OWL_NS}DatatypeProperty` : `${OWL_NS}ObjectProperty`,
      },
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
    for (const equivalent of [...(property.equivalent_properties ?? [])].sort()) {
      if (property.id < equivalent) {
        triples.push({
          subject: iri,
          predicate: `${OWL_NS}equivalentProperty`,
          object: { kind: 'iri', value: ontologyPropertyIri(equivalent) },
        });
      }
    }
    for (const characteristic of property.characteristics ?? []) {
      const characteristicIri = PROPERTY_CHARACTERISTIC_IRIS[characteristic];
      if (!characteristicIri) continue;
      triples.push({
        subject: iri,
        predicate: RDF_TYPE_IRI,
        object: { kind: 'iri', value: characteristicIri },
      });
    }
    if (property.inverse_of && property.id < property.inverse_of) {
      triples.push({
        subject: iri,
        predicate: `${OWL_NS}inverseOf`,
        object: { kind: 'iri', value: ontologyPropertyIri(property.inverse_of) },
      });
    }
    for (const disjoint of [...(property.disjoint_properties ?? [])].sort()) {
      if (property.id <= disjoint) {
        triples.push({
          subject: iri,
          predicate: `${OWL_NS}propertyDisjointWith`,
          object: { kind: 'iri', value: ontologyPropertyIri(disjoint) },
        });
      }
    }
    const canonicalGroupMember = [property.id, ...(property.equivalent_properties ?? [])].every(
      (member) => property.id <= member,
    );
    if (canonicalGroupMember) {
      for (const chain of property.property_chains ?? []) {
        if (chain.length === 0) continue;
        const memberIris = chain.map((member) => ontologyPropertyIri(member));
        const headIri = pushIriListTriples(memberIris, triples);
        triples.push({
          subject: iri,
          predicate: `${OWL_NS}propertyChainAxiom`,
          object: { kind: 'iri', value: headIri },
        });
      }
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
        object: {
          kind: 'iri',
          value: property.kind === 'data' ? target : ontologyConceptIri(target),
        },
      });
    }
  }

  for (const concept of normalized.concepts) {
    const iri = ontologyConceptIri(concept.id);
    triples.push({ subject: iri, predicate: RDF_TYPE_IRI, object: { kind: 'iri', value: `${OWL_NS}Class` } });
    if (concept.label) {
      triples.push({ subject: iri, predicate: `${RDFS_NS}label`, object: { kind: 'literal', value: concept.label } });
    }
    for (const alias of concept.aliases ?? []) {
      triples.push({
        subject: iri,
        predicate: `${SKOS_NS}altLabel`,
        object: { kind: 'literal', value: alias },
      });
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
    pushExpressionTriples(equivalence.expression, triples, projectedExpressions);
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
    pushExpressionTriples(subclassExpression.expression, triples, projectedExpressions);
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

  if (ontologyProfileSupportsIndividuals(normalized.reasoning_profile)) {
    for (const individual of normalized.individuals ?? []) {
      const iri = ontologyIndividualIri(individual.id);
      triples.push({
        subject: iri,
        predicate: RDF_TYPE_IRI,
        object: { kind: 'iri', value: `${OWL_NS}NamedIndividual` },
      });
      for (const type of [...individual.types].sort()) {
        triples.push({
          subject: iri,
          predicate: RDF_TYPE_IRI,
          object: { kind: 'iri', value: ontologyConceptIri(type) },
        });
      }
    }
    const pairTriples = (
      pairs: Array<[string, string]>,
      predicate: string,
    ): void => {
      const keys = new Set<string>();
      for (const [left, right] of pairs) {
        const pair: [string, string] = left < right ? [left, right] : [right, left];
        keys.add(JSON.stringify(pair));
      }
      for (const key of [...keys].sort()) {
        const [left, right] = JSON.parse(key) as [string, string];
        triples.push({
          subject: ontologyIndividualIri(left),
          predicate,
          object: { kind: 'iri', value: ontologyIndividualIri(right) },
        });
      }
    };
    pairTriples(normalized.individual_same_as ?? [], `${OWL_NS}sameAs`);
    pairTriples(normalized.individual_different_from ?? [], `${OWL_NS}differentFrom`);
    for (const assertion of normalized.object_property_assertions ?? []) {
      triples.push({
        subject: ontologyIndividualIri(assertion.subject),
        predicate: ontologyPropertyIri(assertion.property),
        object: { kind: 'iri', value: ontologyIndividualIri(assertion.object) },
      });
    }
    for (const assertion of normalized.data_property_assertions ?? []) {
      triples.push({
        subject: ontologyIndividualIri(assertion.subject),
        predicate: ontologyPropertyIri(assertion.property),
        object: {
          kind: 'literal',
          value: assertion.value,
          datatype: assertion.datatype,
        },
      });
    }
    for (const key of normalized.class_keys ?? []) {
      const memberIris = key.properties.map((property) => ontologyPropertyIri(property));
      const headIri = pushIriListTriples(memberIris, triples);
      triples.push({
        subject: ontologyConceptIri(key.class_id),
        predicate: `${OWL_NS}hasKey`,
        object: { kind: 'iri', value: headIri },
      });
    }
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
