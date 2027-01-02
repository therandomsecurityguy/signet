/**
 * Deterministic authored-OWL Turtle writer (profiles v1-v7).
 *
 * Inverse of `parseOwlOntologyTurtle` for the totally-projected profiles:
 * emits `owl:Class` declarations with `rdfs:label`, `rdfs:subClassOf`,
 * `owl:disjointWith` (normalized), `urn:sg:property:concept-id` overrides,
 * and an `owl:Ontology` header. Profile v2 additionally emits normalized
 * `owl:equivalentClass` axioms and anonymous union/intersection/complement
 * class expressions. Used by de-facto promotion to append a term to a NEW
 * version of an authored-OWL ontology package.
 *
 * Guarantees:
 * - deterministic output (sorted concepts/parents/disjoint/equivalences)
 * - round-trip checked: the writer re-parses its own output and refuses
 *   (OwlOntologyError) when the document's normalized model does not
 *   survive — e.g. a concept id that cannot form an IRI-safe local name and
 *   has no IRI mapping
 * - existing concepts keep their source IRIs when an `iriById` mapping is
 *   supplied; new concepts default to `urn:sg:concept:{id}`
 * - v1 output bytes are unchanged
 */

import { owlConceptLocalName, ontologyDocumentFromProjected, OwlOntologyError, parseOwlOntologyTurtle } from './owl-ontology.js';
import type { ProjectedOwlOntology } from './owl-ontology.js';
import {
  normalizeOntologyDocument,
  normalizedOntologySemanticSignature,
  OntologyNormalizationError,
  ontologyHasV2Axioms,
} from './normalized-ontology.js';
import { ontologyImportUrn } from './ontology-imports.js';
import { isWellFormedUnicode } from './ontology-data.js';
import {
  ontologyProfileRank,
  ontologyProfileSupportsSkosMapping,
  type OntologyReasoningProfile,
} from './ontology-profiles.js';
import type { OntologyClassExpression, OntologyDocument } from './ontology-validator.js';

const OWL_NS = 'http://www.w3.org/2002/07/owl#';
const CONCEPT_ID_PREDICATE = 'urn:sg:property:concept-id';
const PROPERTY_ID_PREDICATE = 'urn:sg:property:property-id';
const INDIVIDUAL_ID_PREDICATE = 'urn:sg:property:individual-id';
const SG_ONTOLOGY_IRI = 'urn:sg:ontology';
const PROPERTY_CHARACTERISTIC_CLASSES: Record<string, string> = {
  functional: 'owl:FunctionalProperty',
  inverse_functional: 'owl:InverseFunctionalProperty',
  transitive: 'owl:TransitiveProperty',
  symmetric: 'owl:SymmetricProperty',
  asymmetric: 'owl:AsymmetricProperty',
  reflexive: 'owl:ReflexiveProperty',
  irreflexive: 'owl:IrreflexiveProperty',
};

export function owlClassIriForConceptId(id: string): string {
  return `urn:sg:concept:${encodeURIComponent(id)}`;
}

export function owlPropertyIriForPropertyId(id: string): string {
  return `urn:sg:property-definition:${encodeURIComponent(id)}`;
}

export function owlIndividualIriForIndividualId(id: string): string {
  return `urn:sg:individual:${encodeURIComponent(id)}`;
}

function literal(value: string): string {
  if (!isWellFormedUnicode(value)) {
    throw new OwlOntologyError(
      '[OWL_DATA_VALUE_INVALID] Authored-OWL literal contains an unpaired surrogate code point.',
      'OWL_DATA_VALUE_INVALID',
    );
  }
  return JSON.stringify(value);
}

function expressionTurtle(
  expression: OntologyClassExpression,
  iriFor: (id: string) => string,
  propertyIriFor: (id: string) => string,
  individualIriFor: (id: string) => string,
): string {
  if (expression.type === 'class') return `<${iriFor(expression.id)}>`;
  if (expression.type === 'objectHasValue') {
    return `[ a owl:Restriction ; owl:onProperty <${propertyIriFor(expression.property)}> ; owl:hasValue <${individualIriFor(expression.individual)}> ]`;
  }
  if (expression.type === 'oneOf') {
    return `[ owl:oneOf ( ${expression.individuals.map((individual) => `<${individualIriFor(individual)}>`).join(' ')} ) ]`;
  }
  if (expression.type === 'hasSelf') {
    return `[ a owl:Restriction ; owl:onProperty <${propertyIriFor(expression.property)}> ; owl:hasSelf true ]`;
  }
  if (expression.type === 'cardinality') {
    const target = expression.target;
    const qualified = target !== undefined;
    const predicate =
      expression.kind === 'min'
        ? qualified
          ? 'owl:minQualifiedCardinality'
          : 'owl:minCardinality'
        : expression.kind === 'max'
          ? qualified
            ? 'owl:maxQualifiedCardinality'
            : 'owl:maxCardinality'
          : qualified
            ? 'owl:qualifiedCardinality'
            : 'owl:cardinality';
    return `[ a owl:Restriction ; owl:onProperty <${propertyIriFor(expression.property)}> ; ${predicate} ${expression.value}${target !== undefined ? ` ; owl:onClass <${iriFor(target)}>` : ''} ]`;
  }
  if (expression.type === 'dataRestriction') {
    const predicate =
      expression.quantifier === 'some' ? 'owl:someValuesFrom' : 'owl:allValuesFrom';
    return `[ a owl:Restriction ; owl:onProperty <${propertyIriFor(expression.property)}> ; ${predicate} <${expression.datatype}> ]`;
  }
  if (expression.type === 'dataHasValue') {
    return `[ a owl:Restriction ; owl:onProperty <${propertyIriFor(expression.property)}> ; owl:hasValue ${literal(expression.value)}^^<${expression.datatype}> ]`;
  }
  if (expression.type === 'dataCardinality') {
    const datatype = expression.datatype;
    const qualified = datatype !== undefined;
    const predicate =
      expression.kind === 'min'
        ? qualified
          ? 'owl:minQualifiedCardinality'
          : 'owl:minCardinality'
        : expression.kind === 'max'
          ? qualified
            ? 'owl:maxQualifiedCardinality'
            : 'owl:maxCardinality'
          : qualified
            ? 'owl:qualifiedCardinality'
            : 'owl:cardinality';
    return `[ a owl:Restriction ; owl:onProperty <${propertyIriFor(expression.property)}> ; ${predicate} ${expression.value}${datatype !== undefined ? ` ; owl:onDataRange <${datatype}>` : ''} ]`;
  }
  if (expression.type === 'complement') {
    return 'id' in expression
      ? `[ owl:complementOf <${iriFor(expression.id)}> ]`
      : `[ owl:complementOf ${expressionTurtle(expression.operand, iriFor, propertyIriFor, individualIriFor)} ]`;
  }
  if (expression.type === 'restriction') {
    const predicate = expression.quantifier === 'some' ? 'owl:someValuesFrom' : 'owl:allValuesFrom';
    const target =
      'target' in expression
        ? `<${iriFor(expression.target)}>`
        : expressionTurtle(expression.operand, iriFor, propertyIriFor, individualIriFor);
    return `[ a owl:Restriction ; owl:onProperty <${propertyIriFor(expression.property)}> ; ${predicate} ${target} ]`;
  }
  if (expression.type !== 'union' && expression.type !== 'intersection') return '';
  const predicate = expression.type === 'union' ? 'owl:unionOf' : 'owl:intersectionOf';
  const members =
    'members' in expression
      ? expression.members.map((member) => `<${iriFor(member)}>`).join(' ')
      : expression.operands
          .map((operand) => expressionTurtle(operand, iriFor, propertyIriFor, individualIriFor))
          .join(' ');
  return `[ ${predicate} ( ${members} ) ]`;
}

function ownRecordValue(record: Record<string, string>, key: string): string | undefined {
  return Object.prototype.hasOwnProperty.call(record, key) ? record[key] : undefined;
}

export function serializeOwlOntologyTurtle(
  document: OntologyDocument,
  iriById: Record<string, string> = {},
  propertyIriById: Record<string, string> = {},
  individualIriById: Record<string, string> = {},
): string {
  for (const map of [iriById, propertyIriById, individualIriById]) {
    for (const iri of Object.values(map)) {
      if (!isWellFormedUnicode(iri)) {
        throw new OwlOntologyError(
          '[OWL_TURTLE_SYNTAX] Authored-OWL IRI contains an unpaired surrogate code point.',
          'OWL_TURTLE_SYNTAX',
        );
      }
    }
  }
  const requireWriterId = (id: string): void => {
    if (/[\x00-\x1f\x7f]/.test(id) || !isWellFormedUnicode(id)) {
      throw new OwlOntologyError(
        '[OWL_TURTLE_SYNTAX] Authored-OWL identifier contains an unpaired surrogate code point.',
        'OWL_TURTLE_SYNTAX',
      );
    }
  };
  const iriFor = (id: string): string => {
    const mapped = ownRecordValue(iriById, id);
    if (mapped !== undefined) return mapped;
    requireWriterId(id);
    return owlClassIriForConceptId(id);
  };
  const propertyIriFor = (id: string): string => {
    const mapped = ownRecordValue(propertyIriById, id);
    if (mapped !== undefined) return mapped;
    requireWriterId(id);
    return owlPropertyIriForPropertyId(id);
  };
  const individualIriFor = (id: string): string => {
    const mapped = ownRecordValue(individualIriById, id);
    if (mapped !== undefined) return mapped;
    requireWriterId(id);
    return owlIndividualIriForIndividualId(id);
  };

  if (ontologyHasV2Axioms(document)) {
    let normalized;
    try {
      normalized = normalizeOntologyDocument(document);
    } catch (err) {
      if (err instanceof OntologyNormalizationError) {
        throw new OwlOntologyError(err.message, err.code);
      }
      throw err;
    }
    const profile: OntologyReasoningProfile =
      document.reasoning_profile && ontologyProfileRank(document.reasoning_profile) >= 2
        ? document.reasoning_profile
        : 'signet-owl-profile-v2';
    const includeSkosPrefix = ontologyProfileSupportsSkosMapping(profile);
    const imports = [...(document.imports ?? [])].sort((left, right) =>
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
    const headerStatements = [
      'a owl:Ontology',
      ...imports.map((ref) => `owl:imports <${ontologyImportUrn(ref)}>`),
    ];
    const lines: string[] = [
      `@prefix owl: <${OWL_NS}> .`,
      '@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .',
      ...(includeSkosPrefix
        ? ['@prefix skos: <http://www.w3.org/2004/02/skos/core#> .']
        : []),
      '',
      `<${SG_ONTOLOGY_IRI}> ${headerStatements.join(' ; ')} .`,
      '',
    ];
    for (const property of normalized.properties) {
      const iri = propertyIriFor(property.id);
      const propertyType =
        property.kind === 'data' ? 'owl:DatatypeProperty' : 'owl:ObjectProperty';
      const statements: string[] = [];
      if (owlConceptLocalName(iri) !== property.id) {
        statements.push(`    <${PROPERTY_ID_PREDICATE}> ${literal(property.id)}`);
      }
      if (property.label) {
        statements.push(`    rdfs:label ${literal(property.label)}`);
      }
      for (const parent of property.super_properties) {
        statements.push(`    rdfs:subPropertyOf <${propertyIriFor(parent)}>`);
      }
      for (const equivalent of [...(property.equivalent_properties ?? [])].sort()) {
        if (property.id < equivalent) {
          statements.push(`    owl:equivalentProperty <${propertyIriFor(equivalent)}>`);
        }
      }
      if (property.inverse_of && property.id < property.inverse_of) {
        statements.push(`    owl:inverseOf <${propertyIriFor(property.inverse_of)}>`);
      }
      for (const disjoint of [...(property.disjoint_properties ?? [])].sort()) {
        if (property.id <= disjoint) {
          statements.push(`    owl:propertyDisjointWith <${propertyIriFor(disjoint)}>`);
        }
      }
      const canonicalGroupMember = [property.id, ...(property.equivalent_properties ?? [])].every(
        (member) => property.id <= member,
      );
      if (canonicalGroupMember) {
        for (const chain of property.property_chains ?? []) {
          if (chain.length === 0) continue;
          statements.push(
            `    owl:propertyChainAxiom ( ${chain.map((member) => `<${propertyIriFor(member)}>`).join(' ')} )`,
          );
        }
      }
      for (const characteristic of property.characteristics ?? []) {
        const characteristicClass = PROPERTY_CHARACTERISTIC_CLASSES[characteristic];
        if (characteristicClass) statements.push(`    a ${characteristicClass}`);
      }
      for (const domain of property.domain) {
        statements.push(`    rdfs:domain <${iriFor(domain)}>`);
      }
      for (const range of property.range) {
        statements.push(
          `    rdfs:range <${property.kind === 'data' ? range : iriFor(range)}>`,
        );
      }
      if (statements.length === 0) {
        lines.push(`<${iri}> a ${propertyType} .`);
      } else {
        lines.push(`<${iri}> a ${propertyType} ;`);
        lines.push(statements.join(' ;\n') + ' .');
      }
    }
    for (const concept of normalized.concepts) {
      const iri = iriFor(concept.id);
      const statements: string[] = [];
      if (owlConceptLocalName(iri) !== concept.id) {
        statements.push(`    <${CONCEPT_ID_PREDICATE}> ${literal(concept.id)}`);
      }
      if (concept.label) {
        statements.push(`    rdfs:label ${literal(concept.label)}`);
      }
      for (const alias of concept.aliases ?? []) {
        statements.push(`    skos:altLabel ${literal(alias)}`);
      }
      const parents = [...new Set(normalized.direct_parents[concept.id] ?? [])].sort();
      for (const parent of parents) {
        statements.push(`    rdfs:subClassOf <${iriFor(parent)}>`);
      }
      if (statements.length === 0) {
        lines.push(`<${iri}> a owl:Class .`);
      } else {
        lines.push(`<${iri}> a owl:Class ;`);
        lines.push(statements.join(' ;\n') + ' .');
      }
    }
    for (const equivalence of normalized.equivalences) {
      lines.push(
        `<${iriFor(equivalence.class_id)}> owl:equivalentClass ${expressionTurtle(
          equivalence.expression,
          iriFor,
          propertyIriFor,
          individualIriFor,
        )} .`,
      );
    }
    for (const subclassExpression of normalized.subclass_expressions) {
      lines.push(
        `<${iriFor(subclassExpression.class_id)}> rdfs:subClassOf ${expressionTurtle(
          subclassExpression.expression,
          iriFor,
          propertyIriFor,
          individualIriFor,
        )} .`,
      );
    }
    const disjointKeys = new Set<string>();
    for (const [left, right] of normalized.disjoint_pairs) {
      const pair: [string, string] = left < right ? [left, right] : [right, left];
      disjointKeys.add(JSON.stringify(pair));
    }
    for (const key of [...disjointKeys].sort()) {
      const [left, right] = JSON.parse(key) as [string, string];
      lines.push(`<${iriFor(left)}> owl:disjointWith <${iriFor(right)}> .`);
    }
    for (const individual of normalized.individuals ?? []) {
      const iri = individualIriFor(individual.id);
      const types = ['owl:NamedIndividual', ...individual.types.map((type) => `<${iriFor(type)}>`)];
      const statements = [`a ${types.join(', ')}`];
      if (owlConceptLocalName(iri) !== individual.id) {
        statements.push(`<${INDIVIDUAL_ID_PREDICATE}> ${literal(individual.id)}`);
      }
      lines.push(`<${iri}> ${statements.join(' ; ')} .`);
    }
    const emitIndividualPairs = (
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
        lines.push(
          `<${individualIriFor(left)}> ${predicate} <${individualIriFor(right)}> .`,
        );
      }
    };
    emitIndividualPairs(normalized.individual_same_as ?? [], 'owl:sameAs');
    emitIndividualPairs(normalized.individual_different_from ?? [], 'owl:differentFrom');
    for (const assertion of normalized.object_property_assertions ?? []) {
      lines.push(
        `<${individualIriFor(assertion.subject)}> <${propertyIriFor(assertion.property)}> <${individualIriFor(assertion.object)}> .`,
      );
    }
    for (const assertion of normalized.data_property_assertions ?? []) {
      lines.push(
        `<${individualIriFor(assertion.subject)}> <${propertyIriFor(assertion.property)}> ${literal(assertion.value)}^^<${assertion.datatype}> .`,
      );
    }
    for (const key of normalized.class_keys ?? []) {
      lines.push(
        `<${iriFor(key.class_id)}> owl:hasKey ( ${key.properties
          .map((property) => `<${propertyIriFor(property)}>`)
          .join(' ')} ) .`,
      );
    }
    const turtle = lines.join('\n') + '\n';
    let reparsed: ProjectedOwlOntology;
    try {
      reparsed = parseOwlOntologyTurtle(turtle, { reasoning_profile: profile });
    } catch (err) {
      throw new OwlOntologyError(
        `serialized ontology does not re-parse: ${err instanceof Error ? err.message : 'unknown error'}`,
        err instanceof OwlOntologyError ? err.code : 'OWL_ONTOLOGY_INVALID',
      );
    }
    const reparsedDocument = ontologyDocumentFromProjected(reparsed, document.kind);
    let originalSignature: string;
    let reparsedSignature: string;
    try {
      originalSignature = normalizedOntologySemanticSignature(document);
      reparsedSignature = normalizedOntologySemanticSignature(reparsedDocument);
    } catch (err) {
      throw new OwlOntologyError(
        `serialized ontology does not round-trip in signet-owl-profile-v2-v7: ${
          err instanceof Error ? err.message : 'unknown error'
        }`,
      );
    }
    if (originalSignature !== reparsedSignature) {
      throw new OwlOntologyError(
        'serialized ontology does not round-trip in signet-owl-profile-v2-v7 (normalized semantics changed).',
      );
    }
    for (const concept of document.concepts) {
      const iri = iriFor(concept.id);
      const reparsedIri = ownRecordValue(reparsed.iri_by_id, concept.id);
      if (reparsedIri !== iri) {
        throw new OwlOntologyError(
          `concept id "${concept.id}" cannot round-trip through an authored class IRI (got ${
            reparsedIri ?? 'none'
          }); use an IRI-safe id.`,
        );
      }
    }
    for (const property of document.properties ?? []) {
      const iri = propertyIriFor(property.id);
      const reparsedPropertyIri = ownRecordValue(
        reparsed.property_iri_by_id ?? {},
        property.id,
      );
      if (reparsedPropertyIri !== iri) {
        throw new OwlOntologyError(
          `property id "${property.id}" cannot round-trip through an authored property IRI (got ${
            reparsedPropertyIri ?? 'none'
          }); use an IRI-safe id.`,
        );
      }
    }
    for (const individual of document.individuals ?? []) {
      const iri = individualIriFor(individual.id);
      const reparsedIndividualIri = ownRecordValue(
        reparsed.individual_iri_by_id ?? {},
        individual.id,
      );
      if (reparsedIndividualIri !== iri) {
        throw new OwlOntologyError(
          `individual id "${individual.id}" cannot round-trip through an authored individual IRI (got ${
            reparsedIndividualIri ?? 'none'
          }); use an IRI-safe id.`,
        );
      }
    }
    return turtle;
  }

  const lines: string[] = [
    `@prefix owl: <${OWL_NS}> .`,
    '@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .',
    '',
    `<${SG_ONTOLOGY_IRI}> a owl:Ontology .`,
    '',
  ];

  for (const concept of [...document.concepts].sort((left, right) => left.id.localeCompare(right.id))) {
    const iri = iriFor(concept.id);
    const statements: string[] = [];
    if (owlConceptLocalName(iri) !== concept.id) {
      statements.push(`    <${CONCEPT_ID_PREDICATE}> ${literal(concept.id)}`);
    }
    if (concept.label) {
      statements.push(`    rdfs:label ${literal(concept.label)}`);
    }
    for (const parent of [...(concept.parents ?? [])].sort()) {
      statements.push(`    rdfs:subClassOf <${iriFor(parent)}>`);
    }
    if (statements.length === 0) {
      lines.push(`<${iri}> a owl:Class .`);
    } else {
      lines.push(`<${iri}> a owl:Class ;`);
      lines.push(statements.join(' ;\n') + ' .');
    }
  }

  const disjointKeys = new Set<string>();
  for (const [left, right] of document.disjoint) {
    const pair: [string, string] = left < right ? [left, right] : [right, left];
    disjointKeys.add(JSON.stringify(pair));
  }
  for (const key of [...disjointKeys].sort()) {
    const [left, right] = JSON.parse(key) as [string, string];
    lines.push(`<${iriFor(left)}> owl:disjointWith <${iriFor(right)}> .`);
  }

  const turtle = lines.join('\n') + '\n';

  let reparsed: ProjectedOwlOntology;
  try {
    reparsed = parseOwlOntologyTurtle(turtle);
  } catch (err) {
    throw new OwlOntologyError(
      `serialized ontology does not re-parse: ${err instanceof Error ? err.message : 'unknown error'}`,
    );
  }
  const expectedConcepts = [...document.concepts]
    .sort((left, right) => left.id.localeCompare(right.id))
    .map((concept) => JSON.stringify([concept.id, concept.label ?? null, [...(concept.parents ?? [])].sort()]));
  const actualConcepts = [...reparsed.concepts]
    .sort((left, right) => left.id.localeCompare(right.id))
    .map((concept) => JSON.stringify([concept.id, concept.label ?? null, [...(concept.parents ?? [])].sort()]));
  if (JSON.stringify(expectedConcepts) !== JSON.stringify(actualConcepts)) {
    throw new OwlOntologyError(
      'serialized ontology does not round-trip (concept ids, labels, or parents changed); the document cannot be represented in the v1 authored-OWL subset.',
    );
  }
  for (const concept of document.concepts) {
    const iri = iriFor(concept.id);
    const reparsedIri = ownRecordValue(reparsed.iri_by_id, concept.id);
    if (reparsedIri !== iri) {
      throw new OwlOntologyError(
        `concept id "${concept.id}" cannot round-trip through an authored class IRI (got ${reparsedIri ?? 'none'}); use an IRI-safe id.`,
      );
    }
  }
  const expectedDisjoint = [...disjointKeys].sort();
  const actualDisjoint = reparsed.disjoint.map(([left, right]) => JSON.stringify([left, right])).sort();
  if (JSON.stringify(expectedDisjoint) !== JSON.stringify(actualDisjoint)) {
    throw new OwlOntologyError('serialized ontology does not round-trip (disjoint pairs changed).');
  }

  return turtle;
}
