/**
 * Local immutable ontology imports (profile v3) and deterministic merge.
 *
 * Import references bind a local registered ontology package by exact
 * `ontology_version` + package `sha256` (the content-addressed envelope
 * digest). No network imports or mutable references are accepted. The
 * effective document is the deterministic additive union of the root and
 * imported package documents:
 * - concept ids identify classes across the closure; labels must agree when
 *   both packages label the same class (conflict fails closed), and named
 *   parent edges, disjoint pairs, equivalences, and subclass expressions are
 *   unioned/deduped
 * - classes are merged by concept id (concept bindings are the normative
 *   identity); package imports never silently override labels or axioms
 * - the root document's direct import references are retained on the
 *   effective document and projected into the canonical RDF digest.
 */

import { canonicalJsonString } from './canonical-json.js';
import {
  ontologyProfileRank,
  ontologyProfileSupportsIndividuals,
  ontologyProfileSupportsObjectProperties,
  ontologyProfileSupportsSkosMapping,
  ontologyProfileSupportsEquivalentProperty,
  type OntologyReasoningProfile,
} from './ontology-profiles.js';
import type {
  OntologyClassExpression,
  OntologyClassKey,
  OntologyDataAssertion,
  OntologyDisjointUnion,
  OntologyDocument,
  OntologyEquivalence,
  OntologyIndividual,
  OntologyObjectAssertion,
  OntologyPropertyDefinition,
  OntologySubclassExpression,
} from './ontology-validator.js';

export const ONTOLOGY_IMPORT_URN_PREFIX = 'urn:sg:ontology-import:';
export const ONTOLOGY_MAX_DIRECT_IMPORTS = 16;
export const ONTOLOGY_MAX_IMPORT_CLOSURE_PACKAGES = 32;
export const ONTOLOGY_MAX_IMPORT_DEPTH = 8;
const ONTOLOGY_IMPORT_MAX_INDIVIDUALS = 512;
const ONTOLOGY_IMPORT_MAX_INDIVIDUAL_PAIRS = 8192;
const ONTOLOGY_IMPORT_MAX_INDIVIDUAL_ASSERTIONS = 8192;
const ONTOLOGY_IMPORT_MAX_CLASS_KEYS = 256;

export type OntologyImportRef = {
  ontology_version: string;
  sha256: string;
};

export class OntologyImportMergeError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(`${code}: ${message}`);
    this.name = 'OntologyImportMergeError';
  }
}

export function validateOntologyImportVersion(value: unknown): string {
  if (
    typeof value !== 'string' ||
    value.length < 1 ||
    value.length > 200 ||
    /[\x00-\x1f\x7f]/.test(value)
  ) {
    throw new OntologyImportMergeError(
      'ONTOLOGY_IMPORT_INVALID',
      'Import ontology_version must be a string between 1 and 200 characters without control characters.',
    );
  }
  return value;
}

export function validateOntologyImportSha256(value: unknown): string {
  if (typeof value !== 'string' || !/^[0-9a-f]{64}$/.test(value)) {
    throw new OntologyImportMergeError(
      'ONTOLOGY_IMPORT_INVALID',
      'Import sha256 must be 64 lowercase hexadecimal characters.',
    );
  }
  return value;
}

export function normalizeOntologyImportRef(raw: unknown): OntologyImportRef {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new OntologyImportMergeError('ONTOLOGY_IMPORT_INVALID', 'Import reference must be an object.');
  }
  const record = raw as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (key !== 'ontology_version' && key !== 'sha256') {
      throw new OntologyImportMergeError(
        'ONTOLOGY_IMPORT_INVALID',
        `Import reference has unexpected field ${key}.`,
      );
    }
  }
  return {
    ontology_version: validateOntologyImportVersion(record['ontology_version']),
    sha256: validateOntologyImportSha256(record['sha256']),
  };
}

export function formatOntologyImportRef(ref: OntologyImportRef): string {
  return `${ref.ontology_version}@sha256:${ref.sha256}`;
}

export function ontologyImportUrn(ref: OntologyImportRef): string {
  return `${ONTOLOGY_IMPORT_URN_PREFIX}${encodeURIComponent(ref.ontology_version)}:sha256:${ref.sha256}`;
}

export function parseOntologyImportUrn(iri: string): OntologyImportRef | null {
  if (!iri.startsWith(ONTOLOGY_IMPORT_URN_PREFIX)) return null;
  const rest = iri.slice(ONTOLOGY_IMPORT_URN_PREFIX.length);
  const marker = ':sha256:';
  const index = rest.lastIndexOf(marker);
  if (index <= 0) return null;
  const encodedVersion = rest.slice(0, index);
  const sha256 = rest.slice(index + marker.length);
  if (!/^[0-9a-f]{64}$/.test(sha256)) return null;
  let version: string;
  try {
    version = decodeURIComponent(encodedVersion);
  } catch {
    return null;
  }
  if (encodeURIComponent(version) !== encodedVersion) return null;
  try {
    return {
      ontology_version: validateOntologyImportVersion(version),
      sha256: validateOntologyImportSha256(sha256),
    };
  } catch {
    return null;
  }
}

function expressionKey(expression: OntologyClassExpression): string {
  return canonicalJsonString(canonicalExpression(expression));
}

function canonicalExpression(expression: OntologyClassExpression): OntologyClassExpression {
  const sortText = (left: string, right: string) => (left < right ? -1 : left > right ? 1 : 0);
  if (expression.type === 'class') return { type: 'class', id: expression.id };
  if (expression.type === 'hasSelf') return { type: 'hasSelf', property: expression.property };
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
  if (expression.type === 'objectHasValue') {
    return {
      type: 'objectHasValue',
      property: expression.property,
      individual: expression.individual,
    };
  }
  if (expression.type === 'oneOf') {
    return {
      type: 'oneOf',
      individuals: [...new Set(expression.individuals)].sort(sortText),
    };
  }
  if (expression.type === 'complement') {
    if ('id' in expression) return { type: 'complement', id: expression.id };
    const operand = canonicalExpression(expression.operand);
    if (operand.type === 'class') return { type: 'complement', id: operand.id };
    return { type: 'complement', operand };
  }
  if (expression.type === 'restriction') {
    const base = {
      type: 'restriction' as const,
      property: expression.property,
      quantifier: expression.quantifier,
    };
    if ('target' in expression) {
      return { ...base, target: expression.target };
    }
    const operand = canonicalExpression(expression.operand);
    if (operand.type === 'class') return { ...base, target: operand.id };
    return { ...base, operand };
  }
  if ('members' in expression) {
    const members = [...new Set(expression.members)].sort(sortText);
    if (members.length === 1) return { type: 'class', id: members[0]! };
    return expression.type === 'union'
      ? { type: 'union', members }
      : { type: 'intersection', members };
  }
  const byKey = new Map<string, OntologyClassExpression>();
  for (const operand of expression.operands) {
    const canonical = canonicalExpression(operand);
    byKey.set(canonicalJsonString(canonical), canonical);
  }
  const operands = [...byKey.entries()]
    .sort((left, right) => sortText(left[0], right[0]))
    .map(([, value]) => value);
  if (operands.length === 1) return operands[0]!;
  if (operands.every((operand) => operand.type === 'class')) {
    const members = operands
      .map((operand) => (operand as { type: 'class'; id: string }).id)
      .sort(sortText);
    return expression.type === 'union'
      ? { type: 'union', members }
      : { type: 'intersection', members };
  }
  return expression.type === 'union'
    ? { type: 'union', operands }
    : { type: 'intersection', operands };
}

export function mergeImportedOntologyDocuments(input: {
  root: OntologyDocument;
  imported: OntologyDocument[];
  direct_imports: OntologyImportRef[];
}): OntologyDocument {
  if (input.imported.length === 0 && input.direct_imports.length === 0) {
    return input.root;
  }
  const documents = [input.root, ...input.imported];
  const rootProfile: OntologyReasoningProfile =
    input.root.reasoning_profile ?? 'signet-owl-profile-v1';
  const rootRank = ontologyProfileRank(rootProfile);
  for (const document of documents) {
    if (document.kind !== input.root.kind) {
      throw new OntologyImportMergeError(
        'ONTOLOGY_IMPORT_KIND_MISMATCH',
        `Ontology imports must have the same kind (${input.root.kind}).`,
      );
    }
    const documentProfile = document.reasoning_profile ?? 'signet-owl-profile-v1';
    if (ontologyProfileRank(documentProfile) > rootRank) {
      throw new OntologyImportMergeError(
        'ONTOLOGY_IMPORT_PROFILE_MISMATCH',
        `A ${rootProfile} ontology cannot import a higher-profile package (${documentProfile}); semantics would be narrowed. Select the newer profile for the importing ontology.`,
      );
    }
  }

  const concepts = new Map<string, { label?: string; aliases: Set<string>; parents: Set<string> }>();
  for (const document of documents) {
    for (const concept of document.concepts) {
      let entry = concepts.get(concept.id);
      if (!entry) {
        entry = { aliases: new Set<string>(), parents: new Set<string>() };
        concepts.set(concept.id, entry);
      }
      const label = concept.label && concept.label.length > 0 ? concept.label : undefined;
      if (label !== undefined) {
        if (entry.label !== undefined && entry.label !== label) {
          throw new OntologyImportMergeError(
            'ONTOLOGY_IMPORT_CONFLICT',
            `Imported ontology packages assign conflicting labels to concept ${concept.id}.`,
          );
        }
        entry.label = label;
      }
      for (const alias of concept.aliases ?? []) entry.aliases.add(alias);
      for (const parent of concept.parents ?? []) entry.parents.add(parent);
    }
  }
  const mergedConcepts = [...concepts.keys()]
    .sort((left, right) => (left < right ? -1 : left > right ? 1 : 0))
    .map((id) => {
      const entry = concepts.get(id)!;
      return {
        id,
        ...(entry.label !== undefined ? { label: entry.label } : {}),
        ...(entry.aliases.size > 0
          ? {
              aliases: [...entry.aliases].sort((left, right) => (left < right ? -1 : left > right ? 1 : 0)),
            }
          : {}),
        ...(entry.parents.size > 0
          ? { parents: [...entry.parents].sort((left, right) => (left < right ? -1 : left > right ? 1 : 0)) }
          : {}),
      };
    });

  const disjointByKey = new Map<string, [string, string]>();
  for (const document of documents) {
    for (const [left, right] of document.disjoint) {
      const pair: [string, string] = left < right ? [left, right] : [right, left];
      disjointByKey.set(JSON.stringify(pair), pair);
    }
  }
  const disjoint = [...disjointByKey.values()].sort((left, right) =>
    left[0] === right[0] ? (left[1] < right[1] ? -1 : left[1] > right[1] ? 1 : 0) : left[0] < right[0] ? -1 : 1,
  );

  const equivalenceMap = new Map<string, OntologyEquivalence>();
  const subclassMap = new Map<string, OntologySubclassExpression>();
  for (const document of documents) {
    for (const entry of document.equivalences ?? []) {
      const expression = canonicalExpression(entry.expression);
      const key = `${entry.class_id}\u0000${expressionKey(expression)}`;
      equivalenceMap.set(key, { class_id: entry.class_id, expression });
    }
    for (const entry of document.subclass_expressions ?? []) {
      const expression = canonicalExpression(entry.expression);
      const key = `${entry.class_id}\u0000${expressionKey(expression)}`;
      subclassMap.set(key, { class_id: entry.class_id, expression });
    }
  }
  const sortEntries = <T extends { class_id: string; expression: OntologyClassExpression }>(
    entries: T[],
  ): T[] =>
    entries.sort(
      (left, right) =>
        (left.class_id < right.class_id ? -1 : left.class_id > right.class_id ? 1 : 0) ||
        (expressionKey(left.expression) < expressionKey(right.expression) ? -1 : 1),
    );
  const equivalences = sortEntries([...equivalenceMap.values()]);
  const subclassExpressions = sortEntries([...subclassMap.values()]);

  const directImportMap = new Map<string, OntologyImportRef>();
  for (const ref of input.direct_imports) {
    const normalized = normalizeOntologyImportRef(ref);
    directImportMap.set(formatOntologyImportRef(normalized), normalized);
  }
  const imports = [...directImportMap.entries()]
    .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
    .map(([, ref]) => ref);

  const hasProperties =
    ontologyProfileSupportsObjectProperties(rootProfile) ||
    documents.some((document) => document.properties !== undefined);
  let properties: OntologyPropertyDefinition[] | undefined;
  if (hasProperties) {
    const propertyMap = new Map<
      string,
      {
        kind: 'object' | 'data';
        label?: string;
        inverse_of?: string;
        super_properties: Set<string>;
        equivalent_properties: Set<string>;
        characteristics: Set<string>;
        disjoint_properties: Set<string>;
        property_chains: Map<string, string[]>;
        domain: Set<string>;
        range: Set<string>;
      }
    >();
    for (const document of documents) {
      for (const property of document.properties ?? []) {
        const kind = property.kind === 'data' ? 'data' : 'object';
        let entry = propertyMap.get(property.id);
        if (!entry) {
          entry = {
            kind,
            super_properties: new Set(),
            equivalent_properties: new Set(),
            domain: new Set(),
            range: new Set(),
            characteristics: new Set(),
            disjoint_properties: new Set(),
            property_chains: new Map<string, string[]>(),
          };
          propertyMap.set(property.id, entry);
        } else if (entry.kind !== kind) {
          throw new OntologyImportMergeError(
            'OWL_PROPERTY_KIND_MISMATCH',
            `Imported ontology packages declare property ${property.id} with conflicting object/data kinds.`,
          );
        }
        const label = property.label && property.label.length > 0 ? property.label : undefined;
        if (label !== undefined) {
          if (entry.label !== undefined && entry.label !== label) {
            throw new OntologyImportMergeError(
              'ONTOLOGY_IMPORT_CONFLICT',
              `Imported ontology packages assign conflicting labels to property ${property.id}.`,
            );
          }
          entry.label = label;
        }
        if (property.inverse_of !== undefined) {
          if (entry.inverse_of !== undefined && entry.inverse_of !== property.inverse_of) {
            throw new OntologyImportMergeError(
              'ONTOLOGY_IMPORT_CONFLICT',
              `Imported ontology packages assign conflicting inverse_of to property ${property.id}.`,
            );
          }
          entry.inverse_of = property.inverse_of;
        }
        for (const superProperty of property.super_properties ?? []) {
          entry.super_properties.add(superProperty);
        }
        for (const equivalent of property.equivalent_properties ?? []) {
          entry.equivalent_properties.add(equivalent);
        }
        for (const characteristic of property.characteristics ?? []) {
          entry.characteristics.add(characteristic);
        }
        for (const disjoint of property.disjoint_properties ?? []) {
          entry.disjoint_properties.add(disjoint);
        }
        for (const chain of property.property_chains ?? []) {
          entry.property_chains.set(JSON.stringify(chain), [...chain]);
        }
        for (const domain of property.domain ?? []) entry.domain.add(domain);
        for (const range of property.range ?? []) entry.range.add(range);
      }
    }
    const sortStrings = (values: Set<string>) =>
      [...values].sort((left, right) => (left < right ? -1 : left > right ? 1 : 0));
    properties = [...propertyMap.keys()]
      .sort((left, right) => (left < right ? -1 : left > right ? 1 : 0))
      .map((id) => {
        const entry = propertyMap.get(id)!;
        return {
          id,
          ...(entry.kind === 'data' ? { kind: 'data' as const } : {}),
          ...(entry.label !== undefined ? { label: entry.label } : {}),
          ...(entry.inverse_of !== undefined ? { inverse_of: entry.inverse_of } : {}),
          ...(entry.super_properties.size > 0
            ? { super_properties: sortStrings(entry.super_properties) }
            : {}),
          ...(entry.equivalent_properties.size > 0
            ? { equivalent_properties: sortStrings(entry.equivalent_properties) }
            : {}),
          ...(entry.characteristics.size > 0
            ? {
                characteristics: sortStrings(entry.characteristics) as NonNullable<OntologyPropertyDefinition['characteristics']>,
              }
            : {}),
          ...(entry.disjoint_properties.size > 0
            ? { disjoint_properties: sortStrings(entry.disjoint_properties) }
            : {}),
          ...(entry.property_chains.size > 0
            ? {
                property_chains: [...entry.property_chains.entries()]
                  .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
                  .map(([, chain]) => chain),
              }
            : {}),
          ...(entry.domain.size > 0 ? { domain: sortStrings(entry.domain) } : {}),
          ...(entry.range.size > 0 ? { range: sortStrings(entry.range) } : {}),
        };
      });
  }

  const sortText = (left: string, right: string) => (left < right ? -1 : left > right ? 1 : 0);
  const supportsIndividuals = ontologyProfileSupportsIndividuals(rootProfile);
  let individualFields: {
    individuals?: OntologyIndividual[];
    individual_same_as?: Array<[string, string]>;
    individual_different_from?: Array<[string, string]>;
    object_property_assertions?: OntologyObjectAssertion[];
    data_property_assertions?: OntologyDataAssertion[];
    class_keys?: OntologyClassKey[];
    disjoint_unions?: OntologyDisjointUnion[];
    individual_iri_by_id?: Record<string, string>;
  } = {};
  if (supportsIndividuals) {
    const individualMap = new Map<string, Set<string>>();
    const sameAsMap = new Map<string, [string, string]>();
    const differentFromMap = new Map<string, [string, string]>();
    const objectAssertionMap = new Map<string, OntologyObjectAssertion>();
    const dataAssertionMap = new Map<string, OntologyDataAssertion>();
    const classKeyMap = new Map<string, OntologyClassKey>();
    const disjointUnionMap = new Map<string, OntologyDisjointUnion>();
    const individualIriMap = new Map<string, string>();
    const individualIriToId = new Map<string, string>();
    const addPair = (
      target: Map<string, [string, string]>,
      left: string,
      right: string,
    ): void => {
      const pair: [string, string] = left < right ? [left, right] : [right, left];
      target.set(JSON.stringify(pair), pair);
    };
    for (const document of documents) {
      for (const [id, iri] of Object.entries(document.individual_iri_by_id ?? {})) {
        const existingIri = individualIriMap.get(id);
        if (existingIri !== undefined && existingIri !== iri) {
          throw new OntologyImportMergeError(
            'ONTOLOGY_IMPORT_IRI_CONFLICT',
            `Imported ontology packages map individual id ${id} to conflicting IRIs ${existingIri} and ${iri}.`,
          );
        }
        const existingId = individualIriToId.get(iri);
        if (existingId !== undefined && existingId !== id) {
          throw new OntologyImportMergeError(
            'ONTOLOGY_IMPORT_IRI_CONFLICT',
            `Imported ontology packages map individual IRI ${iri} to conflicting ids ${existingId} and ${id}.`,
          );
        }
        individualIriMap.set(id, iri);
        individualIriToId.set(iri, id);
      }
      for (const individual of document.individuals ?? []) {
        const types = individualMap.get(individual.id) ?? new Set<string>();
        for (const type of individual.types ?? []) types.add(type);
        individualMap.set(individual.id, types);
      }
      for (const [left, right] of document.individual_same_as ?? []) {
        if (left !== right) addPair(sameAsMap, left, right);
      }
      for (const [left, right] of document.individual_different_from ?? []) {
        addPair(differentFromMap, left, right);
      }
      for (const assertion of document.object_property_assertions ?? []) {
        objectAssertionMap.set(
          `${assertion.subject}\u0000${assertion.property}\u0000${assertion.object}`,
          assertion,
        );
      }
      for (const assertion of document.data_property_assertions ?? []) {
        dataAssertionMap.set(
          `${assertion.subject}\u0000${assertion.property}\u0000${assertion.datatype}\u0000${assertion.value}`,
          assertion,
        );
      }
      for (const key of document.class_keys ?? []) {
        const properties = [...new Set(key.properties)].sort(sortText);
        classKeyMap.set(
          `${key.class_id}\u0000${properties.join('\u0000')}`,
          { class_id: key.class_id, properties },
        );
      }
      for (const union of document.disjoint_unions ?? []) {
        const members = [...new Set(union.members)].sort(sortText);
        disjointUnionMap.set(
          `${union.class_id}\u0000${members.join('\u0000')}`,
          { class_id: union.class_id, members },
        );
      }
    }
    if (individualMap.size > ONTOLOGY_IMPORT_MAX_INDIVIDUALS) {
      throw new OntologyImportMergeError(
        'OWL_LIMIT_EXCEEDED',
        `Merged ontology exceeds the individual limit of ${ONTOLOGY_IMPORT_MAX_INDIVIDUALS}.`,
      );
    }
    if (sameAsMap.size > ONTOLOGY_IMPORT_MAX_INDIVIDUAL_PAIRS) {
      throw new OntologyImportMergeError(
        'OWL_LIMIT_EXCEEDED',
        `Merged ontology exceeds the sameAs pair limit of ${ONTOLOGY_IMPORT_MAX_INDIVIDUAL_PAIRS}.`,
      );
    }
    if (differentFromMap.size > ONTOLOGY_IMPORT_MAX_INDIVIDUAL_PAIRS) {
      throw new OntologyImportMergeError(
        'OWL_LIMIT_EXCEEDED',
        `Merged ontology exceeds the differentFrom pair limit of ${ONTOLOGY_IMPORT_MAX_INDIVIDUAL_PAIRS}.`,
      );
    }
    if (
      objectAssertionMap.size + dataAssertionMap.size >
      ONTOLOGY_IMPORT_MAX_INDIVIDUAL_ASSERTIONS
    ) {
      throw new OntologyImportMergeError(
        'OWL_LIMIT_EXCEEDED',
        `Merged ontology exceeds the individual assertion limit of ${ONTOLOGY_IMPORT_MAX_INDIVIDUAL_ASSERTIONS}.`,
      );
    }
    if (classKeyMap.size > ONTOLOGY_IMPORT_MAX_CLASS_KEYS) {
      throw new OntologyImportMergeError(
        'OWL_LIMIT_EXCEEDED',
        `Merged ontology exceeds the class key limit of ${ONTOLOGY_IMPORT_MAX_CLASS_KEYS}.`,
      );
    }
    if (disjointUnionMap.size > ONTOLOGY_IMPORT_MAX_CLASS_KEYS) {
      throw new OntologyImportMergeError(
        'OWL_LIMIT_EXCEEDED',
        `Merged ontology exceeds the disjoint union axiom limit of ${ONTOLOGY_IMPORT_MAX_CLASS_KEYS}.`,
      );
    }
    individualFields = {
      individuals: [...individualMap.entries()]
        .sort(([left], [right]) => sortText(left, right))
        .map(([id, types]) => ({
          id,
          ...(types.size > 0 ? { types: [...types].sort(sortText) } : {}),
        })),
      individual_same_as: [...sameAsMap.entries()]
        .sort(([left], [right]) => sortText(left, right))
        .map(([, pair]) => pair),
      individual_different_from: [...differentFromMap.entries()]
        .sort(([left], [right]) => sortText(left, right))
        .map(([, pair]) => pair),
      object_property_assertions: [...objectAssertionMap.entries()]
        .sort(([left], [right]) => sortText(left, right))
        .map(([, assertion]) => assertion),
      data_property_assertions: [...dataAssertionMap.entries()]
        .sort(([left], [right]) => sortText(left, right))
        .map(([, assertion]) => assertion),
      class_keys: [...classKeyMap.entries()]
        .sort(([left], [right]) => sortText(left, right))
        .map(([, key]) => key),
      ...(disjointUnionMap.size > 0
        ? {
            disjoint_unions: [...disjointUnionMap.entries()]
              .sort(([left], [right]) => sortText(left, right))
              .map(([, union]) => union),
          }
        : {}),
      ...(individualIriMap.size > 0
        ? {
            individual_iri_by_id: Object.fromEntries(
              [...individualIriMap.entries()].sort(([left], [right]) =>
                sortText(left, right),
              ),
            ),
          }
        : {}),
    };
  }

  return {
    kind: input.root.kind,
    concepts: mergedConcepts,
    disjoint,
    reasoning_profile: rootProfile,
    equivalences,
    subclass_expressions: subclassExpressions,
    imports,
    ...(properties !== undefined ? { properties } : {}),
    ...individualFields,
  };
}
