import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign as signBytes } from 'node:crypto';

import type { RegistryService } from '../../../registry/application/ports/registry-service.js';
import { DefaultRegistryService } from '../../../registry/application/services/default-registry-service.js';
import { formatOntologyImportRef, ontologyImportUrn } from '../../../registry/application/services/ontology-imports.js';
import {
  wrapArtifactStoreWithWriteGate,
  wrapGraphStoreWithWriteGate,
  type GraphWriteGate,
} from '../../../registry/application/services/graph-write-gate.js';
import { HeuristicLlmValidator } from '../../../registry/application/services/llm-validator.js';
import type { ArtifactStore } from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import type { GraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';

export type GovernanceBackendPackOptions = {
  /** Label used for ids/content so failures identify the backend run. */
  label: string;
  graph: GraphStore;
  cas: ArtifactStore;
  /**
   * Optional reopen hook simulating a new adapter/process over the same
   * durable backend. The pack re-reads policy/ontology/key/skill/lifecycle/
   * provenance/revalidation/governance-log state through a fresh registry
   * service over the reopened graph.
   */
  reopen?: () => Promise<GraphStore>;
  /** Optional shared write gate to exercise the serialized composition path. */
  write_gate?: GraphWriteGate;
};

export type GovernanceBackendPackSummary = {
  skill_key: string;
  skill_version_urn: string;
  artifact_sha256: string;
  ontology_version: string;
  declared_ontology_version: string;
  ontology_canonical_rdf_sha256: string;
  policy_version: string;
  key_ref: string;
  publication_envelope_sha256: string;
  canonical_rdf_sha256: string;
  certification_evidence_sha256: string;
  declaration_sha256: string;
  auto_revalidation_job_id: string;
  governance_log_tree_size: number;
  governance_event_count: number;
};

/**
 * Reusable persistence/conformance scenario for the registry's governance and
 * certification plane: trusted key + ontology + policy registration, skill
 * validation/publish/sign/certify with strict gates, publication verification
 * and provenance evidence, ontology-current declaration with automatic
 * ontology-impact revalidation job creation/execution, internal governance
 * Merkle log replay, and optional reopen persistence checks.
 */
export async function runGovernanceBackendPack(
  options: GovernanceBackendPackOptions,
): Promise<GovernanceBackendPackSummary> {
  const suffix = options.label.replace(/[^A-Za-z0-9_-]/g, '-').slice(0, 40) || 'backend';
  const skillKey = `skill:pack-${suffix}`;
  const version = 1;
  const author = 'pack-author';
  const publisher = author;
  const ontologyVersion = `pack-ontology-${suffix}/v1`;
  const declaredOntologyVersion = `pack-ontology-${suffix}/v2`;
  const policyVersion = `pack-policy-${suffix}/v1`;
  const keyRef = `kms://pack/${suffix}`;
  const declarationId = `pack-declaration-${suffix}`;

  const buildStores = (graph: GraphStore) => ({
    graph: options.write_gate
      ? wrapGraphStoreWithWriteGate(graph, options.write_gate)
      : graph,
    cas: options.write_gate
      ? wrapArtifactStoreWithWriteGate(options.cas, options.write_gate)
      : options.cas,
  });
  const buildService = (graph: GraphStore): RegistryService => {
    const stores = buildStores(graph);
    return new DefaultRegistryService({
      graph: stores.graph,
      cas: stores.cas,
      llmValidator: new HeuristicLlmValidator(),
    });
  };

  const service = buildService(options.graph);

  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const key = await service.createTrustedPublicKey({
    key_ref: keyRef,
    algorithm: 'ed25519',
    public_key_pem: publicKeyPem,
    owner: publisher,
    trust_scope: 'skill-publication',
  });
  assert.equal(key.value.public_key.properties['trust_status'], 'trusted');

  const ontology = await service.createOntologyPackage({
    ontology_version: ontologyVersion,
    author,
    description: 'Governance backend pack ontology',
    ontology: {
      kind: 'skill_area',
      concepts: [{ id: 'analyze' }, { id: 'summarize' }],
      disjoint: [],
    },
  });
  assert.match(ontology.value.canonical_rdf_sha256, /^[0-9a-f]{64}$/);
  const ontologyV2 = await service.createOntologyPackage({
    ontology_version: declaredOntologyVersion,
    supersedes_ontology_version: ontologyVersion,
    author,
    description: 'Governance backend pack ontology successor',
    ontology: {
      kind: 'skill_area',
      concepts: [{ id: 'analyze' }, { id: 'summarize' }, { id: 'plan' }],
      disjoint: [],
    },
  });
  assert.equal(ontologyV2.value.supersedes_ontology_version, ontologyVersion);

  // Profile v2 class-level axioms persist normalized semantics and metadata.
  const profileV2Version = `pack-ontology-${suffix}-owl-v2/v1`;
  const profileV2 = await service.createOntologyPackage({
    ontology_version: profileV2Version,
    author,
    description: 'Governance backend pack profile v2 ontology',
    ontology_format: 'owl-turtle',
    ontology_kind: 'skill_area',
    reasoning_profile: 'signet-owl-profile-v2',
    ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:pack-v2:> .
ex:ontology a owl:Ontology .
ex:analysis a owl:Class ; rdfs:label "Analysis" .
ex:transform a owl:Class .
ex:report a owl:Class ; rdfs:subClassOf ex:analysis .
ex:compatible a owl:Class ; owl:equivalentClass ex:report .
ex:union-role a owl:Class ; owl:equivalentClass [ owl:unionOf ( ex:analysis ex:transform ) ] .
[] a owl:AllDisjointClasses ; owl:members ( ex:analysis ex:transform ) .
`,
  });
  assert.equal(profileV2.value.reasoning_profile, 'signet-owl-profile-v2');
  assert.deepEqual(profileV2.value.imports, []);
  assert.equal(profileV2.value.normalized_axiom_counts.equivalences, 2);
  assert.equal(profileV2.value.normalized_axiom_counts.concepts, 5);
  assert.match(profileV2.value.canonical_rdf_sha256, /^[0-9a-f]{64}$/);
  const profileV3Version = `pack-ontology-${suffix}-owl-v3/v1`;
  const profileV3Import = {
    ontology_version: profileV2Version,
    sha256: profileV2.value.sha256,
  };
  const profileV3 = await service.createOntologyPackage({
    ontology_version: profileV3Version,
    author,
    description: 'Governance backend pack profile v3 ontology with local import',
    ontology_format: 'owl-turtle',
    ontology_kind: 'skill_area',
    reasoning_profile: 'signet-owl-profile-v3',
    ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:pack-v3:> .
ex:ontology a owl:Ontology ; owl:imports <${ontologyImportUrn(profileV3Import)}> .
ex:local a owl:Class ; rdfs:label "Local" .
`,
  });
  assert.equal(profileV3.value.reasoning_profile, 'signet-owl-profile-v3');
  assert.deepEqual(profileV3.value.imports, [formatOntologyImportRef(profileV3Import)]);
  assert.equal(profileV3.value.normalized_axiom_counts.concepts, 6);
  assert.equal(profileV3.value.normalized_axiom_counts.equivalences, 2);
  const profileV4Version = `pack-ontology-${suffix}-owl-v4/v1`;
  const profileV4 = await service.createOntologyPackage({
    ontology_version: profileV4Version,
    author,
    description: 'Governance backend pack profile v4 property/restriction ontology',
    ontology_format: 'owl-turtle',
    ontology_kind: 'skill_area',
    reasoning_profile: 'signet-owl-profile-v4',
    ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:pack-v4:> .
ex:ontology a owl:Ontology .
ex:person a owl:Class . ex:vehicle a owl:Class . ex:guardian a owl:Class .
[] a owl:AllDisjointClasses ; owl:members ( ex:person ex:vehicle ) .
ex:careOf a owl:ObjectProperty ; rdfs:domain ex:person ; rdfs:range ex:person .
ex:guardian rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:careOf ; owl:someValuesFrom ex:person ] .
`,
  });
  assert.equal(profileV4.value.reasoning_profile, 'signet-owl-profile-v4');
  assert.equal(profileV4.value.normalized_axiom_counts.properties, 1);
  assert.equal(profileV4.value.normalized_axiom_counts.property_restrictions, 1);
  assert.equal(profileV4.value.normalized_axiom_counts.concepts, 3);
  assert.match(profileV4.value.canonical_rdf_sha256, /^[0-9a-f]{64}$/);
  const profileV5Version = `pack-ontology-${suffix}-skos-v5/v1`;
  const profileV5 = await service.createOntologyPackage({
    ontology_version: profileV5Version,
    author,
    description: 'Governance backend pack profile v5 SKOS ontology',
    ontology_format: 'owl-turtle',
    ontology_kind: 'skill_area',
    reasoning_profile: 'signet-owl-profile-v5',
    ontology: `@prefix skos: <http://www.w3.org/2004/02/skos/core#> .
@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:example:pack-v5:> .
ex:ontology a owl:Ontology .
ex:analysis a skos:Concept ; skos:prefLabel "Analysis" ; skos:altLabel "Analytics" .
ex:reporting a skos:Concept ; skos:prefLabel "Reporting" ; skos:broader ex:analysis .
`,
  });
  assert.equal(profileV5.value.reasoning_profile, 'signet-owl-profile-v5');
  assert.equal(profileV5.value.normalized_axiom_counts.concepts, 2);
  const profileV6Version = `pack-ontology-${suffix}-owl-v6/v1`;
  const profileV6 = await service.createOntologyPackage({
    ontology_version: profileV6Version,
    author,
    description: 'Governance backend pack profile v6 IRI resolution/equivalentProperty ontology',
    ontology_format: 'owl-turtle',
    ontology_kind: 'skill_area',
    reasoning_profile: 'signet-owl-profile-v6',
    ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:pack-v6:> .
@prefix v4: <urn:example:pack-v4:> .
@prefix v5: <urn:example:pack-v5:> .
ex:ontology a owl:Ontology ;
  owl:imports <${ontologyImportUrn({ ontology_version: profileV5Version, sha256: profileV5.value.sha256 })}> ;
  owl:imports <${ontologyImportUrn({ ontology_version: profileV4Version, sha256: profileV4.value.sha256 })}> .
ex:careAlias a owl:ObjectProperty ; owl:equivalentProperty v4:careOf .
ex:caregiver a owl:Class ;
  rdfs:subClassOf [ a owl:Restriction ; owl:onProperty v4:careOf ; owl:someValuesFrom v4:person ] .
`,
  });
  assert.equal(profileV6.value.reasoning_profile, 'signet-owl-profile-v6');
  assert.equal(profileV6.value.imports.length, 2);
  assert.equal(profileV6.value.normalized_axiom_counts.properties, 2);
  assert.equal(profileV6.value.normalized_axiom_counts.property_restrictions, 2);
  assert.equal(profileV6.value.normalized_axiom_counts.concepts, 6);
  const profileV7Version = `pack-ontology-${suffix}-owl-v7/v1`;
  const profileV7 = await service.createOntologyPackage({
    ontology_version: profileV7Version,
    author,
    description: 'Governance backend pack profile v7 nested expression ontology',
    ontology_format: 'owl-turtle',
    ontology_kind: 'skill_area',
    reasoning_profile: 'signet-owl-profile-v7',
    ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:pack-v7:> .
ex:ontology a owl:Ontology .
ex:a a owl:Class . ex:b a owl:Class . ex:c a owl:Class ; rdfs:subClassOf ex:a .
ex:d a owl:Class ; rdfs:subClassOf [ owl:complementOf [ owl:unionOf ( ex:b ex:c ) ] ] .
`,
  });
  assert.equal(profileV7.value.reasoning_profile, 'signet-owl-profile-v7');
  assert.equal(profileV7.value.normalized_axiom_counts.concepts, 4);
  assert.equal(profileV7.value.normalized_axiom_counts.subclass_expressions, 1);
  assert.match(profileV7.value.canonical_rdf_sha256, /^[0-9a-f]{64}$/);
  const profileV8Version = `pack-ontology-${suffix}-owl-v8/v1`;
  const profileV8 = await service.createOntologyPackage({
    ontology_version: profileV8Version,
    author,
    description: 'Governance backend pack profile v8 property characteristics ontology',
    ontology_format: 'owl-turtle',
    ontology_kind: 'skill_area',
    reasoning_profile: 'signet-owl-profile-v8',
    ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:pack-v8:> .
ex:ontology a owl:Ontology .
ex:a a owl:Class . ex:b a owl:Class .
ex:p a owl:ObjectProperty, owl:FunctionalProperty, owl:TransitiveProperty ;
  rdfs:domain ex:a ; rdfs:range ex:b ; owl:inverseOf ex:q .
ex:q a owl:ObjectProperty .
`,
  });
  assert.equal(profileV8.value.reasoning_profile, 'signet-owl-profile-v8');
  assert.equal(profileV8.value.normalized_axiom_counts.properties, 2);
  assert.match(profileV8.value.canonical_rdf_sha256, /^[0-9a-f]{64}$/);
  const profileV9Version = `pack-ontology-${suffix}-owl-v9/v1`;
  await service.createOntologyPackage({
    ontology_version: profileV9Version,
    author,
    description: 'Governance backend pack profile v9 property disjointness/chain ontology',
    ontology_format: 'owl-turtle',
    ontology_kind: 'skill_area',
    reasoning_profile: 'signet-owl-profile-v9',
    ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:example:pack-v9:> .
ex:ontology a owl:Ontology .
ex:a a owl:Class .
ex:p a owl:ObjectProperty ; owl:propertyDisjointWith ex:q .
ex:q a owl:ObjectProperty .
ex:g a owl:ObjectProperty ; owl:propertyChainAxiom ( ex:p ex:p ) .
`,
  });
  const profileV9 = await service.getOntologyPackage({ ontology_version: profileV9Version });
  assert.ok(profileV9);
  assert.equal(profileV9.reasoning_profile, 'signet-owl-profile-v9');
  assert.equal(profileV9.normalized_axiom_counts.properties, 3);
  assert.match(profileV9.canonical_rdf_sha256, /^[0-9a-f]{64}$/);
  const profileV10Version = `pack-ontology-${suffix}-owl-v10/v1`;
  await service.createOntologyPackage({
    ontology_version: profileV10Version,
    author,
    description: 'Governance backend pack profile v10 cardinality/hasSelf ontology',
    ontology_format: 'owl-turtle',
    ontology_kind: 'skill_area',
    reasoning_profile: 'signet-owl-profile-v10',
    ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix ex: <urn:example:pack-v10:> .
ex:ontology a owl:Ontology .
ex:a a owl:Class .
ex:p a owl:ObjectProperty .
ex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasSelf true ] .
ex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:maxCardinality 1 ] .
`,
  });
  const profileV10 = await service.getOntologyPackage({ ontology_version: profileV10Version });
  assert.ok(profileV10);
  assert.equal(profileV10.reasoning_profile, 'signet-owl-profile-v10');
  assert.equal(profileV10.normalized_axiom_counts.property_restrictions, 2);
  assert.match(profileV10.canonical_rdf_sha256, /^[0-9a-f]{64}$/);
  const profileV11Version = `pack-ontology-${suffix}-owl-v11/v1`;
  await service.createOntologyPackage({
    ontology_version: profileV11Version,
    author,
    description: 'Governance backend pack profile v11 data property ontology',
    ontology_format: 'owl-turtle',
    ontology_kind: 'skill_area',
    reasoning_profile: 'signet-owl-profile-v11',
    ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix ex: <urn:example:pack-v11:> .
ex:ontology a owl:Ontology .
ex:a a owl:Class .
ex:dp a owl:DatatypeProperty, owl:FunctionalProperty ; rdfs:range xsd:integer .
ex:a rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:dp ; owl:hasValue 1 ] .
`,
  });
  const profileV11 = await service.getOntologyPackage({ ontology_version: profileV11Version });
  assert.ok(profileV11);
  assert.equal(profileV11.reasoning_profile, 'signet-owl-profile-v11');
  assert.equal(profileV11.normalized_axiom_counts.properties, 1);
  assert.equal(profileV11.normalized_axiom_counts.property_restrictions, 1);
  assert.match(profileV11.canonical_rdf_sha256, /^[0-9a-f]{64}$/);
  const profileV12Version = `pack-ontology-${suffix}-owl-v12/v1`;
  await service.createOntologyPackage({
    ontology_version: profileV12Version,
    author,
    description: 'Governance backend pack profile v12 individual ontology',
    ontology_format: 'owl-turtle',
    ontology_kind: 'skill_area',
    reasoning_profile: 'signet-owl-profile-v12',
    ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix ex: <urn:example:pack-v12:> .
ex:ontology a owl:Ontology .
ex:a a owl:Class . ex:b a owl:Class .
ex:p a owl:ObjectProperty ; rdfs:domain ex:a ; rdfs:range ex:b .
ex:dp a owl:DatatypeProperty ; rdfs:range xsd:integer .
ex:i a owl:NamedIndividual, ex:a ; ex:p ex:j ; ex:dp 4 ; owl:sameAs ex:k .
ex:j a owl:NamedIndividual, ex:b . ex:k a owl:NamedIndividual .
ex:K a owl:Class ; owl:hasKey ( ex:p ) .
ex:V a owl:Class ; rdfs:subClassOf [ a owl:Restriction ; owl:onProperty ex:p ; owl:hasValue ex:j ] .
`,
  });
  const profileV12 = await service.getOntologyPackage({ ontology_version: profileV12Version });
  assert.ok(profileV12);
  assert.equal(profileV12.reasoning_profile, 'signet-owl-profile-v12');
  assert.equal(profileV12.normalized_axiom_counts.individuals, 3);
  assert.equal(profileV12.normalized_axiom_counts.individual_assertions, 2);
  assert.equal(profileV12.normalized_axiom_counts.class_keys, 1);
  assert.match(profileV12.canonical_rdf_sha256, /^[0-9a-f]{64}$/);
  await assert.rejects(
    () =>
      service.createOntologyPackage({
        ontology_version: `pack-ontology-${suffix}-owl-v2-unsat/v1`,
        author,
        ontology_format: 'owl-turtle',
        ontology_kind: 'skill_area',
        reasoning_profile: 'signet-owl-profile-v2',
        ontology: `@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix ex: <urn:example:pack-v2-unsat:> .
ex:a a owl:Class . ex:b a owl:Class . ex:empty a owl:Class ;
  owl:equivalentClass [ owl:intersectionOf ( ex:a ex:b ) ] .
[] a owl:AllDisjointClasses ; owl:members ( ex:a ex:b ) .
`,
      }),
    (error: unknown) =>
      error instanceof Error &&
      error.message.includes('OWL_ONTOLOGY_UNSATISFIABLE'),
  );

  const policy = await service.createPolicyPackage({
    policy_version: policyVersion,
    author,
    description: 'Governance backend pack policy',
    shapes: {
      shapes: [{ id: 'pack/governance', target: { entity_type: 'SKILL_VERSION' } }],
      require_validation: true,
      require_signature: true,
      require_trusted_publisher: true,
      required_ontology_version: ontologyVersion,
    },
  });
  assert.ok(policy.value.gates);
  assert.equal(policy.value.gates.require_validation, true);
  assert.equal(policy.value.gates.require_signature, true);
  assert.equal(policy.value.gates.require_trusted_publisher, true);
  assert.equal(policy.value.gates.required_ontology_version, ontologyVersion);

  await service.createSkill({
    skill_key: skillKey,
    display_name: 'Governance Pack Skill',
    description: 'Governance backend validation pack fixture.',
  });
  const draft = await service.createSkillDraft({
    skill_key: skillKey,
    author,
    artifact: {
      content: `# Governance pack skill ${suffix}\n`,
      encoding: 'utf8',
      original_path: `skills/pack-${suffix}.md`,
    },
    capability_claims: ['analyze'],
    governance: {
      publisher,
      policy_version: policyVersion,
      ontology_version: ontologyVersion,
    },
  });
  assert.equal(draft.result.skill_version.properties['lifecycle_status'], 'draft');
  const artifactSha = String(draft.result.skill_version.properties['artifact_sha256']);
  assert.match(artifactSha, /^[0-9a-f]{64}$/);

  const validated = await service.validateSkillVersion({
    skill_key: skillKey,
    version,
    author,
  });
  assert.equal(validated.task.task.properties['status'], 'completed');
  assert.equal(
    validated.result.skill_version.properties['lifecycle_status'],
    'validated',
  );
  const validationReportUrn =
    validated.result.governance_artifacts.find(
      (artifact) => artifact.role === 'validation_report',
    )?.artifact_urn ?? '';
  assert.match(validationReportUrn, /^urn:sg:artifact:sha256:[0-9a-f]{64}$/);

  const published = await service.publishSkillVersion({
    skill_key: skillKey,
    version,
    author,
  });
  assert.equal(published.result.skill_version.properties['lifecycle_status'], 'published');

  const envelope = await service.getSkillPublicationEnvelope({
    skill_key: skillKey,
    version,
  });
  assert.ok(envelope);
  assert.ok(envelope.canonical_rdf_sha256);
  const artifactContent = `# Governance pack skill ${suffix}\n`;
  assert.equal(
    createHash('sha256').update(artifactContent, 'utf8').digest('hex'),
    artifactSha,
  );
  const signature = `base64:${signBytes(
    null,
    Buffer.from(envelope.canonical_json, 'utf8'),
    privateKey,
  ).toString('base64')}`;
  const signatureRecord = await service.createSkillDetachedSignature({
    skill_key: skillKey,
    version,
    signer: publisher,
    key_ref: keyRef,
    algorithm: 'ed25519',
    signature,
  });
  assert.equal(signatureRecord.key_ref, keyRef);
  assert.equal(signatureRecord.envelope_sha256, envelope.canonical_json_sha256);

  const certified = await service.certifySkillVersion({
    skill_key: skillKey,
    version,
    author,
    governance: {
      policy_version: policyVersion,
      ontology_version: ontologyVersion,
    },
  });
  assert.equal(
    certified.result.skill_version.properties['lifecycle_status'],
    'certified',
  );
  assert.equal(
    certified.result.skill_version.properties['certification_ontology_version'],
    ontologyVersion,
  );
  const certificationEvidenceSha = String(
    certified.result.skill_version.properties['certification_evidence_sha256'],
  );
  assert.match(certificationEvidenceSha, /^[0-9a-f]{64}$/);

  const skillVersionUrn = `urn:sg:skill-version:${skillKey}@v${version}`;
  assert.equal(certified.result.skill_version.urn, skillVersionUrn);
  const verification = await service.getPublicationVerification({
    publication_urn: skillVersionUrn,
  });
  assert.ok(verification);
  assert.equal(verification.verification_status, 'verified');
  assert.equal(verification.all_detached_signatures_verified, true);
  assert.equal(verification.publication_envelope_artifact_present, true);
  assert.equal(verification.publication_envelope_artifact_sha256_matches, true);
  assert.equal(verification.live_envelope_matches_frozen_artifact, false);
  assert.equal(verification.signature_checks.length, 1);
  assert.equal(verification.signature_checks[0]?.key_ref, keyRef);
  assert.equal(verification.signature_checks[0]?.cryptographic_verification_passed, true);

  const provenance = await service.getPublicationProvenance({
    publication_urn: skillVersionUrn,
  });
  assert.ok(provenance);
  assert.match(provenance.evidence.canonical_rdf_sha256, /^[0-9a-f]{64}$/);
  assert.ok(provenance.replay.some((entry) => entry.operation === 'certify'));

  const declaration = await service.declareOntologyCurrent({
    declaration_id: declarationId,
    action: 'declare',
    expected_current_declaration_sha256: null,
    rationale: 'Declare the pack ontology successor current for revalidation coverage.',
    ontology_version: declaredOntologyVersion,
    declared_by: author,
    declared_by_type: 'operator',
    ontology_kind: 'skill_area',
  });
  assert.equal(declaration.created, true);
  assert.equal(declaration.declaration.ontology_kind, 'skill_area');
  assert.ok(declaration.auto_revalidation_job);
  assert.equal(declaration.auto_revalidation_job.created, true);
  const jobId = String(
    declaration.auto_revalidation_job.revalidation_job.properties['job_id'],
  );
  assert.match(jobId, /^ontology-impact-skill_area-[0-9a-f]{64}$/);
  assert.equal(
    declaration.auto_revalidation_job.revalidation_job.properties['status'],
    'planned',
  );

  const executed = await service.executeRevalidationJob({
    job_id: jobId,
    author,
  });
  assert.equal(executed.properties['status'], 'completed');
  assert.equal(executed.properties['scope'], 'ontology_impact');
  assert.equal(executed.properties['ontology_kind'], 'skill_area');
  assert.equal(executed.properties['execution_mode'], 'revalidate');
  assert.equal(executed.properties['candidate_count'], 1);
  assert.equal(executed.properties['passed_count'], 1);
  assert.equal(executed.properties['failed_count'], 0);

  const logState = await service.getGovernanceLogState();
  assert.ok(logState.tree_size > 0);
  assert.match(logState.root_hash ?? '', /^[0-9a-f]{64}$/);
  const replay = await service.replayGovernanceLog();
  assert.equal(replay.consistent, true);
  assert.equal(replay.tree_size, logState.tree_size);
  const events = await service.getGovernanceEvents({ publication_urn: skillVersionUrn, limit: 200 });
  assert.ok(events.events.length >= 3);
  assert.ok(events.events.some((event) => event.event_type.includes('publish')));
  assert.ok(events.events.some((event) => event.event_type.includes('certify')));
  const provenanceAtReopen = await service.getPublicationProvenance({
    publication_urn: skillVersionUrn,
  });
  assert.ok(provenanceAtReopen);

  if (options.reopen) {
    const reopenedGraph = await options.reopen();
    const reopened = buildService(reopenedGraph);

    const persistedKey = await reopened.getTrustedPublicKey({ key_ref: keyRef });
    assert.ok(persistedKey);
    assert.equal(persistedKey.public_key.properties['owner'], publisher);
    assert.equal(persistedKey.public_key.properties['trust_status'], 'trusted');
    const posture = await reopened.getTrustRootPosture();
    assert.ok(posture.keys.some((entry) => entry.key_ref === keyRef));

    const persistedOntology = await reopened.getOntologyPackage({
      ontology_version: ontologyVersion,
    });
    assert.ok(persistedOntology);
    assert.equal(
      persistedOntology.canonical_rdf_sha256,
      ontology.value.canonical_rdf_sha256,
    );
    assert.equal(persistedOntology.artifact_urn, ontology.value.artifact_urn);
    const persistedOntologyV2 = await reopened.getOntologyPackage({
      ontology_version: declaredOntologyVersion,
    });
    assert.ok(persistedOntologyV2);
    assert.equal(
      persistedOntologyV2.supersedes_ontology_version,
      ontologyVersion,
    );
    assert.equal(
      persistedOntologyV2.canonical_rdf_sha256,
      ontologyV2.value.canonical_rdf_sha256,
    );
    const persistedProfileV2 = await reopened.getOntologyPackage({
      ontology_version: profileV2Version,
    });
    assert.ok(persistedProfileV2);
    assert.equal(persistedProfileV2.reasoning_profile, 'signet-owl-profile-v2');
    assert.equal(
      persistedProfileV2.canonical_rdf_sha256,
      profileV2.value.canonical_rdf_sha256,
    );
    assert.deepEqual(
      persistedProfileV2.normalized_axiom_counts,
      profileV2.value.normalized_axiom_counts,
    );
    assert.deepEqual(persistedProfileV2.imports, []);
    const persistedProfileV3 = await reopened.getOntologyPackage({
      ontology_version: profileV3Version,
    });
    assert.ok(persistedProfileV3);
    assert.equal(persistedProfileV3.reasoning_profile, 'signet-owl-profile-v3');
    assert.deepEqual(persistedProfileV3.imports, [formatOntologyImportRef(profileV3Import)]);
    assert.deepEqual(
      persistedProfileV3.normalized_axiom_counts,
      profileV3.value.normalized_axiom_counts,
    );
    assert.equal(
      persistedProfileV3.canonical_rdf_sha256,
      profileV3.value.canonical_rdf_sha256,
    );
    const persistedProfileV4 = await reopened.getOntologyPackage({
      ontology_version: profileV4Version,
    });
    assert.ok(persistedProfileV4);
    assert.equal(persistedProfileV4.reasoning_profile, 'signet-owl-profile-v4');
    assert.deepEqual(
      persistedProfileV4.normalized_axiom_counts,
      profileV4.value.normalized_axiom_counts,
    );
    assert.equal(
      persistedProfileV4.canonical_rdf_sha256,
      profileV4.value.canonical_rdf_sha256,
    );
    const persistedProfileV5 = await reopened.getOntologyPackage({
      ontology_version: profileV5Version,
    });
    assert.ok(persistedProfileV5);
    assert.equal(persistedProfileV5.reasoning_profile, 'signet-owl-profile-v5');
    assert.deepEqual(
      persistedProfileV5.normalized_axiom_counts,
      profileV5.value.normalized_axiom_counts,
    );
    const persistedProfileV6 = await reopened.getOntologyPackage({
      ontology_version: profileV6Version,
    });
    assert.ok(persistedProfileV6);
    assert.equal(persistedProfileV6.reasoning_profile, 'signet-owl-profile-v6');
    assert.deepEqual(
      persistedProfileV6.normalized_axiom_counts,
      profileV6.value.normalized_axiom_counts,
    );
    assert.equal(
      persistedProfileV6.canonical_rdf_sha256,
      profileV6.value.canonical_rdf_sha256,
    );
    const persistedProfileV7 = await reopened.getOntologyPackage({
      ontology_version: profileV7Version,
    });
    assert.ok(persistedProfileV7);
    assert.equal(persistedProfileV7.reasoning_profile, 'signet-owl-profile-v7');
    assert.deepEqual(
      persistedProfileV7.normalized_axiom_counts,
      profileV7.value.normalized_axiom_counts,
    );
    assert.equal(
      persistedProfileV7.canonical_rdf_sha256,
      profileV7.value.canonical_rdf_sha256,
    );
    const persistedProfileV8 = await reopened.getOntologyPackage({
      ontology_version: profileV8Version,
    });
    assert.ok(persistedProfileV8);
    assert.equal(persistedProfileV8.reasoning_profile, 'signet-owl-profile-v8');
    assert.deepEqual(
      persistedProfileV8.normalized_axiom_counts,
      profileV8.value.normalized_axiom_counts,
    );
    assert.equal(
      persistedProfileV8.canonical_rdf_sha256,
      profileV8.value.canonical_rdf_sha256,
    );
    const persistedProfileV9 = await reopened.getOntologyPackage({
      ontology_version: profileV9Version,
    });
    assert.ok(persistedProfileV9);
    assert.equal(persistedProfileV9.reasoning_profile, 'signet-owl-profile-v9');
    assert.deepEqual(
      persistedProfileV9.normalized_axiom_counts,
      profileV9.normalized_axiom_counts,
    );
    assert.equal(
      persistedProfileV9.canonical_rdf_sha256,
      profileV9.canonical_rdf_sha256,
    );
    const persistedProfileV10 = await reopened.getOntologyPackage({
      ontology_version: profileV10Version,
    });
    assert.ok(persistedProfileV10);
    assert.equal(persistedProfileV10.reasoning_profile, 'signet-owl-profile-v10');
    assert.deepEqual(
      persistedProfileV10.normalized_axiom_counts,
      profileV10.normalized_axiom_counts,
    );
    assert.equal(
      persistedProfileV10.canonical_rdf_sha256,
      profileV10.canonical_rdf_sha256,
    );
    const persistedProfileV11 = await reopened.getOntologyPackage({
      ontology_version: profileV11Version,
    });
    assert.ok(persistedProfileV11);
    assert.equal(persistedProfileV11.reasoning_profile, 'signet-owl-profile-v11');
    assert.deepEqual(
      persistedProfileV11.normalized_axiom_counts,
      profileV11.normalized_axiom_counts,
    );
    assert.equal(
      persistedProfileV11.canonical_rdf_sha256,
      profileV11.canonical_rdf_sha256,
    );
    const persistedProfileV12 = await reopened.getOntologyPackage({
      ontology_version: profileV12Version,
    });
    assert.ok(persistedProfileV12);
    assert.equal(persistedProfileV12.reasoning_profile, 'signet-owl-profile-v12');
    assert.deepEqual(
      persistedProfileV12.normalized_axiom_counts,
      profileV12.normalized_axiom_counts,
    );
    assert.equal(
      persistedProfileV12.canonical_rdf_sha256,
      profileV12.canonical_rdf_sha256,
    );

    const persistedPolicy = await reopened.getPolicyPackage({
      policy_version: policyVersion,
    });
    assert.ok(persistedPolicy);
    assert.ok(persistedPolicy.gates);
    assert.equal(persistedPolicy.gates.required_ontology_version, ontologyVersion);
    assert.equal(persistedPolicy.gates.require_validation, true);
    assert.equal(persistedPolicy.gates.require_signature, true);
    assert.equal(persistedPolicy.gates.require_trusted_publisher, true);

    const persistedVersion = await reopened.getSkillVersion({
      skill_key: skillKey,
      version,
    });
    assert.ok(persistedVersion);
    assert.equal(
      persistedVersion.skill_version.properties['lifecycle_status'],
      'certified',
    );
    assert.equal(
      persistedVersion.skill_version.properties['certification_evidence_sha256'],
      certificationEvidenceSha,
    );
    assert.equal(
      persistedVersion.skill_version.properties['certification_ontology_version'],
      ontologyVersion,
    );
    assert.ok(
      persistedVersion.governance_artifacts.some(
        (artifact) =>
          artifact.role === 'validation_report' &&
          artifact.artifact_urn === validationReportUrn,
      ),
    );

    const persistedVerification = await reopened.getPublicationVerification({
      publication_urn: skillVersionUrn,
    });
    assert.ok(persistedVerification);
    assert.equal(persistedVerification.verification_status, 'verified');
    assert.equal(persistedVerification.all_detached_signatures_verified, true);
    assert.equal(persistedVerification.publication_envelope_artifact_sha256_matches, true);
    assert.equal(persistedVerification.live_envelope_matches_frozen_artifact, false);
    assert.equal(
      persistedVerification.envelope.canonical_json_sha256,
      envelope.canonical_json_sha256,
    );
    assert.equal(
      persistedVerification.envelope.canonical_rdf_sha256,
      verification.envelope.canonical_rdf_sha256,
    );

    const persistedProvenance = await reopened.getPublicationProvenance({
      publication_urn: skillVersionUrn,
    });
    assert.ok(persistedProvenance);
    assert.equal(
      persistedProvenance.evidence.canonical_rdf_sha256,
      provenanceAtReopen.evidence.canonical_rdf_sha256,
    );
    assert.ok(persistedProvenance.replay.some((entry) => entry.operation === 'certify'));

    const currentStatus = await reopened.listOntologyCurrentDeclarations();
    const skillArea = currentStatus.ontology_current.find(
      (entry) => entry.ontology_kind === 'skill_area',
    );
    assert.ok(skillArea);
    assert.equal(skillArea.status, 'declared');
    assert.equal(skillArea.current_declaration?.declaration_sha256, declaration.declaration.declaration_sha256);
    assert.equal(skillArea.current_ontology?.ontology_version, declaredOntologyVersion);

    const persistedJob = await reopened.getRevalidationJob({ job_id: jobId });
    assert.ok(persistedJob);
    assert.equal(persistedJob.properties['status'], 'completed');
    assert.equal(persistedJob.properties['scope'], 'ontology_impact');
    assert.equal(persistedJob.properties['ontology_kind'], 'skill_area');

    const persistedArtifact = await reopened.getArtifact({ sha256: artifactSha });
    assert.ok(persistedArtifact);
    assert.equal(persistedArtifact.digest_verified, true);
    assert.equal(persistedArtifact.content, artifactContent);

    const persistedLog = await reopened.getGovernanceLogState();
    assert.equal(persistedLog.tree_size, logState.tree_size);
    assert.equal(persistedLog.root_hash, logState.root_hash);
    const persistedReplay = await reopened.replayGovernanceLog();
    assert.equal(persistedReplay.consistent, true);
    assert.equal(persistedReplay.tree_size, logState.tree_size);
  }

  return {
    skill_key: skillKey,
    skill_version_urn: skillVersionUrn,
    artifact_sha256: artifactSha,
    ontology_version: ontologyVersion,
    declared_ontology_version: declaredOntologyVersion,
    ontology_canonical_rdf_sha256: ontology.value.canonical_rdf_sha256,
    policy_version: policyVersion,
    key_ref: keyRef,
    publication_envelope_sha256: envelope.canonical_json_sha256,
    canonical_rdf_sha256: verification.envelope.canonical_rdf_sha256 ?? '',
    certification_evidence_sha256: certificationEvidenceSha,
    declaration_sha256: declaration.declaration.declaration_sha256,
    auto_revalidation_job_id: jobId,
    governance_log_tree_size: logState.tree_size,
    governance_event_count: events.events.length,
  };
}
