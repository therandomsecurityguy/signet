import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign as signBytes } from 'node:crypto';

import type { RegistryService } from '../../../registry/application/ports/registry-service.js';
import { RegistryCoreError } from '../../../registry/application/errors/registry-core-error.js';
import { AttentionInboxService } from '../../../registry/application/services/attention-inbox.js';
import { canonicalJsonString } from '../../../registry/application/services/canonical-json.js';
import { normalizeClaimTerm } from '../../../registry/application/services/semantic-compiler.js';
import { DefaultRegistryService } from '../../../registry/application/services/default-registry-service.js';
import {
  wrapArtifactStoreWithWriteGate,
  wrapGraphStoreWithWriteGate,
  type GraphWriteGate,
} from '../../../registry/application/services/graph-write-gate.js';
import { HeuristicLlmValidator } from '../../../registry/application/services/llm-validator.js';
import type { ArtifactStore } from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import type { GraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';

export type TrustabilityBackendPackOptions = {
  /** Label used for ids/content so failures identify the backend run. */
  label: string;
  graph: GraphStore;
  cas: ArtifactStore;
  /**
   * Optional reopen hook simulating a new adapter/process over the same
   * durable backend. The pack re-reads advisory, usage signal/feedback,
   * de-facto vocabulary, ontology drift/impact, recertification queue, and
   * attention-inbox state through a fresh registry service.
   */
  reopen?: () => Promise<GraphStore>;
  /** Optional shared write gate to exercise the serialized composition path. */
  write_gate?: GraphWriteGate;
};

export type TrustabilityBackendPackSummary = {
  skill_key: string;
  skill_version_urn: string;
  artifact_sha256: string;
  ontology_version: string;
  current_ontology_version: string;
  policy_version: string;
  af_policy_version: string;
  key_ref: string;
  advisory_id: string;
  advisory_urn: string;
  de_facto_term: string;
  feedback_posture: string;
  feedback_report_count: number;
  feedback_distinct_reporters: number;
  recertification_state: string;
  auto_recertify_job_id: string;
  published_impact_selection_sha256: string;
  attention_item_count: number;
  governance_log_tree_size: number;
};

/**
 * Reusable persistence/conformance scenario for the advisory and reliability
 * surfaces layered on the registry: ontology drift/current impact,
 * policy-package dry-run simulation with zero side effects, de-facto
 * vocabulary candidates, signed threat-intel advisories, aggregate usage
 * signals, consumer reliability feedback and its privacy/posture rules,
 * recertification queue enrichment, and the fail-soft operator attention inbox
 * — with optional reopen persistence checks.
 */
export async function runTrustabilityBackendPack(
  options: TrustabilityBackendPackOptions,
): Promise<TrustabilityBackendPackSummary> {
  const suffix = options.label.replace(/[^A-Za-z0-9_-]/g, '-').slice(0, 40) || 'backend';
  const skillKey = `skill:pack-trust-${suffix}`;
  const latestSkillKey = `skill:pack-trust-latest-${suffix}`;
  const defactoSkillKey = `skill:pack-defacto-${suffix}`;
  const version = 1;
  const author = 'pack-author';
  const publisher = author;
  const ontologyVersion = `pack-trust-ontology-${suffix}/v1`;
  const currentOntologyVersion = `pack-trust-ontology-${suffix}/v2`;
  const policyVersion = `pack-trust-policy-${suffix}/v1`;
  const afPolicyVersion = `pack-trust-af-policy-${suffix}/v1`;
  const keyRef = `kms://pack-trust/${suffix}`;
  const advisoryKeyRef = `kms://pack-trust-advisory/${suffix}`;
  const advisoryId = `pack-advisory-${suffix}`;
  const declarationId = `pack-trust-declaration-${suffix}`;
  const deFactoTerm = `unmapped_${suffix.replace(/[^A-Za-z0-9_]/g, '_')}`;
  const occurredAt = new Date().toISOString();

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

  const publisherKey = generateKeyPairSync('ed25519');
  const advisoryKey = generateKeyPairSync('ed25519');
  const publisherKeyRecord = await service.createTrustedPublicKey({
    key_ref: keyRef,
    algorithm: 'ed25519',
    public_key_pem: publisherKey.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    owner: publisher,
    trust_scope: 'skill-publication',
  });
  assert.equal(publisherKeyRecord.value.public_key.properties['trust_status'], 'trusted');
  const advisoryKeyRecord = await service.createTrustedPublicKey({
    key_ref: advisoryKeyRef,
    algorithm: 'ed25519',
    public_key_pem: advisoryKey.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    owner: 'security-team',
  });
  assert.equal(advisoryKeyRecord.value.public_key.properties['trust_status'], 'trusted');

  const ontology = await service.createOntologyPackage({
    ontology_version: ontologyVersion,
    author,
    description: 'Trustability backend pack ontology',
    ontology: {
      kind: 'skill_area',
      concepts: [{ id: 'analyze' }, { id: 'summarize' }],
      disjoint: [],
    },
  });
  const ontologyV2 = await service.createOntologyPackage({
    ontology_version: currentOntologyVersion,
    supersedes_ontology_version: ontologyVersion,
    author,
    description: 'Trustability backend pack ontology successor',
    ontology: {
      kind: 'skill_area',
      concepts: [{ id: 'analyze' }, { id: 'summarize' }, { id: 'plan' }],
      disjoint: [],
    },
  });
  assert.match(ontology.value.canonical_rdf_sha256, /^[0-9a-f]{64}$/);
  assert.equal(ontologyV2.value.supersedes_ontology_version, ontologyVersion);

  const policy = await service.createPolicyPackage({
    policy_version: policyVersion,
    author,
    description: 'Trustability backend pack policy',
    shapes: {
      shapes: [{ id: 'pack/trustability', target: { entity_type: 'SKILL_VERSION' } }],
      require_validation: true,
      require_signature: true,
      require_trusted_publisher: true,
      required_ontology_version: ontologyVersion,
    },
    recertification_renewal: {
      auto_renew: true,
      expiry_window_days: 3650,
      minimum_days_since_certified: 0,
      require_review: false,
      allowed_entities: ['skill', 'agent'],
      allow_ontology_drift: true,
    },
  });
  assert.equal(policy.value.gates?.required_ontology_version, ontologyVersion);

  const afPolicy = await service.createPolicyPackage({
    policy_version: afPolicyVersion,
    author,
    description: 'Trustability backend pack SHACL 1.2 node-expression policy',
    shapes_format: 'shacl-turtle',
    shapes: `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:pack:af-shape> a sh:NodeShape ;
  sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:exists [ shnex:pathValues <urn:sg:property:description> ] ] ;
  sh:expression [ shnex:if [ shnex:exists [ shnex:pathValues <urn:sg:property:description> ] ] ; shnex:then "true"^^<http://www.w3.org/2001/XMLSchema#boolean> ; shnex:else "false"^^<http://www.w3.org/2001/XMLSchema#boolean> ] .
`,
  });
  assert.equal(afPolicy.value.shapes_format, 'shacl-turtle');
  assert.ok(afPolicy.value.gates);
  assert.match(afPolicy.value.sha256, /^[0-9a-f]{64}$/);
  let jsPolicyRejected = false;
  try {
    await service.createPolicyPackage({
      policy_version: `pack-trust-js-policy-${suffix}/v1`,
      author,
      shapes_format: 'shacl-turtle',
      shapes: `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:pack:js-shape> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:js [ <urn:p> "x" ] .
`,
    });
  } catch (err) {
    jsPolicyRejected = err instanceof RegistryCoreError && err.code === 'SHACL_JS_UNSUPPORTED';
  }
  assert.equal(jsPolicyRejected, true);

  await service.createSkill({
    skill_key: skillKey,
    display_name: 'Trustability Pack Skill',
    description: 'Trustability backend validation pack fixture.',
  });
  const draft = await service.createSkillDraft({
    skill_key: skillKey,
    author,
    artifact: {
      content: `# Trustability pack skill ${suffix}\n`,
      encoding: 'utf8',
      original_path: `skills/pack-trust-${suffix}.md`,
    },
    capability_claims: ['analyze'],
    governance: {
      publisher,
      policy_version: policyVersion,
      ontology_version: ontologyVersion,
    },
  });
  const artifactSha = String(draft.result.skill_version.properties['artifact_sha256']);
  assert.match(artifactSha, /^[0-9a-f]{64}$/);

  const validated = await service.validateSkillVersion({
    skill_key: skillKey,
    version,
    author,
  });
  assert.equal(validated.result.skill_version.properties['lifecycle_status'], 'validated');
  const validationReportUrn =
    validated.result.governance_artifacts.find((artifact) => artifact.role === 'validation_report')
      ?.artifact_urn ?? '';
  assert.match(validationReportUrn, /^urn:sg:artifact:sha256:[0-9a-f]{64}$/);

  const published = await service.publishSkillVersion({
    skill_key: skillKey,
    version,
    author,
  });
  assert.equal(published.result.skill_version.properties['lifecycle_status'], 'published');

  const envelope = await service.getSkillPublicationEnvelope({ skill_key: skillKey, version });
  assert.ok(envelope);
  const signature = `base64:${signBytes(
    null,
    Buffer.from(envelope.canonical_json, 'utf8'),
    publisherKey.privateKey,
  ).toString('base64')}`;
  await service.createSkillDetachedSignature({
    skill_key: skillKey,
    version,
    signer: publisher,
    key_ref: keyRef,
    algorithm: 'ed25519',
    signature,
  });

  const certified = await service.certifySkillVersion({
    skill_key: skillKey,
    version,
    author,
    governance: {
      policy_version: policyVersion,
      ontology_version: ontologyVersion,
      certification_expires_at: '2020-01-01T00:00:00.000Z',
    },
  });
  assert.equal(certified.result.skill_version.properties['lifecycle_status'], 'certified');
  assert.equal(
    certified.result.skill_version.properties['certification_expires_at'],
    '2020-01-01T00:00:00.000Z',
  );
  const skillVersionUrn = `urn:sg:skill-version:${skillKey}@v${version}`;
  assert.equal(certified.result.skill_version.urn, skillVersionUrn);

  // A second lifecycle-published (not certified) version carries its own strict
  // validation report for the corpus-wide latest-report selection surface.
  await service.createSkill({
    skill_key: latestSkillKey,
    display_name: 'Trustability Latest Report Skill',
    description: 'Lifecycle-published fixture for latest-report selection.',
  });
  const latestDraft = await service.createSkillDraft({
    skill_key: latestSkillKey,
    author,
    artifact: {
      content: `# Latest report pack skill ${suffix}\n`,
      encoding: 'utf8',
      original_path: `skills/pack-latest-${suffix}.md`,
    },
    capability_claims: ['analyze'],
    governance: {
      publisher,
      policy_version: policyVersion,
      ontology_version: ontologyVersion,
    },
  });
  assert.equal(latestDraft.result.skill_version.properties['lifecycle_status'], 'draft');
  const latestValidated = await service.validateSkillVersion({
    skill_key: latestSkillKey,
    version,
    author,
  });
  assert.equal(
    latestValidated.result.skill_version.properties['lifecycle_status'],
    'validated',
  );
  const latestPublished = await service.publishSkillVersion({
    skill_key: latestSkillKey,
    version,
    author,
  });
  assert.equal(
    latestPublished.result.skill_version.properties['lifecycle_status'],
    'published',
  );
  const latestSkillVersionUrn = `urn:sg:skill-version:${latestSkillKey}@v${version}`;
  assert.equal(latestPublished.result.skill_version.urn, latestSkillVersionUrn);

  // A rejected validation still records de facto vocabulary candidates for
  // human review, while publishing remains blocked by the unbound claim.
  await service.createSkill({
    skill_key: defactoSkillKey,
    display_name: 'Trustability De Facto Skill',
  });
  await service.createSkillDraft({
    skill_key: defactoSkillKey,
    author,
    artifact: {
      content: `# De facto pack skill ${suffix}\n`,
      encoding: 'utf8',
      original_path: `skills/pack-defacto-${suffix}.md`,
    },
    capability_claims: ['analyze', deFactoTerm],
    governance: {
      policy_version: policyVersion,
      ontology_version: ontologyVersion,
    },
  });
  const rejectedValidation = await service.validateSkillVersion({
    skill_key: defactoSkillKey,
    version,
    author,
  });
  assert.equal(
    rejectedValidation.result.skill_version.properties['lifecycle_status'],
    'rejected',
  );
  const candidates = await service.listDeFactoTerms({ status: 'candidate' });
  const candidate = candidates.terms.find((term) => term.term === deFactoTerm);
  assert.ok(candidate);
  assert.equal(candidate.status, 'candidate');
  const analysis = await service.analyzeDeFactoVocabulary({ ontology_version: ontologyVersion });
  assert.ok(analysis.totals.versions_analyzed >= 2);
  assert.ok(analysis.totals.claims_total >= 3);
  assert.ok(analysis.totals.unbound_claims >= 1);
  const analyzedTerm = analysis.candidates.find((entry) => entry.term === deFactoTerm);
  assert.ok(analyzedTerm);
  assert.deepEqual(analyzedTerm.unbound_in, [ontologyVersion]);
  assert.deepEqual(analyzedTerm.bound_in, []);

  // Runtime de facto observations aggregate idempotently and merge into the
  // read-only analysis without mutating ontology packages.
  const runtimeObserver = createHash('sha256')
    .update(`pack-runtime-observer-${suffix}`, 'utf8')
    .digest('hex');
  const runtimeDeFactoTerm = normalizeClaimTerm(deFactoTerm);
  const runtimeObservationBody = {
    actor_type: 'api_key',
    actor_ref: runtimeObserver,
    request_id: `pack-obs-${suffix}`,
    observations: [
      {
        term: runtimeDeFactoTerm,
        source: 'mcp_search' as const,
        ontology_version: ontologyVersion,
      },
      {
        term: 'telemetry',
        source: 'api_search' as const,
        ontology_version: ontologyVersion,
      },
    ],
  };
  const recordedObservation = await service.recordDeFactoObservations(runtimeObservationBody);
  assert.equal(recordedObservation.created, true);
  assert.equal(recordedObservation.accepted, 2);
  assert.equal(recordedObservation.dropped, 0);
  const replayedObservation = await service.recordDeFactoObservations(runtimeObservationBody);
  assert.equal(replayedObservation.created, false);
  assert.equal(replayedObservation.accepted, 2);
  const runtimeAnalysis = await service.analyzeDeFactoVocabulary({
    ontology_version: ontologyVersion,
    origin: 'runtime_observation',
    window_days: 30,
  });
  assert.equal(runtimeAnalysis.runtime_observations.total_observations, 2);
  assert.equal(runtimeAnalysis.runtime_observations.distinct_terms, 2);
  assert.equal(runtimeAnalysis.runtime_observations.distinct_principals, '1');
  assert.deepEqual(runtimeAnalysis.runtime_observations.sources, {
    mcp_search: 1,
    api_search: 1,
    mcp_load: 0,
    custom: 0,
  });
  const runtimeTerm = runtimeAnalysis.candidates.find(
    (entry) => entry.term === runtimeDeFactoTerm,
  );
  assert.ok(runtimeTerm);
  assert.equal(runtimeTerm.origin, 'runtime_observation');
  assert.equal(runtimeTerm.runtime_observations, 1);
  assert.deepEqual(runtimeTerm.unbound_in, [ontologyVersion]);
  assert.ok(!JSON.stringify(runtimeAnalysis).includes(runtimeObserver));

  // Policy simulation is a dry run with zero lifecycle/artifact/node writes.
  const governanceLogBeforeSimulation = await service.getGovernanceLogState();
  const taskCountBeforeSimulation = (await options.graph.listNodesByType('TASK')).length;
  const artifactCountBeforeSimulation = (await options.graph.listNodesByType('ARTIFACT')).length;
  const simulation = await service.simulatePolicyPackage({
    policy_version: policyVersion,
    publication_urns: [skillVersionUrn, 'not-a-publication-urn'],
  });
  assert.equal(simulation.policy_version, policyVersion);
  assert.equal(simulation.targets.length, 2);
  const simulatedValid = simulation.targets.find(
    (target) => target.publication_urn === skillVersionUrn,
  );
  assert.ok(simulatedValid);
  assert.equal(simulatedValid.found, true);
  assert.equal(simulatedValid.conforms, true);
  const simulatedMalformed = simulation.targets.find(
    (target) => target.publication_urn === 'not-a-publication-urn',
  );
  assert.ok(simulatedMalformed);
  assert.equal(simulatedMalformed.found, false);
  assert.deepEqual(simulatedMalformed.failures, ['INVALID_PUBLICATION_URN']);
  assert.equal((await service.getGovernanceLogState()).tree_size, governanceLogBeforeSimulation.tree_size);
  assert.equal(
    (await options.graph.listNodesByType('TASK')).length,
    taskCountBeforeSimulation,
  );
  assert.equal(
    (await options.graph.listNodesByType('ARTIFACT')).length,
    artifactCountBeforeSimulation,
  );

  // Aggregate usage signals: counts/timestamps only, no identities.
  await service.recordUsageSignal({ signal: 'load', publication_urn: skillVersionUrn });
  await service.recordUsageSignal({ signal: 'load', publication_urn: skillVersionUrn });
  await service.recordUsageSignal({ signal: 'artifact_fetch', publication_urn: skillVersionUrn });
  await service.recordUsageSignal({ signal: 'verify', publication_urn: skillVersionUrn });
  await service.recordUsageSignal({ signal: 'verify_failure', publication_urn: skillVersionUrn });
  await service.recordUsageSignal({ signal: 'artifact_fetch', artifact_sha256: artifactSha });
  const versionUsage = await service.getUsageSignal({ publication_urn: skillVersionUrn });
  assert.ok(versionUsage);
  assert.equal(versionUsage.kind, 'version');
  assert.equal(versionUsage.load_count, 2);
  assert.equal(versionUsage.artifact_fetch_count, 1);
  assert.equal(versionUsage.verify_count, 1);
  assert.equal(versionUsage.verify_failure_count, 1);
  assert.ok(versionUsage.last_loaded_at);
  assert.ok(versionUsage.last_fetched_at);
  assert.ok(versionUsage.last_verified_at);
  assert.ok(versionUsage.last_verify_failed_at);
  assert.ok(!JSON.stringify(versionUsage).includes(publisher));
  const artifactUsage = await service.getUsageSignal({ artifact_sha256: artifactSha });
  assert.ok(artifactUsage);
  assert.equal(artifactUsage.kind, 'artifact');
  assert.equal(artifactUsage.artifact_fetch_count, 1);

  // Consumer reliability feedback: three distinct adverse reporters trigger
  // review_recommended; sub-threshold environment buckets stay suppressed.
  const reporters = ['alpha', 'beta', 'gamma'].map((name) => ({
    actor_type: 'api_key',
    actor_ref: createHash('sha256').update(`pack-trust-reporter-${name}-${suffix}`).digest('hex'),
  }));
  const feedbackReports = [
    ...reporters.map((reporter, index) =>
      service.recordUsageFeedback({
        ...reporter,
        report_id: `pack-trust-adverse-${suffix}-${index}`,
        publication_urn: skillVersionUrn,
        outcome: index === 1 ? 'blocked' : 'failure',
        occurred_at: occurredAt,
        environment: 'production',
        invocations: 2,
        failure_code: index === 1 ? 'policy_blocked' : 'timeout',
      }),
    ),
    service.recordUsageFeedback({
      actor_type: 'api_key',
      actor_ref: createHash('sha256').update(`pack-trust-reporter-delta-${suffix}`).digest('hex'),
      report_id: `pack-trust-success-${suffix}`,
      publication_urn: skillVersionUrn,
      outcome: 'success',
      occurred_at: occurredAt,
      environment: 'staging',
      invocations: 1,
    }),
  ];
  const feedbackResults = await Promise.all(feedbackReports);
  assert.ok(feedbackResults.every((result) => result.created));
  const replay = await service.recordUsageFeedback({
    ...reporters[0]!,
    report_id: `pack-trust-adverse-${suffix}-0`,
    publication_urn: skillVersionUrn,
    outcome: 'failure',
    occurred_at: occurredAt,
    environment: 'production',
    invocations: 2,
    failure_code: 'timeout',
  });
  assert.equal(replay.created, false);
  const feedbackSummary = await service.getUsageFeedbackSummary({
    publication_urn: skillVersionUrn,
    window_days: 30,
  });
  assert.ok(feedbackSummary);
  assert.equal(feedbackSummary.advisory, true);
  assert.equal(feedbackSummary.affects_trust_ranking, false);
  assert.equal(feedbackSummary.report_count, 4);
  assert.equal(feedbackSummary.distinct_reporters, 4);
  assert.equal(feedbackSummary.adverse_report_count, 3);
  assert.equal(feedbackSummary.distinct_adverse_reporters, 3);
  assert.equal(feedbackSummary.outcomes.failure, 2);
  assert.equal(feedbackSummary.outcomes.blocked, 1);
  assert.equal(feedbackSummary.outcomes.success, 1);
  assert.deepEqual(feedbackSummary.environments, [
    { environment: 'production', report_count: 3, distinct_reporters: 3 },
  ]);
  assert.equal(feedbackSummary.recertification.posture, 'review_recommended');
  assert.ok(!JSON.stringify(feedbackSummary).includes(reporters[0]!.actor_ref));

  // Signed threat-intel advisory matches the artifact and awaits a human
  // decision in report mode.
  const advisoryDocument = {
    advisory_id: advisoryId,
    source: 'pack-security',
    severity: 'high' as const,
    summary: 'Trustability pack advisory fixture',
    published_at: '2026-12-01T00:00:00.000Z',
    references: ['https://example.test/pack-advisory'],
    affected: { artifact_sha256: [artifactSha] },
  };
  const advisorySignature = `base64:${signBytes(
    null,
    Buffer.from(canonicalJsonString(advisoryDocument), 'utf8'),
    advisoryKey.privateKey,
  ).toString('base64')}`;
  const ingestedAdvisory = await service.ingestAdvisory({
    mode: 'report',
    advisory: advisoryDocument,
    signer: 'pack-security',
    key_ref: advisoryKeyRef,
    algorithm: 'ed25519',
    signature: advisorySignature,
  });
  assert.equal(ingestedAdvisory.advisory.advisory_id, advisoryId);
  assert.equal(ingestedAdvisory.advisory.signature_valid, true);
  assert.equal(ingestedAdvisory.advisory.mode, 'report');
  assert.ok(
    ingestedAdvisory.advisory.matches.some(
      (match) =>
        match.publication_urn === skillVersionUrn &&
        match.outcome === 'reported' &&
        match.matched_by === 'artifact_sha256',
    ),
  );
  const advisoryList = await service.listAdvisories();
  assert.ok(advisoryList.advisories.some((record) => record.advisory_id === advisoryId));

  // Operator-current ontology declaration + drift + impact + recertification.
  const declaration = await service.declareOntologyCurrent({
    declaration_id: declarationId,
    action: 'declare',
    expected_current_declaration_sha256: null,
    rationale: 'Trustability pack current ontology successor.',
    ontology_version: currentOntologyVersion,
    declared_by: author,
    declared_by_type: 'operator',
    ontology_kind: 'skill_area',
  });
  assert.equal(declaration.created, true);
  assert.ok(declaration.auto_revalidation_job);
  assert.equal(declaration.auto_revalidation_job.created, true);
  const drift = await service.getOntologyDrift({ base_ontology_version: ontologyVersion });
  assert.equal(drift.status, 'compared');
  assert.equal(drift.target_source, 'current');
  assert.equal(drift.drift_detected, true);
  assert.deepEqual(drift.changes?.added_concepts, ['plan']);
  const impact = await service.getOntologyRecertificationImpact({
    ontology_kind: 'skill_area',
  });
  assert.equal(impact.advisory, true);
  assert.equal(impact.evaluated, true);
  const impactedSkill = impact.items.find((item) => item.publication_urn === skillVersionUrn);
  assert.ok(impactedSkill);
  assert.equal(impactedSkill.assessment, 'drift_detected');
  assert.equal(impactedSkill.certification_expires_at, '2020-01-01T00:00:00.000Z');
  const latestPublishedImpact = await service.getLatestPublishedOntologyImpact({
    ontology_kind: 'skill_area',
  });
  assert.equal(latestPublishedImpact.advisory, true);
  assert.equal(latestPublishedImpact.read_only, true);
  assert.equal(latestPublishedImpact.evaluated, true);
  assert.equal(latestPublishedImpact.status, 'complete');
  assert.equal(latestPublishedImpact.truncated, false);
  assert.equal(latestPublishedImpact.ontology_kind, 'skill_area');
  assert.equal(latestPublishedImpact.target_source, 'current');
  assert.equal(latestPublishedImpact.target_ontology?.ontology_version, currentOntologyVersion);
  assert.match(latestPublishedImpact.selection_sha256, /^[0-9a-f]{64}$/);
  const latestSkillItem = latestPublishedImpact.items.find(
    (item) => item.publication_urn === latestSkillVersionUrn,
  );
  assert.ok(latestSkillItem);
  assert.equal(latestSkillItem.assessment, 'drift_detected');
  assert.equal(latestSkillItem.bound_ontology_version, ontologyVersion);
  assert.equal(latestSkillItem.selection_basis, 'latest_strict_report_by_validated_at_then_artifact_urn');
  assert.equal(latestSkillItem.candidate_reports, 3);
  assert.equal(latestSkillItem.skipped_reports, 2);

  const queue = await service.getRecertificationQueue({ state: 'due', entity_type: 'skill' });
  const queueRow = queue.items.find((item) => item.publication_urn === skillVersionUrn);
  assert.ok(queueRow);
  assert.equal(queueRow.recertification_state, 'due');
  assert.equal(queueRow.usage_loads, 2);
  assert.equal(queueRow.usage_feedback_posture, 'review_recommended');
  assert.equal(queueRow.distinct_adverse_reporters_30d, 3);

  const attentionService = new AttentionInboxService(service);
  const attention = await attentionService.execute();
  assert.equal(attention.totals.unavailable_categories, 0);
  assert.ok(
    attention.items.some(
      (item) =>
        item.category === 'recertification' &&
        item.reason === 'reliability_review_recommended' &&
        item.subject === skillVersionUrn,
    ),
  );
  assert.ok(
    attention.items.some(
      (item) =>
        item.category === 'recertification' &&
        item.reason === 'recertification_due' &&
        item.subject === skillVersionUrn,
    ),
  );
  assert.ok(
    attention.items.some(
      (item) =>
        item.category === 'advisories' &&
        item.reason === 'advisory_action_required' &&
        item.subject === advisoryId,
    ),
  );
  const attentionRecertification = await attentionService.execute({
    category: 'recertification',
    severity: 'warning',
  });
  assert.deepEqual(
    attentionRecertification.categories.map((category) => category.category),
    ['recertification'],
  );
  assert.ok(attentionRecertification.items.length >= 2);

  const governanceLog = await service.getGovernanceLogState();
  assert.ok(governanceLog.tree_size > 0);

  const autoRecertifyJob = await service.createAutoRecertifyJob({
    author: 'pack-scheduler',
  });
  assert.equal(autoRecertifyJob.created, true);
  assert.equal(autoRecertifyJob.value.properties['origin'], 'auto_recertify');
  assert.equal(autoRecertifyJob.value.properties['scope'], 'auto_recertify');
  assert.match(String(autoRecertifyJob.value.properties['renewal_policy_snapshot_sha256'] ?? ''), /^[0-9a-f]{64}$/);
  const autoRecertifyJobId = String(autoRecertifyJob.value.properties['job_id']);

  const verifyAutoRecertifyDrain = async (registry: RegistryService) => {
    const drain = await registry.drainPlannedAutoRecertifyJobs({ author: 'pack-scheduler' });
    assert.equal(drain.planned_auto_count, 1);
    assert.equal(drain.eligible_count, 1);
    assert.equal(drain.completed_count, 1);
    assert.equal(drain.failed_count, 0);
    assert.equal(drain.results[0]?.outcome, 'completed');
    const job = await registry.getRevalidationJob({ job_id: autoRecertifyJobId });
    assert.equal(job?.properties['status'], 'completed');
    assert.equal(job?.properties['execution_mode'], 'recertify');
    assert.equal(job?.properties['passed_count'], 1);
    const renewed = await registry.getSkillVersion({ skill_key: skillKey, version });
    assert.ok(renewed);
    assert.equal(renewed.skill_version.properties['lifecycle_status'], 'certified');
    assert.equal(renewed.skill_version.properties['revalidation_status'], 'passed');
    assert.equal(renewed.skill_version.properties['certification_expires_at'], undefined);
    assert.notEqual(
      renewed.skill_version.properties['certified_at'],
      certified.result.skill_version.properties['certified_at'],
    );
  };

  if (options.reopen) {
    const reopenedGraph = await options.reopen();
    const reopened = buildService(reopenedGraph);

    const reopenedOntology = await reopened.getOntologyPackage({
      ontology_version: currentOntologyVersion,
    });
    assert.ok(reopenedOntology);
    assert.equal(reopenedOntology.supersedes_ontology_version, ontologyVersion);
    const reopenedCurrent = await reopened.listOntologyCurrentDeclarations();
    const skillAreaCurrent = reopenedCurrent.ontology_current.find(
      (entry) => entry.ontology_kind === 'skill_area',
    );
    assert.ok(skillAreaCurrent);
    assert.equal(skillAreaCurrent.status, 'declared');
    assert.equal(
      skillAreaCurrent.current_declaration?.declaration_sha256,
      declaration.declaration.declaration_sha256,
    );
    const reopenedDrift = await reopened.getOntologyDrift({
      base_ontology_version: ontologyVersion,
    });
    assert.equal(reopenedDrift.drift_detected, true);
    assert.deepEqual(reopenedDrift.changes?.added_concepts, ['plan']);
    const reopenedLatestImpact = await reopened.getLatestPublishedOntologyImpact({
      ontology_kind: 'skill_area',
    });
    assert.equal(reopenedLatestImpact.status, 'complete');
    assert.equal(reopenedLatestImpact.selection_sha256, latestPublishedImpact.selection_sha256);
    const reopenedLatestItem = reopenedLatestImpact.items.find(
      (item) => item.publication_urn === latestSkillVersionUrn,
    );
    assert.ok(reopenedLatestItem);
    assert.equal(reopenedLatestItem.assessment, 'drift_detected');

    const reopenedTerms = await reopened.listDeFactoTerms({ status: 'candidate' });
    assert.ok(reopenedTerms.terms.some((term) => term.term === deFactoTerm));
    const reopenedRuntimeCandidate = reopenedTerms.terms.find(
      (term) => term.term === runtimeDeFactoTerm,
    );
    assert.ok(reopenedRuntimeCandidate);
    assert.equal(reopenedRuntimeCandidate.origin, 'runtime_observation');
    assert.equal(reopenedRuntimeCandidate.runtime_observation_count, 1);
    const reopenedAnalysis = await reopened.analyzeDeFactoVocabulary({
      ontology_version: ontologyVersion,
    });
    assert.ok(
      reopenedAnalysis.candidates.some(
        (candidate) => candidate.term === deFactoTerm && candidate.occurrences >= 1,
      ),
    );
    const reopenedTerm = reopenedAnalysis.candidates.find(
      (candidate) => candidate.term === runtimeDeFactoTerm,
    );
    assert.ok(reopenedTerm);
    assert.equal(reopenedTerm.origin, 'runtime_observation');
    assert.equal(reopenedTerm.runtime_observations, 1);
    assert.equal(reopenedAnalysis.runtime_observations.total_observations, 2);
    assert.equal(reopenedAnalysis.runtime_observations.distinct_principals, '1');
    assert.ok(
      reopenedAnalysis.candidates.some((candidate) => candidate.term === 'telemetry'),
    );

    const reopenedUsage = await reopened.getUsageSignal({ publication_urn: skillVersionUrn });
    assert.ok(reopenedUsage);
    assert.equal(reopenedUsage.load_count, 2);
    assert.equal(reopenedUsage.verify_failure_count, 1);
    const reopenedArtifactUsage = await reopened.getUsageSignal({
      artifact_sha256: artifactSha,
    });
    assert.ok(reopenedArtifactUsage);
    assert.equal(reopenedArtifactUsage.artifact_fetch_count, 1);

    const reopenedFeedback = await reopened.getUsageFeedbackSummary({
      publication_urn: skillVersionUrn,
      window_days: 30,
    });
    assert.ok(reopenedFeedback);
    assert.equal(reopenedFeedback.report_count, 4);
    assert.equal(reopenedFeedback.distinct_adverse_reporters, 3);
    assert.equal(reopenedFeedback.recertification.posture, 'review_recommended');
    assert.deepEqual(reopenedFeedback.environments, [
      { environment: 'production', report_count: 3, distinct_reporters: 3 },
    ]);

    const reopenedAdvisory = await reopened.getAdvisory({ advisory_id: advisoryId });
    assert.ok(reopenedAdvisory);
    assert.equal(reopenedAdvisory.advisory.signature_valid, true);
    assert.ok(
      reopenedAdvisory.advisory.matches.some(
        (match) => match.publication_urn === skillVersionUrn && match.outcome === 'reported',
      ),
    );

    const reopenedQueue = await reopened.getRecertificationQueue({
      state: 'due',
      entity_type: 'skill',
    });
    const reopenedQueueRow = reopenedQueue.items.find(
      (item) => item.publication_urn === skillVersionUrn,
    );
    assert.ok(reopenedQueueRow);
    assert.equal(reopenedQueueRow.recertification_state, 'due');
    assert.equal(reopenedQueueRow.usage_loads, 2);
    assert.equal(reopenedQueueRow.usage_feedback_posture, 'review_recommended');

    const reopenedAttention = await new AttentionInboxService(reopened).execute();
    assert.equal(reopenedAttention.totals.unavailable_categories, 0);
    assert.ok(
      reopenedAttention.items.some(
        (item) =>
          item.category === 'recertification' &&
          item.reason === 'reliability_review_recommended' &&
          item.subject === skillVersionUrn,
      ),
    );
    assert.ok(
      reopenedAttention.items.some(
        (item) =>
          item.category === 'advisories' &&
          item.reason === 'advisory_action_required' &&
          item.subject === advisoryId,
      ),
    );
    const reopenedLog = await reopened.getGovernanceLogState();
    assert.equal(reopenedLog.tree_size, governanceLog.tree_size);
    assert.equal(reopenedLog.root_hash, governanceLog.root_hash);
    const reopenedAfPolicy = await reopened.getPolicyPackage({ policy_version: afPolicyVersion });
    assert.ok(reopenedAfPolicy);
    assert.equal(reopenedAfPolicy.shapes_format, 'shacl-turtle');
    assert.equal(reopenedAfPolicy.sha256, afPolicy.value.sha256);
    assert.ok(String(reopenedAfPolicy.shapes).includes('shnex:exists'));
    await verifyAutoRecertifyDrain(reopened);
  } else {
    await verifyAutoRecertifyDrain(service);
  }

  return {
    skill_key: skillKey,
    skill_version_urn: skillVersionUrn,
    artifact_sha256: artifactSha,
    ontology_version: ontologyVersion,
    current_ontology_version: currentOntologyVersion,
    policy_version: policyVersion,
    af_policy_version: afPolicyVersion,
    key_ref: keyRef,
    advisory_id: advisoryId,
    advisory_urn: ingestedAdvisory.advisory.advisory_urn,
    de_facto_term: deFactoTerm,
    feedback_posture: feedbackSummary.recertification.posture,
    feedback_report_count: feedbackSummary.report_count,
    feedback_distinct_reporters: feedbackSummary.distinct_reporters,
    recertification_state: queueRow.recertification_state,
    auto_recertify_job_id: autoRecertifyJobId,
    published_impact_selection_sha256: latestPublishedImpact.selection_sha256,
    attention_item_count: attention.items.length,
    governance_log_tree_size: governanceLog.tree_size,
  };
}
