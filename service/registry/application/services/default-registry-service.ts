import { createHash } from 'node:crypto';
import { createPublicKey, randomUUID } from 'node:crypto';

import { CasIntegrityError, type ArtifactStore, type GetArtifactResult } from '../../domain/signet/db/graph/freeform/registry/artifact-store.js';
import type { GraphNode, GraphStore } from '../../domain/signet/db/graph/freeform/registry/graph-store.js';
import {
  agentUrn,
  agentVersionUrn,
  artifactUrn,
  DEFACTO_OBSERVATION_STATE_URN,
  deFactoObservationTermUrn,
  deFactoTermUrn,
  harnessUrn,
  ontologyPackageVersionUrn,
  provAgentUrn,
  publicKeyUrn,
  revalidationJobUrn,
  skillUrn,
  skillVersionUrn,
  taskUrn,
  transparencyGossipEventUrn,
  transparencyLogUrn,
  transparencyWitnessUrn,
  usageFeedbackReportUrn,
  usageSignalUrn,
} from '../../domain/signet/db/graph/freeform/registry/urn.js';
import {
  DEDUPE_MAX_CANDIDATES,
  DEDUPE_SIMILARITY_THRESHOLD,
  scoreSemanticMatch,
  type OntologySearchContext,
} from './semantic-search.js';
import { computeFreshness, freshnessInputFromProperties } from './freshness.js';
import { readGraphSubgraph } from './graph-subgraph.js';
import { compareTrust, scoreTrust } from './trust-ranking.js';
import { RegistryCoreError } from '../errors/registry-core-error.js';
import {
  JCS_CANONICALIZATION_ALGORITHM,
  canonicalJsonString,
  canonicalizeWith,
  resolveCanonicalizationAlgorithm,
} from './canonical-json.js';
import {
  parseShapeDocument,
  type ShapeDocument,
  type ValidationDataGraph,
  type ValidationViolation,
} from './shacl-like-validator.js';
import {
  SHACL_VALIDATOR_ID,
  ShaclRuntimeRequiredError,
  resolveShaclEngine,
  resolveTurtleShapesEngine,
  turtleShapesRequireShaclRuntime,
  validatePublicationGraphWithShacl,
  validatePublicationGraphWithTurtleShapes,
} from './shacl-publication-validation.js';
import { createPyshaclRuntimeEngine } from './pyshacl-runtime-engine.js';
import type { ShaclExecutionPort } from './shacl-execution-port.js';
import { BUILTIN_GRAPH_SHAPE_SHA256, BUILTIN_GRAPH_SHAPE_TURTLE } from './builtin-graph-shape.js';
import {
  parsePolicyPackageEnvelope,
  type ParsedPolicyPackageEnvelope,
} from './policy-package-envelope.js';
import { TurtlePolicyError } from './shacl-turtle-policy.js';
import {
  isRecertificationRenewalWindowKey,
  parseRecertificationRenewalRule,
  type RecertificationRenewalRule,
} from './recertification-renewal-rule.js';
import { canonicalizeProvenance } from './provenance-export.js';
import {
  keyMatchesAlgorithm,
  normalizePem,
  verifyDetachedSignatureBytes,
} from './signature-verification.js';

export { verifyDetachedSignatureBytes };
import { canonicalizeOntologyDocument } from './ontology-projection.js';
import { OntologyCurrentDeclarations } from './ontology-current-declarations.js';
import {
  buildOntologyDriftReport,
  type OntologyDriftPackageSnapshot,
} from './ontology-drift.js';
import { OntologyRecertificationImpact } from './ontology-recertification-impact.js';
import { PublishedOntologyRecertificationImpact } from './published-ontology-recertification-impact.js';
import {
  loadPublishedValidationEvidence,
  readPublishedValidationReportIdentity,
} from './published-validation-evidence.js';
import {
  ontologyDocumentFromProjected,
  OwlOntologyError,
  owlReasoningProfileFromValue,
  parseOntologyEnvelopeDocument,
  parseOwlOntologyTurtle,
  parseOwlOntologyTurtleImports,
  type ParsedOntologyEnvelopeDocument,
  type ProjectedOwlOntology,
} from './owl-ontology.js';
import {
  ontologyProfileRank,
  ontologyProfileSupportsImportedIriResolution,
} from './ontology-profiles.js';
import { serializeOwlOntologyTurtle } from './owl-ontology-writer.js';
import {
  assertOntologySatisfiable,
  normalizeOntologyDocument,
  normalizedModelSha256,
  OntologyNormalizationError,
  ontologyHasV2Axioms,
  type NormalizedOntology,
} from './normalized-ontology.js';
import {
  buildGossipPeerAnnouncementMessage,
  GOSSIP_PEER_ANNOUNCEMENT_TYPE,
  gossipPeerAnnouncementStatus,
  normalizeGossipPeerLogId,
  normalizeGossipPeerSequence,
  normalizeGossipPeerTilesBaseUrl,
  normalizeGossipPeerValidityWindow,
  normalizeGossipPeerWitnessIds,
} from './gossip-peer-announcements.js';
import {
  normalizeTransparencyWitnessPolicy,
  WitnessPolicyError,
  witnessPolicyCanonicalString,
  witnessPolicyEnvelope,
} from './witness-policy.js';
import {
  formatOntologyImportRef,
  mergeImportedOntologyDocuments,
  ONTOLOGY_MAX_DIRECT_IMPORTS,
  ONTOLOGY_MAX_IMPORT_CLOSURE_PACKAGES,
  ONTOLOGY_MAX_IMPORT_DEPTH,
  OntologyImportMergeError,
  type OntologyImportRef,
} from './ontology-imports.js';
import {
  canonicalizeValidationReport,
  projectValidationReportToJsonLd,
  type ValidationReportLayer,
} from './validation-report-export.js';
import {
  parseOntologyDocument,
  validateCapabilityClaims,
  type OntologyDocument,
  type OntologyKind,
  type OntologyReasoningProfile,
} from './ontology-validator.js';
import { computeMerkleRoot, generateInclusionProof } from './merkle-log.js';
import { summarizeGovernanceTransparencyComparison } from './governance-transparency-comparison.js';
import { computeWitnessTrustScoring } from './witness-trust-scoring.js';
import { computeCanonicalRdf, projectPublicationGraphToNQuads } from './rdf-projection.js';
import { effectiveNamespaceId, isNamespaceId, namespaceIdOrDefault } from '../../domain/signet/db/graph/freeform/registry/namespaces.js';
import { verifyKeylessBundle, type KeylessTrustPolicy } from './keyless-verification.js';
import {
  keyHintForPublicKeyPem,
  noteKeyDataFromPem,
  noteKeyHashBytes,
  parseCheckpointNote,
  rfc6962LeafHashBytes,
  verifyNoteSignatureBytes,
  verifyRfc6962Inclusion,
  verifySignedNote,
} from './transparency-notes.js';
import {
  SemanticCompileError,
  compileMarkdownSkill,
  compileToolManifest,
  mapClaimsToOntology,
  normalizeConnectorRequirement,
} from './semantic-compiler.js';
import type { LlmValidationResult, LlmValidator } from './llm-validator.js';
import type { DefaultWebhookOutbox } from './webhook-delivery.js';
import {
  feedbackPosture,
  isFeedbackEligibleStatus,
  summarizeUsageFeedback,
  usageFeedbackAttention,
  validateFeedbackOccurredAt,
} from './usage-feedback.js';
import {
  DE_FACTO_OBSERVATION_MAX_DAILY_PRINCIPALS,
  DE_FACTO_OBSERVATION_MAX_LEDGER_ENTRIES,
  DE_FACTO_OBSERVATION_SCHEMA,
  DE_FACTO_OBSERVATION_TERM_SCHEMA,
  aggregateDeFactoObservationBuckets,
  deFactoObservationDay,
  deFactoObservationRequestKey,
  deFactoPrincipalBucket,
  emptyDeFactoSourceCounts,
  makeDeFactoObservationReceipt,
  mergeDeFactoObservationBuckets,
  normalizeDeFactoObservationBatch,
  parseDeFactoAnalysisFilters,
  parseDeFactoObservationState,
  pruneDeFactoObservationState,
  resolveDeFactoObservationLimits,
  totalObservedFromBuckets,
  type DeFactoObservationLedgerEntry,
  type DeFactoObservationLimits,
  type NormalizedDeFactoObservation,
} from './de-facto-observations.js';

class DeFactoObservationReplaySignal extends Error {
  constructor(readonly entry: DeFactoObservationLedgerEntry) {
    super('de facto observation request already recorded');
    this.name = 'DeFactoObservationReplaySignal';
  }
}
import type {
  CreateSkillDraftInput,
  CreateAgentDraftInput,
  CreateAgentInput,
  CreateResult,
  CreateSkillInput,
  ActiveReadPolicy,
  RegistryAgentDetails,
  RegistryAgentVersionDetails,
  RegistryArtifactDetails,
  RegistryArtifactBytes,
  RegistryArtifactReference,
  RegistryAttestationInput,
  RegistryAttestationRecord,
  RegistryDetachedSignatureInput,
  RegistryDetachedSignatureRecord,
  RegistryDetachedSignatureVerification,
  RegistryGovernanceInput,
  RegistryGraphSubgraphInput,
  RegistryGraphSubgraphOutput,
  RegistryLifecycleStatus,
  RegistryOperationKind,
  RegistryOperationResult,
  RegistryOntologyDriftReport,
  RegistryOntologyRecertificationImpact,
  RegistryPublicationVerification,
  RegistrySkillVersionDetails,
  RegistryService,
  OntologyCurrentTarget,
  OntologyDriftPackage,
  OntologyPackageFormat,
  RegistrySkillDetails,
  RegistrySkillRefInput,
  SkillVersionOperationInput,
  AgentVersionOperationInput,
  RegistryTaskDetails,
  PublishedValidationEvidence,
  PublishedValidationEvidenceReadCache,
  PublishedValidationReportIdentity,
} from '../ports/registry-service.js';

type OntologyPackageLineageEnvelope = {
  ontology_version: string;
  ontology_kind: 'registry_shape' | 'skill_area';
  ontology_format: OntologyPackageFormat;
  reasoning_profile: OntologyReasoningProfile;
  ontology: unknown;
  supersedes_ontology_version?: string;
};

type ResolvedSkillAreaOntology = {
  version: string | null;
  document: OntologyDocument | null;
  format: string | null;
  reasoning_profile: OntologyReasoningProfile | null;
  sha256: string | null;
  canonical_rdf_sha256: string | null;
  node_urn: string | null;
};

type ResolvedPolicyPackage = {
  policyVersion: string;
  parsed: ParsedPolicyPackageEnvelope;
  sha256: string;
  artifact_urn: string;
};

type RequiredOntologyResolution = ResolvedSkillAreaOntology & {
  policy: ResolvedPolicyPackage;
  policy_version: string;
  version: string;
  document: OntologyDocument;
  format: string;
  sha256: string;
  canonical_rdf_sha256: string;
  node_urn: string;
  artifact_urn: string;
};

type RequiredOntologyGateEvaluation = {
  applicable: boolean;
  satisfied: boolean;
  reason: string;
  error_code?: string;
  resolution?: RequiredOntologyResolution;
};

type TransparencyAppendIntentPublisher = {
  publishAppendIntent(input: {
    source_urn: string;
    source_type: 'publication_envelope' | 'governance_event';
    digest: string;
    digest_algorithm: string;
    content_type?: string;
    note?: string;
    payload?: Record<string, unknown>;
  }): Promise<import('../ports/registry-service.js').RegistryTransparencyAppendIntentRef>;
};

type LoadedOntologyImportPackage = {
  version: string;
  document: OntologyDocument;
  localClassIdByIri: Map<string, string>;
  localPropertyIdByIri: Map<string, string>;
  localIndividualIdByIri: Map<string, string>;
  classIdByIri: Map<string, string>;
  propertyIdByIri: Map<string, string>;
  individualIdByIri: Map<string, string>;
  dataPropertyIris: Set<string>;
};

type OntologyImportClosureContext = {
  rootKind: OntologyDocument['kind'];
  rootProfile: OntologyReasoningProfile;
  visiting: Set<string>;
  cache: Map<string, LoadedOntologyImportPackage>;
  documents: OntologyDocument[];
};

export class DefaultRegistryService implements RegistryService {
  private readonly ontologyCurrent: OntologyCurrentDeclarations;
  private readonly ontologyRecertificationImpact: OntologyRecertificationImpact;
  private readonly publishedOntologyImpact: PublishedOntologyRecertificationImpact;

  constructor(
    private readonly deps: {
      graph: GraphStore;
      cas: ArtifactStore;
      appendIntentPublisher?: TransparencyAppendIntentPublisher;
    transparencyReconciler?: {
      /** Legacy PEM checkpoint key (verified with the SPKI-derived hint). */
      public_key_pem?: string;
      /** Spec verifier key (`<name>+<hash8hex>+<base64>`); preferred when set. */
      note_verifier_key?: string;
      /** Companion log id (TRANSPARENCY_APPEND_LOG_ID); comparison needs it. */
      log_id?: string;
      fetchLogEntry(input: { log_id: string; entry_index: number }): Promise<Record<string, unknown>>;
      /** Companion log state (tree size + root); comparison needs it. */
      fetchLogState?(input: { log_id: string }): Promise<Record<string, unknown>>;
    };
      keyless?: KeylessTrustPolicy;
      llmValidator?: LlmValidator;
      /** Management-plane webhook outbox. Never initialized on an MCP read-plane path. */
      webhooks?: DefaultWebhookOutbox;
      /**
       * W3C SHACL execution engine for publication validation; defaults to
       * the in-process rdf-validate-shacl adapter. Injectable so tests can
       * pin a fake engine and deployments can swap engines without touching
       * validation orchestration.
       */
      shaclExecution?: ShaclExecutionPort;
      /**
       * Optional SHACL-AF runtime sidecar (service/shacl-runtime). Authored
       * policies that use SHACL-AF constructs (rules, SPARQL functions,
       * custom constraint components, bounded sh:expression node
       * expressions) require it and FAIL CLOSED without it — validation
       * never silently skips unexecuted semantics.
       */
      shaclRuntime?: { url: string; token?: string };
      /** Bounded runtime de facto observation feed limits. */
      deFactoObservations?: Partial<DeFactoObservationLimits>;
    },
  ) {
    this.ontologyCurrent = new OntologyCurrentDeclarations({
      graph: deps.graph,
      cas: deps.cas,
      resolvePackage: (ontology_version) => this.resolveOntologyCurrentTarget(ontology_version),
    });
    this.ontologyRecertificationImpact = new OntologyRecertificationImpact({
      graph: deps.graph,
      getCurrent: (ontology_kind) => this.ontologyCurrent.get(ontology_kind),
      resolvePackage: (ontology_version) => this.resolveOntologyPackageSnapshot(ontology_version),
      loadCertificationEvidence: (publication_urn, certification_ontology_version, lifecycle) =>
        this.loadExactOntologyCertificationEvidence(publication_urn, certification_ontology_version, lifecycle),
    });
    this.publishedOntologyImpact = new PublishedOntologyRecertificationImpact({
      graph: deps.graph,
      getCurrent: (ontology_kind) => this.ontologyCurrent.get(ontology_kind),
      resolvePackage: (ontology_version) => this.resolveOntologyPackageSnapshot(ontology_version),
      loadPublishedValidationEvidence: (publication_urn, report_urn, cache) =>
        this.loadPublishedValidationEvidence(publication_urn, report_urn, cache),
      getPublishedValidationEvidenceIdentity: (publication_urn, report_urn) =>
        this.getPublishedValidationEvidenceIdentity(publication_urn, report_urn),
    });
  }

  async getGraphSubgraph(
    input: RegistryGraphSubgraphInput,
  ): Promise<RegistryGraphSubgraphOutput | null> {
    return await readGraphSubgraph(this.deps.graph, input);
  }

  async listTrustedPublicKeys(input: {
    limit?: number;
    offset?: number;
  }): Promise<{ public_keys: import('../ports/registry-service.js').RegistryTrustedPublicKeySummary[] }> {
    const nodes = await this.deps.graph.listNodesByType('PUBLIC_KEY', {
      ...(typeof input.limit === 'number' ? { limit: input.limit } : {}),
      ...(typeof input.offset === 'number' ? { offset: input.offset } : {}),
    });
    return {
      public_keys: nodes.map((node) => ({
        key_urn: node.urn,
        key_ref: String(node.properties['key_ref'] ?? node.urn),
        algorithm: String(node.properties['algorithm'] ?? 'unknown'),
        ...(typeof node.properties['trust_status'] === 'string'
          ? { trust_status: node.properties['trust_status'] as string }
          : {}),
        ...(typeof node.properties['owner'] === 'string' ? { owner: node.properties['owner'] as string } : {}),
      })),
    };
  }

  async getTrustedPublicKey(input: { key_ref: string }): Promise<import('../ports/registry-service.js').RegistryTrustedPublicKey | null> {
    const node = await this.deps.graph.getNode(publicKeyUrn(input.key_ref));
    if (!node || node.entity_type !== 'PUBLIC_KEY') return null;
    const artifactEdges = await this.deps.graph.listEdgesFrom(node.urn, 'sg:definedBy');
    return {
      public_key: {
        urn: node.urn,
        properties: node.properties,
      },
      artifacts: artifactEdges.map((edge) => ({
        artifact_urn: edge.to_urn,
        ...(toOptionalStringProp('sha256', parseArtifactSha256(edge.to_urn))),
      })),
    };
  }

  private requireWebhooks(): DefaultWebhookOutbox {
    if (!this.deps.webhooks) {
      throw new RegistryCoreError('WEBHOOK_DELIVERY_DISABLED', 'Webhook delivery is not configured for this registry.');
    }
    return this.deps.webhooks;
  }

  async createWebhookSubscription(
    input: import('../ports/registry-service.js').RegistryWebhookSubscriptionInput & { author: string },
  ): Promise<import('../ports/registry-service.js').RegistryWebhookSubscription> {
    return await this.requireWebhooks().createSubscription(input);
  }

  async listWebhookSubscriptions(input?: {
    limit?: number;
    offset?: number;
  }): Promise<{ subscriptions: import('../ports/registry-service.js').RegistryWebhookSubscription[] }> {
    return await this.requireWebhooks().listSubscriptions(input);
  }

  async getWebhookSubscription(input: {
    subscription_id: string;
  }): Promise<import('../ports/registry-service.js').RegistryWebhookSubscription | null> {
    return await this.requireWebhooks().getSubscription(input.subscription_id);
  }

  async updateWebhookSubscription(input: {
    subscription_id: string;
    author: string;
    endpoint_url?: string;
    event_types?: string[];
    publication_urns?: string[];
    logical_keys?: string[];
    enabled?: boolean;
  }): Promise<import('../ports/registry-service.js').RegistryWebhookSubscription> {
    return await this.requireWebhooks().updateSubscription(input);
  }

  async listWebhookDeliveries(input: {
    subscription_id: string;
    limit?: number;
    offset?: number;
  }): Promise<{ deliveries: import('../ports/registry-service.js').RegistryWebhookDelivery[] }> {
    return await this.requireWebhooks().listDeliveries(input);
  }

  async replayWebhookDelivery(input: {
    delivery_urn: string;
    author: string;
  }): Promise<import('../ports/registry-service.js').RegistryWebhookDelivery> {
    return await this.requireWebhooks().replayDelivery(input);
  }

  async drainWebhookDeliveries(
    input?: { limit?: number },
  ): Promise<import('../ports/registry-service.js').RegistryWebhookDrainResult> {
    return await this.requireWebhooks().drain(input);
  }

  // Read-only trust-root rotation posture: every PUBLIC_KEY's status, window,
  // and chain links, plus the attention list (expiring/expired/revoked keys,
  // superseded keys whose successor is not live). Nothing is recorded.
  async getTrustRootPosture(input?: {
    expiring_within_days?: number;
  }): Promise<import('../ports/registry-service.js').RegistryTrustRootPosture> {
    const expiringWithinDays = Math.max(1, Math.min(365, input?.expiring_within_days ?? 30));
    const now = nowIso();
    const nowMs = Date.parse(now);
    const nodes = await this.deps.graph.listNodesByType('PUBLIC_KEY', {});
    const keys: import('../ports/registry-service.js').RegistryTrustRootPostureEntry[] = [];
    const byRef = new Map<string, (typeof nodes)[number]>();
    for (const node of nodes) {
      const keyRef = stringOrUndefined(node.properties['key_ref']);
      if (keyRef) byRef.set(keyRef, node);
    }
    for (const node of nodes) {
      const properties = node.properties;
      const keyRef = stringOrUndefined(properties['key_ref']) ?? node.urn;
      const validTo = stringOrUndefined(properties['valid_to']);
      const validToMs = validTo ? Date.parse(validTo) : NaN;
      const daysUntilExpiry = Number.isNaN(validToMs) ? null : Math.floor((validToMs - nowMs) / 86_400_000);
      const rotationEdges = await this.deps.graph.listEdgesFrom(node.urn, 'sg:hasRotationEvidence');
      const rotationEvidence = (
        await Promise.all(
          rotationEdges.map(async (edge) => {
            const artifactNode = await this.deps.graph.getNode(edge.to_urn);
            if (!artifactNode || artifactNode.entity_type !== 'ARTIFACT') return null;
            return {
              artifact_urn: artifactNode.urn,
              sha256: stringOrUndefined(artifactNode.properties['sha256']) ?? parseArtifactSha256(artifactNode.urn) ?? '',
              rotated_at: stringOrUndefined(artifactNode.properties['rotated_at']) ?? '',
            };
          }),
        )
      )
        .filter((value): value is { artifact_urn: string; sha256: string; rotated_at: string } => Boolean(value))
        .sort((left, right) => right.rotated_at.localeCompare(left.rotated_at));
      keys.push({
        key_ref: keyRef,
        key_urn: node.urn,
        algorithm: String(properties['algorithm'] ?? 'unknown'),
        trust_status: stringOrUndefined(properties['trust_status']) ?? 'unknown',
        ...(stringOrUndefined(properties['owner']) ? { owner: String(properties['owner']) } : {}),
        ...(stringOrUndefined(properties['valid_from']) ? { valid_from: String(properties['valid_from']) } : {}),
        ...(validTo ? { valid_to: validTo } : {}),
        days_until_expiry: daysUntilExpiry,
        ...(stringOrUndefined(properties['supersedes_key_ref'])
          ? { supersedes_key_ref: String(properties['supersedes_key_ref']) }
          : {}),
        ...(stringOrUndefined(properties['superseded_by_key_ref'])
          ? { superseded_by_key_ref: String(properties['superseded_by_key_ref']) }
          : {}),
        ...(stringOrUndefined(properties['superseded_at']) ? { superseded_at: String(properties['superseded_at']) } : {}),
        ...(stringOrUndefined(properties['revoked_at']) ? { revoked_at: String(properties['revoked_at']) } : {}),
        rotation_evidence: rotationEvidence,
      });
    }
    keys.sort((left, right) => left.key_ref.localeCompare(right.key_ref));
    const attention: import('../ports/registry-service.js').RegistryTrustRootPosture['attention'] = [];
    for (const key of keys) {
      if (key.trust_status === 'revoked') {
        attention.push({ key_ref: key.key_ref, reason: 'revoked', detail: `revoked at ${key.revoked_at ?? 'unknown'}` });
        continue;
      }
      if (key.trust_status === 'superseded') {
        const successor = key.superseded_by_key_ref ? byRef.get(key.superseded_by_key_ref) : undefined;
        const successorLive =
          successor &&
          stringOrUndefined(successor.properties['trust_status']) === 'trusted' &&
          isWithinTrustWindow(successor.properties, now);
        if (!successorLive) {
          attention.push({
            key_ref: key.key_ref,
            reason: 'superseded_without_successor',
            detail: key.superseded_by_key_ref
              ? `successor ${key.superseded_by_key_ref} is not a live trusted key`
              : 'superseded with no recorded successor',
          });
        }
        continue;
      }
      if (key.trust_status !== 'trusted') continue;
      if (key.days_until_expiry !== null && key.days_until_expiry < 0) {
        attention.push({
          key_ref: key.key_ref,
          reason: 'expired',
          detail: `valid_to ${key.valid_to} has passed; signatures attached inside the window still verify historically`,
        });
      } else if (key.days_until_expiry !== null && key.days_until_expiry <= expiringWithinDays) {
        attention.push({
          key_ref: key.key_ref,
          reason: 'expiring_soon',
          detail: `expires in ${key.days_until_expiry} day(s) (${key.valid_to}); register a successor with supersedes_key_ref`,
        });
      }
    }
    return { evaluated_at: now, expiring_within_days: expiringWithinDays, keys, attention };
  }

  async revokeTrustedPublicKey(input: import('../ports/registry-service.js').RevokeTrustedPublicKeyInput) {
    const existing = await this.getTrustedPublicKey({ key_ref: input.key_ref });
    if (!existing) {
      throw new RegistryCoreError('PUBLIC_KEY_NOT_FOUND', 'Trusted public key not found.');
    }
    const properties = existing.public_key.properties;
    if (stringOrUndefined(properties['trust_status']) === 'revoked') {
      return existing;
    }
    await this.deps.graph.upsertNode({
      urn: existing.public_key.urn,
      entity_type: 'PUBLIC_KEY',
      properties: {
        ...properties,
        trust_status: 'revoked',
        revoked_at: nowIso(),
        revoked_by: input.author,
        ...(input.reason ? { revoked_reason: input.reason } : {}),
      },
    });
    const updated = await this.getTrustedPublicKey({ key_ref: input.key_ref });
    if (!updated) {
      throw new RegistryCoreError('PUBLIC_KEY_NOT_FOUND', 'Trusted public key not found after revoke.');
    }
    return updated;
  }

  async createPolicyPackage(
    input: import('../ports/registry-service.js').CreatePolicyPackageInput,
  ): Promise<CreateResult<import('../ports/registry-service.js').RegistryPolicyPackageDetails>> {
    const gateInputs = {
      require_human_review: input.require_human_review,
      require_validation: input.require_validation,
      require_signature: input.require_signature,
      require_trusted_publisher: input.require_trusted_publisher,
      require_build_provenance: input.require_build_provenance,
      require_sbom: input.require_sbom,
      require_pqc_signature: input.require_pqc_signature,
      required_ontology_version: input.required_ontology_version,
    };
    const gateProvided = Object.values(gateInputs).some((value) => value !== undefined);
    if (gateProvided && input.shapes_format !== 'shacl-turtle') {
      throw new RegistryCoreError(
        'POLICY_PACKAGE_INVALID',
        'Policy lifecycle gates belong inside the shapes document for legacy JSON policies; top-level gates are only accepted with shapes_format "shacl-turtle".',
      );
    }

    let envelope: Record<string, unknown>;
    let requiredOntologyVersion: string | undefined;
    try {
      const parsed = parsePolicyPackageEnvelope({
        ...(input.shapes_format ? { shapes_format: input.shapes_format } : {}),
        shapes: input.shapes,
        ...(input.shapes_format === 'shacl-turtle'
          ? Object.fromEntries(Object.entries(gateInputs).filter(([, value]) => value !== undefined))
          : {}),
        ...(input.reclamation_approval !== undefined
          ? { reclamation_approval: input.reclamation_approval }
          : {}),
        ...(input.recertification_renewal !== undefined
          ? { recertification_renewal: input.recertification_renewal }
          : {}),
      });
      requiredOntologyVersion = parsed.gates.required_ontology_version;
      envelope =
        parsed.shapes_format === 'shacl-turtle'
          ? {
              policy_version: input.policy_version,
              shapes_format: 'shacl-turtle',
              shapes: parsed.shapes,
              ...parsed.gates,
              ...(parsed.reclamation_approval
                ? { reclamation_approval: parsed.reclamation_approval }
                : {}),
              ...(parsed.recertification_renewal
                ? { recertification_renewal: parsed.recertification_renewal }
                : {}),
            }
          : {
              policy_version: input.policy_version,
              shapes: parsed.document,
              ...(parsed.reclamation_approval
                ? { reclamation_approval: parsed.reclamation_approval }
                : {}),
              ...(parsed.recertification_renewal
                ? { recertification_renewal: parsed.recertification_renewal }
                : {}),
            };
    } catch (err) {
      const errorCode =
        err instanceof TurtlePolicyError && err.code ? err.code : 'POLICY_PACKAGE_INVALID';
      throw new RegistryCoreError(
        errorCode,
        err instanceof Error ? err.message : 'Policy package shapes are invalid.',
      );
    }

    const content = canonicalJsonString(envelope);
    const artifact = await this.deps.cas.put({
      bytes: Buffer.from(content, 'utf8'),
      media_type: 'application/json',
      original_path: `policy-packages/${sanitizePathSegment(input.policy_version)}.json`,
    });

    const existing = await this.findPolicyPackageNode(input.policy_version);
    if (existing) {
      if (stringOrUndefined(existing.properties['sha256']) === artifact.sha256) {
        if (requiredOntologyVersion && existing.properties['required_ontology_version'] !== requiredOntologyVersion) {
          await this.deps.graph.upsertNode({
            urn: existing.urn,
            entity_type: existing.entity_type,
            properties: { ...existing.properties, required_ontology_version: requiredOntologyVersion },
          });
        }
        return { value: await this.toPolicyPackageDetails(existing), created: false };
      }
      throw new RegistryCoreError(
        'POLICY_PACKAGE_CONFLICT',
        `Policy package already exists with different shapes: ${input.policy_version}`,
      );
    }

    const artifactNodeUrn = artifactUrn(artifact.sha256);
    await this.deps.graph.upsertNode({
      urn: artifactNodeUrn,
      entity_type: 'ARTIFACT',
      properties: {
        sha256: artifact.sha256,
        size_bytes: artifact.size_bytes,
        media_type: artifact.media_type,
        original_path: artifact.original_path,
        governance_role: 'policy_package',
        policy_version: input.policy_version,
        created_by: input.author,
        created_at: nowIso(),
        ...(input.description ? { description: input.description } : {}),
        // Keep the security-sensitive gate expectation outside the CAS payload
        // so corruption cannot silently turn a gated policy into a free one.
        ...(requiredOntologyVersion
          ? { required_ontology_version: requiredOntologyVersion }
          : {}),
      },
    });
    const node = await this.deps.graph.getNode(artifactNodeUrn);
    if (!node) {
      throw new RegistryCoreError('POLICY_PACKAGE_CREATE_FAILED', 'Failed to create policy package.');
    }
    return { value: await this.toPolicyPackageDetails(node), created: true };
  }

  async listPolicyPackages(): Promise<{ policy_packages: import('../ports/registry-service.js').RegistryPolicyPackageDetails[] }> {
    const nodes = await this.deps.graph.listNodesByType('ARTIFACT');
    const packages = [];
    for (const node of nodes) {
      if (node.properties['governance_role'] !== 'policy_package') continue;
      if (!stringOrUndefined(node.properties['policy_version'])) continue;
      packages.push(await this.toPolicyPackageDetails(node));
    }
    packages.sort((left, right) => left.policy_version.localeCompare(right.policy_version));
    return { policy_packages: packages };
  }

  async getPolicyPackage(input: { policy_version: string }): Promise<import('../ports/registry-service.js').RegistryPolicyPackageDetails | null> {
    const node = await this.findPolicyPackageNode(input.policy_version);
    return node ? await this.toPolicyPackageDetails(node) : null;
  }

  // Policy dry-run (build plan 3.3b): execute a registered policy package
  // against selected publication versions and return standard verdicts with
  // ZERO lifecycle side effects — no reports, artifacts, tasks, events, or
  // node writes. The execution path is the exact one validation uses
  // (sharedPolicyPackageForDataset), minus all recording.
  async simulatePolicyPackage(input: {
    policy_version: string;
    publication_urns: string[];
  }): Promise<import('../ports/registry-service.js').RegistryPolicySimulation> {
    const policyNode = await this.findPolicyPackageNode(input.policy_version);
    if (!policyNode) {
      throw new RegistryCoreError('POLICY_PACKAGE_NOT_FOUND', `Policy package not found: ${input.policy_version}`);
    }
    const targets: Array<import('../ports/registry-service.js').RegistryPolicySimulationTarget> = [];
    for (const urn of input.publication_urns) {
      const parsed = parseSimulationTarget(urn);
      if (!parsed) {
        targets.push({
          publication_urn: urn,
          found: false,
          conforms: false,
          failures: ['INVALID_PUBLICATION_URN'],
          violations: [],
        });
        continue;
      }
      const node = await this.deps.graph.getNode(urn);
      if (!node || node.entity_type !== parsed.entity_type) {
        targets.push({
          publication_urn: urn,
          entity_type: parsed.entity_type,
          logical_key: parsed.logical_key,
          version: parsed.version,
          found: false,
          conforms: false,
          failures: ['PUBLICATION_NOT_FOUND'],
          violations: [],
        });
        continue;
      }
      const { dataGraph } = await this.buildValidationDataGraph({
        entity_type: parsed.entity_type,
        version_urn: urn,
        properties: node.properties,
      });
      const run = await this.executePolicyPackageForDataset({
        policyVersion: input.policy_version,
        versionUrn: urn,
        dataGraph,
      });
      const failures = run.violations
        .filter((violation) => violation.severity === 'Violation')
        .map((violation) => violation.message);
      targets.push({
        publication_urn: urn,
        entity_type: parsed.entity_type,
        logical_key: parsed.logical_key,
        version: parsed.version,
        found: true,
        conforms: failures.length === 0,
        failures,
        violations: run.violations,
        policy: {
          resolved: run.resolved,
          ...(run.shapesFormat ? { shapes_format: run.shapesFormat } : {}),
          ...(run.shapesSha256 ? { shapes_sha256: run.shapesSha256 } : {}),
          ...(run.engineId ? { engine: run.engineId } : {}),
        },
      });
    }
    return {
      policy_version: input.policy_version,
      policy_package_sha256: stringOrUndefined(policyNode.properties['sha256']) ?? null,
      conforms: targets.every((target) => target.found && target.conforms),
      targets,
    };
  }

  private async findPolicyPackageNode(policyVersion: string) {
    const nodes = await this.deps.graph.listNodesByType('ARTIFACT');
    return (
      nodes.find(
        (node) =>
          node.properties['governance_role'] === 'policy_package' &&
          node.properties['policy_version'] === policyVersion,
      ) ?? null
    );
  }

  private async toPolicyPackageDetails(
    node: { urn: string; properties: Record<string, unknown> },
  ): Promise<import('../ports/registry-service.js').RegistryPolicyPackageDetails> {
    const sha256 = stringOrUndefined(node.properties['sha256']) ?? parseArtifactSha256(node.urn) ?? '';
    let shapes: unknown = null;
    let shapes_format: import('../ports/registry-service.js').PolicyShapesFormat = 'legacy-json-v1';
    let gates: import('../ports/registry-service.js').RegistryPolicyPackageGates | null = null;
    let reclamation_approval:
      | import('../ports/registry-service.js').RegistryPolicyReclamationApprovalRule
      | null = null;
    let recertification_renewal:
      | import('../ports/registry-service.js').RegistryPolicyRecertificationRenewal
      | null = null;
    const stored = await this.deps.cas.getBySha256(sha256);
    if (stored) {
      try {
        const parsed = parsePolicyPackageEnvelope(
          JSON.parse(new TextDecoder('utf-8', { fatal: false }).decode(stored.bytes)),
        );
        shapes_format = parsed.shapes_format;
        shapes = parsed.shapes;
        if (stored.digest_verified) {
          gates = {
            require_human_review: parsed.gates.require_human_review === true,
            require_validation: parsed.gates.require_validation === true,
            require_signature: parsed.gates.require_signature === true,
            require_trusted_publisher: parsed.gates.require_trusted_publisher === true,
            require_build_provenance: parsed.gates.require_build_provenance === true,
            require_sbom: parsed.gates.require_sbom === true,
            require_pqc_signature: parsed.gates.require_pqc_signature === true,
            required_ontology_version: parsed.gates.required_ontology_version ?? null,
          };
          if (parsed.reclamation_approval) {
            reclamation_approval = {
              quorum: parsed.reclamation_approval.quorum,
              require_signed_approvals:
                parsed.reclamation_approval.require_signed_approvals,
              ...(parsed.reclamation_approval.allowed_approver_key_refs
                ? {
                    allowed_approver_key_refs:
                      parsed.reclamation_approval.allowed_approver_key_refs,
                  }
                : {}),
            };
          }
          if (parsed.recertification_renewal) {
            recertification_renewal = parsed.recertification_renewal;
          }
        }
      } catch {
        shapes = null;
        gates = null;
      }
    }
    return {
      artifact_urn: node.urn,
      sha256,
      policy_version: stringOrUndefined(node.properties['policy_version']) ?? '',
      created_by: stringOrUndefined(node.properties['created_by']) ?? '',
      created_at: stringOrUndefined(node.properties['created_at']) ?? '',
      ...(stringOrUndefined(node.properties['description'])
        ? { description: String(node.properties['description']) }
        : {}),
      shapes_format,
      shapes,
      gates,
      reclamation_approval,
      recertification_renewal,
    };
  }

  async createOntologyPackage(
    input: import('../ports/registry-service.js').CreateOntologyPackageInput,
  ): Promise<CreateResult<import('../ports/registry-service.js').RegistryOntologyPackageDetails>> {
    if (
      typeof input.supersedes_ontology_version !== 'undefined' &&
      (typeof input.supersedes_ontology_version !== 'string' ||
        input.supersedes_ontology_version.length < 1 ||
        input.supersedes_ontology_version.length > 200)
    ) {
      throw new RegistryCoreError(
        'ONTOLOGY_PACKAGE_INVALID',
        'supersedes_ontology_version must be a string between 1 and 200 characters.',
      );
    }
    if (input.supersedes_ontology_version === input.ontology_version) {
      throw new RegistryCoreError(
        'ONTOLOGY_PACKAGE_INVALID',
        'An ontology package cannot supersede itself.',
      );
    }

    let document: OntologyDocument;
    let envelope: Record<string, unknown>;
    let preResolvedEffectiveDocument: OntologyDocument | null = null;
    if (input.ontology_format === 'owl-turtle') {
      if (!input.ontology_kind) {
        throw new RegistryCoreError(
          'ONTOLOGY_PACKAGE_INVALID',
          'ontology_kind is required for owl-turtle ontologies (the registry kind is envelope metadata in this format).',
        );
      }
      if (typeof input.ontology !== 'string' || input.ontology.length === 0) {
        throw new RegistryCoreError(
          'ONTOLOGY_PACKAGE_INVALID',
          'ontology must be a Turtle string when ontology_format is "owl-turtle".',
        );
      }
      let profile: OntologyReasoningProfile;
      try {
        profile = owlReasoningProfileFromValue(input.reasoning_profile);
        const resolved = await this.resolveOntologyEnvelopeWithResolution({
          envelope: {
            ontology_format: 'owl-turtle',
            ontology_kind: input.ontology_kind,
            reasoning_profile: profile,
            ontology: input.ontology,
          },
          selfVersion: input.ontology_version,
          resolveImports: true,
        });
        document = resolved.parsedEnvelope.document;
        preResolvedEffectiveDocument = resolved.effectiveDocument;
      } catch (err) {
        if (err instanceof RegistryCoreError) throw err;
        throw new RegistryCoreError(
          'ONTOLOGY_PACKAGE_INVALID',
          err instanceof Error ? err.message : 'Ontology package document is invalid.',
        );
      }
      envelope = {
        ontology_version: input.ontology_version,
        ontology_format: 'owl-turtle',
        ontology_kind: input.ontology_kind,
        ...(profile !== 'signet-owl-profile-v1' ? { reasoning_profile: profile } : {}),
        ...(input.supersedes_ontology_version
          ? { supersedes_ontology_version: input.supersedes_ontology_version }
          : {}),
        ontology: input.ontology,
      };
    } else {
      if (input.ontology_kind !== undefined) {
        throw new RegistryCoreError(
          'ONTOLOGY_PACKAGE_INVALID',
          'ontology_kind is only accepted with ontology_format "owl-turtle"; legacy JSON documents carry the kind inside the document.',
        );
      }
      if (input.reasoning_profile !== undefined) {
        throw new RegistryCoreError(
          'ONTOLOGY_PACKAGE_INVALID',
          'reasoning_profile is only accepted with ontology_format "owl-turtle"; legacy JSON documents carry reasoning_profile inside the document.',
        );
      }
      try {
        document = parseOntologyDocument(input.ontology);
      } catch (err) {
        throw new RegistryCoreError(
          'ONTOLOGY_PACKAGE_INVALID',
          err instanceof Error ? err.message : 'Ontology package document is invalid.',
        );
      }
      // Absent lineage preserves the historical envelope bytes exactly.
      envelope = {
        ontology_version: input.ontology_version,
        ...(input.supersedes_ontology_version
          ? { supersedes_ontology_version: input.supersedes_ontology_version }
          : {}),
        ontology: document,
      };
    }
    const ontologyFormat: OntologyPackageFormat =
      input.ontology_format === 'owl-turtle' ? 'owl-turtle' : 'legacy-json-v1';
    const reasoningProfile: OntologyReasoningProfile =
      document.reasoning_profile ?? 'signet-owl-profile-v1';
    let effectiveDocument: OntologyDocument;
    try {
      effectiveDocument =
        preResolvedEffectiveDocument ??
        (await this.resolveEffectiveOntologyDocument({
          document,
          selfVersion: input.ontology_version,
        }));
    } catch (err) {
      if (err instanceof RegistryCoreError) throw err;
      throw new RegistryCoreError(
        'ONTOLOGY_PACKAGE_INVALID',
        err instanceof Error ? err.message : 'Ontology package imports could not be resolved.',
      );
    }
    try {
      assertOntologySatisfiable(effectiveDocument);
    } catch (err) {
      throw new RegistryCoreError(
        'ONTOLOGY_PACKAGE_INVALID',
        err instanceof Error ? err.message : 'Ontology package document is unsatisfiable.',
      );
    }

    const canonical = await canonicalizeOntologyDocument(effectiveDocument);
    const content = canonicalJsonString(envelope);
    const contentSha256 = sha256Hex(Buffer.from(content, 'utf8'));
    const canonicalArtifact = {
      bytes: Buffer.from(canonical.nquads, 'utf8'),
      media_type: 'application/n-quads',
      original_path: `ontology-packages/${sanitizePathSegment(input.ontology_version)}.nq`,
    } as const;
    const envelopeArtifact = {
      bytes: Buffer.from(content, 'utf8'),
      media_type: 'application/json',
      original_path: `ontology-packages/${sanitizePathSegment(input.ontology_version)}.json`,
    } as const;

    let claimUrn: string;
    try {
      claimUrn = ontologyPackageVersionUrn(input.ontology_version);
    } catch {
      throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', 'ontology_version must be valid Unicode.');
    }
    const allocated = await this.deps.graph.getNode(claimUrn);
    if (allocated && allocated.entity_type !== 'ONTOLOGY_PACKAGE_VERSION') {
      throw new RegistryCoreError('ONTOLOGY_PACKAGE_CONFLICT', 'Ontology package version claim has the wrong entity type.');
    }
    const claim = allocated?.entity_type === 'ONTOLOGY_PACKAGE_VERSION' ? allocated : null;
    const existing = claim
      ? this.ontologyArtifactNodeFromClaim(claim)
      : await this.findOntologyPackageNode(input.ontology_version);
    if (claim && !existing) {
      throw new RegistryCoreError('ONTOLOGY_PACKAGE_CONFLICT', 'Ontology package allocation claim has an invalid identity.');
    }
    const validationInput = {
      ontology_version: input.ontology_version,
      ontology_kind: document.kind,
      ontology_format: ontologyFormat,
      reasoning_profile: reasoningProfile,
      canonical_rdf_sha256: canonical.sha256,
      supersedes_ontology_version: input.supersedes_ontology_version,
    };
    if (allocated || existing) {
      const existingSha = claim
        ? stringOrUndefined(claim.properties['sha256'])
        : stringOrUndefined(existing?.properties['sha256']);
      if (existingSha !== contentSha256 || existing!.urn !== artifactUrn(contentSha256)) {
        throw new RegistryCoreError(
          'ONTOLOGY_PACKAGE_CONFLICT',
          `Ontology package already exists with different content, lineage, or identity: ${input.ontology_version}`,
        );
      }

      const predecessor = await this.resolveOntologyLineagePredecessor(validationInput);
      if (!claim) {
        // Migrate an unclaimed historical artifact only after every identity,
        // envelope, predecessor, and edge has passed preflight. First-writer
        // metadata remains authoritative and its envelope bytes stay unchanged.
        await this.validateOntologyPackageClaim({
          urn: claimUrn,
          entity_type: 'ONTOLOGY_PACKAGE_VERSION',
          properties: {
            ontology_version: input.ontology_version,
            artifact_urn: existing!.urn,
            sha256: contentSha256,
            size_bytes: Buffer.byteLength(content, 'utf8'),
            media_type: 'application/json',
            original_path: `ontology-packages/${sanitizePathSegment(input.ontology_version)}.json`,
            ontology_kind: document.kind,
            ontology_format: ontologyFormat,
            canonical_rdf_sha256: canonical.sha256,
            created_by: stringOrUndefined(existing!.properties['created_by']) ?? input.author,
            created_at: stringOrUndefined(existing!.properties['created_at']) ?? nowIso(),
            ...(stringOrUndefined(existing!.properties['description'])
              ? { description: String(existing!.properties['description']) }
              : {}),
            ...(predecessor
              ? {
                  supersedes_ontology_version: predecessor.version,
                  supersedes_ontology_artifact_urn: predecessor.artifact_urn,
                  supersedes_ontology_sha256: predecessor.sha256,
                }
              : {}),
          },
        }, validationInput, { allowMissingEnvelope: true });
      } else {
        await this.validateOntologyPackageClaim(claim, validationInput, { allowMissingEnvelope: true });
      }

      // Exact replay repairs CAS/materialization only after preflight has
      // established that doing so cannot conceal conflicting graph state.
      await this.deps.cas.put(canonicalArtifact);
      const artifact = await this.deps.cas.put(envelopeArtifact);
      if (artifact.sha256 !== contentSha256) {
        throw new RegistryCoreError('ONTOLOGY_PACKAGE_CREATE_FAILED', 'Ontology package CAS returned an unexpected digest.');
      }
      if (!claim) {
        const allocation = await this.deps.graph.insertNodeIfAbsent({
          urn: claimUrn,
          entity_type: 'ONTOLOGY_PACKAGE_VERSION',
          properties: {
            ontology_version: input.ontology_version,
            artifact_urn: existing!.urn,
            sha256: artifact.sha256,
            size_bytes: artifact.size_bytes,
            ...(artifact.media_type ? { media_type: artifact.media_type } : {}),
            ...(artifact.original_path ? { original_path: artifact.original_path } : {}),
            ontology_kind: document.kind,
            ontology_format: ontologyFormat,
            canonical_rdf_sha256: canonical.sha256,
            created_by: stringOrUndefined(existing!.properties['created_by']) ?? input.author,
            created_at: stringOrUndefined(existing!.properties['created_at']) ?? nowIso(),
            ...(stringOrUndefined(existing!.properties['description'])
              ? { description: String(existing!.properties['description']) }
              : {}),
            ...(predecessor
              ? {
                  supersedes_ontology_version: predecessor.version,
                  supersedes_ontology_artifact_urn: predecessor.artifact_urn,
                  supersedes_ontology_sha256: predecessor.sha256,
                }
              : {}),
          },
        });
        if (
          allocation.node.urn !== claimUrn ||
          stringOrUndefined(allocation.node.properties['sha256']) !== contentSha256
        ) {
          throw new RegistryCoreError(
            'ONTOLOGY_PACKAGE_CONFLICT',
            `Ontology package allocation raced with different content: ${input.ontology_version}`,
          );
        }
        const node = await this.materializeOntologyPackageClaim(allocation.node);
        return { value: await this.toOntologyPackageDetails(node), created: false };
      }

      const node = await this.materializeOntologyPackageClaim(claim);
      return { value: await this.toOntologyPackageDetails(node), created: false };
    }

    const predecessor = await this.resolveOntologyLineagePredecessor(validationInput);
    const proposedClaim: GraphNode = {
      urn: claimUrn,
      entity_type: 'ONTOLOGY_PACKAGE_VERSION',
      properties: {
        ontology_version: input.ontology_version,
        artifact_urn: artifactUrn(contentSha256),
        sha256: contentSha256,
        size_bytes: Buffer.byteLength(content, 'utf8'),
        media_type: 'application/json',
        original_path: `ontology-packages/${sanitizePathSegment(input.ontology_version)}.json`,
        ontology_kind: document.kind,
        ontology_format: ontologyFormat,
        canonical_rdf_sha256: canonical.sha256,
        created_by: input.author,
        created_at: nowIso(),
        ...(input.description ? { description: input.description } : {}),
        ...(predecessor
          ? {
              supersedes_ontology_version: predecessor.version,
              supersedes_ontology_artifact_urn: predecessor.artifact_urn,
              supersedes_ontology_sha256: predecessor.sha256,
            }
          : {}),
      },
    };
    // Includes orphan/forged edges at the prospective artifact URN. No mutation
    // occurs until the entire proposed package passes preflight.
    await this.validateOntologyPackageClaim(proposedClaim, validationInput, { allowMissingEnvelope: true });

    // Allocate before CAS so a losing concurrent writer never writes its
    // alternate bytes. The claim remains internal until CAS and artifact
    // materialization complete; an exact retry repairs a crash in between.
    const allocation = await this.deps.graph.insertNodeIfAbsent(proposedClaim);
    if (stringOrUndefined(allocation.node.properties['sha256']) !== contentSha256) {
      throw new RegistryCoreError(
        'ONTOLOGY_PACKAGE_CONFLICT',
        `Ontology package allocation raced with different content: ${input.ontology_version}`,
      );
    }
    await this.deps.cas.put(canonicalArtifact);
    const artifact = await this.deps.cas.put(envelopeArtifact);
    if (artifact.sha256 !== contentSha256) {
      throw new RegistryCoreError('ONTOLOGY_PACKAGE_CREATE_FAILED', 'Ontology package CAS returned an unexpected digest.');
    }
    const node = await this.materializeOntologyPackageClaim(allocation.node);
    return { value: await this.toOntologyPackageDetails(node), created: allocation.created };
  }

  private ontologyArtifactNodeFromClaim(claim: GraphNode | null): GraphNode | null {
    if (
      !claim ||
      claim.entity_type !== 'ONTOLOGY_PACKAGE_VERSION' ||
      !stringOrUndefined(claim.properties['ontology_version']) ||
      !stringOrUndefined(claim.properties['sha256']) ||
      !stringOrUndefined(claim.properties['artifact_urn'])
    ) {
      return null;
    }
    const sha256 = String(claim.properties['sha256']);
    if (claim.properties['artifact_urn'] !== artifactUrn(sha256)) return null;
    return {
      urn: String(claim.properties['artifact_urn']),
      entity_type: 'ARTIFACT',
      properties: {
        ...claim.properties,
        governance_role: 'ontology_package',
      },
    };
  }

  private async resolveOntologyClaimArtifactNode(claim: GraphNode): Promise<GraphNode | null> {
    const node = this.ontologyArtifactNodeFromClaim(claim);
    if (!node) return null;
    const persisted = await this.deps.graph.getNode(node.urn);
    // A claim can briefly precede materialization after a crash. It is not
    // public package evidence until an exact retry has installed the artifact.
    if (!persisted) return null;
    const immutableKeys = [
      'sha256',
      'governance_role',
      'ontology_version',
      'ontology_kind',
      'ontology_format',
      'canonical_rdf_sha256',
      'supersedes_ontology_version',
      'supersedes_ontology_artifact_urn',
      'supersedes_ontology_sha256',
    ];
    if (
      persisted.entity_type !== 'ARTIFACT' ||
      immutableKeys.some((key) => persisted.properties[key] !== node.properties[key])
    ) {
      return null;
    }
    return persisted;
  }

  private async validateOntologyPackageClaim(
    claim: GraphNode,
    input: {
      ontology_version: string;
      ontology_kind: 'registry_shape' | 'skill_area';
      ontology_format: OntologyPackageFormat;
      reasoning_profile?: OntologyReasoningProfile;
      canonical_rdf_sha256: string;
      supersedes_ontology_version?: string | undefined;
    },
    options?: { allowMissingEnvelope?: boolean },
  ): Promise<GraphNode> {
    const node = this.ontologyArtifactNodeFromClaim(claim);
    if (
      !node ||
      claim.urn !== ontologyPackageVersionUrn(input.ontology_version) ||
      claim.properties['ontology_version'] !== input.ontology_version ||
      claim.properties['ontology_kind'] !== input.ontology_kind ||
      claim.properties['ontology_format'] !== input.ontology_format ||
      stringOrUndefined(claim.properties['canonical_rdf_sha256']) !== input.canonical_rdf_sha256 ||
      stringOrUndefined(claim.properties['supersedes_ontology_version']) !== input.supersedes_ontology_version
    ) {
      throw new RegistryCoreError('ONTOLOGY_PACKAGE_CONFLICT', 'Ontology package allocation claim is inconsistent.');
    }

    const predecessor = await this.resolveOntologyLineagePredecessor({
      ontology_version: input.ontology_version,
      ontology_kind: input.ontology_kind,
      ontology_format: input.ontology_format,
      supersedes_ontology_version: input.supersedes_ontology_version,
    });
    const predecessorUrn = stringOrUndefined(claim.properties['supersedes_ontology_artifact_urn']);
    const predecessorSha = stringOrUndefined(claim.properties['supersedes_ontology_sha256']);
    if (
      (!predecessor && (predecessorUrn || predecessorSha)) ||
      (predecessor &&
        (predecessorUrn !== predecessor.artifact_urn || predecessorSha !== predecessor.sha256))
    ) {
      throw new RegistryCoreError('ONTOLOGY_PACKAGE_CONFLICT', 'Ontology package predecessor identity is invalid.');
    }

    // An exact replay may repair a missing CAS object, but it must never
    // overwrite bytes that are present and disagree with their content address.
    const stored = await this.deps.cas.getBySha256(String(node.properties['sha256']));
    if (stored || !options?.allowMissingEnvelope) {
      const envelope = await this.readOntologyLineageEnvelope(node);
      if (
        envelope.ontology_version !== input.ontology_version ||
        envelope.ontology_kind !== input.ontology_kind ||
        envelope.ontology_format !== input.ontology_format ||
        (input.reasoning_profile !== undefined &&
          envelope.reasoning_profile !== input.reasoning_profile) ||
        envelope.supersedes_ontology_version !== input.supersedes_ontology_version
      ) {
        throw new RegistryCoreError('ONTOLOGY_PACKAGE_CONFLICT', 'Ontology package envelope disagrees with its allocation claim.');
      }
    }

    const persisted = await this.deps.graph.getNode(node.urn);
    if (persisted) {
      const requiredKeys = ['sha256', 'governance_role', 'ontology_version', 'ontology_kind'];
      const optionalKeys = [
        'canonical_rdf_sha256',
        'ontology_format',
        'supersedes_ontology_version',
        'supersedes_ontology_artifact_urn',
        'supersedes_ontology_sha256',
      ];
      if (
        persisted.entity_type !== 'ARTIFACT' ||
        requiredKeys.some((key) => persisted.properties[key] !== node.properties[key]) ||
        optionalKeys.some(
          (key) =>
            persisted.properties[key] !== undefined && persisted.properties[key] !== node.properties[key],
        )
      ) {
        throw new RegistryCoreError('ONTOLOGY_PACKAGE_CONFLICT', 'Ontology package artifact disagrees with its allocation claim.');
      }
    }

    const existingEdges = await this.deps.graph.listEdgesFrom(node.urn, 'sg:supersedesOntologyVersion');
    if (!predecessor) {
      if (existingEdges.length > 0) {
        throw new RegistryCoreError('ONTOLOGY_PACKAGE_CONFLICT', 'Ontology package already has different lineage.');
      }
    } else if (
      existingEdges.length !== 0 &&
      (existingEdges.length !== 1 ||
        existingEdges[0]!.to_urn !== predecessor.artifact_urn ||
        existingEdges[0]!.properties['supersedes_ontology_version'] !== predecessor.version ||
        existingEdges[0]!.properties['supersedes_ontology_sha256'] !== predecessor.sha256)
    ) {
      throw new RegistryCoreError('ONTOLOGY_PACKAGE_CONFLICT', 'Ontology package already has different lineage.');
    }
    return node;
  }

  private async materializeOntologyPackageClaim(claim: GraphNode): Promise<GraphNode> {
    // Validate every identity and edge before the first mutation. A rejected
    // replay must not leave a claim/artifact/edge combination that it cannot
    // subsequently repair.
    const node = await this.validateOntologyPackageClaim(claim, {
      ontology_version: String(claim.properties['ontology_version']),
      ontology_kind: claim.properties['ontology_kind'] as 'registry_shape' | 'skill_area',
      ontology_format: claim.properties['ontology_format'] as OntologyPackageFormat,
      canonical_rdf_sha256: String(claim.properties['canonical_rdf_sha256']),
      supersedes_ontology_version: stringOrUndefined(claim.properties['supersedes_ontology_version']),
    });
    await this.deps.graph.upsertNode(node);
    const predecessorVersion = stringOrUndefined(claim.properties['supersedes_ontology_version']);
    const predecessorUrn = stringOrUndefined(claim.properties['supersedes_ontology_artifact_urn']);
    const predecessorSha = stringOrUndefined(claim.properties['supersedes_ontology_sha256']);
    if (predecessorVersion) {
      await this.deps.graph.upsertEdge({
        from_urn: node.urn,
        to_urn: predecessorUrn!,
        predicate: 'sg:supersedesOntologyVersion',
        properties: {
          supersedes_ontology_version: predecessorVersion,
          supersedes_ontology_sha256: predecessorSha!,
        },
      });
    }
    const materialized = await this.deps.graph.getNode(node.urn);
    if (!materialized) {
      throw new RegistryCoreError('ONTOLOGY_PACKAGE_CREATE_FAILED', 'Failed to materialize ontology package.');
    }
    return materialized;
  }

  private async readOntologyLineageEnvelope(node: GraphNode): Promise<OntologyPackageLineageEnvelope> {
    const ontologyVersion = stringOrUndefined(node.properties['ontology_version']);
    const sha256 = stringOrUndefined(node.properties['sha256']);
    if (!ontologyVersion || !sha256 || node.urn !== artifactUrn(sha256)) {
      throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', 'Ontology package artifact identity is invalid.');
    }
    const stored = await this.deps.cas.getBySha256(sha256);
    if (!stored || !stored.digest_verified || stored.computed_sha256 !== sha256) {
      throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', `Ontology package ${ontologyVersion} has invalid CAS bytes.`);
    }
    let parsed: Record<string, unknown>;
    try {
      const decoded: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(stored.bytes));
      if (!decoded || typeof decoded !== 'object' || Array.isArray(decoded)) {
        throw new Error('Envelope is not an object.');
      }
      parsed = decoded as Record<string, unknown>;
    } catch {
      throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', `Ontology package ${ontologyVersion} has an invalid envelope.`);
    }
    if (parsed['ontology_version'] !== ontologyVersion) {
      throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', `Ontology package ${ontologyVersion} envelope version does not match.`);
    }
    const envelopeFormat = parsed['ontology_format'];
    if (envelopeFormat !== undefined && envelopeFormat !== 'legacy-json-v1' && envelopeFormat !== 'owl-turtle') {
      throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', `Ontology package ${ontologyVersion} has an invalid format.`);
    }
    const ontologyFormat: OntologyPackageFormat =
      envelopeFormat === 'owl-turtle' ? 'owl-turtle' : 'legacy-json-v1';
    let ontologyKind: 'registry_shape' | 'skill_area';
    let reasoningProfile: OntologyReasoningProfile;
    if (ontologyFormat === 'owl-turtle') {
      if (parsed['ontology_kind'] !== 'registry_shape' && parsed['ontology_kind'] !== 'skill_area') {
        throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', `Ontology package ${ontologyVersion} has an invalid kind.`);
      }
      ontologyKind = parsed['ontology_kind'];
      if (typeof parsed['ontology'] !== 'string') {
        throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', `Ontology package ${ontologyVersion} has invalid Turtle.`);
      }
      try {
        const declaredProfile = owlReasoningProfileFromValue(parsed['reasoning_profile']);
        if (ontologyProfileSupportsImportedIriResolution(declaredProfile)) {
          parseOwlOntologyTurtleImports(parsed['ontology'], {
            reasoning_profile: declaredProfile,
          });
          reasoningProfile = declaredProfile;
        } else {
          const parsedEnvelope = parseOntologyEnvelopeDocument(parsed, { kind: ontologyKind });
          reasoningProfile = parsedEnvelope.reasoning_profile;
        }
      } catch {
        throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', `Ontology package ${ontologyVersion} has invalid Turtle.`);
      }
    } else {
      try {
        const parsedEnvelope = parseOntologyEnvelopeDocument(parsed);
        ontologyKind = parsedEnvelope.document.kind;
        reasoningProfile = parsedEnvelope.reasoning_profile;
      } catch {
        throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', `Ontology package ${ontologyVersion} has an invalid document.`);
      }
    }
    const recordedFormat = stringOrUndefined(node.properties['ontology_format']);
    if (
      node.properties['ontology_kind'] !== ontologyKind ||
      (recordedFormat !== undefined && recordedFormat !== ontologyFormat)
    ) {
      throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', `Ontology package ${ontologyVersion} format or kind does not match.`);
    }
    const predecessor = parsed['supersedes_ontology_version'];
    if (predecessor !== undefined) {
      if (typeof predecessor !== 'string' || predecessor.length < 1 || predecessor.length > 200) {
        throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', `Ontology package ${ontologyVersion} has invalid lineage.`);
      }
      if (predecessor === ontologyVersion) {
        throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', `Ontology package ${ontologyVersion} supersedes itself.`);
      }
    }
    const recordedPredecessor = stringOrUndefined(node.properties['supersedes_ontology_version']);
    const recordedPredecessorUrn = stringOrUndefined(node.properties['supersedes_ontology_artifact_urn']);
    const recordedPredecessorSha = stringOrUndefined(node.properties['supersedes_ontology_sha256']);
    if (
      predecessor === undefined
        ? recordedPredecessor !== undefined || recordedPredecessorUrn !== undefined || recordedPredecessorSha !== undefined
        : recordedPredecessor !== undefined && recordedPredecessor !== predecessor
    ) {
      throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', `Ontology package ${ontologyVersion} lineage metadata disagrees with its envelope.`);
    }
    return {
      ontology_version: ontologyVersion,
      ontology_kind: ontologyKind,
      ontology_format: ontologyFormat,
      reasoning_profile: reasoningProfile,
      ontology: parsed['ontology'],
      ...(predecessor !== undefined ? { supersedes_ontology_version: predecessor } : {}),
    };
  }

  private async validateOntologyPackageOutgoingLineage(
    node: GraphNode,
    predecessor: { version: string; artifact_urn: string; sha256: string } | null,
  ): Promise<void> {
    const edges = await this.deps.graph.listEdgesFrom(node.urn, 'sg:supersedesOntologyVersion');
    const recordedVersion = stringOrUndefined(node.properties['supersedes_ontology_version']);
    const recordedUrn = stringOrUndefined(node.properties['supersedes_ontology_artifact_urn']);
    const recordedSha = stringOrUndefined(node.properties['supersedes_ontology_sha256']);
    if (!predecessor) {
      if (
        edges.length > 0 ||
        recordedVersion !== undefined ||
        recordedUrn !== undefined ||
        recordedSha !== undefined
      ) {
        throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', 'Ontology package has inconsistent lineage.');
      }
      return;
    }
    if (
      edges.length !== 1 ||
      edges[0]!.to_urn !== predecessor.artifact_urn ||
      edges[0]!.properties['supersedes_ontology_version'] !== predecessor.version ||
      edges[0]!.properties['supersedes_ontology_sha256'] !== predecessor.sha256 ||
      (recordedVersion !== undefined && recordedVersion !== predecessor.version) ||
      (recordedUrn !== undefined && recordedUrn !== predecessor.artifact_urn) ||
      (recordedSha !== undefined && recordedSha !== predecessor.sha256)
    ) {
      throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', 'Ontology package has inconsistent lineage.');
    }
  }

  private async resolveOntologyLineagePredecessor(input: {
    ontology_version: string;
    ontology_kind: 'registry_shape' | 'skill_area';
    ontology_format: OntologyPackageFormat;
    supersedes_ontology_version?: string | undefined;
  }): Promise<{ version: string; artifact_urn: string; sha256: string } | null> {
    if (!input.supersedes_ontology_version) return null;
    const predecessor = await this.findOntologyPackageNode(input.supersedes_ontology_version, {
      strictErrorCode: 'ONTOLOGY_PACKAGE_INVALID',
    });
    if (!predecessor) {
      throw new RegistryCoreError('ONTOLOGY_PACKAGE_NOT_FOUND', `Ontology package not found: ${input.supersedes_ontology_version}`);
    }
    const immediate = await this.readOntologyLineageEnvelope(predecessor);

    // The CAS envelope and graph edge are authoritative for every hop. Validate
    // the whole ancestor chain before allowing a successor to allocate storage.
    const visited = new Set<string>([input.ontology_version]);
    let current = immediate;
    let currentNode: GraphNode = predecessor;
    let legacyInChain = input.ontology_format === 'legacy-json-v1';
    while (true) {
      if (visited.has(current.ontology_version)) {
        throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', 'Ontology supersession lineage contains a cycle.');
      }
      visited.add(current.ontology_version);
      if (visited.size > 1000) {
        throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', 'Ontology supersession lineage is too deep.');
      }
      if (current.ontology_kind !== input.ontology_kind) {
        throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', 'Ontology lineage changes ontology_kind.');
      }
      if (current.ontology_format === 'legacy-json-v1') {
        legacyInChain = true;
      } else if (legacyInChain) {
        throw new RegistryCoreError(
          'ONTOLOGY_PACKAGE_INVALID',
          'Cannot downgrade an authored OWL ontology to a legacy JSON successor; authored class IRIs would be dropped.',
        );
      }
      if (!current.supersedes_ontology_version) {
        await this.validateOntologyPackageOutgoingLineage(currentNode, null);
        break;
      }
      const ancestor = await this.findOntologyPackageNode(current.supersedes_ontology_version, {
        strictErrorCode: 'ONTOLOGY_PACKAGE_INVALID',
      });
      if (!ancestor) {
        throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', 'Ontology supersession lineage has a missing ancestor.');
      }
      const ancestorEnvelope = await this.readOntologyLineageEnvelope(ancestor);
      const ancestorSha = stringOrUndefined(ancestor.properties['sha256']);
      if (!ancestorSha) {
        throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', 'Ontology supersession lineage has an invalid ancestor digest.');
      }
      await this.validateOntologyPackageOutgoingLineage(currentNode, {
        version: current.supersedes_ontology_version,
        artifact_urn: ancestor.urn,
        sha256: ancestorSha,
      });
      current = ancestorEnvelope;
      currentNode = ancestor;
    }
    const predecessorSha = stringOrUndefined(predecessor.properties['sha256']);
    if (!predecessorSha) {
      throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', 'Ontology package predecessor digest is missing.');
    }
    return {
      version: input.supersedes_ontology_version,
      artifact_urn: predecessor.urn,
      sha256: predecessorSha,
    };
  }

  private async readOntologyPackageLineageEvidence(
    node: GraphNode,
    envelope: OntologyPackageLineageEnvelope,
  ): Promise<{ supersedes_ontology_version?: string; superseded_by_ontology_versions: string[] }> {
    const targetSha = stringOrUndefined(node.properties['sha256']);
    if (!targetSha) return { superseded_by_ontology_versions: [] };
    const successors = new Set<string>();
    const edges = await this.deps.graph.listEdgesTo(node.urn, 'sg:supersedesOntologyVersion');
    for (const edge of edges) {
      try {
        const source = await this.deps.graph.getNode(edge.from_urn);
        if (!source || source.entity_type !== 'ARTIFACT' || source.properties['governance_role'] !== 'ontology_package') {
          continue;
        }
        const version = stringOrUndefined(source.properties['ontology_version']);
        if (!version) continue;
        const claimed = await this.findOntologyPackageNode(version, { strictErrorCode: 'ONTOLOGY_PACKAGE_INVALID' });
        if (!claimed || claimed.urn !== source.urn) continue;
        const sourceEnvelope = await this.readOntologyLineageEnvelope(claimed);
        if (sourceEnvelope.supersedes_ontology_version !== envelope.ontology_version) continue;
        if (
          edge.properties['supersedes_ontology_version'] !== envelope.ontology_version ||
          edge.properties['supersedes_ontology_sha256'] !== targetSha
        ) {
          continue;
        }
        if (
          sourceEnvelope.ontology_kind !== envelope.ontology_kind ||
          (sourceEnvelope.ontology_format === 'legacy-json-v1' && envelope.ontology_format === 'owl-turtle')
        ) {
          continue;
        }
        // Read projections validate the direct evidence only. Full ancestor
        // traversal is enforced when a new successor is created; repeating it
        // for every package would make list reads quadratic in chain length.
        await this.validateOntologyPackageOutgoingLineage(claimed, {
          version: envelope.ontology_version,
          artifact_urn: node.urn,
          sha256: targetSha,
        });
        successors.add(version);
      } catch {
        // Invalid edges are not lineage evidence. Reads stay available, but no
        // unverified successor is projected into the public response.
      }
    }

    let predecessorVersion: string | undefined;
    if (envelope.supersedes_ontology_version) {
      try {
        const predecessor = await this.findOntologyPackageNode(envelope.supersedes_ontology_version, {
          strictErrorCode: 'ONTOLOGY_PACKAGE_INVALID',
        });
        if (predecessor) {
          const predecessorEnvelope = await this.readOntologyLineageEnvelope(predecessor);
          const predecessorSha = stringOrUndefined(predecessor.properties['sha256']);
          if (
            predecessorSha &&
            predecessorEnvelope.ontology_kind === envelope.ontology_kind &&
            !(envelope.ontology_format === 'legacy-json-v1' && predecessorEnvelope.ontology_format === 'owl-turtle')
          ) {
            const verifiedPredecessor = {
              version: envelope.supersedes_ontology_version,
              artifact_urn: predecessor.urn,
              sha256: predecessorSha,
            };
            await this.validateOntologyPackageOutgoingLineage(node, verifiedPredecessor);
            predecessorVersion = envelope.supersedes_ontology_version;
          }
        }
      } catch {
        predecessorVersion = undefined;
      }
    }
    return {
      ...(predecessorVersion ? { supersedes_ontology_version: predecessorVersion } : {}),
      superseded_by_ontology_versions: [...successors].sort((left, right) => left.localeCompare(right)),
    };
  }

  async listOntologyPackages(): Promise<{ ontology_packages: import('../ports/registry-service.js').RegistryOntologyPackageDetails[] }> {
    const nodes = await this.deps.graph.listNodesByType('ARTIFACT');
    const claims = await this.deps.graph.listNodesByType('ONTOLOGY_PACKAGE_VERSION');
    const claimedVersions = new Set<string>();
    const packages = [];
    for (const claim of claims) {
      const version = stringOrUndefined(claim.properties['ontology_version']);
      if (!version) continue;
      claimedVersions.add(version);
      const node = await this.resolveOntologyClaimArtifactNode(claim);
      if (node) {
        packages.push(await this.toOntologyPackageDetails(node));
      }
    }
    // Legacy packages remain readable without mutating them or requiring a
    // migration pass. A claim-shadowed legacy artifact is never listed twice.
    for (const node of nodes) {
      if (node.properties['governance_role'] !== 'ontology_package') continue;
      const version = stringOrUndefined(node.properties['ontology_version']);
      if (!version || claimedVersions.has(version)) continue;
      packages.push(await this.toOntologyPackageDetails(node));
    }
    packages.sort((left, right) => left.ontology_version.localeCompare(right.ontology_version));
    return { ontology_packages: packages };
  }

  async getOntologyPackage(input: { ontology_version: string }): Promise<import('../ports/registry-service.js').RegistryOntologyPackageDetails | null> {
    const node = await this.findOntologyPackageNode(input.ontology_version);
    return node ? await this.toOntologyPackageDetails(node) : null;
  }

  async listOntologyCurrentDeclarations(): Promise<import('../ports/registry-service.js').RegistryOntologyCurrentDeclarations> {
    return await this.ontologyCurrent.list();
  }

  async declareOntologyCurrent(
    input: import('../ports/registry-service.js').CreateOntologyCurrentDeclarationInput,
  ): Promise<{
    ontology_current: import('../ports/registry-service.js').RegistryOntologyCurrentStatus[];
    declaration: import('../ports/registry-service.js').OntologyCurrentDeclaration;
    created: boolean;
    auto_revalidation_job: {
      revalidation_job: import('../ports/registry-service.js').RegistryRevalidationJobSummary;
      created: boolean;
    } | null;
  }> {
    const result = await this.ontologyCurrent.declare(input);
    let autoRevalidationJob: {
      revalidation_job: import('../ports/registry-service.js').RegistryRevalidationJobSummary;
      created: boolean;
    } | null = null;
    if (result.declaration.action === 'declare') {
      // Recheck the persisted head immediately before creating the automatic
      // job so a declaration superseded by a concurrent advance is skipped.
      // (Under a narrow race after this read, execution still evaluates the
      // operator-current ontology at execution time and records that snapshot.)
      const latestStatus = await this.ontologyCurrent.get(result.declaration.ontology_kind);
      const declarationIsCurrent =
        latestStatus.status === 'declared' &&
        latestStatus.current_declaration?.declaration_sha256 ===
          result.declaration.declaration_sha256;
      if (declarationIsCurrent) {
        const createdJob = await this.createRevalidationJob({
          job_id: ontologyImpactJobIdForDeclaration(result.declaration),
          author: result.declaration.declared_by,
          created_by: result.declaration.declared_by,
          scope: 'ontology_impact',
          ontology_kind: result.declaration.ontology_kind,
          entity_type: 'all',
          limit: DEFAULT_REVALIDATION_LIMIT,
          mode: 'revalidate',
          origin: 'ontology_current_declaration',
          source_declaration_id: result.declaration.declaration_id,
          source_declaration_urn: result.declaration.declaration_urn,
          source_declaration_sha256: result.declaration.declaration_sha256,
          ...(result.declaration.ontology_package?.ontology_version
            ? {
                source_ontology_version:
                  result.declaration.ontology_package.ontology_version,
              }
            : {}),
        });
        autoRevalidationJob = {
          revalidation_job: createdJob.value,
          created: createdJob.created,
        };
      }
    }
    return { ...result, auto_revalidation_job: autoRevalidationJob };
  }

  async getOntologyRecertificationImpact(
    input: import('../ports/registry-service.js').OntologyRecertificationImpactQuery,
  ): Promise<import('../ports/registry-service.js').RegistryOntologyRecertificationImpact> {
    return await this.ontologyRecertificationImpact.get(input);
  }

  async getPublishedOntologyImpact(
    input: import('../ports/registry-service.js').RegistryValidationReportSelection,
  ): Promise<import('../ports/registry-service.js').RegistryPublishedOntologyImpact> {
    return await this.publishedOntologyImpact.get(input);
  }

  async getLatestPublishedOntologyImpact(
    input?: import('../ports/registry-service.js').RegistryPublishedOntologyImpactLatestQuery,
  ): Promise<import('../ports/registry-service.js').RegistryPublishedOntologyImpactLatest> {
    return await this.publishedOntologyImpact.latest(input);
  }

  async getPublishedOntologyImpactAttention(
    input?: {
      limit?: number;
      ontology_kind?: 'skill_area' | 'registry_shape';
      other_kind_evidence?: 'mismatch' | 'omit';
      unreadable_evidence?: 'report' | 'omit';
    },
  ): Promise<import('../ports/registry-service.js').RegistryPublishedOntologyImpactAttention> {
    return await this.publishedOntologyImpact.attention(input);
  }

  private async loadPublishedValidationEvidence(
    publicationUrn: string,
    reportArtifactUrn: string,
    cache?: PublishedValidationEvidenceReadCache,
  ): Promise<PublishedValidationEvidence | null> {
    try {
      return await loadPublishedValidationEvidence(this.deps, publicationUrn, reportArtifactUrn, cache);
    } catch (err) {
      if (err instanceof RegistryCoreError && err.code === 'PUBLISHED_ONTOLOGY_IMPACT_TOO_LARGE') throw err;
      return null;
    }
  }

  async getPublishedValidationEvidenceIdentity(
    publicationUrn: string,
    reportArtifactUrn: string,
  ): Promise<PublishedValidationReportIdentity | null> {
    try {
      return await readPublishedValidationReportIdentity(this.deps, publicationUrn, reportArtifactUrn);
    } catch {
      return null;
    }
  }

  private async loadExactOntologyCertificationEvidence(
    publicationUrn: string,
    certificationOntologyVersion: string,
    lifecycle: import('../ports/registry-service.js').OntologyImpactLifecycleScope = 'certified',
  ): Promise<{
    artifact_urn: string;
    artifact_sha256: string;
    logical_key: string;
    version: number;
    lifecycle_status: 'certified' | 'deprecated';
    ontology_version: string;
    ontology_package_artifact_urn: string;
    ontology_package_sha256: string;
    ontology_canonical_rdf_sha256: string;
    certified_at: string | null;
    certification_expires_at: string | null;
    certification_policy_version: string;
    version_ontology_version: string | null;
    binding_source: 'exact_certification_snapshot';
  } | null> {
    const version = await this.deps.graph.getNode(publicationUrn);
    const versionLifecycle = version?.properties['lifecycle_status'];
    if (
      !version ||
      (versionLifecycle !== 'certified' && versionLifecycle !== 'deprecated') ||
      (lifecycle !== 'all' && lifecycle !== versionLifecycle) ||
      version.properties['certification_ontology_version'] !== certificationOntologyVersion
    ) {
      return null;
    }
    const logicalKey =
      version.entity_type === 'SKILL_VERSION'
        ? stringOrUndefined(version.properties['skill_key'])
        : version.entity_type === 'AGENT_VERSION'
          ? stringOrUndefined(version.properties['agent_key'])
          : undefined;
    const versionNumber = version.properties['version'];
    if (!logicalKey || !Number.isSafeInteger(versionNumber) || Number(versionNumber) < 1) return null;
    const expectedVersionUrn =
      version.entity_type === 'SKILL_VERSION'
        ? skillVersionUrn(logicalKey, Number(versionNumber))
        : agentVersionUrn(logicalKey, Number(versionNumber));
    if (version.urn !== expectedVersionUrn) return null;

    // Historical edges are append-only audit trails, not a current-evidence
    // selector. Certification writes replace this pointer in the same version
    // mutation that updates the current certification metadata; readers never
    // guess chronology from artifact URNs or task creation order.
    const evidenceArtifactUrn = stringOrUndefined(
      version.properties['certification_evidence_artifact_urn'],
    );
    const evidenceArtifactSha = stringOrUndefined(
      version.properties['certification_evidence_sha256'],
    );
    const certificationPolicyVersion = stringOrUndefined(version.properties['certification_policy_version']);
    if (
      !evidenceArtifactUrn ||
      !evidenceArtifactSha ||
      !/^[0-9a-f]{64}$/.test(evidenceArtifactSha) ||
      evidenceArtifactUrn !== artifactUrn(evidenceArtifactSha) ||
      !certificationPolicyVersion
    ) {
      return null;
    }
    const edges = await this.deps.graph.listEdgesFrom(publicationUrn, 'sg:certificationEvidence');
    if (!edges.some((edge) => edge.to_urn === evidenceArtifactUrn)) return null;
    const artifact = await this.deps.graph.getNode(evidenceArtifactUrn);
    if (
      !artifact ||
      artifact.entity_type !== 'ARTIFACT' ||
      artifact.properties['governance_role'] !== 'certification_evidence' ||
      stringOrUndefined(artifact.properties['sha256']) !== evidenceArtifactSha
    ) {
      return null;
    }
    const stored = await this.deps.cas.getBySha256(evidenceArtifactSha);
    if (!stored || !stored.digest_verified || stored.computed_sha256 !== evidenceArtifactSha) return null;
    let parsed: Record<string, unknown>;
    try {
      const decoded: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(stored.bytes));
      if (!decoded || typeof decoded !== 'object' || Array.isArray(decoded)) return null;
      parsed = decoded as Record<string, unknown>;
    } catch {
      return null;
    }
    const payload = parsed['payload'];
    if (
      parsed['role'] !== 'certification_evidence' ||
      parsed['publication_urn'] !== publicationUrn ||
      parsed['logical_key'] !== logicalKey ||
      !payload ||
      typeof payload !== 'object' ||
      Array.isArray(payload)
    ) {
      return null;
    }
    const certification = payload as Record<string, unknown>;
    if (
      certification['ontology_version'] !== certificationOntologyVersion ||
      certification['policy_version'] !== certificationPolicyVersion ||
      certification['certified_by'] !== version.properties['certified_by'] ||
      (stringOrUndefined(certification['certification_expires_at']) ?? null) !==
        (stringOrUndefined(version.properties['certification_expires_at']) ?? null)
    ) {
      return null;
    }
    const ontologyArtifactUrn = stringOrUndefined(certification['ontology_package_artifact_urn']);
    const ontologySha256 = stringOrUndefined(certification['ontology_package_sha256']);
    const canonicalRdfSha256 = stringOrUndefined(certification['ontology_canonical_rdf_sha256']);
    if (
      !ontologyArtifactUrn ||
      !ontologySha256 ||
      !canonicalRdfSha256 ||
      ontologyArtifactUrn !== artifactUrn(ontologySha256) ||
      !/^[0-9a-f]{64}$/.test(ontologySha256) ||
      !/^[0-9a-f]{64}$/.test(canonicalRdfSha256)
    ) {
      return null;
    }
    return {
      artifact_urn: evidenceArtifactUrn,
      artifact_sha256: evidenceArtifactSha,
      logical_key: logicalKey,
      version: Number(versionNumber),
      lifecycle_status: versionLifecycle,
      ontology_version: certificationOntologyVersion,
      ontology_package_artifact_urn: ontologyArtifactUrn,
      ontology_package_sha256: ontologySha256,
      ontology_canonical_rdf_sha256: canonicalRdfSha256,
      certified_at: stringOrUndefined(version.properties['certified_at']) ?? null,
      certification_expires_at:
        stringOrUndefined(version.properties['certification_expires_at']) ?? null,
      certification_policy_version: certificationPolicyVersion,
      version_ontology_version: stringOrUndefined(version.properties['ontology_version']) ?? null,
      binding_source: 'exact_certification_snapshot',
    };
  }

  async getOntologyDrift(input: {
    base_ontology_version: string;
    target_ontology_version?: string | undefined;
  }): Promise<RegistryOntologyDriftReport> {
    const base = await this.resolveOntologyPackageSnapshot(input.base_ontology_version);
    const posture = (
      status: 'undeclared' | 'cleared' | 'invalid',
      currentDeclarationSha: string | null,
      reason?: string,
    ): RegistryOntologyDriftReport => ({
      advisory: true,
      read_only: true,
      ontology_kind: base.package.ontology_kind,
      status,
      base_ontology: base.package,
      target_ontology: null,
      target_source: null,
      current_declaration_sha256: currentDeclarationSha,
      authoring_format_changed: null,
      semantic_digest_changed: null,
      drift_detected: null,
      changes: null,
      changes_truncated: false,
      change_counts: null,
      changes_sha256: null,
      ...(reason ? { reason } : {}),
    });

    let targetVersion = input.target_ontology_version;
    let targetSource: 'explicit' | 'current' = 'explicit';
    let currentDeclarationSha: string | null = null;
    let currentTarget: OntologyDriftPackage | null = null;
    if (targetVersion === undefined) {
      targetSource = 'current';
      const current = await this.ontologyCurrent.get(base.package.ontology_kind);
      if (current.status === 'undeclared') return posture('undeclared', null);
      if (current.status === 'invalid') {
        return posture('invalid', null, current.reason ?? 'Current ontology declaration evidence is invalid.');
      }
      currentDeclarationSha = current.current_declaration?.declaration_sha256 ?? null;
      if (current.status === 'cleared') return posture('cleared', currentDeclarationSha);
      if (current.status !== 'declared' || !current.current_ontology || !currentDeclarationSha) {
        return posture('invalid', null, 'Current ontology declaration has no verified target.');
      }
      targetVersion = current.current_ontology.ontology_version;
      currentTarget = current.current_ontology;
    }

    let target: OntologyDriftPackageSnapshot;
    try {
      target = await this.resolveOntologyPackageSnapshot(targetVersion!);
    } catch (err) {
      if (
        currentTarget &&
        (err instanceof CasIntegrityError ||
          (err instanceof RegistryCoreError &&
            (err.code === 'ONTOLOGY_PACKAGE_NOT_FOUND' || err.code === 'ONTOLOGY_PACKAGE_INVALID')))
      ) {
        return posture('invalid', null, 'Current ontology target is no longer readable.');
      }
      throw err;
    }
    if (target.package.ontology_kind !== base.package.ontology_kind) {
      if (currentTarget) {
        return posture('invalid', null, 'Current ontology target no longer matches the declared kind.');
      }
      throw new RegistryCoreError('ONTOLOGY_DRIFT_INVALID', 'Ontology drift requires the same ontology_kind.');
    }
    if (currentTarget && canonicalJsonString(currentTarget) !== canonicalJsonString(target.package)) {
      return posture('invalid', null, 'Current ontology declaration target no longer matches.');
    }
    return buildOntologyDriftReport(base, target, {
      target_source: targetSource,
      current_declaration_sha256: currentDeclarationSha,
    });
  }

  private async resolveOntologyCurrentTarget(ontologyVersion: string): Promise<OntologyCurrentTarget> {
    return (await this.resolveOntologyPackageSnapshot(ontologyVersion)).package;
  }

  private createOntologyImportClosureContext(input: {
    rootKind: OntologyDocument['kind'];
    rootProfile: OntologyReasoningProfile;
    selfVersion?: string | undefined;
  }): OntologyImportClosureContext {
    return {
      rootKind: input.rootKind,
      rootProfile: input.rootProfile,
      visiting: new Set<string>(input.selfVersion ? [input.selfVersion] : []),
      cache: new Map<string, LoadedOntologyImportPackage>(),
      documents: [],
    };
  }

  private mergeOntologyIriMaps(
    targetClassIdByIri: Map<string, string>,
    targetPropertyIdByIri: Map<string, string>,
    targetIndividualIdByIri: Map<string, string>,
    sourceClassIdByIri: ReadonlyMap<string, string>,
    sourcePropertyIdByIri: ReadonlyMap<string, string>,
    sourceIndividualIdByIri: ReadonlyMap<string, string>,
    label: string,
  ): void {
    const targetKinds = [
      { kind: 'class' as const, map: targetClassIdByIri, source: sourceClassIdByIri },
      { kind: 'property' as const, map: targetPropertyIdByIri, source: sourcePropertyIdByIri },
      { kind: 'individual' as const, map: targetIndividualIdByIri, source: sourceIndividualIdByIri },
    ];
    for (const { kind, map, source } of targetKinds) {
      const idToIri = new Map<string, string>();
      for (const [iri, id] of map) {
        const existingIri = idToIri.get(id);
        if (existingIri !== undefined && existingIri !== iri) {
          throw new RegistryCoreError(
            'ONTOLOGY_PACKAGE_INVALID',
            `ONTOLOGY_IMPORT_IRI_CONFLICT: ${label} maps ${kind} id ${id} to conflicting IRIs ${existingIri} and ${iri}.`,
          );
        }
        idToIri.set(id, iri);
      }
      for (const [iri, id] of source) {
        for (const other of targetKinds) {
          if (other.kind === kind) continue;
          if (other.map.has(iri)) {
            throw new RegistryCoreError(
              'ONTOLOGY_PACKAGE_INVALID',
              `ONTOLOGY_IMPORT_IRI_CONFLICT: ${label} resolves IRI ${iri} as both a ${kind} and a ${other.kind}.`,
            );
          }
        }
        const existing = map.get(iri);
        if (existing !== undefined && existing !== id) {
          throw new RegistryCoreError(
            'ONTOLOGY_PACKAGE_INVALID',
            `ONTOLOGY_IMPORT_IRI_CONFLICT: ${label} maps ${kind} IRI ${iri} to conflicting ids ${existing} and ${id}.`,
          );
        }
        const existingIdIri = idToIri.get(id);
        if (existingIdIri !== undefined && existingIdIri !== iri) {
          throw new RegistryCoreError(
            'ONTOLOGY_PACKAGE_INVALID',
            `ONTOLOGY_IMPORT_IRI_CONFLICT: ${label} maps ${kind} id ${id} to conflicting IRIs ${existingIdIri} and ${iri}.`,
          );
        }
        idToIri.set(id, iri);
        map.set(iri, id);
      }
    }
  }

  private ontologyImportParseError(version: string, err: unknown): RegistryCoreError {
    if (err instanceof RegistryCoreError) return err;
    return new RegistryCoreError(
      'ONTOLOGY_PACKAGE_INVALID',
      `ONTOLOGY_IMPORT_INVALID: ontology import ${version} is invalid: ${
        err instanceof Error ? err.message : 'unknown error'
      }`,
    );
  }

  private async loadOntologyImportRefsIntoContext(
    refs: OntologyImportRef[],
    depth: number,
    context: OntologyImportClosureContext,
  ): Promise<{
    classIdByIri: Map<string, string>;
    propertyIdByIri: Map<string, string>;
    individualIdByIri: Map<string, string>;
    dataPropertyIris: Set<string>;
  }> {
    if (refs.length > ONTOLOGY_MAX_DIRECT_IMPORTS) {
      throw new RegistryCoreError(
        'ONTOLOGY_PACKAGE_INVALID',
        `ONTOLOGY_IMPORT_LIMIT_EXCEEDED: ontology may declare at most ${ONTOLOGY_MAX_DIRECT_IMPORTS} direct imports.`,
      );
    }
    const classIdByIri = new Map<string, string>();
    const propertyIdByIri = new Map<string, string>();
    const individualIdByIri = new Map<string, string>();
    const dataPropertyIris = new Set<string>();
    for (const ref of refs) {
      if (context.visiting.has(ref.ontology_version)) {
        throw new RegistryCoreError(
          'ONTOLOGY_PACKAGE_INVALID',
          `ONTOLOGY_IMPORT_CYCLE: ontology import cycle detected at ${ref.ontology_version}.`,
        );
      }
      const loaded = await this.loadOntologyImportPackage(ref, depth, context);
      this.mergeOntologyIriMaps(
        classIdByIri,
        propertyIdByIri,
        individualIdByIri,
        loaded.classIdByIri,
        loaded.propertyIdByIri,
        loaded.individualIdByIri,
        `ontology import ${ref.ontology_version}`,
      );
      for (const iri of loaded.dataPropertyIris) dataPropertyIris.add(iri);
    }
    return { classIdByIri, propertyIdByIri, individualIdByIri, dataPropertyIris };
  }

  private async loadOntologyImportPackage(
    ref: OntologyImportRef,
    depth: number,
    context: OntologyImportClosureContext,
  ): Promise<LoadedOntologyImportPackage> {
    if (context.visiting.has(ref.ontology_version)) {
      throw new RegistryCoreError(
        'ONTOLOGY_PACKAGE_INVALID',
        `ONTOLOGY_IMPORT_CYCLE: ontology import cycle detected at ${ref.ontology_version}.`,
      );
    }
    if (depth > ONTOLOGY_MAX_IMPORT_DEPTH) {
      throw new RegistryCoreError(
        'ONTOLOGY_PACKAGE_INVALID',
        `ONTOLOGY_IMPORT_LIMIT_EXCEEDED: ontology import depth exceeds ${ONTOLOGY_MAX_IMPORT_DEPTH}.`,
      );
    }
    const node = await this.findOntologyPackageNode(ref.ontology_version);
    if (!node) {
      throw new RegistryCoreError(
        'ONTOLOGY_PACKAGE_NOT_FOUND',
        `Ontology import package not found: ${ref.ontology_version}`,
      );
    }
    const sha = stringOrUndefined(node.properties['sha256']);
    if (!sha || sha !== ref.sha256) {
      throw new RegistryCoreError(
        'ONTOLOGY_PACKAGE_INVALID',
        `ONTOLOGY_IMPORT_DIGEST_MISMATCH: ontology import ${ref.ontology_version} does not match sha256 ${ref.sha256}.`,
      );
    }
    if (node.properties['ontology_kind'] !== context.rootKind) {
      throw new RegistryCoreError(
        'ONTOLOGY_PACKAGE_INVALID',
        `ONTOLOGY_IMPORT_KIND_MISMATCH: ontology import ${ref.ontology_version} kind does not match ${context.rootKind}.`,
      );
    }
    const cached = context.cache.get(ref.ontology_version);
    if (cached) return cached;
    if (context.cache.size >= ONTOLOGY_MAX_IMPORT_CLOSURE_PACKAGES) {
      throw new RegistryCoreError(
        'ONTOLOGY_PACKAGE_INVALID',
        `ONTOLOGY_IMPORT_LIMIT_EXCEEDED: import closure exceeds ${ONTOLOGY_MAX_IMPORT_CLOSURE_PACKAGES} packages.`,
      );
    }
    let envelope: OntologyPackageLineageEnvelope;
    try {
      envelope = await this.readOntologyLineageEnvelope(node);
    } catch (err) {
      if (err instanceof RegistryCoreError) throw err;
      throw new RegistryCoreError(
        'ONTOLOGY_PACKAGE_INVALID',
        `ONTOLOGY_IMPORT_INVALID: ontology import ${ref.ontology_version} could not be read.`,
      );
    }
    if (envelope.ontology_kind !== context.rootKind) {
      throw new RegistryCoreError(
        'ONTOLOGY_PACKAGE_INVALID',
        `ONTOLOGY_IMPORT_KIND_MISMATCH: ontology import ${ref.ontology_version} kind does not match ${context.rootKind}.`,
      );
    }
    const profile = envelope.reasoning_profile;
    if (ontologyProfileRank(profile) > ontologyProfileRank(context.rootProfile)) {
      throw new RegistryCoreError(
        'ONTOLOGY_PACKAGE_INVALID',
        `ONTOLOGY_IMPORT_PROFILE_MISMATCH: ${context.rootProfile} cannot import higher-profile package ${ref.ontology_version} (${profile}).`,
      );
    }
    context.visiting.add(ref.ontology_version);
    try {
      if (envelope.ontology_format === 'owl-turtle') {
        if (typeof envelope.ontology !== 'string') {
          throw new RegistryCoreError(
            'ONTOLOGY_PACKAGE_INVALID',
            `ONTOLOGY_IMPORT_INVALID: ontology import ${ref.ontology_version} is invalid: Turtle body is missing.`,
          );
        }
        let directImports: OntologyImportRef[];
        try {
          directImports = parseOwlOntologyTurtleImports(envelope.ontology, {
            reasoning_profile: profile,
          });
        } catch (err) {
          throw this.ontologyImportParseError(ref.ontology_version, err);
        }
        const importedMaps = await this.loadOntologyImportRefsIntoContext(
          directImports,
          depth + 1,
          context,
        );
        let projected: ProjectedOwlOntology;
        try {
          projected = parseOwlOntologyTurtle(envelope.ontology, {
            reasoning_profile: profile,
            imported_class_iris: importedMaps.classIdByIri,
            imported_property_iris: importedMaps.propertyIdByIri,
            imported_data_property_iris: importedMaps.dataPropertyIris,
            imported_individual_iris: importedMaps.individualIdByIri,
          });
        } catch (err) {
          throw this.ontologyImportParseError(ref.ontology_version, err);
        }
        const document = ontologyDocumentFromProjected(projected, envelope.ontology_kind);
        const localClassIdByIri = new Map<string, string>();
        for (const [id, iri] of Object.entries(projected.iri_by_id)) {
          localClassIdByIri.set(iri, id);
        }
        const localPropertyIdByIri = new Map<string, string>();
        for (const [id, iri] of Object.entries(projected.property_iri_by_id ?? {})) {
          localPropertyIdByIri.set(iri, id);
        }
        const localIndividualIdByIri = new Map<string, string>();
        for (const [id, iri] of Object.entries(projected.local_individual_iri_by_id ?? {})) {
          localIndividualIdByIri.set(iri, id);
        }
        const dataPropertyIris = new Set(importedMaps.dataPropertyIris);
        for (const property of projected.properties ?? []) {
          if (property.kind !== 'data') continue;
          const iri = projected.property_iri_by_id?.[property.id];
          if (iri) dataPropertyIris.add(iri);
        }
        const classIdByIri = new Map(importedMaps.classIdByIri);
        const propertyIdByIri = new Map(importedMaps.propertyIdByIri);
        const individualIdByIri = new Map(importedMaps.individualIdByIri);
        this.mergeOntologyIriMaps(
          classIdByIri,
          propertyIdByIri,
          individualIdByIri,
          localClassIdByIri,
          localPropertyIdByIri,
          localIndividualIdByIri,
          `ontology import ${ref.ontology_version}`,
        );
        const loaded: LoadedOntologyImportPackage = {
          version: ref.ontology_version,
          document,
          localClassIdByIri,
          localPropertyIdByIri,
          localIndividualIdByIri,
          classIdByIri,
          propertyIdByIri,
          individualIdByIri,
          dataPropertyIris,
        };
        context.cache.set(ref.ontology_version, loaded);
        context.documents.push(document);
        return loaded;
      }
      let parsed: ParsedOntologyEnvelopeDocument;
      try {
        parsed = parseOntologyEnvelopeDocument({
          ontology_format: envelope.ontology_format,
          ontology_kind: envelope.ontology_kind,
          reasoning_profile: envelope.reasoning_profile,
          ontology: envelope.ontology,
        });
      } catch (err) {
        throw this.ontologyImportParseError(ref.ontology_version, err);
      }
      if (parsed.document.kind !== context.rootKind) {
        throw new RegistryCoreError(
          'ONTOLOGY_PACKAGE_INVALID',
          `ONTOLOGY_IMPORT_KIND_MISMATCH: ontology import ${ref.ontology_version} kind does not match ${context.rootKind}.`,
        );
      }
      if (ontologyProfileRank(parsed.reasoning_profile) > ontologyProfileRank(context.rootProfile)) {
        throw new RegistryCoreError(
          'ONTOLOGY_PACKAGE_INVALID',
          `ONTOLOGY_IMPORT_PROFILE_MISMATCH: ${context.rootProfile} cannot import higher-profile package ${ref.ontology_version} (${parsed.reasoning_profile}).`,
        );
      }
      const importedMaps = await this.loadOntologyImportRefsIntoContext(
        parsed.document.imports ?? [],
        depth + 1,
        context,
      );
      const loaded: LoadedOntologyImportPackage = {
        version: ref.ontology_version,
        document: parsed.document,
        localClassIdByIri: new Map(),
        localPropertyIdByIri: new Map(),
        localIndividualIdByIri: new Map(),
        classIdByIri: new Map(importedMaps.classIdByIri),
        propertyIdByIri: new Map(importedMaps.propertyIdByIri),
        individualIdByIri: new Map(importedMaps.individualIdByIri),
        dataPropertyIris: new Set(importedMaps.dataPropertyIris),
      };
      context.cache.set(ref.ontology_version, loaded);
      context.documents.push(parsed.document);
      return loaded;
    } finally {
      context.visiting.delete(ref.ontology_version);
    }
  }

  private async resolveEffectiveOntologyDocument(input: {
    document: OntologyDocument;
    selfVersion?: string | undefined;
    rootKind?: OntologyDocument['kind'] | undefined;
  }): Promise<OntologyDocument> {
    const root = input.document;
    const directImports = root.imports ?? [];
    if (directImports.length === 0) return root;
    if (directImports.length > ONTOLOGY_MAX_DIRECT_IMPORTS) {
      throw new RegistryCoreError(
        'ONTOLOGY_PACKAGE_INVALID',
        `ONTOLOGY_IMPORT_LIMIT_EXCEEDED: ontology may declare at most ${ONTOLOGY_MAX_DIRECT_IMPORTS} direct imports.`,
      );
    }
    const rootKind = input.rootKind ?? root.kind;
    const rootProfile = root.reasoning_profile ?? 'signet-owl-profile-v1';
    const context = this.createOntologyImportClosureContext({
      rootKind,
      rootProfile,
      selfVersion: input.selfVersion,
    });
    await this.loadOntologyImportRefsIntoContext(directImports, 1, context);
    try {
      return mergeImportedOntologyDocuments({
        root,
        imported: context.documents,
        direct_imports: directImports,
      });
    } catch (err) {
      if (err instanceof OntologyImportMergeError) {
        throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', err.message);
      }
      throw err;
    }
  }

  private async resolveOntologyEnvelopeWithResolution(input: {
    envelope: {
      ontology_format?: unknown;
      ontology?: unknown;
      ontology_kind?: unknown;
      reasoning_profile?: unknown;
    };
    kind?: OntologyDocument['kind'] | undefined;
    selfVersion?: string | undefined;
    resolveImports: boolean;
  }): Promise<{
    parsedEnvelope: ParsedOntologyEnvelopeDocument;
    effectiveDocument: OntologyDocument;
    projected?: ProjectedOwlOntology;
    authored_iri_by_id?: Record<string, string>;
    authored_property_iri_by_id?: Record<string, string>;
    authored_individual_iri_by_id?: Record<string, string>;
  }> {
    const envelope = input.envelope;
    if (envelope.ontology_format === 'owl-turtle') {
      if (typeof envelope.ontology !== 'string') {
        throw new OwlOntologyError(
          '[OWL_TURTLE_SYNTAX] ontology must be a Turtle string when ontology_format is "owl-turtle".',
          'OWL_TURTLE_SYNTAX',
        );
      }
      const envelopeKind =
        envelope.ontology_kind === 'registry_shape' || envelope.ontology_kind === 'skill_area'
          ? envelope.ontology_kind
          : input.kind;
      if (!envelopeKind) {
        throw new OwlOntologyError(
          '[OWL_AXIOM_UNSUPPORTED] owl-turtle ontology envelope requires ontology_kind.',
          'OWL_AXIOM_UNSUPPORTED',
        );
      }
      const profile = owlReasoningProfileFromValue(envelope.reasoning_profile);
      if (ontologyProfileSupportsImportedIriResolution(profile) && input.resolveImports) {
        const directImports = parseOwlOntologyTurtleImports(envelope.ontology, {
          reasoning_profile: profile,
        });
        const context = this.createOntologyImportClosureContext({
          rootKind: envelopeKind,
          rootProfile: profile,
          selfVersion: input.selfVersion,
        });
        const importedMaps = await this.loadOntologyImportRefsIntoContext(
          directImports,
          1,
          context,
        );
        const projected = parseOwlOntologyTurtle(envelope.ontology, {
          reasoning_profile: profile,
          imported_class_iris: importedMaps.classIdByIri,
          imported_property_iris: importedMaps.propertyIdByIri,
          imported_data_property_iris: importedMaps.dataPropertyIris,
          imported_individual_iris: importedMaps.individualIdByIri,
        });
        const localClassIdByIri = new Map<string, string>();
        for (const [id, iri] of Object.entries(projected.iri_by_id)) {
          localClassIdByIri.set(iri, id);
        }
        const localPropertyIdByIri = new Map<string, string>();
        for (const [id, iri] of Object.entries(projected.property_iri_by_id ?? {})) {
          localPropertyIdByIri.set(iri, id);
        }
        const localIndividualIdByIri = new Map<string, string>();
        for (const [id, iri] of Object.entries(projected.local_individual_iri_by_id ?? {})) {
          localIndividualIdByIri.set(iri, id);
        }
        this.mergeOntologyIriMaps(
          importedMaps.classIdByIri,
          importedMaps.propertyIdByIri,
          importedMaps.individualIdByIri,
          localClassIdByIri,
          localPropertyIdByIri,
          localIndividualIdByIri,
          `ontology package ${input.selfVersion ?? '<input>'}`,
        );
        const document = ontologyDocumentFromProjected(projected, envelopeKind);
        let effectiveDocument = document;
        if (directImports.length > 0) {
          try {
            effectiveDocument = mergeImportedOntologyDocuments({
              root: document,
              imported: context.documents,
              direct_imports: directImports,
            });
          } catch (err) {
            if (err instanceof OntologyImportMergeError) {
              throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', err.message);
            }
            throw err;
          }
        }
        const invertIriMap = (
          map: ReadonlyMap<string, string>,
        ): Record<string, string> =>
          Object.fromEntries(
            [...map.entries()]
              .map(([iri, id]) => [id, iri] as [string, string])
              .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0)),
          );
        return {
          parsedEnvelope: {
            document,
            format: 'owl-turtle',
            reasoning_profile: profile,
          },
          effectiveDocument,
          projected,
          ...(directImports.length > 0
            ? {
                authored_iri_by_id: invertIriMap(importedMaps.classIdByIri),
                authored_property_iri_by_id: invertIriMap(importedMaps.propertyIdByIri),
                authored_individual_iri_by_id: invertIriMap(importedMaps.individualIdByIri),
              }
            : {}),
        };
      }
      const parsedEnvelope = parseOntologyEnvelopeDocument(envelope, { kind: envelopeKind });
      const effectiveDocument = input.resolveImports
        ? await this.resolveEffectiveOntologyDocument({
            document: parsedEnvelope.document,
            selfVersion: input.selfVersion,
            rootKind: parsedEnvelope.document.kind,
          })
        : parsedEnvelope.document;
      return { parsedEnvelope, effectiveDocument };
    }
    const parsedEnvelope = parseOntologyEnvelopeDocument(envelope);
    const effectiveDocument = input.resolveImports
      ? await this.resolveEffectiveOntologyDocument({
          document: parsedEnvelope.document,
          selfVersion: input.selfVersion,
          rootKind: parsedEnvelope.document.kind,
        })
      : parsedEnvelope.document;
    return { parsedEnvelope, effectiveDocument };
  }

  private async resolveOntologyPackageSnapshot(ontologyVersion: string): Promise<OntologyDriftPackageSnapshot> {
    const node = await this.findOntologyPackageNode(ontologyVersion, {
      strictErrorCode: 'ONTOLOGY_PACKAGE_INVALID',
    });
    if (!node) {
      throw new RegistryCoreError('ONTOLOGY_PACKAGE_NOT_FOUND', `Ontology package not found: ${ontologyVersion}`);
    }
    const envelope = await this.readOntologyLineageEnvelope(node);
    let document: OntologyDocument;
    try {
      const resolved = await this.resolveOntologyEnvelopeWithResolution({
        envelope: {
          ontology_format: envelope.ontology_format,
          ontology_kind: envelope.ontology_kind,
          reasoning_profile: envelope.reasoning_profile,
          ontology: envelope.ontology,
        },
        selfVersion: ontologyVersion,
        resolveImports: true,
      });
      document = resolved.effectiveDocument;
      assertOntologySatisfiable(document);
    } catch (err) {
      if (err instanceof RegistryCoreError && err.code === 'ONTOLOGY_PACKAGE_NOT_FOUND') {
        throw new RegistryCoreError(
          'ONTOLOGY_PACKAGE_INVALID',
          `Ontology package ${ontologyVersion} has unresolved imports: ${err.message}`,
        );
      }
      throw new RegistryCoreError(
        'ONTOLOGY_PACKAGE_INVALID',
        `Ontology package ${ontologyVersion} has invalid ontology semantics: ${
          err instanceof Error ? err.message : 'unknown error'
        }`,
      );
    }
    const canonical = await canonicalizeOntologyDocument(document);
    const recordedCanonical = stringOrUndefined(node.properties['canonical_rdf_sha256']);
    if (recordedCanonical && recordedCanonical !== canonical.sha256) {
      throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', `Ontology package ${ontologyVersion} has a mismatched canonical digest.`);
    }
    const storedCanonical = await this.deps.cas.getBySha256(canonical.sha256);
    if (
      !storedCanonical ||
      !storedCanonical.digest_verified ||
      storedCanonical.computed_sha256 !== canonical.sha256
    ) {
      throw new RegistryCoreError('ONTOLOGY_PACKAGE_INVALID', `Ontology package ${ontologyVersion} has invalid canonical RDF bytes.`);
    }
    return {
      package: {
        artifact_urn: node.urn,
        sha256: stringOrUndefined(node.properties['sha256'])!,
        ontology_version: envelope.ontology_version,
        ontology_kind: envelope.ontology_kind,
        ontology_format: envelope.ontology_format,
        canonical_rdf_sha256: canonical.sha256,
      },
      document,
    };
  }

  private async resolveCertificationOntologyPackage(ontologyVersion: string): Promise<{
    version: string;
    artifact_urn: string;
    sha256: string;
    canonical_rdf_sha256: string;
  }> {
    const snapshot = await this.resolveOntologyPackageSnapshot(ontologyVersion);
    return {
      version: snapshot.package.ontology_version,
      artifact_urn: snapshot.package.artifact_urn,
      sha256: snapshot.package.sha256,
      canonical_rdf_sha256: snapshot.package.canonical_rdf_sha256,
    };
  }

  private async findOntologyPackageNode(
    ontologyVersion: string,
    options?: { strictErrorCode?: string | undefined },
  ): Promise<GraphNode | null> {
    let claimUrn: string | null = null;
    try {
      claimUrn = ontologyPackageVersionUrn(ontologyVersion);
    } catch {
      // Legacy versions that cannot be represented as claim URNs remain readable.
    }
    if (claimUrn) {
      const claim = await this.deps.graph.getNode(claimUrn);
      if (claim) {
        const node = await this.resolveOntologyClaimArtifactNode(claim);
        if (!node && options?.strictErrorCode) {
          throw new RegistryCoreError(
            options.strictErrorCode,
            `Ontology package ${ontologyVersion} claim does not match its materialized artifact.`,
          );
        }
        return node;
      }
    }
    const nodes = await this.deps.graph.listNodesByType('ARTIFACT');
    return (
      nodes.find(
        (node) =>
          node.entity_type === 'ARTIFACT' &&
          node.properties['governance_role'] === 'ontology_package' &&
          node.properties['ontology_version'] === ontologyVersion,
      ) ?? null
    );
  }

  private async toOntologyPackageDetails(
    node: { urn: string; properties: Record<string, unknown> },
  ): Promise<import('../ports/registry-service.js').RegistryOntologyPackageDetails> {
    const sha256 = stringOrUndefined(node.properties['sha256']) ?? parseArtifactSha256(node.urn) ?? '';
    const kind = node.properties['ontology_kind'];
    let ontology_kind: 'registry_shape' | 'skill_area' = kind === 'registry_shape' ? 'registry_shape' : 'skill_area';
    let ontology_format: OntologyPackageFormat =
      node.properties['ontology_format'] === 'owl-turtle' ? 'owl-turtle' : 'legacy-json-v1';
    let reasoning_profile: OntologyReasoningProfile = 'signet-owl-profile-v1';
    let ontology: unknown = null;
    let document: OntologyDocument | null = null;
    let preResolvedEffectiveDocument: OntologyDocument | null = null;
    let lineage: { supersedes_ontology_version?: string; superseded_by_ontology_versions: string[] } = {
      superseded_by_ontology_versions: [],
    };
    const artifactNode: GraphNode = { urn: node.urn, entity_type: 'ARTIFACT', properties: node.properties };
    try {
      // Lineage is projected only from a digest-verified envelope and fully
      // verified graph identity. Historical package reads remain available if
      // the envelope is corrupt, but no lineage field is exposed in that case.
      const envelope = await this.readOntologyLineageEnvelope(artifactNode);
      ontology = envelope.ontology;
      ontology_kind = envelope.ontology_kind;
      ontology_format = envelope.ontology_format;
      reasoning_profile = envelope.reasoning_profile;
      lineage = await this.readOntologyPackageLineageEvidence(artifactNode, envelope);
      try {
        if (
          envelope.ontology_format === 'owl-turtle' &&
          ontologyProfileSupportsImportedIriResolution(envelope.reasoning_profile)
        ) {
          const resolved = await this.resolveOntologyEnvelopeWithResolution({
            envelope: {
              ontology_format: envelope.ontology_format,
              ontology_kind: envelope.ontology_kind,
              reasoning_profile: envelope.reasoning_profile,
              ontology: envelope.ontology,
            },
            selfVersion: stringOrUndefined(node.properties['ontology_version']),
            resolveImports: true,
          });
          document = resolved.parsedEnvelope.document;
          preResolvedEffectiveDocument = resolved.effectiveDocument;
        } else {
          document = parseOntologyEnvelopeDocument({
            ontology_format: envelope.ontology_format,
            ontology_kind: envelope.ontology_kind,
            reasoning_profile: envelope.reasoning_profile,
            ontology: envelope.ontology,
          }).document;
        }
      } catch {
        document = null;
      }
    } catch {
      const stored = await this.deps.cas.getBySha256(sha256);
      if (stored) {
        try {
          const parsed = JSON.parse(new TextDecoder('utf-8', { fatal: false }).decode(stored.bytes)) as {
            ontology?: unknown;
            ontology_format?: unknown;
            ontology_kind?: unknown;
            reasoning_profile?: unknown;
          };
          if (parsed.ontology_format === 'owl-turtle') ontology_format = 'owl-turtle';
          ontology = parsed.ontology ?? null;
          try {
            const parsedEnvelope = parseOntologyEnvelopeDocument(
              {
                ontology_format: parsed.ontology_format,
                ontology_kind: parsed.ontology_kind ?? ontology_kind,
                reasoning_profile: parsed.reasoning_profile,
                ontology: parsed.ontology,
              },
            );
            document = parsedEnvelope.document;
            reasoning_profile = parsedEnvelope.reasoning_profile;
          } catch {
            document = null;
          }
        } catch {
          ontology = null;
        }
      }
    }

    const ontologyVersion = stringOrUndefined(node.properties['ontology_version']) ?? '';
    let effectiveDocument = preResolvedEffectiveDocument ?? document;
    if (document && !preResolvedEffectiveDocument) {
      try {
        effectiveDocument = await this.resolveEffectiveOntologyDocument({
          document,
          selfVersion: ontologyVersion,
          rootKind: document.kind,
        });
      } catch {
        effectiveDocument = document;
      }
    }
    const importedRefs = [...new Set((document?.imports ?? []).map(formatOntologyImportRef))].sort();
    // Canonical semantic digest: recorded at registration; computed on read
    // for packages registered before the digest existed.
    let canonicalSha = stringOrUndefined(node.properties['canonical_rdf_sha256']);
    if (!canonicalSha && effectiveDocument) {
      try {
        canonicalSha = (await canonicalizeOntologyDocument(effectiveDocument)).sha256;
      } catch {
        canonicalSha = undefined;
      }
    }
    let normalizedAxiomCounts: import('../ports/registry-service.js').OntologyNormalizedAxiomCounts = {
      concepts: 0,
      subclass_relationships: 0,
      disjoint_pairs: 0,
      equivalences: 0,
      subclass_expressions: 0,
    };
    if (effectiveDocument) {
      try {
        const normalized = normalizeOntologyDocument(effectiveDocument);
        reasoning_profile = normalized.reasoning_profile;
        normalizedAxiomCounts = normalized.axiom_counts;
      } catch {
        normalizedAxiomCounts = { ...normalizedAxiomCounts };
      }
    }

    return {
      artifact_urn: node.urn,
      sha256,
      ontology_version: ontologyVersion,
      ontology_kind,
      ontology_format,
      reasoning_profile,
      normalized_axiom_counts: normalizedAxiomCounts,
      imports: importedRefs,
      canonical_rdf_sha256: canonicalSha ?? '',
      canonical_rdf_artifact_urn: canonicalSha ? artifactUrn(canonicalSha) : '',
      created_by: stringOrUndefined(node.properties['created_by']) ?? '',
      created_at: stringOrUndefined(node.properties['created_at']) ?? '',
      ...(stringOrUndefined(node.properties['description'])
        ? { description: String(node.properties['description']) }
        : {}),
      ...lineage,
      ontology,
    };
  }

  async createTrustedPublicKey(input: import('../ports/registry-service.js').CreateTrustedPublicKeyInput): Promise<CreateResult<import('../ports/registry-service.js').RegistryTrustedPublicKey>> {
    const existing = await this.getTrustedPublicKey({ key_ref: input.key_ref });
    const normalizedPem = normalizePem(input.public_key_pem);
    if (existing) {
      const existingArtifact = existing.artifacts[0];
      const existingSha = existingArtifact?.sha256;
      const requestedSha = sha256Hex(Buffer.from(normalizedPem, 'utf8'));
      const existingProperties = existing.public_key.properties;
      if (
        existingSha === requestedSha &&
        stringOrUndefined(existingProperties['algorithm']) === input.algorithm &&
        stringOrUndefined(existingProperties['owner']) === input.owner &&
        stringOrUndefined(existingProperties['trust_scope']) === input.trust_scope &&
        stringOrUndefined(existingProperties['transparency_log_ref']) === input.transparency_log_ref &&
        stringOrUndefined(existingProperties['inclusion_proof_ref']) === input.inclusion_proof_ref &&
        stringOrUndefined(existingProperties['supersedes_key_ref']) === input.supersedes_key_ref &&
        stringOrUndefined(existingProperties['valid_from']) === input.valid_from &&
        stringOrUndefined(existingProperties['valid_to']) === input.valid_to &&
        stringOrUndefined(existingProperties['trust_status']) === 'trusted'
      ) {
        return { value: existing, created: false };
      }
      throw new RegistryCoreError('PUBLIC_KEY_CREATE_CONFLICT', 'Trusted public key already exists with different state.');
    }

    try {
      assertPublicKeyUsable(normalizedPem);
    } catch {
      throw new RegistryCoreError('PUBLIC_KEY_INVALID', 'Trusted public key PEM is not usable.');
    }
    // Rotation-policy preconditions (validated BEFORE any write so a rejected
    // rotation never leaves a half-created key):
    // - the declared algorithm must match the actual key material;
    // - validity windows must be parseable and ordered;
    // - a superseded key must exist, be a different key, and not be revoked
    //   (revocation is a compromise signal — rotating away from a compromised
    //   key is fine, but the chain must not silently re-trust it);
    // - the same PEM cannot be re-registered under a new key_ref as a
    //   "rotation" (that would multiply trust weight for one key party).
    if (!publicKeyAlgorithmMatchesPem(input.algorithm, normalizedPem)) {
      throw new RegistryCoreError(
        'PUBLIC_KEY_ALGORITHM_MISMATCH',
        `Declared algorithm ${input.algorithm} does not match the public key material.`,
      );
    }
    if (input.valid_from && Number.isNaN(Date.parse(input.valid_from))) {
      throw new RegistryCoreError('PUBLIC_KEY_WINDOW_INVALID', 'valid_from must be an ISO-8601 timestamp.');
    }
    if (input.valid_to && Number.isNaN(Date.parse(input.valid_to))) {
      throw new RegistryCoreError('PUBLIC_KEY_WINDOW_INVALID', 'valid_to must be an ISO-8601 timestamp.');
    }
    if (input.valid_from && input.valid_to && input.valid_from >= input.valid_to) {
      throw new RegistryCoreError('PUBLIC_KEY_WINDOW_INVALID', 'valid_from must be before valid_to.');
    }
    if (input.supersedes_key_ref) {
      if (input.supersedes_key_ref === input.key_ref) {
        throw new RegistryCoreError('PUBLIC_KEY_ROTATION_INVALID', 'A key cannot supersede itself.');
      }
      const previous = await this.getTrustedPublicKey({ key_ref: input.supersedes_key_ref });
      if (!previous) {
        throw new RegistryCoreError('PUBLIC_KEY_NOT_FOUND', 'Superseded trusted public key not found.');
      }
      if (stringOrUndefined(previous.public_key.properties['trust_status']) === 'revoked') {
        throw new RegistryCoreError(
          'PUBLIC_KEY_ROTATION_INVALID',
          'A revoked key cannot be superseded; revocation is a compromise signal, not a rotation.',
        );
      }
      const previousPem = await this.readTrustedPublicKeyMaterial(previous);
      if (previousPem && normalizePem(previousPem.public_key_pem) === normalizedPem) {
        throw new RegistryCoreError(
          'PUBLIC_KEY_ROTATION_INVALID',
          'Rotation must introduce new key material; the superseded key has the same PEM.',
        );
      }
    }
    const artifact = await this.deps.cas.put({
      bytes: Buffer.from(normalizedPem, 'utf8'),
      media_type: 'application/x-pem-file',
      original_path: `trusted-keys/${sanitizePathSegment(input.key_ref)}.pem`,
    });
    const artifactNodeUrn = artifactUrn(artifact.sha256);
    const keyUrn = publicKeyUrn(input.key_ref);

    await this.deps.graph.upsertNode({
      urn: artifactNodeUrn,
      entity_type: 'ARTIFACT',
      properties: {
        sha256: artifact.sha256,
        size_bytes: artifact.size_bytes,
        media_type: artifact.media_type,
        original_path: artifact.original_path,
        governance_role: 'trusted_public_key',
      },
    });
    await this.deps.graph.upsertNode({
      urn: keyUrn,
      entity_type: 'PUBLIC_KEY',
      properties: {
        key_ref: input.key_ref,
        algorithm: input.algorithm,
        trust_status: 'trusted',
        created_at: nowIso(),
        ...(input.owner ? { owner: input.owner } : {}),
        ...(input.trust_scope ? { trust_scope: input.trust_scope } : {}),
        ...(input.transparency_log_ref ? { transparency_log_ref: input.transparency_log_ref } : {}),
        ...(input.inclusion_proof_ref ? { inclusion_proof_ref: input.inclusion_proof_ref } : {}),
        ...(input.supersedes_key_ref ? { supersedes_key_ref: input.supersedes_key_ref } : {}),
        ...(input.valid_from ? { valid_from: input.valid_from } : {}),
        ...(input.valid_to ? { valid_to: input.valid_to } : {}),
      },
    });
    await this.deps.graph.upsertEdge({
      from_urn: keyUrn,
      to_urn: artifactNodeUrn,
      predicate: 'sg:definedBy',
      properties: {},
    });
    if (input.supersedes_key_ref) {
      const previous = await this.getTrustedPublicKey({ key_ref: input.supersedes_key_ref });
      if (!previous) {
        throw new RegistryCoreError('PUBLIC_KEY_NOT_FOUND', 'Superseded trusted public key not found.');
      }
      const supersededAt = nowIso();
      await this.deps.graph.upsertNode({
        urn: previous.public_key.urn,
        entity_type: 'PUBLIC_KEY',
        properties: {
          ...previous.public_key.properties,
          trust_status: 'superseded',
          superseded_by_key_ref: input.key_ref,
          superseded_at: supersededAt,
          ...(stringOrUndefined(previous.public_key.properties['valid_to']) ? {} : { valid_to: supersededAt }),
        },
      });
      await this.deps.graph.upsertEdge({
        from_urn: keyUrn,
        to_urn: previous.public_key.urn,
        predicate: 'sg:supersedesKey',
        properties: {},
      });
      // Rotation evidence: an immutable CAS record of the chain hop, so the
      // rotation history is auditable independently of the mutable key nodes.
      const rotationContent = canonicalJsonString({
        key_ref: input.key_ref,
        supersedes_key_ref: input.supersedes_key_ref,
        algorithm: input.algorithm,
        rotated_at: supersededAt,
        ...(input.owner ? { owner: input.owner } : {}),
      });
      const rotationArtifact = await this.deps.cas.put({
        bytes: Buffer.from(rotationContent, 'utf8'),
        media_type: 'application/json',
        original_path: `generated/key-rotation/${sanitizePathSegment(input.key_ref)}.json`,
      });
      const rotationUrn = artifactUrn(rotationArtifact.sha256);
      await this.deps.graph.upsertNode({
        urn: rotationUrn,
        entity_type: 'ARTIFACT',
        properties: {
          sha256: rotationArtifact.sha256,
          size_bytes: rotationArtifact.size_bytes,
          media_type: rotationArtifact.media_type,
          original_path: rotationArtifact.original_path,
          governance_role: 'key_rotation_evidence',
          key_ref: input.key_ref,
          supersedes_key_ref: input.supersedes_key_ref,
          rotated_at: supersededAt,
        },
      });
      await this.deps.graph.upsertEdge({
        from_urn: keyUrn,
        to_urn: rotationUrn,
        predicate: 'sg:hasRotationEvidence',
        properties: {},
      });
    }

    const created = await this.getTrustedPublicKey({ key_ref: input.key_ref });
    if (!created) {
      throw new RegistryCoreError('PUBLIC_KEY_CREATE_FAILED', 'Failed to create trusted public key.');
    }
    return { value: created, created: true };
  }

  async listTransparencyLogs(input: {
    limit?: number;
    offset?: number;
  }): Promise<{ transparency_logs: import('../ports/registry-service.js').RegistryTransparencyLogSummary[] }> {
    const nodes = await this.deps.graph.listNodesByType('TRANSPARENCY_LOG', {
      ...(typeof input.limit === 'number' ? { limit: input.limit } : {}),
      ...(typeof input.offset === 'number' ? { offset: input.offset } : {}),
    });
    return {
      transparency_logs: nodes.map((node) => ({
        log_urn: node.urn,
        log_id: String(node.properties['log_id'] ?? node.urn),
        origin: String(node.properties['origin'] ?? ''),
        checkpoint_key_ref: String(node.properties['checkpoint_key_ref'] ?? ''),
        ...(typeof node.properties['trust_status'] === 'string'
          ? { trust_status: node.properties['trust_status'] as string }
          : {}),
        ...(stringOrUndefined(node.properties['revoked_at'])
          ? { revoked_at: String(node.properties['revoked_at']) }
          : {}),
        ...(stringOrUndefined(node.properties['revoked_by'])
          ? { revoked_by: String(node.properties['revoked_by']) }
          : {}),
        ...(stringOrUndefined(node.properties['revoked_reason'])
          ? { revoked_reason: String(node.properties['revoked_reason']) }
          : {}),
      })),
    };
  }

  async getTransparencyLog(input: { log_id: string }): Promise<import('../ports/registry-service.js').RegistryTransparencyLogDetails | null> {
    const node = await this.deps.graph.getNode(transparencyLogUrn(input.log_id));
    if (!node || node.entity_type !== 'TRANSPARENCY_LOG') return null;
    const keyEdges = await this.deps.graph.listEdgesFrom(node.urn, 'sg:usesCheckpointKey');
    const checkpointKeyUrn = keyEdges[0]?.to_urn;
    const checkpointKey = checkpointKeyUrn ? await this.deps.graph.getNode(checkpointKeyUrn) : null;
    const witnessEdges = await this.deps.graph.listEdgesFrom(node.urn, 'sg:trustedByWitness');
    const witnessQuorumRequired = numberOrUndefined(node.properties['witness_quorum']) ?? 0;
    const currentCheckpointArtifactUrn = stringOrUndefined(node.properties['current_checkpoint_artifact_urn']);
    const currentCheckpoint = currentCheckpointArtifactUrn
      ? await this.getTransparencyCheckpointDetails(currentCheckpointArtifactUrn, {
          witness_quorum_required: witnessQuorumRequired,
          log_urn: node.urn,
        })
      : null;
    const gossipEvents = await this.listTransparencyGossipEvents(node.urn);
    const witnessPolicyHistory = await this.readTransparencyWitnessPolicyHistory(node.urn);
    const witnessPolicy = witnessPolicyHistory[witnessPolicyHistory.length - 1];
    const checkpointEdges = await this.deps.graph.listEdgesFrom(node.urn, 'sg:hasCheckpoint');
    const checkpoints = (
      await Promise.all(
        checkpointEdges.map((edge) =>
          this.getTransparencyCheckpointDetails(edge.to_urn, {
            witness_quorum_required: witnessQuorumRequired,
            log_urn: node.urn,
          }),
        ),
      )
    ).filter((value): value is import('../ports/registry-service.js').RegistryTransparencyCheckpointDetails => Boolean(value))
      .sort((left, right) => left.tree_size - right.tree_size);
    return {
      transparency_log: {
        urn: node.urn,
        properties: node.properties,
      },
      ...(checkpointKey && checkpointKey.entity_type === 'PUBLIC_KEY'
        ? {
            checkpoint_key: {
              key_urn: checkpointKey.urn,
              key_ref: String(checkpointKey.properties['key_ref'] ?? checkpointKey.urn),
            },
          }
        : {}),
      ...(currentCheckpoint ? { current_checkpoint: currentCheckpoint } : {}),
      checkpoints,
      witnesses: (
        await Promise.all(
          witnessEdges.map(async (edge) => {
            const witness = await this.deps.graph.getNode(edge.to_urn);
            if (!witness || witness.entity_type !== 'TRANSPARENCY_WITNESS') return null;
            return {
              witness_urn: witness.urn,
              witness_id: String(witness.properties['witness_id'] ?? witness.urn),
              key_ref: String(witness.properties['key_ref'] ?? ''),
              ...(typeof witness.properties['trust_status'] === 'string'
                ? { trust_status: witness.properties['trust_status'] as string }
                : {}),
              ...(stringOrUndefined(witness.properties['revoked_at'])
                ? { revoked_at: String(witness.properties['revoked_at']) }
                : {}),
              ...(stringOrUndefined(witness.properties['revoked_by'])
                ? { revoked_by: String(witness.properties['revoked_by']) }
                : {}),
              ...(stringOrUndefined(witness.properties['revoked_reason'])
                ? { revoked_reason: String(witness.properties['revoked_reason']) }
                : {}),
            };
          }),
        )
      ).filter((value): value is import('../ports/registry-service.js').RegistryTransparencyWitnessSummary => Boolean(value)),
      gossip_events: gossipEvents,
      ...(witnessPolicy ? { witness_policy: witnessPolicy } : {}),
    };
  }

  async createTransparencyWitnessPolicy(
    input: import('../ports/registry-service.js').CreateTransparencyWitnessPolicyInput,
  ): Promise<CreateResult<import('../ports/registry-service.js').RegistryTransparencyWitnessPolicy>> {
    if (
      typeof input.expected_version !== 'number' ||
      !Number.isSafeInteger(input.expected_version) ||
      input.expected_version < 0 ||
      input.expected_version > 1_000_000
    ) {
      throw new RegistryCoreError(
        'TRANSPARENCY_WITNESS_POLICY_INVALID',
        'expected_version must be a non-negative integer.',
      );
    }
    let policy;
    try {
      policy = normalizeTransparencyWitnessPolicy(input.policy);
    } catch (err) {
      throw new RegistryCoreError(
        'TRANSPARENCY_WITNESS_POLICY_INVALID',
        err instanceof WitnessPolicyError ? err.message : 'Invalid witness policy.',
      );
    }
    let logId: string;
    try {
      logId = normalizeGossipPeerLogId(input.log_id);
    } catch {
      throw new RegistryCoreError('TRANSPARENCY_WITNESS_POLICY_INVALID', 'Invalid transparency log id.');
    }
    const log = await this.getTransparencyLog({ log_id: logId });
    if (!log) {
      throw new RegistryCoreError('TRANSPARENCY_LOG_NOT_FOUND', 'Transparency log not found.');
    }
    this.assertTransparencyLogTrusted(log);
    const history = await this.readTransparencyWitnessPolicyHistory(log.transparency_log.urn);
    const current = history[history.length - 1];
    const currentVersion = current?.policy_version ?? 0;
    if (currentVersion !== input.expected_version) {
      if (
        current &&
        current.policy_version === input.expected_version + 1 &&
        witnessPolicyCanonicalString(current.policy) === witnessPolicyCanonicalString(policy)
      ) {
        return { value: current, created: false };
      }
      throw new RegistryCoreError(
        'TRANSPARENCY_WITNESS_POLICY_CONFLICT',
        `Witness policy version conflict: expected ${input.expected_version}, current ${currentVersion}.`,
      );
    }
    const policyVersion = input.expected_version + 1;
    const createdAt = nowIso();
    const content = witnessPolicyEnvelope({
      log_id: logId,
      policy_version: policyVersion,
      policy,
      created_by: input.created_by,
      created_at: createdAt,
    });
    const sha256 = sha256Hex(Buffer.from(content, 'utf8'));
    const artifact = await this.deps.cas.put({
      bytes: Buffer.from(content, 'utf8'),
      media_type: 'application/json',
      original_path: `transparency/witness-policies/${sanitizePathSegment(logId)}/${policyVersion}.json`,
    });
    if (artifact.sha256 !== sha256) {
      throw new RegistryCoreError(
        'TRANSPARENCY_WITNESS_POLICY_CONFLICT',
        'Witness policy CAS returned an unexpected digest.',
      );
    }
    const urn = `urn:sg:transparency-witness-policy:${encodeURIComponent(logId)}:${policyVersion}`;
    const proposed: GraphNode = {
      urn,
      entity_type: 'TRANSPARENCY_WITNESS_POLICY',
      properties: {
        log_id: logId,
        policy_version: policyVersion,
        required_quorum: policy.required_quorum,
        allowed_witness_ids: policy.allowed_witness_ids,
        allowed_witness_algorithms: policy.allowed_witness_algorithms,
        ...(policy.max_checkpoint_age_seconds !== null
          ? { max_checkpoint_age_seconds: policy.max_checkpoint_age_seconds }
          : {}),
        artifact_urn: artifactUrn(sha256),
        sha256,
        created_by: input.created_by,
        created_at: createdAt,
      },
    };
    const inserted = await this.deps.graph.insertNodeIfAbsent(proposed);
    if (
      !inserted.created ||
      inserted.node.entity_type !== 'TRANSPARENCY_WITNESS_POLICY' ||
      stringOrUndefined(inserted.node.properties['sha256']) !== sha256
    ) {
      throw new RegistryCoreError(
        'TRANSPARENCY_WITNESS_POLICY_CONFLICT',
        `Witness policy version raced with different content for ${logId}.`,
      );
    }
    await this.deps.graph.upsertEdge({
      from_urn: log.transparency_log.urn,
      to_urn: urn,
      predicate: 'sg:hasWitnessPolicy',
      properties: { policy_version: policyVersion },
    });
    const record = await this.toTransparencyWitnessPolicyRecord(inserted.node);
    return { value: record, created: true };
  }

  async getTransparencyWitnessPolicy(input: {
    log_id: string;
  }): Promise<{ log_id: string; current_policy: import('../ports/registry-service.js').RegistryTransparencyWitnessPolicy | null; history: import('../ports/registry-service.js').RegistryTransparencyWitnessPolicy[] }> {
    let logId: string;
    try {
      logId = normalizeGossipPeerLogId(input.log_id);
    } catch {
      throw new RegistryCoreError('TRANSPARENCY_WITNESS_POLICY_INVALID', 'Invalid transparency log id.');
    }
    const log = await this.getTransparencyLog({ log_id: logId });
    if (!log) {
      throw new RegistryCoreError('TRANSPARENCY_LOG_NOT_FOUND', 'Transparency log not found.');
    }
    const history = await this.readTransparencyWitnessPolicyHistory(log.transparency_log.urn);
    return {
      log_id: logId,
      current_policy: history[history.length - 1] ?? null,
      history,
    };
  }

  private async readTransparencyWitnessPolicyHistory(
    logUrn: string,
  ): Promise<import('../ports/registry-service.js').RegistryTransparencyWitnessPolicy[]> {
    const edges = await this.deps.graph.listEdgesFrom(logUrn, 'sg:hasWitnessPolicy');
    const records: import('../ports/registry-service.js').RegistryTransparencyWitnessPolicy[] = [];
    for (const edge of edges) {
      const node = await this.deps.graph.getNode(edge.to_urn);
      if (!node || node.entity_type !== 'TRANSPARENCY_WITNESS_POLICY') {
        throw new RegistryCoreError(
          'TRANSPARENCY_WITNESS_POLICY_INVALID',
          'Stored witness policy record is missing or corrupt.',
        );
      }
      records.push(await this.toTransparencyWitnessPolicyRecord(node));
    }
    records.sort((left, right) => left.policy_version - right.policy_version);
    for (let index = 1; index < records.length; index += 1) {
      if (records[index]!.policy_version <= records[index - 1]!.policy_version) {
        throw new RegistryCoreError(
          'TRANSPARENCY_WITNESS_POLICY_INVALID',
          'Stored witness policy history has duplicate or non-monotonic versions.',
        );
      }
    }
    return records;
  }

  private async toTransparencyWitnessPolicyRecord(
    node: GraphNode,
  ): Promise<import('../ports/registry-service.js').RegistryTransparencyWitnessPolicy> {
    const version = node.properties['policy_version'];
    const logId = stringOrUndefined(node.properties['log_id']);
    const sha256 = stringOrUndefined(node.properties['sha256']);
    const artifact = stringOrUndefined(node.properties['artifact_urn']);
    const createdBy = stringOrUndefined(node.properties['created_by']);
    const createdAt = stringOrUndefined(node.properties['created_at']);
    let policy;
    try {
      policy = normalizeTransparencyWitnessPolicy({
        required_quorum: node.properties['required_quorum'],
        ...(node.properties['allowed_witness_ids'] !== undefined
          ? { allowed_witness_ids: node.properties['allowed_witness_ids'] }
          : {}),
        ...(node.properties['allowed_witness_algorithms'] !== undefined
          ? { allowed_witness_algorithms: node.properties['allowed_witness_algorithms'] }
          : {}),
        ...(node.properties['max_checkpoint_age_seconds'] !== undefined
          ? { max_checkpoint_age_seconds: node.properties['max_checkpoint_age_seconds'] }
          : {}),
      });
    } catch {
      throw new RegistryCoreError(
        'TRANSPARENCY_WITNESS_POLICY_INVALID',
        'Stored witness policy record is corrupt.',
      );
    }
    if (
      typeof version !== 'number' ||
      !Number.isSafeInteger(version) ||
      version < 1 ||
      !logId ||
      !sha256 ||
      !artifact ||
      artifact !== artifactUrn(sha256) ||
      !createdBy ||
      !createdAt
    ) {
      throw new RegistryCoreError(
        'TRANSPARENCY_WITNESS_POLICY_INVALID',
        'Stored witness policy record is incomplete or corrupt.',
      );
    }
    return {
      policy_version: version,
      artifact_urn: artifact,
      sha256,
      log_id: logId,
      policy,
      created_by: createdBy,
      created_at: createdAt,
    };
  }

  private async evaluateTransparencyWitnessPolicy(
    log: import('../ports/registry-service.js').RegistryTransparencyLogDetails,
    witnessChecks: Array<{
      witness_id: string;
      verification_status: string;
    }>,
    checkpoint: import('../ports/registry-service.js').RegistryTransparencyCheckpointDetails | null,
  ): Promise<import('../ports/registry-service.js').RegistryTransparencyWitnessPolicyEvaluation | null> {
    const record = log.witness_policy;
    if (!record) return null;
    const witnessById = new Map(log.witnesses.map((witness) => [witness.witness_id, witness]));
    const eligible: string[] = [];
    for (const check of witnessChecks) {
      if (check.verification_status !== 'verified') continue;
      if (eligible.includes(check.witness_id)) continue;
      if (
        record.policy.allowed_witness_ids.length > 0 &&
        !record.policy.allowed_witness_ids.includes(check.witness_id)
      ) {
        continue;
      }
      if (record.policy.allowed_witness_algorithms.length > 0) {
        const summary = witnessById.get(check.witness_id);
        const material = summary?.key_ref
          ? await this.resolveTrustedPublicKeyMaterial(summary.key_ref)
          : null;
        if (!material || !record.policy.allowed_witness_algorithms.includes(material.algorithm)) {
          continue;
        }
      }
      eligible.push(check.witness_id);
    }
    eligible.sort();
    const violations: string[] = [];
    if (eligible.length < record.policy.required_quorum) {
      violations.push('witness_policy_quorum_unmet');
    }
    let checkpointAgeSeconds: number | null = null;
    if (record.policy.max_checkpoint_age_seconds !== null) {
      const occurredAt = checkpoint?.occurred_at;
      const occurredMs = occurredAt ? Date.parse(occurredAt) : Number.NaN;
      if (!checkpoint) {
        violations.push('checkpoint_missing');
      } else if (!Number.isFinite(occurredMs)) {
        violations.push('checkpoint_freshness_unavailable');
      } else {
        checkpointAgeSeconds = Math.max(0, Math.floor((Date.parse(nowIso()) - occurredMs) / 1000));
        if (checkpointAgeSeconds > record.policy.max_checkpoint_age_seconds) {
          violations.push('checkpoint_too_old');
        }
      }
    }
    return {
      policy_version: record.policy_version,
      policy_artifact_urn: record.artifact_urn,
      policy_sha256: record.sha256,
      required_quorum: record.policy.required_quorum,
      allowed_witness_ids: record.policy.allowed_witness_ids,
      allowed_witness_algorithms: record.policy.allowed_witness_algorithms,
      max_checkpoint_age_seconds: record.policy.max_checkpoint_age_seconds,
      eligible_witness_ids: eligible,
      eligible_witness_count: eligible.length,
      checkpoint_age_seconds: checkpointAgeSeconds,
      satisfied: violations.length === 0,
      violations,
    };
  }

  async createTransparencyLog(input: import('../ports/registry-service.js').CreateTransparencyLogInput): Promise<CreateResult<import('../ports/registry-service.js').RegistryTransparencyLogDetails>> {
    const existing = await this.getTransparencyLog({ log_id: input.log_id });
    if (existing) {
      const properties = existing.transparency_log.properties;
      if (stringOrUndefined(properties['trust_status']) === 'revoked') {
        throw new RegistryCoreError(
          'TRANSPARENCY_LOG_REVOKED',
          `Transparency log ${input.log_id} is revoked and cannot be recreated; register a new log identity.`,
        );
      }
      if (
        stringOrUndefined(properties['origin']) === input.origin &&
        stringOrUndefined(properties['checkpoint_key_ref']) === input.checkpoint_key_ref &&
        stringOrUndefined(properties['log_type']) === input.log_type &&
        stringOrUndefined(properties['trust_scope']) === input.trust_scope &&
        stringOrUndefined(properties['valid_from']) === input.valid_from &&
        stringOrUndefined(properties['valid_to']) === input.valid_to &&
        numberOrUndefined(properties['witness_quorum']) === input.witness_quorum &&
        stringOrUndefined(properties['trust_status']) === 'trusted'
      ) {
        return { value: existing, created: false };
      }
      throw new RegistryCoreError('TRANSPARENCY_LOG_CREATE_CONFLICT', 'Transparency log already exists with different state.');
    }
    this.assertTransparencyWindowValid(input);
    const checkpointKey = await this.resolveTrustedPublicKeyMaterial(input.checkpoint_key_ref);
    if (!checkpointKey) {
      throw new RegistryCoreError('TRANSPARENCY_LOG_INVALID_CHECKPOINT_KEY', 'Checkpoint verification key must exist and be trusted.');
    }
    const logUrn = transparencyLogUrn(input.log_id);
    await this.deps.graph.upsertNode({
      urn: logUrn,
      entity_type: 'TRANSPARENCY_LOG',
      properties: {
        log_id: input.log_id,
        origin: input.origin,
        checkpoint_key_ref: input.checkpoint_key_ref,
        trust_status: 'trusted',
        created_at: nowIso(),
        ...(input.log_type ? { log_type: input.log_type } : {}),
        ...(input.trust_scope ? { trust_scope: input.trust_scope } : {}),
        ...(input.valid_from ? { valid_from: input.valid_from } : {}),
        ...(input.valid_to ? { valid_to: input.valid_to } : {}),
        ...(typeof input.witness_quorum === 'number' ? { witness_quorum: input.witness_quorum } : {}),
      },
    });
    await this.deps.graph.upsertEdge({
      from_urn: logUrn,
      to_urn: checkpointKey.key_urn,
      predicate: 'sg:usesCheckpointKey',
      properties: {},
    });
    const created = await this.getTransparencyLog({ log_id: input.log_id });
    if (!created) {
      throw new RegistryCoreError('TRANSPARENCY_LOG_CREATE_FAILED', 'Failed to create transparency log.');
    }
    return { value: created, created: true };
  }

  async revokeTransparencyLog(
    input: import('../ports/registry-service.js').RevokeTransparencyLogInput,
  ): Promise<import('../ports/registry-service.js').RegistryTransparencyLogDetails> {
    const log = await this.getTransparencyLog({ log_id: input.log_id });
    if (!log) throw new RegistryCoreError('TRANSPARENCY_LOG_NOT_FOUND', 'Transparency log not found.');
    const properties = log.transparency_log.properties;
    if (stringOrUndefined(properties['trust_status']) === 'revoked') {
      return log;
    }
    // Log revocation is immediate and fail-closed: verification reads report
    // log_revoked and all trust-state writes refuse until a new log identity is
    // registered.
    await this.deps.graph.upsertNode({
      urn: log.transparency_log.urn,
      entity_type: 'TRANSPARENCY_LOG',
      properties: {
        ...properties,
        trust_status: 'revoked',
        revoked_at: nowIso(),
        revoked_by: input.author,
        ...(input.reason ? { revoked_reason: input.reason } : {}),
      },
    });
    const updated = await this.getTransparencyLog({ log_id: input.log_id });
    if (!updated) throw new RegistryCoreError('TRANSPARENCY_LOG_NOT_FOUND', 'Transparency log not found after revoke.');
    return updated;
  }

  private assertTransparencyWindowValid(input: {
    valid_from?: string | undefined;
    valid_to?: string | undefined;
  }): void {
    if (input.valid_from !== undefined && Number.isNaN(Date.parse(input.valid_from))) {
      throw new RegistryCoreError(
        'TRANSPARENCY_WINDOW_INVALID',
        'valid_from must be an ISO-8601 timestamp.',
      );
    }
    if (input.valid_to !== undefined && Number.isNaN(Date.parse(input.valid_to))) {
      throw new RegistryCoreError(
        'TRANSPARENCY_WINDOW_INVALID',
        'valid_to must be an ISO-8601 timestamp.',
      );
    }
    if (
      input.valid_from !== undefined &&
      input.valid_to !== undefined &&
      Date.parse(input.valid_from) >= Date.parse(input.valid_to)
    ) {
      throw new RegistryCoreError(
        'TRANSPARENCY_WINDOW_INVALID',
        'valid_from must be before valid_to.',
      );
    }
  }

  private assertTransparencyLogTrusted(
    log: import('../ports/registry-service.js').RegistryTransparencyLogDetails,
  ): void {
    const properties = log.transparency_log.properties;
    const status = stringOrUndefined(properties['trust_status']) ?? 'unknown';
    if (status === 'revoked') {
      throw new RegistryCoreError(
        'TRANSPARENCY_LOG_REVOKED',
        'Transparency log is revoked and no longer accepts trust-state writes.',
      );
    }
    if (status !== 'trusted' || !isWithinTrustWindow(properties, nowIso())) {
      throw new RegistryCoreError(
        'TRANSPARENCY_LOG_UNTRUSTED',
        'Transparency log is not currently trusted or is outside its validity window.',
      );
    }
  }

  async createTransparencyWitness(input: import('../ports/registry-service.js').CreateTransparencyWitnessInput): Promise<CreateResult<import('../ports/registry-service.js').RegistryTransparencyLogDetails>> {
    const log = await this.getTransparencyLog({ log_id: input.log_id });
    if (!log) throw new RegistryCoreError('TRANSPARENCY_LOG_NOT_FOUND', 'Transparency log not found.');
    this.assertTransparencyLogTrusted(log);
    this.assertTransparencyWindowValid(input);
    const key = await this.resolveTrustedPublicKeyMaterial(input.key_ref);
    if (!key) {
      throw new RegistryCoreError('TRANSPARENCY_WITNESS_INVALID_KEY', 'Witness verification key must exist and be trusted.');
    }
    const witnessUrn = transparencyWitnessUrn(input.witness_id);
    const existing = await this.deps.graph.getNode(witnessUrn);
    if (existing) {
      if (stringOrUndefined(existing.properties['trust_status']) === 'revoked') {
        throw new RegistryCoreError(
          'TRANSPARENCY_WITNESS_REVOKED',
          `Transparency witness ${input.witness_id} is revoked and cannot be attached to a log; register a new witness identity with distinct key material.`,
        );
      }
      if (
        stringOrUndefined(existing.properties['key_ref']) !== input.key_ref ||
        stringOrUndefined(existing.properties['witness_type']) !== input.witness_type ||
        stringOrUndefined(existing.properties['valid_from']) !== input.valid_from ||
        stringOrUndefined(existing.properties['valid_to']) !== input.valid_to
      ) {
        throw new RegistryCoreError('TRANSPARENCY_WITNESS_CREATE_CONFLICT', 'Transparency witness already exists with different state.');
      }
    } else {
      await this.deps.graph.upsertNode({
        urn: witnessUrn,
        entity_type: 'TRANSPARENCY_WITNESS',
        properties: {
          witness_id: input.witness_id,
          key_ref: input.key_ref,
          trust_status: 'trusted',
          created_at: nowIso(),
          ...(input.witness_type ? { witness_type: input.witness_type } : {}),
          ...(input.valid_from ? { valid_from: input.valid_from } : {}),
          ...(input.valid_to ? { valid_to: input.valid_to } : {}),
        },
      });
      await this.deps.graph.upsertEdge({
        from_urn: witnessUrn,
        to_urn: key.key_urn,
        predicate: 'sg:usesWitnessKey',
        properties: {},
      });
    }
    // Witness independence: one party is one key material per log. A second
    // witness id bound to the same key (by reference or identical PEM) would
    // let a single party multiply its quorum weight; reject it. The same key
    // may witness DIFFERENT logs.
    const attachedWitnessEdges = await this.deps.graph.listEdgesFrom(log.transparency_log.urn, 'sg:trustedByWitness');
    for (const edge of attachedWitnessEdges) {
      if (edge.to_urn === witnessUrn) continue; // idempotent re-attach
      const attached = await this.deps.graph.getNode(edge.to_urn);
      if (!attached || attached.entity_type !== 'TRANSPARENCY_WITNESS') continue;
      const attachedKeyRef = stringOrUndefined(attached.properties['key_ref']);
      const attachedKey = attachedKeyRef ? await this.resolveTrustedPublicKeyMaterial(attachedKeyRef) : null;
      if (
        attachedKeyRef === input.key_ref ||
        (attachedKey && attachedKey.public_key_pem === key.public_key_pem)
      ) {
        throw new RegistryCoreError(
          'TRANSPARENCY_WITNESS_DUPLICATE_KEY',
          `Witness ${String(attached.properties['witness_id'] ?? attached.urn)} already covers this log with the same key material; independent witnesses require distinct keys.`,
        );
      }
    }
    await this.deps.graph.upsertEdge({
      from_urn: log.transparency_log.urn,
      to_urn: witnessUrn,
      predicate: 'sg:trustedByWitness',
      properties: {},
    });
    const updated = await this.getTransparencyLog({ log_id: input.log_id });
    if (!updated) throw new RegistryCoreError('TRANSPARENCY_LOG_NOT_FOUND', 'Transparency log not found after witness attach.');
    return { value: updated, created: !existing };
  }

  async revokeTransparencyWitness(
    input: import('../ports/registry-service.js').RevokeTransparencyWitnessInput,
  ): Promise<import('../ports/registry-service.js').RegistryTransparencyLogDetails> {
    const log = await this.getTransparencyLog({ log_id: input.log_id });
    if (!log) throw new RegistryCoreError('TRANSPARENCY_LOG_NOT_FOUND', 'Transparency log not found.');
    const witnessUrn = transparencyWitnessUrn(input.witness_id);
    const witness = await this.deps.graph.getNode(witnessUrn);
    const attachedEdges = await this.deps.graph.listEdgesFrom(log.transparency_log.urn, 'sg:trustedByWitness');
    if (
      !witness ||
      witness.entity_type !== 'TRANSPARENCY_WITNESS' ||
      !attachedEdges.some((edge) => edge.to_urn === witnessUrn)
    ) {
      throw new RegistryCoreError(
        'TRANSPARENCY_WITNESS_NOT_FOUND',
        'Transparency witness is not attached to this transparency log.',
      );
    }
    if (stringOrUndefined(witness.properties['trust_status']) === 'revoked') {
      return log;
    }
    // Witness identity revocation is immediate and global: the same witness
    // identity may be attached to multiple logs, and every current
    // verification/quorum/checkpoint read resolves the witness trust status.
    await this.deps.graph.upsertNode({
      urn: witness.urn,
      entity_type: 'TRANSPARENCY_WITNESS',
      properties: {
        ...witness.properties,
        trust_status: 'revoked',
        revoked_at: nowIso(),
        revoked_by: input.author,
        ...(input.reason ? { revoked_reason: input.reason } : {}),
      },
    });
    const updated = await this.getTransparencyLog({ log_id: input.log_id });
    if (!updated) throw new RegistryCoreError('TRANSPARENCY_LOG_NOT_FOUND', 'Transparency log not found after witness revoke.');
    return updated;
  }

  /**
   * Current trust posture of a witness identity: attached-aware callers check
   * attachment separately; this resolves the witness node's own status/window
   * and its bound trusted public key material.
   */
  private async isTrustedTransparencyWitness(witnessId: string): Promise<boolean> {
    const witness = await this.deps.graph.getNode(transparencyWitnessUrn(witnessId));
    if (!witness || witness.entity_type !== 'TRANSPARENCY_WITNESS') return false;
    if (stringOrUndefined(witness.properties['trust_status']) !== 'trusted') return false;
    if (!isWithinTrustWindow(witness.properties, nowIso())) return false;
    const keyRef = stringOrUndefined(witness.properties['key_ref']);
    if (!keyRef) return false;
    return Boolean(await this.resolveTrustedPublicKeyMaterial(keyRef));
  }

  /**
   * Spec note-key binding: a signed-note checkpoint for an Ed25519 trusted
   * key must carry a signature whose 4-byte hint is the name-bound spec key
   * hash (bigendian32(SHA256(origin + "\n" + 0x01||pubkey))) — this is how
   * transparency-dev notes bind signatures to key identity. Legacy
   * (non-Ed25519) keys keep their SPKI-hint convention, and the detached
   * `checkpoint_body + checkpoint_signature` submission form is not a note
   * and is not hint-checked.
   */
  private enforceNoteKeyHintForEd25519Checkpoint(input: {
    normalizedCheckpoint: NormalizedCheckpointSubmission;
    public_key_pem: string;
    origin: string;
  }): void {
    if (input.normalizedCheckpoint.note_format !== 'raw_signed_note') return;
    const keyData = noteKeyDataFromPem(input.public_key_pem);
    if (!keyData) return;
    const expectedHint = noteKeyHashBytes(input.origin, keyData).subarray(0, 4);
    const hintMatched = input.normalizedCheckpoint.signatures.some((signature) => {
      const hint = signature.key_hint?.replace(/^base64:/, '') ?? '';
      return hint.length > 0 && Buffer.from(hint, 'base64').equals(expectedHint);
    });
    if (!hintMatched) {
      throw new RegistryCoreError(
        'CHECKPOINT_NOTE_KEY_HINT_MISMATCH',
        `Checkpoint note carries no signature for the trusted key of ${input.origin} (expected hint base64:${expectedHint.toString('base64')}).`,
      );
    }
  }

  /**
   * Waxing-style witness cosignatures: verify every cosignature LINE in a
   * submitted signed note against the log's attached witnesses. Ed25519
   * witness keys are matched by the name-bound spec hint (line signer name +
   * witness key data), legacy PEMs by the SPKI hint. Unknown signer lines
   * stay `unmatched` (spec semantics — stored, not counted); a matched key
   * with an invalid signature, or multiple witnesses matching one line,
   * fails the checkpoint closed. Outcomes are recorded on the normalized
   * signatures so they persist to the checkpoint artifact and details.
   */
  private async verifyNoteCosignatures(input: {
    log_urn: string;
    normalizedCheckpoint: NormalizedCheckpointSubmission;
  }): Promise<void> {
    const { normalizedCheckpoint } = input;
    if (normalizedCheckpoint.note_format !== 'raw_signed_note') return;
    const cosignatures = normalizedCheckpoint.signatures.filter(
      (signature) => signature.signature_role === 'cosignature',
    );
    if (cosignatures.length === 0) return;

    const witnessEdges = await this.deps.graph.listEdgesFrom(input.log_urn, 'sg:trustedByWitness');
    const witnesses: Array<{
      witness_id: string;
      public_key_pem: string;
      key_data: Buffer | null;
      legacy_hint: Buffer | null;
    }> = [];
    for (const edge of witnessEdges) {
      const node = await this.deps.graph.getNode(edge.to_urn);
      if (!node || node.entity_type !== 'TRANSPARENCY_WITNESS') continue;
      if (stringOrUndefined(node.properties['trust_status']) !== 'trusted') continue;
      if (!isWithinTrustWindow(node.properties, nowIso())) continue;
      const keyRef = stringOrUndefined(node.properties['key_ref']);
      const material = keyRef ? await this.resolveTrustedPublicKeyMaterial(keyRef) : null;
      if (!material) continue;
      witnesses.push({
        witness_id: String(node.properties['witness_id'] ?? node.urn),
        public_key_pem: material.public_key_pem,
        key_data: noteKeyDataFromPem(material.public_key_pem),
        legacy_hint: keyHintForPublicKeyPem(material.public_key_pem),
      });
    }

    const message = Buffer.from(normalizedCheckpoint.checkpoint_body, 'utf8');
    for (const signature of cosignatures) {
      const signer = stringOrUndefined(signature.signer);
      const keyHint = stringOrUndefined(signature.key_hint);
      if (!signer || !keyHint) {
        signature.verification = { status: 'unmatched' };
        continue;
      }
      const hint = Buffer.from(keyHint.replace(/^base64:/, ''), 'base64');
      const matches = witnesses.filter((witness) =>
        witness.key_data
          ? noteKeyHashBytes(signer, witness.key_data).subarray(0, 4).equals(hint)
          : Boolean(witness.legacy_hint && witness.legacy_hint.subarray(0, 4).equals(hint)),
      );
      if (matches.length === 0) {
        signature.verification = { status: 'unmatched' };
        continue;
      }
      if (matches.length > 1) {
        signature.verification = { status: 'ambiguous' };
        throw new RegistryCoreError(
          'CHECKPOINT_COSIGNATURE_INVALID',
          `Checkpoint note cosignature ${signature.signature_index} matches multiple trusted witnesses; refusing an ambiguous witness identity.`,
        );
      }
      const witness = matches[0] as (typeof witnesses)[number];
      const valid = verifyNoteSignatureBytes({
        public_key_pem: witness.public_key_pem,
        message,
        signature: Buffer.from(signature.signature.replace(/^base64:/, ''), 'base64'),
      });
      if (!valid) {
        signature.verification = { status: 'invalid' };
        throw new RegistryCoreError(
          'CHECKPOINT_COSIGNATURE_INVALID',
          `Checkpoint note cosignature ${signature.signature_index} (${signer}) matches trusted witness ${witness.witness_id} but is cryptographically invalid.`,
        );
      }
      signature.verification = { status: 'verified', witness_id: witness.witness_id };
    }
  }

  async createTransparencyCheckpoint(input: import('../ports/registry-service.js').CreateTransparencyCheckpointInput) {
    const log = await this.getTransparencyLog({ log_id: input.log_id });
    if (!log) throw new RegistryCoreError('TRANSPARENCY_LOG_NOT_FOUND', 'Transparency log not found.');
    this.assertTransparencyLogTrusted(log);
    const incomingCheckpoint = normalizeCheckpointSubmission(input);
    const occurredAt = nowIso();
    const checkpointFields = parseCheckpointBody(incomingCheckpoint.checkpoint_body);
    if (!checkpointFields) {
      throw new RegistryCoreError('TRANSPARENCY_CHECKPOINT_INVALID', 'Checkpoint body is invalid.');
    }
    if (checkpointFields.origin !== stringOrUndefined(log.transparency_log.properties['origin'])) {
      throw new RegistryCoreError('TRANSPARENCY_CHECKPOINT_INVALID', 'Checkpoint origin does not match trusted transparency log.');
    }
    const checkpointKeyRef = stringOrUndefined(log.transparency_log.properties['checkpoint_key_ref']);
    const checkpointKey = checkpointKeyRef ? await this.resolveTrustedPublicKeyMaterial(checkpointKeyRef) : null;
    if (!checkpointKey) {
      throw new RegistryCoreError('TRANSPARENCY_LOG_INVALID_CHECKPOINT_KEY', 'Trusted checkpoint key could not be resolved.');
    }
    const incomingCheckpointSignatureValid = verifyDetachedSignatureBytes({
      algorithm: checkpointKey.algorithm,
      public_key_pem: checkpointKey.public_key_pem,
      message: incomingCheckpoint.checkpoint_body,
      signature: incomingCheckpoint.checkpoint_signature,
    });
    if (!incomingCheckpointSignatureValid) {
      throw new RegistryCoreError('TRANSPARENCY_CHECKPOINT_SIGNATURE_INVALID', 'Checkpoint signature is invalid.');
    }
    const current = log.current_checkpoint;
    let normalizedCheckpoint = incomingCheckpoint;
    let noteAlreadyValidated = false;
    const sameBodySignedNote =
      current &&
      current.checkpoint_body === incomingCheckpoint.checkpoint_body &&
      typeof current.signed_note === 'string' &&
      current.signed_note.length > 0 &&
      current.signed_note.length <= 40_000
        ? current.signed_note
        : undefined;
    if (sameBodySignedNote && incomingCheckpoint.note_format === 'raw_signed_note') {
      // Raw same-body note resubmissions merge any missing prior cosignature
      // lines so a caller cannot silently drop existing cosignature evidence.
      const priorNote = normalizeCheckpointSubmission({ signed_note: sameBodySignedNote });
      const incomingLines = incomingCheckpoint.signatures
        .map((signature) => signature.raw_signature_line?.trim())
        .filter((line): line is string => Boolean(line));
      const seenLines = new Set(incomingLines);
      const mergedLines = [...incomingLines];
      for (const signature of priorNote.signatures) {
        if (signature.signature_role !== 'cosignature') continue;
        const line = signature.raw_signature_line?.trim();
        if (!line || seenLines.has(line)) continue;
        seenLines.add(line);
        mergedLines.push(line);
      }
      if (mergedLines.length > incomingLines.length) {
        const mergedSignedNote = `${incomingCheckpoint.checkpoint_body}\n${mergedLines.join('\n')}\n`;
        if (mergedSignedNote.length > 40_000) {
          throw new RegistryCoreError(
            'TRANSPARENCY_CHECKPOINT_INVALID',
            'Merged same-body signed note exceeds the maximum size.',
          );
        }
        const merged = normalizeCheckpointSubmission({ signed_note: mergedSignedNote });
        if (
          merged.note_format !== 'raw_signed_note' ||
          merged.checkpoint_body !== incomingCheckpoint.checkpoint_body
        ) {
          throw new RegistryCoreError(
            'TRANSPARENCY_CHECKPOINT_INVALID',
            'Merged same-body signed note is invalid.',
          );
        }
        this.enforceNoteKeyHintForEd25519Checkpoint({
          normalizedCheckpoint: merged,
          public_key_pem: checkpointKey.public_key_pem,
          origin: checkpointFields.origin,
        });
        await this.verifyNoteCosignatures({
          log_urn: log.transparency_log.urn,
          normalizedCheckpoint: merged,
        });
        normalizedCheckpoint = merged;
        noteAlreadyValidated = true;
      }
    }
    if (sameBodySignedNote && incomingCheckpoint.note_format !== 'raw_signed_note') {
      // An attestation-only same-body resubmission arrives as a normalized
      // detached checkpoint. Preserve the existing same-body signed note's
      // cosignature lines after re-validating the note against current trust.
      const preserved = normalizeCheckpointSubmission({ signed_note: sameBodySignedNote });
      if (
        preserved.note_format === 'raw_signed_note' &&
        preserved.checkpoint_body === incomingCheckpoint.checkpoint_body &&
        verifyDetachedSignatureBytes({
          algorithm: checkpointKey.algorithm,
          public_key_pem: checkpointKey.public_key_pem,
          message: preserved.checkpoint_body,
          signature: preserved.checkpoint_signature,
        })
      ) {
        this.enforceNoteKeyHintForEd25519Checkpoint({
          normalizedCheckpoint: preserved,
          public_key_pem: checkpointKey.public_key_pem,
          origin: checkpointFields.origin,
        });
        await this.verifyNoteCosignatures({
          log_urn: log.transparency_log.urn,
          normalizedCheckpoint: preserved,
        });
        normalizedCheckpoint = preserved;
        noteAlreadyValidated = true;
      }
    }
    const checkpointSignatureValid = verifyDetachedSignatureBytes({
      algorithm: checkpointKey.algorithm,
      public_key_pem: checkpointKey.public_key_pem,
      message: normalizedCheckpoint.checkpoint_body,
      signature: normalizedCheckpoint.checkpoint_signature,
    });
    if (!checkpointSignatureValid) {
      throw new RegistryCoreError('TRANSPARENCY_CHECKPOINT_SIGNATURE_INVALID', 'Checkpoint signature is invalid.');
    }
    if (!noteAlreadyValidated) {
      this.enforceNoteKeyHintForEd25519Checkpoint({
        normalizedCheckpoint,
        public_key_pem: checkpointKey.public_key_pem,
        origin: checkpointFields.origin,
      });
      await this.verifyNoteCosignatures({
        log_urn: log.transparency_log.urn,
        normalizedCheckpoint,
      });
    }

    let appendOnlyVerified = true;
    if (current && checkpointFields.tree_size < current.tree_size) {
      throw new RegistryCoreError('TRANSPARENCY_CHECKPOINT_REGRESSION', 'Checkpoint tree size regressed.');
    }
    if (current && checkpointFields.tree_size > current.tree_size) {
      if (!input.consistency_proof) {
        throw new RegistryCoreError('TRANSPARENCY_CONSISTENCY_PROOF_REQUIRED', 'Consistency proof is required for checkpoint growth.');
      }
      appendOnlyVerified = verifyRfc6962ConsistencyProof({
        old_tree_size: input.consistency_proof.previous_tree_size,
        new_tree_size: checkpointFields.tree_size,
        old_root_hash: input.consistency_proof.previous_root_hash,
        new_root_hash: checkpointFields.root_hash,
        proof_hashes: input.consistency_proof.proof_hashes,
      });
      if (
        input.consistency_proof.previous_tree_size !== current.tree_size ||
        input.consistency_proof.previous_root_hash !== current.root_hash
      ) {
        appendOnlyVerified = false;
      }
      if (!appendOnlyVerified) {
        throw new RegistryCoreError('TRANSPARENCY_CONSISTENCY_PROOF_INVALID', 'Consistency proof is invalid.');
      }
    }

    let priorAttestationEdges: Array<{ to_urn: string }> = [];
    if (current && current.checkpoint_body === normalizedCheckpoint.checkpoint_body) {
      priorAttestationEdges = await this.deps.graph.listEdgesFrom(
        current.checkpoint_artifact_urn,
        'sg:hasWitnessAttestation',
      );
    }
    const submittedAttestations = input.witness_attestations ?? [];
    if (
      current &&
      current.checkpoint_body === normalizedCheckpoint.checkpoint_body &&
      current.checkpoint_signature === normalizedCheckpoint.checkpoint_signature &&
      current.note_format === normalizedCheckpoint.note_format &&
      (current.signed_note ?? undefined) === (normalizedCheckpoint.signed_note ?? undefined)
    ) {
      if (submittedAttestations.length === 0) {
        return current;
      }
      const existingAttestationPairs = new Set<string>();
      for (const edge of priorAttestationEdges) {
        const node = await this.deps.graph.getNode(edge.to_urn);
        if (!node || node.entity_type !== 'ARTIFACT') continue;
        const witnessId = stringOrUndefined(node.properties['witness_id']);
        const signature = stringOrUndefined(node.properties['signature']);
        if (witnessId && signature) {
          existingAttestationPairs.add(`${witnessId}\u0000${signature}`);
        }
      }
      if (
        submittedAttestations.every((attestation) =>
          existingAttestationPairs.has(`${attestation.witness_id}\u0000${attestation.signature}`),
        )
      ) {
        // Exact same-body replay with no new evidence is idempotent and does
        // not create another checkpoint/evidence artifact generation.
        return current;
      }
    }

    const checkpointArtifact = await this.deps.cas.put({
      bytes: Buffer.from(
        canonicalJsonString({
          log_id: input.log_id,
          checkpoint_body: normalizedCheckpoint.checkpoint_body,
          checkpoint_signature: normalizedCheckpoint.checkpoint_signature,
          note_format: normalizedCheckpoint.note_format,
          signature_count: normalizedCheckpoint.signature_count,
          signatures: normalizedCheckpoint.signatures,
          ...(normalizedCheckpoint.signed_note ? { signed_note: normalizedCheckpoint.signed_note } : {}),
          ...(normalizedCheckpoint.signed_note_signer
            ? { signed_note_signer: normalizedCheckpoint.signed_note_signer }
            : {}),
          ...(normalizedCheckpoint.signed_note_key_hint
            ? { signed_note_key_hint: normalizedCheckpoint.signed_note_key_hint }
            : {}),
        }),
        'utf8',
      ),
      media_type: 'application/json',
      original_path: `generated/transparency-checkpoint/${sanitizePathSegment(input.log_id)}-${checkpointFields.tree_size}.json`,
    });
    const checkpointArtifactUrn = artifactUrn(checkpointArtifact.sha256);
    await this.deps.graph.upsertNode({
      urn: checkpointArtifactUrn,
      entity_type: 'ARTIFACT',
      properties: {
        sha256: checkpointArtifact.sha256,
        size_bytes: checkpointArtifact.size_bytes,
        media_type: checkpointArtifact.media_type,
        original_path: checkpointArtifact.original_path,
        governance_role: 'transparency_checkpoint',
        log_id: input.log_id,
        tree_size: checkpointFields.tree_size,
        root_hash: checkpointFields.root_hash,
        checkpoint_body: normalizedCheckpoint.checkpoint_body,
        checkpoint_signature: normalizedCheckpoint.checkpoint_signature,
        note_format: normalizedCheckpoint.note_format,
        signed_note_signature_count: normalizedCheckpoint.signature_count,
        signed_note_signatures_json: canonicalJsonString(normalizedCheckpoint.signatures),
        ...(normalizedCheckpoint.signed_note ? { signed_note: normalizedCheckpoint.signed_note } : {}),
        ...(normalizedCheckpoint.signed_note_signer
          ? { signed_note_signer: normalizedCheckpoint.signed_note_signer }
          : {}),
        ...(normalizedCheckpoint.signed_note_key_hint
          ? { signed_note_key_hint: normalizedCheckpoint.signed_note_key_hint }
          : {}),
        occurred_at: occurredAt,
        checkpoint_signature_valid: checkpointSignatureValid,
        append_only_verified: appendOnlyVerified,
      },
    });
    await this.deps.graph.upsertEdge({
      from_urn: log.transparency_log.urn,
      to_urn: checkpointArtifactUrn,
      predicate: 'sg:hasCheckpoint',
      properties: {},
    });

    if (input.consistency_proof) {
      const proofArtifact = await this.deps.cas.put({
        bytes: Buffer.from(
          canonicalJsonString({
            log_id: input.log_id,
            previous_tree_size: input.consistency_proof.previous_tree_size,
            previous_root_hash: input.consistency_proof.previous_root_hash,
            new_tree_size: checkpointFields.tree_size,
            new_root_hash: checkpointFields.root_hash,
            proof_hashes: input.consistency_proof.proof_hashes,
          }),
          'utf8',
        ),
        media_type: 'application/json',
        original_path: `generated/consistency-proof/${sanitizePathSegment(input.log_id)}-${checkpointFields.tree_size}.json`,
      });
      const proofArtifactUrn = artifactUrn(proofArtifact.sha256);
      await this.deps.graph.upsertNode({
        urn: proofArtifactUrn,
        entity_type: 'ARTIFACT',
        properties: {
          sha256: proofArtifact.sha256,
          size_bytes: proofArtifact.size_bytes,
          media_type: proofArtifact.media_type,
          original_path: proofArtifact.original_path,
          governance_role: 'transparency_consistency_proof',
        },
      });
      await this.deps.graph.upsertEdge({
        from_urn: checkpointArtifactUrn,
        to_urn: proofArtifactUrn,
        predicate: 'sg:hasConsistencyProof',
        properties: {},
      });
    }

    // Build prior valid detached-attestation maps for same-body carry-forward
    // and artifact reuse. Reusing the existing immutable attestation artifact
    // avoids fresh CAS copies on resubmission while re-verifying the signature
    // against the current witness trust/key before linking it.
    const priorValidByWitness = new Map<string, { signature: string; artifact_urn: string }>();
    const priorValidArtifactUrns = new Map<string, string>();
    for (const edge of priorAttestationEdges) {
      const priorNode = await this.deps.graph.getNode(edge.to_urn);
      if (
        !priorNode ||
        priorNode.entity_type !== 'ARTIFACT' ||
        priorNode.properties['signature_valid'] !== true
      ) {
        continue;
      }
      const priorWitnessId = stringOrUndefined(priorNode.properties['witness_id']);
      const priorSignature = stringOrUndefined(priorNode.properties['signature']);
      if (!priorWitnessId || !priorSignature) continue;
      const pairKey = `${priorWitnessId}\u0000${priorSignature}`;
      if (!priorValidArtifactUrns.has(pairKey)) {
        priorValidArtifactUrns.set(pairKey, priorNode.urn);
      }
      if (!priorValidByWitness.has(priorWitnessId)) {
        priorValidByWitness.set(priorWitnessId, {
          signature: priorSignature,
          artifact_urn: priorNode.urn,
        });
      }
    }
    if (submittedAttestations.length > 0 || priorValidByWitness.size > 0) {
      const attachedWitnessEdges = await this.deps.graph.listEdgesFrom(log.transparency_log.urn, 'sg:trustedByWitness');
      const attachedWitnessUrns = new Set(attachedWitnessEdges.map((edge) => edge.to_urn));
      const persistAttestation = async (
        attestation: { witness_id: string; signature: string },
        options?: { carry_only?: boolean; reuse_artifact_urn?: string },
      ): Promise<boolean> => {
        const witnessNode = await this.deps.graph.getNode(transparencyWitnessUrn(attestation.witness_id));
        const witnessUsable = Boolean(
          witnessNode &&
            witnessNode.entity_type === 'TRANSPARENCY_WITNESS' &&
            attachedWitnessUrns.has(witnessNode.urn) &&
            stringOrUndefined(witnessNode.properties['trust_status']) === 'trusted' &&
            isWithinTrustWindow(witnessNode.properties, occurredAt),
        );
        const witnessKeyRef = witnessUsable
          ? stringOrUndefined(witnessNode?.properties['key_ref'])
          : undefined;
        const witnessKey = witnessKeyRef ? await this.resolveTrustedPublicKeyMaterial(witnessKeyRef) : null;
        const signatureValid = Boolean(
          witnessKey &&
            verifyDetachedSignatureBytes({
              algorithm: witnessKey.algorithm,
              public_key_pem: witnessKey.public_key_pem,
              message: normalizedCheckpoint.checkpoint_body,
              signature: attestation.signature,
            }),
        );
        if (options?.carry_only && !signatureValid) return false;
        let attestationArtifactUrn: string | undefined;
        if (signatureValid) {
          const pairKey = `${attestation.witness_id}\u0000${attestation.signature}`;
          attestationArtifactUrn =
            options?.reuse_artifact_urn ?? priorValidArtifactUrns.get(pairKey);
        }
        if (attestationArtifactUrn) {
          const existingNode = await this.deps.graph.getNode(attestationArtifactUrn);
          if (
            !existingNode ||
            existingNode.entity_type !== 'ARTIFACT' ||
            existingNode.properties['signature_valid'] !== true ||
            existingNode.properties['log_id'] !== input.log_id ||
            existingNode.properties['checkpoint_body'] !== normalizedCheckpoint.checkpoint_body ||
            existingNode.properties['witness_id'] !== attestation.witness_id ||
            existingNode.properties['signature'] !== attestation.signature
          ) {
            attestationArtifactUrn = undefined;
          }
        }
        if (!attestationArtifactUrn) {
          const attestationArtifact = await this.deps.cas.put({
            bytes: Buffer.from(
              canonicalJsonString({
                log_id: input.log_id,
                witness_id: attestation.witness_id,
                checkpoint_artifact_urn: checkpointArtifactUrn,
                checkpoint_body: normalizedCheckpoint.checkpoint_body,
                occurred_at: occurredAt,
                signature: attestation.signature,
                signature_valid: signatureValid,
              }),
              'utf8',
            ),
            media_type: 'application/json',
            original_path: `generated/witness-attestation/${sanitizePathSegment(input.log_id)}-${sanitizePathSegment(attestation.witness_id)}-${checkpointFields.tree_size}.json`,
          });
          attestationArtifactUrn = artifactUrn(attestationArtifact.sha256);
          await this.deps.graph.upsertNode({
            urn: attestationArtifactUrn,
            entity_type: 'ARTIFACT',
            properties: {
              sha256: attestationArtifact.sha256,
              size_bytes: attestationArtifact.size_bytes,
              media_type: attestationArtifact.media_type,
              original_path: attestationArtifact.original_path,
              governance_role: 'transparency_witness_attestation',
              log_id: input.log_id,
              witness_id: attestation.witness_id,
              checkpoint_artifact_urn: checkpointArtifactUrn,
              checkpoint_body: normalizedCheckpoint.checkpoint_body,
              occurred_at: occurredAt,
              signature: attestation.signature,
              signature_valid: signatureValid,
            },
          });
        }
        await this.deps.graph.upsertEdge({
          from_urn: checkpointArtifactUrn,
          to_urn: attestationArtifactUrn,
          predicate: 'sg:hasWitnessAttestation',
          properties: {},
        });
        return signatureValid;
      };
      const validSubmittedWitnessIds = new Set<string>();
      for (const attestation of submittedAttestations) {
        const signatureValid = await persistAttestation(attestation);
        if (signatureValid) validSubmittedWitnessIds.add(attestation.witness_id);
      }
      for (const [witnessId, prior] of priorValidByWitness.entries()) {
        if (validSubmittedWitnessIds.has(witnessId)) continue;
        await persistAttestation(
          { witness_id: witnessId, signature: prior.signature },
          { carry_only: true, reuse_artifact_urn: prior.artifact_urn },
        );
      }
    }

    await this.deps.graph.upsertNode({
      urn: log.transparency_log.urn,
      entity_type: 'TRANSPARENCY_LOG',
      properties: {
        ...log.transparency_log.properties,
        current_checkpoint_artifact_urn: checkpointArtifactUrn,
      },
    });
    const created = await this.getTransparencyCheckpointDetails(checkpointArtifactUrn, {
      witness_quorum_required: numberOrUndefined(log.transparency_log.properties['witness_quorum']) ?? 0,
      log_urn: log.transparency_log.urn,
    });
    if (!created) throw new RegistryCoreError('TRANSPARENCY_CHECKPOINT_INVALID', 'Failed to read stored checkpoint.');
    return created;
  }

  async createTransparencyCheckpointObservation(
    input: import('../ports/registry-service.js').CreateTransparencyCheckpointObservationInput,
  ): Promise<import('../ports/registry-service.js').RegistryTransparencyCheckpointObservation> {
    const log = await this.getTransparencyLog({ log_id: input.log_id });
    if (!log) throw new RegistryCoreError('TRANSPARENCY_LOG_NOT_FOUND', 'Transparency log not found.');
    this.assertTransparencyLogTrusted(log);
    const normalizedCheckpoint = normalizeCheckpointSubmission(input);
    const checkpointFields = parseCheckpointBody(normalizedCheckpoint.checkpoint_body);
    if (!checkpointFields) throw new RegistryCoreError('TRANSPARENCY_CHECKPOINT_INVALID', 'Checkpoint body is invalid.');
    const checkpointKeyRef = stringOrUndefined(log.transparency_log.properties['checkpoint_key_ref']);
    const checkpointKey = checkpointKeyRef ? await this.resolveTrustedPublicKeyMaterial(checkpointKeyRef) : null;
    if (!checkpointKey) throw new RegistryCoreError('TRANSPARENCY_LOG_INVALID_CHECKPOINT_KEY', 'Trusted checkpoint key could not be resolved.');
    const checkpointSignatureValid = verifyDetachedSignatureBytes({
      algorithm: checkpointKey.algorithm,
      public_key_pem: checkpointKey.public_key_pem,
      message: normalizedCheckpoint.checkpoint_body,
      signature: normalizedCheckpoint.checkpoint_signature,
    });
    if (!checkpointSignatureValid) {
      throw new RegistryCoreError('TRANSPARENCY_CHECKPOINT_SIGNATURE_INVALID', 'Checkpoint signature is invalid.');
    }
    this.enforceNoteKeyHintForEd25519Checkpoint({
      normalizedCheckpoint,
      public_key_pem: checkpointKey.public_key_pem,
      origin: checkpointFields.origin,
    });
    await this.verifyNoteCosignatures({
      log_urn: log.transparency_log.urn,
      normalizedCheckpoint,
    });
    const observedAt = input.observed_at ?? nowIso();
    const payloadProvenance = buildCheckpointPayloadProvenance({
      checkpoint_body: normalizedCheckpoint.checkpoint_body,
      checkpoint_signature: normalizedCheckpoint.checkpoint_signature,
      signed_note: normalizedCheckpoint.signed_note,
      note_format: normalizedCheckpoint.note_format,
    });
    const checkpointArtifact = await this.deps.cas.put({
      bytes: Buffer.from(
        canonicalJsonString({
          log_id: input.log_id,
          checkpoint_body: normalizedCheckpoint.checkpoint_body,
          checkpoint_signature: normalizedCheckpoint.checkpoint_signature,
          note_format: normalizedCheckpoint.note_format,
          parse_strategy: payloadProvenance.parse_strategy,
          payload_sha256: payloadProvenance.payload_sha256,
          signature_count: normalizedCheckpoint.signature_count,
          signatures: normalizedCheckpoint.signatures,
          ...(normalizedCheckpoint.signed_note ? { signed_note: normalizedCheckpoint.signed_note } : {}),
          ...(normalizedCheckpoint.signed_note_signer
            ? { signed_note_signer: normalizedCheckpoint.signed_note_signer }
            : {}),
          ...(normalizedCheckpoint.signed_note_key_hint
            ? { signed_note_key_hint: normalizedCheckpoint.signed_note_key_hint }
            : {}),
        }),
        'utf8',
      ),
      media_type: 'application/json',
      original_path: `generated/transparency-observed-checkpoint/${sanitizePathSegment(input.log_id)}-${checkpointFields.tree_size}.json`,
    });
    const checkpointArtifactUrn = artifactUrn(checkpointArtifact.sha256);
    await this.deps.graph.upsertNode({
      urn: checkpointArtifactUrn,
      entity_type: 'ARTIFACT',
      properties: {
        sha256: checkpointArtifact.sha256,
        size_bytes: checkpointArtifact.size_bytes,
        media_type: checkpointArtifact.media_type,
        original_path: checkpointArtifact.original_path,
        governance_role: 'transparency_observed_checkpoint',
        log_id: input.log_id,
        tree_size: checkpointFields.tree_size,
        root_hash: checkpointFields.root_hash,
        checkpoint_body: normalizedCheckpoint.checkpoint_body,
        checkpoint_signature: normalizedCheckpoint.checkpoint_signature,
        note_format: normalizedCheckpoint.note_format,
        signed_note_signature_count: normalizedCheckpoint.signature_count,
        signed_note_signatures_json: canonicalJsonString(normalizedCheckpoint.signatures),
        ...(normalizedCheckpoint.signed_note ? { signed_note: normalizedCheckpoint.signed_note } : {}),
        ...(normalizedCheckpoint.signed_note_signer
          ? { signed_note_signer: normalizedCheckpoint.signed_note_signer }
          : {}),
        ...(normalizedCheckpoint.signed_note_key_hint
          ? { signed_note_key_hint: normalizedCheckpoint.signed_note_key_hint }
          : {}),
        parse_strategy: payloadProvenance.parse_strategy,
        payload_sha256: payloadProvenance.payload_sha256,
        checkpoint_signature_valid: true,
        occurred_at: observedAt,
      },
    });
    const observationArtifact = await this.deps.cas.put({
      bytes: Buffer.from(
        canonicalJsonString({
          log_id: input.log_id,
          checkpoint_artifact_urn: checkpointArtifactUrn,
          observed_from_type: input.observed_from_type,
          observed_from_id: input.observed_from_id,
          observed_at: observedAt,
          note_format: payloadProvenance.note_format,
          parse_strategy: payloadProvenance.parse_strategy,
          payload_sha256: payloadProvenance.payload_sha256,
          ...(input.source_channel ? { source_channel: input.source_channel } : {}),
          ...(input.observer_id ? { observer_id: input.observer_id } : {}),
          ...(input.observer_type ? { observer_type: input.observer_type } : {}),
          ...(input.relay_from_type ? { relay_from_type: input.relay_from_type } : {}),
          ...(input.relay_from_id ? { relay_from_id: input.relay_from_id } : {}),
          ...(typeof input.relay_hop_count === 'number' ? { relay_hop_count: input.relay_hop_count } : {}),
          ...(input.source_checkpoint_occurred_at
            ? { source_checkpoint_occurred_at: input.source_checkpoint_occurred_at }
            : {}),
        }),
        'utf8',
      ),
      media_type: 'application/json',
      original_path: `generated/transparency-observation/${sanitizePathSegment(input.log_id)}-${sanitizePathSegment(input.observed_from_id)}.json`,
    });
    const observationArtifactUrn = artifactUrn(observationArtifact.sha256);
    await this.deps.graph.upsertNode({
      urn: observationArtifactUrn,
      entity_type: 'ARTIFACT',
      properties: {
        sha256: observationArtifact.sha256,
        size_bytes: observationArtifact.size_bytes,
        media_type: observationArtifact.media_type,
        original_path: observationArtifact.original_path,
        governance_role: 'transparency_checkpoint_observation',
        log_id: input.log_id,
        checkpoint_artifact_urn: checkpointArtifactUrn,
        observed_from_type: input.observed_from_type,
        observed_from_id: input.observed_from_id,
        observed_at: observedAt,
        note_format: payloadProvenance.note_format,
        parse_strategy: payloadProvenance.parse_strategy,
        payload_sha256: payloadProvenance.payload_sha256,
        ...(input.source_channel ? { source_channel: input.source_channel } : {}),
        ...(input.observer_id ? { observer_id: input.observer_id } : {}),
        ...(input.observer_type ? { observer_type: input.observer_type } : {}),
        ...(input.relay_from_type ? { relay_from_type: input.relay_from_type } : {}),
        ...(input.relay_from_id ? { relay_from_id: input.relay_from_id } : {}),
        ...(typeof input.relay_hop_count === 'number' ? { relay_hop_count: input.relay_hop_count } : {}),
        ...(input.source_checkpoint_occurred_at
          ? { source_checkpoint_occurred_at: input.source_checkpoint_occurred_at }
          : {}),
      },
    });
    await this.deps.graph.upsertEdge({
      from_urn: log.transparency_log.urn,
      to_urn: observationArtifactUrn,
      predicate: 'sg:observedCheckpoint',
      properties: {},
    });
    return {
      observation_artifact_urn: observationArtifactUrn,
      observed_from_type: input.observed_from_type,
      observed_from_id: input.observed_from_id,
      observed_at: observedAt,
      checkpoint_artifact_urn: checkpointArtifactUrn,
      tree_size: checkpointFields.tree_size,
      root_hash: checkpointFields.root_hash,
      note_format: payloadProvenance.note_format,
      parse_strategy: payloadProvenance.parse_strategy,
      payload_sha256: payloadProvenance.payload_sha256,
      ...(input.source_channel ? { source_channel: input.source_channel } : {}),
      ...(input.observer_id ? { observer_id: input.observer_id } : {}),
      ...(input.observer_type ? { observer_type: input.observer_type } : {}),
      ...(input.relay_from_type ? { relay_from_type: input.relay_from_type } : {}),
      ...(input.relay_from_id ? { relay_from_id: input.relay_from_id } : {}),
      ...(typeof input.relay_hop_count === 'number' ? { relay_hop_count: input.relay_hop_count } : {}),
      ...(input.source_checkpoint_occurred_at
        ? { source_checkpoint_occurred_at: input.source_checkpoint_occurred_at }
        : {}),
    };
  }

  /**
   * Witness-side checkpoint evidence: a witness may only gossip a
   * checkpoint it has cryptographically endorsed — a valid attestation
   * artifact or a verified note cosignature bound to its witness id.
   */
  private async witnessHasCheckpointEvidence(witnessId: string, checkpointArtifactUrn: string): Promise<boolean> {
    const checkpointNode = await this.deps.graph.getNode(checkpointArtifactUrn);
    if (!checkpointNode) return false;
    const signatures =
      parseTransparencyNoteSignatures(checkpointNode.properties['signed_note_signatures_json']) ?? [];
    if (
      signatures.some(
        (signature) => signature.verification?.status === 'verified' && signature.verification.witness_id === witnessId,
      )
    ) {
      return true;
    }
    const attestationEdges = await this.deps.graph.listEdgesFrom(checkpointArtifactUrn, 'sg:hasWitnessAttestation');
    for (const edge of attestationEdges) {
      const attestation = await this.deps.graph.getNode(edge.to_urn);
      if (
        attestation &&
        attestation.properties['witness_id'] === witnessId &&
        attestation.properties['signature_valid'] === true
      ) {
        return true;
      }
    }
    return false;
  }

  async createTransparencyGossipEvent(
    input: import('../ports/registry-service.js').CreateTransparencyGossipEventInput,
  ): Promise<import('../ports/registry-service.js').RegistryTransparencyGossipEvent> {
    const log = await this.getTransparencyLog({ log_id: input.log_id });
    if (!log) throw new RegistryCoreError('TRANSPARENCY_LOG_NOT_FOUND', 'Transparency log not found.');
    this.assertTransparencyLogTrusted(log);
    const fromWitness = await this.deps.graph.getNode(transparencyWitnessUrn(input.from_witness_id));
    const toWitness = await this.deps.graph.getNode(transparencyWitnessUrn(input.to_witness_id));
    if (!fromWitness || fromWitness.entity_type !== 'TRANSPARENCY_WITNESS') {
      throw new RegistryCoreError('TRANSPARENCY_GOSSIP_INVALID_WITNESS', 'Source witness not found.');
    }
    if (!toWitness || toWitness.entity_type !== 'TRANSPARENCY_WITNESS') {
      throw new RegistryCoreError('TRANSPARENCY_GOSSIP_INVALID_WITNESS', 'Target witness not found.');
    }
    const checkpoint = await this.getTransparencyCheckpointDetails(input.checkpoint_artifact_urn);
    if (!checkpoint) {
      throw new RegistryCoreError('TRANSPARENCY_CHECKPOINT_INVALID', 'Referenced checkpoint not found.');
    }
    // Gossip provenance is fail-closed: only witnesses attached to THIS log
    // may gossip, the source witness must hold cryptographic evidence for
    // the checkpoint (attestation or verified cosignature), and relay claims
    // must resolve to a verified prior event with a consistent chain depth.
    const attachedWitnessEdges = await this.deps.graph.listEdgesFrom(log.transparency_log.urn, 'sg:trustedByWitness');
    const attachedWitnessUrns = new Set(attachedWitnessEdges.map((edge) => edge.to_urn));
    if (!attachedWitnessUrns.has(fromWitness.urn) || !attachedWitnessUrns.has(toWitness.urn)) {
      throw new RegistryCoreError(
        'TRANSPARENCY_GOSSIP_UNTRUSTED_WITNESS',
        'Gossip requires source and target witnesses attached to this transparency log.',
      );
    }
    if (
      !(await this.isTrustedTransparencyWitness(input.from_witness_id)) ||
      !(await this.isTrustedTransparencyWitness(input.to_witness_id))
    ) {
      throw new RegistryCoreError(
        'TRANSPARENCY_GOSSIP_UNTRUSTED_WITNESS',
        'Gossip requires source and target witnesses that are currently trusted and bound to a trusted in-window key.',
      );
    }
    if (!(await this.witnessHasCheckpointEvidence(input.from_witness_id, input.checkpoint_artifact_urn))) {
      throw new RegistryCoreError(
        'TRANSPARENCY_GOSSIP_UNVERIFIED_SOURCE',
        `Witness ${input.from_witness_id} has no valid attestation or verified cosignature for this checkpoint; a witness can only gossip a checkpoint it has endorsed.`,
      );
    }
    let relayHopCount = 1;
    let relayedFromEventUrn: string | undefined;
    if (input.relayed_by_id) {
      const relayer = await this.deps.graph.getNode(transparencyWitnessUrn(input.relayed_by_id));
      if (!relayer || relayer.entity_type !== 'TRANSPARENCY_WITNESS') {
        throw new RegistryCoreError(
          'TRANSPARENCY_GOSSIP_RELAY_UNVERIFIED',
          `Relaying witness not found: ${input.relayed_by_id}`,
        );
      }
      if (!(await this.isTrustedTransparencyWitness(input.relayed_by_id))) {
        throw new RegistryCoreError(
          'TRANSPARENCY_GOSSIP_RELAY_UNVERIFIED',
          `Relaying witness ${input.relayed_by_id} is not currently trusted and bound to a trusted in-window key.`,
        );
      }
      const relayerSentEdges = await this.deps.graph.listEdgesFrom(relayer.urn, 'sg:sentGossipEvent');
      let prior: { urn: string; hopCount: number } | null = null;
      for (const edge of relayerSentEdges) {
        const node = await this.deps.graph.getNode(edge.to_urn);
        if (
          node &&
          node.entity_type === 'TRANSPARENCY_GOSSIP_EVENT' &&
          node.properties['log_id'] === input.log_id &&
          node.properties['checkpoint_artifact_urn'] === input.checkpoint_artifact_urn &&
          node.properties['to_witness_id'] === input.from_witness_id
        ) {
          const hop =
            numberOrUndefined(node.properties['relay_hop_count']) ??
            (stringOrUndefined(node.properties['relayed_by_id']) ? 2 : 1);
          prior = { urn: node.urn, hopCount: hop };
          break;
        }
      }
      if (!prior) {
        throw new RegistryCoreError(
          'TRANSPARENCY_GOSSIP_RELAY_UNVERIFIED',
          `No prior gossip event relays this checkpoint from ${input.relayed_by_id} to ${input.from_witness_id}; relay claims must be verifiable.`,
        );
      }
      relayHopCount = prior.hopCount + 1;
      if (typeof input.relay_hop_count === 'number' && input.relay_hop_count !== relayHopCount) {
        throw new RegistryCoreError(
          'TRANSPARENCY_GOSSIP_RELAY_HOP_INVALID',
          `relay_hop_count ${input.relay_hop_count} does not match the verified chain depth ${relayHopCount}.`,
        );
      }
      relayedFromEventUrn = prior.urn;
    } else if (typeof input.relay_hop_count === 'number' && input.relay_hop_count !== 1) {
      throw new RegistryCoreError(
        'TRANSPARENCY_GOSSIP_RELAY_HOP_INVALID',
        'A direct gossip event has chain depth 1; relay_hop_count above 1 requires relayed_by_id with a verified chain.',
      );
    }
    const sentGossipEdges = await this.deps.graph.listEdgesFrom(fromWitness.urn, 'sg:sentGossipEvent');
    for (const sentEdge of sentGossipEdges) {
      const existingNode = await this.deps.graph.getNode(sentEdge.to_urn);
      if (!existingNode || existingNode.entity_type !== 'TRANSPARENCY_GOSSIP_EVENT') continue;
      if (
        existingNode.properties['log_id'] !== input.log_id ||
        existingNode.properties['from_witness_id'] !== input.from_witness_id ||
        existingNode.properties['to_witness_id'] !== input.to_witness_id ||
        existingNode.properties['checkpoint_artifact_urn'] !== input.checkpoint_artifact_urn ||
        existingNode.properties['event_type'] !== 'checkpoint_gossip'
      ) {
        continue;
      }
      const existingRelayedBy = stringOrUndefined(existingNode.properties['relayed_by_id']);
      const existingRelayedFrom = stringOrUndefined(existingNode.properties['relayed_from_event_urn']);
      if (input.relayed_by_id) {
        if (
          existingRelayedBy !== input.relayed_by_id ||
          existingRelayedFrom !== relayedFromEventUrn
        ) {
          continue;
        }
      } else if (existingRelayedBy || existingRelayedFrom) {
        continue;
      }
      // Direct and relayed gossip events are idempotent per delivery tuple so
      // scheduled/retried witness agents cannot grow the graph unboundedly.
      const existing = buildTransparencyGossipEventRecord(existingNode, checkpoint);
      if (existing) return existing;
    }
    const payloadProvenance = buildCheckpointPayloadProvenance({
      checkpoint_body: checkpoint.checkpoint_body,
      checkpoint_signature: checkpoint.checkpoint_signature,
      signed_note: checkpoint.signed_note,
      note_format: checkpoint.note_format,
    });
    const occurredAt = input.occurred_at ?? nowIso();
    // Deterministic tuple-derived event id + atomic insertNodeIfAbsent make
    // concurrent identical gossip writes converge on one event instead of a
    // check-then-create race producing duplicate nodes.
    const eventId = sha256Hex(
      Buffer.from(
        canonicalJsonString({
          log_id: input.log_id,
          from_witness_id: input.from_witness_id,
          to_witness_id: input.to_witness_id,
          checkpoint_artifact_urn: input.checkpoint_artifact_urn,
          ...(input.relayed_by_id
            ? {
                relayed_by_id: input.relayed_by_id,
                relayed_from_event_urn: relayedFromEventUrn,
              }
            : {}),
        }),
        'utf8',
      ),
    );
    const urn = transparencyGossipEventUrn(eventId);
    const allocation = await this.deps.graph.insertNodeIfAbsent({
      urn,
      entity_type: 'TRANSPARENCY_GOSSIP_EVENT',
      properties: {
        event_id: eventId,
        log_id: input.log_id,
        from_witness_id: input.from_witness_id,
        to_witness_id: input.to_witness_id,
        checkpoint_artifact_urn: input.checkpoint_artifact_urn,
        occurred_at: occurredAt,
        event_type: 'checkpoint_gossip',
        note_format: payloadProvenance.note_format,
        parse_strategy: payloadProvenance.parse_strategy,
        payload_sha256: payloadProvenance.payload_sha256,
        ...(input.source_channel ? { source_channel: input.source_channel } : {}),
        ...(input.relayed_by_id ? { relayed_by_id: input.relayed_by_id } : {}),
        relay_hop_count: relayHopCount,
        ...(relayedFromEventUrn ? { relayed_from_event_urn: relayedFromEventUrn } : {}),
        ...((input.source_checkpoint_occurred_at ?? checkpoint.occurred_at)
          ? { source_checkpoint_occurred_at: input.source_checkpoint_occurred_at ?? checkpoint.occurred_at }
          : {}),
      },
    });
    const durableEvent = buildTransparencyGossipEventRecord(allocation.node, checkpoint);
    if (
      allocation.node.entity_type !== 'TRANSPARENCY_GOSSIP_EVENT' ||
      !durableEvent ||
      durableEvent.log_id !== input.log_id ||
      durableEvent.from_witness_id !== input.from_witness_id ||
      durableEvent.to_witness_id !== input.to_witness_id ||
      durableEvent.checkpoint_artifact_urn !== input.checkpoint_artifact_urn ||
      durableEvent.relay_hop_count !== relayHopCount ||
      stringOrUndefined(allocation.node.properties['relayed_by_id']) !== input.relayed_by_id ||
      stringOrUndefined(allocation.node.properties['relayed_from_event_urn']) !== relayedFromEventUrn
    ) {
      throw new RegistryCoreError(
        'TRANSPARENCY_GOSSIP_EVENT_CONFLICT',
        'Stored transparency gossip event identity does not match its delivery tuple.',
      );
    }
    await this.deps.graph.upsertEdge({
      from_urn: fromWitness.urn,
      to_urn: urn,
      predicate: 'sg:sentGossipEvent',
      properties: {},
    });
    await this.deps.graph.upsertEdge({
      from_urn: toWitness.urn,
      to_urn: urn,
      predicate: 'sg:receivedGossipEvent',
      properties: {},
    });
    await this.deps.graph.upsertEdge({
      from_urn: urn,
      to_urn: input.checkpoint_artifact_urn,
      predicate: 'sg:aboutCheckpoint',
      properties: {},
    });
    if (relayedFromEventUrn) {
      await this.deps.graph.upsertEdge({
        from_urn: urn,
        to_urn: relayedFromEventUrn,
        predicate: 'sg:relayedFromEvent',
        properties: {},
      });
    }
    return durableEvent;
  }

  /**
   * Cross-log witness coverage: for every witness attached to any log, how
   * many checkpoints it holds cryptographic evidence for (valid attestation
   * or verified cosignature), per log and in total. Read-only observability
   * for the witness network — no scoring, no writes.
   */
  async getTransparencyWitnessCoverage(
    input?: { include_scoring?: boolean },
  ): Promise<import('../ports/registry-service.js').RegistryTransparencyWitnessCoverage> {
    const logIds = [
      ...new Set(
        (await this.deps.graph.listNodesByType('TRANSPARENCY_LOG'))
          .map((node) => stringOrUndefined(node.properties['log_id']))
          .filter((logId): logId is string => Boolean(logId)),
      ),
    ].sort();
    const coverage = new Map<
      string,
      {
        trust_status?: string;
        revoked_at?: string;
        revoked_by?: string;
        revoked_reason?: string;
        logs: Array<{
          log_id: string;
          log_trust_status?: string;
          checkpoints_witnessed: number;
          last_witnessed_at?: string;
        }>;
        checkpoints: number;
        last?: string;
      }
    >();
    const witnessTrustCache = new Map<string, boolean>();
    const perLogCheckpointCounts = new Map<string, number>();
    let newestCheckpointAt: string | undefined;
    for (const logId of logIds) {
      const log = await this.getTransparencyLog({ log_id: logId });
      if (!log) continue;
      const logProperties = log.transparency_log.properties;
      const logTrustStatus = stringOrUndefined(logProperties['trust_status']) ?? 'unknown';
      const logCurrentlyTrusted =
        logTrustStatus === 'trusted' && isWithinTrustWindow(logProperties, nowIso());
      const checkpoints = [...log.checkpoints].sort((left, right) =>
        left.checkpoint_artifact_urn.localeCompare(right.checkpoint_artifact_urn),
      );
      perLogCheckpointCounts.set(logId, logCurrentlyTrusted ? checkpoints.length : 0);
      if (logCurrentlyTrusted) {
        for (const checkpoint of checkpoints) {
          const occurredAt = checkpoint.occurred_at;
          if (occurredAt && (!newestCheckpointAt || occurredAt > newestCheckpointAt)) {
            newestCheckpointAt = occurredAt;
          }
        }
      }
      const witnesses = [...log.witnesses].sort((left, right) =>
        left.witness_id.localeCompare(right.witness_id),
      );
      for (const witness of witnesses) {
        const entry = coverage.get(witness.witness_id) ?? {
          logs: [],
          checkpoints: 0,
          ...(witness.trust_status ? { trust_status: witness.trust_status } : {}),
          ...(witness.revoked_at ? { revoked_at: witness.revoked_at } : {}),
          ...(witness.revoked_by ? { revoked_by: witness.revoked_by } : {}),
          ...(witness.revoked_reason ? { revoked_reason: witness.revoked_reason } : {}),
        };
        let witnessTrusted = witnessTrustCache.get(witness.witness_id);
        if (witnessTrusted === undefined) {
          witnessTrusted =
            witness.trust_status === 'trusted' &&
            (await this.isTrustedTransparencyWitness(witness.witness_id));
          witnessTrustCache.set(witness.witness_id, witnessTrusted);
        }
        let witnessed = 0;
        let last: string | undefined;
        if (logCurrentlyTrusted && witnessTrusted) {
          for (const checkpoint of checkpoints) {
            if (
              await this.witnessHasCheckpointEvidence(
                witness.witness_id,
                checkpoint.checkpoint_artifact_urn,
              )
            ) {
              witnessed += 1;
              const occurredAt = checkpoint.occurred_at;
              if (occurredAt && (!last || occurredAt > last)) last = occurredAt;
            }
          }
        }
        entry.logs.push({
          log_id: logId,
          log_trust_status: logTrustStatus,
          checkpoints_witnessed: witnessed,
          ...(last ? { last_witnessed_at: last } : {}),
        });
        entry.checkpoints += witnessed;
        if (last && (!entry.last || last > entry.last)) entry.last = last;
        coverage.set(witness.witness_id, entry);
      }
    }
    const witnesses = [...coverage.entries()]
      .map(([witness_id, entry]) => ({
        witness_id,
        ...(entry.trust_status ? { trust_status: entry.trust_status } : {}),
        ...(entry.revoked_at ? { revoked_at: entry.revoked_at } : {}),
        ...(entry.revoked_by ? { revoked_by: entry.revoked_by } : {}),
        ...(entry.revoked_reason ? { revoked_reason: entry.revoked_reason } : {}),
        logs: entry.logs,
        logs_witnessed: entry.logs.filter((log) => log.checkpoints_witnessed > 0).length,
        checkpoints_witnessed: entry.checkpoints,
        ...(entry.last ? { last_witnessed_at: entry.last } : {}),
      }))
      .sort((left, right) => left.witness_id.localeCompare(right.witness_id));
    if (input?.include_scoring) {
      for (const witness of witnesses) {
        const checkpointsAvailable = witness.logs.reduce(
          (sum, log) => sum + (perLogCheckpointCounts.get(log.log_id) ?? 0),
          0,
        );
        Object.assign(witness, {
          scoring: computeWitnessTrustScoring({
            logs_attached: witness.logs.length,
            logs_total: logIds.length,
            logs_witnessed: witness.logs_witnessed,
            checkpoints_witnessed: witness.checkpoints_witnessed,
            checkpoints_available: checkpointsAvailable,
            ...(witness.last_witnessed_at ? { last_witnessed_at: witness.last_witnessed_at } : {}),
            ...(newestCheckpointAt ? { newest_checkpoint_at: newestCheckpointAt } : {}),
          }),
        });
      }
    }
    return {
      totals: {
        logs: logIds.length,
        witnesses: witnesses.length,
        cross_log_witnesses: witnesses.filter((witness) => witness.logs_witnessed >= 2).length,
      },
      witnesses,
    };
  }

  async getTransparencyLogVerification(input: { log_id: string }): Promise<import('../ports/registry-service.js').RegistryTransparencyLogVerification | null> {    const log = await this.getTransparencyLog({ log_id: input.log_id });
    if (!log) return null;
    const logProperties = log.transparency_log.properties;
    const logTrustStatus = stringOrUndefined(logProperties['trust_status']) ?? 'unknown';
    const logTrustFailure: 'log_revoked' | 'log_untrusted' | undefined =
      logTrustStatus === 'revoked'
        ? 'log_revoked'
        : logTrustStatus !== 'trusted' || !isWithinTrustWindow(logProperties, nowIso())
          ? 'log_untrusted'
          : undefined;
    const checkpoint = log.current_checkpoint;
    const checkpointKeyRef = stringOrUndefined(log.transparency_log.properties['checkpoint_key_ref']);
    const checkpointKey = checkpointKeyRef ? await this.resolveTrustedPublicKeyMaterial(checkpointKeyRef) : null;
    const checkpointChain = await this.analyzeTransparencyCheckpointChain({
      log_id: input.log_id,
      origin: stringOrUndefined(log.transparency_log.properties['origin']) ?? '',
      checkpoints: log.checkpoints,
      checkpointKey,
    });
    if (!checkpoint) {
      const emptyForensics = buildTransparencyObservationForensics({
        log_id: input.log_id,
        observations: [],
        checkpoints: log.checkpoints,
        disagreements: [],
      });
      const emptyPolicy = await this.evaluateTransparencyWitnessPolicy(log, [], null);
      return {
        transparency_log: log,
        checkpoint_signature_valid: false,
        checkpoint_consistency_verified: false,
        trusted_checkpoint_key_resolved: Boolean(checkpointKey),
        witness_quorum_required: numberOrUndefined(log.transparency_log.properties['witness_quorum']) ?? 0,
        witness_quorum_met: false,
        witness_checks: [],
        checkpoint_chain: checkpointChain,
        checkpoint_history: log.checkpoints,
        observations: [],
        ...emptyForensics,
        disagreements: [],
        gossip_events: log.gossip_events,
        ...(emptyPolicy ? { witness_policy: emptyPolicy } : {}),
        verification_status: logTrustFailure ?? 'missing_checkpoint',
      };
    }
    const checkpointBodyFields = parseCheckpointBody(checkpoint.checkpoint_body);
    const checkpointSignatureValid =
      checkpointKey &&
      verifyDetachedSignatureBytes({
        algorithm: checkpointKey.algorithm,
        public_key_pem: checkpointKey.public_key_pem,
        message: checkpoint.checkpoint_body,
        signature: checkpoint.checkpoint_signature,
      });
    const witnessChecks = await this.verifyWitnesses({
      log,
      checkpoint_artifact_urn: checkpoint.checkpoint_artifact_urn,
      checkpoint_body: checkpoint.checkpoint_body,
    });
    const observations = await this.listTransparencyCheckpointObservations(log.transparency_log.urn);
    const gossipEvents = log.gossip_events;
    const disagreements = dedupeTransparencyDisagreements(
      buildTransparencyDisagreements({
        log_id: input.log_id,
        observations,
        checkpoints: log.checkpoints,
      }),
    );
    const forensics = buildTransparencyObservationForensics({
      log_id: input.log_id,
      observations,
      checkpoints: log.checkpoints,
      disagreements,
    });
    const quorum = numberOrUndefined(log.transparency_log.properties['witness_quorum']) ?? 0;
    const validWitnesses = witnessChecks.filter((check) => check.verification_status === 'verified').length;
    const witnessQuorumMet = validWitnesses >= quorum;
    const witnessPolicyEvaluation = await this.evaluateTransparencyWitnessPolicy(
      log,
      witnessChecks,
      checkpoint,
    );
    return {
      transparency_log: log,
      checkpoint_signature_valid: Boolean(checkpointSignatureValid),
      checkpoint_consistency_verified: Boolean(checkpoint.append_only_verified),
      trusted_checkpoint_key_resolved: Boolean(checkpointKey),
      witness_quorum_required: quorum,
      witness_quorum_met: witnessQuorumMet,
      witness_checks: witnessChecks,
      checkpoint_chain: checkpointChain,
      checkpoint_history: log.checkpoints,
      observations,
      ...forensics,
      disagreements,
      gossip_events: gossipEvents,
      ...(witnessPolicyEvaluation ? { witness_policy: witnessPolicyEvaluation } : {}),
      verification_status: logTrustFailure ?? (
        disagreements.length > 0
          ? 'consistency_failure'
          : !checkpointKey
          ? 'missing_checkpoint_key'
          : !checkpointBodyFields || !checkpointSignatureValid
            ? 'checkpoint_signature_invalid'
            : checkpoint.append_only_verified === false
              ? 'consistency_failure'
              : !witnessQuorumMet
                ? 'witness_quorum_unmet'
                : witnessPolicyEvaluation && !witnessPolicyEvaluation.satisfied
                  ? 'witness_policy_unmet'
                  : 'verified'
      ),
    };
  }

  async createGossipPeerAnnouncement(
    input: import('../ports/registry-service.js').CreateGossipPeerAnnouncementInput,
  ): Promise<CreateResult<import('../ports/registry-service.js').RegistryGossipPeerAnnouncement>> {
    let logId: string;
    let tilesBaseUrl: string;
    let witnessIds: string[];
    let validFrom: string;
    let validUntil: string;
    let sequence: number;
    try {
      logId = normalizeGossipPeerLogId(input.log_id);
      tilesBaseUrl = normalizeGossipPeerTilesBaseUrl(input.tiles_base_url);
      witnessIds = normalizeGossipPeerWitnessIds(input.witness_ids);
      sequence = normalizeGossipPeerSequence(input.sequence);
      const window = normalizeGossipPeerValidityWindow({
        valid_from: input.valid_from,
        valid_until: input.valid_until,
        nowMs: Date.parse(nowIso()),
      });
      validFrom = window.valid_from;
      validUntil = window.valid_until;
    } catch (err) {
      throw new RegistryCoreError(
        'GOSSIP_PEER_ANNOUNCEMENT_INVALID',
        err instanceof Error ? err.message : 'Invalid gossip peer announcement.',
      );
    }
    if (
      !input.signature ||
      typeof input.signature.key_ref !== 'string' ||
      input.signature.key_ref.length < 1 ||
      input.signature.key_ref.length > 500 ||
      typeof input.signature.algorithm !== 'string' ||
      input.signature.algorithm.length < 1 ||
      input.signature.algorithm.length > 100 ||
      typeof input.signature.signature !== 'string' ||
      input.signature.signature.length < 1 ||
      input.signature.signature.length > 20_000
    ) {
      throw new RegistryCoreError(
        'GOSSIP_PEER_ANNOUNCEMENT_INVALID',
        'Gossip peer announcement requires a bounded key_ref, algorithm, and signature.',
      );
    }
    const log = await this.getTransparencyLog({ log_id: logId });
    if (!log) {
      throw new RegistryCoreError('TRANSPARENCY_LOG_NOT_FOUND', 'Transparency log not found.');
    }
    this.assertTransparencyLogTrusted(log);
    const resolvedKey = await this.resolveTrustedPublicKeyMaterial(input.signature.key_ref);
    if (!resolvedKey) {
      throw new RegistryCoreError(
        'GOSSIP_PEER_ANNOUNCEMENT_KEY_UNTRUSTED',
        'Gossip peer announcement signer key_ref does not resolve to a trusted, unexpired public key.',
      );
    }
    const logCheckpointKeyRef = stringOrUndefined(log.transparency_log.properties['checkpoint_key_ref']);
    if (logCheckpointKeyRef !== input.signature.key_ref) {
      throw new RegistryCoreError(
        'GOSSIP_PEER_ANNOUNCEMENT_KEY_UNTRUSTED',
        "Gossip peer announcements must be signed by the transparency log's trusted checkpoint key.",
      );
    }
    if (input.signature.algorithm !== resolvedKey.algorithm) {
      throw new RegistryCoreError(
        'GOSSIP_PEER_ANNOUNCEMENT_SIGNATURE_INVALID',
        'Gossip peer announcement signature algorithm does not match the trusted key algorithm.',
      );
    }
    const message = buildGossipPeerAnnouncementMessage({
      log_id: logId,
      tiles_base_url: tilesBaseUrl,
      witness_ids: witnessIds,
      valid_from: validFrom,
      valid_until: validUntil,
      sequence,
    });
    const signatureValid = verifyDetachedSignatureBytes({
      algorithm: resolvedKey.algorithm,
      public_key_pem: resolvedKey.public_key_pem,
      message,
      signature: input.signature.signature,
    });
    if (!signatureValid) {
      throw new RegistryCoreError(
        'GOSSIP_PEER_ANNOUNCEMENT_SIGNATURE_INVALID',
        'Gossip peer announcement signature does not verify over the canonical announcement.',
      );
    }
    const recordedAt = nowIso();
    const messageSha256 = sha256Hex(Buffer.from(message, 'utf8'));
    const announcementUrn = `urn:sg:gossip-peer-announcement:${encodeURIComponent(logId)}:${sequence}`;
    const content = canonicalJsonString({
      type: GOSSIP_PEER_ANNOUNCEMENT_TYPE,
      log_id: logId,
      tiles_base_url: tilesBaseUrl,
      witness_ids: witnessIds,
      valid_from: validFrom,
      valid_until: validUntil,
      sequence,
      signature_message_sha256: messageSha256,
      signature: {
        key_ref: input.signature.key_ref,
        algorithm: resolvedKey.algorithm,
        signature: input.signature.signature,
      },
    });
    const contentSha256 = sha256Hex(Buffer.from(content, 'utf8'));
    const existing = await this.deps.graph.getNode(announcementUrn);
    if (existing) {
      if (
        existing.entity_type !== 'GOSSIP_PEER_ANNOUNCEMENT' ||
        stringOrUndefined(existing.properties['sha256']) !== contentSha256 ||
        stringOrUndefined(existing.properties['artifact_urn']) !== artifactUrn(contentSha256)
      ) {
        throw new RegistryCoreError(
          'GOSSIP_PEER_ANNOUNCEMENT_CONFLICT',
          `Gossip peer announcement already exists for ${logId} sequence ${sequence} with different content.`,
        );
      }
      const stored = await this.deps.cas.put({
        bytes: Buffer.from(content, 'utf8'),
        media_type: 'application/json',
        original_path: `transparency/gossip-peer-announcements/${sanitizePathSegment(logId)}/${sequence}.json`,
      });
      if (stored.sha256 !== contentSha256) {
        throw new RegistryCoreError(
          'GOSSIP_PEER_ANNOUNCEMENT_CONFLICT',
          'Gossip peer announcement CAS returned an unexpected digest.',
        );
      }
      return {
        value: await this.toGossipPeerAnnouncementRecord(existing, recordedAt),
        created: false,
      };
    }
    const existingForLog = await this.deps.graph.listNodesByType('GOSSIP_PEER_ANNOUNCEMENT');
    let maxSequence = 0;
    for (const node of existingForLog) {
      if (stringOrUndefined(node.properties['log_id']) !== logId) continue;
      const existingSequence = node.properties['sequence'];
      if (typeof existingSequence === 'number' && existingSequence > maxSequence) {
        maxSequence = existingSequence;
      }
    }
    if (maxSequence >= sequence) {
      throw new RegistryCoreError(
        'GOSSIP_PEER_ANNOUNCEMENT_SEQUENCE_CONFLICT',
        `Gossip peer announcement sequence ${sequence} is not greater than existing sequence ${maxSequence} for ${logId}.`,
      );
    }
    const artifact = await this.deps.cas.put({
      bytes: Buffer.from(content, 'utf8'),
      media_type: 'application/json',
      original_path: `transparency/gossip-peer-announcements/${sanitizePathSegment(logId)}/${sequence}.json`,
    });
    if (artifact.sha256 !== contentSha256) {
      throw new RegistryCoreError(
        'GOSSIP_PEER_ANNOUNCEMENT_CONFLICT',
        'Gossip peer announcement CAS returned an unexpected digest.',
      );
    }
    const proposed: GraphNode = {
      urn: announcementUrn,
      entity_type: 'GOSSIP_PEER_ANNOUNCEMENT',
      properties: {
        log_id: logId,
        tiles_base_url: tilesBaseUrl,
        witness_ids: witnessIds,
        valid_from: validFrom,
        valid_until: validUntil,
        sequence,
        signer_key_ref: input.signature.key_ref,
        signature_algorithm: resolvedKey.algorithm,
        signature_message_sha256: messageSha256,
        artifact_urn: artifactUrn(contentSha256),
        sha256: contentSha256,
        recorded_by: input.recorded_by,
        recorded_at: recordedAt,
      },
    };
    const inserted = await this.deps.graph.insertNodeIfAbsent(proposed);
    if (
      !inserted.created ||
      inserted.node.entity_type !== 'GOSSIP_PEER_ANNOUNCEMENT' ||
      stringOrUndefined(inserted.node.properties['sha256']) !== contentSha256
    ) {
      throw new RegistryCoreError(
        'GOSSIP_PEER_ANNOUNCEMENT_CONFLICT',
        `Gossip peer announcement raced with different content for ${logId} sequence ${sequence}.`,
      );
    }
    await this.deps.graph.upsertEdge({
      from_urn: log.transparency_log.urn,
      to_urn: announcementUrn,
      predicate: 'sg:hasGossipPeerAnnouncement',
      properties: { sequence },
    });
    return {
      value: await this.toGossipPeerAnnouncementRecord(inserted.node, recordedAt),
      created: true,
    };
  }

  async listGossipPeerAnnouncements(
    input?: import('../ports/registry-service.js').ListGossipPeerAnnouncementsInput,
  ): Promise<{ announcements: import('../ports/registry-service.js').RegistryGossipPeerAnnouncement[] }> {
    const filterLogId =
      input?.log_id === undefined ? undefined : normalizeGossipPeerLogId(input.log_id);
    const nodes = await this.deps.graph.listNodesByType('GOSSIP_PEER_ANNOUNCEMENT');
    const maxSequenceByLog = new Map<string, number>();
    for (const node of nodes) {
      const logId = stringOrUndefined(node.properties['log_id']);
      const sequence = node.properties['sequence'];
      if (!logId || typeof sequence !== 'number' || !Number.isSafeInteger(sequence) || sequence < 1) {
        throw new RegistryCoreError(
          'GOSSIP_PEER_ANNOUNCEMENT_INVALID',
          'Stored gossip peer announcement is corrupt.',
        );
      }
      maxSequenceByLog.set(logId, Math.max(maxSequenceByLog.get(logId) ?? 0, sequence));
    }
    const nowMs = Date.parse(nowIso());
    const announcements: import('../ports/registry-service.js').RegistryGossipPeerAnnouncement[] = [];
    for (const node of nodes) {
      const logId = stringOrUndefined(node.properties['log_id']);
      if (!logId || (filterLogId !== undefined && logId !== filterLogId)) continue;
      const record = await this.toGossipPeerAnnouncementRecord(
        node,
        nowIso(),
        maxSequenceByLog.get(logId) ?? 0,
        nowMs,
      );
      if (input?.active_only && record.status !== 'active') continue;
      announcements.push(record);
    }
    announcements.sort(
      (left, right) =>
        left.log_id.localeCompare(right.log_id) || right.sequence - left.sequence,
    );
    return { announcements };
  }

  private async toGossipPeerAnnouncementRecord(
    node: GraphNode,
    now: string,
    maxSequence?: number,
    nowMs?: number,
  ): Promise<import('../ports/registry-service.js').RegistryGossipPeerAnnouncement> {
    const logId = normalizeGossipPeerLogId(node.properties['log_id']);
    const sequence = normalizeGossipPeerSequence(node.properties['sequence']);
    const validFrom = stringOrUndefined(node.properties['valid_from']);
    const validUntil = stringOrUndefined(node.properties['valid_until']);
    const sha256 = stringOrUndefined(node.properties['sha256']);
    const artifact = stringOrUndefined(node.properties['artifact_urn']);
    const signerKeyRef = stringOrUndefined(node.properties['signer_key_ref']);
    const signatureAlgorithm = stringOrUndefined(node.properties['signature_algorithm']);
    const signatureMessageSha = stringOrUndefined(node.properties['signature_message_sha256']);
    const recordedBy = stringOrUndefined(node.properties['recorded_by']);
    const recordedAt = stringOrUndefined(node.properties['recorded_at']);
    let tilesBaseUrl: string;
    let witnessIds: string[];
    try {
      tilesBaseUrl = normalizeGossipPeerTilesBaseUrl(node.properties['tiles_base_url']);
      witnessIds = normalizeGossipPeerWitnessIds(node.properties['witness_ids']);
    } catch {
      throw new RegistryCoreError(
        'GOSSIP_PEER_ANNOUNCEMENT_INVALID',
        'Stored gossip peer announcement is corrupt.',
      );
    }
    if (
      !validFrom ||
      !validUntil ||
      !sha256 ||
      !artifact ||
      artifact !== artifactUrn(sha256) ||
      !signerKeyRef ||
      !signatureAlgorithm ||
      !signatureMessageSha ||
      !recordedBy ||
      !recordedAt
    ) {
      throw new RegistryCoreError(
        'GOSSIP_PEER_ANNOUNCEMENT_INVALID',
        'Stored gossip peer announcement is incomplete or corrupt.',
      );
    }
    const effectiveMax = maxSequence ?? sequence;
    const effectiveNowMs = nowMs ?? Date.parse(now);
    return {
      announcement_urn: node.urn,
      announcement_artifact_urn: artifact,
      announcement_sha256: sha256,
      log_id: logId,
      tiles_base_url: tilesBaseUrl,
      witness_ids: witnessIds,
      valid_from: validFrom,
      valid_until: validUntil,
      sequence,
      signer_key_ref: signerKeyRef,
      signature_algorithm: signatureAlgorithm,
      signature_message_sha256: signatureMessageSha,
      recorded_by: recordedBy,
      recorded_at: recordedAt,
      status: gossipPeerAnnouncementStatus({
        valid_from: validFrom,
        valid_until: validUntil,
        sequence,
        max_sequence: effectiveMax,
        now_ms: effectiveNowMs,
      }),
    };
  }

  private async analyzeTransparencyCheckpointChain(input: {
    log_id: string;
    origin: string;
    checkpoints: import('../ports/registry-service.js').RegistryTransparencyCheckpointDetails[];
    checkpointKey: { key_urn: string; algorithm: string; public_key_pem: string } | null;
  }): Promise<import('../ports/registry-service.js').RegistryTransparencyCheckpointChain> {
    const ordered = [...input.checkpoints].sort(
      (left, right) =>
        left.tree_size - right.tree_size ||
        (left.occurred_at ?? '').localeCompare(right.occurred_at ?? '') ||
        left.checkpoint_artifact_urn.localeCompare(right.checkpoint_artifact_urn),
    );
    const entries = ordered.map((checkpoint) => {
      const fields = parseCheckpointBody(checkpoint.checkpoint_body);
      const bodyBindingVerified = Boolean(
        fields &&
          fields.origin === input.origin &&
          fields.tree_size === checkpoint.tree_size &&
          fields.root_hash === checkpoint.root_hash,
      );
      const signatureVerified = input.checkpointKey
        ? verifyDetachedSignatureBytes({
            algorithm: input.checkpointKey.algorithm,
            public_key_pem: input.checkpointKey.public_key_pem,
            message: checkpoint.checkpoint_body,
            signature: checkpoint.checkpoint_signature,
          })
        : null;
      return {
        checkpoint_artifact_urn: checkpoint.checkpoint_artifact_urn,
        tree_size: checkpoint.tree_size,
        root_hash: checkpoint.root_hash,
        body_binding_verified: bodyBindingVerified,
        checkpoint_signature_verified: signatureVerified,
      };
    });
    const links: import('../ports/registry-service.js').RegistryTransparencyCheckpointChainLink[] = [];
    for (let index = 1; index < ordered.length; index += 1) {
      const previous = ordered[index - 1]!;
      const current = ordered[index]!;
      if (current.tree_size === previous.tree_size) {
        const rootConsistent = previous.root_hash === current.root_hash;
        links.push({
          from_checkpoint_artifact_urn: previous.checkpoint_artifact_urn,
          to_checkpoint_artifact_urn: current.checkpoint_artifact_urn,
          from_tree_size: previous.tree_size,
          to_tree_size: current.tree_size,
          relation: 'same_tree_size',
          root_consistent: rootConsistent,
          consistency_proof_verified: null,
          ...(rootConsistent
            ? {}
            : { reason: 'Same-size checkpoints have different root hashes.' }),
        });
        continue;
      }
      const proof = await this.verifyCheckpointConsistencyProofArtifact({
        log_id: input.log_id,
        previous,
        current,
      });
      links.push({
        from_checkpoint_artifact_urn: previous.checkpoint_artifact_urn,
        to_checkpoint_artifact_urn: current.checkpoint_artifact_urn,
        from_tree_size: previous.tree_size,
        to_tree_size: current.tree_size,
        relation: 'growth',
        root_consistent: proof.verified,
        ...(proof.artifact_urn
          ? { consistency_proof_artifact_urn: proof.artifact_urn }
          : {}),
        consistency_proof_verified: proof.verified,
        ...(proof.reason ? { reason: proof.reason } : {}),
      });
    }
    const totalCheckpoints = entries.length;
    const bodyBindingsVerified =
      totalCheckpoints > 0 && entries.every((entry) => entry.body_binding_verified);
    const checkpointSignaturesVerified = input.checkpointKey
      ? totalCheckpoints > 0 &&
        entries.every((entry) => entry.checkpoint_signature_verified === true)
      : null;
    const consistencyLinksVerified = links.every((link) =>
      link.relation === 'same_tree_size'
        ? link.root_consistent
        : link.consistency_proof_verified === true,
    );
    let status: import('../ports/registry-service.js').RegistryTransparencyCheckpointChain['status'];
    if (totalCheckpoints === 0) {
      status = 'empty';
    } else if (
      !bodyBindingsVerified ||
      entries.some((entry) => entry.checkpoint_signature_verified === false)
    ) {
      status = 'checkpoint_invalid';
    } else if (!consistencyLinksVerified) {
      status = 'consistency_failure';
    } else if (!input.checkpointKey) {
      status = 'missing_checkpoint_key';
    } else {
      status = 'verified';
    }
    return {
      status,
      verified: status === 'verified',
      total_checkpoints: totalCheckpoints,
      body_bindings_verified: bodyBindingsVerified,
      checkpoint_signatures_verified: checkpointSignaturesVerified,
      consistency_links_verified: consistencyLinksVerified,
      entries,
      links,
    };
  }

  private async verifyCheckpointConsistencyProofArtifact(input: {
    log_id: string;
    previous: import('../ports/registry-service.js').RegistryTransparencyCheckpointDetails;
    current: import('../ports/registry-service.js').RegistryTransparencyCheckpointDetails;
  }): Promise<{ verified: boolean; artifact_urn?: string; reason?: string }> {
    const edges = await this.deps.graph.listEdgesFrom(
      input.current.checkpoint_artifact_urn,
      'sg:hasConsistencyProof',
    );
    const proofNodes: Array<{ urn: string; properties: Record<string, unknown> }> = [];
    for (const edge of [...edges].sort((left, right) => left.to_urn.localeCompare(right.to_urn))) {
      const node = await this.deps.graph.getNode(edge.to_urn);
      if (!node || node.entity_type !== 'ARTIFACT') {
        return {
          verified: false,
          reason: 'Consistency proof link target is missing or not an artifact.',
        };
      }
      proofNodes.push({ urn: node.urn, properties: node.properties });
    }
    if (proofNodes.length === 0) {
      return {
        verified: false,
        reason: 'No consistency proof artifact is linked to the checkpoint.',
      };
    }
    if (proofNodes.length > 1) {
      return {
        verified: false,
        reason: 'Multiple consistency proof artifacts are linked to the checkpoint.',
      };
    }
    const proofNode = proofNodes[0]!;
    if (proofNode.properties['governance_role'] !== 'transparency_consistency_proof') {
      return {
        artifact_urn: proofNode.urn,
        verified: false,
        reason: 'Consistency proof artifact role is invalid.',
      };
    }
    const sha256 =
      stringOrUndefined(proofNode.properties['sha256']) ?? parseArtifactSha256(proofNode.urn);
    if (!sha256 || proofNode.urn !== artifactUrn(sha256)) {
      return {
        artifact_urn: proofNode.urn,
        verified: false,
        reason: 'Consistency proof artifact identity is invalid.',
      };
    }
    let stored: GetArtifactResult | null;
    try {
      stored = await this.deps.cas.getBySha256(sha256);
    } catch {
      return {
        artifact_urn: proofNode.urn,
        verified: false,
        reason: 'Consistency proof artifact bytes could not be read.',
      };
    }
    if (!stored || !stored.digest_verified || stored.computed_sha256 !== sha256) {
      return {
        artifact_urn: proofNode.urn,
        verified: false,
        reason: 'Consistency proof artifact bytes are missing or do not match their digest.',
      };
    }
    try {
      const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(stored.bytes);
      const decoded: unknown = JSON.parse(text);
      if (!decoded || typeof decoded !== 'object' || Array.isArray(decoded)) {
        throw new Error('Consistency proof artifact must be a JSON object.');
      }
      const record = decoded as Record<string, unknown>;
      const proofHashes = record['proof_hashes'];
      if (
        record['log_id'] !== input.log_id ||
        record['previous_tree_size'] !== input.previous.tree_size ||
        record['previous_root_hash'] !== input.previous.root_hash ||
        record['new_tree_size'] !== input.current.tree_size ||
        record['new_root_hash'] !== input.current.root_hash ||
        !Array.isArray(proofHashes) ||
        proofHashes.length > 10_000 ||
        !proofHashes.every(
          (value) => typeof value === 'string' && value.length > 0 && value.length <= 2_000,
        )
      ) {
        return {
          artifact_urn: proofNode.urn,
          verified: false,
          reason: 'Consistency proof artifact does not bind the adjacent checkpoints.',
        };
      }
      const verified = verifyRfc6962ConsistencyProof({
        old_tree_size: input.previous.tree_size,
        new_tree_size: input.current.tree_size,
        old_root_hash: input.previous.root_hash,
        new_root_hash: input.current.root_hash,
        proof_hashes: proofHashes as string[],
      });
      if (!verified) {
        return {
          artifact_urn: proofNode.urn,
          verified: false,
          reason: 'Consistency proof does not verify the transition between adjacent checkpoints.',
        };
      }
      return { artifact_urn: proofNode.urn, verified: true };
    } catch {
      return {
        artifact_urn: proofNode.urn,
        verified: false,
        reason: 'Consistency proof artifact is unreadable or invalid.',
      };
    }
  }

  async getTransparencyLogTimeline(input: { log_id: string }): Promise<{ events: import('../ports/registry-service.js').RegistryTransparencyTimelineEvent[] } | null> {
    const log = await this.getTransparencyLog({ log_id: input.log_id });
    if (!log) return null;
    const observations = await this.listTransparencyCheckpointObservations(log.transparency_log.urn);
    const disagreements = dedupeTransparencyDisagreements(
      buildTransparencyDisagreements({
        log_id: input.log_id,
        observations,
        checkpoints: log.checkpoints,
      }),
    );
    const witnessAttestations = await this.listWitnessAttestations(log.checkpoints.map((checkpoint) => checkpoint.checkpoint_artifact_urn));
    const events: import('../ports/registry-service.js').RegistryTransparencyTimelineEvent[] = [
      ...log.checkpoints.map((checkpoint) => ({
        event_id: checkpoint.checkpoint_artifact_urn,
        kind: 'checkpoint' as const,
        occurred_at: checkpoint.occurred_at ?? nowIso(),
        summary: `Checkpoint tree size ${checkpoint.tree_size} with root ${checkpoint.root_hash}.`,
        related_urns: [checkpoint.checkpoint_artifact_urn],
      })),
      ...observations.map((observation) => ({
        event_id: observation.observation_artifact_urn,
        kind: 'observation' as const,
        occurred_at: observation.observed_at,
        summary: `Observed checkpoint from ${observation.observed_from_type}:${observation.observed_from_id} at tree size ${observation.tree_size}.`,
        related_urns: [observation.observation_artifact_urn, observation.checkpoint_artifact_urn],
      })),
      ...witnessAttestations.map((attestation) => ({
        event_id: attestation.attestation_artifact_urn,
        kind: 'witness_attestation' as const,
        occurred_at: attestation.occurred_at,
        summary: `Witness ${attestation.witness_id} attested checkpoint ${attestation.checkpoint_artifact_urn}.`,
        related_urns: [attestation.attestation_artifact_urn, attestation.checkpoint_artifact_urn],
      })),
      ...log.gossip_events.map((event) => ({
        event_id: event.gossip_event_urn,
        kind: 'gossip' as const,
        occurred_at: event.occurred_at,
        summary: `Witness ${event.from_witness_id} gossiped checkpoint to ${event.to_witness_id}.`,
        related_urns: [event.gossip_event_urn, event.checkpoint_artifact_urn],
      })),
      ...disagreements.map((disagreement) => ({
        event_id: disagreement.disagreement_id,
        kind: 'disagreement' as const,
        occurred_at: disagreement.occurred_at ?? nowIso(),
        summary: disagreement.reason,
        related_urns: [disagreement.left_checkpoint_artifact_urn, disagreement.right_checkpoint_artifact_urn],
      })),
    ].sort((left, right) => left.occurred_at.localeCompare(right.occurred_at));
    return { events };
  }

  async listAgents(input: {
    harness_name?: string;
    limit?: number;
    offset?: number;
    sort?: 'default' | 'trust';
    tag?: string;
    namespace_id?: string;
  }): Promise<{ agents: import('../ports/registry-service.js').RegistryAgentSummary[] }> {
    if ((input.sort ?? 'default') === 'trust') {
      const ranked = await this.rankedAgentCandidates(input.harness_name, {
        ...(input.namespace_id !== undefined ? { namespace_id: input.namespace_id } : {}),
      });
      const tag = input.tag;
      const filtered = tag ? ranked.filter((candidate) => hasTag(candidate.summary.tags, tag)) : ranked;
      const offset = input.offset ?? 0;
      const limit = input.limit ?? filtered.length;
      return { agents: filtered.slice(offset, offset + limit).map((candidate) => candidate.summary) };
    }

    if (input.namespace_id === undefined && !input.tag && !input.harness_name) {
      const nodes = await this.deps.graph.listNodesByType('AGENT', {
        ...(typeof input.limit === 'number' ? { limit: input.limit } : {}),
        ...(typeof input.offset === 'number' ? { offset: input.offset } : {}),
      });
      return { agents: nodes.map((node) => summarizeAgentNode(node)) };
    }

    // Apply every predicate before pagination so namespace/tag/harness pages
    // are full and deterministic across all graph backends.
    const allNodes = await this.deps.graph.listNodesByType('AGENT');
    const matched = allNodes.filter((node) =>
      (input.namespace_id === undefined || effectiveNamespaceId(node.properties) === input.namespace_id) &&
      (!input.harness_name || node.properties['harness_name'] === input.harness_name) &&
      (!input.tag || hasTag(stringArrayField(node.properties, 'tags'), input.tag)),
    );
    const offset = input.offset ?? 0;
    const limit = input.limit ?? matched.length;
    return { agents: matched.slice(offset, offset + limit).map((node) => summarizeAgentNode(node)) };
  }

  async getAgentByKey(input: { agent_key: string }): Promise<RegistryAgentDetails | null> {
    return await this.getAgentByUrn({ agent_urn: agentUrn(input.agent_key) });
  }

  async getAgentByUrn(input: { agent_urn: string } & ActiveReadPolicy): Promise<RegistryAgentDetails | null> {
    const node = await this.deps.graph.getNode(input.agent_urn);
    if (!node) return null;

    const skillsEdges = await this.deps.graph.listEdgesFrom(node.urn, 'sg:usesSkill');
    const artifactEdges = await this.deps.graph.listEdgesFrom(node.urn, 'sg:definedBy');
    const harnessEdges = await this.deps.graph.listEdgesFrom(node.urn, 'sg:runsOn');
    const { active_version_urn, ...inactiveProperties } = node.properties;
    const activeVersionUrn = stringOrUndefined(active_version_urn);
    const activeVersion = activeVersionUrn ? await this.getAgentVersionByUrn(activeVersionUrn, 'active', input.on_revoked) : null;

    return {
      agent: { urn: node.urn, properties: activeVersion ? node.properties : inactiveProperties },
      ...(activeVersion ? { active_version: activeVersion } : {}),
      skills: dedupeSkillRefs([
        ...skillsEdges.map((e) => ({
          skill_urn: e.to_urn,
          ...(toOptionalStringProp('skill_key', parseSkillKey(e.to_urn))),
        })),
        ...(activeVersion?.skills ?? []),
      ]),
      artifacts: dedupeArtifacts([
        ...artifactEdges.map((e) => ({
          artifact_urn: e.to_urn,
          ...(toOptionalStringProp('sha256', parseArtifactSha256(e.to_urn))),
        })),
        ...(activeVersion?.artifacts ?? []),
      ]),
      harnesses: dedupeHarnessRefs([
        ...harnessEdges.map((e) => ({
          harness_urn: e.to_urn,
          ...(toOptionalStringProp('harness_name', parseHarnessName(e.to_urn))),
        })),
        ...(activeVersion?.harnesses ?? []),
      ]),
    };
  }

  async listAgentVersions(input: { agent_key: string }): Promise<{ versions: RegistryAgentVersionDetails[] }> {
    const agentNodeUrn = agentUrn(input.agent_key);
    const versionEdges = await this.deps.graph.listEdgesFrom(agentNodeUrn, 'sg:hasVersion');
    const versions: RegistryAgentVersionDetails[] = [];
    for (const edge of versionEdges) {
      const got = await this.getAgentVersionByUrn(edge.to_urn);
      if (got) versions.push(got);
    }
    versions.sort((a, b) => getVersionNumber(a.agent_version.properties) - getVersionNumber(b.agent_version.properties));
    return { versions };
  }

  async getActiveAgentVersion(input: { agent_key: string } & ActiveReadPolicy): Promise<RegistryAgentVersionDetails | null> {
    const agent = await this.deps.graph.getNode(agentUrn(input.agent_key));
    const activeUrn = stringOrUndefined(agent?.properties['active_version_urn']);
    if (!activeUrn) return null;
    return await this.getAgentVersionByUrn(activeUrn, 'active', input.on_revoked);
  }

  async getAgentVersion(input: { agent_key: string; version: number }): Promise<RegistryAgentVersionDetails | null> {
    return await this.getAgentVersionByUrn(agentVersionUrn(input.agent_key, input.version));
  }

  async getAgentPublicationEnvelope(input: { agent_key: string; version: number }) {
    const version = await this.getAgentVersion(input);
    if (!version) return null;
    return await this.composeAgentPublicationEnvelope({ version, agent_key: input.agent_key });
  }

  async getAgentPublicationVerification(input: { agent_key: string; version: number }): Promise<RegistryPublicationVerification | null> {
    const version = await this.getAgentVersion(input);
    if (!version) return null;
    const envelope = await this.composeAgentPublicationEnvelope({ version, agent_key: input.agent_key });
    const liveEnvelope = await this.composeAgentPublicationEnvelope({
      version,
      agent_key: input.agent_key,
      prefer_frozen: false,
    });
    return await this.buildPublicationVerification(envelope, liveEnvelope);
  }

  async createAgentDetachedSignature(input: { agent_key: string; version: number } & RegistryDetachedSignatureInput) {
    const version = await this.getAgentVersion(input);
    if (!version) {
      throw new RegistryCoreError('AGENT_VERSION_NOT_FOUND', 'Agent version not found.');
    }
    if (!stringOrUndefined(version.agent_version.properties['published_at'])) {
      throw new RegistryCoreError('AGENT_SIGNATURE_CONFLICT', 'Only published agent versions can receive detached signatures.');
    }
    const envelope = await this.getAgentPublicationEnvelope(input);
    if (!envelope) {
      throw new RegistryCoreError('AGENT_SIGNATURE_CONFLICT', 'Agent publication envelope not available.');
    }
    const signedPayload = input.signed_payload ?? 'canonical_json';
    if (signedPayload === 'canonical_rdf' && !envelope.canonical_rdf_sha256) {
      throw new RegistryCoreError('AGENT_SIGNATURE_CONFLICT', 'Canonical RDF is not available for this publication.');
    }
    if (input.keyless_bundle !== undefined) {
      if (signedPayload === 'canonical_rdf') {
        throw new RegistryCoreError(
          'AGENT_VERSION_KEYLESS_SIGNATURE_INVALID',
          'canonical_rdf keyless signatures must be attached through the prepared publication flow (signed payload bytes are required for verification).',
        );
      }
      return await this.createKeylessDetachedSignature({
        publication_urn: version.agent_version.urn,
        logical_key: input.agent_key,
        signed_payload: signedPayload,
        envelope_sha256: envelope.canonical_json_sha256,
        keyless_bundle: input.keyless_bundle,
        signed_bytes: Buffer.from(envelope.canonical_json, 'utf8'),
        signer: input.signer,
        errorPrefix: 'AGENT_VERSION',
      });
    }
    if (!input.key_ref || !input.algorithm || !input.signature) {
      throw new RegistryCoreError(
        'AGENT_SIGNATURE_CONFLICT',
        'Detached signatures require key_ref, algorithm, and signature (or a keyless bundle).',
      );
    }
    await this.enforceTrustedPublisherOnSignature({
      properties: version.agent_version.properties,
      keyRef: input.key_ref,
      errorCode: 'AGENT_VERSION_SIGNATURE_PUBLISHER_MISMATCH',
    });
    return await this.createDetachedSignature({
      publication_urn: version.agent_version.urn,
      logical_key: input.agent_key,
      envelope_sha256:
        signedPayload === 'canonical_rdf'
          ? (envelope.canonical_rdf_sha256 as string)
          : envelope.canonical_json_sha256,
      signer: input.signer,
      key_ref: input.key_ref,
      algorithm: input.algorithm,
      signature: input.signature,
      errorPrefix: 'AGENT_VERSION',
      ...(input.signed_payload ? { signed_payload: input.signed_payload } : {}),
      ...(input.transparency_log_ref ? { transparency_log_ref: input.transparency_log_ref } : {}),
      ...(input.inclusion_proof_ref ? { inclusion_proof_ref: input.inclusion_proof_ref } : {}),
      ...(input.inclusion_proof ? { inclusion_proof: input.inclusion_proof } : {}),
    });
  }

  async createAgent(input: CreateAgentInput): Promise<CreateResult<RegistryAgentDetails>> {
    requestedNamespaceId(input.namespace_id);
    const agentNodeUrn = agentUrn(input.agent_key);
    const existing = await this.deps.graph.getNode(agentNodeUrn);
    if (existing) {
      const existingView = await this.getAgentByKey({ agent_key: input.agent_key });
      if (!existingView) throw new RegistryCoreError('AGENT_CREATE_FAILED', 'Failed to read existing agent.');
      if (await this.matchesCreateAgentInput(existingView, input)) {
        return { value: existingView, created: false };
      }
      throw new RegistryCoreError('AGENT_CREATE_CONFLICT', 'Agent already exists with different state.');
    }

    const normalizedSkillRefs = await this.resolveAndValidateSkillRefs(input.skill_refs);
    const properties = { policy_version: input.governance?.policy_version, lifecycle_status: 'draft' };
    await this.enforceHumanReviewGate({ properties, action: 'publish', errorCode: 'AGENT_CREATE_CONFLICT' });
    await this.enforcePublicationTrustGates({
      properties,
      operation: 'publish',
      publication_urn: agentVersionUrn(input.agent_key, 1),
      errorCodePrefix: 'AGENT_VERSION',
    });
    const artifactRecord = input.artifact
      ? await this.deps.cas.put({
          bytes: decodeArtifactInput(input.artifact.content, input.artifact.encoding),
          ...(input.artifact.media_type ? { media_type: input.artifact.media_type } : {}),
          ...(input.artifact.original_path ? { original_path: input.artifact.original_path } : {}),
        })
      : undefined;

    const allocation = await this.deps.graph.insertNodeIfAbsent({
      urn: agentNodeUrn,
      entity_type: 'AGENT',
      properties: {
        agent_key: input.agent_key,
        namespace_id: requestedNamespaceId(input.namespace_id),
        ...(input.harness_name ? { harness_name: input.harness_name } : {}),
        ...(input.display_name ? { display_name: input.display_name } : {}),
        ...(input.description ? { description: input.description } : {}),
        ...(resolveAgentSourcePath(input) ? { source_path: resolveAgentSourcePath(input) } : {}),
      },
    });
    if (!allocation.created) {
      throw new RegistryCoreError('AGENT_CREATE_CONFLICT', 'Agent already exists with different state.');
    }

    if (input.harness_name) {
      const harnessNodeUrn = harnessUrn(input.harness_name);
      await this.deps.graph.upsertNode({
        urn: harnessNodeUrn,
        entity_type: 'HARNESS',
        properties: { harness_name: input.harness_name },
      });
      await this.deps.graph.upsertEdge({
        from_urn: agentNodeUrn,
        to_urn: harnessNodeUrn,
        predicate: 'sg:runsOn',
        properties: {},
      });
    }

    if (normalizedSkillRefs) {
      for (const ref of normalizedSkillRefs) {
        await this.deps.graph.upsertEdge({
          from_urn: agentNodeUrn,
          to_urn: ref.skill_urn,
          predicate: 'sg:usesSkill',
          properties: {},
        });
      }
    }

    if (artifactRecord) {
      const artifactNodeUrn = artifactUrn(artifactRecord.sha256);
      await this.deps.graph.upsertNode({
        urn: artifactNodeUrn,
        entity_type: 'ARTIFACT',
        properties: {
          sha256: artifactRecord.sha256,
          size_bytes: artifactRecord.size_bytes,
          ...(artifactRecord.media_type ? { media_type: artifactRecord.media_type } : {}),
          ...(artifactRecord.original_path ? { original_path: artifactRecord.original_path } : {}),
        },
      });
      await this.deps.graph.upsertEdge({
        from_urn: agentNodeUrn,
        to_urn: artifactNodeUrn,
        predicate: 'sg:definedBy',
        properties: {},
      });
    }

    const versionUrn = agentVersionUrn(input.agent_key, 1);
    const publication = buildPublicationGovernance({
      entity_type: 'AGENT_VERSION',
      urn: versionUrn,
      current_properties: {
        agent_key: input.agent_key,
        ...(input.governance?.policy_version ? { policy_version: input.governance.policy_version } : {}),
        version: 1,
        publication_status: 'published',
        active: true,
        ...(input.harness_name ? { harness_name: input.harness_name } : {}),
        ...(input.display_name ? { display_name: input.display_name } : {}),
        ...(input.description ? { description: input.description } : {}),
        ...(resolveAgentSourcePath(input) ? { source_path: resolveAgentSourcePath(input) } : {}),
        ...(artifactRecord ? { artifact_sha256: artifactRecord.sha256 } : {}),
      },
      actor: input.governance?.publisher ?? 'registry-system',
      ...(input.governance ? { governance: input.governance } : {}),
      publishedAt: nowIso(),
    });
    const governanceArtifactDefs = buildDefaultGovernanceArtifacts({
      entity_type: 'AGENT_VERSION',
      logical_key: input.agent_key,
      publication_urn: versionUrn,
      actor: publication.properties['publisher'] as string,
      policy_version: publication.properties['policy_version'] as string,
      validation_report: publication.properties['validation_report'] as string,
    });
    const governanceArtifacts = [];
    for (const definition of governanceArtifactDefs) {
      governanceArtifacts.push(
        await this.createGovernanceArtifact({
          role: definition.role,
          logical_key: input.agent_key,
          publication_urn: versionUrn,
          payload: definition.payload,
        }),
      );
    }

    const versionClaim = await this.deps.graph.insertNodeIfAbsent({
      urn: versionUrn,
      entity_type: 'AGENT_VERSION',
      properties: {
        agent_key: input.agent_key,
        version: 1,
        active: true,
        lifecycle_status: 'published',
        ...(input.harness_name ? { harness_name: input.harness_name } : {}),
        ...(input.display_name ? { display_name: input.display_name } : {}),
        ...(input.description ? { description: input.description } : {}),
        ...(resolveAgentSourcePath(input) ? { source_path: resolveAgentSourcePath(input) } : {}),
        ...(artifactRecord ? { artifact_sha256: artifactRecord.sha256 } : {}),
        ...publication.properties,
      },
    });
    if (!versionClaim.created) {
      throw new RegistryCoreError('AGENT_CREATE_CONFLICT', 'Agent version already exists.');
    }
    await this.deps.graph.upsertEdge({
      from_urn: agentNodeUrn,
      to_urn: versionUrn,
      predicate: 'sg:hasVersion',
      properties: {},
    });

    if (input.harness_name) {
      await this.deps.graph.upsertEdge({
        from_urn: versionUrn,
        to_urn: harnessUrn(input.harness_name),
        predicate: 'sg:runsOn',
        properties: {},
      });
    }
    if (normalizedSkillRefs) {
      for (const ref of normalizedSkillRefs) {
        await this.deps.graph.upsertEdge({
          from_urn: versionUrn,
          to_urn: ref.skill_urn,
          predicate: 'sg:usesSkill',
          properties: {},
        });
      }
    }
    if (artifactRecord) {
      await this.deps.graph.upsertEdge({
        from_urn: versionUrn,
        to_urn: artifactUrn(artifactRecord.sha256),
        predicate: 'sg:definedBy',
        properties: {},
      });
    }
    await this.attachGovernanceArtifacts(versionUrn, governanceArtifacts);
    await this.recordPublicationAppendIntent({
      publication_urn: versionUrn,
      logical_key: input.agent_key,
      entity_type: 'AGENT_VERSION',
      note: 'initial agent publication',
    });
    try {
      await this.setActivePublication(agentNodeUrn, versionUrn);
    } catch (error) {
      const claim = await this.deps.graph.getNode(versionUrn);
      const agent = await this.deps.graph.getNode(agentNodeUrn);
      if (claim?.properties['active'] === true && agent?.properties['active_version_urn'] !== versionUrn) {
        await this.replaceSnapshot(claim.properties, { ...claim, properties: { ...claim.properties, active: false } });
      }
      throw error;
    }

    const created = await this.getAgentByKey({ agent_key: input.agent_key });
    if (!created) throw new RegistryCoreError('AGENT_CREATE_FAILED', 'Failed to create agent.');
    return { value: created, created: true };
  }

  async listSkills(input: {
    limit?: number;
    offset?: number;
    sort?: 'default' | 'trust';
    tag?: string;
    namespace_id?: string;
  }): Promise<{ skills: import('../ports/registry-service.js').RegistrySkillSummary[] }> {
    if ((input.sort ?? 'default') === 'trust') {
      const ranked = await this.rankedSkillCandidates({
        ...(input.namespace_id !== undefined ? { namespace_id: input.namespace_id } : {}),
      });
      const tag = input.tag;
      const filtered = tag ? ranked.filter((candidate) => hasTag(candidate.summary.tags, tag)) : ranked;
      const offset = input.offset ?? 0;
      const limit = input.limit ?? filtered.length;
      return { skills: filtered.slice(offset, offset + limit).map((candidate) => candidate.summary) };
    }

    if (input.namespace_id === undefined && !input.tag) {
      const nodes = await this.deps.graph.listNodesByType('SKILL', {
        ...(typeof input.limit === 'number' ? { limit: input.limit } : {}),
        ...(typeof input.offset === 'number' ? { offset: input.offset } : {}),
      });
      return { skills: nodes.map((node) => summarizeSkillNode(node)) };
    }

    // Filter before limiting, including the legacy-global fallback.
    const allNodes = await this.deps.graph.listNodesByType('SKILL');
    const matched = allNodes.filter((node) =>
      (input.namespace_id === undefined || effectiveNamespaceId(node.properties) === input.namespace_id) &&
      (!input.tag || hasTag(stringArrayField(node.properties, 'tags'), input.tag)),
    );
    const offset = input.offset ?? 0;
    const limit = input.limit ?? matched.length;
    return { skills: matched.slice(offset, offset + limit).map((node) => summarizeSkillNode(node)) };
  }

  async updateTags(input: {
    entity_type: 'SKILL' | 'AGENT';
    logical_key: string;
    tags: string[];
  }): Promise<{ tags: string[] }> {
    const tags = normalizeTags(input.tags);
    const urn = input.entity_type === 'SKILL' ? skillUrn(input.logical_key) : agentUrn(input.logical_key);
    const node = await this.deps.graph.getNode(urn);
    if (!node) {
      throw new RegistryCoreError(`${input.entity_type}_NOT_FOUND`, `${input.entity_type} not found.`);
    }
    await this.replaceSnapshot(node.properties, {
      urn,
      entity_type: input.entity_type,
      properties: { ...node.properties, tags },
    });
    return { tags };
  }

  async searchRegistry(input: {
    query: string;
    type: 'skill' | 'agent' | 'all';
    mode: 'keyword' | 'semantic';
    sort?: 'default' | 'trust';
    connector?: string;
    limit?: number;
    namespace_id?: string;
  }): Promise<import('../ports/registry-service.js').RegistrySearchResult> {
    const limit = Math.min(Math.max(input.limit ?? 20, 1), 50);
    const needle = input.query.toLowerCase();
    const wantSkills = input.type !== 'agent';
    const wantAgents = input.type !== 'skill';
    // Semantic mode is always relevance-ordered; keyword mode honors sort.
    const trustFirst = (input.sort ?? 'trust') !== 'default';
    // Resolve each distinct bound skill-area ontology at most once per search.
    // Registered package versions are immutable, so a request-local cache is
    // safe and avoids repeated artifact scans/R2 reads on D1/Workers.
    const ontologyContexts = new Map<string, Promise<OntologySearchContext>>();
    const ontologyContextFor = (version: string): Promise<OntologySearchContext> => {
      const cached = ontologyContexts.get(version);
      if (cached) return cached;
      const pending = this.resolveSkillAreaOntology(version)
        .then((resolved) => ({
          ontology_version: version,
          document: resolved.document,
          ontology_sha256: resolved.sha256,
          canonical_rdf_sha256: resolved.canonical_rdf_sha256,
        }))
        .catch(() => ({
          ontology_version: version,
          document: null,
          ontology_sha256: null,
          canonical_rdf_sha256: null,
        }));
      ontologyContexts.set(version, pending);
      return pending;
    };

    const skills: import('../ports/registry-service.js').RegistrySearchSkillResult[] = [];
    if (wantSkills) {
      for (const candidate of await this.rankedSkillCandidates({
        sort: trustFirst || input.mode === 'semantic',
        ...(input.namespace_id !== undefined ? { namespace_id: input.namespace_id } : {}),
      })) {
        const boundOntology =
          input.mode === 'semantic'
            ? stringOrUndefined(candidate.versionProperties['ontology_version'])
            : undefined;
        const ontologyContext = boundOntology ? await ontologyContextFor(boundOntology) : undefined;
        const match =
          input.mode === 'keyword'
            ? keywordMatch(needle, [
                candidate.summary.skill_urn,
                candidate.summary.skill_key,
                candidate.summary.display_name,
                candidate.summary.description,
                candidate.summary.source_path,
                candidate.summary.tags?.join(' '),
              ])
            : scoreSemanticMatch(input.query, {
                logical_key: candidate.summary.skill_key,
                ...(candidate.summary.display_name ? { display_name: candidate.summary.display_name } : {}),
                ...(candidate.summary.description ? { description: candidate.summary.description } : {}),
                ...(candidate.summary.source_path ? { source_path: candidate.summary.source_path } : {}),
                capability_claims: stringArrayField(candidate.versionProperties, 'capability_claims'),
                ...(candidate.summary.tags?.length ? { extra_terms: candidate.summary.tags } : {}),
                ...interfacesFromProperties(candidate.versionProperties),
                ...(stringArrayField(candidate.versionProperties, 'constraints').length > 0
                  ? { constraints: stringArrayField(candidate.versionProperties, 'constraints') }
                  : {}),
              }, ontologyContext);
        if (match.score <= 0) continue;
        const connectorRequirements = stringArrayField(
          candidate.versionProperties,
          'connector_requirements',
        );
        if (
          input.connector &&
          !connectorFilterMatches(input.connector, connectorRequirements)
        ) {
          continue;
        }
        const versionNumber = getVersionNumber(candidate.versionProperties);
        skills.push({
          ...candidate.summary,
          ...(versionNumber > 0 ? { active_version: versionNumber } : {}),
          ...(connectorRequirements.length > 0
            ? { connector_requirements: connectorRequirements }
            : {}),
          match: { ...match, mode: input.mode },
        });
      }
      if (input.mode === 'semantic') {
        skills.sort(
          (left, right) =>
            right.match.score - left.match.score ||
            right.trust.score - left.trust.score ||
            compareLogicalKeys(left.skill_key, right.skill_key),
        );
      }
      skills.splice(limit);
    }

    const agents: import('../ports/registry-service.js').RegistrySearchAgentResult[] = [];
    if (wantAgents) {
      for (const candidate of await this.rankedAgentCandidates(undefined, {
        sort: trustFirst || input.mode === 'semantic',
        ...(input.namespace_id !== undefined ? { namespace_id: input.namespace_id } : {}),
      })) {
        const match =
          input.mode === 'keyword'
            ? keywordMatch(needle, [
                candidate.summary.agent_urn,
                candidate.summary.agent_key,
                candidate.summary.harness_name,
                candidate.summary.display_name,
                candidate.summary.description,
                candidate.summary.source_path,
                candidate.summary.tags?.join(' '),
              ])
            : scoreSemanticMatch(input.query, {
                logical_key: candidate.summary.agent_key,
                ...(candidate.summary.display_name ? { display_name: candidate.summary.display_name } : {}),
                ...(candidate.summary.description ? { description: candidate.summary.description } : {}),
                ...(candidate.summary.source_path ? { source_path: candidate.summary.source_path } : {}),
                capability_claims: [],
                ...(candidate.summary.harness_name || candidate.summary.tags?.length
                  ? {
                      extra_terms: [
                        ...(candidate.summary.harness_name ? [candidate.summary.harness_name] : []),
                        ...(candidate.summary.tags ?? []),
                      ],
                    }
                  : {}),
              });
        if (match.score <= 0) continue;
        agents.push({ ...candidate.summary, match: { ...match, mode: input.mode } });
      }
      if (input.mode === 'semantic') {
        agents.sort(
          (left, right) =>
            right.match.score - left.match.score ||
            right.trust.score - left.trust.score ||
            compareLogicalKeys(left.agent_key, right.agent_key),
        );
      }
      agents.splice(limit);
    }

    return { skills, agents };
  }

  // Trust-ranked candidate sets shared by list(sort=trust) and search:
  // summary + trust + the active version's properties (claims, interfaces).
  // `sort: false` skips the trust ordering (natural scan order for
  // keyword search with sort=default).
  private async rankedSkillCandidates(options: { sort?: boolean; namespace_id?: string } = {}): Promise<
    Array<{
      summary: import('../ports/registry-service.js').RegistrySkillSummary & {
        trust: import('../ports/registry-service.js').RegistryTrustScore;
      };
      versionProperties: Record<string, unknown>;
    }>
  > {
    const allNodes = await this.deps.graph.listNodesByType('SKILL');
    const nodes = options.namespace_id === undefined
      ? allNodes
      : allNodes.filter((node) => effectiveNamespaceId(node.properties) === options.namespace_id);
    const now = new Date();
    const ranked = [];
    for (const node of nodes) {
      const activeUrn = stringOrUndefined(node.properties['active_version_urn']);
      const active = activeUrn ? await this.getSkillVersionByUrn(activeUrn, 'active') : null;
      const versionProperties = active?.skill_version.properties ?? {};
      const freshness = computeFreshness(freshnessInputFromProperties(versionProperties), now);
      const usage = active && activeUrn ? await this.getUsageSignal({ publication_urn: activeUrn }) : null;
      ranked.push({
        summary: {
          ...summarizeSkillNode(node),
          trust: scoreTrust(
            {
              ...trustInputFromProperties(active !== null, versionProperties),
              ...(usage ? { load_count: usage.load_count } : {}),
            },
            now,
          ),
          ...(freshness ? { freshness } : {}),
        },
        versionProperties,
      });
    }
    if (options.sort !== false) {
      ranked.sort((left, right) =>
        compareTrust(
          { logical_key: left.summary.skill_key, trust: left.summary.trust },
          { logical_key: right.summary.skill_key, trust: right.summary.trust },
        ),
      );
    }
    return ranked;
  }

  private async rankedAgentCandidates(
    harnessName?: string,
    options: { sort?: boolean; namespace_id?: string } = {},
  ): Promise<
    Array<{
      summary: import('../ports/registry-service.js').RegistryAgentSummary & {
        trust: import('../ports/registry-service.js').RegistryTrustScore;
      };
      versionProperties: Record<string, unknown>;
    }>
  > {
    const allNodes = await this.deps.graph.listNodesByType('AGENT');
    const nodes = allNodes.filter((node) =>
      (options.namespace_id === undefined || effectiveNamespaceId(node.properties) === options.namespace_id) &&
      (!harnessName || node.properties['harness_name'] === harnessName),
    );
    const now = new Date();
    const ranked = [];
    for (const node of nodes) {
      const activeUrn = stringOrUndefined(node.properties['active_version_urn']);
      const active = activeUrn ? await this.getAgentVersionByUrn(activeUrn, 'active') : null;
      const versionProperties = active?.agent_version.properties ?? {};
      const freshness = computeFreshness(freshnessInputFromProperties(versionProperties), now);
      const usage = active && activeUrn ? await this.getUsageSignal({ publication_urn: activeUrn }) : null;
      ranked.push({
        summary: {
          ...summarizeAgentNode(node),
          trust: scoreTrust(
            {
              ...trustInputFromProperties(active !== null, versionProperties),
              ...(usage ? { load_count: usage.load_count } : {}),
            },
            now,
          ),
          ...(freshness ? { freshness } : {}),
        },
        versionProperties,
      });
    }
    if (options.sort !== false) {
      ranked.sort((left, right) =>
        compareTrust(
          { logical_key: left.summary.agent_key, trust: left.summary.trust },
          { logical_key: right.summary.agent_key, trust: right.summary.trust },
        ),
      );
    }
    return ranked;
  }

  // Deterministic duplicate detection for the advisory validation layer:
  // score this version's text/claims against every other entity's active
  // version with the shared semantic scorer, keep the top candidates above
  // the threshold. Never blocks — candidates are evidence.
  private async findSimilarEntities(input: {
    entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
    logical_key: string;
    display_name?: string;
    description?: string;
    capability_claims: string[];
    interfaces?: { inputs: string[]; outputs: string[] };
    constraints?: string[];
  }): Promise<{
    candidates: Array<{
      logical_key: string;
      score: number;
      shared_claims: string[];
      shared_terms: string[];
      phrase_match: boolean;
    }>;
    checked_against: number;
  }> {
    const queryText = [
      input.display_name ?? '',
      input.description ?? '',
      ...input.capability_claims,
      ...(input.interfaces?.inputs ?? []),
      ...(input.interfaces?.outputs ?? []),
      ...(input.constraints ?? []),
    ]
      .filter(Boolean)
      .join(' ');

    const pool =
      input.entity_type === 'SKILL_VERSION'
        ? (await this.rankedSkillCandidates({ sort: false })).map((entry) => ({
            logical_key: entry.summary.skill_key,
            display_name: entry.summary.display_name,
            description: entry.summary.description,
            versionProperties: entry.versionProperties,
          }))
        : (await this.rankedAgentCandidates(undefined, { sort: false })).map((entry) => ({
            logical_key: entry.summary.agent_key,
            display_name: entry.summary.display_name,
            description: entry.summary.description,
            versionProperties: entry.versionProperties,
          }));

    const candidates = [];
    const normalizedQuery = queryText.toLowerCase();
    for (const entry of pool) {
      if (entry.logical_key === input.logical_key) continue;
      const candidateClaims = stringArrayField(entry.versionProperties, 'capability_claims');
      const match = scoreSemanticMatch(queryText, {
        logical_key: entry.logical_key,
        ...(entry.display_name ? { display_name: entry.display_name } : {}),
        ...(entry.description ? { description: entry.description } : {}),
        capability_claims: candidateClaims,
        ...interfacesFromProperties(entry.versionProperties),
        ...(stringArrayField(entry.versionProperties, 'constraints').length > 0
          ? { constraints: stringArrayField(entry.versionProperties, 'constraints') }
          : {}),
      });
      if (match.score < DEDUPE_SIMILARITY_THRESHOLD) continue;
      // The scorer's phrase flag is query-in-doc; for dedupe the question is
      // the reverse — does the candidate's human-facing text appear verbatim
      // in this version's text? (Short generic snippets do not count.)
      const candidateText = [entry.display_name ?? '', entry.description ?? ''].join('\n').trim().toLowerCase();
      const phraseMatch =
        match.phrase_match || (candidateText.length >= 20 && normalizedQuery.includes(candidateText));
      candidates.push({
        logical_key: entry.logical_key,
        score: match.score,
        shared_claims: input.capability_claims.filter((claim) => candidateClaims.includes(claim)).sort(),
        shared_terms: match.matched_terms.slice(0, 8),
        phrase_match: phraseMatch,
      });
    }
    candidates.sort(
      (left, right) => right.score - left.score || compareLogicalKeys(left.logical_key, right.logical_key),
    );
    return {
      candidates: candidates.slice(0, DEDUPE_MAX_CANDIDATES),
      checked_against: Math.max(0, pool.length - 1),
    };
  }

  async getSkillByKey(input: { skill_key: string }): Promise<RegistrySkillDetails | null> {
    return await this.getSkillByUrn({ skill_urn: skillUrn(input.skill_key) });
  }

  async getSkillByUrn(input: { skill_urn: string } & ActiveReadPolicy): Promise<RegistrySkillDetails | null> {
    const node = await this.deps.graph.getNode(input.skill_urn);
    if (!node) return null;
    const directArtifactEdges = await this.deps.graph.listEdgesFrom(node.urn, 'sg:implementedBy');
    const { active_version_urn, ...inactiveProperties } = node.properties;
    const activeVersionUrn = stringOrUndefined(active_version_urn);
    const activeVersion = activeVersionUrn ? await this.getSkillVersionByUrn(activeVersionUrn, 'active', input.on_revoked) : null;
    const artifacts = dedupeArtifacts([
      ...directArtifactEdges.map((e) => ({
        artifact_urn: e.to_urn,
        ...(toOptionalStringProp('sha256', parseArtifactSha256(e.to_urn))),
      })),
      ...(activeVersion?.artifacts ?? []),
    ]);

    return {
      skill: { urn: node.urn, properties: activeVersion ? node.properties : inactiveProperties },
      ...(activeVersion ? { active_version: activeVersion } : {}),
      artifacts,
    };
  }

  async createSkill(input: CreateSkillInput): Promise<CreateResult<RegistrySkillDetails>> {
    requestedNamespaceId(input.namespace_id);
    const skillNodeUrn = skillUrn(input.skill_key);
    const existing = await this.deps.graph.getNode(skillNodeUrn);
    if (existing) {
      const existingView = await this.getSkillByKey({ skill_key: input.skill_key });
      if (!existingView) throw new RegistryCoreError('SKILL_CREATE_FAILED', 'Failed to read existing skill.');
      if (await this.matchesCreateSkillInput(existingView, input)) {
        return { value: existingView, created: false };
      }
      throw new RegistryCoreError('SKILL_CREATE_CONFLICT', 'Skill already exists with different state.');
    }

    const artifactRecord = input.artifact
      ? await this.deps.cas.put({
          bytes: decodeArtifactInput(input.artifact.content, input.artifact.encoding),
          ...(input.artifact.media_type ? { media_type: input.artifact.media_type } : {}),
          ...(input.artifact.original_path ? { original_path: input.artifact.original_path } : {}),
        })
      : undefined;

    const allocation = await this.deps.graph.insertNodeIfAbsent({
      urn: skillNodeUrn,
      entity_type: 'SKILL',
      properties: {
        skill_key: input.skill_key,
        namespace_id: requestedNamespaceId(input.namespace_id),
        ...(input.display_name ? { display_name: input.display_name } : {}),
        ...(input.description ? { description: input.description } : {}),
        ...(resolveSkillSourcePath(input) ? { source_path: resolveSkillSourcePath(input) } : {}),
      },
    });
    if (!allocation.created) {
      throw new RegistryCoreError('SKILL_CREATE_CONFLICT', 'Skill already exists with different state.');
    }

    if (artifactRecord) {
      const artifactNodeUrn = artifactUrn(artifactRecord.sha256);
      await this.deps.graph.upsertNode({
        urn: artifactNodeUrn,
        entity_type: 'ARTIFACT',
        properties: {
          sha256: artifactRecord.sha256,
          size_bytes: artifactRecord.size_bytes,
          ...(artifactRecord.media_type ? { media_type: artifactRecord.media_type } : {}),
          ...(artifactRecord.original_path ? { original_path: artifactRecord.original_path } : {}),
        },
      });
      await this.deps.graph.upsertEdge({
        from_urn: skillNodeUrn,
        to_urn: artifactNodeUrn,
        predicate: 'sg:implementedBy',
        properties: {},
      });
    }

    const created = await this.getSkillByKey({ skill_key: input.skill_key });
    if (!created) throw new RegistryCoreError('SKILL_CREATE_FAILED', 'Failed to create skill.');
    return { value: created, created: true };
  }

  async listSkillVersions(input: { skill_key: string }): Promise<{ versions: RegistrySkillVersionDetails[] }> {
    const skillNodeUrn = skillUrn(input.skill_key);
    const versionEdges = await this.deps.graph.listEdgesFrom(skillNodeUrn, 'sg:hasVersion');
    const versions: RegistrySkillVersionDetails[] = [];
    for (const edge of versionEdges) {
      const got = await this.getSkillVersionByUrn(edge.to_urn);
      if (got) versions.push(got);
    }
    versions.sort((a, b) => getVersionNumber(a.skill_version.properties) - getVersionNumber(b.skill_version.properties));
    return { versions };
  }

  async getSkillVersion(input: { skill_key: string; version: number }): Promise<RegistrySkillVersionDetails | null> {
    return await this.getSkillVersionByUrn(skillVersionUrn(input.skill_key, input.version));
  }

  async getActiveSkillVersion(input: { skill_key: string } & ActiveReadPolicy): Promise<RegistrySkillVersionDetails | null> {
    const skill = await this.deps.graph.getNode(skillUrn(input.skill_key));
    const activeUrn = stringOrUndefined(skill?.properties['active_version_urn']);
    if (!activeUrn) return null;
    return await this.getSkillVersionByUrn(activeUrn, 'active', input.on_revoked);
  }

  async getSkillPublicationEnvelope(input: { skill_key: string; version: number }) {
    const version = await this.getSkillVersion(input);
    if (!version) return null;
    return await this.composeSkillPublicationEnvelope({ version, skill_key: input.skill_key });
  }

  async getSkillPublicationVerification(input: { skill_key: string; version: number }): Promise<RegistryPublicationVerification | null> {
    const version = await this.getSkillVersion(input);
    if (!version) return null;
    const envelope = await this.composeSkillPublicationEnvelope({ version, skill_key: input.skill_key });
    const liveEnvelope = await this.composeSkillPublicationEnvelope({
      version,
      skill_key: input.skill_key,
      prefer_frozen: false,
    });
    return await this.buildPublicationVerification(envelope, liveEnvelope);
  }

  // Composes the served publication envelope. When a frozen envelope artifact
  // was recorded at publish time its bytes are served as the canonical
  // payload, so signatures and digests stay stable while later evidence is
  // attached. `prefer_frozen: false` derives the current live payload so
  // verification can report drift.
  private async composeSkillPublicationEnvelope(input: {
    version: import('../ports/registry-service.js').RegistrySkillVersionDetails;
    skill_key: string;
    prefer_frozen?: boolean;
  }) {
    const detached_signatures = await this.getDetachedSignatures(input.version.skill_version.urn);
    const transparencyAppendIntent = readTransparencyAppendIntentFromProperties(input.version.skill_version.properties);
    const frozen =
      input.prefer_frozen === false
        ? null
        : await this.readFrozenPublicationEnvelope(input.version.skill_version.properties);
    return buildPublicationEnvelope({
      publication_urn: input.version.skill_version.urn,
      logical_urn: skillUrn(input.skill_key),
      entity_type: 'SKILL_VERSION',
      properties: input.version.skill_version.properties,
      artifacts: input.version.artifacts,
      governance_artifacts: input.version.governance_artifacts,
      detached_signatures,
      ...(transparencyAppendIntent ? { transparency_append_intent: transparencyAppendIntent } : {}),
      ...(frozen ? { frozen_canonical_json: frozen.content, frozen_canonical_json_sha256: frozen.sha256 } : {}),
    });
  }

  private async composeAgentPublicationEnvelope(input: {
    version: import('../ports/registry-service.js').RegistryAgentVersionDetails;
    agent_key: string;
    prefer_frozen?: boolean;
  }) {
    const detached_signatures = await this.getDetachedSignatures(input.version.agent_version.urn);
    const transparencyAppendIntent = readTransparencyAppendIntentFromProperties(input.version.agent_version.properties);
    const frozen =
      input.prefer_frozen === false
        ? null
        : await this.readFrozenPublicationEnvelope(input.version.agent_version.properties);
    return buildPublicationEnvelope({
      publication_urn: input.version.agent_version.urn,
      logical_urn: agentUrn(input.agent_key),
      entity_type: 'AGENT_VERSION',
      properties: input.version.agent_version.properties,
      artifacts: input.version.artifacts,
      governance_artifacts: input.version.governance_artifacts,
      detached_signatures,
      ...(transparencyAppendIntent ? { transparency_append_intent: transparencyAppendIntent } : {}),
      ...(frozen ? { frozen_canonical_json: frozen.content, frozen_canonical_json_sha256: frozen.sha256 } : {}),
    });
  }

  private async readFrozenPublicationEnvelope(
    properties: Record<string, unknown>,
  ): Promise<{ artifact_urn: string; sha256: string; content: string } | null> {
    const artifactUrnValue = stringOrUndefined(properties['publication_envelope_artifact_urn']);
    if (!artifactUrnValue) return null;
    const sha256 = stringOrUndefined(properties['publication_envelope_sha256']) ?? parseArtifactSha256(artifactUrnValue);
    if (!sha256) return null;
    const got = await this.deps.cas.getBySha256(sha256);
    if (!got) return null;
    // Never serve bytes that failed their own integrity check: fall back to
    // the derived payload and let verification report the artifact mismatch.
    if (!got.digest_verified) return null;
    return {
      artifact_urn: artifactUrnValue,
      sha256,
      content: new TextDecoder('utf-8', { fatal: false }).decode(got.bytes),
    };
  }

  // Freezes the publication envelope bytes at publish time and records the
  // artifact on the version. The frozen payload excludes the artifact
  // reference itself, so it stays byte stable across later derivations.
  private async freezePublicationEnvelope(input: {
    publication_urn: string;
    entity_type: 'AGENT_VERSION' | 'SKILL_VERSION';
    logical_key: string;
  }): Promise<{ artifact_urn: string; sha256: string } | null> {
    const version = extractVersionFromPublicationUrn(input.publication_urn);
    const envelope =
      input.entity_type === 'AGENT_VERSION'
        ? await this.getAgentPublicationEnvelope({ agent_key: input.logical_key, version })
        : await this.getSkillPublicationEnvelope({ skill_key: input.logical_key, version });
    if (!envelope) return null;
    const artifact = await this.deps.cas.put({
      bytes: Buffer.from(envelope.canonical_json, 'utf8'),
      media_type: 'application/json',
      original_path: `generated/publication-envelope/${sanitizePathSegment(input.logical_key)}.json`,
    });
    const artifactNodeUrn = artifactUrn(artifact.sha256);
    await this.deps.graph.upsertNode({
      urn: artifactNodeUrn,
      entity_type: 'ARTIFACT',
      properties: {
        sha256: artifact.sha256,
        size_bytes: artifact.size_bytes,
        media_type: artifact.media_type,
        original_path: artifact.original_path,
        governance_role: 'publication_envelope',
      },
    });
    await this.deps.graph.upsertEdge({
      from_urn: input.publication_urn,
      to_urn: artifactNodeUrn,
      predicate: 'sg:hasPublicationEnvelope',
      properties: {},
    });
    const fresh = await this.deps.graph.getNode(input.publication_urn);
    if (fresh) {
      await this.replaceSnapshot(fresh.properties, {
        urn: fresh.urn,
        entity_type: fresh.entity_type,
        properties: {
          ...fresh.properties,
          publication_envelope_artifact_urn: artifactNodeUrn,
          publication_envelope_sha256: artifact.sha256,
        },
      });
    }
    return { artifact_urn: artifactNodeUrn, sha256: artifact.sha256 };
  }

  // -------------------------------------------------------------------------
  // Single-request sign-then-publish (prepared publications)
  // -------------------------------------------------------------------------

  async prepareSkillPublication(
    input: import('../ports/registry-service.js').SkillVersionOperationInput,
  ): Promise<import('../ports/registry-service.js').RegistryPreparedPublication> {
    const version = await this.getSkillVersion(input);
    if (!version) {
      throw new RegistryCoreError('SKILL_VERSION_NOT_FOUND', 'Skill version not found.');
    }
    const currentStatus = lifecycleStatus(version.skill_version.properties);
    if (currentStatus !== 'draft' && currentStatus !== 'validated') {
      throw new RegistryCoreError(
        'SKILL_VERSION_PREPARE_CONFLICT',
        `Skill version cannot prepare a publication from status ${currentStatus}.`,
      );
    }
    await this.enforceHumanReviewGate({
      properties: version.skill_version.properties,
      errorCode: 'SKILL_VERSION_PUBLISH_CONFLICT',
      action: 'publish',
    });
    await this.enforcePublicationTrustGates({
      publication_urn: version.skill_version.urn,
      properties: version.skill_version.properties,
      operation: 'publish',
      errorCodePrefix: 'SKILL_VERSION',
    });
    return await this.preparePublicationRecord({
      entity_type: 'SKILL_VERSION',
      logical_key: input.skill_key,
      logical_urn: skillUrn(input.skill_key),
      publication_urn: version.skill_version.urn,
      version_properties: version.skill_version.properties,
      artifacts: version.artifacts,
      author: input.author,
      ...(input.note ? { note: input.note } : {}),
      ...(input.governance ? { governance: input.governance } : {}),
      activate_if_missing: true,
      append_intent_note: 'skill publication',
    });
  }

  async prepareAgentPublication(
    input: import('../ports/registry-service.js').AgentVersionOperationInput,
  ): Promise<import('../ports/registry-service.js').RegistryPreparedPublication> {
    const version = await this.getAgentVersion(input);
    if (!version) {
      throw new RegistryCoreError('AGENT_VERSION_NOT_FOUND', 'Agent version not found.');
    }
    const currentStatus = lifecycleStatus(version.agent_version.properties);
    if (currentStatus !== 'draft' && currentStatus !== 'validated') {
      throw new RegistryCoreError(
        'AGENT_VERSION_PREPARE_CONFLICT',
        `Agent version cannot prepare a publication from status ${currentStatus}.`,
      );
    }
    await this.enforceHumanReviewGate({
      properties: version.agent_version.properties,
      errorCode: 'AGENT_VERSION_PUBLISH_CONFLICT',
      action: 'publish',
    });
    await this.enforcePublicationTrustGates({
      publication_urn: version.agent_version.urn,
      properties: version.agent_version.properties,
      operation: 'publish',
      errorCodePrefix: 'AGENT_VERSION',
    });
    return await this.preparePublicationRecord({
      entity_type: 'AGENT_VERSION',
      logical_key: input.agent_key,
      logical_urn: agentUrn(input.agent_key),
      publication_urn: version.agent_version.urn,
      version_properties: version.agent_version.properties,
      artifacts: version.artifacts,
      author: input.author,
      ...(input.note ? { note: input.note } : {}),
      ...(input.governance ? { governance: input.governance } : {}),
      activate_if_missing: true,
      append_intent_note: 'initial agent publication',
    });
  }

  private async preparePublicationRecord(input: {
    entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
    logical_key: string;
    logical_urn: string;
    publication_urn: string;
    version_properties: Record<string, unknown>;
    artifacts: Array<{ artifact_urn: string; sha256?: string }>;
    author: string;
    note?: string;
    governance?: import('../ports/registry-service.js').RegistryGovernanceInput;
    activate_if_missing: boolean;
    append_intent_note: string;
  }): Promise<import('../ports/registry-service.js').RegistryPreparedPublication> {
    const pinned = { published_at: nowIso(), updated_at: nowIso() };
    let append_intent: import('../ports/registry-service.js').RegistryTransparencyAppendIntentRef | null = null;
    let artifact_append_intents: PreparedPublicationRecord['pinned']['artifact_append_intents'] = [];
    if (this.deps.appendIntentPublisher) {
      // Reserve the per-artifact transparency intents first: their props are
      // embedded in the envelope's governance_artifacts entries, so they must
      // be pinned before the candidate bytes are derived.
      const reservationPlan = await this.computePublicationCandidate({
        ...input,
        pinned,
        append_intent: null,
        artifact_append_intents: [],
        include_rdf: false,
      });
      for (const payloadEntry of reservationPlan.governance_artifact_payloads) {
        const intent = await this.reserveGovernanceArtifactAppendIntent({
          artifact_urn: payloadEntry.artifact_urn,
          role: payloadEntry.role,
          logical_key: input.logical_key,
          publication_urn: input.publication_urn,
          sha256: parseArtifactSha256(payloadEntry.artifact_urn) ?? '',
          payload: payloadEntry.payload,
        });
        if (intent) {
          artifact_append_intents.push({
            role: payloadEntry.role,
            artifact_urn: payloadEntry.artifact_urn,
            intent,
          });
        }
      }
      // The version-level append intent digests the pre-append, pre-RDF
      // envelope (the same point in the legacy publish order); its props then
      // enter the RDF projection and the frozen bytes.
      const preAppend = await this.computePublicationCandidate({
        ...input,
        pinned,
        append_intent: null,
        artifact_append_intents,
        include_rdf: false,
      });
      append_intent = await this.reservePublicationAppendIntent({
        publication_urn: input.publication_urn,
        logical_urn: input.logical_urn,
        entity_type: input.entity_type,
        logical_key: input.logical_key,
        digest: preAppend.canonical_json_sha256,
        governance_artifact_urns: preAppend.governance_artifacts.map((artifact) => artifact.artifact_urn),
        note: input.append_intent_note,
      });
    }
    const candidate = await this.computePublicationCandidate({
      ...input,
      pinned,
      append_intent,
      artifact_append_intents,
      include_rdf: true,
    });
    const created_at = nowIso();
    const expires_at = new Date(Date.now() + PREPARED_PUBLICATION_TTL_MS).toISOString();
    const record: PreparedPublicationRecord = {
      schema: PREPARED_PUBLICATION_SCHEMA,
      publication_urn: input.publication_urn,
      logical_urn: input.logical_urn,
      entity_type: input.entity_type,
      logical_key: input.logical_key,
      created_at,
      expires_at,
      inputs: {
        author: input.author,
        note: input.note ?? null,
        governance: input.governance ?? null,
      },
      pinned: {
        published_at: pinned.published_at,
        updated_at: pinned.updated_at,
        append_intent,
        artifact_append_intents,
      },
      candidate,
    };
    const artifact = await this.deps.cas.put({
      bytes: Buffer.from(canonicalJsonString(record), 'utf8'),
      media_type: 'application/json',
      original_path: `generated/prepared-publication/${sanitizePathSegment(input.logical_key)}.json`,
    });
    const preparedPublicationUrn = artifactUrn(artifact.sha256);
    await this.deps.graph.upsertNode({
      urn: preparedPublicationUrn,
      entity_type: 'ARTIFACT',
      properties: {
        sha256: artifact.sha256,
        size_bytes: artifact.size_bytes,
        media_type: artifact.media_type,
        original_path: artifact.original_path,
        governance_role: 'prepared_publication',
        publication_urn: input.publication_urn,
        expires_at,
      },
    });
    return {
      prepared_publication_urn: preparedPublicationUrn,
      publication_urn: input.publication_urn,
      expires_at,
      canonical_json: candidate.canonical_json,
      canonical_json_sha256: candidate.canonical_json_sha256,
      canonicalization_algorithm: JCS_CANONICALIZATION_ALGORITHM,
      ...(candidate.canonical_rdf_sha256 ? { canonical_rdf_sha256: candidate.canonical_rdf_sha256 } : {}),
      ...(candidate.canonical_rdf_sha256
        ? { canonical_rdf_artifact_urn: artifactUrn(candidate.canonical_rdf_sha256) }
        : {}),
    };
  }

  private async computePublicationCandidate(input: {
    entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
    logical_key: string;
    logical_urn: string;
    publication_urn: string;
    version_properties: Record<string, unknown>;
    artifacts: Array<{ artifact_urn: string; sha256?: string }>;
    author: string;
    note?: string;
    governance?: import('../ports/registry-service.js').RegistryGovernanceInput;
    activate_if_missing: boolean;
    pinned: { published_at: string; updated_at: string };
    append_intent: import('../ports/registry-service.js').RegistryTransparencyAppendIntentRef | null;
    artifact_append_intents: PreparedPublicationRecord['pinned']['artifact_append_intents'];
    include_rdf: boolean;
  }): Promise<PreparedPublicationRecord['candidate']> {
    const publication = buildPublicationGovernance({
      entity_type: input.entity_type,
      urn: input.publication_urn,
      current_properties: input.version_properties,
      actor: input.author,
      ...(input.governance ? { governance: input.governance } : {}),
      publishedAt: input.pinned.published_at,
      ...(input.note ? { note: input.note } : {}),
    });

    const active =
      input.activate_if_missing &&
      (input.entity_type === 'SKILL_VERSION'
        ? !(await this.getActiveSkillVersion({ skill_key: input.logical_key }))
        : !(await this.getActiveAgentVersion({ agent_key: input.logical_key })));

    const baseProperties: Record<string, unknown> = {
      ...input.version_properties,
      ...publication.properties,
      lifecycle_status: 'published',
      updated_at: input.pinned.updated_at,
      ...(active ? { active: true } : {}),
    };

    const plan = await this.resolvePublicationGovernanceArtifactPlan({
      entity_type: input.entity_type,
      logical_key: input.logical_key,
      publication_urn: input.publication_urn,
      publisher: publication.properties['publisher'] as string,
      policy_version: publication.properties['policy_version'] as string,
      validation_report: publication.properties['validation_report'] as string,
      artifact_append_intents: input.artifact_append_intents,
    });
    const governanceArtifacts = plan.refs;
    const governanceArtifactPayloads = plan.new_artifact_payloads;

    const propertiesWithAppend = input.append_intent
      ? { ...baseProperties, ...transparencyAppendIntentProps(input.append_intent) }
      : baseProperties;

    let finalProperties = propertiesWithAppend;
    let canonical_rdf_nquads: string | null = null;
    let canonical_rdf_sha256: string | null = null;
    if (input.include_rdf) {
      const seenEdges = new Set<string>();
      const edges: Array<{ predicate: string; to_urn: string }> = [];
      for (const edge of await this.deps.graph.listEdgesFrom(input.publication_urn)) {
        if (PREPARED_PUBLICATION_EXCLUDED_EDGE_PREDICATES.has(edge.predicate)) continue;
        const key = `${edge.predicate}|${edge.to_urn}`;
        if (seenEdges.has(key)) continue;
        seenEdges.add(key);
        edges.push({ predicate: edge.predicate, to_urn: edge.to_urn });
      }
      for (const artifact of governanceArtifacts) {
        const predicate = artifact.role === 'policy_package' ? 'sg:governedByPolicy' : 'sg:validatedBy';
        const key = `${predicate}|${artifact.artifact_urn}`;
        if (seenEdges.has(key)) continue;
        seenEdges.add(key);
        edges.push({ predicate, to_urn: artifact.artifact_urn });
      }
      let lines: string[];
      try {
        lines = projectPublicationGraphToNQuads({
          publication_urn: input.publication_urn,
          logical_urn: input.logical_urn,
          properties: omitProperties(propertiesWithAppend, PUBLICATION_PROJECTION_PROP_KEYS),
          edges,
        });
      } catch (err) {
        throw new RegistryCoreError(
          'CANONICAL_RDF_INVALID_IRI',
          err instanceof Error ? err.message : 'Publication graph contains an invalid IRI.',
        );
      }
      const rdf = await computeCanonicalRdf(lines);
      canonical_rdf_nquads = rdf.nquads;
      canonical_rdf_sha256 = rdf.sha256;
      finalProperties = {
        ...propertiesWithAppend,
        canonical_rdf_sha256: rdf.sha256,
        canonical_rdf_artifact_urn: artifactUrn(rdf.sha256),
      };
    }

    const canonical_json = canonicalizeWith(JCS_CANONICALIZATION_ALGORITHM, {
      publication_urn: input.publication_urn,
      logical_urn: input.logical_urn,
      entity_type: input.entity_type,
      properties: omitPublicationEnvelopeProps(finalProperties),
      artifacts: input.artifacts,
      governance_artifacts: governanceArtifacts,
    });
    return {
      properties: finalProperties,
      governance_artifacts: governanceArtifacts,
      governance_artifact_payloads: governanceArtifactPayloads,
      canonical_json,
      canonical_json_sha256: sha256Hex(Buffer.from(canonical_json, 'utf8')),
      canonical_rdf_nquads,
      canonical_rdf_sha256,
    };
  }

  private async reservePublicationAppendIntent(input: {
    publication_urn: string;
    logical_urn: string;
    entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
    logical_key: string;
    digest: string;
    governance_artifact_urns: string[];
    note: string;
  }): Promise<import('../ports/registry-service.js').RegistryTransparencyAppendIntentRef | null> {
    if (!this.deps.appendIntentPublisher) return null;
    const appendIntent = await this.deps.appendIntentPublisher.publishAppendIntent({
      source_urn: input.publication_urn,
      source_type: 'publication_envelope',
      digest: input.digest,
      digest_algorithm: 'sha256',
      content_type: 'application/json',
      note: input.note,
      payload: {
        publication_urn: input.publication_urn,
        logical_urn: input.logical_urn,
        entity_type: input.entity_type,
        canonical_json_sha256: input.digest,
        governance_artifact_urns: input.governance_artifact_urns,
      },
    });
    return await this.attachCheckpointArtifactToAppendIntent(appendIntent, input.logical_key);
  }

  // Reserve a governance-artifact transparency intent without stamping it on
  // the (not yet existing) artifact node; publish stamps the pinned ref later.
  private async reserveGovernanceArtifactAppendIntent(input: {
    artifact_urn: string;
    role: 'policy_package' | 'validation_report';
    logical_key: string;
    publication_urn: string;
    sha256: string;
    payload: Record<string, unknown>;
  }): Promise<import('../ports/registry-service.js').RegistryTransparencyAppendIntentRef | null> {
    if (!this.deps.appendIntentPublisher) return null;
    const appendIntent = await this.deps.appendIntentPublisher.publishAppendIntent({
      source_urn: input.artifact_urn,
      source_type: 'governance_event',
      digest: input.sha256,
      digest_algorithm: 'sha256',
      content_type: 'application/json',
      note: input.role,
      payload: {
        role: input.role,
        logical_key: input.logical_key,
        publication_urn: input.publication_urn,
        artifact_urn: input.artifact_urn,
        payload: input.payload,
      },
    });
    return await this.attachCheckpointArtifactToAppendIntent(
      appendIntent,
      `${input.logical_key}-${input.role}`,
    );
  }

  // Resolve the governance-artifact refs a publication will present once a
  // publish attaches its own artifacts: the refs already on the node (draft
  // and validation evidence) merged with the refs publish will add (registered
  // policy package preferred over the placeholder), mirroring publish-time
  // order. Placeholder entries carry the deterministic payload plus any
  // pinned reservation.
  private async resolvePublicationGovernanceArtifactPlan(input: {
    entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
    logical_key: string;
    publication_urn: string;
    publisher: string;
    policy_version: string;
    validation_report: string;
    artifact_append_intents: PreparedPublicationRecord['pinned']['artifact_append_intents'];
  }): Promise<{
    refs: import('../ports/registry-service.js').RegistryGovernanceArtifactRef[];
    new_artifact_payloads: Array<{
      role: 'policy_package' | 'validation_report';
      artifact_urn: string;
      payload: Record<string, unknown>;
    }>;
  }> {
    const existing = await this.loadGovernanceArtifacts(input.publication_urn);
    const definitions = buildDefaultGovernanceArtifacts({
      entity_type: input.entity_type,
      logical_key: input.logical_key,
      publication_urn: input.publication_urn,
      actor: input.publisher,
      policy_version: input.policy_version,
      validation_report: input.validation_report,
    });
    const registeredPolicy = await this.findPolicyPackageNode(input.policy_version);
    const additions: import('../ports/registry-service.js').RegistryGovernanceArtifactRef[] = [];
    const newArtifactPayloads: Array<{
      role: 'policy_package' | 'validation_report';
      artifact_urn: string;
      payload: Record<string, unknown>;
    }> = [];
    for (const definition of definitions) {
      if (definition.role === 'policy_package' && registeredPolicy) {
        const sha = stringOrUndefined(registeredPolicy.properties['sha256']) ?? parseArtifactSha256(registeredPolicy.urn);
        const registeredIntent = readTransparencyAppendIntentFromProperties(registeredPolicy.properties);
        additions.push({
          role: 'policy_package',
          artifact_urn: registeredPolicy.urn,
          ...(sha ? { sha256: sha } : {}),
          ...(registeredIntent ? { transparency_append_intent: registeredIntent } : {}),
        });
        continue;
      }
      const ref = pureGovernanceArtifactRef({
        role: definition.role,
        logical_key: input.logical_key,
        publication_urn: input.publication_urn,
        payload: definition.payload,
      });
      const pinnedIntent = input.artifact_append_intents.find(
        (entry) => entry.artifact_urn === ref.artifact_urn,
      );
      const intent = pinnedIntent
        ? readTransparencyAppendIntentFromProperties(transparencyAppendIntentProps(pinnedIntent.intent))
        : undefined;
      additions.push({
        role: definition.role,
        artifact_urn: ref.artifact_urn,
        ...(ref.sha256 ? { sha256: ref.sha256 } : {}),
        ...(intent ? { transparency_append_intent: intent } : {}),
      });
      newArtifactPayloads.push({
        role: definition.role,
        artifact_urn: ref.artifact_urn,
        payload: definition.payload,
      });
    }
    return {
      refs: mergeGovernanceArtifactRefs(existing, additions),
      new_artifact_payloads: newArtifactPayloads,
    };
  }

  private async loadPreparedPublicationRecord(input: {
    prepared_publication_urn: string;
    expected_publication_urn: string;
    errorPrefix: 'SKILL_VERSION' | 'AGENT_VERSION';
  }): Promise<PreparedPublicationRecord> {
    const notFound = () =>
      new RegistryCoreError(
        `${input.errorPrefix}_PUBLISH_PREPARED_NOT_FOUND`,
        'Prepared publication not found.',
      );
    const sha256 = parseArtifactSha256(input.prepared_publication_urn);
    const stored = sha256 ? await this.deps.cas.getBySha256(sha256) : null;
    if (!stored || !stored.digest_verified) throw notFound();
    let record: PreparedPublicationRecord;
    try {
      record = JSON.parse(new TextDecoder('utf-8', { fatal: false }).decode(stored.bytes)) as PreparedPublicationRecord;
    } catch {
      throw notFound();
    }
    if (record.schema !== PREPARED_PUBLICATION_SCHEMA || record.publication_urn !== input.expected_publication_urn) {
      throw notFound();
    }
    if (Date.parse(record.expires_at) <= Date.now()) {
      throw new RegistryCoreError(
        `${input.errorPrefix}_PUBLISH_PREPARED_EXPIRED`,
        'Prepared publication expired; run prepare again.',
      );
    }
    return record;
  }

  private async verifyPreparedPublicationRecord(input: {
    record: PreparedPublicationRecord;
    entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
    logical_key: string;
    logical_urn: string;
    publication_urn: string;
    version_properties: Record<string, unknown>;
    artifacts: Array<{ artifact_urn: string; sha256?: string }>;
    author: string;
    note?: string;
    governance?: import('../ports/registry-service.js').RegistryGovernanceInput;
    activate_if_missing: boolean;
    errorPrefix: 'SKILL_VERSION' | 'AGENT_VERSION';
  }): Promise<void> {
    const stale = () =>
      new RegistryCoreError(
        `${input.errorPrefix}_PUBLISH_PREPARED_STALE`,
        'The prepared publication no longer matches the current state; run prepare again and re-sign.',
      );
    const requestFingerprint = preparedPublicationInputsFingerprint({
      author: input.author,
      ...(input.note ? { note: input.note } : {}),
      ...(input.governance ? { governance: input.governance } : {}),
    });
    const recordFingerprint = canonicalJsonString({
      author: input.record.inputs.author,
      note: input.record.inputs.note,
      governance: input.record.inputs.governance,
    });
    if (requestFingerprint !== recordFingerprint) throw stale();
    const recomputed = await this.computePublicationCandidate({
      entity_type: input.entity_type,
      logical_key: input.logical_key,
      logical_urn: input.logical_urn,
      publication_urn: input.publication_urn,
      version_properties: input.version_properties,
      artifacts: input.artifacts,
      author: input.author,
      ...(input.note ? { note: input.note } : {}),
      ...(input.governance ? { governance: input.governance } : {}),
      activate_if_missing: input.activate_if_missing,
      pinned: {
        published_at: input.record.pinned.published_at,
        updated_at: input.record.pinned.updated_at,
      },
      append_intent: input.record.pinned.append_intent,
      artifact_append_intents: input.record.pinned.artifact_append_intents,
      include_rdf: true,
    });
    if (recomputed.canonical_json_sha256 !== input.record.candidate.canonical_json_sha256) throw stale();
  }

  private async attachPublicationSignatures(input: {
    publication_urn: string;
    logical_key: string;
    candidate: PreparedPublicationRecord['candidate'];
    candidate_properties: Record<string, unknown>;
    signatures: import('../ports/registry-service.js').RegistryDetachedSignatureInput[];
    errorPrefix: 'SKILL_VERSION' | 'AGENT_VERSION';
  }): Promise<string[]> {
    const artifactUrns: string[] = [];
    for (const signature of input.signatures) {
      const signedPayload = signature.signed_payload ?? 'canonical_json';
      const digest =
        signedPayload === 'canonical_rdf'
          ? input.candidate.canonical_rdf_sha256
          : input.candidate.canonical_json_sha256;
      const message =
        signedPayload === 'canonical_rdf'
          ? input.candidate.canonical_rdf_nquads
          : input.candidate.canonical_json;
      if (!digest || !message) {
        throw new RegistryCoreError(
          `${input.errorPrefix}_SIGNATURE_INVALID`,
          'The prepared publication does not provide the signed payload.',
        );
      }
      if (signature.keyless_bundle !== undefined) {
        const record = await this.createKeylessDetachedSignature({
          publication_urn: input.publication_urn,
          logical_key: input.logical_key,
          signed_payload: signedPayload,
          envelope_sha256: digest,
          keyless_bundle: signature.keyless_bundle,
          signed_bytes: Buffer.from(message, 'utf8'),
          signer: signature.signer,
          errorPrefix: input.errorPrefix,
        });
        artifactUrns.push(record.artifact_urn);
        continue;
      }
      if (!signature.key_ref || !signature.algorithm || !signature.signature) {
        throw new RegistryCoreError(
          `${input.errorPrefix}_SIGNATURE_INVALID`,
          'Signatures require key_ref, algorithm, and signature (or a keyless bundle).',
        );
      }
      const material = await this.resolveTrustedPublicKeyMaterial(signature.key_ref);
      if (!material) {
        throw new RegistryCoreError(
          `${input.errorPrefix}_SIGNATURE_INVALID`,
          `Signature key ${signature.key_ref} is not a trusted public key.`,
        );
      }
      const verified = verifyDetachedSignatureBytes({
        algorithm: signature.algorithm,
        public_key_pem: material.public_key_pem,
        message,
        signature: signature.signature,
      });
      if (!verified) {
        throw new RegistryCoreError(
          `${input.errorPrefix}_SIGNATURE_INVALID`,
          'Detached signature failed cryptographic verification over the prepared envelope.',
        );
      }
      await this.enforceTrustedPublisherOnSignature({
        properties: input.candidate_properties,
        keyRef: signature.key_ref,
        errorCode: `${input.errorPrefix}_SIGNATURE_PUBLISHER_MISMATCH`,
      });
      const record = await this.createDetachedSignature({
        publication_urn: input.publication_urn,
        logical_key: input.logical_key,
        envelope_sha256: digest,
        signer: signature.signer,
        key_ref: signature.key_ref,
        algorithm: signature.algorithm,
        signature: signature.signature,
        signed_payload: signedPayload,
        errorPrefix: input.errorPrefix,
        ...(signature.transparency_log_ref ? { transparency_log_ref: signature.transparency_log_ref } : {}),
        ...(signature.inclusion_proof_ref ? { inclusion_proof_ref: signature.inclusion_proof_ref } : {}),
        ...(signature.inclusion_proof ? { inclusion_proof: signature.inclusion_proof } : {}),
      });
      artifactUrns.push(record.artifact_urn);
    }
    return artifactUrns;
  }

  private async buildGovernanceArtifactsForPublication(input: {
    entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
    logical_key: string;
    publication_urn: string;
    actor: string;
    policy_version: string;
    validation_report: string;
  }): Promise<import('../ports/registry-service.js').RegistryGovernanceArtifactRef[]> {
    const governanceArtifactDefs = buildDefaultGovernanceArtifacts({
      entity_type: input.entity_type,
      logical_key: input.logical_key,
      publication_urn: input.publication_urn,
      actor: input.actor,
      policy_version: input.policy_version,
      validation_report: input.validation_report,
    });
    const registeredPolicy = await this.findPolicyPackageNode(input.policy_version);
    const governanceArtifacts: import('../ports/registry-service.js').RegistryGovernanceArtifactRef[] = [];
    for (const definition of governanceArtifactDefs) {
      // Prefer the registered policy package artifact over the generated
      // placeholder when one exists for this policy version.
      if (definition.role === 'policy_package' && registeredPolicy) {
        governanceArtifacts.push({
          role: 'policy_package',
          artifact_urn: registeredPolicy.urn,
          ...(stringOrUndefined(registeredPolicy.properties['sha256'])
            ? { sha256: String(registeredPolicy.properties['sha256']) }
            : {}),
        });
        continue;
      }
      governanceArtifacts.push(
        await this.createGovernanceArtifact({
          role: definition.role,
          logical_key: input.logical_key,
          publication_urn: input.publication_urn,
          payload: definition.payload,
        }),
      );
    }
    return governanceArtifacts;
  }

  // Materializes the governance artifacts a prepared candidate referenced.
  // Placeholder artifacts are re-created (deterministically, so the URNs and
  // digests must match the candidate exactly); a registered policy package is
  // attached as-is. Divergence is treated as a stale candidate.
  private async materializePreparedGovernanceArtifacts(input: {
    entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
    logical_key: string;
    publication_urn: string;
    candidate: PreparedPublicationRecord['candidate'];
    properties: Record<string, unknown>;
    pinned_artifact_append_intents: PreparedPublicationRecord['pinned']['artifact_append_intents'];
    errorPrefix: 'SKILL_VERSION' | 'AGENT_VERSION';
  }): Promise<import('../ports/registry-service.js').RegistryGovernanceArtifactRef[]> {
    const stale = () =>
      new RegistryCoreError(
        `${input.errorPrefix}_PUBLISH_PREPARED_STALE`,
        'Prepared governance artifacts diverged from the current state; run prepare again and re-sign.',
      );
    const artifacts: import('../ports/registry-service.js').RegistryGovernanceArtifactRef[] = [];
    for (const ref of input.candidate.governance_artifacts) {
      const payloadEntry = input.candidate.governance_artifact_payloads.find(
        (entry) => entry.role === ref.role && entry.artifact_urn === ref.artifact_urn,
      );
      if (payloadEntry) {
        const pinnedIntent = input.pinned_artifact_append_intents.find(
          (entry) => entry.artifact_urn === ref.artifact_urn,
        );
        const created = await this.createGovernanceArtifact({
          role: ref.role,
          logical_key: input.logical_key,
          publication_urn: input.publication_urn,
          payload: payloadEntry.payload,
          append_intent: pinnedIntent ? pinnedIntent.intent : null,
        });
        if (created.artifact_urn !== ref.artifact_urn || created.sha256 !== ref.sha256) throw stale();
        artifacts.push(created);
        continue;
      }
      if (ref.role === 'policy_package') {
        const registered = await this.findPolicyPackageNode(String(input.properties['policy_version'] ?? ''));
        if (registered && registered.urn === ref.artifact_urn) {
          artifacts.push(ref);
          continue;
        }
      }
      // Pre-existing evidence refs (draft/validation artifacts) are already
      // attached and must not be re-attached or re-created.
    }
    return artifacts;
  }

  async createSkillDetachedSignature(input: { skill_key: string; version: number } & RegistryDetachedSignatureInput) {
    const version = await this.getSkillVersion(input);
    if (!version) {
      throw new RegistryCoreError('SKILL_VERSION_NOT_FOUND', 'Skill version not found.');
    }
    const currentStatus = lifecycleStatus(version.skill_version.properties);
    if (currentStatus !== 'published' && currentStatus !== 'certified' && currentStatus !== 'deprecated' && currentStatus !== 'revoked') {
      throw new RegistryCoreError('SKILL_SIGNATURE_CONFLICT', 'Only published, certified, deprecated, or revoked skill versions can receive detached signatures.');
    }
    const envelope = await this.getSkillPublicationEnvelope(input);
    if (!envelope) {
      throw new RegistryCoreError('SKILL_SIGNATURE_CONFLICT', 'Skill publication envelope not available.');
    }
    const signedPayload = input.signed_payload ?? 'canonical_json';
    if (signedPayload === 'canonical_rdf' && !envelope.canonical_rdf_sha256) {
      throw new RegistryCoreError('SKILL_SIGNATURE_CONFLICT', 'Canonical RDF is not available for this publication.');
    }
    if (input.keyless_bundle !== undefined) {
      if (signedPayload === 'canonical_rdf') {
        throw new RegistryCoreError(
          'SKILL_VERSION_KEYLESS_SIGNATURE_INVALID',
          'canonical_rdf keyless signatures must be attached through the prepared publication flow (signed payload bytes are required for verification).',
        );
      }
      return await this.createKeylessDetachedSignature({
        publication_urn: version.skill_version.urn,
        logical_key: input.skill_key,
        signed_payload: signedPayload,
        envelope_sha256: envelope.canonical_json_sha256,
        keyless_bundle: input.keyless_bundle,
        signed_bytes: Buffer.from(envelope.canonical_json, 'utf8'),
        signer: input.signer,
        errorPrefix: 'SKILL_VERSION',
      });
    }
    if (!input.key_ref || !input.algorithm || !input.signature) {
      throw new RegistryCoreError(
        'SKILL_SIGNATURE_CONFLICT',
        'Detached signatures require key_ref, algorithm, and signature (or a keyless bundle).',
      );
    }
    await this.enforceTrustedPublisherOnSignature({
      properties: version.skill_version.properties,
      keyRef: input.key_ref,
      errorCode: 'SKILL_VERSION_SIGNATURE_PUBLISHER_MISMATCH',
    });
    return await this.createDetachedSignature({
      publication_urn: version.skill_version.urn,
      logical_key: input.skill_key,
      envelope_sha256:
        signedPayload === 'canonical_rdf'
          ? (envelope.canonical_rdf_sha256 as string)
          : envelope.canonical_json_sha256,
      signer: input.signer,
      key_ref: input.key_ref,
      algorithm: input.algorithm,
      signature: input.signature,
      errorPrefix: 'SKILL_VERSION',
      ...(input.signed_payload ? { signed_payload: input.signed_payload } : {}),
      ...(input.transparency_log_ref ? { transparency_log_ref: input.transparency_log_ref } : {}),
      ...(input.inclusion_proof_ref ? { inclusion_proof_ref: input.inclusion_proof_ref } : {}),
      ...(input.inclusion_proof ? { inclusion_proof: input.inclusion_proof } : {}),
    });
  }

  private async claimDraftVersion(input: {
    versions: number[];
    urn: (version: number) => string;
    entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
    properties: GraphNode['properties'];
    agent?: { author: string; skills: string[] };
  }) {
    const latest = input.versions.at(-1) ?? 0;
    const identity = canonicalJsonString({ properties: input.properties, agent: input.agent });
    const claim = { draft_claim_sha256: sha256Hex(Buffer.from(identity)) };
    const candidates: number[] = [];
    if (latest > input.versions.length) {
      const visible = new Set(input.versions);
      for (let v = 1; v < latest && candidates.length < 32; v++) {
        if (!visible.has(v)) candidates.push(v);
      }
    }
    for (let attempt = 1; attempt <= 32; attempt++) candidates.push(latest + attempt);
    for (const nextVersion of candidates) {
      const versionUrn = input.urn(nextVersion);
      const target = { urn: versionUrn, entity_type: input.entity_type };
      const node = nextVersion <= latest
        ? await this.deps.graph.getNode(versionUrn)
        : (await this.deps.graph.insertNodeIfAbsent({ ...target, properties: claim })).node;
      if (!node) continue;
      if (node.entity_type !== input.entity_type) break;
      if (node.properties['draft_claim_sha256'] === claim.draft_claim_sha256) {
        const complete = async () => {
          const now = nowIso();
          const properties = { ...input.properties, version: nextVersion, created_at: now, updated_at: now };
          const { updated } = await this.deps.graph.replaceNodeIfUnchanged(
            { ...target, properties }, { entity_type: input.entity_type, properties: claim },
          );
          if (!updated) throw new RegistryCoreError(`${input.entity_type}_CREATE_CONFLICT`, 'Draft already finalized.');
        };
        return { nextVersion, versionUrn, complete };
      }
      if (matchesDraft(node.properties, input.properties)) break;
    }
    throw new RegistryCoreError(`${input.entity_type}_CREATE_CONFLICT`, 'Concurrent draft creation. Retry the request.');
  }

  async createSkillDraft(input: CreateSkillDraftInput): Promise<RegistryOperationResult<RegistrySkillVersionDetails>> {
    // Connector requirements are normative at the write boundary: unlike the
    // advisory compiler (which drops with warnings), a draft with malformed
    // entries is refused.
    const connectorRequirements = normalizeDraftConnectorRequirements(input.connector_requirements);
    const logical = await this.ensureLogicalSkill(input);
    const artifact = await this.deps.cas.put({
      bytes: decodeArtifactInput(input.artifact.content, input.artifact.encoding),
      ...(input.artifact.media_type ? { media_type: input.artifact.media_type } : {}),
      ...(input.artifact.original_path ? { original_path: input.artifact.original_path } : {}),
    });

    const source_path = input.source_path ?? input.artifact.original_path;
    const { versions, matchingDraft } = await this.findMatchingDraft(input.skill_key, {
      artifact_sha256: artifact.sha256,
      policy_version: input.governance?.policy_version,
      ontology_version: input.governance?.ontology_version,
      commit_sha: input.commit_sha,
      git_tag: input.git_tag,
      source_path,
    });
    if (matchingDraft) {
      const task = await this.createTask({
        operation: 'create_draft',
        author: input.author,
        target_urn: matchingDraft.skill_version.urn,
        skill_key: input.skill_key,
        version: getVersionNumber(matchingDraft.skill_version.properties),
        status: 'noop',
        ...(input.commit_sha ? { commit_sha: input.commit_sha } : {}),
        ...(input.git_tag ? { git_tag: input.git_tag } : {}),
        ...(input.artifact_signature ? { artifact_signature: input.artifact_signature } : {}),
        artifact_sha256: artifact.sha256,
      });
      return { task, result: matchingDraft };
    }

    const { nextVersion, versionUrn, complete } = await this.claimDraftVersion({
      versions,
      urn: (version) => skillVersionUrn(input.skill_key, version),
      entity_type: 'SKILL_VERSION',
      properties: {
        skill_key: input.skill_key,
        lifecycle_status: 'draft',
        certified: false,
        active: false,
        author: input.author,
        artifact_sha256: artifact.sha256,
        ...(input.display_name ? { display_name: input.display_name } : {}),
        ...(input.description ? { description: input.description } : {}),
        ...(source_path ? { source_path } : {}),
        ...(input.commit_sha ? { commit_sha: input.commit_sha } : {}),
        ...(input.git_tag ? { git_tag: input.git_tag } : {}),
        ...(input.artifact_signature ? { artifact_signature: input.artifact_signature } : {}),
        ...(input.capability_claims?.length ? { capability_claims: input.capability_claims } : {}),
        ...(connectorRequirements ? { connector_requirements: connectorRequirements } : {}),
        ...(input.lineage ? { lineage: input.lineage } : {}),
        ...governanceInputHints(input.governance, input.artifact_signature),
      },
    });

    if (nextVersion > 1) {
      // PROV-O derivation: this snapshot derives from the prior snapshot.
      await this.deps.graph.upsertEdge({
        from_urn: versionUrn,
        to_urn: skillVersionUrn(input.skill_key, nextVersion - 1),
        predicate: 'prov:wasDerivedFrom',
        properties: {},
      });
    }

    const artifactNodeUrn = artifactUrn(artifact.sha256);
    await this.deps.graph.upsertNode({
      urn: artifactNodeUrn,
      entity_type: 'ARTIFACT',
      properties: {
        sha256: artifact.sha256,
        size_bytes: artifact.size_bytes,
        ...(artifact.media_type ? { media_type: artifact.media_type } : {}),
        ...(artifact.original_path ? { original_path: artifact.original_path } : {}),
      },
    });
    await this.deps.graph.upsertEdge({
      from_urn: versionUrn,
      to_urn: artifactNodeUrn,
      predicate: 'sg:implementedBy',
      properties: {},
    });

    if (input.lineage?.upstream_skill_version_urns) {
      for (const upstream of input.lineage.upstream_skill_version_urns) {
        await this.deps.graph.upsertEdge({
          from_urn: versionUrn,
          to_urn: upstream,
          predicate: 'sg:dependsOnVersion',
          properties: {},
        });
      }
    }

    await this.deps.graph.upsertEdge({
      from_urn: logical.urn,
      to_urn: versionUrn,
      predicate: 'sg:hasVersion',
      properties: {},
    });
    await complete();
    const details = await this.getSkillVersionByUrn(versionUrn);
    if (!details) {
      throw new RegistryCoreError('SKILL_VERSION_CREATE_FAILED', 'Failed to create skill draft.');
    }
    const task = await this.createTask({
      operation: 'create_draft',
      author: input.author,
      target_urn: versionUrn,
      skill_key: input.skill_key,
      version: nextVersion,
      status: 'completed',
      ...(input.commit_sha ? { commit_sha: input.commit_sha } : {}),
      ...(input.git_tag ? { git_tag: input.git_tag } : {}),
      ...(input.artifact_signature ? { artifact_signature: input.artifact_signature } : {}),
      artifact_sha256: artifact.sha256,
    });
    return { task, result: details };
  }

  /**
   * Resolve the bound normative skill-area ontology package for a version:
   * the parsed document (both authoring formats), report metadata, and the
   * package node urn. Resolution failures degrade to "not resolved"
   * (validation proceeds without ontology layers), matching legacy behavior.
   */
  private async resolveSkillAreaOntology(
    ontologyVersion: string | undefined,
    options?: { strict: true; errorCode: string },
  ): Promise<ResolvedSkillAreaOntology> {
    const empty = {
      version: ontologyVersion ?? null,
      document: null,
      format: null,
      reasoning_profile: null,
      sha256: null,
      canonical_rdf_sha256: null,
      node_urn: null,
    };
    if (!ontologyVersion) return empty;
    const node = await this.findOntologyPackageNode(
      ontologyVersion,
      options?.strict ? { strictErrorCode: options.errorCode } : undefined,
    );
    if (!node) {
      if (options?.strict) {
        throw new RegistryCoreError('ONTOLOGY_PACKAGE_NOT_FOUND', `Ontology package not found: ${ontologyVersion}`);
      }
      return empty;
    }
    if (node.properties['ontology_kind'] !== 'skill_area') {
      if (options?.strict) {
        throw new RegistryCoreError(
          options.errorCode,
          `Ontology package ${ontologyVersion} is not a skill-area ontology.`,
        );
      }
      return empty;
    }
    const sha = stringOrUndefined(node.properties['sha256']);
    const stored = sha ? await this.deps.cas.getBySha256(sha) : null;
    if (!stored || (options?.strict && (!stored.digest_verified || stored.computed_sha256 !== sha))) {
      if (options?.strict) {
        throw new RegistryCoreError(options.errorCode, `Ontology package ${ontologyVersion} has unavailable or invalid CAS bytes.`);
      }
      return empty;
    }
    try {
      const envelope = JSON.parse(new TextDecoder('utf-8', {
        fatal: options?.strict === true,
        ignoreBOM: options?.strict === true,
      }).decode(stored.bytes)) as {
        ontology_version?: unknown;
        ontology?: unknown;
        ontology_format?: unknown;
        ontology_kind?: unknown;
        reasoning_profile?: unknown;
      };
      if (options?.strict && envelope.ontology_version !== ontologyVersion) {
        throw new RegistryCoreError(
          options.errorCode,
          `Ontology package envelope version does not match registered version ${ontologyVersion}.`,
        );
      }
      if (options?.strict && envelope.ontology_kind !== undefined && envelope.ontology_kind !== 'skill_area') {
        throw new RegistryCoreError(options.errorCode, `Ontology package ${ontologyVersion} is not a skill-area ontology.`);
      }
      const resolvedEnvelope = await this.resolveOntologyEnvelopeWithResolution({
        envelope: {
          ontology_format: envelope.ontology_format,
          ontology_kind: envelope.ontology_kind ?? 'skill_area',
          reasoning_profile: envelope.reasoning_profile,
          ontology: envelope.ontology,
        },
        selfVersion: ontologyVersion,
        resolveImports: true,
      });
      const document = resolvedEnvelope.effectiveDocument;
      const format = resolvedEnvelope.parsedEnvelope.format;
      if (options?.strict) {
        assertOntologySatisfiable(document);
      }
      if (options?.strict && document.kind !== 'skill_area') {
        throw new RegistryCoreError(options.errorCode, `Ontology package ${ontologyVersion} is not a skill-area ontology.`);
      }
      const recordedCanonicalRdfSha256 = stringOrUndefined(node.properties['canonical_rdf_sha256']);
      if (options?.strict && !recordedCanonicalRdfSha256) {
        throw new RegistryCoreError(options.errorCode, `Ontology package ${ontologyVersion} has no recorded canonical RDF digest.`);
      }
      if (options?.strict && recordedCanonicalRdfSha256) {
        const canonicalStored = await this.deps.cas.getBySha256(recordedCanonicalRdfSha256);
        if (!canonicalStored || !canonicalStored.digest_verified || canonicalStored.computed_sha256 !== recordedCanonicalRdfSha256) {
          throw new RegistryCoreError(options.errorCode, `Ontology package ${ontologyVersion} has unavailable or invalid canonical RDF bytes.`);
        }
      }
      const computedCanonicalRdf = options?.strict || !recordedCanonicalRdfSha256
        ? await canonicalizeOntologyDocument(document)
        : null;
      if (
        options?.strict &&
        computedCanonicalRdf &&
        recordedCanonicalRdfSha256 &&
        recordedCanonicalRdfSha256 !== computedCanonicalRdf.sha256
      ) {
        throw new RegistryCoreError(
          options.errorCode,
          `Ontology package ${ontologyVersion} has a mismatched canonical RDF digest.`,
        );
      }
      const canonicalRdfSha256 = computedCanonicalRdf?.sha256 ?? recordedCanonicalRdfSha256;
      return {
        version: ontologyVersion,
        document,
        format,
        reasoning_profile: resolvedEnvelope.parsedEnvelope.reasoning_profile,
        sha256: sha ?? null,
        canonical_rdf_sha256: canonicalRdfSha256 ?? null,
        node_urn: node.urn,
      };
    } catch (err) {
      if (options?.strict) {
        if (err instanceof RegistryCoreError) throw err;
        throw new RegistryCoreError(options.errorCode, `Ontology package ${ontologyVersion} is invalid or unreadable.`);
      }
      return empty;
    }
  }

  // Shared dataset construction for validation and policy simulation: the
  // focus version plus its outgoing edges, and the bound skill-area ontology
  // when one resolves (feeds ontology-aware shapes and the ontology layer).
  private async buildValidationDataGraph(input: {
    entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
    version_urn: string;
    properties: Record<string, unknown>;
    /** Verified snapshot supplied by exact-version gates; bypasses re-resolution. */
    resolvedOntology?: ResolvedSkillAreaOntology;
  }): Promise<{
    dataGraph: ValidationDataGraph;
    ontology: Awaited<ReturnType<DefaultRegistryService['resolveSkillAreaOntology']>>;
  }> {
    const edges = await this.deps.graph.listEdgesFrom(input.version_urn);
    const dataEdges = [];
    for (const edge of edges) {
      // Reliability feedback is advisory operational context, never a
      // validation/policy gate input.
      if (edge.predicate === 'sg:hasUsageFeedbackReport') continue;
      const target = await this.deps.graph.getNode(edge.to_urn);
      dataEdges.push({
        predicate: edge.predicate,
        to_urn: edge.to_urn,
        ...(target ? { to_entity_type: target.entity_type as string } : {}),
      });
    }
    // Resolve the bound skill-area ontology up front: it feeds BOTH the
    // SHACL dataset (concept IRIs + subclass taxonomy for ontology-aware
    // shapes) and the ontology validation layer below.
    const ontology = input.resolvedOntology ?? await this.resolveSkillAreaOntology(
      stringOrUndefined(input.properties['ontology_version']),
    );
    const dataGraph: ValidationDataGraph = {
      focus_urn: input.version_urn,
      entity_type: input.entity_type,
      properties: input.properties,
      edges: dataEdges,
      ...(ontology.document ? { ontology: ontology.document } : {}),
    };
    return { dataGraph, ontology };
  }

  // Execute one registered policy package against an already-built dataset.
  // Shared verbatim by validation (which then records reports and events)
  // and by policy simulation (which records nothing).
  private async executePolicyPackageForDataset(input: {
    policyVersion: string;
    versionUrn: string;
    dataGraph: ValidationDataGraph;
    /** Strict, verified package snapshot used by exact-version certification. */
    resolvedPolicy?: ResolvedPolicyPackage;
  }): Promise<{
    resolved: boolean;
    shapesFormat: string | null;
    shapesSha256: string | null;
    engineId: string | null;
    policyNodeUrn: string | null;
    violations: ValidationViolation[];
  }> {
    const shaclEngine = resolveShaclEngine(this.deps.shaclExecution);
    let violations: ValidationViolation[] = [];
    const policy = input.resolvedPolicy ?? await this.readBoundPolicyDocument({ policy_version: input.policyVersion });
    const parsed = policy?.parsed;
    const resolved = Boolean(policy);
    const shapesFormat = parsed?.shapes_format ?? null;
    const shapesSha256 = policy?.sha256 ?? null;
    const policyNodeUrn = policy?.artifact_urn ?? null;
    let engineId: string | null = null;

    if (parsed) {
      try {
        if (parsed.shapes_turtle) {
          if (turtleShapesRequireShaclRuntime(parsed.shapes_turtle)) {
            // SHACL-AF: only the runtime sidecar executes rules/functions/
            // custom components. Without a configured runtime (or when it
            // errors), validation FAILS CLOSED with an explicit violation
            // instead of passing unexecuted semantics.
            if (this.deps.shaclRuntime) {
              const runtimeEngine = createPyshaclRuntimeEngine(this.deps.shaclRuntime);
              engineId = runtimeEngine.engine;
              try {
                violations = await validatePublicationGraphWithTurtleShapes(
                  { graph: input.dataGraph, shapes_turtle: parsed.shapes_turtle },
                  runtimeEngine,
                );
              } catch (err) {
                violations = [this.shaclRuntimeFailureViolation(input.policyVersion, input.versionUrn, err)];
              }
            } else {
              violations = [
                this.shaclRuntimeFailureViolation(
                  input.policyVersion,
                  input.versionUrn,
                  new ShaclRuntimeRequiredError(),
                ),
              ];
            }
          } else {
            // SPARQL-feature policies run on the shacl-engine hybrid
            // adapter; core-only policies stay on the default engine.
            const policyEngine = await resolveTurtleShapesEngine(parsed.shapes_turtle, this.deps.shaclExecution);
            violations = await validatePublicationGraphWithTurtleShapes(
              { graph: input.dataGraph, shapes_turtle: parsed.shapes_turtle },
              policyEngine,
            );
            engineId = policyEngine.engine;
          }
        } else if (parsed.document) {
          violations = await validatePublicationGraphWithShacl(
            { graph: input.dataGraph, document: parsed.document },
            shaclEngine,
          );
        }
      } catch {
        throw new RegistryCoreError('POLICY_PACKAGE_INVALID', `Policy ${input.policyVersion} could not be executed.`);
      }
    }
    return { resolved, shapesFormat, shapesSha256, engineId, policyNodeUrn, violations };
  }


  private async runPublicationValidation(input: {
    entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
    logical_key: string;
    version_urn: string;
    properties: Record<string, unknown>;
    /** Exact ontology snapshot when a certification gate has already verified it. */
    resolvedOntology?: ResolvedSkillAreaOntology;
    /** Exact policy snapshot when a certification gate has already verified it. */
    resolvedPolicy?: ResolvedPolicyPackage;
    /** Read-only prediction mode: evaluate all layers without persisting evidence. */
    dry_run?: boolean;
  }): Promise<{ failures: string[]; violations: ValidationViolation[]; used_urns: string[] }> {
    const { dataGraph, ontology } = await this.buildValidationDataGraph(input);

    // Layer 1: built-in graph-shape validation (structural rules), authored
    // as W3C SHACL Turtle and executed via the shared engine.
    const shaclEngine = resolveShaclEngine(this.deps.shaclExecution);
    const graphShapeViolations = await validatePublicationGraphWithTurtleShapes(
      { graph: dataGraph, shapes_turtle: BUILTIN_GRAPH_SHAPE_TURTLE },
      shaclEngine,
    );
    const layers: Array<Record<string, unknown>> = [
      {
        layer: 'graph_shape',
        shape_document: 'registry-graph-shape/builtin',
        shapes_format: 'shacl-turtle',
        shapes_sha256: BUILTIN_GRAPH_SHAPE_SHA256,
        violations: graphShapeViolations,
      },
    ];

    // Layer 2: W3C SHACL policy validation against the registered policy
    // package for this version's policy_version, when one is registered.
    // Shared with policy simulation through executePolicyPackageForDataset.
    const policyVersion = stringOrUndefined(input.properties['policy_version']) ?? 'registry-policy/v1';
    const policyRun = await this.executePolicyPackageForDataset({
      policyVersion,
      versionUrn: input.version_urn,
      dataGraph,
      ...(input.resolvedPolicy ? { resolvedPolicy: input.resolvedPolicy } : {}),
    });
    layers.push({
      layer: 'policy',
      policy_version: policyVersion,
      policy_package_resolved: policyRun.resolved,
      ...(policyRun.resolved && policyRun.policyNodeUrn && policyRun.shapesSha256
        ? {
            policy_package_artifact_urn: policyRun.policyNodeUrn,
            policy_package_sha256: policyRun.shapesSha256,
          }
        : {}),
      ...(policyRun.shapesFormat ? { shapes_format: policyRun.shapesFormat } : {}),
      ...(policyRun.shapesSha256 ? { shapes_sha256: policyRun.shapesSha256 } : {}),
      ...(policyRun.engineId ? { engine: policyRun.engineId } : {}),
      violations: policyRun.violations,
    });

    // Layer 3: ontology validation. Capability claims must bind to known
    // concepts in the resolved normative skill-area ontology; unmapped
    // claims are recorded as de facto vocabulary candidates.
    const claims = Array.isArray(input.properties['capability_claims'])
      ? (input.properties['capability_claims'] as unknown[]).filter((claim): claim is string => typeof claim === 'string')
      : [];
    let ontologyViolations: ValidationViolation[] = [];
    let deFactoCandidates: string[] = [];
    let normalizedOntology: NormalizedOntology | null = null;
    if (ontology.version && ontology.document) {
      try {
        normalizedOntology = normalizeOntologyDocument(ontology.document);
      } catch {
        normalizedOntology = null;
      }
      const result = validateCapabilityClaims({
        focus_urn: input.version_urn,
        claims,
        document: ontology.document,
        ontology_version: ontology.version,
        ...(normalizedOntology ? { normalized_ontology: normalizedOntology } : {}),
      });
      ontologyViolations = result.violations;
      deFactoCandidates = result.de_facto_candidates;
    }
    const v2OntologyEvidence =
      ontology.document !== null && ontologyHasV2Axioms(ontology.document);
    layers.push({
      layer: 'ontology',
      ontology_version: ontology.version,
      ontology_package_resolved: Boolean(ontology.document),
      ...(ontology.document && ontology.node_urn
        ? { ontology_package_artifact_urn: ontology.node_urn }
        : {}),
      ...(ontology.format ? { ontology_format: ontology.format } : {}),
      ...(ontology.sha256 ? { ontology_sha256: ontology.sha256 } : {}),
      ...(ontology.canonical_rdf_sha256 ? { ontology_canonical_rdf_sha256: ontology.canonical_rdf_sha256 } : {}),
      ...(v2OntologyEvidence && ontology.reasoning_profile
        ? { ontology_reasoning_profile: ontology.reasoning_profile }
        : {}),
      ...(v2OntologyEvidence && normalizedOntology
        ? {
            ontology_normalized_axiom_counts: normalizedOntology.axiom_counts,
            ontology_normalized_model_sha256: normalizedModelSha256(normalizedOntology),
          }
        : {}),
      capability_claims: claims,
      de_facto_candidates: deFactoCandidates,
      violations: ontologyViolations,
    });
    if (!input.dry_run && deFactoCandidates.length > 0) {
      await this.recordDeFactoCandidates(input.version_urn, deFactoCandidates);
    }

    // Layer 4: advisory LLM semantic validation. This layer is
    // evidence-producing only: findings are Warning-severity and never
    // contribute to validation failures or replace deterministic layers.
    let llmResult: LlmValidationResult | null = null;
    // Gate-hint dry runs are read-only predictions; the advisory LLM layer
    // cannot change their verdict, so never send prompts or incur provider cost.
    if (!input.dry_run && this.deps.llmValidator) {
      llmResult = await this.deps.llmValidator.validate({
        entity_type: input.entity_type,
        publication_urn: input.version_urn,
        ...(stringOrUndefined(input.properties['display_name'])
          ? { display_name: String(input.properties['display_name']) }
          : {}),
        ...(stringOrUndefined(input.properties['description'])
          ? { description: String(input.properties['description']) }
          : {}),
        capability_claims: claims,
        examples: Array.isArray(input.properties['examples'])
          ? (input.properties['examples'] as unknown[]).filter((item): item is string => typeof item === 'string')
          : [],
        known_concepts: ontology.document ? ontology.document.concepts.map((concept) => concept.id) : [],
      });
    }
    const llmWarnings: ValidationViolation[] = (llmResult?.warnings ?? []).map((warning) => ({
      focusNode: input.version_urn,
      resultPath: 'description',
      sourceConstraintComponent: 'LlmSemanticConstraintComponent',
      sourceShape: llmResult?.validator ?? 'llm',
      message: warning,
      severity: 'Warning' as const,
    }));
    layers.push({
      layer: 'llm_semantic',
      advisory: true,
      validator: llmResult?.validator ?? null,
      confidence: llmResult?.confidence ?? null,
      scorecards: llmResult?.scorecards ?? [],
      suggestions: llmResult?.suggestions ?? null,
      violations: llmWarnings,
    });

    // Layer 5: advisory duplicate detection (build-plan 1.2c). Compares this
    // version's text and capability claims against every other entity's
    // active version using the deterministic semantic scorer. Evidence only:
    // candidates are surfaced (like the LLM layer), never blocking. Text
    // falls back to the logical node (where drafts usually keep the
    // description) when the version properties do not carry it.
    const duplicateNode =
      input.entity_type === 'SKILL_VERSION'
        ? await this.deps.graph.getNode(skillUrn(input.logical_key))
        : await this.deps.graph.getNode(agentUrn(input.logical_key));
    const duplicateDisplayName =
      stringOrUndefined(input.properties['display_name']) ?? stringOrUndefined(duplicateNode?.properties['display_name']);
    const duplicateDescription =
      stringOrUndefined(input.properties['description']) ?? stringOrUndefined(duplicateNode?.properties['description']);
    const duplicateCheck = await this.findSimilarEntities({
      entity_type: input.entity_type,
      logical_key: input.logical_key,
      ...(duplicateDisplayName ? { display_name: duplicateDisplayName } : {}),
      ...(duplicateDescription ? { description: duplicateDescription } : {}),
      capability_claims: claims,
      ...interfacesFromProperties(input.properties),
      ...(stringArrayField(input.properties, 'constraints').length > 0
        ? { constraints: stringArrayField(input.properties, 'constraints') }
        : {}),
    });
    layers.push({
      layer: 'dedupe',
      advisory: true,
      validator: 'dedupe-v1',
      threshold: DEDUPE_SIMILARITY_THRESHOLD,
      checked_against: duplicateCheck.checked_against,
      candidates: duplicateCheck.candidates,
      violations: [],
    });

    const violations = [...graphShapeViolations, ...policyRun.violations, ...ontologyViolations];
    const failures = violations.filter((violation) => violation.severity === 'Violation').map((violation) => violation.message);
    if (input.dry_run) {
      return { failures, violations, used_urns: [] };
    }

    // Every validation run emits a machine-readable report artifact with
    // per-layer violation paths, stored in the CAS and linked via
    // sg:validatedBy. Identical reports content-address to the same artifact.
    // The payload also carries a standardized sh:ValidationReport JSON-LD
    // representation with its own RDFC-1.0 canonical digest and artifact, so
    // reports are portable, offline-checkable RDF evidence.
    const validated_at = nowIso();
    const conforms = failures.length === 0;
    const reportExportInput = {
      focus_urn: input.version_urn,
      entity_type: input.entity_type,
      validated_at,
      validator: SHACL_VALIDATOR_ID,
      engine: shaclEngine.engine,
      conforms,
      layers: layers as ValidationReportLayer[],
    };
    const reportExport = await canonicalizeValidationReport(reportExportInput);
    await this.deps.cas.put({
      bytes: Buffer.from(reportExport.nquads, 'utf8'),
      media_type: 'application/n-quads',
      original_path: `validation-reports/${sanitizePathSegment(input.logical_key)}.nq`,
    });
    const reportArtifact = await this.createGovernanceArtifact({
      role: 'validation_report',
      logical_key: input.logical_key,
      publication_urn: input.version_urn,
      payload: {
        focus_urn: input.version_urn,
        entity_type: input.entity_type,
        validated_at,
        validator: SHACL_VALIDATOR_ID,
        engine: shaclEngine.engine,
        conforms,
        layers,
        rdf: {
          format: 'jsonld',
          canonical_rdf_sha256: reportExport.sha256,
          canonical_rdf_artifact_urn: artifactUrn(reportExport.sha256),
          report: projectValidationReportToJsonLd(reportExportInput),
        },
      },
    });
    await this.attachGovernanceArtifacts(input.version_urn, [reportArtifact]);

    // Transparency: the report's canonical RDF artifact gets a lightweight
    // node + version edge (sg:hasValidationReportRdf) + a best-effort append
    // intent, so reconciliation covers report RDF the same way it covers the
    // report JSON (via sg:validatedBy). Deliberately outside the envelope
    // governance refs: frozen-envelope bytes stay untouched.
    const reportRdfArtifactNodeUrn = artifactUrn(reportExport.sha256);
    await this.deps.graph.upsertNode({
      urn: reportRdfArtifactNodeUrn,
      entity_type: 'ARTIFACT',
      properties: {
        sha256: reportExport.sha256,
        governance_role: 'validation_report_rdf',
        publication_urn: input.version_urn,
      },
    });
    await this.deps.graph.upsertEdge({
      from_urn: input.version_urn,
      to_urn: reportRdfArtifactNodeUrn,
      predicate: 'sg:hasValidationReportRdf',
      properties: {},
    });
    await this.attachGovernanceArtifactAppendIntent({
      artifact_urn: reportRdfArtifactNodeUrn,
      role: 'validation_report_rdf',
      logical_key: input.logical_key,
      publication_urn: input.version_urn,
      sha256: reportExport.sha256,
      payload: { report_artifact_urn: reportArtifact.artifact_urn },
    });

    // LLM evidence artifact: scorecards, prompt, rationale, and
    // confidence, stored in the CAS and linked via sg:validatedBy.
    let llmEvidenceArtifactUrn: string | null = null;
    if (llmResult) {
      const llmEvidence = await this.createGovernanceArtifact({
        role: 'validation_report',
        logical_key: input.logical_key,
        publication_urn: input.version_urn,
        payload: {
          validator_kind: 'llm_semantic',
          validator: llmResult.validator,
          prompt: llmResult.prompt,
          scorecards: llmResult.scorecards,
          confidence: llmResult.confidence,
          suggestions: llmResult.suggestions,
          warnings: llmResult.warnings,
          advisory: true,
        },
      });
      await this.attachGovernanceArtifacts(input.version_urn, [llmEvidence]);
      llmEvidenceArtifactUrn = llmEvidence.artifact_urn;
    }

    const used_urns = [
      ...(policyRun.policyNodeUrn ? [policyRun.policyNodeUrn] : []),
      ...(ontology.node_urn ? [ontology.node_urn] : []),
      reportArtifact.artifact_urn,
      ...(llmEvidenceArtifactUrn ? [llmEvidenceArtifactUrn] : []),
    ];
    return { failures, violations, used_urns };
  }

  async validateSkillVersion(input: SkillVersionOperationInput): Promise<RegistryOperationResult<RegistrySkillVersionDetails>> {
    const version = await this.getRequiredSkillVersion(input.skill_key, input.version);
    const { failures, used_urns: validationUsedUrns } = await this.runPublicationValidation({
      entity_type: 'SKILL_VERSION',
      logical_key: input.skill_key,
      version_urn: version.skill_version.urn,
      properties: version.skill_version.properties,
    });
    if (failures.length > 0) {
      const currentStatus = lifecycleStatus(version.skill_version.properties);
      if (currentStatus === 'rejected') {
        const task = await this.createTask({
          operation: 'validate',
          author: input.author,
          target_urn: version.skill_version.urn,
          skill_key: input.skill_key,
          version: input.version,
          status: 'noop',
          validation_failures: failures.join(','),
          ...(input.note ? { note: input.note } : {}),
        });
        return { task, result: version };
      }
      if (currentStatus !== 'draft' && currentStatus !== 'validated') {
        throw new RegistryCoreError(
          'SKILL_VERSION_VALIDATE_CONFLICT',
          `Skill version cannot validate from status ${currentStatus}.`,
        );
      }
      await this.replaceSnapshot(version.skill_version.properties, {
        urn: version.skill_version.urn,
        entity_type: 'SKILL_VERSION',
        properties: {
          ...version.skill_version.properties,
          lifecycle_status: 'rejected',
          validation_status: 'failed',
          validation_failures: failures,
          updated_at: nowIso(),
        },
      });
      const rejected = await this.getRequiredSkillVersion(input.skill_key, input.version);
      const task = await this.createTask({
        operation: 'validate',
        author: input.author,
        target_urn: version.skill_version.urn,
        skill_key: input.skill_key,
        version: input.version,
        status: 'completed',
        validation_status: 'failed',
        validation_failures: failures.join(','),
        prov_used_urns: validationUsedUrns,
        ...(input.note ? { note: input.note } : {}),
      });
      return { task, result: rejected };
    }
    return await this.transitionSkillVersion({
      ...input,
      operation: 'validate',
      allowCurrentStatuses: ['validated', 'published', 'certified', 'deprecated'],
      nextStatus: 'validated',
      allowedFrom: ['draft', 'rejected'],
      provUsedUrns: validationUsedUrns,
    });
  }

  // Re-validation (build plan 2.1): re-runs the validation layers for a live
  // version and records the moment + outcome without ever changing the
  // lifecycle status. Failure is evidence (`revalidation_status: 'failed'`),
  // not a silent demotion — the recertification queue surfaces it and an
  // operator decides (recertify / deprecate / revoke).
  async revalidateSkillVersion(
    input: SkillVersionOperationInput,
  ): Promise<RegistryOperationResult<RegistrySkillVersionDetails>> {
    const version = await this.getRequiredSkillVersion(input.skill_key, input.version);
    const currentStatus = lifecycleStatus(version.skill_version.properties);
    if (!REVALIDATABLE_LIFECYCLE_STATUSES.includes(currentStatus)) {
      throw new RegistryCoreError(
        'SKILL_VERSION_REVALIDATE_CONFLICT',
        `Skill version cannot revalidate from status ${currentStatus}; drafts use validate.`,
      );
    }
    const { failures, used_urns: validationUsedUrns } = await this.runPublicationValidation({
      entity_type: 'SKILL_VERSION',
      logical_key: input.skill_key,
      version_urn: version.skill_version.urn,
      properties: version.skill_version.properties,
    });
    const now = nowIso();
    const { revalidation_failures: _previousRevalidationFailures, ...base } = version.skill_version.properties;
    await this.replaceSnapshot(version.skill_version.properties, {
      urn: version.skill_version.urn,
      entity_type: 'SKILL_VERSION',
      properties: {
        ...base,
        revalidated_at: now,
        revalidation_status: failures.length > 0 ? 'failed' : 'passed',
        ...(failures.length > 0 ? { revalidation_failures: failures } : {}),
        updated_at: now,
      },
    });
    const revalidated = await this.getRequiredSkillVersion(input.skill_key, input.version);
    const task = await this.createTask({
      operation: 'revalidate',
      author: input.author,
      target_urn: version.skill_version.urn,
      skill_key: input.skill_key,
      version: input.version,
      status: 'completed',
      validation_status: failures.length > 0 ? 'failed' : 'passed',
      ...(failures.length > 0 ? { validation_failures: failures.join(',') } : {}),
      prov_used_urns: validationUsedUrns,
      ...(input.note ? { note: input.note } : {}),
    });
    return { task, result: revalidated };
  }

  async publishSkillVersion(input: SkillVersionOperationInput): Promise<RegistryOperationResult<RegistrySkillVersionDetails>> {
    return await this.transitionSkillVersion({
      ...input,
      operation: 'publish',
      allowCurrentStatuses: ['published'],
      nextStatus: 'published',
      allowedFrom: ['draft', 'validated'],
      activateIfMissing: true,
    });
  }

  async promoteSkillVersion(input: SkillVersionOperationInput): Promise<RegistryOperationResult<RegistrySkillVersionDetails>> {
    const version = await this.getRequiredSkillVersion(input.skill_key, input.version);
    const currentStatus = lifecycleStatus(version.skill_version.properties);
    if (currentStatus !== 'published' && currentStatus !== 'certified') {
      throw new RegistryCoreError('SKILL_VERSION_PROMOTE_CONFLICT', 'Only published or certified versions can be promoted.');
    }

    const active = await this.getActiveSkillVersion({ skill_key: input.skill_key });
    if (active?.skill_version.urn === version.skill_version.urn) {
      const task = await this.createTask({
        operation: 'promote',
        author: input.author,
        target_urn: version.skill_version.urn,
        skill_key: input.skill_key,
        version: input.version,
        status: 'noop',
        ...(input.note ? { note: input.note } : {}),
      });
      return { task, result: version };
    }

    await this.setActivePublication(skillUrn(input.skill_key), version.skill_version.urn, active?.skill_version);
    const updated = await this.getRequiredSkillVersion(input.skill_key, input.version);
    const task = await this.createTask({
      operation: 'promote',
      author: input.author,
      target_urn: version.skill_version.urn,
      skill_key: input.skill_key,
      version: input.version,
      status: 'completed',
      ...(input.note ? { note: input.note } : {}),
    });
    return { task, result: updated };
  }

  async deprecateSkillVersion(input: SkillVersionOperationInput): Promise<RegistryOperationResult<RegistrySkillVersionDetails>> {
    const result = await this.transitionSkillVersion({
      ...input,
      operation: 'deprecate',
      allowCurrentStatuses: ['deprecated'],
      nextStatus: 'deprecated',
      allowedFrom: ['draft', 'validated', 'published', 'certified'],
      clearActiveIfTarget: true,
    });
    return result;
  }

  async revokeSkillVersion(input: SkillVersionOperationInput): Promise<RegistryOperationResult<RegistrySkillVersionDetails>> {
    const version = await this.getRequiredSkillVersion(input.skill_key, input.version);
    const currentStatus = lifecycleStatus(version.skill_version.properties);
    if (currentStatus === 'revoked') {
      await this.clearActivePublication(skillUrn(input.skill_key), version.skill_version.urn);
      const task = await this.createTask({
        operation: 'revoke',
        author: input.author,
        target_urn: version.skill_version.urn,
        skill_key: input.skill_key,
        version: input.version,
        status: 'noop',
        ...(input.note ? { note: input.note } : {}),
      });
      return { task, result: version };
    }
    if (currentStatus !== 'published' && currentStatus !== 'certified' && currentStatus !== 'deprecated') {
      throw new RegistryCoreError('SKILL_VERSION_REVOKE_CONFLICT', 'Only published, certified, or deprecated versions can be revoked.');
    }

    await this.replaceSnapshot(version.skill_version.properties, {
      urn: version.skill_version.urn,
      entity_type: 'SKILL_VERSION',
      properties: {
        ...version.skill_version.properties,
        lifecycle_status: 'revoked',
        publication_status: 'revoked',
        revoked: true,
        revoked_at: nowIso(),
        revoked_by: input.author,
        ...(input.note ? { revocation_reason: input.note } : {}),
        active: false,
        updated_at: nowIso(),
      },
    });

    await this.clearActivePublication(skillUrn(input.skill_key), version.skill_version.urn);

    const updated = await this.getRequiredSkillVersion(input.skill_key, input.version);
    const task = await this.createTask({
      operation: 'revoke',
      author: input.author,
      target_urn: version.skill_version.urn,
      skill_key: input.skill_key,
      version: input.version,
      status: 'completed',
      ...(input.note ? { note: input.note } : {}),
      ...(input.governance?.publisher ? { publisher: input.governance.publisher } : {}),
      ...(input.governance?.policy_version ? { policy_version: input.governance.policy_version } : {}),
      ...(input.governance?.validation_report ? { validation_report: input.governance.validation_report } : {}),
      ...(input.governance?.signature_ref ? { signature_ref: input.governance.signature_ref } : {}),
      ...(input.governance?.approver ? { approved_by: input.governance.approver } : {}),
      ...(input.governance?.approver_role ? { approved_role: input.governance.approver_role } : {}),
    });
    return { task, result: updated };
  }

  async certifySkillVersion(input: SkillVersionOperationInput): Promise<RegistryOperationResult<RegistrySkillVersionDetails>> {
    const version = await this.getRequiredSkillVersion(input.skill_key, input.version);
    const currentStatus = lifecycleStatus(version.skill_version.properties);
    if (currentStatus !== 'published') {
      if (currentStatus === 'certified' || version.skill_version.properties['certified'] === true) {
        const task = await this.createTask({
          operation: 'certify',
          author: input.author,
          target_urn: version.skill_version.urn,
          skill_key: input.skill_key,
          version: input.version,
          status: 'noop',
          ...(input.note ? { note: input.note } : {}),
        });
        return { task, result: version };
      }
      throw new RegistryCoreError('SKILL_VERSION_CERTIFY_CONFLICT', 'Only published versions can be certified.');
    }
    if (input.governance?.ontology_version) {
      const ontologyNode = await this.findOntologyPackageNode(input.governance.ontology_version);
      if (!ontologyNode) {
        throw new RegistryCoreError(
          'ONTOLOGY_PACKAGE_NOT_FOUND',
          `Ontology package not found: ${input.governance.ontology_version}`,
        );
      }
    }
    await this.enforceHumanReviewGate({
      properties: version.skill_version.properties,
      errorCode: 'SKILL_VERSION_CERTIFY_CONFLICT',
      action: 'certify',
    });
    const requiredOntology = await this.enforceRequiredOntologyVersionGate({
      properties: version.skill_version.properties,
      errorCodePrefix: 'SKILL_VERSION',
      suppliedOntologyVersion: input.governance?.ontology_version,
      suppliedPolicyVersion: input.governance?.policy_version,
    });
    const certificationOntology = requiredOntology
      ? {
          version: requiredOntology.version,
          artifact_urn: requiredOntology.artifact_urn,
          sha256: requiredOntology.sha256,
          canonical_rdf_sha256: requiredOntology.canonical_rdf_sha256,
        }
      : input.governance?.ontology_version
        ? await this.resolveCertificationOntologyPackage(input.governance.ontology_version)
        : undefined;
    await this.enforcePublicationTrustGates({
      publication_urn: version.skill_version.urn,
      properties: version.skill_version.properties,
      operation: 'certify',
      errorCodePrefix: 'SKILL_VERSION',
      verification: await this.getSkillPublicationVerification({
        skill_key: input.skill_key,
        version: input.version,
      }),
    });
    const ontologyValidationUsedUrns = requiredOntology
      ? await this.validateOntologyPinnedCertification({
          requiredOntology,
          entity_type: 'SKILL_VERSION',
          logical_key: input.skill_key,
          version_urn: version.skill_version.urn,
          properties: version.skill_version.properties,
          errorCodePrefix: 'SKILL_VERSION',
        })
      : [];

    const publication = ensureSkillGovernanceReady({
      version,
      actor: input.author,
      ...(input.governance ? { governance: input.governance } : {}),
      ...(input.note ? { note: input.note } : {}),
    });
    const certificationPolicyVersion =
      requiredOntology?.policy_version ?? input.governance?.policy_version ?? stringOrUndefined(publication.properties['policy_version']) ?? 'registry-policy/v1';
    const scopeFields = certificationScopeFields(input.governance);
    const certificationArtifact = await this.createGovernanceArtifact({
      role: 'certification_evidence',
      logical_key: input.skill_key,
      publication_urn: version.skill_version.urn,
      payload: {
        certification_note: input.note ?? '',
        certified_by: input.author,
        approved_by: input.governance?.approver ?? input.author,
        approved_role: input.governance?.approver_role ?? 'certifier',
        policy_version: certificationPolicyVersion,
        ...(certificationOntology
          ? {
              ontology_version: certificationOntology.version,
              ontology_package_artifact_urn: certificationOntology.artifact_urn,
              ontology_package_sha256: certificationOntology.sha256,
              ontology_canonical_rdf_sha256: certificationOntology.canonical_rdf_sha256,
            }
          : {}),
        ...(input.governance?.certification_expires_at
          ? { certification_expires_at: input.governance.certification_expires_at }
          : {}),
        ...scopeFields,
      },
    });

    await this.replaceSnapshot(version.skill_version.properties, {
      urn: version.skill_version.urn,
      entity_type: 'SKILL_VERSION',
      properties: {
        ...version.skill_version.properties,
        ...publication.properties,
        lifecycle_status: 'certified',
        certified: true,
        certified_by: input.author,
        certified_at: nowIso(),
        certification_policy_version: certificationPolicyVersion,
        certification_evidence_artifact_urn: certificationArtifact.artifact_urn,
        certification_evidence_sha256: certificationArtifact.sha256,
        ...(certificationOntology
          ? { certification_ontology_version: certificationOntology.version }
          : {}),
        ...(input.governance?.certification_expires_at
          ? { certification_expires_at: input.governance.certification_expires_at }
          : {}),
        ...(input.note ? { certification_note: input.note } : {}),
        ...(input.governance?.approver_role ? { certified_role: input.governance.approver_role } : {}),
        ...scopeFields,
        updated_at: nowIso(),
      },
    });
    await this.attachGovernanceArtifacts(version.skill_version.urn, [certificationArtifact]);
    await this.recordPublicationAppendIntent({
      publication_urn: version.skill_version.urn,
      logical_key: input.skill_key,
      entity_type: 'SKILL_VERSION',
      note: 'skill certification publication state',
    });
    // Certification is a governance checkpoint that changes the published
    // graph (certification evidence); re-project the canonical RDF so the
    // recorded semantic digest reflects the certified state.
    {
      const certifiedNode = await this.deps.graph.getNode(version.skill_version.urn);
      if (certifiedNode) {
        const canonicalRdf = await this.publishCanonicalRdfArtifact({
          publication_urn: version.skill_version.urn,
          logical_urn: skillUrn(input.skill_key),
          properties: Object.fromEntries(
            Object.entries(certifiedNode.properties).filter(
              ([propKey]) => propKey !== 'canonical_rdf_sha256' && propKey !== 'canonical_rdf_artifact_urn',
            ),
          ),
        });
        await this.replaceSnapshot(certifiedNode.properties, {
          urn: certifiedNode.urn,
          entity_type: certifiedNode.entity_type,
          properties: {
            ...certifiedNode.properties,
            canonical_rdf_sha256: canonicalRdf.sha256,
            canonical_rdf_artifact_urn: canonicalRdf.artifact_urn,
          },
        });
      }
    }
    const certifyUsedUrns: string[] = [certificationArtifact.artifact_urn, ...ontologyValidationUsedUrns];
    const certificationPolicyNode = await this.findPolicyPackageNode(certificationPolicyVersion);
    if (certificationPolicyNode) certifyUsedUrns.push(certificationPolicyNode.urn);
    if (input.governance?.ontology_version) {
      const ontologyNode = await this.findOntologyPackageNode(input.governance.ontology_version);
      if (ontologyNode) certifyUsedUrns.push(ontologyNode.urn);
    }
    if (requiredOntology && !certifyUsedUrns.includes(requiredOntology.artifact_urn)) {
      certifyUsedUrns.push(requiredOntology.artifact_urn);
    }
    const approver = input.governance?.approver;
    const updated = await this.getRequiredSkillVersion(input.skill_key, input.version);
    const task = await this.createTask({
      operation: 'certify',
      author: input.author,
      target_urn: version.skill_version.urn,
      skill_key: input.skill_key,
      version: input.version,
      status: 'completed',
      prov_used_urns: certifyUsedUrns,
      ...(approver && approver !== input.author
        ? { prov_associated_agents: [{ agent: approver, role: input.governance?.approver_role ?? 'certifier' }] }
        : {}),
      ...(input.note ? { note: input.note } : {}),
      ...publication.taskEvidence,
    });
    return { task, result: updated };
  }

  // Recertification (build plan 2.1): renew a certification in place. Runs
  // the validation layers first — a failing version gets the failure
  // recorded (like revalidate) and its certification is NOT renewed. On
  // success the certification fields are refreshed: certified_at restarts
  // every clock (freshness, trust recency), and a supplied
  // certification_expires_at replaces the old deadline (the old one is
  // dropped either way — a renewal without a new deadline carries no
  // deadline). The same human-review and publication trust gates as certify
  // apply.
  async recertifySkillVersion(
    input: SkillVersionOperationInput,
  ): Promise<RegistryOperationResult<RegistrySkillVersionDetails>> {
    const version = await this.getRequiredSkillVersion(input.skill_key, input.version);
    const currentStatus = lifecycleStatus(version.skill_version.properties);
    const certified = currentStatus === 'certified' || version.skill_version.properties['certified'] === true;
    if (!certified) {
      throw new RegistryCoreError(
        'SKILL_VERSION_RECERTIFY_CONFLICT',
        'Only certified versions can be recertified; use certify to certify a published version.',
      );
    }
    if (input.governance?.ontology_version) {
      const ontologyNode = await this.findOntologyPackageNode(input.governance.ontology_version);
      if (!ontologyNode) {
        throw new RegistryCoreError(
          'ONTOLOGY_PACKAGE_NOT_FOUND',
          `Ontology package not found: ${input.governance.ontology_version}`,
        );
      }
    }

    const requiredOntology = await this.enforceRequiredOntologyVersionGate({
      properties: version.skill_version.properties,
      errorCodePrefix: 'SKILL_VERSION',
      suppliedOntologyVersion: input.governance?.ontology_version,
      suppliedPolicyVersion: input.governance?.policy_version,
    });
    const certificationOntology = requiredOntology
      ? {
          version: requiredOntology.version,
          artifact_urn: requiredOntology.artifact_urn,
          sha256: requiredOntology.sha256,
          canonical_rdf_sha256: requiredOntology.canonical_rdf_sha256,
        }
      : input.governance?.ontology_version
        ? await this.resolveCertificationOntologyPackage(input.governance.ontology_version)
        : undefined;
    const { failures, used_urns: validationUsedUrns } = await this.runPublicationValidation({
      entity_type: 'SKILL_VERSION',
      logical_key: input.skill_key,
      version_urn: version.skill_version.urn,
      properties: requiredOntology
        ? { ...version.skill_version.properties, ontology_version: requiredOntology.version }
        : version.skill_version.properties,
      ...(requiredOntology ? { resolvedOntology: requiredOntology, resolvedPolicy: requiredOntology.policy } : {}),
    });
    if (failures.length > 0) {
      const failedAt = nowIso();
      const { revalidation_failures: _previousRevalidationFailures, ...base } = version.skill_version.properties;
      await this.replaceSnapshot(version.skill_version.properties, {
        urn: version.skill_version.urn,
        entity_type: 'SKILL_VERSION',
        properties: {
          ...base,
          revalidated_at: failedAt,
          revalidation_status: 'failed',
          revalidation_failures: failures,
          updated_at: failedAt,
        },
      });
      const failed = await this.getRequiredSkillVersion(input.skill_key, input.version);
      const task = await this.createTask({
        operation: 'recertify',
        author: input.author,
        target_urn: version.skill_version.urn,
        skill_key: input.skill_key,
        version: input.version,
        status: 'completed',
        validation_status: 'failed',
        validation_failures: failures.join(','),
        prov_used_urns: validationUsedUrns,
        ...(input.note ? { note: input.note } : {}),
        ...(input.auto_recertify_job ? { auto_recertify_job: input.auto_recertify_job } : {}),
      });
      return { task, result: failed };
    }

    if (requiredOntology) {
      await this.assertRequiredOntologySnapshot(requiredOntology, 'SKILL_VERSION');
      await this.assertRequiredOntologyPolicy(requiredOntology, version.skill_version.properties);
    }
    await this.enforceHumanReviewGate({
      properties: version.skill_version.properties,
      errorCode: 'SKILL_VERSION_RECERTIFY_CONFLICT',
      action: 'certify',
    });
    await this.enforcePublicationTrustGates({
      publication_urn: version.skill_version.urn,
      properties: version.skill_version.properties,
      operation: 'certify',
      errorCodePrefix: 'SKILL_VERSION',
      verification: await this.getSkillPublicationVerification({
        skill_key: input.skill_key,
        version: input.version,
      }),
    });

    const renewedAt = nowIso();
    const certificationPolicyVersion =
      requiredOntology?.policy_version ??
      input.governance?.policy_version ??
      stringOrUndefined(version.skill_version.properties['certification_policy_version']) ??
      stringOrUndefined(version.skill_version.properties['policy_version']) ??
      'registry-policy/v1';
    const scopeFields = recertificationScopeFields(input.governance, version.skill_version.properties);
    const certificationArtifact = await this.createGovernanceArtifact({
      role: 'certification_evidence',
      logical_key: input.skill_key,
      publication_urn: version.skill_version.urn,
      payload: {
        certification_note: input.note ?? '',
        certified_by: input.author,
        approved_by: input.governance?.approver ?? input.author,
        approved_role: input.governance?.approver_role ?? 'certifier',
        policy_version: certificationPolicyVersion,
        recertification: true,
        previous_certified_at: stringOrUndefined(version.skill_version.properties['certified_at']) ?? null,
        ...(certificationOntology
          ? {
              ontology_version: certificationOntology.version,
              ontology_package_artifact_urn: certificationOntology.artifact_urn,
              ontology_package_sha256: certificationOntology.sha256,
              ontology_canonical_rdf_sha256: certificationOntology.canonical_rdf_sha256,
            }
          : {}),
        ...(input.governance?.certification_expires_at
          ? { certification_expires_at: input.governance.certification_expires_at }
          : {}),
        ...scopeFields,
      },
    });

    const {
      certification_expires_at: _previousCertificationExpiry,
      revalidation_failures: _previousRevalidationFailures,
      certification_scope: _previousCertificationScope,
      certification_environment: _previousCertificationEnvironment,
      certification_trust_tier: _previousCertificationTrustTier,
      certification_systems: _previousCertificationSystems,
      ...base
    } = version.skill_version.properties;
    await this.replaceSnapshot(version.skill_version.properties, {
      urn: version.skill_version.urn,
      entity_type: 'SKILL_VERSION',
      properties: {
        ...base,
        lifecycle_status: 'certified',
        certified: true,
        certified_by: input.author,
        certified_at: renewedAt,
        revalidated_at: renewedAt,
        revalidation_status: 'passed',
        certification_policy_version: certificationPolicyVersion,
        certification_evidence_artifact_urn: certificationArtifact.artifact_urn,
        certification_evidence_sha256: certificationArtifact.sha256,
        ...(certificationOntology
          ? { certification_ontology_version: certificationOntology.version }
          : {}),
        ...(input.governance?.certification_expires_at
          ? { certification_expires_at: input.governance.certification_expires_at }
          : {}),
        ...(input.note ? { certification_note: input.note } : {}),
        ...(input.governance?.approver_role ? { certified_role: input.governance.approver_role } : {}),
        ...scopeFields,
        updated_at: renewedAt,
      },
    });
    await this.attachGovernanceArtifacts(version.skill_version.urn, [certificationArtifact]);
    await this.recordPublicationAppendIntent({
      publication_urn: version.skill_version.urn,
      logical_key: input.skill_key,
      entity_type: 'SKILL_VERSION',
      note: 'skill recertification publication state',
    });
    // A renewal is a governance checkpoint that changes the published graph
    // (fresh certification evidence + timestamps): re-project the canonical
    // RDF like certify.
    {
      const recertifiedNode = await this.deps.graph.getNode(version.skill_version.urn);
      if (recertifiedNode) {
        const canonicalRdf = await this.publishCanonicalRdfArtifact({
          publication_urn: version.skill_version.urn,
          logical_urn: skillUrn(input.skill_key),
          properties: Object.fromEntries(
            Object.entries(recertifiedNode.properties).filter(
              ([propKey]) => propKey !== 'canonical_rdf_sha256' && propKey !== 'canonical_rdf_artifact_urn',
            ),
          ),
        });
        await this.replaceSnapshot(recertifiedNode.properties, {
          urn: recertifiedNode.urn,
          entity_type: recertifiedNode.entity_type,
          properties: {
            ...recertifiedNode.properties,
            canonical_rdf_sha256: canonicalRdf.sha256,
            canonical_rdf_artifact_urn: canonicalRdf.artifact_urn,
          },
        });
      }
    }
    const recertifyUsedUrns: string[] = [certificationArtifact.artifact_urn, ...validationUsedUrns];
    const certificationPolicyNode = await this.findPolicyPackageNode(certificationPolicyVersion);
    if (certificationPolicyNode) recertifyUsedUrns.push(certificationPolicyNode.urn);
    if (input.governance?.ontology_version) {
      const ontologyNode = await this.findOntologyPackageNode(input.governance.ontology_version);
      if (ontologyNode) recertifyUsedUrns.push(ontologyNode.urn);
    }
    if (requiredOntology && !recertifyUsedUrns.includes(requiredOntology.artifact_urn)) {
      recertifyUsedUrns.push(requiredOntology.artifact_urn);
    }
    const approver = input.governance?.approver;
    const updated = await this.getRequiredSkillVersion(input.skill_key, input.version);
    const task = await this.createTask({
      operation: 'recertify',
      author: input.author,
      target_urn: version.skill_version.urn,
      skill_key: input.skill_key,
      version: input.version,
      status: 'completed',
      validation_status: 'passed',
      prov_used_urns: recertifyUsedUrns,
      ...(approver && approver !== input.author
        ? { prov_associated_agents: [{ agent: approver, role: input.governance?.approver_role ?? 'certifier' }] }
        : {}),
      ...(input.note ? { note: input.note } : {}),
      ...(input.auto_recertify_job ? { auto_recertify_job: input.auto_recertify_job } : {}),
    });
    return { task, result: updated };
  }

  async archiveSkillVersion(input: SkillVersionOperationInput): Promise<RegistryOperationResult<RegistrySkillVersionDetails>> {
    const version = await this.getRequiredSkillVersion(input.skill_key, input.version);
    const currentStatus = lifecycleStatus(version.skill_version.properties);
    if (currentStatus === 'archived') {
      const task = await this.createTask({
        operation: 'archive',
        author: input.author,
        target_urn: version.skill_version.urn,
        skill_key: input.skill_key,
        version: input.version,
        status: 'noop',
        ...(input.note ? { note: input.note } : {}),
      });
      return { task, result: version };
    }
    // Terminal retention state: reachable from revoked, or from a
    // published/certified snapshot that has been superseded.
    const superseded = version.skill_version.properties['publication_status'] === 'superseded';
    const archivable =
      currentStatus === 'revoked' ||
      ((currentStatus === 'published' || currentStatus === 'certified') && superseded);
    if (!archivable) {
      throw new RegistryCoreError(
        'SKILL_VERSION_ARCHIVE_CONFLICT',
        `Skill version cannot archive from status ${currentStatus}.`,
      );
    }

    await this.replaceSnapshot(version.skill_version.properties, {
      urn: version.skill_version.urn,
      entity_type: 'SKILL_VERSION',
      properties: {
        ...version.skill_version.properties,
        lifecycle_status: 'archived',
        archived_at: nowIso(),
        archived_by: input.author,
        active: false,
        updated_at: nowIso(),
      },
    });
    await this.clearActivePublication(skillUrn(input.skill_key), version.skill_version.urn);

    const updated = await this.getRequiredSkillVersion(input.skill_key, input.version);
    const task = await this.createTask({
      operation: 'archive',
      author: input.author,
      target_urn: version.skill_version.urn,
      skill_key: input.skill_key,
      version: input.version,
      status: 'completed',
      ...(input.note ? { note: input.note } : {}),
    });
    return { task, result: updated };
  }


  private async getRequiredAgentVersion(agentKey: string, version: number): Promise<RegistryAgentVersionDetails> {
    const got = await this.getAgentVersion({ agent_key: agentKey, version });
    if (!got) {
      throw new RegistryCoreError('AGENT_VERSION_NOT_FOUND', `Agent version not found: ${agentKey}@v${version}`);
    }
    return got;
  }

  private async ensureLogicalAgent(input: {
    agent_key: string;
    harness_name?: string;
    namespace_id?: string;
    display_name?: string;
    description?: string;
    source_path?: string;
  }) {
    requestedNamespaceId(input.namespace_id);
    const agentNodeUrn = agentUrn(input.agent_key);
    const allocation = await this.deps.graph.insertNodeIfAbsent({
      urn: agentNodeUrn,
      entity_type: 'AGENT',
      properties: {
        agent_key: input.agent_key,
        namespace_id: namespaceIdOrDefault(input.namespace_id),
        ...(input.harness_name ? { harness_name: input.harness_name } : {}),
        ...(input.display_name ? { display_name: input.display_name } : {}),
        ...(input.description ? { description: input.description } : {}),
        ...(input.source_path ? { source_path: input.source_path } : {}),
      },
    });
    if (
      !allocation.created &&
      ((input.namespace_id !== undefined && effectiveNamespaceId(allocation.node.properties) !== input.namespace_id) ||
        (input.harness_name !== undefined && allocation.node.properties['harness_name'] !== input.harness_name))
    ) {
      throw new RegistryCoreError('AGENT_CREATE_CONFLICT', 'Agent already exists with different state.');
    }
    return allocation.node;
  }

  private async findMatchingAgentDraft(
    agentKey: string,
    identity: GraphNode['properties'],
  ) {
    const { versions } = await this.listAgentVersions({ agent_key: agentKey });
    return {
      versions: versions.map(({ agent_version }) => getVersionNumber(agent_version.properties)),
      matchingDraft: versions.find((version) => matchesDraft(version.agent_version.properties, identity)),
    };
  }

  async createAgentDraft(input: CreateAgentDraftInput): Promise<RegistryOperationResult<RegistryAgentVersionDetails>> {
    const logical = await this.ensureLogicalAgent(input);
    // Dependency validation: linked skills must resolve to existing skills
    // before the draft snapshot may declare them.
    const normalizedSkillRefs = await this.resolveAndValidateSkillRefs(input.skill_refs);
    const artifact = await this.deps.cas.put({
      bytes: decodeArtifactInput(input.artifact.content, input.artifact.encoding),
      ...(input.artifact.media_type ? { media_type: input.artifact.media_type } : {}),
      ...(input.artifact.original_path ? { original_path: input.artifact.original_path } : {}),
    });

    const source_path = input.source_path ?? input.artifact.original_path;
    const { versions, matchingDraft } = await this.findMatchingAgentDraft(input.agent_key, {
      artifact_sha256: artifact.sha256,
      policy_version: input.governance?.policy_version,
      ontology_version: input.governance?.ontology_version,
      commit_sha: input.commit_sha,
      git_tag: input.git_tag,
      source_path,
    });
    if (matchingDraft) {
      const task = await this.createTask({
        operation: 'create_draft',
        author: input.author,
        target_urn: matchingDraft.agent_version.urn,
        agent_key: input.agent_key,
        version: getVersionNumber(matchingDraft.agent_version.properties),
        status: 'noop',
        ...(input.commit_sha ? { commit_sha: input.commit_sha } : {}),
        ...(input.git_tag ? { git_tag: input.git_tag } : {}),
        ...(input.artifact_signature ? { artifact_signature: input.artifact_signature } : {}),
        artifact_sha256: artifact.sha256,
      });
      return { task, result: matchingDraft };
    }

    const { nextVersion, versionUrn, complete } = await this.claimDraftVersion({
      versions,
      urn: (version) => agentVersionUrn(input.agent_key, version),
      entity_type: 'AGENT_VERSION',
      agent: { author: input.author, skills: normalizedSkillRefs?.map((ref) => ref.skill_urn) ?? [] },
      properties: {
        agent_key: input.agent_key,
        lifecycle_status: 'draft',
        active: false,
        artifact_sha256: artifact.sha256,
        ...(input.harness_name ? { harness_name: input.harness_name } : {}),
        ...(input.display_name ? { display_name: input.display_name } : {}),
        ...(input.description ? { description: input.description } : {}),
        ...(source_path ? { source_path } : {}),
        ...(input.commit_sha ? { commit_sha: input.commit_sha } : {}),
        ...(input.git_tag ? { git_tag: input.git_tag } : {}),
        ...(input.artifact_signature ? { artifact_signature: input.artifact_signature } : {}),
        ...(input.capability_claims?.length ? { capability_claims: input.capability_claims } : {}),
        ...governanceInputHints(input.governance, input.artifact_signature),
      },
    });

    if (nextVersion > 1) {
      // PROV-O derivation: this snapshot derives from the prior snapshot.
      await this.deps.graph.upsertEdge({
        from_urn: versionUrn,
        to_urn: agentVersionUrn(input.agent_key, nextVersion - 1),
        predicate: 'prov:wasDerivedFrom',
        properties: {},
      });
    }

    const artifactNodeUrn = artifactUrn(artifact.sha256);
    await this.deps.graph.upsertNode({
      urn: artifactNodeUrn,
      entity_type: 'ARTIFACT',
      properties: {
        sha256: artifact.sha256,
        size_bytes: artifact.size_bytes,
        ...(artifact.media_type ? { media_type: artifact.media_type } : {}),
        ...(artifact.original_path ? { original_path: artifact.original_path } : {}),
      },
    });
    await this.deps.graph.upsertEdge({
      from_urn: versionUrn,
      to_urn: artifactNodeUrn,
      predicate: 'sg:definedBy',
      properties: {},
    });

    if (input.harness_name) {
      const urn = harnessUrn(input.harness_name);
      await this.deps.graph.insertNodeIfAbsent({
        urn,
        entity_type: 'HARNESS',
        properties: { harness_name: input.harness_name },
      });
      for (const from_urn of [logical.urn, versionUrn]) {
        await this.deps.graph.upsertEdge({ from_urn, to_urn: urn, predicate: 'sg:runsOn', properties: {} });
      }
    }
    if (normalizedSkillRefs) {
      for (const ref of normalizedSkillRefs) {
        await this.deps.graph.upsertEdge({
          from_urn: versionUrn,
          to_urn: ref.skill_urn,
          predicate: 'sg:usesSkill',
          properties: {},
        });
      }
    }

    await this.deps.graph.upsertEdge({
      from_urn: logical.urn,
      to_urn: versionUrn,
      predicate: 'sg:hasVersion',
      properties: {},
    });
    await complete();
    const details = await this.getAgentVersionByUrn(versionUrn);
    if (!details) {
      throw new RegistryCoreError('AGENT_VERSION_CREATE_FAILED', 'Failed to create agent draft.');
    }
    const task = await this.createTask({
      operation: 'create_draft',
      author: input.author,
      target_urn: versionUrn,
      agent_key: input.agent_key,
      version: nextVersion,
      status: 'completed',
      ...(input.commit_sha ? { commit_sha: input.commit_sha } : {}),
      ...(input.git_tag ? { git_tag: input.git_tag } : {}),
      ...(input.artifact_signature ? { artifact_signature: input.artifact_signature } : {}),
      artifact_sha256: artifact.sha256,
    });
    return { task, result: details };
  }

  async validateAgentVersion(input: AgentVersionOperationInput): Promise<RegistryOperationResult<RegistryAgentVersionDetails>> {
    const version = await this.getRequiredAgentVersion(input.agent_key, input.version);
    const { failures, used_urns: validationUsedUrns } = await this.runPublicationValidation({
      entity_type: 'AGENT_VERSION',
      logical_key: input.agent_key,
      version_urn: version.agent_version.urn,
      properties: version.agent_version.properties,
    });
    if (failures.length > 0) {
      const currentStatus = lifecycleStatus(version.agent_version.properties);
      if (currentStatus === 'rejected') {
        const task = await this.createTask({
          operation: 'validate',
          author: input.author,
          target_urn: version.agent_version.urn,
          agent_key: input.agent_key,
          version: input.version,
          status: 'noop',
          validation_failures: failures.join(','),
          ...(input.note ? { note: input.note } : {}),
        });
        return { task, result: version };
      }
      if (currentStatus !== 'draft' && currentStatus !== 'validated') {
        throw new RegistryCoreError(
          'AGENT_VERSION_VALIDATE_CONFLICT',
          `Agent version cannot validate from status ${currentStatus}.`,
        );
      }
      await this.replaceSnapshot(version.agent_version.properties, {
        urn: version.agent_version.urn,
        entity_type: 'AGENT_VERSION',
        properties: {
          ...version.agent_version.properties,
          lifecycle_status: 'rejected',
          validation_status: 'failed',
          validation_failures: failures,
          updated_at: nowIso(),
        },
      });
      const rejected = await this.getRequiredAgentVersion(input.agent_key, input.version);
      const task = await this.createTask({
        operation: 'validate',
        author: input.author,
        target_urn: version.agent_version.urn,
        agent_key: input.agent_key,
        version: input.version,
        status: 'completed',
        validation_status: 'failed',
        validation_failures: failures.join(','),
        prov_used_urns: validationUsedUrns,
        ...(input.note ? { note: input.note } : {}),
      });
      return { task, result: rejected };
    }
    return await this.transitionAgentVersion({
      ...input,
      operation: 'validate',
      allowCurrentStatuses: ['validated', 'published', 'certified', 'deprecated'],
      nextStatus: 'validated',
      allowedFrom: ['draft', 'rejected'],
      provUsedUrns: validationUsedUrns,
    });
  }

  // See revalidateSkillVersion: recorded-outcome re-validation for live agent
  // versions; lifecycle status is never changed by this operation.
  async revalidateAgentVersion(
    input: AgentVersionOperationInput,
  ): Promise<RegistryOperationResult<RegistryAgentVersionDetails>> {
    const version = await this.getRequiredAgentVersion(input.agent_key, input.version);
    const currentStatus = lifecycleStatus(version.agent_version.properties);
    if (!REVALIDATABLE_LIFECYCLE_STATUSES.includes(currentStatus)) {
      throw new RegistryCoreError(
        'AGENT_VERSION_REVALIDATE_CONFLICT',
        `Agent version cannot revalidate from status ${currentStatus}; drafts use validate.`,
      );
    }
    const { failures, used_urns: validationUsedUrns } = await this.runPublicationValidation({
      entity_type: 'AGENT_VERSION',
      logical_key: input.agent_key,
      version_urn: version.agent_version.urn,
      properties: version.agent_version.properties,
    });
    const now = nowIso();
    const { revalidation_failures: _previousRevalidationFailures, ...base } = version.agent_version.properties;
    await this.replaceSnapshot(version.agent_version.properties, {
      urn: version.agent_version.urn,
      entity_type: 'AGENT_VERSION',
      properties: {
        ...base,
        revalidated_at: now,
        revalidation_status: failures.length > 0 ? 'failed' : 'passed',
        ...(failures.length > 0 ? { revalidation_failures: failures } : {}),
        updated_at: now,
      },
    });
    const revalidated = await this.getRequiredAgentVersion(input.agent_key, input.version);
    const task = await this.createTask({
      operation: 'revalidate',
      author: input.author,
      target_urn: version.agent_version.urn,
      agent_key: input.agent_key,
      version: input.version,
      status: 'completed',
      validation_status: failures.length > 0 ? 'failed' : 'passed',
      ...(failures.length > 0 ? { validation_failures: failures.join(',') } : {}),
      prov_used_urns: validationUsedUrns,
      ...(input.note ? { note: input.note } : {}),
    });
    return { task, result: revalidated };
  }

  // ---- Recertification queue + revalidation jobs (build plan 2.1) ----

  async getRecertificationQueue(
    input: {
      state?: import('../ports/registry-service.js').RegistryRecertificationState | 'all';
      entity_type?: 'skill' | 'agent' | 'all';
      limit?: number;
      offset?: number;
    } = {},
  ): Promise<import('../ports/registry-service.js').RegistryRecertificationQueue> {
    const now = new Date();
    const wantSkills = (input.entity_type ?? 'all') !== 'agent';
    const wantAgents = (input.entity_type ?? 'all') !== 'skill';
    const items: Array<
      Omit<import('../ports/registry-service.js').RegistryRecertificationQueueItem, 'usage_loads' | 'last_loaded_at'>
    > = [];
    if (wantSkills) {
      for (const node of await this.deps.graph.listNodesByType('SKILL_VERSION')) {
        const item = recertificationQueueItem(node, 'SKILL_VERSION', now);
        if (item) items.push(item);
      }
    }
    if (wantAgents) {
      for (const node of await this.deps.graph.listNodesByType('AGENT_VERSION')) {
        const item = recertificationQueueItem(node, 'AGENT_VERSION', now);
        if (item) items.push(item);
      }
    }
    const state = input.state ?? 'all';
    // Enrich with aggregate usage evidence (build plan 3.1) and advisory
    // consumer feedback posture. Feedback never changes queue membership,
    // counts, or ordering; it only adds operator context.
    const feedbackPostures = await this.usageFeedbackPostureMap(now);
    const enriched = await Promise.all(
      items.map(async (item) => {
        const usage = await this.getUsageSignal({ publication_urn: item.publication_urn });
        const feedback = feedbackPostures.get(item.publication_urn);
        return {
          ...item,
          usage_loads: usage?.load_count ?? 0,
          last_loaded_at: usage?.last_loaded_at ?? null,
          ...(feedback && feedback.posture !== 'none'
            ? {
                usage_feedback_posture: feedback.posture,
                distinct_adverse_reporters_30d: feedback.distinct_adverse_reporters_30d,
                last_adverse_at: feedback.last_adverse_at,
              }
            : {}),
        };
      }),
    );
    const filtered = state === 'all' ? enriched : enriched.filter((item) => item.recertification_state === state);
    // Worst first: `due` before `approaching`, then oldest verification
    // first, then URN for a stable order.
    const stateRank = { due: 0, approaching: 1 } as const;
    filtered.sort((left, right) => {
      if (stateRank[left.recertification_state] !== stateRank[right.recertification_state]) {
        return stateRank[left.recertification_state] - stateRank[right.recertification_state];
      }
      if (left.freshness.age_days !== right.freshness.age_days) {
        return right.freshness.age_days - left.freshness.age_days;
      }
      return compareLogicalKeys(left.publication_urn, right.publication_urn);
    });
    const dueCount = filtered.filter((item) => item.recertification_state === 'due').length;
    const offset = Math.max(0, input.offset ?? 0);
    const limit = input.limit ?? filtered.length;
    return {
      items: filtered.slice(offset, offset + limit),
      total: filtered.length,
      due_count: dueCount,
      approaching_count: filtered.length - dueCount,
    };
  }

  async createRevalidationJob(input: {
    job_id: string;
    author: string;
    created_by?: string;
    scope?: import('../ports/registry-service.js').RegistryRevalidationJobScope;
    entity_type?: 'skill' | 'agent' | 'all';
    limit?: number;
    mode?: import('../ports/registry-service.js').RegistryRevalidationJobMode;
    ontology_kind?: import('../ports/registry-service.js').OntologyCurrentKind;
    base_ontology_version?: string;
    origin?: import('../ports/registry-service.js').RegistryRevalidationJobOrigin;
    source_declaration_id?: string;
    source_declaration_urn?: string;
    source_declaration_sha256?: string;
    source_ontology_version?: string;
  }): Promise<CreateResult<import('../ports/registry-service.js').RegistryRevalidationJobSummary>> {
    const urn = revalidationJobUrn(input.job_id);
    if (
      input.job_id.startsWith('ontology-impact-') &&
      input.origin !== 'ontology_current_declaration'
    ) {
      throw new RegistryCoreError(
        'REVALIDATION_JOB_ID_RESERVED',
        'Revalidation job_id prefix ontology-impact- is reserved for automatic ontology-impact jobs.',
      );
    }
    if (
      (input.job_id.startsWith(AUTO_RECERTIFY_JOB_PREFIX) &&
        input.origin !== 'auto_recertify') ||
      input.origin === 'auto_recertify'
    ) {
      throw new RegistryCoreError(
        'REVALIDATION_JOB_ID_RESERVED',
        'Revalidation job prefix auto-recertify- and origin auto_recertify are reserved for scheduled automatic recertification jobs.',
      );
    }
    const scope = normalizeRevalidationJobScope(input.scope);
    if (scope === 'auto_recertify') {
      throw new RegistryCoreError(
        'REVALIDATION_JOB_SCOPE_INVALID',
        'Revalidation job scope auto_recertify is reserved for scheduled automatic recertification jobs.',
      );
    }
    const ontologyTarget = normalizeRevalidationJobOntologyTarget({
      scope,
      ontology_kind: input.ontology_kind,
      base_ontology_version: input.base_ontology_version,
    });
    const entityType = input.entity_type ?? 'all';
    const limit = clampRevalidationLimit(input.limit);
    const mode = normalizeRevalidationJobMode(input.mode);
    const createdBy = input.created_by ?? input.author;
    const matchesRequest = (existing: Record<string, unknown>) => {
      const legacyCreatorMatch =
        existing['created_by'] === undefined && existing['author'] === input.author;
      return (
        existing['author'] === input.author &&
        (legacyCreatorMatch ||
          (existing['created_by'] ?? existing['author']) === createdBy) &&
        (existing['scope'] ?? 'due') === scope &&
        (existing['entity_type'] ?? 'all') === entityType &&
        existing['limit'] === limit &&
        (existing['mode'] ?? 'revalidate') === mode &&
        (existing['ontology_kind'] ?? null) === (ontologyTarget.ontology_kind ?? null) &&
        (existing['base_ontology_version'] ?? null) ===
          (ontologyTarget.base_ontology_version ?? null) &&
        (existing['origin'] ?? null) === (input.origin ?? null) &&
        (existing['source_declaration_id'] ?? null) ===
          (input.source_declaration_id ?? null) &&
        (existing['source_declaration_urn'] ?? null) ===
          (input.source_declaration_urn ?? null) &&
        (existing['source_declaration_sha256'] ?? null) ===
          (input.source_declaration_sha256 ?? null) &&
        (existing['source_ontology_version'] ?? null) ===
          (input.source_ontology_version ?? null)
      );
    };
    const existing = await this.deps.graph.getNode(urn);
    if (existing) {
      if (matchesRequest(existing.properties)) {
        return { value: { urn: existing.urn, properties: existing.properties }, created: false };
      }
      throw new RegistryCoreError(
        'REVALIDATION_JOB_CREATE_CONFLICT',
        'Revalidation job exists with different parameters.',
      );
    }
    const properties = {
      job_id: input.job_id,
      author: input.author,
      created_by: createdBy,
      status: 'planned',
      mode,
      scope,
      entity_type: entityType,
      limit,
      ...(ontologyTarget.ontology_kind !== undefined
        ? { ontology_kind: ontologyTarget.ontology_kind }
        : {}),
      ...(ontologyTarget.base_ontology_version !== undefined
        ? { base_ontology_version: ontologyTarget.base_ontology_version }
        : {}),
      ...(input.origin !== undefined ? { origin: input.origin } : {}),
      ...(input.source_declaration_id !== undefined
        ? { source_declaration_id: input.source_declaration_id }
        : {}),
      ...(input.source_declaration_urn !== undefined
        ? { source_declaration_urn: input.source_declaration_urn }
        : {}),
      ...(input.source_declaration_sha256 !== undefined
        ? { source_declaration_sha256: input.source_declaration_sha256 }
        : {}),
      ...(input.source_ontology_version !== undefined
        ? { source_ontology_version: input.source_ontology_version }
        : {}),
      revision: 1,
      created_at: nowIso(),
    };
    const allocation = await this.deps.graph.insertNodeIfAbsent({
      urn,
      entity_type: 'REVALIDATION_JOB',
      properties,
    });
    if (allocation.created) {
      return {
        value: { urn: allocation.node.urn, properties: allocation.node.properties },
        created: true,
      };
    }
    if (matchesRequest(allocation.node.properties)) {
      return {
        value: { urn: allocation.node.urn, properties: allocation.node.properties },
        created: false,
      };
    }
    throw new RegistryCoreError(
      'REVALIDATION_JOB_CREATE_CONFLICT',
      'Revalidation job exists with different parameters.',
    );
  }

  async createAutoRecertifyJob(input: {
    author: string;
    created_by?: string;
    limit?: number;
    window_key?: string;
  }): Promise<CreateResult<import('../ports/registry-service.js').RegistryRevalidationJobSummary>> {
    const now = new Date();
    const windowKey = input.window_key ?? now.toISOString().slice(0, 10);
    if (!isRecertificationRenewalWindowKey(windowKey)) {
      throw new RegistryCoreError(
        'REVALIDATION_JOB_SCOPE_INVALID',
        'Auto-recertify window_key must be a YYYY-MM-DD UTC date.',
      );
    }
    const job_id = `${AUTO_RECERTIFY_JOB_PREFIX}${windowKey}`;
    const urn = revalidationJobUrn(job_id);
    const createdBy = input.created_by ?? input.author;
    const matchesAutoJob = (properties: Record<string, unknown>): boolean =>
      properties['origin'] === 'auto_recertify' &&
      properties['scope'] === 'auto_recertify' &&
      properties['mode'] === 'recertify' &&
      properties['window_key'] === windowKey;
    const existing = await this.deps.graph.getNode(urn);
    if (existing) {
      if (existing.entity_type !== 'REVALIDATION_JOB' || !matchesAutoJob(existing.properties)) {
        throw new RegistryCoreError(
          'REVALIDATION_JOB_CREATE_CONFLICT',
          'Auto-recertify job exists with different parameters.',
        );
      }
      return { value: { urn: existing.urn, properties: existing.properties }, created: false };
    }
    const limit = clampRevalidationLimit(input.limit);
    const { policy_packages: policyPackages } = await this.listPolicyPackages();
    const renewalPolicies: import('../ports/registry-service.js').RegistryAutoRecertifyPolicySnapshot[] = [];
    for (const pkg of policyPackages) {
      // Unreadable/digest-unverified policy packages are fail-closed: never
      // auto-renew a version whose policy metadata cannot be verified.
      if (pkg.gates === null) continue;
      const rule = pkg.recertification_renewal;
      if (!rule || rule.auto_renew !== true) continue;
      renewalPolicies.push({
        policy_version: pkg.policy_version,
        policy_package_artifact_urn: pkg.artifact_urn,
        policy_package_sha256: pkg.sha256,
        auto_renew: true,
        ...(rule.max_certifications_per_run !== undefined
          ? { max_certifications_per_run: rule.max_certifications_per_run }
          : {}),
        minimum_days_since_certified: rule.minimum_days_since_certified,
        require_review: rule.require_review,
        allowed_entities: [...rule.allowed_entities],
        ...(rule.expiry_window_days !== undefined
          ? { expiry_window_days: rule.expiry_window_days }
          : {}),
        allow_ontology_drift: rule.allow_ontology_drift,
        require_human_review_gate: pkg.gates.require_human_review,
      });
    }
    if (renewalPolicies.length > MAX_AUTO_RECERTIFY_POLICIES) {
      throw new RegistryCoreError(
        'REVALIDATION_JOB_SCOPE_INVALID',
        `Auto-recertify policy snapshot exceeds the ${MAX_AUTO_RECERTIFY_POLICIES}-policy bound.`,
      );
    }
    renewalPolicies.sort((left, right) => compareLogicalKeys(left.policy_version, right.policy_version));
    const snapshotSha256 = sha256Hex(
      Buffer.from(canonicalJsonString(renewalPolicies), 'utf8'),
    );
    const windowStartedAt = `${windowKey}T00:00:00.000Z`;
    const windowEndsAt = new Date(
      Date.parse(windowStartedAt) + RECERTIFICATION_RENEWAL_DAY_MS,
    ).toISOString();
    const properties = {
      job_id,
      author: input.author,
      created_by: createdBy,
      status: 'planned',
      mode: 'recertify',
      scope: 'auto_recertify',
      entity_type: 'all',
      limit,
      origin: 'auto_recertify',
      window_key: windowKey,
      window_started_at: windowStartedAt,
      window_ends_at: windowEndsAt,
      renewal_policies: renewalPolicies,
      renewal_policy_snapshot_sha256: snapshotSha256,
      revision: 1,
      created_at: nowIso(),
    };
    const allocation = await this.deps.graph.insertNodeIfAbsent({
      urn,
      entity_type: 'REVALIDATION_JOB',
      properties,
    });
    if (allocation.created) {
      return {
        value: { urn: allocation.node.urn, properties: allocation.node.properties },
        created: true,
      };
    }
    if (allocation.node.entity_type === 'REVALIDATION_JOB' && matchesAutoJob(allocation.node.properties)) {
      return {
        value: { urn: allocation.node.urn, properties: allocation.node.properties },
        created: false,
      };
    }
    throw new RegistryCoreError(
      'REVALIDATION_JOB_CREATE_CONFLICT',
      'Auto-recertify job exists with different parameters.',
    );
  }

  private parseAutoRecertifyPolicySnapshot(
    raw: unknown,
  ): import('../ports/registry-service.js').RegistryAutoRecertifyPolicySnapshot[] {
    if (!Array.isArray(raw) || raw.length > MAX_AUTO_RECERTIFY_POLICIES) {
      throw new RegistryCoreError(
        'AUTO_RECERTIFY_POLICY_STALE',
        'Auto-recertify policy snapshot is malformed or exceeds the bounded policy limit.',
      );
    }
    const allowedKeys = new Set([
      'policy_version',
      'policy_package_artifact_urn',
      'policy_package_sha256',
      'auto_renew',
      'max_certifications_per_run',
      'minimum_days_since_certified',
      'require_review',
      'allowed_entities',
      'expiry_window_days',
      'allow_ontology_drift',
      'require_human_review_gate',
    ]);
    const parsed: import('../ports/registry-service.js').RegistryAutoRecertifyPolicySnapshot[] = [];
    const seen = new Set<string>();
    for (const entry of raw) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        throw new RegistryCoreError(
          'AUTO_RECERTIFY_POLICY_STALE',
          'Auto-recertify policy snapshot entry is malformed.',
        );
      }
      const record = entry as Record<string, unknown>;
      for (const key of Object.keys(record)) {
        if (!allowedKeys.has(key)) {
          throw new RegistryCoreError(
            'AUTO_RECERTIFY_POLICY_STALE',
            `Auto-recertify policy snapshot has an unexpected field: ${key}.`,
          );
        }
      }
      const policyVersion = record['policy_version'];
      const artifact = record['policy_package_artifact_urn'];
      const sha256 = record['policy_package_sha256'];
      const gate = record['require_human_review_gate'];
      if (
        typeof policyVersion !== 'string' ||
        policyVersion.length < 1 ||
        policyVersion.length > 200 ||
        typeof artifact !== 'string' ||
        !/^urn:sg:artifact:sha256:[0-9a-f]{64}$/.test(artifact) ||
        typeof sha256 !== 'string' ||
        !/^[0-9a-f]{64}$/.test(sha256) ||
        typeof gate !== 'boolean'
      ) {
        throw new RegistryCoreError(
          'AUTO_RECERTIFY_POLICY_STALE',
          'Auto-recertify policy snapshot identity fields are invalid.',
        );
      }
      if (seen.has(policyVersion)) {
        throw new RegistryCoreError(
          'AUTO_RECERTIFY_POLICY_STALE',
          'Auto-recertify policy snapshot contains duplicate policy versions.',
        );
      }
      let rule: RecertificationRenewalRule;
      try {
        rule = parseRecertificationRenewalRule({
          auto_renew: record['auto_renew'],
          ...(record['max_certifications_per_run'] !== undefined
            ? { max_certifications_per_run: record['max_certifications_per_run'] }
            : {}),
          minimum_days_since_certified: record['minimum_days_since_certified'],
          require_review: record['require_review'],
          allowed_entities: record['allowed_entities'],
          ...(record['expiry_window_days'] !== undefined
            ? { expiry_window_days: record['expiry_window_days'] }
            : {}),
          allow_ontology_drift: record['allow_ontology_drift'],
        });
      } catch (err) {
        throw new RegistryCoreError(
          'AUTO_RECERTIFY_POLICY_STALE',
          err instanceof Error ? err.message : 'Auto-recertify policy snapshot is invalid.',
        );
      }
      if (rule.auto_renew !== true) {
        throw new RegistryCoreError(
          'AUTO_RECERTIFY_POLICY_STALE',
          'Auto-recertify policy snapshot entry does not enable auto_renew.',
        );
      }
      seen.add(policyVersion);
      parsed.push({
        policy_version: policyVersion,
        policy_package_artifact_urn: artifact,
        policy_package_sha256: sha256,
        auto_renew: true,
        ...(rule.max_certifications_per_run !== undefined
          ? { max_certifications_per_run: rule.max_certifications_per_run }
          : {}),
        minimum_days_since_certified: rule.minimum_days_since_certified,
        require_review: rule.require_review,
        allowed_entities: rule.allowed_entities,
        ...(rule.expiry_window_days !== undefined
          ? { expiry_window_days: rule.expiry_window_days }
          : {}),
        allow_ontology_drift: rule.allow_ontology_drift,
        require_human_review_gate: gate,
      });
    }
    return parsed;
  }

  private ruleFromAutoRecertifySnapshot(
    snapshot: import('../ports/registry-service.js').RegistryAutoRecertifyPolicySnapshot,
  ): RecertificationRenewalRule {
    return {
      auto_renew: true,
      ...(snapshot.max_certifications_per_run !== undefined
        ? { max_certifications_per_run: snapshot.max_certifications_per_run }
        : {}),
      minimum_days_since_certified: snapshot.minimum_days_since_certified,
      require_review: snapshot.require_review,
      allowed_entities: snapshot.allowed_entities,
      ...(snapshot.expiry_window_days !== undefined
        ? { expiry_window_days: snapshot.expiry_window_days }
        : {}),
      allow_ontology_drift: snapshot.allow_ontology_drift,
    };
  }

  private async verifyAutoRecertifyPolicySnapshot(node: GraphNode): Promise<{
    window_key: string;
    policy_snapshot_sha256: string;
    policies: Map<
      string,
      {
        snapshot: import('../ports/registry-service.js').RegistryAutoRecertifyPolicySnapshot;
        rule: RecertificationRenewalRule;
        gates: import('../ports/registry-service.js').RegistryPolicyPackageGates;
      }
    >;
  }> {
    const windowKey = stringOrUndefined(node.properties['window_key']);
    const snapshotSha = stringOrUndefined(node.properties['renewal_policy_snapshot_sha256']);
    const raw = node.properties['renewal_policies'];
    if (
      !windowKey ||
      !isRecertificationRenewalWindowKey(windowKey) ||
      !snapshotSha ||
      !/^[0-9a-f]{64}$/.test(snapshotSha) ||
      !Array.isArray(raw)
    ) {
      throw new RegistryCoreError(
        'AUTO_RECERTIFY_POLICY_STALE',
        'Auto-recertify job policy snapshot is missing or malformed.',
      );
    }
    const computedSnapshotSha = sha256Hex(Buffer.from(canonicalJsonString(raw), 'utf8'));
    if (computedSnapshotSha !== snapshotSha) {
      throw new RegistryCoreError(
        'AUTO_RECERTIFY_POLICY_STALE',
        'Auto-recertify job policy snapshot digest does not match its contents.',
      );
    }
    const snapshots = this.parseAutoRecertifyPolicySnapshot(raw);
    const policies = new Map<
      string,
      {
        snapshot: import('../ports/registry-service.js').RegistryAutoRecertifyPolicySnapshot;
        rule: RecertificationRenewalRule;
        gates: import('../ports/registry-service.js').RegistryPolicyPackageGates;
      }
    >();
    for (const snapshot of snapshots) {
      let current: import('../ports/registry-service.js').RegistryPolicyPackageDetails | null;
      try {
        current = await this.getPolicyPackage({ policy_version: snapshot.policy_version });
      } catch {
        current = null;
      }
      if (
        !current ||
        current.gates === null ||
        current.sha256 !== snapshot.policy_package_sha256 ||
        current.artifact_urn !== snapshot.policy_package_artifact_urn ||
        !current.recertification_renewal ||
        current.recertification_renewal.auto_renew !== true
      ) {
        throw new RegistryCoreError(
          'AUTO_RECERTIFY_POLICY_STALE',
          `Auto-recertify policy snapshot for ${snapshot.policy_version} no longer matches a verified policy package.`,
        );
      }
      const expectedRule = this.ruleFromAutoRecertifySnapshot(snapshot);
      if (
        canonicalJsonString(current.recertification_renewal) !==
          canonicalJsonString(expectedRule) ||
        current.gates.require_human_review !== snapshot.require_human_review_gate
      ) {
        throw new RegistryCoreError(
          'AUTO_RECERTIFY_POLICY_STALE',
          `Auto-recertify policy snapshot for ${snapshot.policy_version} no longer matches verified renewal metadata.`,
        );
      }
      policies.set(snapshot.policy_version, {
        snapshot,
        rule: expectedRule,
        gates: current.gates,
      });
    }
    return { window_key: windowKey, policy_snapshot_sha256: snapshotSha, policies };
  }

  private async selectAutoRecertifyJobCandidates(input: {
    node: GraphNode;
    limit: number;
    allowedNamespaces: Set<string> | null;
  }): Promise<{
    candidates: AutoRecertifyJobCandidate[];
    window_key: string;
    policy_snapshot_sha256: string;
  }> {
    const verified = await this.verifyAutoRecertifyPolicySnapshot(input.node);
    let currentByKindPromise: Promise<
      Map<
        import('../ports/registry-service.js').OntologyCurrentKind,
        import('../ports/registry-service.js').RegistryOntologyCurrentStatus
      >
    > | null = null;
    const currentByKind = () => {
      currentByKindPromise ??= this.currentOntologyStatusByKind();
      return currentByKindPromise;
    };
    const ontologyKindCache = new Map<string, 'skill_area' | 'registry_shape' | null>();
    const resolveOntologyKind = async (
      ontologyVersion: string,
    ): Promise<'skill_area' | 'registry_shape' | null> => {
      if (ontologyKindCache.has(ontologyVersion)) {
        return ontologyKindCache.get(ontologyVersion) ?? null;
      }
      let kind: 'skill_area' | 'registry_shape' | null = null;
      try {
        const pkg = await this.getOntologyPackage({ ontology_version: ontologyVersion });
        kind = pkg?.ontology_kind ?? null;
      } catch {
        kind = null;
      }
      ontologyKindCache.set(ontologyVersion, kind);
      return kind;
    };
    const namespaceByRootUrn = new Map<string, string>();
    const now = new Date();
    const nowMs = now.getTime();
    const eligible: Array<{
      candidate: AutoRecertifyJobCandidate;
      policy: import('../ports/registry-service.js').RegistryAutoRecertifyPolicySnapshot;
      expiryMs: number;
      certifiedAtMs: number;
    }> = [];
    const scanned: Array<{ entityType: 'SKILL_VERSION' | 'AGENT_VERSION'; node: GraphNode }> = [];
    for (const entityType of ['SKILL_VERSION', 'AGENT_VERSION'] as const) {
      for (const node of await this.deps.graph.listNodesByType(entityType)) {
        scanned.push({ entityType, node });
      }
    }
    for (const { entityType, node } of scanned) {
      if (lifecycleStatus(node.properties) !== 'certified') continue;
      const properties = node.properties;
      const policyVersion =
        stringOrUndefined(properties['certification_policy_version']) ??
        stringOrUndefined(properties['policy_version']);
      if (!policyVersion) continue;
      const policy = verified.policies.get(policyVersion);
      if (!policy) continue;
      const entityKind: 'skill' | 'agent' =
        entityType === 'SKILL_VERSION' ? 'skill' : 'agent';
      if (!policy.snapshot.allowed_entities.includes(entityKind)) continue;

      const logicalKey =
        (entityType === 'SKILL_VERSION'
          ? stringOrUndefined(properties['skill_key'])
          : stringOrUndefined(properties['agent_key'])) ??
        extractLogicalKeyFromPublicationUrn(node.urn);
      if (!logicalKey) continue;

      if (input.allowedNamespaces) {
        const rootUrn = entityType === 'SKILL_VERSION' ? skillUrn(logicalKey) : agentUrn(logicalKey);
        let namespace = namespaceByRootUrn.get(rootUrn);
        if (namespace === undefined) {
          const root = await this.deps.graph.getNode(rootUrn);
          namespace = root ? effectiveNamespaceId(root.properties) : '';
          namespaceByRootUrn.set(rootUrn, namespace);
        }
        if (!namespace || !input.allowedNamespaces.has(namespace)) continue;
      }

      const certifiedAtRaw = stringOrUndefined(properties['certified_at']);
      const certifiedAtMs = certifiedAtRaw ? Date.parse(certifiedAtRaw) : Number.NaN;
      if (!Number.isFinite(certifiedAtMs)) continue;
      if (
        nowMs - certifiedAtMs <
        policy.snapshot.minimum_days_since_certified * RECERTIFICATION_RENEWAL_DAY_MS
      ) {
        continue;
      }

      const requireReview =
        policy.snapshot.require_review ||
        policy.snapshot.require_human_review_gate ||
        policy.gates.require_human_review;
      if (requireReview && properties['review_status'] !== 'approved') continue;

      const expiresRaw = stringOrUndefined(properties['certification_expires_at']);
      const expiresMs = expiresRaw ? Date.parse(expiresRaw) : Number.NaN;
      if (policy.snapshot.expiry_window_days !== undefined) {
        if (
          !Number.isFinite(expiresMs) ||
          expiresMs >
            nowMs +
              policy.snapshot.expiry_window_days * RECERTIFICATION_RENEWAL_DAY_MS
        ) {
          continue;
        }
      } else {
        const freshness = computeFreshness(freshnessInputFromProperties(properties), now);
        if (!freshness) continue;
        const revalidationStatus = stringOrUndefined(properties['revalidation_status']);
        const due =
          freshness.certification_expired ||
          freshness.freshness === 'stale' ||
          revalidationStatus === 'failed';
        const approaching = freshness.freshness === 'aging';
        if (!due && !approaching) continue;
      }

      const boundOntologyVersion =
        stringOrUndefined(properties['certification_ontology_version']) ??
        stringOrUndefined(properties['ontology_version']) ??
        null;
      if (!policy.snapshot.allow_ontology_drift && boundOntologyVersion) {
        const kind = await resolveOntologyKind(boundOntologyVersion);
        if (!kind) continue;
        const statuses = await currentByKind();
        const status = statuses.get(kind);
        if (
          status?.status === 'declared' &&
          status.current_ontology?.ontology_version &&
          status.current_ontology.ontology_version !== boundOntologyVersion
        ) {
          continue;
        }
      }

      eligible.push({
        candidate: {
          publication_urn: node.urn,
          entity_type: entityType,
          logical_key: logicalKey,
          version: getVersionNumber(properties),
          lifecycle_status: 'certified',
          auto_recertify: {
            window_key: verified.window_key,
            policy_version: policy.snapshot.policy_version,
            policy_package_artifact_urn: policy.snapshot.policy_package_artifact_urn,
            policy_package_sha256: policy.snapshot.policy_package_sha256,
            policy_snapshot_sha256: verified.policy_snapshot_sha256,
            bound_ontology_version: boundOntologyVersion,
          },
        },
        policy: policy.snapshot,
        expiryMs: Number.isFinite(expiresMs) ? expiresMs : Number.MAX_SAFE_INTEGER,
        certifiedAtMs,
      });
    }
    eligible.sort(
      (left, right) =>
        left.expiryMs - right.expiryMs ||
        left.certifiedAtMs - right.certifiedAtMs ||
        compareLogicalKeys(left.candidate.publication_urn, right.candidate.publication_urn),
    );
    const remainingByPolicy = new Map<string, number>();
    const candidates: AutoRecertifyJobCandidate[] = [];
    for (const entry of eligible) {
      if (candidates.length >= input.limit) break;
      const policyVersion = entry.policy.policy_version;
      const cap = entry.policy.max_certifications_per_run ?? input.limit;
      const used = remainingByPolicy.get(policyVersion) ?? 0;
      if (used >= cap) continue;
      remainingByPolicy.set(policyVersion, used + 1);
      candidates.push(entry.candidate);
    }
    return {
      candidates,
      window_key: verified.window_key,
      policy_snapshot_sha256: verified.policy_snapshot_sha256,
    };
  }

  async executeRevalidationJob(input: {
    job_id: string;
    author: string;
    authority?: import('../ports/registry-service.js').RegistryRevalidationJobAuthority;
  }): Promise<import('../ports/registry-service.js').RegistryRevalidationJobSummary> {
    const urn = revalidationJobUrn(input.job_id);
    let node = await this.deps.graph.getNode(urn);
    if (!node || node.entity_type !== 'REVALIDATION_JOB') {
      throw new RegistryCoreError('REVALIDATION_JOB_NOT_FOUND', 'Revalidation job not found.');
    }
    const status = stringOrUndefined(node.properties['status']) ?? 'planned';
    if (status === 'completed') {
      // Idempotent replay: the recorded run is the evidence.
      return { urn: node.urn, properties: node.properties };
    }
    if (status !== 'planned') {
      throw new RegistryCoreError(
        'REVALIDATION_JOB_EXECUTE_CONFLICT',
        `Revalidation job cannot execute from status ${status}.`,
      );
    }
    const mode = normalizeRevalidationJobMode(
      stringOrUndefined(node.properties['mode']) as
        | import('../ports/registry-service.js').RegistryRevalidationJobMode
        | undefined,
    );
    const scope = normalizeRevalidationJobScope(
      stringOrUndefined(node.properties['scope']),
    );
    const revisioned =
      typeof node.properties['revision'] === 'number' &&
      Number.isSafeInteger(node.properties['revision']) &&
      node.properties['revision'] >= 0;
    if ((scope === 'ontology_impact' || scope === 'auto_recertify') && !revisioned) {
      throw new RegistryCoreError(
        'REVALIDATION_JOB_EXECUTE_CONFLICT',
        'Automatic revalidation jobs require a revisioned job record.',
      );
    }
    const ontologyTarget = normalizeRevalidationJobOntologyTarget({
      scope,
      ontology_kind: node.properties['ontology_kind'],
      base_ontology_version: node.properties['base_ontology_version'],
    });
    const origin = stringOrUndefined(node.properties['origin']);
    const automaticOrigin = origin === 'ontology_current_declaration';
    const autoRecertifyOrigin = origin === 'auto_recertify';
    if (autoRecertifyOrigin || scope === 'auto_recertify') {
      if (!autoRecertifyOrigin) {
        throw new RegistryCoreError(
          'REVALIDATION_JOB_EXECUTE_CONFLICT',
          'Auto-recertify scope requires an auto_recertify origin.',
        );
      }
      if (input.authority?.namespace_enforcement && !input.authority.all_namespaces) {
        throw new RegistryCoreError(
          'REVALIDATION_JOB_NAMESPACE_FORBIDDEN',
          'Automatic recertification jobs require global namespace authority.',
        );
      }
      if (scope !== 'auto_recertify' || mode !== 'recertify') {
        throw new RegistryCoreError(
          'REVALIDATION_JOB_EXECUTE_CONFLICT',
          'Automatic recertification jobs must be recertify auto_recertify jobs.',
        );
      }
    } else if (automaticOrigin) {
      if (input.authority?.namespace_enforcement && !input.authority.all_namespaces) {
        throw new RegistryCoreError(
          'REVALIDATION_JOB_NAMESPACE_FORBIDDEN',
          'Automatic ontology-impact jobs require global namespace authority.',
        );
      }
      if (scope !== 'ontology_impact' || mode !== 'revalidate') {
        throw new RegistryCoreError(
          'REVALIDATION_JOB_EXECUTE_CONFLICT',
          'Automatic ontology-impact jobs must be revalidate ontology-impact jobs.',
        );
      }
      await this.assertAutomaticJobSourceCurrent(node);
    }
    const actor = input.authority?.actor ?? input.author;
    const claimedAt = nowIso();
    // Durable claim BEFORE any per-version side effects so concurrent execute
    // requests cannot both renew/recertify the same candidates.
    const claimRevision = node.properties['revision'];
    if (typeof claimRevision === 'number' && Number.isSafeInteger(claimRevision) && claimRevision >= 0) {
      const claimed = await this.deps.graph.updateNodeIfRevision(
        {
          urn: node.urn,
          entity_type: node.entity_type,
          properties: {
            ...node.properties,
            status: 'running',
            execution_started_at: claimedAt,
            revision: claimRevision + 1,
          },
        },
        claimRevision,
      );
      if (!claimed.updated) {
        const latest = claimed.node ?? (await this.deps.graph.getNode(urn));
        if (latest && stringOrUndefined(latest.properties['status']) === 'completed') {
          return { urn: latest.urn, properties: latest.properties };
        }
        throw new RegistryCoreError(
          'REVALIDATION_JOB_EXECUTE_CONFLICT',
          'Revalidation job is already executing.',
        );
      }
      node =
        claimed.node ?? {
          urn: node.urn,
          entity_type: node.entity_type,
          properties: {
            ...node.properties,
            status: 'running',
            execution_started_at: claimedAt,
            revision: claimRevision + 1,
          },
        };
    } else {
      // Legacy planned jobs predate the revisioned claim. Use an atomic claim
      // node so only one executor can run them.
      const claim = await this.deps.graph.insertNodeIfAbsent({
        urn: `${urn}:claim`,
        entity_type: 'REVALIDATION_JOB_CLAIM',
        properties: {
          job_id: input.job_id,
          job_urn: urn,
          claimed_at: claimedAt,
          claimed_by: actor,
        },
      });
      if (!claim.created) {
        const latest = await this.deps.graph.getNode(urn);
        if (latest && stringOrUndefined(latest.properties['status']) === 'completed') {
          return { urn: latest.urn, properties: latest.properties };
        }
        throw new RegistryCoreError(
          'REVALIDATION_JOB_EXECUTE_CONFLICT',
          'Revalidation job is already executing.',
        );
      }
      node = {
        urn: node.urn,
        entity_type: node.entity_type,
        properties: {
          ...node.properties,
          status: 'running',
          execution_started_at: claimedAt,
        },
      };
      await this.deps.graph.upsertNode(node);
    }
    try {
      return await this.runClaimedRevalidationJob({
        urn,
        node,
        job_id: input.job_id,
        author: input.author,
        ...(input.authority ? { authority: input.authority } : {}),
        mode,
        scope,
        ontologyTarget,
        actor,
        automaticOrigin,
        autoRecertifyOrigin,
      });
    } catch (err) {
      await this.releaseRevalidationJobClaimAfterFailure(node);
      throw err;
    }
  }

  private async runClaimedRevalidationJob(input: {
    urn: string;
    node: GraphNode;
    job_id: string;
    author: string;
    authority?: import('../ports/registry-service.js').RegistryRevalidationJobAuthority;
    mode: import('../ports/registry-service.js').RegistryRevalidationJobMode;
    scope: import('../ports/registry-service.js').RegistryRevalidationJobScope;
    ontologyTarget: {
      ontology_kind?: import('../ports/registry-service.js').OntologyCurrentKind;
      base_ontology_version?: string;
    };
    actor: string;
    automaticOrigin: boolean;
    autoRecertifyOrigin: boolean;
  }): Promise<import('../ports/registry-service.js').RegistryRevalidationJobSummary> {
    const {
      urn,
      node,
      mode,
      scope,
      ontologyTarget,
      actor,
      automaticOrigin,
      autoRecertifyOrigin,
    } = input;
    const entityType =
      (stringOrUndefined(node.properties['entity_type']) as 'skill' | 'agent' | 'all' | undefined) ?? 'all';
    const limit = clampRevalidationLimit(
      typeof node.properties['limit'] === 'number' ? (node.properties['limit'] as number) : undefined,
    );
    const allowedNamespaces = input.authority?.namespace_enforcement
      ? new Set(input.authority.allowed_namespaces)
      : null;

    // Candidates are recomputed at execution time. Select authorized and
    // mode-eligible candidates BEFORE applying the job limit so non-certified
    // or unauthorized rows can never starve renewable certified candidates.
    let ontologySelection: {
      candidates: OntologyImpactJobCandidate[];
      snapshot: { declaration_sha256: string | null; ontology_version: string | null };
    } | null = null;
    let autoRecertifySelection: {
      candidates: AutoRecertifyJobCandidate[];
      window_key: string;
      policy_snapshot_sha256: string;
    } | null = null;
    let candidates: RevalidationJobCandidate[];
    if (scope === 'auto_recertify') {
      if (!autoRecertifyOrigin) {
        throw new RegistryCoreError(
          'REVALIDATION_JOB_EXECUTE_CONFLICT',
          'Auto-recertify scope requires an auto_recertify origin.',
        );
      }
      autoRecertifySelection = await this.selectAutoRecertifyJobCandidates({
        node,
        limit,
        allowedNamespaces,
      });
      candidates = autoRecertifySelection.candidates;
    } else if (scope === 'ontology_impact') {
      ontologySelection = await this.selectOntologyImpactJobCandidates({
        ontology_kind: ontologyTarget.ontology_kind!,
        ...(ontologyTarget.base_ontology_version !== undefined
          ? { base_ontology_version: ontologyTarget.base_ontology_version }
          : {}),
        entity_type: entityType,
        limit,
        mode,
        allowedNamespaces,
      });
      candidates = ontologySelection.candidates;
      if (automaticOrigin) {
        const expectedDeclarationSha256 = stringOrUndefined(
          node.properties['source_declaration_sha256'],
        );
        if (
          !expectedDeclarationSha256 ||
          ontologySelection.snapshot.declaration_sha256 !== expectedDeclarationSha256
        ) {
          throw new RegistryCoreError(
            'ONTOLOGY_IMPACT_SOURCE_DECLARATION_STALE',
            'Automatic ontology-impact job source declaration changed during execution.',
          );
        }
      }
    } else {
      const queue = await this.getRecertificationQueue({
        state: scope,
        entity_type: entityType,
      });
      const namespaceByRootUrn = new Map<string, string>();
      candidates = [];
      for (const item of queue.items) {
        if (candidates.length >= limit) break;
        if (allowedNamespaces) {
          const rootUrn = item.entity_type === 'SKILL_VERSION'
            ? skillUrn(item.logical_key)
            : agentUrn(item.logical_key);
          let namespace = namespaceByRootUrn.get(rootUrn);
          if (namespace === undefined) {
            const root = await this.deps.graph.getNode(rootUrn);
            namespace = root ? effectiveNamespaceId(root.properties) : '';
            namespaceByRootUrn.set(rootUrn, namespace);
          }
          if (!namespace || !allowedNamespaces.has(namespace)) continue;
        }
        // Automatic recertification only renews currently certified snapshots;
        // deprecated/other rows stay eligible for manual recertify or the
        // non-destructive revalidate job mode.
        if (mode === 'recertify' && item.lifecycle_status !== 'certified') continue;
        candidates.push({
          publication_urn: item.publication_urn,
          entity_type: item.entity_type,
          logical_key: item.logical_key,
          version: item.version,
          lifecycle_status: item.lifecycle_status,
        });
      }
    }
    const jobNote = `${mode === 'recertify' ? 'recertification' : 'revalidation'} job ${input.job_id}${
      autoRecertifySelection
        ? ` (auto_recertify window ${autoRecertifySelection.window_key})`
        : ''
    }`;

    const results: Array<Record<string, unknown>> = [];
    for (const item of candidates) {
      try {
        // Ontology-impact and automatic recertification pin the version's
        // exact existing bound certification ontology and policy so evidence
        // fingerprints are preserved (rather than dropped on a policy without
        // a required-ontology gate); policy gates still reject a mismatch.
        const governancePin = item.ontology_impact
          ? { governance: { ontology_version: item.ontology_impact.bound_ontology_version } }
          : item.auto_recertify
            ? {
                governance: {
                  policy_version: item.auto_recertify.policy_version,
                  ...(item.auto_recertify.bound_ontology_version
                    ? { ontology_version: item.auto_recertify.bound_ontology_version }
                    : {}),
                },
              }
            : {};
        const operationContext = item.auto_recertify
          ? {
              auto_recertify_job: {
                job_id: input.job_id,
                window_key: item.auto_recertify.window_key,
                policy_version: item.auto_recertify.policy_version,
                policy_snapshot_sha256: item.auto_recertify.policy_snapshot_sha256,
              },
            }
          : {};
        const outcome =
          mode === 'recertify'
            ? item.entity_type === 'SKILL_VERSION'
              ? await this.recertifySkillVersion({
                  skill_key: item.logical_key,
                  version: item.version,
                  author: actor,
                  note: jobNote,
                  ...governancePin,
                  ...operationContext,
                })
              : await this.recertifyAgentVersion({
                  agent_key: item.logical_key,
                  version: item.version,
                  author: actor,
                  note: jobNote,
                  ...governancePin,
                  ...operationContext,
                })
            : item.entity_type === 'SKILL_VERSION'
              ? await this.revalidateSkillVersion({
                  skill_key: item.logical_key,
                  version: item.version,
                  author: actor,
                  note: jobNote,
                })
              : await this.revalidateAgentVersion({
                  agent_key: item.logical_key,
                  version: item.version,
                  author: actor,
                  note: jobNote,
                });
        const versionProperties =
          item.entity_type === 'SKILL_VERSION'
            ? (outcome.result as RegistrySkillVersionDetails).skill_version.properties
            : (outcome.result as RegistryAgentVersionDetails).agent_version.properties;
        results.push({
          publication_urn: item.publication_urn,
          entity_type: item.entity_type,
          logical_key: item.logical_key,
          version: item.version,
          outcome: versionProperties['revalidation_status'] === 'failed' ? 'failed' : 'passed',
          ...(Array.isArray(versionProperties['revalidation_failures'])
            ? { failures: versionProperties['revalidation_failures'] }
            : {}),
          ...(item.ontology_impact
            ? {
                assessment: item.ontology_impact.assessment,
                bound_ontology_version: item.ontology_impact.bound_ontology_version,
                drift_changes_sha256: item.ontology_impact.drift_changes_sha256,
              }
            : {}),
          ...(item.auto_recertify
            ? {
                origin: 'auto_recertify',
                window_key: item.auto_recertify.window_key,
                policy_version: item.auto_recertify.policy_version,
                policy_package_sha256: item.auto_recertify.policy_package_sha256,
                policy_snapshot_sha256: item.auto_recertify.policy_snapshot_sha256,
              }
            : {}),
        });
      } catch (err) {
        results.push({
          publication_urn: item.publication_urn,
          entity_type: item.entity_type,
          logical_key: item.logical_key,
          version: item.version,
          outcome: 'skipped',
          error: err instanceof Error ? err.message : String(err),
          ...(err instanceof RegistryCoreError ? { error_code: err.code } : {}),
          ...(item.ontology_impact
            ? {
                assessment: item.ontology_impact.assessment,
                bound_ontology_version: item.ontology_impact.bound_ontology_version,
                drift_changes_sha256: item.ontology_impact.drift_changes_sha256,
              }
            : {}),
          ...(item.auto_recertify
            ? {
                origin: 'auto_recertify',
                window_key: item.auto_recertify.window_key,
                policy_version: item.auto_recertify.policy_version,
                policy_package_sha256: item.auto_recertify.policy_package_sha256,
                policy_snapshot_sha256: item.auto_recertify.policy_snapshot_sha256,
              }
            : {}),
        });
      }
    }

    const executedAt = nowIso();
    const artifactPayload = {
      job_id: input.job_id,
      mode,
      scope,
      entity_type: entityType,
      limit,
      ...(autoRecertifySelection
        ? {
            origin: 'auto_recertify',
            window_key: autoRecertifySelection.window_key,
            renewal_policy_snapshot_sha256: autoRecertifySelection.policy_snapshot_sha256,
          }
        : {}),
      ...(scope === 'ontology_impact'
        ? {
            ontology_kind: ontologyTarget.ontology_kind,
            base_ontology_version: ontologyTarget.base_ontology_version ?? null,
            current_ontology_declaration_sha256:
              ontologySelection?.snapshot.declaration_sha256 ?? null,
            current_ontology_version: ontologySelection?.snapshot.ontology_version ?? null,
          }
        : {}),
      executed_at: executedAt,
      executed_by: actor,
      results,
    };
    const artifact = await this.deps.cas.put({
      bytes: Buffer.from(`${canonicalJsonString(artifactPayload)}\n`, 'utf8'),
      media_type: 'application/json',
      original_path: `revalidation-jobs/${sanitizePathSegment(input.job_id)}.json`,
    });
    const countOf = (outcome: string) => results.filter((entry) => entry['outcome'] === outcome).length;
    const properties = {
      ...node.properties,
      status: 'completed',
      // The version nodes are freshly re-read at execution time, but report
      // selection + inputs as they were pinned on the job.
      executed_at: executedAt,
      executed_by: actor,
      execution_mode: mode,
      candidate_count: results.length,
      passed_count: countOf('passed'),
      failed_count: countOf('failed'),
      skipped_count: countOf('skipped'),
      results_sha256: artifact.sha256,
      results_artifact_urn: artifactUrn(artifact.sha256),
      ...(scope === 'ontology_impact'
        ? {
            current_ontology_declaration_sha256:
              ontologySelection?.snapshot.declaration_sha256 ?? null,
            current_ontology_version: ontologySelection?.snapshot.ontology_version ?? null,
          }
        : {}),
    };
    await this.deps.graph.upsertNode({ urn, entity_type: 'REVALIDATION_JOB', properties });
    return { urn, properties };
  }

  private async selectOntologyImpactJobCandidates(input: {
    ontology_kind: import('../ports/registry-service.js').OntologyCurrentKind;
    base_ontology_version?: string;
    entity_type: 'skill' | 'agent' | 'all';
    limit: number;
    mode: import('../ports/registry-service.js').RegistryRevalidationJobMode;
    allowedNamespaces: Set<string> | null;
  }): Promise<{
    candidates: OntologyImpactJobCandidate[];
    snapshot: { declaration_sha256: string | null; ontology_version: string | null };
  }> {
    const pageSize = 200;
    const candidates: OntologyImpactJobCandidate[] = [];
    const selectedUrns = new Set<string>();
    const pages: Array<{ offset: number; fingerprint: string }> = [];
    const namespaceByRootUrn = new Map<string, string>();
    let snapshot: { declaration_sha256: string | null; ontology_version: string | null } | null = null;
    let total: number | null = null;
    let offset = 0;
    const query = (pageOffset: number) => ({
      ontology_kind: input.ontology_kind,
      lifecycle: 'certified' as const,
      entity_type: input.entity_type,
      ...(input.base_ontology_version !== undefined
        ? { base_ontology_version: input.base_ontology_version }
        : {}),
      ...(input.allowedNamespaces
        ? { authorized_namespaces: [...input.allowedNamespaces] }
        : {}),
      limit: pageSize,
      offset: pageOffset,
    });
    const impactFingerprint = (impact: RegistryOntologyRecertificationImpact) =>
      canonicalJsonString({
        offset: impact.offset,
        total: impact.total,
        items: impact.items,
      });
    const sameSnapshot = (
      left: { declaration_sha256: string | null; ontology_version: string | null },
      right: { declaration_sha256: string | null; ontology_version: string | null },
    ) =>
      left.declaration_sha256 === right.declaration_sha256 &&
      left.ontology_version === right.ontology_version;
    const changeError = () =>
      new RegistryCoreError(
        'ONTOLOGY_IMPACT_NOT_EVALUATED',
        'Ontology impact changed during job candidate selection; retry.',
      );
    while (candidates.length < input.limit && (total === null || offset < total)) {
      const impact = await this.getOntologyRecertificationImpact(query(offset));
      if (!impact.evaluated) {
        throw new RegistryCoreError(
          'ONTOLOGY_IMPACT_NOT_EVALUATED',
          `Ontology impact could not be evaluated: ${impact.current.reason ?? impact.current.status}.`,
        );
      }
      const pageSnapshot = {
        declaration_sha256: impact.current.declaration_sha256,
        ontology_version: impact.current.ontology_package?.ontology_version ?? null,
      };
      if (snapshot === null) {
        snapshot = pageSnapshot;
        total = impact.total;
      } else if (!sameSnapshot(snapshot, pageSnapshot) || total !== impact.total) {
        throw changeError();
      }
      pages.push({ offset, fingerprint: impactFingerprint(impact) });
      for (const item of impact.items) {
        if (candidates.length >= input.limit) break;
        // Only exact drift findings are targeted; unreadable/mismatched
        // evidence is never guessed into a renewal.
        if (item.assessment !== 'drift_detected') continue;
        if (input.mode === 'recertify' && item.lifecycle_status !== 'certified') continue;
        if (input.allowedNamespaces) {
          const rootUrn = item.entity_type === 'SKILL_VERSION'
            ? skillUrn(item.logical_key)
            : agentUrn(item.logical_key);
          let namespace = namespaceByRootUrn.get(rootUrn);
          if (namespace === undefined) {
            const root = await this.deps.graph.getNode(rootUrn);
            namespace = root ? effectiveNamespaceId(root.properties) : '';
            namespaceByRootUrn.set(rootUrn, namespace);
          }
          if (!namespace || !input.allowedNamespaces.has(namespace)) continue;
        }
        if (selectedUrns.has(item.publication_urn)) throw changeError();
        selectedUrns.add(item.publication_urn);
        candidates.push({
          publication_urn: item.publication_urn,
          entity_type: item.entity_type,
          logical_key: item.logical_key,
          version: item.version,
          lifecycle_status: item.lifecycle_status,
          ontology_impact: {
            assessment: 'drift_detected',
            bound_ontology_version: item.bound_ontology_version,
            drift_changes_sha256: item.drift_ref?.changes_sha256 ?? null,
          },
        });
      }
      if (impact.items.length === 0) break;
      offset += pageSize;
    }
    // Re-fetch every page that contributed to selection and require its
    // ordered item content and snapshot to be unchanged; this detects a
    // same-total impact-set change that offset paging alone would miss.
    if (pages.length > 1) {
      for (const page of pages) {
        const verify = await this.getOntologyRecertificationImpact(query(page.offset));
        if (!verify.evaluated) {
          throw new RegistryCoreError(
            'ONTOLOGY_IMPACT_NOT_EVALUATED',
            `Ontology impact could not be evaluated: ${verify.current.reason ?? verify.current.status}.`,
          );
        }
        const verifySnapshot = {
          declaration_sha256: verify.current.declaration_sha256,
          ontology_version: verify.current.ontology_package?.ontology_version ?? null,
        };
        if (
          !snapshot ||
          !sameSnapshot(snapshot, verifySnapshot) ||
          total !== verify.total ||
          impactFingerprint(verify) !== page.fingerprint
        ) {
          throw changeError();
        }
      }
    }
    return {
      candidates,
      snapshot: snapshot ?? { declaration_sha256: null, ontology_version: null },
    };
  }

  private async assertAutomaticJobSourceCurrent(node: GraphNode): Promise<void> {
    const ontologyKind = node.properties['ontology_kind'];
    const sourceDeclarationSha256 = stringOrUndefined(
      node.properties['source_declaration_sha256'],
    );
    if (
      (ontologyKind !== 'skill_area' && ontologyKind !== 'registry_shape') ||
      !sourceDeclarationSha256
    ) {
      throw new RegistryCoreError(
        'ONTOLOGY_IMPACT_SOURCE_DECLARATION_STALE',
        'Automatic ontology-impact job has no verifiable source declaration.',
      );
    }
    const current = await this.ontologyCurrent.get(ontologyKind);
    if (current.status === 'invalid') {
      throw new RegistryCoreError(
        'ONTOLOGY_CURRENT_INVALID',
        current.reason ?? 'Current ontology declaration posture is invalid.',
      );
    }
    if (
      current.status !== 'declared' ||
      current.current_declaration?.declaration_sha256 !== sourceDeclarationSha256
    ) {
      throw new RegistryCoreError(
        'ONTOLOGY_IMPACT_SOURCE_DECLARATION_STALE',
        'Automatic ontology-impact job source declaration is no longer the current head.',
      );
    }
  }

  private async releaseRevalidationJobClaimAfterFailure(node: GraphNode): Promise<void> {
    const revision = node.properties['revision'];
    if (typeof revision !== 'number' || !Number.isSafeInteger(revision) || revision < 0) {
      // Legacy non-revisioned jobs use a one-way claim node; there is no
      // revision to release.
      return;
    }
    try {
      await this.releaseRevalidationJobClaim(node);
    } catch {
      // Preserve the original execution failure; a concurrent state change
      // may already have moved the job on.
    }
  }

  private async releaseRevalidationJobClaim(node: GraphNode): Promise<void> {
    const revision = node.properties['revision'];
    if (typeof revision !== 'number' || !Number.isSafeInteger(revision) || revision < 0) {
      throw new RegistryCoreError(
        'REVALIDATION_JOB_EXECUTE_CONFLICT',
        'Revalidation job claim has no revision to release.',
      );
    }
    const { execution_started_at: _executionStartedAt, ...rest } = node.properties;
    const released = await this.deps.graph.updateNodeIfRevision(
      {
        urn: node.urn,
        entity_type: node.entity_type,
        properties: { ...rest, status: 'planned', revision: revision + 1 },
      },
      revision,
    );
    if (!released.updated) {
      throw new RegistryCoreError(
        'REVALIDATION_JOB_EXECUTE_CONFLICT',
        'Revalidation job state changed while releasing failed execution.',
      );
    }
  }

  private async currentOntologyStatusByKind(): Promise<
    Map<
      import('../ports/registry-service.js').OntologyCurrentKind,
      import('../ports/registry-service.js').RegistryOntologyCurrentStatus
    >
  > {
    const current = await this.ontologyCurrent.list();
    for (const status of current.ontology_current) {
      if (status.status === 'invalid') {
        throw new RegistryCoreError(
          'ONTOLOGY_CURRENT_INVALID',
          status.reason ?? `Current ontology declaration posture for ${status.ontology_kind} is invalid.`,
        );
      }
    }
    return new Map(current.ontology_current.map((status) => [status.ontology_kind, status]));
  }

  private async currentOntologyStatusForKind(
    kind: import('../ports/registry-service.js').OntologyCurrentKind,
  ): Promise<import('../ports/registry-service.js').RegistryOntologyCurrentStatus> {
    const status = await this.ontologyCurrent.get(kind);
    if (status.status === 'invalid') {
      throw new RegistryCoreError(
        'ONTOLOGY_CURRENT_INVALID',
        status.reason ?? `Current ontology declaration posture for ${kind} is invalid.`,
      );
    }
    return status;
  }

  async drainPlannedOntologyImpactJobs(input: {
    author: string;
    authority?: import('../ports/registry-service.js').RegistryRevalidationJobAuthority;
    limit?: number;
  }): Promise<import('../ports/registry-service.js').RegistryOntologyImpactJobDrainResult> {
    if (input.authority?.namespace_enforcement && !input.authority.all_namespaces) {
      throw new RegistryCoreError(
        'REVALIDATION_JOB_NAMESPACE_FORBIDDEN',
        'Ontology-impact drain requires global namespace authority.',
      );
    }
    const requestedLimit = input.limit;
    const maxJobs =
      typeof requestedLimit === 'number' && Number.isFinite(requestedLimit)
        ? Math.min(Math.max(Math.trunc(requestedLimit), 1), 100)
        : 25;
    const jobs: Array<{
      urn: string;
      properties: Record<string, unknown>;
    }> = [];
    let scannedJobs = 0;
    for (let offset = 0; ; ) {
      const page = await this.listRevalidationJobs({
        limit: REVALIDATION_DRAIN_SCAN_PAGE_SIZE,
        offset,
      });
      if (page.jobs.length === 0) break;
      scannedJobs += page.jobs.length;
      if (scannedJobs > MAX_REVALIDATION_DRAIN_SCAN_JOBS) {
        throw new RegistryCoreError(
          'REVALIDATION_JOB_DRAIN_SCAN_LIMIT',
          `Revalidation job scan exceeded the bounded drain limit of ${MAX_REVALIDATION_DRAIN_SCAN_JOBS} records.`,
        );
      }
      for (const job of page.jobs) {
        const properties = job.properties;
        if (
          properties['status'] === 'planned' &&
          properties['scope'] === 'ontology_impact' &&
          properties['mode'] === 'revalidate' &&
          properties['origin'] === 'ontology_current_declaration'
        ) {
          jobs.push(job);
        }
      }
      if (page.jobs.length < REVALIDATION_DRAIN_SCAN_PAGE_SIZE) break;
      offset += page.jobs.length;
    }
    jobs.sort((left, right) =>
      String(left.properties['created_at'] ?? '').localeCompare(
        String(right.properties['created_at'] ?? ''),
      ) || left.urn.localeCompare(right.urn),
    );
    type CurrentStatusByKind = Map<
      import('../ports/registry-service.js').OntologyCurrentKind,
      import('../ports/registry-service.js').RegistryOntologyCurrentStatus
    >;
    const isEligible = (
      job: { properties: Record<string, unknown> },
      currentByKind: CurrentStatusByKind,
    ): boolean => {
      const ontologyKind = job.properties['ontology_kind'];
      if (ontologyKind !== 'skill_area' && ontologyKind !== 'registry_shape') return false;
      const status = currentByKind.get(ontologyKind);
      return (
        status?.status === 'declared' &&
        status.current_declaration?.declaration_sha256 ===
          job.properties['source_declaration_sha256']
      );
    };
    const currentByKind = await this.currentOntologyStatusByKind();
    const eligible = jobs.filter((job) => isEligible(job, currentByKind));
    const attempted = eligible.slice(0, maxJobs);
    const results: import('../ports/registry-service.js').RegistryOntologyImpactJobDrainResultEntry[] =
      [];
    for (const job of attempted) {
      const jobId = String(job.properties['job_id'] ?? '');
      const ontologyKind =
        typeof job.properties['ontology_kind'] === 'string'
          ? (job.properties['ontology_kind'] as string)
          : null;
      const sourceDeclarationSha256 =
        typeof job.properties['source_declaration_sha256'] === 'string'
          ? (job.properties['source_declaration_sha256'] as string)
          : null;
      // Recheck immediately before each execution (only the job's own ontology
      // kind) so a declaration that advances, clears, or becomes invalid
      // mid-drain never executes a stale automatic job against a newer head.
      let currentStatusNow: import('../ports/registry-service.js').RegistryOntologyCurrentStatus;
      try {
        currentStatusNow = await this.currentOntologyStatusForKind(
          job.properties['ontology_kind'] as import('../ports/registry-service.js').OntologyCurrentKind,
        );
      } catch (err) {
        results.push({
          job_id: jobId,
          ontology_kind: ontologyKind,
          source_declaration_sha256: sourceDeclarationSha256,
          outcome: 'failed',
          error_code:
            err instanceof RegistryCoreError ? err.code : 'ONTOLOGY_CURRENT_INVALID',
          error: err instanceof Error ? err.message : String(err),
        });
        continue;
      }
      if (
        currentStatusNow.status !== 'declared' ||
        currentStatusNow.current_declaration?.declaration_sha256 !==
          job.properties['source_declaration_sha256']
      ) {
        results.push({
          job_id: jobId,
          ontology_kind: ontologyKind,
          source_declaration_sha256: sourceDeclarationSha256,
          outcome: 'skipped',
          error_code: 'ONTOLOGY_IMPACT_SOURCE_DECLARATION_STALE',
          error: 'Source declaration is no longer the current head.',
        });
        continue;
      }
      try {
        const summary = await this.executeRevalidationJob({
          job_id: jobId,
          author: input.author,
          ...(input.authority ? { authority: input.authority } : {}),
        });
        results.push({
          job_id: jobId,
          ontology_kind: ontologyKind,
          source_declaration_sha256: sourceDeclarationSha256,
          outcome: 'completed',
          candidate_count:
            typeof summary.properties['candidate_count'] === 'number'
              ? (summary.properties['candidate_count'] as number)
              : 0,
          passed_count:
            typeof summary.properties['passed_count'] === 'number'
              ? (summary.properties['passed_count'] as number)
              : 0,
          failed_count:
            typeof summary.properties['failed_count'] === 'number'
              ? (summary.properties['failed_count'] as number)
              : 0,
          skipped_count:
            typeof summary.properties['skipped_count'] === 'number'
              ? (summary.properties['skipped_count'] as number)
              : 0,
        });
      } catch (err) {
        const errorCode = err instanceof RegistryCoreError ? err.code : undefined;
        if (errorCode === 'ONTOLOGY_IMPACT_NOT_EVALUATED') {
          // A declaration can clear/become invalid in the narrow window
          // between the per-job check and candidate selection. Recheck the
          // source declaration so that race is a benign skip, not a scheduled
          // failure.
          try {
            const statusAfter = await this.currentOntologyStatusForKind(
              job.properties['ontology_kind'] as import('../ports/registry-service.js').OntologyCurrentKind,
            );
            if (
              statusAfter.status !== 'declared' ||
              statusAfter.current_declaration?.declaration_sha256 !==
                job.properties['source_declaration_sha256']
            ) {
              results.push({
                job_id: jobId,
                ontology_kind: ontologyKind,
                source_declaration_sha256: sourceDeclarationSha256,
                outcome: 'skipped',
                error_code: 'ONTOLOGY_IMPACT_SOURCE_DECLARATION_STALE',
                error: err instanceof Error ? err.message : String(err),
              });
              continue;
            }
          } catch (recheckErr) {
            results.push({
              job_id: jobId,
              ontology_kind: ontologyKind,
              source_declaration_sha256: sourceDeclarationSha256,
              outcome: 'failed',
              error_code:
                recheckErr instanceof RegistryCoreError
                  ? recheckErr.code
                  : 'ONTOLOGY_CURRENT_INVALID',
              error: recheckErr instanceof Error ? recheckErr.message : String(recheckErr),
            });
            continue;
          }
        }
        if (
          errorCode === 'REVALIDATION_JOB_EXECUTE_CONFLICT' ||
          errorCode === 'ONTOLOGY_IMPACT_SOURCE_DECLARATION_STALE'
        ) {
          // Concurrent executor / status change or a declaration that moved
          // after the per-job check: deferred, never a scheduled failure.
          results.push({
            job_id: jobId,
            ontology_kind: ontologyKind,
            source_declaration_sha256: sourceDeclarationSha256,
            outcome: 'skipped',
            ...(errorCode ? { error_code: errorCode } : {}),
            error: err instanceof Error ? err.message : String(err),
          });
        } else {
          results.push({
            job_id: jobId,
            ontology_kind: ontologyKind,
            source_declaration_sha256: sourceDeclarationSha256,
            outcome: 'failed',
            error: err instanceof Error ? err.message : String(err),
            ...(errorCode ? { error_code: errorCode } : {}),
          });
        }
      }
    }
    const completedCount = results.filter((entry) => entry.outcome === 'completed').length;
    const skippedCount = results.filter((entry) => entry.outcome === 'skipped').length;
    const failedCount = results.filter((entry) => entry.outcome === 'failed').length;
    return {
      max_jobs: maxJobs,
      planned_auto_count: jobs.length,
      eligible_count: eligible.length,
      stale_skipped_count: jobs.length - eligible.length,
      attempted_count: attempted.length,
      completed_count: completedCount,
      failed_count: failedCount,
      skipped_count: skippedCount,
      deferred_count: eligible.length - attempted.length,
      results,
    };
  }

  async drainPlannedAutoRecertifyJobs(input: {
    author: string;
    authority?: import('../ports/registry-service.js').RegistryRevalidationJobAuthority;
    limit?: number;
  }): Promise<import('../ports/registry-service.js').RegistryAutoRecertifyJobDrainResult> {
    if (input.authority?.namespace_enforcement && !input.authority.all_namespaces) {
      throw new RegistryCoreError(
        'REVALIDATION_JOB_NAMESPACE_FORBIDDEN',
        'Auto-recertify drain requires global namespace authority.',
      );
    }
    const requestedLimit = input.limit;
    const maxJobs =
      typeof requestedLimit === 'number' && Number.isFinite(requestedLimit)
        ? Math.min(Math.max(Math.trunc(requestedLimit), 1), 100)
        : 25;
    const jobs: Array<{ urn: string; properties: Record<string, unknown> }> = [];
    let scannedJobs = 0;
    for (let offset = 0; ; ) {
      const page = await this.listRevalidationJobs({
        limit: REVALIDATION_DRAIN_SCAN_PAGE_SIZE,
        offset,
      });
      if (page.jobs.length === 0) break;
      scannedJobs += page.jobs.length;
      if (scannedJobs > MAX_REVALIDATION_DRAIN_SCAN_JOBS) {
        throw new RegistryCoreError(
          'REVALIDATION_JOB_DRAIN_SCAN_LIMIT',
          `Revalidation job scan exceeded the bounded drain limit of ${MAX_REVALIDATION_DRAIN_SCAN_JOBS} records.`,
        );
      }
      for (const job of page.jobs) {
        const properties = job.properties;
        if (
          properties['status'] === 'planned' &&
          properties['scope'] === 'auto_recertify' &&
          properties['mode'] === 'recertify' &&
          properties['origin'] === 'auto_recertify'
        ) {
          jobs.push(job);
        }
      }
      if (page.jobs.length < REVALIDATION_DRAIN_SCAN_PAGE_SIZE) break;
      offset += page.jobs.length;
    }
    jobs.sort(
      (left, right) =>
        compareLogicalKeys(
          String(left.properties['created_at'] ?? ''),
          String(right.properties['created_at'] ?? ''),
        ) || compareLogicalKeys(left.urn, right.urn),
    );
    const currentWindowKey = new Date().toISOString().slice(0, 10);
    const eligible: Array<{ urn: string; properties: Record<string, unknown> }> = [];
    for (const job of jobs) {
      if (job.properties['window_key'] !== currentWindowKey) continue;
      try {
        await this.verifyAutoRecertifyPolicySnapshot({
          urn: job.urn,
          entity_type: 'REVALIDATION_JOB',
          properties: job.properties,
        });
        eligible.push(job);
      } catch {
        // Stale/malformed policy snapshots or window mismatch are skipped,
        // never executed with weakened assumptions.
      }
    }
    const attempted = eligible.slice(0, maxJobs);
    const results: import('../ports/registry-service.js').RegistryAutoRecertifyJobDrainResultEntry[] = [];
    for (const job of attempted) {
      const jobId = String(job.properties['job_id'] ?? '');
      const windowKey =
        typeof job.properties['window_key'] === 'string'
          ? (job.properties['window_key'] as string)
          : null;
      try {
        const summary = await this.executeRevalidationJob({
          job_id: jobId,
          author: input.author,
          ...(input.authority ? { authority: input.authority } : {}),
        });
        results.push({
          job_id: jobId,
          window_key: windowKey,
          outcome: 'completed',
          candidate_count:
            typeof summary.properties['candidate_count'] === 'number'
              ? (summary.properties['candidate_count'] as number)
              : 0,
          passed_count:
            typeof summary.properties['passed_count'] === 'number'
              ? (summary.properties['passed_count'] as number)
              : 0,
          failed_count:
            typeof summary.properties['failed_count'] === 'number'
              ? (summary.properties['failed_count'] as number)
              : 0,
          skipped_count:
            typeof summary.properties['skipped_count'] === 'number'
              ? (summary.properties['skipped_count'] as number)
              : 0,
        });
      } catch (err) {
        const errorCode = err instanceof RegistryCoreError ? err.code : undefined;
        if (
          errorCode === 'REVALIDATION_JOB_EXECUTE_CONFLICT' ||
          errorCode === 'AUTO_RECERTIFY_POLICY_STALE'
        ) {
          results.push({
            job_id: jobId,
            window_key: windowKey,
            outcome: 'skipped',
            ...(errorCode ? { error_code: errorCode } : {}),
            error: err instanceof Error ? err.message : String(err),
          });
        } else {
          results.push({
            job_id: jobId,
            window_key: windowKey,
            outcome: 'failed',
            error: err instanceof Error ? err.message : String(err),
            ...(errorCode ? { error_code: errorCode } : {}),
          });
        }
      }
    }
    const completedCount = results.filter((entry) => entry.outcome === 'completed').length;
    const skippedCount = results.filter((entry) => entry.outcome === 'skipped').length;
    const failedCount = results.filter((entry) => entry.outcome === 'failed').length;
    return {
      max_jobs: maxJobs,
      planned_auto_count: jobs.length,
      eligible_count: eligible.length,
      stale_skipped_count: jobs.length - eligible.length,
      attempted_count: attempted.length,
      completed_count: completedCount,
      failed_count: failedCount,
      skipped_count: skippedCount,
      deferred_count: eligible.length - attempted.length,
      results,
    };
  }

  async getRevalidationJob(input: {
    job_id: string;
  }): Promise<import('../ports/registry-service.js').RegistryRevalidationJobSummary | null> {
    const node = await this.deps.graph.getNode(revalidationJobUrn(input.job_id));
    if (!node || node.entity_type !== 'REVALIDATION_JOB') return null;
    return { urn: node.urn, properties: node.properties };
  }

  async listRevalidationJobs(input?: {
    limit?: number;
    offset?: number;
  }): Promise<{ jobs: Array<import('../ports/registry-service.js').RegistryRevalidationJobSummary> }> {
    const nodes = await this.deps.graph.listNodesByType('REVALIDATION_JOB', {
      ...(typeof input?.limit === 'number' ? { limit: input.limit } : {}),
      ...(typeof input?.offset === 'number' ? { offset: input.offset } : {}),
    });
    return { jobs: nodes.map((node) => ({ urn: node.urn, properties: node.properties })) };
  }

  // Trust summary for one version (build plan 2.2c): verified_at / revoked /
  // newer_available / expires_at, derived from recorded evidence only.
  // "Trusted" for newer_available means a published or certified sibling
  // snapshot newer than this version — drafts never count.
  async getTrustSummary(input: {
    publication_urn: string;
  }): Promise<import('../ports/registry-service.js').RegistryTrustSummary | null> {
    const node = await this.deps.graph.getNode(input.publication_urn);
    if (!node || (node.entity_type !== 'SKILL_VERSION' && node.entity_type !== 'AGENT_VERSION')) return null;
    const properties = node.properties;
    const revoked =
      properties['revoked'] === true ||
      stringOrUndefined(properties['publication_status']) === 'revoked' ||
      stringOrUndefined(properties['lifecycle_status']) === 'revoked';
    const freshness = computeFreshness(freshnessInputFromProperties(properties));
    const expiresAt = stringOrUndefined(properties['certification_expires_at']) ?? null;
    const version = getVersionNumber(properties);

    let latestTrustedVersion: number | null = null;
    const considerVersion = (candidate: Record<string, unknown>) => {
      const status = lifecycleStatus(candidate);
      const trusted =
        status === 'published' || status === 'certified' || candidate['certified'] === true;
      if (!trusted) return;
      const candidateVersion = getVersionNumber(candidate);
      if (latestTrustedVersion === null || candidateVersion > latestTrustedVersion) {
        latestTrustedVersion = candidateVersion;
      }
    };
    if (node.entity_type === 'SKILL_VERSION') {
      const skillKey = stringOrUndefined(properties['skill_key']);
      if (skillKey) {
        const versions = await this.listSkillVersions({ skill_key: skillKey });
        for (const candidate of versions.versions) considerVersion(candidate.skill_version.properties);
      }
    } else {
      const agentKey = stringOrUndefined(properties['agent_key']);
      if (agentKey) {
        const versions = await this.listAgentVersions({ agent_key: agentKey });
        for (const candidate of versions.versions) considerVersion(candidate.agent_version.properties);
      }
    }

    const usage = await this.getUsageSignal({ publication_urn: node.urn });
    const feedback = await this.getUsageFeedbackSummary({ publication_urn: node.urn, window_days: 30 });
    return {
      publication_urn: node.urn,
      verified_at: freshness?.last_verified_at ?? null,
      revoked,
      newer_available: latestTrustedVersion !== null && latestTrustedVersion > version,
      expires_at: expiresAt,
      latest_trusted_version: latestTrustedVersion,
      load_count: usage?.load_count ?? null,
      last_loaded_at: usage?.last_loaded_at ?? null,
      ...(feedback && feedback.report_count > 0 ? { usage_feedback: feedback } : {}),
    };
  }

  // ---- Usage signals (build plan 3.1) ----

  // Counts and timestamps only: no actor, no principal, no request identity
  // ever lands on a usage node.
  async recordUsageSignal(input: {
    signal: 'load' | 'artifact_fetch' | 'verify' | 'verify_failure';
    publication_urn?: string;
    artifact_sha256?: string;
  }): Promise<void> {
    const target = input.publication_urn
      ? { kind: 'version' as const, id: input.publication_urn }
      : input.artifact_sha256
        ? { kind: 'artifact' as const, id: input.artifact_sha256 }
        : null;
    if (!target) return;
    const urn = usageSignalUrn(target.kind, target.id);
    const existing = await this.deps.graph.getNode(urn);
    const props = existing?.properties ?? {};
    const counter = (key: string) => (typeof props[key] === 'number' && Number.isFinite(props[key]) ? (props[key] as number) : 0);
    const now = nowIso();
    const next: Record<string, unknown> = {
      ...props,
      kind: target.kind,
      ...(target.kind === 'version' ? { publication_urn: target.id } : { artifact_sha256: target.id }),
      updated_at: now,
    };
    if (input.signal === 'load') {
      next['load_count'] = counter('load_count') + 1;
      next['last_loaded_at'] = now;
    } else if (input.signal === 'artifact_fetch') {
      next['artifact_fetch_count'] = counter('artifact_fetch_count') + 1;
      next['last_fetched_at'] = now;
    } else if (input.signal === 'verify') {
      next['verify_count'] = counter('verify_count') + 1;
      next['last_verified_at'] = now;
    } else {
      next['verify_failure_count'] = counter('verify_failure_count') + 1;
      next['last_verify_failed_at'] = now;
    }
    await this.deps.graph.upsertNode({ urn, entity_type: 'USAGE_SIGNAL', properties: next });
  }

  async getUsageSignal(input: {
    publication_urn?: string;
    artifact_sha256?: string;
  }): Promise<import('../ports/registry-service.js').RegistryUsageSignal | null> {
    const target = input.publication_urn
      ? { kind: 'version' as const, id: input.publication_urn }
      : input.artifact_sha256
        ? { kind: 'artifact' as const, id: input.artifact_sha256 }
        : null;
    if (!target) return null;
    const node = await this.deps.graph.getNode(usageSignalUrn(target.kind, target.id));
    if (!node || node.entity_type !== 'USAGE_SIGNAL') return null;
    const props = node.properties;
    const count = (key: string) =>
      typeof props[key] === 'number' && Number.isFinite(props[key]) ? (props[key] as number) : 0;
    const timestamp = (key: string) => stringOrUndefined(props[key]) ?? null;
    return {
      kind: target.kind,
      ...(target.kind === 'version' ? { publication_urn: target.id } : { artifact_sha256: target.id }),
      load_count: count('load_count'),
      artifact_fetch_count: count('artifact_fetch_count'),
      verify_count: count('verify_count'),
      verify_failure_count: count('verify_failure_count'),
      last_loaded_at: timestamp('last_loaded_at'),
      last_fetched_at: timestamp('last_fetched_at'),
      last_verified_at: timestamp('last_verified_at'),
      last_verify_failed_at: timestamp('last_verify_failed_at'),
      updated_at: timestamp('updated_at') ?? '',
    };
  }

  // ---- Consumer usage feedback (advisory reliability evidence) ----

  async recordUsageFeedback(input: {
    actor_type: string;
    actor_ref: string;
    report_id: string;
    publication_urn: string;
    outcome: import('../ports/registry-service.js').RegistryUsageFeedbackOutcome;
    occurred_at: string;
    environment?: import('../ports/registry-service.js').RegistryUsageFeedbackEnvironment;
    invocations?: number;
    failure_code?: import('../ports/registry-service.js').RegistryUsageFeedbackFailureCode;
  }): Promise<CreateResult<import('../ports/registry-service.js').RegistryUsageFeedbackReport>> {
    const reportId = input.report_id.trim();
    if (!/^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/.test(reportId)) {
      throw new RegistryCoreError('USAGE_FEEDBACK_INVALID', 'report_id must be 1-128 characters: letters, digits, dot, underscore, colon, or dash (starting alphanumeric).');
    }
    if (!/^[0-9a-f]{64}$/.test(input.actor_ref)) {
      throw new RegistryCoreError('USAGE_FEEDBACK_INVALID', 'actor_ref must be a pseudonymous SHA-256 reference.');
    }
    const target = await this.deps.graph.getNode(input.publication_urn);
    if (!target || (target.entity_type !== 'SKILL_VERSION' && target.entity_type !== 'AGENT_VERSION')) {
      throw new RegistryCoreError('USAGE_FEEDBACK_PUBLICATION_NOT_FOUND', 'Usage feedback target must be an exact skill/agent version URN.');
    }
    const status = lifecycleStatus(target.properties);
    if (!isFeedbackEligibleStatus(status)) {
      throw new RegistryCoreError('USAGE_FEEDBACK_PUBLICATION_NOT_PUBLISHED', 'Usage feedback may only be recorded for published, certified, deprecated, superseded, revoked, or archived versions.');
    }
    const now = new Date();
    if (!validateFeedbackOccurredAt(input.occurred_at, now)) {
      throw new RegistryCoreError('USAGE_FEEDBACK_INVALID', 'occurred_at must be a valid timestamp no more than five minutes in the future.');
    }
    const environment = input.environment ?? 'other';
    if (!['production', 'staging', 'development', 'other'].includes(environment)) {
      throw new RegistryCoreError('USAGE_FEEDBACK_INVALID', 'Invalid usage feedback environment.');
    }
    const invocations = input.invocations ?? 1;
    if (!Number.isInteger(invocations) || invocations < 1 || invocations > 1_000_000) {
      throw new RegistryCoreError('USAGE_FEEDBACK_INVALID', 'invocations must be an integer between 1 and 1000000.');
    }
    const allowedFailureCodes = new Set([
      'dependency_unavailable', 'timeout', 'policy_blocked', 'invalid_artifact', 'integration_error', 'other',
    ]);
    if (input.failure_code && !allowedFailureCodes.has(input.failure_code)) {
      throw new RegistryCoreError('USAGE_FEEDBACK_INVALID', 'Invalid usage feedback failure_code.');
    }

    const semanticReport = {
      actor_type: input.actor_type,
      actor_ref: input.actor_ref,
      report_id: reportId,
      publication_urn: input.publication_urn,
      outcome: input.outcome,
      environment,
      invocations,
      ...(input.failure_code ? { failure_code: input.failure_code } : {}),
      occurred_at: input.occurred_at,
    };
    const semanticDigest = sha256Hex(Buffer.from(canonicalJsonString(semanticReport), 'utf8'));
    const reportKey = sha256Hex(Buffer.from(canonicalJsonString({
      actor_type: input.actor_type,
      actor_ref: input.actor_ref,
      publication_urn: input.publication_urn,
      report_id: reportId,
    }), 'utf8'));
    const reportUrn = usageFeedbackReportUrn(reportKey);
    const existing = await this.deps.graph.getNode(reportUrn);
    if (existing) {
      if (existing.properties['semantic_digest'] !== semanticDigest) {
        throw new RegistryCoreError('USAGE_FEEDBACK_CONFLICT', 'report_id already exists for this actor and publication with different content.');
      }
      // Repair edges if a prior process stopped after CAS/node persistence;
      // the report itself remains immutable.
      await this.attachUsageFeedbackEdges(reportUrn, input.publication_urn, target.entity_type, existing.properties);
      return { created: false, value: toUsageFeedbackReport(existing.urn, existing.properties) };
    }

    const receivedAt = nowIso();
    const artifact = await this.deps.cas.put({
      bytes: Buffer.from(canonicalJsonString({
        schema: 'usage-feedback-report/v1',
        ...semanticReport,
        received_at: receivedAt,
      }), 'utf8'),
      media_type: 'application/json',
      original_path: `generated/usage-feedback/${reportKey}.json`,
    });
    const properties: Record<string, unknown> = {
      ...semanticReport,
      schema: 'usage-feedback-report/v1',
      report_key: reportKey,
      semantic_digest: semanticDigest,
      received_at: receivedAt,
      evidence_artifact_urn: artifactUrn(artifact.sha256),
      evidence_sha256: artifact.sha256,
    };
    await this.deps.graph.upsertNode({ urn: reportUrn, entity_type: 'USAGE_FEEDBACK_REPORT', properties });
    await this.attachUsageFeedbackEdges(reportUrn, input.publication_urn, target.entity_type, properties);
    const stored = await this.deps.graph.getNode(reportUrn);
    if (!stored) {
      throw new RegistryCoreError('USAGE_FEEDBACK_WRITE_FAILED', 'Failed to store usage feedback evidence.');
    }
    return { created: true, value: toUsageFeedbackReport(stored.urn, stored.properties) };
  }

  private async attachUsageFeedbackEdges(
    reportUrn: string,
    publicationUrn: string,
    _entityType: 'SKILL_VERSION' | 'AGENT_VERSION',
    properties: Record<string, unknown>,
  ): Promise<void> {
    await this.deps.graph.upsertEdge({
      from_urn: publicationUrn,
      to_urn: reportUrn,
      predicate: 'sg:hasUsageFeedbackReport',
      properties: {},
    });
    const artifactUrnValue = stringOrUndefined(properties['evidence_artifact_urn']);
    if (artifactUrnValue) {
      await this.deps.graph.upsertEdge({
        from_urn: reportUrn,
        to_urn: artifactUrnValue,
        predicate: 'sg:hasEvidenceArtifact',
        properties: {},
      });
    }
  }

  async getUsageFeedbackSummary(input: {
    publication_urn: string;
    window_days?: 30 | 90;
  }): Promise<import('../ports/registry-service.js').RegistryUsageFeedbackSummary | null> {
    const version = await this.deps.graph.getNode(input.publication_urn);
    if (!version || (version.entity_type !== 'SKILL_VERSION' && version.entity_type !== 'AGENT_VERSION')) {
      return null;
    }
    const reports = (await this.listUsageFeedbackFacts()).filter(
      (report) => report.publication_urn === input.publication_urn,
    );
    return summarizeUsageFeedback({
      publication_urn: input.publication_urn,
      reports,
      window_days: input.window_days ?? 30,
      now: new Date(),
    });
  }

  async listUsageFeedbackAttention(): Promise<import('../ports/registry-service.js').RegistryUsageFeedbackAttention[]> {
    const reports = await this.listUsageFeedbackFacts();
    const versions = new Map<string, { entity_type: 'SKILL_VERSION' | 'AGENT_VERSION'; logical_key: string }>();
    for (const entityType of ['SKILL_VERSION', 'AGENT_VERSION'] as const) {
      for (const node of await this.deps.graph.listNodesByType(entityType)) {
        const logicalKey =
          stringOrUndefined(node.properties['skill_key']) ??
          stringOrUndefined(node.properties['agent_key']) ??
          node.properties['logical_key'] ??
          node.urn;
        versions.set(node.urn, { entity_type: entityType, logical_key: String(logicalKey) });
      }
    }
    return usageFeedbackAttention(reports, (urn) => versions.get(urn) ?? null, new Date());
  }

  private async listUsageFeedbackFacts(): Promise<import('../ports/registry-service.js').RegistryUsageFeedbackReportFact[]> {
    const facts: import('../ports/registry-service.js').RegistryUsageFeedbackReportFact[] = [];
    for (const node of await this.deps.graph.listNodesByType('USAGE_FEEDBACK_REPORT')) {
      const fact = usageFeedbackFactFromNode(node.urn, node.properties);
      if (fact) facts.push(fact);
    }
    return facts;
  }

  private async usageFeedbackPostureMap(now: Date): Promise<
    Map<
      string,
      {
        posture: 'none' | 'monitor' | 'review_recommended';
        reasons: string[];
        distinct_adverse_reporters_30d: number;
        last_adverse_at: string | null;
      }
    >
  > {
    const grouped = new Map<string, import('../ports/registry-service.js').RegistryUsageFeedbackReportFact[]>();
    for (const fact of await this.listUsageFeedbackFacts()) {
      const reports = grouped.get(fact.publication_urn) ?? [];
      reports.push(fact);
      grouped.set(fact.publication_urn, reports);
    }
    const postures = new Map<
      string,
      {
        posture: 'none' | 'monitor' | 'review_recommended';
        reasons: string[];
        distinct_adverse_reporters_30d: number;
        last_adverse_at: string | null;
      }
    >();
    for (const [publicationUrn, reports] of grouped) {
      postures.set(publicationUrn, feedbackPosture(reports, now));
    }
    return postures;
  }

  async publishAgentVersion(input: AgentVersionOperationInput): Promise<RegistryOperationResult<RegistryAgentVersionDetails>> {
    return await this.transitionAgentVersion({
      ...input,
      operation: 'publish',
      allowCurrentStatuses: ['published'],
      nextStatus: 'published',
      allowedFrom: ['draft', 'validated'],
      activateIfMissing: true,
    });
  }

  async promoteAgentVersion(input: AgentVersionOperationInput): Promise<RegistryOperationResult<RegistryAgentVersionDetails>> {
    const version = await this.getRequiredAgentVersion(input.agent_key, input.version);
    const currentStatus = lifecycleStatus(version.agent_version.properties);
    if (currentStatus !== 'published' && currentStatus !== 'certified') {
      throw new RegistryCoreError('AGENT_VERSION_PROMOTE_CONFLICT', 'Only published or certified versions can be promoted.');
    }

    const active = await this.getActiveAgentVersion({ agent_key: input.agent_key });
    if (active?.agent_version.urn === version.agent_version.urn) {
      const task = await this.createTask({
        operation: 'promote',
        author: input.author,
        target_urn: version.agent_version.urn,
        agent_key: input.agent_key,
        version: input.version,
        status: 'noop',
        ...(input.note ? { note: input.note } : {}),
      });
      return { task, result: version };
    }

    await this.setActivePublication(agentUrn(input.agent_key), version.agent_version.urn, active?.agent_version);
    const updated = await this.getRequiredAgentVersion(input.agent_key, input.version);
    const task = await this.createTask({
      operation: 'promote',
      author: input.author,
      target_urn: version.agent_version.urn,
      agent_key: input.agent_key,
      version: input.version,
      status: 'completed',
      ...(input.note ? { note: input.note } : {}),
    });
    return { task, result: updated };
  }

  async deprecateAgentVersion(input: AgentVersionOperationInput): Promise<RegistryOperationResult<RegistryAgentVersionDetails>> {
    return await this.transitionAgentVersion({
      ...input,
      operation: 'deprecate',
      allowCurrentStatuses: ['deprecated'],
      nextStatus: 'deprecated',
      allowedFrom: ['draft', 'validated', 'published', 'certified'],
      clearActiveIfTarget: true,
    });
  }

  async revokeAgentVersion(input: AgentVersionOperationInput): Promise<RegistryOperationResult<RegistryAgentVersionDetails>> {
    const version = await this.getRequiredAgentVersion(input.agent_key, input.version);
    const currentStatus = lifecycleStatus(version.agent_version.properties);
    if (currentStatus === 'revoked') {
      await this.clearActivePublication(agentUrn(input.agent_key), version.agent_version.urn);
      const task = await this.createTask({
        operation: 'revoke',
        author: input.author,
        target_urn: version.agent_version.urn,
        agent_key: input.agent_key,
        version: input.version,
        status: 'noop',
        ...(input.note ? { note: input.note } : {}),
      });
      return { task, result: version };
    }
    if (currentStatus !== 'published' && currentStatus !== 'certified' && currentStatus !== 'deprecated') {
      throw new RegistryCoreError('AGENT_VERSION_REVOKE_CONFLICT', 'Only published, certified, or deprecated versions can be revoked.');
    }

    await this.replaceSnapshot(version.agent_version.properties, {
      urn: version.agent_version.urn,
      entity_type: 'AGENT_VERSION',
      properties: {
        ...version.agent_version.properties,
        lifecycle_status: 'revoked',
        publication_status: 'revoked',
        revoked: true,
        revoked_at: nowIso(),
        revoked_by: input.author,
        ...(input.note ? { revocation_reason: input.note } : {}),
        active: false,
        updated_at: nowIso(),
      },
    });

    await this.clearActivePublication(agentUrn(input.agent_key), version.agent_version.urn);

    const updated = await this.getRequiredAgentVersion(input.agent_key, input.version);
    const task = await this.createTask({
      operation: 'revoke',
      author: input.author,
      target_urn: version.agent_version.urn,
      agent_key: input.agent_key,
      version: input.version,
      status: 'completed',
      ...(input.note ? { note: input.note } : {}),
      ...(input.governance?.publisher ? { publisher: input.governance.publisher } : {}),
      ...(input.governance?.policy_version ? { policy_version: input.governance.policy_version } : {}),
      ...(input.governance?.validation_report ? { validation_report: input.governance.validation_report } : {}),
      ...(input.governance?.signature_ref ? { signature_ref: input.governance.signature_ref } : {}),
      ...(input.governance?.approver ? { approved_by: input.governance.approver } : {}),
      ...(input.governance?.approver_role ? { approved_role: input.governance.approver_role } : {}),
    });
    return { task, result: updated };
  }

  async certifyAgentVersion(input: AgentVersionOperationInput): Promise<RegistryOperationResult<RegistryAgentVersionDetails>> {
    const version = await this.getRequiredAgentVersion(input.agent_key, input.version);
    const currentStatus = lifecycleStatus(version.agent_version.properties);
    if (currentStatus !== 'published') {
      if (currentStatus === 'certified' || version.agent_version.properties['certified'] === true) {
        const task = await this.createTask({
          operation: 'certify',
          author: input.author,
          target_urn: version.agent_version.urn,
          agent_key: input.agent_key,
          version: input.version,
          status: 'noop',
          ...(input.note ? { note: input.note } : {}),
        });
        return { task, result: version };
      }
      throw new RegistryCoreError('AGENT_VERSION_CERTIFY_CONFLICT', 'Only published versions can be certified.');
    }
    if (input.governance?.ontology_version) {
      const ontologyNode = await this.findOntologyPackageNode(input.governance.ontology_version);
      if (!ontologyNode) {
        throw new RegistryCoreError(
          'ONTOLOGY_PACKAGE_NOT_FOUND',
          `Ontology package not found: ${input.governance.ontology_version}`,
        );
      }
    }
    await this.enforceHumanReviewGate({
      properties: version.agent_version.properties,
      errorCode: 'AGENT_VERSION_CERTIFY_CONFLICT',
      action: 'certify',
    });
    const requiredOntology = await this.enforceRequiredOntologyVersionGate({
      properties: version.agent_version.properties,
      errorCodePrefix: 'AGENT_VERSION',
      suppliedOntologyVersion: input.governance?.ontology_version,
      suppliedPolicyVersion: input.governance?.policy_version,
    });
    const certificationOntology = requiredOntology
      ? {
          version: requiredOntology.version,
          artifact_urn: requiredOntology.artifact_urn,
          sha256: requiredOntology.sha256,
          canonical_rdf_sha256: requiredOntology.canonical_rdf_sha256,
        }
      : input.governance?.ontology_version
        ? await this.resolveCertificationOntologyPackage(input.governance.ontology_version)
        : undefined;
    await this.enforcePublicationTrustGates({
      publication_urn: version.agent_version.urn,
      properties: version.agent_version.properties,
      operation: 'certify',
      errorCodePrefix: 'AGENT_VERSION',
      verification: await this.getAgentPublicationVerification({
        agent_key: input.agent_key,
        version: input.version,
      }),
    });
    const ontologyValidationUsedUrns = requiredOntology
      ? await this.validateOntologyPinnedCertification({
          requiredOntology,
          entity_type: 'AGENT_VERSION',
          logical_key: input.agent_key,
          version_urn: version.agent_version.urn,
          properties: version.agent_version.properties,
          errorCodePrefix: 'AGENT_VERSION',
        })
      : [];

    const publication = ensureAgentGovernanceReady({
      version,
      actor: input.author,
      ...(input.governance ? { governance: input.governance } : {}),
      ...(input.note ? { note: input.note } : {}),
    });
    const certificationPolicyVersion =
      requiredOntology?.policy_version ?? input.governance?.policy_version ?? stringOrUndefined(publication.properties['policy_version']) ?? 'registry-policy/v1';
    const scopeFields = certificationScopeFields(input.governance);
    const certificationArtifact = await this.createGovernanceArtifact({
      role: 'certification_evidence',
      logical_key: input.agent_key,
      publication_urn: version.agent_version.urn,
      payload: {
        certification_note: input.note ?? '',
        certified_by: input.author,
        approved_by: input.governance?.approver ?? input.author,
        approved_role: input.governance?.approver_role ?? 'certifier',
        policy_version: certificationPolicyVersion,
        ...(certificationOntology
          ? {
              ontology_version: certificationOntology.version,
              ontology_package_artifact_urn: certificationOntology.artifact_urn,
              ontology_package_sha256: certificationOntology.sha256,
              ontology_canonical_rdf_sha256: certificationOntology.canonical_rdf_sha256,
            }
          : {}),
        ...(input.governance?.certification_expires_at
          ? { certification_expires_at: input.governance.certification_expires_at }
          : {}),
        ...scopeFields,
      },
    });

    await this.replaceSnapshot(version.agent_version.properties, {
      urn: version.agent_version.urn,
      entity_type: 'AGENT_VERSION',
      properties: {
        ...version.agent_version.properties,
        ...publication.properties,
        lifecycle_status: 'certified',
        certified: true,
        certified_by: input.author,
        certified_at: nowIso(),
        certification_policy_version: certificationPolicyVersion,
        certification_evidence_artifact_urn: certificationArtifact.artifact_urn,
        certification_evidence_sha256: certificationArtifact.sha256,
        ...(certificationOntology
          ? { certification_ontology_version: certificationOntology.version }
          : {}),
        ...(input.governance?.certification_expires_at
          ? { certification_expires_at: input.governance.certification_expires_at }
          : {}),
        ...(input.note ? { certification_note: input.note } : {}),
        ...(input.governance?.approver_role ? { certified_role: input.governance.approver_role } : {}),
        ...scopeFields,
        updated_at: nowIso(),
      },
    });
    await this.attachGovernanceArtifacts(version.agent_version.urn, [certificationArtifact]);
    await this.recordPublicationAppendIntent({
      publication_urn: version.agent_version.urn,
      logical_key: input.agent_key,
      entity_type: 'AGENT_VERSION',
      note: 'agent certification publication state',
    });
    // Certification is a governance checkpoint that changes the published
    // graph (certification evidence); re-project the canonical RDF so the
    // recorded semantic digest reflects the certified state.
    {
      const certifiedNode = await this.deps.graph.getNode(version.agent_version.urn);
      if (certifiedNode) {
        const canonicalRdf = await this.publishCanonicalRdfArtifact({
          publication_urn: version.agent_version.urn,
          logical_urn: agentUrn(input.agent_key),
          properties: Object.fromEntries(
            Object.entries(certifiedNode.properties).filter(
              ([propKey]) => propKey !== 'canonical_rdf_sha256' && propKey !== 'canonical_rdf_artifact_urn',
            ),
          ),
        });
        await this.replaceSnapshot(certifiedNode.properties, {
          urn: certifiedNode.urn,
          entity_type: certifiedNode.entity_type,
          properties: {
            ...certifiedNode.properties,
            canonical_rdf_sha256: canonicalRdf.sha256,
            canonical_rdf_artifact_urn: canonicalRdf.artifact_urn,
          },
        });
      }
    }
    const certifyUsedUrns: string[] = [certificationArtifact.artifact_urn, ...ontologyValidationUsedUrns];
    const certificationPolicyNode = await this.findPolicyPackageNode(certificationPolicyVersion);
    if (certificationPolicyNode) certifyUsedUrns.push(certificationPolicyNode.urn);
    if (input.governance?.ontology_version) {
      const ontologyNode = await this.findOntologyPackageNode(input.governance.ontology_version);
      if (ontologyNode) certifyUsedUrns.push(ontologyNode.urn);
    }
    if (requiredOntology && !certifyUsedUrns.includes(requiredOntology.artifact_urn)) {
      certifyUsedUrns.push(requiredOntology.artifact_urn);
    }
    const approver = input.governance?.approver;
    const updated = await this.getRequiredAgentVersion(input.agent_key, input.version);
    const task = await this.createTask({
      operation: 'certify',
      author: input.author,
      target_urn: version.agent_version.urn,
      agent_key: input.agent_key,
      version: input.version,
      status: 'completed',
      prov_used_urns: certifyUsedUrns,
      ...(approver && approver !== input.author
        ? { prov_associated_agents: [{ agent: approver, role: input.governance?.approver_role ?? 'certifier' }] }
        : {}),
      ...(input.note ? { note: input.note } : {}),
      ...publication.taskEvidence,
    });
    return { task, result: updated };
  }

  // See recertifySkillVersion: recorded-outcome certification renewal for
  // agent versions; a failing validation never renews.
  async recertifyAgentVersion(
    input: AgentVersionOperationInput,
  ): Promise<RegistryOperationResult<RegistryAgentVersionDetails>> {
    const version = await this.getRequiredAgentVersion(input.agent_key, input.version);
    const currentStatus = lifecycleStatus(version.agent_version.properties);
    const certified = currentStatus === 'certified' || version.agent_version.properties['certified'] === true;
    if (!certified) {
      throw new RegistryCoreError(
        'AGENT_VERSION_RECERTIFY_CONFLICT',
        'Only certified versions can be recertified; use certify to certify a published version.',
      );
    }
    if (input.governance?.ontology_version) {
      const ontologyNode = await this.findOntologyPackageNode(input.governance.ontology_version);
      if (!ontologyNode) {
        throw new RegistryCoreError(
          'ONTOLOGY_PACKAGE_NOT_FOUND',
          `Ontology package not found: ${input.governance.ontology_version}`,
        );
      }
    }

    const requiredOntology = await this.enforceRequiredOntologyVersionGate({
      properties: version.agent_version.properties,
      errorCodePrefix: 'AGENT_VERSION',
      suppliedOntologyVersion: input.governance?.ontology_version,
      suppliedPolicyVersion: input.governance?.policy_version,
    });
    const certificationOntology = requiredOntology
      ? {
          version: requiredOntology.version,
          artifact_urn: requiredOntology.artifact_urn,
          sha256: requiredOntology.sha256,
          canonical_rdf_sha256: requiredOntology.canonical_rdf_sha256,
        }
      : input.governance?.ontology_version
        ? await this.resolveCertificationOntologyPackage(input.governance.ontology_version)
        : undefined;
    const { failures, used_urns: validationUsedUrns } = await this.runPublicationValidation({
      entity_type: 'AGENT_VERSION',
      logical_key: input.agent_key,
      version_urn: version.agent_version.urn,
      properties: requiredOntology
        ? { ...version.agent_version.properties, ontology_version: requiredOntology.version }
        : version.agent_version.properties,
      ...(requiredOntology ? { resolvedOntology: requiredOntology, resolvedPolicy: requiredOntology.policy } : {}),
    });
    if (failures.length > 0) {
      const failedAt = nowIso();
      const { revalidation_failures: _previousRevalidationFailures, ...base } = version.agent_version.properties;
      await this.replaceSnapshot(version.agent_version.properties, {
        urn: version.agent_version.urn,
        entity_type: 'AGENT_VERSION',
        properties: {
          ...base,
          revalidated_at: failedAt,
          revalidation_status: 'failed',
          revalidation_failures: failures,
          updated_at: failedAt,
        },
      });
      const failed = await this.getRequiredAgentVersion(input.agent_key, input.version);
      const task = await this.createTask({
        operation: 'recertify',
        author: input.author,
        target_urn: version.agent_version.urn,
        agent_key: input.agent_key,
        version: input.version,
        status: 'completed',
        validation_status: 'failed',
        validation_failures: failures.join(','),
        prov_used_urns: validationUsedUrns,
        ...(input.note ? { note: input.note } : {}),
        ...(input.auto_recertify_job ? { auto_recertify_job: input.auto_recertify_job } : {}),
      });
      return { task, result: failed };
    }

    if (requiredOntology) {
      await this.assertRequiredOntologySnapshot(requiredOntology, 'AGENT_VERSION');
      await this.assertRequiredOntologyPolicy(requiredOntology, version.agent_version.properties);
    }
    await this.enforceHumanReviewGate({
      properties: version.agent_version.properties,
      errorCode: 'AGENT_VERSION_RECERTIFY_CONFLICT',
      action: 'certify',
    });
    await this.enforcePublicationTrustGates({
      publication_urn: version.agent_version.urn,
      properties: version.agent_version.properties,
      operation: 'certify',
      errorCodePrefix: 'AGENT_VERSION',
      verification: await this.getAgentPublicationVerification({
        agent_key: input.agent_key,
        version: input.version,
      }),
    });

    const renewedAt = nowIso();
    const certificationPolicyVersion =
      requiredOntology?.policy_version ??
      input.governance?.policy_version ??
      stringOrUndefined(version.agent_version.properties['certification_policy_version']) ??
      stringOrUndefined(version.agent_version.properties['policy_version']) ??
      'registry-policy/v1';
    const scopeFields = recertificationScopeFields(input.governance, version.agent_version.properties);
    const certificationArtifact = await this.createGovernanceArtifact({
      role: 'certification_evidence',
      logical_key: input.agent_key,
      publication_urn: version.agent_version.urn,
      payload: {
        certification_note: input.note ?? '',
        certified_by: input.author,
        approved_by: input.governance?.approver ?? input.author,
        approved_role: input.governance?.approver_role ?? 'certifier',
        policy_version: certificationPolicyVersion,
        recertification: true,
        previous_certified_at: stringOrUndefined(version.agent_version.properties['certified_at']) ?? null,
        ...(certificationOntology
          ? {
              ontology_version: certificationOntology.version,
              ontology_package_artifact_urn: certificationOntology.artifact_urn,
              ontology_package_sha256: certificationOntology.sha256,
              ontology_canonical_rdf_sha256: certificationOntology.canonical_rdf_sha256,
            }
          : {}),
        ...(input.governance?.certification_expires_at
          ? { certification_expires_at: input.governance.certification_expires_at }
          : {}),
        ...scopeFields,
      },
    });

    const {
      certification_expires_at: _previousCertificationExpiry,
      revalidation_failures: _previousRevalidationFailures,
      certification_scope: _previousCertificationScope,
      certification_environment: _previousCertificationEnvironment,
      certification_trust_tier: _previousCertificationTrustTier,
      certification_systems: _previousCertificationSystems,
      ...base
    } = version.agent_version.properties;
    await this.replaceSnapshot(version.agent_version.properties, {
      urn: version.agent_version.urn,
      entity_type: 'AGENT_VERSION',
      properties: {
        ...base,
        lifecycle_status: 'certified',
        certified: true,
        certified_by: input.author,
        certified_at: renewedAt,
        revalidated_at: renewedAt,
        revalidation_status: 'passed',
        certification_policy_version: certificationPolicyVersion,
        certification_evidence_artifact_urn: certificationArtifact.artifact_urn,
        certification_evidence_sha256: certificationArtifact.sha256,
        ...(certificationOntology
          ? { certification_ontology_version: certificationOntology.version }
          : {}),
        ...(input.governance?.certification_expires_at
          ? { certification_expires_at: input.governance.certification_expires_at }
          : {}),
        ...(input.note ? { certification_note: input.note } : {}),
        ...(input.governance?.approver_role ? { certified_role: input.governance.approver_role } : {}),
        ...scopeFields,
        updated_at: renewedAt,
      },
    });
    await this.attachGovernanceArtifacts(version.agent_version.urn, [certificationArtifact]);
    await this.recordPublicationAppendIntent({
      publication_urn: version.agent_version.urn,
      logical_key: input.agent_key,
      entity_type: 'AGENT_VERSION',
      note: 'agent recertification publication state',
    });
    {
      const recertifiedNode = await this.deps.graph.getNode(version.agent_version.urn);
      if (recertifiedNode) {
        const canonicalRdf = await this.publishCanonicalRdfArtifact({
          publication_urn: version.agent_version.urn,
          logical_urn: agentUrn(input.agent_key),
          properties: Object.fromEntries(
            Object.entries(recertifiedNode.properties).filter(
              ([propKey]) => propKey !== 'canonical_rdf_sha256' && propKey !== 'canonical_rdf_artifact_urn',
            ),
          ),
        });
        await this.replaceSnapshot(recertifiedNode.properties, {
          urn: recertifiedNode.urn,
          entity_type: recertifiedNode.entity_type,
          properties: {
            ...recertifiedNode.properties,
            canonical_rdf_sha256: canonicalRdf.sha256,
            canonical_rdf_artifact_urn: canonicalRdf.artifact_urn,
          },
        });
      }
    }
    const recertifyUsedUrns: string[] = [certificationArtifact.artifact_urn, ...validationUsedUrns];
    const certificationPolicyNode = await this.findPolicyPackageNode(certificationPolicyVersion);
    if (certificationPolicyNode) recertifyUsedUrns.push(certificationPolicyNode.urn);
    if (input.governance?.ontology_version) {
      const ontologyNode = await this.findOntologyPackageNode(input.governance.ontology_version);
      if (ontologyNode) recertifyUsedUrns.push(ontologyNode.urn);
    }
    if (requiredOntology && !recertifyUsedUrns.includes(requiredOntology.artifact_urn)) {
      recertifyUsedUrns.push(requiredOntology.artifact_urn);
    }
    const approver = input.governance?.approver;
    const updated = await this.getRequiredAgentVersion(input.agent_key, input.version);
    const task = await this.createTask({
      operation: 'recertify',
      author: input.author,
      target_urn: version.agent_version.urn,
      agent_key: input.agent_key,
      version: input.version,
      status: 'completed',
      validation_status: 'passed',
      prov_used_urns: recertifyUsedUrns,
      ...(approver && approver !== input.author
        ? { prov_associated_agents: [{ agent: approver, role: input.governance?.approver_role ?? 'certifier' }] }
        : {}),
      ...(input.note ? { note: input.note } : {}),
      ...(input.auto_recertify_job ? { auto_recertify_job: input.auto_recertify_job } : {}),
    });
    return { task, result: updated };
  }

  async archiveAgentVersion(input: AgentVersionOperationInput): Promise<RegistryOperationResult<RegistryAgentVersionDetails>> {
    const version = await this.getRequiredAgentVersion(input.agent_key, input.version);
    const currentStatus = lifecycleStatus(version.agent_version.properties);
    if (currentStatus === 'archived') {
      const task = await this.createTask({
        operation: 'archive',
        author: input.author,
        target_urn: version.agent_version.urn,
        agent_key: input.agent_key,
        version: input.version,
        status: 'noop',
        ...(input.note ? { note: input.note } : {}),
      });
      return { task, result: version };
    }
    // Terminal retention state: reachable from revoked, or from a
    // published/certified snapshot that has been superseded.
    const superseded = version.agent_version.properties['publication_status'] === 'superseded';
    const archivable =
      currentStatus === 'revoked' ||
      ((currentStatus === 'published' || currentStatus === 'certified') && superseded);
    if (!archivable) {
      throw new RegistryCoreError(
        'AGENT_VERSION_ARCHIVE_CONFLICT',
        `Agent version cannot archive from status ${currentStatus}.`,
      );
    }

    await this.replaceSnapshot(version.agent_version.properties, {
      urn: version.agent_version.urn,
      entity_type: 'AGENT_VERSION',
      properties: {
        ...version.agent_version.properties,
        lifecycle_status: 'archived',
        archived_at: nowIso(),
        archived_by: input.author,
        active: false,
        updated_at: nowIso(),
      },
    });
    await this.clearActivePublication(agentUrn(input.agent_key), version.agent_version.urn);

    const updated = await this.getRequiredAgentVersion(input.agent_key, input.version);
    const task = await this.createTask({
      operation: 'archive',
      author: input.author,
      target_urn: version.agent_version.urn,
      agent_key: input.agent_key,
      version: input.version,
      status: 'completed',
      ...(input.note ? { note: input.note } : {}),
    });
    return { task, result: updated };
  }

  private async transitionAgentVersion(input: AgentVersionOperationInput & {
    operation: RegistryOperationKind;
    allowCurrentStatuses: RegistryLifecycleStatus[];
    nextStatus: RegistryLifecycleStatus;
    allowedFrom?: RegistryLifecycleStatus[];
    activateIfMissing?: boolean;
    clearActiveIfTarget?: boolean;
    provUsedUrns?: string[];
  }): Promise<RegistryOperationResult<RegistryAgentVersionDetails>> {
    const version = await this.getRequiredAgentVersion(input.agent_key, input.version);
    const currentStatus = lifecycleStatus(version.agent_version.properties);

    if (input.allowCurrentStatuses.includes(currentStatus)) {
      const task = await this.createTask({
        operation: input.operation,
        author: input.author,
        target_urn: version.agent_version.urn,
        agent_key: input.agent_key,
        version: input.version,
        status: 'noop',
        ...(input.note ? { note: input.note } : {}),
      });
      return { task, result: version };
    }

    if (input.allowedFrom && !input.allowedFrom.includes(currentStatus)) {
      throw new RegistryCoreError(
        `AGENT_VERSION_${input.operation.toUpperCase()}_CONFLICT`,
        `Agent version cannot ${input.operation} from status ${currentStatus}.`,
      );
    }

    if (input.operation === 'publish') {
      await this.enforceHumanReviewGate({
        properties: version.agent_version.properties,
        errorCode: 'AGENT_VERSION_PUBLISH_CONFLICT',
        action: 'publish',
      });
      await this.enforcePublicationTrustGates({
        publication_urn: version.agent_version.urn,
        properties: version.agent_version.properties,
        operation: 'publish',
        errorCodePrefix: 'AGENT_VERSION',
      });
    }
    let publishUsedUrns: string[] = [];
    let preparedRecord: PreparedPublicationRecord | null = null;
    if (input.operation === 'publish' && input.prepared_publication_urn) {
      preparedRecord = await this.loadPreparedPublicationRecord({
        prepared_publication_urn: input.prepared_publication_urn,
        expected_publication_urn: version.agent_version.urn,
        errorPrefix: 'AGENT_VERSION',
      });
      await this.verifyPreparedPublicationRecord({
        record: preparedRecord,
        entity_type: 'AGENT_VERSION',
        logical_key: input.agent_key,
        logical_urn: agentUrn(input.agent_key),
        publication_urn: version.agent_version.urn,
        version_properties: version.agent_version.properties,
        artifacts: version.artifacts,
        author: input.author,
        ...(input.note ? { note: input.note } : {}),
        ...(input.governance ? { governance: input.governance } : {}),
        activate_if_missing: true,
        errorPrefix: 'AGENT_VERSION',
      });
      if (input.signatures && input.signatures.length > 0) {
        await this.validatePreparedPublicationSignatures({
          logical_key: input.agent_key,
          candidate: preparedRecord.candidate,
          signatures: input.signatures,
          errorPrefix: 'AGENT_VERSION',
        });
      }
    }
    if (input.operation === 'publish' && !preparedRecord && input.signatures && input.signatures.length > 0) {
      throw new RegistryCoreError(
        'AGENT_VERSION_SIGNATURES_REQUIRE_PREPARED',
        'Detached signatures at publish require a prepared publication.',
      );
    }
    const publication =
      input.operation === 'publish'
        ? preparedRecord
          ? {
              properties: preparedRecord.candidate.properties,
              taskEvidence: taskEvidenceFromPublicationProperties(preparedRecord.candidate.properties),
            }
          : ensureAgentGovernanceReady({
              version,
              actor: input.author,
              ...(input.governance ? { governance: input.governance } : {}),
              ...(input.note ? { note: input.note } : {}),
            })
        : undefined;

    const updatedProps = preparedRecord
      ? { ...preparedRecord.candidate.properties }
      : {
          ...version.agent_version.properties,
          ...(publication?.properties ?? {}),
          lifecycle_status: input.nextStatus,
          ...(input.clearActiveIfTarget ? { active: false } : {}),
          // See the skill path: records the verification moment for
          // freshness without mutating live versions on re-validation.
          ...(input.operation === 'validate' ? { validated_at: nowIso() } : {}),
          updated_at: nowIso(),
        };
    const next: GraphNode = { urn: version.agent_version.urn, entity_type: 'AGENT_VERSION', properties: updatedProps };
    if (input.activateIfMissing) {
      await this.setActivePublication(agentUrn(input.agent_key), {
        expected: version.agent_version.properties, next, prepared: !!preparedRecord,
      });
    } else {
      await this.replaceSnapshot(version.agent_version.properties, next);
    }

    if (input.operation === 'publish' && publication) {
      const governanceArtifacts = preparedRecord
        ? await this.materializePreparedGovernanceArtifacts({
            entity_type: 'AGENT_VERSION',
            logical_key: input.agent_key,
            publication_urn: version.agent_version.urn,
            candidate: preparedRecord.candidate,
            properties: preparedRecord.candidate.properties,
            pinned_artifact_append_intents: preparedRecord.pinned.artifact_append_intents,
            errorPrefix: 'AGENT_VERSION',
          })
        : await this.buildGovernanceArtifactsForPublication({
            entity_type: 'AGENT_VERSION',
            logical_key: input.agent_key,
            publication_urn: version.agent_version.urn,
            actor: publication.properties['publisher'] as string,
            policy_version: publication.properties['policy_version'] as string,
            validation_report: publication.properties['validation_report'] as string,
          });
      await this.attachGovernanceArtifacts(version.agent_version.urn, governanceArtifacts);
      publishUsedUrns = governanceArtifacts.map((artifact) => artifact.artifact_urn);
      if (!preparedRecord?.pinned.append_intent) {
        await this.recordPublicationAppendIntent({
          publication_urn: version.agent_version.urn,
          logical_key: input.agent_key,
          entity_type: 'AGENT_VERSION',
          note: 'agent publication',
        });
      }
      // Canonical RDF (RDFC-1.0) projection of the published graph for
      // semantic signatures, stored as a CAS artifact with its digest
      // recorded on the version.
      // Project from the current node state (post-activation), not the
      // stale pre-publish property set, so the recorded semantic digest
      // matches later re-projection at verification time.
      const projectionNode = await this.deps.graph.getNode(version.agent_version.urn);
      const canonicalRdf = await this.publishCanonicalRdfArtifact({
        publication_urn: version.agent_version.urn,
        logical_urn: agentUrn(input.agent_key),
        properties: projectionNode?.properties ?? updatedProps,
      });
      const nodeWithRdf = await this.deps.graph.getNode(version.agent_version.urn);
      if (nodeWithRdf) {
        await this.replaceSnapshot(nodeWithRdf.properties, {
          urn: nodeWithRdf.urn,
          entity_type: nodeWithRdf.entity_type,
          properties: {
            ...nodeWithRdf.properties,
            canonical_rdf_sha256: canonicalRdf.sha256,
            canonical_rdf_artifact_urn: canonicalRdf.artifact_urn,
          },
        });
      }
      // Freeze the publication envelope bytes as a CAS artifact. The frozen
      // payload is what the publication envelope endpoint serves from here
      // on, so later evidence attachment cannot invalidate signatures.
      const frozenEnvelope = await this.freezePublicationEnvelope({
        publication_urn: version.agent_version.urn,
        entity_type: 'AGENT_VERSION',
        logical_key: input.agent_key,
      });
      if (frozenEnvelope) publishUsedUrns.push(frozenEnvelope.artifact_urn);
      if (
        preparedRecord &&
        frozenEnvelope &&
        frozenEnvelope.sha256 !== preparedRecord.candidate.canonical_json_sha256
      ) {
        throw new RegistryCoreError(
          'AGENT_VERSION_PUBLISH_PREPARED_STALE',
          'Frozen envelope diverged from the prepared candidate.',
        );
      }
      if (preparedRecord && input.signatures && input.signatures.length > 0) {
        const signatureUrns = await this.attachPublicationSignatures({
          publication_urn: version.agent_version.urn,
          logical_key: input.agent_key,
          candidate: preparedRecord.candidate,
          candidate_properties: preparedRecord.candidate.properties,
          signatures: input.signatures,
          errorPrefix: 'AGENT_VERSION',
        });
        publishUsedUrns.push(...signatureUrns);
      }
    }

    if (input.clearActiveIfTarget) {
      await this.clearActivePublication(agentUrn(input.agent_key), version.agent_version.urn);
    }

    const result = await this.getRequiredAgentVersion(input.agent_key, input.version);
    const task = await this.createTask({
      operation: input.operation,
      author: input.author,
      target_urn: version.agent_version.urn,
      agent_key: input.agent_key,
      version: input.version,
      status: 'completed',
      prov_used_urns: [...(input.provUsedUrns ?? []), ...publishUsedUrns],
      ...(input.note ? { note: input.note } : {}),
      ...(publication?.taskEvidence ?? {}),
    });
    return { task, result };
  }

  private async enforceTrustedPublisherOnSignature(input: {
    properties: Record<string, unknown>;
    keyRef: string;
    errorCode: string;
  }): Promise<void> {
    const bound = await this.readBoundPolicyDocument(input.properties);
    if (bound?.parsed.gates.require_trusted_publisher !== true) return;
    const material = await this.resolveTrustedPublicKeyMaterial(input.keyRef);
    const trustedKey = await this.getTrustedPublicKey({ key_ref: input.keyRef });
    const owner = stringOrUndefined(trustedKey?.public_key.properties['owner']);
    const publisher = stringOrUndefined(input.properties['publisher']);
    if (!material || !owner || !publisher || owner !== publisher) {
      throw new RegistryCoreError(
        input.errorCode,
        `Policy ${bound.policyVersion} requires signatures from a trusted key owned by the publication publisher.`,
      );
    }
  }

  private async readBoundPolicyDocument(
    properties: Record<string, unknown>,
  ): Promise<ResolvedPolicyPackage | null> {
    const policyVersion = stringOrUndefined(properties['policy_version']) ?? 'registry-policy/v1';
    const policyNode = await this.findPolicyPackageNode(policyVersion);
    if (!policyNode) {
      if (policyVersion === 'registry-policy/v1') return null;
      throw new RegistryCoreError('POLICY_PACKAGE_UNREADABLE', `Policy ${policyVersion} is not registered.`);
    }
    const requiredOntologyVersion = stringOrUndefined(policyNode.properties['required_ontology_version']);
    const sha = stringOrUndefined(policyNode.properties['sha256']);
    try {
      const stored = sha ? await this.deps.cas.getBySha256(sha) : null;
      if (!sha || !stored?.digest_verified || stored.computed_sha256 !== sha) {
        throw new RegistryCoreError('POLICY_PACKAGE_UNREADABLE', `Policy ${policyVersion} has unavailable or invalid CAS bytes.`);
      }
      const document = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(stored.bytes));
      const parsed = parsePolicyPackageEnvelope(document);
      if (document.policy_version !== policyVersion ||
          (requiredOntologyVersion && parsed.gates.required_ontology_version !== requiredOntologyVersion)) {
        throw new RegistryCoreError('POLICY_PACKAGE_INVALID', `Policy ${policyVersion} does not match its registration.`);
      }
      return { policyVersion, parsed, sha256: sha, artifact_urn: policyNode.urn };
    } catch (err) {
      if (err instanceof RegistryCoreError) throw err;
      throw new RegistryCoreError('POLICY_PACKAGE_UNREADABLE', `Policy ${policyVersion} cannot be read or parsed.`);
    }
  }

  private async evaluateRequiredOntologyVersionGate(input: {
    properties: Record<string, unknown>;
    errorCodePrefix: 'SKILL_VERSION' | 'AGENT_VERSION';
    suppliedOntologyVersion?: string | undefined;
    suppliedPolicyVersion?: string | undefined;
    validationContext?: {
      entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
      logical_key: string;
      version_urn: string;
    };
  }): Promise<RequiredOntologyGateEvaluation> {
    const bound = await this.readBoundPolicyDocument(input.properties);
    const boundPolicyVersion = bound?.policyVersion
      ?? stringOrUndefined(input.properties['policy_version'])
      ?? 'registry-policy/v1';
    const suppliedPolicy = input.suppliedPolicyVersion && input.suppliedPolicyVersion !== boundPolicyVersion
      ? await this.readBoundPolicyDocument({ ...input.properties, policy_version: input.suppliedPolicyVersion })
      : null;
    const required = bound?.parsed.gates.required_ontology_version;
    const suppliedRequired = suppliedPolicy?.parsed.gates.required_ontology_version;
    if (!required && !suppliedRequired) {
      if (input.suppliedPolicyVersion && input.suppliedPolicyVersion !== boundPolicyVersion) {
        throw new RegistryCoreError('POLICY_PACKAGE_INVALID', 'Certification must use the publication policy.');
      }
      return { applicable: false, satisfied: true, reason: 'policy does not configure this gate' };
    }
    if (!bound || !required || (input.suppliedPolicyVersion && input.suppliedPolicyVersion !== bound.policyVersion)) {
      return {
        applicable: true,
        satisfied: false,
        reason: suppliedRequired
          ? `certification policy ${input.suppliedPolicyVersion} cannot introduce required ontology ${suppliedRequired} over the publication's bound policy ${boundPolicyVersion}; rebinding requires a newly validated publication version`
          : `certification policy ${input.suppliedPolicyVersion} cannot replace the policy ${boundPolicyVersion} that enforces required ontology ${required}`,
        error_code: `${input.errorCodePrefix}_ONTOLOGY_POLICY_MISMATCH`,
      };
    }
    const validated = stringOrUndefined(input.properties['ontology_version']);
    if (!validated) {
      return {
        applicable: true,
        satisfied: false,
        reason: 'no ontology_version is bound to the validated publication',
        error_code: `${input.errorCodePrefix}_ONTOLOGY_VERSION_REQUIRED`,
      };
    }
    if (input.suppliedOntologyVersion && input.suppliedOntologyVersion !== validated) {
      return {
        applicable: true,
        satisfied: false,
        reason: `supplied certification ontology ${input.suppliedOntologyVersion} differs from validated ontology ${validated}; rebinding requires a newly validated publication version`,
        error_code: `${input.errorCodePrefix}_ONTOLOGY_VERSION_REQUIRED`,
      };
    }
    if (validated !== required) {
      return {
        applicable: true,
        satisfied: false,
        reason: `validated ontology ${validated} does not satisfy required ontology ${required}`,
        error_code: `${input.errorCodePrefix}_ONTOLOGY_VERSION_REQUIRED`,
      };
    }
    try {
      const resolved = await this.resolveSkillAreaOntology(validated, {
        strict: true,
        errorCode: `${input.errorCodePrefix}_ONTOLOGY_VERSION_REQUIRED`,
      });
      const resolution: RequiredOntologyResolution = {
        policy: bound,
        policy_version: bound.policyVersion,
        version: validated,
        artifact_urn: resolved.node_urn!,
        sha256: resolved.sha256!,
        canonical_rdf_sha256: resolved.canonical_rdf_sha256!,
        document: resolved.document!,
        format: resolved.format!,
        reasoning_profile: resolved.reasoning_profile,
        node_urn: resolved.node_urn!,
      };
      if (input.validationContext) {
        const prediction = await this.runPublicationValidation({
          ...input.validationContext,
          properties: { ...input.properties, ontology_version: validated },
          resolvedOntology: resolution,
          resolvedPolicy: bound,
          dry_run: true,
        });
        if (prediction.failures.length > 0) {
          return {
            applicable: true,
            satisfied: false,
            reason: `publication does not validate against required ontology ${validated}: ${prediction.failures.slice(0, 3).join('; ')}`,
            error_code: `${input.errorCodePrefix}_ONTOLOGY_VALIDATION_FAILED`,
            resolution,
          };
        }
        await this.assertRequiredOntologySnapshot(resolution, input.errorCodePrefix);
        await this.assertRequiredOntologyPolicy(resolution, input.properties);
      }
      return {
        applicable: true,
        satisfied: true,
        reason: `validated ontology ${validated} matches required ontology ${required}, its package bytes are readable, and validation passes`,
        resolution,
      };
    } catch (err) {
      return {
        applicable: true,
        satisfied: false,
        reason: err instanceof Error ? err.message : 'required ontology package cannot be resolved',
        error_code: err instanceof RegistryCoreError ? err.code : `${input.errorCodePrefix}_ONTOLOGY_VERSION_REQUIRED`,
      };
    }
  }

  private async enforceRequiredOntologyVersionGate(input: {
    properties: Record<string, unknown>;
    errorCodePrefix: 'SKILL_VERSION' | 'AGENT_VERSION';
    suppliedOntologyVersion?: string | undefined;
    suppliedPolicyVersion?: string | undefined;
  }): Promise<RequiredOntologyResolution | null> {
    const evaluation = await this.evaluateRequiredOntologyVersionGate(input);
    if (!evaluation.applicable) return null;
    if (!evaluation.satisfied) {
      throw new RegistryCoreError(
        evaluation.error_code ?? `${input.errorCodePrefix}_ONTOLOGY_VERSION_REQUIRED`,
        evaluation.reason,
      );
    }
    return evaluation.resolution ?? null;
  }

  private async assertRequiredOntologySnapshot(
    requiredOntology: RequiredOntologyResolution,
    errorCodePrefix: 'SKILL_VERSION' | 'AGENT_VERSION',
  ): Promise<void> {
    const current = await this.resolveSkillAreaOntology(requiredOntology.version, {
      strict: true,
      errorCode: `${errorCodePrefix}_ONTOLOGY_VERSION_REQUIRED`,
    });
    if (
      current.sha256 !== requiredOntology.sha256 ||
      current.canonical_rdf_sha256 !== requiredOntology.canonical_rdf_sha256 ||
      current.node_urn !== requiredOntology.artifact_urn
    ) {
      throw new RegistryCoreError(
        `${errorCodePrefix}_ONTOLOGY_VERSION_REQUIRED`,
        `Required ontology snapshot ${requiredOntology.version} changed during certification.`,
      );
    }
  }

  private async assertRequiredOntologyPolicy(
    requiredOntology: RequiredOntologyResolution,
    properties: Record<string, unknown>,
  ): Promise<void> {
    const bound = await this.readBoundPolicyDocument(properties);
    const pinned = requiredOntology.policy;
    if (
      !bound ||
      bound.policyVersion !== pinned.policyVersion ||
      bound.artifact_urn !== pinned.artifact_urn ||
      bound.sha256 !== pinned.sha256 ||
      bound.parsed.gates.required_ontology_version !== pinned.parsed.gates.required_ontology_version
    ) {
      throw new RegistryCoreError(
        'POLICY_PACKAGE_UNREADABLE',
        `Required-ontology policy ${requiredOntology.policy_version} changed or became unreadable during certification.`,
      );
    }
  }

  private async validateOntologyPinnedCertification(input: {
    requiredOntology: RequiredOntologyResolution;
    entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
    logical_key: string;
    version_urn: string;
    properties: Record<string, unknown>;
    errorCodePrefix: 'SKILL_VERSION' | 'AGENT_VERSION';
  }): Promise<string[]> {
    const { failures, used_urns } = await this.runPublicationValidation({
      entity_type: input.entity_type,
      logical_key: input.logical_key,
      version_urn: input.version_urn,
      properties: { ...input.properties, ontology_version: input.requiredOntology.version },
      resolvedOntology: input.requiredOntology,
      resolvedPolicy: input.requiredOntology.policy,
    });
    if (failures.length > 0) {
      throw new RegistryCoreError(
        `${input.errorCodePrefix}_ONTOLOGY_VALIDATION_FAILED`,
        `Publication does not validate against required ontology ${input.requiredOntology.version}: ${failures.slice(0, 3).join('; ')}`,
      );
    }
    await this.assertRequiredOntologySnapshot(input.requiredOntology, input.errorCodePrefix);
    await this.assertRequiredOntologyPolicy(input.requiredOntology, input.properties);
    return used_urns;
  }

  private async enforceHumanReviewGate(input: {
    properties: Record<string, unknown>;
    errorCode: string;
    action: string;
  }) {
    const bound = await this.readBoundPolicyDocument(input.properties);
    if (!bound) return;
    if (bound.parsed.gates.require_human_review === true && input.properties['review_status'] !== 'approved') {
      throw new RegistryCoreError(
        input.errorCode,
        `Human review approval is required by policy ${bound.policyVersion} before ${input.action}.`,
      );
    }
  }

  // Policy-driven trust gates. `require_validation` binds at publish and
  // certify; the evidence-backed gates (signature, trusted publisher, build
  // provenance, SBOM) bind at certify, where the frozen envelope is serveable
  // and evidence attached after publish is available.
  private async enforcePublicationTrustGates(input: {
    publication_urn: string;
    properties: Record<string, unknown>;
    operation: 'publish' | 'certify';
    errorCodePrefix: 'SKILL_VERSION' | 'AGENT_VERSION';
    verification?: RegistryPublicationVerification | null;
  }): Promise<void> {
    const bound = await this.readBoundPolicyDocument(input.properties);
    if (!bound) return;
    const { policyVersion } = bound;
    const gates = bound.parsed.gates;

    // A version that is still a draft has never passed validation; validated
    // status is the durable signal (publish itself stamps validation_status).
    if (gates.require_validation === true && input.operation === 'publish') {
      if (lifecycleStatus(input.properties) === 'draft') {
        throw new RegistryCoreError(
          `${input.errorCodePrefix}_VALIDATION_REQUIRED`,
          `Policy ${policyVersion} requires validation before publish.`,
        );
      }
    }

    if (input.operation !== 'certify') return;

    if (gates.require_build_provenance === true && !(await this.hasBoundAttestation(input.verification, 'build'))) {
      throw new RegistryCoreError(
        `${input.errorCodePrefix}_BUILD_PROVENANCE_REQUIRED`,
        `Policy ${policyVersion} requires verified build provenance bound to a publication artifact.`,
      );
    }
    if (gates.require_sbom === true && !(await this.hasBoundAttestation(input.verification, 'sbom'))) {
      throw new RegistryCoreError(
        `${input.errorCodePrefix}_SBOM_REQUIRED`,
        `Policy ${policyVersion} requires a verified SBOM bound to a publication artifact.`,
      );
    }

    const needsSignatures =
      gates.require_signature === true ||
      gates.require_trusted_publisher === true ||
      gates.require_pqc_signature === true;
    if (!needsSignatures) return;
    const validChecks = (input.verification?.signature_checks ?? []).filter(
      (check) =>
        check.cryptographic_verification_passed &&
        check.envelope_sha256_matches &&
        (check.trusted_public_key_resolved ||
          (check.signature_kind === 'keyless' && check.keyless?.verified === true)),
    );
    if (gates.require_signature === true && validChecks.length === 0) {
      throw new RegistryCoreError(
        `${input.errorCodePrefix}_SIGNATURE_REQUIRED`,
        `Policy ${policyVersion} requires at least one verified detached signature before certify.`,
      );
    }
    if (gates.require_pqc_signature === true) {
      // PQC gate: at least one verified TRUSTED-KEY signature with a
      // post-quantum algorithm. Keyless signatures never satisfy it —
      // Fulcio certificates are ECDSA until the sigstore ecosystem
      // migrates (documented boundary, not a silent waiver).
      const hasPqc = validChecks.some(
        (check) =>
          check.signature_kind === 'trusted_key' &&
          PQC_SIGNATURE_ALGORITHMS.has(check.signature_algorithm),
      );
      if (!hasPqc) {
        throw new RegistryCoreError(
          `${input.errorCodePrefix}_PQC_SIGNATURE_REQUIRED`,
          `Policy ${policyVersion} requires at least one verified post-quantum (ml-dsa-65) detached signature before certify.`,
        );
      }
    }
    if (gates.require_trusted_publisher === true) {
      const publisher = stringOrUndefined(input.properties['publisher']);
      let publisherMatched = false;
      if (publisher) {
        for (const check of validChecks) {
          const trustedKey = await this.getTrustedPublicKey({ key_ref: check.key_ref });
          const owner = stringOrUndefined(trustedKey?.public_key.properties['owner']);
          if (owner && owner === publisher) {
            publisherMatched = true;
            break;
          }
        }
      }
      if (!publisherMatched) {
        throw new RegistryCoreError(
          `${input.errorCodePrefix}_TRUSTED_PUBLISHER_REQUIRED`,
          `Policy ${policyVersion} requires a verified signature from a trusted key owned by publisher ${publisher ?? '(unset)'} before certify.`,
        );
      }
    }
  }

  private async reviewVersion(input: {
    entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
    logical_key: string;
    version_urn: string;
    properties: Record<string, unknown>;
    author: string;
    decision: 'approve' | 'reject';
    review_role?: string;
    note?: string;
  }) {
    const currentStatus = lifecycleStatus(input.properties);
    if (currentStatus !== 'validated' && currentStatus !== 'published') {
      throw new RegistryCoreError(
        `${input.entity_type === 'SKILL_VERSION' ? 'SKILL' : 'AGENT'}_VERSION_REVIEW_CONFLICT`,
        `Only validated or published versions can be reviewed (current: ${currentStatus}).`,
      );
    }
    const reviewStatus = input.decision === 'approve' ? 'approved' : 'rejected';
    const reviewArtifact = await this.createGovernanceArtifact({
      role: 'review_evidence',
      logical_key: input.logical_key,
      publication_urn: input.version_urn,
      payload: {
        decision: input.decision,
        reviewer: input.author,
        review_role: input.review_role ?? 'reviewer',
        review_note: input.note ?? '',
        reviewed_at: nowIso(),
        domain: input.entity_type,
      },
    });
    return {
      review_status: reviewStatus,
      reviewed_by: input.author,
      reviewed_at: nowIso(),
      review_role: input.review_role ?? 'reviewer',
      ...(input.note ? { review_note: input.note } : {}),
      reviewArtifact,
    };
  }

  async reviewSkillVersion(
    input: SkillVersionOperationInput & import('../ports/registry-service.js').RegistryReviewInput,
  ): Promise<RegistryOperationResult<RegistrySkillVersionDetails>> {
    const version = await this.getRequiredSkillVersion(input.skill_key, input.version);
    const { reviewArtifact, ...reviewProps } = await this.reviewVersion({
      entity_type: 'SKILL_VERSION',
      logical_key: input.skill_key,
      version_urn: version.skill_version.urn,
      properties: version.skill_version.properties,
      author: input.author,
      decision: input.decision,
      ...(input.review_role ? { review_role: input.review_role } : {}),
      ...(input.note ? { note: input.note } : {}),
    });
    await this.replaceSnapshot(version.skill_version.properties, {
      urn: version.skill_version.urn,
      entity_type: 'SKILL_VERSION',
      properties: {
        ...version.skill_version.properties,
        ...reviewProps,
        updated_at: nowIso(),
      },
    });
    await this.attachGovernanceArtifacts(version.skill_version.urn, [reviewArtifact]);
    const updated = await this.getRequiredSkillVersion(input.skill_key, input.version);
    const task = await this.createTask({
      operation: 'review',
      author: input.author,
      target_urn: version.skill_version.urn,
      skill_key: input.skill_key,
      version: input.version,
      status: 'completed',
      ...(input.note ? { note: input.note } : {}),
      ...(input.review_role ? { approved_role: input.review_role } : {}),
    });
    return { task, result: updated };
  }

  async reviewAgentVersion(
    input: AgentVersionOperationInput & import('../ports/registry-service.js').RegistryReviewInput,
  ): Promise<RegistryOperationResult<RegistryAgentVersionDetails>> {
    const version = await this.getRequiredAgentVersion(input.agent_key, input.version);
    const { reviewArtifact, ...reviewProps } = await this.reviewVersion({
      entity_type: 'AGENT_VERSION',
      logical_key: input.agent_key,
      version_urn: version.agent_version.urn,
      properties: version.agent_version.properties,
      author: input.author,
      decision: input.decision,
      ...(input.review_role ? { review_role: input.review_role } : {}),
      ...(input.note ? { note: input.note } : {}),
    });
    await this.replaceSnapshot(version.agent_version.properties, {
      urn: version.agent_version.urn,
      entity_type: 'AGENT_VERSION',
      properties: {
        ...version.agent_version.properties,
        ...reviewProps,
        updated_at: nowIso(),
      },
    });
    await this.attachGovernanceArtifacts(version.agent_version.urn, [reviewArtifact]);
    const updated = await this.getRequiredAgentVersion(input.agent_key, input.version);
    const task = await this.createTask({
      operation: 'review',
      author: input.author,
      target_urn: version.agent_version.urn,
      agent_key: input.agent_key,
      version: input.version,
      status: 'completed',
      ...(input.note ? { note: input.note } : {}),
      ...(input.review_role ? { approved_role: input.review_role } : {}),
    });
    return { task, result: updated };
  }

  // Process/task lineage (roadmap worksession 41): the cross-cutting activity
  // surface over lifecycle tasks. List rows carry the task's core properties
  // plus its target (one edge read each); detail adds actors and used
  // evidence. Newest first, deterministic tie-break by URN.
  async listTasks(input: {
    limit?: number;
    offset?: number;
    operation?: string;
    skill_key?: string;
    agent_key?: string;
  }): Promise<import('../ports/registry-service.js').RegistryTaskList> {
    const pageSize = Math.min(Math.max(input.limit ?? 50, 1), 200);
    const offset = Math.max(input.offset ?? 0, 0);
    const nodes = await this.deps.graph.listNodesByType('TASK');
    const filtered = nodes.filter((node) => {
      if (input.operation && stringOrUndefined(node.properties['operation']) !== input.operation) {
        return false;
      }
      if (input.skill_key && stringOrUndefined(node.properties['skill_key']) !== input.skill_key) {
        return false;
      }
      if (input.agent_key && stringOrUndefined(node.properties['agent_key']) !== input.agent_key) {
        return false;
      }
      return true;
    });
    filtered.sort(
      (left, right) =>
        (stringOrUndefined(right.properties['occurred_at']) ?? '').localeCompare(
          stringOrUndefined(left.properties['occurred_at']) ?? '',
        ) || left.urn.localeCompare(right.urn),
    );
    const tasks: import('../ports/registry-service.js').RegistryTaskRecord[] = [];
    for (const node of filtered.slice(offset, offset + pageSize)) {
      tasks.push(await this.buildTaskRecord(node.urn, { includeLineage: false }));
    }
    return { tasks, total: filtered.length };
  }

  async getTask(input: {
    task_urn: string;
  }): Promise<import('../ports/registry-service.js').RegistryTaskRecord | null> {
    const node = await this.deps.graph.getNode(input.task_urn);
    if (!node || node.entity_type !== 'TASK') return null;
    return await this.buildTaskRecord(node.urn, { includeLineage: true });
  }

  private async buildTaskRecord(
    urn: string,
    options: { includeLineage: boolean },
  ): Promise<import('../ports/registry-service.js').RegistryTaskRecord> {
    const node = await this.deps.graph.getNode(urn);
    const properties = node?.properties ?? {};
    const targetEdges = await this.deps.graph.listEdgesFrom(urn, 'sg:targets');

    let agents: import('../ports/registry-service.js').RegistryTaskAgent[] = [];
    let used: import('../ports/registry-service.js').RegistryTaskUsedEntity[] = [];
    if (options.includeLineage) {
      const agentEdges = await this.deps.graph.listEdgesFrom(urn, 'prov:wasAssociatedWith');
      for (const edge of agentEdges) {
        const agentNode = await this.deps.graph.getNode(edge.to_urn);
        agents.push({
          urn: edge.to_urn,
          ...(agentNode && stringOrUndefined(agentNode.properties['agent_name'])
            ? { agent_name: String(agentNode.properties['agent_name']) }
            : {}),
          ...(stringOrUndefined(edge.properties['role'])
            ? { role: String(edge.properties['role']) }
            : {}),
        });
      }
      agents.sort((left, right) => left.urn.localeCompare(right.urn));
      const usedEdges = await this.deps.graph.listEdgesFrom(urn, 'prov:used');
      for (const edge of usedEdges) {
        const usedNode = await this.deps.graph.getNode(edge.to_urn);
        used.push({
          urn: edge.to_urn,
          ...(usedNode ? { entity_type: usedNode.entity_type as string } : {}),
        });
      }
      used.sort((left, right) => left.urn.localeCompare(right.urn));
    }

    const version = properties['version'];
    return {
      urn,
      operation: stringOrUndefined(properties['operation']) ?? 'unknown',
      status: stringOrUndefined(properties['status']) ?? 'completed',
      author: stringOrUndefined(properties['author']) ?? 'unknown',
      ...(stringOrUndefined(properties['occurred_at'])
        ? { occurred_at: String(properties['occurred_at']) }
        : {}),
      ...(typeof version === 'number' && Number.isFinite(version) ? { version } : {}),
      ...(stringOrUndefined(properties['skill_key'])
        ? { skill_key: String(properties['skill_key']) }
        : {}),
      ...(stringOrUndefined(properties['agent_key'])
        ? { agent_key: String(properties['agent_key']) }
        : {}),
      ...(stringOrUndefined(properties['note']) ? { note: String(properties['note']) } : {}),
      ...(stringOrUndefined(properties['approved_by'])
        ? { approved_by: String(properties['approved_by']) }
        : {}),
      ...(stringOrUndefined(properties['approved_role'])
        ? { approved_role: String(properties['approved_role']) }
        : {}),
      ...(stringOrUndefined(properties['policy_version'])
        ? { policy_version: String(properties['policy_version']) }
        : {}),
      ...(targetEdges[0] ? { target_urn: targetEdges[0].to_urn } : {}),
      agents,
      used,
    };
  }

  async listPendingReviews(): Promise<{ pending: import('../ports/registry-service.js').RegistryPendingReviewItem[] }> {
    const pending: import('../ports/registry-service.js').RegistryPendingReviewItem[] = [];
    for (const entityType of ['SKILL_VERSION', 'AGENT_VERSION'] as const) {
      const nodes = await this.deps.graph.listNodesByType(entityType);
      for (const node of nodes) {
        const status = lifecycleStatus(node.properties);
        if (status !== 'validated' && status !== 'published') continue;
        if (node.properties['review_status'] === 'approved') continue;
        pending.push({
          publication_urn: node.urn,
          entity_type: entityType,
          logical_key:
            stringOrUndefined(node.properties['skill_key']) ?? stringOrUndefined(node.properties['agent_key']) ?? '',
          lifecycle_status: status,
          review_status: stringOrUndefined(node.properties['review_status']) ?? 'pending',
          ...(stringOrUndefined(node.properties['policy_version'])
            ? { policy_version: String(node.properties['policy_version']) }
            : {}),
        });
      }
    }
    pending.sort((left, right) => left.publication_urn.localeCompare(right.publication_urn));
    return { pending };
  }

  async getArtifact(input: { sha256?: string; artifact_urn?: string }): Promise<RegistryArtifactDetails | null> {
    const sha256 = input.sha256 ?? parseArtifactSha256(input.artifact_urn ?? '');
    if (!sha256) {
      return null;
    }

    const got = await this.readCasArtifact(sha256);
    if (!got) {
      return null;
    }

    const media_type = await this.resolveArtifactMediaType(sha256, got.record.media_type);
    return {
      sha256,
      size_bytes: got.record.size_bytes,
      content: new TextDecoder('utf-8', { fatal: false }).decode(got.bytes),
      content_truncated: false,
      digest_verified: got.digest_verified,
      ...(media_type ? { media_type } : {}),
    };
  }

  async getArtifactBytes(input: { sha256?: string; artifact_urn?: string }): Promise<RegistryArtifactBytes | null> {
    const sha256 = input.sha256 ?? parseArtifactSha256(input.artifact_urn ?? '');
    if (!sha256) {
      return null;
    }

    const got = await this.readCasArtifact(sha256);
    if (!got) {
      return null;
    }

    const media_type = await this.resolveArtifactMediaType(sha256, got.record.media_type);
    return {
      sha256,
      size_bytes: got.record.size_bytes,
      bytes: got.bytes,
      digest_verified: got.digest_verified,
      ...(media_type ? { media_type } : {}),
    };
  }

  async getArtifactReferences(input: {
    artifact_urn: string;
  }): Promise<{ references: RegistryArtifactReference[] } | null> {
    const artifactNode = await this.deps.graph.getNode(input.artifact_urn);
    if (!artifactNode || artifactNode.entity_type !== 'ARTIFACT') {
      return null;
    }

    const referencingEdges = await this.deps.graph.listEdgesTo(artifactNode.urn);
    const implementations = new Set(referencingEdges
      .filter((edge) => edge.predicate === 'sg:implementedBy' || edge.predicate === 'sg:definedBy')
      .map((edge) => edge.from_urn));
    const references: RegistryArtifactReference[] = [];
    const seen = new Set<string>();
    for (const edge of referencingEdges) {
      const from = edge.from_urn;
      if (!from.startsWith('urn:sg:skill-version:') && !from.startsWith('urn:sg:agent-version:')) {
        continue;
      }
      if (seen.has(from)) continue;
      const node = await this.deps.graph.getNode(from);
      if (!node || (node.entity_type !== 'SKILL_VERSION' && node.entity_type !== 'AGENT_VERSION')) {
        continue;
      }
      seen.add(from);
      const status = node.properties['lifecycle_status'] ?? node.properties['publication_status'];
      const revoked = isRevokedPublication(node.properties);
      references.push({
        publication_urn: node.urn,
        entity_type: node.entity_type,
        revoked,
        eligible: !revoked && (status === 'published' || status === 'certified'),
        implementation: implementations.has(from),
      });
    }
    references.sort((left, right) => left.publication_urn.localeCompare(right.publication_urn));
    return { references };
  }

  // Ingests a DSSE/in-toto attestation as publication evidence: the signature
  // is verified over the DSSE PAE bytes against a trusted key, the statement's
  // predicate type is recorded, subjects (when present) must match an artifact
  // of this publication, and only successfully verified evidence is stored.
  async attachAttestation(input: RegistryAttestationInput): Promise<{ attestation: RegistryAttestationRecord }> {
    const publication = await this.deps.graph.getNode(input.publication_urn);
    if (!publication || (publication.entity_type !== 'SKILL_VERSION' && publication.entity_type !== 'AGENT_VERSION')) {
      throw new RegistryCoreError('ATTESTATION_PUBLICATION_NOT_FOUND', 'Publication version not found.');
    }
    const status = lifecycleStatus(publication.properties);
    if (status !== 'published' && status !== 'certified' && status !== 'deprecated' && status !== 'revoked') {
      throw new RegistryCoreError(
        'ATTESTATION_CONFLICT',
        'Only published, certified, deprecated, or revoked versions can receive attestations.',
      );
    }

    const resolvedKey = await this.resolveTrustedPublicKeyMaterial(input.key_ref);
    if (!resolvedKey) {
      throw new RegistryCoreError(
        'ATTESTATION_TRUSTED_KEY_NOT_FOUND',
        `Trusted public key not available for ${input.key_ref}.`,
      );
    }

    const payloadBytes = Buffer.from(input.envelope.payload, 'base64');
    const payloadText = payloadBytes.toString('utf8');
    let statement: Record<string, unknown>;
    try {
      const parsed = JSON.parse(payloadText);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('not an object');
      }
      statement = parsed as Record<string, unknown>;
    } catch {
      throw new RegistryCoreError('ATTESTATION_PAYLOAD_INVALID', 'DSSE payload must be a JSON in-toto statement.');
    }

    const predicateType = stringOrUndefined(statement['predicateType']) ?? stringOrUndefined(input.predicate_type);
    if (!predicateType) {
      throw new RegistryCoreError(
        'ATTESTATION_PREDICATE_TYPE_REQUIRED',
        'Attestation predicate type is required (in-toto statement predicateType or predicate_type input).',
      );
    }

    const primarySignature = input.envelope.signatures[0];
    if (!primarySignature || !primarySignature.sig) {
      throw new RegistryCoreError('ATTESTATION_SIGNATURE_INVALID', 'DSSE envelope carries no signatures.');
    }
    let signatureValid = false;
    try {
      signatureValid = verifyDetachedSignatureBytes({
        algorithm: input.algorithm,
        public_key_pem: resolvedKey.public_key_pem,
        message: dssePae(input.envelope.payload_type, payloadText, payloadBytes.byteLength),
        signature: primarySignature.sig,
      });
    } catch {
      // Unsupported encodings and malformed keys are invalid signatures, not
      // internal errors.
      signatureValid = false;
    }
    if (!signatureValid) {
      throw new RegistryCoreError(
        'ATTESTATION_SIGNATURE_INVALID',
        'DSSE signature did not verify against the trusted key.',
      );
    }

    const subjectDigests = collectAttestationSubjectSha256(statement);
    const version =
      publication.entity_type === 'SKILL_VERSION'
        ? await this.getSkillVersionByUrn(publication.urn)
        : await this.getAgentVersionByUrn(publication.urn);
    const artifactDigests = new Set(
      (version?.artifacts ?? []).map((artifact) => artifact.sha256).filter((value): value is string => Boolean(value)),
    );
    let subjectBound = false;
    if (subjectDigests.length > 0) {
      subjectBound = subjectDigests.some((digest) => artifactDigests.has(digest));
      if (!subjectBound) {
        throw new RegistryCoreError(
          'ATTESTATION_SUBJECT_MISMATCH',
          'Attestation subjects do not match any artifact of this publication.',
        );
      }
    }

    const attachedAt = nowIso();
    const logicalKey = extractLogicalKeyFromPublicationUrn(publication.urn);
    const content = canonicalJsonString({
      envelope: {
        payload_type: input.envelope.payload_type,
        payload: input.envelope.payload,
        signatures: input.envelope.signatures,
      },
      signer: input.signer,
      key_ref: input.key_ref,
      algorithm: input.algorithm,
      predicate_type: predicateType,
      signature_valid: true,
      subject_bound: subjectBound,
      subject_digests: subjectDigests,
      attached_at: attachedAt,
      ...(input.note ? { note: input.note } : {}),
    });
    const artifact = await this.deps.cas.put({
      bytes: Buffer.from(content, 'utf8'),
      media_type: 'application/json',
      original_path: `generated/attestation/${sanitizePathSegment(logicalKey)}.json`,
    });
    const artifactNodeUrn = artifactUrn(artifact.sha256);
    await this.deps.graph.upsertNode({
      urn: artifactNodeUrn,
      entity_type: 'ARTIFACT',
      properties: {
        sha256: artifact.sha256,
        size_bytes: artifact.size_bytes,
        media_type: artifact.media_type,
        original_path: artifact.original_path,
        governance_role: 'attestation',
        signer: input.signer,
        key_ref: input.key_ref,
        algorithm: input.algorithm,
        predicate_type: predicateType,
        signature_valid: true,
        subject_bound: subjectBound,
        subject_digests: subjectDigests,
        attached_at: attachedAt,
        ...(input.note ? { note: input.note } : {}),
      },
    });
    await this.deps.graph.upsertEdge({
      from_urn: publication.urn,
      to_urn: artifactNodeUrn,
      predicate: 'sg:attestedBy',
      properties: {},
    });
    return {
      attestation: {
        artifact_urn: artifactNodeUrn,
        sha256: artifact.sha256,
        signer: input.signer,
        key_ref: input.key_ref,
        algorithm: input.algorithm,
        predicate_type: predicateType,
        signature_valid: true,
        subject_bound: subjectBound,
        subject_digests: subjectDigests,
        attached_at: attachedAt,
      },
    };
  }

  async listAttestations(input: {
    publication_urn: string;
  }): Promise<{ attestations: RegistryAttestationRecord[] } | null> {
    const publication = await this.deps.graph.getNode(input.publication_urn);
    if (!publication || (publication.entity_type !== 'SKILL_VERSION' && publication.entity_type !== 'AGENT_VERSION')) {
      return null;
    }
    const edges = await this.deps.graph.listEdgesFrom(publication.urn, 'sg:attestedBy');
    const attestations: RegistryAttestationRecord[] = [];
    for (const edge of edges) {
      const artifactNode = await this.deps.graph.getNode(edge.to_urn);
      if (!artifactNode || artifactNode.entity_type !== 'ARTIFACT') continue;
      const subjectDigests = Array.isArray(artifactNode.properties['subject_digests'])
        ? (artifactNode.properties['subject_digests'] as unknown[]).filter(
            (value): value is string => typeof value === 'string',
          )
        : [];
      attestations.push({
        artifact_urn: artifactNode.urn,
        sha256: stringOrUndefined(artifactNode.properties['sha256']) ?? parseArtifactSha256(artifactNode.urn) ?? '',
        signer: stringOrUndefined(artifactNode.properties['signer']) ?? '',
        key_ref: stringOrUndefined(artifactNode.properties['key_ref']) ?? '',
        algorithm: stringOrUndefined(artifactNode.properties['algorithm']) ?? '',
        predicate_type: stringOrUndefined(artifactNode.properties['predicate_type']) ?? '',
        signature_valid: artifactNode.properties['signature_valid'] === true,
        subject_bound: artifactNode.properties['subject_bound'] === true,
        subject_digests: subjectDigests,
        attached_at: stringOrUndefined(artifactNode.properties['attached_at']) ?? '',
      });
    }
    attestations.sort((left, right) => left.attached_at.localeCompare(right.attached_at));
    return { attestations };
  }

  // -------------------------------------------------------------------------
  // Threat-intel advisories
  // -------------------------------------------------------------------------

  async ingestAdvisory(
    input: import('../ports/registry-service.js').RegistryAdvisoryInput,
  ): Promise<{ advisory: import('../ports/registry-service.js').RegistryAdvisoryRecord }> {
    const mode = input.mode ?? 'report';
    const advisory = input.advisory;
    const existing = await this.findAdvisoryNode(advisory.advisory_id);
    if (existing) {
      throw new RegistryCoreError(
        'ADVISORY_EXISTS',
        `Advisory ${advisory.advisory_id} has already been ingested (${existing.urn}).`,
      );
    }
    const resolvedKey = await this.resolveTrustedPublicKeyMaterial(input.key_ref);
    if (!resolvedKey) {
      throw new RegistryCoreError(
        'ADVISORY_TRUSTED_KEY_NOT_FOUND',
        `Trusted public key not available for ${input.key_ref}.`,
      );
    }
    const canonical = canonicalJsonString(advisory);
    const signatureValid = verifyDetachedSignatureBytes({
      algorithm: input.algorithm,
      public_key_pem: resolvedKey.public_key_pem,
      message: canonical,
      signature: input.signature,
    });
    if (!signatureValid) {
      throw new RegistryCoreError(
        'ADVISORY_SIGNATURE_INVALID',
        'Advisory signature failed cryptographic verification over the canonical advisory document.',
      );
    }

    // Store the advisory document as immutable CAS evidence before applying
    // it, so revocations can reference the exact signed bytes.
    const artifact = await this.deps.cas.put({
      bytes: Buffer.from(canonical, 'utf8'),
      media_type: 'application/json',
      original_path: `generated/advisory/${sanitizePathSegment(advisory.advisory_id)}.json`,
    });
    const advisoryUrnValue = artifactUrn(artifact.sha256);

    const matches = await this.resolveAdvisoryMatches(advisory);
    const resolvedMatches: import('../ports/registry-service.js').RegistryAdvisoryMatch[] = [];
    for (const match of matches) {
      let outcome: import('../ports/registry-service.js').RegistryAdvisoryMatchOutcome = 'reported';
      let status = match.status;
      if (match.status === 'revoked') {
        outcome = 'already_revoked';
      } else if (
        match.status !== 'published' &&
        match.status !== 'certified' &&
        match.status !== 'deprecated'
      ) {
        outcome = 'not_revocable';
      } else if (mode === 'enforce') {
        const revokeReason = `auto-revoked by ${advisory.advisory_id} (${advisory.severity}): ${advisory.summary}`;
        if (match.entity_type === 'SKILL_VERSION') {
          await this.revokeSkillVersion({
            skill_key: match.logical_key,
            version: match.version,
            author: 'threat-intel',
            note: revokeReason,
          });
        } else {
          await this.revokeAgentVersion({
            agent_key: match.logical_key,
            version: match.version,
            author: 'threat-intel',
            note: revokeReason,
          });
        }
        await this.attachAdvisoryToPublication(match.publication_urn, advisoryUrnValue);
        outcome = 'revoked';
        status = 'revoked';
      }
      resolvedMatches.push({ ...match, status, outcome });
    }

    const ingestedAt = nowIso();
    await this.deps.graph.upsertNode({
      urn: advisoryUrnValue,
      entity_type: 'ARTIFACT',
      properties: {
        sha256: artifact.sha256,
        size_bytes: artifact.size_bytes,
        media_type: artifact.media_type,
        original_path: artifact.original_path,
        governance_role: 'advisory',
        advisory_id: advisory.advisory_id,
        advisory_source: advisory.source,
        advisory_severity: advisory.severity,
        advisory_summary: advisory.summary,
        ...(advisory.published_at ? { advisory_published_at: advisory.published_at } : {}),
        advisory_references: advisory.references ?? [],
        signer: input.signer,
        key_ref: input.key_ref,
        algorithm: input.algorithm,
        signature: input.signature,
        signature_valid: true,
        ingest_mode: mode,
        ingested_at: ingestedAt,
        advisory_matches: resolvedMatches,
        match_count: resolvedMatches.length,
      },
    });

    return {
      advisory: this.advisoryRecordFromNode({
        urn: advisoryUrnValue,
        properties: {
          sha256: artifact.sha256,
          advisory_id: advisory.advisory_id,
          advisory_source: advisory.source,
          advisory_severity: advisory.severity,
          advisory_summary: advisory.summary,
          ...(advisory.published_at ? { advisory_published_at: advisory.published_at } : {}),
          advisory_references: advisory.references ?? [],
          signer: input.signer,
          key_ref: input.key_ref,
          algorithm: input.algorithm,
          signature: input.signature,
          signature_valid: true,
          ingest_mode: mode,
          ingested_at: ingestedAt,
          advisory_matches: resolvedMatches,
        },
      }),
    };
  }

  async getAdvisory(input: {
    advisory_id: string;
  }): Promise<{ advisory: import('../ports/registry-service.js').RegistryAdvisoryRecord } | null> {
    const node = await this.findAdvisoryNode(input.advisory_id);
    if (!node) return null;
    return { advisory: this.advisoryRecordFromNode(node) };
  }

  async listAdvisories(input?: {
    limit?: number;
    offset?: number;
  }): Promise<{ advisories: import('../ports/registry-service.js').RegistryAdvisoryRecord[] }> {
    const nodes = await this.deps.graph.listNodesByType('ARTIFACT');
    const advisories = nodes
      .filter((node) => node.properties['governance_role'] === 'advisory')
      .map((node) => this.advisoryRecordFromNode(node))
      .sort((left, right) => right.ingested_at.localeCompare(left.ingested_at));
    const offset = input?.offset && input.offset > 0 ? input.offset : 0;
    const limit = input?.limit && input.limit > 0 ? input.limit : advisories.length;
    return { advisories: advisories.slice(offset, offset + limit) };
  }

  private async findAdvisoryNode(advisoryId: string) {
    const nodes = await this.deps.graph.listNodesByType('ARTIFACT');
    return (
      nodes.find(
        (node) =>
          node.properties['governance_role'] === 'advisory' &&
          node.properties['advisory_id'] === advisoryId,
      ) ?? null
    );
  }

  // Maps an advisory to publications: exact artifact digest matches first,
  // then identifier matches (skill/agent key with an optional version lock).
  private async resolveAdvisoryMatches(
    advisory: import('../ports/registry-service.js').RegistryAdvisoryDocument,
  ): Promise<import('../ports/registry-service.js').RegistryAdvisoryMatch[]> {
    const matches = new Map<string, import('../ports/registry-service.js').RegistryAdvisoryMatch>();
    const digestSet = new Set(
      (advisory.affected.artifact_sha256 ?? []).filter(
        (value) => typeof value === 'string' && value.length > 0,
      ),
    );
    if (digestSet.size > 0) {
      for (const node of await this.deps.graph.listNodesByType('SKILL_VERSION')) {
        const sha = stringOrUndefined(node.properties['artifact_sha256']);
        if (!sha || !digestSet.has(sha)) continue;
        const logicalKey =
          stringOrUndefined(node.properties['skill_key']) ?? extractLogicalKeyFromPublicationUrn(node.urn);
        matches.set(node.urn, {
          publication_urn: node.urn,
          entity_type: 'SKILL_VERSION',
          logical_key: logicalKey,
          version: versionFromProperties(node.properties),
          matched_by: 'artifact_sha256',
          status: lifecycleStatus(node.properties),
          outcome: 'reported',
        });
      }
      for (const node of await this.deps.graph.listNodesByType('AGENT_VERSION')) {
        const sha = stringOrUndefined(node.properties['artifact_sha256']);
        if (!sha || !digestSet.has(sha)) continue;
        const logicalKey =
          stringOrUndefined(node.properties['agent_key']) ?? extractLogicalKeyFromPublicationUrn(node.urn);
        matches.set(node.urn, {
          publication_urn: node.urn,
          entity_type: 'AGENT_VERSION',
          logical_key: logicalKey,
          version: versionFromProperties(node.properties),
          matched_by: 'artifact_sha256',
          status: lifecycleStatus(node.properties),
          outcome: 'reported',
        });
      }
    }
    for (const entry of advisory.affected.skills ?? []) {
      const versions = entry.version
        ? [await this.getSkillVersion({ skill_key: entry.skill_key, version: entry.version })]
        : (await this.listSkillVersions({ skill_key: entry.skill_key })).versions;
      for (const version of versions) {
        if (!version) continue;
        const urn = version.skill_version.urn;
        if (matches.has(urn)) continue;
        matches.set(urn, {
          publication_urn: urn,
          entity_type: 'SKILL_VERSION',
          logical_key: entry.skill_key,
          version: versionFromProperties(version.skill_version.properties),
          matched_by: 'identifier',
          status: lifecycleStatus(version.skill_version.properties),
          outcome: 'reported',
        });
      }
    }
    for (const entry of advisory.affected.agents ?? []) {
      const versions = entry.version
        ? [await this.getAgentVersion({ agent_key: entry.agent_key, version: entry.version })]
        : (await this.listAgentVersions({ agent_key: entry.agent_key })).versions;
      for (const version of versions) {
        if (!version) continue;
        const urn = version.agent_version.urn;
        if (matches.has(urn)) continue;
        matches.set(urn, {
          publication_urn: urn,
          entity_type: 'AGENT_VERSION',
          logical_key: entry.agent_key,
          version: versionFromProperties(version.agent_version.properties),
          matched_by: 'identifier',
          status: lifecycleStatus(version.agent_version.properties),
          outcome: 'reported',
        });
      }
    }
    return [...matches.values()].sort(
      (left, right) =>
        left.entity_type.localeCompare(right.entity_type) ||
        left.logical_key.localeCompare(right.logical_key) ||
        left.version - right.version,
    );
  }

  private async attachAdvisoryToPublication(publicationUrn: string, advisoryUrnValue: string): Promise<void> {
    const node = await this.deps.graph.getNode(publicationUrn);
    if (!node) return;
    await this.replaceSnapshot(node.properties, {
      urn: node.urn,
      entity_type: node.entity_type,
      properties: {
        ...node.properties,
        revocation_advisory_urn: advisoryUrnValue,
      },
    });
  }

  private advisoryRecordFromNode(node: { urn: string; properties: Record<string, unknown> }): import('../ports/registry-service.js').RegistryAdvisoryRecord {
    const severityValue = stringOrUndefined(node.properties['advisory_severity']);
    const severity: 'low' | 'moderate' | 'high' | 'critical' =
      severityValue === 'low' || severityValue === 'moderate' || severityValue === 'high' || severityValue === 'critical'
        ? severityValue
        : 'moderate';
    const references = Array.isArray(node.properties['advisory_references'])
      ? (node.properties['advisory_references'] as unknown[]).filter(
          (value): value is string => typeof value === 'string',
        )
      : [];
    const matches = Array.isArray(node.properties['advisory_matches'])
      ? (node.properties['advisory_matches'] as unknown[])
          .filter((value): value is Record<string, unknown> => Boolean(value) && typeof value === 'object')
          .map((match): import('../ports/registry-service.js').RegistryAdvisoryMatch => {
            const outcomeValue = match['outcome'];
            const outcome: import('../ports/registry-service.js').RegistryAdvisoryMatchOutcome =
              outcomeValue === 'revoked' || outcomeValue === 'already_revoked' || outcomeValue === 'not_revocable'
                ? outcomeValue
                : 'reported';
            return {
              publication_urn: String(match['publication_urn'] ?? ''),
              entity_type: match['entity_type'] === 'AGENT_VERSION' ? 'AGENT_VERSION' : 'SKILL_VERSION',
              logical_key: String(match['logical_key'] ?? ''),
              version: typeof match['version'] === 'number' ? match['version'] : 0,
              matched_by: match['matched_by'] === 'identifier' ? 'identifier' : 'artifact_sha256',
              status: String(match['status'] ?? ''),
              outcome,
            };
          })
      : [];
    const publishedAt = stringOrUndefined(node.properties['advisory_published_at']);
    return {
      advisory_urn: node.urn,
      advisory_sha256: stringOrUndefined(node.properties['sha256']) ?? parseArtifactSha256(node.urn) ?? '',
      advisory_id: stringOrUndefined(node.properties['advisory_id']) ?? '',
      source: stringOrUndefined(node.properties['advisory_source']) ?? '',
      severity,
      summary: stringOrUndefined(node.properties['advisory_summary']) ?? '',
      ...(publishedAt ? { published_at: publishedAt } : {}),
      references,
      signer: stringOrUndefined(node.properties['signer']) ?? '',
      key_ref: stringOrUndefined(node.properties['key_ref']) ?? '',
      algorithm: stringOrUndefined(node.properties['algorithm']) ?? '',
      signature: stringOrUndefined(node.properties['signature']) ?? '',
      signature_valid: node.properties['signature_valid'] === true,
      mode: node.properties['ingest_mode'] === 'enforce' ? 'enforce' : 'report',
      ingested_at: stringOrUndefined(node.properties['ingested_at']) ?? '',
      matches,
    };
  }

  private async hasBoundAttestation(
    verification: RegistryPublicationVerification | null | undefined,
    kind: 'build' | 'sbom',
  ): Promise<boolean> {
    if (!verification?.publication_envelope_artifact_sha256_matches || !verification.canonical_json_sha256_matches) return false;
    const { envelope } = verification;
    if (envelope.publication_envelope_artifact_urn !== artifactUrn(envelope.canonical_json_sha256)) return false;
    let frozen: Pick<typeof envelope, 'publication_urn' | 'artifacts'>;
    try {
      frozen = JSON.parse(envelope.canonical_json);
    } catch {
      return false;
    }
    if (frozen?.publication_urn !== envelope.publication_urn || !Array.isArray(frozen.artifacts)) return false;
    const digests = new Set(frozen.artifacts.map((artifact) => artifact?.sha256));
    for (const attestation of verification.attestations) {
      const accepted = kind === 'build'
        ? BUILD_PROVENANCE_PREDICATE_TYPES.has(attestation.predicate_type)
        : SBOM_PREDICATE_TYPES.has(attestation.predicate_type.trim().toLowerCase());
      if (!accepted || !attestation.signature_valid || !attestation.subject_bound ||
          attestation.artifact_urn !== artifactUrn(attestation.sha256) ||
          !attestation.subject_digests.some((digest) => digests.has(digest))) continue;
      try {
        const record = await this.loadSignatureDocument(attestation.artifact_urn);
        const payload = (record?.['envelope'] as { payload?: unknown } | undefined)?.payload;
        if (typeof payload !== 'string' || record?.['signature_valid'] !== true) continue;
        const statement = JSON.parse(Buffer.from(payload, 'base64').toString('utf8'));
        if (statement?.predicateType === attestation.predicate_type &&
            collectAttestationSubjectSha256(statement).some((digest) => digests.has(digest))) return true;
      } catch (err) {
        if (err instanceof SyntaxError || (err instanceof RegistryCoreError && err.code === 'ARTIFACT_DIGEST_MISMATCH')) continue;
        throw err;
      }
    }
    return false;
  }

  private async loadSignatureDocument(artifactUrnValue: string): Promise<Record<string, unknown> | null> {
    const sha256 = parseArtifactSha256(artifactUrnValue);
    if (!sha256) return null;
    const stored = await this.readCasArtifact(sha256);
    if (!stored || !stored.digest_verified) return null;
    try {
      const parsed = JSON.parse(new TextDecoder('utf-8', { fatal: false }).decode(stored.bytes)) as unknown;
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>)
        : null;
    } catch {
      return null;
    }
  }

  private async readCasArtifact(
    sha256: string,
  ): Promise<Awaited<ReturnType<ArtifactStore['getBySha256']>>> {
    try {
      return await this.deps.cas.getBySha256(sha256);
    } catch (err) {
      if (err instanceof CasIntegrityError) {
        throw new RegistryCoreError(
          'ARTIFACT_DIGEST_MISMATCH',
          `Artifact ${err.requested_sha256} failed its integrity check (computed ${err.computed_sha256}).`,
        );
      }
      throw err;
    }
  }

  // The CAS record carries media_type only for backends that persist it (S3
  // object content type). The ARTIFACT node is the durable record, so fall
  // back to it for filesystem-backed stores.
  private async resolveArtifactMediaType(sha256: string, casMediaType?: string): Promise<string | undefined> {
    if (casMediaType) return casMediaType;
    const node = await this.deps.graph.getNode(artifactUrn(sha256));
    return stringOrUndefined(node?.properties['media_type']);
  }

  private async resolveAndValidateSkillRefs(
    skillRefs: RegistrySkillRefInput[] | undefined,
  ): Promise<Array<{ skill_urn: string; skill_key?: string }> | undefined> {
    if (!skillRefs) return undefined;
    const normalized: Array<{ skill_urn: string; skill_key?: string }> = [];
    for (const ref of skillRefs) {
      const resolvedUrn = resolveSkillUrn(ref.skill_urn, ref.skill_key);
      const existingSkill = await this.deps.graph.getNode(resolvedUrn);
      if (!existingSkill || existingSkill.entity_type !== 'SKILL') {
        throw new RegistryCoreError('SKILL_NOT_FOUND', `Skill not found: ${ref.skill_key ?? ref.skill_urn}`);
      }

      const normalizedSkillKey = ref.skill_key ?? parseSkillKey(resolvedUrn);
      normalized.push({
        skill_urn: resolvedUrn,
        ...(toOptionalStringProp('skill_key', normalizedSkillKey)),
      });
    }
    return normalized;
  }

  private async matchesCreateAgentInput(existing: RegistryAgentDetails, input: CreateAgentInput): Promise<boolean> {
    const properties = existing.agent.properties;
    const existingSkillUrns = [...existing.skills.map((s) => s.skill_urn)].sort();
    const requestedSkillUrns = [
      ...((await this.resolveAndValidateSkillRefs(input.skill_refs)) ?? []).map((s) => s.skill_urn),
    ].sort();
    const existingArtifactSha = existing.artifacts[0]?.sha256;
    const requestedArtifactSha = input.artifact
      ? sha256Hex(decodeArtifactInput(input.artifact.content, input.artifact.encoding))
      : undefined;

    return (
      String(properties['agent_key'] ?? '') === input.agent_key &&
      (input.governance?.policy_version === undefined ||
        existing.active_version?.agent_version.properties['policy_version'] === input.governance.policy_version) &&
      (input.namespace_id === undefined || effectiveNamespaceId(properties) === input.namespace_id) &&
      stringOrUndefined(properties['harness_name']) === input.harness_name &&
      stringOrUndefined(properties['display_name']) === input.display_name &&
      stringOrUndefined(properties['description']) === input.description &&
      stringOrUndefined(properties['source_path']) === resolveAgentSourcePath(input) &&
      JSON.stringify(existingSkillUrns) === JSON.stringify(requestedSkillUrns) &&
      existingArtifactSha === requestedArtifactSha
    );
  }

  private async matchesCreateSkillInput(existing: RegistrySkillDetails, input: CreateSkillInput): Promise<boolean> {
    const properties = existing.skill.properties;
    const existingArtifactSha = existing.artifacts[0]?.sha256;
    const requestedArtifactSha = input.artifact
      ? sha256Hex(decodeArtifactInput(input.artifact.content, input.artifact.encoding))
      : undefined;

    return (
      String(properties['skill_key'] ?? '') === input.skill_key &&
      (input.namespace_id === undefined || effectiveNamespaceId(properties) === input.namespace_id) &&
      stringOrUndefined(properties['display_name']) === input.display_name &&
      stringOrUndefined(properties['description']) === input.description &&
      stringOrUndefined(properties['source_path']) === resolveSkillSourcePath(input) &&
      existingArtifactSha === requestedArtifactSha
    );
  }

  private async ensureLogicalSkill(input: {
    skill_key: string;
    namespace_id?: string;
    display_name?: string;
    description?: string;
    source_path?: string;
  }) {
    requestedNamespaceId(input.namespace_id);
    const skillNodeUrn = skillUrn(input.skill_key);
    const allocation = await this.deps.graph.insertNodeIfAbsent({
      urn: skillNodeUrn,
      entity_type: 'SKILL',
      properties: {
        skill_key: input.skill_key,
        namespace_id: namespaceIdOrDefault(input.namespace_id),
        ...(input.display_name ? { display_name: input.display_name } : {}),
        ...(input.description ? { description: input.description } : {}),
        ...(input.source_path ? { source_path: input.source_path } : {}),
      },
    });
    if (
      !allocation.created &&
      input.namespace_id !== undefined &&
      effectiveNamespaceId(allocation.node.properties) !== input.namespace_id
    ) {
      throw new RegistryCoreError('SKILL_CREATE_CONFLICT', 'Skill already exists with different state.');
    }
    return allocation.node;
  }

  private async getSkillVersionByUrn(
    skillVersionUrnValue: string,
    mode: 'any' | 'active' = 'any',
    onRevoked?: () => never,
  ): Promise<RegistrySkillVersionDetails | null> {
    const node = await this.deps.graph.getNode(skillVersionUrnValue);
    if (!node || node.entity_type !== 'SKILL_VERSION' || node.properties['draft_claim_sha256']) return null;
    if (mode === 'active' && !canActivate(node.properties, onRevoked)) return null;
    const artifactEdges = await this.deps.graph.listEdgesFrom(node.urn, 'sg:implementedBy');
    const upstreamVersionEdges = await this.deps.graph.listEdgesFrom(node.urn, 'sg:dependsOnVersion');
    const freshness = computeFreshness(freshnessInputFromProperties(node.properties));
    return {
      skill_version: { urn: node.urn, properties: node.properties },
      artifacts: artifactEdges.map((e) => ({
        artifact_urn: e.to_urn,
        ...(toOptionalStringProp('sha256', parseArtifactSha256(e.to_urn))),
      })),
      upstream_versions: upstreamVersionEdges.map((e) => ({
        skill_version_urn: e.to_urn,
      })),
      governance_artifacts: await this.loadGovernanceArtifacts(node.urn),
      ...(freshness ? { freshness } : {}),
    };
  }

  private async getAgentVersionByUrn(
    agentVersionUrnValue: string,
    mode: 'any' | 'active' = 'any',
    onRevoked?: () => never,
  ): Promise<RegistryAgentVersionDetails | null> {
    const node = await this.deps.graph.getNode(agentVersionUrnValue);
    if (!node || node.entity_type !== 'AGENT_VERSION' || node.properties['draft_claim_sha256']) return null;
    if (mode === 'active' && !canActivate(node.properties, onRevoked)) return null;
    const skillsEdges = await this.deps.graph.listEdgesFrom(node.urn, 'sg:usesSkill');
    const artifactEdges = await this.deps.graph.listEdgesFrom(node.urn, 'sg:definedBy');
    const harnessEdges = await this.deps.graph.listEdgesFrom(node.urn, 'sg:runsOn');
    const freshness = computeFreshness(freshnessInputFromProperties(node.properties));
    return {
      agent_version: { urn: node.urn, properties: node.properties },
      skills: skillsEdges.map((e) => ({
        skill_urn: e.to_urn,
        ...(toOptionalStringProp('skill_key', parseSkillKey(e.to_urn))),
      })),
      artifacts: artifactEdges.map((e) => ({
        artifact_urn: e.to_urn,
        ...(toOptionalStringProp('sha256', parseArtifactSha256(e.to_urn))),
      })),
      harnesses: harnessEdges.map((e) => ({
        harness_urn: e.to_urn,
        ...(toOptionalStringProp('harness_name', parseHarnessName(e.to_urn))),
      })),
      governance_artifacts: await this.loadGovernanceArtifacts(node.urn),
      ...(freshness ? { freshness } : {}),
    };
  }

  private async getRequiredSkillVersion(skillKey: string, version: number): Promise<RegistrySkillVersionDetails> {
    const got = await this.getSkillVersion({ skill_key: skillKey, version });
    if (!got) {
      throw new RegistryCoreError('SKILL_VERSION_NOT_FOUND', `Skill version not found: ${skillKey}@v${version}`);
    }
    return got;
  }

  private async transitionSkillVersion(input: SkillVersionOperationInput & {
    operation: RegistryOperationKind;
    allowCurrentStatuses: RegistryLifecycleStatus[];
    nextStatus: RegistryLifecycleStatus;
    allowedFrom?: RegistryLifecycleStatus[];
    activateIfMissing?: boolean;
    clearActiveIfTarget?: boolean;
    provUsedUrns?: string[];
  }): Promise<RegistryOperationResult<RegistrySkillVersionDetails>> {
    const version = await this.getRequiredSkillVersion(input.skill_key, input.version);
    const currentStatus = lifecycleStatus(version.skill_version.properties);

    if (input.allowCurrentStatuses.includes(currentStatus)) {
      const task = await this.createTask({
        operation: input.operation,
        author: input.author,
        target_urn: version.skill_version.urn,
        skill_key: input.skill_key,
        version: input.version,
        status: 'noop',
        ...(input.note ? { note: input.note } : {}),
      });
      return { task, result: version };
    }

    if (input.allowedFrom && !input.allowedFrom.includes(currentStatus)) {
      throw new RegistryCoreError(
        `SKILL_VERSION_${input.operation.toUpperCase()}_CONFLICT`,
        `Skill version cannot ${input.operation} from status ${currentStatus}.`,
      );
    }

    if (input.operation === 'publish') {
      await this.enforceHumanReviewGate({
        properties: version.skill_version.properties,
        errorCode: 'SKILL_VERSION_PUBLISH_CONFLICT',
        action: 'publish',
      });
      await this.enforcePublicationTrustGates({
        publication_urn: version.skill_version.urn,
        properties: version.skill_version.properties,
        operation: 'publish',
        errorCodePrefix: 'SKILL_VERSION',
      });
    }
    let publishUsedUrns: string[] = [];
    let preparedRecord: PreparedPublicationRecord | null = null;
    if (input.operation === 'publish' && input.prepared_publication_urn) {
      preparedRecord = await this.loadPreparedPublicationRecord({
        prepared_publication_urn: input.prepared_publication_urn,
        expected_publication_urn: version.skill_version.urn,
        errorPrefix: 'SKILL_VERSION',
      });
      await this.verifyPreparedPublicationRecord({
        record: preparedRecord,
        entity_type: 'SKILL_VERSION',
        logical_key: input.skill_key,
        logical_urn: skillUrn(input.skill_key),
        publication_urn: version.skill_version.urn,
        version_properties: version.skill_version.properties,
        artifacts: version.artifacts,
        author: input.author,
        ...(input.note ? { note: input.note } : {}),
        ...(input.governance ? { governance: input.governance } : {}),
        activate_if_missing: true,
        errorPrefix: 'SKILL_VERSION',
      });
      if (input.signatures && input.signatures.length > 0) {
        await this.validatePreparedPublicationSignatures({
          logical_key: input.skill_key,
          candidate: preparedRecord.candidate,
          signatures: input.signatures,
          errorPrefix: 'SKILL_VERSION',
        });
      }
    }
    if (input.operation === 'publish' && !preparedRecord && input.signatures && input.signatures.length > 0) {
      throw new RegistryCoreError(
        'SKILL_VERSION_SIGNATURES_REQUIRE_PREPARED',
        'Detached signatures at publish require a prepared publication.',
      );
    }
    const publication =
      input.operation === 'publish'
        ? preparedRecord
          ? {
              properties: preparedRecord.candidate.properties,
              taskEvidence: taskEvidenceFromPublicationProperties(preparedRecord.candidate.properties),
            }
          : ensureSkillGovernanceReady({
              version,
              actor: input.author,
              ...(input.governance ? { governance: input.governance } : {}),
              ...(input.note ? { note: input.note } : {}),
            })
        : undefined;
    const previousActive =
      input.operation === 'promote'
        ? await this.getActiveSkillVersion({ skill_key: input.skill_key })
        : null;

    const updatedProps = preparedRecord
      ? { ...preparedRecord.candidate.properties }
      : {
          ...version.skill_version.properties,
          ...(publication?.properties ?? {}),
          lifecycle_status: input.nextStatus,
          ...(input.clearActiveIfTarget ? { active: false } : {}),
          // A completed validation is a verification moment; it is recorded
          // on the node so freshness has a basis for validated-but-not-yet-
          // published versions. Draft->validated/rejected->validated only —
          // re-validations of live versions stay noops (no silent mutation).
          ...(input.operation === 'validate' ? { validated_at: nowIso() } : {}),
          updated_at: nowIso(),
        };
    const next: GraphNode = { urn: version.skill_version.urn, entity_type: 'SKILL_VERSION', properties: updatedProps };
    if (input.activateIfMissing) {
      await this.setActivePublication(skillUrn(input.skill_key), {
        expected: version.skill_version.properties, next, prepared: !!preparedRecord,
      });
    } else {
      await this.replaceSnapshot(version.skill_version.properties, next);
    }

    if (input.operation === 'publish' && publication) {
      const governanceArtifacts = preparedRecord
        ? await this.materializePreparedGovernanceArtifacts({
            entity_type: 'SKILL_VERSION',
            logical_key: input.skill_key,
            publication_urn: version.skill_version.urn,
            candidate: preparedRecord.candidate,
            properties: preparedRecord.candidate.properties,
            pinned_artifact_append_intents: preparedRecord.pinned.artifact_append_intents,
            errorPrefix: 'SKILL_VERSION',
          })
        : await this.buildGovernanceArtifactsForPublication({
            entity_type: 'SKILL_VERSION',
            logical_key: input.skill_key,
            publication_urn: version.skill_version.urn,
            actor: publication.properties['publisher'] as string,
            policy_version: publication.properties['policy_version'] as string,
            validation_report: publication.properties['validation_report'] as string,
          });
      await this.attachGovernanceArtifacts(version.skill_version.urn, governanceArtifacts);
      publishUsedUrns = governanceArtifacts.map((artifact) => artifact.artifact_urn);
      if (!preparedRecord?.pinned.append_intent) {
        await this.recordPublicationAppendIntent({
          publication_urn: version.skill_version.urn,
          logical_key: input.skill_key,
          entity_type: 'SKILL_VERSION',
          note: 'skill publication',
        });
      }
      // Canonical RDF (RDFC-1.0) projection of the published graph for
      // semantic signatures, stored as a CAS artifact with its digest
      // recorded on the version.
      // Project from the current node state (post-activation), not the
      // stale pre-publish property set, so the recorded semantic digest
      // matches later re-projection at verification time.
      const projectionNode = await this.deps.graph.getNode(version.skill_version.urn);
      const canonicalRdf = await this.publishCanonicalRdfArtifact({
        publication_urn: version.skill_version.urn,
        logical_urn: skillUrn(input.skill_key),
        properties: projectionNode?.properties ?? updatedProps,
      });
      const nodeWithRdf = await this.deps.graph.getNode(version.skill_version.urn);
      if (nodeWithRdf) {
        await this.replaceSnapshot(nodeWithRdf.properties, {
          urn: nodeWithRdf.urn,
          entity_type: nodeWithRdf.entity_type,
          properties: {
            ...nodeWithRdf.properties,
            canonical_rdf_sha256: canonicalRdf.sha256,
            canonical_rdf_artifact_urn: canonicalRdf.artifact_urn,
          },
        });
      }
      // Freeze the publication envelope bytes as a CAS artifact. The frozen
      // payload is what the publication envelope endpoint serves from here
      // on, so later evidence attachment cannot invalidate signatures.
      const frozenEnvelope = await this.freezePublicationEnvelope({
        publication_urn: version.skill_version.urn,
        entity_type: 'SKILL_VERSION',
        logical_key: input.skill_key,
      });
      if (frozenEnvelope) publishUsedUrns.push(frozenEnvelope.artifact_urn);
      if (
        preparedRecord &&
        frozenEnvelope &&
        frozenEnvelope.sha256 !== preparedRecord.candidate.canonical_json_sha256
      ) {
        throw new RegistryCoreError(
          'SKILL_VERSION_PUBLISH_PREPARED_STALE',
          'Frozen envelope diverged from the prepared candidate.',
        );
      }
      if (preparedRecord && input.signatures && input.signatures.length > 0) {
        const signatureUrns = await this.attachPublicationSignatures({
          publication_urn: version.skill_version.urn,
          logical_key: input.skill_key,
          candidate: preparedRecord.candidate,
          candidate_properties: preparedRecord.candidate.properties,
          signatures: input.signatures,
          errorPrefix: 'SKILL_VERSION',
        });
        publishUsedUrns.push(...signatureUrns);
      }
    }

    if (input.clearActiveIfTarget) {
      await this.clearActivePublication(skillUrn(input.skill_key), version.skill_version.urn);
    }

    if (input.operation === 'promote' && previousActive && previousActive.skill_version.urn !== version.skill_version.urn) {
      await this.replaceSnapshot(previousActive.skill_version.properties, {
        urn: previousActive.skill_version.urn,
        entity_type: 'SKILL_VERSION',
        properties: {
          ...previousActive.skill_version.properties,
          publication_status: 'superseded',
          superseded_by_version_urn: version.skill_version.urn,
          superseded_at: nowIso(),
          active: false,
        },
      });
      await this.deps.graph.upsertEdge({
        from_urn: version.skill_version.urn,
        to_urn: previousActive.skill_version.urn,
        predicate: 'sg:supersedesVersion',
        properties: {},
      });
    }

    const result = await this.getRequiredSkillVersion(input.skill_key, input.version);
    const task = await this.createTask({
      operation: input.operation,
      author: input.author,
      target_urn: version.skill_version.urn,
      skill_key: input.skill_key,
      version: input.version,
      status: 'completed',
      prov_used_urns: [...(input.provUsedUrns ?? []), ...publishUsedUrns],
      ...(input.note ? { note: input.note } : {}),
      ...(publication?.taskEvidence ?? {}),
    });
    return { task, result };
  }

  private async replaceSnapshot(expected: GraphNode['properties'], next: GraphNode): Promise<void> {
    const { updated } = await this.deps.graph.replaceNodeIfUnchanged(next, {
      entity_type: next.entity_type,
      properties: expected,
    });
    if (!updated) {
      throw new RegistryCoreError(`${next.entity_type}_WRITE_CONFLICT`, 'Publication changed during the operation.');
    }
  }

  private async setActivePublication(
    logicalUrn: string,
    target: string | { expected: GraphNode['properties']; next: GraphNode; prepared: boolean },
    previous?: Pick<GraphNode, 'urn' | 'properties'>,
  ): Promise<void> {
    const logical = await this.deps.graph.getNode(logicalUrn);
    const publication = typeof target === 'string' ? undefined : target;
    const version = typeof target === 'string' ? await this.deps.graph.getNode(target) : target.next;
    if (!logical) throw new RegistryCoreError('PUBLICATION_NOT_FOUND', 'Logical publication not found.');
    if (
      !version ||
      version.entity_type !== `${logical.entity_type}_VERSION` ||
      !canActivate(version.properties) ||
      (previous && logical.properties['active_version_urn'] !== previous.urn)
    ) {
      throw new RegistryCoreError(`${logical.entity_type}_VERSION_WRITE_CONFLICT`, 'Publication cannot be activated.');
    }
    if (!previous) {
      const pointer = stringOrUndefined(logical.properties['active_version_urn']);
      const current = pointer ? await this.deps.graph.getNode(pointer) : null;
      const activate = !current || !canActivate(current.properties);
      if (publication?.prepared && activate !== (version.properties['active'] === true)) {
        throw new RegistryCoreError(`${version.entity_type}_PUBLISH_PREPARED_STALE`, 'Active selection changed.');
      }
      if (!activate && publication) return this.replaceSnapshot(publication.expected, version);
      const status = current?.properties['lifecycle_status'];
      if (!activate || status === 'draft' || status === 'validated') {
        throw new RegistryCoreError(`${version.entity_type}_WRITE_CONFLICT`, 'Active selection changed.');
      }
    }
    const versionUrn = version.urn;
    const selected = { ...logical.properties, active_version_urn: versionUrn };
    const activated = { ...version.properties, active: true };
    await this.replaceSnapshot(logical.properties, { ...logical, properties: selected });
    let activatedTarget = false;
    try {
      await this.replaceSnapshot(publication?.expected ?? version.properties, { ...version, properties: activated });
      if (!previous) return;
      activatedTarget = true;
      await this.replaceSnapshot(previous.properties, {
        urn: previous.urn,
        entity_type: version.entity_type,
        properties: {
          ...previous.properties,
          publication_status: 'superseded',
          superseded_by_version_urn: versionUrn,
          superseded_at: nowIso(),
          active: false,
        },
      });
    } catch (error) {
      const prior = previous && await this.deps.graph.getNode(previous.urn);
      if (prior && canActivate(prior.properties)) {
        await this.replaceSnapshot(selected, logical);
      } else {
        await this.clearActivePublication(logicalUrn, versionUrn);
      }
      if (activatedTarget) await this.replaceSnapshot(activated, version);
      throw error;
    }
    await this.deps.graph.upsertEdge({
      from_urn: versionUrn,
      to_urn: previous.urn,
      predicate: 'sg:supersedesVersion',
      properties: {},
    });
  }

  private async clearActivePublication(logicalUrn: string, versionUrn: string): Promise<void> {
    const logical = await this.deps.graph.getNode(logicalUrn);
    if (logical?.properties['active_version_urn'] !== versionUrn) return;
    const { active_version_urn: _active, ...properties } = logical.properties;
    await this.replaceSnapshot(logical.properties, { ...logical, properties });
  }

  private async findMatchingDraft(
    skillKey: string,
    identity: GraphNode['properties'],
  ) {
    const { versions } = await this.listSkillVersions({ skill_key: skillKey });
    return {
      versions: versions.map(({ skill_version }) => getVersionNumber(skill_version.properties)),
      matchingDraft: versions.find((version) => matchesDraft(version.skill_version.properties, identity)),
    };
  }

  private async createTask(input: {
    operation: RegistryOperationKind;
    author: string;
    target_urn: string;
    skill_key?: string;
    agent_key?: string;
    version: number;
    status: 'completed' | 'noop';
    commit_sha?: string;
    git_tag?: string;
    artifact_signature?: string;
    artifact_sha256?: string;
    note?: string;
    publisher?: string;
    policy_version?: string;
    validation_status?: string;
    validation_report?: string;
    validation_failures?: string;
    canonical_json_sha256?: string;
    signature_ref?: string;
    approved_by?: string;
    approved_role?: string;
    prov_used_urns?: string[];
    prov_associated_agents?: Array<{ agent: string; role: string }>;
    auto_recertify_job?: import('../ports/registry-service.js').RegistryAutoRecertifyOperationContext;
  }): Promise<RegistryTaskDetails> {
    const task_id = randomUUID();
    const urn = taskUrn(task_id);
    const occurredAt = nowIso();
    const autoJob = input.auto_recertify_job;
    const taskPolicyVersion = input.policy_version ?? autoJob?.policy_version;
    const autoJobProperties = autoJob
      ? {
          job_origin: 'auto_recertify',
          job_id: autoJob.job_id,
          job_window_key: autoJob.window_key,
          policy_snapshot_sha256: autoJob.policy_snapshot_sha256,
        }
      : {};
    await this.deps.graph.upsertNode({
      urn,
      entity_type: 'TASK',
      properties: {
        task_id,
        operation: input.operation,
        status: input.status === 'completed' ? 'pending' : input.status,
        author: input.author,
        occurred_at: occurredAt,
        ...(input.skill_key ? { skill_key: input.skill_key } : {}),
        ...(input.agent_key ? { agent_key: input.agent_key } : {}),
        version: input.version,
        ...(input.commit_sha ? { commit_sha: input.commit_sha } : {}),
        ...(input.git_tag ? { git_tag: input.git_tag } : {}),
        ...(input.artifact_signature ? { artifact_signature: input.artifact_signature } : {}),
        ...(input.artifact_sha256 ? { artifact_sha256: input.artifact_sha256 } : {}),
        ...(input.note ? { note: input.note } : {}),
        ...(input.publisher ? { publisher: input.publisher } : {}),
        ...(taskPolicyVersion ? { policy_version: taskPolicyVersion } : {}),
        ...autoJobProperties,
        ...(input.validation_status ? { validation_status: input.validation_status } : {}),
        ...(input.validation_report ? { validation_report: input.validation_report } : {}),
        ...(input.validation_failures ? { validation_failures: input.validation_failures } : {}),
        ...(input.canonical_json_sha256 ? { canonical_json_sha256: input.canonical_json_sha256 } : {}),
        ...(input.signature_ref ? { signature_ref: input.signature_ref } : {}),
        ...(input.approved_by ? { approved_by: input.approved_by } : {}),
        ...(input.approved_role ? { approved_role: input.approved_role } : {}),
      },
    });
    await this.deps.graph.upsertEdge({
      from_urn: urn,
      to_urn: input.target_urn,
      predicate: 'sg:targets',
      properties: {},
    });

    // PROV-O structure: the TASK is the prov:Activity, the target version
    // is a prov:Entity it generated, actors are prov:Agent records, and
    // policy/ontology packages and reports are prov:used entities.
    await this.deps.graph.upsertEdge({
      from_urn: input.target_urn,
      to_urn: urn,
      predicate: 'prov:wasGeneratedBy',
      properties: {},
    });
    const associatedAgents = [
      { agent: input.author, role: 'author' },
      ...(input.prov_associated_agents ?? []),
    ];
    for (const associated of associatedAgents) {
      const agentNodeUrn = provAgentUrn(associated.agent);
      await this.deps.graph.upsertNode({
        urn: agentNodeUrn,
        entity_type: 'PROV_AGENT',
        properties: { agent_name: associated.agent },
      });
      await this.deps.graph.upsertEdge({
        from_urn: urn,
        to_urn: agentNodeUrn,
        predicate: 'prov:wasAssociatedWith',
        properties: { role: associated.role },
      });
    }
    for (const usedUrn of input.prov_used_urns ?? []) {
      await this.deps.graph.upsertEdge({
        from_urn: urn,
        to_urn: usedUrn,
        predicate: 'prov:used',
        properties: {},
      });
    }

    // Transparency logging: every completed lifecycle operation emits a
    // canonical governance event, stored as an immutable CAS artifact and
    // appended to the internal append-only Merkle log. Noop (idempotent
    // replay) tasks do not emit events.
    if (input.status === 'completed') {
      await this.appendGovernanceEvent({
        operation: input.operation,
        author: input.author,
        occurred_at: occurredAt,
        task_urn: urn,
        target_urn: input.target_urn,
        ...(input.skill_key ? { skill_key: input.skill_key } : {}),
        ...(input.agent_key ? { agent_key: input.agent_key } : {}),
        ...(taskPolicyVersion ? { policy_version: taskPolicyVersion } : {}),
        ...(input.canonical_json_sha256 ? { envelope_sha256: input.canonical_json_sha256 } : {}),
        ...(autoJob ? { auto_recertify_job: autoJob } : {}),
      });
    }

    return {
      task: {
        urn,
        properties: {
          task_id,
          operation: input.operation,
          status: input.status,
          author: input.author,
          occurred_at: occurredAt,
          ...(input.skill_key ? { skill_key: input.skill_key } : {}),
          ...(input.agent_key ? { agent_key: input.agent_key } : {}),
          version: input.version,
          ...(input.commit_sha ? { commit_sha: input.commit_sha } : {}),
          ...(input.git_tag ? { git_tag: input.git_tag } : {}),
          ...(input.artifact_signature ? { artifact_signature: input.artifact_signature } : {}),
          ...(input.artifact_sha256 ? { artifact_sha256: input.artifact_sha256 } : {}),
          ...(input.note ? { note: input.note } : {}),
          ...(input.publisher ? { publisher: input.publisher } : {}),
          ...(taskPolicyVersion ? { policy_version: taskPolicyVersion } : {}),
          ...autoJobProperties,
          ...(input.validation_status ? { validation_status: input.validation_status } : {}),
          ...(input.validation_report ? { validation_report: input.validation_report } : {}),
          ...(input.validation_failures ? { validation_failures: input.validation_failures } : {}),
          ...(input.canonical_json_sha256 ? { canonical_json_sha256: input.canonical_json_sha256 } : {}),
          ...(input.signature_ref ? { signature_ref: input.signature_ref } : {}),
          ...(input.approved_by ? { approved_by: input.approved_by } : {}),
          ...(input.approved_role ? { approved_role: input.approved_role } : {}),
        },
      },
      targets: [{ target_urn: input.target_urn }],
    };
  }

  private async appendGovernanceEvent(input: {
    operation: string;
    author: string;
    occurred_at: string;
    task_urn: string;
    target_urn: string;
    skill_key?: string;
    agent_key?: string;
    policy_version?: string;
    envelope_sha256?: string;
    auto_recertify_job?: import('../ports/registry-service.js').RegistryAutoRecertifyOperationContext;
  }) {
    const targetNode = await this.deps.graph.getNode(input.target_urn);
    if (!targetNode || (targetNode.entity_type !== 'SKILL_VERSION' && targetNode.entity_type !== 'AGENT_VERSION')) {
      throw new RegistryCoreError('GOVERNANCE_LOG_INVALID', 'Missing governance event target.');
    }
    const logicalUrn = input.skill_key
      ? skillUrn(input.skill_key)
      : input.agent_key
        ? agentUrn(input.agent_key)
        : undefined;
    if (!logicalUrn) throw new RegistryCoreError('GOVERNANCE_LOG_INVALID', 'Missing governance event identity.');
    const policyVersion =
      input.auto_recertify_job?.policy_version ??
      input.policy_version ??
      stringOrUndefined(targetNode.properties['policy_version']);
    const ontologyVersion = stringOrUndefined(targetNode.properties['ontology_version']);
    const envelopeSha = input.envelope_sha256 ?? stringOrUndefined(targetNode.properties['canonical_json_sha256']);
    const autoJob = input.auto_recertify_job;

    // Canonical (RFC 8785 JCS) governance event JSON + SHA-256 digest.
    const canonical = canonicalJsonString({
      event_type: input.operation,
      publication_urn: input.target_urn,
      logical_urn: logicalUrn,
      entity_type: targetNode.entity_type,
      actor: input.author,
      occurred_at: input.occurred_at,
      task_urn: input.task_urn,
      ...(policyVersion ? { policy_version: policyVersion } : {}),
      ...(ontologyVersion ? { ontology_version: ontologyVersion } : {}),
      ...(envelopeSha ? { envelope_sha256: envelopeSha } : {}),
      ...(autoJob
        ? {
            job_origin: 'auto_recertify',
            job_id: autoJob.job_id,
            job_window_key: autoJob.window_key,
            policy_snapshot_sha256: autoJob.policy_snapshot_sha256,
          }
        : {}),
    });
    const eventSha = sha256Hex(Buffer.from(canonical, 'utf8'));

    // WORM-friendly evidence retention: the event document lives in the
    // content-addressed store, immutable by construction.
    const artifact = await this.deps.cas.put({
      bytes: Buffer.from(canonical, 'utf8'),
      media_type: 'application/json',
      original_path: `generated/governance-event/${sanitizePathSegment(input.target_urn)}.json`,
    });
    const eventArtifactUrn = artifactUrn(artifact.sha256);
    await this.deps.graph.upsertNode({
      urn: eventArtifactUrn,
      entity_type: 'ARTIFACT',
      properties: {
        sha256: artifact.sha256,
        size_bytes: artifact.size_bytes,
        media_type: artifact.media_type,
        original_path: artifact.original_path,
        governance_role: 'governance_event',
        event_type: input.operation,
        publication_urn: input.target_urn,
        task_urn: input.task_urn,
      },
    });

    const leafHash = rfc6962LeafHash(canonical).toString('hex');
    const { tree_size: treeSize, root_hash: rootHash } = await this.replaceNodeAtomically(
      GOVERNANCE_LOG_URN,
      'GOVERNANCE_LOG',
      (previous) => {
        const hashes = previous ? previous['leaf_hashes'] : [];
        const events = previous ? previous['event_artifact_urns'] : [];
        if (
          !Array.isArray(hashes) || !Array.isArray(events) ||
          hashes.length !== events.length ||
          !hashes.every((hash) => typeof hash === 'string' && /^[0-9a-f]{64}$/.test(hash)) ||
          !events.every((urn) => typeof urn === 'string' && /^urn:sg:artifact:sha256:[0-9a-f]{64}$/.test(urn)) ||
          (previous && (
            hashes.length === 0 ||
            previous['tree_size'] !== hashes.length ||
            previous['root_hash'] !== computeMerkleRoot(hashes)
          ))
        ) {
          throw new RegistryCoreError('GOVERNANCE_LOG_INVALID', 'Cannot append to an inconsistent governance log.');
        }
        const leafHashes = [...hashes, leafHash];
        return {
          log_id: 'registry-governance',
          log_type: 'internal-merkle',
          tree_size: leafHashes.length,
          root_hash: computeMerkleRoot(leafHashes),
          leaf_hashes: leafHashes,
          event_artifact_urns: [...events, eventArtifactUrn],
          updated_at: nowIso(),
        };
      },
    );

    // Record the log position on the TASK for forensic inspection.
    const taskNode = await this.deps.graph.getNode(input.task_urn);
    if (taskNode?.entity_type !== 'TASK') {
      throw new RegistryCoreError('GOVERNANCE_LOG_INVALID', 'Missing governance event task.');
    }
    await this.deps.graph.upsertNode({
      ...taskNode,
      properties: {
        ...taskNode.properties,
        status: 'completed',
        governance_event_artifact_urn: eventArtifactUrn,
        governance_event_sha256: eventSha,
        log_leaf_index: treeSize - 1,
        log_tree_size: treeSize,
        log_root_hash: rootHash,
      },
    });

    // Stage the event digest through the Tessera sidecar when configured,
    // anchoring the internal log to the external transparency backend.
    if (this.deps.appendIntentPublisher) {
      try {
        await this.deps.appendIntentPublisher.publishAppendIntent({
          source_urn: input.target_urn,
          source_type: 'governance_event',
          digest: eventSha,
          digest_algorithm: 'sha256',
          content_type: 'application/json',
          note: `governance event: ${input.operation}`,
          payload: {
            event_type: input.operation,
            publication_urn: input.target_urn,
            task_urn: input.task_urn,
            event_artifact_urn: eventArtifactUrn,
            log_leaf_index: treeSize - 1,
            log_tree_size: treeSize,
            log_root_hash: rootHash,
          },
        });
      } catch {
        // Sidecar staging is best-effort; the internal log remains the
        // registry's own append-only record of governance events.
      }
    }
  }

  // Reconciles the registry-recorded transparency append intents for a
  // publication against the native companion log: re-fetches each log entry,
  // re-derives the record digest and leaf hash, validates the RFC 6962
  // inclusion proof against the signed checkpoint, and stores the outcome as
  // CAS evidence linked from the publication version.
  async reconcilePublicationTransparency(input: {
    publication_urn: string;
  }): Promise<import('../ports/registry-service.js').RegistryTransparencyReconciliation> {
    const reconciler = this.deps.transparencyReconciler;
    if (!reconciler) {
      throw new RegistryCoreError(
        'TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED',
        'Transparency reconciliation requires TESSERA_SIDECAR_URL, TRANSPARENCY_APPEND_LOG_ID, and TESSERA_LOG_PUBLIC_KEY.',
      );
    }
    const isSkill = input.publication_urn.startsWith('urn:sg:skill-version:');
    const isAgent = input.publication_urn.startsWith('urn:sg:agent-version:');
    if (!isSkill && !isAgent) {
      throw new RegistryCoreError(
        'TRANSPARENCY_RECONCILIATION_INVALID',
        `Unsupported publication URN: ${input.publication_urn}`,
      );
    }
    const logicalKey = extractLogicalKeyFromPublicationUrn(input.publication_urn);
    const versionNumber = extractVersionFromPublicationUrn(input.publication_urn);
    const details = isSkill
      ? await this.getSkillVersion({ skill_key: logicalKey, version: versionNumber })
      : await this.getAgentVersion({ agent_key: logicalKey, version: versionNumber });
    if (!details) {
      throw new RegistryCoreError('PUBLICATION_NOT_FOUND', `Publication not found: ${input.publication_urn}`);
    }
    const versionNode = 'skill_version' in details ? details.skill_version : details.agent_version;

    const intents: Array<import('../ports/registry-service.js').RegistryTransparencyAppendIntentRef> = [];
    const publicationIntent = readTransparencyAppendIntentFromProperties(versionNode.properties);
    if (publicationIntent) intents.push(publicationIntent);
    for (const artifact of details.governance_artifacts) {
      if (artifact.transparency_append_intent) intents.push(artifact.transparency_append_intent);
    }
    // Evidence artifacts outside the envelope refs: provenance signatures
    // (plus the export each signature binds, found via provenance_sha256) and
    // validation-report RDF artifacts.
    const provenanceSignatureEdges = await this.deps.graph.listEdgesFrom(
      input.publication_urn,
      'sg:hasProvenanceSignature',
    );
    for (const edge of provenanceSignatureEdges) {
      const node = await this.deps.graph.getNode(edge.to_urn);
      if (!node) continue;
      const signatureIntent = readTransparencyAppendIntentFromProperties(node.properties);
      if (signatureIntent) intents.push(signatureIntent);
      const provenanceSha = stringOrUndefined(node.properties['provenance_sha256']);
      if (provenanceSha && /^[0-9a-f]{64}$/.test(provenanceSha)) {
        const exportNode = await this.deps.graph.getNode(artifactUrn(provenanceSha));
        const exportIntent = exportNode ? readTransparencyAppendIntentFromProperties(exportNode.properties) : null;
        if (exportIntent) intents.push(exportIntent);
      }
    }
    const reportRdfEdges = await this.deps.graph.listEdgesFrom(input.publication_urn, 'sg:hasValidationReportRdf');
    for (const edge of reportRdfEdges) {
      const node = await this.deps.graph.getNode(edge.to_urn);
      const intent = node ? readTransparencyAppendIntentFromProperties(node.properties) : null;
      if (intent) intents.push(intent);
    }
    const reportSignatureEdges = await this.deps.graph.listEdgesFrom(input.publication_urn, 'sg:hasReportSignature');
    for (const edge of reportSignatureEdges) {
      const node = await this.deps.graph.getNode(edge.to_urn);
      const intent = node ? readTransparencyAppendIntentFromProperties(node.properties) : null;
      if (intent) intents.push(intent);
    }
    const uniqueIntents = [...new Map(intents.map((intent) => [intent.request_id, intent])).values()];

    const reconciledAt = nowIso();
    const keyHint = reconciler.public_key_pem ? keyHintForPublicKeyPem(reconciler.public_key_pem) : null;
    const outcomes: import('../ports/registry-service.js').RegistryTransparencyReconciliationOutcome[] = [];
    for (const intent of uniqueIntents) {
      const base = {
        source_type: intent.source_type,
        request_id: intent.request_id,
        request_record_sha256: intent.request_record_sha256,
        s3_uri: intent.s3_uri,
        ...(typeof intent.tessera_entry_index === 'number'
          ? { tessera_entry_index: intent.tessera_entry_index }
          : {}),
        ...(intent.tessera_submission_status
          ? { tessera_submission_status: intent.tessera_submission_status }
          : {}),
      };
      if (typeof intent.tessera_entry_index !== 'number') {
        outcomes.push({
          ...base,
          status: 'not_submitted',
          checks: [],
          ...(intent.tessera_submission_error ? { error: intent.tessera_submission_error } : {}),
        });
        continue;
      }
      let entry: Record<string, unknown>;
      try {
        entry = await reconciler.fetchLogEntry({
          log_id: intent.log_id,
          entry_index: intent.tessera_entry_index,
        });
      } catch (err) {
        outcomes.push({
          ...base,
          status: 'fetch_failed',
          checks: [],
          error: err instanceof Error ? err.message : 'transparency log entry fetch failed',
        });
        continue;
      }
      const checks = checkReconciledLogEntry({
        entry,
        intent,
        ...(reconciler.public_key_pem ? { publicKeyPem: reconciler.public_key_pem } : {}),
        ...(reconciler.note_verifier_key ? { noteVerifierKey: reconciler.note_verifier_key } : {}),
        keyHint,
      });
      outcomes.push({
        ...base,
        status: checks.every((check) => check.ok) ? 'verified' : 'mismatch',
        checks,
      });
    }

    const status: import('../ports/registry-service.js').RegistryTransparencyReconciliation['status'] =
      outcomes.some((outcome) => outcome.status === 'mismatch')
        ? 'mismatch'
        : outcomes.length > 0 && outcomes.every((outcome) => outcome.status === 'verified')
          ? 'verified'
          : 'incomplete';

    const evidenceContent = canonicalJsonString({
      publication_urn: input.publication_urn,
      log_id: intents[0]?.log_id ?? null,
      reconciled_at: reconciledAt,
      status,
      outcomes,
    });
    const evidence = await this.deps.cas.put({
      bytes: Buffer.from(evidenceContent, 'utf8'),
      media_type: 'application/json',
      original_path: `generated/transparency_reconciliation/${sanitizePathSegment(logicalKey)}.json`,
    });
    const artifactNodeUrn = artifactUrn(evidence.sha256);
    await this.deps.graph.upsertNode({
      urn: artifactNodeUrn,
      entity_type: 'ARTIFACT',
      properties: {
        sha256: evidence.sha256,
        size_bytes: evidence.size_bytes,
        media_type: evidence.media_type,
        original_path: evidence.original_path,
        governance_role: 'transparency_reconciliation',
      },
    });
    await this.deps.graph.upsertEdge({
      from_urn: input.publication_urn,
      to_urn: artifactNodeUrn,
      predicate: 'sg:hasTransparencyReconciliation',
      properties: {
        reconciled_at: reconciledAt,
        status,
      },
    });

    return {
      publication_urn: input.publication_urn,
      log_id: intents[0]?.log_id ?? '',
      reconciled_at: reconciledAt,
      status,
      evidence_artifact_urn: artifactNodeUrn,
      evidence_sha256: evidence.sha256,
      outcomes,
    };
  }

  async compileSkillSource(input: {
    source_type: 'markdown' | 'tool_manifest';
    content: string;
    ontology_version?: string;
  }): Promise<import('../ports/registry-service.js').RegistryCompileSkillResult> {
    let compiled;
    try {
      compiled = input.source_type === 'markdown' ? compileMarkdownSkill(input.content) : compileToolManifest(input.content);
    } catch (err) {
      if (err instanceof SemanticCompileError) {
        throw new RegistryCoreError('SEMANTIC_COMPILE_INVALID', err.message);
      }
      throw err;
    }

    // Map extracted claims against the normative skill-area ontology when
    // one is resolved; unmapped terms are de facto candidates only.
    let document: OntologyDocument | null = null;
    if (input.ontology_version) {
      const node = await this.findOntologyPackageNode(input.ontology_version);
      if (node && node.properties['ontology_kind'] === 'skill_area') {
        const sha = stringOrUndefined(node.properties['sha256']);
        const stored = sha ? await this.deps.cas.getBySha256(sha) : null;
        if (stored) {
          try {
            const parsed = JSON.parse(new TextDecoder('utf-8', { fatal: false }).decode(stored.bytes)) as {
              ontology?: unknown;
              ontology_format?: unknown;
              ontology_kind?: unknown;
              reasoning_profile?: unknown;
            };
            document = (
              await this.resolveOntologyEnvelopeWithResolution({
                envelope: {
                  ontology_format: parsed.ontology_format,
                  ontology_kind: parsed.ontology_kind ?? 'skill_area',
                  reasoning_profile: parsed.reasoning_profile,
                  ontology: parsed.ontology,
                },
                selfVersion: input.ontology_version,
                resolveImports: true,
              })
            ).effectiveDocument;
          } catch {
            document = null;
          }
        }
      }
    }
    const mapping = document
      ? mapClaimsToOntology(compiled.capability_claims, document)
      : { mapped: [], unmapped: [...compiled.capability_claims] };
    return {
      compiled,
      ontology_mapping: {
        ontology_version: input.ontology_version ?? null,
        ontology_package_resolved: Boolean(document),
        mapped: mapping.mapped,
        unmapped: mapping.unmapped,
      },
    };
  }

  private async recordDeFactoCandidates(publicationUrn: string, candidates: string[]) {
    for (const term of candidates) {
      const urn = deFactoTermUrn(term);
      const existing = await this.deps.graph.getNode(urn);
      const examples = new Set<string>(
        existing && Array.isArray(existing.properties['example_publication_urns'])
          ? (existing.properties['example_publication_urns'] as string[])
          : [],
      );
      examples.add(publicationUrn);
      await this.deps.graph.upsertNode({
        urn,
        entity_type: 'DEFACTO_TERM',
        properties: {
          term,
          status: stringOrUndefined(existing?.properties['status']) ?? 'candidate',
          first_seen_at: stringOrUndefined(existing?.properties['first_seen_at']) ?? nowIso(),
          last_seen_at: nowIso(),
          seen_count: (typeof existing?.properties['seen_count'] === 'number' ? (existing.properties['seen_count'] as number) : 0) + 1,
          example_publication_urns: [...examples].slice(-10),
        },
      });
    }
  }

  private async replaceNodeAtomically<T extends GraphNode['properties']>(
    urn: string,
    entityType: 'DEFACTO_OBSERVATION_TERM' | 'DEFACTO_OBSERVATION_STATE' | 'GOVERNANCE_LOG',
    buildNext: (existingProperties: GraphNode['properties'] | null) => T,
  ): Promise<T> {
    let observed = await this.deps.graph.getNode(urn);
    const isLog = entityType === 'GOVERNANCE_LOG';
    const conflict = isLog ? 'GOVERNANCE_LOG_APPEND_CONFLICT' : 'DEFACTO_OBSERVATION_CONFLICT';
    const attempts = isLog ? 64 : 16;
    for (let attempt = 0; attempt < attempts; attempt += 1) {
      if (observed && observed.entity_type !== entityType) {
        throw new RegistryCoreError(conflict, 'Registry node has an unexpected type.');
      }
      const properties = buildNext(observed?.properties ?? null);
      const next = { urn, entity_type: entityType, properties };
      if (!observed) {
        const inserted = await this.deps.graph.insertNodeIfAbsent(next);
        if (inserted.created) return properties;
        observed = inserted.node;
        continue;
      }
      const result = await this.deps.graph.replaceNodeIfUnchanged(next, observed);
      if (result.updated) return properties;
      if (isLog && !result.node) break;
      observed = result.node ?? (await this.deps.graph.getNode(urn));
    }
    throw new RegistryCoreError(conflict, 'Registry update conflicted with a concurrent writer.');
  }

  async recordDeFactoObservations(input: {
    actor_type: string;
    actor_ref: string;
    request_id?: string;
    observations: import('../ports/registry-service.js').RegistryDeFactoObservationInput[];
  }): Promise<import('../ports/registry-service.js').RegistryDeFactoObservationReceipt> {
    const limits = resolveDeFactoObservationLimits(this.deps.deFactoObservations);
    const now = new Date();
    const nowMs = now.getTime();
    const receivedAt = now.toISOString();
    const today = deFactoObservationDay(nowMs);
    const normalized = normalizeDeFactoObservationBatch(input, nowMs, limits);

    const existingStateNode = await this.deps.graph.getNode(DEFACTO_OBSERVATION_STATE_URN);
    if (existingStateNode && existingStateNode.entity_type !== 'DEFACTO_OBSERVATION_STATE') {
      throw new RegistryCoreError('DEFACTO_OBSERVATION_CONFLICT', 'De facto observation state node has an unexpected type.');
    }
    const parsedState = pruneDeFactoObservationState(
      parseDeFactoObservationState(existingStateNode?.properties, receivedAt),
      nowMs,
      today,
    );
    const requestKey = normalized.request_id
      ? deFactoObservationRequestKey(input.actor_ref, normalized.request_id)
      : undefined;
    if (requestKey) {
      const replay = parsedState.request_ledger.find((entry) => entry.key === requestKey);
      if (replay) {
        if (replay.digest !== normalized.digest) {
          throw new RegistryCoreError(
            'DEFACTO_OBSERVATION_CONFLICT',
            'request_id already recorded a different de facto observation batch.',
          );
        }
        return makeDeFactoObservationReceipt({
          accepted: replay.accepted,
          dropped: replay.dropped,
          dropped_term_limit: replay.dropped_term_limit,
          dropped_principal_daily_limit: replay.dropped_principal_daily_limit,
          terms_recorded: replay.terms_recorded,
          received_at: replay.received_at,
          ...(normalized.request_id ? { request_id: normalized.request_id } : {}),
          created: false,
        });
      }
    }

    const observationNodes = await this.deps.graph.listNodesByType('DEFACTO_OBSERVATION_TERM');
    const existingTerms = new Set<string>();
    for (const node of observationNodes) {
      const term = stringOrUndefined(node.properties['term']);
      if (term) existingTerms.add(term);
    }
    const initialTrackedTerms = observationNodes.length;

    let accepted = 0;
    let dropped = 0;
    let droppedTermLimit = 0;
    let droppedPrincipalDailyLimit = 0;
    let acceptedByTerm = new Map<string, NormalizedDeFactoObservation[]>();
    let receiptRecord: DeFactoObservationLedgerEntry | null = null;
    try {
      // Reserve quota/idempotency/term cardinality atomically in the singleton
      // state before touching per-term aggregates, so concurrent batches cannot
      // bypass the per-principal daily cap or tracked-term cap through stale reads.
      await this.replaceNodeAtomically(
        DEFACTO_OBSERVATION_STATE_URN,
        'DEFACTO_OBSERVATION_STATE',
        (existingProperties) => {
          const current = pruneDeFactoObservationState(
            parseDeFactoObservationState(existingProperties, receivedAt),
            nowMs,
            today,
          );
          if (requestKey) {
            const replay = current.request_ledger.find((entry) => entry.key === requestKey);
            if (replay) {
              if (replay.digest !== normalized.digest) {
                throw new RegistryCoreError(
                  'DEFACTO_OBSERVATION_CONFLICT',
                  'request_id already recorded a different de facto observation batch.',
                );
              }
              throw new DeFactoObservationReplaySignal(replay);
            }
          }
          const nextCounts = { ...current.daily_principal_counts };
          const alreadyTrackedPrincipal = Object.prototype.hasOwnProperty.call(
            nextCounts,
            input.actor_ref,
          );
          let remainingPrincipal =
            alreadyTrackedPrincipal ||
            Object.keys(nextCounts).length < DE_FACTO_OBSERVATION_MAX_DAILY_PRINCIPALS
              ? Math.max(0, limits.principal_daily_limit - (nextCounts[input.actor_ref] ?? 0))
              : 0;
          let trackedTerms = Math.max(current.tracked_terms, initialTrackedTerms);
          accepted = 0;
          dropped = 0;
          droppedTermLimit = 0;
          droppedPrincipalDailyLimit = 0;
          acceptedByTerm = new Map();
          const newTermsInBatch = new Set<string>();
          for (const observation of normalized.observations) {
            if (remainingPrincipal <= 0) {
              dropped += 1;
              droppedPrincipalDailyLimit += 1;
              continue;
            }
            const knownTerm =
              existingTerms.has(observation.term) || newTermsInBatch.has(observation.term);
            if (!knownTerm && trackedTerms >= limits.max_terms) {
              dropped += 1;
              droppedTermLimit += 1;
              continue;
            }
            if (!knownTerm) {
              newTermsInBatch.add(observation.term);
              trackedTerms += 1;
            }
            const group = acceptedByTerm.get(observation.term) ?? [];
            group.push(observation);
            acceptedByTerm.set(observation.term, group);
            accepted += 1;
            remainingPrincipal -= 1;
          }
          if (accepted > 0) {
            nextCounts[input.actor_ref] = (nextCounts[input.actor_ref] ?? 0) + accepted;
          }
          const ledger = [...current.request_ledger];
          if (requestKey) {
            ledger.push({
              key: requestKey,
              digest: normalized.digest,
              accepted,
              dropped,
              dropped_term_limit: droppedTermLimit,
              dropped_principal_daily_limit: droppedPrincipalDailyLimit,
              terms_recorded: acceptedByTerm.size,
              received_at: receivedAt,
              created_at: receivedAt,
            });
          }
          return {
            schema: DE_FACTO_OBSERVATION_SCHEMA,
            total_batches: current.total_batches + 1,
            total_accepted: current.total_accepted + accepted,
            total_dropped: current.total_dropped + dropped,
            tracked_terms: trackedTerms,
            daily_date: today,
            daily_principal_counts: nextCounts,
            request_ledger: ledger.slice(-DE_FACTO_OBSERVATION_MAX_LEDGER_ENTRIES),
            updated_at: receivedAt,
          };
        },
      );
    } catch (err) {
      if (err instanceof DeFactoObservationReplaySignal) {
        receiptRecord = err.entry;
      } else {
        throw err;
      }
    }
    if (receiptRecord) {
      return makeDeFactoObservationReceipt({
        accepted: receiptRecord.accepted,
        dropped: receiptRecord.dropped,
        dropped_term_limit: receiptRecord.dropped_term_limit,
        dropped_principal_daily_limit: receiptRecord.dropped_principal_daily_limit,
        terms_recorded: receiptRecord.terms_recorded,
        received_at: receiptRecord.received_at,
        ...(normalized.request_id ? { request_id: normalized.request_id } : {}),
        created: false,
      });
    }

    // State quota/idempotency committed: now merge the accepted observations
    // into the bounded per-term daily aggregates (same CAS retry discipline).
    for (const [term, observations] of acceptedByTerm) {
      await this.replaceNodeAtomically(
        deFactoObservationTermUrn(term),
        'DEFACTO_OBSERVATION_TERM',
        (existingProperties) => ({
          schema: DE_FACTO_OBSERVATION_TERM_SCHEMA,
          term,
          buckets: mergeDeFactoObservationBuckets({
            existing: existingProperties?.['buckets'],
            observations,
            actorRef: input.actor_ref,
            nowMs,
            retentionDays: limits.retention_days,
          }),
          updated_at: receivedAt,
        }),
      );
      const observedTimes = observations.map((entry) => entry.observed_at).sort();
      const firstObserved = observedTimes[0] ?? receivedAt;
      const lastObserved = observedTimes.at(-1) ?? receivedAt;
      await this.deps.graph.insertNodeIfAbsent({
        urn: deFactoTermUrn(term),
        entity_type: 'DEFACTO_TERM',
        properties: {
          term,
          status: 'candidate',
          origin: 'runtime_observation',
          first_seen_at: firstObserved,
          last_seen_at: lastObserved,
          seen_count: 0,
          example_publication_urns: [],
        },
      });
    }

    return makeDeFactoObservationReceipt({
      accepted,
      dropped,
      dropped_term_limit: droppedTermLimit,
      dropped_principal_daily_limit: droppedPrincipalDailyLimit,
      terms_recorded: acceptedByTerm.size,
      received_at: receivedAt,
      ...(normalized.request_id ? { request_id: normalized.request_id } : {}),
      created: true,
    });
  }

  async listDeFactoTerms(input?: { status?: 'candidate' | 'promoted' | 'rejected' }): Promise<{ terms: import('../ports/registry-service.js').RegistryDeFactoTermDetails[] }> {
    const nodes = await this.deps.graph.listNodesByType('DEFACTO_TERM');
    const runtimeByTerm = new Map<string, number>();
    for (const node of await this.deps.graph.listNodesByType('DEFACTO_OBSERVATION_TERM')) {
      const term = stringOrUndefined(node.properties['term']);
      if (!term) continue;
      runtimeByTerm.set(term, totalObservedFromBuckets(node.properties['buckets']));
    }
    const terms = nodes
      .map((node) => {
        const details = this.toDeFactoTermDetails(node);
        const runtimeCount = runtimeByTerm.get(details.term) ?? 0;
        const hasValidation =
          details.seen_count > 0 || details.example_publication_urns.length > 0;
        const origin: 'draft_validation' | 'runtime_observation' | 'mixed' = hasValidation
          ? runtimeCount > 0
            ? 'mixed'
            : 'draft_validation'
          : runtimeCount > 0 || stringOrUndefined(node.properties['origin']) === 'runtime_observation'
            ? 'runtime_observation'
            : 'draft_validation';
        return {
          ...details,
          origin,
          runtime_observation_count: runtimeCount,
        };
      })
      .filter((term) => !input?.status || term.status === input.status);
    terms.sort((left, right) => left.term.localeCompare(right.term));
    return { terms };
  }

  /**
   * Read-only advisory analysis for ontology curation. Validation-origin
   * evidence classifies every capability claim across skill/agent version
   * snapshots against its resolved skill-area ontology (exact concept-id
   * binding — the rule validation enforces). Runtime-origin evidence merges
   * bounded daily observation aggregates recorded through the API-only feed,
   * with optional origin and time-window filters. No writes, no automatic
   * ontology mutation; promotion stays human-reviewed.
   */
  async analyzeDeFactoVocabulary(
    input?: {
      ontology_version?: string;
      origin?: 'draft_validation' | 'runtime_observation' | 'all';
      since?: string;
      until?: string;
      window_days?: number;
    },
  ): Promise<import('../ports/registry-service.js').RegistryDeFactoVocabularyAnalysis> {
    const limits = resolveDeFactoObservationLimits(this.deps.deFactoObservations);
    const now = new Date();
    const nowMs = now.getTime();
    const filters = parseDeFactoAnalysisFilters(input, nowMs, limits);
    const includeValidation = filters.origin !== 'runtime_observation';
    const includeRuntime = filters.origin !== 'draft_validation';

    const ontologyCache = new Map<string, OntologyDocument | null>();
    const resolveOntologyDocument = async (ontologyVersion: string): Promise<OntologyDocument | null> => {
      if (!ontologyCache.has(ontologyVersion)) {
        const resolved = await this.resolveSkillAreaOntology(ontologyVersion);
        ontologyCache.set(ontologyVersion, resolved.document);
      }
      return ontologyCache.get(ontologyVersion) ?? null;
    };

    const totals = {
      versions_analyzed: 0,
      versions_with_claims: 0,
      versions_without_ontology: 0,
      claims_total: 0,
      distinct_claims: 0,
      bound_claims: 0,
      unbound_claims: 0,
    };
    const distinctClaims = new Set<string>();
    const validationCandidates = new Map<
      string,
      { occurrences: number; bound: Set<string>; unbound: Set<string>; examples: string[] }
    >();
    const perOntology = new Map<
      string,
      { versions: number; claims_total: number; distinct: Set<string>; unbound_claims: number; unbound_terms: Set<string> }
    >();

    if (includeValidation) {
      const versionNodes = [
        ...(await this.deps.graph.listNodesByType('SKILL_VERSION')),
        ...(await this.deps.graph.listNodesByType('AGENT_VERSION')),
      ].sort((left, right) => left.urn.localeCompare(right.urn));
      for (const node of versionNodes) {
        const ontologyVersion = stringOrUndefined(node.properties['ontology_version']);
        if (input?.ontology_version && ontologyVersion !== input.ontology_version) continue;
        totals.versions_analyzed += 1;
        const ontologyStats = ontologyVersion
          ? (perOntology.get(ontologyVersion) ?? {
              versions: 0,
              claims_total: 0,
              distinct: new Set<string>(),
              unbound_claims: 0,
              unbound_terms: new Set<string>(),
            })
          : null;
        if (ontologyVersion && ontologyStats) {
          ontologyStats.versions += 1;
          perOntology.set(ontologyVersion, ontologyStats);
        }
        const claims = Array.isArray(node.properties['capability_claims'])
          ? (node.properties['capability_claims'] as unknown[]).filter((claim): claim is string => typeof claim === 'string')
          : [];
        if (claims.length === 0) continue;
        totals.versions_with_claims += 1;
        const document = ontologyVersion ? await resolveOntologyDocument(ontologyVersion) : null;
        if (!document) totals.versions_without_ontology += 1;
        const known = document ? new Set(document.concepts.map((concept) => concept.id)) : null;
        for (const claim of [...claims].sort()) {
          totals.claims_total += 1;
          distinctClaims.add(claim);
          const entry = validationCandidates.get(claim) ?? {
            occurrences: 0,
            bound: new Set<string>(),
            unbound: new Set<string>(),
            examples: [],
          };
          entry.occurrences += 1;
          if (entry.examples.length < 3) entry.examples.push(node.urn);
          if (known && ontologyVersion) {
            if (known.has(claim)) {
              totals.bound_claims += 1;
              entry.bound.add(ontologyVersion);
            } else {
              totals.unbound_claims += 1;
              entry.unbound.add(ontologyVersion);
            }
          }
          validationCandidates.set(claim, entry);
          if (ontologyStats) {
            ontologyStats.claims_total += 1;
            ontologyStats.distinct.add(claim);
            if (known && !known.has(claim)) {
              ontologyStats.unbound_claims += 1;
              ontologyStats.unbound_terms.add(claim);
            }
          }
        }
      }
    }

    const runtimeCandidates = new Map<
      string,
      {
        observations: number;
        sources: import('../ports/registry-service.js').RegistryDeFactoSourceCounts;
        first: string | null;
        last: string | null;
        principal_refs: Set<string>;
        principal_overflow: boolean;
        bound: Set<string>;
        unbound: Set<string>;
      }
    >();
    const runtimeSummary: import('../ports/registry-service.js').RegistryDeFactoRuntimeObservationSummary = {
      window_days: filters.window_days,
      since: filters.since,
      until: filters.until,
      total_observations: 0,
      distinct_terms: 0,
      sources: emptyDeFactoSourceCounts(),
      first_observed_at: null,
      last_observed_at: null,
      distinct_principals: '0',
      ontology_versions: [],
    };
    const runtimeOntologyStats = new Map<
      string,
      {
        observations: number;
        bound: number;
        unbound: number;
        unclassified: number;
        terms: Set<string>;
      }
    >();

    if (includeRuntime) {
      const allRuntimePrincipalRefs = new Set<string>();
      let anyPrimaryOverflow = false;
      const observationNodes = (await this.deps.graph.listNodesByType('DEFACTO_OBSERVATION_TERM')).sort(
        (left, right) => {
          const leftTerm = stringOrUndefined(left.properties['term']) ?? left.urn;
          const rightTerm = stringOrUndefined(right.properties['term']) ?? right.urn;
          return leftTerm.localeCompare(rightTerm);
        },
      );
      for (const node of observationNodes) {
        const term = stringOrUndefined(node.properties['term']);
        if (!term) continue;
        const aggregate = aggregateDeFactoObservationBuckets(node.properties['buckets'], {
          minDay: filters.minDay,
          maxDay: filters.maxDay,
          ...(input?.ontology_version ? { ontologyVersion: input.ontology_version } : {}),
        });
        if (aggregate.count === 0) continue;
        const bound = new Set<string>();
        const unbound = new Set<string>();
        const versions = Object.entries(aggregate.ontology_versions).sort(([left], [right]) =>
          left.localeCompare(right),
        );
        for (const [version, count] of versions) {
          if (input?.ontology_version && version !== input.ontology_version) continue;
          const document = await resolveOntologyDocument(version);
          const stats = runtimeOntologyStats.get(version) ?? {
            observations: 0,
            bound: 0,
            unbound: 0,
            unclassified: 0,
            terms: new Set<string>(),
          };
          stats.observations += count;
          stats.terms.add(term);
          if (!document) {
            stats.unclassified += count;
          } else if (document.concepts.some((concept) => concept.id === term)) {
            stats.bound += count;
            bound.add(version);
          } else {
            stats.unbound += count;
            unbound.add(version);
          }
          runtimeOntologyStats.set(version, stats);
        }
        runtimeCandidates.set(term, {
          observations: aggregate.count,
          sources: aggregate.sources,
          first: aggregate.first_observed_at,
          last: aggregate.last_observed_at,
          principal_refs: aggregate.principal_refs,
          principal_overflow: aggregate.principal_overflow,
          bound,
          unbound,
        });
        runtimeSummary.total_observations += aggregate.count;
        runtimeSummary.distinct_terms += 1;
        for (const source of Object.keys(runtimeSummary.sources) as Array<
          keyof typeof runtimeSummary.sources
        >) {
          runtimeSummary.sources[source] += aggregate.sources[source];
        }
        if (
          aggregate.first_observed_at &&
          (runtimeSummary.first_observed_at === null ||
            aggregate.first_observed_at < runtimeSummary.first_observed_at)
        ) {
          runtimeSummary.first_observed_at = aggregate.first_observed_at;
        }
        if (
          aggregate.last_observed_at &&
          (runtimeSummary.last_observed_at === null ||
            aggregate.last_observed_at > runtimeSummary.last_observed_at)
        ) {
          runtimeSummary.last_observed_at = aggregate.last_observed_at;
        }
        for (const ref of aggregate.principal_refs) allRuntimePrincipalRefs.add(ref);
        if (aggregate.principal_overflow) anyPrimaryOverflow = true;
      }
      runtimeSummary.distinct_principals = deFactoPrincipalBucket(
        allRuntimePrincipalRefs,
        anyPrimaryOverflow,
      );
      runtimeSummary.ontology_versions = [...runtimeOntologyStats.entries()]
        .map(([ontology_version, stats]) => ({
          ontology_version,
          observations: stats.observations,
          bound_observations: stats.bound,
          unbound_observations: stats.unbound,
          unclassified_observations: stats.unclassified,
          distinct_terms: stats.terms.size,
        }))
        .sort((left, right) => left.ontology_version.localeCompare(right.ontology_version));
    }

    const mergedTerms = new Set<string>([
      ...validationCandidates.keys(),
      ...runtimeCandidates.keys(),
    ]);
    const candidates = [...mergedTerms]
      .map((term) => {
        const validation = validationCandidates.get(term);
        const runtime = runtimeCandidates.get(term);
        const occurrences = validation?.occurrences ?? 0;
        const runtimeObservations = runtime?.observations ?? 0;
        const origin: 'draft_validation' | 'runtime_observation' | 'mixed' =
          occurrences > 0 && runtimeObservations > 0
            ? 'mixed'
            : runtimeObservations > 0 && occurrences === 0
              ? 'runtime_observation'
              : 'draft_validation';
        const bound = new Set<string>(validation?.bound ?? []);
        const unbound = new Set<string>(validation?.unbound ?? []);
        if (runtime) {
          for (const version of runtime.bound) bound.add(version);
          for (const version of runtime.unbound) unbound.add(version);
        }
        return {
          term,
          occurrences,
          bound_in: [...bound].sort(),
          unbound_in: [...unbound].sort(),
          example_version_urns: validation?.examples ?? [],
          origin,
          runtime_observations: runtimeObservations,
          runtime_sources: runtime?.sources ?? emptyDeFactoSourceCounts(),
          runtime_first_observed_at: runtime?.first ?? null,
          runtime_last_observed_at: runtime?.last ?? null,
          runtime_distinct_principals: runtime
            ? deFactoPrincipalBucket(runtime.principal_refs, runtime.principal_overflow)
            : '0',
        };
      })
      .filter((candidate) => {
        if (filters.origin === 'draft_validation') return candidate.occurrences > 0;
        if (filters.origin === 'runtime_observation') return candidate.runtime_observations > 0;
        return candidate.occurrences > 0 || candidate.runtime_observations > 0;
      })
      .sort(
        (left, right) =>
          right.occurrences +
            right.runtime_observations -
            (left.occurrences + left.runtime_observations) ||
          left.term.localeCompare(right.term),
      );

    return {
      totals: { ...totals, distinct_claims: distinctClaims.size },
      candidates,
      ontology_versions: [...perOntology.entries()]
        .map(([ontology_version, stats]) => ({
          ontology_version,
          versions_analyzed: stats.versions,
          claims_total: stats.claims_total,
          distinct_claims: stats.distinct.size,
          unbound_claims: stats.unbound_claims,
          unbound_terms: [...stats.unbound_terms].sort(),
        }))
        .sort((left, right) => left.ontology_version.localeCompare(right.ontology_version)),
      runtime_observations: runtimeSummary,
      filters: {
        origin: filters.origin,
        since: filters.since,
        until: filters.until,
        window_days: filters.window_days,
      },
    };
  }

  private toDeFactoTermDetails(node: { urn: string; properties: Record<string, unknown> }): import('../ports/registry-service.js').RegistryDeFactoTermDetails {
    const status = node.properties['status'];
    return {
      urn: node.urn,
      term: stringOrUndefined(node.properties['term']) ?? '',
      status: status === 'promoted' || status === 'rejected' ? status : 'candidate',
      first_seen_at: stringOrUndefined(node.properties['first_seen_at']) ?? '',
      last_seen_at: stringOrUndefined(node.properties['last_seen_at']) ?? '',
      seen_count: typeof node.properties['seen_count'] === 'number' ? (node.properties['seen_count'] as number) : 0,
      example_publication_urns: Array.isArray(node.properties['example_publication_urns'])
        ? (node.properties['example_publication_urns'] as string[])
        : [],
      ...(stringOrUndefined(node.properties['reviewed_by']) ? { reviewed_by: String(node.properties['reviewed_by']) } : {}),
      ...(stringOrUndefined(node.properties['reviewed_at']) ? { reviewed_at: String(node.properties['reviewed_at']) } : {}),
      ...(stringOrUndefined(node.properties['promoted_into_ontology_version'])
        ? { promoted_into_ontology_version: String(node.properties['promoted_into_ontology_version']) }
        : {}),
    };
  }

  async reviewDeFactoTerm(input: {
    term: string;
    action: 'promote' | 'reject';
    author: string;
    source_ontology_version?: string;
    target_ontology_version?: string;
    target_ontology_format?: 'legacy-json-v1' | 'owl-turtle';
  }): Promise<import('../ports/registry-service.js').RegistryDeFactoTermDetails> {
    const urn = deFactoTermUrn(input.term);
    const existing = await this.deps.graph.getNode(urn);
    if (!existing) {
      throw new RegistryCoreError('DEFACTO_TERM_NOT_FOUND', `De facto term not found: ${input.term}`);
    }
    const currentStatus = stringOrUndefined(existing.properties['status']) ?? 'candidate';
    if (currentStatus !== 'candidate') {
      throw new RegistryCoreError('DEFACTO_TERM_REVIEW_CONFLICT', `De facto term already reviewed: ${input.term} (${currentStatus})`);
    }

    if (input.action === 'reject') {
      await this.deps.graph.upsertNode({
        urn,
        entity_type: 'DEFACTO_TERM',
        properties: {
          ...existing.properties,
          status: 'rejected',
          reviewed_by: input.author,
          reviewed_at: nowIso(),
        },
      });
    } else {
      // Promotion requires human review plus normative incorporation: the
      // term is appended to a NEW version of an existing skill-area
      // ontology package. Source packages stay immutable.
      if (!input.source_ontology_version || !input.target_ontology_version) {
        throw new RegistryCoreError(
          'DEFACTO_TERM_PROMOTE_INVALID',
          'Promotion requires source_ontology_version and target_ontology_version.',
        );
      }
      if (input.source_ontology_version === input.target_ontology_version) {
        throw new RegistryCoreError(
          'DEFACTO_TERM_PROMOTE_INVALID',
          'Promotion target must differ from the source ontology version.',
        );
      }
      const sourceNode = await this.findOntologyPackageNode(input.source_ontology_version);
      if (!sourceNode || sourceNode.properties['ontology_kind'] !== 'skill_area') {
        throw new RegistryCoreError('ONTOLOGY_PACKAGE_NOT_FOUND', `Skill-area ontology package not found: ${input.source_ontology_version}`);
      }
      const sha = stringOrUndefined(sourceNode.properties['sha256']);
      const stored = sha ? await this.deps.cas.getBySha256(sha) : null;
      if (!stored) {
        throw new RegistryCoreError('ONTOLOGY_PACKAGE_NOT_FOUND', `Ontology package content not found: ${input.source_ontology_version}`);
      }
      const envelope = JSON.parse(new TextDecoder('utf-8', { fatal: false }).decode(stored.bytes)) as {
        ontology?: unknown;
        ontology_format?: unknown;
        ontology_kind?: unknown;
        reasoning_profile?: unknown;
      };
      const description = stringOrUndefined(sourceNode.properties['description']);
      let resolvedSource;
      try {
        resolvedSource = await this.resolveOntologyEnvelopeWithResolution({
          envelope: {
            ontology_format: envelope.ontology_format,
            ontology_kind: envelope.ontology_kind ?? 'skill_area',
            reasoning_profile: envelope.reasoning_profile,
            ontology: envelope.ontology,
          },
          selfVersion: input.source_ontology_version,
          resolveImports: true,
        });
      } catch (err) {
        throw new RegistryCoreError(
          'DEFACTO_TERM_PROMOTE_INVALID',
          `Source ontology could not be resolved: ${err instanceof Error ? err.message : 'unknown error'}`,
        );
      }
      const parsedSourceEnvelope = resolvedSource.parsedEnvelope;
      const sourceFormat = parsedSourceEnvelope.format;
      const targetFormat = input.target_ontology_format ?? sourceFormat;
      if (targetFormat === 'legacy-json-v1' && sourceFormat === 'owl-turtle') {
        // One-way conversion by design: authored class IRIs cannot be
        // represented in legacy JSON, and dropping them silently would
        // narrow the normative ontology.
        throw new RegistryCoreError(
          'DEFACTO_TERM_PROMOTE_INVALID',
          'Promotion from an authored OWL source into a legacy JSON target is not supported (it would drop the authored class IRIs); promote within OWL instead.',
        );
      }
      const document = parsedSourceEnvelope.document;
      let iriById: Record<string, string> = {};
      let propertyIriById: Record<string, string> = {};
      let individualIriById: Record<string, string> = {};
      if (sourceFormat === 'owl-turtle') {
        const projected =
          resolvedSource.projected ??
          parseOwlOntologyTurtle(envelope.ontology as string, {
            reasoning_profile: parsedSourceEnvelope.reasoning_profile,
          });
        iriById = resolvedSource.authored_iri_by_id ?? projected.iri_by_id;
        propertyIriById =
          resolvedSource.authored_property_iri_by_id ??
          projected.property_iri_by_id ??
          {};
        individualIriById =
          resolvedSource.authored_individual_iri_by_id ??
          projected.individual_iri_by_id ??
          {};
      }
      const effectiveSourceDocument = resolvedSource.effectiveDocument;
      if (effectiveSourceDocument.concepts.some((concept) => concept.id === input.term)) {
        throw new RegistryCoreError('DEFACTO_TERM_PROMOTE_CONFLICT', `Term already exists in ontology: ${input.term}`);
      }
      if (targetFormat === 'owl-turtle') {
        // Within-format OWL promotion (source class IRIs preserved) or the
        // one-way legacy-JSON -> authored-OWL conversion (new concepts get
        // urn:sg:concept:{id} classes with concept-id overrides when the id
        // is not IRI-safe). The writer's round-trip guard refuses terms the
        // v1 subset cannot represent.
        let turtle: string;
        try {
          turtle = serializeOwlOntologyTurtle(
            { ...document, concepts: [...document.concepts, { id: input.term }] },
            iriById,
            propertyIriById,
            individualIriById,
          );
        } catch (err) {
          throw new RegistryCoreError(
            'DEFACTO_TERM_PROMOTE_INVALID',
            `Term cannot be promoted into an authored OWL ontology: ${err instanceof Error ? err.message : 'unknown error'}`,
          );
        }
        await this.createOntologyPackage({
          ontology_version: input.target_ontology_version,
          author: input.author,
          supersedes_ontology_version: input.source_ontology_version,
          ontology_format: 'owl-turtle',
          ontology_kind: 'skill_area',
          ...(document.reasoning_profile
            ? { reasoning_profile: document.reasoning_profile }
            : {}),
          ontology: turtle,
          ...(description ? { description } : {}),
        });
      } else {
        await this.createOntologyPackage({
          ontology_version: input.target_ontology_version,
          author: input.author,
          supersedes_ontology_version: input.source_ontology_version,
          ontology: {
            ...document,
            kind: 'skill_area',
            concepts: [...document.concepts, { id: input.term }],
          },
          ...(description ? { description } : {}),
        });
      }
      await this.deps.graph.upsertNode({
        urn,
        entity_type: 'DEFACTO_TERM',
        properties: {
          ...existing.properties,
          status: 'promoted',
          reviewed_by: input.author,
          reviewed_at: nowIso(),
          promoted_into_ontology_version: input.target_ontology_version,
        },
      });
    }

    const updated = await this.deps.graph.getNode(urn);
    if (!updated) {
      throw new RegistryCoreError('DEFACTO_TERM_REVIEW_FAILED', 'Failed to update de facto term.');
    }
    return this.toDeFactoTermDetails(updated);
  }

  async getGovernanceLogState(): Promise<import('../ports/registry-service.js').RegistryGovernanceLogState> {
    const node = await this.deps.graph.getNode(GOVERNANCE_LOG_URN);
    const leafHashes = node && Array.isArray(node.properties['leaf_hashes']) ? (node.properties['leaf_hashes'] as string[]) : [];
    const eventUrns = node && Array.isArray(node.properties['event_artifact_urns']) ? (node.properties['event_artifact_urns'] as string[]) : [];
    return {
      log_id: 'registry-governance',
      tree_size: leafHashes.length,
      root_hash: leafHashes.length > 0 ? computeMerkleRoot(leafHashes) : null,
      ...(node && stringOrUndefined(node.properties['updated_at'])
        ? { updated_at: String(node.properties['updated_at']) }
        : {}),
      leaves: leafHashes.map((leafHash, index) => ({
        leaf_index: index,
        leaf_hash: leafHash,
        ...(eventUrns[index] ? { event_artifact_urn: eventUrns[index] as string } : {}),
      })),
    };
  }

  // Trust event feed (build plan 2.2): read-only projection of the recorded
  // governance events with their Merkle log positions. No separate event
  // store — the canonical event documents (CAS) and the log node are the
  // source of truth. Default order is newest-first; `after_position` flips to
  // ascending catch-up for streams (the cursor is the log position, so date
  // bounds don't apply there).
  async getGovernanceEvents(
    input: {
      event_type?: string;
      publication_urn?: string;
      logical_key?: string;
      since?: string;
      until?: string;
      after_position?: number;
      limit?: number;
    } = {},
  ): Promise<import('../ports/registry-service.js').RegistryGovernanceEventPage> {
    const node = await this.deps.graph.getNode(GOVERNANCE_LOG_URN);
    const eventUrns =
      node && Array.isArray(node.properties['event_artifact_urns'])
        ? (node.properties['event_artifact_urns'] as string[])
        : [];
    const latestPosition = eventUrns.length > 0 ? eventUrns.length - 1 : null;
    const limit = Math.min(Math.max(Math.trunc(input.limit ?? 50), 1), 200);
    const events: Array<import('../ports/registry-service.js').RegistryGovernanceEvent> = [];

    const loadEvent = async (
      position: number,
    ): Promise<import('../ports/registry-service.js').RegistryGovernanceEvent | null> => {
      const urn = eventUrns[position];
      if (!urn) return null;
      const sha = parseArtifactSha256(urn);
      if (!sha) return null;
      const stored = await this.readCasArtifact(sha).catch(() => null);
      if (!stored || !stored.digest_verified) return null;
      let parsed: Record<string, unknown>;
      try {
        parsed = JSON.parse(new TextDecoder('utf-8', { fatal: false }).decode(stored.bytes)) as Record<string, unknown>;
      } catch {
        return null;
      }
      return {
        position,
        event_artifact_urn: urn,
        event_sha256: sha,
        event_type: String(parsed['event_type'] ?? ''),
        occurred_at: String(parsed['occurred_at'] ?? ''),
        actor: String(parsed['actor'] ?? ''),
        logical_urn: String(parsed['logical_urn'] ?? ''),
        entity_type: String(parsed['entity_type'] ?? ''),
        publication_urn: String(parsed['publication_urn'] ?? ''),
        task_urn: String(parsed['task_urn'] ?? ''),
        ...(stringOrUndefined(parsed['policy_version']) ? { policy_version: String(parsed['policy_version']) } : {}),
        ...(stringOrUndefined(parsed['ontology_version']) ? { ontology_version: String(parsed['ontology_version']) } : {}),
        ...(stringOrUndefined(parsed['envelope_sha256']) ? { envelope_sha256: String(parsed['envelope_sha256']) } : {}),
        ...(stringOrUndefined(parsed['job_origin']) ? { job_origin: String(parsed['job_origin']) } : {}),
        ...(stringOrUndefined(parsed['job_id']) ? { job_id: String(parsed['job_id']) } : {}),
        ...(stringOrUndefined(parsed['job_window_key']) ? { job_window_key: String(parsed['job_window_key']) } : {}),
        ...(stringOrUndefined(parsed['policy_snapshot_sha256'])
          ? { policy_snapshot_sha256: String(parsed['policy_snapshot_sha256']) }
          : {}),
      };
    };

    const matchesFilters = (event: import('../ports/registry-service.js').RegistryGovernanceEvent): boolean => {
      if (input.event_type && event.event_type !== input.event_type) return false;
      if (input.publication_urn && event.publication_urn !== input.publication_urn) return false;
      if (input.logical_key && event.logical_urn !== skillUrn(input.logical_key) && event.logical_urn !== agentUrn(input.logical_key)) {
        return false;
      }
      return true;
    };

    if (typeof input.after_position === 'number') {
      for (
        let position = Math.max(0, Math.trunc(input.after_position) + 1);
        position < eventUrns.length && events.length < limit;
        position += 1
      ) {
        const event = await loadEvent(position);
        if (event && matchesFilters(event)) events.push(event);
      }
    } else {
      // Newest first. Events are recorded in occurrence order, so a `since`
      // cutoff ends the scan instead of filtering every historical event.
      for (let position = eventUrns.length - 1; position >= 0 && events.length < limit; position -= 1) {
        const event = await loadEvent(position);
        if (!event) continue;
        if (input.since && event.occurred_at && event.occurred_at < input.since) break;
        if (input.until && event.occurred_at && event.occurred_at > input.until) continue;
        if (matchesFilters(event)) events.push(event);
      }
    }
    return { events, latest_position: latestPosition };
  }

  /**
   * Immutability report for one artifact: whether the CAS backend (S3
   * Object Lock) currently enforces retention for the object. Read-only;
   * file-system backends cannot enforce WORM and report null object lock.
   */
  async getArtifactRetention(
    input: { sha256: string },
  ): Promise<import('../ports/registry-service.js').RegistryArtifactRetention | null> {
    const stored = await this.deps.cas.getBySha256(input.sha256);
    if (!stored) return null;
    if (!this.deps.cas.getRetention) {
      return {
        sha256: input.sha256,
        present: true,
        object_lock: null,
        immutability_enforced: false,
      };
    }
    const retention = await this.deps.cas.getRetention(input.sha256);
    const mode = retention?.mode ?? null;
    const retainUntil = retention?.retain_until ?? null;
    const active =
      mode === 'COMPLIANCE' ||
      (mode === 'GOVERNANCE' && (!retainUntil || Date.parse(retainUntil) > Date.now()));
    return {
      sha256: input.sha256,
      present: true,
      object_lock: { mode, retain_until: retainUntil, legal_hold: retention?.legal_hold ?? null },
      immutability_enforced: active,
    };
  }

  /**
   * Cross-log consistency comparison: the internal governance Merkle log vs
   * the companion Tessera log. Both receive the same records in order
   * (staging is best-effort, so the companion may be behind — never silently
   * misaligned). Companion leaves are re-derived from the record bytes they
   * served; roots are compared at the common size. Read-only.
   */
  async compareGovernanceTransparencyLog(): Promise<
    import('../ports/registry-service.js').RegistryGovernanceTransparencyComparison
  > {
    const reconciler = this.deps.transparencyReconciler;
    const logId = reconciler?.log_id;
    if (!reconciler || !logId || !reconciler.fetchLogState) {
      throw new RegistryCoreError(
        'TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED',
        'Governance transparency comparison requires TESSERA_SIDECAR_URL, TRANSPARENCY_APPEND_LOG_ID, and a companion log with the native API enabled.',
      );
    }
    const state = await this.getGovernanceLogState();
    const internalEvents = state.leaves
      .map((leaf, index) => ({
        leaf_index: index,
        event_artifact_urn: leaf.event_artifact_urn ?? '',
      }))
      .filter((event) => event.event_artifact_urn.length > 0);

    const companionState = await reconciler.fetchLogState({ log_id: logId });
    const companionTreeSize = numberOrUndefined(companionState['tree_size']) ?? 0;

    const companionEntries: Array<{
      leaf_hash: string;
      record_leaf_hash: string;
      payload?: { log_leaf_index?: number; event_artifact_urn?: string };
    }> = [];
    for (let index = 0; index < companionTreeSize; index += 1) {
      const entry = await reconciler.fetchLogEntry({ log_id: logId, entry_index: index });
      const leafHash = stringOrUndefined(entry['leaf_hash']) ?? '';
      const recordB64 = stringOrUndefined(entry['record_b64']) ?? '';
      const recordBytes = recordB64 ? Buffer.from(recordB64, 'base64') : Buffer.alloc(0);
      const recordLeafHash = rfc6962LeafHashBytes(recordBytes).toString('hex');
      let payload: { log_leaf_index?: number; event_artifact_urn?: string } | undefined;
      try {
        const parsed = JSON.parse(recordBytes.toString('utf8')) as { payload?: Record<string, unknown> };
        const rawPayload = parsed && typeof parsed === 'object' ? parsed.payload : undefined;
        if (rawPayload && typeof rawPayload === 'object') {
          const eventArtifactUrn = stringOrUndefined(rawPayload['event_artifact_urn']);
          const logLeafIndex = numberOrUndefined(rawPayload['log_leaf_index']);
          payload = {
            ...(typeof logLeafIndex === 'number' ? { log_leaf_index: logLeafIndex } : {}),
            ...(eventArtifactUrn ? { event_artifact_urn: eventArtifactUrn } : {}),
          };
        }
      } catch {
        // Non-JSON or non-intent records simply cannot anchor internal events.
      }
      companionEntries.push({
        leaf_hash: leafHash,
        record_leaf_hash: recordLeafHash,
        ...(payload ? { payload } : {}),
      });
    }

    return summarizeGovernanceTransparencyComparison({
      log_id: logId,
      internal_events: internalEvents,
      companion_entries: companionEntries,
      compared_at: nowIso(),
    });
  }

  async getGovernanceLogProof(input: { leaf_index: number }): Promise<import('../ports/registry-service.js').RegistryGovernanceLogProof | null> {
    const node = await this.deps.graph.getNode(GOVERNANCE_LOG_URN);
    const leafHashes = node && Array.isArray(node.properties['leaf_hashes']) ? (node.properties['leaf_hashes'] as string[]) : [];
    if (input.leaf_index < 0 || input.leaf_index >= leafHashes.length) return null;
    const eventUrns = node && Array.isArray(node.properties['event_artifact_urns']) ? (node.properties['event_artifact_urns'] as string[]) : [];
    const proof = generateInclusionProof(leafHashes, input.leaf_index);
    return {
      log_id: 'registry-governance',
      leaf_index: input.leaf_index,
      tree_size: leafHashes.length,
      leaf_hash: `hex:${leafHashes[input.leaf_index]}`,
      proof_hashes: proof.map((hash) => `hex:${hash}`),
      root_hash: `hex:${computeMerkleRoot(leafHashes)}`,
      ...(eventUrns[input.leaf_index] ? { event_artifact_urn: eventUrns[input.leaf_index] as string } : {}),
    };
  }

  async replayGovernanceLog(): Promise<import('../ports/registry-service.js').RegistryGovernanceLogReplay> {
    const node = await this.deps.graph.getNode(GOVERNANCE_LOG_URN);
    const leafHashes = node && Array.isArray(node.properties['leaf_hashes']) ? (node.properties['leaf_hashes'] as string[]) : [];
    const recomputed = leafHashes.length > 0 ? computeMerkleRoot(leafHashes) : null;
    const recorded = node ? (stringOrUndefined(node.properties['root_hash']) ?? null) : null;
    return {
      log_id: 'registry-governance',
      tree_size: leafHashes.length,
      recorded_root_hash: recorded,
      recomputed_root_hash: recomputed,
      consistent: recorded === recomputed,
    };
  }

  private async publishCanonicalRdfArtifact(input: {
    publication_urn: string;
    logical_urn: string;
    properties: Record<string, unknown>;
  }): Promise<{ artifact_urn: string; sha256: string }> {
    // Edges excluded from the projected graph: sg:hasCanonicalRdf is a
    // self-reference to the projection artifact, prov:wasGeneratedBy is
    // attached by the task hook after publication, detached signatures must
    // reside outside the canonical payload they sign, and sg:hasPublicationEnvelope
    // references the frozen operational envelope artifact.
    const edges = (await this.deps.graph.listEdgesFrom(input.publication_urn)).filter(
      (edge) =>
        edge.predicate !== 'sg:hasCanonicalRdf' &&
        edge.predicate !== 'prov:wasGeneratedBy' &&
        edge.predicate !== 'sg:hasDetachedSignature' &&
        edge.predicate !== 'sg:hasPublicationEnvelope' &&
        edge.predicate !== 'sg:hasUsageFeedbackReport',
    );
    let lines: string[];
    try {
      lines = projectPublicationGraphToNQuads({
        publication_urn: input.publication_urn,
        logical_urn: input.logical_urn,
        properties: omitProperties(input.properties, PUBLICATION_PROJECTION_PROP_KEYS),
        edges: edges.map((edge) => ({ predicate: edge.predicate, to_urn: edge.to_urn })),
      });
    } catch (err) {
      throw new RegistryCoreError(
        'CANONICAL_RDF_INVALID_IRI',
        err instanceof Error ? err.message : 'Publication graph contains an invalid IRI.',
      );
    }
    const { nquads, sha256 } = await computeCanonicalRdf(lines);
    const artifact = await this.deps.cas.put({
      bytes: Buffer.from(nquads, 'utf8'),
      media_type: 'application/n-quads',
      original_path: `generated/canonical-rdf/${sanitizePathSegment(input.publication_urn)}.nq`,
    });
    const artifactNodeUrn = artifactUrn(artifact.sha256);
    await this.deps.graph.upsertNode({
      urn: artifactNodeUrn,
      entity_type: 'ARTIFACT',
      properties: {
        sha256: artifact.sha256,
        size_bytes: artifact.size_bytes,
        media_type: artifact.media_type,
        original_path: artifact.original_path,
        governance_role: 'canonical_rdf',
      },
    });
    await this.deps.graph.upsertEdge({
      from_urn: input.publication_urn,
      to_urn: artifactNodeUrn,
      predicate: 'sg:hasCanonicalRdf',
      properties: {},
    });
    return { artifact_urn: artifactNodeUrn, sha256 };
  }

  private async attachGovernanceArtifacts(
    publicationUrn: string,
    artifacts: Array<{
      role: 'policy_package' | 'validation_report' | 'certification_evidence' | 'review_evidence' | 'review_evidence';
      artifact_urn: string;
      sha256?: string;
    }>,
  ) {
    for (const artifact of artifacts) {
      await this.deps.graph.upsertEdge({
        from_urn: publicationUrn,
        to_urn: artifact.artifact_urn,
        predicate:
          artifact.role === 'policy_package'
            ? 'sg:governedByPolicy'
            : artifact.role === 'validation_report'
              ? 'sg:validatedBy'
              : artifact.role === 'review_evidence'
                ? 'sg:reviewedBy'
                : 'sg:certificationEvidence',
        properties: {},
      });
    }
  }

  private async loadGovernanceArtifacts(publicationUrn: string) {
    const node = await this.deps.graph.getNode(publicationUrn);
    if (!node) return [] as import('../ports/registry-service.js').RegistryGovernanceArtifactRef[];
    const policyEdges = await this.deps.graph.listEdgesFrom(node.urn, 'sg:governedByPolicy');
    const validationEdges = await this.deps.graph.listEdgesFrom(node.urn, 'sg:validatedBy');
    const certificationEdges = await this.deps.graph.listEdgesFrom(node.urn, 'sg:certificationEvidence');
    const reviewEdges = await this.deps.graph.listEdgesFrom(node.urn, 'sg:reviewedBy');
    // Edge iteration order is backend-dependent (Fuseki gives no ordering
    // guarantee), so impose the shared total order here: every envelope
    // derivation must agree byte-for-byte with the prepared candidate.
    return sortGovernanceArtifactRefs([
      ...(await this.mapGovernanceArtifacts(policyEdges, 'policy_package')),
      ...(await this.mapGovernanceArtifacts(validationEdges, 'validation_report')),
      ...(await this.mapGovernanceArtifacts(certificationEdges, 'certification_evidence')),
      ...(await this.mapGovernanceArtifacts(reviewEdges, 'review_evidence')),
    ]);
  }

  private async mapGovernanceArtifacts(
    edges: Array<{ to_urn: string }>,
    role: 'policy_package' | 'validation_report' | 'certification_evidence' | 'review_evidence',
  ) {
    const values = await Promise.all(
      edges.map(async (edge) => {
        const artifactNode = await this.deps.graph.getNode(edge.to_urn);
        return {
          role,
          artifact_urn: edge.to_urn,
          ...(toOptionalStringProp('sha256', parseArtifactSha256(edge.to_urn))),
          ...(artifactNode ? maybeTransparencyAppendIntentProp(artifactNode.properties) : {}),
        } satisfies import('../ports/registry-service.js').RegistryGovernanceArtifactRef;
      }),
    );
    return values;
  }

  private async recordPublicationAppendIntent(input: {
    publication_urn: string;
    logical_key: string;
    entity_type: 'AGENT_VERSION' | 'SKILL_VERSION';
    note: string;
  }) {
    if (!this.deps.appendIntentPublisher) return;
    const envelope =
      input.entity_type === 'AGENT_VERSION'
        ? await this.getAgentPublicationEnvelope({
            agent_key: extractLogicalKeyFromPublicationUrn(input.publication_urn),
            version: extractVersionFromPublicationUrn(input.publication_urn),
          })
        : await this.getSkillPublicationEnvelope({
            skill_key: extractLogicalKeyFromPublicationUrn(input.publication_urn),
            version: extractVersionFromPublicationUrn(input.publication_urn),
          });
    if (!envelope) return;
    const appendIntent = await this.deps.appendIntentPublisher.publishAppendIntent({
      source_urn: input.publication_urn,
      source_type: 'publication_envelope',
      digest: envelope.canonical_json_sha256,
      digest_algorithm: 'sha256',
      content_type: 'application/json',
      note: input.note,
      payload: {
        publication_urn: envelope.publication_urn,
        logical_urn: envelope.logical_urn,
        entity_type: envelope.entity_type,
        canonical_json_sha256: envelope.canonical_json_sha256,
        governance_artifact_urns: envelope.governance_artifacts.map((artifact) => artifact.artifact_urn),
      },
    });
    const appendIntentWithArtifact = await this.attachCheckpointArtifactToAppendIntent(appendIntent, input.logical_key);
    const publicationNode = await this.deps.graph.getNode(input.publication_urn);
    if (!publicationNode) return;
    await this.replaceSnapshot(publicationNode.properties, {
      urn: publicationNode.urn,
      entity_type: publicationNode.entity_type,
      properties: {
        ...publicationNode.properties,
        ...transparencyAppendIntentProps(appendIntentWithArtifact),
      },
    });
  }

  private async attachGovernanceArtifactAppendIntent(input: {
    artifact_urn: string;
    role:
      | 'policy_package'
      | 'validation_report'
      | 'certification_evidence'
      | 'review_evidence'
      | 'provenance_signature'
      | 'provenance_export'
      | 'validation_report_rdf'
      | 'validation_report_signature';
    logical_key: string;
    publication_urn: string;
    sha256: string;
    payload: Record<string, unknown>;
  }) {
    if (!this.deps.appendIntentPublisher) return;
    const appendIntent = await this.deps.appendIntentPublisher.publishAppendIntent({
      source_urn: input.artifact_urn,
      source_type: 'governance_event',
      digest: input.sha256,
      digest_algorithm: 'sha256',
      content_type: 'application/json',
      note: input.role,
      payload: {
        role: input.role,
        logical_key: input.logical_key,
        publication_urn: input.publication_urn,
        artifact_urn: input.artifact_urn,
        payload: input.payload,
      },
    });
    const appendIntentWithArtifact = await this.attachCheckpointArtifactToAppendIntent(
      appendIntent,
      `${input.logical_key}-${input.role}`,
    );
    const artifactNode = await this.deps.graph.getNode(input.artifact_urn);
    if (!artifactNode) return;
    await this.deps.graph.upsertNode({
      urn: artifactNode.urn,
      entity_type: artifactNode.entity_type,
      properties: {
        ...artifactNode.properties,
        ...transparencyAppendIntentProps(appendIntentWithArtifact),
      },
    });
  }

  private async attachCheckpointArtifactToAppendIntent(
    appendIntent: import('../ports/registry-service.js').RegistryTransparencyAppendIntentRef,
    logicalKey: string,
  ) {
    if (!appendIntent.tessera_checkpoint_url || !appendIntent.tessera_checkpoint_note_sha256) {
      return appendIntent;
    }
    try {
      // The URL originates from the sidecar/runtime response; keep the fetch
      // bounded and pinned: only http(s), no redirects, hard timeout.
      let checkpointUrl: URL;
      try {
        checkpointUrl = new URL(appendIntent.tessera_checkpoint_url);
      } catch {
        return appendIntent;
      }
      if (checkpointUrl.protocol !== 'http:' && checkpointUrl.protocol !== 'https:') {
        return appendIntent;
      }
      const response = await fetch(checkpointUrl, {
        redirect: 'error',
        signal: AbortSignal.timeout(5_000),
      });
      if (!response.ok) {
        return appendIntent;
      }
      const text = await response.text();
      const bytes = Buffer.from(text, 'utf8');
      const sha256 = sha256Hex(bytes);
      if (sha256 !== appendIntent.tessera_checkpoint_note_sha256) {
        return appendIntent;
      }
      const artifact = await this.deps.cas.put({
        bytes,
        media_type: 'text/plain',
        original_path: `generated/tessera-checkpoint/${sanitizePathSegment(logicalKey)}.txt`,
      });
      const artifactUrnValue = artifactUrn(artifact.sha256);
      await this.deps.graph.upsertNode({
        urn: artifactUrnValue,
        entity_type: 'ARTIFACT',
        properties: {
          sha256: artifact.sha256,
          size_bytes: artifact.size_bytes,
          media_type: artifact.media_type,
          original_path: artifact.original_path,
          governance_role: 'tessera_checkpoint_note',
          log_id: appendIntent.log_id,
          ...(typeof appendIntent.tessera_checkpoint_tree_size === 'number'
            ? { tree_size: appendIntent.tessera_checkpoint_tree_size }
            : {}),
          ...(appendIntent.tessera_checkpoint_root_hash ? { root_hash: appendIntent.tessera_checkpoint_root_hash } : {}),
          checkpoint_url: appendIntent.tessera_checkpoint_url,
        },
      });
      return {
        ...appendIntent,
        tessera_checkpoint_artifact_urn: artifactUrnValue,
      };
    } catch {
      return appendIntent;
    }
  }

  async getPublicationVerification(input: { publication_urn: string }): Promise<RegistryPublicationVerification | null> {
    const node = await this.deps.graph.getNode(input.publication_urn);
    if (!node || (node.entity_type !== 'SKILL_VERSION' && node.entity_type !== 'AGENT_VERSION')) {
      return null;
    }
    try {
      const logicalKey = extractLogicalKeyFromPublicationUrn(node.urn);
      const version = extractVersionFromPublicationUrn(node.urn);
      return node.entity_type === 'SKILL_VERSION'
        ? await this.getSkillPublicationVerification({ skill_key: logicalKey, version })
        : await this.getAgentPublicationVerification({ agent_key: logicalKey, version });
    } catch {
      // A malformed publication URN is reported as not found, mirroring the
      // provenance lookup behaviour.
      return null;
    }
  }

  // Non-throwing mirror of the policy-driven gate enforcement (build plan
  // 3.3c): evaluate every gate the bound policy configures against the
  // version's CURRENT state and explain the outcome. Read-only — nothing is
  // recorded, nothing throws.
  async getPublicationGateHints(input: {
    publication_urn: string;
  }): Promise<import('../ports/registry-service.js').RegistryPublicationGateHints | null> {
    const node = await this.deps.graph.getNode(input.publication_urn);
    if (!node || node.properties['draft_claim_sha256'] || (node.entity_type !== 'SKILL_VERSION' && node.entity_type !== 'AGENT_VERSION')) {
      return null;
    }
    const properties = node.properties;
    let bound: Awaited<ReturnType<DefaultRegistryService['readBoundPolicyDocument']>>;
    try {
      bound = await this.readBoundPolicyDocument(properties);
    } catch (err) {
      if (err instanceof RegistryCoreError && (err.code === 'POLICY_PACKAGE_UNREADABLE' || err.code === 'POLICY_PACKAGE_INVALID')) {
        const policy_version = stringOrUndefined(properties['policy_version']) ?? 'registry-policy/v1';
        const policy = await this.findPolicyPackageNode(policy_version);
        return {
          publication_urn: node.urn,
          policy_version,
          gates: policy?.properties['required_ontology_version'] ? [{
            gate: 'required_ontology_version',
            operation: 'certify',
            applicable: true,
            satisfied: false,
            reason: err.message,
          }] : [],
          would_publish: false,
          would_certify: false,
        };
      }
      throw err;
    }
    if (!bound) {
      return {
        publication_urn: node.urn,
        policy_version: null,
        gates: [],
        would_publish: true,
        would_certify: true,
      };
    }
    const { policyVersion } = bound;
    const gates = bound.parsed.gates;
    const hints: Array<import('../ports/registry-service.js').RegistryGateHint> = [];
    // Non-applicable gates are normalized to satisfied:true / "not
    // configured" so the output never implies a verdict about a gate the
    // policy does not set.
    const pushGate = (
      gate: import('../ports/registry-service.js').RegistryGateHint['gate'],
      operation: 'publish' | 'certify',
      applicable: boolean,
      state: { satisfied: boolean; reason: string },
    ) => {
      hints.push({
        gate,
        operation,
        applicable,
        satisfied: applicable ? state.satisfied : true,
        reason: applicable ? state.reason : 'policy does not configure this gate',
      });
    };

    // Human review binds at publish and certify (mirrors enforceHumanReviewGate).
    const reviewStatus = stringOrUndefined(properties['review_status']) ?? 'unset';
    const reviewSatisfied = properties['review_status'] === 'approved';
    const reviewReason = reviewSatisfied
      ? `review_status is ${reviewStatus}`
      : `review_status is ${reviewStatus}; policy ${policyVersion} requires an approved review`;
    pushGate('require_human_review', 'publish', gates.require_human_review === true, {
      satisfied: reviewSatisfied,
      reason: reviewReason,
    });
    pushGate('require_human_review', 'certify', gates.require_human_review === true, {
      satisfied: reviewSatisfied,
      reason: reviewReason,
    });

    // Exact ontology-version pinning binds at certify/recertify only. It uses
    // the publication's validated ontology, so enabling it never changes the
    // publish gate or the historical verification verdict.
    try {
      const requiredOntology = await this.evaluateRequiredOntologyVersionGate({
        properties,
        errorCodePrefix: node.entity_type === 'SKILL_VERSION' ? 'SKILL_VERSION' : 'AGENT_VERSION',
        validationContext: {
          entity_type: node.entity_type,
          logical_key: stringOrUndefined(properties['skill_key'])
            ?? stringOrUndefined(properties['agent_key'])
            ?? extractLogicalKeyFromPublicationUrn(node.urn),
          version_urn: node.urn,
        },
      });
      pushGate('required_ontology_version', 'certify', requiredOntology.applicable, {
        satisfied: requiredOntology.satisfied,
        reason: requiredOntology.reason,
      });
    } catch (err) {
      pushGate('required_ontology_version', 'certify', true, {
        satisfied: false,
        reason: err instanceof Error ? err.message : 'required ontology gate could not be evaluated',
      });
    }

    // Validation binds at publish: a draft has never passed validation
    // (mirrors the publish-only branch of enforcePublicationTrustGates).
    const status = lifecycleStatus(properties);
    pushGate('require_validation', 'publish', gates.require_validation === true, {
      satisfied: status !== 'draft',
      reason:
        status !== 'draft'
          ? `lifecycle is ${status}`
          : `lifecycle is ${status}; policy ${policyVersion} requires validation before publish`,
    });

    const needsEvidence =
      gates.require_signature === true ||
      gates.require_trusted_publisher === true ||
      gates.require_build_provenance === true ||
      gates.require_sbom === true ||
      gates.require_pqc_signature === true;
    const verification = needsEvidence ? await this.getPublicationVerification({ publication_urn: node.urn }) : null;
    const validChecks = (verification?.signature_checks ?? []).filter(
      (check) =>
        check.cryptographic_verification_passed &&
        check.envelope_sha256_matches &&
        (check.trusted_public_key_resolved ||
          (check.signature_kind === 'keyless' && check.keyless?.verified === true)),
    );

    pushGate('require_signature', 'certify', gates.require_signature === true, {
      satisfied: validChecks.length > 0,
      reason:
        validChecks.length > 0
          ? `${validChecks.length} verified qualified signature(s)`
          : `no verified qualified detached signature; policy ${policyVersion} requires one before certify`,
    });

    const pqcChecks = validChecks.filter(
      (check) =>
        check.signature_kind === 'trusted_key' && PQC_SIGNATURE_ALGORITHMS.has(check.signature_algorithm),
    );
    pushGate('require_pqc_signature', 'certify', gates.require_pqc_signature === true, {
      satisfied: pqcChecks.length > 0,
      reason:
        pqcChecks.length > 0
          ? `${pqcChecks.length} verified post-quantum (ml-dsa-65) signature(s)`
          : `no verified post-quantum (ml-dsa-65) detached signature; policy ${policyVersion} requires one before certify (keyless signatures do not satisfy this gate)`,
    });

    const publisher = stringOrUndefined(properties['publisher']);
    let publisherMatched = false;
    if (gates.require_trusted_publisher === true && publisher) {
      for (const check of validChecks) {
        const trustedKey = await this.getTrustedPublicKey({ key_ref: check.key_ref });
        const owner = stringOrUndefined(trustedKey?.public_key.properties['owner']);
        if (owner && owner === publisher) {
          publisherMatched = true;
          break;
        }
      }
    }
    pushGate('require_trusted_publisher', 'certify', gates.require_trusted_publisher === true, {
      satisfied: publisherMatched,
      reason: publisherMatched
        ? `a trusted key is owned by publisher ${publisher}`
        : publisher
          ? `no trusted signing key is owned by publisher ${publisher}`
          : 'no publisher recorded on the publication',
    });

    const hasProvenance = gates.require_build_provenance === true && await this.hasBoundAttestation(verification, 'build');
    pushGate('require_build_provenance', 'certify', gates.require_build_provenance === true, {
      satisfied: hasProvenance,
      reason: hasProvenance
        ? 'verified build provenance bound to a publication artifact'
        : `policy ${policyVersion} requires verified build provenance bound to a publication artifact`,
    });
    const hasSbom = gates.require_sbom === true && await this.hasBoundAttestation(verification, 'sbom');
    pushGate('require_sbom', 'certify', gates.require_sbom === true, {
      satisfied: hasSbom,
      reason: hasSbom
        ? 'verified SBOM bound to a publication artifact'
        : `policy ${policyVersion} requires a verified SBOM bound to a publication artifact`,
    });

    const unsatisfiedFor = (operation: 'publish' | 'certify') =>
      hints.some((hint) => hint.operation === operation && hint.applicable && !hint.satisfied);
    return {
      publication_urn: node.urn,
      policy_version: policyVersion,
      gates: hints,
      would_publish: !unsatisfiedFor('publish'),
      would_certify: !unsatisfiedFor('certify'),
    };
  }

  async createAgentProvenanceSignature(
    input: { agent_key: string; version: number } & import('../ports/registry-service.js').RegistryProvenanceSignatureInput,
  ): Promise<CreateResult<import('../ports/registry-service.js').RegistryProvenanceSignatureRecord>> {
    const version = await this.getAgentVersion(input);
    if (!version) {
      throw new RegistryCoreError('AGENT_VERSION_NOT_FOUND', 'Agent version not found.');
    }
    return await this.attachProvenanceSignature({
      publication_urn: version.agent_version.urn,
      logical_key: input.agent_key,
      errorPrefix: 'AGENT_VERSION',
      signature: input,
    });
  }

  async createSkillProvenanceSignature(
    input: { skill_key: string; version: number } & import('../ports/registry-service.js').RegistryProvenanceSignatureInput,
  ): Promise<CreateResult<import('../ports/registry-service.js').RegistryProvenanceSignatureRecord>> {
    const version = await this.getSkillVersion(input);
    if (!version) {
      throw new RegistryCoreError('SKILL_VERSION_NOT_FOUND', 'Skill version not found.');
    }
    return await this.attachProvenanceSignature({
      publication_urn: version.skill_version.urn,
      logical_key: input.skill_key,
      errorPrefix: 'SKILL_VERSION',
      signature: input,
    });
  }

  async prepareAgentProvenanceSignature(input: {
    agent_key: string;
    version: number;
  }): Promise<import('../ports/registry-service.js').RegistryPreparedProvenanceSignature> {
    const version = await this.getAgentVersion(input);
    if (!version) {
      throw new RegistryCoreError('AGENT_VERSION_NOT_FOUND', 'Agent version not found.');
    }
    return await this.prepareProvenanceSignatureRecord({
      publication_urn: version.agent_version.urn,
      logical_key: input.agent_key,
      errorPrefix: 'AGENT_VERSION',
    });
  }

  async prepareSkillProvenanceSignature(input: {
    skill_key: string;
    version: number;
  }): Promise<import('../ports/registry-service.js').RegistryPreparedProvenanceSignature> {
    const version = await this.getSkillVersion(input);
    if (!version) {
      throw new RegistryCoreError('SKILL_VERSION_NOT_FOUND', 'Skill version not found.');
    }
    return await this.prepareProvenanceSignatureRecord({
      publication_urn: version.skill_version.urn,
      logical_key: input.skill_key,
      errorPrefix: 'SKILL_VERSION',
    });
  }

  /**
   * Pin the current canonical provenance export digest for signing. The
   * canonical N-Quads bytes are already content-addressed and immutable; the
   * prepare record pins WHICH digest a subsequent signature attach must bind,
   * so a keyless signer (Fulcio round-trip in between) signs exactly the bytes
   * the registry will verify against. Attach fail-closes if the export grew
   * since prepare (`*_PROVENANCE_SIGNATURE_PREPARED_STALE`).
   */
  private async prepareProvenanceSignatureRecord(input: {
    publication_urn: string;
    logical_key: string;
    errorPrefix: 'SKILL_VERSION' | 'AGENT_VERSION';
  }): Promise<import('../ports/registry-service.js').RegistryPreparedProvenanceSignature> {
    const provenance = await this.getPublicationProvenance({ publication_urn: input.publication_urn });
    if (!provenance) {
      throw new RegistryCoreError(
        `${input.errorPrefix}_PROVENANCE_SIGNATURE_CONFLICT`,
        'Provenance is not available for this version.',
      );
    }
    const created_at = nowIso();
    const expires_at = new Date(Date.now() + PREPARED_PROVENANCE_TTL_MS).toISOString();
    const record: PreparedProvenanceSignatureRecord = {
      schema: PREPARED_PROVENANCE_SCHEMA,
      publication_urn: input.publication_urn,
      logical_key: input.logical_key,
      created_at,
      expires_at,
      provenance_sha256: provenance.evidence.canonical_rdf_sha256,
    };
    const artifact = await this.deps.cas.put({
      bytes: Buffer.from(canonicalJsonString(record), 'utf8'),
      media_type: 'application/json',
      original_path: `generated/prepared-provenance-signature/${sanitizePathSegment(input.logical_key)}.json`,
    });
    const preparedUrn = artifactUrn(artifact.sha256);
    await this.deps.graph.upsertNode({
      urn: preparedUrn,
      entity_type: 'ARTIFACT',
      properties: {
        sha256: artifact.sha256,
        size_bytes: artifact.size_bytes,
        media_type: artifact.media_type,
        original_path: artifact.original_path,
        governance_role: 'prepared_provenance_signature',
        publication_urn: input.publication_urn,
        expires_at,
      },
    });
    return {
      prepared_provenance_urn: preparedUrn,
      publication_urn: input.publication_urn,
      expires_at,
      provenance_sha256: record.provenance_sha256,
      canonical_rdf_artifact_urn: provenance.evidence.canonical_rdf_artifact_urn,
    };
  }

  private async loadPreparedProvenanceSignatureRecord(input: {
    prepared_provenance_urn: string;
    expected_publication_urn: string;
    errorPrefix: 'SKILL_VERSION' | 'AGENT_VERSION';
  }): Promise<PreparedProvenanceSignatureRecord> {
    const notFound = () =>
      new RegistryCoreError(
        `${input.errorPrefix}_PROVENANCE_SIGNATURE_PREPARED_NOT_FOUND`,
        'Prepared provenance signature not found.',
      );
    const sha256 = parseArtifactSha256(input.prepared_provenance_urn);
    const stored = sha256 ? await this.deps.cas.getBySha256(sha256) : null;
    if (!stored || !stored.digest_verified) throw notFound();
    let record: PreparedProvenanceSignatureRecord;
    try {
      record = JSON.parse(
        new TextDecoder('utf-8', { fatal: false }).decode(stored.bytes),
      ) as PreparedProvenanceSignatureRecord;
    } catch {
      throw notFound();
    }
    if (record.schema !== PREPARED_PROVENANCE_SCHEMA || record.publication_urn !== input.expected_publication_urn) {
      throw notFound();
    }
    if (Date.parse(record.expires_at) <= Date.now()) {
      throw new RegistryCoreError(
        `${input.errorPrefix}_PROVENANCE_SIGNATURE_PREPARED_EXPIRED`,
        'Prepared provenance signature expired; run prepare again.',
      );
    }
    return record;
  }

  /**
   * Attach a detached signature over the canonical provenance export.
   * Fail-closed: trusted-key signatures must resolve to a trusted, unexpired
   * key and verify over the current canonical N-Quads; an explicit digest
   * differing from the current export is rejected as stale so signers
   * re-fetch (provenance grows with every lifecycle operation).
   *
   * Keyless bundles require a prepared record (`prepare-provenance-signature`):
   * the bundle is verified over exactly the pinned canonical bytes with
   * live-clock certificate validity at attach, and the pinned digest must
   * still be current (`*_PROVENANCE_SIGNATURE_PREPARED_STALE` otherwise).
   */
  private async attachProvenanceSignature(input: {
    publication_urn: string;
    logical_key: string;
    errorPrefix: 'SKILL_VERSION' | 'AGENT_VERSION';
    signature: import('../ports/registry-service.js').RegistryProvenanceSignatureInput;
  }): Promise<CreateResult<import('../ports/registry-service.js').RegistryProvenanceSignatureRecord>> {
    const provenance = await this.getPublicationProvenance({ publication_urn: input.publication_urn });
    if (!provenance) {
      throw new RegistryCoreError(
        `${input.errorPrefix}_PROVENANCE_SIGNATURE_CONFLICT`,
        'Provenance is not available for this version.',
      );
    }
    const provenance_sha256 = provenance.evidence.canonical_rdf_sha256;
    if (input.signature.provenance_sha256 && input.signature.provenance_sha256 !== provenance_sha256) {
      throw new RegistryCoreError(
        `${input.errorPrefix}_PROVENANCE_SIGNATURE_STALE`,
        'The supplied provenance digest is not the current export; re-fetch the provenance and sign the current canonical bytes.',
      );
    }
    const canonicalArtifact = await this.readCasArtifact(provenance_sha256);
    const canonicalBytes = canonicalArtifact ? Buffer.from(canonicalArtifact.bytes) : null;
    if (!canonicalBytes) {
      throw new RegistryCoreError(
        `${input.errorPrefix}_PROVENANCE_SIGNATURE_CONFLICT`,
        'Canonical provenance export could not be read.',
      );
    }

    let signer = input.signature.signer;
    let key_ref: string;
    let algorithm: string;
    let signatureValue: string;
    let keylessSection:
      | { identity: string; issuer: string; certificate_chain_pem: string; bundle: unknown }
      | undefined;

    if (input.signature.keyless_bundle !== undefined) {
      if (!input.signature.prepared_provenance_urn) {
        throw new RegistryCoreError(
          `${input.errorPrefix}_PROVENANCE_SIGNATURE_PREPARED_REQUIRED`,
          'Keyless provenance signatures require prepared_provenance_urn from prepare-provenance-signature (the bundle must be verified over pinned canonical bytes).',
        );
      }
      const prepared = await this.loadPreparedProvenanceSignatureRecord({
        prepared_provenance_urn: input.signature.prepared_provenance_urn,
        expected_publication_urn: input.publication_urn,
        errorPrefix: input.errorPrefix,
      });
      if (prepared.provenance_sha256 !== provenance_sha256) {
        throw new RegistryCoreError(
          `${input.errorPrefix}_PROVENANCE_SIGNATURE_PREPARED_STALE`,
          'The provenance export grew since prepare; run prepare again and re-sign the current canonical bytes.',
        );
      }
      const outcome = verifyKeylessBundle({
        bundle: input.signature.keyless_bundle,
        signed_bytes: canonicalBytes,
        policy: this.deps.keyless ?? null,
        at: new Date(),
        require_valid_at: new Date(),
      });
      if (!outcome.verified || !outcome.identity || !outcome.issuer) {
        throw new RegistryCoreError(
          `${input.errorPrefix}_KEYLESS_SIGNATURE_INVALID`,
          `Keyless signature rejected: ${outcome.error ?? 'verification failed'}.`,
        );
      }
      const bundle = input.signature.keyless_bundle as Record<string, unknown>;
      const messageSignature = (bundle['messageSignature'] as Record<string, unknown> | undefined) ?? {};
      signatureValue =
        typeof messageSignature['signature'] === 'string' ? `base64:${messageSignature['signature']}` : 'keyless';
      key_ref = outcome.identity;
      algorithm = outcome.algorithm ?? 'keyless';
      keylessSection = {
        identity: outcome.identity,
        issuer: outcome.issuer,
        certificate_chain_pem: outcome.certificate_chain_pem ?? '',
        bundle: input.signature.keyless_bundle,
      };
    } else {
      if (!input.signature.key_ref || !input.signature.algorithm || !input.signature.signature) {
        throw new RegistryCoreError(
          `${input.errorPrefix}_PROVENANCE_SIGNATURE_INVALID`,
          'Provenance signatures require key_ref, algorithm, and signature (or a prepared keyless bundle).',
        );
      }
      const resolvedKey = await this.resolveTrustedPublicKeyMaterial(input.signature.key_ref);
      if (!resolvedKey) {
        throw new RegistryCoreError(
          `${input.errorPrefix}_PROVENANCE_SIGNATURE_KEY_UNTRUSTED`,
          'Signature key_ref does not resolve to a trusted, unexpired public key.',
        );
      }
      const verified = verifyDetachedSignatureBytes({
        algorithm: input.signature.algorithm,
        public_key_pem: resolvedKey.public_key_pem,
        message: canonicalBytes.toString('utf8'),
        signature: input.signature.signature,
      });
      if (!verified) {
        throw new RegistryCoreError(
          `${input.errorPrefix}_PROVENANCE_SIGNATURE_INVALID`,
          'Signature does not verify over the canonical provenance bytes for this version.',
        );
      }
      key_ref = input.signature.key_ref;
      algorithm = input.signature.algorithm;
      signatureValue = input.signature.signature;
    }

    // Idempotent for an identical re-attach; conflicting duplicates fail.
    const existingEdges = await this.deps.graph.listEdgesFrom(input.publication_urn, 'sg:hasProvenanceSignature');
    for (const edge of existingEdges) {
      const node = await this.deps.graph.getNode(edge.to_urn);
      if (
        node &&
        stringOrUndefined(node.properties['key_ref']) === key_ref &&
        stringOrUndefined(node.properties['provenance_sha256']) === provenance_sha256
      ) {
        if (stringOrUndefined(node.properties['signature']) === signatureValue) {
          return { created: false, value: this.toProvenanceSignatureRecord(node) };
        }
        throw new RegistryCoreError(
          `${input.errorPrefix}_PROVENANCE_SIGNATURE_CONFLICT`,
          'A different provenance signature from this key already exists for the current export.',
        );
      }
    }

    const signed_at = nowIso();
    const content = canonicalJsonString({
      publication_urn: input.publication_urn,
      signer,
      key_ref,
      algorithm,
      signed_at,
      provenance_sha256,
      signature: signatureValue,
      ...(keylessSection ? { keyless: keylessSection } : {}),
    });
    const artifact = await this.deps.cas.put({
      bytes: Buffer.from(content, 'utf8'),
      media_type: 'application/json',
      original_path: `generated/provenance-signature/${sanitizePathSegment(input.logical_key)}.json`,
    });
    const artifactNodeUrn = artifactUrn(artifact.sha256);
    await this.deps.graph.upsertNode({
      urn: artifactNodeUrn,
      entity_type: 'ARTIFACT',
      properties: {
        sha256: artifact.sha256,
        size_bytes: artifact.size_bytes,
        media_type: artifact.media_type,
        original_path: artifact.original_path,
        governance_role: 'provenance_signature',
        signer,
        key_ref,
        algorithm,
        signed_at,
        provenance_sha256,
        signature: signatureValue,
        ...(keylessSection
          ? { keyless: true, keyless_identity: keylessSection.identity, keyless_issuer: keylessSection.issuer }
          : {}),
      },
    });
    await this.deps.graph.upsertEdge({
      from_urn: input.publication_urn,
      to_urn: artifactNodeUrn,
      predicate: 'sg:hasProvenanceSignature',
      properties: {},
    });

    // Transparency: stage the signature record AND the signed export digest
    // through the sidecar (best-effort, like lifecycle events). The export
    // artifact gets a lightweight node so reconciliation can find its intent
    // via this signature's provenance_sha256.
    await this.attachGovernanceArtifactAppendIntent({
      artifact_urn: artifactNodeUrn,
      role: 'provenance_signature',
      logical_key: input.logical_key,
      publication_urn: input.publication_urn,
      sha256: artifact.sha256,
      payload: {
        publication_urn: input.publication_urn,
        provenance_sha256,
        signer,
        key_ref,
      },
    });
    const exportArtifactNodeUrn = artifactUrn(provenance_sha256);
    await this.deps.graph.upsertNode({
      urn: exportArtifactNodeUrn,
      entity_type: 'ARTIFACT',
      properties: {
        sha256: provenance_sha256,
        governance_role: 'provenance_export',
        publication_urn: input.publication_urn,
      },
    });
    await this.attachGovernanceArtifactAppendIntent({
      artifact_urn: exportArtifactNodeUrn,
      role: 'provenance_export',
      logical_key: input.logical_key,
      publication_urn: input.publication_urn,
      sha256: provenance_sha256,
      payload: { publication_urn: input.publication_urn },
    });

    const node = await this.deps.graph.getNode(artifactNodeUrn);
    if (!node) {
      throw new RegistryCoreError(
        `${input.errorPrefix}_PROVENANCE_SIGNATURE_CONFLICT`,
        'Failed to store the provenance signature.',
      );
    }
    return { created: true, value: this.toProvenanceSignatureRecord(node) };
  }

  private toProvenanceSignatureRecord(node: {
    urn: string;
    properties: Record<string, unknown>;
  }): import('../ports/registry-service.js').RegistryProvenanceSignatureRecord {
    return {
      artifact_urn: node.urn,
      ...toOptionalStringProp('sha256', stringOrUndefined(node.properties['sha256']) ?? parseArtifactSha256(node.urn)),
      signer: String(node.properties['signer'] ?? ''),
      key_ref: String(node.properties['key_ref'] ?? ''),
      algorithm: String(node.properties['algorithm'] ?? ''),
      signed_at: String(node.properties['signed_at'] ?? ''),
      provenance_sha256: String(node.properties['provenance_sha256'] ?? ''),
      signature: String(node.properties['signature'] ?? ''),
      ...(node.properties['keyless'] === true
        ? {
            keyless: {
              identity: String(node.properties['keyless_identity'] ?? ''),
              issuer: String(node.properties['keyless_issuer'] ?? ''),
            },
          }
        : {}),
    };
  }

  async createAgentReportSignature(
    input: { agent_key: string; version: number } & import('../ports/registry-service.js').RegistryReportSignatureInput,
  ): Promise<CreateResult<import('../ports/registry-service.js').RegistryReportSignatureRecord>> {
    const version = await this.getAgentVersion(input);
    if (!version) {
      throw new RegistryCoreError('AGENT_VERSION_NOT_FOUND', 'Agent version not found.');
    }
    return await this.attachReportSignature({
      publication_urn: version.agent_version.urn,
      logical_key: input.agent_key,
      errorPrefix: 'AGENT_VERSION',
      signature: input,
    });
  }

  async createSkillReportSignature(
    input: { skill_key: string; version: number } & import('../ports/registry-service.js').RegistryReportSignatureInput,
  ): Promise<CreateResult<import('../ports/registry-service.js').RegistryReportSignatureRecord>> {
    const version = await this.getSkillVersion(input);
    if (!version) {
      throw new RegistryCoreError('SKILL_VERSION_NOT_FOUND', 'Skill version not found.');
    }
    return await this.attachReportSignature({
      publication_urn: version.skill_version.urn,
      logical_key: input.skill_key,
      errorPrefix: 'SKILL_VERSION',
      signature: input,
    });
  }

  /**
   * Attach a detached signature over a specific validation report artifact's
   * canonical RDF export. Fail-closed: the target must be one of the
   * version's `sg:validatedBy` reports carrying an RDF representation, the
   * key must resolve to a trusted, unexpired key, and the signature must
   * verify over the canonical N-Quads bytes. Reports are immutable, so
   * signatures are valid or invalid — never stale.
   */
  private async attachReportSignature(input: {
    publication_urn: string;
    logical_key: string;
    errorPrefix: 'SKILL_VERSION' | 'AGENT_VERSION';
    signature: import('../ports/registry-service.js').RegistryReportSignatureInput;
  }): Promise<CreateResult<import('../ports/registry-service.js').RegistryReportSignatureRecord>> {
    const governanceRefs = await this.loadGovernanceArtifacts(input.publication_urn);
    const reportRefs = governanceRefs.filter((ref) => ref.role === 'validation_report');
    const target = reportRefs.find((ref) => ref.artifact_urn === input.signature.report_artifact_urn);
    if (!target) {
      throw new RegistryCoreError(
        `${input.errorPrefix}_REPORT_SIGNATURE_TARGET_INVALID`,
        'The report_artifact_urn is not one of this version\'s validation report artifacts.',
      );
    }
    const reportBytes = await this.getArtifactBytes({ artifact_urn: target.artifact_urn });
    let reportCanonicalSha: string | null = null;
    if (reportBytes) {
      try {
        const parsed = JSON.parse(new TextDecoder('utf-8', { fatal: false }).decode(reportBytes.bytes)) as {
          payload?: { validator?: string; rdf?: { canonical_rdf_sha256?: string } };
        };
        if (parsed.payload?.validator === 'shacl-v1' && typeof parsed.payload.rdf?.canonical_rdf_sha256 === 'string') {
          reportCanonicalSha = parsed.payload.rdf.canonical_rdf_sha256;
        }
      } catch {
        reportCanonicalSha = null;
      }
    }
    if (!reportCanonicalSha) {
      throw new RegistryCoreError(
        `${input.errorPrefix}_REPORT_SIGNATURE_TARGET_INVALID`,
        'The target report has no standardized RDF representation to sign.',
      );
    }
    const resolvedKey = await this.resolveTrustedPublicKeyMaterial(input.signature.key_ref);
    if (!resolvedKey) {
      throw new RegistryCoreError(
        `${input.errorPrefix}_REPORT_SIGNATURE_KEY_UNTRUSTED`,
        'Signature key_ref does not resolve to a trusted, unexpired public key.',
      );
    }
    const canonicalArtifact = await this.readCasArtifact(reportCanonicalSha);
    const canonicalBytes = canonicalArtifact ? Buffer.from(canonicalArtifact.bytes) : null;
    if (!canonicalBytes) {
      throw new RegistryCoreError(
        `${input.errorPrefix}_REPORT_SIGNATURE_TARGET_INVALID`,
        'The report canonical RDF artifact could not be read.',
      );
    }
    const verified = verifyDetachedSignatureBytes({
      algorithm: input.signature.algorithm,
      public_key_pem: resolvedKey.public_key_pem,
      message: canonicalBytes.toString('utf8'),
      signature: input.signature.signature,
    });
    if (!verified) {
      throw new RegistryCoreError(
        `${input.errorPrefix}_REPORT_SIGNATURE_INVALID`,
        'Signature does not verify over the report canonical RDF bytes.',
      );
    }

    // Idempotent for an identical re-attach; conflicting duplicates fail.
    const existingEdges = await this.deps.graph.listEdgesFrom(input.publication_urn, 'sg:hasReportSignature');
    for (const edge of existingEdges) {
      const node = await this.deps.graph.getNode(edge.to_urn);
      if (
        node &&
        stringOrUndefined(node.properties['key_ref']) === input.signature.key_ref &&
        stringOrUndefined(node.properties['report_canonical_rdf_sha256']) === reportCanonicalSha
      ) {
        if (stringOrUndefined(node.properties['signature']) === input.signature.signature) {
          return { created: false, value: this.toReportSignatureRecord(node) };
        }
        throw new RegistryCoreError(
          `${input.errorPrefix}_REPORT_SIGNATURE_CONFLICT`,
          'A different report signature from this key already exists for this report.',
        );
      }
    }

    const signed_at = nowIso();
    const content = canonicalJsonString({
      publication_urn: input.publication_urn,
      report_artifact_urn: target.artifact_urn,
      report_canonical_rdf_sha256: reportCanonicalSha,
      signer: input.signature.signer,
      key_ref: input.signature.key_ref,
      algorithm: input.signature.algorithm,
      signed_at,
      signature: input.signature.signature,
    });
    const artifact = await this.deps.cas.put({
      bytes: Buffer.from(content, 'utf8'),
      media_type: 'application/json',
      original_path: `generated/report-signature/${sanitizePathSegment(input.logical_key)}.json`,
    });
    const artifactNodeUrn = artifactUrn(artifact.sha256);
    await this.deps.graph.upsertNode({
      urn: artifactNodeUrn,
      entity_type: 'ARTIFACT',
      properties: {
        sha256: artifact.sha256,
        size_bytes: artifact.size_bytes,
        media_type: artifact.media_type,
        original_path: artifact.original_path,
        governance_role: 'validation_report_signature',
        signer: input.signature.signer,
        key_ref: input.signature.key_ref,
        algorithm: input.signature.algorithm,
        signed_at,
        report_artifact_urn: target.artifact_urn,
        report_canonical_rdf_sha256: reportCanonicalSha,
        signature: input.signature.signature,
      },
    });
    await this.deps.graph.upsertEdge({
      from_urn: input.publication_urn,
      to_urn: artifactNodeUrn,
      predicate: 'sg:hasReportSignature',
      properties: {},
    });
    await this.attachGovernanceArtifactAppendIntent({
      artifact_urn: artifactNodeUrn,
      role: 'validation_report_signature',
      logical_key: input.logical_key,
      publication_urn: input.publication_urn,
      sha256: artifact.sha256,
      payload: {
        publication_urn: input.publication_urn,
        report_artifact_urn: target.artifact_urn,
        report_canonical_rdf_sha256: reportCanonicalSha,
        signer: input.signature.signer,
        key_ref: input.signature.key_ref,
      },
    });
    const node = await this.deps.graph.getNode(artifactNodeUrn);
    if (!node) {
      throw new RegistryCoreError(
        `${input.errorPrefix}_REPORT_SIGNATURE_CONFLICT`,
        'Failed to store the report signature.',
      );
    }
    return { created: true, value: this.toReportSignatureRecord(node) };
  }

  private toReportSignatureRecord(node: {
    urn: string;
    properties: Record<string, unknown>;
  }): import('../ports/registry-service.js').RegistryReportSignatureRecord {
    return {
      artifact_urn: node.urn,
      ...toOptionalStringProp('sha256', stringOrUndefined(node.properties['sha256']) ?? parseArtifactSha256(node.urn)),
      signer: String(node.properties['signer'] ?? ''),
      key_ref: String(node.properties['key_ref'] ?? ''),
      algorithm: String(node.properties['algorithm'] ?? ''),
      signed_at: String(node.properties['signed_at'] ?? ''),
      report_artifact_urn: String(node.properties['report_artifact_urn'] ?? ''),
      report_canonical_rdf_sha256: String(node.properties['report_canonical_rdf_sha256'] ?? ''),
      signature: String(node.properties['signature'] ?? ''),
    };
  }

  /**
   * Re-verify every stored report signature on read: the target report and
   * its canonical artifact must be retrievable (and the report must still
   * declare the signed digest), the key must resolve, and the crypto must
   * pass — otherwise the row is `invalid`.
   */
  private async buildReportSignatureChecks(
    publicationUrn: string,
  ): Promise<import('../ports/registry-service.js').RegistryReportSignatureVerification[]> {
    const edges = await this.deps.graph.listEdgesFrom(publicationUrn, 'sg:hasReportSignature');
    const checks: import('../ports/registry-service.js').RegistryReportSignatureVerification[] = [];
    for (const edge of edges) {
      const node = await this.deps.graph.getNode(edge.to_urn);
      if (!node || node.entity_type !== 'ARTIFACT') continue;
      const signer = stringOrUndefined(node.properties['signer']);
      const key_ref = stringOrUndefined(node.properties['key_ref']);
      const algorithm = stringOrUndefined(node.properties['algorithm']);
      const signed_at = stringOrUndefined(node.properties['signed_at']);
      const report_artifact_urn = stringOrUndefined(node.properties['report_artifact_urn']);
      const report_canonical_rdf_sha256 = stringOrUndefined(node.properties['report_canonical_rdf_sha256']);
      const signature = stringOrUndefined(node.properties['signature']);
      if (
        !signer ||
        !key_ref ||
        !algorithm ||
        !signed_at ||
        !report_artifact_urn ||
        !report_canonical_rdf_sha256 ||
        !signature
      ) {
        continue;
      }

      let report_artifact_present = false;
      const reportSha = parseArtifactSha256(report_artifact_urn);
      if (reportSha) {
        try {
          const reportBytes = await this.readCasArtifact(reportSha);
          if (reportBytes) {
            const parsed = JSON.parse(new TextDecoder('utf-8', { fatal: false }).decode(reportBytes.bytes)) as {
              payload?: { rdf?: { canonical_rdf_sha256?: string } };
            };
            report_artifact_present = parsed.payload?.rdf?.canonical_rdf_sha256 === report_canonical_rdf_sha256;
          }
        } catch {
          report_artifact_present = false;
        }
      }
      let canonicalBytes: Buffer | null = null;
      try {
        const canonicalArtifact = await this.readCasArtifact(report_canonical_rdf_sha256);
        canonicalBytes = canonicalArtifact ? Buffer.from(canonicalArtifact.bytes) : null;
      } catch {
        canonicalBytes = null;
      }
      const resolvedKey = await this.resolveTrustedPublicKeyMaterialAtSigning(key_ref, signed_at);
      const cryptographic_verification_passed =
        canonicalBytes !== null && resolvedKey
          ? verifyDetachedSignatureBytes({
              algorithm,
              public_key_pem: resolvedKey.public_key_pem,
              message: canonicalBytes.toString('utf8'),
              signature,
            })
          : false;
      const verdict: 'valid' | 'invalid' =
        report_artifact_present &&
        canonicalBytes !== null &&
        resolvedKey &&
        cryptographic_verification_passed
          ? 'valid'
          : 'invalid';
      checks.push({
        artifact_urn: node.urn,
        signer,
        key_ref,
        algorithm,
        signed_at,
        report_artifact_urn,
        report_canonical_rdf_sha256,
        report_artifact_present,
        canonical_artifact_present: canonicalBytes !== null,
        trusted_public_key_resolved: Boolean(resolvedKey),
        ...(resolvedKey
          ? {
              key_trusted_at_signing: resolvedKey.key_trusted_at_signing,
              key_trust_status: resolvedKey.key_trust_status,
            }
          : {}),
        cryptographic_verification_passed,
        verdict,
      });
    }
    checks.sort(
      (left, right) =>
        left.key_ref.localeCompare(right.key_ref) ||
        left.signed_at.localeCompare(right.signed_at) ||
        left.artifact_urn.localeCompare(right.artifact_urn),
    );
    return checks;
  }

  async getPublicationReportSignatures(input: {
    publication_urn: string;
  }): Promise<import('../ports/registry-service.js').RegistryReportSignatureVerification[]> {
    return await this.buildReportSignatureChecks(input.publication_urn);
  }

  /** Fail-closed violation for SHACL-AF policies whose runtime is missing
   * or failed: validation must never pass semantics that did not execute. */
  private shaclRuntimeFailureViolation(
    policyVersion: string,
    focusUrn: string,
    err: unknown,
  ): ValidationViolation {
    const reason =
      err instanceof ShaclRuntimeRequiredError
        ? 'the runtime is not configured (set SHACL_RUNTIME_URL)'
        : err instanceof Error
          ? err.message
          : String(err);
    return {
      focusNode: focusUrn,
      resultPath: 'policy_version',
      sourceConstraintComponent: 'ShaclRuntimeConstraintComponent',
      sourceShape: `policy:${policyVersion}`,
      message: `policy ${policyVersion} requires the SHACL-AF runtime: ${reason}`,
      severity: 'Violation',
    };
  }

  async getPublicationProvenance(input: { publication_urn: string }): Promise<import('../ports/registry-service.js').RegistryPublicationProvenance | null> {
    const start = await this.deps.graph.getNode(input.publication_urn);
    if (!start || (start.entity_type !== 'SKILL_VERSION' && start.entity_type !== 'AGENT_VERSION')) {
      return null;
    }

    // Walk the prov:wasDerivedFrom chain back to the original submission.
    const chainUrns: string[] = [];
    const derivedFromByUrn = new Map<string, string[]>();
    const visited = new Set<string>();
    let current: string | null = start.urn;
    while (current && !visited.has(current) && chainUrns.length < 50) {
      visited.add(current);
      chainUrns.push(current);
      const derivationEdges = await this.deps.graph.listEdgesFrom(current, 'prov:wasDerivedFrom');
      const targets = derivationEdges.map((edge) => edge.to_urn);
      derivedFromByUrn.set(current, targets);
      current = targets[0] ?? null;
    }

    // For every snapshot in the chain, reconstruct the activities that
    // generated it, the entities those activities used, and the agents
    // they were associated with.
    const derivation_chain = [];
    const replay: Array<{
      occurred_at?: string;
      operation: string;
      actor?: string;
      version_urn: string;
      status: string;
    }> = [];
    for (const versionUrn of chainUrns) {
      const targetingEdges = await this.deps.graph.listEdgesTo(versionUrn, 'sg:targets');
      const activities = [];
      for (const edge of targetingEdges) {
        const taskNode = await this.deps.graph.getNode(edge.from_urn);
        if (!taskNode || taskNode.entity_type !== 'TASK') continue;
        const usedEdges = await this.deps.graph.listEdgesFrom(taskNode.urn, 'prov:used');
        const used = [];
        for (const usedEdge of usedEdges) {
          const usedNode = await this.deps.graph.getNode(usedEdge.to_urn);
          used.push({
            urn: usedEdge.to_urn,
            ...(usedNode ? { entity_type: usedNode.entity_type as string } : {}),
          });
        }
        const agentEdges = await this.deps.graph.listEdgesFrom(taskNode.urn, 'prov:wasAssociatedWith');
        const associated_agents = [];
        for (const agentEdge of agentEdges) {
          const agentNode = await this.deps.graph.getNode(agentEdge.to_urn);
          associated_agents.push({
            urn: agentEdge.to_urn,
            ...(agentNode && stringOrUndefined(agentNode.properties['agent_name'])
              ? { agent_name: String(agentNode.properties['agent_name']) }
              : {}),
            ...(stringOrUndefined(agentEdge.properties['role']) ? { role: String(agentEdge.properties['role']) } : {}),
          });
        }
        const operation = stringOrUndefined(taskNode.properties['operation']) ?? 'unknown';
        const status = stringOrUndefined(taskNode.properties['status']) ?? 'completed';
        const occurredAt = stringOrUndefined(taskNode.properties['occurred_at']);
        const actor = stringOrUndefined(taskNode.properties['author']);
        activities.push({
          task_urn: taskNode.urn,
          operation,
          status,
          ...(occurredAt ? { occurred_at: occurredAt } : {}),
          ...(actor ? { actor } : {}),
          used,
          associated_agents,
        });
        replay.push({
          ...(occurredAt ? { occurred_at: occurredAt } : {}),
          operation,
          ...(actor ? { actor } : {}),
          version_urn: versionUrn,
          status,
        });
      }
      activities.sort((left, right) => (left.occurred_at ?? '').localeCompare(right.occurred_at ?? ''));
      derivation_chain.push({
        version_urn: versionUrn,
        was_derived_from: derivedFromByUrn.get(versionUrn) ?? [],
        activities,
      });
    }
    replay.sort((left, right) => (left.occurred_at ?? '').localeCompare(right.occurred_at ?? ''));

    // Canonical provenance export: PROV-O projection -> RDFC-1.0 canonical
    // N-Quads -> content-addressed artifact. Idempotent by construction
    // (same graph shape/content => same digest => same bytes); detached
    // provenance signatures bind to that digest.
    const export_ = await canonicalizeProvenance({ entity: { urn: start.urn, entity_type: start.entity_type }, derivation_chain, replay });
    await this.deps.cas.put({
      bytes: Buffer.from(export_.nquads, 'utf8'),
      media_type: 'application/n-quads',
      original_path: `provenance/${sanitizePathSegment(start.urn)}.nq`,
    });

    const provenance_signatures = await this.buildProvenanceSignatureChecks(start.urn, export_.sha256);
    const all_provenance_signatures_verified =
      provenance_signatures.length > 0 && provenance_signatures.every((check) => check.verdict !== 'invalid');
    const current_provenance_signed = provenance_signatures.some((check) => check.verdict === 'valid');

    return {
      entity: { urn: start.urn, entity_type: start.entity_type },
      derivation_chain,
      replay,
      evidence: {
        canonical_rdf_sha256: export_.sha256,
        canonical_rdf_artifact_urn: artifactUrn(export_.sha256),
      },
      provenance_signatures,
      all_provenance_signatures_verified,
      current_provenance_signed,
    };
  }

  /**
   * Re-verify every stored provenance signature on read: fetch the signed
   * export from the CAS, resolve the trusted key, check the crypto, and
   * classify against the current digest. `stale` marks signatures made over
   * an earlier, still-retrievable export (provenance legitimately grows);
   * `invalid` covers missing artifacts, unresolvable/revoked keys, and bad
   * crypto.
   */
  private async buildProvenanceSignatureChecks(
    publicationUrn: string,
    currentSha256: string,
  ): Promise<import('../ports/registry-service.js').RegistryProvenanceSignatureVerification[]> {
    const edges = await this.deps.graph.listEdgesFrom(publicationUrn, 'sg:hasProvenanceSignature');
    const checks: import('../ports/registry-service.js').RegistryProvenanceSignatureVerification[] = [];
    for (const edge of edges) {
      const node = await this.deps.graph.getNode(edge.to_urn);
      if (!node || node.entity_type !== 'ARTIFACT') continue;
      const signer = stringOrUndefined(node.properties['signer']);
      const key_ref = stringOrUndefined(node.properties['key_ref']);
      const algorithm = stringOrUndefined(node.properties['algorithm']);
      const signed_at = stringOrUndefined(node.properties['signed_at']);
      const provenance_sha256 = stringOrUndefined(node.properties['provenance_sha256']);
      const signature = stringOrUndefined(node.properties['signature']);
      if (!signer || !key_ref || !algorithm || !signed_at || !provenance_sha256 || !signature) continue;

      let signedBytes: Buffer | null = null;
      try {
        const signedArtifact = await this.readCasArtifact(provenance_sha256);
        signedBytes = signedArtifact ? Buffer.from(signedArtifact.bytes) : null;
      } catch {
        signedBytes = null; // integrity mismatch reads as a missing artifact
      }
      const digest_matches_current = provenance_sha256 === currentSha256;
      if (node.properties['keyless'] === true) {
        // Keyless re-verification mirrors publication signatures: load the
        // stored bundle from the signature record artifact and anchor
        // certificate validity at the registry-witnessed attach time
        // (signed_at), never at audit time — Fulcio certs live minutes.
        const document = await this.loadSignatureDocument(node.urn);
        const keylessSection =
          document && typeof document['keyless'] === 'object'
            ? (document['keyless'] as Record<string, unknown>)
            : undefined;
        const parsedSignedAt = Date.parse(signed_at);
        const validityAnchor = Number.isNaN(parsedSignedAt) ? new Date() : new Date(parsedSignedAt);
        const outcome = verifyKeylessBundle({
          bundle: keylessSection?.['bundle'],
          signed_bytes: signedBytes ?? undefined,
          policy: this.deps.keyless ?? null,
          at: validityAnchor,
        });
        const keylessIdentity = outcome.identity ?? stringOrUndefined(node.properties['keyless_identity']);
        const keylessIssuer = outcome.issuer ?? stringOrUndefined(node.properties['keyless_issuer']);
        const verdict: 'valid' | 'invalid' | 'stale' =
          signedBytes === null || !outcome.verified ? 'invalid' : digest_matches_current ? 'valid' : 'stale';
        checks.push({
          artifact_urn: node.urn,
          signer,
          key_ref,
          algorithm,
          signed_at,
          provenance_sha256,
          artifact_present: signedBytes !== null,
          trusted_public_key_resolved: false,
          keyless: {
            ...(keylessIdentity ? { identity: keylessIdentity } : {}),
            ...(keylessIssuer ? { issuer: keylessIssuer } : {}),
            verified: outcome.verified,
            validity_evaluated_at: outcome.validity_evaluated_at ?? validityAnchor.toISOString(),
            ...(outcome.failure_kind ? { failure_kind: outcome.failure_kind } : {}),
            ...(outcome.error ? { error: outcome.error } : {}),
            ...(outcome.certificate_chain_pem ? { certificate_chain_pem: outcome.certificate_chain_pem } : {}),
            ...(outcome.tlog ? { tlog: outcome.tlog } : {}),
          },
          cryptographic_verification_passed: signedBytes !== null && outcome.verified,
          digest_matches_current,
          verdict,
        });
        continue;
      }
      const resolvedKey = await this.resolveTrustedPublicKeyMaterialAtSigning(key_ref, signed_at);
      const cryptographic_verification_passed =
        signedBytes !== null && resolvedKey
          ? verifyDetachedSignatureBytes({
              algorithm,
              public_key_pem: resolvedKey.public_key_pem,
              message: signedBytes.toString('utf8'),
              signature,
            })
          : false;
      const verdict: 'valid' | 'invalid' | 'stale' =
        signedBytes === null || !resolvedKey || !cryptographic_verification_passed
          ? 'invalid'
          : digest_matches_current
            ? 'valid'
            : 'stale';
      checks.push({
        artifact_urn: node.urn,
        signer,
        key_ref,
        algorithm,
        signed_at,
        provenance_sha256,
        artifact_present: signedBytes !== null,
        trusted_public_key_resolved: Boolean(resolvedKey),
        ...(resolvedKey
          ? {
              key_trusted_at_signing: resolvedKey.key_trusted_at_signing,
              key_trust_status: resolvedKey.key_trust_status,
            }
          : {}),
        cryptographic_verification_passed,
        digest_matches_current,
        verdict,
      });
    }
    checks.sort(
      (left, right) =>
        left.key_ref.localeCompare(right.key_ref) ||
        left.signed_at.localeCompare(right.signed_at) ||
        left.artifact_urn.localeCompare(right.artifact_urn),
    );
    return checks;
  }

  private async getDetachedSignatures(publicationUrn: string): Promise<RegistryDetachedSignatureRecord[]> {
    const signatureEdges = await this.deps.graph.listEdgesFrom(publicationUrn, 'sg:hasDetachedSignature');
    const records: RegistryDetachedSignatureRecord[] = [];
    for (const edge of signatureEdges) {
      const node = await this.deps.graph.getNode(edge.to_urn);
      if (!node || node.entity_type !== 'ARTIFACT') continue;
      const signer = stringOrUndefined(node.properties['signer']);
      const key_ref = stringOrUndefined(node.properties['key_ref']);
      const algorithm = stringOrUndefined(node.properties['algorithm']);
      const signed_at = stringOrUndefined(node.properties['signed_at']);
      const envelope_sha256 = stringOrUndefined(node.properties['envelope_sha256']);
      const signature = stringOrUndefined(node.properties['signature']);
      if (!signer || !key_ref || !algorithm || !signed_at || !envelope_sha256 || !signature) continue;
      records.push({
        artifact_urn: node.urn,
        ...(toOptionalStringProp('sha256', parseArtifactSha256(node.urn))),
        signer,
        key_ref,
        algorithm,
        signed_at,
        envelope_sha256,
        signature,
        ...(node.properties['signed_payload'] === 'canonical_rdf' ? { signed_payload: 'canonical_rdf' as const } : {}),
        ...(stringOrUndefined(node.properties['transparency_log_ref'])
          ? { transparency_log_ref: String(node.properties['transparency_log_ref']) }
          : {}),
        ...(stringOrUndefined(node.properties['inclusion_proof_ref'])
          ? { inclusion_proof_ref: String(node.properties['inclusion_proof_ref']) }
          : {}),
        ...(node.properties['keyless'] === true &&
        stringOrUndefined(node.properties['keyless_identity']) &&
        stringOrUndefined(node.properties['keyless_issuer'])
          ? {
              keyless: {
                identity: String(node.properties['keyless_identity']),
                issuer: String(node.properties['keyless_issuer']),
              },
            }
          : {}),
      });
    }
    return records.sort((left, right) => left.signed_at.localeCompare(right.signed_at));
  }

  private async buildPublicationVerification(
    envelope: import('../ports/registry-service.js').RegistryPublicationEnvelope,
    liveEnvelope?: import('../ports/registry-service.js').RegistryPublicationEnvelope,
  ): Promise<RegistryPublicationVerification> {
    const recalculated = sha256Hex(Buffer.from(envelope.canonical_json, 'utf8'));
    const canonical_json_sha256_matches = recalculated === envelope.canonical_json_sha256;

    // Frozen publication envelope checks: confirm the recorded artifact still
    // hashes to its recorded digest, and whether the live graph derives the
    // same published bytes (evidence attached after publish changes them by
    // design).
    const envelopeArtifactUrn = envelope.publication_envelope_artifact_urn;
    const publication_envelope_artifact_present = Boolean(envelopeArtifactUrn);
    let publication_envelope_artifact_sha256_matches: boolean | null = null;
    if (envelopeArtifactUrn) {
      const recordedSha256 = envelope.publication_envelope_sha256 ?? parseArtifactSha256(envelopeArtifactUrn) ?? '';
      let got: Awaited<ReturnType<ArtifactStore['getBySha256']>> = null;
      try {
        got = recordedSha256 ? await this.deps.cas.getBySha256(recordedSha256) : null;
      } catch (err) {
        if (!(err instanceof CasIntegrityError)) throw err;
        // The store refused the read on an integrity mismatch: report it
        // rather than failing the whole verification request.
      }
      publication_envelope_artifact_sha256_matches =
        Boolean(recordedSha256) && got !== null && got.computed_sha256 === recordedSha256;
    }
    const live_envelope_matches_frozen_artifact =
      envelopeArtifactUrn && liveEnvelope
        ? sha256Hex(Buffer.from(liveEnvelope.canonical_json, 'utf8')) === envelope.canonical_json_sha256
        : null;

    // DSSE/in-toto attestations attached as evidence (build provenance,
    // SBOMs, scan results). Only verified evidence is ever stored, so the
    // aggregate is normally true; the flag surfaces any legacy anomaly.
    const attestationList =
      (await this.listAttestations({ publication_urn: envelope.publication_urn }))?.attestations ?? [];
    const all_attestation_signatures_valid = attestationList.every(
      (attestation) => attestation.signature_valid,
    );

    // Semantic digest: re-project the current publication graph to
    // canonical RDF (RDFC-1.0) and compare with the digest recorded at
    // publish time. Post-publish mutation of the graph is detected here,
    // mirroring the operational JSON digest check.
    let recomputedRdf: { nquads: string; sha256: string } | null = null;
    if (envelope.canonical_rdf_sha256 || envelope.detached_signatures.some((s) => s.signed_payload === 'canonical_rdf')) {
      const versionNode = await this.deps.graph.getNode(envelope.publication_urn);
      if (versionNode) {
        const edges = (await this.deps.graph.listEdgesFrom(versionNode.urn)).filter(
          (edge) =>
            edge.predicate !== 'sg:hasCanonicalRdf' &&
            edge.predicate !== 'prov:wasGeneratedBy' &&
            edge.predicate !== 'sg:hasDetachedSignature' &&
            edge.predicate !== 'sg:hasPublicationEnvelope' &&
            edge.predicate !== 'sg:hasUsageFeedbackReport',
        );
        const properties = omitProperties(versionNode.properties, PUBLICATION_PROJECTION_PROP_KEYS);
        const lines = projectPublicationGraphToNQuads({
          publication_urn: versionNode.urn,
          logical_urn: envelope.logical_urn,
          properties,
          edges: edges.map((edge) => ({ predicate: edge.predicate, to_urn: edge.to_urn })),
        });
        recomputedRdf = await computeCanonicalRdf(lines);
      }
    }
    const canonical_rdf_sha256_matches = envelope.canonical_rdf_sha256
      ? recomputedRdf?.sha256 === envelope.canonical_rdf_sha256
      : null;

    const signature_checks = await Promise.all(
      envelope.detached_signatures.map(async (signature) => {
        const signedPayload = signature.signed_payload ?? 'canonical_json';
        const expectedDigest = signedPayload === 'canonical_rdf' ? recomputedRdf?.sha256 : envelope.canonical_json_sha256;
        const signedBytes = signedPayload === 'canonical_rdf' ? recomputedRdf?.nquads : envelope.canonical_json;
        const envelope_sha256_matches = expectedDigest !== undefined && signature.envelope_sha256 === expectedDigest;
        if (signature.keyless) {
          const document = await this.loadSignatureDocument(signature.artifact_urn);
          const keylessSection =
            document && typeof document['keyless'] === 'object'
              ? (document['keyless'] as Record<string, unknown>)
              : undefined;
          // Fulcio certificates live ~10 minutes: validity must be anchored
          // at the registry-witnessed attach time (when the swap to the
          // chain was fully verified), not at audit time.
          const parsedSignedAt = Date.parse(signature.signed_at);
          const validityAnchor = Number.isNaN(parsedSignedAt) ? new Date() : new Date(parsedSignedAt);
          const keylessOutcome = verifyKeylessBundle({
            bundle: keylessSection?.['bundle'],
            signed_bytes: signedBytes === undefined ? undefined : Buffer.from(signedBytes, 'utf8'),
            policy: this.deps.keyless ?? null,
            at: validityAnchor,
          });
          const cryptographic_verification_passed = envelope_sha256_matches && keylessOutcome.verified;
          const failureStatus:
            | 'keyless_not_configured'
            | 'untrusted_certificate'
            | 'expired_certificate'
            | 'identity_policy_failed'
            | 'signature_mismatch'
            | 'cryptographic_failure'
            | 'tlog_inclusion_promise_failed'
            | 'tlog_not_configured' =
            keylessOutcome.failure_kind === 'not_configured'
              ? 'keyless_not_configured'
              : keylessOutcome.failure_kind === 'untrusted_certificate'
                ? 'untrusted_certificate'
                : keylessOutcome.failure_kind === 'expired_certificate'
                  ? 'expired_certificate'
                  : keylessOutcome.failure_kind === 'identity_policy_failed'
                    ? 'identity_policy_failed'
                    : keylessOutcome.failure_kind === 'tlog_inclusion_promise_failed'
                      ? 'tlog_inclusion_promise_failed'
                      : keylessOutcome.failure_kind === 'tlog_not_configured'
                        ? 'tlog_not_configured'
                        : keylessOutcome.failure_kind === 'digest_mismatch'
                          ? 'signature_mismatch'
                          : 'cryptographic_failure';
          return {
            artifact_urn: signature.artifact_urn,
            key_ref: signature.key_ref,
            signature_algorithm: signature.algorithm,
            signed_payload: signedPayload,
            signature_kind: 'keyless' as const,
            envelope_sha256_matches,
            trusted_public_key_resolved: false,
            cryptographic_verification_passed,
            keyless: {
              identity: keylessOutcome.identity ?? signature.keyless.identity,
              issuer: keylessOutcome.issuer ?? signature.keyless.issuer,
              verified: keylessOutcome.verified,
              validity_evaluated_at: keylessOutcome.validity_evaluated_at ?? validityAnchor.toISOString(),
              ...(keylessOutcome.failure_kind ? { failure_kind: keylessOutcome.failure_kind } : {}),
              ...(keylessOutcome.error ? { error: keylessOutcome.error } : {}),
              ...(keylessOutcome.certificate_chain_pem
                ? { certificate_chain_pem: keylessOutcome.certificate_chain_pem }
                : {}),
              ...(keylessOutcome.tlog ? { tlog: keylessOutcome.tlog } : {}),
            },
            inclusion_proof_present: Boolean(signature.inclusion_proof_ref),
            ...(await this.verifyTransparencyProof({
              signature,
              envelope_sha256: envelope.canonical_json_sha256,
            })),
            verification_status: !envelope_sha256_matches
              ? 'signature_mismatch'
              : keylessOutcome.verified
                ? 'verified'
                : failureStatus,
          } satisfies RegistryDetachedSignatureVerification;
        }
        const resolvedKey = await this.resolveTrustedPublicKeyMaterialAtSigning(
          signature.key_ref,
          signature.signed_at,
        );
        const cryptographic_verification_passed =
          envelope_sha256_matches && resolvedKey && signedBytes !== undefined
            ? verifyDetachedSignatureBytes({
                algorithm: signature.algorithm,
                public_key_pem: resolvedKey.public_key_pem,
                message: signedBytes,
                signature: signature.signature,
              })
            : false;
        return {
          artifact_urn: signature.artifact_urn,
          key_ref: signature.key_ref,
          signature_algorithm: signature.algorithm,
          signed_payload: signedPayload,
          signature_kind: 'trusted_key' as const,
          envelope_sha256_matches,
          trusted_public_key_resolved: Boolean(resolvedKey),
          ...(resolvedKey ? { trusted_public_key_urn: resolvedKey.key_urn } : {}),
          ...(resolvedKey
            ? {
                key_trusted_at_signing: resolvedKey.key_trusted_at_signing,
                key_trust_status: resolvedKey.key_trust_status,
              }
            : {}),
          cryptographic_verification_passed,
          ...(signature.transparency_log_ref ? { transparency_log_ref: signature.transparency_log_ref } : {}),
          ...(signature.inclusion_proof_ref ? { inclusion_proof_ref: signature.inclusion_proof_ref } : {}),
          inclusion_proof_present: Boolean(signature.inclusion_proof_ref),
          ...(
            await this.verifyTransparencyProof({
              signature,
              envelope_sha256: envelope.canonical_json_sha256,
            })
          ),
          verification_status: !envelope_sha256_matches
            ? 'signature_mismatch'
            : !resolvedKey
              ? 'missing_trusted_key'
              : !cryptographic_verification_passed
                ? 'cryptographic_failure'
                : 'verified',
        } satisfies RegistryDetachedSignatureVerification;
      }),
    );
    const everySignature = (matches: (check: RegistryDetachedSignatureVerification) => boolean) =>
      signature_checks.length > 0 && signature_checks.every(matches);
    const all_detached_signatures_match_envelope = everySignature((check) => check.envelope_sha256_matches);
    const all_detached_signatures_resolve_trusted_key = everySignature((check) => check.trusted_public_key_resolved);
    const all_detached_signatures_verify_cryptographically = everySignature((check) => check.cryptographic_verification_passed);
    const all_detached_signatures_verified = everySignature((check) => check.verification_status === 'verified');
    const all_detached_signatures_have_inclusion_proof = everySignature((check) => check.inclusion_proof_present);
    const all_detached_signatures_validate_transparency_proof = everySignature(
      (check) => check.transparency_verification_status === 'verified',
    );
    const transparencyStatuses = new Set(signature_checks.map((check) => check.transparency_verification_status));
    const publicationAppendIntent = envelope.transparency_append_intent
      ? buildAppendIntentVerification(envelope.transparency_append_intent)
      : undefined;
    const governanceAppendIntents = envelope.governance_artifacts
      .flatMap((artifact) => (artifact.transparency_append_intent ? [buildAppendIntentVerification(artifact.transparency_append_intent)] : []));
    const appendIntentStatuses = new Set(
      [
        ...(publicationAppendIntent ? [publicationAppendIntent.verification_status] : []),
        ...governanceAppendIntents.map((item) => item.verification_status),
      ],
    );
    return {
      envelope,
      canonical_json_sha256_matches,
      canonical_rdf_sha256_matches,
      publication_envelope_artifact_present,
      publication_envelope_artifact_sha256_matches,
      live_envelope_matches_frozen_artifact,
      attestations: attestationList,
      all_attestation_signatures_valid,
      all_detached_signatures_match_envelope,
      all_detached_signatures_resolve_trusted_key,
      all_detached_signatures_verify_cryptographically,
      all_detached_signatures_verified,
      all_detached_signatures_have_inclusion_proof,
      all_detached_signatures_validate_transparency_proof,
      signature_checks,
      ...(publicationAppendIntent ? { publication_append_intent: publicationAppendIntent } : {}),
      governance_append_intents: governanceAppendIntents,
      append_intent_verification_status:
        appendIntentStatuses.size === 0
          ? 'not_configured'
          : appendIntentStatuses.size === 1 && appendIntentStatuses.has('committed')
            ? 'committed'
            : appendIntentStatuses.has('submission_failed')
              ? appendIntentStatuses.has('committed') || appendIntentStatuses.has('staged_only')
                ? 'partial'
                : 'submission_failed'
              : appendIntentStatuses.has('staged_only')
                ? appendIntentStatuses.has('committed')
                  ? 'partial'
                  : 'staged_only'
                : 'partial',
      transparency_verification_status: transparencyStatuses.has('mismatch')
        ? 'mismatch'
        : transparencyStatuses.has('invalid')
          ? 'invalid'
          : transparencyStatuses.has('reference_only')
            ? 'reference_only'
            : all_detached_signatures_validate_transparency_proof
              ? 'verified'
              : 'missing',
      verification_status: !canonical_json_sha256_matches
        ? 'digest_mismatch'
        : !all_detached_signatures_match_envelope
          ? 'signature_mismatch'
          : all_detached_signatures_verified
            ? 'verified'
            : (signature_checks.find((check) => check.verification_status !== 'verified')?.verification_status ??
              'cryptographic_failure'),
    };
  }

  private async resolveTrustedPublicKeyMaterial(keyRef: string): Promise<{
    key_urn: string;
    algorithm: string;
    public_key_pem: string;
  } | null> {
    const trustedKey = await this.getTrustedPublicKey({ key_ref: keyRef });
    if (!trustedKey) return null;
    if (stringOrUndefined(trustedKey.public_key.properties['trust_status']) !== 'trusted') return null;
    if (!isWithinTrustWindow(trustedKey.public_key.properties, nowIso())) return null;
    return await this.readTrustedPublicKeyMaterial(trustedKey);
  }

  // Historical resolution for RE-VERIFICATION of already-stored signatures:
  // a signature attached while the key was trusted stays cryptographically
  // checkable after rotation/expiry (the attach-time resolver already gated
  // it). Revocation is the exception — a compromised key's signatures must
  // stop verifying everywhere, immediately. Superseded keys and keys past
  // valid_to resolve only when the signature's recorded signed_at falls
  // inside the key's trust window; the verdict surfaces key_trusted_at_signing
  // so consumers can distinguish historical from currently-trusted keys.
  private async resolveTrustedPublicKeyMaterialAtSigning(
    keyRef: string,
    signedAt: string,
  ): Promise<{
    key_urn: string;
    algorithm: string;
    public_key_pem: string;
    key_trusted_at_signing: boolean;
    key_trust_status: string;
  } | null> {
    const trustedKey = await this.getTrustedPublicKey({ key_ref: keyRef });
    if (!trustedKey) return null;
    const properties = trustedKey.public_key.properties;
    const status = stringOrUndefined(properties['trust_status']) ?? 'unknown';
    if (status === 'revoked') return null;
    const signedAtMs = Date.parse(signedAt);
    if (status === 'trusted') {
      if (!isWithinTrustWindow(properties, nowIso())) {
        // Expired/not-yet-valid now: only the signing-time window can save it.
        if (Number.isNaN(signedAtMs) || !isWithinTrustWindow(properties, signedAt)) return null;
      }
    } else if (status === 'superseded') {
      if (Number.isNaN(signedAtMs) || !isWithinTrustWindow(properties, signedAt)) return null;
    } else {
      return null;
    }
    const material = await this.readTrustedPublicKeyMaterial(trustedKey);
    if (!material) return null;
    return {
      ...material,
      key_trusted_at_signing:
        status === 'trusted' && isWithinTrustWindow(properties, nowIso()),
      key_trust_status: status,
    };
  }

  private async readTrustedPublicKeyMaterial(
    trustedKey: import('../ports/registry-service.js').RegistryTrustedPublicKey,
  ): Promise<{ key_urn: string; algorithm: string; public_key_pem: string } | null> {
    const artifactUrnValue = trustedKey.artifacts[0]?.artifact_urn;
    if (!artifactUrnValue) return null;
    const artifact = await this.getArtifact({ artifact_urn: artifactUrnValue });
    if (!artifact) return null;
    return {
      key_urn: trustedKey.public_key.urn,
      algorithm: String(trustedKey.public_key.properties['algorithm'] ?? 'unknown'),
      public_key_pem: artifact.content,
    };
  }

  private async getTransparencyCheckpointDetails(
    checkpointArtifactUrn: string,
    input?: {
      witness_quorum_required?: number;
      log_urn?: string;
    },
  ): Promise<import('../ports/registry-service.js').RegistryTransparencyCheckpointDetails | null> {
    const artifactNode = await this.deps.graph.getNode(checkpointArtifactUrn);
    if (!artifactNode || artifactNode.entity_type !== 'ARTIFACT') return null;
    const body = stringOrUndefined(artifactNode.properties['checkpoint_body']);
    const signature = stringOrUndefined(artifactNode.properties['checkpoint_signature']);
    const rootHash = stringOrUndefined(artifactNode.properties['root_hash']);
    const treeSize = numberOrUndefined(artifactNode.properties['tree_size']);
    if (!body || !signature || !rootHash || typeof treeSize !== 'number') return null;
    const signedNote = stringOrUndefined(artifactNode.properties['signed_note']);
    const fallbackSignedNote = signedNote ? parseSignedCheckpointNote(signedNote) : null;
    const signatures =
      parseTransparencyNoteSignatures(artifactNode.properties['signed_note_signatures_json']) ??
      fallbackSignedNote?.signatures ??
      [buildNormalizedCheckpointSignature(signature)];
    const signatureCount = numberOrUndefined(artifactNode.properties['signed_note_signature_count']) ?? signatures.length;
    const noteFormat = parseTransparencyNoteFormat(artifactNode.properties['note_format']) ?? (signedNote ? 'raw_signed_note' : 'normalized_checkpoint');
    const signedNoteSigner =
      stringOrUndefined(artifactNode.properties['signed_note_signer']) ?? fallbackSignedNote?.signed_note_signer;
    const signedNoteKeyHint =
      stringOrUndefined(artifactNode.properties['signed_note_key_hint']) ?? fallbackSignedNote?.signed_note_key_hint;
    const appendOnlyVerified = booleanOrUndefined(artifactNode.properties['append_only_verified']);
    const witnessAttestations = await this.deps.graph.listEdgesFrom(checkpointArtifactUrn, 'sg:hasWitnessAttestation');
    // Attestations count by DISTINCT witness, and waxing-style note
    // cosignatures count too (verified against attached witnesses at
    // ingestion) — the same witness can never satisfy a quorum alone. Counts
    // are re-evaluated against CURRENT trust posture: a witness must still be
    // attached to the log, trusted, inside its window, and bound to a
    // currently-trusted key (revocation is immediate everywhere).
    const attachedWitnessUrns = input?.log_urn
      ? new Set(
          (await this.deps.graph.listEdgesFrom(input.log_urn, 'sg:trustedByWitness')).map((edge) => edge.to_urn),
        )
      : null;
    const witnessCurrentValidity = new Map<string, boolean>();
    const isWitnessCurrentlyValid = async (witnessId: string): Promise<boolean> => {
      const cached = witnessCurrentValidity.get(witnessId);
      if (cached !== undefined) return cached;
      const witnessNode = await this.deps.graph.getNode(transparencyWitnessUrn(witnessId));
      let valid = false;
      if (
        witnessNode &&
        witnessNode.entity_type === 'TRANSPARENCY_WITNESS' &&
        (attachedWitnessUrns === null || attachedWitnessUrns.has(witnessNode.urn)) &&
        stringOrUndefined(witnessNode.properties['trust_status']) === 'trusted' &&
        isWithinTrustWindow(witnessNode.properties, nowIso())
      ) {
        const keyRef = stringOrUndefined(witnessNode.properties['key_ref']);
        const key = keyRef ? await this.resolveTrustedPublicKeyMaterial(keyRef) : null;
        valid = Boolean(key);
      }
      witnessCurrentValidity.set(witnessId, valid);
      return valid;
    };
    const validWitnessIds = new Set<string>();
    let validAttestationCount = 0;
    for (const edge of witnessAttestations) {
      const att = await this.deps.graph.getNode(edge.to_urn);
      if (att && att.entity_type === 'ARTIFACT' && att.properties['signature_valid'] === true) {
        const attestedWitnessId = stringOrUndefined(att.properties['witness_id']);
        if (attestedWitnessId && (await isWitnessCurrentlyValid(attestedWitnessId))) {
          validAttestationCount += 1;
          validWitnessIds.add(attestedWitnessId);
        }
      }
    }
    for (const signature of signatures) {
      if (signature.verification?.status === 'verified' && signature.verification.witness_id) {
        if (await isWitnessCurrentlyValid(signature.verification.witness_id)) {
          validWitnessIds.add(signature.verification.witness_id);
        }
      }
    }
    const witnessQuorumRequired = input?.witness_quorum_required ?? 0;
    return {
      checkpoint_artifact_urn: checkpointArtifactUrn,
      ...(toOptionalStringProp('sha256', parseArtifactSha256(checkpointArtifactUrn))),
      tree_size: treeSize,
      root_hash: rootHash,
      ...(stringOrUndefined(artifactNode.properties['occurred_at'])
        ? { occurred_at: String(artifactNode.properties['occurred_at']) }
        : {}),
      checkpoint_body: body,
      checkpoint_signature: signature,
      checkpoint_signature_valid: artifactNode.properties['checkpoint_signature_valid'] === true,
      ...(typeof appendOnlyVerified === 'boolean' ? { append_only_verified: appendOnlyVerified } : {}),
      ...(typeof input?.witness_quorum_required === 'number'
        ? { witness_quorum_satisfied: validWitnessIds.size >= witnessQuorumRequired }
        : {}),
      ...(typeof input?.witness_quorum_required === 'number'
        ? { witness_quorum_required: witnessQuorumRequired }
        : {}),
      valid_witness_attestation_count: validAttestationCount,
      valid_witness_count: validWitnessIds.size,
      note_format: noteFormat,
      signature_count: signatureCount,
      signatures,
      ...(signedNote ? { signed_note: signedNote } : {}),
      ...(signedNoteSigner ? { signed_note_signer: signedNoteSigner } : {}),
      ...(signedNoteKeyHint ? { signed_note_key_hint: signedNoteKeyHint } : {}),
    };
  }

  private async verifyWitnesses(input: {
    log: import('../ports/registry-service.js').RegistryTransparencyLogDetails;
    checkpoint_artifact_urn: string;
    checkpoint_body: string;
  }) {
    const witnessEdges = await this.deps.graph.listEdgesFrom(input.log.transparency_log.urn, 'sg:trustedByWitness');
    const attestationEdges = await this.deps.graph.listEdgesFrom(input.checkpoint_artifact_urn, 'sg:hasWitnessAttestation');
    const attestationNodes = await Promise.all(attestationEdges.map((edge) => this.deps.graph.getNode(edge.to_urn)));
    const checkpointArtifactNode = await this.deps.graph.getNode(input.checkpoint_artifact_urn);
    const noteSignatures =
      parseTransparencyNoteSignatures(checkpointArtifactNode?.properties['signed_note_signatures_json']) ?? [];
    return await Promise.all(
      witnessEdges.map(async (edge) => {
        const witness = await this.deps.graph.getNode(edge.to_urn);
        if (!witness || witness.entity_type !== 'TRANSPARENCY_WITNESS') {
          return {
            witness_id: edge.to_urn,
            trusted_witness_resolved: false,
            trusted_key_resolved: false,
            signature_valid: false,
            verification_status: 'missing_witness' as const,
          };
        }
        if (stringOrUndefined(witness.properties['trust_status']) !== 'trusted' || !isWithinTrustWindow(witness.properties, nowIso())) {
          return {
            witness_id: String(witness.properties['witness_id'] ?? witness.urn),
            trusted_witness_resolved: false,
            trusted_key_resolved: false,
            signature_valid: false,
            verification_status: 'missing_witness' as const,
          };
        }
        const keyRef = stringOrUndefined(witness.properties['key_ref']);
        const key = keyRef ? await this.resolveTrustedPublicKeyMaterial(keyRef) : null;
        const matchingAttestations = attestationNodes.filter(
          (node) =>
            node &&
            node.entity_type === 'ARTIFACT' &&
            node.properties['witness_id'] === witness.properties['witness_id'],
        );
        let signatureValid = false;
        if (key) {
          for (const attestationNode of matchingAttestations) {
            const signature = attestationNode
              ? stringOrUndefined(attestationNode.properties['signature'])
              : undefined;
            if (
              signature &&
              verifyDetachedSignatureBytes({
                algorithm: key.algorithm,
                public_key_pem: key.public_key_pem,
                message: input.checkpoint_body,
                signature,
              })
            ) {
              signatureValid = true;
              break;
            }
          }
        }
        const witnessId = String(witness.properties['witness_id'] ?? witness.urn);
        const noteCosignatureVerified = noteSignatures.some(
          (noteSignature) =>
            noteSignature.verification?.status === 'verified' &&
            noteSignature.verification.witness_id === witnessId,
        );
        const evidenceValid = Boolean(signatureValid) || noteCosignatureVerified;
        return {
          witness_id: witnessId,
          trusted_witness_resolved: true,
          trusted_key_resolved: Boolean(key),
          signature_valid: Boolean(signatureValid),
          note_cosignature_verified: noteCosignatureVerified,
          verification_status: !key
            ? ('missing_key' as const)
            : !evidenceValid
              ? ('cryptographic_failure' as const)
              : ('verified' as const),
        };
      }),
    );
  }

  private async listTransparencyCheckpointObservations(logUrn: string) {
    const edges = await this.deps.graph.listEdgesFrom(logUrn, 'sg:observedCheckpoint');
    const observations = await Promise.all(
      edges.map(async (edge) => {
        const node = await this.deps.graph.getNode(edge.to_urn);
        if (!node || node.entity_type !== 'ARTIFACT') return null;
        const checkpointArtifactUrn = stringOrUndefined(node.properties['checkpoint_artifact_urn']);
        const observedFromType = stringOrUndefined(node.properties['observed_from_type']);
        const observedFromId = stringOrUndefined(node.properties['observed_from_id']);
        const observedAt = stringOrUndefined(node.properties['observed_at']);
        if (
          !checkpointArtifactUrn ||
          !observedFromType ||
          !observedFromId ||
          !observedAt ||
          (observedFromType !== 'log' &&
            observedFromType !== 'witness' &&
            observedFromType !== 'distributor' &&
            observedFromType !== 'peer')
        ) {
          return null;
        }
        const checkpoint = await this.getTransparencyCheckpointDetails(checkpointArtifactUrn, {
          log_urn: logUrn,
        });
        if (!checkpoint) return null;
        const fallbackPayloadProvenance = buildCheckpointPayloadProvenance({
          checkpoint_body: checkpoint.checkpoint_body,
          checkpoint_signature: checkpoint.checkpoint_signature,
          signed_note: checkpoint.signed_note,
          note_format: checkpoint.note_format,
        });
        const noteFormat = parseTransparencyNoteFormat(node.properties['note_format']) ?? fallbackPayloadProvenance.note_format;
        const parseStrategy =
          parseTransparencyParseStrategy(node.properties['parse_strategy']) ?? fallbackPayloadProvenance.parse_strategy;
        const payloadSha256 = stringOrUndefined(node.properties['payload_sha256']) ?? fallbackPayloadProvenance.payload_sha256;
        const sourceChannel = stringOrUndefined(node.properties['source_channel']);
        const observerId = stringOrUndefined(node.properties['observer_id']);
        const observerType = stringOrUndefined(node.properties['observer_type']);
        const relayFromType = parseObservationPartyType(node.properties['relay_from_type']);
        const relayFromId = stringOrUndefined(node.properties['relay_from_id']);
        const relayHopCount = numberOrUndefined(node.properties['relay_hop_count']);
        const sourceCheckpointOccurredAt = stringOrUndefined(node.properties['source_checkpoint_occurred_at']);
        const observation: import('../ports/registry-service.js').RegistryTransparencyCheckpointObservation = {
          observation_artifact_urn: node.urn,
          observed_from_type: observedFromType,
          observed_from_id: observedFromId,
          observed_at: observedAt,
          checkpoint_artifact_urn: checkpointArtifactUrn,
          tree_size: checkpoint.tree_size,
          root_hash: checkpoint.root_hash,
          note_format: noteFormat,
          parse_strategy: parseStrategy,
          payload_sha256: payloadSha256,
          ...(sourceChannel ? { source_channel: sourceChannel } : {}),
          ...(observerId ? { observer_id: observerId } : {}),
          ...(observerType ? { observer_type: observerType } : {}),
          ...(relayFromType ? { relay_from_type: relayFromType } : {}),
          ...(relayFromId ? { relay_from_id: relayFromId } : {}),
          ...(typeof relayHopCount === 'number' ? { relay_hop_count: relayHopCount } : {}),
          ...(sourceCheckpointOccurredAt ? { source_checkpoint_occurred_at: sourceCheckpointOccurredAt } : {}),
        };
        return observation;
      }),
    );
    return observations.filter(
      (value): value is import('../ports/registry-service.js').RegistryTransparencyCheckpointObservation => value !== null,
    );
  }

  private async listTransparencyGossipEvents(logUrn: string) {
    const sentEdges = await this.deps.graph.listEdgesFrom(logUrn, 'sg:trustedByWitness');
    const witnessUrns = sentEdges.map((edge) => edge.to_urn);
    const events: import('../ports/registry-service.js').RegistryTransparencyGossipEvent[] = [];
    for (const witnessUrnValue of witnessUrns) {
      const gossipEdges = await this.deps.graph.listEdgesFrom(witnessUrnValue, 'sg:sentGossipEvent');
      for (const edge of gossipEdges) {
        const node = await this.deps.graph.getNode(edge.to_urn);
        if (!node || node.entity_type !== 'TRANSPARENCY_GOSSIP_EVENT') continue;
        const checkpointArtifactUrn = stringOrUndefined(node.properties['checkpoint_artifact_urn']);
        if (!checkpointArtifactUrn) continue;
        const checkpoint = await this.getTransparencyCheckpointDetails(checkpointArtifactUrn);
        const event = buildTransparencyGossipEventRecord(node, checkpoint);
        if (event) events.push(event);
      }
    }
    return events.sort((left, right) => left.occurred_at.localeCompare(right.occurred_at));
  }

  private async listWitnessAttestations(checkpointArtifactUrns: string[]) {
    const values: Array<{
      attestation_artifact_urn: string;
      checkpoint_artifact_urn: string;
      witness_id: string;
      occurred_at: string;
    }> = [];
    const seenAttestationUrns = new Set<string>();
    for (const checkpointArtifactUrn of checkpointArtifactUrns) {
      const edges = await this.deps.graph.listEdgesFrom(checkpointArtifactUrn, 'sg:hasWitnessAttestation');
      for (const edge of edges) {
        const node = await this.deps.graph.getNode(edge.to_urn);
        if (!node || node.entity_type !== 'ARTIFACT') continue;
        if (seenAttestationUrns.has(node.urn)) continue;
        const witnessId = stringOrUndefined(node.properties['witness_id']);
        if (!witnessId) continue;
        seenAttestationUrns.add(node.urn);
        values.push({
          attestation_artifact_urn: node.urn,
          checkpoint_artifact_urn:
            stringOrUndefined(node.properties['checkpoint_artifact_urn']) ?? checkpointArtifactUrn,
          witness_id: witnessId,
          occurred_at:
            stringOrUndefined(node.properties['occurred_at']) ??
            stringOrUndefined(node.properties['observed_at']) ??
            nowIso(),
        });
      }
    }
    return values;
  }

  private async verifyTransparencyProof(input: {
    signature: RegistryDetachedSignatureRecord;
    envelope_sha256: string;
  }): Promise<{
    trusted_transparency_log_resolved: boolean;
    transparency_log_urn?: string;
    checkpoint_key_ref?: string;
    checkpoint_key_resolved: boolean;
    checkpoint_signature_valid: boolean;
    transparency_proof_resolved: boolean;
    transparency_proof_validated: boolean;
    transparency_verification_status: 'verified' | 'missing' | 'reference_only' | 'mismatch' | 'invalid';
  }> {
    const ref = input.signature.inclusion_proof_ref;
    if (!ref) {
      return {
        trusted_transparency_log_resolved: false,
        checkpoint_key_resolved: false,
        checkpoint_signature_valid: false,
        transparency_proof_resolved: false,
        transparency_proof_validated: false,
        transparency_verification_status: 'missing',
      };
    }
    const artifact = await this.getArtifact({ artifact_urn: ref });
    if (!artifact) {
      return {
        trusted_transparency_log_resolved: false,
        checkpoint_key_resolved: false,
        checkpoint_signature_valid: false,
        transparency_proof_resolved: false,
        transparency_proof_validated: false,
        transparency_verification_status: 'reference_only',
      };
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(artifact.content);
    } catch {
      return {
        trusted_transparency_log_resolved: false,
        checkpoint_key_resolved: false,
        checkpoint_signature_valid: false,
        transparency_proof_resolved: true,
        transparency_proof_validated: false,
        transparency_verification_status: 'invalid',
      };
    }
    if (!isTransparencyProofPayload(parsed)) {
      return {
        trusted_transparency_log_resolved: false,
        checkpoint_key_resolved: false,
        checkpoint_signature_valid: false,
        transparency_proof_resolved: true,
        transparency_proof_validated: false,
        transparency_verification_status: 'invalid',
      };
    }
    const transparencyLog = await this.getTransparencyLog({ log_id: parsed.log_id });
    const resolvedLog =
      transparencyLog &&
      stringOrUndefined(transparencyLog.transparency_log.properties['trust_status']) === 'trusted' &&
      isWithinTrustWindow(transparencyLog.transparency_log.properties, nowIso())
      ? transparencyLog
      : null;
    const checkpointKeyRef = resolvedLog
      ? stringOrUndefined(resolvedLog.transparency_log.properties['checkpoint_key_ref'])
      : undefined;
    const checkpointKey = checkpointKeyRef ? await this.resolveTrustedPublicKeyMaterial(checkpointKeyRef) : null;
    const checkpoint_signature_valid =
      checkpointKey &&
      verifyDetachedSignatureBytes({
        algorithm: checkpointKey.algorithm,
        public_key_pem: checkpointKey.public_key_pem,
        message: parsed.checkpoint_body,
        signature: parsed.checkpoint_signature,
      });
    const checkpointFields = parseCheckpointBody(parsed.checkpoint_body);
    const leafHash = rfc6962LeafHash(
      buildTransparencyLeafPayload({
        log_id: parsed.log_id,
        envelope_sha256: input.envelope_sha256,
        signer: input.signature.signer,
        key_ref: input.signature.key_ref,
        algorithm: input.signature.algorithm,
        signature: input.signature.signature,
      }),
    );
    const merkleRootMatches = verifyRfc6962InclusionProof({
      leaf_hash: leafHash,
      leaf_index: parsed.leaf_index,
      tree_size: parsed.tree_size,
      proof_hashes: parsed.proof_hashes,
      expected_root_hash: parsed.root_hash,
    });
    const matches =
      parsed.envelope_sha256 === input.envelope_sha256 &&
      parsed.signature_artifact_urn === input.signature.artifact_urn &&
      merkleRootMatches &&
      Boolean(checkpointFields) &&
      checkpointFields?.tree_size === parsed.tree_size &&
      checkpointFields?.root_hash === parsed.root_hash &&
      checkpointFields?.origin === stringOrUndefined(resolvedLog?.transparency_log.properties['origin']) &&
      Boolean(checkpoint_signature_valid) &&
      (!input.signature.transparency_log_ref ||
        !parsed.transparency_log_ref ||
        parsed.transparency_log_ref === input.signature.transparency_log_ref);
    return {
      trusted_transparency_log_resolved: Boolean(resolvedLog),
      ...(resolvedLog ? { transparency_log_urn: resolvedLog.transparency_log.urn } : {}),
      ...(checkpointKeyRef ? { checkpoint_key_ref: checkpointKeyRef } : {}),
      checkpoint_key_resolved: Boolean(checkpointKey),
      checkpoint_signature_valid: Boolean(checkpoint_signature_valid),
      transparency_proof_resolved: true,
      transparency_proof_validated: matches,
      transparency_verification_status: matches ? 'verified' : 'mismatch',
    };
  }

  // Pre-mutation signature validation for prepared publications: every
  // signature must validate against the pinned candidate BEFORE publish
  // touches the graph, so a bad signature cannot leave a published-but-
  // unsigned version behind.
  private async validatePreparedPublicationSignatures(input: {
    logical_key: string;
    candidate: PreparedPublicationRecord['candidate'];
    signatures: import('../ports/registry-service.js').RegistryDetachedSignatureInput[];
    errorPrefix: 'SKILL_VERSION' | 'AGENT_VERSION';
  }): Promise<void> {
    for (const signature of input.signatures) {
      const signedPayload = signature.signed_payload ?? 'canonical_json';
      const digest =
        signedPayload === 'canonical_rdf'
          ? input.candidate.canonical_rdf_sha256
          : input.candidate.canonical_json_sha256;
      const message =
        signedPayload === 'canonical_rdf'
          ? input.candidate.canonical_rdf_nquads
          : input.candidate.canonical_json;
      if (!digest || !message) {
        throw new RegistryCoreError(
          `${input.errorPrefix}_SIGNATURE_INVALID`,
          'The prepared publication does not provide the signed payload.',
        );
      }
      if (signature.keyless_bundle !== undefined) {
        const outcome = verifyKeylessBundle({
          bundle: signature.keyless_bundle,
          signed_bytes: Buffer.from(message, 'utf8'),
          policy: this.deps.keyless ?? null,
          at: new Date(),
          require_valid_at: new Date(),
        });
        if (!outcome.verified) {
          throw new RegistryCoreError(
            `${input.errorPrefix}_KEYLESS_SIGNATURE_INVALID`,
            `Keyless signature rejected: ${outcome.error ?? 'verification failed'}.`,
          );
        }
        continue;
      }
      if (!signature.key_ref || !signature.algorithm || !signature.signature) {
        throw new RegistryCoreError(
          `${input.errorPrefix}_SIGNATURE_INVALID`,
          'Signatures require key_ref, algorithm, and signature (or a keyless bundle).',
        );
      }
      const material = await this.resolveTrustedPublicKeyMaterial(signature.key_ref);
      if (!material) {
        throw new RegistryCoreError(
          `${input.errorPrefix}_SIGNATURE_INVALID`,
          `Signature key ${signature.key_ref} is not a trusted public key.`,
        );
      }
      const verified = verifyDetachedSignatureBytes({
        algorithm: signature.algorithm,
        public_key_pem: material.public_key_pem,
        message,
        signature: signature.signature,
      });
      if (!verified) {
        throw new RegistryCoreError(
          `${input.errorPrefix}_SIGNATURE_INVALID`,
          'Detached signature failed cryptographic verification over the prepared envelope.',
        );
      }
      await this.enforceTrustedPublisherOnSignature({
        properties: input.candidate.properties,
        keyRef: signature.key_ref,
        errorCode: `${input.errorPrefix}_SIGNATURE_PUBLISHER_MISMATCH`,
      });
    }
  }

  private async createKeylessDetachedSignature(input: {
    publication_urn: string;
    logical_key: string;
    signed_payload: 'canonical_json' | 'canonical_rdf';
    envelope_sha256: string;
    keyless_bundle: unknown;
    signed_bytes: Buffer;
    signer: string;
    errorPrefix: 'SKILL_VERSION' | 'AGENT_VERSION';
  }): Promise<RegistryDetachedSignatureRecord> {
    const outcome = verifyKeylessBundle({
      bundle: input.keyless_bundle,
      signed_bytes: input.signed_bytes,
      policy: this.deps.keyless ?? null,
      at: new Date(),
      require_valid_at: new Date(),
    });
    if (!outcome.verified || !outcome.identity || !outcome.issuer) {
      throw new RegistryCoreError(
        `${input.errorPrefix}_KEYLESS_SIGNATURE_INVALID`,
        `Keyless signature rejected: ${outcome.error ?? 'verification failed'}.`,
      );
    }
    const bundle = input.keyless_bundle as Record<string, unknown>;
    const messageSignature = (bundle['messageSignature'] as Record<string, unknown> | undefined) ?? {};
    const signatureValue =
      typeof messageSignature['signature'] === 'string' ? `base64:${messageSignature['signature']}` : 'keyless';
    return await this.createDetachedSignature({
      publication_urn: input.publication_urn,
      logical_key: input.logical_key,
      envelope_sha256: input.envelope_sha256,
      signer: input.signer,
      key_ref: outcome.identity,
      algorithm: outcome.algorithm ?? 'keyless',
      signature: signatureValue,
      signed_payload: input.signed_payload,
      errorPrefix: input.errorPrefix,
      keyless: {
        identity: outcome.identity,
        issuer: outcome.issuer,
        certificate_chain_pem: outcome.certificate_chain_pem ?? '',
        bundle: input.keyless_bundle,
      },
    });
  }

  private async createDetachedSignature(input: {
    publication_urn: string;
    logical_key: string;
    envelope_sha256: string;
    signer: string;
    key_ref: string;
    algorithm: string;
    signature: string;
    signed_payload?: 'canonical_json' | 'canonical_rdf';
    transparency_log_ref?: string;
    inclusion_proof_ref?: string;
    inclusion_proof?: import('../ports/registry-service.js').RegistryTransparencyInclusionProofInput;
    errorPrefix: 'SKILL_VERSION' | 'AGENT_VERSION';
    keyless?: {
      identity: string;
      issuer: string;
      certificate_chain_pem: string;
      bundle: unknown;
    };
  }): Promise<RegistryDetachedSignatureRecord> {
    // Attach-time trust gate: a trusted-key signature may only be attached
    // with a key that is trusted and inside its validity window RIGHT NOW.
    // (Keyless signatures carry their own certificate verification above.)
    // Without this, a superseded/expired/revoked key could keep minting new
    // "historical" signatures after rotation — the historical re-verification
    // path must never become an attach path.
    if (!input.keyless) {
      const material = await this.resolveTrustedPublicKeyMaterial(input.key_ref);
      if (!material) {
        throw new RegistryCoreError(
          `${input.errorPrefix}_SIGNATURE_KEY_UNTRUSTED`,
          `Signature key ${input.key_ref} does not resolve to a trusted, unexpired public key.`,
        );
      }
    }
    const signed_at = nowIso();
    const signedPayload = input.signed_payload ?? 'canonical_json';
    const content = canonicalJsonString({
      publication_urn: input.publication_urn,
      signer: input.signer,
      key_ref: input.key_ref,
      algorithm: input.algorithm,
      signed_at,
      envelope_sha256: input.envelope_sha256,
      signature: input.signature,
      signed_payload: signedPayload,
      ...(input.transparency_log_ref ? { transparency_log_ref: input.transparency_log_ref } : {}),
      ...(input.inclusion_proof_ref ? { inclusion_proof_ref: input.inclusion_proof_ref } : {}),
      ...(input.keyless ? { keyless: input.keyless } : {}),
    });
    const artifact = await this.deps.cas.put({
      bytes: Buffer.from(content, 'utf8'),
      media_type: 'application/json',
      original_path: `generated/detached-signature/${sanitizePathSegment(input.logical_key)}.json`,
    });
    const artifactNodeUrn = artifactUrn(artifact.sha256);
    await this.deps.graph.upsertNode({
      urn: artifactNodeUrn,
      entity_type: 'ARTIFACT',
      properties: {
        sha256: artifact.sha256,
        size_bytes: artifact.size_bytes,
        media_type: artifact.media_type,
        original_path: artifact.original_path,
        governance_role: 'detached_signature',
        signer: input.signer,
        key_ref: input.key_ref,
        algorithm: input.algorithm,
        signed_at,
        envelope_sha256: input.envelope_sha256,
        signature: input.signature,
        signed_payload: signedPayload,
        ...(input.keyless
          ? { keyless: true, keyless_identity: input.keyless.identity, keyless_issuer: input.keyless.issuer }
          : {}),
        ...(input.transparency_log_ref ? { transparency_log_ref: input.transparency_log_ref } : {}),
        ...(input.inclusion_proof_ref ? { inclusion_proof_ref: input.inclusion_proof_ref } : {}),
      },
    });
    await this.deps.graph.upsertEdge({
      from_urn: input.publication_urn,
      to_urn: artifactNodeUrn,
      predicate: 'sg:hasDetachedSignature',
      properties: {},
    });
    let inclusionProofRef = input.inclusion_proof_ref;
    if (input.inclusion_proof) {
      const proofArtifactUrn = await this.createTransparencyInclusionProofArtifact({
        logical_key: input.logical_key,
        signature_artifact_urn: artifactNodeUrn,
        envelope_sha256: input.envelope_sha256,
        proof: input.inclusion_proof,
      });
      inclusionProofRef = proofArtifactUrn;
      await this.deps.graph.upsertNode({
        urn: artifactNodeUrn,
        entity_type: 'ARTIFACT',
        properties: {
          sha256: artifact.sha256,
          size_bytes: artifact.size_bytes,
          media_type: artifact.media_type,
          original_path: artifact.original_path,
          governance_role: 'detached_signature',
          signer: input.signer,
          key_ref: input.key_ref,
          algorithm: input.algorithm,
          signed_at,
          envelope_sha256: input.envelope_sha256,
          signature: input.signature,
          ...(input.keyless
            ? { keyless: true, keyless_identity: input.keyless.identity, keyless_issuer: input.keyless.issuer }
            : {}),
          ...(input.transparency_log_ref ? { transparency_log_ref: input.transparency_log_ref } : {}),
          inclusion_proof_ref: proofArtifactUrn,
        },
      });
      await this.deps.graph.upsertEdge({
        from_urn: artifactNodeUrn,
        to_urn: proofArtifactUrn,
        predicate: 'sg:hasInclusionProof',
        properties: {},
      });
    }
    return {
      artifact_urn: artifactNodeUrn,
      sha256: artifact.sha256,
      signer: input.signer,
      key_ref: input.key_ref,
      algorithm: input.algorithm,
      signed_at,
      envelope_sha256: input.envelope_sha256,
      signature: input.signature,
      ...(input.keyless ? { keyless: { identity: input.keyless.identity, issuer: input.keyless.issuer } } : {}),
      ...(input.transparency_log_ref ? { transparency_log_ref: input.transparency_log_ref } : {}),
      ...(inclusionProofRef ? { inclusion_proof_ref: inclusionProofRef } : {}),
    };
  }

  private async createTransparencyInclusionProofArtifact(input: {
    logical_key: string;
    signature_artifact_urn: string;
    envelope_sha256: string;
    proof: import('../ports/registry-service.js').RegistryTransparencyInclusionProofInput;
  }) {
    const content = canonicalJsonString({
      log_id: input.proof.log_id,
      tree_size: input.proof.tree_size,
      leaf_index: input.proof.leaf_index,
      root_hash: input.proof.root_hash,
      proof_hashes: input.proof.proof_hashes,
      checkpoint_body: input.proof.checkpoint_body,
      checkpoint_signature: input.proof.checkpoint_signature,
      ...(input.proof.transparency_log_ref ? { transparency_log_ref: input.proof.transparency_log_ref } : {}),
      envelope_sha256: input.envelope_sha256,
      signature_artifact_urn: input.signature_artifact_urn,
    });
    const artifact = await this.deps.cas.put({
      bytes: Buffer.from(content, 'utf8'),
      media_type: 'application/json',
      original_path: `generated/inclusion-proof/${sanitizePathSegment(input.logical_key)}.json`,
    });
    const artifactNodeUrn = artifactUrn(artifact.sha256);
    await this.deps.graph.upsertNode({
      urn: artifactNodeUrn,
      entity_type: 'ARTIFACT',
      properties: {
        sha256: artifact.sha256,
        size_bytes: artifact.size_bytes,
        media_type: artifact.media_type,
        original_path: artifact.original_path,
        governance_role: 'transparency_inclusion_proof',
        log_id: input.proof.log_id,
        tree_size: input.proof.tree_size,
        leaf_index: input.proof.leaf_index,
        root_hash: input.proof.root_hash,
        envelope_sha256: input.envelope_sha256,
        signature_artifact_urn: input.signature_artifact_urn,
        ...(input.proof.transparency_log_ref ? { transparency_log_ref: input.proof.transparency_log_ref } : {}),
      },
    });
    return artifactNodeUrn;
  }

  private async createGovernanceArtifact(input: {
    role: 'policy_package' | 'validation_report' | 'certification_evidence' | 'review_evidence' | 'review_evidence';
    logical_key: string;
    publication_urn: string;
    payload: Record<string, unknown>;
    // Prepared publications: `undefined` publishes a fresh transparency
    // intent (legacy behaviour), `null` skips intent stamping entirely, and a
    // ref stamps the pinned reservation instead of re-publishing it (which
    // would generate a different request id and diverge from the candidate).
    append_intent?: import('../ports/registry-service.js').RegistryTransparencyAppendIntentRef | null;
  }) {
    const content = canonicalJsonString({
      role: input.role,
      logical_key: input.logical_key,
      publication_urn: input.publication_urn,
      payload: input.payload,
    });
    const artifact = await this.deps.cas.put({
      bytes: Buffer.from(content, 'utf8'),
      media_type: 'application/json',
      original_path: `generated/${input.role}/${sanitizePathSegment(input.logical_key)}.json`,
    });
    const artifactNodeUrn = artifactUrn(artifact.sha256);
    await this.deps.graph.upsertNode({
      urn: artifactNodeUrn,
      entity_type: 'ARTIFACT',
      properties: {
        sha256: artifact.sha256,
        size_bytes: artifact.size_bytes,
        media_type: artifact.media_type,
        original_path: artifact.original_path,
        governance_role: input.role,
      },
    });
    if (input.append_intent === null) {
      return {
        role: input.role,
        artifact_urn: artifactNodeUrn,
        sha256: artifact.sha256,
      } as const;
    }
    if (input.append_intent) {
      const node = await this.deps.graph.getNode(artifactNodeUrn);
      if (node) {
        await this.deps.graph.upsertNode({
          urn: node.urn,
          entity_type: node.entity_type,
          properties: {
            ...node.properties,
            ...transparencyAppendIntentProps(input.append_intent),
          },
        });
      }
      return {
        role: input.role,
        artifact_urn: artifactNodeUrn,
        sha256: artifact.sha256,
      } as const;
    }
    await this.attachGovernanceArtifactAppendIntent({
      artifact_urn: artifactNodeUrn,
      role: input.role,
      logical_key: input.logical_key,
      publication_urn: input.publication_urn,
      sha256: artifact.sha256,
      payload: input.payload,
    });
    return {
      role: input.role,
      artifact_urn: artifactNodeUrn,
      sha256: artifact.sha256,
    } as const;
  }
}

function resolveAgentSourcePath(input: CreateAgentInput): string | undefined {
  return input.source_path ?? input.artifact?.original_path;
}

function resolveSkillSourcePath(input: CreateSkillInput): string | undefined {
  return input.source_path ?? input.artifact?.original_path;
}

function resolveSkillUrn(skillUrnValue?: string, skillKey?: string): string {
  if (skillUrnValue) return skillUrnValue;
  if (skillKey) return skillUrn(skillKey);
  throw new RegistryCoreError('SKILL_REFERENCE_INVALID', 'Skill reference must include skill_urn or skill_key.');
}

const ARTIFACT_SHA256_PATTERN = /^[0-9a-f]{64}$/;

function parseArtifactSha256(artifactUrnValue: string): string | undefined {
  const prefix = 'urn:sg:artifact:sha256:';
  if (!artifactUrnValue.startsWith(prefix)) return undefined;
  const sha256 = artifactUrnValue.slice(prefix.length);
  return ARTIFACT_SHA256_PATTERN.test(sha256) ? sha256 : undefined;
}

function parseHarnessName(harnessUrnValue: string): string | undefined {
  const prefix = 'urn:sg:harness:';
  if (!harnessUrnValue.startsWith(prefix)) return undefined;
  const encoded = harnessUrnValue.slice(prefix.length);
  try {
    // harnessUrn percent-encodes display names; decode back for display.
    return decodeURIComponent(encoded);
  } catch {
    return encoded;
  }
}

const TAG_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._:-]*$/;
const MAX_TAGS = 20;
const MAX_TAG_LENGTH = 40;

/**
 * Operator-curated tags are free-form but normalized: trimmed, empty
 * dropped, case-insensitively deduped (first spelling wins), charset- and
 * count-limited, and sorted for deterministic display. Not a taxonomy.
 */
function normalizeTags(tags: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of tags) {
    const tag = raw.trim();
    if (tag.length === 0) continue;
    if (tag.length > MAX_TAG_LENGTH || !TAG_PATTERN.test(tag)) {
      throw new RegistryCoreError(
        'TAG_INVALID',
        `Invalid tag "${tag}": use letters, digits, and . _ : - (max ${MAX_TAG_LENGTH} characters).`,
      );
    }
    const key = tag.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(tag);
  }
  if (out.length > MAX_TAGS) {
    throw new RegistryCoreError('TAG_LIMIT_EXCEEDED', `Too many tags: ${out.length} (max ${MAX_TAGS}).`);
  }
  out.sort((left, right) => compareLogicalKeys(left.toLowerCase(), right.toLowerCase()));
  return out;
}

function hasTag(tags: string[] | undefined, tag: string): boolean {
  const needle = tag.trim().toLowerCase();
  return (tags ?? []).some((entry) => entry.toLowerCase() === needle);
}

const REVALIDATABLE_LIFECYCLE_STATUSES: string[] = ['validated', 'published', 'certified', 'deprecated'];

// Parse a publication URN into the pieces policy simulation needs. Returns
// null for anything that is not a well-formed skill/agent version URN.
function parseSimulationTarget(
  urn: string,
): { entity_type: 'SKILL_VERSION' | 'AGENT_VERSION'; logical_key: string; version: number } | null {
  const skill = /^urn:sg:skill-version:(.+)@v(\d+)$/.exec(urn);
  if (skill?.[1] && skill[2]) {
    return { entity_type: 'SKILL_VERSION', logical_key: skill[1], version: Number(skill[2]) };
  }
  const agent = /^urn:sg:agent-version:(.+)@v(\d+)$/.exec(urn);
  if (agent?.[1] && agent[2]) {
    return { entity_type: 'AGENT_VERSION', logical_key: agent[1], version: Number(agent[2]) };
  }
  return null;
}

const DEFAULT_REVALIDATION_LIMIT = 25;
const MAX_REVALIDATION_LIMIT = 200;
const REVALIDATION_DRAIN_SCAN_PAGE_SIZE = 200;
const MAX_REVALIDATION_DRAIN_SCAN_JOBS = 5000;
const RECERTIFICATION_RENEWAL_DAY_MS = 24 * 60 * 60 * 1000;
const AUTO_RECERTIFY_JOB_PREFIX = 'auto-recertify-';
const MAX_AUTO_RECERTIFY_POLICIES = 200;

function ontologyImpactJobIdForDeclaration(
  declaration: import('../ports/registry-service.js').OntologyCurrentDeclaration,
): string {
  return `ontology-impact-${declaration.ontology_kind}-${declaration.declaration_sha256}`;
}

function clampRevalidationLimit(value: number | undefined): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) return DEFAULT_REVALIDATION_LIMIT;
  return Math.min(Math.max(Math.trunc(value), 1), MAX_REVALIDATION_LIMIT);
}

function normalizeRevalidationJobMode(
  value: string | undefined,
): import('../ports/registry-service.js').RegistryRevalidationJobMode {
  if (value === undefined) return 'revalidate';
  if (value === 'revalidate' || value === 'recertify') return value;
  throw new RegistryCoreError(
    'REVALIDATION_JOB_MODE_INVALID',
    'Revalidation job mode must be revalidate or recertify.',
  );
}

function normalizeRevalidationJobScope(
  value: unknown,
): import('../ports/registry-service.js').RegistryRevalidationJobScope {
  if (value === undefined) return 'due';
  if (
    value === 'due' ||
    value === 'approaching' ||
    value === 'all' ||
    value === 'ontology_impact' ||
    value === 'auto_recertify'
  ) {
    return value;
  }
  throw new RegistryCoreError(
    'REVALIDATION_JOB_SCOPE_INVALID',
    'Revalidation job scope must be due, approaching, all, ontology_impact, or auto_recertify.',
  );
}

function normalizeRevalidationJobOntologyTarget(input: {
  scope: import('../ports/registry-service.js').RegistryRevalidationJobScope;
  ontology_kind?: unknown;
  base_ontology_version?: unknown;
}): {
  ontology_kind?: import('../ports/registry-service.js').OntologyCurrentKind;
  base_ontology_version?: string;
} {
  const hasOntologyKind = input.ontology_kind !== undefined;
  const hasBaseOntologyVersion = input.base_ontology_version !== undefined;
  if (input.scope !== 'ontology_impact') {
    if (hasOntologyKind || hasBaseOntologyVersion) {
      throw new RegistryCoreError(
        'REVALIDATION_JOB_SCOPE_INVALID',
        'ontology_kind and base_ontology_version require scope ontology_impact.',
      );
    }
    return {};
  }
  if (input.ontology_kind !== 'skill_area' && input.ontology_kind !== 'registry_shape') {
    throw new RegistryCoreError(
      'REVALIDATION_JOB_SCOPE_INVALID',
      'scope ontology_impact requires ontology_kind skill_area or registry_shape.',
    );
  }
  if (
    hasBaseOntologyVersion &&
    (typeof input.base_ontology_version !== 'string' ||
      input.base_ontology_version.length === 0 ||
      input.base_ontology_version.length > 200)
  ) {
    throw new RegistryCoreError(
      'REVALIDATION_JOB_SCOPE_INVALID',
      'base_ontology_version must be a non-empty string of at most 200 characters.',
    );
  }
  return {
    ontology_kind: input.ontology_kind,
    ...(hasBaseOntologyVersion
      ? { base_ontology_version: input.base_ontology_version as string }
      : {}),
  };
}

type RevalidationJobCandidate = {
  publication_urn: string;
  entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
  logical_key: string;
  version: number;
  lifecycle_status: string;
  ontology_impact?: {
    assessment: 'drift_detected';
    bound_ontology_version: string;
    drift_changes_sha256: string | null;
  };
  auto_recertify?: {
    window_key: string;
    policy_version: string;
    policy_package_artifact_urn: string;
    policy_package_sha256: string;
    policy_snapshot_sha256: string;
    bound_ontology_version: string | null;
  };
};

type OntologyImpactJobCandidate = RevalidationJobCandidate & {
  ontology_impact: {
    assessment: 'drift_detected';
    bound_ontology_version: string;
    drift_changes_sha256: string | null;
  };
};

type AutoRecertifyJobCandidate = RevalidationJobCandidate & {
  auto_recertify: {
    window_key: string;
    policy_version: string;
    policy_package_artifact_urn: string;
    policy_package_sha256: string;
    policy_snapshot_sha256: string;
    bound_ontology_version: string | null;
  };
};

// Queue membership is derived, never stored: a live version is `due` when its
// certification is expired, its verification is stale, or its last
// revalidation failed; `approaching` while the verification is aging.
function recertificationQueueItem(
  node: { urn: string; properties: Record<string, unknown> },
  entity_type: 'SKILL_VERSION' | 'AGENT_VERSION',
  now: Date,
): Omit<import('../ports/registry-service.js').RegistryRecertificationQueueItem, 'usage_loads' | 'last_loaded_at'> | null {
  const status = lifecycleStatus(node.properties);
  if (!REVALIDATABLE_LIFECYCLE_STATUSES.includes(status)) return null;
  const freshness = computeFreshness(freshnessInputFromProperties(node.properties), now);
  if (!freshness) return null;
  const revalidationStatus = stringOrUndefined(node.properties['revalidation_status']) ?? null;
  const reasons = [...freshness.reasons];
  if (revalidationStatus === 'failed') reasons.push('revalidation_failed');
  let state: 'due' | 'approaching' | null = null;
  if (freshness.certification_expired || freshness.freshness === 'stale' || revalidationStatus === 'failed') {
    state = 'due';
  } else if (freshness.freshness === 'aging') {
    state = 'approaching';
  }
  if (state === null) return null;
  const logicalKey =
    entity_type === 'SKILL_VERSION'
      ? String(node.properties['skill_key'] ?? node.urn)
      : String(node.properties['agent_key'] ?? node.urn);
  return {
    publication_urn: node.urn,
    entity_type,
    logical_key: logicalKey,
    version: getVersionNumber(node.properties),
    lifecycle_status: status,
    freshness,
    last_revalidated_at: stringOrUndefined(node.properties['revalidated_at']) ?? null,
    revalidation_status: revalidationStatus,
    recertification_state: state,
    reasons,
  };
}

function trustInputFromProperties(
  hasActiveVersion: boolean,
  properties: Record<string, unknown>,
): {
  lifecycle_status: string | null;
  certified?: boolean;
  certified_at?: string;
  published_at?: string;
} {
  return {
    lifecycle_status: hasActiveVersion ? lifecycleStatus(properties) : null,
    ...(properties['certified'] === true ? { certified: true } : {}),
    ...(stringOrUndefined(properties['certified_at']) ? { certified_at: String(properties['certified_at']) } : {}),
    ...(stringOrUndefined(properties['published_at']) ? { published_at: String(properties['published_at']) } : {}),
  };
}

function keywordMatch(needle: string, fields: Array<string | undefined>): import('../ports/registry-service.js').RegistrySearchMatch {
  const haystack = fields.filter(Boolean).join(' ').toLowerCase();
  if (!haystack.includes(needle)) {
    return { mode: 'keyword', score: 0, matched_claims: [], matched_terms: [], phrase_match: false };
  }
  return { mode: 'keyword', score: 1, matched_claims: [], matched_terms: [needle], phrase_match: true };
}

const USAGE_FEEDBACK_OUTCOMES = new Set(['success', 'partial', 'failure', 'blocked']);
const USAGE_FEEDBACK_ENVIRONMENTS = new Set(['production', 'staging', 'development', 'other']);

function toUsageFeedbackReport(
  urn: string,
  properties: Record<string, unknown>,
): import('../ports/registry-service.js').RegistryUsageFeedbackReport {
  return {
    report_urn: urn,
    evidence_artifact_urn: String(properties['evidence_artifact_urn'] ?? ''),
    evidence_sha256: String(properties['evidence_sha256'] ?? ''),
    report_id: String(properties['report_id'] ?? ''),
    publication_urn: String(properties['publication_urn'] ?? ''),
    outcome: String(properties['outcome'] ?? '') as import('../ports/registry-service.js').RegistryUsageFeedbackOutcome,
    environment: String(properties['environment'] ?? 'other') as import('../ports/registry-service.js').RegistryUsageFeedbackEnvironment,
    invocations: typeof properties['invocations'] === 'number' ? properties['invocations'] : 1,
    ...(typeof properties['failure_code'] === 'string'
      ? { failure_code: properties['failure_code'] as import('../ports/registry-service.js').RegistryUsageFeedbackFailureCode }
      : {}),
    occurred_at: String(properties['occurred_at'] ?? ''),
    received_at: String(properties['received_at'] ?? ''),
    actor_type: String(properties['actor_type'] ?? ''),
  };
}

function usageFeedbackFactFromNode(
  urn: string,
  properties: Record<string, unknown>,
): import('../ports/registry-service.js').RegistryUsageFeedbackReportFact | null {
  const publicationUrn = stringOrUndefined(properties['publication_urn']);
  const actorRef = stringOrUndefined(properties['actor_ref']);
  const actorType = stringOrUndefined(properties['actor_type']);
  const outcome = stringOrUndefined(properties['outcome']);
  const environment = stringOrUndefined(properties['environment']) ?? 'other';
  const occurredAt = stringOrUndefined(properties['occurred_at']);
  const receivedAt = stringOrUndefined(properties['received_at']);
  if (
    !publicationUrn || !actorRef || !/^[0-9a-f]{64}$/.test(actorRef) || !actorType ||
    !outcome || !USAGE_FEEDBACK_OUTCOMES.has(outcome) ||
    !USAGE_FEEDBACK_ENVIRONMENTS.has(environment) || !occurredAt ||
    !Number.isFinite(Date.parse(occurredAt)) || !receivedAt
  ) {
    return null;
  }
  return {
    report_urn: urn,
    publication_urn: publicationUrn,
    actor_ref: actorRef,
    actor_type: actorType,
    outcome: outcome as import('../ports/registry-service.js').RegistryUsageFeedbackOutcome,
    environment: environment as import('../ports/registry-service.js').RegistryUsageFeedbackEnvironment,
    invocations:
      typeof properties['invocations'] === 'number' && Number.isInteger(properties['invocations']) && properties['invocations'] > 0
        ? properties['invocations']
        : 1,
    ...(typeof properties['failure_code'] === 'string'
      ? { failure_code: properties['failure_code'] as import('../ports/registry-service.js').RegistryUsageFeedbackFailureCode }
      : {}),
    occurred_at: occurredAt,
    received_at: receivedAt,
  };
}

function stringArrayField(properties: Record<string, unknown>, key: string): string[] {
  const value = properties[key];
  return Array.isArray(value)
    ? value.filter((entry): entry is string => typeof entry === 'string')
    : [];
}

// Connector-filtered discovery (roadmap worksession 43): a bare `<source>`
// filter matches any requirement on that source; a `<source>:<pattern>`
// filter is a LIKE-style glob over the full requirement text.
function connectorFilterMatches(filter: string, requirements: string[]): boolean {
  const normalized = filter.trim().toLowerCase();
  if (!normalized) return true;
  if (requirements.length === 0) return false;
  if (!normalized.includes(':')) {
    return requirements.some((requirement) => {
      const lower = requirement.trim().toLowerCase();
      return lower === normalized || lower.startsWith(`${normalized}:`);
    });
  }
  return requirements.some((requirement) => globMatches(normalized, requirement.trim().toLowerCase()));
}

// Draft-boundary normalization: returns the sorted, deduped requirement list
// (validating against the approved sources) or throws for malformed entries.
function normalizeDraftConnectorRequirements(raw: string[] | undefined): string[] | undefined {
  if (!raw || raw.length === 0) return undefined;
  const normalized: string[] = [];
  const invalid: string[] = [];
  for (const entry of raw) {
    const parsed = normalizeConnectorRequirement(entry);
    if (!parsed) {
      invalid.push(entry);
      continue;
    }
    if (!normalized.includes(parsed.normalized)) {
      normalized.push(parsed.normalized);
    }
  }
  if (invalid.length > 0) {
    throw new RegistryCoreError(
      'CONNECTOR_REQUIREMENT_INVALID',
      `Invalid connector requirement(s): ${invalid.join(', ')}. Expected <source>[:<pattern>] with an approved connector source.`,
    );
  }
  normalized.sort((left, right) => left.localeCompare(right));
  return normalized;
}

function globMatches(pattern: string, value: string): boolean {
  const escaped = pattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const regex = new RegExp(`^${escaped.replaceAll('%', '.*').replaceAll('_', '.').replaceAll('\\*', '.*')}$`, 'i');
  return regex.test(value);
}

function interfacesFromProperties(properties: Record<string, unknown>): {
  interfaces?: { inputs: string[]; outputs: string[] };
} {
  const value = properties['interfaces'];
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return {};
  }
  const record = value as Record<string, unknown>;
  const inputs = Array.isArray(record['inputs']) ? record['inputs'].filter((entry): entry is string => typeof entry === 'string') : [];
  const outputs = Array.isArray(record['outputs']) ? record['outputs'].filter((entry): entry is string => typeof entry === 'string') : [];
  if (inputs.length === 0 && outputs.length === 0) {
    return {};
  }
  return { interfaces: { inputs, outputs } };
}

function compareLogicalKeys(left: string, right: string): number {
  if (left === right) return 0;
  return left < right ? -1 : 1;
}

function requestedNamespaceId(value: string | undefined): string {
  if (value !== undefined && !isNamespaceId(value)) {
    throw new RegistryCoreError('NAMESPACE_INVALID', 'Invalid namespace_id.');
  }
  return namespaceIdOrDefault(value);
}

function summarizeSkillNode(node: {
  urn: string;
  properties: Record<string, unknown>;
}): import('../ports/registry-service.js').RegistrySkillSummary {
  const tags = stringArrayField(node.properties, 'tags');
  return {
    skill_urn: node.urn,
    skill_key: String(node.properties['skill_key'] ?? node.urn),
    namespace_id: effectiveNamespaceId(node.properties),
    ...(typeof node.properties['display_name'] === 'string'
      ? { display_name: node.properties['display_name'] }
      : {}),
    ...(typeof node.properties['description'] === 'string'
      ? { description: node.properties['description'] }
      : {}),
    ...(typeof node.properties['source_path'] === 'string'
      ? { source_path: node.properties['source_path'] }
      : {}),
    ...(tags.length > 0 ? { tags } : {}),
  };
}

function summarizeAgentNode(node: {
  urn: string;
  properties: Record<string, unknown>;
}): import('../ports/registry-service.js').RegistryAgentSummary {
  const tags = stringArrayField(node.properties, 'tags');
  return {
    agent_urn: node.urn,
    agent_key: String(node.properties['agent_key'] ?? node.urn),
    namespace_id: effectiveNamespaceId(node.properties),
    ...(typeof node.properties['harness_name'] === 'string'
      ? { harness_name: node.properties['harness_name'] }
      : {}),
    ...(typeof node.properties['display_name'] === 'string'
      ? { display_name: node.properties['display_name'] }
      : {}),
    ...(typeof node.properties['description'] === 'string'
      ? { description: node.properties['description'] }
      : {}),
    ...(typeof node.properties['source_path'] === 'string'
      ? { source_path: node.properties['source_path'] }
      : {}),
    ...(tags.length > 0 ? { tags } : {}),
  };
}

function parseSkillKey(skillUrnValue: string): string | undefined {
  const prefix = 'urn:sg:skill:';
  return skillUrnValue.startsWith(prefix) ? skillUrnValue.slice(prefix.length) : undefined;
}

function getVersionNumber(properties: Record<string, unknown>): number {
  const raw = properties['version'];
  return typeof raw === 'number' ? raw : 0;
}

function matchesDraft(stored: GraphNode['properties'], proposed: GraphNode['properties']): boolean {
  return lifecycleStatus(stored) === 'draft' &&
    ['policy_version', 'ontology_version'].every((key) => proposed[key] === undefined || proposed[key] === stored[key]) &&
    ['artifact_sha256', 'commit_sha', 'git_tag', 'source_path'].every(
      (key) => stringOrUndefined(stored[key]) === stringOrUndefined(proposed[key]),
    );
}

function lifecycleStatus(properties: Record<string, unknown>): import('../ports/registry-service.js').RegistryLifecycleStatus {
  const raw = properties['lifecycle_status'];
  if (
    raw === 'draft' ||
    raw === 'validated' ||
    raw === 'rejected' ||
    raw === 'published' ||
    raw === 'certified' ||
    raw === 'deprecated' ||
    raw === 'revoked' ||
    raw === 'archived'
  ) {
    return raw;
  }
  return 'draft';
}

function isRevokedPublication(properties: GraphNode['properties']): boolean {
  return properties['revoked'] === true || properties['lifecycle_status'] === 'revoked' ||
    properties['publication_status'] === 'revoked' || properties['lifecycle_state'] === 'revoked';
}

function canActivate(properties: GraphNode['properties'], onRevoked?: () => never): boolean {
  if (isRevokedPublication(properties)) {
    onRevoked?.();
    return false;
  }
  const status = [properties['lifecycle_status'], properties['publication_status'], properties['lifecycle_state']]
    .find((value) => value !== undefined);
  return status === 'published' || status === 'certified';
}

function decodeArtifactInput(content: string, encoding: 'utf8' | 'base64'): Uint8Array {
  return encoding === 'base64' ? Buffer.from(content, 'base64') : Buffer.from(content, 'utf8');
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

function stringOrUndefined(value: unknown): string | undefined {
  return typeof value === 'string' ? value : undefined;
}

// Certification scope/environment metadata: operator-declared descriptors
// recorded on certification evidence and version properties. Descriptive
// only — trust ranking and gates never read them. Normalized (trimmed,
// case-insensitively deduped, sorted) so evidence digests are deterministic.
const CERTIFICATION_SCOPE_PROP_KEYS = [
  'certification_scope',
  'certification_environment',
  'certification_trust_tier',
  'certification_systems',
] as const;

function normalizeCertificationSystems(values: string[] | undefined): string[] | undefined {
  if (!values || values.length === 0) return undefined;
  const seen = new Set<string>();
  const normalized: string[] = [];
  for (const value of values) {
    const trimmed = value.trim();
    if (!trimmed) continue;
    const dedupeKey = trimmed.toLowerCase();
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    normalized.push(trimmed);
  }
  normalized.sort((left, right) => left.localeCompare(right));
  return normalized.length > 0 ? normalized : undefined;
}

function certificationScopeFields(
  governance: import('../ports/registry-service.js').RegistryGovernanceInput | undefined,
): {
  certification_scope?: string;
  certification_environment?: string;
  certification_trust_tier?: string;
  certification_systems?: string[];
} {
  const systems = normalizeCertificationSystems(governance?.certification_systems);
  return {
    ...(governance?.certification_scope ? { certification_scope: governance.certification_scope } : {}),
    ...(governance?.certification_environment
      ? { certification_environment: governance.certification_environment }
      : {}),
    ...(governance?.certification_trust_tier
      ? { certification_trust_tier: governance.certification_trust_tier }
      : {}),
    ...(systems ? { certification_systems: systems } : {}),
  };
}

/**
 * Recertification carry-forward: a renewal without new scope metadata keeps
 * the previous declaration (renewing a certification must not silently drop
 * its scope); supplied fields replace, and an explicit empty systems list
 * clears the declaration.
 */
function recertificationScopeFields(
  governance: import('../ports/registry-service.js').RegistryGovernanceInput | undefined,
  previous: Record<string, unknown>,
): {
  certification_scope?: string;
  certification_environment?: string;
  certification_trust_tier?: string;
  certification_systems?: string[];
} {
  const supplied = certificationScopeFields(governance);
  const carried: Record<string, unknown> = {};
  for (const key of CERTIFICATION_SCOPE_PROP_KEYS) {
    if (key in supplied) continue;
    if (key === 'certification_systems' && governance?.certification_systems !== undefined) continue; // explicit clear
    const value = previous[key];
    if (key === 'certification_systems') {
      if (Array.isArray(value) && value.every((entry) => typeof entry === 'string') && value.length > 0) {
        carried[key] = value;
      }
    } else if (typeof value === 'string' && value) {
      carried[key] = value;
    }
  }
  return { ...carried, ...supplied } as ReturnType<typeof certificationScopeFields>;
}

function toOptionalStringProp<K extends string>(key: K, value: string | undefined): Record<K, string> | {} {
  return value ? { [key]: value } as Record<K, string> : {};
}

function dedupeArtifacts(
  values: Array<{
    artifact_urn: string;
    sha256?: string;
  }>,
) {
  const byUrn = new Map<string, { artifact_urn: string; sha256?: string }>();
  for (const value of values) {
    const existing = byUrn.get(value.artifact_urn);
    byUrn.set(value.artifact_urn, {
      artifact_urn: value.artifact_urn,
      ...(existing?.sha256 ? { sha256: existing.sha256 } : {}),
      ...(value.sha256 ? { sha256: value.sha256 } : {}),
    });
  }
  return [...byUrn.values()];
}

function dedupeSkillRefs(
  values: Array<{
    skill_urn: string;
    skill_key?: string;
  }>,
) {
  const byUrn = new Map<string, { skill_urn: string; skill_key?: string }>();
  for (const value of values) {
    const existing = byUrn.get(value.skill_urn);
    byUrn.set(value.skill_urn, {
      skill_urn: value.skill_urn,
      ...(existing?.skill_key ? { skill_key: existing.skill_key } : {}),
      ...(value.skill_key ? { skill_key: value.skill_key } : {}),
    });
  }
  return [...byUrn.values()];
}

function dedupeHarnessRefs(
  values: Array<{
    harness_urn: string;
    harness_name?: string;
  }>,
) {
  const byUrn = new Map<string, { harness_urn: string; harness_name?: string }>();
  for (const value of values) {
    const existing = byUrn.get(value.harness_urn);
    byUrn.set(value.harness_urn, {
      harness_urn: value.harness_urn,
      ...(existing?.harness_name ? { harness_name: existing.harness_name } : {}),
      ...(value.harness_name ? { harness_name: value.harness_name } : {}),
    });
  }
  return [...byUrn.values()];
}

function buildDefaultGovernanceArtifacts(input: {
  entity_type: 'AGENT_VERSION' | 'SKILL_VERSION';
  logical_key: string;
  publication_urn: string;
  actor: string;
  policy_version: string;
  validation_report: string;
}) {
  return [
    {
      role: 'policy_package' as const,
      payload: {
        entity_type: input.entity_type,
        logical_key: input.logical_key,
        publisher: input.actor,
        policy_version: input.policy_version,
      },
    },
    {
      role: 'validation_report' as const,
      payload: {
        entity_type: input.entity_type,
        logical_key: input.logical_key,
        validation_status: 'passed',
        validation_report: input.validation_report,
      },
    },
  ];
}

function governanceInputHints(governance: RegistryGovernanceInput | undefined, signatureRef: string | undefined) {
  return {
    ...(governance?.publisher ? { publisher: governance.publisher } : {}),
    ...(governance?.policy_version ? { policy_version: governance.policy_version } : {}),
    ...(governance?.ontology_version ? { ontology_version: governance.ontology_version } : {}),
    ...(governance?.validation_report ? { validation_report: governance.validation_report } : {}),
    ...(governance?.signature_ref ? { signature_ref: governance.signature_ref } : {}),
    ...(signatureRef && !governance?.signature_ref ? { signature_ref: signatureRef } : {}),
    ...(governance?.approver ? { approved_by: governance.approver } : {}),
    ...(governance?.approver_role ? { approved_role: governance.approver_role } : {}),
  };
}


function ensureAgentGovernanceReady(input: {
  version: RegistryAgentVersionDetails;
  actor: string;
  governance?: RegistryGovernanceInput;
  note?: string;
}) {
  const properties = input.version.agent_version.properties;
  const artifactSha = stringOrUndefined(properties['artifact_sha256']);
  const sourcePath = stringOrUndefined(properties['source_path']);
  if (!artifactSha) {
    throw new RegistryCoreError('AGENT_PUBLISH_EVIDENCE_INCOMPLETE', 'Agent version is missing artifact evidence.');
  }
  if (!sourcePath) {
    throw new RegistryCoreError('AGENT_PUBLISH_EVIDENCE_INCOMPLETE', 'Agent version is missing source path evidence.');
  }

  const publication = buildPublicationGovernance({
    entity_type: 'AGENT_VERSION',
    urn: input.version.agent_version.urn,
    current_properties: properties,
    actor: input.actor,
    ...(input.governance ? { governance: input.governance } : {}),
    publishedAt: nowIso(),
    ...(input.note ? { note: input.note } : {}),
  });
  return publication;
}

function ensureSkillGovernanceReady(input: {
  version: RegistrySkillVersionDetails;
  actor: string;
  governance?: RegistryGovernanceInput;
  note?: string;
}) {
  const properties = input.version.skill_version.properties;
  const artifactSha = stringOrUndefined(properties['artifact_sha256']);
  const sourcePath = stringOrUndefined(properties['source_path']);
  if (!artifactSha) {
    throw new RegistryCoreError('SKILL_PUBLISH_EVIDENCE_INCOMPLETE', 'Skill version is missing artifact evidence.');
  }
  if (!sourcePath) {
    throw new RegistryCoreError('SKILL_PUBLISH_EVIDENCE_INCOMPLETE', 'Skill version is missing source path evidence.');
  }

  const publication = buildPublicationGovernance({
    entity_type: 'SKILL_VERSION',
    urn: input.version.skill_version.urn,
    current_properties: properties,
    actor: input.actor,
    ...(input.governance ? { governance: input.governance } : {}),
    publishedAt: nowIso(),
    ...(input.note ? { note: input.note } : {}),
  });
  return publication;
}

function buildPublicationGovernance(input: {
  entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
  urn: string;
  current_properties: Record<string, unknown>;
  actor: string;
  governance?: RegistryGovernanceInput;
  publishedAt: string;
  note?: string;
}) {
  const publisher = input.governance?.publisher ?? input.actor;
  const policyVersion =
    stringOrUndefined(input.current_properties['policy_version']) ??
    'registry-policy/v1';
  if (input.governance?.policy_version && input.governance.policy_version !== policyVersion) {
    throw new RegistryCoreError('POLICY_PACKAGE_INVALID', 'Publication must use the policy bound to the draft.');
  }
  const validationReport = input.governance?.validation_report ?? 'publish-gate:v1 passed';
  const signatureRef =
    input.governance?.signature_ref ??
    stringOrUndefined(input.current_properties['artifact_signature']);
  const approvedBy = input.governance?.approver;
  const approvedRole = input.governance?.approver_role;
  const canonicalJsonSha = sha256Hex(
    Buffer.from(
      canonicalJsonString({
        urn: input.urn,
        entity_type: input.entity_type,
        publisher,
        published_at: input.publishedAt,
        policy_version: policyVersion,
        validation_report: validationReport,
        ...(signatureRef ? { signature_ref: signatureRef } : {}),
        ...(approvedBy ? { approved_by: approvedBy } : {}),
        ...(approvedRole ? { approved_role: approvedRole } : {}),
        properties: input.current_properties,
        ...(input.note ? { note: input.note } : {}),
      }),
      'utf8',
    ),
  );

  return {
    properties: {
      publisher,
      published_at: input.publishedAt,
      publication_status: 'published',
      policy_version: policyVersion,
      validation_status: 'passed',
      validation_report: validationReport,
      canonical_json_sha256: canonicalJsonSha,
      canonicalization_algorithm: JCS_CANONICALIZATION_ALGORITHM,
      ...(signatureRef ? { signature_ref: signatureRef } : {}),
      ...(approvedBy ? { approved_by: approvedBy } : {}),
      ...(approvedRole ? { approved_role: approvedRole } : {}),
    },
    taskEvidence: {
      publisher,
      policy_version: policyVersion,
      validation_status: 'passed',
      validation_report: validationReport,
      canonical_json_sha256: canonicalJsonSha,
      ...(signatureRef ? { signature_ref: signatureRef } : {}),
      ...(approvedBy ? { approved_by: approvedBy } : {}),
      ...(approvedRole ? { approved_role: approvedRole } : {}),
    },
  };
}

function buildPublicationEnvelope(input: {
  publication_urn: string;
  logical_urn: string;
  entity_type: 'AGENT_VERSION' | 'SKILL_VERSION';
  properties: Record<string, unknown>;
  artifacts: Array<{ artifact_urn: string; sha256?: string }>;
  governance_artifacts: Array<{ role: 'policy_package' | 'validation_report' | 'certification_evidence' | 'review_evidence'; artifact_urn: string; sha256?: string }>;
  detached_signatures: RegistryDetachedSignatureRecord[];
  transparency_append_intent?: import('../ports/registry-service.js').RegistryTransparencyAppendIntentRef;
  // Frozen publication envelope bytes read from the CAS artifact recorded at
  // publish time. When present, these bytes are served as the canonical
  // payload so signatures stay stable while later evidence is attached.
  frozen_canonical_json?: string;
  frozen_canonical_json_sha256?: string;
}) {
  // Versions published before the JCS migration carry no
  // `canonicalization_algorithm` property; their envelopes must be
  // re-derived with the legacy serializer so existing signatures verify.
  const canonicalization_algorithm = resolveCanonicalizationAlgorithm(
    input.properties['canonicalization_algorithm'],
  );
  const derived_canonical_json = canonicalizeWith(canonicalization_algorithm, {
    publication_urn: input.publication_urn,
    logical_urn: input.logical_urn,
    entity_type: input.entity_type,
    properties: omitPublicationEnvelopeProps(input.properties),
    artifacts: input.artifacts,
    governance_artifacts: input.governance_artifacts,
  });
  const canonical_json = input.frozen_canonical_json ?? derived_canonical_json;
  const canonical_json_sha256 =
    input.frozen_canonical_json_sha256 ?? sha256Hex(Buffer.from(canonical_json, 'utf8'));
  const envelopeArtifactUrn = stringOrUndefined(input.properties['publication_envelope_artifact_urn']);
  const envelopeArtifactSha256 = stringOrUndefined(input.properties['publication_envelope_sha256']);
  const lineage = input.properties['lineage'];
  const provenance_refs =
    lineage && typeof lineage === 'object' && !Array.isArray(lineage)
      ? (lineage as {
          upstream_skill_version_urns?: string[];
          openlineage?: { job_namespace?: string; job_name?: string; run_id?: string; event_time?: string };
        })
      : undefined;
  const revokedAt = stringOrUndefined(input.properties['revoked_at']);
  const revokedBy = stringOrUndefined(input.properties['revoked_by']);
  const revocationReason = stringOrUndefined(input.properties['revocation_reason']);
  const supersededByVersionUrn = stringOrUndefined(input.properties['superseded_by_version_urn']);
  return {
    publication_urn: input.publication_urn,
    logical_urn: input.logical_urn,
    entity_type: input.entity_type,
    canonical_json,
    canonical_json_sha256,
    canonicalization_algorithm,
    ...(envelopeArtifactUrn ? { publication_envelope_artifact_urn: envelopeArtifactUrn } : {}),
    ...(envelopeArtifactSha256 ? { publication_envelope_sha256: envelopeArtifactSha256 } : {}),
    ...(stringOrUndefined(input.properties['canonical_rdf_sha256'])
      ? { canonical_rdf_sha256: String(input.properties['canonical_rdf_sha256']) }
      : {}),
    ...(stringOrUndefined(input.properties['canonical_rdf_artifact_urn'])
      ? { canonical_rdf_artifact_urn: String(input.properties['canonical_rdf_artifact_urn']) }
      : {}),
    ...(stringOrUndefined(input.properties['published_at']) ? { published_at: String(input.properties['published_at']) } : {}),
    ...(stringOrUndefined(input.properties['publisher']) ? { publisher: String(input.properties['publisher']) } : {}),
    ...(stringOrUndefined(input.properties['policy_version']) ? { policy_version: String(input.properties['policy_version']) } : {}),
    ...(stringOrUndefined(input.properties['validation_status']) ? { validation_status: String(input.properties['validation_status']) } : {}),
    ...(stringOrUndefined(input.properties['validation_report']) ? { validation_report: String(input.properties['validation_report']) } : {}),
    ...(stringOrUndefined(input.properties['signature_ref']) ? { signature_ref: String(input.properties['signature_ref']) } : {}),
    ...(stringOrUndefined(input.properties['approved_by']) ? { approved_by: String(input.properties['approved_by']) } : {}),
    ...(stringOrUndefined(input.properties['approved_role']) ? { approved_role: String(input.properties['approved_role']) } : {}),
    artifacts: input.artifacts,
    governance_artifacts: input.governance_artifacts,
    detached_signatures: input.detached_signatures,
    ...(provenance_refs &&
    (provenance_refs.upstream_skill_version_urns?.length || provenance_refs.openlineage)
      ? {
          provenance_refs: {
            ...(provenance_refs.upstream_skill_version_urns?.length
              ? { upstream_version_urns: provenance_refs.upstream_skill_version_urns }
              : {}),
            ...(provenance_refs.openlineage ? { openlineage: provenance_refs.openlineage } : {}),
          },
        }
      : {}),
    ...(revokedAt || revokedBy || revocationReason
      ? {
          revocation_refs: {
            ...(revokedAt ? { revoked_at: revokedAt } : {}),
            ...(revokedBy ? { revoked_by: revokedBy } : {}),
            ...(revocationReason ? { revocation_reason: revocationReason } : {}),
          },
        }
      : {}),
    ...(supersededByVersionUrn
      ? { supersession_refs: { superseded_by_version_urn: supersededByVersionUrn } }
      : {}),
    ...(input.transparency_append_intent ? { transparency_append_intent: input.transparency_append_intent } : {}),
  };
}

// Keys that mirror stored artifacts (canonical RDF, frozen envelope) rather
// than the publication itself. They must be excluded from the canonical RDF
// projection both when it is written and when it is re-derived for
// verification, or the semantic digest drifts on every re-projection.
const PUBLICATION_PROJECTION_PROP_KEYS: ReadonlySet<string> = new Set([
  'canonical_rdf_sha256',
  'canonical_rdf_artifact_urn',
  'publication_envelope_artifact_urn',
  'publication_envelope_sha256',
]);

// The frozen publication envelope artifact reference is recorded on the
// version but is excluded from the canonical payload it describes: including
// it would make the payload depend on the artifact that stores it.
const PUBLICATION_ENVELOPE_PROP_KEYS: ReadonlySet<string> = new Set([
  'publication_envelope_artifact_urn',
  'publication_envelope_sha256',
]);

// Prepared publications (single-request sign-then-publish). A prepare call
// pins the exact envelope that publish will freeze — including the
// server-volatile values (published_at, updated_at, the transparency
// append-intent props) — as a CAS artifact. Publish then re-derives the
// candidate from current state with those values pinned and refuses to
// proceed (409, *_PUBLISH_PREPARED_STALE) unless the bytes are identical, so
// a client signature always covers exactly the frozen payload.
const PREPARED_PUBLICATION_SCHEMA = 'prepared-publication/v1';
const PREPARED_PUBLICATION_TTL_MS = 30 * 60 * 1000;

// Prepared provenance signatures (keyless sign-then-attach). Unlike
// publications, the canonical N-Quads bytes are already immutable in the CAS
// at their digest — prepare pins WHICH export digest the signature must bind
// (the export moves with every lifecycle operation), and attach fail-closes
// unless the pinned digest is still current. Keyless bundles are verified
// over exactly the pinned bytes with live-clock certificate validity.
const PREPARED_PROVENANCE_SCHEMA = 'prepared-provenance-signature/v1';
const PREPARED_PROVENANCE_TTL_MS = 30 * 60 * 1000;

type PreparedProvenanceSignatureRecord = {
  schema: typeof PREPARED_PROVENANCE_SCHEMA;
  publication_urn: string;
  logical_key: string;
  created_at: string;
  expires_at: string;
  provenance_sha256: string;
};
const PREPARED_PUBLICATION_EXCLUDED_EDGE_PREDICATES: ReadonlySet<string> = new Set([
  'sg:hasCanonicalRdf',
  'prov:wasGeneratedBy',
  'sg:hasDetachedSignature',
  'sg:hasPublicationEnvelope',
  // Consumer reliability evidence is advisory context, never part of the
  // signed/canonical publication payload.
  'sg:hasUsageFeedbackReport',
]);

type PreparedPublicationRecord = {
  schema: typeof PREPARED_PUBLICATION_SCHEMA;
  publication_urn: string;
  logical_urn: string;
  entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
  logical_key: string;
  created_at: string;
  expires_at: string;
  inputs: {
    author: string;
    note: string | null;
    governance: import('../ports/registry-service.js').RegistryGovernanceInput | null;
  };
  pinned: {
    published_at: string;
    updated_at: string;
    append_intent: import('../ports/registry-service.js').RegistryTransparencyAppendIntentRef | null;
    artifact_append_intents: Array<{
      role: 'policy_package' | 'validation_report';
      artifact_urn: string;
      intent: import('../ports/registry-service.js').RegistryTransparencyAppendIntentRef;
    }>;
  };
  candidate: {
    properties: Record<string, unknown>;
    governance_artifacts: import('../ports/registry-service.js').RegistryGovernanceArtifactRef[];
    governance_artifact_payloads: Array<{
      role: 'policy_package' | 'validation_report';
      artifact_urn: string;
      payload: Record<string, unknown>;
    }>;
    canonical_json: string;
    canonical_json_sha256: string;
    canonical_rdf_nquads: string | null;
    canonical_rdf_sha256: string | null;
  };
};

// Merges the publication's existing governance-artifact refs with the refs a
// publish will newly attach, preserving the exact grouping/order
// loadGovernanceArtifacts emits (role groups: policy, validation,
// certification, review) so prepared candidates match the frozen envelope.
// A total order over governance artifact refs: role group first, then artifact
// URN. The graph backend does not guarantee edge iteration order, and the
// prepared-publication candidate and the publish-time frozen envelope are
// derived through different paths — an unstable order changes the canonical
// JSON bytes between the two derivations and trips the prepared-stale guard
// even though artifact membership and intents are identical.
export function sortGovernanceArtifactRefs(
  refs: import('../ports/registry-service.js').RegistryGovernanceArtifactRef[],
): import('../ports/registry-service.js').RegistryGovernanceArtifactRef[] {
  const roleOrder = ['policy_package', 'validation_report', 'certification_evidence', 'review_evidence'];
  return [...refs].sort((a, b) => {
    const byRole = roleOrder.indexOf(a.role) - roleOrder.indexOf(b.role);
    if (byRole !== 0) return byRole;
    return a.artifact_urn.localeCompare(b.artifact_urn);
  });
}

function mergeGovernanceArtifactRefs(
  existing: import('../ports/registry-service.js').RegistryGovernanceArtifactRef[],
  additions: import('../ports/registry-service.js').RegistryGovernanceArtifactRef[],
): import('../ports/registry-service.js').RegistryGovernanceArtifactRef[] {
  const merged = [...existing];
  const roleOrder = ['policy_package', 'validation_report', 'certification_evidence', 'review_evidence'];
  for (const addition of additions) {
    const existingIndex = merged.findIndex(
      (entry) => entry.role === addition.role && entry.artifact_urn === addition.artifact_urn,
    );
    if (existingIndex !== -1) {
      if (addition.transparency_append_intent && !merged[existingIndex]?.transparency_append_intent) {
        merged[existingIndex] = {
          ...merged[existingIndex]!,
          transparency_append_intent: addition.transparency_append_intent,
        };
      }
      continue;
    }
    const lastOfRole = merged.reduce(
      (acc, entry, index) => (entry.role === addition.role ? index : acc),
      -1,
    );
    if (lastOfRole !== -1) {
      merged.splice(lastOfRole + 1, 0, addition);
      continue;
    }
    const insertAt = merged.findIndex(
      (entry) => roleOrder.indexOf(entry.role) > roleOrder.indexOf(addition.role),
    );
    if (insertAt === -1) {
      merged.push(addition);
    } else {
      merged.splice(insertAt, 0, addition);
    }
  }
  return sortGovernanceArtifactRefs(merged);
}

function preparedPublicationInputsFingerprint(input: {
  author: string;
  note?: string;
  governance?: import('../ports/registry-service.js').RegistryGovernanceInput;
}): string {
  return canonicalJsonString({
    author: input.author,
    note: input.note ?? null,
    governance: input.governance ?? null,
  });
}

// Pure replication of createGovernanceArtifact's content addressing so a
// prepared candidate can reference the deterministic artifact URNs before
// anything is persisted.
function pureGovernanceArtifactRef(input: {
  role: 'policy_package' | 'validation_report';
  logical_key: string;
  publication_urn: string;
  payload: Record<string, unknown>;
}): import('../ports/registry-service.js').RegistryGovernanceArtifactRef {
  const content = canonicalJsonString({
    role: input.role,
    logical_key: input.logical_key,
    publication_urn: input.publication_urn,
    payload: input.payload,
  });
  const sha256 = sha256Hex(Buffer.from(content, 'utf8'));
  return { role: input.role, artifact_urn: artifactUrn(sha256), sha256 };
}

// Task evidence for a prepared publication, rebuilt from the pinned candidate
// properties (same fields buildPublicationGovernance records).
function taskEvidenceFromPublicationProperties(properties: Record<string, unknown>) {
  return {
    ...(stringOrUndefined(properties['publisher']) ? { publisher: String(properties['publisher']) } : {}),
    ...(stringOrUndefined(properties['policy_version']) ? { policy_version: String(properties['policy_version']) } : {}),
    ...(stringOrUndefined(properties['validation_status'])
      ? { validation_status: String(properties['validation_status']) }
      : {}),
    ...(stringOrUndefined(properties['validation_report'])
      ? { validation_report: String(properties['validation_report']) }
      : {}),
    ...(stringOrUndefined(properties['canonical_json_sha256'])
      ? { canonical_json_sha256: String(properties['canonical_json_sha256']) }
      : {}),
    ...(stringOrUndefined(properties['signature_ref']) ? { signature_ref: String(properties['signature_ref']) } : {}),
    ...(stringOrUndefined(properties['approved_by']) ? { approved_by: String(properties['approved_by']) } : {}),
    ...(stringOrUndefined(properties['approved_role']) ? { approved_role: String(properties['approved_role']) } : {}),
  };
}

const BUILD_PROVENANCE_PREDICATE_TYPES: ReadonlySet<string> = new Set([
  'https://slsa.dev/provenance/v1',
  'https://slsa.dev/provenance/v0.2',
]);
const SBOM_PREDICATE_TYPES: ReadonlySet<string> = new Set([
  'https://spdx.dev/document',
  'https://cyclonedx.org/bom',
]);
// Post-quantum signature algorithms accepted by the require_pqc_signature
// certification gate. ML-DSA-65 (FIPS 204) is the first; sibling parameter
// sets join only when implemented + corpus-covered in every verifier.
const PQC_SIGNATURE_ALGORITHMS: ReadonlySet<string> = new Set(['ml-dsa-65']);

function omitProperties(properties: Record<string, unknown>, keys: ReadonlySet<string>): Record<string, unknown> {
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(properties)) {
    if (keys.has(key)) continue;
    result[key] = value;
  }
  return result;
}

function omitPublicationEnvelopeProps(properties: Record<string, unknown>): Record<string, unknown> {
  return omitProperties(properties, PUBLICATION_ENVELOPE_PROP_KEYS);
}

// DSSE Pre-Authentication Encoding (PAE), per the DSSE specification. Payloads
// ingested here are JSON in-toto statements, so the PAE is valid UTF-8 and can
// go through the string-based signature verifier.
function dssePae(payloadType: string, payloadText: string, payloadByteLength: number): string {
  return `DSSEv1 ${Buffer.byteLength(payloadType, 'utf8')} ${payloadType} ${payloadByteLength} ${payloadText}`;
}

// sha256 digests declared by an in-toto statement's subject entries.
function collectAttestationSubjectSha256(statement: Record<string, unknown>): string[] {
  const subjects = statement['subject'];
  if (!Array.isArray(subjects)) return [];
  const digests = new Set<string>();
  for (const subject of subjects) {
    if (!subject || typeof subject !== 'object' || Array.isArray(subject)) continue;
    const digest = (subject as Record<string, unknown>)['digest'];
    if (!digest || typeof digest !== 'object' || Array.isArray(digest)) continue;
    const sha256 = (digest as Record<string, unknown>)['sha256'];
    if (typeof sha256 === 'string' && /^[0-9a-f]{64}$/.test(sha256.toLowerCase())) {
      digests.add(sha256.toLowerCase());
    }
  }
  return [...digests];
}

function extractLogicalKeyFromPublicationUrn(publicationUrn: string) {  if (publicationUrn.startsWith('urn:sg:skill-version:')) {
    return publicationUrn.slice('urn:sg:skill-version:'.length).replace(/@v\d+$/, '');
  }
  if (publicationUrn.startsWith('urn:sg:agent-version:')) {
    return publicationUrn.slice('urn:sg:agent-version:'.length).replace(/@v\d+$/, '');
  }
  throw new RegistryCoreError('TRANSPARENCY_APPEND_INTENT_INVALID', `Unsupported publication URN: ${publicationUrn}`);
}

function versionFromProperties(properties: Record<string, unknown>): number {
  const value = properties['version'];
  return typeof value === 'number' ? value : Number(value ?? 0);
}

function extractVersionFromPublicationUrn(publicationUrn: string) {
  const match = /@v(\d+)$/.exec(publicationUrn);
  const value = match?.[1] ? Number(match[1]) : NaN;
  if (!Number.isInteger(value)) {
    throw new RegistryCoreError('TRANSPARENCY_APPEND_INTENT_INVALID', `Publication URN is missing a version suffix: ${publicationUrn}`);
  }
  return value;
}

function transparencyAppendIntentProps(
  value: import('../ports/registry-service.js').RegistryTransparencyAppendIntentRef,
) {
  return {
    transparency_append_log_id: value.log_id,
    transparency_append_source_type: value.source_type,
    transparency_append_request_id: value.request_id,
    transparency_append_request_record_sha256: value.request_record_sha256,
    transparency_append_s3_uri: value.s3_uri,
    ...(value.tessera_submission_status ? { transparency_append_tessera_submission_status: value.tessera_submission_status } : {}),
    ...(value.tessera_submission_error ? { transparency_append_tessera_submission_error: value.tessera_submission_error } : {}),
    ...(typeof value.tessera_entry_index === 'number' ? { transparency_append_tessera_entry_index: value.tessera_entry_index } : {}),
    ...(value.tessera_add_url ? { transparency_append_tessera_add_url: value.tessera_add_url } : {}),
    ...(value.tessera_checkpoint_url ? { transparency_append_tessera_checkpoint_url: value.tessera_checkpoint_url } : {}),
    ...(typeof value.tessera_checkpoint_tree_size === 'number'
      ? { transparency_append_tessera_checkpoint_tree_size: value.tessera_checkpoint_tree_size }
      : {}),
    ...(value.tessera_checkpoint_root_hash
      ? { transparency_append_tessera_checkpoint_root_hash: value.tessera_checkpoint_root_hash }
      : {}),
    ...(value.tessera_checkpoint_note_sha256
      ? { transparency_append_tessera_checkpoint_note_sha256: value.tessera_checkpoint_note_sha256 }
      : {}),
    ...(value.tessera_checkpoint_artifact_urn
      ? { transparency_append_tessera_checkpoint_artifact_urn: value.tessera_checkpoint_artifact_urn }
      : {}),
    ...(value.bucket ? { transparency_append_bucket: value.bucket } : {}),
    ...(value.key ? { transparency_append_key: value.key } : {}),
  };
}

// Re-derives and verifies a fetched native-log entry against the intent the
// registry recorded at append time. Every check must pass for the entry to
// count as reconciled.
function checkReconciledLogEntry(input: {
  entry: Record<string, unknown>;
  intent: import('../ports/registry-service.js').RegistryTransparencyAppendIntentRef;
  publicKeyPem?: string;
  noteVerifierKey?: string;
  keyHint: Buffer | null;
}): import('../ports/registry-service.js').RegistryTransparencyReconciliationCheck[] {
  const checks: import('../ports/registry-service.js').RegistryTransparencyReconciliationCheck[] = [];
  const recordB64 = typeof input.entry['record_b64'] === 'string' ? input.entry['record_b64'] : '';
  const recordBytes = recordB64 ? Buffer.from(recordB64, 'base64') : Buffer.alloc(0);
  const recordSha256 = recordB64 ? sha256Hex(recordBytes) : '';
  checks.push({
    name: 'record_digest_matches_staged_intent',
    ok: recordSha256 !== '' && recordSha256 === input.intent.request_record_sha256,
    ...(recordSha256 !== input.intent.request_record_sha256
      ? { detail: `staged=${input.intent.request_record_sha256} observed=${recordSha256 || 'none'}` }
      : {}),
  });
  const entrySha256 = typeof input.entry['record_sha256'] === 'string' ? input.entry['record_sha256'] : '';
  checks.push({
    name: 'record_digest_matches_entry',
    ok: recordSha256 !== '' && recordSha256 === entrySha256,
    ...(recordSha256 !== entrySha256 ? { detail: `entry=${entrySha256 || 'none'}` } : {}),
  });

  const leafHash = recordB64 ? rfc6962LeafHashBytes(recordBytes) : null;
  const entryLeafHash =
    typeof input.entry['leaf_hash'] === 'string' ? Buffer.from(input.entry['leaf_hash'], 'hex') : null;
  checks.push({
    name: 'leaf_hash_matches_record',
    ok: Boolean(leafHash && entryLeafHash && leafHash.equals(entryLeafHash)),
    ...(leafHash && entryLeafHash && !leafHash.equals(entryLeafHash)
      ? { detail: `expected=${leafHash.toString('hex')} entry=${entryLeafHash.toString('hex')}` }
      : {}),
  });

  const proofRaw = input.entry['proof'];
  const proof =
    proofRaw && typeof proofRaw === 'object' && !Array.isArray(proofRaw)
      ? (proofRaw as { tree_size?: unknown; root_hash?: unknown; hashes?: unknown })
      : null;
  const proofHashes =
    proof && Array.isArray(proof.hashes)
      ? proof.hashes.filter((hash): hash is string => typeof hash === 'string')
      : null;
  const proofTreeSize = proof && typeof proof.tree_size === 'number' ? proof.tree_size : null;
  const proofRootHash = proof && typeof proof.root_hash === 'string' ? proof.root_hash : null;
  checks.push({
    name: 'inclusion_proof_present',
    ok: proofHashes !== null && proofTreeSize !== null && proofRootHash !== null,
  });

  let inclusionDetail: string | undefined;
  let inclusionOk = false;
  if (leafHash && proofHashes && proofTreeSize !== null && proofRootHash) {
    const inclusion = verifyRfc6962Inclusion({
      leafHash,
      logIndex: BigInt(input.intent.tessera_entry_index ?? 0),
      treeSize: BigInt(proofTreeSize),
      proofHashes: proofHashes.map((hash) => Buffer.from(hash, 'hex')),
      rootHash: Buffer.from(proofRootHash, 'hex'),
    });
    inclusionOk = inclusion.verified;
    if (!inclusion.verified) inclusionDetail = inclusion.error;
  }
  checks.push({
    name: 'inclusion_proof_valid',
    ok: inclusionOk,
    ...(inclusionDetail ? { detail: inclusionDetail } : {}),
  });

  const checkpointRaw = input.entry['checkpoint'];
  const checkpoint =
    checkpointRaw && typeof checkpointRaw === 'object' && !Array.isArray(checkpointRaw)
      ? (checkpointRaw as { envelope?: unknown })
      : null;
  let checkpointDetail: string | undefined;
  let checkpointOk = false;
  let checkpointMatchesRoot = false;
  if (checkpoint && typeof checkpoint.envelope === 'string') {
    // Spec verifier keys take precedence; the legacy PEM+hint pair is the
    // fallback for deployments that have not moved to note keys.
    const noteOutcome = input.noteVerifierKey
      ? verifySignedNote({ envelope: checkpoint.envelope, note_verifier_key: input.noteVerifierKey })
      : input.publicKeyPem && input.keyHint
        ? verifySignedNote({
            envelope: checkpoint.envelope,
            public_key_pem: input.publicKeyPem,
            key_hint_source: input.keyHint,
          })
        : null;
    if (noteOutcome) {
      checkpointOk = noteOutcome.verified;
      if (!noteOutcome.verified) checkpointDetail = noteOutcome.error;
      if (noteOutcome.verified && noteOutcome.note && proofTreeSize !== null && proofRootHash) {
        const parsed = parseCheckpointNote(noteOutcome.note);
        checkpointMatchesRoot = Boolean(
          parsed &&
            parsed.logSize === BigInt(proofTreeSize) &&
            parsed.logHash.equals(Buffer.from(proofRootHash, 'hex')),
        );
      }
    } else {
      checkpointDetail = 'checkpoint key could not be resolved';
    }
  } else {
    checkpointDetail = 'entry carries no checkpoint envelope';
  }
  checks.push({
    name: 'checkpoint_signature_valid',
    ok: checkpointOk,
    ...(checkpointDetail ? { detail: checkpointDetail } : {}),
  });
  checks.push({
    name: 'checkpoint_matches_inclusion_root',
    ok: checkpointMatchesRoot,
  });
  return checks;
}

function readTransparencyAppendIntentFromProperties(
  properties: Record<string, unknown>,
): import('../ports/registry-service.js').RegistryTransparencyAppendIntentRef | undefined {
  const log_id = stringOrUndefined(properties['transparency_append_log_id']);
  const source_type = properties['transparency_append_source_type'];
  const request_id = stringOrUndefined(properties['transparency_append_request_id']);
  const request_record_sha256 = stringOrUndefined(properties['transparency_append_request_record_sha256']);
  const s3_uri = stringOrUndefined(properties['transparency_append_s3_uri']);
  if (
    !log_id ||
    (source_type !== 'publication_envelope' && source_type !== 'governance_event') ||
    !request_id ||
    !request_record_sha256 ||
    !s3_uri
  ) {
    return undefined;
  }
  const bucket = stringOrUndefined(properties['transparency_append_bucket']);
  const key = stringOrUndefined(properties['transparency_append_key']);
  const tesseraSubmissionStatus =
    properties['transparency_append_tessera_submission_status'] === 'submitted' ||
    properties['transparency_append_tessera_submission_status'] === 'staged_only'
      ? properties['transparency_append_tessera_submission_status']
      : undefined;
  const tesseraSubmissionError = stringOrUndefined(properties['transparency_append_tessera_submission_error']);
  const tesseraEntryIndex =
    typeof properties['transparency_append_tessera_entry_index'] === 'number'
      ? properties['transparency_append_tessera_entry_index']
      : undefined;
  const tesseraAddUrl = stringOrUndefined(properties['transparency_append_tessera_add_url']);
  const tesseraCheckpointUrl = stringOrUndefined(properties['transparency_append_tessera_checkpoint_url']);
  const tesseraCheckpointTreeSize =
    typeof properties['transparency_append_tessera_checkpoint_tree_size'] === 'number'
      ? properties['transparency_append_tessera_checkpoint_tree_size']
      : undefined;
  const tesseraCheckpointRootHash = stringOrUndefined(properties['transparency_append_tessera_checkpoint_root_hash']);
  const tesseraCheckpointNoteSHA256 = stringOrUndefined(properties['transparency_append_tessera_checkpoint_note_sha256']);
  const tesseraCheckpointArtifactUrn = stringOrUndefined(properties['transparency_append_tessera_checkpoint_artifact_urn']);
  return {
    log_id,
    source_type,
    request_id,
    request_record_sha256,
    s3_uri,
    ...(tesseraSubmissionStatus ? { tessera_submission_status: tesseraSubmissionStatus } : {}),
    ...(tesseraSubmissionError ? { tessera_submission_error: tesseraSubmissionError } : {}),
    ...(typeof tesseraEntryIndex === 'number' ? { tessera_entry_index: tesseraEntryIndex } : {}),
    ...(tesseraAddUrl ? { tessera_add_url: tesseraAddUrl } : {}),
    ...(tesseraCheckpointUrl ? { tessera_checkpoint_url: tesseraCheckpointUrl } : {}),
    ...(typeof tesseraCheckpointTreeSize === 'number' ? { tessera_checkpoint_tree_size: tesseraCheckpointTreeSize } : {}),
    ...(tesseraCheckpointRootHash ? { tessera_checkpoint_root_hash: tesseraCheckpointRootHash } : {}),
    ...(tesseraCheckpointNoteSHA256 ? { tessera_checkpoint_note_sha256: tesseraCheckpointNoteSHA256 } : {}),
    ...(tesseraCheckpointArtifactUrn ? { tessera_checkpoint_artifact_urn: tesseraCheckpointArtifactUrn } : {}),
    ...(bucket ? { bucket } : {}),
    ...(key ? { key } : {}),
  };
}

function maybeTransparencyAppendIntentProp(properties: Record<string, unknown>) {
  const transparencyAppendIntent = readTransparencyAppendIntentFromProperties(properties);
  return transparencyAppendIntent ? { transparency_append_intent: transparencyAppendIntent } : {};
}

function buildAppendIntentVerification(
  value: import('../ports/registry-service.js').RegistryTransparencyAppendIntentRef,
): import('../ports/registry-service.js').RegistryTransparencyAppendIntentVerification {
  const committed_by_checkpoint =
    value.tessera_submission_status === 'submitted' &&
    typeof value.tessera_entry_index === 'number' &&
    typeof value.tessera_checkpoint_tree_size === 'number' &&
    value.tessera_checkpoint_tree_size > value.tessera_entry_index &&
    Boolean(value.tessera_checkpoint_url) &&
    Boolean(value.tessera_checkpoint_root_hash) &&
    Boolean(value.tessera_checkpoint_note_sha256);
  const checkpoint_artifact_present = Boolean(value.tessera_checkpoint_artifact_urn);

  const verification_status =
    value.tessera_submission_status === 'submitted'
      ? committed_by_checkpoint
        ? ('committed' as const)
        : ('staged_only' as const)
      : value.tessera_submission_error
        ? ('submission_failed' as const)
        : ('staged_only' as const);

  return {
    source_type: value.source_type,
    request_id: value.request_id,
    request_record_sha256: value.request_record_sha256,
    s3_uri: value.s3_uri,
    ...(value.tessera_submission_status ? { tessera_submission_status: value.tessera_submission_status } : {}),
    ...(value.tessera_submission_error ? { tessera_submission_error: value.tessera_submission_error } : {}),
    ...(typeof value.tessera_entry_index === 'number' ? { tessera_entry_index: value.tessera_entry_index } : {}),
    ...(value.tessera_add_url ? { tessera_add_url: value.tessera_add_url } : {}),
    ...(value.tessera_checkpoint_url ? { tessera_checkpoint_url: value.tessera_checkpoint_url } : {}),
    ...(typeof value.tessera_checkpoint_tree_size === 'number'
      ? { tessera_checkpoint_tree_size: value.tessera_checkpoint_tree_size }
      : {}),
    ...(value.tessera_checkpoint_root_hash ? { tessera_checkpoint_root_hash: value.tessera_checkpoint_root_hash } : {}),
    ...(value.tessera_checkpoint_note_sha256
      ? { tessera_checkpoint_note_sha256: value.tessera_checkpoint_note_sha256 }
      : {}),
    ...(value.tessera_checkpoint_artifact_urn
      ? { tessera_checkpoint_artifact_urn: value.tessera_checkpoint_artifact_urn }
      : {}),
    checkpoint_artifact_present,
    committed_by_checkpoint,
    verification_status,
  };
}

const GOVERNANCE_LOG_URN = 'urn:sg:governance-log:registry';

function sanitizePathSegment(value: string) {
  return value.replace(/[^a-zA-Z0-9._-]+/g, '-');
}

function assertPublicKeyUsable(publicKeyPem: string) {
  createPublicKey(normalizePem(publicKeyPem));
}

function isTransparencyProofPayload(
  value: unknown,
): value is {
  log_id: string;
  tree_size: number;
  leaf_index: number;
  root_hash: string;
  proof_hashes: string[];
  checkpoint_body: string;
  checkpoint_signature: string;
  transparency_log_ref?: string;
  envelope_sha256: string;
  signature_artifact_urn: string;
} {
  if (!value || typeof value !== 'object') return false;
  const candidate = value as Record<string, unknown>;
  return (
    typeof candidate['log_id'] === 'string' &&
    typeof candidate['tree_size'] === 'number' &&
    Number.isInteger(candidate['tree_size']) &&
    candidate['tree_size'] > 0 &&
    typeof candidate['leaf_index'] === 'number' &&
    Number.isInteger(candidate['leaf_index']) &&
    candidate['leaf_index'] >= 0 &&
    typeof candidate['root_hash'] === 'string' &&
    Array.isArray(candidate['proof_hashes']) &&
    candidate['proof_hashes'].every((item) => typeof item === 'string') &&
    typeof candidate['checkpoint_body'] === 'string' &&
    typeof candidate['checkpoint_signature'] === 'string' &&
    typeof candidate['envelope_sha256'] === 'string' &&
    typeof candidate['signature_artifact_urn'] === 'string' &&
    (candidate['transparency_log_ref'] === undefined || typeof candidate['transparency_log_ref'] === 'string')
  );
}

function buildTransparencyLeafPayload(input: {
  log_id: string;
  envelope_sha256: string;
  signer: string;
  key_ref: string;
  algorithm: string;
  signature: string;
}) {
  return canonicalJsonString({
    log_id: input.log_id,
    envelope_sha256: input.envelope_sha256,
    signer: input.signer,
    key_ref: input.key_ref,
    algorithm: input.algorithm,
    signature: input.signature,
  });
}

function parseHashBytes(value: string) {
  if (value.startsWith('base64:')) return Buffer.from(value.slice('base64:'.length), 'base64');
  if (value.startsWith('hex:')) return Buffer.from(value.slice('hex:'.length), 'hex');
  return Buffer.from(value, 'utf8');
}

function rfc6962LeafHash(leafPayload: string) {
  return createHash('sha256').update(Buffer.concat([Buffer.from([0x00]), Buffer.from(leafPayload, 'utf8')])).digest();
}

function rfc6962NodeHash(left: Uint8Array, right: Uint8Array) {
  return createHash('sha256').update(Buffer.concat([Buffer.from([0x01]), Buffer.from(left), Buffer.from(right)])).digest();
}

// Exported for the shared verification conformance corpus runner.
export function verifyRfc6962InclusionProof(input: {
  leaf_hash: Uint8Array;
  leaf_index: number;
  tree_size: number;
  proof_hashes: string[];
  expected_root_hash: string;
}) {
  if (input.tree_size <= 0 || input.leaf_index < 0 || input.leaf_index >= input.tree_size) return false;
  // Standard RFC 6962 audit-path fold: at each level the sibling is on the
  // left when the current node is a right child (odd index) or is the
  // rightmost node of an incomplete subtree (index === last).
  let index = input.leaf_index;
  let last = input.tree_size - 1;
  let hash = Buffer.from(input.leaf_hash);
  for (const sibling of input.proof_hashes) {
    const siblingBytes = parseHashBytes(sibling);
    if ((index & 1) === 1 || index === last) {
      hash = rfc6962NodeHash(siblingBytes, hash);
    } else {
      hash = rfc6962NodeHash(hash, siblingBytes);
    }
    index >>= 1;
    last >>= 1;
  }
  return hash.equals(parseHashBytes(input.expected_root_hash));
}

function verifyRfc6962ConsistencyProof(input: {
  old_tree_size: number;
  new_tree_size: number;
  old_root_hash: string;
  new_root_hash: string;
  proof_hashes: string[];
}) {
  if (input.old_tree_size <= 0 || input.new_tree_size <= 0 || input.old_tree_size > input.new_tree_size) return false;
  if (input.old_tree_size === input.new_tree_size) {
    return input.old_root_hash === input.new_root_hash;
  }

  let fn = input.old_tree_size - 1;
  let sn = input.new_tree_size - 1;
  const proof = input.proof_hashes.map((hash) => parseHashBytes(hash));
  if (proof.length === 0) return false;

  while ((fn & 1) === 1) {
    fn >>= 1;
    sn >>= 1;
  }

  let oldHash = proof[0];
  let newHash = proof[0];
  let proofIndex = 1;
  if (!oldHash || !newHash) return false;

  while (proofIndex < proof.length) {
    if (sn === 0) break;
    const next = proof[proofIndex];
    if (!next) return false;
    if ((fn & 1) === 1 || fn === sn) {
      oldHash = rfc6962NodeHash(next, oldHash);
      newHash = rfc6962NodeHash(next, newHash);
      while ((fn & 1) === 0 && fn !== 0) {
        fn >>= 1;
        sn >>= 1;
      }
    } else {
      newHash = rfc6962NodeHash(newHash, next);
    }
    fn >>= 1;
    sn >>= 1;
    proofIndex += 1;
  }

  return oldHash.equals(parseHashBytes(input.old_root_hash)) && newHash.equals(parseHashBytes(input.new_root_hash));
}

function parseCheckpointBody(body: string): { origin: string; tree_size: number; root_hash: string } | null {
  const lines = body.trimEnd().split('\n');
  if (lines.length < 3) return null;
  const treeSize = Number(lines[1]);
  if (!Number.isInteger(treeSize) || treeSize < 0) return null;
  return {
    origin: lines[0] ?? '',
    tree_size: treeSize,
    root_hash: lines[2] ?? '',
  };
}

type NormalizedCheckpointSubmission = {
  checkpoint_body: string;
  checkpoint_signature: string;
  note_format: 'raw_signed_note' | 'normalized_checkpoint';
  signature_count: number;
  signatures: import('../ports/registry-service.js').RegistryTransparencyNoteSignature[];
  signed_note?: string;
  signed_note_signer?: string;
  signed_note_key_hint?: string;
};

function normalizeCheckpointSubmission(input: {
  checkpoint_body?: string;
  checkpoint_signature?: string;
  signed_note?: string;
}): NormalizedCheckpointSubmission {
  if (input.signed_note) {
    const parsed = parseSignedCheckpointNote(input.signed_note);
    if (!parsed) {
      throw new RegistryCoreError('TRANSPARENCY_CHECKPOINT_INVALID', 'Signed note format is invalid.');
    }
    return parsed;
  }
  if (!input.checkpoint_body || !input.checkpoint_signature) {
    throw new RegistryCoreError('TRANSPARENCY_CHECKPOINT_INVALID', 'Checkpoint body and signature are required.');
  }
  return {
    checkpoint_body: input.checkpoint_body,
    checkpoint_signature: input.checkpoint_signature,
    note_format: 'normalized_checkpoint',
    signature_count: 1,
    signatures: [buildNormalizedCheckpointSignature(input.checkpoint_signature)],
  };
}

function parseSignedCheckpointNote(signedNote: string): NormalizedCheckpointSubmission | null {
  const normalizedSignedNote = normalizeSignedNoteLineEndings(signedNote);
  const separator = '\n\n';
  const splitIndex = normalizedSignedNote.indexOf(separator);
  if (splitIndex <= 0) return null;
  const checkpointBody = normalizedSignedNote.slice(0, splitIndex + 1);
  const signatureLines = normalizedSignedNote
    .slice(splitIndex + separator.length)
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean);
  const signatures = signatureLines
    .map((line, index) => parseSignedCheckpointSignatureLine(line, index))
    .filter(
      (value): value is import('../ports/registry-service.js').RegistryTransparencyNoteSignature => value !== null,
    );
  if (signatures.length !== signatureLines.length || signatures.length === 0) return null;
  const primarySignature = signatures[0];
  if (!primarySignature) return null;
  return {
    checkpoint_body: checkpointBody,
    checkpoint_signature: primarySignature.signature,
    note_format: 'raw_signed_note',
    signature_count: signatures.length,
    signatures,
    signed_note: normalizedSignedNote,
    ...(primarySignature.signer ? { signed_note_signer: primarySignature.signer } : {}),
    ...(primarySignature.key_hint ? { signed_note_key_hint: primarySignature.key_hint } : {}),
  };
}

function buildNormalizedCheckpointSignature(
  signature: string,
): import('../ports/registry-service.js').RegistryTransparencyNoteSignature {
  return {
    signature_index: 0,
    signature_role: 'checkpoint',
    signature,
  };
}

function parseSignedCheckpointSignatureLine(
  line: string,
  index: number,
): import('../ports/registry-service.js').RegistryTransparencyNoteSignature | null {
  const match = /^(?:—|-)\s+(.+?)\s+([A-Za-z0-9+/=]+)$/u.exec(line);
  if (!match) return null;
  const signer = match[1]?.trim();
  const blob = match[2];
  if (!blob) return null;
  let decoded: Buffer;
  try {
    decoded = Buffer.from(blob, 'base64');
  } catch {
    return null;
  }
  if (decoded.length <= 4) return null;
  return {
    signature_index: index,
    signature_role: index === 0 ? 'checkpoint' : 'cosignature',
    signature: `base64:${decoded.subarray(4).toString('base64')}`,
    ...(signer ? { signer } : {}),
    key_hint: `base64:${decoded.subarray(0, 4).toString('base64')}`,
    raw_signature_line: line,
  };
}

function parseTransparencyNoteFormat(value: unknown): 'raw_signed_note' | 'normalized_checkpoint' | undefined {
  return value === 'raw_signed_note' || value === 'normalized_checkpoint' ? value : undefined;
}

function normalizeSignedNoteLineEndings(value: string) {
  return value.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
}

function parseTransparencyParseStrategy(value: unknown): 'signed_note' | 'checkpoint_body_signature' | undefined {
  return value === 'signed_note' || value === 'checkpoint_body_signature' ? value : undefined;
}

function parseObservationPartyType(value: unknown): 'log' | 'witness' | 'distributor' | 'peer' | undefined {
  return value === 'log' || value === 'witness' || value === 'distributor' || value === 'peer' ? value : undefined;
}

function buildCheckpointPayloadProvenance(input: {
  checkpoint_body: string;
  checkpoint_signature: string;
  signed_note: string | undefined;
  note_format: 'raw_signed_note' | 'normalized_checkpoint' | undefined;
}) {
  const noteFormat = input.note_format ?? (input.signed_note ? 'raw_signed_note' : 'normalized_checkpoint');
  if (noteFormat === 'raw_signed_note' && input.signed_note) {
    return {
      note_format: 'raw_signed_note' as const,
      parse_strategy: 'signed_note' as const,
      payload_sha256: sha256Hex(Buffer.from(input.signed_note, 'utf8')),
    };
  }
  return {
    note_format: 'normalized_checkpoint' as const,
    parse_strategy: 'checkpoint_body_signature' as const,
    payload_sha256: sha256Hex(
      Buffer.from(
        canonicalJsonString({
          checkpoint_body: input.checkpoint_body,
          checkpoint_signature: input.checkpoint_signature,
        }),
        'utf8',
      ),
    ),
  };
}

function buildTransparencyGossipEventRecord(
  node: { urn: string; properties: Record<string, unknown> },
  checkpoint: import('../ports/registry-service.js').RegistryTransparencyCheckpointDetails | null,
): import('../ports/registry-service.js').RegistryTransparencyGossipEvent | null {
  const checkpointArtifactUrn = stringOrUndefined(node.properties['checkpoint_artifact_urn']);
  const fromWitnessId = stringOrUndefined(node.properties['from_witness_id']);
  const toWitnessId = stringOrUndefined(node.properties['to_witness_id']);
  const occurredAt = stringOrUndefined(node.properties['occurred_at']);
  const eventType = stringOrUndefined(node.properties['event_type']);
  if (!checkpointArtifactUrn || !fromWitnessId || !toWitnessId || !occurredAt || eventType !== 'checkpoint_gossip') {
    return null;
  }
  const fallbackPayloadProvenance = checkpoint
    ? buildCheckpointPayloadProvenance({
        checkpoint_body: checkpoint.checkpoint_body,
        checkpoint_signature: checkpoint.checkpoint_signature,
        signed_note: checkpoint.signed_note,
        note_format: checkpoint.note_format,
      })
    : null;
  const noteFormat = parseTransparencyNoteFormat(node.properties['note_format']) ?? fallbackPayloadProvenance?.note_format;
  const parseStrategy =
    parseTransparencyParseStrategy(node.properties['parse_strategy']) ?? fallbackPayloadProvenance?.parse_strategy;
  const payloadSha256 = stringOrUndefined(node.properties['payload_sha256']) ?? fallbackPayloadProvenance?.payload_sha256;
  const sourceChannel = stringOrUndefined(node.properties['source_channel']);
  const relayedById = stringOrUndefined(node.properties['relayed_by_id']);
  const relayedFromEventUrn = stringOrUndefined(node.properties['relayed_from_event_urn']);
  const relayHopCount = numberOrUndefined(node.properties['relay_hop_count']);
  const sourceCheckpointOccurredAt =
    stringOrUndefined(node.properties['source_checkpoint_occurred_at']) ?? checkpoint?.occurred_at;
  return {
    gossip_event_urn: node.urn,
    log_id: String(node.properties['log_id'] ?? ''),
    from_witness_id: fromWitnessId,
    to_witness_id: toWitnessId,
    checkpoint_artifact_urn: checkpointArtifactUrn,
    occurred_at: occurredAt,
    event_type: 'checkpoint_gossip',
    ...(noteFormat ? { note_format: noteFormat } : {}),
    ...(parseStrategy ? { parse_strategy: parseStrategy } : {}),
    ...(payloadSha256 ? { payload_sha256: payloadSha256 } : {}),
    ...(sourceChannel ? { source_channel: sourceChannel } : {}),
    ...(relayedById ? { relayed_by_id: relayedById } : {}),
    ...(relayedFromEventUrn ? { relayed_from_event_urn: relayedFromEventUrn } : {}),
    ...(typeof relayHopCount === 'number' ? { relay_hop_count: relayHopCount } : {}),
    ...(sourceCheckpointOccurredAt ? { source_checkpoint_occurred_at: sourceCheckpointOccurredAt } : {}),
  };
}

function parseTransparencyNoteSignatures(
  value: unknown,
): import('../ports/registry-service.js').RegistryTransparencyNoteSignature[] | undefined {
  if (typeof value !== 'string' || value.trim().length === 0) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    return undefined;
  }
  if (!Array.isArray(parsed)) return undefined;
  const signatures = parsed
    .map((entry) => {
      if (!entry || typeof entry !== 'object') return null;
      const signatureIndex = numberOrUndefined((entry as Record<string, unknown>)['signature_index']);
      const signatureRole = (entry as Record<string, unknown>)['signature_role'];
      const signature = stringOrUndefined((entry as Record<string, unknown>)['signature']);
      if (
        typeof signatureIndex !== 'number' ||
        (signatureRole !== 'checkpoint' && signatureRole !== 'cosignature') ||
        !signature
      ) {
        return null;
      }
      const verificationRaw = (entry as Record<string, unknown>)['verification'];
      let verification: import('../ports/registry-service.js').RegistryTransparencyNoteSignature['verification'];
      if (verificationRaw && typeof verificationRaw === 'object' && !Array.isArray(verificationRaw)) {
        const status = (verificationRaw as Record<string, unknown>)['status'];
        const witnessId = stringOrUndefined((verificationRaw as Record<string, unknown>)['witness_id']);
        if (status === 'verified' || status === 'unmatched' || status === 'invalid' || status === 'ambiguous') {
          verification = { status, ...(witnessId ? { witness_id: witnessId } : {}) };
        }
      }
      return {
        signature_index: signatureIndex,
        signature_role: signatureRole,
        signature,
        ...(verification ? { verification } : {}),
        ...(stringOrUndefined((entry as Record<string, unknown>)['signer'])
          ? { signer: stringOrUndefined((entry as Record<string, unknown>)['signer']) }
          : {}),
        ...(stringOrUndefined((entry as Record<string, unknown>)['key_hint'])
          ? { key_hint: stringOrUndefined((entry as Record<string, unknown>)['key_hint']) }
          : {}),
        ...(stringOrUndefined((entry as Record<string, unknown>)['raw_signature_line'])
          ? { raw_signature_line: stringOrUndefined((entry as Record<string, unknown>)['raw_signature_line']) }
          : {}),
      };
    })
    .filter(
      (
        entry,
      ): entry is import('../ports/registry-service.js').RegistryTransparencyNoteSignature => entry !== null,
    );
  return signatures.length > 0 ? signatures : undefined;
}

type TransparencyCheckpointEvidence = {
  artifact_urn: string;
  root_hash: string;
  tree_size: number;
  occurred_at: string;
  source_type: 'log' | 'witness' | 'distributor' | 'peer';
  source_id: string;
  append_only_verified?: boolean;
  witness_quorum_satisfied?: boolean;
  valid_witness_attestation_count?: number;
  witness_quorum_required?: number;
};

function buildTransparencyDisagreements(input: {
  log_id: string;
  observations: import('../ports/registry-service.js').RegistryTransparencyCheckpointObservation[];
  checkpoints: import('../ports/registry-service.js').RegistryTransparencyCheckpointDetails[];
}) {
  const out: import('../ports/registry-service.js').RegistryTransparencyCheckpointDisagreement[] = [];
  const evidence: TransparencyCheckpointEvidence[] = [
    ...input.checkpoints.map((checkpoint) => ({
      artifact_urn: checkpoint.checkpoint_artifact_urn,
      root_hash: checkpoint.root_hash,
      tree_size: checkpoint.tree_size,
      occurred_at: checkpoint.occurred_at ?? nowIso(),
      source_type: 'log' as const,
      source_id: input.log_id,
      ...(typeof checkpoint.append_only_verified === 'boolean'
        ? { append_only_verified: checkpoint.append_only_verified }
        : {}),
      ...(typeof checkpoint.witness_quorum_satisfied === 'boolean'
        ? { witness_quorum_satisfied: checkpoint.witness_quorum_satisfied }
        : {}),
      ...(typeof checkpoint.valid_witness_attestation_count === 'number'
        ? { valid_witness_attestation_count: checkpoint.valid_witness_attestation_count }
        : {}),
      ...(typeof checkpoint.witness_quorum_required === 'number'
        ? { witness_quorum_required: checkpoint.witness_quorum_required }
        : {}),
    })),
    ...input.observations.map((observation) => ({
      artifact_urn: observation.checkpoint_artifact_urn,
      root_hash: observation.root_hash,
      tree_size: observation.tree_size,
      occurred_at: observation.observed_at,
      source_type: observation.observed_from_type,
      source_id: observation.observed_from_id,
    })),
  ];

  const evidenceByTreeSize = new Map<number, TransparencyCheckpointEvidence[]>();
  for (const value of evidence) {
    const bucket = evidenceByTreeSize.get(value.tree_size);
    if (bucket) bucket.push(value);
    else evidenceByTreeSize.set(value.tree_size, [value]);
  }

  for (const [treeSize, values] of evidenceByTreeSize.entries()) {
    const rootHashes = new Map<string, TransparencyCheckpointEvidence>();
    for (const value of values) {
      if (!rootHashes.has(value.root_hash)) {
        rootHashes.set(value.root_hash, value);
      }
    }
    if (rootHashes.size > 1) {
      const roots = [...rootHashes.values()];
      for (let index = 1; index < roots.length; index += 1) {
        const left = roots[0];
        const right = roots[index];
        if (!left || !right) continue;
        out.push({
          disagreement_id: `same-size-different-root:${input.log_id}:${treeSize}:${index}`,
          log_id: input.log_id,
          kind: 'same_size_different_root',
          left_checkpoint_artifact_urn: left.artifact_urn,
          right_checkpoint_artifact_urn: right.artifact_urn,
          reason: `Observed checkpoints at tree size ${treeSize} have different roots.`,
          occurred_at: latestOccurredAt([left, right]),
          tree_size: treeSize,
          source_ids: uniqueSourceIds([left, right]),
        });
      }
    }

    const witnessEvidence = values.filter((value) => value.source_type === 'witness');
    const witnessEvidenceById = new Map<string, TransparencyCheckpointEvidence[]>();
    for (const value of witnessEvidence) {
      const bucket = witnessEvidenceById.get(value.source_id);
      if (bucket) bucket.push(value);
      else witnessEvidenceById.set(value.source_id, [value]);
    }
    for (const [witnessId, witnessValues] of witnessEvidenceById.entries()) {
      const witnessRoots = new Map<string, TransparencyCheckpointEvidence>();
      for (const value of witnessValues) {
        if (!witnessRoots.has(value.root_hash)) {
          witnessRoots.set(value.root_hash, value);
        }
      }
      if (witnessRoots.size > 1) {
        const roots = [...witnessRoots.values()];
        for (let index = 1; index < roots.length; index += 1) {
          const left = roots[0];
          const right = roots[index];
          if (!left || !right) continue;
          out.push({
            disagreement_id: `witness-equivocation:${input.log_id}:${treeSize}:${witnessId}:${index}`,
            log_id: input.log_id,
            kind: 'witness_equivocation',
            left_checkpoint_artifact_urn: left.artifact_urn,
            right_checkpoint_artifact_urn: right.artifact_urn,
            reason: `Witness ${witnessId} presented different roots at tree size ${treeSize} across time.`,
            occurred_at: latestOccurredAt([left, right]),
            tree_size: treeSize,
            source_ids: [witnessId],
          });
        }
      }
    }

    const witnessRoots = new Map<string, TransparencyCheckpointEvidence>();
    for (const value of witnessEvidence) {
      const existing = witnessRoots.get(value.root_hash);
      if (!existing || existing.source_id === value.source_id) {
        witnessRoots.set(value.root_hash, value);
      }
    }
    if (witnessRoots.size > 1) {
      const roots = [...witnessRoots.values()];
      const distinctWitnesses = new Set(roots.map((value) => value.source_id));
      if (distinctWitnesses.size > 1) {
        for (let index = 1; index < roots.length; index += 1) {
          const left = roots[0];
          const right = roots[index];
          if (!left || !right || left.source_id === right.source_id) continue;
          out.push({
            disagreement_id: `witness-disagreement:${input.log_id}:${treeSize}:${left.source_id}:${right.source_id}`,
            log_id: input.log_id,
            kind: 'witness_disagreement',
            left_checkpoint_artifact_urn: left.artifact_urn,
            right_checkpoint_artifact_urn: right.artifact_urn,
            reason: `Witnesses ${left.source_id} and ${right.source_id} reported different roots at tree size ${treeSize}.`,
            occurred_at: latestOccurredAt([left, right]),
            tree_size: treeSize,
            source_ids: uniqueSourceIds([left, right]),
          });
        }
      }
    }
  }

  const checkpoints = [...input.checkpoints].sort(
    (left, right) =>
      left.tree_size - right.tree_size || (left.occurred_at ?? '').localeCompare(right.occurred_at ?? ''),
  );
  for (let index = 1; index < checkpoints.length; index += 1) {
    const previous = checkpoints[index - 1];
    const current = checkpoints[index];
    if (!previous || !current) continue;
    if (current.tree_size > previous.tree_size && current.append_only_verified === false) {
      out.push({
        disagreement_id: `inconsistent-chain:${input.log_id}:${current.tree_size}`,
        log_id: input.log_id,
        kind: 'inconsistent_chain',
        left_checkpoint_artifact_urn: previous.checkpoint_artifact_urn,
        right_checkpoint_artifact_urn: current.checkpoint_artifact_urn,
        reason: `Checkpoint at tree size ${current.tree_size} failed append-only verification against prior history.`,
        tree_size: current.tree_size,
        source_ids: [input.log_id],
        ...(current.occurred_at ? { occurred_at: current.occurred_at } : {}),
      });
    }
    if (
      current.tree_size > previous.tree_size &&
      typeof previous.witness_quorum_satisfied === 'boolean' &&
      typeof current.witness_quorum_satisfied === 'boolean' &&
      typeof current.witness_quorum_required === 'number' &&
      current.witness_quorum_required > 0 &&
      previous.witness_quorum_satisfied !== current.witness_quorum_satisfied
    ) {
      out.push({
        disagreement_id: `quorum-drift:${input.log_id}:${current.tree_size}`,
        log_id: input.log_id,
        kind: 'quorum_drift',
        left_checkpoint_artifact_urn: previous.checkpoint_artifact_urn,
        right_checkpoint_artifact_urn: current.checkpoint_artifact_urn,
        reason: `Checkpoint quorum posture changed from ${previous.witness_quorum_satisfied ? 'met' : 'unmet'} to ${
          current.witness_quorum_satisfied ? 'met' : 'unmet'
        } at tree size ${current.tree_size} (${current.valid_witness_attestation_count ?? 0}/${current.witness_quorum_required} valid witness attestations).`,
        tree_size: current.tree_size,
        source_ids: [input.log_id],
        ...(current.occurred_at ? { occurred_at: current.occurred_at } : {}),
      });
    }
  }

  const evidenceBySource = new Map<string, TransparencyCheckpointEvidence[]>();
  for (const value of evidence.filter((entry) => entry.source_type !== 'log')) {
    const sourceKey = `${value.source_type}:${value.source_id}`;
    const bucket = evidenceBySource.get(sourceKey);
    if (bucket) bucket.push(value);
    else evidenceBySource.set(sourceKey, [value]);
  }
  for (const [sourceKey, values] of evidenceBySource.entries()) {
    const ordered = [...values].sort(
      (left, right) => left.occurred_at.localeCompare(right.occurred_at) || left.tree_size - right.tree_size,
    );
    for (let index = 1; index < ordered.length; index += 1) {
      const previous = ordered[index - 1];
      const current = ordered[index];
      if (!previous || !current) continue;
      if (current.tree_size < previous.tree_size) {
        out.push({
          disagreement_id: `checkpoint-regression:${input.log_id}:${sourceKey}:${index}`,
          log_id: input.log_id,
          kind: 'checkpoint_regression',
          left_checkpoint_artifact_urn: previous.artifact_urn,
          right_checkpoint_artifact_urn: current.artifact_urn,
          reason: `${sourceKey} later presented tree size ${current.tree_size} after previously presenting ${previous.tree_size}.`,
          occurred_at: current.occurred_at,
          tree_size: current.tree_size,
          source_ids: [current.source_id],
        });
      }
    }
  }

  return out;
}

function buildTransparencyObservationForensics(input: {
  log_id: string;
  observations: import('../ports/registry-service.js').RegistryTransparencyCheckpointObservation[];
  checkpoints: import('../ports/registry-service.js').RegistryTransparencyCheckpointDetails[];
  disagreements: import('../ports/registry-service.js').RegistryTransparencyCheckpointDisagreement[];
}) {
  type Evidence = {
    artifact_urn: string;
    root_hash: string;
    tree_size: number;
    occurred_at: string;
    source_type: import('../ports/registry-service.js').RegistryTransparencyObservationSourceType;
    source_id: string;
  };
  const evidence: Evidence[] = [
    ...input.checkpoints.map((checkpoint) => ({
      artifact_urn: checkpoint.checkpoint_artifact_urn,
      root_hash: checkpoint.root_hash,
      tree_size: checkpoint.tree_size,
      occurred_at: checkpoint.occurred_at ?? '',
      source_type: 'log' as const,
      source_id: input.log_id,
    })),
    ...input.observations.map((observation) => ({
      artifact_urn: observation.checkpoint_artifact_urn,
      root_hash: observation.root_hash,
      tree_size: observation.tree_size,
      occurred_at: observation.observed_at,
      source_type: observation.observed_from_type,
      source_id: observation.observed_from_id,
    })),
  ];
  const sourceKeyOf = (value: { source_type: string; source_id: string }) =>
    `${value.source_type}:${value.source_id}`;
  const evidenceByTreeSize = new Map<number, Evidence[]>();
  for (const value of evidence) {
    const bucket = evidenceByTreeSize.get(value.tree_size);
    if (bucket) bucket.push(value);
    else evidenceByTreeSize.set(value.tree_size, [value]);
  }
  const conflictingTreeSizes = new Set<number>();
  const conflictingSources = new Set<string>();
  const conflictSizesBySource = new Map<string, Set<number>>();
  const equivocatingSources = new Set<string>();
  const witnessEquivocationIds = new Set<string>();
  for (const [treeSize, values] of evidenceByTreeSize.entries()) {
    const distinctRoots = new Set(values.map((value) => value.root_hash));
    if (distinctRoots.size <= 1) continue;
    conflictingTreeSizes.add(treeSize);
    const rootsBySource = new Map<string, Set<string>>();
    for (const value of values) {
      const sourceKey = sourceKeyOf(value);
      const roots = rootsBySource.get(sourceKey) ?? new Set<string>();
      roots.add(value.root_hash);
      rootsBySource.set(sourceKey, roots);
    }
    for (const [sourceKey, roots] of rootsBySource.entries()) {
      const otherRoots = new Set(
        values
          .filter((value) => sourceKeyOf(value) !== sourceKey)
          .map((value) => value.root_hash),
      );
      const sourceConflicts =
        roots.size > 1 ||
        [...roots].some((root) => [...otherRoots].some((otherRoot) => otherRoot !== root));
      if (sourceConflicts) {
        conflictingSources.add(sourceKey);
        const sizes = conflictSizesBySource.get(sourceKey) ?? new Set<number>();
        sizes.add(treeSize);
        conflictSizesBySource.set(sourceKey, sizes);
      }
      if (roots.size > 1) {
        equivocatingSources.add(sourceKey);
        if (sourceKey.startsWith('witness:')) {
          witnessEquivocationIds.add(sourceKey.slice('witness:'.length));
        }
      }
    }
  }

  const observationGroups = new Map<
    string,
    import('../ports/registry-service.js').RegistryTransparencyCheckpointObservation[]
  >();
  for (const observation of input.observations) {
    const sourceKey = `${observation.observed_from_type}:${observation.observed_from_id}`;
    const group = observationGroups.get(sourceKey);
    if (group) group.push(observation);
    else observationGroups.set(sourceKey, [observation]);
  }
  const regressingSources = new Set<string>();
  const observationProvenance = [...observationGroups.entries()]
    .map(([sourceKey, group]) => {
      const first = group[0]!;
      const orderedByTime = [...group].sort(
        (left, right) =>
          left.observed_at.localeCompare(right.observed_at) ||
          left.tree_size - right.tree_size ||
          left.observation_artifact_urn.localeCompare(right.observation_artifact_urn),
      );
      const latest = orderedByTime[orderedByTime.length - 1]!;
      const treeSizes = [...new Set(group.map((observation) => observation.tree_size))].sort(
        (left, right) => left - right,
      );
      const regressionDetected =
        first.observed_from_type !== 'log' &&
        orderedByTime.some(
          (entry, index) =>
            index > 0 && entry.tree_size < orderedByTime[index - 1]!.tree_size,
        );
      if (regressionDetected) regressingSources.add(sourceKey);
      const maxRelayHopCount = group.reduce<number | undefined>((max, observation) => {
        if (typeof observation.relay_hop_count !== 'number') return max;
        return max === undefined || observation.relay_hop_count > max
          ? observation.relay_hop_count
          : max;
      }, undefined);
      return {
        source_key: sourceKey,
        observed_from_type: first.observed_from_type,
        observed_from_id: first.observed_from_id,
        observations: group.length,
        distinct_roots: new Set(group.map((observation) => observation.root_hash)).size,
        tree_sizes: treeSizes,
        min_tree_size: treeSizes[0]!,
        max_tree_size: treeSizes[treeSizes.length - 1]!,
        latest_tree_size: latest.tree_size,
        latest_root_hash: latest.root_hash,
        latest_observed_at: latest.observed_at,
        latest_observation_artifact_urn: latest.observation_artifact_urn,
        source_channels: [
          ...new Set(
            group
              .map((observation) => observation.source_channel)
              .filter((value): value is string => Boolean(value)),
          ),
        ].sort(),
        observer_ids: [
          ...new Set(
            group
              .map((observation) => observation.observer_id)
              .filter((value): value is string => Boolean(value)),
          ),
        ].sort(),
        observer_types: [
          ...new Set(
            group
              .map((observation) => observation.observer_type)
              .filter((value): value is string => Boolean(value)),
          ),
        ].sort(),
        ...(maxRelayHopCount !== undefined ? { max_relay_hop_count: maxRelayHopCount } : {}),
        conflicting_tree_sizes: [...(conflictSizesBySource.get(sourceKey) ?? [])].sort(
          (left, right) => left - right,
        ),
        equivocation_detected: equivocatingSources.has(sourceKey),
        regression_detected: regressionDetected,
      };
    })
    .sort((left, right) => left.source_key.localeCompare(right.source_key));

  const evidenceSourceKeys = new Set(evidence.map((value) => sourceKeyOf(value)));
  const distinctRoots = new Set(evidence.map((value) => value.root_hash));
  const sortedConflictingTreeSizes = [...conflictingTreeSizes].sort((left, right) => left - right);
  const sortedConflictingSources = [...conflictingSources].sort();
  const sortedEquivocatingSources = [...equivocatingSources].sort();
  const sortedRegressingSources = [...regressingSources].sort();
  const sortedWitnessEquivocationIds = [...witnessEquivocationIds].sort();
  const disagreementKinds = [
    ...new Set(input.disagreements.map((disagreement) => disagreement.kind)),
  ].sort();
  const status =
    evidence.length === 0
      ? ('no_evidence' as const)
      : sortedConflictingTreeSizes.length > 0
        ? ('conflicting_roots' as const)
        : sortedRegressingSources.length > 0
          ? ('source_regression' as const)
          : disagreementKinds.length > 0
            ? ('disagreement_detected' as const)
            : ('consistent' as const);
  return {
    observation_provenance: observationProvenance,
    split_view: {
      status,
      checkpoints: input.checkpoints.length,
      observations: input.observations.length,
      evidence_sources: evidenceSourceKeys.size,
      observation_sources: observationGroups.size,
      distinct_roots: distinctRoots.size,
      conflicting_tree_sizes: sortedConflictingTreeSizes,
      conflicting_sources: sortedConflictingSources,
      equivocating_sources: sortedEquivocatingSources,
      regressing_sources: sortedRegressingSources,
      witness_equivocation_ids: sortedWitnessEquivocationIds,
      disagreement_kinds: disagreementKinds,
    },
  };
}

function latestOccurredAt(values: Array<{ occurred_at: string }>) {
  return [...values].sort((left, right) => right.occurred_at.localeCompare(left.occurred_at))[0]?.occurred_at ?? nowIso();
}

function uniqueSourceIds(values: Array<{ source_id: string }>) {
  return [...new Set(values.map((value) => value.source_id))];
}

function dedupeTransparencyDisagreements(
  values: import('../ports/registry-service.js').RegistryTransparencyCheckpointDisagreement[],
) {
  const byId = new Map<string, import('../ports/registry-service.js').RegistryTransparencyCheckpointDisagreement>();
  for (const value of values) {
    byId.set(value.disagreement_id, value);
  }
  return [...byId.values()];
}

function isWithinTrustWindow(properties: Record<string, unknown>, nowIsoValue: string) {
  const validFrom = stringOrUndefined(properties['valid_from']);
  const validTo = stringOrUndefined(properties['valid_to']);
  if (validFrom && nowIsoValue < validFrom) return false;
  if (validTo && nowIsoValue >= validTo) return false;
  return true;
}

// Rotation-policy precondition: the declared algorithm label must match the
// actual key material (the same binding the verifiers enforce at check time).
function publicKeyAlgorithmMatchesPem(algorithm: string, pem: string): boolean {
  let key: ReturnType<typeof createPublicKey>;
  try {
    key = createPublicKey(pem);
  } catch {
    return false;
  }
  return keyMatchesAlgorithm(key, algorithm);
}

function numberOrUndefined(value: unknown) {
  return typeof value === 'number' ? value : undefined;
}

function booleanOrUndefined(value: unknown) {
  return typeof value === 'boolean' ? value : undefined;
}

function nowIso() {
  return new Date().toISOString();
}
