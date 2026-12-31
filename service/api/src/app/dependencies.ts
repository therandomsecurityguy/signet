import { readFileSync } from 'node:fs';
import * as path from 'node:path';

import { FanoutAuditPublisher } from '../infrastructure/audit/fanout-audit-publisher.js';
import { LogAuditPublisher } from '../infrastructure/audit/log-audit-publisher.js';
import { SqliteAuditPublisher } from '../infrastructure/audit/sqlite-audit-publisher.js';
import { SqliteApiKeyStore } from '../infrastructure/auth/sqlite-api-key-store.js';
import { buildLogger } from '../infrastructure/logging/pino.js';
import { buildRegistryCore } from '../../../registry/application/build-registry-core.js';
import { GraphWriteGate } from '../../../registry/application/services/graph-write-gate.js';
import { parseGcReclamationApprovalPolicies } from '../../../registry/application/time-aware/gc-reclamation-approval-policy.js';
import { parseTufBootstrapRoots } from '../../../registry/application/services/tuf-metadata-service.js';
import {
  HttpTufSigner,
  normalizeTufSignerAllowedOrigins,
} from '../../../registry/application/services/tuf-http-signer.js';
import { createD1RestClient } from '../../../registry/domain/signet/db/graph/freeform/registry/d1-rest-client.js';
import type { D1ClientLike } from '../../../registry/domain/signet/db/graph/freeform/registry/d1-client.js';
import type { ArtifactStore } from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import type { RateLimitStore } from './middleware/rate-limit-store.js';
import { buildTimeAwareCore } from '../../../registry/application/time-aware/build-time-aware-core.js';
import { FsCasArtifactStore } from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import type { Env } from '../infrastructure/config/env.js';
import { createDbProvider } from '../infrastructure/persistence/db-provider.js';
import { SqlGraphWriteLease } from '../infrastructure/persistence/sql-graph-write-lease.js';
import { buildGraphStore } from '../infrastructure/registry/graph-backend-factory.js';
import { GraphAgentRegistry } from '../infrastructure/registry/graph-agent-registry.js';
import { GraphRegistrySearch } from '../infrastructure/registry/graph-registry-search.js';
import { GraphRegistryTags } from '../infrastructure/registry/graph-registry-tags.js';
import { GraphSkillRegistry } from '../infrastructure/registry/graph-skill-registry.js';
import { CreateAgentUseCase } from '../application/usecases/create-agent.js';
import { ApiKeyUseCase } from '../application/usecases/api-keys.js';
import { AgentLifecycleUseCase } from '../application/usecases/agent-lifecycle.js';
import { CompileUseCase, DeFactoTermsUseCase } from '../application/usecases/compile.js';
import { ReviewsUseCase } from '../application/usecases/reviews.js';
import { TaskUseCase } from '../application/usecases/tasks.js';
import { RevalidationUseCase } from '../application/usecases/revalidation.js';
import { AttentionUseCase } from '../application/usecases/attention.js';
import { UsageFeedbackUseCase } from '../application/usecases/usage-feedback.js';
import { GovernanceLogUseCase } from '../application/usecases/governance-log.js';
import { OntologyPackageUseCase } from '../application/usecases/ontology-packages.js';
import { PolicyPackageUseCase } from '../application/usecases/policy-packages.js';
import { AgentPublicationUseCase } from '../application/usecases/agent-publication.js';
import { CreatePublicKeyUseCase } from '../application/usecases/create-public-key.js';
import { CreateTransparencyLogUseCase } from '../application/usecases/create-transparency-log.js';
import { CreateTransparencyObservationUseCase } from '../application/usecases/create-transparency-observation.js';
import { CreateTransparencyGossipEventUseCase } from '../application/usecases/create-transparency-gossip-event.js';
import { CreateTransparencyWitnessUseCase } from '../application/usecases/create-transparency-witness.js';
import { RevokeTransparencyLogUseCase } from '../application/usecases/revoke-transparency-log.js';
import { RevokeTransparencyWitnessUseCase } from '../application/usecases/revoke-transparency-witness.js';
import { CreateTransparencyCheckpointUseCase } from '../application/usecases/create-transparency-checkpoint.js';
import {
  CreateGossipPeerAnnouncementUseCase,
  ListGossipPeerAnnouncementsUseCase,
} from '../application/usecases/gossip-peer-announcements.js';
import {
  CreateTransparencyWitnessPolicyUseCase,
  GetTransparencyWitnessPolicyUseCase,
} from '../application/usecases/witness-policy.js';
import { GetAgentUseCase } from '../application/usecases/get-agent.js';
import { GetPublicKeyUseCase } from '../application/usecases/get-public-key.js';
import { GetTransparencyLogUseCase } from '../application/usecases/get-transparency-log.js';
import { GetTransparencyWitnessCoverageUseCase } from '../application/usecases/get-transparency-witness-coverage.js';
import { GetTransparencyLogTimelineUseCase } from '../application/usecases/get-transparency-log-timeline.js';
import { GetTransparencyLogVerificationUseCase } from '../application/usecases/get-transparency-log-verification.js';
import { ReconcilePublicationTransparencyUseCase } from '../application/usecases/reconcile-publication-transparency.js';
import { ListAgentsUseCase } from '../application/usecases/list-agents.js';
import { ListPublicKeysUseCase } from '../application/usecases/list-public-keys.js';
import { ListTransparencyLogsUseCase } from '../application/usecases/list-transparency-logs.js';
import { RevokePublicKeyUseCase } from '../application/usecases/revoke-public-key.js';
import { TrustRootPostureUseCase } from '../application/usecases/trust-root-posture.js';
import { CreateSkillUseCase } from '../application/usecases/create-skill.js';
import { GetSkillUseCase } from '../application/usecases/get-skill.js';
import { ListSkillsUseCase } from '../application/usecases/list-skills.js';
import { SearchRegistryUseCase } from '../application/usecases/search-registry.js';
import { SetTagsUseCase } from '../application/usecases/set-tags.js';
import { ReadGraphSubgraphUseCase } from '../application/usecases/read-graph-subgraph.js';
import { AdvisoriesUseCase } from '../application/usecases/advisories.js';
import { SkillLifecycleUseCase } from '../application/usecases/skill-lifecycle.js';
import { TimeAwareRegistryUseCase } from '../application/usecases/time-aware-registry.js';

export type AppDependencies = ReturnType<typeof buildAppDependencies>;

/**
 * Runtime overrides for the composition root. The Cloudflare Workers target
 * (platform/cloudflare) injects its DB-binding D1 client here; the Node
 * services pass nothing and keep the REST lane.
 */
export type AppDependencyOverrides = {
  /**
   * Injected D1 client — backs both the SQL provider and the D1 graph store,
   * replacing the REST lane (no D1_ACCOUNT_ID / D1_DATABASE_ID / D1_API_TOKEN
   * needed). See platform/cloudflare/adapters/d1-binding.ts.
   */
  d1_client?: D1ClientLike;
  /**
   * Injected CAS store — the Cloudflare Workers target passes its R2-backed
   * store here; the Node services build the configured fs/s3 backend.
   */
  artifact_store?: ArtifactStore;
  /**
   * Injected rate-limit store — the Cloudflare Workers target passes its
   * Durable Object-backed store here; the in-memory fallback still applies.
   */
  rate_limit_store?: RateLimitStore;
  /** Test seam for the signed webhook transport (production uses fetch). */
  webhook_fetch_impl?: typeof fetch;
  /** Test seam for the external TUF signer transport (production uses fetch). */
  tuf_signer_fetch_impl?: typeof fetch;
};

export function buildAppDependencies(env: Env, overrides: AppDependencyOverrides = {}) {
  const dbProvider = createDbProvider(env.DATABASE_URL, {
    sslRootCertPath: env.DATABASE_SSL_ROOT_CERT,
    ...(overrides.d1_client
      ? { d1_client: overrides.d1_client }
      : env.D1_API_TOKEN
        ? { d1_api_token: env.D1_API_TOKEN }
        : {}),
  });
  const baseLogger = buildLogger();
  // Rekor trust is all-or-nothing and only meaningful with the keyless trust
  // policy itself; half-configured trust would silently reject every
  // tlog-carrying bundle at runtime, so fail at boot instead.
  if (Boolean(env.KEYLESS_REKOR_PUBLIC_KEY) !== Boolean(env.KEYLESS_REKOR_LOG_ID)) {
    throw new Error('KEYLESS_REKOR_PUBLIC_KEY and KEYLESS_REKOR_LOG_ID must be configured together.');
  }
  // Access identity is all-or-nothing: half-configured trust would verify
  // against the wrong issuer/audience (or silently never authenticate).
  if (Boolean(env.ACCESS_TEAM_DOMAIN) !== Boolean(env.ACCESS_AUD)) {
    throw new Error('ACCESS_TEAM_DOMAIN and ACCESS_AUD must be configured together.');
  }
  if (
    (env.KEYLESS_REKOR_PUBLIC_KEY || env.KEYLESS_REKOR_LOG_ID) &&
    !(env.KEYLESS_TRUSTED_ROOTS && env.KEYLESS_ALLOWED_ISSUERS && env.KEYLESS_ALLOWED_SUBJECTS)
  ) {
    throw new Error(
      'Rekor trust requires the keyless trust policy (KEYLESS_TRUSTED_ROOTS, KEYLESS_ALLOWED_ISSUERS, KEYLESS_ALLOWED_SUBJECTS).',
    );
  }
  const d1Client =
    env.REGISTRY_GRAPH_BACKEND === 'd1'
      ? (overrides.d1_client ??
        (() => {
          if (!env.D1_ACCOUNT_ID || !env.D1_DATABASE_ID || !env.D1_API_TOKEN) {
            throw new Error(
              'D1_ACCOUNT_ID, D1_DATABASE_ID, and D1_API_TOKEN are required when REGISTRY_GRAPH_BACKEND=d1',
            );
          }
          return createD1RestClient({
            account_id: env.D1_ACCOUNT_ID,
            database_id: env.D1_DATABASE_ID,
            api_token: env.D1_API_TOKEN,
          });
        })())
      : undefined;
  const keylessTrustPolicy =
    env.KEYLESS_TRUSTED_ROOTS && env.KEYLESS_ALLOWED_ISSUERS && env.KEYLESS_ALLOWED_SUBJECTS
      ? {
          trusted_root_pems: env.KEYLESS_TRUSTED_ROOTS.split(',')
            .map((entry) => readFileSync(entry.trim(), 'utf8'))
            .filter((pem) => pem.includes('BEGIN CERTIFICATE')),
          allowed_issuers: env.KEYLESS_ALLOWED_ISSUERS.split(',')
            .map((value) => value.trim())
            .filter(Boolean),
          allowed_subject_patterns: env.KEYLESS_ALLOWED_SUBJECTS.split(',')
            .map((value) => value.trim())
            .filter(Boolean),
          ...(env.KEYLESS_REKOR_PUBLIC_KEY && env.KEYLESS_REKOR_LOG_ID
            ? {
                rekor_public_key_pem: readFileSync(env.KEYLESS_REKOR_PUBLIC_KEY, 'utf8'),
                rekor_log_id: env.KEYLESS_REKOR_LOG_ID,
              }
            : {}),
        }
      : undefined;
  const reclamationWriteGate = new GraphWriteGate(
    env.WRITE_GATE_LEASE_ENABLED
      ? {
          distributed_lease: new SqlGraphWriteLease(dbProvider),
          lease_key: env.WRITE_GATE_LEASE_KEY,
          lease_ttl_ms: env.WRITE_GATE_LEASE_TTL_MS,
          lease_acquire_timeout_ms: env.WRITE_GATE_LEASE_ACQUIRE_TIMEOUT_MS,
          lease_retry_ms: env.WRITE_GATE_LEASE_RETRY_MS,
        }
      : {},
  );
  const tufSigner = env.TUF_SIGNER_URL
    ? new HttpTufSigner({
        url: env.TUF_SIGNER_URL,
        allowed_origins: normalizeTufSignerAllowedOrigins(env.TUF_SIGNER_ALLOWED_ORIGINS),
        ...(env.TUF_SIGNER_TOKEN ? { token: env.TUF_SIGNER_TOKEN } : {}),
        timeout_ms: env.TUF_SIGNER_TIMEOUT_MS,
        max_attempts: env.TUF_SIGNER_MAX_ATTEMPTS,
        allow_http: env.TUF_SIGNER_ALLOW_HTTP,
        ...(overrides.tuf_signer_fetch_impl
          ? { fetch_impl: overrides.tuf_signer_fetch_impl }
          : {}),
      })
    : undefined;
  const registryCore = buildRegistryCore({
    graph_backend: env.REGISTRY_GRAPH_BACKEND,
    write_gate: reclamationWriteGate,
    de_facto_observations: {
      retention_days: env.DE_FACTO_OBSERVATION_RETENTION_DAYS,
      max_terms: env.DE_FACTO_OBSERVATION_MAX_TERMS,
      principal_daily_limit: env.DE_FACTO_OBSERVATION_PRINCIPAL_DAILY_LIMIT,
    },
    ...(d1Client ? { d1_client: d1Client } : {}),
    ...(overrides.artifact_store ? { artifact_store: overrides.artifact_store } : {}),
    ...(env.REGISTRY_GRAPH_STATE_FILE ? { graph_state_file: env.REGISTRY_GRAPH_STATE_FILE } : {}),
    ...(env.REGISTRY_SPARQL_QUERY_URL ? { sparql_query_url: env.REGISTRY_SPARQL_QUERY_URL } : {}),
    ...(env.REGISTRY_SPARQL_UPDATE_URL ? { sparql_update_url: env.REGISTRY_SPARQL_UPDATE_URL } : {}),
    ...(env.REGISTRY_SPARQL_USERNAME ? { sparql_username: env.REGISTRY_SPARQL_USERNAME } : {}),
    ...(env.REGISTRY_SPARQL_PASSWORD ? { sparql_password: env.REGISTRY_SPARQL_PASSWORD } : {}),
    artifact_backend: env.REGISTRY_ARTIFACT_BACKEND,
    artifact_integrity_mode: env.REGISTRY_ARTIFACT_INTEGRITY_MODE,
    ...(env.REGISTRY_ARTIFACT_BACKEND === 'fs'
      ? { objects_dir: path.resolve(env.REGISTRY_OBJECTS_DIR) }
      : {}),
    ...(env.REGISTRY_S3_BUCKET ? { s3_bucket: env.REGISTRY_S3_BUCKET } : {}),
    ...(env.REGISTRY_S3_PREFIX ? { s3_prefix: env.REGISTRY_S3_PREFIX } : {}),
    ...(env.REGISTRY_S3_REGION ? { s3_region: env.REGISTRY_S3_REGION } : {}),
    ...(env.REGISTRY_S3_ENDPOINT ? { s3_endpoint: env.REGISTRY_S3_ENDPOINT } : {}),
    ...(typeof env.REGISTRY_S3_FORCE_PATH_STYLE === 'boolean'
      ? { s3_force_path_style: env.REGISTRY_S3_FORCE_PATH_STYLE }
      : {}),
    ...(env.REGISTRY_S3_ACCESS_KEY_ID ? { s3_access_key_id: env.REGISTRY_S3_ACCESS_KEY_ID } : {}),
    ...(env.REGISTRY_S3_SECRET_ACCESS_KEY ? { s3_secret_access_key: env.REGISTRY_S3_SECRET_ACCESS_KEY } : {}),
    ...(env.REGISTRY_S3_SESSION_TOKEN ? { s3_session_token: env.REGISTRY_S3_SESSION_TOKEN } : {}),
    ...(env.TESSERA_SIDECAR_URL ? { transparency_append_url: env.TESSERA_SIDECAR_URL } : {}),
    ...(env.TESSERA_SIDECAR_AUTH_TOKEN ? { transparency_append_token: env.TESSERA_SIDECAR_AUTH_TOKEN } : {}),
    ...(env.SHACL_RUNTIME_URL ? { shacl_runtime_url: env.SHACL_RUNTIME_URL } : {}),
    ...(env.LLM_VALIDATOR_URL ? { llm_validator_url: env.LLM_VALIDATOR_URL } : {}),
    ...(env.LLM_VALIDATOR_MODEL ? { llm_validator_model: env.LLM_VALIDATOR_MODEL } : {}),
    ...(env.LLM_VALIDATOR_PROVIDER !== 'http' ? { llm_validator_provider: env.LLM_VALIDATOR_PROVIDER } : {}),
    ...(env.LLM_VALIDATOR_API_KEY ? { llm_validator_api_key: env.LLM_VALIDATOR_API_KEY } : {}),
    ...(env.LLM_VALIDATOR_JSON_MODE ? { llm_validator_json_mode: true } : {}),
    ...(env.SHACL_RUNTIME_TOKEN ? { shacl_runtime_token: env.SHACL_RUNTIME_TOKEN } : {}),
    ...(keylessTrustPolicy ? { keyless: keylessTrustPolicy } : {}),
    ...(env.TRANSPARENCY_APPEND_LOG_ID ? { transparency_append_log_id: env.TRANSPARENCY_APPEND_LOG_ID } : {}),
    ...(env.TESSERA_LOG_PUBLIC_KEY ? { tessera_log_public_key_pem: env.TESSERA_LOG_PUBLIC_KEY } : {}),
    ...(env.TESSERA_LOG_NOTE_VERIFIER ? { tessera_log_note_verifier: env.TESSERA_LOG_NOTE_VERIFIER } : {}),
    tuf: {
      enabled: env.TUF_ENABLED,
      bootstrap_root_sha256: parseTufBootstrapRoots(env.TUF_ROOT_BOOTSTRAP),
      require_pqc: env.TUF_REQUIRE_PQC,
      ...(tufSigner ? { signer: tufSigner } : {}),
      timestamp_renewal: {
        default_lifetime_seconds: env.TUF_TIMESTAMP_DEFAULT_LIFETIME_SECONDS,
        max_lifetime_seconds: env.TUF_TIMESTAMP_MAX_LIFETIME_SECONDS,
        expiring_within_seconds: env.TUF_TIMESTAMP_EXPIRING_WITHIN_SECONDS,
      },
    },
    webhooks: {
      enabled: env.WEBHOOKS_ENABLED,
      allowed_origins: (env.WEBHOOK_ALLOWED_ORIGINS ?? '')
        .split(',')
        .map((value) => value.trim())
        .filter(Boolean),
      signing_key_id: env.WEBHOOK_SIGNING_KEY_ID,
      ...(env.WEBHOOK_SIGNING_SECRET ? { signing_secret: env.WEBHOOK_SIGNING_SECRET } : {}),
      timeout_ms: env.WEBHOOK_TIMEOUT_MS,
      max_attempts: env.WEBHOOK_MAX_ATTEMPTS,
      retry_base_ms: env.WEBHOOK_RETRY_BASE_MS,
      retry_max_ms: env.WEBHOOK_RETRY_MAX_MS,
      batch_size: env.WEBHOOK_DRAIN_BATCH_SIZE,
      allow_http: env.WEBHOOK_ALLOW_HTTP,
    },
    // Tests inject a fake transport through buildRegistryCore; production
    // uses the runtime's standard fetch implementation.
    ...(overrides.webhook_fetch_impl ? { webhook_fetch_impl: overrides.webhook_fetch_impl } : {}),
  });
  const resolveReclamationApprovalPolicy = async (policyVersion: string) => {
    const policy = await registryCore.service.getPolicyPackage({
      policy_version: policyVersion,
    });
    if (!policy || policy.policy_version !== policyVersion || !policy.reclamation_approval) {
      return null;
    }
    return {
      policy_version: policy.policy_version,
      policy_sha256: policy.sha256,
      quorum: policy.reclamation_approval.quorum,
      require_signed_approvals:
        policy.reclamation_approval.require_signed_approvals,
      ...(policy.reclamation_approval.allowed_approver_key_refs
        ? {
            allowed_approver_key_refs: [
              ...policy.reclamation_approval.allowed_approver_key_refs,
            ],
          }
        : {}),
    };
  };
  const resolveReclamationApprovalKey = async (input: {
    key_ref: string;
    at: string;
    require_current: boolean;
  }) => {
    const trusted = await registryCore.service.getTrustedPublicKey({
      key_ref: input.key_ref,
    });
    if (!trusted) return null;
    const properties = trusted.public_key.properties;
    const status =
      typeof properties['trust_status'] === 'string'
        ? properties['trust_status']
        : '';
    const withinWindow = (when: string) => {
      const validFrom = properties['valid_from'];
      const validTo = properties['valid_to'];
      if (typeof validFrom === 'string' && when < validFrom) return false;
      if (typeof validTo === 'string' && when >= validTo) return false;
      return true;
    };
    const now = new Date().toISOString();
    if (input.require_current) {
      if (status !== 'trusted' || !withinWindow(now)) return null;
    } else if (status === 'trusted') {
      if (!withinWindow(now) && !withinWindow(input.at)) return null;
    } else if (status === 'superseded') {
      if (!withinWindow(input.at)) return null;
    } else {
      return null;
    }
    const algorithm =
      typeof properties['algorithm'] === 'string' ? properties['algorithm'] : '';
    const artifact = trusted.artifacts[0];
    if (!algorithm || !artifact) return null;
    const keyArtifact = await registryCore.service.getArtifact({
      artifact_urn: artifact.artifact_urn,
    });
    if (!keyArtifact || !keyArtifact.digest_verified) return null;
    return { algorithm, public_key_pem: keyArtifact.content };
  };
  const timeAwareCas = new FsCasArtifactStore(path.resolve(env.TIME_AWARE_OBJECTS_DIR));
  const timeAwareCore = buildTimeAwareCore({
    reclamation_approval_policies: parseGcReclamationApprovalPolicies(
      env.GC_RECLAMATION_APPROVAL_POLICIES,
    ),
    reclamation_approval_policy_resolver: resolveReclamationApprovalPolicy,
    reclamation_approval_key_resolver: resolveReclamationApprovalKey,
    ...(keylessTrustPolicy ? { keyless: keylessTrustPolicy } : {}),
    graph: buildGraphStore({
      backend: env.TIME_AWARE_GRAPH_BACKEND,
      ...(env.TIME_AWARE_GRAPH_STATE_FILE ? { state_file: env.TIME_AWARE_GRAPH_STATE_FILE } : {}),
      ...(env.TIME_AWARE_SPARQL_QUERY_URL ? { sparql_query_url: env.TIME_AWARE_SPARQL_QUERY_URL } : {}),
      ...(env.TIME_AWARE_SPARQL_UPDATE_URL ? { sparql_update_url: env.TIME_AWARE_SPARQL_UPDATE_URL } : {}),
      ...(env.TIME_AWARE_SPARQL_USERNAME ? { sparql_username: env.TIME_AWARE_SPARQL_USERNAME } : {}),
      ...(env.TIME_AWARE_SPARQL_PASSWORD ? { sparql_password: env.TIME_AWARE_SPARQL_PASSWORD } : {}),
    }),
    cas: timeAwareCas,
    additional_reclamation_graphs: [registryCore.graph],
    reclamation_write_gate: reclamationWriteGate,
  });
  const agentRegistry = new GraphAgentRegistry(registryCore.service);
  const skillRegistry = new GraphSkillRegistry(registryCore.service);
  const audit = new FanoutAuditPublisher([new LogAuditPublisher(baseLogger), new SqliteAuditPublisher(dbProvider)]);
  const apiKeys = new SqliteApiKeyStore(dbProvider, {
    ...(env.API_KEY_PEPPER ? { pepper: env.API_KEY_PEPPER } : {}),
    ...(env.API_KEY_PREVIOUS_PEPPER ? { previousPepper: env.API_KEY_PREVIOUS_PEPPER } : {}),
  });

  return {
    ready: dbProvider.ready,
    db: dbProvider,
    env,
    rateLimitStore: overrides.rate_limit_store,
    graph: registryCore.graph,
    registryCas: registryCore.cas,
    registryCore: registryCore.service,
    tuf: registryCore.tuf,
    tufClientState: registryCore.tufClientState,
    timeAwareCas: timeAwareCore.cas,
    timeAwareCore: timeAwareCore.service,
    agentRegistry,
    skillRegistry,
    audit,
    apiKeys,
    apiKeyManagement: new ApiKeyUseCase(apiKeys, env.API_KEY_DEFAULT_TTL_DAYS),
    listAgents: new ListAgentsUseCase(agentRegistry),
    getAgent: new GetAgentUseCase(agentRegistry),
    createAgent: new CreateAgentUseCase(agentRegistry),
    agentPublication: new AgentPublicationUseCase(registryCore.service),
    agentLifecycle: new AgentLifecycleUseCase(registryCore.service),
    policyPackages: new PolicyPackageUseCase(registryCore.service),
    ontologyPackages: new OntologyPackageUseCase(registryCore.service),
    governanceLog: new GovernanceLogUseCase(registryCore.service),
    compile: new CompileUseCase(registryCore.service),
    deFactoTerms: new DeFactoTermsUseCase(registryCore.service),
    reviews: new ReviewsUseCase(registryCore.service),
    revalidation: new RevalidationUseCase(registryCore.service),
    attention: new AttentionUseCase(registryCore.service, {
      auto_recertify_enabled: env.REVALIDATION_AUTO_RECERTIFY,
    }),
    usageFeedback: new UsageFeedbackUseCase(registryCore.service),
    tasks: new TaskUseCase(registryCore.service),
    listPublicKeys: new ListPublicKeysUseCase(registryCore.service),
    getPublicKey: new GetPublicKeyUseCase(registryCore.service),
    createPublicKey: new CreatePublicKeyUseCase(registryCore.service),
    revokePublicKey: new RevokePublicKeyUseCase(registryCore.service),
    trustRootPosture: new TrustRootPostureUseCase(registryCore.service),
    listTransparencyLogs: new ListTransparencyLogsUseCase(registryCore.service),
    getTransparencyLog: new GetTransparencyLogUseCase(registryCore.service),
    getTransparencyWitnessCoverage: new GetTransparencyWitnessCoverageUseCase(registryCore.service),
    createTransparencyLog: new CreateTransparencyLogUseCase(registryCore.service),
    revokeTransparencyLog: new RevokeTransparencyLogUseCase(registryCore.service),
    createTransparencyObservation: new CreateTransparencyObservationUseCase(registryCore.service),
    createTransparencyGossipEvent: new CreateTransparencyGossipEventUseCase(registryCore.service),
    createTransparencyWitness: new CreateTransparencyWitnessUseCase(registryCore.service),
    revokeTransparencyWitness: new RevokeTransparencyWitnessUseCase(registryCore.service),
    createTransparencyCheckpoint: new CreateTransparencyCheckpointUseCase(registryCore.service),
    createGossipPeerAnnouncement: new CreateGossipPeerAnnouncementUseCase(registryCore.service),
    listGossipPeerAnnouncements: new ListGossipPeerAnnouncementsUseCase(registryCore.service),
    createTransparencyWitnessPolicy: new CreateTransparencyWitnessPolicyUseCase(registryCore.service),
    getTransparencyWitnessPolicy: new GetTransparencyWitnessPolicyUseCase(registryCore.service),
    getTransparencyLogTimeline: new GetTransparencyLogTimelineUseCase(registryCore.service),
    getTransparencyLogVerification: new GetTransparencyLogVerificationUseCase(registryCore.service),
    reconcilePublicationTransparency: new ReconcilePublicationTransparencyUseCase(registryCore.service),
    listSkills: new ListSkillsUseCase(skillRegistry),
    getSkill: new GetSkillUseCase(skillRegistry),
    createSkill: new CreateSkillUseCase(skillRegistry),
    search: new SearchRegistryUseCase(new GraphRegistrySearch(registryCore.service)),
    setTags: new SetTagsUseCase(new GraphRegistryTags(registryCore.service)),
    readGraphSubgraph: new ReadGraphSubgraphUseCase(registryCore.service),
    skillLifecycle: new SkillLifecycleUseCase(registryCore.service),
    timeAwareRegistry: new TimeAwareRegistryUseCase(timeAwareCore.service),
    advisories: new AdvisoriesUseCase(registryCore.service),
  };
}
