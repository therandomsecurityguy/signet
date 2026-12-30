// Headless-browser interaction smoke for the knowledge-manager UI.
//
// Boots the real HTTP app in-process (registry API faked, no external
// services), drives it with Chromium, and asserts the behaviors that only
// exist in the browser: tab switching, copy-to-clipboard, client-side table
// filtering, graph canvas rendering, and the login card.
//
// Gated like the other e2e suites. Run with:
//   npx playwright install chromium   # once per machine
//   npm run test:interactions
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { readFile } from 'node:fs/promises';
import { serve, type ServerType } from '@hono/node-server';
import { chromium, type Browser, type Page } from 'playwright';

import { buildApp } from '../../src/server/app.js';
import type { Env } from '../../src/server/config/env.js';
import type {
  AgentDetails,
  RegistryApiClient,
  SkillDetails,
  SkillLifecycleOperationResult,
  SkillVersionDetails,
} from '../../src/server/clients/registry-api.js';
import type { SemanticTurkeyClient } from '../../src/server/clients/semantic-turkey.js';
import { InMemoryOperatorSessionStore } from '../../src/server/session-store.js';

const enabled = process.env['ENABLE_INTERACTION_E2E'] === '1';
const maybeDescribe = enabled ? describe : describe.skip;

const env: Env = {
  HOST: '127.0.0.1',
  PORT: 3200,
  LOG_LEVEL: 'silent',
  API_ORIGIN: 'http://api:3100',
  FUSEKI_URL: 'http://fuseki:3030',
  DATABASE_URL: 'file::memory:',
  AUTH_MODE: 'api_key',
  OKTA_MODE: 'mock',
  OKTA_REDIRECT_URI: 'http://localhost:3200/session/callback',
  OKTA_SCOPES: 'openid profile email',
  OKTA_ADMIN_GROUPS: 'app_signet_admin',
  SESSION_COOKIE_NAME: 'knowledge_manager_session',
  SESSION_TTL_MINUTES: 60,
};

// --- fixtures ---------------------------------------------------------------

const REGISTRY_AGENT_URN = 'urn:sg:agent:cursor:registry-agent';
const SECURITY_AGENT_URN = 'urn:sg:agent:cursor:signet-security-agent';
const TAME_LLAMA_URN = 'urn:sg:skill:skill:tame-llama';

const tameLlamaArtifact = {
  artifact_urn: 'urn:sg:artifact:sha256:e93e2e50aec0b1773c9f974c2d0dc4e8cb6c8d20ff3870b7c09729a18a74c6de',
  sha256: 'e93e2e50aec0b1773c9f974c2d0dc4e8cb6c8d20ff3870b7c09729a18a74c6de',
};

const tameLlamaVersion: SkillVersionDetails = {
  skill_version: {
    urn: 'urn:sg:skill-version:skill:tame-llama@v1',
    properties: {
      skill_key: 'skill:tame-llama',
      version: 1,
      lifecycle_status: 'published',
      active: true,
      certified: false,
      publisher: 'registry-operator',
      published_at: '2026-11-15T02:44:57.346Z',
    },
  },
  artifacts: [tameLlamaArtifact],
  upstream_versions: [],
  governance_artifacts: [
    {
      role: 'validation_report',
      artifact_urn: `urn:sg:artifact:sha256:${'e'.repeat(64)}`,
      sha256: 'e'.repeat(64),
    },
  ],
};

const tameLlamaDetails: SkillDetails = {
  skill: {
    urn: TAME_LLAMA_URN,
    properties: {
      skill_key: 'skill:tame-llama',
      display_name: 'Tame A Llama',
      description: 'A playful skill used to prove MCP discovery and load.',
      source_path: 'client/registry-cli/examples/demo/skills/tame-llama.md',
    },
  },
  artifacts: [tameLlamaArtifact],
};

const registryAgentDetails: AgentDetails = {
  agent: {
    urn: REGISTRY_AGENT_URN,
    properties: {
      agent_key: 'cursor:registry-agent',
      harness_name: 'cursor',
      display_name: 'Registry Demo Agent',
    },
  },
  active_version: {
    agent_version: {
      urn: 'urn:sg:agent-version:cursor:registry-agent@v1',
      properties: { version: 1, lifecycle_status: 'published', publisher: 'registry-operator' },
    },
    skills: [{ skill_urn: TAME_LLAMA_URN, skill_key: 'skill:tame-llama' }],
    artifacts: [],
    harnesses: [],
  },
  skills: [{ skill_urn: TAME_LLAMA_URN, skill_key: 'skill:tame-llama' }],
  artifacts: [],
  harnesses: [{ harness_urn: 'urn:sg:harness:cursor', harness_name: 'cursor' }],
};

const securityAgentDetails: AgentDetails = {
  agent: {
    urn: SECURITY_AGENT_URN,
    properties: {
      agent_key: 'cursor:signet-security-agent',
      harness_name: 'cursor',
      display_name: 'Signet Security Agent',
    },
  },
  active_version: {
    agent_version: {
      urn: 'urn:sg:agent-version:cursor:signet-security-agent@v1',
      properties: { version: 1, lifecycle_status: 'published', publisher: 'registry-operator' },
    },
    skills: [],
    artifacts: [],
    harnesses: [],
  },
  skills: [],
  artifacts: [],
  harnesses: [],
};

function makeRegistryApiClient(): RegistryApiClient {
  return {
    health: async () => ({ ok: true }),
    getSession: async (apiToken) => ({
      auth: { mode: apiToken.startsWith('agk_') ? 'api_key' : 'dual', okta_mode: 'mock' },
      principal: {
        type: 'api_key',
        id: 'api-key-principal',
        auth_method: 'api_key',
        scopes: ['registry.write'],
        groups: [],
      },
    }),
    getGraphSubgraph: async (rootUrn, depth) => ({
      root_urn: rootUrn,
      depth,
      nodes: [
        {
          id: REGISTRY_AGENT_URN,
          urn: REGISTRY_AGENT_URN,
          entity_type: 'AGENT',
          label: 'Registry Demo Agent',
          properties: {
            agent_key: 'cursor:registry-agent',
            source_path: 'client/registry-cli/examples/signet-demo/agents/signet-demo-agent.md',
          },
        },
        {
          id: TAME_LLAMA_URN,
          urn: TAME_LLAMA_URN,
          entity_type: 'SKILL',
          label: 'Tame A Llama',
          properties: { skill_key: 'skill:tame-llama' },
        },
      ],
      edges: [
        {
          id: `${REGISTRY_AGENT_URN}|sg:usesSkill|${TAME_LLAMA_URN}`,
          from_urn: REGISTRY_AGENT_URN,
          to_urn: TAME_LLAMA_URN,
          predicate: 'sg:usesSkill',
          label: 'sg:usesSkill',
        },
      ],
    }),
    listAgents: async () => ({
      agents: [
        {
          agent_urn: REGISTRY_AGENT_URN,
          agent_key: 'cursor:registry-agent',
          harness_name: 'cursor',
          display_name: 'Registry Demo Agent',
          tags: ['platform'],
          trust: { score: 20.9, lifecycle_status: 'published', tier_weight: 2, recency_days: 1, recency_component: 0.9944, usage_loads: null, usage_component: 0 },
        },
        {
          agent_urn: SECURITY_AGENT_URN,
          agent_key: 'cursor:signet-security-agent',
          harness_name: 'cursor',
          display_name: 'Signet Security Agent',
        },
      ],
    }),
    getAgent: async (agentKey) =>
      agentKey === 'cursor:registry-agent' ? registryAgentDetails : securityAgentDetails,
    createAgent: async () => registryAgentDetails,
    listSkills: async () => ({
      skills: [
        {
          skill_urn: TAME_LLAMA_URN,
          skill_key: 'skill:tame-llama',
          display_name: 'Tame A Llama',
          source_path: 'client/registry-cli/examples/demo/skills/tame-llama.md',
        },
      ],
    }),
    getSkill: async () => tameLlamaDetails,
    createSkill: async () => ({ skill: tameLlamaDetails.skill, artifacts: [tameLlamaArtifact] }),
    listSkillVersions: async () => ({ versions: [tameLlamaVersion] }),
    getActiveSkillVersion: async () => tameLlamaVersion,
    createSkillDraft: async () => ({
      task: { task: { urn: 'urn:sg:task:1', properties: {} }, targets: [] },
      result: tameLlamaVersion,
    }),
    validateSkillVersion: async () => defaultLifecycleResult('validate'),
    publishSkillVersion: async () => defaultLifecycleResult('publish'),
    promoteSkillVersion: async () => defaultLifecycleResult('promote'),
    deprecateSkillVersion: async () => defaultLifecycleResult('deprecate'),
    certifySkillVersion: async () => defaultLifecycleResult('certify'),
    listOntologyPackages: async () => ({ ontology_packages: [] }),
    getOntologyPackage: async (ontologyVersion) => {
      throw new Error(`getOntologyPackage(${ontologyVersion}) not stubbed`);
    },
    getOntologyCurrent: async () => ({ ontology_current: [] }),
    getOntologyDrift: async () => {
      throw new Error('getOntologyDrift not stubbed');
    },
    getOntologyImpact: async () => {
      throw new Error('getOntologyImpact not stubbed');
    },
    getPublishedOntologyImpact: async () => {
      throw new Error('getPublishedOntologyImpact not stubbed');
    },
    getLatestPublishedOntologyImpact: async () => {
      throw new Error('getLatestPublishedOntologyImpact not stubbed');
    },
    listPolicyPackages: async () => ({ policy_packages: [] }),
    getPolicyPackage: async (policyVersion) => {
      throw new Error(`getPolicyPackage(${policyVersion}) not stubbed`);
    },
    simulatePolicyPackage: async (policyVersion, input) => ({
      policy_version: policyVersion,
      policy_package_sha256: null,
      conforms: true,
      targets: input.publication_urns.map((urn) => ({
        publication_urn: urn,
        found: true,
        conforms: true,
        failures: [],
        violations: [],
      })),
    }),
    getSkillGateHints: async (skillKey, version) => ({
      publication_urn: `urn:sg:skill-version:${skillKey}@v${version}`,
      policy_version: null,
      gates: [],
      would_publish: true,
      would_certify: true,
    }),
    getAgentGateHints: async (agentKey, version) => ({
      publication_urn: `urn:sg:agent-version:${agentKey}@v${version}`,
      policy_version: null,
      gates: [],
      would_publish: true,
      would_certify: true,
    }),
    listDeFactoTerms: async () => ({ terms: [] }),
    getDeFactoTermsAnalysis: async () => ({
      totals: {
        versions_analyzed: 0,
        versions_with_claims: 0,
        versions_without_ontology: 0,
        claims_total: 0,
        distinct_claims: 0,
        bound_claims: 0,
        unbound_claims: 0,
      },
      candidates: [],
      ontology_versions: [],
    }),
    reviewDeFactoTerm: async (term, input) => ({
      urn: `urn:sg:de-facto-term:${term}`,
      term,
      status: input.action === 'promote' ? 'promoted' : 'rejected',
      first_seen_at: '',
      last_seen_at: '',
      seen_count: 0,
      example_publication_urns: [],
    }),
    listPendingReviews: async () => ({
      pending: [
        {
          publication_urn: 'urn:sg:skill-version:skill:tame-llama@v1',
          entity_type: 'SKILL_VERSION',
          logical_key: 'skill:tame-llama',
          lifecycle_status: 'published',
          review_status: 'pending',
          policy_version: 'registry-policy/v1',
        },
      ],
    }),
    listAgentVersions: async () => ({ versions: [] }),
    reviewSkillVersion: async () => ({
      task: { task: { urn: 'urn:sg:task:review', properties: {} }, targets: [] },
      result: tameLlamaVersion,
    }),
    reviewAgentVersion: async () => ({
      task: { task: { urn: 'urn:sg:task:review', properties: {} }, targets: [] },
      result: tameLlamaVersion,
    }),
    getArtifactJson: async (sha256) =>
      sha256 === 'e'.repeat(64)
        ? {
            payload: {
              validator: 'shacl-v1',
              engine: 'shacl-engine@1.1.3+sparql',
              conforms: true,
              validated_at: '2026-11-15T02:58:23.559Z',
              layers: [{ layer: 'graph_shape', violations: [] }],
            },
          }
        : null,
    getSkillProvenance: async () => ({
      entity: { urn: TAME_LLAMA_URN, entity_type: 'SKILL' },
      derivation_chain: [],
      replay: [
        {
          occurred_at: '2026-11-15T02:58:22.990Z',
          operation: 'create_draft',
          actor: 'registry-operator',
          version_urn: 'urn:sg:skill-version:skill:tame-llama@v1',
          status: 'completed',
        },
        {
          occurred_at: '2026-11-15T02:58:23.559Z',
          operation: 'validate',
          actor: 'registry-operator',
          version_urn: 'urn:sg:skill-version:skill:tame-llama@v1',
          status: 'completed',
        },
      ],
      evidence: {
        canonical_rdf_sha256: 'f'.repeat(64),
        canonical_rdf_artifact_urn: `urn:sg:artifact:sha256:${'f'.repeat(64)}`,
      },
      provenance_signatures: [],
      all_provenance_signatures_verified: false,
      current_provenance_signed: false,
    }),
    getAgentProvenance: async () => ({
      entity: { urn: REGISTRY_AGENT_URN, entity_type: 'AGENT' },
      derivation_chain: [],
      replay: [],
      evidence: {
        canonical_rdf_sha256: 'f'.repeat(64),
        canonical_rdf_artifact_urn: `urn:sg:artifact:sha256:${'f'.repeat(64)}`,
      },
      provenance_signatures: [],
      all_provenance_signatures_verified: false,
      current_provenance_signed: false,
    }),
    searchRegistry: async (input) => ({
      query: input.query,
      mode: input.mode,
      skills:
        input.type === 'agent'
          ? []
          : [
              {
                skill_urn: TAME_LLAMA_URN,
                skill_key: 'skill:tame-llama',
                display_name: 'Tame A Llama',
                trust: {
                  score: 20.9,
                  lifecycle_status: 'published',
                  tier_weight: 2,
                  recency_days: 1,
                  recency_component: 0.9944,
                  usage_loads: null,
                  usage_component: 0,
                },
                match: {
                  mode: input.mode,
                  score: 7,
                  matched_claims: ['pii-handling'],
                  matched_terms: ['llama'],
                  phrase_match: false,
                },
              },
            ],
      agents: [],
    }),
    setSkillTags: async (_skillKey, tags) => ({ tags }),
    setAgentTags: async (_agentKey, tags) => ({ tags }),
    revalidateSkillVersion: async () => {
      throw new Error('revalidateSkillVersion not stubbed');
    },
    recertifySkillVersion: async () => {
      throw new Error('recertifySkillVersion not stubbed');
    },
    revalidateAgentVersion: async () => {
      throw new Error('revalidateAgentVersion not stubbed');
    },
    recertifyAgentVersion: async () => {
      throw new Error('recertifyAgentVersion not stubbed');
    },
    getRecertificationQueue: async () => ({ items: [], total: 0, due_count: 0, approaching_count: 0 }),
    getAttention: async () => ({
      evaluated_at: '2026-12-15T00:00:00.000Z',
      items: [],
      categories: [],
      totals: { critical: 0, warning: 0, info: 0, total: 0, unavailable_categories: 0 },
    }),
    listWebhookSubscriptions: async () => ({ subscriptions: [] }),
    getWebhookSubscription: async (subscriptionId) => ({
      subscription_id: subscriptionId,
      subscription_urn: `urn:sg:webhook-subscription:${subscriptionId}`,
      endpoint_url: 'https://hooks.example.test/signet',
      event_types: ['revoke'],
      publication_urns: [],
      logical_keys: [],
      enabled: true,
      cursor_position: 0,
      created_at: '2026-12-20T00:00:00.000Z',
      updated_at: '2026-12-20T00:00:00.000Z',
      created_by: 'operator',
    }),
    listWebhookDeliveries: async () => ({ deliveries: [] }),
    getTrustRootPosture: async () => ({
      evaluated_at: '2026-12-15T00:00:00.000Z',
      expiring_within_days: 30,
      keys: [],
      attention: [],
    }),
    listTransparencyLogs: async () => ({ transparency_logs: [] }),
    getTransparencyLog: async (logId) => ({
      transparency_log: {
        urn: `urn:sg:transparency-log:${logId}`,
        properties: { log_id: logId },
      },
      checkpoints: [],
      witnesses: [],
    }),
    getTransparencyLogVerification: async (logId) => ({
      transparency_log: {
        transparency_log: {
          urn: `urn:sg:transparency-log:${logId}`,
          properties: { log_id: logId },
        },
        witnesses: [],
      },
      checkpoint_signature_valid: false,
      checkpoint_consistency_verified: false,
      trusted_checkpoint_key_resolved: false,
      witness_quorum_required: 0,
      witness_quorum_met: false,
      witness_checks: [],
      checkpoint_chain: {
        status: 'empty',
        verified: false,
        total_checkpoints: 0,
        body_bindings_verified: false,
        checkpoint_signatures_verified: null,
        consistency_links_verified: true,
        entries: [],
        links: [],
      },
      checkpoint_history: [],
      observations: [],
      observation_provenance: [],
      split_view: {
        status: 'no_evidence',
        checkpoints: 0,
        observations: 0,
        evidence_sources: 0,
        observation_sources: 0,
        distinct_roots: 0,
        conflicting_tree_sizes: [],
        conflicting_sources: [],
        equivocating_sources: [],
        regressing_sources: [],
        witness_equivocation_ids: [],
        disagreement_kinds: [],
      },
      disagreements: [],
      gossip_events: [],
      verification_status: 'missing_checkpoint',
    }),
    getTransparencyLogTimeline: async () => ({ events: [] }),
    getWitnessCoverage: async () => ({
      totals: { logs: 0, witnesses: 0, cross_log_witnesses: 0 },
      witnesses: [],
    }),
    getGovernanceTransparencyComparison: async () => ({
      log_id: 'sg-main-log',
      internal_tree_size: 0,
      companion_tree_size: 0,
      internal_events_anchored: 0,
      missing_anchors: [],
      missing_anchor_count: 0,
      companion_records_verified: 0,
      companion_record_mismatches: [],
      status: 'companion_empty',
      compared_at: '2026-12-15T00:00:00.000Z',
    }),
    listEvents: async () => ({ events: [], latest_position: null }),
    getTufStatus: async (repositoryId) => ({
      repository_id: repositoryId,
      profile: 'signet-root-targets-v1',
      root_valid: false,
      targets_valid: false,
      snapshot_valid: false,
      timestamp_valid: false,
      mirrors_valid: false,
    }),
    fetchTufMetadata: async (repositoryId, input) => ({
      repository_id: repositoryId,
      role: input.role,
      document: {},
      sha256: 'a'.repeat(64),
      content_digest: 'sha-256=:AAAA:',
      digest_verified: true,
    }),
    fetchTufTargetContent: async (repositoryId, targetPath) => ({
      repository_id: repositoryId,
      target_path: targetPath,
      document: {},
      sha256: 'a'.repeat(64),
      content_digest: 'sha-256=:AAAA:',
      digest_verified: true,
    }),
    verifyTufTarget: async (repositoryId, targetPath) => ({
      repository_id: repositoryId,
      target_path: targetPath,
      valid: false,
      reason: 'not bootstrapped',
    }),
    getGovernanceLog: async () => ({
      log_id: 'signet-governance-log',
      tree_size: 0,
      root_hash: null,
      leaves: [],
    }),
    getGovernanceLogProof: async (leafIndex) => ({
      log_id: 'signet-governance-log',
      leaf_index: leafIndex,
      tree_size: 1,
      leaf_hash: `hex:${'a'.repeat(64)}`,
      proof_hashes: [],
      root_hash: `hex:${'a'.repeat(64)}`,
    }),
    replayGovernanceLog: async () => ({
      log_id: 'signet-governance-log',
      tree_size: 0,
      recorded_root_hash: null,
      recomputed_root_hash: null,
      consistent: true,
    }),
    listCommits: async () => ({ commits: [] }),
    getCommit: async (commitId) => {
      throw new Error(`getCommit(${commitId}) not stubbed`);
    },
    getCommitDiff: async (commitId) => {
      throw new Error(`getCommitDiff(${commitId}) not stubbed`);
    },
    getCommitAncestry: async (commitId) => {
      throw new Error(`getCommitAncestry(${commitId}) not stubbed`);
    },
    getPointerTimeline: async () => {
      throw new Error('getPointerTimeline not stubbed');
    },
    getCommitDescendants: async (commitId) => {
      throw new Error(`getCommitDescendants(${commitId}) not stubbed`);
    },
    getCommitMergeBase: async (commitId, otherCommitId) => {
      throw new Error(
        `getCommitMergeBase(${commitId}, ${otherCommitId}) not stubbed`,
      );
    },
    getCommitRange: async (commitId, baseCommitId) => {
      throw new Error(
        `getCommitRange(${commitId}, ${baseCommitId}) not stubbed`,
      );
    },
    listRefs: async () => ({ refs: [] }),
    getRef: async (refName) => {
      throw new Error(`getRef(${refName}) not stubbed`);
    },
    getRefHistory: async (refName) => {
      throw new Error(`getRefHistory(${refName}) not stubbed`);
    },
    listTags: async () => ({ tags: [] }),
    getTag: async (tagName) => {
      throw new Error(`getTag(${tagName}) not stubbed`);
    },
    listWorkspaces: async () => ({ workspaces: [] }),
    getWorkspace: async (workspaceId) => {
      throw new Error(`getWorkspace(${workspaceId}) not stubbed`);
    },
    getWorkspaceHistory: async (workspaceId) => {
      throw new Error(`getWorkspaceHistory(${workspaceId}) not stubbed`);
    },
    listArtifactManifests: async () => ({ manifests: [] }),
    getArtifactManifest: async (manifestId) => {
      throw new Error(`getArtifactManifest(${manifestId}) not stubbed`);
    },
    getArtifactManifestDiff: async (manifestId) => {
      throw new Error(`getArtifactManifestDiff(${manifestId}) not stubbed`);
    },
    listRetentionRoots: async () => ({ retention_roots: [] }),
    analyzeRetentionRoot: async (rootId) => {
      throw new Error(`analyzeRetentionRoot(${rootId}) not stubbed`);
    },
    previewGcPlan: async (rootId) => {
      throw new Error(`previewGcPlan(${rootId}) not stubbed`);
    },
    listGcJobs: async () => ({ gc_jobs: [] }),
    getGcJob: async (jobId) => {
      throw new Error(`getGcJob(${jobId}) not stubbed`);
    },
    listGcJobExecutions: async (jobId) => {
      throw new Error(`listGcJobExecutions(${jobId}) not stubbed`);
    },
    getGcJobReclamationPreview: async (jobId) => {
      throw new Error(`getGcJobReclamationPreview(${jobId}) not stubbed`);
    },
    listGcJobReclamations: async (jobId) => {
      throw new Error(`listGcJobReclamations(${jobId}) not stubbed`);
    },
    listGcJobReclamationApprovals: async (jobId) => {
      throw new Error(`listGcJobReclamationApprovals(${jobId}) not stubbed`);
    },
    getArtifactRetention: async (sha256) => ({
      sha256,
      present: true,
      object_lock: null,
      immutability_enforced: false,
    }),
    fetchArtifactBytes: async (sha256) => {
      throw new Error(`fetchArtifactBytes(${sha256}) not stubbed`);
    },
    listSkillAttestations: async () => ({ attestations: [] }),
    listAgentAttestations: async () => ({ attestations: [] }),
    listRevalidationJobs: async () => ({ jobs: [] }),
    getRevalidationJob: async (jobId) => {
      throw new Error(`getRevalidationJob(${jobId}) not stubbed`);
    },
    listPublicKeys: async () => ({ public_keys: [] }),
    getPublicKey: async (keyRef) => ({
      public_key: {
        urn: `urn:sg:public-key:${keyRef}`,
        properties: { key_ref: keyRef, trust_status: 'trusted' },
      },
      artifacts: [],
    }),
    listAdvisories: async () => ({ advisories: [] }),
    getAdvisory: async (advisoryId) => ({
      advisory: {
        advisory_urn: `urn:sg:advisory:${advisoryId}`,
        advisory_sha256: 'a'.repeat(64),
        advisory_id: advisoryId,
        source: 'test',
        severity: 'low',
        summary: 'Test advisory',
        references: [],
        signer: 'test',
        key_ref: 'kms://test/key',
        algorithm: 'ed25519',
        signature: 'sig',
        signature_valid: true,
        mode: 'report',
        ingested_at: '2026-12-20T00:00:00.000Z',
        matches: [],
      },
    }),
    getUsageSignal: async () => null,
    getUsageFeedback: async (input) => ({
      publication_urn: input.publicationUrn,
      evaluated_at: '2026-12-15T00:00:00.000Z',
      window_days: 30,
      advisory: true,
      affects_trust_ranking: false,
      report_count: 0,
      distinct_reporters: 0,
      invocations: 0,
      outcomes: { success: 0, partial: 0, failure: 0, blocked: 0 },
      adverse_report_count: 0,
      distinct_adverse_reporters: 0,
      last_reported_at: null,
      last_adverse_at: null,
      environments: [],
      recertification: { posture: 'none', reasons: [] },
    }),
    listTasks: async () => ({ tasks: [], total: 0 }),
    getTask: async (taskUrn) => ({
      urn: taskUrn,
      operation: 'publish',
      status: 'completed',
      author: 'test',
      agents: [],
      used: [],
    }),
  };
}

function defaultLifecycleResult(action: string): SkillLifecycleOperationResult {
  return {
    task: {
      task: { urn: `urn:sg:task:${action}`, properties: { action } },
      targets: [],
    },
    result: tameLlamaVersion,
  };
}

// --- the smoke --------------------------------------------------------------

maybeDescribe('knowledge-manager interaction smoke (headless chromium)', { timeout: 90_000 }, () => {
  let server: ServerType;
  let browser: Browser;
  let page: Page;
  let origin: string;

  beforeAll(async () => {
    const app = buildApp({
      env,
      registryApi: makeRegistryApiClient(),
      semanticTurkey: {
        listProjects: async () => ({ status: 'not_configured', projects: [] }),
      } satisfies SemanticTurkeyClient,
      sessionStore: new InMemoryOperatorSessionStore({ ttlMinutes: env.SESSION_TTL_MINUTES }),
    });

    server = serve({ fetch: app.fetch, hostname: '127.0.0.1', port: 0 });
    await new Promise<void>((resolve, reject) => {
      server.once('listening', () => resolve());
      server.once('error', reject);
    });
    const address = server.address();
    if (!address || typeof address === 'string') {
      throw new Error('interaction smoke: could not determine the app port');
    }
    origin = `http://127.0.0.1:${address.port}`;

    browser = await chromium.launch();
    const context = await browser.newContext({
      colorScheme: 'dark',
      permissions: ['clipboard-read', 'clipboard-write'],
    });
    page = await context.newPage();
  }, 60_000);

  afterAll(async () => {
    await browser?.close();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it('renders the home dashboard with the dark design system applied', async () => {
    await page.goto(`${origin}/`);
    expect(await page.title()).toContain('Knowledge Manager');
    expect(await page.locator('.dashboard .metric').count()).toBe(8);

    // Work-queue tiles: the fixture has one pending review, so that tile
    // carries the attention tone and links into the review queue.
    const reviewTile = page.locator('.dashboard .metric', { hasText: 'Pending reviews' });
    expect(await reviewTile.getAttribute('href')).toBe('/reviews');
    expect(await reviewTile.locator('.value').textContent()).toBe('1');
    expect(await reviewTile.evaluate((el) => el.classList.contains('metric-attention'))).toBe(true);

    // Environment panel: API health dot + copyable endpoint.
    expect(await page.locator('.home-endpoints .health-ok').count()).toBe(1);
    expect(await page.locator('.home-endpoints').textContent()).toContain('http://api:3100');

    const colorScheme = await page.evaluate(
      () => getComputedStyle(document.documentElement).colorScheme,
    );
    expect(colorScheme).toBe('dark');
  });

  it('filters agent rows client-side', async () => {
    await page.goto(`${origin}/agents`);
    const registryRow = page.locator('#filterable-table tbody tr', {
      hasText: 'cursor:registry-agent',
    });
    const securityRow = page.locator('#filterable-table tbody tr', {
      hasText: 'cursor:signet-security-agent',
    });
    expect(await registryRow.isVisible()).toBe(true);
    expect(await securityRow.isVisible()).toBe(true);

    // Trust column: scored agents show the chip, unscored rows show a dash.
    // Tagged rows also carry a tag chip linking into the tag filter.
    expect(await registryRow.locator('.chip').count()).toBe(2);
    expect(((await registryRow.textContent()) ?? '')).toContain('20.9');
    expect(((await registryRow.textContent()) ?? '')).toContain('platform');
    expect(await registryRow.locator('a.chip').getAttribute('href')).toBe('/agents?tag=platform');

    await page.fill('#table-filter', 'security');
    await expect.poll(() => securityRow.isVisible()).toBe(true);
    await expect.poll(() => registryRow.isHidden()).toBe(true);

    await page.fill('#table-filter', '');
    await expect.poll(() => registryRow.isVisible()).toBe(true);
    await expect.poll(() => securityRow.isVisible()).toBe(true);
  });

  it('switches skill detail tabs, exposes lifecycle actions, and copies the URN', async () => {
    await page.goto(`${origin}/skills/skill%3Atame-llama`);
    await page.waitForSelector('.tabs-wrap .tab-btn[data-tab="overview"]');

    const overview = page.locator('[data-tab-panel="overview"]');
    const versions = page.locator('[data-tab-panel="versions"]');
    const artifacts = page.locator('[data-tab-panel="artifacts"]');
    const history = page.locator('[data-tab-panel="history"]');

    expect(await overview.isVisible()).toBe(true);
    expect(await versions.isHidden()).toBe(true);

    // Validation evidence renders in the overview for the active version.
    expect(await overview.locator('.review-evidence').count()).toBeGreaterThan(0);
    expect(((await overview.textContent()) ?? '')).toContain('graph_shape');

    await page.click('.tab-btn[data-tab="versions"]');
    expect(await versions.isVisible()).toBe(true);
    expect(await overview.isHidden()).toBe(true);
    expect(await page.locator('[data-tab-panel="versions"] .version-card').count()).toBe(1);
    expect(
      await page.locator('[data-tab-panel="versions"] .version-card .state-badge', { hasText: 'published' }).count(),
    ).toBeGreaterThan(0);
    expect(
      await page.locator('[data-tab-panel="versions"] button', { hasText: 'Certify' }).count(),
    ).toBe(1);

    await page.click('.tab-btn[data-tab="artifacts"]');
    expect(await artifacts.isVisible()).toBe(true);
    expect(await versions.isHidden()).toBe(true);

    await page.click('.tab-btn[data-tab="history"]');
    expect(await history.isVisible()).toBe(true);
    expect(await history.locator('.timeline .timeline-item').count()).toBe(2);
    expect(((await history.textContent()) ?? '')).toContain('create_draft');
    expect(((await history.textContent()) ?? '')).toContain('registry-operator');

    await page.click('.detail-hero .detail-urn .copy-btn');
    await expect
      .poll(() => page.evaluate(() => navigator.clipboard.readText()))
      .toBe(TAME_LLAMA_URN);
  });

  it('renders the graph explorer canvas and the selected-node panel', async () => {
    await page.goto(`${origin}/graph`);
    await page.waitForSelector('#graph-canvas canvas', { timeout: 20_000 });
    expect(await page.locator('#graph-canvas canvas').count()).toBeGreaterThan(0);
    await expect
      .poll(async () => (await page.locator('#graph-detail-panel').textContent()) ?? '')
      .toContain('Registry Demo Agent');

    // Graph UX deepening (WS44): edge filters, demo-only toggle, expand.
    expect(await page.locator('#graph-edge-legend input[data-edge-predicate]').count()).toBe(1);
    await expect
      .poll(async () => (await page.locator('#graph-node-count').textContent()) ?? '')
      .toContain('visible 2');

    // Demo pack only: the marked agent stays, the unmarked skill hides.
    await page.check('#graph-demo-filter');
    await expect
      .poll(async () => (await page.locator('#graph-node-count').textContent()) ?? '')
      .toContain('visible 1');

    // Edge predicate filter hides the edge, then restores it.
    await page.uncheck('#graph-edge-legend input[data-edge-predicate="sg:usesSkill"]');
    await expect
      .poll(async () => (await page.locator('#graph-edge-count').textContent()) ?? '')
      .toContain('visible 0');
    await page.check('#graph-edge-legend input[data-edge-predicate="sg:usesSkill"]');

    // Expand neighbors goes through the webapp's graph proxy and merges.
    await page.click('[data-expand-neighbors]');
    await expect
      .poll(async () => (await page.locator('[data-expand-status]').textContent()) ?? '')
      .toContain('Added');
  });

  it('searches the graph and exports the visible and selected subgraphs', async () => {
    await page.goto(`${origin}/graph`);
    await page.waitForSelector('#graph-canvas canvas', { timeout: 20_000 });
    await expect
      .poll(async () => (await page.locator('#graph-node-count').textContent()) ?? '')
      .toContain('visible 2');

    // Search highlights matches (label/URN/property text) without hiding nodes.
    await page.fill('#graph-search', 'llama');
    await expect
      .poll(async () => (await page.locator('#graph-search-status').textContent()) ?? '')
      .toContain('1 match(es) highlighted');
    await expect
      .poll(async () => (await page.locator('#graph-node-count').textContent()) ?? '')
      .toContain('visible 2');

    // Enter jumps to the first match and opens its detail panel.
    await page.press('#graph-search', 'Enter');
    await expect
      .poll(async () => (await page.locator('#graph-detail-panel').textContent()) ?? '')
      .toContain('Tame A Llama');
    await page.waitForTimeout(350); // let the centering animation settle

    // Property-value search matches the agent's source_path.
    await page.fill('#graph-search', 'signet-demo');
    await expect
      .poll(async () => (await page.locator('#graph-search-status').textContent()) ?? '')
      .toContain('1 match(es) highlighted');
    await page.fill('#graph-search', '');
    await expect
      .poll(async () => (await page.locator('#graph-search-status').textContent()) ?? '')
      .toBe('');

    // Export the visible subgraph: a JSON download with both nodes + the edge.
    const visibleDownload = page.waitForEvent('download');
    await page.click('#graph-export-visible');
    const visibleFile = await visibleDownload;
    expect(visibleFile.suggestedFilename()).toMatch(/^signet-subgraph-visible-.*\.json$/);
    const visiblePath = await visibleFile.path();
    const visiblePayload = JSON.parse(await readFile(visiblePath, 'utf8')) as {
      format: string;
      selection: string;
      nodes: Array<{ urn: string }>;
      edges: Array<{ predicate: string }>;
    };
    expect(visiblePayload.format).toBe('signet-graph-subgraph/v1');
    expect(visiblePayload.selection).toBe('visible');
    expect(visiblePayload.nodes.map((node) => node.urn).sort()).toEqual(
      [REGISTRY_AGENT_URN, TAME_LLAMA_URN].sort(),
    );
    expect(visiblePayload.edges).toHaveLength(1);
    await expect
      .poll(async () => (await page.locator('#graph-export-status').textContent()) ?? '')
      .toContain('Exported 2 node(s) and 1 edge(s)');

    // Export selected with nothing picked reports guidance, not a download.
    await page.click('#graph-export-selected');
    await expect
      .poll(async () => (await page.locator('#graph-export-status').textContent()) ?? '')
      .toContain('Nothing selected');

    // Select both nodes on the canvas (shift-click adds), then export the
    // picked set: the payload carries full properties and the induced edge.
    await page.evaluate(() => {
      document.getElementById('graph-canvas')?.scrollIntoView({ block: 'center' });
    });
    await page.waitForTimeout(150);
    const nodeCenter = async (urn: string) =>
      await page.evaluate((targetUrn) => {
        const container = document.getElementById('graph-canvas') as unknown as {
          _cyreg?: { cy?: { getElementById: (id: string) => { renderedPosition: () => { x: number; y: number } } } };
        };
        const cy = container?._cyreg?.cy;
        if (!cy) return null;
        const pos = cy.getElementById(targetUrn).renderedPosition();
        const rect = (document.getElementById('graph-canvas') as HTMLElement).getBoundingClientRect();
        return { x: rect.left + pos.x, y: rect.top + pos.y };
      }, urn);
    const agentPoint = await nodeCenter(REGISTRY_AGENT_URN);
    const skillPoint = await nodeCenter(TAME_LLAMA_URN);
    expect(agentPoint).not.toBeNull();
    expect(skillPoint).not.toBeNull();
    await page.mouse.click(agentPoint!.x, agentPoint!.y);
    await expect
      .poll(async () => (await page.locator('#graph-selection-count').textContent()) ?? '')
      .toContain('Selected: 1');
    await page.keyboard.down('Shift');
    await page.mouse.click(skillPoint!.x, skillPoint!.y);
    await page.keyboard.up('Shift');
    await expect
      .poll(async () => (await page.locator('#graph-selection-count').textContent()) ?? '')
      .toContain('Selected: 2');

    const selectedDownload = page.waitForEvent('download');
    await page.click('#graph-export-selected');
    const selectedFile = await selectedDownload;
    expect(selectedFile.suggestedFilename()).toMatch(/^signet-subgraph-selected-.*\.json$/);
    const selectedPayload = JSON.parse(await readFile(await selectedFile.path(), 'utf8')) as {
      selection: string;
      nodes: Array<{ urn: string; properties: Record<string, unknown> }>;
      edges: unknown[];
    };
    expect(selectedPayload.selection).toBe('selected');
    expect(selectedPayload.nodes).toHaveLength(2);
    expect(selectedPayload.nodes[0]?.properties).toBeTruthy();
    expect(selectedPayload.edges).toHaveLength(1); // both endpoints picked

    // Clear selection resets the chip.
    await page.click('#graph-clear-selection');
    await expect
      .poll(async () => (await page.locator('#graph-selection-count').textContent()) ?? '')
      .toContain('Selected: 0');
  });

  it('renders semantic search results with match components', async () => {
    await page.goto(`${origin}/skills?q=llama&mode=semantic`);
    await page.waitForSelector('#filterable-table tbody tr');
    const row = page.locator('#filterable-table tbody tr').first();
    const rowText = (await row.textContent()) ?? '';
    expect(rowText).toContain('skill:tame-llama');
    expect(rowText).toContain('pii-handling');
    expect(rowText).toContain('semantic 7');
    expect(((await page.textContent('body')) ?? '')).toContain('relevance-ordered');
  });

  it('renders the review queue with approve and reject controls', async () => {
    await page.goto(`${origin}/reviews`);
    await page.waitForSelector('.review-card');
    expect(await page.locator('.review-card').count()).toBe(1);
    expect((await page.locator('.review-card').textContent()) ?? '').toContain('skill:tame-llama');
    expect(await page.locator('.review-card button', { hasText: 'Approve' }).count()).toBe(1);
    expect(await page.locator('.review-card button', { hasText: 'Reject' }).count()).toBe(1);
  });

  it('renders the api-key login card', async () => {
    await page.goto(`${origin}/login`);
    expect(await page.locator('.auth-card').isVisible()).toBe(true);
    expect(await page.locator('.auth-card input[name="api_token"]').count()).toBe(1);
    expect(await page.locator('.auth-card button', { hasText: 'Start session' }).count()).toBe(1);
  });
});
