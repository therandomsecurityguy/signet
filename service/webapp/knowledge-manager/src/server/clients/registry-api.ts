export type TrustScore = {
  score: number;
  lifecycle_status: string;
  tier_weight: number;
  recency_days: number | null;
  recency_component: number;
  usage_loads: number | null;
  usage_component: number;
};

export type Freshness = {
  freshness: 'fresh' | 'aging' | 'stale';
  last_verified_at: string;
  verification_basis: 'certified_at' | 'revalidated_at' | 'published_at' | 'validated_at';
  age_days: number;
  certification_expires_at: string | null;
  certification_expired: boolean;
  expires_in_days: number | null;
  reasons: string[];
};

export type SearchMatch = {
  mode: 'keyword' | 'semantic';
  score: number;
  base_score?: number;
  expansion_score?: number;
  matched_claims: string[];
  matched_terms: string[];
  phrase_match: boolean;
  expanded_claims?: string[];
  expanded_terms?: string[];
  ontology_expansion?: {
    applied: boolean;
    reason?: 'unresolved' | 'no_matches' | 'matched';
    ontology_version?: string;
    ontology_sha256?: string | null;
    canonical_rdf_sha256?: string | null;
    matches: Array<{
      claim_id: string;
      query_concept_id: string;
      matched_text: string;
      matched_surface: 'concept_id' | 'label';
      relation: 'equivalent' | 'claim_is_subclass_of_query' | 'claim_is_superclass_of_query';
      distance: number;
      path: string[];
      points: number;
    }>;
    truncated: boolean;
  };
};

export type RegistrySearchResult = {
  query: string;
  mode: 'keyword' | 'semantic';
  skills: Array<SkillSummary & { trust: TrustScore; match: SearchMatch; active_version?: number }>;
  agents: Array<AgentSummary & { trust: TrustScore; match: SearchMatch }>;
};

export type AgentSummary = {
  agent_urn: string;
  agent_key: string;
  harness_name?: string;
  display_name?: string;
  description?: string;
  source_path?: string;
  tags?: string[];
  trust?: TrustScore;
  freshness?: Freshness;
};

export type SkillSummary = {
  skill_urn: string;
  skill_key: string;
  display_name?: string;
  description?: string;
  source_path?: string;
  tags?: string[];
  trust?: TrustScore;
  freshness?: Freshness;
};

export type AgentDetails = {
  agent: {
    urn: string;
    properties: Record<string, unknown>;
  };
  active_version?: {
    agent_version: {
      urn: string;
      properties: Record<string, unknown>;
    };
    skills: Array<{
      skill_urn: string;
      skill_key?: string;
    }>;
    artifacts: Array<{
      artifact_urn: string;
      sha256?: string;
    }>;
    harnesses: Array<{
      harness_urn: string;
      harness_name?: string;
    }>;
    freshness?: Freshness;
  };
  skills: Array<{
    skill_urn: string;
    skill_key?: string;
  }>;
  artifacts: Array<{
    artifact_urn: string;
    sha256?: string;
  }>;
  harnesses: Array<{
    harness_urn: string;
    harness_name?: string;
  }>;
};

export type SkillDetails = {
  skill: {
    urn: string;
    properties: Record<string, unknown>;
  };
  active_version?: SkillVersionDetails;
  artifacts: Array<{
    artifact_urn: string;
    sha256?: string;
  }>;
};

export type GovernanceArtifactRef = {
  role: 'policy_package' | 'validation_report' | 'certification_evidence' | 'review_evidence';
  artifact_urn: string;
  sha256?: string;
};

export type SkillVersionDetails = {
  skill_version: {
    urn: string;
    properties: Record<string, unknown>;
  };
  artifacts: Array<{
    artifact_urn: string;
    sha256?: string;
  }>;
  upstream_versions: Array<{
    skill_version_urn: string;
  }>;
  governance_artifacts?: GovernanceArtifactRef[];
  freshness?: Freshness;
};

export type AgentVersionDetails = {
  agent_version: {
    urn: string;
    properties: Record<string, unknown>;
  };
  skills: Array<{
    skill_urn: string;
    skill_key?: string;
  }>;
  artifacts: Array<{
    artifact_urn: string;
    sha256?: string;
  }>;
  harnesses: Array<{
    harness_urn: string;
    harness_name?: string;
  }>;
  governance_artifacts?: GovernanceArtifactRef[];
  freshness?: Freshness;
};

export type PendingReviewItem = {
  publication_urn: string;
  entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
  logical_key: string;
  lifecycle_status: string;
  review_status: string;
  policy_version?: string;
};

export type ReviewVersionInput = {
  decision: 'approve' | 'reject';
  author: string;
  review_role?: string;
  note?: string;
};

export type ReviewOperationResult = {
  task: {
    task: {
      urn: string;
      properties: Record<string, unknown>;
    };
    targets: Array<{
      target_urn: string;
    }>;
  };
  result: SkillVersionDetails | AgentVersionDetails;
};

export type ProvenanceActivity = {
  task_urn: string;
  operation: string;
  status: string;
  occurred_at?: string;
  actor?: string;
  used: Array<{ urn: string; entity_type?: string }>;
  associated_agents: Array<{ urn: string; agent_name?: string; role?: string }>;
};

export type ProvenanceRecord = {
  entity: { urn: string; entity_type: string };
  derivation_chain: Array<{
    version_urn: string;
    was_derived_from: string[];
    activities: ProvenanceActivity[];
  }>;
  replay: Array<{
    occurred_at?: string;
    operation: string;
    actor?: string;
    version_urn: string;
    status: string;
  }>;
  evidence: {
    canonical_rdf_sha256: string;
    canonical_rdf_artifact_urn: string;
  };
  provenance_signatures: Array<{
    signer: string;
    verdict: 'valid' | 'invalid' | 'stale';
    signed_at: string;
  }>;
  all_provenance_signatures_verified: boolean;
  current_provenance_signed: boolean;
};

export type GraphNodeView = {
  id: string;
  urn: string;
  entity_type: string;
  label: string;
  properties: Record<string, unknown>;
};

export type GraphEdgeView = {
  id: string;
  from_urn: string;
  to_urn: string;
  predicate: string;
  label: string;
};

export type GraphSubgraph = {
  root_urn: string;
  depth: number;
  nodes: GraphNodeView[];
  edges: GraphEdgeView[];
};

export type CreateAgentInput = {
  agent_key: string;
  harness_name?: string;
  display_name?: string;
  description?: string;
  source_path?: string;
  artifact?: {
    content: string;
    encoding: 'utf8' | 'base64';
    media_type?: string;
    original_path?: string;
  };
  skill_refs?: Array<{
    skill_urn?: string;
    skill_key?: string;
  }>;
};

export type CreateSkillInput = {
  skill_key: string;
  display_name?: string;
  description?: string;
  source_path?: string;
  artifact?: {
    content: string;
    encoding: 'utf8' | 'base64';
    media_type?: string;
    original_path?: string;
  };
};

export type CreateSkillDraftInput = {
  author: string;
  display_name?: string;
  description?: string;
  source_path?: string;
  commit_sha?: string;
  git_tag?: string;
  artifact_signature?: string;
  artifact: {
    content: string;
    encoding: 'utf8' | 'base64';
    media_type?: string;
    original_path?: string;
  };
};

export type SkillVersionOperationInput = {
  author: string;
  note?: string;
  governance?: {
    certification_expires_at?: string;
    approver?: string;
    approver_role?: string;
    policy_version?: string;
    ontology_version?: string;
    certification_scope?: string;
    certification_environment?: string;
    certification_trust_tier?: string;
    certification_systems?: string[];
  };
};

export type AgentVersionOperationInput = {
  author: string;
  note?: string;
  governance?: {
    certification_expires_at?: string;
    approver?: string;
    approver_role?: string;
    policy_version?: string;
    ontology_version?: string;
    certification_scope?: string;
    certification_environment?: string;
    certification_trust_tier?: string;
    certification_systems?: string[];
  };
};

// Recertification queue (build plan 2.1c): live versions needing attention.
export type RecertificationQueueItem = {
  publication_urn: string;
  entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
  logical_key: string;
  version: number;
  lifecycle_status: string;
  freshness: Freshness;
  last_revalidated_at: string | null;
  revalidation_status: string | null;
  recertification_state: 'due' | 'approaching';
  reasons: string[];
  usage_loads: number;
  last_loaded_at: string | null;
  usage_feedback_posture?: 'none' | 'monitor' | 'review_recommended';
  distinct_adverse_reporters_30d?: number;
  last_adverse_at?: string | null;
};

export type RegistryUsageSignal = {
  kind: 'version' | 'artifact';
  publication_urn?: string;
  artifact_sha256?: string;
  load_count: number;
  artifact_fetch_count: number;
  verify_count: number;
  verify_failure_count: number;
  last_loaded_at: string | null;
  last_fetched_at: string | null;
  last_verified_at: string | null;
  last_verify_failed_at: string | null;
  updated_at: string;
};

export type RecertificationQueue = {
  items: RecertificationQueueItem[];
  total: number;
  due_count: number;
  approaching_count: number;
};

export type UsageFeedbackSummary = {
  publication_urn: string;
  evaluated_at: string;
  window_days: 30 | 90;
  advisory: true;
  affects_trust_ranking: false;
  report_count: number;
  distinct_reporters: number;
  invocations: number;
  outcomes: { success: number; partial: number; failure: number; blocked: number };
  adverse_report_count: number;
  distinct_adverse_reporters: number;
  last_reported_at: string | null;
  last_adverse_at: string | null;
  environments: Array<{ environment: string; report_count: number; distinct_reporters: number }>;
  recertification: { posture: 'none' | 'monitor' | 'review_recommended'; reasons: string[] };
};

// Operator attention inbox: read-only aggregate over the registry's existing
// attention surfaces (GET /v1/attention). Fail-soft per category.
export type AttentionCategory = 'trust_roots' | 'recertification' | 'reviews' | 'advisories' | 'transparency';
export type AttentionSeverity = 'critical' | 'warning' | 'info';

export type AttentionItem = {
  item_id: string;
  category: AttentionCategory;
  severity: AttentionSeverity;
  reason: string;
  subject: string;
  title: string;
  detail: string;
  href: string;
  occurred_at?: string;
};

export type AttentionCategorySummary = {
  category: AttentionCategory;
  status: 'ok' | 'unavailable';
  critical: number;
  warning: number;
  info: number;
  total: number;
  error?: string;
};

export type AttentionInbox = {
  evaluated_at: string;
  items: AttentionItem[];
  categories: AttentionCategorySummary[];
  totals: {
    critical: number;
    warning: number;
    info: number;
    total: number;
    unavailable_categories: number;
  };
};

export type SkillLifecycleOperationResult = {
  task: {
    task: {
      urn: string;
      properties: Record<string, unknown>;
    };
    targets: Array<{
      target_urn: string;
    }>;
  };
  result: SkillVersionDetails;
};

export type RegistryApiSession = {
  auth: {
    mode: 'api_key' | 'okta' | 'dual';
    okta_mode: 'mock' | 'real';
  };
  principal: {
    type: 'api_key' | 'okta_user';
    id: string;
    email?: string;
    display_name?: string;
    auth_method: 'api_key' | 'okta_access_token';
    scopes: string[];
    groups: string[];
  };
};

export class RegistryApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code?: string,
  ) {
    super(message);
    this.name = 'RegistryApiError';
  }
}

export type OntologyPackageDetails = {
  artifact_urn: string;
  sha256: string;
  ontology_version: string;
  ontology_kind: 'registry_shape' | 'skill_area';
  created_by: string;
  created_at: string;
  description?: string;
  ontology: unknown;
};

export type PolicyPackageDetails = {
  artifact_urn: string;
  sha256: string;
  policy_version: string;
  created_by: string;
  created_at: string;
  description?: string;
  shapes_format: 'legacy-json-v1' | 'shacl-turtle';
};

// Publication gate hints (build plan 3.3c): the read-only mirror of the
// policy-driven gate enforcement — "which gate would reject this, and why".
export type PublicationGateHint = {
  gate: string;
  operation: 'publish' | 'certify';
  applicable: boolean;
  satisfied: boolean;
  reason: string;
};

export type PublicationGateHints = {
  publication_urn: string;
  policy_version: string | null;
  gates: PublicationGateHint[];
  would_publish: boolean;
  would_certify: boolean;
};

export type PolicySimulationViolation = {
  focusNode: string;
  resultPath?: string;
  sourceConstraintComponent: string;
  sourceShape: string;
  message: string;
  severity: 'Violation' | 'Warning' | 'Info';
};

export type PolicySimulationTarget = {
  publication_urn: string;
  entity_type?: 'SKILL_VERSION' | 'AGENT_VERSION';
  logical_key?: string;
  version?: number;
  found: boolean;
  conforms: boolean;
  failures: string[];
  violations: PolicySimulationViolation[];
  policy?: {
    resolved: boolean;
    shapes_format?: string;
    shapes_sha256?: string;
    engine?: string;
  };
};

export type PolicySimulationResult = {
  policy_version: string;
  policy_package_sha256: string | null;
  conforms: boolean;
  targets: PolicySimulationTarget[];
};

// Process/task lineage (roadmap worksession 41): lifecycle tasks with their
// target, actors, and used evidence.
export type RegistryTaskAgent = {
  urn: string;
  agent_name?: string;
  role?: string;
};

export type RegistryTaskUsedEntity = {
  urn: string;
  entity_type?: string;
};

export type RegistryTask = {
  urn: string;
  operation: string;
  status: string;
  author: string;
  occurred_at?: string;
  version?: number;
  skill_key?: string;
  agent_key?: string;
  note?: string;
  approved_by?: string;
  approved_role?: string;
  policy_version?: string;
  target_urn?: string;
  agents: RegistryTaskAgent[];
  used: RegistryTaskUsedEntity[];
};

export type RegistryTaskList = {
  tasks: RegistryTask[];
  total: number;
};

export type DeFactoTermDetails = {
  urn: string;
  term: string;
  status: 'candidate' | 'promoted' | 'rejected';
  first_seen_at: string;
  last_seen_at: string;
  seen_count: number;
  example_publication_urns: string[];
  reviewed_by?: string;
  reviewed_at?: string;
  promoted_into_ontology_version?: string;
};

export type ReviewDeFactoTermInput = {
  action: 'promote' | 'reject';
  author: string;
  source_ontology_version?: string;
  target_ontology_version?: string;
};

export interface RegistryApiClient {
  health(): Promise<{ ok: boolean }>;
  getSession(apiToken: string): Promise<RegistryApiSession>;
  getGraphSubgraph(rootUrn: string, depth: number): Promise<GraphSubgraph>;
  listAgents(opts?: { limit?: number; offset?: number; sort?: 'default' | 'trust'; tag?: string }): Promise<{ agents: AgentSummary[] }>;
  getAgent(agentKey: string): Promise<AgentDetails>;
  createAgent(input: CreateAgentInput, apiToken: string): Promise<AgentDetails>;
  listSkills(opts?: { limit?: number; offset?: number; sort?: 'default' | 'trust'; tag?: string }): Promise<{ skills: SkillSummary[] }>;
  getSkill(skillKey: string): Promise<SkillDetails>;
  createSkill(input: CreateSkillInput, apiToken: string): Promise<SkillDetails>;
  listSkillVersions(skillKey: string): Promise<{ versions: SkillVersionDetails[] }>;
  getActiveSkillVersion(skillKey: string): Promise<SkillVersionDetails | null>;
  createSkillDraft(skillKey: string, input: CreateSkillDraftInput, apiToken: string): Promise<SkillLifecycleOperationResult>;
  validateSkillVersion(
    skillKey: string,
    version: number,
    input: SkillVersionOperationInput,
    apiToken: string,
  ): Promise<SkillLifecycleOperationResult>;
  publishSkillVersion(
    skillKey: string,
    version: number,
    input: SkillVersionOperationInput,
    apiToken: string,
  ): Promise<SkillLifecycleOperationResult>;
  promoteSkillVersion(
    skillKey: string,
    version: number,
    input: SkillVersionOperationInput,
    apiToken: string,
  ): Promise<SkillLifecycleOperationResult>;
  deprecateSkillVersion(
    skillKey: string,
    version: number,
    input: SkillVersionOperationInput,
    apiToken: string,
  ): Promise<SkillLifecycleOperationResult>;
  certifySkillVersion(
    skillKey: string,
    version: number,
    input: SkillVersionOperationInput,
    apiToken: string,
  ): Promise<SkillLifecycleOperationResult>;
  revalidateSkillVersion(
    skillKey: string,
    version: number,
    input: SkillVersionOperationInput,
    apiToken: string,
  ): Promise<SkillLifecycleOperationResult>;
  recertifySkillVersion(
    skillKey: string,
    version: number,
    input: SkillVersionOperationInput,
    apiToken: string,
  ): Promise<SkillLifecycleOperationResult>;
  revalidateAgentVersion(
    agentKey: string,
    version: number,
    input: AgentVersionOperationInput,
    apiToken: string,
  ): Promise<SkillLifecycleOperationResult>;
  recertifyAgentVersion(
    agentKey: string,
    version: number,
    input: AgentVersionOperationInput,
    apiToken: string,
  ): Promise<SkillLifecycleOperationResult>;
  getRecertificationQueue(opts?: {
    state?: 'due' | 'approaching' | 'all';
    entity_type?: 'skill' | 'agent' | 'all';
    limit?: number;
    offset?: number;
  }): Promise<RecertificationQueue>;
  getAttention(opts?: {
    category?: AttentionCategory;
    severity?: AttentionSeverity;
  }): Promise<AttentionInbox>;
  getUsageSignal(input: {
    publicationUrn?: string;
    artifactSha256?: string;
  }): Promise<RegistryUsageSignal | null>;
  getUsageFeedback(input: {
    publicationUrn: string;
    windowDays?: 30 | 90;
  }): Promise<UsageFeedbackSummary>;
  listOntologyPackages(): Promise<{ ontology_packages: OntologyPackageDetails[] }>;
  listPolicyPackages(): Promise<{ policy_packages: PolicyPackageDetails[] }>;
  simulatePolicyPackage(
    policyVersion: string,
    input: { publication_urns: string[] },
    apiToken: string,
  ): Promise<PolicySimulationResult>;
  getSkillGateHints(skillKey: string, version: number): Promise<PublicationGateHints>;
  getAgentGateHints(agentKey: string, version: number): Promise<PublicationGateHints>;
  listDeFactoTerms(opts?: { status?: DeFactoTermDetails['status'] }): Promise<{ terms: DeFactoTermDetails[] }>;
  reviewDeFactoTerm(
    term: string,
    input: ReviewDeFactoTermInput,
    apiToken: string,
  ): Promise<DeFactoTermDetails>;
  listPendingReviews(): Promise<{ pending: PendingReviewItem[] }>;
  listAgentVersions(agentKey: string): Promise<{ versions: AgentVersionDetails[] }>;
  reviewSkillVersion(
    skillKey: string,
    version: number,
    input: ReviewVersionInput,
    apiToken: string,
  ): Promise<ReviewOperationResult>;
  reviewAgentVersion(
    agentKey: string,
    version: number,
    input: ReviewVersionInput,
    apiToken: string,
  ): Promise<ReviewOperationResult>;
  getArtifactJson(sha256: string): Promise<unknown | null>;
  getSkillProvenance(skillKey: string, version: number): Promise<ProvenanceRecord>;
  getAgentProvenance(agentKey: string, version: number): Promise<ProvenanceRecord>;
  listTasks(opts?: {
    limit?: number;
    offset?: number;
    operation?: string;
    skill_key?: string;
    agent_key?: string;
  }): Promise<RegistryTaskList>;
  getTask(taskUrn: string): Promise<RegistryTask>;
  searchRegistry(input: {
    query: string;
    type: 'skill' | 'agent' | 'all';
    mode: 'keyword' | 'semantic';
    limit?: number;
  }): Promise<RegistrySearchResult>;
  setSkillTags(skillKey: string, tags: string[], apiToken: string): Promise<{ tags: string[] }>;
  setAgentTags(agentKey: string, tags: string[], apiToken: string): Promise<{ tags: string[] }>;
}

export class HttpRegistryApiClient implements RegistryApiClient {
  constructor(
    private readonly deps: {
      apiOrigin: string;
      fetchFn?: typeof fetch;
      /**
       * Extra headers attached to every request — the Cloudflare Access
       * service-token pair when the registry API itself sits behind Access.
       */
      accessServiceHeaders?: Record<string, string>;
    },
  ) {}

  async health(): Promise<{ ok: boolean }> {
    return await this.fetchJson('/healthz');
  }

  async getSession(apiToken: string): Promise<RegistryApiSession> {
    return await this.fetchJson('/v1/session', undefined, apiToken);
  }

  async getGraphSubgraph(rootUrn: string, depth: number): Promise<GraphSubgraph> {
    const query = new URLSearchParams({
      root_urn: rootUrn,
      depth: String(depth),
    });
    return await this.fetchJson(`/v1/graph/subgraph?${query.toString()}`);
  }

  async listAgents(opts?: { limit?: number; offset?: number; sort?: 'default' | 'trust'; tag?: string }): Promise<{ agents: AgentSummary[] }> {
    return await this.fetchJson(`/v1/agents${listQuery(opts)}`);
  }

  async getAgent(agentKey: string): Promise<AgentDetails> {
    return await this.fetchJson(`/v1/agents/${encodeURIComponent(agentKey)}`);
  }

  async createAgent(input: CreateAgentInput, apiToken: string): Promise<AgentDetails> {
    return await this.fetchJson('/v1/agents', {
      method: 'POST',
      body: JSON.stringify(input),
    }, apiToken);
  }

  async listSkills(opts?: { limit?: number; offset?: number; sort?: 'default' | 'trust'; tag?: string }): Promise<{ skills: SkillSummary[] }> {
    return await this.fetchJson(`/v1/skills${listQuery(opts)}`);
  }

  async getSkill(skillKey: string): Promise<SkillDetails> {
    return await this.fetchJson(`/v1/skills/${encodeURIComponent(skillKey)}`);
  }

  async createSkill(input: CreateSkillInput, apiToken: string): Promise<SkillDetails> {
    return await this.fetchJson('/v1/skills', {
      method: 'POST',
      body: JSON.stringify(input),
    }, apiToken);
  }

  async listSkillVersions(skillKey: string): Promise<{ versions: SkillVersionDetails[] }> {
    return await this.fetchJson(`/v1/skills/${encodeURIComponent(skillKey)}/versions`);
  }

  async getActiveSkillVersion(skillKey: string): Promise<SkillVersionDetails | null> {
    try {
      return await this.fetchJson(`/v1/skills/${encodeURIComponent(skillKey)}/active`);
    } catch (err) {
      // A skill whose versions are all drafts/rejected has no active version;
      // the API reports that as 404 and the contract here is `null`.
      if (err instanceof RegistryApiError && err.status === 404 && err.code === 'SKILL_ACTIVE_VERSION_NOT_FOUND') {
        return null;
      }
      throw err;
    }
  }

  async createSkillDraft(
    skillKey: string,
    input: CreateSkillDraftInput,
    apiToken: string,
  ): Promise<SkillLifecycleOperationResult> {
    return await this.fetchJson(
      `/v1/skills/${encodeURIComponent(skillKey)}/drafts`,
      {
        method: 'POST',
        body: JSON.stringify(input),
      },
      apiToken,
    );
  }

  async validateSkillVersion(
    skillKey: string,
    version: number,
    input: SkillVersionOperationInput,
    apiToken: string,
  ): Promise<SkillLifecycleOperationResult> {
    return await this.postSkillVersionAction('validate', skillKey, version, input, apiToken);
  }

  async publishSkillVersion(
    skillKey: string,
    version: number,
    input: SkillVersionOperationInput,
    apiToken: string,
  ): Promise<SkillLifecycleOperationResult> {
    return await this.postSkillVersionAction('publish', skillKey, version, input, apiToken);
  }

  async promoteSkillVersion(
    skillKey: string,
    version: number,
    input: SkillVersionOperationInput,
    apiToken: string,
  ): Promise<SkillLifecycleOperationResult> {
    return await this.postSkillVersionAction('promote', skillKey, version, input, apiToken);
  }

  async deprecateSkillVersion(
    skillKey: string,
    version: number,
    input: SkillVersionOperationInput,
    apiToken: string,
  ): Promise<SkillLifecycleOperationResult> {
    return await this.postSkillVersionAction('deprecate', skillKey, version, input, apiToken);
  }

  async certifySkillVersion(
    skillKey: string,
    version: number,
    input: SkillVersionOperationInput,
    apiToken: string,
  ): Promise<SkillLifecycleOperationResult> {
    return await this.postSkillVersionAction('certify', skillKey, version, input, apiToken);
  }

  async revalidateSkillVersion(
    skillKey: string,
    version: number,
    input: SkillVersionOperationInput,
    apiToken: string,
  ): Promise<SkillLifecycleOperationResult> {
    return await this.postSkillVersionAction('revalidate', skillKey, version, input, apiToken);
  }

  async recertifySkillVersion(
    skillKey: string,
    version: number,
    input: SkillVersionOperationInput,
    apiToken: string,
  ): Promise<SkillLifecycleOperationResult> {
    return await this.postSkillVersionAction('recertify', skillKey, version, input, apiToken);
  }

  async revalidateAgentVersion(
    agentKey: string,
    version: number,
    input: AgentVersionOperationInput,
    apiToken: string,
  ): Promise<SkillLifecycleOperationResult> {
    return await this.postAgentVersionAction('revalidate', agentKey, version, input, apiToken);
  }

  async recertifyAgentVersion(
    agentKey: string,
    version: number,
    input: AgentVersionOperationInput,
    apiToken: string,
  ): Promise<SkillLifecycleOperationResult> {
    return await this.postAgentVersionAction('recertify', agentKey, version, input, apiToken);
  }

  async getRecertificationQueue(opts?: {
    state?: 'due' | 'approaching' | 'all';
    entity_type?: 'skill' | 'agent' | 'all';
    limit?: number;
    offset?: number;
  }): Promise<RecertificationQueue> {
    const query = new URLSearchParams();
    if (opts?.state) query.set('state', opts.state);
    if (opts?.entity_type) query.set('entity_type', opts.entity_type);
    if (typeof opts?.limit === 'number') query.set('limit', String(opts.limit));
    if (typeof opts?.offset === 'number') query.set('offset', String(opts.offset));
    const suffix = query.size > 0 ? `?${query.toString()}` : '';
    return await this.fetchJson(`/v1/recertification/queue${suffix}`);
  }

  async getAttention(opts?: {
    category?: AttentionCategory;
    severity?: AttentionSeverity;
  }): Promise<AttentionInbox> {
    const query = new URLSearchParams();
    if (opts?.category) query.set('category', opts.category);
    if (opts?.severity) query.set('severity', opts.severity);
    const suffix = query.size > 0 ? `?${query.toString()}` : '';
    return await this.fetchJson(`/v1/attention${suffix}`);
  }

  async getUsageSignal(input: {
    publicationUrn?: string;
    artifactSha256?: string;
  }): Promise<RegistryUsageSignal | null> {
    const query = new URLSearchParams();
    if (input.publicationUrn) query.set('publication_urn', input.publicationUrn);
    if (input.artifactSha256) query.set('artifact_sha256', input.artifactSha256);
    const body = await this.fetchJson<{ usage: RegistryUsageSignal | null }>(
      `/v1/usage-signals?${query.toString()}`,
    );
    return body.usage;
  }

  async getUsageFeedback(input: { publicationUrn: string; windowDays?: 30 | 90 }): Promise<UsageFeedbackSummary> {
    const query = new URLSearchParams({ publication_urn: input.publicationUrn });
    if (input.windowDays) query.set('window_days', String(input.windowDays));
    return await this.fetchJson(`/v1/usage-feedback?${query.toString()}`);
  }

  private async fetchJson<T>(path: string, init?: RequestInit, apiToken?: string): Promise<T> {
    const headers = new Headers(init?.headers);
    headers.set('accept', 'application/json');
    if (init?.body) {
      headers.set('content-type', 'application/json');
    }
    if (apiToken) {
      headers.set('authorization', `Bearer ${apiToken}`);
    }
    for (const [key, value] of Object.entries(this.deps.accessServiceHeaders ?? {})) {
      headers.set(key, value);
    }

    const res = await (this.deps.fetchFn ?? fetch)(new URL(path, this.deps.apiOrigin), {
      ...init,
      headers,
    });
    if (!res.ok) {
      const errorBody = (await res.json().catch(() => undefined)) as
        | { error?: { code?: string; message?: string } }
        | undefined;
      throw new RegistryApiError(
        errorBody?.error?.message ?? `Registry API request failed (${res.status})`,
        res.status,
        errorBody?.error?.code,
      );
    }
    return (await res.json()) as T;
  }

  async listOntologyPackages(): Promise<{ ontology_packages: OntologyPackageDetails[] }> {
    return await this.fetchJson('/v1/ontology-packages');
  }

  async listPolicyPackages(): Promise<{ policy_packages: PolicyPackageDetails[] }> {
    return await this.fetchJson('/v1/policy-packages');
  }

  async simulatePolicyPackage(
    policyVersion: string,
    input: { publication_urns: string[] },
    apiToken: string,
  ): Promise<PolicySimulationResult> {
    return await this.fetchJson(
      `/v1/policy-packages/${encodeURIComponent(policyVersion)}/simulate`,
      {
        method: 'POST',
        body: JSON.stringify(input),
      },
      apiToken,
    );
  }

  async getSkillGateHints(skillKey: string, version: number): Promise<PublicationGateHints> {
    return await this.fetchJson(`/v1/skills/${encodeURIComponent(skillKey)}/versions/${version}/gate-hints`);
  }

  async getAgentGateHints(agentKey: string, version: number): Promise<PublicationGateHints> {
    return await this.fetchJson(`/v1/agents/${encodeURIComponent(agentKey)}/versions/${version}/gate-hints`);
  }

  async listDeFactoTerms(opts?: { status?: DeFactoTermDetails['status'] }): Promise<{ terms: DeFactoTermDetails[] }> {
    return await this.fetchJson(`/v1/de-facto-terms${opts?.status ? `?status=${opts.status}` : ''}`);
  }

  async reviewDeFactoTerm(
    term: string,
    input: ReviewDeFactoTermInput,
    apiToken: string,
  ): Promise<DeFactoTermDetails> {
    return await this.fetchJson(
      `/v1/de-facto-terms/${encodeURIComponent(term)}/review`,
      {
        method: 'POST',
        body: JSON.stringify(input),
      },
      apiToken,
    );
  }

  async listPendingReviews(): Promise<{ pending: PendingReviewItem[] }> {
    return await this.fetchJson('/v1/reviews/pending');
  }

  async listAgentVersions(agentKey: string): Promise<{ versions: AgentVersionDetails[] }> {
    return await this.fetchJson(`/v1/agents/${encodeURIComponent(agentKey)}/versions`);
  }

  async reviewSkillVersion(
    skillKey: string,
    version: number,
    input: ReviewVersionInput,
    apiToken: string,
  ): Promise<ReviewOperationResult> {
    return await this.fetchJson(
      `/v1/skills/${encodeURIComponent(skillKey)}/versions/${version}/review`,
      {
        method: 'POST',
        body: JSON.stringify(input),
      },
      apiToken,
    );
  }

  async reviewAgentVersion(
    agentKey: string,
    version: number,
    input: ReviewVersionInput,
    apiToken: string,
  ): Promise<ReviewOperationResult> {
    return await this.fetchJson(
      `/v1/agents/${encodeURIComponent(agentKey)}/versions/${version}/review`,
      {
        method: 'POST',
        body: JSON.stringify(input),
      },
      apiToken,
    );
  }

  async getArtifactJson(sha256: string): Promise<unknown | null> {
    const res = await (this.deps.fetchFn ?? fetch)(
      new URL(`/v1/artifacts/${encodeURIComponent(sha256)}`, this.deps.apiOrigin),
      { headers: { accept: 'application/json' } },
    );
    if (res.status === 404) {
      // Evidence artifacts are best-effort on the review surface: a missing
      // artifact renders as "unavailable", not as a page error.
      return null;
    }
    if (!res.ok) {
      const errorBody = (await res.json().catch(() => undefined)) as
        | { error?: { code?: string; message?: string } }
        | undefined;
      throw new RegistryApiError(
        errorBody?.error?.message ?? `Registry API request failed (${res.status})`,
        res.status,
        errorBody?.error?.code,
      );
    }
    const text = await res.text();
    try {
      return JSON.parse(text) as unknown;
    } catch {
      return null;
    }
  }

  async getSkillProvenance(skillKey: string, version: number): Promise<ProvenanceRecord> {
    return await this.fetchJson(
      `/v1/skills/${encodeURIComponent(skillKey)}/versions/${version}/provenance`,
    );
  }

  async getAgentProvenance(agentKey: string, version: number): Promise<ProvenanceRecord> {
    return await this.fetchJson(
      `/v1/agents/${encodeURIComponent(agentKey)}/versions/${version}/provenance`,
    );
  }

  async listTasks(opts?: {
    limit?: number;
    offset?: number;
    operation?: string;
    skill_key?: string;
    agent_key?: string;
  }): Promise<RegistryTaskList> {
    const params = new URLSearchParams();
    if (opts?.limit !== undefined) params.set('limit', String(opts.limit));
    if (opts?.offset !== undefined) params.set('offset', String(opts.offset));
    if (opts?.operation !== undefined) params.set('operation', opts.operation);
    if (opts?.skill_key !== undefined) params.set('skill_key', opts.skill_key);
    if (opts?.agent_key !== undefined) params.set('agent_key', opts.agent_key);
    const query = params.toString();
    return await this.fetchJson(`/v1/tasks${query ? `?${query}` : ''}`);
  }

  async getTask(taskUrn: string): Promise<RegistryTask> {
    return await this.fetchJson(`/v1/tasks/${encodeURIComponent(taskUrn)}`);
  }

  async searchRegistry(input: {
    query: string;
    type: 'skill' | 'agent' | 'all';
    mode: 'keyword' | 'semantic';
    limit?: number;
  }): Promise<RegistrySearchResult> {
    const params = new URLSearchParams({ query: input.query, type: input.type, mode: input.mode });
    if (input.limit !== undefined) params.set('limit', String(input.limit));
    return await this.fetchJson(`/v1/search?${params.toString()}`);
  }

  async setSkillTags(skillKey: string, tags: string[], apiToken: string): Promise<{ tags: string[] }> {
    const result = await this.fetchJson<{ skill_key: string; tags: string[] }>(
      `/v1/skills/${encodeURIComponent(skillKey)}/tags`,
      { method: 'PUT', body: JSON.stringify({ tags }) },
      apiToken,
    );
    return { tags: result.tags };
  }

  async setAgentTags(agentKey: string, tags: string[], apiToken: string): Promise<{ tags: string[] }> {
    const result = await this.fetchJson<{ agent_key: string; tags: string[] }>(
      `/v1/agents/${encodeURIComponent(agentKey)}/tags`,
      { method: 'PUT', body: JSON.stringify({ tags }) },
      apiToken,
    );
    return { tags: result.tags };
  }

  private async postSkillVersionAction(
    action: 'validate' | 'revalidate' | 'publish' | 'promote' | 'deprecate' | 'certify' | 'recertify',
    skillKey: string,
    version: number,
    input: SkillVersionOperationInput,
    apiToken: string,
  ): Promise<SkillLifecycleOperationResult> {
    return await this.fetchJson(
      `/v1/skills/${encodeURIComponent(skillKey)}/versions/${version}/${action}`,
      {
        method: 'POST',
        body: JSON.stringify(input),
      },
      apiToken,
    );
  }

  private async postAgentVersionAction(
    action: 'revalidate' | 'recertify',
    agentKey: string,
    version: number,
    input: AgentVersionOperationInput,
    apiToken: string,
  ): Promise<SkillLifecycleOperationResult> {
    return await this.fetchJson(
      `/v1/agents/${encodeURIComponent(agentKey)}/versions/${version}/${action}`,
      {
        method: 'POST',
        body: JSON.stringify(input),
      },
      apiToken,
    );
  }
}

function listQuery(opts?: { limit?: number; offset?: number; sort?: 'default' | 'trust'; tag?: string }): string {
  if (
    !opts ||
    (opts.limit === undefined && opts.offset === undefined && opts.sort === undefined && opts.tag === undefined)
  ) {
    return '';
  }
  const params = new URLSearchParams();
  if (opts.limit !== undefined) params.set('limit', String(opts.limit));
  if (opts.offset !== undefined) params.set('offset', String(opts.offset));
  if (opts.sort !== undefined) params.set('sort', opts.sort);
  if (opts.tag !== undefined) params.set('tag', opts.tag);
  const qs = params.toString();
  return qs ? `?${qs}` : '';
}
