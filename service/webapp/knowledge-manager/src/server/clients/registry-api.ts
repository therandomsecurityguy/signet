import { createHash } from 'node:crypto';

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
export type AttentionCategory =
  | 'trust_roots'
  | 'recertification'
  | 'ontology'
  | 'reviews'
  | 'advisories'
  | 'transparency';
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

export type WebhookSubscription = {
  subscription_id: string;
  subscription_urn: string;
  endpoint_url: string;
  event_types: string[];
  publication_urns: string[];
  logical_keys: string[];
  enabled: boolean;
  cursor_position: number;
  created_at: string;
  updated_at: string;
  created_by: string;
};

export type WebhookGovernanceEvent = {
  position: number;
  event_artifact_urn: string;
  event_sha256: string;
  event_type: string;
  occurred_at: string;
  actor: string;
  logical_urn: string;
  entity_type: string;
  publication_urn: string;
  task_urn: string;
  policy_version?: string;
  ontology_version?: string;
  envelope_sha256?: string;
  job_origin?: string;
  job_id?: string;
  job_window_key?: string;
  policy_snapshot_sha256?: string;
};

export type WebhookDelivery = {
  delivery_id: string;
  delivery_urn: string;
  subscription_id: string;
  subscription_urn: string;
  generation: number;
  replay_of_delivery_urn?: string;
  event: WebhookGovernanceEvent;
  status: 'pending' | 'retrying' | 'succeeded' | 'dead';
  attempt_count: number;
  max_attempts: number;
  next_attempt_at: string;
  created_at: string;
  last_attempt_at?: string;
  delivered_at?: string;
  last_http_status?: number;
  last_error_code?: string;
};

export type TrustRootPostureKey = {
  key_ref: string;
  key_urn: string;
  algorithm: string;
  trust_status: string;
  owner?: string;
  valid_from?: string;
  valid_to?: string;
  days_until_expiry: number | null;
  supersedes_key_ref?: string;
  superseded_by_key_ref?: string;
  superseded_at?: string;
  revoked_at?: string;
  rotation_evidence: Array<{
    artifact_urn: string;
    sha256: string;
    rotated_at: string;
  }>;
};

export type TrustRootPostureAttentionItem = {
  key_ref: string;
  reason: 'expiring_soon' | 'expired' | 'superseded_without_successor' | 'revoked';
  detail: string;
};

export type TrustRootPosture = {
  evaluated_at: string;
  expiring_within_days: number;
  keys: TrustRootPostureKey[];
  attention: TrustRootPostureAttentionItem[];
};

export type TransparencyLogSummary = {
  log_urn: string;
  log_id: string;
  origin: string;
  checkpoint_key_ref: string;
  trust_status?: string;
  revoked_at?: string;
  revoked_by?: string;
  revoked_reason?: string;
};

export type TransparencyLogCheckpoint = {
  checkpoint_artifact_urn: string;
  sha256?: string;
  tree_size: number;
  root_hash: string;
  checkpoint_body: string;
  checkpoint_signature: string;
  checkpoint_signature_valid: boolean;
  append_only_verified?: boolean;
  witness_quorum_satisfied?: boolean;
};

export type TransparencyLogWitness = {
  witness_urn: string;
  witness_id: string;
  key_ref: string;
  trust_status?: string;
  revoked_at?: string;
  revoked_by?: string;
  revoked_reason?: string;
};

export type TransparencyWitnessPolicyRecord = {
  policy_version: number;
  artifact_urn: string;
  sha256: string;
  log_id: string;
  policy: {
    required_quorum: number;
    allowed_witness_ids: string[];
    allowed_witness_algorithms: string[];
    max_checkpoint_age_seconds: number | null;
  };
  created_by: string;
  created_at: string;
};

export type TransparencyWitnessPolicyEvaluation = {
  policy_version: number;
  policy_artifact_urn: string;
  policy_sha256: string;
  required_quorum: number;
  allowed_witness_ids: string[];
  allowed_witness_algorithms: string[];
  max_checkpoint_age_seconds: number | null;
  eligible_witness_ids: string[];
  eligible_witness_count: number;
  checkpoint_age_seconds: number | null;
  satisfied: boolean;
  violations: string[];
};

export type TransparencyLogDetails = {
  transparency_log: {
    urn: string;
    properties: Record<string, unknown>;
  };
  checkpoint_key?: {
    key_urn: string;
    key_ref: string;
  };
  current_checkpoint?: TransparencyLogCheckpoint;
  checkpoints: TransparencyLogCheckpoint[];
  witnesses: TransparencyLogWitness[];
  witness_policy?: TransparencyWitnessPolicyRecord;
};

export type TransparencyWitnessCheck = {
  witness_id: string;
  trusted_witness_resolved: boolean;
  trusted_key_resolved: boolean;
  signature_valid: boolean;
  note_cosignature_verified?: boolean;
  verification_status: 'verified' | 'missing_witness' | 'missing_key' | 'cryptographic_failure';
};

export type TransparencyDisagreement = {
  disagreement_id: string;
  log_id: string;
  kind:
    | 'same_size_different_root'
    | 'inconsistent_chain'
    | 'witness_disagreement'
    | 'witness_equivocation'
    | 'checkpoint_regression'
    | 'quorum_drift';
  left_checkpoint_artifact_urn: string;
  right_checkpoint_artifact_urn: string;
  reason: string;
  occurred_at?: string;
  tree_size?: number;
  source_ids?: string[];
};

export type TransparencyCheckpointChainEntry = {
  checkpoint_artifact_urn: string;
  tree_size: number;
  root_hash: string;
  body_binding_verified: boolean;
  checkpoint_signature_verified: boolean | null;
};

export type TransparencyCheckpointChainLink = {
  from_checkpoint_artifact_urn: string;
  to_checkpoint_artifact_urn: string;
  from_tree_size: number;
  to_tree_size: number;
  relation: 'same_tree_size' | 'growth';
  root_consistent: boolean;
  consistency_proof_artifact_urn?: string;
  consistency_proof_verified: boolean | null;
  reason?: string;
};

export type TransparencyCheckpointChain = {
  status:
    | 'verified'
    | 'empty'
    | 'missing_checkpoint_key'
    | 'checkpoint_invalid'
    | 'consistency_failure';
  verified: boolean;
  total_checkpoints: number;
  body_bindings_verified: boolean;
  checkpoint_signatures_verified: boolean | null;
  consistency_links_verified: boolean;
  entries: TransparencyCheckpointChainEntry[];
  links: TransparencyCheckpointChainLink[];
};

export type TransparencyObservationSourceProvenance = {
  source_key: string;
  observed_from_type: 'log' | 'witness' | 'distributor' | 'peer';
  observed_from_id: string;
  observations: number;
  distinct_roots: number;
  tree_sizes: number[];
  min_tree_size: number;
  max_tree_size: number;
  latest_tree_size: number;
  latest_root_hash: string;
  latest_observed_at: string;
  latest_observation_artifact_urn: string;
  source_channels: string[];
  observer_ids: string[];
  observer_types: string[];
  max_relay_hop_count?: number;
  conflicting_tree_sizes: number[];
  equivocation_detected: boolean;
  regression_detected: boolean;
};

export type TransparencySplitViewForensics = {
  status:
    | 'no_evidence'
    | 'consistent'
    | 'conflicting_roots'
    | 'source_regression'
    | 'disagreement_detected';
  checkpoints: number;
  observations: number;
  evidence_sources: number;
  observation_sources: number;
  distinct_roots: number;
  conflicting_tree_sizes: number[];
  conflicting_sources: string[];
  equivocating_sources: string[];
  regressing_sources: string[];
  witness_equivocation_ids: string[];
  disagreement_kinds: string[];
};

export type TransparencyLogVerification = {
  transparency_log: Omit<TransparencyLogDetails, 'checkpoints'>;
  checkpoint_signature_valid: boolean;
  checkpoint_consistency_verified: boolean;
  trusted_checkpoint_key_resolved: boolean;
  witness_quorum_required: number;
  witness_quorum_met: boolean;
  witness_checks: TransparencyWitnessCheck[];
  witness_policy?: TransparencyWitnessPolicyEvaluation;
  checkpoint_chain: TransparencyCheckpointChain;
  checkpoint_history: TransparencyLogCheckpoint[];
  observations: Array<Record<string, unknown>>;
  observation_provenance: TransparencyObservationSourceProvenance[];
  split_view: TransparencySplitViewForensics;
  disagreements: TransparencyDisagreement[];
  gossip_events: Array<Record<string, unknown>>;
  verification_status:
    | 'verified'
    | 'log_revoked'
    | 'log_untrusted'
    | 'missing_checkpoint'
    | 'missing_checkpoint_key'
    | 'checkpoint_signature_invalid'
    | 'consistency_failure'
    | 'witness_quorum_unmet'
    | 'witness_policy_unmet';
};

export type TransparencyTimelineEvent = {
  event_id: string;
  kind: 'checkpoint' | 'observation' | 'witness_attestation' | 'gossip' | 'disagreement';
  occurred_at: string;
  summary: string;
  related_urns: string[];
};

export type TransparencyLogTimeline = {
  events: TransparencyTimelineEvent[];
};

export type AdvisorySeverity = 'low' | 'moderate' | 'high' | 'critical';

export type AdvisoryMatch = {
  publication_urn: string;
  entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
  logical_key: string;
  version: number;
  matched_by: 'artifact_sha256' | 'identifier';
  status: string;
  outcome: 'revoked' | 'already_revoked' | 'not_revocable' | 'reported';
};

export type AdvisoryRecord = {
  advisory_urn: string;
  advisory_sha256: string;
  advisory_id: string;
  source: string;
  severity: AdvisorySeverity;
  summary: string;
  published_at?: string;
  references: string[];
  signer: string;
  key_ref: string;
  algorithm: string;
  signature: string;
  signature_valid: boolean;
  mode: 'report' | 'enforce';
  ingested_at: string;
  matches: AdvisoryMatch[];
};

export type TransparencyWitnessLogCoverage = {
  log_id: string;
  log_trust_status?: string;
  checkpoints_witnessed: number;
  last_witnessed_at?: string;
};

export type TransparencyWitnessScoring = {
  score: number;
  components: {
    breadth: number;
    participation: number;
    recency: number;
  };
  weights: {
    breadth: number;
    participation: number;
    recency: number;
  };
  evidence: {
    logs_attached: number;
    logs_total: number;
    logs_witnessed: number;
    checkpoints_witnessed: number;
    checkpoints_available: number;
    last_witnessed_at?: string;
    newest_checkpoint_at?: string;
  };
};

export type TransparencyWitnessCoverageEntry = {
  witness_id: string;
  trust_status?: string;
  revoked_at?: string;
  revoked_by?: string;
  revoked_reason?: string;
  logs: TransparencyWitnessLogCoverage[];
  logs_witnessed: number;
  checkpoints_witnessed: number;
  last_witnessed_at?: string;
  scoring?: TransparencyWitnessScoring;
};

export type TransparencyWitnessCoverage = {
  totals: {
    logs: number;
    witnesses: number;
    cross_log_witnesses: number;
  };
  witnesses: TransparencyWitnessCoverageEntry[];
};

export type GovernanceTransparencyMissingAnchor = {
  leaf_index: number;
  event_artifact_urn: string;
};

export type GovernanceTransparencyRecordMismatch = {
  companion_leaf_index: number;
  companion_leaf_hash: string;
  derived_leaf_hash: string;
};

export type GovernanceTransparencyComparison = {
  log_id: string;
  internal_tree_size: number;
  companion_tree_size: number;
  internal_events_anchored: number;
  missing_anchors: GovernanceTransparencyMissingAnchor[];
  missing_anchor_count: number;
  companion_records_verified: number;
  companion_record_mismatches: GovernanceTransparencyRecordMismatch[];
  status: 'consistent' | 'companion_empty' | 'divergent';
  compared_at: string;
};

export type GovernanceEvent = {
  position: number;
  event_artifact_urn: string;
  event_sha256: string;
  event_type: string;
  occurred_at: string;
  actor: string;
  logical_urn: string;
  entity_type: string;
  publication_urn: string;
  task_urn: string;
  policy_version?: string;
  ontology_version?: string;
  envelope_sha256?: string;
  job_origin?: string;
  job_id?: string;
  job_window_key?: string;
  policy_snapshot_sha256?: string;
};

export type GovernanceEventPage = {
  events: GovernanceEvent[];
  latest_position: number | null;
};

export type TufRole = 'root' | 'targets' | 'snapshot' | 'timestamp' | 'mirrors';

export type TufMetadataDetails = {
  repository_id: string;
  role: TufRole;
  version: number;
  document_sha256: string;
  signed_sha256: string;
  length: number;
  expires: string;
  accepted_at: string;
  actor: string;
  request_id: string;
  valid_signature_count: number;
  threshold: number;
  role_name?: string;
  root_version?: number;
  root_sha256?: string;
};

export type TufDelegatedTargetsStatus = {
  role_name: string;
  valid: boolean;
  details: TufMetadataDetails;
};

export type TufExpiryPosture = {
  expires: string;
  remaining_seconds: number;
  state: 'ok' | 'expiring' | 'expired';
};

export type TufRepositoryStatus = {
  repository_id: string;
  profile: 'signet-root-targets-v1';
  consistent_snapshot?: boolean;
  root?: TufMetadataDetails;
  targets?: TufMetadataDetails;
  snapshot?: TufMetadataDetails;
  timestamp?: TufMetadataDetails;
  mirrors?: TufMetadataDetails;
  delegated_targets?: TufDelegatedTargetsStatus[];
  root_valid: boolean;
  targets_valid: boolean;
  snapshot_valid: boolean;
  timestamp_valid: boolean;
  mirrors_valid: boolean;
  expiry_posture?: {
    timestamp?: TufExpiryPosture;
    snapshot?: TufExpiryPosture;
  };
  external_updater?: {
    compatible: boolean;
    blockers: string[];
    metadata_base_path: string;
    target_base_path: string;
    target_filename_style: 'hash_prefixed_basename' | 'logical_path';
  };
};

export type TufTargetVerification = {
  repository_id: string;
  target_path: string;
  valid: boolean;
  reason: string;
  root_version?: number;
  targets_role?: string;
  targets_version?: number;
  target_sha256?: string;
  publication_urn?: string;
  publication_verification_status?: string;
  artifact_digest_checks?: Array<{ sha256: string; valid: boolean }>;
};

export type TufMetadataFetch = {
  repository_id: string;
  role: TufRole;
  role_name?: string;
  document: Record<string, unknown>;
  sha256: string;
  content_digest: string;
  digest_verified: boolean;
};

export type TufTargetContentFetch = {
  repository_id: string;
  target_path: string;
  document: Record<string, unknown>;
  sha256: string;
  content_digest: string;
  digest_verified: boolean;
};

export type GovernanceLogLeaf = {
  leaf_index: number;
  leaf_hash: string;
  event_artifact_urn?: string;
};

export type GovernanceLogState = {
  log_id: string;
  tree_size: number;
  root_hash: string | null;
  updated_at?: string;
  leaves: GovernanceLogLeaf[];
};

export type GovernanceLogProof = {
  log_id: string;
  leaf_index: number;
  tree_size: number;
  leaf_hash: string;
  proof_hashes: string[];
  root_hash: string;
  event_artifact_urn?: string;
};

export type GovernanceLogReplay = {
  log_id: string;
  tree_size: number;
  recorded_root_hash: string | null;
  recomputed_root_hash: string | null;
  consistent: boolean;
};

export type TrustedPublicKeySummary = {
  key_urn: string;
  key_ref: string;
  algorithm: string;
  trust_status?: string;
  owner?: string;
};

export type TrustedPublicKeyArtifactRef = {
  artifact_urn: string;
  sha256?: string;
};

export type TrustedPublicKeyDetails = {
  public_key: {
    urn: string;
    properties: Record<string, unknown>;
  };
  artifacts: TrustedPublicKeyArtifactRef[];
};

export type TimeAwareSummary = {
  urn: string;
  properties: Record<string, unknown>;
};

export type TimeAwareCommitDetails = {
  commit: TimeAwareSummary;
  parent_commits: TimeAwareSummary[];
  child_commits: TimeAwareSummary[];
  manifests: TimeAwareSummary[];
  blobs: TimeAwareSummary[];
  refs: TimeAwareSummary[];
  tags: TimeAwareSummary[];
  workspaces: TimeAwareSummary[];
};

export type TimeAwareRefDetails = {
  ref: TimeAwareSummary;
  target_commit: TimeAwareSummary | null;
  target_commit_parents: TimeAwareSummary[];
};

export type TimeAwareRefHistory = {
  ref: TimeAwareSummary;
  pointer_version: number;
  history: TimeAwareSummary[];
};

export type TimeAwareTagDetails = {
  tag: TimeAwareSummary;
  target_commit: TimeAwareSummary | null;
  target_commit_parents: TimeAwareSummary[];
};

export type TimeAwareWorkspaceDetails = {
  workspace: TimeAwareSummary;
  base_commit: TimeAwareSummary | null;
  base_commit_parents: TimeAwareSummary[];
};

export type TimeAwareWorkspaceHistory = {
  workspace: TimeAwareSummary;
  pointer_version: number;
  history: TimeAwareSummary[];
};

export type TimeAwareArtifactManifestDetails = {
  manifest: TimeAwareSummary;
  blobs: TimeAwareSummary[];
  included_by_commits: TimeAwareSummary[];
};

export type TimeAwareManifestChange = {
  manifest_id: string;
  before: TimeAwareSummary;
  after: TimeAwareSummary;
};

export type TimeAwareBlobChange = {
  original_path: string;
  before: TimeAwareSummary;
  after: TimeAwareSummary;
};

export type TimeAwareManifestDelta = {
  added: TimeAwareSummary[];
  removed: TimeAwareSummary[];
  changed: TimeAwareManifestChange[];
  unchanged: TimeAwareSummary[];
};

export type TimeAwareBlobDelta = {
  added: TimeAwareSummary[];
  removed: TimeAwareSummary[];
  changed: TimeAwareBlobChange[];
  unchanged: TimeAwareSummary[];
};

export type TimeAwareCommitDiff = {
  commit: TimeAwareSummary;
  base_commit: TimeAwareSummary | null;
  manifests: TimeAwareManifestDelta;
  blobs: TimeAwareBlobDelta;
};

export type TimeAwareCommitAncestryNode = {
  commit: TimeAwareSummary;
  depth: number;
};

export type TimeAwareCommitAncestryEdge = {
  commit_urn: string;
  parent_commit_urn: string;
};

export type TimeAwareCommitAncestry = {
  commit: TimeAwareSummary;
  max_depth: number;
  max_nodes: number;
  truncated: boolean;
  ancestors: TimeAwareCommitAncestryNode[];
  parent_edges: TimeAwareCommitAncestryEdge[];
};

export type TimeAwareCommitDescendantNode = {
  commit: TimeAwareSummary;
  depth: number;
};

export type TimeAwareCommitChildEdge = {
  parent_commit_urn: string;
  child_commit_urn: string;
};

export type TimeAwareCommitDescendants = {
  commit: TimeAwareSummary;
  max_depth: number;
  max_nodes: number;
  truncated: boolean;
  descendants: TimeAwareCommitDescendantNode[];
  child_edges: TimeAwareCommitChildEdge[];
};

export type TimeAwareCommitMergeBaseEntry = {
  commit: TimeAwareSummary;
  depth_from_commit: number;
  depth_from_other: number;
};

export type TimeAwareCommitMergeBase = {
  commit: TimeAwareSummary;
  other_commit: TimeAwareSummary;
  max_depth: number;
  max_nodes: number;
  truncated: boolean;
  merge_bases: TimeAwareCommitMergeBaseEntry[];
};

export type TimeAwareCommitRangeEntry = {
  commit: TimeAwareSummary;
  depth: number;
};

export type TimeAwareCommitRange = {
  commit: TimeAwareSummary;
  base_commit: TimeAwareSummary;
  max_depth: number;
  max_nodes: number;
  truncated: boolean;
  commits: TimeAwareCommitRangeEntry[];
};

export type TimeAwarePointerTimelineEntry = {
  pointer_kind: 'ref' | 'workspace';
  pointer_name: string;
  pointer_urn: string;
  pointer_version: number;
  operation: string;
  author: string;
  recorded_at: string;
  target_commit_urn: string | null;
  previous_target_urn: string | null;
  status: string | null;
  previous_status: string | null;
  history_entry: TimeAwareSummary;
};

export type TimeAwarePointerTimeline = {
  entries: TimeAwarePointerTimelineEntry[];
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
};

export type TimeAwareArtifactManifestDiff = {
  manifest: TimeAwareSummary;
  base_manifest: TimeAwareSummary | null;
  blobs: TimeAwareBlobDelta;
};

export type TimeAwareGcJobDetails = {
  gc_job: TimeAwareSummary;
  retention_roots: TimeAwareSummary[];
};

export type TimeAwareGcJobExecutions = {
  gc_job: TimeAwareSummary;
  execution_version: number;
  executions: TimeAwareSummary[];
};

export type TimeAwareGcPlanReason = {
  code: string;
  detail: string;
  related_urns: string[];
};

export type TimeAwareGcPlanItem = {
  object: TimeAwareSummary;
  reasons: TimeAwareGcPlanReason[];
};

export type TimeAwareGcPlanBlocker = {
  blocker_kind: 'REF' | 'TAG' | 'WORKSPACE' | 'RETENTION_ROOT';
  blocker: TimeAwareSummary;
  reasons: TimeAwareGcPlanReason[];
};

export type TimeAwareGcPlanPreview = {
  retention_root: TimeAwareSummary;
  protected_commits: TimeAwareGcPlanItem[];
  protected_manifests: TimeAwareGcPlanItem[];
  protected_blobs: TimeAwareGcPlanItem[];
  candidate_manifests: TimeAwareGcPlanItem[];
  candidate_blobs: TimeAwareGcPlanItem[];
  blockers: TimeAwareGcPlanBlocker[];
};

export type TimeAwareGcReclamationCandidate = {
  urn: string;
  sha256: string;
  size_bytes: number;
};

export type TimeAwareGcReclamationGuardBlocker = {
  sha256: string;
  code: string;
  detail: string;
};

export type TimeAwareGcReclamationApprovalKeylessSignature = {
  identity: string;
  issuer: string;
  bundle_sha256: string;
};

export type TimeAwareGcReclamationApprovalSignature = {
  key_ref: string;
  algorithm: string;
  signature: string;
  payload_sha256: string;
  keyless?: TimeAwareGcReclamationApprovalKeylessSignature;
  verified: boolean;
};

export type TimeAwareGcReclamationApprovalSummary = {
  approval_version: number;
  execution_version: number;
  plan_digest: string;
  author: string;
  decision: 'approved' | 'rejected';
  note?: string;
  signature?: TimeAwareGcReclamationApprovalSignature;
  recorded_at: string;
};

export type TimeAwareGcJobReclamationPreview = {
  gc_job: TimeAwareSummary;
  execution_version: number;
  reclamation_version: number;
  plan_digest: string;
  reclaimable: boolean;
  approval_required: boolean;
  approval_mode: 'none' | 'latest' | 'quorum';
  approval_quorum: number;
  approval_approvers: string[];
  approval_policy_id: string | null;
  approval_policy_version: string | null;
  approval_policy_sha256: string | null;
  approval_require_signatures: boolean;
  approval_allowed_key_refs: string[];
  approval_satisfied: boolean;
  approval: TimeAwareGcReclamationApprovalSummary | null;
  candidate_blobs: TimeAwareGcReclamationCandidate[];
  candidate_count: number;
  candidate_bytes: number;
  blockers: TimeAwareGcPlanBlocker[];
  guard_blockers: TimeAwareGcReclamationGuardBlocker[];
  grace_period_days: number;
  grace_period_elapsed: boolean;
};

export type TimeAwareGcJobReclamations = {
  gc_job: TimeAwareSummary;
  reclamation_version: number;
  reclamations: TimeAwareSummary[];
};

export type TimeAwareGcJobReclamationApprovals = {
  gc_job: TimeAwareSummary;
  approval_version: number;
  approvals: TimeAwareSummary[];
};

export type TimeAwareRetentionRootAnalysis = {
  retention_root: TimeAwareSummary;
  direct_commits: TimeAwareSummary[];
  reachable_commits: TimeAwareSummary[];
  reachable_manifests: TimeAwareSummary[];
  direct_blobs: TimeAwareSummary[];
  reachable_blobs: TimeAwareSummary[];
  refs: TimeAwareSummary[];
  tags: TimeAwareSummary[];
  workspaces: TimeAwareSummary[];
};

export type RegistryArtifactRetention = {
  sha256: string;
  present: boolean;
  object_lock: {
    mode: 'GOVERNANCE' | 'COMPLIANCE' | null;
    retain_until: string | null;
    legal_hold: boolean | null;
  } | null;
  immutability_enforced: boolean;
};

export const ARTIFACT_PREVIEW_MAX_BYTES = 64 * 1024;

export type ArtifactBytesFetch = {
  sha256: string;
  preview_bytes: Uint8Array;
  byte_length: number;
  media_type: string;
  content_digest: string;
  etag: string | null;
};

export type RevalidationJobSummary = {
  urn: string;
  properties: Record<string, unknown>;
};

export type AttestationRecord = {
  artifact_urn: string;
  sha256: string;
  signer: string;
  key_ref: string;
  algorithm: string;
  predicate_type: string;
  signature_valid: boolean;
  subject_bound: boolean;
  subject_digests: string[];
  attached_at: string;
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
  supersedes_ontology_version?: string;
  superseded_by_ontology_versions: string[];
  ontology_kind: 'registry_shape' | 'skill_area';
  ontology_format: 'legacy-json-v1' | 'owl-turtle';
  reasoning_profile:
    | 'signet-owl-profile-v1'
    | 'signet-owl-profile-v2'
    | 'signet-owl-profile-v3'
    | 'signet-owl-profile-v4'
    | 'signet-owl-profile-v5'
    | 'signet-owl-profile-v6'
    | 'signet-owl-profile-v7'
    | 'signet-owl-profile-v8'
    | 'signet-owl-profile-v9'
    | 'signet-owl-profile-v10'
    | 'signet-owl-profile-v11'
    | 'signet-owl-profile-v12';
  normalized_axiom_counts: {
    concepts: number;
    subclass_relationships: number;
    disjoint_pairs: number;
    equivalences: number;
    subclass_expressions: number;
    properties?: number;
    property_restrictions?: number;
    individuals?: number;
    individual_assertions?: number;
    class_keys?: number;
  };
  imports: string[];
  canonical_rdf_sha256: string;
  canonical_rdf_artifact_urn: string;
  created_by: string;
  created_at: string;
  description?: string;
  ontology: unknown;
};

export type OntologyKind = 'registry_shape' | 'skill_area';
export type OntologyFormat = 'legacy-json-v1' | 'owl-turtle';
export type OntologyReasoningProfile =
  | 'signet-owl-profile-v1'
  | 'signet-owl-profile-v2'
  | 'signet-owl-profile-v3'
  | 'signet-owl-profile-v4'
  | 'signet-owl-profile-v5'
  | 'signet-owl-profile-v6'
  | 'signet-owl-profile-v7'
  | 'signet-owl-profile-v8'
  | 'signet-owl-profile-v9'
  | 'signet-owl-profile-v10'
  | 'signet-owl-profile-v11'
  | 'signet-owl-profile-v12';

export type OntologyCurrentTarget = {
  artifact_urn: string;
  sha256: string;
  ontology_version: string;
  ontology_kind: OntologyKind;
  ontology_format: OntologyFormat;
  canonical_rdf_sha256: string;
};

export type OntologyCurrentDeclaration = {
  declaration_id: string;
  declaration_urn: string;
  declaration_sha256: string;
  generation: number;
  ontology_kind: OntologyKind;
  action: 'declare' | 'clear';
  declared_by: string;
  declared_by_type: string;
  declared_at: string;
  rationale: string;
  previous_declaration_sha256: string | null;
  ontology_package: OntologyCurrentTarget | null;
};

export type OntologyCurrentStatus = {
  ontology_kind: OntologyKind;
  status: 'undeclared' | 'declared' | 'cleared' | 'invalid';
  current_declaration: OntologyCurrentDeclaration | null;
  current_ontology: OntologyCurrentTarget | null;
  history: OntologyCurrentDeclaration[];
  reason?: string;
};

export type OntologyCurrent = {
  ontology_current: OntologyCurrentStatus[];
};

export type OntologyDriftPackage = {
  artifact_urn: string;
  sha256: string;
  ontology_version: string;
  ontology_kind: OntologyKind;
  ontology_format: OntologyFormat;
  canonical_rdf_sha256: string;
};

export type OntologyDriftClassExpression =
  | { type: 'class'; id: string }
  | { type: 'union'; members: string[] }
  | { type: 'union'; operands: OntologyDriftClassExpression[] }
  | { type: 'intersection'; members: string[] }
  | { type: 'intersection'; operands: OntologyDriftClassExpression[] }
  | { type: 'complement'; id: string }
  | { type: 'complement'; operand: OntologyDriftClassExpression }
  | {
      type: 'restriction';
      property: string;
      quantifier: 'some' | 'all';
      target: string;
    }
  | {
      type: 'restriction';
      property: string;
      quantifier: 'some' | 'all';
      operand: OntologyDriftClassExpression;
    }
  | { type: 'hasSelf'; property: string }
  | {
      type: 'cardinality';
      property: string;
      kind: 'min' | 'max' | 'exact';
      value: number;
      target?: string;
    }
  | {
      type: 'dataRestriction';
      property: string;
      quantifier: 'some' | 'all';
      datatype: string;
    }
  | { type: 'dataHasValue'; property: string; value: string; datatype: string }
  | {
      type: 'dataCardinality';
      property: string;
      kind: 'min' | 'max' | 'exact';
      value: number;
      datatype?: string;
    }
  | { type: 'objectHasValue'; property: string; individual: string }
  | { type: 'oneOf'; individuals: string[] };

export type OntologyDriftIndividualDefinition = {
  id: string;
  types: string[];
};

export type OntologyDriftObjectAssertion = {
  subject: string;
  property: string;
  object: string;
};

export type OntologyDriftDataAssertion = {
  subject: string;
  property: string;
  value: string;
  datatype: string;
};

export type OntologyDriftClassKey = {
  class_id: string;
  properties: string[];
};

export type OntologyDriftPropertyDefinition = {
  id: string;
  kind?: 'object' | 'data';
  label: string | null;
  super_properties: string[];
  equivalent_properties?: string[];
  inverse_of?: string;
  characteristics?: Array<
    | 'functional'
    | 'inverse_functional'
    | 'transitive'
    | 'symmetric'
    | 'asymmetric'
    | 'reflexive'
    | 'irreflexive'
  >;
  disjoint_properties?: string[];
  property_chains?: string[][];
  domain: string[];
  range: string[];
};

export type OntologyDriftEquivalence = {
  class_id: string;
  expression: OntologyDriftClassExpression;
};

export type OntologyDriftSubclassExpression = {
  class_id: string;
  expression: OntologyDriftClassExpression;
};

export type OntologyDriftChanges = {
  added_concepts: string[];
  removed_concepts: string[];
  label_changes: Array<{
    concept_id: string;
    base_label: string | null;
    target_label: string | null;
  }>;
  added_parent_relationships: Array<{
    concept_id: string;
    parent_id: string;
  }>;
  removed_parent_relationships: Array<{
    concept_id: string;
    parent_id: string;
  }>;
  alias_changes?: Array<{
    concept_id: string;
    base_aliases: string[];
    target_aliases: string[];
  }>;
  added_disjoint_pairs: Array<[string, string]>;
  removed_disjoint_pairs: Array<[string, string]>;
  added_equivalences?: OntologyDriftEquivalence[];
  removed_equivalences?: OntologyDriftEquivalence[];
  added_subclass_expressions?: OntologyDriftSubclassExpression[];
  removed_subclass_expressions?: OntologyDriftSubclassExpression[];
  added_properties?: OntologyDriftPropertyDefinition[];
  removed_properties?: OntologyDriftPropertyDefinition[];
  changed_properties?: Array<{
    property_id: string;
    base: OntologyDriftPropertyDefinition;
    target: OntologyDriftPropertyDefinition;
  }>;
  added_individuals?: OntologyDriftIndividualDefinition[];
  removed_individuals?: OntologyDriftIndividualDefinition[];
  changed_individuals?: Array<{
    individual_id: string;
    base: OntologyDriftIndividualDefinition;
    target: OntologyDriftIndividualDefinition;
  }>;
  added_individual_same_as?: Array<[string, string]>;
  removed_individual_same_as?: Array<[string, string]>;
  added_individual_different_from?: Array<[string, string]>;
  removed_individual_different_from?: Array<[string, string]>;
  added_object_property_assertions?: OntologyDriftObjectAssertion[];
  removed_object_property_assertions?: OntologyDriftObjectAssertion[];
  added_data_property_assertions?: OntologyDriftDataAssertion[];
  removed_data_property_assertions?: OntologyDriftDataAssertion[];
  added_class_keys?: OntologyDriftClassKey[];
  removed_class_keys?: OntologyDriftClassKey[];
};

export type OntologyDriftChangeCounts = {
  added_concepts: number;
  removed_concepts: number;
  label_changes: number;
  added_parent_relationships: number;
  removed_parent_relationships: number;
  alias_changes?: number;
  added_disjoint_pairs: number;
  removed_disjoint_pairs: number;
  added_equivalences?: number;
  removed_equivalences?: number;
  added_subclass_expressions?: number;
  removed_subclass_expressions?: number;
  added_properties?: number;
  removed_properties?: number;
  changed_properties?: number;
  added_individuals?: number;
  removed_individuals?: number;
  changed_individuals?: number;
  added_individual_same_as?: number;
  removed_individual_same_as?: number;
  added_individual_different_from?: number;
  removed_individual_different_from?: number;
  added_object_property_assertions?: number;
  removed_object_property_assertions?: number;
  added_data_property_assertions?: number;
  removed_data_property_assertions?: number;
  added_class_keys?: number;
  removed_class_keys?: number;
};

export type OntologyDriftReport = {
  advisory: true;
  read_only: true;
  ontology_kind: OntologyKind;
  status: 'compared' | 'undeclared' | 'cleared' | 'invalid';
  base_ontology: OntologyDriftPackage;
  target_ontology: OntologyDriftPackage | null;
  target_source: 'explicit' | 'current' | null;
  current_declaration_sha256: string | null;
  authoring_format_changed: boolean | null;
  reasoning_profile_changed?: boolean;
  semantic_digest_changed: boolean | null;
  drift_detected: boolean | null;
  changes: OntologyDriftChanges | null;
  changes_truncated: boolean;
  change_counts: OntologyDriftChangeCounts | null;
  changes_sha256: string | null;
  reason?: string;
};

export type OntologyImpactLifecycle = 'certified' | 'deprecated' | 'all';
export type OntologyImpactEntityType = 'skill' | 'agent' | 'all';

export type OntologyRecertificationImpactCurrent = {
  ontology_kind: OntologyKind;
  status: 'undeclared' | 'declared' | 'cleared' | 'invalid';
  declaration_sha256: string | null;
  ontology_package: OntologyDriftPackage | null;
  reason?: string;
};

export type OntologyRecertificationImpactCounts = {
  scanned_count: number;
  skipped_count: number;
  unbound_count: number;
  evidence_invalid_count: number;
  evidence_mismatch_count: number;
  aligned_count: number;
  impacted_count: number;
  unreadable_count: number;
};

export type OntologyRecertificationImpactDriftRef = {
  bound_ontology_version: string;
  changes_sha256: string | null;
};

export type OntologyRecertificationImpactDriftReport = {
  bound_ontology_version: string;
  report: OntologyDriftReport;
};

export type OntologyRecertificationImpactItem = {
  publication_urn: string;
  entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
  logical_key: string;
  version: number;
  lifecycle_status: 'certified' | 'deprecated';
  certified_at: string | null;
  certification_expires_at: string | null;
  version_ontology_version: string | null;
  certification_ontology_version: string | null;
  bound_ontology_version: string;
  certification_policy_version: string | null;
  certification_evidence_artifact_urn: string;
  certification_evidence_sha256: string;
  binding_source: 'exact_certification_snapshot';
  assessment: 'drift_detected' | 'ontology_unreadable' | 'evidence_mismatch';
  reasons: string[];
  drift_ref: OntologyRecertificationImpactDriftRef | null;
  reason?: string;
};

export type OntologyRecertificationImpact = {
  advisory: true;
  read_only: true;
  automatic_recertification: false;
  evaluated: boolean;
  ontology_kind: OntologyKind;
  lifecycle: OntologyImpactLifecycle;
  base_ontology_version: string | null;
  current: OntologyRecertificationImpactCurrent;
  counts: OntologyRecertificationImpactCounts;
  items: OntologyRecertificationImpactItem[];
  drift_reports: OntologyRecertificationImpactDriftReport[];
  total: number;
  limit: number;
  offset: number;
};

export type PublishedOntologyImpactItem = {
  publication_urn: string;
  entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
  logical_key: string;
  version: number;
  lifecycle_status: 'published' | 'deprecated';
  published_at: string | null;
  version_ontology_version: string | null;
  version_policy_version: string | null;
  validation_policy_version: string;
  validation_policy_package_artifact_urn: string;
  validation_policy_package_sha256: string;
  bound_ontology_version: string;
  validated_at: string;
  validation_evidence_artifact_urn: string;
  validation_evidence_sha256: string;
  binding_source: 'exact_validation_report_snapshot';
  assessment: 'drift_detected' | 'ontology_unreadable' | 'evidence_mismatch';
  reasons: string[];
  drift_ref: OntologyRecertificationImpactDriftRef | null;
  reason?: string;
};

export type PublishedOntologyImpact = {
  advisory: true;
  read_only: true;
  automatic_recertification: false;
  automatic_certification: false;
  assessment_scope: 'published_validation_report';
  evidence_kind: 'validation_report';
  evaluated: boolean;
  ontology_kind: OntologyKind;
  target_source: 'current' | 'explicit';
  target_ontology: OntologyDriftPackage | null;
  current: OntologyRecertificationImpactCurrent;
  item: PublishedOntologyImpactItem | null;
  drift_reports: OntologyRecertificationImpactDriftReport[];
};

export type LatestPublishedOntologyImpactItem = Omit<
  PublishedOntologyImpactItem,
  'assessment'
> & {
  assessment: PublishedOntologyImpactItem['assessment'] | 'aligned';
  selection_basis: 'latest_strict_report_by_validated_at_then_artifact_urn';
  candidate_reports: number;
  skipped_reports: number;
};

export type LatestPublishedOntologyImpact = {
  advisory: true;
  read_only: true;
  automatic_recertification: false;
  automatic_certification: false;
  assessment_scope: 'published_validation_report';
  evidence_kind: 'validation_report';
  evaluated: boolean;
  selection: 'latest_strict_report_per_published_version';
  ontology_kind: OntologyKind;
  target_source: 'current' | 'explicit';
  target_ontology: OntologyDriftPackage | null;
  current: OntologyRecertificationImpactCurrent;
  status: 'complete' | 'truncated' | 'concurrent_modification' | 'not_evaluated';
  truncated: boolean;
  truncation: {
    reason: string;
    budget: number | null;
    observed: number | null;
  } | null;
  items: LatestPublishedOntologyImpactItem[];
  total: number;
  limit: number;
  offset: number;
  scanned_versions: number;
  versions_with_selected_report: number;
  versions_without_strict_report: number;
  candidate_reports: number;
  verified_reports: number;
  skipped_reports: number;
  aligned_versions: number;
  drift_detected_versions: number;
  evidence_mismatch_versions: number;
  ontology_unreadable_versions: number;
  selection_sha256: string;
  reason?: string;
};

export type PolicyPackageGates = {
  require_human_review: boolean;
  require_validation: boolean;
  require_signature: boolean;
  require_trusted_publisher: boolean;
  require_build_provenance: boolean;
  require_sbom: boolean;
  require_pqc_signature: boolean;
  required_ontology_version: string | null;
};

export type PolicyReclamationApprovalRule = {
  quorum: number;
  require_signed_approvals: boolean;
  allowed_approver_key_refs?: string[];
};

export type PolicyRecertificationRenewalRule = {
  auto_renew: boolean;
  max_certifications_per_run?: number;
  minimum_days_since_certified: number;
  require_review: boolean;
  allowed_entities: Array<'skill' | 'agent'>;
  expiry_window_days?: number;
  allow_ontology_drift: boolean;
};

export type PolicyPackageDetails = {
  artifact_urn: string;
  sha256: string;
  policy_version: string;
  created_by: string;
  created_at: string;
  description?: string;
  shapes_format: 'legacy-json-v1' | 'shacl-turtle';
  shapes: unknown;
  gates: PolicyPackageGates | null;
  reclamation_approval?: PolicyReclamationApprovalRule | null;
  recertification_renewal?: PolicyRecertificationRenewalRule | null;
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
  origin?: 'draft_validation' | 'runtime_observation' | 'mixed';
  runtime_observation_count?: number;
  reviewed_by?: string;
  reviewed_at?: string;
  promoted_into_ontology_version?: string;
};

export type DeFactoSourceCounts = {
  mcp_search: number;
  api_search: number;
  mcp_load: number;
  custom: number;
};

export type DeFactoPrincipalBucket = '0' | '1' | '2' | '3-5' | '6-10' | '11+';

export type DeFactoVocabularyTotals = {
  versions_analyzed: number;
  versions_with_claims: number;
  versions_without_ontology: number;
  claims_total: number;
  distinct_claims: number;
  bound_claims: number;
  unbound_claims: number;
};

export type DeFactoTermCandidateAnalysis = {
  term: string;
  occurrences: number;
  bound_in: string[];
  unbound_in: string[];
  example_version_urns: string[];
  origin?: 'draft_validation' | 'runtime_observation' | 'mixed';
  runtime_observations?: number;
  runtime_sources?: DeFactoSourceCounts;
  runtime_first_observed_at?: string | null;
  runtime_last_observed_at?: string | null;
  runtime_distinct_principals?: DeFactoPrincipalBucket;
};

export type DeFactoRuntimeOntologyAnalysis = {
  ontology_version: string;
  observations: number;
  bound_observations: number;
  unbound_observations: number;
  unclassified_observations: number;
  distinct_terms: number;
};

export type DeFactoRuntimeObservationSummary = {
  window_days: number | null;
  since: string | null;
  until: string | null;
  total_observations: number;
  distinct_terms: number;
  sources: DeFactoSourceCounts;
  first_observed_at: string | null;
  last_observed_at: string | null;
  distinct_principals: DeFactoPrincipalBucket;
  ontology_versions: DeFactoRuntimeOntologyAnalysis[];
};

export type DeFactoOntologyAnalysis = {
  ontology_version: string;
  versions_analyzed: number;
  claims_total: number;
  distinct_claims: number;
  unbound_claims: number;
  unbound_terms: string[];
};

export type DeFactoVocabularyAnalysis = {
  totals: DeFactoVocabularyTotals;
  candidates: DeFactoTermCandidateAnalysis[];
  ontology_versions: DeFactoOntologyAnalysis[];
  runtime_observations?: DeFactoRuntimeObservationSummary;
  filters?: {
    origin: 'draft_validation' | 'runtime_observation' | 'all';
    since: string | null;
    until: string | null;
    window_days: number | null;
  };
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
    expiringWithinDays?: number;
  }): Promise<AttentionInbox>;
  getTrustRootPosture(opts?: { expiringWithinDays?: number }): Promise<TrustRootPosture>;
  listTransparencyLogs(opts?: {
    limit?: number;
    offset?: number;
  }): Promise<{ transparency_logs: TransparencyLogSummary[] }>;
  getTransparencyLog(logId: string): Promise<TransparencyLogDetails>;
  getTransparencyLogVerification(logId: string): Promise<TransparencyLogVerification>;
  getTransparencyLogTimeline(logId: string): Promise<TransparencyLogTimeline>;
  getWitnessCoverage(opts?: {
    includeScoring?: boolean;
  }): Promise<TransparencyWitnessCoverage>;
  getGovernanceTransparencyComparison(): Promise<GovernanceTransparencyComparison>;
  listEvents(opts?: {
    eventType?: string;
    publicationUrn?: string;
    logicalKey?: string;
    since?: string;
    until?: string;
    afterPosition?: number;
    limit?: number;
  }): Promise<GovernanceEventPage>;
  getTufStatus(repositoryId: string): Promise<TufRepositoryStatus>;
  fetchTufMetadata(
    repositoryId: string,
    input: { role: TufRole; version?: number; roleName?: string },
  ): Promise<TufMetadataFetch>;
  fetchTufTargetContent(
    repositoryId: string,
    targetPath: string,
  ): Promise<TufTargetContentFetch>;
  verifyTufTarget(repositoryId: string, targetPath: string): Promise<TufTargetVerification>;
  getGovernanceLog(): Promise<GovernanceLogState>;
  getGovernanceLogProof(leafIndex: number): Promise<GovernanceLogProof>;
  replayGovernanceLog(): Promise<GovernanceLogReplay>;
  listCommits(opts?: {
    validAt?: string;
    transactionAsOf?: string;
  }): Promise<{ commits: TimeAwareSummary[] }>;
  getCommit(
    commitId: string,
    opts?: { validAt?: string; transactionAsOf?: string },
  ): Promise<TimeAwareCommitDetails>;
  getCommitDiff(
    commitId: string,
    opts?: { baseCommitId?: string; validAt?: string; transactionAsOf?: string },
  ): Promise<TimeAwareCommitDiff>;
  getCommitAncestry(
    commitId: string,
    opts?: {
      maxDepth?: number;
      maxNodes?: number;
      validAt?: string;
      transactionAsOf?: string;
    },
  ): Promise<TimeAwareCommitAncestry>;
  getCommitDescendants(
    commitId: string,
    opts?: {
      maxDepth?: number;
      maxNodes?: number;
      validAt?: string;
      transactionAsOf?: string;
    },
  ): Promise<TimeAwareCommitDescendants>;
  getCommitMergeBase(
    commitId: string,
    otherCommitId: string,
    opts?: {
      maxDepth?: number;
      maxNodes?: number;
      validAt?: string;
      transactionAsOf?: string;
    },
  ): Promise<TimeAwareCommitMergeBase>;
  getCommitRange(
    commitId: string,
    baseCommitId: string,
    opts?: {
      maxDepth?: number;
      maxNodes?: number;
      validAt?: string;
      transactionAsOf?: string;
    },
  ): Promise<TimeAwareCommitRange>;
  getPointerTimeline(opts?: {
    pointerKind?: 'ref' | 'workspace';
    pointerName?: string;
    author?: string;
    since?: string;
    until?: string;
    limit?: number;
    offset?: number;
    validAt?: string;
    transactionAsOf?: string;
  }): Promise<TimeAwarePointerTimeline>;
  listRefs(opts?: {
    commitUrn?: string;
    validAt?: string;
    transactionAsOf?: string;
  }): Promise<{ refs: TimeAwareSummary[] }>;
  getRef(
    refName: string,
    opts?: { validAt?: string; transactionAsOf?: string },
  ): Promise<TimeAwareRefDetails>;
  getRefHistory(
    refName: string,
    opts?: { validAt?: string; transactionAsOf?: string },
  ): Promise<TimeAwareRefHistory>;
  listTags(opts?: {
    commitUrn?: string;
    validAt?: string;
    transactionAsOf?: string;
  }): Promise<{ tags: TimeAwareSummary[] }>;
  getTag(
    tagName: string,
    opts?: { validAt?: string; transactionAsOf?: string },
  ): Promise<TimeAwareTagDetails>;
  listWorkspaces(opts?: {
    baseCommitUrn?: string;
    validAt?: string;
    transactionAsOf?: string;
  }): Promise<{ workspaces: TimeAwareSummary[] }>;
  getWorkspace(
    workspaceId: string,
    opts?: { validAt?: string; transactionAsOf?: string },
  ): Promise<TimeAwareWorkspaceDetails>;
  getWorkspaceHistory(
    workspaceId: string,
    opts?: { validAt?: string; transactionAsOf?: string },
  ): Promise<TimeAwareWorkspaceHistory>;
  listArtifactManifests(): Promise<{ manifests: TimeAwareSummary[] }>;
  getArtifactManifest(manifestId: string): Promise<TimeAwareArtifactManifestDetails>;
  getArtifactManifestDiff(
    manifestId: string,
    opts?: { baseManifestId?: string },
  ): Promise<TimeAwareArtifactManifestDiff>;
  listRetentionRoots(): Promise<{ retention_roots: TimeAwareSummary[] }>;
  analyzeRetentionRoot(
    rootId: string,
    opts?: { validAt?: string; transactionAsOf?: string },
  ): Promise<TimeAwareRetentionRootAnalysis>;
  previewGcPlan(
    rootId: string,
    opts?: { validAt?: string; transactionAsOf?: string },
  ): Promise<TimeAwareGcPlanPreview>;
  listGcJobs(): Promise<{ gc_jobs: TimeAwareSummary[] }>;
  getGcJob(jobId: string): Promise<TimeAwareGcJobDetails>;
  listGcJobExecutions(jobId: string): Promise<TimeAwareGcJobExecutions>;
  getGcJobReclamationPreview(jobId: string): Promise<TimeAwareGcJobReclamationPreview>;
  listGcJobReclamations(jobId: string): Promise<TimeAwareGcJobReclamations>;
  listGcJobReclamationApprovals(jobId: string): Promise<TimeAwareGcJobReclamationApprovals>;
  getArtifactRetention(sha256: string): Promise<RegistryArtifactRetention>;
  fetchArtifactBytes(sha256: string): Promise<ArtifactBytesFetch>;
  listSkillAttestations(
    skillKey: string,
    version: number,
  ): Promise<{ attestations: AttestationRecord[] }>;
  listAgentAttestations(
    agentKey: string,
    version: number,
  ): Promise<{ attestations: AttestationRecord[] }>;
  listRevalidationJobs(): Promise<{ jobs: RevalidationJobSummary[] }>;
  getRevalidationJob(jobId: string): Promise<{ revalidation_job: RevalidationJobSummary }>;
  listPublicKeys(opts?: {
    limit?: number;
    offset?: number;
  }): Promise<{ public_keys: TrustedPublicKeySummary[] }>;
  getPublicKey(keyRef: string): Promise<TrustedPublicKeyDetails>;
  listAdvisories(opts?: {
    limit?: number;
    offset?: number;
  }): Promise<{ advisories: AdvisoryRecord[] }>;
  getAdvisory(advisoryId: string): Promise<{ advisory: AdvisoryRecord }>;
  listWebhookSubscriptions(
    opts: { limit?: number; offset?: number } | undefined,
    apiToken: string,
  ): Promise<{ subscriptions: WebhookSubscription[] }>;
  getWebhookSubscription(subscriptionId: string, apiToken: string): Promise<WebhookSubscription>;
  listWebhookDeliveries(
    subscriptionId: string,
    opts: { limit?: number; offset?: number } | undefined,
    apiToken: string,
  ): Promise<{ deliveries: WebhookDelivery[] }>;
  getUsageSignal(input: {
    publicationUrn?: string;
    artifactSha256?: string;
  }): Promise<RegistryUsageSignal | null>;
  getUsageFeedback(input: {
    publicationUrn: string;
    windowDays?: 30 | 90;
  }): Promise<UsageFeedbackSummary>;
  listOntologyPackages(): Promise<{ ontology_packages: OntologyPackageDetails[] }>;
  getOntologyPackage(ontologyVersion: string): Promise<OntologyPackageDetails>;
  getOntologyCurrent(): Promise<OntologyCurrent>;
  getOntologyDrift(
    baseOntologyVersion: string,
    opts?: { targetOntologyVersion?: string },
  ): Promise<OntologyDriftReport>;
  getOntologyImpact(opts?: {
    ontologyKind?: OntologyKind;
    lifecycle?: OntologyImpactLifecycle;
    entityType?: OntologyImpactEntityType;
    baseOntologyVersion?: string;
    limit?: number;
    offset?: number;
  }): Promise<OntologyRecertificationImpact>;
  getPublishedOntologyImpact(input: {
    ontologyKind?: OntologyKind;
    publicationUrn: string;
    validationReportArtifactUrn: string;
    targetOntologyVersion?: string;
  }): Promise<PublishedOntologyImpact>;
  getLatestPublishedOntologyImpact(opts?: {
    ontologyKind?: OntologyKind;
    targetOntologyVersion?: string;
    entityType?: 'skill' | 'agent' | 'all';
    limit?: number;
    offset?: number;
  }): Promise<LatestPublishedOntologyImpact>;
  listPolicyPackages(): Promise<{ policy_packages: PolicyPackageDetails[] }>;
  getPolicyPackage(policyVersion: string): Promise<PolicyPackageDetails>;
  simulatePolicyPackage(
    policyVersion: string,
    input: { publication_urns: string[] },
    apiToken: string,
  ): Promise<PolicySimulationResult>;
  getSkillGateHints(skillKey: string, version: number): Promise<PublicationGateHints>;
  getAgentGateHints(agentKey: string, version: number): Promise<PublicationGateHints>;
  listDeFactoTerms(opts?: { status?: DeFactoTermDetails['status'] }): Promise<{ terms: DeFactoTermDetails[] }>;
  getDeFactoTermsAnalysis(opts?: {
    ontologyVersion?: string;
    origin?: 'draft_validation' | 'runtime_observation' | 'all';
    since?: string;
    until?: string;
    windowDays?: number;
  }): Promise<DeFactoVocabularyAnalysis>;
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
    expiringWithinDays?: number;
  }): Promise<AttentionInbox> {
    const query = new URLSearchParams();
    if (opts?.category) query.set('category', opts.category);
    if (opts?.severity) query.set('severity', opts.severity);
    if (typeof opts?.expiringWithinDays === 'number') {
      query.set('expiring_within_days', String(opts.expiringWithinDays));
    }
    const suffix = query.size > 0 ? `?${query.toString()}` : '';
    return await this.fetchJson(`/v1/attention${suffix}`);
  }

  async getTrustRootPosture(opts?: { expiringWithinDays?: number }): Promise<TrustRootPosture> {
    const query = new URLSearchParams();
    if (typeof opts?.expiringWithinDays === 'number') {
      query.set('expiring_within_days', String(opts.expiringWithinDays));
    }
    const suffix = query.size > 0 ? `?${query.toString()}` : '';
    return await this.fetchJson(`/v1/public-keys/trust-root-posture${suffix}`);
  }

  async listTransparencyLogs(opts?: {
    limit?: number;
    offset?: number;
  }): Promise<{ transparency_logs: TransparencyLogSummary[] }> {
    return await this.fetchJson(`/v1/transparency-logs${listQuery(opts)}`);
  }

  async getTransparencyLog(logId: string): Promise<TransparencyLogDetails> {
    return await this.fetchJson(`/v1/transparency-logs/${encodeURIComponent(logId)}`);
  }

  async getTransparencyLogVerification(logId: string): Promise<TransparencyLogVerification> {
    return await this.fetchJson(
      `/v1/transparency-logs/${encodeURIComponent(logId)}/verification`,
    );
  }

  async getTransparencyLogTimeline(logId: string): Promise<TransparencyLogTimeline> {
    return await this.fetchJson(`/v1/transparency-logs/${encodeURIComponent(logId)}/timeline`);
  }

  async getWitnessCoverage(opts?: {
    includeScoring?: boolean;
  }): Promise<TransparencyWitnessCoverage> {
    const query = new URLSearchParams();
    if (typeof opts?.includeScoring === 'boolean') {
      query.set('include_scoring', String(opts.includeScoring));
    }
    const suffix = query.size > 0 ? `?${query.toString()}` : '';
    return await this.fetchJson(`/v1/transparency-logs/witness/coverage${suffix}`);
  }

  async getGovernanceTransparencyComparison(): Promise<GovernanceTransparencyComparison> {
    return await this.fetchJson('/v1/governance-log/transparency-comparison');
  }

  async listEvents(opts?: {
    eventType?: string;
    publicationUrn?: string;
    logicalKey?: string;
    since?: string;
    until?: string;
    afterPosition?: number;
    limit?: number;
  }): Promise<GovernanceEventPage> {
    const query = new URLSearchParams();
    if (opts?.eventType) query.set('event_type', opts.eventType);
    if (opts?.publicationUrn) query.set('publication_urn', opts.publicationUrn);
    if (opts?.logicalKey) query.set('logical_key', opts.logicalKey);
    if (opts?.since) query.set('since', opts.since);
    if (opts?.until) query.set('until', opts.until);
    if (opts?.afterPosition !== undefined) {
      query.set('after_position', String(opts.afterPosition));
    }
    if (opts?.limit !== undefined) query.set('limit', String(opts.limit));
    const suffix = query.size > 0 ? `?${query.toString()}` : '';
    return await this.fetchJson(`/v1/events${suffix}`);
  }

  async getTufStatus(repositoryId: string): Promise<TufRepositoryStatus> {
    return await this.fetchJson(
      `/v1/tuf/repositories/${encodeURIComponent(repositoryId)}/status`,
    );
  }

  async fetchTufMetadata(
    repositoryId: string,
    input: { role: TufRole; version?: number; roleName?: string },
  ): Promise<TufMetadataFetch> {
    const versionPath = input.version !== undefined ? `/${input.version}` : '';
    const metadataPath = input.roleName !== undefined
      ? `delegated/${encodeURIComponent(input.roleName)}`
      : input.role;
    const raw = await this.fetchVerifiedTufJsonObject(
      `/v1/tuf/repositories/${encodeURIComponent(repositoryId)}/${metadataPath}${versionPath}`,
      'TUF metadata',
    );
    return {
      repository_id: repositoryId,
      role: input.role,
      ...(input.roleName !== undefined ? { role_name: input.roleName } : {}),
      document: raw.document,
      sha256: raw.sha256,
      content_digest: raw.contentDigest,
      digest_verified: true,
    };
  }

  async fetchTufTargetContent(
    repositoryId: string,
    targetPath: string,
  ): Promise<TufTargetContentFetch> {
    const raw = await this.fetchVerifiedTufJsonObject(
      `/v1/tuf/repositories/${encodeURIComponent(repositoryId)}/target-content/${encodeURIComponent(targetPath)}`,
      'TUF target',
    );
    return {
      repository_id: repositoryId,
      target_path: targetPath,
      document: raw.document,
      sha256: raw.sha256,
      content_digest: raw.contentDigest,
      digest_verified: true,
    };
  }

  async verifyTufTarget(
    repositoryId: string,
    targetPath: string,
  ): Promise<TufTargetVerification> {
    return await this.fetchJson(
      `/v1/tuf/repositories/${encodeURIComponent(repositoryId)}/verify/${encodeURIComponent(targetPath)}`,
    );
  }

  async getGovernanceLog(): Promise<GovernanceLogState> {
    return await this.fetchJson('/v1/governance-log');
  }

  async getGovernanceLogProof(leafIndex: number): Promise<GovernanceLogProof> {
    return await this.fetchJson(`/v1/governance-log/proofs/${leafIndex}`);
  }

  async replayGovernanceLog(): Promise<GovernanceLogReplay> {
    return await this.fetchJson('/v1/governance-log/replay');
  }

  async listCommits(opts?: {
    validAt?: string;
    transactionAsOf?: string;
  }): Promise<{ commits: TimeAwareSummary[] }> {
    return await this.fetchJson(`/v1/time-aware/commits${timeAwareQuery(opts ?? {})}`);
  }

  async getCommit(
    commitId: string,
    opts?: { validAt?: string; transactionAsOf?: string },
  ): Promise<TimeAwareCommitDetails> {
    return await this.fetchJson(
      `/v1/time-aware/commits/${encodeURIComponent(commitId)}${timeAwareQuery(opts ?? {})}`,
    );
  }

  async getCommitDiff(
    commitId: string,
    opts?: { baseCommitId?: string; validAt?: string; transactionAsOf?: string },
  ): Promise<TimeAwareCommitDiff> {
    return await this.fetchJson(
      `/v1/time-aware/commits/${encodeURIComponent(commitId)}/diff${timeAwareQuery(opts ?? {})}`,
    );
  }

  async getCommitAncestry(
    commitId: string,
    opts?: {
      maxDepth?: number;
      maxNodes?: number;
      validAt?: string;
      transactionAsOf?: string;
    },
  ): Promise<TimeAwareCommitAncestry> {
    return await this.fetchJson(
      `/v1/time-aware/commits/${encodeURIComponent(commitId)}/ancestry${timeAwareQuery(opts ?? {})}`,
    );
  }

  async getCommitDescendants(
    commitId: string,
    opts?: {
      maxDepth?: number;
      maxNodes?: number;
      validAt?: string;
      transactionAsOf?: string;
    },
  ): Promise<TimeAwareCommitDescendants> {
    return await this.fetchJson(
      `/v1/time-aware/commits/${encodeURIComponent(commitId)}/descendants${timeAwareQuery(opts ?? {})}`,
    );
  }

  async getCommitMergeBase(
    commitId: string,
    otherCommitId: string,
    opts?: {
      maxDepth?: number;
      maxNodes?: number;
      validAt?: string;
      transactionAsOf?: string;
    },
  ): Promise<TimeAwareCommitMergeBase> {
    return await this.fetchJson(
      `/v1/time-aware/commits/${encodeURIComponent(commitId)}/merge-base${timeAwareQuery({
        otherCommitId,
        ...(opts ?? {}),
      })}`,
    );
  }

  async getCommitRange(
    commitId: string,
    baseCommitId: string,
    opts?: {
      maxDepth?: number;
      maxNodes?: number;
      validAt?: string;
      transactionAsOf?: string;
    },
  ): Promise<TimeAwareCommitRange> {
    return await this.fetchJson(
      `/v1/time-aware/commits/${encodeURIComponent(commitId)}/range${timeAwareQuery({
        baseCommitId,
        ...(opts ?? {}),
      })}`,
    );
  }

  async getPointerTimeline(opts?: {
    pointerKind?: 'ref' | 'workspace';
    pointerName?: string;
    author?: string;
    since?: string;
    until?: string;
    limit?: number;
    offset?: number;
    validAt?: string;
    transactionAsOf?: string;
  }): Promise<TimeAwarePointerTimeline> {
    return await this.fetchJson(`/v1/time-aware/timeline${timeAwareQuery(opts ?? {})}`);
  }

  async listRefs(opts?: {
    commitUrn?: string;
    validAt?: string;
    transactionAsOf?: string;
  }): Promise<{ refs: TimeAwareSummary[] }> {
    return await this.fetchJson(`/v1/time-aware/refs${timeAwareQuery(opts ?? {})}`);
  }

  async getRef(
    refName: string,
    opts?: { validAt?: string; transactionAsOf?: string },
  ): Promise<TimeAwareRefDetails> {
    return await this.fetchJson(
      `/v1/time-aware/refs/${encodeURIComponent(refName)}${timeAwareQuery(opts ?? {})}`,
    );
  }

  async getRefHistory(
    refName: string,
    opts?: { validAt?: string; transactionAsOf?: string },
  ): Promise<TimeAwareRefHistory> {
    return await this.fetchJson(
      `/v1/time-aware/refs/${encodeURIComponent(refName)}/history${timeAwareQuery(opts ?? {})}`,
    );
  }

  async listTags(opts?: {
    commitUrn?: string;
    validAt?: string;
    transactionAsOf?: string;
  }): Promise<{ tags: TimeAwareSummary[] }> {
    return await this.fetchJson(`/v1/time-aware/tags${timeAwareQuery(opts ?? {})}`);
  }

  async getTag(
    tagName: string,
    opts?: { validAt?: string; transactionAsOf?: string },
  ): Promise<TimeAwareTagDetails> {
    return await this.fetchJson(
      `/v1/time-aware/tags/${encodeURIComponent(tagName)}${timeAwareQuery(opts ?? {})}`,
    );
  }

  async listWorkspaces(opts?: {
    baseCommitUrn?: string;
    validAt?: string;
    transactionAsOf?: string;
  }): Promise<{ workspaces: TimeAwareSummary[] }> {
    return await this.fetchJson(`/v1/time-aware/workspaces${timeAwareQuery(opts ?? {})}`);
  }

  async getWorkspace(
    workspaceId: string,
    opts?: { validAt?: string; transactionAsOf?: string },
  ): Promise<TimeAwareWorkspaceDetails> {
    return await this.fetchJson(
      `/v1/time-aware/workspaces/${encodeURIComponent(workspaceId)}${timeAwareQuery(opts ?? {})}`,
    );
  }

  async getWorkspaceHistory(
    workspaceId: string,
    opts?: { validAt?: string; transactionAsOf?: string },
  ): Promise<TimeAwareWorkspaceHistory> {
    return await this.fetchJson(
      `/v1/time-aware/workspaces/${encodeURIComponent(workspaceId)}/history${timeAwareQuery(opts ?? {})}`,
    );
  }

  async listArtifactManifests(): Promise<{ manifests: TimeAwareSummary[] }> {
    return await this.fetchJson('/v1/time-aware/manifests');
  }

  async getArtifactManifest(manifestId: string): Promise<TimeAwareArtifactManifestDetails> {
    return await this.fetchJson(`/v1/time-aware/manifests/${encodeURIComponent(manifestId)}`);
  }

  async getArtifactManifestDiff(
    manifestId: string,
    opts?: { baseManifestId?: string },
  ): Promise<TimeAwareArtifactManifestDiff> {
    return await this.fetchJson(
      `/v1/time-aware/manifests/${encodeURIComponent(manifestId)}/diff${timeAwareQuery(opts ?? {})}`,
    );
  }

  async listRetentionRoots(): Promise<{ retention_roots: TimeAwareSummary[] }> {
    return await this.fetchJson('/v1/time-aware/retention-roots');
  }

  async analyzeRetentionRoot(
    rootId: string,
    opts?: { validAt?: string; transactionAsOf?: string },
  ): Promise<TimeAwareRetentionRootAnalysis> {
    return await this.fetchJson(
      `/v1/time-aware/retention-roots/${encodeURIComponent(rootId)}/analysis${timeAwareQuery(
        opts ?? {},
      )}`,
    );
  }

  async previewGcPlan(
    rootId: string,
    opts?: { validAt?: string; transactionAsOf?: string },
  ): Promise<TimeAwareGcPlanPreview> {
    return await this.fetchJson(
      `/v1/time-aware/retention-roots/${encodeURIComponent(rootId)}/gc-plan${timeAwareQuery(
        opts ?? {},
      )}`,
    );
  }

  async listGcJobs(): Promise<{ gc_jobs: TimeAwareSummary[] }> {
    return await this.fetchJson('/v1/time-aware/gc-jobs');
  }

  async getGcJob(jobId: string): Promise<TimeAwareGcJobDetails> {
    return await this.fetchJson(`/v1/time-aware/gc-jobs/${encodeURIComponent(jobId)}`);
  }

  async listGcJobExecutions(jobId: string): Promise<TimeAwareGcJobExecutions> {
    return await this.fetchJson(
      `/v1/time-aware/gc-jobs/${encodeURIComponent(jobId)}/executions`,
    );
  }

  async getGcJobReclamationPreview(
    jobId: string,
  ): Promise<TimeAwareGcJobReclamationPreview> {
    return await this.fetchJson(
      `/v1/time-aware/gc-jobs/${encodeURIComponent(jobId)}/reclamation-preview`,
    );
  }

  async listGcJobReclamations(jobId: string): Promise<TimeAwareGcJobReclamations> {
    return await this.fetchJson(
      `/v1/time-aware/gc-jobs/${encodeURIComponent(jobId)}/reclamations`,
    );
  }

  async listGcJobReclamationApprovals(
    jobId: string,
  ): Promise<TimeAwareGcJobReclamationApprovals> {
    return await this.fetchJson(
      `/v1/time-aware/gc-jobs/${encodeURIComponent(jobId)}/reclamation-approvals`,
    );
  }

  async getArtifactRetention(sha256: string): Promise<RegistryArtifactRetention> {
    return await this.fetchJson(`/v1/artifacts/${encodeURIComponent(sha256)}/retention`);
  }

  async fetchArtifactBytes(sha256: string): Promise<ArtifactBytesFetch> {
    const headers = new Headers({ accept: '*/*' });
    for (const [key, value] of Object.entries(this.deps.accessServiceHeaders ?? {})) {
      headers.set(key, value);
    }
    const res = await (this.deps.fetchFn ?? fetch)(
      new URL(`/v1/artifacts/${encodeURIComponent(sha256)}`, this.deps.apiOrigin),
      { headers },
    );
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
    const hasher = createHash('sha256');
    const previewChunks: Uint8Array[] = [];
    let previewLength = 0;
    let totalLength = 0;
    if (res.body) {
      const reader = res.body.getReader();
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value || value.byteLength === 0) continue;
          hasher.update(value);
          totalLength += value.byteLength;
          if (previewLength < ARTIFACT_PREVIEW_MAX_BYTES) {
            const take = Math.min(ARTIFACT_PREVIEW_MAX_BYTES - previewLength, value.byteLength);
            const copy = new Uint8Array(take);
            copy.set(value.subarray(0, take));
            previewChunks.push(copy);
            previewLength += take;
          }
        }
      } catch {
        throw new RegistryApiError(
          'Artifact response body could not be read.',
          502,
          'ARTIFACT_STREAM_FAILED',
        );
      } finally {
        reader.releaseLock();
      }
    }
    const actualSha256 = hasher.digest('hex');
    const contentDigest = res.headers.get('content-digest');
    if (!contentDigest || !contentDigestMatches(contentDigest, actualSha256)) {
      throw new RegistryApiError(
        'Artifact response failed Content-Digest verification.',
        502,
        'ARTIFACT_DIGEST_MISMATCH',
      );
    }
    if (actualSha256 !== sha256) {
      throw new RegistryApiError(
        'Artifact bytes did not match the requested SHA-256.',
        502,
        'ARTIFACT_DIGEST_MISMATCH',
      );
    }
    const previewBytes = new Uint8Array(previewLength);
    let offset = 0;
    for (const chunk of previewChunks) {
      previewBytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return {
      sha256: actualSha256,
      preview_bytes: previewBytes,
      byte_length: totalLength,
      media_type:
        res.headers.get('content-type')?.split(';')[0]?.trim() || 'application/octet-stream',
      content_digest: contentDigest,
      etag: res.headers.get('etag'),
    };
  }

  async listSkillAttestations(
    skillKey: string,
    version: number,
  ): Promise<{ attestations: AttestationRecord[] }> {
    return await this.fetchJson(
      `/v1/skills/${encodeURIComponent(skillKey)}/versions/${version}/attestations`,
    );
  }

  async listAgentAttestations(
    agentKey: string,
    version: number,
  ): Promise<{ attestations: AttestationRecord[] }> {
    return await this.fetchJson(
      `/v1/agents/${encodeURIComponent(agentKey)}/versions/${version}/attestations`,
    );
  }

  async listRevalidationJobs(): Promise<{ jobs: RevalidationJobSummary[] }> {
    return await this.fetchJson('/v1/revalidation-jobs');
  }

  async getRevalidationJob(jobId: string): Promise<{ revalidation_job: RevalidationJobSummary }> {
    return await this.fetchJson(`/v1/revalidation-jobs/${encodeURIComponent(jobId)}`);
  }

  async listPublicKeys(opts?: {
    limit?: number;
    offset?: number;
  }): Promise<{ public_keys: TrustedPublicKeySummary[] }> {
    return await this.fetchJson(`/v1/public-keys${listQuery(opts)}`);
  }

  async getPublicKey(keyRef: string): Promise<TrustedPublicKeyDetails> {
    return await this.fetchJson(`/v1/public-keys/${encodeURIComponent(keyRef)}`);
  }

  private async fetchVerifiedTufJsonObject(
    path: string,
    label: string,
  ): Promise<{
    document: Record<string, unknown>;
    sha256: string;
    contentDigest: string;
  }> {
    const headers = new Headers({ accept: 'application/json' });
    for (const [key, value] of Object.entries(this.deps.accessServiceHeaders ?? {})) {
      headers.set(key, value);
    }
    const res = await (this.deps.fetchFn ?? fetch)(new URL(path, this.deps.apiOrigin), {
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
    const bytes = new Uint8Array(await res.arrayBuffer());
    const sha256 = createHash('sha256').update(bytes).digest('hex');
    const contentDigest = res.headers.get('content-digest');
    if (!contentDigest || !contentDigestMatches(contentDigest, sha256)) {
      throw new RegistryApiError(
        `${label} response failed Content-Digest verification.`,
        502,
        'TUF_DIGEST_MISMATCH',
      );
    }
    let parsed: unknown;
    try {
      const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
      parsed = JSON.parse(text);
    } catch {
      throw new RegistryApiError(
        `${label} response is not a valid JSON object.`,
        502,
        'TUF_DOCUMENT_INVALID',
      );
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new RegistryApiError(
        `${label} response is not a valid JSON object.`,
        502,
        'TUF_DOCUMENT_INVALID',
      );
    }
    return {
      document: parsed as Record<string, unknown>,
      sha256,
      contentDigest,
    };
  }

  async listAdvisories(opts?: {
    limit?: number;
    offset?: number;
  }): Promise<{ advisories: AdvisoryRecord[] }> {
    return await this.fetchJson(`/v1/advisories${listQuery(opts)}`);
  }

  async getAdvisory(advisoryId: string): Promise<{ advisory: AdvisoryRecord }> {
    return await this.fetchJson(`/v1/advisories/${encodeURIComponent(advisoryId)}`);
  }

  async listWebhookSubscriptions(
    opts: { limit?: number; offset?: number } | undefined,
    apiToken: string,
  ): Promise<{ subscriptions: WebhookSubscription[] }> {
    const query = new URLSearchParams();
    if (opts?.limit !== undefined) query.set('limit', String(opts.limit));
    if (opts?.offset !== undefined) query.set('offset', String(opts.offset));
    const suffix = query.size > 0 ? `?${query.toString()}` : '';
    return await this.fetchJson(`/v1/webhook-subscriptions${suffix}`, undefined, apiToken);
  }

  async getWebhookSubscription(subscriptionId: string, apiToken: string): Promise<WebhookSubscription> {
    return await this.fetchJson(
      `/v1/webhook-subscriptions/${encodeURIComponent(subscriptionId)}`,
      undefined,
      apiToken,
    );
  }

  async listWebhookDeliveries(
    subscriptionId: string,
    opts: { limit?: number; offset?: number } | undefined,
    apiToken: string,
  ): Promise<{ deliveries: WebhookDelivery[] }> {
    const query = new URLSearchParams();
    if (opts?.limit !== undefined) query.set('limit', String(opts.limit));
    if (opts?.offset !== undefined) query.set('offset', String(opts.offset));
    const suffix = query.size > 0 ? `?${query.toString()}` : '';
    return await this.fetchJson(
      `/v1/webhook-subscriptions/${encodeURIComponent(subscriptionId)}/deliveries${suffix}`,
      undefined,
      apiToken,
    );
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

  async getOntologyPackage(ontologyVersion: string): Promise<OntologyPackageDetails> {
    return await this.fetchJson(`/v1/ontology-packages/${encodeURIComponent(ontologyVersion)}`);
  }

  async getOntologyCurrent(): Promise<OntologyCurrent> {
    return await this.fetchJson('/v1/ontology-current');
  }

  async getOntologyDrift(
    baseOntologyVersion: string,
    opts?: { targetOntologyVersion?: string },
  ): Promise<OntologyDriftReport> {
    const query = new URLSearchParams();
    if (opts?.targetOntologyVersion) {
      query.set('target_ontology_version', opts.targetOntologyVersion);
    }
    const suffix = query.size > 0 ? `?${query.toString()}` : '';
    return await this.fetchJson(
      `/v1/ontology-drift/${encodeURIComponent(baseOntologyVersion)}${suffix}`,
    );
  }

  async getOntologyImpact(opts?: {
    ontologyKind?: OntologyKind;
    lifecycle?: OntologyImpactLifecycle;
    entityType?: OntologyImpactEntityType;
    baseOntologyVersion?: string;
    limit?: number;
    offset?: number;
  }): Promise<OntologyRecertificationImpact> {
    const query = new URLSearchParams({ ontology_kind: opts?.ontologyKind ?? 'skill_area' });
    if (opts?.lifecycle) query.set('lifecycle', opts.lifecycle);
    if (opts?.entityType) query.set('entity_type', opts.entityType);
    if (opts?.baseOntologyVersion) query.set('base_ontology_version', opts.baseOntologyVersion);
    if (typeof opts?.limit === 'number') query.set('limit', String(opts.limit));
    if (typeof opts?.offset === 'number') query.set('offset', String(opts.offset));
    return await this.fetchJson(`/v1/recertification/ontology-impact?${query.toString()}`);
  }

  async getPublishedOntologyImpact(input: {
    ontologyKind?: OntologyKind;
    publicationUrn: string;
    validationReportArtifactUrn: string;
    targetOntologyVersion?: string;
  }): Promise<PublishedOntologyImpact> {
    const query = new URLSearchParams({
      ontology_kind: input.ontologyKind ?? 'skill_area',
      publication_urn: input.publicationUrn,
      validation_report_artifact_urn: input.validationReportArtifactUrn,
    });
    if (input.targetOntologyVersion) {
      query.set('target_ontology_version', input.targetOntologyVersion);
    }
    return await this.fetchJson(`/v1/recertification/published-ontology-impact?${query.toString()}`);
  }

  async getLatestPublishedOntologyImpact(opts?: {
    ontologyKind?: OntologyKind;
    targetOntologyVersion?: string;
    entityType?: 'skill' | 'agent' | 'all';
    limit?: number;
    offset?: number;
  }): Promise<LatestPublishedOntologyImpact> {
    const query = new URLSearchParams({
      ontology_kind: opts?.ontologyKind ?? 'skill_area',
    });
    if (opts?.targetOntologyVersion) {
      query.set('target_ontology_version', opts.targetOntologyVersion);
    }
    if (opts?.entityType) query.set('entity_type', opts.entityType);
    if (typeof opts?.limit === 'number') query.set('limit', String(opts.limit));
    if (typeof opts?.offset === 'number') query.set('offset', String(opts.offset));
    return await this.fetchJson(
      `/v1/recertification/published-ontology-impact/latest?${query.toString()}`,
    );
  }

  async listPolicyPackages(): Promise<{ policy_packages: PolicyPackageDetails[] }> {
    return await this.fetchJson('/v1/policy-packages');
  }

  async getPolicyPackage(policyVersion: string): Promise<PolicyPackageDetails> {
    return await this.fetchJson(`/v1/policy-packages/${encodeURIComponent(policyVersion)}`);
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

  async getDeFactoTermsAnalysis(opts?: {
    ontologyVersion?: string;
    origin?: 'draft_validation' | 'runtime_observation' | 'all';
    since?: string;
    until?: string;
    windowDays?: number;
  }): Promise<DeFactoVocabularyAnalysis> {
    const query = new URLSearchParams();
    if (opts?.ontologyVersion) query.set('ontology_version', opts.ontologyVersion);
    if (opts?.origin) query.set('origin', opts.origin);
    if (opts?.since) query.set('since', opts.since);
    if (opts?.until) query.set('until', opts.until);
    if (opts?.windowDays !== undefined) query.set('window_days', String(opts.windowDays));
    const suffix = query.size > 0 ? `?${query.toString()}` : '';
    return await this.fetchJson(`/v1/de-facto-terms/analysis${suffix}`);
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

function contentDigestMatches(header: string, sha256HexValue: string): boolean {
  const expected = Buffer.from(sha256HexValue, 'hex').toString('base64');
  return header.split(',').some((part) => {
    const item = part.trim();
    if (!item.startsWith('sha-256=:')) return false;
    const match = /^sha-256=:([^:]+):$/.exec(item);
    return match?.[1] === expected;
  });
}

function timeAwareQuery(params: {
  commitUrn?: string;
  baseCommitUrn?: string;
  baseCommitId?: string;
  baseManifestId?: string;
  otherCommitId?: string;
  maxDepth?: number;
  maxNodes?: number;
  pointerKind?: 'ref' | 'workspace';
  pointerName?: string;
  author?: string;
  since?: string;
  until?: string;
  limit?: number;
  offset?: number;
  validAt?: string;
  transactionAsOf?: string;
}): string {
  const query = new URLSearchParams();
  if (params.commitUrn) query.set('commit_urn', params.commitUrn);
  if (params.baseCommitUrn) query.set('base_commit_urn', params.baseCommitUrn);
  if (params.baseCommitId) query.set('base_commit_id', params.baseCommitId);
  if (params.baseManifestId) query.set('base_manifest_id', params.baseManifestId);
  if (params.otherCommitId) query.set('other_commit_id', params.otherCommitId);
  if (params.maxDepth !== undefined) query.set('max_depth', String(params.maxDepth));
  if (params.maxNodes !== undefined) query.set('max_nodes', String(params.maxNodes));
  if (params.pointerKind) query.set('pointer_kind', params.pointerKind);
  if (params.pointerName) query.set('pointer_name', params.pointerName);
  if (params.author) query.set('author', params.author);
  if (params.since) query.set('since', params.since);
  if (params.until) query.set('until', params.until);
  if (params.limit !== undefined) query.set('limit', String(params.limit));
  if (params.offset !== undefined) query.set('offset', String(params.offset));
  if (params.validAt) query.set('valid_at', params.validAt);
  if (params.transactionAsOf) query.set('transaction_as_of', params.transactionAsOf);
  const suffix = query.toString();
  return suffix ? `?${suffix}` : '';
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
