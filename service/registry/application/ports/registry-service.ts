export type RegistryGraphSubgraphInput = {
  root_urn: string;
  depth: number;
};

export type RegistryGraphSubgraphNode = {
  id: string;
  urn: string;
  entity_type: string;
  label: string;
  properties: Record<string, unknown>;
};

export type RegistryGraphSubgraphEdge = {
  id: string;
  from_urn: string;
  to_urn: string;
  predicate: string;
  label: string;
};

export type RegistryGraphSubgraphOutput = {
  root_urn: string;
  depth: number;
  nodes: RegistryGraphSubgraphNode[];
  edges: RegistryGraphSubgraphEdge[];
};

export type CreateResult<T> = {
  value: T;
  created: boolean;
};

export type RegistryLifecycleStatus =
  | 'draft'
  | 'validated'
  | 'rejected'
  | 'published'
  | 'certified'
  | 'deprecated'
  | 'revoked'
  | 'archived';
export type RegistryOperationStatus = 'completed' | 'noop';
export type RegistryOperationKind =
  | 'create_draft'
  | 'validate'
  | 'revalidate'
  | 'publish'
  | 'promote'
  | 'deprecate'
  | 'certify'
  | 'recertify'
  | 'revoke'
  | 'archive'
  | 'review';

export type RegistryArtifactInput = {
  content: string;
  encoding: 'utf8' | 'base64';
  media_type?: string;
  original_path?: string;
};

export type RegistrySkillRefInput = {
  skill_urn?: string;
  skill_key?: string;
};

export type RegistryLineageInput = {
  upstream_skill_version_urns?: string[];
  openlineage?: {
    job_namespace?: string;
    job_name?: string;
    run_id?: string;
    event_time?: string;
  };
};

export type RegistryGovernanceInput = {
  publisher?: string;
  policy_version?: string;
  ontology_version?: string;
  validation_report?: string;
  signature_ref?: string;
  approver?: string;
  approver_role?: string;
  revocation_reason?: string;
  certification_expires_at?: string;
  /**
   * Certification scope/environment metadata (recorded on certification
   * evidence + version properties; descriptive, never read by trust ranking
   * or gates). `certification_trust_tier` is an operator-declared label,
   * distinct from the computed lifecycle tier_weight.
   */
  certification_scope?: string;
  certification_environment?: string;
  certification_trust_tier?: string;
  certification_systems?: string[];
};

export type RegistryGovernanceArtifactRef = {
  role: 'policy_package' | 'validation_report' | 'certification_evidence' | 'review_evidence';
  artifact_urn: string;
  sha256?: string;
  transparency_append_intent?: RegistryTransparencyAppendIntentRef;
};

export type RegistryTransparencyAppendIntentRef = {
  log_id: string;
  source_type: 'publication_envelope' | 'governance_event';
  request_id: string;
  request_record_sha256: string;
  s3_uri: string;
  tessera_submission_status?: 'staged_only' | 'submitted';
  tessera_submission_error?: string;
  tessera_entry_index?: number;
  tessera_add_url?: string;
  tessera_checkpoint_url?: string;
  tessera_checkpoint_tree_size?: number;
  tessera_checkpoint_root_hash?: string;
  tessera_checkpoint_note_sha256?: string;
  tessera_checkpoint_artifact_urn?: string;
  bucket?: string;
  key?: string;
};

export type RegistryDetachedSignatureRecord = {
  artifact_urn: string;
  sha256?: string;
  signer: string;
  key_ref: string;
  algorithm: string;
  signed_payload?: 'canonical_json' | 'canonical_rdf';
  signed_at: string;
  envelope_sha256: string;
  signature: string;
  transparency_log_ref?: string;
  inclusion_proof_ref?: string;
  // Keyless (sigstore) signatures record the certificate identity instead of
  // a registered trusted key. The full bundle lives in the signature
  // artifact (CAS); these fields mirror it for display.
  keyless?: {
    identity: string;
    issuer: string;
  };
};

// Candidate publication envelope pinned by a prepare call so a client can
// sign it before the (single) mutating publish request that freezes it.
export type RegistryPreparedPublication = {
  prepared_publication_urn: string;
  publication_urn: string;
  expires_at: string;
  canonical_json: string;
  canonical_json_sha256: string;
  canonicalization_algorithm: string;
  canonical_rdf_sha256?: string;
  canonical_rdf_artifact_urn?: string;
};

export type RegistryTransparencyInclusionProofInput = {
  log_id: string;
  tree_size: number;
  leaf_index: number;
  root_hash: string;
  proof_hashes: string[];
  checkpoint_body: string;
  checkpoint_signature: string;
  transparency_log_ref?: string;
};

export type RegistryTransparencyLogSummary = {
  log_urn: string;
  log_id: string;
  origin: string;
  checkpoint_key_ref: string;
  trust_status?: string;
  revoked_at?: string;
  revoked_by?: string;
  revoked_reason?: string;
};

export type RegistryTransparencyWitnessSummary = {
  witness_urn: string;
  witness_id: string;
  key_ref: string;
  trust_status?: string;
  revoked_at?: string;
  revoked_by?: string;
  revoked_reason?: string;
};

export type RegistryTransparencyWitnessLogCoverage = {
  log_id: string;
  log_trust_status?: string;
  checkpoints_witnessed: number;
  last_witnessed_at?: string;
};

/**
 * Advisory, deterministic trust scoring derived only from coverage
 * evidence (see the registry's witness-trust-scoring module for the
 * documented components and weights). Nothing in validation, quorum, or
 * gating reads it.
 */
export type RegistryTransparencyWitnessScoring = {
  score: number;
  components: { breadth: number; participation: number; recency: number };
  weights: { breadth: number; participation: number; recency: number };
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

export type RegistryTransparencyWitnessCoverageEntry = {
  witness_id: string;
  trust_status?: string;
  revoked_at?: string;
  revoked_by?: string;
  revoked_reason?: string;
  logs: RegistryTransparencyWitnessLogCoverage[];
  /** Logs where this witness holds currently-trusted evidence for at least one checkpoint. */
  logs_witnessed: number;
  checkpoints_witnessed: number;
  last_witnessed_at?: string;
  /** Present only when requested with include_scoring=true. */
  scoring?: RegistryTransparencyWitnessScoring;
};

/**
 * Cross-log witness coverage: read-only observability for the witness
 * network — per witness, how many checkpoints across which logs it holds
 * cryptographic evidence for (valid attestation or verified cosignature).
 * No scoring, no writes.
 */
export type RegistryTransparencyWitnessCoverage = {
  totals: {
    logs: number;
    witnesses: number;
    cross_log_witnesses: number;
  };
  witnesses: RegistryTransparencyWitnessCoverageEntry[];
};

export type RegistryTransparencyGossipEvent = {
  gossip_event_urn: string;
  log_id: string;
  from_witness_id: string;
  to_witness_id: string;
  checkpoint_artifact_urn: string;
  occurred_at: string;
  event_type: 'checkpoint_gossip';
  /** Verified prior gossip event this one relays from (chain provenance). */
  relayed_from_event_urn?: string;
  note_format?: 'raw_signed_note' | 'normalized_checkpoint';
  parse_strategy?: 'signed_note' | 'checkpoint_body_signature';
  payload_sha256?: string;
  source_channel?: string;
  relayed_by_id?: string;
  relay_hop_count?: number;
  source_checkpoint_occurred_at?: string;
};

export type RegistryTransparencyCheckpointObservation = {
  observation_artifact_urn: string;
  observed_from_type: 'log' | 'witness' | 'distributor' | 'peer';
  observed_from_id: string;
  observed_at: string;
  checkpoint_artifact_urn: string;
  tree_size: number;
  root_hash: string;
  note_format?: 'raw_signed_note' | 'normalized_checkpoint';
  parse_strategy?: 'signed_note' | 'checkpoint_body_signature';
  payload_sha256?: string;
  source_channel?: string;
  observer_id?: string;
  observer_type?: string;
  relay_from_type?: 'log' | 'witness' | 'distributor' | 'peer';
  relay_from_id?: string;
  relay_hop_count?: number;
  source_checkpoint_occurred_at?: string;
};

export type RegistryTransparencyNoteSignature = {
  signature_index: number;
  signature_role: 'checkpoint' | 'cosignature';
  signature: string;
  signer?: string;
  key_hint?: string;
  raw_signature_line?: string;
  /**
   * Cosignature verification outcome against the log's attached witnesses:
   * `verified` (counted for quorum, witness_id set), `unmatched` (unknown
   * signer line — spec semantics, stored as-is), `invalid` (matched key,
   * bad signature) or `ambiguous` (multiple witnesses matched). The last
   * two fail checkpoint ingestion closed.
   */
  verification?: {
    status: 'verified' | 'unmatched' | 'invalid' | 'ambiguous';
    witness_id?: string;
  };
};

export type RegistryTransparencyCheckpointDetails = {
  checkpoint_artifact_urn: string;
  sha256?: string;
  tree_size: number;
  root_hash: string;
  checkpoint_body: string;
  checkpoint_signature: string;
  checkpoint_signature_valid: boolean;
  occurred_at?: string;
  append_only_verified?: boolean;
  witness_quorum_satisfied?: boolean;
  valid_witness_attestation_count?: number;
  /** Distinct witnesses verifying this checkpoint (attestations + verified note cosignatures). */
  valid_witness_count?: number;
  witness_quorum_required?: number;
  note_format?: 'raw_signed_note' | 'normalized_checkpoint';
  signature_count?: number;
  signatures?: RegistryTransparencyNoteSignature[];
  signed_note?: string;
  signed_note_signer?: string;
  signed_note_key_hint?: string;
};

export type RegistryTransparencyCheckpointDisagreement = {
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

export type RegistryTransparencyCheckpointChainEntry = {
  checkpoint_artifact_urn: string;
  tree_size: number;
  root_hash: string;
  body_binding_verified: boolean;
  checkpoint_signature_verified: boolean | null;
};

export type RegistryTransparencyCheckpointChainLink = {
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

export type RegistryTransparencyCheckpointChain = {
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
  entries: RegistryTransparencyCheckpointChainEntry[];
  links: RegistryTransparencyCheckpointChainLink[];
};

export type RegistryTransparencyReconciliationCheck = {
  name: string;
  ok: boolean;
  detail?: string;
};

export type RegistryTransparencyReconciliationOutcome = {
  source_type: 'publication_envelope' | 'governance_event';
  request_id: string;
  request_record_sha256: string;
  s3_uri: string;
  status: 'verified' | 'mismatch' | 'not_submitted' | 'fetch_failed';
  tessera_entry_index?: number;
  tessera_submission_status?: 'staged_only' | 'submitted';
  checks: RegistryTransparencyReconciliationCheck[];
  error?: string;
};

export type RegistryTransparencyReconciliation = {
  publication_urn: string;
  log_id: string;
  reconciled_at: string;
  status: 'verified' | 'mismatch' | 'incomplete';
  evidence_artifact_urn: string;
  evidence_sha256: string;
  outcomes: RegistryTransparencyReconciliationOutcome[];
};

export type RegistryTransparencyLogDetails = {
  transparency_log: {
    urn: string;
    properties: Record<string, unknown>;
  };
  checkpoint_key?: {
    key_urn: string;
    key_ref: string;
  };
  current_checkpoint?: RegistryTransparencyCheckpointDetails;
  checkpoints: RegistryTransparencyCheckpointDetails[];
  witnesses: RegistryTransparencyWitnessSummary[];
  gossip_events: RegistryTransparencyGossipEvent[];
  witness_policy?: RegistryTransparencyWitnessPolicy;
};

export type RegistryArtifactRetention = {
  sha256: string;
  /** True when the artifact exists in the CAS (route 404s otherwise). */
  present: boolean;
  /** Backend immutability reporting (S3 Object Lock); null on backends that cannot enforce WORM. */
  object_lock: {
    mode: 'GOVERNANCE' | 'COMPLIANCE' | null;
    retain_until: string | null;
    legal_hold: boolean | null;
  } | null;
  /** True when an active lock retention is reported (COMPLIANCE, or GOVERNANCE within its window). */
  immutability_enforced: boolean;
};

export type RegistryTrustedPublicKey = {
  public_key: {
    urn: string;
    properties: Record<string, unknown>;
  };
  artifacts: Array<{
    artifact_urn: string;
    sha256?: string;
  }>;
};

export type RegistryTrustedPublicKeySummary = {
  key_urn: string;
  key_ref: string;
  algorithm: string;
  trust_status?: string;
  owner?: string;
};

export type RegistryTransparencyConsistencyProofInput = {
  previous_tree_size: number;
  previous_root_hash: string;
  proof_hashes: string[];
};

export type RegistryTransparencyWitnessAttestationInput = {
  witness_id: string;
  signature: string;
};

export type CreateTransparencyCheckpointObservationInput = {
  log_id: string;
  checkpoint_body?: string;
  checkpoint_signature?: string;
  signed_note?: string;
  observed_from_type: 'log' | 'witness' | 'distributor' | 'peer';
  observed_from_id: string;
  observed_at?: string;
  source_channel?: string;
  observer_id?: string;
  observer_type?: string;
  relay_from_type?: 'log' | 'witness' | 'distributor' | 'peer';
  relay_from_id?: string;
  relay_hop_count?: number;
  source_checkpoint_occurred_at?: string;
};

export type GossipPeerAnnouncementSignatureInput = {
  key_ref: string;
  algorithm: string;
  signature: string;
};

export type CreateGossipPeerAnnouncementInput = {
  log_id: string;
  tiles_base_url: string;
  witness_ids?: string[];
  valid_from: string;
  valid_until: string;
  sequence: number;
  signature: GossipPeerAnnouncementSignatureInput;
  recorded_by: string;
};

export type RegistryGossipPeerAnnouncement = {
  announcement_urn: string;
  announcement_artifact_urn: string;
  announcement_sha256: string;
  log_id: string;
  tiles_base_url: string;
  witness_ids: string[];
  valid_from: string;
  valid_until: string;
  sequence: number;
  signer_key_ref: string;
  signature_algorithm: string;
  signature_message_sha256: string;
  recorded_by: string;
  recorded_at: string;
  status: 'active' | 'pending' | 'expired' | 'superseded';
};

export type ListGossipPeerAnnouncementsInput = {
  log_id?: string;
  active_only?: boolean;
};

export type TransparencyWitnessPolicyInput = {
  required_quorum: number;
  allowed_witness_ids?: string[];
  allowed_witness_algorithms?: string[];
  max_checkpoint_age_seconds?: number;
};

export type TransparencyWitnessPolicy = {
  required_quorum: number;
  allowed_witness_ids: string[];
  allowed_witness_algorithms: string[];
  max_checkpoint_age_seconds: number | null;
};

export type RegistryTransparencyWitnessPolicy = {
  policy_version: number;
  artifact_urn: string;
  sha256: string;
  log_id: string;
  policy: TransparencyWitnessPolicy;
  created_by: string;
  created_at: string;
};

export type CreateTransparencyWitnessPolicyInput = {
  log_id: string;
  expected_version: number;
  policy: TransparencyWitnessPolicyInput;
  created_by: string;
};

export type RegistryTransparencyWitnessPolicyEvaluation = {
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

export type CreateTransparencyGossipEventInput = {
  log_id: string;
  from_witness_id: string;
  to_witness_id: string;
  checkpoint_artifact_urn: string;
  occurred_at?: string;
  source_channel?: string;
  relayed_by_id?: string;
  relay_hop_count?: number;
  source_checkpoint_occurred_at?: string;
};

export type RegistryTrustScore = {
  score: number;
  lifecycle_status: string;
  tier_weight: number;
  recency_days: number | null;
  recency_component: number;
  /** Aggregate loads recorded for the version (build plan 3.1); null = none. */
  usage_loads: number | null;
  /** Capped usage bonus (100 loads saturate at 0.5). */
  usage_component: number;
};

// Freshness/staleness signal derived from version timestamps (build plan
// 2.1). Present only for versions with a verification timestamp
// (certified_at / revalidated_at / published_at / validated_at).
export type RegistryFreshness = {
  freshness: 'fresh' | 'aging' | 'stale';
  /** The timestamp age is measured from (echoed as stored). */
  last_verified_at: string;
  verification_basis: 'certified_at' | 'revalidated_at' | 'published_at' | 'validated_at';
  age_days: number;
  /** Null when the certification carries no expiry. */
  certification_expires_at: string | null;
  certification_expired: boolean;
  /** Days until expiry (negative once expired); null when no expiry is set. */
  expires_in_days: number | null;
  /** Machine-readable triggers: `aging`, `aged`, `certification_expired`. */
  reasons: string[];
};

// Recertification queue (build plan 2.1): live versions whose verification is
// aging (`approaching`) or stale/expired/failed (`due`). Deterministic,
// derived on read — nothing is stored in the queue.
export type RegistryRecertificationState = 'due' | 'approaching';

export type RegistryRecertificationQueueItem = {
  publication_urn: string;
  entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
  logical_key: string;
  version: number;
  lifecycle_status: string;
  freshness: RegistryFreshness;
  last_revalidated_at: string | null;
  revalidation_status: string | null;
  recertification_state: RegistryRecertificationState;
  /** Freshness reasons plus `revalidation_failed` when the last run failed. */
  reasons: string[];
  /** Aggregate loads recorded for this version (build plan 3.1); 0 = none. */
  usage_loads: number;
  last_loaded_at: string | null;
  /** Advisory consumer feedback; does not influence queue membership/order. */
  usage_feedback_posture?: 'none' | 'monitor' | 'review_recommended';
  distinct_adverse_reporters_30d?: number;
  last_adverse_at?: string | null;
};

export type RegistryRecertificationQueue = {
  items: RegistryRecertificationQueueItem[];
  total: number;
  due_count: number;
  approaching_count: number;
};

export type RegistryRevalidationJobMode = 'revalidate' | 'recertify';

export type RegistryRevalidationJobScope =
  | RegistryRecertificationState
  | 'all'
  | 'ontology_impact'
  | 'auto_recertify';

export type RegistryRevalidationJobOrigin = 'ontology_current_declaration' | 'auto_recertify';

export type RegistryRevalidationJobAuthority = {
  actor: string;
  namespace_enforcement: boolean;
  allowed_namespaces: string[];
  /**
   * True only when the caller spans every configured namespace (platform
   * admin, enforcement disabled, or an internal scheduled runner). Automatic
   * global ontology-impact jobs require this; scoped callers cannot mark them
   * completed with partial or zero candidate coverage.
   */
  all_namespaces: boolean;
};

export type RegistryRevalidationJobSummary = {
  urn: string;
  properties: Record<string, unknown>;
};

export type RegistryOntologyImpactJobDrainResultEntry = {
  job_id: string;
  ontology_kind: string | null;
  source_declaration_sha256: string | null;
  outcome: 'completed' | 'failed' | 'skipped';
  candidate_count?: number;
  passed_count?: number;
  failed_count?: number;
  skipped_count?: number;
  error_code?: string;
  error?: string;
};

export type RegistryOntologyImpactJobDrainResult = {
  max_jobs: number;
  planned_auto_count: number;
  eligible_count: number;
  stale_skipped_count: number;
  attempted_count: number;
  completed_count: number;
  failed_count: number;
  skipped_count: number;
  deferred_count: number;
  results: RegistryOntologyImpactJobDrainResultEntry[];
};

export type RegistryAutoRecertifyPolicySnapshot = {
  policy_version: string;
  policy_package_artifact_urn: string;
  policy_package_sha256: string;
  auto_renew: true;
  max_certifications_per_run?: number;
  minimum_days_since_certified: number;
  require_review: boolean;
  allowed_entities: Array<'skill' | 'agent'>;
  expiry_window_days?: number;
  allow_ontology_drift: boolean;
  require_human_review_gate: boolean;
};

export type RegistryAutoRecertifyJobDrainResultEntry = {
  job_id: string;
  window_key: string | null;
  outcome: 'completed' | 'failed' | 'skipped';
  candidate_count?: number;
  passed_count?: number;
  failed_count?: number;
  skipped_count?: number;
  error_code?: string;
  error?: string;
};

export type RegistryAutoRecertifyJobDrainResult = {
  max_jobs: number;
  planned_auto_count: number;
  eligible_count: number;
  stale_skipped_count: number;
  attempted_count: number;
  completed_count: number;
  failed_count: number;
  skipped_count: number;
  deferred_count: number;
  results: RegistryAutoRecertifyJobDrainResultEntry[];
};

// MCP trust summary (build plan 2.2c): the questions a consumer asks about
// the version it is about to load, answered from recorded evidence — no new
// recording, purely derived.
export type RegistryTrustSummary = {
  publication_urn: string;
  /** Newest verification moment (freshness basis); null when never verified. */
  verified_at: string | null;
  revoked: boolean;
  /** A trusted (published/certified) version newer than this one exists. */
  newer_available: boolean;
  /** Certification expiry; null when the certification carries none. */
  expires_at: string | null;
  /** Highest trusted version seen (evidence for newer_available). */
  latest_trusted_version: number | null;
  /** Aggregate loads recorded for this version (build plan 3.1); null = none. */
  load_count: number | null;
  last_loaded_at: string | null;
  /** Advisory consumer-reported reliability evidence; never a trust verdict. */
  usage_feedback?: RegistryUsageFeedbackSummary;
};

// Aggregate usage signals (build plan 3.1). Deployment-local counters and
// recencies — counts and timestamps only, deliberately no identities and no
// per-user data.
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

export type RegistryUsageFeedbackOutcome = 'success' | 'partial' | 'failure' | 'blocked';
export type RegistryUsageFeedbackEnvironment = 'production' | 'staging' | 'development' | 'other';
export type RegistryUsageFeedbackFailureCode =
  | 'dependency_unavailable'
  | 'timeout'
  | 'policy_blocked'
  | 'invalid_artifact'
  | 'integration_error'
  | 'other';

export type RegistryUsageFeedbackReport = {
  report_urn: string;
  evidence_artifact_urn: string;
  evidence_sha256: string;
  report_id: string;
  publication_urn: string;
  outcome: RegistryUsageFeedbackOutcome;
  environment: RegistryUsageFeedbackEnvironment;
  invocations: number;
  failure_code?: RegistryUsageFeedbackFailureCode;
  occurred_at: string;
  received_at: string;
  actor_type: string;
};

export type RegistryUsageFeedbackSummary = {
  publication_urn: string;
  evaluated_at: string;
  window_days: 30 | 90;
  advisory: true;
  affects_trust_ranking: false;
  report_count: number;
  distinct_reporters: number;
  invocations: number;
  outcomes: Record<RegistryUsageFeedbackOutcome, number>;
  adverse_report_count: number;
  distinct_adverse_reporters: number;
  last_reported_at: string | null;
  last_adverse_at: string | null;
  /** Environment buckets with fewer than three distinct reporters are suppressed. */
  environments: Array<{
    environment: RegistryUsageFeedbackEnvironment;
    report_count: number;
    distinct_reporters: number;
  }>;
  recertification: {
    posture: 'none' | 'monitor' | 'review_recommended';
    reasons: string[];
  };
};

export type RegistryUsageFeedbackAttention = {
  publication_urn: string;
  entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
  logical_key: string;
  posture: 'review_recommended';
  reasons: string[];
  distinct_adverse_reporters_30d: number;
  last_adverse_at: string;
};

export type RegistryUsageFeedbackReportFact = {
  report_urn: string;
  publication_urn: string;
  actor_ref: string;
  actor_type: string;
  outcome: RegistryUsageFeedbackOutcome;
  environment: RegistryUsageFeedbackEnvironment;
  invocations: number;
  failure_code?: RegistryUsageFeedbackFailureCode;
  occurred_at: string;
  received_at: string;
};

export type RegistryOntologyExpansionMatch = {
  claim_id: string;
  query_concept_id: string;
  matched_text: string;
  matched_surface: 'concept_id' | 'label';
  relation: 'equivalent' | 'claim_is_subclass_of_query' | 'claim_is_superclass_of_query';
  distance: number;
  path: string[];
  points: number;
};

export type RegistryOntologyExpansionEvidence = {
  applied: boolean;
  reason?: 'unresolved' | 'no_matches' | 'matched';
  ontology_version?: string;
  ontology_sha256?: string | null;
  canonical_rdf_sha256?: string | null;
  matches: RegistryOntologyExpansionMatch[];
  truncated: boolean;
};

export type RegistrySearchMatch = {
  mode: 'keyword' | 'semantic';
  score: number;
  /** Exact legacy score before additive ontology expansion (semantic mode). */
  base_score?: number;
  expansion_score?: number;
  matched_claims: string[];
  matched_terms: string[];
  phrase_match: boolean;
  expanded_claims?: string[];
  expanded_terms?: string[];
  ontology_expansion?: RegistryOntologyExpansionEvidence;
};

export type RegistrySearchSkillResult = RegistrySkillSummary & {
  trust: RegistryTrustScore;
  match: RegistrySearchMatch;
  active_version?: number;
  /** Declared connector requirements of the active version. */
  connector_requirements?: string[];
};

export type RegistrySearchAgentResult = RegistryAgentSummary & {
  trust: RegistryTrustScore;
  match: RegistrySearchMatch;
};

export type RegistrySearchResult = {
  skills: RegistrySearchSkillResult[];
  agents: RegistrySearchAgentResult[];
};

export type RegistryAgentSummary = {
  agent_urn: string;
  agent_key: string;
  /** Logical-root namespace; legacy records report the reserved global namespace. */
  namespace_id: string;
  harness_name?: string;
  display_name?: string;
  description?: string;
  source_path?: string;
  tags?: string[];
  trust?: RegistryTrustScore;
  freshness?: RegistryFreshness;
};

export type ActiveReadPolicy = { on_revoked?: () => never };

export type RegistryAgentDetails = {
  agent: {
    urn: string;
    properties: Record<string, unknown>;
  };
  active_version?: RegistryAgentVersionDetails;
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

export type RegistrySkillSummary = {
  skill_urn: string;
  skill_key: string;
  /** Logical-root namespace; legacy records report the reserved global namespace. */
  namespace_id: string;
  display_name?: string;
  description?: string;
  source_path?: string;
  tags?: string[];
  trust?: RegistryTrustScore;
  freshness?: RegistryFreshness;
};

export type RegistrySkillDetails = {
  skill: {
    urn: string;
    properties: Record<string, unknown>;
  };
  active_version?: RegistrySkillVersionDetails;
  artifacts: Array<{
    artifact_urn: string;
    sha256?: string;
  }>;
};

export type RegistryAgentVersionDetails = {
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
  governance_artifacts: RegistryGovernanceArtifactRef[];
  freshness?: RegistryFreshness;
};

export type RegistrySkillVersionDetails = {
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
  governance_artifacts: RegistryGovernanceArtifactRef[];
  freshness?: RegistryFreshness;
};

export type RegistryTaskDetails = {
  task: {
    urn: string;
    properties: Record<string, unknown>;
  };
  targets: Array<{
    target_urn: string;
  }>;
};

export type RegistryOperationResult<T> = {
  task: RegistryTaskDetails;
  result: T;
};

export type RegistryArtifactDetails = {
  sha256: string;
  size_bytes: number;
  content: string;
  content_truncated: boolean;
  // True when the bytes returned were re-hashed and matched the requested
  // content address. False means the stored object could not be trusted.
  digest_verified: boolean;
  media_type?: string;
};

// Raw byte access for transport surfaces (for example an HTTP download
// endpoint). Text consumers keep using `RegistryArtifactDetails.content`.
export type RegistryArtifactBytes = {
  sha256: string;
  size_bytes: number;
  bytes: Uint8Array;
  digest_verified: boolean;
  media_type?: string;
};

// Publication snapshots that link an artifact, with the revocation signal read
// gates need. `revoked` is true when the snapshot is revoked or carries the
// revoked marker after archival.
export type RegistryArtifactReference = {
  publication_urn: string;
  entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
  revoked: boolean;
  eligible: boolean;
  implementation: boolean;
};

// DSSE (Dead Simple Signing Envelope) attestation ingestion. The payload is a
// JSON in-toto statement (for example SLSA provenance or an SPDX document
// predicate); the signature is verified over the DSSE PAE bytes against a
// trusted registry key before the attestation is recorded as evidence.
export type RegistryDsseSignature = {
  keyid?: string | undefined;
  sig: string;
};

export type RegistryDsseEnvelope = {
  payload_type: string;
  payload: string;
  signatures: RegistryDsseSignature[];
};

export type RegistryAttestationInput = {
  publication_urn: string;
  signer: string;
  key_ref: string;
  algorithm: string;
  envelope: RegistryDsseEnvelope;
  predicate_type?: string;
  note?: string;
};

export type RegistryAttestationRecord = {
  artifact_urn: string;
  sha256: string;
  signer: string;
  key_ref: string;
  algorithm: string;
  predicate_type: string;
  signature_valid: boolean;
  // True when the statement's subject digests matched an artifact of this
  // publication. Statements without subjects record false.
  subject_bound: boolean;
  subject_digests: string[];
  attached_at: string;
};

// Threat-intel advisories. A signed advisory document maps to publications by
// exact artifact digest first and by identifiers second; report mode returns
// the affected set, enforce mode also auto-revokes revocable matches with
// actor "threat-intel" and records the advisory as CAS evidence.
export type RegistryAdvisoryDocument = {
  advisory_id: string;
  source: string;
  severity: 'low' | 'moderate' | 'high' | 'critical';
  summary: string;
  published_at?: string;
  references?: string[];
  affected: {
    artifact_sha256?: string[];
    skills?: Array<{ skill_key: string; version?: number }>;
    agents?: Array<{ agent_key: string; version?: number }>;
  };
};

export type RegistryAdvisoryInput = {
  mode?: 'report' | 'enforce';
  advisory: RegistryAdvisoryDocument;
  signer: string;
  key_ref: string;
  algorithm: string;
  signature: string;
};

export type RegistryAdvisoryMatchOutcome = 'revoked' | 'already_revoked' | 'not_revocable' | 'reported';

export type RegistryAdvisoryMatch = {
  publication_urn: string;
  entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
  logical_key: string;
  version: number;
  matched_by: 'artifact_sha256' | 'identifier';
  status: string;
  outcome: RegistryAdvisoryMatchOutcome;
};

export type RegistryAdvisoryRecord = {
  advisory_urn: string;
  advisory_sha256: string;
  advisory_id: string;
  source: string;
  severity: 'low' | 'moderate' | 'high' | 'critical';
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
  matches: RegistryAdvisoryMatch[];
};

export type RegistryPublicationEnvelope = {
  publication_urn: string;
  logical_urn: string;
  entity_type: 'AGENT_VERSION' | 'SKILL_VERSION';
  canonical_json: string;
  canonical_json_sha256: string;
  canonicalization_algorithm: 'jcs-rfc8785' | 'json-key-sort-v1';
  // The publication envelope is frozen as a CAS artifact at publish time so
  // the published bytes stay stable while later evidence is attached. These
  // fields reference that frozen artifact (absent for legacy publications).
  publication_envelope_artifact_urn?: string;
  publication_envelope_sha256?: string;
  canonical_rdf_sha256?: string;
  canonical_rdf_artifact_urn?: string;
  published_at?: string;
  publisher?: string;
  policy_version?: string;
  validation_status?: string;
  validation_report?: string;
  signature_ref?: string;
  approved_by?: string;
  approved_role?: string;
  artifacts: Array<{
    artifact_urn: string;
    sha256?: string;
  }>;
  governance_artifacts: RegistryGovernanceArtifactRef[];
  detached_signatures: RegistryDetachedSignatureRecord[];
  provenance_refs?: {
    upstream_version_urns?: string[];
    openlineage?: {
      job_namespace?: string;
      job_name?: string;
      run_id?: string;
      event_time?: string;
    };
  };
  revocation_refs?: {
    revoked_at?: string;
    revoked_by?: string;
    revocation_reason?: string;
  };
  supersession_refs?: {
    superseded_by_version_urn?: string;
  };
  transparency_append_intent?: RegistryTransparencyAppendIntentRef;
};

export type RegistryDetachedSignatureVerification = {
  artifact_urn: string;
  key_ref: string;
  signature_algorithm: string;
  signed_payload: 'canonical_json' | 'canonical_rdf';
  signature_kind: 'trusted_key' | 'keyless';
  envelope_sha256_matches: boolean;
  trusted_public_key_resolved: boolean;
  trusted_public_key_urn?: string;
  /**
   * Key-rotation posture (trusted-key signatures only): the key is trusted
   * and inside its validity window RIGHT NOW. False with a resolved key means
   * the signature verifies against a superseded/expired key whose trust
   * window covered the recorded signing time (historical verification).
   * Revoked keys never resolve.
   */
  key_trusted_at_signing?: boolean;
  /** Current trust_status of the signing key (trusted | superseded). */
  key_trust_status?: string;
  cryptographic_verification_passed: boolean;
  keyless?: {
    identity?: string;
    issuer?: string;
    verified: boolean;
    failure_kind?: string;
    error?: string;
    certificate_chain_pem?: string;
    // The moment certificate validity is evaluated against. Bound Rekor
    // entries anchor at their attested integratedTime; otherwise stored
    // keyless records use the registry-witnessed attach time (signed_at),
    // never audit time: Fulcio certificates live minutes.
    validity_evaluated_at?: string;
    tlog?: {
      present: boolean;
      verified: boolean;
      body_bound: boolean;
      integrated_time_verified: boolean;
      log_index?: number;
      integrated_time?: string;
      failure_kind?: string;
      error?: string;
    };
  };
  transparency_log_ref?: string;
  inclusion_proof_ref?: string;
  inclusion_proof_present: boolean;
  trusted_transparency_log_resolved: boolean;
  transparency_log_urn?: string;
  checkpoint_key_ref?: string;
  checkpoint_key_resolved: boolean;
  checkpoint_signature_valid: boolean;
  transparency_proof_resolved: boolean;
  transparency_proof_validated: boolean;
  transparency_verification_status: 'verified' | 'missing' | 'reference_only' | 'mismatch' | 'invalid';
  verification_status:
    | 'verified'
    | 'signature_mismatch'
    | 'missing_trusted_key'
    | 'cryptographic_failure'
    | 'untrusted_certificate'
    | 'expired_certificate'
    | 'identity_policy_failed'
    | 'keyless_not_configured'
    | 'tlog_inclusion_promise_failed'
    | 'tlog_not_configured';
};

export type RegistryTransparencyAppendIntentVerification = {
  source_type: 'publication_envelope' | 'governance_event';
  request_id: string;
  request_record_sha256: string;
  s3_uri: string;
  tessera_submission_status?: 'staged_only' | 'submitted';
  tessera_submission_error?: string;
  tessera_entry_index?: number;
  tessera_add_url?: string;
  tessera_checkpoint_url?: string;
  tessera_checkpoint_tree_size?: number;
  tessera_checkpoint_root_hash?: string;
  tessera_checkpoint_note_sha256?: string;
  tessera_checkpoint_artifact_urn?: string;
  checkpoint_artifact_present: boolean;
  committed_by_checkpoint: boolean;
  verification_status: 'committed' | 'staged_only' | 'submission_failed';
};

export type RegistryReviewInput = {
  decision: 'approve' | 'reject';
  review_role?: string;
};

export type RegistryPendingReviewItem = {
  publication_urn: string;
  entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
  logical_key: string;
  lifecycle_status: string;
  review_status: string;
  policy_version?: string;
};

// Process/task lineage (roadmap worksession 41): lifecycle tasks as a
// first-class, cross-cutting activity surface — every operation a TASK
// (prov:Activity) with its target (prov:wasGeneratedBy), actors
// (prov:wasAssociatedWith + role), and used evidence (prov:used).
export type RegistryTaskAgent = {
  urn: string;
  agent_name?: string;
  role?: string;
};

export type RegistryTaskUsedEntity = {
  urn: string;
  entity_type?: string;
};

export type RegistryTaskRecord = {
  urn: string;
  operation: string;
  status: string;
  author: string;
  occurred_at?: string;
  version?: number;
  skill_key?: string;
  agent_key?: string;
  note?: string;
  /** Review decisions carry the recorded role (review tasks). */
  approved_by?: string;
  approved_role?: string;
  /** The policy version the operation ran against, when recorded. */
  policy_version?: string;
  /** The version the task acted on (sg:targets). */
  target_urn?: string;
  /** Populated on task detail; empty on list rows. */
  agents: RegistryTaskAgent[];
  /** Populated on task detail; empty on list rows. */
  used: RegistryTaskUsedEntity[];
};

export type RegistryTaskList = {
  tasks: RegistryTaskRecord[];
  total: number;
};

export type RegistryCompiledSkillClaim = {
  skill_key?: string;
  display_name?: string;
  description?: string;
  capability_claims: string[];
  interfaces: { inputs: string[]; outputs: string[] };
  constraints: string[];
  warnings: string[];
};

export type RegistryCompileSkillResult = {
  compiled: RegistryCompiledSkillClaim;
  ontology_mapping: {
    ontology_version: string | null;
    ontology_package_resolved: boolean;
    mapped: string[];
    unmapped: string[];
  };
};

export type RegistryDeFactoObservationSource =
  | 'mcp_search'
  | 'api_search'
  | 'mcp_load'
  | 'custom';

export type RegistryDeFactoObservationOrigin =
  | 'draft_validation'
  | 'runtime_observation'
  | 'all';

export type RegistryDeFactoPrincipalBucket =
  | '0'
  | '1'
  | '2'
  | '3-5'
  | '6-10'
  | '11+';

export type RegistryDeFactoSourceCounts = Record<RegistryDeFactoObservationSource, number>;

export type RegistryDeFactoObservationInput = {
  term: string;
  source: RegistryDeFactoObservationSource;
  ontology_version?: string;
  ontology_kind?: 'skill_area' | 'registry_shape';
  observed_at?: string;
};

export type RegistryDeFactoObservationReceipt = {
  accepted: number;
  dropped: number;
  terms_recorded: number;
  dropped_reasons: {
    term_limit: number;
    principal_daily_limit: number;
  };
  received_at: string;
  request_id?: string;
  created: boolean;
  advisory: true;
  affects_ontology: false;
};

export type RegistryDeFactoTermDetails = {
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

export type RegistryDeFactoTermCandidateAnalysis = {
  term: string;
  occurrences: number;
  bound_in: string[];
  unbound_in: string[];
  example_version_urns: string[];
  origin: 'draft_validation' | 'runtime_observation' | 'mixed';
  runtime_observations: number;
  runtime_sources: RegistryDeFactoSourceCounts;
  runtime_first_observed_at: string | null;
  runtime_last_observed_at: string | null;
  runtime_distinct_principals: RegistryDeFactoPrincipalBucket;
};

export type RegistryDeFactoRuntimeOntologyAnalysis = {
  ontology_version: string;
  observations: number;
  bound_observations: number;
  unbound_observations: number;
  unclassified_observations: number;
  distinct_terms: number;
};

export type RegistryDeFactoRuntimeObservationSummary = {
  window_days: number | null;
  since: string | null;
  until: string | null;
  total_observations: number;
  distinct_terms: number;
  sources: RegistryDeFactoSourceCounts;
  first_observed_at: string | null;
  last_observed_at: string | null;
  distinct_principals: RegistryDeFactoPrincipalBucket;
  ontology_versions: RegistryDeFactoRuntimeOntologyAnalysis[];
};

export type RegistryDeFactoOntologyAnalysis = {
  ontology_version: string;
  versions_analyzed: number;
  claims_total: number;
  distinct_claims: number;
  unbound_claims: number;
  unbound_terms: string[];
};

/**
 * Read-only corpus mining over every skill/agent version snapshot: how
 * claims distribute across resolved skill-area ontologies, which terms are
 * unbound (de facto vocabulary demand), and per-ontology drift stats.
 * Recording and promotion stay at validation time / human review.
 */
export type RegistryDeFactoVocabularyAnalysis = {
  totals: {
    versions_analyzed: number;
    versions_with_claims: number;
    versions_without_ontology: number;
    claims_total: number;
    distinct_claims: number;
    bound_claims: number;
    unbound_claims: number;
  };
  candidates: RegistryDeFactoTermCandidateAnalysis[];
  ontology_versions: RegistryDeFactoOntologyAnalysis[];
  runtime_observations: RegistryDeFactoRuntimeObservationSummary;
  filters: {
    origin: RegistryDeFactoObservationOrigin;
    since: string | null;
    until: string | null;
    window_days: number | null;
  };
};

export type RegistryGovernanceTransparencyComparison = {
  log_id: string;
  internal_tree_size: number;
  companion_tree_size: number;
  /** Internal events anchored by a companion record (same index + urn). */
  internal_events_anchored: number;
  missing_anchors: Array<{ leaf_index: number; event_artifact_urn: string }>;
  missing_anchor_count: number;
  /** Companion entries whose claimed leaf hash equals the re-derived one. */
  companion_records_verified: number;
  companion_record_mismatches: Array<{
    companion_leaf_index: number;
    companion_leaf_hash: string;
    derived_leaf_hash: string;
  }>;
  status: 'consistent' | 'companion_empty' | 'divergent';
  compared_at: string;
};

export type RegistryGovernanceLogState = {
  log_id: string;
  tree_size: number;
  root_hash: string | null;
  updated_at?: string;
  leaves: Array<{
    leaf_index: number;
    leaf_hash: string;
    event_artifact_urn?: string;
  }>;
};

export type RegistryGovernanceLogProof = {
  log_id: string;
  leaf_index: number;
  tree_size: number;
  leaf_hash: string;
  proof_hashes: string[];
  root_hash: string;
  event_artifact_urn?: string;
};

export type RegistryGovernanceLogReplay = {
  log_id: string;
  tree_size: number;
  recorded_root_hash: string | null;
  recomputed_root_hash: string | null;
  consistent: boolean;
};

// Trust event feed (build plan 2.2): filtered, cursor-friendly projections of
// the governance events already recorded at lifecycle operations. Position is
// the Merkle log leaf index, so consumers can request inclusion proofs for
// exactly the events they act on.
export type RegistryGovernanceEvent = {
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

export type RegistryGovernanceEventPage = {
  events: RegistryGovernanceEvent[];
  latest_position: number | null;
};

// Signed webhook delivery: a management-plane push path over the canonical
// event feed. Subscriptions store no signing secret; requests are signed with
// a deployment-managed key. Delivery is AT LEAST ONCE — consumers deduplicate
// on the stable delivery id.
export type RegistryWebhookSubscriptionInput = {
  subscription_id: string;
  endpoint_url: string;
  event_types: string[];
  publication_urns?: string[];
  logical_keys?: string[];
  enabled?: boolean;
};

export type RegistryWebhookSubscription = {
  subscription_id: string;
  subscription_urn: string;
  endpoint_url: string;
  event_types: string[];
  publication_urns: string[];
  logical_keys: string[];
  enabled: boolean;
  /** Last canonical event position enqueued for this subscription. */
  cursor_position: number;
  created_at: string;
  updated_at: string;
  created_by: string;
};

export type RegistryWebhookDelivery = {
  delivery_id: string;
  delivery_urn: string;
  subscription_id: string;
  subscription_urn: string;
  /** Deterministic generation: initial = 0; replay generation increments. */
  generation: number;
  replay_of_delivery_urn?: string;
  event: RegistryGovernanceEvent;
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

export type RegistryWebhookDrainResult = {
  status: 'ok' | 'disabled';
  subscriptions_scanned: number;
  events_enqueued: number;
  deliveries_attempted: number;
  succeeded: number;
  retrying: number;
  dead: number;
  skipped: number;
};

export type RegistryProvenanceActivity = {
  task_urn: string;
  operation: string;
  status: string;
  occurred_at?: string;
  actor?: string;
  used: Array<{ urn: string; entity_type?: string }>;
  associated_agents: Array<{ urn: string; agent_name?: string; role?: string }>;
};

export type RegistryProvenanceEvidence = {
  /** SHA-256 over the RDFC-1.0 canonical N-Quads of the provenance export. */
  canonical_rdf_sha256: string;
  /** Content-addressed artifact holding the canonical N-Quads (fetch via /v1/artifacts/{sha256}). */
  canonical_rdf_artifact_urn: string;
};

export type RegistryProvenanceSignatureInput = {
  signer: string;
  /** Required for trusted-key signatures; keyless records derive it from the certificate identity. */
  key_ref?: string;
  algorithm?: string;
  signature?: string;
  /**
   * Optional explicit digest the signature was produced over. When present it
   * must equal the current canonical digest; stale payloads are rejected at
   * attach time (re-fetch the export and re-sign).
   */
  provenance_sha256?: string;
  /**
   * Keyless (sigstore/Fulcio) bundle. Requires `prepared_provenance_urn` from
   * `prepare-provenance-signature`: the bundle is verified over exactly the
   * pinned canonical N-Quads bytes, with live-clock certificate validity at
   * attach (Fulcio certificates live minutes).
   */
  keyless_bundle?: unknown;
  prepared_provenance_urn?: string;
};

export type RegistryPreparedProvenanceSignature = {
  prepared_provenance_urn: string;
  publication_urn: string;
  expires_at: string;
  /** SHA-256 over the pinned RDFC-1.0 canonical N-Quads — sign exactly these bytes. */
  provenance_sha256: string;
  /** Fetch the pinned canonical bytes via `GET /v1/artifacts/{sha256}`. */
  canonical_rdf_artifact_urn: string;
};

export type RegistryProvenanceSignatureRecord = {
  artifact_urn: string;
  sha256?: string;
  signer: string;
  key_ref: string;
  algorithm: string;
  signed_at: string;
  provenance_sha256: string;
  signature: string;
  /** Present for keyless signatures: the certificate identity and OIDC issuer. */
  keyless?: { identity: string; issuer: string };
};

export type RegistryProvenanceSignatureVerification = {
  artifact_urn: string;
  signer: string;
  key_ref: string;
  algorithm: string;
  signed_at: string;
  provenance_sha256: string;
  artifact_present: boolean;
  trusted_public_key_resolved: boolean;
  /** Key-rotation posture; see RegistryDetachedSignatureVerification. */
  key_trusted_at_signing?: boolean;
  key_trust_status?: string;
  /** Present for keyless signatures; bundle verification is server-side (see security/verification-vectors/MAPPING.md). */
  keyless?: {
    identity?: string;
    issuer?: string;
    verified: boolean;
    failure_kind?: string;
    error?: string;
    certificate_chain_pem?: string;
    // Anchored at the registry-witnessed attach time (signed_at) or the
    // attested Rekor integratedTime — never audit time.
    validity_evaluated_at?: string;
    tlog?: {
      present: boolean;
      verified: boolean;
      body_bound: boolean;
      integrated_time_verified: boolean;
      log_index?: number;
      integrated_time?: string;
      failure_kind?: string;
      error?: string;
    };
  };
  cryptographic_verification_passed: boolean;
  digest_matches_current: boolean;
  /**
   * `valid`: cryptographically verified over an artifact that matches the
   * current export. `stale`: verified, but the provenance has grown since
   * the signature was made (the signed export is still retrievable).
   * `invalid`: missing artifact, unresolvable/revoked key, or bad crypto.
   */
  verdict: 'valid' | 'invalid' | 'stale';
};

export type RegistryReportSignatureInput = {
  /** One of the version's `sg:validatedBy` report artifacts (SHACL report with an RDF export). */
  report_artifact_urn: string;
  signer: string;
  key_ref: string;
  algorithm: string;
  signature: string;
};

export type RegistryReportSignatureRecord = {
  artifact_urn: string;
  sha256?: string;
  signer: string;
  key_ref: string;
  algorithm: string;
  signed_at: string;
  report_artifact_urn: string;
  report_canonical_rdf_sha256: string;
  signature: string;
};

export type RegistryReportSignatureVerification = {
  artifact_urn: string;
  signer: string;
  key_ref: string;
  algorithm: string;
  signed_at: string;
  report_artifact_urn: string;
  report_canonical_rdf_sha256: string;
  /** The target report artifact is retrievable and still declares this digest. */
  report_artifact_present: boolean;
  /** The canonical N-Quads artifact the signature binds is retrievable. */
  canonical_artifact_present: boolean;
  trusted_public_key_resolved: boolean;
  /** Key-rotation posture; see RegistryDetachedSignatureVerification. */
  key_trusted_at_signing?: boolean;
  key_trust_status?: string;
  cryptographic_verification_passed: boolean;
  /** Reports are immutable: signatures are valid or invalid, never stale. */
  verdict: 'valid' | 'invalid';
};

export type RegistryPublicationProvenance = {
  entity: { urn: string; entity_type: string };
  derivation_chain: Array<{
    version_urn: string;
    was_derived_from: string[];
    activities: RegistryProvenanceActivity[];
  }>;
  replay: Array<{
    occurred_at?: string;
    operation: string;
    actor?: string;
    version_urn: string;
    status: string;
  }>;
  evidence: RegistryProvenanceEvidence;
  /** Detached signatures over canonical provenance exports (may bind older digests). */
  provenance_signatures: RegistryProvenanceSignatureVerification[];
  /** True when at least one signature exists and none is `invalid` (stale is acceptable). */
  all_provenance_signatures_verified: boolean;
  /** True when at least one signature verifies over exactly the current export. */
  current_provenance_signed: boolean;
};

export type RegistryPublicationVerification = {
  envelope: RegistryPublicationEnvelope;
  canonical_json_sha256_matches: boolean;
  canonical_rdf_sha256_matches: boolean | null;
  // Frozen publication envelope checks. `null` when the publication predates
  // envelope freezing (or the artifact could not be read).
  publication_envelope_artifact_present: boolean;
  publication_envelope_artifact_sha256_matches: boolean | null;
  live_envelope_matches_frozen_artifact: boolean | null;
  // DSSE/in-toto attestations attached via sg:attestedBy (build provenance,
  // SBOMs, scan results). Stored evidence is always signature-valid; the flag
  // aggregates the recorded set for consumers.
  attestations: RegistryAttestationRecord[];
  all_attestation_signatures_valid: boolean;
  all_detached_signatures_match_envelope: boolean;
  all_detached_signatures_resolve_trusted_key: boolean;
  all_detached_signatures_verify_cryptographically: boolean;
  all_detached_signatures_verified: boolean;
  all_detached_signatures_have_inclusion_proof: boolean;
  all_detached_signatures_validate_transparency_proof: boolean;
  signature_checks: RegistryDetachedSignatureVerification[];
  publication_append_intent?: RegistryTransparencyAppendIntentVerification;
  governance_append_intents: RegistryTransparencyAppendIntentVerification[];
  append_intent_verification_status: 'not_configured' | 'staged_only' | 'submission_failed' | 'partial' | 'committed';
  transparency_verification_status: 'verified' | 'missing' | 'reference_only' | 'mismatch' | 'invalid';
  verification_status:
    | 'verified'
    | 'digest_mismatch'
    | 'signature_mismatch'
    | 'missing_trusted_key'
    | 'cryptographic_failure'
    | 'untrusted_certificate'
    | 'expired_certificate'
    | 'identity_policy_failed'
    | 'keyless_not_configured'
    | 'tlog_inclusion_promise_failed'
    | 'tlog_not_configured';
};

export type CreateAgentInput = {
  agent_key: string;
  /** Trusted logical-root ownership metadata; never part of signed version properties. */
  namespace_id?: string;
  harness_name?: string;
  display_name?: string;
  description?: string;
  source_path?: string;
  artifact?: RegistryArtifactInput;
  skill_refs?: RegistrySkillRefInput[];
  governance?: RegistryGovernanceInput;
};

export type CreateSkillInput = {
  skill_key: string;
  /** Trusted logical-root ownership metadata; never part of signed version properties. */
  namespace_id?: string;
  display_name?: string;
  description?: string;
  source_path?: string;
  artifact?: RegistryArtifactInput;
};

export type CreateSkillDraftInput = {
  skill_key: string;
  /** Used only when this draft creates a new logical root. */
  namespace_id?: string;
  artifact: RegistryArtifactInput;
  author: string;
  display_name?: string;
  description?: string;
  source_path?: string;
  commit_sha?: string;
  git_tag?: string;
  artifact_signature?: string;
  capability_claims?: string[];
  /**
   * Approved connectors the workflow reads from (`<source>[:<pattern>]`);
   * validated at draft time (invalid entries are refused) and surfaced to
   * connector-filtered discovery.
   */
  connector_requirements?: string[];
  lineage?: RegistryLineageInput;
  governance?: RegistryGovernanceInput;
};

export type RegistryAutoRecertifyOperationContext = {
  job_id: string;
  window_key: string;
  policy_version: string;
  policy_snapshot_sha256: string;
};

export type SkillVersionOperationInput = {
  skill_key: string;
  version: number;
  author: string;
  note?: string;
  governance?: RegistryGovernanceInput;
  /** Internal provenance for versions renewed by a scheduled auto-recertify job. */
  auto_recertify_job?: RegistryAutoRecertifyOperationContext;
  // Single-request sign-then-publish: publish against the candidate envelope
  // pinned by prepareSkillPublication, optionally attaching client signatures
  // that must verify over exactly that envelope. Signatures are only accepted
  // together with a prepared publication.
  prepared_publication_urn?: string;
  signatures?: RegistryDetachedSignatureInput[];
};

export type CreateAgentDraftInput = {
  agent_key: string;
  harness_name?: string;
  /** Used only when this draft creates a new logical root. */
  namespace_id?: string;
  artifact: RegistryArtifactInput;
  author: string;
  display_name?: string;
  description?: string;
  source_path?: string;
  commit_sha?: string;
  git_tag?: string;
  artifact_signature?: string;
  capability_claims?: string[];
  skill_refs?: RegistrySkillRefInput[];
  governance?: RegistryGovernanceInput;
};

export type AgentVersionOperationInput = {
  agent_key: string;
  version: number;
  author: string;
  note?: string;
  governance?: RegistryGovernanceInput;
  /** Internal provenance for versions renewed by a scheduled auto-recertify job. */
  auto_recertify_job?: RegistryAutoRecertifyOperationContext;
  // Single-request sign-then-publish (see SkillVersionOperationInput).
  prepared_publication_urn?: string;
  signatures?: RegistryDetachedSignatureInput[];
};

export type RegistryDetachedSignatureInput = {
  signer: string;
  // Trusted-key signatures carry key_ref/algorithm/signature; keyless
  // (sigstore) signatures carry a bundle instead and let the registry derive
  // the identity and signature material from the certificate.
  key_ref?: string;
  algorithm?: string;
  signature?: string;
  keyless_bundle?: unknown;
  signed_payload?: 'canonical_json' | 'canonical_rdf';
  transparency_log_ref?: string;
  inclusion_proof_ref?: string;
  inclusion_proof?: RegistryTransparencyInclusionProofInput;
};

export type CreateTrustedPublicKeyInput = {
  key_ref: string;
  algorithm: string;
  public_key_pem: string;
  owner?: string;
  trust_scope?: string;
  valid_from?: string;
  valid_to?: string;
  transparency_log_ref?: string;
  inclusion_proof_ref?: string;
  supersedes_key_ref?: string;
};

export type RevokeTrustedPublicKeyInput = {
  key_ref: string;
  author: string;
  reason?: string;
};

// Trust-root rotation posture: a read-only report over the PUBLIC_KEY
// registry — every key's trust status, validity window, rotation chain
// links, and days until expiry — plus the keys that need operator attention
// (expiring soon, expired, superseded without a live successor).
export type RegistryTrustRootPostureEntry = {
  key_ref: string;
  key_urn: string;
  algorithm: string;
  trust_status: string;
  owner?: string;
  valid_from?: string;
  valid_to?: string;
  /** Days until valid_to (negative = expired); null when unbounded. */
  days_until_expiry: number | null;
  supersedes_key_ref?: string;
  superseded_by_key_ref?: string;
  superseded_at?: string;
  revoked_at?: string;
  /** Rotation evidence artifacts (sg:hasRotationEvidence), newest first. */
  rotation_evidence: Array<{ artifact_urn: string; sha256: string; rotated_at: string }>;
};

export type RegistryTrustRootPosture = {
  evaluated_at: string;
  /** Keys whose valid_to falls within this window are flagged expiring. */
  expiring_within_days: number;
  keys: RegistryTrustRootPostureEntry[];
  attention: Array<{
    key_ref: string;
    reason: 'expiring_soon' | 'expired' | 'superseded_without_successor' | 'revoked';
    detail: string;
  }>;
};

export type PolicyShapesFormat = 'legacy-json-v1' | 'shacl-turtle';

export type CreatePolicyPackageInput = {
  policy_version: string;
  author: string;
  /** Legacy JSON shape document, or authored SHACL Turtle when shapes_format is "shacl-turtle". */
  shapes: unknown;
  /** Authored W3C SHACL Turtle; omit for the legacy JSON shape document format. */
  shapes_format?: 'shacl-turtle';
  description?: string;
  /**
   * Policy lifecycle gates. Legacy JSON documents carry these inside the
   * shape document; for Turtle policies they are envelope metadata (SHACL
   * has no place for lifecycle gates). Top-level gates are rejected for
   * legacy documents.
   */
  require_human_review?: boolean;
  require_validation?: boolean;
  require_signature?: boolean;
  require_trusted_publisher?: boolean;
  require_build_provenance?: boolean;
  require_sbom?: boolean;
  /**
   * Certification gate: at least one verified detached signature must use a
   * post-quantum algorithm (currently ml-dsa-65). Keyless signatures do not
   * satisfy it (Fulcio certs are ECDSA until upstream migrates).
   */
  require_pqc_signature?: boolean;
  /** Certification gate requiring this exact ontology package version. */
  required_ontology_version?: string;
  /**
   * Optional GC reclamation approval rule stored as policy-package envelope
   * metadata (for both legacy JSON and authored Turtle policies). Jobs can
   * bind this policy version to snapshot the quorum/signature requirements.
   */
  reclamation_approval?: RegistryPolicyReclamationApprovalRuleInput;
  /**
   * Optional automatic recertification renewal rule stored as policy-package
   * envelope metadata. Automatic jobs only renew versions whose bound policy
   * enables it and the deployment explicitly opts in.
   */
  recertification_renewal?: RegistryPolicyRecertificationRenewalInput;
};

export type RegistryPolicyRecertificationRenewalInput = {
  auto_renew?: boolean;
  max_certifications_per_run?: number;
  minimum_days_since_certified?: number;
  require_review?: boolean;
  allowed_entities?: Array<'skill' | 'agent'>;
  expiry_window_days?: number;
  allow_ontology_drift?: boolean;
};

export type RegistryPolicyRecertificationRenewal = {
  auto_renew: boolean;
  max_certifications_per_run?: number;
  minimum_days_since_certified: number;
  require_review: boolean;
  allowed_entities: Array<'skill' | 'agent'>;
  expiry_window_days?: number;
  allow_ontology_drift: boolean;
};

export type RegistryPolicyReclamationApprovalRuleInput = {
  quorum: number;
  require_signed_approvals?: boolean;
  allowed_approver_key_refs?: string[];
};

export type RegistryPolicyReclamationApprovalRule = {
  quorum: number;
  require_signed_approvals: boolean;
  allowed_approver_key_refs?: string[];
};

// Policy simulation (build plan 3.3b): dry-run a registered policy package
// against selected publication versions — standard verdicts, zero lifecycle
// side effects (no reports, artifacts, tasks, events, or node writes).
export type RegistryPolicySimulationViolation = {
  focusNode: string;
  resultPath?: string;
  sourceConstraintComponent: string;
  sourceShape: string;
  sourceConstraint?: string;
  message: string;
  severity: 'Violation' | 'Warning' | 'Info';
};

export type RegistryPolicySimulationTarget = {
  publication_urn: string;
  entity_type?: 'SKILL_VERSION' | 'AGENT_VERSION';
  logical_key?: string;
  version?: number;
  found: boolean;
  conforms: boolean;
  failures: string[];
  violations: RegistryPolicySimulationViolation[];
  policy?: {
    resolved: boolean;
    shapes_format?: string;
    shapes_sha256?: string;
    engine?: string;
  };
};

export type RegistryPolicySimulation = {
  policy_version: string;
  policy_package_sha256: string | null;
  /** True only when every target was found and conforms. */
  conforms: boolean;
  targets: RegistryPolicySimulationTarget[];
};

// Publication gate hints (build plan 3.3c): a non-throwing, read-only mirror
// of the policy-driven gate enforcement — "which gate would reject this, and
// why" for a version's current state.
export type RegistryGateHint = {
  gate:
    | 'require_human_review'
    | 'require_validation'
    | 'require_signature'
    | 'require_trusted_publisher'
    | 'require_build_provenance'
    | 'require_sbom'
    | 'require_pqc_signature'
    | 'required_ontology_version';
  operation: 'publish' | 'certify';
  /** The bound policy configures this gate. */
  applicable: boolean;
  satisfied: boolean;
  reason: string;
};

export type RegistryPublicationGateHints = {
  publication_urn: string;
  /** Null when no policy package is bound to the version. */
  policy_version: string | null;
  gates: RegistryGateHint[];
  /** True when no applicable publish/certify gate is unsatisfied. */
  would_publish: boolean;
  would_certify: boolean;
};

export type RegistryPolicyPackageGates = {
  require_human_review: boolean;
  require_validation: boolean;
  require_signature: boolean;
  require_trusted_publisher: boolean;
  require_build_provenance: boolean;
  require_sbom: boolean;
  require_pqc_signature: boolean;
  required_ontology_version: string | null;
};

export type RegistryPolicyPackageDetails = {
  artifact_urn: string;
  sha256: string;
  policy_version: string;
  created_by: string;
  created_at: string;
  description?: string;
  shapes_format: PolicyShapesFormat;
  shapes: unknown;
  /** Normalized gates parsed from the digest-verified CAS envelope; null when unreadable. */
  gates: RegistryPolicyPackageGates | null;
  /** Normalized GC reclamation approval rule from the digest-verified envelope; null when absent/unreadable. */
  reclamation_approval: RegistryPolicyReclamationApprovalRule | null;
  /** Normalized automatic recertification renewal rule from the digest-verified envelope; null when absent/unreadable. */
  recertification_renewal: RegistryPolicyRecertificationRenewal | null;
};

export type OntologyPackageFormat = 'legacy-json-v1' | 'owl-turtle';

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

export type OntologyNormalizedAxiomCounts = {
  concepts: number;
  subclass_relationships: number;
  disjoint_pairs: number;
  equivalences: number;
  subclass_expressions: number;
  /** Profile v4 only. */
  properties?: number;
  /** Profile v4 only. */
  property_restrictions?: number;
  /** Profile v12 only. */
  individuals?: number;
  /** Profile v12 only (object + data property assertions). */
  individual_assertions?: number;
  /** Profile v12 only. */
  class_keys?: number;
};

export type CreateOntologyPackageInput = {
  ontology_version: string;
  supersedes_ontology_version?: string;
  author: string;
  /** Legacy JSON ontology document, or authored OWL Turtle when ontology_format is "owl-turtle". */
  ontology: unknown;
  /** Authored OWL Turtle ontology package; omit for the legacy JSON format. */
  ontology_format?: 'owl-turtle';
  /** Required with the OWL format (the registry kind is envelope metadata there). */
  ontology_kind?: 'registry_shape' | 'skill_area';
  /** Authored OWL profile version (only accepted with ontology_format "owl-turtle"; default v1). */
  reasoning_profile?: OntologyReasoningProfile;
  description?: string;
};

export type RegistryOntologyPackageDetails = {
  artifact_urn: string;
  sha256: string;
  ontology_version: string;
  supersedes_ontology_version?: string;
  superseded_by_ontology_versions: string[];
  ontology_kind: 'registry_shape' | 'skill_area';
  ontology_format: OntologyPackageFormat;
  reasoning_profile: OntologyReasoningProfile;
  normalized_axiom_counts: OntologyNormalizedAxiomCounts;
  /** Local import references; profile v2 has no imports (always empty). */
  imports: string[];
  /** RDFC-1.0 canonical digest over the ontology's semantic projection (format-independent). */
  canonical_rdf_sha256: string;
  canonical_rdf_artifact_urn: string;
  created_by: string;
  created_at: string;
  description?: string;
  ontology: unknown;
};

export type OntologyCurrentKind = 'registry_shape' | 'skill_area';

export type OntologyCurrentTarget = {
  artifact_urn: string;
  sha256: string;
  ontology_version: string;
  ontology_kind: OntologyCurrentKind;
  ontology_format: OntologyPackageFormat;
  canonical_rdf_sha256: string;
};

export type OntologyCurrentDeclaration = {
  declaration_id: string;
  declaration_urn: string;
  declaration_sha256: string;
  generation: number;
  ontology_kind: OntologyCurrentKind;
  action: 'declare' | 'clear';
  declared_by: string;
  declared_by_type: string;
  declared_at: string;
  rationale: string;
  previous_declaration_sha256: string | null;
  ontology_package: OntologyCurrentTarget | null;
};

export type RegistryOntologyCurrentStatus = {
  ontology_kind: OntologyCurrentKind;
  status: 'undeclared' | 'declared' | 'cleared' | 'invalid';
  current_declaration: OntologyCurrentDeclaration | null;
  current_ontology: OntologyCurrentTarget | null;
  history: OntologyCurrentDeclaration[];
  reason?: string;
};

export type RegistryOntologyCurrentDeclarations = {
  ontology_current: RegistryOntologyCurrentStatus[];
};

export type CreateOntologyCurrentDeclarationInput = {
  declaration_id: string;
  action: 'declare' | 'clear';
  expected_current_declaration_sha256: string | null;
  rationale: string;
  ontology_version?: string;
  declared_by: string;
  declared_by_type: string;
  ontology_kind: OntologyCurrentKind;
};

export type OntologyDriftPackage = {
  artifact_urn: string;
  sha256: string;
  ontology_version: string;
  ontology_kind: OntologyCurrentKind;
  ontology_format: OntologyPackageFormat;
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
  | {
      type: 'dataHasValue';
      property: string;
      value: string;
      datatype: string;
    }
  | {
      type: 'dataCardinality';
      property: string;
      kind: 'min' | 'max' | 'exact';
      value: number;
      datatype?: string;
    }
  | {
      type: 'objectHasValue';
      property: string;
      individual: string;
    }
  | {
      type: 'oneOf';
      individuals: string[];
    };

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
  /** Present for profile v5+ comparisons only. */
  alias_changes?: Array<{
    concept_id: string;
    base_aliases: string[];
    target_aliases: string[];
  }>;
  added_disjoint_pairs: Array<[string, string]>;
  removed_disjoint_pairs: Array<[string, string]>;
  /** Present for profile v2 comparisons only. */
  added_equivalences?: OntologyDriftEquivalence[];
  removed_equivalences?: OntologyDriftEquivalence[];
  added_subclass_expressions?: OntologyDriftSubclassExpression[];
  removed_subclass_expressions?: OntologyDriftSubclassExpression[];
  /** Present for profile v4 comparisons only. */
  added_properties?: OntologyDriftPropertyDefinition[];
  removed_properties?: OntologyDriftPropertyDefinition[];
  changed_properties?: Array<{
    property_id: string;
    base: OntologyDriftPropertyDefinition;
    target: OntologyDriftPropertyDefinition;
  }>;
  /** Present for profile v12 comparisons only. */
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

export type RegistryOntologyDriftReport = {
  advisory: true;
  read_only: true;
  ontology_kind: OntologyCurrentKind;
  status: 'compared' | 'undeclared' | 'cleared' | 'invalid';
  base_ontology: OntologyDriftPackage;
  target_ontology: OntologyDriftPackage | null;
  target_source: 'explicit' | 'current' | null;
  current_declaration_sha256: string | null;
  authoring_format_changed: boolean | null;
  /** Present when either compared document uses profile v2. */
  reasoning_profile_changed?: boolean;
  semantic_digest_changed: boolean | null;
  drift_detected: boolean | null;
  changes: OntologyDriftChanges | null;
  changes_truncated: boolean;
  change_counts: OntologyDriftChangeCounts | null;
  changes_sha256: string | null;
  reason?: string;
};

export type OntologyImpactLifecycleScope = 'certified' | 'deprecated' | 'all';

export type OntologyRecertificationImpactQuery = {
  ontology_kind: OntologyCurrentKind;
  lifecycle?: OntologyImpactLifecycleScope;
  entity_type?: 'skill' | 'agent' | 'all';
  base_ontology_version?: string;
  limit?: number;
  offset?: number;
  /** Internal attention-inbox scan filter; not exposed on the HTTP contract. */
  other_kind_evidence?: 'mismatch' | 'omit';
  /** Internal attention-inbox scan filter; not exposed on the HTTP contract. */
  unreadable_evidence?: 'report' | 'omit';
  /**
   * Internal namespace-authorized scoping for ontology-impact jobs; not
   * exposed on the HTTP contract. Candidates outside these namespaces are
   * skipped before impact budgets are charged.
   */
  authorized_namespaces?: string[];
};

export type OntologyRecertificationImpactCurrent = {
  ontology_kind: OntologyCurrentKind;
  status: 'undeclared' | 'declared' | 'cleared' | 'invalid';
  declaration_sha256: string | null;
  ontology_package: OntologyDriftPackage | null;
  reason?: string;
};

export type SkillAreaOntologyImpactCurrent = OntologyRecertificationImpactCurrent & {
  ontology_kind: 'skill_area';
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
  report: RegistryOntologyDriftReport;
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

export type RegistryOntologyRecertificationImpact = {
  advisory: true;
  read_only: true;
  automatic_recertification: false;
  evaluated: boolean;
  ontology_kind: OntologyCurrentKind;
  lifecycle: OntologyImpactLifecycleScope;
  base_ontology_version: string | null;
  current: OntologyRecertificationImpactCurrent;
  counts: OntologyRecertificationImpactCounts;
  items: OntologyRecertificationImpactItem[];
  drift_reports: OntologyRecertificationImpactDriftReport[];
  total: number;
  limit: number;
  offset: number;
};

export type RegistryValidationReportSelection = {
  publication_urn: string;
  validation_report_artifact_urn: string;
  target_ontology_version?: string;
  ontology_kind?: 'skill_area' | 'registry_shape';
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

export type RegistryPublishedOntologyImpactLatestQuery = {
  ontology_kind?: 'skill_area' | 'registry_shape';
  target_ontology_version?: string;
  entity_type?: 'skill' | 'agent' | 'all';
  limit?: number;
  offset?: number;
};

export type RegistryPublishedOntologyImpactLatestItem = Omit<
  PublishedOntologyImpactItem,
  'assessment'
> & {
  assessment: PublishedOntologyImpactItem['assessment'] | 'aligned';
  selection_basis: 'latest_strict_report_by_validated_at_then_artifact_urn';
  candidate_reports: number;
  skipped_reports: number;
};

export type RegistryPublishedOntologyImpactLatestTruncation = {
  reason: string;
  budget: number | null;
  observed: number | null;
};

export type RegistryPublishedOntologyImpactLatest = {
  advisory: true;
  read_only: true;
  automatic_recertification: false;
  automatic_certification: false;
  assessment_scope: 'published_validation_report';
  evidence_kind: 'validation_report';
  evaluated: boolean;
  selection: 'latest_strict_report_per_published_version';
  ontology_kind: 'skill_area' | 'registry_shape';
  target_source: 'current' | 'explicit';
  target_ontology: OntologyDriftPackage | null;
  current: OntologyRecertificationImpactCurrent;
  status: 'complete' | 'truncated' | 'concurrent_modification' | 'not_evaluated';
  truncated: boolean;
  truncation: RegistryPublishedOntologyImpactLatestTruncation | null;
  items: RegistryPublishedOntologyImpactLatestItem[];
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

export type RegistryPublishedOntologyImpact = {
  advisory: true;
  read_only: true;
  automatic_recertification: false;
  automatic_certification: false;
  assessment_scope: 'published_validation_report';
  evidence_kind: 'validation_report';
  evaluated: boolean;
  ontology_kind: 'skill_area' | 'registry_shape';
  target_source: 'current' | 'explicit';
  target_ontology: OntologyDriftPackage | null;
  current: OntologyRecertificationImpactCurrent;
  item: PublishedOntologyImpactItem | null;
  drift_reports: OntologyRecertificationImpactDriftReport[];
};

/**
 * Bounded attention-inbox scan over strict published validation reports linked
 * to lifecycle-published versions. It evaluates every strict report against
 * verified operator-current ontology for the requested kind (`skill_area`
 * default or `registry_shape`) and never infers a single "latest" report from
 * link order or timestamps.
 */
export type RegistryPublishedOntologyImpactAttention = {
  advisory: true;
  read_only: true;
  automatic_recertification: false;
  automatic_certification: false;
  assessment_scope: 'published_validation_report';
  evidence_kind: 'validation_report';
  evaluated: boolean;
  ontology_kind: 'skill_area' | 'registry_shape';
  current: OntologyRecertificationImpactCurrent;
  items: PublishedOntologyImpactItem[];
  total: number;
  limit: number;
  scanned_versions: number;
  scanned_reports: number;
  skipped_reports: number;
  aligned_reports: number;
  reason?: string;
};

/** Fresh version metadata plus the exact operator-selected report fingerprint. */
export type PublishedValidationEvidence = {
  artifact_urn: string;
  artifact_sha256: string;
  logical_key: string;
  version: number;
  lifecycle_status: 'published' | 'deprecated';
  published_at: string | null;
  version_ontology_version: string | null;
  version_policy_version: string | null;
  validated_at: string;
  ontology_version: string;
  ontology_package_artifact_urn: string;
  ontology_package_sha256: string;
  ontology_canonical_rdf_sha256: string;
  policy_version: string;
  policy_package_artifact_urn: string;
  policy_package_sha256: string;
  binding_source: 'exact_validation_report_snapshot';
};

/** Request-local cache with immutable policy identity rechecked on every cache hit. */
export type PublishedValidationEvidenceReadCache = {
  policyFormats: Map<string, { policy_version: string; shapes_format: 'legacy-json-v1' | 'shacl-turtle' } | null>;
  verification_bytes: number;
};

/** Snapshot used to reject observed report/lifecycle changes during a drill-down read. */
export type PublishedValidationReportIdentity = {
  lifecycle_status: string | null;
  entity_type: string | null;
  logical_key: string | null;
  version: number | null;
  published_at: string | null;
  version_ontology_version: string | null;
  version_policy_version: string | null;
  report_urn: string | null;
  report_sha256: string | null;
};

export type CreateTransparencyLogInput = {
  log_id: string;
  origin: string;
  checkpoint_key_ref: string;
  log_type?: string;
  trust_scope?: string;
  valid_from?: string;
  valid_to?: string;
  witness_quorum?: number;
};

export type CreateTransparencyWitnessInput = {
  log_id: string;
  witness_id: string;
  key_ref: string;
  witness_type?: string;
  valid_from?: string;
  valid_to?: string;
};

export type RevokeTransparencyLogInput = {
  log_id: string;
  author: string;
  reason?: string;
};

export type RevokeTransparencyWitnessInput = {
  log_id: string;
  witness_id: string;
  author: string;
  reason?: string;
};

export type CreateTransparencyCheckpointInput = {
  log_id: string;
  checkpoint_body?: string;
  checkpoint_signature?: string;
  signed_note?: string;
  consistency_proof?: RegistryTransparencyConsistencyProofInput;
  witness_attestations?: RegistryTransparencyWitnessAttestationInput[];
  transparency_log_ref?: string;
};

export type RegistryTransparencyObservationSourceType =
  | 'log'
  | 'witness'
  | 'distributor'
  | 'peer';

export type RegistryTransparencyObservationSourceProvenance = {
  source_key: string;
  observed_from_type: RegistryTransparencyObservationSourceType;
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

export type RegistryTransparencySplitViewForensics = {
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

export type RegistryTransparencyLogVerification = {
  transparency_log: RegistryTransparencyLogDetails;
  checkpoint_signature_valid: boolean;
  checkpoint_consistency_verified: boolean;
  trusted_checkpoint_key_resolved: boolean;
  witness_quorum_required: number;
  witness_quorum_met: boolean;
  witness_checks: Array<{
    witness_id: string;
    trusted_witness_resolved: boolean;
    trusted_key_resolved: boolean;
    signature_valid: boolean;
    /** Waxing-style: the witness also cosigned the checkpoint note directly. */
    note_cosignature_verified?: boolean;
    verification_status: 'verified' | 'missing_witness' | 'missing_key' | 'cryptographic_failure';
  }>;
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
  checkpoint_chain: RegistryTransparencyCheckpointChain;
  checkpoint_history: RegistryTransparencyCheckpointDetails[];
  observations: RegistryTransparencyCheckpointObservation[];
  observation_provenance: RegistryTransparencyObservationSourceProvenance[];
  split_view: RegistryTransparencySplitViewForensics;
  disagreements: RegistryTransparencyCheckpointDisagreement[];
  gossip_events: RegistryTransparencyGossipEvent[];
  witness_policy?: RegistryTransparencyWitnessPolicyEvaluation;
};

export type RegistryTransparencyTimelineEvent = {
  event_id: string;
  kind: 'checkpoint' | 'observation' | 'witness_attestation' | 'gossip' | 'disagreement';
  occurred_at: string;
  summary: string;
  related_urns: string[];
};

export interface RegistryService {
  listTrustedPublicKeys(input: {
    limit?: number;
    offset?: number;
  }): Promise<{ public_keys: RegistryTrustedPublicKeySummary[] }>;
  getTrustedPublicKey(input: { key_ref: string }): Promise<RegistryTrustedPublicKey | null>;
  createTrustedPublicKey(input: CreateTrustedPublicKeyInput): Promise<CreateResult<RegistryTrustedPublicKey>>;
  revokeTrustedPublicKey(input: RevokeTrustedPublicKeyInput): Promise<RegistryTrustedPublicKey>;
  getTrustRootPosture(input?: { expiring_within_days?: number }): Promise<RegistryTrustRootPosture>;
  getGraphSubgraph(
    input: RegistryGraphSubgraphInput,
  ): Promise<RegistryGraphSubgraphOutput | null>;

  createPolicyPackage(input: CreatePolicyPackageInput): Promise<CreateResult<RegistryPolicyPackageDetails>>;
  listPolicyPackages(): Promise<{ policy_packages: RegistryPolicyPackageDetails[] }>;
  getPolicyPackage(input: { policy_version: string }): Promise<RegistryPolicyPackageDetails | null>;
  simulatePolicyPackage(input: {
    policy_version: string;
    publication_urns: string[];
  }): Promise<RegistryPolicySimulation>;

  createOntologyPackage(input: CreateOntologyPackageInput): Promise<CreateResult<RegistryOntologyPackageDetails>>;
  listOntologyPackages(): Promise<{ ontology_packages: RegistryOntologyPackageDetails[] }>;
  getOntologyPackage(input: { ontology_version: string }): Promise<RegistryOntologyPackageDetails | null>;
  listOntologyCurrentDeclarations(): Promise<RegistryOntologyCurrentDeclarations>;
  declareOntologyCurrent(input: CreateOntologyCurrentDeclarationInput): Promise<{
    ontology_current: RegistryOntologyCurrentStatus[];
    declaration: OntologyCurrentDeclaration;
    created: boolean;
    auto_revalidation_job: {
      revalidation_job: RegistryRevalidationJobSummary;
      created: boolean;
    } | null;
  }>;
  getOntologyDrift(input: {
    base_ontology_version: string;
    target_ontology_version?: string;
  }): Promise<RegistryOntologyDriftReport>;
  getOntologyRecertificationImpact(input: OntologyRecertificationImpactQuery): Promise<RegistryOntologyRecertificationImpact>;
  getPublishedOntologyImpact(input: RegistryValidationReportSelection): Promise<RegistryPublishedOntologyImpact>;
  getLatestPublishedOntologyImpact(
    input?: RegistryPublishedOntologyImpactLatestQuery,
  ): Promise<RegistryPublishedOntologyImpactLatest>;
  getPublishedOntologyImpactAttention(options?: {
    limit?: number;
    ontology_kind?: 'skill_area' | 'registry_shape';
    other_kind_evidence?: 'mismatch' | 'omit';
    unreadable_evidence?: 'report' | 'omit';
  }): Promise<RegistryPublishedOntologyImpactAttention>;

  listTransparencyLogs(input: {
    limit?: number;
    offset?: number;
  }): Promise<{ transparency_logs: RegistryTransparencyLogSummary[] }>;
  getTransparencyLog(input: { log_id: string }): Promise<RegistryTransparencyLogDetails | null>;
  createTransparencyLog(input: CreateTransparencyLogInput): Promise<CreateResult<RegistryTransparencyLogDetails>>;
  revokeTransparencyLog(input: RevokeTransparencyLogInput): Promise<RegistryTransparencyLogDetails>;
  createTransparencyWitness(input: CreateTransparencyWitnessInput): Promise<CreateResult<RegistryTransparencyLogDetails>>;
  revokeTransparencyWitness(input: RevokeTransparencyWitnessInput): Promise<RegistryTransparencyLogDetails>;
  createTransparencyCheckpoint(input: CreateTransparencyCheckpointInput): Promise<RegistryTransparencyCheckpointDetails>;
  createTransparencyCheckpointObservation(
    input: CreateTransparencyCheckpointObservationInput,
  ): Promise<RegistryTransparencyCheckpointObservation>;
  createTransparencyGossipEvent(input: CreateTransparencyGossipEventInput): Promise<RegistryTransparencyGossipEvent>;
  getTransparencyLogVerification(input: { log_id: string }): Promise<RegistryTransparencyLogVerification | null>;
  getTransparencyWitnessCoverage(input?: { include_scoring?: boolean }): Promise<RegistryTransparencyWitnessCoverage>;
  getTransparencyLogTimeline(input: { log_id: string }): Promise<{ events: RegistryTransparencyTimelineEvent[] } | null>;
  createTransparencyWitnessPolicy(
    input: CreateTransparencyWitnessPolicyInput,
  ): Promise<CreateResult<RegistryTransparencyWitnessPolicy>>;
  getTransparencyWitnessPolicy(input: {
    log_id: string;
  }): Promise<{ log_id: string; current_policy: RegistryTransparencyWitnessPolicy | null; history: RegistryTransparencyWitnessPolicy[] }>;
  createGossipPeerAnnouncement(
    input: CreateGossipPeerAnnouncementInput,
  ): Promise<CreateResult<RegistryGossipPeerAnnouncement>>;
  listGossipPeerAnnouncements(
    input?: ListGossipPeerAnnouncementsInput,
  ): Promise<{ announcements: RegistryGossipPeerAnnouncement[] }>;
  reconcilePublicationTransparency(input: {
    publication_urn: string;
  }): Promise<RegistryTransparencyReconciliation>;

  listAgents(input: {
    harness_name?: string;
    limit?: number;
    offset?: number;
    sort?: 'default' | 'trust';
    tag?: string;
    /** Public catalog filter, applied before pagination. Omit for all namespaces. */
    namespace_id?: string;
  }): Promise<{ agents: RegistryAgentSummary[] }>;
  getAgentByKey(input: { agent_key: string }): Promise<RegistryAgentDetails | null>;
  getAgentByUrn(input: { agent_urn: string } & ActiveReadPolicy): Promise<RegistryAgentDetails | null>;
  createAgent(input: CreateAgentInput): Promise<CreateResult<RegistryAgentDetails>>;
  listAgentVersions(input: { agent_key: string }): Promise<{ versions: RegistryAgentVersionDetails[] }>;
  getAgentVersion(input: { agent_key: string; version: number }): Promise<RegistryAgentVersionDetails | null>;
  getActiveAgentVersion(input: { agent_key: string } & ActiveReadPolicy): Promise<RegistryAgentVersionDetails | null>;
  getAgentPublicationEnvelope(input: { agent_key: string; version: number }): Promise<RegistryPublicationEnvelope | null>;
  getAgentPublicationVerification(input: { agent_key: string; version: number }): Promise<RegistryPublicationVerification | null>;
  createAgentDetachedSignature(
    input: { agent_key: string; version: number } & RegistryDetachedSignatureInput,
  ): Promise<RegistryDetachedSignatureRecord>;
  createAgentProvenanceSignature(
    input: { agent_key: string; version: number } & RegistryProvenanceSignatureInput,
  ): Promise<CreateResult<RegistryProvenanceSignatureRecord>>;
  prepareAgentProvenanceSignature(input: {
    agent_key: string;
    version: number;
  }): Promise<RegistryPreparedProvenanceSignature>;
  createAgentReportSignature(
    input: { agent_key: string; version: number } & RegistryReportSignatureInput,
  ): Promise<CreateResult<RegistryReportSignatureRecord>>;
  getPublicationReportSignatures(input: {
    publication_urn: string;
  }): Promise<RegistryReportSignatureVerification[]>;
  createAgentDraft(input: CreateAgentDraftInput): Promise<RegistryOperationResult<RegistryAgentVersionDetails>>;
  validateAgentVersion(input: AgentVersionOperationInput): Promise<RegistryOperationResult<RegistryAgentVersionDetails>>;
  revalidateAgentVersion(input: AgentVersionOperationInput): Promise<RegistryOperationResult<RegistryAgentVersionDetails>>;
  prepareAgentPublication(input: AgentVersionOperationInput): Promise<RegistryPreparedPublication>;
  publishAgentVersion(input: AgentVersionOperationInput): Promise<RegistryOperationResult<RegistryAgentVersionDetails>>;
  promoteAgentVersion(input: AgentVersionOperationInput): Promise<RegistryOperationResult<RegistryAgentVersionDetails>>;
  deprecateAgentVersion(input: AgentVersionOperationInput): Promise<RegistryOperationResult<RegistryAgentVersionDetails>>;
  certifyAgentVersion(input: AgentVersionOperationInput): Promise<RegistryOperationResult<RegistryAgentVersionDetails>>;
  recertifyAgentVersion(input: AgentVersionOperationInput): Promise<RegistryOperationResult<RegistryAgentVersionDetails>>;
  revokeAgentVersion(input: AgentVersionOperationInput): Promise<RegistryOperationResult<RegistryAgentVersionDetails>>;
  archiveAgentVersion(input: AgentVersionOperationInput): Promise<RegistryOperationResult<RegistryAgentVersionDetails>>;

  listSkills(input: {
    limit?: number;
    offset?: number;
    sort?: 'default' | 'trust';
    tag?: string;
    /** Public catalog filter, applied before pagination. Omit for all namespaces. */
    namespace_id?: string;
  }): Promise<{ skills: RegistrySkillSummary[] }>;
  /**
   * Operators curate free-form tags on the logical entity (not a taxonomy):
   * normalized (trimmed, case-insensitively deduped, sorted, charset- and
   * count-limited) and stored on the SKILL/AGENT node.
   */
  updateTags(input: {
    entity_type: 'SKILL' | 'AGENT';
    logical_key: string;
    tags: string[];
  }): Promise<{ tags: string[] }>;
  /**
   * Discovery search. `keyword` keeps the substring behavior over
   * key/name/description/source; `semantic` scores deterministic token and
   * capability-claim coverage plus bounded ontology label/hierarchy
   * expansion for bound skills, exposing additive relation/path evidence.
   * Keyword mode honors trust/default ordering; semantic mode orders by
   * match relevance first and trust second.
   */
  searchRegistry(input: {
    query: string;
    type: 'skill' | 'agent' | 'all';
    mode: 'keyword' | 'semantic';
    /** Keyword mode only: 'default' preserves natural scan order; 'trust' (default) trust-ranks. */
    sort?: 'default' | 'trust';
    /**
     * Narrow skills to those whose active version declares a matching
     * connector requirement (`connector_requirements`): `<source>` matches
     * the source, `<source>:<glob>` matches the full requirement text.
     * Agents are unaffected.
     */
    connector?: string;
    limit?: number;
    /** Public catalog filter, applied before matching and result limits. */
    namespace_id?: string;
  }): Promise<RegistrySearchResult>;
  getSkillByKey(input: { skill_key: string }): Promise<RegistrySkillDetails | null>;
  getSkillByUrn(input: { skill_urn: string } & ActiveReadPolicy): Promise<RegistrySkillDetails | null>;
  createSkill(input: CreateSkillInput): Promise<CreateResult<RegistrySkillDetails>>;
  listSkillVersions(input: { skill_key: string }): Promise<{ versions: RegistrySkillVersionDetails[] }>;
  getSkillVersion(input: { skill_key: string; version: number }): Promise<RegistrySkillVersionDetails | null>;
  getActiveSkillVersion(input: { skill_key: string } & ActiveReadPolicy): Promise<RegistrySkillVersionDetails | null>;
  getSkillPublicationEnvelope(input: { skill_key: string; version: number }): Promise<RegistryPublicationEnvelope | null>;
  getPublicationProvenance(input: { publication_urn: string }): Promise<RegistryPublicationProvenance | null>;
  getPublicationVerification(input: { publication_urn: string }): Promise<RegistryPublicationVerification | null>;
  getPublicationGateHints(input: { publication_urn: string }): Promise<RegistryPublicationGateHints | null>;
  compileSkillSource(input: {
    source_type: 'markdown' | 'tool_manifest';
    content: string;
    ontology_version?: string;
  }): Promise<RegistryCompileSkillResult>;
  listDeFactoTerms(input?: { status?: 'candidate' | 'promoted' | 'rejected' }): Promise<{ terms: RegistryDeFactoTermDetails[] }>;
  recordDeFactoObservations(input: {
    actor_type: string;
    actor_ref: string;
    request_id?: string;
    observations: RegistryDeFactoObservationInput[];
  }): Promise<RegistryDeFactoObservationReceipt>;
  analyzeDeFactoVocabulary(input?: {
    ontology_version?: string;
    origin?: RegistryDeFactoObservationOrigin;
    since?: string;
    until?: string;
    window_days?: number;
  }): Promise<RegistryDeFactoVocabularyAnalysis>;
  reviewDeFactoTerm(input: {
    term: string;
    action: 'promote' | 'reject';
    author: string;
    source_ontology_version?: string;
    target_ontology_version?: string;
  }): Promise<RegistryDeFactoTermDetails>;
  getArtifactRetention(input: { sha256: string }): Promise<RegistryArtifactRetention | null>;
  getGovernanceLogState(): Promise<RegistryGovernanceLogState>;
  compareGovernanceTransparencyLog(): Promise<RegistryGovernanceTransparencyComparison>;
  getGovernanceLogProof(input: { leaf_index: number }): Promise<RegistryGovernanceLogProof | null>;
  replayGovernanceLog(): Promise<RegistryGovernanceLogReplay>;
  getGovernanceEvents(input?: {
    event_type?: string;
    publication_urn?: string;
    logical_key?: string;
    since?: string;
    until?: string;
    after_position?: number;
    limit?: number;
  }): Promise<RegistryGovernanceEventPage>;
  createWebhookSubscription(
    input: RegistryWebhookSubscriptionInput & { author: string },
  ): Promise<RegistryWebhookSubscription>;
  listWebhookSubscriptions(input?: {
    limit?: number;
    offset?: number;
  }): Promise<{ subscriptions: RegistryWebhookSubscription[] }>;
  getWebhookSubscription(input: { subscription_id: string }): Promise<RegistryWebhookSubscription | null>;
  updateWebhookSubscription(input: {
    subscription_id: string;
    author: string;
    endpoint_url?: string;
    event_types?: string[];
    publication_urns?: string[];
    logical_keys?: string[];
    enabled?: boolean;
  }): Promise<RegistryWebhookSubscription>;
  listWebhookDeliveries(input: {
    subscription_id: string;
    limit?: number;
    offset?: number;
  }): Promise<{ deliveries: RegistryWebhookDelivery[] }>;
  replayWebhookDelivery(input: {
    delivery_urn: string;
    author: string;
  }): Promise<RegistryWebhookDelivery>;
  drainWebhookDeliveries(input?: { limit?: number }): Promise<RegistryWebhookDrainResult>;
  getSkillPublicationVerification(input: { skill_key: string; version: number }): Promise<RegistryPublicationVerification | null>;
  createSkillDraft(input: CreateSkillDraftInput): Promise<RegistryOperationResult<RegistrySkillVersionDetails>>;
  validateSkillVersion(input: SkillVersionOperationInput): Promise<RegistryOperationResult<RegistrySkillVersionDetails>>;
  revalidateSkillVersion(input: SkillVersionOperationInput): Promise<RegistryOperationResult<RegistrySkillVersionDetails>>;
  prepareSkillPublication(input: SkillVersionOperationInput): Promise<RegistryPreparedPublication>;
  publishSkillVersion(input: SkillVersionOperationInput): Promise<RegistryOperationResult<RegistrySkillVersionDetails>>;
  promoteSkillVersion(input: SkillVersionOperationInput): Promise<RegistryOperationResult<RegistrySkillVersionDetails>>;
  deprecateSkillVersion(input: SkillVersionOperationInput): Promise<RegistryOperationResult<RegistrySkillVersionDetails>>;
  certifySkillVersion(input: SkillVersionOperationInput): Promise<RegistryOperationResult<RegistrySkillVersionDetails>>;
  recertifySkillVersion(input: SkillVersionOperationInput): Promise<RegistryOperationResult<RegistrySkillVersionDetails>>;
  revokeSkillVersion(input: SkillVersionOperationInput): Promise<RegistryOperationResult<RegistrySkillVersionDetails>>;
  archiveSkillVersion(input: SkillVersionOperationInput): Promise<RegistryOperationResult<RegistrySkillVersionDetails>>;
  reviewSkillVersion(
    input: SkillVersionOperationInput & RegistryReviewInput,
  ): Promise<RegistryOperationResult<RegistrySkillVersionDetails>>;
  reviewAgentVersion(
    input: AgentVersionOperationInput & RegistryReviewInput,
  ): Promise<RegistryOperationResult<RegistryAgentVersionDetails>>;
  listPendingReviews(): Promise<{ pending: RegistryPendingReviewItem[] }>;
  listTasks(input: {
    limit?: number;
    offset?: number;
    operation?: string;
    skill_key?: string;
    agent_key?: string;
  }): Promise<RegistryTaskList>;
  getTask(input: { task_urn: string }): Promise<RegistryTaskRecord | null>;
  createSkillDetachedSignature(
    input: { skill_key: string; version: number } & RegistryDetachedSignatureInput,
  ): Promise<RegistryDetachedSignatureRecord>;
  createSkillProvenanceSignature(
    input: { skill_key: string; version: number } & RegistryProvenanceSignatureInput,
  ): Promise<CreateResult<RegistryProvenanceSignatureRecord>>;
  prepareSkillProvenanceSignature(input: {
    skill_key: string;
    version: number;
  }): Promise<RegistryPreparedProvenanceSignature>;
  createSkillReportSignature(
    input: { skill_key: string; version: number } & RegistryReportSignatureInput,
  ): Promise<CreateResult<RegistryReportSignatureRecord>>;

  getArtifact(input: { sha256?: string; artifact_urn?: string }): Promise<RegistryArtifactDetails | null>;
  getArtifactBytes(input: { sha256?: string; artifact_urn?: string }): Promise<RegistryArtifactBytes | null>;
  getArtifactReferences(input: {
    artifact_urn: string;
  }): Promise<{ references: RegistryArtifactReference[] } | null>;
  attachAttestation(input: RegistryAttestationInput): Promise<{ attestation: RegistryAttestationRecord }>;
  ingestAdvisory(input: RegistryAdvisoryInput): Promise<{ advisory: RegistryAdvisoryRecord }>;
  getAdvisory(input: { advisory_id: string }): Promise<{ advisory: RegistryAdvisoryRecord } | null>;
  listAdvisories(input?: { limit?: number; offset?: number }): Promise<{ advisories: RegistryAdvisoryRecord[] }>;
  listAttestations(input: {
    publication_urn: string;
  }): Promise<{ attestations: RegistryAttestationRecord[] } | null>;

  // Recertification + revalidation (build plan 2.1).
  getRecertificationQueue(input?: {
    state?: RegistryRecertificationState | 'all';
    entity_type?: 'skill' | 'agent' | 'all';
    limit?: number;
    offset?: number;
  }): Promise<RegistryRecertificationQueue>;
  createRevalidationJob(input: {
    job_id: string;
    author: string;
    created_by?: string;
    scope?: RegistryRevalidationJobScope;
    entity_type?: 'skill' | 'agent' | 'all';
    limit?: number;
    mode?: RegistryRevalidationJobMode;
    ontology_kind?: OntologyCurrentKind;
    base_ontology_version?: string;
    /** Internal provenance for jobs created automatically by a current-ontology declaration. */
    origin?: RegistryRevalidationJobOrigin;
    source_declaration_id?: string;
    source_declaration_urn?: string;
    source_declaration_sha256?: string;
    source_ontology_version?: string;
  }): Promise<CreateResult<RegistryRevalidationJobSummary>>;
  executeRevalidationJob(input: {
    job_id: string;
    author: string;
    authority?: RegistryRevalidationJobAuthority;
  }): Promise<RegistryRevalidationJobSummary>;
  createAutoRecertifyJob(input: {
    author: string;
    created_by?: string;
    limit?: number;
    window_key?: string;
  }): Promise<CreateResult<RegistryRevalidationJobSummary>>;
  drainPlannedAutoRecertifyJobs(input: {
    author: string;
    authority?: RegistryRevalidationJobAuthority;
    limit?: number;
  }): Promise<RegistryAutoRecertifyJobDrainResult>;
  drainPlannedOntologyImpactJobs(input: {
    author: string;
    authority?: RegistryRevalidationJobAuthority;
    limit?: number;
  }): Promise<RegistryOntologyImpactJobDrainResult>;
  getRevalidationJob(input: { job_id: string }): Promise<RegistryRevalidationJobSummary | null>;
  listRevalidationJobs(input?: { limit?: number; offset?: number }): Promise<{ jobs: RegistryRevalidationJobSummary[] }>;

  // Trust summary (build plan 2.2c): derived state for one version, used by
  // the MCP get_skill / get_agent read surfaces.
  getTrustSummary(input: { publication_urn: string }): Promise<RegistryTrustSummary | null>;

  // Usage signals (build plan 3.1): surface planes record aggregate
  // encounters (loads, artifact fetches, verify outcomes); reads are
  // deployment-local counters with no identity attached.
  recordUsageSignal(input: {
    signal: 'load' | 'artifact_fetch' | 'verify' | 'verify_failure';
    publication_urn?: string;
    artifact_sha256?: string;
  }): Promise<void>;
  getUsageSignal(input: {
    publication_urn?: string;
    artifact_sha256?: string;
  }): Promise<RegistryUsageSignal | null>;

  // Append-only consumer reliability feedback. Actor attribution is derived
  // from the authenticated principal and pseudonymized; summaries are
  // advisory and never affect trust/freshness/gates/verification.
  recordUsageFeedback(input: {
    actor_type: string;
    actor_ref: string;
    report_id: string;
    publication_urn: string;
    outcome: RegistryUsageFeedbackOutcome;
    occurred_at: string;
    environment?: RegistryUsageFeedbackEnvironment;
    invocations?: number;
    failure_code?: RegistryUsageFeedbackFailureCode;
  }): Promise<CreateResult<RegistryUsageFeedbackReport>>;
  getUsageFeedbackSummary(input: {
    publication_urn: string;
    window_days?: 30 | 90;
  }): Promise<RegistryUsageFeedbackSummary | null>;
  listUsageFeedbackAttention(): Promise<RegistryUsageFeedbackAttention[]>;
}
