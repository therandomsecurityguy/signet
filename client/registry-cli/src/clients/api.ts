import { readFile } from 'node:fs/promises';

import type {
  AgentCreatePlan,
  GovernanceSeedSpec,
  SkillSeedPlan,
} from '../types.js';

function timeAwarePath(
  apiPath: string,
  params: Record<string, string | undefined>,
): string {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) query.set(key, value);
  }
  const encoded = query.toString();
  return encoded ? `${apiPath}?${encoded}` : apiPath;
}

export class RegistryOperatorApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code?: string,
  ) {
    super(message);
    this.name = 'RegistryOperatorApiError';
  }
}

type AgentVersionOperation = {
  result: { agent_version: { properties: { version: number; lifecycle_status: string } } };
};

export type CreateOntologyPackageInput = {
  ontology_version: string;
  supersedes_ontology_version?: string;
  author: string;
  ontology: unknown;
  ontology_format?: 'owl-turtle';
  ontology_kind?: 'registry_shape' | 'skill_area';
  reasoning_profile?: 'signet-owl-profile-v1' | 'signet-owl-profile-v2' | 'signet-owl-profile-v3' | 'signet-owl-profile-v4' | 'signet-owl-profile-v5' | 'signet-owl-profile-v6' | 'signet-owl-profile-v7' | 'signet-owl-profile-v8' | 'signet-owl-profile-v9' | 'signet-owl-profile-v10' | 'signet-owl-profile-v11' | 'signet-owl-profile-v12';
  description?: string;
};

export type CreatePolicyPackageInput = {
  policy_version: string;
  author: string;
  shapes: unknown;
  shapes_format?: 'shacl-turtle';
  description?: string;
  require_human_review?: boolean;
  require_validation?: boolean;
  require_signature?: boolean;
  require_trusted_publisher?: boolean;
  require_build_provenance?: boolean;
  require_sbom?: boolean;
  require_pqc_signature?: boolean;
  required_ontology_version?: string;
};

export type RegistryOperatorApiClient = {
  createSkillDraft(plan: SkillSeedPlan, apiToken: string): Promise<{ version: number; artifactUrn?: string }>;
  setSkillTags(skillKey: string, tags: string[], apiToken: string): Promise<void>;
  setAgentTags(agentKey: string, tags: string[], apiToken: string): Promise<void>;
  validateSkillVersion(
    input: { skill_key: string; version: number; author: string; note?: string; governance?: GovernanceSeedSpec },
    apiToken: string,
  ): Promise<void>;
  publishSkillVersion(
    input: { skill_key: string; version: number; author: string; note?: string; governance?: GovernanceSeedSpec },
    apiToken: string,
  ): Promise<void>;
  certifySkillVersion(
    input: { skill_key: string; version: number; author: string; note?: string; governance?: GovernanceSeedSpec },
    apiToken: string,
  ): Promise<void>;
  prepareAgentPublication(
    agentKey: string,
    version: number,
    input: { author: string; note?: string },
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  publishAgentVersion(
    input: {
      agent_key: string;
      version: number;
      author: string;
      note?: string;
      prepared_publication_urn?: string;
      signatures?: Array<{
        signer: string;
        key_ref?: string;
        algorithm?: string;
        signature?: string;
        keyless_bundle?: Record<string, unknown>;
        signed_payload?: 'canonical_json' | 'canonical_rdf';
      }>;
    },
    apiToken: string,
  ): Promise<void>;
  certifyAgentVersion(
    input: { agent_key: string; version: number; author: string; note?: string },
    apiToken: string,
  ): Promise<void>;
  getActiveSkillVersion(skillKey: string, apiToken?: string): Promise<Record<string, unknown>>;
  listSkillVersions(skillKey: string, apiToken?: string): Promise<Record<string, unknown>>;
  getSkillVersion(skillKey: string, version: number, apiToken?: string): Promise<Record<string, unknown>>;
  getSkill(skillKey: string, apiToken?: string): Promise<Record<string, unknown>>;
  getActiveAgentVersion(agentKey: string, apiToken?: string): Promise<Record<string, unknown>>;
  getAgentVersions(agentKey: string, apiToken?: string): Promise<Record<string, unknown>>;
  createAgent(plan: AgentCreatePlan, apiToken: string, options?: { validateIfRequired: boolean }): Promise<Record<string, unknown>>;
  getAgent(agentKey: string, apiToken: string): Promise<Record<string, unknown>>;
  createOntologyPackage(input: CreateOntologyPackageInput, apiToken: string): Promise<Record<string, unknown>>;
  createPolicyPackage(input: CreatePolicyPackageInput, apiToken: string): Promise<Record<string, unknown>>;
  createTrustedPublicKey(
    input: { key_ref: string; algorithm: string; public_key_pem: string; owner: string },
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  createTransparencyLog(
    input: { log_id: string; origin: string; checkpoint_key_ref: string; log_type?: string; witness_quorum?: number },
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  createTransparencyWitness(
    logId: string,
    input: { witness_id: string; key_ref: string; witness_type?: string },
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  createTransparencyCheckpoint(
    logId: string,
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  createTransparencyObservation(
    logId: string,
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  createTransparencyGossipEvent(
    logId: string,
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  listTransparencyLogs(options?: { limit?: number; offset?: number }): Promise<Record<string, unknown>>;
  getTransparencyLog(logId: string, apiToken?: string): Promise<Record<string, unknown>>;
  getTransparencyLogVerification(logId: string, apiToken?: string): Promise<Record<string, unknown>>;
  getTransparencyLogTimeline(logId: string, apiToken?: string): Promise<Record<string, unknown>>;
  getWitnessCoverage(options?: { includeScoring?: boolean }): Promise<Record<string, unknown>>;
  getGovernanceTransparencyComparison(): Promise<Record<string, unknown>>;
  listAdvisories(options?: { limit?: number; offset?: number }): Promise<Record<string, unknown>>;
  getAdvisory(advisoryId: string): Promise<Record<string, unknown>>;
  listPolicyPackages(): Promise<Record<string, unknown>>;
  getPolicyPackage(policyVersion: string): Promise<Record<string, unknown>>;
  simulatePolicyPackage(
    policyVersion: string,
    publicationUrns: string[],
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  listOntologyPackages(): Promise<Record<string, unknown>>;
  getOntologyPackage(ontologyVersion: string): Promise<Record<string, unknown>>;
  listDeFactoTerms(options?: {
    status?: 'candidate' | 'promoted' | 'rejected';
  }): Promise<Record<string, unknown>>;
  getDeFactoTermsAnalysis(options?: {
    ontologyVersion?: string;
    origin?: 'draft_validation' | 'runtime_observation' | 'all';
    since?: string;
    until?: string;
    windowDays?: number;
  }): Promise<Record<string, unknown>>;
  getUsageSignal(options: {
    publicationUrn?: string;
    artifactSha256?: string;
  }): Promise<Record<string, unknown>>;
  getUsageFeedback(options: {
    publicationUrn: string;
    windowDays?: 30 | 90;
  }): Promise<Record<string, unknown>>;
  listPendingReviews(): Promise<Record<string, unknown>>;
  getSkillGateHints(skillKey: string, version: number): Promise<Record<string, unknown>>;
  getAgentGateHints(agentKey: string, version: number): Promise<Record<string, unknown>>;
  listTasks(options?: {
    limit?: number;
    offset?: number;
    operation?: string;
    skillKey?: string;
    agentKey?: string;
  }): Promise<Record<string, unknown>>;
  getTask(taskUrn: string): Promise<Record<string, unknown>>;
  getGraphSubgraph(rootUrn: string, depth?: number): Promise<Record<string, unknown>>;
  listCommits(options?: {
    validAt?: string;
    transactionAsOf?: string;
  }): Promise<Record<string, unknown>>;
  getCommit(
    commitId: string,
    options?: { validAt?: string; transactionAsOf?: string },
  ): Promise<Record<string, unknown>>;
  getCommitDiff(
    commitId: string,
    options?: {
      baseCommitId?: string;
      validAt?: string;
      transactionAsOf?: string;
    },
  ): Promise<Record<string, unknown>>;
  getCommitAncestry(
    commitId: string,
    options?: {
      maxDepth?: number;
      maxNodes?: number;
      validAt?: string;
      transactionAsOf?: string;
    },
  ): Promise<Record<string, unknown>>;
  getCommitDescendants(
    commitId: string,
    options?: {
      maxDepth?: number;
      maxNodes?: number;
      validAt?: string;
      transactionAsOf?: string;
    },
  ): Promise<Record<string, unknown>>;
  getCommitMergeBase(
    commitId: string,
    otherCommitId: string,
    options?: {
      maxDepth?: number;
      maxNodes?: number;
      validAt?: string;
      transactionAsOf?: string;
    },
  ): Promise<Record<string, unknown>>;
  getCommitRange(
    commitId: string,
    baseCommitId: string,
    options?: {
      maxDepth?: number;
      maxNodes?: number;
      validAt?: string;
      transactionAsOf?: string;
    },
  ): Promise<Record<string, unknown>>;
  getPointerTimeline(options?: {
    pointerKind?: 'ref' | 'workspace';
    pointerName?: string;
    author?: string;
    since?: string;
    until?: string;
    limit?: number;
    offset?: number;
    validAt?: string;
    transactionAsOf?: string;
  }): Promise<Record<string, unknown>>;
  listRefs(options?: {
    commitUrn?: string;
    validAt?: string;
    transactionAsOf?: string;
  }): Promise<Record<string, unknown>>;
  getRef(
    refName: string,
    options?: { validAt?: string; transactionAsOf?: string },
  ): Promise<Record<string, unknown>>;
  getRefHistory(
    refName: string,
    options?: { validAt?: string; transactionAsOf?: string },
  ): Promise<Record<string, unknown>>;
  listTags(options?: {
    commitUrn?: string;
    validAt?: string;
    transactionAsOf?: string;
  }): Promise<Record<string, unknown>>;
  getTag(
    tagName: string,
    options?: { validAt?: string; transactionAsOf?: string },
  ): Promise<Record<string, unknown>>;
  listWorkspaces(options?: {
    baseCommitUrn?: string;
    validAt?: string;
    transactionAsOf?: string;
  }): Promise<Record<string, unknown>>;
  getWorkspace(
    workspaceId: string,
    options?: { validAt?: string; transactionAsOf?: string },
  ): Promise<Record<string, unknown>>;
  getWorkspaceHistory(
    workspaceId: string,
    options?: { validAt?: string; transactionAsOf?: string },
  ): Promise<Record<string, unknown>>;
  listArtifactManifests(): Promise<Record<string, unknown>>;
  getArtifactManifest(manifestId: string): Promise<Record<string, unknown>>;
  getArtifactManifestDiff(
    manifestId: string,
    options?: { baseManifestId?: string },
  ): Promise<Record<string, unknown>>;
  listRetentionRoots(): Promise<Record<string, unknown>>;
  analyzeRetentionRoot(
    rootId: string,
    options?: { validAt?: string; transactionAsOf?: string },
  ): Promise<Record<string, unknown>>;
  previewGcPlan(
    rootId: string,
    options?: { validAt?: string; transactionAsOf?: string },
  ): Promise<Record<string, unknown>>;
  listGcJobs(): Promise<Record<string, unknown>>;
  getGcJob(jobId: string): Promise<Record<string, unknown>>;
  listGcJobExecutions(jobId: string): Promise<Record<string, unknown>>;
  getGcJobReclamationPreview(jobId: string): Promise<Record<string, unknown>>;
  listGcJobReclamations(jobId: string): Promise<Record<string, unknown>>;
  listGcJobReclamationApprovals(jobId: string): Promise<Record<string, unknown>>;
  getArtifactRetention(sha256: string): Promise<Record<string, unknown>>;
  listWebhookSubscriptions(
    options?: { limit?: number; offset?: number },
    apiToken?: string,
  ): Promise<Record<string, unknown>>;
  getWebhookSubscription(
    subscriptionId: string,
    apiToken?: string,
  ): Promise<Record<string, unknown>>;
  listWebhookDeliveries(
    subscriptionId: string,
    options?: { limit?: number; offset?: number },
    apiToken?: string,
  ): Promise<Record<string, unknown>>;
  listEvents(options?: {
    eventType?: string;
    publicationUrn?: string;
    logicalKey?: string;
    since?: string;
    until?: string;
    afterPosition?: number;
    limit?: number;
  }): Promise<Record<string, unknown>>;
  getGovernanceLog(): Promise<Record<string, unknown>>;
  getGovernanceLogProof(leafIndex: number): Promise<Record<string, unknown>>;
  replayGovernanceLog(): Promise<Record<string, unknown>>;
  getSkillPublicationEnvelope(skillKey: string, version: number, apiToken?: string): Promise<Record<string, unknown>>;
  getAgentPublicationEnvelope(agentKey: string, version: number, apiToken?: string): Promise<Record<string, unknown>>;
  getSkillPublicationVerification(
    skillKey: string,
    version: number,
    apiToken?: string,
  ): Promise<Record<string, unknown>>;
  getAgentPublicationVerification(
    agentKey: string,
    version: number,
    apiToken?: string,
  ): Promise<Record<string, unknown>>;
  listPublicKeys(
    options?: { limit?: number; offset?: number },
    apiToken?: string,
  ): Promise<Record<string, unknown>>;
  getPublicKey(keyRef: string, apiToken?: string): Promise<Record<string, unknown>>;
  getTrustRootPosture(options?: { expiringWithinDays?: number }): Promise<Record<string, unknown>>;
  getArtifactBytes(
    sha256: string,
    apiToken?: string,
    options?: { ifNoneMatch?: string },
  ): Promise<{
    bytes: Uint8Array;
    contentDigest?: string;
    mediaType?: string;
    etag?: string;
    notModified?: true;
  }>;
  createSkillDetachedSignature(
    skillKey: string,
    version: number,
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  getOntologyCurrent(): Promise<Record<string, unknown>>;
  getOntologyDrift(
    baseOntologyVersion: string,
    options?: { targetOntologyVersion?: string },
  ): Promise<Record<string, unknown>>;
  getOntologyImpact(options?: {
    ontologyKind?: 'registry_shape' | 'skill_area';
    lifecycle?: 'certified' | 'deprecated' | 'all';
    entityType?: 'skill' | 'agent' | 'all';
    baseOntologyVersion?: string;
    limit?: number;
    offset?: number;
  }): Promise<Record<string, unknown>>;
  getPublishedOntologyImpact(input: {
    ontologyKind?: 'registry_shape' | 'skill_area';
    publicationUrn: string;
    validationReportArtifactUrn: string;
    targetOntologyVersion?: string;
  }): Promise<Record<string, unknown>>;
  getLatestPublishedOntologyImpact(input?: {
    ontologyKind?: 'registry_shape' | 'skill_area';
    targetOntologyVersion?: string;
    entityType?: 'skill' | 'agent' | 'all';
    limit?: number;
    offset?: number;
  }): Promise<Record<string, unknown>>;
  getAttention(options?: {
    category?: 'trust_roots' | 'recertification' | 'ontology' | 'reviews' | 'advisories' | 'transparency';
    severity?: 'critical' | 'warning' | 'info';
    expiringWithinDays?: number;
  }): Promise<Record<string, unknown>>;
  getRecertificationQueue(options?: {
    state?: 'due' | 'approaching' | 'all';
    entityType?: 'skill' | 'agent' | 'all';
    limit?: number;
    offset?: number;
  }): Promise<Record<string, unknown>>;
  listRevalidationJobs(): Promise<Record<string, unknown>>;
  getRevalidationJob(jobId: string): Promise<Record<string, unknown>>;
  getTufStatus(repositoryId: string): Promise<Record<string, unknown>>;
  renewTufTimestamp(
    input: {
      repositoryId: string;
      minRemainingSeconds?: number;
      lifetimeSeconds?: number;
    },
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  getTufClientState(repositoryId: string, apiToken: string): Promise<Record<string, unknown>>;
  putTufClientState(
    input: {
      repositoryId: string;
      state: Record<string, unknown>;
      expectedRevision?: number;
    },
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  deleteTufClientState(
    repositoryId: string,
    expectedRevision: number,
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  getTufMetadata(input: {
    repositoryId: string;
    role: 'root' | 'targets' | 'snapshot' | 'timestamp' | 'mirrors';
    version?: number;
    roleName?: string;
  }): Promise<{ bytes: Uint8Array; text: string; contentDigest?: string }>;
  getTufTargetContent(input: {
    repositoryId: string;
    targetPath: string;
  }): Promise<{ bytes: Uint8Array; text: string; contentDigest?: string }>;
  verifyTufTarget(input: {
    repositoryId: string;
    targetPath: string;
  }): Promise<Record<string, unknown>>;
  createArtifactManifest(
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  createCommit(
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  createRetentionRoot(
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  createRef(
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  moveRef(
    refName: string,
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  createTag(
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  createWorkspace(
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  createDraftWorkspaceFromRef(
    refName: string,
    workspaceId: string,
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  transitionWorkspace(
    workspaceId: string,
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  expireDueWorkspaces(
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  createGcJob(
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  executeGcJob(
    jobId: string,
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  replanGcJob(
    jobId: string,
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  submitGcJobReclamationApproval(
    jobId: string,
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>>;
  reclaimGcJob(
    jobId: string,
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>>;
};

export class HttpRegistryOperatorApiClient implements RegistryOperatorApiClient {
  constructor(private readonly deps: { apiOrigin: string; fetchFn?: typeof fetch; extraHeaders?: Record<string, string> }) {}

  async createSkillDraft(plan: SkillSeedPlan, apiToken: string): Promise<{ version: number; artifactUrn?: string }> {
    const artifactContent = await readFile(plan.draft.artifact_path, 'utf8');
    const result = await this.fetchJson<{ result: { skill_version: { properties: Record<string, unknown> }; artifacts: Array<{ artifact_urn: string }> } }>(
      `/v1/skills/${encodeURIComponent(plan.draft.skill_key)}/drafts`,
      {
        method: 'POST',
        body: JSON.stringify({
          author: plan.draft.author,
          ...(plan.draft.display_name ? { display_name: plan.draft.display_name } : {}),
          ...(plan.draft.description ? { description: plan.draft.description } : {}),
          ...(plan.draft.source_path ? { source_path: plan.draft.source_path } : {}),
          ...(plan.draft.commit_sha ? { commit_sha: plan.draft.commit_sha } : {}),
          ...(plan.draft.git_tag ? { git_tag: plan.draft.git_tag } : {}),
          ...(plan.draft.artifact_signature ? { artifact_signature: plan.draft.artifact_signature } : {}),
          ...(plan.draft.capability_claims?.length ? { capability_claims: plan.draft.capability_claims } : {}),
          ...(plan.draft.connector_requirements?.length
            ? { connector_requirements: plan.draft.connector_requirements }
            : {}),
          ...(plan.draft.lineage ? { lineage: plan.draft.lineage } : {}),
          ...(plan.draft.governance ? { governance: plan.draft.governance } : {}),
          artifact: {
            content: artifactContent,
            encoding: 'utf8',
            media_type: plan.draft.artifact_media_type,
            original_path: plan.draft.source_path ?? plan.draft.artifact_path,
          },
        }),
      },
      apiToken,
    );

    const rawVersion = result.result.skill_version.properties['version'];
    const version = typeof rawVersion === 'number' ? rawVersion : Number(rawVersion ?? 0);
    return {
      version,
      artifactUrn: result.result.artifacts[0]?.artifact_urn,
    };
  }

  async setSkillTags(skillKey: string, tags: string[], apiToken: string): Promise<void> {
    await this.fetchJson(
      `/v1/skills/${encodeURIComponent(skillKey)}/tags`,
      { method: 'PUT', body: JSON.stringify({ tags }) },
      apiToken,
    );
  }

  async setAgentTags(agentKey: string, tags: string[], apiToken: string): Promise<void> {
    await this.fetchJson(
      `/v1/agents/${encodeURIComponent(agentKey)}/tags`,
      { method: 'PUT', body: JSON.stringify({ tags }) },
      apiToken,
    );
  }

  async validateSkillVersion(
    input: { skill_key: string; version: number; author: string; note?: string; governance?: GovernanceSeedSpec },
    apiToken: string,
  ): Promise<void> {
    await this.postSkillVersionAction('validate', input, apiToken);
  }

  async publishSkillVersion(
    input: {
      skill_key: string;
      version: number;
      author: string;
      note?: string;
      governance?: GovernanceSeedSpec;
      prepared_publication_urn?: string;
      signatures?: Array<{
        signer: string;
        key_ref?: string;
        algorithm?: string;
        signature?: string;
        keyless_bundle?: Record<string, unknown>;
        signed_payload?: 'canonical_json' | 'canonical_rdf';
      }>;
    },
    apiToken: string,
  ): Promise<void> {
    await this.postSkillVersionAction('publish', input, apiToken);
  }

  async prepareSkillPublication(
    skillKey: string,
    version: number,
    input: { author: string; note?: string; governance?: GovernanceSeedSpec },
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/skills/${encodeURIComponent(skillKey)}/versions/${version}/prepare-publication`,
      {
        method: 'POST',
        body: JSON.stringify({
          author: input.author,
          ...(input.note ? { note: input.note } : {}),
          ...(input.governance ? { governance: input.governance } : {}),
        }),
      },
      apiToken,
    );
  }

  async certifySkillVersion(
    input: { skill_key: string; version: number; author: string; note?: string; governance?: GovernanceSeedSpec },
    apiToken: string,
  ): Promise<void> {
    await this.postSkillVersionAction('certify', input, apiToken);
  }

  async prepareAgentPublication(
    agentKey: string,
    version: number,
    input: { author: string; note?: string },
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/agents/${encodeURIComponent(agentKey)}/versions/${version}/prepare-publication`,
      {
        method: 'POST',
        body: JSON.stringify({
          author: input.author,
          ...(input.note ? { note: input.note } : {}),
        }),
      },
      apiToken,
    );
  }

  async publishAgentVersion(
    input: {
      agent_key: string;
      version: number;
      author: string;
      note?: string;
      prepared_publication_urn?: string;
      signatures?: Array<{
        signer: string;
        key_ref?: string;
        algorithm?: string;
        signature?: string;
        keyless_bundle?: Record<string, unknown>;
        signed_payload?: 'canonical_json' | 'canonical_rdf';
      }>;
    },
    apiToken: string,
  ): Promise<void> {
    await this.postAgentVersionAction('publish', input, apiToken);
  }

  async certifyAgentVersion(
    input: { agent_key: string; version: number; author: string; note?: string },
    apiToken: string,
  ): Promise<void> {
    await this.postAgentVersionAction('certify', input, apiToken);
  }

  private async postAgentVersionAction(
    action: 'validate' | 'publish' | 'certify',
    input: {
      governance?: AgentCreatePlan['governance'];
      agent_key: string;
      version: number;
      author: string;
      note?: string;
      prepared_publication_urn?: string;
      signatures?: Array<{
        signer: string;
        key_ref?: string;
        algorithm?: string;
        signature?: string;
        keyless_bundle?: Record<string, unknown>;
        signed_payload?: 'canonical_json' | 'canonical_rdf';
      }>;
    },
    apiToken: string,
  ): Promise<AgentVersionOperation> {
    return await this.fetchJson(
      `/v1/agents/${encodeURIComponent(input.agent_key)}/versions/${input.version}/${action}`,
      {
        method: 'POST',
        body: JSON.stringify({
          author: input.author,
          ...(input.governance ? { governance: input.governance } : {}),
          ...(input.note ? { note: input.note } : {}),
          ...(input.prepared_publication_urn
            ? { prepared_publication_urn: input.prepared_publication_urn }
            : {}),
          ...(input.signatures ? { signatures: input.signatures } : {}),
        }),
      },
      apiToken,
    );
  }

  async getActiveSkillVersion(skillKey: string, apiToken?: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(`/v1/skills/${encodeURIComponent(skillKey)}/active`, undefined, apiToken);
  }

  async listSkillVersions(skillKey: string, apiToken?: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/skills/${encodeURIComponent(skillKey)}/versions`,
      undefined,
      apiToken,
    );
  }

  async getSkillVersion(skillKey: string, version: number, apiToken?: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/skills/${encodeURIComponent(skillKey)}/versions/${version}`,
      undefined,
      apiToken,
    );
  }

  async getSkill(skillKey: string, apiToken?: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(`/v1/skills/${encodeURIComponent(skillKey)}`, undefined, apiToken);
  }

  async getActiveAgentVersion(agentKey: string, apiToken?: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(`/v1/agents/${encodeURIComponent(agentKey)}/active`, undefined, apiToken);
  }

  async getAgentVersions(agentKey: string, apiToken?: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(`/v1/agents/${encodeURIComponent(agentKey)}/versions`, undefined, apiToken);
  }

  async createAgent(
    plan: AgentCreatePlan,
    apiToken: string,
    options?: { validateIfRequired: boolean },
  ): Promise<Record<string, unknown>> {
    const artifactContent = plan.artifact_path ? await readFile(plan.artifact_path, 'utf8') : null;
    const submit = <T>(author?: string) => this.fetchJson<T>(
      author ? `/v1/agents/${encodeURIComponent(plan.agent_key)}/drafts` : '/v1/agents',
      {
        method: 'POST',
        body: JSON.stringify({
          ...(author ? { author } : { agent_key: plan.agent_key }),
          ...(plan.harness_name ? { harness_name: plan.harness_name } : {}),
          ...(plan.display_name ? { display_name: plan.display_name } : {}),
          ...(plan.description ? { description: plan.description } : {}),
          ...(plan.source_path ? { source_path: plan.source_path } : {}),
          ...(artifactContent
            ? {
                artifact: {
                  content: artifactContent,
                  encoding: 'utf8',
                  media_type: plan.artifact_media_type ?? 'text/markdown',
                  original_path: plan.source_path ?? plan.artifact_path,
                },
              }
            : {}),
          ...(plan.skill_refs.length > 0 ? { skill_refs: plan.skill_refs } : {}),
          ...(plan.governance ? { governance: plan.governance } : {}),
        }),
      },
      apiToken,
    );

    try {
      return await submit<Record<string, unknown>>();
    } catch (err) {
      if (
        !options?.validateIfRequired || !artifactContent ||
        !(err instanceof RegistryOperatorApiError) ||
        err.status !== 409 || err.code !== 'AGENT_VERSION_VALIDATION_REQUIRED'
      ) throw err;
    }

    const author = plan.governance?.publisher ?? 'registry-operator';
    const draft = await submit<AgentVersionOperation>(author);
    const { version } = draft.result.agent_version.properties;
    if (!Number.isSafeInteger(version) || version < 1) throw new Error('Invalid agent draft version.');
    const input = { agent_key: plan.agent_key, version, author, governance: plan.governance };
    const validated = await this.postAgentVersionAction('validate', input, apiToken);
    if (validated.result.agent_version.properties.lifecycle_status !== 'validated') {
      throw new Error(`Agent ${plan.agent_key}@${version} failed validation.`);
    }
    return await this.postAgentVersionAction('publish', input, apiToken);
  }

  async getAgent(agentKey: string, apiToken: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(`/v1/agents/${encodeURIComponent(agentKey)}`, undefined, apiToken);
  }

  async createOntologyPackage(
    input: CreateOntologyPackageInput,
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      '/v1/ontology-packages',
      { method: 'POST', body: JSON.stringify(input) },
      apiToken,
    );
  }

  async createPolicyPackage(
    input: CreatePolicyPackageInput,
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      '/v1/policy-packages',
      { method: 'POST', body: JSON.stringify(input) },
      apiToken,
    );
  }

  async createTrustedPublicKey(
    input: { key_ref: string; algorithm: string; public_key_pem: string; owner: string },
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      '/v1/public-keys',
      {
        method: 'POST',
        body: JSON.stringify(input),
      },
      apiToken,
    );
  }

  async createTransparencyLog(
    input: { log_id: string; origin: string; checkpoint_key_ref: string; log_type?: string; witness_quorum?: number },
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      '/v1/transparency-logs',
      {
        method: 'POST',
        body: JSON.stringify(input),
      },
      apiToken,
    );
  }

  async createTransparencyWitness(
    logId: string,
    input: { witness_id: string; key_ref: string; witness_type?: string },
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/transparency-logs/${encodeURIComponent(logId)}/witnesses`,
      {
        method: 'POST',
        body: JSON.stringify(input),
      },
      apiToken,
    );
  }

  async createTransparencyCheckpoint(logId: string, input: Record<string, unknown>, apiToken: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/transparency-logs/${encodeURIComponent(logId)}/checkpoints`,
      {
        method: 'POST',
        body: JSON.stringify(input),
      },
      apiToken,
    );
  }

  async createTransparencyObservation(logId: string, input: Record<string, unknown>, apiToken: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/transparency-logs/${encodeURIComponent(logId)}/observations`,
      {
        method: 'POST',
        body: JSON.stringify(input),
      },
      apiToken,
    );
  }

  async createTransparencyGossipEvent(logId: string, input: Record<string, unknown>, apiToken: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/transparency-logs/${encodeURIComponent(logId)}/gossip-events`,
      {
        method: 'POST',
        body: JSON.stringify(input),
      },
      apiToken,
    );
  }

  async listTransparencyLogs(
    options: { limit?: number; offset?: number } = {},
  ): Promise<Record<string, unknown>> {
    const query = new URLSearchParams();
    if (options.limit !== undefined) query.set('limit', String(options.limit));
    if (options.offset !== undefined) query.set('offset', String(options.offset));
    const search = query.toString();
    return await this.fetchJson(`/v1/transparency-logs${search ? `?${search}` : ''}`);
  }

  async getTransparencyLog(logId: string, apiToken?: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(`/v1/transparency-logs/${encodeURIComponent(logId)}`, undefined, apiToken);
  }

  async getTransparencyLogVerification(logId: string, apiToken?: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(`/v1/transparency-logs/${encodeURIComponent(logId)}/verification`, undefined, apiToken);
  }

  async getTransparencyLogTimeline(logId: string, apiToken?: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(`/v1/transparency-logs/${encodeURIComponent(logId)}/timeline`, undefined, apiToken);
  }

  async getWitnessCoverage(
    options: { includeScoring?: boolean } = {},
  ): Promise<Record<string, unknown>> {
    const query = new URLSearchParams();
    if (options.includeScoring === true) query.set('include_scoring', 'true');
    const search = query.toString();
    return await this.fetchJson(
      `/v1/transparency-logs/witness/coverage${search ? `?${search}` : ''}`,
    );
  }

  async getGovernanceTransparencyComparison(): Promise<Record<string, unknown>> {
    return await this.fetchJson('/v1/governance-log/transparency-comparison');
  }

  async listAdvisories(
    options: { limit?: number; offset?: number } = {},
  ): Promise<Record<string, unknown>> {
    const query = new URLSearchParams();
    if (options.limit !== undefined) query.set('limit', String(options.limit));
    if (options.offset !== undefined) query.set('offset', String(options.offset));
    const search = query.toString();
    return await this.fetchJson(`/v1/advisories${search ? `?${search}` : ''}`);
  }

  async getAdvisory(advisoryId: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(`/v1/advisories/${encodeURIComponent(advisoryId)}`);
  }

  async listPolicyPackages(): Promise<Record<string, unknown>> {
    return await this.fetchJson('/v1/policy-packages');
  }

  async getPolicyPackage(policyVersion: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(`/v1/policy-packages/${encodeURIComponent(policyVersion)}`);
  }

  async simulatePolicyPackage(
    policyVersion: string,
    publicationUrns: string[],
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/policy-packages/${encodeURIComponent(policyVersion)}/simulate`,
      {
        method: 'POST',
        body: JSON.stringify({ publication_urns: publicationUrns }),
      },
      apiToken,
    );
  }

  async listOntologyPackages(): Promise<Record<string, unknown>> {
    return await this.fetchJson('/v1/ontology-packages');
  }

  async getOntologyPackage(ontologyVersion: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(`/v1/ontology-packages/${encodeURIComponent(ontologyVersion)}`);
  }

  async listDeFactoTerms(
    options: { status?: 'candidate' | 'promoted' | 'rejected' } = {},
  ): Promise<Record<string, unknown>> {
    const query = new URLSearchParams();
    if (options.status) query.set('status', options.status);
    const search = query.toString();
    return await this.fetchJson(`/v1/de-facto-terms${search ? `?${search}` : ''}`);
  }

  async getDeFactoTermsAnalysis(
    options: {
      ontologyVersion?: string;
      origin?: 'draft_validation' | 'runtime_observation' | 'all';
      since?: string;
      until?: string;
      windowDays?: number;
    } = {},
  ): Promise<Record<string, unknown>> {
    const query = new URLSearchParams();
    if (options.ontologyVersion) query.set('ontology_version', options.ontologyVersion);
    if (options.origin) query.set('origin', options.origin);
    if (options.since) query.set('since', options.since);
    if (options.until) query.set('until', options.until);
    if (options.windowDays !== undefined) query.set('window_days', String(options.windowDays));
    const search = query.toString();
    return await this.fetchJson(`/v1/de-facto-terms/analysis${search ? `?${search}` : ''}`);
  }

  async getUsageSignal(options: {
    publicationUrn?: string;
    artifactSha256?: string;
  }): Promise<Record<string, unknown>> {
    const query = new URLSearchParams();
    if (options.publicationUrn) query.set('publication_urn', options.publicationUrn);
    if (options.artifactSha256) query.set('artifact_sha256', options.artifactSha256);
    return await this.fetchJson(`/v1/usage-signals?${query.toString()}`);
  }

  async getUsageFeedback(options: {
    publicationUrn: string;
    windowDays?: 30 | 90;
  }): Promise<Record<string, unknown>> {
    const query = new URLSearchParams();
    query.set('publication_urn', options.publicationUrn);
    if (options.windowDays !== undefined) {
      query.set('window_days', String(options.windowDays));
    }
    return await this.fetchJson(`/v1/usage-feedback?${query.toString()}`);
  }

  async listPendingReviews(): Promise<Record<string, unknown>> {
    return await this.fetchJson('/v1/reviews/pending');
  }

  async getSkillGateHints(
    skillKey: string,
    version: number,
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/skills/${encodeURIComponent(skillKey)}/versions/${version}/gate-hints`,
    );
  }

  async getAgentGateHints(
    agentKey: string,
    version: number,
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/agents/${encodeURIComponent(agentKey)}/versions/${version}/gate-hints`,
    );
  }

  async listTasks(
    options: {
      limit?: number;
      offset?: number;
      operation?: string;
      skillKey?: string;
      agentKey?: string;
    } = {},
  ): Promise<Record<string, unknown>> {
    const query = new URLSearchParams();
    if (options.limit !== undefined) query.set('limit', String(options.limit));
    if (options.offset !== undefined) query.set('offset', String(options.offset));
    if (options.operation) query.set('operation', options.operation);
    if (options.skillKey) query.set('skill_key', options.skillKey);
    if (options.agentKey) query.set('agent_key', options.agentKey);
    const search = query.toString();
    return await this.fetchJson(`/v1/tasks${search ? `?${search}` : ''}`);
  }

  async getTask(taskUrn: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(`/v1/tasks/${encodeURIComponent(taskUrn)}`);
  }

  async getGraphSubgraph(rootUrn: string, depth?: number): Promise<Record<string, unknown>> {
    const query = new URLSearchParams();
    query.set('root_urn', rootUrn);
    if (depth !== undefined) query.set('depth', String(depth));
    return await this.fetchJson(`/v1/graph/subgraph?${query.toString()}`);
  }

  async listCommits(options: { validAt?: string; transactionAsOf?: string } = {}): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      timeAwarePath('/v1/time-aware/commits', {
        valid_at: options.validAt,
        transaction_as_of: options.transactionAsOf,
      }),
    );
  }

  async getCommit(
    commitId: string,
    options: { validAt?: string; transactionAsOf?: string } = {},
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      timeAwarePath(`/v1/time-aware/commits/${encodeURIComponent(commitId)}`, {
        valid_at: options.validAt,
        transaction_as_of: options.transactionAsOf,
      }),
    );
  }

  async getCommitDiff(
    commitId: string,
    options: {
      baseCommitId?: string;
      validAt?: string;
      transactionAsOf?: string;
    } = {},
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      timeAwarePath(`/v1/time-aware/commits/${encodeURIComponent(commitId)}/diff`, {
        base_commit_id: options.baseCommitId,
        valid_at: options.validAt,
        transaction_as_of: options.transactionAsOf,
      }),
    );
  }

  async getCommitAncestry(
    commitId: string,
    options: {
      maxDepth?: number;
      maxNodes?: number;
      validAt?: string;
      transactionAsOf?: string;
    } = {},
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      timeAwarePath(`/v1/time-aware/commits/${encodeURIComponent(commitId)}/ancestry`, {
        max_depth: options.maxDepth === undefined ? undefined : String(options.maxDepth),
        max_nodes: options.maxNodes === undefined ? undefined : String(options.maxNodes),
        valid_at: options.validAt,
        transaction_as_of: options.transactionAsOf,
      }),
    );
  }

  async getCommitDescendants(
    commitId: string,
    options: {
      maxDepth?: number;
      maxNodes?: number;
      validAt?: string;
      transactionAsOf?: string;
    } = {},
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      timeAwarePath(`/v1/time-aware/commits/${encodeURIComponent(commitId)}/descendants`, {
        max_depth: options.maxDepth === undefined ? undefined : String(options.maxDepth),
        max_nodes: options.maxNodes === undefined ? undefined : String(options.maxNodes),
        valid_at: options.validAt,
        transaction_as_of: options.transactionAsOf,
      }),
    );
  }

  async getCommitMergeBase(
    commitId: string,
    otherCommitId: string,
    options: {
      maxDepth?: number;
      maxNodes?: number;
      validAt?: string;
      transactionAsOf?: string;
    } = {},
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      timeAwarePath(`/v1/time-aware/commits/${encodeURIComponent(commitId)}/merge-base`, {
        other_commit_id: otherCommitId,
        max_depth: options.maxDepth === undefined ? undefined : String(options.maxDepth),
        max_nodes: options.maxNodes === undefined ? undefined : String(options.maxNodes),
        valid_at: options.validAt,
        transaction_as_of: options.transactionAsOf,
      }),
    );
  }

  async getCommitRange(
    commitId: string,
    baseCommitId: string,
    options: {
      maxDepth?: number;
      maxNodes?: number;
      validAt?: string;
      transactionAsOf?: string;
    } = {},
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      timeAwarePath(`/v1/time-aware/commits/${encodeURIComponent(commitId)}/range`, {
        base_commit_id: baseCommitId,
        max_depth: options.maxDepth === undefined ? undefined : String(options.maxDepth),
        max_nodes: options.maxNodes === undefined ? undefined : String(options.maxNodes),
        valid_at: options.validAt,
        transaction_as_of: options.transactionAsOf,
      }),
    );
  }

  async getPointerTimeline(
    options: {
      pointerKind?: 'ref' | 'workspace';
      pointerName?: string;
      author?: string;
      since?: string;
      until?: string;
      limit?: number;
      offset?: number;
      validAt?: string;
      transactionAsOf?: string;
    } = {},
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      timeAwarePath('/v1/time-aware/timeline', {
        pointer_kind: options.pointerKind,
        pointer_name: options.pointerName,
        author: options.author,
        since: options.since,
        until: options.until,
        limit: options.limit === undefined ? undefined : String(options.limit),
        offset: options.offset === undefined ? undefined : String(options.offset),
        valid_at: options.validAt,
        transaction_as_of: options.transactionAsOf,
      }),
    );
  }

  async listRefs(
    options: { commitUrn?: string; validAt?: string; transactionAsOf?: string } = {},
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      timeAwarePath('/v1/time-aware/refs', {
        commit_urn: options.commitUrn,
        valid_at: options.validAt,
        transaction_as_of: options.transactionAsOf,
      }),
    );
  }

  async getRef(
    refName: string,
    options: { validAt?: string; transactionAsOf?: string } = {},
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      timeAwarePath(`/v1/time-aware/refs/${encodeURIComponent(refName)}`, {
        valid_at: options.validAt,
        transaction_as_of: options.transactionAsOf,
      }),
    );
  }

  async getRefHistory(
    refName: string,
    options: { validAt?: string; transactionAsOf?: string } = {},
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      timeAwarePath(`/v1/time-aware/refs/${encodeURIComponent(refName)}/history`, {
        valid_at: options.validAt,
        transaction_as_of: options.transactionAsOf,
      }),
    );
  }

  async listTags(
    options: { commitUrn?: string; validAt?: string; transactionAsOf?: string } = {},
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      timeAwarePath('/v1/time-aware/tags', {
        commit_urn: options.commitUrn,
        valid_at: options.validAt,
        transaction_as_of: options.transactionAsOf,
      }),
    );
  }

  async getTag(
    tagName: string,
    options: { validAt?: string; transactionAsOf?: string } = {},
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      timeAwarePath(`/v1/time-aware/tags/${encodeURIComponent(tagName)}`, {
        valid_at: options.validAt,
        transaction_as_of: options.transactionAsOf,
      }),
    );
  }

  async listWorkspaces(
    options: { baseCommitUrn?: string; validAt?: string; transactionAsOf?: string } = {},
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      timeAwarePath('/v1/time-aware/workspaces', {
        base_commit_urn: options.baseCommitUrn,
        valid_at: options.validAt,
        transaction_as_of: options.transactionAsOf,
      }),
    );
  }

  async getWorkspace(
    workspaceId: string,
    options: { validAt?: string; transactionAsOf?: string } = {},
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      timeAwarePath(`/v1/time-aware/workspaces/${encodeURIComponent(workspaceId)}`, {
        valid_at: options.validAt,
        transaction_as_of: options.transactionAsOf,
      }),
    );
  }

  async getWorkspaceHistory(
    workspaceId: string,
    options: { validAt?: string; transactionAsOf?: string } = {},
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      timeAwarePath(`/v1/time-aware/workspaces/${encodeURIComponent(workspaceId)}/history`, {
        valid_at: options.validAt,
        transaction_as_of: options.transactionAsOf,
      }),
    );
  }

  async listArtifactManifests(): Promise<Record<string, unknown>> {
    return await this.fetchJson('/v1/time-aware/manifests');
  }

  async getArtifactManifest(manifestId: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/time-aware/manifests/${encodeURIComponent(manifestId)}`,
    );
  }

  async getArtifactManifestDiff(
    manifestId: string,
    options: { baseManifestId?: string } = {},
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      timeAwarePath(`/v1/time-aware/manifests/${encodeURIComponent(manifestId)}/diff`, {
        base_manifest_id: options.baseManifestId,
      }),
    );
  }

  async listRetentionRoots(): Promise<Record<string, unknown>> {
    return await this.fetchJson('/v1/time-aware/retention-roots');
  }

  async analyzeRetentionRoot(
    rootId: string,
    options: { validAt?: string; transactionAsOf?: string } = {},
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      timeAwarePath(
        `/v1/time-aware/retention-roots/${encodeURIComponent(rootId)}/analysis`,
        {
          valid_at: options.validAt,
          transaction_as_of: options.transactionAsOf,
        },
      ),
    );
  }

  async previewGcPlan(
    rootId: string,
    options: { validAt?: string; transactionAsOf?: string } = {},
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      timeAwarePath(
        `/v1/time-aware/retention-roots/${encodeURIComponent(rootId)}/gc-plan`,
        {
          valid_at: options.validAt,
          transaction_as_of: options.transactionAsOf,
        },
      ),
    );
  }

  async listGcJobs(): Promise<Record<string, unknown>> {
    return await this.fetchJson('/v1/time-aware/gc-jobs');
  }

  async getGcJob(jobId: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(`/v1/time-aware/gc-jobs/${encodeURIComponent(jobId)}`);
  }

  async listGcJobExecutions(jobId: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/time-aware/gc-jobs/${encodeURIComponent(jobId)}/executions`,
    );
  }

  async getGcJobReclamationPreview(jobId: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/time-aware/gc-jobs/${encodeURIComponent(jobId)}/reclamation-preview`,
    );
  }

  async listGcJobReclamations(jobId: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/time-aware/gc-jobs/${encodeURIComponent(jobId)}/reclamations`,
    );
  }

  async listGcJobReclamationApprovals(jobId: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/time-aware/gc-jobs/${encodeURIComponent(jobId)}/reclamation-approvals`,
    );
  }

  private async postTimeAwareJson(
    apiPath: string,
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      apiPath,
      { method: 'POST', body: JSON.stringify(input) },
      apiToken,
    );
  }

  async createArtifactManifest(
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.postTimeAwareJson('/v1/time-aware/manifests', input, apiToken);
  }

  async createCommit(
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.postTimeAwareJson('/v1/time-aware/commits', input, apiToken);
  }

  async createRetentionRoot(
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.postTimeAwareJson('/v1/time-aware/retention-roots', input, apiToken);
  }

  async createRef(
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.postTimeAwareJson('/v1/time-aware/refs', input, apiToken);
  }

  async moveRef(
    refName: string,
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.postTimeAwareJson(
      `/v1/time-aware/refs/${encodeURIComponent(refName)}/move`,
      input,
      apiToken,
    );
  }

  async createTag(
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.postTimeAwareJson('/v1/time-aware/tags', input, apiToken);
  }

  async createWorkspace(
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.postTimeAwareJson('/v1/time-aware/workspaces', input, apiToken);
  }

  async createDraftWorkspaceFromRef(
    refName: string,
    workspaceId: string,
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.postTimeAwareJson(
      `/v1/time-aware/refs/${encodeURIComponent(refName)}/workspaces/${encodeURIComponent(workspaceId)}/draft`,
      input,
      apiToken,
    );
  }

  async transitionWorkspace(
    workspaceId: string,
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.postTimeAwareJson(
      `/v1/time-aware/workspaces/${encodeURIComponent(workspaceId)}/transition`,
      input,
      apiToken,
    );
  }

  async expireDueWorkspaces(
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.postTimeAwareJson(
      '/v1/time-aware/workspaces/expire-due',
      input,
      apiToken,
    );
  }

  async createGcJob(
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.postTimeAwareJson('/v1/time-aware/gc-jobs', input, apiToken);
  }

  async executeGcJob(
    jobId: string,
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.postTimeAwareJson(
      `/v1/time-aware/gc-jobs/${encodeURIComponent(jobId)}/execute`,
      input,
      apiToken,
    );
  }

  async replanGcJob(
    jobId: string,
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.postTimeAwareJson(
      `/v1/time-aware/gc-jobs/${encodeURIComponent(jobId)}/replan`,
      input,
      apiToken,
    );
  }

  async submitGcJobReclamationApproval(
    jobId: string,
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.postTimeAwareJson(
      `/v1/time-aware/gc-jobs/${encodeURIComponent(jobId)}/reclamation-approvals`,
      input,
      apiToken,
    );
  }

  async reclaimGcJob(
    jobId: string,
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.postTimeAwareJson(
      `/v1/time-aware/gc-jobs/${encodeURIComponent(jobId)}/reclaim`,
      input,
      apiToken,
    );
  }

  async getArtifactRetention(sha256: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(`/v1/artifacts/${encodeURIComponent(sha256)}/retention`);
  }

  async listWebhookSubscriptions(
    options: { limit?: number; offset?: number } = {},
    apiToken?: string,
  ): Promise<Record<string, unknown>> {
    const query = new URLSearchParams();
    if (options.limit !== undefined) query.set('limit', String(options.limit));
    if (options.offset !== undefined) query.set('offset', String(options.offset));
    const search = query.toString();
    return await this.fetchJson(
      `/v1/webhook-subscriptions${search ? `?${search}` : ''}`,
      undefined,
      apiToken,
    );
  }

  async getWebhookSubscription(
    subscriptionId: string,
    apiToken?: string,
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/webhook-subscriptions/${encodeURIComponent(subscriptionId)}`,
      undefined,
      apiToken,
    );
  }

  async listWebhookDeliveries(
    subscriptionId: string,
    options: { limit?: number; offset?: number } = {},
    apiToken?: string,
  ): Promise<Record<string, unknown>> {
    const query = new URLSearchParams();
    if (options.limit !== undefined) query.set('limit', String(options.limit));
    if (options.offset !== undefined) query.set('offset', String(options.offset));
    const search = query.toString();
    return await this.fetchJson(
      `/v1/webhook-subscriptions/${encodeURIComponent(subscriptionId)}/deliveries${
        search ? `?${search}` : ''
      }`,
      undefined,
      apiToken,
    );
  }

  async listEvents(
    options: {
      eventType?: string;
      publicationUrn?: string;
      logicalKey?: string;
      since?: string;
      until?: string;
      afterPosition?: number;
      limit?: number;
    } = {},
  ): Promise<Record<string, unknown>> {
    const query = new URLSearchParams();
    if (options.eventType) query.set('event_type', options.eventType);
    if (options.publicationUrn) query.set('publication_urn', options.publicationUrn);
    if (options.logicalKey) query.set('logical_key', options.logicalKey);
    if (options.since) query.set('since', options.since);
    if (options.until) query.set('until', options.until);
    if (options.afterPosition !== undefined) {
      query.set('after_position', String(options.afterPosition));
    }
    if (options.limit !== undefined) query.set('limit', String(options.limit));
    const search = query.toString();
    return await this.fetchJson(`/v1/events${search ? `?${search}` : ''}`);
  }

  async getGovernanceLog(): Promise<Record<string, unknown>> {
    return await this.fetchJson('/v1/governance-log');
  }

  async getGovernanceLogProof(leafIndex: number): Promise<Record<string, unknown>> {
    return await this.fetchJson(`/v1/governance-log/proofs/${leafIndex}`);
  }

  async replayGovernanceLog(): Promise<Record<string, unknown>> {
    return await this.fetchJson('/v1/governance-log/replay');
  }

  async getSkillPublicationEnvelope(
    skillKey: string,
    version: number,
    apiToken?: string,
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/skills/${encodeURIComponent(skillKey)}/versions/${version}/publication-envelope`,
      undefined,
      apiToken,
    );
  }

  async getAgentPublicationEnvelope(
    agentKey: string,
    version: number,
    apiToken?: string,
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/agents/${encodeURIComponent(agentKey)}/versions/${version}/publication-envelope`,
      undefined,
      apiToken,
    );
  }

  async getSkillPublicationVerification(
    skillKey: string,
    version: number,
    apiToken?: string,
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/skills/${encodeURIComponent(skillKey)}/versions/${version}/verification`,
      undefined,
      apiToken,
    );
  }

  async getSkillProvenance(skillKey: string, version: number, apiToken?: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/skills/${encodeURIComponent(skillKey)}/versions/${version}/provenance`,
      undefined,
      apiToken,
    );
  }

  async prepareSkillProvenanceSignature(skillKey: string, version: number, apiToken?: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/skills/${encodeURIComponent(skillKey)}/versions/${version}/provenance/prepare-signature`,
      { method: 'POST' },
      apiToken,
    );
  }

  async prepareAgentProvenanceSignature(agentKey: string, version: number, apiToken?: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/agents/${encodeURIComponent(agentKey)}/versions/${version}/provenance/prepare-signature`,
      { method: 'POST' },
      apiToken,
    );
  }

  async createProvenanceSignature(
    target: { skill_key: string; version: number } | { agent_key: string; version: number },
    input: {
      signer: string;
      key_ref?: string;
      algorithm?: string;
      signature?: string;
      provenance_sha256?: string;
      keyless_bundle?: Record<string, unknown>;
      prepared_provenance_urn?: string;
    },
    apiToken?: string,
  ): Promise<Record<string, unknown>> {
    const path =
      'skill_key' in target
        ? `/v1/skills/${encodeURIComponent(target.skill_key)}/versions/${target.version}/provenance/signatures`
        : `/v1/agents/${encodeURIComponent(target.agent_key)}/versions/${target.version}/provenance/signatures`;
    return await this.fetchJson(path, { method: 'POST', body: JSON.stringify(input) }, apiToken);
  }

  async getAgentProvenance(agentKey: string, version: number, apiToken?: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/agents/${encodeURIComponent(agentKey)}/versions/${version}/provenance`,
      undefined,
      apiToken,
    );
  }

  async getSkillReportSignatures(skillKey: string, version: number, apiToken?: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/skills/${encodeURIComponent(skillKey)}/versions/${version}/report-signatures`,
      undefined,
      apiToken,
    );
  }

  async getAgentReportSignatures(agentKey: string, version: number, apiToken?: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/agents/${encodeURIComponent(agentKey)}/versions/${version}/report-signatures`,
      undefined,
      apiToken,
    );
  }

  async getAgentPublicationVerification(
    agentKey: string,
    version: number,
    apiToken?: string,
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/agents/${encodeURIComponent(agentKey)}/versions/${version}/verification`,
      undefined,
      apiToken,
    );
  }

  async listPublicKeys(
    options: { limit?: number; offset?: number } = {},
    apiToken?: string,
  ): Promise<Record<string, unknown>> {
    const query = new URLSearchParams();
    if (options.limit !== undefined) query.set('limit', String(options.limit));
    if (options.offset !== undefined) query.set('offset', String(options.offset));
    const search = query.toString();
    return await this.fetchJson(
      `/v1/public-keys${search ? `?${search}` : ''}`,
      undefined,
      apiToken,
    );
  }

  async getPublicKey(keyRef: string, apiToken?: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(`/v1/public-keys/${encodeURIComponent(keyRef)}`, undefined, apiToken);
  }

  async getTrustRootPosture(
    options: { expiringWithinDays?: number } = {},
  ): Promise<Record<string, unknown>> {
    const query = new URLSearchParams();
    if (options.expiringWithinDays !== undefined) {
      query.set('expiring_within_days', String(options.expiringWithinDays));
    }
    const search = query.toString();
    return await this.fetchJson(`/v1/public-keys/trust-root-posture${search ? `?${search}` : ''}`);
  }

  async getArtifactBytes(
    sha256: string,
    apiToken?: string,
    options?: { ifNoneMatch?: string },
  ): Promise<{
    bytes: Uint8Array;
    contentDigest?: string;
    mediaType?: string;
    etag?: string;
    notModified?: true;
  }> {
    const headers = this.buildHeaders(undefined, apiToken);
    if (options?.ifNoneMatch) {
      headers.set('if-none-match', options.ifNoneMatch);
    }
    const response = await (this.deps.fetchFn ?? fetch)(new URL(`/v1/artifacts/${sha256}`, this.deps.apiOrigin), {
      headers,
    });
    if (response.status === 304) {
      const contentDigest = response.headers.get('content-digest');
      const etag = response.headers.get('etag');
      return {
        bytes: new Uint8Array(0),
        notModified: true,
        ...(contentDigest ? { contentDigest } : {}),
        ...(etag ? { etag } : {}),
      };
    }
    if (!response.ok) {
      const errorBody = (await response.json().catch(() => undefined)) as
        | { error?: { code?: string; message?: string } }
        | undefined;
      throw new RegistryOperatorApiError(
        errorBody?.error?.message ?? `Registry API request failed (${response.status})`,
        response.status,
        errorBody?.error?.code,
      );
    }
    const bytes = new Uint8Array(await response.arrayBuffer());
    const contentDigest = response.headers.get('content-digest');
    const mediaType = response.headers.get('content-type') ?? undefined;
    const etag = response.headers.get('etag');
    return {
      bytes,
      ...(contentDigest ? { contentDigest } : {}),
      ...(mediaType ? { mediaType: mediaType.split(';')[0]?.trim() } : {}),
      ...(etag ? { etag } : {}),
    };
  }

  async createSkillDetachedSignature(
    skillKey: string,
    version: number,
    input: Record<string, unknown>,
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/skills/${encodeURIComponent(skillKey)}/versions/${version}/signatures`,
      { method: 'POST', body: JSON.stringify(input) },
      apiToken,
    );
  }

  async getOntologyCurrent(): Promise<Record<string, unknown>> {
    return await this.fetchJson('/v1/ontology-current');
  }

  async getOntologyDrift(
    baseOntologyVersion: string,
    options: { targetOntologyVersion?: string } = {},
  ): Promise<Record<string, unknown>> {
    const query = new URLSearchParams();
    if (options.targetOntologyVersion) {
      query.set('target_ontology_version', options.targetOntologyVersion);
    }
    const search = query.toString();
    return await this.fetchJson(
      `/v1/ontology-drift/${encodeURIComponent(baseOntologyVersion)}${search ? `?${search}` : ''}`,
    );
  }

  async getOntologyImpact(options: {
    ontologyKind?: 'registry_shape' | 'skill_area';
    lifecycle?: 'certified' | 'deprecated' | 'all';
    entityType?: 'skill' | 'agent' | 'all';
    baseOntologyVersion?: string;
    limit?: number;
    offset?: number;
  } = {}): Promise<Record<string, unknown>> {
    const query = new URLSearchParams({ ontology_kind: options.ontologyKind ?? 'skill_area' });
    if (options.lifecycle) query.set('lifecycle', options.lifecycle);
    if (options.entityType) query.set('entity_type', options.entityType);
    if (options.baseOntologyVersion) query.set('base_ontology_version', options.baseOntologyVersion);
    if (options.limit !== undefined) query.set('limit', String(options.limit));
    if (options.offset !== undefined) query.set('offset', String(options.offset));
    return await this.fetchJson(`/v1/recertification/ontology-impact?${query.toString()}`);
  }

  async getPublishedOntologyImpact(input: {
    ontologyKind?: 'registry_shape' | 'skill_area';
    publicationUrn: string;
    validationReportArtifactUrn: string;
    targetOntologyVersion?: string;
  }): Promise<Record<string, unknown>> {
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

  async getLatestPublishedOntologyImpact(input: {
    ontologyKind?: 'registry_shape' | 'skill_area';
    targetOntologyVersion?: string;
    entityType?: 'skill' | 'agent' | 'all';
    limit?: number;
    offset?: number;
  } = {}): Promise<Record<string, unknown>> {
    const query = new URLSearchParams({
      ontology_kind: input.ontologyKind ?? 'skill_area',
    });
    if (input.targetOntologyVersion) {
      query.set('target_ontology_version', input.targetOntologyVersion);
    }
    if (input.entityType) query.set('entity_type', input.entityType);
    if (input.limit !== undefined) query.set('limit', String(input.limit));
    if (input.offset !== undefined) query.set('offset', String(input.offset));
    return await this.fetchJson(
      `/v1/recertification/published-ontology-impact/latest?${query.toString()}`,
    );
  }

  async getAttention(options: {
    category?: 'trust_roots' | 'recertification' | 'ontology' | 'reviews' | 'advisories' | 'transparency';
    severity?: 'critical' | 'warning' | 'info';
    expiringWithinDays?: number;
  } = {}): Promise<Record<string, unknown>> {
    const query = new URLSearchParams();
    if (options.category) query.set('category', options.category);
    if (options.severity) query.set('severity', options.severity);
    if (options.expiringWithinDays !== undefined) {
      query.set('expiring_within_days', String(options.expiringWithinDays));
    }
    const search = query.toString();
    return await this.fetchJson(`/v1/attention${search ? `?${search}` : ''}`);
  }

  async getRecertificationQueue(options: {
    state?: 'due' | 'approaching' | 'all';
    entityType?: 'skill' | 'agent' | 'all';
    limit?: number;
    offset?: number;
  } = {}): Promise<Record<string, unknown>> {
    const query = new URLSearchParams();
    if (options.state) query.set('state', options.state);
    if (options.entityType) query.set('entity_type', options.entityType);
    if (options.limit !== undefined) query.set('limit', String(options.limit));
    if (options.offset !== undefined) query.set('offset', String(options.offset));
    const search = query.toString();
    return await this.fetchJson(`/v1/recertification/queue${search ? `?${search}` : ''}`);
  }

  async listRevalidationJobs(): Promise<Record<string, unknown>> {
    return await this.fetchJson('/v1/revalidation-jobs');
  }

  async getRevalidationJob(jobId: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(`/v1/revalidation-jobs/${encodeURIComponent(jobId)}`);
  }

  async getTufStatus(repositoryId: string): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/tuf/repositories/${encodeURIComponent(repositoryId)}/status`,
    );
  }

  async renewTufTimestamp(
    input: {
      repositoryId: string;
      minRemainingSeconds?: number;
      lifetimeSeconds?: number;
    },
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/tuf/repositories/${encodeURIComponent(input.repositoryId)}/timestamp/renew`,
      {
        method: 'POST',
        body: JSON.stringify({
          ...(input.minRemainingSeconds !== undefined
            ? { min_remaining_seconds: input.minRemainingSeconds }
            : {}),
          ...(input.lifetimeSeconds !== undefined
            ? { lifetime_seconds: input.lifetimeSeconds }
            : {}),
        }),
      },
      apiToken,
    );
  }

  async getTufClientState(
    repositoryId: string,
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/tuf-client-state/${encodeURIComponent(repositoryId)}`,
      undefined,
      apiToken,
    );
  }

  async putTufClientState(
    input: {
      repositoryId: string;
      state: Record<string, unknown>;
      expectedRevision?: number;
    },
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/tuf-client-state/${encodeURIComponent(input.repositoryId)}`,
      {
        method: 'PUT',
        body: JSON.stringify({
          state: input.state,
          ...(input.expectedRevision !== undefined
            ? { expected_revision: input.expectedRevision }
            : {}),
        }),
      },
      apiToken,
    );
  }

  async deleteTufClientState(
    repositoryId: string,
    expectedRevision: number,
    apiToken: string,
  ): Promise<Record<string, unknown>> {
    const query = new URLSearchParams({
      expected_revision: String(expectedRevision),
    }).toString();
    return await this.fetchJson(
      `/v1/tuf-client-state/${encodeURIComponent(repositoryId)}?${query}`,
      { method: 'DELETE' },
      apiToken,
    );
  }

  async getTufMetadata(input: {
    repositoryId: string;
    role: 'root' | 'targets' | 'snapshot' | 'timestamp' | 'mirrors';
    version?: number;
    roleName?: string;
  }): Promise<{ bytes: Uint8Array; text: string; contentDigest?: string }> {
    const versionPath = input.version !== undefined ? `/${input.version}` : '';
    const base = input.roleName !== undefined
      ? `delegated/${encodeURIComponent(input.roleName)}`
      : input.role;
    return await this.fetchBytes(
      `/v1/tuf/repositories/${encodeURIComponent(input.repositoryId)}/${base}${versionPath}`,
    );
  }

  async getTufTargetContent(input: {
    repositoryId: string;
    targetPath: string;
  }): Promise<{ bytes: Uint8Array; text: string; contentDigest?: string }> {
    return await this.fetchBytes(
      `/v1/tuf/repositories/${encodeURIComponent(input.repositoryId)}/target-content/${encodeURIComponent(input.targetPath)}`,
    );
  }

  async verifyTufTarget(input: {
    repositoryId: string;
    targetPath: string;
  }): Promise<Record<string, unknown>> {
    return await this.fetchJson(
      `/v1/tuf/repositories/${encodeURIComponent(input.repositoryId)}/verify/${encodeURIComponent(input.targetPath)}`,
    );
  }

  private async postSkillVersionAction(
    action: 'validate' | 'publish' | 'certify',
    input: {
      skill_key: string;
      version: number;
      author: string;
      note?: string;
      governance?: GovernanceSeedSpec;
      prepared_publication_urn?: string;
      signatures?: Array<{
        signer: string;
        key_ref?: string;
        algorithm?: string;
        signature?: string;
        keyless_bundle?: Record<string, unknown>;
        signed_payload?: 'canonical_json' | 'canonical_rdf';
      }>;
    },
    apiToken: string,
  ) {
    await this.fetchJson(
      `/v1/skills/${encodeURIComponent(input.skill_key)}/versions/${input.version}/${action}`,
      {
        method: 'POST',
        body: JSON.stringify({
          author: input.author,
          ...(input.note ? { note: input.note } : {}),
          ...(input.governance ? { governance: input.governance } : {}),
          ...(input.prepared_publication_urn
            ? { prepared_publication_urn: input.prepared_publication_urn }
            : {}),
          ...(input.signatures ? { signatures: input.signatures } : {}),
        }),
      },
      apiToken,
    );
  }

  private buildHeaders(init?: RequestInit, apiToken?: string): Headers {
    const headers = new Headers(init?.headers);
    headers.set('accept', 'application/json');
    if (init?.body) {
      headers.set('content-type', 'application/json');
    }
    if (apiToken) {
      headers.set('authorization', `Bearer ${apiToken}`);
    }
    for (const [key, value] of Object.entries(this.deps.extraHeaders ?? {})) {
      headers.set(key, value);
    }
    return headers;
  }

  private async fetchJson<T>(apiPath: string, init?: RequestInit, apiToken?: string): Promise<T> {
    const headers = this.buildHeaders(init, apiToken);

    const response = await (this.deps.fetchFn ?? fetch)(new URL(apiPath, this.deps.apiOrigin), {
      ...init,
      headers,
    });
    if (!response.ok) {
      const errorBody = (await response.json().catch(() => undefined)) as
        | { error?: { code?: string; message?: string } }
        | undefined;
      throw new RegistryOperatorApiError(
        errorBody?.error?.message ?? `Registry API request failed (${response.status})`,
        response.status,
        errorBody?.error?.code,
      );
    }
    return (await response.json()) as T;
  }

  private async fetchBytes(
    apiPath: string,
  ): Promise<{ bytes: Uint8Array; text: string; contentDigest?: string }> {
    const headers = this.buildHeaders();
    const response = await (this.deps.fetchFn ?? fetch)(new URL(apiPath, this.deps.apiOrigin), {
      headers,
    });
    if (!response.ok) {
      const errorBody = (await response.json().catch(() => undefined)) as
        | { error?: { code?: string; message?: string } }
        | undefined;
      throw new RegistryOperatorApiError(
        errorBody?.error?.message ?? `Registry API request failed (${response.status})`,
        response.status,
        errorBody?.error?.code,
      );
    }
    const bytes = new Uint8Array(await response.arrayBuffer());
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
    const contentDigest = response.headers.get('content-digest');
    return {
      bytes,
      text,
      ...(contentDigest ? { contentDigest } : {}),
    };
  }
}
