import createClient, { type Middleware } from 'openapi-fetch';

import type { paths } from './generated/api.js';
import { sha256Hex } from './verify.js';

function parseArtifactSha256(urn: string): string | null {
  const match = /^urn:sg:artifact:sha256:([0-9a-f]{64})$/.exec(urn);
  return match?.[1] ?? null;
}

// RFC 9530 Content-Digest structured field: sha-256=:BASE64:
function contentDigestMatches(header: string, sha256HexValue: string): boolean {
  const match = /sha-256=:([^:]+):/.exec(header);
  if (!match) return true;
  return match[1] === Buffer.from(sha256HexValue, 'hex').toString('base64');
}

function requiredContentDigestMatches(header: string, sha256HexValue: string): boolean {
  const match = /sha-256=:([^:]+):/.exec(header);
  if (!match) return false;
  return match[1] === Buffer.from(sha256HexValue, 'hex').toString('base64');
}

export type TufRole = 'root' | 'targets' | 'snapshot' | 'timestamp' | 'mirrors';

export type TufMetadataFetch = {
  repository_id: string;
  role: TufRole;
  /** Delegated targets role name when role is targets and roleName was supplied. */
  role_name?: string;
  /** Exact metadata wire bytes returned by the registry. */
  bytes: Uint8Array;
  /** Parsed TUF envelope preserving signed data and signatures. */
  document: Record<string, unknown>;
  /** SHA-256 of the exact wire bytes (matches root_sha256 bindings). */
  sha256: string;
  /** True only when Content-Digest is present and matches the local re-hash. */
  digest_verified: boolean;
  content_digest?: string;
};

export type TufTargetContentFetch = {
  repository_id: string;
  target_path: string;
  /** Exact signed target bytes returned by the registry. */
  bytes: Uint8Array;
  /** SHA-256 of the exact wire bytes. */
  sha256: string;
  /** True only when Content-Digest is present and matches the local re-hash. */
  digest_verified: boolean;
  content_digest?: string;
};

export type ArtifactRetention = {
  sha256: string;
  present: boolean;
  object_lock: {
    mode: 'GOVERNANCE' | 'COMPLIANCE' | null;
    retain_until: string | null;
    legal_hold: boolean | null;
  } | null;
  immutability_enforced: boolean;
};

export type RegistryClientOptions = {
  /** Base URL of the Signet registry API, e.g. `http://localhost:3100`. */
  baseUrl: string;
  /** Bearer token for authenticated reads/writes. */
  apiToken?: string;
  /**
   * Extra headers sent on every request — e.g. the Cloudflare Access
   * service-token headers (`CF-Access-Client-Id` / `CF-Access-Client-Secret`)
   * required for the deployed tunnels.
   */
  headers?: Record<string, string>;
  /** Optional `fetch` implementation (useful for tests). */
  fetch?: typeof fetch;
};

export class RegistryClientError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code?: string,
  ) {
    super(message);
    this.name = 'RegistryClientError';
  }
}

type GetResult<T> = { data?: T; error?: unknown; response: Response };

/**
 * Typed, read-first client for the Signet registry API.
 *
 * The read methods mirror the canonical `service/api` contract and are safe
 * for agents to call for discovery, inspection, and trust verification.
 */
export class RegistryClient {
  private readonly client: ReturnType<typeof createClient<paths>>;

  constructor(private readonly options: RegistryClientOptions) {
    const authMiddleware: Middleware = {
      onRequest: ({ request }) => {
        if (this.options.apiToken) {
          request.headers.set('authorization', `Bearer ${this.options.apiToken}`);
        }
        request.headers.set('accept', 'application/json');
        for (const [key, value] of Object.entries(this.options.headers ?? {})) {
          request.headers.set(key, value);
        }
        return request;
      },
    };

    this.client = createClient<paths>({
      baseUrl: options.baseUrl,
      fetch: options.fetch,
    });
    this.client.use(authMiddleware);
  }

  // ---- Skills ----

  async listSkills(input?: {
    limit?: number;
    offset?: number;
    sort?: 'default' | 'trust';
    tag?: string;
    /** Public catalog filter; does not restrict reads to authorized tenants. */
    namespace_id?: string;
  }) {
    return this.unwrap(await this.client.GET('/v1/skills', { params: { query: input ?? {} } }));
  }

  async getSkill(skillKey: string) {
    return this.unwrap(await this.client.GET('/v1/skills/{skillKey}', { params: { path: { skillKey } } }));
  }

  async listSkillVersions(skillKey: string) {
    return this.unwrap(await this.client.GET('/v1/skills/{skillKey}/versions', { params: { path: { skillKey } } }));
  }

  async getSkillVersion(skillKey: string, version: number) {
    return this.unwrap(
      await this.client.GET('/v1/skills/{skillKey}/versions/{version}', {
        params: { path: { skillKey, version: String(version) } },
      }),
    );
  }

  async getActiveSkillVersion(skillKey: string) {
    return this.unwrap(await this.client.GET('/v1/skills/{skillKey}/active', { params: { path: { skillKey } } }));
  }

  async getSkillPublicationEnvelope(skillKey: string, version: number) {
    return this.unwrap(
      await this.client.GET('/v1/skills/{skillKey}/versions/{version}/publication-envelope', {
        params: { path: { skillKey, version: String(version) } },
      }),
    );
  }

  async getSkillVerification(skillKey: string, version: number) {
    return this.unwrap(
      await this.client.GET('/v1/skills/{skillKey}/versions/{version}/verification', {
        params: { path: { skillKey, version: String(version) } },
      }),
    );
  }

  async getSkillGateHints(skillKey: string, version: number) {
    return this.unwrap(
      await this.client.GET('/v1/skills/{skillKey}/versions/{version}/gate-hints', {
        params: { path: { skillKey, version: String(version) } },
      }),
    );
  }

  /**
   * Keyword or deterministic semantic discovery. Semantic results may carry
   * additive ontology-expansion evidence (base score, relation/path matches);
   * keyword behavior and scores are unchanged.
   */
  async search(input: {
    query: string;
    type?: 'skill' | 'agent' | 'all';
    mode?: 'keyword' | 'semantic';
    sort?: 'default' | 'trust';
    connector?: string;
    /** Public catalog filter; does not restrict reads to authorized tenants. */
    namespace_id?: string;
    limit?: number;
  }) {
    return this.unwrap(
      await this.client.GET('/v1/search', {
        params: { query: { ...input, type: input.type ?? 'all', mode: input.mode ?? 'keyword', sort: input.sort ?? 'trust' } },
      }),
    );
  }

  async getSkillProvenance(skillKey: string, version: number) {
    return this.unwrap(
      await this.client.GET('/v1/skills/{skillKey}/versions/{version}/provenance', {
        params: { path: { skillKey, version: String(version) } },
      }),
    );
  }

  // ---- Activity (process/task lineage) ----

  async listTasks(input?: {
    limit?: number;
    offset?: number;
    operation?: string;
    skill_key?: string;
    agent_key?: string;
  }) {
    return this.unwrap(await this.client.GET('/v1/tasks', { params: { query: input ?? {} } }));
  }

  async getTask(taskUrn: string) {
    return this.unwrap(await this.client.GET('/v1/tasks/{taskUrn}', { params: { path: { taskUrn } } }));
  }

  // ---- Agents ----

  async listAgents(input?: {
    harness_name?: string;
    limit?: number;
    offset?: number;
    sort?: 'default' | 'trust';
    tag?: string;
    /** Public catalog filter; does not restrict reads to authorized tenants. */
    namespace_id?: string;
  }) {
    return this.unwrap(await this.client.GET('/v1/agents', { params: { query: input ?? {} } }));
  }

  async getAgent(agentKey: string) {
    return this.unwrap(await this.client.GET('/v1/agents/{agentKey}', { params: { path: { agentKey } } }));
  }

  async listAgentVersions(agentKey: string) {
    return this.unwrap(await this.client.GET('/v1/agents/{agentKey}/versions', { params: { path: { agentKey } } }));
  }

  async getActiveAgentVersion(agentKey: string) {
    return this.unwrap(await this.client.GET('/v1/agents/{agentKey}/active', { params: { path: { agentKey } } }));
  }

  async getAgentPublicationEnvelope(agentKey: string, version: number) {
    return this.unwrap(
      await this.client.GET('/v1/agents/{agentKey}/versions/{version}/publication-envelope', {
        params: { path: { agentKey, version: String(version) } },
      }),
    );
  }

  async getAgentVerification(agentKey: string, version: number) {
    return this.unwrap(
      await this.client.GET('/v1/agents/{agentKey}/versions/{version}/verification', {
        params: { path: { agentKey, version: String(version) } },
      }),
    );
  }

  async getAgentGateHints(agentKey: string, version: number) {
    return this.unwrap(
      await this.client.GET('/v1/agents/{agentKey}/versions/{version}/gate-hints', {
        params: { path: { agentKey, version: String(version) } },
      }),
    );
  }

  async getAgentProvenance(agentKey: string, version: number) {
    return this.unwrap(
      await this.client.GET('/v1/agents/{agentKey}/versions/{version}/provenance', {
        params: { path: { agentKey, version: String(version) } },
      }),
    );
  }

  // ---- Trust / transparency ----

  async listPublicKeys(input?: { limit?: number; offset?: number }) {
    return this.unwrap(
      await this.client.GET('/v1/public-keys', { params: { query: input ?? {} } }),
    );
  }

  async getPublicKey(keyRef: string) {
    return this.unwrap(await this.client.GET('/v1/public-keys/{keyRef}', { params: { path: { keyRef } } }));
  }

  /** Read-only trust-root rotation posture (windows, chain links, attention list). */
  async getTrustRootPosture(input?: { expiring_within_days?: number }) {
    return this.unwrap(
      await this.client.GET('/v1/public-keys/trust-root-posture', {
        params: { query: input ?? {} },
      }),
    );
  }

  async listTransparencyLogs() {
    return this.unwrap(await this.client.GET('/v1/transparency-logs', {}));
  }

  async getTransparencyLog(logId: string) {
    return this.unwrap(await this.client.GET('/v1/transparency-logs/{logId}', { params: { path: { logId } } }));
  }

  async getTransparencyLogVerification(logId: string) {
    return this.unwrap(
      await this.client.GET('/v1/transparency-logs/{logId}/verification', { params: { path: { logId } } }),
    );
  }

  async getTransparencyLogTimeline(logId: string) {
    return this.unwrap(
      await this.client.GET('/v1/transparency-logs/{logId}/timeline', { params: { path: { logId } } }),
    );
  }

  /** Read-only current and historical transparency witness policy. */
  async getTransparencyWitnessPolicy(logId: string) {
    return this.unwrap(
      await this.client.GET('/v1/transparency-logs/{logId}/witness-policy', {
        params: { path: { logId } },
      }),
    );
  }

  /** Read-only discovery list of signed gossip peer announcements. */
  async listGossipPeerAnnouncements(input?: { log_id?: string; active_only?: boolean }) {
    return this.unwrap(
      await this.client.GET('/v1/transparency-logs/gossip-peer-announcements', {
        params: {
          query: {
            ...(input?.log_id !== undefined ? { log_id: input.log_id } : {}),
            ...(input?.active_only !== undefined
              ? { active_only: input.active_only ? ('true' as const) : ('false' as const) }
              : {}),
          },
        },
      }),
    );
  }

  /**
   * Read-only cross-log witness coverage from cryptographic evidence with
   * optional advisory trust scoring (`include_scoring`); never read by gates.
   */
  async getWitnessCoverage(input?: { include_scoring?: boolean }) {
    return this.unwrap(
      await this.client.GET('/v1/transparency-logs/witness/coverage', {
        params: {
          query:
            input?.include_scoring !== undefined
              ? { include_scoring: input.include_scoring ? ('true' as const) : ('false' as const) }
              : {},
        },
      }),
    );
  }

  async listAdvisories(input?: { limit?: number; offset?: number }) {
    return this.unwrap(
      await this.client.GET('/v1/advisories', {
        params: {
          query: {
            ...(input?.limit !== undefined ? { limit: String(input.limit) } : {}),
            ...(input?.offset !== undefined ? { offset: String(input.offset) } : {}),
          },
        },
      }),
    );
  }

  async getAdvisory(advisoryId: string) {
    return this.unwrap(
      await this.client.GET('/v1/advisories/{advisoryId}', {
        params: { path: { advisoryId } },
      }),
    );
  }

  async listEvents(input?: {
    event_type?: string;
    publication_urn?: string;
    logical_key?: string;
    since?: string;
    until?: string;
    after_position?: number;
    limit?: number;
  }) {
    return this.unwrap(await this.client.GET('/v1/events', { params: { query: input ?? {} } }));
  }

  async getGovernanceLog() {
    return this.unwrap(await this.client.GET('/v1/governance-log', {}));
  }

  /** Read-only RFC 6962 inclusion proof for one internal governance log leaf. */
  async getGovernanceLogProof(leafIndex: number) {
    return this.unwrap(
      await this.client.GET('/v1/governance-log/proofs/{leafIndex}', {
        params: { path: { leafIndex: String(leafIndex) } },
      }),
    );
  }

  /** Read-only governance log replay/root-recomputation check. */
  async replayGovernanceLog() {
    return this.unwrap(await this.client.GET('/v1/governance-log/replay', {}));
  }

  /**
   * Read-only cross-log anchoring comparison of the internal governance
   * Merkle log against the companion transparency log. Throws a 409
   * RegistryClientError with code TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED
   * when the companion log is not configured.
   */
  async getGovernanceTransparencyComparison() {
    return this.unwrap(
      await this.client.GET('/v1/governance-log/transparency-comparison', {}),
    );
  }

  async getGraphSubgraph(input: { root_urn: string; depth?: number }) {
    return this.unwrap(await this.client.GET('/v1/graph/subgraph', { params: { query: input } }));
  }

  // ---- Signed webhook delivery inspection (authenticated, read-only) ----

  /** Read-only list of webhook subscriptions (requires an authenticated principal). */
  async listWebhookSubscriptions(input?: { limit?: number; offset?: number }) {
    return this.unwrap(
      await this.client.GET('/v1/webhook-subscriptions', {
        params: { query: input ?? {} },
      }),
    );
  }

  /** Read-only inspection of one webhook subscription and its resume cursor. */
  async getWebhookSubscription(subscriptionId: string) {
    return this.unwrap(
      await this.client.GET('/v1/webhook-subscriptions/{subscription_id}', {
        params: { path: { subscription_id: subscriptionId } },
      }),
    );
  }

  /** Read-only durable delivery history for one webhook subscription. */
  async listWebhookDeliveries(
    subscriptionId: string,
    input?: { limit?: number; offset?: number },
  ) {
    return this.unwrap(
      await this.client.GET('/v1/webhook-subscriptions/{subscription_id}/deliveries', {
        params: { path: { subscription_id: subscriptionId }, query: input ?? {} },
      }),
    );
  }

  // ---- Time-aware reads (read-only) ----

  async listCommits(input?: { valid_at?: string; transaction_as_of?: string }) {
    return this.unwrap(
      await this.client.GET('/v1/time-aware/commits', { params: { query: input ?? {} } }),
    );
  }

  async getCommit(commitId: string, input?: { valid_at?: string; transaction_as_of?: string }) {
    return this.unwrap(
      await this.client.GET('/v1/time-aware/commits/{commitId}', {
        params: { path: { commitId }, query: input ?? {} },
      }),
    );
  }

  async getCommitDiff(
    commitId: string,
    input?: {
      base_commit_id?: string;
      valid_at?: string;
      transaction_as_of?: string;
    },
  ) {
    return this.unwrap(
      await this.client.GET('/v1/time-aware/commits/{commitId}/diff', {
        params: { path: { commitId }, query: input ?? {} },
      }),
    );
  }

  async getCommitAncestry(
    commitId: string,
    input?: {
      max_depth?: number;
      max_nodes?: number;
      valid_at?: string;
      transaction_as_of?: string;
    },
  ) {
    return this.unwrap(
      await this.client.GET('/v1/time-aware/commits/{commitId}/ancestry', {
        params: { path: { commitId }, query: input ?? {} },
      }),
    );
  }

  async getCommitDescendants(
    commitId: string,
    input?: {
      max_depth?: number;
      max_nodes?: number;
      valid_at?: string;
      transaction_as_of?: string;
    },
  ) {
    return this.unwrap(
      await this.client.GET('/v1/time-aware/commits/{commitId}/descendants', {
        params: { path: { commitId }, query: input ?? {} },
      }),
    );
  }

  async getCommitMergeBase(
    commitId: string,
    otherCommitId: string,
    input?: {
      max_depth?: number;
      max_nodes?: number;
      valid_at?: string;
      transaction_as_of?: string;
    },
  ) {
    return this.unwrap(
      await this.client.GET('/v1/time-aware/commits/{commitId}/merge-base', {
        params: {
          path: { commitId },
          query: { other_commit_id: otherCommitId, ...(input ?? {}) },
        },
      }),
    );
  }

  async getCommitRange(
    commitId: string,
    baseCommitId: string,
    input?: {
      max_depth?: number;
      max_nodes?: number;
      valid_at?: string;
      transaction_as_of?: string;
    },
  ) {
    return this.unwrap(
      await this.client.GET('/v1/time-aware/commits/{commitId}/range', {
        params: {
          path: { commitId },
          query: { base_commit_id: baseCommitId, ...(input ?? {}) },
        },
      }),
    );
  }

  async getPointerTimeline(input?: {
    pointer_kind?: 'ref' | 'workspace';
    pointer_name?: string;
    author?: string;
    since?: string;
    until?: string;
    limit?: number;
    offset?: number;
    valid_at?: string;
    transaction_as_of?: string;
  }) {
    return this.unwrap(
      await this.client.GET('/v1/time-aware/timeline', {
        params: { query: input ?? {} },
      }),
    );
  }

  async listRefs(input?: {
    commit_urn?: string;
    valid_at?: string;
    transaction_as_of?: string;
  }) {
    return this.unwrap(
      await this.client.GET('/v1/time-aware/refs', { params: { query: input ?? {} } }),
    );
  }

  async getRef(
    refName: string,
    input?: { valid_at?: string; transaction_as_of?: string },
  ) {
    return this.unwrap(
      await this.client.GET('/v1/time-aware/refs/{refName}', {
        params: { path: { refName }, query: input ?? {} },
      }),
    );
  }

  async getRefHistory(
    refName: string,
    input?: { valid_at?: string; transaction_as_of?: string },
  ) {
    return this.unwrap(
      await this.client.GET('/v1/time-aware/refs/{refName}/history', {
        params: { path: { refName }, query: input ?? {} },
      }),
    );
  }

  async listTags(input?: {
    commit_urn?: string;
    valid_at?: string;
    transaction_as_of?: string;
  }) {
    return this.unwrap(
      await this.client.GET('/v1/time-aware/tags', { params: { query: input ?? {} } }),
    );
  }

  async getTag(
    tagName: string,
    input?: { valid_at?: string; transaction_as_of?: string },
  ) {
    return this.unwrap(
      await this.client.GET('/v1/time-aware/tags/{tagName}', {
        params: { path: { tagName }, query: input ?? {} },
      }),
    );
  }

  async listWorkspaces(input?: {
    base_commit_urn?: string;
    valid_at?: string;
    transaction_as_of?: string;
  }) {
    return this.unwrap(
      await this.client.GET('/v1/time-aware/workspaces', { params: { query: input ?? {} } }),
    );
  }

  async getWorkspace(
    workspaceId: string,
    input?: { valid_at?: string; transaction_as_of?: string },
  ) {
    return this.unwrap(
      await this.client.GET('/v1/time-aware/workspaces/{workspaceId}', {
        params: { path: { workspaceId }, query: input ?? {} },
      }),
    );
  }

  async getWorkspaceHistory(
    workspaceId: string,
    input?: { valid_at?: string; transaction_as_of?: string },
  ) {
    return this.unwrap(
      await this.client.GET('/v1/time-aware/workspaces/{workspaceId}/history', {
        params: { path: { workspaceId }, query: input ?? {} },
      }),
    );
  }

  async listArtifactManifests() {
    return this.unwrap(await this.client.GET('/v1/time-aware/manifests', {}));
  }

  async getArtifactManifest(manifestId: string) {
    return this.unwrap(
      await this.client.GET('/v1/time-aware/manifests/{manifestId}', {
        params: { path: { manifestId } },
      }),
    );
  }

  async getArtifactManifestDiff(manifestId: string, input?: { base_manifest_id?: string }) {
    return this.unwrap(
      await this.client.GET('/v1/time-aware/manifests/{manifestId}/diff', {
        params: { path: { manifestId }, query: input ?? {} },
      }),
    );
  }

  async listRetentionRoots() {
    return this.unwrap(await this.client.GET('/v1/time-aware/retention-roots', {}));
  }

  async analyzeRetentionRoot(
    rootId: string,
    input?: { valid_at?: string; transaction_as_of?: string },
  ) {
    return this.unwrap(
      await this.client.GET('/v1/time-aware/retention-roots/{rootId}/analysis', {
        params: { path: { rootId }, query: input ?? {} },
      }),
    );
  }

  async previewGcPlan(
    rootId: string,
    input?: { valid_at?: string; transaction_as_of?: string },
  ) {
    return this.unwrap(
      await this.client.GET('/v1/time-aware/retention-roots/{rootId}/gc-plan', {
        params: { path: { rootId }, query: input ?? {} },
      }),
    );
  }

  async listGcJobs() {
    return this.unwrap(await this.client.GET('/v1/time-aware/gc-jobs', {}));
  }

  async getGcJob(jobId: string) {
    return this.unwrap(
      await this.client.GET('/v1/time-aware/gc-jobs/{jobId}', {
        params: { path: { jobId } },
      }),
    );
  }

  async listGcJobExecutions(jobId: string) {
    return this.unwrap(
      await this.client.GET('/v1/time-aware/gc-jobs/{jobId}/executions', {
        params: { path: { jobId } },
      }),
    );
  }

  async getGcJobReclamationPreview(jobId: string) {
    return this.unwrap(
      await this.client.GET('/v1/time-aware/gc-jobs/{jobId}/reclamation-preview', {
        params: { path: { jobId } },
      }),
    );
  }

  async listGcJobReclamations(jobId: string) {
    return this.unwrap(
      await this.client.GET('/v1/time-aware/gc-jobs/{jobId}/reclamations', {
        params: { path: { jobId } },
      }),
    );
  }

  async listGcJobReclamationApprovals(jobId: string) {
    return this.unwrap(
      await this.client.GET('/v1/time-aware/gc-jobs/{jobId}/reclamation-approvals', {
        params: { path: { jobId } },
      }),
    );
  }

  // ---- Time-aware writes (opt-in; require an API token with time-aware:write) ----

  async createArtifactManifest(input: {
    manifest_id: string;
    author: string;
    artifact_blobs: Array<{
      content: string;
      encoding: 'utf8' | 'base64';
      media_type?: string;
      original_path?: string;
    }>;
  }) {
    return this.unwrap(
      await this.client.POST('/v1/time-aware/manifests', { body: input }),
    );
  }

  async createCommit(input: {
    commit_id: string;
    author: string;
    message: string;
    parent_commit_urns?: string[];
    manifest_urns?: string[];
    ontology_version?: string;
    validation_rules_version?: string;
    transaction_time?: string;
    valid_from?: string;
    valid_to?: string;
  }) {
    return this.unwrap(
      await this.client.POST('/v1/time-aware/commits', { body: input }),
    );
  }

  async createRetentionRoot(input: {
    root_id: string;
    root_kind: string;
    description?: string;
    commit_urns?: string[];
    blob_urns?: string[];
  }) {
    return this.unwrap(
      await this.client.POST('/v1/time-aware/retention-roots', { body: input }),
    );
  }

  async createRef(input: {
    ref_name: string;
    commit_urn: string;
    author: string;
    transaction_time?: string;
    valid_from?: string;
    valid_to?: string;
  }) {
    return this.unwrap(
      await this.client.POST('/v1/time-aware/refs', { body: input }),
    );
  }

  async moveRef(
    refName: string,
    input: {
      commit_urn: string;
      author: string;
      expected_version: number;
      transaction_time?: string;
      valid_from?: string;
      valid_to?: string;
    },
  ) {
    return this.unwrap(
      await this.client.POST('/v1/time-aware/refs/{refName}/move', {
        params: { path: { refName } },
        body: input,
      }),
    );
  }

  async createTag(input: {
    tag_name: string;
    commit_urn: string;
    author: string;
    immutable_reason?: string;
    transaction_time?: string;
    valid_from?: string;
    valid_to?: string;
  }) {
    return this.unwrap(
      await this.client.POST('/v1/time-aware/tags', { body: input }),
    );
  }

  async createWorkspace(input: {
    workspace_id: string;
    base_commit_urn: string;
    owner: string;
    expires_at?: string;
    promotion_path?: string;
    transaction_time?: string;
    valid_from?: string;
    valid_to?: string;
  }) {
    return this.unwrap(
      await this.client.POST('/v1/time-aware/workspaces', { body: input }),
    );
  }

  async createDraftWorkspaceFromRef(
    refName: string,
    workspaceId: string,
    input: {
      owner: string;
      expires_at?: string;
      promotion_path?: string;
      transaction_time?: string;
      valid_from?: string;
      valid_to?: string;
    },
  ) {
    return this.unwrap(
      await this.client.POST(
        '/v1/time-aware/refs/{refName}/workspaces/{workspaceId}/draft',
        {
          params: { path: { refName, workspaceId } },
          body: input,
        },
      ),
    );
  }

  async transitionWorkspace(
    workspaceId: string,
    input: {
      status: 'active' | 'promoted' | 'abandoned' | 'expired';
      author: string;
      expected_version: number;
      promotion_path?: string;
      transaction_time?: string;
      valid_from?: string;
      valid_to?: string;
    },
  ) {
    return this.unwrap(
      await this.client.POST('/v1/time-aware/workspaces/{workspaceId}/transition', {
        params: { path: { workspaceId } },
        body: input,
      }),
    );
  }

  async expireDueWorkspaces(input: { author: string; as_of?: string; limit?: number }) {
    return this.unwrap(
      await this.client.POST('/v1/time-aware/workspaces/expire-due', { body: input }),
    );
  }

  async createGcJob(input: {
    job_id: string;
    author: string;
    retention_root_ids: string[];
    grace_period_days?: number;
    reclamation_approval_required?: boolean;
    reclamation_approval_quorum?: number;
    reclamation_approval_policy_id?: string;
    reclamation_approval_policy_version?: string;
    reclamation_approval_require_signatures?: boolean;
  }) {
    return this.unwrap(
      await this.client.POST('/v1/time-aware/gc-jobs', { body: input }),
    );
  }

  async executeGcJob(jobId: string, input: { author: string }) {
    return this.unwrap(
      await this.client.POST('/v1/time-aware/gc-jobs/{jobId}/execute', {
        params: { path: { jobId } },
        body: input,
      }),
    );
  }

  async replanGcJob(jobId: string, input: { author: string; expected_version: number }) {
    return this.unwrap(
      await this.client.POST('/v1/time-aware/gc-jobs/{jobId}/replan', {
        params: { path: { jobId } },
        body: input,
      }),
    );
  }

  async submitGcJobReclamationApproval(
    jobId: string,
    input: {
      author: string;
      decision: 'approved' | 'rejected';
      expected_execution_version: number;
      expected_plan_digest: string;
      note?: string;
      signature?:
        | { key_ref: string; algorithm: string; signature: string }
        | { keyless_bundle: Record<string, unknown> };
    },
  ) {
    return this.unwrap(
      await this.client.POST('/v1/time-aware/gc-jobs/{jobId}/reclamation-approvals', {
        params: { path: { jobId } },
        body: input,
      }),
    );
  }

  async reclaimGcJob(
    jobId: string,
    input: {
      author: string;
      expected_execution_version: number;
      expected_plan_digest: string;
      confirm_job_id: string;
    },
  ) {
    return this.unwrap(
      await this.client.POST('/v1/time-aware/gc-jobs/{jobId}/reclaim', {
        params: { path: { jobId } },
        body: input,
      }),
    );
  }

  /**
   * Operator attention inbox: read-only, fail-soft aggregate of trust-root
   * posture, recertification, ontology governance, pending reviews, advisories,
   * and transparency verification. Items link to the canonical surface that
   * produced them.
   */
  async getAttention(input?: {
    category?:
      | 'trust_roots'
      | 'recertification'
      | 'ontology'
      | 'reviews'
      | 'advisories'
      | 'transparency';
    severity?: 'critical' | 'warning' | 'info';
    expiring_within_days?: number;
  }) {
    return this.unwrap(await this.client.GET('/v1/attention', { params: { query: input ?? {} } }));
  }

  /** Aggregate deployment-local usage counts for one exact publication or artifact; null when unrecorded. */
  async getUsageSignal(input: { publication_urn?: string; artifact_sha256?: string }) {
    const payload = await this.unwrap(
      await this.client.GET('/v1/usage-signals', { params: { query: input } }),
    );
    return payload.usage;
  }

  /** Advisory aggregate consumer feedback for one exact version; no actor list. */
  async getUsageFeedback(input: { publication_urn: string; window_days?: 30 | 90 }) {
    return this.unwrap(await this.client.GET('/v1/usage-feedback', { params: { query: input } }));
  }

  /** Read-only pending human-review queue (validated/published versions not approved). */
  async listPendingReviews() {
    return this.unwrap(await this.client.GET('/v1/reviews/pending', {}));
  }

  // ---- Policy and ontology packages (read-only) ----

  /** Read-only sorted list of registered policy packages. */
  async listPolicyPackages() {
    return this.unwrap(await this.client.GET('/v1/policy-packages', {}));
  }

  /** Read-only inspection of one policy package by exact policy_version. */
  async getPolicyPackage(policyVersion: string) {
    return this.unwrap(
      await this.client.GET('/v1/policy-packages/{policyVersion}', {
        params: { path: { policyVersion } },
      }),
    );
  }

  /**
   * Dry-run one exact policy package against 1..25 publication URNs.
   * Zero lifecycle side effects: no reports, artifacts, tasks, events, or
   * node writes.
   */
  async simulatePolicyPackage(policyVersion: string, input: { publication_urns: string[] }) {
    return this.unwrap(
      await this.client.POST('/v1/policy-packages/{policyVersion}/simulate', {
        params: { path: { policyVersion } },
        body: input,
      }),
    );
  }

  /** Read-only sorted list of registered ontology packages with lineage. */
  async listOntologyPackages() {
    return this.unwrap(await this.client.GET('/v1/ontology-packages', {}));
  }

  /** Read-only inspection of one ontology package by exact ontology_version. */
  async getOntologyPackage(ontologyVersion: string) {
    return this.unwrap(
      await this.client.GET('/v1/ontology-packages/{ontologyVersion}', {
        params: { path: { ontologyVersion } },
      }),
    );
  }

  /** Read-only de facto vocabulary terms, optionally filtered by status. */
  async listDeFactoTerms(input?: {
    status?: 'candidate' | 'promoted' | 'rejected';
  }) {
    return this.unwrap(
      await this.client.GET('/v1/de-facto-terms', { params: { query: input ?? {} } }),
    );
  }

  /** Read-only advisory analysis of capability claims and bounded runtime observations. */
  async getDeFactoTermsAnalysis(input?: {
    ontology_version?: string;
    origin?: 'draft_validation' | 'runtime_observation' | 'all';
    since?: string;
    until?: string;
    window_days?: number;
  }) {
    return this.unwrap(
      await this.client.GET('/v1/de-facto-terms/analysis', {
        params: { query: input ?? {} },
      }),
    );
  }

  // ---- Ontology governance (read-only, advisory) ----

  /**
   * Read operator-approved current ontology declarations and immutable history.
   * Read-only and advisory (fail-closed postures; no writes or automatic
   * recertification).
   */
  async getOntologyCurrent() {
    return this.unwrap(await this.client.GET('/v1/ontology-current', {}));
  }

  /**
   * Compare an exact base ontology package with an explicit target or the
   * verified operator-current package. Read-only and advisory (fail-closed;
   * never falls back to latest; no writes or automatic recertification).
   */
  async getOntologyDrift(baseOntologyVersion: string, input?: { target_ontology_version?: string }) {
    return this.unwrap(
      await this.client.GET('/v1/ontology-drift/{baseOntologyVersion}', {
        params: {
          path: { baseOntologyVersion },
          query:
            input?.target_ontology_version !== undefined
              ? { target_ontology_version: input.target_ontology_version }
              : undefined,
        },
      }),
    );
  }

  /**
   * Read the bounded advisory skill-area or registry-shape recertification
   * impact queue. Read-only and fail-closed; queues review evidence only with
   * no writes, gate changes, validation, or automatic recertification.
   * `ontology_kind` defaults to `skill_area`.
   */
  async getOntologyImpact(input?: {
    ontology_kind?: 'registry_shape' | 'skill_area';
    lifecycle?: 'certified' | 'deprecated' | 'all';
    entity_type?: 'skill' | 'agent' | 'all';
    base_ontology_version?: string;
    limit?: number;
    offset?: number;
  }) {
    return this.unwrap(
      await this.client.GET('/v1/recertification/ontology-impact', {
        params: {
          query: {
            ontology_kind: input?.ontology_kind ?? 'skill_area',
            ...(input?.lifecycle !== undefined ? { lifecycle: input.lifecycle } : {}),
            ...(input?.entity_type !== undefined ? { entity_type: input.entity_type } : {}),
            ...(input?.base_ontology_version !== undefined
              ? { base_ontology_version: input.base_ontology_version }
              : {}),
            ...(input?.limit !== undefined ? { limit: input.limit } : {}),
            ...(input?.offset !== undefined ? { offset: input.offset } : {}),
          },
        },
      }),
    );
  }

  /**
   * Inspect one explicit published or lifecycle-deprecated validation report
   * against operator-current or an optional explicit target ontology for the
   * requested kind (`skill_area` default, or `registry_shape`). Read-only and
   * advisory (fail-closed evidence checks; no writes, validation, or automatic
   * recertification).
   */
  async getPublishedOntologyImpact(input: {
    ontology_kind?: 'skill_area' | 'registry_shape';
    publication_urn: string;
    validation_report_artifact_urn: string;
    target_ontology_version?: string;
  }) {
    return this.unwrap(
      await this.client.GET('/v1/recertification/published-ontology-impact', {
        params: {
          query: {
            ontology_kind: input.ontology_kind ?? 'skill_area',
            publication_urn: input.publication_urn,
            validation_report_artifact_urn: input.validation_report_artifact_urn,
            ...(input.target_ontology_version !== undefined
              ? { target_ontology_version: input.target_ontology_version }
              : {}),
          },
        },
      }),
    );
  }

  /**
   * Read-only corpus-wide latest strict validation-report selection per
   * lifecycle-published version against operator-current or an optional
   * explicit target ontology. Returns explicit truncation/concurrency status
   * and never returns partial latest claims; no writes or automatic
   * recertification.
   */
  async getLatestPublishedOntologyImpact(input?: {
    ontology_kind?: 'skill_area' | 'registry_shape';
    target_ontology_version?: string;
    entity_type?: 'skill' | 'agent' | 'all';
    limit?: number;
    offset?: number;
  }) {
    return this.unwrap(
      await this.client.GET('/v1/recertification/published-ontology-impact/latest', {
        params: {
          query: {
            ...(input?.ontology_kind !== undefined ? { ontology_kind: input.ontology_kind } : {}),
            ...(input?.target_ontology_version !== undefined
              ? { target_ontology_version: input.target_ontology_version }
              : {}),
            ...(input?.entity_type !== undefined ? { entity_type: input.entity_type } : {}),
            ...(input?.limit !== undefined ? { limit: input.limit } : {}),
            ...(input?.offset !== undefined ? { offset: input.offset } : {}),
          },
        },
      }),
    );
  }

  // ---- Recertification queue + revalidation jobs (read-only) ----

  /**
   * Read the recertification queue derived on read from version freshness.
   * Read-only: nothing is written and no automatic recertification occurs.
   */
  async getRecertificationQueue(input?: {
    state?: 'due' | 'approaching' | 'all';
    entity_type?: 'skill' | 'agent' | 'all';
    limit?: number;
    offset?: number;
  }) {
    return this.unwrap(
      await this.client.GET('/v1/recertification/queue', {
        params: {
          query: {
            ...(input?.state !== undefined ? { state: input.state } : {}),
            ...(input?.entity_type !== undefined ? { entity_type: input.entity_type } : {}),
            ...(input?.limit !== undefined ? { limit: input.limit } : {}),
            ...(input?.offset !== undefined ? { offset: input.offset } : {}),
          },
        },
      }),
    );
  }

  /** List durable scheduled revalidation job records (read-only; no execution). */
  async listRevalidationJobs() {
    return this.unwrap(await this.client.GET('/v1/revalidation-jobs', {}));
  }

  /** Inspect one durable scheduled revalidation job (read-only; no execution). */
  async getRevalidationJob(jobId: string) {
    return this.unwrap(
      await this.client.GET('/v1/revalidation-jobs/{jobId}', { params: { path: { jobId } } }),
    );
  }

  // ---- TUF metadata (read-only) ----

  /**
   * Request an online timestamp renewal through the management-plane TUF
   * route. The deployment must configure an external TUF signer; supplied
   * signatures are verified against the repository's trusted role keys and
   * PQC policy before acceptance. Returns the accepted/skipped renewal summary.
   */
  async renewTufTimestamp(
    repositoryId: string,
    input: { min_remaining_seconds?: number; lifetime_seconds?: number } = {},
  ) {
    if (!/^[a-z][a-z0-9-]{2,62}$/.test(repositoryId)) {
      throw new RegistryClientError(
        'TUF repository ID must be 3-63 lowercase letters, digits, or dashes and start with a letter.',
        400,
      );
    }
    if (typeof input !== 'object' || input === null || Array.isArray(input)) {
      throw new RegistryClientError('TUF timestamp renewal input must be an object.', 400);
    }
    for (const key of Object.keys(input)) {
      if (key !== 'min_remaining_seconds' && key !== 'lifetime_seconds') {
        throw new RegistryClientError(
          `Unsupported TUF timestamp renewal input field: ${key}.`,
          400,
        );
      }
    }
    const minRemaining = input.min_remaining_seconds;
    if (
      minRemaining !== undefined &&
      (!Number.isSafeInteger(minRemaining) || minRemaining < 0 || minRemaining > 31_536_000)
    ) {
      throw new RegistryClientError(
        'min_remaining_seconds must be an integer between 0 and 31536000.',
        400,
      );
    }
    const lifetime = input.lifetime_seconds;
    if (
      lifetime !== undefined &&
      (!Number.isSafeInteger(lifetime) || lifetime < 1 || lifetime > 31_536_000)
    ) {
      throw new RegistryClientError(
        'lifetime_seconds must be an integer between 1 and 31536000.',
        400,
      );
    }
    return this.unwrap(
      await this.client.POST('/v1/tuf/repositories/{repositoryId}/timestamp/renew', {
        params: { path: { repositoryId } },
        body: {
          ...(minRemaining !== undefined ? { min_remaining_seconds: minRemaining } : {}),
          ...(lifetime !== undefined ? { lifetime_seconds: lifetime } : {}),
        },
      }),
    );
  }

  /**
   * Read current TUF metadata details and validity posture for one repository
   * (root/targets plus optional snapshot/timestamp/mirrors roles). Read-only; TUF
   * writes remain API-only.
   */
  async getTufStatus(repositoryId: string) {
    return this.unwrap(
      await this.client.GET('/v1/tuf/repositories/{repositoryId}/status', {
        params: { path: { repositoryId } },
      }),
    );
  }

  /**
   * Fetch exact TUF metadata bytes (latest or explicit version) and re-hash
   * them locally. `digest_verified` is true only when the response carries a
   * matching `Content-Digest` for the local SHA-256. The parsed document keeps
   * the original envelope fields for inspection or independent verification.
   */
  async fetchTufMetadata(
    repositoryId: string,
    input: { role: TufRole; version?: number; roleName?: string },
  ): Promise<TufMetadataFetch> {
    if (!['root', 'targets', 'snapshot', 'timestamp', 'mirrors'].includes(input.role)) {
      throw new RegistryClientError(
        "TUF role must be 'root', 'targets', 'snapshot', 'timestamp', or 'mirrors'.",
        400,
      );
    }
    if (input.roleName !== undefined) {
      if (input.role !== 'targets') {
        throw new RegistryClientError('TUF delegated roleName requires role targets.', 400);
      }
      if (
        !/^[a-z][a-z0-9_-]{0,63}$/.test(input.roleName) ||
        ['root', 'targets', 'snapshot', 'timestamp', 'mirrors'].includes(input.roleName)
      ) {
        throw new RegistryClientError('TUF roleName must be a valid delegated role name.', 400);
      }
    }
    if (
      input.version !== undefined &&
      (!Number.isInteger(input.version) || input.version <= 0 || input.version > 2_147_483_647)
    ) {
      throw new RegistryClientError('TUF metadata version must be a positive 32-bit integer.', 400);
    }
    const result =
      input.roleName !== undefined
        ? input.version === undefined
          ? await this.client.GET('/v1/tuf/repositories/{repositoryId}/delegated/{roleName}', {
              params: { path: { repositoryId, roleName: input.roleName } },
              parseAs: 'arrayBuffer',
            })
          : await this.client.GET('/v1/tuf/repositories/{repositoryId}/delegated/{roleName}/{version}', {
              params: { path: { repositoryId, roleName: input.roleName, version: input.version } },
              parseAs: 'arrayBuffer',
            })
        : input.role === 'root'
          ? input.version === undefined
            ? await this.client.GET('/v1/tuf/repositories/{repositoryId}/root', {
                params: { path: { repositoryId } },
                parseAs: 'arrayBuffer',
              })
            : await this.client.GET('/v1/tuf/repositories/{repositoryId}/root/{version}', {
                params: { path: { repositoryId, version: input.version } },
                parseAs: 'arrayBuffer',
              })
          : input.role === 'targets'
            ? input.version === undefined
              ? await this.client.GET('/v1/tuf/repositories/{repositoryId}/targets', {
                  params: { path: { repositoryId } },
                  parseAs: 'arrayBuffer',
                })
              : await this.client.GET('/v1/tuf/repositories/{repositoryId}/targets/{version}', {
                  params: { path: { repositoryId, version: input.version } },
                  parseAs: 'arrayBuffer',
                })
            : input.role === 'snapshot'
              ? input.version === undefined
                ? await this.client.GET('/v1/tuf/repositories/{repositoryId}/snapshot', {
                    params: { path: { repositoryId } },
                    parseAs: 'arrayBuffer',
                  })
                : await this.client.GET('/v1/tuf/repositories/{repositoryId}/snapshot/{version}', {
                    params: { path: { repositoryId, version: input.version } },
                    parseAs: 'arrayBuffer',
                  })
              : input.role === 'timestamp'
                ? input.version === undefined
                  ? await this.client.GET('/v1/tuf/repositories/{repositoryId}/timestamp', {
                      params: { path: { repositoryId } },
                      parseAs: 'arrayBuffer',
                    })
                  : await this.client.GET('/v1/tuf/repositories/{repositoryId}/timestamp/{version}', {
                      params: { path: { repositoryId, version: input.version } },
                      parseAs: 'arrayBuffer',
                    })
                : input.version === undefined
                  ? await this.client.GET('/v1/tuf/repositories/{repositoryId}/mirrors', {
                      params: { path: { repositoryId } },
                      parseAs: 'arrayBuffer',
                    })
                  : await this.client.GET('/v1/tuf/repositories/{repositoryId}/mirrors/{version}', {
                      params: { path: { repositoryId, version: input.version } },
                      parseAs: 'arrayBuffer',
                    });
    if (result.response.status !== 200 || !result.data) {
      const errorBody = result.error as { error?: { code?: string; message?: string } } | undefined;
      throw new RegistryClientError(
        errorBody?.error?.message ?? `TUF metadata fetch failed (${result.response.status})`,
        result.response.status,
        errorBody?.error?.code,
      );
    }
    const bytes = new Uint8Array(result.data);
    const sha256 = sha256Hex(bytes);
    const contentDigest = result.response.headers.get('content-digest');
    let document: Record<string, unknown>;
    try {
      const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
      const parsed: unknown = JSON.parse(text);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('not a JSON object');
      }
      document = parsed as Record<string, unknown>;
    } catch {
      throw new RegistryClientError('TUF metadata response is not a valid JSON object.', 502);
    }
    return {
      repository_id: repositoryId,
      role: input.role,
      ...(input.roleName !== undefined ? { role_name: input.roleName } : {}),
      bytes,
      document,
      sha256,
      digest_verified:
        contentDigest !== null && requiredContentDigestMatches(contentDigest, sha256),
      ...(contentDigest !== null ? { content_digest: contentDigest } : {}),
    };
  }

  /**
   * Read digest-verified TUF metadata as a parsed JSON document. Throws when
   * the response does not carry a matching Content-Digest for the exact bytes.
   */
  async getTufMetadata(
    repositoryId: string,
    input: { role: TufRole; version?: number; roleName?: string },
  ) {
    const fetched = await this.fetchTufMetadata(repositoryId, input);
    if (!fetched.digest_verified) {
      throw new RegistryClientError('TUF metadata response failed Content-Digest verification.', 502);
    }
    return fetched.document;
  }

  /**
   * Fetch exact signed target bytes for one canonical relative target path
   * (1-16 safe segments, total at most 512 ASCII characters) and re-hash them
   * locally. `digest_verified` requires a matching
   * `Content-Digest` header for the local SHA-256.
   */
  async fetchTufTargetContent(
    repositoryId: string,
    targetPath: string,
  ): Promise<TufTargetContentFetch> {
    const result = await this.client.GET(
      '/v1/tuf/repositories/{repositoryId}/target-content/{targetPath}',
      {
        params: { path: { repositoryId, targetPath } },
        parseAs: 'arrayBuffer',
      },
    );
    if (result.response.status !== 200 || !result.data) {
      const errorBody = result.error as { error?: { code?: string; message?: string } } | undefined;
      throw new RegistryClientError(
        errorBody?.error?.message ?? `TUF target fetch failed (${result.response.status})`,
        result.response.status,
        errorBody?.error?.code,
      );
    }
    const bytes = new Uint8Array(result.data);
    const sha256 = sha256Hex(bytes);
    const contentDigest = result.response.headers.get('content-digest');
    return {
      repository_id: repositoryId,
      target_path: targetPath,
      bytes,
      sha256,
      digest_verified:
        contentDigest !== null && requiredContentDigestMatches(contentDigest, sha256),
      ...(contentDigest !== null ? { content_digest: contentDigest } : {}),
    };
  }

  /**
   * Read the opt-in TUF target publication/artifact verification verdict.
   * Read-only: registry revocation still wins over a signed target entry.
   */
  async verifyTufTarget(repositoryId: string, targetPath: string) {
    return this.unwrap(
      await this.client.GET('/v1/tuf/repositories/{repositoryId}/verify/{targetPath}', {
        params: { path: { repositoryId, targetPath } },
      }),
    );
  }

  // ---- TUF client-state custody (authenticated, per-principal) ----

  /**
   * Read the caller's latest custody record for one TUF repository. Requires
   * an authenticated client; state is owner-scoped and still structurally
   * unauthenticated until re-verified with `verifyTufClientState`.
   */
  async getTufClientState(repositoryId: string) {
    return this.unwrap(
      await this.client.GET('/v1/tuf-client-state/{repositoryId}', {
        params: { path: { repositoryId } },
      }),
    );
  }

  /**
   * Store or replace the caller's TUF client state for one repository.
   * Creates at revision 1 when absent; replacing live state requires
   * `expectedRevision` (optimistic concurrency), while recreating after a
   * clear advances to the next revision with or without the tombstone
   * revision. Requires the `tuf:write` API-key scope.
   */
  async putTufClientState(
    repositoryId: string,
    input: { state: Record<string, unknown>; expectedRevision?: number },
  ) {
    if (
      input.expectedRevision !== undefined &&
      (!Number.isSafeInteger(input.expectedRevision) ||
        input.expectedRevision < 1 ||
        input.expectedRevision > 2_147_483_647)
    ) {
      throw new RegistryClientError('expectedRevision must be a positive 32-bit integer.', 400);
    }
    return this.unwrap(
      await this.client.PUT('/v1/tuf-client-state/{repositoryId}', {
        params: { path: { repositoryId } },
        body: {
          state: input.state,
          ...(input.expectedRevision !== undefined
            ? { expected_revision: input.expectedRevision }
            : {}),
        },
      }),
    );
  }

  /**
   * Clear the caller's TUF client state pointer at the expected revision.
   * CAS snapshots remain immutable; requires the `tuf:write` scope.
   */
  async deleteTufClientState(repositoryId: string, input: { expectedRevision: number }) {
    if (
      !Number.isSafeInteger(input.expectedRevision) ||
      input.expectedRevision < 1 ||
      input.expectedRevision > 2_147_483_647
    ) {
      throw new RegistryClientError('expectedRevision must be a positive 32-bit integer.', 400);
    }
    return this.unwrap(
      await this.client.DELETE('/v1/tuf-client-state/{repositoryId}', {
        params: {
          path: { repositoryId },
          query: { expected_revision: input.expectedRevision },
        },
      }),
    );
  }

  /**
   * Read the read-only WORM immutability report (S3 Object Lock mode,
   * retention window, legal hold) for one content-addressed artifact.
   */
  async getArtifactRetention(input: {
    sha256?: string;
    artifact_urn?: string;
  }): Promise<ArtifactRetention> {
    const sha256 = input.sha256 ?? parseArtifactSha256(input.artifact_urn ?? '');
    if (!sha256 || !/^[0-9a-f]{64}$/.test(sha256)) {
      throw new RegistryClientError('A sha256 or artifact_urn is required.', 400);
    }
    const result = await this.client.GET('/v1/artifacts/{sha256}/retention', {
      params: { path: { sha256 } },
    });
    return this.unwrap(result) as ArtifactRetention;
  }

  /**
   * Fetch content-addressed artifact bytes and verify them locally: the bytes
   * are re-hashed and compared with the requested digest, and with the
   * `content-digest` header when the server sends one. `digest_verified:
   * false` means the bytes must not be trusted.
   */
  async fetchArtifact(input: { sha256?: string; artifact_urn?: string }): Promise<{
    sha256: string;
    bytes: Uint8Array;
    digest_verified: boolean;
  }> {
    const sha256 = input.sha256 ?? parseArtifactSha256(input.artifact_urn ?? '');
    if (!sha256) {
      throw new RegistryClientError('A sha256 or artifact_urn is required.', 400);
    }
    const result = await this.client.GET('/v1/artifacts/{sha256}', {
      params: { path: { sha256 } },
      parseAs: 'arrayBuffer',
    });
    if (result.response.status !== 200 || !result.data) {
      const errorBody = result.error as { error?: { code?: string; message?: string } } | undefined;
      throw new RegistryClientError(
        errorBody?.error?.message ?? `Artifact fetch failed (${result.response.status})`,
        result.response.status,
        errorBody?.error?.code,
      );
    }
    const bytes = new Uint8Array(result.data);
    const contentDigest = result.response.headers.get('content-digest');
    const headerMatches = contentDigest ? contentDigestMatches(contentDigest, sha256) : true;
    return {
      sha256,
      bytes,
      digest_verified: sha256Hex(bytes) === sha256 && headerMatches,
    };
  }

  private unwrap<T>(result: GetResult<T>): T {
    if (result.error) {
      const errorBody = result.error as { error?: { code?: string; message?: string } };
      throw new RegistryClientError(
        errorBody.error?.message ?? `Registry API request failed (${result.response.status})`,
        result.response.status,
        errorBody.error?.code,
      );
    }
    if (result.data === undefined) {
      throw new RegistryClientError('Registry API returned an empty response.', result.response.status);
    }
    return result.data;
  }
}
