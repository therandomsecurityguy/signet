export type AgentUrn = `urn:sg:agent:${string}`;
export type AgentVersionUrn = `urn:sg:agent-version:${string}`;
export type SkillUrn = `urn:sg:skill:${string}`;
export type SkillVersionUrn = `urn:sg:skill-version:${string}`;
export type TaskUrn = `urn:sg:task:${string}`;
export type ArtifactUrn = `urn:sg:artifact:sha256:${string}`;
export type ArtifactBlobUrn = `urn:sg:artifact-blob:sha256:${string}`;
export type ArtifactManifestUrn = `urn:sg:artifact-manifest:${string}`;
export type CommitUrn = `urn:sg:commit:${string}`;
export type RefUrn = `urn:sg:ref:${string}`;
export type PointerHistoryUrn = `urn:sg:pointer-history:${string}`;
export type TagUrn = `urn:sg:tag:${string}`;
export type WorkspaceUrn = `urn:sg:workspace:${string}`;
export type RetentionRootUrn = `urn:sg:retention-root:${string}`;
export type GcJobUrn = `urn:sg:gc-job:${string}`;
export type GcJobExecutionUrn = `urn:sg:gc-job-execution:${string}`;
export type GcJobReclamationUrn = `urn:sg:gc-job-reclamation:${string}`;
export type GcJobReclamationApprovalUrn = `urn:sg:gc-job-reclamation-approval:${string}`;
export type RevalidationJobUrn = `urn:sg:revalidation-job:${string}`;
export type UsageSignalUrn = `urn:sg:usage-signal:${string}`;
export type HarnessUrn = `urn:sg:harness:${string}`;
export type ToolUrn = `urn:sg:tool:${string}`;
export type PublicKeyUrn = `urn:sg:public-key:${string}`;
export type TransparencyLogUrn = `urn:sg:transparency-log:${string}`;
export type TransparencyWitnessUrn = `urn:sg:transparency-witness:${string}`;
export type TransparencyGossipEventUrn = `urn:sg:transparency-gossip-event:${string}`;
export type WebhookSubscriptionUrn = `urn:sg:webhook-subscription:${string}`;
export type WebhookDeliveryUrn = `urn:sg:webhook-delivery:${string}`;
export type UsageFeedbackReportUrn = `urn:sg:usage-feedback-report:${string}`;
export type TufRepositoryUrn = `urn:sg:tuf-repository:${string}`;
export type TufMetadataUrn = `urn:sg:tuf-metadata:${string}`;
export type TufClientStateUrn = `urn:sg:tuf-client-state:${string}`;
export type TufRevocationUrn = `urn:sg:tuf-revocation:${string}`;
export type OntologyPackageVersionUrn = `urn:sg:ontology-package-version:${string}`;
export type OntologyCurrentUrn = `urn:sg:ontology-current:${string}`;
export type OntologyCurrentDeclarationUrn = `urn:sg:ontology-current-declaration:${string}`;

export function agentUrn(agent_key: string): AgentUrn {
  return `urn:sg:agent:${agent_key}` as const;
}

export function agentVersionUrn(agent_key: string, version: number): AgentVersionUrn {
  return `urn:sg:agent-version:${agent_key}@v${version}` as const;
}

export function skillUrn(skill_key: string): SkillUrn {
  return `urn:sg:skill:${skill_key}` as const;
}

export function skillVersionUrn(skill_key: string, version: number): SkillVersionUrn {
  return `urn:sg:skill-version:${skill_key}@v${version}` as const;
}

export function taskUrn(task_id: string): TaskUrn {
  return `urn:sg:task:${task_id}` as const;
}

export function artifactUrn(sha256: string): ArtifactUrn {
  return `urn:sg:artifact:sha256:${sha256}` as const;
}

export function artifactBlobUrn(sha256: string): ArtifactBlobUrn {
  return `urn:sg:artifact-blob:sha256:${sha256}` as const;
}

export function artifactManifestUrn(manifest_id: string): ArtifactManifestUrn {
  return `urn:sg:artifact-manifest:${manifest_id}` as const;
}

export function commitUrn(commit_id: string): CommitUrn {
  return `urn:sg:commit:${commit_id}` as const;
}

export function refUrn(ref_name: string): RefUrn {
  return `urn:sg:ref:${ref_name}` as const;
}

export function tagUrn(tag_name: string): TagUrn {
  return `urn:sg:tag:${tag_name}` as const;
}

export function workspaceUrn(workspace_id: string): WorkspaceUrn {
  return `urn:sg:workspace:${workspace_id}` as const;
}

export function pointerHistoryUrn(
  pointer_kind: 'ref' | 'workspace',
  pointer_name: string,
  version: number,
): PointerHistoryUrn {
  return `urn:sg:pointer-history:${pointer_kind}:${encodeUrnSegment(pointer_name)}:v${version}` as const;
}

export function retentionRootUrn(root_id: string): RetentionRootUrn {
  return `urn:sg:retention-root:${root_id}` as const;
}

export function gcJobUrn(job_id: string): GcJobUrn {
  return `urn:sg:gc-job:${encodeUrnSegment(job_id)}` as const;
}

export function gcJobExecutionUrn(job_id: string, version: number): GcJobExecutionUrn {
  return `urn:sg:gc-job-execution:${encodeUrnSegment(job_id)}:v${version}` as const;
}

export function gcJobReclamationUrn(job_id: string, version: number): GcJobReclamationUrn {
  return `urn:sg:gc-job-reclamation:${encodeUrnSegment(job_id)}:v${version}` as const;
}

export function gcJobReclamationApprovalUrn(
  job_id: string,
  version: number,
): GcJobReclamationApprovalUrn {
  return `urn:sg:gc-job-reclamation-approval:${encodeUrnSegment(job_id)}:v${version}` as const;
}

export function revalidationJobUrn(job_id: string): RevalidationJobUrn {
  return `urn:sg:revalidation-job:${job_id}` as const;
}

// Usage signals are keyed by the target they describe: a publication URN
// (`version` kind) or an artifact sha256 (`artifact` kind). Both identifiers
// are IRI-safe (no characters needing escaping).
export function usageSignalUrn(kind: 'version' | 'artifact', target_id: string): UsageSignalUrn {
  return `urn:sg:usage-signal:${kind}:${target_id}` as const;
}

export type DeFactoTermUrn = `urn:sg:defacto-term:${string}`;

// Terms arrive from free-form capability claims, so they must be strictly
// percent-encoded before entering a URN: encodeURIComponent leaves `!'()*`
// unescaped, which is not enough for an IRI segment.
export function encodeUrnSegment(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (char) => `%${char.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0')}`,
  );
}

export function deFactoTermUrn(term: string): DeFactoTermUrn {
  return `urn:sg:defacto-term:${encodeUrnSegment(term)}` as const;
}

export type DeFactoObservationTermUrn = `urn:sg:defacto-observation:term:${string}`;

export function deFactoObservationTermUrn(term: string): DeFactoObservationTermUrn {
  return `urn:sg:defacto-observation:term:${encodeUrnSegment(term)}` as const;
}

export const DEFACTO_OBSERVATION_STATE_URN = 'urn:sg:defacto-observation:state' as const;

export type ProvAgentUrn = `urn:sg:prov-agent:${string}`;

export function provAgentUrn(agent_name: string): ProvAgentUrn {
  // Percent-encode the name: raw display names routinely contain spaces
  // ("Dana Reviewer"), which produce invalid IRIs that SPARQL backends
  // (Fuseki) reject mid-write. Space-free machine names are unchanged.
  return `urn:sg:prov-agent:${encodeURIComponent(agent_name)}` as const;
}

export function harnessUrn(harness_name: string): HarnessUrn {
  // Same encoding contract as provAgentUrn: harness display names may
  // contain spaces ("Claude Code") and must stay valid IRIs.
  return `urn:sg:harness:${encodeURIComponent(harness_name)}` as const;
}

export function toolUrn(tool_name: string): ToolUrn {
  return `urn:sg:tool:${encodeURIComponent(tool_name)}` as const;
}

export function publicKeyUrn(key_ref: string): PublicKeyUrn {
  return `urn:sg:public-key:${key_ref}` as const;
}

export function tufRepositoryUrn(repository_id: string): TufRepositoryUrn {
  return `urn:sg:tuf-repository:${repository_id}` as const;
}

export function tufMetadataUrn(
  repository_id: string,
  role: 'root' | 'targets' | 'snapshot' | 'timestamp' | 'mirrors',
  version: number,
  role_name?: string,
): TufMetadataUrn {
  if (role_name !== undefined) {
    return `urn:sg:tuf-metadata:${repository_id}:delegated:${role_name}:v${version}` as const;
  }
  return `urn:sg:tuf-metadata:${repository_id}:${role}:v${version}` as const;
}

export function tufClientStateUrn(
  repository_id: string,
  owner_ref: string,
): TufClientStateUrn {
  return `urn:sg:tuf-client-state:${repository_id}:${owner_ref}` as const;
}

export function tufRevocationUrn(
  repository_id: string,
  revocation_key: string,
): TufRevocationUrn {
  return `urn:sg:tuf-revocation:${repository_id}:${revocation_key}` as const;
}

export function ontologyPackageVersionUrn(ontology_version: string): OntologyPackageVersionUrn {
  return `urn:sg:ontology-package-version:${encodeUrnSegment(ontology_version)}` as const;
}

export function ontologyCurrentUrn(ontology_kind: 'registry_shape' | 'skill_area'): OntologyCurrentUrn {
  return `urn:sg:ontology-current:${ontology_kind}` as const;
}

export function ontologyCurrentDeclarationUrn(
  ontology_kind: 'registry_shape' | 'skill_area',
  declaration_id: string,
): OntologyCurrentDeclarationUrn {
  return `urn:sg:ontology-current-declaration:${ontology_kind}:${encodeUrnSegment(declaration_id)}` as const;
}

export function transparencyLogUrn(log_id: string): TransparencyLogUrn {
  return `urn:sg:transparency-log:${log_id}` as const;
}

export function transparencyWitnessUrn(witness_id: string): TransparencyWitnessUrn {
  return `urn:sg:transparency-witness:${witness_id}` as const;
}

export function transparencyGossipEventUrn(event_id: string): TransparencyGossipEventUrn {
  return `urn:sg:transparency-gossip-event:${event_id}` as const;
}

export function webhookSubscriptionUrn(subscription_id: string): WebhookSubscriptionUrn {
  return `urn:sg:webhook-subscription:${encodeUrnSegment(subscription_id)}` as const;
}

export function webhookDeliveryUrn(delivery_id: string): WebhookDeliveryUrn {
  return `urn:sg:webhook-delivery:${encodeUrnSegment(delivery_id)}` as const;
}

export function usageFeedbackReportUrn(report_key: string): UsageFeedbackReportUrn {
  return `urn:sg:usage-feedback-report:${encodeUrnSegment(report_key)}` as const;
}

