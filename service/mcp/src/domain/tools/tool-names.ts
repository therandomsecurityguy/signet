export const ToolName = {
  DataQuery: 'data.query',
  DataListTables: 'data.list_tables',
  DataDescribeTable: 'data.describe_table',
  DataPeek: 'data.peek',

RegistryListAgents: 'registry.list_agents',
  RegistryGetAgent: 'registry.get_agent',
  RegistryListSkills: 'registry.list_skills',
  RegistryGetSkill: 'registry.get_skill',
  RegistryGetArtifact: 'registry.get_artifact',
  RegistryGetProvenance: 'registry.get_provenance',
  RegistryVerifyPublication: 'registry.verify_publication',
  RegistryGetAttestations: 'registry.get_attestations',
  RegistryGetOntologyCurrent: 'registry.get_ontology_current',
  RegistryGetOntologyDrift: 'registry.get_ontology_drift',
  RegistryGetOntologyImpact: 'registry.get_ontology_impact',
  RegistryGetPublishedOntologyImpact: 'registry.get_published_ontology_impact',
  RegistryGetAttention: 'registry.get_attention',
  RegistryGetTrustRootPosture: 'registry.get_trust_root_posture',
  RegistryGetWitnessCoverage: 'registry.get_witness_coverage',
  RegistryGetGovernanceTransparencyComparison: 'registry.get_governance_transparency_comparison',
  RegistryListTransparencyLogs: 'registry.list_transparency_logs',
  RegistryGetTransparencyLog: 'registry.get_transparency_log',
  RegistryGetTransparencyLogVerification: 'registry.get_transparency_log_verification',
  RegistryGetTransparencyLogTimeline: 'registry.get_transparency_log_timeline',
  RegistryGetTufStatus: 'registry.get_tuf_status',
  RegistryGetTufMetadata: 'registry.get_tuf_metadata',
  RegistryVerifyTufTarget: 'registry.verify_tuf_target',
  RegistrySearch: 'registry.search',
} as const;

export type ToolName = (typeof ToolName)[keyof typeof ToolName];

