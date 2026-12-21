import { describe, expect, it } from 'vitest';

import { ToolRegistry } from '../../src/domain/tools/tool-registry.js';

describe('contract: MCP tools == Tool API tools', () => {
  it('registry names equal canonical list', () => {
    // PHASE 5: MCP adapter derives tools from the same ToolRegistry.
    // This contract test asserts the canonical tool list is stable.
    const registry = ToolRegistry.buildDefault();
    const names = registry.list().map((t) => t.name);
    expect(names).toEqual([
      'data.query',
      'data.list_tables',
      'data.describe_table',
      'data.peek',
      'registry.list_agents',
      'registry.get_agent',
      'registry.get_agent_gate_hints',
      'registry.list_agent_versions',
      'registry.get_active_agent_version',
      'registry.list_skills',
      'registry.get_skill',
      'registry.get_skill_gate_hints',
      'registry.list_skill_versions',
      'registry.get_skill_version',
      'registry.get_active_skill_version',
      'registry.get_artifact',
      'registry.get_artifact_retention',
      'registry.get_provenance',
      'registry.get_graph_subgraph',
      'registry.list_tasks',
      'registry.get_task',
      'registry.verify_publication',
      'registry.get_attestations',
      'registry.list_advisories',
      'registry.get_advisory',
      'registry.list_policy_packages',
      'registry.get_policy_package',
      'registry.list_ontology_packages',
      'registry.get_ontology_package',
      'registry.list_de_facto_terms',
      'registry.get_de_facto_terms_analysis',
      'registry.get_usage_signal',
      'registry.get_usage_feedback',
      'registry.get_ontology_current',
      'registry.get_ontology_drift',
      'registry.get_ontology_impact',
      'registry.get_published_ontology_impact',
      'registry.list_pending_reviews',
      'registry.get_attention',
      'registry.list_public_keys',
      'registry.get_public_key',
      'registry.get_trust_root_posture',
      'registry.get_witness_coverage',
      'registry.get_governance_transparency_comparison',
      'registry.get_governance_log',
      'registry.get_governance_log_proof',
      'registry.get_governance_log_replay',
      'registry.list_events',
      'registry.list_transparency_logs',
      'registry.get_transparency_log',
      'registry.get_transparency_log_verification',
      'registry.get_transparency_log_timeline',
      'registry.get_recertification_queue',
      'registry.list_revalidation_jobs',
      'registry.get_revalidation_job',
      'registry.get_tuf_status',
      'registry.get_tuf_metadata',
      'registry.get_tuf_target_content',
      'registry.verify_tuf_target',
      'registry.search',
    ]);
  });
});

