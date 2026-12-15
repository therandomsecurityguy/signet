import type { RegistrySearchPort } from '../ports/registry-search.js';
import type { SearchRegistryInput, SearchRegistryOutput } from '../../contracts/search/search-registry.js';

export class SearchRegistryUseCase {
  constructor(private readonly registry: RegistrySearchPort) {}

  async execute(input: SearchRegistryInput): Promise<SearchRegistryOutput> {
    const result = await this.registry.search({
      query: input.query,
      type: input.type,
      mode: input.mode,
      sort: input.sort,
      ...(input.connector ? { connector: input.connector } : {}),
      ...(input.namespace_id ? { namespace_id: input.namespace_id } : {}),
      ...(input.limit !== undefined ? { limit: input.limit } : {}),
    });
    return {
      query: input.query,
      mode: input.mode,
      skills: result.skills.map((skill) => ({
        skill_urn: skill.skill_urn,
        skill_key: skill.skill_key,
        namespace_id: skill.namespace_id,
        ...(skill.display_name ? { display_name: skill.display_name } : {}),
        ...(skill.description ? { description: skill.description } : {}),
        ...(skill.source_path ? { source_path: skill.source_path } : {}),
        ...(skill.active_version ? { active_version: skill.active_version } : {}),
        ...(skill.tags?.length ? { tags: skill.tags } : {}),
        ...(skill.freshness ? { freshness: skill.freshness } : {}),
        ...(skill.connector_requirements?.length
          ? { connector_requirements: skill.connector_requirements }
          : {}),
        trust: skill.trust,
        match: skill.match,
      })),
      agents: result.agents.map((agent) => ({
        agent_urn: agent.agent_urn,
        agent_key: agent.agent_key,
        namespace_id: agent.namespace_id,
        ...(agent.harness_name ? { harness_name: agent.harness_name } : {}),
        ...(agent.display_name ? { display_name: agent.display_name } : {}),
        ...(agent.description ? { description: agent.description } : {}),
        ...(agent.source_path ? { source_path: agent.source_path } : {}),
        ...(agent.tags?.length ? { tags: agent.tags } : {}),
        ...(agent.freshness ? { freshness: agent.freshness } : {}),
        trust: agent.trust,
        match: agent.match,
      })),
    };
  }
}
