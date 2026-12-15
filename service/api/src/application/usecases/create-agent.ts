import type { AgentRegistry } from '../ports/agent-registry.js';
import type { CreateAgentInput, CreateAgentOutput } from '../../contracts/agents/create-agent.js';
import type { CreateResult } from '../ports/skill-registry.js';
import type { RegistryWriteContext } from '../ports/registry-write-context.js';

export class CreateAgentUseCase {
  constructor(private readonly registry: AgentRegistry) {}

  async execute(input: CreateAgentInput, context?: RegistryWriteContext): Promise<CreateResult<CreateAgentOutput>> {
    return await this.registry.createAgent(input, context);
  }
}
