import type { RegistryService } from '../../../../registry/application/ports/registry-service.js';

export class TaskUseCase {
  constructor(private readonly registry: RegistryService) {}

  async list(input: {
    limit?: number;
    offset?: number;
    operation?: string;
    skill_key?: string;
    agent_key?: string;
  }) {
    return await this.registry.listTasks(input);
  }

  async get(input: { task_urn: string }) {
    return await this.registry.getTask(input);
  }
}
