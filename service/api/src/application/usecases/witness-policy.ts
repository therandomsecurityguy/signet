import type { RegistryService } from '../../../../registry/application/ports/registry-service.js';
import type { TransparencyWitnessPolicyInput } from '../../../../registry/application/ports/registry-service.js';

export class CreateTransparencyWitnessPolicyUseCase {
  constructor(private readonly registry: RegistryService) {}

  async execute(
    input: {
      log_id: string;
      expected_version: number;
      policy: TransparencyWitnessPolicyInput;
    },
    actor: string,
  ) {
    return await this.registry.createTransparencyWitnessPolicy({
      ...input,
      created_by: actor,
    });
  }
}

export class GetTransparencyWitnessPolicyUseCase {
  constructor(private readonly registry: RegistryService) {}

  async execute(input: { log_id: string }) {
    return await this.registry.getTransparencyWitnessPolicy(input);
  }
}
