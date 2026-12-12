import type { RegistryService } from '../../../../registry/application/ports/registry-service.js';
import type { TrustRootPostureOutput } from '../../contracts/public-keys/trust-root-posture.js';

export class TrustRootPostureUseCase {
  constructor(private readonly registry: RegistryService) {}

  async execute(input?: { expiring_within_days?: number }): Promise<TrustRootPostureOutput> {
    return await this.registry.getTrustRootPosture(input);
  }
}