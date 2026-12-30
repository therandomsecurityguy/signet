import type { RegistryService } from '../../../../registry/application/ports/registry-service.js';
import {
  AttentionInboxService,
  type AttentionInboxOptions,
} from '../../../../registry/application/services/attention-inbox.js';
import type {
  AttentionCategory,
  AttentionOutput,
  AttentionSeverity,
} from '../../contracts/attention.js';

/**
 * Thin API wrapper over the shared registry-core attention inbox aggregation.
 * Keeps the management-plane use-case signature stable while the aggregation
 * lives in `service/registry` so MCP can expose the same read-only view.
 */
export class AttentionUseCase {
  private readonly inbox: AttentionInboxService;

  constructor(registry: RegistryService, options?: AttentionInboxOptions) {
    this.inbox = new AttentionInboxService(registry, options);
  }

  async execute(input?: {
    category?: AttentionCategory;
    severity?: AttentionSeverity;
    expiring_within_days?: number;
  }): Promise<AttentionOutput> {
    return this.inbox.execute(input);
  }
}
