import type { RegistryService } from '../../../../registry/application/ports/registry-service.js';
import type { CreateUsageFeedbackInput } from '../../contracts/usage-feedback.js';

export class UsageFeedbackUseCase {
  constructor(private readonly registry: RegistryService) {}

  async record(input: CreateUsageFeedbackInput & {
    actor_type: string;
    actor_ref: string;
  }) {
    const created = await this.registry.recordUsageFeedback({
      actor_type: input.actor_type,
      actor_ref: input.actor_ref,
      report_id: input.report_id,
      publication_urn: input.publication_urn,
      outcome: input.outcome,
      occurred_at: input.occurred_at,
      ...(input.environment ? { environment: input.environment } : {}),
      ...(input.invocations !== undefined ? { invocations: input.invocations } : {}),
      ...(input.failure_code ? { failure_code: input.failure_code } : {}),
    });
    return { usage_feedback: created.value, created: created.created };
  }

  async get(input: { publication_urn: string; window_days?: 30 | 90 }) {
    return await this.registry.getUsageFeedbackSummary({
      publication_urn: input.publication_urn,
      ...(input.window_days ? { window_days: input.window_days } : {}),
    });
  }
}
