import { describe, expect, it } from 'vitest';

import type { RegistryService } from '../../../registry/application/ports/registry-service.js';
import type { ExecutionContext } from '../../src/application/ports/warehouse-connector.js';
import { RegistryServiceConnector } from '../../src/infrastructure/registry/registry-service-connector.js';
import { REGISTRY_READ_GATE_OFF, RegistryReadGate } from '../../src/infrastructure/registry/read-gate.js';

describe('registry.get_skill usage feedback summary', () => {
  it('projects advisory feedback without turning it into a trust verdict', async () => {
    const feedback = {
      publication_urn: 'urn:sg:skill-version:skill:feedback@v1',
      evaluated_at: '2026-12-15T00:00:00.000Z',
      window_days: 30 as const,
      advisory: true as const,
      affects_trust_ranking: false as const,
      report_count: 3,
      distinct_reporters: 3,
      invocations: 3,
      outcomes: { success: 0, partial: 0, failure: 3, blocked: 0 },
      adverse_report_count: 3,
      distinct_adverse_reporters: 3,
      last_reported_at: '2026-12-14T23:00:00.000Z',
      last_adverse_at: '2026-12-14T23:00:00.000Z',
      environments: [],
      recertification: {
        posture: 'review_recommended' as const,
        reasons: ['multiple_independent_failure_reports'],
      },
    };
    const service = {
      getSkillByUrn: async () => ({
        skill: { urn: 'urn:sg:skill:skill:feedback', properties: { skill_key: 'skill:feedback' } },
        active_version: {
          skill_version: {
            urn: feedback.publication_urn,
            properties: { skill_key: 'skill:feedback', version: 1, lifecycle_status: 'published' },
          },
          artifacts: [],
          upstream_versions: [],
        },
        artifacts: [],
      }),
      getTrustSummary: async () => ({
        publication_urn: feedback.publication_urn,
        verified_at: '2026-12-01T00:00:00.000Z',
        revoked: false,
        newer_available: false,
        expires_at: null,
        latest_trusted_version: 1,
        load_count: 0,
        last_loaded_at: null,
        usage_feedback: feedback,
      }),
      recordUsageSignal: async () => undefined,
    } as unknown as RegistryService;
    const connector = new RegistryServiceConnector(
      service,
      new RegistryReadGate({} as RegistryService, REGISTRY_READ_GATE_OFF),
    );
    const out = await connector.getSkill(
      { skill_urn: 'urn:sg:skill:skill:feedback' },
      {} as ExecutionContext,
    );
    expect(out.trust_summary).toMatchObject({
      usage_feedback: feedback,
      load_count: 0,
    });
  });
});
