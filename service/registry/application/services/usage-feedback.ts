import type {
  RegistryUsageFeedbackAttention,
  RegistryUsageFeedbackOutcome,
  RegistryUsageFeedbackReportFact,
  RegistryUsageFeedbackSummary,
} from '../ports/registry-service.js';

const DAY_MS = 24 * 60 * 60 * 1000;
export const FEEDBACK_MIN_DISTINCT_REPORTERS = 3;
const ENVIRONMENT_PRIVACY_MIN_REPORTERS = 3;
const OUTCOME_ORDER: RegistryUsageFeedbackOutcome[] = ['success', 'partial', 'failure', 'blocked'];

export function isAdverseOutcome(outcome: string): boolean {
  return outcome === 'partial' || outcome === 'failure' || outcome === 'blocked';
}

export function isSevereOutcome(outcome: string): boolean {
  return outcome === 'failure' || outcome === 'blocked';
}

export function isFeedbackEligibleStatus(status: string): boolean {
  // Exact historical versions remain reportable after supersession/revocation.
  // Draft/validated/rejected versions were never published and are excluded.
  return ['published', 'certified', 'deprecated', 'revoked', 'archived', 'superseded'].includes(status);
}

export function validateFeedbackOccurredAt(value: string, now: Date): boolean {
  const timestamp = Date.parse(value);
  if (!Number.isFinite(timestamp)) return false;
  // Consumer clocks may be slightly ahead; never accept arbitrary future
  // evidence that could not yet have happened.
  return timestamp <= now.getTime() + 5 * 60 * 1000;
}

export function feedbackPosture(reports: RegistryUsageFeedbackReportFact[], now: Date): {
  posture: 'none' | 'monitor' | 'review_recommended';
  reasons: string[];
  distinct_adverse_reporters_30d: number;
  last_adverse_at: string | null;
} {
  const recent = reports.filter((report) => Date.parse(report.occurred_at) >= now.getTime() - 30 * DAY_MS);
  const adverseReporters = new Set(
    recent.filter((report) => isAdverseOutcome(report.outcome)).map((report) => report.actor_ref),
  );
  const severeReporters = new Set(
    recent.filter((report) => isSevereOutcome(report.outcome)).map((report) => report.actor_ref),
  );
  const lastAdverse = recent
    .filter((report) => isAdverseOutcome(report.outcome))
    .map((report) => report.occurred_at)
    .sort()
    .at(-1) ?? null;
  if (severeReporters.size >= FEEDBACK_MIN_DISTINCT_REPORTERS) {
    return {
      posture: 'review_recommended',
      reasons: ['multiple_independent_failure_reports'],
      distinct_adverse_reporters_30d: adverseReporters.size,
      last_adverse_at: lastAdverse,
    };
  }
  if (recent.some((report) => isAdverseOutcome(report.outcome))) {
    return {
      posture: 'monitor',
      reasons: ['recent_adverse_outcomes'],
      distinct_adverse_reporters_30d: Math.max(adverseReporters.size, 1),
      last_adverse_at: lastAdverse,
    };
  }
  return {
    posture: 'none',
    reasons: [],
    distinct_adverse_reporters_30d: 0,
    last_adverse_at: lastAdverse,
  };
}

export function summarizeUsageFeedback(input: {
  publication_urn: string;
  reports: RegistryUsageFeedbackReportFact[];
  window_days: 30 | 90;
  now: Date;
}): RegistryUsageFeedbackSummary {
  const windowStart = input.now.getTime() - input.window_days * DAY_MS;
  const reports = input.reports
    .filter((report) => {
      const occurred = Date.parse(report.occurred_at);
      return Number.isFinite(occurred) && occurred >= windowStart && occurred <= input.now.getTime() + 5 * 60 * 1000;
    })
    .sort(
      (left, right) =>
        left.occurred_at.localeCompare(right.occurred_at) || left.report_urn.localeCompare(right.report_urn),
    );
  const reporters = new Set(reports.map((report) => report.actor_ref).filter(Boolean));
  const adverseReports = reports.filter((report) => isAdverseOutcome(report.outcome));
  const adverseReporters = new Set(adverseReports.map((report) => report.actor_ref).filter(Boolean));
  const outcomes = Object.fromEntries(
    OUTCOME_ORDER.map((outcome) => [outcome, reports.filter((report) => report.outcome === outcome).length]),
  ) as Record<RegistryUsageFeedbackOutcome, number>;

  // Privacy: environment buckets are public only when at least three distinct
  // pseudonymous reporters contributed; no actor ids are returned in any case.
  const environments: RegistryUsageFeedbackSummary['environments'] = [];
  for (const environment of ['production', 'staging', 'development', 'other'] as const) {
    const bucket = reports.filter((report) => report.environment === environment);
    const bucketReporters = new Set(bucket.map((report) => report.actor_ref).filter(Boolean));
    if (bucketReporters.size < ENVIRONMENT_PRIVACY_MIN_REPORTERS) continue;
    environments.push({
      environment,
      report_count: bucket.length,
      distinct_reporters: bucketReporters.size,
    });
  }

  const posture = feedbackPosture(reports, input.now);
  return {
    publication_urn: input.publication_urn,
    evaluated_at: input.now.toISOString(),
    window_days: input.window_days,
    advisory: true,
    affects_trust_ranking: false,
    report_count: reports.length,
    distinct_reporters: reporters.size,
    invocations: reports.reduce((sum, report) => sum + report.invocations, 0),
    outcomes,
    adverse_report_count: adverseReports.length,
    distinct_adverse_reporters: adverseReporters.size,
    last_reported_at: reports.at(-1)?.occurred_at ?? null,
    last_adverse_at: adverseReports.map((report) => report.occurred_at).sort().at(-1) ?? null,
    environments,
    recertification: {
      posture: posture.posture,
      reasons: posture.reasons,
    },
  };
}

export function usageFeedbackAttention(
  facts: RegistryUsageFeedbackReportFact[],
  resolveVersion: (publicationUrn: string) => {
    entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
    logical_key: string;
  } | null,
  now: Date,
): RegistryUsageFeedbackAttention[] {
  const byPublication = new Map<string, RegistryUsageFeedbackReportFact[]>();
  for (const fact of facts) {
    const reports = byPublication.get(fact.publication_urn) ?? [];
    reports.push(fact);
    byPublication.set(fact.publication_urn, reports);
  }
  const attention: RegistryUsageFeedbackAttention[] = [];
  for (const [publicationUrn, reports] of byPublication) {
    const posture = feedbackPosture(reports, now);
    if (posture.posture !== 'review_recommended' || !posture.last_adverse_at) continue;
    const version = resolveVersion(publicationUrn);
    if (!version) continue;
    attention.push({
      publication_urn: publicationUrn,
      entity_type: version.entity_type,
      logical_key: version.logical_key,
      posture: 'review_recommended',
      reasons: posture.reasons,
      distinct_adverse_reporters_30d: posture.distinct_adverse_reporters_30d,
      last_adverse_at: posture.last_adverse_at,
    });
  }
  return attention.sort(
    (left, right) =>
      right.distinct_adverse_reporters_30d - left.distinct_adverse_reporters_30d ||
      right.last_adverse_at.localeCompare(left.last_adverse_at) ||
      left.publication_urn.localeCompare(right.publication_urn),
  );
}
