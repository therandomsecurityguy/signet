import type { RegistryService } from '../../../../registry/application/ports/registry-service.js';
import type {
  AttentionCategory,
  AttentionCategorySummary,
  AttentionItem,
  AttentionOutput,
  AttentionSeverity,
} from '../../contracts/attention.js';

const CATEGORY_ORDER: AttentionCategory[] = [
  'trust_roots',
  'recertification',
  'reviews',
  'advisories',
  'transparency',
];

const SEVERITY_ORDER: Record<AttentionSeverity, number> = { critical: 0, warning: 1, info: 2 };

/**
 * Read-only operator attention inbox. Aggregates the registry's existing
 * attention surfaces into one deterministic, severity-ordered list. Every
 * source is read fail-soft: a failing category is reported as `unavailable`
 * and never fails the whole request. Nothing is written; items always point
 * at the canonical surface that produced them.
 */
export class AttentionUseCase {
  constructor(private readonly registry: RegistryService) {}

  async execute(input?: {
    category?: AttentionCategory;
    severity?: AttentionSeverity;
    expiring_within_days?: number;
  }): Promise<AttentionOutput> {
    const selected = input?.category ? [input.category] : CATEGORY_ORDER;
    const items: AttentionItem[] = [];
    const categories: AttentionCategorySummary[] = [];

    const collect = async (category: AttentionCategory, source: () => Promise<AttentionItem[]>) => {
      try {
        const produced = await source();
        const filtered = input?.severity
          ? produced.filter((item) => item.severity === input.severity)
          : produced;
        items.push(...filtered);
        categories.push(summarize(category, 'ok', produced));
      } catch (err) {
        categories.push({
          category,
          status: 'unavailable',
          critical: 0,
          warning: 0,
          info: 0,
          total: 0,
          error: err instanceof Error ? err.message : 'source unavailable',
        });
      }
    };

    for (const category of selected) {
      switch (category) {
        case 'trust_roots':
          await collect(category, () => this.trustRootItems(input?.expiring_within_days));
          break;
        case 'recertification':
          await collect(category, () => this.recertificationItems());
          break;
        case 'reviews':
          await collect(category, () => this.reviewItems());
          break;
        case 'advisories':
          await collect(category, () => this.advisoryItems());
          break;
        case 'transparency':
          await collect(category, () => this.transparencyItems());
          break;
      }
    }

    items.sort(
      (left, right) =>
        SEVERITY_ORDER[left.severity] - SEVERITY_ORDER[right.severity] ||
        CATEGORY_ORDER.indexOf(left.category) - CATEGORY_ORDER.indexOf(right.category) ||
        left.item_id.localeCompare(right.item_id),
    );
    categories.sort((left, right) => CATEGORY_ORDER.indexOf(left.category) - CATEGORY_ORDER.indexOf(right.category));

    return {
      evaluated_at: new Date().toISOString(),
      items,
      categories,
      totals: {
        critical: items.filter((item) => item.severity === 'critical').length,
        warning: items.filter((item) => item.severity === 'warning').length,
        info: items.filter((item) => item.severity === 'info').length,
        total: items.length,
        unavailable_categories: categories.filter((entry) => entry.status === 'unavailable').length,
      },
    };
  }

  private async trustRootItems(expiringWithinDays?: number): Promise<AttentionItem[]> {
    const posture = await this.registry.getTrustRootPosture(
      expiringWithinDays ? { expiring_within_days: expiringWithinDays } : undefined,
    );
    return posture.attention.map((entry) => {
      const severity: AttentionSeverity =
        entry.reason === 'revoked' || entry.reason === 'expired' ? 'critical' : 'warning';
      return {
        item_id: `trust_roots:${entry.reason}:${entry.key_ref}`,
        category: 'trust_roots' as const,
        severity,
        reason: entry.reason,
        subject: entry.key_ref,
        title: `Trust root ${entry.reason.replaceAll('_', ' ')}: ${entry.key_ref}`,
        detail: entry.detail,
        href: '/v1/public-keys/trust-root-posture',
      };
    });
  }

  private async recertificationItems(): Promise<AttentionItem[]> {
    const [queue, feedback] = await Promise.all([
      this.registry.getRecertificationQueue({ limit: 200 }),
      this.registry.listUsageFeedbackAttention(),
    ]);
    return [
      ...queue.items.map((item) => ({
        item_id: `recertification:${item.recertification_state}:${item.publication_urn}`,
        category: 'recertification' as const,
        severity: item.recertification_state === 'due' ? ('warning' as const) : ('info' as const),
        reason: `recertification_${item.recertification_state}`,
        subject: item.publication_urn,
        title: `Recertification ${item.recertification_state}: ${item.logical_key}@v${item.version}`,
        detail:
          item.reasons.length > 0
            ? item.reasons.join('; ')
            : `Freshness ${item.freshness.freshness}; certification ${item.recertification_state}.`,
        href: '/v1/recertification/queue',
      })),
      ...feedback.map((item) => ({
        item_id: `recertification:reliability_review_recommended:${item.publication_urn}`,
        category: 'recertification' as const,
        severity: 'warning' as const,
        reason: 'reliability_review_recommended',
        subject: item.publication_urn,
        title: `Reliability review recommended: ${item.logical_key}`,
        detail: `${item.distinct_adverse_reporters_30d} distinct reporters submitted recent failure/blocked outcomes; last adverse report ${item.last_adverse_at}. Advisory only — trust score and queue membership are unchanged.`,
        href: `/v1/usage-feedback?publication_urn=${encodeURIComponent(item.publication_urn)}&window_days=30`,
      })),
    ];
  }

  private async reviewItems(): Promise<AttentionItem[]> {
    const { pending } = await this.registry.listPendingReviews();
    return pending.map((item) => ({
      item_id: `reviews:pending:${item.publication_urn}`,
      category: 'reviews' as const,
      severity: 'warning' as const,
      reason: 'review_pending',
      subject: item.publication_urn,
      title: `Human review pending: ${item.logical_key}`,
      detail: `Lifecycle ${item.lifecycle_status}, review status ${item.review_status}${item.policy_version ? ` under ${item.policy_version}` : ''}.`,
      href: '/v1/reviews/pending',
    }));
  }

  private async advisoryItems(): Promise<AttentionItem[]> {
    const { advisories } = await this.registry.listAdvisories({ limit: 200 });
    const items: AttentionItem[] = [];
    for (const advisory of advisories) {
      // Report-mode advisories with live matches need a human decision;
      // enforce-mode advisories already acted (auto-revocation) and are
      // surfaced as informational evidence.
      const reported = advisory.matches.filter((match) => match.outcome === 'reported');
      const needsDecision = advisory.mode === 'report' && reported.length > 0;
      const severity: AttentionSeverity = needsDecision
        ? advisory.severity === 'critical' || advisory.severity === 'high'
          ? 'critical'
          : 'warning'
        : 'info';
      items.push({
        item_id: `advisories:${needsDecision ? 'action_required' : 'recorded'}:${advisory.advisory_id}`,
        category: 'advisories',
        severity,
        reason: needsDecision ? 'advisory_action_required' : 'advisory_recorded',
        subject: advisory.advisory_id,
        title: `Advisory ${advisory.advisory_id} (${advisory.severity}, ${advisory.mode})`,
        detail: needsDecision
          ? `${advisory.summary} — ${reported.length} affected publication(s) await a revocation decision.`
          : `${advisory.summary} — ${advisory.matches.length} match(es), mode ${advisory.mode}.`,
        href: `/v1/advisories/${encodeURIComponent(advisory.advisory_id)}`,
        occurred_at: advisory.ingested_at,
      });
    }
    return items;
  }

  private async transparencyItems(): Promise<AttentionItem[]> {
    const { transparency_logs: logs } = await this.registry.listTransparencyLogs({ limit: 200 });
    const items: AttentionItem[] = [];
    for (const log of logs) {
      const verification = await this.registry.getTransparencyLogVerification({ log_id: log.log_id });
      if (!verification) continue;
      if (verification.verification_status !== 'verified') {
        items.push({
          item_id: `transparency:${verification.verification_status}:${log.log_id}`,
          category: 'transparency',
          severity: 'critical',
          reason: verification.verification_status,
          subject: log.log_id,
          title: `Transparency log ${log.log_id}: ${verification.verification_status.replaceAll('_', ' ')}`,
          detail: `Checkpoint verification did not pass (quorum required ${verification.witness_quorum_required}, met: ${verification.witness_quorum_met}).`,
          href: `/v1/transparency-logs/${encodeURIComponent(log.log_id)}/verification`,
        });
      }
      for (const disagreement of verification.disagreements) {
        items.push({
          item_id: `transparency:disagreement:${disagreement.disagreement_id}`,
          category: 'transparency',
          severity: 'critical',
          reason: `disagreement_${disagreement.kind}`,
          subject: log.log_id,
          title: `Witness disagreement on ${log.log_id}: ${disagreement.kind.replaceAll('_', ' ')}`,
          detail: disagreement.reason,
          href: `/v1/transparency-logs/${encodeURIComponent(log.log_id)}/timeline`,
          ...(disagreement.occurred_at ? { occurred_at: disagreement.occurred_at } : {}),
        });
      }
    }
    return items;
  }
}

function summarize(
  category: AttentionCategory,
  status: 'ok' | 'unavailable',
  items: AttentionItem[],
): AttentionCategorySummary {
  return {
    category,
    status,
    critical: items.filter((item) => item.severity === 'critical').length,
    warning: items.filter((item) => item.severity === 'warning').length,
    info: items.filter((item) => item.severity === 'info').length,
    total: items.length,
  };
}