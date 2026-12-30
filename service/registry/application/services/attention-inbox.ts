import type {
  PublishedOntologyImpactItem,
  RegistryOntologyCurrentStatus,
  RegistryService,
} from '../ports/registry-service.js';

export type AttentionCategory =
  | 'trust_roots'
  | 'recertification'
  | 'ontology'
  | 'reviews'
  | 'advisories'
  | 'transparency';

export type AttentionSeverity = 'critical' | 'warning' | 'info';

export interface AttentionItem {
  item_id: string;
  category: AttentionCategory;
  severity: AttentionSeverity;
  reason: string;
  subject: string;
  title: string;
  detail: string;
  href: string;
  occurred_at?: string;
}

export interface AttentionCategorySummary {
  category: AttentionCategory;
  status: 'ok' | 'unavailable';
  critical: number;
  warning: number;
  info: number;
  total: number;
  error?: string;
}

export interface AttentionInput {
  category?: AttentionCategory;
  severity?: AttentionSeverity;
  expiring_within_days?: number;
}

export interface AttentionOutput {
  evaluated_at: string;
  items: AttentionItem[];
  categories: AttentionCategorySummary[];
  totals: {
    critical: number;
    warning: number;
    info: number;
    total: number;
    unavailable_categories: number;
  };
}

const CATEGORY_ORDER: AttentionCategory[] = [
  'trust_roots',
  'recertification',
  'ontology',
  'reviews',
  'advisories',
  'transparency',
];

const SEVERITY_ORDER: Record<AttentionSeverity, number> = { critical: 0, warning: 1, info: 2 };

const ONTOLOGY_IMPACT_KINDS = ['skill_area', 'registry_shape'] as const;

function publishedValidationImpactHref(
  item: PublishedOntologyImpactItem,
  ontologyKind: 'skill_area' | 'registry_shape',
): string {
  const query = new URLSearchParams({
    ontology_kind: ontologyKind,
    publication_urn: item.publication_urn,
    validation_report_artifact_urn: item.validation_evidence_artifact_urn,
  });
  return `/v1/recertification/published-ontology-impact?${query.toString()}`;
}

function publishedValidationImpactSearchHref(
  ontologyKind: 'skill_area' | 'registry_shape',
): string {
  const query = new URLSearchParams({ ontology_kind: ontologyKind });
  return `/v1/recertification/published-ontology-impact?${query.toString()}`;
}

/**
 * Read-only operator attention inbox. Aggregates the registry's existing
 * attention surfaces into one deterministic, severity-ordered list. Every
 * source is read fail-soft: a failing category is reported as `unavailable`
 * and never fails the whole request. Nothing is written; items always point
 * at the canonical surface that produced them.
 */
export type AttentionInboxOptions = {
  /** Deployment opt-in for policy-controlled automatic recertification. */
  auto_recertify_enabled?: boolean;
};

export class AttentionInboxService {
  constructor(
    private readonly registry: RegistryService,
    private readonly options: AttentionInboxOptions = {},
  ) {}

  async execute(input?: AttentionInput): Promise<AttentionOutput> {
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
        case 'ontology':
          await collect(category, () => this.ontologyItems());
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
    const autoRecertifyItems = await this.autoRecertifyItems();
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
      ...autoRecertifyItems,
    ];
  }

  private async autoRecertifyItems(): Promise<AttentionItem[]> {
    if (!this.options.auto_recertify_enabled) return [];
    const items: AttentionItem[] = [];
    try {
      const { policy_packages: policies } = await this.registry.listPolicyPackages();
      const unreadable = policies.filter((pkg) => pkg.gates === null);
      if (unreadable.length > 0) {
        items.push({
          item_id: 'recertification:auto_recertify_policy_unreadable',
          category: 'recertification',
          severity: 'warning',
          reason: 'auto_recertify_policy_unreadable',
          subject: unreadable
            .map((pkg) => pkg.policy_version)
            .sort()
            .join(','),
          title: 'Auto-recertify policy metadata unreadable',
          detail: `${unreadable.length} policy package(s) have unreadable or digest-unverified envelopes; versions bound to them are never auto-renewed until repaired.`,
          href: '/v1/policy-packages',
        });
      }
      const autoRenewPolicies = policies.filter(
        (pkg) =>
          pkg.gates !== null && pkg.recertification_renewal?.auto_renew === true,
      );
      if (autoRenewPolicies.length === 0) {
        items.push({
          item_id: 'recertification:auto_recertify_misconfigured',
          category: 'recertification',
          severity: 'warning',
          reason: 'auto_recertify_misconfigured',
          subject: 'auto_recertify',
          title: 'Automatic recertification enabled without an auto-renew policy',
          detail:
            'REVALIDATION_AUTO_RECERTIFY is enabled, but no verified policy package declares recertification_renewal.auto_renew=true; scheduled auto-recertify jobs complete with zero candidates until a policy opts in.',
          href: '/v1/policy-packages',
        });
      }
    } catch (err) {
      items.push({
        item_id: 'recertification:auto_recertify_readiness_unavailable',
        category: 'recertification',
        severity: 'warning',
        reason: 'auto_recertify_readiness_unavailable',
        subject: 'auto_recertify',
        title: 'Auto-recertify readiness unavailable',
        detail: `Policy packages could not be read for auto-recertify readiness (${
          err instanceof Error ? err.message : 'source unavailable'
        }).`,
        href: '/v1/policy-packages',
      });
    }
    try {
      const { jobs } = await this.registry.listRevalidationJobs({ limit: 200 });
      const autoJobs = jobs
        .filter((job) => job.properties['origin'] === 'auto_recertify')
        .sort((left, right) => {
          const leftCreated = String(left.properties['created_at'] ?? '');
          const rightCreated = String(right.properties['created_at'] ?? '');
          return leftCreated < rightCreated
            ? 1
            : leftCreated > rightCreated
              ? -1
              : left.urn.localeCompare(right.urn);
        });
      const latest = autoJobs[0];
      if (latest && latest.properties['status'] === 'completed') {
        const jobId = String(latest.properties['job_id'] ?? latest.urn);
        const failed =
          typeof latest.properties['failed_count'] === 'number'
            ? (latest.properties['failed_count'] as number)
            : 0;
        const candidateCount =
          typeof latest.properties['candidate_count'] === 'number'
            ? (latest.properties['candidate_count'] as number)
            : 0;
        const limit =
          typeof latest.properties['limit'] === 'number'
            ? (latest.properties['limit'] as number)
            : 0;
        if (failed > 0) {
          items.push({
            item_id: `recertification:auto_recertify_failures:${jobId}`,
            category: 'recertification',
            severity: 'warning',
            reason: 'auto_recertify_failures_accumulated',
            subject: jobId,
            title: 'Automatic recertification job recorded failures',
            detail: `Latest auto-recertify job ${jobId} completed with ${failed} failed candidate(s) (${String(
              latest.properties['passed_count'] ?? 0,
            )} passed, ${String(latest.properties['skipped_count'] ?? 0)} skipped). Failed candidates keep their prior lifecycle state.`,
            href: `/v1/revalidation-jobs/${encodeURIComponent(jobId)}`,
            ...(typeof latest.properties['executed_at'] === 'string'
              ? { occurred_at: latest.properties['executed_at'] as string }
              : {}),
          });
        }
        if (limit > 0 && candidateCount >= limit) {
          items.push({
            item_id: `recertification:auto_recertify_budget:${jobId}`,
            category: 'recertification',
            severity: 'warning',
            reason: 'auto_recertify_budget_reached',
            subject: jobId,
            title: 'Automatic recertification hit its per-run budget',
            detail: `Latest auto-recertify job ${jobId} processed ${candidateCount} candidate(s), reaching its limit ${limit}; remaining eligible versions wait for the next window.`,
            href: `/v1/revalidation-jobs/${encodeURIComponent(jobId)}`,
            ...(typeof latest.properties['executed_at'] === 'string'
              ? { occurred_at: latest.properties['executed_at'] as string }
              : {}),
          });
        }
      }
    } catch (err) {
      items.push({
        item_id: 'recertification:auto_recertify_jobs_unavailable',
        category: 'recertification',
        severity: 'warning',
        reason: 'auto_recertify_jobs_unavailable',
        subject: 'auto_recertify',
        title: 'Auto-recertify job history unavailable',
        detail: `Revalidation jobs could not be read for auto-recertify readiness (${
          err instanceof Error ? err.message : 'source unavailable'
        }).`,
        href: '/v1/revalidation-jobs',
      });
    }
    return items;
  }

  private async ontologyItems(): Promise<AttentionItem[]> {
    const { ontology_current: currentDeclarations } =
      await this.registry.listOntologyCurrentDeclarations();
    const items: AttentionItem[] = [];

    for (const status of currentDeclarations) {
      const kind = status.ontology_kind;
      if (status.status === 'invalid') {
        items.push({
          item_id: `ontology:current_invalid:${kind}`,
          category: 'ontology',
          severity: 'critical',
          reason: 'ontology_current_invalid',
          subject: kind,
          title: `Operator-current ontology invalid: ${kind}`,
          detail: `Operator-current evidence for ${kind} failed closed${
            status.reason ? ` (${status.reason})` : ''
          }; drift and impact reads fail closed until repaired.`,
          href: '/v1/ontology-current',
        });
      } else if (
        kind === 'skill_area' &&
        (status.status === 'undeclared' || status.status === 'cleared')
      ) {
        items.push({
          item_id: `ontology:current_${status.status}:skill_area`,
          category: 'ontology',
          severity: 'warning',
          reason: `ontology_current_${status.status}`,
          subject: 'skill_area',
          title: `Operator-current skill-area ontology ${status.status}`,
          detail: `Operator-current skill_area ontology is ${status.status}; skill_area impact reads fail closed until an operator declares a current skill_area ontology.`,
          href: '/v1/ontology-current',
        });
      }
    }

    const declaredKinds = ONTOLOGY_IMPACT_KINDS.filter(
      (kind) =>
        currentDeclarations.find((entry) => entry.ontology_kind === kind)?.status === 'declared',
    );
    const declaredImpacts: Array<{
      kind: 'skill_area' | 'registry_shape';
      status: RegistryOntologyCurrentStatus;
      impact: Awaited<ReturnType<RegistryService['getOntologyRecertificationImpact']>>;
    }> = [];
    const unavailableImpacts: Array<{ kind: 'skill_area' | 'registry_shape'; error: string }> = [];
    let impactUnreadableEvidenceReported = false;
    for (const ontologyKind of declaredKinds) {
      const status = currentDeclarations.find((entry) => entry.ontology_kind === ontologyKind);
      if (!status) continue;
      const otherKind = ontologyKind === 'skill_area' ? 'registry_shape' : 'skill_area';
      const otherKindDeclared = declaredKinds.includes(otherKind);
      try {
        // Filter cross-kind/unreadable evidence inside the core scan BEFORE
        // pagination and totals: legal evidence bound to the other declared
        // kind must not consume the page or trigger a false truncation, and
        // unreadable rows are emitted once by the first successful scan.
        const impact = await this.registry.getOntologyRecertificationImpact({
          ontology_kind: ontologyKind,
          lifecycle: 'certified',
          limit: 200,
          ...(otherKindDeclared ? { other_kind_evidence: 'omit' as const } : {}),
          ...(impactUnreadableEvidenceReported ? { unreadable_evidence: 'omit' as const } : {}),
        });
        if (impact.evaluated) impactUnreadableEvidenceReported = true;
        declaredImpacts.push({ kind: ontologyKind, status, impact });
      } catch (err) {
        unavailableImpacts.push({
          kind: ontologyKind,
          error: err instanceof Error ? err.message : 'source unavailable',
        });
      }
    }
    // Preserve the documented category-level fail-soft posture when every
    // declared-kind impact read fails; with one successful kind, keep its
    // items and surface a kind-scoped warning for the failed read instead of
    // discarding the whole ontology category.
    if (declaredKinds.length > 0 && declaredImpacts.length === 0) {
      throw new Error(unavailableImpacts[0]?.error ?? 'source unavailable');
    }
    for (const unavailable of unavailableImpacts) {
      items.push({
        item_id: `ontology:impact_unavailable:${unavailable.kind}`,
        category: 'ontology',
        severity: 'warning',
        reason: 'ontology_impact_unavailable',
        subject: unavailable.kind,
        title: 'Ontology impact unavailable',
        detail: `Ontology recertification impact for ${unavailable.kind} could not be read (${unavailable.error}); other ontology items remain available.`,
        href: `/v1/recertification/ontology-impact?ontology_kind=${unavailable.kind}`,
      });
    }
    for (const { kind, status, impact } of declaredImpacts) {
      const impactHref = `/v1/recertification/ontology-impact?ontology_kind=${kind}`;
      if (impact.evaluated) {
        const currentOntologyVersion = impact.current?.ontology_package?.ontology_version;
        for (const item of impact.items) {
          const reasonText =
            item.reasons.length > 0
              ? item.reasons.join('; ')
              : item.assessment.replaceAll('_', ' ');
          const detailParts = [
            `Lifecycle ${item.lifecycle_status}`,
            `bound ontology ${item.bound_ontology_version}`,
            ...(currentOntologyVersion ? [`current ontology ${currentOntologyVersion}`] : []),
            `reasons: ${reasonText}`,
            ...(item.reason ? [`detail: ${item.reason}`] : []),
          ];
          const assessmentTitle: Record<typeof item.assessment, string> = {
            drift_detected: 'Ontology drift detected',
            ontology_unreadable: 'Bound ontology unreadable',
            evidence_mismatch: 'Ontology evidence mismatch',
          };
          items.push({
            item_id: `ontology:impact:${item.assessment}:${item.publication_urn}`,
            category: 'ontology',
            severity: item.assessment === 'evidence_mismatch' ? 'critical' : 'warning',
            reason: `ontology_impact_${item.assessment}`,
            subject: item.publication_urn,
            title: `${assessmentTitle[item.assessment]}: ${item.logical_key}@v${item.version}`,
            detail: `${detailParts.join('; ')}.`,
            href: impactHref,
            ...(item.certified_at ? { occurred_at: item.certified_at } : {}),
          });
        }
        if (impact.total > impact.items.length) {
          items.push({
            item_id: `ontology:impact_truncated:${kind}`,
            category: 'ontology',
            severity: 'info',
            reason: 'ontology_impact_truncated',
            subject: kind,
            title: 'Ontology impact queue truncated',
            detail: `${impact.total} affected certification-bearing versions; showing first ${impact.items.length} (limit 200); inspect the full impact queue`,
            href: impactHref,
          });
        }
      } else {
        const currentStatus = impact.current?.status ?? status.status;
        const currentReason = impact.current?.reason ?? status.reason;
        items.push({
          item_id: `ontology:impact_not_evaluated:${kind}`,
          category: 'ontology',
          severity: 'warning',
          reason: 'ontology_impact_not_evaluated',
          subject: kind,
          title: 'Ontology impact not evaluated',
          detail: `Ontology recertification impact was not evaluated because the operator-current ${kind} ontology is ${currentStatus}${
            currentReason ? ` (${currentReason})` : ''
          }; impact reads fail closed until a valid current ${kind} ontology declaration is available.`,
          href: impactHref,
        });
      }
    }

    let unreadableEvidenceReported = false;
    for (const ontologyKind of declaredKinds) {
      const otherKind = ontologyKind === 'skill_area' ? 'registry_shape' : 'skill_area';
      const otherKindDeclared = declaredKinds.includes(otherKind);
      const searchHref = publishedValidationImpactSearchHref(ontologyKind);
      try {
        // Filter cross-kind/unreadable evidence inside the core scan BEFORE
        // pagination and totals: when both kinds are declared, legal reports
        // bound to the other kind must never consume the page or trigger a
        // false truncation, and unreadable reports are emitted once by the
        // first successful scan.
        const published = await this.registry.getPublishedOntologyImpactAttention({
          ontology_kind: ontologyKind,
          limit: 200,
          ...(otherKindDeclared ? { other_kind_evidence: 'omit' as const } : {}),
          ...(unreadableEvidenceReported ? { unreadable_evidence: 'omit' as const } : {}),
        });
        if (published.evaluated) {
          unreadableEvidenceReported = true;
          const currentOntologyVersion = published.current.ontology_package?.ontology_version;
          const publishedTitles: Record<PublishedOntologyImpactItem['assessment'], string> = {
            drift_detected: 'Published validation drift detected',
            ontology_unreadable: 'Published validation ontology unreadable',
            evidence_mismatch: 'Published validation evidence mismatch',
          };
          for (const item of published.items) {
            const reasonText =
              item.reasons.length > 0
                ? item.reasons.join('; ')
                : item.assessment.replaceAll('_', ' ');
            const detailParts = [
              `Published validation report ${item.validation_evidence_artifact_urn}`,
              `bound ontology ${item.bound_ontology_version}`,
              ...(currentOntologyVersion ? [`current ontology ${currentOntologyVersion}`] : []),
              `reasons: ${reasonText}`,
              ...(item.reason ? [`detail: ${item.reason}`] : []),
              `validated at ${item.validated_at}`,
            ];
            items.push({
              item_id: `ontology:published_impact:${item.assessment}:${item.publication_urn}:${item.validation_evidence_artifact_urn}`,
              category: 'ontology',
              severity: item.assessment === 'evidence_mismatch' ? 'critical' : 'warning',
              reason: `ontology_published_impact_${item.assessment}`,
              subject: item.publication_urn,
              title: `${publishedTitles[item.assessment]}: ${item.logical_key}@v${item.version}`,
              detail: `${detailParts.join('; ')}.`,
              href: publishedValidationImpactHref(item, ontologyKind),
              occurred_at: item.validated_at,
            });
          }
          if (published.total > published.items.length) {
            items.push({
              item_id: `ontology:published_impact_truncated:${ontologyKind}`,
              category: 'ontology',
              severity: 'info',
              reason: 'ontology_published_impact_truncated',
              subject: ontologyKind,
              title: 'Published validation-report impact truncated',
              detail: `${published.total} affected published validation reports; showing first ${published.items.length} (limit ${published.limit}); inspect exact reports through the published validation-report impact endpoint`,
              href: searchHref,
            });
          }
        } else {
          const currentReason = published.current.reason;
          const extraReason =
            published.reason && published.reason !== currentReason ? published.reason : undefined;
          items.push({
            item_id: `ontology:published_impact_not_evaluated:${ontologyKind}`,
            category: 'ontology',
            severity: 'warning',
            reason: 'ontology_published_impact_not_evaluated',
            subject: ontologyKind,
            title: 'Published validation-report impact not evaluated',
            detail:
              published.current.status === 'declared'
                ? `The ${ontologyKind} published validation-report impact scan could not be evaluated against the operator-current ${ontologyKind} ontology${
                    extraReason
                      ? ` (${extraReason})`
                      : currentReason
                        ? ` (${currentReason})`
                        : ''
                  }; the ${ontologyKind} published-report impact scan will fail closed until a valid current ${ontologyKind} ontology declaration is consistent and available.`
                : `The ${ontologyKind} published validation-report impact scan was not evaluated because the operator-current ${ontologyKind} ontology is ${published.current.status}${
                    currentReason ? ` (${currentReason})` : ''
                  }${
                    extraReason ? `; ${extraReason}` : ''
                  }; the ${ontologyKind} published-report impact scan will fail closed until a valid current ${ontologyKind} ontology declaration is available.`,
            href: '/v1/ontology-current',
          });
        }
      } catch (err) {
        items.push({
          item_id: `ontology:published_impact_unavailable:${ontologyKind}`,
          category: 'ontology',
          severity: 'warning',
          reason: 'ontology_published_impact_unavailable',
          subject: ontologyKind,
          title: 'Published validation-report impact unavailable',
          detail: `The ${ontologyKind} published validation-report impact could not be read (${
            err instanceof Error ? err.message : 'source unavailable'
          }); other ontology items remain available.`,
          href: searchHref,
        });
      }
    }

    return items;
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
