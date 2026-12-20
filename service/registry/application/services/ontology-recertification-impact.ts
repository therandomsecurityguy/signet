import { RegistryCoreError } from '../errors/registry-core-error.js';
import type {
  OntologyImpactLifecycleScope,
  OntologyRecertificationImpactCounts,
  OntologyRecertificationImpactCurrent,
  OntologyRecertificationImpactDriftRef,
  OntologyRecertificationImpactDriftReport,
  OntologyRecertificationImpactItem,
  OntologyRecertificationImpactQuery,
  RegistryOntologyCurrentStatus,
  RegistryOntologyRecertificationImpact,
} from '../ports/registry-service.js';
import type { GraphStore } from '../../domain/signet/db/graph/freeform/registry/graph-store.js';
import { canonicalJsonString } from './canonical-json.js';
import {
  buildOntologyDriftReport,
  type OntologyDriftPackageSnapshot,
} from './ontology-drift.js';

const DEFAULT_LIMIT = 25;
const MAX_LIMIT = 200;
const MAX_IMPACT_CANDIDATES = 500;
const MAX_DISTINCT_ONTOLOGY_VERSIONS = 100;
const MAX_DRIFT_REPORT_BYTES = 1_048_576;

type CertificationEvidence = {
  artifact_urn: string;
  artifact_sha256: string;
  logical_key: string;
  version: number;
  lifecycle_status: 'certified' | 'deprecated';
  ontology_version: string;
  ontology_package_artifact_urn: string;
  ontology_package_sha256: string;
  ontology_canonical_rdf_sha256: string;
  certified_at: string | null;
  certification_expires_at: string | null;
  certification_policy_version: string;
  version_ontology_version: string | null;
  binding_source: 'exact_certification_snapshot';
};

type Candidate = {
  node: { urn: string; properties: Record<string, unknown> };
  entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
  logical_key: string;
  version: number;
  lifecycle_status: 'certified' | 'deprecated';
  certified_at: string | null;
  certification_expires_at: string | null;
  version_ontology_version: string | null;
  certification_ontology_version: string;
  bound_ontology_version: string;
  certification_policy_version: string | null;
  evidence: CertificationEvidence;
};

type OntologyRecertificationImpactDependencies = {
  graph: GraphStore;
  getCurrent(kind: 'registry_shape' | 'skill_area'): Promise<RegistryOntologyCurrentStatus>;
  resolvePackage(ontology_version: string): Promise<OntologyDriftPackageSnapshot>;
  loadCertificationEvidence(
    publication_urn: string,
    certification_ontology_version: string,
    lifecycle: OntologyImpactLifecycleScope,
  ): Promise<CertificationEvidence | null>;
};

export class OntologyRecertificationImpact {
  constructor(private readonly deps: OntologyRecertificationImpactDependencies) {}

  async get(input: OntologyRecertificationImpactQuery): Promise<RegistryOntologyRecertificationImpact> {
    const ontologyKind = input.ontology_kind;
    const current = await this.deps.getCurrent(ontologyKind);
    const lifecycle = input.lifecycle ?? 'certified';
    const counts = emptyCounts();
    const limit = normalizeLimit(input.limit);
    const offset = normalizeOffset(input.offset);
    const posture = currentPosture(current, ontologyKind);
    const notEvaluated = (
      reason?: string,
      invalidCurrent = false,
      latest: RegistryOntologyCurrentStatus = current,
    ): RegistryOntologyRecertificationImpact => ({
      advisory: true,
      read_only: true,
      automatic_recertification: false,
      evaluated: false,
      ontology_kind: ontologyKind,
      lifecycle,
      base_ontology_version: input.base_ontology_version ?? null,
      current: invalidCurrent
        ? {
            ontology_kind: ontologyKind,
            status: 'invalid',
            declaration_sha256: null,
            ontology_package: null,
            ...(reason ? { reason } : {}),
          }
        : {
            ...currentPosture(latest, ontologyKind),
            ...(reason ? { reason } : {}),
          },
      counts: emptyCounts(),
      items: [],
      drift_reports: [],
      total: 0,
      limit,
      offset,
    });

    if (current.status === 'undeclared' || current.status === 'cleared' || current.status === 'invalid') {
      return notEvaluated(current.reason, current.status === 'invalid');
    }
    const declarationSha = current.current_declaration?.declaration_sha256;
    if (!declarationSha || !current.current_ontology) {
      return notEvaluated('Current ontology declaration has no verified target.', true);
    }

    const currentOntologyVersion = current.current_ontology.ontology_version;
    let target: OntologyDriftPackageSnapshot;
    try {
      target = await this.deps.resolvePackage(currentOntologyVersion);
      if (
        target.package.ontology_kind !== ontologyKind ||
        canonicalJsonString(target.package) !== canonicalJsonString(current.current_ontology)
      ) {
        return notEvaluated('Current ontology target no longer matches the declaration.', true);
      }
    } catch {
      return notEvaluated('Current ontology target is unreadable.', true);
    }

    const impactCandidates: Array<{
      node: { urn: string; properties: Record<string, unknown> };
      entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
      certificationOntologyVersion: string;
    }> = [];
    const boundOntologyVersions = new Set<string>();
    const entityTypes: Array<'SKILL_VERSION' | 'AGENT_VERSION'> = [];
    if (input.entity_type !== 'agent') entityTypes.push('SKILL_VERSION');
    if (input.entity_type !== 'skill') entityTypes.push('AGENT_VERSION');
    for (const entityType of entityTypes) {
      for (const node of await this.deps.graph.listNodesByType(entityType)) {
        counts.scanned_count += 1;
        const nodeLifecycle = node.properties['lifecycle_status'];
        if (!isImpactLifecycle(nodeLifecycle) || !lifecycleIncludes(lifecycle, nodeLifecycle)) {
          counts.skipped_count += 1;
          continue;
        }
        const certificationOntologyVersion = stringOrUndefined(
          node.properties['certification_ontology_version'],
        );
        if (!certificationOntologyVersion) {
          counts.unbound_count += 1;
          continue;
        }
        if (
          input.base_ontology_version !== undefined &&
          certificationOntologyVersion !== input.base_ontology_version
        ) {
          counts.skipped_count += 1;
          continue;
        }
        if (
          impactCandidates.length >= MAX_IMPACT_CANDIDATES ||
          (!boundOntologyVersions.has(certificationOntologyVersion) &&
            boundOntologyVersions.size >= MAX_DISTINCT_ONTOLOGY_VERSIONS)
        ) {
          throwImpactTooLarge();
        }
        impactCandidates.push({
          node,
          entity_type: entityType,
          certificationOntologyVersion,
        });
        boundOntologyVersions.add(certificationOntologyVersion);
      }
    }

    const candidates: Candidate[] = [];
    for (const candidate of impactCandidates) {
      let evidence: CertificationEvidence | null;
      try {
        evidence = await this.deps.loadCertificationEvidence(
          candidate.node.urn,
          candidate.certificationOntologyVersion,
          lifecycle,
        );
      } catch {
        evidence = null;
      }
      if (!evidence) {
        counts.evidence_invalid_count += 1;
        continue;
      }
      candidates.push({
        node: candidate.node,
        entity_type: candidate.entity_type,
        logical_key: evidence.logical_key,
        version: evidence.version,
        lifecycle_status: evidence.lifecycle_status,
        certified_at: evidence.certified_at,
        certification_expires_at: evidence.certification_expires_at,
        version_ontology_version: evidence.version_ontology_version,
        certification_ontology_version: evidence.ontology_version,
        bound_ontology_version: evidence.ontology_version,
        certification_policy_version: evidence.certification_policy_version,
        evidence,
      });
    }

    const byOntologyVersion = new Map<string, Candidate[]>();
    for (const candidate of candidates) {
      const group = byOntologyVersion.get(candidate.bound_ontology_version) ?? [];
      group.push(candidate);
      byOntologyVersion.set(candidate.bound_ontology_version, group);
    }

    const items: OntologyRecertificationImpactItem[] = [];
    const driftReports = new Map<string, OntologyRecertificationImpactDriftReport>();
    let driftReportBytes = 0;
    for (const [ontologyVersion, group] of [...byOntologyVersion.entries()].sort(([left], [right]) =>
      compareText(left, right),
    )) {
      let base: OntologyDriftPackageSnapshot;
      try {
        base = ontologyVersion === currentOntologyVersion
          ? target
          : await this.deps.resolvePackage(ontologyVersion);
      } catch {
        counts.unreadable_count += group.length;
        items.push(...group.map((candidate) => impactItem(candidate, {
          assessment: 'ontology_unreadable',
          reasons: ['bound_ontology_unreadable'],
          drift_ref: null,
          reason: 'Bound ontology package evidence is missing or invalid.',
        })));
        continue;
      }
      if (base.package.ontology_kind !== ontologyKind) {
        counts.evidence_mismatch_count += group.length;
        items.push(...group.map((candidate) => impactItem(candidate, {
          assessment: 'evidence_mismatch',
          reasons: ['ontology_evidence_kind_mismatch'],
          drift_ref: null,
          reason: `Certification evidence is bound to an ontology kind outside ${ontologyKind} impact scope.`,
        })));
        continue;
      }
      const mismatched = group.filter((candidate) =>
        candidate.evidence.ontology_package_artifact_urn !== base.package.artifact_urn ||
        candidate.evidence.ontology_package_sha256 !== base.package.sha256 ||
        candidate.evidence.ontology_canonical_rdf_sha256 !== base.package.canonical_rdf_sha256,
      );
      counts.evidence_mismatch_count += mismatched.length;
      items.push(...mismatched.map((candidate) => impactItem(candidate, {
        assessment: 'evidence_mismatch',
        reasons: ['ontology_evidence_package_mismatch'],
        drift_ref: null,
        reason: 'Certification evidence fingerprints do not match the resolved ontology package.',
      })));
      const matched = group.filter((candidate) => !mismatched.includes(candidate));
      if (matched.length === 0) continue;
      const drift = buildOntologyDriftReport(base, target, {
        target_source: 'current',
        current_declaration_sha256: declarationSha,
      });
      if (!drift.drift_detected) {
        counts.aligned_count += matched.length;
        continue;
      }
      if (!driftReports.has(ontologyVersion)) {
        driftReportBytes += Buffer.byteLength(canonicalJsonString(drift), 'utf8');
        if (driftReportBytes > MAX_DRIFT_REPORT_BYTES) throwImpactTooLarge();
        driftReports.set(ontologyVersion, { bound_ontology_version: ontologyVersion, report: drift });
      }
      counts.impacted_count += matched.length;
      items.push(...matched.map((candidate) => impactItem(candidate, {
        assessment: 'drift_detected',
        reasons: ['operator_current_ontology_differs'],
        drift_ref: {
          bound_ontology_version: ontologyVersion,
          changes_sha256: drift.changes_sha256,
        },
      })));
    }

    const latest = await this.deps.getCurrent(ontologyKind);
    if (
      latest.status !== current.status ||
      latest.current_declaration?.declaration_sha256 !== declarationSha ||
      canonicalJsonString(latest.current_ontology) !== canonicalJsonString(current.current_ontology)
    ) {
      return notEvaluated(
        'Current ontology declaration changed during impact evaluation.',
        false,
        latest,
      );
    }

    items.sort((left, right) => {
      const leftDate = timestampMillis(left.certified_at);
      const rightDate = timestampMillis(right.certified_at);
      return (leftDate < rightDate ? -1 : leftDate > rightDate ? 1 : 0) ||
        compareText(left.publication_urn, right.publication_urn);
    });
    const page = items.slice(offset, offset + limit);
    const referencedVersions = new Set(
      page.flatMap((item) => item.drift_ref ? [item.drift_ref.bound_ontology_version] : []),
    );
    return {
      advisory: true,
      read_only: true,
      automatic_recertification: false,
      evaluated: true,
      ontology_kind: ontologyKind,
      lifecycle,
      base_ontology_version: input.base_ontology_version ?? null,
      current: posture,
      counts,
      items: page,
      drift_reports: [...driftReports.values()].filter((entry) =>
        referencedVersions.has(entry.bound_ontology_version),
      ),
      total: items.length,
      limit,
      offset,
    };
  }
}

function throwImpactTooLarge(): never {
  throw new RegistryCoreError(
    'ONTOLOGY_RECERTIFICATION_IMPACT_TOO_LARGE',
    'Ontology recertification impact scope is too large; narrow lifecycle, entity_type, or base_ontology_version.',
  );
}

function impactItem(
  candidate: Candidate,
  result: {
    assessment: OntologyRecertificationImpactItem['assessment'];
    reasons: string[];
    drift_ref: OntologyRecertificationImpactDriftRef | null;
    reason?: string;
  },
): OntologyRecertificationImpactItem {
  return {
    publication_urn: candidate.node.urn,
    entity_type: candidate.entity_type,
    logical_key: candidate.logical_key,
    version: candidate.version,
    lifecycle_status: candidate.lifecycle_status,
    certified_at: candidate.certified_at,
    certification_expires_at: candidate.certification_expires_at,
    version_ontology_version: candidate.version_ontology_version,
    certification_ontology_version: candidate.certification_ontology_version,
    bound_ontology_version: candidate.bound_ontology_version,
    certification_policy_version: candidate.certification_policy_version,
    certification_evidence_artifact_urn: candidate.evidence.artifact_urn,
    certification_evidence_sha256: candidate.evidence.artifact_sha256,
    binding_source: candidate.evidence.binding_source,
    ...result,
  };
}

function currentPosture(
  status: RegistryOntologyCurrentStatus,
  ontologyKind: 'registry_shape' | 'skill_area',
): OntologyRecertificationImpactCurrent {
  return {
    ontology_kind: ontologyKind,
    status: status.status,
    declaration_sha256: status.current_declaration?.declaration_sha256 ?? null,
    ontology_package: status.current_ontology,
    ...(status.reason ? { reason: status.reason } : {}),
  };
}

function emptyCounts(): OntologyRecertificationImpactCounts {
  return {
    scanned_count: 0,
    skipped_count: 0,
    unbound_count: 0,
    evidence_invalid_count: 0,
    evidence_mismatch_count: 0,
    aligned_count: 0,
    impacted_count: 0,
    unreadable_count: 0,
  };
}

function stringOrUndefined(value: unknown): string | undefined {
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

function normalizeLimit(value: number | undefined): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) return DEFAULT_LIMIT;
  return Math.min(Math.max(Math.trunc(value), 1), MAX_LIMIT);
}

function normalizeOffset(value: number | undefined): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) return 0;
  return Math.max(0, Math.trunc(value));
}

function timestampMillis(value: string | null): number {
  if (!value) return Number.NEGATIVE_INFINITY;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : Number.NEGATIVE_INFINITY;
}

function isImpactLifecycle(value: unknown): value is 'certified' | 'deprecated' {
  return value === 'certified' || value === 'deprecated';
}

function lifecycleIncludes(
  scope: OntologyImpactLifecycleScope,
  lifecycle: 'certified' | 'deprecated',
): boolean {
  return scope === 'all' || scope === lifecycle;
}

function compareText(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}
