import { RegistryCoreError } from '../errors/registry-core-error.js';
import type {
  OntologyRecertificationImpactDriftRef,
  OntologyRecertificationImpactCurrent,
  OntologyRecertificationImpactDriftReport,
  PublishedOntologyImpactItem,
  PublishedValidationEvidence,
  PublishedValidationEvidenceReadCache,
  PublishedValidationReportIdentity,
  RegistryOntologyCurrentStatus,
  RegistryPublishedOntologyImpact,
  RegistryPublishedOntologyImpactAttention,
  RegistryValidationReportSelection,
} from '../ports/registry-service.js';
import type { GraphStore } from '../../domain/signet/db/graph/freeform/registry/graph-store.js';
import { canonicalJsonString } from './canonical-json.js';
import {
  buildOntologyDriftReport,
  type OntologyDriftPackageSnapshot,
} from './ontology-drift.js';

const MAX_VERIFICATION_BYTES = 16_777_216;
const MAX_DRIFT_REPORT_BYTES = 1_048_576;
const MAX_ATTENTION_SCANNED_VERSIONS = 500;
const MAX_ATTENTION_CANDIDATE_REPORTS = 500;
const MAX_ATTENTION_DISTINCT_ONTOLOGY_VERSIONS = 100;
const DEFAULT_ATTENTION_LIMIT = 200;
const MAX_ATTENTION_LIMIT = 200;
const EVIDENCE_CHANGED_REASON = 'Published validation evidence changed during impact evaluation.';

type ObservedValidationReportIdentity = PublishedValidationReportIdentity & {
  report_artifact_resolves?: boolean;
};

type PublishedOntologyRecertificationImpactDependencies = {
  graph: GraphStore;
  getCurrent(kind: 'skill_area' | 'registry_shape'): Promise<RegistryOntologyCurrentStatus>;
  resolvePackage(ontology_version: string): Promise<OntologyDriftPackageSnapshot>;
  loadPublishedValidationEvidence(
    publication_urn: string,
    validation_report_artifact_urn: string,
    cache?: PublishedValidationEvidenceReadCache,
  ): Promise<PublishedValidationEvidence | null>;
  getPublishedValidationEvidenceIdentity(
    publication_urn: string,
    validation_report_artifact_urn: string,
  ): Promise<PublishedValidationReportIdentity | null>;
};

export class PublishedOntologyRecertificationImpact {
  constructor(private readonly deps: PublishedOntologyRecertificationImpactDependencies) {}

  async get(input: RegistryValidationReportSelection): Promise<RegistryPublishedOntologyImpact> {
    const ontologyKind = input.ontology_kind ?? 'skill_area';
    const explicitTargetVersion = input.target_ontology_version;
    const targetSource: 'current' | 'explicit' = explicitTargetVersion ? 'explicit' : 'current';
    const current = await this.deps.getCurrent(ontologyKind);
    const notEvaluated = (
      reason?: string,
      invalidCurrent = false,
      latest: RegistryOntologyCurrentStatus = current,
    ): RegistryPublishedOntologyImpact => ({
      advisory: true,
      read_only: true,
      automatic_recertification: false,
      automatic_certification: false,
      assessment_scope: 'published_validation_report',
      evidence_kind: 'validation_report',
      evaluated: false,
      ontology_kind: ontologyKind,
      target_source: targetSource,
      target_ontology: null,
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
      item: null,
      drift_reports: [],
    });

    let currentOntologyVersion: string;
    let declarationSha: string | null;
    let target: OntologyDriftPackageSnapshot;
    if (explicitTargetVersion) {
      target = await this.deps.resolvePackage(explicitTargetVersion);
      if (target.package.ontology_kind !== ontologyKind) {
        throw new RegistryCoreError(
          'ONTOLOGY_DRIFT_INVALID',
          `Explicit target ontology must be a ${ontologyKind} package.`,
        );
      }
      currentOntologyVersion = target.package.ontology_version;
      declarationSha = null;
    } else {
      if (current.status === 'undeclared' || current.status === 'cleared' || current.status === 'invalid') {
        return notEvaluated(current.reason, current.status === 'invalid');
      }
      const declaration = current.current_declaration?.declaration_sha256;
      if (!declaration || !current.current_ontology) {
        return notEvaluated('Current ontology declaration has no verified target.', true);
      }
      declarationSha = declaration;
      currentOntologyVersion = current.current_ontology.ontology_version;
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
    }

    // The report is an explicit operator selection, never inferred from a
    // version mirror, artifact ordering, or the set of historical report edges.
    const versionNode = await this.deps.graph.getNode(input.publication_urn);
    if (
      !versionNode ||
      (versionNode.entity_type !== 'SKILL_VERSION' && versionNode.entity_type !== 'AGENT_VERSION')
    ) {
      throwEvidenceNotFound();
    }
    const versionEntityType: PublishedOntologyImpactItem['entity_type'] = versionNode.entity_type;
    const reportNode = await this.deps.graph.getNode(input.validation_report_artifact_urn);
    if (!reportNode) throwEvidenceNotFound();
    if (reportNode.entity_type !== 'ARTIFACT') throwEvidenceInvalid();

    let initialIdentity: ObservedValidationReportIdentity | null;
    try {
      initialIdentity = await this.deps.getPublishedValidationEvidenceIdentity(
        input.publication_urn,
        input.validation_report_artifact_urn,
      );
    } catch {
      throwEvidenceInvalid();
    }
    if (!initialIdentity) throwEvidenceInvalid();

    const cache: PublishedValidationEvidenceReadCache = {
      policyFormats: new Map(),
      verification_bytes: 0,
    };
    let evidence: PublishedValidationEvidence | null;
    try {
      evidence = await this.deps.loadPublishedValidationEvidence(
        input.publication_urn,
        input.validation_report_artifact_urn,
        cache,
      );
    } catch (error) {
      if (
        cache.verification_bytes > MAX_VERIFICATION_BYTES ||
        (error instanceof RegistryCoreError && error.code === 'PUBLISHED_ONTOLOGY_IMPACT_TOO_LARGE')
      ) {
        throwImpactTooLarge();
      }
      throwEvidenceInvalid();
    }
    if (cache.verification_bytes > MAX_VERIFICATION_BYTES) throwImpactTooLarge();
    if (!evidence) throwEvidenceInvalid();

    let item: PublishedOntologyImpactItem | null = null;
    let driftReports: OntologyRecertificationImpactDriftReport[] = [];
    let base: OntologyDriftPackageSnapshot | undefined;
    try {
      base = evidence.ontology_version === currentOntologyVersion
        ? target
        : await this.deps.resolvePackage(evidence.ontology_version);
    } catch {
      item = impactItem(input, versionEntityType, evidence, {
        assessment: 'ontology_unreadable',
        reasons: ['bound_ontology_unreadable'],
        drift_ref: null,
        reason: 'Bound ontology package evidence is missing or invalid.',
      });
    }
    if (item === null && base) {
      const resolvedBase = base;
      if (resolvedBase.package.ontology_kind !== ontologyKind) {
        item = impactItem(input, versionEntityType, evidence, {
          assessment: 'evidence_mismatch',
          reasons: ['ontology_evidence_kind_mismatch'],
          drift_ref: null,
          reason: `Validation evidence is bound to an ontology kind outside ${ontologyKind} impact scope.`,
        });
      } else if (
        evidence.ontology_package_artifact_urn !== resolvedBase.package.artifact_urn ||
        evidence.ontology_package_sha256 !== resolvedBase.package.sha256 ||
        evidence.ontology_canonical_rdf_sha256 !== resolvedBase.package.canonical_rdf_sha256
      ) {
        item = impactItem(input, versionEntityType, evidence, {
          assessment: 'evidence_mismatch',
          reasons: ['ontology_evidence_package_mismatch'],
          drift_ref: null,
          reason: 'Validation evidence fingerprints do not match the resolved ontology package.',
        });
      } else {
        const drift = buildOntologyDriftReport(resolvedBase, target, {
          target_source: targetSource,
          current_declaration_sha256: declarationSha,
        });
        if (drift.drift_detected) {
          if (Buffer.byteLength(canonicalJsonString(drift), 'utf8') > MAX_DRIFT_REPORT_BYTES) {
            throwImpactTooLarge();
          }
          item = impactItem(input, versionEntityType, evidence, {
            assessment: 'drift_detected',
            reasons: [
              targetSource === 'explicit'
                ? 'explicit_target_ontology_differs'
                : 'operator_current_ontology_differs',
            ],
            drift_ref: {
              bound_ontology_version: evidence.ontology_version,
              changes_sha256: drift.changes_sha256,
            },
          });
          driftReports = [{ bound_ontology_version: evidence.ontology_version, report: drift }];
        }
      }
    }

    const latest = await this.deps.getCurrent(ontologyKind);
    if (
      targetSource === 'current' &&
      (latest.status !== current.status ||
        latest.current_declaration?.declaration_sha256 !== declarationSha ||
        canonicalJsonString(latest.current_ontology) !== canonicalJsonString(current.current_ontology))
    ) {
      return notEvaluated(
        'Current ontology declaration changed during impact evaluation.',
        false,
        latest,
      );
    }
    if (targetSource === 'explicit') {
      let latestTarget: OntologyDriftPackageSnapshot | null = null;
      try {
        latestTarget = await this.deps.resolvePackage(target.package.ontology_version);
      } catch {
        latestTarget = null;
      }
      if (
        !latestTarget ||
        latestTarget.package.ontology_kind !== ontologyKind ||
        canonicalJsonString(latestTarget.package) !== canonicalJsonString(target.package)
      ) {
        return notEvaluated(
          'Explicit ontology target changed during impact evaluation.',
          false,
          latest,
        );
      }
    }

    let latestIdentity: ObservedValidationReportIdentity | null = null;
    try {
      latestIdentity = await this.deps.getPublishedValidationEvidenceIdentity(
        input.publication_urn,
        input.validation_report_artifact_urn,
      );
    } catch {
      // Missing/unreadable at the final read is an observed identity change.
    }
    if (
      !identityMatchesSelection(initialIdentity, input, evidence, versionNode.entity_type) ||
      !latestIdentity ||
      !sameIdentity(initialIdentity, latestIdentity)
    ) {
      return notEvaluated(EVIDENCE_CHANGED_REASON, false, latest);
    }

    return {
      advisory: true,
      read_only: true,
      automatic_recertification: false,
      automatic_certification: false,
      assessment_scope: 'published_validation_report',
      evidence_kind: 'validation_report',
      evaluated: true,
      ontology_kind: ontologyKind,
      target_source: targetSource,
      target_ontology: target.package,
      current: currentPosture(latest, ontologyKind),
      item,
      drift_reports: driftReports,
    };
  }

  /**
   * Bounded attention scan over strict validation reports linked to
   * lifecycle-published skill/agent versions. Every strict report is evaluated
   * against verified operator-current ontology for the requested kind
   * (skill_area default or registry_shape); no single "latest" report is
   * inferred from link order or timestamps.
   */
  async attention(input?: {
    limit?: number;
    ontology_kind?: 'skill_area' | 'registry_shape';
    other_kind_evidence?: 'mismatch' | 'omit';
    unreadable_evidence?: 'report' | 'omit';
  }): Promise<RegistryPublishedOntologyImpactAttention> {
    const limit = normalizeAttentionLimit(input?.limit);
    const ontologyKind = input?.ontology_kind ?? 'skill_area';
    const otherKindEvidence = input?.other_kind_evidence ?? 'mismatch';
    const unreadableEvidence = input?.unreadable_evidence ?? 'report';
    const current = await this.deps.getCurrent(ontologyKind);
    const notEvaluated = (
      reason: string,
      invalidCurrent = false,
      latest: RegistryOntologyCurrentStatus = current,
      counts: {
        scanned_versions?: number;
        scanned_reports?: number;
        skipped_reports?: number;
        aligned_reports?: number;
      } = {},
    ): RegistryPublishedOntologyImpactAttention => ({
      advisory: true,
      read_only: true,
      automatic_recertification: false,
      automatic_certification: false,
      assessment_scope: 'published_validation_report',
      evidence_kind: 'validation_report',
      evaluated: false,
      ontology_kind: ontologyKind,
      current: invalidCurrent
        ? {
            ontology_kind: ontologyKind,
            status: 'invalid',
            declaration_sha256: null,
            ontology_package: null,
            ...(latest.reason
              ? { reason: latest.reason }
              : reason
                ? { reason }
                : {}),
          }
        : currentPosture(latest, ontologyKind),
      items: [],
      total: 0,
      limit,
      scanned_versions: counts.scanned_versions ?? 0,
      scanned_reports: counts.scanned_reports ?? 0,
      skipped_reports: counts.skipped_reports ?? 0,
      aligned_reports: counts.aligned_reports ?? 0,
      reason,
    });

    if (
      current.status === 'undeclared' ||
      current.status === 'cleared' ||
      current.status === 'invalid'
    ) {
      return notEvaluated(
        current.reason ?? `Operator-current ${ontologyKind} ontology is ${current.status}.`,
        current.status === 'invalid',
      );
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

    const versions: Array<{
      urn: string;
      entity_type: PublishedOntologyImpactItem['entity_type'];
    }> = [];
    for (const entityType of ['SKILL_VERSION', 'AGENT_VERSION'] as const) {
      for (const node of await this.deps.graph.listNodesByType(entityType)) {
        if (node.properties['lifecycle_status'] !== 'published') continue;
        versions.push({ urn: node.urn, entity_type: entityType });
      }
    }
    versions.sort((left, right) => compareText(left.urn, right.urn));
    if (versions.length > MAX_ATTENTION_SCANNED_VERSIONS) throwAttentionScanTooLarge();

    const candidates = new Map<
      string,
      {
        publication_urn: string;
        report_urn: string;
        entity_type: PublishedOntologyImpactItem['entity_type'];
      }
    >();
    for (const version of versions) {
      const edges = await this.deps.graph.listEdgesFrom(version.urn, 'sg:validatedBy');
      for (const edge of edges) {
        if (!/^urn:sg:artifact:sha256:[0-9a-f]{64}$/.test(edge.to_urn)) continue;
        const key = `${version.urn}\u0000${edge.to_urn}`;
        if (candidates.has(key)) continue;
        if (candidates.size >= MAX_ATTENTION_CANDIDATE_REPORTS) throwAttentionScanTooLarge();
        candidates.set(key, {
          publication_urn: version.urn,
          report_urn: edge.to_urn,
          entity_type: version.entity_type,
        });
      }
    }
    const orderedCandidates = [...candidates.values()].sort(
      (left, right) =>
        compareText(left.publication_urn, right.publication_urn) ||
        compareText(left.report_urn, right.report_urn),
    );

    const cache: PublishedValidationEvidenceReadCache = {
      policyFormats: new Map(),
      verification_bytes: 0,
    };
    const basePackages = new Map<string, OntologyDriftPackageSnapshot | null>();
    const seenOntologyVersions = new Set<string>([currentOntologyVersion]);
    const driftByOntologyVersion = new Map<
      string,
      { drift_detected: boolean; changes_sha256: string | null }
    >();
    let driftReportBytes = 0;
    // Includes unreadable/invalid/deprecated candidate reports plus reports
    // intentionally omitted by the attention inbox's pre-pagination filters.
    let skippedReports = 0;
    let alignedReports = 0;
    const items: PublishedOntologyImpactItem[] = [];

    const resolveBase = async (
      ontologyVersion: string,
    ): Promise<OntologyDriftPackageSnapshot | null> => {
      if (basePackages.has(ontologyVersion)) {
        return basePackages.get(ontologyVersion) ?? null;
      }
      let resolved: OntologyDriftPackageSnapshot | null = null;
      try {
        resolved = await this.deps.resolvePackage(ontologyVersion);
      } catch {
        resolved = null;
      }
      basePackages.set(ontologyVersion, resolved);
      return resolved;
    };

    for (const candidate of orderedCandidates) {
      let evidence: PublishedValidationEvidence | null;
      try {
        evidence = await this.deps.loadPublishedValidationEvidence(
          candidate.publication_urn,
          candidate.report_urn,
          cache,
        );
      } catch (error) {
        if (
          error instanceof RegistryCoreError &&
          error.code === 'PUBLISHED_ONTOLOGY_IMPACT_TOO_LARGE'
        ) {
          throw error;
        }
        evidence = null;
      }
      // Recheck the published-only scan boundary on verified evidence: a
      // version may transition between candidate enumeration and loading.
      if (!evidence || evidence.lifecycle_status !== 'published') {
        skippedReports += 1;
        continue;
      }
      if (cache.verification_bytes > MAX_VERIFICATION_BYTES) throwAttentionScanTooLarge();
      if (!seenOntologyVersions.has(evidence.ontology_version)) {
        if (seenOntologyVersions.size >= MAX_ATTENTION_DISTINCT_ONTOLOGY_VERSIONS) {
          throwAttentionScanTooLarge();
        }
        seenOntologyVersions.add(evidence.ontology_version);
      }

      const selection: RegistryValidationReportSelection = {
        publication_urn: candidate.publication_urn,
        validation_report_artifact_urn: candidate.report_urn,
      };
      const base =
        evidence.ontology_version === currentOntologyVersion
          ? target
          : await resolveBase(evidence.ontology_version);
      if (!base) {
        if (unreadableEvidence === 'omit') {
          skippedReports += 1;
          continue;
        }
        items.push(
          impactItem(selection, candidate.entity_type, evidence, {
            assessment: 'ontology_unreadable',
            reasons: ['bound_ontology_unreadable'],
            drift_ref: null,
            reason: 'Bound ontology package evidence is missing or invalid.',
          }),
        );
        continue;
      }
      if (base.package.ontology_kind !== ontologyKind) {
        if (otherKindEvidence === 'omit') {
          skippedReports += 1;
          continue;
        }
        items.push(
          impactItem(selection, candidate.entity_type, evidence, {
            assessment: 'evidence_mismatch',
            reasons: ['ontology_evidence_kind_mismatch'],
            drift_ref: null,
            reason: `Validation evidence is bound to an ontology kind outside ${ontologyKind} impact scope.`,
          }),
        );
        continue;
      }
      if (
        evidence.ontology_package_artifact_urn !== base.package.artifact_urn ||
        evidence.ontology_package_sha256 !== base.package.sha256 ||
        evidence.ontology_canonical_rdf_sha256 !== base.package.canonical_rdf_sha256
      ) {
        items.push(
          impactItem(selection, candidate.entity_type, evidence, {
            assessment: 'evidence_mismatch',
            reasons: ['ontology_evidence_package_mismatch'],
            drift_ref: null,
            reason: 'Validation evidence fingerprints do not match the resolved ontology package.',
          }),
        );
        continue;
      }
      let drift = driftByOntologyVersion.get(evidence.ontology_version);
      if (!drift) {
        const report = buildOntologyDriftReport(base, target, {
          target_source: 'current',
          current_declaration_sha256: declarationSha,
        });
        const driftDetected = report.drift_detected === true;
        if (driftDetected) {
          driftReportBytes += Buffer.byteLength(canonicalJsonString(report), 'utf8');
          if (driftReportBytes > MAX_DRIFT_REPORT_BYTES) throwAttentionScanTooLarge();
        }
        drift = {
          drift_detected: driftDetected,
          changes_sha256: driftDetected ? report.changes_sha256 : null,
        };
        driftByOntologyVersion.set(evidence.ontology_version, drift);
      }
      if (!drift.drift_detected) {
        alignedReports += 1;
        continue;
      }
      items.push(
        impactItem(selection, candidate.entity_type, evidence, {
          assessment: 'drift_detected',
          reasons: ['operator_current_ontology_differs'],
          drift_ref: {
            bound_ontology_version: evidence.ontology_version,
            changes_sha256: drift.changes_sha256,
          },
        }),
      );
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
        {
          scanned_versions: versions.length,
          scanned_reports: orderedCandidates.length,
          skipped_reports: skippedReports,
          aligned_reports: alignedReports,
        },
      );
    }

    items.sort((left, right) => {
      const leftDate = timestampMillis(left.validated_at);
      const rightDate = timestampMillis(right.validated_at);
      return (
        (leftDate < rightDate ? -1 : leftDate > rightDate ? 1 : 0) ||
        compareText(left.publication_urn, right.publication_urn) ||
        compareText(left.validation_evidence_artifact_urn, right.validation_evidence_artifact_urn)
      );
    });
    const total = items.length;
    return {
      advisory: true,
      read_only: true,
      automatic_recertification: false,
      automatic_certification: false,
      assessment_scope: 'published_validation_report',
      evidence_kind: 'validation_report',
      evaluated: true,
      ontology_kind: ontologyKind,
      current: currentPosture(latest, ontologyKind),
      items: items.slice(0, limit),
      total,
      limit,
      scanned_versions: versions.length,
      scanned_reports: orderedCandidates.length,
      skipped_reports: skippedReports,
      aligned_reports: alignedReports,
    };
  }
}

function throwImpactTooLarge(): never {
  throw new RegistryCoreError(
    'PUBLISHED_ONTOLOGY_IMPACT_TOO_LARGE',
    'Published ontology impact scope is too large; narrow the selected validation report or ontology target.',
  );
}

function throwAttentionScanTooLarge(): never {
  throw new RegistryCoreError(
    'PUBLISHED_ONTOLOGY_IMPACT_TOO_LARGE',
    'Published validation-report impact attention scope is too large; reduce published versions, validation report links, bound ontology versions, or verification bytes.',
  );
}

function throwEvidenceNotFound(): never {
  throw new RegistryCoreError(
    'PUBLISHED_VALIDATION_EVIDENCE_NOT_FOUND',
    'Published or deprecated version or selected validation report was not found.',
  );
}

function throwEvidenceInvalid(): never {
  throw new RegistryCoreError(
    'PUBLISHED_VALIDATION_EVIDENCE_INVALID',
    'Selected validation report is not a valid published or deprecated validation snapshot.',
  );
}

function impactItem(
  selection: RegistryValidationReportSelection,
  entity_type: PublishedOntologyImpactItem['entity_type'],
  evidence: PublishedValidationEvidence,
  result: {
    assessment: PublishedOntologyImpactItem['assessment'];
    reasons: string[];
    drift_ref: OntologyRecertificationImpactDriftRef | null;
    reason?: string;
  },
): PublishedOntologyImpactItem {
  return {
    publication_urn: selection.publication_urn,
    entity_type,
    logical_key: evidence.logical_key,
    version: evidence.version,
    lifecycle_status: evidence.lifecycle_status,
    published_at: evidence.published_at,
    version_ontology_version: evidence.version_ontology_version,
    version_policy_version: evidence.version_policy_version,
    validation_policy_version: evidence.policy_version,
    validation_policy_package_artifact_urn: evidence.policy_package_artifact_urn,
    validation_policy_package_sha256: evidence.policy_package_sha256,
    bound_ontology_version: evidence.ontology_version,
    validated_at: evidence.validated_at,
    validation_evidence_artifact_urn: evidence.artifact_urn,
    validation_evidence_sha256: evidence.artifact_sha256,
    binding_source: evidence.binding_source,
    ...result,
  };
}

function currentPosture<T extends 'skill_area' | 'registry_shape'>(
  status: RegistryOntologyCurrentStatus,
  ontologyKind: T,
): OntologyRecertificationImpactCurrent & { ontology_kind: T } {
  return {
    ontology_kind: ontologyKind,
    status: status.status,
    declaration_sha256: status.current_declaration?.declaration_sha256 ?? null,
    ontology_package: status.current_ontology,
    ...(status.reason ? { reason: status.reason } : {}),
  };
}

function identityMatchesSelection(
  identity: PublishedValidationReportIdentity,
  selection: RegistryValidationReportSelection,
  evidence: PublishedValidationEvidence,
  entity_type: PublishedOntologyImpactItem['entity_type'],
): boolean {
  return (identity.lifecycle_status === 'published' || identity.lifecycle_status === 'deprecated') &&
    identity.lifecycle_status === evidence.lifecycle_status &&
    identity.entity_type === entity_type &&
    identity.logical_key === evidence.logical_key &&
    identity.version === evidence.version &&
    identity.published_at === evidence.published_at &&
    identity.version_ontology_version === evidence.version_ontology_version &&
    identity.version_policy_version === evidence.version_policy_version &&
    identity.report_urn === selection.validation_report_artifact_urn &&
    identity.report_urn === evidence.artifact_urn &&
    identity.report_sha256 === evidence.artifact_sha256;
}

function sameIdentity(
  left: ObservedValidationReportIdentity,
  right: ObservedValidationReportIdentity,
): boolean {
  return left.lifecycle_status === right.lifecycle_status &&
    left.entity_type === right.entity_type &&
    left.logical_key === right.logical_key &&
    left.version === right.version &&
    left.published_at === right.published_at &&
    left.version_ontology_version === right.version_ontology_version &&
    left.version_policy_version === right.version_policy_version &&
    left.report_urn === right.report_urn &&
    left.report_sha256 === right.report_sha256 &&
    left.report_artifact_resolves === right.report_artifact_resolves;
}

function normalizeAttentionLimit(value: number | undefined): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) return DEFAULT_ATTENTION_LIMIT;
  return Math.min(Math.max(Math.trunc(value), 1), MAX_ATTENTION_LIMIT);
}

function timestampMillis(value: string | null): number {
  if (!value) return Number.NEGATIVE_INFINITY;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : Number.NEGATIVE_INFINITY;
}

function compareText(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}
