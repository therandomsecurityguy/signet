import { RegistryCoreError } from '../errors/registry-core-error.js';
import type {
  OntologyRecertificationImpactCurrent,
  OntologyRecertificationImpactDriftRef,
  OntologyRecertificationImpactDriftReport,
  PublishedOntologyImpactItem,
  PublishedValidationEvidence,
  PublishedValidationEvidenceReadCache,
  PublishedValidationReportIdentity,
  RegistryOntologyCurrentStatus,
  RegistryPublishedOntologyImpact,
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
const EVIDENCE_CHANGED_REASON = 'Published validation evidence changed during impact evaluation.';

type ObservedValidationReportIdentity = PublishedValidationReportIdentity & {
  report_artifact_resolves?: boolean;
};

type PublishedOntologyRecertificationImpactDependencies = {
  graph: GraphStore;
  getCurrent(kind: 'skill_area'): Promise<RegistryOntologyCurrentStatus>;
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
    const explicitTargetVersion = input.target_ontology_version;
    const targetSource: 'current' | 'explicit' = explicitTargetVersion ? 'explicit' : 'current';
    const current = await this.deps.getCurrent('skill_area');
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
      ontology_kind: 'skill_area',
      target_source: targetSource,
      target_ontology: null,
      current: invalidCurrent
        ? {
            ontology_kind: 'skill_area',
            status: 'invalid',
            declaration_sha256: null,
            ontology_package: null,
            ...(reason ? { reason } : {}),
          }
        : {
            ...currentPosture(latest),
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
      if (target.package.ontology_kind !== 'skill_area') {
        throw new RegistryCoreError(
          'ONTOLOGY_DRIFT_INVALID',
          'Explicit target ontology must be a skill_area package.',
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
          target.package.ontology_kind !== 'skill_area' ||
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
      if (resolvedBase.package.ontology_kind !== 'skill_area') {
        item = impactItem(input, versionEntityType, evidence, {
          assessment: 'evidence_mismatch',
          reasons: ['ontology_evidence_kind_mismatch'],
          drift_ref: null,
          reason: 'Validation evidence is bound to an ontology kind outside skill_area impact scope.',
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

    const latest = await this.deps.getCurrent('skill_area');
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
        latestTarget.package.ontology_kind !== 'skill_area' ||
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
      ontology_kind: 'skill_area',
      target_source: targetSource,
      target_ontology: target.package,
      current: currentPosture(latest),
      item,
      drift_reports: driftReports,
    };
  }
}

function throwImpactTooLarge(): never {
  throw new RegistryCoreError(
    'PUBLISHED_ONTOLOGY_IMPACT_TOO_LARGE',
    'Published ontology impact scope is too large; narrow the selected validation report or ontology target.',
  );
}

function throwEvidenceNotFound(): never {
  throw new RegistryCoreError(
    'PUBLISHED_VALIDATION_EVIDENCE_NOT_FOUND',
    'Published version or selected validation report was not found.',
  );
}

function throwEvidenceInvalid(): never {
  throw new RegistryCoreError(
    'PUBLISHED_VALIDATION_EVIDENCE_INVALID',
    'Selected validation report is not a valid published validation snapshot.',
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
    lifecycle_status: 'published',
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

function currentPosture(status: RegistryOntologyCurrentStatus): OntologyRecertificationImpactCurrent {
  return {
    ontology_kind: 'skill_area',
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
  return identity.lifecycle_status === 'published' &&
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
