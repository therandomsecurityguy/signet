import type { ArtifactStore } from '../../domain/signet/db/graph/freeform/registry/artifact-store.js';
import type { GraphStore } from '../../domain/signet/db/graph/freeform/registry/graph-store.js';
import { agentVersionUrn, artifactUrn, skillVersionUrn } from '../../domain/signet/db/graph/freeform/registry/urn.js';
import { RegistryCoreError } from '../errors/registry-core-error.js';
import type {
  PublishedValidationEvidence,
  PublishedValidationEvidenceReadCache,
  PublishedValidationReportIdentity,
} from '../ports/registry-service.js';
import { canonicalJsonString } from './canonical-json.js';
import { BUILTIN_GRAPH_SHAPE_SHA256 } from './builtin-graph-shape.js';
import { parsePolicyPackageEnvelope } from './policy-package-envelope.js';
import {
  canonicalizeValidationReport,
  projectValidationReportToJsonLd,
  type ValidationReportLayer,
} from './validation-report-export.js';

const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const MAX_POLICY_PACKAGE_BYTES = 8_388_608;
const MAX_VALIDATION_REPORT_BYTES = 1_048_576;
const MAX_VALIDATION_REPORT_RDF_BYTES = 8_388_608;
const MAX_VERIFICATION_BYTES_PER_LOAD = 16_777_216;
const MAX_VALIDATION_REPORT_LAYERS = 64;
const TOO_LARGE_CODE = 'PUBLISHED_ONTOLOGY_IMPACT_TOO_LARGE';

type PolicyFormat = 'legacy-json-v1' | 'shacl-turtle';

/** Request-local cache containing only immutable policy identity and byte usage. */
export type PublishedValidationEvidenceCache = PublishedValidationEvidenceReadCache;

export type LoadedPublishedValidationEvidence = PublishedValidationEvidence & {
  report_urn: string;
};

/** JSON-safe final-report identity used to detect report/version changes. */
export type PublishedValidationReportEvidenceIdentity = PublishedValidationReportIdentity & {
  report_artifact_resolves: boolean;
};

type ValidationEvidenceDependencies = {
  graph: GraphStore;
  cas: ArtifactStore;
};

/** Load and strictly verify one operator-selected validation report. */
export async function loadPublishedValidationEvidence(
  deps: ValidationEvidenceDependencies,
  publicationUrn: string,
  reportArtifactUrn: string,
  cache?: PublishedValidationEvidenceCache,
): Promise<LoadedPublishedValidationEvidence | null> {
  let verificationBytes = cache?.verification_bytes ?? 0;
  const accountBytes = (bytes: Uint8Array): void => {
    verificationBytes += bytes.byteLength;
    if (cache) cache.verification_bytes = verificationBytes;
    if (verificationBytes > MAX_VERIFICATION_BYTES_PER_LOAD) {
      throw new RegistryCoreError(
        TOO_LARGE_CODE,
        `Published validation evidence verification exceeded ${MAX_VERIFICATION_BYTES_PER_LOAD} bytes.`,
      );
    }
  };

  try {
    const version = await deps.graph.getNode(publicationUrn);
    const lifecycleStatus = version?.properties['lifecycle_status'];
    if (lifecycleStatus !== 'published' && lifecycleStatus !== 'deprecated') return null;
    if (
      !version ||
      (version.entity_type !== 'SKILL_VERSION' && version.entity_type !== 'AGENT_VERSION')
    ) {
      return null;
    }

    const logicalKey =
      version.entity_type === 'SKILL_VERSION'
        ? stringOrNull(version.properties['skill_key'])
        : stringOrNull(version.properties['agent_key']);
    const versionNumber = version.properties['version'];
    if (!logicalKey || !Number.isSafeInteger(versionNumber) || Number(versionNumber) < 1) return null;
    const expectedVersionUrn =
      version.entity_type === 'SKILL_VERSION'
        ? skillVersionUrn(logicalKey, Number(versionNumber))
        : agentVersionUrn(logicalKey, Number(versionNumber));
    if (version.urn !== expectedVersionUrn) return null;

    const reportSha256 = parseArtifactSha256(reportArtifactUrn);
    if (!reportSha256) return null;
    const reportEdges = await deps.graph.listEdgesFrom(version.urn, 'sg:validatedBy');
    if (!reportEdges.some((edge) => edge.to_urn === reportArtifactUrn)) return null;
    const reportArtifact = await deps.graph.getNode(reportArtifactUrn);
    if (
      !reportArtifact ||
      reportArtifact.entity_type !== 'ARTIFACT' ||
      reportArtifact.properties['governance_role'] !== 'validation_report' ||
      reportArtifact.properties['sha256'] !== reportSha256
    ) {
      return null;
    }

    const storedReport = await deps.cas.getBySha256(reportSha256);
    if (storedReport) accountBytes(storedReport.bytes);
    if (!isVerifiedBytes(storedReport, reportSha256, MAX_VALIDATION_REPORT_BYTES)) return null;

    let wrapper: Record<string, unknown>;
    try {
      const decoded: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(storedReport.bytes));
      if (!isRecord(decoded)) return null;
      wrapper = decoded;
    } catch {
      return null;
    }
    const payload = wrapper['payload'];
    if (
      wrapper['role'] !== 'validation_report' ||
      wrapper['logical_key'] !== logicalKey ||
      wrapper['publication_urn'] !== version.urn ||
      !isRecord(payload)
    ) {
      return null;
    }
    const validatedAt = stringOrNull(payload['validated_at']);
    if (
      payload['focus_urn'] !== version.urn ||
      payload['entity_type'] !== version.entity_type ||
      payload['validator'] !== 'shacl-v1' ||
      payload['conforms'] !== true ||
      !validatedAt
    ) {
      return null;
    }

    const layers = payload['layers'];
    if (
      !Array.isArray(layers) ||
      layers.length > MAX_VALIDATION_REPORT_LAYERS ||
      !layers.every(isRecord)
    ) {
      return null;
    }
    for (const layer of layers) {
      const violations = layer['violations'];
      if (
        !Array.isArray(violations) ||
        violations.some((violation) =>
          !isRecord(violation) ||
          (violation['severity'] !== 'Violation' &&
            violation['severity'] !== 'Warning' &&
            violation['severity'] !== 'Info'),
        )
      ) {
        return null;
      }
    }
    const graphShapeLayers = layers.filter((layer) => layer['layer'] === 'graph_shape');
    const policyLayers = layers.filter((layer) => layer['layer'] === 'policy');
    const ontologyLayers = layers.filter((layer) => layer['layer'] === 'ontology');
    if (graphShapeLayers.length !== 1 || policyLayers.length !== 1 || ontologyLayers.length !== 1) return null;
    const graphShape = graphShapeLayers[0] as Record<string, unknown>;
    const policy = policyLayers[0] as Record<string, unknown>;
    const ontology = ontologyLayers[0] as Record<string, unknown>;
    if (
      graphShape['shape_document'] !== 'registry-graph-shape/builtin' ||
      graphShape['shapes_format'] !== 'shacl-turtle' ||
      graphShape['shapes_sha256'] !== BUILTIN_GRAPH_SHAPE_SHA256
    ) {
      return null;
    }
    for (const layer of [graphShape, policy, ontology]) {
      const violations = layer['violations'];
      if (!Array.isArray(violations)) return null;
      if (violations.some((violation) =>
        isRecord(violation) && violation['severity'] === 'Violation',
      )) {
        return null;
      }
    }

    const policyVersion = stringOrNull(policy['policy_version']);
    const policySha256 = policy['policy_package_sha256'];
    const policyArtifactUrn = stringOrNull(policy['policy_package_artifact_urn']);
    const policyShapesFormat = policy['shapes_format'];
    if (
      policy['policy_package_resolved'] !== true ||
      !policyVersion ||
      !isSha256(policySha256) ||
      !policyArtifactUrn ||
      policyArtifactUrn !== artifactUrn(policySha256) ||
      policy['shapes_sha256'] !== policySha256 ||
      !isPolicyFormat(policyShapesFormat)
    ) {
      return null;
    }

    let policyIdentity: { policy_version: string; shapes_format: PolicyFormat } | null;
    if (cache?.policyFormats.has(policySha256)) {
      // Cached policy bytes are immutable by SHA. Both the embedded version
      // and executed shapes format must still match every report on a hit.
      policyIdentity = cache.policyFormats.get(policySha256) ?? null;
    } else {
      const read = await readPolicyIdentity(
        deps,
        policyArtifactUrn,
        policySha256,
        policyVersion,
        accountBytes,
      );
      policyIdentity = read.identity;
      // A report's policy_version disagreeing with the policy node is a
      // report-level mismatch, not an invalid immutable policy artifact: do
      // not poison the shared SHA cache for other reports referencing it.
      if (read.cacheable) {
        cache?.policyFormats.set(policySha256, policyIdentity);
      }
    }
    if (
      !policyIdentity ||
      policyIdentity.policy_version !== policyVersion ||
      policyIdentity.shapes_format !== policyShapesFormat
    ) {
      return null;
    }

    const ontologyArtifactUrn = stringOrNull(ontology['ontology_package_artifact_urn']);
    const ontologySha256 = stringOrNull(ontology['ontology_sha256']);
    const ontologyCanonicalRdfSha256 = stringOrNull(ontology['ontology_canonical_rdf_sha256']);
    if (
      ontology['ontology_package_resolved'] !== true ||
      !stringOrNull(ontology['ontology_version']) ||
      !ontologyArtifactUrn ||
      !ontologySha256 ||
      !ontologyCanonicalRdfSha256 ||
      !isSha256(ontologySha256) ||
      !isSha256(ontologyCanonicalRdfSha256) ||
      ontologyArtifactUrn !== artifactUrn(ontologySha256)
    ) {
      return null;
    }

    const rdf = payload['rdf'];
    if (!isRecord(rdf) || rdf['format'] !== 'jsonld') return null;
    const rdfSha256 = stringOrNull(rdf['canonical_rdf_sha256']);
    const rdfArtifactUrn = stringOrNull(rdf['canonical_rdf_artifact_urn']);
    if (!rdfSha256 || !rdfArtifactUrn || !isSha256(rdfSha256) || rdfArtifactUrn !== artifactUrn(rdfSha256)) {
      return null;
    }
    const rdfEdges = await deps.graph.listEdgesFrom(version.urn, 'sg:hasValidationReportRdf');
    if (!rdfEdges.some((edge) => edge.to_urn === rdfArtifactUrn)) return null;
    const rdfArtifact = await deps.graph.getNode(rdfArtifactUrn);
    if (
      !rdfArtifact ||
      rdfArtifact.entity_type !== 'ARTIFACT' ||
      rdfArtifact.properties['governance_role'] !== 'validation_report_rdf' ||
      rdfArtifact.properties['sha256'] !== rdfSha256
    ) {
      return null;
    }
    const storedRdf = await deps.cas.getBySha256(rdfSha256);
    if (storedRdf) accountBytes(storedRdf.bytes);
    if (!isVerifiedBytes(storedRdf, rdfSha256, MAX_VALIDATION_REPORT_RDF_BYTES)) return null;

    const engine = stringOrNull(payload['engine']);
    if (!engine) return null;
    let canonicalReport: { nquads: string; sha256: string };
    try {
      const reportInput = {
        focus_urn: version.urn,
        entity_type: version.entity_type,
        validated_at: validatedAt,
        validator: 'shacl-v1',
        engine,
        conforms: true,
        layers: layers as ValidationReportLayer[],
      };
      canonicalReport = await canonicalizeValidationReport(reportInput);
      if (canonicalJsonString(rdf['report']) !== canonicalJsonString(projectValidationReportToJsonLd(reportInput))) {
        return null;
      }
    } catch {
      return null;
    }
    if (
      canonicalReport.sha256 !== rdfSha256 ||
      !Buffer.from(canonicalReport.nquads, 'utf8').equals(Buffer.from(storedRdf.bytes))
    ) {
      return null;
    }

    return {
      report_urn: reportArtifactUrn,
      artifact_urn: reportArtifactUrn,
      artifact_sha256: reportSha256,
      logical_key: logicalKey,
      version: Number(versionNumber),
      lifecycle_status: lifecycleStatus,
      published_at: stringOrNull(version.properties['published_at']),
      version_ontology_version: stringOrNull(version.properties['ontology_version']),
      version_policy_version: stringOrNull(version.properties['policy_version']),
      validated_at: validatedAt,
      ontology_version: stringOrNull(ontology['ontology_version'])!,
      ontology_package_artifact_urn: ontologyArtifactUrn,
      ontology_package_sha256: ontologySha256,
      ontology_canonical_rdf_sha256: ontologyCanonicalRdfSha256,
      policy_version: policyVersion,
      policy_package_artifact_urn: policyArtifactUrn,
      policy_package_sha256: policySha256,
      binding_source: 'exact_validation_report_snapshot',
    };
  } catch (error) {
    if (error instanceof RegistryCoreError && error.code === TOO_LARGE_CODE) throw error;
    return null;
  }
}

async function readPolicyIdentity(
  deps: ValidationEvidenceDependencies,
  policyArtifactUrn: string,
  policySha256: string,
  policyVersion: string,
  accountBytes: (bytes: Uint8Array) => void,
): Promise<{
  identity: { policy_version: string; shapes_format: PolicyFormat } | null;
  cacheable: boolean;
}> {
  const policyArtifact = await deps.graph.getNode(policyArtifactUrn);
  if (
    !policyArtifact ||
    policyArtifact.entity_type !== 'ARTIFACT' ||
    policyArtifact.properties['governance_role'] !== 'policy_package' ||
    policyArtifact.properties['sha256'] !== policySha256
  ) {
    return { identity: null, cacheable: true };
  }
  if (policyArtifact.properties['policy_version'] !== policyVersion) {
    return { identity: null, cacheable: false };
  }
  const storedPolicy = await deps.cas.getBySha256(policySha256);
  if (storedPolicy) accountBytes(storedPolicy.bytes);
  if (!isVerifiedBytes(storedPolicy, policySha256, MAX_POLICY_PACKAGE_BYTES)) {
    return { identity: null, cacheable: true };
  }
  try {
    const rawPolicy: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(storedPolicy.bytes));
    const parsedPolicy = parsePolicyPackageEnvelope(rawPolicy);
    if (!isRecord(rawPolicy) || rawPolicy['policy_version'] !== policyVersion) {
      return { identity: null, cacheable: true };
    }
    return {
      identity: { policy_version: policyVersion, shapes_format: parsedPolicy.shapes_format },
      cacheable: true,
    };
  } catch {
    return { identity: null, cacheable: true };
  }
}

/**
 * Graph-only identity snapshot for post-evaluation rechecks. No CAS reads and
 * no report RDF recomputation are performed here.
 */
export async function readPublishedValidationReportIdentity(
  deps: ValidationEvidenceDependencies,
  publicationUrn: string,
  reportArtifactUrn: string,
): Promise<PublishedValidationReportEvidenceIdentity | null> {
  const version = await deps.graph.getNode(publicationUrn);
  if (!version) return null;
  const reportSha256 = parseArtifactSha256(reportArtifactUrn);
  const entityType =
    version.entity_type === 'SKILL_VERSION' || version.entity_type === 'AGENT_VERSION'
      ? version.entity_type
      : null;
  let reportArtifactResolves = false;
  try {
    const reportEdges = await deps.graph.listEdgesFrom(publicationUrn, 'sg:validatedBy');
    if (reportSha256 && reportEdges.some((edge) => edge.to_urn === reportArtifactUrn)) {
      const reportArtifact = await deps.graph.getNode(reportArtifactUrn);
      reportArtifactResolves = Boolean(
        reportArtifact &&
          reportArtifact.entity_type === 'ARTIFACT' &&
          reportArtifact.properties['governance_role'] === 'validation_report' &&
          reportArtifact.properties['sha256'] === reportSha256,
      );
    }
  } catch {
    reportArtifactResolves = false;
  }
  const rawVersion = version.properties['version'];
  return {
    lifecycle_status: stringOrNull(version.properties['lifecycle_status']),
    entity_type: entityType,
    logical_key: stringOrNull(
      entityType === 'SKILL_VERSION'
        ? version.properties['skill_key']
        : entityType === 'AGENT_VERSION'
          ? version.properties['agent_key']
          : null,
    ),
    version: Number.isSafeInteger(rawVersion) ? Number(rawVersion) : null,
    published_at: stringOrNull(version.properties['published_at']),
    version_ontology_version: stringOrNull(version.properties['ontology_version']),
    version_policy_version: stringOrNull(version.properties['policy_version']),
    report_urn: reportArtifactUrn,
    report_sha256: reportSha256,
    report_artifact_resolves: reportArtifactResolves,
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function stringOrNull(value: unknown): string | null {
  return typeof value === 'string' ? value : null;
}

function isSha256(value: unknown): value is string {
  return typeof value === 'string' && SHA256_PATTERN.test(value);
}

function isPolicyFormat(value: unknown): value is PolicyFormat {
  return value === 'legacy-json-v1' || value === 'shacl-turtle';
}

function parseArtifactSha256(artifactUrnValue: string): string | null {
  const prefix = 'urn:sg:artifact:sha256:';
  if (!artifactUrnValue.startsWith(prefix)) return null;
  const sha256 = artifactUrnValue.slice(prefix.length);
  return isSha256(sha256) ? sha256 : null;
}

function isVerifiedBytes(
  stored: { bytes: Uint8Array; computed_sha256: string; digest_verified: boolean } | null,
  expectedSha256: string,
  maxBytes: number,
): stored is { bytes: Uint8Array; computed_sha256: string; digest_verified: boolean } {
  return Boolean(
    stored &&
      stored.digest_verified &&
      stored.computed_sha256 === expectedSha256 &&
      stored.bytes.byteLength > 0 &&
      stored.bytes.byteLength <= maxBytes,
  );
}
