/**
 * Policy package envelope parsing (storage format).
 *
 * Two envelope shapes share one CAS storage scheme
 * (`policy-packages/<version>.json`, canonical JSON):
 *
 * - legacy: `{ policy_version, shapes: <JSON shape document> }` — lifecycle
 *   gates live inside the shape document. Byte format is frozen; existing
 *   artifacts must keep content-addressing to the same sha256.
 * - authored Turtle: `{ policy_version, shapes_format: "shacl-turtle",
 *   shapes: "<turtle source>", ...lifecycle gates }` — gates live at envelope
 *   top level because SHACL shapes have no place for lifecycle gates.
 *
 * `parsePolicyPackageEnvelope` is strict (throws) and used at registration.
 * Legacy reads preserve the pre-existing fail-soft behavior for malformed
 * ungated documents; required-ontology gates are mirrored on the graph node so
 * lifecycle reads can fail closed if their CAS payload becomes unreadable.
 */

import { parseShapeDocument, ShapeDocumentError, type ShapeDocument } from './shacl-like-validator.js';
import { parseTurtlePolicyShapes, TurtlePolicyError } from './shacl-turtle-policy.js';
import {
  parseGcReclamationApprovalRule,
  type GcReclamationApprovalRule,
} from './gc-reclamation-approval-rule.js';
import {
  parseRecertificationRenewalRule,
  type RecertificationRenewalRule,
} from './recertification-renewal-rule.js';

export type PolicyShapesFormat = 'legacy-json-v1' | 'shacl-turtle';

export type PolicyGateFields = {
  require_human_review?: boolean;
  require_validation?: boolean;
  require_signature?: boolean;
  require_trusted_publisher?: boolean;
  require_build_provenance?: boolean;
  require_sbom?: boolean;
  require_pqc_signature?: boolean;
  required_ontology_version?: string;
};

const BOOLEAN_POLICY_GATE_FIELDS = [
  'require_human_review',
  'require_validation',
  'require_signature',
  'require_trusted_publisher',
  'require_build_provenance',
  'require_sbom',
  'require_pqc_signature',
] as const satisfies ReadonlyArray<keyof PolicyGateFields>;

export const POLICY_GATE_FIELDS = [
  ...BOOLEAN_POLICY_GATE_FIELDS,
  'required_ontology_version',
] as const satisfies ReadonlyArray<keyof PolicyGateFields>;

export type ParsedPolicyPackageEnvelope = {
  shapes_format: PolicyShapesFormat;
  /** legacy: validated shape document; turtle: raw Turtle source. */
  shapes: unknown;
  /** Parsed document for legacy validation; null for Turtle envelopes. */
  document: ShapeDocument | null;
  /** Raw Turtle for authored-shape execution; null for legacy envelopes. */
  shapes_turtle: string | null;
  gates: PolicyGateFields;
  /** Optional GC reclamation approval rule (envelope metadata for both formats). */
  reclamation_approval: GcReclamationApprovalRule | null;
  /** Optional automatic recertification renewal rule (envelope metadata for both formats). */
  recertification_renewal: RecertificationRenewalRule | null;
};

export function parsePolicyPackageEnvelope(raw: unknown): ParsedPolicyPackageEnvelope {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new ShapeDocumentError('Policy package envelope must be a JSON object.');
  }
  const record = raw as Record<string, unknown>;
  const format = record['shapes_format'];
  const reclamationApproval =
    record['reclamation_approval'] === undefined
      ? null
      : parseGcReclamationApprovalRule(record['reclamation_approval']);
  const recertificationRenewal =
    record['recertification_renewal'] === undefined
      ? null
      : parseRecertificationRenewalRule(record['recertification_renewal']);

  if (format === 'shacl-turtle') {
    const shapes = record['shapes'];
    if (typeof shapes !== 'string' || shapes.length === 0) {
      throw new TurtlePolicyError('shacl-turtle policy packages require a non-empty shapes Turtle string.');
    }
    parseTurtlePolicyShapes(shapes);
    const gates: PolicyGateFields = {};
    for (const field of BOOLEAN_POLICY_GATE_FIELDS) {
      const value = record[field];
      if (value !== undefined && typeof value !== 'boolean') {
        throw new ShapeDocumentError(`Policy package ${field} must be a boolean.`);
      }
      if (typeof value === 'boolean') {
        gates[field] = value;
      }
    }
    const requiredOntologyVersion = record['required_ontology_version'];
    if (requiredOntologyVersion !== undefined && typeof requiredOntologyVersion !== 'string') {
      throw new ShapeDocumentError('Policy package required_ontology_version must be a string.');
    }
    if (
      typeof requiredOntologyVersion === 'string' &&
      (requiredOntologyVersion.length < 1 || requiredOntologyVersion.length > 200)
    ) {
      throw new ShapeDocumentError(
        'Policy package required_ontology_version must be between 1 and 200 characters.',
      );
    }
    if (typeof requiredOntologyVersion === 'string') {
      gates.required_ontology_version = requiredOntologyVersion;
    }
    return {
      shapes_format: 'shacl-turtle',
      shapes,
      document: null,
      shapes_turtle: shapes,
      gates,
      reclamation_approval: reclamationApproval,
      recertification_renewal: recertificationRenewal,
    };
  }

  if (format !== undefined && format !== 'legacy-json-v1') {
    throw new ShapeDocumentError(`Unsupported policy package shapes_format: ${String(format)}`);
  }

  const document = parseShapeDocument(record['shapes']);
  const gates: PolicyGateFields = {};
  for (const field of BOOLEAN_POLICY_GATE_FIELDS) {
    if (typeof document[field] === 'boolean') {
      gates[field] = document[field];
    }
  }
  if (document.required_ontology_version !== undefined) {
    gates.required_ontology_version = document.required_ontology_version;
  }
  return {
    shapes_format: 'legacy-json-v1',
    shapes: document,
    document,
    shapes_turtle: null,
    gates,
    reclamation_approval: reclamationApproval,
    recertification_renewal: recertificationRenewal,
  };
}
