import { CasIntegrityError } from '../../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import { RegistryCoreError } from '../../../../registry/application/errors/registry-core-error.js';
import { DomainError } from '../../domain/errors/domain-error.js';
import { ErrorCode } from '../../domain/errors/error-codes.js';

export function ontologyPackageNotFoundError(): DomainError {
  return new DomainError({
    code: ErrorCode.OntologyPackageNotFound,
    httpStatus: 404,
    safeMessage: 'Ontology package not found.',
  });
}

/**
 * Maps expected ontology governance read failures onto explicit, safe
 * DomainErrors. Returns null for anything else so callers rethrow it
 * unchanged.
 */
export function mapOntologyGovernanceError(err: unknown): DomainError | null {
  if (err instanceof CasIntegrityError) {
    return new DomainError({
      code: ErrorCode.OntologyPackageInvalid,
      httpStatus: 400,
      safeMessage: 'Ontology package CAS integrity check failed.',
    });
  }
  if (!(err instanceof RegistryCoreError)) return null;
  switch (err.code) {
    case 'ONTOLOGY_PACKAGE_NOT_FOUND':
      return new DomainError({
        code: ErrorCode.OntologyPackageNotFound,
        httpStatus: 404,
        safeMessage: 'Ontology package not found.',
      });
    case 'ONTOLOGY_PACKAGE_INVALID':
      return new DomainError({
        code: ErrorCode.OntologyPackageInvalid,
        httpStatus: 400,
        safeMessage: 'Ontology package is invalid.',
      });
    case 'ONTOLOGY_DRIFT_INVALID':
      return new DomainError({
        code: ErrorCode.OntologyDriftInvalid,
        httpStatus: 400,
        safeMessage: 'Ontology drift request is invalid.',
      });
    case 'ONTOLOGY_CURRENT_INVALID':
      return new DomainError({
        code: ErrorCode.OntologyCurrentInvalid,
        httpStatus: 400,
        safeMessage: 'Ontology current declaration is invalid.',
      });
    case 'ONTOLOGY_CURRENT_CONFLICT':
      return new DomainError({
        code: ErrorCode.OntologyCurrentConflict,
        httpStatus: 409,
        safeMessage: 'Ontology current declaration conflict.',
      });
    case 'PUBLISHED_VALIDATION_EVIDENCE_NOT_FOUND':
      return new DomainError({
        code: ErrorCode.PublishedValidationEvidenceNotFound,
        httpStatus: 404,
        safeMessage: 'Published validation evidence not found.',
      });
    case 'PUBLISHED_VALIDATION_EVIDENCE_INVALID':
      return new DomainError({
        code: ErrorCode.PublishedValidationEvidenceInvalid,
        httpStatus: 422,
        safeMessage: 'Published validation evidence is invalid.',
      });
    case 'ONTOLOGY_RECERTIFICATION_IMPACT_TOO_LARGE':
      return new DomainError({
        code: ErrorCode.OntologyRecertificationImpactTooLarge,
        httpStatus: 413,
        safeMessage: 'Ontology recertification impact scope is too large.',
      });
    case 'PUBLISHED_ONTOLOGY_IMPACT_TOO_LARGE':
      return new DomainError({
        code: ErrorCode.PublishedOntologyImpactTooLarge,
        httpStatus: 413,
        safeMessage: 'Published ontology impact scope is too large.',
      });
    default:
      return null;
  }
}
