import { RegistryCoreError } from '../../../../registry/application/errors/registry-core-error.js';
import { DomainError } from '../../domain/errors/domain-error.js';
import { ErrorCode } from '../../domain/errors/error-codes.js';

/**
 * Maps expected read-only transparency failures onto explicit, safe
 * DomainErrors. Returns null for anything else so callers rethrow it unchanged.
 */
export function mapTransparencyReadError(err: unknown): DomainError | null {
  if (!(err instanceof RegistryCoreError)) return null;
  if (err.code === 'TRANSPARENCY_RECONCILIATION_NOT_CONFIGURED') {
    return new DomainError({
      code: ErrorCode.TransparencyReconciliationNotConfigured,
      httpStatus: 409,
      safeMessage: 'Governance transparency comparison is not configured.',
    });
  }
  return null;
}

export function transparencyLogNotFoundError(): DomainError {
  return new DomainError({
    code: ErrorCode.TransparencyLogNotFound,
    httpStatus: 404,
    safeMessage: 'Transparency log not found.',
  });
}
