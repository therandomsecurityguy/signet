import { RegistryCoreError } from '../../../../registry/application/errors/registry-core-error.js';
import { DomainError } from '../../domain/errors/domain-error.js';
import { ErrorCode } from '../../domain/errors/error-codes.js';

export function policyPackageNotFoundError(): DomainError {
  return new DomainError({
    code: ErrorCode.PolicyPackageNotFound,
    httpStatus: 404,
    safeMessage: 'Policy package not found.',
  });
}

export function policyPackageInvalidError(): DomainError {
  return new DomainError({
    code: ErrorCode.PolicyPackageInvalid,
    httpStatus: 400,
    safeMessage: 'Policy package is invalid.',
  });
}

export function mapPolicyPackageError(err: unknown): DomainError | null {
  if (!(err instanceof RegistryCoreError)) return null;
  if (err.code === 'POLICY_PACKAGE_NOT_FOUND') return policyPackageNotFoundError();
  if (err.code === 'POLICY_PACKAGE_INVALID') return policyPackageInvalidError();
  return null;
}
