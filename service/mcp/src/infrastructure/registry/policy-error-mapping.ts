import { DomainError } from '../../domain/errors/domain-error.js';
import { ErrorCode } from '../../domain/errors/error-codes.js';

export function policyPackageNotFoundError(): DomainError {
  return new DomainError({
    code: ErrorCode.PolicyPackageNotFound,
    httpStatus: 404,
    safeMessage: 'Policy package not found.',
  });
}
