import { DomainError } from '../../domain/errors/domain-error.js';
import { ErrorCode } from '../../domain/errors/error-codes.js';

export function revalidationJobNotFoundError(): DomainError {
  return new DomainError({
    code: ErrorCode.RevalidationJobNotFound,
    httpStatus: 404,
    safeMessage: 'Revalidation job not found.',
  });
}
