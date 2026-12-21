import { DomainError } from '../../domain/errors/domain-error.js';
import { ErrorCode } from '../../domain/errors/error-codes.js';

export function advisoryNotFoundError(): DomainError {
  return new DomainError({
    code: ErrorCode.AdvisoryNotFound,
    httpStatus: 404,
    safeMessage: 'Advisory not found.',
  });
}
