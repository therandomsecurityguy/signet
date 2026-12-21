import { DomainError } from '../../domain/errors/domain-error.js';
import { ErrorCode } from '../../domain/errors/error-codes.js';

export function graphRootNotFoundError(): DomainError {
  return new DomainError({
    code: ErrorCode.GraphRootNotFound,
    httpStatus: 404,
    safeMessage: 'Graph root not found.',
  });
}
