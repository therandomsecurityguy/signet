import { DomainError } from '../../domain/errors/domain-error.js';
import { ErrorCode } from '../../domain/errors/error-codes.js';

export function usageFeedbackPublicationNotFoundError(): DomainError {
  return new DomainError({
    code: ErrorCode.UsageFeedbackPublicationNotFound,
    httpStatus: 404,
    safeMessage: 'Exact publication version not found.',
  });
}
