import { DomainError } from '../../domain/errors/domain-error.js';
import { ErrorCode } from '../../domain/errors/error-codes.js';

export function taskNotFoundError(): DomainError {
  return new DomainError({
    code: ErrorCode.TaskNotFound,
    httpStatus: 404,
    safeMessage: 'Task not found.',
  });
}
