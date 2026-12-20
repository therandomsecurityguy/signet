import { DomainError } from '../../domain/errors/domain-error.js';
import { ErrorCode } from '../../domain/errors/error-codes.js';

export function governanceLogLeafNotFoundError(): DomainError {
  return new DomainError({
    code: ErrorCode.GovernanceLogLeafNotFound,
    httpStatus: 404,
    safeMessage: 'Governance log leaf not found.',
  });
}
