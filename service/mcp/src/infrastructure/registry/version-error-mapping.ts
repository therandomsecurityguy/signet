import { DomainError } from '../../domain/errors/domain-error.js';
import { ErrorCode } from '../../domain/errors/error-codes.js';

export function skillActiveVersionNotFoundError(): DomainError {
  return new DomainError({
    code: ErrorCode.SkillActiveVersionNotFound,
    httpStatus: 404,
    safeMessage: 'Active skill version not found.',
  });
}

export function agentActiveVersionNotFoundError(): DomainError {
  return new DomainError({
    code: ErrorCode.AgentActiveVersionNotFound,
    httpStatus: 404,
    safeMessage: 'Active agent version not found.',
  });
}
