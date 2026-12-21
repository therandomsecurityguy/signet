import { DomainError } from '../../domain/errors/domain-error.js';
import { ErrorCode } from '../../domain/errors/error-codes.js';

export function skillVersionNotFoundError(): DomainError {
  return new DomainError({
    code: ErrorCode.SkillVersionNotFound,
    httpStatus: 404,
    safeMessage: 'Skill version not found.',
  });
}

export function agentVersionNotFoundError(): DomainError {
  return new DomainError({
    code: ErrorCode.AgentVersionNotFound,
    httpStatus: 404,
    safeMessage: 'Agent version not found.',
  });
}
