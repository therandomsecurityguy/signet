import { DomainError } from '../../domain/errors/domain-error.js';
import { ErrorCode } from '../../domain/errors/error-codes.js';

export function commitNotFoundError(): DomainError {
  return new DomainError({
    code: ErrorCode.CommitNotFound,
    httpStatus: 404,
    safeMessage: 'Commit not found.',
  });
}

export function refNotFoundError(): DomainError {
  return new DomainError({
    code: ErrorCode.RefNotFound,
    httpStatus: 404,
    safeMessage: 'Ref not found.',
  });
}

export function tagNotFoundError(): DomainError {
  return new DomainError({
    code: ErrorCode.TagNotFound,
    httpStatus: 404,
    safeMessage: 'Tag not found.',
  });
}

export function workspaceNotFoundError(): DomainError {
  return new DomainError({
    code: ErrorCode.WorkspaceNotFound,
    httpStatus: 404,
    safeMessage: 'Workspace not found.',
  });
}

export function retentionRootNotFoundError(): DomainError {
  return new DomainError({
    code: ErrorCode.RetentionRootNotFound,
    httpStatus: 404,
    safeMessage: 'Retention root not found.',
  });
}
