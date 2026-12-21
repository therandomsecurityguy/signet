import { DomainError } from '../../domain/errors/domain-error.js';
import { ErrorCode } from '../../domain/errors/error-codes.js';

export function tufDisabledError(): DomainError {
  return new DomainError({
    code: ErrorCode.TufDisabled,
    httpStatus: 503,
    safeMessage: 'TUF metadata is not enabled.',
  });
}

export function parseTufDocumentObject(
  text: string,
  safeMessage = 'TUF metadata document is invalid.',
): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch {
    throw new DomainError({
      code: ErrorCode.TufDocumentInvalid,
      httpStatus: 400,
      safeMessage,
    });
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new DomainError({
      code: ErrorCode.TufDocumentInvalid,
      httpStatus: 400,
      safeMessage,
    });
  }
  return parsed as Record<string, unknown>;
}
