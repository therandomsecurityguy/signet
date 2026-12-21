import { DomainError } from '../../domain/errors/domain-error.js';
import { ErrorCode } from '../../domain/errors/error-codes.js';

export function publicKeyNotFoundError(): DomainError {
  return new DomainError({
    code: ErrorCode.PublicKeyNotFound,
    httpStatus: 404,
    safeMessage: 'Trusted public key not found.',
  });
}
