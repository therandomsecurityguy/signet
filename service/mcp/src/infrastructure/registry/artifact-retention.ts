import { DomainError } from '../../domain/errors/domain-error.js';
import { ErrorCode } from '../../domain/errors/error-codes.js';

const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const ARTIFACT_URN_PATTERN = /^urn:sg:artifact:sha256:([0-9a-f]{64})$/;

export function resolveArtifactSha256(input: {
  sha256?: string | undefined;
  artifact_urn?: string | undefined;
}): string {
  if (input.sha256 && SHA256_PATTERN.test(input.sha256)) return input.sha256;
  const match = ARTIFACT_URN_PATTERN.exec(input.artifact_urn ?? '');
  if (match) return match[1]!;
  throw new DomainError({
    code: ErrorCode.ValidationError,
    httpStatus: 400,
    safeMessage: 'Invalid artifact digest.',
  });
}

export function artifactNotFoundError(): DomainError {
  return new DomainError({
    code: ErrorCode.RegistryArtifactNotFound,
    httpStatus: 404,
    safeMessage: 'Registry artifact not found.',
  });
}
