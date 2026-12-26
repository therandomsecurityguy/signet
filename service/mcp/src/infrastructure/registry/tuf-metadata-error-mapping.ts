import { RegistryCoreError } from '../../../../registry/application/errors/registry-core-error.js';
import { DomainError } from '../../domain/errors/domain-error.js';
import { ErrorCode } from '../../domain/errors/error-codes.js';

/**
 * Maps expected TUF read failures onto explicit, safe DomainErrors. Returns
 * null for anything else so callers rethrow it unchanged.
 */
export function mapTufReadError(
  err: unknown,
  options: { documentSafeMessage?: string } = {},
): DomainError | null {
  if (!(err instanceof RegistryCoreError)) return null;
  switch (err.code) {
    case 'TUF_DISABLED':
      return new DomainError({
        code: ErrorCode.TufDisabled,
        httpStatus: 503,
        safeMessage: 'TUF metadata is not enabled.',
      });
    case 'TUF_BOOTSTRAP_NOT_CONFIGURED':
      return new DomainError({
        code: ErrorCode.TufBootstrapNotConfigured,
        httpStatus: 503,
        safeMessage: 'No out-of-band bootstrap root is configured for this repository.',
      });
    case 'TUF_REPOSITORY_NOT_BOOTSTRAPPED':
      return new DomainError({
        code: ErrorCode.TufRepositoryNotBootstrapped,
        httpStatus: 503,
        safeMessage: 'TUF repository has not been bootstrapped.',
      });
    case 'TUF_METADATA_NOT_FOUND':
      return new DomainError({
        code: ErrorCode.TufMetadataNotFound,
        httpStatus: 404,
        safeMessage: 'TUF metadata version was not found.',
      });
    case 'TUF_TARGET_NOT_FOUND':
      return new DomainError({
        code: ErrorCode.TufTargetNotFound,
        httpStatus: 404,
        safeMessage: 'TUF target was not found.',
      });
    case 'TUF_METADATA_INVALID':
      return new DomainError({
        code: ErrorCode.TufMetadataInvalid,
        httpStatus: 400,
        safeMessage: 'TUF metadata is invalid.',
      });
    case 'TUF_DOCUMENT_INVALID':
      return new DomainError({
        code: ErrorCode.TufDocumentInvalid,
        httpStatus: 400,
        safeMessage: options.documentSafeMessage ?? 'TUF metadata document is invalid.',
      });
    case 'TUF_REPOSITORY_INVALID':
      return new DomainError({
        code: ErrorCode.TufRepositoryInvalid,
        httpStatus: 400,
        safeMessage: 'Invalid TUF repository ID.',
      });
    case 'TUF_STATE_INVALID':
      return new DomainError({
        code: ErrorCode.TufStateInvalid,
        httpStatus: 500,
        safeMessage: 'TUF repository state is invalid.',
      });
    case 'TUF_ROOT_EXPIRED':
      return new DomainError({
        code: ErrorCode.TufRootExpired,
        httpStatus: 409,
        safeMessage: 'The current TUF root metadata is expired.',
      });
    case 'TUF_METADATA_EXPIRED':
      return new DomainError({
        code: ErrorCode.TufMetadataExpired,
        httpStatus: 409,
        safeMessage: 'TUF metadata has expired.',
      });
    case 'TUF_THRESHOLD_NOT_MET':
      return new DomainError({
        code: ErrorCode.TufThresholdNotMet,
        httpStatus: 409,
        safeMessage: 'TUF signature threshold was not met.',
      });
    case 'TUF_PQC_THRESHOLD_NOT_MET':
      return new DomainError({
        code: ErrorCode.TufPqcThresholdNotMet,
        httpStatus: 409,
        safeMessage: 'TUF signature threshold was not met by valid ML-DSA-65 signatures.',
      });
    case 'TUF_TARGETS_ROOT_MISMATCH':
      return new DomainError({
        code: ErrorCode.TufTargetsRootMismatch,
        httpStatus: 409,
        safeMessage: 'TUF targets metadata is not bound to the current root.',
      });
    case 'TUF_ARTIFACT_DIGEST_MISMATCH':
      return new DomainError({
        code: ErrorCode.TufArtifactDigestMismatch,
        httpStatus: 409,
        safeMessage: 'TUF metadata failed digest verification.',
      });
    case 'TUF_TARGETS_REPOSITORY_MISMATCH':
      return new DomainError({
        code: ErrorCode.TufTargetsRepositoryMismatch,
        httpStatus: 400,
        safeMessage: 'TUF target belongs to a different repository.',
      });
    case 'TUF_PUBLICATION_BINDING_INVALID':
      return new DomainError({
        code: ErrorCode.TufPublicationBindingInvalid,
        httpStatus: 409,
        safeMessage: 'TUF target publication binding is invalid.',
      });
    case 'TUF_TARGET_DIGEST_MISMATCH':
      return new DomainError({
        code: ErrorCode.TufTargetDigestMismatch,
        httpStatus: 409,
        safeMessage: 'TUF target digest does not match signed metadata.',
      });
    case 'TUF_TARGET_LENGTH_MISMATCH':
      return new DomainError({
        code: ErrorCode.TufTargetLengthMismatch,
        httpStatus: 409,
        safeMessage: 'TUF target length does not match signed metadata.',
      });
    case 'TUF_SNAPSHOT_META_INVALID':
      return new DomainError({
        code: ErrorCode.TufSnapshotMetaInvalid,
        httpStatus: 400,
        safeMessage: 'TUF snapshot metadata is invalid.',
      });
    case 'TUF_TIMESTAMP_META_INVALID':
      return new DomainError({
        code: ErrorCode.TufTimestampMetaInvalid,
        httpStatus: 400,
        safeMessage: 'TUF timestamp metadata is invalid.',
      });
    case 'TUF_SNAPSHOT_ROLE_NOT_CONFIGURED':
      return new DomainError({
        code: ErrorCode.TufSnapshotRoleNotConfigured,
        httpStatus: 409,
        safeMessage: 'Current TUF root does not configure a snapshot role.',
      });
    case 'TUF_TIMESTAMP_ROLE_NOT_CONFIGURED':
      return new DomainError({
        code: ErrorCode.TufTimestampRoleNotConfigured,
        httpStatus: 409,
        safeMessage: 'Current TUF root does not configure a timestamp role.',
      });
    case 'TUF_SNAPSHOT_METADATA_NOT_FOUND':
      return new DomainError({
        code: ErrorCode.TufSnapshotMetadataNotFound,
        httpStatus: 404,
        safeMessage: 'TUF snapshot metadata was not found.',
      });
    case 'TUF_TIMESTAMP_METADATA_NOT_FOUND':
      return new DomainError({
        code: ErrorCode.TufTimestampMetadataNotFound,
        httpStatus: 404,
        safeMessage: 'TUF timestamp metadata was not found.',
      });
    case 'TUF_SNAPSHOT_ROOT_MISMATCH':
      return new DomainError({
        code: ErrorCode.TufSnapshotRootMismatch,
        httpStatus: 409,
        safeMessage: 'TUF snapshot metadata is not bound to the current root.',
      });
    case 'TUF_TIMESTAMP_ROOT_MISMATCH':
      return new DomainError({
        code: ErrorCode.TufTimestampRootMismatch,
        httpStatus: 409,
        safeMessage: 'TUF timestamp metadata is not bound to the current root.',
      });
    case 'TUF_SNAPSHOT_TARGETS_MISMATCH':
      return new DomainError({
        code: ErrorCode.TufSnapshotTargetsMismatch,
        httpStatus: 409,
        safeMessage: 'TUF snapshot metadata is not bound to the current targets.',
      });
    case 'TUF_TIMESTAMP_SNAPSHOT_MISMATCH':
      return new DomainError({
        code: ErrorCode.TufTimestampSnapshotMismatch,
        httpStatus: 409,
        safeMessage: 'TUF timestamp metadata is not bound to the current snapshot.',
      });
    case 'TUF_SNAPSHOT_EXPIRY_INVALID':
      return new DomainError({
        code: ErrorCode.TufSnapshotExpiryInvalid,
        httpStatus: 409,
        safeMessage: 'TUF snapshot metadata has invalid expiry.',
      });
    case 'TUF_TIMESTAMP_EXPIRY_INVALID':
      return new DomainError({
        code: ErrorCode.TufTimestampExpiryInvalid,
        httpStatus: 409,
        safeMessage: 'TUF timestamp metadata has invalid expiry.',
      });
    case 'TUF_DELEGATED_METADATA_NOT_FOUND':
      return new DomainError({
        code: ErrorCode.TufDelegatedMetadataNotFound,
        httpStatus: 404,
        safeMessage: 'Delegated TUF targets metadata was not found.',
      });
    case 'TUF_DELEGATED_ROLE_MISMATCH':
      return new DomainError({
        code: ErrorCode.TufDelegatedRoleMismatch,
        httpStatus: 409,
        safeMessage: 'Delegated TUF targets metadata role binding is invalid.',
      });
    case 'TUF_DELEGATED_ROOT_MISMATCH':
      return new DomainError({
        code: ErrorCode.TufDelegatedRootMismatch,
        httpStatus: 409,
        safeMessage: 'Delegated TUF targets metadata is not bound to the current root.',
      });
    case 'TUF_DELEGATED_EXPIRY_INVALID':
      return new DomainError({
        code: ErrorCode.TufDelegatedExpiryInvalid,
        httpStatus: 409,
        safeMessage: 'Delegated TUF targets metadata has invalid expiry.',
      });
    case 'TUF_SNAPSHOT_ROLE_SET_MISMATCH':
      return new DomainError({
        code: ErrorCode.TufSnapshotRoleSetMismatch,
        httpStatus: 409,
        safeMessage: 'TUF snapshot metadata does not bind the active delegated targets roles.',
      });
    case 'TUF_SNAPSHOT_DELEGATED_MISMATCH':
      return new DomainError({
        code: ErrorCode.TufSnapshotDelegatedMismatch,
        httpStatus: 409,
        safeMessage: 'TUF snapshot metadata is not bound to the current delegated targets metadata.',
      });
    case 'TUF_DELEGATION_ROLE_AMBIGUOUS':
      return new DomainError({
        code: ErrorCode.TufDelegationRoleAmbiguous,
        httpStatus: 409,
        safeMessage: 'TUF delegated role is declared more than once.',
      });
    case 'TUF_DELEGATION_CYCLE':
      return new DomainError({
        code: ErrorCode.TufDelegationCycle,
        httpStatus: 409,
        safeMessage: 'TUF delegation graph contains a cycle.',
      });
    case 'TUF_DELEGATION_DEPTH_EXCEEDED':
      return new DomainError({
        code: ErrorCode.TufDelegationDepthExceeded,
        httpStatus: 409,
        safeMessage: 'TUF delegation depth exceeds the profile limit.',
      });
    case 'TUF_DELEGATION_ROLE_LIMIT':
      return new DomainError({
        code: ErrorCode.TufDelegationRoleLimit,
        httpStatus: 409,
        safeMessage: 'TUF delegation role count exceeds the profile limit.',
      });
    case 'TUF_TARGETS_ROLE_MISMATCH':
      return new DomainError({
        code: ErrorCode.TufTargetsRoleMismatch,
        httpStatus: 409,
        safeMessage: 'Top-level TUF targets metadata must not declare a delegated role.',
      });
    case 'TUF_MIRRORS_METADATA_INVALID':
      return new DomainError({
        code: ErrorCode.TufMirrorsMetadataInvalid,
        httpStatus: 400,
        safeMessage: 'TUF mirrors metadata is invalid.',
      });
    case 'TUF_MIRROR_INVALID':
      return new DomainError({
        code: ErrorCode.TufMirrorInvalid,
        httpStatus: 400,
        safeMessage: 'TUF mirror entry is invalid.',
      });
    case 'TUF_MIRRORS_COUNT_EXCEEDED':
      return new DomainError({
        code: ErrorCode.TufMirrorsCountExceeded,
        httpStatus: 400,
        safeMessage: 'TUF mirrors metadata exceeds the mirror limit.',
      });
    case 'TUF_MIRRORS_ROOT_MISMATCH':
      return new DomainError({
        code: ErrorCode.TufMirrorsRootMismatch,
        httpStatus: 409,
        safeMessage: 'TUF mirrors metadata is not bound to the current root.',
      });
    case 'TUF_MIRRORS_EXPIRY_INVALID':
      return new DomainError({
        code: ErrorCode.TufMirrorsExpiryInvalid,
        httpStatus: 409,
        safeMessage: 'TUF mirrors metadata has invalid expiry.',
      });
    case 'TUF_MIRRORS_ROLE_NOT_CONFIGURED':
      return new DomainError({
        code: ErrorCode.TufMirrorsRoleNotConfigured,
        httpStatus: 409,
        safeMessage: 'Current TUF root does not configure a mirrors role.',
      });
    default:
      return null;
  }
}
