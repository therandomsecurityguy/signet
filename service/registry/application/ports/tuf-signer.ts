import type { TufRole } from './tuf-metadata.js';

/**
 * Strict external TUF signer protocol (`signet-tuf-signer-v1`).
 *
 * The registry sends the exact canonical `signed` object (and its canonical
 * JCS SHA-256), the authorized role key IDs/threshold context, and a
 * deterministic request ID. The signer returns detached signatures and
 * optional audit metadata; it never receives or returns private key material.
 * Signer output is untrusted input: the registry verifies every returned
 * signature against the repository's current trusted root role keys and PQC
 * policy before accepting any metadata.
 */
export const TUF_SIGNER_PROTOCOL = 'signet-tuf-signer-v1' as const;

export type TufSignerRole = TufRole;

export type TufSignerRequest = {
  protocol: typeof TUF_SIGNER_PROTOCOL;
  /** Deterministic request identifier derived from the signing inputs. */
  request_id: string;
  repository_id: string;
  role: TufSignerRole;
  /** Complete canonical JSON `signed` object to authenticate. */
  signed: Record<string, unknown>;
  /** SHA-256 of the canonical JSON `signed` bytes. */
  signed_sha256: string;
  /** Expiry carried by the signed metadata. */
  expires: string;
  /** Authorized role key IDs from the current trusted root. */
  keyids: string[];
  /** Role signature threshold from the current trusted root. */
  threshold: number;
  /** Deployment PQC policy the returned signatures must satisfy. */
  require_pqc: boolean;
};

export type TufSignerSignature = {
  keyid: string;
  sig: string;
};

/** Informational signer audit metadata (never trusted for verification). */
export type TufSignerMetadata = {
  key_refs?: string[];
  algorithms?: string[];
  signed_at?: string;
};

export type TufSignerResponse = {
  protocol: typeof TUF_SIGNER_PROTOCOL;
  request_id: string;
  signatures: TufSignerSignature[];
  signer?: TufSignerMetadata;
};

/** External signing/key-custody port. Implementations own key custody. */
export interface TufSigner {
  sign(request: TufSignerRequest): Promise<TufSignerResponse>;
}
