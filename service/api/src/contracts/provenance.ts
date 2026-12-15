import { z } from 'zod';

export const ProvenanceActivitySchema = z.object({
  task_urn: z.string(),
  operation: z.string(),
  status: z.string(),
  occurred_at: z.string().optional(),
  actor: z.string().optional(),
  used: z.array(z.object({ urn: z.string(), entity_type: z.string().optional() })),
  associated_agents: z.array(
    z.object({ urn: z.string(), agent_name: z.string().optional(), role: z.string().optional() }),
  ),
});

export const ProvenanceEvidenceSchema = z.object({
  /** SHA-256 over the RDFC-1.0 canonical N-Quads of the provenance export. */
  canonical_rdf_sha256: z.string(),
  /** Fetch the canonical bytes via `GET /v1/artifacts/{sha256}`. */
  canonical_rdf_artifact_urn: z.string(),
});

export const CreateProvenanceSignatureInputSchema = z
  .object({
    signer: z.string().min(1).max(200),
    // Trusted-key signatures carry key_ref/algorithm/signature; keyless
    // (sigstore) signatures carry a bundle plus a prepared record instead.
    key_ref: z.string().min(1).max(500).optional(),
    algorithm: z.string().min(1).max(100).optional(),
    signature: z.string().min(1).max(20_000).optional(),
    /**
     * Optional explicit digest the signature was produced over; must equal the
     * current canonical export digest (stale payloads are rejected — re-fetch
     * the provenance and re-sign).
     */
    provenance_sha256: z
      .string()
      .regex(/^[0-9a-f]{64}$/)
      .optional(),
    /**
     * Keyless (sigstore/Fulcio) bundle over the pinned canonical N-Quads.
     * Requires `prepared_provenance_urn` from `prepare-provenance-signature`.
     */
    keyless_bundle: z.record(z.string(), z.unknown()).optional(),
    prepared_provenance_urn: z.string().min(1).max(1_000).optional(),
  })
  .superRefine((input, ctx) => {
    const keyed = Boolean(input.key_ref && input.algorithm && input.signature);
    if (!keyed && input.keyless_bundle === undefined) {
      ctx.addIssue({
        code: 'custom',
        message: 'Provenance signatures require key_ref, algorithm, and signature, or a keyless_bundle.',
      });
    }
    if (input.keyless_bundle !== undefined && !input.prepared_provenance_urn) {
      ctx.addIssue({
        code: 'custom',
        message: 'Keyless provenance signatures require prepared_provenance_urn from prepare-provenance-signature.',
      });
    }
  });

// Pinned canonical provenance export digest for sign-then-attach (keyless).
export const PreparedProvenanceSignatureSchema = z.object({
  prepared_provenance_urn: z.string(),
  publication_urn: z.string(),
  expires_at: z.string(),
  provenance_sha256: z.string(),
  canonical_rdf_artifact_urn: z.string(),
});

export const ProvenanceSignatureRecordSchema = z.object({
  artifact_urn: z.string(),
  sha256: z.string().optional(),
  signer: z.string(),
  key_ref: z.string(),
  algorithm: z.string(),
  signed_at: z.string(),
  provenance_sha256: z.string(),
  signature: z.string(),
  keyless: z.object({ identity: z.string(), issuer: z.string() }).optional(),
});

export const CreateProvenanceSignatureOutputSchema = z.object({
  provenance_signature: ProvenanceSignatureRecordSchema,
  created: z.boolean(),
});

export const ProvenanceSignatureVerificationSchema = z.object({
  artifact_urn: z.string(),
  signer: z.string(),
  key_ref: z.string(),
  algorithm: z.string(),
  signed_at: z.string(),
  provenance_sha256: z.string(),
  artifact_present: z.boolean(),
  trusted_public_key_resolved: z.boolean(),
  key_trusted_at_signing: z.boolean().optional(),
  key_trust_status: z.string().optional(),
  /** Keyless signatures: server-side bundle verification anchored at the registry-witnessed attach time. */
  keyless: z
    .object({
      identity: z.string().optional(),
      issuer: z.string().optional(),
      verified: z.boolean(),
      failure_kind: z.string().optional(),
      error: z.string().optional(),
      certificate_chain_pem: z.string().optional(),
      validity_evaluated_at: z.string().optional(),
      tlog: z
        .object({
          present: z.boolean(),
          verified: z.boolean(),
          body_bound: z.boolean(),
          integrated_time_verified: z.boolean(),
          log_index: z.number().optional(),
          integrated_time: z.string().optional(),
          failure_kind: z.string().optional(),
          error: z.string().optional(),
        })
        .optional(),
    })
    .optional(),
  cryptographic_verification_passed: z.boolean(),
  digest_matches_current: z.boolean(),
  /** `stale` = verified over an earlier, still-retrievable export (provenance grew since). */
  verdict: z.enum(['valid', 'invalid', 'stale']),
});

export const ProvenanceOutputSchema = z.object({
  entity: z.object({ urn: z.string(), entity_type: z.string() }),
  derivation_chain: z.array(
    z.object({
      version_urn: z.string(),
      was_derived_from: z.array(z.string()),
      activities: z.array(ProvenanceActivitySchema),
    }),
  ),
  replay: z.array(
    z.object({
      occurred_at: z.string().optional(),
      operation: z.string(),
      actor: z.string().optional(),
      version_urn: z.string(),
      status: z.string(),
    }),
  ),
  evidence: ProvenanceEvidenceSchema,
  provenance_signatures: z.array(ProvenanceSignatureVerificationSchema),
  /** True when at least one signature exists and none is `invalid` (stale is acceptable). */
  all_provenance_signatures_verified: z.boolean(),
  /** True when at least one signature verifies over exactly the current export. */
  current_provenance_signed: z.boolean(),
});

/**
 * JSON-LD representation of the same graph (`?format=jsonld`): @type carries
 * the rdf:type IRIs; other predicates are compacted under the prov:/sg:
 * prefixes. Derived from the same triple list as the canonical N-Quads.
 */
export const ProvenanceJsonLdSchema = z.object({
  '@context': z.object({ prov: z.string(), sg: z.string() }),
  '@graph': z.array(z.object({ '@id': z.string() }).catchall(z.unknown())),
});

export type ProvenanceOutput = z.infer<typeof ProvenanceOutputSchema>;
