// Shared runner for the verification conformance corpus
// (security/verification-vectors/vectors.json). Each client package has a
// thin tests/vectors.test.ts that imports this module and passes its own
// verify functions; the registry-core runner
// (service/api/tests/unit/verification-vectors.test.ts) has its own copy of
// the dispatch because it exercises the core's internal functions.
//
// The corpus freezes verdicts across implementations: if one client accepts
// what another rejects, one of the CI jobs fails.

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

export type CorpusVector = {
  id: string;
  name: string;
  kind: 'detached_signature' | 'envelope' | 'inclusion_proof' | 'provenance_signature';
  input: Record<string, unknown>;
  expected: Record<string, unknown>;
  notes?: string;
};

export function loadCorpus(repoRelativeAnchor: string): CorpusVector[] {
  // Anchor: import.meta.url of the calling test file. Walk up to the repo
  // root (the directory containing security/verification-vectors).
  let dir = path.dirname(fileURLToPath(repoRelativeAnchor));
  for (let i = 0; i < 8; i += 1) {
    const candidate = path.join(dir, 'security', 'verification-vectors', 'vectors.json');
    try {
      const corpus = JSON.parse(readFileSync(candidate, 'utf8')) as { vectors: CorpusVector[] };
      return corpus.vectors;
    } catch {
      dir = path.dirname(dir);
    }
  }
  throw new Error('verification-vectors corpus not found from ' + repoRelativeAnchor);
}

/** Recompute a vector id exactly like gen_vectors.py (JCS over ASCII-safe payloads). */
export function vectorId(vector: CorpusVector): string {
  const jcs = (value: unknown): string => {
    if (value === null || typeof value !== 'object') return JSON.stringify(value);
    if (Array.isArray(value)) return `[${value.map(jcs).join(',')}]`;
    const entries = Object.keys(value as Record<string, unknown>)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${jcs((value as Record<string, unknown>)[key])}`);
    return `{${entries.join(',')}}`;
  };
  const canonical = jcs({ name: vector.name, kind: vector.kind, input: vector.input });
  return createHash('sha256').update(canonical, 'utf8').digest('hex').slice(0, 16);
}

export type VerifyFns = {
  detached: (input: { algorithm: string; publicKeyPem: string; message: string | Uint8Array; signature: string }) => boolean;
  envelope: (input: {
    envelope: {
      canonical_json: string;
      canonical_json_sha256: string;
      canonical_rdf_sha256?: string | undefined;
      detached_signatures: Array<{
        key_ref: string;
        algorithm: string;
        signed_payload?: 'canonical_json' | 'canonical_rdf' | undefined;
        envelope_sha256: string;
        signature: string;
      }>;
    };
    canonicalRdfBytes?: Uint8Array | undefined;
    resolvePublicKey: (keyRef: string) => string | undefined;
  }) => {
    canonical_json_sha256_matches: boolean;
    canonical_rdf_sha256_matches?: boolean | undefined;
    all_signatures_valid: boolean;
    signatures: Array<{ digest_matches: boolean; signature_valid: boolean }>;
  };
  inclusion: (input: {
    leafHash: Uint8Array;
    leafIndex: number;
    treeSize: number;
    proofHashes: Uint8Array[];
    rootHash: Uint8Array;
  }) => boolean;
  provenance: (input: {
    canonicalRdfBytes: Uint8Array | string;
    currentProvenanceSha256?: string;
    signature: { key_ref: string; algorithm: string; provenance_sha256: string; signature: string };
    resolvePublicKey: (keyRef: string) => string | undefined;
  }) => { digest_matches: boolean; signature_valid: boolean; verdict: string };
};

/** Run one vector against an implementation, returning the observed verdict. */
export function runVector(vector: CorpusVector, fns: VerifyFns): Record<string, unknown> {
  const input = vector.input;
  switch (vector.kind) {
    case 'detached_signature':
      return {
        valid: fns.detached({
          algorithm: input['algorithm'] as string,
          publicKeyPem: input['public_key_pem'] as string,
          message: input['message'] as string,
          signature: input['signature'] as string,
        }),
      };
    case 'envelope': {
      const keys = (input['trusted_keys'] ?? {}) as Record<string, string>;
      const rdfHex = input['canonical_rdf_bytes_hex'] as string | undefined;
      const result = fns.envelope({
        envelope: input['envelope'] as Parameters<VerifyFns['envelope']>[0]['envelope'],
        ...(rdfHex !== undefined ? { canonicalRdfBytes: Buffer.from(rdfHex, 'hex') } : {}),
        resolvePublicKey: (keyRef) => keys[keyRef],
      });
      const observed: Record<string, unknown> = {
        canonical_json_sha256_matches: result.canonical_json_sha256_matches,
        all_signatures_valid: result.all_signatures_valid,
        signatures: result.signatures.map((s) => ({
          digest_matches: s.digest_matches,
          signature_valid: s.signature_valid,
        })),
      };
      if ('canonical_rdf_sha256_matches' in vector.expected) {
        observed['canonical_rdf_sha256_matches'] = result.canonical_rdf_sha256_matches ?? null;
      }
      return observed;
    }
    case 'inclusion_proof':
      return {
        valid: fns.inclusion({
          leafHash: Buffer.from(input['leaf_hash_hex'] as string, 'hex'),
          leafIndex: input['leaf_index'] as number,
          treeSize: input['tree_size'] as number,
          proofHashes: (input['proof_hashes_hex'] as string[]).map((h) => Buffer.from(h, 'hex')),
          rootHash: Buffer.from(input['root_hash_hex'] as string, 'hex'),
        }),
      };
    case 'provenance_signature': {
      const keys = (input['trusted_keys'] ?? {}) as Record<string, string>;
      const current = input['current_provenance_sha256'] as string | undefined;
      const result = fns.provenance({
        canonicalRdfBytes: Buffer.from(input['canonical_rdf_bytes_hex'] as string, 'hex'),
        ...(current !== undefined ? { currentProvenanceSha256: current } : {}),
        signature: input['signature'] as Parameters<VerifyFns['provenance']>[0]['signature'],
        resolvePublicKey: (keyRef) => keys[keyRef],
      });
      return {
        digest_matches: result.digest_matches,
        signature_valid: result.signature_valid,
        verdict: result.verdict,
      };
    }
    default:
      throw new Error(`unknown vector kind: ${vector.kind}`);
  }
}