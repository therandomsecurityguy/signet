// Conformance runner: the registry core must produce the corpus verdicts.
//
// The core's detached-signature and inclusion-proof verifiers are the
// functions every client mirrors; this runner exercises them directly so a
// core-side regression fails CI even when all three clients still agree
// with each other. Envelope/provenance verdict logic lives in the clients
// (the core verifies signatures at attach time); those kinds run against
// the SDK, CLI, and Python runners.
import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as path from 'node:path';

import {
  verifyDetachedSignatureBytes,
  verifyRfc6962InclusionProof,
} from '../../../registry/application/services/default-registry-service.js';

type CorpusVector = {
  id: string;
  name: string;
  kind: string;
  input: Record<string, unknown>;
  expected: Record<string, unknown>;
  notes?: string;
};

const corpusPath = path.resolve('../../security/verification-vectors/vectors.json');
const corpus = (JSON.parse(readFileSync(corpusPath, 'utf8')) as { vectors: CorpusVector[] }).vectors;

function jcs(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(jcs).join(',')}]`;
  const entries = Object.keys(value as Record<string, unknown>)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${jcs((value as Record<string, unknown>)[key])}`);
  return `{${entries.join(',')}}`;
}

function vectorId(vector: CorpusVector): string {
  const canonical = jcs({ name: vector.name, kind: vector.kind, input: vector.input });
  return createHash('sha256').update(canonical, 'utf8').digest('hex').slice(0, 16);
}

const applicable = corpus.filter(
  (vector) => vector.kind === 'detached_signature' || vector.kind === 'inclusion_proof',
);

describe('verification conformance corpus (registry core)', () => {
  it('corpus ids match their inputs (no hand-edited vectors)', () => {
    for (const vector of corpus) {
      expect(vectorId(vector), vector.name).toBe(vector.id);
    }
  });

  for (const vector of applicable) {
    it(`${vector.kind}: ${vector.name}`, () => {
      const input = vector.input;
      let observed: Record<string, unknown>;
      if (vector.kind === 'detached_signature') {
        // The core stores trusted keys as PEM (createTrustedPublicKey
        // normalizes whitespace, not encoding); base64-of-PEM normalization
        // is a client-side resolver concern. Apply the same documented
        // normalization the clients use so the corpus exercises the core's
        // crypto over the same key material (see MAPPING.md).
        const rawPem = input['public_key_pem'] as string;
        const publicKeyPem = rawPem.includes('BEGIN')
          ? rawPem
          : Buffer.from(rawPem, 'base64').toString('utf8');
        observed = {
          valid: verifyDetachedSignatureBytes({
            algorithm: input['algorithm'] as string,
            public_key_pem: publicKeyPem,
            message: input['message'] as string,
            signature: input['signature'] as string,
          }),
        };
      } else {
        observed = {
          valid: verifyRfc6962InclusionProof({
            leaf_hash: Buffer.from(input['leaf_hash_hex'] as string, 'hex'),
            leaf_index: input['leaf_index'] as number,
            tree_size: input['tree_size'] as number,
            proof_hashes: (input['proof_hashes_hex'] as string[]).map((h) => `hex:${h}`),
            expected_root_hash: `hex:${input['root_hash_hex'] as string}`,
          }),
        };
      }
      expect(observed, vector.notes ?? vector.name).toEqual(vector.expected);
    });
  }
});