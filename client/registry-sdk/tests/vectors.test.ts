// Conformance runner: the TypeScript SDK must produce the corpus verdicts.
import { describe, expect, it } from 'vitest';

import {
  verifyDetachedSignature,
  verifyEnvelopeSignatures,
  verifyProvenanceSignature,
  verifyRfc6962InclusionProof,
} from '../src/index.js';
import { loadCorpus, runVector, vectorId } from './vectors-runner.js';

const corpus = loadCorpus(import.meta.url);

describe('verification conformance corpus (TS SDK)', () => {
  it('corpus ids match their inputs (no hand-edited vectors)', () => {
    for (const vector of corpus) {
      expect(vectorId(vector), vector.name).toBe(vector.id);
    }
  });

  for (const vector of corpus) {
    it(`${vector.kind}: ${vector.name}`, () => {
      const observed = runVector(vector, {
        detached: verifyDetachedSignature,
        envelope: verifyEnvelopeSignatures,
        inclusion: verifyRfc6962InclusionProof,
        provenance: verifyProvenanceSignature,
      });
      expect(observed, vector.notes ?? vector.name).toEqual(vector.expected);
    });
  }
});