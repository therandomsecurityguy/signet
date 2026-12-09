// Conformance runner: the operator CLI must produce the corpus verdicts.
// The runner module is mirrored from client/registry-sdk/tests (the CLI
// keeps its own copy, like its verify module); the corpus itself is shared.
//
// The CLI's verify module has no inclusion-proof helper (the operator
// consumes the registry's proof endpoint), so inclusion_proof vectors are
// skipped here — they run against the registry core (service/api runner),
// the TS SDK, and the Python SDK. See MAPPING.md.
import { describe, expect, it } from 'vitest';

import {
  verifyDetachedSignature,
  verifyEnvelopeSignatures,
  verifyProvenanceSignature,
} from '../src/clients/verify.js';
import { loadCorpus, runVector, vectorId } from './vectors-runner.js';

const corpus = loadCorpus(import.meta.url);
const applicable = corpus.filter((vector) => vector.kind !== 'inclusion_proof');

describe('verification conformance corpus (operator CLI)', () => {
  it('corpus ids match their inputs (no hand-edited vectors)', () => {
    for (const vector of corpus) {
      expect(vectorId(vector), vector.name).toBe(vector.id);
    }
  });

  for (const vector of applicable) {
    it(`${vector.kind}: ${vector.name}`, () => {
      const observed = runVector(vector, {
        detached: verifyDetachedSignature,
        envelope: verifyEnvelopeSignatures,
        inclusion: () => {
          throw new Error('inclusion_proof vectors are not applicable to the CLI');
        },
        provenance: verifyProvenanceSignature,
      });
      expect(observed, vector.notes ?? vector.name).toEqual(vector.expected);
    });
  }
});