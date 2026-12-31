/**
 * Versioned transparency-log witness policies.
 *
 * Policies are API-only immutable CAS artifacts linked to a log with
 * monotonic policy versions. Evaluation is additive: built-in witness trust,
 * revocation, distinctness, key-window, and quorum checks always apply, and a
 * policy can only add requirements (quorum subset/algorithm constraints and
 * checkpoint freshness) — never weaken them.
 */

import { canonicalJsonString } from './canonical-json.js';

export const WITNESS_POLICY_TYPE = 'signet.witness-policy.v1';
export const WITNESS_POLICY_MAX_REQUIRED_QUORUM = 1000;
export const WITNESS_POLICY_MAX_WITNESS_IDS = 200;
export const WITNESS_POLICY_MAX_ALGORITHMS = 20;
export const WITNESS_POLICY_MAX_CHECKPOINT_AGE_SECONDS = 365 * 86_400;
export const WITNESS_POLICY_SUPPORTED_ALGORITHMS = [
  'ed25519',
  'ed448',
  'ecdsa-p256-sha256',
  'ecdsa-sha384',
  'ecdsa-p384-sha384',
  'rsa-sha256',
  'ml-dsa-65',
] as const;

export type NormalizedTransparencyWitnessPolicy = {
  required_quorum: number;
  allowed_witness_ids: string[];
  allowed_witness_algorithms: string[];
  max_checkpoint_age_seconds: number | null;
};

export class WitnessPolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WitnessPolicyError';
  }
}

export function normalizeTransparencyWitnessPolicy(raw: unknown): NormalizedTransparencyWitnessPolicy {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new WitnessPolicyError('Witness policy must be an object.');
  }
  const record = raw as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (
      key !== 'required_quorum' &&
      key !== 'allowed_witness_ids' &&
      key !== 'allowed_witness_algorithms' &&
      key !== 'max_checkpoint_age_seconds'
    ) {
      throw new WitnessPolicyError(`Witness policy has unexpected field ${key}.`);
    }
  }
  const requiredQuorum = record['required_quorum'];
  if (
    typeof requiredQuorum !== 'number' ||
    !Number.isInteger(requiredQuorum) ||
    requiredQuorum < 1 ||
    requiredQuorum > WITNESS_POLICY_MAX_REQUIRED_QUORUM
  ) {
    throw new WitnessPolicyError(
      `Witness policy required_quorum must be an integer between 1 and ${WITNESS_POLICY_MAX_REQUIRED_QUORUM}.`,
    );
  }
  const allowedWitnessIds: string[] = [];
  if (record['allowed_witness_ids'] !== undefined) {
    if (
      !Array.isArray(record['allowed_witness_ids']) ||
      record['allowed_witness_ids'].length > WITNESS_POLICY_MAX_WITNESS_IDS
    ) {
      throw new WitnessPolicyError(
        `Witness policy allowed_witness_ids must be an array of at most ${WITNESS_POLICY_MAX_WITNESS_IDS} ids.`,
      );
    }
    for (const value of record['allowed_witness_ids']) {
      if (
        typeof value !== 'string' ||
        value.length < 1 ||
        value.length > 500 ||
        /[\x00-\x1f\x7f]/.test(value)
      ) {
        throw new WitnessPolicyError('Witness policy contains an invalid witness id.');
      }
      if (!allowedWitnessIds.includes(value)) allowedWitnessIds.push(value);
    }
    allowedWitnessIds.sort();
  }
  const allowedAlgorithms: string[] = [];
  if (record['allowed_witness_algorithms'] !== undefined) {
    if (
      !Array.isArray(record['allowed_witness_algorithms']) ||
      record['allowed_witness_algorithms'].length > WITNESS_POLICY_MAX_ALGORITHMS
    ) {
      throw new WitnessPolicyError(
        `Witness policy allowed_witness_algorithms must be an array of at most ${WITNESS_POLICY_MAX_ALGORITHMS} algorithms.`,
      );
    }
    for (const value of record['allowed_witness_algorithms']) {
      if (
        typeof value !== 'string' ||
        !(WITNESS_POLICY_SUPPORTED_ALGORITHMS as readonly string[]).includes(value)
      ) {
        throw new WitnessPolicyError('Witness policy contains an unsupported witness key algorithm.');
      }
      if (!allowedAlgorithms.includes(value)) allowedAlgorithms.push(value);
    }
    allowedAlgorithms.sort();
  }
  let maxCheckpointAgeSeconds: number | null = null;
  if (record['max_checkpoint_age_seconds'] !== undefined) {
    const value = record['max_checkpoint_age_seconds'];
    if (
      typeof value !== 'number' ||
      !Number.isInteger(value) ||
      value < 1 ||
      value > WITNESS_POLICY_MAX_CHECKPOINT_AGE_SECONDS
    ) {
      throw new WitnessPolicyError(
        `Witness policy max_checkpoint_age_seconds must be an integer between 1 and ${WITNESS_POLICY_MAX_CHECKPOINT_AGE_SECONDS}.`,
      );
    }
    maxCheckpointAgeSeconds = value;
  }
  return {
    required_quorum: requiredQuorum,
    allowed_witness_ids: allowedWitnessIds,
    allowed_witness_algorithms: allowedAlgorithms,
    max_checkpoint_age_seconds: maxCheckpointAgeSeconds,
  };
}

export function witnessPolicyCanonicalString(policy: NormalizedTransparencyWitnessPolicy): string {
  return canonicalJsonString(policy);
}

export function witnessPolicyEnvelope(input: {
  log_id: string;
  policy_version: number;
  policy: NormalizedTransparencyWitnessPolicy;
  created_by: string;
  created_at: string;
}): string {
  return canonicalJsonString({
    type: WITNESS_POLICY_TYPE,
    log_id: input.log_id,
    policy_version: input.policy_version,
    policy: input.policy,
    created_by: input.created_by,
    created_at: input.created_at,
  });
}
