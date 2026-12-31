/**
 * Bounded sidecar witness-agent mode (attestation only).
 *
 * With an operator-provided witness identity and private key (loaded from
 * deployment secrets at runtime; never persisted to graph/CAS), the agent
 * observes configured logs through the registry's authoritative verification
 * endpoint, refuses untrusted/revoked/invalid checkpoints and policy-excluded
 * witness identities, then submits a detached witness attestation over the
 * current checkpoint body through the API-only checkpoint route. The registry
 * still verifies witness attachment, trust, key windows, policy, and the
 * attestation signature fail-closed.
 */

import { createPrivateKey, sign as signBytes, type KeyObject } from 'node:crypto';

import { fetchWithRetry } from './fetch-with-retry.js';

export type WitnessAgentResult = {
  logId: string;
  status: 'attested' | 'already_witnessed' | 'skipped' | 'failed';
  detail: string;
  treeSize?: number;
};

export type WitnessAgentInput = {
  apiOrigin: string;
  apiToken: string;
  witnessId: string;
  privateKeyPem: string;
  algorithm?: 'ed25519' | 'ecdsa-p256-sha256';
  logIds: string[];
  maxSubmissions?: number;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
};

export const MAX_WITNESS_AGENT_LOGS = 32;
export const MAX_WITNESS_AGENT_SUBMISSIONS = 64;

function requireSafeString(value: unknown, max: number, label: string): string {
  if (
    typeof value !== 'string' ||
    value.length < 1 ||
    value.length > max ||
    /[\x00-\x1f\x7f]/.test(value)
  ) {
    throw new Error(`invalid witness agent ${label}`);
  }
  return value;
}

function requirePositiveInt(value: unknown, max: number, label: string): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1 || value > max) {
    throw new Error(`witness agent ${label} must be between 1 and ${max}`);
  }
  return value;
}

function loadSigningKey(input: {
  privateKeyPem: string;
  algorithm: 'ed25519' | 'ecdsa-p256-sha256';
}): KeyObject {
  if (
    typeof input.privateKeyPem !== 'string' ||
    input.privateKeyPem.length < 1 ||
    input.privateKeyPem.length > 32_768 ||
    !input.privateKeyPem.includes('PRIVATE KEY')
  ) {
    throw new Error('witness agent private key must be a PEM private key');
  }
  const key = createPrivateKey(input.privateKeyPem);
  if (input.algorithm === 'ed25519') {
    if (key.asymmetricKeyType !== 'ed25519') {
      throw new Error('witness agent private key does not match ed25519');
    }
  } else if (
    key.asymmetricKeyType !== 'ec' ||
    key.asymmetricKeyDetails?.namedCurve !== 'prime256v1'
  ) {
    throw new Error('witness agent private key does not match ecdsa-p256-sha256');
  }
  return key;
}

export async function runWitnessAgent(input: WitnessAgentInput): Promise<WitnessAgentResult[]> {
  const origin = input.apiOrigin.replace(/\/+$/, '');
  let originUrl: URL;
  try {
    originUrl = new URL(origin);
  } catch {
    throw new Error('invalid witness agent registry API origin');
  }
  if (
    (originUrl.protocol !== 'http:' && originUrl.protocol !== 'https:') ||
    originUrl.username ||
    originUrl.password ||
    originUrl.search ||
    originUrl.hash
  ) {
    throw new Error('invalid witness agent registry API origin');
  }
  const apiToken = requireSafeString(input.apiToken, 4096, 'API token');
  const witnessId = requireSafeString(input.witnessId, 500, 'witness id');
  if (/\s/.test(witnessId)) throw new Error('invalid witness agent witness id');
  const algorithm = input.algorithm ?? 'ed25519';
  if (algorithm !== 'ed25519' && algorithm !== 'ecdsa-p256-sha256') {
    throw new Error('witness agent algorithm must be ed25519 or ecdsa-p256-sha256');
  }
  const maxSubmissions = requirePositiveInt(
    input.maxSubmissions ?? 32,
    MAX_WITNESS_AGENT_SUBMISSIONS,
    'max submissions',
  );
  if (
    !Array.isArray(input.logIds) ||
    input.logIds.length < 1 ||
    input.logIds.length > MAX_WITNESS_AGENT_LOGS
  ) {
    throw new Error(`witness agent logIds must contain 1..${MAX_WITNESS_AGENT_LOGS} log ids`);
  }
  const logIds = [...new Set(input.logIds.map((logId) => requireSafeString(logId, 500, 'log id')))].sort();
  const privateKey = loadSigningKey({ privateKeyPem: input.privateKeyPem, algorithm });
  const fetchImpl = input.fetchImpl ?? fetch;
  const timeoutMs = input.timeoutMs ?? 10_000;
  const results: WitnessAgentResult[] = [];
  let submissions = 0;

  for (const logId of logIds) {
    try {
      const verificationResponse = await fetchWithRetry(
        `${origin}/v1/transparency-logs/${encodeURIComponent(logId)}/verification`,
        {
          redirect: 'error',
          headers: {
            accept: 'application/json',
            authorization: `Bearer ${apiToken}`,
          },
        },
        { timeoutMs, retries: 1 },
        fetchImpl,
      );
      if (!verificationResponse.ok) {
        results.push({
          logId,
          status: 'failed',
          detail: `verification returned ${verificationResponse.status}`,
        });
        continue;
      }
      const verification = (await verificationResponse.json().catch(() => null)) as Record<string, unknown> | null;
      if (!verification || typeof verification !== 'object') {
        results.push({ logId, status: 'failed', detail: 'verification response is not valid JSON' });
        continue;
      }
      const transparencyLog = verification['transparency_log'] as
        | { transparency_log?: { properties?: Record<string, unknown> }; current_checkpoint?: Record<string, unknown> }
        | undefined;
      const properties = transparencyLog?.transparency_log?.properties;
      const trustStatus = properties?.['trust_status'];
      const witnessChecks = Array.isArray(verification['witness_checks'])
        ? (verification['witness_checks'] as Array<Record<string, unknown>>)
        : [];
      if (witnessChecks.some((check) => check['witness_id'] === witnessId && check['verification_status'] === 'verified')) {
        results.push({ logId, status: 'already_witnessed', detail: 'witness already has verified evidence for the current checkpoint' });
        continue;
      }
      if (trustStatus === 'revoked' || verification['verification_status'] === 'log_revoked') {
        results.push({ logId, status: 'failed', detail: 'transparency log is revoked' });
        continue;
      }
      if (trustStatus !== 'trusted' || verification['verification_status'] === 'log_untrusted') {
        results.push({ logId, status: 'failed', detail: 'transparency log is not trusted' });
        continue;
      }
      if (
        verification['checkpoint_signature_valid'] !== true ||
        verification['trusted_checkpoint_key_resolved'] !== true ||
        verification['checkpoint_consistency_verified'] !== true
      ) {
        results.push({ logId, status: 'failed', detail: 'checkpoint verification is not clean' });
        continue;
      }
      const status = verification['verification_status'];
      if (
        status === 'missing_checkpoint' ||
        status === 'missing_checkpoint_key' ||
        status === 'checkpoint_signature_invalid' ||
        status === 'consistency_failure'
      ) {
        results.push({ logId, status: 'failed', detail: `verification status is ${String(status)}` });
        continue;
      }
      const checkpoint = transparencyLog?.current_checkpoint;
      const checkpointBody = checkpoint?.['checkpoint_body'];
      const checkpointSignature = checkpoint?.['checkpoint_signature'];
      const treeSize = checkpoint?.['tree_size'];
      if (
        typeof checkpointBody !== 'string' ||
        checkpointBody.length < 1 ||
        typeof checkpointSignature !== 'string' ||
        checkpointSignature.length < 1 ||
        typeof treeSize !== 'number'
      ) {
        results.push({ logId, status: 'failed', detail: 'current checkpoint is missing or malformed' });
        continue;
      }
      if (verification['witness_policy'] && typeof verification['witness_policy'] === 'object') {
        const policy = verification['witness_policy'] as Record<string, unknown>;
        const allowedIds = Array.isArray(policy['allowed_witness_ids'])
          ? (policy['allowed_witness_ids'] as unknown[])
          : [];
        if (allowedIds.length > 0 && !allowedIds.includes(witnessId)) {
          results.push({ logId, status: 'skipped', detail: 'witness is excluded by the active witness policy', treeSize });
          continue;
        }
        const allowedAlgorithms = Array.isArray(policy['allowed_witness_algorithms'])
          ? (policy['allowed_witness_algorithms'] as unknown[])
          : [];
        if (allowedAlgorithms.length > 0 && !allowedAlgorithms.includes(algorithm)) {
          results.push({ logId, status: 'skipped', detail: 'witness key algorithm is excluded by the active witness policy', treeSize });
          continue;
        }
      }
      if (submissions >= maxSubmissions) {
        results.push({ logId, status: 'failed', detail: 'witness agent submission cap reached', treeSize });
        continue;
      }
      const signatureBytes =
        algorithm === 'ed25519'
          ? signBytes(null, Buffer.from(checkpointBody, 'utf8'), privateKey)
          : signBytes('sha256', Buffer.from(checkpointBody, 'utf8'), privateKey);
      const signature = `base64:${signatureBytes.toString('base64')}`;
      const submit = await fetchWithRetry(
        `${origin}/v1/transparency-logs/${encodeURIComponent(logId)}/checkpoints`,
        {
          method: 'POST',
          redirect: 'error',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${apiToken}`,
          },
          body: JSON.stringify({
            checkpoint_body: checkpointBody,
            checkpoint_signature: checkpointSignature,
            witness_attestations: [{ witness_id: witnessId, signature }],
          }),
        },
        { timeoutMs, retries: 1 },
        fetchImpl,
      );
      if (!submit.ok) {
        const body = (await submit.json().catch(() => ({}))) as {
          error?: { code?: string; message?: string };
        };
        results.push({
          logId,
          status: 'failed',
          detail: `registry rejected witness attestation: ${body.error?.code ?? submit.status} ${body.error?.message ?? ''}`.trim(),
          treeSize,
        });
        continue;
      }
      submissions += 1;
      results.push({
        logId,
        status: 'attested',
        detail: `attested checkpoint at tree size ${treeSize}`,
        treeSize,
      });
    } catch (error) {
      results.push({
        logId,
        status: 'failed',
        detail: error instanceof Error ? error.message : 'witness agent failed',
      });
    }
  }
  return results;
}
