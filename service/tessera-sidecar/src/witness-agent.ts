/**
 * Bounded sidecar witness-agent mode.
 *
 * With an operator-provided witness identity and private key (loaded from
 * deployment secrets at runtime; never persisted to graph/CAS), the agent
 * observes configured logs through the registry's authoritative verification
 * endpoint, refuses untrusted/revoked/invalid checkpoints and policy-excluded
 * witness identities, then (depending on signature mode) submits a detached
 * witness attestation, a signed-note witness cosignature, or both through the
 * API-only checkpoint route. It can additionally emit bounded witness-to-
 * witness gossip events for configured attached target witnesses. The
 * registry still verifies witness attachment, trust, key windows, policy,
 * attestation signatures, cosignature signatures, and gossip provenance
 * fail-closed.
 */

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as signBytes,
  type KeyObject,
} from 'node:crypto';

import { fetchWithRetry } from './fetch-with-retry.js';

export type WitnessAgentSignatureMode = 'attestation' | 'cosignature' | 'both';

export type WitnessAgentGossipResult = {
  targetWitnessId: string;
  status: 'gossiped' | 'failed';
  detail?: string;
  gossipEventUrn?: string;
};

export type WitnessAgentResult = {
  logId: string;
  status:
    | 'attested'
    | 'cosigned'
    | 'attested_and_cosigned'
    | 'already_witnessed'
    | 'skipped'
    | 'failed';
  detail: string;
  treeSize?: number;
  gossip?: WitnessAgentGossipResult[];
};

export type WitnessAgentInput = {
  apiOrigin: string;
  apiToken: string;
  witnessId: string;
  privateKeyPem: string;
  algorithm?: 'ed25519' | 'ecdsa-p256-sha256';
  signatureMode?: WitnessAgentSignatureMode;
  gossipTargets?: Record<string, string[]>;
  logIds: string[];
  maxSubmissions?: number;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
};

export const MAX_WITNESS_AGENT_LOGS = 32;
export const MAX_WITNESS_AGENT_SUBMISSIONS = 64;
export const MAX_WITNESS_AGENT_GOSSIP_TARGETS = 8;
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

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

function requireWitnessId(value: unknown, label = 'witness id'): string {
  const witnessId = requireSafeString(value, 500, label);
  if (/\s/.test(witnessId)) throw new Error(`invalid witness agent ${label}`);
  return witnessId;
}

function requirePositiveInt(value: unknown, max: number, label: string): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1 || value > max) {
    throw new Error(`witness agent ${label} must be between 1 and ${max}`);
  }
  return value;
}

function normalizeSignatureMode(value: unknown): WitnessAgentSignatureMode {
  if (value === undefined) return 'attestation';
  if (value !== 'attestation' && value !== 'cosignature' && value !== 'both') {
    throw new Error('witness agent signature mode must be attestation, cosignature, or both');
  }
  return value;
}

function normalizeGossipTargets(
  raw: unknown,
  logIds: Set<string>,
  witnessId: string,
): Map<string, string[]> {
  const targetsByLog = new Map<string, string[]>();
  if (raw === undefined) return targetsByLog;
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new Error('witness agent gossip targets must be an object mapping log ids to witness id arrays');
  }
  const entries = Object.entries(raw as Record<string, unknown>);
  if (entries.length > MAX_WITNESS_AGENT_LOGS) {
    throw new Error(`witness agent gossip targets may configure at most ${MAX_WITNESS_AGENT_LOGS} logs`);
  }
  for (const [logIdRaw, targetValues] of entries) {
    const logId = requireSafeString(logIdRaw, 500, 'gossip log id');
    if (!logIds.has(logId)) {
      throw new Error(`witness agent gossip targets reference a log id not present in logIds: ${logId}`);
    }
    if (
      !Array.isArray(targetValues) ||
      targetValues.length < 1 ||
      targetValues.length > MAX_WITNESS_AGENT_GOSSIP_TARGETS
    ) {
      throw new Error(
        `witness agent gossip targets for ${logId} must contain 1..${MAX_WITNESS_AGENT_GOSSIP_TARGETS} witness ids`,
      );
    }
    const seen = new Set<string>();
    const targets: string[] = [];
    for (const targetRaw of targetValues) {
      const target = requireSafeString(targetRaw, 500, 'gossip target witness id');
      if (/\s/.test(target)) {
        throw new Error('invalid witness agent gossip target witness id');
      }
      if (target === witnessId) {
        throw new Error('witness agent gossip target witness id must differ from the source witness id');
      }
      if (seen.has(target)) {
        throw new Error(`duplicate witness agent gossip target witness id: ${target}`);
      }
      seen.add(target);
      targets.push(target);
    }
    targetsByLog.set(logId, targets);
  }
  return targetsByLog;
}

function normalizeAlgorithm(value: unknown): 'ed25519' | 'ecdsa-p256-sha256' {
  if (value === undefined) return 'ed25519';
  if (value !== 'ed25519' && value !== 'ecdsa-p256-sha256') {
    throw new Error('witness agent algorithm must be ed25519 or ecdsa-p256-sha256');
  }
  return value;
}

function assertSigningKeyMatchesAlgorithm(
  key: KeyObject,
  algorithm: 'ed25519' | 'ecdsa-p256-sha256',
): void {
  if (algorithm === 'ed25519') {
    if (key.asymmetricKeyType !== 'ed25519') {
      throw new Error('witness agent private key does not match ed25519');
    }
  } else if (
    key.asymmetricKeyType !== 'ec' ||
    key.asymmetricKeyDetails?.namedCurve !== 'prime256v1'
  ) {
    throw new Error('witness agent private key does not match ecdsa-p256-sha256');
  }
  // Ensure the key is usable for public-key derivation during note signing.
  createPublicKey(key);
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
  assertSigningKeyMatchesAlgorithm(key, input.algorithm);
  return key;
}

/**
 * Append a witness cosignature line to an existing signed-note checkpoint.
 * Ed25519 uses the name-bound spec hint and pure signatures; legacy ECDSA
 * P-256 uses the SPKI hint and SHA-256 (matching the registry verifier).
 */
export function buildWitnessCosignatureSignedNote(input: {
  signedNote: string;
  checkpointBody: string;
  witnessId: string;
  privateKey: KeyObject;
  algorithm: 'ed25519' | 'ecdsa-p256-sha256';
}): string {
  if (
    typeof input.signedNote !== 'string' ||
    input.signedNote.length < 1 ||
    input.signedNote.length > 40_000
  ) {
    throw new Error('witness agent signed note is missing or too large');
  }
  if (typeof input.checkpointBody !== 'string' || input.checkpointBody.length < 1) {
    throw new Error('witness agent checkpoint body is missing');
  }
  const witnessId = requireWitnessId(input.witnessId);
  const algorithm = normalizeAlgorithm(input.algorithm);
  if (algorithm !== input.algorithm) {
    throw new Error('witness agent algorithm must be ed25519 or ecdsa-p256-sha256');
  }
  assertSigningKeyMatchesAlgorithm(input.privateKey, algorithm);
  const normalized = input.signedNote.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const separatorIndex = normalized.indexOf('\n\n');
  if (separatorIndex <= 0) {
    throw new Error('witness agent signed note format is invalid');
  }
  const noteBody = normalized.slice(0, separatorIndex + 1);
  if (noteBody !== input.checkpointBody) {
    throw new Error('witness agent signed note body does not match current checkpoint body');
  }
  const signatureLines = normalized
    .slice(separatorIndex + 2)
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean);
  if (signatureLines.length === 0) {
    throw new Error('witness agent signed note signature lines are malformed');
  }
  for (const line of signatureLines) {
    const match = /^(?:\u2014|-)\s+(.+?)\s+([A-Za-z0-9+/=]+)$/u.exec(line);
    if (!match) {
      throw new Error('witness agent signed note signature lines are malformed');
    }
    const signer = match[1]?.trim() ?? '';
    const blobText = match[2] ?? '';
    const blob = Buffer.from(blobText, 'base64');
    if (!signer || blob.length <= 4) {
      throw new Error('witness agent signed note signature lines are malformed');
    }
    if (signer === witnessId) {
      throw new Error('witness agent signed note already contains a signature line for the configured witness');
    }
  }
  const noteBodyBytes = Buffer.from(noteBody, 'utf8');
  let hint: Buffer;
  let signature: Buffer;
  if (algorithm === 'ed25519') {
    const publicDer = createPublicKey(input.privateKey).export({
      type: 'spki',
      format: 'der',
    }) as Buffer;
    if (
      publicDer.length !== ED25519_SPKI_PREFIX.length + 32 ||
      !publicDer.subarray(0, ED25519_SPKI_PREFIX.length).equals(ED25519_SPKI_PREFIX)
    ) {
      throw new Error('witness agent private key does not match ed25519');
    }
    const keyData = Buffer.concat([Buffer.from([0x01]), publicDer.subarray(ED25519_SPKI_PREFIX.length)]);
    hint = createHash('sha256')
      .update(input.witnessId, 'utf8')
      .update('\n')
      .update(keyData)
      .digest()
      .subarray(0, 4);
    signature = signBytes(null, noteBodyBytes, input.privateKey);
  } else {
    const publicDer = createPublicKey(input.privateKey).export({
      type: 'spki',
      format: 'der',
    }) as Buffer;
    hint = createHash('sha256').update(publicDer).digest().subarray(0, 4);
    signature = signBytes('sha256', noteBodyBytes, input.privateKey);
  }
  const signatureLine = `\u2014 ${witnessId} ${Buffer.concat([hint, signature]).toString('base64')}`;
  const base = normalized.endsWith('\n') ? normalized : `${normalized}\n`;
  const cosigned = `${base}${signatureLine}\n`;
  if (cosigned.length > 40_000) {
    throw new Error('witness agent signed note exceeds the maximum size');
  }
  return cosigned;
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
  const witnessId = requireWitnessId(input.witnessId);
  const algorithm = normalizeAlgorithm(input.algorithm);
  const signatureMode = normalizeSignatureMode(input.signatureMode);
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
  const gossipTargets = normalizeGossipTargets(input.gossipTargets, new Set(logIds), witnessId);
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
      const targetsForLog = gossipTargets.get(logId) ?? [];
      let checkpointArtifactUrn =
        typeof checkpoint?.['checkpoint_artifact_urn'] === 'string'
          ? checkpoint['checkpoint_artifact_urn']
          : undefined;
      if (targetsForLog.length > 0 && !checkpointArtifactUrn) {
        results.push({
          logId,
          status: 'failed',
          detail: 'current checkpoint is missing checkpoint_artifact_urn for gossip',
          treeSize,
        });
        continue;
      }
      const ownWitnessCheck = witnessChecks.find((check) => check['witness_id'] === witnessId);
      if (!ownWitnessCheck) {
        results.push({
          logId,
          status: 'failed',
          detail: 'witness is not attached to the transparency log',
          treeSize,
        });
        continue;
      }
      if (
        ownWitnessCheck['trusted_witness_resolved'] !== true ||
        ownWitnessCheck['trusted_key_resolved'] !== true
      ) {
        results.push({
          logId,
          status: 'failed',
          detail: 'witness is not currently trusted or its trusted key is unavailable',
          treeSize,
        });
        continue;
      }
      const ownVerificationStatus = ownWitnessCheck['verification_status'];
      if (ownVerificationStatus !== 'verified' && ownVerificationStatus !== 'cryptographic_failure') {
        results.push({
          logId,
          status: 'failed',
          detail: `witness verification status is ${String(ownVerificationStatus)}`,
          treeSize,
        });
        continue;
      }
      const alreadyWitnessed = ownVerificationStatus === 'verified';
      let resultStatus: WitnessAgentResult['status'];
      let resultDetail: string;
      if (alreadyWitnessed) {
        resultStatus = 'already_witnessed';
        resultDetail = 'witness already has verified evidence for the current checkpoint';
      } else {
        if (submissions >= maxSubmissions) {
          results.push({ logId, status: 'failed', detail: 'witness agent submission cap reached', treeSize });
          continue;
        }
        let cosignedNote: string | undefined;
        if (signatureMode === 'cosignature' || signatureMode === 'both') {
          const signedNoteValue = checkpoint?.['signed_note'];
          if (
            typeof signedNoteValue !== 'string' ||
            signedNoteValue.length < 1 ||
            signedNoteValue.length > 40_000
          ) {
            results.push({
              logId,
              status: 'failed',
              detail: 'current checkpoint has no signed_note for witness cosignature',
              treeSize,
            });
            continue;
          }
          try {
            cosignedNote = buildWitnessCosignatureSignedNote({
              signedNote: signedNoteValue,
              checkpointBody,
              witnessId,
              privateKey,
              algorithm,
            });
          } catch (error) {
            results.push({
              logId,
              status: 'failed',
              detail: error instanceof Error ? error.message : 'witness cosignature failed',
              treeSize,
            });
            continue;
          }
        }
        let attestationSignature: string | undefined;
        if (signatureMode === 'attestation' || signatureMode === 'both') {
          const signatureBytes =
            algorithm === 'ed25519'
              ? signBytes(null, Buffer.from(checkpointBody, 'utf8'), privateKey)
              : signBytes('sha256', Buffer.from(checkpointBody, 'utf8'), privateKey);
          attestationSignature = `base64:${signatureBytes.toString('base64')}`;
        }
        const submissionBody =
          signatureMode === 'cosignature'
            ? { signed_note: cosignedNote }
            : signatureMode === 'both'
              ? {
                  signed_note: cosignedNote,
                  witness_attestations: [{ witness_id: witnessId, signature: attestationSignature }],
                }
              : {
                  checkpoint_body: checkpointBody,
                  checkpoint_signature: checkpointSignature,
                  witness_attestations: [{ witness_id: witnessId, signature: attestationSignature }],
                };
        const submit = await fetchWithRetry(
          `${origin}/v1/transparency-logs/${encodeURIComponent(logId)}/checkpoints`,
          {
            method: 'POST',
            redirect: 'error',
            headers: {
              'content-type': 'application/json',
              authorization: `Bearer ${apiToken}`,
            },
            body: JSON.stringify(submissionBody),
          },
          { timeoutMs, retries: 0 },
          fetchImpl,
        );
        if (!submit.ok) {
          const body = (await submit.json().catch(() => ({}))) as {
            error?: { code?: string; message?: string };
          };
          results.push({
            logId,
            status: 'failed',
            detail: `registry rejected witness submission: ${body.error?.code ?? submit.status} ${body.error?.message ?? ''}`.trim(),
            treeSize,
          });
          continue;
        }
        submissions += 1;
        const submitted = (await submit.json().catch(() => null)) as Record<string, unknown> | null;
        const submittedCheckpointUrn = submitted?.['checkpoint_artifact_urn'];
        if (
          typeof submittedCheckpointUrn !== 'string' ||
          submittedCheckpointUrn.length < 1
        ) {
          results.push({
            logId,
            status: 'failed',
            detail: 'checkpoint submission response is missing checkpoint_artifact_urn',
            treeSize,
          });
          continue;
        }
        checkpointArtifactUrn = submittedCheckpointUrn;
        // Confirm the registry actually counted this witness's evidence on
        // the submitted checkpoint. Unmatched note lines and invalid or
        // untrusted attestations are still accepted by the checkpoint route,
        // so a 2xx response alone does not prove witness acceptance.
        const confirmResponse = await fetchWithRetry(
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
        if (!confirmResponse.ok) {
          results.push({
            logId,
            status: 'failed',
            detail: `registry checkpoint confirmation returned ${confirmResponse.status}`,
            treeSize,
          });
          continue;
        }
        const confirmation = (await confirmResponse.json().catch(() => null)) as Record<string, unknown> | null;
        if (!confirmation || typeof confirmation !== 'object') {
          results.push({
            logId,
            status: 'failed',
            detail: 'registry checkpoint confirmation is not valid JSON',
            treeSize,
          });
          continue;
        }
        const confirmationLog = confirmation['transparency_log'] as
          | { transparency_log?: { properties?: Record<string, unknown> }; current_checkpoint?: Record<string, unknown> }
          | undefined;
        const confirmationTrust = confirmationLog?.transparency_log?.properties?.['trust_status'];
        if (
          confirmationTrust === 'revoked' ||
          confirmationTrust !== 'trusted' ||
          confirmation['verification_status'] === 'log_revoked' ||
          confirmation['verification_status'] === 'log_untrusted'
        ) {
          results.push({
            logId,
            status: 'failed',
            detail: 'registry checkpoint confirmation reports the transparency log is not trusted',
            treeSize,
          });
          continue;
        }
        const confirmedCheckpoint = confirmationLog?.current_checkpoint;
        const confirmedCheckpointUrn = confirmedCheckpoint?.['checkpoint_artifact_urn'];
        if (
          typeof confirmedCheckpointUrn !== 'string' ||
          confirmedCheckpointUrn.length < 1 ||
          confirmedCheckpointUrn !== checkpointArtifactUrn
        ) {
          results.push({
            logId,
            status: 'failed',
            detail: 'registry checkpoint confirmation resolved a different checkpoint',
            treeSize,
          });
          continue;
        }
        const confirmedChecks = Array.isArray(confirmation['witness_checks'])
          ? (confirmation['witness_checks'] as Array<Record<string, unknown>>)
          : [];
        const confirmedOwnCheck = confirmedChecks.find((check) => check['witness_id'] === witnessId);
        if (
          !confirmedOwnCheck ||
          confirmedOwnCheck['verification_status'] !== 'verified' ||
          confirmedOwnCheck['trusted_witness_resolved'] !== true ||
          confirmedOwnCheck['trusted_key_resolved'] !== true
        ) {
          results.push({
            logId,
            status: 'failed',
            detail: 'registry did not confirm witness evidence for the submitted checkpoint',
            treeSize,
          });
          continue;
        }
        resultStatus =
          signatureMode === 'cosignature'
            ? 'cosigned'
            : signatureMode === 'both'
              ? 'attested_and_cosigned'
              : 'attested';
        resultDetail =
          signatureMode === 'cosignature'
            ? `cosigned checkpoint at tree size ${treeSize}`
            : signatureMode === 'both'
              ? `attested and cosigned checkpoint at tree size ${treeSize}`
              : `attested checkpoint at tree size ${treeSize}`;
      }
      const gossipResults: WitnessAgentGossipResult[] = [];
      if (targetsForLog.length > 0 && checkpointArtifactUrn) {
        for (const targetWitnessId of targetsForLog) {
          try {
            const gossipResponse = await fetchWithRetry(
              `${origin}/v1/transparency-logs/${encodeURIComponent(logId)}/gossip-events`,
              {
                method: 'POST',
                redirect: 'error',
                headers: {
                  'content-type': 'application/json',
                  authorization: `Bearer ${apiToken}`,
                },
                body: JSON.stringify({
                  from_witness_id: witnessId,
                  to_witness_id: targetWitnessId,
                  checkpoint_artifact_urn: checkpointArtifactUrn,
                  source_channel: 'witness_agent',
                }),
              },
              { timeoutMs, retries: 0 },
              fetchImpl,
            );
            if (!gossipResponse.ok) {
              const body = (await gossipResponse.json().catch(() => ({}))) as {
                error?: { code?: string; message?: string };
              };
              gossipResults.push({
                targetWitnessId,
                status: 'failed',
                detail: `registry rejected gossip: ${body.error?.code ?? gossipResponse.status} ${body.error?.message ?? ''}`.trim(),
              });
              continue;
            }
            const gossipBody = (await gossipResponse.json().catch(() => null)) as Record<string, unknown> | null;
            const eventUrn =
              typeof gossipBody?.['gossip_event_urn'] === 'string'
                ? gossipBody['gossip_event_urn']
                : undefined;
            gossipResults.push({
              targetWitnessId,
              status: 'gossiped',
              ...(eventUrn ? { gossipEventUrn: eventUrn } : {}),
            });
          } catch (error) {
            gossipResults.push({
              targetWitnessId,
              status: 'failed',
              detail: error instanceof Error ? error.message : 'witness gossip failed',
            });
          }
        }
      }
      const gossipFailures = gossipResults.filter((gossip) => gossip.status === 'failed');
      if (gossipFailures.length > 0) {
        results.push({
          logId,
          status: 'failed',
          detail: `${resultDetail}; gossip failed for ${gossipFailures.map((gossip) => gossip.targetWitnessId).join(', ')}`,
          treeSize,
          gossip: gossipResults,
        });
      } else {
        results.push({
          logId,
          status: resultStatus,
          detail: resultDetail,
          treeSize,
          ...(gossipResults.length > 0 ? { gossip: gossipResults } : {}),
        });
      }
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
