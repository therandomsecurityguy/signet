import assert from 'node:assert/strict';
import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  sign as signBytes,
  type KeyObject,
} from 'node:crypto';

import type { RegistryService } from '../../../registry/application/ports/registry-service.js';
import { DefaultRegistryService } from '../../../registry/application/services/default-registry-service.js';
import { buildGossipPeerAnnouncementMessage } from '../../../registry/application/services/gossip-peer-announcements.js';
import {
  wrapArtifactStoreWithWriteGate,
  wrapGraphStoreWithWriteGate,
  type GraphWriteGate,
} from '../../../registry/application/services/graph-write-gate.js';
import { HeuristicLlmValidator } from '../../../registry/application/services/llm-validator.js';
import type { ArtifactStore } from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import type { GraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';

export type TransparencyBackendPackOptions = {
  /** Label used for ids/content so failures identify the backend run. */
  label: string;
  graph: GraphStore;
  cas: ArtifactStore;
  /**
   * Optional reopen hook simulating a new adapter/process over the same
   * durable backend. The pack re-reads log details, reverified witness
   * quorum, revocation metadata, checkpoints, gossip, timeline, and coverage
   * through a fresh registry service over the reopened graph.
   */
  reopen?: () => Promise<GraphStore>;
  /** Optional shared write gate to exercise the serialized composition path. */
  write_gate?: GraphWriteGate;
};

export type TransparencyBackendPackSummary = {
  log_id: string;
  log_urn: string;
  checkpoint_key_ref: string;
  witness_ids: [string, string];
  revoked_witness_id: string;
  checkpoint_artifact_urns: [string, string];
  gossip_event_urn: string;
  disagreement_id: string;
  checkpoint_chain_status: string;
  verification_status_before: string;
  verification_status_after_observation: string;
  verification_status_after_revocation: string;
  verification_status_after_log_revocation: string;
  witness_coverage_totals: {
    logs: number;
    witnesses: number;
    cross_log_witnesses: number;
  };
};

function leafHash(payload: string) {
  return createHash('sha256')
    .update(Buffer.concat([Buffer.from([0x00]), Buffer.from(payload, 'utf8')]))
    .digest();
}

function nodeHash(left: Uint8Array, right: Uint8Array) {
  return createHash('sha256')
    .update(Buffer.concat([Buffer.from([0x01]), Buffer.from(left), Buffer.from(right)]))
    .digest();
}

function checkpointBody(origin: string, treeSize: number, rootHash: string) {
  return `${origin}\n${treeSize}\n${rootHash}\n`;
}

/**
 * Spec note-key hint (bigendian32(SHA256(origin + "\n" + 0x01||pubkey))[:4]).
 * Signed-note submissions for Ed25519 trusted keys must carry it.
 */
function specKeyHint(origin: string, privateKey: KeyObject): number[] {
  const publicDer = createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
  const keyData = Buffer.concat([Buffer.from([0x01]), publicDer.subarray(publicDer.length - 32)]);
  return [
    ...createHash('sha256').update(origin).update('\n').update(keyData).digest().subarray(0, 4),
  ];
}

function signedCheckpointNote(
  body: string,
  signatures: Array<{
    signer: string;
    detachedSignature: string;
    keyHintBytes: number[];
  }>,
) {
  const signatureLines = signatures.map((entry) => {
    const raw = Buffer.from(entry.detachedSignature.replace(/^base64:/, ''), 'base64');
    const keyHint = Buffer.from(entry.keyHintBytes);
    const withKeyHint = Buffer.concat([keyHint, raw]).toString('base64');
    return `— ${entry.signer} ${withKeyHint}`;
  });
  return `${body}\n${signatureLines.join('\n')}\n`;
}

function base64Signature(message: string, privateKey: KeyObject) {
  return `base64:${signBytes(null, Buffer.from(message, 'utf8'), privateKey).toString('base64')}`;
}

/**
 * Reusable persistence/conformance scenario for the transparency/witness
 * plane: trusted checkpoint/witness keys, log creation with quorum, witness
 * attachment, signed-note + attestation quorum across checkpoint growth,
 * conflicting observation/disagreement evidence, gossip provenance, witness
 * coverage, API-only witness revocation, current-trust reverification, and
 * optional reopen persistence checks.
 */
export async function runTransparencyBackendPack(
  options: TransparencyBackendPackOptions,
): Promise<TransparencyBackendPackSummary> {
  const suffix =
    options.label.replace(/[^A-Za-z0-9_-]/g, '-').slice(0, 40) || 'backend';
  const logId = `pack-transparency-${suffix}`;
  const checkpointKeyRef = `kms://pack-transparency/${suffix}/checkpoint`;
  const alphaKeyRef = `kms://pack-transparency/${suffix}/witness-alpha`;
  const betaKeyRef = `kms://pack-transparency/${suffix}/witness-beta`;
  const alphaWitnessId = `pack-witness-alpha-${suffix}`;
  const betaWitnessId = `pack-witness-beta-${suffix}`;
  const author = 'pack-operator';

  const buildStores = (graph: GraphStore) => ({
    graph: options.write_gate
      ? wrapGraphStoreWithWriteGate(graph, options.write_gate)
      : graph,
    cas: options.write_gate
      ? wrapArtifactStoreWithWriteGate(options.cas, options.write_gate)
      : options.cas,
  });
  const buildService = (graph: GraphStore): RegistryService => {
    const stores = buildStores(graph);
    return new DefaultRegistryService({
      graph: stores.graph,
      cas: stores.cas,
      llmValidator: new HeuristicLlmValidator(),
    });
  };

  const service = buildService(options.graph);

  const checkpointKey = generateKeyPairSync('ed25519');
  const alphaKey = generateKeyPairSync('ed25519');
  const betaKey = generateKeyPairSync('ed25519');
  for (const [keyRef, pair, owner] of [
    [checkpointKeyRef, checkpointKey, 'security-team'],
    [alphaKeyRef, alphaKey, 'witness-ops'],
    [betaKeyRef, betaKey, 'witness-ops'],
  ] as const) {
    const registered = await service.createTrustedPublicKey({
      key_ref: keyRef,
      algorithm: 'ed25519',
      public_key_pem: pair.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      owner,
    });
    assert.equal(registered.value.public_key.properties['trust_status'], 'trusted');
  }

  const createdLog = await service.createTransparencyLog({
    log_id: logId,
    origin: logId,
    checkpoint_key_ref: checkpointKeyRef,
    witness_quorum: 2,
  });
  assert.equal(createdLog.created, true);
  assert.equal(createdLog.value.transparency_log.urn, `urn:sg:transparency-log:${logId}`);

  const announcementPayload = {
    log_id: logId,
    tiles_base_url: `https://peer.example/tiles/${logId}`,
    witness_ids: [alphaWitnessId],
    valid_from: new Date(Date.now() - 60_000).toISOString(),
    valid_until: new Date(Date.now() + 86_400_000).toISOString(),
    sequence: 1,
  };
  const announcementMessage = buildGossipPeerAnnouncementMessage(announcementPayload);
  const announcement = await service.createGossipPeerAnnouncement({
    ...announcementPayload,
    signature: {
      key_ref: checkpointKeyRef,
      algorithm: 'ed25519',
      signature: base64Signature(announcementMessage, checkpointKey.privateKey),
    },
    recorded_by: author,
  });
  assert.equal(announcement.created, true);
  assert.equal(announcement.value.status, 'active');
  assert.equal(announcement.value.sequence, 1);

  for (const [witnessId, keyRef] of [
    [alphaWitnessId, alphaKeyRef],
    [betaWitnessId, betaKeyRef],
  ] as const) {
    const attached = await service.createTransparencyWitness({
      log_id: logId,
      witness_id: witnessId,
      key_ref: keyRef,
      witness_type: 'witness',
    });
    assert.equal(attached.created, true);
    assert.equal(
      attached.value.witnesses.find((witness) => witness.witness_id === witnessId)?.trust_status,
      'trusted',
    );
  }

  const entryOne = leafHash(`pack-transparency-entry-1-${suffix}`);
  const rootOne = `base64:${entryOne.toString('base64')}`;
  const bodyOne = checkpointBody(logId, 1, rootOne);
  const checkpointOne = await service.createTransparencyCheckpoint({
    log_id: logId,
    checkpoint_body: bodyOne,
    checkpoint_signature: base64Signature(bodyOne, checkpointKey.privateKey),
    witness_attestations: [
      { witness_id: alphaWitnessId, signature: base64Signature(bodyOne, alphaKey.privateKey) },
      { witness_id: betaWitnessId, signature: base64Signature(bodyOne, betaKey.privateKey) },
    ],
  });
  assert.equal(checkpointOne.tree_size, 1);
  assert.equal(checkpointOne.checkpoint_signature_valid, true);
  assert.equal(checkpointOne.valid_witness_attestation_count, 2);
  assert.equal(checkpointOne.valid_witness_count, 2);
  assert.equal(checkpointOne.witness_quorum_required, 2);
  assert.equal(checkpointOne.witness_quorum_satisfied, true);

  const entryTwo = leafHash(`pack-transparency-entry-2-${suffix}`);
  const rootTwoHash = nodeHash(entryOne, entryTwo);
  const rootTwo = `base64:${rootTwoHash.toString('base64')}`;
  const bodyTwo = checkpointBody(logId, 2, rootTwo);
  const checkpointLine = base64Signature(bodyTwo, checkpointKey.privateKey);
  const alphaCosignature = base64Signature(bodyTwo, alphaKey.privateKey);
  const note = signedCheckpointNote(bodyTwo, [
    {
      signer: logId,
      detachedSignature: checkpointLine,
      keyHintBytes: specKeyHint(logId, checkpointKey.privateKey),
    },
    {
      signer: alphaWitnessId,
      detachedSignature: alphaCosignature,
      keyHintBytes: specKeyHint(alphaWitnessId, alphaKey.privateKey),
    },
  ]);
  const checkpointTwo = await service.createTransparencyCheckpoint({
    log_id: logId,
    signed_note: note,
    consistency_proof: {
      previous_tree_size: 1,
      previous_root_hash: rootOne,
      proof_hashes: [rootOne, `base64:${entryTwo.toString('base64')}`],
    },
    witness_attestations: [
      { witness_id: betaWitnessId, signature: base64Signature(bodyTwo, betaKey.privateKey) },
    ],
  });
  assert.equal(checkpointTwo.tree_size, 2);
  assert.equal(checkpointTwo.checkpoint_signature_valid, true);
  assert.equal(checkpointTwo.append_only_verified, true);
  assert.equal(checkpointTwo.note_format, 'raw_signed_note');
  assert.equal(checkpointTwo.valid_witness_attestation_count, 1);
  assert.equal(checkpointTwo.valid_witness_count, 2);
  assert.equal(checkpointTwo.witness_quorum_satisfied, true);
  assert.ok(
    (checkpointTwo.signatures ?? []).some(
      (signature) =>
        signature.signature_role === 'cosignature' &&
        signature.verification?.status === 'verified' &&
        signature.verification.witness_id === alphaWitnessId,
    ),
  );

  const gossip = await service.createTransparencyGossipEvent({
    log_id: logId,
    from_witness_id: alphaWitnessId,
    to_witness_id: betaWitnessId,
    checkpoint_artifact_urn: checkpointTwo.checkpoint_artifact_urn,
    source_channel: 'pack-relay',
  });
  assert.equal(gossip.from_witness_id, alphaWitnessId);
  assert.equal(gossip.to_witness_id, betaWitnessId);
  assert.equal(gossip.relay_hop_count, 1);

  const coverageBefore = await service.getTransparencyWitnessCoverage();
  assert.deepEqual(coverageBefore.totals, {
    logs: 1,
    witnesses: 2,
    cross_log_witnesses: 0,
  });
  for (const witnessId of [alphaWitnessId, betaWitnessId]) {
    const entry = coverageBefore.witnesses.find((witness) => witness.witness_id === witnessId);
    assert.ok(entry);
    assert.equal(entry.logs_witnessed, 1);
    assert.equal(entry.checkpoints_witnessed, 2);
  }

  const verificationBefore = await service.getTransparencyLogVerification({ log_id: logId });
  assert.ok(verificationBefore);
  assert.equal(verificationBefore.checkpoint_signature_valid, true);
  assert.equal(verificationBefore.checkpoint_consistency_verified, true);
  assert.equal(verificationBefore.trusted_checkpoint_key_resolved, true);
  assert.equal(verificationBefore.witness_quorum_required, 2);
  assert.equal(verificationBefore.witness_quorum_met, true);
  assert.equal(verificationBefore.verification_status, 'verified');
  assert.equal(verificationBefore.checkpoint_chain.status, 'verified');
  assert.equal(verificationBefore.checkpoint_chain.total_checkpoints, 2);
  assert.equal(verificationBefore.disagreements.length, 0);
  assert.deepEqual(verificationBefore.observation_provenance, []);
  assert.equal(verificationBefore.split_view.status, 'consistent');
  assert.equal(verificationBefore.split_view.checkpoints, 2);
  assert.equal(verificationBefore.split_view.observations, 0);
  assert.equal(verificationBefore.split_view.evidence_sources, 1);
  assert.deepEqual(verificationBefore.split_view.conflicting_tree_sizes, []);
  const alphaCheckBefore = verificationBefore.witness_checks.find(
    (check) => check.witness_id === alphaWitnessId,
  );
  assert.ok(alphaCheckBefore);
  assert.equal(alphaCheckBefore.note_cosignature_verified, true);
  assert.equal(alphaCheckBefore.verification_status, 'verified');
  const betaCheckBefore = verificationBefore.witness_checks.find(
    (check) => check.witness_id === betaWitnessId,
  );
  assert.ok(betaCheckBefore);
  assert.equal(betaCheckBefore.signature_valid, true);
  assert.equal(betaCheckBefore.verification_status, 'verified');

  const altEntryTwo = leafHash(`pack-transparency-entry-2-alt-${suffix}`);
  const altRootTwo = `base64:${nodeHash(entryOne, altEntryTwo).toString('base64')}`;
  const altBodyTwo = checkpointBody(logId, 2, altRootTwo);
  const observation = await service.createTransparencyCheckpointObservation({
    log_id: logId,
    checkpoint_body: altBodyTwo,
    checkpoint_signature: base64Signature(altBodyTwo, checkpointKey.privateKey),
    observed_from_type: 'peer',
    observed_from_id: `pack-observer-${suffix}`,
    observed_at: '2026-12-30T00:00:00.000Z',
  });
  assert.equal(observation.tree_size, 2);
  assert.equal(observation.root_hash, altRootTwo);

  const verificationAfterObservation = await service.getTransparencyLogVerification({
    log_id: logId,
  });
  assert.ok(verificationAfterObservation);
  assert.equal(verificationAfterObservation.witness_quorum_met, true);
  assert.equal(verificationAfterObservation.verification_status, 'consistency_failure');
  const disagreement = verificationAfterObservation.disagreements.find(
    (entry) => entry.kind === 'same_size_different_root',
  );
  assert.ok(disagreement);
  assert.equal(verificationAfterObservation.split_view.status, 'conflicting_roots');
  assert.equal(verificationAfterObservation.split_view.observations, 1);
  assert.equal(verificationAfterObservation.split_view.observation_sources, 1);
  assert.deepEqual(verificationAfterObservation.split_view.conflicting_tree_sizes, [2]);
  assert.deepEqual(verificationAfterObservation.split_view.conflicting_sources, [
    `log:${logId}`,
    `peer:pack-observer-${suffix}`,
  ]);
  assert.deepEqual(verificationAfterObservation.split_view.witness_equivocation_ids, []);
  const observationProvenance = verificationAfterObservation.observation_provenance[0];
  assert.ok(observationProvenance);
  assert.equal(observationProvenance.source_key, `peer:pack-observer-${suffix}`);
  assert.equal(observationProvenance.observed_from_type, 'peer');
  assert.equal(observationProvenance.observed_from_id, `pack-observer-${suffix}`);
  assert.equal(observationProvenance.observations, 1);
  assert.deepEqual(observationProvenance.tree_sizes, [2]);
  assert.equal(observationProvenance.latest_root_hash, altRootTwo);
  assert.deepEqual(observationProvenance.conflicting_tree_sizes, [2]);
  assert.equal(observationProvenance.equivocation_detected, false);
  assert.equal(observationProvenance.regression_detected, false);

  const revoked = await service.revokeTransparencyWitness({
    log_id: logId,
    witness_id: alphaWitnessId,
    author,
    reason: 'pack witness compromise',
  });
  const revokedWitness = revoked.witnesses.find((witness) => witness.witness_id === alphaWitnessId);
  assert.ok(revokedWitness);
  assert.equal(revokedWitness.trust_status, 'revoked');
  assert.equal(revokedWitness.revoked_by, author);
  assert.equal(revokedWitness.revoked_reason, 'pack witness compromise');
  assert.ok(revokedWitness.revoked_at);

  const logAfterRevocation = await service.getTransparencyLog({ log_id: logId });
  assert.ok(logAfterRevocation);
  assert.equal(logAfterRevocation.checkpoints.length, 2);
  assert.equal(logAfterRevocation.gossip_events.length, 1);
  assert.ok(logAfterRevocation.current_checkpoint);
  assert.equal(logAfterRevocation.current_checkpoint.valid_witness_attestation_count, 1);
  assert.equal(logAfterRevocation.current_checkpoint.valid_witness_count, 1);
  assert.equal(logAfterRevocation.current_checkpoint.witness_quorum_required, 2);
  assert.equal(logAfterRevocation.current_checkpoint.witness_quorum_satisfied, false);

  const verificationAfterRevocation = await service.getTransparencyLogVerification({
    log_id: logId,
  });
  assert.ok(verificationAfterRevocation);
  assert.equal(verificationAfterRevocation.witness_quorum_met, false);
  assert.equal(verificationAfterRevocation.verification_status, 'consistency_failure');
  assert.equal(verificationAfterRevocation.checkpoint_chain.status, 'verified');
  assert.ok(
    verificationAfterRevocation.disagreements.some(
      (entry) => entry.kind === 'same_size_different_root',
    ),
  );
  const alphaCheckAfter = verificationAfterRevocation.witness_checks.find(
    (check) => check.witness_id === alphaWitnessId,
  );
  assert.ok(alphaCheckAfter);
  assert.equal(alphaCheckAfter.trusted_witness_resolved, false);
  assert.equal(alphaCheckAfter.verification_status, 'missing_witness');
  const betaCheckAfter = verificationAfterRevocation.witness_checks.find(
    (check) => check.witness_id === betaWitnessId,
  );
  assert.ok(betaCheckAfter);
  assert.equal(betaCheckAfter.verification_status, 'verified');

  const coverageAfterWitnessRevocation = await service.getTransparencyWitnessCoverage();
  const alphaCoverageAfterRevocation = coverageAfterWitnessRevocation.witnesses.find(
    (witness) => witness.witness_id === alphaWitnessId,
  );
  assert.ok(alphaCoverageAfterRevocation);
  assert.equal(alphaCoverageAfterRevocation.trust_status, 'revoked');
  assert.equal(alphaCoverageAfterRevocation.logs_witnessed, 0);
  assert.equal(alphaCoverageAfterRevocation.checkpoints_witnessed, 0);
  assert.equal(alphaCoverageAfterRevocation.logs[0]?.log_trust_status, 'trusted');
  const betaCoverageAfterWitnessRevocation = coverageAfterWitnessRevocation.witnesses.find(
    (witness) => witness.witness_id === betaWitnessId,
  );
  assert.ok(betaCoverageAfterWitnessRevocation);
  assert.equal(betaCoverageAfterWitnessRevocation.trust_status, 'trusted');
  assert.equal(betaCoverageAfterWitnessRevocation.checkpoints_witnessed, 2);

  await assert.rejects(
    () =>
      service.createTransparencyGossipEvent({
        log_id: logId,
        from_witness_id: alphaWitnessId,
        to_witness_id: betaWitnessId,
        checkpoint_artifact_urn: checkpointTwo.checkpoint_artifact_urn,
      }),
    (error: unknown) =>
      error instanceof Error &&
      'code' in error &&
      (error as { code?: string }).code === 'TRANSPARENCY_GOSSIP_UNTRUSTED_WITNESS',
  );

  const timeline = await service.getTransparencyLogTimeline({ log_id: logId });
  assert.ok(timeline);
  const kinds = new Set(timeline.events.map((event) => event.kind));
  for (const kind of [
    'checkpoint',
    'observation',
    'witness_attestation',
    'gossip',
    'disagreement',
  ] as const) {
    assert.ok(kinds.has(kind), `timeline should contain a ${kind} event`);
  }

  const revokedLog = await service.revokeTransparencyLog({
    log_id: logId,
    author,
    reason: 'pack log retired',
  });
  assert.equal(revokedLog.transparency_log.properties['trust_status'], 'revoked');
  assert.equal(revokedLog.transparency_log.properties['revoked_by'], author);
  assert.equal(revokedLog.transparency_log.properties['revoked_reason'], 'pack log retired');
  const verificationAfterLogRevocation = await service.getTransparencyLogVerification({
    log_id: logId,
  });
  assert.ok(verificationAfterLogRevocation);
  assert.equal(verificationAfterLogRevocation.verification_status, 'log_revoked');
  assert.equal(verificationAfterLogRevocation.witness_quorum_met, false);
  const coverageAfterLogRevocation = await service.getTransparencyWitnessCoverage();
  const betaCoverageAfterLogRevocation = coverageAfterLogRevocation.witnesses.find(
    (witness) => witness.witness_id === betaWitnessId,
  );
  assert.ok(betaCoverageAfterLogRevocation);
  assert.equal(betaCoverageAfterLogRevocation.trust_status, 'trusted');
  assert.equal(betaCoverageAfterLogRevocation.checkpoints_witnessed, 0);
  assert.equal(betaCoverageAfterLogRevocation.logs_witnessed, 0);
  assert.equal(betaCoverageAfterLogRevocation.logs[0]?.log_trust_status, 'revoked');

  if (options.reopen) {
    const reopenedGraph = await options.reopen();
    const reopened = buildService(reopenedGraph);
    const reopenedLog = await reopened.getTransparencyLog({ log_id: logId });
    assert.ok(reopenedLog);
    const reopenedAnnouncements = await reopened.listGossipPeerAnnouncements({
      log_id: logId,
      active_only: true,
    });
    assert.equal(reopenedAnnouncements.announcements.length, 1);
    assert.equal(reopenedAnnouncements.announcements[0]?.sequence, 1);
    assert.equal(
      reopenedAnnouncements.announcements[0]?.announcement_sha256,
      announcement.value.announcement_sha256,
    );
    assert.equal(reopenedLog.transparency_log.properties['trust_status'], 'revoked');
    assert.equal(reopenedLog.transparency_log.properties['revoked_reason'], 'pack log retired');
    assert.equal(reopenedLog.checkpoints.length, 2);
    assert.equal(reopenedLog.gossip_events.length, 1);
    assert.equal(
      reopenedLog.witnesses.find((witness) => witness.witness_id === alphaWitnessId)?.trust_status,
      'revoked',
    );
    assert.equal(
      reopenedLog.witnesses.find((witness) => witness.witness_id === alphaWitnessId)?.revoked_reason,
      'pack witness compromise',
    );
    assert.ok(reopenedLog.current_checkpoint);
    assert.equal(reopenedLog.current_checkpoint.valid_witness_count, 1);
    assert.equal(reopenedLog.current_checkpoint.witness_quorum_satisfied, false);

    const reopenedVerification = await reopened.getTransparencyLogVerification({ log_id: logId });
    assert.ok(reopenedVerification);
    assert.equal(reopenedVerification.verification_status, 'log_revoked');
    assert.equal(reopenedVerification.witness_quorum_required, 2);
    assert.equal(reopenedVerification.witness_quorum_met, false);
    assert.equal(reopenedVerification.checkpoint_chain.status, 'verified');
    assert.equal(reopenedVerification.checkpoint_chain.total_checkpoints, 2);
    assert.ok(
      reopenedVerification.witness_checks.some(
        (check) =>
          check.witness_id === alphaWitnessId && check.verification_status === 'missing_witness',
      ),
    );
    assert.ok(
      reopenedVerification.witness_checks.some(
        (check) =>
          check.witness_id === betaWitnessId && check.verification_status === 'verified',
      ),
    );
    assert.ok(
      reopenedVerification.disagreements.some(
        (entry) => entry.kind === 'same_size_different_root',
      ),
    );
    assert.equal(reopenedVerification.split_view.status, 'conflicting_roots');
    assert.deepEqual(reopenedVerification.split_view.conflicting_tree_sizes, [2]);
    assert.equal(reopenedVerification.observation_provenance[0]?.source_key, `peer:pack-observer-${suffix}`);
    assert.equal(
      reopenedVerification.observation_provenance[0]?.latest_observation_artifact_urn,
      observationProvenance.latest_observation_artifact_urn,
    );

    const reopenedCoverage = await reopened.getTransparencyWitnessCoverage();
    assert.deepEqual(reopenedCoverage.totals, coverageBefore.totals);
    const reopenedBetaCoverage = reopenedCoverage.witnesses.find(
      (witness) => witness.witness_id === betaWitnessId,
    );
    assert.ok(reopenedBetaCoverage);
    assert.equal(reopenedBetaCoverage.checkpoints_witnessed, 0);
    assert.equal(reopenedBetaCoverage.logs[0]?.log_trust_status, 'revoked');
    const reopenedTimeline = await reopened.getTransparencyLogTimeline({ log_id: logId });
    assert.ok(reopenedTimeline);
    assert.ok(
      reopenedTimeline.events.some(
        (event) => event.kind === 'checkpoint' && event.related_urns.length > 0,
      ),
    );
  }

  return {
    log_id: logId,
    log_urn: createdLog.value.transparency_log.urn,
    checkpoint_key_ref: checkpointKeyRef,
    witness_ids: [alphaWitnessId, betaWitnessId],
    revoked_witness_id: alphaWitnessId,
    checkpoint_artifact_urns: [
      checkpointOne.checkpoint_artifact_urn,
      checkpointTwo.checkpoint_artifact_urn,
    ],
    gossip_event_urn: gossip.gossip_event_urn,
    disagreement_id: disagreement.disagreement_id,
    checkpoint_chain_status: verificationAfterRevocation.checkpoint_chain.status,
    verification_status_before: verificationBefore.verification_status,
    verification_status_after_observation: verificationAfterObservation.verification_status,
    verification_status_after_revocation: verificationAfterRevocation.verification_status,
    verification_status_after_log_revocation: verificationAfterLogRevocation.verification_status,
    witness_coverage_totals: coverageBefore.totals,
  };
}
