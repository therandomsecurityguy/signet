import { createHash, generateKeyPairSync, sign as signBytes, type KeyObject } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { verifyTufRootMetadata, verifyTufTargetsMetadata } from '../src/index.js';
import { canonicalJsonString, type TufKey } from '../src/tuf-verify.js';

const REPOSITORY_ID = 'signet-local-test';
const ROOT_EXPIRES = '2035-01-02T03:04:05Z';
const TARGETS_EXPIRES = '2035-01-01T00:00:00Z';
const SNAPSHOT_EXPIRES = '2034-06-01T00:00:00Z';
const TIMESTAMP_EXPIRES = '2034-01-01T00:00:00Z';
const ROTATED_ROOT_EXPIRES = '2036-01-02T03:04:05Z';
const NOW = '2030-01-01T00:00:00Z';
const SHA256_DIGEST = 'ab'.repeat(32);

type TufDocument<S> = {
  envelope: { signed: S; signatures: Array<{ keyid: string; sig: string }> };
  signed: S;
  text: string;
  document_sha256: string;
};

type GeneratedKey = {
  key: TufKey;
  privateKey: KeyObject;
};

function sha256Hex(value: string | Uint8Array): string {
  return createHash('sha256').update(value).digest('hex');
}

function generateKey(algorithm: 'ed25519' | 'ecdsa'): GeneratedKey {
  if (algorithm === 'ed25519') {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const publicDer = Buffer.from(publicKey.export({ format: 'der', type: 'spki' }));
    return {
      privateKey,
      key: {
        keytype: 'ed25519',
        scheme: 'ed25519',
        keyval: { public: publicDer.subarray(publicDer.length - 32).toString('hex') },
      },
    };
  }
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  return {
    privateKey,
    key: {
      keytype: 'ecdsa',
      scheme: 'ecdsa-sha2-nistp256',
      keyval: { public: publicKey.export({ format: 'pem', type: 'spki' }).toString() },
    },
  };
}

function keyId(key: TufKey): string {
  return sha256Hex(canonicalJsonString(key));
}

function signatureFor(
  entry: GeneratedKey,
  signed: unknown,
): { keyid: string; sig: string } {
  const bytes = Buffer.from(canonicalJsonString(signed), 'utf8');
  const sig =
    entry.key.keytype === 'ed25519'
      ? signBytes(null, bytes, entry.privateKey).toString('hex')
      : signBytes('sha256', bytes, entry.privateKey).toString('hex');
  return { keyid: keyId(entry.key), sig };
}

function serialize<S>(envelope: { signed: S; signatures: Array<{ keyid: string; sig: string }> }): TufDocument<S> {
  const text = JSON.stringify(envelope, null, 2);
  return {
    envelope,
    signed: envelope.signed,
    text,
    document_sha256: sha256Hex(text),
  };
}

function makeTarget(repositoryId = REPOSITORY_ID) {
  return {
    length: 321,
    hashes: { sha256: SHA256_DIGEST },
    custom: {
      signet: {
        profile: 'signet-root-targets-v1',
        repository_id: repositoryId,
        publication_urn: 'urn:sg:skill-version:skill:fixture@v1',
        entity_type: 'SKILL_VERSION',
        publication_version: 1,
        publication_envelope_sha256: SHA256_DIGEST,
        artifact_sha256: [SHA256_DIGEST],
      },
    },
  };
}

function createRootDocument(input: {
  repository_id?: string;
  version?: number;
  expires?: string;
  rootKeys: GeneratedKey[];
  targetsKeys?: GeneratedKey[];
  snapshotKeys?: GeneratedKey[];
  timestampKeys?: GeneratedKey[];
  rootThreshold?: number;
  targetsThreshold?: number;
  signers?: GeneratedKey[];
}) {
  const repositoryId = input.repository_id ?? REPOSITORY_ID;
  const targetsKeys = input.targetsKeys ?? [generateKey('ecdsa')];
  const snapshotKeys = input.snapshotKeys ?? [];
  const timestampKeys = input.timestampKeys ?? [];
  const signed = {
    _type: 'root',
    spec_version: '1.0.37',
    version: input.version ?? 1,
    expires: input.expires ?? ROOT_EXPIRES,
    keys: Object.fromEntries(
      [...input.rootKeys, ...targetsKeys, ...snapshotKeys, ...timestampKeys].map((entry) => [keyId(entry.key), entry.key]),
    ),
    roles: {
      root: {
        keyids: input.rootKeys.map((entry) => keyId(entry.key)),
        threshold: input.rootThreshold ?? 1,
      },
      targets: {
        keyids: targetsKeys.map((entry) => keyId(entry.key)),
        threshold: input.targetsThreshold ?? 1,
      },
      ...(snapshotKeys.length > 0
        ? { snapshot: { keyids: snapshotKeys.map((entry) => keyId(entry.key)), threshold: 1 } }
        : {}),
      ...(timestampKeys.length > 0
        ? { timestamp: { keyids: timestampKeys.map((entry) => keyId(entry.key)), threshold: 1 } }
        : {}),
    },
    signet: { profile: 'signet-root-targets-v1', repository_id: repositoryId },
  };
  return serialize({
    signed,
    signatures: (input.signers ?? input.rootKeys).map((entry) => signatureFor(entry, signed)),
  });
}

function createTargetsDocument(input: {
  root: TufDocument<{ version: number; expires: string; signet: { repository_id: string } }>;
  version?: number;
  expires?: string;
  targetsKeys: GeneratedKey[];
  targetsThreshold?: number;
  signers?: GeneratedKey[];
  rootVersion?: number;
  rootSha256?: string;
  targets?: Record<string, unknown>;
}) {
  const signed = {
    _type: 'targets',
    spec_version: '1.0.37',
    version: input.version ?? 1,
    expires: input.expires ?? TARGETS_EXPIRES,
    targets: input.targets ?? { 'skill-publication.json': makeTarget() },
    signet: {
      profile: 'signet-root-targets-v1',
      repository_id: input.root.signed.signet.repository_id,
      root_version: input.rootVersion ?? input.root.signed.version,
      root_sha256: input.rootSha256 ?? input.root.document_sha256,
    },
  };
  return serialize({
    signed,
    signatures: (input.signers ?? input.targetsKeys).map((entry) => signatureFor(entry, signed)),
  });
}

function createSnapshotDocument(input: {
  root: TufDocument<{ version: number; expires: string; signet: { repository_id: string } }>;
  targets: TufDocument<{ version: number }>;
  version?: number;
  expires?: string;
  snapshotKeys: GeneratedKey[];
  signers?: GeneratedKey[];
  rootVersion?: number;
  rootSha256?: string;
  targetsMeta?: { version?: number; length?: number; sha256?: string };
}) {
  const signed = {
    _type: 'snapshot',
    spec_version: '1.0.37',
    version: input.version ?? 1,
    expires: input.expires ?? SNAPSHOT_EXPIRES,
    meta: {
      'targets.json': {
        version: input.targetsMeta?.version ?? input.targets.signed.version,
        length: input.targetsMeta?.length ?? Buffer.byteLength(input.targets.text, 'utf8'),
        hashes: { sha256: input.targetsMeta?.sha256 ?? input.targets.document_sha256 },
      },
    },
    signet: {
      profile: 'signet-root-targets-v1',
      repository_id: input.root.signed.signet.repository_id,
      root_version: input.rootVersion ?? input.root.signed.version,
      root_sha256: input.rootSha256 ?? input.root.document_sha256,
    },
  };
  return serialize({
    signed,
    signatures: (input.signers ?? input.snapshotKeys).map((entry) => signatureFor(entry, signed)),
  });
}

function createTimestampDocument(input: {
  root: TufDocument<{ version: number; expires: string; signet: { repository_id: string } }>;
  snapshot: TufDocument<{ version: number }>;
  version?: number;
  expires?: string;
  timestampKeys: GeneratedKey[];
  signers?: GeneratedKey[];
  rootVersion?: number;
  rootSha256?: string;
  snapshotMeta?: { version?: number; length?: number; sha256?: string };
}) {
  const signed = {
    _type: 'timestamp',
    spec_version: '1.0.37',
    version: input.version ?? 1,
    expires: input.expires ?? TIMESTAMP_EXPIRES,
    meta: {
      'snapshot.json': {
        version: input.snapshotMeta?.version ?? input.snapshot.signed.version,
        length: input.snapshotMeta?.length ?? Buffer.byteLength(input.snapshot.text, 'utf8'),
        hashes: { sha256: input.snapshotMeta?.sha256 ?? input.snapshot.document_sha256 },
      },
    },
    signet: {
      profile: 'signet-root-targets-v1',
      repository_id: input.root.signed.signet.repository_id,
      root_version: input.rootVersion ?? input.root.signed.version,
      root_sha256: input.rootSha256 ?? input.root.document_sha256,
    },
  };
  return serialize({
    signed,
    signatures: (input.signers ?? input.timestampKeys).map((entry) => signatureFor(entry, signed)),
  });
}

function createRepository(rootAlgorithm: 'ed25519' | 'ecdsa' = 'ed25519') {
  const rootKey = generateKey(rootAlgorithm);
  const targetsKey = generateKey(rootAlgorithm === 'ed25519' ? 'ecdsa' : 'ed25519');
  const root = createRootDocument({
    rootKeys: [rootKey],
    targetsKeys: [targetsKey],
  });
  const targets = createTargetsDocument({
    root,
    targetsKeys: [targetsKey],
  });
  return { rootKey, targetsKey, root, targets };
}

describe('verifyTufRootMetadata', () => {
  it.each(['ed25519', 'ecdsa'] as const)(
    'verifies a pinned %s root document and reports its checks',
    (algorithm) => {
      const rootKey = generateKey(algorithm);
      const targetsKey = generateKey(algorithm === 'ed25519' ? 'ecdsa' : 'ed25519');
      const root = createRootDocument({ rootKeys: [rootKey], targetsKeys: [targetsKey] });

      const result = verifyTufRootMetadata({
        root: Buffer.from(root.text, 'utf8'),
        expectedSha256: root.document_sha256,
        now: NOW,
      });

      expect(result).toMatchObject({
        valid: true,
        role: 'root',
        reason: 'verified',
        repository_id: REPOSITORY_ID,
        version: 1,
        document_sha256: root.document_sha256,
        expires: ROOT_EXPIRES,
        threshold: 1,
        valid_signature_count: 1,
        checks: {
          sha256_matches: true,
          root_threshold_verified: true,
          old_root_threshold_verified: null,
          version_progression_verified: null,
          expiry_progression_verified: null,
          not_expired: true,
        },
      });
      expect(result.signed_sha256).toBe(
        sha256Hex(canonicalJsonString(root.signed)),
      );
    },
  );

  it('requires a root digest pin or previous root anchor', () => {
    const repository = createRepository();
    expect(
      verifyTufRootMetadata({ root: repository.root.text } as never),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_ROOT_ANCHOR_REQUIRED',
      document_sha256: repository.root.document_sha256,
      checks: { sha256_matches: null, root_threshold_verified: false },
    });
  });

  it('rejects a root pin mismatch, invalid pins, expiry, and insufficient threshold', () => {
    const repository = createRepository();
    const rootBytes = Buffer.from(repository.root.text, 'utf8');

    expect(
      verifyTufRootMetadata({
        root: rootBytes,
        expectedSha256: 'cd'.repeat(32),
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_ROOT_SHA256_MISMATCH',
      checks: { sha256_matches: false },
    });
    expect(
      verifyTufRootMetadata({
        root: rootBytes,
        expectedSha256: 'not-a-sha',
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_ROOT_SHA256_INVALID' });
    expect(
      verifyTufRootMetadata({
        root: rootBytes,
        expectedSha256: repository.root.document_sha256,
        now: ROOT_EXPIRES,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_METADATA_EXPIRED',
      checks: { not_expired: false },
    });

    const secondKey = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const belowThreshold = createRootDocument({
      rootKeys: [repository.rootKey, secondKey],
      targetsKeys: [targetsKey],
      rootThreshold: 2,
      signers: [repository.rootKey],
    });
    expect(
      verifyTufRootMetadata({
        root: Buffer.from(belowThreshold.text, 'utf8'),
        expectedSha256: belowThreshold.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_THRESHOLD_NOT_MET',
      threshold: 2,
      valid_signature_count: 1,
    });
  });

  it('enforces dual-threshold rotation, version progression, and expiry progression', () => {
    const repository = createRepository();
    const newRootKey = generateKey('ed25519');
    const rotated = createRootDocument({
      version: 2,
      expires: ROTATED_ROOT_EXPIRES,
      rootKeys: [newRootKey],
      targetsKeys: [repository.targetsKey],
      signers: [repository.rootKey, newRootKey],
    });

    expect(
      verifyTufRootMetadata({
        root: Buffer.from(rotated.text, 'utf8'),
        expectedSha256: rotated.document_sha256,
        previousRoot: Buffer.from(repository.root.text, 'utf8'),
        now: NOW,
      }),
    ).toMatchObject({
      valid: true,
      reason: 'verified',
      version: 2,
      checks: {
        sha256_matches: true,
        root_threshold_verified: true,
        old_root_threshold_verified: true,
        version_progression_verified: true,
        expiry_progression_verified: true,
        not_expired: true,
      },
    });

    const unilateral = createRootDocument({
      version: 2,
      expires: ROTATED_ROOT_EXPIRES,
      rootKeys: [newRootKey],
      targetsKeys: [repository.targetsKey],
      signers: [newRootKey],
    });
    expect(
      verifyTufRootMetadata({
        root: Buffer.from(unilateral.text, 'utf8'),
        previousRoot: Buffer.from(repository.root.text, 'utf8'),
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_THRESHOLD_NOT_MET',
      checks: { old_root_threshold_verified: false },
    });

    const skipped = createRootDocument({
      version: 3,
      expires: ROTATED_ROOT_EXPIRES,
      rootKeys: [newRootKey],
      targetsKeys: [repository.targetsKey],
      signers: [repository.rootKey, newRootKey],
    });
    expect(
      verifyTufRootMetadata({
        root: Buffer.from(skipped.text, 'utf8'),
        previousRoot: Buffer.from(repository.root.text, 'utf8'),
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_VERSION_ROLLBACK',
      checks: { version_progression_verified: false },
    });

    const expiryRegression = createRootDocument({
      version: 2,
      expires: ROOT_EXPIRES,
      rootKeys: [newRootKey],
      targetsKeys: [repository.targetsKey],
      signers: [repository.rootKey, newRootKey],
    });
    expect(
      verifyTufRootMetadata({
        root: Buffer.from(expiryRegression.text, 'utf8'),
        previousRoot: Buffer.from(repository.root.text, 'utf8'),
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_ROOT_EXPIRY_REGRESSION',
      checks: { expiry_progression_verified: false },
    });
  });

  it('rejects malformed, duplicate-key, wrong-repository, and unsupported profile documents', () => {
    const repository = createRepository();
    const document = repository.root.text;
    const duplicateText = document.replace(
      '"version": 1',
      '"version": 1, "version": 2',
    );
    expect(
      verifyTufRootMetadata({
        root: Buffer.from(duplicateText, 'utf8'),
        expectedSha256: sha256Hex(duplicateText),
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_DOCUMENT_DUPLICATE_KEY' });
    const bomBytes = Buffer.concat([
      Buffer.from([0xef, 0xbb, 0xbf]),
      Buffer.from(document, 'utf8'),
    ]);
    expect(
      verifyTufRootMetadata({
        root: bomBytes,
        expectedSha256: sha256Hex(bomBytes),
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_DOCUMENT_JSON_INVALID' });
    expect(
      verifyTufRootMetadata({
        root: Buffer.from(document, 'utf8'),
        expectedSha256: repository.root.document_sha256,
        repositoryId: 'different-repository',
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_REPOSITORY_MISMATCH' });

    const unknownRole = JSON.parse(document) as {
      signed: { roles: Record<string, unknown> };
    };
    unknownRole.signed.roles['mirror'] = { keyids: [], threshold: 1 };
    const unknownRoleText = JSON.stringify(unknownRole);
    expect(
      verifyTufRootMetadata({
        root: Buffer.from(unknownRoleText, 'utf8'),
        expectedSha256: sha256Hex(unknownRoleText),
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_ROLE_UNSUPPORTED' });

    const rootKey = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const optionalRoleRoot = createRootDocument({
      rootKeys: [rootKey],
      targetsKeys: [targetsKey],
      snapshotKeys: [generateKey('ed25519')],
      timestampKeys: [generateKey('ecdsa')],
    });
    expect(
      verifyTufRootMetadata({
        root: Buffer.from(optionalRoleRoot.text, 'utf8'),
        expectedSha256: optionalRoleRoot.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: true, role: 'root' });
    const unpairedRoot = JSON.parse(optionalRoleRoot.text) as {
      signed: { roles: Record<string, unknown> };
    };
    delete unpairedRoot.signed.roles['timestamp'];
    const unpairedText = JSON.stringify(unpairedRoot);
    expect(
      verifyTufRootMetadata({
        root: Buffer.from(unpairedText, 'utf8'),
        expectedSha256: sha256Hex(unpairedText),
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_ROLE_DEFINITION_INVALID' });

    const sharedRoleKey = generateKey('ed25519');
    const reusedRoleRoot = createRootDocument({
      rootKeys: [generateKey('ed25519')],
      targetsKeys: [generateKey('ecdsa')],
      snapshotKeys: [sharedRoleKey],
      timestampKeys: [sharedRoleKey],
    });
    expect(
      verifyTufRootMetadata({
        root: Buffer.from(reusedRoleRoot.text, 'utf8'),
        expectedSha256: reusedRoleRoot.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_ROLE_KEY_REUSE' });
  });
});

describe('verifyTufTargetsMetadata', () => {
  it.each(['ed25519', 'ecdsa'] as const)(
    'verifies targets against root pin, bindings, expiry, and %s keys',
    (algorithm) => {
      const repository = createRepository(algorithm);
      const result = verifyTufTargetsMetadata({
        root: Buffer.from(repository.root.text, 'utf8'),
        targets: Buffer.from(repository.targets.text, 'utf8'),
        expectedRootSha256: repository.root.document_sha256,
        now: NOW,
      });
      expect(result).toMatchObject({
        valid: true,
        role: 'targets',
        reason: 'verified',
        repository_id: REPOSITORY_ID,
        version: 1,
        root_version: 1,
        root_sha256: repository.root.document_sha256,
        document_sha256: repository.targets.document_sha256,
        expires: TARGETS_EXPIRES,
        threshold: 1,
        valid_signature_count: 1,
        checks: {
          root_sha256_matches: true,
          root_threshold_verified: true,
          root_not_expired: true,
          targets_threshold_verified: true,
          root_binding_verified: true,
          targets_expiry_within_root: true,
          not_expired: true,
          version_progression_verified: null,
        },
      });
    },
  );

  it('verifies targets version progression against a previous targets file', () => {
    const repository = createRepository();
    const targetsV2 = createTargetsDocument({
      root: repository.root,
      targetsKeys: [repository.targetsKey],
      version: 2,
      expires: '2035-01-01T00:00:00Z',
    });
    expect(
      verifyTufTargetsMetadata({
        root: Buffer.from(repository.root.text, 'utf8'),
        targets: Buffer.from(targetsV2.text, 'utf8'),
        expectedRootSha256: repository.root.document_sha256,
        previousTargets: Buffer.from(repository.targets.text, 'utf8'),
        now: NOW,
      }),
    ).toMatchObject({
      valid: true,
      reason: 'verified',
      version: 2,
      checks: { version_progression_verified: true },
    });

    const skipped = createTargetsDocument({
      root: repository.root,
      targetsKeys: [repository.targetsKey],
      version: 3,
    });
    expect(
      verifyTufTargetsMetadata({
        root: Buffer.from(repository.root.text, 'utf8'),
        targets: Buffer.from(skipped.text, 'utf8'),
        expectedRootSha256: repository.root.document_sha256,
        previousTargets: Buffer.from(repository.targets.text, 'utf8'),
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_VERSION_ROLLBACK',
      checks: { version_progression_verified: false },
    });
  });

  it('verifies the snapshot/timestamp chain and fails closed on chain errors', () => {
    const rootKey = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const snapshotKey = generateKey('ed25519');
    const timestampKey = generateKey('ecdsa');
    const root = createRootDocument({
      rootKeys: [rootKey],
      targetsKeys: [targetsKey],
      snapshotKeys: [snapshotKey],
      timestampKeys: [timestampKey],
    });
    const targets = createTargetsDocument({ root, targetsKeys: [targetsKey] });
    const snapshot = createSnapshotDocument({ root, targets, snapshotKeys: [snapshotKey] });
    const timestamp = createTimestampDocument({
      root,
      snapshot,
      timestampKeys: [timestampKey],
    });
    const verifyChain = (overrides: Record<string, unknown> = {}) =>
      verifyTufTargetsMetadata({
        root: Buffer.from(root.text, 'utf8'),
        targets: Buffer.from(targets.text, 'utf8'),
        snapshot: Buffer.from(snapshot.text, 'utf8'),
        timestamp: Buffer.from(timestamp.text, 'utf8'),
        expectedRootSha256: root.document_sha256,
        now: NOW,
        ...overrides,
      });

    const verified = verifyChain();
    expect(verified).toMatchObject({
      valid: true,
      reason: 'verified',
      snapshot_document_sha256: snapshot.document_sha256,
      snapshot_version: 1,
      snapshot_expires: SNAPSHOT_EXPIRES,
      snapshot_threshold: 1,
      snapshot_valid_signature_count: 1,
      timestamp_document_sha256: timestamp.document_sha256,
      timestamp_version: 1,
      timestamp_expires: TIMESTAMP_EXPIRES,
      timestamp_threshold: 1,
      timestamp_valid_signature_count: 1,
      checks: {
        snapshot_threshold_verified: true,
        snapshot_root_binding_verified: true,
        snapshot_targets_binding_verified: true,
        snapshot_not_expired: true,
        snapshot_expiry_within_root: true,
        snapshot_version_progression_verified: null,
        timestamp_threshold_verified: true,
        timestamp_root_binding_verified: true,
        timestamp_snapshot_binding_verified: true,
        timestamp_not_expired: true,
        timestamp_expiry_within_root: true,
        timestamp_expiry_within_snapshot: true,
        timestamp_version_progression_verified: null,
      },
    });

    const snapshotV2 = createSnapshotDocument({
      root,
      targets,
      version: 2,
      snapshotKeys: [snapshotKey],
    });
    const timestampV2 = createTimestampDocument({
      root,
      snapshot: snapshotV2,
      version: 2,
      timestampKeys: [timestampKey],
    });
    expect(
      verifyChain({
        snapshot: Buffer.from(snapshotV2.text, 'utf8'),
        previousSnapshot: Buffer.from(snapshot.text, 'utf8'),
        timestamp: Buffer.from(timestampV2.text, 'utf8'),
        previousTimestamp: Buffer.from(timestamp.text, 'utf8'),
      }),
    ).toMatchObject({
      valid: true,
      checks: {
        snapshot_version_progression_verified: true,
        timestamp_version_progression_verified: true,
      },
    });

    expect(
      verifyChain({ snapshot: undefined }),
    ).toMatchObject({ valid: false, reason: 'TUF_SNAPSHOT_REQUIRED' });
    expect(
      verifyChain({ timestamp: undefined }),
    ).toMatchObject({ valid: false, reason: 'TUF_TIMESTAMP_REQUIRED' });

    const malformedSnapshot = JSON.parse(snapshot.text) as {
      signed: { meta: Record<string, unknown> };
    };
    malformedSnapshot.signed.meta['extra.json'] = snapshot.signed.meta['targets.json'];
    expect(
      verifyChain({ snapshot: Buffer.from(JSON.stringify(malformedSnapshot), 'utf8') }),
    ).toMatchObject({ valid: false, reason: 'TUF_SNAPSHOT_META_INVALID' });
    const malformedTimestamp = JSON.parse(timestamp.text) as {
      signed: { meta: Record<string, unknown> };
    };
    malformedTimestamp.signed.meta['extra.json'] = timestamp.signed.meta['snapshot.json'];
    expect(
      verifyChain({ timestamp: Buffer.from(JSON.stringify(malformedTimestamp), 'utf8') }),
    ).toMatchObject({ valid: false, reason: 'TUF_TIMESTAMP_META_INVALID' });

    const legacy = createRepository();
    expect(
      verifyTufTargetsMetadata({
        root: Buffer.from(legacy.root.text, 'utf8'),
        targets: Buffer.from(legacy.targets.text, 'utf8'),
        snapshot: Buffer.from(snapshot.text, 'utf8'),
        timestamp: Buffer.from(timestamp.text, 'utf8'),
        expectedRootSha256: legacy.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_SNAPSHOT_TIMESTAMP_UNEXPECTED' });
    expect(
      verifyTufTargetsMetadata({
        root: Buffer.from(legacy.root.text, 'utf8'),
        targets: Buffer.from(legacy.targets.text, 'utf8'),
        previousSnapshot: Buffer.from(snapshot.text, 'utf8'),
        expectedRootSha256: legacy.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_SNAPSHOT_TIMESTAMP_UNEXPECTED' });
    expect(
      verifyTufTargetsMetadata({
        root: Buffer.from(legacy.root.text, 'utf8'),
        targets: Buffer.from(legacy.targets.text, 'utf8'),
        previousTimestamp: Buffer.from(timestamp.text, 'utf8'),
        expectedRootSha256: legacy.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_SNAPSHOT_TIMESTAMP_UNEXPECTED' });

    const wrongSnapshotSigner = createSnapshotDocument({
      root,
      targets,
      snapshotKeys: [snapshotKey],
      signers: [timestampKey],
    });
    expect(
      verifyChain({ snapshot: Buffer.from(wrongSnapshotSigner.text, 'utf8') }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_THRESHOLD_NOT_MET',
      checks: { snapshot_threshold_verified: false },
    });

    const wrongSnapshotRoot = createSnapshotDocument({
      root,
      targets,
      snapshotKeys: [snapshotKey],
      rootVersion: 2,
    });
    expect(
      verifyChain({ snapshot: Buffer.from(wrongSnapshotRoot.text, 'utf8') }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_SNAPSHOT_ROOT_MISMATCH',
      checks: { snapshot_root_binding_verified: false },
    });

    const wrongSnapshotTargets = createSnapshotDocument({
      root,
      targets,
      snapshotKeys: [snapshotKey],
      targetsMeta: { sha256: '00'.repeat(32) },
    });
    expect(
      verifyChain({ snapshot: Buffer.from(wrongSnapshotTargets.text, 'utf8') }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_SNAPSHOT_TARGETS_MISMATCH',
      checks: { snapshot_targets_binding_verified: false },
    });
    const wrongSnapshotTargetsVersion = createSnapshotDocument({
      root,
      targets,
      snapshotKeys: [snapshotKey],
      targetsMeta: { version: 2 },
    });
    expect(
      verifyChain({ snapshot: Buffer.from(wrongSnapshotTargetsVersion.text, 'utf8') }),
    ).toMatchObject({ valid: false, reason: 'TUF_SNAPSHOT_TARGETS_MISMATCH' });
    const wrongSnapshotTargetsLength = createSnapshotDocument({
      root,
      targets,
      snapshotKeys: [snapshotKey],
      targetsMeta: { length: 1 },
    });
    expect(
      verifyChain({ snapshot: Buffer.from(wrongSnapshotTargetsLength.text, 'utf8') }),
    ).toMatchObject({ valid: false, reason: 'TUF_SNAPSHOT_TARGETS_MISMATCH' });

    const outlivingSnapshot = createSnapshotDocument({
      root,
      targets,
      expires: ROTATED_ROOT_EXPIRES,
      snapshotKeys: [snapshotKey],
    });
    expect(
      verifyChain({ snapshot: Buffer.from(outlivingSnapshot.text, 'utf8') }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_SNAPSHOT_EXPIRY_INVALID',
      checks: { snapshot_expiry_within_root: false },
    });

    const regressedSnapshot = createSnapshotDocument({
      root,
      targets,
      version: 3,
      snapshotKeys: [snapshotKey],
    });
    expect(
      verifyChain({
        snapshot: Buffer.from(regressedSnapshot.text, 'utf8'),
        previousSnapshot: Buffer.from(snapshot.text, 'utf8'),
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_VERSION_ROLLBACK',
      checks: { snapshot_version_progression_verified: false },
    });

    const wrongTimestampSigner = createTimestampDocument({
      root,
      snapshot,
      timestampKeys: [timestampKey],
      signers: [snapshotKey],
    });
    expect(
      verifyChain({ timestamp: Buffer.from(wrongTimestampSigner.text, 'utf8') }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_THRESHOLD_NOT_MET',
      checks: { timestamp_threshold_verified: false },
    });

    const wrongTimestampRoot = createTimestampDocument({
      root,
      snapshot,
      timestampKeys: [timestampKey],
      rootVersion: 2,
    });
    expect(
      verifyChain({ timestamp: Buffer.from(wrongTimestampRoot.text, 'utf8') }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_TIMESTAMP_ROOT_MISMATCH',
      checks: { timestamp_root_binding_verified: false },
    });

    const wrongTimestampSnapshot = createTimestampDocument({
      root,
      snapshot,
      timestampKeys: [timestampKey],
      snapshotMeta: { sha256: '00'.repeat(32) },
    });
    expect(
      verifyChain({ timestamp: Buffer.from(wrongTimestampSnapshot.text, 'utf8') }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_TIMESTAMP_SNAPSHOT_MISMATCH',
      checks: { timestamp_snapshot_binding_verified: false },
    });
    const wrongTimestampSnapshotVersion = createTimestampDocument({
      root,
      snapshot,
      timestampKeys: [timestampKey],
      snapshotMeta: { version: 2 },
    });
    expect(
      verifyChain({ timestamp: Buffer.from(wrongTimestampSnapshotVersion.text, 'utf8') }),
    ).toMatchObject({ valid: false, reason: 'TUF_TIMESTAMP_SNAPSHOT_MISMATCH' });
    const wrongTimestampSnapshotLength = createTimestampDocument({
      root,
      snapshot,
      timestampKeys: [timestampKey],
      snapshotMeta: { length: 1 },
    });
    expect(
      verifyChain({ timestamp: Buffer.from(wrongTimestampSnapshotLength.text, 'utf8') }),
    ).toMatchObject({ valid: false, reason: 'TUF_TIMESTAMP_SNAPSHOT_MISMATCH' });

    const outlivingTimestamp = createTimestampDocument({
      root,
      snapshot,
      expires: '2034-06-01T00:00:01Z',
      timestampKeys: [timestampKey],
    });
    expect(
      verifyChain({ timestamp: Buffer.from(outlivingTimestamp.text, 'utf8') }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_TIMESTAMP_EXPIRY_INVALID',
      checks: { timestamp_expiry_within_snapshot: false },
    });

    expect(verifyChain({ now: TIMESTAMP_EXPIRES })).toMatchObject({
      valid: false,
      reason: 'TUF_METADATA_EXPIRED',
      checks: { timestamp_not_expired: false },
    });

    const regressedTimestamp = createTimestampDocument({
      root,
      snapshot,
      version: 3,
      timestampKeys: [timestampKey],
    });
    expect(
      verifyChain({
        timestamp: Buffer.from(regressedTimestamp.text, 'utf8'),
        previousTimestamp: Buffer.from(timestamp.text, 'utf8'),
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_VERSION_ROLLBACK',
      checks: { timestamp_version_progression_verified: false },
    });
  });

  it('fails closed on root pin, signature, root binding, expiry, and root expiry errors', () => {
    const repository = createRepository();
    const rootBytes = Buffer.from(repository.root.text, 'utf8');
    const targetsBytes = Buffer.from(repository.targets.text, 'utf8');

    expect(
      verifyTufTargetsMetadata({
        root: rootBytes,
        targets: targetsBytes,
        expectedRootSha256: 'cd'.repeat(32),
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_ROOT_SHA256_MISMATCH',
      checks: { root_sha256_matches: false },
    });
    expect(
      verifyTufTargetsMetadata({
        root: rootBytes,
        targets: targetsBytes,
        expectedRootSha256: 'bad',
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_ROOT_SHA256_INVALID' });

    const wrongSigner = generateKey('ed25519');
    const badSignature = createTargetsDocument({
      root: repository.root,
      targetsKeys: [repository.targetsKey],
      signers: [wrongSigner],
    });
    expect(
      verifyTufTargetsMetadata({
        root: rootBytes,
        targets: Buffer.from(badSignature.text, 'utf8'),
        expectedRootSha256: repository.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_THRESHOLD_NOT_MET' });

    const wrongBinding = createTargetsDocument({
      root: repository.root,
      targetsKeys: [repository.targetsKey],
      rootVersion: 2,
    });
    expect(
      verifyTufTargetsMetadata({
        root: rootBytes,
        targets: Buffer.from(wrongBinding.text, 'utf8'),
        expectedRootSha256: repository.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_TARGETS_ROOT_MISMATCH',
      checks: { root_binding_verified: false },
    });

    expect(
      verifyTufTargetsMetadata({
        root: rootBytes,
        targets: targetsBytes,
        expectedRootSha256: repository.root.document_sha256,
        now: TARGETS_EXPIRES,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_METADATA_EXPIRED',
      checks: { not_expired: false },
    });
    expect(
      verifyTufTargetsMetadata({
        root: rootBytes,
        targets: targetsBytes,
        expectedRootSha256: repository.root.document_sha256,
        now: ROOT_EXPIRES,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_ROOT_EXPIRED',
      checks: { root_not_expired: false },
    });

    const outlivesRoot = createTargetsDocument({
      root: repository.root,
      targetsKeys: [repository.targetsKey],
      expires: ROTATED_ROOT_EXPIRES,
    });
    expect(
      verifyTufTargetsMetadata({
        root: rootBytes,
        targets: Buffer.from(outlivesRoot.text, 'utf8'),
        expectedRootSha256: repository.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_TARGETS_EXPIRY_INVALID',
      checks: { targets_expiry_within_root: false },
    });
  });

  it('accepts UTF-8 string inputs and fails closed on lossy string text', () => {
    const repository = createRepository();
    expect(
      verifyTufRootMetadata({
        root: repository.root.text,
        expectedSha256: repository.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: true, reason: 'verified' });
    expect(
      verifyTufTargetsMetadata({
        root: repository.root.text,
        targets: repository.targets.text,
        expectedRootSha256: repository.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: true, reason: 'verified' });
    expect(
      verifyTufRootMetadata({
        root: '\ud800',
        expectedSha256: repository.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_DOCUMENT_ENCODING_INVALID',
      document_sha256: '',
    });
  });
});
