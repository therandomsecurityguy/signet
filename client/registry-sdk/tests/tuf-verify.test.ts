import { createHash, generateKeyPairSync, sign as signBytes, type KeyObject } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { verifyTufRootMetadata, verifyTufTargetsMetadata } from '../src/index.js';
import { canonicalJsonString, type TufKey } from '../src/tuf-verify.js';

const REPOSITORY_ID = 'signet-local-test';
const ROOT_EXPIRES = '2035-01-02T03:04:05Z';
const TARGETS_EXPIRES = '2035-01-01T00:00:00Z';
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
    const optionalRoleTargets = createTargetsDocument({
      root: optionalRoleRoot,
      targetsKeys: [targetsKey],
    });
    expect(
      verifyTufTargetsMetadata({
        root: Buffer.from(optionalRoleRoot.text, 'utf8'),
        targets: Buffer.from(optionalRoleTargets.text, 'utf8'),
        expectedRootSha256: optionalRoleRoot.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_SNAPSHOT_TIMESTAMP_OFFLINE_UNSUPPORTED' });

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
