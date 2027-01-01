import {
  constants as cryptoConstants,
  createHash,
  generateKeyPairSync,
  sign as signBytes,
  type KeyObject,
} from 'node:crypto';

import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

import {
  TufVerificationError,
  type TufClientState,
  createTufClientState,
  createTufInstallState,
  fetchTufMirrorResource as fetchTufMirrorResourceRaw,
  fetchTufVerifiedMetadata as fetchTufVerifiedMetadataRaw,
  fetchTufVerifiedRootUpdate as fetchTufVerifiedRootUpdateRaw,
  fetchTufVerifiedTarget as fetchTufVerifiedTargetRaw,
  fetchTufVerifiedTargets as fetchTufVerifiedTargetsRaw,
  parseTufClientState,
  parseTufInstallState,
  pruneTufInstallState,
  refreshTufClient as refreshTufClientRaw,
  updateTufClient as updateTufClientRaw,
  checkTufStagedUpdate as checkTufStagedUpdateRaw,
  createTufStagedUpdate as createTufStagedUpdateRaw,
  verifyTufStagedUpdate,
  validateTufStagedUpdateHighWater,
  parseTufGenerationManifest,
  serializeTufClientState,
  serializeTufInstallState,
  verifyTufInstallState,
  tufClientStatePreviousInputs,
  selectTufMirrorCandidates as selectTufMirrorCandidatesRaw,
  verifyTufClientState as verifyTufClientStateRaw,
  verifyTufMirrorsMetadata as verifyTufMirrorsMetadataRaw,
  verifyTufRootMetadata as verifyTufRootMetadataRaw,
  verifyTufSnapshotMetadata as verifyTufSnapshotMetadataRaw,
  verifyTufTargetsMetadata as verifyTufTargetsMetadataRaw,
  verifyTufTimestampMetadata as verifyTufTimestampMetadataRaw,
} from '../src/index.js';
import {
  canonicalJsonString,
  computeStandardTufKeyId,
  standardCanonicalJsonString,
  isValidTufDelegationPathPattern,
  isValidTufTargetPath,
  tufConsistentTargetFilename,
  tufDelegationPathMatches,
  type TufKey,
} from '../src/tuf-verify.js';

type ClassicalDefaultInput = { requirePqc?: boolean };
function withClassicalOptOut<T extends ClassicalDefaultInput, R>(
  fn: (input: T) => R,
): (input: T) => R {
  return (input) => fn({ requirePqc: false, ...input });
}

const fetchTufMirrorResource = withClassicalOptOut(fetchTufMirrorResourceRaw);
const fetchTufVerifiedMetadata = withClassicalOptOut(fetchTufVerifiedMetadataRaw);
const fetchTufVerifiedRootUpdate = withClassicalOptOut(fetchTufVerifiedRootUpdateRaw);
const fetchTufVerifiedTarget = withClassicalOptOut(fetchTufVerifiedTargetRaw);
const fetchTufVerifiedTargets = withClassicalOptOut(fetchTufVerifiedTargetsRaw);
const refreshTufClient = withClassicalOptOut(refreshTufClientRaw);
const updateTufClient = withClassicalOptOut(updateTufClientRaw);
const checkTufStagedUpdate = withClassicalOptOut(checkTufStagedUpdateRaw);
const createTufStagedUpdate = withClassicalOptOut(createTufStagedUpdateRaw);
const selectTufMirrorCandidates = withClassicalOptOut(selectTufMirrorCandidatesRaw);
const verifyTufClientState = withClassicalOptOut(verifyTufClientStateRaw);
const verifyTufMirrorsMetadata = withClassicalOptOut(verifyTufMirrorsMetadataRaw);
const verifyTufRootMetadata = withClassicalOptOut(verifyTufRootMetadataRaw);
const verifyTufSnapshotMetadata = withClassicalOptOut(verifyTufSnapshotMetadataRaw);
const verifyTufTargetsMetadata = withClassicalOptOut(verifyTufTargetsMetadataRaw);
const verifyTufTimestampMetadata = withClassicalOptOut(verifyTufTimestampMetadataRaw);

const REPOSITORY_ID = 'signet-local-test';
const ROOT_EXPIRES = '2035-01-02T03:04:05Z';
const TARGETS_EXPIRES = '2035-01-01T00:00:00Z';
const SNAPSHOT_EXPIRES = '2034-06-01T00:00:00Z';
const TIMESTAMP_EXPIRES = '2034-01-01T00:00:00Z';
const MIRRORS_EXPIRES = '2034-02-01T00:00:00Z';
const ROTATED_ROOT_EXPIRES = '2036-01-02T03:04:05Z';
const NOW = '2030-01-01T00:00:00Z';
const SHA256_DIGEST = 'ab'.repeat(32);

type TufDocument<S> = {
  envelope: { signed: S; signatures: Array<{ keyid: string; sig: string }> };
  signed: S;
  text: string;
  document_sha256: string;
};

type KeyAlgorithm =
  | 'ed25519'
  | 'ed448'
  | 'ecdsa'
  | 'ecdsa-p384'
  | 'rsa'
  | 'ml-dsa-44'
  | 'ml-dsa-65'
  | 'ml-dsa-87';

type GeneratedKey = {
  key: TufKey;
  privateKey: KeyObject;
};

function sha256Hex(value: string | Uint8Array): string {
  return createHash('sha256').update(value).digest('hex');
}

function generateKey(algorithm: KeyAlgorithm): GeneratedKey {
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
  if (algorithm === 'ed448') {
    const { privateKey, publicKey } = generateKeyPairSync('ed448');
    const publicDer = Buffer.from(publicKey.export({ format: 'der', type: 'spki' }));
    return {
      privateKey,
      key: {
        keytype: 'ed448',
        scheme: 'ed448',
        keyval: { public: publicDer.subarray(publicDer.length - 57).toString('hex') },
      },
    };
  }
  if (
    algorithm === 'ml-dsa-44' ||
    algorithm === 'ml-dsa-65' ||
    algorithm === 'ml-dsa-87'
  ) {
    const { privateKey, publicKey } = generateKeyPairSync(algorithm);
    return {
      privateKey,
      key: {
        keytype: algorithm,
        scheme: algorithm,
        keyval: { public: publicKey.export({ format: 'pem', type: 'spki' }).toString() },
      },
    };
  }
  if (algorithm === 'rsa') {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    return {
      privateKey,
      key: {
        keytype: 'rsa',
        scheme: 'rsassa-pss-sha256',
        keyval: { public: publicKey.export({ format: 'pem', type: 'spki' }).toString() },
      },
    };
  }
  const p384 = algorithm === 'ecdsa-p384';
  const { privateKey, publicKey } = generateKeyPairSync('ec', {
    namedCurve: p384 ? 'P-384' : 'P-256',
  });
  return {
    privateKey,
    key: {
      keytype: 'ecdsa',
      scheme: p384 ? 'ecdsa-sha2-nistp384' : 'ecdsa-sha2-nistp256',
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
    entry.key.keytype === 'ed25519' ||
    entry.key.keytype === 'ed448' ||
    entry.key.keytype === 'ml-dsa-44' ||
    entry.key.keytype === 'ml-dsa-65' ||
    entry.key.keytype === 'ml-dsa-87'
      ? signBytes(null, bytes, entry.privateKey).toString('hex')
      : entry.key.keytype === 'rsa'
        ? signBytes(
            'sha256',
            bytes,
            {
              key: entry.privateKey,
              padding: cryptoConstants.RSA_PKCS1_PSS_PADDING,
              saltLength: cryptoConstants.RSA_PSS_SALTLEN_DIGEST,
            },
          ).toString('hex')
        : signBytes(
            entry.key.scheme === 'ecdsa-sha2-nistp384' ? 'sha384' : 'sha256',
            bytes,
            entry.privateKey,
          ).toString('hex');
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
  mirrorsKeys?: GeneratedKey[];
  rootThreshold?: number;
  targetsThreshold?: number;
  mirrorsThreshold?: number;
  mirrorsRoleEncoding?: 'legacy' | 'signet_extension';
  consistent_snapshot?: boolean;
  signers?: GeneratedKey[];
}) {
  const repositoryId = input.repository_id ?? REPOSITORY_ID;
  const targetsKeys = input.targetsKeys ?? [generateKey('ecdsa')];
  const snapshotKeys = input.snapshotKeys ?? [];
  const timestampKeys = input.timestampKeys ?? [];
  const mirrorsKeys = input.mirrorsKeys ?? [];
  const signed = {
    _type: 'root',
    spec_version: '1.0.37',
    ...(input.consistent_snapshot !== undefined ? { consistent_snapshot: input.consistent_snapshot } : {}),
    version: input.version ?? 1,
    expires: input.expires ?? ROOT_EXPIRES,
    keys: Object.fromEntries(
      [...input.rootKeys, ...targetsKeys, ...snapshotKeys, ...timestampKeys, ...mirrorsKeys].map((entry) => [keyId(entry.key), entry.key]),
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
      ...(mirrorsKeys.length > 0 && input.mirrorsRoleEncoding !== 'signet_extension'
        ? { mirrors: { keyids: mirrorsKeys.map((entry) => keyId(entry.key)), threshold: input.mirrorsThreshold ?? 1 } }
        : {}),
    },
    signet: {
      profile: 'signet-root-targets-v1',
      repository_id: repositoryId,
      ...(mirrorsKeys.length > 0 && input.mirrorsRoleEncoding === 'signet_extension'
        ? {
            mirrors_role: {
              keyids: mirrorsKeys.map((entry) => keyId(entry.key)),
              threshold: input.mirrorsThreshold ?? 1,
            },
          }
        : {}),
    },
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
  delegations?: Record<string, unknown>;
  role_name?: string;
}) {
  const signed = {
    _type: 'targets',
    spec_version: '1.0.37',
    version: input.version ?? 1,
    expires: input.expires ?? TARGETS_EXPIRES,
    targets: input.targets ?? { 'skill-publication.json': makeTarget() },
    ...(input.delegations !== undefined ? { delegations: input.delegations } : {}),
    signet: {
      profile: 'signet-root-targets-v1',
      repository_id: input.root.signed.signet.repository_id,
      root_version: input.rootVersion ?? input.root.signed.version,
      root_sha256: input.rootSha256 ?? input.root.document_sha256,
      ...(input.role_name !== undefined ? { role_name: input.role_name } : {}),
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
  delegated?: Record<string, { signed: { version: number }; text: string; document_sha256: string }>;
  delegatedMeta?: Record<string, { version?: number; length?: number; sha256?: string }>;
}) {
  const meta: Record<string, unknown> = {
    'targets.json': {
      version: input.targetsMeta?.version ?? input.targets.signed.version,
      length: input.targetsMeta?.length ?? Buffer.byteLength(input.targets.text, 'utf8'),
      hashes: { sha256: input.targetsMeta?.sha256 ?? input.targets.document_sha256 },
    },
    ...Object.fromEntries(
      Object.entries(input.delegated ?? {}).map(([name, document]) => [
        `${name}.json`,
        {
          version: input.delegatedMeta?.[name]?.version ?? document.signed.version,
          length: input.delegatedMeta?.[name]?.length ?? Buffer.byteLength(document.text, 'utf8'),
          hashes: {
            sha256: input.delegatedMeta?.[name]?.sha256 ?? document.document_sha256,
          },
        },
      ]),
    ),
  };
  const signed = {
    _type: 'snapshot',
    spec_version: '1.0.37',
    version: input.version ?? 1,
    expires: input.expires ?? SNAPSHOT_EXPIRES,
    meta,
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

function makeMirrorEntry(overrides: Record<string, unknown> = {}) {
  return {
    urlbase: 'https://mirror.example.test/signet',
    metapath: 'metadata/',
    targetspath: 'targets/',
    metacontent: ['*.json'],
    targetscontent: ['*'],
    custom: { region: 'us-east' },
    ...overrides,
  };
}

function createMirrorsDocument(input: {
  root: TufDocument<{ version: number; expires: string; signet: { repository_id: string } }>;
  version?: number;
  expires?: string;
  mirrorsKeys: GeneratedKey[];
  mirrors?: Array<Record<string, unknown>>;
  signers?: GeneratedKey[];
  rootVersion?: number;
  rootSha256?: string;
}) {
  const signed = {
    _type: 'mirrors',
    spec_version: '1.0.37',
    version: input.version ?? 1,
    expires: input.expires ?? MIRRORS_EXPIRES,
    mirrors: input.mirrors ?? [makeMirrorEntry()],
    signet: {
      profile: 'signet-root-targets-v1',
      repository_id: input.root.signed.signet.repository_id,
      root_version: input.rootVersion ?? input.root.signed.version,
      root_sha256: input.rootSha256 ?? input.root.document_sha256,
    },
  };
  return serialize({
    signed,
    signatures: (input.signers ?? input.mirrorsKeys).map((entry) => signatureFor(entry, signed)),
  });
}

function createRepository(rootAlgorithm: KeyAlgorithm = 'ed25519') {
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
  it.each(['ed25519', 'ecdsa', 'ecdsa-p384', 'ml-dsa-65'] as const)(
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
    const mirrorsRoleRoot = createRootDocument({
      rootKeys: [rootKey],
      targetsKeys: [targetsKey],
      mirrorsKeys: [generateKey('ed25519')],
    });
    expect(
      verifyTufRootMetadata({
        root: Buffer.from(mirrorsRoleRoot.text, 'utf8'),
        expectedSha256: mirrorsRoleRoot.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: true, role: 'root' });
    const reusedMirrorsRoot = createRootDocument({
      rootKeys: [rootKey],
      targetsKeys: [targetsKey],
      mirrorsKeys: [rootKey],
    });
    expect(
      verifyTufRootMetadata({
        root: Buffer.from(reusedMirrorsRoot.text, 'utf8'),
        expectedSha256: reusedMirrorsRoot.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_ROLE_KEY_REUSE' });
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
  it('verifies ECDSA P-384 keys and rejects scheme/curve mismatches and wrong digest', () => {
    const p384 = generateKey('ecdsa-p384');
    const targetsKey = generateKey('ecdsa-p384');
    const root = createRootDocument({ rootKeys: [p384], targetsKeys: [targetsKey] });
    const targets = createTargetsDocument({ root, targetsKeys: [targetsKey] });
    expect(
      verifyTufRootMetadata({
        root: Buffer.from(root.text, 'utf8'),
        expectedSha256: root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: true, reason: 'verified' });
    expect(
      verifyTufTargetsMetadata({
        root: Buffer.from(root.text, 'utf8'),
        targets: Buffer.from(targets.text, 'utf8'),
        expectedRootSha256: root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: true, reason: 'verified' });

    const p256 = generateKey('ecdsa');
    const mismatchedCurve = {
      privateKey: p256.privateKey,
      key: { ...p256.key, scheme: 'ecdsa-sha2-nistp384' },
    } satisfies GeneratedKey;
    const mismatchedCurveRoot = createRootDocument({
      rootKeys: [mismatchedCurve],
      targetsKeys: [generateKey('ed25519')],
    });
    expect(
      verifyTufRootMetadata({
        root: Buffer.from(mismatchedCurveRoot.text, 'utf8'),
        expectedSha256: mismatchedCurveRoot.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_KEY_PUBLIC_INVALID' });

    const mismatchedScheme = {
      privateKey: p384.privateKey,
      key: { ...p384.key, scheme: 'ecdsa-sha2-nistp256' },
    } satisfies GeneratedKey;
    const mismatchedSchemeRoot = createRootDocument({
      rootKeys: [mismatchedScheme],
      targetsKeys: [generateKey('ed25519')],
    });
    expect(
      verifyTufRootMetadata({
        root: Buffer.from(mismatchedSchemeRoot.text, 'utf8'),
        expectedSha256: mismatchedSchemeRoot.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_KEY_PUBLIC_INVALID' });

    const wrongDigestSignature = signBytes(
      'sha256',
      Buffer.from(canonicalJsonString(root.signed), 'utf8'),
      p384.privateKey,
    ).toString('hex');
    const wrongDigest = serialize({
      signed: root.signed,
      signatures: [{ keyid: keyId(p384.key), sig: wrongDigestSignature }],
    });
    const wrongDigestResult = verifyTufRootMetadata({
      root: Buffer.from(wrongDigest.text, 'utf8'),
      expectedSha256: wrongDigest.document_sha256,
      now: NOW,
    });
    expect(wrongDigestResult).toMatchObject({
      valid: false,
      reason: 'TUF_THRESHOLD_NOT_MET',
      signature_checks: [{ status: 'invalid' }],
    });

    const oversizedP384Der = `30370232${'01'}${'00'.repeat(49)}020101`;
    const invalidDer = serialize({
      signed: root.signed,
      signatures: [{ keyid: keyId(p384.key), sig: oversizedP384Der }],
    });
    expect(
      verifyTufRootMetadata({
        root: Buffer.from(invalidDer.text, 'utf8'),
        expectedSha256: invalidDer.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_SIGNATURE_INVALID' });

    const overlongSignature = serialize({
      signed: root.signed,
      signatures: [{ keyid: keyId(p384.key), sig: '00'.repeat(105) }],
    });
    expect(
      verifyTufRootMetadata({
        root: Buffer.from(overlongSignature.text, 'utf8'),
        expectedSha256: overlongSignature.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_SIGNATURE_INVALID' });
  });
  it('verifies ML-DSA-65 keys and rejects key scheme mismatches and malformed signatures', () => {
    const mldsa = generateKey('ml-dsa-65');
    const targetsKey = generateKey('ml-dsa-65');
    const root = createRootDocument({ rootKeys: [mldsa], targetsKeys: [targetsKey] });
    const targets = createTargetsDocument({ root, targetsKeys: [targetsKey] });
    expect(
      verifyTufRootMetadata({
        root: Buffer.from(root.text, 'utf8'),
        expectedSha256: root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: true, reason: 'verified' });
    expect(
      verifyTufTargetsMetadata({
        root: Buffer.from(root.text, 'utf8'),
        targets: Buffer.from(targets.text, 'utf8'),
        expectedRootSha256: root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: true, reason: 'verified' });

    const mismatchedScheme = {
      privateKey: mldsa.privateKey,
      key: { ...mldsa.key, scheme: 'ed25519' },
    } satisfies GeneratedKey;
    const mismatchedRoot = createRootDocument({
      rootKeys: [mismatchedScheme],
      targetsKeys: [generateKey('ed25519')],
    });
    expect(
      verifyTufRootMetadata({
        root: Buffer.from(mismatchedRoot.text, 'utf8'),
        expectedSha256: mismatchedRoot.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_KEY_ALGORITHM_INVALID' });

    const tamperedBytes = Buffer.from(root.envelope.signatures[0]!.sig, 'hex');
    tamperedBytes[tamperedBytes.length - 1] = (tamperedBytes[tamperedBytes.length - 1]! ^ 0xff) & 0xff;
    const tampered = serialize({
      signed: root.signed,
      signatures: [{ keyid: keyId(mldsa.key), sig: tamperedBytes.toString('hex') }],
    });
    expect(
      verifyTufRootMetadata({
        root: Buffer.from(tampered.text, 'utf8'),
        expectedSha256: tampered.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_THRESHOLD_NOT_MET',
      signature_checks: [{ status: 'invalid' }],
    });

    for (const length of [3308, 3310]) {
      const wrongLength = serialize({
        signed: root.signed,
        signatures: [{ keyid: keyId(mldsa.key), sig: '00'.repeat(length) }],
      });
      expect(
        verifyTufRootMetadata({
          root: Buffer.from(wrongLength.text, 'utf8'),
          expectedSha256: wrongLength.document_sha256,
          now: NOW,
        }),
      ).toMatchObject({ valid: false, reason: 'TUF_SIGNATURE_INVALID' });
    }
  });

  it('verifies Ed448, RSA-PSS, and ML-DSA-44/87 keys with strict encoding and PQC thresholds', () => {
    const cases: Array<[KeyAlgorithm, number]> = [
      ['ed448', 114],
      ['rsa', 256],
      ['ml-dsa-44', 2420],
      ['ml-dsa-87', 4627],
    ];
    for (const [algorithm, signatureBytes] of cases) {
      const rootKey = generateKey(algorithm);
      const targetsKey = generateKey(algorithm);
      const root = createRootDocument({ rootKeys: [rootKey], targetsKeys: [targetsKey] });
      const targets = createTargetsDocument({ root, targetsKeys: [targetsKey] });
      const rootBytes = Buffer.from(root.text, 'utf8');
      expect(
        verifyTufRootMetadata({ root: rootBytes, expectedSha256: root.document_sha256, now: NOW }),
        algorithm,
      ).toMatchObject({ valid: true, reason: 'verified' });
      expect(
        verifyTufTargetsMetadata({
          root: rootBytes,
          targets: Buffer.from(targets.text, 'utf8'),
          expectedRootSha256: root.document_sha256,
          now: NOW,
        }),
        algorithm,
      ).toMatchObject({ valid: true, reason: 'verified' });

      const rawDefault = verifyTufRootMetadataRaw({
        root: rootBytes,
        expectedSha256: root.document_sha256,
        now: NOW,
      });
      if (algorithm.startsWith('ml-dsa')) {
        expect(rawDefault, algorithm).toMatchObject({ valid: true, reason: 'verified' });
      } else {
        expect(rawDefault, algorithm).toMatchObject({
          valid: false,
          reason: 'TUF_PQC_THRESHOLD_NOT_MET',
        });
      }

      const wrongLength = serialize({
        signed: root.signed,
        signatures: [
          {
            keyid: keyId(rootKey.key),
            sig: '00'.repeat(algorithm === 'rsa' ? signatureBytes - 1 : signatureBytes + 1),
          },
        ],
      });
      expect(
        verifyTufRootMetadata({
          root: Buffer.from(wrongLength.text, 'utf8'),
          expectedSha256: wrongLength.document_sha256,
          now: NOW,
        }),
        algorithm,
      ).toMatchObject({ valid: false, reason: 'TUF_SIGNATURE_INVALID' });
    }
  });
});

describe('verifyTufTargetsMetadata', () => {
  it.each(['ed25519', 'ecdsa', 'ecdsa-p384', 'ml-dsa-65'] as const)(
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
    malformedSnapshot.signed.meta['root.json'] = snapshot.signed.meta['targets.json'];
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

describe('TUF consistent snapshots and delegation verification', () => {
  function createDelegatedRepository() {
    const rootKey = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const snapshotKey = generateKey('ed25519');
    const timestampKey = generateKey('ecdsa');
    const delegatedKey = generateKey('ed25519');
    const delegatedKeyId = keyId(delegatedKey.key);
    const root = createRootDocument({
      rootKeys: [rootKey],
      targetsKeys: [targetsKey],
      snapshotKeys: [snapshotKey],
      timestampKeys: [timestampKey],
      consistent_snapshot: true,
    });
    const delegations = {
      keys: { [delegatedKeyId]: delegatedKey.key },
      roles: [{
        name: 'skill-targets',
        keyids: [delegatedKeyId],
        threshold: 1,
        terminating: false,
        paths: ['skill-*.json'],
      }],
    };
    const targets = createTargetsDocument({
      root,
      targetsKeys: [targetsKey],
      targets: {},
      delegations,
    });
    const delegated = createTargetsDocument({
      root,
      targetsKeys: [delegatedKey],
      targets: { 'skill-publication.json': makeTarget() },
      role_name: 'skill-targets',
    });
    const snapshot = createSnapshotDocument({
      root,
      targets,
      snapshotKeys: [snapshotKey],
      delegated: { 'skill-targets': delegated },
    });
    const timestamp = createTimestampDocument({ root, snapshot, timestampKeys: [timestampKey] });
    return { rootKey, targetsKey, snapshotKey, timestampKey, delegatedKey, root, targets, delegated, snapshot, timestamp };
  }

  it('reports consistent_snapshot and rejects root rotation downgrade', () => {
    const rootKey = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const consistentRoot = createRootDocument({
      rootKeys: [rootKey],
      targetsKeys: [targetsKey],
      consistent_snapshot: true,
    });
    expect(
      verifyTufRootMetadata({
        root: consistentRoot.text,
        expectedSha256: consistentRoot.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({
      valid: true,
      consistent_snapshot: true,
      checks: { consistent_snapshot_preserved: null },
    });

    const legacy = createRepository();
    const upgraded = createRootDocument({
      rootKeys: [legacy.rootKey],
      targetsKeys: [legacy.targetsKey],
      consistent_snapshot: true,
      version: 2,
      expires: ROTATED_ROOT_EXPIRES,
    });
    expect(
      verifyTufRootMetadata({
        root: upgraded.text,
        previousRoot: legacy.root.text,
        now: NOW,
      }),
    ).toMatchObject({
      valid: true,
      consistent_snapshot: true,
      checks: { consistent_snapshot_preserved: true },
    });

    const previousKey = generateKey('ed25519');
    const previous = createRootDocument({
      rootKeys: [previousKey],
      targetsKeys: [generateKey('ecdsa')],
      consistent_snapshot: true,
    });
    const downgraded = createRootDocument({
      rootKeys: [previousKey],
      targetsKeys: [generateKey('ecdsa')],
      consistent_snapshot: false,
      version: 2,
      expires: ROTATED_ROOT_EXPIRES,
    });
    expect(
      verifyTufRootMetadata({
        root: downgraded.text,
        previousRoot: previous.text,
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_CONSISTENT_SNAPSHOT_DOWNGRADE',
      checks: { consistent_snapshot_preserved: false },
    });

    const parsed = JSON.parse(legacy.root.text) as { signed: Record<string, unknown> };
    parsed.signed['consistent_snapshot'] = 'yes';
    const invalidText = JSON.stringify(parsed);
    expect(
      verifyTufRootMetadata({
        root: invalidText,
        expectedSha256: sha256Hex(invalidText),
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_CONSISTENT_SNAPSHOT_INVALID' });
  });

  it('verifies delegated targets metadata against delegation keys and snapshot meta', () => {
    const repo = createDelegatedRepository();
    const verify = (overrides: Record<string, unknown> = {}) =>
      verifyTufTargetsMetadata({
        root: repo.root.text,
        targets: repo.targets.text,
        snapshot: repo.snapshot.text,
        timestamp: repo.timestamp.text,
        delegatedRoles: { 'skill-targets': repo.delegated.text },
        expectedRootSha256: repo.root.document_sha256,
        now: NOW,
        ...overrides,
      });

    const verified = verify();
    expect(verified).toMatchObject({
      valid: true,
      reason: 'verified',
      checks: { delegated_roles_verified: true },
    });
    expect(verified.delegated_roles).toEqual([
      expect.objectContaining({
        role_name: 'skill-targets',
        document_sha256: repo.delegated.document_sha256,
        version: 1,
        expires: TARGETS_EXPIRES,
        threshold: 1,
        valid_signature_count: 1,
        targets_count: 1,
      }),
    ]);

    expect(verify({ delegatedRoles: undefined })).toMatchObject({
      valid: false,
      reason: 'TUF_DELEGATED_METADATA_REQUIRED',
      checks: { delegated_roles_verified: false },
    });

    const wrongRoleName = createTargetsDocument({
      root: repo.root,
      targetsKeys: [repo.delegatedKey],
      targets: { 'skill-publication.json': makeTarget() },
      role_name: 'other-role',
    });
    expect(
      verify({ delegatedRoles: { 'skill-targets': wrongRoleName.text } }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_DELEGATED_ROLE_MISMATCH',
      checks: { delegated_roles_verified: false },
    });

    const wrongSigner = createTargetsDocument({
      root: repo.root,
      targetsKeys: [repo.delegatedKey],
      targets: { 'skill-publication.json': makeTarget() },
      role_name: 'skill-targets',
      signers: [repo.targetsKey],
    });
    expect(
      verify({ delegatedRoles: { 'skill-targets': wrongSigner.text } }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_THRESHOLD_NOT_MET',
      checks: { delegated_roles_verified: false },
    });

    const missingMetaSnapshot = createSnapshotDocument({
      root: repo.root,
      targets: repo.targets,
      snapshotKeys: [repo.snapshotKey],
    });
    const missingMetaTimestamp = createTimestampDocument({
      root: repo.root,
      snapshot: missingMetaSnapshot,
      timestampKeys: [repo.timestampKey],
    });
    expect(
      verify({ snapshot: missingMetaSnapshot.text, timestamp: missingMetaTimestamp.text }),
    ).toMatchObject({ valid: false, reason: 'TUF_SNAPSHOT_ROLE_SET_MISMATCH' });

    const wrongDigestSnapshot = createSnapshotDocument({
      root: repo.root,
      targets: repo.targets,
      snapshotKeys: [repo.snapshotKey],
      delegated: { 'skill-targets': repo.delegated },
      delegatedMeta: { 'skill-targets': { sha256: '00'.repeat(32) } },
    });
    const wrongDigestTimestamp = createTimestampDocument({
      root: repo.root,
      snapshot: wrongDigestSnapshot,
      timestampKeys: [repo.timestampKey],
    });
    expect(
      verify({
        snapshot: wrongDigestSnapshot.text,
        timestamp: wrongDigestTimestamp.text,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_SNAPSHOT_DELEGATED_MISMATCH' });

    const extraDelegated = createTargetsDocument({
      root: repo.root,
      targetsKeys: [repo.delegatedKey],
      targets: {},
      role_name: 'skill-targets',
    });
    expect(
      verify({
        delegatedRoles: {
          'skill-targets': repo.delegated.text,
          'extra-role': extraDelegated.text,
        },
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_DELEGATED_ROLE_UNEXPECTED' });

    const legacy = createRepository();
    const legacyDelegatedKey = generateKey('ed25519');
    const legacyTargets = createTargetsDocument({
      root: legacy.root,
      targetsKeys: [legacy.targetsKey],
      delegations: {
        keys: { [keyId(legacyDelegatedKey.key)]: legacyDelegatedKey.key },
        roles: [{
          name: 'skill-targets',
          keyids: [keyId(legacyDelegatedKey.key)],
          threshold: 1,
          terminating: false,
          paths: ['*'],
        }],
      },
    });
    expect(
      verifyTufTargetsMetadata({
        root: legacy.root.text,
        targets: legacyTargets.text,
        expectedRootSha256: legacy.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_SNAPSHOT_ROLE_NOT_CONFIGURED' });

    const cycleKey = generateKey('ed25519');
    const cycleKeyId = keyId(cycleKey.key);
    const cycleDelegations = {
      keys: { [cycleKeyId]: cycleKey.key },
      roles: [{
        name: 'cycle-role',
        keyids: [cycleKeyId],
        threshold: 1,
        terminating: false,
        paths: ['*'],
      }],
    };
    const cycleTop = createTargetsDocument({
      root: repo.root,
      targetsKeys: [repo.targetsKey],
      targets: {},
      delegations: cycleDelegations,
    });
    const cycleRole = createTargetsDocument({
      root: repo.root,
      targetsKeys: [cycleKey],
      targets: {},
      role_name: 'cycle-role',
      delegations: cycleDelegations,
    });
    const cycleSnapshot = createSnapshotDocument({
      root: repo.root,
      targets: cycleTop,
      snapshotKeys: [repo.snapshotKey],
      delegated: { 'cycle-role': cycleRole },
    });
    const cycleTimestamp = createTimestampDocument({
      root: repo.root,
      snapshot: cycleSnapshot,
      timestampKeys: [repo.timestampKey],
    });
    expect(
      verifyTufTargetsMetadata({
        root: repo.root.text,
        targets: cycleTop.text,
        snapshot: cycleSnapshot.text,
        timestamp: cycleTimestamp.text,
        delegatedRoles: { 'cycle-role': cycleRole.text },
        expectedRootSha256: repo.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_DELEGATION_CYCLE',
      checks: { delegated_roles_verified: false },
    });
  });

  it('verifies previous delegated role progression and rejects rollbacks', () => {
    const repo = createDelegatedRepository();
    const updatedDelegated = createTargetsDocument({
      root: repo.root,
      targetsKeys: [repo.delegatedKey],
      targets: { 'skill-publication.json': makeTarget() },
      role_name: 'skill-targets',
      version: 2,
    });
    const updatedSnapshot = createSnapshotDocument({
      root: repo.root,
      targets: repo.targets,
      snapshotKeys: [repo.snapshotKey],
      delegated: { 'skill-targets': updatedDelegated },
    });
    const updatedTimestamp = createTimestampDocument({
      root: repo.root,
      snapshot: updatedSnapshot,
      timestampKeys: [repo.timestampKey],
    });
    const verifyUpdated = (overrides: Record<string, unknown> = {}) =>
      verifyTufTargetsMetadata({
        root: repo.root.text,
        targets: repo.targets.text,
        snapshot: updatedSnapshot.text,
        timestamp: updatedTimestamp.text,
        delegatedRoles: { 'skill-targets': updatedDelegated.text },
        previousDelegatedRoles: { 'skill-targets': repo.delegated.text },
        expectedRootSha256: repo.root.document_sha256,
        now: NOW,
        ...overrides,
      });

    expect(verifyUpdated()).toMatchObject({
      valid: true,
      reason: 'verified',
      checks: {
        delegated_roles_verified: true,
        delegated_version_progression_verified: true,
      },
    });
    expect(verifyUpdated({ previousDelegatedRoles: undefined })).toMatchObject({
      valid: true,
      checks: { delegated_version_progression_verified: null },
    });
    expect(
      verifyUpdated({ previousDelegatedRoles: { 'skill-targets': updatedDelegated.text } }),
    ).toMatchObject({
      valid: true,
      reason: 'verified',
      checks: {
        delegated_roles_verified: true,
        delegated_version_progression_verified: true,
      },
    });

    const equivocatingDelegated = createTargetsDocument({
      root: repo.root,
      targetsKeys: [repo.delegatedKey],
      targets: {},
      role_name: 'skill-targets',
      version: 2,
    });
    expect(
      verifyUpdated({
        previousDelegatedRoles: { 'skill-targets': equivocatingDelegated.text },
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_VERSION_ROLLBACK',
      checks: {
        delegated_roles_verified: true,
        delegated_version_progression_verified: false,
      },
      delegated_roles: [expect.objectContaining({ role_name: 'skill-targets', version: 2 })],
    });

    const skippedDelegated = createTargetsDocument({
      root: repo.root,
      targetsKeys: [repo.delegatedKey],
      targets: { 'skill-publication.json': makeTarget() },
      role_name: 'skill-targets',
      version: 3,
    });
    const skippedSnapshot = createSnapshotDocument({
      root: repo.root,
      targets: repo.targets,
      snapshotKeys: [repo.snapshotKey],
      delegated: { 'skill-targets': skippedDelegated },
    });
    const skippedTimestamp = createTimestampDocument({
      root: repo.root,
      snapshot: skippedSnapshot,
      timestampKeys: [repo.timestampKey],
    });
    expect(
      verifyTufTargetsMetadata({
        root: repo.root.text,
        targets: repo.targets.text,
        snapshot: skippedSnapshot.text,
        timestamp: skippedTimestamp.text,
        delegatedRoles: { 'skill-targets': skippedDelegated.text },
        previousDelegatedRoles: { 'skill-targets': repo.delegated.text },
        expectedRootSha256: repo.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_VERSION_ROLLBACK',
      checks: { delegated_version_progression_verified: false },
    });

    const wrongPreviousRole = createTargetsDocument({
      root: repo.root,
      targetsKeys: [repo.delegatedKey],
      targets: {},
      role_name: 'other-role',
      version: 1,
    });
    expect(
      verifyUpdated({
        previousDelegatedRoles: { 'skill-targets': wrongPreviousRole.text },
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_DELEGATED_ROLE_MISMATCH',
      checks: { delegated_version_progression_verified: false },
    });
    expect(
      verifyUpdated({ previousDelegatedRoles: { root: repo.delegated.text } }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_DELEGATION_ROLE_INVALID',
      checks: { delegated_version_progression_verified: false },
    });

    const plainTargets = createTargetsDocument({
      root: repo.root,
      targetsKeys: [repo.targetsKey],
      targets: {},
    });
    const plainSnapshot = createSnapshotDocument({
      root: repo.root,
      targets: plainTargets,
      snapshotKeys: [repo.snapshotKey],
    });
    const plainTimestamp = createTimestampDocument({
      root: repo.root,
      snapshot: plainSnapshot,
      timestampKeys: [repo.timestampKey],
    });
    expect(
      verifyTufTargetsMetadata({
        root: repo.root.text,
        targets: plainTargets.text,
        snapshot: plainSnapshot.text,
        timestamp: plainTimestamp.text,
        previousDelegatedRoles: { 'skill-targets': repo.delegated.text },
        expectedRootSha256: repo.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({
      valid: true,
      checks: {
        delegated_roles_verified: null,
        delegated_version_progression_verified: true,
      },
    });

    const legacy = createRepository();
    expect(
      verifyTufTargetsMetadata({
        root: legacy.root.text,
        targets: legacy.targets.text,
        previousDelegatedRoles: { 'skill-targets': repo.delegated.text },
        expectedRootSha256: legacy.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_SNAPSHOT_ROLE_NOT_CONFIGURED',
      checks: { delegated_version_progression_verified: null },
    });
  });
});

describe('verifyTufMirrorsMetadata', () => {
  const createMirrorsRepository = (mirrorAlgorithm: KeyAlgorithm = 'ed25519') => {
    const rootKey = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const mirrorsKey = generateKey(mirrorAlgorithm);
    const root = createRootDocument({
      rootKeys: [rootKey],
      targetsKeys: [targetsKey],
      mirrorsKeys: [mirrorsKey],
    });
    const mirrors = createMirrorsDocument({ root, mirrorsKeys: [mirrorsKey] });
    return { rootKey, targetsKey, mirrorsKey, root, mirrors };
  };

  it.each(['ed25519', 'ecdsa', 'ecdsa-p384', 'ml-dsa-65'] as const)(
    'verifies a pinned root and %s mirrors metadata',
    (algorithm) => {
      const repo = createMirrorsRepository(algorithm);
      const result = verifyTufMirrorsMetadata({
        root: Buffer.from(repo.root.text, 'utf8'),
        mirrors: Buffer.from(repo.mirrors.text, 'utf8'),
        expectedRootSha256: repo.root.document_sha256,
        now: NOW,
      });

      expect(result).toMatchObject({
        valid: true,
        role: 'mirrors',
        reason: 'verified',
        repository_id: REPOSITORY_ID,
        version: 1,
        root_version: 1,
        root_sha256: repo.root.document_sha256,
        document_sha256: repo.mirrors.document_sha256,
        expires: MIRRORS_EXPIRES,
        threshold: 1,
        valid_signature_count: 1,
        mirror_count: 1,
        checks: {
          root_sha256_matches: true,
          root_threshold_verified: true,
          root_not_expired: true,
          mirrors_role_configured: true,
          mirrors_threshold_verified: true,
          root_binding_verified: true,
          mirrors_expiry_within_root: true,
          not_expired: true,
          version_progression_verified: null,
        },
      });
      expect(result.signed_sha256).toBe(
        sha256Hex(canonicalJsonString(repo.mirrors.signed)),
      );
      expect(result.signature_checks).toEqual([
        expect.objectContaining({ keyid: keyId(repo.mirrorsKey.key), status: 'valid' }),
      ]);
    },
  );

  it('accepts signet.mirrors_role extension roots and rejects ambiguous or reused keys', () => {
    const rootKey = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const mirrorsKey = generateKey('ed25519');
    const root = createRootDocument({
      rootKeys: [rootKey],
      targetsKeys: [targetsKey],
      mirrorsKeys: [mirrorsKey],
      mirrorsRoleEncoding: 'signet_extension',
    });
    const mirrors = createMirrorsDocument({ root, mirrorsKeys: [mirrorsKey] });
    expect(
      verifyTufMirrorsMetadata({
        root: root.text,
        mirrors: mirrors.text,
        expectedRootSha256: root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({
      valid: true,
      checks: { mirrors_role_configured: true, mirrors_threshold_verified: true },
    });

    const parsed = JSON.parse(root.text) as {
      signed: { roles: Record<string, unknown>; signet: Record<string, unknown> };
    };
    expect(parsed.signed.roles['mirrors']).toBeUndefined();
    expect(parsed.signed.signet['mirrors_role']).toBeDefined();
    parsed.signed.roles['mirrors'] = parsed.signed.signet['mirrors_role'];
    const dualText = JSON.stringify(parsed);
    expect(
      verifyTufRootMetadata({
        root: dualText,
        expectedSha256: sha256Hex(dualText),
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_ROLE_DEFINITION_INVALID' });

    const reusedKeyRoot = createRootDocument({
      rootKeys: [rootKey],
      targetsKeys: [targetsKey],
      mirrorsKeys: [targetsKey],
      mirrorsRoleEncoding: 'signet_extension',
    });
    expect(
      verifyTufRootMetadata({
        root: reusedKeyRoot.text,
        expectedSha256: reusedKeyRoot.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_ROLE_KEY_REUSE' });
  });

  it('checks previous mirrors version progression, identical replay, and conflicts', () => {
    const repo = createMirrorsRepository();
    const second = createMirrorsDocument({
      root: repo.root,
      mirrorsKeys: [repo.mirrorsKey],
      version: 2,
      mirrors: [makeMirrorEntry({ urlbase: 'https://mirror-2.example.test' })],
    });
    const verify = (mirrors: string, previousMirrors?: string) =>
      verifyTufMirrorsMetadata({
        root: repo.root.text,
        mirrors,
        expectedRootSha256: repo.root.document_sha256,
        ...(previousMirrors !== undefined ? { previousMirrors } : {}),
        now: NOW,
      });

    expect(verify(second.text, repo.mirrors.text)).toMatchObject({
      valid: true,
      version: 2,
      checks: { version_progression_verified: true },
    });
    expect(verify(repo.mirrors.text, repo.mirrors.text)).toMatchObject({
      valid: true,
      version: 1,
      checks: { version_progression_verified: true },
    });
    const conflict = verify(
      createMirrorsDocument({
        root: repo.root,
        mirrorsKeys: [repo.mirrorsKey],
        version: 1,
        mirrors: [makeMirrorEntry({ urlbase: 'https://other.example.test' })],
      }).text,
      repo.mirrors.text,
    );
    expect(conflict).toMatchObject({
      valid: false,
      reason: 'TUF_VERSION_CONFLICT',
      checks: { version_progression_verified: false },
    });
    const skipped = createMirrorsDocument({
      root: repo.root,
      mirrorsKeys: [repo.mirrorsKey],
      version: 3,
    });
    expect(verify(skipped.text, repo.mirrors.text)).toMatchObject({
      valid: false,
      reason: 'TUF_VERSION_ROLLBACK',
      checks: { version_progression_verified: false },
    });
  });

  it('rejects pin, role, binding, threshold, expiry, and malformed mirror failures', () => {
    const repo = createMirrorsRepository();
    const verify = (input: {
      root?: Uint8Array | string;
      mirrors?: Uint8Array | string;
      expectedRootSha256?: string;
      repositoryId?: string;
      now?: string;
    } = {}) =>
      verifyTufMirrorsMetadata({
        root: input.root ?? repo.root.text,
        mirrors: input.mirrors ?? repo.mirrors.text,
        expectedRootSha256: input.expectedRootSha256 ?? repo.root.document_sha256,
        ...(input.repositoryId !== undefined ? { repositoryId: input.repositoryId } : {}),
        ...(input.now !== undefined ? { now: input.now } : {}),
        ...(input.now === undefined ? { now: NOW } : {}),
      });

    expect(verify({ expectedRootSha256: 'cd'.repeat(32) })).toMatchObject({
      valid: false,
      reason: 'TUF_ROOT_SHA256_MISMATCH',
      checks: { root_sha256_matches: false },
    });
    expect(verify({ expectedRootSha256: 'not-a-sha' })).toMatchObject({
      valid: false,
      reason: 'TUF_ROOT_SHA256_INVALID',
    });
    expect(verify({ now: ROOT_EXPIRES })).toMatchObject({
      valid: false,
      reason: 'TUF_ROOT_EXPIRED',
      checks: { root_not_expired: false },
    });
    expect(verify({ repositoryId: 'other-repository' })).toMatchObject({
      valid: false,
      reason: 'TUF_REPOSITORY_MISMATCH',
    });

    const noMirrorsRoleRoot = createRootDocument({
      rootKeys: [repo.rootKey],
      targetsKeys: [repo.targetsKey],
    });
    const noRoleMirrors = createMirrorsDocument({
      root: noMirrorsRoleRoot,
      mirrorsKeys: [repo.mirrorsKey],
    });
    expect(
      verify({
        root: noMirrorsRoleRoot.text,
        mirrors: noRoleMirrors.text,
        expectedRootSha256: noMirrorsRoleRoot.document_sha256,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_MIRRORS_ROLE_NOT_CONFIGURED',
      checks: { mirrors_role_configured: false },
    });

    const wrongSigner = createMirrorsDocument({
      root: repo.root,
      mirrorsKeys: [repo.mirrorsKey],
      signers: [repo.targetsKey],
    });
    expect(verify({ mirrors: wrongSigner.text })).toMatchObject({
      valid: false,
      reason: 'TUF_THRESHOLD_NOT_MET',
      checks: { mirrors_threshold_verified: false },
    });

    for (const binding of [
      { rootVersion: 2 },
      { rootSha256: '00'.repeat(32) },
    ]) {
      expect(
        verify({
          mirrors: createMirrorsDocument({
            root: repo.root,
            mirrorsKeys: [repo.mirrorsKey],
            ...binding,
          }).text,
        }),
      ).toMatchObject({
        valid: false,
        reason: 'TUF_MIRRORS_ROOT_MISMATCH',
        checks: { root_binding_verified: false },
      });
    }

    expect(
      verify({
        mirrors: createMirrorsDocument({
          root: repo.root,
          mirrorsKeys: [repo.mirrorsKey],
          expires: '2029-12-31T23:59:59Z',
        }).text,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_METADATA_EXPIRED',
      checks: { not_expired: false },
    });
    expect(
      verify({
        mirrors: createMirrorsDocument({
          root: repo.root,
          mirrorsKeys: [repo.mirrorsKey],
          expires: ROTATED_ROOT_EXPIRES,
        }).text,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_MIRRORS_EXPIRY_INVALID',
      checks: { mirrors_expiry_within_root: false },
    });

    expect(
      verify({
        mirrors: createMirrorsDocument({
          root: repo.root,
          mirrorsKeys: [repo.mirrorsKey],
          mirrors: [],
        }).text,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_MIRRORS_METADATA_INVALID' });
    expect(
      verify({
        mirrors: createMirrorsDocument({
          root: repo.root,
          mirrorsKeys: [repo.mirrorsKey],
          mirrors: Array.from({ length: 65 }, (_, index) =>
            makeMirrorEntry({ urlbase: `https://mirror-${index}.example.test` })),
        }).text,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_MIRRORS_COUNT_EXCEEDED' });

    for (const overrides of [
      { urlbase: 'ftp://mirror.example.test' },
      { urlbase: 'https://user:pass@mirror.example.test' },
      { urlbase: 'https://mirror.example.test/?token=secret' },
      { urlbase: 'https://exa|mple.test' },
      { urlbase: 'https://exa%mple.test' },
      { urlbase: 'https://999.999.999.999/x' },
      { urlbase: 'http:///example.com' },
      { urlbase: 'https:////example.com' },
      { metapath: '../escape' },
      { targetspath: 'bad segment' },
      { metacontent: [] as string[], targetscontent: [] as string[] },
      { targetscontent: ['dupe', 'dupe'] },
      { custom: 'not-an-object' },
    ]) {
      expect(
        verify({
          mirrors: createMirrorsDocument({
            root: repo.root,
            mirrorsKeys: [repo.mirrorsKey],
            mirrors: [makeMirrorEntry(overrides)],
          }).text,
        }),
      ).toMatchObject({ valid: false, reason: 'TUF_MIRROR_INVALID' });
    }
  });

  it('enforces multi-key mirrors thresholds and root rotation binding', () => {
    const rootKey = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const mirrorKeyA = generateKey('ed25519');
    const mirrorKeyB = generateKey('ecdsa');
    const root = createRootDocument({
      rootKeys: [rootKey],
      targetsKeys: [targetsKey],
      mirrorsKeys: [mirrorKeyA, mirrorKeyB],
      mirrorsThreshold: 2,
    });
    const verify = (
      rootDoc: TufDocument<{ version: number; expires: string; signet: { repository_id: string } }>,
      mirrorsDoc: TufDocument<Record<string, unknown>>,
    ) =>
      verifyTufMirrorsMetadata({
        root: rootDoc.text,
        mirrors: mirrorsDoc.text,
        expectedRootSha256: rootDoc.document_sha256,
        now: NOW,
      });

    const underThreshold = createMirrorsDocument({
      root,
      mirrorsKeys: [mirrorKeyA, mirrorKeyB],
      signers: [mirrorKeyA],
    });
    expect(verify(root, underThreshold)).toMatchObject({
      valid: false,
      reason: 'TUF_THRESHOLD_NOT_MET',
      threshold: 2,
      valid_signature_count: 1,
      checks: { mirrors_threshold_verified: false },
    });

    const valid = createMirrorsDocument({
      root,
      mirrorsKeys: [mirrorKeyA, mirrorKeyB],
    });
    expect(verify(root, valid)).toMatchObject({
      valid: true,
      threshold: 2,
      valid_signature_count: 2,
      mirror_count: 1,
    });

    const newRootKey = generateKey('ed25519');
    const rotatedRoot = createRootDocument({
      version: 2,
      expires: ROTATED_ROOT_EXPIRES,
      rootKeys: [newRootKey],
      targetsKeys: [targetsKey],
      mirrorsKeys: [mirrorKeyA, mirrorKeyB],
      mirrorsThreshold: 2,
      signers: [rootKey, newRootKey],
    });
    expect(verify(rotatedRoot, valid)).toMatchObject({
      valid: false,
      reason: 'TUF_MIRRORS_ROOT_MISMATCH',
      checks: { root_binding_verified: false },
    });

    const reissued = createMirrorsDocument({
      root: rotatedRoot,
      mirrorsKeys: [mirrorKeyA, mirrorKeyB],
      version: 2,
    });
    expect(verify(rotatedRoot, reissued)).toMatchObject({
      valid: true,
      root_version: 2,
      version: 2,
      valid_signature_count: 2,
    });
  });
});

describe('selectTufMirrorCandidates', () => {
  const createSelectionRepository = () => {
    const rootKey = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const mirrorsKey = generateKey('ed25519');
    const root = createRootDocument({
      rootKeys: [rootKey],
      targetsKeys: [targetsKey],
      mirrorsKeys: [mirrorsKey],
    });
    const mirrors = createMirrorsDocument({
      root,
      mirrorsKeys: [mirrorsKey],
      mirrors: [
        makeMirrorEntry({
          urlbase: 'https://mirror-a.example.test/signet/',
          metapath: 'metadata/',
          targetspath: 'targets/',
          metacontent: ['root.json', '*.targets.json'],
          targetscontent: ['skill-?.json', 'skill-*.json'],
          custom: { region: 'a' },
        }),
        makeMirrorEntry({
          urlbase: 'https://mirror-b.example.test',
          metapath: 'repo/meta/',
          targetspath: '',
          metacontent: ['*.json', 'nested/*.json'],
          targetscontent: ['*.json'],
          custom: { region: 'b' },
        }),
      ],
    });
    return { rootKey, targetsKey, mirrorsKey, root, mirrors };
  };

  it('selects ordered mirror candidates and constructs metadata/target URLs', () => {
    const repo = createSelectionRepository();
    const select = (
      kind: 'metadata' | 'target',
      path: string,
      mirrorsText = repo.mirrors.text,
    ) =>
      selectTufMirrorCandidates({
        root: repo.root.text,
        mirrors: mirrorsText,
        expectedRootSha256: repo.root.document_sha256,
        kind,
        path,
        now: NOW,
      });

    expect(select('metadata', '2.targets.json')).toMatchObject({
      valid: true,
      role: 'mirrors',
      reason: 'selected',
      kind: 'metadata',
      path: '2.targets.json',
      mirror_count: 2,
      candidates: [
        {
          mirror_index: 0,
          urlbase: 'https://mirror-a.example.test/signet/',
          path_prefix: 'metadata/',
          url: 'https://mirror-a.example.test/signet/metadata/2.targets.json',
          matched_pattern: '*.targets.json',
          custom: { region: 'a' },
        },
        {
          mirror_index: 1,
          urlbase: 'https://mirror-b.example.test',
          path_prefix: 'repo/meta/',
          url: 'https://mirror-b.example.test/repo/meta/2.targets.json',
          matched_pattern: '*.json',
          custom: { region: 'b' },
        },
      ],
      checks: {
        root_binding_verified: true,
        mirrors_threshold_verified: true,
        not_expired: true,
      },
    });

    expect(select('metadata', 'targets.json')).toMatchObject({
      valid: true,
      candidates: [
        {
          mirror_index: 1,
          url: 'https://mirror-b.example.test/repo/meta/targets.json',
          matched_pattern: '*.json',
        },
      ],
    });

    expect(select('target', 'skill-a.json')).toMatchObject({
      valid: true,
      candidates: [
        {
          mirror_index: 0,
          url: 'https://mirror-a.example.test/signet/targets/skill-a.json',
          matched_pattern: 'skill-?.json',
        },
        {
          mirror_index: 1,
          url: 'https://mirror-b.example.test/skill-a.json',
          matched_pattern: '*.json',
        },
      ],
    });
    expect(select('target', 'skill-demo.json')).toMatchObject({
      valid: true,
      candidates: [
        {
          mirror_index: 0,
          matched_pattern: 'skill-*.json',
        },
        { mirror_index: 1 },
      ],
    });
    expect(select('target', 'other.bin')).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_NOT_FOUND',
      kind: 'target',
      path: 'other.bin',
      candidates: [],
      checks: { mirrors_threshold_verified: true },
    });

    // Wildcards are segment-scoped: they do not cross '/'.
    expect(select('metadata', 'nested/2.targets.json')).toMatchObject({
      valid: true,
      candidates: [
        {
          mirror_index: 1,
          url: 'https://mirror-b.example.test/repo/meta/nested/2.targets.json',
          matched_pattern: 'nested/*.json',
        },
      ],
    });
    expect(select('metadata', 'other/2.targets.json')).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_NOT_FOUND',
      candidates: [],
    });
    expect(select('target', 'skill-/x.json')).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_NOT_FOUND',
      candidates: [],
    });
    expect(select('target', 'nested/skill-a.json')).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_NOT_FOUND',
      candidates: [],
    });

    // Candidate output preserves order/index across a non-matching mirror and
    // omits custom when the mirror did not declare it.
    const sparseMirrors = createMirrorsDocument({
      root: repo.root,
      mirrorsKeys: [repo.mirrorsKey],
      mirrors: [
        {
          urlbase: 'https://mirror-1.example.test',
          metapath: '',
          targetspath: '',
          metacontent: ['*.json'],
          targetscontent: ['*.json'],
        },
        makeMirrorEntry({ metacontent: ['nope.txt'], targetscontent: ['nope.txt'] }),
        makeMirrorEntry({
          urlbase: 'https://mirror-3.example.test',
          metacontent: ['*.json'],
          targetscontent: ['*.json'],
          custom: { region: 'c' },
        }),
      ],
    });
    const sparse = select('metadata', 'targets.json', sparseMirrors.text);
    expect(sparse).toMatchObject({
      valid: true,
      candidates: [
        { mirror_index: 0, url: 'https://mirror-1.example.test/targets.json' },
        { mirror_index: 2, custom: { region: 'c' } },
      ],
    });
    if (sparse.valid) {
      expect(sparse.candidates[0]).not.toHaveProperty('custom');
    }

    const second = createMirrorsDocument({
      root: repo.root,
      mirrorsKeys: [repo.mirrorsKey],
      version: 2,
      mirrors: [
        makeMirrorEntry({
          urlbase: 'https://mirror-c.example.test',
          metapath: '',
          targetspath: '',
          metacontent: ['*.json'],
          targetscontent: ['*.bin'],
        }),
      ],
    });
    expect(select('target', 'other.bin', second.text)).toMatchObject({
      valid: true,
      version: 2,
      candidates: [{ mirror_index: 0, url: 'https://mirror-c.example.test/other.bin' }],
    });
    expect(
      selectTufMirrorCandidates({
        root: repo.root.text,
        mirrors: second.text,
        expectedRootSha256: repo.root.document_sha256,
        kind: 'metadata',
        path: 'targets.json',
        previousMirrors: repo.mirrors.text,
        now: NOW,
      }),
    ).toMatchObject({
      valid: true,
      checks: { version_progression_verified: true },
    });
  });

  it('fails closed for invalid selection requests and unverified mirrors', () => {
    const repo = createSelectionRepository();
    const select = (kind: 'metadata' | 'target', path: string) =>
      selectTufMirrorCandidates({
        root: repo.root.text,
        mirrors: repo.mirrors.text,
        expectedRootSha256: repo.root.document_sha256,
        kind,
        path,
        now: NOW,
      });

    expect(select('bogus' as never, 'targets.json')).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_SELECTION_INVALID',
      candidates: [],
    });
    for (const path of [
      '',
      '/targets.json',
      'targets.json/',
      '../x',
      './a',
      'a/./b',
      'a/../b',
      'a//b',
      'a b',
      'a\\b',
      Array.from({ length: 17 }, () => 'a').join('/'),
      'a'.repeat(301),
      `${'a'.repeat(300)}/${'b'.repeat(300)}/c`,
    ]) {
      expect(select('metadata', path), path).toMatchObject({
        valid: false,
        reason: 'TUF_MIRROR_SELECTION_INVALID',
        candidates: [],
      });
    }
    const maxPath = `${'a'.repeat(200)}/${'b'.repeat(200)}/${'c'.repeat(110)}`;
    expect(maxPath.length).toBe(512);
    expect(select('metadata', maxPath)).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_NOT_FOUND',
      candidates: [],
    });
    const extendedPath = `${'a'.repeat(300)}/${'b'.repeat(213)}`;
    expect(extendedPath.length).toBe(514);
    expect(select('metadata', extendedPath)).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_NOT_FOUND',
      candidates: [],
    });

    // Linear-time glob matching: adversarial star patterns must not hang.
    const backtracking = createMirrorsDocument({
      root: repo.root,
      mirrorsKeys: [repo.mirrorsKey],
      mirrors: [
        makeMirrorEntry({
          metacontent: ['*a'.repeat(40) + '*b'],
          targetscontent: ['*'],
        }),
      ],
    });
    expect(
      selectTufMirrorCandidates({
        root: repo.root.text,
        mirrors: backtracking.text,
        expectedRootSha256: repo.root.document_sha256,
        kind: 'metadata',
        path: 'a'.repeat(200),
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_MIRROR_NOT_FOUND', candidates: [] });

    const wrongSigner = createMirrorsDocument({
      root: repo.root,
      mirrorsKeys: [repo.mirrorsKey],
      signers: [repo.targetsKey],
    });
    expect(
      selectTufMirrorCandidates({
        root: repo.root.text,
        mirrors: wrongSigner.text,
        expectedRootSha256: repo.root.document_sha256,
        kind: 'metadata',
        path: 'targets.json',
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_THRESHOLD_NOT_MET',
      kind: 'metadata',
      path: 'targets.json',
      candidates: [],
      checks: { mirrors_threshold_verified: false },
    });

    expect(
      selectTufMirrorCandidates({
        root: repo.root.text,
        mirrors: wrongSigner.text,
        expectedRootSha256: repo.root.document_sha256,
        kind: 'bogus' as never,
        path: '/invalid',
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_THRESHOLD_NOT_MET',
      kind: 'bogus',
      path: '/invalid',
      candidates: [],
    });
  });
});

describe('fetchTufMirrorResource', () => {
  const createFetchRepository = () => {
    const rootKey = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const mirrorsKey = generateKey('ed25519');
    const root = createRootDocument({
      rootKeys: [rootKey],
      targetsKeys: [targetsKey],
      mirrorsKeys: [mirrorsKey],
    });
    const mirrors = createMirrorsDocument({
      root,
      mirrorsKeys: [mirrorsKey],
      mirrors: [
        makeMirrorEntry({
          urlbase: 'https://mirror-a.example.test/signet/',
          metapath: 'metadata/',
          targetspath: 'targets/',
          metacontent: ['*.json'],
          targetscontent: ['skill-*.json'],
          custom: { region: 'a' },
        }),
        makeMirrorEntry({
          urlbase: 'https://mirror-b.example.test',
          metapath: 'repo/meta/',
          targetspath: '',
          metacontent: ['*.json'],
          targetscontent: ['*.json'],
          custom: { region: 'b' },
        }),
      ],
    });
    return { rootKey, targetsKey, mirrorsKey, root, mirrors };
  };

  const makeMockFetch = (
    responder: (url: string, init?: RequestInit) => Response | Promise<Response>,
  ) => {
    const calls: Array<{ url: string; init?: RequestInit }> = [];
    const fetchFn: typeof fetch = async (input, init) => {
      const url =
        input instanceof URL
          ? input.toString()
          : typeof input === 'string'
            ? input
            : input.url;
      calls.push({ url, ...(init !== undefined ? { init } : {}) });
      return await responder(url, init);
    };
    return { calls, fetchFn };
  };

  it('fetches verified candidates in order, falls back, and verifies digest/length', async () => {
    const repo = createFetchRepository();
    const content = '{"signed":{"_type":"targets","version":2},"signatures":[]}';
    const bytes = Buffer.from(content, 'utf8');
    const digest = sha256Hex(bytes);
    const { calls, fetchFn } = makeMockFetch((url) => {
      if (url.includes('mirror-a.example.test')) {
        return new Response('missing', { status: 404 });
      }
      return new Response(content, {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    });
    const result = await fetchTufMirrorResource({
      root: repo.root.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      kind: 'metadata',
      path: '2.targets.json',
      expectedSha256: digest,
      expectedLength: bytes.byteLength,
      now: NOW,
      fetchFn,
    });

    expect(result).toMatchObject({
      valid: true,
      reason: 'fetched',
      fetched: true,
      kind: 'metadata',
      path: '2.targets.json',
      url: 'https://mirror-b.example.test/repo/meta/2.targets.json',
      sha256: digest,
      length: bytes.byteLength,
      checks: {
        root_binding_verified: true,
        mirrors_threshold_verified: true,
        not_expired: true,
      },
      attempts: [
        {
          mirror_index: 0,
          url: 'https://mirror-a.example.test/signet/metadata/2.targets.json',
          reason: 'TUF_MIRROR_FETCH_HTTP_STATUS',
          http_status: 404,
          message: 'Mirror returned HTTP 404.',
        },
        {
          mirror_index: 1,
          url: 'https://mirror-b.example.test/repo/meta/2.targets.json',
          reason: 'fetched',
          http_status: 200,
        },
      ],
    });
    expect(Buffer.from(result.bytes).toString('utf8')).toBe(content);
    expect(calls).toHaveLength(2);
    for (const call of calls) {
      expect(call.init?.method).toBe('GET');
      expect(call.init?.redirect).toBe('manual');
      expect(call.init?.credentials).toBe('omit');
      expect(call.init?.headers).toBeUndefined();
      expect(call.init?.signal).toBeInstanceOf(AbortSignal);
    }

    const targetFetch = makeMockFetch(() => new Response('{"target":true}', { status: 200 }));
    const targetResult = await fetchTufMirrorResource({
      root: repo.root.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      kind: 'target',
      path: 'skill-a.json',
      now: NOW,
      fetchFn: targetFetch.fetchFn,
    });
    expect(targetResult).toMatchObject({
      valid: true,
      fetched: true,
      url: 'https://mirror-a.example.test/signet/targets/skill-a.json',
      attempts: [
        {
          mirror_index: 0,
          reason: 'fetched',
          http_status: 200,
        },
      ],
    });
  });

  it('refuses redirects, non-200 responses, and network failures closed', async () => {
    const repo = createFetchRepository();
    const mirrors = createMirrorsDocument({
      root: repo.root,
      mirrorsKeys: [repo.mirrorsKey],
      mirrors: [
        makeMirrorEntry({
          urlbase: 'https://mirror.example.test',
          metapath: '',
          targetspath: '',
          metacontent: ['*.json'],
          targetscontent: ['*.json'],
        }),
      ],
    });
    const call = async (responder: (url: string, init?: RequestInit) => Response | Promise<Response>) => {
      const mock = makeMockFetch(responder);
      const result = await fetchTufMirrorResource({
        root: repo.root.text,
        mirrors: mirrors.text,
        expectedRootSha256: repo.root.document_sha256,
        kind: 'metadata',
        path: '2.targets.json',
        now: NOW,
        fetchFn: mock.fetchFn,
      });
      return { result, calls: mock.calls };
    };

    const redirect = await call(
      () =>
        new Response(null, {
          status: 302,
          headers: { location: 'https://evil.example.test/x' },
        }),
    );
    expect(redirect.calls).toHaveLength(1);
    expect(redirect.result).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      fetched: false,
      attempts: [
        {
          mirror_index: 0,
          reason: 'TUF_MIRROR_FETCH_REDIRECT',
          http_status: 302,
          message: 'Mirror redirect refused (HTTP 302).',
        },
      ],
    });
    expect(redirect.result.bytes.byteLength).toBe(0);

    const httpError = await call(() => new Response('nope', { status: 503 }));
    expect(httpError.result).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      attempts: [{ reason: 'TUF_MIRROR_FETCH_HTTP_STATUS', http_status: 503 }],
    });

    const network = await call(() => {
      throw new Error('connect ECONNREFUSED');
    });
    expect(network.result).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      attempts: [
        {
          reason: 'TUF_MIRROR_FETCH_NETWORK',
          message: 'connect ECONNREFUSED',
        },
      ],
    });
  });

  it('enforces response size caps, digest/length checks, and fetch option bounds', async () => {
    const repo = createFetchRepository();
    const content = '0123456789';
    const digest = sha256Hex(content);
    const mirrors = createMirrorsDocument({
      root: repo.root,
      mirrorsKeys: [repo.mirrorsKey],
      mirrors: [
        makeMirrorEntry({
          urlbase: 'https://mirror.example.test',
          metapath: '',
          targetspath: '',
          metacontent: ['*.json'],
          targetscontent: ['*.json'],
        }),
      ],
    });
    const run = async (
      overrides: Partial<Parameters<typeof fetchTufMirrorResource>[0]> = {},
      response: Response = new Response(content, { status: 200 }),
    ) => {
      const mock = makeMockFetch(() => response);
      const result = await fetchTufMirrorResource({
        root: repo.root.text,
        mirrors: mirrors.text,
        expectedRootSha256: repo.root.document_sha256,
        kind: 'metadata',
        path: 'targets.json',
        now: NOW,
        fetchFn: mock.fetchFn,
        ...overrides,
      });
      return { result, calls: mock.calls };
    };

    expect((await run({ maxBytes: 5 })).result).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      attempts: [{ reason: 'TUF_MIRROR_FETCH_TOO_LARGE' }],
    });
    const declaredLarge = new Response('abc', {
      status: 200,
      headers: { 'content-length': '100' },
    });
    expect((await run({ maxBytes: 5 }, declaredLarge)).result.attempts[0]).toMatchObject({
      reason: 'TUF_MIRROR_FETCH_TOO_LARGE',
    });
    expect((await run({ expectedLength: 9 })).result.attempts[0]).toMatchObject({
      reason: 'TUF_MIRROR_FETCH_LENGTH_MISMATCH',
    });
    expect((await run({ expectedSha256: '0'.repeat(64) })).result.attempts[0]).toMatchObject({
      reason: 'TUF_MIRROR_FETCH_DIGEST_MISMATCH',
    });
    expect(
      (
        await run({
          expectedSha256: digest,
          expectedLength: content.length,
          maxBytes: content.length,
        })
      ).result,
    ).toMatchObject({ valid: true, fetched: true, sha256: digest, length: content.length });

    for (const overrides of [
      { maxBytes: 0 },
      { maxBytes: 16 * 1024 * 1024 + 1 },
      { timeoutMs: 0 },
      { timeoutMs: 60_001 },
      { expectedSha256: 'not-hex' },
      { expectedLength: -1 },
      { expectedLength: 6, maxBytes: 5 },
    ]) {
      const { result, calls } = await run(overrides);
      expect(result, JSON.stringify(overrides)).toMatchObject({
        valid: false,
        reason: 'TUF_MIRROR_FETCH_INVALID',
        fetched: false,
        attempts: [],
      });
      expect(calls).toHaveLength(0);
    }

    const wrongSigner = createMirrorsDocument({
      root: repo.root,
      mirrorsKeys: [repo.mirrorsKey],
      signers: [repo.targetsKey],
    });
    const precedence = makeMockFetch(() => new Response(content, { status: 200 }));
    expect(
      await fetchTufMirrorResource({
        root: repo.root.text,
        mirrors: wrongSigner.text,
        expectedRootSha256: repo.root.document_sha256,
        kind: 'metadata',
        path: 'targets.json',
        maxBytes: 0,
        now: NOW,
        fetchFn: precedence.fetchFn,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_THRESHOLD_NOT_MET',
      fetched: false,
      candidates: [],
      attempts: [],
    });
    expect(precedence.calls).toHaveLength(0);
  });

  it('bounds the whole fetch operation with a timeout', async () => {
    const repo = createFetchRepository();
    const mirrors = createMirrorsDocument({
      root: repo.root,
      mirrorsKeys: [repo.mirrorsKey],
      mirrors: [
        makeMirrorEntry({
          urlbase: 'https://mirror.example.test',
          metapath: '',
          targetspath: '',
          metacontent: ['*.json'],
          targetscontent: ['*.json'],
        }),
      ],
    });
    const hanging: typeof fetch = (_input, init) =>
      new Promise((_resolve, reject) => {
        const signal = init?.signal;
        if (signal?.aborted) {
          reject(new Error('aborted'));
          return;
        }
        signal?.addEventListener('abort', () => reject(new Error('aborted')), {
          once: true,
        });
      });
    const result = await fetchTufMirrorResource({
      root: repo.root.text,
      mirrors: mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      kind: 'metadata',
      path: 'targets.json',
      timeoutMs: 20,
      now: NOW,
      fetchFn: hanging,
    });
    expect(result).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      fetched: false,
      attempts: [
        {
          mirror_index: 0,
          reason: 'TUF_MIRROR_FETCH_TIMEOUT',
          message: 'Mirror fetch timed out.',
        },
      ],
    });
    expect(result.bytes.byteLength).toBe(0);

    const stalledBody: typeof fetch = async () =>
      new Response(
        new ReadableStream({
          start(controller) {
            controller.enqueue(new TextEncoder().encode('partial'));
          },
        }),
        { status: 200 },
      );
    const bodyTimeout = await fetchTufMirrorResource({
      root: repo.root.text,
      mirrors: mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      kind: 'metadata',
      path: 'targets.json',
      timeoutMs: 20,
      now: NOW,
      fetchFn: stalledBody,
    });
    expect(bodyTimeout).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      fetched: false,
      attempts: [{ reason: 'TUF_MIRROR_FETCH_TIMEOUT' }],
    });
    expect(bodyTimeout.bytes.byteLength).toBe(0);

    // Even an injected fetch implementation that ignores AbortSignal cannot
    // hold the bounded operation past timeoutMs.
    const ignoresSignal: typeof fetch = () => new Promise(() => {});
    const ignoredSignalTimeout = await fetchTufMirrorResource({
      root: repo.root.text,
      mirrors: mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      kind: 'metadata',
      path: 'targets.json',
      timeoutMs: 20,
      now: NOW,
      fetchFn: ignoresSignal,
    });
    expect(ignoredSignalTimeout).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      fetched: false,
      attempts: [{ reason: 'TUF_MIRROR_FETCH_TIMEOUT' }],
    });
  });
});

describe('verifyTufSnapshotMetadata', () => {
  const createSnapshotRepository = (input: { rootExpires?: string } = {}) => {
    const rootKey = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const snapshotKey = generateKey('ed25519');
    const timestampKey = generateKey('ecdsa');
    const root = createRootDocument({
      ...(input.rootExpires !== undefined ? { expires: input.rootExpires } : {}),
      rootKeys: [rootKey],
      targetsKeys: [targetsKey],
      snapshotKeys: [snapshotKey],
      timestampKeys: [timestampKey],
    });
    const targets = createTargetsDocument({ root, targetsKeys: [targetsKey] });
    const snapshot = createSnapshotDocument({
      root,
      targets,
      snapshotKeys: [snapshotKey],
    });
    const timestamp = createTimestampDocument({
      root,
      snapshot,
      timestampKeys: [timestampKey],
    });
    return { rootKey, targetsKey, snapshotKey, timestampKey, root, targets, snapshot, timestamp };
  };

  it('verifies a pinned snapshot and optional targets/delegated bindings', () => {
    const repo = createSnapshotRepository();
    const verify = (overrides: Partial<Parameters<typeof verifyTufSnapshotMetadata>[0]> = {}) =>
      verifyTufSnapshotMetadata({
        root: repo.root.text,
        snapshot: repo.snapshot.text,
        expectedRootSha256: repo.root.document_sha256,
        now: NOW,
        ...overrides,
      });

    expect(verify()).toMatchObject({
      valid: true,
      role: 'snapshot',
      reason: 'verified',
      repository_id: REPOSITORY_ID,
      version: 1,
      root_version: 1,
      root_sha256: repo.root.document_sha256,
      document_sha256: repo.snapshot.document_sha256,
      threshold: 1,
      valid_signature_count: 1,
      checks: {
        root_sha256_matches: true,
        root_threshold_verified: true,
        root_not_expired: true,
        snapshot_role_configured: true,
        snapshot_threshold_verified: true,
        root_binding_verified: true,
        snapshot_expiry_within_root: true,
        not_expired: true,
        version_progression_verified: null,
        targets_binding_verified: null,
        delegated_bindings_verified: null,
      },
    });

    expect(verify({ targets: repo.targets.text })).toMatchObject({
      valid: true,
      checks: { targets_binding_verified: true },
    });
    const otherTargets = createTargetsDocument({
      root: repo.root,
      targetsKeys: [repo.targetsKey],
      version: 2,
    });
    expect(verify({ targets: otherTargets.text })).toMatchObject({
      valid: false,
      reason: 'TUF_SNAPSHOT_TARGETS_MISMATCH',
      checks: { targets_binding_verified: false },
    });

    const delegatedKey = generateKey('ed25519');
    const delegated = createTargetsDocument({
      root: repo.root,
      targetsKeys: [delegatedKey],
      role_name: 'skill-targets',
      targets: {},
    });
    const snapshotWithDelegated = createSnapshotDocument({
      root: repo.root,
      targets: repo.targets,
      version: 2,
      snapshotKeys: [repo.snapshotKey],
      delegated: { 'skill-targets': delegated },
    });
    expect(
      verify({
        snapshot: snapshotWithDelegated.text,
        previousSnapshot: repo.snapshot.text,
        delegatedRoles: { 'skill-targets': delegated.text },
      }),
    ).toMatchObject({
      valid: true,
      version: 2,
      checks: {
        version_progression_verified: true,
        delegated_bindings_verified: true,
      },
    });
    expect(
      verify({
        snapshot: snapshotWithDelegated.text,
        delegatedRoles: {
          'skill-targets': createTargetsDocument({
            root: repo.root,
            targetsKeys: [delegatedKey],
            version: 2,
            role_name: 'skill-targets',
            targets: {},
          }).text,
        },
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_SNAPSHOT_DELEGATED_MISMATCH',
      checks: { delegated_bindings_verified: false },
    });
    expect(
      verify({ previousSnapshot: repo.snapshot.text }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_VERSION_ROLLBACK',
      checks: { version_progression_verified: false },
    });

    expect(verify({ delegatedRoles: {} })).toMatchObject({
      valid: true,
      checks: { delegated_bindings_verified: null },
    });
    expect(
      verify({ delegatedRoles: { targets: repo.targets.text } }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_DELEGATION_ROLE_INVALID',
    });
    const mismatchedRole = createTargetsDocument({
      root: repo.root,
      targetsKeys: [delegatedKey],
      role_name: 'other-role',
      targets: {},
    });
    const snapshotWithMismatchedRole = createSnapshotDocument({
      root: repo.root,
      targets: repo.targets,
      version: 3,
      snapshotKeys: [repo.snapshotKey],
      delegated: { 'skill-targets': mismatchedRole },
    });
    expect(
      verify({
        snapshot: snapshotWithMismatchedRole.text,
        delegatedRoles: { 'skill-targets': mismatchedRole.text },
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_DELEGATED_ROLE_MISMATCH',
      checks: { delegated_bindings_verified: false },
    });
    const roleNamedTargets = createTargetsDocument({
      root: repo.root,
      targetsKeys: [repo.targetsKey],
      role_name: 'skill-targets',
    });
    expect(verify({ targets: roleNamedTargets.text })).toMatchObject({
      valid: false,
      reason: 'TUF_TARGETS_ROLE_MISMATCH',
      checks: { targets_binding_verified: false },
    });
  });

  it('fails closed for role, root-binding, threshold, expiry, and root-pin failures', () => {
    const repo = createSnapshotRepository();
    const verify = (overrides: Partial<Parameters<typeof verifyTufSnapshotMetadata>[0]>) =>
      verifyTufSnapshotMetadata({
        root: repo.root.text,
        snapshot: repo.snapshot.text,
        expectedRootSha256: repo.root.document_sha256,
        now: NOW,
        ...overrides,
      });

    expect(verify({ expectedRootSha256: '0'.repeat(64) })).toMatchObject({
      valid: false,
      reason: 'TUF_ROOT_SHA256_MISMATCH',
    });
    expect(verify({ expectedRootSha256: 'bad' })).toMatchObject({
      valid: false,
      reason: 'TUF_ROOT_SHA256_INVALID',
    });
    const expiredRootRepo = createSnapshotRepository({ rootExpires: '2020-01-01T00:00:00Z' });
    expect(
      verifyTufSnapshotMetadata({
        root: expiredRootRepo.root.text,
        snapshot: expiredRootRepo.snapshot.text,
        expectedRootSha256: expiredRootRepo.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_ROOT_EXPIRED' });

    const legacyRoot = createRootDocument({
      rootKeys: [generateKey('ed25519')],
      targetsKeys: [generateKey('ecdsa')],
    });
    expect(
      verifyTufSnapshotMetadata({
        root: legacyRoot.text,
        snapshot: repo.snapshot.text,
        expectedRootSha256: legacyRoot.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_SNAPSHOT_ROLE_NOT_CONFIGURED',
      checks: { snapshot_role_configured: false },
    });

    expect(
      verify({ snapshot: createSnapshotDocument({
        root: repo.root,
        targets: repo.targets,
        snapshotKeys: [repo.snapshotKey],
        signers: [generateKey('ed25519')],
      }).text }),
    ).toMatchObject({ valid: false, reason: 'TUF_THRESHOLD_NOT_MET' });

    expect(
      verify({ snapshot: createSnapshotDocument({
        root: repo.root,
        targets: repo.targets,
        snapshotKeys: [repo.snapshotKey],
        rootVersion: 2,
      }).text }),
    ).toMatchObject({ valid: false, reason: 'TUF_SNAPSHOT_ROOT_MISMATCH' });

    expect(
      verify({ snapshot: createSnapshotDocument({
        root: repo.root,
        targets: repo.targets,
        snapshotKeys: [repo.snapshotKey],
        expires: '2020-01-01T00:00:00Z',
      }).text }),
    ).toMatchObject({ valid: false, reason: 'TUF_METADATA_EXPIRED' });

    const shortRoot = createSnapshotRepository({ rootExpires: '2034-03-01T00:00:00Z' });
    expect(
      verifyTufSnapshotMetadata({
        root: shortRoot.root.text,
        snapshot: shortRoot.snapshot.text,
        expectedRootSha256: shortRoot.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_SNAPSHOT_EXPIRY_INVALID',
      checks: { snapshot_expiry_within_root: false },
    });
  });
});

describe('verifyTufTimestampMetadata', () => {
  const createTimestampRepository = (input: { rootExpires?: string } = {}) => {
    const rootKey = generateKey('ecdsa');
    const targetsKey = generateKey('ed25519');
    const snapshotKey = generateKey('ecdsa');
    const timestampKey = generateKey('ed25519');
    const root = createRootDocument({
      ...(input.rootExpires !== undefined ? { expires: input.rootExpires } : {}),
      rootKeys: [rootKey],
      targetsKeys: [targetsKey],
      snapshotKeys: [snapshotKey],
      timestampKeys: [timestampKey],
    });
    const targets = createTargetsDocument({ root, targetsKeys: [targetsKey] });
    const snapshot = createSnapshotDocument({
      root,
      targets,
      snapshotKeys: [snapshotKey],
    });
    const timestamp = createTimestampDocument({
      root,
      snapshot,
      timestampKeys: [timestampKey],
    });
    return { rootKey, targetsKey, snapshotKey, timestampKey, root, targets, snapshot, timestamp };
  };

  it('verifies a pinned timestamp and optional snapshot binding/progression', () => {
    const repo = createTimestampRepository();
    const verify = (overrides: Partial<Parameters<typeof verifyTufTimestampMetadata>[0]> = {}) =>
      verifyTufTimestampMetadata({
        root: repo.root.text,
        timestamp: repo.timestamp.text,
        expectedRootSha256: repo.root.document_sha256,
        now: NOW,
        ...overrides,
      });

    expect(verify()).toMatchObject({
      valid: true,
      role: 'timestamp',
      reason: 'verified',
      repository_id: REPOSITORY_ID,
      version: 1,
      root_version: 1,
      root_sha256: repo.root.document_sha256,
      document_sha256: repo.timestamp.document_sha256,
      threshold: 1,
      valid_signature_count: 1,
      checks: {
        root_sha256_matches: true,
        root_threshold_verified: true,
        root_not_expired: true,
        timestamp_role_configured: true,
        timestamp_threshold_verified: true,
        root_binding_verified: true,
        timestamp_expiry_within_root: true,
        timestamp_expiry_within_snapshot: null,
        snapshot_binding_verified: null,
        not_expired: true,
        version_progression_verified: null,
      },
    });
    expect(verify({ snapshot: repo.snapshot.text })).toMatchObject({
      valid: true,
      checks: {
        timestamp_expiry_within_snapshot: true,
        snapshot_binding_verified: true,
      },
    });

    const otherSnapshot = createSnapshotDocument({
      root: repo.root,
      targets: repo.targets,
      version: 2,
      snapshotKeys: [repo.snapshotKey],
    });
    expect(verify({ snapshot: otherSnapshot.text })).toMatchObject({
      valid: false,
      reason: 'TUF_TIMESTAMP_SNAPSHOT_MISMATCH',
      checks: { snapshot_binding_verified: false },
    });

    const earlySnapshot = createSnapshotDocument({
      root: repo.root,
      targets: repo.targets,
      snapshotKeys: [repo.snapshotKey],
      expires: '2033-12-01T00:00:00Z',
    });
    const timestampForEarlySnapshot = createTimestampDocument({
      root: repo.root,
      snapshot: earlySnapshot,
      timestampKeys: [repo.timestampKey],
    });
    expect(
      verify({
        timestamp: timestampForEarlySnapshot.text,
        snapshot: earlySnapshot.text,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_TIMESTAMP_EXPIRY_INVALID',
      checks: { timestamp_expiry_within_snapshot: false },
    });

    const timestampV2 = createTimestampDocument({
      root: repo.root,
      snapshot: repo.snapshot,
      version: 2,
      timestampKeys: [repo.timestampKey],
    });
    expect(
      verify({
        timestamp: timestampV2.text,
        previousTimestamp: repo.timestamp.text,
      }),
    ).toMatchObject({
      valid: true,
      version: 2,
      checks: { version_progression_verified: true },
    });
    expect(verify({ previousTimestamp: repo.timestamp.text })).toMatchObject({
      valid: false,
      reason: 'TUF_VERSION_ROLLBACK',
      checks: { version_progression_verified: false },
    });
  });

  it('fails closed for role, root-binding, threshold, expiry, and root-pin failures', () => {
    const repo = createTimestampRepository();
    const verify = (overrides: Partial<Parameters<typeof verifyTufTimestampMetadata>[0]>) =>
      verifyTufTimestampMetadata({
        root: repo.root.text,
        timestamp: repo.timestamp.text,
        expectedRootSha256: repo.root.document_sha256,
        now: NOW,
        ...overrides,
      });

    expect(verify({ expectedRootSha256: '0'.repeat(64) })).toMatchObject({
      valid: false,
      reason: 'TUF_ROOT_SHA256_MISMATCH',
    });
    expect(verify({ expectedRootSha256: 'bad' })).toMatchObject({
      valid: false,
      reason: 'TUF_ROOT_SHA256_INVALID',
    });
    const expiredRootRepo = createTimestampRepository({ rootExpires: '2020-01-01T00:00:00Z' });
    expect(
      verifyTufTimestampMetadata({
        root: expiredRootRepo.root.text,
        timestamp: expiredRootRepo.timestamp.text,
        expectedRootSha256: expiredRootRepo.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_ROOT_EXPIRED' });
    const shortRootRepo = createTimestampRepository({
      rootExpires: '2033-12-15T00:00:00Z',
    });
    expect(
      verifyTufTimestampMetadata({
        root: shortRootRepo.root.text,
        timestamp: shortRootRepo.timestamp.text,
        expectedRootSha256: shortRootRepo.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_TIMESTAMP_EXPIRY_INVALID',
      checks: { timestamp_expiry_within_root: false },
    });
    const legacyRoot = createRootDocument({
      rootKeys: [generateKey('ed25519')],
      targetsKeys: [generateKey('ecdsa')],
    });
    expect(
      verifyTufTimestampMetadata({
        root: legacyRoot.text,
        timestamp: repo.timestamp.text,
        expectedRootSha256: legacyRoot.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_TIMESTAMP_ROLE_NOT_CONFIGURED',
      checks: { timestamp_role_configured: false },
    });
    expect(
      verify({ timestamp: createTimestampDocument({
        root: repo.root,
        snapshot: repo.snapshot,
        timestampKeys: [repo.timestampKey],
        signers: [generateKey('ed25519')],
      }).text }),
    ).toMatchObject({ valid: false, reason: 'TUF_THRESHOLD_NOT_MET' });
    expect(
      verify({ timestamp: createTimestampDocument({
        root: repo.root,
        snapshot: repo.snapshot,
        timestampKeys: [repo.timestampKey],
        rootSha256: '0'.repeat(64),
      }).text }),
    ).toMatchObject({ valid: false, reason: 'TUF_TIMESTAMP_ROOT_MISMATCH' });
    expect(
      verify({ timestamp: createTimestampDocument({
        root: repo.root,
        snapshot: repo.snapshot,
        timestampKeys: [repo.timestampKey],
        expires: '2020-01-01T00:00:00Z',
      }).text }),
    ).toMatchObject({ valid: false, reason: 'TUF_METADATA_EXPIRED' });
  });
});

describe('fetchTufVerifiedMetadata', () => {
  const createSyncRepository = (input: {
    consistentSnapshot?: boolean;
    withChain?: boolean;
    withDelegated?: boolean;
  } = {}) => {
    const consistentSnapshot = input.consistentSnapshot ?? true;
    const withChain = input.withChain ?? true;
    const withDelegated = input.withDelegated ?? false;
    const rootKey = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const snapshotKey = generateKey('ed25519');
    const timestampKey = generateKey('ecdsa');
    const mirrorsKey = generateKey('ed25519');
    const delegatedKey = generateKey('ed25519');
    const delegatedKeyId = keyId(delegatedKey.key);
    const root = createRootDocument({
      ...(consistentSnapshot ? { consistent_snapshot: true } : {}),
      rootKeys: [rootKey],
      targetsKeys: [targetsKey],
      ...(withChain
        ? { snapshotKeys: [snapshotKey], timestampKeys: [timestampKey] }
        : {}),
      mirrorsKeys: [mirrorsKey],
    });
    const delegations = withDelegated
      ? {
          keys: { [delegatedKeyId]: delegatedKey.key },
          roles: [
            {
              name: 'skill-targets',
              keyids: [delegatedKeyId],
              threshold: 1,
              terminating: false,
              paths: ['skill-*.json'],
            },
          ],
        }
      : undefined;
    const targets = createTargetsDocument({
      root,
      targetsKeys: [targetsKey],
      ...(withDelegated ? { targets: {}, delegations } : {}),
    });
    const delegated = withDelegated
      ? createTargetsDocument({
          root,
          targetsKeys: [delegatedKey],
          version: 2,
          targets: { 'skill-publication.json': makeTarget() },
          role_name: 'skill-targets',
        })
      : undefined;
    const snapshot = withChain
      ? createSnapshotDocument({
          root,
          targets,
          snapshotKeys: [snapshotKey],
          ...(delegated !== undefined ? { delegated: { 'skill-targets': delegated } } : {}),
        })
      : undefined;
    const timestamp =
      withChain && snapshot !== undefined
        ? createTimestampDocument({
            root,
            snapshot,
            timestampKeys: [timestampKey],
          })
        : undefined;
    const mirrors = createMirrorsDocument({
      root,
      mirrorsKeys: [mirrorsKey],
      mirrors: [
        makeMirrorEntry({
          urlbase: 'https://mirror.example.test',
          metapath: 'meta/',
          targetspath: 'targets/',
          metacontent: ['*.json'],
          targetscontent: ['*.json'],
        }),
      ],
    });
    return {
      rootKey,
      targetsKey,
      snapshotKey,
      timestampKey,
      mirrorsKey,
      delegatedKey,
      root,
      targets,
      delegated,
      snapshot,
      timestamp,
      mirrors,
    };
  };

  const makeRouteFetch = (routes: Record<string, string>) => {
    const calls: string[] = [];
    const fetchFn: typeof fetch = async (input) => {
      const url =
        input instanceof URL
          ? input.toString()
          : typeof input === 'string'
            ? input
            : input.url;
      calls.push(url);
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    return { calls, fetchFn };
  };

  it('fetches and verifies a consistent-snapshot metadata bundle with delegated roles', async () => {
    const repo = createSyncRepository({ consistentSnapshot: true, withDelegated: true });
    const base = 'https://mirror.example.test/meta/';
    const { calls, fetchFn } = makeRouteFetch({
      [`${base}timestamp.json`]: repo.timestamp!.text,
      [`${base}1.snapshot.json`]: repo.snapshot!.text,
      [`${base}1.targets.json`]: repo.targets.text,
      [`${base}2.skill-targets.json`]: repo.delegated!.text,
    });
    const result = await fetchTufVerifiedMetadata({
      root: repo.root.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      now: NOW,
      fetchFn,
    });
    expect(result).toMatchObject({
      valid: true,
      reason: 'synced',
      root_sha256: repo.root.document_sha256,
      root_version: 1,
      repository_id: REPOSITORY_ID,
      consistent_snapshot: true,
      timestamp: {
        path: 'timestamp.json',
        url: `${base}timestamp.json`,
        sha256: repo.timestamp!.document_sha256,
        length: Buffer.byteLength(repo.timestamp!.text, 'utf8'),
      },
      snapshot: {
        path: '1.snapshot.json',
        url: `${base}1.snapshot.json`,
        sha256: repo.snapshot!.document_sha256,
      },
      targets: {
        path: '1.targets.json',
        url: `${base}1.targets.json`,
        sha256: repo.targets.document_sha256,
      },
      delegated: {
        'skill-targets': {
          path: '2.skill-targets.json',
          url: `${base}2.skill-targets.json`,
          sha256: repo.delegated!.document_sha256,
        },
      },
      verification: {
        valid: true,
        reason: 'verified',
        checks: {
          delegated_roles_verified: true,
          snapshot_targets_binding_verified: true,
        },
      },
    });
    expect(calls).toEqual([
      `${base}timestamp.json`,
      `${base}1.snapshot.json`,
      `${base}1.targets.json`,
      `${base}2.skill-targets.json`,
    ]);
    expect(result.attempts).toHaveLength(4);
    expect(Buffer.from(result.timestamp!.bytes).toString('utf8')).toBe(repo.timestamp!.text);
    expect(Buffer.from(result.snapshot!.bytes).toString('utf8')).toBe(repo.snapshot!.text);
    expect(Buffer.from(result.targets!.bytes).toString('utf8')).toBe(repo.targets.text);
    expect(Buffer.from(result.delegated!['skill-targets']!.bytes).toString('utf8')).toBe(
      repo.delegated!.text,
    );
    expect(result.verification?.delegated_roles).toMatchObject([
      { role_name: 'skill-targets', version: 2 },
    ]);
  });

  it('falls back to unversioned layout for legacy roots and checks progression', async () => {
    const repo = createSyncRepository({ consistentSnapshot: false, withChain: false });
    const base = 'https://mirror.example.test/meta/';
    const targetsV2 = createTargetsDocument({
      root: repo.root,
      targetsKeys: [repo.targetsKey],
      version: 2,
    });
    const { calls, fetchFn } = makeRouteFetch({ [`${base}targets.json`]: targetsV2.text });
    const result = await fetchTufVerifiedMetadata({
      root: repo.root.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      previousTargets: repo.targets.text,
      now: NOW,
      fetchFn,
    });
    expect(result).toMatchObject({
      valid: true,
      reason: 'synced',
      consistent_snapshot: false,
      targets: {
        path: 'targets.json',
        url: `${base}targets.json`,
        sha256: targetsV2.document_sha256,
      },
      verification: { valid: true, version: 2 },
    });
    expect(result.timestamp).toBeUndefined();
    expect(result.snapshot).toBeUndefined();
    expect(result.delegated).toBeUndefined();
    expect(calls).toEqual([`${base}targets.json`]);

    const rollback = await fetchTufVerifiedMetadata({
      root: repo.root.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      previousTargets: targetsV2.text,
      now: NOW,
      fetchFn,
    });
    expect(rollback).toMatchObject({
      valid: false,
      reason: 'TUF_VERSION_ROLLBACK',
      verification: { valid: false, reason: 'TUF_VERSION_ROLLBACK' },
    });
  });

  it('fails closed for root/options/fetch/tamper/progression errors', async () => {
    const repo = createSyncRepository({ consistentSnapshot: true });
    const base = 'https://mirror.example.test/meta/';
    const validRoutes = {
      [`${base}timestamp.json`]: repo.timestamp!.text,
      [`${base}1.snapshot.json`]: repo.snapshot!.text,
      [`${base}1.targets.json`]: repo.targets.text,
    };
    const fetchOnce = async (
      overrides: Partial<Parameters<typeof fetchTufVerifiedMetadata>[0]> = {},
      routes: Record<string, string> = validRoutes,
    ) => {
      const mock = makeRouteFetch(routes);
      const result = await fetchTufVerifiedMetadata({
        root: repo.root.text,
        mirrors: repo.mirrors.text,
        expectedRootSha256: repo.root.document_sha256,
        now: NOW,
        fetchFn: mock.fetchFn,
        ...overrides,
      });
      return { result, calls: mock.calls };
    };

    expect((await fetchOnce({ expectedRootSha256: '0'.repeat(64) })).result).toMatchObject({
      valid: false,
      reason: 'TUF_ROOT_SHA256_MISMATCH',
      attempts: [],
    });
    expect((await fetchOnce({ expectedRootSha256: '0'.repeat(64), maxBytes: 0 })).result).toMatchObject({
      valid: false,
      reason: 'TUF_ROOT_SHA256_MISMATCH',
    });
    expect((await fetchOnce({ maxBytes: 0 })).result).toMatchObject({
      valid: false,
      reason: 'TUF_METADATA_SYNC_INVALID',
      attempts: [],
    });
    expect((await fetchOnce({ timeoutMs: 60_001 })).result).toMatchObject({
      valid: false,
      reason: 'TUF_METADATA_SYNC_INVALID',
    });

    const noChain = createSyncRepository({ consistentSnapshot: true, withChain: false });
    const noChainRun = await fetchOnce(
      { root: noChain.root.text, mirrors: noChain.mirrors.text, expectedRootSha256: noChain.root.document_sha256 },
    );
    expect(noChainRun.result).toMatchObject({
      valid: false,
      reason: 'TUF_METADATA_SYNC_REQUIRES_SNAPSHOT_ROLES',
      attempts: [],
    });

    const missingTargets = await fetchOnce(
      {},
      {
        [`${base}timestamp.json`]: repo.timestamp!.text,
        [`${base}1.snapshot.json`]: repo.snapshot!.text,
      },
    );
    expect(missingTargets.result).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      failed_path: '1.targets.json',
      attempts: [
        { reason: 'fetched', http_status: 200 },
        { reason: 'fetched', http_status: 200 },
        { reason: 'TUF_MIRROR_FETCH_HTTP_STATUS', http_status: 404 },
      ],
    });
    expect(missingTargets.result.timestamp).toBeUndefined();

    const tamperedTargets = repo.targets.text.replace('"version": 1', '"version": 2');
    expect(Buffer.byteLength(tamperedTargets, 'utf8')).toBe(
      Buffer.byteLength(repo.targets.text, 'utf8'),
    );
    const tampered = await fetchOnce(
      {},
      { ...validRoutes, [`${base}1.targets.json`]: tamperedTargets },
    );
    expect(tampered.result).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      failed_path: '1.targets.json',
      attempts: [
        { reason: 'fetched' },
        { reason: 'fetched' },
        { reason: 'TUF_MIRROR_FETCH_DIGEST_MISMATCH' },
      ],
    });
    expect(tampered.result.verification).toBeUndefined();

    const rollbackTimestamp = await fetchOnce({ previousTimestamp: repo.timestamp!.text });
    expect(rollbackTimestamp.result).toMatchObject({
      valid: false,
      reason: 'TUF_VERSION_ROLLBACK',
      failed_path: 'timestamp.json',
    });

    const hanging: typeof fetch = () => new Promise(() => {});
    const timeout = await fetchOnce({ timeoutMs: 20, fetchFn: hanging });
    expect(timeout.result).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      failed_path: 'timestamp.json',
      attempts: [{ reason: 'TUF_MIRROR_FETCH_TIMEOUT' }],
    });
  });

  it('syncs chain-enabled legacy layout with unversioned snapshot/targets filenames', async () => {
    const repo = createSyncRepository({ consistentSnapshot: false, withChain: true });
    const base = 'https://mirror.example.test/meta/';
    const { calls, fetchFn } = makeRouteFetch({
      [`${base}timestamp.json`]: repo.timestamp!.text,
      [`${base}snapshot.json`]: repo.snapshot!.text,
      [`${base}targets.json`]: repo.targets.text,
    });
    const result = await fetchTufVerifiedMetadata({
      root: repo.root.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      now: NOW,
      fetchFn,
    });
    expect(result).toMatchObject({
      valid: true,
      reason: 'synced',
      consistent_snapshot: false,
      timestamp: { path: 'timestamp.json' },
      snapshot: { path: 'snapshot.json', url: `${base}snapshot.json` },
      targets: { path: 'targets.json', url: `${base}targets.json` },
      verification: { valid: true },
    });
    expect(calls).toEqual([
      `${base}timestamp.json`,
      `${base}snapshot.json`,
      `${base}targets.json`,
    ]);
  });

  it('uses signed snapshot/targets digests for mirror failover', async () => {
    const repo = createSyncRepository({ consistentSnapshot: true });
    const mirrors = createMirrorsDocument({
      root: repo.root,
      mirrorsKeys: [repo.mirrorsKey],
      mirrors: [
        makeMirrorEntry({
          urlbase: 'https://mirror-a.example.test',
          metapath: 'meta/',
          targetspath: 'targets/',
          metacontent: ['*.json'],
          targetscontent: ['*.json'],
        }),
        makeMirrorEntry({
          urlbase: 'https://mirror-b.example.test',
          metapath: 'meta/',
          targetspath: 'targets/',
          metacontent: ['*.json'],
          targetscontent: ['*.json'],
        }),
      ],
    });
    const tamperedTargets = repo.targets.text.replace('"version": 1', '"version": 2');
    const { calls, fetchFn } = makeRouteFetch({
      'https://mirror-a.example.test/meta/timestamp.json': repo.timestamp!.text,
      'https://mirror-a.example.test/meta/1.snapshot.json': repo.snapshot!.text,
      'https://mirror-a.example.test/meta/1.targets.json': tamperedTargets,
      'https://mirror-b.example.test/meta/1.targets.json': repo.targets.text,
    });
    const result = await fetchTufVerifiedMetadata({
      root: repo.root.text,
      mirrors: mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      now: NOW,
      fetchFn,
    });
    expect(result).toMatchObject({
      valid: true,
      reason: 'synced',
      targets: {
        url: 'https://mirror-b.example.test/meta/1.targets.json',
        sha256: repo.targets.document_sha256,
      },
      verification: { valid: true },
    });
    expect(calls).toEqual([
      'https://mirror-a.example.test/meta/timestamp.json',
      'https://mirror-a.example.test/meta/1.snapshot.json',
      'https://mirror-a.example.test/meta/1.targets.json',
      'https://mirror-b.example.test/meta/1.targets.json',
    ]);
    expect(result.attempts.some((attempt) => attempt.reason === 'TUF_MIRROR_FETCH_DIGEST_MISMATCH')).toBe(true);
  });

  it('creates, serializes, and parses client state and previous inputs', async () => {
    const repo = createSyncRepository({ consistentSnapshot: true, withDelegated: true });
    const base = 'https://mirror.example.test/meta/';
    const { fetchFn } = makeRouteFetch({
      [`${base}timestamp.json`]: repo.timestamp!.text,
      [`${base}1.snapshot.json`]: repo.snapshot!.text,
      [`${base}1.targets.json`]: repo.targets.text,
      [`${base}2.skill-targets.json`]: repo.delegated!.text,
    });
    const sync = await fetchTufVerifiedMetadata({
      root: repo.root.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      now: NOW,
      fetchFn,
    });
    expect(sync.valid).toBe(true);
    const state = createTufClientState(sync);
    expect(state).toMatchObject({
      state_version: 1,
      repository_id: REPOSITORY_ID,
      root_sha256: repo.root.document_sha256,
      root_version: 1,
      consistent_snapshot: true,
      timestamp: { version: 1, sha256: repo.timestamp!.document_sha256 },
      snapshot: { version: 1, sha256: repo.snapshot!.document_sha256 },
      targets: { version: 1, sha256: repo.targets.document_sha256 },
      delegated: {
        'skill-targets': { version: 2, sha256: repo.delegated!.document_sha256 },
      },
    });
    const serialized = serializeTufClientState(state);
    expect(serialized.endsWith('\n')).toBe(true);
    expect(parseTufClientState(serialized)).toEqual(state);
    expect(parseTufClientState(Buffer.from(serialized, 'utf8'))).toEqual(state);
    const previous = tufClientStatePreviousInputs(state);
    expect(Buffer.from(previous.previousTargets).toString('utf8')).toBe(repo.targets.text);
    expect(Buffer.from(previous.previousTimestamp!).toString('utf8')).toBe(repo.timestamp!.text);
    expect(Buffer.from(previous.previousSnapshot!).toString('utf8')).toBe(repo.snapshot!.text);
    expect(
      Buffer.from(previous.previousDelegatedRoles!['skill-targets']!).toString('utf8'),
    ).toBe(repo.delegated!.text);

    const legacyRepo = createSyncRepository({ consistentSnapshot: false, withChain: false });
    const legacyFetch = makeRouteFetch({
      [`${base}targets.json`]: legacyRepo.targets.text,
    });
    const legacySync = await fetchTufVerifiedMetadata({
      root: legacyRepo.root.text,
      mirrors: legacyRepo.mirrors.text,
      expectedRootSha256: legacyRepo.root.document_sha256,
      now: NOW,
      fetchFn: legacyFetch.fetchFn,
    });
    const legacyState = createTufClientState(legacySync);
    expect(legacyState.consistent_snapshot).toBe(false);
    expect(legacyState.timestamp).toBeUndefined();
    expect(legacyState.snapshot).toBeUndefined();
    expect(legacyState.delegated).toBeUndefined();
    expect(parseTufClientState(serializeTufClientState(legacyState))).toEqual(legacyState);
    expect(tufClientStatePreviousInputs(legacyState)).not.toHaveProperty('previousTimestamp');

    const legacyChainRepo = createSyncRepository({
      consistentSnapshot: false,
      withChain: true,
      withDelegated: true,
    });
    const legacyChainFetch = makeRouteFetch({
      [`${base}timestamp.json`]: legacyChainRepo.timestamp!.text,
      [`${base}snapshot.json`]: legacyChainRepo.snapshot!.text,
      [`${base}targets.json`]: legacyChainRepo.targets.text,
      [`${base}skill-targets.json`]: legacyChainRepo.delegated!.text,
    });
    const legacyChainSync = await fetchTufVerifiedMetadata({
      root: legacyChainRepo.root.text,
      mirrors: legacyChainRepo.mirrors.text,
      expectedRootSha256: legacyChainRepo.root.document_sha256,
      now: NOW,
      fetchFn: legacyChainFetch.fetchFn,
    });
    expect(legacyChainSync.valid).toBe(true);
    const legacyChainState = createTufClientState(legacyChainSync);
    expect(legacyChainState.consistent_snapshot).toBe(false);
    expect(legacyChainState.timestamp).toMatchObject({ version: 1 });
    expect(legacyChainState.snapshot).toMatchObject({ version: 1 });
    expect(legacyChainState.delegated).toMatchObject({
      'skill-targets': { version: 2 },
    });
    expect(parseTufClientState(serializeTufClientState(legacyChainState))).toEqual(
      legacyChainState,
    );
    expect(tufClientStatePreviousInputs(legacyChainState)).toHaveProperty('previousTimestamp');

    const legacyChainNoDelegatedRepo = createSyncRepository({
      consistentSnapshot: false,
      withChain: true,
    });
    const legacyChainNoDelegatedFetch = makeRouteFetch({
      [`${base}timestamp.json`]: legacyChainNoDelegatedRepo.timestamp!.text,
      [`${base}snapshot.json`]: legacyChainNoDelegatedRepo.snapshot!.text,
      [`${base}targets.json`]: legacyChainNoDelegatedRepo.targets.text,
    });
    const legacyChainNoDelegatedSync = await fetchTufVerifiedMetadata({
      root: legacyChainNoDelegatedRepo.root.text,
      mirrors: legacyChainNoDelegatedRepo.mirrors.text,
      expectedRootSha256: legacyChainNoDelegatedRepo.root.document_sha256,
      now: NOW,
      fetchFn: legacyChainNoDelegatedFetch.fetchFn,
    });
    expect(legacyChainNoDelegatedSync.valid).toBe(true);
    const legacyChainNoDelegatedState = createTufClientState(legacyChainNoDelegatedSync);
    expect(legacyChainNoDelegatedState.consistent_snapshot).toBe(false);
    expect(legacyChainNoDelegatedState.timestamp).toBeDefined();
    expect(legacyChainNoDelegatedState.snapshot).toBeDefined();
    expect(legacyChainNoDelegatedState.delegated).toBeUndefined();
    expect(
      parseTufClientState(serializeTufClientState(legacyChainNoDelegatedState)),
    ).toEqual(legacyChainNoDelegatedState);
  });

  it('re-authenticates persisted client state against a pinned root', async () => {
    const repo = createSyncRepository({ consistentSnapshot: true, withDelegated: true });
    const base = 'https://mirror.example.test/meta/';
    const { fetchFn } = makeRouteFetch({
      [`${base}timestamp.json`]: repo.timestamp!.text,
      [`${base}1.snapshot.json`]: repo.snapshot!.text,
      [`${base}1.targets.json`]: repo.targets.text,
      [`${base}2.skill-targets.json`]: repo.delegated!.text,
    });
    const sync = await fetchTufVerifiedMetadata({
      root: repo.root.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      now: NOW,
      fetchFn,
    });
    expect(sync.valid).toBe(true);
    const state = createTufClientState(sync);
    const serialized = serializeTufClientState(state);

    expect(
      verifyTufClientState({
        state: serialized,
        root: Buffer.from(repo.root.text, 'utf8'),
        expectedRootSha256: repo.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({
      valid: true,
      reason: 'verified',
      state_version: 1,
      repository_id: REPOSITORY_ID,
      root_sha256: repo.root.document_sha256,
      root_version: 1,
      consistent_snapshot: true,
      checks: {
        state_valid: true,
        root_sha256_matches_pin: true,
        state_root_sha256_matches: true,
        state_root_version_matches: true,
        state_repository_id_matches: true,
        state_consistent_snapshot_matches: true,
        metadata_verified: true,
      },
      chain: {
        valid: true,
        reason: 'verified',
        checks: { delegated_roles_verified: true },
      },
    });
    expect(
      verifyTufClientState({
        state,
        root: repo.root.text,
        expectedRootSha256: repo.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: true, reason: 'verified' });

    expect(
      verifyTufClientState({
        state: serialized,
        root: repo.root.text,
        expectedRootSha256: 'cd'.repeat(32),
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_ROOT_SHA256_MISMATCH',
      checks: {
        state_valid: true,
        root_sha256_matches_pin: false,
        metadata_verified: false,
      },
    });

    const other = createSyncRepository({ consistentSnapshot: true });
    expect(
      verifyTufClientState({
        state: serialized,
        root: other.root.text,
        expectedRootSha256: other.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_CLIENT_STATE_INVALID',
      checks: {
        state_valid: true,
        root_sha256_matches_pin: true,
        state_root_sha256_matches: false,
        metadata_verified: false,
      },
    });

    expect(
      verifyTufClientState({
        state: serialized,
        root: repo.root.text,
        expectedRootSha256: repo.root.document_sha256,
        now: ROOT_EXPIRES,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_ROOT_EXPIRED',
      checks: { state_valid: true, metadata_verified: false },
      chain: { valid: false, reason: 'TUF_ROOT_EXPIRED' },
    });
  });

  it('re-authenticates legacy root/targets client state and rejects malformed state', async () => {
    const repo = createSyncRepository({ consistentSnapshot: false, withChain: false });
    const base = 'https://mirror.example.test/meta/';
    const { fetchFn } = makeRouteFetch({ [`${base}targets.json`]: repo.targets.text });
    const sync = await fetchTufVerifiedMetadata({
      root: repo.root.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      now: NOW,
      fetchFn,
    });
    const state = serializeTufClientState(createTufClientState(sync));
    expect(
      verifyTufClientState({
        state,
        root: repo.root.text,
        expectedRootSha256: repo.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({
      valid: true,
      reason: 'verified',
      consistent_snapshot: false,
      checks: { state_valid: true, metadata_verified: true },
    });
    expect(
      verifyTufClientState({
        state: '{not-json',
        root: repo.root.text,
        expectedRootSha256: repo.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_CLIENT_STATE_INVALID',
      checks: { state_valid: false, metadata_verified: false },
    });
    expect(
      verifyTufClientState({
        state,
        root: repo.root.text,
        expectedRootSha256: 'not-a-sha',
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_ROOT_SHA256_INVALID',
      checks: { state_valid: true, metadata_verified: false },
    });

    const wrongRepository = verifyTufClientState({
      state,
      root: repo.root.text,
      expectedRootSha256: repo.root.document_sha256,
      repositoryId: 'other-repository',
      now: NOW,
    });
    expect(wrongRepository.valid).toBe(false);
    expect(wrongRepository.checks.state_valid).toBe(true);
    expect(wrongRepository.checks.metadata_verified).toBe(false);

    const pqcRequired = verifyTufClientState({
      state,
      root: repo.root.text,
      expectedRootSha256: repo.root.document_sha256,
      now: NOW,
      requirePqc: true,
    });
    expect(pqcRequired).toMatchObject({
      valid: false,
      reason: 'TUF_PQC_THRESHOLD_NOT_MET',
      checks: { state_valid: true, metadata_verified: false },
      chain: { valid: false, reason: 'TUF_PQC_THRESHOLD_NOT_MET' },
    });

    // A structurally valid state with a forged embedded metadata signature
    // passes parsing but fails full chain verification.
    const tampered = JSON.parse(state) as {
      targets: { text: string; length: number; sha256: string };
    };
    const tamperedTargets = JSON.parse(tampered.targets.text) as {
      signatures: Array<{ sig: string }>;
    };
    const originalSig = tamperedTargets.signatures[0]!.sig;
    tamperedTargets.signatures[0]!.sig =
      (originalSig[0] === 'a' ? 'b' : 'a') + originalSig.slice(1);
    const tamperedText = JSON.stringify(tamperedTargets, null, 2);
    const tamperedBytes = Buffer.from(tamperedText, 'utf8');
    tampered.targets.text = tamperedText;
    tampered.targets.length = tamperedBytes.byteLength;
    tampered.targets.sha256 = sha256Hex(tamperedBytes);
    const forged = verifyTufClientState({
      state: JSON.stringify(tampered),
      root: repo.root.text,
      expectedRootSha256: repo.root.document_sha256,
      now: NOW,
    });
    expect(forged).toMatchObject({
      valid: false,
      reason: 'TUF_THRESHOLD_NOT_MET',
      checks: { state_valid: true, metadata_verified: false },
      chain: { valid: false, reason: 'TUF_THRESHOLD_NOT_MET' },
    });
  });

  it('rejects malformed or tampered client state documents', async () => {
    const repo = createSyncRepository({ consistentSnapshot: true });
    const base = 'https://mirror.example.test/meta/';
    const { fetchFn } = makeRouteFetch({
      [`${base}timestamp.json`]: repo.timestamp!.text,
      [`${base}1.snapshot.json`]: repo.snapshot!.text,
      [`${base}1.targets.json`]: repo.targets.text,
    });
    const sync = await fetchTufVerifiedMetadata({
      root: repo.root.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      now: NOW,
      fetchFn,
    });
    const state = createTufClientState(sync);
    const expectInvalid = (fn: () => unknown) => {
      let thrown: unknown;
      try {
        fn();
      } catch (error) {
        thrown = error;
      }
      expect(thrown).toBeInstanceOf(TufVerificationError);
      expect(thrown).toMatchObject({ code: 'TUF_CLIENT_STATE_INVALID' });
    };

    const cloneState = (): Record<string, unknown> =>
      JSON.parse(serializeTufClientState(state)) as Record<string, unknown>;
    const updateEntry = (
      stateDocument: Record<string, unknown>,
      key: string,
      mutate: (signed: Record<string, unknown>) => void,
    ): void => {
      const entry = stateDocument[key] as Record<string, unknown>;
      const parsed = JSON.parse(entry['text'] as string) as {
        signed: Record<string, unknown>;
      };
      mutate(parsed.signed);
      const text = JSON.stringify(parsed, null, 2);
      const bytes = Buffer.from(text, 'utf8');
      entry['text'] = text;
      entry['length'] = bytes.byteLength;
      entry['sha256'] = sha256Hex(bytes);
    };

    expectInvalid(() => createTufClientState({ ...sync, valid: false }));
    expectInvalid(() => createTufClientState(null as unknown as typeof sync));
    expectInvalid(() =>
      createTufClientState({
        ...sync,
        targets: {
          ...sync.targets!,
          bytes: new Uint8Array(Buffer.from('{}', 'utf8')),
        },
      }),
    );
    expectInvalid(() => parseTufClientState('{not-json'));
    expectInvalid(() => parseTufClientState(null as unknown as string));
    expectInvalid(() => parseTufClientState(123 as unknown as string));
    expectInvalid(() => parseTufClientState(new Uint8Array([0xff])));
    const tampered = cloneState();
    (tampered['targets'] as Record<string, unknown>)['sha256'] = '0'.repeat(64);
    expectInvalid(() => parseTufClientState(JSON.stringify(tampered)));
    const missingSnapshot = cloneState();
    delete missingSnapshot['snapshot'];
    expectInvalid(() => parseTufClientState(JSON.stringify(missingSnapshot)));
    const missingTimestamp = cloneState();
    delete missingTimestamp['timestamp'];
    expectInvalid(() => parseTufClientState(JSON.stringify(missingTimestamp)));
    const extraField = cloneState();
    extraField['unexpected'] = true;
    expectInvalid(() => parseTufClientState(JSON.stringify(extraField)));
    const badBinding = cloneState();
    const snapshotEntry = badBinding['snapshot'] as Record<string, unknown>;
    snapshotEntry['version'] = 2;
    expectInvalid(() => parseTufClientState(JSON.stringify(badBinding)));
    for (const field of ['timestamp', 'snapshot', 'delegated']) {
      const nullField = cloneState();
      nullField[field] = null;
      expectInvalid(() => parseTufClientState(JSON.stringify(nullField)));
    }
    const hugeRootVersion = cloneState();
    hugeRootVersion['root_version'] = 9007199254740992;
    expectInvalid(() => parseTufClientState(JSON.stringify(hugeRootVersion)));
    const rootContextMismatch = cloneState();
    rootContextMismatch['root_sha256'] = '0'.repeat(64);
    expectInvalid(() => parseTufClientState(JSON.stringify(rootContextMismatch)));
    const unsupportedEntryField = cloneState();
    (unsupportedEntryField['targets'] as Record<string, unknown>)['unexpected'] = true;
    expectInvalid(() => parseTufClientState(JSON.stringify(unsupportedEntryField)));
    const lengthMismatch = cloneState();
    lengthMismatch['targets'] = {
      ...(lengthMismatch['targets'] as Record<string, unknown>),
      length: ((lengthMismatch['targets'] as Record<string, unknown>)['length'] as number) + 1,
    };
    expectInvalid(() => parseTufClientState(JSON.stringify(lengthMismatch)));
    const timestampSnapshotMismatch = cloneState();
    updateEntry(timestampSnapshotMismatch, 'timestamp', (signed) => {
      (signed['meta'] as Record<string, Record<string, unknown>>)['snapshot.json']!['version'] = 2;
    });
    expectInvalid(() => parseTufClientState(JSON.stringify(timestampSnapshotMismatch)));
    const snapshotTargetsMismatch = cloneState();
    updateEntry(snapshotTargetsMismatch, 'snapshot', (signed) => {
      (signed['meta'] as Record<string, Record<string, unknown>>)['targets.json']!['version'] = 2;
    });
    expectInvalid(() => parseTufClientState(JSON.stringify(snapshotTargetsMismatch)));
    const timestampAfterSnapshot = cloneState();
    updateEntry(timestampAfterSnapshot, 'timestamp', (signed) => {
      signed['expires'] = '2035-01-01T00:00:00Z';
    });
    (timestampAfterSnapshot['timestamp'] as Record<string, unknown>)['expires'] =
      '2035-01-01T00:00:00Z';
    expectInvalid(() => parseTufClientState(JSON.stringify(timestampAfterSnapshot)));
  });

  it('rejects tampered delegated bindings and active role sets', async () => {
    const repo = createSyncRepository({ consistentSnapshot: true, withDelegated: true });
    const base = 'https://mirror.example.test/meta/';
    const { fetchFn } = makeRouteFetch({
      [`${base}timestamp.json`]: repo.timestamp!.text,
      [`${base}1.snapshot.json`]: repo.snapshot!.text,
      [`${base}1.targets.json`]: repo.targets.text,
      [`${base}2.skill-targets.json`]: repo.delegated!.text,
    });
    const sync = await fetchTufVerifiedMetadata({
      root: repo.root.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      now: NOW,
      fetchFn,
    });
    const state = createTufClientState(sync);
    const cloneState = (): Record<string, unknown> =>
      JSON.parse(serializeTufClientState(state)) as Record<string, unknown>;
    const updateEntry = (
      stateDocument: Record<string, unknown>,
      key: 'targets' | 'snapshot' | 'timestamp' | 'delegated',
      mutate: (signed: Record<string, unknown>) => void,
    ): void => {
      const entry =
        key === 'delegated'
          ? (
              (stateDocument['delegated'] as Record<string, Record<string, unknown>>)[
                'skill-targets'
              ] as Record<string, unknown>
            )
          : (stateDocument[key] as Record<string, unknown>);
      const parsed = JSON.parse(entry['text'] as string) as {
        signed: Record<string, unknown>;
      };
      mutate(parsed.signed);
      const text = JSON.stringify(parsed, null, 2);
      const bytes = Buffer.from(text, 'utf8');
      entry['text'] = text;
      entry['length'] = bytes.byteLength;
      entry['sha256'] = sha256Hex(bytes);
    };
    const expectInvalid = (stateDocument: Record<string, unknown>) => {
      let thrown: unknown;
      try {
        parseTufClientState(JSON.stringify(stateDocument));
      } catch (error) {
        thrown = error;
      }
      expect(thrown).toBeInstanceOf(TufVerificationError);
      expect(thrown).toMatchObject({ code: 'TUF_CLIENT_STATE_INVALID' });
    };

    const snapshotDelegatedMismatch = cloneState();
    updateEntry(snapshotDelegatedMismatch, 'snapshot', (signed) => {
      const meta = signed['meta'] as Record<string, Record<string, unknown>>;
      meta['skill-targets.json']!['version'] = 3;
    });
    expectInvalid(snapshotDelegatedMismatch);

    const delegatedRoleNameMismatch = cloneState();
    updateEntry(delegatedRoleNameMismatch, 'delegated', (signed) => {
      const signet = signed['signet'] as Record<string, unknown>;
      signet['role_name'] = 'other-role';
    });
    expectInvalid(delegatedRoleNameMismatch);

    const topLevelTargetsRoleName = cloneState();
    updateEntry(topLevelTargetsRoleName, 'targets', (signed) => {
      const signet = signed['signet'] as Record<string, unknown>;
      signet['role_name'] = 'skill-targets';
    });
    expectInvalid(topLevelTargetsRoleName);

    const delegatedRootMismatch = cloneState();
    updateEntry(delegatedRootMismatch, 'delegated', (signed) => {
      const signet = signed['signet'] as Record<string, unknown>;
      signet['root_sha256'] = '0'.repeat(64);
    });
    expectInvalid(delegatedRootMismatch);

    const inactiveDelegatedRole = cloneState();
    updateEntry(inactiveDelegatedRole, 'targets', (signed) => {
      delete signed['delegations'];
    });
    expectInvalid(inactiveDelegatedRole);

    const delegatedWithoutChain = cloneState();
    delete delegatedWithoutChain['timestamp'];
    delete delegatedWithoutChain['snapshot'];
    delegatedWithoutChain['consistent_snapshot'] = false;
    expectInvalid(delegatedWithoutChain);
  });

});


describe('fetchTufVerifiedRootUpdate', () => {
  const createRootUpdateRepository = (input: { consistentSnapshot?: boolean } = {}) => {
    const consistentSnapshot = input.consistentSnapshot ?? true;
    const rootKey1 = generateKey('ed25519');
    const rootKey2 = generateKey('ed25519');
    const rootKey3 = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const mirrorsKey = generateKey('ed25519');
    const root1 = createRootDocument({
      ...(consistentSnapshot ? { consistent_snapshot: true } : {}),
      rootKeys: [rootKey1],
      targetsKeys: [targetsKey],
      mirrorsKeys: [mirrorsKey],
    });
    const root2 = createRootDocument({
      version: 2,
      expires: '2036-01-02T03:04:05Z',
      ...(consistentSnapshot ? { consistent_snapshot: true } : {}),
      rootKeys: [rootKey2],
      targetsKeys: [targetsKey],
      mirrorsKeys: [mirrorsKey],
      signers: [rootKey1, rootKey2],
    });
    const root3 = createRootDocument({
      version: 3,
      expires: '2037-01-02T03:04:05Z',
      ...(consistentSnapshot ? { consistent_snapshot: true } : {}),
      rootKeys: [rootKey3],
      targetsKeys: [targetsKey],
      mirrorsKeys: [mirrorsKey],
      signers: [rootKey2, rootKey3],
    });
    const mirrors = createMirrorsDocument({
      root: root1,
      mirrorsKeys: [mirrorsKey],
      mirrors: [
        makeMirrorEntry({
          urlbase: 'https://mirror.example.test',
          metapath: 'meta/',
          targetspath: 'targets/',
          metacontent: ['*.json'],
          targetscontent: ['*.json'],
        }),
      ],
    });
    return { rootKey1, rootKey2, rootKey3, targetsKey, mirrorsKey, root1, root2, root3, mirrors };
  };

  const makeRouteFetch = (routes: Record<string, string>) => {
    const calls: string[] = [];
    const fetchFn: typeof fetch = async (input) => {
      const url =
        input instanceof URL
          ? input.toString()
          : typeof input === 'string'
            ? input
            : input.url;
      calls.push(url);
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    return { calls, fetchFn };
  };

  it('verifies a bounded consistent-snapshot root update chain and stops on next-version 404', async () => {
    const repo = createRootUpdateRepository();
    const base = 'https://mirror.example.test/meta/';
    const { calls, fetchFn } = makeRouteFetch({
      [`${base}2.root.json`]: repo.root2.text,
      [`${base}3.root.json`]: repo.root3.text,
    });
    const result = await fetchTufVerifiedRootUpdate({
      root: repo.root1.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root1.document_sha256,
      now: NOW,
      fetchFn,
    });
    expect(result).toMatchObject({
      valid: true,
      reason: 'updated',
      repository_id: REPOSITORY_ID,
      consistent_snapshot: true,
      previous_root_sha256: repo.root1.document_sha256,
      previous_root_version: 1,
      root_sha256: repo.root3.document_sha256,
      root_version: 3,
      updated: true,
      root: {
        version: 3,
        sha256: repo.root3.document_sha256,
        length: Buffer.byteLength(repo.root3.text, 'utf8'),
      },
      updates: [
        { path: '2.root.json', version: 2, sha256: repo.root2.document_sha256 },
        { path: '3.root.json', version: 3, sha256: repo.root3.document_sha256 },
      ],
    });
    expect(Buffer.from(result.root!.bytes).toString('utf8')).toBe(repo.root3.text);
    expect(Buffer.from(result.updates[0]!.bytes).toString('utf8')).toBe(repo.root2.text);
    expect(result.attempts).toHaveLength(3);
    expect(calls).toEqual([
      `${base}2.root.json`,
      `${base}3.root.json`,
      `${base}4.root.json`,
    ]);
  });

  it('reports up_to_date when no next root version exists', async () => {
    const repo = createRootUpdateRepository();
    const base = 'https://mirror.example.test/meta/';
    const { calls, fetchFn } = makeRouteFetch({});
    const result = await fetchTufVerifiedRootUpdate({
      root: repo.root1.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root1.document_sha256,
      now: NOW,
      fetchFn,
    });
    expect(result).toMatchObject({
      valid: true,
      reason: 'up_to_date',
      previous_root_version: 1,
      root_version: 1,
      root_sha256: repo.root1.document_sha256,
      updated: false,
      updates: [],
    });
    expect(Buffer.from(result.root!.bytes).toString('utf8')).toBe(repo.root1.text);
    expect(calls).toEqual([`${base}2.root.json`]);
  });

  it('supports one-step legacy unversioned root updates and rejects skipped versions', async () => {
    const repo = createRootUpdateRepository({ consistentSnapshot: false });
    const base = 'https://mirror.example.test/meta/';
    const { calls, fetchFn } = makeRouteFetch({
      [`${base}root.json`]: repo.root2.text,
    });
    const result = await fetchTufVerifiedRootUpdate({
      root: repo.root1.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root1.document_sha256,
      now: NOW,
      fetchFn,
    });
    expect(result).toMatchObject({
      valid: true,
      reason: 'updated',
      updated: true,
      consistent_snapshot: false,
      root_version: 2,
      root_sha256: repo.root2.document_sha256,
      updates: [{ path: 'root.json', version: 2 }],
    });
    expect(calls).toEqual([`${base}root.json`]);

    const sameFetch = makeRouteFetch({ [`${base}root.json`]: repo.root1.text });
    const same = await fetchTufVerifiedRootUpdate({
      root: repo.root1.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root1.document_sha256,
      now: NOW,
      fetchFn: sameFetch.fetchFn,
    });
    expect(same).toMatchObject({
      valid: true,
      reason: 'up_to_date',
      updated: false,
      root_version: 1,
    });

    const skippedKey = generateKey('ed25519');
    const skippedRoot = createRootDocument({
      version: 3,
      expires: '2037-01-02T03:04:05Z',
      rootKeys: [skippedKey],
      targetsKeys: [repo.targetsKey],
      mirrorsKeys: [repo.mirrorsKey],
      signers: [repo.rootKey1, skippedKey],
    });
    const skippedFetch = makeRouteFetch({ [`${base}root.json`]: skippedRoot.text });
    const skipped = await fetchTufVerifiedRootUpdate({
      root: repo.root1.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root1.document_sha256,
      now: NOW,
      fetchFn: skippedFetch.fetchFn,
    });
    expect(skipped).toMatchObject({
      valid: false,
      reason: 'TUF_VERSION_ROLLBACK',
      failed_path: 'root.json',
      updated: false,
      root_version: 1,
    });
    expect(skipped.root).toBeUndefined();

    const missingFetch = makeRouteFetch({});
    const missing = await fetchTufVerifiedRootUpdate({
      root: repo.root1.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root1.document_sha256,
      now: NOW,
      fetchFn: missingFetch.fetchFn,
    });
    expect(missing).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      failed_path: '2.root.json',
    });
    expect(missingFetch.calls).toEqual([
      `${base}root.json`,
      `${base}2.root.json`,
    ]);
  });

  it('falls back to versioned next roots for legacy-to-consistent transitions and lagging legacy clients', async () => {
    const repo = createRootUpdateRepository({ consistentSnapshot: false });
    const base = 'https://mirror.example.test/meta/';
    const transitionRoot2 = createRootDocument({
      version: 2,
      expires: '2036-01-02T03:04:05Z',
      consistent_snapshot: true,
      rootKeys: [repo.rootKey2],
      targetsKeys: [repo.targetsKey],
      mirrorsKeys: [repo.mirrorsKey],
      signers: [repo.rootKey1, repo.rootKey2],
    });
    const transitionRoutes: Record<string, Response> = {
      [`${base}root.json`]: new Response('layout invalid', { status: 400 }),
      [`${base}2.root.json`]: new Response(transitionRoot2.text, { status: 200 }),
    };
    const transitionCalls: string[] = [];
    const transitionFetch: typeof fetch = async (input) => {
      const url =
        input instanceof URL ? input.toString() : typeof input === 'string' ? input : input.url;
      transitionCalls.push(url);
      return transitionRoutes[url]?.clone() ?? new Response('missing', { status: 404 });
    };
    const transitioned = await fetchTufVerifiedRootUpdate({
      root: repo.root1.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root1.document_sha256,
      now: NOW,
      fetchFn: transitionFetch,
    });
    expect(transitioned).toMatchObject({
      valid: true,
      reason: 'updated',
      consistent_snapshot: true,
      root_version: 2,
      root_sha256: transitionRoot2.document_sha256,
      updates: [{ path: '2.root.json', version: 2 }],
    });
    expect(transitionCalls).toEqual([
      `${base}root.json`,
      `${base}2.root.json`,
      `${base}3.root.json`,
    ]);
    expect(transitioned.attempts.map((attempt) => attempt.http_status)).toEqual([
      400,
      200,
      404,
    ]);

    const laggingRoot2 = createRootDocument({
      version: 2,
      expires: '2036-01-02T03:04:05Z',
      rootKeys: [repo.rootKey2],
      targetsKeys: [repo.targetsKey],
      mirrorsKeys: [repo.mirrorsKey],
      signers: [repo.rootKey1, repo.rootKey2],
    });
    const laggingRoot3 = createRootDocument({
      version: 3,
      expires: '2037-01-02T03:04:05Z',
      consistent_snapshot: true,
      rootKeys: [repo.rootKey3],
      targetsKeys: [repo.targetsKey],
      mirrorsKeys: [repo.mirrorsKey],
      signers: [repo.rootKey2, repo.rootKey3],
    });
    const laggingRoutes: Record<string, Response> = {
      [`${base}root.json`]: new Response('layout invalid', { status: 400 }),
      [`${base}2.root.json`]: new Response(laggingRoot2.text, { status: 200 }),
      [`${base}3.root.json`]: new Response(laggingRoot3.text, { status: 200 }),
    };
    const laggingCalls: string[] = [];
    const laggingFetch: typeof fetch = async (input) => {
      const url =
        input instanceof URL ? input.toString() : typeof input === 'string' ? input : input.url;
      laggingCalls.push(url);
      return laggingRoutes[url]?.clone() ?? new Response('missing', { status: 404 });
    };
    const lagging = await fetchTufVerifiedRootUpdate({
      root: repo.root1.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root1.document_sha256,
      now: NOW,
      fetchFn: laggingFetch,
    });
    expect(lagging).toMatchObject({
      valid: true,
      reason: 'updated',
      consistent_snapshot: true,
      root_version: 3,
      root_sha256: laggingRoot3.document_sha256,
      updates: [
        { path: '2.root.json', version: 2 },
        { path: '3.root.json', version: 3 },
      ],
    });
    expect(laggingCalls).toEqual([
      `${base}root.json`,
      `${base}2.root.json`,
      `${base}root.json`,
      `${base}3.root.json`,
      `${base}4.root.json`,
    ]);

    const legacyFallbackRoutes: Record<string, Response> = {
      [`${base}root.json`]: new Response('layout invalid', { status: 400 }),
      [`${base}2.root.json`]: new Response(repo.root2.text, { status: 200 }),
    };
    const legacyFallbackCalls: string[] = [];
    const legacyFallbackFetch: typeof fetch = async (input) => {
      const url =
        input instanceof URL ? input.toString() : typeof input === 'string' ? input : input.url;
      legacyFallbackCalls.push(url);
      return legacyFallbackRoutes[url]?.clone() ?? new Response('missing', { status: 404 });
    };
    const legacyFallback = await fetchTufVerifiedRootUpdate({
      root: repo.root1.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root1.document_sha256,
      maxRootUpdates: 1,
      now: NOW,
      fetchFn: legacyFallbackFetch,
    });
    expect(legacyFallback).toMatchObject({
      valid: true,
      reason: 'updated',
      consistent_snapshot: false,
      root_version: 2,
      root_sha256: repo.root2.document_sha256,
      updates: [{ path: '2.root.json', version: 2 }],
    });
    expect(legacyFallbackCalls).toEqual([
      `${base}root.json`,
      `${base}2.root.json`,
      `${base}root.json`,
      `${base}3.root.json`,
    ]);
    expect(legacyFallback.attempts.map((attempt) => attempt.http_status)).toEqual([
      400,
      200,
      400,
      404,
    ]);
  });

  it('fails closed on an invalid rotation, mixed mirror failures, and max-update limits', async () => {
    const repo = createRootUpdateRepository();
    const base = 'https://mirror.example.test/meta/';
    const newRootKey = generateKey('ed25519');
    const badRoot2 = createRootDocument({
      version: 2,
      expires: '2036-01-02T03:04:05Z',
      consistent_snapshot: true,
      rootKeys: [newRootKey],
      targetsKeys: [repo.targetsKey],
      mirrorsKeys: [repo.mirrorsKey],
      signers: [newRootKey],
    });
    const badFetch = makeRouteFetch({ [`${base}2.root.json`]: badRoot2.text });
    const bad = await fetchTufVerifiedRootUpdate({
      root: repo.root1.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root1.document_sha256,
      now: NOW,
      fetchFn: badFetch.fetchFn,
    });
    expect(bad).toMatchObject({
      valid: false,
      reason: 'TUF_THRESHOLD_NOT_MET',
      failed_path: '2.root.json',
      updated: false,
      updates: [],
    });
    expect(badFetch.calls).toEqual([`${base}2.root.json`]);

    const twoMirrorRepo = createRootDocument({
      consistent_snapshot: true,
      rootKeys: [repo.rootKey1],
      targetsKeys: [repo.targetsKey],
      mirrorsKeys: [repo.mirrorsKey],
    });
    const twoMirrors = createMirrorsDocument({
      root: twoMirrorRepo,
      mirrorsKeys: [repo.mirrorsKey],
      mirrors: [
        makeMirrorEntry({
          urlbase: 'https://mirror-a.example.test',
          metapath: 'meta/',
          targetspath: 'targets/',
          metacontent: ['*.json'],
          targetscontent: ['*.json'],
        }),
        makeMirrorEntry({
          urlbase: 'https://mirror-b.example.test',
          metapath: 'meta/',
          targetspath: 'targets/',
          metacontent: ['*.json'],
          targetscontent: ['*.json'],
        }),
      ],
    });
    const mixedCalls: string[] = [];
    const mixedFetch: typeof fetch = async (input) => {
      const url =
        input instanceof URL ? input.toString() : typeof input === 'string' ? input : input.url;
      mixedCalls.push(url);
      if (url.startsWith('https://mirror-a.example.test/')) {
        return new Response('missing', { status: 404 });
      }
      return new Response('broken', { status: 500 });
    };
    const mixed = await fetchTufVerifiedRootUpdate({
      root: twoMirrorRepo.text,
      mirrors: twoMirrors.text,
      expectedRootSha256: twoMirrorRepo.document_sha256,
      now: NOW,
      fetchFn: mixedFetch,
    });
    expect(mixed).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      failed_path: '2.root.json',
    });
    expect(mixedCalls).toEqual([
      'https://mirror-a.example.test/meta/2.root.json',
      'https://mirror-b.example.test/meta/2.root.json',
    ]);

    const limitFetch = makeRouteFetch({
      [`${base}2.root.json`]: repo.root2.text,
      [`${base}3.root.json`]: repo.root3.text,
    });
    const limited = await fetchTufVerifiedRootUpdate({
      root: repo.root1.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root1.document_sha256,
      maxRootUpdates: 1,
      now: NOW,
      fetchFn: limitFetch.fetchFn,
    });
    expect(limited).toMatchObject({
      valid: false,
      reason: 'TUF_ROOT_UPDATE_LIMIT_EXCEEDED',
      failed_path: '3.root.json',
      updated: false,
    });
    expect(limitFetch.calls).toEqual([`${base}2.root.json`, `${base}3.root.json`]);

    const noCalls = makeRouteFetch({});
    const invalidOptions = await fetchTufVerifiedRootUpdate({
      root: repo.root1.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root1.document_sha256,
      maxRootUpdates: 0,
      now: NOW,
      fetchFn: noCalls.fetchFn,
    });
    expect(invalidOptions).toMatchObject({
      valid: false,
      reason: 'TUF_ROOT_UPDATE_INVALID',
    });
    expect(noCalls.calls).toEqual([]);

    const exactFetch = makeRouteFetch({ [`${base}2.root.json`]: repo.root2.text });
    const exact = await fetchTufVerifiedRootUpdate({
      root: repo.root1.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root1.document_sha256,
      maxRootUpdates: 1,
      now: NOW,
      fetchFn: exactFetch.fetchFn,
    });
    expect(exact).toMatchObject({
      valid: true,
      reason: 'updated',
      root_version: 2,
      updated: true,
    });
    expect(exactFetch.calls).toEqual([`${base}2.root.json`, `${base}3.root.json`]);

    const badRoot3 = createRootDocument({
      version: 3,
      expires: '2037-01-02T03:04:05Z',
      consistent_snapshot: true,
      rootKeys: [repo.rootKey3],
      targetsKeys: [repo.targetsKey],
      mirrorsKeys: [repo.mirrorsKey],
      signers: [repo.rootKey3],
    });
    const midChainFetch = makeRouteFetch({
      [`${base}2.root.json`]: repo.root2.text,
      [`${base}3.root.json`]: badRoot3.text,
    });
    const midChain = await fetchTufVerifiedRootUpdate({
      root: repo.root1.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root1.document_sha256,
      now: NOW,
      fetchFn: midChainFetch.fetchFn,
    });
    expect(midChain).toMatchObject({
      valid: false,
      reason: 'TUF_THRESHOLD_NOT_MET',
      failed_path: '3.root.json',
      updated: false,
      root_version: 1,
      previous_root_version: 1,
      updates: [],
    });
    expect(midChain.root).toBeUndefined();
    expect(midChain.attempts.length).toBe(2);

    const downgradedRoot2 = createRootDocument({
      version: 2,
      expires: '2036-01-02T03:04:05Z',
      rootKeys: [repo.rootKey2],
      targetsKeys: [repo.targetsKey],
      mirrorsKeys: [repo.mirrorsKey],
      signers: [repo.rootKey1, repo.rootKey2],
    });
    const downgradeFetch = makeRouteFetch({ [`${base}2.root.json`]: downgradedRoot2.text });
    const downgraded = await fetchTufVerifiedRootUpdate({
      root: repo.root1.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root1.document_sha256,
      now: NOW,
      fetchFn: downgradeFetch.fetchFn,
    });
    expect(downgraded).toMatchObject({
      valid: false,
      reason: 'TUF_CONSISTENT_SNAPSHOT_DOWNGRADE',
      failed_path: '2.root.json',
    });

    const expiredRoot2 = createRootDocument({
      version: 2,
      expires: ROOT_EXPIRES,
      consistent_snapshot: true,
      rootKeys: [repo.rootKey2],
      targetsKeys: [repo.targetsKey],
      mirrorsKeys: [repo.mirrorsKey],
      signers: [repo.rootKey1, repo.rootKey2],
    });
    const expiryFetch = makeRouteFetch({ [`${base}2.root.json`]: expiredRoot2.text });
    const expiryRegression = await fetchTufVerifiedRootUpdate({
      root: repo.root1.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root1.document_sha256,
      now: NOW,
      fetchFn: expiryFetch.fetchFn,
    });
    expect(expiryRegression).toMatchObject({
      valid: false,
      reason: 'TUF_ROOT_EXPIRY_REGRESSION',
      failed_path: '2.root.json',
    });

    const hanging: typeof fetch = () => new Promise(() => {});
    const timeout = await fetchTufVerifiedRootUpdate({
      root: repo.root1.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root1.document_sha256,
      timeoutMs: 20,
      now: NOW,
      fetchFn: hanging,
    });
    expect(timeout).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      failed_path: '2.root.json',
      attempts: [{ reason: 'TUF_MIRROR_FETCH_TIMEOUT' }],
    });

    const pinnedFetch = makeRouteFetch({});
    const pinnedMismatch = await fetchTufVerifiedRootUpdate({
      root: repo.root1.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: '0'.repeat(64),
      now: NOW,
      fetchFn: pinnedFetch.fetchFn,
    });
    expect(pinnedMismatch).toMatchObject({
      valid: false,
      reason: 'TUF_ROOT_SHA256_MISMATCH',
      updated: false,
      updates: [],
      attempts: [],
    });
    expect(pinnedMismatch.failed_path).toBeUndefined();
    expect(pinnedFetch.calls).toEqual([]);

    const wrongRepository = await fetchTufVerifiedRootUpdate({
      root: repo.root1.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root1.document_sha256,
      repositoryId: 'other-repository',
      now: NOW,
      fetchFn: pinnedFetch.fetchFn,
    });
    expect(wrongRepository.valid).toBe(false);
    expect(wrongRepository.attempts).toEqual([]);
    expect(pinnedFetch.calls).toEqual([]);
  });
});

describe('fetchTufVerifiedTarget', () => {
  const createTargetRepository = (input: {
    consistentSnapshot?: boolean;
    withDelegated?: boolean;
    targetPath?: string;
    targetContent?: string;
    pathHashPrefixes?: string[];
    mirrorTargetsContent?: string[];
  } = {}) => {
    const consistentSnapshot = input.consistentSnapshot ?? true;
    const withDelegated = input.withDelegated ?? false;
    const targetPath = input.targetPath ?? 'skill-publication.json';
    const targetContent = input.targetContent ?? '{"frozen":"publication-envelope"}';
    const targetBytes = Buffer.from(targetContent, 'utf8');
    const targetSha = sha256Hex(targetBytes);
    const targetEntry = {
      ...makeTarget(),
      length: targetBytes.byteLength,
      hashes: { sha256: targetSha },
    };
    const rootKey = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const snapshotKey = generateKey('ed25519');
    const timestampKey = generateKey('ecdsa');
    const mirrorsKey = generateKey('ed25519');
    const delegatedKey = generateKey('ed25519');
    const delegatedKeyId = keyId(delegatedKey.key);
    const root = createRootDocument({
      ...(consistentSnapshot ? { consistent_snapshot: true } : {}),
      rootKeys: [rootKey],
      targetsKeys: [targetsKey],
      snapshotKeys: [snapshotKey],
      timestampKeys: [timestampKey],
      mirrorsKeys: [mirrorsKey],
    });
    const delegations = withDelegated
      ? {
          keys: { [delegatedKeyId]: delegatedKey.key },
          roles: [
            {
              name: 'skill-targets',
              keyids: [delegatedKeyId],
              threshold: 1,
              terminating: false,
              ...(input.pathHashPrefixes !== undefined
                ? { path_hash_prefixes: input.pathHashPrefixes }
                : { paths: ['skill-*.json'] }),
            },
          ],
        }
      : undefined;
    const targets = createTargetsDocument({
      root,
      targetsKeys: [targetsKey],
      ...(withDelegated
        ? { targets: {}, delegations }
        : { targets: { [targetPath]: targetEntry } }),
    });
    const delegated = withDelegated
      ? createTargetsDocument({
          root,
          targetsKeys: [delegatedKey],
          version: 2,
          role_name: 'skill-targets',
          targets: { [targetPath]: targetEntry },
        })
      : undefined;
    const snapshot = createSnapshotDocument({
      root,
      targets,
      snapshotKeys: [snapshotKey],
      ...(delegated !== undefined ? { delegated: { 'skill-targets': delegated } } : {}),
    });
    const timestamp = createTimestampDocument({
      root,
      snapshot,
      timestampKeys: [timestampKey],
    });
    const mirrors = createMirrorsDocument({
      root,
      mirrorsKeys: [mirrorsKey],
      mirrors: [
        makeMirrorEntry({
          urlbase: 'https://mirror.example.test',
          metapath: 'meta/',
          targetspath: 'targets/',
          metacontent: ['*.json'],
          targetscontent: input.mirrorTargetsContent ?? ['*.json'],
        }),
      ],
    });
    const targetFilename = consistentSnapshot
      ? tufConsistentTargetFilename(targetSha, targetPath)
      : targetPath;
    return {
      consistentSnapshot,
      withDelegated,
      targetPath,
      targetContent,
      targetBytes,
      targetSha,
      targetFilename,
      mirrorsKey,
      root,
      targets,
      delegated,
      snapshot,
      timestamp,
      mirrors,
    };
  };

  const makeRouteFetch = (routes: Record<string, string>) => {
    const calls: string[] = [];
    const fetchFn: typeof fetch = async (input) => {
      const url =
        input instanceof URL
          ? input.toString()
          : typeof input === 'string'
            ? input
            : input.url;
      calls.push(url);
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    return { calls, fetchFn };
  };

  const chainRoutes = (repo: ReturnType<typeof createTargetRepository>) => {
    const meta = 'https://mirror.example.test/meta/';
    const targetsBase = 'https://mirror.example.test/targets/';
    return {
      [`${meta}timestamp.json`]: repo.timestamp.text,
      [`${meta}${repo.consistentSnapshot ? '1.' : ''}snapshot.json`]: repo.snapshot.text,
      [`${meta}${repo.consistentSnapshot ? '1.' : ''}targets.json`]: repo.targets.text,
      ...(repo.delegated !== undefined
        ? { [`${meta}2.skill-targets.json`]: repo.delegated.text }
        : {}),
      [`${targetsBase}${repo.targetFilename}`]: repo.targetContent,
    };
  };

  it('fetches a verified top-level target in consistent layout', async () => {
    const repo = createTargetRepository();
    const { calls, fetchFn } = makeRouteFetch(chainRoutes(repo));
    const result = await fetchTufVerifiedTarget({
      root: repo.root.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      targetPath: repo.targetPath,
      now: NOW,
      fetchFn,
    });
    expect(result).toMatchObject({
      valid: true,
      reason: 'fetched',
      root_sha256: repo.root.document_sha256,
      root_version: 1,
      repository_id: REPOSITORY_ID,
      consistent_snapshot: true,
      target_path: 'skill-publication.json',
      targets_role: 'targets',
      targets_version: 1,
      target_sha256: repo.targetSha,
      length: repo.targetBytes.byteLength,
      document: {
        path: `${repo.targetSha}.skill-publication.json`,
        url: `https://mirror.example.test/targets/${repo.targetSha}.skill-publication.json`,
        sha256: repo.targetSha,
        length: repo.targetBytes.byteLength,
      },
      metadata: { valid: true, reason: 'synced' },
    });
    expect(Buffer.from(result.document!.bytes).toString('utf8')).toBe(repo.targetContent);
    expect(result.attempts).toHaveLength(4);
    expect(calls).toEqual([
      'https://mirror.example.test/meta/timestamp.json',
      'https://mirror.example.test/meta/1.snapshot.json',
      'https://mirror.example.test/meta/1.targets.json',
      `https://mirror.example.test/targets/${repo.targetSha}.skill-publication.json`,
    ]);
  });

  it('fetches a nested target path with hash-prefixed basename layout and nested install state', async () => {
    const targetPath = 'nested/dir/skill-publication.json';
    const repo = createTargetRepository({
      targetPath,
      mirrorTargetsContent: ['nested/dir/*.json'],
    });
    const { calls, fetchFn } = makeRouteFetch(chainRoutes(repo));
    const result = await fetchTufVerifiedTarget({
      root: repo.root.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      targetPath,
      now: NOW,
      fetchFn,
    });
    expect(result).toMatchObject({
      valid: true,
      reason: 'fetched',
      target_path: targetPath,
      document: {
        path: `nested/dir/${repo.targetSha}.skill-publication.json`,
        url: `https://mirror.example.test/targets/nested/dir/${repo.targetSha}.skill-publication.json`,
      },
    });
    expect(calls).toContain(
      `https://mirror.example.test/targets/nested/dir/${repo.targetSha}.skill-publication.json`,
    );
    const batch = await fetchTufVerifiedTargets({
      root: repo.root.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      targetPaths: [targetPath],
      now: NOW,
      fetchFn: (await makeRouteFetch(chainRoutes(repo))).fetchFn,
    });
    expect(batch.valid).toBe(true);
    const installState = createTufInstallState(batch);
    expect(Object.keys(installState.targets)).toEqual([targetPath]);
    expect(verifyTufInstallState(installState, { [targetPath]: repo.targetBytes })).toMatchObject({
      valid: true,
      reason: 'verified',
    });
    expect(pruneTufInstallState(installState, [targetPath])).toMatchObject({
      remaining_target_paths: [],
      removed: [{ target_path: targetPath }],
    });
  });

  it('rejects case-insensitive file/directory prefix collisions in target batches', async () => {
    const repo = createTargetRepository();
    const { fetchFn } = makeRouteFetch(chainRoutes(repo));
    const result = await fetchTufVerifiedTargets({
      root: repo.root.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      targetPaths: ['dir', 'DIR/file.json'],
      now: NOW,
      fetchFn,
    });
    expect(result).toMatchObject({
      valid: false,
      reason: 'TUF_TARGET_PATHS_INVALID',
      target_paths: [],
    });
  });

  it('resolves a delegated target and supports legacy plain target filenames', async () => {
    const delegatedRepo = createTargetRepository({
      withDelegated: true,
      targetPath: 'skill-demo.json',
    });
    const delegatedRun = makeRouteFetch(chainRoutes(delegatedRepo));
    const delegatedResult = await fetchTufVerifiedTarget({
      root: delegatedRepo.root.text,
      mirrors: delegatedRepo.mirrors.text,
      expectedRootSha256: delegatedRepo.root.document_sha256,
      targetPath: 'skill-demo.json',
      now: NOW,
      fetchFn: delegatedRun.fetchFn,
    });
    expect(delegatedResult).toMatchObject({
      valid: true,
      targets_role: 'skill-targets',
      targets_version: 2,
      target_sha256: delegatedRepo.targetSha,
      document: {
        path: `${delegatedRepo.targetSha}.skill-demo.json`,
      },
    });
    expect(delegatedRun.calls).toEqual([
      'https://mirror.example.test/meta/timestamp.json',
      'https://mirror.example.test/meta/1.snapshot.json',
      'https://mirror.example.test/meta/1.targets.json',
      'https://mirror.example.test/meta/2.skill-targets.json',
      `https://mirror.example.test/targets/${delegatedRepo.targetSha}.skill-demo.json`,
    ]);

    const legacyRepo = createTargetRepository({ consistentSnapshot: false });
    const legacyRun = makeRouteFetch(chainRoutes(legacyRepo));
    const legacyResult = await fetchTufVerifiedTarget({
      root: legacyRepo.root.text,
      mirrors: legacyRepo.mirrors.text,
      expectedRootSha256: legacyRepo.root.document_sha256,
      targetPath: legacyRepo.targetPath,
      now: NOW,
      fetchFn: legacyRun.fetchFn,
    });
    expect(legacyResult).toMatchObject({
      valid: true,
      consistent_snapshot: false,
      document: {
        path: 'skill-publication.json',
        url: 'https://mirror.example.test/targets/skill-publication.json',
      },
    });
  });

  it('fails closed for path, resolution, metadata, digest, and size failures', async () => {
    const repo = createTargetRepository();
    const routes = chainRoutes(repo);
    const run = async (overrides: Partial<Parameters<typeof fetchTufVerifiedTarget>[0]> = {}) => {
      const mock = makeRouteFetch(routes);
      const result = await fetchTufVerifiedTarget({
        root: repo.root.text,
        mirrors: repo.mirrors.text,
        expectedRootSha256: repo.root.document_sha256,
        targetPath: repo.targetPath,
        now: NOW,
        fetchFn: mock.fetchFn,
        ...overrides,
      });
      return { result, calls: mock.calls };
    };

    const invalidPath = await run({ targetPath: '../skill.json' });
    expect(invalidPath.result).toMatchObject({
      valid: false,
      reason: 'TUF_TARGET_PATH_INVALID',
      attempts: [],
    });
    expect(invalidPath.result.metadata).toBeUndefined();
    expect(invalidPath.calls).toEqual([]);

    const missingTarget = await run({ targetPath: 'skill-missing.json' });
    expect(missingTarget.result).toMatchObject({
      valid: false,
      reason: 'TUF_TARGET_NOT_FOUND',
      target_path: 'skill-missing.json',
      metadata: { valid: true },
    });
    expect(missingTarget.calls).toHaveLength(3);

    const missingMetadata = makeRouteFetch({
      'https://mirror.example.test/meta/timestamp.json': repo.timestamp.text,
    });
    expect(
      await fetchTufVerifiedTarget({
        root: repo.root.text,
        mirrors: repo.mirrors.text,
        expectedRootSha256: repo.root.document_sha256,
        targetPath: repo.targetPath,
        now: NOW,
        fetchFn: missingMetadata.fetchFn,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      failed_path: '1.snapshot.json',
      metadata: { valid: false, failed_path: '1.snapshot.json' },
    });

    const tamperedContent = repo.targetContent.replace('frozen', 'frozeN');
    expect(Buffer.byteLength(tamperedContent)).toBe(repo.targetBytes.byteLength);
    const tampered = await run({});
    const tamperedRoute = makeRouteFetch({
      ...routes,
      [`https://mirror.example.test/targets/${repo.targetFilename}`]: tamperedContent,
    });
    const tamperedResult = await fetchTufVerifiedTarget({
      root: repo.root.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      targetPath: repo.targetPath,
      now: NOW,
      fetchFn: tamperedRoute.fetchFn,
    });
    expect(tampered.result).toMatchObject({ valid: true });
    expect(tamperedResult).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      failed_path: repo.targetFilename,
      metadata: { valid: true },
    });
    expect(tamperedResult.attempts.at(-1)).toMatchObject({
      reason: 'TUF_MIRROR_FETCH_DIGEST_MISMATCH',
    });
    const truncatedResult = await fetchTufVerifiedTarget({
      root: repo.root.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      targetPath: repo.targetPath,
      now: NOW,
      fetchFn: makeRouteFetch({
        ...routes,
        [`https://mirror.example.test/targets/${repo.targetFilename}`]:
          repo.targetContent.slice(0, -1),
      }).fetchFn,
    });
    expect(truncatedResult).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      failed_path: repo.targetFilename,
    });
    expect(truncatedResult.attempts.at(-1)).toMatchObject({
      reason: 'TUF_MIRROR_FETCH_LENGTH_MISMATCH',
    });

    const oversizedContent = 'x'.repeat(4096);
    const oversizedRepo = createTargetRepository({ targetContent: oversizedContent });
    const oversizedRoutes = chainRoutes(oversizedRepo);
    delete oversizedRoutes[`https://mirror.example.test/targets/${oversizedRepo.targetFilename}`];
    const oversizedRun = makeRouteFetch(oversizedRoutes);
    expect(
      await fetchTufVerifiedTarget({
        root: oversizedRepo.root.text,
        mirrors: oversizedRepo.mirrors.text,
        expectedRootSha256: oversizedRepo.root.document_sha256,
        targetPath: oversizedRepo.targetPath,
        maxBytes: 2048,
        now: NOW,
        fetchFn: oversizedRun.fetchFn,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_TOO_LARGE',
      failed_path: oversizedRepo.targetFilename,
      metadata: { valid: true },
    });
  });

  it('supports long consistent target paths, path_hash_prefixes, and hash-prefixed mirror patterns', async () => {
    const longPath = `${'a'.repeat(195)}.json`;
    expect(longPath).toHaveLength(200);
    const longRepo = createTargetRepository({ targetPath: longPath });
    const longRoutes = chainRoutes(longRepo);
    const longRun = makeRouteFetch(longRoutes);
    const longResult = await fetchTufVerifiedTarget({
      root: longRepo.root.text,
      mirrors: longRepo.mirrors.text,
      expectedRootSha256: longRepo.root.document_sha256,
      targetPath: longPath,
      now: NOW,
      fetchFn: longRun.fetchFn,
    });
    expect(longResult).toMatchObject({
      valid: true,
      target_path: longPath,
      document: { path: `${longRepo.targetSha}.${longPath}` },
    });

    const hashedPath = 'hashed-demo.json';
    const hashedRepo = createTargetRepository({
      withDelegated: true,
      targetPath: hashedPath,
      pathHashPrefixes: [sha256Hex(hashedPath).slice(0, 12)],
    });
    const hashedRoutes = chainRoutes(hashedRepo);
    const hashedRun = makeRouteFetch(hashedRoutes);
    const hashedResult = await fetchTufVerifiedTarget({
      root: hashedRepo.root.text,
      mirrors: hashedRepo.mirrors.text,
      expectedRootSha256: hashedRepo.root.document_sha256,
      targetPath: hashedPath,
      now: NOW,
      fetchFn: hashedRun.fetchFn,
    });
    expect(hashedResult).toMatchObject({
      valid: true,
      targets_role: 'skill-targets',
      targets_version: 2,
      document: { path: `${hashedRepo.targetSha}.${hashedPath}` },
    });

    // Mirror targetscontent patterns match the repository-layout filename.
    const scopedMirrors = createMirrorsDocument({
      root: longRepo.root,
      mirrorsKeys: [longRepo.mirrorsKey],
      mirrors: [
        makeMirrorEntry({
          urlbase: 'https://mirror.example.test',
          metapath: 'meta/',
          targetspath: 'targets/',
          metacontent: ['*.json'],
          targetscontent: [`${longRepo.targetSha.slice(0, 8)}*.json`],
        }),
      ],
    });
    const scopedRun = makeRouteFetch(longRoutes);
    expect(
      await fetchTufVerifiedTarget({
        root: longRepo.root.text,
        mirrors: scopedMirrors.text,
        expectedRootSha256: longRepo.root.document_sha256,
        targetPath: longPath,
        now: NOW,
        fetchFn: scopedRun.fetchFn,
      }),
    ).toMatchObject({ valid: true, document: { path: `${longRepo.targetSha}.${longPath}` } });
  });
});

describe('fetchTufVerifiedTargets', () => {
  const createBatchRepository = (input: {
    consistentSnapshot?: boolean;
    alphaContent?: string;
    betaContent?: string;
  } = {}) => {
    const consistentSnapshot = input.consistentSnapshot ?? true;
    const alphaPath = 'alpha.json';
    const betaPath = 'skill-beta.json';
    const alphaContent = input.alphaContent ?? '{"target":"alpha"}';
    const betaContent = input.betaContent ?? '{"target":"beta"}';
    const alphaBytes = Buffer.from(alphaContent, 'utf8');
    const betaBytes = Buffer.from(betaContent, 'utf8');
    const alphaSha = sha256Hex(alphaBytes);
    const betaSha = sha256Hex(betaBytes);
    const alphaEntry = {
      ...makeTarget(),
      length: alphaBytes.byteLength,
      hashes: { sha256: alphaSha },
    };
    const betaEntry = {
      ...makeTarget(),
      length: betaBytes.byteLength,
      hashes: { sha256: betaSha },
    };
    const rootKey = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const snapshotKey = generateKey('ed25519');
    const timestampKey = generateKey('ecdsa');
    const mirrorsKey = generateKey('ed25519');
    const delegatedKey = generateKey('ed25519');
    const delegatedKeyId = keyId(delegatedKey.key);
    const root = createRootDocument({
      ...(consistentSnapshot ? { consistent_snapshot: true } : {}),
      rootKeys: [rootKey],
      targetsKeys: [targetsKey],
      snapshotKeys: [snapshotKey],
      timestampKeys: [timestampKey],
      mirrorsKeys: [mirrorsKey],
    });
    const targets = createTargetsDocument({
      root,
      targetsKeys: [targetsKey],
      targets: { [alphaPath]: alphaEntry },
      delegations: {
        keys: { [delegatedKeyId]: delegatedKey.key },
        roles: [
          {
            name: 'skill-targets',
            keyids: [delegatedKeyId],
            threshold: 1,
            terminating: false,
            paths: ['skill-*.json'],
          },
        ],
      },
    });
    const delegated = createTargetsDocument({
      root,
      targetsKeys: [delegatedKey],
      version: 2,
      role_name: 'skill-targets',
      targets: { [betaPath]: betaEntry },
    });
    const snapshot = createSnapshotDocument({
      root,
      targets,
      snapshotKeys: [snapshotKey],
      delegated: { 'skill-targets': delegated },
    });
    const timestamp = createTimestampDocument({
      root,
      snapshot,
      timestampKeys: [timestampKey],
    });
    const mirrors = createMirrorsDocument({
      root,
      mirrorsKeys: [mirrorsKey],
      mirrors: [
        makeMirrorEntry({
          urlbase: 'https://mirror.example.test',
          metapath: 'meta/',
          targetspath: 'targets/',
          metacontent: ['*.json'],
          targetscontent: ['*.json'],
        }),
      ],
    });
    return {
      consistentSnapshot,
      alphaPath,
      betaPath,
      alphaContent,
      betaContent,
      alphaBytes,
      betaBytes,
      alphaSha,
      betaSha,
      alphaFilename: consistentSnapshot ? `${alphaSha}.${alphaPath}` : alphaPath,
      betaFilename: consistentSnapshot ? `${betaSha}.${betaPath}` : betaPath,
      root,
      targets,
      delegated,
      snapshot,
      timestamp,
      mirrors,
    };
  };

  const makeRouteFetch = (routes: Record<string, string>) => {
    const calls: string[] = [];
    const fetchFn: typeof fetch = async (input) => {
      const url =
        input instanceof URL
          ? input.toString()
          : typeof input === 'string'
            ? input
            : input.url;
      calls.push(url);
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    return { calls, fetchFn };
  };

  const chainRoutes = (
    repo: ReturnType<typeof createBatchRepository>,
    overrides: Record<string, string> = {},
  ) => {
    const meta = 'https://mirror.example.test/meta/';
    const targetsBase = 'https://mirror.example.test/targets/';
    const prefix = repo.consistentSnapshot ? '1.' : '';
    return {
      [`${meta}timestamp.json`]: repo.timestamp.text,
      [`${meta}${prefix}snapshot.json`]: repo.snapshot.text,
      [`${meta}${prefix}targets.json`]: repo.targets.text,
      [`${meta}${repo.consistentSnapshot ? '2.' : ''}skill-targets.json`]: repo.delegated.text,
      [`${targetsBase}${repo.alphaFilename}`]: repo.alphaContent,
      [`${targetsBase}${repo.betaFilename}`]: repo.betaContent,
      ...overrides,
    };
  };

  it('fetches multiple top-level and delegated targets with one metadata sync', async () => {
    const repo = createBatchRepository();
    const routes = makeRouteFetch(chainRoutes(repo));
    const result = await fetchTufVerifiedTargets({
      root: repo.root.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      targetPaths: [repo.alphaPath, repo.betaPath],
      now: NOW,
      fetchFn: routes.fetchFn,
    });
    expect(result).toMatchObject({
      valid: true,
      reason: 'fetched',
      repository_id: REPOSITORY_ID,
      consistent_snapshot: true,
      target_paths: [repo.alphaPath, repo.betaPath],
      metadata: { valid: true, reason: 'synced' },
      targets: [
        {
          target_path: repo.alphaPath,
          valid: true,
          reason: 'fetched',
          targets_role: 'targets',
          targets_version: 1,
          target_sha256: repo.alphaSha,
          length: repo.alphaBytes.byteLength,
          document: { path: repo.alphaFilename },
        },
        {
          target_path: repo.betaPath,
          valid: true,
          reason: 'fetched',
          targets_role: 'skill-targets',
          targets_version: 2,
          target_sha256: repo.betaSha,
          length: repo.betaBytes.byteLength,
          document: { path: repo.betaFilename },
        },
      ],
    });
    expect(Buffer.from(result.targets[0]!.document!.bytes).toString('utf8')).toBe(
      repo.alphaContent,
    );
    expect(Buffer.from(result.targets[1]!.document!.bytes).toString('utf8')).toBe(
      repo.betaContent,
    );
    expect(result.targets[0]!.attempts).toHaveLength(1);
    expect(result.attempts).toHaveLength(6);
    expect(routes.calls).toEqual([
      'https://mirror.example.test/meta/timestamp.json',
      'https://mirror.example.test/meta/1.snapshot.json',
      'https://mirror.example.test/meta/1.targets.json',
      'https://mirror.example.test/meta/2.skill-targets.json',
      `https://mirror.example.test/targets/${repo.alphaFilename}`,
      `https://mirror.example.test/targets/${repo.betaFilename}`,
    ]);
  });

  it('supports legacy layouts for multi-target fetch', async () => {
    const repo = createBatchRepository({ consistentSnapshot: false });
    const routes = makeRouteFetch(chainRoutes(repo));
    const result = await fetchTufVerifiedTargets({
      root: repo.root.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      targetPaths: [repo.betaPath, repo.alphaPath],
      now: NOW,
      fetchFn: routes.fetchFn,
    });
    expect(result).toMatchObject({
      valid: true,
      consistent_snapshot: false,
      target_paths: [repo.betaPath, repo.alphaPath],
      targets: [
        {
          target_path: repo.betaPath,
          document: { path: 'skill-beta.json' },
        },
        {
          target_path: repo.alphaPath,
          document: { path: 'alpha.json' },
        },
      ],
    });
    expect(routes.calls.slice(-2)).toEqual([
      'https://mirror.example.test/targets/skill-beta.json',
      'https://mirror.example.test/targets/alpha.json',
    ]);
  });

  it('validates target path batches before any network request', async () => {
    const repo = createBatchRepository();
    const mock = makeRouteFetch({});
    const run = (targetPaths: unknown[]) =>
      fetchTufVerifiedTargets({
        root: repo.root.text,
        mirrors: repo.mirrors.text,
        expectedRootSha256: repo.root.document_sha256,
        targetPaths: targetPaths as string[],
        now: NOW,
        fetchFn: mock.fetchFn,
      });
    for (const invalid of [
      [],
      Array.from({ length: 33 }, (_, index) => `target-${index}.json`),
      [repo.alphaPath, repo.alphaPath],
      [123],
    ]) {
      expect(await run(invalid)).toMatchObject({
        valid: false,
        reason: 'TUF_TARGET_PATHS_INVALID',
        target_paths: [],
        targets: [],
        attempts: [],
      });
    }
    expect(await run([repo.alphaPath, '../escape.json'])).toMatchObject({
      valid: false,
      reason: 'TUF_TARGET_PATH_INVALID',
      target_paths: [],
      targets: [],
      attempts: [],
    });
    expect(mock.calls).toEqual([]);
  });

  it('resolves all paths before downloads and returns structured partial/oversize failures', async () => {
    const repo = createBatchRepository();
    const missingRoutes = makeRouteFetch(chainRoutes(repo));
    const missing = await fetchTufVerifiedTargets({
      root: repo.root.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      targetPaths: [repo.alphaPath, 'missing.json'],
      now: NOW,
      fetchFn: missingRoutes.fetchFn,
    });
    expect(missing).toMatchObject({
      valid: false,
      reason: 'TUF_TARGET_NOT_FOUND',
      failed_target_path: 'missing.json',
      targets: [],
      metadata: { valid: true },
    });
    expect(missing.failed_path).toBeUndefined();
    expect(missingRoutes.calls).toEqual([
      'https://mirror.example.test/meta/timestamp.json',
      'https://mirror.example.test/meta/1.snapshot.json',
      'https://mirror.example.test/meta/1.targets.json',
      'https://mirror.example.test/meta/2.skill-targets.json',
    ]);

    const tamperedContent = repo.betaContent.replace('beta', 'betA');
    expect(Buffer.byteLength(tamperedContent)).toBe(repo.betaBytes.byteLength);
    const tamperedRoutes = makeRouteFetch(
      chainRoutes(repo, {
        [`https://mirror.example.test/targets/${repo.betaFilename}`]: tamperedContent,
      }),
    );
    const tampered = await fetchTufVerifiedTargets({
      root: repo.root.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      targetPaths: [repo.alphaPath, repo.betaPath],
      now: NOW,
      fetchFn: tamperedRoutes.fetchFn,
    });
    expect(tampered).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      failed_path: repo.betaFilename,
      failed_target_path: repo.betaPath,
      targets: [
        { target_path: repo.alphaPath, valid: true },
        {
          target_path: repo.betaPath,
          valid: false,
          reason: 'TUF_MIRROR_FETCH_FAILED',
          failed_path: repo.betaFilename,
        },
      ],
    });
    expect(tampered.attempts.at(-1)).toMatchObject({
      reason: 'TUF_MIRROR_FETCH_DIGEST_MISMATCH',
    });
    expect(tamperedRoutes.calls).toHaveLength(6);

    const largeRepo = createBatchRepository({ betaContent: 'x'.repeat(6000) });
    const largeRoutes = makeRouteFetch(chainRoutes(largeRepo));
    const oversized = await fetchTufVerifiedTargets({
      root: largeRepo.root.text,
      mirrors: largeRepo.mirrors.text,
      expectedRootSha256: largeRepo.root.document_sha256,
      targetPaths: [largeRepo.alphaPath, largeRepo.betaPath],
      maxBytes: 4096,
      now: NOW,
      fetchFn: largeRoutes.fetchFn,
    });
    expect(oversized).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_TOO_LARGE',
      failed_path: largeRepo.betaFilename,
      failed_target_path: largeRepo.betaPath,
      targets: [
        { target_path: largeRepo.alphaPath, valid: true },
        {
          target_path: largeRepo.betaPath,
          valid: false,
          reason: 'TUF_MIRROR_FETCH_TOO_LARGE',
          length: 6000,
          attempts: [],
        },
      ],
    });
    expect(largeRoutes.calls.at(-1)).toBe(
      `https://mirror.example.test/targets/${largeRepo.alphaFilename}`,
    );
  });

  it('returns metadata failure shape, supports zero-byte targets, and maps in-fetch timeout', async () => {
    const repo = createBatchRepository();
    const missingMetadataRoutes = makeRouteFetch({});
    const metadataFailure = await fetchTufVerifiedTargets({
      root: repo.root.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      targetPaths: [repo.alphaPath, repo.betaPath],
      now: NOW,
      fetchFn: missingMetadataRoutes.fetchFn,
    });
    expect(metadataFailure).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      failed_path: 'timestamp.json',
      target_paths: [repo.alphaPath, repo.betaPath],
      targets: [],
      metadata: { valid: false },
    });
    expect(metadataFailure.failed_target_path).toBeUndefined();
    expect(metadataFailure.attempts).toHaveLength(1);
    expect(
      missingMetadataRoutes.calls.every((url) => url.endsWith('/timestamp.json')),
    ).toBe(true);

    const emptyRepo = createBatchRepository({ alphaContent: '' });
    const emptyRoutes = makeRouteFetch(chainRoutes(emptyRepo));
    const zeroByte = await fetchTufVerifiedTargets({
      root: emptyRepo.root.text,
      mirrors: emptyRepo.mirrors.text,
      expectedRootSha256: emptyRepo.root.document_sha256,
      targetPaths: [emptyRepo.alphaPath],
      now: NOW,
      fetchFn: emptyRoutes.fetchFn,
    });
    expect(zeroByte).toMatchObject({
      valid: true,
      targets: [
        {
          target_path: emptyRepo.alphaPath,
          valid: true,
          length: 0,
          target_sha256: sha256Hex(new Uint8Array(0)),
        },
      ],
    });
    expect(zeroByte.targets[0]!.document!.bytes.byteLength).toBe(0);

    const hanging: typeof fetch = () => new Promise(() => {});
    const timeout = await fetchTufVerifiedTargets({
      root: repo.root.text,
      mirrors: repo.mirrors.text,
      expectedRootSha256: repo.root.document_sha256,
      targetPaths: [repo.alphaPath],
      timeoutMs: 20,
      now: NOW,
      fetchFn: hanging,
    });
    expect(timeout).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      failed_path: 'timestamp.json',
      target_paths: [repo.alphaPath],
      targets: [],
      attempts: [{ reason: 'TUF_MIRROR_FETCH_TIMEOUT' }],
    });
  });

  describe('TUF install state helpers', () => {
    const expectInstallStateInvalid = (fn: () => unknown) => {
      let thrown: unknown;
      try {
        fn();
      } catch (error) {
        thrown = error;
      }
      expect(thrown).toBeInstanceOf(TufVerificationError);
      expect(thrown).toMatchObject({ code: 'TUF_INSTALL_STATE_INVALID' });
    };

    const fetchBatch = async (
      repo: ReturnType<typeof createBatchRepository>,
      targetPaths: string[],
      routes = makeRouteFetch(chainRoutes(repo)),
    ) =>
      fetchTufVerifiedTargets({
        root: repo.root.text,
        mirrors: repo.mirrors.text,
        expectedRootSha256: repo.root.document_sha256,
        targetPaths,
        now: NOW,
        fetchFn: routes.fetchFn,
      });

    it('creates, serializes, parses, and merges bounded install inventory', async () => {
      const repo = createBatchRepository();
      const firstResult = await fetchBatch(repo, [repo.betaPath, repo.alphaPath]);
      expect(firstResult.valid).toBe(true);
      const state = createTufInstallState(firstResult);
      expect(state).toEqual({
        state_version: 1,
        repository_id: REPOSITORY_ID,
        targets: {
          [repo.alphaPath]: {
            sha256: repo.alphaSha,
            length: repo.alphaBytes.byteLength,
            targets_role: 'targets',
            targets_version: 1,
            root_sha256: repo.root.document_sha256,
            root_version: 1,
          },
          [repo.betaPath]: {
            sha256: repo.betaSha,
            length: repo.betaBytes.byteLength,
            targets_role: 'skill-targets',
            targets_version: 2,
            root_sha256: repo.root.document_sha256,
            root_version: 1,
          },
        },
      });
      const serialized = serializeTufInstallState(state);
      expect(serialized.endsWith('\n')).toBe(true);
      expect(serialized.indexOf(repo.alphaPath)).toBeLessThan(serialized.indexOf(repo.betaPath));
      expect(parseTufInstallState(serialized)).toEqual(state);
      expect(parseTufInstallState(new TextEncoder().encode(serialized))).toEqual(state);
      expect(serializeTufInstallState(parseTufInstallState(serialized))).toBe(serialized);

      const updatedRepo = createBatchRepository({ alphaContent: '{"target":"alpha-v2"}' });
      const alphaResult = await fetchBatch(updatedRepo, [updatedRepo.alphaPath]);
      expect(alphaResult.valid).toBe(true);
      const merged = createTufInstallState(alphaResult, state);
      expect(Object.keys(merged.targets)).toEqual([
        updatedRepo.alphaPath,
        updatedRepo.betaPath,
      ]);
      expect(merged.targets[updatedRepo.alphaPath]).toMatchObject({
        sha256: updatedRepo.alphaSha,
        length: updatedRepo.alphaBytes.byteLength,
        targets_role: 'targets',
        targets_version: 1,
        root_sha256: updatedRepo.root.document_sha256,
        root_version: 1,
      });
      expect(merged.targets[updatedRepo.alphaPath]!.sha256).not.toBe(repo.alphaSha);
      expect(merged.targets[updatedRepo.betaPath]).toEqual(state.targets[updatedRepo.betaPath]);
      expect(serializeTufInstallState(merged)).toBe(
        serializeTufInstallState(parseTufInstallState(serializeTufInstallState(merged))),
      );
    });

    it('rejects invalid results, merges, and state documents', async () => {
      const repo = createBatchRepository();
      const routes = makeRouteFetch(chainRoutes(repo));
      const result = await fetchBatch(repo, [repo.alphaPath, repo.betaPath], routes);
      expect(result.valid).toBe(true);
      const state = createTufInstallState(result);

      expectInstallStateInvalid(() => createTufInstallState({ ...result, valid: false }));
      expectInstallStateInvalid(() => createTufInstallState({ ...result, targets: [] }));
      expectInstallStateInvalid(() =>
        createTufInstallState({
          ...result,
          targets: [{ ...result.targets[0]!, document: undefined }],
        }),
      );
      const alphaEntry = result.targets[0]!;
      const tampered = Buffer.from(alphaEntry.document!.bytes);
      tampered[0] = tampered[0] === 0x7b ? 0x5b : 0x7b;
      expectInstallStateInvalid(() =>
        createTufInstallState({
          ...result,
          targets: [
            {
              ...alphaEntry,
              document: { ...alphaEntry.document!, bytes: new Uint8Array(tampered) },
            },
            result.targets[1]!,
          ],
        }),
      );
      expectInstallStateInvalid(() =>
        createTufInstallState({
          ...result,
          targets: [alphaEntry, alphaEntry],
        }),
      );
      expectInstallStateInvalid(() =>
        createTufInstallState({
          ...result,
          targets: [
            alphaEntry,
            {
              ...alphaEntry,
              target_path: repo.alphaPath.toUpperCase(),
              document: {
                ...alphaEntry.document!,
                path: `${alphaEntry.target_sha256}.${repo.alphaPath.toUpperCase()}`,
              },
            },
          ],
        }),
      );
      expectInstallStateInvalid(() =>
        createTufInstallState(result, {
          ...state,
          repository_id: 'other-repo',
        }),
      );
      expectInstallStateInvalid(() =>
        createTufInstallState(result, {
          state_version: 1,
          repository_id: REPOSITORY_ID,
          targets: {
            [repo.alphaPath.toUpperCase()]: state.targets[repo.alphaPath]!,
          },
        }),
      );
      const manyEntries = Object.fromEntries(
        Array.from({ length: 256 }, (_, index) => [
          `target-${index}.json`,
          state.targets[repo.alphaPath]!,
        ]),
      );
      const fullState = parseTufInstallState(
        JSON.stringify({
          state_version: 1,
          repository_id: REPOSITORY_ID,
          targets: manyEntries,
        }),
      );
      expect(Object.keys(fullState.targets)).toHaveLength(256);
      expectInstallStateInvalid(() => createTufInstallState(result, fullState));
      const updatedFullEntries: Record<string, (typeof state.targets)[string]> = {};
      for (let index = 0; index < 255; index += 1) {
        updatedFullEntries[`target-${index}.json`] = state.targets[repo.alphaPath]!;
      }
      updatedFullEntries[repo.alphaPath] = state.targets[repo.alphaPath]!;
      const updatedFullState = parseTufInstallState(
        JSON.stringify({
          state_version: 1,
          repository_id: REPOSITORY_ID,
          targets: updatedFullEntries,
        }),
      );
      expect(Object.keys(updatedFullState.targets)).toHaveLength(256);
      const alphaOnlyResult = await fetchBatch(repo, [repo.alphaPath]);
      expect(alphaOnlyResult.valid).toBe(true);
      const mergedFull = createTufInstallState(alphaOnlyResult, updatedFullState);
      expect(Object.keys(mergedFull.targets)).toHaveLength(256);
      expect(mergedFull.targets[repo.alphaPath]).toEqual(updatedFullState.targets[repo.alphaPath]);
      expectInstallStateInvalid(() =>
        createTufInstallState(
          result,
          Object.create(updatedFullState) as unknown as typeof state,
        ),
      );

      const invalidDocuments: unknown[] = [
        JSON.stringify({ ...state }).replace(
          '"state_version":1',
          '"state_version":1,"state_version":1',
        ),
        '{not-json',
        '[]',
        JSON.stringify({ ...state, extra: true }),
        JSON.stringify({ ...state, state_version: 2 }),
        JSON.stringify({ ...state, repository_id: 'BAD' }),
        JSON.stringify({ ...state, targets: [] }),
        JSON.stringify({
          ...state,
          targets: { [repo.alphaPath]: { ...state.targets[repo.alphaPath], extra: true } },
        }),
        JSON.stringify({
          ...state,
          targets: {
            [repo.alphaPath]: { ...state.targets[repo.alphaPath], sha256: '0'.repeat(63) },
          },
        }),
        JSON.stringify({
          ...state,
          targets: { [repo.alphaPath]: { ...state.targets[repo.alphaPath], length: -1 } },
        }),
        JSON.stringify({
          ...state,
          targets: {
            [repo.alphaPath]: { ...state.targets[repo.alphaPath], targets_role: 'root' },
          },
        }),
        JSON.stringify({
          ...state,
          targets: {
            [repo.alphaPath]: { ...state.targets[repo.alphaPath], targets_version: 0 },
          },
        }),
        JSON.stringify({
          ...state,
          targets: {
            [repo.alphaPath]: { ...state.targets[repo.alphaPath], root_sha256: '0'.repeat(63) },
          },
        }),
        JSON.stringify({
          ...state,
          targets: {
            [repo.alphaPath]: { ...state.targets[repo.alphaPath], root_version: 0 },
          },
        }),
        JSON.stringify({
          ...state,
          targets: { '../escape.json': state.targets[repo.alphaPath] },
        }),
        JSON.stringify({
          ...state,
          targets: {
            [repo.alphaPath]: state.targets[repo.alphaPath],
            [repo.alphaPath.toUpperCase()]: state.targets[repo.alphaPath],
          },
        }),
        JSON.stringify({
          state_version: 1,
          repository_id: REPOSITORY_ID,
          targets: Object.fromEntries(
            Array.from({ length: 257 }, (_, index) => [
              `target-${index}.json`,
              state.targets[repo.alphaPath],
            ]),
          ),
        }),
        'x'.repeat(1024 * 1024 + 1),
      ];
      for (const document of invalidDocuments) {
        expectInstallStateInvalid(() => parseTufInstallState(document as string));
      }
      expectInstallStateInvalid(() => parseTufInstallState(new Uint8Array([0xff, 0xfe])));
      expectInstallStateInvalid(() => parseTufInstallState(123 as unknown as string));
      expectInstallStateInvalid(() =>
        serializeTufInstallState({ ...state, state_version: 2 } as unknown as typeof state),
      );
    });

    it('verifies supplied installed target bytes against install inventory', async () => {
      const repo = createBatchRepository();
      const result = await fetchBatch(repo, [repo.alphaPath, repo.betaPath]);
      const state = createTufInstallState(result);
      const verified = verifyTufInstallState(state, {
        [repo.alphaPath]: repo.alphaContent,
        [repo.betaPath]: new Uint8Array(repo.betaBytes),
      });
      expect(verified).toMatchObject({
        valid: true,
        reason: 'verified',
        repository_id: REPOSITORY_ID,
        checked: 2,
        verified: 2,
        failed: 0,
        missing: 0,
      });
      expect(verified.targets).toEqual([
        {
          target_path: repo.alphaPath,
          valid: true,
          status: 'verified',
          reason: 'verified',
          expected_sha256: repo.alphaSha,
          expected_length: repo.alphaBytes.byteLength,
          actual_sha256: repo.alphaSha,
          actual_length: repo.alphaBytes.byteLength,
          targets_role: 'targets',
          targets_version: 1,
          root_sha256: repo.root.document_sha256,
          root_version: 1,
        },
        {
          target_path: repo.betaPath,
          valid: true,
          status: 'verified',
          reason: 'verified',
          expected_sha256: repo.betaSha,
          expected_length: repo.betaBytes.byteLength,
          actual_sha256: repo.betaSha,
          actual_length: repo.betaBytes.byteLength,
          targets_role: 'skill-targets',
          targets_version: 2,
          root_sha256: repo.root.document_sha256,
          root_version: 1,
        },
      ]);

      const missing = verifyTufInstallState(state, {
        [repo.alphaPath]: repo.alphaContent,
      });
      expect(missing).toMatchObject({
        valid: false,
        reason: 'TUF_INSTALLED_TARGET_MISSING',
        checked: 2,
        verified: 1,
        failed: 1,
        missing: 1,
      });
      expect(missing.targets[1]).toMatchObject({
        target_path: repo.betaPath,
        valid: false,
        status: 'missing',
        reason: 'TUF_INSTALLED_TARGET_MISSING',
      });

      const short = verifyTufInstallState(state, {
        [repo.alphaPath]: 'x',
        [repo.betaPath]: repo.betaBytes,
      });
      expect(short).toMatchObject({
        valid: false,
        reason: 'TUF_INSTALLED_TARGET_LENGTH_MISMATCH',
        checked: 2,
        verified: 1,
        failed: 1,
        missing: 0,
      });
      expect(short.targets[0]).toMatchObject({
        status: 'length_mismatch',
        reason: 'TUF_INSTALLED_TARGET_LENGTH_MISMATCH',
        actual_length: 1,
        expected_length: repo.alphaBytes.byteLength,
      });

      const tampered = repo.alphaContent.replace('alpha', 'alphA');
      expect(Buffer.byteLength(tampered, 'utf8')).toBe(repo.alphaBytes.byteLength);
      const digest = verifyTufInstallState(state, {
        [repo.alphaPath]: tampered,
        [repo.betaPath]: repo.betaBytes,
      });
      expect(digest).toMatchObject({
        valid: false,
        reason: 'TUF_INSTALLED_TARGET_DIGEST_MISMATCH',
        verified: 1,
        failed: 1,
      });
      expect(digest.targets[0]).toMatchObject({
        status: 'digest_mismatch',
        reason: 'TUF_INSTALLED_TARGET_DIGEST_MISMATCH',
        actual_length: repo.alphaBytes.byteLength,
      });
      expect(digest.targets[0]!.actual_sha256).not.toBe(repo.alphaSha);

      const invalidValue = verifyTufInstallState(state, {
        [repo.alphaPath]: 123 as unknown as string,
        [repo.betaPath]: repo.betaBytes,
      });
      expect(invalidValue).toMatchObject({
        valid: false,
        reason: 'TUF_INSTALLED_TARGET_INVALID',
        checked: 2,
        verified: 1,
        failed: 1,
      });
      expect(invalidValue.targets[0]).toMatchObject({
        status: 'invalid',
        reason: 'TUF_INSTALLED_TARGET_INVALID',
      });

      const invalidFiles = verifyTufInstallState(
        state,
        [] as unknown as Record<string, Uint8Array | string>,
      );
      expect(invalidFiles).toMatchObject({
        valid: false,
        reason: 'TUF_INSTALLED_TARGET_INVALID',
        checked: 0,
        verified: 0,
        failed: 0,
        missing: 0,
        targets: [],
      });

      const extraIgnored = verifyTufInstallState(state, {
        [repo.alphaPath]: repo.alphaContent,
        [repo.betaPath]: repo.betaBytes,
        'unrecorded.json': 'ignored',
      });
      expect(extraIgnored).toMatchObject({
        valid: true,
        reason: 'verified',
        checked: 2,
        verified: 2,
      });

      expectInstallStateInvalid(() =>
        verifyTufInstallState(
          { ...state, state_version: 2 } as unknown as typeof state,
          {},
        ),
      );
    });

    it('orders numeric-only target paths consistently for verdicts and reasons', () => {
      const entry = {
        sha256: sha256Hex(Buffer.from('ten', 'utf8')),
        length: 3,
        targets_role: 'targets',
        targets_version: 1,
        root_sha256: 'a'.repeat(64),
        root_version: 1,
      };
      const state = parseTufInstallState(
        JSON.stringify({
          state_version: 1,
          repository_id: REPOSITORY_ID,
          targets: { '10': entry, '2': entry },
        }),
      );
      const result = verifyTufInstallState(state, {
        '10': 'xx',
        '2': 123 as unknown as string,
      });
      expect(result).toMatchObject({
        valid: false,
        reason: 'TUF_INSTALLED_TARGET_LENGTH_MISMATCH',
        checked: 2,
        verified: 0,
        failed: 2,
        missing: 0,
      });
      expect(result.targets.map((verdict) => verdict.target_path)).toEqual(['10', '2']);
      expect(result.targets.map((verdict) => verdict.status)).toEqual([
        'length_mismatch',
        'invalid',
      ]);
    });

    it('prunes selected install state entries without mutating the input', () => {
      const alphaPath = 'alpha.json';
      const betaPath = 'beta.json';
      const alpha = {
        sha256: sha256Hex(Buffer.from('alpha', 'utf8')),
        length: 5,
        targets_role: 'targets',
        targets_version: 1,
        root_sha256: 'a'.repeat(64),
        root_version: 1,
      };
      const beta = {
        sha256: sha256Hex(Buffer.from('beta', 'utf8')),
        length: 4,
        targets_role: 'skill-targets',
        targets_version: 2,
        root_sha256: 'b'.repeat(64),
        root_version: 2,
      };
      const state = parseTufInstallState(
        JSON.stringify({
          state_version: 1,
          repository_id: REPOSITORY_ID,
          targets: { [alphaPath]: alpha, [betaPath]: beta },
        }),
      );
      const before = JSON.stringify(state);

      const single = pruneTufInstallState(state, [betaPath]);
      expect(single.state).toEqual({
        state_version: 1,
        repository_id: REPOSITORY_ID,
        targets: { [alphaPath]: alpha },
      });
      expect(single.removed).toEqual([
        { target_path: betaPath, ...beta },
      ]);
      expect(single.remaining_target_paths).toEqual([alphaPath]);
      expect(JSON.stringify(state)).toBe(before);

      const all = pruneTufInstallState(state, [betaPath, alphaPath]);
      expect(all.state.targets).toEqual({});
      expect(all.removed.map((entry) => entry.target_path)).toEqual([
        alphaPath,
        betaPath,
      ]);
      expect(all.remaining_target_paths).toEqual([]);
      expect(parseTufInstallState(serializeTufInstallState(all.state))).toEqual(
        all.state,
      );
    });

    it('rejects invalid prune selections and states with stable error codes', () => {
      const alphaPath = 'alpha.json';
      const alpha = {
        sha256: sha256Hex(Buffer.from('alpha', 'utf8')),
        length: 5,
        targets_role: 'targets',
        targets_version: 1,
        root_sha256: 'a'.repeat(64),
        root_version: 1,
      };
      const state = parseTufInstallState(
        JSON.stringify({
          state_version: 1,
          repository_id: REPOSITORY_ID,
          targets: { [alphaPath]: alpha },
        }),
      );
      const expectPruneInvalid = (fn: () => unknown) => {
        let thrown: unknown;
        try {
          fn();
        } catch (error) {
          thrown = error;
        }
        expect(thrown).toBeInstanceOf(TufVerificationError);
        expect(thrown).toMatchObject({ code: 'TUF_INSTALL_PRUNE_INVALID' });
      };
      expectPruneInvalid(() => pruneTufInstallState(state, []));
      expectPruneInvalid(() =>
        pruneTufInstallState(
          state,
          Array.from({ length: 33 }, () => alphaPath),
        ),
      );
      expectPruneInvalid(() => pruneTufInstallState(state, ['unknown.json']));
      expectPruneInvalid(() => pruneTufInstallState(state, ['../alpha.json']));
      expectPruneInvalid(() =>
        pruneTufInstallState(state, [alphaPath, alphaPath]),
      );
      expectPruneInvalid(() =>
        pruneTufInstallState(state, [alphaPath, 'ALPHA.JSON']),
      );
      expectPruneInvalid(() =>
        pruneTufInstallState(state, [123 as unknown as string]),
      );
      expectPruneInvalid(() =>
        pruneTufInstallState(
          state,
          'alpha.json' as unknown as string[],
        ),
      );
      const emptyState = parseTufInstallState(
        JSON.stringify({
          state_version: 1,
          repository_id: REPOSITORY_ID,
          targets: {},
        }),
      );
      expectPruneInvalid(() => pruneTufInstallState(emptyState, [alphaPath]));
      expectInstallStateInvalid(() =>
        pruneTufInstallState({ ...state, state_version: 2 } as unknown as typeof state, [
          alphaPath,
        ]),
      );
    });

    it('prunes numeric-only target paths in lexicographic order', () => {
      const entry = {
        sha256: sha256Hex(Buffer.from('ten', 'utf8')),
        length: 3,
        targets_role: 'targets',
        targets_version: 1,
        root_sha256: 'a'.repeat(64),
        root_version: 1,
      };
      const state = parseTufInstallState(
        JSON.stringify({
          state_version: 1,
          repository_id: REPOSITORY_ID,
          targets: { '10': entry, '2': entry },
        }),
      );
      const one = pruneTufInstallState(state, ['2']);
      expect(one.removed.map((removed) => removed.target_path)).toEqual(['2']);
      expect(one.remaining_target_paths).toEqual(['10']);
      expect(Object.keys(one.state.targets)).toEqual(['10']);
      const all = pruneTufInstallState(state, ['2', '10']);
      expect(all.removed.map((removed) => removed.target_path)).toEqual(['10', '2']);
      expect(all.remaining_target_paths).toEqual([]);
    });
  });
});

describe('refreshTufClient', () => {
  const base = 'https://mirror.example.test/meta/';

  const createRefreshRepository = (input: { consistentSnapshot?: boolean } = {}) => {
    const consistent = input.consistentSnapshot ?? false;
    const rootKey1 = generateKey('ed25519');
    const rootKey2 = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const mirrorsKey = generateKey('ed25519');
    const snapshotKey = generateKey('ed25519');
    const timestampKey = generateKey('ecdsa');
    const root1 = createRootDocument({
      ...(consistent ? { consistent_snapshot: true } : {}),
      rootKeys: [rootKey1],
      targetsKeys: [targetsKey],
      ...(consistent ? { snapshotKeys: [snapshotKey], timestampKeys: [timestampKey] } : {}),
      mirrorsKeys: [mirrorsKey],
    });
    const root2 = createRootDocument({
      version: 2,
      expires: ROTATED_ROOT_EXPIRES,
      ...(consistent ? { consistent_snapshot: true } : {}),
      rootKeys: [rootKey2],
      targetsKeys: [targetsKey],
      ...(consistent ? { snapshotKeys: [snapshotKey], timestampKeys: [timestampKey] } : {}),
      mirrorsKeys: [mirrorsKey],
      signers: [rootKey1, rootKey2],
    });
    const mirrorEntry = makeMirrorEntry({
      urlbase: 'https://mirror.example.test',
      metapath: 'meta/',
      targetspath: 'targets/',
      metacontent: ['*.json'],
      targetscontent: ['*.json'],
    });
    const targets1 = createTargetsDocument({ root: root1, targetsKeys: [targetsKey] });
    const targets2 = createTargetsDocument({
      root: root2,
      targetsKeys: [targetsKey],
      version: 2,
    });
    const mirrors1 = createMirrorsDocument({
      root: root1,
      mirrorsKeys: [mirrorsKey],
      mirrors: [mirrorEntry],
    });
    const mirrors2 = createMirrorsDocument({
      root: root2,
      mirrorsKeys: [mirrorsKey],
      version: 2,
      mirrors: [mirrorEntry],
    });
    const snapshot1 = consistent
      ? createSnapshotDocument({ root: root1, targets: targets1, snapshotKeys: [snapshotKey] })
      : undefined;
    const snapshot2 = consistent
      ? createSnapshotDocument({
          root: root2,
          targets: targets2,
          snapshotKeys: [snapshotKey],
          version: 2,
        })
      : undefined;
    const timestamp1 =
      consistent && snapshot1 !== undefined
        ? createTimestampDocument({
            root: root1,
            snapshot: snapshot1,
            timestampKeys: [timestampKey],
          })
        : undefined;
    const timestamp2 =
      consistent && snapshot2 !== undefined
        ? createTimestampDocument({
            root: root2,
            snapshot: snapshot2,
            timestampKeys: [timestampKey],
            version: 2,
          })
        : undefined;
    return {
      consistent,
      rootKey1,
      rootKey2,
      targetsKey,
      mirrorsKey,
      snapshotKey,
      timestampKey,
      root1,
      root2,
      targets1,
      targets2,
      mirrors1,
      mirrors2,
      snapshot1,
      snapshot2,
      timestamp1,
      timestamp2,
    };
  };

  const makeRouteFetch = (routes: Record<string, string>) => {
    const calls: string[] = [];
    const fetchFn: typeof fetch = async (input) => {
      const url =
        input instanceof URL
          ? input.toString()
          : typeof input === 'string'
            ? input
            : input.url;
      calls.push(url);
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    return { calls, fetchFn };
  };

  const initialStateFor = async (
    repo: ReturnType<typeof createRefreshRepository>,
  ): Promise<TufClientState> => {
    const routes = repo.consistent
      ? {
          [`${base}timestamp.json`]: repo.timestamp1!.text,
          [`${base}1.snapshot.json`]: repo.snapshot1!.text,
          [`${base}1.targets.json`]: repo.targets1.text,
        }
      : { [`${base}targets.json`]: repo.targets1.text };
    const route = makeRouteFetch(routes);
    const initial = await fetchTufVerifiedMetadata({
      root: repo.root1.text,
      mirrors: repo.mirrors1.text,
      expectedRootSha256: repo.root1.document_sha256,
      now: NOW,
      fetchFn: route.fetchFn,
    });
    expect(initial.valid).toBe(true);
    return createTufClientState(initial);
  };

  const createMultiRootRepository = () => {
    const rootKey1 = generateKey('ed25519');
    const rootKey2 = generateKey('ed25519');
    const rootKey3 = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const mirrorsKey = generateKey('ed25519');
    const snapshotKey = generateKey('ed25519');
    const timestampKey = generateKey('ecdsa');
    const common = {
      consistent_snapshot: true,
      targetsKeys: [targetsKey],
      snapshotKeys: [snapshotKey],
      timestampKeys: [timestampKey],
      mirrorsKeys: [mirrorsKey],
    };
    const root1 = createRootDocument({ ...common, rootKeys: [rootKey1] });
    const root2 = createRootDocument({
      ...common,
      version: 2,
      expires: ROTATED_ROOT_EXPIRES,
      rootKeys: [rootKey2],
      signers: [rootKey1, rootKey2],
    });
    const root3 = createRootDocument({
      ...common,
      version: 3,
      expires: '2037-01-02T03:04:05Z',
      rootKeys: [rootKey3],
      signers: [rootKey2, rootKey3],
    });
    const mirrorEntry = makeMirrorEntry({
      urlbase: 'https://mirror.example.test',
      metapath: 'meta/',
      targetspath: 'targets/',
      metacontent: ['*.json'],
      targetscontent: ['*.json'],
    });
    const mirrors1 = createMirrorsDocument({
      root: root1,
      mirrorsKeys: [mirrorsKey],
      mirrors: [mirrorEntry],
    });
    const mirrors2 = createMirrorsDocument({
      root: root2,
      mirrorsKeys: [mirrorsKey],
      version: 2,
      mirrors: [mirrorEntry],
    });
    const mirrors3 = createMirrorsDocument({
      root: root3,
      mirrorsKeys: [mirrorsKey],
      version: 3,
      mirrors: [mirrorEntry],
    });
    const targets3 = createTargetsDocument({
      root: root3,
      targetsKeys: [targetsKey],
      version: 3,
    });
    const snapshot3 = createSnapshotDocument({
      root: root3,
      targets: targets3,
      snapshotKeys: [snapshotKey],
      version: 3,
    });
    const timestamp3 = createTimestampDocument({
      root: root3,
      snapshot: snapshot3,
      timestampKeys: [timestampKey],
      version: 3,
    });
    return {
      root1,
      root2,
      root3,
      mirrors1,
      mirrors2,
      mirrors3,
      targets3,
      snapshot3,
      timestamp3,
    };
  };

  it('rotates a legacy root, fetches reissued mirrors, syncs metadata, and returns new state', async () => {
    const repo = createRefreshRepository();
    const oldState = await initialStateFor(repo);
    const routes = makeRouteFetch({
      [`${base}root.json`]: repo.root2.text,
      [`${base}mirrors.json`]: repo.mirrors2.text,
      [`${base}targets.json`]: repo.targets2.text,
    });
    const result = await refreshTufClient({
      root: repo.root1.text,
      mirrors: repo.mirrors1.text,
      expectedRootSha256: repo.root1.document_sha256,
      previousState: oldState,
      now: NOW,
      fetchFn: routes.fetchFn,
    });
    expect(result).toMatchObject({
      valid: true,
      reason: 'refreshed',
      repository_id: REPOSITORY_ID,
      consistent_snapshot: false,
      previous_root_sha256: repo.root1.document_sha256,
      previous_root_version: 1,
      root_sha256: repo.root2.document_sha256,
      root_version: 2,
      root_updated: true,
      root_update: {
        valid: true,
        reason: 'updated',
        updated: true,
        updates: [{ version: 2 }],
      },
      mirrors_verification: { valid: true, version: 2 },
      mirrors: {
        version: 2,
        sha256: repo.mirrors2.document_sha256,
        length: Buffer.byteLength(repo.mirrors2.text, 'utf8'),
      },
      metadata: { valid: true, reason: 'synced' },
      state: {
        state_version: 1,
        repository_id: REPOSITORY_ID,
        root_sha256: repo.root2.document_sha256,
        root_version: 2,
        consistent_snapshot: false,
        targets: { version: 2, sha256: repo.targets2.document_sha256 },
      },
    });
    expect(result.state!.targets.text).toBe(repo.targets2.text);
    expect(result.attempts).toHaveLength(3);
    expect(routes.calls).toEqual([
      `${base}root.json`,
      `${base}mirrors.json`,
      `${base}targets.json`,
    ]);
  });

  it('rotates a consistent-snapshot root and fetches versioned reissued mirrors/metadata', async () => {
    const repo = createRefreshRepository({ consistentSnapshot: true });
    const oldState = await initialStateFor(repo);
    const routes = makeRouteFetch({
      [`${base}2.root.json`]: repo.root2.text,
      [`${base}2.mirrors.json`]: repo.mirrors2.text,
      [`${base}timestamp.json`]: repo.timestamp2!.text,
      [`${base}2.snapshot.json`]: repo.snapshot2!.text,
      [`${base}2.targets.json`]: repo.targets2.text,
    });
    const result = await refreshTufClient({
      root: repo.root1.text,
      mirrors: repo.mirrors1.text,
      expectedRootSha256: repo.root1.document_sha256,
      previousState: oldState,
      now: NOW,
      fetchFn: routes.fetchFn,
    });
    expect(result).toMatchObject({
      valid: true,
      reason: 'refreshed',
      root_updated: true,
      root_version: 2,
      root_sha256: repo.root2.document_sha256,
      consistent_snapshot: true,
      mirrors_verification: { valid: true, version: 2 },
      metadata: {
        valid: true,
        reason: 'synced',
        timestamp: { path: 'timestamp.json' },
        snapshot: { path: '2.snapshot.json' },
        targets: { path: '2.targets.json' },
      },
      state: {
        root_sha256: repo.root2.document_sha256,
        root_version: 2,
        consistent_snapshot: true,
        timestamp: { version: 2 },
        snapshot: { version: 2 },
        targets: { version: 2 },
      },
    });
    expect(result.attempts).toHaveLength(6);
    expect(routes.calls).toEqual([
      `${base}2.root.json`,
      `${base}3.root.json`,
      `${base}2.mirrors.json`,
      `${base}timestamp.json`,
      `${base}2.snapshot.json`,
      `${base}2.targets.json`,
    ]);
  });

  it('reuses mirrors when up-to-date and uses explicit updated mirrors without fetching them', async () => {
    const repo = createRefreshRepository();
    const oldState = await initialStateFor(repo);
    const upToDateRoutes = makeRouteFetch({
      [`${base}root.json`]: repo.root1.text,
      [`${base}targets.json`]: repo.targets1.text,
    });
    const upToDate = await refreshTufClient({
      root: repo.root1.text,
      mirrors: repo.mirrors1.text,
      expectedRootSha256: repo.root1.document_sha256,
      now: NOW,
      fetchFn: upToDateRoutes.fetchFn,
    });
    expect(upToDate).toMatchObject({
      valid: true,
      reason: 'refreshed',
      root_updated: false,
      root_version: 1,
      root_sha256: repo.root1.document_sha256,
      mirrors_verification: { valid: true, version: 1 },
      mirrors: { version: 1, sha256: repo.mirrors1.document_sha256 },
      metadata: { valid: true },
      state: {
        root_sha256: repo.root1.document_sha256,
        root_version: 1,
        targets: { version: 1 },
      },
    });
    expect(upToDate.attempts).toHaveLength(2);
    expect(upToDateRoutes.calls).toEqual([`${base}root.json`, `${base}targets.json`]);

    const explicitRoutes = makeRouteFetch({
      [`${base}root.json`]: repo.root2.text,
      [`${base}targets.json`]: repo.targets2.text,
    });
    const explicit = await refreshTufClient({
      root: repo.root1.text,
      mirrors: repo.mirrors1.text,
      updatedMirrors: repo.mirrors2.text,
      expectedRootSha256: repo.root1.document_sha256,
      previousState: oldState,
      now: NOW,
      fetchFn: explicitRoutes.fetchFn,
    });
    expect(explicit).toMatchObject({
      valid: true,
      reason: 'refreshed',
      root_updated: true,
      mirrors_verification: { valid: true, version: 2 },
      state: { root_version: 2, targets: { version: 2 } },
    });
    expect(explicit.attempts).toHaveLength(2);
    expect(explicitRoutes.calls).toEqual([`${base}root.json`, `${base}targets.json`]);
  });

  it('fails closed for missing/invalid mirrors, metadata failures, and invalid input state', async () => {
    const repo = createRefreshRepository();
    const oldState = await initialStateFor(repo);

    const missingMirrorsRoutes = makeRouteFetch({
      [`${base}root.json`]: repo.root2.text,
    });
    const missingMirrors = await refreshTufClient({
      root: repo.root1.text,
      mirrors: repo.mirrors1.text,
      expectedRootSha256: repo.root1.document_sha256,
      now: NOW,
      fetchFn: missingMirrorsRoutes.fetchFn,
    });
    expect(missingMirrors).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      failed_path: 'mirrors.json',
      root_updated: true,
      root_update: { valid: true, updated: true },
    });
    expect(missingMirrors.state).toBeUndefined();
    expect(missingMirrors.metadata).toBeUndefined();
    expect(missingMirrors.mirrors_verification).toBeUndefined();
    expect(missingMirrors.attempts).toHaveLength(2);
    expect(missingMirrors.attempts[1]).toMatchObject({
      reason: 'TUF_MIRROR_FETCH_HTTP_STATUS',
      http_status: 404,
    });

    const invalidUpdatedRoutes = makeRouteFetch({ [`${base}root.json`]: repo.root2.text });
    const invalidUpdated = await refreshTufClient({
      root: repo.root1.text,
      mirrors: repo.mirrors1.text,
      updatedMirrors: repo.mirrors1.text,
      expectedRootSha256: repo.root1.document_sha256,
      now: NOW,
      fetchFn: invalidUpdatedRoutes.fetchFn,
    });
    expect(invalidUpdated).toMatchObject({
      valid: false,
      root_updated: true,
      root_update: { valid: true, updated: true },
      mirrors_verification: { valid: false },
    });
    expect(invalidUpdated.state).toBeUndefined();
    expect(invalidUpdated.metadata).toBeUndefined();
    expect(invalidUpdated.reason).toMatch(/^TUF_MIRRORS_/);
    expect(invalidUpdated.attempts).toHaveLength(1);
    expect(invalidUpdatedRoutes.calls).toEqual([`${base}root.json`]);

    const metadataFailureRoutes = makeRouteFetch({
      [`${base}root.json`]: repo.root2.text,
      [`${base}targets.json`]: 'not-json',
    });
    const metadataFailure = await refreshTufClient({
      root: repo.root1.text,
      mirrors: repo.mirrors1.text,
      updatedMirrors: repo.mirrors2.text,
      expectedRootSha256: repo.root1.document_sha256,
      now: NOW,
      fetchFn: metadataFailureRoutes.fetchFn,
    });
    expect(metadataFailure).toMatchObject({
      valid: false,
      root_updated: true,
      metadata: { valid: false },
    });
    expect(metadataFailure.state).toBeUndefined();
    expect(metadataFailure.reason).toBeTruthy();
    expect(metadataFailure.attempts).toHaveLength(2);

    const conflictRoutes = makeRouteFetch({});
    const conflict = await refreshTufClient({
      root: repo.root1.text,
      mirrors: repo.mirrors1.text,
      expectedRootSha256: repo.root1.document_sha256,
      previousState: oldState,
      previousTargets: repo.targets1.text,
      now: NOW,
      fetchFn: conflictRoutes.fetchFn,
    });
    expect(conflict).toMatchObject({
      valid: false,
      reason: 'TUF_CLIENT_REFRESH_INVALID',
      attempts: [],
    });
    const stateMismatch = await refreshTufClient({
      root: repo.root2.text,
      mirrors: repo.mirrors2.text,
      expectedRootSha256: repo.root2.document_sha256,
      previousState: oldState,
      now: NOW,
      fetchFn: conflictRoutes.fetchFn,
    });
    expect(stateMismatch).toMatchObject({
      valid: false,
      reason: 'TUF_CLIENT_STATE_INVALID',
      attempts: [],
    });
    const invalidTimeout = await refreshTufClient({
      root: repo.root1.text,
      mirrors: repo.mirrors1.text,
      expectedRootSha256: repo.root1.document_sha256,
      timeoutMs: 0,
      now: NOW,
      fetchFn: conflictRoutes.fetchFn,
    });
    expect(invalidTimeout).toMatchObject({
      valid: false,
      reason: 'TUF_ROOT_UPDATE_INVALID',
      root_update: { valid: false, reason: 'TUF_ROOT_UPDATE_INVALID' },
      attempts: [],
    });
    expect(conflictRoutes.calls).toEqual([]);
  });

  it('traverses consistent-snapshot multi-root chains through per-root reissued mirrors', async () => {
    const repo = createMultiRootRepository();
    const routes = makeRouteFetch({
      [`${base}2.root.json`]: repo.root2.text,
      [`${base}3.root.json`]: repo.root3.text,
      [`${base}2.mirrors.json`]: repo.mirrors2.text,
      [`${base}3.mirrors.json`]: repo.mirrors3.text,
      [`${base}timestamp.json`]: repo.timestamp3.text,
      [`${base}3.snapshot.json`]: repo.snapshot3.text,
      [`${base}3.targets.json`]: repo.targets3.text,
    });
    const auto = await refreshTufClient({
      root: repo.root1.text,
      mirrors: repo.mirrors1.text,
      expectedRootSha256: repo.root1.document_sha256,
      now: NOW,
      fetchFn: routes.fetchFn,
    });
    expect(auto).toMatchObject({
      valid: true,
      reason: 'refreshed',
      root_updated: true,
      root_version: 3,
      root_sha256: repo.root3.document_sha256,
      consistent_snapshot: true,
      root_update: {
        valid: true,
        updated: true,
        updates: [
          { version: 2, consistent_snapshot: true },
          { version: 3, consistent_snapshot: true },
        ],
      },
      mirrors_verification: { valid: true, version: 3 },
      mirrors: {
        version: 3,
        sha256: repo.mirrors3.document_sha256,
        length: Buffer.byteLength(repo.mirrors3.text, 'utf8'),
      },
      metadata: {
        valid: true,
        reason: 'synced',
        timestamp: { path: 'timestamp.json' },
        snapshot: { path: '3.snapshot.json' },
        targets: { path: '3.targets.json' },
      },
      state: {
        root_sha256: repo.root3.document_sha256,
        root_version: 3,
        consistent_snapshot: true,
        timestamp: { version: 3 },
        snapshot: { version: 3 },
        targets: { version: 3 },
      },
    });
    expect(auto.attempts).toHaveLength(8);
    expect(routes.calls).toEqual([
      `${base}2.root.json`,
      `${base}3.root.json`,
      `${base}4.root.json`,
      `${base}2.mirrors.json`,
      `${base}3.mirrors.json`,
      `${base}timestamp.json`,
      `${base}3.snapshot.json`,
      `${base}3.targets.json`,
    ]);

    const suppliedRoutes = makeRouteFetch({
      [`${base}2.root.json`]: repo.root2.text,
      [`${base}3.root.json`]: repo.root3.text,
      [`${base}2.mirrors.json`]: repo.mirrors2.text,
      [`${base}timestamp.json`]: repo.timestamp3.text,
      [`${base}3.snapshot.json`]: repo.snapshot3.text,
      [`${base}3.targets.json`]: repo.targets3.text,
    });
    const supplied = await refreshTufClient({
      root: repo.root1.text,
      mirrors: repo.mirrors1.text,
      updatedMirrors: repo.mirrors3.text,
      expectedRootSha256: repo.root1.document_sha256,
      now: NOW,
      fetchFn: suppliedRoutes.fetchFn,
    });
    expect(supplied).toMatchObject({
      valid: true,
      reason: 'refreshed',
      root_updated: true,
      root_version: 3,
      mirrors_verification: { valid: true, version: 3 },
      state: { root_version: 3, targets: { version: 3 } },
    });
    expect(supplied.attempts).toHaveLength(7);
    expect(suppliedRoutes.calls).toEqual([
      `${base}2.root.json`,
      `${base}3.root.json`,
      `${base}4.root.json`,
      `${base}2.mirrors.json`,
      `${base}timestamp.json`,
      `${base}3.snapshot.json`,
      `${base}3.targets.json`,
    ]);
  });

  it('fails closed when intermediate multi-root reissued mirrors are missing or invalid', async () => {
    const repo = createMultiRootRepository();
    const missingRoutes = makeRouteFetch({
      [`${base}2.root.json`]: repo.root2.text,
      [`${base}3.root.json`]: repo.root3.text,
      [`${base}2.mirrors.json`]: repo.mirrors2.text,
    });
    const missing = await refreshTufClient({
      root: repo.root1.text,
      mirrors: repo.mirrors1.text,
      expectedRootSha256: repo.root1.document_sha256,
      now: NOW,
      fetchFn: missingRoutes.fetchFn,
    });
    expect(missing).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      failed_path: '3.mirrors.json',
      root_updated: true,
      root_version: 3,
      root_sha256: repo.root3.document_sha256,
      root_update: { valid: true, updated: true },
    });
    expect(missing.mirrors_verification).toBeUndefined();
    expect(missing.metadata).toBeUndefined();
    expect(missing.state).toBeUndefined();
    expect(missing.attempts).toHaveLength(5);
    expect(missingRoutes.calls).toEqual([
      `${base}2.root.json`,
      `${base}3.root.json`,
      `${base}4.root.json`,
      `${base}2.mirrors.json`,
      `${base}3.mirrors.json`,
    ]);

    const missingIntermediateSupplied = makeRouteFetch({
      [`${base}2.root.json`]: repo.root2.text,
      [`${base}3.root.json`]: repo.root3.text,
    });
    const suppliedMissing = await refreshTufClient({
      root: repo.root1.text,
      mirrors: repo.mirrors1.text,
      updatedMirrors: repo.mirrors3.text,
      expectedRootSha256: repo.root1.document_sha256,
      now: NOW,
      fetchFn: missingIntermediateSupplied.fetchFn,
    });
    expect(suppliedMissing).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      failed_path: '2.mirrors.json',
      root_updated: true,
      root_version: 3,
    });
    expect(suppliedMissing.state).toBeUndefined();
    expect(suppliedMissing.attempts).toHaveLength(4);
    expect(missingIntermediateSupplied.calls).toEqual([
      `${base}2.root.json`,
      `${base}3.root.json`,
      `${base}4.root.json`,
      `${base}2.mirrors.json`,
    ]);

    const invalidIntermediateRoutes = makeRouteFetch({
      [`${base}2.root.json`]: repo.root2.text,
      [`${base}3.root.json`]: repo.root3.text,
      [`${base}2.mirrors.json`]: repo.mirrors3.text,
    });
    const invalidIntermediate = await refreshTufClient({
      root: repo.root1.text,
      mirrors: repo.mirrors1.text,
      expectedRootSha256: repo.root1.document_sha256,
      now: NOW,
      fetchFn: invalidIntermediateRoutes.fetchFn,
    });
    expect(invalidIntermediate).toMatchObject({
      valid: false,
      reason: 'TUF_MIRRORS_ROOT_MISMATCH',
      root_updated: true,
      root_version: 3,
      mirrors_verification: { valid: false },
    });
    expect(invalidIntermediate.metadata).toBeUndefined();
    expect(invalidIntermediate.state).toBeUndefined();
    expect(invalidIntermediate.attempts).toHaveLength(4);
    expect(invalidIntermediateRoutes.calls).toEqual([
      `${base}2.root.json`,
      `${base}3.root.json`,
      `${base}4.root.json`,
      `${base}2.mirrors.json`,
    ]);
  });

});

describe('PQC-required TUF verification', () => {
  const createPqcChain = (input: Partial<{
    root: KeyAlgorithm;
    targets: KeyAlgorithm;
    snapshot: KeyAlgorithm;
    timestamp: KeyAlgorithm;
  }> = {}) => {
    const rootKey = generateKey(input.root ?? 'ml-dsa-65');
    const targetsKey = generateKey(input.targets ?? 'ml-dsa-65');
    const snapshotKey = generateKey(input.snapshot ?? 'ml-dsa-65');
    const timestampKey = generateKey(input.timestamp ?? 'ml-dsa-65');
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
    return { root, targets, snapshot, timestamp };
  };

  const createPqcDelegatedChain = (delegatedAlgorithm: KeyAlgorithm) => {
    const rootKey = generateKey('ml-dsa-65');
    const targetsKey = generateKey('ml-dsa-65');
    const snapshotKey = generateKey('ml-dsa-65');
    const timestampKey = generateKey('ml-dsa-65');
    const delegatedKey = generateKey(delegatedAlgorithm);
    const delegatedKeyId = keyId(delegatedKey.key);
    const root = createRootDocument({
      rootKeys: [rootKey],
      targetsKeys: [targetsKey],
      snapshotKeys: [snapshotKey],
      timestampKeys: [timestampKey],
      consistent_snapshot: true,
    });
    const delegations = {
      keys: { [delegatedKeyId]: delegatedKey.key },
      roles: [{
        name: 'skill-targets',
        keyids: [delegatedKeyId],
        threshold: 1,
        terminating: false,
        paths: ['skill-*.json'],
      }],
    };
    const targets = createTargetsDocument({
      root,
      targetsKeys: [targetsKey],
      targets: {},
      delegations,
    });
    const delegated = createTargetsDocument({
      root,
      targetsKeys: [delegatedKey],
      targets: { 'skill-publication.json': makeTarget() },
      role_name: 'skill-targets',
    });
    const snapshot = createSnapshotDocument({
      root,
      targets,
      snapshotKeys: [snapshotKey],
      delegated: { 'skill-targets': delegated },
    });
    const timestamp = createTimestampDocument({
      root,
      snapshot,
      timestampKeys: [timestampKey],
    });
    return { root, targets, delegated, snapshot, timestamp };
  };

  it('requires PQC by default and supports explicit opt-out', () => {
    const classical = createRepository();
    expect(
      verifyTufRootMetadataRaw({
        root: classical.root.text,
        expectedSha256: classical.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_PQC_THRESHOLD_NOT_MET' });
    const classicalChain = createPqcChain({
      root: 'ed25519',
      targets: 'ed25519',
      snapshot: 'ed25519',
      timestamp: 'ed25519',
    });
    expect(
      verifyTufSnapshotMetadataRaw({
        root: classicalChain.root.text,
        snapshot: classicalChain.snapshot.text,
        expectedRootSha256: classicalChain.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_PQC_THRESHOLD_NOT_MET' });
    expect(
      verifyTufTimestampMetadataRaw({
        root: classicalChain.root.text,
        timestamp: classicalChain.timestamp.text,
        snapshot: classicalChain.snapshot.text,
        expectedRootSha256: classicalChain.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_PQC_THRESHOLD_NOT_MET' });
    expect(
      verifyTufTargetsMetadataRaw({
        root: classicalChain.root.text,
        targets: classicalChain.targets.text,
        snapshot: classicalChain.snapshot.text,
        timestamp: classicalChain.timestamp.text,
        expectedRootSha256: classicalChain.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_PQC_THRESHOLD_NOT_MET' });
    expect(
      verifyTufRootMetadataRaw({
        root: classical.root.text,
        expectedSha256: classical.root.document_sha256,
        now: NOW,
        requirePqc: false,
      }),
    ).toMatchObject({ valid: true, reason: 'verified' });
    const pqc = createRepository('ml-dsa-65');
    expect(
      verifyTufRootMetadataRaw({
        root: pqc.root.text,
        expectedSha256: pqc.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: true, reason: 'verified' });
  });

  it('requires PQC for root/targets/snapshot/timestamp/delegated thresholds and root rotation', () => {
    const classical = createRepository();
    expect(
      verifyTufRootMetadataRaw({
        root: classical.root.text,
        expectedSha256: classical.root.document_sha256,
        now: NOW,
        requirePqc: false,
      }),
    ).toMatchObject({ valid: true, reason: 'verified' });
    expect(
      verifyTufRootMetadataRaw({
        root: classical.root.text,
        expectedSha256: classical.root.document_sha256,
        now: NOW,
        requirePqc: true,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_PQC_THRESHOLD_NOT_MET' });
    expect(
      verifyTufRootMetadataRaw({
        root: classical.root.text,
        expectedSha256: classical.root.document_sha256,
        now: NOW,
        requirePqc: 'yes' as never,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_OPTION_INVALID' });

    const pqcRoot = createRepository('ml-dsa-65');
    expect(
      verifyTufRootMetadataRaw({
        root: pqcRoot.root.text,
        expectedSha256: pqcRoot.root.document_sha256,
        now: NOW,
        requirePqc: true,
      }),
    ).toMatchObject({ valid: true, reason: 'verified' });

    const oldKey = generateKey('ml-dsa-65');
    const newKey = generateKey('ml-dsa-65');
    const targetsKey = generateKey('ml-dsa-65');
    const oldRoot = createRootDocument({ rootKeys: [oldKey], targetsKeys: [targetsKey] });
    const rotatedRoot = createRootDocument({
      version: 2,
      expires: ROTATED_ROOT_EXPIRES,
      rootKeys: [newKey],
      targetsKeys: [targetsKey],
      signers: [oldKey, newKey],
    });
    expect(
      verifyTufRootMetadataRaw({
        root: rotatedRoot.text,
        previousRoot: oldRoot.text,
        expectedSha256: rotatedRoot.document_sha256,
        now: NOW,
        requirePqc: true,
      }),
    ).toMatchObject({ valid: true, reason: 'verified', checks: { old_root_threshold_verified: true } });
    expect(
      verifyTufRootMetadataRaw({
        root: rotatedRoot.text,
        previousRoot: classical.root.text,
        expectedSha256: rotatedRoot.document_sha256,
        now: NOW,
        requirePqc: true,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_PQC_THRESHOLD_NOT_MET' });

    const pqcChain = createPqcChain();
    const verifyChain = (
      chain: ReturnType<typeof createPqcChain>,
      requirePqc = true,
    ) => verifyTufTargetsMetadataRaw({
      root: chain.root.text,
      targets: chain.targets.text,
      snapshot: chain.snapshot.text,
      timestamp: chain.timestamp.text,
      expectedRootSha256: chain.root.document_sha256,
      now: NOW,
      requirePqc,
    });
    expect(verifyChain(pqcChain)).toMatchObject({ valid: true, reason: 'verified' });
    for (const role of ['root', 'targets', 'snapshot', 'timestamp'] as const) {
      const classicalRoleChain = createPqcChain({ [role]: 'ed25519' });
      expect(verifyChain(classicalRoleChain)).toMatchObject({
        valid: false,
        reason: 'TUF_PQC_THRESHOLD_NOT_MET',
      });
    }
    expect(
      verifyTufSnapshotMetadataRaw({
        root: pqcChain.root.text,
        snapshot: pqcChain.snapshot.text,
        expectedRootSha256: pqcChain.root.document_sha256,
        now: NOW,
        requirePqc: true,
      }),
    ).toMatchObject({ valid: true, reason: 'verified' });
    const classicalSnapshot = createPqcChain({ snapshot: 'ed25519' });
    expect(
      verifyTufSnapshotMetadataRaw({
        root: classicalSnapshot.root.text,
        snapshot: classicalSnapshot.snapshot.text,
        expectedRootSha256: classicalSnapshot.root.document_sha256,
        now: NOW,
        requirePqc: true,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_PQC_THRESHOLD_NOT_MET' });
    expect(
      verifyTufTimestampMetadataRaw({
        root: pqcChain.root.text,
        timestamp: pqcChain.timestamp.text,
        snapshot: pqcChain.snapshot.text,
        expectedRootSha256: pqcChain.root.document_sha256,
        now: NOW,
        requirePqc: true,
      }),
    ).toMatchObject({ valid: true, reason: 'verified' });
    const classicalTimestamp = createPqcChain({ timestamp: 'ed25519' });
    expect(
      verifyTufTimestampMetadataRaw({
        root: classicalTimestamp.root.text,
        timestamp: classicalTimestamp.timestamp.text,
        snapshot: classicalTimestamp.snapshot.text,
        expectedRootSha256: classicalTimestamp.root.document_sha256,
        now: NOW,
        requirePqc: true,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_PQC_THRESHOLD_NOT_MET' });

    const pqcDelegated = createPqcDelegatedChain('ml-dsa-65');
    expect(
      verifyTufTargetsMetadataRaw({
        root: pqcDelegated.root.text,
        targets: pqcDelegated.targets.text,
        snapshot: pqcDelegated.snapshot.text,
        timestamp: pqcDelegated.timestamp.text,
        delegatedRoles: { 'skill-targets': pqcDelegated.delegated.text },
        expectedRootSha256: pqcDelegated.root.document_sha256,
        now: NOW,
        requirePqc: true,
      }),
    ).toMatchObject({ valid: true, reason: 'verified' });
    const classicalDelegated = createPqcDelegatedChain('ed25519');
    expect(
      verifyTufTargetsMetadataRaw({
        root: classicalDelegated.root.text,
        targets: classicalDelegated.targets.text,
        snapshot: classicalDelegated.snapshot.text,
        timestamp: classicalDelegated.timestamp.text,
        delegatedRoles: { 'skill-targets': classicalDelegated.delegated.text },
        expectedRootSha256: classicalDelegated.root.document_sha256,
        now: NOW,
        requirePqc: true,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_PQC_THRESHOLD_NOT_MET' });
  });

  it('requires PQC for mirrors and propagates requirePqc through mirror and metadata helpers', async () => {
    const rootKey = generateKey('ml-dsa-65');
    const targetsKey = generateKey('ml-dsa-65');
    const classicalTargetsKey = generateKey('ed25519');
    const mirrorsKey = generateKey('ml-dsa-65');
    const classicalMirrorKey = generateKey('ed25519');
    const root = createRootDocument({
      rootKeys: [rootKey],
      targetsKeys: [targetsKey, classicalTargetsKey],
      targetsThreshold: 1,
      mirrorsKeys: [mirrorsKey, classicalMirrorKey],
      mirrorsThreshold: 1,
    });
    const pqcTargets = createTargetsDocument({
      root,
      targetsKeys: [targetsKey, classicalTargetsKey],
      signers: [targetsKey],
    });
    const classicalTargets = createTargetsDocument({
      root,
      targetsKeys: [targetsKey, classicalTargetsKey],
      signers: [classicalTargetsKey],
    });
    const mirrors = createMirrorsDocument({
      root,
      mirrorsKeys: [mirrorsKey, classicalMirrorKey],
      signers: [mirrorsKey],
      mirrors: [makeMirrorEntry({
        urlbase: 'https://pqc.example.test',
        metapath: 'meta/',
        targetspath: 'targets/',
        metacontent: ['*.json'],
        targetscontent: ['*.json'],
      })],
    });
    const classicalSignedMirrorsUnderPqcRoot = createMirrorsDocument({
      root,
      mirrorsKeys: [mirrorsKey, classicalMirrorKey],
      signers: [classicalMirrorKey],
    });

    expect(
      verifyTufMirrorsMetadataRaw({
        root: root.text,
        mirrors: mirrors.text,
        expectedRootSha256: root.document_sha256,
        now: NOW,
        requirePqc: true,
      }),
    ).toMatchObject({ valid: true, reason: 'verified' });
    expect(
      verifyTufMirrorsMetadataRaw({
        root: root.text,
        mirrors: classicalSignedMirrorsUnderPqcRoot.text,
        expectedRootSha256: root.document_sha256,
        now: NOW,
        requirePqc: true,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_PQC_THRESHOLD_NOT_MET' });

    const classicalRootKey = generateKey('ed25519');
    const classicalMirrorRootTargetsKey = generateKey('ed25519');
    const classicalRootMirrorKey = generateKey('ed25519');
    const classicalMirrorsRoot = createRootDocument({
      rootKeys: [classicalRootKey],
      targetsKeys: [classicalMirrorRootTargetsKey],
      mirrorsKeys: [classicalRootMirrorKey],
    });
    const classicalSignedMirrors = createMirrorsDocument({
      root: classicalMirrorsRoot,
      mirrorsKeys: [classicalRootMirrorKey],
    });
    expect(
      verifyTufMirrorsMetadataRaw({
        root: classicalMirrorsRoot.text,
        mirrors: classicalSignedMirrors.text,
        expectedRootSha256: classicalMirrorsRoot.document_sha256,
        now: NOW,
        requirePqc: true,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_PQC_THRESHOLD_NOT_MET' });
    const classicalRepository = createRepository();
    expect(
      selectTufMirrorCandidatesRaw({
        root: classicalMirrorsRoot.text,
        mirrors: classicalSignedMirrors.text,
        expectedRootSha256: classicalMirrorsRoot.document_sha256,
        kind: 'metadata',
        path: 'targets.json',
        now: NOW,
        requirePqc: true,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_PQC_THRESHOLD_NOT_MET' });
    expect(
      selectTufMirrorCandidatesRaw({
        root: root.text,
        mirrors: mirrors.text,
        expectedRootSha256: root.document_sha256,
        kind: 'metadata',
        path: 'targets.json',
        now: NOW,
        requirePqc: true,
      }),
    ).toMatchObject({ valid: true, reason: 'selected' });

    const routeCalls: string[] = [];
    const routeFetch = (body: string): typeof fetch => async (request) => {
      routeCalls.push(request instanceof URL ? request.toString() : typeof request === 'string' ? request : request.url);
      return new Response(body, { status: 200 });
    };
    const synced = await fetchTufVerifiedMetadataRaw({
      root: root.text,
      mirrors: mirrors.text,
      expectedRootSha256: root.document_sha256,
      now: NOW,
      requirePqc: true,
      fetchFn: routeFetch(pqcTargets.text),
    });
    expect(synced).toMatchObject({ valid: true, reason: 'synced' });
    expect(routeCalls).toEqual(['https://pqc.example.test/meta/targets.json']);

    const rejectedTargets = await fetchTufVerifiedMetadataRaw({
      root: root.text,
      mirrors: mirrors.text,
      expectedRootSha256: root.document_sha256,
      now: NOW,
      requirePqc: true,
      fetchFn: routeFetch(classicalTargets.text),
    });
    expect(rejectedTargets).toMatchObject({
      valid: false,
      reason: 'TUF_PQC_THRESHOLD_NOT_MET',
    });

    const noFetch: typeof fetch = async () => {
      throw new Error('fetch should not be called');
    };
    await expect(fetchTufVerifiedRootUpdateRaw({
      root: classicalRepository.root.text,
      mirrors: mirrors.text,
      expectedRootSha256: classicalRepository.root.document_sha256,
      now: NOW,
      requirePqc: true,
      fetchFn: noFetch,
    })).resolves.toMatchObject({ valid: false, reason: 'TUF_PQC_THRESHOLD_NOT_MET' });
    await expect(refreshTufClientRaw({
      root: classicalRepository.root.text,
      mirrors: mirrors.text,
      expectedRootSha256: classicalRepository.root.document_sha256,
      now: NOW,
      requirePqc: true,
      fetchFn: noFetch,
    })).resolves.toMatchObject({ valid: false, reason: 'TUF_PQC_THRESHOLD_NOT_MET' });
    await expect(fetchTufMirrorResourceRaw({
      root: classicalMirrorsRoot.text,
      mirrors: classicalSignedMirrors.text,
      expectedRootSha256: classicalMirrorsRoot.document_sha256,
      kind: 'metadata',
      path: 'targets.json',
      now: NOW,
      requirePqc: true,
      fetchFn: noFetch,
    })).resolves.toMatchObject({ valid: false, reason: 'TUF_PQC_THRESHOLD_NOT_MET' });
  });
});


describe('updateTufClient', () => {
  const base = 'https://mirror.example.test/meta/';
  const targetsBase = 'https://mirror.example.test/targets/';

  const createUpdateRepository = () => {
    const alphaPath = 'alpha.json';
    const betaPath = 'beta.json';
    const alphaContent = '{"target":"alpha"}';
    const betaContent = '{"target":"beta"}';
    const alphaBytes = Buffer.from(alphaContent, 'utf8');
    const betaBytes = Buffer.from(betaContent, 'utf8');
    const alphaSha = sha256Hex(alphaBytes);
    const betaSha = sha256Hex(betaBytes);
    const rootKey1 = generateKey('ed25519');
    const rootKey2 = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const mirrorsKey = generateKey('ed25519');
    const snapshotKey = generateKey('ed25519');
    const timestampKey = generateKey('ecdsa');
    const common = {
      consistent_snapshot: true,
      targetsKeys: [targetsKey],
      snapshotKeys: [snapshotKey],
      timestampKeys: [timestampKey],
      mirrorsKeys: [mirrorsKey],
    };
    const root1 = createRootDocument({ ...common, rootKeys: [rootKey1] });
    const root2 = createRootDocument({
      ...common,
      version: 2,
      expires: ROTATED_ROOT_EXPIRES,
      rootKeys: [rootKey2],
      signers: [rootKey1, rootKey2],
    });
    const mirrorEntry = makeMirrorEntry({
      urlbase: 'https://mirror.example.test',
      metapath: 'meta/',
      targetspath: 'targets/',
      metacontent: ['*.json'],
      targetscontent: ['*.json'],
    });
    const mirrors1 = createMirrorsDocument({
      root: root1,
      mirrorsKeys: [mirrorsKey],
      mirrors: [mirrorEntry],
    });
    const mirrors2 = createMirrorsDocument({
      root: root2,
      mirrorsKeys: [mirrorsKey],
      version: 2,
      mirrors: [mirrorEntry],
    });
    const targets1 = createTargetsDocument({ root: root1, targetsKeys: [targetsKey] });
    const targets2 = createTargetsDocument({
      root: root2,
      targetsKeys: [targetsKey],
      version: 2,
      targets: {
        [alphaPath]: {
          ...makeTarget(),
          length: alphaBytes.byteLength,
          hashes: { sha256: alphaSha },
        },
        [betaPath]: {
          ...makeTarget(),
          length: betaBytes.byteLength,
          hashes: { sha256: betaSha },
        },
      },
    });
    const snapshot1 = createSnapshotDocument({
      root: root1,
      targets: targets1,
      snapshotKeys: [snapshotKey],
    });
    const snapshot2 = createSnapshotDocument({
      root: root2,
      targets: targets2,
      snapshotKeys: [snapshotKey],
      version: 2,
    });
    const timestamp1 = createTimestampDocument({
      root: root1,
      snapshot: snapshot1,
      timestampKeys: [timestampKey],
    });
    const timestamp2 = createTimestampDocument({
      root: root2,
      snapshot: snapshot2,
      timestampKeys: [timestampKey],
      version: 2,
    });
    return {
      alphaPath,
      betaPath,
      alphaContent,
      betaContent,
      alphaSha,
      betaSha,
      alphaFilename: `${alphaSha}.${alphaPath}`,
      betaFilename: `${betaSha}.${betaPath}`,
      root1,
      root2,
      mirrors1,
      mirrors2,
      targets1,
      targets2,
      snapshot1,
      snapshot2,
      timestamp1,
      timestamp2,
    };
  };

  const makeRouteFetch = (routes: Record<string, string>) => {
    const calls: string[] = [];
    const fetchFn: typeof fetch = async (input) => {
      const url =
        input instanceof URL ? input.toString() : typeof input === 'string' ? input : input.url;
      calls.push(url);
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    return { calls, fetchFn };
  };

  const initialStateFor = async (
    repo: ReturnType<typeof createUpdateRepository>,
  ): Promise<TufClientState> => {
    const routes = makeRouteFetch({
      [`${base}timestamp.json`]: repo.timestamp1.text,
      [`${base}1.snapshot.json`]: repo.snapshot1.text,
      [`${base}1.targets.json`]: repo.targets1.text,
    });
    const initial = await fetchTufVerifiedMetadata({
      root: repo.root1.text,
      mirrors: repo.mirrors1.text,
      expectedRootSha256: repo.root1.document_sha256,
      now: NOW,
      fetchFn: routes.fetchFn,
    });
    expect(initial.valid).toBe(true);
    return createTufClientState(initial);
  };

  const updateRoutes = (
    repo: ReturnType<typeof createUpdateRepository>,
    overrides: Record<string, string> = {},
  ) => ({
    [`${base}2.root.json`]: repo.root2.text,
    [`${base}2.mirrors.json`]: repo.mirrors2.text,
    [`${base}timestamp.json`]: repo.timestamp2.text,
    [`${base}2.snapshot.json`]: repo.snapshot2.text,
    [`${base}2.targets.json`]: repo.targets2.text,
    [`${targetsBase}${repo.alphaFilename}`]: repo.alphaContent,
    [`${targetsBase}${repo.betaFilename}`]: repo.betaContent,
    ...overrides,
  });

  it('refreshes across root rotation, fetches verified targets once, and creates install state', async () => {
    const repo = createUpdateRepository();
    const oldState = await initialStateFor(repo);
    const routes = makeRouteFetch(updateRoutes(repo));
    const result = await updateTufClient({
      root: repo.root1.text,
      mirrors: repo.mirrors1.text,
      expectedRootSha256: repo.root1.document_sha256,
      previousState: oldState,
      targetPaths: [repo.alphaPath, repo.betaPath],
      now: NOW,
      fetchFn: routes.fetchFn,
    });
    expect(result).toMatchObject({
      valid: true,
      reason: 'updated',
      root_updated: true,
      root_sha256: repo.root2.document_sha256,
      root_version: 2,
      target_paths: [repo.alphaPath, repo.betaPath],
      refresh: { valid: true, reason: 'refreshed', root_updated: true },
      targets: {
        valid: true,
        reason: 'fetched',
        targets: [
          { target_path: repo.alphaPath, valid: true, targets_role: 'targets', targets_version: 2 },
          { target_path: repo.betaPath, valid: true, targets_role: 'targets', targets_version: 2 },
        ],
      },
      install_state: {
        repository_id: REPOSITORY_ID,
        targets: {
          [repo.alphaPath]: {
            sha256: repo.alphaSha,
            targets_version: 2,
            root_sha256: repo.root2.document_sha256,
            root_version: 2,
          },
          [repo.betaPath]: {
            sha256: repo.betaSha,
            targets_version: 2,
            root_sha256: repo.root2.document_sha256,
            root_version: 2,
          },
        },
      },
    });
    expect(
      result.targets?.targets.map((entry) => entry.document?.bytes.byteLength),
    ).toEqual([Buffer.byteLength(repo.alphaContent, 'utf8'), Buffer.byteLength(repo.betaContent, 'utf8')]);
    expect(result.attempts).toEqual([
      ...result.refresh!.attempts,
      ...result.targets!.targets.flatMap((entry) => entry.attempts),
    ]);
    expect(routes.calls).toEqual([
      `${base}2.root.json`,
      `${base}3.root.json`,
      `${base}2.mirrors.json`,
      `${base}timestamp.json`,
      `${base}2.snapshot.json`,
      `${base}2.targets.json`,
      `${targetsBase}${repo.alphaFilename}`,
      `${targetsBase}${repo.betaFilename}`,
    ]);
  });

  it('merges previous install state and preserves unrequested targets', async () => {
    const repo = createUpdateRepository();
    const oldState = await initialStateFor(repo);
    const previousInstallState = parseTufInstallState(
      JSON.stringify({
        state_version: 1,
        repository_id: REPOSITORY_ID,
        targets: {
          'keep.json': {
            sha256: SHA256_DIGEST,
            length: 17,
            targets_role: 'targets',
            targets_version: 1,
            root_sha256: repo.root1.document_sha256,
            root_version: 1,
          },
        },
      }),
    );
    const routes = makeRouteFetch(updateRoutes(repo));
    const result = await updateTufClient({
      root: repo.root1.text,
      mirrors: repo.mirrors1.text,
      expectedRootSha256: repo.root1.document_sha256,
      previousState: oldState,
      previousInstallState,
      targetPaths: [repo.alphaPath],
      now: NOW,
      fetchFn: routes.fetchFn,
    });
    expect(result.valid).toBe(true);
    expect(Object.keys(result.install_state?.targets ?? {})).toEqual(
      [repo.alphaPath, 'keep.json'].sort(),
    );
    expect(result.install_state?.targets[repo.alphaPath]).toMatchObject({
      sha256: repo.alphaSha,
      root_version: 2,
    });
    expect(result.install_state?.targets['keep.json']).toMatchObject({
      sha256: SHA256_DIGEST,
      root_version: 1,
    });
    expect(routes.calls).not.toContain(`${targetsBase}${repo.betaFilename}`);
  });

  it('fails closed on invalid target paths or previous install state before network', async () => {
    const repo = createUpdateRepository();
    const routes = makeRouteFetch({});
    await expect(
      updateTufClient({
        root: repo.root1.text,
        mirrors: repo.mirrors1.text,
        expectedRootSha256: repo.root1.document_sha256,
        targetPaths: ['../escape.json'],
        now: NOW,
        fetchFn: routes.fetchFn,
      }),
    ).resolves.toMatchObject({
      valid: false,
      reason: 'TUF_TARGET_PATH_INVALID',
      target_paths: [],
      attempts: [],
    });
    const mismatchedState = parseTufInstallState(
      JSON.stringify({ state_version: 1, repository_id: 'other-repo', targets: {} }),
    );
    await expect(
      updateTufClient({
        root: repo.root1.text,
        mirrors: repo.mirrors1.text,
        expectedRootSha256: repo.root1.document_sha256,
        repositoryId: REPOSITORY_ID,
        previousInstallState: mismatchedState,
        targetPaths: [repo.alphaPath],
        now: NOW,
        fetchFn: routes.fetchFn,
      }),
    ).resolves.toMatchObject({
      valid: false,
      reason: 'TUF_INSTALL_STATE_INVALID',
      attempts: [],
    });
    await expect(
      updateTufClient({
        root: repo.root1.text,
        mirrors: repo.mirrors1.text,
        expectedRootSha256: repo.root1.document_sha256,
        targetPaths: [repo.alphaPath, 'Alpha.json'],
        now: NOW,
        fetchFn: routes.fetchFn,
      }),
    ).resolves.toMatchObject({
      valid: false,
      reason: 'TUF_TARGET_PATHS_INVALID',
      attempts: [],
    });
    const conflictingState = parseTufInstallState(
      JSON.stringify({
        state_version: 1,
        repository_id: REPOSITORY_ID,
        targets: {
          [repo.alphaPath]: {
            sha256: SHA256_DIGEST,
            length: 17,
            targets_role: 'targets',
            targets_version: 1,
            root_sha256: repo.root1.document_sha256,
            root_version: 1,
          },
        },
      }),
    );
    await expect(
      updateTufClient({
        root: repo.root1.text,
        mirrors: repo.mirrors1.text,
        expectedRootSha256: repo.root1.document_sha256,
        previousInstallState: conflictingState,
        targetPaths: ['Alpha.json'],
        now: NOW,
        fetchFn: routes.fetchFn,
      }),
    ).resolves.toMatchObject({
      valid: false,
      reason: 'TUF_INSTALL_STATE_INVALID',
      attempts: [],
    });
    const fullState = parseTufInstallState(
      JSON.stringify({
        state_version: 1,
        repository_id: REPOSITORY_ID,
        targets: Object.fromEntries(
          Array.from({ length: 256 }, (_, index) => [
            `file-${String(index).padStart(3, '0')}.json`,
            {
              sha256: SHA256_DIGEST,
              length: 17,
              targets_role: 'targets',
              targets_version: 1,
              root_sha256: repo.root1.document_sha256,
              root_version: 1,
            },
          ]),
        ),
      }),
    );
    await expect(
      updateTufClient({
        root: repo.root1.text,
        mirrors: repo.mirrors1.text,
        expectedRootSha256: repo.root1.document_sha256,
        previousInstallState: fullState,
        targetPaths: [repo.alphaPath],
        now: NOW,
        fetchFn: routes.fetchFn,
      }),
    ).resolves.toMatchObject({
      valid: false,
      reason: 'TUF_INSTALL_STATE_INVALID',
      attempts: [],
    });
    await expect(
      updateTufClient({
        root: repo.root1.text,
        mirrors: repo.mirrors1.text,
        expectedRootSha256: repo.root1.document_sha256,
        targetPaths: [repo.alphaPath],
        timeoutMs: 0,
        now: NOW,
        fetchFn: routes.fetchFn,
      }),
    ).resolves.toMatchObject({
      valid: false,
      reason: 'TUF_CLIENT_UPDATE_INVALID',
      attempts: [],
    });
    expect(routes.calls).toEqual([]);
  });

  it('returns refresh success and target failure without install state on target tamper', async () => {
    const repo = createUpdateRepository();
    const oldState = await initialStateFor(repo);
    const routes = makeRouteFetch(
      updateRoutes(repo, {
        [`${targetsBase}${repo.alphaFilename}`]: repo.alphaContent.replace('alpha', 'alpHa'),
      }),
    );
    const result = await updateTufClient({
      root: repo.root1.text,
      mirrors: repo.mirrors1.text,
      expectedRootSha256: repo.root1.document_sha256,
      previousState: oldState,
      targetPaths: [repo.alphaPath, repo.betaPath],
      now: NOW,
      fetchFn: routes.fetchFn,
    });
    expect(result).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      failed_target_path: repo.alphaPath,
      refresh: { valid: true, reason: 'refreshed' },
      targets: { valid: false },
    });
    expect(result.install_state).toBeUndefined();
    expect(routes.calls).not.toContain(`${targetsBase}${repo.betaFilename}`);
  });


  it('plans staged updates without writes and classifies install/update/unchanged targets', async () => {
    const repo = createUpdateRepository();
    const oldState = await initialStateFor(repo);
    const routes = makeRouteFetch({
      [`${base}2.root.json`]: repo.root2.text,
      [`${base}2.mirrors.json`]: repo.mirrors2.text,
      [`${base}timestamp.json`]: repo.timestamp2.text,
      [`${base}2.snapshot.json`]: repo.snapshot2.text,
      [`${base}2.targets.json`]: repo.targets2.text,
    });
    routes.calls.length = 0;
    const first = await checkTufStagedUpdate({
      root: repo.root1.text,
      mirrors: repo.mirrors1.text,
      expectedRootSha256: repo.root1.document_sha256,
      previousState: oldState,
      previousGenerationId: null,
      targetPaths: [repo.alphaPath],
      now: NOW,
      requirePqc: false,
      fetchFn: routes.fetchFn,
    });
    expect(first).toMatchObject({
      valid: true,
      reason: 'planned',
      previous_generation_id: null,
      previous_root_sha256: repo.root1.document_sha256,
      root_sha256: repo.root2.document_sha256,
      root_version: 2,
      repository_id: REPOSITORY_ID,
      consistent_snapshot: true,
      root_updated: true,
      target_paths: [repo.alphaPath],
      install_target_paths: [repo.alphaPath],
      update_target_paths: [],
      unchanged_target_paths: [],
      all_install_target_paths: [repo.alphaPath],
      preserved_target_paths: [],
      versions: { root: 2, targets: 2, snapshot: 2, timestamp: 2, delegated: {} },
      previous_versions: { root: 1, targets: 1, snapshot: 1, timestamp: 1, delegated: {} },
      targets: [
        {
          target_path: repo.alphaPath,
          action: 'install',
          targets_role: 'targets',
          targets_version: 2,
          target_sha256: repo.alphaSha,
          length: Buffer.byteLength(repo.alphaContent, 'utf8'),
        },
      ],
      state: { root_version: 2 },
    });
    expect(first.attempts.length).toBeGreaterThan(0);
    expect(routes.calls).not.toContain(`${targetsBase}${repo.alphaFilename}`);

    const previousInstall = parseTufInstallState(
      JSON.stringify({
        state_version: 1,
        repository_id: REPOSITORY_ID,
        targets: {
          [repo.alphaPath]: {
            sha256: repo.alphaSha,
            length: Buffer.byteLength(repo.alphaContent, 'utf8'),
            targets_role: 'targets',
            targets_version: 1,
            root_sha256: repo.root1.document_sha256,
            root_version: 1,
          },
          [repo.betaPath]: {
            sha256: SHA256_DIGEST,
            length: 7,
            targets_role: 'targets',
            targets_version: 1,
            root_sha256: repo.root1.document_sha256,
            root_version: 1,
          },
          'keep.json': {
            sha256: SHA256_DIGEST,
            length: 5,
            targets_role: 'targets',
            targets_version: 1,
            root_sha256: repo.root1.document_sha256,
            root_version: 1,
          },
        },
      }),
    );
    const second = await checkTufStagedUpdate({
      root: repo.root1.text,
      mirrors: repo.mirrors1.text,
      expectedRootSha256: repo.root1.document_sha256,
      previousState: oldState,
      previousInstallState: previousInstall,
      previousGenerationId: 'a'.repeat(64),
      targetPaths: [repo.alphaPath, repo.betaPath],
      now: NOW,
      requirePqc: false,
      fetchFn: routes.fetchFn,
    });
    expect(second).toMatchObject({
      valid: true,
      reason: 'planned',
      previous_generation_id: 'a'.repeat(64),
      install_target_paths: [],
      update_target_paths: [repo.betaPath],
      unchanged_target_paths: [repo.alphaPath],
      all_install_target_paths: ['alpha.json', 'beta.json', 'keep.json'],
      preserved_target_paths: ['keep.json'],
      targets: [
        { target_path: repo.alphaPath, action: 'unchanged', previous_sha256: repo.alphaSha },
        { target_path: repo.betaPath, action: 'update', previous_sha256: SHA256_DIGEST },
      ],
    });

    const tamperedState = { ...oldState, root_sha256: 'b'.repeat(64) };
    const noFetch = makeRouteFetch({});
    const invalid = await checkTufStagedUpdate({
      root: repo.root1.text,
      mirrors: repo.mirrors1.text,
      expectedRootSha256: repo.root1.document_sha256,
      previousState: tamperedState,
      previousGenerationId: 'not-a-digest' as never,
      targetPaths: [repo.alphaPath],
      now: NOW,
      requirePqc: false,
      fetchFn: noFetch.fetchFn,
    });
    expect(invalid).toMatchObject({
      valid: false,
      reason: 'TUF_STAGED_UPDATE_INVALID',
      attempts: [],
    });
    const tampered = await checkTufStagedUpdate({
      root: repo.root1.text,
      mirrors: repo.mirrors1.text,
      expectedRootSha256: repo.root1.document_sha256,
      previousState: tamperedState,
      targetPaths: [repo.alphaPath],
      now: NOW,
      requirePqc: false,
      fetchFn: noFetch.fetchFn,
    });
    expect(tampered).toMatchObject({
      valid: false,
      reason: 'TUF_CLIENT_STATE_INVALID',
      attempts: [],
    });
    expect(noFetch.calls).toEqual([]);
  });

  it('creates and verifies immutable staged generations including preserved targets', async () => {
    const repo = createUpdateRepository();
    const oldState = await initialStateFor(repo);
    const previousInstall = parseTufInstallState(
      JSON.stringify({
        state_version: 1,
        repository_id: REPOSITORY_ID,
        targets: {
          [repo.alphaPath]: {
            sha256: repo.alphaSha,
            length: Buffer.byteLength(repo.alphaContent, 'utf8'),
            targets_role: 'targets',
            targets_version: 1,
            root_sha256: repo.root1.document_sha256,
            root_version: 1,
          },
        },
      }),
    );
    const routes = makeRouteFetch(updateRoutes(repo));
    const update = await updateTufClient({
      root: repo.root1.text,
      mirrors: repo.mirrors1.text,
      expectedRootSha256: repo.root1.document_sha256,
      previousState: oldState,
      previousInstallState: previousInstall,
      targetPaths: [repo.betaPath],
      now: NOW,
      fetchFn: routes.fetchFn,
    });
    expect(update).toMatchObject({ valid: true, reason: 'updated' });
    expect(
      validateTufStagedUpdateHighWater(update.refresh!.state!, update.refresh!.state!),
    ).toEqual({ valid: true, reason: 'verified' });
    expect(
      validateTufStagedUpdateHighWater(oldState, update.refresh!.state!),
    ).toEqual({ valid: true, reason: 'verified' });
    expect(
      validateTufStagedUpdateHighWater(update.refresh!.state!, oldState),
    ).toMatchObject({ valid: false, reason: 'TUF_VERSION_ROLLBACK' });
    expect(Object.keys(update.install_state!.targets).sort()).toEqual([
      repo.alphaPath,
      repo.betaPath,
    ]);

    const missingPreserved = createTufStagedUpdate({
      update,
      previousGenerationId: 'f'.repeat(64),
      now: NOW,
      requirePqc: false,
    });
    expect(missingPreserved).toMatchObject({
      valid: false,
      reason: 'TUF_STAGED_UPDATE_INVALID',
    });

    const staged = createTufStagedUpdate({
      update,
      previousGenerationId: 'f'.repeat(64),
      previousTargetFiles: { [repo.alphaPath]: repo.alphaContent },
      now: NOW,
      requirePqc: false,
    });
    expect(staged).toMatchObject({
      valid: true,
      reason: 'staged',
      repository_id: REPOSITORY_ID,
      root_sha256: repo.root2.document_sha256,
      root_version: 2,
      consistent_snapshot: true,
      require_pqc: false,
      previous_generation_id: 'f'.repeat(64),
      previous_root_sha256: repo.root1.document_sha256,
      root_updated: true,
      versions: { root: 2, targets: 2, snapshot: 2, timestamp: 2, delegated: {} },
      target_paths: [repo.alphaPath, repo.betaPath],
    });
    expect(staged.generation_id).toMatch(/^[0-9a-f]{64}$/);
    expect(staged.manifest_sha256).toBe(staged.generation_id);
    expect(Object.keys(staged.files!).sort()).toEqual([
      'client-state.json',
      'install-state.json',
      'metadata/2.snapshot.json',
      'metadata/2.targets.json',
      'metadata/timestamp.json',
      'mirrors.json',
      'root.json',
      'targets/alpha.json',
      'targets/beta.json',
    ]);
    expect(staged.manifest!.metadata.map((entry) => entry.role)).toEqual([
      'snapshot',
      'targets',
      'timestamp',
    ]);

    const verified = verifyTufStagedUpdate({
      manifest: staged.manifest_bytes!,
      files: staged.files!,
      generationId: staged.generation_id,
      now: NOW,
      requirePqc: false,
    });
    expect(verified).toMatchObject({
      valid: true,
      reason: 'verified',
      generation_id: staged.generation_id,
      repository_id: REPOSITORY_ID,
      root_version: 2,
      versions: { root: 2, targets: 2, snapshot: 2, timestamp: 2, delegated: {} },
      target_paths: [repo.alphaPath, repo.betaPath],
      files_verified: 9,
    });
    expect(parseTufGenerationManifest(staged.manifest_bytes!)).toEqual(staged.manifest);
    expect(
      verifyTufStagedUpdate({
        manifest: staged.manifest_bytes!,
        files: staged.files!,
        generationId: staged.generation_id,
        now: NOW,
        requirePqc: true,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_STAGED_UPDATE_PQC_MISMATCH' });
    expect(
      verifyTufStagedUpdate({
        manifest: staged.manifest_bytes!,
        files: staged.files!,
        generationId: '0'.repeat(64),
        now: NOW,
        requirePqc: false,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_STAGED_UPDATE_ID_MISMATCH' });

    const tamperedFiles = {
      ...staged.files!,
      'targets/alpha.json': Buffer.from('tampered', 'utf8'),
    };
    expect(
      verifyTufStagedUpdate({
        manifest: staged.manifest_bytes!,
        files: tamperedFiles,
        generationId: staged.generation_id,
        now: NOW,
        requirePqc: false,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_GENERATION_CORRUPT' });
    expect(() =>
      parseTufGenerationManifest(`${Buffer.from(staged.manifest_bytes!).toString('utf8')}\n`),
    ).toThrow(TufVerificationError);
    const manifest = JSON.parse(Buffer.from(staged.manifest_bytes!).toString('utf8')) as Record<string, unknown>;
    expect(() =>
      parseTufGenerationManifest({ ...manifest, extra: true }),
    ).toThrow(/unsupported field/);

    const forgedTarget = Buffer.from('forged-target-bytes', 'utf8');
    const forgedTargetSha = sha256Hex(forgedTarget);
    const forgedInstall = parseTufInstallState(staged.files!['install-state.json']!);
    const forgedInstallBytes = new Uint8Array(
      Buffer.from(
        serializeTufInstallState({
          ...forgedInstall,
          targets: {
            ...forgedInstall.targets,
            [repo.alphaPath]: {
              ...forgedInstall.targets[repo.alphaPath]!,
              sha256: forgedTargetSha,
              length: forgedTarget.byteLength,
            },
          },
        }),
        'utf8',
      ),
    );
    const forgedFiles = {
      ...staged.files!,
      'targets/alpha.json': forgedTarget,
      'install-state.json': forgedInstallBytes,
    };
    const forgedManifest = JSON.parse(
      Buffer.from(staged.manifest_bytes!).toString('utf8'),
    ) as {
      install_state_sha256: string;
      targets: Array<Record<string, unknown>>;
      files: Array<Record<string, unknown>>;
    };
    forgedManifest.install_state_sha256 = sha256Hex(forgedInstallBytes);
    const forgedTargetEntry = forgedManifest.targets.find(
      (entry) => entry['target_path'] === repo.alphaPath,
    )!;
    forgedTargetEntry['sha256'] = forgedTargetSha;
    forgedTargetEntry['length'] = forgedTarget.byteLength;
    const forgedInstallFile = forgedManifest.files.find(
      (entry) => entry['path'] === 'install-state.json',
    )!;
    forgedInstallFile['sha256'] = sha256Hex(forgedInstallBytes);
    forgedInstallFile['length'] = forgedInstallBytes.byteLength;
    const forgedTargetFile = forgedManifest.files.find(
      (entry) => entry['path'] === `targets/${repo.alphaPath}`,
    )!;
    forgedTargetFile['sha256'] = forgedTargetSha;
    forgedTargetFile['length'] = forgedTarget.byteLength;
    const forgedManifestBytes = new Uint8Array(
      Buffer.from(canonicalJsonString(forgedManifest), 'utf8'),
    );
    expect(
      verifyTufStagedUpdate({
        manifest: forgedManifestBytes,
        files: forgedFiles,
        generationId: sha256Hex(forgedManifestBytes),
        now: NOW,
        requirePqc: false,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_GENERATION_CORRUPT' });

  });

describe('TUF path and glob parity vectors', () => {
  it('matches the shared TUF path and glob vectors and consistent filename layout', () => {
    const vectors = JSON.parse(
      readFileSync(
        new URL('../../../security/tuf-path-vectors/vectors.json', import.meta.url),
        'utf8',
      ),
    ) as {
      valid_target_paths: string[];
      invalid_target_paths: string[];
      valid_delegation_patterns: string[];
      invalid_delegation_patterns: string[];
      glob_matches: Array<{ pattern: string; path: string; match: boolean }>;
    };
    for (const path of vectors.valid_target_paths) {
      expect(isValidTufTargetPath(path), path).toBe(true);
    }
    for (const path of vectors.invalid_target_paths) {
      expect(isValidTufTargetPath(path), path).toBe(false);
    }
    for (const pattern of vectors.valid_delegation_patterns) {
      expect(isValidTufDelegationPathPattern(pattern), pattern).toBe(true);
    }
    for (const pattern of vectors.invalid_delegation_patterns) {
      expect(isValidTufDelegationPathPattern(pattern), pattern).toBe(false);
    }
    for (const sample of vectors.glob_matches) {
      expect(
        tufDelegationPathMatches(sample.pattern, sample.path),
        `${sample.pattern} ${sample.path}`,
      ).toBe(sample.match);
    }
    const sha = 'ab'.repeat(32);
    expect(tufConsistentTargetFilename(sha, 'file.json')).toBe(`${sha}.file.json`);
    expect(tufConsistentTargetFilename(sha, 'nested/dir/file.json')).toBe(
      `nested/dir/${sha}.file.json`,
    );
  });
});
});

type InteropFixtureDocument = { text: string; sha256: string; length: number };
type InteropFixtures = {
  repository_id: string;
  now: string;
  root_rotation: {
    root1: InteropFixtureDocument;
    root2: InteropFixtureDocument;
    mirrors1: InteropFixtureDocument;
    mirrors2: InteropFixtureDocument;
    targets1: InteropFixtureDocument;
    targets2: InteropFixtureDocument;
    delegated1: InteropFixtureDocument;
    delegated2: InteropFixtureDocument;
    snapshot1: InteropFixtureDocument;
    snapshot2: InteropFixtureDocument;
    timestamp1: InteropFixtureDocument;
    timestamp2: InteropFixtureDocument;
    targets: Record<string, { v1: string; v2: string }>;
  };
  malformed: {
    targets_invalid_json: InteropFixtureDocument;
    tampered_timestamp: InteropFixtureDocument;
    malformed_signature_timestamp: InteropFixtureDocument;
    expired_timestamp: InteropFixtureDocument;
    snapshot_wrong_targets: InteropFixtureDocument;
    timestamp_wrong_snapshot: InteropFixtureDocument;
  };
  expected: {
    root1: Record<string, unknown>;
    root_rotation: Record<string, unknown>;
    targets1: Record<string, unknown>;
    targets2: Record<string, unknown>;
    snapshot1: Record<string, unknown>;
    snapshot2: Record<string, unknown>;
    timestamp1: Record<string, unknown>;
    timestamp2: Record<string, unknown>;
    mirrors1: Record<string, unknown>;
    mirrors2: Record<string, unknown>;
    negative: Record<string, { valid: boolean; reason: string }>;
  };
};

describe('external python-tuf interoperability fixture corpus', () => {
  const fixture = JSON.parse(
    readFileSync(
      new URL('../../../security/tuf-interop-vectors/fixtures.json', import.meta.url),
      'utf8',
    ),
  ) as InteropFixtures;
  const repo = fixture.root_rotation;
  const malformed = fixture.malformed;
  const now = fixture.now;

  it('verifies root rotation, consistent snapshot, delegated roles, nested targets, mirrors, and expiry verdicts', () => {
    expect(
      verifyTufRootMetadata({
        root: repo.root1.text,
        expectedSha256: repo.root1.sha256,
        now,
        requirePqc: false,
      }),
    ).toMatchObject(fixture.expected.root1);
    expect(
      verifyTufRootMetadata({
        root: repo.root2.text,
        previousRoot: repo.root1.text,
        expectedSha256: repo.root2.sha256,
        now,
        requirePqc: false,
      }),
    ).toMatchObject(fixture.expected.root_rotation);
    expect(
      verifyTufMirrorsMetadata({
        root: repo.root1.text,
        mirrors: repo.mirrors1.text,
        expectedRootSha256: repo.root1.sha256,
        now,
        requirePqc: false,
      }),
    ).toMatchObject(fixture.expected.mirrors1);
    expect(
      verifyTufMirrorsMetadata({
        root: repo.root2.text,
        mirrors: repo.mirrors2.text,
        expectedRootSha256: repo.root2.sha256,
        now,
        requirePqc: false,
      }),
    ).toMatchObject(fixture.expected.mirrors2);
    expect(
      verifyTufSnapshotMetadata({
        root: repo.root1.text,
        snapshot: repo.snapshot1.text,
        targets: repo.targets1.text,
        delegatedRoles: { 'skill-targets': repo.delegated1.text },
        expectedRootSha256: repo.root1.sha256,
        now,
        requirePqc: false,
      }),
    ).toMatchObject(fixture.expected.snapshot1);
    expect(
      verifyTufSnapshotMetadata({
        root: repo.root2.text,
        snapshot: repo.snapshot2.text,
        targets: repo.targets2.text,
        delegatedRoles: { 'skill-targets': repo.delegated2.text },
        expectedRootSha256: repo.root2.sha256,
        now,
        requirePqc: false,
      }),
    ).toMatchObject(fixture.expected.snapshot2);
    expect(
      verifyTufTimestampMetadata({
        root: repo.root1.text,
        timestamp: repo.timestamp1.text,
        snapshot: repo.snapshot1.text,
        expectedRootSha256: repo.root1.sha256,
        now,
        requirePqc: false,
      }),
    ).toMatchObject(fixture.expected.timestamp1);
    expect(
      verifyTufTimestampMetadata({
        root: repo.root2.text,
        timestamp: repo.timestamp2.text,
        snapshot: repo.snapshot2.text,
        expectedRootSha256: repo.root2.sha256,
        now,
        requirePqc: false,
      }),
    ).toMatchObject(fixture.expected.timestamp2);
    expect(
      verifyTufTargetsMetadata({
        root: repo.root1.text,
        targets: repo.targets1.text,
        snapshot: repo.snapshot1.text,
        timestamp: repo.timestamp1.text,
        delegatedRoles: { 'skill-targets': repo.delegated1.text },
        expectedRootSha256: repo.root1.sha256,
        now,
        requirePqc: false,
      }),
    ).toMatchObject(fixture.expected.targets1);
    expect(
      verifyTufTargetsMetadata({
        root: repo.root2.text,
        targets: repo.targets2.text,
        snapshot: repo.snapshot2.text,
        timestamp: repo.timestamp2.text,
        delegatedRoles: { 'skill-targets': repo.delegated2.text },
        previousTargets: repo.targets1.text,
        previousSnapshot: repo.snapshot1.text,
        previousTimestamp: repo.timestamp1.text,
        previousDelegatedRoles: { 'skill-targets': repo.delegated1.text },
        expectedRootSha256: repo.root2.sha256,
        now,
        requirePqc: false,
      }),
    ).toMatchObject(fixture.expected.targets2);
  });

  it('fails malformed, expired, mismatch, and rollback vectors with documented reasons', () => {
    const negative = fixture.expected.negative;
    expect(
      verifyTufRootMetadata({
        root: repo.root1.text,
        previousRoot: repo.root1.text,
        expectedSha256: repo.root1.sha256,
        now,
        requirePqc: false,
      }),
    ).toMatchObject(negative['root_rollback']!);
    expect(
      verifyTufRootMetadata({
        root: repo.root2.text,
        expectedSha256: repo.root1.sha256,
        now,
        requirePqc: false,
      }),
    ).toMatchObject(negative['root_sha_mismatch']!);
    expect(
      verifyTufTargetsMetadata({
        root: repo.root1.text,
        targets: repo.targets1.text,
        snapshot: repo.snapshot1.text,
        timestamp: repo.timestamp1.text,
        previousTargets: repo.targets2.text,
        expectedRootSha256: repo.root1.sha256,
        now,
        requirePqc: false,
      }),
    ).toMatchObject(negative['targets_rollback']!);
    expect(
      verifyTufTargetsMetadata({
        root: repo.root1.text,
        targets: malformed.targets_invalid_json.text,
        expectedRootSha256: repo.root1.sha256,
        now,
        requirePqc: false,
      }),
    ).toMatchObject(negative['targets_invalid_json']!);
    expect(
      verifyTufTargetsMetadata({
        root: repo.root2.text,
        targets: repo.targets2.text,
        snapshot: malformed.snapshot_wrong_targets.text,
        timestamp: repo.timestamp2.text,
        expectedRootSha256: repo.root2.sha256,
        now,
        requirePqc: false,
      }),
    ).toMatchObject(negative['snapshot_targets_mismatch']!);
    expect(
      verifyTufSnapshotMetadata({
        root: repo.root1.text,
        snapshot: repo.snapshot1.text,
        previousSnapshot: repo.snapshot2.text,
        expectedRootSha256: repo.root1.sha256,
        now,
        requirePqc: false,
      }),
    ).toMatchObject(negative['snapshot_rollback']!);
    expect(
      verifyTufTimestampMetadata({
        root: repo.root2.text,
        timestamp: malformed.timestamp_wrong_snapshot.text,
        snapshot: repo.snapshot1.text,
        expectedRootSha256: repo.root2.sha256,
        now,
        requirePqc: false,
      }),
    ).toMatchObject(negative['timestamp_snapshot_mismatch']!);
    expect(
      verifyTufTimestampMetadata({
        root: repo.root1.text,
        timestamp: repo.timestamp1.text,
        snapshot: repo.snapshot1.text,
        previousTimestamp: repo.timestamp2.text,
        expectedRootSha256: repo.root1.sha256,
        now,
        requirePqc: false,
      }),
    ).toMatchObject(negative['timestamp_rollback']!);
    expect(
      verifyTufTimestampMetadata({
        root: repo.root2.text,
        timestamp: malformed.tampered_timestamp.text,
        snapshot: repo.snapshot2.text,
        expectedRootSha256: repo.root2.sha256,
        now,
        requirePqc: false,
      }),
    ).toMatchObject(negative['tampered_timestamp']!);
    expect(
      verifyTufTimestampMetadata({
        root: repo.root2.text,
        timestamp: malformed.malformed_signature_timestamp.text,
        snapshot: repo.snapshot2.text,
        expectedRootSha256: repo.root2.sha256,
        now,
        requirePqc: false,
      }),
    ).toMatchObject(negative['malformed_signature_timestamp']!);
    expect(
      verifyTufTimestampMetadata({
        root: repo.root2.text,
        timestamp: malformed.expired_timestamp.text,
        snapshot: repo.snapshot2.text,
        expectedRootSha256: repo.root2.sha256,
        now,
        requirePqc: false,
      }),
    ).toMatchObject(negative['expired_timestamp']!);
  });

  it('runs the staged updater against the external fixture repository', async () => {
    const metaBase = 'https://mirror.example.test/meta/';
    const targetBase = 'https://mirror.example.test/targets/';
    const targetPaths = Object.keys(repo.targets);
    const routes: Record<string, string> = {
      [`${metaBase}2.root.json`]: repo.root2.text,
      [`${metaBase}2.mirrors.json`]: repo.mirrors2.text,
      [`${metaBase}timestamp.json`]: repo.timestamp2.text,
      [`${metaBase}2.snapshot.json`]: repo.snapshot2.text,
      [`${metaBase}2.targets.json`]: repo.targets2.text,
      [`${metaBase}2.skill-targets.json`]: repo.delegated2.text,
    };
    for (const targetPath of targetPaths) {
      const content = repo.targets[targetPath]!.v2;
      const sha = sha256Hex(Buffer.from(content, 'utf8'));
      routes[`${targetBase}${tufConsistentTargetFilename(sha, targetPath)}`] = content;
    }
    const calls: string[] = [];
    const fetchFn: typeof fetch = async (input) => {
      const url =
        input instanceof URL ? input.toString() : typeof input === 'string' ? input : input.url;
      calls.push(url);
      const body = routes[url];
      return body === undefined
        ? new Response('missing', { status: 404 })
        : new Response(body, { status: 200 });
    };
    const update = await updateTufClient({
      root: repo.root1.text,
      mirrors: repo.mirrors1.text,
      expectedRootSha256: repo.root1.sha256,
      targetPaths,
      now,
      requirePqc: false,
      fetchFn,
    });
    expect(update).toMatchObject({
      valid: true,
      reason: 'updated',
      root_version: 2,
      root_sha256: repo.root2.sha256,
      root_updated: true,
      target_paths: targetPaths,
      install_state: {
        repository_id: fixture.repository_id,
      },
    });
    expect(calls).toContain(`${metaBase}2.skill-targets.json`);
    expect(calls).toContain(
      `${targetBase}${tufConsistentTargetFilename(
        sha256Hex(Buffer.from(repo.targets['nested/dir/skill-publication.json']!.v2, 'utf8')),
        'nested/dir/skill-publication.json',
      )}`,
    );
    const staged = createTufStagedUpdate({
      update,
      previousGenerationId: null,
      now,
      requirePqc: false,
    });
    expect(staged).toMatchObject({
      valid: true,
      reason: 'staged',
      repository_id: fixture.repository_id,
      root_version: 2,
      previous_root_sha256: repo.root1.sha256,
      target_paths: [...targetPaths].sort(),
      versions: {
        root: 2,
        targets: 2,
        snapshot: 2,
        timestamp: 2,
        delegated: { 'skill-targets': 2 },
      },
    });
    expect(staged.manifest!.metadata).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ role: 'targets', role_name: 'skill-targets', version: 2 }),
      ]),
    );
    expect(
      verifyTufStagedUpdate({
        manifest: staged.manifest_bytes!,
        files: staged.files!,
        generationId: staged.generation_id,
        now,
        requirePqc: false,
      }),
    ).toMatchObject({
      valid: true,
      reason: 'verified',
      repository_id: fixture.repository_id,
      root_version: 2,
    });
  });
});

describe('external standard updater PEM-key fixture (securesystemslib canonicalization)', () => {
  const fixture = JSON.parse(
    readFileSync(
      new URL('../../../security/tuf-interop-vectors/external-updater-pem-fixtures.json', import.meta.url),
      'utf8',
    ),
  ) as {
    repository_id: string;
    now: string;
    releases: Record<string, {
      root: { text: string; sha256: string };
      targets: { text: string };
      snapshot: { text: string };
      timestamp: { text: string };
      delegated: Record<string, { text: string }>;
    }>;
  };

  it('verifies P-384 and RSA-PSS metadata signed with standard canonical JSON', () => {
    for (const version of ['1', '2'] as const) {
      const release = fixture.releases[version]!;
      expect(
        verifyTufRootMetadata({
          root: release.root.text,
          expectedSha256: release.root.sha256,
          now: fixture.now,
          requirePqc: false,
        }).valid,
      ).toBe(true);
      expect(
        verifyTufTargetsMetadata({
          root: release.root.text,
          targets: release.targets.text,
          snapshot: release.snapshot.text,
          timestamp: release.timestamp.text,
          delegatedRoles: { 'skill-targets': release.delegated['skill-targets']!.text },
          expectedRootSha256: release.root.sha256,
          now: fixture.now,
          requirePqc: false,
        }).valid,
      ).toBe(true);
    }
    const root1 = fixture.releases['1']!.root;
    const root2 = fixture.releases['2']!.root;
    expect(
      verifyTufRootMetadata({
        root: root2.text,
        previousRoot: root1.text,
        expectedSha256: root2.sha256,
        now: fixture.now,
        requirePqc: false,
      }).valid,
    ).toBe(true);
  });

  it('does not accept standard-canonical signatures on non-integer numeric lexemes', () => {
    for (const version of ['1', '2'] as const) {
      const original = fixture.releases[version]!.root.text;
      const mutated = original.replace(
        `"version":${version}`,
        `"version":${version}.0`,
      );
      expect(mutated).not.toBe(original);
      expect(
        verifyTufRootMetadata({
          root: mutated,
          now: fixture.now,
          requirePqc: false,
        }).valid,
      ).toBe(false);
    }
  });
});

describe('external standard updater TAP21 ML-DSA fixture (securesystemslib canonicalization)', () => {
  const fixture = JSON.parse(
    readFileSync(
      new URL('../../../security/tuf-interop-vectors/external-updater-tap21-fixtures.json', import.meta.url),
      'utf8',
    ),
  ) as {
    repository_id: string;
    now: string;
    releases: Record<string, {
      root: { text: string; sha256: string };
      targets: { text: string };
      snapshot: { text: string };
      timestamp: { text: string };
      delegated: Record<string, { text: string }>;
    }>;
  };

  it('verifies TAP21 ML-DSA prehashed metadata with PQC thresholds required', () => {
    for (const version of ['1', '2'] as const) {
      const release = fixture.releases[version]!;
      expect(
        verifyTufRootMetadata({
          root: release.root.text,
          expectedSha256: release.root.sha256,
          now: fixture.now,
          requirePqc: true,
        }).valid,
      ).toBe(true);
      expect(
        verifyTufTargetsMetadata({
          root: release.root.text,
          targets: release.targets.text,
          snapshot: release.snapshot.text,
          timestamp: release.timestamp.text,
          delegatedRoles: { 'skill-targets': release.delegated['skill-targets']!.text },
          expectedRootSha256: release.root.sha256,
          now: fixture.now,
          requirePqc: true,
        }).valid,
      ).toBe(true);
    }
    const root1 = fixture.releases['1']!.root;
    const root2 = fixture.releases['2']!.root;
    expect(
      verifyTufRootMetadata({
        root: root2.text,
        previousRoot: root1.text,
        expectedSha256: root2.sha256,
        now: fixture.now,
        requirePqc: true,
      }).valid,
    ).toBe(true);
    for (const scheme of ['constructor', 'toString', '__proto__']) {
      const parsed = JSON.parse(root1.text) as {
        signed: { keys: Record<string, { scheme: string }> };
      };
      const key = Object.values(parsed.signed.keys)[0]!;
      key.scheme = scheme;
      const mutated = JSON.stringify(parsed);
      const result = verifyTufRootMetadata({
        root: mutated,
        expectedSha256: createHash('sha256').update(mutated, 'utf8').digest('hex'),
        now: fixture.now,
        requirePqc: true,
      });
      expect(result.valid).toBe(false);
      expect(result.reason).toBe('TUF_KEY_ALGORITHM_INVALID');
    }
  });
});

describe('standard canonical JSON string safety', () => {
  it('rejects unpaired surrogate code units and accepts valid pairs', () => {
    expect(() => standardCanonicalJsonString({ value: '\ud800' })).toThrow(
      /unpaired surrogate/,
    );
    expect(() => standardCanonicalJsonString({ '\udc00': true })).toThrow(
      /unpaired surrogate/,
    );
    expect(standardCanonicalJsonString({ value: '\u{1f600}' })).toBe('{"value":"\u{1f600}"}');
  });

  it('rejects floating-point and unsafe integer values in standard canonical JSON', () => {
    expect(() => standardCanonicalJsonString({ n: 1.5 })).toThrow(/safe integer/);
    expect(() => standardCanonicalJsonString({ n: Number.MAX_SAFE_INTEGER + 1 })).toThrow(
      /safe integer/,
    );
  });

  it('derives standard key IDs from keytype, scheme, and keyval only', () => {
    const key = {
      keytype: 'ed25519',
      scheme: 'ed25519',
      keyval: { public: 'ab'.repeat(32) },
      extension: { ignored: true },
    } as TufKey;
    const expected = createHash('sha256')
      .update(
        standardCanonicalJsonString({
          keytype: key.keytype,
          scheme: key.scheme,
          keyval: key.keyval,
        }),
        'utf8',
      )
      .digest('hex');
    expect(computeStandardTufKeyId(key)).toBe(expected);
  });
});
