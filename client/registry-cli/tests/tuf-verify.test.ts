import { execFileSync } from 'node:child_process';
import {
  constants as cryptoConstants,
  createHash,
  generateKeyPairSync,
  sign as signBytes,
  type KeyObject,
} from 'node:crypto';
import { readFileSync } from 'node:fs';
import { chmod, lstat, mkdir, mkdtemp, readdir, readFile, rename, rm, symlink, writeFile } from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { parseArgs, runCli } from '../src/operator.js';
import { runTufCommand as runTufCommandRaw } from '../src/tuf.js';
import {
  beginTufInstallPruneTransaction,
  tufPruneTransactionJournalPath,
} from '../src/tuf-transaction.js';
import {
  canonicalJsonString,
  parseTufInstallState,
  serializeTufInstallState,
  runVerifyTufClientStateCommand as runVerifyTufClientStateCommandRaw,
  runVerifyTufMirrorsCommand as runVerifyTufMirrorsCommandRaw,
  runVerifyTufRootCommand as runVerifyTufRootCommandRaw,
  runVerifyTufSnapshotCommand as runVerifyTufSnapshotCommandRaw,
  runVerifyTufTargetsCommand as runVerifyTufTargetsCommandRaw,
  runVerifyTufTimestampCommand as runVerifyTufTimestampCommandRaw,
  computeStandardTufKeyId,
  isValidTufDelegationPathPattern,
  isValidTufTargetPath,
  selectTufMirrorCandidates as selectTufMirrorCandidatesRaw,
  tufConsistentTargetFilename,
  tufDelegationPathMatches,
  verifyTufMirrorsMetadata as verifyTufMirrorsMetadataRaw,
  verifyTufRootMetadata as verifyTufRootMetadataRaw,
  verifyTufTargetsMetadata as verifyTufTargetsMetadataRaw,
  standardCanonicalJsonString,
  type TufKey,
} from '../src/tuf-verify.js';

const REPOSITORY_ID = 'signet-local-test';
const ROOT_EXPIRES = '2035-01-02T03:04:05Z';
const TARGETS_EXPIRES = '2035-01-01T00:00:00Z';
const SNAPSHOT_EXPIRES = '2034-06-01T00:00:00Z';
const TIMESTAMP_EXPIRES = '2034-01-01T00:00:00Z';
const MIRRORS_EXPIRES = '2034-02-01T00:00:00Z';
const ROTATED_ROOT_EXPIRES = '2036-01-02T03:04:05Z';
const NOW = '2030-01-01T00:00:00Z';
const SHA256_DIGEST = 'ab'.repeat(32);

const runTufCommand: typeof runTufCommandRaw = (env, action, args, options) =>
  runTufCommandRaw(env, action, { 'allow-classical': true, ...args }, options);
const runVerifyTufRootCommand: typeof runVerifyTufRootCommandRaw = (args, options) =>
  runVerifyTufRootCommandRaw({ 'allow-classical': true, ...args }, options);
const runVerifyTufSnapshotCommand: typeof runVerifyTufSnapshotCommandRaw = (args, options) =>
  runVerifyTufSnapshotCommandRaw({ 'allow-classical': true, ...args }, options);
const runVerifyTufTargetsCommand: typeof runVerifyTufTargetsCommandRaw = (args, options) =>
  runVerifyTufTargetsCommandRaw({ 'allow-classical': true, ...args }, options);
const runVerifyTufTimestampCommand: typeof runVerifyTufTimestampCommandRaw = (args, options) =>
  runVerifyTufTimestampCommandRaw({ 'allow-classical': true, ...args }, options);
const runVerifyTufClientStateCommand: typeof runVerifyTufClientStateCommandRaw = (args, options) =>
  runVerifyTufClientStateCommandRaw({ 'allow-classical': true, ...args }, options);
const runVerifyTufMirrorsCommand: typeof runVerifyTufMirrorsCommandRaw = (args, options) =>
  runVerifyTufMirrorsCommandRaw({ 'allow-classical': true, ...args }, options);

type ClassicalDefaultInput = { require_pqc?: boolean };
function withClassicalOptOut<T extends ClassicalDefaultInput, R>(
  fn: (input: T) => R,
): (input: T) => R {
  return (input) => fn({ require_pqc: false, ...input });
}

const selectTufMirrorCandidates = withClassicalOptOut(selectTufMirrorCandidatesRaw);
const verifyTufMirrorsMetadata = withClassicalOptOut(verifyTufMirrorsMetadataRaw);
const verifyTufRootMetadata = withClassicalOptOut(verifyTufRootMetadataRaw);
const verifyTufTargetsMetadata = withClassicalOptOut(verifyTufTargetsMetadataRaw);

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

const tempDirs: string[] = [];

afterEach(async () => {
  for (const dir of tempDirs.splice(0)) {
    await rm(dir, { recursive: true, force: true });
  }
});

function sha256Hex(value: string | Uint8Array): string {
  return createHash('sha256').update(value).digest('hex');
}

type KeyAlgorithm =
  | 'ed25519'
  | 'ed448'
  | 'ecdsa'
  | 'ecdsa-p384'
  | 'rsa'
  | 'ml-dsa-44'
  | 'ml-dsa-65'
  | 'ml-dsa-87';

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
        expected_sha256: root.document_sha256,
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

  it('rejects a root pin mismatch, invalid pins, expiry, and insufficient threshold', () => {
    const repository = createRepository();
    const rootBytes = Buffer.from(repository.root.text, 'utf8');

    expect(
      verifyTufRootMetadata({
        root: rootBytes,
        expected_sha256: 'cd'.repeat(32),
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
        expected_sha256: 'not-a-sha',
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_ROOT_SHA256_INVALID' });
    expect(
      verifyTufRootMetadata({
        root: rootBytes,
        expected_sha256: repository.root.document_sha256,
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
        expected_sha256: belowThreshold.document_sha256,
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
        expected_sha256: rotated.document_sha256,
        previous_root: Buffer.from(repository.root.text, 'utf8'),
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
        previous_root: Buffer.from(repository.root.text, 'utf8'),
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
        previous_root: Buffer.from(repository.root.text, 'utf8'),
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
        previous_root: Buffer.from(repository.root.text, 'utf8'),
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
    expect(
      verifyTufRootMetadata({
        root: Buffer.from(document.replace('"version": 1', '"version": 1, "version": 2'), 'utf8'),
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_DOCUMENT_DUPLICATE_KEY' });
    expect(
      verifyTufRootMetadata({
        root: Buffer.concat([
          Buffer.from([0xef, 0xbb, 0xbf]),
          Buffer.from(document, 'utf8'),
        ]),
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_DOCUMENT_JSON_INVALID' });
    expect(
      verifyTufRootMetadata({
        root: Buffer.from(document, 'utf8'),
        repository_id: 'different-repository',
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
        expected_sha256: optionalRoleRoot.document_sha256,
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
        expected_sha256: mirrorsRoleRoot.document_sha256,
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
        expected_sha256: reusedMirrorsRoot.document_sha256,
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
        expected_sha256: sha256Hex(unpairedText),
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
        expected_sha256: reusedRoleRoot.document_sha256,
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
        expected_sha256: root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: true, reason: 'verified' });
    expect(
      verifyTufTargetsMetadata({
        root: Buffer.from(root.text, 'utf8'),
        targets: Buffer.from(targets.text, 'utf8'),
        expected_root_sha256: root.document_sha256,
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
        expected_sha256: mismatchedCurveRoot.document_sha256,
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
        expected_sha256: mismatchedSchemeRoot.document_sha256,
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
      expected_sha256: wrongDigest.document_sha256,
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
        expected_sha256: invalidDer.document_sha256,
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
        expected_sha256: overlongSignature.document_sha256,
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
        expected_sha256: root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: true, reason: 'verified' });
    expect(
      verifyTufTargetsMetadata({
        root: Buffer.from(root.text, 'utf8'),
        targets: Buffer.from(targets.text, 'utf8'),
        expected_root_sha256: root.document_sha256,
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
        expected_sha256: mismatchedRoot.document_sha256,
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
        expected_sha256: tampered.document_sha256,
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
          expected_sha256: wrongLength.document_sha256,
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
        verifyTufRootMetadata({ root: rootBytes, expected_sha256: root.document_sha256, now: NOW }),
        algorithm,
      ).toMatchObject({ valid: true, reason: 'verified' });
      expect(
        verifyTufTargetsMetadata({
          root: rootBytes,
          targets: Buffer.from(targets.text, 'utf8'),
          expected_root_sha256: root.document_sha256,
          now: NOW,
        }),
        algorithm,
      ).toMatchObject({ valid: true, reason: 'verified' });

      const rawDefault = verifyTufRootMetadataRaw({
        root: rootBytes,
        expected_sha256: root.document_sha256,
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
          expected_sha256: wrongLength.document_sha256,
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
        expected_root_sha256: repository.root.document_sha256,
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
        expected_root_sha256: repository.root.document_sha256,
        previous_targets: Buffer.from(repository.targets.text, 'utf8'),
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
        expected_root_sha256: repository.root.document_sha256,
        previous_targets: Buffer.from(repository.targets.text, 'utf8'),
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
        expected_root_sha256: root.document_sha256,
        now: NOW,
        ...overrides,
      });

    expect(verifyChain()).toMatchObject({
      valid: true,
      reason: 'verified',
      snapshot_document_sha256: snapshot.document_sha256,
      snapshot_version: 1,
      snapshot_expires: SNAPSHOT_EXPIRES,
      timestamp_document_sha256: timestamp.document_sha256,
      timestamp_version: 1,
      timestamp_expires: TIMESTAMP_EXPIRES,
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
        previous_snapshot: Buffer.from(snapshot.text, 'utf8'),
        timestamp: Buffer.from(timestampV2.text, 'utf8'),
        previous_timestamp: Buffer.from(timestamp.text, 'utf8'),
      }),
    ).toMatchObject({
      valid: true,
      checks: {
        snapshot_version_progression_verified: true,
        timestamp_version_progression_verified: true,
      },
    });

    expect(verifyChain({ snapshot: undefined })).toMatchObject({
      valid: false,
      reason: 'TUF_SNAPSHOT_REQUIRED',
    });
    expect(verifyChain({ timestamp: undefined })).toMatchObject({
      valid: false,
      reason: 'TUF_TIMESTAMP_REQUIRED',
    });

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
        expected_root_sha256: legacy.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_SNAPSHOT_TIMESTAMP_UNEXPECTED' });
    expect(
      verifyTufTargetsMetadata({
        root: Buffer.from(legacy.root.text, 'utf8'),
        targets: Buffer.from(legacy.targets.text, 'utf8'),
        previous_snapshot: Buffer.from(snapshot.text, 'utf8'),
        expected_root_sha256: legacy.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_SNAPSHOT_TIMESTAMP_UNEXPECTED' });
    expect(
      verifyTufTargetsMetadata({
        root: Buffer.from(legacy.root.text, 'utf8'),
        targets: Buffer.from(legacy.targets.text, 'utf8'),
        previous_timestamp: Buffer.from(timestamp.text, 'utf8'),
        expected_root_sha256: legacy.root.document_sha256,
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
        previous_snapshot: Buffer.from(snapshot.text, 'utf8'),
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
        previous_timestamp: Buffer.from(timestamp.text, 'utf8'),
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
        expected_root_sha256: 'cd'.repeat(32),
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
        expected_root_sha256: 'bad',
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
        expected_root_sha256: repository.root.document_sha256,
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
        expected_root_sha256: repository.root.document_sha256,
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
        expected_root_sha256: repository.root.document_sha256,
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
        expected_root_sha256: repository.root.document_sha256,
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
        expected_root_sha256: repository.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_TARGETS_EXPIRY_INVALID',
      checks: { targets_expiry_within_root: false },
    });
  });
});

describe('local TUF verification CLI commands', () => {
  async function tempFiles(files: Record<string, string>): Promise<Record<string, string>> {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-verify-cli-'));
    tempDirs.push(dir);
    const paths: Record<string, string> = {};
    for (const [name, content] of Object.entries(files)) {
      const filePath = path.join(dir, name);
      await writeFile(filePath, content, 'utf8');
      paths[name] = filePath;
    }
    return paths;
  }

  it('parses verify tuf-root and verify tuf-targets actions', () => {
    expect(
      parseArgs(['verify', 'tuf-root', '--root', '/tmp/root.json', '--sha256', 'a'.repeat(64)]),
    ).toEqual({
      group: 'verify',
      action: 'tuf-root',
      args: { root: '/tmp/root.json', sha256: 'a'.repeat(64) },
    });
    expect(
      parseArgs([
        'verify',
        'tuf-targets',
        '--root',
        '/tmp/root.json',
        '--root-sha256',
        'a'.repeat(64),
        '--targets',
        '/tmp/targets.json',
      ]),
    ).toEqual({
      group: 'verify',
      action: 'tuf-targets',
      args: {
        root: '/tmp/root.json',
        'root-sha256': 'a'.repeat(64),
        targets: '/tmp/targets.json',
      },
    });
    expect(
      parseArgs([
        'verify',
        'tuf-client-state',
        '--root',
        '/tmp/root.json',
        '--root-sha256',
        'a'.repeat(64),
        '--state',
        '/tmp/state.json',
      ]),
    ).toEqual({
      group: 'verify',
      action: 'tuf-client-state',
      args: {
        root: '/tmp/root.json',
        'root-sha256': 'a'.repeat(64),
        state: '/tmp/state.json',
      },
    });
    expect(
      parseArgs([
        'tuf',
        'client-state',
        'get',
        '--repository-id',
        'signet-demo',
        '--api-token',
        'agk_test',
        '--output',
        '/tmp/state.json',
      ]),
    ).toEqual({
      group: 'tuf',
      action: 'client-state-get',
      args: {
        'repository-id': 'signet-demo',
        'api-token': 'agk_test',
        output: '/tmp/state.json',
      },
    });
    expect(
      parseArgs([
        'tuf',
        'client-state',
        'put',
        '--repository-id',
        'signet-demo',
        '--api-token',
        'agk_test',
        '--state',
        '/tmp/state.json',
        '--expected-revision',
        '2',
      ]),
    ).toEqual({
      group: 'tuf',
      action: 'client-state-put',
      args: {
        'repository-id': 'signet-demo',
        'api-token': 'agk_test',
        state: '/tmp/state.json',
        'expected-revision': '2',
      },
    });
    expect(
      parseArgs([
        'tuf',
        'client-state',
        'clear',
        '--repository-id',
        'signet-demo',
        '--api-token',
        'agk_test',
        '--expected-revision',
        '2',
      ]),
    ).toEqual({
      group: 'tuf',
      action: 'client-state-clear',
      args: {
        'repository-id': 'signet-demo',
        'api-token': 'agk_test',
        'expected-revision': '2',
      },
    });
    expect(() => parseArgs(['tuf', 'client-state', 'bogus'])).toThrow(
      /Usage: registry-operator tuf client-state get\|put\|clear/,
    );
    expect(() => parseArgs(['tuf', 'client-state'])).toThrow(
      /Usage: registry-operator tuf client-state get\|put\|clear/,
    );
  });

  it('runs verify tuf-root with pin or previous root and prints pretty verdict JSON', async () => {
    const repository = createRepository();
    const newRootKey = generateKey('ed25519');
    const rotated = createRootDocument({
      version: 2,
      expires: ROTATED_ROOT_EXPIRES,
      rootKeys: [newRootKey],
      targetsKeys: [repository.targetsKey],
      signers: [repository.rootKey, newRootKey],
    });
    const files = await tempFiles({
      'root.json': repository.root.text,
      'root-v2.json': rotated.text,
    });
    const logs: string[] = [];

    const pinned = await runVerifyTufRootCommand(
      {
        root: files['root.json']!,
        sha256: repository.root.document_sha256,
        now: NOW,
      },
      { log: (line) => logs.push(line) },
    );
    expect(pinned).toMatchObject({ valid: true, reason: 'verified', version: 1 });
    expect(JSON.parse(logs[0]!)).toEqual(pinned);

    const rotatedResult = await runVerifyTufRootCommand(
      {
        root: files['root-v2.json']!,
        'previous-root': files['root.json']!,
        now: NOW,
      },
      { log: (line) => logs.push(line) },
    );
    expect(rotatedResult).toMatchObject({
      valid: true,
      reason: 'verified',
      version: 2,
      checks: { old_root_threshold_verified: true },
    });
  });

  it('runs verify tuf-targets with root pin and previous targets', async () => {
    const repository = createRepository();
    const targetsV2 = createTargetsDocument({
      root: repository.root,
      targetsKeys: [repository.targetsKey],
      version: 2,
    });
    const files = await tempFiles({
      'root.json': repository.root.text,
      'targets.json': repository.targets.text,
      'targets-v2.json': targetsV2.text,
    });
    const logs: string[] = [];

    const result = await runVerifyTufTargetsCommand(
      {
        root: files['root.json']!,
        'root-sha256': repository.root.document_sha256,
        targets: files['targets-v2.json']!,
        'previous-targets': files['targets.json']!,
        now: NOW,
      },
      { log: (line) => logs.push(line) },
    );

    expect(result).toMatchObject({
      valid: true,
      reason: 'verified',
      version: 2,
      checks: { version_progression_verified: true },
    });
    expect(JSON.parse(logs[0]!)).toEqual(result);
  });

  it('runs verify tuf-targets with snapshot/timestamp chain files and progression', async () => {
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
    const timestamp = createTimestampDocument({ root, snapshot, timestampKeys: [timestampKey] });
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
    const files = await tempFiles({
      'root.json': root.text,
      'targets.json': targets.text,
      'snapshot.json': snapshot.text,
      'snapshot-v2.json': snapshotV2.text,
      'timestamp.json': timestamp.text,
      'timestamp-v2.json': timestampV2.text,
    });
    const logs: string[] = [];

    const result = await runVerifyTufTargetsCommand(
      {
        root: files['root.json']!,
        'root-sha256': root.document_sha256,
        targets: files['targets.json']!,
        snapshot: files['snapshot-v2.json']!,
        'previous-snapshot': files['snapshot.json']!,
        timestamp: files['timestamp-v2.json']!,
        'previous-timestamp': files['timestamp.json']!,
        now: NOW,
      },
      { log: (line) => logs.push(line) },
    );
    expect(result).toMatchObject({
      valid: true,
      reason: 'verified',
      snapshot_version: 2,
      timestamp_version: 2,
      checks: {
        snapshot_threshold_verified: true,
        snapshot_targets_binding_verified: true,
        snapshot_version_progression_verified: true,
        timestamp_threshold_verified: true,
        timestamp_snapshot_binding_verified: true,
        timestamp_version_progression_verified: true,
      },
    });
    expect(JSON.parse(logs[0]!)).toEqual(result);

    await expect(
      runVerifyTufTargetsCommand(
        {
          root: files['root.json']!,
          'root-sha256': root.document_sha256,
          targets: files['targets.json']!,
          now: NOW,
        },
        { log: () => {} },
      ),
    ).rejects.toThrow(/TUF_SNAPSHOT_REQUIRED/);
  });

  it('prints invalid verdicts and exits non-zero on verification failures', async () => {
    const repository = createRepository();
    const files = await tempFiles({ 'root.json': repository.root.text });
    const logs: string[] = [];

    await expect(
      runVerifyTufRootCommand(
        {
          root: files['root.json']!,
          sha256: 'cd'.repeat(32),
          now: NOW,
        },
        { log: (line) => logs.push(line) },
      ),
    ).rejects.toThrow(/TUF root verification failed: TUF_ROOT_SHA256_MISMATCH/);
    expect(JSON.parse(logs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_ROOT_SHA256_MISMATCH',
    });

    await expect(
      runVerifyTufTargetsCommand(
        {
          root: files['root.json']!,
          'root-sha256': 'cd'.repeat(32),
          targets: files['root.json']!,
          now: NOW,
        },
        { log: (line) => logs.push(line) },
      ),
    ).rejects.toThrow(/TUF targets verification failed: TUF_ROOT_SHA256_MISMATCH/);
  });

  it('validates arguments and file reads before verification', async () => {
    const repository = createRepository();
    const files = await tempFiles({ 'root.json': repository.root.text });
    const logs: string[] = [];

    const rootInvalidCases: Array<{
      args: Record<string, string | boolean | string[] | undefined>;
      message: RegExp;
    }> = [
      { args: {}, message: /Usage: registry-operator verify tuf-root.*missing required --root/ },
      {
        args: { root: files['root.json']! },
        message: /provide --sha256 or --previous-root/,
      },
      {
        args: { root: true, sha256: 'a'.repeat(64) },
        message: /--root requires a non-empty value/,
      },
      {
        args: { root: files['root.json']!, sha256: 'ABC' },
        message: /--sha256 must be 64 lowercase hex characters/,
      },
      {
        args: { root: files['root.json']!, sha256: 'a'.repeat(64), 'repository-id': 'x' },
        message: /--repository-id must be/,
      },
      {
        args: { root: files['root.json']!, sha256: 'a'.repeat(64), now: '2030-01-01' },
        message: /--now must be a valid UTC timestamp/,
      },
      {
        args: { root: files['root.json']!, sha256: 'a'.repeat(64), 'previous-root': true },
        message: /--previous-root requires a non-empty value/,
      },
    ];
    for (const testCase of rootInvalidCases) {
      await expect(
        runVerifyTufRootCommand(testCase.args, { log: (line) => logs.push(line) }),
      ).rejects.toThrow(testCase.message);
    }

    const targetsInvalidCases: Array<{
      args: Record<string, string | boolean | string[] | undefined>;
      message: RegExp;
    }> = [
      {
        args: {},
        message: /Usage: registry-operator verify tuf-targets.*missing required --root/,
      },
      {
        args: { root: files['root.json']! },
        message: /missing required --root-sha256/,
      },
      {
        args: { root: files['root.json']!, 'root-sha256': 'a'.repeat(64) },
        message: /missing required --targets/,
      },
      {
        args: {
          root: files['root.json']!,
          'root-sha256': 'A'.repeat(64),
          targets: files['root.json']!,
        },
        message: /--root-sha256 must be 64 lowercase hex characters/,
      },
      {
        args: {
          root: files['root.json']!,
          'root-sha256': 'a'.repeat(64),
          targets: files['root.json']!,
          'previous-targets': true,
        },
        message: /--previous-targets requires a non-empty value/,
      },
    ];
    for (const testCase of targetsInvalidCases) {
      await expect(
        runVerifyTufTargetsCommand(testCase.args, { log: (line) => logs.push(line) }),
      ).rejects.toThrow(testCase.message);
    }

    await expect(
      runVerifyTufRootCommand(
        {
          root: path.join(path.dirname(files['root.json']!), 'missing.json'),
          sha256: 'a'.repeat(64),
        },
        { log: (line) => logs.push(line) },
      ),
    ).rejects.toThrow(/Unable to read --root file/);
    expect(logs).toHaveLength(0);
  });

  it('dispatches verify tuf-root through runCli without network access', async () => {
    const repository = createRepository();
    const files = await tempFiles({ 'root.json': repository.root.text });
    const originalLog = console.log;
    const originalEnvOrigin = process.env.API_ORIGIN;
    const logs: unknown[] = [];
    console.log = (value?: unknown) => {
      logs.push(value);
    };
    process.env.API_ORIGIN = 'https://api.example.test';
    try {
      await runCli([
        'verify',
        'tuf-root',
        '--root',
        files['root.json']!,
        '--sha256',
        repository.root.document_sha256,
        '--now',
        NOW,
        '--allow-classical',
      ]);
    } finally {
      console.log = originalLog;
      if (originalEnvOrigin === undefined) delete process.env.API_ORIGIN;
      else process.env.API_ORIGIN = originalEnvOrigin;
    }
    expect(JSON.parse(String(logs[0]))).toMatchObject({
      valid: true,
      reason: 'verified',
      version: 1,
    });
  });
});

describe('TUF consistent snapshots and delegation CLI verification', () => {
  async function localFiles(files: Record<string, string>): Promise<Record<string, string>> {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-delegated-'));
    tempDirs.push(dir);
    const paths: Record<string, string> = {};
    for (const [name, content] of Object.entries(files)) {
      const filePath = path.join(dir, name);
      await writeFile(filePath, content, 'utf8');
      paths[name] = filePath;
    }
    return paths;
  }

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
    const targets = createTargetsDocument({
      root,
      targetsKeys: [targetsKey],
      targets: {},
      delegations: {
        keys: { [delegatedKeyId]: delegatedKey.key },
        roles: [{
          name: 'skill-targets',
          keyids: [delegatedKeyId],
          threshold: 1,
          terminating: false,
          paths: ['skill-*.json'],
        }],
      },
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

  it('reports consistent_snapshot and rejects root downgrade offline', () => {
    const rootKey = generateKey('ed25519');
    const consistentRoot = createRootDocument({
      rootKeys: [rootKey],
      targetsKeys: [generateKey('ecdsa')],
      consistent_snapshot: true,
    });
    expect(
      verifyTufRootMetadata({
        root: Buffer.from(consistentRoot.text, 'utf8'),
        expected_sha256: consistentRoot.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({
      valid: true,
      consistent_snapshot: true,
      checks: { consistent_snapshot_preserved: null },
    });

    const previous = createRootDocument({
      rootKeys: [rootKey],
      targetsKeys: [generateKey('ecdsa')],
      consistent_snapshot: true,
    });
    const downgraded = createRootDocument({
      rootKeys: [rootKey],
      targetsKeys: [generateKey('ecdsa')],
      consistent_snapshot: false,
      version: 2,
      expires: ROTATED_ROOT_EXPIRES,
    });
    expect(
      verifyTufRootMetadata({
        root: Buffer.from(downgraded.text, 'utf8'),
        previous_root: Buffer.from(previous.text, 'utf8'),
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_CONSISTENT_SNAPSHOT_DOWNGRADE',
      checks: { consistent_snapshot_preserved: false },
    });
  });

  it('verifies delegated roles and requires snapshot bindings', () => {
    const repo = createDelegatedRepository();
    const verify = (overrides: Record<string, unknown> = {}) =>
      verifyTufTargetsMetadata({
        root: Buffer.from(repo.root.text, 'utf8'),
        targets: Buffer.from(repo.targets.text, 'utf8'),
        snapshot: Buffer.from(repo.snapshot.text, 'utf8'),
        timestamp: Buffer.from(repo.timestamp.text, 'utf8'),
        delegated_roles: { 'skill-targets': Buffer.from(repo.delegated.text, 'utf8') },
        expected_root_sha256: repo.root.document_sha256,
        now: NOW,
        ...overrides,
      });
    expect(verify()).toMatchObject({
      valid: true,
      reason: 'verified',
      checks: { delegated_roles_verified: true },
      delegated_roles: [expect.objectContaining({ role_name: 'skill-targets', version: 1 })],
    });
    expect(verify({ delegated_roles: undefined })).toMatchObject({
      valid: false,
      reason: 'TUF_DELEGATED_METADATA_REQUIRED',
      checks: { delegated_roles_verified: false },
    });
    const wrongRole = createTargetsDocument({
      root: repo.root,
      targetsKeys: [repo.delegatedKey],
      targets: { 'skill-publication.json': makeTarget() },
      role_name: 'other-role',
    });
    expect(verify({ delegated_roles: { 'skill-targets': Buffer.from(wrongRole.text, 'utf8') } })).toMatchObject({
      valid: false,
      reason: 'TUF_DELEGATED_ROLE_MISMATCH',
    });
    const missingSnapshotMeta = createSnapshotDocument({
      root: repo.root,
      targets: repo.targets,
      snapshotKeys: [repo.snapshotKey],
    });
    const missingMetaTimestamp = createTimestampDocument({
      root: repo.root,
      snapshot: missingSnapshotMeta,
      timestampKeys: [repo.timestampKey],
    });
    expect(
      verify({ snapshot: Buffer.from(missingSnapshotMeta.text, 'utf8'), timestamp: Buffer.from(missingMetaTimestamp.text, 'utf8') }),
    ).toMatchObject({ valid: false, reason: 'TUF_SNAPSHOT_ROLE_SET_MISMATCH' });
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
    const bytes = (text: string) => Buffer.from(text, 'utf8');
    const verifyUpdated = (overrides: Record<string, unknown> = {}) =>
      verifyTufTargetsMetadata({
        root: bytes(repo.root.text),
        targets: bytes(repo.targets.text),
        snapshot: bytes(updatedSnapshot.text),
        timestamp: bytes(updatedTimestamp.text),
        delegated_roles: { 'skill-targets': bytes(updatedDelegated.text) },
        previous_delegated_roles: { 'skill-targets': bytes(repo.delegated.text) },
        expected_root_sha256: repo.root.document_sha256,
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
    expect(verifyUpdated({ previous_delegated_roles: undefined })).toMatchObject({
      valid: true,
      checks: { delegated_version_progression_verified: null },
    });
    expect(
      verifyUpdated({
        previous_delegated_roles: { 'skill-targets': bytes(updatedDelegated.text) },
      }),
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
        previous_delegated_roles: { 'skill-targets': bytes(equivocatingDelegated.text) },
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
        root: bytes(repo.root.text),
        targets: bytes(repo.targets.text),
        snapshot: bytes(skippedSnapshot.text),
        timestamp: bytes(skippedTimestamp.text),
        delegated_roles: { 'skill-targets': bytes(skippedDelegated.text) },
        previous_delegated_roles: { 'skill-targets': bytes(repo.delegated.text) },
        expected_root_sha256: repo.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_VERSION_ROLLBACK',
      checks: {
        delegated_roles_verified: true,
        delegated_version_progression_verified: false,
      },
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
        previous_delegated_roles: { 'skill-targets': bytes(wrongPreviousRole.text) },
      }),
    ).toMatchObject({
      valid: false,
      reason: 'TUF_DELEGATED_ROLE_MISMATCH',
      checks: { delegated_version_progression_verified: false },
    });
    expect(
      verifyUpdated({ previous_delegated_roles: { root: bytes(repo.delegated.text) } }),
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
        root: bytes(repo.root.text),
        targets: bytes(plainTargets.text),
        snapshot: bytes(plainSnapshot.text),
        timestamp: bytes(plainTimestamp.text),
        previous_delegated_roles: { 'skill-targets': bytes(repo.delegated.text) },
        expected_root_sha256: repo.root.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({
      valid: true,
      checks: {
        delegated_roles_verified: null,
        delegated_version_progression_verified: true,
      },
    });
  });

  it('reads --delegated-role files and rejects malformed flags', async () => {
    const repo = createDelegatedRepository();
    const files = await localFiles({
      'root.json': repo.root.text,
      'targets.json': repo.targets.text,
      'delegated.json': repo.delegated.text,
      'snapshot.json': repo.snapshot.text,
      'timestamp.json': repo.timestamp.text,
    });
    const logs: string[] = [];
    const result = await runVerifyTufTargetsCommand(
      {
        root: files['root.json']!,
        'root-sha256': repo.root.document_sha256,
        targets: files['targets.json']!,
        snapshot: files['snapshot.json']!,
        timestamp: files['timestamp.json']!,
        'delegated-role': `skill-targets=${files['delegated.json']!}`,
        now: NOW,
      },
      { log: (line) => logs.push(line) },
    );
    expect(result).toMatchObject({
      valid: true,
      reason: 'verified',
      checks: { delegated_roles_verified: true },
      delegated_roles: [expect.objectContaining({ role_name: 'skill-targets' })],
    });
    expect(JSON.parse(logs[0]!)).toEqual(result);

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
    const updatedFiles = await localFiles({
      'delegated-v2.json': updatedDelegated.text,
      'snapshot-v2.json': updatedSnapshot.text,
      'timestamp-v2.json': updatedTimestamp.text,
    });
    const progressedLogs: string[] = [];
    const progressed = await runVerifyTufTargetsCommand(
      {
        root: files['root.json']!,
        'root-sha256': repo.root.document_sha256,
        targets: files['targets.json']!,
        snapshot: updatedFiles['snapshot-v2.json']!,
        timestamp: updatedFiles['timestamp-v2.json']!,
        'delegated-role': `skill-targets=${updatedFiles['delegated-v2.json']!}`,
        'previous-delegated-role': `skill-targets=${files['delegated.json']!}`,
        now: NOW,
      },
      { log: (line) => progressedLogs.push(line) },
    );
    expect(progressed).toMatchObject({
      valid: true,
      reason: 'verified',
      checks: {
        delegated_roles_verified: true,
        delegated_version_progression_verified: true,
      },
    });
    expect(JSON.parse(progressedLogs[0]!)).toEqual(progressed);

    await expect(
      runVerifyTufTargetsCommand(
        {
          root: files['root.json']!,
          'root-sha256': repo.root.document_sha256,
          targets: files['targets.json']!,
          snapshot: files['snapshot.json']!,
          timestamp: files['timestamp.json']!,
          now: NOW,
        },
        { log: () => {} },
      ),
    ).rejects.toThrow(/TUF_DELEGATED_METADATA_REQUIRED/);

    for (const flag of ['delegated-role', 'previous-delegated-role'] as const) {
      for (const bad of ['missing-equals', 'root=file.json', 'Bad=file.json', '=file.json', 'name=']) {
        await expect(
          runVerifyTufTargetsCommand(
            {
              root: files['root.json']!,
              'root-sha256': repo.root.document_sha256,
              targets: files['targets.json']!,
              [flag]: bad,
              now: NOW,
            },
            { log: () => {} },
          ),
        ).rejects.toThrow(new RegExp(`--${flag}`));
      }
    }
  });
});

describe('TUF mirrors CLI verification', () => {
  async function localFiles(files: Record<string, string>): Promise<Record<string, string>> {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-mirrors-'));
    tempDirs.push(dir);
    const paths: Record<string, string> = {};
    for (const [name, content] of Object.entries(files)) {
      const filePath = path.join(dir, name);
      await writeFile(filePath, content, 'utf8');
      paths[name] = filePath;
    }
    return paths;
  }

  function createMirrorsRepository(algorithm: KeyAlgorithm = 'ed25519') {
    const rootKey = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const mirrorsKey = generateKey(algorithm);
    const root = createRootDocument({
      rootKeys: [rootKey],
      targetsKeys: [targetsKey],
      mirrorsKeys: [mirrorsKey],
    });
    const mirrors = createMirrorsDocument({ root, mirrorsKeys: [mirrorsKey] });
    return { rootKey, targetsKey, mirrorsKey, root, mirrors };
  }

  it('parses verify tuf-mirrors action', () => {
    expect(
      parseArgs([
        'verify',
        'tuf-mirrors',
        '--root',
        '/tmp/root.json',
        '--root-sha256',
        'a'.repeat(64),
        '--mirrors',
        '/tmp/mirrors.json',
      ]),
    ).toEqual({
      group: 'verify',
      action: 'tuf-mirrors',
      args: {
        root: '/tmp/root.json',
        'root-sha256': 'a'.repeat(64),
        mirrors: '/tmp/mirrors.json',
      },
    });
  });

  it.each(['ed25519', 'ecdsa', 'ecdsa-p384', 'ml-dsa-65'] as const)(
    'verifies pinned %s mirrors metadata',
    (algorithm) => {
      const repo = createMirrorsRepository(algorithm);
      expect(
        verifyTufMirrorsMetadata({
          root: Buffer.from(repo.root.text, 'utf8'),
          mirrors: Buffer.from(repo.mirrors.text, 'utf8'),
          expected_root_sha256: repo.root.document_sha256,
          now: NOW,
        }),
      ).toMatchObject({ valid: true, reason: 'verified' });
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
        root: Buffer.from(root.text, 'utf8'),
        mirrors: Buffer.from(mirrors.text, 'utf8'),
        expected_root_sha256: root.document_sha256,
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
        root: Buffer.from(dualText, 'utf8'),
        expected_sha256: sha256Hex(dualText),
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
        root: Buffer.from(reusedKeyRoot.text, 'utf8'),
        expected_sha256: reusedKeyRoot.document_sha256,
        now: NOW,
      }),
    ).toMatchObject({ valid: false, reason: 'TUF_ROLE_KEY_REUSE' });
  });

  it('verifies mirrors files with root pin and previous mirrors progression', async () => {
    const repo = createMirrorsRepository();
    const second = createMirrorsDocument({
      root: repo.root,
      mirrorsKeys: [repo.mirrorsKey],
      version: 2,
      mirrors: [makeMirrorEntry({ urlbase: 'https://mirror-2.example.test' })],
    });
    const conflict = createMirrorsDocument({
      root: repo.root,
      mirrorsKeys: [repo.mirrorsKey],
      version: 1,
      mirrors: [makeMirrorEntry({ urlbase: 'https://other.example.test' })],
    });
    const skipped = createMirrorsDocument({
      root: repo.root,
      mirrorsKeys: [repo.mirrorsKey],
      version: 3,
    });
    const files = await localFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
      'mirrors-v2.json': second.text,
      'mirrors-conflict.json': conflict.text,
      'mirrors-v3.json': skipped.text,
    });
    const logs: string[] = [];

    const result = await runVerifyTufMirrorsCommand(
      {
        root: files['root.json']!,
        'root-sha256': repo.root.document_sha256,
        mirrors: files['mirrors-v2.json']!,
        'previous-mirrors': files['mirrors.json']!,
        now: NOW,
      },
      { log: (line) => logs.push(line) },
    );
    expect(result).toMatchObject({
      valid: true,
      role: 'mirrors',
      reason: 'verified',
      version: 2,
      root_version: 1,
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
        version_progression_verified: true,
      },
    });
    expect(JSON.parse(logs[0]!)).toEqual(result);

    expect(
      verifyTufMirrorsMetadata({
        root: Buffer.from(repo.root.text, 'utf8'),
        mirrors: Buffer.from(repo.mirrors.text, 'utf8'),
        expected_root_sha256: repo.root.document_sha256,
        previous_mirrors: Buffer.from(repo.mirrors.text, 'utf8'),
        now: NOW,
      }),
    ).toMatchObject({
      valid: true,
      checks: { version_progression_verified: true },
    });

    const replay = await runVerifyTufMirrorsCommand(
      {
        root: files['root.json']!,
        'root-sha256': repo.root.document_sha256,
        mirrors: files['mirrors.json']!,
        'previous-mirrors': files['mirrors.json']!,
        now: NOW,
      },
      { log: () => {} },
    );
    expect(replay).toMatchObject({
      valid: true,
      version: 1,
      checks: { version_progression_verified: true },
    });

    await expect(
      runVerifyTufMirrorsCommand(
        {
          root: files['root.json']!,
          'root-sha256': repo.root.document_sha256,
          mirrors: files['mirrors-conflict.json']!,
          'previous-mirrors': files['mirrors.json']!,
          now: NOW,
        },
        { log: () => {} },
      ),
    ).rejects.toThrow(/TUF_VERSION_CONFLICT/);
    await expect(
      runVerifyTufMirrorsCommand(
        {
          root: files['root.json']!,
          'root-sha256': repo.root.document_sha256,
          mirrors: files['mirrors-v3.json']!,
          'previous-mirrors': files['mirrors.json']!,
          now: NOW,
        },
        { log: () => {} },
      ),
    ).rejects.toThrow(/TUF_VERSION_ROLLBACK/);
  });

  it('validates mirrors arguments, rejects failed verification, and reports each failure reason', async () => {
    const repo = createMirrorsRepository();
    const files = await localFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
      'bad-root-binding.json': createMirrorsDocument({
        root: repo.root,
        mirrorsKeys: [repo.mirrorsKey],
        rootVersion: 2,
      }).text,
    });
    const logs: string[] = [];
    const invalidCases: Array<{
      args: Record<string, string | boolean | string[] | undefined>;
      message: RegExp;
    }> = [
      { args: {}, message: /Usage: registry-operator verify tuf-mirrors.*missing required --root/ },
      {
        args: { root: files['root.json']! },
        message: /missing required --root-sha256/,
      },
      {
        args: { root: files['root.json']!, 'root-sha256': 'a'.repeat(64) },
        message: /missing required --mirrors/,
      },
      {
        args: {
          root: files['root.json']!,
          'root-sha256': 'A'.repeat(64),
          mirrors: files['mirrors.json']!,
        },
        message: /--root-sha256 must be 64 lowercase hex characters/,
      },
      {
        args: {
          root: files['root.json']!,
          'root-sha256': repo.root.document_sha256,
          mirrors: files['mirrors.json']!,
          'previous-mirrors': true,
        },
        message: /--previous-mirrors requires a non-empty value/,
      },
    ];
    for (const testCase of invalidCases) {
      await expect(
        runVerifyTufMirrorsCommand(testCase.args, { log: (line) => logs.push(line) }),
      ).rejects.toThrow(testCase.message);
    }
    expect(logs).toHaveLength(0);

    await expect(
      runVerifyTufMirrorsCommand(
        {
          root: files['root.json']!,
          'root-sha256': repo.root.document_sha256,
          mirrors: files['bad-root-binding.json']!,
          now: NOW,
        },
        { log: () => {} },
      ),
    ).rejects.toThrow(/TUF mirrors verification failed: TUF_MIRRORS_ROOT_MISMATCH/);

    await expect(
      runVerifyTufMirrorsCommand(
        {
          root: files['root.json']!,
          'root-sha256': 'cd'.repeat(32),
          mirrors: files['mirrors.json']!,
          now: NOW,
        },
        { log: () => {} },
      ),
    ).rejects.toThrow(/TUF mirrors verification failed: TUF_ROOT_SHA256_MISMATCH/);

    await expect(
      runVerifyTufMirrorsCommand(
        {
          root: files['root.json']!,
          'root-sha256': repo.root.document_sha256,
          mirrors: path.join(path.dirname(files['mirrors.json']!), 'missing.json'),
          now: NOW,
        },
        { log: () => {} },
      ),
    ).rejects.toThrow(/Unable to read --mirrors file/);
  });

  it('enforces multi-key thresholds, root rotation binding, and URL validation', () => {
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
        root: Buffer.from(rootDoc.text, 'utf8'),
        mirrors: Buffer.from(mirrorsDoc.text, 'utf8'),
        expected_root_sha256: rootDoc.document_sha256,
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
    });
    const valid = createMirrorsDocument({
      root,
      mirrorsKeys: [mirrorKeyA, mirrorKeyB],
    });
    expect(verify(root, valid)).toMatchObject({
      valid: true,
      threshold: 2,
      valid_signature_count: 2,
    });

    // Sign with both the old and new root keys for a valid dual-threshold rotation.
    const newRootKey = generateKey('ed25519');
    const properlyRotated = createRootDocument({
      version: 2,
      expires: ROTATED_ROOT_EXPIRES,
      rootKeys: [newRootKey],
      targetsKeys: [targetsKey],
      mirrorsKeys: [mirrorKeyA, mirrorKeyB],
      mirrorsThreshold: 2,
      signers: [rootKey, newRootKey],
    });
    expect(verify(properlyRotated, valid)).toMatchObject({
      valid: false,
      reason: 'TUF_MIRRORS_ROOT_MISMATCH',
      checks: { root_binding_verified: false },
    });
    const reissued = createMirrorsDocument({
      root: properlyRotated,
      mirrorsKeys: [mirrorKeyA, mirrorKeyB],
      version: 2,
    });
    expect(verify(properlyRotated, reissued)).toMatchObject({
      valid: true,
      root_version: 2,
      version: 2,
    });

    for (const urlbase of [
      'https://exa|mple.test',
      'https://exa%mple.test',
      'https://999.999.999.999/x',
      'http:///example.com',
      'https:////example.com',
    ]) {
      const invalid = createMirrorsDocument({
        root,
        mirrorsKeys: [mirrorKeyA, mirrorKeyB],
        mirrors: [makeMirrorEntry({ urlbase })],
      });
      expect(verify(root, invalid)).toMatchObject({
        valid: false,
        reason: 'TUF_MIRROR_INVALID',
      });
    }
  });

  it('selects ordered mirror candidates with --select-kind and --select-path', async () => {
    const repo = createMirrorsRepository();
    const mirrorsDoc = createMirrorsDocument({
      root: repo.root,
      mirrorsKeys: [repo.mirrorsKey],
      mirrors: [
        makeMirrorEntry({
          urlbase: 'https://mirror-a.example.test/signet/',
          metapath: 'meta/',
          targetspath: 'targets/',
          metacontent: ['*.json'],
          targetscontent: ['skill-*.json'],
          custom: { region: 'a' },
        }),
        makeMirrorEntry({
          urlbase: 'https://mirror-b.example.test',
          metapath: '',
          targetspath: '',
          metacontent: ['*.json'],
          targetscontent: ['*.json'],
          custom: { region: 'b' },
        }),
      ],
    });
    const files = await localFiles({
      'root.json': repo.root.text,
      'mirrors.json': mirrorsDoc.text,
    });
    const logs: string[] = [];
    const metadata = await runVerifyTufMirrorsCommand(
      {
        root: files['root.json']!,
        'root-sha256': repo.root.document_sha256,
        mirrors: files['mirrors.json']!,
        'select-kind': 'metadata',
        'select-path': '2.targets.json',
        now: NOW,
      },
      { log: (line) => logs.push(line) },
    );
    expect(metadata).toMatchObject({
      valid: true,
      role: 'mirrors',
      reason: 'selected',
      kind: 'metadata',
      path: '2.targets.json',
      candidates: [
        {
          mirror_index: 0,
          url: 'https://mirror-a.example.test/signet/meta/2.targets.json',
          matched_pattern: '*.json',
          custom: { region: 'a' },
        },
        {
          mirror_index: 1,
          url: 'https://mirror-b.example.test/2.targets.json',
          matched_pattern: '*.json',
          custom: { region: 'b' },
        },
      ],
    });
    expect(JSON.parse(logs[0]!)).toEqual(metadata);

    expect(
      await runVerifyTufMirrorsCommand(
        {
          root: files['root.json']!,
          'root-sha256': repo.root.document_sha256,
          mirrors: files['mirrors.json']!,
          'select-kind': 'target',
          'select-path': 'skill-demo.json',
          now: NOW,
        },
        { log: () => {} },
      ),
    ).toMatchObject({
      valid: true,
      reason: 'selected',
      candidates: [
        {
          mirror_index: 0,
          url: 'https://mirror-a.example.test/signet/targets/skill-demo.json',
          matched_pattern: 'skill-*.json',
        },
        {
          mirror_index: 1,
          url: 'https://mirror-b.example.test/skill-demo.json',
          matched_pattern: '*.json',
        },
      ],
    });

    expect(
      selectTufMirrorCandidates({
        root: Buffer.from(repo.root.text, 'utf8'),
        mirrors: Buffer.from(mirrorsDoc.text, 'utf8'),
        expected_root_sha256: repo.root.document_sha256,
        kind: 'metadata',
        path: 'root.json',
        now: NOW,
      }),
    ).toMatchObject({ valid: true, candidates: [{ mirror_index: 0 }, { mirror_index: 1 }] });

    await expect(
      runVerifyTufMirrorsCommand(
        {
          root: files['root.json']!,
          'root-sha256': repo.root.document_sha256,
          mirrors: files['mirrors.json']!,
          'select-kind': 'target',
          'select-path': 'other.bin',
          now: NOW,
        },
        { log: () => {} },
      ),
    ).rejects.toThrow(/TUF mirror selection failed: TUF_MIRROR_NOT_FOUND/);
    await expect(
      runVerifyTufMirrorsCommand(
        {
          root: files['root.json']!,
          'root-sha256': repo.root.document_sha256,
          mirrors: files['mirrors.json']!,
          'select-kind': 'metadata',
          'select-path': '../root.json',
          now: NOW,
        },
        { log: () => {} },
      ),
    ).rejects.toThrow(/TUF mirror selection failed: TUF_MIRROR_SELECTION_INVALID/);
    await expect(
      runVerifyTufMirrorsCommand(
        {
          root: files['root.json']!,
          'root-sha256': repo.root.document_sha256,
          mirrors: files['mirrors.json']!,
          'select-kind': 'metadata',
          now: NOW,
        },
        { log: () => {} },
      ),
    ).rejects.toThrow(/--select-kind and --select-path must be provided together/);
    await expect(
      runVerifyTufMirrorsCommand(
        {
          root: files['root.json']!,
          'root-sha256': repo.root.document_sha256,
          mirrors: files['mirrors.json']!,
          'select-path': 'root.json',
          now: NOW,
        },
        { log: () => {} },
      ),
    ).rejects.toThrow(/--select-kind and --select-path must be provided together/);
    await expect(
      runVerifyTufMirrorsCommand(
        {
          root: files['root.json']!,
          'root-sha256': repo.root.document_sha256,
          mirrors: files['mirrors.json']!,
          'select-kind': 'metadata',
          'select-path': 'nested/root.json',
          now: NOW,
        },
        { log: () => {} },
      ),
    ).rejects.toThrow(/TUF mirror selection failed: TUF_MIRROR_NOT_FOUND/);
    await expect(
      runVerifyTufMirrorsCommand(
        {
          root: files['root.json']!,
          'root-sha256': repo.root.document_sha256,
          mirrors: files['mirrors.json']!,
          'select-kind': 'bogus',
          'select-path': 'root.json',
          now: NOW,
        },
        { log: () => {} },
      ),
    ).rejects.toThrow(/--select-kind must be metadata or target/);
  });

  it('matches adversarial glob patterns in linear time and verifies before selection', () => {
    const repo = createMirrorsRepository();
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
        root: Buffer.from(repo.root.text, 'utf8'),
        mirrors: Buffer.from(backtracking.text, 'utf8'),
        expected_root_sha256: repo.root.document_sha256,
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
        root: Buffer.from(repo.root.text, 'utf8'),
        mirrors: Buffer.from(wrongSigner.text, 'utf8'),
        expected_root_sha256: repo.root.document_sha256,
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

describe('TUF fetch CLI command', () => {
  const cliEnv = {
    API_ORIGIN: 'https://api.example.test',
    MCP_ORIGIN: 'https://mcp.example.test',
    WEBAPP_ORIGIN: 'https://webapp.example.test',
    REPO_ROOT: '/tmp/signet',
    API_ENV_FILE: '/tmp/api.env',
    WEBAPP_ENV_FILE: '/tmp/webapp.env',
    MCP_ENV_FILE: '/tmp/mcp.env',
  };

  async function localFetchFiles(files: Record<string, string>): Promise<Record<string, string>> {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-fetch-'));
    tempDirs.push(dir);
    const paths: Record<string, string> = {};
    for (const [name, content] of Object.entries(files)) {
      const filePath = path.join(dir, name);
      await writeFile(filePath, content, 'utf8');
      paths[name] = filePath;
    }
    return paths;
  }

  function createFetchMirrorsRepository() {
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
          urlbase: 'https://mirror-a.example.test/',
          metapath: 'meta/',
          targetspath: 'targets/',
          metacontent: ['*.json'],
          targetscontent: ['*.json'],
          custom: { region: 'a' },
        }),
        makeMirrorEntry({
          urlbase: 'https://mirror-b.example.test',
          metapath: 'meta/',
          targetspath: 'targets/',
          metacontent: ['*.json'],
          targetscontent: ['*.json'],
          custom: { region: 'b' },
        }),
      ],
    });
    return { rootKey, targetsKey, mirrorsKey, root, mirrors };
  }

  it('fetches a mirrored resource through verified candidates and writes output', async () => {
    const repo = createFetchMirrorsRepository();
    const files = await localFetchFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-fetch-out-'));
    tempDirs.push(outDir);
    const outputPath = path.join(outDir, '2.targets.json');
    const content = '{"signed":{"_type":"targets","version":2},"signatures":[]}\n';
    const contentSha256 = sha256Hex(Buffer.from(content, 'utf8'));
    const calls: Array<{ url: string; init?: RequestInit }> = [];
    const fetchFn: typeof fetch = async (input, init) => {
      const url =
        input instanceof URL ? input.toString() : typeof input === 'string' ? input : input.url;
      calls.push({ url, ...(init !== undefined ? { init } : {}) });
      if (url.includes('mirror-a.example.test')) {
        return new Response('missing', { status: 404 });
      }
      return new Response(content, { status: 200 });
    };
    const logs: string[] = [];
    const result = await runTufCommand(
      cliEnv,
      'fetch',
      {
        root: files['root.json']!,
        'root-sha256': repo.root.document_sha256,
        mirrors: files['mirrors.json']!,
        kind: 'metadata',
        path: '2.targets.json',
        output: outputPath,
        sha256: contentSha256,
        length: String(Buffer.byteLength(content)),
        'max-bytes': '1024',
        'timeout-ms': '5000',
        now: NOW,
      },
      { fetchFn, log: (line) => logs.push(line) },
    );

    expect(result).toMatchObject({
      valid: true,
      reason: 'fetched',
      fetched: true,
      kind: 'metadata',
      path: '2.targets.json',
      url: 'https://mirror-b.example.test/meta/2.targets.json',
      sha256: contentSha256,
      length: Buffer.byteLength(content),
      output: outputPath,
      attempts: [
        {
          mirror_index: 0,
          url: 'https://mirror-a.example.test/meta/2.targets.json',
          reason: 'TUF_MIRROR_FETCH_HTTP_STATUS',
          http_status: 404,
        },
        {
          mirror_index: 1,
          url: 'https://mirror-b.example.test/meta/2.targets.json',
          reason: 'fetched',
          http_status: 200,
        },
      ],
    });
    expect(result).not.toHaveProperty('bytes');
    expect(JSON.parse(logs[0]!)).toEqual(result);
    expect(await readFile(outputPath, 'utf8')).toBe(content);
    expect(calls).toHaveLength(2);
    for (const call of calls) {
      expect(call.init?.method).toBe('GET');
      expect(call.init?.redirect).toBe('manual');
      expect(call.init?.credentials).toBe('omit');
    }
  });

  it('fails closed without writing output and validates fetch usage locally', async () => {
    const repo = createFetchMirrorsRepository();
    const files = await localFetchFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-fetch-fail-'));
    tempDirs.push(outDir);
    const outputPath = path.join(outDir, 'out.json');
    const baseArgs = {
      root: files['root.json']!,
      'root-sha256': repo.root.document_sha256,
      mirrors: files['mirrors.json']!,
      kind: 'metadata',
      path: '2.targets.json',
      output: outputPath,
      now: NOW,
    };
    const logs: string[] = [];
    const fetchCalls: string[] = [];
    const fetchFn: typeof fetch = async (input) => {
      fetchCalls.push(typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url);
      return new Response(null, {
        status: 302,
        headers: { location: 'https://evil.example.test/x' },
      });
    };
    await expect(
      runTufCommand(cliEnv, 'fetch', baseArgs, {
        fetchFn,
        log: (line) => logs.push(line),
      }),
    ).rejects.toThrow(/TUF mirror fetch failed: TUF_MIRROR_FETCH_FAILED/);
    expect(fetchCalls).toHaveLength(2);
    expect(JSON.parse(logs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      fetched: false,
      output: outputPath,
      attempts: [
        { mirror_index: 0, reason: 'TUF_MIRROR_FETCH_REDIRECT', http_status: 302 },
        { mirror_index: 1, reason: 'TUF_MIRROR_FETCH_REDIRECT', http_status: 302 },
      ],
    });
    await expect(readFile(outputPath, 'utf8')).rejects.toThrow();

    const preservedPath = path.join(outDir, 'preserved.json');
    await writeFile(preservedPath, 'existing-output', 'utf8');
    await expect(
      runTufCommand(cliEnv, 'fetch', { ...baseArgs, output: preservedPath }, {
        fetchFn,
        log: () => {},
      }),
    ).rejects.toThrow(/TUF mirror fetch failed: TUF_MIRROR_FETCH_FAILED/);
    expect(await readFile(preservedPath, 'utf8')).toBe('existing-output');

    fetchCalls.length = 0;
    await expect(
      runTufCommand(
        cliEnv,
        'fetch',
        { ...baseArgs, path: '../targets.json' },
        { fetchFn, log: () => {} },
      ),
    ).rejects.toThrow(/TUF mirror fetch failed: TUF_MIRROR_SELECTION_INVALID/);
    expect(fetchCalls).toHaveLength(0);

    const usageCases: Array<[Record<string, string | undefined>, RegExp]> = [
      [{ ...baseArgs, root: undefined }, /missing required --root/],
      [{ ...baseArgs, 'root-sha256': undefined }, /missing required --root-sha256/],
      [{ ...baseArgs, mirrors: undefined }, /missing required --mirrors/],
      [{ ...baseArgs, kind: undefined }, /missing required --kind/],
      [{ ...baseArgs, kind: 'bogus' }, /--kind must be metadata or target/],
      [{ ...baseArgs, path: undefined }, /missing required --path/],
      [{ ...baseArgs, output: undefined }, /missing required --output/],
      [{ ...baseArgs, sha256: 'bad' }, /--sha256 must be 64 lowercase hex characters/],
      [{ ...baseArgs, length: '-1' }, /--length must be an integer/],
      [{ ...baseArgs, length: '2000000' }, /--length must be between 0 and 1048576/],
      [
        { ...baseArgs, 'max-bytes': '10', length: '11' },
        /--length must be between 0 and 10/,
      ],
      [{ ...baseArgs, 'max-bytes': '0' }, /--max-bytes must be between 1 and 16777216/],
      [{ ...baseArgs, 'timeout-ms': '60001' }, /--timeout-ms must be between 1 and 60000/],
      [{ ...baseArgs, 'repository-id': 'Bad_ID' }, /--repository-id must be/],
      [{ ...baseArgs, now: 'not-a-date' }, /--now must be a valid UTC timestamp/],
    ];
    for (const [args, pattern] of usageCases) {
      await expect(
        runTufCommand(cliEnv, 'fetch', args as Record<string, string>, {
          fetchFn,
          log: () => {},
        }),
        pattern.source,
      ).rejects.toThrow(pattern);
    }
    expect(fetchCalls).toHaveLength(0);
  });
});

describe('TUF snapshot/timestamp CLI verification', () => {
  async function localFiles(files: Record<string, string>): Promise<Record<string, string>> {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-snapshot-'));
    tempDirs.push(dir);
    const paths: Record<string, string> = {};
    for (const [name, content] of Object.entries(files)) {
      const filePath = path.join(dir, name);
      await writeFile(filePath, content, 'utf8');
      paths[name] = filePath;
    }
    return paths;
  }

  function createSnapshotChain() {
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
  }

  it('parses and verifies snapshot and timestamp metadata', async () => {
    expect(
      parseArgs([
        'verify',
        'tuf-snapshot',
        '--root',
        '/tmp/root.json',
        '--root-sha256',
        'a'.repeat(64),
        '--snapshot',
        '/tmp/snapshot.json',
      ]),
    ).toEqual({
      group: 'verify',
      action: 'tuf-snapshot',
      args: {
        root: '/tmp/root.json',
        'root-sha256': 'a'.repeat(64),
        snapshot: '/tmp/snapshot.json',
      },
    });
    expect(
      parseArgs([
        'verify',
        'tuf-timestamp',
        '--root',
        '/tmp/root.json',
        '--root-sha256',
        'a'.repeat(64),
        '--timestamp',
        '/tmp/timestamp.json',
        '--snapshot',
        '/tmp/snapshot.json',
      ]),
    ).toEqual({
      group: 'verify',
      action: 'tuf-timestamp',
      args: {
        root: '/tmp/root.json',
        'root-sha256': 'a'.repeat(64),
        timestamp: '/tmp/timestamp.json',
        snapshot: '/tmp/snapshot.json',
      },
    });

    const chain = createSnapshotChain();
    const files = await localFiles({
      'root.json': chain.root.text,
      'targets.json': chain.targets.text,
      'snapshot.json': chain.snapshot.text,
      'timestamp.json': chain.timestamp.text,
    });
    const snapshotLogs: string[] = [];
    const snapshot = await runVerifyTufSnapshotCommand(
      {
        root: files['root.json']!,
        'root-sha256': chain.root.document_sha256,
        snapshot: files['snapshot.json']!,
        targets: files['targets.json']!,
        now: NOW,
      },
      { log: (line) => snapshotLogs.push(line) },
    );
    expect(snapshot).toMatchObject({
      valid: true,
      role: 'snapshot',
      reason: 'verified',
      version: 1,
      checks: {
        snapshot_role_configured: true,
        snapshot_threshold_verified: true,
        targets_binding_verified: true,
        version_progression_verified: null,
      },
    });
    expect(JSON.parse(snapshotLogs[0]!)).toEqual(snapshot);

    const timestamp = await runVerifyTufTimestampCommand(
      {
        root: files['root.json']!,
        'root-sha256': chain.root.document_sha256,
        timestamp: files['timestamp.json']!,
        snapshot: files['snapshot.json']!,
        now: NOW,
      },
      { log: () => {} },
    );
    expect(timestamp).toMatchObject({
      valid: true,
      role: 'timestamp',
      reason: 'verified',
      version: 1,
      checks: {
        timestamp_role_configured: true,
        timestamp_threshold_verified: true,
        snapshot_binding_verified: true,
        timestamp_expiry_within_snapshot: true,
      },
    });

    const snapshotV2 = createSnapshotDocument({
      root: chain.root,
      targets: chain.targets,
      version: 2,
      snapshotKeys: [chain.snapshotKey],
    });
    const timestampV2 = createTimestampDocument({
      root: chain.root,
      snapshot: snapshotV2,
      version: 2,
      timestampKeys: [chain.timestampKey],
    });
    const v2Files = await localFiles({
      'snapshot-v2.json': snapshotV2.text,
      'timestamp-v2.json': timestampV2.text,
    });
    expect(
      await runVerifyTufSnapshotCommand(
        {
          root: files['root.json']!,
          'root-sha256': chain.root.document_sha256,
          snapshot: v2Files['snapshot-v2.json']!,
          'previous-snapshot': files['snapshot.json']!,
          now: NOW,
        },
        { log: () => {} },
      ),
    ).toMatchObject({
      valid: true,
      version: 2,
      checks: { version_progression_verified: true },
    });
    expect(
      await runVerifyTufTimestampCommand(
        {
          root: files['root.json']!,
          'root-sha256': chain.root.document_sha256,
          timestamp: v2Files['timestamp-v2.json']!,
          'previous-timestamp': files['timestamp.json']!,
          now: NOW,
        },
        { log: () => {} },
      ),
    ).toMatchObject({
      valid: true,
      version: 2,
      checks: { version_progression_verified: true },
    });

    const delegatedKey = generateKey('ed25519');
    const delegated = createTargetsDocument({
      root: chain.root,
      targetsKeys: [delegatedKey],
      role_name: 'skill-targets',
      targets: {},
    });
    const snapshotWithDelegated = createSnapshotDocument({
      root: chain.root,
      targets: chain.targets,
      version: 3,
      snapshotKeys: [chain.snapshotKey],
      delegated: { 'skill-targets': delegated },
    });
    const delegatedFiles = await localFiles({
      'snapshot-delegated.json': snapshotWithDelegated.text,
      'skill-targets.json': delegated.text,
    });
    expect(
      await runVerifyTufSnapshotCommand(
        {
          root: files['root.json']!,
          'root-sha256': chain.root.document_sha256,
          snapshot: delegatedFiles['snapshot-delegated.json']!,
          'delegated-role': `skill-targets=${delegatedFiles['skill-targets.json']!}`,
          now: NOW,
        },
        { log: () => {} },
      ),
    ).toMatchObject({
      valid: true,
      version: 3,
      checks: { delegated_bindings_verified: true },
    });

    const delegatedV2 = createTargetsDocument({
      root: chain.root,
      targetsKeys: [delegatedKey],
      version: 2,
      role_name: 'skill-targets',
      targets: {},
    });
    const delegatedV2Files = await localFiles({ 'skill-targets-v2.json': delegatedV2.text });
    await expect(
      runVerifyTufSnapshotCommand(
        {
          root: files['root.json']!,
          'root-sha256': chain.root.document_sha256,
          snapshot: delegatedFiles['snapshot-delegated.json']!,
          'delegated-role': `skill-targets=${delegatedV2Files['skill-targets-v2.json']!}`,
          now: NOW,
        },
        { log: () => {} },
      ),
    ).rejects.toThrow(/TUF snapshot verification failed: TUF_SNAPSHOT_DELEGATED_MISMATCH/);
  });

  it('reports structured failures and validates snapshot/timestamp CLI args', async () => {
    const chain = createSnapshotChain();
    const files = await localFiles({
      'root.json': chain.root.text,
      'targets.json': chain.targets.text,
      'snapshot.json': chain.snapshot.text,
      'timestamp.json': chain.timestamp.text,
    });
    const mismatchLogs: string[] = [];
    await expect(
      runVerifyTufSnapshotCommand(
        {
          root: files['root.json']!,
          'root-sha256': '0'.repeat(64),
          snapshot: files['snapshot.json']!,
          now: NOW,
        },
        { log: (line) => mismatchLogs.push(line) },
      ),
    ).rejects.toThrow(/TUF snapshot verification failed: TUF_ROOT_SHA256_MISMATCH/);
    expect(JSON.parse(mismatchLogs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_ROOT_SHA256_MISMATCH',
    });

    await expect(
      runVerifyTufTimestampCommand(
        {
          root: files['root.json']!,
          'root-sha256': chain.root.document_sha256,
          timestamp: files['timestamp.json']!,
          'previous-timestamp': files['timestamp.json']!,
          now: NOW,
        },
        { log: () => {} },
      ),
    ).rejects.toThrow(/TUF timestamp verification failed: TUF_VERSION_ROLLBACK/);

    await expect(
      runVerifyTufSnapshotCommand({ root: files['root.json']!, snapshot: files['snapshot.json']! }),
    ).rejects.toThrow(/missing required --root-sha256/);
    await expect(
      runVerifyTufSnapshotCommand({
        root: files['root.json']!,
        'root-sha256': chain.root.document_sha256,
        snapshot: files['snapshot.json']!,
        targets: undefined,
        'delegated-role': 'bad-entry',
      }),
    ).rejects.toThrow(/--delegated-role requires <name>=<file>/);
    await expect(
      runVerifyTufTimestampCommand({
        root: files['root.json']!,
        'root-sha256': chain.root.document_sha256,
        snapshot: files['snapshot.json']!,
      }),
    ).rejects.toThrow(/missing required --timestamp/);
    await expect(
      runVerifyTufTimestampCommand({
        root: files['root.json']!,
        'root-sha256': chain.root.document_sha256,
        timestamp: files['timestamp.json']!,
        now: 'not-a-date',
      }),
    ).rejects.toThrow(/--now must be a valid UTC timestamp/);
  });
});

describe('TUF sync-metadata CLI command', () => {
  const syncEnv = {
    API_ORIGIN: 'https://api.example.test',
    MCP_ORIGIN: 'https://mcp.example.test',
    WEBAPP_ORIGIN: 'https://webapp.example.test',
    REPO_ROOT: '/tmp/signet',
    API_ENV_FILE: '/tmp/api.env',
    WEBAPP_ENV_FILE: '/tmp/webapp.env',
    MCP_ENV_FILE: '/tmp/mcp.env',
  };

  async function localSyncFiles(files: Record<string, string>): Promise<Record<string, string>> {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-sync-'));
    tempDirs.push(dir);
    const paths: Record<string, string> = {};
    for (const [name, content] of Object.entries(files)) {
      const filePath = path.join(dir, name);
      await writeFile(filePath, content, 'utf8');
      paths[name] = filePath;
    }
    return paths;
  }

  function createSyncCliRepository(withDelegated = false) {
    const rootKey = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const snapshotKey = generateKey('ed25519');
    const timestampKey = generateKey('ecdsa');
    const mirrorsKey = generateKey('ed25519');
    const delegatedKey = generateKey('ed25519');
    const delegatedKeyId = keyId(delegatedKey.key);
    const root = createRootDocument({
      consistent_snapshot: true,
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
          role_name: 'skill-targets',
          targets: { 'skill-publication.json': makeTarget() },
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
  }

  it('syncs and verifies metadata into an output directory', async () => {
    const repo = createSyncCliRepository();
    const files = await localSyncFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-sync-out-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'metadata');
    const base = 'https://mirror.example.test/meta/';
    const routes: Record<string, string> = {
      [`${base}timestamp.json`]: repo.timestamp.text,
      [`${base}1.snapshot.json`]: repo.snapshot.text,
      [`${base}1.targets.json`]: repo.targets.text,
    };
    const calls: string[] = [];
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      calls.push(url);
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const logs: string[] = [];
    const result = await runTufCommand(
      syncEnv,
      'sync-metadata',
      {
        root: files['root.json']!,
        'root-sha256': repo.root.document_sha256,
        mirrors: files['mirrors.json']!,
        'output-dir': outputDir,
        now: NOW,
      },
      { fetchFn, log: (line) => logs.push(line) },
    );
    expect(result).toMatchObject({
      valid: true,
      reason: 'synced',
      root_sha256: repo.root.document_sha256,
      consistent_snapshot: true,
      output_dir: outputDir,
      timestamp: {
        path: 'timestamp.json',
        url: `${base}timestamp.json`,
        sha256: repo.timestamp.document_sha256,
      },
      snapshot: {
        path: '1.snapshot.json',
        sha256: repo.snapshot.document_sha256,
      },
      targets: {
        path: '1.targets.json',
        sha256: repo.targets.document_sha256,
      },
      verification: { valid: true },
    });
    expect(result).not.toHaveProperty('bytes');
    expect(result['timestamp']).not.toHaveProperty('bytes');
    expect(JSON.parse(logs[0]!)).toEqual(result);
    expect(calls).toEqual([
      `${base}timestamp.json`,
      `${base}1.snapshot.json`,
      `${base}1.targets.json`,
    ]);
    expect(await readFile(path.join(outputDir, 'timestamp.json'), 'utf8')).toBe(repo.timestamp.text);
    expect(await readFile(path.join(outputDir, '1.snapshot.json'), 'utf8')).toBe(repo.snapshot.text);
    expect(await readFile(path.join(outputDir, '1.targets.json'), 'utf8')).toBe(repo.targets.text);
  });

  it('writes snapshot-bound delegated role documents', async () => {
    const repo = createSyncCliRepository(true);
    const files = await localSyncFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-sync-delegated-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'metadata');
    const base = 'https://mirror.example.test/meta/';
    const routes: Record<string, string> = {
      [`${base}timestamp.json`]: repo.timestamp.text,
      [`${base}1.snapshot.json`]: repo.snapshot.text,
      [`${base}1.targets.json`]: repo.targets.text,
      [`${base}2.skill-targets.json`]: repo.delegated!.text,
    };
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const logs: string[] = [];
    const result = await runTufCommand(
      syncEnv,
      'sync-metadata',
      {
        root: files['root.json']!,
        'root-sha256': repo.root.document_sha256,
        mirrors: files['mirrors.json']!,
        'output-dir': outputDir,
        now: NOW,
      },
      { fetchFn, log: (line) => logs.push(line) },
    );
    expect(result).toMatchObject({
      valid: true,
      delegated: {
        'skill-targets': {
          path: '2.skill-targets.json',
          sha256: repo.delegated!.document_sha256,
        },
      },
      verification: {
        valid: true,
        checks: { delegated_roles_verified: true },
      },
    });
    expect(result['delegated']).not.toHaveProperty('bytes');
    expect(JSON.parse(logs[0]!)['delegated']?.['skill-targets']).not.toHaveProperty('bytes');
    expect(await readFile(path.join(outputDir, '2.skill-targets.json'), 'utf8')).toBe(
      repo.delegated!.text,
    );
  });

  it('persists and enforces client state with --state', async () => {
    const repo = createSyncCliRepository();
    const files = await localSyncFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
      'previous-targets.json': repo.targets.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-sync-state-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'metadata');
    const statePath = path.join(outDir, 'state.json');
    const base = 'https://mirror.example.test/meta/';
    const routes: Record<string, string> = {
      [`${base}timestamp.json`]: repo.timestamp.text,
      [`${base}1.snapshot.json`]: repo.snapshot.text,
      [`${base}1.targets.json`]: repo.targets.text,
    };
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const args = {
      root: files['root.json']!,
      'root-sha256': repo.root.document_sha256,
      mirrors: files['mirrors.json']!,
      'output-dir': outputDir,
      state: statePath,
      now: NOW,
    };
    const logs: string[] = [];
    const result = await runTufCommand(syncEnv, 'sync-metadata', args, {
      fetchFn,
      log: (line) => logs.push(line),
    });
    expect(result).toMatchObject({ valid: true, state_file: statePath });
    const stateText = await readFile(statePath, 'utf8');
    expect(JSON.parse(stateText)).toMatchObject({
      state_version: 1,
      repository_id: 'signet-local-test',
      consistent_snapshot: true,
      targets: { version: 1, sha256: repo.targets.document_sha256 },
    });
    await expect(
      runTufCommand(syncEnv, 'sync-metadata', args, { fetchFn, log: () => {} }),
    ).rejects.toThrow(/TUF metadata sync failed: TUF_VERSION_ROLLBACK/);
    expect(await readFile(statePath, 'utf8')).toBe(stateText);

    await expect(
      runTufCommand(
        syncEnv,
        'sync-metadata',
        { ...args, 'previous-targets': files['previous-targets.json']! },
        { fetchFn, log: () => {} },
      ),
    ).rejects.toThrow(/--state cannot be combined with --previous-targets/);
  });

  it('manages remote client-state custody via tuf client-state commands', async () => {
    const repo = createSyncCliRepository();
    const files = await localSyncFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-custody-'));
    tempDirs.push(outDir);
    const seedOutputDir = path.join(outDir, 'seed');
    const statePath = path.join(outDir, 'state.json');
    const mirrorBase = 'https://mirror.example.test/meta/';
    const mirrorRoutes: Record<string, string> = {
      [`${mirrorBase}timestamp.json`]: repo.timestamp.text,
      [`${mirrorBase}1.snapshot.json`]: repo.snapshot.text,
      [`${mirrorBase}1.targets.json`]: repo.targets.text,
    };
    const mirrorFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const body = mirrorRoutes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    await runTufCommand(
      syncEnv,
      'sync-metadata',
      {
        root: files['root.json']!,
        'root-sha256': repo.root.document_sha256,
        mirrors: files['mirrors.json']!,
        'output-dir': seedOutputDir,
        state: statePath,
        now: NOW,
      },
      { fetchFn: mirrorFetch, log: () => {} },
    );
    const stateText = await readFile(statePath, 'utf8');
    const stateObject = JSON.parse(stateText) as Record<string, unknown>;
    const canonicalState = canonicalJsonString(stateObject);
    const stateSha = sha256Hex(Buffer.from(canonicalState, 'utf8'));
    const stateLength = Buffer.byteLength(canonicalState, 'utf8');
    const recordFor = (revision: number, extra: Record<string, unknown> = {}) => ({
      repository_id: REPOSITORY_ID,
      revision,
      state_sha256: stateSha,
      length: stateLength,
      state: stateObject,
      created_at: '2026-01-01T00:00:00.000Z',
      updated_at: '2026-01-01T00:01:00.000Z',
      ...extra,
    });
    const remoteUrl = `https://api.example.test/v1/tuf-client-state/${REPOSITORY_ID}`;
    const calls: Array<{ method: string; url: string; auth: string | null; body?: unknown }> = [];
    const fetchFn: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);
      const body = typeof init?.body === 'string' ? JSON.parse(init.body) as unknown : undefined;
      calls.push({
        method,
        url,
        auth: headers.get('authorization'),
        ...(body !== undefined ? { body } : {}),
      });
      if (url === remoteUrl && method === 'GET') {
        return new Response(JSON.stringify(recordFor(2)), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url === remoteUrl && method === 'PUT') {
        return new Response(JSON.stringify(recordFor(2, { created: true })), {
          status: 201,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (
        url === `${remoteUrl}?expected_revision=2` &&
        method === 'DELETE'
      ) {
        return new Response(
          JSON.stringify({
            repository_id: REPOSITORY_ID,
            cleared: true,
            revision: 3,
            cleared_at: '2026-01-01T00:02:00.000Z',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('missing', { status: 404 });
    };
    const logs: string[] = [];
    const putResult = await runTufCommand(
      syncEnv,
      'client-state-put',
      {
        'repository-id': REPOSITORY_ID,
        'api-token': 'agk_custody',
        state: statePath,
        'expected-revision': '1',
      },
      { fetchFn, log: (line) => logs.push(line) },
    );
    expect(putResult).toMatchObject({
      repository_id: REPOSITORY_ID,
      revision: 2,
      state_sha256: stateSha,
      length: stateLength,
      created: true,
      state_file: statePath,
    });
    expect(putResult).not.toHaveProperty('state');
    expect(JSON.parse(logs[logs.length - 1]!)).toEqual(putResult);
    expect(calls[0]).toMatchObject({
      method: 'PUT',
      url: remoteUrl,
      auth: 'Bearer agk_custody',
    });
    expect(calls[0]!.body).toEqual({ state: stateObject, expected_revision: 1 });

    const downloadedStatePath = path.join(outDir, 'downloaded.json');
    const getResult = await runTufCommand(
      syncEnv,
      'client-state-get',
      {
        'repository-id': REPOSITORY_ID,
        'api-token': 'agk_custody',
        output: downloadedStatePath,
      },
      { fetchFn, log: () => {} },
    );
    expect(getResult).toMatchObject({
      repository_id: REPOSITORY_ID,
      revision: 2,
      state_file: downloadedStatePath,
    });
    expect(getResult).not.toHaveProperty('state');
    expect(calls[1]).toMatchObject({
      method: 'GET',
      url: remoteUrl,
      auth: 'Bearer agk_custody',
    });
    expect(await readFile(downloadedStatePath, 'utf8')).toBe(stateText);

    const clearResult = await runTufCommand(
      syncEnv,
      'client-state-clear',
      {
        'repository-id': REPOSITORY_ID,
        'api-token': 'agk_custody',
        'expected-revision': '2',
      },
      { fetchFn, log: () => {} },
    );
    expect(clearResult).toEqual({
      repository_id: REPOSITORY_ID,
      cleared: true,
      revision: 3,
      cleared_at: '2026-01-01T00:02:00.000Z',
    });
    expect(calls[2]).toMatchObject({
      method: 'DELETE',
      url: `${remoteUrl}?expected_revision=2`,
      auth: 'Bearer agk_custody',
    });

    await expect(
      runTufCommand(
        syncEnv,
        'client-state-put',
        { 'repository-id': REPOSITORY_ID, state: statePath },
        { fetchFn, log: () => {} },
      ),
    ).rejects.toThrow(/missing required --api-token/);
    await expect(
      runTufCommand(
        syncEnv,
        'client-state-clear',
        { 'repository-id': REPOSITORY_ID, 'api-token': 'agk_custody' },
        { fetchFn, log: () => {} },
      ),
    ).rejects.toThrow(/missing required --expected-revision/);
    await expect(
      runTufCommand(
        syncEnv,
        'client-state-put',
        {
          'repository-id': REPOSITORY_ID,
          'api-token': 'agk_custody',
          state: statePath,
          'expected-revision': '0',
        },
        { fetchFn, log: () => {} },
      ),
    ).rejects.toThrow(/between 1 and 2147483647/);
    await expect(
      runTufCommand(
        syncEnv,
        'client-state-put',
        {
          'repository-id': 'other-repo',
          'api-token': 'agk_custody',
          state: statePath,
        },
        { fetchFn, log: () => {} },
      ),
    ).rejects.toThrow(/repository_id does not match --repository-id/);
    const badOutputPath = path.join(outDir, 'bad-download.json');
    const badDigestFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({ ...recordFor(2), state_sha256: '0'.repeat(64) }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    await expect(
      runTufCommand(
        syncEnv,
        'client-state-get',
        {
          'repository-id': REPOSITORY_ID,
          'api-token': 'agk_custody',
          output: badOutputPath,
        },
        { fetchFn: badDigestFetch, log: () => {} },
      ),
    ).rejects.toThrow(/state_sha256 or length does not match/);
    await expect(readFile(badOutputPath, 'utf8')).rejects.toThrow();

    const badLocalStatePath = path.join(outDir, 'bad-state.json');
    await writeFile(badLocalStatePath, '{"state_version":1}', 'utf8');
    const neverCalled: typeof fetch = async () => {
      throw new Error('API must not be called for invalid local state');
    };
    await expect(
      runTufCommand(
        syncEnv,
        'client-state-put',
        {
          'repository-id': REPOSITORY_ID,
          'api-token': 'agk_custody',
          state: badLocalStatePath,
        },
        { fetchFn: neverCalled, log: () => {} },
      ),
    ).rejects.toThrow(/Invalid TUF client state file/);

    const alteredState = { ...stateObject, root_version: 999 };
    const alteredCanonical = canonicalJsonString(alteredState);
    const mismatchFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          ...recordFor(2, { created: false }),
          state: alteredState,
          state_sha256: sha256Hex(Buffer.from(alteredCanonical, 'utf8')),
          length: Buffer.byteLength(alteredCanonical, 'utf8'),
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    await expect(
      runTufCommand(
        syncEnv,
        'client-state-put',
        {
          'repository-id': REPOSITORY_ID,
          'api-token': 'agk_custody',
          state: statePath,
          'expected-revision': '1',
        },
        { fetchFn: mismatchFetch, log: () => {} },
      ),
    ).rejects.toThrow(/stored state does not match the uploaded state snapshot/);

    const conflictClearFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          error: {
            code: 'TUF_CLIENT_STATE_CONFLICT',
            message: 'TUF client state revision conflict.',
          },
        }),
        { status: 409, headers: { 'content-type': 'application/json' } },
      );
    await expect(
      runTufCommand(
        syncEnv,
        'client-state-clear',
        {
          'repository-id': REPOSITORY_ID,
          'api-token': 'agk_custody',
          'expected-revision': '2',
        },
        { fetchFn: conflictClearFetch, log: () => {} },
      ),
    ).rejects.toThrow(/Unable to clear remote TUF client state: TUF_CLIENT_STATE_CONFLICT/);
    expect(calls).toHaveLength(3);
  });

  it('uses remote client state for progression and updates it with expected_revision', async () => {
    const repo = createSyncCliRepository();
    const files = await localSyncFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-remote-state-'));
    tempDirs.push(outDir);
    const seedOutputDir = path.join(outDir, 'seed');
    const seedStatePath = path.join(outDir, 'seed-state.json');
    const base = 'https://mirror.example.test/meta/';
    const v1Routes: Record<string, string> = {
      [`${base}timestamp.json`]: repo.timestamp.text,
      [`${base}1.snapshot.json`]: repo.snapshot.text,
      [`${base}1.targets.json`]: repo.targets.text,
    };
    const v1Fetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const body = v1Routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    await runTufCommand(
      syncEnv,
      'sync-metadata',
      {
        root: files['root.json']!,
        'root-sha256': repo.root.document_sha256,
        mirrors: files['mirrors.json']!,
        'output-dir': seedOutputDir,
        state: seedStatePath,
        now: NOW,
      },
      { fetchFn: v1Fetch, log: () => {} },
    );
    const v1State = JSON.parse(await readFile(seedStatePath, 'utf8')) as Record<string, unknown>;
    const v1Canonical = canonicalJsonString(v1State);
    const remoteRecord = {
      repository_id: REPOSITORY_ID,
      revision: 1,
      state_sha256: sha256Hex(Buffer.from(v1Canonical, 'utf8')),
      length: Buffer.byteLength(v1Canonical, 'utf8'),
      state: v1State,
      created_at: '2026-01-01T00:00:00.000Z',
      updated_at: '2026-01-01T00:01:00.000Z',
    };
    const targetsV2 = createTargetsDocument({
      root: repo.root,
      targetsKeys: [repo.targetsKey],
      version: 2,
    });
    const snapshotV2 = createSnapshotDocument({
      root: repo.root,
      targets: targetsV2,
      version: 2,
      snapshotKeys: [repo.snapshotKey],
    });
    const timestampV2 = createTimestampDocument({
      root: repo.root,
      snapshot: snapshotV2,
      version: 2,
      timestampKeys: [repo.timestampKey],
    });
    const v2Routes: Record<string, string> = {
      [`${base}timestamp.json`]: timestampV2.text,
      [`${base}2.snapshot.json`]: snapshotV2.text,
      [`${base}2.targets.json`]: targetsV2.text,
    };
    const remoteUrl = `https://api.example.test/v1/tuf-client-state/${REPOSITORY_ID}`;
    const calls: Array<{ method: string; url: string; auth: string | null; body?: unknown }> = [];
    const fetchFn: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const method = init?.method ?? 'GET';
      if (url === remoteUrl) {
        const headers = new Headers(init?.headers);
        const body = typeof init?.body === 'string' ? JSON.parse(init.body) as {
          state: Record<string, unknown>;
          expected_revision?: number;
        } : undefined;
        calls.push({
          method,
          url,
          auth: headers.get('authorization'),
          ...(body !== undefined ? { body } : {}),
        });
        if (method === 'GET') {
          return new Response(JSON.stringify(remoteRecord), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        }
        if (method === 'PUT' && body !== undefined) {
          const canonical = canonicalJsonString(body.state);
          return new Response(
            JSON.stringify({
              repository_id: REPOSITORY_ID,
              revision: 2,
              state_sha256: sha256Hex(Buffer.from(canonical, 'utf8')),
              length: Buffer.byteLength(canonical, 'utf8'),
              state: body.state,
              created_at: '2026-01-01T00:00:00.000Z',
              updated_at: '2026-01-01T00:02:00.000Z',
              created: false,
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          );
        }
      }
      const responseBody = v2Routes[url];
      if (responseBody === undefined) return new Response('missing', { status: 404 });
      return new Response(responseBody, { status: 200 });
    };
    const outputDir = path.join(outDir, 'v2-metadata');
    const result = await runTufCommand(
      syncEnv,
      'sync-metadata',
      {
        root: files['root.json']!,
        'root-sha256': repo.root.document_sha256,
        mirrors: files['mirrors.json']!,
        'output-dir': outputDir,
        'repository-id': REPOSITORY_ID,
        'remote-state': true,
        'api-token': 'agk_remote',
        now: NOW,
      },
      { fetchFn, log: () => {} },
    );
    expect(result).toMatchObject({
      valid: true,
      remote_state: {
        repository_id: REPOSITORY_ID,
        previous_revision: 1,
        revision: 2,
      },
    });
    expect(result).not.toHaveProperty('state_file');
    expect(await readFile(path.join(outputDir, '2.targets.json'), 'utf8')).toBe(targetsV2.text);
    expect(calls.map((call) => call.method)).toEqual(['GET', 'PUT']);
    expect(calls[0]).toMatchObject({ url: remoteUrl, auth: 'Bearer agk_remote' });
    expect(calls[1]).toMatchObject({ url: remoteUrl, auth: 'Bearer agk_remote' });
    const putBody = calls[1]!.body as {
      expected_revision: number;
      state: { targets: { version: number } };
    };
    expect(putBody.expected_revision).toBe(1);
    expect(putBody.state.targets.version).toBe(2);

    const networkReject: typeof fetch = async () => {
      throw new Error('network must not be reached');
    };
    const baseRemoteArgs = {
      root: files['root.json']!,
      'root-sha256': repo.root.document_sha256,
      mirrors: files['mirrors.json']!,
      'remote-state': true,
      'api-token': 'agk_remote',
      now: NOW,
    };
    await expect(
      runTufCommand(
        syncEnv,
        'sync-metadata',
        { ...baseRemoteArgs, 'output-dir': path.join(outDir, 'bad1') },
        { fetchFn: networkReject, log: () => {} },
      ),
    ).rejects.toThrow(/--remote-state requires --repository-id/);
    await expect(
      runTufCommand(
        syncEnv,
        'sync-metadata',
        {
          ...baseRemoteArgs,
          'output-dir': path.join(outDir, 'bad2'),
          'repository-id': REPOSITORY_ID,
          state: seedStatePath,
        } as Record<string, string | boolean>,
        { fetchFn: networkReject, log: () => {} },
      ),
    ).rejects.toThrow(/--remote-state cannot be combined with --state/);
    await expect(
      runTufCommand(
        syncEnv,
        'sync-metadata',
        {
          ...baseRemoteArgs,
          'output-dir': path.join(outDir, 'bad3'),
          'repository-id': REPOSITORY_ID,
          'previous-targets': files['root.json']!,
        },
        { fetchFn: networkReject, log: () => {} },
      ),
    ).rejects.toThrow(/--remote-state cannot be combined with --previous-targets/);
    await expect(
      runTufCommand(
        syncEnv,
        'status',
        { 'repository-id': REPOSITORY_ID, 'remote-state': true },
        { fetchFn: networkReject, log: () => {} },
      ),
    ).rejects.toThrow(/--remote-state is only supported/);

    const conflictCalls: Array<{ method: string; body?: unknown }> = [];
    const conflictFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const method = init?.method ?? 'GET';
      if (url === remoteUrl) {
        if (method === 'GET') {
          return new Response(
            JSON.stringify({
              error: {
                code: 'TUF_CLIENT_STATE_NOT_FOUND',
                message: 'TUF client state not found.',
              },
            }),
            { status: 404, headers: { 'content-type': 'application/json' } },
          );
        }
        const body = typeof init?.body === 'string' ? JSON.parse(init.body) as unknown : undefined;
        conflictCalls.push({ method, ...(body !== undefined ? { body } : {}) });
        return new Response(
          JSON.stringify({
            error: {
              code: 'TUF_CLIENT_STATE_CONFLICT',
              message: 'TUF client state revision conflict.',
            },
          }),
          { status: 409, headers: { 'content-type': 'application/json' } },
        );
      }
      const responseBody = v2Routes[url];
      if (responseBody === undefined) return new Response('missing', { status: 404 });
      return new Response(responseBody, { status: 200 });
    };
    const conflictOutputDir = path.join(outDir, 'conflict');
    const logs: string[] = [];
    let conflictError: unknown;
    try {
      await runTufCommand(
        syncEnv,
        'sync-metadata',
        {
          ...baseRemoteArgs,
          'output-dir': conflictOutputDir,
          'repository-id': REPOSITORY_ID,
        },
        { fetchFn: conflictFetch, log: (line) => logs.push(line) },
      );
    } catch (error) {
      conflictError = error;
    }
    expect(conflictError).toBeInstanceOf(Error);
    expect((conflictError as Error).message).toMatch(
      /Unable to store remote TUF client state: TUF_CLIENT_STATE_CONFLICT/,
    );
    expect((conflictError as Error).message).not.toContain('agk_remote');
    expect(logs.join('\n')).not.toContain('agk_remote');
    expect(await readFile(path.join(conflictOutputDir, '2.targets.json'), 'utf8')).toBe(
      targetsV2.text,
    );
    expect(conflictCalls).toHaveLength(1);
    expect(conflictCalls[0]!.method).toBe('PUT');
    expect(conflictCalls[0]!.body).not.toHaveProperty('expected_revision');
    expect(JSON.parse(logs[logs.length - 1]!)).toMatchObject({
      remote_state_write_error: expect.stringContaining('TUF_CLIENT_STATE_CONFLICT'),
    });

    const wrong404OutputDir = path.join(outDir, 'wrong-404');
    const wrong404Calls: string[] = [];
    const wrong404Fetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      wrong404Calls.push(url);
      if (url === remoteUrl) {
        return new Response('not found', { status: 404 });
      }
      return new Response('mirror must not be reached', { status: 500 });
    };
    await expect(
      runTufCommand(
        syncEnv,
        'sync-metadata',
        {
          ...baseRemoteArgs,
          'output-dir': wrong404OutputDir,
          'repository-id': REPOSITORY_ID,
        },
        { fetchFn: wrong404Fetch, log: () => {} },
      ),
    ).rejects.toThrow(/Unable to read remote TUF client state/);
    expect(wrong404Calls).toEqual([remoteUrl]);
    await expect(readFile(path.join(wrong404OutputDir, 'timestamp.json'), 'utf8')).rejects.toThrow();

    const wrongCodeOutputDir = path.join(outDir, 'wrong-code-404');
    const wrongCodeCalls: string[] = [];
    const wrongCodeFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      wrongCodeCalls.push(url);
      if (url === remoteUrl) {
        return new Response(
          JSON.stringify({ error: { code: 'SOME_OTHER_404', message: 'Wrong route' } }),
          { status: 404, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('mirror must not be reached', { status: 500 });
    };
    await expect(
      runTufCommand(
        syncEnv,
        'sync-metadata',
        {
          ...baseRemoteArgs,
          'output-dir': wrongCodeOutputDir,
          'repository-id': REPOSITORY_ID,
        },
        { fetchFn: wrongCodeFetch, log: () => {} },
      ),
    ).rejects.toThrow(/Unable to read remote TUF client state/);
    expect(wrongCodeCalls).toEqual([remoteUrl]);
    await expect(readFile(path.join(wrongCodeOutputDir, 'timestamp.json'), 'utf8')).rejects.toThrow();
  });

  it('authenticates persisted client state against the pinned root', async () => {
    const repo = createSyncCliRepository(true);
    const files = await localSyncFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
      'bad-state.json': '{not-json',
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-verify-state-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'metadata');
    const statePath = path.join(outDir, 'state.json');
    const base = 'https://mirror.example.test/meta/';
    const routes: Record<string, string> = {
      [`${base}timestamp.json`]: repo.timestamp.text,
      [`${base}1.snapshot.json`]: repo.snapshot.text,
      [`${base}1.targets.json`]: repo.targets.text,
      [`${base}2.skill-targets.json`]: repo.delegated!.text,
    };
    const fetchFn: typeof fetch = async (input) => {
      const url =
        typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const seeded = await runTufCommand(
      syncEnv,
      'sync-metadata',
      {
        root: files['root.json']!,
        'root-sha256': repo.root.document_sha256,
        mirrors: files['mirrors.json']!,
        'output-dir': outputDir,
        state: statePath,
        now: NOW,
      },
      { fetchFn, log: () => {} },
    );
    expect(seeded).toMatchObject({ valid: true, state_file: statePath });

    const logs: string[] = [];
    const verified = await runVerifyTufClientStateCommand(
      {
        root: files['root.json']!,
        'root-sha256': repo.root.document_sha256,
        state: statePath,
        now: NOW,
      },
      { log: (line) => logs.push(line) },
    );
    expect(verified).toMatchObject({
      valid: true,
      reason: 'verified',
      state_version: 1,
      repository_id: 'signet-local-test',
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
    expect(JSON.parse(logs[0]!)).toMatchObject({ valid: true, reason: 'verified' });

    await expect(
      runVerifyTufClientStateCommand(
        {
          root: files['root.json']!,
          'root-sha256': 'cd'.repeat(32),
          state: statePath,
          now: NOW,
        },
        { log: () => {} },
      ),
    ).rejects.toThrow(/TUF client state verification failed: TUF_ROOT_SHA256_MISMATCH/);
    await expect(
      runVerifyTufClientStateCommand(
        {
          root: files['root.json']!,
          'root-sha256': repo.root.document_sha256,
          state: statePath,
          now: ROOT_EXPIRES,
        },
        { log: () => {} },
      ),
    ).rejects.toThrow(/TUF client state verification failed: TUF_ROOT_EXPIRED/);
    await expect(
      runVerifyTufClientStateCommand(
        {
          root: files['root.json']!,
          'root-sha256': repo.root.document_sha256,
          state: files['bad-state.json']!,
          now: NOW,
        },
        { log: () => {} },
      ),
    ).rejects.toThrow(/TUF client state verification failed: TUF_CLIENT_STATE_INVALID/);
  });

  it('validates verify tuf-client-state usage arguments', async () => {
    await expect(
      runVerifyTufClientStateCommand({}, { log: () => {} }),
    ).rejects.toThrow(/Usage: registry-operator verify tuf-client-state.*missing required --root/);
    await expect(
      runVerifyTufClientStateCommand({ root: '/tmp/root.json' }, { log: () => {} }),
    ).rejects.toThrow(/missing required --root-sha256/);
    await expect(
      runVerifyTufClientStateCommand(
        { root: '/tmp/root.json', 'root-sha256': 'a'.repeat(64) },
        { log: () => {} },
      ),
    ).rejects.toThrow(/missing required --state/);
    await expect(
      runVerifyTufClientStateCommand(
        { root: '/tmp/root.json', 'root-sha256': 'A'.repeat(64), state: '/tmp/state.json' },
        { log: () => {} },
      ),
    ).rejects.toThrow(/--root-sha256 must be 64 lowercase hex characters/);
  });

  it('rejects invalid, root-mismatched, or flag-conflicting client state before fetching', async () => {
    const repo = createSyncCliRepository();
    const files = await localSyncFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-sync-state-invalid-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'metadata');
    const statePath = path.join(outDir, 'state.json');
    const base = 'https://mirror.example.test/meta/';
    const routes: Record<string, string> = {
      [`${base}timestamp.json`]: repo.timestamp.text,
      [`${base}1.snapshot.json`]: repo.snapshot.text,
      [`${base}1.targets.json`]: repo.targets.text,
    };
    const calls: string[] = [];
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      calls.push(url);
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const args = {
      root: files['root.json']!,
      'root-sha256': repo.root.document_sha256,
      mirrors: files['mirrors.json']!,
      'output-dir': outputDir,
      state: statePath,
      now: NOW,
    };

    await writeFile(statePath, '{not-json');
    await expect(
      runTufCommand(syncEnv, 'sync-metadata', args, { fetchFn, log: () => {} }),
    ).rejects.toThrow(/Invalid TUF client state file/);
    expect(calls).toEqual([]);
    expect(await readFile(statePath, 'utf8')).toBe('{not-json');

    await writeFile(statePath, Buffer.from([0xff]));
    await expect(
      runTufCommand(syncEnv, 'sync-metadata', args, { fetchFn, log: () => {} }),
    ).rejects.toThrow(/Invalid TUF client state file .*: TUF_CLIENT_STATE_INVALID/);
    expect(calls).toEqual([]);

    await rm(statePath, { force: true });
    const seeded = await runTufCommand(syncEnv, 'sync-metadata', args, {
      fetchFn,
      log: () => {},
    });
    expect(seeded).toMatchObject({ valid: true, state_file: statePath });
    calls.length = 0;
    const stateText = await readFile(statePath, 'utf8');
    await expect(
      runTufCommand(
        syncEnv,
        'sync-metadata',
        { ...args, 'root-sha256': '0'.repeat(64) },
        { fetchFn, log: () => {} },
      ),
    ).rejects.toThrow(/root_sha256 does not match --root-sha256/);
    expect(calls).toEqual([]);
    expect(await readFile(statePath, 'utf8')).toBe(stateText);

    await expect(
      runTufCommand(
        syncEnv,
        'sync-metadata',
        { ...args, 'previous-mirrors': files['mirrors.json']! },
        { fetchFn, log: () => {} },
      ),
    ).rejects.toThrow(/--state cannot be combined with --previous-mirrors/);
    expect(calls).toEqual([]);

    await expect(
      runTufCommand(
        syncEnv,
        'sync-metadata',
        {
          ...args,
          'previous-delegated-role': 'skill-targets=/does/not/exist.json',
        },
        { fetchFn, log: () => {} },
      ),
    ).rejects.toThrow(/--state cannot be combined with --previous-delegated-role/);
    expect(calls).toEqual([]);

    const mismatched = JSON.parse(stateText) as Record<string, unknown>;
    mismatched['root_sha256'] = '0'.repeat(64);
    const mismatchedText = `${JSON.stringify(mismatched, null, 2)}\n`;
    await writeFile(statePath, mismatchedText);
    await expect(
      runTufCommand(syncEnv, 'sync-metadata', args, { fetchFn, log: () => {} }),
    ).rejects.toThrow(/Invalid TUF client state file .*: TUF_CLIENT_STATE_INVALID/);
    expect(calls).toEqual([]);
    expect(await readFile(statePath, 'utf8')).toBe(mismatchedText);
  });

  it('stages metadata and state together and leaves outputs untouched on state write failure', async () => {
    const repo = createSyncCliRepository();
    const files = await localSyncFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-sync-state-write-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'metadata');
    await mkdir(outputDir, { recursive: true });
    await writeFile(path.join(outputDir, 'timestamp.json'), 'sentinel-timestamp');
    const statePath = path.join(outDir, 'missing-parent', 'state.json');
    const base = 'https://mirror.example.test/meta/';
    const routes: Record<string, string> = {
      [`${base}timestamp.json`]: repo.timestamp.text,
      [`${base}1.snapshot.json`]: repo.snapshot.text,
      [`${base}1.targets.json`]: repo.targets.text,
    };
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const logs: string[] = [];
    await expect(
      runTufCommand(
        syncEnv,
        'sync-metadata',
        {
          root: files['root.json']!,
          'root-sha256': repo.root.document_sha256,
          mirrors: files['mirrors.json']!,
          'output-dir': outputDir,
          state: statePath,
          now: NOW,
        },
        { fetchFn, log: (line) => logs.push(line) },
      ),
    ).rejects.toThrow(/Unable to write TUF file/);
    expect(JSON.parse(logs[0]!)).toMatchObject({
      valid: true,
      state_file: statePath,
      write_error: expect.stringContaining('Unable to write TUF file'),
    });
    expect(await readFile(path.join(outputDir, 'timestamp.json'), 'utf8')).toBe(
      'sentinel-timestamp',
    );
    await expect(readFile(path.join(outputDir, '1.snapshot.json'), 'utf8')).rejects.toThrow();
    await expect(readFile(statePath, 'utf8')).rejects.toThrow();
  });

  it('fails closed without writing output and validates sync usage', async () => {
    const repo = createSyncCliRepository();
    const files = await localSyncFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-sync-fail-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'metadata');
    const base = 'https://mirror.example.test/meta/';
    const routes: Record<string, string> = {
      [`${base}timestamp.json`]: repo.timestamp.text,
      [`${base}1.snapshot.json`]: repo.snapshot.text,
    };
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const logs: string[] = [];
    await expect(
      runTufCommand(
        syncEnv,
        'sync-metadata',
        {
          root: files['root.json']!,
          'root-sha256': repo.root.document_sha256,
          mirrors: files['mirrors.json']!,
          'output-dir': outputDir,
          now: NOW,
        },
        { fetchFn, log: (line) => logs.push(line) },
      ),
    ).rejects.toThrow(/TUF metadata sync failed: TUF_MIRROR_FETCH_FAILED/);
    expect(JSON.parse(logs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      failed_path: '1.targets.json',
      output_dir: outputDir,
    });
    await expect(readFile(path.join(outputDir, 'timestamp.json'), 'utf8')).rejects.toThrow();

    const baseArgs = {
      root: files['root.json']!,
      'root-sha256': repo.root.document_sha256,
      mirrors: files['mirrors.json']!,
      'output-dir': outputDir,
      now: NOW,
    };
    const usageCases: Array<[Record<string, string | undefined>, RegExp]> = [
      [{ ...baseArgs, root: undefined }, /missing required --root/],
      [{ ...baseArgs, 'root-sha256': undefined }, /missing required --root-sha256/],
      [{ ...baseArgs, mirrors: undefined }, /missing required --mirrors/],
      [{ ...baseArgs, 'output-dir': undefined }, /missing required --output-dir/],
      [{ ...baseArgs, 'max-bytes': '0' }, /--max-bytes must be between 1 and 16777216/],
      [{ ...baseArgs, 'timeout-ms': '60001' }, /--timeout-ms must be between 1 and 60000/],
      [{ ...baseArgs, 'previous-delegated-role': 'bad-entry' }, /--previous-delegated-role requires <name>=<file>/],
      [{ ...baseArgs, 'repository-id': 'Bad_ID' }, /--repository-id must be/],
      [{ ...baseArgs, now: 'bad-date' }, /--now must be a valid UTC timestamp/],
    ];
    for (const [args, pattern] of usageCases) {
      await expect(
        runTufCommand(syncEnv, 'sync-metadata', args as Record<string, string>, {
          fetchFn,
          log: () => {},
        }),
        pattern.source,
      ).rejects.toThrow(pattern);
    }
  });
});

describe('TUF update-root CLI command', () => {
  const rootEnv = {
    API_ORIGIN: 'https://api.example.test',
    MCP_ORIGIN: 'https://mcp.example.test',
    WEBAPP_ORIGIN: 'https://webapp.example.test',
    REPO_ROOT: '/tmp/signet',
    API_ENV_FILE: '/tmp/api.env',
    WEBAPP_ENV_FILE: '/tmp/webapp.env',
    MCP_ENV_FILE: '/tmp/mcp.env',
  };

  function createRootUpdateCliRepository(consistentSnapshot = true) {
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
  }

  async function writeRootFiles(files: Record<string, string>): Promise<Record<string, string>> {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-root-'));
    tempDirs.push(dir);
    const paths: Record<string, string> = {};
    for (const [name, content] of Object.entries(files)) {
      const filePath = path.join(dir, name);
      await writeFile(filePath, content, 'utf8');
      paths[name] = filePath;
    }
    return paths;
  }

  it('updates across consistent-snapshot roots and writes the final root', async () => {
    const repo = createRootUpdateCliRepository();
    const files = await writeRootFiles({
      'root.json': repo.root1.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-root-out-'));
    tempDirs.push(outDir);
    const outputPath = path.join(outDir, 'root.json');
    const base = 'https://mirror.example.test/meta/';
    const routes: Record<string, string> = {
      [`${base}2.root.json`]: repo.root2.text,
      [`${base}3.root.json`]: repo.root3.text,
    };
    const calls: string[] = [];
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      calls.push(url);
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const logs: string[] = [];
    const result = await runTufCommand(
      rootEnv,
      'update-root',
      {
        root: files['root.json']!,
        'root-sha256': repo.root1.document_sha256,
        mirrors: files['mirrors.json']!,
        output: outputPath,
        now: NOW,
      },
      { fetchFn, log: (line) => logs.push(line) },
    );
    expect(result).toMatchObject({
      valid: true,
      reason: 'updated',
      previous_root_version: 1,
      root_version: 3,
      root_sha256: repo.root3.document_sha256,
      updated: true,
      output: outputPath,
      root: {
        version: 3,
        sha256: repo.root3.document_sha256,
        length: Buffer.byteLength(repo.root3.text, 'utf8'),
      },
      updates: [
        { path: '2.root.json', version: 2 },
        { path: '3.root.json', version: 3 },
      ],
    });
    expect(result['root']).not.toHaveProperty('bytes');
    expect(result['updates']?.[0]).not.toHaveProperty('bytes');
    expect(JSON.parse(logs[0]!)).toEqual(result);
    expect(await readFile(outputPath, 'utf8')).toBe(repo.root3.text);
    expect(calls).toEqual([
      `${base}2.root.json`,
      `${base}3.root.json`,
      `${base}4.root.json`,
    ]);
  });

  it('writes the current root when up to date and supports legacy root updates', async () => {
    const repo = createRootUpdateCliRepository();
    const files = await writeRootFiles({
      'root.json': repo.root1.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-root-current-'));
    tempDirs.push(outDir);
    const outputPath = path.join(outDir, 'root.json');
    const fetchFn: typeof fetch = async () => new Response('missing', { status: 404 });
    const current = await runTufCommand(
      rootEnv,
      'update-root',
      {
        root: files['root.json']!,
        'root-sha256': repo.root1.document_sha256,
        mirrors: files['mirrors.json']!,
        output: outputPath,
        now: NOW,
      },
      { fetchFn, log: () => {} },
    );
    expect(current).toMatchObject({
      valid: true,
      reason: 'up_to_date',
      updated: false,
      root_version: 1,
      output: outputPath,
    });
    expect(await readFile(outputPath, 'utf8')).toBe(repo.root1.text);

    const legacyRepo = createRootUpdateCliRepository(false);
    const legacyFiles = await writeRootFiles({
      'root.json': legacyRepo.root1.text,
      'mirrors.json': legacyRepo.mirrors.text,
    });
    const legacyOut = path.join(outDir, 'legacy-root.json');
    const legacyFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === 'https://mirror.example.test/meta/root.json') {
        return new Response(legacyRepo.root2.text, { status: 200 });
      }
      return new Response('missing', { status: 404 });
    };
    const legacy = await runTufCommand(
      rootEnv,
      'update-root',
      {
        root: legacyFiles['root.json']!,
        'root-sha256': legacyRepo.root1.document_sha256,
        mirrors: legacyFiles['mirrors.json']!,
        output: legacyOut,
        now: NOW,
      },
      { fetchFn: legacyFetch, log: () => {} },
    );
    expect(legacy).toMatchObject({
      valid: true,
      reason: 'updated',
      updated: true,
      consistent_snapshot: false,
      root_version: 2,
      updates: [{ path: 'root.json', version: 2 }],
    });
    expect(await readFile(legacyOut, 'utf8')).toBe(legacyRepo.root2.text);

    const transitionRoot2 = createRootDocument({
      version: 2,
      expires: '2036-01-02T03:04:05Z',
      consistent_snapshot: true,
      rootKeys: [legacyRepo.rootKey2],
      targetsKeys: [legacyRepo.targetsKey],
      mirrorsKeys: [legacyRepo.mirrorsKey],
      signers: [legacyRepo.rootKey1, legacyRepo.rootKey2],
    });
    const transitionOut = path.join(outDir, 'transition-root.json');
    const transitionCalls: string[] = [];
    const transitionFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      transitionCalls.push(url);
      if (url === 'https://mirror.example.test/meta/root.json') {
        return new Response('layout invalid', { status: 400 });
      }
      if (url === 'https://mirror.example.test/meta/2.root.json') {
        return new Response(transitionRoot2.text, { status: 200 });
      }
      return new Response('missing', { status: 404 });
    };
    const transitioned = await runTufCommand(
      rootEnv,
      'update-root',
      {
        root: legacyFiles['root.json']!,
        'root-sha256': legacyRepo.root1.document_sha256,
        mirrors: legacyFiles['mirrors.json']!,
        output: transitionOut,
        now: NOW,
      },
      { fetchFn: transitionFetch, log: () => {} },
    );
    expect(transitioned).toMatchObject({
      valid: true,
      reason: 'updated',
      consistent_snapshot: true,
      root_version: 2,
      root_sha256: transitionRoot2.document_sha256,
      updates: [{ path: '2.root.json', version: 2 }],
    });
    expect(transitionCalls).toEqual([
      'https://mirror.example.test/meta/root.json',
      'https://mirror.example.test/meta/2.root.json',
      'https://mirror.example.test/meta/3.root.json',
    ]);
    expect(await readFile(transitionOut, 'utf8')).toBe(transitionRoot2.text);

    const legacyFallbackOut = path.join(outDir, 'legacy-fallback-root.json');
    const legacyFallbackCalls: string[] = [];
    const legacyFallbackFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      legacyFallbackCalls.push(url);
      if (url === 'https://mirror.example.test/meta/root.json') {
        return new Response('layout invalid', { status: 400 });
      }
      if (url === 'https://mirror.example.test/meta/2.root.json') {
        return new Response(legacyRepo.root2.text, { status: 200 });
      }
      return new Response('missing', { status: 404 });
    };
    const legacyFallback = await runTufCommand(
      rootEnv,
      'update-root',
      {
        root: legacyFiles['root.json']!,
        'root-sha256': legacyRepo.root1.document_sha256,
        mirrors: legacyFiles['mirrors.json']!,
        output: legacyFallbackOut,
        'max-updates': '1',
        now: NOW,
      },
      { fetchFn: legacyFallbackFetch, log: () => {} },
    );
    expect(legacyFallback).toMatchObject({
      valid: true,
      reason: 'updated',
      consistent_snapshot: false,
      root_version: 2,
      root_sha256: legacyRepo.root2.document_sha256,
      updates: [{ path: '2.root.json', version: 2 }],
    });
    expect(legacyFallbackCalls).toEqual([
      'https://mirror.example.test/meta/root.json',
      'https://mirror.example.test/meta/2.root.json',
      'https://mirror.example.test/meta/root.json',
      'https://mirror.example.test/meta/3.root.json',
    ]);
    expect(await readFile(legacyFallbackOut, 'utf8')).toBe(legacyRepo.root2.text);
  });

  it('fails closed without writing output and validates update-root limits and usage', async () => {
    const repo = createRootUpdateCliRepository();
    const files = await writeRootFiles({
      'root.json': repo.root1.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-root-fail-'));
    tempDirs.push(outDir);
    const outputPath = path.join(outDir, 'root.json');
    await writeFile(outputPath, 'sentinel-root');
    const base = 'https://mirror.example.test/meta/';
    const routes: Record<string, string> = {
      [`${base}2.root.json`]: repo.root3.text,
    };
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const logs: string[] = [];
    await expect(
      runTufCommand(
        rootEnv,
        'update-root',
        {
          root: files['root.json']!,
          'root-sha256': repo.root1.document_sha256,
          mirrors: files['mirrors.json']!,
          output: outputPath,
          now: NOW,
        },
        { fetchFn, log: (line) => logs.push(line) },
      ),
    ).rejects.toThrow(/TUF root update failed: TUF_THRESHOLD_NOT_MET/);
    expect(JSON.parse(logs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_THRESHOLD_NOT_MET',
      failed_path: '2.root.json',
      output: outputPath,
    });
    expect(await readFile(outputPath, 'utf8')).toBe('sentinel-root');

    const limitRoutes: Record<string, string> = {
      [`${base}2.root.json`]: repo.root2.text,
      [`${base}3.root.json`]: repo.root3.text,
    };
    const limitFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const body = limitRoutes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    await expect(
      runTufCommand(
        rootEnv,
        'update-root',
        {
          root: files['root.json']!,
          'root-sha256': repo.root1.document_sha256,
          mirrors: files['mirrors.json']!,
          output: outputPath,
          'max-updates': '1',
          now: NOW,
        },
        { fetchFn: limitFetch, log: () => {} },
      ),
    ).rejects.toThrow(/TUF_ROOT_UPDATE_LIMIT_EXCEEDED/);
    expect(await readFile(outputPath, 'utf8')).toBe('sentinel-root');

    const baseArgs = {
      root: files['root.json']!,
      'root-sha256': repo.root1.document_sha256,
      mirrors: files['mirrors.json']!,
      output: outputPath,
      now: NOW,
    };
    const usageCases: Array<[Record<string, string | undefined>, RegExp]> = [
      [{ ...baseArgs, root: undefined }, /missing required --root/],
      [{ ...baseArgs, 'root-sha256': undefined }, /missing required --root-sha256/],
      [{ ...baseArgs, mirrors: undefined }, /missing required --mirrors/],
      [{ ...baseArgs, output: undefined }, /missing required --output/],
      [{ ...baseArgs, 'max-updates': '0' }, /--max-updates must be between 1 and 32/],
      [{ ...baseArgs, 'max-updates': '33' }, /--max-updates must be between 1 and 32/],
      [{ ...baseArgs, 'max-bytes': '0' }, /--max-bytes must be between 1 and 16777216/],
      [{ ...baseArgs, 'timeout-ms': '60001' }, /--timeout-ms must be between 1 and 60000/],
      [{ ...baseArgs, output: baseArgs.root }, /--output must not overwrite --root/],
      [{ ...baseArgs, output: baseArgs.mirrors }, /--output must not overwrite --mirrors/],
      [{ ...baseArgs, now: 'not-a-date' }, /--now must be a valid UTC timestamp/],
    ];
    for (const [args, pattern] of usageCases) {
      await expect(
        runTufCommand(rootEnv, 'update-root', args as Record<string, string>, {
          fetchFn: limitFetch,
          log: () => {},
        }),
      ).rejects.toThrow(pattern);
    }

    const validRoutes: Record<string, string> = {
      [`${base}2.root.json`]: repo.root2.text,
    };
    const validFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const body = validRoutes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const writeLogs: string[] = [];
    await expect(
      runTufCommand(
        rootEnv,
        'update-root',
        {
          root: files['root.json']!,
          'root-sha256': repo.root1.document_sha256,
          mirrors: files['mirrors.json']!,
          output: path.join(outDir, 'missing-parent', 'root.json'),
          now: NOW,
        },
        { fetchFn: validFetch, log: (line) => writeLogs.push(line) },
      ),
    ).rejects.toThrow(/Unable to write TUF file/);
    expect(JSON.parse(writeLogs[0]!)).toMatchObject({
      valid: true,
      root_version: 2,
      write_error: expect.stringContaining('Unable to write TUF file'),
    });
  });
});

describe('TUF fetch-target CLI command', () => {
  const targetEnv = {
    API_ORIGIN: 'https://api.example.test',
    MCP_ORIGIN: 'https://mcp.example.test',
    WEBAPP_ORIGIN: 'https://webapp.example.test',
    REPO_ROOT: '/tmp/signet',
    API_ENV_FILE: '/tmp/api.env',
    WEBAPP_ENV_FILE: '/tmp/webapp.env',
    MCP_ENV_FILE: '/tmp/mcp.env',
  };

  async function localTargetFiles(files: Record<string, string>): Promise<Record<string, string>> {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-target-'));
    tempDirs.push(dir);
    const paths: Record<string, string> = {};
    for (const [name, content] of Object.entries(files)) {
      const filePath = path.join(dir, name);
      await writeFile(filePath, content, 'utf8');
      paths[name] = filePath;
    }
    return paths;
  }

  function createTargetCliRepository(
    targetPath = 'skill-publication.json',
    mirrorTargetsContent: string[] = ['*.json'],
  ) {
    const rootKey = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const snapshotKey = generateKey('ed25519');
    const timestampKey = generateKey('ecdsa');
    const mirrorsKey = generateKey('ed25519');
    const targetContent = '{"frozen":"publication-envelope"}';
    const targetBytes = Buffer.from(targetContent, 'utf8');
    const targetSha = sha256Hex(targetBytes);
    const targetEntry = {
      ...makeTarget(),
      length: targetBytes.byteLength,
      hashes: { sha256: targetSha },
    };
    const root = createRootDocument({
      consistent_snapshot: true,
      rootKeys: [rootKey],
      targetsKeys: [targetsKey],
      snapshotKeys: [snapshotKey],
      timestampKeys: [timestampKey],
      mirrorsKeys: [mirrorsKey],
    });
    const targets = createTargetsDocument({
      root,
      targetsKeys: [targetsKey],
      targets: { [targetPath]: targetEntry },
    });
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
    const mirrors = createMirrorsDocument({
      root,
      mirrorsKeys: [mirrorsKey],
      mirrors: [
        makeMirrorEntry({
          urlbase: 'https://mirror.example.test',
          metapath: 'meta/',
          targetspath: 'targets/',
          metacontent: ['*.json'],
          targetscontent: mirrorTargetsContent,
        }),
      ],
    });
    return {
      rootKey,
      targetsKey,
      snapshotKey,
      timestampKey,
      mirrorsKey,
      targetPath,
      targetContent,
      targetSha,
      targetFilename: tufConsistentTargetFilename(targetSha, targetPath),
      root,
      targets,
      snapshot,
      timestamp,
      mirrors,
    };
  }

  it('fetches and verifies a target into an output file', async () => {
    const repo = createTargetCliRepository();
    const files = await localTargetFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-target-out-'));
    tempDirs.push(outDir);
    const outputPath = path.join(outDir, 'target.json');
    const statePath = path.join(outDir, 'state.json');
    const routes: Record<string, string> = {
      'https://mirror.example.test/meta/timestamp.json': repo.timestamp.text,
      'https://mirror.example.test/meta/1.snapshot.json': repo.snapshot.text,
      'https://mirror.example.test/meta/1.targets.json': repo.targets.text,
      [`https://mirror.example.test/targets/${repo.targetFilename}`]: repo.targetContent,
    };
    const calls: string[] = [];
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      calls.push(url);
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const logs: string[] = [];
    const result = await runTufCommand(
      targetEnv,
      'fetch-target',
      {
        root: files['root.json']!,
        'root-sha256': repo.root.document_sha256,
        mirrors: files['mirrors.json']!,
        'target-path': repo.targetPath,
        output: outputPath,
        state: statePath,
        now: NOW,
      },
      { fetchFn, log: (line) => logs.push(line) },
    );
    expect(result).toMatchObject({
      valid: true,
      reason: 'fetched',
      target_path: repo.targetPath,
      state_file: statePath,
      targets_role: 'targets',
      targets_version: 1,
      target_sha256: repo.targetSha,
      length: Buffer.byteLength(repo.targetContent),
      output: outputPath,
      document: {
        path: repo.targetFilename,
        url: `https://mirror.example.test/targets/${repo.targetFilename}`,
      },
      metadata: { valid: true, reason: 'synced' },
    });
    expect(result).not.toHaveProperty('bytes');
    expect(result['document']).not.toHaveProperty('bytes');
    expect(result['metadata']).not.toHaveProperty('bytes');
    expect(JSON.parse(logs[0]!)).toEqual(result);
    expect(calls).toEqual([
      'https://mirror.example.test/meta/timestamp.json',
      'https://mirror.example.test/meta/1.snapshot.json',
      'https://mirror.example.test/meta/1.targets.json',
      `https://mirror.example.test/targets/${repo.targetFilename}`,
    ]);
    expect(await readFile(outputPath, 'utf8')).toBe(repo.targetContent);
    expect(JSON.parse(await readFile(statePath, 'utf8'))).toMatchObject({
      state_version: 1,
      repository_id: 'signet-local-test',
      targets: { version: 1 },
    });
  });

  it('creates remote client state with --remote-state on target fetch', async () => {
    const repo = createTargetCliRepository();
    const files = await localTargetFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-target-remote-'));
    tempDirs.push(outDir);
    const outputPath = path.join(outDir, 'target.json');
    const remoteUrl = `https://api.example.test/v1/tuf-client-state/${REPOSITORY_ID}`;
    const routes: Record<string, string> = {
      'https://mirror.example.test/meta/timestamp.json': repo.timestamp.text,
      'https://mirror.example.test/meta/1.snapshot.json': repo.snapshot.text,
      'https://mirror.example.test/meta/1.targets.json': repo.targets.text,
      [`https://mirror.example.test/targets/${repo.targetFilename}`]: repo.targetContent,
    };
    const apiCalls: Array<{ method: string; url: string; auth: string | null }> = [];
    let putBody: Record<string, unknown> | undefined;
    const fetchFn: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const method = init?.method ?? 'GET';
      if (url === remoteUrl) {
        const headers = new Headers(init?.headers);
        apiCalls.push({ method, url, auth: headers.get('authorization') });
        if (method === 'GET') {
          return new Response(
            JSON.stringify({
              error: {
                code: 'TUF_CLIENT_STATE_NOT_FOUND',
                message: 'TUF client state not found.',
              },
            }),
            { status: 404, headers: { 'content-type': 'application/json' } },
          );
        }
        putBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        const stateObject = putBody['state'] as Record<string, unknown>;
        const canonical = canonicalJsonString(stateObject);
        return new Response(
          JSON.stringify({
            repository_id: REPOSITORY_ID,
            revision: 1,
            state_sha256: sha256Hex(Buffer.from(canonical, 'utf8')),
            length: Buffer.byteLength(canonical, 'utf8'),
            state: stateObject,
            created_at: '2026-01-01T00:00:00.000Z',
            updated_at: '2026-01-01T00:00:00.000Z',
            created: true,
          }),
          { status: 201, headers: { 'content-type': 'application/json' } },
        );
      }
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const logs: string[] = [];
    const result = await runTufCommand(
      targetEnv,
      'fetch-target',
      {
        root: files['root.json']!,
        'root-sha256': repo.root.document_sha256,
        mirrors: files['mirrors.json']!,
        'target-path': repo.targetPath,
        output: outputPath,
        'repository-id': REPOSITORY_ID,
        'remote-state': true,
        'api-token': 'agk_remote',
        now: NOW,
      },
      { fetchFn, log: (line) => logs.push(line) },
    );
    expect(result).toMatchObject({
      valid: true,
      target_path: repo.targetPath,
      remote_state: {
        repository_id: REPOSITORY_ID,
        previous_revision: null,
        revision: 1,
        created: true,
      },
    });
    expect(result).not.toHaveProperty('state_file');
    expect(JSON.parse(logs[logs.length - 1]!)).toEqual(result);
    expect(await readFile(outputPath, 'utf8')).toBe(repo.targetContent);
    expect(apiCalls).toEqual([
      { method: 'GET', url: remoteUrl, auth: 'Bearer agk_remote' },
      { method: 'PUT', url: remoteUrl, auth: 'Bearer agk_remote' },
    ]);
    expect(putBody).not.toHaveProperty('expected_revision');
    expect(putBody?.['state']).toMatchObject({
      state_version: 1,
      repository_id: REPOSITORY_ID,
      targets: { version: 1 },
    });
  });

  it('rejects invalid, root-mismatched, or conflicting fetch-target state before fetching', async () => {
    const repo = createTargetCliRepository();
    const files = await localTargetFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-target-state-'));
    tempDirs.push(outDir);
    const outputPath = path.join(outDir, 'target.json');
    const statePath = path.join(outDir, 'state.json');
    const routes: Record<string, string> = {
      'https://mirror.example.test/meta/timestamp.json': repo.timestamp.text,
      'https://mirror.example.test/meta/1.snapshot.json': repo.snapshot.text,
      'https://mirror.example.test/meta/1.targets.json': repo.targets.text,
      [`https://mirror.example.test/targets/${repo.targetFilename}`]: repo.targetContent,
    };
    const calls: string[] = [];
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      calls.push(url);
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const args = {
      root: files['root.json']!,
      'root-sha256': repo.root.document_sha256,
      mirrors: files['mirrors.json']!,
      'target-path': repo.targetPath,
      output: outputPath,
      state: statePath,
      now: NOW,
    };

    await writeFile(statePath, '{not-json');
    await expect(
      runTufCommand(targetEnv, 'fetch-target', args, { fetchFn, log: () => {} }),
    ).rejects.toThrow(/Invalid TUF client state file/);
    expect(calls).toEqual([]);

    await rm(statePath, { force: true });
    const seeded = await runTufCommand(targetEnv, 'fetch-target', args, {
      fetchFn,
      log: () => {},
    });
    expect(seeded).toMatchObject({ valid: true, state_file: statePath });
    calls.length = 0;
    const stateText = await readFile(statePath, 'utf8');
    await expect(
      runTufCommand(
        targetEnv,
        'fetch-target',
        { ...args, 'root-sha256': '0'.repeat(64) },
        { fetchFn, log: () => {} },
      ),
    ).rejects.toThrow(/root_sha256 does not match --root-sha256/);
    expect(calls).toEqual([]);
    expect(await readFile(statePath, 'utf8')).toBe(stateText);

    await expect(
      runTufCommand(
        targetEnv,
        'fetch-target',
        {
          ...args,
          'previous-delegated-role': 'skill-targets=/does/not/exist.json',
        },
        { fetchFn, log: () => {} },
      ),
    ).rejects.toThrow(/--state cannot be combined with --previous-delegated-role/);
    expect(calls).toEqual([]);
  });

  it('leaves target output untouched when state cannot be written', async () => {
    const repo = createTargetCliRepository();
    const files = await localTargetFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-target-state-write-'));
    tempDirs.push(outDir);
    const outputPath = path.join(outDir, 'target.json');
    await writeFile(outputPath, 'sentinel-target');
    const statePath = path.join(outDir, 'missing-parent', 'state.json');
    const routes: Record<string, string> = {
      'https://mirror.example.test/meta/timestamp.json': repo.timestamp.text,
      'https://mirror.example.test/meta/1.snapshot.json': repo.snapshot.text,
      'https://mirror.example.test/meta/1.targets.json': repo.targets.text,
      [`https://mirror.example.test/targets/${repo.targetFilename}`]: repo.targetContent,
    };
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const logs: string[] = [];
    await expect(
      runTufCommand(
        targetEnv,
        'fetch-target',
        {
          root: files['root.json']!,
          'root-sha256': repo.root.document_sha256,
          mirrors: files['mirrors.json']!,
          'target-path': repo.targetPath,
          output: outputPath,
          state: statePath,
          now: NOW,
        },
        { fetchFn, log: (line) => logs.push(line) },
      ),
    ).rejects.toThrow(/Unable to write TUF file/);
    expect(JSON.parse(logs[0]!)).toMatchObject({
      valid: true,
      state_file: statePath,
      write_error: expect.stringContaining('Unable to write TUF file'),
    });
    expect(await readFile(outputPath, 'utf8')).toBe('sentinel-target');
    await expect(readFile(statePath, 'utf8')).rejects.toThrow();

    const collisionOutput = path.join(outDir, 'collision.json');
    const collisionLogs: string[] = [];
    await expect(
      runTufCommand(
        targetEnv,
        'fetch-target',
        {
          root: files['root.json']!,
          'root-sha256': repo.root.document_sha256,
          mirrors: files['mirrors.json']!,
          'target-path': repo.targetPath,
          output: collisionOutput,
          state: collisionOutput,
          now: NOW,
        },
        { fetchFn, log: (line) => collisionLogs.push(line) },
      ),
    ).rejects.toThrow(/Refusing to write the same TUF output path more than once/);
    expect(JSON.parse(collisionLogs[0]!)).toMatchObject({
      write_error: expect.stringContaining('Refusing to write the same TUF output path'),
    });
    await expect(readFile(collisionOutput, 'utf8')).rejects.toThrow();
  });

  it('fetches a long consistent-snapshot target path', async () => {
    const longPath = `${'a'.repeat(195)}.json`;
    expect(longPath).toHaveLength(200);
    const repo = createTargetCliRepository(longPath);
    const files = await localTargetFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-target-long-'));
    tempDirs.push(outDir);
    const outputPath = path.join(outDir, 'long.json');
    const routes: Record<string, string> = {
      'https://mirror.example.test/meta/timestamp.json': repo.timestamp.text,
      'https://mirror.example.test/meta/1.snapshot.json': repo.snapshot.text,
      'https://mirror.example.test/meta/1.targets.json': repo.targets.text,
      [`https://mirror.example.test/targets/${repo.targetFilename}`]: repo.targetContent,
    };
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const result = await runTufCommand(
      targetEnv,
      'fetch-target',
      {
        root: files['root.json']!,
        'root-sha256': repo.root.document_sha256,
        mirrors: files['mirrors.json']!,
        'target-path': longPath,
        output: outputPath,
        now: NOW,
      },
      { fetchFn, log: () => {} },
    );
    expect(result).toMatchObject({
      valid: true,
      target_path: longPath,
      document: { path: `${repo.targetSha}.${longPath}` },
    });
    expect(await readFile(outputPath, 'utf8')).toBe(repo.targetContent);
  });

  it('fails closed without writing output and validates fetch-target usage', async () => {
    const repo = createTargetCliRepository();
    const files = await localTargetFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-target-fail-'));
    tempDirs.push(outDir);
    const outputPath = path.join(outDir, 'target.json');
    const routes: Record<string, string> = {
      'https://mirror.example.test/meta/timestamp.json': repo.timestamp.text,
      'https://mirror.example.test/meta/1.snapshot.json': repo.snapshot.text,
      'https://mirror.example.test/meta/1.targets.json': repo.targets.text,
    };
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const logs: string[] = [];
    await expect(
      runTufCommand(
        targetEnv,
        'fetch-target',
        {
          root: files['root.json']!,
          'root-sha256': repo.root.document_sha256,
          mirrors: files['mirrors.json']!,
          'target-path': 'skill-missing.json',
          output: outputPath,
          now: NOW,
        },
        { fetchFn, log: (line) => logs.push(line) },
      ),
    ).rejects.toThrow(/TUF verified target fetch failed: TUF_TARGET_NOT_FOUND/);
    expect(JSON.parse(logs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_TARGET_NOT_FOUND',
      target_path: 'skill-missing.json',
      output: outputPath,
      metadata: { valid: true },
    });
    await expect(readFile(outputPath, 'utf8')).rejects.toThrow();

    const baseArgs = {
      root: files['root.json']!,
      'root-sha256': repo.root.document_sha256,
      mirrors: files['mirrors.json']!,
      'target-path': repo.targetPath,
      output: outputPath,
      now: NOW,
    };
    const usageCases: Array<[Record<string, string | undefined>, RegExp]> = [
      [{ ...baseArgs, root: undefined }, /missing required --root/],
      [{ ...baseArgs, 'root-sha256': undefined }, /missing required --root-sha256/],
      [{ ...baseArgs, mirrors: undefined }, /missing required --mirrors/],
      [{ ...baseArgs, 'target-path': undefined }, /missing required --target-path/],
      [{ ...baseArgs, output: undefined }, /missing required --output/],
      [{ ...baseArgs, 'max-bytes': '0' }, /--max-bytes must be between 1 and 16777216/],
      [{ ...baseArgs, 'timeout-ms': '60001' }, /--timeout-ms must be between 1 and 60000/],
      [{ ...baseArgs, 'previous-delegated-role': 'bad-entry' }, /--previous-delegated-role requires <name>=<file>/],
    ];
    for (const [args, pattern] of usageCases) {
      await expect(
        runTufCommand(targetEnv, 'fetch-target', args as Record<string, string>, {
          fetchFn,
          log: () => {},
        }),
        pattern.source,
      ).rejects.toThrow(pattern);
    }

    await expect(
      runTufCommand(
        targetEnv,
        'fetch-target',
        { ...baseArgs, 'target-path': '../skill.json' },
        { fetchFn, log: () => {} },
      ),
    ).rejects.toThrow(/TUF verified target fetch failed: TUF_TARGET_PATH_INVALID/);
  });
});

describe('TUF fetch-targets CLI command', () => {
  const batchEnv = {
    API_ORIGIN: 'https://api.example.test',
    MCP_ORIGIN: 'https://mcp.example.test',
    WEBAPP_ORIGIN: 'https://webapp.example.test',
    REPO_ROOT: '/tmp/signet',
    API_ENV_FILE: '/tmp/api.env',
    WEBAPP_ENV_FILE: '/tmp/webapp.env',
    MCP_ENV_FILE: '/tmp/mcp.env',
  };

  function createBatchCliRepository() {
    const alphaContent = '{"target":"alpha"}';
    const betaContent = '{"target":"beta"}';
    const alphaBytes = Buffer.from(alphaContent, 'utf8');
    const betaBytes = Buffer.from(betaContent, 'utf8');
    const alphaSha = sha256Hex(alphaBytes);
    const betaSha = sha256Hex(betaBytes);
    const alphaPath = 'alpha.json';
    const betaPath = 'beta.json';
    const alphaFilename = `${alphaSha}.${alphaPath}`;
    const betaFilename = `${betaSha}.${betaPath}`;
    const rootKey = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const snapshotKey = generateKey('ed25519');
    const timestampKey = generateKey('ecdsa');
    const mirrorsKey = generateKey('ed25519');
    const root = createRootDocument({
      consistent_snapshot: true,
      rootKeys: [rootKey],
      targetsKeys: [targetsKey],
      snapshotKeys: [snapshotKey],
      timestampKeys: [timestampKey],
      mirrorsKeys: [mirrorsKey],
    });
    const targets = createTargetsDocument({
      root,
      targetsKeys: [targetsKey],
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
    const routes: Record<string, string> = {
      'https://mirror.example.test/meta/timestamp.json': timestamp.text,
      'https://mirror.example.test/meta/1.snapshot.json': snapshot.text,
      'https://mirror.example.test/meta/1.targets.json': targets.text,
      [`https://mirror.example.test/targets/${alphaFilename}`]: alphaContent,
      [`https://mirror.example.test/targets/${betaFilename}`]: betaContent,
    };
    return {
      root,
      mirrors,
      routes,
      alphaPath,
      betaPath,
      alphaContent,
      betaContent,
      alphaBytes,
      betaBytes,
      alphaSha,
      betaSha,
      alphaFilename,
      betaFilename,
    };
  }

  async function writeBatchFiles(files: Record<string, string>): Promise<Record<string, string>> {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-targets-'));
    tempDirs.push(dir);
    const paths: Record<string, string> = {};
    for (const [name, content] of Object.entries(files)) {
      const filePath = path.join(dir, name);
      await writeFile(filePath, content, 'utf8');
      paths[name] = filePath;
    }
    return paths;
  }

  it('fetches and installs multiple verified targets into an output directory with optional state', async () => {
    const repo = createBatchCliRepository();
    const files = await writeBatchFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-targets-out-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'installed');
    const statePath = path.join(outDir, 'state.json');
    const calls: string[] = [];
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      calls.push(url);
      const body = repo.routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const logs: string[] = [];
    const result = await runTufCommand(
      batchEnv,
      'fetch-targets',
      {
        root: files['root.json']!,
        'root-sha256': repo.root.document_sha256,
        mirrors: files['mirrors.json']!,
        'target-path': [repo.alphaPath, repo.betaPath],
        'output-dir': outputDir,
        state: statePath,
        now: NOW,
      },
      { fetchFn, log: (line) => logs.push(line) },
    );
    expect(result).toMatchObject({
      valid: true,
      reason: 'fetched',
      output_dir: outputDir,
      state_file: statePath,
      target_paths: [repo.alphaPath, repo.betaPath],
      metadata: { valid: true, reason: 'synced' },
      targets: [
        {
          target_path: repo.alphaPath,
          valid: true,
          target_sha256: repo.alphaSha,
          document: { path: repo.alphaFilename },
        },
        {
          target_path: repo.betaPath,
          valid: true,
          target_sha256: repo.betaSha,
          document: { path: repo.betaFilename },
        },
      ],
    });
    expect(result).not.toHaveProperty('bytes');
    const targetSummaries = result['targets'] as Array<Record<string, unknown>>;
    expect(targetSummaries[0]?.['document']).not.toHaveProperty('bytes');
    expect(targetSummaries[1]?.['document']).not.toHaveProperty('bytes');
    expect(result['metadata']).not.toHaveProperty('bytes');
    expect((result['metadata'] as Record<string, unknown>)['targets']).not.toHaveProperty('bytes');
    expect(JSON.parse(logs[0]!)).toEqual(result);
    expect(calls).toEqual([
      'https://mirror.example.test/meta/timestamp.json',
      'https://mirror.example.test/meta/1.snapshot.json',
      'https://mirror.example.test/meta/1.targets.json',
      `https://mirror.example.test/targets/${repo.alphaFilename}`,
      `https://mirror.example.test/targets/${repo.betaFilename}`,
    ]);
    expect(await readFile(path.join(outputDir, repo.alphaPath), 'utf8')).toBe(repo.alphaContent);
    expect(await readFile(path.join(outputDir, repo.betaPath), 'utf8')).toBe(repo.betaContent);
    expect(JSON.parse(await readFile(statePath, 'utf8'))).toMatchObject({
      state_version: 1,
      repository_id: 'signet-local-test',
      targets: { version: 1 },
    });
  });

  it('creates remote client state with --remote-state alongside local install state', async () => {
    const repo = createBatchCliRepository();
    const files = await writeBatchFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-targets-remote-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'installed');
    const installStatePath = path.join(outDir, 'install-state.json');
    const remoteUrl = `https://api.example.test/v1/tuf-client-state/${REPOSITORY_ID}`;
    const apiCalls: Array<{ method: string; auth: string | null }> = [];
    let putBody: Record<string, unknown> | undefined;
    const fetchFn: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const method = init?.method ?? 'GET';
      if (url === remoteUrl) {
        const headers = new Headers(init?.headers);
        apiCalls.push({ method, auth: headers.get('authorization') });
        if (method === 'GET') {
          return new Response(
            JSON.stringify({
              error: {
                code: 'TUF_CLIENT_STATE_NOT_FOUND',
                message: 'TUF client state not found.',
              },
            }),
            { status: 404, headers: { 'content-type': 'application/json' } },
          );
        }
        putBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        const stateObject = putBody['state'] as Record<string, unknown>;
        const canonical = canonicalJsonString(stateObject);
        return new Response(
          JSON.stringify({
            repository_id: REPOSITORY_ID,
            revision: 1,
            state_sha256: sha256Hex(Buffer.from(canonical, 'utf8')),
            length: Buffer.byteLength(canonical, 'utf8'),
            state: stateObject,
            created_at: '2026-01-01T00:00:00.000Z',
            updated_at: '2026-01-01T00:00:00.000Z',
            created: true,
          }),
          { status: 201, headers: { 'content-type': 'application/json' } },
        );
      }
      const body = repo.routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const result = await runTufCommand(
      batchEnv,
      'fetch-targets',
      {
        root: files['root.json']!,
        'root-sha256': repo.root.document_sha256,
        mirrors: files['mirrors.json']!,
        'target-path': [repo.alphaPath, repo.betaPath],
        'output-dir': outputDir,
        'install-state': installStatePath,
        'repository-id': REPOSITORY_ID,
        'remote-state': true,
        'api-token': 'agk_remote',
        now: NOW,
      },
      { fetchFn, log: () => {} },
    );
    expect(result).toMatchObject({
      valid: true,
      output_dir: outputDir,
      install_state_file: installStatePath,
      install_state_targets: [repo.alphaPath, repo.betaPath],
      remote_state: {
        repository_id: REPOSITORY_ID,
        previous_revision: null,
        revision: 1,
        created: true,
      },
    });
    expect(result).not.toHaveProperty('state_file');
    expect(await readFile(path.join(outputDir, repo.alphaPath), 'utf8')).toBe(repo.alphaContent);
    expect(await readFile(path.join(outputDir, repo.betaPath), 'utf8')).toBe(repo.betaContent);
    expect(JSON.parse(await readFile(installStatePath, 'utf8'))).toMatchObject({
      state_version: 1,
      repository_id: REPOSITORY_ID,
      targets: {
        [repo.alphaPath]: { sha256: repo.alphaSha },
        [repo.betaPath]: { sha256: repo.betaSha },
      },
    });
    expect(apiCalls).toEqual([
      { method: 'GET', auth: 'Bearer agk_remote' },
      { method: 'PUT', auth: 'Bearer agk_remote' },
    ]);
    expect(putBody).not.toHaveProperty('expected_revision');
    expect(putBody?.['state']).toMatchObject({
      state_version: 1,
      repository_id: REPOSITORY_ID,
      targets: { version: 1 },
    });
  });

  it('fails closed without writing target files and preserves existing output on batch failures', async () => {
    const repo = createBatchCliRepository();
    const files = await writeBatchFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-targets-fail-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'installed');
    await mkdir(outputDir, { recursive: true });
    await writeFile(path.join(outputDir, 'sentinel.txt'), 'keep');
    const routes = { ...repo.routes };
    const calls: string[] = [];
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      calls.push(url);
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const baseArgs = {
      root: files['root.json']!,
      'root-sha256': repo.root.document_sha256,
      mirrors: files['mirrors.json']!,
      'output-dir': outputDir,
      now: NOW,
    };
    const missingLogs: string[] = [];
    await expect(
      runTufCommand(
        batchEnv,
        'fetch-targets',
        { ...baseArgs, 'target-path': [repo.alphaPath, 'missing.json'] },
        { fetchFn, log: (line) => missingLogs.push(line) },
      ),
    ).rejects.toThrow(/TUF verified target batch fetch failed: TUF_TARGET_NOT_FOUND/);
    expect(JSON.parse(missingLogs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_TARGET_NOT_FOUND',
      failed_target_path: 'missing.json',
      targets: [],
    });
    expect(calls).toHaveLength(3);
    await expect(readFile(path.join(outputDir, repo.alphaPath), 'utf8')).rejects.toThrow();

    calls.length = 0;
    const tampered = repo.betaContent.replace('beta', 'betA');
    routes[`https://mirror.example.test/targets/${repo.betaFilename}`] = tampered;
    const tamperedLogs: string[] = [];
    await expect(
      runTufCommand(
        batchEnv,
        'fetch-targets',
        { ...baseArgs, 'target-path': [repo.alphaPath, repo.betaPath] },
        { fetchFn, log: (line) => tamperedLogs.push(line) },
      ),
    ).rejects.toThrow(/TUF verified target batch fetch failed: TUF_MIRROR_FETCH_FAILED/);
    expect(JSON.parse(tamperedLogs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      failed_path: repo.betaFilename,
      failed_target_path: repo.betaPath,
      targets: [
        { target_path: repo.alphaPath, valid: true },
        { target_path: repo.betaPath, valid: false, reason: 'TUF_MIRROR_FETCH_FAILED' },
      ],
    });
    await expect(readFile(path.join(outputDir, repo.alphaPath), 'utf8')).rejects.toThrow();
    await expect(readFile(path.join(outputDir, repo.betaPath), 'utf8')).rejects.toThrow();
    expect(await readFile(path.join(outputDir, 'sentinel.txt'), 'utf8')).toBe('keep');
  });

  it('validates fetch-targets usage and output path collisions before network', async () => {
    const repo = createBatchCliRepository();
    const files = await writeBatchFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-targets-usage-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'installed');
    const calls: string[] = [];
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      calls.push(url);
      return new Response('unexpected', { status: 500 });
    };
    const baseArgs = {
      root: files['root.json']!,
      'root-sha256': repo.root.document_sha256,
      mirrors: files['mirrors.json']!,
      'target-path': [repo.alphaPath],
      'output-dir': outputDir,
      now: NOW,
    };
    const previousTargetsPath = path.join(outDir, 'previous-targets.json');
    await writeFile(previousTargetsPath, '{}');
    const usageCases: Array<[Record<string, string | string[] | undefined>, RegExp]> = [
      [{ ...baseArgs, 'target-path': undefined }, /missing required --target-path/],
      [{ ...baseArgs, 'output-dir': undefined }, /missing required --output-dir/],
      [{ ...baseArgs, 'target-path': ['../escape.json'] }, /--target-path must be 1-16 safe relative segments/],
      [{ ...baseArgs, 'target-path': [repo.alphaPath, repo.alphaPath] }, /duplicate --target-path/],
      [
        { ...baseArgs, 'target-path': ['Alpha.json', 'alpha.json'] },
        /duplicate --target-path/,
      ],
      [
        {
          ...baseArgs,
          'target-path': Array.from({ length: 33 }, (_, index) => `target-${index}.json`),
        },
        /--target-path may be repeated at most 32 times/,
      ],
      [
        { ...baseArgs, 'target-path': ['root.json'], 'output-dir': path.dirname(files['root.json']!) },
        /output paths must not overwrite --root/,
      ],
      [
        {
          ...baseArgs,
          'target-path': ['previous-targets.json'],
          'output-dir': outDir,
          'previous-targets': previousTargetsPath,
        },
        /output paths must not overwrite --previous-targets/,
      ],
      [
        {
          ...baseArgs,
          'target-path': [repo.alphaPath],
          'output-dir': outDir,
          'previous-delegated-role': `skill-targets=${path.join(outDir, repo.alphaPath)}`,
        },
        /output paths must not overwrite --previous-delegated-role/,
      ],
      [
        { ...baseArgs, state: path.join(outputDir, repo.alphaPath) },
        /--state must not resolve to a target output path/,
      ],
      [
        {
          ...baseArgs,
          'target-path': ['nested/file.json'],
          state: path.join(outputDir, 'nested'),
        },
        /--state must not have file\/directory prefix conflicts with target output paths/,
      ],
      [
        {
          ...baseArgs,
          'target-path': ['nested/file.json'],
          'install-state': path.join(outputDir, 'nested'),
        },
        /--install-state must not have file\/directory prefix conflicts with target output paths/,
      ],
      [
        { ...baseArgs, 'target-path': ['nested', 'nested/file.json'] },
        /--target-path file\/directory prefix collision/,
      ],
      [
        { ...baseArgs, state: files['root.json']! },
        /--state must not overwrite --root/,
      ],
      [
        { ...baseArgs, 'install-state': files['root.json']! },
        /--install-state must not overwrite --root/,
      ],
      [
        {
          ...baseArgs,
          'target-path': ['install-state.json'],
          'output-dir': outDir,
          'install-state': path.join(outDir, 'install-state.json'),
        },
        /--install-state must not resolve to a target output path/,
      ],
      [
        {
          ...baseArgs,
          state: path.join(outDir, 'shared.json'),
          'install-state': path.join(outDir, 'shared.json'),
        },
        /--install-state must not resolve to --state path/,
      ],
      [
        {
          ...baseArgs,
          'previous-targets': previousTargetsPath,
          'install-state': previousTargetsPath,
        },
        /--install-state must not overwrite --previous-targets/,
      ],
    ];
    for (const [args, pattern] of usageCases) {
      await expect(
        runTufCommand(batchEnv, 'fetch-targets', args as Record<string, string>, {
          fetchFn,
          log: () => {},
        }),
      ).rejects.toThrow(pattern);
    }
    expect(calls).toEqual([]);

    await expect(
      runTufCommand(
        batchEnv,
        'fetch-targets',
        { ...baseArgs, state: path.join(outDir, 'state.json'), 'previous-targets': previousTargetsPath },
        { fetchFn, log: () => {} },
      ),
    ).rejects.toThrow(/--state cannot be combined with --previous-targets/);

    const invalidStatePath = path.join(outDir, 'invalid-state.json');
    await writeFile(invalidStatePath, '{not-json');
    await expect(
      runTufCommand(
        batchEnv,
        'fetch-targets',
        { ...baseArgs, state: invalidStatePath },
        { fetchFn, log: () => {} },
      ),
    ).rejects.toThrow(/Invalid TUF client state file/);
    expect(calls).toEqual([]);

    const invalidInstallStatePath = path.join(outDir, 'invalid-install-state.json');
    await writeFile(invalidInstallStatePath, '{not-json');
    await expect(
      runTufCommand(
        batchEnv,
        'fetch-targets',
        { ...baseArgs, 'install-state': invalidInstallStatePath },
        { fetchFn, log: () => {} },
      ),
    ).rejects.toThrow(/Invalid TUF install state file .*: TUF_INSTALL_STATE_INVALID/);

    const mismatchedInstallStatePath = path.join(outDir, 'mismatched-install-state.json');
    await writeFile(
      mismatchedInstallStatePath,
      JSON.stringify({ state_version: 1, repository_id: 'other-repo', targets: {} }),
    );
    await expect(
      runTufCommand(
        batchEnv,
        'fetch-targets',
        {
          ...baseArgs,
          'install-state': mismatchedInstallStatePath,
          'repository-id': 'signet-local-test',
        },
        { fetchFn, log: () => {} },
      ),
    ).rejects.toThrow(/repository_id does not match --repository-id/);
    expect(calls).toEqual([]);

    const duplicateKeyNewState = JSON.stringify({
      state_version: 1,
      repository_id: 'signet-local-test',
      targets: {},
    }).replace('"state_version":1', '"state_version":1,"state_version":1');
    await writeFile(invalidInstallStatePath, duplicateKeyNewState);
    await expect(
      runTufCommand(
        batchEnv,
        'fetch-targets',
        { ...baseArgs, 'install-state': invalidInstallStatePath },
        { fetchFn, log: () => {} },
      ),
    ).rejects.toThrow(/Invalid TUF install state file .*: TUF_INSTALL_STATE_INVALID/);
    for (const unsupportedAction of ['fetch-target', 'sync-metadata'] as const) {
      await expect(
        runTufCommand(
          batchEnv,
          unsupportedAction,
          { 'install-state': path.join(outDir, 'unsupported.json') },
          { fetchFn, log: () => {} },
        ),
      ).rejects.toThrow(/--install-state is only supported by tuf fetch-targets/);
    }
    await expect(
      runTufCommand(
        batchEnv,
        'sync-metadata',
        { 'mirrors-output': path.join(outDir, 'unsupported-mirrors.json') },
        { fetchFn, log: () => {} },
      ),
    ).rejects.toThrow(/--mirrors-output is only supported by tuf refresh/);
    expect(calls).toEqual([]);
    expect(calls).toEqual([]);

    if (process.platform !== 'win32') {
      const rootAlias = path.join(outDir, 'root-alias.json');
      await symlink(files['root.json']!, rootAlias);
      await expect(
        runTufCommand(
          batchEnv,
          'fetch-targets',
          { ...baseArgs, state: rootAlias },
          { fetchFn, log: () => {} },
        ),
      ).rejects.toThrow(/--state must not overwrite --root/);
      expect(calls).toEqual([]);
      await expect(
        runTufCommand(
          batchEnv,
          'fetch-targets',
          { ...baseArgs, 'install-state': rootAlias },
          { fetchFn, log: () => {} },
        ),
      ).rejects.toThrow(/--install-state must not overwrite --root/);
      expect(calls).toEqual([]);

      const linkParent = path.join(outDir, 'link-parent');
      await mkdir(linkParent, { recursive: true });
      await symlink(outDir, path.join(linkParent, 'alias'));
      await expect(
        runTufCommand(
          batchEnv,
          'fetch-targets',
          {
            ...baseArgs,
            'target-path': [repo.alphaPath],
            'output-dir': path.join(linkParent, 'alias', 'newdir'),
            state: path.join(outDir, 'newdir', repo.alphaPath),
          },
          { fetchFn, log: () => {} },
        ),
      ).rejects.toThrow(/--state must not resolve to a target output path/);
      expect(calls).toEqual([]);
    }
  });


  it('writes and merges bounded install state atomically with optional client state', async () => {
    const repo = createBatchCliRepository();
    const files = await writeBatchFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-install-state-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'installed');
    const statePath = path.join(outDir, 'state.json');
    const installStatePath = path.join(outDir, 'install-state.json');
    const calls: string[] = [];
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      calls.push(url);
      const body = repo.routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const baseArgs = {
      root: files['root.json']!,
      'root-sha256': repo.root.document_sha256,
      mirrors: files['mirrors.json']!,
      'output-dir': outputDir,
      state: statePath,
      'install-state': installStatePath,
      now: NOW,
    };
    const firstLogs: string[] = [];
    const first = await runTufCommand(
      batchEnv,
      'fetch-targets',
      {
        ...baseArgs,
        'target-path': [repo.alphaPath, repo.betaPath],
      },
      { fetchFn, log: (line) => firstLogs.push(line) },
    );
    expect(first).toMatchObject({
      valid: true,
      state_file: statePath,
      install_state_file: installStatePath,
      install_state_targets: [repo.alphaPath, repo.betaPath],
    });
    expect(JSON.parse(firstLogs[0]!)).toEqual(first);
    const installState = JSON.parse(await readFile(installStatePath, 'utf8'));
    expect(installState).toEqual({
      state_version: 1,
      repository_id: 'signet-local-test',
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
          targets_role: 'targets',
          targets_version: 1,
          root_sha256: repo.root.document_sha256,
          root_version: 1,
        },
      },
    });
    expect(await readFile(path.join(outputDir, repo.alphaPath), 'utf8')).toBe(repo.alphaContent);
    expect(await readFile(path.join(outputDir, repo.betaPath), 'utf8')).toBe(repo.betaContent);

    const secondLogs: string[] = [];
    const second = await runTufCommand(
      batchEnv,
      'fetch-targets',
      {
        ...baseArgs,
        state: path.join(outDir, 'state-second.json'),
        'target-path': [repo.alphaPath],
        'output-dir': path.join(outDir, 'installed-second'),
      },
      { fetchFn, log: (line) => secondLogs.push(line) },
    );
    expect(second).toMatchObject({
      valid: true,
      install_state_file: installStatePath,
      install_state_targets: [repo.alphaPath, repo.betaPath],
    });
    expect(JSON.parse(secondLogs[0]!)).toEqual(second);
    expect(JSON.parse(await readFile(installStatePath, 'utf8'))).toEqual(installState);
    expect(
      await readFile(path.join(outDir, 'installed-second', repo.alphaPath), 'utf8'),
    ).toBe(repo.alphaContent);
    await expect(
      readFile(path.join(outDir, 'installed-second', repo.betaPath), 'utf8'),
    ).rejects.toThrow();
    expect(await readFile(path.join(outputDir, repo.betaPath), 'utf8')).toBe(repo.betaContent);
  });

  it('fails closed on install state mismatches and preserves existing state and outputs', async () => {
    const repo = createBatchCliRepository();
    const files = await writeBatchFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-install-fail-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'installed');
    await mkdir(outputDir, { recursive: true });
    await writeFile(path.join(outputDir, 'sentinel.txt'), 'keep');
    const routes = { ...repo.routes };
    const calls: string[] = [];
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      calls.push(url);
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const installStatePath = path.join(outDir, 'install-state.json');
    const baseArgs = {
      root: files['root.json']!,
      'root-sha256': repo.root.document_sha256,
      mirrors: files['mirrors.json']!,
      'target-path': [repo.alphaPath],
      'output-dir': outputDir,
      'install-state': installStatePath,
      now: NOW,
    };
    const mismatchedState = JSON.stringify({
      state_version: 1,
      repository_id: 'other-repo',
      targets: {},
    });
    await writeFile(installStatePath, mismatchedState);
    const mismatchLogs: string[] = [];
    await expect(
      runTufCommand(
        batchEnv,
        'fetch-targets',
        { ...baseArgs, 'target-path': [repo.alphaPath, repo.betaPath] },
        { fetchFn, log: (line) => mismatchLogs.push(line) },
      ),
    ).rejects.toThrow(/Unable to write TUF targets\/state: TUF_INSTALL_STATE_INVALID/);
    expect(JSON.parse(mismatchLogs[0]!)).toMatchObject({
      valid: true,
      install_state_file: installStatePath,
      write_error: expect.stringContaining('TUF_INSTALL_STATE_INVALID'),
    });
    expect(await readFile(installStatePath, 'utf8')).toBe(mismatchedState);
    await expect(readFile(path.join(outputDir, repo.alphaPath), 'utf8')).rejects.toThrow();
    await expect(readFile(path.join(outputDir, repo.betaPath), 'utf8')).rejects.toThrow();
    expect(await readFile(path.join(outputDir, 'sentinel.txt'), 'utf8')).toBe('keep');
    expect(calls).toHaveLength(5);

    calls.length = 0;
    const validState = JSON.stringify({
      state_version: 1,
      repository_id: 'signet-local-test',
      targets: {
        [repo.alphaPath]: {
          sha256: repo.alphaSha,
          length: repo.alphaBytes.byteLength,
          targets_role: 'targets',
          targets_version: 1,
          root_sha256: repo.root.document_sha256,
          root_version: 1,
        },
      },
    });
    await writeFile(installStatePath, validState);
    const tampered = repo.betaContent.replace('beta', 'betA');
    routes[`https://mirror.example.test/targets/${repo.betaFilename}`] = tampered;
    const tamperedLogs: string[] = [];
    await expect(
      runTufCommand(
        batchEnv,
        'fetch-targets',
        { ...baseArgs, 'target-path': [repo.alphaPath, repo.betaPath] },
        { fetchFn, log: (line) => tamperedLogs.push(line) },
      ),
    ).rejects.toThrow(/TUF verified target batch fetch failed: TUF_MIRROR_FETCH_FAILED/);
    expect(JSON.parse(tamperedLogs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      install_state_file: installStatePath,
    });
    expect(await readFile(installStatePath, 'utf8')).toBe(validState);
    await expect(readFile(path.join(outputDir, repo.alphaPath), 'utf8')).rejects.toThrow();
    await expect(readFile(path.join(outputDir, repo.betaPath), 'utf8')).rejects.toThrow();
    expect(await readFile(path.join(outputDir, 'sentinel.txt'), 'utf8')).toBe('keep');
  });

  it('preserves existing outputs and omits install_state_targets when staging install state fails', async () => {
    const repo = createBatchCliRepository();
    const files = await writeBatchFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-install-write-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'installed');
    await mkdir(outputDir, { recursive: true });
    await writeFile(path.join(outputDir, 'sentinel.txt'), 'keep');
    const installStatePath = path.join(outDir, 'missing-parent', 'install-state.json');
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const body = repo.routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const logs: string[] = [];
    await expect(
      runTufCommand(
        batchEnv,
        'fetch-targets',
        {
          root: files['root.json']!,
          'root-sha256': repo.root.document_sha256,
          mirrors: files['mirrors.json']!,
          'target-path': [repo.alphaPath],
          'output-dir': outputDir,
          'install-state': installStatePath,
          now: NOW,
        },
        { fetchFn, log: (line) => logs.push(line) },
      ),
    ).rejects.toThrow(/Unable to write TUF targets\/state/);
    const summary = JSON.parse(logs[0]!);
    expect(summary).toMatchObject({
      valid: true,
      install_state_file: installStatePath,
      write_error: expect.stringContaining('Unable to write TUF file'),
    });
    expect(summary).not.toHaveProperty('install_state_targets');
    await expect(readFile(path.join(outputDir, repo.alphaPath), 'utf8')).rejects.toThrow();
    expect(await readFile(path.join(outputDir, 'sentinel.txt'), 'utf8')).toBe('keep');
  });
});

describe('TUF refresh CLI command', () => {
  const refreshEnv = {
    API_ORIGIN: 'https://api.example.test',
    MCP_ORIGIN: 'https://mcp.example.test',
    WEBAPP_ORIGIN: 'https://webapp.example.test',
    REPO_ROOT: '/tmp/signet',
    API_ENV_FILE: '/tmp/api.env',
    WEBAPP_ENV_FILE: '/tmp/webapp.env',
    MCP_ENV_FILE: '/tmp/mcp.env',
  };

  function createRefreshCliRepository() {
    const rootKey1 = generateKey('ed25519');
    const rootKey2 = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const mirrorsKey = generateKey('ed25519');
    const root1 = createRootDocument({
      rootKeys: [rootKey1],
      targetsKeys: [targetsKey],
      mirrorsKeys: [mirrorsKey],
    });
    const root2 = createRootDocument({
      version: 2,
      expires: '2036-01-02T03:04:05Z',
      rootKeys: [rootKey2],
      targetsKeys: [targetsKey],
      mirrorsKeys: [mirrorsKey],
      signers: [rootKey1, rootKey2],
    });
    const targets1 = createTargetsDocument({ root: root1, targetsKeys: [targetsKey] });
    const targets2 = createTargetsDocument({
      root: root2,
      targetsKeys: [targetsKey],
      version: 2,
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
    return { root1, root2, targets1, targets2, mirrors1, mirrors2 };
  }

  function createMultiRootRefreshCliRepository() {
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
      expires: '2036-01-02T03:04:05Z',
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
  }

  async function writeRefreshFiles(files: Record<string, string>): Promise<Record<string, string>> {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-refresh-files-'));
    tempDirs.push(dir);
    const paths: Record<string, string> = {};
    for (const [name, content] of Object.entries(files)) {
      const filePath = path.join(dir, name);
      await writeFile(filePath, content, 'utf8');
      paths[name] = filePath;
    }
    return paths;
  }

  it('refreshes a rotated root with reissued mirrors, metadata, root output, and state atomically', async () => {
    const repo = createRefreshCliRepository();
    const files = await writeRefreshFiles({
      'root.json': repo.root1.text,
      'mirrors.json': repo.mirrors1.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-refresh-'));
    tempDirs.push(outDir);
    const initialStateDir = path.join(outDir, 'initial-metadata');
    const outputDir = path.join(outDir, 'metadata');
    const rootOutputPath = path.join(outDir, 'root-v2.json');
    const mirrorsOutputPath = path.join(outDir, 'mirrors-v2.json');
    const statePath = path.join(outDir, 'state.json');
    const routes: Record<string, string> = {
      'https://mirror.example.test/meta/root.json': repo.root2.text,
      'https://mirror.example.test/meta/mirrors.json': repo.mirrors2.text,
      'https://mirror.example.test/meta/targets.json': repo.targets2.text,
    };
    const calls: string[] = [];
    let phaseRoutes: Record<string, string> = {
      'https://mirror.example.test/meta/root.json': repo.root1.text,
      'https://mirror.example.test/meta/targets.json': repo.targets1.text,
    };
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      calls.push(url);
      const body = phaseRoutes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const initial = await runTufCommand(
      refreshEnv,
      'sync-metadata',
      {
        root: files['root.json']!,
        'root-sha256': repo.root1.document_sha256,
        mirrors: files['mirrors.json']!,
        'output-dir': initialStateDir,
        state: statePath,
        now: NOW,
      },
      { fetchFn, log: () => {} },
    );
    expect(initial).toMatchObject({ valid: true, state_file: statePath });
    calls.length = 0;
    phaseRoutes = routes;
    const logs: string[] = [];
    const result = await runTufCommand(
      refreshEnv,
      'refresh',
      {
        root: files['root.json']!,
        'root-sha256': repo.root1.document_sha256,
        mirrors: files['mirrors.json']!,
        'root-output': rootOutputPath,
        'mirrors-output': mirrorsOutputPath,
        'output-dir': outputDir,
        state: statePath,
        now: NOW,
      },
      { fetchFn, log: (line) => logs.push(line) },
    );
    expect(result).toMatchObject({
      valid: true,
      reason: 'refreshed',
      root_updated: true,
      root_output: rootOutputPath,
      mirrors_output: mirrorsOutputPath,
      output_dir: outputDir,
      state_file: statePath,
      previous_root_version: 1,
      root_version: 2,
      root_sha256: repo.root2.document_sha256,
      mirrors: { version: 2, sha256: repo.mirrors2.document_sha256 },
      mirrors_verification: { valid: true, version: 2 },
      root_update: { valid: true, updated: true, updates: [{ version: 2 }] },
      metadata: { valid: true, reason: 'synced', targets: { path: 'targets.json' } },
    });
    expect(result).not.toHaveProperty('state');
    const json = JSON.stringify(result);
    expect(json).not.toContain('"bytes"');
    expect(JSON.parse(logs[0]!)).toEqual(result);
    expect(calls).toEqual([
      'https://mirror.example.test/meta/root.json',
      'https://mirror.example.test/meta/mirrors.json',
      'https://mirror.example.test/meta/targets.json',
    ]);
    expect(await readFile(rootOutputPath, 'utf8')).toBe(repo.root2.text);
    expect(await readFile(mirrorsOutputPath, 'utf8')).toBe(repo.mirrors2.text);
    expect(await readFile(path.join(outputDir, 'targets.json'), 'utf8')).toBe(
      repo.targets2.text,
    );
    const state = JSON.parse(await readFile(statePath, 'utf8'));
    expect(state).toMatchObject({
      state_version: 1,
      repository_id: 'signet-local-test',
      root_sha256: repo.root2.document_sha256,
      root_version: 2,
      consistent_snapshot: false,
      targets: { version: 2, sha256: repo.targets2.document_sha256, text: repo.targets2.text },
    });
    const root2Input = path.join(outDir, 'root2-input.json');
    const mirrors2Input = path.join(outDir, 'mirrors2-input.json');
    await writeFile(root2Input, repo.root2.text, 'utf8');
    await writeFile(mirrors2Input, repo.mirrors2.text, 'utf8');
    const callCountBefore = calls.length;
    await expect(
      runTufCommand(
        refreshEnv,
        'refresh',
        {
          root: root2Input,
          'root-sha256': repo.root2.document_sha256,
          mirrors: mirrors2Input,
          'root-output': path.join(outDir, 'root3-output.json'),
          'mirrors-output': path.join(outDir, 'mirrors3-output.json'),
          'output-dir': path.join(outDir, 'metadata-next'),
          state: statePath,
          'repository-id': 'other-repo',
          now: NOW,
        },
        { fetchFn, log: () => {} },
      ),
    ).rejects.toThrow(/repository_id does not match --repository-id/);
    expect(calls).toHaveLength(callCountBefore);
  });

  it('accepts explicit updated mirrors and writes up-to-date root output without state', async () => {
    const repo = createRefreshCliRepository();
    const files = await writeRefreshFiles({
      'root.json': repo.root1.text,
      'mirrors.json': repo.mirrors1.text,
      'updated-mirrors.json': repo.mirrors2.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-refresh-update-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'metadata');
    const rootOutputPath = path.join(outDir, 'root-v2.json');
    const mirrorsOutputPath = path.join(outDir, 'mirrors-v2.json');
    const routes: Record<string, string> = {
      'https://mirror.example.test/meta/root.json': repo.root2.text,
      'https://mirror.example.test/meta/targets.json': repo.targets2.text,
    };
    const calls: string[] = [];
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      calls.push(url);
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const result = await runTufCommand(
      refreshEnv,
      'refresh',
      {
        root: files['root.json']!,
        'root-sha256': repo.root1.document_sha256,
        mirrors: files['mirrors.json']!,
        'updated-mirrors': files['updated-mirrors.json']!,
        'root-output': rootOutputPath,
        'mirrors-output': mirrorsOutputPath,
        'output-dir': outputDir,
        now: NOW,
      },
      { fetchFn, log: () => {} },
    );
    expect(result).toMatchObject({
      valid: true,
      reason: 'refreshed',
      root_updated: true,
      mirrors_verification: { valid: true, version: 2 },
    });
    expect(result).not.toHaveProperty('state_file');
    expect(calls).toEqual([
      'https://mirror.example.test/meta/root.json',
      'https://mirror.example.test/meta/targets.json',
    ]);
    expect(await readFile(rootOutputPath, 'utf8')).toBe(repo.root2.text);
    expect(await readFile(mirrorsOutputPath, 'utf8')).toBe(repo.mirrors2.text);

    const upToDateRoutes: Record<string, string> = {
      'https://mirror.example.test/meta/root.json': repo.root1.text,
      'https://mirror.example.test/meta/targets.json': repo.targets1.text,
    };
    const upToDateCalls: string[] = [];
    const upToDateFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      upToDateCalls.push(url);
      const body = upToDateRoutes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const upToDateRootOutput = path.join(outDir, 'root-current.json');
    const upToDateMirrorsOutput = path.join(outDir, 'mirrors-current.json');
    const upToDate = await runTufCommand(
      refreshEnv,
      'refresh',
      {
        root: files['root.json']!,
        'root-sha256': repo.root1.document_sha256,
        mirrors: files['mirrors.json']!,
        'root-output': upToDateRootOutput,
        'mirrors-output': upToDateMirrorsOutput,
        'output-dir': path.join(outDir, 'metadata-current'),
        now: NOW,
      },
      { fetchFn: upToDateFetch, log: () => {} },
    );
    expect(upToDate).toMatchObject({
      valid: true,
      root_updated: false,
      root_version: 1,
      mirrors_verification: { valid: true, version: 1 },
    });
    expect(upToDateCalls).toEqual([
      'https://mirror.example.test/meta/root.json',
      'https://mirror.example.test/meta/targets.json',
    ]);
    expect(await readFile(upToDateRootOutput, 'utf8')).toBe(repo.root1.text);
    expect(await readFile(upToDateMirrorsOutput, 'utf8')).toBe(repo.mirrors1.text);
  });

  it('refreshes across a consistent multi-root chain with per-root reissued mirrors', async () => {
    const repo = createMultiRootRefreshCliRepository();
    const files = await writeRefreshFiles({
      'root.json': repo.root1.text,
      'mirrors.json': repo.mirrors1.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-refresh-multi-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'metadata');
    const rootOutputPath = path.join(outDir, 'root-v3.json');
    const mirrorsOutputPath = path.join(outDir, 'mirrors-v3.json');
    const routes: Record<string, string> = {
      'https://mirror.example.test/meta/2.root.json': repo.root2.text,
      'https://mirror.example.test/meta/3.root.json': repo.root3.text,
      'https://mirror.example.test/meta/2.mirrors.json': repo.mirrors2.text,
      'https://mirror.example.test/meta/3.mirrors.json': repo.mirrors3.text,
      'https://mirror.example.test/meta/timestamp.json': repo.timestamp3.text,
      'https://mirror.example.test/meta/3.snapshot.json': repo.snapshot3.text,
      'https://mirror.example.test/meta/3.targets.json': repo.targets3.text,
    };
    const calls: string[] = [];
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      calls.push(url);
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const logs: string[] = [];
    const result = await runTufCommand(
      refreshEnv,
      'refresh',
      {
        root: files['root.json']!,
        'root-sha256': repo.root1.document_sha256,
        mirrors: files['mirrors.json']!,
        'root-output': rootOutputPath,
        'mirrors-output': mirrorsOutputPath,
        'output-dir': outputDir,
        now: NOW,
      },
      { fetchFn, log: (line) => logs.push(line) },
    );
    expect(result).toMatchObject({
      valid: true,
      reason: 'refreshed',
      root_updated: true,
      root_version: 3,
      root_sha256: repo.root3.document_sha256,
      consistent_snapshot: true,
      mirrors_verification: { valid: true, version: 3 },
      mirrors: { version: 3, sha256: repo.mirrors3.document_sha256 },
      root_update: {
        valid: true,
        updated: true,
        updates: [
          { version: 2, consistent_snapshot: true },
          { version: 3, consistent_snapshot: true },
        ],
      },
      metadata: {
        valid: true,
        reason: 'synced',
        timestamp: { path: 'timestamp.json' },
        snapshot: { path: '3.snapshot.json' },
        targets: { path: '3.targets.json' },
      },
    });
    expect(result).not.toHaveProperty('state');
    expect(JSON.stringify(result)).not.toContain('"bytes"');
    expect(JSON.parse(logs[0]!)).toEqual(result);
    expect(calls).toEqual([
      'https://mirror.example.test/meta/2.root.json',
      'https://mirror.example.test/meta/3.root.json',
      'https://mirror.example.test/meta/4.root.json',
      'https://mirror.example.test/meta/2.mirrors.json',
      'https://mirror.example.test/meta/3.mirrors.json',
      'https://mirror.example.test/meta/timestamp.json',
      'https://mirror.example.test/meta/3.snapshot.json',
      'https://mirror.example.test/meta/3.targets.json',
    ]);
    expect(await readFile(rootOutputPath, 'utf8')).toBe(repo.root3.text);
    expect(await readFile(mirrorsOutputPath, 'utf8')).toBe(repo.mirrors3.text);
    expect(await readFile(path.join(outputDir, '3.targets.json'), 'utf8')).toBe(
      repo.targets3.text,
    );
    expect(await readFile(path.join(outputDir, '3.snapshot.json'), 'utf8')).toBe(
      repo.snapshot3.text,
    );
    expect(await readFile(path.join(outputDir, 'timestamp.json'), 'utf8')).toBe(
      repo.timestamp3.text,
    );
  });

  it('preserves existing outputs on refresh failures and enforces usage/collision guards', async () => {
    const repo = createRefreshCliRepository();
    const files = await writeRefreshFiles({
      'root.json': repo.root1.text,
      'mirrors.json': repo.mirrors1.text,
      'previous-targets.json': repo.targets1.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-refresh-fail-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'metadata');
    await mkdir(outputDir, { recursive: true });
    const rootOutputPath = path.join(outDir, 'root-v2.json');
    const mirrorsOutputPath = path.join(outDir, 'mirrors-v2.json');
    await writeFile(rootOutputPath, 'sentinel-root');
    await writeFile(mirrorsOutputPath, 'sentinel-mirrors');
    await writeFile(path.join(outputDir, 'targets.json'), 'sentinel-targets');
    const statePath = path.join(outDir, 'state.json');
    const routeCalls: string[] = [];
    let routes: Record<string, string> = {
      'https://mirror.example.test/meta/root.json': repo.root2.text,
    };
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      routeCalls.push(url);
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const baseArgs = {
      root: files['root.json']!,
      'root-sha256': repo.root1.document_sha256,
      mirrors: files['mirrors.json']!,
      'root-output': rootOutputPath,
      'mirrors-output': mirrorsOutputPath,
      'output-dir': outputDir,
      now: NOW,
    };
    const failureLogs: string[] = [];
    await expect(
      runTufCommand(refreshEnv, 'refresh', baseArgs, {
        fetchFn,
        log: (line) => failureLogs.push(line),
      }),
    ).rejects.toThrow(/TUF client refresh failed: TUF_MIRROR_FETCH_FAILED/);
    expect(JSON.parse(failureLogs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      failed_path: 'mirrors.json',
      root_updated: true,
      root_output: rootOutputPath,
      mirrors_output: mirrorsOutputPath,
      output_dir: outputDir,
    });
    expect(routeCalls).toEqual([
      'https://mirror.example.test/meta/root.json',
      'https://mirror.example.test/meta/mirrors.json',
    ]);
    expect(await readFile(rootOutputPath, 'utf8')).toBe('sentinel-root');
    expect(await readFile(mirrorsOutputPath, 'utf8')).toBe('sentinel-mirrors');
    expect(await readFile(path.join(outputDir, 'targets.json'), 'utf8')).toBe(
      'sentinel-targets',
    );

    routes = {
      'https://mirror.example.test/meta/root.json': repo.root2.text,
      'https://mirror.example.test/meta/mirrors.json': repo.mirrors2.text,
      'https://mirror.example.test/meta/targets.json': repo.targets2.text,
    };
    routeCalls.length = 0;
    const missingParentRootOutput = path.join(outDir, 'missing-parent', 'root.json');
    const writeLogs: string[] = [];
    await expect(
      runTufCommand(
        refreshEnv,
        'refresh',
        { ...baseArgs, 'root-output': missingParentRootOutput },
        { fetchFn, log: (line) => writeLogs.push(line) },
      ),
    ).rejects.toThrow(/Unable to write TUF refresh outputs/);
    expect(JSON.parse(writeLogs[0]!)).toMatchObject({
      valid: true,
      write_error: expect.stringContaining('Unable to write TUF file'),
    });
    await expect(readFile(missingParentRootOutput, 'utf8')).rejects.toThrow();
    expect(await readFile(mirrorsOutputPath, 'utf8')).toBe('sentinel-mirrors');
    expect(await readFile(path.join(outputDir, 'targets.json'), 'utf8')).toBe(
      'sentinel-targets',
    );

    routeCalls.length = 0;
    routes = {
      'https://mirror.example.test/meta/root.json': repo.root1.text,
      'https://mirror.example.test/meta/targets.json': repo.targets1.text,
    };
    const collisionRootOutput = path.join(outputDir, 'targets.json');
    await expect(
      runTufCommand(
        refreshEnv,
        'refresh',
        { ...baseArgs, 'root-output': collisionRootOutput },
        { fetchFn, log: () => {} },
      ),
    ).rejects.toThrow(/must not collide/);
    expect(await readFile(path.join(outputDir, 'targets.json'), 'utf8')).toBe(
      'sentinel-targets',
    );

    const noCallCalls: string[] = [];
    const noCallFetch: typeof fetch = async () => {
      noCallCalls.push('called');
      return new Response('unexpected', { status: 500 });
    };
    const usageCases: Array<[Record<string, string | undefined>, RegExp]> = [
      [{ ...baseArgs, 'root-output': undefined }, /missing required --root-output/],
      [{ ...baseArgs, 'mirrors-output': undefined }, /missing required --mirrors-output/],
      [{ ...baseArgs, 'output-dir': undefined }, /missing required --output-dir/],
      [{ ...baseArgs, 'root-output': files['root.json']! }, /--root-output must not overwrite --root/],
      [{ ...baseArgs, 'mirrors-output': files['mirrors.json']! }, /--mirrors-output must not overwrite --mirrors/],
      [
        { ...baseArgs, 'mirrors-output': rootOutputPath },
        /--mirrors-output must not resolve to --root-output path/,
      ],
      [
        { ...baseArgs, state: mirrorsOutputPath },
        /--state must not resolve to --mirrors-output path/,
      ],
      [{ ...baseArgs, state: files['root.json']! }, /--state must not overwrite --root/],
      [
        { ...baseArgs, state: rootOutputPath },
        /--state must not resolve to --root-output path/,
      ],
      [
        { ...baseArgs, 'root-output': files['mirrors.json']! },
        /--root-output must not overwrite --mirrors/,
      ],
      [
        { ...baseArgs, state: statePath, 'previous-targets': files['previous-targets.json']! },
        /--state cannot be combined with --previous-targets/,
      ],
    ];
    for (const [args, pattern] of usageCases) {
      await expect(
        runTufCommand(refreshEnv, 'refresh', args as Record<string, string>, {
          fetchFn: noCallFetch,
          log: () => {},
        }),
      ).rejects.toThrow(pattern);
    }
    expect(noCallCalls).toEqual([]);

    routes = {
      'https://mirror.example.test/meta/root.json': repo.root2.text,
      'https://mirror.example.test/meta/mirrors.json': repo.mirrors2.text,
      'https://mirror.example.test/meta/targets.json': repo.targets2.text,
    };
    await writeFile(path.join(outputDir, 'targets.json'), repo.targets1.text);
    routeCalls.length = 0;
    await expect(
      runTufCommand(
        refreshEnv,
        'refresh',
        {
          ...baseArgs,
          'output-dir': outputDir,
          'previous-targets': path.join(outputDir, 'targets.json'),
        },
        { fetchFn, log: () => {} },
      ),
    ).rejects.toThrow(/output paths must not overwrite --previous-targets/);
    expect(await readFile(path.join(outputDir, 'targets.json'), 'utf8')).toBe(
      repo.targets1.text,
    );
  });
});

describe('TUF installed target CLI commands', () => {
  const verifyEnv = {
    API_ORIGIN: 'https://api.example.test',
    MCP_ORIGIN: 'https://mcp.example.test',
    WEBAPP_ORIGIN: 'https://webapp.example.test',
    REPO_ROOT: '/tmp/signet',
    API_ENV_FILE: '/tmp/api.env',
    WEBAPP_ENV_FILE: '/tmp/webapp.env',
    MCP_ENV_FILE: '/tmp/mcp.env',
  };

  function createInstalledCliRepository() {
    const alphaPath = 'alpha.json';
    const betaPath = 'beta.json';
    const alphaContent = '{"target":"alpha"}';
    const betaContent = '{"target":"beta"}';
    const alphaBytes = Buffer.from(alphaContent, 'utf8');
    const betaBytes = Buffer.from(betaContent, 'utf8');
    const alphaSha = sha256Hex(alphaBytes);
    const betaSha = sha256Hex(betaBytes);
    const alphaFilename = `${alphaSha}.${alphaPath}`;
    const betaFilename = `${betaSha}.${betaPath}`;
    const rootKey = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const snapshotKey = generateKey('ed25519');
    const timestampKey = generateKey('ecdsa');
    const mirrorsKey = generateKey('ed25519');
    const root = createRootDocument({
      consistent_snapshot: true,
      rootKeys: [rootKey],
      targetsKeys: [targetsKey],
      snapshotKeys: [snapshotKey],
      timestampKeys: [timestampKey],
      mirrorsKeys: [mirrorsKey],
    });
    const targets = createTargetsDocument({
      root,
      targetsKeys: [targetsKey],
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
    const mirrors = createMirrorsDocument({
      root,
      mirrorsKeys: [mirrorsKey],
      mirrors: [
        makeMirrorEntry({
          urlbase: 'https://mirror.example.test',
          metapath: 'meta/',
          targetspath: 'targets/',
          targetscontent: ['*.json'],
          metacontent: ['*.json'],
        }),
      ],
    });
    const routes: Record<string, string> = {
      'https://mirror.example.test/meta/timestamp.json': timestamp.text,
      'https://mirror.example.test/meta/1.snapshot.json': snapshot.text,
      'https://mirror.example.test/meta/1.targets.json': targets.text,
      [`https://mirror.example.test/targets/${alphaFilename}`]: alphaContent,
      [`https://mirror.example.test/targets/${betaFilename}`]: betaContent,
    };
    return {
      alphaPath,
      betaPath,
      alphaContent,
      betaContent,
      alphaBytes,
      betaBytes,
      alphaSha,
      betaSha,
      root,
      mirrors,
      routes,
    };
  }

  async function installFixture(): Promise<{
    repo: ReturnType<typeof createInstalledCliRepository>;
    outDir: string;
    outputDir: string;
    installStatePath: string;
  }> {
    const repo = createInstalledCliRepository();
    const filesDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-verify-files-'));
    tempDirs.push(filesDir);
    const rootPath = path.join(filesDir, 'root.json');
    const mirrorsPath = path.join(filesDir, 'mirrors.json');
    await writeFile(rootPath, repo.root.text, 'utf8');
    await writeFile(mirrorsPath, repo.mirrors.text, 'utf8');
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-verify-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'installed');
    const installStatePath = path.join(outDir, 'install-state.json');
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const body = repo.routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const installed = await runTufCommand(
      verifyEnv,
      'fetch-targets',
      {
        root: rootPath,
        'root-sha256': repo.root.document_sha256,
        mirrors: mirrorsPath,
        'target-path': [repo.alphaPath, repo.betaPath],
        'output-dir': outputDir,
        'install-state': installStatePath,
        now: NOW,
      },
      { fetchFn, log: () => {} },
    );
    expect(installed).toMatchObject({ valid: true });
    return { repo, outDir, outputDir, installStatePath };
  }

  it('installs nested targets, verifies, scans relative paths, prunes unrecorded, and cleans empty dirs', async () => {
    const targetPath = 'nested/dir/skill-publication.json';
    const content = '{"frozen":"nested-target"}';
    const bytes = Buffer.from(content, 'utf8');
    const sha = sha256Hex(bytes);
    const rootKey = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const snapshotKey = generateKey('ed25519');
    const timestampKey = generateKey('ecdsa');
    const mirrorsKey = generateKey('ed25519');
    const root = createRootDocument({
      consistent_snapshot: true,
      rootKeys: [rootKey],
      targetsKeys: [targetsKey],
      snapshotKeys: [snapshotKey],
      timestampKeys: [timestampKey],
      mirrorsKeys: [mirrorsKey],
    });
    const targets = createTargetsDocument({
      root,
      targetsKeys: [targetsKey],
      targets: {
        [targetPath]: {
          ...makeTarget(),
          length: bytes.byteLength,
          hashes: { sha256: sha },
        },
      },
    });
    const snapshot = createSnapshotDocument({ root, targets, snapshotKeys: [snapshotKey] });
    const timestamp = createTimestampDocument({ root, snapshot, timestampKeys: [timestampKey] });
    const mirrors = createMirrorsDocument({
      root,
      mirrorsKeys: [mirrorsKey],
      mirrors: [
        makeMirrorEntry({
          urlbase: 'https://mirror.example.test',
          metapath: 'meta/',
          targetspath: 'targets/',
          metacontent: ['*.json'],
          targetscontent: ['nested/dir/*.json'],
        }),
      ],
    });
    const filenames = tufConsistentTargetFilename(sha, targetPath);
    const routes: Record<string, string> = {
      'https://mirror.example.test/meta/timestamp.json': timestamp.text,
      'https://mirror.example.test/meta/1.snapshot.json': snapshot.text,
      'https://mirror.example.test/meta/1.targets.json': targets.text,
      [`https://mirror.example.test/targets/${filenames}`]: content,
    };
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const filesDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-nested-files-'));
    tempDirs.push(filesDir);
    const rootPath = path.join(filesDir, 'root.json');
    const mirrorsPath = path.join(filesDir, 'mirrors.json');
    await writeFile(rootPath, root.text, 'utf8');
    await writeFile(mirrorsPath, mirrors.text, 'utf8');
    const outRoot = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-nested-out-'));
    tempDirs.push(outRoot);
    const outputDir = path.join(outRoot, 'installed');
    const installStatePath = path.join(outRoot, 'install-state.json');
    const installed = await runTufCommand(
      verifyEnv,
      'fetch-targets',
      {
        root: rootPath,
        'root-sha256': root.document_sha256,
        mirrors: mirrorsPath,
        'target-path': [targetPath],
        'output-dir': outputDir,
        'install-state': installStatePath,
        now: NOW,
      },
      { fetchFn, log: () => {} },
    );
    expect(installed).toMatchObject({ valid: true, target_paths: [targetPath] });
    expect(await readFile(path.join(outputDir, 'nested', 'dir', 'skill-publication.json'), 'utf8')).toBe(content);
    expect(JSON.parse(await readFile(installStatePath, 'utf8')).targets).toHaveProperty(targetPath);

    const verified = await runTufCommand(
      verifyEnv,
      'verify-installed-targets',
      { 'install-state': installStatePath, 'output-dir': outputDir },
      { log: () => {} },
    );
    expect(verified).toMatchObject({ valid: true, reason: 'verified', verified: 1 });

    const scan = await runTufCommand(
      verifyEnv,
      'scan-installed-targets',
      { 'install-state': installStatePath, 'output-dir': outputDir },
      { log: () => {} },
    );
    expect(scan).toMatchObject({
      valid: true,
      reason: 'reconciled',
      unrecorded_count: 0,
      unrecorded_entries: [],
      target_paths: [targetPath],
    });

    const extraPath = 'nested/dir/extra.txt';
    await writeFile(path.join(outputDir, 'nested', 'dir', 'extra.txt'), 'extra', 'utf8');
    await expect(
      runTufCommand(
        verifyEnv,
        'scan-installed-targets',
        { 'install-state': installStatePath, 'output-dir': outputDir },
        { log: () => {} },
      ),
    ).rejects.toThrow(/TUF_INSTALLED_TARGET_UNRECORDED/);
    const prunedExtraLogs: string[] = [];
    const prunedExtra = await runTufCommand(
      verifyEnv,
      'prune-unrecorded-targets',
      {
        'install-state': installStatePath,
        'output-dir': outputDir,
        'target-path': [extraPath],
      },
      { log: (line) => prunedExtraLogs.push(line) },
    );
    expect(prunedExtra).toMatchObject({ valid: true, deleted_target_paths: [extraPath] });
    expect(JSON.parse(prunedExtraLogs[0]!)).toEqual(prunedExtra);
    expect(await lstat(path.join(outputDir, 'nested', 'dir', 'extra.txt')).catch(() => undefined)).toBeUndefined();

    const pruned = await runTufCommand(
      verifyEnv,
      'prune-installed-targets',
      {
        'install-state': installStatePath,
        'output-dir': outputDir,
        'target-path': [targetPath],
      },
      { log: () => {} },
    );
    expect(pruned).toMatchObject({ valid: true, removed_target_paths: [targetPath] });
    expect((await lstat(outputDir)).isDirectory()).toBe(true);
    expect(await lstat(path.join(outputDir, 'nested')).catch(() => undefined)).toBeUndefined();
    expect(await readdir(outputDir)).toEqual([]);
  });

  it('rejects symlinked parent directories when installing nested targets', async () => {
    const targetPath = 'nested/dir/skill-publication.json';
    const content = '{"frozen":"symlink"}';
    const bytes = Buffer.from(content, 'utf8');
    const sha = sha256Hex(bytes);
    const rootKey = generateKey('ed25519');
    const targetsKey = generateKey('ecdsa');
    const snapshotKey = generateKey('ed25519');
    const timestampKey = generateKey('ecdsa');
    const mirrorsKey = generateKey('ed25519');
    const root = createRootDocument({
      consistent_snapshot: true,
      rootKeys: [rootKey],
      targetsKeys: [targetsKey],
      snapshotKeys: [snapshotKey],
      timestampKeys: [timestampKey],
      mirrorsKeys: [mirrorsKey],
    });
    const targets = createTargetsDocument({
      root,
      targetsKeys: [targetsKey],
      targets: { [targetPath]: { ...makeTarget(), length: bytes.byteLength, hashes: { sha256: sha } } },
    });
    const snapshot = createSnapshotDocument({ root, targets, snapshotKeys: [snapshotKey] });
    const timestamp = createTimestampDocument({ root, snapshot, timestampKeys: [timestampKey] });
    const mirrors = createMirrorsDocument({
      root,
      mirrorsKeys: [mirrorsKey],
      mirrors: [makeMirrorEntry({
        urlbase: 'https://mirror.example.test',
        metapath: 'meta/', targetspath: 'targets/',
        metacontent: ['*.json'], targetscontent: ['nested/dir/*.json'],
      })],
    });
    const filename = tufConsistentTargetFilename(sha, targetPath);
    const routes: Record<string, string> = {
      'https://mirror.example.test/meta/timestamp.json': timestamp.text,
      'https://mirror.example.test/meta/1.snapshot.json': snapshot.text,
      'https://mirror.example.test/meta/1.targets.json': targets.text,
      [`https://mirror.example.test/targets/${filename}`]: content,
    };
    const fetchFn: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const body = routes[url];
      return body === undefined ? new Response('missing', { status: 404 }) : new Response(body, { status: 200 });
    };
    const filesDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-symlink-files-'));
    tempDirs.push(filesDir);
    const rootPath = path.join(filesDir, 'root.json');
    const mirrorsPath = path.join(filesDir, 'mirrors.json');
    await writeFile(rootPath, root.text, 'utf8');
    await writeFile(mirrorsPath, mirrors.text, 'utf8');
    const outRoot = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-symlink-out-'));
    tempDirs.push(outRoot);
    const outputDir = path.join(outRoot, 'installed');
    const outsideDir = path.join(outRoot, 'outside');
    await mkdir(outputDir, { recursive: true });
    await mkdir(outsideDir, { recursive: true });
    await symlink(outsideDir, path.join(outputDir, 'nested'));
    await expect(
      runTufCommand(
        verifyEnv,
        'fetch-targets',
        {
          root: rootPath,
          'root-sha256': root.document_sha256,
          mirrors: mirrorsPath,
          'target-path': [targetPath],
          'output-dir': outputDir,
          now: NOW,
        },
        { fetchFn, log: () => {} },
      ),
    ).rejects.toThrow(/non-directory or symbolic-link parent/);
    expect(await readdir(outsideDir)).toEqual([]);
  });

  it('verifies installed files and reports digest, length, and missing failures read-only', async () => {
    const { repo, outputDir, installStatePath } = await installFixture();
    const logs: string[] = [];
    const verified = await runTufCommand(
      verifyEnv,
      'verify-installed-targets',
      { 'install-state': installStatePath, 'output-dir': outputDir },
      { log: (line) => logs.push(line) },
    );
    expect(verified).toMatchObject({
      valid: true,
      reason: 'verified',
      repository_id: 'signet-local-test',
      output_dir: outputDir,
      install_state_file: installStatePath,
      max_bytes: 1048576,
      checked: 2,
      verified: 2,
      failed: 0,
      missing: 0,
    });
    expect(JSON.parse(logs[0]!)).toEqual(verified);
    expect(JSON.stringify(verified)).not.toContain('"bytes"');
    expect(
      await readFile(path.join(outputDir, repo.alphaPath), 'utf8'),
    ).toBe(repo.alphaContent);
    expect(
      await readFile(path.join(outputDir, repo.betaPath), 'utf8'),
    ).toBe(repo.betaContent);

    const alphaFile = path.join(outputDir, repo.alphaPath);
    const betaFile = path.join(outputDir, repo.betaPath);
    const tampered = repo.alphaContent.replace('alpha', 'alphA');
    expect(Buffer.byteLength(tampered, 'utf8')).toBe(repo.alphaBytes.byteLength);
    await writeFile(alphaFile, tampered, 'utf8');
    const digestLogs: string[] = [];
    await expect(
      runTufCommand(
        verifyEnv,
        'verify-installed-targets',
        { 'install-state': installStatePath, 'output-dir': outputDir },
        { log: (line) => digestLogs.push(line) },
      ),
    ).rejects.toThrow(/TUF installed target verification failed: TUF_INSTALLED_TARGET_DIGEST_MISMATCH/);
    const digestSummary = JSON.parse(digestLogs[0]!);
    expect(digestSummary).toMatchObject({
      valid: false,
      reason: 'TUF_INSTALLED_TARGET_DIGEST_MISMATCH',
      checked: 2,
      verified: 1,
      failed: 1,
      missing: 0,
    });
    expect(digestSummary.targets[0]).toMatchObject({
      target_path: repo.alphaPath,
      status: 'digest_mismatch',
      valid: false,
    });
    expect(await readFile(alphaFile, 'utf8')).toBe(tampered);

    await writeFile(alphaFile, repo.alphaContent, 'utf8');
    await rm(betaFile);
    const missingLogs: string[] = [];
    await expect(
      runTufCommand(
        verifyEnv,
        'verify-installed-targets',
        { 'install-state': installStatePath, 'output-dir': outputDir },
        { log: (line) => missingLogs.push(line) },
      ),
    ).rejects.toThrow(/TUF installed target verification failed: TUF_INSTALLED_TARGET_MISSING/);
    expect(JSON.parse(missingLogs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_INSTALLED_TARGET_MISSING',
      checked: 2,
      verified: 1,
      failed: 1,
      missing: 1,
      targets: [
        { target_path: repo.alphaPath, status: 'verified', valid: true },
        { target_path: repo.betaPath, status: 'missing', valid: false },
      ],
    });

    await writeFile(betaFile, repo.betaContent, 'utf8');
    await writeFile(alphaFile, `${repo.alphaContent}x`, 'utf8');
    const lengthLogs: string[] = [];
    await expect(
      runTufCommand(
        verifyEnv,
        'verify-installed-targets',
        { 'install-state': installStatePath, 'output-dir': outputDir },
        { log: (line) => lengthLogs.push(line) },
      ),
    ).rejects.toThrow(/TUF installed target verification failed: TUF_INSTALLED_TARGET_LENGTH_MISMATCH/);
    expect(JSON.parse(lengthLogs[0]!).targets[0]).toMatchObject({
      target_path: repo.alphaPath,
      status: 'length_mismatch',
      actual_length: repo.alphaBytes.byteLength + 1,
      expected_length: repo.alphaBytes.byteLength,
    });
  });

  it('enforces max-bytes, regular-file requirements, state validity, and usage bounds', async () => {
    const { repo, outputDir, installStatePath } = await installFixture();
    const maxLogs: string[] = [];
    await expect(
      runTufCommand(
        verifyEnv,
        'verify-installed-targets',
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          'max-bytes': '4',
        },
        { log: (line) => maxLogs.push(line) },
      ),
    ).rejects.toThrow(/TUF installed target verification failed: TUF_INSTALLED_TARGET_TOO_LARGE/);
    expect(JSON.parse(maxLogs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_INSTALLED_TARGET_TOO_LARGE',
      max_bytes: 4,
      checked: 2,
      failed: 2,
      targets: [
        { target_path: repo.alphaPath, status: 'too_large', reason: 'TUF_INSTALLED_TARGET_TOO_LARGE' },
        { target_path: repo.betaPath, status: 'too_large', reason: 'TUF_INSTALLED_TARGET_TOO_LARGE' },
      ],
    });

    const actualStatePath = path.join(path.dirname(installStatePath), 'actual-size-state.json');
    const parsedState = JSON.parse(await readFile(installStatePath, 'utf8'));
    for (const targetPath of Object.keys(parsedState.targets)) {
      parsedState.targets[targetPath].length = 1;
      parsedState.targets[targetPath].sha256 = 'ab'.repeat(32);
    }
    await writeFile(actualStatePath, JSON.stringify(parsedState), 'utf8');
    const actualSizeLogs: string[] = [];
    await expect(
      runTufCommand(
        verifyEnv,
        'verify-installed-targets',
        {
          'install-state': actualStatePath,
          'output-dir': outputDir,
          'max-bytes': '4',
        },
        { log: (line) => actualSizeLogs.push(line) },
      ),
    ).rejects.toThrow(/TUF installed target verification failed: TUF_INSTALLED_TARGET_TOO_LARGE/);
    const actualSizeSummary = JSON.parse(actualSizeLogs[0]!);
    expect(actualSizeSummary).toMatchObject({
      valid: false,
      reason: 'TUF_INSTALLED_TARGET_TOO_LARGE',
      max_bytes: 4,
      checked: 2,
      failed: 2,
      targets: [
        {
          target_path: repo.alphaPath,
          status: 'too_large',
          reason: 'TUF_INSTALLED_TARGET_TOO_LARGE',
          actual_length: repo.alphaBytes.byteLength,
        },
        {
          target_path: repo.betaPath,
          status: 'too_large',
          reason: 'TUF_INSTALLED_TARGET_TOO_LARGE',
          actual_length: repo.betaBytes.byteLength,
        },
      ],
    });
    expect(actualSizeSummary.targets[0]).not.toHaveProperty('actual_sha256');

    const alphaFile = path.join(outputDir, repo.alphaPath);
    if (process.platform !== 'win32') {
      await rm(alphaFile);
      await symlink(path.join(outputDir, repo.betaPath), alphaFile);
      const symlinkLogs: string[] = [];
      await expect(
        runTufCommand(
          verifyEnv,
          'verify-installed-targets',
          { 'install-state': installStatePath, 'output-dir': outputDir },
          { log: (line) => symlinkLogs.push(line) },
        ),
      ).rejects.toThrow(/TUF installed target verification failed: TUF_INSTALLED_TARGET_NOT_REGULAR/);
      expect(JSON.parse(symlinkLogs[0]!).targets[0]).toMatchObject({
        target_path: repo.alphaPath,
        status: 'invalid',
        reason: 'TUF_INSTALLED_TARGET_NOT_REGULAR',
      });
    }
    await rm(alphaFile, { force: true });
    await mkdir(alphaFile);
    const nonRegularLogs: string[] = [];
    await expect(
      runTufCommand(
        verifyEnv,
        'verify-installed-targets',
        { 'install-state': installStatePath, 'output-dir': outputDir },
        { log: (line) => nonRegularLogs.push(line) },
      ),
    ).rejects.toThrow(/TUF installed target verification failed: TUF_INSTALLED_TARGET_NOT_REGULAR/);
    expect(JSON.parse(nonRegularLogs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_INSTALLED_TARGET_NOT_REGULAR',
      checked: 2,
      verified: 1,
      failed: 1,
      targets: [
        { target_path: repo.alphaPath, status: 'invalid', reason: 'TUF_INSTALLED_TARGET_NOT_REGULAR' },
        { target_path: repo.betaPath, status: 'verified' },
      ],
    });

    const notDirectoryPath = path.join(path.dirname(installStatePath), 'not-a-directory');
    await writeFile(notDirectoryPath, 'file', 'utf8');
    const enotdirLogs: string[] = [];
    await expect(
      runTufCommand(
        verifyEnv,
        'verify-installed-targets',
        { 'install-state': installStatePath, 'output-dir': notDirectoryPath },
        { log: (line) => enotdirLogs.push(line) },
      ),
    ).rejects.toThrow(/TUF installed target verification failed: TUF_INSTALLED_TARGET_UNREADABLE/);
    expect(JSON.parse(enotdirLogs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_INSTALLED_TARGET_UNREADABLE',
      checked: 2,
      failed: 2,
      targets: [
        { target_path: repo.alphaPath, status: 'invalid', reason: 'TUF_INSTALLED_TARGET_UNREADABLE' },
        { target_path: repo.betaPath, status: 'invalid', reason: 'TUF_INSTALLED_TARGET_UNREADABLE' },
      ],
    });

    const emptyStatePath = path.join(path.dirname(installStatePath), 'empty-install-state.json');
    await writeFile(
      emptyStatePath,
      JSON.stringify({ state_version: 1, repository_id: 'signet-local-test', targets: {} }),
    );
    const empty = await runTufCommand(
      verifyEnv,
      'verify-installed-targets',
      { 'install-state': emptyStatePath, 'output-dir': outputDir },
      { log: () => {} },
    );
    expect(empty).toMatchObject({
      valid: true,
      reason: 'verified',
      checked: 0,
      verified: 0,
      failed: 0,
      missing: 0,
      targets: [],
    });

    const missingStatePath = path.join(path.dirname(installStatePath), 'missing-state.json');
    await expect(
      runTufCommand(
        verifyEnv,
        'verify-installed-targets',
        { 'install-state': missingStatePath, 'output-dir': outputDir },
        { log: () => {} },
      ),
    ).rejects.toThrow(/Unable to read TUF install state file .*: file does not exist/);

    const invalidStatePath = path.join(path.dirname(installStatePath), 'invalid-state.json');
    await writeFile(invalidStatePath, '{not-json');
    await expect(
      runTufCommand(
        verifyEnv,
        'verify-installed-targets',
        { 'install-state': invalidStatePath, 'output-dir': outputDir },
        { log: () => {} },
      ),
    ).rejects.toThrow(/Invalid TUF install state file .*: TUF_INSTALL_STATE_INVALID/);

    const usageCases: Array<[Record<string, string | undefined>, RegExp]> = [
      [
        { 'install-state': installStatePath },
        /missing required --output-dir/,
      ],
      [
        { 'output-dir': outputDir },
        /missing required --install-state/,
      ],
      [
        { 'install-state': installStatePath, 'output-dir': outputDir, 'max-bytes': '0' },
        /--max-bytes must be between 1 and 16777216/,
      ],
      [
        { 'install-state': installStatePath, 'output-dir': outputDir, 'max-bytes': '16777217' },
        /--max-bytes must be between 1 and 16777216/,
      ],
    ];
    for (const [args, pattern] of usageCases) {
      await expect(
        runTufCommand(
          verifyEnv,
          'verify-installed-targets',
          args as Record<string, string>,
          { log: () => {} },
        ),
      ).rejects.toThrow(pattern);
    }
  });

  it('plans and prunes explicitly selected installed targets and state entries', async () => {
    const { repo, outDir, outputDir, installStatePath } = await installFixture();
    const extraPath = path.join(outputDir, 'extra.json');
    await writeFile(extraPath, '{"extra":true}', 'utf8');
    const stateBefore = await readFile(installStatePath, 'utf8');
    const alphaFile = path.join(outputDir, repo.alphaPath);
    const betaFile = path.join(outputDir, repo.betaPath);
    const alphaBefore = await readFile(alphaFile, 'utf8');

    const planLogs: string[] = [];
    const plan = await runTufCommand(
      verifyEnv,
      'prune-installed-targets',
      {
        'install-state': installStatePath,
        'output-dir': outputDir,
        'target-path': repo.betaPath,
        'dry-run': true,
      },
      { log: (line) => planLogs.push(line) },
    );
    expect(plan).toMatchObject({
      valid: true,
      reason: 'planned',
      dry_run: true,
      state_updated: false,
      repository_id: 'signet-local-test',
      install_state_file: installStatePath,
      output_dir: outputDir,
      max_bytes: 1048576,
      target_paths: [repo.betaPath],
      verified_target_paths: [repo.betaPath],
      missing_target_paths: [],
      removed_target_paths: [],
      deleted_target_paths: [],
      remaining_target_paths: [repo.alphaPath],
      checked: 1,
      verified: 1,
      failed: 0,
      missing: 0,
    });
    expect(JSON.parse(planLogs[0]!)).toEqual(plan);
    expect((plan['targets'] as Array<Record<string, unknown>>)[0]).toMatchObject({
      target_path: repo.betaPath,
      valid: true,
      status: 'verified',
      reason: 'verified',
      expected_sha256: repo.betaSha,
      actual_sha256: repo.betaSha,
      expected_length: repo.betaBytes.byteLength,
      actual_length: repo.betaBytes.byteLength,
      targets_role: 'targets',
      targets_version: 1,
      root_sha256: repo.root.document_sha256,
      root_version: 1,
    });
    expect(await readFile(installStatePath, 'utf8')).toBe(stateBefore);
    expect(await readFile(betaFile, 'utf8')).toBe(repo.betaContent);
    expect(await readFile(extraPath, 'utf8')).toBe('{"extra":true}');

    const pruneLogs: string[] = [];
    const pruned = await runTufCommand(
      verifyEnv,
      'prune-installed-targets',
      {
        'install-state': installStatePath,
        'output-dir': outputDir,
        'target-path': repo.betaPath,
      },
      { log: (line) => pruneLogs.push(line) },
    );
    expect(pruned).toMatchObject({
      valid: true,
      reason: 'pruned',
      dry_run: false,
      state_updated: true,
      repository_id: 'signet-local-test',
      install_state_file: installStatePath,
      output_dir: outputDir,
      max_bytes: 1048576,
      target_paths: [repo.betaPath],
      verified_target_paths: [repo.betaPath],
      missing_target_paths: [],
      removed_target_paths: [repo.betaPath],
      deleted_target_paths: [repo.betaPath],
      remaining_target_paths: [repo.alphaPath],
      checked: 1,
      verified: 1,
      failed: 0,
      missing: 0,
    });
    expect(JSON.parse(pruneLogs[0]!)).toEqual(pruned);
    await expect(readFile(betaFile, 'utf8')).rejects.toMatchObject({ code: 'ENOENT' });
    expect(await readFile(alphaFile, 'utf8')).toBe(alphaBefore);
    expect(await readFile(extraPath, 'utf8')).toBe('{"extra":true}');
    const nextState = JSON.parse(await readFile(installStatePath, 'utf8')) as {
      state_version: number;
      repository_id: string;
      targets: Record<string, unknown>;
    };
    expect(nextState).toEqual({
      state_version: 1,
      repository_id: 'signet-local-test',
      targets: {
        [repo.alphaPath]: {
          sha256: repo.alphaSha,
          length: repo.alphaBytes.byteLength,
          targets_role: 'targets',
          targets_version: 1,
          root_sha256: repo.root.document_sha256,
          root_version: 1,
        },
      },
    });
    expect((await readdir(outputDir)).sort()).toEqual(
      [repo.alphaPath, 'extra.json'].sort(),
    );
    expect((await readdir(outDir)).sort()).toEqual(
      ['install-state.json', 'installed'].sort(),
    );

    await rm(alphaFile);
    const missingPlanLogs: string[] = [];
    const missingPlan = await runTufCommand(
      verifyEnv,
      'prune-installed-targets',
      {
        'install-state': installStatePath,
        'output-dir': outputDir,
        'target-path': repo.alphaPath,
        'dry-run': true,
      },
      { log: (line) => missingPlanLogs.push(line) },
    );
    expect(missingPlan).toMatchObject({
      valid: true,
      reason: 'planned',
      dry_run: true,
      state_updated: false,
      target_paths: [repo.alphaPath],
      verified_target_paths: [],
      missing_target_paths: [repo.alphaPath],
      removed_target_paths: [],
      deleted_target_paths: [],
      remaining_target_paths: [],
      checked: 1,
      verified: 0,
      failed: 0,
      missing: 1,
      targets: [
        {
          target_path: repo.alphaPath,
          valid: false,
          status: 'missing',
          reason: 'TUF_INSTALLED_TARGET_MISSING',
        },
      ],
    });
    expect(JSON.parse(await readFile(installStatePath, 'utf8'))).toEqual(nextState);

    const missingPruneLogs: string[] = [];
    const missingPrune = await runTufCommand(
      verifyEnv,
      'prune-installed-targets',
      {
        'install-state': installStatePath,
        'output-dir': outputDir,
        'target-path': repo.alphaPath,
      },
      { log: (line) => missingPruneLogs.push(line) },
    );
    expect(missingPrune).toMatchObject({
      valid: true,
      reason: 'pruned',
      dry_run: false,
      state_updated: true,
      target_paths: [repo.alphaPath],
      verified_target_paths: [],
      missing_target_paths: [repo.alphaPath],
      removed_target_paths: [repo.alphaPath],
      deleted_target_paths: [],
      remaining_target_paths: [],
      checked: 1,
      verified: 0,
      failed: 0,
      missing: 1,
    });
    expect(JSON.parse(await readFile(installStatePath, 'utf8'))).toEqual({
      state_version: 1,
      repository_id: 'signet-local-test',
      targets: {},
    });
    expect(await readFile(extraPath, 'utf8')).toBe('{"extra":true}');
    expect((await readdir(outputDir)).sort()).toEqual(['extra.json']);
    expect((await readdir(outDir)).sort()).toEqual(
      ['install-state.json', 'installed'].sort(),
    );
  });

  it('blocks prune without changes on verification, file-type, cap, and usage errors', async () => {
    const { repo, outDir, outputDir, installStatePath } = await installFixture();
    const alphaFile = path.join(outputDir, repo.alphaPath);
    const betaFile = path.join(outputDir, repo.betaPath);
    const stateBefore = await readFile(installStatePath, 'utf8');
    const betaBefore = await readFile(betaFile, 'utf8');
    const tampered = repo.alphaContent.replace('alpha', 'alphA');
    expect(Buffer.byteLength(tampered, 'utf8')).toBe(repo.alphaBytes.byteLength);
    await writeFile(alphaFile, tampered, 'utf8');

    const digestLogs: string[] = [];
    await expect(
      runTufCommand(
        verifyEnv,
        'prune-installed-targets',
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          'target-path': [repo.betaPath, repo.alphaPath],
        },
        { log: (line) => digestLogs.push(line) },
      ),
    ).rejects.toThrow(/TUF installed target prune failed: TUF_INSTALLED_TARGET_DIGEST_MISMATCH/);
    expect(JSON.parse(digestLogs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_INSTALLED_TARGET_DIGEST_MISMATCH',
      dry_run: false,
      state_updated: false,
      target_paths: [repo.alphaPath, repo.betaPath],
      verified_target_paths: [repo.betaPath],
      missing_target_paths: [],
      removed_target_paths: [],
      deleted_target_paths: [],
      remaining_target_paths: [repo.alphaPath, repo.betaPath],
      checked: 2,
      verified: 1,
      failed: 1,
      missing: 0,
    });
    const digestSummary = JSON.parse(digestLogs[0]!);
    expect(digestSummary.targets[0]).toMatchObject({
      target_path: repo.alphaPath,
      status: 'digest_mismatch',
      reason: 'TUF_INSTALLED_TARGET_DIGEST_MISMATCH',
    });
    expect(digestSummary.targets[1]).toMatchObject({
      target_path: repo.betaPath,
      status: 'verified',
    });
    expect(await readFile(alphaFile, 'utf8')).toBe(tampered);
    expect(await readFile(betaFile, 'utf8')).toBe(betaBefore);
    expect(await readFile(installStatePath, 'utf8')).toBe(stateBefore);

    const capLogs: string[] = [];
    await expect(
      runTufCommand(
        verifyEnv,
        'prune-installed-targets',
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          'target-path': repo.betaPath,
          'max-bytes': '4',
        },
        { log: (line) => capLogs.push(line) },
      ),
    ).rejects.toThrow(/TUF installed target prune failed: TUF_INSTALLED_TARGET_TOO_LARGE/);
    expect(JSON.parse(capLogs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_INSTALLED_TARGET_TOO_LARGE',
      max_bytes: 4,
      state_updated: false,
      deleted_target_paths: [],
      removed_target_paths: [],
    });
    expect(await readFile(betaFile, 'utf8')).toBe(betaBefore);
    expect(await readFile(installStatePath, 'utf8')).toBe(stateBefore);

    await writeFile(alphaFile, repo.alphaContent, 'utf8');
    if (process.platform !== 'win32') {
      await rm(alphaFile);
      await symlink(betaFile, alphaFile);
      const symlinkLogs: string[] = [];
      await expect(
        runTufCommand(
          verifyEnv,
          'prune-installed-targets',
          {
            'install-state': installStatePath,
            'output-dir': outputDir,
            'target-path': repo.alphaPath,
          },
          { log: (line) => symlinkLogs.push(line) },
        ),
      ).rejects.toThrow(/TUF installed target prune failed: TUF_INSTALLED_TARGET_NOT_REGULAR/);
      expect(JSON.parse(symlinkLogs[0]!).targets[0]).toMatchObject({
        target_path: repo.alphaPath,
        status: 'invalid',
        reason: 'TUF_INSTALLED_TARGET_NOT_REGULAR',
      });
      expect((await lstat(alphaFile)).isSymbolicLink()).toBe(true);
      expect(await readFile(betaFile, 'utf8')).toBe(betaBefore);
      expect(await readFile(installStatePath, 'utf8')).toBe(stateBefore);
    }
    await rm(alphaFile, { force: true });
    await writeFile(alphaFile, repo.alphaContent, 'utf8');

    const notDirectoryPath = path.join(outDir, 'not-a-directory');
    await writeFile(notDirectoryPath, 'file', 'utf8');
    for (const outputPath of [notDirectoryPath, path.join(outDir, 'missing-dir')]) {
      const logs: string[] = [];
      await expect(
        runTufCommand(
          verifyEnv,
          'prune-installed-targets',
          {
            'install-state': installStatePath,
            'output-dir': outputPath,
            'target-path': repo.alphaPath,
          },
          { log: (line) => logs.push(line) },
        ),
      ).rejects.toThrow(/Unable to access TUF output directory/);
      expect(logs).toHaveLength(0);
    }
    expect(await readFile(installStatePath, 'utf8')).toBe(stateBefore);

    const unknownLogs: string[] = [];
    await expect(
      runTufCommand(
        verifyEnv,
        'prune-installed-targets',
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          'target-path': 'unknown.json',
        },
        { log: (line) => unknownLogs.push(line) },
      ),
    ).rejects.toThrow(/Invalid TUF install prune request: TUF_INSTALL_PRUNE_INVALID/);
    expect(unknownLogs).toHaveLength(0);
    expect(await readFile(installStatePath, 'utf8')).toBe(stateBefore);

    const collisionStatePath = path.join(outputDir, repo.alphaPath);
    await writeFile(collisionStatePath, stateBefore, 'utf8');
    await expect(
      runTufCommand(
        verifyEnv,
        'prune-installed-targets',
        {
          'install-state': collisionStatePath,
          'output-dir': outputDir,
          'target-path': repo.alphaPath,
        },
        { log: () => {} },
      ),
    ).rejects.toThrow(/--install-state must not resolve to a recorded target file path/);
    expect(await readFile(collisionStatePath, 'utf8')).toBe(stateBefore);
    await expect(
      runTufCommand(
        verifyEnv,
        'prune-installed-targets',
        {
          'install-state': collisionStatePath,
          'output-dir': outputDir,
          'target-path': repo.betaPath,
        },
        { log: () => {} },
      ),
    ).rejects.toThrow(/--install-state must not resolve to a recorded target file path/);
    expect(await readFile(collisionStatePath, 'utf8')).toBe(stateBefore);
    await writeFile(alphaFile, repo.alphaContent, 'utf8');

    const usageCases: Array<[Record<string, string | boolean | string[] | undefined>, RegExp]> = [
      [
        { 'install-state': installStatePath, 'output-dir': outputDir },
        /missing required --target-path/,
      ],
      [
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          'target-path': [repo.alphaPath, repo.alphaPath],
        },
        /duplicate --target-path/,
      ],
      [
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          'target-path': repo.alphaPath,
          'dry-run': 'yes',
        },
        /--dry-run does not take a value/,
      ],
      [
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          'target-path': repo.alphaPath,
          'max-bytes': '0',
        },
        /--max-bytes must be between 1 and 16777216/,
      ],
    ];
    for (const [args, pattern] of usageCases) {
      await expect(
        runTufCommand(verifyEnv, 'prune-installed-targets', args, { log: () => {} }),
      ).rejects.toThrow(pattern);
    }
    expect(await readFile(alphaFile, 'utf8')).toBe(repo.alphaContent);
    expect(await readFile(betaFile, 'utf8')).toBe(betaBefore);
    expect(await readFile(installStatePath, 'utf8')).toBe(stateBefore);
  });

  it('prunes mixed verified and missing targets atomically in one batch', async () => {
    const { repo, outputDir, installStatePath } = await installFixture();
    const alphaFile = path.join(outputDir, repo.alphaPath);
    const betaFile = path.join(outputDir, repo.betaPath);
    await rm(betaFile);
    const logs: string[] = [];
    const pruned = await runTufCommand(
      verifyEnv,
      'prune-installed-targets',
      {
        'install-state': installStatePath,
        'output-dir': outputDir,
        'target-path': [repo.betaPath, repo.alphaPath],
      },
      { log: (line) => logs.push(line) },
    );
    expect(pruned).toMatchObject({
      valid: true,
      reason: 'pruned',
      dry_run: false,
      state_updated: true,
      target_paths: [repo.alphaPath, repo.betaPath],
      verified_target_paths: [repo.alphaPath],
      missing_target_paths: [repo.betaPath],
      removed_target_paths: [repo.alphaPath, repo.betaPath],
      deleted_target_paths: [repo.alphaPath],
      remaining_target_paths: [],
      checked: 2,
      verified: 1,
      failed: 0,
      missing: 1,
    });
    expect(JSON.parse(logs[0]!)).toEqual(pruned);
    expect((await readdir(outputDir)).sort()).toEqual([]);
    expect(JSON.parse(await readFile(installStatePath, 'utf8'))).toEqual({
      state_version: 1,
      repository_id: 'signet-local-test',
      targets: {},
    });
    await expect(lstat(alphaFile)).rejects.toMatchObject({ code: 'ENOENT' });
    await expect(lstat(betaFile)).rejects.toMatchObject({ code: 'ENOENT' });
  });

  it('reports structured commit failures and leaves files/state unchanged', async () => {
    if (process.platform === 'win32' || (typeof process.getuid === 'function' && process.getuid() === 0)) {
      return;
    }
    const { repo, outDir, outputDir, installStatePath } = await installFixture();
    const alphaFile = path.join(outputDir, repo.alphaPath);
    const betaFile = path.join(outputDir, repo.betaPath);
    const stateBefore = await readFile(installStatePath, 'utf8');
    const alphaBefore = await readFile(alphaFile, 'utf8');
    const betaBefore = await readFile(betaFile, 'utf8');
    await chmod(outDir, 0o555);
    const logs: string[] = [];
    try {
      await expect(
        runTufCommand(
          verifyEnv,
          'prune-installed-targets',
          {
            'install-state': installStatePath,
            'output-dir': outputDir,
            'target-path': repo.alphaPath,
          },
          { log: (line) => logs.push(line) },
        ),
      ).rejects.toThrow(
        /Unable to commit TUF installed target prune: Unable to stage TUF install state update/,
      );
    } finally {
      await chmod(outDir, 0o755);
    }
    const summary = JSON.parse(logs[0]!) as Record<string, unknown>;
    expect(summary).toMatchObject({
      valid: false,
      reason: 'TUF_INSTALL_PRUNE_COMMIT_FAILED',
      dry_run: false,
      state_updated: false,
      rollback_complete: true,
      target_paths: [repo.alphaPath],
      verified_target_paths: [repo.alphaPath],
      missing_target_paths: [],
      removed_target_paths: [],
      deleted_target_paths: [],
      remaining_target_paths: [repo.alphaPath, repo.betaPath],
      checked: 1,
      verified: 1,
      failed: 0,
      missing: 0,
    });
    expect(summary['message']).toEqual(expect.stringContaining('Unable to stage TUF install state update'));
    expect(summary['write_error']).toEqual(expect.stringContaining('Unable to stage TUF install state update'));
    expect(summary).not.toHaveProperty('rollback_errors');
    expect(await readFile(installStatePath, 'utf8')).toBe(stateBefore);
    expect(await readFile(alphaFile, 'utf8')).toBe(alphaBefore);
    expect(await readFile(betaFile, 'utf8')).toBe(betaBefore);
    expect((await readdir(outDir)).sort()).toEqual(
      ['install-state.json', 'installed'].sort(),
    );
  });

  it('refuses dry-run on a pending prune journal and recovers it on the next apply run', async () => {
    const { repo, outputDir, installStatePath } = await installFixture();
    const alphaFile = path.join(outputDir, repo.alphaPath);
    const betaFile = path.join(outputDir, repo.betaPath);
    const stateBefore = await readFile(installStatePath, 'utf8');
    const alphaBefore = await readFile(alphaFile, 'utf8');
    const betaBefore = await readFile(betaFile, 'utf8');
    const alphaBackup = path.join(outputDir, '.tuf-prune-crash.bak');
    const stateTemp = `${installStatePath}.crash.tmp`;
    const stateBackup = `${installStatePath}.crash.bak`;
    const transaction = await beginTufInstallPruneTransaction({
      installStatePath,
      stateTempPath: stateTemp,
      stateBackupPath: stateBackup,
      moves: [
        {
          targetPath: repo.alphaPath,
          filePath: alphaFile,
          backupPath: alphaBackup,
        },
      ],
    });
    // Simulate a process crash after moving the first target aside and
    // replacing the install state, before the commit marker was written.
    await rename(alphaFile, alphaBackup);
    await rename(installStatePath, stateBackup);
    await writeFile(
      installStatePath,
      JSON.stringify({ state_version: 1, repository_id: 'signet-local-test', targets: {} }),
      'utf8',
    );

    await expect(
      runTufCommand(
        verifyEnv,
        'prune-installed-targets',
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          'target-path': [repo.alphaPath],
          'dry-run': true,
        },
        { log: () => {} },
      ),
    ).rejects.toThrow(/Pending TUF installed target prune transaction must be recovered/);
    expect(await readFile(installStatePath, 'utf8')).toContain('"targets":{}');
    expect(await readFile(alphaBackup, 'utf8')).toBe(alphaBefore);
    expect(await readFile(betaFile, 'utf8')).toBe(betaBefore);

    const logs: string[] = [];
    const pruned = await runTufCommand(
      verifyEnv,
      'prune-installed-targets',
      {
        'install-state': installStatePath,
        'output-dir': outputDir,
        'target-path': [repo.alphaPath],
      },
      { log: (line) => logs.push(line) },
    );
    expect(pruned).toMatchObject({
      valid: true,
      reason: 'pruned',
      state_updated: true,
      remaining_target_paths: [repo.betaPath],
    });
    expect(JSON.parse(logs[0]!)).toEqual(pruned);
    expect(JSON.parse(await readFile(installStatePath, 'utf8'))).toMatchObject({
      repository_id: 'signet-local-test',
      targets: {
        [repo.betaPath]: expect.any(Object),
      },
    });
    expect(JSON.parse(await readFile(installStatePath, 'utf8')).targets).not.toHaveProperty(
      repo.alphaPath,
    );
    await expect(lstat(alphaFile)).rejects.toMatchObject({ code: 'ENOENT' });
    expect(await readFile(betaFile, 'utf8')).toBe(betaBefore);
    expect(await readFile(installStatePath, 'utf8')).not.toBe(stateBefore);
    for (const pathValue of [
      transaction.journalPath,
      tufPruneTransactionJournalPath(installStatePath),
      stateBackup,
      stateTemp,
      alphaBackup,
    ]) {
      await expect(lstat(pathValue)).rejects.toMatchObject({ code: 'ENOENT' });
    }
  });

  it('rejects prune usage and state-file errors before inspection', async () => {
    const { repo, outDir, outputDir, installStatePath } = await installFixture();
    const missingStatePath = path.join(outDir, 'missing-state.json');
    const invalidStatePath = path.join(outDir, 'invalid-state.json');
    await writeFile(invalidStatePath, '{not-json');
    const cases: Array<[Record<string, string | boolean | string[] | undefined>, RegExp]> = [
      [
        { 'install-state': missingStatePath, 'output-dir': outputDir, 'target-path': repo.alphaPath },
        /Unable to read TUF install state file .*: file does not exist/,
      ],
      [
        { 'install-state': invalidStatePath, 'output-dir': outputDir, 'target-path': repo.alphaPath },
        /Invalid TUF install state file .*: TUF_INSTALL_STATE_INVALID/,
      ],
      [
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          'target-path': repo.alphaPath,
          'max-bytes': '16777217',
        },
        /--max-bytes must be between 1 and 16777216/,
      ],
      [
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          'target-path': Array.from({ length: 33 }, () => repo.alphaPath),
        },
        /--target-path may be repeated at most 32 times/,
      ],
      [
        { 'install-state': installStatePath, 'output-dir': outputDir, 'target-path': '' },
        /--target-path requires a non-empty value/,
      ],
    ];
    for (const [args, pattern] of cases) {
      const logs: string[] = [];
      await expect(
        runTufCommand(verifyEnv, 'prune-installed-targets', args, {
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(pattern);
      expect(logs).toHaveLength(0);
    }
  });


  it('scans a clean installed directory and reports verified targets read-only', async () => {
    const { repo, outputDir, installStatePath } = await installFixture();
    const stateBefore = await readFile(installStatePath, 'utf8');
    const logs: string[] = [];
    const scan = await runTufCommand(
      verifyEnv,
      'scan-installed-targets',
      { 'install-state': installStatePath, 'output-dir': outputDir },
      { log: (line) => logs.push(line) },
    );
    expect(scan).toMatchObject({
      valid: true,
      reason: 'reconciled',
      repository_id: 'signet-local-test',
      install_state_file: installStatePath,
      output_dir: outputDir,
      max_bytes: 1048576,
      max_entries: 1024,
      directory_entries: 2,
      target_paths: [repo.alphaPath, repo.betaPath],
      checked: 2,
      verified: 2,
      failed: 0,
      missing: 0,
      unrecorded_count: 0,
      unrecorded_entries: [],
    });
    expect(scan).not.toHaveProperty('message');
    expect(JSON.parse(logs[0]!)).toEqual(scan);
    const atLimit = await runTufCommand(
      verifyEnv,
      'scan-installed-targets',
      { 'install-state': installStatePath, 'output-dir': outputDir, 'max-entries': '2' },
      { log: () => {} },
    );
    expect(atLimit).toMatchObject({
      valid: true,
      reason: 'reconciled',
      max_entries: 2,
      directory_entries: 2,
      unrecorded_count: 0,
    });
    const targets = scan['targets'] as Array<Record<string, unknown>>;
    expect(targets.map((target) => target['target_path'])).toEqual([
      repo.alphaPath,
      repo.betaPath,
    ]);
    expect(targets.map((target) => target['status'])).toEqual(['verified', 'verified']);
    expect(await readFile(installStatePath, 'utf8')).toBe(stateBefore);
    expect(await readFile(path.join(outputDir, repo.alphaPath), 'utf8')).toBe(repo.alphaContent);
    expect(await readFile(path.join(outputDir, repo.betaPath), 'utf8')).toBe(repo.betaContent);
    expect((await readdir(outputDir)).sort()).toEqual(
      [repo.alphaPath, repo.betaPath].sort(),
    );

    const emptyDir = path.join(path.dirname(installStatePath), 'empty-installed');
    await mkdir(emptyDir);
    const emptyStatePath = path.join(path.dirname(installStatePath), 'empty-state.json');
    await writeFile(
      emptyStatePath,
      JSON.stringify({ state_version: 1, repository_id: 'signet-local-test', targets: {} }),
      'utf8',
    );
    const empty = await runTufCommand(
      verifyEnv,
      'scan-installed-targets',
      { 'install-state': emptyStatePath, 'output-dir': emptyDir },
      { log: () => {} },
    );
    expect(empty).toMatchObject({
      valid: true,
      reason: 'reconciled',
      directory_entries: 0,
      target_paths: [],
      checked: 0,
      verified: 0,
      failed: 0,
      missing: 0,
      unrecorded_count: 0,
      unrecorded_entries: [],
      targets: [],
    });
  });

  it('reports unrecorded entries and target drift without modifying files', async () => {
    const { repo, outDir, outputDir, installStatePath } = await installFixture();
    const alphaFile = path.join(outputDir, repo.alphaPath);
    const betaFile = path.join(outputDir, repo.betaPath);
    const stateBefore = await readFile(installStatePath, 'utf8');
    const extraFile = path.join(outputDir, 'extra.json');
    const nestedDir = path.join(outputDir, 'nested');
    await writeFile(extraFile, '{"extra":true}', 'utf8');
    await mkdir(nestedDir);
    let aliasFile: string | undefined;
    if (process.platform !== 'win32') {
      aliasFile = path.join(outputDir, 'alias.json');
      await symlink(betaFile, aliasFile);
    }
    const tampered = repo.alphaContent.replace('alpha', 'alphA');
    expect(Buffer.byteLength(tampered, 'utf8')).toBe(repo.alphaBytes.byteLength);
    await writeFile(alphaFile, tampered, 'utf8');
    await rm(betaFile);

    const driftLogs: string[] = [];
    await expect(
      runTufCommand(
        verifyEnv,
        'scan-installed-targets',
        { 'install-state': installStatePath, 'output-dir': outputDir },
        { log: (line) => driftLogs.push(line) },
      ),
    ).rejects.toThrow(
      /TUF installed target reconciliation failed: TUF_INSTALLED_TARGET_DIGEST_MISMATCH/,
    );
    const driftSummary = JSON.parse(driftLogs[0]!);
    const expectedUnrecorded = aliasFile
      ? [
          { name: 'alias.json', kind: 'symlink' },
          { name: 'extra.json', kind: 'file' },
          { name: 'nested', kind: 'directory' },
        ]
      : [
          { name: 'extra.json', kind: 'file' },
          { name: 'nested', kind: 'directory' },
        ];
    expect(driftSummary).toMatchObject({
      valid: false,
      reason: 'TUF_INSTALLED_TARGET_DIGEST_MISMATCH',
      directory_entries: 1 + expectedUnrecorded.length,
      target_paths: [repo.alphaPath, repo.betaPath],
      checked: 2,
      verified: 0,
      failed: 2,
      missing: 1,
      unrecorded_count: expectedUnrecorded.length,
      unrecorded_entries: expectedUnrecorded,
    });
    expect(driftSummary.targets[0]).toMatchObject({
      target_path: repo.alphaPath,
      status: 'digest_mismatch',
      reason: 'TUF_INSTALLED_TARGET_DIGEST_MISMATCH',
    });
    expect(driftSummary.targets[1]).toMatchObject({
      target_path: repo.betaPath,
      status: 'missing',
      reason: 'TUF_INSTALLED_TARGET_MISSING',
    });
    expect(await readFile(alphaFile, 'utf8')).toBe(tampered);
    await expect(lstat(betaFile)).rejects.toMatchObject({ code: 'ENOENT' });
    expect(await readFile(extraFile, 'utf8')).toBe('{"extra":true}');
    expect(await readFile(installStatePath, 'utf8')).toBe(stateBefore);
    if (aliasFile !== undefined) {
      expect((await lstat(aliasFile)).isSymbolicLink()).toBe(true);
    }

    // Restore recorded files and remove extras to isolate unrecorded-only drift.
    await writeFile(alphaFile, repo.alphaContent, 'utf8');
    await writeFile(betaFile, repo.betaContent, 'utf8');
    await rm(extraFile);
    await rm(nestedDir, { recursive: true, force: true });
    if (aliasFile !== undefined) await rm(aliasFile);
    const clean = await runTufCommand(
      verifyEnv,
      'scan-installed-targets',
      { 'install-state': installStatePath, 'output-dir': outputDir },
      { log: () => {} },
    );
    expect(clean).toMatchObject({
      valid: true,
      reason: 'reconciled',
      unrecorded_count: 0,
      checked: 2,
      verified: 2,
    });

    await writeFile(extraFile, '{"extra":true}', 'utf8');
    const unrecordedLogs: string[] = [];
    await expect(
      runTufCommand(
        verifyEnv,
        'scan-installed-targets',
        { 'install-state': installStatePath, 'output-dir': outputDir },
        { log: (line) => unrecordedLogs.push(line) },
      ),
    ).rejects.toThrow(
      /TUF installed target reconciliation failed: TUF_INSTALLED_TARGET_UNRECORDED/,
    );
    expect(JSON.parse(unrecordedLogs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_INSTALLED_TARGET_UNRECORDED',
      message: 'TUF output directory contains 1 unrecorded entry.',
      directory_entries: 3,
      unrecorded_count: 1,
      unrecorded_entries: [{ name: 'extra.json', kind: 'file' }],
      checked: 2,
      verified: 2,
      failed: 0,
      missing: 0,
    });
    expect(await readFile(extraFile, 'utf8')).toBe('{"extra":true}');
    expect(await readFile(installStatePath, 'utf8')).toBe(stateBefore);
    expect((await readdir(outDir)).sort()).toEqual(
      ['install-state.json', 'installed'].sort(),
    );
  });

  it('rejects scan state, output-directory, entry-limit, and usage errors before inspection', async () => {
    const { repo, outDir, outputDir, installStatePath } = await installFixture();
    const missingStatePath = path.join(outDir, 'missing-scan-state.json');
    const invalidStatePath = path.join(outDir, 'invalid-scan-state.json');
    await writeFile(invalidStatePath, '{not-json');
    const notDirectoryPath = path.join(outDir, 'not-a-scan-directory');
    await writeFile(notDirectoryPath, 'file', 'utf8');
    const cases: Array<[Record<string, string | boolean | string[] | undefined>, RegExp]> = [
      [
        { 'install-state': missingStatePath, 'output-dir': outputDir },
        /Unable to read TUF install state file .*: file does not exist/,
      ],
      [
        { 'install-state': invalidStatePath, 'output-dir': outputDir },
        /Invalid TUF install state file .*: TUF_INSTALL_STATE_INVALID/,
      ],
      [
        { 'install-state': installStatePath, 'output-dir': notDirectoryPath },
        /Unable to access TUF output directory .*: path is not a directory/,
      ],
      [
        { 'install-state': installStatePath, 'output-dir': path.join(outDir, 'missing-dir') },
        /Unable to access TUF output directory/,
      ],
      [
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          'max-bytes': '0',
        },
        /--max-bytes must be between 1 and 16777216/,
      ],
      [
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          'max-entries': '0',
        },
        /--max-entries must be between 1 and 4096/,
      ],
      [
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          'max-entries': '4097',
        },
        /--max-entries must be between 1 and 4096/,
      ],
      [
        { 'install-state': installStatePath, 'output-dir': outputDir, 'max-entries': '1' },
        /TUF output directory contains more than --max-entries \(1\) entries/,
      ],
    ];
    for (const [args, pattern] of cases) {
      const logs: string[] = [];
      await expect(
        runTufCommand(verifyEnv, 'scan-installed-targets', args, {
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(pattern);
      expect(logs).toHaveLength(0);
    }
    const stateBefore = await readFile(installStatePath, 'utf8');
    expect(JSON.parse(stateBefore).targets).toHaveProperty(repo.alphaPath);
    expect(await readFile(path.join(outputDir, repo.alphaPath), 'utf8')).toBe(repo.alphaContent);
  });


  it('reports case-variant duplicates, Unicode fold variants, and cap precedence', async () => {
    const { repo, outDir, outputDir, installStatePath } = await installFixture();
    const probePath = path.join(outputDir, '.case-probe');
    const upperProbePath = path.join(outputDir, '.CASE-PROBE');
    await writeFile(probePath, '1', 'utf8');
    let caseSensitive = false;
    try {
      await writeFile(upperProbePath, '2', { flag: 'wx' });
      caseSensitive = true;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    }
    await rm(probePath, { force: true });
    await rm(upperProbePath, { force: true });

    if (caseSensitive) {
      const upperAlpha = path.join(outputDir, 'ALPHA.JSON');
      await writeFile(upperAlpha, '{"extra":"case-variant"}', { flag: 'wx' });
      const caseLogs: string[] = [];
      await expect(
        runTufCommand(
          verifyEnv,
          'scan-installed-targets',
          { 'install-state': installStatePath, 'output-dir': outputDir },
          { log: (line) => caseLogs.push(line) },
        ),
      ).rejects.toThrow(
        /TUF installed target reconciliation failed: TUF_INSTALLED_TARGET_UNRECORDED/,
      );
      expect(JSON.parse(caseLogs[0]!)).toMatchObject({
        valid: false,
        reason: 'TUF_INSTALLED_TARGET_UNRECORDED',
        message: 'TUF output directory contains 1 unrecorded entry.',
        directory_entries: 3,
        checked: 2,
        verified: 2,
        failed: 0,
        missing: 0,
        unrecorded_count: 1,
        unrecorded_entries: [{ name: 'ALPHA.JSON', kind: 'file' }],
      });
      expect(await readFile(path.join(outputDir, repo.alphaPath), 'utf8')).toBe(
        repo.alphaContent,
      );
      await rm(upperAlpha);
    } else {
      // On case-insensitive filesystems a single case-insensitive entry is
      // absorbed as the recorded target (never double-counted as unrecorded).
      const upperStatePath = path.join(outDir, 'upper-state.json');
      const parsedState = JSON.parse(await readFile(installStatePath, 'utf8')) as {
        state_version: number;
        repository_id: string;
        targets: Record<string, unknown>;
      };
      await writeFile(
        upperStatePath,
        JSON.stringify({
          ...parsedState,
          targets: {
            [repo.alphaPath.toUpperCase()]: parsedState.targets[repo.alphaPath],
            [repo.betaPath.toUpperCase()]: parsedState.targets[repo.betaPath],
          },
        }),
        'utf8',
      );
      const absorbed = await runTufCommand(
        verifyEnv,
        'scan-installed-targets',
        { 'install-state': upperStatePath, 'output-dir': outputDir },
        { log: () => {} },
      );
      expect(absorbed).toMatchObject({
        valid: true,
        reason: 'reconciled',
        unrecorded_count: 0,
        checked: 2,
        verified: 2,
      });
    }

    const kelvinDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-scan-kelvin-'));
    tempDirs.push(kelvinDir);
    const kelvinPath = path.join(kelvinDir, '\u212A.json');
    await writeFile(path.join(kelvinDir, 'k.json'), 'A', 'utf8');
    let kelvinWritten = false;
    try {
      await writeFile(kelvinPath, 'B', { flag: 'wx' });
      kelvinWritten = true;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    }
    if (
      kelvinWritten &&
      (await readdir(kelvinDir)).includes('k.json') &&
      (await readdir(kelvinDir)).includes('\u212A.json')
    ) {
      const kelvinStatePath = path.join(outDir, 'kelvin-state.json');
      await writeFile(
        kelvinStatePath,
        JSON.stringify({
          state_version: 1,
          repository_id: 'signet-local-test',
          targets: {
            'k.json': {
              sha256: sha256Hex(Buffer.from('A', 'utf8')),
              length: 1,
              targets_role: 'targets',
              targets_version: 1,
              root_sha256: 'a'.repeat(64),
              root_version: 1,
            },
          },
        }),
        'utf8',
      );
      const kelvinLogs: string[] = [];
      await expect(
        runTufCommand(
          verifyEnv,
          'scan-installed-targets',
          { 'install-state': kelvinStatePath, 'output-dir': kelvinDir },
          { log: (line) => kelvinLogs.push(line) },
        ),
      ).rejects.toThrow(
        /TUF installed target reconciliation failed: TUF_INSTALLED_TARGET_UNRECORDED/,
      );
      expect(JSON.parse(kelvinLogs[0]!)).toMatchObject({
        valid: false,
        reason: 'TUF_INSTALLED_TARGET_UNRECORDED',
        directory_entries: 2,
        checked: 1,
        verified: 1,
        failed: 0,
        missing: 0,
        unrecorded_count: 1,
        unrecorded_entries: [{ name: '\u212A.json', kind: 'file' }],
      });
    }

    const alphaFile = path.join(outputDir, repo.alphaPath);
    await writeFile(alphaFile, `${repo.alphaContent}x`, 'utf8');
    await expect(
      runTufCommand(
        verifyEnv,
        'scan-installed-targets',
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          'max-entries': '1',
        },
        { log: () => {} },
      ),
    ).rejects.toThrow(
      /TUF output directory contains more than --max-entries \(1\) entries/,
    );
    await writeFile(alphaFile, repo.alphaContent, 'utf8');
  });


  it('plans and prunes explicitly selected unrecorded regular files without touching state', async () => {
    const { repo, outputDir, installStatePath } = await installFixture();
    const stateBefore = await readFile(installStatePath, 'utf8');
    const extraFile = path.join(outputDir, 'extra.json');
    const secondFile = path.join(outputDir, 'second.json');
    const nestedDir = path.join(outputDir, 'nested');
    await writeFile(extraFile, '{"extra":true}', 'utf8');
    await writeFile(secondFile, '{"second":true}', 'utf8');
    await mkdir(nestedDir);
    const extraSize = Buffer.byteLength('{"extra":true}', 'utf8');

    const planLogs: string[] = [];
    const plan = await runTufCommand(
      verifyEnv,
      'prune-unrecorded-targets',
      {
        'install-state': installStatePath,
        'output-dir': outputDir,
        'target-path': 'extra.json',
        'max-entries': '5',
        'dry-run': true,
      },
      { log: (line) => planLogs.push(line) },
    );
    expect(plan).toMatchObject({
      valid: true,
      reason: 'planned',
      dry_run: true,
      repository_id: 'signet-local-test',
      install_state_file: installStatePath,
      output_dir: outputDir,
      max_entries: 5,
      target_paths: ['extra.json'],
      present_target_paths: ['extra.json'],
      deleted_target_paths: [],
      checked: 1,
      verified: 1,
      failed: 0,
      missing: 0,
      targets: [
        {
          target_path: 'extra.json',
          valid: true,
          status: 'unrecorded',
          reason: 'unrecorded',
          kind: 'file',
          length: extraSize,
        },
      ],
    });
    expect(plan).not.toHaveProperty('message');
    expect(JSON.parse(planLogs[0]!)).toEqual(plan);
    expect(await readFile(installStatePath, 'utf8')).toBe(stateBefore);
    expect(await readFile(extraFile, 'utf8')).toBe('{"extra":true}');
    expect(await readFile(secondFile, 'utf8')).toBe('{"second":true}');
    expect((await lstat(nestedDir)).isDirectory()).toBe(true);

    const pruneLogs: string[] = [];
    const pruned = await runTufCommand(
      verifyEnv,
      'prune-unrecorded-targets',
      {
        'install-state': installStatePath,
        'output-dir': outputDir,
        'target-path': ['second.json', 'extra.json'],
        'max-entries': '5',
      },
      { log: (line) => pruneLogs.push(line) },
    );
    expect(pruned).toMatchObject({
      valid: true,
      reason: 'pruned',
      dry_run: false,
      target_paths: ['extra.json', 'second.json'],
      present_target_paths: ['extra.json', 'second.json'],
      deleted_target_paths: ['extra.json', 'second.json'],
      checked: 2,
      verified: 2,
      failed: 0,
      missing: 0,
    });
    expect(JSON.parse(pruneLogs[0]!)).toEqual(pruned);
    expect(pruned).not.toHaveProperty('cleanup_errors');
    await expect(lstat(extraFile)).rejects.toMatchObject({ code: 'ENOENT' });
    await expect(lstat(secondFile)).rejects.toMatchObject({ code: 'ENOENT' });
    expect((await lstat(nestedDir)).isDirectory()).toBe(true);
    expect(await readFile(path.join(outputDir, repo.alphaPath), 'utf8')).toBe(
      repo.alphaContent,
    );
    expect(await readFile(path.join(outputDir, repo.betaPath), 'utf8')).toBe(
      repo.betaContent,
    );
    expect(await readFile(installStatePath, 'utf8')).toBe(stateBefore);
    expect((await readdir(outputDir)).sort()).toEqual(
      [repo.alphaPath, repo.betaPath, 'nested'].sort(),
    );
  });

  it('rejects recorded, missing, and non-regular unrecorded-target selections without changes', async () => {
    const { repo, outputDir, installStatePath } = await installFixture();
    const stateBefore = await readFile(installStatePath, 'utf8');
    const extraFile = path.join(outputDir, 'extra.json');
    const nestedDir = path.join(outputDir, 'nested');
    await writeFile(extraFile, '{"extra":true}', 'utf8');
    await mkdir(nestedDir);
    let aliasFile: string | undefined;
    if (process.platform !== 'win32') {
      aliasFile = path.join(outputDir, 'alias.json');
      await symlink(extraFile, aliasFile);
    }

    const recordedLogs: string[] = [];
    await expect(
      runTufCommand(
        verifyEnv,
        'prune-unrecorded-targets',
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          'target-path': repo.alphaPath,
        },
        { log: (line) => recordedLogs.push(line) },
      ),
    ).rejects.toThrow(
      /TUF unrecorded target prune failed: TUF_UNRECORDED_TARGET_RECORDED/,
    );
    expect(JSON.parse(recordedLogs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_UNRECORDED_TARGET_RECORDED',
      dry_run: false,
      present_target_paths: [],
      deleted_target_paths: [],
      checked: 1,
      verified: 0,
      failed: 1,
      missing: 0,
      targets: [
        {
          target_path: repo.alphaPath,
          valid: false,
          status: 'recorded',
          reason: 'TUF_UNRECORDED_TARGET_RECORDED',
        },
      ],
    });
    expect(await readFile(path.join(outputDir, repo.alphaPath), 'utf8')).toBe(
      repo.alphaContent,
    );

    const missingLogs: string[] = [];
    await expect(
      runTufCommand(
        verifyEnv,
        'prune-unrecorded-targets',
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          'target-path': 'missing.json',
        },
        { log: (line) => missingLogs.push(line) },
      ),
    ).rejects.toThrow(
      /TUF unrecorded target prune failed: TUF_UNRECORDED_TARGET_MISSING/,
    );
    expect(JSON.parse(missingLogs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_UNRECORDED_TARGET_MISSING',
      checked: 1,
      verified: 0,
      failed: 1,
      missing: 1,
      targets: [
        {
          target_path: 'missing.json',
          valid: false,
          status: 'missing',
          reason: 'TUF_UNRECORDED_TARGET_MISSING',
        },
      ],
    });

    const directoryLogs: string[] = [];
    await expect(
      runTufCommand(
        verifyEnv,
        'prune-unrecorded-targets',
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          'target-path': 'nested',
        },
        { log: (line) => directoryLogs.push(line) },
      ),
    ).rejects.toThrow(
      /TUF unrecorded target prune failed: TUF_UNRECORDED_TARGET_NOT_REGULAR/,
    );
    expect(JSON.parse(directoryLogs[0]!).targets[0]).toMatchObject({
      target_path: 'nested',
      valid: false,
      status: 'not_regular',
      reason: 'TUF_UNRECORDED_TARGET_NOT_REGULAR',
      kind: 'directory',
    });
    expect((await lstat(nestedDir)).isDirectory()).toBe(true);

    if (aliasFile !== undefined) {
      const symlinkLogs: string[] = [];
      await expect(
        runTufCommand(
          verifyEnv,
          'prune-unrecorded-targets',
          {
            'install-state': installStatePath,
            'output-dir': outputDir,
            'target-path': 'alias.json',
          },
          { log: (line) => symlinkLogs.push(line) },
        ),
      ).rejects.toThrow(
        /TUF unrecorded target prune failed: TUF_UNRECORDED_TARGET_NOT_REGULAR/,
      );
      expect(JSON.parse(symlinkLogs[0]!).targets[0]).toMatchObject({
        target_path: 'alias.json',
        status: 'not_regular',
        kind: 'symlink',
      });
      expect((await lstat(aliasFile)).isSymbolicLink()).toBe(true);
    }

    const mixedLogs: string[] = [];
    await expect(
      runTufCommand(
        verifyEnv,
        'prune-unrecorded-targets',
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          'target-path': [repo.alphaPath, 'extra.json'],
        },
        { log: (line) => mixedLogs.push(line) },
      ),
    ).rejects.toThrow(
      /TUF unrecorded target prune failed: TUF_UNRECORDED_TARGET_RECORDED/,
    );
    expect(JSON.parse(mixedLogs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_UNRECORDED_TARGET_RECORDED',
      target_paths: [repo.alphaPath, 'extra.json'],
      present_target_paths: ['extra.json'],
      deleted_target_paths: [],
      checked: 2,
      verified: 1,
      failed: 1,
      missing: 0,
    });
    expect(await readFile(extraFile, 'utf8')).toBe('{"extra":true}');
    expect(await readFile(installStatePath, 'utf8')).toBe(stateBefore);
  });

  it('guards unrecorded-target pruning usage, entry caps, collisions, and commit failures', async () => {
    const { repo, outDir, outputDir, installStatePath } = await installFixture();
    const stateBefore = await readFile(installStatePath, 'utf8');
    const extraFile = path.join(outputDir, 'extra.json');
    await writeFile(extraFile, '{"extra":true}', 'utf8');

    const missingStatePath = path.join(outDir, 'missing-unrecorded-state.json');
    const invalidStatePath = path.join(outDir, 'invalid-unrecorded-state.json');
    await writeFile(invalidStatePath, '{not-json');
    const notDirectoryPath = path.join(outDir, 'not-an-unrecorded-directory');
    await writeFile(notDirectoryPath, 'file', 'utf8');
    const cases: Array<[Record<string, string | boolean | string[] | undefined>, RegExp]> = [
      [
        { 'install-state': missingStatePath, 'output-dir': outputDir, 'target-path': 'extra.json' },
        /Unable to read TUF install state file .*: file does not exist/,
      ],
      [
        { 'install-state': invalidStatePath, 'output-dir': outputDir, 'target-path': 'extra.json' },
        /Invalid TUF install state file .*: TUF_INSTALL_STATE_INVALID/,
      ],
      [
        { 'install-state': installStatePath, 'output-dir': notDirectoryPath, 'target-path': 'extra.json' },
        /Unable to access TUF output directory .*: path is not a directory/,
      ],
      [
        { 'install-state': installStatePath, 'output-dir': outputDir },
        /missing required --target-path/,
      ],
      [
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          'target-path': ['extra.json', 'EXTRA.JSON'],
        },
        /duplicate --target-path/,
      ],
      [
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          'target-path': Array.from({ length: 33 }, (_, index) => `f${index}.json`),
        },
        /--target-path may be repeated at most 32 times/,
      ],
      [
        { 'install-state': installStatePath, 'output-dir': outputDir, 'target-path': '' },
        /--target-path requires a non-empty value/,
      ],
      [
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          'target-path': 'extra.json',
          'max-entries': '0',
        },
        /--max-entries must be between 1 and 4096/,
      ],
      [
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          'target-path': 'extra.json',
          'max-entries': '4097',
        },
        /--max-entries must be between 1 and 4096/,
      ],
      [
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          'target-path': 'extra.json',
          'dry-run': 'yes',
        },
        /--dry-run does not take a value/,
      ],
      [
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          'target-path': 'extra.json',
          'max-entries': '2',
        },
        /TUF output directory contains more than --max-entries \(2\) entries/,
      ],
    ];
    for (const [args, pattern] of cases) {
      const logs: string[] = [];
      await expect(
        runTufCommand(verifyEnv, 'prune-unrecorded-targets', args, {
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(pattern);
      expect(logs).toHaveLength(0);
    }
    expect(await readFile(extraFile, 'utf8')).toBe('{"extra":true}');

    const collisionStatePath = path.join(outputDir, 'state.json');
    await writeFile(collisionStatePath, stateBefore, 'utf8');
    await expect(
      runTufCommand(
        verifyEnv,
        'prune-unrecorded-targets',
        {
          'install-state': collisionStatePath,
          'output-dir': outputDir,
          'target-path': 'state.json',
        },
        { log: () => {} },
      ),
    ).rejects.toThrow(/--install-state must not resolve to a selected target file path/);
    expect(await readFile(collisionStatePath, 'utf8')).toBe(stateBefore);
    await rm(collisionStatePath);

    if (
      process.platform !== 'win32' &&
      !(typeof process.getuid === 'function' && process.getuid() === 0)
    ) {
      await chmod(outputDir, 0o555);
      const commitLogs: string[] = [];
      try {
        await expect(
          runTufCommand(
            verifyEnv,
            'prune-unrecorded-targets',
            {
              'install-state': installStatePath,
              'output-dir': outputDir,
              'target-path': 'extra.json',
            },
            { log: (line) => commitLogs.push(line) },
          ),
        ).rejects.toThrow(
          /Unable to commit TUF unrecorded target prune: .*(permission denied|operation not permitted)/,
        );
      } finally {
        await chmod(outputDir, 0o755);
      }
      const commitSummary = JSON.parse(commitLogs[0]!) as Record<string, unknown>;
      expect(commitSummary).toMatchObject({
        valid: false,
        reason: 'TUF_UNRECORDED_PRUNE_COMMIT_FAILED',
        dry_run: false,
        present_target_paths: ['extra.json'],
        deleted_target_paths: [],
        rollback_complete: true,
        checked: 1,
        verified: 1,
        failed: 0,
        missing: 0,
      });
      expect(commitSummary['message']).toEqual(expect.any(String));
      expect(commitSummary['write_error']).toEqual(expect.any(String));
      expect(await readFile(extraFile, 'utf8')).toBe('{"extra":true}');
      expect((await readdir(outputDir)).sort()).toEqual(
        [repo.alphaPath, repo.betaPath, 'extra.json'].sort(),
      );
    }
    expect(await readFile(installStatePath, 'utf8')).toBe(stateBefore);
  });

  it('prunes an explicitly named case-variant unrecorded duplicate on case-sensitive filesystems', async () => {
    const { repo, outputDir, installStatePath } = await installFixture();
    const probePath = path.join(outputDir, '.case-probe');
    const upperProbePath = path.join(outputDir, '.CASE-PROBE');
    await writeFile(probePath, '1', 'utf8');
    let caseSensitive = false;
    try {
      await writeFile(upperProbePath, '2', { flag: 'wx' });
      caseSensitive = true;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    }
    await rm(probePath, { force: true });
    await rm(upperProbePath, { force: true });
    if (!caseSensitive) return;

    const upperAlpha = path.join(outputDir, 'ALPHA.JSON');
    await writeFile(upperAlpha, '{"extra":"case-variant"}', { flag: 'wx' });
    const pruned = await runTufCommand(
      verifyEnv,
      'prune-unrecorded-targets',
      {
        'install-state': installStatePath,
        'output-dir': outputDir,
        'target-path': 'ALPHA.JSON',
      },
      { log: () => {} },
    );
    expect(pruned).toMatchObject({
      valid: true,
      reason: 'pruned',
      target_paths: ['ALPHA.JSON'],
      present_target_paths: ['ALPHA.JSON'],
      deleted_target_paths: ['ALPHA.JSON'],
      checked: 1,
      verified: 1,
      failed: 0,
      missing: 0,
    });
    await expect(lstat(upperAlpha)).rejects.toMatchObject({ code: 'ENOENT' });
    expect(await readFile(path.join(outputDir, repo.alphaPath), 'utf8')).toBe(
      repo.alphaContent,
    );
  });


  it('prunes maximum-length unrecorded target names with short hidden backups', async () => {
    const { repo, outputDir, installStatePath } = await installFixture();
    const longName = `${'a'.repeat(195)}.json`;
    expect(longName).toHaveLength(200);
    const longFile = path.join(outputDir, longName);
    await writeFile(longFile, '{"long":true}', 'utf8');
    const logs: string[] = [];
    const pruned = await runTufCommand(
      verifyEnv,
      'prune-unrecorded-targets',
      {
        'install-state': installStatePath,
        'output-dir': outputDir,
        'target-path': longName,
        'max-entries': '3',
      },
      { log: (line) => logs.push(line) },
    );
    expect(pruned).toMatchObject({
      valid: true,
      reason: 'pruned',
      target_paths: [longName],
      present_target_paths: [longName],
      deleted_target_paths: [longName],
      checked: 1,
      verified: 1,
      failed: 0,
      missing: 0,
    });
    expect(JSON.parse(logs[0]!)).toEqual(pruned);
    await expect(lstat(longFile)).rejects.toMatchObject({ code: 'ENOENT' });
    expect((await readdir(outputDir)).sort()).toEqual(
      [repo.alphaPath, repo.betaPath].sort(),
    );
  });

  it('conservatively rejects a sole case-variant entry matching a recorded path', async () => {
    const { outDir, outputDir, installStatePath } = await installFixture();
    const stateBefore = await readFile(installStatePath, 'utf8');
    const parsedState = JSON.parse(stateBefore) as {
      state_version: number;
      repository_id: string;
      targets: Record<string, unknown>;
    };
    const upperStatePath = path.join(outDir, 'upper-unrecorded-state.json');
    await writeFile(
      upperStatePath,
      JSON.stringify({
        ...parsedState,
        targets: Object.fromEntries(
          Object.entries(parsedState.targets).map(([key, value]) => [
            key.toUpperCase(),
            value,
          ]),
        ),
      }),
      'utf8',
    );
    const logs: string[] = [];
    await expect(
      runTufCommand(
        verifyEnv,
        'prune-unrecorded-targets',
        {
          'install-state': upperStatePath,
          'output-dir': outputDir,
          'target-path': 'alpha.json',
        },
        { log: (line) => logs.push(line) },
      ),
    ).rejects.toThrow(
      /TUF unrecorded target prune failed: TUF_UNRECORDED_TARGET_RECORDED/,
    );
    expect(JSON.parse(logs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_UNRECORDED_TARGET_RECORDED',
      deleted_target_paths: [],
      targets: [
        {
          target_path: 'alpha.json',
          valid: false,
          status: 'recorded',
          reason: 'TUF_UNRECORDED_TARGET_RECORDED',
        },
      ],
    });
    expect(await readFile(path.join(outputDir, 'alpha.json'), 'utf8')).toBe(
      '{"target":"alpha"}',
    );
    expect(await readFile(upperStatePath, 'utf8')).toEqual(expect.any(String));
  });

  it('plans and prunes explicitly selected unrecorded entries for files, symlinks, and empty directories', async () => {
    const { repo, outputDir, installStatePath } = await installFixture();
    const stateBefore = await readFile(installStatePath, 'utf8');
    const hiddenName = '.hidden-entry';
    const hiddenPath = path.join(outputDir, hiddenName);
    const hiddenContent = '{"hidden":true}';
    await writeFile(hiddenPath, hiddenContent, 'utf8');
    const extraName = 'extra file.txt';
    const extraPath = path.join(outputDir, extraName);
    const extraContent = '{"extra":true}';
    await writeFile(extraPath, extraContent, 'utf8');
    const emptyDirName = 'empty dir';
    const emptyDirPath = path.join(outputDir, emptyDirName);
    await mkdir(emptyDirPath);
    const keepName = 'keep.txt';
    const keepPath = path.join(outputDir, keepName);
    await writeFile(keepPath, 'keep', 'utf8');
    const nonEmptyDirName = 'non-empty-dir';
    const nonEmptyDirPath = path.join(outputDir, nonEmptyDirName);
    await mkdir(nonEmptyDirPath);
    const nestedFilePath = path.join(nonEmptyDirPath, 'inside.txt');
    await writeFile(nestedFilePath, 'inside', 'utf8');
    const symlinkTargetName = 'symlink-target.txt';
    const symlinkTargetPath = path.join(outputDir, symlinkTargetName);
    const symlinkTargetContent = '{"symlinkTarget":true}';
    await writeFile(symlinkTargetPath, symlinkTargetContent, 'utf8');
    const symlinkName = 'link-to-target';
    const hasSymlink = process.platform !== 'win32';
    if (hasSymlink) {
      await symlink(symlinkTargetName, path.join(outputDir, symlinkName));
    }
    const selected = [
      hiddenName,
      emptyDirName,
      extraName,
      ...(hasSymlink ? [symlinkName] : []),
    ].sort();
    const verdicts = [
      {
        entry_name: hiddenName,
        valid: true,
        status: 'unrecorded',
        reason: 'unrecorded',
        kind: 'file',
        length: Buffer.byteLength(hiddenContent, 'utf8'),
      },
      {
        entry_name: emptyDirName,
        valid: true,
        status: 'unrecorded',
        reason: 'unrecorded',
        kind: 'directory',
      },
      {
        entry_name: extraName,
        valid: true,
        status: 'unrecorded',
        reason: 'unrecorded',
        kind: 'file',
        length: Buffer.byteLength(extraContent, 'utf8'),
      },
      ...(hasSymlink
        ? [
            {
              entry_name: symlinkName,
              valid: true,
              status: 'unrecorded',
              reason: 'unrecorded',
              kind: 'symlink',
            },
          ]
        : []),
    ];
    const entriesBefore = (await readdir(outputDir)).sort();

    const planLogs: string[] = [];
    const plan = await runTufCommand(
      verifyEnv,
      'prune-unrecorded-entries',
      {
        'install-state': installStatePath,
        'output-dir': outputDir,
        entry: selected.slice().reverse(),
        'max-entries': '16',
        'dry-run': true,
      },
      { log: (line) => planLogs.push(line) },
    );
    expect(plan).toMatchObject({
      valid: true,
      reason: 'planned',
      dry_run: true,
      repository_id: 'signet-local-test',
      install_state_file: installStatePath,
      output_dir: outputDir,
      max_entries: 16,
      allow_non_empty_directory: false,
      allow_special_file: false,
      entry_names: selected,
      present_entry_names: selected,
      deleted_entry_names: [],
      checked: selected.length,
      verified: selected.length,
      failed: 0,
      missing: 0,
      entries: verdicts,
    });
    expect(plan).not.toHaveProperty('message');
    expect(JSON.parse(planLogs[0]!)).toEqual(plan);
    expect((await readdir(outputDir)).sort()).toEqual(entriesBefore);
    expect(await readFile(installStatePath, 'utf8')).toBe(stateBefore);

    const pruneLogs: string[] = [];
    const pruned = await runTufCommand(
      verifyEnv,
      'prune-unrecorded-entries',
      {
        'install-state': installStatePath,
        'output-dir': outputDir,
        entry: selected,
        'max-entries': '16',
      },
      { log: (line) => pruneLogs.push(line) },
    );
    expect(pruned).toMatchObject({
      valid: true,
      reason: 'pruned',
      dry_run: false,
      entry_names: selected,
      present_entry_names: selected,
      deleted_entry_names: selected,
      checked: selected.length,
      verified: selected.length,
      failed: 0,
      missing: 0,
      entries: verdicts,
    });
    expect(JSON.parse(pruneLogs[0]!)).toEqual(pruned);
    expect(pruned).not.toHaveProperty('cleanup_errors');
    for (const name of selected) {
      await expect(lstat(path.join(outputDir, name))).rejects.toMatchObject({
        code: 'ENOENT',
      });
    }
    expect(await readFile(path.join(outputDir, repo.alphaPath), 'utf8')).toBe(
      repo.alphaContent,
    );
    expect(await readFile(path.join(outputDir, repo.betaPath), 'utf8')).toBe(
      repo.betaContent,
    );
    expect(await readFile(keepPath, 'utf8')).toBe('keep');
    expect(await readFile(symlinkTargetPath, 'utf8')).toBe(symlinkTargetContent);
    expect(await readFile(nestedFilePath, 'utf8')).toBe('inside');
    expect(await readFile(installStatePath, 'utf8')).toBe(stateBefore);
    expect((await readdir(outputDir)).sort()).toEqual(
      [
        repo.alphaPath,
        repo.betaPath,
        keepName,
        nonEmptyDirName,
        symlinkTargetName,
      ].sort(),
    );
  });

  it('rejects recorded, missing, non-empty-directory, and unsupported unrecorded-entry selections without changes', async () => {
    const { repo, outputDir, installStatePath } = await installFixture();
    const stateBefore = await readFile(installStatePath, 'utf8');
    const extraName = 'extra file.txt';
    const extraPath = path.join(outputDir, extraName);
    await writeFile(extraPath, '{"extra":true}', 'utf8');
    const nonEmptyDirName = 'non-empty-dir';
    const nonEmptyDirPath = path.join(outputDir, nonEmptyDirName);
    await mkdir(nonEmptyDirPath);
    const nestedFilePath = path.join(nonEmptyDirPath, 'inside.txt');
    await writeFile(nestedFilePath, 'inside', 'utf8');
    let fifoName: string | undefined;
    if (process.platform !== 'win32') {
      try {
        execFileSync('mkfifo', [path.join(outputDir, 'entry.pipe')], {
          stdio: 'ignore',
        });
        fifoName = 'entry.pipe';
      } catch {
        fifoName = undefined;
      }
    }
    const entriesBefore = (await readdir(outputDir)).sort();

    const recordedLogs: string[] = [];
    await expect(
      runTufCommand(
        verifyEnv,
        'prune-unrecorded-entries',
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          entry: repo.alphaPath,
        },
        { log: (line) => recordedLogs.push(line) },
      ),
    ).rejects.toThrow(
      /TUF unrecorded entry prune failed: TUF_UNRECORDED_ENTRY_RECORDED/,
    );
    expect(JSON.parse(recordedLogs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_UNRECORDED_ENTRY_RECORDED',
      dry_run: false,
      entry_names: [repo.alphaPath],
      present_entry_names: [],
      deleted_entry_names: [],
      checked: 1,
      verified: 0,
      failed: 1,
      missing: 0,
      entries: [
        {
          entry_name: repo.alphaPath,
          valid: false,
          status: 'recorded',
          reason: 'TUF_UNRECORDED_ENTRY_RECORDED',
          kind: 'file',
        },
      ],
    });
    expect(await readFile(path.join(outputDir, repo.alphaPath), 'utf8')).toBe(
      repo.alphaContent,
    );

    const missingLogs: string[] = [];
    await expect(
      runTufCommand(
        verifyEnv,
        'prune-unrecorded-entries',
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          entry: 'missing-entry',
        },
        { log: (line) => missingLogs.push(line) },
      ),
    ).rejects.toThrow(
      /TUF unrecorded entry prune failed: TUF_UNRECORDED_ENTRY_MISSING/,
    );
    expect(JSON.parse(missingLogs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_UNRECORDED_ENTRY_MISSING',
      entry_names: ['missing-entry'],
      present_entry_names: [],
      deleted_entry_names: [],
      checked: 1,
      verified: 0,
      failed: 1,
      missing: 1,
      entries: [
        {
          entry_name: 'missing-entry',
          valid: false,
          status: 'missing',
          reason: 'TUF_UNRECORDED_ENTRY_MISSING',
        },
      ],
    });

    const nonEmptyLogs: string[] = [];
    await expect(
      runTufCommand(
        verifyEnv,
        'prune-unrecorded-entries',
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          entry: nonEmptyDirName,
        },
        { log: (line) => nonEmptyLogs.push(line) },
      ),
    ).rejects.toThrow(
      /TUF unrecorded entry prune failed: TUF_UNRECORDED_ENTRY_DIRECTORY_NOT_EMPTY/,
    );
    expect(JSON.parse(nonEmptyLogs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_UNRECORDED_ENTRY_DIRECTORY_NOT_EMPTY',
      present_entry_names: [],
      deleted_entry_names: [],
      checked: 1,
      verified: 0,
      failed: 1,
      missing: 0,
      entries: [
        {
          entry_name: nonEmptyDirName,
          valid: false,
          status: 'directory_not_empty',
          reason: 'TUF_UNRECORDED_ENTRY_DIRECTORY_NOT_EMPTY',
          kind: 'directory',
        },
      ],
    });
    expect(await readFile(nestedFilePath, 'utf8')).toBe('inside');

    if (fifoName !== undefined) {
      const fifoLogs: string[] = [];
      await expect(
        runTufCommand(
          verifyEnv,
          'prune-unrecorded-entries',
          {
            'install-state': installStatePath,
            'output-dir': outputDir,
            entry: fifoName,
          },
          { log: (line) => fifoLogs.push(line) },
        ),
      ).rejects.toThrow(
        /TUF unrecorded entry prune failed: TUF_UNRECORDED_ENTRY_UNSUPPORTED_KIND/,
      );
      expect(JSON.parse(fifoLogs[0]!)).toMatchObject({
        valid: false,
        reason: 'TUF_UNRECORDED_ENTRY_UNSUPPORTED_KIND',
        present_entry_names: [],
        deleted_entry_names: [],
        entries: [
          {
            entry_name: fifoName,
            valid: false,
            status: 'unsupported_kind',
            reason: 'TUF_UNRECORDED_ENTRY_UNSUPPORTED_KIND',
            kind: 'other',
          },
        ],
      });
      expect((await lstat(path.join(outputDir, fifoName))).isFIFO()).toBe(true);
    }

    const mixedLogs: string[] = [];
    const mixedSelection = [repo.alphaPath, extraName].sort();
    await expect(
      runTufCommand(
        verifyEnv,
        'prune-unrecorded-entries',
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          entry: [extraName, repo.alphaPath],
        },
        { log: (line) => mixedLogs.push(line) },
      ),
    ).rejects.toThrow(
      /TUF unrecorded entry prune failed: TUF_UNRECORDED_ENTRY_RECORDED/,
    );
    expect(JSON.parse(mixedLogs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_UNRECORDED_ENTRY_RECORDED',
      entry_names: mixedSelection,
      present_entry_names: [extraName],
      deleted_entry_names: [],
      checked: 2,
      verified: 1,
      failed: 1,
      missing: 0,
    });
    expect(await readFile(extraPath, 'utf8')).toBe('{"extra":true}');
    expect(await readFile(path.join(outputDir, repo.betaPath), 'utf8')).toBe(
      repo.betaContent,
    );
    expect(await readFile(installStatePath, 'utf8')).toBe(stateBefore);
    expect((await readdir(outputDir)).sort()).toEqual(entriesBefore);
  });

  it('guards unrecorded-entry pruning usage, name validation, entry caps, collisions, and commit failures', async () => {
    const { repo, outDir, outputDir, installStatePath } = await installFixture();
    const stateBefore = await readFile(installStatePath, 'utf8');
    const extraName = 'extra file.txt';
    const extraPath = path.join(outputDir, extraName);
    await writeFile(extraPath, '{"extra":true}', 'utf8');

    const missingStatePath = path.join(outDir, 'missing-unrecorded-entry-state.json');
    const invalidStatePath = path.join(outDir, 'invalid-unrecorded-entry-state.json');
    await writeFile(invalidStatePath, '{not-json');
    const notDirectoryPath = path.join(outDir, 'not-an-unrecorded-entry-directory');
    await writeFile(notDirectoryPath, 'file', 'utf8');
    const baseArgs = {
      'install-state': installStatePath,
      'output-dir': outputDir,
      entry: extraName,
    };
    const cases: Array<[Record<string, string | boolean | string[] | undefined>, RegExp]> = [
      [
        { ...baseArgs, 'install-state': missingStatePath },
        /Unable to read TUF install state file .*: file does not exist/,
      ],
      [
        { ...baseArgs, 'install-state': invalidStatePath },
        /Invalid TUF install state file .*: TUF_INSTALL_STATE_INVALID/,
      ],
      [
        { ...baseArgs, 'output-dir': notDirectoryPath },
        /Unable to access TUF output directory .*: path is not a directory/,
      ],
      [
        { 'install-state': installStatePath, 'output-dir': outputDir },
        /missing required --entry/,
      ],
      [
        { ...baseArgs, entry: '' },
        /--entry requires a non-empty value/,
      ],
      [
        { ...baseArgs, entry: [extraName, extraName] },
        /duplicate --entry extra file\.txt/,
      ],
      [
        {
          ...baseArgs,
          entry: Array.from({ length: 33 }, (_, index) => `entry-${index}.txt`),
        },
        /--entry may be repeated at most 32 times/,
      ],
      [
        { ...baseArgs, 'max-entries': '0' },
        /--max-entries must be between 1 and 4096/,
      ],
      [
        { ...baseArgs, 'max-entries': '4097' },
        /--max-entries must be between 1 and 4096/,
      ],
      [
        { ...baseArgs, 'dry-run': 'yes' },
        /--dry-run does not take a value/,
      ],
      [
        { ...baseArgs, 'allow-non-empty-directory': 'yes' },
        /--allow-non-empty-directory does not take a value/,
      ],
      [
        { ...baseArgs, 'allow-special-file': 'yes' },
        /--allow-special-file does not take a value/,
      ],
      [
        { ...baseArgs, 'max-entries': '2' },
        /TUF output directory contains more than --max-entries \(2\) entries/,
      ],
    ];
    for (const [args, pattern] of cases) {
      const logs: string[] = [];
      await expect(
        runTufCommand(verifyEnv, 'prune-unrecorded-entries', args, {
          log: (line) => logs.push(line),
        }),
      ).rejects.toThrow(pattern);
      expect(logs).toHaveLength(0);
    }
    for (const invalidName of [
      '.',
      '..',
      'a/b',
      'a\\b',
      'line\nbreak',
      'line\rbreak',
      'nul\0byte',
      'unit\x1f',
      'del\x7f',
      'x'.repeat(256),
      'é'.repeat(128),
      '--hidden',
      'trailing.',
      'trailing ',
      'alpha:stream',
      'CON',
      'nul.txt',
      'COM1',
      'LPT9.log',
      'CONIN$',
    ]) {
      const logs: string[] = [];
      await expect(
        runTufCommand(
          verifyEnv,
          'prune-unrecorded-entries',
          { ...baseArgs, entry: invalidName },
          { log: (line) => logs.push(line) },
        ),
      ).rejects.toThrow(
        /--entry must be one safe single-segment directory entry name/,
      );
      expect(logs).toHaveLength(0);
    }
    expect(await readFile(extraPath, 'utf8')).toBe('{"extra":true}');

    const collisionStatePath = path.join(outputDir, 'state.json');
    await writeFile(collisionStatePath, stateBefore, 'utf8');
    await expect(
      runTufCommand(
        verifyEnv,
        'prune-unrecorded-entries',
        {
          'install-state': collisionStatePath,
          'output-dir': outputDir,
          entry: 'state.json',
        },
        { log: () => {} },
      ),
    ).rejects.toThrow(
      /--install-state must not resolve to a selected directory entry/,
    );
    expect(await readFile(collisionStatePath, 'utf8')).toBe(stateBefore);
    await rm(collisionStatePath);

    if (process.platform !== 'win32') {
      const aliasPath = path.join(outputDir, 'state-link');
      await symlink(installStatePath, aliasPath);
      await expect(
        runTufCommand(
          verifyEnv,
          'prune-unrecorded-entries',
          {
            'install-state': installStatePath,
            'output-dir': outputDir,
            entry: 'state-link',
          },
          { log: () => {} },
        ),
      ).rejects.toThrow(
        /--install-state must not resolve to a selected directory entry/,
      );
      expect((await lstat(aliasPath)).isSymbolicLink()).toBe(true);
      await rm(aliasPath);
    }

    if (
      process.platform !== 'win32' &&
      !(typeof process.getuid === 'function' && process.getuid() === 0)
    ) {
      await chmod(outputDir, 0o555);
      const commitLogs: string[] = [];
      try {
        await expect(
          runTufCommand(
            verifyEnv,
            'prune-unrecorded-entries',
            baseArgs,
            { log: (line) => commitLogs.push(line) },
          ),
        ).rejects.toThrow(
          /Unable to commit TUF unrecorded entry prune: .*(permission denied|operation not permitted)/,
        );
      } finally {
        await chmod(outputDir, 0o755);
      }
      const commitSummary = JSON.parse(commitLogs[0]!) as Record<string, unknown>;
      expect(commitSummary).toMatchObject({
        valid: false,
        reason: 'TUF_UNRECORDED_ENTRY_PRUNE_COMMIT_FAILED',
        dry_run: false,
        entry_names: [extraName],
        present_entry_names: [extraName],
        deleted_entry_names: [],
        rollback_complete: true,
        checked: 1,
        verified: 1,
        failed: 0,
        missing: 0,
      });
      expect(commitSummary['message']).toEqual(expect.any(String));
      expect(commitSummary['write_error']).toEqual(expect.any(String));
      expect(await readFile(extraPath, 'utf8')).toBe('{"extra":true}');
      expect((await readdir(outputDir)).sort()).toEqual(
        [repo.alphaPath, repo.betaPath, extraName].sort(),
      );
    }
    expect(await readFile(installStatePath, 'utf8')).toBe(stateBefore);
  });

  it('prunes maximum-length unrecorded entry names with short hidden backups', async () => {
    const { repo, outputDir, installStatePath } = await installFixture();
    const longName = 'b'.repeat(255);
    const longPath = path.join(outputDir, longName);
    await writeFile(longPath, '{"long":true}', 'utf8');
    const multibyteName = 'é'.repeat(127);
    expect(Buffer.byteLength(multibyteName, 'utf8')).toBe(254);
    const multibytePath = path.join(outputDir, multibyteName);
    await writeFile(multibytePath, '{"multibyte":true}', 'utf8');
    const selected = [longName, multibyteName].sort();
    const logs: string[] = [];
    const pruned = await runTufCommand(
      verifyEnv,
      'prune-unrecorded-entries',
      {
        'install-state': installStatePath,
        'output-dir': outputDir,
        entry: selected,
        'max-entries': '8',
      },
      { log: (line) => logs.push(line) },
    );
    expect(pruned).toMatchObject({
      valid: true,
      reason: 'pruned',
      entry_names: selected,
      present_entry_names: selected,
      deleted_entry_names: selected,
      checked: 2,
      verified: 2,
      failed: 0,
      missing: 0,
    });
    expect(JSON.parse(logs[0]!)).toEqual(pruned);
    await expect(lstat(longPath)).rejects.toMatchObject({ code: 'ENOENT' });
    await expect(lstat(multibytePath)).rejects.toMatchObject({ code: 'ENOENT' });
    expect((await readdir(outputDir)).sort()).toEqual(
      [repo.alphaPath, repo.betaPath].sort(),
    );
  });

  it('conservatively rejects a sole case-variant unrecorded entry matching a recorded path', async () => {
    const { outDir, outputDir, installStatePath } = await installFixture();
    const stateBefore = await readFile(installStatePath, 'utf8');
    const parsedState = JSON.parse(stateBefore) as {
      state_version: number;
      repository_id: string;
      targets: Record<string, unknown>;
    };
    const upperStatePath = path.join(
      outDir,
      'upper-unrecorded-entry-state.json',
    );
    await writeFile(
      upperStatePath,
      JSON.stringify({
        ...parsedState,
        targets: Object.fromEntries(
          Object.entries(parsedState.targets).map(([key, value]) => [
            key.toUpperCase(),
            value,
          ]),
        ),
      }),
      'utf8',
    );
    const logs: string[] = [];
    await expect(
      runTufCommand(
        verifyEnv,
        'prune-unrecorded-entries',
        {
          'install-state': upperStatePath,
          'output-dir': outputDir,
          entry: 'alpha.json',
        },
        { log: (line) => logs.push(line) },
      ),
    ).rejects.toThrow(
      /TUF unrecorded entry prune failed: TUF_UNRECORDED_ENTRY_RECORDED/,
    );
    expect(JSON.parse(logs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_UNRECORDED_ENTRY_RECORDED',
      deleted_entry_names: [],
      entries: [
        {
          entry_name: 'alpha.json',
          valid: false,
          status: 'recorded',
          reason: 'TUF_UNRECORDED_ENTRY_RECORDED',
        },
      ],
    });
    expect(await readFile(path.join(outputDir, 'alpha.json'), 'utf8')).toBe(
      '{"target":"alpha"}',
    );
    expect(await readFile(upperStatePath, 'utf8')).toEqual(expect.any(String));
  });

  it('prunes an explicitly named case-variant unrecorded duplicate on case-sensitive filesystems', async () => {
    const { repo, outputDir, installStatePath } = await installFixture();
    const probePath = path.join(outputDir, '.entry-case-probe');
    const upperProbePath = path.join(outputDir, '.ENTRY-CASE-PROBE');
    await writeFile(probePath, '1', 'utf8');
    let caseSensitive = false;
    try {
      await writeFile(upperProbePath, '2', { flag: 'wx' });
      caseSensitive = true;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    }
    await rm(probePath, { force: true });
    await rm(upperProbePath, { force: true });
    if (!caseSensitive) return;

    const upperAlpha = path.join(outputDir, 'ALPHA.JSON');
    await writeFile(upperAlpha, '{"extra":"case-variant"}', { flag: 'wx' });
    const pruned = await runTufCommand(
      verifyEnv,
      'prune-unrecorded-entries',
      {
        'install-state': installStatePath,
        'output-dir': outputDir,
        entry: 'ALPHA.JSON',
      },
      { log: () => {} },
    );
    expect(pruned).toMatchObject({
      valid: true,
      reason: 'pruned',
      entry_names: ['ALPHA.JSON'],
      present_entry_names: ['ALPHA.JSON'],
      deleted_entry_names: ['ALPHA.JSON'],
      checked: 1,
      verified: 1,
      failed: 0,
      missing: 0,
    });
    await expect(lstat(upperAlpha)).rejects.toMatchObject({ code: 'ENOENT' });
    expect(await readFile(path.join(outputDir, repo.alphaPath), 'utf8')).toBe(
      repo.alphaContent,
    );
  });

  it('requires an explicit flag to prune non-empty unrecorded directory trees without following nested symlinks', async () => {
    const { repo, outputDir, installStatePath } = await installFixture();
    const stateBefore = await readFile(installStatePath, 'utf8');
    const keepName = 'keep.txt';
    const keepPath = path.join(outputDir, keepName);
    await writeFile(keepPath, 'keep', 'utf8');
    const outsideName = 'outside.txt';
    const outsidePath = path.join(outputDir, outsideName);
    const outsideContent = 'outside';
    await writeFile(outsidePath, outsideContent, 'utf8');
    const treeName = 'unrecorded-tree';
    const treePath = path.join(outputDir, treeName);
    const nestedDirPath = path.join(treePath, 'nested');
    const nestedFilePath = path.join(nestedDirPath, 'inside.txt');
    const topFilePath = path.join(treePath, 'top.txt');
    await mkdir(nestedDirPath, { recursive: true });
    await writeFile(nestedFilePath, 'nested', 'utf8');
    await writeFile(topFilePath, 'top', 'utf8');
    const hasSymlink = process.platform !== 'win32';
    if (hasSymlink) {
      await symlink(path.join('..', outsideName), path.join(treePath, 'escape'));
    }
    const entriesBefore = (await readdir(outputDir)).sort();

    const deniedLogs: string[] = [];
    await expect(
      runTufCommand(
        verifyEnv,
        'prune-unrecorded-entries',
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          entry: treeName,
        },
        { log: (line) => deniedLogs.push(line) },
      ),
    ).rejects.toThrow(
      /TUF unrecorded entry prune failed: TUF_UNRECORDED_ENTRY_DIRECTORY_NOT_EMPTY/,
    );
    expect(JSON.parse(deniedLogs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_UNRECORDED_ENTRY_DIRECTORY_NOT_EMPTY',
      allow_non_empty_directory: false,
      allow_special_file: false,
      entries: [
        {
          entry_name: treeName,
          valid: false,
          status: 'directory_not_empty',
          reason: 'TUF_UNRECORDED_ENTRY_DIRECTORY_NOT_EMPTY',
          kind: 'directory',
        },
      ],
    });
    expect(await readFile(nestedFilePath, 'utf8')).toBe('nested');
    expect((await readdir(outputDir)).sort()).toEqual(entriesBefore);

    const wrongFlagLogs: string[] = [];
    await expect(
      runTufCommand(
        verifyEnv,
        'prune-unrecorded-entries',
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          entry: treeName,
          'allow-special-file': true,
        },
        { log: (line) => wrongFlagLogs.push(line) },
      ),
    ).rejects.toThrow(
      /TUF unrecorded entry prune failed: TUF_UNRECORDED_ENTRY_DIRECTORY_NOT_EMPTY/,
    );
    expect(JSON.parse(wrongFlagLogs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_UNRECORDED_ENTRY_DIRECTORY_NOT_EMPTY',
      allow_non_empty_directory: false,
      allow_special_file: true,
    });
    expect((await readdir(outputDir)).sort()).toEqual(entriesBefore);

    const planLogs: string[] = [];
    const plan = await runTufCommand(
      verifyEnv,
      'prune-unrecorded-entries',
      {
        'install-state': installStatePath,
        'output-dir': outputDir,
        entry: treeName,
        'allow-non-empty-directory': true,
        'dry-run': true,
      },
      { log: (line) => planLogs.push(line) },
    );
    expect(plan).toMatchObject({
      valid: true,
      reason: 'planned',
      dry_run: true,
      allow_non_empty_directory: true,
      allow_special_file: false,
      entry_names: [treeName],
      present_entry_names: [treeName],
      deleted_entry_names: [],
      checked: 1,
      verified: 1,
      failed: 0,
      missing: 0,
      entries: [
        {
          entry_name: treeName,
          valid: true,
          status: 'unrecorded',
          reason: 'unrecorded',
          kind: 'directory',
        },
      ],
    });
    expect(JSON.parse(planLogs[0]!)).toEqual(plan);
    expect(await readFile(nestedFilePath, 'utf8')).toBe('nested');
    expect((await readdir(outputDir)).sort()).toEqual(entriesBefore);

    const pruneLogs: string[] = [];
    const pruned = await runTufCommand(
      verifyEnv,
      'prune-unrecorded-entries',
      {
        'install-state': installStatePath,
        'output-dir': outputDir,
        entry: treeName,
        'allow-non-empty-directory': true,
      },
      { log: (line) => pruneLogs.push(line) },
    );
    expect(pruned).toMatchObject({
      valid: true,
      reason: 'pruned',
      dry_run: false,
      allow_non_empty_directory: true,
      allow_special_file: false,
      entry_names: [treeName],
      present_entry_names: [treeName],
      deleted_entry_names: [treeName],
      checked: 1,
      verified: 1,
      failed: 0,
      missing: 0,
      entries: [
        {
          entry_name: treeName,
          valid: true,
          status: 'unrecorded',
          reason: 'unrecorded',
          kind: 'directory',
        },
      ],
    });
    expect(JSON.parse(pruneLogs[0]!)).toEqual(pruned);
    expect(pruned).not.toHaveProperty('cleanup_errors');
    await expect(lstat(treePath)).rejects.toMatchObject({ code: 'ENOENT' });
    expect(await readFile(outsidePath, 'utf8')).toBe(outsideContent);
    expect(await readFile(keepPath, 'utf8')).toBe('keep');
    expect(await readFile(path.join(outputDir, repo.alphaPath), 'utf8')).toBe(
      repo.alphaContent,
    );
    expect(await readFile(installStatePath, 'utf8')).toBe(stateBefore);
    expect((await readdir(outputDir)).sort()).toEqual(
      [repo.alphaPath, repo.betaPath, keepName, outsideName].sort(),
    );
  });

  it('requires an explicit flag to prune unrecorded FIFOs', async () => {
    if (process.platform === 'win32') return;
    const { repo, outputDir, installStatePath } = await installFixture();
    const fifoName = 'entry.pipe';
    try {
      execFileSync('mkfifo', [path.join(outputDir, fifoName)], {
        stdio: 'ignore',
      });
    } catch {
      return;
    }
    const stateBefore = await readFile(installStatePath, 'utf8');
    const entriesBefore = (await readdir(outputDir)).sort();

    const deniedLogs: string[] = [];
    await expect(
      runTufCommand(
        verifyEnv,
        'prune-unrecorded-entries',
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          entry: fifoName,
        },
        { log: (line) => deniedLogs.push(line) },
      ),
    ).rejects.toThrow(
      /TUF unrecorded entry prune failed: TUF_UNRECORDED_ENTRY_UNSUPPORTED_KIND/,
    );
    expect(JSON.parse(deniedLogs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_UNRECORDED_ENTRY_UNSUPPORTED_KIND',
      allow_non_empty_directory: false,
      allow_special_file: false,
      entries: [
        {
          entry_name: fifoName,
          valid: false,
          status: 'unsupported_kind',
          reason: 'TUF_UNRECORDED_ENTRY_UNSUPPORTED_KIND',
          kind: 'other',
        },
      ],
    });
    expect((await lstat(path.join(outputDir, fifoName))).isFIFO()).toBe(true);

    const wrongFlagLogs: string[] = [];
    await expect(
      runTufCommand(
        verifyEnv,
        'prune-unrecorded-entries',
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          entry: fifoName,
          'allow-non-empty-directory': true,
        },
        { log: (line) => wrongFlagLogs.push(line) },
      ),
    ).rejects.toThrow(
      /TUF unrecorded entry prune failed: TUF_UNRECORDED_ENTRY_UNSUPPORTED_KIND/,
    );
    expect(JSON.parse(wrongFlagLogs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_UNRECORDED_ENTRY_UNSUPPORTED_KIND',
      allow_non_empty_directory: true,
      allow_special_file: false,
      entries: [
        {
          entry_name: fifoName,
          valid: false,
          status: 'unsupported_kind',
          reason: 'TUF_UNRECORDED_ENTRY_UNSUPPORTED_KIND',
          kind: 'other',
          message:
            'Unrecorded special entry (FIFO/socket/device) is not permitted (pass --allow-special-file to unlink it).',
        },
      ],
    });
    expect((await lstat(path.join(outputDir, fifoName))).isFIFO()).toBe(true);

    const planLogs: string[] = [];
    const plan = await runTufCommand(
      verifyEnv,
      'prune-unrecorded-entries',
      {
        'install-state': installStatePath,
        'output-dir': outputDir,
        entry: fifoName,
        'allow-special-file': true,
        'dry-run': true,
      },
      { log: (line) => planLogs.push(line) },
    );
    expect(plan).toMatchObject({
      valid: true,
      reason: 'planned',
      dry_run: true,
      allow_non_empty_directory: false,
      allow_special_file: true,
      entry_names: [fifoName],
      present_entry_names: [fifoName],
      deleted_entry_names: [],
      checked: 1,
      verified: 1,
      failed: 0,
      missing: 0,
      entries: [
        {
          entry_name: fifoName,
          valid: true,
          status: 'unrecorded',
          reason: 'unrecorded',
          kind: 'other',
        },
      ],
    });
    expect(JSON.parse(planLogs[0]!)).toEqual(plan);
    expect((await readdir(outputDir)).sort()).toEqual(entriesBefore);

    const pruneLogs: string[] = [];
    const pruned = await runTufCommand(
      verifyEnv,
      'prune-unrecorded-entries',
      {
        'install-state': installStatePath,
        'output-dir': outputDir,
        entry: fifoName,
        'allow-special-file': true,
      },
      { log: (line) => pruneLogs.push(line) },
    );
    expect(pruned).toMatchObject({
      valid: true,
      reason: 'pruned',
      dry_run: false,
      allow_non_empty_directory: false,
      allow_special_file: true,
      entry_names: [fifoName],
      present_entry_names: [fifoName],
      deleted_entry_names: [fifoName],
      checked: 1,
      verified: 1,
      failed: 0,
      missing: 0,
      entries: [
        {
          entry_name: fifoName,
          valid: true,
          status: 'unrecorded',
          reason: 'unrecorded',
          kind: 'other',
        },
      ],
    });
    expect(JSON.parse(pruneLogs[0]!)).toEqual(pruned);
    expect(pruned).not.toHaveProperty('cleanup_errors');
    await expect(lstat(path.join(outputDir, fifoName))).rejects.toMatchObject({
      code: 'ENOENT',
    });
    expect(await readFile(installStatePath, 'utf8')).toBe(stateBefore);
    expect((await readdir(outputDir)).sort()).toEqual(
      [repo.alphaPath, repo.betaPath].sort(),
    );
  });

  it('does not follow root-level symlinks to directories even with recursive-directory opt-in', async () => {
    if (process.platform === 'win32') return;
    const { repo, outputDir, installStatePath } = await installFixture();
    const stateBefore = await readFile(installStatePath, 'utf8');
    const targetDirName = 'linked-directory';
    const targetDirPath = path.join(outputDir, targetDirName);
    const keepPath = path.join(targetDirPath, 'keep.txt');
    await mkdir(targetDirPath);
    await writeFile(keepPath, 'linked-keep', 'utf8');
    const linkName = 'directory-link';
    const linkPath = path.join(outputDir, linkName);
    await symlink(targetDirName, linkPath);

    const plan = await runTufCommand(
      verifyEnv,
      'prune-unrecorded-entries',
      {
        'install-state': installStatePath,
        'output-dir': outputDir,
        entry: linkName,
        'allow-non-empty-directory': true,
        'dry-run': true,
      },
      { log: () => {} },
    );
    expect(plan).toMatchObject({
      valid: true,
      reason: 'planned',
      allow_non_empty_directory: true,
      entries: [
        {
          entry_name: linkName,
          valid: true,
          status: 'unrecorded',
          reason: 'unrecorded',
          kind: 'symlink',
        },
      ],
    });

    const pruned = await runTufCommand(
      verifyEnv,
      'prune-unrecorded-entries',
      {
        'install-state': installStatePath,
        'output-dir': outputDir,
        entry: linkName,
        'allow-non-empty-directory': true,
      },
      { log: () => {} },
    );
    expect(pruned).toMatchObject({
      valid: true,
      reason: 'pruned',
      deleted_entry_names: [linkName],
    });
    await expect(lstat(linkPath)).rejects.toMatchObject({ code: 'ENOENT' });
    expect(await readFile(keepPath, 'utf8')).toBe('linked-keep');
    expect(await readFile(installStatePath, 'utf8')).toBe(stateBefore);
    expect((await readdir(outputDir)).sort()).toEqual(
      [repo.alphaPath, repo.betaPath, targetDirName].sort(),
    );
  });

  it('reports recursive cleanup failures with entry/backup diagnostics and leaves a hidden backup', async () => {
    if (
      process.platform === 'win32' ||
      (typeof process.getuid === 'function' && process.getuid() === 0)
    ) {
      return;
    }
    const { outputDir, installStatePath } = await installFixture();
    const stateBefore = await readFile(installStatePath, 'utf8');
    const treeName = 'stubborn-tree';
    const treePath = path.join(outputDir, treeName);
    const readOnlyDir = path.join(treePath, 'readonly');
    await mkdir(readOnlyDir, { recursive: true });
    await writeFile(path.join(readOnlyDir, 'inside.txt'), 'inside', 'utf8');
    await chmod(readOnlyDir, 0o555);
    const logs: string[] = [];
    try {
      const result = await runTufCommand(
        verifyEnv,
        'prune-unrecorded-entries',
        {
          'install-state': installStatePath,
          'output-dir': outputDir,
          entry: treeName,
          'allow-non-empty-directory': true,
        },
        { log: (line) => logs.push(line) },
      );
      expect(result).toMatchObject({
        valid: true,
        reason: 'pruned',
        allow_non_empty_directory: true,
        deleted_entry_names: [treeName],
      });
      expect(JSON.parse(logs[0]!)).toEqual(result);
      const cleanupErrors = result['cleanup_errors'] as string[];
      expect(Array.isArray(cleanupErrors)).toBe(true);
      expect(cleanupErrors).toHaveLength(1);
      expect(cleanupErrors[0]).toContain(treeName);
      expect(cleanupErrors[0]).toMatch(/\.tuf-prune-entry-.*\.bak/);
      expect(cleanupErrors[0]).toMatch(/permission denied|operation not permitted/);
      await expect(lstat(treePath)).rejects.toMatchObject({ code: 'ENOENT' });
      const remaining = await readdir(outputDir);
      const backupNames = remaining.filter(
        (name) => name.startsWith('.tuf-prune-entry-') && name.endsWith('.bak'),
      );
      expect(backupNames).toHaveLength(1);
      expect(await readFile(installStatePath, 'utf8')).toBe(stateBefore);
    } finally {
      for (const name of await readdir(outputDir).catch(() => [])) {
        if (name.startsWith('.tuf-prune-entry-') && name.endsWith('.bak')) {
          await chmod(path.join(outputDir, name, 'readonly'), 0o755).catch(() => {});
        }
      }
    }
  });

});

describe('TUF PQC-required CLI flags', () => {
  const cliEnv = {
    API_ORIGIN: 'https://api.example.test',
    MCP_ORIGIN: 'https://mcp.example.test',
    WEBAPP_ORIGIN: 'https://webapp.example.test',
    REPO_ROOT: '/tmp/signet',
    API_ENV_FILE: '/tmp/api.env',
    WEBAPP_ENV_FILE: '/tmp/webapp.env',
    MCP_ENV_FILE: '/tmp/mcp.env',
  };

  async function writeTufFiles(files: Record<string, string>): Promise<Record<string, string>> {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-pqc-'));
    tempDirs.push(dir);
    const paths: Record<string, string> = {};
    for (const [name, content] of Object.entries(files)) {
      const filePath = path.join(dir, name);
      await writeFile(filePath, content, 'utf8');
      paths[name] = filePath;
    }
    return paths;
  }

  function buildTufRepo(algorithm: 'ed25519' | 'ml-dsa-65') {
    const rootKey = generateKey(algorithm);
    const targetsKey = generateKey(algorithm);
    const snapshotKey = generateKey(algorithm);
    const timestampKey = generateKey(algorithm);
    const mirrorsKey = generateKey(algorithm);
    const root = createRootDocument({
      rootKeys: [rootKey],
      targetsKeys: [targetsKey],
      snapshotKeys: [snapshotKey],
      timestampKeys: [timestampKey],
      mirrorsKeys: [mirrorsKey],
    });
    const targets = createTargetsDocument({ root, targetsKeys: [targetsKey] });
    const snapshot = createSnapshotDocument({ root, targets, snapshotKeys: [snapshotKey] });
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
    return { root, targets, snapshot, timestamp, mirrors };
  }

  it('requires PQC by default on all offline verify commands and supports --allow-classical', async () => {
    const classical = buildTufRepo('ed25519');
    const classicalFiles = await writeTufFiles({
      'root.json': classical.root.text,
      'targets.json': classical.targets.text,
      'snapshot.json': classical.snapshot.text,
      'timestamp.json': classical.timestamp.text,
      'mirrors.json': classical.mirrors.text,
    });
    const runVerifyCommands = (repo: ReturnType<typeof buildTufRepo>, files: Record<string, string>) => [
      () => runVerifyTufRootCommandRaw({
        root: files['root.json']!,
        sha256: repo.root.document_sha256,
        now: NOW,
      }, { log: () => {} }),
      () => runVerifyTufTargetsCommandRaw({
        root: files['root.json']!,
        'root-sha256': repo.root.document_sha256,
        targets: files['targets.json']!,
        snapshot: files['snapshot.json']!,
        timestamp: files['timestamp.json']!,
        now: NOW,
      }, { log: () => {} }),
      () => runVerifyTufSnapshotCommandRaw({
        root: files['root.json']!,
        'root-sha256': repo.root.document_sha256,
        snapshot: files['snapshot.json']!,
        now: NOW,
      }, { log: () => {} }),
      () => runVerifyTufTimestampCommandRaw({
        root: files['root.json']!,
        'root-sha256': repo.root.document_sha256,
        timestamp: files['timestamp.json']!,
        snapshot: files['snapshot.json']!,
        now: NOW,
      }, { log: () => {} }),
      () => runVerifyTufMirrorsCommandRaw({
        root: files['root.json']!,
        'root-sha256': repo.root.document_sha256,
        mirrors: files['mirrors.json']!,
        now: NOW,
      }, { log: () => {} }),
    ];

    for (const command of runVerifyCommands(classical, classicalFiles)) {
      await expect(command()).rejects.toThrow(/TUF_PQC_THRESHOLD_NOT_MET/);
    }
    await expect(runVerifyTufRootCommandRaw({
      root: classicalFiles['root.json']!,
      sha256: classical.root.document_sha256,
      now: NOW,
      'allow-classical': true,
    }, { log: () => {} })).resolves.toMatchObject({ valid: true, reason: 'verified' });
    await expect(runVerifyTufRootCommandRaw({
      root: classicalFiles['root.json']!,
      sha256: classical.root.document_sha256,
      now: NOW,
      'allow-classical': true,
      'require-pqc': true,
    }, { log: () => {} })).rejects.toThrow(/--allow-classical cannot be combined with --require-pqc/);
    await expect(runVerifyTufRootCommandRaw({
      root: classicalFiles['root.json']!,
      sha256: classical.root.document_sha256,
      now: NOW,
      'require-pqc': 'false',
    }, { log: () => {} })).rejects.toThrow(/--require-pqc does not take a value/);

    const pqc = buildTufRepo('ml-dsa-65');
    const pqcFiles = await writeTufFiles({
      'root.json': pqc.root.text,
      'targets.json': pqc.targets.text,
      'snapshot.json': pqc.snapshot.text,
      'timestamp.json': pqc.timestamp.text,
      'mirrors.json': pqc.mirrors.text,
    });
    for (const command of runVerifyCommands(pqc, pqcFiles)) {
      await expect(command()).resolves.toMatchObject({ valid: true, reason: 'verified' });
    }
  });

  it('requires PQC by default on all TUF fetch and update commands', async () => {
    const repo = buildTufRepo('ed25519');
    const files = await writeTufFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-pqc-out-'));
    tempDirs.push(outDir);
    const baseArgs = {
      root: files['root.json']!,
      'root-sha256': repo.root.document_sha256,
      mirrors: files['mirrors.json']!,
      now: NOW,
    };
    let fetchCalls = 0;
    const fetchFn: typeof fetch = async () => {
      fetchCalls += 1;
      throw new Error('fetch should not be called');
    };
    const options = { fetchFn, log: () => {} };
    const invocations: Array<() => Promise<unknown>> = [
      () => runTufCommandRaw(cliEnv, 'fetch', {
        ...baseArgs,
        kind: 'metadata',
        path: 'targets.json',
        output: path.join(outDir, 'targets.json'),
      }, options),
      () => runTufCommandRaw(cliEnv, 'update-root', {
        ...baseArgs,
        output: path.join(outDir, 'root-out.json'),
      }, options),
      () => runTufCommandRaw(cliEnv, 'sync-metadata', {
        ...baseArgs,
        'output-dir': path.join(outDir, 'metadata'),
      }, options),
      () => runTufCommandRaw(cliEnv, 'fetch-target', {
        ...baseArgs,
        'target-path': 'skill-publication.json',
        output: path.join(outDir, 'target.json'),
      }, options),
      () => runTufCommandRaw(cliEnv, 'fetch-targets', {
        ...baseArgs,
        'target-path': 'skill-publication.json',
        'output-dir': path.join(outDir, 'targets'),
      }, options),
      () => runTufCommandRaw(cliEnv, 'refresh', {
        ...baseArgs,
        'root-output': path.join(outDir, 'refresh-root.json'),
        'mirrors-output': path.join(outDir, 'refresh-mirrors.json'),
        'output-dir': path.join(outDir, 'refresh-metadata'),
      }, options),
    ];
    for (const invoke of invocations) {
      await expect(invoke()).rejects.toThrow(/TUF_PQC_THRESHOLD_NOT_MET/);
    }
    expect(fetchCalls).toBe(0);
  });

  it('rejects boolean flag value tokens parsed by the CLI option parser', async () => {
    const repo = buildTufRepo('ed25519');
    const files = await writeTufFiles({
      'root.json': repo.root.text,
      'mirrors.json': repo.mirrors.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-pqc-eq-'));
    tempDirs.push(outDir);

    const verifyParsed = parseArgs([
      'verify',
      'tuf-root',
      '--root',
      files['root.json']!,
      '--sha256',
      repo.root.document_sha256,
      '--now',
      NOW,
      '--require-pqc=true',
    ]);
    expect(verifyParsed).toMatchObject({ group: 'verify', action: 'tuf-root' });
    await expect(
      runVerifyTufRootCommandRaw(verifyParsed.args, { log: () => {} }),
    ).rejects.toThrow(/--require-pqc does not take a value/);

    const tufParsed = parseArgs([
      'tuf',
      'sync-metadata',
      '--root',
      files['root.json']!,
      '--root-sha256',
      repo.root.document_sha256,
      '--mirrors',
      files['mirrors.json']!,
      '--output-dir',
      path.join(outDir, 'meta'),
      '--now',
      NOW,
      '--require-pqc=false',
    ]);
    expect(tufParsed).toMatchObject({ group: 'tuf', action: 'sync-metadata' });
    await expect(
      runTufCommandRaw(cliEnv, 'sync-metadata', tufParsed.args, { log: () => {} }),
    ).rejects.toThrow(/--require-pqc does not take a value/);

    const allowParsed = parseArgs([
      'verify',
      'tuf-root',
      '--root',
      files['root.json']!,
      '--sha256',
      repo.root.document_sha256,
      '--now',
      NOW,
      '--allow-classical=true',
    ]);
    await expect(
      runVerifyTufRootCommandRaw(allowParsed.args, { log: () => {} }),
    ).rejects.toThrow(/--allow-classical does not take a value/);
  });
});


describe('TUF update CLI command', () => {
  const cliEnv = {
    API_ORIGIN: 'https://api.example.test',
    MCP_ORIGIN: 'https://mcp.example.test',
    WEBAPP_ORIGIN: 'https://webapp.example.test',
    REPO_ROOT: '/tmp/signet',
    API_ENV_FILE: '/tmp/api.env',
    WEBAPP_ENV_FILE: '/tmp/webapp.env',
    MCP_ENV_FILE: '/tmp/mcp.env',
  };
  const base = 'https://mirror.example.test/meta/';
  const targetsBase = 'https://mirror.example.test/targets/';

  function createUpdateCliRepository() {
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
      expires: '2036-01-02T03:04:05Z',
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
      alphaBytes,
      betaBytes,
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
  }

  async function writeUpdateFiles(files: Record<string, string>): Promise<Record<string, string>> {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-update-files-'));
    tempDirs.push(dir);
    const paths: Record<string, string> = {};
    for (const [name, content] of Object.entries(files)) {
      const filePath = path.join(dir, name);
      await writeFile(filePath, content, 'utf8');
      paths[name] = filePath;
    }
    return paths;
  }

  function makeFetch(routes: Record<string, string>, calls: string[]) {
    const fetchFn: typeof fetch = async (input) => {
      const url =
        input instanceof URL ? input.toString() : typeof input === 'string' ? input : input.url;
      calls.push(url);
      const body = routes[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    return fetchFn;
  }

  function updateRoutes(repo: ReturnType<typeof createUpdateCliRepository>) {
    return {
      [`${base}2.root.json`]: repo.root2.text,
      [`${base}2.mirrors.json`]: repo.mirrors2.text,
      [`${base}timestamp.json`]: repo.timestamp2.text,
      [`${base}2.snapshot.json`]: repo.snapshot2.text,
      [`${base}2.targets.json`]: repo.targets2.text,
      [`${targetsBase}${repo.alphaFilename}`]: repo.alphaContent,
      [`${targetsBase}${repo.betaFilename}`]: repo.betaContent,
    };
  }

  async function createInitialState(
    repo: ReturnType<typeof createUpdateCliRepository>,
    files: Record<string, string>,
    initialStateDir: string,
  ): Promise<string> {
    const statePath = path.join(initialStateDir, 'state.json');
    const calls: string[] = [];
    const fetchFn = makeFetch(
      {
        [`${base}timestamp.json`]: repo.timestamp1.text,
        [`${base}1.snapshot.json`]: repo.snapshot1.text,
        [`${base}1.targets.json`]: repo.targets1.text,
      },
      calls,
    );
    await runTufCommand(
      cliEnv,
      'sync-metadata',
      {
        root: files['root.json']!,
        'root-sha256': repo.root1.document_sha256,
        mirrors: files['mirrors.json']!,
        'output-dir': path.join(initialStateDir, 'metadata'),
        state: statePath,
        now: NOW,
      },
      { fetchFn, log: () => {} },
    );
    return statePath;
  }

  it('refreshes across root rotation, fetches verified targets, and co-writes state/install-state atomically', async () => {
    const repo = createUpdateCliRepository();
    const files = await writeUpdateFiles({
      'root.json': repo.root1.text,
      'mirrors.json': repo.mirrors1.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-update-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'output');
    const rootOutputPath = path.join(outDir, 'root-v2.json');
    const mirrorsOutputPath = path.join(outDir, 'mirrors-v2.json');
    const statePath = await createInitialState(repo, files, outDir);
    const installStatePath = path.join(outDir, 'install-state.json');
    const calls: string[] = [];
    const logs: string[] = [];
    const result = await runTufCommand(
      cliEnv,
      'update',
      {
        root: files['root.json']!,
        'root-sha256': repo.root1.document_sha256,
        mirrors: files['mirrors.json']!,
        'root-output': rootOutputPath,
        'mirrors-output': mirrorsOutputPath,
        'output-dir': outputDir,
        'target-path': [repo.alphaPath, repo.betaPath],
        state: statePath,
        'install-state': installStatePath,
        now: NOW,
      },
      { fetchFn: makeFetch(updateRoutes(repo), calls), log: (line) => logs.push(line) },
    );
    expect(result).toMatchObject({
      valid: true,
      reason: 'updated',
      root_updated: true,
      root_output: rootOutputPath,
      mirrors_output: mirrorsOutputPath,
      output_dir: outputDir,
      state_file: statePath,
      install_state_file: installStatePath,
      install_state_targets: [repo.alphaPath, repo.betaPath].sort(),
      target_paths: [repo.alphaPath, repo.betaPath],
      root_version: 2,
      root_sha256: repo.root2.document_sha256,
      refresh: {
        valid: true,
        reason: 'refreshed',
        root_updated: true,
        root_version: 2,
      },
      targets: {
        valid: true,
        reason: 'fetched',
        targets: [
          { target_path: repo.alphaPath, valid: true, document: { sha256: repo.alphaSha } },
          { target_path: repo.betaPath, valid: true, document: { sha256: repo.betaSha } },
        ],
      },
    });
    expect(result).not.toHaveProperty('install_state');
    expect(JSON.stringify(result)).not.toContain('"bytes"');
    expect(JSON.parse(logs[0]!)).toEqual(result);
    expect(calls).toEqual([
      `${base}2.root.json`,
      `${base}3.root.json`,
      `${base}2.mirrors.json`,
      `${base}timestamp.json`,
      `${base}2.snapshot.json`,
      `${base}2.targets.json`,
      `${targetsBase}${repo.alphaFilename}`,
      `${targetsBase}${repo.betaFilename}`,
    ]);
    expect(await readFile(rootOutputPath, 'utf8')).toBe(repo.root2.text);
    expect(await readFile(mirrorsOutputPath, 'utf8')).toBe(repo.mirrors2.text);
    expect(await readFile(path.join(outputDir, '2.targets.json'), 'utf8')).toBe(repo.targets2.text);
    expect(await readFile(path.join(outputDir, repo.alphaPath), 'utf8')).toBe(repo.alphaContent);
    expect(await readFile(path.join(outputDir, repo.betaPath), 'utf8')).toBe(repo.betaContent);
    expect(JSON.parse(await readFile(statePath, 'utf8'))).toMatchObject({
      repository_id: 'signet-local-test',
      root_sha256: repo.root2.document_sha256,
      root_version: 2,
    });
    expect(JSON.parse(await readFile(installStatePath, 'utf8'))).toMatchObject({
      repository_id: 'signet-local-test',
      targets: {
        [repo.alphaPath]: { sha256: repo.alphaSha, root_version: 2 },
        [repo.betaPath]: { sha256: repo.betaSha, root_version: 2 },
      },
    });
  });

  it('merges previous install state and validates update arguments before network', async () => {
    const repo = createUpdateCliRepository();
    const files = await writeUpdateFiles({
      'root.json': repo.root1.text,
      'mirrors.json': repo.mirrors1.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-update-merge-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'output');
    const installStatePath = path.join(outDir, 'install-state.json');
    await writeFile(
      installStatePath,
      JSON.stringify({
        state_version: 1,
        repository_id: 'signet-local-test',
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
      'utf8',
    );
    const calls: string[] = [];
    const result = await runTufCommand(
      cliEnv,
      'update',
      {
        root: files['root.json']!,
        'root-sha256': repo.root1.document_sha256,
        mirrors: files['mirrors.json']!,
        'root-output': path.join(outDir, 'root-v2.json'),
        'mirrors-output': path.join(outDir, 'mirrors-v2.json'),
        'output-dir': outputDir,
        'target-path': [repo.alphaPath],
        'install-state': installStatePath,
        now: NOW,
      },
      { fetchFn: makeFetch(updateRoutes(repo), calls), log: () => {} },
    );
    expect(result).toMatchObject({
      valid: true,
      install_state_targets: [repo.alphaPath, 'keep.json'].sort(),
    });
    expect(JSON.parse(await readFile(installStatePath, 'utf8'))).toMatchObject({
      targets: {
        [repo.alphaPath]: { sha256: repo.alphaSha, root_version: 2 },
        'keep.json': { sha256: SHA256_DIGEST, root_version: 1 },
      },
    });
    const badDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-update-bad-'));
    tempDirs.push(badDir);
    const badCalls: string[] = [];
    const badFetch = makeFetch({}, badCalls);
    await expect(
      runTufCommand(
        cliEnv,
        'update',
        {
          root: files['root.json']!,
          'root-sha256': repo.root1.document_sha256,
          mirrors: files['mirrors.json']!,
          'root-output': path.join(badDir, 'root.json'),
          'mirrors-output': path.join(badDir, 'mirrors.json'),
          'output-dir': badDir,
          'target-path': ['../escape.json'],
          now: NOW,
        },
        { fetchFn: badFetch, log: () => {} },
      ),
    ).rejects.toThrow(/1-16 safe relative segments/);
    await expect(
      runTufCommand(
        cliEnv,
        'update',
        {
          root: files['root.json']!,
          'root-sha256': repo.root1.document_sha256,
          mirrors: files['mirrors.json']!,
          'root-output': path.join(badDir, 'same.json'),
          'mirrors-output': path.join(badDir, 'same.json'),
          'output-dir': badDir,
          'target-path': [repo.alphaPath],
          now: NOW,
        },
        { fetchFn: badFetch, log: () => {} },
      ),
    ).rejects.toThrow(/--mirrors-output must not resolve to --root-output path/);
    await expect(
      runTufCommand(
        cliEnv,
        'update',
        {
          root: files['root.json']!,
          'root-sha256': repo.root1.document_sha256,
          mirrors: files['mirrors.json']!,
          'root-output': path.join(badDir, 'root.json'),
          'mirrors-output': path.join(badDir, 'mirrors.json'),
          'output-dir': badDir,
          'target-path': [repo.alphaPath],
          'state': path.join(badDir, 'state.json'),
          'install-state': path.join(badDir, repo.alphaPath),
          now: NOW,
        },
        { fetchFn: badFetch, log: () => {} },
      ),
    ).rejects.toThrow(/target output paths must not overwrite --install-state/);
    const statePath = await createInitialState(repo, files, path.join(badDir, 'state'));
    const stateDir = path.join(badDir, 'state-output');
    await mkdir(stateDir, { recursive: true });
    const stateInstallPath = path.join(badDir, 'state-install-state.json');
    await writeFile(
      stateInstallPath,
      JSON.stringify({ state_version: 1, repository_id: 'other-repo', targets: {} }),
      'utf8',
    );
    await expect(
      runTufCommand(
        cliEnv,
        'update',
        {
          root: files['root.json']!,
          'root-sha256': repo.root1.document_sha256,
          mirrors: files['mirrors.json']!,
          'root-output': path.join(badDir, 'state-root.json'),
          'mirrors-output': path.join(badDir, 'state-mirrors.json'),
          'output-dir': stateDir,
          'target-path': [repo.alphaPath],
          state: statePath,
          'install-state': stateInstallPath,
          now: NOW,
        },
        { fetchFn: badFetch, log: () => {} },
      ),
    ).rejects.toThrow(/repository_id does not match client state repository_id/);
    expect(badCalls).toEqual([]);
  });

  it('fails closed on target tamper and preserves existing outputs and state', async () => {
    const repo = createUpdateCliRepository();
    const files = await writeUpdateFiles({
      'root.json': repo.root1.text,
      'mirrors.json': repo.mirrors1.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-update-fail-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'output');
    await mkdir(outputDir, { recursive: true });
    await writeFile(path.join(outputDir, 'sentinel.txt'), 'keep');
    const statePath = await createInitialState(repo, files, outDir);
    const installStatePath = path.join(outDir, 'install-state.json');
    const existingInstallState = JSON.stringify({
      state_version: 1,
      repository_id: 'signet-local-test',
      targets: {},
    });
    await writeFile(installStatePath, existingInstallState, 'utf8');
    const logs: string[] = [];
    const calls: string[] = [];
    const routes = {
      ...updateRoutes(repo),
      [`${targetsBase}${repo.alphaFilename}`]: repo.alphaContent.replace('alpha', 'alpHa'),
    };
    await expect(
      runTufCommand(
        cliEnv,
        'update',
        {
          root: files['root.json']!,
          'root-sha256': repo.root1.document_sha256,
          mirrors: files['mirrors.json']!,
          'root-output': path.join(outDir, 'root-v2.json'),
          'mirrors-output': path.join(outDir, 'mirrors-v2.json'),
          'output-dir': outputDir,
          'target-path': [repo.alphaPath, repo.betaPath],
          state: statePath,
          'install-state': installStatePath,
          now: NOW,
        },
        { fetchFn: makeFetch(routes, calls), log: (line) => logs.push(line) },
      ),
    ).rejects.toThrow(/TUF client update failed: TUF_MIRROR_FETCH_FAILED/);
    expect(JSON.parse(logs[0]!)).toMatchObject({
      valid: false,
      reason: 'TUF_MIRROR_FETCH_FAILED',
      failed_target_path: repo.alphaPath,
      install_state_file: installStatePath,
      refresh: { valid: true, reason: 'refreshed' },
      targets: { valid: false },
    });
    expect(await readFile(path.join(outputDir, 'sentinel.txt'), 'utf8')).toBe('keep');
    await expect(readFile(path.join(outputDir, repo.alphaPath), 'utf8')).rejects.toThrow();
    await expect(readFile(path.join(outputDir, repo.betaPath), 'utf8')).rejects.toThrow();
    expect(await readFile(installStatePath, 'utf8')).toBe(existingInstallState);
    await expect(readFile(path.join(outDir, 'root-v2.json'), 'utf8')).rejects.toThrow();
    expect(calls.at(-1)).toBe(`${targetsBase}${repo.alphaFilename}`);
  });
  it('stores remote client state after local update outputs commit', async () => {
    const repo = createUpdateCliRepository();
    const files = await writeUpdateFiles({
      'root.json': repo.root1.text,
      'mirrors.json': repo.mirrors1.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-update-remote-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'output');
    const installStatePath = path.join(outDir, 'install-state.json');
    const remoteUrl = `https://api.example.test/v1/tuf-client-state/${REPOSITORY_ID}`;
    const apiCalls: Array<{ method: string; auth: string | null }> = [];
    let putBody: Record<string, unknown> | undefined;
    const routeMap = updateRoutes(repo);
    const fetchFn: typeof fetch = async (input, init) => {
      const url =
        input instanceof URL ? input.toString() : typeof input === 'string' ? input : input.url;
      const method = init?.method ?? 'GET';
      if (url === remoteUrl) {
        const headers = new Headers(init?.headers);
        apiCalls.push({ method, auth: headers.get('authorization') });
        if (method === 'GET') {
          return new Response(
            JSON.stringify({
              error: {
                code: 'TUF_CLIENT_STATE_NOT_FOUND',
                message: 'TUF client state not found.',
              },
            }),
            { status: 404, headers: { 'content-type': 'application/json' } },
          );
        }
        putBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        const stateObject = putBody['state'] as Record<string, unknown>;
        const canonical = canonicalJsonString(stateObject);
        return new Response(
          JSON.stringify({
            repository_id: REPOSITORY_ID,
            revision: 1,
            state_sha256: sha256Hex(Buffer.from(canonical, 'utf8')),
            length: Buffer.byteLength(canonical, 'utf8'),
            state: stateObject,
            created_at: '2026-01-01T00:00:00.000Z',
            updated_at: '2026-01-01T00:00:00.000Z',
            created: true,
          }),
          { status: 201, headers: { 'content-type': 'application/json' } },
        );
      }
      const body = routeMap[url];
      if (body === undefined) return new Response('missing', { status: 404 });
      return new Response(body, { status: 200 });
    };
    const result = await runTufCommand(
      cliEnv,
      'update',
      {
        root: files['root.json']!,
        'root-sha256': repo.root1.document_sha256,
        mirrors: files['mirrors.json']!,
        'root-output': path.join(outDir, 'root-v2.json'),
        'mirrors-output': path.join(outDir, 'mirrors-v2.json'),
        'output-dir': outputDir,
        'target-path': [repo.alphaPath],
        'install-state': installStatePath,
        'repository-id': REPOSITORY_ID,
        'remote-state': true,
        'api-token': 'agk_remote',
        now: NOW,
      },
      { fetchFn, log: () => {} },
    );
    expect(result).toMatchObject({
      valid: true,
      reason: 'updated',
      install_state_file: installStatePath,
      install_state_targets: [repo.alphaPath],
      remote_state: {
        repository_id: REPOSITORY_ID,
        previous_revision: null,
        revision: 1,
        created: true,
      },
    });
    expect(result).not.toHaveProperty('state_file');
    expect(apiCalls).toEqual([
      { method: 'GET', auth: 'Bearer agk_remote' },
      { method: 'PUT', auth: 'Bearer agk_remote' },
    ]);
    expect(putBody).toMatchObject({ state: { root_version: 2 } });
    expect(putBody).not.toHaveProperty('expected_revision');
    expect(await readFile(path.join(outputDir, repo.alphaPath), 'utf8')).toBe(repo.alphaContent);
    expect(JSON.parse(await readFile(installStatePath, 'utf8'))).toMatchObject({
      targets: { [repo.alphaPath]: { sha256: repo.alphaSha } },
    });
  });

  it('checks, stages, applies, and inspects immutable TUF generations', async () => {
    const repo = createUpdateCliRepository();
    const files = await writeUpdateFiles({
      'root.json': repo.root1.text,
      'mirrors.json': repo.mirrors1.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-staged-flow-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'installed');
    const calls: string[] = [];
    const logs: string[] = [];
    const routes = updateRoutes(repo);
    const fetchFn = makeFetch(routes, calls);
    const commonArgs = {
      root: files['root.json']!,
      'root-sha256': repo.root1.document_sha256,
      mirrors: files['mirrors.json']!,
      'output-dir': outputDir,
      'target-path': [repo.alphaPath, repo.betaPath],
      now: NOW,
    };

    const parsed = parseArgs(['tuf', 'staged', 'stage', '--output-dir', outputDir]);
    expect(parsed).toMatchObject({ group: 'tuf', action: 'staged-stage' });

    const check = await runTufCommand(cliEnv, 'staged-check', commonArgs, {
      fetchFn,
      log: (line) => logs.push(line),
    });
    expect(check).toMatchObject({
      valid: true,
      reason: 'planned',
      previous_generation_id: null,
      root_version: 2,
      root_updated: true,
      target_paths: [repo.alphaPath, repo.betaPath],
      install_target_paths: [repo.alphaPath, repo.betaPath],
      versions: { root: 2, targets: 2, snapshot: 2, timestamp: 2, delegated: {} },
    });
    expect(check).not.toHaveProperty('state');
    expect(JSON.parse(logs.at(-1)!)).not.toHaveProperty('state');
    await expect(lstat(outputDir)).rejects.toThrow();

    const staged = await runTufCommand(cliEnv, 'staged-stage', commonArgs, {
      fetchFn,
      log: (line) => logs.push(line),
    });
    expect(staged).toMatchObject({
      valid: true,
      reason: 'staged',
      repository_id: REPOSITORY_ID,
      root_sha256: repo.root2.document_sha256,
      root_version: 2,
      previous_generation_id: null,
      previous_root_sha256: repo.root1.document_sha256,
      root_updated: true,
      target_paths: [repo.alphaPath, repo.betaPath],
      requested_target_paths: [repo.alphaPath, repo.betaPath],
      versions: { root: 2, targets: 2, snapshot: 2, timestamp: 2, delegated: {} },
    });
    const generationId = (staged as { generation_id: string }).generation_id;
    expect(generationId).toMatch(/^[0-9a-f]{64}$/);
    expect(
      (await lstat(path.join(outputDir, '.tuf-generations', 'pending', 'generation.json'))).isFile(),
    ).toBe(true);
    await expect(
      lstat(path.join(outputDir, '.tuf-generations', 'active.json')),
    ).rejects.toThrow();

    const callsBeforePending = calls.length;
    await expect(
      runTufCommand(cliEnv, 'staged-stage', commonArgs, {
        fetchFn,
        log: (line) => logs.push(line),
      }),
    ).rejects.toThrow(/TUF_STAGED_UPDATE_PENDING/);
    expect(calls.length).toBe(callsBeforePending);

    const pendingStatus = await runTufCommand(
      cliEnv,
      'staged-status',
      { 'output-dir': outputDir, now: NOW },
      { log: (line) => logs.push(line) },
    );
    expect(pendingStatus).toMatchObject({
      valid: true,
      reason: 'ready',
      has_active: false,
      pending_matches_active: false,
      recovery_needed: false,
      incomplete_staging: false,
      locked: false,
      pending: { generation_id: generationId, matches_active: false },
    });
    expect(pendingStatus).not.toHaveProperty('active');

    const applied = await runTufCommand(
      cliEnv,
      'staged-apply',
      { 'output-dir': outputDir, now: NOW },
      { log: (line) => logs.push(line) },
    );
    expect(applied).toMatchObject({
      valid: true,
      reason: 'applied',
      changed: true,
      generation_id: generationId,
      manifest_sha256: generationId,
      repository_id: REPOSITORY_ID,
      root_sha256: repo.root2.document_sha256,
      root_version: 2,
      previous_generation_id: null,
      previous_root_sha256: repo.root1.document_sha256,
      root_updated: true,
      target_paths: [repo.alphaPath, repo.betaPath],
    });
    expect(applied).not.toHaveProperty('recovered');
    const generationDir = path.join(outputDir, '.tuf-generations', generationId);
    expect(
      JSON.parse(await readFile(path.join(generationDir, 'generation.json'), 'utf8')),
    ).toMatchObject({ format: 'signet-tuf-generation-v1', root_version: 2 });
    expect(
      await readFile(path.join(generationDir, 'targets', repo.alphaPath), 'utf8'),
    ).toBe(repo.alphaContent);
    expect(
      JSON.parse(await readFile(path.join(generationDir, 'install-state.json'), 'utf8')),
    ).toMatchObject({
      targets: {
        [repo.alphaPath]: { sha256: repo.alphaSha },
        [repo.betaPath]: { sha256: repo.betaSha },
      },
    });
    await expect(
      lstat(path.join(outputDir, '.tuf-generations', 'pending')),
    ).rejects.toThrow();
    expect(
      JSON.parse(
        await readFile(path.join(outputDir, '.tuf-generations', 'active.json'), 'utf8'),
      ),
    ).toEqual({
      format: 'signet-tuf-active-generation-v1',
      generation_id: generationId,
      manifest_sha256: generationId,
    });

    const activeStatus = await runTufCommand(
      cliEnv,
      'staged-status',
      { 'output-dir': outputDir, now: NOW },
      { log: (line) => logs.push(line) },
    );
    expect(activeStatus).toMatchObject({
      valid: true,
      reason: 'ready',
      has_active: true,
      active: {
        generation_id: generationId,
        root_version: 2,
        target_paths: [repo.alphaPath, repo.betaPath],
      },
      recovery_needed: false,
    });
    expect(activeStatus).not.toHaveProperty('pending');
    await expect(
      runTufCommand(
        cliEnv,
        'staged-apply',
        { 'output-dir': outputDir, now: NOW },
        { log: (line) => logs.push(line) },
      ),
    ).rejects.toThrow(/TUF_STAGED_UPDATE_NONE/);

    const files2 = await writeUpdateFiles({
      'root.json': repo.root2.text,
      'mirrors.json': repo.mirrors2.text,
    });
    const stagedSecond = await runTufCommand(
      cliEnv,
      'staged-stage',
      {
        ...commonArgs,
        root: files2['root.json']!,
        'root-sha256': repo.root2.document_sha256,
        mirrors: files2['mirrors.json']!,
        'target-path': [repo.alphaPath],
      },
      { fetchFn, log: (line) => logs.push(line) },
    );
    expect(stagedSecond).toMatchObject({
      valid: true,
      reason: 'staged',
      previous_generation_id: generationId,
      previous_root_sha256: repo.root2.document_sha256,
      root_updated: false,
      target_paths: [repo.alphaPath, repo.betaPath],
      requested_target_paths: [repo.alphaPath],
    });
    const discarded = await runTufCommand(
      cliEnv,
      'staged-discard',
      { 'output-dir': outputDir },
      { log: (line) => logs.push(line) },
    );
    expect(discarded).toMatchObject({
      valid: true,
      reason: 'discarded',
      discarded: true,
      output_dir: outputDir,
    });
    await expect(
      runTufCommand(
        cliEnv,
        'staged-apply',
        { 'output-dir': outputDir, now: NOW },
        { log: (line) => logs.push(line) },
      ),
    ).rejects.toThrow(/TUF_STAGED_UPDATE_NONE/);
  });

  it('rejects forged staged target bindings on apply and preserves pending state', async () => {
    const repo = createUpdateCliRepository();
    const files = await writeUpdateFiles({
      'root.json': repo.root1.text,
      'mirrors.json': repo.mirrors1.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-staged-forge-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'installed');
    const gensDir = path.join(outputDir, '.tuf-generations');
    const pendingDir = path.join(gensDir, 'pending');
    const fetchFn = makeFetch(updateRoutes(repo), []);
    const logs: string[] = [];
    await runTufCommand(
      cliEnv,
      'staged-stage',
      {
        root: files['root.json']!,
        'root-sha256': repo.root1.document_sha256,
        mirrors: files['mirrors.json']!,
        'output-dir': outputDir,
        'target-path': [repo.alphaPath],
        now: NOW,
      },
      { fetchFn, log: (line) => logs.push(line) },
    );
    const forgedTarget = Buffer.from('forged-target-bytes', 'utf8');
    const forgedTargetSha = sha256Hex(forgedTarget);
    const installStatePath = path.join(pendingDir, 'install-state.json');
    const installState = parseTufInstallState(await readFile(installStatePath, 'utf8'));
    const forgedInstallBytes = Buffer.from(
      serializeTufInstallState({
        ...installState,
        targets: {
          ...installState.targets,
          [repo.alphaPath]: {
            ...installState.targets[repo.alphaPath]!,
            sha256: forgedTargetSha,
            length: forgedTarget.byteLength,
          },
        },
      }),
      'utf8',
    );
    const manifestPath = path.join(pendingDir, 'generation.json');
    const manifest = JSON.parse(await readFile(manifestPath, 'utf8')) as {
      install_state_sha256: string;
      targets: Array<Record<string, unknown>>;
      files: Array<Record<string, unknown>>;
    };
    manifest.install_state_sha256 = sha256Hex(forgedInstallBytes);
    const targetEntry = manifest.targets.find(
      (entry) => entry['target_path'] === repo.alphaPath,
    )!;
    targetEntry['sha256'] = forgedTargetSha;
    targetEntry['length'] = forgedTarget.byteLength;
    const installEntry = manifest.files.find(
      (entry) => entry['path'] === 'install-state.json',
    )!;
    installEntry['sha256'] = sha256Hex(forgedInstallBytes);
    installEntry['length'] = forgedInstallBytes.byteLength;
    const targetFileEntry = manifest.files.find(
      (entry) => entry['path'] === `targets/${repo.alphaPath}`,
    )!;
    targetFileEntry['sha256'] = forgedTargetSha;
    targetFileEntry['length'] = forgedTarget.byteLength;
    await writeFile(path.join(pendingDir, 'targets', repo.alphaPath), forgedTarget);
    await writeFile(installStatePath, forgedInstallBytes);
    await writeFile(manifestPath, canonicalJsonString(manifest), 'utf8');
    await expect(
      runTufCommand(
        cliEnv,
        'staged-apply',
        { 'output-dir': outputDir, now: NOW },
        { log: (line) => logs.push(line) },
      ),
    ).rejects.toThrow(/TUF_GENERATION_CORRUPT/);
    await expect(lstat(path.join(gensDir, 'active.json'))).rejects.toThrow();
    await expect(lstat(path.join(pendingDir, 'generation.json'))).resolves.toBeTruthy();
  });

  it('recovers staged locks, incomplete staging, apply journals, and remote custody failures', async () => {
    const repo = createUpdateCliRepository();
    const files = await writeUpdateFiles({
      'root.json': repo.root1.text,
      'mirrors.json': repo.mirrors1.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-staged-recovery-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'installed');
    const gensDir = path.join(outputDir, '.tuf-generations');
    const calls: string[] = [];
    const logs: string[] = [];
    const fetchFn = makeFetch(updateRoutes(repo), calls);
    const args = {
      root: files['root.json']!,
      'root-sha256': repo.root1.document_sha256,
      mirrors: files['mirrors.json']!,
      'output-dir': outputDir,
      'target-path': [repo.alphaPath],
      now: NOW,
    };

    await mkdir(gensDir, { recursive: true });
    const lockPath = path.join(gensDir, 'updater.lock');
    await writeFile(
      lockPath,
      canonicalJsonString({
        version: 1,
        pid: process.pid,
        hostname: os.hostname(),
        started_at: new Date().toISOString(),
        token: 'a'.repeat(32),
      }),
      'utf8',
    );
    await expect(
      runTufCommand(cliEnv, 'staged-stage', args, {
        fetchFn,
        log: (line) => logs.push(line),
      }),
    ).rejects.toThrow(/TUF_UPDATER_LOCKED/);
    expect(calls).toEqual([]);
    await rm(lockPath, { force: true });
    await rm(gensDir, { recursive: true, force: true });

    await mkdir(path.join(gensDir, '.stage-incomplete'), { recursive: true });
    await writeFile(path.join(gensDir, '.stage-incomplete', 'partial'), 'x');
    const recoveringStatus = await runTufCommand(
      cliEnv,
      'staged-status',
      { 'output-dir': outputDir, now: NOW },
      { log: (line) => logs.push(line) },
    );
    expect(recoveringStatus).toMatchObject({
      valid: true,
      reason: 'recovery_needed',
      incomplete_staging: true,
      recovery_needed: true,
    });
    await expect(
      runTufCommand(
        cliEnv,
        'staged-apply',
        { 'output-dir': outputDir, now: NOW },
        { log: (line) => logs.push(line) },
      ),
    ).rejects.toThrow(/TUF_STAGED_UPDATE_NONE/);
    await expect(lstat(path.join(gensDir, '.stage-incomplete'))).rejects.toThrow();

    const staged = await runTufCommand(cliEnv, 'staged-stage', args, {
      fetchFn,
      log: (line) => logs.push(line),
    });
    const generationId = (staged as { generation_id: string }).generation_id;
    const pendingDir = path.join(gensDir, 'pending');
    const generationDir = path.join(gensDir, generationId);
    const activePath = path.join(gensDir, 'active.json');
    const journalPath = path.join(gensDir, 'apply-transaction.json');
    await rename(pendingDir, generationDir);
    await writeFile(
      journalPath,
      canonicalJsonString({
        version: 1,
        kind: 'tuf_apply_transaction',
        status: 'prepared',
        generation_id: generationId,
        manifest_sha256: generationId,
        previous_active: null,
      }),
      'utf8',
    );
    const recoveredApply = await runTufCommand(
      cliEnv,
      'staged-apply',
      { 'output-dir': outputDir, now: NOW },
      { log: (line) => logs.push(line) },
    );
    expect(recoveredApply).toMatchObject({
      valid: true,
      reason: 'applied',
      changed: true,
      recovered: 'rolled_back',
      generation_id: generationId,
    });
    expect(JSON.parse(await readFile(activePath, 'utf8'))).toMatchObject({
      generation_id: generationId,
    });
    await expect(lstat(journalPath)).rejects.toThrow();

    await writeFile(
      journalPath,
      canonicalJsonString({
        version: 1,
        kind: 'tuf_apply_transaction',
        status: 'committed',
        generation_id: generationId,
        manifest_sha256: generationId,
        previous_active: null,
      }),
      'utf8',
    );
    const rolledForward = await runTufCommand(
      cliEnv,
      'staged-apply',
      { 'output-dir': outputDir, now: NOW },
      { log: (line) => logs.push(line) },
    );
    expect(rolledForward).toMatchObject({
      valid: true,
      reason: 'already_applied',
      changed: false,
      recovered: 'rolled_forward',
      generation_id: generationId,
    });
    await expect(lstat(journalPath)).rejects.toThrow();

    await expect(
      runTufCommand(cliEnv, 'staged-stage', args, {
        fetchFn,
        log: (line) => logs.push(line),
      }),
    ).rejects.toThrow(/TUF_CLIENT_STATE_INVALID/);

    const files2 = await writeUpdateFiles({
      'root.json': repo.root2.text,
      'mirrors.json': repo.mirrors2.text,
    });
    await runTufCommand(
      cliEnv,
      'staged-stage',
      {
        ...args,
        root: files2['root.json']!,
        'root-sha256': repo.root2.document_sha256,
        mirrors: files2['mirrors.json']!,
        'target-path': [repo.betaPath],
      },
      { fetchFn, log: (line) => logs.push(line) },
    );
    const remoteUrl = `https://api.example.test/v1/tuf-client-state/${REPOSITORY_ID}`;
    const apiCalls: Array<{ method: string; auth: string | null }> = [];
    const remoteFetch: typeof fetch = async (input, init) => {
      const url =
        input instanceof URL ? input.toString() : typeof input === 'string' ? input : input.url;
      const method = init?.method ?? 'GET';
      if (url === remoteUrl) {
        const headers = new Headers(init?.headers);
        apiCalls.push({ method, auth: headers.get('authorization') });
        if (method === 'GET') {
          return new Response(
            JSON.stringify({
              error: { code: 'TUF_CLIENT_STATE_NOT_FOUND', message: 'not found' },
            }),
            { status: 404, headers: { 'content-type': 'application/json' } },
          );
        }
        const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        const stateObject = body['state'] as Record<string, unknown>;
        const canonical = canonicalJsonString(stateObject);
        return new Response(
          JSON.stringify({
            repository_id: REPOSITORY_ID,
            revision: 1,
            state_sha256: sha256Hex(Buffer.from(canonical, 'utf8')),
            length: Buffer.byteLength(canonical, 'utf8'),
            state: stateObject,
            created_at: '2026-01-01T00:00:00.000Z',
            updated_at: '2026-01-01T00:00:00.000Z',
            created: true,
          }),
          { status: 201, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('missing', { status: 404 });
    };
    const remoteApply = await runTufCommand(
      cliEnv,
      'staged-apply',
      {
        'output-dir': outputDir,
        'repository-id': REPOSITORY_ID,
        'remote-state': true,
        'api-token': 'agk_remote',
        now: NOW,
      },
      { fetchFn: remoteFetch, log: (line) => logs.push(line) },
    );
    expect(remoteApply).toMatchObject({
      valid: true,
      reason: 'applied',
      changed: true,
      local_commit_complete: true,
      remote_state: {
        repository_id: REPOSITORY_ID,
        previous_revision: null,
        revision: 1,
        created: true,
      },
    });
    expect(apiCalls).toEqual([
      { method: 'GET', auth: 'Bearer agk_remote' },
      { method: 'PUT', auth: 'Bearer agk_remote' },
    ]);
  });

  it('prunes inactive immutable TUF generations with lineage retention and dry-run safety', async () => {
    const repo = createUpdateCliRepository();
    const files1 = await writeUpdateFiles({
      'root.json': repo.root1.text,
      'mirrors.json': repo.mirrors1.text,
    });
    const files2 = await writeUpdateFiles({
      'root.json': repo.root2.text,
      'mirrors.json': repo.mirrors2.text,
    });
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-staged-prune-'));
    tempDirs.push(outDir);
    const outputDir = path.join(outDir, 'installed');
    const fetchFn = makeFetch(updateRoutes(repo), []);
    const log = () => {};
    const stageAndApply = async (
      files: Record<string, string>,
      rootSha256: string,
      targetPaths: string[],
    ): Promise<string> => {
      const staged = await runTufCommand(
        cliEnv,
        'staged-stage',
        {
          root: files['root.json']!,
          'root-sha256': rootSha256,
          mirrors: files['mirrors.json']!,
          'output-dir': outputDir,
          'target-path': targetPaths,
          now: NOW,
        },
        { fetchFn, log },
      );
      expect(staged).toMatchObject({ valid: true, reason: 'staged' });
      const applied = await runTufCommand(
        cliEnv,
        'staged-apply',
        { 'output-dir': outputDir, now: NOW },
        { fetchFn, log },
      );
      expect(applied).toMatchObject({ valid: true, reason: 'applied' });
      return (applied as { generation_id: string }).generation_id;
    };

    const gen1 = await stageAndApply(
      files1,
      repo.root1.document_sha256,
      [repo.alphaPath, repo.betaPath],
    );
    const gen2 = await stageAndApply(files2, repo.root2.document_sha256, [repo.alphaPath]);
    const gen3 = await stageAndApply(files2, repo.root2.document_sha256, [repo.alphaPath]);
    expect(new Set([gen1, gen2, gen3]).size).toBe(3);

    expect(parseArgs(['tuf', 'staged', 'prune', '--output-dir', outputDir])).toMatchObject({
      group: 'tuf',
      action: 'staged-prune',
    });
    const generationsDir = path.join(outputDir, '.tuf-generations');
    const entriesBeforeDryRun = (await readdir(generationsDir)).sort();

    const dryRun = await runTufCommand(
      cliEnv,
      'staged-prune',
      { 'output-dir': outputDir, keep: '1', 'dry-run': true },
      { fetchFn, log },
    );
    expect(dryRun).toMatchObject({
      valid: true,
      reason: 'planned',
      changed: false,
      dry_run: true,
      keep: 1,
      active_generation_id: gen3,
      kept_generation_ids: [gen2, gen3].sort(),
      pruned_generation_ids: [gen1],
    });
    expect((await readdir(generationsDir)).sort()).toEqual(entriesBeforeDryRun);
    expect((await lstat(path.join(generationsDir, gen1))).isDirectory()).toBe(true);
    await expect(lstat(path.join(generationsDir, 'updater.lock'))).rejects.toThrow();

    const pruned = await runTufCommand(
      cliEnv,
      'staged-prune',
      { 'output-dir': outputDir, keep: '1' },
      { fetchFn, log },
    );
    expect(pruned).toMatchObject({
      valid: true,
      reason: 'pruned',
      changed: true,
      dry_run: false,
      keep: 1,
      active_generation_id: gen3,
      kept_generation_ids: [gen2, gen3].sort(),
      pruned_generation_ids: [gen1],
    });
    await expect(lstat(path.join(generationsDir, gen1))).rejects.toThrow();
    expect((await lstat(path.join(generationsDir, gen2))).isDirectory()).toBe(true);
    expect((await lstat(path.join(generationsDir, gen3))).isDirectory()).toBe(true);

    const noop = await runTufCommand(
      cliEnv,
      'staged-prune',
      { 'output-dir': outputDir, keep: '1' },
      { fetchFn, log },
    );
    expect(noop).toMatchObject({
      valid: true,
      reason: 'none',
      changed: false,
      pruned_generation_ids: [],
      kept_generation_ids: [gen2, gen3].sort(),
    });

    const keepZero = await runTufCommand(
      cliEnv,
      'staged-prune',
      { 'output-dir': outputDir, keep: '0' },
      { fetchFn, log },
    );
    expect(keepZero).toMatchObject({
      valid: true,
      reason: 'pruned',
      changed: true,
      keep: 0,
      active_generation_id: gen3,
      kept_generation_ids: [gen3],
      pruned_generation_ids: [gen2],
    });
    await expect(lstat(path.join(generationsDir, gen2))).rejects.toThrow();
    expect((await lstat(path.join(generationsDir, gen3))).isDirectory()).toBe(true);
    expect(
      JSON.parse(await readFile(path.join(generationsDir, 'active.json'), 'utf8')),
    ).toMatchObject({ generation_id: gen3 });

    const stagedPending = await runTufCommand(
      cliEnv,
      'staged-stage',
      {
        root: files2['root.json']!,
        'root-sha256': repo.root2.document_sha256,
        mirrors: files2['mirrors.json']!,
        'output-dir': outputDir,
        'target-path': [repo.alphaPath],
        now: NOW,
      },
      { fetchFn, log },
    );
    expect(stagedPending).toMatchObject({ valid: true, reason: 'staged' });
    const withPending = await runTufCommand(
      cliEnv,
      'staged-prune',
      { 'output-dir': outputDir, keep: '1' },
      { fetchFn, log },
    );
    expect(withPending).toMatchObject({
      valid: true,
      reason: 'none',
      changed: false,
      active_generation_id: gen3,
      kept_generation_ids: [gen3],
      pruned_generation_ids: [],
    });
    expect(
      (await lstat(path.join(generationsDir, 'pending', 'generation.json'))).isFile(),
    ).toBe(true);
    await runTufCommand(
      cliEnv,
      'staged-discard',
      { 'output-dir': outputDir },
      { fetchFn, log },
    );

    const status = await runTufCommand(
      cliEnv,
      'staged-status',
      { 'output-dir': outputDir, now: NOW },
      { fetchFn, log },
    );
    expect(status).toMatchObject({
      valid: true,
      reason: 'ready',
      has_active: true,
      active: { generation_id: gen3 },
    });
  });

  it('fails closed on inconsistent TUF generation stores and validates prune input', async () => {
    const outDir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-staged-prune-invalid-'));
    tempDirs.push(outDir);
    const log = () => {};
    const missingOutput = path.join(outDir, 'missing');
    const empty = await runTufCommand(
      cliEnv,
      'staged-prune',
      { 'output-dir': missingOutput },
      { log },
    );
    expect(empty).toMatchObject({
      valid: true,
      reason: 'none',
      changed: false,
      active_generation_id: null,
      kept_generation_ids: [],
      pruned_generation_ids: [],
    });
    await expect(lstat(missingOutput)).rejects.toThrow();

    const generationsDir = path.join(outDir, 'orphaned', '.tuf-generations');
    await mkdir(path.join(generationsDir, 'a'.repeat(64)), { recursive: true });
    await expect(
      runTufCommand(
        cliEnv,
        'staged-prune',
        { 'output-dir': path.join(outDir, 'orphaned'), 'dry-run': true },
        { log },
      ),
    ).rejects.toThrow(/TUF_GENERATION_CORRUPT/);

    const recoveryDir = path.join(outDir, 'recovery', '.tuf-generations');
    await mkdir(path.join(recoveryDir, '.stage-incomplete'), { recursive: true });
    await expect(
      runTufCommand(
        cliEnv,
        'staged-prune',
        { 'output-dir': path.join(outDir, 'recovery'), 'dry-run': true },
        { log },
      ),
    ).rejects.toThrow(/TUF_STAGED_UPDATE_RECOVERY_REQUIRED/);

    await expect(
      runTufCommand(
        cliEnv,
        'staged-prune',
        { 'output-dir': path.join(outDir, 'orphaned'), keep: '65' },
        { log },
      ),
    ).rejects.toThrow(/between 0 and 64/);
  });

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

type InteropCliFixtureDocument = { text: string; sha256: string; length: number };
type InteropCliFixtures = {
  repository_id: string;
  now: string;
  root_rotation: {
    root1: InteropCliFixtureDocument;
    root2: InteropCliFixtureDocument;
    mirrors1: InteropCliFixtureDocument;
    mirrors2: InteropCliFixtureDocument;
    targets1: InteropCliFixtureDocument;
    targets2: InteropCliFixtureDocument;
    delegated1: InteropCliFixtureDocument;
    delegated2: InteropCliFixtureDocument;
    snapshot1: InteropCliFixtureDocument;
    snapshot2: InteropCliFixtureDocument;
    timestamp1: InteropCliFixtureDocument;
    timestamp2: InteropCliFixtureDocument;
  };
  malformed: Record<string, InteropCliFixtureDocument>;
  expected: Record<string, Record<string, unknown>>;
};

describe('external python-tuf interoperability fixture corpus (CLI)', () => {
  async function writeFixtureFiles(
    fixtures: InteropCliFixtures,
  ): Promise<Record<string, string>> {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'signet-tuf-cli-interop-'));
    tempDirs.push(dir);
    const docs: Record<string, InteropCliFixtureDocument> = {
      root1: fixtures.root_rotation.root1,
      root2: fixtures.root_rotation.root2,
      mirrors1: fixtures.root_rotation.mirrors1,
      mirrors2: fixtures.root_rotation.mirrors2,
      targets1: fixtures.root_rotation.targets1,
      targets2: fixtures.root_rotation.targets2,
      delegated1: fixtures.root_rotation.delegated1,
      delegated2: fixtures.root_rotation.delegated2,
      snapshot1: fixtures.root_rotation.snapshot1,
      snapshot2: fixtures.root_rotation.snapshot2,
      timestamp1: fixtures.root_rotation.timestamp1,
      timestamp2: fixtures.root_rotation.timestamp2,
      ...fixtures.malformed,
    };
    const paths: Record<string, string> = {};
    for (const [name, document] of Object.entries(docs)) {
      const filePath = path.join(dir, `${name}.json`);
      await writeFile(filePath, document.text, 'utf8');
      paths[name] = filePath;
    }
    return paths;
  }

  it('verifies the fixture corpus and rejects malformed, expired, and rollback vectors offline', async () => {
    const fixtures = JSON.parse(
      readFileSync(
        new URL('../../../security/tuf-interop-vectors/fixtures.json', import.meta.url),
        'utf8',
      ),
    ) as InteropCliFixtures;
    const files = await writeFixtureFiles(fixtures);
    const repo = fixtures.root_rotation;
    const now = fixtures.now;
    const expected = fixtures.expected;
    const logs: string[] = [];

    await expect(
      runVerifyTufRootCommand(
        { root: files['root1']!, sha256: repo.root1.sha256, now },
        { log: (line) => logs.push(line) },
      ),
    ).resolves.toMatchObject(expected['root1']!);
    await expect(
      runVerifyTufRootCommand(
        {
          root: files['root2']!,
          sha256: repo.root2.sha256,
          'previous-root': files['root1']!,
          now,
        },
        { log: (line) => logs.push(line) },
      ),
    ).resolves.toMatchObject(expected['root_rotation']!);
    await expect(
      runVerifyTufMirrorsCommand(
        {
          root: files['root1']!,
          'root-sha256': repo.root1.sha256,
          mirrors: files['mirrors1']!,
          now,
        },
        { log: (line) => logs.push(line) },
      ),
    ).resolves.toMatchObject(expected['mirrors1']!);
    await expect(
      runVerifyTufMirrorsCommand(
        {
          root: files['root2']!,
          'root-sha256': repo.root2.sha256,
          mirrors: files['mirrors2']!,
          now,
        },
        { log: (line) => logs.push(line) },
      ),
    ).resolves.toMatchObject(expected['mirrors2']!);
    await expect(
      runVerifyTufSnapshotCommand(
        {
          root: files['root1']!,
          'root-sha256': repo.root1.sha256,
          snapshot: files['snapshot1']!,
          targets: files['targets1']!,
          'delegated-role': `skill-targets=${files['delegated1']!}`,
          now,
        },
        { log: (line) => logs.push(line) },
      ),
    ).resolves.toMatchObject(expected['snapshot1']!);
    await expect(
      runVerifyTufSnapshotCommand(
        {
          root: files['root2']!,
          'root-sha256': repo.root2.sha256,
          snapshot: files['snapshot2']!,
          targets: files['targets2']!,
          'delegated-role': `skill-targets=${files['delegated2']!}`,
          now,
        },
        { log: (line) => logs.push(line) },
      ),
    ).resolves.toMatchObject(expected['snapshot2']!);
    await expect(
      runVerifyTufTimestampCommand(
        {
          root: files['root1']!,
          'root-sha256': repo.root1.sha256,
          timestamp: files['timestamp1']!,
          snapshot: files['snapshot1']!,
          now,
        },
        { log: (line) => logs.push(line) },
      ),
    ).resolves.toMatchObject(expected['timestamp1']!);
    await expect(
      runVerifyTufTimestampCommand(
        {
          root: files['root2']!,
          'root-sha256': repo.root2.sha256,
          timestamp: files['timestamp2']!,
          snapshot: files['snapshot2']!,
          now,
        },
        { log: (line) => logs.push(line) },
      ),
    ).resolves.toMatchObject(expected['timestamp2']!);
    await expect(
      runVerifyTufTargetsCommand(
        {
          root: files['root1']!,
          'root-sha256': repo.root1.sha256,
          targets: files['targets1']!,
          snapshot: files['snapshot1']!,
          timestamp: files['timestamp1']!,
          'delegated-role': `skill-targets=${files['delegated1']!}`,
          now,
        },
        { log: (line) => logs.push(line) },
      ),
    ).resolves.toMatchObject(expected['targets1']!);
    await expect(
      runVerifyTufTargetsCommand(
        {
          root: files['root2']!,
          'root-sha256': repo.root2.sha256,
          targets: files['targets2']!,
          snapshot: files['snapshot2']!,
          timestamp: files['timestamp2']!,
          'delegated-role': `skill-targets=${files['delegated2']!}`,
          'previous-targets': files['targets1']!,
          'previous-snapshot': files['snapshot1']!,
          'previous-timestamp': files['timestamp1']!,
          'previous-delegated-role': `skill-targets=${files['delegated1']!}`,
          now,
        },
        { log: (line) => logs.push(line) },
      ),
    ).resolves.toMatchObject(expected['targets2']!);

    await expect(
      runVerifyTufRootCommand(
        {
          root: files['root1']!,
          sha256: repo.root1.sha256,
          'previous-root': files['root1']!,
          now,
        },
        { log: (line) => logs.push(line) },
      ),
    ).rejects.toThrow(/TUF_VERSION_ROLLBACK/);
    await expect(
      runVerifyTufTargetsCommand(
        {
          root: files['root1']!,
          'root-sha256': repo.root1.sha256,
          targets: files['targets_invalid_json']!,
          now,
        },
        { log: (line) => logs.push(line) },
      ),
    ).rejects.toThrow(/TUF_DOCUMENT_JSON_INVALID/);
    await expect(
      runVerifyTufTimestampCommand(
        {
          root: files['root2']!,
          'root-sha256': repo.root2.sha256,
          timestamp: files['expired_timestamp']!,
          snapshot: files['snapshot2']!,
          now,
        },
        { log: (line) => logs.push(line) },
      ),
    ).rejects.toThrow(/TUF_METADATA_EXPIRED/);
    await expect(
      runVerifyTufTimestampCommand(
        {
          root: files['root2']!,
          'root-sha256': repo.root2.sha256,
          timestamp: files['tampered_timestamp']!,
          snapshot: files['snapshot2']!,
          now,
        },
        { log: (line) => logs.push(line) },
      ),
    ).rejects.toThrow(/TUF_THRESHOLD_NOT_MET/);
  });
});

describe('external standard updater PEM-key fixture (CLI verifier)', () => {
  const fixture = JSON.parse(
    readFileSync(
      new URL('../../../security/tuf-interop-vectors/external-updater-pem-fixtures.json', import.meta.url),
      'utf8',
    ),
  ) as {
    now: string;
    releases: Record<string, {
      root: { text: string; sha256: string };
      targets: { text: string };
      snapshot: { text: string };
      timestamp: { text: string };
      delegated: Record<string, { text: string }>;
    }>;
  };

  it('verifies P-384 and RSA-PSS metadata with standard canonical JSON', () => {
    for (const version of ['1', '2'] as const) {
      const release = fixture.releases[version]!;
      expect(
        verifyTufRootMetadata({
          root: Buffer.from(release.root.text, 'utf8'),
          expected_sha256: release.root.sha256,
          now: fixture.now,
          require_pqc: false,
        }).valid,
      ).toBe(true);
      expect(
        verifyTufTargetsMetadata({
          root: Buffer.from(release.root.text, 'utf8'),
          targets: Buffer.from(release.targets.text, 'utf8'),
          snapshot: Buffer.from(release.snapshot.text, 'utf8'),
          timestamp: Buffer.from(release.timestamp.text, 'utf8'),
          delegated_roles: {
            'skill-targets': Buffer.from(release.delegated['skill-targets']!.text, 'utf8'),
          },
          expected_root_sha256: release.root.sha256,
          now: fixture.now,
          require_pqc: false,
        }).valid,
      ).toBe(true);
    }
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
          root: Buffer.from(mutated, 'utf8'),
          now: fixture.now,
          require_pqc: false,
        }).valid,
      ).toBe(false);
    }
  });
});

describe('external standard updater TAP21 ML-DSA fixture (CLI verifier)', () => {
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
          root: Buffer.from(release.root.text, 'utf8'),
          expected_sha256: release.root.sha256,
          now: fixture.now,
          require_pqc: true,
        }).valid,
      ).toBe(true);
      expect(
        verifyTufTargetsMetadata({
          root: Buffer.from(release.root.text, 'utf8'),
          targets: Buffer.from(release.targets.text, 'utf8'),
          snapshot: Buffer.from(release.snapshot.text, 'utf8'),
          timestamp: Buffer.from(release.timestamp.text, 'utf8'),
          delegated_roles: {
            'skill-targets': Buffer.from(release.delegated['skill-targets']!.text, 'utf8'),
          },
          expected_root_sha256: release.root.sha256,
          now: fixture.now,
          require_pqc: true,
        }).valid,
      ).toBe(true);
    }
    const root1 = fixture.releases['1']!.root;
    const root2 = fixture.releases['2']!.root;
    expect(
      verifyTufRootMetadata({
        root: Buffer.from(root2.text, 'utf8'),
        previous_root: Buffer.from(root1.text, 'utf8'),
        expected_sha256: root2.sha256,
        now: fixture.now,
        require_pqc: true,
      }).valid,
    ).toBe(true);
    for (const scheme of ['constructor', 'toString', '__proto__']) {
      const parsed = JSON.parse(root1.text) as {
        signed: { keys: Record<string, { scheme: string }> };
      };
      const key = Object.values(parsed.signed.keys)[0]!;
      key.scheme = scheme;
      const result = verifyTufRootMetadata({
        root: Buffer.from(JSON.stringify(parsed), 'utf8'),
        now: fixture.now,
        require_pqc: true,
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
