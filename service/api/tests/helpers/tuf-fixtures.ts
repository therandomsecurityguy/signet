import {
  constants as cryptoConstants,
  createHash,
  generateKeyPairSync,
  sign,
  type KeyObject,
} from 'node:crypto';

import type {
  TufDelegations,
  TufEnvelope,
  TufMirrorEntry,
  TufMirrorsSigned,
  TufKey,
  TufMetaFileEntry,
  TufRootSigned,
  TufSnapshotSigned,
  TufTarget,
  TufTargetsSigned,
  TufTimestampSigned,
} from '../../../registry/application/ports/tuf-metadata.js';
import { canonicalJsonString } from '../../../registry/application/services/canonical-json.js';
import {
  computeStandardTufKeyId,
  computeTufKeyId,
  standardCanonicalJsonString,
} from '../../../registry/application/services/tuf-metadata-verifier.js';

export const TUF_PROFILE = 'signet-root-targets-v1' as const;
export const TUF_SPEC_VERSION = '1.0.37' as const;
export const TUF_REPOSITORY_ID = 'signet-integration';
export const TUF_ROOT_EXPIRES = '2099-01-02T03:04:05Z';
export const TUF_TARGET_EXPIRES = '2099-01-01T00:00:00Z';
export const TUF_SNAPSHOT_EXPIRES = '2098-06-01T00:00:00Z';
export const TUF_TIMESTAMP_EXPIRES = '2098-01-01T00:00:00Z';
export const TUF_MIRRORS_EXPIRES = '2098-02-01T00:00:00Z';

export type TufTestKey = {
  key: TufKey;
  keyid: string;
  privateKey: KeyObject;
};

export type TufTestDocument<S> = {
  envelope: TufEnvelope<S>;
  signed: S;
  text: string;
  document_sha256: string;
};

export type TufTestKeyAlgorithm =
  | 'ed25519'
  | 'ed448'
  | 'ecdsa'
  | 'ecdsa-p384'
  | 'rsa'
  | 'ml-dsa-44'
  | 'ml-dsa-65'
  | 'ml-dsa-87'
  | 'ml-dsa-44/1'
  | 'ml-dsa-65/1'
  | 'ml-dsa-87/1';

type TufTestCanonicalization = 'jcs' | 'securesystemslib';

function makeTufTestKey(
  key: TufKey,
  privateKey: KeyObject,
  options?: { standardKeyId?: boolean },
): TufTestKey {
  return {
    key,
    keyid: options?.standardKeyId ? computeStandardTufKeyId(key) : computeTufKeyId(key),
    privateKey,
  };
}

export function createTufKey(
  algorithm: TufTestKeyAlgorithm = 'ed25519',
  options?: { standardKeyId?: boolean },
): TufTestKey {
  if (
    algorithm === 'ml-dsa-44/1' ||
    algorithm === 'ml-dsa-65/1' ||
    algorithm === 'ml-dsa-87/1'
  ) {
    const baseType = algorithm.slice(0, -2) as 'ml-dsa-44' | 'ml-dsa-65' | 'ml-dsa-87';
    const { privateKey, publicKey } = generateKeyPairSync(baseType);
    const key: TufKey = {
      keytype: 'ml-dsa',
      scheme: algorithm,
      keyval: { public: publicKey.export({ format: 'pem', type: 'spki' }).toString() },
    };
    return makeTufTestKey(key, privateKey, { standardKeyId: true, ...options });
  }
  if (
    algorithm === 'ml-dsa-44' ||
    algorithm === 'ml-dsa-65' ||
    algorithm === 'ml-dsa-87'
  ) {
    const { privateKey, publicKey } = generateKeyPairSync(algorithm);
    const key: TufKey = {
      keytype: algorithm,
      scheme: algorithm,
      keyval: { public: publicKey.export({ format: 'pem', type: 'spki' }).toString() },
    };
    return makeTufTestKey(key, privateKey, options);
  }
  if (algorithm === 'ed448') {
    const { privateKey, publicKey } = generateKeyPairSync('ed448');
    const publicDer = Buffer.from(publicKey.export({ format: 'der', type: 'spki' }));
    const key: TufKey = {
      keytype: 'ed448',
      scheme: 'ed448',
      keyval: { public: publicDer.subarray(publicDer.length - 57).toString('hex') },
    };
    return makeTufTestKey(key, privateKey, options);
  }
  if (algorithm === 'rsa') {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const key: TufKey = {
      keytype: 'rsa',
      scheme: 'rsassa-pss-sha256',
      keyval: { public: publicKey.export({ format: 'pem', type: 'spki' }).toString() },
    };
    return makeTufTestKey(key, privateKey, options);
  }
  if (algorithm === 'ecdsa' || algorithm === 'ecdsa-p384') {
    const p384 = algorithm === 'ecdsa-p384';
    const { privateKey, publicKey } = generateKeyPairSync('ec', {
      namedCurve: p384 ? 'P-384' : 'P-256',
    });
    const key: TufKey = {
      keytype: 'ecdsa',
      scheme: p384 ? 'ecdsa-sha2-nistp384' : 'ecdsa-sha2-nistp256',
      keyval: { public: publicKey.export({ format: 'pem', type: 'spki' }).toString() },
    };
    return makeTufTestKey(key, privateKey, options);
  }
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const publicDer = Buffer.from(publicKey.export({ format: 'der', type: 'spki' }));
  const key: TufKey = {
    keytype: 'ed25519',
    scheme: 'ed25519',
    keyval: { public: publicDer.subarray(publicDer.length - 32).toString('hex') },
  };
  return makeTufTestKey(key, privateKey, options);
}

export function sha256Text(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

function serializeTufMetadata<S>(envelope: TufEnvelope<S>): TufTestDocument<S> {
  // Deliberately not canonical JSON: bootstrap pins and raw reads must preserve
  // the transport bytes, while signatures authenticate JCS of `signed` only.
  const text = JSON.stringify(envelope, null, 2);
  return { envelope, signed: envelope.signed, text, document_sha256: sha256Text(text) };
}

function tufSignature(
  key: TufTestKey,
  signed: unknown,
  canonicalization: TufTestCanonicalization = 'jcs',
) {
  const signedBytes = Buffer.from(
    canonicalization === 'securesystemslib'
      ? standardCanonicalJsonString(signed)
      : canonicalJsonString(signed),
    'utf8',
  );
  const bytes =
    key.key.keytype === 'ml-dsa'
      ? Buffer.concat([
          Buffer.from('tuf', 'ascii'),
          Buffer.from([1]),
          createHash('sha512').update(signedBytes).digest(),
        ])
      : signedBytes;
  let signature: Buffer;
  if (
    key.key.keytype === 'ed25519' ||
    key.key.keytype === 'ed448' ||
    key.key.keytype === 'ml-dsa' ||
    key.key.keytype === 'ml-dsa-44' ||
    key.key.keytype === 'ml-dsa-65' ||
    key.key.keytype === 'ml-dsa-87'
  ) {
    signature = sign(null, bytes, key.privateKey);
  } else if (key.key.keytype === 'rsa') {
    signature = sign(
      'sha256',
      bytes,
      {
        key: key.privateKey,
        padding: cryptoConstants.RSA_PKCS1_PSS_PADDING,
        saltLength: cryptoConstants.RSA_PSS_SALTLEN_DIGEST,
      },
    );
  } else if (key.key.keytype === 'ecdsa') {
    signature = sign(
      key.key.scheme === 'ecdsa-sha2-nistp384' ? 'sha384' : 'sha256',
      bytes,
      key.privateKey,
    );
  } else {
    throw new Error(`Unsupported TUF fixture key type: ${String(key.key.keytype)}`);
  }
  return { keyid: key.keyid, sig: signature.toString('hex') };
}

export function createRootDocument(input: {
  repository_id?: string;
  version?: number;
  expires?: string;
  root_keys: TufTestKey[];
  root_threshold?: number;
  targets_keys?: TufTestKey[];
  targets_threshold?: number;
  snapshot_keys?: TufTestKey[];
  snapshot_threshold?: number;
  timestamp_keys?: TufTestKey[];
  timestamp_threshold?: number;
  mirrors_keys?: TufTestKey[];
  mirrors_threshold?: number;
  mirrors_role_encoding?: 'legacy' | 'signet_extension';
  consistent_snapshot?: boolean;
  signers?: TufTestKey[];
  canonicalization?: TufTestCanonicalization;
}): TufTestDocument<TufRootSigned> {
  const repositoryId = input.repository_id ?? TUF_REPOSITORY_ID;
  const rootKeys = input.root_keys;
  const targetsKeys = input.targets_keys ?? [createTufKey()];
  if (Boolean(input.snapshot_keys) !== Boolean(input.timestamp_keys)) {
    throw new Error('TUF fixture root must provide both snapshot_keys and timestamp_keys or neither.');
  }
  const snapshotKeys = input.snapshot_keys;
  const timestampKeys = input.timestamp_keys;
  const mirrorsKeys = input.mirrors_keys;
  const allKeys = [
    ...rootKeys,
    ...targetsKeys,
    ...(snapshotKeys ?? []),
    ...(timestampKeys ?? []),
    ...(mirrorsKeys ?? []),
  ];
  const signed: TufRootSigned = {
    _type: 'root',
    spec_version: TUF_SPEC_VERSION,
    ...(input.consistent_snapshot !== undefined ? { consistent_snapshot: input.consistent_snapshot } : {}),
    version: input.version ?? 1,
    expires: input.expires ?? TUF_ROOT_EXPIRES,
    keys: Object.fromEntries(allKeys.map((entry) => [entry.keyid, entry.key])),
    roles: {
      root: {
        keyids: rootKeys.map((entry) => entry.keyid),
        threshold: input.root_threshold ?? 1,
      },
      targets: {
        keyids: targetsKeys.map((entry) => entry.keyid),
        threshold: input.targets_threshold ?? 1,
      },
      ...(snapshotKeys
        ? {
            snapshot: {
              keyids: snapshotKeys.map((entry) => entry.keyid),
              threshold: input.snapshot_threshold ?? 1,
            },
          }
        : {}),
      ...(timestampKeys
        ? {
            timestamp: {
              keyids: timestampKeys.map((entry) => entry.keyid),
              threshold: input.timestamp_threshold ?? 1,
            },
          }
        : {}),
      ...(mirrorsKeys && input.mirrors_role_encoding !== 'signet_extension'
        ? {
            mirrors: {
              keyids: mirrorsKeys.map((entry) => entry.keyid),
              threshold: input.mirrors_threshold ?? 1,
            },
          }
        : {}),
    },
    signet: {
      profile: TUF_PROFILE,
      repository_id: repositoryId,
      ...(mirrorsKeys && input.mirrors_role_encoding === 'signet_extension'
        ? {
            mirrors_role: {
              keyids: mirrorsKeys.map((entry) => entry.keyid),
              threshold: input.mirrors_threshold ?? 1,
            },
          }
        : {}),
    },
  };
  return serializeTufMetadata({
    signed,
    signatures: (input.signers ?? rootKeys).map((entry) =>
      tufSignature(entry, signed, input.canonicalization),
    ),
  });
}

export function createTargetsDocument(input: {
  root: TufTestDocument<TufRootSigned>;
  version?: number;
  expires?: string;
  targets?: Record<string, TufTarget>;
  targets_keys: TufTestKey[];
  targets_threshold?: number;
  signers?: TufTestKey[];
  root_binding?: { root_version: number; root_sha256: string };
  delegations?: TufDelegations;
  role_name?: string;
  canonicalization?: TufTestCanonicalization;
}): TufTestDocument<TufTargetsSigned> {
  const signed: TufTargetsSigned = {
    _type: 'targets',
    spec_version: TUF_SPEC_VERSION,
    version: input.version ?? 1,
    expires: input.expires ?? TUF_TARGET_EXPIRES,
    targets: input.targets ?? {},
    ...(input.delegations !== undefined ? { delegations: input.delegations } : {}),
    signet: {
      profile: TUF_PROFILE,
      repository_id: input.root.signed.signet.repository_id,
      root_version: input.root_binding?.root_version ?? input.root.signed.version,
      // A targets document is bound to the exact root envelope bytes, not to
      // the JCS digest of the root's signed section.
      root_sha256: input.root_binding?.root_sha256 ?? input.root.document_sha256,
      ...(input.role_name !== undefined ? { role_name: input.role_name } : {}),
    },
  };
  return serializeTufMetadata({
    signed,
    signatures: (input.signers ?? input.targets_keys).map((entry) =>
      tufSignature(entry, signed, input.canonicalization),
    ),
  });
}

export function createSnapshotDocument(input: {
  root: TufTestDocument<TufRootSigned>;
  targets: TufTestDocument<TufTargetsSigned>;
  version?: number;
  expires?: string;
  snapshot_keys: TufTestKey[];
  signers?: TufTestKey[];
  root_binding?: { root_version: number; root_sha256: string };
  targets_meta?: { version?: number; length?: number; sha256?: string };
  delegated?: Record<string, TufTestDocument<TufTargetsSigned>>;
  omit_delegated_meta?: boolean;
  extra_meta?: Record<string, TufMetaFileEntry>;
  canonicalization?: TufTestCanonicalization;
}): TufTestDocument<TufSnapshotSigned> {
  const meta: Record<string, TufMetaFileEntry> = {
    'targets.json': {
      version: input.targets_meta?.version ?? input.targets.signed.version,
      length: input.targets_meta?.length ?? Buffer.byteLength(input.targets.text, 'utf8'),
      hashes: {
        sha256: input.targets_meta?.sha256 ?? input.targets.document_sha256,
      },
    },
    ...(input.omit_delegated_meta
      ? {}
      : Object.fromEntries(
          Object.entries(input.delegated ?? {}).map(([name, document]) => [
            `${name}.json`,
            {
              version: document.signed.version,
              length: Buffer.byteLength(document.text, 'utf8'),
              hashes: { sha256: document.document_sha256 },
            },
          ]),
        )),
    ...(input.extra_meta ?? {}),
  };
  const signed: TufSnapshotSigned = {
    _type: 'snapshot',
    spec_version: TUF_SPEC_VERSION,
    version: input.version ?? 1,
    expires: input.expires ?? TUF_SNAPSHOT_EXPIRES,
    meta: meta as TufSnapshotSigned['meta'],
    signet: {
      profile: TUF_PROFILE,
      repository_id: input.root.signed.signet.repository_id,
      root_version: input.root_binding?.root_version ?? input.root.signed.version,
      root_sha256: input.root_binding?.root_sha256 ?? input.root.document_sha256,
    },
  };
  return serializeTufMetadata({
    signed,
    signatures: (input.signers ?? input.snapshot_keys).map((entry) =>
      tufSignature(entry, signed, input.canonicalization),
    ),
  });
}

export function createTimestampDocument(input: {
  root: TufTestDocument<TufRootSigned>;
  snapshot: TufTestDocument<TufSnapshotSigned>;
  version?: number;
  expires?: string;
  timestamp_keys: TufTestKey[];
  signers?: TufTestKey[];
  root_binding?: { root_version: number; root_sha256: string };
  snapshot_meta?: { version?: number; length?: number; sha256?: string };
  canonicalization?: TufTestCanonicalization;
}): TufTestDocument<TufTimestampSigned> {
  const signed: TufTimestampSigned = {
    _type: 'timestamp',
    spec_version: TUF_SPEC_VERSION,
    version: input.version ?? 1,
    expires: input.expires ?? TUF_TIMESTAMP_EXPIRES,
    meta: {
      'snapshot.json': {
        version: input.snapshot_meta?.version ?? input.snapshot.signed.version,
        length: input.snapshot_meta?.length ?? Buffer.byteLength(input.snapshot.text, 'utf8'),
        hashes: {
          sha256: input.snapshot_meta?.sha256 ?? input.snapshot.document_sha256,
        },
      },
    },
    signet: {
      profile: TUF_PROFILE,
      repository_id: input.root.signed.signet.repository_id,
      root_version: input.root_binding?.root_version ?? input.root.signed.version,
      root_sha256: input.root_binding?.root_sha256 ?? input.root.document_sha256,
    },
  };
  return serializeTufMetadata({
    signed,
    signatures: (input.signers ?? input.timestamp_keys).map((entry) =>
      tufSignature(entry, signed, input.canonicalization),
    ),
  });
}

export function createMirrorEntry(overrides: Partial<TufMirrorEntry> = {}): TufMirrorEntry {
  return {
    urlbase: 'https://mirror.example.test/signet',
    metapath: 'metadata/',
    targetspath: 'targets/',
    metacontent: ['*.json'],
    targetscontent: ['*'],
    ...overrides,
  };
}

export function createMirrorsDocument(input: {
  root: TufTestDocument<TufRootSigned>;
  mirrors_keys: TufTestKey[];
  version?: number;
  expires?: string;
  mirrors?: TufMirrorEntry[];
  signers?: TufTestKey[];
  root_binding?: { root_version: number; root_sha256: string };
  canonicalization?: TufTestCanonicalization;
}): TufTestDocument<TufMirrorsSigned> {
  const signed: TufMirrorsSigned = {
    _type: 'mirrors',
    spec_version: TUF_SPEC_VERSION,
    version: input.version ?? 1,
    expires: input.expires ?? TUF_MIRRORS_EXPIRES,
    mirrors: input.mirrors ?? [createMirrorEntry()],
    signet: {
      profile: TUF_PROFILE,
      repository_id: input.root.signed.signet.repository_id,
      root_version: input.root_binding?.root_version ?? input.root.signed.version,
      root_sha256: input.root_binding?.root_sha256 ?? input.root.document_sha256,
    },
  };
  return serializeTufMetadata({
    signed,
    signatures: (input.signers ?? input.mirrors_keys).map((entry) =>
      tufSignature(entry, signed, input.canonicalization),
    ),
  });
}

export function createPublicationTarget(input: {
  repository_id: string;
  publication_urn: string;
  publication_version: number;
  envelope_sha256: string;
  envelope_length: number;
  artifact_sha256: string[];
}): TufTarget {
  const entityType = input.publication_urn.startsWith('urn:sg:skill-version:')
    ? 'SKILL_VERSION'
    : 'AGENT_VERSION';
  return {
    length: input.envelope_length,
    hashes: { sha256: input.envelope_sha256 },
    custom: {
      signet: {
        profile: TUF_PROFILE,
        repository_id: input.repository_id,
        publication_urn: input.publication_urn,
        entity_type: entityType,
        publication_version: input.publication_version,
        publication_envelope_sha256: input.envelope_sha256,
        artifact_sha256: [...new Set(input.artifact_sha256)].sort(),
      },
    },
  };
}

export function createTufRepository(repository_id = TUF_REPOSITORY_ID) {
  const rootKey = createTufKey();
  const targetsKey = createTufKey();
  const root = createRootDocument({ repository_id, root_keys: [rootKey], targets_keys: [targetsKey] });
  const targets = createTargetsDocument({ root, targets_keys: [targetsKey] });
  return { rootKey, targetsKey, root, targets };
}

export function createTufRepositoryWithSnapshotRoles(
  repository_id = TUF_REPOSITORY_ID,
  options: { consistent_snapshot?: boolean } = {},
) {
  const rootKey = createTufKey();
  const targetsKey = createTufKey();
  const snapshotKey = createTufKey();
  const timestampKey = createTufKey();
  const root = createRootDocument({
    repository_id,
    root_keys: [rootKey],
    targets_keys: [targetsKey],
    snapshot_keys: [snapshotKey],
    timestamp_keys: [timestampKey],
    ...(options.consistent_snapshot !== undefined ? { consistent_snapshot: options.consistent_snapshot } : {}),
  });
  const targets = createTargetsDocument({ root, targets_keys: [targetsKey] });
  const snapshot = createSnapshotDocument({ root, targets, snapshot_keys: [snapshotKey] });
  const timestamp = createTimestampDocument({ root, snapshot, timestamp_keys: [timestampKey] });
  return { rootKey, targetsKey, snapshotKey, timestampKey, root, targets, snapshot, timestamp };
}

export function createTufRepositoryWithMirrorsRoles(
  repository_id = TUF_REPOSITORY_ID,
  options: {
    consistent_snapshot?: boolean;
    mirrors_role_encoding?: 'legacy' | 'signet_extension';
  } = {},
) {
  const rootKey = createTufKey();
  const targetsKey = createTufKey();
  const mirrorsKey = createTufKey();
  const root = createRootDocument({
    repository_id,
    root_keys: [rootKey],
    targets_keys: [targetsKey],
    mirrors_keys: [mirrorsKey],
    ...(options.consistent_snapshot !== undefined ? { consistent_snapshot: options.consistent_snapshot } : {}),
    ...(options.mirrors_role_encoding !== undefined
      ? { mirrors_role_encoding: options.mirrors_role_encoding }
      : {}),
  });
  const targets = createTargetsDocument({ root, targets_keys: [targetsKey] });
  const mirrors = createMirrorsDocument({ root, mirrors_keys: [mirrorsKey] });
  return { rootKey, targetsKey, mirrorsKey, root, targets, mirrors };
}
