import { createHash, generateKeyPairSync, sign, type KeyObject } from 'node:crypto';

import type {
  TufEnvelope,
  TufKey,
  TufRootSigned,
  TufTarget,
  TufTargetsSigned,
} from '../../../registry/application/ports/tuf-metadata.js';
import { canonicalJsonString } from '../../../registry/application/services/canonical-json.js';
import { computeTufKeyId } from '../../../registry/application/services/tuf-metadata-verifier.js';

export const TUF_PROFILE = 'signet-root-targets-v1' as const;
export const TUF_SPEC_VERSION = '1.0.37' as const;
export const TUF_REPOSITORY_ID = 'signet-integration';
export const TUF_ROOT_EXPIRES = '2099-01-02T03:04:05Z';
export const TUF_TARGET_EXPIRES = '2099-01-01T00:00:00Z';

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

export function createTufKey(): TufTestKey {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const publicDer = Buffer.from(publicKey.export({ format: 'der', type: 'spki' }));
  const key: TufKey = {
    keytype: 'ed25519',
    scheme: 'ed25519',
    keyval: { public: publicDer.subarray(publicDer.length - 32).toString('hex') },
  };
  return { key, keyid: computeTufKeyId(key), privateKey };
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

function tufSignature(key: TufTestKey, signed: unknown) {
  return {
    keyid: key.keyid,
    sig: sign(null, Buffer.from(canonicalJsonString(signed), 'utf8'), key.privateKey).toString('hex'),
  };
}

export function createRootDocument(input: {
  repository_id?: string;
  version?: number;
  expires?: string;
  root_keys: TufTestKey[];
  root_threshold?: number;
  targets_keys?: TufTestKey[];
  targets_threshold?: number;
  signers?: TufTestKey[];
}): TufTestDocument<TufRootSigned> {
  const repositoryId = input.repository_id ?? TUF_REPOSITORY_ID;
  const rootKeys = input.root_keys;
  const targetsKeys = input.targets_keys ?? [createTufKey()];
  const signed: TufRootSigned = {
    _type: 'root',
    spec_version: TUF_SPEC_VERSION,
    version: input.version ?? 1,
    expires: input.expires ?? TUF_ROOT_EXPIRES,
    keys: Object.fromEntries(
      [...rootKeys, ...targetsKeys].map((entry) => [entry.keyid, entry.key]),
    ),
    roles: {
      root: {
        keyids: rootKeys.map((entry) => entry.keyid),
        threshold: input.root_threshold ?? 1,
      },
      targets: {
        keyids: targetsKeys.map((entry) => entry.keyid),
        threshold: input.targets_threshold ?? 1,
      },
    },
    signet: { profile: TUF_PROFILE, repository_id: repositoryId },
  };
  return serializeTufMetadata({
    signed,
    signatures: (input.signers ?? rootKeys).map((entry) => tufSignature(entry, signed)),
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
}): TufTestDocument<TufTargetsSigned> {
  const signed: TufTargetsSigned = {
    _type: 'targets',
    spec_version: TUF_SPEC_VERSION,
    version: input.version ?? 1,
    expires: input.expires ?? TUF_TARGET_EXPIRES,
    targets: input.targets ?? {},
    signet: {
      profile: TUF_PROFILE,
      repository_id: input.root.signed.signet.repository_id,
      root_version: input.root_binding?.root_version ?? input.root.signed.version,
      // A targets document is bound to the exact root envelope bytes, not to
      // the JCS digest of the root's signed section.
      root_sha256: input.root_binding?.root_sha256 ?? input.root.document_sha256,
    },
  };
  return serializeTufMetadata({
    signed,
    signatures: (input.signers ?? input.targets_keys).map((entry) => tufSignature(entry, signed)),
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
