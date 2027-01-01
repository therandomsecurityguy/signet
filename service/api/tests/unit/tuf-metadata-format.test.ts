import {
  constants as cryptoConstants,
  createHash,
  generateKeyPairSync,
  sign,
  type KeyObject,
} from 'node:crypto';

import { describe, expect, it } from 'vitest';

import type {
  TufEnvelope,
  TufKey,
  TufRootSigned,
  TufSignature,
  TufTarget,
  TufTargetsSigned,
} from '../../../registry/application/ports/tuf-metadata.js';
import {
  canonicalJsonString,
} from '../../../registry/application/services/canonical-json.js';
import {
  TUF_METADATA_LIMITS,
  assessTufExternalUpdaterCompatibility,
  canonicalTufSignedBytes,
  isTufMetadataExpired,
  isValidTufDelegatedRoleName,
  isValidTufDelegationPathPattern,
  isValidTufTargetPath,
  parseTufExpiry,
  parseTufMetadataBytes,
  parseTufMetadataDocument,
  tufConsistentTargetFilename,
  tufDelegationMatchesPath,
  tufDelegationPathMatches,
  tufRootMirrorsRoleDefinition,
  tufSignedSha256,
} from '../../../registry/application/services/tuf-metadata-format.js';
import { readFileSync } from 'node:fs';
import {
  computeStandardTufKeyId,
  computeTufKeyId,
  parseTufKeyMaterial,
  standardCanonicalJsonString,
  verifyTufThreshold as verifyTufThresholdRaw,
} from '../../../registry/application/services/tuf-metadata-verifier.js';

const verifyTufThreshold: typeof verifyTufThresholdRaw = (
  envelope,
  signed,
  roleDefinition,
  role,
  keys,
  options,
) =>
  verifyTufThresholdRaw(envelope, signed, roleDefinition, role, keys, options ?? { requirePqc: false });

const REPOSITORY_ID = 'signet-test';
const EXPIRES = '2035-01-02T03:04:05Z';
const SHA256_DIGEST = 'ab'.repeat(32);

type Algorithm =
  | 'ed25519'
  | 'ed448'
  | 'ecdsa'
  | 'ecdsa-p384'
  | 'rsa'
  | 'ml-dsa-44'
  | 'ml-dsa-65'
  | 'ml-dsa-87';
type GeneratedKey = { key: TufKey; privateKey: KeyObject; publicDer: Buffer };
type Fixture = {
  rootSigned: TufRootSigned;
  rootEnvelope: TufEnvelope<TufRootSigned>;
  targetsSigned: TufTargetsSigned;
  targetsEnvelope: TufEnvelope<TufTargetsSigned>;
  rootKeys: GeneratedKey[];
  targetsKey: GeneratedKey;
};

function generateKey(algorithm: Algorithm): GeneratedKey {
  if (algorithm === 'ed25519') {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const publicDer = Buffer.from(publicKey.export({ format: 'der', type: 'spki' }));
    const publicHex = publicDer.subarray(publicDer.length - 32).toString('hex');
    const key: TufKey = {
      keytype: 'ed25519',
      scheme: 'ed25519',
      keyval: { public: publicHex, detail: 'preserved-keyval-extension' },
      extension: { source: 'runtime-test' },
    };
    return { key, privateKey, publicDer };
  }
  if (
    algorithm === 'ml-dsa-44' ||
    algorithm === 'ml-dsa-65' ||
    algorithm === 'ml-dsa-87'
  ) {
    const { privateKey, publicKey } = generateKeyPairSync(algorithm);
    const publicDer = Buffer.from(publicKey.export({ format: 'der', type: 'spki' }));
    const key: TufKey = {
      keytype: algorithm,
      scheme: algorithm,
      keyval: { public: publicKey.export({ format: 'pem', type: 'spki' }).toString(), detail: 'preserved-keyval-extension' },
      extension: { source: 'runtime-test' },
    };
    return { key, privateKey, publicDer };
  }
  if (algorithm === 'ed448') {
    const { privateKey, publicKey } = generateKeyPairSync('ed448');
    const publicDer = Buffer.from(publicKey.export({ format: 'der', type: 'spki' }));
    const publicHex = publicDer.subarray(publicDer.length - 57).toString('hex');
    const key: TufKey = {
      keytype: 'ed448',
      scheme: 'ed448',
      keyval: { public: publicHex, detail: 'preserved-keyval-extension' },
      extension: { source: 'runtime-test' },
    };
    return { key, privateKey, publicDer };
  }
  if (algorithm === 'rsa') {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const publicDer = Buffer.from(publicKey.export({ format: 'der', type: 'spki' }));
    const key: TufKey = {
      keytype: 'rsa',
      scheme: 'rsassa-pss-sha256',
      keyval: { public: publicKey.export({ format: 'pem', type: 'spki' }).toString(), detail: 'preserved-keyval-extension' },
      extension: { source: 'runtime-test' },
    };
    return { key, privateKey, publicDer };
  }
  const p384 = algorithm === 'ecdsa-p384';
  const { privateKey, publicKey } = generateKeyPairSync('ec', {
    namedCurve: p384 ? 'P-384' : 'P-256',
  });
  const publicDer = Buffer.from(publicKey.export({ format: 'der', type: 'spki' }));
  const key: TufKey = {
    keytype: 'ecdsa',
    scheme: p384 ? 'ecdsa-sha2-nistp384' : 'ecdsa-sha2-nistp256',
    keyval: { public: publicKey.export({ format: 'pem', type: 'spki' }).toString(), detail: 'preserved-keyval-extension' },
    extension: { source: 'runtime-test' },
  };
  return { key, privateKey, publicDer };
}

function signatureFor(key: GeneratedKey, signed: unknown, extension: Record<string, unknown> = {}): TufSignature {
  const bytes = Buffer.from(canonicalJsonString(signed), 'utf8');
  let sig: string;
  if (
    key.key.keytype === 'ed25519' ||
    key.key.keytype === 'ed448' ||
    key.key.keytype === 'ml-dsa-44' ||
    key.key.keytype === 'ml-dsa-65' ||
    key.key.keytype === 'ml-dsa-87'
  ) {
    sig = sign(null, bytes, key.privateKey).toString('hex');
  } else if (key.key.keytype === 'rsa') {
    sig = sign(
      'sha256',
      bytes,
      {
        key: key.privateKey,
        padding: cryptoConstants.RSA_PKCS1_PSS_PADDING,
        saltLength: cryptoConstants.RSA_PSS_SALTLEN_DIGEST,
      },
    ).toString('hex');
  } else {
    sig = sign(
      key.key.scheme === 'ecdsa-sha2-nistp384' ? 'sha384' : 'sha256',
      bytes,
      key.privateKey,
    ).toString('hex');
  }
  return { keyid: computeTufKeyId(key.key), sig, ...extension };
}

function makeTarget(publicationVersion = 1, entityType: 'SKILL_VERSION' | 'AGENT_VERSION' = 'SKILL_VERSION'): TufTarget {
  const entity = entityType === 'SKILL_VERSION' ? 'skill' : 'agent';
  const sha256 = createHash('sha256').update(`publication-${publicationVersion}`).digest('hex');
  return {
    length: 321,
    hashes: { sha256, extension_hash: 'cd'.repeat(32) },
    custom: {
      signet: {
        profile: 'signet-root-targets-v1',
        repository_id: REPOSITORY_ID,
        publication_urn: `urn:sg:${entity}-version:${entity}:fixture@v${publicationVersion}`,
        entity_type: entityType,
        publication_version: publicationVersion,
        publication_envelope_sha256: sha256,
        artifact_sha256: [SHA256_DIGEST, 'ef'.repeat(32)],
      },
      consumer_hint: { preserved: true },
    },
    extension: ['preserved-target-field'],
  };
}

function makeFixture(rootAlgorithm: Algorithm = 'ed25519', targetsAlgorithm: Algorithm = 'ecdsa'): Fixture {
  const rootKeys = [generateKey(rootAlgorithm), generateKey(rootAlgorithm), generateKey(rootAlgorithm)];
  const targetsKey = generateKey(targetsAlgorithm);
  const targetMetadata = makeTarget();
  const rootSigned = {
    _type: 'root',
    spec_version: '1.0.37',
    version: 7,
    expires: EXPIRES,
    keys: Object.fromEntries([...rootKeys, targetsKey].map((entry) => [computeTufKeyId(entry.key), entry.key])),
    roles: {
      root: { keyids: rootKeys.slice(0, 2).map((entry) => computeTufKeyId(entry.key)), threshold: 2, extension: 'preserved-role' },
      targets: { keyids: [computeTufKeyId(targetsKey.key)], threshold: 1 },
    },
    signet: { profile: 'signet-root-targets-v1', repository_id: REPOSITORY_ID, extension: 'preserved-signet-root' },
    extension: { preserved: true },
  } as TufRootSigned;
  const rootEnvelope: TufEnvelope<TufRootSigned> = {
    signed: rootSigned,
    signatures: rootKeys.slice(0, 2).map((entry) => signatureFor(entry, rootSigned, { extension_signature: 'preserved' })),
    extension_envelope: { preserved: true },
  };
  const targetsSigned = {
    _type: 'targets',
    spec_version: '1.0.37',
    version: 3,
    expires: EXPIRES,
    targets: { 'fixture.skill.json': targetMetadata, 'agent-fixture.json': makeTarget(2, 'AGENT_VERSION') },
    signet: {
      profile: 'signet-root-targets-v1',
      repository_id: REPOSITORY_ID,
      root_version: rootSigned.version,
      root_sha256: tufSignedSha256(rootSigned),
    },
    extension: { preserved: true },
  } as TufTargetsSigned;
  const targetsEnvelope: TufEnvelope<TufTargetsSigned> = {
    signed: targetsSigned,
    signatures: [signatureFor(targetsKey, targetsSigned)],
  };
  return { rootSigned, rootEnvelope, targetsSigned, targetsEnvelope, rootKeys, targetsKey };
}

function parseRoot(fixture: Fixture) {
  return parseTufMetadataDocument(JSON.stringify(fixture.rootEnvelope), REPOSITORY_ID, 'root');
}

function parseTargets(fixture: Fixture) {
  return parseTufMetadataDocument(JSON.stringify(fixture.targetsEnvelope), REPOSITORY_ID, 'targets');
}

function expectCode(operation: () => unknown, code: string): void {
  expect(operation).toThrow(expect.objectContaining({ name: 'RegistryCoreError', code }));
}

function rekeyRoot(fixture: Fixture, previousKey: GeneratedKey, replacement: GeneratedKey): void {
  const oldId = computeTufKeyId(previousKey.key);
  const newId = computeTufKeyId(replacement.key);
  delete fixture.rootSigned.keys[oldId];
  fixture.rootSigned.keys[newId] = replacement.key;
  const role = fixture.rootSigned.roles.root;
  role.keyids = role.keyids.map((keyid) => keyid === oldId ? newId : keyid);
}

describe('TUF key identity and strict JSON parsing', () => {
  it.each<Algorithm>([
    'ed25519',
    'ed448',
    'ecdsa',
    'ecdsa-p384',
    'rsa',
    'ml-dsa-44',
    'ml-dsa-65',
    'ml-dsa-87',
  ])('derives key IDs from JCS of the complete %s key object', (algorithm) => {
    const { key, publicDer } = generateKey(algorithm);
    const expected = createHash('sha256')
      .update(canonicalJsonString(key), 'utf8')
      .digest('hex');
    expect(computeTufKeyId(key)).toBe(expected);
    expect(computeTufKeyId(key)).toMatch(/^[0-9a-f]{64}$/);
    expect(parseTufKeyMaterial(key).material_id).toBe(createHash('sha256').update(publicDer).digest('hex'));

    const extensionChanged = { ...key, extension: { source: 'different-metadata' } };
    expect(computeTufKeyId(extensionChanged)).not.toBe(computeTufKeyId(key));
    expect(parseTufKeyMaterial(extensionChanged).material_id).toBe(parseTufKeyMaterial(key).material_id);
  });

  it('preserves unknown fields while validating known fields and canonicalizes exact signed bytes', () => {
    const fixture = makeFixture();
    const original = JSON.parse(JSON.stringify(fixture.rootEnvelope)) as Record<string, unknown>;
    const parsed = parseTufMetadataDocument(JSON.stringify(original), REPOSITORY_ID, 'root');
    expect(parsed.signed).toEqual(fixture.rootSigned);
    expect(parsed.signed['extension']).toEqual({ preserved: true });
    expect(parsed.signed.signet['extension']).toBe('preserved-signet-root');
    expect(parsed.signed.roles.root['extension']).toBe('preserved-role');
    expect(parsed.envelope['extension_envelope']).toEqual({ preserved: true });
    expect(parsed.envelope.signatures[0]?.['extension_signature']).toBe('preserved');
    expect(canonicalTufSignedBytes(parsed.signed).toString('utf8')).toBe(canonicalJsonString(fixture.rootSigned));
    expect(tufSignedSha256(parsed.signed)).toBe(createHash('sha256').update(canonicalTufSignedBytes(parsed.signed)).digest('hex'));

    const targets = parseTargets(fixture);
    expect(targets.signed).toEqual(fixture.targetsSigned);
    expect(targets.signed.targets['fixture.skill.json']?.['extension']).toEqual(['preserved-target-field']);
    expect(targets.signed.targets['fixture.skill.json']?.custom['consumer_hint']).toEqual({ preserved: true });
  });

  it('rejects duplicate JSON keys at nested and escaped-equivalent paths', () => {
    const document = JSON.stringify(makeFixture().rootEnvelope);
    expectCode(
      () => parseTufMetadataDocument(document.replace('"version":7', '"version":7,"version":8'), REPOSITORY_ID, 'root'),
      'TUF_DOCUMENT_DUPLICATE_KEY',
    );
    expectCode(
      () => parseTufMetadataDocument(document.replace('"version":7,', '"version":7,"ver\\u0073ion":8,'), REPOSITORY_ID, 'root'),
      'TUF_DOCUMENT_DUPLICATE_KEY',
    );
  });

  it('rejects malformed JSON, BOMs, non-string documents, and lossy UTF-8', () => {
    const document = JSON.stringify(makeFixture().rootEnvelope);
    for (const invalid of [' ', '{} trailing', '\uFEFF' + document, '{"signed":NaN}']) {
      expectCode(() => parseTufMetadataDocument(invalid, REPOSITORY_ID, 'root'), 'TUF_DOCUMENT_JSON_INVALID');
    }
    expectCode(() => parseTufMetadataDocument('', REPOSITORY_ID, 'root'), 'TUF_DOCUMENT_INVALID');
    expectCode(() => parseTufMetadataDocument(null as unknown as string, REPOSITORY_ID, 'root'), 'TUF_DOCUMENT_INVALID');
    expectCode(
      () => parseTufMetadataDocument(document.replace('"preserved":true', '"preserved":"\ud800"'), REPOSITORY_ID, 'root'),
      'TUF_DOCUMENT_ENCODING_INVALID',
    );
    expectCode(
      () => parseTufMetadataDocument(document.replace('"preserved":true', '"preserved":"\\ud800"'), REPOSITORY_ID, 'root'),
      'TUF_DOCUMENT_ENCODING_INVALID',
    );
  });

  it('validates raw wire bytes without lossy UTF-8 decoding or BOM stripping', () => {
    const document = JSON.stringify(makeFixture().rootEnvelope);
    expectCode(
      () => parseTufMetadataBytes(Buffer.concat([
        Buffer.from([0xef, 0xbb, 0xbf]),
        Buffer.from(document),
      ]), REPOSITORY_ID, 'root'),
      'TUF_DOCUMENT_JSON_INVALID',
    );
    expectCode(
      () => parseTufMetadataBytes(Buffer.concat([
        Buffer.from(document.slice(0, -1)),
        Buffer.from(',"transport_extension":"'),
        Buffer.from([0xc3, 0x28]),
        Buffer.from('"}'),
      ]), REPOSITORY_ID, 'root'),
      'TUF_DOCUMENT_ENCODING_INVALID',
    );
  });

  it('bounds document bytes, nesting depth, arrays, and node counts', () => {
    const fixture = makeFixture();
    expectCode(
      () => parseTufMetadataDocument(' '.repeat(TUF_METADATA_LIMITS.max_document_bytes + 1), REPOSITORY_ID, 'root'),
      'TUF_DOCUMENT_TOO_LARGE',
    );
    fixture.rootSigned['deep_extension'] = [];
    let cursor: unknown = fixture.rootSigned['deep_extension'];
    for (let depth = 0; depth < TUF_METADATA_LIMITS.max_depth + 1; depth += 1) {
      const child: unknown[] = [];
      (cursor as unknown[]).push(child);
      cursor = child;
    }
    expectCode(() => parseRoot(fixture), 'TUF_DOCUMENT_DEPTH_EXCEEDED');
    const manyArrays = makeFixture();
    manyArrays.rootSigned['many_nodes'] = Array.from({ length: TUF_METADATA_LIMITS.max_array_items + 1 }, () => 1);
    expectCode(() => parseRoot(manyArrays), 'TUF_DOCUMENT_LIMIT_EXCEEDED');
  });

  it('bounds target and signature counts', () => {
    const fixture = makeFixture('ed25519', 'ed25519');
    fixture.targetsSigned.targets = Object.fromEntries(
      Array.from({ length: TUF_METADATA_LIMITS.max_targets + 1 }, (_, index) => [`target${index}.json`, makeTarget(index + 1)]),
    );
    expectCode(() => parseTargets(fixture), 'TUF_TARGETS_COUNT_EXCEEDED');

    const other = makeFixture('ed25519', 'ed25519');
    other.rootEnvelope.signatures = Array.from({ length: TUF_METADATA_LIMITS.max_signatures + 1 }, (_, index) => ({
      keyid: index.toString(16).padStart(64, '0'),
      sig: '00'.repeat(64),
    }));
    expectCode(() => parseRoot(other), 'TUF_SIGNATURE_COUNT_EXCEEDED');
  });
});

describe('TUF root/targets profile validation', () => {
  it.each([
    ['ed25519', 'ecdsa'],
    ['ecdsa', 'ed25519'],
    ['ecdsa-p384', 'ecdsa-p384'],
    ['ed25519', 'ecdsa-p384'],
    ['ml-dsa-65', 'ml-dsa-65'],
    ['ed25519', 'ml-dsa-65'],
    ['ed448', 'ed448'],
    ['rsa', 'rsa'],
    ['ml-dsa-44', 'ml-dsa-65'],
    ['ml-dsa-87', 'ml-dsa-44'],
  ] as Array<[Algorithm, Algorithm]>)('verifies exact thresholds with %s root and %s targets keys', (rootAlgorithm, targetsAlgorithm) => {
    const fixture = makeFixture(rootAlgorithm, targetsAlgorithm);
    const root = parseRoot(fixture);
    const exact = verifyTufThreshold(root.envelope, root.signed, root.signed.roles.root, 'root');
    expect(exact).toMatchObject({ role: 'root', threshold: 2, verified: true });
    expect(exact.valid_key_ids).toHaveLength(2);
    expect(exact.signatures.map((signature) => signature.status)).toEqual(['valid', 'valid']);

    const belowEnvelope = { ...root.envelope, signatures: root.envelope.signatures.slice(0, 1) };
    const below = verifyTufThreshold(belowEnvelope, root.signed, root.signed.roles.root, 'root');
    expect(below).toMatchObject({ threshold: 2, verified: false });
    expect(below.valid_key_ids).toHaveLength(1);

    const targets = parseTargets(fixture);
    const targetsVerdict = verifyTufThreshold(
      targets.envelope,
      targets.signed,
      fixture.rootSigned.roles.targets,
      'targets',
      fixture.rootSigned.keys,
    );
    expect(targetsVerdict).toMatchObject({ role: 'targets', threshold: 1, verified: true });
    expect(targetsVerdict.valid_key_ids).toEqual([computeTufKeyId(fixture.targetsKey.key)]);
  });

  it('fails closed instead of accepting targets-supplied keys or omitting the trusted root key map', () => {
    const fixture = makeFixture();
    const attacker = generateKey('ed25519');
    const targetKeyId = computeTufKeyId(fixture.targetsKey.key);
    const untrustedKeys = { [targetKeyId]: attacker.key };
    (fixture.targetsSigned as unknown as Record<string, unknown>)['keys'] = untrustedKeys;
    const parsed = parseTargets(fixture);
    expect(parsed.signed['keys']).toEqual(untrustedKeys);
    expectCode(
      () => verifyTufThreshold(parsed.envelope, parsed.signed, fixture.rootSigned.roles.targets, 'targets'),
      'TUF_KEYS_REQUIRED',
    );
  });

  it('counts distinct valid authorized keys and ignores unknown signatures', () => {
    const fixture = makeFixture('ed25519', 'ed25519');
    const parsed = parseRoot(fixture);
    const unknown = { keyid: '00'.repeat(32), sig: '11'.repeat(64), unknown: true };
    const belowEnvelope = {
      ...parsed.envelope,
      signatures: [...parsed.envelope.signatures.slice(0, 1), unknown],
    };
    const below = verifyTufThreshold(belowEnvelope, parsed.signed, parsed.signed.roles.root, 'root');
    expect(below.verified).toBe(false);
    expect(below.signatures[1]).toMatchObject({ keyid: unknown.keyid, status: 'unknown' });

    const exactEnvelope = { ...parsed.envelope, signatures: [...parsed.envelope.signatures, unknown] };
    const exact = verifyTufThreshold(exactEnvelope, parsed.signed, parsed.signed.roles.root, 'root');
    expect(exact.verified).toBe(true);
    expect(exact.valid_key_ids).toHaveLength(2);
    expect(exact.signatures.filter((signature) => signature.status === 'valid').map((signature) => signature.keyid)).toHaveLength(2);
  });

  it('does not count a defined but unauthorized signer', () => {
    const fixture = makeFixture('ed25519', 'ed25519');
    fixture.rootSigned.keys[computeTufKeyId(fixture.rootKeys[2]!.key)] = fixture.rootKeys[2]!.key;
    const unauthorized = signatureFor(fixture.rootKeys[2]!, fixture.rootSigned);
    fixture.rootEnvelope.signatures = [unauthorized];
    const parsed = parseRoot(fixture);
    const verdict = verifyTufThreshold(parsed.envelope, parsed.signed, parsed.signed.roles.root, 'root');
    expect(verdict.verified).toBe(false);
    expect(verdict.valid_key_ids).toEqual([]);
    expect(verdict.signatures).toEqual([expect.objectContaining({ status: 'unknown', reason: 'keyid_not_authorized' })]);
  });

  it('rejects duplicate role keys and duplicate signature key IDs at parse time', () => {
    const duplicateRole = makeFixture();
    duplicateRole.rootSigned.roles.root.keyids.push(computeTufKeyId(duplicateRole.rootKeys[0]!.key));
    expectCode(() => parseRoot(duplicateRole), 'TUF_ROLE_KEY_DUPLICATE');

    const duplicateSignature = makeFixture();
    duplicateSignature.rootEnvelope.signatures.push({ ...duplicateSignature.rootEnvelope.signatures[0]! });
    expectCode(() => parseRoot(duplicateSignature), 'TUF_SIGNATURE_DUPLICATE');
  });

  it.each<Algorithm>(['ed25519', 'ecdsa'])('fails closed on an invalid recognized %s signature even with threshold met', (algorithm) => {
    const fixture = makeFixture(algorithm, algorithm);
    // Ed25519 has a fixed 64-byte encoding; ECDSA uses a well-formed DER
    // encoding of (r=1, s=1) that is cryptographically invalid for this key.
    const invalid = algorithm === 'ed25519' ? '00'.repeat(64) : '3006020101020101';
    fixture.rootEnvelope.signatures[0] = { ...fixture.rootEnvelope.signatures[0]!, sig: invalid };
    const parsed = parseRoot(fixture);
    const verdict = verifyTufThreshold(parsed.envelope, parsed.signed, parsed.signed.roles.root, 'root');
    expect(verdict.valid_key_ids).toHaveLength(1);
    expect(verdict.signatures[0]).toMatchObject({ status: 'invalid', reason: 'signature_verification_failed' });
    expect(verdict.verified).toBe(false);
  });

  it('rejects malformed key IDs, undefined role keys, and duplicate root/targets key material', () => {
    const mismatchedId = makeFixture();
    const mismatchKey = mismatchedId.rootKeys[0]!;
    const realId = computeTufKeyId(mismatchKey.key);
    mismatchedId.rootSigned.keys[realId.toUpperCase()] = mismatchedId.rootSigned.keys[realId]!;
    delete mismatchedId.rootSigned.keys[realId];
    expectCode(() => parseRoot(mismatchedId), 'TUF_KEY_ID_INVALID');

    const wrongDigest = makeFixture();
    const keyId = computeTufKeyId(wrongDigest.rootKeys[0]!.key);
    wrongDigest.rootSigned.keys['00'.repeat(32)] = wrongDigest.rootSigned.keys[keyId]!;
    delete wrongDigest.rootSigned.keys[keyId];
    expectCode(() => parseRoot(wrongDigest), 'TUF_KEY_ID_MISMATCH');

    const missingKey = makeFixture();
    missingKey.rootSigned.roles.targets.keyids = ['12'.repeat(32)];
    expectCode(() => parseRoot(missingKey), 'TUF_ROLE_KEY_UNDEFINED');

    const sharedMaterial = makeFixture();
    sharedMaterial.rootSigned.roles.root.keyids.push(computeTufKeyId(sharedMaterial.targetsKey.key));
    expectCode(() => parseRoot(sharedMaterial), 'TUF_ROLE_KEY_REUSE');

    const aliasedMaterial = makeFixture('ed25519', 'ed25519');
    const crossRoleKey = { ...aliasedMaterial.targetsKey.key, extension: { different_id: true } };
    const crossRoleKeyId = computeTufKeyId(crossRoleKey);
    aliasedMaterial.rootSigned.keys[crossRoleKeyId] = crossRoleKey;
    aliasedMaterial.rootSigned.roles.root.keyids.push(computeTufKeyId(aliasedMaterial.targetsKey.key));
    aliasedMaterial.rootSigned.roles.targets.keyids = [crossRoleKeyId];
    expectCode(() => parseRoot(aliasedMaterial), 'TUF_ROLE_KEY_REUSE');

    const sameRoleAlias = makeFixture('ed25519', 'ed25519');
    const first = sameRoleAlias.rootKeys[0]!;
    const sameRoleKey = { ...first.key, extension: { alternate_key_id: true } };
    const sameRoleKeyId = computeTufKeyId(sameRoleKey);
    sameRoleAlias.rootSigned.keys[sameRoleKeyId] = sameRoleKey;
    sameRoleAlias.rootSigned.roles.root.keyids = [computeTufKeyId(first.key), sameRoleKeyId];
    expectCode(() => parseRoot(sameRoleAlias), 'TUF_ROLE_KEY_REUSE');

    const mirrorReuse = makeFixture();
    mirrorReuse.rootSigned.roles.mirrors = {
      keyids: [computeTufKeyId(mirrorReuse.targetsKey.key)],
      threshold: 1,
    };
    expectCode(() => parseRoot(mirrorReuse), 'TUF_ROLE_KEY_REUSE');

    const mirrorMissingKey = makeFixture();
    mirrorMissingKey.rootSigned.roles.mirrors = { keyids: ['12'.repeat(32)], threshold: 1 };
    expectCode(() => parseRoot(mirrorMissingKey), 'TUF_ROLE_KEY_UNDEFINED');

    const mirrorBadThreshold = makeFixture();
    const mirrorKey = generateKey('ed25519');
    const mirrorKeyId = computeTufKeyId(mirrorKey.key);
    mirrorBadThreshold.rootSigned.keys[mirrorKeyId] = mirrorKey.key;
    mirrorBadThreshold.rootSigned.roles.mirrors = { keyids: [mirrorKeyId], threshold: 2 };
    expectCode(() => parseRoot(mirrorBadThreshold), 'TUF_THRESHOLD_INVALID');

    const extensionMirror = makeFixture();
    const extensionMirrorKey = generateKey('ed25519');
    const extensionMirrorKeyId = computeTufKeyId(extensionMirrorKey.key);
    extensionMirror.rootSigned.keys[extensionMirrorKeyId] = extensionMirrorKey.key;
    extensionMirror.rootSigned.signet.mirrors_role = {
      keyids: [extensionMirrorKeyId],
      threshold: 1,
    };
    const parsedExtension = parseRoot(extensionMirror);
    expect(parsedExtension.signed.roles.mirrors).toBeUndefined();
    expect(tufRootMirrorsRoleDefinition(parsedExtension.signed)).toEqual({
      keyids: [extensionMirrorKeyId],
      threshold: 1,
    });

    const ambiguousMirror = makeFixture();
    const ambiguousMirrorKey = generateKey('ed25519');
    const ambiguousMirrorKeyId = computeTufKeyId(ambiguousMirrorKey.key);
    ambiguousMirror.rootSigned.keys[ambiguousMirrorKeyId] = ambiguousMirrorKey.key;
    ambiguousMirror.rootSigned.roles.mirrors = {
      keyids: [ambiguousMirrorKeyId],
      threshold: 1,
    };
    ambiguousMirror.rootSigned.signet.mirrors_role = {
      keyids: [ambiguousMirrorKeyId],
      threshold: 1,
    };
    expectCode(() => parseRoot(ambiguousMirror), 'TUF_ROLE_DEFINITION_INVALID');

    const extensionMirrorReuse = makeFixture();
    extensionMirrorReuse.rootSigned.signet.mirrors_role = {
      keyids: [computeTufKeyId(extensionMirrorReuse.targetsKey.key)],
      threshold: 1,
    };
    expectCode(() => parseRoot(extensionMirrorReuse), 'TUF_ROLE_KEY_REUSE');

    const extensionMirrorMissingKey = makeFixture();
    extensionMirrorMissingKey.rootSigned.signet.mirrors_role = {
      keyids: ['12'.repeat(32)],
      threshold: 1,
    };
    expectCode(() => parseRoot(extensionMirrorMissingKey), 'TUF_ROLE_KEY_UNDEFINED');

    const extensionMirrorBadThreshold = makeFixture();
    const extensionMirrorBadKey = generateKey('ed25519');
    const extensionMirrorBadKeyId = computeTufKeyId(extensionMirrorBadKey.key);
    extensionMirrorBadThreshold.rootSigned.keys[extensionMirrorBadKeyId] = extensionMirrorBadKey.key;
    extensionMirrorBadThreshold.rootSigned.signet.mirrors_role = {
      keyids: [extensionMirrorBadKeyId],
      threshold: 2,
    };
    expectCode(() => parseRoot(extensionMirrorBadThreshold), 'TUF_THRESHOLD_INVALID');
  });

  it('rejects unknown roles, incomplete snapshot/timestamp role pairs, spec/profile mismatches, and repository mismatches', () => {
    const unknownRole = makeFixture();
    (unknownRole.rootSigned.roles as Record<string, unknown>)['mirror'] = { keyids: [], threshold: 1 };
    expectCode(() => parseRoot(unknownRole), 'TUF_ROLE_UNSUPPORTED');

    const incompleteRoles = makeFixture();
    const snapshotKey = generateKey('ed25519');
    const snapshotKeyId = computeTufKeyId(snapshotKey.key);
    incompleteRoles.rootSigned.keys[snapshotKeyId] = snapshotKey.key;
    incompleteRoles.rootSigned.roles.snapshot = { keyids: [snapshotKeyId], threshold: 1 };
    expectCode(() => parseRoot(incompleteRoles), 'TUF_ROLE_DEFINITION_INVALID');

    const version = makeFixture();
    (version.rootSigned as unknown as Record<string, unknown>)['spec_version'] = '1.0.38';
    expectCode(() => parseRoot(version), 'TUF_SPEC_VERSION_INVALID');

    const rootProfile = makeFixture();
    (rootProfile.rootSigned.signet as unknown as Record<string, unknown>)['profile'] = 'another-profile';
    expectCode(() => parseRoot(rootProfile), 'TUF_PROFILE_INVALID');

    const targetProfile = makeFixture();
    (targetProfile.targetsSigned.signet as unknown as Record<string, unknown>)['profile'] = 'another-profile';
    expectCode(() => parseTargets(targetProfile), 'TUF_PROFILE_INVALID');

    const targetCustomProfile = makeFixture();
    (targetCustomProfile.targetsSigned.targets['fixture.skill.json']!.custom.signet as unknown as Record<string, unknown>)['profile'] = 'another-profile';
    expectCode(() => parseTargets(targetCustomProfile), 'TUF_PROFILE_INVALID');

    for (const role of ['root', 'targets'] as const) {
      const repository = makeFixture();
      if (role === 'root') repository.rootSigned.signet['repository_id'] = 'another-repository';
      else repository.targetsSigned.signet['repository_id'] = 'another-repository';
      expectCode(() => parseTufMetadataDocument(JSON.stringify(role === 'root' ? repository.rootEnvelope : repository.targetsEnvelope), REPOSITORY_ID, role), 'TUF_REPOSITORY_MISMATCH');
    }

    expectCode(() => parseTufMetadataDocument('{}', 'INVALID', 'root'), 'TUF_REPOSITORY_INVALID');
    expectCode(() => parseTufMetadataDocument(JSON.stringify(makeFixture().rootEnvelope), REPOSITORY_ID, 'targets'), 'TUF_ROLE_MISMATCH');
    expectCode(() => parseTufMetadataDocument(JSON.stringify(makeFixture().targetsEnvelope), REPOSITORY_ID, 'root'), 'TUF_ROLE_MISMATCH');
    expectCode(() => parseTufMetadataDocument('{}', REPOSITORY_ID, 'mirror' as 'root'), 'TUF_ROLE_INVALID');
  });

  it('parses snapshot and timestamp metadata, preserving extension fields and enforcing meta bindings', () => {
    const fixture = makeFixture();
    const snapshotKey = generateKey('ed25519');
    const timestampKey = generateKey('ecdsa');
    const snapshotKeyId = computeTufKeyId(snapshotKey.key);
    const timestampKeyId = computeTufKeyId(timestampKey.key);
    fixture.rootSigned.keys[snapshotKeyId] = snapshotKey.key;
    fixture.rootSigned.keys[timestampKeyId] = timestampKey.key;
    fixture.rootSigned.roles.snapshot = { keyids: [snapshotKeyId], threshold: 1, extension: 'preserved-snapshot-role' };
    fixture.rootSigned.roles.timestamp = { keyids: [timestampKeyId], threshold: 1, extension: 'preserved-timestamp-role' };
    const parsedRoot = parseRoot(fixture);
    expect(parsedRoot.signed.roles.snapshot).toEqual(fixture.rootSigned.roles.snapshot);
    expect(parsedRoot.signed.roles.timestamp).toEqual(fixture.rootSigned.roles.timestamp);

    const snapshotSigned = {
      _type: 'snapshot',
      spec_version: '1.0.37',
      version: 2,
      expires: EXPIRES,
      meta: {
        'targets.json': {
          version: fixture.targetsSigned.version,
          length: 123,
          hashes: { sha256: tufSignedSha256(fixture.targetsSigned), extension_hash: 'cd'.repeat(32) },
        },
      },
      signet: {
        profile: 'signet-root-targets-v1',
        repository_id: REPOSITORY_ID,
        root_version: fixture.rootSigned.version,
        root_sha256: tufSignedSha256(fixture.rootSigned),
        extension: 'preserved-snapshot-signet',
      },
      extension: { preserved: true },
    };
    const snapshotEnvelope: TufEnvelope<typeof snapshotSigned> = {
      signed: snapshotSigned,
      signatures: [signatureFor(snapshotKey, snapshotSigned)],
    };
    const parsedSnapshot = parseTufMetadataDocument(JSON.stringify(snapshotEnvelope), REPOSITORY_ID, 'snapshot');
    expect(parsedSnapshot.role).toBe('snapshot');
    expect(parsedSnapshot.signed.meta['targets.json']).toMatchObject({
      version: fixture.targetsSigned.version,
      length: 123,
      hashes: { sha256: tufSignedSha256(fixture.targetsSigned) },
    });
    const snapshotVerdict = verifyTufThreshold(
      parsedSnapshot.envelope,
      parsedSnapshot.signed,
      parsedRoot.signed.roles.snapshot!,
      'snapshot',
      parsedRoot.signed.keys,
    );
    expect(snapshotVerdict).toMatchObject({ role: 'snapshot', threshold: 1, verified: true });
    expectCode(
      () => verifyTufThreshold(
        parsedSnapshot.envelope,
        parsedSnapshot.signed,
        parsedRoot.signed.roles.snapshot!,
        'snapshot',
      ),
      'TUF_KEYS_REQUIRED',
    );

    const timestampSigned = {
      _type: 'timestamp',
      spec_version: '1.0.37',
      version: 3,
      expires: EXPIRES,
      meta: {
        'snapshot.json': {
          version: 2,
          length: 456,
          hashes: { sha256: 'ef'.repeat(32) },
        },
      },
      signet: {
        profile: 'signet-root-targets-v1',
        repository_id: REPOSITORY_ID,
        root_version: fixture.rootSigned.version,
        root_sha256: tufSignedSha256(fixture.rootSigned),
      },
    };
    const timestampEnvelope: TufEnvelope<typeof timestampSigned> = {
      signed: timestampSigned,
      signatures: [signatureFor(timestampKey, timestampSigned)],
    };
    const parsedTimestamp = parseTufMetadataDocument(JSON.stringify(timestampEnvelope), REPOSITORY_ID, 'timestamp');
    expect(parsedTimestamp.role).toBe('timestamp');
    expect(parsedTimestamp.signed.meta['snapshot.json']).toMatchObject({ version: 2, length: 456 });
    const timestampVerdict = verifyTufThreshold(
      parsedTimestamp.envelope,
      parsedTimestamp.signed,
      parsedRoot.signed.roles.timestamp!,
      'timestamp',
      parsedRoot.signed.keys,
    );
    expect(timestampVerdict).toMatchObject({ role: 'timestamp', threshold: 1, verified: true });

    const wrongSnapshotKey = structuredClone(snapshotEnvelope) as TufEnvelope<typeof snapshotSigned>;
    (wrongSnapshotKey.signed.meta as Record<string, unknown>) = {
      'snapshot.json': snapshotSigned.meta['targets.json'],
    };
    expectCode(
      () => parseTufMetadataDocument(JSON.stringify(wrongSnapshotKey), REPOSITORY_ID, 'snapshot'),
      'TUF_SNAPSHOT_META_INVALID',
    );

    const missingSnapshotRootBinding = structuredClone(snapshotEnvelope) as TufEnvelope<typeof snapshotSigned>;
    delete (missingSnapshotRootBinding.signed.signet as Record<string, unknown>)['root_sha256'];
    expectCode(
      () => parseTufMetadataDocument(JSON.stringify(missingSnapshotRootBinding), REPOSITORY_ID, 'snapshot'),
      'TUF_SNAPSHOT_META_INVALID',
    );

    const wrongTimestampKey = structuredClone(timestampEnvelope) as TufEnvelope<typeof timestampSigned>;
    (wrongTimestampKey.signed.meta as Record<string, unknown>) = {
      'targets.json': timestampSigned.meta['snapshot.json'],
    };
    expectCode(
      () => parseTufMetadataDocument(JSON.stringify(wrongTimestampKey), REPOSITORY_ID, 'timestamp'),
      'TUF_TIMESTAMP_META_INVALID',
    );

    const badMetaVersion = structuredClone(snapshotEnvelope) as TufEnvelope<typeof snapshotSigned>;
    (badMetaVersion.signed.meta['targets.json'] as Record<string, unknown>)['version'] = 0;
    expectCode(
      () => parseTufMetadataDocument(JSON.stringify(badMetaVersion), REPOSITORY_ID, 'snapshot'),
      'TUF_SNAPSHOT_META_INVALID',
    );

    const badMetaLength = structuredClone(timestampEnvelope) as TufEnvelope<typeof timestampSigned>;
    (badMetaLength.signed.meta['snapshot.json'] as Record<string, unknown>)['length'] = -1;
    expectCode(
      () => parseTufMetadataDocument(JSON.stringify(badMetaLength), REPOSITORY_ID, 'timestamp'),
      'TUF_TIMESTAMP_META_INVALID',
    );

    const badMetaHashes = structuredClone(snapshotEnvelope) as TufEnvelope<typeof snapshotSigned>;
    (badMetaHashes.signed.meta['targets.json'] as Record<string, unknown>)['hashes'] = {};
    expectCode(
      () => parseTufMetadataDocument(JSON.stringify(badMetaHashes), REPOSITORY_ID, 'snapshot'),
      'TUF_HASH_INVALID',
    );

    const badTimestampRootBinding = structuredClone(timestampEnvelope) as TufEnvelope<typeof timestampSigned>;
    badTimestampRootBinding.signed.signet['root_version'] = 0;
    expectCode(
      () => parseTufMetadataDocument(JSON.stringify(badTimestampRootBinding), REPOSITORY_ID, 'timestamp'),
      'TUF_TIMESTAMP_META_INVALID',
    );
  });

  it('validates versions, thresholds, expiry, and targets root binding', () => {
    for (const version of [0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1, '1']) {
      const fixture = makeFixture();
      (fixture.rootSigned as unknown as Record<string, unknown>)['version'] = version;
      expectCode(() => parseRoot(fixture), 'TUF_VERSION_INVALID');
    }
    for (const threshold of [0, -1, 1.5, 3, '2']) {
      const fixture = makeFixture();
      (fixture.rootSigned.roles.root as unknown as Record<string, unknown>)['threshold'] = threshold;
      expectCode(() => parseRoot(fixture), 'TUF_THRESHOLD_INVALID');
    }
    for (const rootVersion of [0, 1.5, '7']) {
      const fixture = makeFixture();
      (fixture.targetsSigned.signet as unknown as Record<string, unknown>)['root_version'] = rootVersion;
      expectCode(() => parseTargets(fixture), 'TUF_TARGET_METADATA_INVALID');
    }
    const rootDigest = makeFixture();
    rootDigest.targetsSigned.signet['root_sha256'] = SHA256_DIGEST.toUpperCase();
    expectCode(() => parseTargets(rootDigest), 'TUF_TARGET_METADATA_INVALID');
  });

  it('rejects malformed Ed25519 and ECDSA keys and algorithm/scheme mismatches', () => {
    const badEd = makeFixture('ed25519', 'ecdsa');
    const edId = computeTufKeyId(badEd.rootKeys[0]!.key);
    badEd.rootKeys[0]!.key.keyval['public'] = 'ab'.repeat(31);
    expectCode(() => parseRoot(badEd), 'TUF_KEY_PUBLIC_INVALID');

    const upperEd = makeFixture('ed25519', 'ecdsa');
    upperEd.rootKeys[0]!.key.keyval['public'] = upperEd.rootKeys[0]!.key.keyval['public'].toUpperCase();
    expectCode(() => parseRoot(upperEd), 'TUF_KEY_PUBLIC_INVALID');

    const wrongScheme = makeFixture('ed25519', 'ecdsa');
    wrongScheme.rootKeys[0]!.key.scheme = 'ecdsa-sha2-nistp256';
    rekeyRoot(wrongScheme, wrongScheme.rootKeys[0]!, wrongScheme.rootKeys[0]!);
    expectCode(() => parseRoot(wrongScheme), 'TUF_KEY_ALGORITHM_INVALID');

    const rsaKey = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const rsa = makeFixture('ecdsa', 'ed25519');
    const rsaId = computeTufKeyId(rsa.rootKeys[0]!.key);
    rsa.rootKeys[0]!.key.keyval['public'] = rsaKey.publicKey.export({ format: 'pem', type: 'spki' }).toString();
    rsa.rootSigned.keys[rsaId] = rsa.rootKeys[0]!.key;
    expectCode(() => parseRoot(rsa), 'TUF_KEY_PUBLIC_INVALID');

    const wrongCurve = generateKeyPairSync('ec', { namedCurve: 'P-384' });
    const curve = makeFixture('ecdsa', 'ed25519');
    const curveId = computeTufKeyId(curve.rootKeys[0]!.key);
    curve.rootKeys[0]!.key.keyval['public'] = wrongCurve.publicKey.export({ format: 'pem', type: 'spki' }).toString();
    curve.rootSigned.keys[curveId] = curve.rootKeys[0]!.key;
    expectCode(() => parseRoot(curve), 'TUF_KEY_PUBLIC_INVALID');

    const p256CurveP384Scheme = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const p256AsP384 = makeFixture('ecdsa-p384', 'ed25519');
    const p256AsP384Id = computeTufKeyId(p256AsP384.rootKeys[0]!.key);
    p256AsP384.rootKeys[0]!.key.keyval['public'] = p256CurveP384Scheme.publicKey.export({ format: 'pem', type: 'spki' }).toString();
    p256AsP384.rootSigned.keys[p256AsP384Id] = p256AsP384.rootKeys[0]!.key;
    expectCode(() => parseRoot(p256AsP384), 'TUF_KEY_PUBLIC_INVALID');

    const unsupportedScheme = makeFixture('ecdsa', 'ed25519');
    unsupportedScheme.rootKeys[0]!.key.scheme = 'ecdsa-sha2-nistp521' as never;
    rekeyRoot(unsupportedScheme, unsupportedScheme.rootKeys[0]!, unsupportedScheme.rootKeys[0]!);
    expectCode(() => parseRoot(unsupportedScheme), 'TUF_KEY_ALGORITHM_INVALID');

    const wrongMlDsaScheme = makeFixture('ml-dsa-65', 'ed25519');
    wrongMlDsaScheme.rootKeys[0]!.key.scheme = 'ed25519';
    rekeyRoot(wrongMlDsaScheme, wrongMlDsaScheme.rootKeys[0]!, wrongMlDsaScheme.rootKeys[0]!);
    expectCode(() => parseRoot(wrongMlDsaScheme), 'TUF_KEY_ALGORITHM_INVALID');

    const ecdsaAsMlDsa = makeFixture('ml-dsa-65', 'ed25519');
    const p256Pair = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    ecdsaAsMlDsa.rootKeys[0]!.key.keyval['public'] = p256Pair.publicKey.export({ format: 'pem', type: 'spki' }).toString();
    rekeyRoot(ecdsaAsMlDsa, ecdsaAsMlDsa.rootKeys[0]!, ecdsaAsMlDsa.rootKeys[0]!);
    expectCode(() => parseRoot(ecdsaAsMlDsa), 'TUF_KEY_PUBLIC_INVALID');

    const malformedPem = makeFixture('ecdsa', 'ed25519');
    const malformedId = computeTufKeyId(malformedPem.rootKeys[0]!.key);
    malformedPem.rootKeys[0]!.key.keyval['public'] = '-----BEGIN PUBLIC KEY-----\nnot-base64!\n-----END PUBLIC KEY-----\n';
    malformedPem.rootSigned.keys[malformedId] = malformedPem.rootKeys[0]!.key;
    expectCode(() => parseRoot(malformedPem), 'TUF_KEY_PUBLIC_INVALID');
    expect(edId).not.toBe('00'.repeat(32));
  });

  it('rejects noncanonical hex and malformed Ed25519/ECDSA signature encodings', () => {
    for (const sig of ['', '0', 'abc', 'AB'.repeat(64), 'zz'.repeat(64), '00'.repeat(73), '00'.repeat(105), '00'.repeat(3310)]) {
      const fixture = makeFixture('ed25519', 'ed25519');
      fixture.rootEnvelope.signatures[0]!.sig = sig;
      expectCode(() => parseRoot(fixture), 'TUF_SIGNATURE_INVALID');
    }
    const shortEd = makeFixture('ed25519', 'ed25519');
    shortEd.rootEnvelope.signatures[0]!.sig = '00'.repeat(63);
    expectCode(() => parseRoot(shortEd), 'TUF_SIGNATURE_INVALID');

    for (const der of [
      '3006020101020101aa', // trailing byte
      '300702020001020101', // negative INTEGER
      '3006020100020101',   // zero INTEGER
      '30070202010102020001', // redundant zero
      '3086020101020101',   // BER indefinite-style/nonmatching length
      '300702010102040001', // long-form INTEGER length
    ]) {
      const fixture = makeFixture('ecdsa', 'ed25519');
      fixture.rootEnvelope.signatures[0]!.sig = der;
      expectCode(() => parseRoot(fixture), 'TUF_SIGNATURE_INVALID');
    }
    const oversizedP384Integer = `30370232${'01'}${'00'.repeat(49)}020101`;
    const p384Der = makeFixture('ecdsa-p384', 'ed25519');
    p384Der.rootEnvelope.signatures[0]!.sig = oversizedP384Integer;
    expectCode(() => parseRoot(p384Der), 'TUF_SIGNATURE_INVALID');
  });

  it('supports ECDSA P-384 keys and SHA-384 signatures', () => {
    const fixture = makeFixture('ecdsa-p384', 'ecdsa-p384');
    const root = parseRoot(fixture);
    const rootVerdict = verifyTufThreshold(root.envelope, root.signed, root.signed.roles.root, 'root');
    expect(rootVerdict).toMatchObject({ role: 'root', threshold: 2, verified: true });
    const targets = parseTargets(fixture);
    const targetsVerdict = verifyTufThreshold(
      targets.envelope,
      targets.signed,
      fixture.rootSigned.roles.targets,
      'targets',
      fixture.rootSigned.keys,
    );
    expect(targetsVerdict).toMatchObject({ role: 'targets', threshold: 1, verified: true });

    const wrongHash = makeFixture('ecdsa-p384', 'ecdsa-p384');
    const rootKey = wrongHash.rootKeys[0]!;
    wrongHash.rootEnvelope.signatures[0]!.sig = sign(
      'sha256',
      Buffer.from(canonicalJsonString(wrongHash.rootSigned), 'utf8'),
      rootKey.privateKey,
    ).toString('hex');
    const wrongHashRoot = parseRoot(wrongHash);
    const wrongHashVerdict = verifyTufThreshold(
      wrongHashRoot.envelope,
      wrongHashRoot.signed,
      wrongHashRoot.signed.roles.root,
      'root',
    );
    expect(wrongHashVerdict.verified).toBe(false);
    expect(wrongHashVerdict.signatures.map((entry) => entry.status)).toEqual(['invalid', 'valid']);
  });

  it('supports ED448, RSA-PSS, and ML-DSA-44/65/87 keys and strict signature encodings', () => {
    const cases: Array<[Algorithm, number]> = [
      ['ed448', 114],
      ['rsa', 256],
      ['ml-dsa-44', 2420],
      ['ml-dsa-65', 3309],
      ['ml-dsa-87', 4627],
    ];
    for (const [algorithm, signatureBytes] of cases) {
      const fixture = makeFixture(algorithm, algorithm);
      const root = parseRoot(fixture);
      const rootVerdict = verifyTufThreshold(root.envelope, root.signed, root.signed.roles.root, 'root');
      expect(rootVerdict, algorithm).toMatchObject({ role: 'root', threshold: 2, verified: true });
      const targets = parseTargets(fixture);
      const targetsVerdict = verifyTufThreshold(
        targets.envelope,
        targets.signed,
        fixture.rootSigned.roles.targets,
        'targets',
        fixture.rootSigned.keys,
      );
      expect(targetsVerdict, algorithm).toMatchObject({ role: 'targets', threshold: 1, verified: true });

      const tampered = makeFixture(algorithm, algorithm);
      const sigBytes = Buffer.from(tampered.rootEnvelope.signatures[0]!.sig, 'hex');
      sigBytes[sigBytes.length - 1] = (sigBytes[sigBytes.length - 1]! ^ 0xff) & 0xff;
      tampered.rootEnvelope.signatures[0]!.sig = sigBytes.toString('hex');
      const parsedTampered = parseRoot(tampered);
      const tamperedVerdict = verifyTufThreshold(
        parsedTampered.envelope,
        parsedTampered.signed,
        parsedTampered.signed.roles.root,
        'root',
      );
      expect(tamperedVerdict.verified, algorithm).toBe(false);
      expect(tamperedVerdict.signatures.map((entry) => entry.status)).toEqual(['invalid', 'valid']);

      for (const length of [signatureBytes - 1, signatureBytes + 1]) {
        const wrongLength = makeFixture(algorithm, algorithm);
        wrongLength.rootEnvelope.signatures[0]!.sig = '00'.repeat(length);
        expectCode(() => parseRoot(wrongLength), 'TUF_SIGNATURE_INVALID');
      }
    }

    const wrongEd448Scheme = makeFixture('ed448', 'ed448');
    wrongEd448Scheme.rootKeys[0]!.key.scheme = 'ed25519';
    rekeyRoot(wrongEd448Scheme, wrongEd448Scheme.rootKeys[0]!, wrongEd448Scheme.rootKeys[0]!);
    expectCode(() => parseRoot(wrongEd448Scheme), 'TUF_KEY_ALGORITHM_INVALID');

    const wrongRsaScheme = makeFixture('rsa', 'rsa');
    wrongRsaScheme.rootKeys[0]!.key.scheme = 'rsassa-pss-sha384' as never;
    rekeyRoot(wrongRsaScheme, wrongRsaScheme.rootKeys[0]!, wrongRsaScheme.rootKeys[0]!);
    expectCode(() => parseRoot(wrongRsaScheme), 'TUF_KEY_ALGORITHM_INVALID');

    // Static 1024-bit public key verifies the 2048-bit modulus floor fails closed.
    const weakRsaPublicPem = `-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDRR7Pt0ytMX6sKOzxFABqvgyO1
YIX2yu50lD1ZhMijEMxBVepUhqJWSDgUIJc7rkXR4h/7QVAnmDKghThl3WLDJ0ML
OUdbgcFK6Vt3alazP3CBVDl2bsXf+NxskPBcTecjIMnVBEJ3N/4Wi/rmyN4jwD6Z
TynrXE1KxG6x7BB9kQIDAQAB
-----END PUBLIC KEY-----
`;
    const weakRsaFixture = makeFixture('rsa', 'rsa');
    const weakRsaId = computeTufKeyId(weakRsaFixture.rootKeys[0]!.key);
    weakRsaFixture.rootKeys[0]!.key.keyval['public'] = weakRsaPublicPem;
    weakRsaFixture.rootSigned.keys[weakRsaId] = weakRsaFixture.rootKeys[0]!.key;
    expectCode(() => parseRoot(weakRsaFixture), 'TUF_KEY_PUBLIC_INVALID');

    const wrongMlDsa44Scheme = makeFixture('ml-dsa-44', 'ml-dsa-44');
    wrongMlDsa44Scheme.rootKeys[0]!.key.scheme = 'ml-dsa-65';
    rekeyRoot(wrongMlDsa44Scheme, wrongMlDsa44Scheme.rootKeys[0]!, wrongMlDsa44Scheme.rootKeys[0]!);
    expectCode(() => parseRoot(wrongMlDsa44Scheme), 'TUF_KEY_ALGORITHM_INVALID');
  });

  it('requires ML-DSA FIPS 204 threshold counts when requirePqc is enabled', () => {
    const targetsKey = generateKey('ed25519');
    const classicalA = generateKey('ed25519');
    const pqcA = generateKey('ml-dsa-65');
    const pqcB = generateKey('ml-dsa-65');
    const targetsKeyId = computeTufKeyId(targetsKey.key);

    const rootFor = (
      roleKeys: GeneratedKey[],
      threshold: number,
      signers: GeneratedKey[],
    ) => {
      const signed = {
        _type: 'root',
        spec_version: '1.0.37',
        version: 1,
        expires: EXPIRES,
        keys: Object.fromEntries(
          [...roleKeys, targetsKey].map((entry) => [computeTufKeyId(entry.key), entry.key]),
        ),
        roles: {
          root: {
            keyids: roleKeys.map((entry) => computeTufKeyId(entry.key)),
            threshold,
          },
          targets: { keyids: [targetsKeyId], threshold: 1 },
        },
        signet: { profile: 'signet-root-targets-v1', repository_id: REPOSITORY_ID },
      } as TufRootSigned;
      const envelope: TufEnvelope<TufRootSigned> = {
        signed,
        signatures: signers.map((entry) => signatureFor(entry, signed)),
      };
      return parseTufMetadataDocument(JSON.stringify(envelope), REPOSITORY_ID, 'root');
    };

    const classical = rootFor([classicalA], 1, [classicalA]);
    expect(
      verifyTufThreshold(classical.envelope, classical.signed, classical.signed.roles.root, 'root')
        .verified,
    ).toBe(true);
    expectCode(
      () => verifyTufThreshold(
        classical.envelope,
        classical.signed,
        classical.signed.roles.root,
        'root',
        undefined,
        { requirePqc: true },
      ),
      'TUF_PQC_THRESHOLD_NOT_MET',
    );

    const mixedClassicalOnly = rootFor([classicalA, pqcA], 1, [classicalA]);
    expect(
      verifyTufThreshold(
        mixedClassicalOnly.envelope,
        mixedClassicalOnly.signed,
        mixedClassicalOnly.signed.roles.root,
        'root',
      ).verified,
    ).toBe(true);
    expectCode(
      () => verifyTufThreshold(
        mixedClassicalOnly.envelope,
        mixedClassicalOnly.signed,
        mixedClassicalOnly.signed.roles.root,
        'root',
        undefined,
        { requirePqc: true },
      ),
      'TUF_PQC_THRESHOLD_NOT_MET',
    );

    const mixedPqcOnly = rootFor([classicalA, pqcA], 1, [pqcA]);
    expect(
      verifyTufThreshold(
        mixedPqcOnly.envelope,
        mixedPqcOnly.signed,
        mixedPqcOnly.signed.roles.root,
        'root',
        undefined,
        { requirePqc: true },
      ),
    ).toMatchObject({
      verified: true,
      threshold: 1,
      valid_key_ids: [computeTufKeyId(pqcA.key)],
    });

    const mixedBothValid = rootFor([classicalA, pqcA], 1, [classicalA, pqcA]);
    expect(
      verifyTufThreshold(
        mixedBothValid.envelope,
        mixedBothValid.signed,
        mixedBothValid.signed.roles.root,
        'root',
        undefined,
        { requirePqc: true },
      ),
    ).toMatchObject({
      verified: true,
      valid_key_ids: [computeTufKeyId(classicalA.key), computeTufKeyId(pqcA.key)],
    });

    const mixedBelowPqcThreshold = rootFor([classicalA, pqcA], 2, [classicalA, pqcA]);
    expectCode(
      () => verifyTufThreshold(
        mixedBelowPqcThreshold.envelope,
        mixedBelowPqcThreshold.signed,
        mixedBelowPqcThreshold.signed.roles.root,
        'root',
        undefined,
        { requirePqc: true },
      ),
      'TUF_PQC_THRESHOLD_NOT_MET',
    );

    const pqcThresholdMet = rootFor([pqcA, pqcB], 2, [pqcA, pqcB]);
    expect(
      verifyTufThreshold(
        pqcThresholdMet.envelope,
        pqcThresholdMet.signed,
        pqcThresholdMet.signed.roles.root,
        'root',
        undefined,
        { requirePqc: true },
      ),
    ).toMatchObject({ verified: true, threshold: 2 });

    const invalidClassicalWithPqc = rootFor([classicalA, pqcA], 1, [classicalA, pqcA]);
    const tamperedSig = Buffer.from(invalidClassicalWithPqc.envelope.signatures[0]!.sig, 'hex');
    tamperedSig[tamperedSig.length - 1] = (tamperedSig[tamperedSig.length - 1]! ^ 0xff) & 0xff;
    invalidClassicalWithPqc.envelope.signatures[0]!.sig = tamperedSig.toString('hex');
    const invalidVerdict = verifyTufThreshold(
      invalidClassicalWithPqc.envelope,
      invalidClassicalWithPqc.signed,
      invalidClassicalWithPqc.signed.roles.root,
      'root',
      undefined,
      { requirePqc: true },
    );
    expect(invalidVerdict.verified).toBe(false);
    expect(invalidVerdict.signatures.map((entry) => entry.status)).toEqual(['invalid', 'valid']);

    const nonPqcTargets = makeFixture('ml-dsa-65', 'ed25519');
    const parsedRoot = parseRoot(nonPqcTargets);
    expect(
      verifyTufThreshold(
        parsedRoot.envelope,
        parsedRoot.signed,
        parsedRoot.signed.roles.root,
        'root',
        undefined,
        { requirePqc: true },
      ).verified,
    ).toBe(true);
    const parsedTargets = parseTargets(nonPqcTargets);
    expectCode(
      () => verifyTufThreshold(
        parsedTargets.envelope,
        parsedTargets.signed,
        nonPqcTargets.rootSigned.roles.targets,
        'targets',
        nonPqcTargets.rootSigned.keys,
        { requirePqc: true },
      ),
      'TUF_PQC_THRESHOLD_NOT_MET',
    );

    for (const algorithm of ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'] as const) {
      const pqcTargets = makeFixture(algorithm, algorithm);
      const pqcTargetsParsed = parseTargets(pqcTargets);
      expect(
        verifyTufThreshold(
          pqcTargetsParsed.envelope,
          pqcTargetsParsed.signed,
          pqcTargets.rootSigned.roles.targets,
          'targets',
          pqcTargets.rootSigned.keys,
          { requirePqc: true },
        ).verified,
      ).toBe(true);
    }

    expectCode(
      () => verifyTufThreshold(
        classical.envelope,
        classical.signed,
        classical.signed.roles.root,
        'root',
        undefined,
        { requirePqc: 'yes' as never },
      ),
      'TUF_OPTION_INVALID',
    );
  });
  it('defaults to PQC-required thresholds unless explicitly opted out', () => {
    const classical = parseRoot(makeFixture('ed25519', 'ed25519'));
    expectCode(
      () => verifyTufThresholdRaw(
        classical.envelope,
        classical.signed,
        classical.signed.roles.root,
        'root',
      ),
      'TUF_PQC_THRESHOLD_NOT_MET',
    );
    expect(
      verifyTufThresholdRaw(
        classical.envelope,
        classical.signed,
        classical.signed.roles.root,
        'root',
        undefined,
        { requirePqc: false },
      ).verified,
    ).toBe(true);
    const pqc = parseRoot(makeFixture('ml-dsa-65', 'ml-dsa-65'));
    expect(
      verifyTufThresholdRaw(
        pqc.envelope,
        pqc.signed,
        pqc.signed.roles.root,
        'root',
      ).verified,
    ).toBe(true);
  });
});

describe('TUF consistent snapshots and delegated targets', () => {
  it('accepts boolean consistent_snapshot values and rejects non-boolean values', () => {
    for (const value of [true, false]) {
      const fixture = makeFixture();
      fixture.rootSigned.consistent_snapshot = value;
      const parsed = parseRoot(fixture);
      expect(parsed.signed.consistent_snapshot).toBe(value);
    }
    for (const invalid of [1, 'true', null, {}]) {
      const fixture = makeFixture();
      (fixture.rootSigned as unknown as Record<string, unknown>)['consistent_snapshot'] = invalid;
      expectCode(() => parseRoot(fixture), 'TUF_CONSISTENT_SNAPSHOT_INVALID');
    }
  });

  it('parses bounded delegation keys, roles, and both path scopes while preserving extensions', () => {
    const fixture = makeFixture('ed25519', 'ed25519');
    const pathKey = generateKey('ed25519');
    const hashKey = generateKey('ecdsa');
    const pathKeyId = computeTufKeyId(pathKey.key);
    const hashKeyId = computeTufKeyId(hashKey.key);
    const targetPath = 'skill-publication.json';
    const hashPrefix = createHash('sha256').update(targetPath, 'utf8').digest('hex').slice(0, 8);
    fixture.targetsSigned['delegations'] = {
      keys: { [pathKeyId]: pathKey.key, [hashKeyId]: hashKey.key },
      roles: [
        {
          name: 'skill-targets',
          keyids: [pathKeyId],
          threshold: 1,
          terminating: false,
          paths: ['skill-*.json', 'skill-?.json'],
          extension: { preserved: true },
        },
        {
          name: 'hashed-targets',
          keyids: [hashKeyId],
          threshold: 1,
          terminating: true,
          path_hash_prefixes: [hashPrefix],
        },
      ],
      extension: 'preserved-delegations',
    };
    const parsed = parseTargets(fixture);
    expect(parsed.signed.delegations).toEqual(fixture.targetsSigned.delegations);
    const roles = parsed.signed.delegations!.roles;
    expect(tufDelegationMatchesPath(roles[0]!, targetPath)).toBe(true);
    expect(tufDelegationMatchesPath(roles[0]!, 'agent-publication.json')).toBe(false);
    expect(tufDelegationMatchesPath(roles[1]!, targetPath)).toBe(true);
    expect(tufDelegationMatchesPath(roles[1]!, 'other.json')).toBe(false);
    expect(tufDelegationPathMatches('skill-?.json', 'skill-a.json')).toBe(true);
    expect(tufDelegationPathMatches('skill-?.json', 'skill-ab.json')).toBe(false);
    expect(tufDelegationPathMatches('*', targetPath)).toBe(true);
    expect(tufDelegationPathMatches('*.*', targetPath)).toBe(true);
    expect(tufDelegationPathMatches('*.tgz', targetPath)).toBe(false);
    expect(tufDelegationPathMatches('a**b', 'ab')).toBe(true);

    const roleBound = makeFixture();
    roleBound.targetsSigned.signet['role_name'] = 'skill-targets';
    expect(parseTargets(roleBound).signed.signet.role_name).toBe('skill-targets');
    expect(isValidTufDelegatedRoleName('skill-targets')).toBe(true);
    for (const invalid of ['root', 'targets', 'snapshot', 'timestamp', 'mirrors', 'Bad', '-bad', 'a'.repeat(65), '']) {
      expect(isValidTufDelegatedRoleName(invalid)).toBe(false);
    }
  });

  it('rejects malformed delegations, role names, scopes, paths, and terminating flags', () => {
    const baseDelegation = () => {
      const fixture = makeFixture();
      const key = generateKey('ed25519');
      const keyid = computeTufKeyId(key.key);
      const delegations = {
        keys: { [keyid]: key.key },
        roles: [{
          name: 'skill-targets',
          keyids: [keyid],
          threshold: 1,
          terminating: false,
          paths: ['skill-*.json'],
        }],
      };
      fixture.targetsSigned['delegations'] = delegations as never;
      return { fixture, delegations, keyid };
    };

    const invalidValues = [
      ['missing keys', (d: Record<string, unknown>) => { delete d['keys']; }, 'TUF_DELEGATIONS_INVALID'],
      ['empty keys', (d: Record<string, unknown>) => { d['keys'] = {}; }, 'TUF_KEYS_INVALID'],
      ['empty roles', (d: Record<string, unknown>) => { d['roles'] = []; }, 'TUF_DELEGATIONS_INVALID'],
      ['roles not array', (d: Record<string, unknown>) => { d['roles'] = {}; }, 'TUF_DELEGATIONS_INVALID'],
    ] as const;
    for (const [, mutate, code] of invalidValues) {
      const { fixture, delegations } = baseDelegation();
      mutate(delegations as Record<string, unknown>);
      expectCode(() => parseTargets(fixture), code);
    }

    for (const [name, code] of [
      ['Bad', 'TUF_DELEGATION_ROLE_INVALID'],
      ['root', 'TUF_DELEGATION_ROLE_RESERVED'],
      ['targets', 'TUF_DELEGATION_ROLE_RESERVED'],
      ['snapshot', 'TUF_DELEGATION_ROLE_RESERVED'],
      ['timestamp', 'TUF_DELEGATION_ROLE_RESERVED'],
      ['mirrors', 'TUF_DELEGATION_ROLE_RESERVED'],
    ] as const) {
      const { fixture, delegations } = baseDelegation();
      (delegations.roles[0] as Record<string, unknown>)['name'] = name;
      expectCode(() => parseTargets(fixture), code);
    }

    const duplicate = baseDelegation();
    duplicate.delegations.roles.push({ ...duplicate.delegations.roles[0]! });
    expectCode(() => parseTargets(duplicate.fixture), 'TUF_DELEGATION_ROLE_DUPLICATE');

    const noScope = baseDelegation();
    delete (noScope.delegations.roles[0] as Record<string, unknown>)['paths'];
    expectCode(() => parseTargets(noScope.fixture), 'TUF_DELEGATION_SCOPE_INVALID');

    const bothScopes = baseDelegation();
    (bothScopes.delegations.roles[0] as Record<string, unknown>)['path_hash_prefixes'] = ['ab'];
    expectCode(() => parseTargets(bothScopes.fixture), 'TUF_DELEGATION_SCOPE_INVALID');

    const emptyPaths = baseDelegation();
    (emptyPaths.delegations.roles[0] as Record<string, unknown>)['paths'] = [];
    expectCode(() => parseTargets(emptyPaths.fixture), 'TUF_DELEGATION_SCOPE_INVALID');

    for (const pattern of ['a**b', '**a', 'a**', '***', 'dir//file', '/leading', 'trailing/', 'a..b', '.hidden', 'bad[', 'name.', 'a'.repeat(201), '*\\x']) {
      const badPattern = baseDelegation();
      (badPattern.delegations.roles[0] as Record<string, unknown>)['paths'] = [pattern];
      expectCode(() => parseTargets(badPattern.fixture), 'TUF_DELEGATION_PATH_INVALID');
    }

    const duplicatePath = baseDelegation();
    (duplicatePath.delegations.roles[0] as Record<string, unknown>)['paths'] = ['skill-*.json', 'skill-*.json'];
    expectCode(() => parseTargets(duplicatePath.fixture), 'TUF_DELEGATION_PATH_INVALID');

    for (const prefixes of [[], ['AB'], ['xyz'], ['a'.repeat(65)], ['ab', 'ab'], ['']]) {
      const badPrefix = baseDelegation();
      (badPrefix.delegations.roles[0] as Record<string, unknown>)['paths'] = undefined;
      (badPrefix.delegations.roles[0] as Record<string, unknown>)['path_hash_prefixes'] = prefixes;
      expectCode(() => parseTargets(badPrefix.fixture), 'TUF_DELEGATION_SCOPE_INVALID');
    }

    for (const terminating of [undefined, 'false', 1]) {
      const badTerminating = baseDelegation();
      if (terminating === undefined) delete (badTerminating.delegations.roles[0] as Record<string, unknown>)['terminating'];
      else (badTerminating.delegations.roles[0] as Record<string, unknown>)['terminating'] = terminating;
      expectCode(() => parseTargets(badTerminating.fixture), 'TUF_DELEGATION_TERMINATING_INVALID');
    }

    const undefinedRoleKey = baseDelegation();
    undefinedRoleKey.delegations.roles[0]!.keyids = ['12'.repeat(32)];
    expectCode(() => parseTargets(undefinedRoleKey.fixture), 'TUF_ROLE_KEY_UNDEFINED');

    const badThreshold = baseDelegation();
    badThreshold.delegations.roles[0]!.threshold = 2;
    expectCode(() => parseTargets(badThreshold.fixture), 'TUF_THRESHOLD_INVALID');

    const badRoleName = baseDelegation();
    badRoleName.fixture.targetsSigned.signet['role_name'] = 'root';
    expectCode(() => parseTargets(badRoleName.fixture), 'TUF_TARGET_METADATA_INVALID');
  });

  it('accepts delegated snapshot meta entries and rejects missing targets.json or invalid filenames', () => {
    const fixture = makeFixture();
    const snapshotKey = generateKey('ed25519');
    const snapshotKeyId = computeTufKeyId(snapshotKey.key);
    fixture.rootSigned.keys[snapshotKeyId] = snapshotKey.key;
    fixture.rootSigned.roles.snapshot = { keyids: [snapshotKeyId], threshold: 1 };
    const snapshotSigned = {
      _type: 'snapshot',
      spec_version: '1.0.37',
      version: 2,
      expires: EXPIRES,
      meta: {
        'targets.json': {
          version: fixture.targetsSigned.version,
          length: 123,
          hashes: { sha256: tufSignedSha256(fixture.targetsSigned) },
        },
        'skill-targets.json': {
          version: 1,
          length: 456,
          hashes: { sha256: 'ef'.repeat(32) },
        },
      },
      signet: {
        profile: 'signet-root-targets-v1',
        repository_id: REPOSITORY_ID,
        root_version: fixture.rootSigned.version,
        root_sha256: tufSignedSha256(fixture.rootSigned),
      },
    };
    const envelope = {
      signed: snapshotSigned,
      signatures: [signatureFor(snapshotKey, snapshotSigned)],
    };
    const parsed = parseTufMetadataDocument(JSON.stringify(envelope), REPOSITORY_ID, 'snapshot');
    expect(parsed.signed.meta['skill-targets.json']).toMatchObject({
      version: 1,
      length: 456,
      hashes: { sha256: 'ef'.repeat(32) },
    });

    for (const [mutate, code] of [
      [(meta: Record<string, unknown>) => { delete meta['targets.json']; }, 'TUF_SNAPSHOT_META_INVALID'],
      [(meta: Record<string, unknown>) => { meta['root.json'] = meta['targets.json']; }, 'TUF_SNAPSHOT_META_INVALID'],
      [(meta: Record<string, unknown>) => { meta['../bad.json'] = meta['targets.json']; }, 'TUF_SNAPSHOT_META_INVALID'],
      [(meta: Record<string, unknown>) => { meta['skill-targets'] = meta['targets.json']; }, 'TUF_SNAPSHOT_META_INVALID'],
      [(meta: Record<string, unknown>) => {
        for (let index = 0; index < TUF_METADATA_LIMITS.max_snapshot_meta_entries; index += 1) {
          meta[`role-${index}.json`] = meta['targets.json'];
        }
      }, 'TUF_SNAPSHOT_META_INVALID'],
    ] as const) {
      const bad = structuredClone(envelope) as unknown as { signed: { meta: Record<string, unknown> } };
      mutate(bad.signed.meta);
      expectCode(
        () => parseTufMetadataDocument(JSON.stringify(bad), REPOSITORY_ID, 'snapshot'),
        code,
      );
    }
  });
});

describe('TUF target and expiry validation', () => {
  it('matches the shared TUF path and glob vectors and hash-prefixed basename layout', () => {
    const vectors = JSON.parse(
      readFileSync(
        new URL('../../../../security/tuf-path-vectors/vectors.json', import.meta.url),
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
      expect(tufDelegationPathMatches(sample.pattern, sample.path), `${sample.pattern} ${sample.path}`).toBe(sample.match);
    }
    const sha = 'ab'.repeat(32);
    expect(tufConsistentTargetFilename(sha, 'file.txt')).toBe(`${sha}.file.txt`);
    expect(tufConsistentTargetFilename(sha, 'dir/sub/file.txt')).toBe(`dir/sub/${sha}.file.txt`);
  });

  it('accepts canonical nested target paths and delegation globs', () => {
    const fixture = makeFixture();
    const target = fixture.targetsSigned.targets['fixture.skill.json']!;
    fixture.targetsSigned.targets = { 'dir/sub/skill.json': target };
    fixture.targetsSigned['delegations'] = {
      keys: {},
      roles: [{
        name: 'nested-role',
        keyids: [],
        threshold: 1,
        terminating: false,
        paths: ['dir/**/*.json', '**/skill-?.json'],
      }],
    } as never;
    // Empty delegation keys are invalid; build a real one-role fixture instead.
    const key = generateKey('ed25519');
    const keyid = computeTufKeyId(key.key);
    fixture.targetsSigned['delegations'] = {
      keys: { [keyid]: key.key },
      roles: [{
        name: 'nested-role',
        keyids: [keyid],
        threshold: 1,
        terminating: false,
        paths: ['dir/**/*.json', '**/skill-?.json'],
      }],
    } as never;
    expect(parseTargets(fixture).signed.targets['dir/sub/skill.json']).toBeDefined();
  });

  it.each([
    '../escape', '/absolute', 'dir//file', 'dir/', 'dir\\file', '.hidden', 'a..b', 'name.',
    'CON', 'aux.txt', 'dir/CON', 'has space', 'has\0nul', '%2e%2e', 'a'.repeat(201),
    'a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q',
  ])('rejects unsafe or ambiguous target path %j', (path) => {
    const fixture = makeFixture();
    const target = fixture.targetsSigned.targets['fixture.skill.json']!;
    fixture.targetsSigned.targets = { [path]: target };
    expectCode(() => parseTargets(fixture), 'TUF_TARGET_PATH_INVALID');
  });

  it('validates target hash, length, custom publication metadata, and artifact bounds', () => {
    const hash = makeFixture();
    hash.targetsSigned.targets['fixture.skill.json']!.hashes['sha256'] = 'ab'.repeat(31);
    expectCode(() => parseTargets(hash), 'TUF_HASH_INVALID');

    const extensionHash = makeFixture();
    extensionHash.targetsSigned.targets['fixture.skill.json']!.hashes['extension_hash'] = 'AB'.repeat(32);
    expectCode(() => parseTargets(extensionHash), 'TUF_HASH_INVALID');

    const length = makeFixture();
    length.targetsSigned.targets['fixture.skill.json']!.length = -1;
    expectCode(() => parseTargets(length), 'TUF_TARGET_INVALID');

    for (const custom of [
      { entity_type: 'PUBLICATION' },
      { publication_version: 0 },
      { publication_urn: 'not-a-publication-urn' },
      { publication_urn: 'urn:sg:agent-version:agent:fixture@v1' },
      { publication_envelope_sha256: 'ab' },
      { artifact_sha256: [SHA256_DIGEST, SHA256_DIGEST] },
      { artifact_sha256: Array.from({ length: TUF_METADATA_LIMITS.max_target_artifact_digests + 1 }, (_, index) => index.toString(16).padStart(64, '0')) },
      { repository_id: 'other-repository' },
    ]) {
      const metadata = makeFixture();
      Object.assign(metadata.targetsSigned.targets['fixture.skill.json']!.custom.signet, custom);
      expectCode(
        () => parseTargets(metadata),
        custom.repository_id === 'other-repository' ? 'TUF_REPOSITORY_MISMATCH' : 'TUF_TARGET_METADATA_INVALID',
      );
    }
  });

  it('parses expiry strictly and treats the expiry instant as expired', () => {
    expect(parseTufExpiry('2028-02-29T23:59:59Z').toISOString()).toBe('2028-02-29T23:59:59.000Z');
    expect(isTufMetadataExpired('2030-01-01T00:00:00Z', new Date('2030-01-01T00:00:00Z'))).toBe(true);
    expect(isTufMetadataExpired('2030-01-01T00:00:00Z', new Date('2029-12-31T23:59:59.999Z'))).toBe(false);
    expect(isTufMetadataExpired('2030-01-01T00:00:00Z', new Date('2030-01-01T00:00:00.001Z'))).toBe(true);

    for (const value of [
      '2029-02-29T00:00:00Z',
      '2026-04-31T00:00:00Z',
      '2026-01-01T24:00:00Z',
      '2026-01-01T00:00:60Z',
      '2026-01-01T00:00:00',
      '2026-01-01T00:00:00+00:00',
      '2026-01-01T00:00:00.000Z',
      '2026-1-01T00:00:00Z',
      '2026-01-01',
    ]) {
      expectCode(() => parseTufExpiry(value), 'TUF_EXPIRES_INVALID');
      const fixture = makeFixture();
      fixture.rootSigned.expires = value;
      expectCode(() => parseRoot(fixture), 'TUF_EXPIRES_INVALID');
    }
  });
});


describe('external standard TUF updater compatibility posture', () => {
  const base = () => {
    const fixture = makeFixture('ed25519', 'ed25519');
    const root: TufRootSigned = {
      ...fixture.rootSigned,
      roles: {
        ...fixture.rootSigned.roles,
        snapshot: { keyids: fixture.rootSigned.roles.targets.keyids, threshold: 1 },
        timestamp: { keyids: fixture.rootSigned.roles.root.keyids, threshold: 1 },
      },
    };
    return {
      repository_id: REPOSITORY_ID,
      consistent_snapshot: true,
      root,
      keys: Object.values(root.keys),
      root_valid: true,
      targets_valid: true,
      snapshot_valid: true,
      timestamp_valid: true,
      canonicalization_compatible: true,
    };
  };

  it('reports compatible repositories with standard roles, keys, and layout paths', () => {
    expect(assessTufExternalUpdaterCompatibility(base())).toEqual({
      compatible: true,
      blockers: [],
      metadata_base_path: `/v1/tuf/repositories/${REPOSITORY_ID}/repository/metadata/`,
      target_base_path: `/v1/tuf/repositories/${REPOSITORY_ID}/repository/targets/`,
      target_filename_style: 'hash_prefixed_basename',
    });
    expect(assessTufExternalUpdaterCompatibility({
      ...base(),
      consistent_snapshot: false,
    }).target_filename_style).toBe('logical_path');
  });

  it('reports standard-root, key-algorithm, and validity blockers deterministically', () => {
    const withMirrors = base();
    withMirrors.root.roles.mirrors = { keyids: withMirrors.root.roles.targets.keyids, threshold: 1 };
    expect(assessTufExternalUpdaterCompatibility(withMirrors).blockers).toEqual(['mirrors_role_present']);

    const extensionMirrors = base();
    extensionMirrors.root.signet.mirrors_role = {
      keyids: extensionMirrors.root.roles.targets.keyids,
      threshold: 1,
    };
    expect(assessTufExternalUpdaterCompatibility(extensionMirrors)).toMatchObject({
      compatible: true,
      blockers: [],
    });

    const missingRoles = base();
    delete missingRoles.root.roles.snapshot;
    delete missingRoles.root.roles.timestamp;
    expect(assessTufExternalUpdaterCompatibility(missingRoles).blockers).toEqual([
      'missing_snapshot_timestamp_roles',
    ]);

    const supportedPem = base();
    supportedPem.keys = [
      ...supportedPem.keys,
      { keytype: 'ecdsa', scheme: 'ecdsa-sha2-nistp384', keyval: { public: 'ignored' } },
      { keytype: 'rsa', scheme: 'rsassa-pss-sha256', keyval: { public: 'ignored' } },
      { keytype: 'ml-dsa', scheme: 'ml-dsa-44/1', keyval: { public: 'ignored' } },
      { keytype: 'ml-dsa', scheme: 'ml-dsa-65/1', keyval: { public: 'ignored' } },
      { keytype: 'ml-dsa', scheme: 'ml-dsa-87/1', keyval: { public: 'ignored' } },
    ] as TufKey[];
    expect(assessTufExternalUpdaterCompatibility(supportedPem)).toMatchObject({
      compatible: true,
      blockers: [],
    });

    const unsupportedKeys = [
      { keytype: 'ed448', scheme: 'ed448', keyval: { public: 'ignored' } },
      { keytype: 'ml-dsa-65', scheme: 'ml-dsa-65', keyval: { public: 'ignored' } },
      { keytype: 'ml-dsa', scheme: 'ml-dsa-65/2', keyval: { public: 'ignored' } },
      { keytype: 'ecdsa', scheme: 'ecdsa-sha2-nistp256', keyval: { public: 'ignored' } },
    ] as unknown as TufKey[];
    for (const unsupported of unsupportedKeys) {
      const unsupportedKey = base();
      unsupportedKey.keys = [...unsupportedKey.keys, unsupported];
      expect(assessTufExternalUpdaterCompatibility(unsupportedKey).blockers).toEqual([
        'unsupported_key_algorithm',
      ]);
    }

    expect(assessTufExternalUpdaterCompatibility({
      ...base(),
      canonicalization_compatible: false,
    }).blockers).toEqual(['canonicalization_incompatible']);
    expect(assessTufExternalUpdaterCompatibility({
      ...base(),
      root_valid: false,
    }).blockers).toEqual(['root_invalid']);
    expect(assessTufExternalUpdaterCompatibility({
      ...base(),
      targets_valid: false,
    }).blockers).toEqual(['targets_invalid']);
    expect(assessTufExternalUpdaterCompatibility({
      ...base(),
      snapshot_valid: false,
      timestamp_valid: false,
    }).blockers).toEqual(['snapshot_invalid', 'timestamp_invalid']);
  });
});

describe('external standard TUF updater fixture corpus', () => {
  const fixture = JSON.parse(
    readFileSync(
      new URL('../../../../security/tuf-interop-vectors/external-updater-fixtures.json', import.meta.url),
      'utf8',
    ),
  ) as {
    repository_id: string;
    releases: Record<string, {
      root: { text: string };
      targets: { text: string };
      delegated: Record<string, { text: string }>;
      snapshot: { text: string };
      timestamp: { text: string };
      mirrors: { text: string };
    }>;
  };

  it('parses and verifies Signet-profile metadata with a standard external updater role set', () => {
    for (const version of ['1', '2'] as const) {
      const release = fixture.releases[version]!;
      const root = parseTufMetadataBytes(
        Buffer.from(release.root.text, 'utf8'),
        fixture.repository_id,
        'root',
      );
      const targets = parseTufMetadataBytes(
        Buffer.from(release.targets.text, 'utf8'),
        fixture.repository_id,
        'targets',
      );
      const snapshot = parseTufMetadataBytes(
        Buffer.from(release.snapshot.text, 'utf8'),
        fixture.repository_id,
        'snapshot',
      );
      const timestamp = parseTufMetadataBytes(
        Buffer.from(release.timestamp.text, 'utf8'),
        fixture.repository_id,
        'timestamp',
      );
      const delegated = parseTufMetadataBytes(
        Buffer.from(release.delegated['skill-targets']!.text, 'utf8'),
        fixture.repository_id,
        'targets',
      );
      expect(Object.keys(root.signed.roles).sort()).toEqual(['root', 'snapshot', 'targets', 'timestamp']);
      expect(root.signed.roles.mirrors).toBeUndefined();
      const mirrorsRole = tufRootMirrorsRoleDefinition(root.signed);
      expect(mirrorsRole).toBeDefined();
      expect(
        verifyTufThreshold(
          root.envelope,
          root.signed,
          root.signed.roles.root,
          'root',
          root.signed.keys,
          { requirePqc: false },
        ).verified,
      ).toBe(true);
      const mirrors = parseTufMetadataBytes(
        Buffer.from(release.mirrors.text, 'utf8'),
        fixture.repository_id,
        'mirrors',
      );
      expect(
        verifyTufThreshold(
          mirrors.envelope,
          mirrors.signed,
          mirrorsRole!,
          'mirrors',
          root.signed.keys,
          { requirePqc: false },
        ).verified,
      ).toBe(true);
      expect(
        verifyTufThreshold(
          targets.envelope,
          targets.signed,
          root.signed.roles.targets,
          'targets',
          root.signed.keys,
          { requirePqc: false },
        ).verified,
      ).toBe(true);
      expect(
        verifyTufThreshold(
          snapshot.envelope,
          snapshot.signed,
          root.signed.roles.snapshot!,
          'snapshot',
          root.signed.keys,
          { requirePqc: false },
        ).verified,
      ).toBe(true);
      expect(
        verifyTufThreshold(
          timestamp.envelope,
          timestamp.signed,
          root.signed.roles.timestamp!,
          'timestamp',
          root.signed.keys,
          { requirePqc: false },
        ).verified,
      ).toBe(true);
      const delegation = targets.signed.delegations!.roles.find((role) => role.name === 'skill-targets')!;
      expect(
        verifyTufThreshold(
          delegated.envelope,
          delegated.signed,
          delegation,
          'targets',
          targets.signed.delegations!.keys,
          { requirePqc: false },
        ).verified,
      ).toBe(true);
      expect(assessTufExternalUpdaterCompatibility({
        repository_id: fixture.repository_id,
        consistent_snapshot: true,
        root: root.signed,
        keys: [
          ...Object.values(root.signed.keys),
          ...Object.values(targets.signed.delegations!.keys),
        ],
        root_valid: true,
        targets_valid: true,
        snapshot_valid: true,
        timestamp_valid: true,
        canonicalization_compatible: true,
      }).compatible).toBe(true);
    }
  });
});

describe('external standard TUF updater PEM-key fixture corpus', () => {
  const fixture = JSON.parse(
    readFileSync(
      new URL('../../../../security/tuf-interop-vectors/external-updater-pem-fixtures.json', import.meta.url),
      'utf8',
    ),
  ) as {
    repository_id: string;
    releases: Record<string, {
      root: { text: string };
      targets: { text: string };
      delegated: Record<string, { text: string }>;
      snapshot: { text: string };
      timestamp: { text: string };
    }>;
  };

  it('verifies standard-canonical P-384/RSA metadata and rejects P-256 keys', () => {
    for (const version of ['1', '2'] as const) {
      const release = fixture.releases[version]!;
      const root = parseTufMetadataBytes(
        Buffer.from(release.root.text, 'utf8'),
        fixture.repository_id,
        'root',
      );
      const targets = parseTufMetadataBytes(
        Buffer.from(release.targets.text, 'utf8'),
        fixture.repository_id,
        'targets',
      );
      const snapshot = parseTufMetadataBytes(
        Buffer.from(release.snapshot.text, 'utf8'),
        fixture.repository_id,
        'snapshot',
      );
      const timestamp = parseTufMetadataBytes(
        Buffer.from(release.timestamp.text, 'utf8'),
        fixture.repository_id,
        'timestamp',
      );
      const delegated = parseTufMetadataBytes(
        Buffer.from(release.delegated['skill-targets']!.text, 'utf8'),
        fixture.repository_id,
        'targets',
      );
      const keyPairs = new Set(
        Object.values(root.signed.keys).map((key) => `${key.keytype}/${key.scheme}`),
      );
      expect(keyPairs).toContain('ecdsa/ecdsa-sha2-nistp384');
      expect(keyPairs).toContain('rsa/rsassa-pss-sha256');
      expect(keyPairs).not.toContain('ecdsa/ecdsa-sha2-nistp256');
      const checks = [
        [root.envelope, root.signed, root.signed.roles.root, 'root', root.signed.keys],
        [targets.envelope, targets.signed, root.signed.roles.targets, 'targets', root.signed.keys],
        [snapshot.envelope, snapshot.signed, root.signed.roles.snapshot!, 'snapshot', root.signed.keys],
        [timestamp.envelope, timestamp.signed, root.signed.roles.timestamp!, 'timestamp', root.signed.keys],
        [
          delegated.envelope,
          delegated.signed,
          targets.signed.delegations!.roles.find((role) => role.name === 'skill-targets')!,
          'targets',
          targets.signed.delegations!.keys,
        ],
      ] as const;
      for (const [index, [envelope, signed, roleDefinition, role, keys]] of checks.entries()) {
        expect(
          verifyTufThreshold(envelope, signed, roleDefinition, role, keys, { requirePqc: false }).verified,
        ).toBe(true);
        expect(
          verifyTufThreshold(envelope, signed, roleDefinition, role, keys, {
            requirePqc: false,
            canonicalization: 'securesystemslib',
          }).verified,
        ).toBe(true);
        expect(
          verifyTufThreshold(envelope, signed, roleDefinition, role, keys, {
            requirePqc: false,
            canonicalization: 'jcs',
          }).verified,
        ).toBe(index >= 2);
      }
    }
  });

  it('reports P-256 as externally unsupported and JCS-only metadata as canonicalization-incompatible', () => {
    const fixture = makeFixture('ecdsa-p384', 'ecdsa-p384');
    const root: TufRootSigned = {
      ...fixture.rootSigned,
      roles: {
        ...fixture.rootSigned.roles,
        snapshot: { keyids: fixture.rootSigned.roles.targets.keyids, threshold: 1 },
        timestamp: { keyids: fixture.rootSigned.roles.root.keyids, threshold: 1 },
      },
    };
    const assessment = assessTufExternalUpdaterCompatibility({
      repository_id: REPOSITORY_ID,
      consistent_snapshot: true,
      root,
      keys: Object.values(root.keys),
      root_valid: true,
      targets_valid: true,
      snapshot_valid: true,
      timestamp_valid: true,
      canonicalization_compatible: false,
    });
    expect(assessment.blockers).toEqual(['canonicalization_incompatible']);
  });
});

describe('external python-tuf interoperability fixture corpus (core parser/verifier)', () => {
  const fixtures = JSON.parse(
    readFileSync(
      new URL('../../../../security/tuf-interop-vectors/fixtures.json', import.meta.url),
      'utf8',
    ),
  ) as {
    repository_id: string;
    root_rotation: Record<string, { text: string; sha256: string }>;
    malformed: Record<string, { text: string }>;
    expected: Record<string, unknown>;
  };
  const repo = fixtures.root_rotation as Record<string, { text: string; sha256: string }>;

  it('parses and threshold-verifies externally generated roles, delegated metadata, and nested target paths', () => {
    const repositoryId = fixtures.repository_id;
    const root1 = parseTufMetadataBytes(
      Buffer.from(repo.root1!.text, 'utf8'),
      repositoryId,
      'root',
    );
    const root2 = parseTufMetadataBytes(
      Buffer.from(repo.root2!.text, 'utf8'),
      repositoryId,
      'root',
    );
    for (const [parsed, roleKey] of [
      [root1, 'root'],
      [root2, 'root'],
    ] as const) {
      expect(parsed.signed.version).toBe(roleKey === 'root' && parsed === root1 ? 1 : 2);
      expect(parsed.signed.consistent_snapshot).toBe(true);
      expect(parsed.signed.roles.mirrors?.threshold).toBe(1);
      expect(
        verifyTufThreshold(
          parsed.envelope,
          parsed.signed,
          parsed.signed.roles.root,
          'root',
          parsed.signed.keys,
          { requirePqc: false },
        ).verified,
      ).toBe(true);
    }
    expect(root1.signed.signet.repository_id).toBe(repositoryId);
    expect((fixtures.expected['root_rotation'] as { checks: Record<string, boolean> }).checks.not_expired).toBe(true);

    for (const version of ['1', '2'] as const) {
      const root = version === '1' ? root1 : root2;
      const targets = parseTufMetadataBytes(
        Buffer.from(repo[`targets${version}`]!.text, 'utf8'),
        repositoryId,
        'targets',
      );
      const snapshot = parseTufMetadataBytes(
        Buffer.from(repo[`snapshot${version}`]!.text, 'utf8'),
        repositoryId,
        'snapshot',
      );
      const timestamp = parseTufMetadataBytes(
        Buffer.from(repo[`timestamp${version}`]!.text, 'utf8'),
        repositoryId,
        'timestamp',
      );
      const mirrors = parseTufMetadataBytes(
        Buffer.from(repo[`mirrors${version}`]!.text, 'utf8'),
        repositoryId,
        'mirrors',
      );
      expect(
        verifyTufThreshold(
          targets.envelope,
          targets.signed,
          root.signed.roles.targets,
          'targets',
          root.signed.keys,
          { requirePqc: false },
        ).verified,
      ).toBe(true);
      expect(
        verifyTufThreshold(
          snapshot.envelope,
          snapshot.signed,
          root.signed.roles.snapshot!,
          'snapshot',
          root.signed.keys,
          { requirePqc: false },
        ).verified,
      ).toBe(true);
      expect(
        verifyTufThreshold(
          timestamp.envelope,
          timestamp.signed,
          root.signed.roles.timestamp!,
          'timestamp',
          root.signed.keys,
          { requirePqc: false },
        ).verified,
      ).toBe(true);
      expect(
        verifyTufThreshold(
          mirrors.envelope,
          mirrors.signed,
          root.signed.roles.mirrors!,
          'mirrors',
          root.signed.keys,
          { requirePqc: false },
        ).verified,
      ).toBe(true);
      expect(Object.keys(targets.signed.targets)).toContain('plain/top.json');
      expect(snapshot.signed.meta['skill-targets.json']).toBeDefined();
      const delegated = parseTufMetadataBytes(
        Buffer.from(repo[`delegated${version}`]!.text, 'utf8'),
        repositoryId,
        'targets',
      );
      const delegation = targets.signed.delegations!;
      expect(Object.keys(delegated.signed.targets).sort()).toEqual([
        'delegated/file.json',
        'nested/dir/skill-publication.json',
      ]);
      expect(delegated.signed.signet.role_name).toBe('skill-targets');
      const roleDefinition = delegation.roles.find((role) => role.name === 'skill-targets')!;
      expect(
        verifyTufThreshold(
          delegated.envelope,
          delegated.signed,
          roleDefinition,
          'targets',
          delegation.keys,
          { requirePqc: false },
        ).verified,
      ).toBe(true);
    }
    expectCode(
      () =>
        parseTufMetadataBytes(
          Buffer.from(fixtures.malformed['targets_invalid_json']!.text, 'utf8'),
          repositoryId,
          'targets',
        ),
      'TUF_DOCUMENT_JSON_INVALID',
    );
  });
});

describe('standard canonical JSON compatibility', () => {
  it('rejects unpaired surrogate code units and accepts valid pairs', () => {
    expect(() => standardCanonicalJsonString({ value: '\ud800' })).toThrow(
      /unpaired surrogate/,
    );
    expect(() => standardCanonicalJsonString({ '\udc00': true })).toThrow(
      /unpaired surrogate/,
    );
    expect(standardCanonicalJsonString({ value: '\u{1f600}' })).toBe('{"value":"\u{1f600}"}');
  });

  it('sorts keys by Unicode code point and escapes only quote and backslash', () => {
    expect(standardCanonicalJsonString({ '\ue000': 1, '\u{10000}': 2 })).toBe(
      '{"\ue000":1,"\u{10000}":2}',
    );
    const raw = 'line1\nline2"\\\u0001';
    const encoded = standardCanonicalJsonString({ a: raw });
    expect(encoded).toContain('\n');
    expect(encoded).not.toContain('\\n');
    expect(encoded).toContain('\u0001');
    expect(encoded).not.toContain('\\u0001');
    expect(encoded).toContain('\\"');
    expect(encoded).toContain('\\\\');
    expect(() => standardCanonicalJsonString({ n: 1.5 })).toThrow(/safe integer/);
    expect(() => standardCanonicalJsonString({ n: Number.MAX_SAFE_INTEGER + 1 })).toThrow(
      /safe integer/,
    );
  });

  it('derives standard key IDs from keytype, scheme, and keyval only', () => {
    const { key } = generateKey('ed25519');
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
    expect(parseTufKeyMaterial(key).standard_keyid).toBe(expected);
    const extensionChanged = { ...key, extension: { source: 'changed' } };
    expect(parseTufKeyMaterial(extensionChanged).standard_keyid).toBe(expected);
    expect(computeStandardTufKeyId(extensionChanged)).toBe(expected);
  });

  it('treats non-integer numeric lexemes as JCS-only for threshold verification', () => {
    const fixture = makeFixture('ed25519', 'ed25519');
    const original = JSON.stringify(fixture.rootEnvelope);
    const mutated = original.replace('"version":7', '"version":7.0');
    expect(mutated).not.toBe(original);
    const parsed = parseTufMetadataDocument(mutated, REPOSITORY_ID, 'root');
    expect(parsed.signed.version).toBe(7);
    expect(
      verifyTufThreshold(
        parsed.envelope,
        parsed.signed,
        parsed.signed.roles.root,
        'root',
        parsed.signed.keys,
        { requirePqc: false, canonicalization: 'jcs' },
      ).verified,
    ).toBe(true);
    expect(() =>
      verifyTufThreshold(
        parsed.envelope,
        parsed.signed,
        parsed.signed.roles.root,
        'root',
        parsed.signed.keys,
        { requirePqc: false, canonicalization: 'securesystemslib' },
      ),
    ).toThrowError(expect.objectContaining({ code: 'TUF_SIGNED_INVALID' }));
    expect(
      verifyTufThreshold(
        parsed.envelope,
        parsed.signed,
        parsed.signed.roles.root,
        'root',
        parsed.signed.keys,
        { requirePqc: false },
      ).verified,
    ).toBe(true);
  });
});


describe('external standard TUF updater TAP21 ML-DSA fixture corpus', () => {
  it('verifies TAP21 ml-dsa prehashed signatures and counts them as PQC', () => {
    const fixtures = JSON.parse(
      readFileSync(
        new URL('../../../../security/tuf-interop-vectors/external-updater-tap21-fixtures.json', import.meta.url),
        'utf8',
      ),
    ) as {
      repository_id: string;
      releases: Record<string, {
        root: { text: string };
        targets: { text: string };
        snapshot: { text: string };
        timestamp: { text: string };
        delegated: Record<string, { text: string }>;
      }>;
    };
    const repositoryId = fixtures.repository_id;
    for (const version of ['1', '2'] as const) {
      const release = fixtures.releases[version]!;
      const root = parseTufMetadataBytes(
        Buffer.from(release.root.text, 'utf8'),
        repositoryId,
        'root',
      );
      const targets = parseTufMetadataBytes(
        Buffer.from(release.targets.text, 'utf8'),
        repositoryId,
        'targets',
      );
      const snapshot = parseTufMetadataBytes(
        Buffer.from(release.snapshot.text, 'utf8'),
        repositoryId,
        'snapshot',
      );
      const timestamp = parseTufMetadataBytes(
        Buffer.from(release.timestamp.text, 'utf8'),
        repositoryId,
        'timestamp',
      );
      const delegated = parseTufMetadataBytes(
        Buffer.from(release.delegated['skill-targets']!.text, 'utf8'),
        repositoryId,
        'targets',
      );
      expect(
        verifyTufThreshold(
          root.envelope,
          root.signed,
          root.signed.roles.root,
          'root',
          root.signed.keys,
          { requirePqc: true },
        ).verified,
      ).toBe(true);
      expect(
        verifyTufThreshold(
          targets.envelope,
          targets.signed,
          root.signed.roles.targets,
          'targets',
          root.signed.keys,
          { requirePqc: true },
        ).verified,
      ).toBe(true);
      expect(
        verifyTufThreshold(
          snapshot.envelope,
          snapshot.signed,
          root.signed.roles.snapshot!,
          'snapshot',
          root.signed.keys,
          { requirePqc: true },
        ).verified,
      ).toBe(true);
      expect(
        verifyTufThreshold(
          timestamp.envelope,
          timestamp.signed,
          root.signed.roles.timestamp!,
          'timestamp',
          root.signed.keys,
          { requirePqc: true },
        ).verified,
      ).toBe(true);
      const delegation = targets.signed.delegations!;
      expect(
        verifyTufThreshold(
          delegated.envelope,
          delegated.signed,
          delegation.roles.find((role) => role.name === 'skill-targets')!,
          'targets',
          delegation.keys,
          { requirePqc: true },
        ).verified,
      ).toBe(true);
    }
  });

  it('rejects native and TAP21 ML-DSA keytype/scheme mismatches', () => {
    const fixture = JSON.parse(
      readFileSync(
        new URL('../../../../security/tuf-interop-vectors/external-updater-tap21-fixtures.json', import.meta.url),
        'utf8',
      ),
    ) as { repository_id: string; releases: Record<string, { root: { text: string } }> };
    const parsed = JSON.parse(fixture.releases['1']!.root.text) as {
      signed: TufRootSigned;
      signatures: unknown[];
    };
    const keyId = Object.keys(parsed.signed.keys)[0]!;
    const tap21Key = parsed.signed.keys[keyId]!;
    const withNativeKeytype = structuredClone(parsed) as { signed: TufRootSigned };
    withNativeKeytype.signed.keys[keyId] = {
      ...tap21Key,
      keytype: 'ml-dsa-44',
      scheme: 'ml-dsa-44/1',
    } as TufKey;
    expectCode(
      () =>
        parseTufMetadataDocument(
          JSON.stringify(withNativeKeytype),
          fixture.repository_id,
          'root',
        ),
      'TUF_KEY_ALGORITHM_INVALID',
    );
    for (const scheme of ['ml-dsa-65', 'constructor', 'toString', '__proto__']) {
      const withBadTapScheme = structuredClone(parsed) as { signed: TufRootSigned };
      withBadTapScheme.signed.keys[keyId] = {
        ...tap21Key,
        scheme,
      } as TufKey;
      expectCode(
        () =>
          parseTufMetadataDocument(
            JSON.stringify(withBadTapScheme),
            fixture.repository_id,
            'root',
          ),
        'TUF_KEY_ALGORITHM_INVALID',
      );
    }
  });
});
