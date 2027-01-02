import { createHash, generateKeyPairSync } from 'node:crypto';
import { expect, it } from 'vitest';
import { computeMerkleRoot, rfc6962LeafHash } from '../../../tessera-sidecar/src/log.js';
import { NativeLog } from '../../../tessera-sidecar/src/native-log.js';
import { createFakeS3 } from './support/native-sidecar.js';

function request(record: string) {
  return {
    logId: 'log', requestId: record, record, recordKey: `requests/log/${record}`,
    recordSha256: createHash('sha256').update(record).digest('hex'), createdAt: '2026-01-01T00:00:00Z',
  };
}

it('orders concurrent replica appends and replays each request once', async () => {
  const s3 = createFakeS3();
  const replica = () => new NativeLog(s3, 'bucket', 'tiles', 'requests');
  const records = ['a', 'b', 'c', 'a', 'd', 'b', 'e'];
  for (const record of records) s3.objects.set('bucket/' + request(record).recordKey, Buffer.from(record));
  const results = await Promise.all(records.map((record) => replica().append(request(record))));
  const leaves = await replica().listLeaves('log');
  expect(leaves).toHaveLength(5);
  const hashes = leaves.map((leaf) => rfc6962LeafHash(leaf.request_id));
  results.forEach(({ state, entryIndex }, i) => {
    expect(leaves[entryIndex]?.request_id).toBe(records[i]);
    expect(state.tree_size).toBeGreaterThan(entryIndex);
    expect(state.root_hash).toBe(computeMerkleRoot(hashes.slice(0, state.tree_size)).toString('hex'));
  });
  expect(await replica().readState('log')).toMatchObject({ tree_size: 5, root_hash: computeMerkleRoot(hashes).toString('hex') });
  await expect(replica().append({ ...request('other'), requestId: 'a' })).rejects.toThrow(/request/i);
});

it('serves the committed prefix and recovers an interrupted checkpoint on another replica', async () => {
  const s3 = createFakeS3();
  const log = new NativeLog(s3, 'bucket', 'tiles', 'requests');
  await log.append(request('a'));
  const { send } = s3;
  s3.send = async (command) => {
    if (command.constructor.name === 'PutObjectCommand' && command.input.Key?.endsWith('/state.json')) {
      throw new Error('Interrupted checkpoint.');
    }
    return send(command);
  };
  s3.objects.set('bucket/requests/log/b', Buffer.from('b'));
  await expect(log.append(request('b'))).rejects.toThrow('Interrupted checkpoint.');
  expect(await log.hashTile('log', 0, 0, 1)).toEqual(rfc6962LeafHash('a'));
  s3.send = send;
  const other = new NativeLog(s3, 'bucket', 'tiles', 'requests');
  expect((await other.append(request('c'))).entryIndex).toBe(2);
  expect((await log.append(request('b'))).entryIndex).toBe(1);
  expect((await log.readState('log'))?.tree_size).toBe(3);
});

it('refuses to checkpoint an interrupted leaf without its matching staged record', async () => {
  const s3 = createFakeS3();
  const log = new NativeLog(s3, 'bucket', 'tiles', 'requests');
  const leaf = { entry_index: 0, request_id: 'a', record_key: 'requests/log/a',
    record_sha256: request('a').recordSha256, leaf_hash: rfc6962LeafHash('a').toString('hex') };
  const slot = 'bucket/tiles/log/leaves/0000000000.json';
  s3.objects.set(slot, Buffer.from(JSON.stringify(leaf)));
  await expect(log.append(request('b'))).rejects.toThrow();
  s3.objects.set('bucket/requests/log/a', Buffer.from('a'));
  s3.objects.set('bucket/requests/other/a', Buffer.from('a'));
  for (const change of [{ record_key: 'requests/other/a' }, { record_sha256: 'f'.repeat(64) }, { leaf_hash: 'f'.repeat(64) }]) {
    s3.objects.set(slot, Buffer.from(JSON.stringify({ ...leaf, ...change })));
    await expect(log.append(request('b'))).rejects.toThrow(/staged record/);
  }
  expect(await log.readState('log')).toBeNull();
});

it('prevents a delayed writer from replacing a newer checkpoint', async () => {
  const s3 = createFakeS3();
  const slow = new NativeLog(s3, 'bucket', 'tiles', 'requests');
  const fast = new NativeLog(s3, 'bucket', 'tiles', 'requests');
  await slow.append(request('a'));
  s3.objects.set('bucket/requests/log/b', Buffer.from('b'));
  const { send } = s3;
  s3.send = async (command) => {
    if (command.constructor.name === 'PutObjectCommand' && command.input.Key?.endsWith('/state.json')) {
      s3.send = send;
      await fast.append(request('c'));
    }
    return send(command);
  };
  expect((await slow.append(request('b'))).entryIndex).toBe(1);
  expect((await slow.readState('log'))?.tree_size).toBe(3);
});

it('only returns records from the requested log that match the committed leaf', async () => {
  const s3 = createFakeS3();
  const log = new NativeLog(s3, 'bucket', 'tiles', 'requests');
  await log.append(request('a'));
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const privateKeyPem = privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
  const read = () => log.entry({
    logId: 'log', index: 0, checkpointOrigin: 'test', checkpointSigner: { kind: 'pem', privateKeyPem },
  });
  const slot = 'bucket/tiles/log/leaves/0000000000.json';
  const leaf = (await log.listLeaves('log'))[0]!;
  s3.objects.set('bucket/requests/log/a', Buffer.from('a'));
  expect((await read())?.record_b64).toBe('YQ==');
  s3.objects.set('bucket/requests/log/a', Buffer.from('other'));
  expect(await read()).toBeNull();
  s3.objects.set(slot, Buffer.from(JSON.stringify({ ...leaf, record_sha256: request('other').recordSha256 })));
  expect(await read()).toBeNull();
  s3.objects.set('bucket/requests/other/a', Buffer.from('a'));
  s3.objects.set(slot, Buffer.from(JSON.stringify({ ...leaf, record_key: 'requests/other/a' })));
  expect(await read()).toBeNull();
});

it('withholds entry tiles for missing records and changed bytes that decode to the same text', async () => {
  const s3 = createFakeS3();
  const log = new NativeLog(s3, 'bucket', 'tiles', 'requests');
  const input = request('\uFFFD');
  await log.append(input);
  const key = 'bucket/' + input.recordKey;
  s3.objects.set(key, Buffer.from(input.record));
  expect(await log.entriesTile('log', 0, 1)).not.toBeNull();
  s3.objects.set(key, Buffer.from([0xff]));
  expect.soft(await log.entriesTile('log', 0, 1)).toBeNull();
  s3.objects.delete(key);
  expect(await log.entriesTile('log', 0, 1)).toBeNull();
});

it('refuses to extend a tree whose committed leaves disagree with its checkpoint', async () => {
  const s3 = createFakeS3();
  const log = new NativeLog(s3, 'bucket', 'tiles', 'requests');
  const { state } = await log.append(request('a'));
  s3.objects.set('bucket/tiles/log/state.json', Buffer.from(JSON.stringify({ ...state, root_hash: 'f'.repeat(64) })));
  await expect(log.append(request('b'))).rejects.toThrow(/checkpoint/i);
  s3.objects.set('bucket/requests/log/a', Buffer.from('a'));
  await expect(log.entry({
    logId: 'log', index: 0, checkpointOrigin: 'test', checkpointSigner: { kind: 'pem', privateKeyPem: '' },
  })).rejects.toThrow(/records do not match the checkpoint/i);
  expect(await log.listLeaves('log')).toHaveLength(1);
});
