import { createHash } from 'node:crypto';
import { expect, it } from 'vitest';
import { computeMerkleRoot, rfc6962LeafHash } from '../../../tessera-sidecar/src/log.js';
import { NativeLog } from '../../../tessera-sidecar/src/native-log.js';
import { createFakeS3 } from './support/native-sidecar.js';

it('includes every leaf and log prefix across S3 pages', async () => {
  const log = new NativeLog(createFakeS3(2), 'bucket', 'tiles', 'requests');
  const records = ['a', 'b', 'c', 'd', 'e', 'f'];
  for (const logId of ['first', 'second', 'third']) {
    for (const record of records) {
      await log.append({
        logId, record, requestId: record, recordKey: `requests/${logId}/${record}`,
        recordSha256: createHash('sha256').update(record).digest('hex'), createdAt: '2026-01-01T00:00:00Z',
      });
    }
  }
  expect(await log.listLogIds()).toEqual(['first', 'second', 'third']);
  expect((await log.listLeaves('third')).map((leaf) => leaf.request_id)).toEqual(records);
  expect(await log.readState('third')).toMatchObject({
    tree_size: records.length,
    root_hash: computeMerkleRoot(records.map(rfc6962LeafHash)).toString('hex'),
  });
});

it.each([undefined, 'repeated'])('rejects truncated listings with an unusable cursor (%s)', async (token) => {
  const s3 = { send: async () => ({ IsTruncated: true, NextContinuationToken: token }) };
  await expect(new NativeLog(s3, 'bucket', 'tiles', 'requests').listLeaves('log')).rejects.toThrow(/continuation token/);
});
