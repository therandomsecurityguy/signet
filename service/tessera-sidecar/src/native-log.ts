import { GetObjectCommand, ListObjectsV2Command, PutObjectCommand, type ListObjectsV2CommandOutput } from '@aws-sdk/client-s3';

import { isUtf8 } from 'node:buffer';
import { createHash } from 'node:crypto';

import { buildCheckpointForSigner, computeMerkleRoot, generateInclusionProof, merkleRootOfRange, rfc6962LeafHash } from './log.js';
import type { CheckpointSigner } from './log.js';

const TLOG_TILE_WIDTH = 256;
const TLOG_TILE_HEIGHT = 8;

export type S3Like = {
  send(command: unknown): Promise<unknown>;
};

export type NativeLogEntry = {
  entry_index: number;
  request_id: string;
  record_key: string;
  record_sha256: string;
  leaf_hash: string;
  created_at: string;
};

export type NativeLogState = {
  tree_size: number;
  root_hash: string;
  updated_at: string;
};

const MAX_APPEND_ATTEMPTS = 32;

export class NativeLog {
  constructor(
    private readonly s3: S3Like,
    private readonly bucket: string,
    private readonly tilesPrefix: string,
    private readonly requestsPrefix: string,
  ) {}

  private base(logId: string): string {
    return `${trimSlashes(this.tilesPrefix)}/${sanitize(logId)}`;
  }

  async readState(logId: string): Promise<NativeLogState | null> {
    return (await this.readRevision(logId))?.state ?? null;
  }

  private async readRevision(logId: string) {
    try {
      const output = await this.s3.send(
        new GetObjectCommand({ Bucket: this.bucket, Key: `${this.base(logId)}/state.json` }),
      ) as { ETag?: string };
      const state = JSON.parse(await readBodyText(output)) as NativeLogState;
      if (!Number.isSafeInteger(state.tree_size) || state.tree_size < 1 || !/^[a-f0-9]{64}$/.test(state.root_hash)) {
        throw new Error('Invalid companion log checkpoint.');
      }
      return { state, etag: output.ETag };
    } catch (err) {
      if (err instanceof Error && err.name === 'NoSuchKey') return null;
      throw err;
    }
  }

  private async *listPages(prefix: string, delimiter?: string) {
    const seen = new Set<string>();
    let token: string | undefined;
    for (;;) {
      const page = await this.s3.send(new ListObjectsV2Command({
        Bucket: this.bucket, Prefix: prefix, Delimiter: delimiter, ContinuationToken: token,
      })) as ListObjectsV2CommandOutput;
      yield page;
      if (!page.IsTruncated) return;
      token = page.NextContinuationToken;
      if (!token || seen.has(token)) throw new Error('Invalid S3 continuation token.');
      seen.add(token);
    }
  }

  async listLeaves(logId: string): Promise<NativeLogEntry[]> {
    const keys: string[] = [];
    for await (const page of this.listPages(`${this.base(logId)}/leaves/`)) {
      for (const { Key } of page.Contents ?? []) {
        if (Key?.endsWith('.json')) keys.push(Key);
      }
    }
    const leaves: NativeLogEntry[] = [];
    for (const key of keys.sort()) {
      const item = await this.s3.send(new GetObjectCommand({ Bucket: this.bucket, Key: key }));
      leaves.push(JSON.parse(await readBodyText(item)) as NativeLogEntry);
    }
    return leaves;
  }

  private async readRecord(logId: string, leaf: NativeLogEntry) {
    if (!leaf.record_key.startsWith(`${trimSlashes(this.requestsPrefix)}/${sanitize(logId)}/`)) return null;
    try {
      const { Body } = await this.s3.send(new GetObjectCommand({ Bucket: this.bucket, Key: leaf.record_key })) as {
        Body?: Uint8Array | { transformToByteArray(): Promise<Uint8Array> };
      };
      if (!Body) return null;
      const bytes = Body instanceof Uint8Array ? Body : await Body.transformToByteArray();
      if (!isUtf8(bytes) || createHash('sha256').update(bytes).digest('hex') !== leaf.record_sha256) return null;
      return Buffer.from(bytes).toString('utf8');
    } catch (err) {
      if (err instanceof Error && err.name === 'NoSuchKey') return null;
      throw err;
    }
  }

  private async readPrefix(logId: string, state?: NativeLogState, inspect = false) {
    const leaves = await this.listLeaves(logId);
    const size = state?.tree_size ?? 0;
    const hashes: Buffer[] = leaves.slice(0, size).map((leaf) => Buffer.from(leaf.leaf_hash, 'hex'));
    if (
      leaves.some((leaf, i) => leaf.entry_index !== i || !/^[a-f0-9]{64}$/.test(leaf.leaf_hash)) ||
      hashes.length !== size
    ) {
      throw new Error('Companion log leaves do not match the checkpoint.');
    }
    if (state && computeMerkleRoot(hashes).toString('hex') !== state.root_hash) {
      if (!inspect) throw new Error('Companion log leaves do not match the checkpoint.');
      // Preserve claimed hashes for comparison, but prove only records matching the committed root.
      for (const leaf of leaves.slice(0, size)) {
        const record = await this.readRecord(logId, leaf);
        if (record === null) throw new Error('Invalid companion log record.');
        hashes[leaf.entry_index] = rfc6962LeafHash(record);
      }
      if (computeMerkleRoot(hashes).toString('hex') !== state.root_hash) {
        throw new Error('Companion log records do not match the checkpoint.');
      }
    }
    return { leaves, hashes };
  }

  async append(input: {
    logId: string;
    requestId: string;
    record: string;
    recordKey: string;
    recordSha256: string;
    createdAt: string;
  }): Promise<{ state: NativeLogState; entryIndex: number; leafHash: string }> {
    const leafHash = rfc6962LeafHash(input.record).toString('hex');
    for (let attempt = 0; attempt < MAX_APPEND_ATTEMPTS; attempt++) {
      const revision = await this.readRevision(input.logId);
      if (revision && !revision.etag) throw new Error('Missing checkpoint ETag.');
      const { leaves, hashes } = await this.readPrefix(input.logId, revision?.state);
      const entryIndex = hashes.length;
      if (leaves.length > entryIndex + 1) {
        if ((await this.readRevision(input.logId))?.etag !== revision?.etag) continue;
        throw new Error('Unexpected uncommitted companion log leaves.');
      }
      const existing = leaves.find((leaf) => leaf.request_id === input.requestId);
      if (existing) {
        if (existing.record_sha256 !== input.recordSha256 ||
            existing.record_key !== input.recordKey || existing.leaf_hash !== leafHash) {
          throw new Error('Conflicting companion log request.');
        }
        if (revision && existing.entry_index < entryIndex) {
          return { state: revision.state, entryIndex: existing.entry_index, leafHash };
        }
      }

      const pending = leaves[entryIndex];
      if (pending) {
        const record = await this.readRecord(input.logId, pending);
        if (record === null || rfc6962LeafHash(record).toString('hex') !== pending.leaf_hash) {
          throw new Error('Pending companion log leaf does not match its staged record.');
        }
      }
      const entry: NativeLogEntry = pending ?? {
        entry_index: entryIndex,
        request_id: input.requestId,
        record_key: input.recordKey,
        record_sha256: input.recordSha256,
        leaf_hash: leafHash,
        created_at: input.createdAt,
      };
      try {
        if (!pending) {
          await this.s3.send(new PutObjectCommand({
            Bucket: this.bucket,
            Key: `${this.base(input.logId)}/leaves/${String(entryIndex).padStart(10, '0')}.json`,
            Body: Buffer.from(JSON.stringify(entry)),
            ContentType: 'application/json',
            IfNoneMatch: '*',
          }));
        }
        hashes.push(Buffer.from(entry.leaf_hash, 'hex'));
        const state: NativeLogState = {
          tree_size: entryIndex + 1,
          root_hash: computeMerkleRoot(hashes).toString('hex'),
          updated_at: entry.created_at,
        };
        await this.s3.send(new PutObjectCommand({
          Bucket: this.bucket,
          Key: `${this.base(input.logId)}/state.json`,
          Body: Buffer.from(JSON.stringify(state)),
          ContentType: 'application/json',
          ...(revision ? { IfMatch: revision.etag } : { IfNoneMatch: '*' }),
        }));
        if (entry.request_id === input.requestId) return { state, entryIndex, leafHash };
      } catch (err) {
        if (err instanceof Error && ['PreconditionFailed', 'ConditionalRequestConflict'].includes(err.name)) continue;
        throw err;
      }
    }
    throw new Error('Companion log append contention limit reached.');
  }

  async entry(input: {
    logId: string;
    index: number;
    checkpointOrigin: string;
    checkpointSigner: CheckpointSigner;
  }): Promise<{
    entry: NativeLogEntry;
    proof: { tree_size: number; root_hash: string; hashes: string[] };
    checkpoint: { envelope: string; note_sha256: string };
    record_b64: string;
  } | null> {
    const state = await this.readState(input.logId);
    if (!state || input.index >= state.tree_size) return null;
    const { leaves, hashes } = await this.readPrefix(input.logId, state, true);
    const entry = leaves[input.index];
    if (!entry) return null;
    const record = await this.readRecord(input.logId, entry);
    if (record === null || !rfc6962LeafHash(record).equals(hashes[input.index]!)) return null;
    const proofHashes = generateInclusionProof(hashes, input.index);
    const rootHash = Buffer.from(state.root_hash, 'hex');
    const checkpoint = buildCheckpointForSigner({
      origin: input.checkpointOrigin,
      signer: input.checkpointSigner,
      treeSize: state.tree_size,
      rootHash,
    });
    return {
      entry,
      proof: {
        tree_size: state.tree_size,
        root_hash: state.root_hash,
        hashes: proofHashes.map((hash) => hash.toString('hex')),
      },
      checkpoint: { envelope: checkpoint.envelope, note_sha256: checkpoint.noteSha256 },
      record_b64: Buffer.from(record, 'utf8').toString('base64'),
    };
  }

  async listLogIds(): Promise<string[]> {
    const ids: string[] = [];
    for await (const page of this.listPages(`${trimSlashes(this.tilesPrefix)}/`, '/')) {
      for (const { Prefix } of page.CommonPrefixes ?? []) {
        const id = Prefix?.replace(/\/$/, '').split('/').pop();
        if (id) ids.push(id);
      }
    }
    return ids;
  }

  /**
   * tlog-tiles hash tile (C2SP layout): the row of node hashes at tree level
   * `level * 8` for tile `index`. Level-0 nodes are the stored leaf hashes;
   * higher levels are RFC 6962 subtree roots over 2^(8*level) leaves.
   * Returns null for tiles that do not exist at the current tree size, and
   * for stale partial widths (`partial` must be the CURRENT rightmost
   * partial size; 0 means a full tile and requires the tile to be complete).
   */
  async hashTile(logId: string, level: number, index: number, partial: number): Promise<Buffer | null> {
    const state = await this.readState(logId);
    if (!state) return null;
    const sizeAtLevel = Math.floor(state.tree_size / 2 ** (level * TLOG_TILE_HEIGHT));
    const fullTiles = Math.floor(sizeAtLevel / TLOG_TILE_WIDTH);
    let width: number;
    if (partial === 0) {
      if (index >= fullTiles) return null;
      width = TLOG_TILE_WIDTH;
    } else {
      if (index !== fullTiles || partial !== sizeAtLevel % TLOG_TILE_WIDTH) return null;
      width = partial;
    }
    const { hashes: leafHashes } = await this.readPrefix(logId, state);
    const span = 2 ** (level * TLOG_TILE_HEIGHT);
    const nodes: Buffer[] = [];
    for (let offset = 0; offset < width; offset += 1) {
      const start = (index * TLOG_TILE_WIDTH + offset) * span;
      nodes.push(merkleRootOfRange(leafHashes, start, start + span));
    }
    return Buffer.concat(nodes);
  }

  /**
   * tlog-tiles entry bundle: up to 256 leaf DATA records, each prefixed with
   * its length as a big-endian uint16 (C2SP layout; verified against the
   * transparency-dev EntryBundle parser). Our leaf data is the canonical
   * append-intent record bytes. Partial validation mirrors `hashTile`.
   */
  async entriesTile(logId: string, index: number, partial: number): Promise<Buffer | null> {
    const state = await this.readState(logId);
    if (!state) return null;
    const fullTiles = Math.floor(state.tree_size / TLOG_TILE_WIDTH);
    let width: number;
    if (partial === 0) {
      if (index >= fullTiles) return null;
      width = TLOG_TILE_WIDTH;
    } else {
      if (index !== fullTiles || partial !== state.tree_size % TLOG_TILE_WIDTH) return null;
      width = partial;
    }
    const { leaves } = await this.readPrefix(logId, state);
    const chunks: Buffer[] = [];
    for (let offset = 0; offset < width; offset += 1) {
      const leaf = leaves[index * TLOG_TILE_WIDTH + offset] as NativeLogEntry;
      const record = await this.readRecord(logId, leaf);
      if (record === null || rfc6962LeafHash(record).toString('hex') !== leaf.leaf_hash) return null;
      const data = Buffer.from(record, 'utf8');
      if (data.length > 0xffff) return null;
      const prefix = Buffer.alloc(2);
      prefix.writeUInt16BE(data.length, 0);
      chunks.push(prefix, data);
    }
    return Buffer.concat(chunks);
  }
}

async function readBodyText(output: unknown): Promise<string> {
  const body = (output as { Body?: unknown }).Body;
  if (body === undefined || body === null) return '';
  if (typeof body === 'string') return body;
  if (Buffer.isBuffer(body)) return body.toString('utf8');
  const stream = body as { transformToString?: () => Promise<string> };
  if (typeof stream.transformToString === 'function') {
    return await stream.transformToString();
  }
  return String(body);
}

function sanitize(value: string) {
  return value.replace(/[^a-zA-Z0-9._-]+/g, '-');
}

function trimSlashes(value: string) {
  return value.replace(/^\/+|\/+$/g, '');
}
