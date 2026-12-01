import {
  SHA256_PATTERN,
  sha256Hex,
  verifyReadDigest,
  type ArtifactIntegrityMode,
  type ArtifactRecord,
  type ArtifactStore,
  type GetArtifactResult,
  type PutArtifactInput,
} from '../../../service/registry/domain/signet/db/graph/freeform/registry/artifact-store.js';

// R2-backed content-addressed artifact store for the Cloudflare target.
//
// Byte-identical CAS semantics to the fs/s3 stores (same key layout, same
// digest re-verification on read — the helpers are shared from the registry
// core, not reimplemented): objects live at `[prefix/]ab/<sha256>` inside the
// bucket binding, reads always re-hash the bytes they served, and `enforce`
// mode refuses tampered objects (CasIntegrityError) instead of reporting a
// mismatch.
//
// `getRetention` is intentionally omitted: R2 exposes no per-object Object
// Lock retention to bindings (bucket locks are bucket-level and
// account-editable), so this store cannot report WORM state — the same
// reason the file-system store omits it. Per-artifact retention reporting on
// this lane would come from the bucket-lock administration API, not a read
// path.
export type R2ArtifactStoreConfig = {
  /** Optional key prefix (mirrors `s3_prefix`). */
  prefix?: string;
  integrity_mode?: ArtifactIntegrityMode;
};

export class R2CasArtifactStore implements ArtifactStore {
  private readonly prefix: string | undefined;
  private readonly integrityMode: ArtifactIntegrityMode;

  constructor(
    private readonly bucket: R2BucketLike,
    cfg: R2ArtifactStoreConfig = {},
  ) {
    this.prefix = normalizePrefix(cfg.prefix);
    this.integrityMode = cfg.integrity_mode ?? 'warn';
  }

  async put(input: PutArtifactInput): Promise<ArtifactRecord> {
    const sha256 = sha256Hex(input.bytes);
    await this.bucket.put(this.objectKey(sha256), input.bytes, {
      ...(input.media_type ? { httpMetadata: { contentType: input.media_type } } : {}),
      customMetadata: {
        sha256,
        ...(input.original_path ? { original_path: input.original_path } : {}),
      },
    });
    return {
      sha256,
      size_bytes: input.bytes.byteLength,
      ...(input.media_type ? { media_type: input.media_type } : {}),
      ...(input.original_path ? { original_path: input.original_path } : {}),
    };
  }

  async getBySha256(sha256: string): Promise<GetArtifactResult | null> {
    if (!SHA256_PATTERN.test(sha256)) {
      return null;
    }
    const object = await this.bucket.get(this.objectKey(sha256));
    if (!object) {
      return null;
    }
    const bytes = new Uint8Array(await object.arrayBuffer());
    const verification = verifyReadDigest(sha256, bytes, this.integrityMode);
    return {
      record: {
        sha256,
        size_bytes: object.size,
        ...(object.httpMetadata?.contentType ? { media_type: object.httpMetadata.contentType } : {}),
        ...(object.customMetadata?.['original_path']
          ? { original_path: object.customMetadata['original_path'] }
          : {}),
      },
      bytes,
      ...verification,
    };
  }

  private objectKey(sha256: string): string {
    // Same spread-by-prefix layout as the fs/s3 stores.
    const prefix = sha256.slice(0, 2);
    return [this.prefix, prefix, sha256].filter((value) => Boolean(value)).join('/');
  }
}

function normalizePrefix(value: string | undefined): string | undefined {
  if (!value) return undefined;
  const trimmed = value.replace(/^\/+|\/+$/g, '');
  return trimmed.length > 0 ? trimmed : undefined;
}
