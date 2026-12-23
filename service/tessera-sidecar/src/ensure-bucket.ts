import { CreateBucketCommand, HeadBucketCommand } from '@aws-sdk/client-s3';

import { buildS3Client } from './app.js';
import { loadEnv } from './config/env.js';

/**
 * Local/compose bootstrap helper: wait for the configured S3-compatible
 * endpoint and ensure the shared bucket exists. Production buckets are
 * managed out of band; this helper is only invoked explicitly (compose
 * one-shot init service), never from the sidecar server path.
 */
function positiveIntegerEnv(name: string, fallback: number, min: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return fallback;
  if (!/^\d+$/.test(raw)) throw new Error(`${name} must be an integer`);
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed) || parsed < min) {
    throw new Error(`${name} must be an integer >= ${min}`);
  }
  return parsed;
}

async function sleep(ms: number) {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

function writeResult(value: Record<string, unknown>) {
  process.stdout.write(`${JSON.stringify(value)}\n`);
}

async function main() {
  const env = loadEnv();
  const s3 = buildS3Client(env);
  const bucket = env.TESSERA_SIDECAR_BUCKET;
  const attempts = positiveIntegerEnv('TESSERA_SIDECAR_BUCKET_INIT_ATTEMPTS', 30, 1);
  const delayMs = positiveIntegerEnv('TESSERA_SIDECAR_BUCKET_INIT_DELAY_MS', 1000, 0);

  let lastError: unknown;
  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    try {
      await s3.send(new HeadBucketCommand({ Bucket: bucket }));
      writeResult({ ok: true, bucket, status: 'exists' });
      return;
    } catch (error) {
      const status = (error as { $metadata?: { httpStatusCode?: number } })?.$metadata?.httpStatusCode;
      // A missing bucket is reported as 404 (some S3-compatible servers use
      // 403 when the caller is authenticated but has no bucket grant yet);
      // try creating and treat already-exists as success below.
      if (status === 404 || status === 403) {
        try {
          await s3.send(new CreateBucketCommand({ Bucket: bucket }));
          writeResult({ ok: true, bucket, status: 'created' });
          return;
        } catch (createError) {
          const name = (createError as { name?: string })?.name;
          if (name === 'BucketAlreadyOwnedByYou' || name === 'BucketAlreadyExists') {
            writeResult({ ok: true, bucket, status: 'exists' });
            return;
          }
          lastError = createError;
        }
      } else {
        lastError = error;
      }
    }
    if (attempt < attempts) await sleep(delayMs);
  }
  throw new Error(
    `bucket ${bucket} was not ready after ${attempts} attempt(s): ${
      lastError instanceof Error ? lastError.message : String(lastError)
    }`,
  );
}

try {
  await main();
} catch (error) {
  process.stderr.write(
    `${JSON.stringify({
      ok: false,
      error: error instanceof Error ? error.message : String(error),
    })}\n`,
  );
  process.exitCode = 1;
}
