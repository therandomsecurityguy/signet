import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';

export type ArtifactRetentionAction = 'retention';

export type ArtifactRetentionCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunArtifactRetentionOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const ARTIFACT_URN_PATTERN = /^urn:sg:artifact:sha256:([0-9a-f]{64})$/;

export const ARTIFACT_RETENTION_USAGE =
  'registry-operator artifact retention (--sha256 <hex> | --artifact-urn <urn>)';

function readOptionalStringArg(
  args: ArtifactRetentionCliArgs,
  key: string,
  usage: string,
): string | undefined {
  const raw = args[key];
  if (raw === undefined) return undefined;
  if (typeof raw !== 'string' || raw.length === 0) {
    throw new Error(`Usage: ${usage} (--${key} requires a non-empty value)`);
  }
  return raw;
}

export async function runArtifactRetentionCommand(
  env: Env,
  action: ArtifactRetentionAction,
  args: ArtifactRetentionCliArgs,
  options: RunArtifactRetentionOptions = {},
): Promise<Record<string, unknown>> {
  const usage = ARTIFACT_RETENTION_USAGE;
  if (action !== 'retention') {
    throw new Error(`Usage: ${usage}`);
  }
  const sha256Arg = readOptionalStringArg(args, 'sha256', usage);
  const artifactUrn = readOptionalStringArg(args, 'artifact-urn', usage);
  if ((sha256Arg ? 1 : 0) + (artifactUrn ? 1 : 0) !== 1) {
    throw new Error(
      `Usage: ${usage} (provide exactly one of --sha256 or --artifact-urn)`,
    );
  }
  let sha256: string;
  if (sha256Arg !== undefined) {
    if (!SHA256_PATTERN.test(sha256Arg)) {
      throw new Error(
        `Usage: ${usage} (--sha256 must be 64 lowercase hex characters)`,
      );
    }
    sha256 = sha256Arg;
  } else {
    const match = ARTIFACT_URN_PATTERN.exec(artifactUrn ?? '');
    if (!match) {
      throw new Error(
        `Usage: ${usage} (--artifact-urn must be urn:sg:artifact:sha256:<64 lowercase hex characters>)`,
      );
    }
    sha256 = match[1]!;
  }

  const api = new HttpRegistryOperatorApiClient({
    apiOrigin: env.API_ORIGIN,
    extraHeaders: cfAccessHeaders(env),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });
  const result = await api.getArtifactRetention(sha256);

  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  return result;
}
