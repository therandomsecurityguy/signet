import { cfAccessHeaders, type Env } from './config/env.js';
import { HttpRegistryOperatorApiClient } from './clients/api.js';

export type OntologyAction = 'current' | 'drift' | 'impact' | 'report-impact';

export type OntologyCliArgs = Record<string, string | boolean | string[] | undefined>;

export type RunOntologyOptions = {
  fetchFn?: typeof fetch;
  log?: (line: string) => void;
};

const ONTOLOGY_LIFECYCLES = ['certified', 'deprecated', 'all'] as const;
const ONTOLOGY_ENTITY_TYPES = ['skill', 'agent', 'all'] as const;
const ONTOLOGY_IMPACT_KINDS = ['skill_area', 'registry_shape'] as const;

const USAGE = {
  current: 'registry-operator ontology current',
  drift:
    'registry-operator ontology drift --base-ontology-version <v> [--target-ontology-version <v>]',
  impact:
    'registry-operator ontology impact [--ontology-kind skill_area|registry_shape] [--lifecycle certified|deprecated|all] [--entity-type skill|agent|all] [--base-ontology-version <v>] [--limit 1..200] [--offset >=0]',
  'report-impact':
    'registry-operator ontology report-impact --latest [--ontology-kind skill_area|registry_shape] [--target-ontology-version <v>] [--entity-type skill|agent|all] [--limit 1..200] [--offset >=0] | --publication-urn <urn> --validation-report-artifact-urn <urn> [--target-ontology-version <v>]',
} as const;

function readOptionalStringArg(
  args: OntologyCliArgs,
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

function requireStringArg(args: OntologyCliArgs, key: string, usage: string): string {
  const value = readOptionalStringArg(args, key, usage);
  if (value === undefined) {
    throw new Error(`Usage: ${usage} (missing required --${key})`);
  }
  return value;
}

function readOptionalEnumArg<T extends string>(
  args: OntologyCliArgs,
  key: string,
  allowed: readonly T[],
  usage: string,
): T | undefined {
  const value = readOptionalStringArg(args, key, usage);
  if (value === undefined) return undefined;
  if (!(allowed as readonly string[]).includes(value)) {
    throw new Error(`Usage: ${usage} (--${key} must be one of: ${allowed.join(', ')})`);
  }
  return value as T;
}

function readOptionalIntegerArg(
  args: OntologyCliArgs,
  key: string,
  usage: string,
  range: { min: number; max?: number },
): number | undefined {
  const value = readOptionalStringArg(args, key, usage);
  if (value === undefined) return undefined;
  if (!/^\d+$/.test(value)) {
    throw new Error(`Usage: ${usage} (--${key} must be an integer)`);
  }
  const parsed = Number(value);
  if (
    !Number.isSafeInteger(parsed) ||
    parsed < range.min ||
    (range.max !== undefined && parsed > range.max)
  ) {
    const bounds =
      range.max !== undefined
        ? `between ${range.min} and ${range.max}`
        : `>= ${range.min}`;
    throw new Error(`Usage: ${usage} (--${key} must be ${bounds})`);
  }
  return parsed;
}

export async function runOntologyCommand(
  env: Env,
  action: OntologyAction,
  args: OntologyCliArgs,
  options: RunOntologyOptions = {},
): Promise<Record<string, unknown>> {
  const api = new HttpRegistryOperatorApiClient({
    apiOrigin: env.API_ORIGIN,
    extraHeaders: cfAccessHeaders(env),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
  });

  let result: Record<string, unknown>;
  if (action === 'current') {
    result = await api.getOntologyCurrent();
  } else if (action === 'drift') {
    const usage = USAGE.drift;
    const baseOntologyVersion = requireStringArg(args, 'base-ontology-version', usage);
    const targetOntologyVersion = readOptionalStringArg(args, 'target-ontology-version', usage);
    result = await api.getOntologyDrift(
      baseOntologyVersion,
      targetOntologyVersion ? { targetOntologyVersion } : {},
    );
  } else if (action === 'impact') {
    const usage = USAGE.impact;
    const ontologyKind = readOptionalEnumArg(args, 'ontology-kind', ONTOLOGY_IMPACT_KINDS, usage);
    const lifecycle = readOptionalEnumArg(args, 'lifecycle', ONTOLOGY_LIFECYCLES, usage);
    const entityType = readOptionalEnumArg(args, 'entity-type', ONTOLOGY_ENTITY_TYPES, usage);
    const baseOntologyVersion = readOptionalStringArg(args, 'base-ontology-version', usage);
    const limit = readOptionalIntegerArg(args, 'limit', usage, { min: 1, max: 200 });
    const offset = readOptionalIntegerArg(args, 'offset', usage, { min: 0 });
    result = await api.getOntologyImpact({
      ...(ontologyKind ? { ontologyKind } : {}),
      ...(lifecycle ? { lifecycle } : {}),
      ...(entityType ? { entityType } : {}),
      ...(baseOntologyVersion ? { baseOntologyVersion } : {}),
      ...(limit !== undefined ? { limit } : {}),
      ...(offset !== undefined ? { offset } : {}),
    });
  } else if (action === 'report-impact') {
    const usage = USAGE['report-impact'];
    const latestFlag = args['latest'];
    if (latestFlag !== undefined && latestFlag !== true) {
      throw new Error(`Usage: ${usage} (--latest is a flag)`);
    }
    const ontologyKind = readOptionalEnumArg(args, 'ontology-kind', ONTOLOGY_IMPACT_KINDS, usage);
    const targetOntologyVersion = readOptionalStringArg(args, 'target-ontology-version', usage);
    if (latestFlag === true) {
      if (args['publication-urn'] !== undefined || args['validation-report-artifact-urn'] !== undefined) {
        throw new Error(
          `Usage: ${usage} (--latest cannot be combined with --publication-urn or --validation-report-artifact-urn)`,
        );
      }
      const entityType = readOptionalEnumArg(args, 'entity-type', ONTOLOGY_ENTITY_TYPES, usage);
      const limit = readOptionalIntegerArg(args, 'limit', usage, { min: 1, max: 200 });
      const offset = readOptionalIntegerArg(args, 'offset', usage, { min: 0, max: 100_000 });
      result = await api.getLatestPublishedOntologyImpact({
        ...(ontologyKind ? { ontologyKind } : {}),
        ...(targetOntologyVersion ? { targetOntologyVersion } : {}),
        ...(entityType ? { entityType } : {}),
        ...(limit !== undefined ? { limit } : {}),
        ...(offset !== undefined ? { offset } : {}),
      });
    } else {
      if (
        args['entity-type'] !== undefined ||
        args['limit'] !== undefined ||
        args['offset'] !== undefined
      ) {
        throw new Error(
          `Usage: ${usage} (--entity-type, --limit, and --offset require --latest)`,
        );
      }
      const publicationUrn = requireStringArg(args, 'publication-urn', usage);
      const validationReportArtifactUrn = requireStringArg(
        args,
        'validation-report-artifact-urn',
        usage,
      );
      result = await api.getPublishedOntologyImpact({
        ...(ontologyKind ? { ontologyKind } : {}),
        publicationUrn,
        validationReportArtifactUrn,
        ...(targetOntologyVersion ? { targetOntologyVersion } : {}),
      });
    }
  } else {
    throw new Error(`Unknown ontology action: ${String(action)}`);
  }

  const log = options.log ?? console.log;
  log(JSON.stringify(result, null, 2));
  return result;
}
