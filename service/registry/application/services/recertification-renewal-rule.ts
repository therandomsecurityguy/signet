/**
 * Policy-package automatic recertification renewal rule parser.
 *
 * The metadata is stored in the digest-verified policy-package envelope (both
 * legacy JSON and authored Turtle). Parsing is strict: unknown keys, invalid
 * ranges, duplicate entities, or non-boolean flags fail closed so an operator
 * policy cannot silently widen automatic renewal.
 */

export const MAX_RECERTIFICATION_RENEWAL_LIMIT = 200;
export const MAX_RECERTIFICATION_RENEWAL_MIN_DAYS = 3650;
export const MAX_RECERTIFICATION_RENEWAL_EXPIRY_WINDOW_DAYS = 3650;

export type RecertificationRenewalEntity = 'skill' | 'agent';

export type RecertificationRenewalRule = {
  auto_renew: boolean;
  max_certifications_per_run?: number;
  minimum_days_since_certified: number;
  require_review: boolean;
  allowed_entities: RecertificationRenewalEntity[];
  expiry_window_days?: number;
  allow_ontology_drift: boolean;
};

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isValidDateOnly(value: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const parsed = new Date(`${value}T00:00:00.000Z`);
  return Number.isFinite(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value;
}

export function parseRecertificationRenewalRule(raw: unknown): RecertificationRenewalRule {
  if (!isPlainObject(raw)) {
    throw new Error('recertification_renewal must be an object.');
  }
  const allowedKeys = new Set([
    'auto_renew',
    'max_certifications_per_run',
    'minimum_days_since_certified',
    'require_review',
    'allowed_entities',
    'expiry_window_days',
    'allow_ontology_drift',
  ]);
  for (const key of Object.keys(raw)) {
    if (!allowedKeys.has(key)) {
      throw new Error(
        `recertification_renewal accepts only auto_renew, max_certifications_per_run, minimum_days_since_certified, require_review, allowed_entities, expiry_window_days, and allow_ontology_drift (unknown key: ${key}).`,
      );
    }
  }
  const rawAutoRenew = raw['auto_renew'];
  if (rawAutoRenew !== undefined && typeof rawAutoRenew !== 'boolean') {
    throw new Error('recertification_renewal auto_renew must be a boolean.');
  }
  const autoRenew = rawAutoRenew === true;

  const rawMax = raw['max_certifications_per_run'];
  let maxCertifications: number | undefined;
  if (rawMax !== undefined) {
    if (
      typeof rawMax !== 'number' ||
      !Number.isSafeInteger(rawMax) ||
      rawMax < 1 ||
      rawMax > MAX_RECERTIFICATION_RENEWAL_LIMIT
    ) {
      throw new Error(
        `recertification_renewal max_certifications_per_run must be an integer from 1 to ${MAX_RECERTIFICATION_RENEWAL_LIMIT}.`,
      );
    }
    maxCertifications = rawMax;
  }

  const rawMinimumDays = raw['minimum_days_since_certified'];
  let minimumDays = 0;
  if (rawMinimumDays !== undefined) {
    if (
      typeof rawMinimumDays !== 'number' ||
      !Number.isSafeInteger(rawMinimumDays) ||
      rawMinimumDays < 0 ||
      rawMinimumDays > MAX_RECERTIFICATION_RENEWAL_MIN_DAYS
    ) {
      throw new Error(
        `recertification_renewal minimum_days_since_certified must be an integer from 0 to ${MAX_RECERTIFICATION_RENEWAL_MIN_DAYS}.`,
      );
    }
    minimumDays = rawMinimumDays;
  }

  const rawRequireReview = raw['require_review'];
  if (rawRequireReview !== undefined && typeof rawRequireReview !== 'boolean') {
    throw new Error('recertification_renewal require_review must be a boolean.');
  }
  const requireReview = rawRequireReview === true;

  const rawAllowedEntities = raw['allowed_entities'];
  let allowedEntities: RecertificationRenewalEntity[] = ['agent', 'skill'];
  if (rawAllowedEntities !== undefined) {
    if (
      !Array.isArray(rawAllowedEntities) ||
      rawAllowedEntities.length < 1 ||
      rawAllowedEntities.length > 2
    ) {
      throw new Error('recertification_renewal allowed_entities must contain 1 or 2 entity kinds.');
    }
    const seen = new Set<RecertificationRenewalEntity>();
    for (const entry of rawAllowedEntities) {
      if (entry !== 'skill' && entry !== 'agent') {
        throw new Error('recertification_renewal allowed_entities entries must be skill or agent.');
      }
      if (seen.has(entry)) {
        throw new Error('recertification_renewal allowed_entities must not contain duplicates.');
      }
      seen.add(entry);
    }
    allowedEntities = [...seen].sort() as RecertificationRenewalEntity[];
  }

  const rawExpiryWindow = raw['expiry_window_days'];
  let expiryWindowDays: number | undefined;
  if (rawExpiryWindow !== undefined) {
    if (
      typeof rawExpiryWindow !== 'number' ||
      !Number.isSafeInteger(rawExpiryWindow) ||
      rawExpiryWindow < 1 ||
      rawExpiryWindow > MAX_RECERTIFICATION_RENEWAL_EXPIRY_WINDOW_DAYS
    ) {
      throw new Error(
        `recertification_renewal expiry_window_days must be an integer from 1 to ${MAX_RECERTIFICATION_RENEWAL_EXPIRY_WINDOW_DAYS}.`,
      );
    }
    expiryWindowDays = rawExpiryWindow;
  }

  const rawAllowOntologyDrift = raw['allow_ontology_drift'];
  if (rawAllowOntologyDrift !== undefined && typeof rawAllowOntologyDrift !== 'boolean') {
    throw new Error('recertification_renewal allow_ontology_drift must be a boolean.');
  }
  const allowOntologyDrift = rawAllowOntologyDrift === true;

  return {
    auto_renew: autoRenew,
    ...(maxCertifications !== undefined
      ? { max_certifications_per_run: maxCertifications }
      : {}),
    minimum_days_since_certified: minimumDays,
    require_review: requireReview,
    allowed_entities: allowedEntities,
    ...(expiryWindowDays !== undefined ? { expiry_window_days: expiryWindowDays } : {}),
    allow_ontology_drift: allowOntologyDrift,
  };
}

export function isRecertificationRenewalWindowKey(value: string): boolean {
  return isValidDateOnly(value);
}
