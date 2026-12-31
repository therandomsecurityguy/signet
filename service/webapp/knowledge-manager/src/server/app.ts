import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { createHash, randomUUID } from 'node:crypto';
import * as path from 'node:path';

import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import { Hono, type Context } from 'hono';

import { APP_CSS } from './assets.js';
import { AccessJwtVerifier } from './auth/access-jwt-verifier.js';
import type { Env } from './config/env.js';
import {
  RegistryApiError,
  type AdvisoryRecord,
  type AgentSummary,
  type ArtifactBytesFetch,
  type AttestationRecord,
  type AttentionCategory,
  type AttentionSeverity,
  type CreateAgentInput,
  type CreateSkillDraftInput,
  type CreateSkillInput,
  type DeFactoTermDetails,
  type DeFactoVocabularyAnalysis,
  type GovernanceArtifactRef,
  type GovernanceEventPage,
  type GovernanceLogProof,
  type GovernanceLogReplay,
  type GovernanceLogState,
  type GovernanceTransparencyComparison,
  type OntologyCurrent,
  type OntologyDriftReport,
  type OntologyImpactEntityType,
  type OntologyImpactLifecycle,
  type OntologyKind,
  type OntologyPackageDetails,
  type OntologyRecertificationImpact,
  type PendingReviewItem,
  type PublishedOntologyImpact,
  type LatestPublishedOntologyImpact,
  type PolicyPackageDetails,
  type PolicySimulationResult,
  type ProvenanceRecord,
  type PublicationGateHints,
  type RecertificationQueue,
  type RegistryApiClient,
  type RegistryArtifactRetention,
  type RegistryTask,
  type RevalidationJobSummary,
  type RegistryUsageSignal,
  type ReviewVersionInput,
  type SkillDetails,
  type SkillLifecycleOperationResult,
  type SkillSummary,
  type SkillVersionDetails,
  type SkillVersionOperationInput,
  type TransparencyLogDetails,
  type TransparencyLogSummary,
  type TransparencyLogTimeline,
  type TransparencyLogVerification,
  type TransparencyWitnessCoverage,
  type TrustedPublicKeyDetails,
  type TrustedPublicKeySummary,
  type TrustRootPosture,
  type TimeAwareArtifactManifestDetails,
  type TimeAwareArtifactManifestDiff,
  type TimeAwareCommitAncestry,
  type TimeAwareCommitDescendants,
  type TimeAwareCommitDetails,
  type TimeAwareCommitMergeBase,
  type TimeAwareCommitRange,
  type TimeAwareCommitDiff,
  type TimeAwareGcJobDetails,
  type TimeAwareGcJobExecutions,
  type TimeAwareGcJobReclamationApprovals,
  type TimeAwareGcJobReclamations,
  type TimeAwareGcJobReclamationPreview,
  type TimeAwareGcPlanPreview,
  type TimeAwarePointerTimeline,
  type TimeAwareRefDetails,
  type TimeAwareRefHistory,
  type TimeAwareRetentionRootAnalysis,
  type TimeAwareSummary,
  type TimeAwareTagDetails,
  type TimeAwareWorkspaceDetails,
  type TimeAwareWorkspaceHistory,
  type TufMetadataFetch,
  type TufRepositoryStatus,
  type TufRole,
  type TufTargetContentFetch,
  type TufTargetVerification,
  type UsageFeedbackSummary,
  type WebhookDelivery,
  type WebhookSubscription,
} from './clients/registry-api.js';
import type { SemanticTurkeyClient } from './clients/semantic-turkey.js';
import { logger } from './logging/pino.js';
import { buildAuthorizeUrl, buildPkceState, exchangeCodeForAccessToken, fetchDiscoveryDocument } from './okta-oauth.js';
import type { OperatorSession, OperatorSessionStore } from './session-store.js';
import {
  GRAPH_EXPLORER_SCRIPT,
  type PageChromeInput,
  type ReviewEvidenceArtifact,
  type ReviewQueueItem,
  SHARED_PAGE_SCRIPT,
  renderAdvisories,
  renderAgentDetails,
  renderAgents,
  renderArtifactRetention,
  renderArtifactViewer,
  renderAttestations,
  renderDeFactoTerms,
  renderEvents,
  renderGovernanceLog,
  renderGraphPage,
  renderHome,
  renderFusekiQueries,
  renderLoginPage,
  renderNewAgentForm,
  renderNewSkillForm,
  renderOntologyGovernance,
  renderOntologyProjects,
  renderPackages,
  renderPolicyPlayground,
  renderPublicKeys,
  renderRecertificationQueue,
  renderRetentionPlanning,
  renderReviews,
  renderRevalidationJobs,
  renderAttention,
  renderTransparency,
  renderUsagePage,
  renderTrustRoots,
  renderTuf,
  renderWebhooks,
  renderSkillDetails,
  renderSkills,
  renderTaskDetail,
  renderTimeAware,
  renderActivity,
} from './views.js';

const require = createRequire(import.meta.url);
const TUF_ROLES = ['root', 'targets', 'snapshot', 'timestamp', 'mirrors'] as const;
const TUF_DELEGATED_ROLE_NAME_PATTERN = /^[a-z][a-z0-9_-]{0,63}$/;
const TUF_REPOSITORY_ID_PATTERN = /^[a-z][a-z0-9-]{2,62}$/;
const TUF_TARGET_PATH_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/;
const TUF_TARGET_PATH_MAX_SEGMENTS = 16;
const TUF_TARGET_PATH_MAX_LENGTH = 512;
const TUF_WINDOWS_RESERVED_TARGET_NAMES = new Set([
  'CON',
  'PRN',
  'AUX',
  'NUL',
  ...Array.from({ length: 10 }, (_, index) => `COM${index + 1}`),
  ...Array.from({ length: 10 }, (_, index) => `LPT${index + 1}`),
]);
const DEFAULT_GRAPH_ROOT_URN = 'urn:sg:agent:cursor:registry-agent';
const DEFAULT_GRAPH_DEPTH = 3;

// Inline scripts are pinned by sha256 in the CSP rather than allowed with
// 'unsafe-inline'; the hash covers the exact rendered script text, so any
// change to GRAPH_EXPLORER_SCRIPT / SHARED_PAGE_SCRIPT must flow through
// here (both are hashed as rendered, not as authored).
const INLINE_SCRIPT_CSP_SOURCES = [GRAPH_EXPLORER_SCRIPT, SHARED_PAGE_SCRIPT]
  .map((script) => `'sha256-${createHash('sha256').update(script, 'utf8').digest('base64')}'`)
  .join(' ');

const SECURITY_HEADERS = {
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  // The legacy filter is buggy; disable it explicitly and rely on the CSP.
  'X-XSS-Protection': '0',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Content-Security-Policy': [
    "default-src 'none'",
    `script-src 'self' ${INLINE_SCRIPT_CSP_SOURCES}`,
    "style-src 'self'",
    "img-src 'self' data:",
    "connect-src 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "base-uri 'none'",
    "object-src 'none'",
  ].join('; '),
};

export type KnowledgeManagerDeps = {
  env: Env;
  registryApi: RegistryApiClient;
  semanticTurkey: SemanticTurkeyClient;
  sessionStore: OperatorSessionStore;
  /** Test seam for the Access identity path (normally built from env). */
  accessVerifier?: AccessJwtVerifier;
  fetchFn?: typeof fetch;
};

export function buildApp(deps: KnowledgeManagerDeps) {
  const app = new Hono();
  // One verifier per app: the JWKS cache and rotation handling live on the
  // instance (a per-request verifier would re-fetch the key set every time).
  const accessVerifier = deps.accessVerifier ?? buildAccessVerifier(deps);

  app.use('*', async (c, next) => {
    for (const [key, value] of Object.entries(SECURITY_HEADERS)) {
      c.res.headers.set(key, value);
    }
    await next();
  });

  app.get('/healthz', (c) => c.json({ ok: true }));
  app.get('/readyz', async (c) => {
    const health = await deps.registryApi.health().catch(() => ({ ok: false }));
    return c.json({ ok: health.ok });
  });
  app.get('/assets/cytoscape.min.js', async (c) => {
    try {
      const content = await readFile(resolveCytoscapeAssetPath(), 'utf8');
      c.header('content-type', 'application/javascript; charset=utf-8');
      return c.body(content);
    } catch {
      // No third-party CDN fallback: executable JS must come from the image.
      return c.text('Asset not found.', 404);
    }
  });

  app.get('/assets/app.css', (c) => {
    c.header('content-type', 'text/css; charset=utf-8');
    return c.body(APP_CSS);
  });

  // CSRF protection for all state-changing requests: same-origin check when
  // the Origin header is present, plus a session-bound token (`_csrf` hidden
  // form field). Login itself has no session yet, so it relies on the origin
  // check alone.
  app.use('*', async (c, next) => {
    if (c.req.method !== 'POST') {
      return await next();
    }

    const originError = verifySameOrigin(c);
    if (originError) {
      return c.text(originError, 403);
    }

    if (c.req.path !== '/session/login') {
      const session = await readOperatorSession(c, deps);
      if (session) {
        const body = await c.req.parseBody();
        const token = typeof body['_csrf'] === 'string' ? body['_csrf'] : '';
        if (token === '' || token !== session.csrfToken) {
          return c.text('CSRF validation failed.', 403);
        }
      }
    }

    return await next();
  });

  app.post('/session/login', async (c) => {
    const values = await readFormValues(c);
    const returnTo = normalizeReturnTo(values.return_to);
    if (deps.env.AUTH_MODE === 'access') {
      const verified = await verifyAccessAssertion(
        accessVerifier,
        c.req.header('cf-access-jwt-assertion'),
      );
      if (!verified.ok) {
        return c.redirect(
          withSessionMessage(returnTo, { sessionError: `Access sign-in failed (${verified.reason}).` }),
          303,
        );
      }
      try {
        const session = await createAccessSession(deps, verified.email);
        setOperatorSessionCookie(c, deps.env, session);
        return c.redirect(
          withSessionMessage(returnTo, { sessionFlash: `Access session connected as ${verified.email}.` }),
          303,
        );
      } catch (err) {
        const mapped = mapRegistryApiError(err);
        return c.redirect(withSessionMessage(returnTo, { sessionError: mapped.message }), 303);
      }
    }

    if (deps.env.AUTH_MODE === 'api_key') {
      const apiToken = (values.api_token ?? '').trim();
      if (!apiToken) {
        return c.redirect(withSessionMessage(returnTo, { sessionError: 'API bearer token is required.' }), 303);
      }

      try {
        const session = await createOperatorSession(deps, apiToken);
        setOperatorSessionCookie(c, deps.env, session);
        return c.redirect(withSessionMessage(returnTo, { sessionFlash: 'Management session connected.' }), 303);
      } catch (err) {
        const mapped = mapRegistryApiError(err);
        return c.redirect(withSessionMessage(returnTo, { sessionError: mapped.message }), 303);
      }
    }

    if (deps.env.OKTA_MODE === 'mock') {
      try {
        const token = buildMockOktaToken();
        const session = await createOperatorSession(deps, token);
        setOperatorSessionCookie(c, deps.env, session);
        return c.redirect(withSessionMessage(returnTo, { sessionFlash: 'Mock Okta session connected.' }), 303);
      } catch (err) {
        const mapped = mapRegistryApiError(err);
        return c.redirect(withSessionMessage(returnTo, { sessionError: mapped.message }), 303);
      }
    }

    try {
      const discovery = await fetchDiscoveryDocument({
        issuer: requireOktaIssuer(deps.env),
        ...(deps.fetchFn ? { fetchFn: deps.fetchFn } : {}),
      });
      const pkce = buildPkceState();
      setOktaLoginCookie(c, deps.env, 'state', pkce.state);
      setOktaLoginCookie(c, deps.env, 'verifier', pkce.verifier);
      setOktaLoginCookie(c, deps.env, 'return_to', returnTo);
      return c.redirect(
        buildAuthorizeUrl({
          authorizationEndpoint: discovery.authorization_endpoint,
          clientId: requireOktaClientId(deps.env),
          redirectUri: deps.env.OKTA_REDIRECT_URI,
          scopes: deps.env.OKTA_SCOPES,
          state: pkce.state,
          codeChallenge: pkce.challenge,
        }),
        303,
      );
    } catch (err) {
      return c.redirect(
        withSessionMessage(returnTo, {
          sessionError: err instanceof Error ? err.message : 'Failed to start Okta login.',
        }),
        303,
      );
    }
  });

  app.get('/session/callback', async (c) => {
    const returnTo = normalizeReturnTo(getOktaLoginCookie(c, deps.env, 'return_to') ?? '/');
    const expectedState = getOktaLoginCookie(c, deps.env, 'state');
    const codeVerifier = getOktaLoginCookie(c, deps.env, 'verifier');
    const code = c.req.query('code');
    const state = c.req.query('state');
    const oktaError = c.req.query('error');
    const oktaErrorDescription = c.req.query('error_description');

    // A real callback carries code+state. Stray or prefetch hits (no params)
    // must NOT clear the pending login cookies, or the real callback fails.
    if (code || state || oktaError) {
      clearOktaLoginCookies(c, deps.env);
    }

    // Okta may redirect back with an ERROR instead of a code (sign-in denied
    // by assignment/sign-on policy, cancelled MFA, ...). Surface and log it;
    // the generic invalid-state message below hid the real reason.
    if (oktaError) {
      logger.warn(
        {
          oktaError,
          oktaErrorDescription: oktaErrorDescription?.slice(0, 300) ?? null,
          hasState: Boolean(state),
          stateMatches: state === expectedState,
        },
        'okta authorization error redirect',
      );
      const detail = oktaErrorDescription ? ` — ${oktaErrorDescription}` : '';
      return c.redirect(
        withSessionMessage(returnTo, { sessionError: `Okta sign-in failed: ${oktaError}${detail}` }),
        303,
      );
    }

    if (!code || !state || !expectedState || !codeVerifier || state !== expectedState) {
      logger.warn(
        {
          hasCode: Boolean(code),
          hasState: Boolean(state),
          hasExpectedState: Boolean(expectedState),
          hasVerifier: Boolean(codeVerifier),
          stateMatches: state === expectedState,
        },
        'okta callback state validation failed',
      );
      const message =
        !code && state && state === expectedState
          ? 'Okta callback did not include an authorization code.'
          : 'Invalid Okta callback state.';
      return c.redirect(withSessionMessage(returnTo, { sessionError: message }), 303);
    }

    try {
      const discovery = await fetchDiscoveryDocument({
        issuer: requireOktaIssuer(deps.env),
        ...(deps.fetchFn ? { fetchFn: deps.fetchFn } : {}),
      });
const accessToken = await exchangeCodeForAccessToken({
        tokenEndpoint: discovery.token_endpoint,
        code,
        clientId: requireOktaClientId(deps.env),
        ...(deps.env.OKTA_CLIENT_SECRET ? { clientSecret: deps.env.OKTA_CLIENT_SECRET } : {}),
        redirectUri: deps.env.OKTA_REDIRECT_URI,
codeVerifier,
        ...(deps.fetchFn ? { fetchFn: deps.fetchFn } : {}),
      });
      const session = await createOperatorSession(deps, accessToken);
      setOperatorSessionCookie(c, deps.env, session);
      return c.redirect(withSessionMessage(returnTo, { sessionFlash: 'Okta session connected.' }), 303);
    } catch (err) {
      return c.redirect(
        withSessionMessage(returnTo, {
          sessionError: err instanceof Error ? err.message : 'Failed to complete Okta login.',
        }),
        303,
      );
    }
  });

  app.post('/session/logout', async (c) => {
    const values = await readFormValues(c);
    const returnTo = normalizeReturnTo(values.return_to);
    const sessionId = getCookie(c, deps.env.SESSION_COOKIE_NAME);
    if (sessionId) {
      await deps.sessionStore.delete(sessionId);
    }
    deleteCookie(c, deps.env.SESSION_COOKIE_NAME, { path: '/' });
    clearOktaLoginCookies(c, deps.env);
    return c.redirect(withSessionMessage(returnTo, { sessionFlash: 'Management session cleared.' }), 303);
  });

  app.get('/login', async (c) => {
    const session = await readOperatorSession(c, deps);
    const returnTo = normalizeReturnTo(c.req.query('return_to'));
    const accessIdentity =
      deps.env.AUTH_MODE === 'access'
        ? await verifyAccessAssertion(accessVerifier, c.req.header('cf-access-jwt-assertion'))
        : null;
    return c.html(
      renderLoginPage({
        page: buildPageChrome(deps.env, '/login', { return_to: returnTo }, session),
        ...(accessIdentity
          ? {
              accessIdentity: accessIdentity.ok
                ? { email: accessIdentity.email }
                : { reason: accessIdentity.reason },
            }
          : {}),
      }),
    );
  });

  app.get('/', async (c) => {
    // Best-effort dashboard enrichment: every probe degrades to undefined
    // (rendered as "unavailable") so a slow or partial registry never blocks
    // the launchpad. The review/recert probes are single list calls — no
    // per-item fan-out like the full queue pages.
    const [agents, skills, pendingReviews, recertification, attention, apiHealthy] = await Promise.all([
      deps.registryApi.listAgents().then((b) => b.agents.length).catch(() => undefined),
      deps.registryApi.listSkills().then((b) => b.skills.length).catch(() => undefined),
      deps.registryApi.listPendingReviews().then((b) => b.pending.length).catch(() => undefined),
      deps.registryApi
        .getRecertificationQueue()
        .then((q) => ({ due: q.due_count, approaching: q.approaching_count }))
        .catch(() => undefined),
      deps.registryApi
        .getAttention()
        .then((inbox) => ({
          total: inbox.totals.total,
          critical: inbox.totals.critical,
          warning: inbox.totals.warning,
          unavailable: inbox.totals.unavailable_categories,
        }))
        .catch(() => undefined),
      deps.registryApi.health().then((h) => h.ok).catch(() => false),
    ]);
    return c.html(
      renderHome({
        apiOrigin: deps.env.API_ORIGIN,
        ...(deps.env.VOCBENCH_UI_URL ? { vocbenchUiUrl: deps.env.VOCBENCH_UI_URL } : {}),
        ...(deps.env.API_DOCS_URL ? { apiDocsUrl: deps.env.API_DOCS_URL } : {}),
        ...(deps.env.MCP_URL ? { mcpUrl: deps.env.MCP_URL } : {}),
        counts: { agents, skills },
        pendingReviews,
        recertification,
        attention,
        apiHealthy,
        page: buildPageChrome(deps.env, c.req.path, c.req.query(), await readOperatorSession(c, deps)),
      }),
    );
  });

  app.get('/attention', async (c) => {
    const session = await readOperatorSession(c, deps);
    const filters = {
      category: (c.req.query('category') ?? '').trim(),
      severity: (c.req.query('severity') ?? '').trim(),
      expiringWithinDays: (c.req.query('expiring_within_days') ?? '').trim(),
    };

    const errors: string[] = [];
    const category = filters.category || undefined;
    if (
      category &&
      category !== 'trust_roots' &&
      category !== 'recertification' &&
      category !== 'ontology' &&
      category !== 'reviews' &&
      category !== 'advisories' &&
      category !== 'transparency'
    ) {
      errors.push('Category must be trust_roots, recertification, ontology, reviews, advisories, or transparency.');
    }
    const severity = filters.severity || undefined;
    if (severity && severity !== 'critical' && severity !== 'warning' && severity !== 'info') {
      errors.push('Severity must be critical, warning, or info.');
    }
    let expiringWithinDays: number | undefined;
    if (filters.expiringWithinDays) {
      const parsed = /^\d+$/.test(filters.expiringWithinDays)
        ? Number(filters.expiringWithinDays)
        : Number.NaN;
      if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > 365) {
        errors.push('Trust-root expiry window (expiring_within_days) must be an integer between 1 and 365.');
      } else {
        expiringWithinDays = parsed;
      }
    }

    if (errors.length > 0) {
      return c.html(
        renderAttention({
          error: errors.join(' '),
          filters,
          page: buildPageChrome(deps.env, c.req.path, c.req.query(), session),
        }),
        400,
      );
    }

    try {
      const inbox = await deps.registryApi.getAttention({
        ...(category ? { category: category as AttentionCategory } : {}),
        ...(severity ? { severity: severity as AttentionSeverity } : {}),
        ...(expiringWithinDays !== undefined ? { expiringWithinDays } : {}),
      });
      return c.html(
        renderAttention({
          inbox,
          filters,
          page: buildPageChrome(deps.env, c.req.path, c.req.query(), session),
        }),
      );
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return c.html(
        renderAttention({
          error: mapped.message,
          filters,
          page: buildPageChrome(deps.env, c.req.path, c.req.query(), session),
        }),
        mapped.status,
      );
    }
  });

  app.get('/trust-roots', async (c) => {
    const session = await readOperatorSession(c, deps);
    const expiringRaw = (c.req.query('expiring_within_days') ?? '').trim();
    const page = buildPageChrome(deps.env, c.req.path, c.req.query(), session);
    const render = (
      extra: { posture?: TrustRootPosture; error?: string },
      status: 200 | 400 | 401 | 403 | 404 | 409 | 500 | 502 | 503 | 504 = 200,
    ) =>
      c.html(
        renderTrustRoots({
          ...(extra.posture !== undefined ? { posture: extra.posture } : {}),
          ...(extra.error !== undefined ? { error: extra.error } : {}),
          filters: { expiringWithinDays: expiringRaw },
          page,
        }),
        status,
      );

    let expiringWithinDays: number | undefined;
    if (expiringRaw) {
      const parsed = /^\d+$/.test(expiringRaw) ? Number(expiringRaw) : Number.NaN;
      if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > 365) {
        return render(
          {
            error:
              'Trust-root expiry window (expiring_within_days) must be an integer between 1 and 365.',
          },
          400,
        );
      }
      expiringWithinDays = parsed;
    }

    try {
      const posture = await deps.registryApi.getTrustRootPosture(
        expiringWithinDays !== undefined ? { expiringWithinDays } : {},
      );
      return render({ posture });
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return render({ error: mapped.message }, mapped.status);
    }
  });

  app.get('/public-keys', async (c) => {
    const session = await readOperatorSession(c, deps);
    const values = {
      keyRef: (c.req.query('key_ref') ?? '').trim(),
      limit: (c.req.query('limit') ?? '').trim(),
      offset: (c.req.query('offset') ?? '').trim(),
    };
    const page = buildPageChrome(deps.env, c.req.path, c.req.query(), session);
    const render = (
      extra: {
        publicKeys?: TrustedPublicKeySummary[];
        selectedKey?: TrustedPublicKeyDetails;
        error?: string;
      },
      status: 200 | 400 | 401 | 403 | 404 | 409 | 500 | 502 | 503 | 504 = 200,
    ) =>
      c.html(
        renderPublicKeys({
          values,
          ...(extra.publicKeys !== undefined ? { publicKeys: extra.publicKeys } : {}),
          ...(extra.selectedKey !== undefined ? { selectedKey: extra.selectedKey } : {}),
          ...(extra.error !== undefined ? { error: extra.error } : {}),
          page,
        }),
        status,
      );

    const keyRef = values.keyRef || undefined;
    const errors: string[] = [];
    if (keyRef && keyRef.length > 500) {
      errors.push('Key reference must be at most 500 characters.');
    }
    let limit: number | undefined;
    if (values.limit) {
      const parsed = /^\d+$/.test(values.limit) ? Number(values.limit) : Number.NaN;
      if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > 500) {
        errors.push('Limit must be an integer between 1 and 500.');
      } else {
        limit = parsed;
      }
    }
    let offset: number | undefined;
    if (values.offset) {
      const parsed = /^\d+$/.test(values.offset) ? Number(values.offset) : Number.NaN;
      if (!Number.isSafeInteger(parsed) || parsed < 0) {
        errors.push('Offset must be an integer of 0 or greater.');
      } else {
        offset = parsed;
      }
    }
    if (errors.length > 0) {
      return render({ error: errors.join(' ') }, 400);
    }

    let publicKeys: TrustedPublicKeySummary[] | undefined;
    try {
      publicKeys = (
        await deps.registryApi.listPublicKeys({
          limit: limit ?? 100,
          offset: offset ?? 0,
        })
      ).public_keys;
      if (keyRef) {
        const selectedKey = await deps.registryApi.getPublicKey(keyRef);
        return render({ publicKeys, selectedKey });
      }
      return render({ publicKeys });
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return render(
        {
          ...(publicKeys !== undefined ? { publicKeys } : {}),
          error: mapped.message,
        },
        mapped.status,
      );
    }
  });

  app.get('/packages', async (c) => {
    const session = await readOperatorSession(c, deps);
    const values = {
      policyVersion: (c.req.query('policy_version') ?? '').trim(),
      ontologyVersion: (c.req.query('ontology_version') ?? '').trim(),
    };
    const page = buildPageChrome(deps.env, c.req.path, c.req.query(), session);
    const render = (
      extra: {
        policies?: PolicyPackageDetails[];
        ontologyPackages?: OntologyPackageDetails[];
        selectedPolicy?: PolicyPackageDetails;
        selectedOntology?: OntologyPackageDetails;
        error?: string;
      },
      status: 200 | 400 | 401 | 403 | 404 | 409 | 500 | 502 | 503 | 504 = 200,
    ) =>
      c.html(
        renderPackages({
          values,
          ...(extra.policies !== undefined ? { policies: extra.policies } : {}),
          ...(extra.ontologyPackages !== undefined ? { ontologyPackages: extra.ontologyPackages } : {}),
          ...(extra.selectedPolicy !== undefined ? { selectedPolicy: extra.selectedPolicy } : {}),
          ...(extra.selectedOntology !== undefined ? { selectedOntology: extra.selectedOntology } : {}),
          ...(extra.error !== undefined ? { error: extra.error } : {}),
          page,
        }),
        status,
      );

    const validationErrors: string[] = [];
    if (values.policyVersion.length > 200) {
      validationErrors.push('Policy version must be at most 200 characters.');
    }
    if (values.ontologyVersion.length > 200) {
      validationErrors.push('Ontology version must be at most 200 characters.');
    }
    if (validationErrors.length > 0) {
      return render({ error: validationErrors.join(' ') }, 400);
    }

    let policies: PolicyPackageDetails[];
    let ontologyPackages: OntologyPackageDetails[];
    try {
      const [policyList, ontologyList] = await Promise.all([
        deps.registryApi.listPolicyPackages(),
        deps.registryApi.listOntologyPackages(),
      ]);
      policies = policyList.policy_packages;
      ontologyPackages = ontologyList.ontology_packages;
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return render({ error: mapped.message }, mapped.status);
    }

    let selectedPolicy: PolicyPackageDetails | undefined;
    let selectedOntology: OntologyPackageDetails | undefined;
    const selectedErrors: string[] = [];
    let selectedStatus: 200 | 400 | 401 | 403 | 404 | 409 | 500 | 502 | 503 | 504 = 200;
    if (values.policyVersion) {
      try {
        selectedPolicy = await deps.registryApi.getPolicyPackage(values.policyVersion);
      } catch (err) {
        const mapped = mapRegistryApiError(err);
        selectedStatus = mapped.status;
        selectedErrors.push(mapped.message);
      }
    }
    if (values.ontologyVersion) {
      try {
        selectedOntology = await deps.registryApi.getOntologyPackage(values.ontologyVersion);
      } catch (err) {
        const mapped = mapRegistryApiError(err);
        if (selectedStatus === 200 || (selectedStatus < 500 && mapped.status >= 500)) {
          selectedStatus = mapped.status;
        }
        selectedErrors.push(mapped.message);
      }
    }
    return render(
      {
        policies,
        ontologyPackages,
        ...(selectedPolicy !== undefined ? { selectedPolicy } : {}),
        ...(selectedOntology !== undefined ? { selectedOntology } : {}),
        ...(selectedErrors.length > 0 ? { error: selectedErrors.join(' ') } : {}),
      },
      selectedStatus,
    );
  });

  app.get('/de-facto-terms', async (c) => {
    const session = await readOperatorSession(c, deps);
    const values = {
      status: (c.req.query('status') ?? '').trim(),
      ontologyVersion: (c.req.query('ontology_version') ?? '').trim(),
      origin: (c.req.query('origin') ?? '').trim(),
      since: (c.req.query('since') ?? '').trim(),
      until: (c.req.query('until') ?? '').trim(),
      windowDays: (c.req.query('window_days') ?? '').trim(),
    };
    const page = buildPageChrome(deps.env, c.req.path, c.req.query(), session);
    const render = (
      extra: {
        terms?: DeFactoTermDetails[];
        analysis?: DeFactoVocabularyAnalysis;
        error?: string;
      },
      status: 200 | 400 | 401 | 403 | 404 | 409 | 500 | 502 | 503 | 504 = 200,
    ) =>
      c.html(
        renderDeFactoTerms({
          values,
          ...(extra.terms !== undefined ? { terms: extra.terms } : {}),
          ...(extra.analysis !== undefined ? { analysis: extra.analysis } : {}),
          ...(extra.error !== undefined ? { error: extra.error } : {}),
          page,
        }),
        status,
      );

    const validationErrors: string[] = [];
    let statusFilter: DeFactoTermDetails['status'] | undefined;
    if (values.status) {
      if (
        values.status === 'candidate' ||
        values.status === 'promoted' ||
        values.status === 'rejected'
      ) {
        statusFilter = values.status;
      } else {
        validationErrors.push('Status must be candidate, promoted, or rejected.');
      }
    }
    let originFilter: 'draft_validation' | 'runtime_observation' | 'all' | undefined;
    if (values.origin) {
      if (
        values.origin === 'draft_validation' ||
        values.origin === 'runtime_observation' ||
        values.origin === 'all'
      ) {
        originFilter = values.origin;
      } else {
        validationErrors.push('Origin must be draft_validation, runtime_observation, or all.');
      }
    }
    if (values.ontologyVersion.length > 200) {
      validationErrors.push('Ontology version must be at most 200 characters.');
    }
    if (values.since.length > 100) {
      validationErrors.push('Since must be at most 100 characters.');
    } else if (values.since && !Number.isFinite(Date.parse(values.since))) {
      validationErrors.push('Since must be a valid timestamp.');
    }
    if (values.until.length > 100) {
      validationErrors.push('Until must be at most 100 characters.');
    } else if (values.until && !Number.isFinite(Date.parse(values.until))) {
      validationErrors.push('Until must be a valid timestamp.');
    }
    let windowDaysFilter: number | undefined;
    if (values.windowDays) {
      const parsed = /^\d+$/.test(values.windowDays) ? Number(values.windowDays) : NaN;
      if (!Number.isInteger(parsed) || parsed < 1 || parsed > 365) {
        validationErrors.push('Window days must be an integer between 1 and 365.');
      } else {
        windowDaysFilter = parsed;
      }
    }
    const sinceMs = values.since ? Date.parse(values.since) : NaN;
    const untilMs = values.until ? Date.parse(values.until) : NaN;
    if (Number.isFinite(sinceMs) && Number.isFinite(untilMs) && sinceMs > untilMs) {
      validationErrors.push('Since must not be later than until.');
    }
    if (validationErrors.length > 0) {
      return render({ error: validationErrors.join(' ') }, 400);
    }

    let terms: DeFactoTermDetails[] | undefined;
    let analysis: DeFactoVocabularyAnalysis | undefined;
    const readErrors: string[] = [];
    let readStatus: 200 | 400 | 401 | 403 | 404 | 409 | 500 | 502 | 503 | 504 = 200;
    try {
      terms = (
        await deps.registryApi.listDeFactoTerms(
          statusFilter ? { status: statusFilter } : undefined,
        )
      ).terms;
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      readStatus = mapped.status;
      readErrors.push(mapped.message);
    }
    try {
      const analysisOptions = {
        ...(values.ontologyVersion ? { ontologyVersion: values.ontologyVersion } : {}),
        ...(originFilter ? { origin: originFilter } : {}),
        ...(values.since ? { since: values.since } : {}),
        ...(values.until ? { until: values.until } : {}),
        ...(windowDaysFilter !== undefined ? { windowDays: windowDaysFilter } : {}),
      };
      analysis = await deps.registryApi.getDeFactoTermsAnalysis(
        Object.keys(analysisOptions).length > 0 ? analysisOptions : undefined,
      );
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      if (readStatus === 200 || (readStatus < 500 && mapped.status >= 500)) {
        readStatus = mapped.status;
      }
      readErrors.push(mapped.message);
    }
    return render(
      {
        ...(terms !== undefined ? { terms } : {}),
        ...(analysis !== undefined ? { analysis } : {}),
        ...(readErrors.length > 0 ? { error: readErrors.join(' ') } : {}),
      },
      readStatus,
    );
  });

  app.get('/time-aware', async (c) => {
    const session = await readOperatorSession(c, deps);
    const values = {
      validAt: (c.req.query('valid_at') ?? '').trim(),
      transactionAsOf: (c.req.query('transaction_as_of') ?? '').trim(),
      commitUrn: (c.req.query('commit_urn') ?? '').trim(),
      baseCommitUrn: (c.req.query('base_commit_urn') ?? '').trim(),
      commitId: (c.req.query('commit_id') ?? '').trim(),
      baseCommitId: (c.req.query('base_commit_id') ?? '').trim(),
      maxDepth: (c.req.query('max_depth') ?? '').trim(),
      maxNodes: (c.req.query('max_nodes') ?? '').trim(),
      otherCommitId: (c.req.query('other_commit_id') ?? '').trim(),
      pointerKind: (c.req.query('pointer_kind') ?? '').trim(),
      pointerName: (c.req.query('pointer_name') ?? '').trim(),
      author: (c.req.query('author') ?? '').trim(),
      since: (c.req.query('since') ?? '').trim(),
      until: (c.req.query('until') ?? '').trim(),
      limit: (c.req.query('limit') ?? '').trim(),
      offset: (c.req.query('offset') ?? '').trim(),
      refName: (c.req.query('ref_name') ?? '').trim(),
      tagName: (c.req.query('tag_name') ?? '').trim(),
      workspaceId: (c.req.query('workspace_id') ?? '').trim(),
    };
    const page = buildPageChrome(deps.env, c.req.path, c.req.query(), session);
    const render = (
      extra: {
        commits?: TimeAwareSummary[];
        refs?: TimeAwareSummary[];
        tags?: TimeAwareSummary[];
        workspaces?: TimeAwareSummary[];
        selectedCommit?: TimeAwareCommitDetails;
        selectedCommitDiff?: TimeAwareCommitDiff;
        selectedCommitAncestry?: TimeAwareCommitAncestry;
        selectedCommitDescendants?: TimeAwareCommitDescendants;
        selectedCommitMergeBase?: TimeAwareCommitMergeBase;
        selectedCommitRange?: TimeAwareCommitRange;
        pointerTimeline?: TimeAwarePointerTimeline;
        selectedRef?: TimeAwareRefDetails;
        selectedRefHistory?: TimeAwareRefHistory;
        selectedTag?: TimeAwareTagDetails;
        selectedWorkspace?: TimeAwareWorkspaceDetails;
        selectedWorkspaceHistory?: TimeAwareWorkspaceHistory;
        error?: string;
      },
      status: 200 | 400 | 401 | 403 | 404 | 409 | 500 | 502 | 503 | 504 = 200,
    ) =>
      c.html(
        renderTimeAware({
          values,
          ...(extra.commits !== undefined ? { commits: extra.commits } : {}),
          ...(extra.refs !== undefined ? { refs: extra.refs } : {}),
          ...(extra.tags !== undefined ? { tags: extra.tags } : {}),
          ...(extra.workspaces !== undefined ? { workspaces: extra.workspaces } : {}),
          ...(extra.selectedCommit !== undefined ? { selectedCommit: extra.selectedCommit } : {}),
          ...(extra.selectedCommitDiff !== undefined
            ? { selectedCommitDiff: extra.selectedCommitDiff }
            : {}),
          ...(extra.selectedCommitAncestry !== undefined
            ? { selectedCommitAncestry: extra.selectedCommitAncestry }
            : {}),
          ...(extra.selectedCommitDescendants !== undefined
            ? { selectedCommitDescendants: extra.selectedCommitDescendants }
            : {}),
          ...(extra.selectedCommitMergeBase !== undefined
            ? { selectedCommitMergeBase: extra.selectedCommitMergeBase }
            : {}),
          ...(extra.selectedCommitRange !== undefined
            ? { selectedCommitRange: extra.selectedCommitRange }
            : {}),
          ...(extra.pointerTimeline !== undefined
            ? { pointerTimeline: extra.pointerTimeline }
            : {}),
          ...(extra.selectedRef !== undefined ? { selectedRef: extra.selectedRef } : {}),
          ...(extra.selectedRefHistory !== undefined
            ? { selectedRefHistory: extra.selectedRefHistory }
            : {}),
          ...(extra.selectedTag !== undefined ? { selectedTag: extra.selectedTag } : {}),
          ...(extra.selectedWorkspace !== undefined
            ? { selectedWorkspace: extra.selectedWorkspace }
            : {}),
          ...(extra.selectedWorkspaceHistory !== undefined
            ? { selectedWorkspaceHistory: extra.selectedWorkspaceHistory }
            : {}),
          ...(extra.error !== undefined ? { error: extra.error } : {}),
          page,
        }),
        status,
      );

    const validationErrors: string[] = [];
    for (const [label, value] of [
      ['valid_at', values.validAt],
      ['transaction_as_of', values.transactionAsOf],
    ] as const) {
      if (!value) continue;
      if (value.length > 100) {
        validationErrors.push(`${label} must be at most 100 characters.`);
      } else if (Number.isNaN(Date.parse(value))) {
        validationErrors.push(`${label} must be an ISO-like datetime.`);
      }
    }
    for (const [label, value] of [
      ['Commit URN', values.commitUrn],
      ['Base commit URN', values.baseCommitUrn],
      ['Commit id', values.commitId],
      ['Base commit id', values.baseCommitId],
      ['Other commit id', values.otherCommitId],
      ['Ref name', values.refName],
      ['Tag name', values.tagName],
      ['Workspace id', values.workspaceId],
    ] as const) {
      if (value.length > 500) {
        validationErrors.push(`${label} must be at most 500 characters.`);
      }
    }
    for (const [label, value, max] of [
      ['max_depth', values.maxDepth, 25],
      ['max_nodes', values.maxNodes, 500],
      ['limit', values.limit, 200],
    ] as const) {
      if (!value) continue;
      const parsed = /^[0-9]+$/.test(value) ? Number(value) : NaN;
      if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > max) {
        validationErrors.push(`${label} must be an integer between 1 and ${max}.`);
      }
    }
    if (
      values.offset &&
      (!/^[0-9]+$/.test(values.offset) ||
        !Number.isSafeInteger(Number(values.offset)) ||
        Number(values.offset) < 0)
    ) {
      validationErrors.push('offset must be a non-negative integer.');
    }
    if (
      values.pointerKind &&
      values.pointerKind !== 'ref' &&
      values.pointerKind !== 'workspace'
    ) {
      validationErrors.push('pointer_kind must be ref or workspace.');
    }
    if (values.pointerName.length > 500) {
      validationErrors.push('pointer_name must be at most 500 characters.');
    }
    if (values.author.length > 200) {
      validationErrors.push('author must be at most 200 characters.');
    }
    for (const [label, value] of [
      ['since', values.since],
      ['until', values.until],
    ] as const) {
      if (!value) continue;
      if (value.length > 100) {
        validationErrors.push(`${label} must be at most 100 characters.`);
      } else if (Number.isNaN(Date.parse(value))) {
        validationErrors.push(`${label} must be an ISO-like datetime.`);
      }
    }
    if (
      values.since &&
      values.until &&
      !Number.isNaN(Date.parse(values.since)) &&
      !Number.isNaN(Date.parse(values.until)) &&
      Date.parse(values.since) > Date.parse(values.until)
    ) {
      validationErrors.push('since must not be after until.');
    }
    if (validationErrors.length > 0) {
      return render({ error: validationErrors.join(' ') }, 400);
    }

    const temporal = {
      ...(values.validAt ? { validAt: values.validAt } : {}),
      ...(values.transactionAsOf ? { transactionAsOf: values.transactionAsOf } : {}),
    };
    const refFilter = {
      ...(values.commitUrn ? { commitUrn: values.commitUrn } : {}),
      ...temporal,
    };
    const workspaceFilter = {
      ...(values.baseCommitUrn ? { baseCommitUrn: values.baseCommitUrn } : {}),
      ...temporal,
    };

    const readErrors: string[] = [];
    let readStatus: 200 | 400 | 401 | 403 | 404 | 409 | 500 | 502 | 503 | 504 = 200;
    const attempt = async <T>(fn: () => Promise<T>): Promise<T | undefined> => {
      try {
        return await fn();
      } catch (err) {
        const mapped = mapRegistryApiError(err);
        if (readStatus === 200 || (readStatus < 500 && mapped.status >= 500)) {
          readStatus = mapped.status;
        }
        readErrors.push(mapped.message);
        return undefined;
      }
    };

    const commitList = await attempt(() => deps.registryApi.listCommits(temporal));
    const pointerTimeline = await attempt(() =>
      deps.registryApi.getPointerTimeline({
        ...(values.pointerKind === 'ref' || values.pointerKind === 'workspace'
          ? { pointerKind: values.pointerKind }
          : {}),
        ...(values.pointerName ? { pointerName: values.pointerName } : {}),
        ...(values.author ? { author: values.author } : {}),
        ...(values.since ? { since: values.since } : {}),
        ...(values.until ? { until: values.until } : {}),
        ...(values.limit ? { limit: Number(values.limit) } : {}),
        ...(values.offset ? { offset: Number(values.offset) } : {}),
        ...temporal,
      }),
    );
    const refList = await attempt(() => deps.registryApi.listRefs(refFilter));
    const tagList = await attempt(() => deps.registryApi.listTags(refFilter));
    const workspaceList = await attempt(() => deps.registryApi.listWorkspaces(workspaceFilter));
    const selectedCommit = values.commitId
      ? await attempt(() => deps.registryApi.getCommit(values.commitId, temporal))
      : undefined;
    const selectedCommitDiff =
      values.commitId &&
      (values.baseCommitId ||
        (selectedCommit !== undefined && selectedCommit.parent_commits.length <= 1))
        ? await attempt(() =>
            deps.registryApi.getCommitDiff(values.commitId, {
              ...(values.baseCommitId ? { baseCommitId: values.baseCommitId } : {}),
              ...temporal,
            }),
          )
        : undefined;
    const selectedCommitAncestry = values.commitId
      ? await attempt(() =>
          deps.registryApi.getCommitAncestry(values.commitId, {
            ...(values.maxDepth ? { maxDepth: Number(values.maxDepth) } : {}),
            ...(values.maxNodes ? { maxNodes: Number(values.maxNodes) } : {}),
            ...temporal,
          }),
        )
      : undefined;
    const selectedCommitDescendants = values.commitId
      ? await attempt(() =>
          deps.registryApi.getCommitDescendants(values.commitId, {
            ...(values.maxDepth ? { maxDepth: Number(values.maxDepth) } : {}),
            ...(values.maxNodes ? { maxNodes: Number(values.maxNodes) } : {}),
            ...temporal,
          }),
        )
      : undefined;
    const selectedCommitMergeBase =
      values.commitId && values.otherCommitId
        ? await attempt(() =>
            deps.registryApi.getCommitMergeBase(values.commitId, values.otherCommitId, {
              ...(values.maxDepth ? { maxDepth: Number(values.maxDepth) } : {}),
              ...(values.maxNodes ? { maxNodes: Number(values.maxNodes) } : {}),
              ...temporal,
            }),
          )
        : undefined;
    const selectedCommitRange =
      values.commitId && values.baseCommitId
        ? await attempt(() =>
            deps.registryApi.getCommitRange(values.commitId, values.baseCommitId, {
              ...(values.maxDepth ? { maxDepth: Number(values.maxDepth) } : {}),
              ...(values.maxNodes ? { maxNodes: Number(values.maxNodes) } : {}),
              ...temporal,
            }),
          )
        : undefined;
    const selectedRef = values.refName
      ? await attempt(() => deps.registryApi.getRef(values.refName, temporal))
      : undefined;
    const selectedRefHistory = values.refName
      ? await attempt(() => deps.registryApi.getRefHistory(values.refName, temporal))
      : undefined;
    const selectedTag = values.tagName
      ? await attempt(() => deps.registryApi.getTag(values.tagName, temporal))
      : undefined;
    const selectedWorkspace = values.workspaceId
      ? await attempt(() => deps.registryApi.getWorkspace(values.workspaceId, temporal))
      : undefined;
    const selectedWorkspaceHistory = values.workspaceId
      ? await attempt(() => deps.registryApi.getWorkspaceHistory(values.workspaceId, temporal))
      : undefined;

    return render(
      {
        ...(commitList !== undefined ? { commits: commitList.commits } : {}),
        ...(refList !== undefined ? { refs: refList.refs } : {}),
        ...(tagList !== undefined ? { tags: tagList.tags } : {}),
        ...(workspaceList !== undefined ? { workspaces: workspaceList.workspaces } : {}),
        ...(selectedCommit !== undefined ? { selectedCommit } : {}),
        ...(selectedCommitDiff !== undefined ? { selectedCommitDiff } : {}),
        ...(selectedCommitAncestry !== undefined
          ? { selectedCommitAncestry }
          : {}),
        ...(selectedCommitDescendants !== undefined
          ? { selectedCommitDescendants }
          : {}),
        ...(selectedCommitMergeBase !== undefined
          ? { selectedCommitMergeBase }
          : {}),
        ...(selectedCommitRange !== undefined ? { selectedCommitRange } : {}),
        ...(pointerTimeline !== undefined ? { pointerTimeline } : {}),
        ...(selectedRef !== undefined ? { selectedRef } : {}),
        ...(selectedRefHistory !== undefined ? { selectedRefHistory } : {}),
        ...(selectedTag !== undefined ? { selectedTag } : {}),
        ...(selectedWorkspace !== undefined ? { selectedWorkspace } : {}),
        ...(selectedWorkspaceHistory !== undefined ? { selectedWorkspaceHistory } : {}),
        ...(readErrors.length > 0 ? { error: readErrors.join(' ') } : {}),
      },
      readStatus,
    );
  });

  app.get('/retention', async (c) => {
    const session = await readOperatorSession(c, deps);
    const values = {
      validAt: (c.req.query('valid_at') ?? '').trim(),
      transactionAsOf: (c.req.query('transaction_as_of') ?? '').trim(),
      rootId: (c.req.query('root_id') ?? '').trim(),
      manifestId: (c.req.query('manifest_id') ?? '').trim(),
      baseManifestId: (c.req.query('base_manifest_id') ?? '').trim(),
      gcJobId: (c.req.query('gc_job_id') ?? '').trim(),
    };
    const page = buildPageChrome(deps.env, c.req.path, c.req.query(), session);
    const render = (
      extra: {
        manifests?: TimeAwareSummary[];
        retentionRoots?: TimeAwareSummary[];
        gcJobs?: TimeAwareSummary[];
        retentionAnalysis?: TimeAwareRetentionRootAnalysis;
        gcPlanPreview?: TimeAwareGcPlanPreview;
        manifestDetails?: TimeAwareArtifactManifestDetails;
        manifestDiff?: TimeAwareArtifactManifestDiff;
        gcJobDetails?: TimeAwareGcJobDetails;
        gcJobExecutions?: TimeAwareGcJobExecutions;
        gcJobReclamationPreview?: TimeAwareGcJobReclamationPreview;
        gcJobReclamations?: TimeAwareGcJobReclamations;
        gcJobReclamationApprovals?: TimeAwareGcJobReclamationApprovals;
        error?: string;
      },
      status: 200 | 400 | 401 | 403 | 404 | 409 | 500 | 502 | 503 | 504 = 200,
    ) =>
      c.html(
        renderRetentionPlanning({
          values,
          ...(extra.manifests !== undefined ? { manifests: extra.manifests } : {}),
          ...(extra.retentionRoots !== undefined ? { retentionRoots: extra.retentionRoots } : {}),
          ...(extra.gcJobs !== undefined ? { gcJobs: extra.gcJobs } : {}),
          ...(extra.retentionAnalysis !== undefined
            ? { retentionAnalysis: extra.retentionAnalysis }
            : {}),
          ...(extra.gcPlanPreview !== undefined ? { gcPlanPreview: extra.gcPlanPreview } : {}),
          ...(extra.manifestDetails !== undefined ? { manifestDetails: extra.manifestDetails } : {}),
          ...(extra.manifestDiff !== undefined ? { manifestDiff: extra.manifestDiff } : {}),
          ...(extra.gcJobDetails !== undefined ? { gcJobDetails: extra.gcJobDetails } : {}),
          ...(extra.gcJobExecutions !== undefined
            ? { gcJobExecutions: extra.gcJobExecutions }
            : {}),
          ...(extra.gcJobReclamationPreview !== undefined
            ? { gcJobReclamationPreview: extra.gcJobReclamationPreview }
            : {}),
          ...(extra.gcJobReclamations !== undefined
            ? { gcJobReclamations: extra.gcJobReclamations }
            : {}),
          ...(extra.gcJobReclamationApprovals !== undefined
            ? { gcJobReclamationApprovals: extra.gcJobReclamationApprovals }
            : {}),
          ...(extra.error !== undefined ? { error: extra.error } : {}),
          page,
        }),
        status,
      );

    const validationErrors: string[] = [];
    for (const [label, value] of [
      ['valid_at', values.validAt],
      ['transaction_as_of', values.transactionAsOf],
    ] as const) {
      if (!value) continue;
      if (value.length > 100) {
        validationErrors.push(`${label} must be at most 100 characters.`);
      } else if (Number.isNaN(Date.parse(value))) {
        validationErrors.push(`${label} must be an ISO-like datetime.`);
      }
    }
    if (values.rootId.length > 500) {
      validationErrors.push('Retention root id must be at most 500 characters.');
    }
    if (values.manifestId.length > 500) {
      validationErrors.push('Manifest id must be at most 500 characters.');
    }
    if (values.baseManifestId.length > 500) {
      validationErrors.push('Base manifest id must be at most 500 characters.');
    }
    if (values.gcJobId.length > 500) {
      validationErrors.push('GC job id must be at most 500 characters.');
    }
    if (validationErrors.length > 0) {
      return render({ error: validationErrors.join(' ') }, 400);
    }

    const temporal = {
      ...(values.validAt ? { validAt: values.validAt } : {}),
      ...(values.transactionAsOf ? { transactionAsOf: values.transactionAsOf } : {}),
    };
    const readErrors: string[] = [];
    let readStatus: 200 | 400 | 401 | 403 | 404 | 409 | 500 | 502 | 503 | 504 = 200;
    const attempt = async <T>(fn: () => Promise<T>): Promise<T | undefined> => {
      try {
        return await fn();
      } catch (err) {
        const mapped = mapRegistryApiError(err);
        if (readStatus === 200 || (readStatus < 500 && mapped.status >= 500)) {
          readStatus = mapped.status;
        }
        readErrors.push(mapped.message);
        return undefined;
      }
    };

    const manifestList = await attempt(() => deps.registryApi.listArtifactManifests());
    const rootList = await attempt(() => deps.registryApi.listRetentionRoots());
    const gcJobList = await attempt(() => deps.registryApi.listGcJobs());
    const retentionAnalysis = values.rootId
      ? await attempt(() => deps.registryApi.analyzeRetentionRoot(values.rootId, temporal))
      : undefined;
    const gcPlanPreview = values.rootId
      ? await attempt(() => deps.registryApi.previewGcPlan(values.rootId, temporal))
      : undefined;
    const manifestDetails = values.manifestId
      ? await attempt(() => deps.registryApi.getArtifactManifest(values.manifestId))
      : undefined;
    const manifestDiff = values.manifestId
      ? await attempt(() =>
          deps.registryApi.getArtifactManifestDiff(values.manifestId, {
            ...(values.baseManifestId ? { baseManifestId: values.baseManifestId } : {}),
          }),
        )
      : undefined;
    const gcJobDetails = values.gcJobId
      ? await attempt(() => deps.registryApi.getGcJob(values.gcJobId))
      : undefined;
    const gcJobExecutions = values.gcJobId
      ? await attempt(() => deps.registryApi.listGcJobExecutions(values.gcJobId))
      : undefined;
    const gcJobReclamationPreview = values.gcJobId
      ? await attempt(() => deps.registryApi.getGcJobReclamationPreview(values.gcJobId))
      : undefined;
    const gcJobReclamations = values.gcJobId
      ? await attempt(() => deps.registryApi.listGcJobReclamations(values.gcJobId))
      : undefined;
    const gcJobReclamationApprovals = values.gcJobId
      ? await attempt(() =>
          deps.registryApi.listGcJobReclamationApprovals(values.gcJobId),
        )
      : undefined;

    const uniqueErrors = [...new Set(readErrors)];
    return render(
      {
        ...(manifestList !== undefined ? { manifests: manifestList.manifests } : {}),
        ...(rootList !== undefined ? { retentionRoots: rootList.retention_roots } : {}),
        ...(gcJobList !== undefined ? { gcJobs: gcJobList.gc_jobs } : {}),
        ...(retentionAnalysis !== undefined ? { retentionAnalysis } : {}),
        ...(gcPlanPreview !== undefined ? { gcPlanPreview } : {}),
        ...(manifestDetails !== undefined ? { manifestDetails } : {}),
        ...(manifestDiff !== undefined ? { manifestDiff } : {}),
        ...(gcJobDetails !== undefined ? { gcJobDetails } : {}),
        ...(gcJobExecutions !== undefined ? { gcJobExecutions } : {}),
        ...(gcJobReclamationPreview !== undefined ? { gcJobReclamationPreview } : {}),
        ...(gcJobReclamations !== undefined ? { gcJobReclamations } : {}),
        ...(gcJobReclamationApprovals !== undefined
          ? { gcJobReclamationApprovals }
          : {}),
        ...(uniqueErrors.length > 0 ? { error: uniqueErrors.join(' ') } : {}),
      },
      readStatus,
    );
  });

  app.get('/artifact-retention', async (c) => {
    const session = await readOperatorSession(c, deps);
    const values = {
      sha256: (c.req.query('sha256') ?? '').trim(),
      artifactUrn: (c.req.query('artifact_urn') ?? '').trim(),
    };
    const page = buildPageChrome(deps.env, c.req.path, c.req.query(), session);
    const render = (
      extra: { retention?: RegistryArtifactRetention; error?: string },
      status: 200 | 400 | 401 | 403 | 404 | 409 | 500 | 502 | 503 | 504 = 200,
    ) =>
      c.html(
        renderArtifactRetention({
          values,
          ...(extra.retention !== undefined ? { retention: extra.retention } : {}),
          ...(extra.error !== undefined ? { error: extra.error } : {}),
          page,
        }),
        status,
      );

    const validationErrors: string[] = [];
    if (values.sha256 && values.artifactUrn) {
      validationErrors.push('Provide either sha256 or artifact_urn, not both.');
    }
    let resolvedSha256: string | undefined;
    if (values.sha256) {
      if (!/^[0-9a-f]{64}$/.test(values.sha256)) {
        validationErrors.push('SHA-256 must be 64 lowercase hex characters.');
      } else if (!values.artifactUrn) {
        resolvedSha256 = values.sha256;
      }
    }
    if (values.artifactUrn) {
      const match = /^urn:sg:artifact:sha256:([0-9a-f]{64})$/.exec(values.artifactUrn);
      const extracted = match?.[1];
      if (!extracted) {
        validationErrors.push(
          'Artifact URN must be urn:sg:artifact:sha256:<64 lowercase hex characters>.',
        );
      } else if (!values.sha256) {
        resolvedSha256 = extracted;
      }
    }
    if (validationErrors.length > 0) {
      return render({ error: validationErrors.join(' ') }, 400);
    }
    if (!resolvedSha256) {
      return render({});
    }
    try {
      const retention = await deps.registryApi.getArtifactRetention(resolvedSha256);
      return render({ retention });
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return render({ error: mapped.message }, mapped.status);
    }
  });

  app.get('/artifacts', async (c) => {
    const session = await readOperatorSession(c, deps);
    const values = {
      sha256: (c.req.query('sha256') ?? '').trim(),
      artifactUrn: (c.req.query('artifact_urn') ?? '').trim(),
    };
    const page = buildPageChrome(deps.env, c.req.path, c.req.query(), session);
    const render = (
      extra: { artifact?: ArtifactBytesFetch; error?: string },
      status: 200 | 400 | 401 | 403 | 404 | 409 | 500 | 502 | 503 | 504 = 200,
    ) =>
      c.html(
        renderArtifactViewer({
          values,
          ...(extra.artifact !== undefined ? { artifact: extra.artifact } : {}),
          ...(extra.error !== undefined ? { error: extra.error } : {}),
          page,
        }),
        status,
      );

    const validationErrors: string[] = [];
    if (values.sha256 && values.artifactUrn) {
      validationErrors.push('Provide either sha256 or artifact_urn, not both.');
    }
    let resolvedSha256: string | undefined;
    if (values.sha256) {
      if (!/^[0-9a-f]{64}$/.test(values.sha256)) {
        validationErrors.push('SHA-256 must be 64 lowercase hex characters.');
      } else if (!values.artifactUrn) {
        resolvedSha256 = values.sha256;
      }
    }
    if (values.artifactUrn) {
      const match = /^urn:sg:artifact:sha256:([0-9a-f]{64})$/.exec(values.artifactUrn);
      const extracted = match?.[1];
      if (!extracted) {
        validationErrors.push(
          'Artifact URN must be urn:sg:artifact:sha256:<64 lowercase hex characters>.',
        );
      } else if (!values.sha256) {
        resolvedSha256 = extracted;
      }
    }
    if (validationErrors.length > 0) {
      return render({ error: validationErrors.join(' ') }, 400);
    }
    if (!resolvedSha256) {
      return render({});
    }
    try {
      const artifact = await deps.registryApi.fetchArtifactBytes(resolvedSha256);
      return render({ artifact });
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return render({ error: mapped.message }, mapped.status);
    }
  });

  app.get('/usage', async (c) => {
    const session = await readOperatorSession(c, deps);
    const values = {
      publicationUrn: (c.req.query('publication_urn') ?? '').trim(),
      artifactSha256: (c.req.query('artifact_sha256') ?? '').trim(),
      windowDays: (c.req.query('window_days') ?? '').trim(),
    };
    const page = buildPageChrome(deps.env, c.req.path, c.req.query(), session);
    const render = (
      extra: {
        usageSignal?: RegistryUsageSignal | null;
        usageFeedback?: UsageFeedbackSummary;
        error?: string;
      },
      status: 200 | 400 | 401 | 403 | 404 | 409 | 500 | 502 | 503 | 504 = 200,
    ) =>
      c.html(
        renderUsagePage({
          values,
          ...(extra.usageSignal !== undefined ? { usageSignal: extra.usageSignal } : {}),
          ...(extra.usageFeedback !== undefined ? { usageFeedback: extra.usageFeedback } : {}),
          ...(extra.error !== undefined ? { error: extra.error } : {}),
          page,
        }),
        status,
      );

    const validationErrors: string[] = [];
    if (values.publicationUrn.length > 500) {
      validationErrors.push('Publication URN must be at most 500 characters.');
    }
    if (values.publicationUrn && values.artifactSha256) {
      validationErrors.push('Provide either publication_urn or artifact_sha256, not both.');
    }
    if (values.artifactSha256 && !/^[0-9a-fA-F]{64}$/.test(values.artifactSha256)) {
      validationErrors.push('Artifact SHA-256 must be 64 hexadecimal characters.');
    }
    let windowDays: 30 | 90 | undefined;
    if (values.windowDays) {
      if (values.windowDays === '30' || values.windowDays === '90') {
        windowDays = values.windowDays === '30' ? 30 : 90;
      } else {
        validationErrors.push('Window days must be 30 or 90.');
      }
    }
    if (validationErrors.length > 0) {
      return render({ error: validationErrors.join(' ') }, 400);
    }
    if (!values.publicationUrn && !values.artifactSha256) {
      return render({});
    }

    const readErrors: string[] = [];
    let readStatus: 200 | 400 | 401 | 403 | 404 | 409 | 500 | 502 | 503 | 504 = 200;
    const attempt = async <T>(fn: () => Promise<T>): Promise<T | undefined> => {
      try {
        return await fn();
      } catch (err) {
        const mapped = mapRegistryApiError(err);
        if (readStatus === 200 || (readStatus < 500 && mapped.status >= 500)) {
          readStatus = mapped.status;
        }
        readErrors.push(mapped.message);
        return undefined;
      }
    };

    let usageSignal: RegistryUsageSignal | null | undefined;
    let usageFeedback: UsageFeedbackSummary | undefined;
    if (values.artifactSha256) {
      usageSignal = await attempt(() =>
        deps.registryApi.getUsageSignal({ artifactSha256: values.artifactSha256 }),
      );
    } else {
      usageSignal = await attempt(() =>
        deps.registryApi.getUsageSignal({ publicationUrn: values.publicationUrn }),
      );
      usageFeedback = await attempt(() =>
        deps.registryApi.getUsageFeedback({
          publicationUrn: values.publicationUrn,
          ...(windowDays !== undefined ? { windowDays } : {}),
        }),
      );
    }

    const uniqueErrors = [...new Set(readErrors)];
    return render(
      {
        ...(usageSignal !== undefined ? { usageSignal } : {}),
        ...(usageFeedback !== undefined ? { usageFeedback } : {}),
        ...(uniqueErrors.length > 0 ? { error: uniqueErrors.join(' ') } : {}),
      },
      readStatus,
    );
  });

  app.get('/attestations', async (c) => {
    const session = await readOperatorSession(c, deps);
    const values = {
      entityType: (c.req.query('entity_type') ?? '').trim(),
      entityKey: (c.req.query('entity_key') ?? '').trim(),
      version: (c.req.query('version') ?? '').trim(),
    };
    const page = buildPageChrome(deps.env, c.req.path, c.req.query(), session);
    const render = (
      extra: {
        entityType?: 'skill' | 'agent';
        entityKey?: string;
        version?: number;
        attestations?: AttestationRecord[];
        error?: string;
      },
      status: 200 | 400 | 401 | 403 | 404 | 409 | 500 | 502 | 503 | 504 = 200,
    ) =>
      c.html(
        renderAttestations({
          values,
          ...(extra.entityType !== undefined ? { entityType: extra.entityType } : {}),
          ...(extra.entityKey !== undefined ? { entityKey: extra.entityKey } : {}),
          ...(extra.version !== undefined ? { version: extra.version } : {}),
          ...(extra.attestations !== undefined ? { attestations: extra.attestations } : {}),
          ...(extra.error !== undefined ? { error: extra.error } : {}),
          page,
        }),
        status,
      );

    const validationErrors: string[] = [];
    let entityType: 'skill' | 'agent' | undefined;
    if (values.entityType) {
      if (values.entityType === 'skill' || values.entityType === 'agent') {
        entityType = values.entityType;
      } else {
        validationErrors.push('Entity type must be skill or agent.');
      }
    }
    if (values.entityKey.length > 200) {
      validationErrors.push('Entity key must be at most 200 characters.');
    } else if (values.entityKey && !/^[A-Za-z0-9][A-Za-z0-9:._/-]*$/.test(values.entityKey)) {
      validationErrors.push(
        'Entity key must start with a letter or digit and contain only letters, digits, and :._/- characters.',
      );
    }
    let version: number | undefined;
    if (values.version) {
      const parsed = /^\d+$/.test(values.version) ? Number(values.version) : Number.NaN;
      if (!Number.isSafeInteger(parsed) || parsed < 1) {
        validationErrors.push('Version must be a positive integer.');
      } else {
        version = parsed;
      }
    }
    const anyProvided = Boolean(values.entityType || values.entityKey || values.version);
    if (
      validationErrors.length === 0 &&
      anyProvided &&
      (!entityType || !values.entityKey || version === undefined)
    ) {
      validationErrors.push('Provide entity_type, entity_key, and version together.');
    }
    if (validationErrors.length > 0) {
      return render({ error: validationErrors.join(' ') }, 400);
    }
    if (!anyProvided || !entityType || !values.entityKey || version === undefined) {
      return render({});
    }

    try {
      const response =
        entityType === 'skill'
          ? await deps.registryApi.listSkillAttestations(values.entityKey, version)
          : await deps.registryApi.listAgentAttestations(values.entityKey, version);
      return render({
        entityType,
        entityKey: values.entityKey,
        version,
        attestations: response.attestations,
      });
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return render({ error: mapped.message }, mapped.status);
    }
  });

  app.get('/transparency', async (c) => {
    const session = await readOperatorSession(c, deps);
    const values = {
      logId: (c.req.query('log_id') ?? '').trim(),
      limit: (c.req.query('limit') ?? '').trim(),
      offset: (c.req.query('offset') ?? '').trim(),
      includeScoring: (c.req.query('include_scoring') ?? '').trim(),
    };
    const page = buildPageChrome(deps.env, c.req.path, c.req.query(), session);
    const render = (
      extra: {
        transparencyLogs?: TransparencyLogSummary[];
        selectedLog?: TransparencyLogDetails;
        verification?: TransparencyLogVerification;
        timeline?: TransparencyLogTimeline;
        witnessCoverage?: TransparencyWitnessCoverage;
        witnessCoverageError?: string;
        comparison?: GovernanceTransparencyComparison;
        comparisonError?: string;
        error?: string;
      },
      status: 200 | 400 | 401 | 403 | 404 | 409 | 500 | 502 | 503 | 504 = 200,
    ) =>
      c.html(
        renderTransparency({
          values,
          ...(extra.transparencyLogs !== undefined
            ? { transparencyLogs: extra.transparencyLogs }
            : {}),
          ...(extra.selectedLog !== undefined ? { selectedLog: extra.selectedLog } : {}),
          ...(extra.verification !== undefined ? { verification: extra.verification } : {}),
          ...(extra.timeline !== undefined ? { timeline: extra.timeline } : {}),
          ...(extra.witnessCoverage !== undefined
            ? { witnessCoverage: extra.witnessCoverage }
            : {}),
          ...(extra.witnessCoverageError !== undefined
            ? { witnessCoverageError: extra.witnessCoverageError }
            : {}),
          ...(extra.comparison !== undefined ? { comparison: extra.comparison } : {}),
          ...(extra.comparisonError !== undefined
            ? { comparisonError: extra.comparisonError }
            : {}),
          ...(extra.error !== undefined ? { error: extra.error } : {}),
          page,
        }),
        status,
      );

    const logId = values.logId || undefined;
    const errors: string[] = [];
    if (logId && logId.length > 500) {
      errors.push('Log id must be at most 500 characters.');
    }
    let limit: number | undefined;
    if (values.limit) {
      const parsed = /^\d+$/.test(values.limit) ? Number(values.limit) : Number.NaN;
      if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > 500) {
        errors.push('Limit must be an integer between 1 and 500.');
      } else {
        limit = parsed;
      }
    }
    let offset: number | undefined;
    if (values.offset) {
      const parsed = /^\d+$/.test(values.offset) ? Number(values.offset) : Number.NaN;
      if (!Number.isSafeInteger(parsed) || parsed < 0) {
        errors.push('Offset must be an integer of 0 or greater.');
      } else {
        offset = parsed;
      }
    }
    let includeScoring: boolean | undefined;
    if (values.includeScoring) {
      if (values.includeScoring !== 'true' && values.includeScoring !== 'false') {
        errors.push('include_scoring must be true or false.');
      } else {
        includeScoring = values.includeScoring === 'true';
      }
    }
    if (errors.length > 0) {
      return render({ error: errors.join(' ') }, 400);
    }

    let transparencyLogs: TransparencyLogSummary[];
    try {
      transparencyLogs = (
        await deps.registryApi.listTransparencyLogs({
          limit: limit ?? 100,
          offset: offset ?? 0,
        })
      ).transparency_logs;
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return render({ error: mapped.message }, mapped.status);
    }

    const [coverageResult, comparisonResult] = await Promise.allSettled([
      deps.registryApi.getWitnessCoverage(
        includeScoring !== undefined ? { includeScoring } : undefined,
      ),
      deps.registryApi.getGovernanceTransparencyComparison(),
    ]);
    const witnessCoverage =
      coverageResult.status === 'fulfilled' ? coverageResult.value : undefined;
    const witnessCoverageError =
      coverageResult.status === 'rejected'
        ? coverageResult.reason instanceof Error
          ? coverageResult.reason.message
          : 'Failed to load witness coverage.'
        : undefined;
    const comparison =
      comparisonResult.status === 'fulfilled' ? comparisonResult.value : undefined;
    const comparisonError =
      comparisonResult.status === 'rejected'
        ? comparisonResult.reason instanceof Error
          ? comparisonResult.reason.message
          : 'Failed to load the governance transparency comparison.'
        : undefined;
    const shared = {
      transparencyLogs,
      ...(witnessCoverage !== undefined ? { witnessCoverage } : {}),
      ...(witnessCoverageError !== undefined ? { witnessCoverageError } : {}),
      ...(comparison !== undefined ? { comparison } : {}),
      ...(comparisonError !== undefined ? { comparisonError } : {}),
    };

    if (logId) {
      try {
        const [selectedLog, verification, timeline] = await Promise.all([
          deps.registryApi.getTransparencyLog(logId),
          deps.registryApi.getTransparencyLogVerification(logId),
          deps.registryApi.getTransparencyLogTimeline(logId),
        ]);
        return render({
          ...shared,
          selectedLog,
          verification,
          timeline,
        });
      } catch (err) {
        const mapped = mapRegistryApiError(err);
        return render(
          {
            ...shared,
            error: mapped.message,
          },
          mapped.status,
        );
      }
    }
    return render(shared);
  });

  app.get('/governance-log', async (c) => {
    const session = await readOperatorSession(c, deps);
    const leafIndexRaw = (c.req.query('leaf_index') ?? '').trim();
    const page = buildPageChrome(deps.env, c.req.path, c.req.query(), session);
    const render = (
      extra: {
        state?: GovernanceLogState;
        replay?: GovernanceLogReplay;
        proof?: GovernanceLogProof;
        error?: string;
      },
      status: 200 | 400 | 401 | 403 | 404 | 409 | 500 | 502 | 503 | 504 = 200,
    ) =>
      c.html(
        renderGovernanceLog({
          values: { leafIndex: leafIndexRaw },
          ...(extra.state !== undefined ? { state: extra.state } : {}),
          ...(extra.replay !== undefined ? { replay: extra.replay } : {}),
          ...(extra.proof !== undefined ? { proof: extra.proof } : {}),
          ...(extra.error !== undefined ? { error: extra.error } : {}),
          page,
        }),
        status,
      );

    let leafIndex: number | undefined;
    if (leafIndexRaw) {
      const parsed = /^\d+$/.test(leafIndexRaw) ? Number(leafIndexRaw) : Number.NaN;
      if (!Number.isSafeInteger(parsed) || parsed < 0) {
        return render({ error: 'Leaf index must be an integer of 0 or greater.' }, 400);
      }
      leafIndex = parsed;
    }

    let state: GovernanceLogState;
    let replay: GovernanceLogReplay;
    try {
      [state, replay] = await Promise.all([
        deps.registryApi.getGovernanceLog(),
        deps.registryApi.replayGovernanceLog(),
      ]);
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return render({ error: mapped.message }, mapped.status);
    }

    if (leafIndex !== undefined) {
      try {
        const proof = await deps.registryApi.getGovernanceLogProof(leafIndex);
        return render({ state, replay, proof });
      } catch (err) {
        const mapped = mapRegistryApiError(err);
        return render({ state, replay, error: mapped.message }, mapped.status);
      }
    }
    return render({ state, replay });
  });

  app.get('/tuf', async (c) => {
    const session = await readOperatorSession(c, deps);
    const values = {
      repositoryId: (c.req.query('repository_id') ?? '').trim(),
      role: (c.req.query('role') ?? '').trim(),
      version: (c.req.query('version') ?? '').trim(),
      roleName: (c.req.query('role_name') ?? '').trim(),
      targetPath: (c.req.query('target_path') ?? '').trim(),
    };
    const page = buildPageChrome(deps.env, c.req.path, c.req.query(), session);
    const render = (
      extra: {
        status?: TufRepositoryStatus;
        metadata?: TufMetadataFetch;
        targetContent?: TufTargetContentFetch;
        verification?: TufTargetVerification;
        error?: string;
      },
      status: 200 | 400 | 401 | 403 | 404 | 409 | 500 | 502 | 503 | 504 = 200,
    ) =>
      c.html(
        renderTuf({
          values,
          ...(extra.status !== undefined ? { status: extra.status } : {}),
          ...(extra.metadata !== undefined ? { metadata: extra.metadata } : {}),
          ...(extra.targetContent !== undefined ? { targetContent: extra.targetContent } : {}),
          ...(extra.verification !== undefined ? { verification: extra.verification } : {}),
          ...(extra.error !== undefined ? { error: extra.error } : {}),
          page,
        }),
        status,
      );

    const hasInputs = Boolean(
      values.repositoryId || values.role || values.version || values.roleName || values.targetPath,
    );
    if (!hasInputs) {
      return render({});
    }
    const errors: string[] = [];
    if (!values.repositoryId) {
      errors.push('Repository id is required.');
    } else if (!TUF_REPOSITORY_ID_PATTERN.test(values.repositoryId)) {
      errors.push(
        'Repository id must be 3-63 lowercase letters, digits, or dashes and start with a letter.',
      );
    }
    let role: TufRole | undefined;
    if (values.role) {
      if (!(TUF_ROLES as readonly string[]).includes(values.role)) {
        errors.push('Role must be one of: root, targets, snapshot, timestamp, mirrors.');
      } else {
        role = values.role as TufRole;
      }
    }
    let version: number | undefined;
    if (values.version) {
      const parsed = /^\d+$/.test(values.version) ? Number(values.version) : Number.NaN;
      if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > 2_147_483_647) {
        errors.push('Version must be an integer between 1 and 2147483647.');
      } else {
        version = parsed;
      }
    }
    if (version !== undefined && !values.role) {
      errors.push('Role is required when version is specified.');
    }
    let roleName: string | undefined;
    if (values.roleName) {
      if (!TUF_DELEGATED_ROLE_NAME_PATTERN.test(values.roleName) || (TUF_ROLES as readonly string[]).includes(values.roleName)) {
        errors.push('Delegated role name must be a safe delegated role name and not a top-level role.');
      } else if (role !== 'targets') {
        errors.push('Delegated role name requires role targets.');
      } else {
        roleName = values.roleName;
      }
    }
    let targetPath: string | undefined;
    if (values.targetPath) {
      const segments = values.targetPath.split('/');
      const targetPathValid =
        values.targetPath.length > 0 &&
        values.targetPath.length <= TUF_TARGET_PATH_MAX_LENGTH &&
        !values.targetPath.includes('\\') &&
        !values.targetPath.includes('\0') &&
        segments.length >= 1 &&
        segments.length <= TUF_TARGET_PATH_MAX_SEGMENTS &&
        segments.every((segment) => {
          const stem = segment.split('.')[0]?.toUpperCase() ?? '';
          return (
            TUF_TARGET_PATH_PATTERN.test(segment) &&
            !segment.includes('..') &&
            !segment.endsWith('.') &&
            !TUF_WINDOWS_RESERVED_TARGET_NAMES.has(stem)
          );
        });
      if (!targetPathValid) {
        errors.push(
          'Target path must be 1-16 safe relative segments of 1-200 ASCII letters, digits, dots, underscores, or dashes (total at most 512, no double-dot segments, no trailing dot).',
        );
      } else {
        targetPath = values.targetPath;
      }
    }
    if (errors.length > 0) {
      return render({ error: errors.join(' ') }, 400);
    }

    const repositoryId = values.repositoryId;
    try {
      const status = await deps.registryApi.getTufStatus(repositoryId);
      const [metadata, targetContent, verification] = await Promise.all([
        role
          ? deps.registryApi.fetchTufMetadata(repositoryId, {
              role,
              ...(version !== undefined ? { version } : {}),
              ...(roleName !== undefined ? { roleName } : {}),
            })
          : Promise.resolve(undefined),
        targetPath
          ? deps.registryApi.fetchTufTargetContent(repositoryId, targetPath)
          : Promise.resolve(undefined),
        targetPath
          ? deps.registryApi.verifyTufTarget(repositoryId, targetPath)
          : Promise.resolve(undefined),
      ]);
      return render({
        status,
        ...(metadata !== undefined ? { metadata } : {}),
        ...(targetContent !== undefined ? { targetContent } : {}),
        ...(verification !== undefined ? { verification } : {}),
      });
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return render({ error: mapped.message }, mapped.status);
    }
  });

  app.get('/events', async (c) => {
    const session = await readOperatorSession(c, deps);
    const values = {
      eventType: (c.req.query('event_type') ?? '').trim(),
      publicationUrn: (c.req.query('publication_urn') ?? '').trim(),
      logicalKey: (c.req.query('logical_key') ?? '').trim(),
      since: (c.req.query('since') ?? '').trim(),
      until: (c.req.query('until') ?? '').trim(),
      afterPosition: (c.req.query('after_position') ?? '').trim(),
      limit: (c.req.query('limit') ?? '').trim(),
    };
    const page = buildPageChrome(deps.env, c.req.path, c.req.query(), session);
    const render = (
      extra: { result?: GovernanceEventPage; error?: string },
      status: 200 | 400 | 401 | 403 | 404 | 409 | 500 | 502 | 503 | 504 = 200,
    ) =>
      c.html(
        renderEvents({
          values,
          ...(extra.result !== undefined ? { result: extra.result } : {}),
          ...(extra.error !== undefined ? { error: extra.error } : {}),
          page,
        }),
        status,
      );

    const errors: string[] = [];
    if (values.eventType.length > 100) {
      errors.push('Event type must be at most 100 characters.');
    }
    if (values.publicationUrn.length > 500) {
      errors.push('Publication URN must be at most 500 characters.');
    }
    if (values.logicalKey.length > 500) {
      errors.push('Logical key must be at most 500 characters.');
    }
    if (values.since.length > 100) {
      errors.push('Since must be at most 100 characters.');
    }
    if (values.until.length > 100) {
      errors.push('Until must be at most 100 characters.');
    }
    let afterPosition: number | undefined;
    if (values.afterPosition) {
      const parsed = /^\d+$/.test(values.afterPosition) ? Number(values.afterPosition) : Number.NaN;
      if (!Number.isSafeInteger(parsed) || parsed < 0) {
        errors.push('After position must be an integer of 0 or greater.');
      } else {
        afterPosition = parsed;
      }
    }
    let limit: number | undefined;
    if (values.limit) {
      const parsed = /^\d+$/.test(values.limit) ? Number(values.limit) : Number.NaN;
      if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > 200) {
        errors.push('Limit must be an integer between 1 and 200.');
      } else {
        limit = parsed;
      }
    }
    if (errors.length > 0) {
      return render({ error: errors.join(' ') }, 400);
    }

    try {
      const result = await deps.registryApi.listEvents({
        ...(values.eventType ? { eventType: values.eventType } : {}),
        ...(values.publicationUrn ? { publicationUrn: values.publicationUrn } : {}),
        ...(values.logicalKey ? { logicalKey: values.logicalKey } : {}),
        ...(values.since ? { since: values.since } : {}),
        ...(values.until ? { until: values.until } : {}),
        ...(afterPosition !== undefined ? { afterPosition } : {}),
        ...(limit !== undefined ? { limit } : {}),
      });
      return render({ result });
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return render({ error: mapped.message }, mapped.status);
    }
  });

  app.get('/advisories', async (c) => {
    const session = await readOperatorSession(c, deps);
    const values = {
      advisoryId: (c.req.query('advisory_id') ?? '').trim(),
      limit: (c.req.query('limit') ?? '').trim(),
      offset: (c.req.query('offset') ?? '').trim(),
    };
    const page = buildPageChrome(deps.env, c.req.path, c.req.query(), session);
    const render = (
      extra: {
        advisories?: AdvisoryRecord[];
        selectedAdvisory?: AdvisoryRecord;
        error?: string;
      },
      status: 200 | 400 | 401 | 403 | 404 | 409 | 500 | 502 | 503 | 504 = 200,
    ) =>
      c.html(
        renderAdvisories({
          values,
          ...(extra.advisories !== undefined ? { advisories: extra.advisories } : {}),
          ...(extra.selectedAdvisory !== undefined
            ? { selectedAdvisory: extra.selectedAdvisory }
            : {}),
          ...(extra.error !== undefined ? { error: extra.error } : {}),
          page,
        }),
        status,
      );

    const advisoryId = values.advisoryId || undefined;
    const errors: string[] = [];
    if (advisoryId && advisoryId.length > 200) {
      errors.push('Advisory id must be at most 200 characters.');
    }
    let limit: number | undefined;
    if (values.limit) {
      const parsed = /^\d+$/.test(values.limit) ? Number(values.limit) : Number.NaN;
      if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > 200) {
        errors.push('Limit must be an integer between 1 and 200.');
      } else {
        limit = parsed;
      }
    }
    let offset: number | undefined;
    if (values.offset) {
      const parsed = /^\d+$/.test(values.offset) ? Number(values.offset) : Number.NaN;
      if (!Number.isSafeInteger(parsed) || parsed < 0) {
        errors.push('Offset must be an integer of 0 or greater.');
      } else {
        offset = parsed;
      }
    }
    if (errors.length > 0) {
      return render({ error: errors.join(' ') }, 400);
    }

    let advisories: AdvisoryRecord[] | undefined;
    try {
      advisories = (
        await deps.registryApi.listAdvisories({
          limit: limit ?? 100,
          offset: offset ?? 0,
        })
      ).advisories;
      if (advisoryId) {
        const { advisory } = await deps.registryApi.getAdvisory(advisoryId);
        return render({ advisories, selectedAdvisory: advisory });
      }
      return render({ advisories });
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return render(
        {
          ...(advisories !== undefined ? { advisories } : {}),
          error: mapped.message,
        },
        mapped.status,
      );
    }
  });

  app.get('/webhooks', async (c) => {
    const session = await readOperatorSession(c, deps);
    const values = {
      subscriptionId: (c.req.query('subscription_id') ?? '').trim(),
      limit: (c.req.query('limit') ?? '').trim(),
      offset: (c.req.query('offset') ?? '').trim(),
    };
    const page = buildPageChrome(deps.env, c.req.path, c.req.query(), session);
    const render = (
      extra: {
        subscriptions?: WebhookSubscription[];
        selectedSubscription?: WebhookSubscription;
        deliveries?: WebhookDelivery[];
        error?: string;
      },
      status: 200 | 400 | 401 | 403 | 404 | 409 | 500 = 200,
    ) =>
      c.html(
        renderWebhooks({
          values,
          canInspect: Boolean(session),
          ...(extra.subscriptions !== undefined ? { subscriptions: extra.subscriptions } : {}),
          ...(extra.selectedSubscription !== undefined
            ? { selectedSubscription: extra.selectedSubscription }
            : {}),
          ...(extra.deliveries !== undefined ? { deliveries: extra.deliveries } : {}),
          ...(extra.error !== undefined ? { error: extra.error } : {}),
          page,
        }),
        status,
      );

    const subscriptionId = values.subscriptionId || undefined;
    const errors: string[] = [];
    if (subscriptionId && subscriptionId.length > 64) {
      errors.push('Subscription id must be at most 64 characters.');
    }
    let limit: number | undefined;
    if (values.limit) {
      const parsed = /^\d+$/.test(values.limit) ? Number(values.limit) : Number.NaN;
      if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > 200) {
        errors.push('Limit must be an integer between 1 and 200.');
      } else {
        limit = parsed;
      }
    }
    let offset: number | undefined;
    if (values.offset) {
      const parsed = /^\d+$/.test(values.offset) ? Number(values.offset) : Number.NaN;
      if (!Number.isSafeInteger(parsed) || parsed < 0) {
        errors.push('Offset must be an integer of 0 or greater.');
      } else {
        offset = parsed;
      }
    }
    if (errors.length > 0) {
      return render({ error: errors.join(' ') }, 400);
    }
    if (!session) {
      return render({});
    }

    let subscriptions: WebhookSubscription[] | undefined;
    try {
      subscriptions = (
        await deps.registryApi.listWebhookSubscriptions({ limit: 200 }, session.apiToken)
      ).subscriptions;
      if (subscriptionId) {
        const [selectedSubscription, deliveryResult] = await Promise.all([
          deps.registryApi.getWebhookSubscription(subscriptionId, session.apiToken),
          deps.registryApi.listWebhookDeliveries(
            subscriptionId,
            { limit: limit ?? 50, offset: offset ?? 0 },
            session.apiToken,
          ),
        ]);
        return render({
          subscriptions,
          selectedSubscription,
          deliveries: deliveryResult.deliveries,
        });
      }
      return render({ subscriptions });
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return render(
        {
          ...(subscriptions !== undefined ? { subscriptions } : {}),
          error: mapped.message,
        },
        mapped.status,
      );
    }
  });

  app.get('/reviews', async (c) => {
    const session = await readOperatorSession(c, deps);
    const flash = c.req.query('flash');
    try {
      const items = await loadReviewQueue(deps.registryApi);
      return c.html(
        renderReviews({
          items,
          ...(flash ? { flash } : {}),
          page: buildPageChrome(deps.env, c.req.path, c.req.query(), session),
        }),
      );
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return c.html(
        renderReviews({
          items: [],
          error: mapped.message,
          page: buildPageChrome(deps.env, c.req.path, c.req.query(), session),
        }),
        mapped.status,
      );
    }
  });

  app.post('/reviews/:entityType/:key/versions/:version', async (c) => {
    const entityType = c.req.param('entityType');
    const logicalKey = c.req.param('key') ?? '';
    const rawVersion = c.req.param('version');
    const version = rawVersion ? parseVersion(rawVersion) : null;
    const values = await readFormValues(c);
    const session = await readOperatorSession(c, deps);

    const renderQueue = async (input: {
      status?: 200 | 400 | 401 | 403 | 404 | 409 | 500;
      flash?: string;
      error?: string;
      sessionError?: string;
    }) => {
      const items = await loadReviewQueue(deps.registryApi).catch(() => [] as ReviewQueueItem[]);
      return c.html(
        renderReviews({
          items,
          ...(input.flash ? { flash: input.flash } : {}),
          ...(input.error ? { error: input.error } : {}),
          page: buildPageChrome(
            deps.env,
            '/reviews',
            c.req.query(),
            await readOperatorSession(c, deps),
            input.sessionError ? { sessionError: input.sessionError } : undefined,
          ),
        }),
        input.status ?? 200,
      );
    };

    if (entityType !== 'skill' && entityType !== 'agent') {
      return await renderQueue({ status: 400, error: `Unknown review target: ${entityType}.` });
    }
    if (!version) {
      return await renderQueue({ status: 400, error: 'Invalid version for review.' });
    }
    if (!session) {
      return await renderQueue({
        status: 401,
        error: 'Sign in with an API bearer token first.',
        sessionError: 'Sign in with an API bearer token first.',
      });
    }
    if (!isAdminSession(session, deps.env)) {
      return await renderQueue({
        status: 403,
        error: 'Admin access is required to review versions.',
        sessionError: 'Admin access is required to review versions.',
      });
    }
    const decision =
      values.decision === 'approve' ? 'approve' : values.decision === 'reject' ? 'reject' : null;
    const author = (values.author ?? '').trim();
    if (!decision) {
      return await renderQueue({ status: 400, error: 'Choose approve or reject.' });
    }
    if (!author) {
      return await renderQueue({ status: 400, error: 'A reviewer name is required.' });
    }

    const payload: ReviewVersionInput = {
      decision,
      author,
      ...(values.review_role && values.review_role.trim() ? { review_role: values.review_role.trim() } : {}),
      ...(values.note && values.note.trim() ? { note: values.note.trim() } : {}),
    };

    try {
      if (entityType === 'skill') {
        await deps.registryApi.reviewSkillVersion(logicalKey, version, payload, session.apiToken);
      } else {
        await deps.registryApi.reviewAgentVersion(logicalKey, version, payload, session.apiToken);
      }
      return await renderQueue({
        flash: `Review recorded — ${decision} for ${logicalKey} version ${version}.`,
      });
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return await renderQueue({ status: mapped.status, error: mapped.message });
    }
  });

  app.get('/graph', async (c) => {
    const requested = (c.req.query('root_urn') ?? '').trim();
    const depth = parseGraphDepth(c.req.query('depth'));
    const session = await readOperatorSession(c, deps);

    // No explicit root: pick one that exists (first agent, else first skill)
    // instead of a hardcoded URN that only ever existed in demo data.
    let rootUrn = requested;
    if (!rootUrn) {
      rootUrn = await resolveDefaultGraphRoot(deps.registryApi);
    }

    try {
      const graph = await deps.registryApi.getGraphSubgraph(rootUrn, depth);
      return c.html(
        renderGraphPage({
          graph,
          defaults: { rootUrn, depth },
          page: buildPageChrome(deps.env, c.req.path, c.req.query(), session),
        }),
      );
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      // A missing root is normal for an empty registry: show an empty graph page
      // (200) instead of a 404 for a nav-reachable page. Root-not-found gets a
      // pick-list of existing roots so the page is never a dead end.
      const status = mapped.status === 404 ? 200 : mapped.status;
      const rootSuggestions =
        err instanceof RegistryApiError && err.code === 'GRAPH_ROOT_NOT_FOUND'
          ? await listGraphRootSuggestions(deps.registryApi)
          : [];
      return c.html(
        renderGraphPage({
          graph: {
            root_urn: rootUrn,
            depth,
            nodes: [],
            edges: [],
          },
          defaults: { rootUrn, depth },
          error: mapped.message,
          ...(rootSuggestions.length > 0 ? { rootSuggestions } : {}),
          page: buildPageChrome(deps.env, c.req.path, c.req.query(), session),
        }),
        status,
      );
    }
  });

  app.get('/agents', async (c) => {
    const session = await readOperatorSession(c, deps);
    const query = (c.req.query('q') ?? '').trim();
    const mode = c.req.query('mode') === 'keyword' ? ('keyword' as const) : ('semantic' as const);
    if (query.length > 0) {
      try {
        const result = await deps.registryApi.searchRegistry({ query, type: 'agent', mode, limit: PAGE_SIZE });
        return c.html(
          renderAgents({
            agents: result.agents,
            statusByKey: await agentStatusMap(deps.registryApi, result.agents),
            matchByKey: Object.fromEntries(result.agents.map((agent) => [agent.agent_key, agent.match])),
            search: { query, mode, resultCount: result.agents.length },
            page: buildPageChrome(deps.env, c.req.path, c.req.query(), session),
          }),
        );
      } catch (err) {
        const mapped = mapRegistryApiError(err);
        return c.html(
          renderAgents({
            agents: [],
            search: { query, mode, error: mapped.message },
            page: buildPageChrome(deps.env, c.req.path, c.req.query(), session),
          }),
          mapped.status,
        );
      }
    }

    const page = parsePageParam(c.req.query('page'));
    const offset = (page - 1) * PAGE_SIZE;
    const tag = (c.req.query('tag') ?? '').trim();
    const body = await deps.registryApi.listAgents({
      limit: PAGE_SIZE,
      offset,
      sort: 'trust',
      ...(tag ? { tag } : {}),
    });
    const statusByKey = await agentStatusMap(deps.registryApi, body.agents);
    return c.html(
      renderAgents({
        ...body,
        statusByKey,
        ...(tag ? { tagFilter: tag } : {}),
        paging: { page, pageSize: PAGE_SIZE, hasNext: body.agents.length === PAGE_SIZE, basePath: '/agents' },
        page: buildPageChrome(deps.env, c.req.path, c.req.query(), await readOperatorSession(c, deps)),
      }),
    );
  });

  app.get('/agents/new', async (c) =>
    c.html(
      renderNewAgentForm({
        page: buildPageChrome(deps.env, c.req.path, c.req.query(), await readOperatorSession(c, deps)),
      }),
    ),
  );

  app.post('/agents/new', async (c) => {
    const values = await readFormValues(c);
const session = await readOperatorSession(c, deps);
    const apiToken = session?.apiToken;
    if (!apiToken) {
      return c.html(
        renderNewAgentForm({
          error: 'Sign in with an API bearer token first.',
          values,
          page: buildPageChrome(deps.env, c.req.path, c.req.query(), session, {
            sessionError: 'Sign in with an API bearer token first.',
          }),
        }),
        401,
      );
    }
    if (!isAdminSession(session, deps.env)) {
      return c.html(
        renderNewAgentForm({
          error: 'Admin access is required to create agents.',
          values,
          page: buildPageChrome(deps.env, c.req.path, c.req.query(), session, {
            sessionError: 'Admin access is required to create agents.',
          }),
        }),
        403,
      );
    }

    try {
      const created = await deps.registryApi.createAgent(buildCreateAgentInput(values), apiToken);
      const agentKey = String(created.agent.properties.agent_key ?? values.agent_key);
      return c.redirect(`/agents/${encodeURIComponent(agentKey)}?flash=${encodeURIComponent('Agent created.')}`, 303);
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return c.html(
        renderNewAgentForm({
          error: mapped.message,
          values,
          page: buildPageChrome(deps.env, c.req.path, c.req.query(), session),
        }),
        mapped.status,
      );
    }
  });

  app.get('/agents/:agentKey', async (c) => {
    try {
      const body = await deps.registryApi.getAgent(c.req.param('agentKey'));
      const flash = c.req.query('flash');

      // Evidence + history are best-effort enrichment; the page must render
      // even when a downstream read fails.
      let activeEvidence: ReviewEvidenceArtifact[] = [];
      let evidenceErrors: string[] = [];
      let provenance: ProvenanceRecord | undefined;
      let usage: RegistryUsageSignal | null = null;
      let usageFeedback: UsageFeedbackSummary | undefined;
      let gateHints: PublicationGateHints | null = null;
      const activeUrn = body.active_version?.agent_version.urn;
      if (activeUrn) {
        usage = await deps.registryApi.getUsageSignal({ publicationUrn: activeUrn }).catch(() => null);
        usageFeedback = await deps.registryApi
          .getUsageFeedback({ publicationUrn: activeUrn })
          .catch(() => undefined);
        try {
          const { versions } = await deps.registryApi.listAgentVersions(c.req.param('agentKey'));
          const activeVersion = versions.find((candidate) => candidate.agent_version.urn === activeUrn);
          const loaded = await loadValidationEvidence(deps.registryApi, activeVersion?.governance_artifacts);
          activeEvidence = loaded.evidence;
          evidenceErrors = loaded.errors;
          const versionNumber = versionOfProperties(activeVersion?.agent_version.properties ?? {});
          if (versionNumber !== null) {
            provenance = await deps.registryApi
              .getAgentProvenance(c.req.param('agentKey'), versionNumber)
              .catch(() => undefined);
            // Gate hints (build plan 3.3c) for the active version; best-effort.
            gateHints = await deps.registryApi
              .getAgentGateHints(c.req.param('agentKey'), versionNumber)
              .catch(() => null);
          }
        } catch (err) {
          evidenceErrors = [
            `Version evidence unavailable: ${err instanceof Error ? err.message : 'unknown error'}`,
          ];
        }
      }

      return c.html(
        renderAgentDetails({
          details: body,
          ...(flash ? { flash } : {}),
          activeEvidence,
          evidenceErrors,
          usage,
          ...(usageFeedback ? { usageFeedback } : {}),
          gateHints,
          ...(provenance ? { provenance } : {}),
          page: buildPageChrome(deps.env, c.req.path, c.req.query(), await readOperatorSession(c, deps)),
        }),
      );
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return c.html(renderSimpleErrorPage('Agent not available', mapped.message), mapped.status);
    }
  });

  app.post('/agents/:agentKey/tags', async (c) => {
    const agentKey = c.req.param('agentKey');
    const values = await readFormValues(c);
    const session = await readOperatorSession(c, deps);
    const tags = (values.tags ?? '')
      .split(',')
      .map((tag) => tag.trim())
      .filter(Boolean);
    const back = `/agents/${encodeURIComponent(agentKey)}`;
    if (!session) {
      return c.redirect(withSessionMessage(back, { sessionError: 'Sign in with an API bearer token first.' }), 303);
    }
    if (!isAdminSession(session, deps.env)) {
      return c.redirect(withSessionMessage(back, { sessionError: 'Admin access is required to update tags.' }), 303);
    }
    try {
      await deps.registryApi.setAgentTags(agentKey, tags, session.apiToken);
      return c.redirect(withSessionMessage(back, { sessionFlash: 'Tags updated.' }), 303);
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return c.redirect(withSessionMessage(back, { sessionError: mapped.message }), 303);
    }
  });

  app.get('/skills', async (c) => {
    const session = await readOperatorSession(c, deps);
    const query = (c.req.query('q') ?? '').trim();
    const mode = c.req.query('mode') === 'keyword' ? ('keyword' as const) : ('semantic' as const);
    if (query.length > 0) {
      try {
        const result = await deps.registryApi.searchRegistry({ query, type: 'skill', mode, limit: PAGE_SIZE });
        return c.html(
          renderSkills({
            skills: result.skills,
            statusByKey: await skillStatusMap(deps.registryApi, result.skills),
            matchByKey: Object.fromEntries(result.skills.map((skill) => [skill.skill_key, skill.match])),
            search: { query, mode, resultCount: result.skills.length },
            page: buildPageChrome(deps.env, c.req.path, c.req.query(), session),
          }),
        );
      } catch (err) {
        const mapped = mapRegistryApiError(err);
        return c.html(
          renderSkills({
            skills: [],
            search: { query, mode, error: mapped.message },
            page: buildPageChrome(deps.env, c.req.path, c.req.query(), session),
          }),
          mapped.status,
        );
      }
    }

    const page = parsePageParam(c.req.query('page'));
    const offset = (page - 1) * PAGE_SIZE;
    const tag = (c.req.query('tag') ?? '').trim();
    const body = await deps.registryApi.listSkills({
      limit: PAGE_SIZE,
      offset,
      sort: 'trust',
      ...(tag ? { tag } : {}),
    });
    const statusByKey = await skillStatusMap(deps.registryApi, body.skills);
    return c.html(
      renderSkills({
        ...body,
        statusByKey,
        ...(tag ? { tagFilter: tag } : {}),
        paging: { page, pageSize: PAGE_SIZE, hasNext: body.skills.length === PAGE_SIZE, basePath: '/skills' },
        page: buildPageChrome(deps.env, c.req.path, c.req.query(), await readOperatorSession(c, deps)),
      }),
    );
  });

  app.get('/skills/new', async (c) =>
    c.html(
      renderNewSkillForm({
        page: buildPageChrome(deps.env, c.req.path, c.req.query(), await readOperatorSession(c, deps)),
      }),
    ),
  );

  app.post('/skills/new', async (c) => {
    const values = await readFormValues(c);
    const session = await readOperatorSession(c, deps);
    const apiToken = session?.apiToken;
    if (!apiToken) {
      return c.html(
        renderNewSkillForm({
          error: 'Sign in with an API bearer token first.',
          values,
          page: buildPageChrome(deps.env, c.req.path, c.req.query(), session, {
            sessionError: 'Sign in with an API bearer token first.',
          }),
        }),
        401,
      );
    }
    if (!isAdminSession(session, deps.env)) {
      return c.html(
        renderNewSkillForm({
          error: 'Admin access is required to create skills.',
          values,
          page: buildPageChrome(deps.env, c.req.path, c.req.query(), session, {
            sessionError: 'Admin access is required to create skills.',
          }),
        }),
        403,
      );
    }

    try {
      const created = await deps.registryApi.createSkill(buildCreateSkillInput(values), apiToken);
      const skillKey = String(created.skill.properties.skill_key ?? values.skill_key);
      return c.redirect(`/skills/${encodeURIComponent(skillKey)}?flash=${encodeURIComponent('Skill created.')}`, 303);
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return c.html(
        renderNewSkillForm({
          error: mapped.message,
          values,
          page: buildPageChrome(deps.env, c.req.path, c.req.query(), session),
        }),
        mapped.status,
      );
    }
  });

  app.get('/skills/:skillKey', async (c) => {
    const skillKey = c.req.param('skillKey');
    try {
      const { details, versions, activeVersion, usage, gateHintsByVersion } = await loadSkillPageData(
        deps.registryApi,
        skillKey,
      );
      const flash = c.req.query('flash');
      const usedByAgents = await agentsUsingSkill(deps.registryApi, details.skill.urn, skillKey);

      // Evidence + history are best-effort enrichment; the page must render
      // even when a downstream read fails.
      const loaded = await loadValidationEvidence(deps.registryApi, activeVersion?.governance_artifacts);
      let provenance: ProvenanceRecord | undefined;
      const usageFeedback = activeVersion?.skill_version.urn
        ? await deps.registryApi.getUsageFeedback({ publicationUrn: activeVersion.skill_version.urn }).catch(() => undefined)
        : undefined;
      const activeVersionNumber =
        versionOfProperties(activeVersion?.skill_version.properties ?? {}) ?? highestVersionOf(versions);
      if (activeVersionNumber !== null) {
        provenance = await deps.registryApi
          .getSkillProvenance(skillKey, activeVersionNumber)
          .catch(() => undefined);
      }

      return c.html(
        renderSkillDetails({
          details,
          versions,
          activeVersion,
          usage,
          ...(usageFeedback ? { usageFeedback } : {}),
          usedByAgents,
          gateHintsByVersion,
          activeEvidence: loaded.evidence,
          evidenceErrors: loaded.errors,
          ...(flash ? { flash } : {}),
          ...(provenance ? { provenance } : {}),
          page: buildPageChrome(deps.env, c.req.path, c.req.query(), await readOperatorSession(c, deps)),
        }),
      );
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return c.html(renderSimpleErrorPage('Skill not available', mapped.message), mapped.status);
    }
  });

  app.post('/skills/:skillKey/tags', async (c) => {
    const skillKey = c.req.param('skillKey');
    const values = await readFormValues(c);
    const session = await readOperatorSession(c, deps);
    const tags = (values.tags ?? '')
      .split(',')
      .map((tag) => tag.trim())
      .filter(Boolean);
    const back = `/skills/${encodeURIComponent(skillKey)}`;
    if (!session) {
      return c.redirect(withSessionMessage(back, { sessionError: 'Sign in with an API bearer token first.' }), 303);
    }
    if (!isAdminSession(session, deps.env)) {
      return c.redirect(withSessionMessage(back, { sessionError: 'Admin access is required to update tags.' }), 303);
    }
    try {
      await deps.registryApi.setSkillTags(skillKey, tags, session.apiToken);
      return c.redirect(withSessionMessage(back, { sessionFlash: 'Tags updated.' }), 303);
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return c.redirect(withSessionMessage(back, { sessionError: mapped.message }), 303);
    }
  });

  app.post('/skills/:skillKey/drafts', async (c) => {
    return await handleSkillDraftWrite(c, deps);
  });

  app.post('/skills/:skillKey/versions/:version/validate', async (c) =>
    await handleSkillVersionWrite(c, deps, {
      action: 'validate',
      successMessage: 'Skill version validated.',
      call: async (skillKey, version, input, apiToken) =>
        await deps.registryApi.validateSkillVersion(skillKey, version, input, apiToken),
    }),
  );

  app.post('/skills/:skillKey/versions/:version/publish', async (c) =>
    await handleSkillVersionWrite(c, deps, {
      action: 'publish',
      successMessage: 'Skill version published.',
      call: async (skillKey, version, input, apiToken) =>
        await deps.registryApi.publishSkillVersion(skillKey, version, input, apiToken),
    }),
  );

  app.post('/skills/:skillKey/versions/:version/promote', async (c) =>
    await handleSkillVersionWrite(c, deps, {
      action: 'promote',
      successMessage: 'Skill version promoted.',
      call: async (skillKey, version, input, apiToken) =>
        await deps.registryApi.promoteSkillVersion(skillKey, version, input, apiToken),
    }),
  );

  app.post('/skills/:skillKey/versions/:version/deprecate', async (c) =>
    await handleSkillVersionWrite(c, deps, {
      action: 'deprecate',
      successMessage: 'Skill version deprecated.',
      call: async (skillKey, version, input, apiToken) =>
        await deps.registryApi.deprecateSkillVersion(skillKey, version, input, apiToken),
    }),
  );

  app.post('/skills/:skillKey/versions/:version/certify', async (c) =>
    await handleSkillVersionWrite(c, deps, {
      action: 'certify',
      successMessage: 'Skill version certified.',
      call: async (skillKey, version, input, apiToken) =>
        await deps.registryApi.certifySkillVersion(skillKey, version, input, apiToken),
    }),
  );

  app.post('/skills/:skillKey/versions/:version/revalidate', async (c) =>
    await handleSkillVersionWrite(c, deps, {
      action: 'revalidate',
      successMessage: 'Skill version revalidated.',
      call: async (skillKey, version, input, apiToken) =>
        await deps.registryApi.revalidateSkillVersion(skillKey, version, input, apiToken),
    }),
  );

  app.post('/skills/:skillKey/versions/:version/recertify', async (c) =>
    await handleSkillVersionWrite(c, deps, {
      action: 'recertify',
      successMessage: 'Skill version recertified.',
      call: async (skillKey, version, input, apiToken) =>
        await deps.registryApi.recertifySkillVersion(skillKey, version, input, apiToken),
    }),
  );

  // Recertification queue actions (both entity types) hand off to the same
  // revalidate/recertify operations; success returns to the queue with a
  // flash instead of a details page.
  app.post('/recertification/:entityType/:key/versions/:version/:action', async (c) => {
    const entityType = c.req.param('entityType');
    const action = c.req.param('action');
    const key = c.req.param('key');
    const rawVersion = c.req.param('version');
    const version = rawVersion ? parseVersion(rawVersion) : null;
    const values = await readFormValues(c);
    const back = '/recertification';
    if ((entityType !== 'skills' && entityType !== 'agents') || (action !== 'revalidate' && action !== 'recertify') || !version) {
      return c.redirect(withSessionMessage(back, { sessionError: 'Unknown recertification action.' }), 303);
    }
    const session = await readOperatorSession(c, deps);
    if (!session) {
      return c.redirect(withSessionMessage(back, { sessionError: 'Sign in with an API bearer token first.' }), 303);
    }
    if (!isAdminSession(session, deps.env)) {
      return c.redirect(
        withSessionMessage(back, { sessionError: 'Admin access is required to run recertification operations.' }),
        303,
      );
    }
    const input = buildSkillVersionOperationInput(values);
    try {
      if (entityType === 'skills') {
        if (action === 'revalidate') {
          await deps.registryApi.revalidateSkillVersion(key, version, input, session.apiToken);
        } else {
          await deps.registryApi.recertifySkillVersion(key, version, input, session.apiToken);
        }
      } else if (action === 'revalidate') {
        await deps.registryApi.revalidateAgentVersion(key, version, input, session.apiToken);
      } else {
        await deps.registryApi.recertifyAgentVersion(key, version, input, session.apiToken);
      }
      return c.redirect(
        withSessionMessage(back, {
          sessionFlash: action === 'revalidate' ? `${key}@v${version} revalidated.` : `${key}@v${version} recertified.`,
        }),
        303,
      );
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return c.redirect(withSessionMessage(back, { sessionError: mapped.message }), 303);
    }
  });

  app.get('/recertification', async (c) => {
    const session = await readOperatorSession(c, deps);
    let queue: RecertificationQueue = {
      items: [],
      total: 0,
      due_count: 0,
      approaching_count: 0,
    };
    let registryError: string | undefined;
    try {
      queue = await deps.registryApi.getRecertificationQueue();
    } catch (err) {
      registryError = err instanceof Error ? err.message : 'Failed to load the recertification queue.';
    }
    return c.html(
      renderRecertificationQueue({
        queue,
        canReview: Boolean(session),
        ...(registryError ? { registryError } : {}),
        page: buildPageChrome(deps.env, c.req.path, c.req.query(), session),
      }),
    );
  });

  app.get('/revalidation', async (c) => {
    const session = await readOperatorSession(c, deps);
    const values = {
      jobId: (c.req.query('job_id') ?? '').trim(),
    };
    const page = buildPageChrome(deps.env, c.req.path, c.req.query(), session);
    const render = (
      extra: {
        jobs?: RevalidationJobSummary[];
        selectedJob?: RevalidationJobSummary;
        error?: string;
      },
      status: 200 | 400 | 401 | 403 | 404 | 409 | 500 | 502 | 503 | 504 = 200,
    ) =>
      c.html(
        renderRevalidationJobs({
          values,
          ...(extra.jobs !== undefined ? { jobs: extra.jobs } : {}),
          ...(extra.selectedJob !== undefined ? { selectedJob: extra.selectedJob } : {}),
          ...(extra.error !== undefined ? { error: extra.error } : {}),
          page,
        }),
        status,
      );

    if (values.jobId.length > 200) {
      return render({ error: 'Job id must be at most 200 characters.' }, 400);
    }

    const readErrors: string[] = [];
    let readStatus: 200 | 400 | 401 | 403 | 404 | 409 | 500 | 502 | 503 | 504 = 200;
    const attempt = async <T>(fn: () => Promise<T>): Promise<T | undefined> => {
      try {
        return await fn();
      } catch (err) {
        const mapped = mapRegistryApiError(err);
        if (readStatus === 200 || (readStatus < 500 && mapped.status >= 500)) {
          readStatus = mapped.status;
        }
        readErrors.push(mapped.message);
        return undefined;
      }
    };

    const jobList = await attempt(() => deps.registryApi.listRevalidationJobs());
    const selected = values.jobId
      ? await attempt(() => deps.registryApi.getRevalidationJob(values.jobId))
      : undefined;
    const uniqueErrors = [...new Set(readErrors)];
    return render(
      {
        ...(jobList !== undefined ? { jobs: jobList.jobs } : {}),
        ...(selected !== undefined ? { selectedJob: selected.revalidation_job } : {}),
        ...(uniqueErrors.length > 0 ? { error: uniqueErrors.join(' ') } : {}),
      },
      readStatus,
    );
  });

  app.get('/ontology-governance', async (c) => {
    const session = await readOperatorSession(c, deps);

    // Always load operator-current state fail-soft: the read-only page still
    // renders its advisory query forms when this probe fails.
    let current: OntologyCurrent | undefined;
    let currentError: string | undefined;
    try {
      current = await deps.registryApi.getOntologyCurrent();
    } catch (err) {
      currentError =
        err instanceof Error ? err.message : 'Failed to load operator-current ontology declarations.';
    }

    const driftValues = {
      base: (c.req.query('drift_base') ?? '').trim(),
      target: (c.req.query('drift_target') ?? '').trim(),
    };
    let driftReport: OntologyDriftReport | undefined;
    let driftError: string | undefined;
    if (c.req.query('drift_run') === '1') {
      if (!driftValues.base) {
        driftError = 'Base ontology version is required.';
      } else {
        try {
          driftReport = await deps.registryApi.getOntologyDrift(
            driftValues.base,
            driftValues.target ? { targetOntologyVersion: driftValues.target } : {},
          );
        } catch (err) {
          driftError = err instanceof Error ? err.message : 'Failed to load the drift report.';
        }
      }
    }

    const impactValues = {
      ontologyKind: (c.req.query('impact_ontology_kind') ?? '').trim(),
      lifecycle: (c.req.query('impact_lifecycle') ?? '').trim(),
      entityType: (c.req.query('impact_entity_type') ?? '').trim(),
      base: (c.req.query('impact_base') ?? '').trim(),
      limit: (c.req.query('impact_limit') ?? '').trim(),
      offset: (c.req.query('impact_offset') ?? '').trim(),
    };
    let impact: OntologyRecertificationImpact | undefined;
    let impactError: string | undefined;
    if (c.req.query('impact_run') === '1') {
      const errors: string[] = [];
      const ontologyKind = impactValues.ontologyKind || undefined;
      if (ontologyKind && ontologyKind !== 'skill_area' && ontologyKind !== 'registry_shape') {
        errors.push('Ontology kind must be registry_shape or skill_area.');
      }
      const lifecycle = impactValues.lifecycle || undefined;
      if (lifecycle && lifecycle !== 'certified' && lifecycle !== 'deprecated' && lifecycle !== 'all') {
        errors.push('Lifecycle must be certified, deprecated, or all.');
      }
      const entityType = impactValues.entityType || undefined;
      if (entityType && entityType !== 'skill' && entityType !== 'agent' && entityType !== 'all') {
        errors.push('Entity type must be skill, agent, or all.');
      }
      let limit: number | undefined;
      if (impactValues.limit) {
        const parsed = /^\d+$/.test(impactValues.limit) ? Number(impactValues.limit) : Number.NaN;
        if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > 200) {
          errors.push('Limit must be an integer between 1 and 200.');
        } else {
          limit = parsed;
        }
      }
      let offset: number | undefined;
      if (impactValues.offset) {
        const parsed = /^\d+$/.test(impactValues.offset) ? Number(impactValues.offset) : Number.NaN;
        if (!Number.isSafeInteger(parsed) || parsed < 0) {
          errors.push('Offset must be an integer of 0 or greater.');
        } else {
          offset = parsed;
        }
      }
      if (errors.length > 0) {
        impactError = errors.join(' ');
      } else {
        try {
          impact = await deps.registryApi.getOntologyImpact({
            ...(ontologyKind ? { ontologyKind: ontologyKind as OntologyKind } : {}),
            ...(lifecycle ? { lifecycle: lifecycle as OntologyImpactLifecycle } : {}),
            ...(entityType ? { entityType: entityType as OntologyImpactEntityType } : {}),
            ...(impactValues.base ? { baseOntologyVersion: impactValues.base } : {}),
            ...(limit !== undefined ? { limit } : {}),
            ...(offset !== undefined ? { offset } : {}),
          });
        } catch (err) {
          impactError = err instanceof Error ? err.message : 'Failed to load the ontology impact queue.';
        }
      }
    }

    const reportValues = {
      ontologyKind: (c.req.query('report_ontology_kind') ?? '').trim(),
      publicationUrn: (c.req.query('report_publication_urn') ?? '').trim(),
      artifactUrn: (c.req.query('report_artifact_urn') ?? '').trim(),
      target: (c.req.query('report_target') ?? '').trim(),
    };
    let publishedImpact: PublishedOntologyImpact | undefined;
    let reportError: string | undefined;
    if (c.req.query('report_run') === '1') {
      const errors: string[] = [];
      if (
        reportValues.ontologyKind &&
        reportValues.ontologyKind !== 'skill_area' &&
        reportValues.ontologyKind !== 'registry_shape'
      ) {
        errors.push('Ontology kind must be registry_shape or skill_area.');
      }
      if (!reportValues.publicationUrn) errors.push('Publication URN is required.');
      if (!reportValues.artifactUrn) errors.push('Validation report artifact URN is required.');
      if (errors.length > 0) {
        reportError = errors.join(' ');
      } else {
        try {
          publishedImpact = await deps.registryApi.getPublishedOntologyImpact({
            ...(reportValues.ontologyKind
              ? { ontologyKind: reportValues.ontologyKind as OntologyKind }
              : {}),
            publicationUrn: reportValues.publicationUrn,
            validationReportArtifactUrn: reportValues.artifactUrn,
            ...(reportValues.target ? { targetOntologyVersion: reportValues.target } : {}),
          });
        } catch (err) {
          reportError =
            err instanceof Error ? err.message : 'Failed to load the published validation-report impact.';
        }
      }
    }

    const latestValues = {
      ontologyKind: (c.req.query('latest_ontology_kind') ?? '').trim(),
      target: (c.req.query('latest_target') ?? '').trim(),
      entityType: (c.req.query('latest_entity_type') ?? '').trim(),
      limit: (c.req.query('latest_limit') ?? '').trim(),
      offset: (c.req.query('latest_offset') ?? '').trim(),
    };
    let latestImpact: LatestPublishedOntologyImpact | undefined;
    let latestError: string | undefined;
    if (c.req.query('latest_run') === '1') {
      const errors: string[] = [];
      const ontologyKind = latestValues.ontologyKind || undefined;
      if (ontologyKind && ontologyKind !== 'skill_area' && ontologyKind !== 'registry_shape') {
        errors.push('Ontology kind must be registry_shape or skill_area.');
      }
      const entityType = latestValues.entityType || undefined;
      if (entityType && entityType !== 'skill' && entityType !== 'agent' && entityType !== 'all') {
        errors.push('Entity type must be skill, agent, or all.');
      }
      if (latestValues.target.length > 200) {
        errors.push('Target ontology version must be at most 200 characters.');
      }
      let limit: number | undefined;
      if (latestValues.limit) {
        const parsed = /^\d+$/.test(latestValues.limit) ? Number(latestValues.limit) : Number.NaN;
        if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > 200) {
          errors.push('Limit must be an integer between 1 and 200.');
        } else {
          limit = parsed;
        }
      }
      let offset: number | undefined;
      if (latestValues.offset) {
        const parsed = /^\d+$/.test(latestValues.offset) ? Number(latestValues.offset) : Number.NaN;
        if (!Number.isSafeInteger(parsed) || parsed < 0 || parsed > 100_000) {
          errors.push('Offset must be an integer between 0 and 100000.');
        } else {
          offset = parsed;
        }
      }
      if (errors.length > 0) {
        latestError = errors.join(' ');
      } else {
        try {
          latestImpact = await deps.registryApi.getLatestPublishedOntologyImpact({
            ...(ontologyKind ? { ontologyKind: ontologyKind as OntologyKind } : {}),
            ...(latestValues.target ? { targetOntologyVersion: latestValues.target } : {}),
            ...(entityType ? { entityType: entityType as OntologyImpactEntityType } : {}),
            ...(limit !== undefined ? { limit } : {}),
            ...(offset !== undefined ? { offset } : {}),
          });
        } catch (err) {
          latestError =
            err instanceof Error ? err.message : 'Failed to load latest published ontology impact.';
        }
      }
    }

    return c.html(
      renderOntologyGovernance({
        ...(current ? { current } : {}),
        ...(currentError ? { currentError } : {}),
        ...(driftReport ? { driftReport } : {}),
        ...(driftError ? { driftError } : {}),
        driftValues,
        ...(impact ? { impact } : {}),
        ...(impactError ? { impactError } : {}),
        impactValues,
        ...(publishedImpact ? { publishedImpact } : {}),
        ...(reportError ? { reportError } : {}),
        reportValues,
        ...(latestImpact ? { latestImpact } : {}),
        ...(latestError ? { latestError } : {}),
        latestValues,
        page: buildPageChrome(deps.env, c.req.path, c.req.query(), session),
      }),
    );
  });

  app.get('/ontology-projects', async (c) => {
    let ontologyPackages: OntologyPackageDetails[] = [];
    let deFactoTerms: DeFactoTermDetails[] = [];
    let registryError: string | undefined;
    try {
      const [packages, terms] = await Promise.all([
        deps.registryApi.listOntologyPackages(),
        deps.registryApi.listDeFactoTerms(),
      ]);
      ontologyPackages = packages.ontology_packages;
      deFactoTerms = terms.terms;
    } catch (err) {
      registryError = err instanceof Error ? err.message : 'Failed to load ontology state from the registry.';
    }
    const projectsView = await deps.semanticTurkey.listProjects();
    const session = await readOperatorSession(c, deps);
    return c.html(
      renderOntologyProjects({
        ontologyPackages,
        deFactoTerms,
        projectsView,
        canReview: Boolean(session),
        ...(registryError ? { registryError } : {}),
        ...(deps.env.VOCBENCH_UI_URL ? { vocbenchUiUrl: deps.env.VOCBENCH_UI_URL } : {}),
        page: buildPageChrome(deps.env, c.req.path, c.req.query(), session),
      }),
    );
  });

  app.post('/ontology-projects/terms/:term/review', async (c) => {
    const session = await readOperatorSession(c, deps);
    if (!session) {
      return c.redirect(withSessionMessage('/ontology-projects', { sessionError: 'Sign in to review ontology terms.' }), 303);
    }
    if (!isAdminSession(session, deps.env)) {
      return c.redirect(
        withSessionMessage('/ontology-projects', { sessionError: 'Admin access is required to review ontology terms.' }),
        303,
      );
    }
    const term = c.req.param('term');
    const values = await readFormValues(c);
    const action = values.action === 'promote' || values.action === 'reject' ? values.action : null;
    if (!action) {
      return c.redirect(withSessionMessage('/ontology-projects', { sessionError: 'Invalid review action.' }), 303);
    }
    try {
      await deps.registryApi.reviewDeFactoTerm(
        term,
        { action, author: session.principalEmail ?? session.principalId },
        session.apiToken,
      );
      return c.redirect(
        withSessionMessage('/ontology-projects', {
          sessionFlash: `Term '${term}' ${action === 'promote' ? 'promoted' : 'rejected'}.`,
        }),
        303,
      );
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return c.redirect(withSessionMessage('/ontology-projects', { sessionError: mapped.message }), 303);
    }
  });

  // Process/task lineage (roadmap worksession 41): the cross-cutting activity
  // surface over lifecycle tasks — lists newest-first, with a detail view
  // carrying actors and used evidence. Read-only.
  app.get('/activity', async (c) => {
    const page = parsePageParam(c.req.query('page'));
    const offset = (page - 1) * PAGE_SIZE;
    let tasks: RegistryTask[] = [];
    let total = 0;
    let registryError: string | undefined;
    try {
      const body = await deps.registryApi.listTasks({ limit: PAGE_SIZE, offset });
      tasks = body.tasks;
      total = body.total;
    } catch (err) {
      registryError = err instanceof Error ? err.message : 'Failed to load activity.';
    }
    return c.html(
      renderActivity({
        tasks,
        total,
        ...(registryError ? { error: registryError } : {}),
        paging: {
          page,
          pageSize: PAGE_SIZE,
          hasNext: offset + tasks.length < total,
          basePath: '/activity',
        },
        page: buildPageChrome(deps.env, c.req.path, c.req.query(), await readOperatorSession(c, deps)),
      }),
    );
  });

  app.get('/activity/:taskUrn', async (c) => {
    const taskUrn = c.req.param('taskUrn');
    try {
      const task = await deps.registryApi.getTask(taskUrn);
      return c.html(
        renderTaskDetail({
          task,
          page: buildPageChrome(deps.env, c.req.path, c.req.query(), await readOperatorSession(c, deps)),
        }),
      );
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return c.html(renderSimpleErrorPage('Task not available', mapped.message), mapped.status);
    }
  });

  app.get('/fuseki-queries', async (c) =>
    c.html(
      renderFusekiQueries({
        fusekiUrl: deps.env.FUSEKI_URL,
        datasetName: 'registry',
        page: buildPageChrome(deps.env, c.req.path, c.req.query(), await readOperatorSession(c, deps)),
      }),
    ),
  );

  // Policy playground (build plan 3.3c): dry-run a registered policy package
  // against selected publication versions. Reads are anonymous; running a
  // simulation needs a signed-in operator (the registry API requires a token
  // on the simulate route) — and simulation itself has zero side effects.
  app.get('/policy-playground', async (c) => {
    const session = await readOperatorSession(c, deps);
    let policies: PolicyPackageDetails[] = [];
    let registryError: string | undefined;
    try {
      policies = (await deps.registryApi.listPolicyPackages()).policy_packages;
    } catch (err) {
      registryError = err instanceof Error ? err.message : 'Failed to load policy packages.';
    }
    return c.html(
      renderPolicyPlayground({
        policies,
        ...(registryError ? { error: `Policy packages unavailable: ${registryError}` } : {}),
        canSimulate: Boolean(session),
        page: buildPageChrome(deps.env, c.req.path, c.req.query(), session),
      }),
    );
  });

  app.post('/policy-playground', async (c) => {
    const values = await readFormValues(c);
    const session = await readOperatorSession(c, deps);
    const policyVersion = (values.policy_version ?? '').trim();
    const publicationUrnsRaw = values.publication_urns ?? '';
    const urns = publicationUrnsRaw
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean);

    // The form still needs its policy list on every outcome; a reload failure
    // only costs the select options, never the submitted request.
    let policies: PolicyPackageDetails[] = [];
    try {
      policies = (await deps.registryApi.listPolicyPackages()).policy_packages;
    } catch {
      // Ignored: rendered as an empty select below.
    }
    const page = buildPageChrome(deps.env, c.req.path, c.req.query(), session);
    const render = (extra: {
      result?: PolicySimulationResult;
      error?: string;
      status?: 400 | 401 | 403 | 404 | 409 | 500;
    }) =>
      c.html(
        renderPolicyPlayground({
          policies,
          values: { policy_version: policyVersion, publication_urns: publicationUrnsRaw },
          canSimulate: Boolean(session),
          ...extra,
          page,
        }),
        extra.status ?? 200,
      );

    if (!session) {
      return render({ error: 'Sign in with an API bearer token to run simulations.', status: 401 });
    }
    if (!policyVersion) {
      return render({ error: 'Select a policy package to simulate.', status: 400 });
    }
    if (urns.length === 0 || urns.length > 25) {
      return render({ error: 'Provide between 1 and 25 publication URNs (one per line).', status: 400 });
    }
    try {
      const result = await deps.registryApi.simulatePolicyPackage(
        policyVersion,
        { publication_urns: urns },
        session.apiToken,
      );
      return render({ result });
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return render({ error: mapped.message, status: mapped.status });
    }
  });

  app.get('/api/registry/agents', async (c) => c.json(await deps.registryApi.listAgents(), 200));
  app.get('/api/registry/skills', async (c) => c.json(await deps.registryApi.listSkills(), 200));
  // Graph subgraph proxy for the explorer's expand-neighbors interaction: the
  // page merges one extra hop into the live cytoscape graph on demand.
  app.get('/api/registry/graph', async (c) => {
    const rootUrn = (c.req.query('root_urn') ?? '').trim();
    if (!rootUrn) {
      return c.json({ error: { code: 'VALIDATION_ERROR', message: 'root_urn is required.' } }, 400);
    }
    const depth = parseGraphDepth(c.req.query('depth'));
    try {
      return c.json(await deps.registryApi.getGraphSubgraph(rootUrn, depth), 200);
    } catch (err) {
      const mapped = mapRegistryApiError(err);
      return c.json(
        {
          error: {
            code: err instanceof RegistryApiError && err.code ? err.code : 'GRAPH_UNAVAILABLE',
            message: mapped.message,
          },
        },
        mapped.status,
      );
    }
  });
  app.get('/api/knowledge/ontology-projects', async (c) => c.json(await deps.semanticTurkey.listProjects(), 200));

  return app;
}

async function loadSkillPageData(registryApi: RegistryApiClient, skillKey: string): Promise<{
  details: SkillDetails;
  versions: SkillVersionDetails[];
  activeVersion: SkillVersionDetails | null;
  usage: RegistryUsageSignal | null;
  gateHintsByVersion: Record<number, PublicationGateHints>;
}> {
  const [details, versions, activeVersion] = await Promise.all([
    registryApi.getSkill(skillKey),
    registryApi.listSkillVersions(skillKey).then((body) => body.versions),
    registryApi.getActiveSkillVersion(skillKey),
  ]);
  // Aggregate usage for the active version (build plan 3.1); best-effort —
  // the page renders without it when unavailable.
  const usage = activeVersion
    ? await registryApi
        .getUsageSignal({ publicationUrn: activeVersion.skill_version.urn })
        .catch(() => null)
    : null;

  // Gate hints (build plan 3.3c) for every version shown on the page,
  // best-effort and capped: a hints failure never blocks the page.
  const gateHintsByVersion: Record<number, PublicationGateHints> = {};
  const hintable = versions
    .map((version) => ({ number: versionOfProperties(version.skill_version.properties) }))
    .filter((entry): entry is { number: number } => entry.number !== null)
    .slice(0, GATE_HINT_MAX_VERSIONS);
  const hints = await Promise.all(
    hintable.map((entry) => registryApi.getSkillGateHints(skillKey, entry.number).catch(() => null)),
  );
  hintable.forEach((entry, index) => {
    const hint = hints[index];
    if (hint) {
      gateHintsByVersion[entry.number] = hint;
    }
  });

  return { details, versions, activeVersion, usage, gateHintsByVersion };
}

// Cap on per-version gate-hints reads when enriching the details page; the
// hints are advisory enrichment, never a source of page failures.
const GATE_HINT_MAX_VERSIONS = 25;

async function handleSkillDraftWrite(c: Context, deps: KnowledgeManagerDeps) {
  const skillKey = c.req.param('skillKey') ?? '';
  const values = await readFormValues(c);
  const session = await readOperatorSession(c, deps);
  if (!session) {
    return await renderSkillPage(c, deps, skillKey, {
      status: 401,
      error: 'Sign in with an API bearer token first.',
      formValues: values,
      sessionError: 'Sign in with an API bearer token first.',
    });
  }
  if (!isAdminSession(session, deps.env)) {
    return await renderSkillPage(c, deps, skillKey, {
      status: 403,
      error: 'Admin access is required to create skill drafts.',
      formValues: values,
      sessionError: 'Admin access is required to create skill drafts.',
    });
  }

  try {
    const result = await deps.registryApi.createSkillDraft(skillKey, buildCreateSkillDraftInput(values), session.apiToken);
    return await renderSkillPage(c, deps, skillKey, {
      flash: 'Skill draft created.',
      lifecycleResult: result,
      formValues: values,
    });
  } catch (err) {
    const mapped = mapRegistryApiError(err);
    return await renderSkillPage(c, deps, skillKey, {
      status: mapped.status,
      error: mapped.message,
      formValues: values,
    });
  }
}

async function handleSkillVersionWrite(
  c: Context,
  deps: KnowledgeManagerDeps,
  input: {
    action: 'validate' | 'revalidate' | 'publish' | 'promote' | 'deprecate' | 'certify' | 'recertify';
    successMessage: string;
    call: (
      skillKey: string,
      version: number,
      payload: SkillVersionOperationInput,
      apiToken: string,
    ) => Promise<SkillLifecycleOperationResult>;
  },
) {
  const skillKey = c.req.param('skillKey') ?? '';
  const rawVersion = c.req.param('version');
  const version = rawVersion ? parseVersion(rawVersion) : null;
  const values = await readFormValues(c);
  const session = await readOperatorSession(c, deps);

  if (!version) {
    return await renderSkillPage(c, deps, skillKey, {
      status: 400,
      error: `Invalid version for ${input.action}.`,
      formValues: values,
    });
  }

  if (!session) {
    return await renderSkillPage(c, deps, skillKey, {
      status: 401,
      error: 'Sign in with an API bearer token first.',
      formValues: values,
      sessionError: 'Sign in with an API bearer token first.',
    });
  }
  if (!isAdminSession(session, deps.env)) {
    return await renderSkillPage(c, deps, skillKey, {
      status: 403,
      error: 'Admin access is required to run skill lifecycle operations.',
      formValues: values,
      sessionError: 'Admin access is required to run skill lifecycle operations.',
    });
  }

  try {
    const result = await input.call(skillKey, version, buildSkillVersionOperationInput(values), session.apiToken);
    return await renderSkillPage(c, deps, skillKey, {
      flash: input.successMessage,
      lifecycleResult: result,
      formValues: values,
    });
  } catch (err) {
    const mapped = mapRegistryApiError(err);
    return await renderSkillPage(c, deps, skillKey, {
      status: mapped.status,
      error: mapped.message,
      formValues: values,
    });
  }
}

async function renderSkillPage(
  c: Context,
  deps: KnowledgeManagerDeps,
  skillKey: string,
  input: {
    status?: 200 | 400 | 401 | 403 | 404 | 409 | 500;
    flash?: string;
    error?: string;
    lifecycleResult?: SkillLifecycleOperationResult;
    formValues?: Record<string, string>;
    sessionError?: string;
  },
) {
  const { details, versions, activeVersion, usage, gateHintsByVersion } = await loadSkillPageData(
    deps.registryApi,
    skillKey,
  );
  const session = await readOperatorSession(c, deps);
  return c.html(
    renderSkillDetails({
      details,
      versions,
      activeVersion,
      usage,
      gateHintsByVersion,
      ...(input.flash ? { flash: input.flash } : {}),
      ...(input.error ? { error: input.error } : {}),
      ...(input.lifecycleResult ? { lifecycleResult: input.lifecycleResult } : {}),
      ...(input.formValues ? { formValues: input.formValues } : {}),
      page: buildPageChrome(
        deps.env,
        c.req.path,
        c.req.query(),
        session,
        input.sessionError ? { sessionError: input.sessionError } : undefined,
      ),
    }),
    input.status ?? 200,
  );
}

async function createOperatorSession(deps: KnowledgeManagerDeps, apiToken: string) {
  const sessionInfo = await deps.registryApi.getSession(apiToken);
  return deps.sessionStore.create({
    apiToken,
    principalType: sessionInfo.principal.type,
    principalId: sessionInfo.principal.id,
    ...(sessionInfo.principal.email ? { principalEmail: sessionInfo.principal.email } : {}),
    ...(sessionInfo.principal.display_name ? { principalDisplayName: sessionInfo.principal.display_name } : {}),
    groups: sessionInfo.principal.groups,
    scopes: sessionInfo.principal.scopes ?? [],
    authMethod: sessionInfo.principal.auth_method,
  });
}

function buildAccessVerifier(deps: KnowledgeManagerDeps): AccessJwtVerifier | null {
  const teamDomain = deps.env.ACCESS_TEAM_DOMAIN;
  const aud = deps.env.ACCESS_AUD;
  if (!teamDomain || !aud) {
    // Fail closed: missing configuration yields a visible login error, never
    // an unverified session.
    return null;
  }
  return new AccessJwtVerifier({
    team_domain: teamDomain,
    aud,
    ...(deps.fetchFn ? { fetch_fn: deps.fetchFn } : {}),
  });
}

type AccessIdentityCheck = { ok: true; email: string } | { ok: false; reason: string };

async function verifyAccessAssertion(
  verifier: AccessJwtVerifier | null,
  assertion: string | undefined,
): Promise<AccessIdentityCheck> {
  if (!assertion) {
    return { ok: false, reason: 'missing_assertion' };
  }
  if (!verifier) {
    return { ok: false, reason: 'not_configured' };
  }
  const result = await verifier.verify(assertion);
  if (!result.ok) {
    return { ok: false, reason: result.reason };
  }
  const email = typeof result.claims.email === 'string' ? result.claims.email.trim() : '';
  if (!email) {
    return { ok: false, reason: 'missing_email' };
  }
  return { ok: true, email };
}

async function createAccessSession(deps: KnowledgeManagerDeps, email: string) {
  const apiToken = deps.env.REGISTRY_API_TOKEN;
  if (!apiToken) {
    throw new RegistryApiError(
      'REGISTRY_API_TOKEN is not configured for AUTH_MODE=access.',
      500,
      'REGISTRY_TOKEN_NOT_CONFIGURED',
    );
  }
  // Validate the server key live before binding a session to it: a revoked or
  // mistyped token fails the login instead of failing every later page.
  const sessionInfo = await deps.registryApi.getSession(apiToken);
  return deps.sessionStore.create({
    apiToken,
    principalType: 'access_user',
    principalId: email,
    principalEmail: email,
    groups: [],
    scopes: sessionInfo.principal.scopes ?? [],
    authMethod: 'cloudflare_access_jwt',
  });
}

function isAdminSession(session: OperatorSession | null, env: Env): boolean {
  if (!session) {
    return false;
  }
  if (session.principalType === 'api_key') {
    // API-key sessions are admin only when the key actually carries a write
    // capability; the registry API still enforces the precise per-area scope
    // on every write, so this is the UI-side least-privilege gate.
    return sessionHasWriteScope(session.scopes);
  }
  if (session.principalType === 'access_user') {
    // Access-admitted humans are operators for normal routes; admin-only
    // routes additionally require the email allowlist. Fail closed when the
    // allowlist is unset or the session carries no email.
    const admins = (env.WEBAPP_ADMIN_EMAILS ?? '')
      .split(',')
      .map((email) => email.trim().toLowerCase())
      .filter(Boolean);
    if (admins.length === 0 || !session.principalEmail) {
      return false;
    }
    return admins.includes(session.principalEmail.toLowerCase());
  }
  const adminGroups = env.OKTA_ADMIN_GROUPS.split(/\s*,\s*/).filter(Boolean);
  return adminGroups.some((group) => session.groups.includes(group));
}

function sessionHasWriteScope(scopes: string[]): boolean {
  return scopes.some((scope) => scope === 'lifecycle' || scope.endsWith('write'));
}

function setOperatorSessionCookie(c: Context, env: Env, session: OperatorSession) {
  setCookie(c, env.SESSION_COOKIE_NAME, session.id, {
    httpOnly: true,
    sameSite: 'Lax',
    secure: env.NODE_ENV === 'production',
    path: '/',
    maxAge: env.SESSION_TTL_MINUTES * 60,
  });
}

async function readFormValues(c: Context) {
  // parseBody is cached by Hono, so the CSRF middleware and the handlers can
  // both read the same parsed form.
  const body = await c.req.parseBody();
  const values: Record<string, string> = {};
  for (const [key, value] of Object.entries(body)) {
    values[key] = typeof value === 'string' ? value : '';
  }
  return values;
}

// Same-origin enforcement for state-changing requests. Proxies terminate TLS,
// so the expected origin is reconstructed from X-Forwarded-Proto/Host when
// present. Requests without an Origin header (curl, tests) are not blocked;
// the session-bound CSRF token remains the primary control.
function verifySameOrigin(c: Context): string | null {
  const origin = c.req.header('origin');
  if (!origin) {
    return null;
  }
  const requestUrl = new URL(c.req.url);
  const proto =
    c.req.header('x-forwarded-proto')?.split(',')[0]?.trim() || requestUrl.protocol.replace(':', '');
  const host = c.req.header('x-forwarded-host')?.split(',')[0]?.trim() || c.req.header('host') || requestUrl.host;
  const expected = `${proto}://${host}`;
  return origin === expected ? null : 'Cross-origin form submission rejected.';
}

function buildCreateAgentInput(values: Record<string, string>): CreateAgentInput {
  const skillRefs = splitLines(values.skill_refs).map((entry) =>
    entry.startsWith('urn:') ? { skill_urn: entry } : { skill_key: entry },
  );

  return {
    agent_key: (values.agent_key ?? '').trim(),
    ...optionalField('harness_name', values.harness_name),
    ...optionalField('display_name', values.display_name),
    ...optionalField('description', values.description),
    ...optionalField('source_path', values.source_path),
    ...(((values.artifact_content ?? '').trim())
      ? {
          artifact: {
            content: values.artifact_content ?? '',
            encoding: 'utf8' as const,
            ...optionalField('media_type', values.artifact_media_type),
            ...optionalField('original_path', values.artifact_original_path),
          },
        }
      : {}),
    ...(skillRefs.length > 0 ? { skill_refs: skillRefs } : {}),
  };
}

function buildCreateSkillInput(values: Record<string, string>): CreateSkillInput {
  return {
    skill_key: (values.skill_key ?? '').trim(),
    ...optionalField('display_name', values.display_name),
    ...optionalField('description', values.description),
    ...optionalField('source_path', values.source_path),
    ...(((values.artifact_content ?? '').trim())
      ? {
          artifact: {
            content: values.artifact_content ?? '',
            encoding: 'utf8' as const,
            ...optionalField('media_type', values.artifact_media_type),
            ...optionalField('original_path', values.artifact_original_path),
          },
        }
      : {}),
  };
}

function buildCreateSkillDraftInput(values: Record<string, string>): CreateSkillDraftInput {
  return {
    author: (values.author ?? '').trim(),
    artifact: {
      content: values.artifact_content ?? '',
      encoding: 'utf8' as const,
      ...optionalField('media_type', values.artifact_media_type),
      ...optionalField('original_path', values.artifact_original_path),
    },
    ...optionalField('display_name', values.display_name),
    ...optionalField('description', values.description),
    ...optionalField('source_path', values.source_path),
    ...optionalField('commit_sha', values.commit_sha),
    ...optionalField('git_tag', values.git_tag),
    ...optionalField('artifact_signature', values.artifact_signature),
  };
}

function buildSkillVersionOperationInput(values: Record<string, string>): SkillVersionOperationInput {
  const certificationExpiresAt = (values.certification_expires_at ?? '').trim();
  const certificationScope = (values.certification_scope ?? '').trim();
  const certificationEnvironment = (values.certification_environment ?? '').trim();
  const certificationTrustTier = (values.certification_trust_tier ?? '').trim();
  const certificationSystems = splitLines(values.certification_systems);
  const governance = {
    ...(certificationExpiresAt ? { certification_expires_at: certificationExpiresAt } : {}),
    ...(certificationScope ? { certification_scope: certificationScope } : {}),
    ...(certificationEnvironment ? { certification_environment: certificationEnvironment } : {}),
    ...(certificationTrustTier ? { certification_trust_tier: certificationTrustTier } : {}),
    ...(certificationSystems.length > 0 ? { certification_systems: certificationSystems } : {}),
  };
  return {
    author: (values.author ?? '').trim(),
    ...optionalField('note', values.note),
    ...(Object.keys(governance).length > 0 ? { governance } : {}),
  };
}

function optionalField<TName extends string>(name: TName, value: string | undefined) {
  const trimmed = value?.trim();
  return trimmed ? ({ [name]: trimmed } as Record<TName, string>) : {};
}

function splitLines(raw: string | undefined) {
  return (raw ?? '')
    .split(/\r?\n/)
    .map((entry) => entry.trim())
    .filter(Boolean);
}

function mapRegistryApiError(err: unknown) {
  if (err instanceof RegistryApiError) {
    return {
      status: err.status as 400 | 401 | 403 | 404 | 409 | 500,
      message: err.message,
    };
  }

  return {
    status: 500 as const,
    message: 'Internal error.',
  };
}

const PAGE_SIZE = 20;
const STATUS_ENRICH_MAX = 50;

function parsePageParam(raw: string | string[] | undefined): number {
  const first = Array.isArray(raw) ? raw[0] : raw;
  const n = Number(first);
  return Number.isFinite(n) && n >= 1 ? Math.floor(n) : 1;
}

function lifecycleOf(properties: Record<string, unknown>): string {
  const raw = properties['lifecycle_status'] ?? properties['lifecycle_state'];
  return typeof raw === 'string' && raw.length > 0 ? raw : 'unknown';
}

async function skillStatusMap(api: RegistryApiClient, skills: SkillSummary[]): Promise<Record<string, string>> {
  if (skills.length === 0 || skills.length > STATUS_ENRICH_MAX) return {};
  const out: Record<string, string> = {};
  await Promise.all(
    skills.map(async (skill) => {
      try {
        const active = await api.getActiveSkillVersion(skill.skill_key);
        out[skill.skill_key] = active ? lifecycleOf(active.skill_version.properties) : 'none';
      } catch {
        out[skill.skill_key] = 'unknown';
      }
    }),
  );
  return out;
}

async function agentStatusMap(api: RegistryApiClient, agents: AgentSummary[]): Promise<Record<string, string>> {
  if (agents.length === 0 || agents.length > STATUS_ENRICH_MAX) return {};
  const out: Record<string, string> = {};
  await Promise.all(
    agents.map(async (agent) => {
      try {
        const details = await api.getAgent(agent.agent_key);
        const active = details.active_version;
        out[agent.agent_key] = active ? lifecycleOf(active.agent_version.properties) : 'none';
      } catch {
        out[agent.agent_key] = 'unknown';
      }
    }),
  );
  return out;
}

async function agentsUsingSkill(api: RegistryApiClient, skillUrn: string, skillKey: string): Promise<string[]> {
  try {
    const { agents } = await api.listAgents({ limit: 100 });
    const matches: string[] = [];
    await Promise.all(
      agents.map(async (agent) => {
        try {
          const details = await api.getAgent(agent.agent_key);
          if (details.skills.some((skill) => skill.skill_urn === skillUrn || skill.skill_key === skillKey)) {
            matches.push(agent.agent_key);
          }
        } catch {
          /* ignore */
        }
      }),
    );
    return matches.sort();
  } catch {
    return [];
  }
}

function buildPageChrome(
  env: Env,
  path: string,
  query: { query(key: string): string | undefined } | Record<string, string | undefined>,
  session: OperatorSession | null,
  overrides?: { sessionError?: string; sessionFlash?: string },
): PageChromeInput {
  const getQueryValue =
    typeof (query as { query?: unknown }).query === 'function'
      ? (key: string) => (query as { query(key: string): string | undefined }).query(key)
      : (key: string) => (query as Record<string, string | undefined>)[key];

  const sessionError = overrides?.sessionError ?? getQueryValue('session_error');
  const sessionFlash = overrides?.sessionFlash ?? getQueryValue('session_flash');

  return {
    path,
    session: {
      authenticated: Boolean(session),
      returnTo: path,
      authMode: env.AUTH_MODE,
      oktaMode: env.OKTA_MODE,
      ...(session ? { expiresAt: session.expiresAt } : {}),
      ...(session?.principalDisplayName
        ? { principalLabel: session.principalDisplayName }
        : session?.principalEmail
          ? { principalLabel: session.principalEmail }
          : session
            ? { principalLabel: session.principalId }
            : {}),
      ...(session ? { authMethod: session.authMethod } : {}),
      ...(session ? { csrfToken: session.csrfToken } : {}),
      ...(sessionFlash ? { flash: sessionFlash } : {}),
      ...(sessionError ? { error: sessionError } : {}),
    },
  };
}

async function readOperatorSession(
  c: Context,
  deps: KnowledgeManagerDeps,
): Promise<OperatorSession | null> {
  const sessionId = getCookie(c, deps.env.SESSION_COOKIE_NAME);
  if (!sessionId) {
    return Promise.resolve(null);
  }
  return await deps.sessionStore.get(sessionId);
}

function buildMockOktaToken() {
  return `webapp-okta-${randomUUID()}`;
}

function requireOktaIssuer(env: Env) {
  if (!env.OKTA_ISSUER) {
    throw new Error('OKTA_ISSUER is required for real Okta session acquisition.');
  }
  return env.OKTA_ISSUER;
}

function requireOktaClientId(env: Env) {
  if (!env.OKTA_CLIENT_ID) {
    throw new Error('OKTA_CLIENT_ID is required for real Okta session acquisition.');
  }
  return env.OKTA_CLIENT_ID;
}

function oktaCookieName(env: Env, suffix: 'state' | 'verifier' | 'return_to') {
  return `${env.SESSION_COOKIE_NAME}_okta_${suffix}`;
}

function setOktaLoginCookie(c: Context, env: Env, suffix: 'state' | 'verifier' | 'return_to', value: string) {
  const isProd = env.NODE_ENV === 'production';
  setCookie(c, oktaCookieName(env, suffix), value, {
    httpOnly: true,
    // The Okta callback is a cross-site top-level navigation (and, behind
    // Cloudflare Access, may pass through an extra redirect). SameSite=Lax is
    // not reliably sent in that path, so use None (Secure) in production.
    sameSite: isProd ? 'None' : 'Lax',
    secure: isProd,
    path: '/',
    maxAge: 10 * 60,
  });
}

function getOktaLoginCookie(c: Context, env: Env, suffix: 'state' | 'verifier' | 'return_to') {
  return getCookie(c, oktaCookieName(env, suffix));
}

function clearOktaLoginCookies(c: Context, env: Env) {
  deleteCookie(c, oktaCookieName(env, 'state'), { path: '/' });
  deleteCookie(c, oktaCookieName(env, 'verifier'), { path: '/' });
  deleteCookie(c, oktaCookieName(env, 'return_to'), { path: '/' });
}

function normalizeReturnTo(raw: string | undefined) {
  if (
    !raw ||
    !raw.startsWith('/') ||
    raw.startsWith('//') ||
    raw.includes('\\') ||
    /[\x00-\x1f\x7f]/.test(raw)
  ) {
    return '/';
  }
  try {
    const parsed = new URL(raw, 'http://knowledge-manager.local');
    if (parsed.origin !== 'http://knowledge-manager.local') return '/';
  } catch {
    return '/';
  }
  return raw;
}

function withSessionMessage(returnTo: string, input: { sessionFlash?: string; sessionError?: string }) {
  const url = new URL(returnTo, 'http://knowledge-manager.local');
  if (input.sessionFlash) {
    url.searchParams.set('session_flash', input.sessionFlash);
  }
  if (input.sessionError) {
    url.searchParams.set('session_error', input.sessionError);
  }
  return `${url.pathname}${url.search}`;
}

function parseVersion(raw: string) {
  const value = Number(raw);
  return Number.isInteger(value) && value > 0 ? value : null;
}

function parseGraphDepth(raw: string | undefined) {
  const value = Number(raw ?? DEFAULT_GRAPH_DEPTH);
  if (!Number.isFinite(value)) return DEFAULT_GRAPH_DEPTH;
  return Math.min(Math.max(Math.trunc(value), 1), 5);
}

// --- review queue ------------------------------------------------------------

type ReviewCandidate = {
  urn: string;
  version: number | null;
  properties: Record<string, unknown>;
  governanceArtifacts?: GovernanceArtifactRef[];
};

async function loadReviewQueue(api: RegistryApiClient): Promise<ReviewQueueItem[]> {
  const { pending } = await api.listPendingReviews();
  const items: ReviewQueueItem[] = [];
  for (const entry of pending) {
    items.push(await buildReviewQueueItem(api, entry));
  }
  return items;
}

async function buildReviewQueueItem(api: RegistryApiClient, entry: PendingReviewItem): Promise<ReviewQueueItem> {
  const evidence: ReviewEvidenceArtifact[] = [];
  const evidenceErrors: string[] = [];
  let version = parseVersionFromUrn(entry.publication_urn);
  let properties: Record<string, unknown> | null = null;
  let previousProperties: Record<string, unknown> | null = null;
  let diffBaseVersion: number | null = null;
  let artifacts: Array<{ role: string; sha256: string }> = [];
  let detailHref: string | undefined;

  try {
    if (entry.entity_type === 'SKILL_VERSION') {
      const { versions } = await api.listSkillVersions(entry.logical_key);
      const candidates: ReviewCandidate[] = versions.map((candidate) => ({
        urn: candidate.skill_version.urn,
        version: versionOfProperties(candidate.skill_version.properties),
        properties: candidate.skill_version.properties,
        ...(candidate.governance_artifacts ? { governanceArtifacts: candidate.governance_artifacts } : {}),
      }));
      const resolved = resolveReviewTarget(candidates, entry.publication_urn);
      if (resolved) {
        version = resolved.version ?? version;
        properties = resolved.properties;
        artifacts = resolved.artifacts;
        if (resolved.previous) {
          previousProperties = resolved.previous.properties;
          diffBaseVersion = resolved.previous.version;
        }
      }
      detailHref = `/skills/${encodeURIComponent(entry.logical_key)}`;
    } else {
      const { versions } = await api.listAgentVersions(entry.logical_key);
      const candidates: ReviewCandidate[] = versions.map((candidate) => ({
        urn: candidate.agent_version.urn,
        version: versionOfProperties(candidate.agent_version.properties),
        properties: candidate.agent_version.properties,
        ...(candidate.governance_artifacts ? { governanceArtifacts: candidate.governance_artifacts } : {}),
      }));
      const resolved = resolveReviewTarget(candidates, entry.publication_urn);
      if (resolved) {
        version = resolved.version ?? version;
        properties = resolved.properties;
        artifacts = resolved.artifacts;
        if (resolved.previous) {
          previousProperties = resolved.previous.properties;
          diffBaseVersion = resolved.previous.version;
        }
      }
      detailHref = `/agents/${encodeURIComponent(entry.logical_key)}`;
    }
  } catch {
    evidenceErrors.push(`Version details for ${entry.logical_key} are unavailable.`);
  }

  // Validation evidence is best-effort per item: a missing artifact renders as
  // unavailable instead of failing the whole queue.
  const loadedEvidence = await loadValidationEvidence(api, artifacts);
  evidence.push(...loadedEvidence.evidence);
  evidenceErrors.push(...loadedEvidence.errors);

  const diff = properties && previousProperties ? diffProperties(previousProperties, properties) : null;
  return {
    entity_type: entry.entity_type,
    logical_key: entry.logical_key,
    version,
    publication_urn: entry.publication_urn,
    lifecycle_status: entry.lifecycle_status,
    review_status: entry.review_status,
    ...(entry.policy_version ? { policy_version: entry.policy_version } : {}),
    ...(detailHref ? { detail_href: detailHref } : {}),
    diff,
    diff_base_version: diffBaseVersion,
    evidence,
    evidence_errors: evidenceErrors,
    artifacts,
    action_href: `/reviews/${entry.entity_type === 'SKILL_VERSION' ? 'skill' : 'agent'}/${encodeURIComponent(entry.logical_key)}/versions/${version ?? ''}`,
  };
}

function resolveReviewTarget(
  candidates: ReviewCandidate[],
  publicationUrn: string,
): { version: number | null; properties: Record<string, unknown>; artifacts: Array<{ role: string; sha256: string }>; previous: ReviewCandidate | null } | null {
  const target = candidates.find((candidate) => candidate.urn === publicationUrn);
  if (!target) return null;
  return {
    version: target.version,
    properties: target.properties,
    artifacts: governanceArtifactRefs(target.governanceArtifacts),
    previous: findPreviousVersion(candidates, target.version),
  };
}

function findPreviousVersion(candidates: ReviewCandidate[], targetVersion: number | null): ReviewCandidate | null {
  if (targetVersion === null) return null;
  const earlier = candidates.filter(
    (candidate): candidate is ReviewCandidate & { version: number } =>
      candidate.version !== null && candidate.version < targetVersion,
  );
  earlier.sort((left, right) => right.version - left.version);
  return earlier[0] ?? null;
}

function governanceArtifactRefs(refs: GovernanceArtifactRef[] | undefined): Array<{ role: string; sha256: string }> {
  return (refs ?? []).flatMap((ref) => (ref.sha256 ? [{ role: ref.role, sha256: ref.sha256 }] : []));
}

// Validation evidence is best-effort: a missing artifact renders as
// "unavailable" instead of failing the page or the review queue.
async function loadValidationEvidence(
  api: RegistryApiClient,
  refs: Array<{ role: string; sha256?: string }> | undefined,
): Promise<{ evidence: ReviewEvidenceArtifact[]; errors: string[] }> {
  const evidence: ReviewEvidenceArtifact[] = [];
  const errors: string[] = [];
  for (const ref of refs ?? []) {
    if (ref.role !== 'validation_report' || !ref.sha256) continue;
    try {
      const payload = await api.getArtifactJson(ref.sha256);
      if (payload !== null) {
        evidence.push({ sha256: ref.sha256, payload });
      }
    } catch (err) {
      errors.push(
        `Evidence ${ref.sha256.slice(0, 10)}… unavailable: ${err instanceof Error ? err.message : 'unknown error'}`,
      );
    }
  }
  return { evidence, errors };
}

function highestVersionOf(versions: SkillVersionDetails[]): number | null {
  let highest: number | null = null;
  for (const version of versions) {
    const value = versionOfProperties(version.skill_version.properties);
    if (value !== null && (highest === null || value > highest)) {
      highest = value;
    }
  }
  return highest;
}

function versionOfProperties(properties: Record<string, unknown>): number | null {
  const raw = properties.version ?? properties.version_number;
  if (typeof raw === 'number' && Number.isFinite(raw)) return raw;
  if (typeof raw === 'string') {
    const parsed = Number(raw);
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

function parseVersionFromUrn(urn: string): number | null {
  const match = urn.match(/@v(\d+)$/) ?? urn.match(/:(\d+)$/);
  if (!match?.[1]) return null;
  const parsed = Number(match[1]);
  return Number.isFinite(parsed) ? parsed : null;
}

function diffProperties(
  before: Record<string, unknown>,
  after: Record<string, unknown>,
): ReviewQueueItem['diff'] {
  const changed: Array<{ key: string; from: string; to: string }> = [];
  const added: string[] = [];
  const removed: string[] = [];
  const keys = Array.from(new Set([...Object.keys(before), ...Object.keys(after)])).sort();
  for (const key of keys) {
    const hasBefore = key in before;
    const hasAfter = key in after;
    if (hasBefore && !hasAfter) {
      removed.push(key);
      continue;
    }
    if (!hasBefore && hasAfter) {
      added.push(key);
      continue;
    }
    const from = stringifyReviewValue(before[key]);
    const to = stringifyReviewValue(after[key]);
    if (from !== to) {
      changed.push({ key, from, to });
    }
  }
  return { changed, added, removed };
}

function stringifyReviewValue(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value;
  const serialized = JSON.stringify(value);
  return serialized ?? String(value);
}

async function resolveDefaultGraphRoot(registryApi: RegistryApiClient): Promise<string> {
  try {
    const agents = await registryApi.listAgents({ limit: 1 });
    const firstAgent = agents.agents[0]?.agent_urn;
    if (firstAgent) return firstAgent;
  } catch {
    // fall through to skills / constant
  }
  try {
    const skills = await registryApi.listSkills({ limit: 1 });
    const firstSkill = skills.skills[0]?.skill_urn;
    if (firstSkill) return firstSkill;
  } catch {
    // fall through to the constant
  }
  return DEFAULT_GRAPH_ROOT_URN;
}

async function listGraphRootSuggestions(
  registryApi: RegistryApiClient,
): Promise<Array<{ urn: string; label: string }>> {
  const suggestions: Array<{ urn: string; label: string }> = [];
  try {
    const agents = await registryApi.listAgents({ limit: 10 });
    for (const agent of agents.agents) {
      suggestions.push({ urn: agent.agent_urn, label: agent.display_name ?? agent.agent_key ?? agent.agent_urn });
    }
  } catch {
    // suggestions are best-effort
  }
  try {
    const skills = await registryApi.listSkills({ limit: 10 });
    for (const skill of skills.skills) {
      suggestions.push({ urn: skill.skill_urn, label: skill.display_name ?? skill.skill_key ?? skill.skill_urn });
    }
  } catch {
    // suggestions are best-effort
  }
  return suggestions;
}

function resolveCytoscapeAssetPath() {
  return path.join(path.dirname(require.resolve('cytoscape')), 'cytoscape.min.js');
}

function renderSimpleErrorPage(title: string, message: string) {
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>${escapeHtml(title)}</title>
  </head>
  <body>
    <h1>${escapeHtml(title)}</h1>
    <p>${escapeHtml(message)}</p>
    <p><a href="/">Back</a></p>
  </body>
</html>`;
}

function escapeHtml(value: string) {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}
