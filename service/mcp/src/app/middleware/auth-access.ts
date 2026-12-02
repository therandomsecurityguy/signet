import type { MiddlewareHandler } from 'hono';
import { randomUUID } from 'node:crypto';

import type { AuditPublisher } from '../../application/ports/audit-publisher.js';
import { ErrorCode } from '../../domain/errors/error-codes.js';
import type { AccessUserPrincipal } from '../../domain/principal/principal.js';
import { AccessJwtVerifier } from '../../infrastructure/auth/access-jwt-verifier.js';
import type { Env } from '../../infrastructure/config/env.js';
import type { AppEnv } from '../server.js';

// Cloudflare Access identity middleware: accepts the edge-verified human
// assertion (`Cf-Access-Jwt-Assertion`) as a principal. Machines keep using
// API keys; the two layers are independent — an Access assertion alone never
// carries API-key scopes, and an API key never requires Access.
export function accessEnabled(env: Env): boolean {
  return Boolean(env.ACCESS_TEAM_DOMAIN && env.ACCESS_AUD);
}

export function accessAuth(input: {
  env: Env;
  audit: AuditPublisher;
  /** Test seam (avoids network in unit tests). */
  verifier?: AccessJwtVerifier;
}): MiddlewareHandler<AppEnv> {
  const verifier =
    input.verifier ??
    (accessEnabled(input.env)
      ? new AccessJwtVerifier({
          team_domain: input.env.ACCESS_TEAM_DOMAIN as string,
          aud: input.env.ACCESS_AUD as string,
        })
      : null);

  const deny = async (
    c: Parameters<MiddlewareHandler<AppEnv>>[0],
    reason: string,
  ): Promise<Response> => {
    await input.audit.publishAuthEvent({
      audit_id: randomUUID(),
      request_id: c.get('requestId'),
      client_name: c.req.header('X-Agent-Client') ?? 'unknown',
      principal_type: 'unknown',
      principal_id: 'unknown',
      auth_method: 'cloudflare_access_jwt',
      path: c.req.path,
      policy_effect: 'deny',
      policy_reason: reason,
      error_code: ErrorCode.AuthUnauthenticated,
      occurred_at: new Date(),
    });
    return c.json(
      { error: { code: ErrorCode.AuthUnauthenticated, message: 'Unauthorized.' } },
      401,
    );
  };

  return async (c, next) => {
    const assertion = c.req.header('Cf-Access-Jwt-Assertion');
    if (!verifier || !assertion) {
      return await deny(c, verifier ? 'missing_access_assertion' : 'access_not_configured');
    }

    let result;
    try {
      result = await verifier.verify(assertion);
    } catch (error) {
      // JWKS fetch failures must not 500 the auth path.
      return await deny(c, `access_verification_error:${error instanceof Error ? error.message : 'unknown'}`);
    }
    if (!result.ok) {
      return await deny(c, `access_jwt_${result.reason}`);
    }

    const claims = result.claims;
    const email = typeof claims.email === 'string' && claims.email.length > 0 ? claims.email : undefined;
    const groups = Array.isArray(claims.groups)
      ? claims.groups.filter((group): group is string => typeof group === 'string')
      : [];
    const principal: AccessUserPrincipal = {
      type: 'access_user',
      id: email ?? claims.sub,
      ...(email ? { email } : {}),
      ...(email ? { displayName: email } : {}),
      scopes: [],
      groups,
      claims,
      authMethod: 'cloudflare_access_jwt',
    };
    c.set('principal', principal);
    await next();
  };
}
