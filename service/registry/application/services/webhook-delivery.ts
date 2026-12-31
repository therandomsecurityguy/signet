import { createHash, createHmac } from 'node:crypto';

import { RegistryCoreError } from '../errors/registry-core-error.js';
import type {
  RegistryGovernanceEvent,
  RegistryGovernanceEventPage,
  RegistryWebhookDelivery,
  RegistryWebhookDrainResult,
  RegistryWebhookSubscription,
  RegistryWebhookSubscriptionInput,
} from '../ports/registry-service.js';
import type { GraphStore } from '../../domain/signet/db/graph/freeform/registry/graph-store.js';
import {
  webhookDeliveryUrn,
  webhookSubscriptionUrn,
} from '../../domain/signet/db/graph/freeform/registry/urn.js';
import { canonicalJsonString } from './canonical-json.js';

const SUBSCRIPTION_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const SIGNATURE_TIMESTAMP_TOLERANCE_SECONDS = 300;

export type WebhookDeliveryRuntimeConfig = {
  enabled: boolean;
  /** Exact HTTPS origins operators approve for outbound delivery. Required when enabled. */
  allowed_origins: string[];
  /** Deployment-managed HMAC secret. Never written to graph properties/CAS/logs. */
  signing_secret?: string;
  signing_key_id: string;
  timeout_ms: number;
  max_attempts: number;
  retry_base_ms: number;
  retry_max_ms: number;
  batch_size: number;
  /** Development only: permit plaintext HTTP endpoints (still origin-allowlisted). */
  allow_http: boolean;
};

export type WebhookDeliveryDeps = {
  graph: GraphStore;
  listEvents(input?: {
    event_type?: string;
    publication_urn?: string;
    logical_key?: string;
    since?: string;
    until?: string;
    after_position?: number;
    limit?: number;
  }): Promise<RegistryGovernanceEventPage>;
  config: WebhookDeliveryRuntimeConfig;
  fetchImpl?: typeof fetch;
  now?: () => Date;
  random?: () => number;
};

const DEFAULT_CONFIG: WebhookDeliveryRuntimeConfig = {
  enabled: false,
  allowed_origins: [],
  signing_key_id: 'v1',
  timeout_ms: 5_000,
  max_attempts: 8,
  retry_base_ms: 1_000,
  retry_max_ms: 60_000,
  batch_size: 50,
  allow_http: false,
};

export function normalizeWebhookConfig(
  config: Partial<WebhookDeliveryRuntimeConfig> | undefined,
): WebhookDeliveryRuntimeConfig {
  const origins = [...new Set((config?.allowed_origins ?? []).map((value) => normalizeOrigin(value)).filter(Boolean))];
  const enabled = config?.enabled ?? false;
  const signingSecret = config?.signing_secret;
  if (enabled && origins.length === 0) {
    throw new RegistryCoreError('WEBHOOK_CONFIG_INVALID', 'Webhook delivery requires an explicit allowed-origin list.');
  }
  if (enabled && (!signingSecret || signingSecret.length < 32)) {
    throw new RegistryCoreError('WEBHOOK_CONFIG_INVALID', 'Webhook delivery requires a signing secret of at least 32 characters.');
  }
  return {
    enabled,
    allowed_origins: origins,
    ...(signingSecret ? { signing_secret: signingSecret } : {}),
    signing_key_id: config?.signing_key_id?.trim() || 'v1',
    timeout_ms: config?.timeout_ms && config.timeout_ms > 0 ? config.timeout_ms : DEFAULT_CONFIG.timeout_ms,
    max_attempts: config?.max_attempts && config.max_attempts > 0 ? Math.min(100, config.max_attempts) : DEFAULT_CONFIG.max_attempts,
    retry_base_ms:
      config?.retry_base_ms && config.retry_base_ms > 0 ? config.retry_base_ms : DEFAULT_CONFIG.retry_base_ms,
    retry_max_ms: config?.retry_max_ms && config.retry_max_ms > 0 ? config.retry_max_ms : DEFAULT_CONFIG.retry_max_ms,
    batch_size: config?.batch_size && config.batch_size > 0 ? Math.min(1_000, config.batch_size) : DEFAULT_CONFIG.batch_size,
    allow_http: config?.allow_http ?? false,
  };
}

/**
 * Durable webhook outbox. Events are pulled from the canonical governance
 * log using each subscription's cursor; delivery ids are deterministic, so
 * concurrent/repeated drains are naturally idempotent. GraphStore has no CAS
 * claims: v1 guarantees AT LEAST ONCE, never exactly-once delivery.
 */
export class DefaultWebhookOutbox {
  private readonly now: () => Date;
  private readonly random: () => number;

  constructor(private readonly deps: WebhookDeliveryDeps) {
    this.now = deps.now ?? (() => new Date());
    this.random = deps.random ?? Math.random;
  }

  async createSubscription(
    input: RegistryWebhookSubscriptionInput & { author: string },
  ): Promise<RegistryWebhookSubscription> {
    validateSubscriptionInput(input);
    const urn = webhookSubscriptionUrn(input.subscription_id);
    const existing = await this.deps.graph.getNode(urn);
    if (existing) {
      throw new RegistryCoreError('WEBHOOK_SUBSCRIPTION_EXISTS', `Webhook subscription already exists: ${input.subscription_id}.`);
    }
    const now = this.now().toISOString();
    const head = await this.deps.listEvents({ limit: 1 });
    const node = {
      urn,
      entity_type: 'WEBHOOK_SUBSCRIPTION' as const,
      properties: {
        subscription_id: input.subscription_id,
        endpoint_url: normalizeEndpointUrl(input.endpoint_url, this.deps.config).toString(),
        event_types: normalizeFilters(input.event_types, 100),
        publication_urns: normalizeFilters(input.publication_urns ?? [], 100),
        logical_keys: normalizeFilters(input.logical_keys ?? [], 100),
        enabled: input.enabled ?? true,
        cursor_position: head.latest_position ?? -1,
        created_at: now,
        updated_at: now,
        created_by: input.author,
      },
    };
    await this.deps.graph.upsertNode(node);
    return toSubscription(node.urn, node.properties);
  }

  async getSubscription(subscriptionId: string): Promise<RegistryWebhookSubscription | null> {
    const node = await this.deps.graph.getNode(webhookSubscriptionUrn(subscriptionId));
    return node && node.entity_type === 'WEBHOOK_SUBSCRIPTION' ? toSubscription(node.urn, node.properties) : null;
  }

  async listSubscriptions(input?: { limit?: number; offset?: number }): Promise<{ subscriptions: RegistryWebhookSubscription[] }> {
    const nodes = await this.allNodes('WEBHOOK_SUBSCRIPTION');
    const subscriptions = nodes.map((node) => toSubscription(node.urn, node.properties));
    subscriptions.sort((left, right) => left.subscription_id.localeCompare(right.subscription_id));
    const offset = input?.offset ?? 0;
    const limit = input?.limit ?? subscriptions.length;
    return { subscriptions: subscriptions.slice(offset, offset + limit) };
  }

  async updateSubscription(input: {
    subscription_id: string;
    author: string;
    endpoint_url?: string;
    event_types?: string[];
    publication_urns?: string[];
    logical_keys?: string[];
    enabled?: boolean;
  }): Promise<RegistryWebhookSubscription> {
    const node = await this.requireSubscriptionNode(webhookSubscriptionUrn(input.subscription_id));
    const properties = { ...node.properties };
    if (input.endpoint_url !== undefined) {
      properties['endpoint_url'] = normalizeEndpointUrl(input.endpoint_url, this.deps.config).toString();
    }
    if (input.event_types !== undefined) properties['event_types'] = normalizeFilters(input.event_types, 100);
    if (input.publication_urns !== undefined) properties['publication_urns'] = normalizeFilters(input.publication_urns, 100);
    if (input.logical_keys !== undefined) properties['logical_keys'] = normalizeFilters(input.logical_keys, 100);
    if (input.enabled !== undefined) properties['enabled'] = input.enabled;
    properties['updated_at'] = this.now().toISOString();
    properties['updated_by'] = input.author;
    await this.deps.graph.upsertNode({ urn: node.urn, entity_type: 'WEBHOOK_SUBSCRIPTION', properties });
    return toSubscription(node.urn, properties);
  }

  async listDeliveries(input: {
    subscription_id: string;
    limit?: number;
    offset?: number;
  }): Promise<{ deliveries: RegistryWebhookDelivery[] }> {
    const subscription = await this.requireSubscriptionNode(webhookSubscriptionUrn(input.subscription_id));
    const edges = await this.deps.graph.listEdgesFrom(subscription.urn, 'sg:hasWebhookDelivery');
    const deliveries: RegistryWebhookDelivery[] = [];
    for (const edge of edges) {
      const node = await this.deps.graph.getNode(edge.to_urn);
      if (node && node.entity_type === 'WEBHOOK_DELIVERY') {
        deliveries.push(toDelivery(node.urn, node.properties));
      }
    }
    deliveries.sort(
      (left, right) =>
        Date.parse(right.created_at) - Date.parse(left.created_at) || left.delivery_id.localeCompare(right.delivery_id),
    );
    const offset = input.offset ?? 0;
    const limit = input.limit ?? deliveries.length;
    return { deliveries: deliveries.slice(offset, offset + limit) };
  }

  async replayDelivery(input: { delivery_urn: string; author: string }): Promise<RegistryWebhookDelivery> {
    const sha = parseDeliveryUrn(input.delivery_urn);
    if (!sha) throw new RegistryCoreError('WEBHOOK_DELIVERY_NOT_FOUND', 'Webhook delivery not found.');
    const originalNode = await this.deps.graph.getNode(input.delivery_urn);
    if (!originalNode || originalNode.entity_type !== 'WEBHOOK_DELIVERY') {
      throw new RegistryCoreError('WEBHOOK_DELIVERY_NOT_FOUND', 'Webhook delivery not found.');
    }
    const original = toDelivery(originalNode.urn, originalNode.properties);
    const generation = original.generation + 1;
    const deliveryId = deliveryIdFor(original.subscription_id, original.event.position, original.event.event_sha256, generation);
    const urn = webhookDeliveryUrn(deliveryId);
    const existing = await this.deps.graph.getNode(urn);
    if (existing) return toDelivery(existing.urn, existing.properties);
    const now = this.now().toISOString();
    const properties: Record<string, unknown> = {
      ...originalNode.properties,
      delivery_id: deliveryId,
      generation,
      replay_of_delivery_urn: original.delivery_urn,
      status: 'pending',
      attempt_count: 0,
      next_attempt_at: now,
      created_at: now,
      created_by: input.author,
      delivered_at: null,
      last_attempt_at: null,
      last_http_status: null,
      last_error_code: null,
    };
    await this.deps.graph.upsertNode({ urn, entity_type: 'WEBHOOK_DELIVERY', properties });
    await this.deps.graph.upsertEdge({
      from_urn: original.subscription_urn,
      to_urn: urn,
      predicate: 'sg:hasWebhookDelivery',
      properties: {},
    });
    return toDelivery(urn, properties);
  }

  async drain(input?: { limit?: number }): Promise<RegistryWebhookDrainResult> {
    if (!this.deps.config.enabled) {
      return { status: 'disabled', subscriptions_scanned: 0, events_enqueued: 0, deliveries_attempted: 0, succeeded: 0, retrying: 0, dead: 0, skipped: 0 };
    }
    const limit = Math.min(1_000, input?.limit ?? this.deps.config.batch_size);
    const result: RegistryWebhookDrainResult = {
      status: 'ok',
      subscriptions_scanned: 0,
      events_enqueued: 0,
      deliveries_attempted: 0,
      succeeded: 0,
      retrying: 0,
      dead: 0,
      skipped: 0,
    };
    const nodes = await this.allNodes('WEBHOOK_SUBSCRIPTION');
    for (const node of nodes) {
      if (node.properties['enabled'] !== true) continue;
      result.subscriptions_scanned += 1;
      result.events_enqueued += await this.enqueueForSubscription(node.urn, node.properties, limit);
    }

    const deliveries = (await this.allNodes('WEBHOOK_DELIVERY'))
      .map((node) => toDelivery(node.urn, node.properties))
      .filter(
        (delivery) =>
          (delivery.status === 'pending' || delivery.status === 'retrying') &&
          (delivery.status === 'pending' ||
            !Number.isFinite(Date.parse(delivery.next_attempt_at)) ||
            Date.parse(delivery.next_attempt_at) <= this.now().getTime()),
      )
      .sort(
        (left, right) =>
          Date.parse(left.next_attempt_at) - Date.parse(right.next_attempt_at) ||
          left.delivery_id.localeCompare(right.delivery_id),
      );
    for (const pending of deliveries) {
      if (result.deliveries_attempted >= limit) break;
      const subscription = await this.deps.graph.getNode(pending.subscription_urn);
      if (!subscription || subscription.entity_type !== 'WEBHOOK_SUBSCRIPTION' || subscription.properties['enabled'] !== true) {
        result.skipped += 1;
        continue;
      }
      result.deliveries_attempted += 1;
      const outcome = await this.attemptDelivery(pending, subscription.properties);
      if (outcome.status === 'succeeded') result.succeeded += 1;
      else if (outcome.status === 'dead') result.dead += 1;
      else result.retrying += 1;
    }
    return result;
  }

  private async enqueueForSubscription(
    subscriptionUrn: string,
    properties: Record<string, unknown>,
    limit: number,
  ): Promise<number> {
    let cursor = typeof properties['cursor_position'] === 'number' ? properties['cursor_position'] : -1;
    let enqueued = 0;
    for (let pageIndex = 0; pageIndex < limit; pageIndex += 1) {
      const page = await this.deps.listEvents({ after_position: cursor, limit: 200 });
      if (page.events.length === 0) {
        // No readable events before the head: advance past the gap so a
        // corrupt/unreadable event cannot wedge every future drain.
        if (page.latest_position !== null && cursor < page.latest_position) {
          await this.updateCursor(subscriptionUrn, properties, page.latest_position);
        }
        break;
      }
      for (const event of page.events) {
        if (!matchesSubscription(event, properties)) continue;
        const deliveryId = deliveryIdFor(
          String(properties['subscription_id']),
          event.position,
          event.event_sha256,
          0,
        );
        const urn = webhookDeliveryUrn(deliveryId);
        const existing = await this.deps.graph.getNode(urn);
        if (existing) continue;
        const now = this.now().toISOString();
        const deliveryProperties = {
          delivery_id: deliveryId,
          subscription_id: properties['subscription_id'],
          subscription_urn: subscriptionUrn,
          generation: 0,
          status: 'pending',
          attempt_count: 0,
          max_attempts: this.deps.config.max_attempts,
          next_attempt_at: now,
          created_at: now,
          created_by: 'webhook-dispatch',
          event,
        };
        await this.deps.graph.upsertNode({ urn, entity_type: 'WEBHOOK_DELIVERY', properties: deliveryProperties });
        await this.deps.graph.upsertEdge({
          from_urn: subscriptionUrn,
          to_urn: urn,
          predicate: 'sg:hasWebhookDelivery',
          properties: {},
        });
        enqueued += 1;
      }
      const lastPosition = page.events[page.events.length - 1]?.position;
      if (lastPosition === undefined) break;
      cursor = Math.max(cursor, lastPosition);
      await this.updateCursor(subscriptionUrn, properties, cursor);
      if (page.events.length < 200) break;
    }
    return enqueued;
  }

  private async updateCursor(
    subscriptionUrn: string,
    properties: Record<string, unknown>,
    cursor: number,
  ): Promise<void> {
    const current = typeof properties['cursor_position'] === 'number' ? properties['cursor_position'] : -1;
    // Monotonic best-effort merge; without graph CAS, a concurrent drain may
    // redo work, but deterministic delivery ids prevent duplicate enqueues.
    if (cursor <= current) return;
    const latest = await this.deps.graph.getNode(subscriptionUrn);
    const latestCursor = latest && typeof latest.properties['cursor_position'] === 'number'
      ? latest.properties['cursor_position']
      : -1;
    const merged = {
      ...(latest?.properties ?? properties),
      cursor_position: Math.max(cursor, latestCursor),
    };
    await this.deps.graph.upsertNode({
      urn: subscriptionUrn,
      entity_type: 'WEBHOOK_SUBSCRIPTION',
      properties: merged,
    });
    Object.assign(properties, merged);
  }

  private async attemptDelivery(
    delivery: RegistryWebhookDelivery,
    subscriptionProperties: Record<string, unknown>,
  ): Promise<RegistryWebhookDelivery> {
    const existingNode = await this.deps.graph.getNode(delivery.delivery_urn);
    if (!existingNode) return { ...delivery, status: 'dead', last_error_code: 'missing_delivery_record' };
    // Another drain may have finished this generation while this worker was
    // collecting due work. Preserve terminal states instead of overwriting.
    if (existingNode.properties['status'] === 'succeeded' || existingNode.properties['status'] === 'dead') {
      return toDelivery(existingNode.urn, existingNode.properties);
    }
    const attempt = delivery.attempt_count + 1;
    const body = Buffer.from(
      canonicalJsonString({
        delivery_id: delivery.delivery_id,
        subscription_id: delivery.subscription_id,
        generation: delivery.generation,
        attempt,
        event: delivery.event,
      }),
      'utf8',
    );
    const outcome = await postSignedWebhook({
      endpoint: String(subscriptionProperties['endpoint_url'] ?? ''),
      body,
      delivery_id: delivery.delivery_id,
      event: delivery.event,
      attempt,
      config: this.deps.config,
      ...(this.deps.fetchImpl ? { fetchImpl: this.deps.fetchImpl } : {}),
      now: this.now(),
    });
    const attemptAt = this.now().toISOString();
    const latestAfterAttempt = await this.deps.graph.getNode(delivery.delivery_urn);
    if (
      latestAfterAttempt?.properties['status'] === 'succeeded' ||
      latestAfterAttempt?.properties['status'] === 'dead'
    ) {
      return toDelivery(latestAfterAttempt.urn, latestAfterAttempt.properties);
    }
    const properties: Record<string, unknown> = {
      ...(latestAfterAttempt?.properties ?? existingNode.properties),
      attempt_count: attempt,
      last_attempt_at: attemptAt,
      ...(outcome.status === undefined ? {} : { last_http_status: outcome.status }),
    };
    if (outcome.ok) {
      properties['status'] = 'succeeded';
      properties['delivered_at'] = attemptAt;
      properties['last_error_code'] = null;
    } else if (attempt >= delivery.max_attempts) {
      properties['status'] = 'dead';
      properties['last_error_code'] = outcome.error_code;
      properties['next_attempt_at'] = attemptAt;
    } else {
      properties['status'] = 'retrying';
      properties['last_error_code'] = outcome.error_code;
      properties['next_attempt_at'] = new Date(
        this.now().getTime() + retryDelayMs(attempt, this.deps.config, this.random()),
      ).toISOString();
    }
    await this.deps.graph.upsertNode({ urn: delivery.delivery_urn, entity_type: 'WEBHOOK_DELIVERY', properties });
    return toDelivery(delivery.delivery_urn, properties);
  }

  private async requireSubscriptionNode(urn: string) {
    const node = await this.deps.graph.getNode(urn);
    if (!node || node.entity_type !== 'WEBHOOK_SUBSCRIPTION') {
      throw new RegistryCoreError('WEBHOOK_SUBSCRIPTION_NOT_FOUND', 'Webhook subscription not found.');
    }
    return node;
  }

  private async allNodes(entity_type: 'WEBHOOK_SUBSCRIPTION' | 'WEBHOOK_DELIVERY') {
    const out: Array<{ urn: string; entity_type: typeof entity_type; properties: Record<string, unknown> }> = [];
    const pageSize = 200;
    for (let offset = 0; ; offset += pageSize) {
      const page = await this.deps.graph.listNodesByType(entity_type, { limit: pageSize, offset });
      out.push(...(page as typeof out));
      if (page.length < pageSize) break;
    }
    return out;
  }
}

export type SignedWebhookRequest = {
  headers: Record<string, string>;
  body: Buffer;
};

/** Sign the exact UTF-8 body bytes transmitted. Receivers must enforce a timestamp replay window. */
export function signWebhookRequest(input: {
  body: Buffer;
  delivery_id: string;
  event: RegistryGovernanceEvent;
  attempt: number;
  config: WebhookDeliveryRuntimeConfig;
  now: Date;
}): SignedWebhookRequest {
  if (!input.config.signing_secret) {
    throw new RegistryCoreError('WEBHOOK_CONFIG_INVALID', 'Webhook signing secret is not configured.');
  }
  const timestamp = Math.floor(input.now.getTime() / 1_000).toString();
  const signedMaterial = [
    timestamp,
    input.delivery_id,
    input.event.event_sha256,
    String(input.attempt),
    input.body.toString('utf8'),
  ].join('.');
  const signature = createHmac('sha256', input.config.signing_secret).update(signedMaterial, 'utf8').digest('hex');
  return {
    body: input.body,
    headers: {
      'content-type': 'application/json',
      accept: 'application/json',
      'user-agent': 'signet-registry-webhook/1',
      'x-signet-webhook-id': input.delivery_id,
      'x-signet-webhook-timestamp': timestamp,
      'x-signet-webhook-key-id': input.config.signing_key_id,
      'x-signet-webhook-event-sha256': input.event.event_sha256,
      'x-signet-webhook-event-type': input.event.event_type,
      'x-signet-webhook-attempt': String(input.attempt),
      'x-signet-webhook-signature': `v1=${signature}`,
    },
  };
}

/** Receiver-side helper shared by tests/docs; exported without exposing the secret. */
export function verifyWebhookRequestSignature(input: {
  body: Buffer | string;
  delivery_id: string;
  event_sha256: string;
  attempt: number;
  timestamp: string;
  key_id: string;
  signature: string;
  secret: string;
  now: Date;
}): boolean {
  const timestampSeconds = Number(input.timestamp);
  if (!Number.isFinite(timestampSeconds)) return false;
  const skew = Math.abs(Math.floor(input.now.getTime() / 1_000) - timestampSeconds);
  if (skew > SIGNATURE_TIMESTAMP_TOLERANCE_SECONDS) return false;
  if (!/^[0-9a-f]{64}$/.test(input.event_sha256)) return false;
  if (!/^v1=[0-9a-f]{64}$/.test(input.signature)) return false;
  const expected = createHmac('sha256', input.secret)
    .update(
      [
        input.timestamp,
        input.delivery_id,
        input.event_sha256,
        String(input.attempt),
        (typeof input.body === 'string' ? Buffer.from(input.body, 'utf8') : input.body).toString('utf8'),
      ].join('.'),
      'utf8',
    )
    .digest('hex');
  return secureHexEqual(expected, input.signature.slice(3));
}

type WebhookPostResult = { ok: true; status: number } | { ok: false; error_code: string; status?: number };

export async function postSignedWebhook(input: {
  endpoint: string;
  body: Buffer;
  delivery_id: string;
  event: RegistryGovernanceEvent;
  attempt: number;
  config: WebhookDeliveryRuntimeConfig;
  fetchImpl?: typeof fetch;
  now: Date;
}): Promise<WebhookPostResult> {
  let url: URL;
  try {
    url = normalizeEndpointUrl(input.endpoint, input.config);
  } catch (err) {
    if (err instanceof RegistryCoreError) {
      return { ok: false, error_code: err.code === 'WEBHOOK_ENDPOINT_NOT_ALLOWED' ? 'endpoint_blocked' : 'endpoint_invalid' };
    }
    return { ok: false, error_code: 'endpoint_invalid' };
  }
  const signed = signWebhookRequest({
    body: input.body,
    delivery_id: input.delivery_id,
    event: input.event,
    attempt: input.attempt,
    config: input.config,
    now: input.now,
  });
  try {
    const response = await (input.fetchImpl ?? fetch)(url, {
      method: 'POST',
      headers: signed.headers,
      body: signed.body,
      redirect: 'error',
      signal: AbortSignal.timeout(input.config.timeout_ms),
    });
    // Delivery cares only about acknowledgement; never buffer or retain an
    // arbitrary receiver response body (could be unbounded/sensitive).
    await response.body?.cancel().catch(() => undefined);
    return response.ok ? { ok: true, status: response.status } : { ok: false, error_code: `http_${response.status}`, status: response.status };
  } catch (err) {
    const name = err instanceof Error ? err.name : '';
    return { ok: false, error_code: name === 'TimeoutError' ? 'timeout' : 'network_error' };
  }
}

function normalizeEndpointUrl(value: string, config: WebhookDeliveryRuntimeConfig): URL {
  const url = validateEndpointSyntax(value, config.allow_http);
  if (!config.allowed_origins.includes(url.origin.toLowerCase())) {
    throw new RegistryCoreError('WEBHOOK_ENDPOINT_NOT_ALLOWED', 'Webhook endpoint origin is not in WEBHOOK_ALLOWED_ORIGINS.');
  }
  if (isPrivateOrLocalHostname(url.hostname)) {
    throw new RegistryCoreError('WEBHOOK_ENDPOINT_NOT_ALLOWED', 'Webhook endpoint must not target loopback, private, or link-local addresses.');
  }
  return url;
}

function normalizeOrigin(value: string): string {
  try {
    const url = new URL(value);
    if (url.pathname !== '/' || url.search || url.hash || url.username || url.password) return '';
    return url.origin.toLowerCase();
  } catch {
    return '';
  }
}

function isPrivateIpv4(a: number, b: number, c: number): boolean {
  return (
    a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && (b === 168 || b === 0)) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100)
  );
}

function parseIpv6Host(host: string): number[] | null {
  if (!host.includes(':') || !/^[0-9a-f:]+$/i.test(host)) return null;
  const doubleIndex = host.indexOf('::');
  let groups: string[];
  if (doubleIndex >= 0) {
    if (host.indexOf('::', doubleIndex + 2) >= 0) return null;
    const left = host.slice(0, doubleIndex);
    const right = host.slice(doubleIndex + 2);
    const leftParts = left.length > 0 ? left.split(':') : [];
    const rightParts = right.length > 0 ? right.split(':') : [];
    const missing = 8 - leftParts.length - rightParts.length;
    if (missing < 1) return null;
    groups = [...leftParts, ...Array<string>(missing).fill('0'), ...rightParts];
  } else {
    groups = host.split(':');
    if (groups.length !== 8) return null;
  }
  if (groups.some((group) => !/^[0-9a-f]{1,4}$/i.test(group))) return null;
  const bytes: number[] = [];
  for (const group of groups) {
    const value = Number.parseInt(group, 16);
    bytes.push((value >> 8) & 0xff, value & 0xff);
  }
  return bytes;
}

function isPrivateIpv6(bytes: number[]): boolean {
  if (bytes.every((byte) => byte === 0)) return true;
  if (bytes.slice(0, 7).every((byte) => byte === 0) && bytes[7] === 1) return true;
  const lastFour = bytes.slice(12, 16);
  // IPv4-mapped (::ffff:0:0/96), IPv4-compatible (::/96), and NAT64
  // (64:ff9b::/96) addresses inherit the privacy of their embedded IPv4.
  if (bytes.slice(0, 10).every((byte) => byte === 0) && bytes[10] === 0xff && bytes[11] === 0xff) {
    return isPrivateIpv4(lastFour[0]!, lastFour[1]!, lastFour[2]!);
  }
  if (bytes.slice(0, 12).every((byte) => byte === 0)) return true;
  if (
    bytes[0] === 0x00 &&
    bytes[1] === 0x64 &&
    bytes[2] === 0xff &&
    bytes[3] === 0x9b &&
    bytes.slice(4, 12).every((byte) => byte === 0)
  ) {
    return isPrivateIpv4(lastFour[0]!, lastFour[1]!, lastFour[2]!);
  }
  // 6to4 (2002::/16) embeds an IPv4 address in bytes 2..5.
  if (bytes[0] === 0x20 && bytes[1] === 0x02) {
    return isPrivateIpv4(bytes[2]!, bytes[3]!, bytes[4]!);
  }
  if ((bytes[0]! & 0xfe) === 0xfc) return true; // unique-local fc00::/7
  if (bytes[0] === 0xfe && (bytes[1]! & 0xc0) === 0x80) return true; // link-local fe80::/10
  if (bytes[0] === 0xfe && (bytes[1]! & 0xc0) === 0xc0) return true; // site-local fec0::/10
  if (bytes[0] === 0xff) return true; // multicast ff00::/8
  return false;
}

function isPrivateOrLocalHostname(hostname: string): boolean {
  const host = hostname
    .replace(/^\[|\]$/g, '')
    .toLowerCase()
    .replace(/\.+$/, '');
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host === '0.0.0.0' || host === '::' || host === '::1') {
    return true;
  }
  const mapped = host.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/)?.[1];
  const candidate = mapped ?? host;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(candidate)) {
    const parts = candidate.split('.').map(Number);
    if (parts.length !== 4 || parts.some((part) => part < 0 || part > 255)) return true;
    return isPrivateIpv4(parts[0]!, parts[1]!, parts[2]!);
  }
  if (candidate.includes(':')) {
    const bytes = parseIpv6Host(candidate);
    return bytes === null ? true : isPrivateIpv6(bytes);
  }
  return false;
}

function validateSubscriptionInput(input: RegistryWebhookSubscriptionInput): void {
  if (!SUBSCRIPTION_ID_PATTERN.test(input.subscription_id)) {
    throw new RegistryCoreError('WEBHOOK_SUBSCRIPTION_INVALID', 'subscription_id must be 1-64 characters: letters, digits, dot, underscore, or dash (starting alphanumeric).');
  }
  if (input.event_types.length < 1 || input.event_types.length > 100) {
    throw new RegistryCoreError('WEBHOOK_SUBSCRIPTION_INVALID', 'event_types must contain 1-100 entries.');
  }
  if ((input.publication_urns?.length ?? 0) > 100 || (input.logical_keys?.length ?? 0) > 100) {
    throw new RegistryCoreError('WEBHOOK_SUBSCRIPTION_INVALID', 'publication_urns and logical_keys are limited to 100 entries.');
  }
  // Syntax/protocol check here; the configured origin allowlist is enforced
  // by createSubscription before any record is persisted.
  validateEndpointSyntax(input.endpoint_url, false);
}

function validateEndpointSyntax(value: string, allowHttp: boolean): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new RegistryCoreError('WEBHOOK_ENDPOINT_INVALID', 'Webhook endpoint must be an absolute HTTPS URL.');
  }
  if (url.username || url.password || url.hash) {
    throw new RegistryCoreError('WEBHOOK_ENDPOINT_INVALID', 'Webhook endpoint must not contain credentials or a fragment.');
  }
  if (url.protocol !== 'https:' && !(allowHttp && url.protocol === 'http:')) {
    throw new RegistryCoreError('WEBHOOK_ENDPOINT_INVALID', 'Webhook endpoint must use HTTPS.');
  }
  return url;
}

function normalizeFilters(input: string[], max: number): string[] {
  const values = [...new Set(input.map((entry) => entry.trim()).filter(Boolean))];
  if (values.length > max) throw new RegistryCoreError('WEBHOOK_SUBSCRIPTION_INVALID', `No more than ${max} filter values are allowed.`);
  if (values.some((entry) => entry.length > 500)) {
    throw new RegistryCoreError('WEBHOOK_SUBSCRIPTION_INVALID', 'Webhook filter values must be at most 500 characters.');
  }
  return values.sort((left, right) => left.localeCompare(right));
}

function matchesSubscription(event: RegistryGovernanceEvent, properties: Record<string, unknown>): boolean {
  const eventTypes = properties['event_types'];
  const publicationUrns = properties['publication_urns'];
  const logicalKeys = properties['logical_keys'];
  if (Array.isArray(eventTypes) && eventTypes.length > 0 && !eventTypes.includes(event.event_type)) return false;
  if (Array.isArray(publicationUrns) && publicationUrns.length > 0 && !publicationUrns.includes(event.publication_urn)) return false;
  const logicalKey = logicalKeyFromEvent(event);
  if (Array.isArray(logicalKeys) && logicalKeys.length > 0 && !logicalKeys.includes(logicalKey)) return false;
  return true;
}

function logicalKeyFromEvent(event: RegistryGovernanceEvent): string {
  const prefix = event.entity_type === 'AGENT_VERSION' ? 'urn:sg:agent-version:' : 'urn:sg:skill-version:';
  const raw = event.publication_urn.startsWith(prefix) ? event.publication_urn.slice(prefix.length) : event.publication_urn;
  return raw.replace(/@v\d+$/, '');
}

function deliveryIdFor(subscriptionId: string, position: number, eventSha256: string, generation: number): string {
  return createHash('sha256')
    .update([subscriptionId, String(position), eventSha256, String(generation)].join(':'), 'utf8')
    .digest('hex');
}

function parseDeliveryUrn(urn: string): string | null {
  const prefix = 'urn:sg:webhook-delivery:';
  return urn.startsWith(prefix) ? urn.slice(prefix.length) : null;
}

function retryDelayMs(attempt: number, config: WebhookDeliveryRuntimeConfig, random: number): number {
  const exponential = Math.min(config.retry_max_ms, config.retry_base_ms * 2 ** Math.max(0, attempt - 1));
  return Math.round(exponential * (0.8 + Math.min(1, Math.max(0, random)) * 0.4));
}

function toSubscription(urn: string, properties: Record<string, unknown>): RegistryWebhookSubscription {
  return {
    subscription_id: String(properties['subscription_id'] ?? urn),
    subscription_urn: urn,
    endpoint_url: String(properties['endpoint_url'] ?? ''),
    event_types: stringArray(properties['event_types']),
    publication_urns: stringArray(properties['publication_urns']),
    logical_keys: stringArray(properties['logical_keys']),
    enabled: properties['enabled'] === true,
    cursor_position: typeof properties['cursor_position'] === 'number' ? properties['cursor_position'] : -1,
    created_at: String(properties['created_at'] ?? ''),
    updated_at: String(properties['updated_at'] ?? ''),
    created_by: String(properties['created_by'] ?? ''),
  };
}

function toDelivery(urn: string, properties: Record<string, unknown>): RegistryWebhookDelivery {
  const event = properties['event'] as RegistryGovernanceEvent;
  return {
    delivery_id: String(properties['delivery_id'] ?? urn),
    delivery_urn: urn,
    subscription_id: String(properties['subscription_id'] ?? ''),
    subscription_urn: String(properties['subscription_urn'] ?? ''),
    generation: typeof properties['generation'] === 'number' ? properties['generation'] : 0,
    ...(typeof properties['replay_of_delivery_urn'] === 'string' ? { replay_of_delivery_urn: properties['replay_of_delivery_urn'] } : {}),
    event,
    status: (properties['status'] as RegistryWebhookDelivery['status']) ?? 'pending',
    attempt_count: typeof properties['attempt_count'] === 'number' ? properties['attempt_count'] : 0,
    max_attempts: typeof properties['max_attempts'] === 'number' ? properties['max_attempts'] : DEFAULT_CONFIG.max_attempts,
    next_attempt_at: String(properties['next_attempt_at'] ?? ''),
    created_at: String(properties['created_at'] ?? ''),
    ...(typeof properties['last_attempt_at'] === 'string' ? { last_attempt_at: properties['last_attempt_at'] } : {}),
    ...(typeof properties['delivered_at'] === 'string' ? { delivered_at: properties['delivered_at'] } : {}),
    ...(typeof properties['last_http_status'] === 'number' ? { last_http_status: properties['last_http_status'] } : {}),
    ...(typeof properties['last_error_code'] === 'string' ? { last_error_code: properties['last_error_code'] } : {}),
  };
}

function stringArray(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === 'string') : [];
}

function secureHexEqual(left: string, right: string): boolean {
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i += 1) diff |= left.charCodeAt(i) ^ right.charCodeAt(i);
  return diff === 0;
}
