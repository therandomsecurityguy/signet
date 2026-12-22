# Signed webhook delivery

`service/api` can push canonical governance events — including `revoke` and
threat-intel-generated revocations — to operator-configured HTTPS endpoints.
This is a **management-plane delivery channel**, not a new event or trust
system:

- events remain the exact `RegistryGovernanceEvent` records already exposed by
  `GET /v1/events` and documented as `GovernanceEventSchema`;
- lifecycle semantics and the `revoke` event type are unchanged;
- `service/mcp` remains read-only and gains no webhook tools (read or write);
- subscriptions/deliveries persist in the registry graph, so delivery survives
  process restarts and works across replicas; operator-only webhook entities
  and relation edges are excluded from the public graph-subgraph projection.

Delivery is **at least once**. Receivers **must deduplicate on
`delivery_id`** (stable across retries). Exactly-once claiming is not promised:
the graph store has no atomic compare-and-swap queue primitive.

## Enablement

Delivery is disabled by default. To enable it, set all of:

| Variable | Meaning |
|---|---|
| `WEBHOOKS_ENABLED=true` | Turn on the delivery worker. |
| `WEBHOOK_ALLOWED_ORIGINS` | Comma-separated exact HTTPS origins (`https://hooks.example.test`). Any callback URL must match one origin exactly (scheme + host + port). |
| `WEBHOOK_SIGNING_SECRET` | Deployment-managed HMAC secret, at least 32 characters. Never stored in graph properties, CAS, API responses, or logs. |
| `WEBHOOK_SIGNING_KEY_ID` (default `signet-v1`) | Header identifier for key rotation. |
| `WEBHOOK_TIMEOUT_MS` (default 5000) | Per-attempt timeout. |
| `WEBHOOK_MAX_ATTEMPTS` (default 8) | Attempts before a delivery becomes `dead`; range 1–100. |
| `WEBHOOK_RETRY_BASE_MS` / `WEBHOOK_RETRY_MAX_MS` (1000 / 60000) | Bounded exponential backoff band; actual delay includes random jitter in `[0.8, 1.2] × exponential`. |
| `WEBHOOK_DRAIN_BATCH_SIZE` (default 50) | Maximum transport attempts per drain; enqueue scan is additionally bounded. |

`WEBHOOK_ALLOW_HTTP=true` is an explicit development-only escape hatch and is
rejected when `NODE_ENV=production`.

**Production policy:** treat the origin allowlist as the SSRF trust boundary.
Delivery accepts HTTPS only, rejects URL credentials/fragments and direct
loopback/private/link-local/metadata IP literals (including IPv4-mapped IPv6),
disables redirects, and never reads an arbitrary receiver response body.
Allowed origins should therefore be operator-controlled DNS names whose
records are controlled by trusted parties; the runtime does not attempt
in-runtime DNS pinning (which Workers and Node cannot share portably).

## Subscription management

All webhook routes require an authenticated principal. Mutations additionally
require the `webhooks:write` API-key scope. The scope can be minted through the
normal admin endpoint:

```json
POST /v1/api-keys
{ "owner_label": "webhook operator", "scopes": ["webhooks:write"] }
```

| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/webhook-subscriptions` | Create a subscription. |
| GET | `/v1/webhook-subscriptions` | List subscriptions. |
| GET | `/v1/webhook-subscriptions/{id}` | Get one subscription and its event cursor. |
| PATCH | `/v1/webhook-subscriptions/{id}` | Replace endpoint/filters or enable/disable. |
| DELETE | `/v1/webhook-subscriptions/{id}` | Disable (record retained for audit). |
| GET | `/v1/webhook-subscriptions/{id}/deliveries` | Durable delivery history. |
| POST | `/v1/webhook-deliveries/drain` | Perform one bounded drain (returns `status: "disabled"` when delivery is off). |
| POST | `/v1/webhook-deliveries/{delivery_id}/replay` | Create a fresh, idempotent replay generation. |

Create example:

```json
{
  "subscription_id": "revocations",
  "endpoint_url": "https://hooks.example.test/signet/events",
  "event_types": ["revoke"],
  "publication_urns": [],
  "logical_keys": [],
  "enabled": true
}
```

`event_types` is required and non-empty. Non-empty `publication_urns` /
`logical_keys` narrow the subscription further; empty arrays mean “all”.
A new subscription starts at the **current governance-log head**: only events
newer than its `cursor_position` are enqueued. Historical backfill is not a v1
feature; use the pull feed (`GET /v1/events?after_position=…`) for replay from
an older position, and manual replay for a specific existing delivery.

### Read-only inspection

Operator-facing read inspection of subscriptions and delivery history is
available without widening the AI-facing plane:

- TypeScript SDK: `listWebhookSubscriptions({ limit?, offset? })`,
  `getWebhookSubscription(subscriptionId)`, and
  `listWebhookDeliveries(subscriptionId, { limit?, offset? })`.
- Python SDK: `list_webhook_subscriptions(limit=..., offset=...)`,
  `get_webhook_subscription(subscription_id)`, and
  `list_webhook_deliveries(subscription_id, limit=..., offset=...)`.
- Operator CLI: `registry-operator webhooks list [--limit 1..200]
  [--offset >=0] --api-token <token>`, `webhooks get --subscription-id <id>
  --api-token <token>`, and `webhooks deliveries --subscription-id <id>
  [--limit 1..200] [--offset >=0] --api-token <token>`.
- Webapp: `GET /webhooks` in `service/webapp/knowledge-manager` renders
  subscriptions (bounded to 200), the selected subscription and cursor, and
  delivery generations/attempt state using the operator session's stored API
  bearer token. Anonymous visitors see a sign-in notice and no API call.
  Optional `subscription_id` (1–64 characters) and delivery `limit` (1..200,
  default 50) / `offset` (>=0, default 0) are validated locally and invalid
  input returns 400 without calling the API.

All of these surfaces are GET-only and require an authenticated principal
(an API key bearer token for the SDK/CLI, the webapp operator session's
stored bearer token — API key or Okta access token — and Cloudflare Access
headers on the CLI tunnel or either SDK's custom headers configuration).
They return subscription configuration/cursors and durable delivery
generations/attempt status — never the signing secret — and fail with 404
`WEBHOOK_SUBSCRIPTION_NOT_FOUND` for unknown subscriptions. MCP exposes no
webhook tools, and no CLI/SDK/webapp mutation or replay commands are added
here.

## Delivery lifecycle

Every drain:

1. scans active subscriptions in canonical-log order from each durable cursor;
2. enqueues matching events with deterministic
   `delivery_id = sha256(subscription_id:position:event_sha256:generation)`;
3. advances the subscription cursor monotonically after each page;
4. transports at most the configured number of due deliveries;
5. persists attempt count, timestamps, HTTP status, and a bounded error code.

Interrupted drains recover naturally: deterministic ids make repeated enqueues
idempotent, and due retry state remains on the delivery node. Deletions are
implemented as disable so no configuration/audit evidence is destroyed.

- `pending`: never attempted (or freshly replayed)
- `retrying`: transport failed; scheduled at `next_attempt_at`
- `succeeded`: receiver returned 2xx
- `dead`: attempts reached `max_attempts`; original record remains, replay
  creates `generation + 1` linked by `replay_of_delivery_urn`

## Request signature

The body is canonical JSON over:

```json
{
  "delivery_id": "…",
  "subscription_id": "revocations",
  "generation": 0,
  "attempt": 1,
  "event": { "position": 7, "event_type": "revoke", "…": "canonical governance event" }
}
```

Headers:

- `X-Signet-Webhook-Id`
- `X-Signet-Webhook-Timestamp` (Unix seconds)
- `X-Signet-Webhook-Key-Id`
- `X-Signet-Webhook-Event-Sha256`
- `X-Signet-Webhook-Event-Type`
- `X-Signet-Webhook-Attempt`
- `X-Signet-Webhook-Signature: v1=<hex hmac>`

Signed material is the UTF-8 concatenation, separated by dots:

```text
<timestamp>.<delivery_id>.<event_sha256>.<attempt>.<raw_body_utf8>
```

Verify with HMAC-SHA256 over the **exact raw body bytes**, compare in constant
time, and reject timestamps more than 300 seconds from the receiver's clock.
Deduplicate by `delivery_id`; verify `delivery_id`, event digest, and attempt
against the body before acting. Retries carry a fresh timestamp/signature and
a new `attempt`, but preserve the delivery id and event.

## Scheduling

- Node/Kubernetes: chart values under `webhookDelivery`; enable with an HTTPS
  origin allowlist, a Secret holding `webhook-signing-secret`, and a Secret
  holding a `webhooks:write` API key. The generated CronJob calls the bounded
  drain endpoint.
- Cloudflare Workers: the API Worker's existing scheduled handler invokes the
  same drain in-process after revalidation. Configure the same variables.
- Any environment can call `POST /v1/webhook-deliveries/drain` manually.

`GET /v1/events` and `GET /v1/events/stream` remain the public pull/resume
surfaces; the SSE stream accepts `event_type`, `publication_urn`,
`logical_key`, and `since_position` filters.
