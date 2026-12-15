# Writer-isolated namespaces (v1)

Signet v1 provides **writer-isolated namespaces** for the skill/agent management
plane. Namespaces decide which authenticated writers may mutate a logical
skill or agent. They are an authorization boundary, not a display label.

This feature is **opt-in and additive**. Deployments that do not set
`REGISTRY_NAMESPACE_ENFORCEMENT=true` retain the existing write-auth behavior.
Catalog reads remain public and anonymous in both modes.

## Configuration

```bash
REGISTRY_NAMESPACE_ENFORCEMENT=true
REGISTRY_NAMESPACES=global,platform,security
```

- `global` is reserved and always active.
- Namespace IDs use `^[a-z][a-z0-9-]{2,62}$` (with `global` as the reserved
  compatibility value).
- `REGISTRY_NAMESPACES` is a comma-separated deployment allowlist. Invalid
  entries fail configuration loading rather than being silently discarded.
- The Helm chart exposes these as `registryNamespaces.enabled` and
  `registryNamespaces.configured`; both default to the pre-v1 behavior.
- The Cloudflare API Worker exposes the same variables in `wrangler.api.toml`.

## Identity grants

Namespace membership is **additional to existing authentication, write scopes,
and policy gates**; it never replaces them.

### API keys

An API key has one immutable `namespace_id`, assigned when it is minted:

```bash
cd service/api
npm run create-api-key -- --owner-label "Release automation" \
  --namespace-id platform --scopes skills:write,agents:write
```

Or through the authenticated admin endpoint:

```json
POST /v1/api-keys
{
  "owner_label": "Release automation",
  "namespace_id": "platform",
  "scopes": ["skills:write", "agents:write"]
}
```

Rotation changes only the secret and preserves the key id, scopes, expiry,
and `namespace_id`. Existing keys migrate to `global`; concurrent API/MCP
cold-start migration treats an already-committed duplicate DDL attempt as
complete. An API key cannot switch
namespaces by sending a header: `X-Signet-Namespace` must either be omitted or
equal the key's immutable namespace.

### Verified human identities

After normal Okta or Cloudflare Access assertion verification, writers may be
granted namespaces through either:

- the `signet_namespace_writers` claim (an array of namespace IDs); or
- groups named `signet:ns:<namespace_id>:write`.

Platform namespace administrators may select any configured namespace using:

- the `signet_platform_admin: true` claim; or
- the `signet:platform-admin` group.

Human writers with multiple namespaces select one with `X-Signet-Namespace` on
creation/compile requests. Namespace grants from unverified tokens or request
bodies are never consulted. There is no implicit human grant: before enabling
enforcement, migrate existing human writers to the `global` namespace (or grant
platform namespace administrator), otherwise they fail closed.

## Write behavior

A single API middleware covers the full `/v1/skills*`, `/v1/agents*`,
`/v1/compile*`, and publication-attestation write plane, including draft
creation, validation, publication, promotion, certification, revocation,
reviews, provenance/report signatures, detached signatures, tags,
`POST /v1/attestations`, and compile-to-draft flows.

- `POST /v1/skills`, `POST /v1/agents`, and `POST /v1/compile/skill` select the
  namespace from `X-Signet-Namespace` (or the API key's immutable namespace).
- `POST .../drafts` inherits the existing logical root's namespace. If the root
  does not exist, the draft creates it in the explicitly selected namespace.
- Every other skill/agent mutation derives its namespace from the logical root.
  `POST /v1/attestations` resolves the publication URN to its logical root and
  applies the same check; attestation authority does not imply cross-namespace
  evidence authority. A caller-supplied header cannot move an existing record.
- Request-body `namespace_id` values are not accepted as ownership input;
  trusted context is injected by the server.
- Internal service operations keep explicit trusted behavior; this v1 does not
  turn MCP into a write plane.

Namespace membership and the relevant existing write authorization are both
required. A `write`/`lifecycle` legacy scope does not bypass namespace
membership.

Skill and agent keys remain globally unique. An idempotent re-create in a
different namespace returns the same generic conflict as any conflicting
re-create; it does not reveal the current owner.

## Logical-root metadata and signature stability

Namespace metadata is stored as `namespace_id` on the logical `SKILL` or `AGENT`
node. Legacy roots without the field are treated as `global`, so they do not
require a graph rewrite.

Logical-root allocation uses the graph store's atomic insertion path, so
concurrent first creation cannot overwrite the winning namespace. D1 and
SPARQL enforce the allocation in storage; the local JSON-file backend serializes
writers within its single-process runtime. A losing cross-namespace create
receives the generic create conflict. An identical concurrent create can also
lose the allocation race and return that conflict; retrying after the winning
create completes is idempotent, and no partial success is reported.

Namespaces are **not** added to:

- skill/agent/version URNs;
- `SKILL_VERSION` or `AGENT_VERSION.properties`;
- canonical publication JSON or RDF;
- canonical governance-event payloads.

This keeps existing publication signatures and content addresses valid. The
namespace is immutable for the lifetime of a logical root; v1 has no ownership
transfer or merge endpoint.

## Public catalog reads

Read behavior is unchanged: public catalog reads remain anonymous, and existing
read gates still apply. List, search, and MCP discovery accept an optional
`namespace_id` filter and expose `namespace_id` on result summaries (legacy
records report `global`).

```bash
curl -s 'http://localhost:3100/v1/skills?namespace_id=platform&limit=20'
curl -s 'http://localhost:3100/v1/search?q=release&namespace_id=platform'
```

Filtering happens before pagination and result limits. Omitting the filter
returns the existing cross-namespace public catalog.

## Errors

| Code | Status | Meaning |
|---|---:|---|
| `NAMESPACE_INVALID` | 400 | Missing/invalid creation namespace or malformed target |
| `NAMESPACE_FORBIDDEN` | 403 | Principal lacks membership in the configured namespace |
| `NAMESPACE_TARGET_NOT_FOUND` | 404 | Write target does not exist, or the path is outside the guarded surface |
| `SKILL_CREATE_CONFLICT` / `AGENT_CREATE_CONFLICT` | 409 | Global key collision or cross-namespace idempotent create |

Denials pass through the existing audit publisher.

## Explicit v1 non-goals

Writer isolation does **not** implement:

- private-read tenancy or read authorization by namespace;
- namespace partitioning of CAS/artifact access, provenance, graph traversal,
  governance logs, transparency logs, public trust roots, or advisories;
- per-tenant signing PKI, witness trust domains, or Merkle logs;
- ownership transfer, namespace CRUD, or same-key-per-namespace identities;
- per-user webapp tenancy while the webapp shares one registry service key.

Those require a separately scoped identity/read-policy change. In particular,
the public `namespace_id` query filter is discovery metadata, not a privacy
boundary.
