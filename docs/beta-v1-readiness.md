## Beta V1 Readiness

This document defines the most credible **beta v1** for **Signet**.

### Recommended beta promise
Beta v1 should be scoped narrowly to the parts of the system that are already structurally real:
- authenticated AI agents can connect through `service/mcp`
- those agents can discover `agents` and `skills` from the registry
- those agents can load linked text artifacts from the registry CAS
- internal operators can manage registry metadata through `service/api`
- graph metadata and artifact bytes persist durably enough for internal use

### What beta v1 is not
Beta v1 should **not** imply the full human knowledge-management product yet.

Specifically defer:
- ontology/model/data authoring as a finished human product
- full VocBench / Semantic Turkey integration
- real Okta-backed ontology access across the companion knowledge-authoring runtime
- broad multi-user governance workflows in a web UI
- public or external-user readiness

### Current readiness view
- `service/mcp` + shared registry core:
  - closest to beta
  - strongest candidate for the first internal user promise
- `service/api`:
  - full lifecycle management plane for skills and agents (draft/validated/rejected/published/certified/deprecated/revoked/archived)
  - policy packages, ontology packages, semantic compile, human review, provenance, and governance-log surfaces implemented
- `service/webapp/knowledge-manager`:
  - now exists as a thin runnable launchpad
  - still not yet a full knowledge-management beta product surface
  - registry-admin auth/session work is progressing, but companion ontology access remains intentionally separate

### Canonical boundaries for beta
- `service/registry`
  - canonical internal domain/application layer
- `service/api`
  - canonical external management plane for humans, webapp flows, and CI/CD
- `service/mcp`
  - canonical AI-facing plane

Important boundary rules:
- `service/api` and `service/mcp` both call shared registry logic directly
- `service/mcp` does not call `service/api` over HTTP
- Jena/Fuseki remains behind adapters, not as the public contract
- the trust layer is now a full cryptographic publication pipeline: RFC 8785 (JCS) + RDFC-1.0 canonicalization, dual detached signatures, verification endpoints, and an internal governance Merkle log with inclusion proofs and replay

### Beta topology

```mermaid
flowchart LR
  Agents[AiAgentsAndHarnesses] --> McpPlane[service_mcp]
  Operators[InternalOperatorsAndCicd] --> ApiPlane[service_api]
  ApiPlane --> RegistryCore[service_registry]
  McpPlane --> RegistryCore
  RegistryCore --> GraphStore[GraphMetadata]
  RegistryCore --> ArtifactCas[ArtifactCAS]
  HumansLater[KnowledgeManagersLater] -. later .-> Webapp[service_webapp]
  Webapp -. later .-> KnowledgeTools[SemanticTurkeyVocBench]
```

### Primary gaps before calling beta real
Delivered since this list was written: explicit MCP not-found/error
semantics, registry read gates (deny revoked by default, optionally
unverified), durable repeatable bootstrap/ingest into the configured graph
backend, bootstrap manifests that register ontology/policy packages and bind
governance into seeded skills/agents, artifact retrieval hardening (strong
`ETag`, immutable caching, digest-verified `If-None-Match` 304s on
`/v1/artifacts/{sha256}`, and conditional local-verified artifact reuse in
`registry-operator pull`), and the
release/persistence/secrets/observability posture (digest-pinned signed
releases, IRSA, WORM reporting, alerting runbook). Readiness also reports
policy gate readability/coverage, recertification queue posture,
operator-current ontology declarations, and ontology impact attention rows.

Remaining hardening:
- continued registry-specific authorization hardening as surfaces grow
- continued artifact retrieval/reliability hardening as registry content grows

### Practical recommendation
Treat beta v1 as:
- **internal agent discovery/load beta**
- plus a supporting internal management plane

Treat human ontology/knowledge-management as:
- **parallel product track**
- not a release gate for the first beta unless explicitly expanded

### AWS path in one sentence
The shortest credible AWS beta is:
- deploy `service/api` and `service/mcp` as the two public planes
- keep `service/registry` as shared internal core
- replace local-state and local-secret assumptions with durable graph/artifact/operational persistence and centralized observability
