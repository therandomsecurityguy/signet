# `service/shacl-runtime` — SHACL-AF runtime sidecar

Executes authored SHACL shapes with **pyshacl's advanced features** —
SHACL-AF rules (`sh:TripleRule`, `sh:SPARQLRule`), SPARQL functions
(`sh:SPARQLFunction`), custom SPARQL-based constraint components
(`sh:ConstraintComponent` + `sh:parameter` + `sh:propertyValidator`), and
bounded node-expression constraints (`sh:expression`, `sh:nodeByExpression`,
and `sh:TripleRule` expressions with simple or nested property paths —
sequence, inverse, alternative, zero-or-more, one-or-more, zero-or-one —
`sh:union`/`sh:intersection`, `sh:filterShape`/`sh:nodes`, declared SPARQL
functions, and bounded SHACL 1.2 `shnex:` operators `exists`, lazy
`if`/`then`/`else`,
`var`, `arg`, `concat` with constant list expressions, `filterShape`/`nodes`,
`instancesOf`, `min`/`max`/`sum`, `EmptyExpression`, `limit`/`offset`,
`orderBy`/`desc`, `flatMap`, `findFirst`/`matchAll`, `nodesMatching`, `conformsToShape`,
`distinct`, `remove`/`nodes`, `count`, and `pathValues`/`focusNode`, plus
custom `sh:NamedParameterExpressionFunction` / `sh:ListParameterExpressionFunction`
bodies with `shnex:arg`, and the deterministic safe built-in `sparql:`
list-parameter node-expression subset) — the features no in-process JS engine
in the registry implements.

The registry's `service/registry` selects this runtime **per shapes
document** (any `sh:rule` / `sh:function` / custom component / `sh:expression`) and sends
**prepared shapes only**: targeting is already rewritten (`sh:targetNode`
injection) and `sh:pattern` is stripped and executed by the registry's
RE2 layer. The sidecar never evaluates patterns, and `advanced=True` is
always passed — without it pyshacl would silently skip rules and functions,
which would read as "conforms".

## Contract

`POST /v1/validate` with `{ data_nquads, shapes_turtle }` returns
`{ conforms, results: [{ focusNode, path?, sourceConstraintComponent,
sourceConstraint?, sourceShape?, severity, message?, value? }] }` with
**raw IRIs** (the registry adapter normalizes) and deterministic ordering.
Errors are structured:

- `400 SHAPES_PARSE_ERROR` / `400 DATA_PARSE_ERROR` / `400 VALIDATION_ERROR`
- `400 FEDERATED_QUERY_REJECTED` (any `SERVICE` clause in a SPARQL-bearing
  literal; see Hardening notes)
- `401 AUTH_UNAUTHORIZED` (only when `SHACL_RUNTIME_TOKEN` is set)
- `413 PAYLOAD_TOO_LARGE`
- `422 VALIDATION_FAILURE` (pyshacl reported a spec-level failure)
- `500 VALIDATION_ABORTED` (the worker died mid-validation: crash or a
  resource limit; the pool recycles — fail closed)
- `503 SHACL_RUNTIME_BUSY` (workers + queue at capacity; retry shortly)
- `504 VALIDATION_TIMEOUT` (the worker was hard-killed at the configured
  timeout; no runaway work lingers and capacity is released immediately)
- `507 RESOURCE_LIMIT` (validation exceeded the worker memory limit)

`GET /healthz` reports ok + engine id + worker stats
(`{"workers": {"size", "alive", "killed", "aborted"}}`).

## Configuration

| Env | Default | Notes |
|---|---|---|
| `HOST` / `PORT` | `0.0.0.0` / `3300` | |
| `SHACL_RUNTIME_TOKEN` | *(empty = open)* | Bearer required on `/v1/validate` when set; compared constant-time; the registry presents the same value. **Deployments must set it.** |
| `VALIDATE_TIMEOUT_SECONDS` | `30` | Per-request wall clock; on expiry the worker subprocess is hard-killed and recycled |
| `REQUEST_TIMEOUT_SECONDS` | `15` | Per-connection socket timeout (slow or stalled clients are dropped) |
| `MAX_BODY_BYTES` | `2000000` | |
| `MAX_CONCURRENCY` | `4` | Worker subprocesses (one validation in flight each) |
| `QUEUE_LIMIT` | `32` | Pending requests before `503 SHACL_RUNTIME_BUSY` |
| `MAX_MEMORY_MB` | `1024` | Worker address-space cap (`RLIMIT_AS`). Enforced on Linux; the macOS kernel rejects the limit (warning logged, execution continues — kill/CPU limits still apply) |
| `MAX_CPU_SECONDS` | `300` | Worker CPU backstop (`RLIMIT_CPU`); workers are retired at half the budget |
| `MAX_NOFILE` | `64` | Worker FD cap (`RLIMIT_NOFILE`) |

## Hardening notes

- **Federated queries are rejected everywhere.** pyshacl refuses `SERVICE`
  in `sh:sparql` constraints, but probe-testing showed a `sh:SPARQLRule`
  CONSTRUCT with `SERVICE` is EXECUTED — the sidecar performs the outbound
  request (SSRF). The runtime therefore scans every SPARQL-bearing literal
  (`sh:select`, `sh:construct`, `sh:ask`, `sh:update` — constraints,
  targets, rules, functions, validators) and rejects `SERVICE` before
  execution, on both raw and comment-stripped text (the stripper alone can
  be evaded by a `#` inside a string; over-rejection fails closed). The
  registry refuses `SERVICE` at policy registration as well.
- **No RDF-driven code execution**: pyshacl does not execute `sh:js` or any
  language-extension hooks; only SPARQL and the bounded expression helper
  run. The registry refuses `sh:js`/JavaScript SHACL predicates and types
  with structured `SHACL_JS_UNSUPPORTED`.
- **Node-expression compatibility.** pyshacl 0.40.2 parses
  `sh:filterShape`/`sh:nodes` node expressions but its evaluation branch is
  broken (it calls `Shape.validate` with the wrong arguments), and it predates
  the SHACL 1.2 Node Expressions library. The worker patches pyshacl's
  node-expression evaluation in `expression_compat.py` to thread the active
  SHACL executor and validate filter candidates with
  `Shape.validate(executor, data_graph, candidate)`, bounding nested filter
  shapes to 8 levels, and implements the bounded `shnex:` subset (`exists`,
  lazy `if`/`then`/`else`, `distinct`, `remove`/`nodes`, `count`,
  `pathValues`/`focusNode`, `var`, `concat` with constant list expressions,
  `filterShape`/`nodes`, `instancesOf`, `min`/`max`/`sum`,
  `EmptyExpression`, `limit`/`offset`, `orderBy`/`desc`, `flatMap`,
  `findFirst`/`matchAll`, `nodesMatching`, `conformsToShape`) and custom
  named/list parameter functions + `shnex:arg`, and the deterministic safe
  built-in `sparql:` list-parameter subset (arity-checked, SPARQL
  error/unbound precedence, lazy `sparql:if`, error-skipping
  `sparql:coalesce`, unbound-aware `bound`/`logical-and`/`logical-or`; safety
  errors never swallowed; `sparql:regex`/`sparql:replace`, nondeterministic
  `now`/`rand`/`uuid`/`struuid`/`bnode`, and RDF 1.2 term/direction functions
  refused; scalar args/results capped at 1,000,000 UTF-8 bytes, numeric
  literals/results at 4,096 characters, scalar work budget-charged per KiB)
  with depth 16, exact-term matching, 1024-node
  result/traversal/aggregate/sequence bounds, a
  16384-step per-evaluation budget, and a 65536-step cumulative per-validation
  budget across top-level expressions. `nodesMatching` triple scans,
  filter-shape graph traversal (validated once per distinct shape per
  validation), custom function call/argument/body evaluations (with
  recursion depth 16 and reserved-namespace/key-collision checks), nested
  child evaluations, and shape candidate checks all consume that budget.
  Malformed, mixed, or unsupported expressions fail closed with `ReportableRuntimeError`
  (`422 VALIDATION_FAILURE`). The registry additionally rejects targets,
  rules, patterns, `sh:deactivated`, and untyped shapes inside filter shapes
  at registration, validates the supported expression graph before any
  policy is stored, and executes `sh:nodeByExpression` with shape-IRI,
  well-formedness, non-deactivation, and 1024-output caps; see
  `docs/shacl-node-expression-compatibility.md` for the full matrix.
- **Resource isolation is process-level.** Every validation runs in a worker
  subprocess (forkserver-preloaded, `engine`/`worker` imported once) under
  rlimits: memory cap (best-effort per platform), CPU backstop, bounded FDs,
  and no core dumps (`RLIMIT_CORE=0`; `RLIMIT_FSIZE` is deliberately *not*
  zeroed — the worker's stderr may be a regular file under container log
  capture or test harnesses, and an FSIZE cap would kill the worker with
  `SIGXFSZ` on its first diagnostic write). Timeouts `SIGKILL` the worker,
  so no runaway work lingers or holds capacity; workers are recycled after a
  memory-limit event and retired at half their CPU budget. This is not a
  syscall sandbox: there is no seccomp/namespace isolation and filesystem
  read access is unchanged — process isolation is a layered defense, and the
  `SERVICE` rejection remains the primary outbound-request guard.
- **Deployment**: run cluster-internal only (no ingress), with
  `SHACL_RUNTIME_TOKEN` set from a secret; the compose profile publishes a
  host port for local development, where the default is open.

## Run

```bash
cd service/shacl-runtime
python3 -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements.txt -r requirements-dev.txt
python server.py
# or via compose (optional profile):
# cd infra && docker compose --profile shacl-af up shacl-runtime
```

`infra/.env.example` documents the environment; copy it to `infra/.env`
and never commit tokens.

## Test

```bash
cd service/shacl-runtime
python -m pytest tests -q
python -m pip_audit -r requirements.txt
```

Dependencies are hash-pinned (`pip-compile --generate-hashes`); regenerate
with the same tool when bumping `requirements*.in`.
