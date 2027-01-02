# SHACL Node Expression Compatibility and `sh:js` Decision

This document records the compatibility matrix, registration bounds, runtime
semantics, and `sh:js` decision for node expressions in authored Turtle policy
packages (`shapes_format: "shacl-turtle"`).

References:

- SHACL Advanced Features 1.0, Node Expressions:
  <https://www.w3.org/TR/shacl-af/#node-expressions>
- SHACL 1.2 Node Expressions (Working Draft, 16 November 2026):
  <https://www.w3.org/TR/2026/WD-shacl12-node-expr-20261116/>

The SHACL 1.2 library uses the `shnex:` namespace
(`http://www.w3.org/ns/shacl-node-expr#`). Signet supports a bounded subset of
both the legacy SHACL-AF node-expression forms and the SHACL 1.2 library.
Unsupported forms are refused at registration; nothing accepted by
registration is silently ignored during validation.

## Compatibility matrix

| Form | Namespace | Status | Notes |
|---|---|---|---|
| IRI / literal constant | RDF terms | Supported | Constants are returned as single-node lists. |
| Focus node | `sh:this` | Supported | Returns the current focus node. |
| Property-path values | `sh:path` (legacy) | Supported | sg-only leaf IRIs; sequence lists (2–64), `sh:inversePath`, `sh:alternativePath` (2–64), `sh:zeroOrMorePath`, `sh:oneOrMorePath`, `sh:zeroOrOnePath`; path nesting depth 8. |
| Property-path values | `shnex:pathValues` | Supported | Same bounded property-path grammar as legacy `sh:path`; optional `shnex:focusNode` expression must produce zero or one node. |
| Union | `sh:union` | Supported | Non-empty list of 1–64 supported expressions; evaluation depth 8. |
| Intersection | `sh:intersection` | Supported | Non-empty list of 1–64 supported expressions; evaluation depth 8. |
| Filter shape | `sh:filterShape` + `sh:nodes` | Supported | Legacy SHACL-AF form; filter must be an explicitly typed `sh:NodeShape` with no targets, rules, patterns, `sh:deactivated`, or root `sh:path`; nested filter depth 8. |
| SPARQL function call | declared `sh:SPARQLFunction` | Supported | 1–32 supported expression arguments; zero-argument calls refused. |
| Exists | `shnex:exists` | Supported | One expression; returns `(true)` when its output has at least one node, otherwise `(false)`. |
| Conditional | `shnex:if` + `shnex:then` / `shnex:else` | Supported | Exactly one `shnex:if`; optional branches (at least one required); lazy evaluation of only the selected branch; only the sole literal `true` selects `shnex:then`. |
| Distinct | `shnex:distinct` | Supported | One expression; removes duplicate RDF terms using exact term identity (lexical form, datatype, language). |
| Remove | `shnex:remove` + `shnex:nodes` | Supported | Exactly one of each; removes matching RDF terms from the input preserving input order where the input is ordered. |
| Count | `shnex:count` | Supported | One expression; returns one `xsd:integer` literal equal to the output node count (0 when empty). |
| Empty expression | `shnex:EmptyExpression` | Supported | Empty blank node (`[]`) returns the empty output sequence; a blank node with only `sh:message` is refused as not an empty expression. |
| List expression | RDF list (`rdf:first`/`rdf:rest`) | Supported | One or more constant IRI/literal members (max 64); returns members in order; non-constant members, cycles, extra predicates, and `sh:message` are refused. |
| Var expression | `shnex:var` | Supported | One non-empty `xsd:string` name; `"focusNode"` returns the focus node (fails closed when absent); other names return empty because no variable scope is exposed. |
| Concat | `shnex:concat` | Supported | RDF list of 0–64 node expressions concatenated left-to-right preserving order; output capped at 1024 nodes. |
| Ordering/slicing | `shnex:orderBy`, `shnex:limit`, `shnex:offset` | Supported | `limit`/`offset` require one nonnegative `xsd:integer` literal and one `shnex:nodes` expression; `orderBy` requires `shnex:orderBy` + `shnex:nodes` and optional `shnex:desc` (`xsd:boolean`, default false). Inputs capped at 1024 nodes; `orderBy` uses SPARQL term ordering (unbound sort keys smaller), preserving sequence order. Set-valued inputs are normalized deterministically by exact term identity before order-sensitive slicing/ordering. |
| Advanced sequence | `shnex:flatMap`, `shnex:findFirst`, `shnex:matchAll` | Supported | `flatMap` requires `shnex:flatMap` + optional `shnex:nodes` (default focus node), applies the expression with each input node as focus node, preserves duplicates, and caps input/result at 1024 nodes. `findFirst`/`matchAll` require an explicitly typed `sh:NodeShape` (same restrictions as filter shapes: no targets/rules/patterns/`sh:deactivated`), optional `shnex:nodes` (default focus node), and a 1024-node input cap; `matchAll` returns `(true)` for empty input. |
| Aggregates | `shnex:min`, `shnex:max`, `shnex:sum` | Supported | One expression; inputs capped at 1024 nodes; `min`/`max` use SPARQL term ordering, `sum` uses SPARQL numeric promotion and yields `0` (`xsd:integer`) for empty input; aggregate errors fail closed. |
| SHACL 1.2 filter shape | `shnex:filterShape` + `shnex:nodes` | Supported | Same bounded restrictions as legacy `sh:filterShape` + `sh:nodes` (explicitly typed `sh:NodeShape`, no targets/rules/patterns/`sh:deactivated`, depth 8); output preserves input order. |
| Instances of | `shnex:instancesOf` | Supported | One node expression producing class IRIs (non-IRI fails closed); returns distinct SHACL instances including `rdfs:subClassOf` subclasses, deterministically sorted, capped at 1024 class/result nodes. |
| Nodes matching | `shnex:nodesMatching` | Supported | One explicitly typed `sh:NodeShape` (same restrictions as filter shapes); scans distinct graph subjects/predicates/objects (cap 1024 nodes), charges each triple scan to the evaluation budget, and returns conforming nodes deterministically sorted by exact term identity. |
| Conforms to shape | `shnex:conformsToShape` (RDF list of 2 expressions) | Supported | Exactly two node-expression arguments: node expression and shape expression. Both arguments are evaluated and each must produce at most one value before empty-argument handling; an empty node or shape then returns empty. The shape must resolve to an IRI of an explicitly typed `sh:NodeShape` (same filter-shape restrictions) and returns `(true)`/`(false)`. Constant shape IRIs other than `sh:this` are validated at registration; `sh:this` and dynamic shape IRIs resolve fail-closed at runtime. |
| Custom named parameter functions | `sh:NamedParameterExpressionFunction` + `sh:bodyExpression` + `sh:parameter` / `sh:keyParameter` | Supported | User-defined named-parameter node-expression functions (IRI outside reserved SHACL/SHNEX/RDF/RDFS/SPARQL namespaces only, exactly one body expression, 1–64 unique localname-derivable parameter paths containing `#` or `/` and outside reserved namespaces, at least one key parameter with key parameters globally disjoint). The expression is a blank node keyed by parameter predicates (optionally `sh:message`), each parameter appears at most once; bodies may use supported node expressions including `shnex:arg`; function call cycles and call chains deeper than 16 are rejected at registration and fail closed at runtime. |
| Custom list parameter functions | `sh:ListParameterExpressionFunction` + `sh:bodyExpression` | Supported | User-defined list-parameter functions (IRI outside reserved namespaces): expression blank node has exactly one triple with the function IRI predicate and an RDF argument list (0–64 members, cells limited to `rdf:first`/`rdf:rest`), `rdf:nil`, or a single-expression shorthand; optional parameter docs must be `shnex:argN` (`N < 64`). Arguments evaluate in caller scope; >1 output fails closed, all arguments evaluated before empty short-circuit, failure precedence preserved, body must produce at most one node; call cycles/depth >16 fail closed. |
| Arg expression | `shnex:arg` | Supported | One parameter IRI or nonnegative safe `xsd:integer` literal. Named-function IRI arguments resolve to the passed argument node expression evaluated with the same focus and an empty scope; list-function integer arguments resolve to the pre-evaluated node at that index; unresolved keys and use outside a custom function return empty. |
| Expression constraint | `sh:nodeByExpression` | Supported | Constraint on node/property shapes: evaluates one or more node expressions with each value node as focus, requires each produced node to be an IRI of a well-formed, non-deactivated shape in the shapes graph, and reports a violation with `sh:NodeByExpressionConstraintComponent` when the value does not conform. The runtime result carries `value` and sets `sh:sourceConstraint` to the produced shape IRI (propagated through sidecar results, registry violations, validation-report RDF export, and policy simulation); expression-level `sh:message` is honored. Up to 64 expressions per shape and 1024 output nodes per evaluation; evaluation failures, non-IRI/missing/deactivated shapes, and malformed expressions fail closed. |
| SPARQL node-expression library | `sparql:` list-parameter functions | Supported (bounded) | Deterministic safe built-ins: `abs`, `bound`, `ceil`, `coalesce`, `concat`, `contains`, `datatype`, `day`, `divide`, `encode-for-uri`, `equals`, `floor`, `greater-than`, `greater-than-or-equal`, `hasLang`, `hours`, `if`, `iri`, `isBlank`, `isIRI`, `isLiteral`, `isNumeric`, `isURI`, `lang`, `langMatches`, `lcase`, `less-than`, `less-than-or-equal`, `logical-and`, `logical-not`, `logical-or`, `md5`, `minutes`, `month`, `multiply`, `not-equals`, `plus`, `round`, `sameTerm`, `sameValue`, `seconds`, `sha1`, `sha256`, `sha384`, `sha512`, `str`, `strafter`, `strbefore`, `strdt`, `strends`, `strlang`, `strlen`, `strstarts`, `substr`, `subtract`, `timezone`, `tz`, `ucase`, `unary-minus`, `unary-plus`, `uri`, `year`. Arguments use list-parameter syntax (`()` empty list, strict `rdf:first`/`rdf:rest` list, or single-expression shorthand); registration and runtime enforce arity. Argument errors take precedence over unbound values; `bound`/`coalesce`/`if`/`logical-and`/`logical-or` handle unbound arguments per SPARQL, `if` evaluates lazily, `coalesce` skips error/unbound arguments, all other functions fail closed on error/unbound/multi-valued arguments, and malformed/safety/budget errors are never swallowed. Scalar arguments/results are capped at 1,000,000 UTF-8 bytes, numeric operands/results at 4,096 lexical characters, and scalar work is charged to the evaluation budget per KiB. Date functions accept `xsd:dateTime`/`xsd:dateTimeStamp`; `sparql:timezone` yields no output when no timezone is present, `sparql:lang` returns `""` for non-literals per the table, and `sparql:sameValue` treats NaN as same value. Explicitly refused: `sparql:regex`/`sparql:replace` (RE2 owns regex), nondeterministic `sparql:now`/`rand`/`uuid`/`struuid`/`bnode`, and RDF 1.2 triple-term/base-direction functions (`triple`/`subject`/`predicate`/`object`/`isTriple`/`langdir`/`hasLangdir`/`strlangdir`, unsupported by the runtime RDF term model). |
| JavaScript | `sh:js`, `sh:jsFunctionName`, `sh:jsLibrary`, `sh:jsLibraryURL`, JS types | Permanently refused | Structured error `SHACL_JS_UNSUPPORTED`; see below. |

Any `shnex:` predicate used outside a supported `sh:expression`,
`sh:nodeByExpression`, `sh:bodyExpression`, or `sh:TripleRule` node
expression is refused at registration.

## Bounds and fail-closed behavior

Registration (`service/registry/application/services/shacl-turtle-policy.ts`)
enforces:

- one supported expression form per blank node, with exact arity and no mixed
  or extra expression predicates;
- optional expression-node `sh:message` is at most one string literal;
- total node-expression graph (including filter shapes and property paths) at
  most 1024 validation visits per document;
- expression nesting depth 16, with `sh:union` / `sh:intersection` /
  `sh:filterShape` / `shnex:filterShape` refused beyond evaluation depth 8;
- union/intersection lists 1–64 items, `sh:SPARQLFunction` argument lists
  1–32 items, custom list function argument lists 0–64 members (or a
  single-expression shorthand), list expressions 1–64 constant IRI/literal
  members, `shnex:concat` lists
  0–64 expressions, `shnex:var` non-empty `xsd:string` names,
  `shnex:limit`/`shnex:offset` nonnegative `xsd:integer` literals, and
  `shnex:desc` `xsd:boolean` literals;
- every leaf path IRI in `sh:path`/`shnex:pathValues` expressions remains under
  `urn:sg:property:` or `urn:sg:predicate:` (custom function parameter key
  IRIs follow the function rules above; list parameter docs use `shnex:argN`);
- no `sh:pattern` or `sh:deactivated` inside filter shapes (RE2 owns patterns
  only at the validated publication layer, and a deactivated filter would
  otherwise silently accept every candidate); all filter-shape operators use
  the same explicitly typed `sh:NodeShape` restrictions;
- `sh:nodeByExpression` values are validated as node expressions (including
  `shnex:` argument limits and graph budgets) and require the runtime; at
  runtime every produced shape must resolve to a well-formed, non-deactivated
  shape IRI and counts toward the shared expression budget;
- order-sensitive operators (`limit`, `offset`, `orderBy`, `flatMap`,
  `findFirst`, `matchAll`) cap input/result sequences at 1024 nodes and fail
  closed when exceeded;
- `shnex:nodesMatching` caps distinct graph nodes (subjects/predicates/objects)
  and output at 1024 nodes and uses the same explicit-`sh:NodeShape`
  filter-shape restrictions;
  `shnex:conformsToShape` requires exactly two RDF-list argument expressions,
  evaluates both and rejects any multi-valued result before the empty-argument
  short circuit, validates constant shape IRIs other than `sh:this` at
  registration, and resolves `sh:this`/dynamic shape IRIs fail-closed at
  runtime;
- custom node-expression function declarations and calls are validated as
  bounded above; `shnex:arg` requires one parameter IRI or nonnegative safe
  integer literal; custom function call cycles and chains deeper than 16 are
  rejected at registration; SPARQLFunction calls remain 1–32 list arguments
  while custom list function calls support 0–64 list members or a
  single-expression shorthand;
- built-in `sparql:` list-parameter node expressions validate their supported
  IRIs, fixed/range argument arity, and list-parameter argument syntax at
  registration (max 64 arguments); refused IRIs fail closed with an explicit
  reason; `sparql:` predicates outside supported node expressions and
  `sh:SPARQLFunction` declarations in the reserved `sparql:` namespace are
  rejected; runtime scalar arguments/results are capped at 1,000,000 UTF-8
  bytes and numeric literals/results at 4,096 lexical characters (with KiB
  budget charging) so nested string/arithmetic operations stay bounded.

The runtime sidecar (`service/shacl-runtime/expression_compat.py`) enforces
malformed/unsupported `shnex:` graphs fail closed with
`ReportableRuntimeError` (mapped to `422 VALIDATION_FAILURE` on the sidecar
contract), bounds `shnex:` recursion depth to 16, ignores no unknown
expression predicates, keeps `shnex:if` branch evaluation lazy, bounds
`shnex:concat` outputs, `shnex:instancesOf` class/result traversal, aggregate
inputs, and order-sensitive input/result sequences to 1024 nodes, sorts
`shnex:instancesOf` results deterministically, validates that
`shnex:findFirst`/`shnex:matchAll`/`shnex:nodesMatching`/`shnex:conformsToShape`
reference explicitly typed `sh:NodeShape`s (rejecting property shapes, root
`sh:path`, `sh:deactivated`, targets, rules, patterns, and literal shape
links in the filter-shape graph), enforces `sh:nodeByExpression` shape-IRI,
well-formedness, non-deactivation, and 1024-output-node checks, caps
per-evaluation expression work at 16384 steps and cumulative per-validation
work at 65536 steps across nested child evaluations, `nodesMatching` triple
scans, filter-shape graph traversal (validated once per distinct shape per
validation), shape candidate checks, `sh:nodeByExpression` evaluations, and
custom function argument/body evaluations, enforces custom function
call/declaration parity at runtime (single-triple list calls, one value per
named parameter, key-parameter dispatch, list body/argument arity, reserved
namespaces), evaluates the deterministic bounded built-in `sparql:`
list-parameter subset with SPARQL argument error/unbound semantics and runtime
arity checks, and evaluates without network or file access. The registry still sends
prepared shapes only (targeting rewritten to focus nodes and `sh:pattern`
stripped).

## `sh:js` decision

`sh:js` is a **permanent governance-policy non-feature**, not a deferred
backlog item. Arbitrary JavaScript is not a safe, deterministic evaluator for
a management-plane governance gate, and executing it in the API/core process
is explicitly forbidden (no in-process arbitrary JS execution).

Registration refuses every JavaScript-associated SHACL feature with the
structured error code `SHACL_JS_UNSUPPORTED` (HTTP 400 from policy-package
registration):

- `sh:js`, `sh:jsFunctionName`, `sh:jsLibrary`, `sh:jsLibraryURL`;
- SHACL JavaScript types such as `sh:JSRule`, `sh:JSConstraint`,
  `sh:JSFunction`, `sh:JSExecutable`, and `sh:JSValidator`;
- `sh:JSRule` is never accepted as a rule.

If an opt-in JavaScript capability is ever requested later, it requires a
separate decision and implementation satisfying all of:

1. a separate deployment profile (never in-process API/TS execution) where a
   disabled or unavailable runtime fails closed with a validation violation;
2. an isolated, resource-bounded JS engine in a worker subprocess with no
   filesystem, network, process, environment, clock, or random access, and
   hard timeout kills;
3. no remote JS library fetching (SSRF); pre-registered immutable CAS bundles
   with exact digests, bounded size, and static allowlist;
4. static lint/allowlist of JS features and adversarial escape, exhaustion,
   timeout, and nondeterminism tests;
5. explicit deployment capability opt-in, recorded JS engine id in reports,
   and API/MCP/webapp documentation of the bounded scope.

Until then, `sh:js` is refused here and never silently skipped.
