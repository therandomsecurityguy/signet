import { afterEach, describe, expect, it } from 'vitest';
import { createServer } from 'node:net';
import { serve, type ServerType } from '@hono/node-server';
import { Hono } from 'hono';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import { PYSHACL_RUNTIME_ENGINE_ID } from '../../../registry/application/services/pyshacl-runtime-engine.js';
import { parseTurtlePolicyShapes, TurtlePolicyError } from '../../../registry/application/services/shacl-turtle-policy.js';
import { turtleShapesRequireShaclRuntime } from '../../../registry/application/services/shacl-publication-validation.js';
import { readFileSync } from 'node:fs';

const servers: ServerType[] = [];

afterEach(async () => {
  for (const server of servers.splice(0)) {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  }
});

async function getFreePort(): Promise<number> {
  return await new Promise<number>((resolve, reject) => {
    const server = createServer();
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (!address || typeof address === 'string') {
        server.close();
        reject(new Error('Failed to reserve free port.'));
        return;
      }
      const port = address.port;
      server.close((err) => (err ? reject(err) : resolve(port)));
    });
    server.on('error', reject);
  });
}

type RecordedRequest = { body: Record<string, unknown>; authorization: string | undefined };

async function startFakeRuntime(options?: {
  status?: number;
  body?: unknown;
}): Promise<{ baseUrl: string; requests: RecordedRequest[] }> {
  const requests: RecordedRequest[] = [];
  const app = new Hono();
  app.get('/healthz', (c) => c.json({ ok: true }));
  app.post('/v1/validate', async (c) => {
    const body = (await c.req.json()) as Record<string, unknown>;
    requests.push({ body, authorization: c.req.header('authorization') });
    if (options?.status && options.status !== 200) {
      return c.json(
        (options.body as object) ?? { error: { code: 'VALIDATION_FAILURE', message: 'runtime boom' } },
        options.status as 200,
      );
    }
    return c.json(
      options?.body ?? {
        conforms: false,
        results: [
          {
            focusNode: 'urn:sg:skill-version:af-gated@v1',
            path: 'urn:sg:property:description',
            sourceConstraintComponent: 'urn:example:TagsComponent',
            severity: 'http://www.w3.org/ns/shacl#Violation',
            message: 'af runtime violation',
            value: 'x',
          },
        ],
      },
    );
  });
  const port = await getFreePort();
  const server = await new Promise<ServerType>((resolve) => {
    const started = serve({ fetch: app.fetch, hostname: '127.0.0.1', port }, () => resolve(started));
  });
  servers.push(server);
  return { baseUrl: `http://127.0.0.1:${port}`, requests };
}

async function buildTestApp(overrides: NodeJS.ProcessEnv = {}) {
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
    ...overrides,
  });
  const deps = buildAppDependencies(env);
  await deps.ready();
  const { token } = await deps.apiKeys.create({ owner_label: 'SHACL-AF Writer' });
  return { app: buildApp(deps), token };
}

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

const AF_POLICY_TURTLE = `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix ex: <urn:example:> .

ex:onto a <http://www.w3.org/2002/07/owl#Ontology> ;
    sh:declare [ sh:prefix "ex" ; sh:namespace "urn:example:"^^xsd:anyURI ] .

<urn:policy:af> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:rule [
        a sh:SPARQLRule ;
        sh:construct """
            CONSTRUCT { $this <urn:sg:property:review_flag> "needs-review" } WHERE {
                $this <urn:sg:property:description> ?value .
                FILTER(CONTAINS(STR(?value), "TODO"))
            }
        """ ;
        sh:prefixes ex:onto ;
    ] .
`;

const CORE_POLICY_TURTLE = `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:policy:core> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:property [ sh:path <urn:sg:property:description> ; sh:minCount 0 ] .
`;

const SPARQL_POLICY_TURTLE = `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:policy:sparql> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:sparql [
        sh:message "never matches" ;
        sh:select "SELECT $this WHERE { FILTER(false) }" ;
    ] .
`;

const EXPRESSION_POLICY_TURTLE = `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:policy:expression> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [ sh:path <urn:sg:property:description> ] ;
    sh:expression [
        sh:filterShape [
            a sh:NodeShape ;
            sh:property [ sh:path <urn:sg:property:description> ; sh:minCount 1 ]
        ] ;
        sh:nodes sh:this
    ] ;
    sh:property [ sh:path <urn:sg:property:description> ; sh:pattern "TODO" ] .
`;

const NODE_BY_EXPRESSION_POLICY_TURTLE = `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:policy:node-by-expression> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:property [
        sh:path <urn:sg:property:description> ;
        sh:nodeByExpression [ shnex:pathValues <urn:sg:property:required_shape> ] ;
        sh:message "node by expression violation"
    ] .
`;

async function registerPolicy(app: ReturnType<typeof buildApp>, token: string, version: string, turtle: string) {
  const create = await app.request('/v1/policy-packages', {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({ policy_version: version, author: 'pablo', shapes_format: 'shacl-turtle', shapes: turtle }),
  });
  expect(create.status).toBe(201);
}

async function draftAndValidate(
  app: ReturnType<typeof buildApp>,
  token: string,
  skillKey: string,
  policyVersion: string,
) {
  const draft = await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/drafts`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      author: 'pablo',
      description: 'contains TODO',
      artifact: { content: '# x', original_path: `skills/${skillKey}.md` },
      governance: { policy_version: policyVersion },
    }),
  });
  expect(draft.status).toBe(200);
  return await app.request(`/v1/skills/${encodeURIComponent(skillKey)}/versions/1/validate`, {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({ author: 'pablo' }),
  });
}

type ValidateBody = {
  result: { skill_version: { properties: { lifecycle_status: string; validation_failures?: string[] } } };
};

describe('SHACL-AF policy execution via the runtime sidecar', () => {
  it('routes AF policies to the runtime with prepared shapes and records its verdicts', async () => {
    const runtime = await startFakeRuntime();
    const { app, token } = await buildTestApp({
      SHACL_RUNTIME_URL: runtime.baseUrl,
      SHACL_RUNTIME_TOKEN: 'runtime-token',
    });
    await registerPolicy(app, token, 'af-policy/v1', AF_POLICY_TURTLE);

    const validate = await draftAndValidate(app, token, 'af-gated', 'af-policy/v1');
    expect(validate.status).toBe(200);
    const body = (await validate.json()) as ValidateBody;
    expect(body.result.skill_version.properties.lifecycle_status).toBe('rejected');
    expect(body.result.skill_version.properties.validation_failures).toContain('af runtime violation');

    // The runtime received PREPARED shapes (N-Quads: targeting rewritten,
    // patterns stripped) and the derived validation dataset, with the
    // bearer token.
    expect(runtime.requests).toHaveLength(1);
    const request = runtime.requests[0];
    expect(request?.authorization).toBe('Bearer runtime-token');
    const shapesSent = String(request?.body['shapes_turtle']);
    expect(shapesSent).toContain('http://www.w3.org/ns/shacl#targetNode');
    expect(shapesSent).toContain('http://www.w3.org/ns/shacl#rule');
    expect(shapesSent).not.toContain('http://www.w3.org/ns/shacl#pattern');
    expect(String(request?.body['data_nquads'])).toContain('urn:sg:entity-type:SKILL_VERSION');

    // The report records the runtime engine for the policy layer.
    const version = await app.request('/v1/skills/af-gated/versions/1');
    const versionBody = (await version.json()) as {
      governance_artifacts: Array<{ role: string; sha256?: string }>;
    };
    let engineId: string | undefined;
    for (const ref of versionBody.governance_artifacts.filter((a) => a.role === 'validation_report' && a.sha256)) {
      const payload = (await (await app.request(`/v1/artifacts/${ref.sha256}`)).json()) as {
        payload?: { validator?: string; layers?: Array<{ layer: string; engine?: string }> };
      };
      if (payload.payload?.validator !== 'shacl-v1') continue;
      engineId = payload.payload.layers?.find((layer) => layer.layer === 'policy')?.engine;
      break;
    }
    expect(engineId).toBe(PYSHACL_RUNTIME_ENGINE_ID);
  });

  it('routes sh:expression constraints to the runtime and records its verdict', async () => {
    const runtime = await startFakeRuntime({ body: { conforms: true, results: [] } });
    const { app, token } = await buildTestApp({
      SHACL_RUNTIME_URL: runtime.baseUrl,
      SHACL_RUNTIME_TOKEN: 'runtime-token',
    });
    await registerPolicy(app, token, 'expression-policy/v1', EXPRESSION_POLICY_TURTLE);

    const validate = await draftAndValidate(app, token, 'expression-gated', 'expression-policy/v1');
    expect(validate.status).toBe(200);
    const body = (await validate.json()) as ValidateBody;
    expect(body.result.skill_version.properties.lifecycle_status).toBe('validated');
    expect(runtime.requests).toHaveLength(1);
    const shapesSent = String(runtime.requests[0]?.body['shapes_turtle']);
    expect(shapesSent).toContain('http://www.w3.org/ns/shacl#expression');
    expect(shapesSent).toContain('http://www.w3.org/ns/shacl#filterShape');
    expect(shapesSent).toContain('http://www.w3.org/ns/shacl#nodes');
    expect(shapesSent).toContain('http://www.w3.org/ns/shacl#targetNode');
    expect(shapesSent).not.toContain('http://www.w3.org/ns/shacl#pattern');
  });

  it('routes sh:nodeByExpression policies to the runtime and exports sourceConstraint', async () => {
    const runtime = await startFakeRuntime({
      body: {
        conforms: false,
        results: [
          {
            focusNode: 'urn:sg:skill-version:nodeby-gated@v1',
            path: 'urn:sg:property:description',
            sourceConstraintComponent: 'http://www.w3.org/ns/shacl#NodeByExpressionConstraintComponent',
            sourceShape: 'urn:policy:node-by-expression',
            sourceConstraint: 'urn:shape:required-description',
            severity: 'http://www.w3.org/ns/shacl#Violation',
            message: 'nodeByExpression violation',
            value: 'x',
          },
        ],
      },
    });
    const { app, token } = await buildTestApp({
      SHACL_RUNTIME_URL: runtime.baseUrl,
      SHACL_RUNTIME_TOKEN: 'runtime-token',
    });
    await registerPolicy(app, token, 'node-by-expression-policy/v1', NODE_BY_EXPRESSION_POLICY_TURTLE);

    const validate = await draftAndValidate(app, token, 'nodeby-gated', 'node-by-expression-policy/v1');
    expect(validate.status).toBe(200);
    const body = (await validate.json()) as ValidateBody;
    expect(body.result.skill_version.properties.lifecycle_status).toBe('rejected');
    expect(body.result.skill_version.properties.validation_failures).toContain('nodeByExpression violation');
    expect(runtime.requests).toHaveLength(1);
    const shapesSent = String(runtime.requests[0]?.body['shapes_turtle']);
    expect(shapesSent).toContain('http://www.w3.org/ns/shacl#nodeByExpression');
    expect(shapesSent).not.toContain('http://www.w3.org/ns/shacl#pattern');

    const version = await app.request('/v1/skills/nodeby-gated/versions/1');
    const versionBody = (await version.json()) as {
      governance_artifacts: Array<{ role: string; sha256?: string }>;
    };
    let exported:
      | {
          sourceConstraintComponent?: string;
          sourceConstraint?: string;
        }
      | undefined;
    for (const ref of versionBody.governance_artifacts.filter((a) => a.role === 'validation_report' && a.sha256)) {
      const payload = (await (await app.request(`/v1/artifacts/${ref.sha256}`)).json()) as {
        payload?: {
          validator?: string;
          layers?: Array<{
            layer: string;
            violations?: Array<{ sourceConstraintComponent?: string; sourceConstraint?: string }>;
          }>;
        };
      };
      if (payload.payload?.validator !== 'shacl-v1') continue;
      exported = payload.payload.layers
        ?.find((layer) => layer.layer === 'policy')
        ?.violations?.find((violation) =>
          violation.sourceConstraintComponent === 'NodeByExpressionConstraintComponent',
        );
      break;
    }
    expect(exported).toMatchObject({
      sourceConstraintComponent: 'NodeByExpressionConstraintComponent',
      sourceConstraint: 'urn:shape:required-description',
    });
  });

  it('fails closed for sh:expression policies when the runtime is not configured', async () => {
    const { app, token } = await buildTestApp();
    await registerPolicy(app, token, 'expression-policy/v1', EXPRESSION_POLICY_TURTLE);

    const validate = await draftAndValidate(app, token, 'expression-unconfigured', 'expression-policy/v1');
    expect(validate.status).toBe(200);
    const body = (await validate.json()) as ValidateBody;
    expect(body.result.skill_version.properties.lifecycle_status).toBe('rejected');
    const failures = body.result.skill_version.properties.validation_failures ?? [];
    expect(failures.some((failure) => failure.includes('requires the SHACL-AF runtime'))).toBe(true);
  });

  it('fails closed when the runtime is not configured', async () => {
    const { app, token } = await buildTestApp();
    await registerPolicy(app, token, 'af-policy/v1', AF_POLICY_TURTLE);

    const validate = await draftAndValidate(app, token, 'af-unconfigured', 'af-policy/v1');
    expect(validate.status).toBe(200);
    const body = (await validate.json()) as ValidateBody;
    expect(body.result.skill_version.properties.lifecycle_status).toBe('rejected');
    const failures = body.result.skill_version.properties.validation_failures ?? [];
    expect(failures.some((failure) => failure.includes('requires the SHACL-AF runtime'))).toBe(true);
    expect(failures.some((failure) => failure.includes('not configured'))).toBe(true);
  });

  it('fails closed when the runtime errors', async () => {
    const runtime = await startFakeRuntime({ status: 500 });
    const { app, token } = await buildTestApp({ SHACL_RUNTIME_URL: runtime.baseUrl });
    await registerPolicy(app, token, 'af-policy/v1', AF_POLICY_TURTLE);

    const validate = await draftAndValidate(app, token, 'af-error', 'af-policy/v1');
    const body = (await validate.json()) as ValidateBody;
    expect(body.result.skill_version.properties.lifecycle_status).toBe('rejected');
    const failures = body.result.skill_version.properties.validation_failures ?? [];
    expect(failures.some((failure) => failure.includes('runtime boom'))).toBe(true);
  });

  it('never calls the runtime for core-only or SPARQL-constraint policies', async () => {
    const runtime = await startFakeRuntime();
    const { app, token } = await buildTestApp({ SHACL_RUNTIME_URL: runtime.baseUrl });
    await registerPolicy(app, token, 'core-policy/v1', CORE_POLICY_TURTLE);
    await registerPolicy(app, token, 'sparql-policy/v1', SPARQL_POLICY_TURTLE);

    await draftAndValidate(app, token, 'core-only', 'core-policy/v1');
    await draftAndValidate(app, token, 'sparql-only', 'sparql-policy/v1');
    expect(runtime.requests).toHaveLength(0);
  });

  it('pins the recorded engine id to the runtime sidecar requirements', () => {
    const version = PYSHACL_RUNTIME_ENGINE_ID.replace('pyshacl@', '').replace('+shacl-runtime', '');
    const requirements = readFileSync(
      new URL('../../../shacl-runtime/requirements.txt', import.meta.url),
      'utf8',
    );
    expect(requirements).toContain(`pyshacl==${version}`);
  });
});

describe('SHACL-AF registration conventions', () => {
  it('detects AF usage (including plain parameter usage) for runtime routing', () => {
    expect(turtleShapesRequireShaclRuntime(AF_POLICY_TURTLE)).toBe(true);
    expect(turtleShapesRequireShaclRuntime(EXPRESSION_POLICY_TURTLE)).toBe(true);
    expect(turtleShapesRequireShaclRuntime(CORE_POLICY_TURTLE)).toBe(false);
    expect(turtleShapesRequireShaclRuntime(SPARQL_POLICY_TURTLE)).toBe(false);
    const componentUsageOnly = `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix ex: <urn:example:> .
<urn:sg:shape:u> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:property [ sh:path <urn:sg:property:description> ; <urn:example:af#startsWith> "x" ] .
ex:StartsWithComponent a sh:ConstraintComponent ;
  sh:parameter [ sh:path <urn:example:af#startsWith> ] ;
  sh:propertyValidator ex:v .
ex:v a sh:SPARQLSelectValidator ;
  sh:select "SELECT $this ?value WHERE { $this $PATH ?value . FILTER(!STRSTARTS(STR(?value), STR($startsWith))) }" .
`;
    expect(turtleShapesRequireShaclRuntime(componentUsageOnly)).toBe(true);
    const nodeByExpressionOnly = `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:sg:shape:u> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:nodeByExpression sh:this .
`;
    expect(turtleShapesRequireShaclRuntime(nodeByExpressionOnly)).toBe(true);
    const customFunction = `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix ex: <urn:example:fn#> .
ex:L a sh:ListParameterExpressionFunction ;
  sh:parameter [ sh:path shnex:arg0 ] ;
  sh:bodyExpression [ shnex:arg 0 ] .
<urn:sg:shape:u> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ ex:L "x" ] .
`;
    expect(turtleShapesRequireShaclRuntime(customFunction)).toBe(true);
  });

  it('accepts rules, SPARQL functions, and custom constraint components', () => {
    expect(parseTurtlePolicyShapes(AF_POLICY_TURTLE)).toEqual({ shape_count: 1 });

    const tripleRule = `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:rule [ a sh:TripleRule ; sh:subject sh:this ; sh:predicate <urn:sg:property:x> ;
    sh:object [ sh:filterShape [ a sh:NodeShape ; sh:property [ sh:path <urn:sg:property:description> ; sh:minCount 1 ] ] ; sh:nodes sh:this ] ] ;
  sh:rule [ a sh:TripleRule ; sh:subject sh:this ; sh:predicate <urn:sg:property:y> ;
    sh:object [ sh:path [ sh:inversePath <urn:sg:property:x> ] ] ] .
`;
    expect(parseTurtlePolicyShapes(tripleRule)).toEqual({ shape_count: 1 });

    const component = `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix ex: <urn:example:> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:property [ sh:path <urn:sg:property:description> ; <urn:example:af#startsWith> "urn:example:" ] .
ex:StartsWithComponent a sh:ConstraintComponent ;
  sh:parameter [ sh:path <urn:example:af#startsWith> ] ;
  sh:propertyValidator ex:v .
ex:v a sh:SPARQLSelectValidator ;
  sh:select "SELECT $this ?value WHERE { $this $PATH ?value . FILTER(!STRSTARTS(STR(?value), STR($startsWith))) }" .
ex:double a sh:SPARQLFunction ;
  sh:parameter [ sh:path <urn:example:fn#arg> ] ;
  sh:select "SELECT (2 * $arg AS ?result) WHERE {}" .
`;
    expect(parseTurtlePolicyShapes(component)).toEqual({ shape_count: 1 });
  });

  it('accepts the bounded sh:expression node-expression subset', () => {
    const policy = `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix ex: <urn:example:> .
ex:isLong a sh:SPARQLFunction ;
  sh:parameter [ sh:path <urn:example:fn#arg> ] ;
  sh:returnType xsd:boolean ;
  sh:select "SELECT ?result WHERE { BIND(STRLEN(STR(?arg)) > 3 AS ?result) }" .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sh:path <urn:sg:property:approved> ; sh:message "must be approved" ] ;
  sh:expression [ sh:union ( [ sh:path <urn:sg:property:a> ] [ sh:path <urn:sg:property:b> ] ) ] ;
  sh:expression [ sh:intersection ( [ sh:path <urn:sg:property:c> ] sh:this ) ] ;
  sh:expression [ sh:filterShape [ a sh:NodeShape ; sh:property [ sh:path <urn:sg:property:description> ; sh:minCount 1 ] ] ; sh:nodes sh:this ] ;
  sh:expression [ sh:path [ sh:inversePath <urn:sg:property:parent> ] ] ;
  sh:expression [ sh:path [ sh:alternativePath ( <urn:sg:property:a> <urn:sg:property:b> ) ] ] ;
  sh:expression [ sh:path ( <urn:sg:property:a> <urn:sg:property:b> ) ] ;
  sh:expression [ sh:path [ sh:zeroOrMorePath [ sh:inversePath <urn:sg:property:parent> ] ] ] ;
  sh:expression [ sh:path [ sh:zeroOrOnePath <urn:sg:property:parent> ] ] ;
  sh:expression [ sh:path [ sh:oneOrMorePath <urn:sg:property:parent> ] ] ;
  sh:expression [ ex:isLong ( [ sh:path [ sh:inversePath <urn:sg:property:description> ] ] ) ] .
`;
    expect(parseTurtlePolicyShapes(policy)).toEqual({ shape_count: 1 });
  });

  it('accepts the bounded SHACL 1.2 shnex node-expression subset', () => {
    const policy = `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix ex: <urn:example:> .
@prefix exfn: <urn:example:fn#> .
ex:isTwo a sh:SPARQLFunction ;
  sh:parameter [ sh:path <urn:example:fn#arg> ] ;
  sh:returnType xsd:boolean ;
  sh:select "SELECT ?result WHERE { BIND($arg = 2 AS ?result) }" .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:exists [ shnex:pathValues <urn:sg:property:description> ] ] ;
  sh:expression [ shnex:if [ shnex:exists [ shnex:pathValues <urn:sg:property:description> ] ] ; shnex:then [ shnex:pathValues <urn:sg:property:approved> ] ; shnex:else "false"^^xsd:boolean ; sh:message "approval required" ] ;
  sh:expression [ shnex:distinct [ shnex:pathValues <urn:sg:property:tag> ] ] ;
  sh:expression [ shnex:remove [ shnex:pathValues <urn:sg:property:blocked> ] ; shnex:nodes [ shnex:pathValues <urn:sg:property:tag> ] ] ;
  sh:expression [ ex:isTwo ( [ shnex:count [ shnex:pathValues <urn:sg:property:tag> ] ] ) ] ;
  sh:expression [ shnex:pathValues [ sh:inversePath <urn:sg:property:parent> ] ; shnex:focusNode sh:this ] ;
  sh:expression [ shnex:pathValues ( <urn:sg:property:a> <urn:sg:property:b> ) ] ;
  sh:expression [ shnex:var "focusNode" ] ;
  sh:expression [ shnex:concat ( [ shnex:pathValues <urn:sg:property:tag> ] ( <urn:example:a> "b" ) ) ] ;
  sh:expression [ shnex:concat () ] ;
  sh:expression [ shnex:filterShape [ a sh:NodeShape ; sh:property [ sh:path <urn:sg:property:description> ; sh:minCount 1 ] ] ; shnex:nodes [ shnex:instancesOf <urn:example:Thing> ] ] ;
  sh:expression [ shnex:instancesOf <urn:example:Thing> ] ;
  sh:expression [ shnex:min [ shnex:pathValues <urn:sg:property:score> ] ] ;
  sh:expression [ shnex:max [ shnex:pathValues <urn:sg:property:score> ] ] ;
  sh:expression [ shnex:sum [ shnex:pathValues <urn:sg:property:score> ] ] ;
  sh:expression [] ;
  sh:expression [ shnex:limit 2 ; shnex:nodes [ shnex:pathValues <urn:sg:property:tag> ] ] ;
  sh:expression [ shnex:offset 1 ; shnex:nodes [ shnex:pathValues <urn:sg:property:tag> ] ] ;
  sh:expression [ shnex:orderBy [ shnex:pathValues <urn:sg:property:score> ] ; shnex:nodes [ shnex:pathValues <urn:sg:property:tag> ] ; shnex:desc true ] ;
  sh:expression [ shnex:flatMap [ shnex:pathValues <urn:sg:property:description> ] ] ;
  sh:expression [ shnex:flatMap [ shnex:pathValues <urn:sg:property:description> ] ; shnex:nodes [ shnex:pathValues <urn:sg:property:tag> ] ] ;
  sh:expression [ shnex:findFirst [ a sh:NodeShape ; sh:property [ sh:path <urn:sg:property:description> ; sh:minCount 1 ] ] ; shnex:nodes [ shnex:instancesOf <urn:example:Thing> ] ] ;
  sh:expression [ shnex:matchAll [ a sh:NodeShape ; sh:property [ sh:path <urn:sg:property:description> ; sh:minCount 1 ] ] ] ;
  sh:expression [ shnex:matchAll [ a sh:NodeShape ; sh:property [ sh:path <urn:sg:property:description> ; sh:minCount 1 ] ] ; shnex:nodes [ shnex:instancesOf <urn:example:Thing> ] ] ;
  sh:expression [ shnex:nodesMatching [ a sh:NodeShape ; sh:property [ sh:path <urn:sg:property:description> ; sh:minCount 1 ] ] ] ;
  sh:expression [ shnex:conformsToShape ( sh:this <urn:example:ApprovedShape> ) ] ;
  sh:expression [ shnex:conformsToShape ( sh:this sh:this ) ] ;
  sh:expression [ shnex:conformsToShape ( sh:this ( <urn:example:ApprovedShape> ) ) ] ;
  sh:expression [ shnex:conformsToShape ( sh:this <urn:example:FilterClassShape> ) ] ;
  sh:expression [ exfn:input [ shnex:pathValues <urn:sg:property:score> ] ] ;
  sh:expression [ exfn:firstArg ( "a" "b" ) ] ;
  sh:expression [ exfn:firstArg "solo" ] ;
  sh:expression [ exfn:firstArg () ] ;
  sh:expression [ shnex:arg exfn:input ] ;
  sh:expression [ shnex:arg 0 ] ;
  sh:nodeByExpression [ shnex:pathValues <urn:sg:property:required_shape> ] ;
  sh:property [ sh:path <urn:sg:property:description> ; sh:nodeByExpression [ shnex:instancesOf <urn:example:Thing> ] ] ;
  sh:rule [ a sh:TripleRule ; sh:subject sh:this ; sh:predicate <urn:sg:property:derived_count> ; sh:object [ shnex:count [ shnex:pathValues <urn:sg:property:tag> ] ] ] .
<urn:example:ApprovedShape> a sh:NodeShape ; sh:property [ sh:path <urn:sg:property:description> ; sh:minCount 1 ] .
<urn:example:FilterClassShape> a sh:NodeShape ; sh:class <urn:example:ClassTargetShape> .
<urn:example:ClassTargetShape> a sh:NodeShape ; sh:targetClass <urn:example:Thing> .
exfn:countArg a sh:NamedParameterExpressionFunction ;
  sh:parameter [ sh:path exfn:input ; sh:keyParameter true ] ;
  sh:bodyExpression [ shnex:count [ shnex:arg exfn:input ] ] .
exfn:firstArg a sh:ListParameterExpressionFunction ;
  sh:parameter [ sh:path shnex:arg0 ] ;
  sh:bodyExpression [ shnex:arg 0 ] .
`;
    expect(parseTurtlePolicyShapes(policy)).toEqual({ shape_count: 2 });
  });

  it('accepts bounded built-in sparql list-parameter node expressions', () => {
    const expressions: Array<[string, string]> = [
      ['abs', '-42'],
      ['bound', '[ shnex:var "unbound" ]'],
      ['ceil', '"3.2"^^xsd:decimal'],
      ['coalesce', '[ shnex:var "unbound" ] "ok"'],
      ['concat', '"hello" " " "world"'],
      ['contains', '"hello world" "lo wo"'],
      ['datatype', '"42"^^xsd:integer'],
      ['day', '"2023-12-25T10:30:00"^^xsd:dateTime'],
      ['divide', '84 2'],
      ['encode-for-uri', '"hello world"'],
      ['equals', '"hello" "hello"'],
      ['floor', '"3.8"^^xsd:decimal'],
      ['greater-than', '10 5'],
      ['greater-than-or-equal', '10 10'],
      ['hasLang', '"hello"@en'],
      ['hours', '"2023-12-25T10:30:00"^^xsd:dateTime'],
      ['if', 'true "big" "small"'],
      ['iri', '"http://example.com/ns#resource"'],
      ['isBlank', '"x"'],
      ['isIRI', '<urn:example:resource>'],
      ['isLiteral', '"x"'],
      ['isNumeric', '42'],
      ['isURI', '<urn:example:resource>'],
      ['lang', '"hello"@en'],
      ['langMatches', '"en-US" "en"'],
      ['lcase', '"HELLO"'],
      ['less-than', '5 10'],
      ['less-than-or-equal', '5 5'],
      ['logical-and', 'true false'],
      ['logical-not', 'true'],
      ['logical-or', 'true false'],
      ['md5', '"hello"'],
      ['minutes', '"2023-12-25T10:30:00"^^xsd:dateTime'],
      ['month', '"2023-12-25T10:30:00"^^xsd:dateTime'],
      ['multiply', '6 7'],
      ['not-equals', '"hello" "world"'],
      ['plus', '38 4'],
      ['round', '"3.7"^^xsd:decimal'],
      ['sameTerm', '"hello" "hello"'],
      ['sameValue', '42 "42"^^xsd:integer'],
      ['seconds', '"2023-12-25T10:30:05.5"^^xsd:dateTime'],
      ['sha1', '"hello"'],
      ['sha256', '"hello"'],
      ['sha384', '"hello"'],
      ['sha512', '"hello"'],
      ['str', '"42"^^xsd:integer'],
      ['strafter', '"hello world" " "'],
      ['strbefore', '"hello world" " "'],
      ['strdt', '"42" xsd:integer'],
      ['strends', '"hello world" "world"'],
      ['strlang', '"hello" "en"'],
      ['strlen', '"hello"'],
      ['strstarts', '"hello world" "hello"'],
      ['substr', '"hello world" 2 5'],
      ['subtract', '42 7'],
      ['timezone', '"2023-12-25T10:30:00+02:00"^^xsd:dateTime'],
      ['tz', '"2023-12-25T10:30:00+02:00"^^xsd:dateTime'],
      ['ucase', '"hello"'],
      ['unary-minus', '42'],
      ['unary-plus', '42'],
      ['uri', '"http://example.com/ns#resource"'],
      ['year', '"2023-12-25T10:30:00"^^xsd:dateTime'],
    ];
    const policy = `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix sparql: <http://www.w3.org/ns/sparql#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
${expressions
  .map(
    ([name, args]) =>
      `  sh:expression [ sparql:${name} ( ${args} )${name === 'abs' ? ' ; sh:message "abs expression"' : ''} ] ;`,
  )
  .join('\n')}
  sh:expression [ sparql:abs -42 ] .
`;
    expect(parseTurtlePolicyShapes(policy)).toEqual({ shape_count: 1 });
    expect(turtleShapesRequireShaclRuntime(policy)).toBe(true);
  });

  it('rejects refused, wrong-arity, unknown, mixed, or misplaced sparql node expressions', () => {
    const refused = [
      'regex',
      'replace',
      'now',
      'rand',
      'uuid',
      'struuid',
      'bnode',
      'hasLangdir',
      'langdir',
      'strlangdir',
      'isTriple',
      'subject',
      'predicate',
      'object',
      'triple',
    ];
    for (const name of refused) {
      const shape = `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix sparql: <http://www.w3.org/ns/sparql#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sparql:${name} () ] .
`;
      expect(() => parseTurtlePolicyShapes(shape), name).toThrow(/is not supported/);
    }
    const cases: Array<[string, RegExp]> = [
      ...[
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix sparql: <http://www.w3.org/ns/sparql#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sparql:doesNotExist ( 1 ) ] .
`,
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix sparql: <http://www.w3.org/ns/sparql#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sparql:constructor ( 1 ) ] .
`,
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix sparql: <http://www.w3.org/ns/sparql#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sparql:toString ( 1 ) ] .
`,
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix sparql: <http://www.w3.org/ns/sparql#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sparql:__proto__ ( 1 ) ] .
`,
      ].map((turtle): [string, RegExp] => [
        turtle,
        /not a supported built-in SPARQL node-expression function/,
      ]),
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix sparql: <http://www.w3.org/ns/sparql#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sparql:abs () ] .
`,
        /requires exactly 1 argument\(s\) \(got 0\)/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix sparql: <http://www.w3.org/ns/sparql#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sparql:concat ( "one" ) ] .
`,
        /requires at least 2 argument/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix sparql: <http://www.w3.org/ns/sparql#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sparql:substr ( "hello" ) ] .
`,
        /requires between 2 and 3 argument/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix sparql: <http://www.w3.org/ns/sparql#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sparql:if ( true "yes" ) ] .
`,
        /requires exactly 3 argument/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix sparql: <http://www.w3.org/ns/sparql#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sparql:abs ( 1 ) ; shnex:exists sh:this ] .
`,
        /cannot combine shnex:\* with other expression predicates/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix sparql: <http://www.w3.org/ns/sparql#> .
_:x sparql:abs "1" .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression sh:this .
`,
        /SPARQL node expression predicate sparql:abs must appear inside/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix sparql: <http://www.w3.org/ns/sparql#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sparql:abs ( 1 ) ] .
sparql:abs a sh:SPARQLFunction ; sh:select "SELECT 1 WHERE {}" .
`,
        /must not use the reserved sparql: node-expression namespace/,
      ],
    ];
    for (const [turtle, pattern] of cases) {
      expect(() => parseTurtlePolicyShapes(turtle), turtle.slice(0, 60)).toThrow(pattern);
    }
  });

  it('rejects malformed or unsupported shnex node expressions and misuse', () => {
    const cases: Array<[string, RegExp]> = [
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:exists [ shnex:pathValues <urn:sg:property:a> ] ; sh:path <urn:sg:property:b> ] .
`,
        /cannot combine shnex:\* with other expression predicates/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:if [ shnex:exists [ shnex:pathValues <urn:sg:property:a> ] ] ] .
`,
        /requires at least one of shnex:then or shnex:else/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:if sh:this ; shnex:then "true"^^<http://www.w3.org/2001/XMLSchema#boolean> ; shnex:then "false"^^<http://www.w3.org/2001/XMLSchema#boolean> ] .
`,
        /at most one shnex:then and at most one shnex:else/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:exists <urn:sg:property:a> ; shnex:exists <urn:sg:property:b> ] .
`,
        /exactly shnex:exists and no other expression predicates/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:remove [ shnex:pathValues <urn:sg:property:a> ] ] .
`,
        /exactly shnex:remove, shnex:nodes/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:distinct [ shnex:pathValues <urn:sg:property:a> ] ; shnex:count <urn:sg:property:b> ] .
`,
        /exactly shnex:distinct and no other expression predicates/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:pathValues <urn:example:foreign> ] .
`,
        /shnex:pathValues node-expression path IRIs must use/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:pathValues <urn:sg:property:a> ; shnex:focusNode [ shnex:if sh:this ] ] .
`,
        /requires at least one of shnex:then or shnex:else/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:limit [ shnex:pathValues <urn:sg:property:a> ] ] .
`,
        /shnex:limit node expression must declare exactly shnex:limit, shnex:nodes/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:limit "-1"^^xsd:integer ; shnex:nodes sh:this ] .
`,
        /shnex:limit node expression requires one nonnegative xsd:integer literal/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:orderBy sh:this ; shnex:nodes sh:this ; shnex:desc "yes"^^xsd:boolean ] .
`,
        /shnex:desc must be an xsd:boolean literal/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:orderBy sh:this ] .
`,
        /shnex:orderBy node expression must declare exactly shnex:orderBy, shnex:nodes/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:flatMap sh:this ; shnex:desc true ] .
`,
        /shnex:flatMap node expression must declare exactly shnex:flatMap/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:findFirst [ sh:property [ sh:path <urn:sg:property:a> ] ] ] .
`,
        /shnex:findFirst must be an explicitly typed sh:NodeShape/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sh:message "only a message" ] .
`,
        /node expression is empty/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:nodesMatching [ sh:property [ sh:path <urn:sg:property:description> ] ] ] .
`,
        /shnex:nodesMatching must be an explicitly typed sh:NodeShape/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:conformsToShape ( sh:this ) ] .
`,
        /shnex:conformsToShape argument list/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:conformsToShape ( sh:this "not-a-shape" ) ] .
`,
        /shnex:conformsToShape shape argument must produce an IRI/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:conformsToShape ( sh:this <urn:example:S> <urn:example:S> ) ] .
`,
        /shnex:conformsToShape argument list/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:conformsToShape ( sh:this <urn:example:UntypedShape> ) ] .
<urn:example:UntypedShape> sh:property [ sh:path <urn:sg:property:a> ] .
`,
        /shnex:conformsToShape must be an explicitly typed sh:NodeShape/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:conformsToShape ( sh:this <urn:example:TargetShape> ) ] .
<urn:example:TargetShape> a sh:NodeShape ; sh:targetClass <urn:example:Thing> .
`,
        /shnex:conformsToShape filter shape must not declare SHACL targets/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:nodesMatching [ a sh:NodeShape ; sh:deactivated true ] ] .
`,
        /shnex:nodesMatching filter shape must not declare sh:deactivated/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:nodesMatching [ a sh:NodeShape ; sh:property "not-a-shape" ] ] .
`,
        /filter shape graph must not contain literal shape nodes/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:nodesMatching [ a sh:NodeShape ; sh:property [ sh:path <urn:sg:property:a> ; sh:deactivated true ] ] ] .
`,
        /shnex:nodesMatching filter shape must not declare sh:deactivated/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  shnex:count <urn:sg:property:a> .
`,
        /must appear inside a supported sh:expression, sh:nodeByExpression, sh:bodyExpression, or sh:TripleRule/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:nodeByExpression [ sh:path <urn:example:foreign> ] .
`,
        /path IRIs must use urn:sg:property:/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:nodeByExpression [ sh:message "only a message" ] .
`,
        /node expression is empty/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
${Array.from({ length: 65 }, () => '  sh:nodeByExpression [ shnex:pathValues <urn:sg:property:description> ] ;').join('\n')}
  sh:property [ sh:path <urn:sg:property:description> ] .
`,
        /sh:nodeByExpression may declare at most 64 node expressions/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:if sh:this ; shnex:then "true"^^<http://www.w3.org/2001/XMLSchema#boolean> ; shnex:pathValues <urn:sg:property:a> ] .
`,
        /may declare only shnex:if, shnex:then, and shnex:else/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:var "focusNode"@en ] .
`,
        /shnex:var node expression requires one non-empty xsd:string variable name/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:concat "not-a-list" ] .
`,
        /shnex:concat list must be an RDF list/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ rdf:first [ shnex:exists [ shnex:pathValues <urn:sg:property:a> ] ] ; rdf:rest rdf:nil ] .
`,
        /list expression members must be constant IRIs or literals/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ rdf:first <urn:example:x> ; rdf:rest rdf:nil ; sh:message "x" ] .
`,
        /list expression must declare only rdf:first and rdf:rest/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:filterShape [ a sh:NodeShape ] ] .
`,
        /shnex:filterShape node expression must declare exactly shnex:filterShape, shnex:nodes/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:sum [ shnex:pathValues <urn:sg:property:a> ] ; shnex:sum [ shnex:pathValues <urn:sg:property:b> ] ] .
`,
        /exactly shnex:sum and no other expression predicates/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> .
<urn:example:BadFn> sh:bodyExpression sh:this .
`,
        /sh:bodyExpression is only supported on custom named\/list parameter expression function IRIs/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix ex: <urn:example:fn#> .
ex:F a sh:NamedParameterExpressionFunction ;
  sh:parameter [ sh:path ex:p ] ;
  sh:bodyExpression sh:this .
`,
        /must declare at least one key parameter/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix ex: <urn:example:fn#> .
ex:A a sh:NamedParameterExpressionFunction ;
  sh:parameter [ sh:path ex:key ; sh:keyParameter true ] ;
  sh:bodyExpression sh:this .
ex:B a sh:NamedParameterExpressionFunction ;
  sh:parameter [ sh:path ex:key ; sh:keyParameter true ] ;
  sh:bodyExpression sh:this .
`,
        /key parameter urn:example:fn#key is declared by more than one function/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix ex: <urn:example:fn#> .
ex:F a sh:NamedParameterExpressionFunction ;
  sh:parameter [ sh:path sh:message ; sh:keyParameter true ] ;
  sh:bodyExpression sh:this .
`,
        /must not use a reserved namespace/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix ex: <urn:example:fn#> .
ex:F a sh:NamedParameterExpressionFunction ;
  sh:parameter [ sh:path ex:key ; sh:keyParameter "yes" ] ;
  sh:bodyExpression sh:this .
`,
        /sh:keyParameter must be an xsd:boolean literal/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix ex: <urn:example:fn#> .
ex:F a sh:NamedParameterExpressionFunction, sh:ListParameterExpressionFunction ;
  sh:parameter [ sh:path ex:key ; sh:keyParameter true ] ;
  sh:bodyExpression sh:this .
`,
        /cannot be both named-parameter and list-parameter/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix ex: <urn:example:fn#> .
ex:F a sh:SPARQLFunction, sh:NamedParameterExpressionFunction ;
  sh:parameter [ sh:path ex:key ; sh:keyParameter true ] ;
  sh:select "SELECT ?result WHERE { BIND(true AS ?result) }" ;
  sh:bodyExpression sh:this .
`,
        /cannot also be a sh:SPARQLFunction/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix ex: <urn:example:fn#> .
ex:F a sh:ListParameterExpressionFunction ;
  sh:parameter [ sh:path <urn:example:/bad> ] ;
  sh:bodyExpression sh:this .
`,
        /parameter path must be shnex:argN/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix ex: <urn:example:fn#> .
ex:F a sh:NamedParameterExpressionFunction ;
  sh:parameter [ sh:path ex:key ; sh:keyParameter true ] ;
  sh:bodyExpression sh:this .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ ex:key "a" ; ex:extra "b" ] .
`,
        /uses undeclared parameter predicate/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix ex: <urn:example:fn#> .
ex:F a sh:NamedParameterExpressionFunction ;
  sh:parameter [ sh:path ex:key ; sh:keyParameter true ] ;
  sh:bodyExpression sh:this .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ ex:key "a" ; ex:key "b" ] .
`,
        /must provide exactly one value per parameter/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix ex: <urn:example:fn#> .
ex:A a sh:NamedParameterExpressionFunction ;
  sh:parameter [ sh:path ex:keyA ; sh:keyParameter true ] ;
  sh:bodyExpression sh:this .
ex:B a sh:NamedParameterExpressionFunction ;
  sh:parameter [ sh:path ex:keyB ; sh:keyParameter true ] ;
  sh:bodyExpression sh:this .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ ex:keyA "a" ; ex:keyB "b" ] .
`,
        /cannot combine key parameters from multiple functions/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:arg "not-a-key" ] .
`,
        /shnex:arg node expression requires one parameter IRI or nonnegative safe xsd:integer literal/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix ex: <urn:example:fn#> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
ex:L a sh:ListParameterExpressionFunction ;
  sh:parameter [ sh:path shnex:arg0 ] ;
  sh:bodyExpression [ shnex:arg 0 ] .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ ex:L [ rdf:first "a" ; rdf:rest rdf:nil ; ex:extra "x" ] ] .
`,
        /node may declare only rdf:first and rdf:rest/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix ex: <urn:example:fn#> .
ex:F a sh:NamedParameterExpressionFunction ;
  sh:parameter [ sh:path ex:key ; sh:keyParameter true ] ;
  sh:bodyExpression [ sh:path <urn:example:foreign> ] .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ ex:key "a" ] .
`,
        /path IRIs must use urn:sg:property:/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix ex: <urn:example:fn#> .
ex:L a sh:ListParameterExpressionFunction ;
  sh:parameter [ sh:path shnex:arg0 ] ;
  sh:bodyExpression [ shnex:arg 0 ] .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ ex:L "a" ; sh:message "not allowed on list call" ] .
`,
        /custom list parameter expression must be a blank node with exactly one function call triple/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
@prefix ex: <urn:example:fn#> .
ex:L a sh:ListParameterExpressionFunction ;
  sh:parameter [ sh:path shnex:arg0 ] ;
  sh:bodyExpression [ shnex:arg 0 ] .
_:l1 rdf:first "a" ; rdf:rest _:l2 .
_:l2 rdf:first "b" ; rdf:rest rdf:nil ; ex:extra "x" .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ ex:L _:l1 ] .
`,
        /RDF list cells must declare only rdf:first and rdf:rest/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ shnex:arg -1 ] .
`,
        /shnex:arg node expression requires one parameter IRI or nonnegative safe xsd:integer literal/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<http://www.w3.org/ns/shacl#path> a sh:ListParameterExpressionFunction ;
  sh:bodyExpression "custom" .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sh:path <urn:sg:property:a> ] .
`,
        /Custom node expression function .* must not use a reserved namespace/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix ex: <urn:example:fn#> .
ex:recursive a sh:NamedParameterExpressionFunction ;
  sh:parameter [ sh:path ex:recurse ; sh:keyParameter true ] ;
  sh:bodyExpression [ ex:recurse "x" ] .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ ex:recurse "x" ] .
`,
        /Custom node expression function call cycle detected/,
      ],
    ];
    for (const [turtle, pattern] of cases) {
      expect(() => parseTurtlePolicyShapes(turtle), turtle.slice(0, 40)).toThrow(pattern);
    }

    const customChain = Array.from({ length: 17 }, (_, index) => {
      const body = index === 16 ? 'sh:this' : `[ ex:chain${index + 1} "x" ]`;
      return `ex:chain${index} a sh:ListParameterExpressionFunction ; sh:bodyExpression ${body} .`;
    }).join('\n');
    expect(() =>
      parseTurtlePolicyShapes(`@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix ex: <urn:example:fn#> .
${customChain}
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ ex:chain0 "x" ] .
`),
    ).toThrow(/Custom node expression function call depth exceeds the 16-level limit/);

    const shnexChain = (depth: number, leaf: string): string => {
      let expression = leaf;
      for (let index = 0; index < depth; index += 1) {
        expression = `[ shnex:exists ${expression} ]`;
      }
      return expression;
    };
    const depthPolicy = (expression: string) => `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression ${expression} .
`;
    expect(parseTurtlePolicyShapes(depthPolicy(shnexChain(16, '[ shnex:pathValues <urn:sg:property:approved> ]'))))
      .toEqual({ shape_count: 1 });
    expect(() => parseTurtlePolicyShapes(depthPolicy(shnexChain(17, '[ shnex:pathValues <urn:sg:property:approved> ]'))))
      .toThrow(/node-expression nesting exceeds the 16-level limit/);

    let sharedDag = `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
_:n0 shnex:exists [ shnex:pathValues <urn:sg:property:approved> ] .
`;
    for (let level = 1; level <= 6; level += 1) {
      const items = Array.from({ length: 8 }, () => `_:n${level - 1}`).join(' ');
      sharedDag += `_:n${level} sh:union ( ${items} ) .
`;
    }
    sharedDag += `<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ; sh:expression _:n6 .
`;
    expect(() => parseTurtlePolicyShapes(sharedDag)).toThrow(/node-expression graph exceeds the 1024-node validation budget/);
  });

  it('returns structured SHACL_JS_UNSUPPORTED for sh:js policy registration', async () => {
    const { app, token } = await buildTestApp();
    const response = await app.request('/v1/policy-packages', {
      method: 'POST',
      headers: authHeaders(token),
      body: JSON.stringify({
        policy_version: 'js-policy/v1',
        author: 'pablo',
        shapes_format: 'shacl-turtle',
        shapes: `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:js [ <urn:p> "x" ] .
`,
      }),
    });
    expect(response.status).toBe(400);
    const body = (await response.json()) as { error: { code: string; message: string } };
    expect(body.error.code).toBe('SHACL_JS_UNSUPPORTED');
    expect(body.error.message).toContain('SHACL_JS_UNSUPPORTED');
  });

  it('rejects sh:js and unsupported node-expression forms at registration', () => {
    for (const jsTurtle of [
      `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:js [ <urn:p> "x" ] .
`,
      `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:property [ sh:path <urn:sg:property:description> ; sh:jsLibrary [ sh:jsLibraryURL "https://example.invalid/lib.js" ] ] .
`,
    ]) {
      let caught: unknown;
      try {
        parseTurtlePolicyShapes(jsTurtle);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(TurtlePolicyError);
      expect((caught as TurtlePolicyError).code).toBe('SHACL_JS_UNSUPPORTED');
      expect((caught as Error).message).toContain('SHACL_JS_UNSUPPORTED');
    }

    const cases: Array<[string, RegExp]> = [
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sh:filterShape [ a sh:NodeShape ; sh:property [ sh:path <urn:sg:property:description> ] ] ] .
`,
        /exactly one sh:filterShape, one sh:nodes/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sh:filterShape [ sh:property [ sh:path <urn:sg:property:description> ] ] ; sh:nodes sh:this ] .
`,
        /explicitly typed sh:NodeShape/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sh:filterShape [ a sh:NodeShape ; sh:property [ sh:path <urn:sg:property:description> ; sh:pattern "x" ] ] ; sh:nodes sh:this ] .
`,
        /must not use sh:pattern/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sh:filterShape [ a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ] ; sh:nodes sh:this ] .
`,
        /must not declare SHACL targets/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:rule [ a sh:TripleRule ; sh:subject sh:this ; sh:predicate <urn:sg:property:x> ;
    sh:object [ sh:filterShape [ a sh:NodeShape ; sh:property [ sh:path <urn:sg:property:description> ; sh:pattern "x" ] ] ; sh:nodes sh:this ] ] .
`,
        /must not use sh:pattern/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix ex: <urn:example:fn#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ ex:missing ( sh:this ) ] .
`,
        /declared sh:SPARQLFunction/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sh:union ( sh:this ) ; sh:intersection ( sh:this ) ] .
`,
        /cannot combine sh:union and sh:intersection/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sh:union () ] .
`,
        /at least one node expression/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sh:path "not-a-path" ] .
`,
        /paths must not be literals/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sh:path <urn:example:foreign> ] .
`,
        /path IRIs must use urn:sg:property:/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix ex: <urn:example:fn#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sh:path [ ex:weird <urn:sg:property:a> ] ] .
`,
        /unsupported predicate/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sh:path [ sh:inversePath <urn:sg:property:a> ; sh:zeroOrMorePath <urn:sg:property:b> ] ] .
`,
        /must declare one supported property path/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sh:path [ sh:alternativePath ( <urn:sg:property:a> ) ] ] .
`,
        /sh:alternativePath list must contain between 2 and 64 paths/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ sh:path ( <urn:sg:property:a> ) ] .
`,
        /sh:path sequence list must contain between 2 and 64 paths/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:property [ sh:path [ sh:inversePath <urn:sg:property:a> ] ] .
`,
        /Policy shapes sh:path must be a simple IRI/,
      ],
    ];
    for (const [turtle, pattern] of cases) {
      expect(() => parseTurtlePolicyShapes(turtle), turtle.slice(0, 40)).toThrow(pattern);
    }
    const nestedUnion = (depth: number, leaf: string): string => {
      let expression = leaf;
      for (let index = 0; index < depth; index += 1) {
        expression = `[ sh:union ( ${expression} ) ]`;
      }
      return expression;
    };
    const depthPolicy = (expression: string) => `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression ${expression} .
`;
    expect(parseTurtlePolicyShapes(depthPolicy(nestedUnion(9, '[ sh:path <urn:sg:property:approved> ]'))))
      .toEqual({ shape_count: 1 });
    expect(() => parseTurtlePolicyShapes(depthPolicy(nestedUnion(10, '[ sh:path <urn:sg:property:approved> ]'))))
      .toThrow(/depth-8 union\/intersection evaluation limit/);
    const optionalFunction = (argument: string) => `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix ex: <urn:example:fn#> .
ex:isAbsent a sh:SPARQLFunction ;
  sh:parameter [ sh:path <urn:example:fn#arg> ; sh:optional true ] ;
  sh:returnType xsd:boolean ;
  sh:select "SELECT ?result WHERE { BIND(!BOUND(?arg) AS ?result) }" .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ ex:isAbsent ( ${argument} ) ] .
`;
    expect(parseTurtlePolicyShapes(optionalFunction(nestedUnion(8, '[ sh:path <urn:sg:property:approved> ]'))))
      .toEqual({ shape_count: 1 });
    expect(() => parseTurtlePolicyShapes(optionalFunction(nestedUnion(9, '[ sh:path <urn:sg:property:approved> ]'))))
      .toThrow(/depth-8 union\/intersection evaluation limit/);
    const nestedInversePath = (depth: number): string => {
      let path = '<urn:sg:property:approved>';
      for (let index = 0; index < depth; index += 1) {
        path = `[ sh:inversePath ${path} ]`;
      }
      return `[ sh:path ${path} ]`;
    };
    expect(parseTurtlePolicyShapes(depthPolicy(nestedInversePath(8)))).toEqual({ shape_count: 1 });
    expect(() => parseTurtlePolicyShapes(depthPolicy(nestedInversePath(9)))).toThrow(
      /sh:path node-expression path nesting exceeds the depth-8 evaluation limit/,
    );
    expect(() =>
      parseTurtlePolicyShapes(`@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix ex: <urn:example:fn#> .
ex:F a sh:SPARQLFunction ; sh:select "SELECT ?result WHERE { BIND(false AS ?result) }" .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:expression [ ex:F () ] .
`),
    ).toThrow(/zero-argument calls are not supported/);
    let sharedDag = `@prefix sh: <http://www.w3.org/ns/shacl#> .
_:n0 sh:path <urn:sg:property:approved> .
`;
    for (let level = 1; level <= 6; level += 1) {
      const items = Array.from({ length: 8 }, () => `_:n${level - 1}`).join(' ');
      sharedDag += `_:n${level} sh:union ( ${items} ) .\n`;
    }
    sharedDag += `<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ; sh:expression _:n6 .\n`;
    expect(() => parseTurtlePolicyShapes(sharedDag)).toThrow(/node-expression graph exceeds the 1024-node validation budget/);
  });

  it('rejects JS rules, untyped rules/functions, and unsafe SPARQL in AF constructs', () => {
    const cases: Array<[string, RegExp]> = [
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:rule [ a sh:JSRule ] .`,
        /SHACL_JS_UNSUPPORTED/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:rule [ a sh:SPARQLRule ; sh:construct "CONSTRUCT { ?this <urn:x> ?o } WHERE { SERVICE <http://evil/> { ?s ?p ?o } }" ] .`,
        /SERVICE/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:rule [ a sh:SPARQLRule ; sh:construct "CONSTRUCT { ?this <urn:x> ?o } WHERE { FILTER(REGEX(STR(?o), \\"x\\")) }" ] .`,
        /REGEX\(\) in SPARQL/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix ex: <urn:example:fn#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:property [ sh:path <urn:sg:property:description> ; <urn:example:af#param> "x" ] .
ex:C a sh:ConstraintComponent ; sh:parameter [ sh:path <urn:example:af#param> ] ; sh:propertyValidator ex:v .
ex:v a ex:OtherValidator ; sh:select "SELECT $this WHERE { FILTER(false) }" .`,
        /must be a sh:SPARQLSelectValidator or sh:SPARQLAskValidator/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix ex: <urn:example:fn#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:property [ sh:path <urn:sg:property:description> ; <urn:example:af#startsWith> "x" ] .
ex:C a sh:ConstraintComponent ; sh:parameter [ sh:path <urn:example:af#startsWith> ] ; sh:propertyValidator ex:v .
ex:v a sh:SPARQLSelectValidator ; sh:select "SELECT $this WHERE { FILTER(false) }" .
ex:F a sh:SPARQLFunction ; sh:parameter [ sh:path <urn:example:bad> ] ; sh:select "SELECT 1 WHERE {}" .`,
        /localname-derivable/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix ex: <urn:example:fn#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> .
ex:F a sh:SPARQLFunction ; sh:parameter [ sh:path <urn:example:fn#arg> ] ;
  sh:select "SELECT ?result WHERE { SERVICE <http://evil/> { ?s ?p ?o } }" .`,
        /SERVICE/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix ex: <urn:example:fn#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> .
ex:F a sh:SPARQLFunction ; sh:parameter [ sh:path <urn:example:fn#arg> ] ;
  sh:select "SELECT ?result WHERE { BIND(REGEX(STR(?arg), \\"x\\") AS ?result) }" .`,
        /REGEX\(\) in SPARQL/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix ex: <urn:example:fn#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> .
ex:F a sh:SPARQLFunction ; sh:parameter [ sh:path <urn:example:fn#arg> ] ;
  sh:select "SELECT ?result WHERE { BIND(REPLACE(STR(?arg), \\"x\\", \\"y\\") AS ?result) }" .`,
        /REPLACE\(\) in SPARQL/,
      ],
      [
        `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix ex: <urn:example:fn#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> .
ex:F a sh:SPARQLFunction ;
  sh:select "SELECT ?result WHERE { BIND(true AS ?result) }" ;
  sh:ask "ASK {}" .`,
        /exactly one sh:select or sh:ask/,
      ],
    ];
    for (const [turtle, pattern] of cases) {
      expect(() => parseTurtlePolicyShapes(turtle), turtle.slice(0, 40)).toThrow(pattern);
    }
  });

  it('rejects generic SELECT validators (must be ASK) and query-less validators', () => {
    const genericSelect = `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix ex: <urn:example:fn#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:property [ sh:path <urn:sg:property:description> ; <urn:example:af#p> "x" ] .
ex:C a sh:ConstraintComponent ; sh:parameter [ sh:path <urn:example:af#p> ] ; sh:validator ex:v .
ex:v a sh:SPARQLSelectValidator ; sh:select "SELECT $this WHERE { FILTER(false) }" .
`;
    expect(() => parseTurtlePolicyShapes(genericSelect)).toThrow(/sh:SPARQLAskValidator/);

    const queryless = `@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix ex: <urn:example:fn#> .
<urn:s> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
  sh:property [ sh:path <urn:sg:property:description> ; <urn:example:af#p> "x" ] .
ex:C a sh:ConstraintComponent ; sh:parameter [ sh:path <urn:example:af#p> ] ; sh:propertyValidator ex:v .
ex:v a sh:SPARQLSelectValidator .
`;
    expect(() => parseTurtlePolicyShapes(queryless)).toThrow(/requires a sh:select, sh:construct, or sh:ask/);
  });
});
