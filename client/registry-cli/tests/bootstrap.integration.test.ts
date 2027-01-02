import { afterEach, describe, expect, it, vi } from 'vitest';
import { mkdtemp, readFile, rm, writeFile, mkdir } from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { createServer } from 'node:net';
import { fileURLToPath } from 'node:url';
import type { ServerType } from '@hono/node-server';
import { serve } from '@hono/node-server';

import { runCli } from '../src/operator.js';
import { loadEnv as loadApiEnv } from '../../../service/api/src/infrastructure/config/env.js';
import { buildAppDependencies as buildApiDependencies } from '../../../service/api/src/app/dependencies.js';
import { buildApp as buildApiApp } from '../../../service/api/src/app/server.js';
import { loadEnv as loadMcpEnv } from '../../../service/mcp/src/infrastructure/config/env.js';
import { buildAppDependencies as buildMcpDependencies } from '../../../service/mcp/src/app/dependencies.js';
import { buildApp as buildMcpApp } from '../../../service/mcp/src/app/server.js';

const servers: ServerType[] = [];
const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..');

// This suite boots real API/MCP servers and seeds through the CLI; on CI
// runners individual tests take 5-9s and trip the 5s vitest default.
vi.setConfig({ testTimeout: 30_000 });

afterEach(async () => {
  for (const server of servers.splice(0)) {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  }
});

describe('registry-operator bootstrap test command', () => {
  it('seeds skills and agents through API and verifies discovery/load through MCP', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'registry-operator-bootstrap-'));
    const previousEnv = {
      API_ORIGIN: process.env.API_ORIGIN,
      MCP_ORIGIN: process.env.MCP_ORIGIN,
      WEBAPP_ORIGIN: process.env.WEBAPP_ORIGIN,
      REPO_ROOT: process.env.REPO_ROOT,
    };

    try {
      const graphStateFile = path.join(tmp, 'graph', 'registry-state.json');
      const objectsDir = path.join(tmp, 'objects');
      const apiEnv = loadApiEnv({
        NODE_ENV: 'test',
        LOG_LEVEL: 'silent',
        AUTH_MODE: 'api_key',
        DATABASE_URL: `file:${path.join(tmp, 'api.db')}`,
        REGISTRY_GRAPH_BACKEND: 'json_file',
        REGISTRY_GRAPH_STATE_FILE: graphStateFile,
        REGISTRY_OBJECTS_DIR: objectsDir,
        TIME_AWARE_GRAPH_BACKEND: 'memory',
        TIME_AWARE_OBJECTS_DIR: path.join(tmp, 'time-aware-objects'),
      });
      const apiDeps = buildApiDependencies(apiEnv);
      await apiDeps.ready();
      const api = buildApiApp(apiDeps);
      const apiServer = await startServer(api.fetch as unknown as FetchHandler);

      const mcpEnv = loadMcpEnv({
        NODE_ENV: 'test',
        LOG_LEVEL: 'silent',
        AUTH_MODE: 'api_key',
        DATABASE_URL: `file:${path.join(tmp, 'mcp.db')}`,
        REGISTRY_GRAPH_BACKEND: 'json_file',
        REGISTRY_GRAPH_STATE_FILE: graphStateFile,
        REGISTRY_OBJECTS_DIR: objectsDir,
      });
      const mcpDeps = buildMcpDependencies(mcpEnv);
      await mcpDeps.ready();
      const mcp = buildMcpApp(mcpDeps);
      const mcpServer = await startServer(mcp.fetch as unknown as FetchHandler);

      const { token: apiToken, principal } = await apiDeps.apiKeys.create({ owner_label: 'Bootstrap API' });
      const actor = `api_key:${principal.id}`;
      const validateAgent = vi.spyOn(apiDeps.registryCore, 'validateAgentVersion');
      const { token: mcpToken } = await mcpDeps.apiKeys.create({ owner_label: 'Bootstrap MCP' });

      const manifestPath = path.join(tmp, 'bootstrap.manifest.json');
      await mkdir(path.join(tmp, 'skills'), { recursive: true });
      await mkdir(path.join(tmp, 'agents'), { recursive: true });
      await mkdir(path.join(tmp, 'ontologies'), { recursive: true });
      await mkdir(path.join(tmp, 'policies'), { recursive: true });
      await writeFile(path.join(tmp, 'skills', 'bootstrap-example.md'), '# Bootstrap Skill\n');
      await writeFile(path.join(tmp, 'agents', 'bootstrap-agent.md'), '# Bootstrap Agent\n');
      await writeFile(
        path.join(tmp, 'ontologies', 'skill-area.json'),
        JSON.stringify({
          kind: 'skill_area',
          concepts: [
            { id: 'bootstrap-verification', label: 'Bootstrap Verification' },
            { id: 'bootstrap-extra', label: 'Bootstrap Extra' },
          ],
          disjoint: [],
        }),
      );
      const owlTurtle = (label: string) =>
        [
          '@prefix owl: <http://www.w3.org/2002/07/owl#> .',
          '@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .',
          '@prefix ex: <urn:sg:concept:> .',
          `<urn:sg:ontology:bootstrap-owl> a owl:Ontology ; rdfs:label "${label}" .`,
          'ex:bootstrap-verification a owl:Class ; rdfs:label "Bootstrap Verification" .',
        ].join('\n');
      await writeFile(path.join(tmp, 'ontologies', 'skill-area-owl-v1.ttl'), owlTurtle('Bootstrap OWL v1'));
      await writeFile(path.join(tmp, 'ontologies', 'skill-area-owl-v2.ttl'), owlTurtle('Bootstrap OWL v2'));
      await writeFile(
        path.join(tmp, 'policies', 'bootstrap.ttl'),
        [
          '@prefix sh: <http://www.w3.org/ns/shacl#> .',
          '<urn:policy:bootstrap-placeholder> a sh:NodeShape ;',
          '  sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;',
          '  sh:property [',
          '    sh:path <urn:sg:property:bootstrap_placeholder> ;',
          '    sh:minCount 0 ;',
          '    sh:message "placeholder" ;',
          '  ] .',
        ].join('\n'),
      );
      await writeFile(
        path.join(tmp, 'policies', 'bootstrap-legacy.json'),
        JSON.stringify({
          shapes: [{ id: 'policy/bootstrap-legacy', target: { entity_type: 'SKILL_VERSION' } }],
          require_human_review: true,
        }),
      );
      await writeFile(
        manifestPath,
        JSON.stringify(
          {
            pack: {
              pack_id: 'bootstrap-pack-test',
              version: '0.1.0',
              tags: ['integration'],
            },
            defaults: {
              skill: {
                author: 'integration',
                artifact_media_type: 'text/markdown',
              },
              agent: {
                artifact_media_type: 'text/markdown',
              },
            },
            profiles: {
              full: {
                skill_item_ids: ['skill_base', 'skill_extra'],
                agent_item_ids: ['agent_cursor', 'agent_claude'],
              },
            },
            ontology_packages: [
              {
                ontology_version: 'ontology/bootstrap-owl/v2',
                ontology_path: 'ontologies/skill-area-owl-v2.ttl',
                ontology_format: 'owl-turtle',
                ontology_kind: 'skill_area',
                supersedes_ontology_version: 'ontology/bootstrap-owl/v1',
                description: 'Bootstrap OWL ontology v2',
              },
              {
                ontology_version: 'ontology/bootstrap-owl/v1',
                ontology_path: 'ontologies/skill-area-owl-v1.ttl',
                ontology_format: 'owl-turtle',
                ontology_kind: 'skill_area',
                description: 'Bootstrap OWL ontology v1',
              },
              {
                ontology_version: 'ontology/bootstrap-skill-area/v1',
                ontology_path: 'ontologies/skill-area.json',
                description: 'Bootstrap skill-area ontology',
              },
            ],
            policy_packages: [
              {
                policy_version: 'policy/bootstrap/v1',
                shapes_path: 'policies/bootstrap.ttl',
                shapes_format: 'shacl-turtle',
                description: 'Bootstrap policy package',
                require_validation: true,
                required_ontology_version: 'ontology/bootstrap-skill-area/v1',
              },
              {
                policy_version: 'policy/bootstrap-legacy/v1',
                shapes_path: 'policies/bootstrap-legacy.json',
                description: 'Bootstrap legacy policy package',
              },
            ],
            skills: [
              {
                item_id: 'skill_base',
                skill_key: 'skill:bootstrap-integration',
                artifact_path: 'skills/bootstrap-example.md',
                tags: ['integration', 'bootstrap'],
                capability_claims: ['bootstrap-verification'],
                connectors: ['kafka:orders-*', 'Snowflake'],
                governance: {
                  policy_version: 'policy/bootstrap/v1',
                  ontology_version: 'ontology/bootstrap-skill-area/v1',
                  approver: actor,
                  certification_environment: 'integration',
                },
                certify: true,
              },
              {
                item_id: 'skill_extra',
                skill_key: 'skill:bootstrap-extra',
                artifact_path: 'skills/bootstrap-example.md',
                depends_on: ['skill_base'],
              },
            ],
            agents: [
              {
                item_id: 'agent_cursor',
                agent_key: 'cursor:bootstrap-integration',
                harness_name: 'cursor',
                artifact_path: 'agents/bootstrap-agent.md',
                tags: ['integration'],
                governance: {
                  publisher: actor,
                  policy_version: 'policy/bootstrap/v1',
                },
                skill_refs: [{ skill_item_id: 'skill_base' }],
              },
              {
                item_id: 'agent_claude',
                agent_key: 'claudecode:bootstrap-extra',
                harness_name: 'claudecode',
                artifact_path: 'agents/bootstrap-agent.md',
                depends_on: ['agent_cursor', 'skill_extra'],
                skill_refs: [{ skill_item_id: 'skill_base' }, { skill_item_id: 'skill_extra' }],
              },
            ],
          },
          null,
          2,
        ),
      );

      process.env.API_ORIGIN = apiServer.baseUrl;
      process.env.MCP_ORIGIN = mcpServer.baseUrl;
      process.env.REPO_ROOT = repoRoot;

      await runCli([
        'bootstrap',
        'test',
        '--manifest',
        manifestPath,
        '--profile',
        'full',
        '--api-token',
        apiToken,
        '--mcp-token',
        mcpToken,
      ]);

      for (const flags of [[], ['--strict']]) {
        await expect(
          runCli(['verify', 'publication', '--skill', 'skill:bootstrap-integration', '--version', '1', ...flags]),
        ).rejects.toThrow('Publication did not verify.');
      }

      const skillVersionRes = await api.request('/v1/skills/skill%3Abootstrap-integration/versions/1');
      const skillVersionBody = (await skillVersionRes.json()) as {
        artifacts: Array<{ sha256?: string }>;
        skill_version: { properties: Record<string, unknown> };
      };
      const artifactSha = skillVersionBody.artifacts[0]?.sha256;
      expect(artifactSha).toBeTruthy();
      await runCli(['verify', 'artifact', '--sha256', artifactSha as string]);
      await runCli(['verify', 'artifact', '--artifact-urn', `urn:sg:artifact:sha256:${artifactSha as string}`]);

      const agentRes = await api.request('/v1/agents/cursor%3Abootstrap-integration');
      expect(agentRes.status).toBe(200);
      const agentTwoRes = await api.request('/v1/agents/claudecode%3Abootstrap-extra');
      expect(agentTwoRes.status).toBe(200);
      const skillActiveRes = await api.request('/v1/skills/skill%3Abootstrap-integration/active');
      expect(skillActiveRes.status).toBe(200);
      const skillTwoActiveRes = await api.request('/v1/skills/skill%3Abootstrap-extra/active');
      expect(skillTwoActiveRes.status).toBe(200);

      // Discovery metadata from the manifest lands through the seed:
      // capability claims and connector requirements on the frozen version,
      // curated tags on the logical entities (filters + list summaries).
      expect(skillVersionBody.skill_version.properties['capability_claims']).toEqual(['bootstrap-verification']);
      expect(skillVersionBody.skill_version.properties['connector_requirements']).toEqual([
        'kafka:orders-*',
        'snowflake',
      ]);
      expect(skillVersionBody.skill_version.properties).toMatchObject({
        lifecycle_status: 'certified',
        policy_version: 'policy/bootstrap/v1',
        ontology_version: 'ontology/bootstrap-skill-area/v1',
        certification_policy_version: 'policy/bootstrap/v1',
        certification_ontology_version: 'ontology/bootstrap-skill-area/v1',
        approved_by: actor,
        certification_environment: 'integration',
      });

      const ontologyPackagesRes = await api.request('/v1/ontology-packages');
      expect(ontologyPackagesRes.status).toBe(200);
      const ontologyPackages = (await ontologyPackagesRes.json()) as {
        ontology_packages: Array<{
          ontology_version: string;
          ontology_kind: string;
          ontology_format?: string;
          supersedes_ontology_version?: string;
        }>;
      };
      expect(ontologyPackages.ontology_packages).toContainEqual(
        expect.objectContaining({
          ontology_version: 'ontology/bootstrap-skill-area/v1',
          ontology_kind: 'skill_area',
        }),
      );
      expect(ontologyPackages.ontology_packages).toContainEqual(
        expect.objectContaining({
          ontology_version: 'ontology/bootstrap-owl/v1',
          ontology_kind: 'skill_area',
          ontology_format: 'owl-turtle',
        }),
      );
      expect(ontologyPackages.ontology_packages).toContainEqual(
        expect.objectContaining({
          ontology_version: 'ontology/bootstrap-owl/v2',
          ontology_kind: 'skill_area',
          ontology_format: 'owl-turtle',
          supersedes_ontology_version: 'ontology/bootstrap-owl/v1',
        }),
      );
      const policyPackagesRes = await api.request('/v1/policy-packages');
      expect(policyPackagesRes.status).toBe(200);
      const policyPackages = (await policyPackagesRes.json()) as {
        policy_packages: Array<{
          policy_version: string;
          shapes_format: string;
          gates: Record<string, unknown> | null;
        }>;
      };
      expect(policyPackages.policy_packages).toContainEqual(
        expect.objectContaining({
          policy_version: 'policy/bootstrap/v1',
          shapes_format: 'shacl-turtle',
          gates: expect.objectContaining({
            require_validation: true,
            required_ontology_version: 'ontology/bootstrap-skill-area/v1',
          }),
        }),
      );
      expect(policyPackages.policy_packages).toContainEqual(
        expect.objectContaining({
          policy_version: 'policy/bootstrap-legacy/v1',
          shapes_format: 'legacy-json-v1',
          gates: expect.objectContaining({
            require_human_review: true,
          }),
        }),
      );

      // Bootstrap report records seeded package identities in resolved order
      // (lineage-sorted: v1 before superseding v2 even though the manifest
      // listed v2 first, then the independent legacy JSON package).
      const resume = JSON.parse(
        await readFile(path.join(repoRoot, 'data', 'registry-operator', 'bootstrap-pack-test', 'resume.json'), 'utf8'),
      ) as { latest_report_file: string };
      const report = JSON.parse(await readFile(resume.latest_report_file, 'utf8')) as {
        seeded_ontology_packages: string[];
        seeded_policy_packages: string[];
      };
      expect(report.seeded_ontology_packages).toEqual([
        'ontology/bootstrap-owl/v1',
        'ontology/bootstrap-owl/v2',
        'ontology/bootstrap-skill-area/v1',
      ]);
      expect(report.seeded_policy_packages).toEqual([
        'policy/bootstrap/v1',
        'policy/bootstrap-legacy/v1',
      ]);

      const skillDetailRes = await api.request('/v1/skills/skill%3Abootstrap-integration');
      const skillDetail = (await skillDetailRes.json()) as { skill: { properties: Record<string, unknown> } };
      expect(skillDetail.skill.properties['tags']).toEqual(['bootstrap', 'integration']);

      const agentBody = (await agentRes.json()) as {
        agent: { properties: Record<string, unknown> };
        active_version: { agent_version: { properties: Record<string, unknown> } };
      };
      expect(validateAgent).toHaveBeenCalledTimes(1);
      expect(validateAgent).toHaveBeenCalledWith(expect.objectContaining({ agent_key: 'cursor:bootstrap-integration' }));
      expect(agentBody).toMatchObject({
        agent: { properties: { tags: ['integration'], harness_name: 'cursor' } },
        harnesses: [{ harness_name: 'cursor' }],
        active_version: {
          harnesses: [{ harness_name: 'cursor' }],
          skills: [{ skill_key: 'skill:bootstrap-integration' }],
        },
      });
      expect(agentBody.active_version.agent_version.properties).toMatchObject({
        lifecycle_status: 'published',
        harness_name: 'cursor',
        publisher: actor,
        policy_version: 'policy/bootstrap/v1',
      });

      const taggedListRes = await api.request('/v1/skills?tag=bootstrap');
      const taggedList = (await taggedListRes.json()) as { skills: Array<{ skill_key: string; tags?: string[] }> };
      expect(taggedList.skills.map((entry) => entry.skill_key)).toContain('skill:bootstrap-integration');
      const taggedAgentRes = await api.request('/v1/agents?tag=integration');
      const taggedAgents = (await taggedAgentRes.json()) as { agents: Array<{ agent_key: string }> };
      expect(taggedAgents.agents.map((entry) => entry.agent_key)).toContain('cursor:bootstrap-integration');

      // Single-skill seeding threads governance through validate/publish/
      // certify (not only the manifest bootstrap path).
      const singleSpecPath = path.join(tmp, 'single-skill.json');
      await writeFile(
        singleSpecPath,
        JSON.stringify({
          skill_key: 'skill:single-seed',
          author: 'integration',
          artifact_path: 'skills/bootstrap-example.md',
          capability_claims: ['bootstrap-extra'],
          governance: {
            policy_version: 'policy/bootstrap/v1',
            ontology_version: 'ontology/bootstrap-skill-area/v1',
            approver: actor,
            certification_environment: 'single',
          },
          certify: true,
        }),
      );
      await runCli(['seed', 'skill', '--spec', singleSpecPath, '--api-token', apiToken]);
      const singleRes = await api.request('/v1/skills/skill%3Asingle-seed/versions/1');
      expect(singleRes.status).toBe(200);
      const singleBody = (await singleRes.json()) as {
        skill_version: { properties: Record<string, unknown> };
      };
      expect(singleBody.skill_version.properties).toMatchObject({
        lifecycle_status: 'certified',
        policy_version: 'policy/bootstrap/v1',
        ontology_version: 'ontology/bootstrap-skill-area/v1',
        certification_policy_version: 'policy/bootstrap/v1',
        certification_ontology_version: 'ontology/bootstrap-skill-area/v1',
        approved_by: actor,
        certification_environment: 'single',
      });
    } finally {
      restoreEnvVar('API_ORIGIN', previousEnv.API_ORIGIN);
      restoreEnvVar('MCP_ORIGIN', previousEnv.MCP_ORIGIN);
      restoreEnvVar('WEBAPP_ORIGIN', previousEnv.WEBAPP_ORIGIN);
      restoreEnvVar('REPO_ROOT', previousEnv.REPO_ROOT);
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('seeds real detached signatures when signing is enabled and verifies strictly', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'registry-operator-signing-'));
    const previousEnv = {
      API_ORIGIN: process.env.API_ORIGIN,
      MCP_ORIGIN: process.env.MCP_ORIGIN,
      WEBAPP_ORIGIN: process.env.WEBAPP_ORIGIN,
      REPO_ROOT: process.env.REPO_ROOT,
    };

    try {
      const graphStateFile = path.join(tmp, 'graph', 'registry-state.json');
      const objectsDir = path.join(tmp, 'objects');
      const apiEnv = loadApiEnv({
        NODE_ENV: 'test',
        LOG_LEVEL: 'silent',
        AUTH_MODE: 'api_key',
        DATABASE_URL: `file:${path.join(tmp, 'api.db')}`,
        REGISTRY_GRAPH_BACKEND: 'json_file',
        REGISTRY_GRAPH_STATE_FILE: graphStateFile,
        REGISTRY_OBJECTS_DIR: objectsDir,
        TIME_AWARE_GRAPH_BACKEND: 'memory',
        TIME_AWARE_OBJECTS_DIR: path.join(tmp, 'time-aware-objects'),
      });
      const apiDeps = buildApiDependencies(apiEnv);
      await apiDeps.ready();
      const api = buildApiApp(apiDeps);
      const apiServer = await startServer(api.fetch as unknown as FetchHandler);
      const { token: apiToken } = await apiDeps.apiKeys.create({ owner_label: 'Signing API' });

      const manifestPath = path.join(tmp, 'signing.manifest.json');
      await mkdir(path.join(tmp, 'skills'), { recursive: true });
      await writeFile(path.join(tmp, 'skills', 'signing-example.md'), '# Signing Skill\n');
      await writeFile(
        manifestPath,
        JSON.stringify(
          {
            pack: { pack_id: 'signing-pack-test', version: '0.1.0', tags: ['integration'] },
            defaults: { skill: { author: 'registry-operator', artifact_media_type: 'text/markdown' } },
            signing: { enabled: true, owner: 'registry-operator', algorithm: 'ed25519' },
            skills: [
              {
                item_id: 'skill_signed',
                skill_key: 'skill:integration-signed',
                artifact_path: 'skills/signing-example.md',
              },
            ],
            agents: [],
          },
          null,
          2,
        ),
      );

      process.env.API_ORIGIN = apiServer.baseUrl;
      process.env.MCP_ORIGIN = apiServer.baseUrl;
      process.env.REPO_ROOT = tmp;

      await runCli(['seed', 'bootstrap', '--manifest', manifestPath, '--api-token', apiToken]);

      const envelopeRes = await api.request('/v1/skills/skill%3Aintegration-signed/versions/1/publication-envelope');
      expect(envelopeRes.status).toBe(200);
      const envelope = (await envelopeRes.json()) as {
        detached_signatures: Array<{ key_ref: string; signer: string }>;
      };
      expect(envelope.detached_signatures).toHaveLength(1);
      expect(envelope.detached_signatures[0]).toMatchObject({
        key_ref: 'demo://signet/demo-signing-key',
        signer: 'registry-operator',
      });

      // Strict verification passes for a signed publication.
      await runCli(['verify', 'publication', '--skill', 'skill:integration-signed', '--version', '1', '--strict']);

      // Re-seeding is idempotent: the same demo key does not sign twice.
      await runCli(['seed', 'bootstrap', '--manifest', manifestPath, '--api-token', apiToken]);
      const afterRes = await api.request('/v1/skills/skill%3Aintegration-signed/versions/1/publication-envelope');
      const after = (await afterRes.json()) as { detached_signatures: unknown[] };
      expect(after.detached_signatures).toHaveLength(1);
    } finally {
      restoreEnvVar('API_ORIGIN', previousEnv.API_ORIGIN);
      restoreEnvVar('MCP_ORIGIN', previousEnv.MCP_ORIGIN);
      restoreEnvVar('WEBAPP_ORIGIN', previousEnv.WEBAPP_ORIGIN);
      restoreEnvVar('REPO_ROOT', previousEnv.REPO_ROOT);
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('seeds ML-DSA-65 (PQC) signatures by default and reports pqc_verified', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'registry-operator-pqc-signing-'));
    const previousEnv = {
      API_ORIGIN: process.env.API_ORIGIN,
      MCP_ORIGIN: process.env.MCP_ORIGIN,
      WEBAPP_ORIGIN: process.env.WEBAPP_ORIGIN,
      REPO_ROOT: process.env.REPO_ROOT,
    };

    try {
      const graphStateFile = path.join(tmp, 'graph', 'registry-state.json');
      const objectsDir = path.join(tmp, 'objects');
      const apiEnv = loadApiEnv({
        NODE_ENV: 'test',
        LOG_LEVEL: 'silent',
        AUTH_MODE: 'api_key',
        DATABASE_URL: `file:${path.join(tmp, 'api.db')}`,
        REGISTRY_GRAPH_BACKEND: 'json_file',
        REGISTRY_GRAPH_STATE_FILE: graphStateFile,
        REGISTRY_OBJECTS_DIR: objectsDir,
        TIME_AWARE_GRAPH_BACKEND: 'memory',
        TIME_AWARE_OBJECTS_DIR: path.join(tmp, 'time-aware-objects'),
      });
      const apiDeps = buildApiDependencies(apiEnv);
      await apiDeps.ready();
      const api = buildApiApp(apiDeps);
      const apiServer = await startServer(api.fetch as unknown as FetchHandler);
      const { token: apiToken } = await apiDeps.apiKeys.create({ owner_label: 'PQC Signing API' });

      const manifestPath = path.join(tmp, 'pqc-signing.manifest.json');
      await mkdir(path.join(tmp, 'skills'), { recursive: true });
      await writeFile(path.join(tmp, 'skills', 'pqc-example.md'), '# PQC Signing Skill\n');
      await writeFile(
        manifestPath,
        JSON.stringify(
          {
            pack: { pack_id: 'pqc-signing-pack-test', version: '0.1.0', tags: ['integration'] },
            defaults: { skill: { author: 'registry-operator', artifact_media_type: 'text/markdown' } },
            // No algorithm field: the default is ml-dsa-65.
            signing: { enabled: true, owner: 'registry-operator' },
            skills: [
              {
                item_id: 'skill_pqc_signed',
                skill_key: 'skill:integration-pqc-signed',
                artifact_path: 'skills/pqc-example.md',
              },
            ],
            agents: [],
          },
          null,
          2,
        ),
      );

      process.env.API_ORIGIN = apiServer.baseUrl;
      process.env.MCP_ORIGIN = apiServer.baseUrl;
      process.env.REPO_ROOT = tmp;

      await runCli(['seed', 'bootstrap', '--manifest', manifestPath, '--api-token', apiToken]);

      const envelopeRes = await api.request(
        '/v1/skills/skill%3Aintegration-pqc-signed/versions/1/publication-envelope',
      );
      expect(envelopeRes.status).toBe(200);
      const envelope = (await envelopeRes.json()) as {
        detached_signatures: Array<{ key_ref: string; signer: string; algorithm: string }>;
      };
      expect(envelope.detached_signatures).toHaveLength(1);
      expect(envelope.detached_signatures[0]).toMatchObject({
        key_ref: 'demo://signet/demo-pqc-signing-key',
        signer: 'registry-operator',
        algorithm: 'ml-dsa-65',
      });

      // Strict verification passes and reports PQC coverage.
      const output: string[] = [];
      const logSpy = vi.spyOn(console, 'log').mockImplementation((...args: unknown[]) => {
        output.push(args.map(String).join(' '));
      });
      try {
        await runCli([
          'verify',
          'publication',
          '--skill',
          'skill:integration-pqc-signed',
          '--version',
          '1',
          '--strict',
        ]);
      } finally {
        logSpy.mockRestore();
      }
      const printed = JSON.parse(output.join('\n')) as {
        verdict: string;
        valid_signatures: number;
        pqc_signatures: number;
        pqc_verified: boolean;
      };
      expect(printed).toMatchObject({
        verdict: 'verified',
        valid_signatures: 1,
        pqc_signatures: 1,
        pqc_verified: true,
      });

      // Re-seeding is idempotent: the same PQC demo key does not sign twice.
      await runCli(['seed', 'bootstrap', '--manifest', manifestPath, '--api-token', apiToken]);
      const afterRes = await api.request(
        '/v1/skills/skill%3Aintegration-pqc-signed/versions/1/publication-envelope',
      );
      const after = (await afterRes.json()) as { detached_signatures: unknown[] };
      expect(after.detached_signatures).toHaveLength(1);
    } finally {
      restoreEnvVar('API_ORIGIN', previousEnv.API_ORIGIN);
      restoreEnvVar('MCP_ORIGIN', previousEnv.MCP_ORIGIN);
      restoreEnvVar('WEBAPP_ORIGIN', previousEnv.WEBAPP_ORIGIN);
      restoreEnvVar('REPO_ROOT', previousEnv.REPO_ROOT);
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('includes the okta-browser verification lane details when requested', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'registry-operator-okta-lane-'));
    const previousEnv = {
      API_ORIGIN: process.env.API_ORIGIN,
      MCP_ORIGIN: process.env.MCP_ORIGIN,
      WEBAPP_ORIGIN: process.env.WEBAPP_ORIGIN,
      REPO_ROOT: process.env.REPO_ROOT,
      API_ENV_FILE: process.env.API_ENV_FILE,
      WEBAPP_ENV_FILE: process.env.WEBAPP_ENV_FILE,
    };

    try {
      const graphStateFile = path.join(tmp, 'graph', 'registry-state.json');
      const objectsDir = path.join(tmp, 'objects');
      const apiEnv = loadApiEnv({
        NODE_ENV: 'test',
        LOG_LEVEL: 'silent',
        AUTH_MODE: 'api_key',
        DATABASE_URL: `file:${path.join(tmp, 'api.db')}`,
        REGISTRY_GRAPH_BACKEND: 'json_file',
        REGISTRY_GRAPH_STATE_FILE: graphStateFile,
        REGISTRY_OBJECTS_DIR: objectsDir,
        TIME_AWARE_GRAPH_BACKEND: 'memory',
        TIME_AWARE_OBJECTS_DIR: path.join(tmp, 'time-aware-objects'),
      });
      const apiDeps = buildApiDependencies(apiEnv);
      await apiDeps.ready();
      const api = buildApiApp(apiDeps);
      const apiServer = await startServer(api.fetch as unknown as FetchHandler);

      const mcpEnv = loadMcpEnv({
        NODE_ENV: 'test',
        LOG_LEVEL: 'silent',
        AUTH_MODE: 'api_key',
        DATABASE_URL: `file:${path.join(tmp, 'mcp.db')}`,
        REGISTRY_GRAPH_BACKEND: 'json_file',
        REGISTRY_GRAPH_STATE_FILE: graphStateFile,
        REGISTRY_OBJECTS_DIR: objectsDir,
      });
      const mcpDeps = buildMcpDependencies(mcpEnv);
      await mcpDeps.ready();
      const mcp = buildMcpApp(mcpDeps);
      const mcpServer = await startServer(mcp.fetch as unknown as FetchHandler);

      const manifestPath = path.join(tmp, 'bootstrap.manifest.json');
      const apiEnvDir = path.join(tmp, 'service', 'api', 'infra');
      const webappEnvDir = path.join(tmp, 'service', 'webapp', 'knowledge-manager', 'infra');
      await mkdir(apiEnvDir, { recursive: true });
      await mkdir(webappEnvDir, { recursive: true });
      await mkdir(path.join(tmp, 'skills'), { recursive: true });
      await mkdir(path.join(tmp, 'agents'), { recursive: true });
      await writeFile(path.join(tmp, 'skills', 'bootstrap-example.md'), '# Bootstrap Skill\n');
      await writeFile(path.join(tmp, 'agents', 'bootstrap-agent.md'), '# Bootstrap Agent\n');
      await writeFile(
        manifestPath,
        JSON.stringify(
          {
            skills: [
              {
                item_id: 'skill_base',
                skill_key: 'skill:bootstrap-okta',
                author: 'integration',
                artifact_path: 'skills/bootstrap-example.md'
              }
            ],
            agents: [
              {
                item_id: 'agent_cursor',
                agent_key: 'cursor:bootstrap-okta',
                artifact_path: 'agents/bootstrap-agent.md',
                skill_refs: [{ skill_item_id: 'skill_base' }]
              }
            ]
          },
          null,
          2,
        ),
      );

      await writeFile(
        path.join(apiEnvDir, '.env'),
        [
          'AUTH_MODE=dual',
          'OKTA_MODE=real',
          'OKTA_ISSUER=https://example.okta.com/oauth2/default',
          'OKTA_AUDIENCE=api://signet',
          'OKTA_REQUIRED_SCOPES=registry.write',
          'OKTA_GROUPS_CLAIM=groups',
        ].join('\n'),
      );
      await writeFile(
        path.join(webappEnvDir, '.env'),
        [
          'DATABASE_URL=file:/workspace/data/webapp/knowledge-manager.db',
          'AUTH_MODE=dual',
          'OKTA_MODE=real',
          'OKTA_ISSUER=https://example.okta.com/oauth2/default',
          'OKTA_CLIENT_ID=webapp-client',
          'OKTA_REDIRECT_URI=http://localhost:3200/session/callback',
          'OKTA_SCOPES=openid profile email',
        ].join('\n'),
      );

      const { token: apiToken } = await apiDeps.apiKeys.create({ owner_label: 'Bootstrap API' });
      const { token: mcpToken } = await mcpDeps.apiKeys.create({ owner_label: 'Bootstrap MCP' });

      process.env.API_ORIGIN = apiServer.baseUrl;
      process.env.MCP_ORIGIN = mcpServer.baseUrl;
      process.env.WEBAPP_ORIGIN = 'http://localhost:3200';
      process.env.REPO_ROOT = repoRoot;
      process.env.API_ENV_FILE = path.join(apiEnvDir, '.env');
      process.env.WEBAPP_ENV_FILE = path.join(webappEnvDir, '.env');

      const logs: string[] = [];
      const originalLog = console.log;
      console.log = (value?: unknown) => {
        logs.push(String(value));
      };
      try {
        await runCli([
          'bootstrap',
          'test',
          '--lane',
          'okta-browser',
          '--manifest',
          manifestPath,
          '--api-token',
          apiToken,
          '--mcp-token',
          mcpToken,
        ]);
      } finally {
        console.log = originalLog;
      }

      const combined = logs.join('\n');
      expect(combined).toContain('"lane": "okta-browser"');
      expect(combined).toContain('"okta_lane"');
      expect(combined).toContain('OKTA_BROWSER_FLOW_RUNBOOK.md');
    } finally {
      restoreEnvVar('API_ORIGIN', previousEnv.API_ORIGIN);
      restoreEnvVar('MCP_ORIGIN', previousEnv.MCP_ORIGIN);
      restoreEnvVar('WEBAPP_ORIGIN', previousEnv.WEBAPP_ORIGIN);
      restoreEnvVar('REPO_ROOT', previousEnv.REPO_ROOT);
      restoreEnvVar('API_ENV_FILE', previousEnv.API_ENV_FILE);
      restoreEnvVar('WEBAPP_ENV_FILE', previousEnv.WEBAPP_ENV_FILE);
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('prints recommended demo handoff details and writes token-safe run artifacts', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'registry-operator-demo-output-'));
    const previousEnv = {
      API_ORIGIN: process.env.API_ORIGIN,
      MCP_ORIGIN: process.env.MCP_ORIGIN,
      WEBAPP_ORIGIN: process.env.WEBAPP_ORIGIN,
      REPO_ROOT: process.env.REPO_ROOT,
    };

    try {
      const graphStateFile = path.join(tmp, 'graph', 'registry-state.json');
      const objectsDir = path.join(tmp, 'objects');
      const apiEnv = loadApiEnv({
        NODE_ENV: 'test',
        LOG_LEVEL: 'silent',
        AUTH_MODE: 'api_key',
        DATABASE_URL: `file:${path.join(tmp, 'api.db')}`,
        REGISTRY_GRAPH_BACKEND: 'json_file',
        REGISTRY_GRAPH_STATE_FILE: graphStateFile,
        REGISTRY_OBJECTS_DIR: objectsDir,
        TIME_AWARE_GRAPH_BACKEND: 'memory',
        TIME_AWARE_OBJECTS_DIR: path.join(tmp, 'time-aware-objects'),
      });
      const apiDeps = buildApiDependencies(apiEnv);
      await apiDeps.ready();
      const api = buildApiApp(apiDeps);
      const apiServer = await startServer(api.fetch as unknown as FetchHandler);

      const mcpEnv = loadMcpEnv({
        NODE_ENV: 'test',
        LOG_LEVEL: 'silent',
        AUTH_MODE: 'api_key',
        DATABASE_URL: `file:${path.join(tmp, 'mcp.db')}`,
        REGISTRY_GRAPH_BACKEND: 'json_file',
        REGISTRY_GRAPH_STATE_FILE: graphStateFile,
        REGISTRY_OBJECTS_DIR: objectsDir,
      });
      const mcpDeps = buildMcpDependencies(mcpEnv);
      await mcpDeps.ready();
      const mcp = buildMcpApp(mcpDeps);
      const mcpServer = await startServer(mcp.fetch as unknown as FetchHandler);

      const manifestPath = path.join(tmp, 'demo.manifest.json');
      await mkdir(path.join(tmp, 'skills'), { recursive: true });
      await mkdir(path.join(tmp, 'agents'), { recursive: true });
      await writeFile(path.join(tmp, 'skills', 'registry-mcp.md'), '# Registry MCP Skill\n');
      await writeFile(path.join(tmp, 'skills', 'tame-llama.md'), '# Tame Llama Skill\n');
      await writeFile(path.join(tmp, 'agents', 'registry-agent.md'), '# Registry Agent\n');
      await writeFile(
        manifestPath,
        JSON.stringify(
          {
            pack: {
              pack_id: 'recommended-first-user-demo',
              version: '0.1.0',
              tags: ['demo'],
            },
            defaults: {
              skill: {
                author: 'integration',
                artifact_media_type: 'text/markdown',
              },
              agent: {
                artifact_media_type: 'text/markdown',
              },
            },
            skills: [
              {
                item_id: 'skill_registry_mcp',
                skill_key: 'skill:registry-mcp',
                artifact_path: 'skills/registry-mcp.md',
              },
              {
                item_id: 'skill_tame_llama',
                skill_key: 'skill:tame-llama',
                artifact_path: 'skills/tame-llama.md',
              },
            ],
            agents: [
              {
                item_id: 'agent_registry',
                agent_key: 'cursor:registry-agent',
                harness_name: 'cursor',
                artifact_path: 'agents/registry-agent.md',
                skill_refs: [{ skill_item_id: 'skill_registry_mcp' }, { skill_item_id: 'skill_tame_llama' }],
              },
            ],
          },
          null,
          2,
        ),
      );

      const { token: apiToken } = await apiDeps.apiKeys.create({ owner_label: 'Bootstrap API' });
      const { token: mcpToken } = await mcpDeps.apiKeys.create({ owner_label: 'Bootstrap MCP' });

      process.env.API_ORIGIN = apiServer.baseUrl;
      process.env.MCP_ORIGIN = mcpServer.baseUrl;
      process.env.WEBAPP_ORIGIN = 'http://localhost:3200';
      process.env.REPO_ROOT = tmp;

      const logs: string[] = [];
      const originalLog = console.log;
      console.log = (value?: unknown) => {
        logs.push(String(value));
      };
      try {
        await runCli([
          'bootstrap',
          'test',
          '--manifest',
          manifestPath,
          '--api-token',
          apiToken,
          '--mcp-token',
          mcpToken,
        ]);
      } finally {
        console.log = originalLog;
      }

      const output = JSON.parse(logs.at(-1) ?? '{}') as {
        cursor_mcp_config?: { mcpServers?: { 'signet'?: { url?: string } } };
        next_prompts?: string[];
        mock_okta_demo_command?: string;
        artifacts?: { report_file?: string; resume_file?: string };
      };
      expect(output.cursor_mcp_config?.mcpServers?.['signet']?.url).toBe(`${mcpServer.baseUrl}/mcp`);
      expect(output.next_prompts).toContain('Now answer: How do we tame a llama?');
      expect(output.mock_okta_demo_command).toContain('demo:mock-okta');
      expect(output.artifacts?.report_file).toBeTruthy();
      expect(output.artifacts?.resume_file).toBeTruthy();

      const report = await readFile(output.artifacts?.report_file ?? '', 'utf8');
      expect(report).toContain('"Authorization": "[REDACTED]"');
      expect(report).not.toContain(apiToken);
      expect(report).not.toContain(mcpToken);
    } finally {
      restoreEnvVar('API_ORIGIN', previousEnv.API_ORIGIN);
      restoreEnvVar('MCP_ORIGIN', previousEnv.MCP_ORIGIN);
      restoreEnvVar('WEBAPP_ORIGIN', previousEnv.WEBAPP_ORIGIN);
      restoreEnvVar('REPO_ROOT', previousEnv.REPO_ROOT);
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('seeds the transparency sample graph through the CLI and exposes verification and timeline surfaces', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'registry-operator-transparency-'));
    const previousEnv = {
      API_ORIGIN: process.env.API_ORIGIN,
      REPO_ROOT: process.env.REPO_ROOT,
    };

    try {
      const graphStateFile = path.join(tmp, 'graph', 'registry-state.json');
      const objectsDir = path.join(tmp, 'objects');
      const apiEnv = loadApiEnv({
        NODE_ENV: 'test',
        LOG_LEVEL: 'silent',
        AUTH_MODE: 'api_key',
        DATABASE_URL: `file:${path.join(tmp, 'api.db')}`,
        REGISTRY_GRAPH_BACKEND: 'json_file',
        REGISTRY_GRAPH_STATE_FILE: graphStateFile,
        REGISTRY_OBJECTS_DIR: objectsDir,
        TIME_AWARE_GRAPH_BACKEND: 'memory',
        TIME_AWARE_OBJECTS_DIR: path.join(tmp, 'time-aware-objects'),
      });
      const apiDeps = buildApiDependencies(apiEnv);
      await apiDeps.ready();
      const api = buildApiApp(apiDeps);
      const apiServer = await startServer(api.fetch as unknown as FetchHandler);
      const { token: apiToken } = await apiDeps.apiKeys.create({ owner_label: 'Transparency CLI' });

      process.env.API_ORIGIN = apiServer.baseUrl;
      process.env.REPO_ROOT = repoRoot;

      await runCli([
        'seed',
        'transparency-sample',
        '--api-token',
        apiToken,
        '--sample-slug',
        'cli-integration',
        '--day',
        '2026-01-06',
      ]);

      const verification = await api.request('/v1/transparency-logs/sg-cli-integration-log/verification');
      expect(verification.status).toBe(200);
      await expect(verification.json()).resolves.toMatchObject({
        witness_quorum_required: 2,
        witness_quorum_met: true,
        verification_status: 'consistency_failure',
        observations: expect.arrayContaining([
          expect.objectContaining({
            observed_from_id: 'observer-beta',
            source_channel: 'https_poll',
          }),
        ]),
        gossip_events: expect.arrayContaining([
          expect.objectContaining({
            from_witness_id: 'witness-alpha',
            to_witness_id: 'witness-beta',
            source_channel: 'witness_rpc',
          }),
        ]),
      });

      const timeline = await api.request('/v1/transparency-logs/sg-cli-integration-log/timeline');
      expect(timeline.status).toBe(200);
      await expect(timeline.json()).resolves.toMatchObject({
        events: expect.arrayContaining([
          expect.objectContaining({ kind: 'checkpoint' }),
          expect.objectContaining({ kind: 'observation' }),
          expect.objectContaining({ kind: 'gossip' }),
          expect.objectContaining({ kind: 'disagreement' }),
        ]),
      });
    } finally {
      restoreEnvVar('API_ORIGIN', previousEnv.API_ORIGIN);
      restoreEnvVar('REPO_ROOT', previousEnv.REPO_ROOT);
      await rm(tmp, { recursive: true, force: true });
    }
  });

  it('can print a smaller human proof report for the transparency sample graph', async () => {
    const tmp = await mkdtemp(path.join(os.tmpdir(), 'registry-operator-transparency-report-'));
    const previousEnv = {
      API_ORIGIN: process.env.API_ORIGIN,
      REPO_ROOT: process.env.REPO_ROOT,
    };

    try {
      const graphStateFile = path.join(tmp, 'graph', 'registry-state.json');
      const objectsDir = path.join(tmp, 'objects');
      const apiEnv = loadApiEnv({
        NODE_ENV: 'test',
        LOG_LEVEL: 'silent',
        AUTH_MODE: 'api_key',
        DATABASE_URL: `file:${path.join(tmp, 'api.db')}`,
        REGISTRY_GRAPH_BACKEND: 'json_file',
        REGISTRY_GRAPH_STATE_FILE: graphStateFile,
        REGISTRY_OBJECTS_DIR: objectsDir,
        TIME_AWARE_GRAPH_BACKEND: 'memory',
        TIME_AWARE_OBJECTS_DIR: path.join(tmp, 'time-aware-objects'),
      });
      const apiDeps = buildApiDependencies(apiEnv);
      await apiDeps.ready();
      const api = buildApiApp(apiDeps);
      const apiServer = await startServer(api.fetch as unknown as FetchHandler);
      const { token: apiToken } = await apiDeps.apiKeys.create({ owner_label: 'Transparency CLI Report' });

      process.env.API_ORIGIN = apiServer.baseUrl;
      process.env.REPO_ROOT = repoRoot;

      const logs: string[] = [];
      const originalLog = console.log;
      console.log = (value?: unknown) => {
        logs.push(String(value));
      };
      try {
        await runCli([
          'seed',
          'transparency-sample',
          '--api-token',
          apiToken,
          '--sample-slug',
          'cli-report',
          '--human-proof-report',
        ]);
      } finally {
        console.log = originalLog;
      }

      const report = JSON.parse(logs.at(-1) ?? '{}') as Record<string, unknown>;
      expect(report).toMatchObject({
        ok: true,
        report_type: 'human-proof-report',
        sample_id: 'cli-report',
        log_id: 'sg-cli-report-log',
        trust_verdict: {
          verification_status: 'consistency_failure',
          checkpoint_signature_valid: true,
          checkpoint_consistency_verified: true,
          witness_quorum_met: true,
          witness_quorum_required: 2,
        },
        network_evidence: {
          checkpoint_history_count: 2,
          observation_count: 3,
          disagreement_count: expect.any(Number),
          gossip_event_count: 1,
          timeline_event_count: expect.any(Number),
        },
      });
      expect(JSON.stringify(report)).toContain('same_size_different_root');
      expect(JSON.stringify(report)).toContain('/v1/transparency-logs/sg-cli-report-log/verification');
      expect(report).not.toHaveProperty('timeline');
      expect(report).not.toHaveProperty('verification');
      expect(report).not.toHaveProperty('log');
    } finally {
      restoreEnvVar('API_ORIGIN', previousEnv.API_ORIGIN);
      restoreEnvVar('REPO_ROOT', previousEnv.REPO_ROOT);
      await rm(tmp, { recursive: true, force: true });
    }
  });
});

type FetchHandler = (request: Request, env?: unknown, executionCtx?: unknown) => Response | Promise<Response>;

async function startServer(fetchHandler: FetchHandler) {
  const port = await getFreePort();
  const server = serve(
    {
      fetch: fetchHandler,
      hostname: '127.0.0.1',
      port,
    },
    () => undefined,
  );
  servers.push(server);
  return {
    baseUrl: `http://127.0.0.1:${port}`,
  };
}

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
      server.close((err) => {
        if (err) reject(err);
        else resolve(port);
      });
    });
    server.on('error', reject);
  });
}

function restoreEnvVar(name: string, value: string | undefined) {
  if (value === undefined) {
    delete process.env[name];
    return;
  }
  process.env[name] = value;
}
