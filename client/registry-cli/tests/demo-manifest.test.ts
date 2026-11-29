import { describe, expect, it } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

// Guards the demo pack manifest invariants: unique item ids, every profile and
// dependency reference resolving, artifacts present on disk, and the
// content-pipeline pack (worksession 41) staying complete in the default seed.
const manifestPath = fileURLToPath(
  new URL('../examples/signet-demo/signet-demo.manifest.json', import.meta.url),
);
const specDir = path.dirname(manifestPath);

type DemoManifest = {
  pack: { version: string };
  profiles: Record<string, { skill_item_ids: string[]; agent_item_ids: string[] }>;
  skills: Array<{
    item_id: string;
    skill_key: string;
    artifact_path: string;
    capability_claims: string[];
    connectors?: string[];
  }>;
  agents: Array<{
    item_id: string;
    agent_key: string;
    artifact_path: string;
    depends_on: string[];
    skill_refs: Array<{ skill_item_id: string }>;
  }>;
};

const manifest = JSON.parse(readFileSync(manifestPath, 'utf8')) as DemoManifest;
const CONTENT_PIPELINE_IDS = [
  'skill_content_brief',
  'skill_content_draft',
  'skill_editorial_review',
  'skill_content_publish',
];

describe('signet demo pack manifest', () => {
  it('resolves item ids, profile references, and dependencies', () => {
    const skillIds = new Set(manifest.skills.map((skill) => skill.item_id));
    const agentIds = new Set(manifest.agents.map((agent) => agent.item_id));
    expect(skillIds.size).toBe(manifest.skills.length);
    expect(agentIds.size).toBe(manifest.agents.length);

    for (const [name, profile] of Object.entries(manifest.profiles)) {
      for (const id of profile.skill_item_ids) {
        expect(skillIds.has(id), `profile ${name} references unknown skill ${id}`).toBe(true);
      }
      for (const id of profile.agent_item_ids) {
        expect(agentIds.has(id), `profile ${name} references unknown agent ${id}`).toBe(true);
      }
    }

    for (const agent of manifest.agents) {
      for (const dep of agent.depends_on) {
        expect(skillIds.has(dep), `${agent.item_id} depends on unknown skill ${dep}`).toBe(true);
      }
      for (const ref of agent.skill_refs) {
        expect(
          skillIds.has(ref.skill_item_id),
          `${agent.item_id} links unknown skill ${ref.skill_item_id}`,
        ).toBe(true);
      }
    }
  });

  it('ships the content pipeline as a complete, discoverable pack', () => {
    const skillsById = new Map(manifest.skills.map((skill) => [skill.item_id, skill]));
    for (const id of CONTENT_PIPELINE_IDS) {
      const skill = skillsById.get(id);
      expect(skill, `${id} missing from the pack`).toBeDefined();
      expect(skill?.capability_claims.length ?? 0).toBeGreaterThanOrEqual(2);
    }
    const pipelineAgent = manifest.agents.find((agent) => agent.item_id === 'agent_content_pipeline');
    expect(pipelineAgent?.depends_on).toEqual(CONTENT_PIPELINE_IDS);
    expect(pipelineAgent?.skill_refs.map((ref) => ref.skill_item_id)).toEqual(CONTENT_PIPELINE_IDS);

    expect(manifest.profiles['default']?.skill_item_ids).toEqual(
      expect.arrayContaining(CONTENT_PIPELINE_IDS),
    );
    expect(manifest.profiles['default']?.agent_item_ids).toContain('agent_content_pipeline');
    expect(manifest.profiles['content']?.skill_item_ids).toEqual(CONTENT_PIPELINE_IDS);
    expect(manifest.profiles['content']?.agent_item_ids).toEqual(['agent_content_pipeline']);
  });

  it('ships the stream-processor authoring recipe with declared connectors', () => {
    const recipe = manifest.skills.find(
      (skill) => skill.item_id === 'skill_stream_processor_authoring',
    );
    expect(recipe, 'stream-processor recipe missing from the pack').toBeDefined();
    expect(recipe?.skill_key).toBe('skill:stream-processor-authoring');
    expect(recipe?.connectors).toEqual(['kafka:orders-*', 'snowflake:REVENUE']);
    expect(manifest.profiles['default']?.skill_item_ids).toContain(
      'skill_stream_processor_authoring',
    );
    expect(manifest.profiles['platform']?.skill_item_ids).toContain(
      'skill_stream_processor_authoring',
    );
  });

  it('keeps every artifact path on disk', () => {
    for (const item of [...manifest.skills, ...manifest.agents]) {
      expect(existsSync(path.join(specDir, item.artifact_path)), item.artifact_path).toBe(true);
    }
  });
});
