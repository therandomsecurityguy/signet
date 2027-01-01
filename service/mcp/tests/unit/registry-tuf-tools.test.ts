import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { RegistryCoreError } from '../../../registry/application/errors/registry-core-error.js';
import type { RegistryService } from '../../../registry/application/ports/registry-service.js';
import type { TufMetadataService } from '../../../registry/application/services/tuf-metadata-service.js';
import type { ArtifactStore } from '../../../registry/domain/signet/db/graph/freeform/registry/artifact-store.js';
import { InMemoryGraphStore } from '../../../registry/domain/signet/db/graph/freeform/registry/graph-store.js';
import type { AuditPublisher } from '../../src/application/ports/audit-publisher.js';
import type { CognitiveService } from '../../src/application/ports/cognitive-service.js';
import type { PolicyService } from '../../src/application/ports/policy-service.js';
import type { RegistryConnector } from '../../src/application/ports/registry-connector.js';
import type {
  ExecutionContext,
  WarehouseConnector,
} from '../../src/application/ports/warehouse-connector.js';
import { ExecuteToolUseCase } from '../../src/application/usecases/execute-tool.js';
import {
  RegistryGetTufMetadataInputSchema,
  RegistryGetTufMetadataOutputSchema,
} from '../../src/contracts/tools/registry-get-tuf-metadata.js';
import {
  RegistryGetTufStatusInputSchema,
  RegistryGetTufStatusOutputSchema,
} from '../../src/contracts/tools/registry-get-tuf-status.js';
import {
  RegistryGetTufTargetContentInputSchema,
  RegistryGetTufTargetContentOutputSchema,
} from '../../src/contracts/tools/registry-get-tuf-target-content.js';
import {
  RegistryVerifyTufTargetInputSchema,
  RegistryVerifyTufTargetOutputSchema,
} from '../../src/contracts/tools/registry-verify-tuf-target.js';
import { DomainError } from '../../src/domain/errors/domain-error.js';
import { ErrorCode } from '../../src/domain/errors/error-codes.js';
import { ToolRegistry } from '../../src/domain/tools/tool-registry.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import { InMemoryRegistryConnector } from '../../src/infrastructure/registry/inmemory-registry-connector.js';
import { RegistryServiceConnector } from '../../src/infrastructure/registry/registry-service-connector.js';
import { REGISTRY_READ_GATE_OFF, RegistryReadGate } from '../../src/infrastructure/registry/read-gate.js';

const ctx = { request_id: 'req-tuf-1', client_name: 'test' } as ExecutionContext;
const anonymousPrincipal = {
  type: 'anonymous' as const,
  id: 'anonymous' as const,
  authMethod: 'none' as const,
  scopes: [],
  groups: [],
  claims: {},
};

const SHA_A = 'a'.repeat(64);
const SHA_B = 'b'.repeat(64);

const rootDetails = {
  repository_id: 'signet',
  role: 'root' as const,
  version: 1,
  document_sha256: SHA_A,
  signed_sha256: SHA_B,
  length: 512,
  expires: '2027-12-18T00:00:00Z',
  accepted_at: '2026-12-18T00:00:00.000Z',
  actor: 'operator',
  request_id: 'req-1',
  valid_signature_count: 1,
  threshold: 1,
};

const targetsDetails = {
  ...rootDetails,
  role: 'targets' as const,
  version: 2,
  document_sha256: SHA_B,
  signed_sha256: SHA_A,
  root_version: 1,
  root_sha256: SHA_A,
};

const statusOutput = {
  repository_id: 'signet',
  profile: 'signet-root-targets-v1' as const,
  consistent_snapshot: false,
  root: rootDetails,
  targets: targetsDetails,
  root_valid: true,
  targets_valid: true,
  snapshot_valid: false,
  timestamp_valid: false,
  mirrors_valid: false,
  external_updater: {
    compatible: false,
    blockers: ['missing_snapshot_timestamp_roles'] as const,
    metadata_base_path: '/v1/tuf/repositories/signet/repository/metadata/',
    target_base_path: '/v1/tuf/repositories/signet/repository/targets/',
    target_filename_style: 'logical_path' as const,
  },
};

const metadataDocument = {
  signed: { _type: 'root', version: 1 },
  signatures: [{ keyid: SHA_B, sig: '00' }],
};

const targetContentText = JSON.stringify(metadataDocument);

const targetContentOutput = {
  repository_id: 'signet',
  target_path: 'skill.md',
  target_sha256: SHA_A,
  length: targetContentText.length,
  document: metadataDocument,
};

const verificationOutput = {
  repository_id: 'signet',
  target_path: 'skill.md',
  valid: true,
  reason: 'verified',
  root_version: 1,
  targets_version: 2,
  target_sha256: SHA_A,
  publication_urn: 'urn:sg:skill-version:skill:example@v1',
  publication_verification_status: 'verified',
  artifact_digest_checks: [{ sha256: SHA_B, valid: true }],
};

describe('TUF tool input/output schemas', () => {
  it('accepts valid repository IDs, roles, versions, and target paths', () => {
    for (const repository_id of ['signet', 'sig', 'a'.repeat(63), 'repo-1']) {
      expect(RegistryGetTufStatusInputSchema.safeParse({ repository_id }).success, repository_id).toBe(true);
    }
    for (const role of ['root', 'targets', 'snapshot', 'timestamp', 'mirrors']) {
      expect(
        RegistryGetTufMetadataInputSchema.safeParse({ repository_id: 'signet', role }).success,
        role,
      ).toBe(true);
    }
    expect(
      RegistryGetTufMetadataInputSchema.safeParse({
        repository_id: 'signet',
        role: 'root',
        version: 1,
      }).success,
    ).toBe(true);
    expect(
      RegistryGetTufMetadataInputSchema.safeParse({
        repository_id: 'signet',
        role: 'targets',
        version: 2_147_483_647,
      }).success,
    ).toBe(true);
    expect(
      RegistryGetTufMetadataInputSchema.safeParse({
        repository_id: 'signet',
        role: 'targets',
        role_name: 'skill-targets',
      }).success,
    ).toBe(true);
    for (const target_path of ['skill.md', 'a', 'A1._-', 'artifact-name_1.tar.gz', 'a'.repeat(200), 'nested/dir/skill.md', Array.from({ length: 16 }, () => 'a').join('/')]) {
      expect(
        RegistryVerifyTufTargetInputSchema.safeParse({ repository_id: 'signet', target_path }).success,
        target_path,
      ).toBe(true);
      expect(
        RegistryGetTufTargetContentInputSchema.safeParse({ repository_id: 'signet', target_path })
          .success,
        target_path,
      ).toBe(true);
    }
  });

  it('rejects invalid repository IDs, roles, versions, and unsafe target paths', () => {
    for (const payload of [
      {},
      { repository_id: 'ab' },
      { repository_id: 'Aaa' },
      { repository_id: '1abc' },
      { repository_id: 'bad_id' },
      { repository_id: 'a'.repeat(64) },
      { repository_id: null },
      { repository_id: 1 },
    ]) {
      expect(RegistryGetTufStatusInputSchema.safeParse(payload).success, JSON.stringify(payload)).toBe(false);
    }

    for (const payload of [
      { repository_id: 'signet' },
      { repository_id: 'signet', role: 'mirror' },
      { repository_id: 'signet', role: null },
      { repository_id: 'signet', role: 'root', version: 0 },
      { repository_id: 'signet', role: 'root', version: -1 },
      { repository_id: 'signet', role: 'root', version: 1.5 },
      { repository_id: 'signet', role: 'root', version: 2_147_483_648 },
      { repository_id: 'signet', role: 'root', version: '1' },
      { repository_id: 'signet', role: 'root', version: null },
      { repository_id: 'signet', role: 'root', role_name: 'skill-targets' },
      { repository_id: 'signet', role: 'targets', role_name: 'root' },
      { repository_id: 'signet', role: 'targets', role_name: 'mirrors' },
      { repository_id: 'signet', role: 'targets', role_name: 'Bad' },
    ]) {
      expect(RegistryGetTufMetadataInputSchema.safeParse(payload).success, JSON.stringify(payload)).toBe(false);
    }

    for (const target_path of [
      '',
      '.hidden',
      '-leading',
      'nested//path',
      'nested/../escape',
      'nested/CON',
      '..',
      'a..b',
      'file.',
      'CON',
      'con.txt',
      'PRN.tar',
      'AUX',
      'nul.bin',
      'COM1',
      'com9.log',
      'LPT1',
      'lpt9.backup',
      'a'.repeat(201),
      'bad path',
      'bad\\path',
      'bad:path',
    ]) {
      expect(
        RegistryVerifyTufTargetInputSchema.safeParse({ repository_id: 'signet', target_path }).success,
        target_path,
      ).toBe(false);
      expect(
        RegistryGetTufTargetContentInputSchema.safeParse({ repository_id: 'signet', target_path })
          .success,
        target_path,
      ).toBe(false);
    }
    for (const payload of [
      {},
      { repository_id: 'Bad', target_path: 'skill.md' },
      { repository_id: 'signet' },
      { repository_id: 'signet', target_path: undefined },
    ]) {
      expect(
        RegistryGetTufTargetContentInputSchema.safeParse(payload).success,
        JSON.stringify(payload),
      ).toBe(false);
    }
  });

  it('parses valid output fixtures and rejects malformed outputs', () => {
    expect(RegistryGetTufStatusOutputSchema.safeParse(statusOutput).success).toBe(true);
    expect(
      RegistryGetTufStatusOutputSchema.safeParse({
        repository_id: 'signet',
        profile: 'signet-root-targets-v1',
        consistent_snapshot: false,
        root_valid: false,
        targets_valid: false,
        snapshot_valid: false,
        timestamp_valid: false,
        mirrors_valid: false,
        external_updater: {
          compatible: false,
          blockers: ['root_invalid'],
          metadata_base_path: '/v1/tuf/repositories/signet/repository/metadata/',
          target_base_path: '/v1/tuf/repositories/signet/repository/targets/',
          target_filename_style: 'logical_path',
        },
      }).success,
    ).toBe(true);
    expect(
      RegistryGetTufStatusOutputSchema.safeParse({
        ...statusOutput,
        snapshot: { ...targetsDetails, role: 'snapshot' },
        timestamp: { ...targetsDetails, role: 'timestamp', version: 3 },
        mirrors: { ...targetsDetails, role: 'mirrors', version: 4 },
        snapshot_valid: true,
        timestamp_valid: true,
        mirrors_valid: true,
      }).success,
    ).toBe(true);
    expect(RegistryGetTufMetadataOutputSchema.safeParse({ details: rootDetails, document: metadataDocument }).success).toBe(true);
    expect(
      RegistryGetTufMetadataOutputSchema.safeParse({ details: targetsDetails, document: metadataDocument }).success,
    ).toBe(true);
    expect(RegistryVerifyTufTargetOutputSchema.safeParse(verificationOutput).success).toBe(true);
    expect(
      RegistryVerifyTufTargetOutputSchema.safeParse({
        repository_id: 'signet',
        target_path: 'skill.md',
        valid: false,
        reason: 'TUF_REPOSITORY_NOT_BOOTSTRAPPED',
      }).success,
    ).toBe(true);
    expect(
      RegistryGetTufTargetContentOutputSchema.safeParse(targetContentOutput).success,
    ).toBe(true);
    for (const payload of [
      { ...targetContentOutput, target_sha256: 'bad' },
      { ...targetContentOutput, length: -1 },
      { ...targetContentOutput, document: [] },
      { ...targetContentOutput, target_path: '../escape' },
      { ...targetContentOutput, repository_id: 'Bad' },
    ]) {
      expect(
        RegistryGetTufTargetContentOutputSchema.safeParse(payload).success,
        JSON.stringify(payload),
      ).toBe(false);
    }

    expect(
      RegistryGetTufStatusOutputSchema.safeParse({ ...statusOutput, profile: 'other' }).success,
    ).toBe(false);
    expect(
      RegistryGetTufStatusOutputSchema.safeParse({ ...statusOutput, root_valid: 'yes' }).success,
    ).toBe(false);
    expect(
      RegistryGetTufStatusOutputSchema.safeParse({ ...statusOutput, snapshot_valid: 'yes' }).success,
    ).toBe(false);
    expect(
      RegistryGetTufStatusOutputSchema.safeParse({
        ...statusOutput,
        external_updater: { ...statusOutput.external_updater, compatible: 'yes' },
      }).success,
    ).toBe(false);
    expect(
      RegistryGetTufStatusOutputSchema.safeParse({
        ...statusOutput,
        external_updater: { ...statusOutput.external_updater, blockers: ['unknown_blocker'] },
      }).success,
    ).toBe(false);
    expect(
      RegistryGetTufStatusOutputSchema.safeParse({
        ...statusOutput,
        root: { ...rootDetails, document_sha256: 'bad' },
      }).success,
    ).toBe(false);
    expect(
      RegistryGetTufStatusOutputSchema.safeParse({
        ...statusOutput,
        targets: { ...targetsDetails, threshold: 0 },
      }).success,
    ).toBe(false);
    expect(
      RegistryGetTufStatusOutputSchema.safeParse({
        ...statusOutput,
        root: { ...rootDetails, length: -1 },
      }).success,
    ).toBe(false);
    expect(
      RegistryGetTufMetadataOutputSchema.safeParse({ details: rootDetails, document: [] }).success,
    ).toBe(false);
    expect(
      RegistryGetTufMetadataOutputSchema.safeParse({ details: rootDetails, document: null }).success,
    ).toBe(false);
    expect(
      RegistryGetTufMetadataOutputSchema.safeParse({ details: rootDetails, document: 'text' }).success,
    ).toBe(false);
    expect(
      RegistryVerifyTufTargetOutputSchema.safeParse({
        ...verificationOutput,
        target_path: '../escape',
      }).success,
    ).toBe(false);
    expect(
      RegistryVerifyTufTargetOutputSchema.safeParse({
        ...verificationOutput,
        artifact_digest_checks: [{ sha256: 'bad', valid: true }],
      }).success,
    ).toBe(false);
  });

  it('emits JSON Schema for every input and output schema', () => {
    const schemas = [
      RegistryGetTufStatusInputSchema,
      RegistryGetTufStatusOutputSchema,
      RegistryGetTufMetadataInputSchema,
      RegistryGetTufMetadataOutputSchema,
      RegistryGetTufTargetContentInputSchema,
      RegistryGetTufTargetContentOutputSchema,
      RegistryVerifyTufTargetInputSchema,
      RegistryVerifyTufTargetOutputSchema,
    ];
    for (const schema of schemas) {
      const json = z.toJSONSchema(schema);
      expect(json).toBeTypeOf('object');
      expect(json.type ?? json.anyOf).toBeDefined();
    }
    const metadataInputJson = z.toJSONSchema(RegistryGetTufMetadataInputSchema);
    expect(metadataInputJson.properties?.version).toMatchObject({
      type: 'integer',
      maximum: 2_147_483_647,
    });
    const verifyInputJson = z.toJSONSchema(RegistryVerifyTufTargetInputSchema);
    expect(verifyInputJson.properties?.target_path).toBeDefined();
    const targetContentInputJson = z.toJSONSchema(RegistryGetTufTargetContentInputSchema);
    expect(targetContentInputJson.properties?.target_path).toBeDefined();
  });
});

describe('TUF tool registry metadata', () => {
  it('registers four READ_ONLY version 1.0.0 tools ordered after governance and transparency log reads and before search', () => {
    const registry = ToolRegistry.buildDefault();
    const names = registry.list().map((tool) => tool.name);
    const attention = names.indexOf('registry.get_attention');
    const trustRootPosture = names.indexOf('registry.get_trust_root_posture');
    const witnessCoverage = names.indexOf('registry.get_witness_coverage');
    const governanceComparison = names.indexOf('registry.get_governance_transparency_comparison');
    const governanceLog = names.indexOf('registry.get_governance_log');
    const governanceLogProof = names.indexOf('registry.get_governance_log_proof');
    const governanceLogReplay = names.indexOf('registry.get_governance_log_replay');
    const listEvents = names.indexOf('registry.list_events');
    const listLogs = names.indexOf('registry.list_transparency_logs');
    const getLog = names.indexOf('registry.get_transparency_log');
    const getLogVerification = names.indexOf('registry.get_transparency_log_verification');
    const getLogTimeline = names.indexOf('registry.get_transparency_log_timeline');
    const recertificationQueue = names.indexOf('registry.get_recertification_queue');
    const listRevalidationJobs = names.indexOf('registry.list_revalidation_jobs');
    const getRevalidationJob = names.indexOf('registry.get_revalidation_job');
    const tufStatus = names.indexOf('registry.get_tuf_status');
    const tufMetadata = names.indexOf('registry.get_tuf_metadata');
    const tufTargetContent = names.indexOf('registry.get_tuf_target_content');
    const verifyTarget = names.indexOf('registry.verify_tuf_target');
    const search = names.indexOf('registry.search');

    expect(trustRootPosture).toBe(attention + 3);
    expect(witnessCoverage).toBe(trustRootPosture + 1);
    expect(governanceComparison).toBe(witnessCoverage + 1);
    expect(governanceLog).toBe(governanceComparison + 1);
    expect(governanceLogProof).toBe(governanceLog + 1);
    expect(governanceLogReplay).toBe(governanceLogProof + 1);
    expect(listEvents).toBe(governanceLogReplay + 1);
    expect(listLogs).toBe(listEvents + 1);
    expect(getLog).toBe(listLogs + 1);
    expect(getLogVerification).toBe(getLog + 1);
    expect(getLogTimeline).toBe(getLogVerification + 1);
    expect(recertificationQueue).toBe(getLogTimeline + 1);
    expect(listRevalidationJobs).toBe(recertificationQueue + 1);
    expect(getRevalidationJob).toBe(listRevalidationJobs + 1);
    expect(tufStatus).toBe(getRevalidationJob + 1);
    expect(tufMetadata).toBe(tufStatus + 1);
    expect(tufTargetContent).toBe(tufMetadata + 1);
    expect(verifyTarget).toBe(tufTargetContent + 1);
    expect(search).toBe(verifyTarget + 1);

    for (const name of [
      'registry.get_tuf_status',
      'registry.get_tuf_metadata',
      'registry.get_tuf_target_content',
      'registry.verify_tuf_target',
    ]) {
      const tool = registry.get(name);
      expect(tool, name).toBeDefined();
      expect(tool?.version, name).toBe('1.0.0');
      expect(tool?.risk_tier, name).toBe('READ_ONLY');
      const description = tool?.description.toLowerCase() ?? '';
      expect(description, name).toContain('read-only');
      expect(description, name).toContain('tuf');
      expect(description, name).toContain('no writes');
    }
  });
});

function makeTufConnector(tuf?: TufMetadataService) {
  const service = {} as RegistryService;
  return new RegistryServiceConnector(
    service,
    new RegistryReadGate(service, REGISTRY_READ_GATE_OFF),
    tuf,
  );
}

describe('RegistryServiceConnector TUF reads', () => {
  it('forwards get_tuf_status and returns the status unchanged', async () => {
    const getStatus = vi.fn(async () => statusOutput);
    const connector = makeTufConnector({ getStatus } as unknown as TufMetadataService);

    const out = await connector.getTufStatus({ repository_id: 'signet' }, ctx);

    expect(getStatus).toHaveBeenCalledTimes(1);
    expect(getStatus).toHaveBeenCalledWith('signet');
    expect(out).toBe(statusOutput);
  });

  it('forwards get_tuf_metadata with optional version omission and parses the JSON document', async () => {
    const getMetadata = vi.fn(async () => ({
      bytes: new TextEncoder().encode(JSON.stringify(metadataDocument)),
      text: JSON.stringify(metadataDocument),
      details: rootDetails,
    }));
    const connector = makeTufConnector({ getMetadata } as unknown as TufMetadataService);

    const latest = await connector.getTufMetadata(
      { repository_id: 'signet', role: 'root' },
      ctx,
    );
    expect(getMetadata).toHaveBeenLastCalledWith({ repository_id: 'signet', role: 'root' });
    expect(latest).toEqual({ details: rootDetails, document: metadataDocument });

    const versioned = await connector.getTufMetadata(
      { repository_id: 'signet', role: 'targets', version: 2 },
      ctx,
    );
    expect(getMetadata).toHaveBeenLastCalledWith({
      repository_id: 'signet',
      role: 'targets',
      version: 2,
    });
    expect(versioned.details).toBe(rootDetails);
    expect(versioned.document).toEqual(metadataDocument);

    const delegated = await connector.getTufMetadata(
      { repository_id: 'signet', role: 'targets', role_name: 'skill-targets', version: 3 },
      ctx,
    );
    expect(getMetadata).toHaveBeenLastCalledWith({
      repository_id: 'signet',
      role: 'targets',
      version: 3,
      role_name: 'skill-targets',
    });
    expect(delegated.details).toBe(rootDetails);
  });

  it('rejects a non-object metadata document as TUF_DOCUMENT_INVALID', async () => {
    for (const text of ['not-json', '[]', 'null']) {
      const connector = makeTufConnector({
        getMetadata: vi.fn(async () => ({ bytes: new Uint8Array(), text, details: rootDetails })),
      } as unknown as TufMetadataService);
      await expect(
        connector.getTufMetadata({ repository_id: 'signet', role: 'root' }, ctx),
        text,
      ).rejects.toMatchObject({
        code: 'TUF_DOCUMENT_INVALID',
        httpStatus: 400,
        safeMessage: 'TUF metadata document is invalid.',
      });
    }
  });

  it('forwards get_tuf_target_content and parses the JSON document', async () => {
    const getTargetBytes = vi.fn(async () => ({
      bytes: new TextEncoder().encode(targetContentText),
      text: targetContentText,
      target_sha256: SHA_A,
      length: targetContentText.length,
    }));
    const connector = makeTufConnector({ getTargetBytes } as unknown as TufMetadataService);

    await expect(
      connector.getTufTargetContent(
        { repository_id: 'signet', target_path: 'skill.md' },
        ctx,
      ),
    ).resolves.toEqual(targetContentOutput);
    expect(getTargetBytes).toHaveBeenCalledWith({
      repository_id: 'signet',
      target_path: 'skill.md',
    });
  });

  it('rejects a non-object target content document as TUF_DOCUMENT_INVALID', async () => {
    for (const text of ['not-json', '[]', 'null']) {
      const connector = makeTufConnector({
        getTargetBytes: vi.fn(async () => ({
          bytes: new Uint8Array(),
          text,
          target_sha256: SHA_A,
          length: 0,
        })),
      } as unknown as TufMetadataService);
      await expect(
        connector.getTufTargetContent(
          { repository_id: 'signet', target_path: 'skill.md' },
          ctx,
        ),
        text,
      ).rejects.toMatchObject({
        code: 'TUF_DOCUMENT_INVALID',
        httpStatus: 400,
        safeMessage: 'TUF target content document is invalid.',
      });
    }
  });

  it('forwards verify_tuf_target and preserves failed verdicts unchanged', async () => {
    const failedVerdict = {
      repository_id: 'signet',
      target_path: 'skill.md',
      valid: false,
      reason: 'TUF_REPOSITORY_NOT_BOOTSTRAPPED',
    };
    const verifyTarget = vi
      .fn()
      .mockResolvedValueOnce(verificationOutput)
      .mockResolvedValueOnce(failedVerdict);
    const connector = makeTufConnector({ verifyTarget } as unknown as TufMetadataService);

    const ok = await connector.verifyTufTarget(
      { repository_id: 'signet', target_path: 'skill.md' },
      ctx,
    );
    expect(verifyTarget).toHaveBeenLastCalledWith({
      repository_id: 'signet',
      target_path: 'skill.md',
    });
    expect(ok).toBe(verificationOutput);

    const failed = await connector.verifyTufTarget(
      { repository_id: 'signet', target_path: 'skill.md' },
      ctx,
    );
    expect(failed).toBe(failedVerdict);
  });

  it('fails explicitly with TUF_DISABLED when no TUF service is wired', async () => {
    const connector = makeTufConnector();
    await expect(
      connector.getTufStatus({ repository_id: 'signet' }, ctx),
    ).rejects.toMatchObject({
      code: ErrorCode.TufDisabled,
      httpStatus: 503,
      safeMessage: 'TUF metadata is not enabled.',
    });
    await expect(
      connector.getTufMetadata({ repository_id: 'signet', role: 'root' }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.TufDisabled, httpStatus: 503 });
    await expect(
      connector.getTufTargetContent(
        { repository_id: 'signet', target_path: 'skill.md' },
        ctx,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.TufDisabled, httpStatus: 503 });
    await expect(
      connector.verifyTufTarget({ repository_id: 'signet', target_path: 'skill.md' }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.TufDisabled, httpStatus: 503 });
  });

  const errorCases: Array<{
    coreCode: string;
    code: string;
    status: number;
    safeMessage: string;
  }> = [
    {
      coreCode: 'TUF_DISABLED',
      code: 'TUF_DISABLED',
      status: 503,
      safeMessage: 'TUF metadata is not enabled.',
    },
    {
      coreCode: 'TUF_BOOTSTRAP_NOT_CONFIGURED',
      code: 'TUF_BOOTSTRAP_NOT_CONFIGURED',
      status: 503,
      safeMessage: 'No out-of-band bootstrap root is configured for this repository.',
    },
    {
      coreCode: 'TUF_REPOSITORY_NOT_BOOTSTRAPPED',
      code: 'TUF_REPOSITORY_NOT_BOOTSTRAPPED',
      status: 503,
      safeMessage: 'TUF repository has not been bootstrapped.',
    },
    {
      coreCode: 'TUF_METADATA_NOT_FOUND',
      code: 'TUF_METADATA_NOT_FOUND',
      status: 404,
      safeMessage: 'TUF metadata version was not found.',
    },
    {
      coreCode: 'TUF_TARGET_NOT_FOUND',
      code: 'TUF_TARGET_NOT_FOUND',
      status: 404,
      safeMessage: 'TUF target was not found.',
    },
    {
      coreCode: 'TUF_METADATA_INVALID',
      code: 'TUF_METADATA_INVALID',
      status: 400,
      safeMessage: 'TUF metadata is invalid.',
    },
    {
      coreCode: 'TUF_DOCUMENT_INVALID',
      code: 'TUF_DOCUMENT_INVALID',
      status: 400,
      safeMessage: 'TUF metadata document is invalid.',
    },
    {
      coreCode: 'TUF_REPOSITORY_INVALID',
      code: 'TUF_REPOSITORY_INVALID',
      status: 400,
      safeMessage: 'Invalid TUF repository ID.',
    },
    {
      coreCode: 'TUF_STATE_INVALID',
      code: 'TUF_STATE_INVALID',
      status: 500,
      safeMessage: 'TUF repository state is invalid.',
    },
    {
      coreCode: 'TUF_ROOT_EXPIRED',
      code: 'TUF_ROOT_EXPIRED',
      status: 409,
      safeMessage: 'The current TUF root metadata is expired.',
    },
    {
      coreCode: 'TUF_METADATA_EXPIRED',
      code: 'TUF_METADATA_EXPIRED',
      status: 409,
      safeMessage: 'TUF metadata has expired.',
    },
    {
      coreCode: 'TUF_THRESHOLD_NOT_MET',
      code: 'TUF_THRESHOLD_NOT_MET',
      status: 409,
      safeMessage: 'TUF signature threshold was not met.',
    },
    {
      coreCode: 'TUF_PQC_THRESHOLD_NOT_MET',
      code: 'TUF_PQC_THRESHOLD_NOT_MET',
      status: 409,
      safeMessage: 'TUF signature threshold was not met by valid ML-DSA (FIPS 204) signatures.',
    },
    {
      coreCode: 'TUF_TARGETS_ROOT_MISMATCH',
      code: 'TUF_TARGETS_ROOT_MISMATCH',
      status: 409,
      safeMessage: 'TUF targets metadata is not bound to the current root.',
    },
    {
      coreCode: 'TUF_ARTIFACT_DIGEST_MISMATCH',
      code: 'TUF_ARTIFACT_DIGEST_MISMATCH',
      status: 409,
      safeMessage: 'TUF metadata failed digest verification.',
    },
    {
      coreCode: 'TUF_TARGETS_REPOSITORY_MISMATCH',
      code: 'TUF_TARGETS_REPOSITORY_MISMATCH',
      status: 400,
      safeMessage: 'TUF target belongs to a different repository.',
    },
    {
      coreCode: 'TUF_PUBLICATION_BINDING_INVALID',
      code: 'TUF_PUBLICATION_BINDING_INVALID',
      status: 409,
      safeMessage: 'TUF target publication binding is invalid.',
    },
    {
      coreCode: 'TUF_TARGET_DIGEST_MISMATCH',
      code: 'TUF_TARGET_DIGEST_MISMATCH',
      status: 409,
      safeMessage: 'TUF target digest does not match signed metadata.',
    },
    {
      coreCode: 'TUF_TARGET_LENGTH_MISMATCH',
      code: 'TUF_TARGET_LENGTH_MISMATCH',
      status: 409,
      safeMessage: 'TUF target length does not match signed metadata.',
    },
    {
      coreCode: 'TUF_SNAPSHOT_META_INVALID',
      code: 'TUF_SNAPSHOT_META_INVALID',
      status: 400,
      safeMessage: 'TUF snapshot metadata is invalid.',
    },
    {
      coreCode: 'TUF_SNAPSHOT_TARGETS_MISMATCH',
      code: 'TUF_SNAPSHOT_TARGETS_MISMATCH',
      status: 409,
      safeMessage: 'TUF snapshot metadata is not bound to the current targets.',
    },
    {
      coreCode: 'TUF_TIMESTAMP_METADATA_NOT_FOUND',
      code: 'TUF_TIMESTAMP_METADATA_NOT_FOUND',
      status: 404,
      safeMessage: 'TUF timestamp metadata was not found.',
    },
    {
      coreCode: 'TUF_MIRRORS_METADATA_INVALID',
      code: 'TUF_MIRRORS_METADATA_INVALID',
      status: 400,
      safeMessage: 'TUF mirrors metadata is invalid.',
    },
    {
      coreCode: 'TUF_MIRROR_INVALID',
      code: 'TUF_MIRROR_INVALID',
      status: 400,
      safeMessage: 'TUF mirror entry is invalid.',
    },
    {
      coreCode: 'TUF_MIRRORS_COUNT_EXCEEDED',
      code: 'TUF_MIRRORS_COUNT_EXCEEDED',
      status: 400,
      safeMessage: 'TUF mirrors metadata exceeds the mirror limit.',
    },
    {
      coreCode: 'TUF_MIRRORS_ROOT_MISMATCH',
      code: 'TUF_MIRRORS_ROOT_MISMATCH',
      status: 409,
      safeMessage: 'TUF mirrors metadata is not bound to the current root.',
    },
    {
      coreCode: 'TUF_MIRRORS_EXPIRY_INVALID',
      code: 'TUF_MIRRORS_EXPIRY_INVALID',
      status: 409,
      safeMessage: 'TUF mirrors metadata has invalid expiry.',
    },
    {
      coreCode: 'TUF_MIRRORS_ROLE_NOT_CONFIGURED',
      code: 'TUF_MIRRORS_ROLE_NOT_CONFIGURED',
      status: 409,
      safeMessage: 'Current TUF root does not configure a mirrors role.',
    },
  ];

  it('maps expected RegistryCoreError codes to explicit safe DomainErrors across all four methods', async () => {
    for (const testCase of errorCases) {
      const error = new RegistryCoreError(testCase.coreCode, 'raw detail');
      const statusConnector = makeTufConnector({
        getStatus: vi.fn(async () => {
          throw error;
        }),
      } as unknown as TufMetadataService);
      await expect(
        statusConnector.getTufStatus({ repository_id: 'signet' }, ctx),
        `${testCase.coreCode} status`,
      ).rejects.toMatchObject({
        code: testCase.code,
        httpStatus: testCase.status,
        safeMessage: testCase.safeMessage,
      });

      const metadataConnector = makeTufConnector({
        getMetadata: vi.fn(async () => {
          throw error;
        }),
      } as unknown as TufMetadataService);
      await expect(
        metadataConnector.getTufMetadata({ repository_id: 'signet', role: 'root' }, ctx),
        `${testCase.coreCode} metadata`,
      ).rejects.toMatchObject({
        code: testCase.code,
        httpStatus: testCase.status,
        safeMessage: testCase.safeMessage,
      });

      const targetConnector = makeTufConnector({
        getTargetBytes: vi.fn(async () => {
          throw error;
        }),
      } as unknown as TufMetadataService);
      await expect(
        targetConnector.getTufTargetContent(
          { repository_id: 'signet', target_path: 'skill.md' },
          ctx,
        ),
        `${testCase.coreCode} target content`,
      ).rejects.toMatchObject({
        code: testCase.code,
        httpStatus: testCase.status,
        safeMessage:
          testCase.coreCode === 'TUF_DOCUMENT_INVALID'
            ? 'TUF target content document is invalid.'
            : testCase.safeMessage,
      });

      const verifyConnector = makeTufConnector({
        verifyTarget: vi.fn(async () => {
          throw error;
        }),
      } as unknown as TufMetadataService);
      await expect(
        verifyConnector.verifyTufTarget({ repository_id: 'signet', target_path: 'skill.md' }, ctx),
        `${testCase.coreCode} verify`,
      ).rejects.toMatchObject({
        code: testCase.code,
        httpStatus: testCase.status,
        safeMessage: testCase.safeMessage,
      });
    }
  });

  it('rethrows unmapped RegistryCoreError codes and unknown errors unchanged', async () => {
    for (const error of [
      new RegistryCoreError('TUF_SOMETHING_ELSE', 'boom'),
      new RegistryCoreError('SOMETHING_ELSE', 'boom'),
      new Error('unexpected'),
    ]) {
      const connector = makeTufConnector({
        getStatus: vi.fn(async () => {
          throw error;
        }),
      } as unknown as TufMetadataService);
      await expect(
        connector.getTufStatus({ repository_id: 'signet' }, ctx),
      ).rejects.toBe(error);

      const targetConnector = makeTufConnector({
        getTargetBytes: vi.fn(async () => {
          throw error;
        }),
      } as unknown as TufMetadataService);
      await expect(
        targetConnector.getTufTargetContent(
          { repository_id: 'signet', target_path: 'skill.md' },
          ctx,
        ),
      ).rejects.toBe(error);
    }
  });
});

describe('InMemoryRegistryConnector TUF reads', () => {
  it('fails explicitly with TUF_DISABLED because TUF is not configured', async () => {
    const graph = new InMemoryGraphStore();
    const service = {} as RegistryService;
    const connector = new InMemoryRegistryConnector(
      { graph, cas: {} as unknown as ArtifactStore },
      new RegistryReadGate(service, REGISTRY_READ_GATE_OFF),
    );
    await expect(
      connector.getTufStatus({ repository_id: 'signet' }, ctx),
    ).rejects.toBeInstanceOf(DomainError);
    await expect(
      connector.getTufStatus({ repository_id: 'signet' }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.TufDisabled, httpStatus: 503 });
    await expect(
      connector.getTufTargetContent(
        { repository_id: 'signet', target_path: 'skill.md' },
        ctx,
      ),
    ).rejects.toMatchObject({ code: ErrorCode.TufDisabled, httpStatus: 503 });
    await expect(
      connector.verifyTufTarget({ repository_id: 'signet', target_path: 'skill.md' }, ctx),
    ).rejects.toMatchObject({ code: ErrorCode.TufDisabled, httpStatus: 503 });
  });
});

describe('TUF env configuration', () => {
  const baseEnv = {
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
  };

  it('defaults to TUF disabled with an empty bootstrap map', () => {
    const env = loadEnv(baseEnv);
    expect(env.TUF_ENABLED).toBe(false);
    expect(env.TUF_REQUIRE_PQC).toBe(true);
    expect(env.TUF_ROOT_BOOTSTRAP).toBe('{}');
  });

  it('accepts TUF_ENABLED=true with a valid bootstrap root map', () => {
    const env = loadEnv({
      ...baseEnv,
      TUF_ENABLED: 'true',
      TUF_ROOT_BOOTSTRAP: JSON.stringify({ signet: SHA_A }),
    });
    expect(env.TUF_ENABLED).toBe(true);
    expect(env.TUF_REQUIRE_PQC).toBe(true);
    expect(env.TUF_ROOT_BOOTSTRAP).toBe(JSON.stringify({ signet: SHA_A }));
  });

  it('defaults TUF_REQUIRE_PQC to true, supports explicit opt-out, and rejects invalid values', () => {
    expect(loadEnv({ ...baseEnv, TUF_REQUIRE_PQC: 'true' }).TUF_REQUIRE_PQC).toBe(true);
    expect(() =>
      loadEnv({
        ...baseEnv,
        TUF_ENABLED: 'true',
        TUF_REQUIRE_PQC: 'yes',
        TUF_ROOT_BOOTSTRAP: JSON.stringify({ signet: SHA_A }),
      }),
    ).toThrow();
    const optOut = loadEnv({
      ...baseEnv,
      TUF_ENABLED: 'true',
      TUF_REQUIRE_PQC: 'false',
      TUF_ROOT_BOOTSTRAP: JSON.stringify({ signet: SHA_A }),
    });
    expect(optOut.TUF_REQUIRE_PQC).toBe(false);
  });

  it('rejects TUF_ENABLED=true without a bootstrap entry and invalid bootstrap config', () => {
    expect(() => loadEnv({ ...baseEnv, TUF_ENABLED: 'true' })).toThrow(
      'TUF_ENABLED=true requires at least one TUF_ROOT_BOOTSTRAP entry.',
    );
    expect(() =>
      loadEnv({ ...baseEnv, TUF_ENABLED: 'true', TUF_ROOT_BOOTSTRAP: '{}' }),
    ).toThrow('TUF_ENABLED=true requires at least one TUF_ROOT_BOOTSTRAP entry.');
    expect(() => loadEnv({ ...baseEnv, TUF_ROOT_BOOTSTRAP: 'not-json' })).toThrow(
      'TUF_ROOT_BOOTSTRAP must be a JSON object mapping repository IDs to root SHA-256 digests.',
    );
    expect(() =>
      loadEnv({ ...baseEnv, TUF_ROOT_BOOTSTRAP: JSON.stringify({ Bad: SHA_A }) }),
    ).toThrow('TUF_ROOT_BOOTSTRAP contains an invalid repository ID or root SHA-256 digest.');
  });
});

function makeExecuteUseCase(overrides: {
  policy?: PolicyService;
  connector?: Partial<RegistryConnector>;
  audit?: AuditPublisher;
}) {
  const connector = {
    listAgents: vi.fn(),
    getAgent: vi.fn(),
    getAgentGateHints: vi.fn(),
    listSkills: vi.fn(),
    getSkill: vi.fn(),
    getSkillGateHints: vi.fn(),
    listAgentVersions: vi.fn(),
    getActiveAgentVersion: vi.fn(),
    listSkillVersions: vi.fn(),
    getSkillVersion: vi.fn(),
    getActiveSkillVersion: vi.fn(),
    listCommits: vi.fn(),
    getCommit: vi.fn(),
    getCommitDiff: vi.fn(),
    getCommitAncestry: vi.fn(),
    getPointerTimeline: vi.fn(),
    getCommitDescendants: vi.fn(),
    getCommitMergeBase: vi.fn(),
    getCommitRange: vi.fn(),
    listRefs: vi.fn(),
    getRef: vi.fn(),
    listRefHistory: vi.fn(),
    listTags: vi.fn(),
    getTag: vi.fn(),
    listWorkspaces: vi.fn(),
    getWorkspace: vi.fn(),
    listWorkspaceHistory: vi.fn(),
    listArtifactManifests: vi.fn(),
    getArtifactManifest: vi.fn(),
    getArtifactManifestDiff: vi.fn(),
    listRetentionRoots: vi.fn(),
    analyzeRetentionRoot: vi.fn(),
    previewGcPlan: vi.fn(),
    listGcJobs: vi.fn(),
    getGcJob: vi.fn(),
    listGcJobExecutions: vi.fn(),
    getGcJobReclamationPreview: vi.fn(),
    listGcJobReclamations: vi.fn(),
    listGcJobReclamationApprovals: vi.fn(),
    getArtifact: vi.fn(),
    getArtifactRetention: vi.fn(),
    getProvenance: vi.fn(),
    getGraphSubgraph: vi.fn(),
    listTasks: vi.fn(),
    getTask: vi.fn(),
    verifyPublication: vi.fn(),
    getAttestations: vi.fn(),
    listAdvisories: vi.fn(),
    getAdvisory: vi.fn(),
    listPolicyPackages: vi.fn(),
    getPolicyPackage: vi.fn(),
    simulatePolicyPackage: vi.fn(),
    listOntologyPackages: vi.fn(),
    getOntologyPackage: vi.fn(),
    listDeFactoTerms: vi.fn(),
    getDeFactoTermsAnalysis: vi.fn(),
    getUsageSignal: vi.fn(),
    getUsageFeedback: vi.fn(),
    getOntologyCurrent: vi.fn(),
    getOntologyDrift: vi.fn(),
    getOntologyImpact: vi.fn(),
    getPublishedOntologyImpact: vi.fn(),
    getLatestPublishedOntologyImpact: vi.fn(),
    listPendingReviews: vi.fn(),
    getAttention: vi.fn(),
    listPublicKeys: vi.fn(),
    getPublicKey: vi.fn(),
    getTrustRootPosture: vi.fn(),
    getWitnessCoverage: vi.fn(),
    getGovernanceTransparencyComparison: vi.fn(),
    getGovernanceLog: vi.fn(),
    getGovernanceLogProof: vi.fn(),
    getGovernanceLogReplay: vi.fn(),
    listEvents: vi.fn(),
    listTransparencyLogs: vi.fn(),
    getTransparencyLog: vi.fn(),
    getTransparencyLogVerification: vi.fn(),
    getTransparencyLogTimeline: vi.fn(),
    getRecertificationQueue: vi.fn(),
    listRevalidationJobs: vi.fn(),
    getRevalidationJob: vi.fn(),
    getTufStatus: vi.fn(),
    getTufMetadata: vi.fn(),
    getTufTargetContent: vi.fn(),
    verifyTufTarget: vi.fn(),
    search: vi.fn(),
    ...overrides.connector,
  } satisfies RegistryConnector;
  const audit =
    overrides.audit ??
    ({
      publishToolExecution: vi.fn(),
      publishAuthEvent: vi.fn(),
    } satisfies AuditPublisher);
  const policy =
    overrides.policy ??
    ({
      evaluate: vi.fn(async () => ({
        effect: 'allow' as const,
        reason: 'ok',
        limits_applied: { max_rows: 50, timeout_ms: 15_000, max_output_bytes: 65_536 },
      })),
    } satisfies PolicyService);
  const cognitive = {
    shape: vi.fn(async ({ result }: { result: unknown }) => ({
      result,
      summarized: false,
      estimated_tokens: 0,
    })),
  } satisfies CognitiveService;
  const useCase = new ExecuteToolUseCase({
    registry: ToolRegistry.buildDefault(),
    policy,
    warehouse: {} as unknown as WarehouseConnector,
    registryConnector: connector,
    audit,
    cognitive,
  });
  return { useCase, connector, audit, policy };
}

describe('ExecuteToolUseCase TUF dispatch', () => {
  it.each([
    {
      tool_name: 'registry.get_tuf_status',
      raw_input: { repository_id: 'signet' },
      method: 'getTufStatus' as const,
      result: statusOutput,
    },
    {
      tool_name: 'registry.get_tuf_metadata',
      raw_input: { repository_id: 'signet', role: 'root', version: 1 },
      method: 'getTufMetadata' as const,
      result: { details: rootDetails, document: metadataDocument },
    },
    {
      tool_name: 'registry.get_tuf_target_content',
      raw_input: { repository_id: 'signet', target_path: 'skill.md' },
      method: 'getTufTargetContent' as const,
      result: targetContentOutput,
    },
    {
      tool_name: 'registry.verify_tuf_target',
      raw_input: { repository_id: 'signet', target_path: 'skill.md' },
      method: 'verifyTufTarget' as const,
      result: verificationOutput,
    },
  ])('dispatches $tool_name and audits', async ({ tool_name, raw_input, method, result }) => {
    const handler = vi.fn(async () => result);
    const { useCase, audit } = makeExecuteUseCase({
      connector: { [method]: handler } as Partial<RegistryConnector>,
    });

    const res = await useCase.execute({
      tool_name,
      principal: anonymousPrincipal,
      raw_input,
      ctx,
    });

    expect(res.error).toBeNull();
    expect(res.result).toEqual(result);
    expect(handler).toHaveBeenCalledTimes(1);
    expect(handler).toHaveBeenCalledWith(raw_input, ctx);
    expect(audit.publishToolExecution).toHaveBeenCalledTimes(1);
    expect(audit.publishToolExecution).toHaveBeenCalledWith(
      expect.objectContaining({ tool_name, tool_version: '1.0.0' }),
    );
  });

  it('rejects invalid TUF inputs before policy/connector/audit', async () => {
    for (const request of [
      { tool_name: 'registry.get_tuf_status', raw_input: { repository_id: 'Bad' } },
      { tool_name: 'registry.get_tuf_status', raw_input: {} },
      {
        tool_name: 'registry.get_tuf_metadata',
        raw_input: { repository_id: 'signet', role: 'mirror' },
      },
      {
        tool_name: 'registry.get_tuf_metadata',
        raw_input: { repository_id: 'signet', role: 'root', version: 0 },
      },
      {
        tool_name: 'registry.get_tuf_metadata',
        raw_input: { repository_id: 'signet', role: 'root', version: 2_147_483_648 },
      },
      {
        tool_name: 'registry.get_tuf_target_content',
        raw_input: { repository_id: 'signet', target_path: '../escape' },
      },
      {
        tool_name: 'registry.get_tuf_target_content',
        raw_input: { repository_id: 'Bad', target_path: 'skill.md' },
      },
      {
        tool_name: 'registry.get_tuf_target_content',
        raw_input: { repository_id: 'signet' },
      },
      {
        tool_name: 'registry.verify_tuf_target',
        raw_input: { repository_id: 'signet', target_path: '../escape' },
      },
      {
        tool_name: 'registry.verify_tuf_target',
        raw_input: { repository_id: 'signet', target_path: 'CON' },
      },
      {
        tool_name: 'registry.verify_tuf_target',
        raw_input: { repository_id: 'signet', target_path: 'file.' },
      },
      {
        tool_name: 'registry.verify_tuf_target',
        raw_input: { repository_id: 'signet', target_path: 'a//b' },
      },
      {
        tool_name: 'registry.verify_tuf_target',
        raw_input: { repository_id: 'signet', target_path: 'a'.repeat(201) },
      },
    ]) {
      const { useCase, connector, policy, audit } = makeExecuteUseCase({});
      await expect(
        useCase.execute({
          tool_name: request.tool_name,
          principal: anonymousPrincipal,
          raw_input: request.raw_input,
          ctx,
        }),
        JSON.stringify(request),
      ).rejects.toMatchObject({ code: ErrorCode.ValidationError });
      expect(policy.evaluate).not.toHaveBeenCalled();
      expect(audit.publishToolExecution).not.toHaveBeenCalled();
      expect(connector.getTufStatus).not.toHaveBeenCalled();
      expect(connector.getTufMetadata).not.toHaveBeenCalled();
      expect(connector.getTufTargetContent).not.toHaveBeenCalled();
      expect(connector.verifyTufTarget).not.toHaveBeenCalled();
    }
  });

  it('surfaces TUF DomainErrors safely and audits the failure', async () => {
    const { useCase, audit } = makeExecuteUseCase({
      connector: {
        getTufStatus: vi.fn(async () => {
          throw new DomainError({
            code: ErrorCode.TufDisabled,
            httpStatus: 503,
            safeMessage: 'TUF metadata is not enabled.',
          });
        }),
      },
    });

    const res = await useCase.execute({
      tool_name: 'registry.get_tuf_status',
      principal: anonymousPrincipal,
      raw_input: { repository_id: 'signet' },
      ctx,
    });

    expect(res.result).toBeNull();
    expect(res.error).toEqual({
      code: ErrorCode.TufDisabled,
      message: 'TUF metadata is not enabled.',
    });
    expect(audit.publishToolExecution).toHaveBeenCalledWith(
      expect.objectContaining({
        tool_name: 'registry.get_tuf_status',
        error_code: ErrorCode.TufDisabled,
      }),
    );
  });
});
