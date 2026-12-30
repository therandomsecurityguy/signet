import { readFileSync } from 'node:fs';
import * as path from 'node:path';

import { describe, expect, it } from 'vitest';
import {
  createHash,
  createPrivateKey,
  generateKeyPairSync,
  sign as signBytes,
  type KeyObject,
} from 'node:crypto';

import { buildAppDependencies } from '../../src/app/dependencies.js';
import { buildApp } from '../../src/app/server.js';
import { loadEnv } from '../../src/infrastructure/config/env.js';
import { canonicalJsonString } from '../../../../service/registry/application/services/canonical-json.js';
import {
  CreateGcJobInputSchema,
  SubmitGcJobReclamationApprovalInputSchema,
} from '../../src/contracts/time-aware/gc-jobs.js';
import {
  CreatePolicyPackageInputSchema,
  PolicyPackageDetailsSchema,
} from '../../src/contracts/policy-packages.js';

const POLICY_SHAPES = {
  shapes: [
    {
      id: 'policy/gc-governance-shape',
      target: { entity_type: 'SKILL_VERSION' },
      properties: [
        {
          path: 'description',
          minCount: 1,
          maxCount: 1,
          datatype: 'string',
          message: 'description_required_by_policy',
        },
      ],
    },
  ],
};

const KEYLESS_FIXTURES = path.resolve('tests/fixtures/keyless');
const KEYLESS_RELEASE_IDENTITY =
  'https://github.com/therandomsecurityguy/signet/.github/workflows/release.yaml@refs/tags/v0.1.28';
const KEYLESS_EMAIL_IDENTITY = 'release-bot@example.com';
const KEYLESS_OIDC_ISSUER = 'https://token.actions.githubusercontent.com';
const KEYLESS_ENV = {
  KEYLESS_TRUSTED_ROOTS: `${KEYLESS_FIXTURES}/intermediate.pem,${KEYLESS_FIXTURES}/root.pem`,
  KEYLESS_ALLOWED_ISSUERS: KEYLESS_OIDC_ISSUER,
  KEYLESS_ALLOWED_SUBJECTS:
    '^https://github\\.com/therandomsecurityguy/signet/|^release-bot@example\\.com$',
};

async function buildTestApp(overrides: NodeJS.ProcessEnv = {}) {
  const env = loadEnv({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    DATABASE_URL: ':memory:',
    REGISTRY_GRAPH_BACKEND: 'memory',
    TIME_AWARE_GRAPH_BACKEND: 'memory',
    ...overrides,
  });
  const deps = buildAppDependencies(env);
  await deps.ready();
  const { token } = await deps.apiKeys.create({ owner_label: 'GC Governance Writer' });
  return { app: buildApp(deps), deps, token };
}

function authHeaders(token: string) {
  return { 'content-type': 'application/json', Authorization: `Bearer ${token}` };
}

async function registerKey(app: ReturnType<typeof buildApp>, token: string, keyRef: string) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const res = await app.request('/v1/public-keys', {
    method: 'POST',
    headers: authHeaders(token),
    body: JSON.stringify({
      key_ref: keyRef,
      algorithm: 'ed25519',
      public_key_pem: publicKeyPem,
    }),
  });
  expect(res.status, await res.clone().text()).toBe(201);
  return { privateKey, publicKeyPem };
}

function approvalSignature(input: {
  job_id: string;
  author: string;
  decision: 'approved' | 'rejected';
  expected_execution_version: number;
  expected_plan_digest: string;
  note?: string;
}, privateKey: KeyObject, keyRef: string) {
  const payload = canonicalJsonString({
    type: 'signet.gc-reclamation-approval.v1',
    job_id: input.job_id,
    author: input.author,
    decision: input.decision,
    expected_execution_version: input.expected_execution_version,
    expected_plan_digest: input.expected_plan_digest,
    ...(input.note !== undefined ? { note: input.note } : {}),
  });
  const signature = signBytes(null, Buffer.from(payload, 'utf8'), privateKey).toString('base64');
  return { key_ref: keyRef, algorithm: 'ed25519', signature: `base64:${signature}` };
}

function approvalPayload(input: {
  job_id: string;
  author: string;
  decision: 'approved' | 'rejected';
  expected_execution_version: number;
  expected_plan_digest: string;
  note?: string;
}): string {
  return canonicalJsonString({
    type: 'signet.gc-reclamation-approval.v1',
    job_id: input.job_id,
    author: input.author,
    decision: input.decision,
    expected_execution_version: input.expected_execution_version,
    expected_plan_digest: input.expected_plan_digest,
    ...(input.note !== undefined ? { note: input.note } : {}),
  });
}

function keylessFixturePem(name: string): string {
  return readFileSync(path.join(KEYLESS_FIXTURES, `${name}.pem`), 'utf8');
}

function keylessCertDerBase64(name: string): string {
  return Buffer.from(
    keylessFixturePem(name)
      .replace(/-----(BEGIN|END) CERTIFICATE-----/g, '')
      .replace(/\s+/g, ''),
    'base64',
  ).toString('base64');
}

function keylessApprovalSignatureBundle(
  leafName: string,
  signedBytes: Buffer,
): Record<string, unknown> {
  const digest = createHash('sha256').update(signedBytes).digest('base64');
  const signature = signBytes(
    'sha256',
    signedBytes,
    createPrivateKey(keylessFixturePem(`${leafName}-key`)),
  ).toString('base64');
  return {
    mediaType: 'application/vnd.dev.sigstore.bundle.v0.3+json',
    verificationMaterial: {
      certificate: { rawBytes: keylessCertDerBase64(leafName) },
      tlogEntries: [],
    },
    messageSignature: {
      messageDigest: { algorithm: 'SHA2_256', digest },
      signature,
    },
  };
}

async function createExecutedApprovalJob(
  app: ReturnType<typeof buildApp>,
  token: string,
  input: {
    jobId: string;
    rootId: string;
    quorum?: number;
    policyVersion?: string;
    requireSignatures?: boolean;
  },
) {
  const headers = authHeaders(token);
  const root = await app.request('/v1/time-aware/retention-roots', {
    method: 'POST',
    headers,
    body: JSON.stringify({ root_id: input.rootId, root_kind: 'release' }),
  });
  expect(root.status, await root.clone().text()).toBe(201);
  const created = await app.request('/v1/time-aware/gc-jobs', {
    method: 'POST',
    headers,
    body: JSON.stringify({
      job_id: input.jobId,
      author: 'alice',
      retention_root_ids: [input.rootId],
      reclamation_approval_required: true,
      ...(input.quorum !== undefined ? { reclamation_approval_quorum: input.quorum } : {}),
      ...(input.policyVersion !== undefined
        ? { reclamation_approval_policy_version: input.policyVersion }
        : {}),
      ...(input.requireSignatures !== undefined
        ? { reclamation_approval_require_signatures: input.requireSignatures }
        : {}),
    }),
  });
  expect(created.status, await created.clone().text()).toBe(201);
  const executed = await app.request(`/v1/time-aware/gc-jobs/${input.jobId}/execute`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ author: 'alice' }),
  });
  expect(executed.status, await executed.clone().text()).toBe(200);
  const preview = (await (
    await app.request(`/v1/time-aware/gc-jobs/${input.jobId}/reclamation-preview`)
  ).json()) as { plan_digest: string };
  return { plan_digest: preview.plan_digest };
}

describe('GC reclamation governance', () => {
  it('validates policy-package reclamation rules and signed approval contracts', () => {
    expect(
      CreatePolicyPackageInputSchema.safeParse({
        policy_version: 'gc-policy/v1',
        author: 'pablo',
        shapes: POLICY_SHAPES,
        reclamation_approval: {
          quorum: 2,
          require_signed_approvals: true,
          allowed_approver_key_refs: ['kms://gc/bob', 'kms://gc/carol'],
        },
      }).success,
    ).toBe(true);
    for (const rule of [
      { quorum: 0 },
      { quorum: 11 },
      { quorum: 1, extra: true },
      { quorum: 1, require_signed_approvals: 'yes' },
      { quorum: 1, allowed_approver_key_refs: ['kms://gc/bob'] },
      {
        quorum: 1,
        require_signed_approvals: true,
        allowed_approver_key_refs: [],
      },
      {
        quorum: 1,
        require_signed_approvals: true,
        allowed_approver_key_refs: ['kms://gc/bob', 'kms://gc/bob'],
      },
      {
        quorum: 1,
        require_signed_approvals: true,
        allowed_approver_key_refs: [''],
      },
    ]) {
      expect(
        CreatePolicyPackageInputSchema.safeParse({
          policy_version: 'gc-policy/bad',
          author: 'pablo',
          shapes: POLICY_SHAPES,
          reclamation_approval: rule,
        }).success,
        JSON.stringify(rule),
      ).toBe(false);
    }
    expect(
      PolicyPackageDetailsSchema.safeParse({
        artifact_urn: 'urn:sg:artifact:sha256:' + 'a'.repeat(64),
        sha256: 'a'.repeat(64),
        policy_version: 'gc-policy/v1',
        created_by: 'pablo',
        created_at: '2026-01-01T00:00:00Z',
        shapes_format: 'legacy-json-v1',
        shapes: POLICY_SHAPES,
        gates: null,
        reclamation_approval: {
          quorum: 2,
          require_signed_approvals: true,
          allowed_approver_key_refs: ['kms://gc/bob'],
        },
        recertification_renewal: null,
      }).success,
    ).toBe(true);

    expect(
      CreateGcJobInputSchema.safeParse({
        job_id: 'job',
        author: 'pablo',
        retention_root_ids: ['root'],
        reclamation_approval_policy_version: 'gc-policy/v1',
      }).success,
    ).toBe(true);
    expect(
      CreateGcJobInputSchema.safeParse({
        job_id: 'job',
        author: 'pablo',
        retention_root_ids: ['root'],
        reclamation_approval_require_signatures: true,
      }).success,
    ).toBe(true);
    expect(
      CreateGcJobInputSchema.safeParse({
        job_id: 'job',
        author: 'pablo',
        retention_root_ids: ['root'],
        reclamation_approval_policy_version: 'x'.repeat(201),
      }).success,
    ).toBe(false);
    expect(
      SubmitGcJobReclamationApprovalInputSchema.safeParse({
        author: 'bob',
        decision: 'approved',
        expected_execution_version: 1,
        expected_plan_digest: 'a'.repeat(64),
        signature: {
          key_ref: 'kms://gc/bob',
          algorithm: 'ed25519',
          signature: 'base64:AAAA',
        },
      }).success,
    ).toBe(true);
    expect(
      SubmitGcJobReclamationApprovalInputSchema.safeParse({
        author: 'bob',
        decision: 'approved',
        expected_execution_version: 1,
        expected_plan_digest: 'a'.repeat(64),
        signature: { keyless_bundle: { mediaType: 'application/json' } },
      }).success,
    ).toBe(true);
    expect(
      SubmitGcJobReclamationApprovalInputSchema.safeParse({
        author: 'bob',
        decision: 'approved',
        expected_execution_version: 1,
        expected_plan_digest: 'a'.repeat(64),
        signature: {
          key_ref: 'kms://gc/bob',
          algorithm: 'ed25519',
          signature: 'base64:AAAA',
          extra: true,
        },
      }).success,
    ).toBe(false);
    expect(
      SubmitGcJobReclamationApprovalInputSchema.safeParse({
        author: 'bob',
        decision: 'approved',
        expected_execution_version: 1,
        expected_plan_digest: 'a'.repeat(64),
        signature: {
          keyless_bundle: { mediaType: 'application/json' },
          key_ref: 'kms://gc/bob',
        },
      }).success,
    ).toBe(false);
  });

  it('binds a policy package rule to a GC job and gates reclamation on signed approvals', async () => {
    const { app, token } = await buildTestApp();
    const headers = authHeaders(token);
    const bobKey = await registerKey(app, token, 'kms://gc/bob');
    const carolKey = await registerKey(app, token, 'kms://gc/carol');
    const otherKey = await registerKey(app, token, 'kms://gc/other');

    const packageBody = {
      policy_version: 'gc-policy/governed/v1',
      author: 'pablo',
      description: 'two signed reclamation approvals',
      shapes: POLICY_SHAPES,
      reclamation_approval: {
        quorum: 2,
        require_signed_approvals: true,
        allowed_approver_key_refs: ['kms://gc/carol', 'kms://gc/bob'],
      },
    };
    const packageCreated = await app.request('/v1/policy-packages', {
      method: 'POST',
      headers,
      body: JSON.stringify(packageBody),
    });
    expect(packageCreated.status, await packageCreated.clone().text()).toBe(201);
    const packagePayload = (await packageCreated.json()) as {
      policy_package: {
        policy_version: string;
        sha256: string;
        reclamation_approval: {
          quorum: number;
          require_signed_approvals: boolean;
          allowed_approver_key_refs?: string[];
        } | null;
      };
      created: boolean;
    };
    expect(packagePayload).toMatchObject({
      created: true,
      policy_package: {
        policy_version: 'gc-policy/governed/v1',
        reclamation_approval: {
          quorum: 2,
          require_signed_approvals: true,
          allowed_approver_key_refs: ['kms://gc/bob', 'kms://gc/carol'],
        },
      },
    });
    const packageSha = packagePayload.policy_package.sha256;
    const packageReplay = await app.request('/v1/policy-packages', {
      method: 'POST',
      headers,
      body: JSON.stringify(packageBody),
    });
    expect(packageReplay.status).toBe(200);
    await expect(packageReplay.json()).resolves.toMatchObject({ created: false });
    const packageRead = await app.request(
      `/v1/policy-packages/${encodeURIComponent('gc-policy/governed/v1')}`,
    );
    expect(packageRead.status).toBe(200);
    await expect(packageRead.json()).resolves.toMatchObject({
      reclamation_approval: {
        quorum: 2,
        require_signed_approvals: true,
        allowed_approver_key_refs: ['kms://gc/bob', 'kms://gc/carol'],
      },
    });

    const noRulePackage = await app.request('/v1/policy-packages', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        policy_version: 'gc-policy/no-rule/v1',
        author: 'pablo',
        shapes: POLICY_SHAPES,
      }),
    });
    expect(noRulePackage.status).toBe(201);
    const turtleRulePackage = await app.request('/v1/policy-packages', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        policy_version: 'gc-policy/turtle/v1',
        author: 'pablo',
        shapes_format: 'shacl-turtle',
        shapes:
          '@prefix sh: <http://www.w3.org/ns/shacl#> .\n<urn:policy:gc-governance> a sh:NodeShape ; sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ; sh:property [ sh:path <urn:sg:property:description> ; sh:minCount 1 ; sh:message "description_required" ] .',
        reclamation_approval: { quorum: 1 },
      }),
    });
    expect(turtleRulePackage.status, await turtleRulePackage.clone().text()).toBe(201);
    await expect(turtleRulePackage.json()).resolves.toMatchObject({
      policy_package: {
        shapes_format: 'shacl-turtle',
        reclamation_approval: {
          quorum: 1,
          require_signed_approvals: false,
        },
      },
    });

    const root = await app.request('/v1/time-aware/retention-roots', {
      method: 'POST',
      headers,
      body: JSON.stringify({ root_id: 'root-gc-governance', root_kind: 'release' }),
    });
    expect(root.status).toBe(201);

    for (const invalidJob of [
      {
        job_id: 'gc-bad-policy-missing',
        author: 'alice',
        retention_root_ids: ['root-gc-governance'],
        reclamation_approval_policy_version: 'gc-policy/missing/v1',
      },
      {
        job_id: 'gc-bad-policy-no-rule',
        author: 'alice',
        retention_root_ids: ['root-gc-governance'],
        reclamation_approval_policy_version: 'gc-policy/no-rule/v1',
      },
      {
        job_id: 'gc-bad-policy-combined',
        author: 'alice',
        retention_root_ids: ['root-gc-governance'],
        reclamation_approval_policy_version: 'gc-policy/governed/v1',
        reclamation_approval_quorum: 2,
      },
      {
        job_id: 'gc-bad-policy-id-combined',
        author: 'alice',
        retention_root_ids: ['root-gc-governance'],
        reclamation_approval_policy_version: 'gc-policy/governed/v1',
        reclamation_approval_policy_id: 'release-quorum',
      },
      {
        job_id: 'gc-bad-signature-alone',
        author: 'alice',
        retention_root_ids: ['root-gc-governance'],
        reclamation_approval_require_signatures: true,
      },
      {
        job_id: 'gc-bad-policy-signature-override',
        author: 'alice',
        retention_root_ids: ['root-gc-governance'],
        reclamation_approval_policy_version: 'gc-policy/governed/v1',
        reclamation_approval_require_signatures: false,
      },
    ]) {
      const res = await app.request('/v1/time-aware/gc-jobs', {
        method: 'POST',
        headers,
        body: JSON.stringify(invalidJob),
      });
      expect(res.status, JSON.stringify(invalidJob)).toBe(409);
      await expect(res.json()).resolves.toMatchObject({
        error: { code: 'GC_JOB_CREATE_CONFLICT' },
      });
    }

    const jobId = 'gc-governed-job';
    const createdJob = await app.request('/v1/time-aware/gc-jobs', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        job_id: jobId,
        author: 'alice',
        retention_root_ids: ['root-gc-governance'],
        reclamation_approval_policy_version: 'gc-policy/governed/v1',
      }),
    });
    expect(createdJob.status, await createdJob.clone().text()).toBe(201);
    await expect(createdJob.json()).resolves.toMatchObject({
      created: true,
      gc_job: {
        properties: {
          reclamation_approval_required: true,
          reclamation_approval_quorum: 2,
          reclamation_approval_policy_version: 'gc-policy/governed/v1',
          reclamation_approval_policy_sha256: packageSha,
          reclamation_approval_require_signatures: true,
          reclamation_approval_allowed_key_refs: ['kms://gc/bob', 'kms://gc/carol'],
        },
      },
    });
    const jobReplay = await app.request('/v1/time-aware/gc-jobs', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        job_id: jobId,
        author: 'alice',
        retention_root_ids: ['root-gc-governance'],
        reclamation_approval_policy_version: 'gc-policy/governed/v1',
      }),
    });
    expect(jobReplay.status).toBe(200);
    await expect(jobReplay.json()).resolves.toMatchObject({ created: false });

    const executed = await app.request(`/v1/time-aware/gc-jobs/${jobId}/execute`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ author: 'alice' }),
    });
    expect(executed.status).toBe(200);
    const previewRes = await app.request(
      `/v1/time-aware/gc-jobs/${jobId}/reclamation-preview`,
    );
    expect(previewRes.status).toBe(200);
    const preview = (await previewRes.json()) as {
      execution_version: number;
      plan_digest: string;
      reclaimable: boolean;
      approval_policy_version: string | null;
      approval_policy_sha256: string | null;
      approval_require_signatures: boolean;
      approval_allowed_key_refs: string[];
    };
    expect(preview).toMatchObject({
      execution_version: 1,
      reclaimable: true,
      approval_required: true,
      approval_mode: 'quorum',
      approval_quorum: 2,
      approval_approvers: [],
      approval_policy_id: null,
      approval_policy_version: 'gc-policy/governed/v1',
      approval_policy_sha256: packageSha,
      approval_require_signatures: true,
      approval_allowed_key_refs: ['kms://gc/bob', 'kms://gc/carol'],
      approval_satisfied: false,
      approval: null,
    });

    const approvalBase = {
      author: 'bob',
      decision: 'approved' as const,
      expected_execution_version: 1,
      expected_plan_digest: preview.plan_digest,
      note: 'approved for cleanup',
    };
    const submitApproval = (body: Record<string, unknown>) =>
      app.request(`/v1/time-aware/gc-jobs/${jobId}/reclamation-approvals`, {
        method: 'POST',
        headers,
        body: JSON.stringify(body),
      });

    const unsigned = await submitApproval(approvalBase);
    expect(unsigned.status).toBe(409);
    await expect(unsigned.json()).resolves.toMatchObject({
      error: { code: 'GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_REQUIRED' },
    });
    const badSignature = await submitApproval({
      ...approvalBase,
      signature: {
        key_ref: 'kms://gc/bob',
        algorithm: 'ed25519',
        signature: `base64:${Buffer.alloc(64).toString('base64')}`,
      },
    });
    expect(badSignature.status).toBe(409);
    await expect(badSignature.json()).resolves.toMatchObject({
      error: { code: 'GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_INVALID' },
    });
    const disallowedKey = await submitApproval({
      ...approvalBase,
      signature: approvalSignature(
        { job_id: jobId, ...approvalBase },
        otherKey.privateKey,
        'kms://gc/other',
      ),
    });
    expect(disallowedKey.status).toBe(409);
    await expect(disallowedKey.json()).resolves.toMatchObject({
      error: { code: 'GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_INVALID' },
    });
    const untrustedKey = await submitApproval({
      ...approvalBase,
      signature: approvalSignature(
        { job_id: jobId, ...approvalBase },
        otherKey.privateKey,
        'kms://gc/missing',
      ),
    });
    expect(untrustedKey.status).toBe(409);
    await expect(untrustedKey.json()).resolves.toMatchObject({
      error: { code: 'GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_INVALID' },
    });

    const bobSignature = approvalSignature(
      { job_id: jobId, ...approvalBase },
      bobKey.privateKey,
      'kms://gc/bob',
    );
    const bobApproval = await submitApproval({
      ...approvalBase,
      signature: bobSignature,
    });
    expect(bobApproval.status, await bobApproval.clone().text()).toBe(200);
    await expect(bobApproval.json()).resolves.toMatchObject({
      approval_version: 1,
      changed: true,
      approval_entry: {
        properties: {
          author: 'bob',
          decision: 'approved',
          note: 'approved for cleanup',
          signature: {
            key_ref: 'kms://gc/bob',
            algorithm: 'ed25519',
            signature: bobSignature.signature,
          },
        },
      },
    });
    const bobReplay = await submitApproval({
      ...approvalBase,
      signature: bobSignature,
    });
    expect(bobReplay.status).toBe(200);
    await expect(bobReplay.json()).resolves.toMatchObject({
      approval_version: 1,
      changed: false,
    });
    const previewOne = await (
      await app.request(`/v1/time-aware/gc-jobs/${jobId}/reclamation-preview`)
    ).json();
    expect(previewOne).toMatchObject({
      approval_approvers: ['bob'],
      approval_satisfied: false,
      approval: {
        approval_version: 1,
        author: 'bob',
        signature: {
          key_ref: 'kms://gc/bob',
          algorithm: 'ed25519',
          verified: true,
        },
      },
    });

    const carolSameKey = await submitApproval({
      author: 'carol',
      decision: 'approved',
      expected_execution_version: 1,
      expected_plan_digest: preview.plan_digest,
      signature: approvalSignature(
        {
          job_id: jobId,
          author: 'carol',
          decision: 'approved',
          expected_execution_version: 1,
          expected_plan_digest: preview.plan_digest,
        },
        bobKey.privateKey,
        'kms://gc/bob',
      ),
    });
    expect(carolSameKey.status).toBe(409);
    await expect(carolSameKey.json()).resolves.toMatchObject({
      error: { code: 'GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_CONFLICT' },
    });

    const carolBase = {
      author: 'carol',
      decision: 'approved' as const,
      expected_execution_version: 1,
      expected_plan_digest: preview.plan_digest,
    };
    const carolApproval = await submitApproval({
      ...carolBase,
      signature: approvalSignature(
        { job_id: jobId, ...carolBase },
        carolKey.privateKey,
        'kms://gc/carol',
      ),
    });
    expect(carolApproval.status, await carolApproval.clone().text()).toBe(200);
    await expect(carolApproval.json()).resolves.toMatchObject({
      approval_version: 2,
      changed: true,
    });
    const previewTwo = await (
      await app.request(`/v1/time-aware/gc-jobs/${jobId}/reclamation-preview`)
    ).json();
    expect(previewTwo).toMatchObject({
      approval_approvers: ['bob', 'carol'],
      approval_satisfied: true,
      approval: {
        approval_version: 2,
        author: 'carol',
        signature: { key_ref: 'kms://gc/carol', verified: true },
      },
    });

    const reclaimBody = {
      author: 'dave',
      expected_execution_version: 1,
      expected_plan_digest: preview.plan_digest,
      confirm_job_id: jobId,
    };
    const approverReclaim = await app.request(
      `/v1/time-aware/gc-jobs/${jobId}/reclaim`,
      {
        method: 'POST',
        headers,
        body: JSON.stringify({ ...reclaimBody, author: 'carol' }),
      },
    );
    expect(approverReclaim.status).toBe(409);
    await expect(approverReclaim.json()).resolves.toMatchObject({
      error: { code: 'GC_RECLAMATION_APPROVAL_REQUIRED' },
    });
    const reclaimed = await app.request(`/v1/time-aware/gc-jobs/${jobId}/reclaim`, {
      method: 'POST',
      headers,
      body: JSON.stringify(reclaimBody),
    });
    expect(reclaimed.status, await reclaimed.clone().text()).toBe(200);
    await expect(reclaimed.json()).resolves.toMatchObject({
      gc_job: { properties: { status: 'reclaimed' } },
      changed: true,
    });
    const history = await app.request(
      `/v1/time-aware/gc-jobs/${jobId}/reclamation-approvals`,
    );
    expect(history.status).toBe(200);
    await expect(history.json()).resolves.toMatchObject({
      approval_version: 2,
      approvals: [
        {
          properties: {
            approval_version: 1,
            author: 'bob',
            signature: { key_ref: 'kms://gc/bob' },
          },
        },
        {
          properties: {
            approval_version: 2,
            author: 'carol',
            signature: { key_ref: 'kms://gc/carol' },
          },
        },
      ],
    });
  });

  it('re-verifies signed approvals on preview/reclaim and fails closed after key revocation', async () => {
    const { app, token } = await buildTestApp();
    const headers = authHeaders(token);
    const bobKey = await registerKey(app, token, 'kms://gc/revocable-bob');
    const carolKey = await registerKey(app, token, 'kms://gc/revocable-carol');
    const root = await app.request('/v1/time-aware/retention-roots', {
      method: 'POST',
      headers,
      body: JSON.stringify({ root_id: 'root-gc-revocation', root_kind: 'release' }),
    });
    expect(root.status).toBe(201);
    const jobId = 'gc-signed-direct-job';
    const created = await app.request('/v1/time-aware/gc-jobs', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        job_id: jobId,
        author: 'alice',
        retention_root_ids: ['root-gc-revocation'],
        reclamation_approval_required: true,
        reclamation_approval_quorum: 1,
        reclamation_approval_require_signatures: true,
      }),
    });
    expect(created.status, await created.clone().text()).toBe(201);
    await expect(created.json()).resolves.toMatchObject({
      gc_job: {
        properties: {
          reclamation_approval_required: true,
          reclamation_approval_quorum: 1,
          reclamation_approval_require_signatures: true,
        },
      },
    });
    const executed = await app.request(`/v1/time-aware/gc-jobs/${jobId}/execute`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ author: 'alice' }),
    });
    expect(executed.status).toBe(200);
    const previewRes = await app.request(
      `/v1/time-aware/gc-jobs/${jobId}/reclamation-preview`,
    );
    const preview = (await previewRes.json()) as {
      plan_digest: string;
    };
    const approvalBase = {
      author: 'bob',
      decision: 'approved' as const,
      expected_execution_version: 1,
      expected_plan_digest: preview.plan_digest,
    };
    const approved = await app.request(
      `/v1/time-aware/gc-jobs/${jobId}/reclamation-approvals`,
      {
        method: 'POST',
        headers,
        body: JSON.stringify({
          ...approvalBase,
          signature: approvalSignature(
            { job_id: jobId, ...approvalBase },
            bobKey.privateKey,
            'kms://gc/revocable-bob',
          ),
        }),
      },
    );
    expect(approved.status, await approved.clone().text()).toBe(200);
    const beforeRevoke = await (
      await app.request(`/v1/time-aware/gc-jobs/${jobId}/reclamation-preview`)
    ).json();
    expect(beforeRevoke).toMatchObject({
      approval_approvers: ['bob'],
      approval_satisfied: true,
      approval: { signature: { verified: true } },
    });
    const revoke = await app.request(
      `/v1/public-keys/${encodeURIComponent('kms://gc/revocable-bob')}/revoke`,
      {
        method: 'POST',
        headers,
        body: JSON.stringify({ author: 'operator', reason: 'compromised' }),
      },
    );
    expect(revoke.status, await revoke.clone().text()).toBe(200);
    const afterRevoke = await (
      await app.request(`/v1/time-aware/gc-jobs/${jobId}/reclamation-preview`)
    ).json();
    expect(afterRevoke).toMatchObject({
      approval_approvers: [],
      approval_satisfied: false,
      approval: { signature: { verified: false } },
    });
    const blocked = await app.request(`/v1/time-aware/gc-jobs/${jobId}/reclaim`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        author: 'dave',
        expected_execution_version: 1,
        expected_plan_digest: preview.plan_digest,
        confirm_job_id: jobId,
      }),
    });
    expect(blocked.status).toBe(409);
    await expect(blocked.json()).resolves.toMatchObject({
      error: { code: 'GC_RECLAMATION_APPROVAL_REQUIRED' },
    });
    const carolBase = {
      author: 'carol',
      decision: 'approved' as const,
      expected_execution_version: 1,
      expected_plan_digest: preview.plan_digest,
    };
    const carolApproved = await app.request(
      `/v1/time-aware/gc-jobs/${jobId}/reclamation-approvals`,
      {
        method: 'POST',
        headers,
        body: JSON.stringify({
          ...carolBase,
          signature: approvalSignature(
            { job_id: jobId, ...carolBase },
            carolKey.privateKey,
            'kms://gc/revocable-carol',
          ),
        }),
      },
    );
    expect(carolApproved.status, await carolApproved.clone().text()).toBe(200);
    const afterCarol = await (
      await app.request(`/v1/time-aware/gc-jobs/${jobId}/reclamation-preview`)
    ).json();
    expect(afterCarol).toMatchObject({
      approval_approvers: ['carol'],
      approval_satisfied: true,
    });
  });

  it('accepts keyless/Fulcio approval bundles with CAS-backed re-verification', async () => {
    const { app, deps, token } = await buildTestApp(KEYLESS_ENV);
    const headers = authHeaders(token);
    const jobId = 'gc-keyless-quorum';
    const { plan_digest } = await createExecutedApprovalJob(app, token, {
      jobId,
      rootId: 'root-gc-keyless-quorum',
      quorum: 2,
      requireSignatures: true,
    });
    const submitApproval = async (input: {
      author: string;
      decision?: 'approved' | 'rejected';
      signature: Record<string, unknown>;
    }) =>
      await app.request(`/v1/time-aware/gc-jobs/${jobId}/reclamation-approvals`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          author: input.author,
          decision: input.decision ?? 'approved',
          expected_execution_version: 1,
          expected_plan_digest: plan_digest,
          signature: input.signature,
        }),
      });
    const bundleForAuthor = (leafName: string, author: string) =>
      keylessApprovalSignatureBundle(
        leafName,
        Buffer.from(
          approvalPayload({
            job_id: jobId,
            author,
            decision: 'approved',
            expected_execution_version: 1,
            expected_plan_digest: plan_digest,
          }),
          'utf8',
        ),
      );

    const bobBundle = bundleForAuthor('leaf', 'bob');
    const bobApproved = await submitApproval({
      author: 'bob',
      signature: { keyless_bundle: bobBundle },
    });
    expect(bobApproved.status, await bobApproved.clone().text()).toBe(200);
    const bobBody = (await bobApproved.json()) as {
      approval_version: number;
      changed: boolean;
      approval_entry: {
        properties: {
          signature: {
            key_ref: string;
            algorithm: string;
            signature: string;
            payload_sha256: string;
            keyless?: {
              identity: string;
              issuer: string;
              bundle_sha256: string;
              bundle?: unknown;
            };
          };
        };
      };
    };
    expect(bobBody).toMatchObject({
      approval_version: 1,
      changed: true,
      approval_entry: {
        properties: {
          signature: {
            key_ref: KEYLESS_RELEASE_IDENTITY,
            algorithm: 'ecdsa-p256-sha256',
            keyless: {
              identity: KEYLESS_RELEASE_IDENTITY,
              issuer: KEYLESS_OIDC_ISSUER,
              bundle_sha256: expect.stringMatching(/^[0-9a-f]{64}$/),
            },
          },
        },
      },
    });
    expect(bobBody.approval_entry.properties.signature.keyless?.bundle).toBeUndefined();

    const afterBob = await (
      await app.request(`/v1/time-aware/gc-jobs/${jobId}/reclamation-preview`)
    ).json();
    expect(afterBob).toMatchObject({
      approval_approvers: ['bob'],
      approval_satisfied: false,
      approval: {
        author: 'bob',
        signature: {
          key_ref: KEYLESS_RELEASE_IDENTITY,
          verified: true,
          keyless: {
            identity: KEYLESS_RELEASE_IDENTITY,
            issuer: KEYLESS_OIDC_ISSUER,
          },
        },
      },
    });

    const bobReplay = await submitApproval({
      author: 'bob',
      signature: { keyless_bundle: bobBundle },
    });
    expect(bobReplay.status, await bobReplay.clone().text()).toBe(200);
    await expect(bobReplay.json()).resolves.toMatchObject({
      approval_version: 1,
      changed: false,
    });

    const sameIdentityConflict = await submitApproval({
      author: 'carol',
      signature: { keyless_bundle: bundleForAuthor('leaf-v2', 'carol') },
    });
    expect(sameIdentityConflict.status).toBe(409);
    await expect(sameIdentityConflict.json()).resolves.toMatchObject({
      error: { code: 'GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_CONFLICT' },
    });

    const carolApproved = await submitApproval({
      author: 'carol',
      signature: { keyless_bundle: bundleForAuthor('leaf-email', 'carol') },
    });
    expect(carolApproved.status, await carolApproved.clone().text()).toBe(200);
    await expect(carolApproved.json()).resolves.toMatchObject({
      approval_version: 2,
      changed: true,
    });
    const afterCarol = await (
      await app.request(`/v1/time-aware/gc-jobs/${jobId}/reclamation-preview`)
    ).json();
    expect(afterCarol).toMatchObject({
      approval_approvers: ['bob', 'carol'],
      approval_satisfied: true,
      approval: {
        author: 'carol',
        signature: {
          key_ref: KEYLESS_EMAIL_IDENTITY,
          verified: true,
          keyless: { identity: KEYLESS_EMAIL_IDENTITY },
        },
      },
    });

    const history = (await (
      await app.request(`/v1/time-aware/gc-jobs/${jobId}/reclamation-approvals`)
    ).json()) as {
      approvals: Array<{
        properties: { signature: { keyless: { bundle_sha256: string } } };
      }>;
    };
    expect(history.approvals).toHaveLength(2);
    for (const approval of history.approvals) {
      const bundleSha = approval.properties.signature.keyless.bundle_sha256;
      const deleteBySha256 = deps.timeAwareCas.deleteBySha256;
      if (!deleteBySha256) throw new Error('Time-aware CAS delete unavailable.');
      const deletion = await deleteBySha256.call(deps.timeAwareCas, bundleSha);
      expect(deletion.status).toBe('deleted');
    }
    const afterBundleRemoval = await (
      await app.request(`/v1/time-aware/gc-jobs/${jobId}/reclamation-preview`)
    ).json();
    expect(afterBundleRemoval).toMatchObject({
      approval_approvers: [],
      approval_satisfied: false,
      approval: { signature: { verified: false } },
    });
  });

  it('rejects invalid and unconfigured keyless approval bundles fail-closed', async () => {
    const { app, token } = await buildTestApp(KEYLESS_ENV);
    const headers = authHeaders(token);
    const jobId = 'gc-keyless-reject';
    const { plan_digest } = await createExecutedApprovalJob(app, token, {
      jobId,
      rootId: 'root-gc-keyless-reject',
      quorum: 1,
      requireSignatures: true,
    });
    const base = {
      author: 'bob',
      decision: 'approved' as const,
      expected_execution_version: 1,
      expected_plan_digest: plan_digest,
    };
    const submit = async (signature: Record<string, unknown>) =>
      await app.request(`/v1/time-aware/gc-jobs/${jobId}/reclamation-approvals`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ ...base, signature }),
      });
    const correctBytes = Buffer.from(
      approvalPayload({ job_id: jobId, ...base }),
      'utf8',
    );
    const wrongBytes = Buffer.from(
      approvalPayload({ job_id: jobId, ...base, author: 'carol' }),
      'utf8',
    );

    for (const bundle of [
      keylessApprovalSignatureBundle('leaf', wrongBytes),
      keylessApprovalSignatureBundle('leaf-other-root', correctBytes),
      keylessApprovalSignatureBundle('leaf-other-issuer', correctBytes),
      keylessApprovalSignatureBundle('leaf-other-subject', correctBytes),
    ]) {
      const rejected = await submit({ keyless_bundle: bundle });
      expect(rejected.status).toBe(409);
      await expect(rejected.json()).resolves.toMatchObject({
        error: { code: 'GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_INVALID' },
      });
    }

    for (const malformed of [
      { keyless_bundle: 'not-an-object' },
      {
        key_ref: 'kms://gc/bob',
        algorithm: 'ed25519',
        signature: 'base64:AAAA',
        keyless_bundle: keylessApprovalSignatureBundle('leaf', correctBytes),
      },
    ]) {
      const invalid = await submit(malformed);
      expect(invalid.status).toBe(400);
      await expect(invalid.json()).resolves.toMatchObject({
        error: { code: 'VALIDATION_ERROR' },
      });
    }

    const unconfigured = await buildTestApp();
    const unconfiguredJobId = 'gc-keyless-unconfigured';
    const unconfiguredPlan = await createExecutedApprovalJob(
      unconfigured.app,
      unconfigured.token,
      {
        jobId: unconfiguredJobId,
        rootId: 'root-gc-keyless-unconfigured',
        quorum: 1,
        requireSignatures: true,
      },
    );
    const unconfiguredBase = {
      author: 'bob',
      decision: 'approved' as const,
      expected_execution_version: 1,
      expected_plan_digest: unconfiguredPlan.plan_digest,
    };
    const unconfiguredAttempt = await unconfigured.app.request(
      `/v1/time-aware/gc-jobs/${unconfiguredJobId}/reclamation-approvals`,
      {
        method: 'POST',
        headers: authHeaders(unconfigured.token),
        body: JSON.stringify({
          ...unconfiguredBase,
          signature: {
            keyless_bundle: keylessApprovalSignatureBundle(
              'leaf',
              Buffer.from(
                approvalPayload({ job_id: unconfiguredJobId, ...unconfiguredBase }),
                'utf8',
              ),
            ),
          },
        }),
      },
    );
    expect(unconfiguredAttempt.status).toBe(409);
    await expect(unconfiguredAttempt.json()).resolves.toMatchObject({
      error: {
        code: 'GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_INVALID',
        message: expect.stringContaining('not configured'),
      },
    });
  });

  it('applies policy-package allowed approver refs to keyless identities', async () => {
    const { app, token } = await buildTestApp(KEYLESS_ENV);
    const headers = authHeaders(token);
    const policyVersion = 'gc-policy/keyless/v1';
    const packageCreated = await app.request('/v1/policy-packages', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        policy_version: policyVersion,
        author: 'pablo',
        shapes: POLICY_SHAPES,
        reclamation_approval: {
          quorum: 1,
          require_signed_approvals: true,
          allowed_approver_key_refs: [KEYLESS_RELEASE_IDENTITY],
        },
      }),
    });
    expect(packageCreated.status, await packageCreated.clone().text()).toBe(201);
    const jobId = 'gc-keyless-allowlist';
    const { plan_digest } = await createExecutedApprovalJob(app, token, {
      jobId,
      rootId: 'root-gc-keyless-allowlist',
      policyVersion,
    });
    const submitAs = async (author: string, leafName: string) => {
      const payload = approvalPayload({
        job_id: jobId,
        author,
        decision: 'approved',
        expected_execution_version: 1,
        expected_plan_digest: plan_digest,
      });
      return await app.request(`/v1/time-aware/gc-jobs/${jobId}/reclamation-approvals`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          author,
          decision: 'approved',
          expected_execution_version: 1,
          expected_plan_digest: plan_digest,
          signature: {
            keyless_bundle: keylessApprovalSignatureBundle(
              leafName,
              Buffer.from(payload, 'utf8'),
            ),
          },
        }),
      });
    };

    const disallowedIdentity = await submitAs('carol', 'leaf-email');
    expect(disallowedIdentity.status).toBe(409);
    await expect(disallowedIdentity.json()).resolves.toMatchObject({
      error: { code: 'GC_JOB_RECLAMATION_APPROVAL_SIGNATURE_INVALID' },
    });

    const allowedIdentity = await submitAs('bob', 'leaf');
    expect(allowedIdentity.status, await allowedIdentity.clone().text()).toBe(200);
    const preview = await (
      await app.request(`/v1/time-aware/gc-jobs/${jobId}/reclamation-preview`)
    ).json();
    expect(preview).toMatchObject({
      approval_approvers: ['bob'],
      approval_satisfied: true,
    });
  });
});
