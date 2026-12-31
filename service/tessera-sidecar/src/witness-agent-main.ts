import { runWitnessAgent } from './witness-agent.js';

// Optional bounded sidecar witness-agent CronJob entry point (disabled by
// default; opt-in via chart `witnessAgent.enabled` or explicit env). Holds the
// witness private key only in process memory from deployment secret env refs;
// never writes it to graph/CAS. Submits witness attestations through the
// API-only checkpoint route; registry verifies witness trust/policy/signature
// fail-closed.

function parseLogIds(raw: string | undefined): string[] {
  if (!raw || raw.trim().length === 0) return [];
  return raw
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

const apiToken = process.env['TESSERA_GOSSIP_API_TOKEN'];
const witnessId = process.env['TESSERA_WITNESS_ID'];
const privateKeyPem = process.env['TESSERA_WITNESS_PRIVATE_KEY_PEM'];
const algorithmRaw = process.env['TESSERA_WITNESS_ALGORITHM'] ?? 'ed25519';
const algorithm = algorithmRaw === 'ecdsa-p256-sha256' ? 'ecdsa-p256-sha256' : algorithmRaw === 'ed25519' ? 'ed25519' : null;
const logIds = parseLogIds(process.env['TESSERA_WITNESS_AGENT_LOG_IDS']);
const maxSubmissionsRaw = process.env['TESSERA_WITNESS_AGENT_MAX_SUBMISSIONS'];

if (
  !apiToken ||
  !witnessId ||
  !privateKeyPem ||
  !algorithm ||
  logIds.length === 0
) {
  console.error(
    JSON.stringify({
      ok: false,
      detail:
        'TESSERA_GOSSIP_API_TOKEN, TESSERA_WITNESS_ID, TESSERA_WITNESS_PRIVATE_KEY_PEM, a valid TESSERA_WITNESS_ALGORITHM (ed25519|ecdsa-p256-sha256), and non-empty TESSERA_WITNESS_AGENT_LOG_IDS are required',
    }),
  );
  process.exit(1);
}

let maxSubmissions: number | undefined;
if (maxSubmissionsRaw !== undefined && maxSubmissionsRaw.trim() !== '') {
  const parsed = Number(maxSubmissionsRaw);
  if (!Number.isSafeInteger(parsed) || parsed < 1) {
    console.error(JSON.stringify({ ok: false, detail: 'TESSERA_WITNESS_AGENT_MAX_SUBMISSIONS must be a positive integer' }));
    process.exit(1);
  }
  maxSubmissions = parsed;
}

try {
  const results = await runWitnessAgent({
    apiOrigin: process.env['TESSERA_GOSSIP_API_ORIGIN'] ?? 'http://127.0.0.1:3100',
    apiToken,
    witnessId,
    privateKeyPem,
    algorithm,
    logIds,
    ...(maxSubmissions !== undefined ? { maxSubmissions } : {}),
  });
  const ok = results.every((result) => result.status !== 'failed');
  console.log(JSON.stringify({ ok, results }, null, 2));
  process.exit(ok ? 0 : 1);
} catch (error) {
  console.error(
    JSON.stringify({
      ok: false,
      detail: error instanceof Error ? error.message : String(error),
    }),
  );
  process.exit(1);
}
