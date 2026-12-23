#!/usr/bin/env bash
# Validate local Docker Compose wiring for the optional Tessera profile and
# the one-shot registry-ingest job without starting any containers.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT/infra"

COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.override.yml)
TESSERA_COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.override.yml -f docker-compose.tessera.yml)

"${COMPOSE[@]}" config --quiet
"${COMPOSE[@]}" --profile tessera --profile ingest config --quiet
"${TESSERA_COMPOSE[@]}" --profile tessera --profile ingest config --quiet

# Local-only overrides must live in the tessera overlay, never in the base
# compose file (which would shadow Terraform/AWS env-file values).
if grep -qE 'LOCAL_TESSERA|TESSERA_SIDECAR_BUCKET|tessera-s3' docker-compose.yml; then
  echo "base docker-compose.yml must not contain local Tessera overrides" >&2
  exit 1
fi

tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/signet-compose-check.XXXXXX")"
trap 'rm -rf "$tmp_dir"' EXIT

default_config="$tmp_dir/default.json"
(
  unset LOCAL_TESSERA_SIDECAR_URL LOCAL_TESSERA_AUTH_TOKEN LOCAL_TESSERA_LOG_ID \
    LOCAL_TESSERA_LOG_NOTE_KEY LOCAL_TESSERA_LOG_NOTE_VERIFIER \
    LOCAL_TESSERA_LOG_ORIGIN LOCAL_TESSERA_RUNTIME_ADD_URL
  "${COMPOSE[@]}" config --format json >"$default_config"
)

node "$REPO_ROOT/scripts/ensure-local-tessera-key.mjs" "$tmp_dir/tessera" --origin signet-tessera.local >/dev/null
test -s "$tmp_dir/tessera/note-key"
test -s "$tmp_dir/tessera/note-verifier"
note_key="$(cat "$tmp_dir/tessera/note-key")"
note_verifier="$(cat "$tmp_dir/tessera/note-verifier")"

# Reuse must keep the key file private and report generated=false; a corrupted
# key file must regenerate.
chmod 644 "$tmp_dir/tessera/note-key"
node "$REPO_ROOT/scripts/ensure-local-tessera-key.mjs" "$tmp_dir/tessera" --origin signet-tessera.local >"$tmp_dir/key-reuse.json"
node - "$tmp_dir/tessera/note-key" "$tmp_dir/key-reuse.json" <<'NODE'
const fs = require('node:fs');
const [keyPath, resultPath] = process.argv.slice(2);
const mode = fs.statSync(keyPath).mode & 0o777;
if (mode !== 0o600) {
  console.error(`note-key mode ${mode.toString(8)} is not 600 after reuse`);
  process.exit(1);
}
const result = JSON.parse(fs.readFileSync(resultPath, 'utf8'));
if (result.generated !== false) {
  console.error('expected key reuse to report generated=false');
  process.exit(1);
}
NODE
printf 'PRIVATE+KEY+signet-tessera.local+deadbeef+AAAA' >"$tmp_dir/tessera/note-key"
node "$REPO_ROOT/scripts/ensure-local-tessera-key.mjs" "$tmp_dir/tessera" --origin signet-tessera.local >"$tmp_dir/key-regen.json"
node - "$tmp_dir/key-regen.json" <<'NODE'
const fs = require('node:fs');
const result = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
if (result.generated !== true) {
  console.error('expected corrupted local key to regenerate');
  process.exit(1);
}
NODE
note_key="$(cat "$tmp_dir/tessera/note-key")"
note_verifier="$(cat "$tmp_dir/tessera/note-verifier")"

tessera_config="$tmp_dir/tessera.json"
LOCAL_TESSERA_SIDECAR_URL="http://tessera-sidecar:3400" \
LOCAL_TESSERA_AUTH_TOKEN="signet-local-tessera-dev-token" \
LOCAL_TESSERA_LOG_ID="registry-governance-dev" \
LOCAL_TESSERA_LOG_NOTE_KEY="$note_key" \
LOCAL_TESSERA_LOG_NOTE_VERIFIER="$note_verifier" \
LOCAL_TESSERA_LOG_ORIGIN="signet-tessera.local" \
LOCAL_TESSERA_RUNTIME_ADD_URL="" \
  "${TESSERA_COMPOSE[@]}" --profile tessera --profile ingest config --format json >"$tessera_config"

node - "$default_config" "$tessera_config" "$note_key" "$note_verifier" <<'NODE'
const fs = require('node:fs');
const [defaultPath, tesseraPath, noteKey, noteVerifier] = process.argv.slice(2);
const defaults = JSON.parse(fs.readFileSync(defaultPath, 'utf8'));
const tessera = JSON.parse(fs.readFileSync(tesseraPath, 'utf8'));
function assert(condition, message) {
  if (!condition) {
    console.error(`local compose validation failed: ${message}`);
    process.exit(1);
  }
}
for (const service of ['api', 'mcp']) {
  const env = defaults.services[service].environment ?? {};
  assert(!('TESSERA_SIDECAR_URL' in env), `${service} default config must not override env_file`);
  assert(!('TESSERA_LOG_NOTE_VERIFIER' in env), `${service} default config must not override verifier env_file`);
  assert(env.TESSERA_SIDECAR_URL === undefined, `${service} default TESSERA_SIDECAR_URL must be absent`);
}
assert(!defaults.services['tessera-s3'], 'local tessera-s3 service must be overlay-only');
for (const service of ['api', 'mcp']) {
  const env = tessera.services[service].environment ?? {};
  assert(env.TESSERA_SIDECAR_URL === 'http://tessera-sidecar:3400', `${service} sidecar URL`);
  assert(env.TESSERA_SIDECAR_AUTH_TOKEN === 'signet-local-tessera-dev-token', `${service} sidecar token`);
  assert(env.TRANSPARENCY_APPEND_LOG_ID === 'registry-governance-dev', `${service} append log id`);
  assert(env.TESSERA_LOG_NOTE_VERIFIER === noteVerifier, `${service} note verifier`);
}
const sidecar = tessera.services['tessera-sidecar'].environment ?? {};
assert(sidecar.TESSERA_SIDECAR_BUCKET === 'signet-artifacts', 'sidecar local bucket');
assert(sidecar.TESSERA_SIDECAR_AWS_ENDPOINT === 'http://tessera-s3:5000', 'sidecar S3 endpoint');
assert(sidecar.TESSERA_SIDECAR_FORCE_PATH_STYLE === 'true', 'sidecar path style');
assert(sidecar.TESSERA_SIDECAR_AUTH_TOKEN === 'signet-local-tessera-dev-token', 'sidecar auth token');
assert(sidecar.TESSERA_LOG_PRIVATE_KEY === '', 'sidecar masks legacy private key env');
assert(sidecar.TESSERA_LOG_NOTE_KEY === noteKey, 'sidecar note key');
assert(sidecar.TESSERA_LOG_ORIGIN === 'signet-tessera.local', 'sidecar note origin');
assert(sidecar.TESSERA_RUNTIME_ADD_URL === '', 'sidecar defaults to native log, not runtime');
assert(
  tessera.services['tessera-sidecar'].depends_on?.['tessera-s3-init']?.condition === 'service_completed_successfully',
  'sidecar waits for bucket init',
);
const runtime = tessera.services['tessera-runtime'].environment ?? {};
assert(runtime.TESSERA_BUCKET === 'signet-artifacts', 'runtime local bucket');
assert(runtime.TESSERA_S3_ENDPOINT === 'http://tessera-s3:5000', 'runtime S3 endpoint');
assert(runtime.TESSERA_S3_FORCE_PATH_STYLE === 'true', 'runtime path style');
assert(runtime.TESSERA_DB_HOST === 'tessera-db', 'runtime DB host');
assert(runtime.TESSERA_DB_SECRET_ARN === '', 'runtime masks AWS DB secret ARN');
assert(runtime.TESSERA_LOG_PRIVATE_KEY === noteKey, 'runtime shares the generated note signer');
assert(runtime.TESSERA_PUBLIC_URL === 'http://tessera-runtime:2024', 'runtime public URL');
assert(
  tessera.services['tessera-runtime'].depends_on?.['tessera-db']?.condition === 'service_healthy',
  'runtime waits for healthy MySQL',
);
assert(
  tessera.services['tessera-runtime'].depends_on?.['tessera-s3-init']?.condition === 'service_completed_successfully',
  'runtime waits for bucket init',
);
const initEnv = tessera.services['tessera-s3-init'].environment ?? {};
assert(initEnv.TESSERA_SIDECAR_BUCKET === 'signet-artifacts', 'bucket init bucket');
assert(initEnv.TESSERA_SIDECAR_AWS_ENDPOINT === 'http://tessera-s3:5000', 'bucket init endpoint');
assert(String(tessera.services['tessera-s3'].image).includes('@sha256:'), 'local S3 image is digest-pinned');
const ingest = tessera.services['registry-ingest'];
assert(Boolean(ingest), 'registry-ingest service is defined');
assert(ingest.profiles?.includes('ingest'), 'registry-ingest is under the ingest profile');
assert(ingest.restart === 'no', 'registry-ingest is one-shot');
assert(JSON.stringify(ingest.command).includes('registry-ingest'), 'registry-ingest runs the ingest script');
console.log('local compose config OK (default + tessera overlay + ingest profiles)');
NODE

# Make target expansion and rendered overlay config must propagate a custom
# note origin into the sidecar.
expansion="$(make -n TESSERA_LOCAL_ORIGIN=custom.origin up-tessera)"
grep -q -- '--origin "custom.origin"' <<<"$expansion"
grep -q 'LOCAL_TESSERA_LOG_ORIGIN="custom.origin"' <<<"$expansion"
LOCAL_TESSERA_LOG_NOTE_KEY="$note_key" \
LOCAL_TESSERA_LOG_NOTE_VERIFIER="$note_verifier" \
LOCAL_TESSERA_LOG_ORIGIN="custom.origin" \
  "${TESSERA_COMPOSE[@]}" --profile tessera config --format json >"$tmp_dir/custom-origin.json"
node - "$tmp_dir/custom-origin.json" "$note_key" <<'NODE'
const fs = require('node:fs');
const [configPath, noteKey] = process.argv.slice(2);
const config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
if (config.services['tessera-sidecar'].environment?.TESSERA_LOG_ORIGIN !== 'custom.origin') {
  console.error('custom note origin did not render into sidecar environment');
  process.exit(1);
}
if (config.services['tessera-runtime'].environment?.TESSERA_LOG_PRIVATE_KEY !== noteKey) {
  console.error('custom-origin overlay did not share the note signer with runtime');
  process.exit(1);
}
NODE
# The AWS/env-file path must not include the local overlay.
aws_expansion="$(make -n up-tessera-aws)"
grep -q -- '--profile tessera up --build -d' <<<"$aws_expansion"
if grep -q 'docker-compose.tessera.yml' <<<"$aws_expansion"; then
  echo "up-tessera-aws must not use the local tessera overlay" >&2
  exit 1
fi
