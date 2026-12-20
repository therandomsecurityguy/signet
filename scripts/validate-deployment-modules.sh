#!/usr/bin/env bash
# Validates the deployment modules and chart do not leak secrets and keep the
# expected security invariants. Run locally and in CI (.github/workflows/infra.yml).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail=0

note() { printf '  %s\n' "$1"; }
ok() { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; fail=1; }

echo "== secret sentinels =="

# 1. Chart must not ship a namespace-level static AWS key provider.
if grep -rIn "aws static\|accessKeyID:\|secretAccessKey:" "$root/charts/signet/templates/externalsecret.yaml" >/dev/null 2>&1; then
  bad "SecretStore appears to use static AWS credentials"
else
  ok "SecretStore uses IRSA JWT auth (no static keys)"
fi

# 3. Operator-seeded secrets must not have Terraform-managed versions.
for key in okta-client-secret tessera-log-private-key; do
  if grep -rIn "\"$key\"" "$root/infra/terraform/modules/signet-data/secrets.tf" | grep -q "generated_secret_values"; then
    bad "$key is generated in Terraform (must be operator-seeded)"
  else
    ok "$key is operator-seeded (never in state)"
  fi
done

# 4. No obvious hard-coded credential literals in values files.
if grep -rEn "(secret|password|token)['\"]?\s*[:=]\s*['\"][A-Za-z0-9/+]{20,}" "$root/charts/signet/values"*.yaml >/dev/null 2>&1; then
  bad "hard-coded credential-looking literal found in chart values"
else
  ok "no hard-coded credentials in chart values"
fi

echo "== encryption invariants =="

check_grep() {
  local desc="$1" file="$2" pattern="$3"
  if grep -qE "$pattern" "$file"; then ok "$desc"; else bad "$desc"; fi
}

check_grep "RDS storage encrypted" "$root/infra/terraform/modules/signet-data/rds.tf" "storage_encrypted\s*=\s*true"
check_grep "Redis at-rest encryption" "$root/infra/terraform/modules/signet-data/redis.tf" "at_rest_encryption_enabled\s*=\s*true"
check_grep "Redis transit encryption" "$root/infra/terraform/modules/signet-data/redis.tf" "transit_encryption_enabled\s*=\s*true"
check_grep "S3 public access blocked" "$root/infra/terraform/modules/signet-data/main.tf" "restrict_public_buckets\s*=\s*true"
check_grep "S3 KMS default encryption" "$root/infra/terraform/modules/signet-data/main.tf" "aws:kms"
check_grep "KMS key rotation" "$root/infra/terraform/modules/signet-data/main.tf" "enable_key_rotation\s*=\s*true"
check_grep "ECR immutable tags" "$root/infra/terraform/modules/signet-registry/main.tf" "image_tag_mutability\s*=\s*\"IMMUTABLE\""
check_grep "ECR scan on push" "$root/infra/terraform/modules/signet-registry/main.tf" "scan_on_push\s*=\s*true"
check_grep "GitHub OIDC publish role" "$root/infra/terraform/modules/signet-registry/main.tf" "AssumeRoleWithWebIdentity"

echo "== chart rendering =="
for env in dev staging prod; do
  f="$root/charts/signet/values-$env.yaml"
  [ -f "$f" ] || { bad "missing values-$env.yaml"; continue; }
  if helm template signet "$root/charts/signet" -f "$f" \
      --set image.registry=example.com \
      --set auth.oktaIssuer=https://example.okta.com \
      --set artifacts.s3.bucket=example-bucket \
      --set serviceAccount.roleArn=arn:aws:iam::000000000000:role/example \
      >/dev/null 2>&1; then
    ok "chart renders for $env"
  else
    bad "chart failed to render for $env"
  fi
done

echo "== D1 lane rendering =="

render_defaults=(
  --set image.registry=example.com
  --set auth.oktaIssuer=https://example.okta.com
  --set artifacts.s3.bucket=example-bucket
  --set serviceAccount.roleArn=arn:aws:iam::000000000000:role/example
)
render_chart() { helm template signet "$root/charts/signet" "${render_defaults[@]}" "$@"; }

check_count() {
  local desc="$1" haystack="$2" pattern="$3" min="$4" n
  n="$(printf '%s\n' "$haystack" | grep -Ec "$pattern" || true)"
  if [ "$n" -ge "$min" ]; then ok "$desc"; else bad "$desc (found $n, want >= $min)"; fi
}
check_absent() {
  local desc="$1" haystack="$2" pattern="$3"
  if printf '%s\n' "$haystack" | grep -qE "$pattern"; then bad "$desc"; else ok "$desc"; fi
}

# 1. Graph on D1: both services switch backend and get the credentials; no
#    SPARQL env may leak into the render.
if d1_render="$(render_chart --set fuseki.enabled=false --set registryGraph.backend=d1 \
    --set d1.accountId=example-account-id --set d1.databaseId=example-database-id \
    --set secrets.d1ApiToken=d1-render-token 2>&1)"; then
  ok "chart renders with registryGraph.backend=d1"
  check_count "D1 graph lane: backend switches in api and mcp" "$d1_render" '^[[:space:]]*value: d1$' 2
  check_count "D1 graph lane: D1_ACCOUNT_ID in api and mcp" "$d1_render" 'name: D1_ACCOUNT_ID' 2
  check_count "D1 graph lane: D1_DATABASE_ID in api and mcp" "$d1_render" 'name: D1_DATABASE_ID' 2
  check_count "D1 graph lane: D1_API_TOKEN secretKeyRef in api and mcp" "$d1_render" 'key: d1-api-token' 2
  check_absent "D1 graph lane: no REGISTRY_SPARQL_* envs" "$d1_render" 'REGISTRY_SPARQL_'
else
  bad "chart failed to render with registryGraph.backend=d1"
fi

# 2. Fail closed when the D1 lane is active without its credentials.
if render_chart --set fuseki.enabled=false --set registryGraph.backend=d1 \
    --set d1.databaseId=example-database-id --set secrets.d1ApiToken=d1-render-token \
    >/dev/null 2>&1; then
  bad "D1 graph lane renders without d1.accountId (must fail closed)"
else
  ok "D1 graph lane fails closed without d1.accountId"
fi
if render_chart --set fuseki.enabled=false --set registryGraph.backend=d1 \
    --set d1.accountId=example-account-id --set d1.databaseId=example-database-id \
    >/dev/null 2>&1; then
  bad "D1 lane renders without secrets.d1ApiToken (must fail closed)"
else
  ok "D1 lane fails closed without secrets.d1ApiToken"
fi

# 3. SQL stores on D1 only (SPARQL graph stays): token injected, graph envs
#    unchanged.
if sql_render="$(render_chart --set d1.enabled=true --set secrets.d1ApiToken=d1-render-token 2>&1)"; then
  ok "chart renders with d1.enabled (SQL stores lane)"
  check_count "D1 SQL lane: D1_API_TOKEN secretKeyRef in api and mcp" "$sql_render" 'key: d1-api-token' 2
  check_count "D1 SQL lane: SPARQL graph envs unchanged" "$sql_render" 'REGISTRY_SPARQL_QUERY_URL' 2
else
  bad "chart failed to render with d1.enabled"
fi

# 4. ESO maps the token only when the lane is active (a missing remote key
#    then fails the sync loudly instead of silently downgrading).
if eso_render="$(render_chart --set secrets.create=false --set secrets.external.enabled=true \
    --set registryGraph.backend=d1 --set d1.accountId=example-account-id \
    --set d1.databaseId=example-database-id 2>&1)"; then
  ok "chart renders the ESO lane with the D1 graph backend"
  check_count "ESO maps d1-api-token when the lane is active" "$eso_render" 'secretKey: d1-api-token' 1
else
  bad "chart failed to render the ESO lane with the D1 graph backend"
fi
if eso_off="$(render_chart --set secrets.create=false --set secrets.external.enabled=true 2>&1)"; then
  check_absent "ESO leaves d1-api-token unmapped while the lane is off" "$eso_off" 'secretKey: d1-api-token'
else
  bad "chart failed to render the ESO lane without the D1 backend"
fi

# 5. Defaults stay SPARQL-only: no D1 envs when the lane is off.
if default_render="$(render_chart 2>&1)"; then
  check_absent "no D1 envs in the default render" "$default_render" 'D1_API_TOKEN|D1_ACCOUNT_ID|D1_DATABASE_ID'
else
  bad "chart failed to render with defaults"
fi

# 6. Transparency companion trust keys and sidecar auth token reach both read
#    and management planes (api stages/reconciles; mcp verifies/compares).
if tc_render="$(render_chart --set tesseraSidecar.logNoteVerifier='example+deadbeef+AAAA' 2>&1)"; then
  ok "chart renders with transparency companion trust config"
  check_count "transparency verifier injected in api and mcp" "$tc_render" 'name: TESSERA_LOG_NOTE_VERIFIER' 2
  check_count "transparency sidecar auth token secret ref in api and mcp" "$tc_render" 'key: tessera-sidecar-auth-token' 2
else
  bad "chart failed to render with transparency companion trust config"
fi

if [ "$fail" -ne 0 ]; then
  echo
  echo "deployment module validation failed"
  exit 1
fi

echo
echo "deployment module validation passed"
