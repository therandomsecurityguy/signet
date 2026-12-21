#!/usr/bin/env bash
# MCP inspector smoke (roadmap worksession 39): connect -> strict tools/list
# -> one representative call -> one refusal, using the official MCP Inspector
# CLI in one-shot JSON mode with its stable exit-code classes.
#
# This is deliberately not a conformance suite: it is the few-seconds check
# that the server speaks MCP, still lists the tools we depend on, answers a
# read-only query, and still refuses write SQL.
#
# Usage:
#   MCP_URL=http://127.0.0.1:3000/mcp MCP_TOKEN=<token> bash scripts/inspector-smoke.sh
#
#   MCP_URL           MCP endpoint (default http://127.0.0.1:3000/mcp)
#   MCP_TOKEN         optional bearer token; mock-Okta deployments accept any
#   INSPECTOR_VERSION pinned Inspector release (default 2.17.0)
#
# Requires: node (^22.23.4 || ^24.22.1 || >=26.12.1), npx, jq.
set -euo pipefail

MCP_URL="${MCP_URL:-http://127.0.0.1:3000/mcp}"
INSPECTOR_VERSION="${INSPECTOR_VERSION:-2.17.0}"

for tool in npx jq; do
  command -v "$tool" >/dev/null 2>&1 || { echo "FAIL: missing required tool: $tool" >&2; exit 1; }
done

# Isolate the Inspector's OAuth/secret state from any developer store; both
# variables, in precedence order (MCP_INSPECTOR_OAUTH_STATE_PATH wins).
MCP_STORAGE_DIR="$(mktemp -d)"
export MCP_STORAGE_DIR
export MCP_INSPECTOR_OAUTH_STATE_PATH="$MCP_STORAGE_DIR/oauth.json"
trap 'rm -rf "$MCP_STORAGE_DIR"' EXIT

err_file="$(mktemp)"
trap 'rm -rf "$MCP_STORAGE_DIR" "$err_file"' EXIT

auth=()
if [ -n "${MCP_TOKEN:-}" ]; then
  auth=(--header "Authorization: Bearer $MCP_TOKEN")
fi

# One request/response per invocation: bounded connect, no interactive OAuth,
# machine-readable envelope, pinned Inspector release (a range is not a pin).
mcp() {
  npx --yes "@modelcontextprotocol/inspector@$INSPECTOR_VERSION" --cli \
    --transport http --server-url "$MCP_URL" \
    --connect-timeout 10000 --stored-auth-only --format json \
    "${auth[@]+"${auth[@]}"}" "$@"
}

# Report the CLI's failure class (one-line ErrorEnvelope on stderr) before
# exiting with its status; the exit-code map is stable (3 auth, 4 unreachable,
# 5 tool error, 6 strict schema findings, ...).
check_status() {
  local what="$1" status="$2"
  if [ "$status" -ne 0 ]; then
    local code=""
    code=$(tail -1 "$err_file" 2>/dev/null | jq -r '.error.code // empty' 2>/dev/null || true)
    echo "FAIL: $what exited $status${code:+ (error: $code)}" >&2
    exit "$status"
  fi
}

# 1. Handshake: the cheapest "alive and speaking MCP" probe.
status=0
out=$(mcp --method initialize 2>"$err_file") || status=$?
check_status "initialize" "$status"
jq -e '.result.protocolVersion' <<<"$out" > /dev/null
echo "ok: initialize"

# 2. The tools we depend on are present, and the schemas pass the Inspector's
#    portability check (error-severity findings exit 6 before the jq asserts).
status=0
out=$(mcp --method tools/list --strict 2>"$err_file") || status=$?
check_status "tools/list --strict" "$status"
jq -e --argjson want '[
      "registry.search",
      "registry.get_skill",
      "registry.get_skill_gate_hints",
      "registry.list_skill_versions",
      "registry.get_skill_version",
      "registry.get_active_skill_version",
      "registry.get_agent_gate_hints",
      "registry.list_agent_versions",
      "registry.get_active_agent_version",
      "registry.verify_publication",
      "registry.get_graph_subgraph",
      "registry.list_commits",
      "registry.get_commit",
      "registry.list_refs",
      "registry.get_ref",
      "registry.list_tags",
      "registry.get_tag",
      "registry.list_workspaces",
      "registry.get_workspace",
      "registry.list_artifact_manifests",
      "registry.list_retention_roots",
      "registry.analyze_retention_root",
      "registry.preview_gc_plan",
      "registry.list_gc_jobs",
      "registry.get_artifact_retention",
      "registry.list_tasks",
      "registry.get_task",
      "registry.list_advisories",
      "registry.get_advisory",
      "registry.list_policy_packages",
      "registry.get_policy_package",
      "registry.simulate_policy_package",
      "registry.list_ontology_packages",
      "registry.get_ontology_package",
      "registry.list_de_facto_terms",
      "registry.get_de_facto_terms_analysis",
      "registry.get_usage_signal",
      "registry.get_usage_feedback",
      "registry.get_ontology_current",
      "registry.get_ontology_drift",
      "registry.get_ontology_impact",
      "registry.get_published_ontology_impact",
      "registry.list_pending_reviews",
      "registry.get_attention",
      "registry.list_public_keys",
      "registry.get_public_key",
      "registry.get_trust_root_posture",
      "registry.get_witness_coverage",
      "registry.get_governance_transparency_comparison",
      "registry.get_governance_log",
      "registry.get_governance_log_proof",
      "registry.get_governance_log_replay",
      "registry.list_events",
      "registry.list_transparency_logs",
      "registry.get_transparency_log",
      "registry.get_transparency_log_verification",
      "registry.get_transparency_log_timeline",
      "registry.get_recertification_queue",
      "registry.list_revalidation_jobs",
      "registry.get_revalidation_job",
      "registry.get_tuf_status",
      "registry.get_tuf_metadata",
      "registry.get_tuf_target_content",
      "registry.verify_tuf_target",
      "data.query",
      "data.list_tables",
      "data.describe_table"
    ]' '[.result.tools[].name] as $have | $want - $have | length == 0' <<<"$out" > /dev/null
jq -e '[.schemaFindings[]?.findings[]? | select(.severity=="error")] | length == 0' <<<"$out" > /dev/null
echo "ok: tools/list (required tools present, no error-severity schema findings)"

# 3. One representative read-only call with a payload assertion.
status=0
out=$(mcp --method tools/call --tool-name data.query \
  --tool-args-json '{"data_source":"snowflake","sql":"select 1 as one"}' \
  2>"$err_file") || status=$?
check_status "tools/call data.query" "$status"
jq -e '.result.isError != true' <<<"$out" > /dev/null
jq -e '.result.structuredContent.row_count_returned == 1' <<<"$out" > /dev/null
echo "ok: tools/call data.query (read-only query answered)"

# 4. Negative assertion: write SQL must still be refused — exactly the tool
#    error class (5), not a crash or an unreachable server.
status=0
out=$(mcp --method tools/call --tool-name data.query \
  --tool-args-json '{"data_source":"snowflake","sql":"drop table users"}' \
  2>/dev/null) || status=$?
if [ "$status" -ne 5 ]; then
  echo "FAIL: write SQL was not refused with the tool-error class (exit $status, expected 5)" >&2
  exit 1
fi
jq -e '.result.isError == true' <<<"$out" > /dev/null
echo "ok: write SQL refused (tool error, not a crash)"

echo "smoke OK ($MCP_URL, inspector $INSPECTOR_VERSION)"
