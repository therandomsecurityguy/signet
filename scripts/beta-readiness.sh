#!/usr/bin/env bash
# Beta trustability readiness battery (roadmap worksession 45).
#
# Verifies that a running deployment is ready for trusted discovery/load:
# API + MCP health, the MCP tool surface, trust roots, transparency posture,
# policy gates, recertification/current-ontology posture, ontology impact
# attention, the certification share, the review queue, and data-source
# readiness — plus the fail-closed lock doctor when a signet.lock is present.
#
# Every check prints ok / WARN / FAIL with its evidence. WARNs are honest but
# non-blocking (empty trust store, optional transparency sidecar, beta metric
# targets); FAILs mean the deployment is not safely operable and exit non-zero.
#
# Usage:
#   API_ORIGIN=http://127.0.0.1:3100 MCP_ORIGIN=http://127.0.0.1:3000 \
#     [API_TOKEN=...] [MCP_TOKEN=...] [LOCK_FILE=signet.lock] \
#     bash scripts/beta-readiness.sh
#
# Requires: curl, jq. The optional lock check additionally needs a built
# registry-cli at client/registry-cli/dist/main.js.
set -euo pipefail

API_ORIGIN="${API_ORIGIN:-http://127.0.0.1:3100}"
MCP_ORIGIN="${MCP_ORIGIN:-http://127.0.0.1:3000}"
API_TOKEN="${API_TOKEN:-}"
MCP_TOKEN="${MCP_TOKEN:-}"
LOCK_FILE="${LOCK_FILE:-}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

oks=0
warns=0
fails=0
ok()   { oks=$((oks + 1)); printf 'ok    %s\n' "$*"; }
warn() { warns=$((warns + 1)); printf 'WARN  %s\n' "$*"; }
fail() { fails=$((fails + 1)); printf 'FAIL  %s\n' "$*"; }

for tool in curl jq; do
  command -v "$tool" >/dev/null 2>&1 || { printf 'FAIL  missing required tool: %s\n' "$tool" >&2; exit 1; }
done

api_get() { # path
  if [ -n "$API_TOKEN" ]; then
    curl -fsS "$API_ORIGIN$1" -H "authorization: Bearer $API_TOKEN"
  else
    curl -fsS "$API_ORIGIN$1"
  fi
}
mcp_get() { # path
  if [ -n "$MCP_TOKEN" ]; then
    curl -fsS "$MCP_ORIGIN$1" -H "authorization: Bearer $MCP_TOKEN" -H 'accept: application/json'
  else
    curl -fsS "$MCP_ORIGIN$1" -H 'accept: application/json'
  fi
}

printf '== beta readiness: api %s, mcp %s\n' "$API_ORIGIN" "$MCP_ORIGIN"

# 1. Liveness.
if curl -fsS -o /dev/null "$API_ORIGIN/healthz"; then ok "api /healthz"; else fail "api /healthz unreachable"; fi
if curl -fsS -o /dev/null "$MCP_ORIGIN/healthz"; then ok "mcp /healthz"; else fail "mcp /healthz unreachable"; fi

# 2. Boundary fingerprint + auth mode.
if descriptor="$(api_get /v1 2>/dev/null)" && [ "$(jq -r '.service' <<<"$descriptor")" = "signet-api" ]; then
  ok "api boundary descriptor (auth $(jq -r '.auth.mode' <<<"$descriptor") / okta $(jq -r '.auth.okta_mode' <<<"$descriptor"))"
else
  fail "api /v1 descriptor missing or not signet-api"
fi

# 3. MCP tool surface: the tools every trust story depends on.
if tools="$(mcp_get /v1/tools 2>/dev/null)"; then
  missing="$(jq -r --argjson want '[
      "registry.search","registry.get_skill","registry.get_skill_gate_hints",
      "registry.list_skill_versions","registry.get_skill_version","registry.get_active_skill_version",
      "registry.get_agent_gate_hints","registry.list_agent_versions","registry.get_active_agent_version",
      "registry.verify_publication",
      "registry.get_provenance","registry.get_graph_subgraph",
      "registry.list_commits","registry.get_commit","registry.list_refs","registry.get_ref",
      "registry.list_tags","registry.get_tag","registry.list_workspaces","registry.get_workspace",
      "registry.list_artifact_manifests","registry.list_retention_roots",
      "registry.analyze_retention_root","registry.preview_gc_plan","registry.list_gc_jobs",
      "registry.get_artifact_retention","registry.list_tasks","registry.get_task","registry.get_attestations",
      "registry.list_advisories","registry.get_advisory",
      "registry.list_policy_packages","registry.get_policy_package","registry.simulate_policy_package",
      "registry.list_ontology_packages","registry.get_ontology_package",
      "registry.list_de_facto_terms","registry.get_de_facto_terms_analysis",
      "registry.get_usage_signal","registry.get_usage_feedback",
      "registry.get_ontology_current","registry.get_ontology_drift",
      "registry.get_ontology_impact","registry.get_published_ontology_impact",
      "registry.list_pending_reviews",
      "registry.get_attention","registry.list_public_keys","registry.get_public_key",
      "registry.get_trust_root_posture","registry.get_witness_coverage",
      "registry.get_governance_transparency_comparison",
      "registry.get_governance_log","registry.get_governance_log_proof","registry.get_governance_log_replay",
      "registry.list_events",
      "registry.list_transparency_logs","registry.get_transparency_log",
      "registry.get_transparency_log_verification","registry.get_transparency_log_timeline",
      "registry.get_recertification_queue","registry.list_revalidation_jobs","registry.get_revalidation_job",
      "registry.get_tuf_status","registry.get_tuf_metadata","registry.get_tuf_target_content","registry.verify_tuf_target",
      "data.query","data.list_tables","data.describe_table"
    ]' '[.tools[]?.name] as $have | $want - $have | join(",")' <<<"$tools")"
  if [ -z "$missing" ]; then
    ok "mcp tool surface complete ($(jq -r '.tools | length' <<<"$tools") tools)"
  else
    fail "mcp tool surface missing: $missing"
  fi
else
  fail "mcp /v1/tools unreachable"
fi

# 4. Trust roots: without keys, signature gates can never pass.
if keys="$(api_get /v1/public-keys 2>/dev/null)"; then
  count="$(jq -r '.public_keys | length' <<<"$keys")"
  if [ "$count" -gt 0 ]; then
    ok "trusted public keys: $count"
  else
    warn "no trusted public keys registered (require_signature / require_trusted_publisher gates cannot pass)"
  fi
else
  fail "api /v1/public-keys unreachable"
fi

# 5. Transparency posture: revocation/anchoring evidence (optional sidecar).
if logs="$(api_get /v1/transparency-logs 2>/dev/null)"; then
  count="$(jq -r '.transparency_logs | length' <<<"$logs")"
  if [ "$count" -gt 0 ]; then
    ok "transparency logs: $count"
  else
    warn "no transparency log registered (reconciliation reports companion_empty; embedding an external log is optional)"
  fi
else
  warn "api /v1/transparency-logs unavailable"
fi

# 6. Policy packages and declared gates: what "governed the usual way" resolves to.
if policies="$(api_get /v1/policy-packages 2>/dev/null)"; then
  count="$(jq -r '(.policy_packages // []) | length' <<<"$policies")"
  unreadable="$(jq -r '[(.policy_packages // [])[] | select(.gates == null) | .policy_version] | join(",")' <<<"$policies")"
  if [ "$count" -eq 0 ]; then
    warn "no policy packages registered (versions fall back to the unregistered default policy; gates are permissive)"
  elif [ -n "$unreadable" ]; then
    fail "policy packages with unreadable gate metadata: $unreadable"
  else
    pqc_count="$(jq -r '[(.policy_packages // [])[] | select(.gates.require_pqc_signature == true)] | length' <<<"$policies")"
    ontology_count="$(jq -r '[(.policy_packages // [])[] | select(.gates.required_ontology_version != null)] | length' <<<"$policies")"
    ok "policy packages: $count (readable gates; PQC-gated: $pqc_count, ontology-bound: $ontology_count)"
  fi
else
  warn "api /v1/policy-packages unavailable"
fi

# 7. Recertification posture: due/approaching rows need operator attention.
if queue="$(api_get /v1/recertification/queue 2>/dev/null)"; then
  due="$(jq -r '.due_count // 0' <<<"$queue")"
  approaching="$(jq -r '.approaching_count // 0' <<<"$queue")"
  if [ "$due" -gt 0 ]; then
    warn "recertification queue: $due due, $approaching approaching"
  elif [ "$approaching" -gt 0 ]; then
    warn "recertification queue: 0 due, $approaching approaching"
  else
    ok "recertification queue clear"
  fi
else
  warn "api /v1/recertification/queue unavailable"
fi

# 8. Operator-current ontology declarations: exact-version validation does not
# depend on currency, but ontology/impact guidance requires a verified current.
if current="$(api_get /v1/ontology-current 2>/dev/null)"; then
  invalid_kinds="$(jq -r '[(.ontology_current // [])[] | select(.status == "invalid") | .ontology_kind] | join(",")' <<<"$current")"
  current_summary="$(jq -r '[(.ontology_current // [])[] | "\(.ontology_kind)=\(.status)\(if .current_ontology then ":" + .current_ontology.ontology_version else "" end)"] | join(", ")' <<<"$current")"
  if [ -n "$invalid_kinds" ]; then
    fail "operator-current ontology evidence invalid: $invalid_kinds"
  elif [ -z "$current_summary" ]; then
    warn "api /v1/ontology-current returned no declarations"
  else
    skill_declared="$(jq -r '[(.ontology_current // [])[] | select(.ontology_kind == "skill_area" and .status == "declared")] | length' <<<"$current")"
    if [ "$skill_declared" -eq 1 ]; then
      ok "operator-current ontology: $current_summary"
    else
      warn "operator-current ontology: $current_summary (ontology impact reports fail closed; exact-version validation unaffected)"
    fi
  fi
else
  warn "api /v1/ontology-current unavailable"
fi

# 9. Ontology impact attention: certified-version drift/unreadable/mismatch
# rows from the ontology attention category (current declarations are check 8).
if attention="$(api_get '/v1/attention?category=ontology' 2>/dev/null)"; then
  attention_status="$(jq -r '[.categories[]? | select(.category == "ontology") | .status][0] // "missing"' <<<"$attention")"
  impact_critical="$(jq -r '[.items[]? | select(.category == "ontology" and ((.reason // "") | startswith("ontology_impact_")) and .severity == "critical")] | length' <<<"$attention")"
  impact_warning="$(jq -r '[.items[]? | select(.category == "ontology" and ((.reason // "") | startswith("ontology_impact_")) and .severity == "warning")] | length' <<<"$attention")"
  impact_info="$(jq -r '[.items[]? | select(.category == "ontology" and ((.reason // "") | startswith("ontology_impact_")) and .severity == "info")] | length' <<<"$attention")"
  if [ "$attention_status" = "unavailable" ]; then
    warn "ontology impact attention unavailable (current/impact read failed or exceeded bounds)"
  elif [ "$attention_status" != "ok" ]; then
    warn "ontology impact attention category missing from /v1/attention"
  elif [ "$impact_critical" -gt 0 ] || [ "$impact_warning" -gt 0 ]; then
    warn "ontology impact attention: $impact_critical critical, $impact_warning warning, $impact_info info — inspect /v1/attention?category=ontology"
  else
    ok "ontology impact attention clear"
  fi
else
  warn "api /v1/attention?category=ontology unavailable"
fi

# 10. Certification + freshness posture (beta metric T2.1; warn-only).
if skills="$(api_get /v1/skills 2>/dev/null)"; then
  total="$(jq -r '.skills | length' <<<"$skills")"
  certified="$(jq -r '[.skills[].trust.lifecycle_status] | map(select(. == "certified")) | length' <<<"$skills")"
  if [ "$total" -eq 0 ]; then
    warn "no skills registered"
  elif [ "$certified" -eq "$total" ]; then
    ok "certification share: $certified/$total active skills certified"
  else
    warn "certification share: $certified/$total skills report a certified active version (beta target: >=90%)"
  fi
else
  fail "api /v1/skills unreachable"
fi

# 11. Review queue: pending human reviews block gated publishes.
if pending="$(api_get /v1/reviews/pending 2>/dev/null)"; then
  count="$(jq -r '.pending | length' <<<"$pending")"
  if [ "$count" -eq 0 ]; then
    ok "review queue clear"
  else
    warn "review queue has $count pending item(s)"
  fi
else
  warn "api /v1/reviews/pending unavailable"
fi

# 12. Data sources: readiness for the approved connector path.
if sources="$(mcp_get /v1/data-sources 2>/dev/null)"; then
  not_ready="$(jq -r '[.data_sources[] | select(.ready != true) | .data_source] | join(",")' <<<"$sources")"
  summary="$(jq -r '[.data_sources[] | "\(.data_source):\(.mode)"] | join(" ")' <<<"$sources")"
  if [ -z "$not_ready" ]; then
    ok "data sources ready ($summary)"
  else
    warn "data sources not ready: $not_ready ($summary)"
  fi
else
  warn "mcp /v1/data-sources unavailable"
fi

# 13. Advisories: active threat-intel posture (informational).
if advisories="$(api_get /v1/advisories 2>/dev/null)"; then
  ok "advisories: $(jq -r '.advisories | length' <<<"$advisories") recorded"
else
  warn "api /v1/advisories unavailable"
fi

# 14. Lock doctor (optional): fail-closed verification of pinned publications.
if [ -n "$LOCK_FILE" ]; then
  if [ ! -f "$LOCK_FILE" ]; then
    fail "lock file not found: $LOCK_FILE"
  elif [ ! -f "$REPO_ROOT/client/registry-cli/dist/main.js" ]; then
    warn "lock doctor skipped: build registry-cli first (client/registry-cli npm run build)"
  else
    if (cd "$REPO_ROOT" && API_ORIGIN="$API_ORIGIN" node client/registry-cli/dist/main.js verify lock --lock-file "$LOCK_FILE" --strict >/dev/null 2>&1); then
      ok "lock doctor: $LOCK_FILE verified strict"
    else
      fail "lock doctor: $LOCK_FILE failed strict verification (run the command for the report)"
    fi
  fi
fi

printf '== summary: %d ok, %d warn, %d fail\n' "$oks" "$warns" "$fails"
if [ "$fails" -gt 0 ]; then
  exit 1
fi
exit 0
