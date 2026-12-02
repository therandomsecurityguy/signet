#!/usr/bin/env bash
# Runtime dependency audit gate with explicit, expiry-checked exceptions.
#
# Runs `npm audit --omit=dev` against one workspace and fails on every
# moderate-or-higher advisory EXCEPT those listed in
# security/npm-audit-allowlist.json (GHSA id(s) + package(s) + expiry + reason;
# a grouped entry lists every advisory in its `ghsas` array explicitly).
# An expired entry fails the gate, so waivers cannot rot silently.
#
# Usage:
#   scripts/npm-audit-gate.sh <workspace>          # e.g. service/mcp
#   SIGNET_NPM_AUDIT_ALLOWLIST=/path.json ...      # alternate allowlist (tests)
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
workspace="${1:-}"
if [[ -z "$workspace" ]]; then
  echo "usage: $0 <workspace>" >&2
  exit 2
fi
allowlist="${SIGNET_NPM_AUDIT_ALLOWLIST:-$root/security/npm-audit-allowlist.json}"
if [[ ! -f "$root/$workspace/package-lock.json" ]]; then
  echo "no package-lock.json in $workspace" >&2
  exit 2
fi

audit_json="$(cd "$root/$workspace" && npm audit --omit=dev --audit-level=moderate --json 2>/dev/null || true)"

SIGNET_AUDIT_JSON="$audit_json" SIGNET_ALLOWLIST="$allowlist" WORKSPACE="$workspace" python3 - <<'PY'
import json, os, sys
from datetime import date

workspace = os.environ["WORKSPACE"]
raw = os.environ.get("SIGNET_AUDIT_JSON", "")
allow_path = os.environ["SIGNET_ALLOWLIST"]

try:
    audit = json.loads(raw) if raw.strip() else {}
except json.JSONDecodeError:
    # npm failing to produce JSON (network, npm error) must not pass silently.
    print(f"FAIL {workspace}: could not parse npm audit JSON output")
    sys.exit(1)

try:
    with open(allow_path) as fh:
        allowlist = json.load(fh).get("allow", [])
except (OSError, json.JSONDecodeError) as err:
    print(f"FAIL {workspace}: cannot read allowlist {allow_path}: {err}")
    sys.exit(1)

today = date.today()
def expires_ok(entry):
    try:
        return date.fromisoformat(entry["expires"]) >= today
    except (KeyError, ValueError):
        return False

def ghsa_of(via):
    import re
    url = via.get("url") or ""
    match = re.search(r"GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}", url, re.IGNORECASE)
    return match.group(0) if match else None

failing = 0
waived = []
for pkg, vuln in (audit.get("vulnerabilities") or {}).items():
    severity = vuln.get("severity")
    if severity not in ("moderate", "high", "critical"):
        continue
    for via in vuln.get("via") or []:
        if not isinstance(via, dict):
            continue  # transitive pointer row; the real advisory row carries the details
        ghsa = ghsa_of(via)
        if ghsa is None:
            print(f"FAIL {workspace}: {pkg} ({severity}) has an advisory without a GHSA url: {via.get('title')}")
            failing += 1
            continue
        def entry_covers(e):
            if pkg not in e.get("packages", []):
                return False
            # Grouped form: {"packages": [...], "ghsas": [id, ...]} — every
            # advisory must still be listed explicitly (anything unlisted
            # fails, so new advisories always surface for review).
            if "ghsas" in e:
                return ghsa.lower() in {(g or "").lower() for g in e.get("ghsas", [])}
            return (e.get("ghsa") or "").lower() == ghsa.lower()

        match = next((e for e in allowlist if entry_covers(e)), None)
        title = (via.get("title") or "")[:70]
        if match is None:
            print(f"FAIL {workspace}: {pkg} {severity} — {ghsa} {title} (not allowlisted)")
            failing += 1
        elif not expires_ok(match):
            print(f"FAIL {workspace}: {pkg} {severity} — {ghsa} waiver expired "
                  f"({match.get('expires')}); re-review security/npm-audit-allowlist.json")
            failing += 1
        else:
            waived.append(f"{pkg} {severity} — {ghsa} waived until {match['expires']}")

if failing:
    sys.exit(1)
if waived:
    for line in waived:
        print(f"ok   {workspace}: {line}")
else:
    print(f"ok   {workspace}: no moderate-or-higher advisories in runtime dependencies")
PY
