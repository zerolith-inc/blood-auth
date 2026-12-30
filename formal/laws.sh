#!/usr/bin/env bash
# Formal specification checks (Lean 4, Z3 SMT, Alloy 6, and TLA+ TLC).
# Named proofs must hold and intentionally weakened rules must produce counterexample witnesses.
set -euo pipefail
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

SUITE="${1:-all}"

for model in Capabilities MigrationOrder; do
    lean -DwarningAsError=true "lean/$model.lean"
done
echo "Lean: capability isolation, least-privilege API keys, and migration ledger laws checked"

# Z3: verify every named PROOF:* is unsat, every REFUTE:* is sat, and required baseline obligations are present.
z3 -T:15 smt/TokenSecurity.smt2 > "$work/smt.out"
python3 -I -B - "$work/smt.out" <<'PY'
from pathlib import Path
import sys

lines = [ln.strip().strip('"') for ln in Path(sys.argv[1]).read_text().splitlines() if ln.strip()]
if len(lines) % 2 != 0:
    sys.exit(f"Malformed Z3 tagged output: {lines}")
observed: dict[str, str] = {}
for i in range(0, len(lines), 2):
    tag, verdict = lines[i], lines[i + 1]
    if tag in observed:
        sys.exit(f"Duplicate Z3 check tag: {tag}")
    if tag.startswith("PROOF:") and verdict != "unsat":
        sys.exit(f"Z3 proof failed ({tag} -> {verdict})")
    if tag.startswith("REFUTE:") and verdict != "sat":
        sys.exit(f"Z3 negative control failed to refute ({tag} -> {verdict})")
    if not tag.startswith(("PROOF:", "REFUTE:")):
        sys.exit(f"Unknown Z3 tag prefix: {tag}")
    observed[tag] = verdict

required = {
    "PROOF:cookie_host_prefix",
    "REFUTE:cookie_host_prefix_unconditional",
    "PROOF:csrf_and_header_precedence",
    "REFUTE:bearer_cookie_fallback",
    "PROOF:webauthn_flags_and_clone_counter",
    "REFUTE:webauthn_non_strict_counter",
    "PROOF:totp_monotonic_watermark",
    "REFUTE:totp_missing_watermark",
    "PROOF:open_redirect_guard",
    "REFUTE:open_redirect_protocol_relative",
    "PROOF:email_otp_attempt_ceiling",
    "REFUTE:email_otp_unbounded_attempts",
    "PROOF:oauth_form_post_cookie_security",
    "REFUTE:samesite_none_without_secure",
}
missing = required - observed.keys()
if missing:
    sys.exit(f"Missing required Z3 obligations: {sorted(missing)}")
PY
echo "Z3: named token/cookie/CSRF/WebAuthn/TOTP invariants proved and weakened rules refuted"

# Alloy 6: relational checks must have 0 counterexamples; negative-control runs must find >= 1 witness.
alloy6 exec -q -t none -o "$work/alloy" -c '*' alloy/MultiTenantRbac.als
jq -e '.commands |
    (.CrossTenantIsolation.type == "check" and (.CrossTenantIsolation.solution | length) == 0) and
    (.TeamBoundToMemberOrg.type == "check" and (.TeamBoundToMemberOrg.solution | length) == 0) and
    (.ApiKeyLeastPrivilege.type == "check" and (.ApiKeyLeastPrivilege.solution | length) == 0) and
    (.SsoRequiresVerifiedDomain.type == "check" and (.SsoRequiresVerifiedDomain.solution | length) == 0) and
    (.BannedUserAndApiKeyDenied.type == "check" and (.BannedUserAndApiKeyDenied.solution | length) == 0) and
    (.SoleOwnerLeavePreservesOwner.type == "check" and (.SoleOwnerLeavePreservesOwner.solution | length) == 0) and
    (.WitnessUnverifiedSsoHijack.type == "run" and (.WitnessUnverifiedSsoHijack.solution | length) >= 1) and
    (.WitnessCrossOrgTeamBug.type == "run" and (.WitnessCrossOrgTeamBug.solution | length) >= 1) and
    (.WitnessApiKeyScopeEscalation.type == "run" and (.WitnessApiKeyScopeEscalation.solution | length) >= 1) and
    (.WitnessSoleOwnerOrphanBug.type == "run" and (.WitnessSoleOwnerOrphanBug.solution | length) >= 1)' \
    "$work/alloy/receipt.json" >/dev/null
echo "Alloy: multi-tenant RBAC, team org-containment, API key scope, and SSO domain checks passed (negative witnesses >= 1)"

if [[ "$SUITE" != "quick" ]]; then
    mkdir -p "$work/tla"
    cp tla/SessionLifecycle.tla "$work/tla/"

    cat > "$work/tla/SessionLifecycle.cfg" <<'CFG'
CONSTANT
    BugUnboundCache = FALSE
    BugStrictUsesCache = FALSE
    BugNonAtomicToken = FALSE
INIT Init
NEXT Next
INVARIANT
    TypeOk
    NoForgedOrSwappedCacheAuth
    BoundedCacheWindowOnly
    StrictOpsImmediateRevocation
    SingleUseTokenAtMostOnce
CFG
    (cd "$work/tla" && tlc -cleanup -workers 1 SessionLifecycle.tla -config SessionLifecycle.cfg) > "$work/tla/safe.log" 2>&1 || {
        cat "$work/tla/safe.log" >&2
        exit 1
    }
    grep -q "Model checking completed. No error has been found." "$work/tla/safe.log"

    for bug_case in \
        "BugUnboundCache:NoForgedOrSwappedCacheAuth" \
        "BugStrictUsesCache:StrictOpsImmediateRevocation" \
        "BugNonAtomicToken:SingleUseTokenAtMostOnce"
    do
        bug_flag="${bug_case%%:*}"
        expected_inv="${bug_case##*:}"
        b1="FALSE"; b2="FALSE"; b3="FALSE"
        [[ "$bug_flag" == "BugUnboundCache" ]] && b1="TRUE"
        [[ "$bug_flag" == "BugStrictUsesCache" ]] && b2="TRUE"
        [[ "$bug_flag" == "BugNonAtomicToken" ]] && b3="TRUE"
        cat > "$work/tla/${bug_flag}.cfg" <<CFG
CONSTANT
    BugUnboundCache = $b1
    BugStrictUsesCache = $b2
    BugNonAtomicToken = $b3
INIT Init
NEXT Next
INVARIANT
    TypeOk
    NoForgedOrSwappedCacheAuth
    BoundedCacheWindowOnly
    StrictOpsImmediateRevocation
    SingleUseTokenAtMostOnce
CFG
        if (cd "$work/tla" && tlc -cleanup -workers 1 SessionLifecycle.tla -config "${bug_flag}.cfg") > "$work/tla/${bug_flag}.log" 2>&1; then
            echo "TLC failed to refute intentional bug: $bug_flag" >&2
            exit 1
        fi
        grep -q "Invariant ${expected_inv} is violated" "$work/tla/${bug_flag}.log" || {
            echo "TLC failed for unexpected reason on $bug_flag:" >&2
            cat "$work/tla/${bug_flag}.log" >&2
            exit 1
        }
    done
    echo "TLA+/TLC: session lifecycle, encrypted cookie cache bounds, and atomic one-time token concurrency verified (3 bug models refuted)"
fi
