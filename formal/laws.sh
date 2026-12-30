#!/usr/bin/env bash
# Formal specification checks (Lean 4, Z3 SMT, Alloy 6, and TLA+ TLC).
# Positive invariants must hold and intentionally weakened rules must produce witnesses.
set -euo pipefail
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

SUITE="${1:-all}"

for model in Capabilities MigrationOrder; do
    lean -DwarningAsError=true "lean/$model.lean"
done
echo "Lean: capability isolation, least-privilege API keys, and migration ledger laws checked"

# Z3: exact expected sat/unsat sequence (4 safety proofs = unsat, 4 broken rules = sat).
z3 -T:15 smt/TokenSecurity.smt2 > "$work/smt.out"
diff -u <(printf '%s\n' unsat sat unsat sat unsat sat unsat sat) "$work/smt.out"
echo "Z3: 4 token/cookie/CSRF/WebAuthn/TOTP invariants proved, 4 weakened rules refuted"

# Alloy 6: 4 relational checks must have 0 counterexamples; 3 negative-control runs must produce witnesses.
alloy6 exec -q -t none -o "$work/alloy" -c '*' alloy/MultiTenantRbac.als
jq -e '.commands |
    (.CrossTenantIsolation.type == "check" and (.CrossTenantIsolation.solution | length) == 0) and
    (.TeamBoundToMemberOrg.type == "check" and (.TeamBoundToMemberOrg.solution | length) == 0) and
    (.ApiKeyLeastPrivilege.type == "check" and (.ApiKeyLeastPrivilege.solution | length) == 0) and
    (.SsoRequiresVerifiedDomain.type == "check" and (.SsoRequiresVerifiedDomain.solution | length) == 0) and
    (.WitnessUnverifiedSsoHijack.type == "run" and (.WitnessUnverifiedSsoHijack.solution | length) == 1) and
    (.WitnessCrossOrgTeamBug.type == "run" and (.WitnessCrossOrgTeamBug.solution | length) == 1) and
    (.WitnessApiKeyScopeEscalation.type == "run" and (.WitnessApiKeyScopeEscalation.solution | length) == 1)' \
    "$work/alloy/receipt.json" >/dev/null
echo "Alloy: multi-tenant RBAC, team org-containment, API key scope, and SSO domain checks passed (3 negative witnesses confirmed)"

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

    # Negative controls: each single bug flag MUST violate its target invariant under TLC.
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
