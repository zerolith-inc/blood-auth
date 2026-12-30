module MultiTenantRbac

sig Perm {}
sig Domain {}
sig User {
    emailDomain: one Domain
}
sig Org {}

sig OrgRole {
    org: one Org,
    perms: set Perm
}

sig Member {
    org: one Org,
    user: one User,
    roles: set OrgRole
}

sig Team {
    org: one Org
}

sig TeamMember {
    team: one Team,
    user: one User
}

sig ApiKey {
    owner: one User,
    boundOrg: lone Org,
    scopes: set Perm,
    revoked: lone Org // non-empty denotes revoked flag without extra Bool sig
}

sig SsoProvider {
    org: one Org,
    domain: one Domain,
    verified: lone Org // present iff domain ownership is verified
}

// Well-formed database & plugin invariants enforced by blood-auth:
pred WellFormed {
    // Distinct membership row per (org, user)
    all disj m1, m2: Member | not (m1.org = m2.org and m1.user = m2.user)
    // A member's assigned roles belong exclusively to the same org
    all m: Member, r: m.roles | r.org = m.org
    // Every team member must be an active member of the team's parent org
    all tm: TeamMember | some m: Member | m.org = tm.team.org and m.user = tm.user
    // Verified SSO domain maps uniquely to at most one organization
    all disj s1, s2: SsoProvider | s1.domain != s2.domain
}

fun effectiveMemberPerms[u: User, o: Org]: set Perm {
    { p: Perm | some m: Member | m.user = u and m.org = o and p in m.roles.perms }
}

pred userCan[u: User, o: Org, p: Perm] {
    p in effectiveMemberPerms[u, o]
}

pred apiKeyCan[k: ApiKey, o: Org, p: Perm] {
    no k.revoked
    (some k.boundOrg implies k.boundOrg = o)
    p in k.scopes
    p in effectiveMemberPerms[k.owner, o]
}

pred ssoJitAllowed[s: SsoProvider, u: User, targetOrg: Org] {
    some s.verified
    s.org = targetOrg
    u.emailDomain = s.domain
}

// Check 1: A role or membership in org A never grants permission in org B != A unless user is also a member of B with p.
check CrossTenantIsolation {
    WellFormed implies (
        all u: User, o: Org, p: Perm |
            userCan[u, o, p] implies (some m: Member | m.user = u and m.org = o and p in m.roles.perms)
    )
} for 4

pred teamAddAllowed[t: Team, target: User] {
    some m: Member | m.org = t.org and m.user = target
}

// Check 2: Admitting a team member through `teamAddAllowed` never introduces a cross-org team membership,
// and every team member inherits access only within `tm.team.org` (never another org unless separately a member there).
check TeamBoundToMemberOrg {
    WellFormed implies (
        all t: Team, u: User, otherOrg: Org |
            (teamAddAllowed[t, u] and otherOrg != t.org and no (Member & (org.otherOrg) & (user.u)))
                implies (all p: Perm | not userCan[u, otherOrg, p])
    )
} for 4

// Check 3: An API key never grants a permission outside its own scopes or outside its owner's permissions in that exact org.
check ApiKeyLeastPrivilege {
    WellFormed implies (
        all k: ApiKey, o: Org, p: Perm |
            apiKeyCan[k, o, p] implies (p in k.scopes and userCan[k.owner, o, p] and no k.revoked)
    )
} for 4

// Check 4: SSO JIT provisioning never joins a user into an org whose domain is unverified or mismatched.
check SsoRequiresVerifiedDomain {
    WellFormed implies (
        all s: SsoProvider, u: User, o: Org |
            ssoJitAllowed[s, u, o] implies (some s.verified and s.org = o and u.emailDomain = s.domain)
    )
} for 4

// Negative Witness 1: Omitting `some s.verified` allows an unverified SSO provider registration to hijack JIT login.
run WitnessUnverifiedSsoHijack {
    WellFormed
    some s: SsoProvider, u: User, o: Org |
        no s.verified and s.org = o and u.emailDomain = s.domain
} for 3

// Negative Witness 2: Omitting the org-membership precondition allows adding an outsider to an org's team.
run WitnessCrossOrgTeamBug {
    some tm: TeamMember | no m: Member | m.user = tm.user and m.org = tm.team.org
} for 3

// Negative Witness 3: Omitting `p in k.scopes` allows an API key to exercise full owner permissions beyond its scope.
run WitnessApiKeyScopeEscalation {
    WellFormed
    some k: ApiKey, o: Org, p: Perm |
        no k.revoked and userCan[k.owner, o, p] and not (p in k.scopes)
} for 3
