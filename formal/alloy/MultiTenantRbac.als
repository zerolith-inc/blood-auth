module MultiTenantRbac

sig Perm {}
sig Domain {}
sig User {
    emailDomain: one Domain,
    banned: lone Org // non-empty denotes banned/disabled user flag
}
sig Org {}

sig OrgRole {
    org: one Org,
    perms: set Perm,
    isOwnerRole: lone Org // non-empty denotes owner role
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
    no u.banned
    p in effectiveMemberPerms[u, o]
}

pred apiKeyCan[k: ApiKey, o: Org, p: Perm] {
    no k.revoked
    no k.owner.banned
    (some k.boundOrg implies k.boundOrg = o)
    p in k.scopes
    p in effectiveMemberPerms[k.owner, o]
}

pred ssoJitAllowed[s: SsoProvider, u: User, targetOrg: Org] {
    some s.verified
    s.org = targetOrg
    u.emailDomain = s.domain
}

// Check 1: Every permission exercised by `u` in `o` originates strictly from an `OrgRole` owned by that exact `o` (requires WellFormed role-org isolation).
check CrossTenantIsolation {
    WellFormed implies (
        all u: User, o: Org, p: Perm |
            userCan[u, o, p] implies (some m: Member, r: m.roles | m.user = u and m.org = o and r.org = o and p in r.perms)
    )
} for 4

pred teamAddAllowed[t: Team, target: User] {
    some m: Member | m.org = t.org and m.user = target
}

// Check 2: Every existing TeamMember and every user admitted by `teamAddAllowed` maps to a unique org membership in `t.org` (requires WellFormed uniqueness + team-org containment + teamAddAllowed).
check TeamBoundToMemberOrg {
    WellFormed implies (
        (all tm: TeamMember | one m: Member | m.user = tm.user and m.org = tm.team.org)
        and (all t: Team, u: User | teamAddAllowed[t, u] implies (one m: Member | m.user = u and m.org = t.org))
    )
} for 4

// Check 3: An API key never grants a permission outside its scopes or outside an `OrgRole` belonging to that exact `o`.
check ApiKeyLeastPrivilege {
    WellFormed implies (
        all k: ApiKey, o: Org, p: Perm |
            apiKeyCan[k, o, p] implies (
                p in k.scopes and no k.revoked
                and (some m: Member, r: m.roles | m.user = k.owner and m.org = o and r.org = o and p in r.perms)
            )
    )
} for 4

// Check 4: SSO JIT provisioning routes any user's email domain to at most one verified target organization (requires WellFormed domain uniqueness + verified domain check).
check SsoRequiresVerifiedDomain {
    WellFormed implies (
        (all u: User | lone o: Org | some s: SsoProvider | ssoJitAllowed[s, u, o])
        and (all s: SsoProvider, u: User, o: Org | ssoJitAllowed[s, u, o] implies (some s.verified and s.org = o and u.emailDomain = s.domain))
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

fun orgOwners[o: Org]: set Member {
    { m: Member | m.org = o and some r: m.roles | some r.isOwnerRole }
}

fun orgMembers[o: Org]: set Member {
    { m: Member | m.org = o }
}

pred memberLeaveAllowed[m: Member] {
    #(orgMembers[m.org]) > 1 implies #(orgOwners[m.org] - m) >= 1
}

// Check 5: A banned/disabled user cannot exercise org permissions directly or via any unrevoked API key.
check BannedUserAndApiKeyDenied {
    WellFormed implies (
        all u: User, k: ApiKey, o: Org, p: Perm |
            some u.banned implies (
                not userCan[u, o, p] and (k.owner = u implies not apiKeyCan[k, o, p])
            )
    )
} for 4

// Check 6: Whenever `memberLeaveAllowed[m]` holds on an organization with >1 members, removing `m` leaves >=1 owner.
check SoleOwnerLeavePreservesOwner {
    WellFormed implies (
        all m: Member |
            (#(orgMembers[m.org]) > 1 and some orgOwners[m.org] and memberLeaveAllowed[m]) implies
                some (orgOwners[m.org] - m)
    )
} for 4

// Negative Witness 4: Omitting `memberLeaveAllowed` permits a multi-member organization's sole owner to leave it ownerless.
run WitnessSoleOwnerOrphanBug {
    WellFormed
    some o: Org, m: Member |
        m in orgOwners[o] and #(orgMembers[o]) > 1 and no (orgOwners[o] - m)
} for 3
