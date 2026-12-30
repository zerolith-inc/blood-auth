/-
  Capabilities.lean: Pure capability, actor separation, MFA step-up,
  cross-tenant non-interference, and API-key least-privilege laws for blood-auth.
-/

namespace BloodAuth

abbrev UserId := Nat
abbrev OrgId := Nat
abbrev Perm := Nat

inductive Actor where
  | browserSession (uid : UserId) (mfaVerified : Bool) (mfaFresh : Bool)
  | bearerSession  (uid : UserId) (mfaVerified : Bool) (mfaFresh : Bool)
  | apiKey         (ownerUid : UserId) (boundOrg : Option OrgId) (scopes : List Perm)
  deriving DecidableEq, Repr

structure Membership where
  orgId : OrgId
  userId : UserId
  perms : List Perm
  deriving DecidableEq, Repr

def hasSignedIn : Option Actor → Bool
  | some _ => true
  | none   => false

/-- StepUp requires an interactive session with verified and fresh MFA; API keys never satisfy StepUp. -/
def hasStepUp : Option Actor → Bool
  | some (Actor.browserSession _ true true) => true
  | some (Actor.bearerSession  _ true true) => true
  | _ => false

def memberPerms (ms : List Membership) (org : OrgId) (uid : UserId) : List Perm :=
  match ms.find? (fun m => decide (m.orgId = org ∧ m.userId = uid)) with
  | some m => m.perms
  | none   => []

/-- Authorize `perm` in `targetOrg` under least-privilege intersection for API keys. -/
def authorizeOrg (ms : List Membership) (actor : Option Actor) (targetOrg : OrgId) (perm : Perm) : Bool :=
  match actor with
  | none => false
  | some (Actor.browserSession uid _ _) =>
      decide (perm ∈ memberPerms ms targetOrg uid)
  | some (Actor.bearerSession uid _ _) =>
      decide (perm ∈ memberPerms ms targetOrg uid)
  | some (Actor.apiKey ownerUid boundOrg scopes) =>
      let orgMatches := match boundOrg with
        | some o => decide (o = targetOrg)
        | none   => true
      orgMatches && decide (perm ∈ scopes) && decide (perm ∈ memberPerms ms targetOrg ownerUid)

/-- Law 1: Unauthenticated requests never obtain SignedIn, StepUp, or Org authorization. -/
theorem unauthenticated_denied (ms : List Membership) (org : OrgId) (p : Perm) :
    hasSignedIn none = false ∧ hasStepUp none = false ∧ authorizeOrg ms none org p = false := by
  simp [hasSignedIn, hasStepUp, authorizeOrg]

/-- Law 2: StepUp implies SignedIn, and no API key ever satisfies StepUp. -/
theorem stepUp_implies_signedIn (a : Option Actor) :
    hasStepUp a = true → hasSignedIn a = true := by
  intro h
  cases a with
  | none => simp [hasStepUp] at h
  | some act => simp [hasSignedIn]

theorem apiKey_never_stepUp (uid : UserId) (org : Option OrgId) (scopes : List Perm) :
    hasStepUp (some (Actor.apiKey uid org scopes)) = false := by
  rfl

/-- Law 3: API key authorization enforces strict least-privilege intersection (scope ∧ member perm ∧ org bound). -/
theorem apiKey_cannot_escalate_beyond_scopes
    (ms : List Membership) (uid : UserId) (boundOrg : Option OrgId)
    (scopes : List Perm) (targetOrg : OrgId) (p : Perm)
    (hNotInScope : p ∉ scopes) :
    authorizeOrg ms (some (Actor.apiKey uid boundOrg scopes)) targetOrg p = false := by
  simp [authorizeOrg, hNotInScope]

theorem apiKey_bound_to_org_rejects_other_org
    (ms : List Membership) (uid : UserId) (keyOrg targetOrg : OrgId)
    (scopes : List Perm) (p : Perm)
    (hDiff : keyOrg ≠ targetOrg) :
    authorizeOrg ms (some (Actor.apiKey uid (some keyOrg) scopes)) targetOrg p = false := by
  simp [authorizeOrg, hDiff]

/-- Law 4: Cross-tenant non-interference: mutating memberships of `otherOrg ≠ targetOrg`
    never alters `memberPerms` or `authorizeOrg` in `targetOrg`. -/
theorem memberPerms_tenant_isolated
    (ms : List Membership) (m : Membership) (targetOrg : OrgId) (uid : UserId)
    (hOther : m.orgId ≠ targetOrg) :
    memberPerms (m :: ms) targetOrg uid = memberPerms ms targetOrg uid := by
  have hCond : decide (m.orgId = targetOrg ∧ m.userId = uid) = false := by
    simp [hOther]
  simp [memberPerms, List.find?, hCond]

theorem authorizeOrg_tenant_isolated
    (ms : List Membership) (m : Membership) (actor : Option Actor) (targetOrg : OrgId) (p : Perm)
    (hOther : m.orgId ≠ targetOrg) :
    authorizeOrg (m :: ms) actor targetOrg p = authorizeOrg ms actor targetOrg p := by
  cases actor with
  | none => rfl
  | some act =>
    cases act <;> simp [authorizeOrg, memberPerms_tenant_isolated ms m targetOrg _ hOther]

end BloodAuth
