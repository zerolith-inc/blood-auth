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

/-- Account status & impersonation envelope evaluated before minting or honoring capabilities. -/
structure SessionEnvelope where
  actor : Actor
  userDisabled : Bool
  impersonatedBy : Option UserId
  deriving DecidableEq, Repr

def activeSignedIn (env : Option SessionEnvelope) : Bool :=
  match env with
  | some e => !e.userDisabled && hasSignedIn (some e.actor)
  | none   => false

/-- Impersonated sessions and disabled users never satisfy StepUp. -/
def activeStepUp (env : Option SessionEnvelope) : Bool :=
  match env with
  | some e => !e.userDisabled && e.impersonatedBy.isNone && hasStepUp (some e.actor)
  | none   => false

def activeAuthorizeOrg (ms : List Membership) (env : Option SessionEnvelope) (targetOrg : OrgId) (perm : Perm) : Bool :=
  match env with
  | some e => !e.userDisabled && authorizeOrg ms (some e.actor) targetOrg perm
  | none   => false

def canImpersonate (callerIsAdmin : Bool) (callerDisabled : Bool) (callerImpersonatedBy : Option UserId)
    (targetIsAdmin : Bool) (targetDisabled : Bool) : Bool :=
  callerIsAdmin && !callerDisabled && callerImpersonatedBy.isNone && !targetIsAdmin && !targetDisabled

def canRemoveCredential (totalInteractiveCredentials : Nat) : Bool :=
  decide (totalInteractiveCredentials > 1)

/-- Law 5: Disabled / banned users never obtain SignedIn, StepUp, or Org authorization (including API keys). -/
theorem disabled_user_denied (ms : List Membership) (act : Actor) (imp : Option UserId) (org : OrgId) (p : Perm) :
    activeSignedIn (some ⟨act, true, imp⟩) = false ∧
    activeStepUp (some ⟨act, true, imp⟩) = false ∧
    activeAuthorizeOrg ms (some ⟨act, true, imp⟩) org p = false := by
  simp [activeSignedIn, activeStepUp, activeAuthorizeOrg]

/-- Law 6: Impersonated sessions never inherit StepUp and can never initiate nested or admin-targeted impersonation. -/
theorem impersonated_never_stepUp (act : Actor) (dis : Bool) (adminUid : UserId) :
    activeStepUp (some ⟨act, dis, some adminUid⟩) = false := by
  simp [activeStepUp]

theorem impersonation_blocks_nested_and_admin_target
    (callerAdmin callerDis targetDis : Bool) (adminUid : UserId) :
    canImpersonate callerAdmin callerDis (some adminUid) false targetDis = false ∧
    canImpersonate callerAdmin callerDis none true targetDis = false := by
  simp [canImpersonate]

/-- Law 7: Removing one interactive credential when `canRemoveCredential total = true` leaves at least one login method. -/
theorem last_credential_removal_preserves_login (total : Nat)
    (hAllowed : canRemoveCredential total = true) :
    total - 1 ≥ 1 := by
  simp [canRemoveCredential] at hAllowed
  omega

end BloodAuth
