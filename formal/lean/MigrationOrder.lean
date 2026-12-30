/-
  MigrationOrder.lean: Per-plugin migration ledger integrity, checksum tamper
  rejection, idempotency, and incremental plugin-addition preservation laws.
-/

namespace BloodAuth.Migration

abbrev PluginId := Nat
abbrev Version := Nat
abbrev Checksum := Nat

structure Step where
  plugin : PluginId
  version : Version
  checksum : Checksum
  deriving DecidableEq, Repr

inductive Outcome where
  | ok (ledger : List Step)
  | mismatch (plugin : PluginId) (version : Version)
  deriving DecidableEq, Repr

def lookupStep (ledger : List Step) (plugin : PluginId) (version : Version) : Option Step :=
  ledger.find? (fun s => decide (s.plugin = plugin ∧ s.version = version))

def applyOne (ledger : List Step) (s : Step) : Outcome :=
  match lookupStep ledger s.plugin s.version with
  | none => Outcome.ok (ledger ++ [s])
  | some prev =>
      if prev.checksum = s.checksum then
        Outcome.ok ledger
      else
        Outcome.mismatch s.plugin s.version

def applyAll : List Step → List Step → Outcome
  | ledger, [] => Outcome.ok ledger
  | ledger, s :: rest =>
      match applyOne ledger s with
      | Outcome.ok next => applyAll next rest
      | Outcome.mismatch p v => Outcome.mismatch p v

/-- Law 1: Re-applying an already-recorded step with an identical checksum is idempotent. -/
theorem applyOne_idempotent_on_same_checksum
    (ledger : List Step) (s : Step)
    (hFound : lookupStep ledger s.plugin s.version = some s) :
    applyOne ledger s = Outcome.ok ledger := by
  simp [applyOne, hFound]

/-- Law 2: Tampering with the checksum of an already-applied (plugin, version) always fails with mismatch. -/
theorem applyOne_rejects_checksum_tamper
    (ledger : List Step) (prev incoming : Step)
    (hFound : lookupStep ledger incoming.plugin incoming.version = some prev)
    (hTamper : prev.checksum ≠ incoming.checksum) :
    applyOne ledger incoming = Outcome.mismatch incoming.plugin incoming.version := by
  simp [applyOne, hFound, hTamper]

/-- Law 3: Adding a brand-new plugin step whose (plugin, version) is absent preserves all existing ledger entries as a prefix. -/
theorem applyOne_new_step_preserves_prefix
    (ledger : List Step) (s : Step)
    (hFresh : lookupStep ledger s.plugin s.version = none) :
    applyOne ledger s = Outcome.ok (ledger ++ [s]) := by
  simp [applyOne, hFresh]

/-- Law 4: Existing lookup entries for previously migrated plugins remain intact after appending a distinct plugin's step. -/
theorem lookup_preserved_across_new_plugin
    (ledger : List Step) (newStep : Step) (p : PluginId) (v : Version) (existing : Step)
    (hExisting : lookupStep ledger p v = some existing) :
    lookupStep (ledger ++ [newStep]) p v = some existing := by
  unfold lookupStep at *
  induction ledger with
  | nil => simp [List.find?] at hExisting
  | cons hd tl ih =>
      simp only [List.cons_append, List.find?] at hExisting ⊢
      split at hExisting
      · exact hExisting
      · exact ih hExisting

end BloodAuth.Migration
