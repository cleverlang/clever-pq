/-
  PqProofs/SlhDsaWots.lean

  FIPS 205 (SLH-DSA) WOTS+ chains (w = 16), parametric in the tweakable hash.

  `F c j x` is the chain function of chain `c` at hash address `j` (FIPS 205 sets
  ADRS chain address c and hash address j before every F call).

  Part A  chain(X, i, s) (Alg. 5) and composition
          chain(chain(x, i, s1), i + s1, s2) = chain(x, i, s1 + s2).
  Part B  constant-time masked capture: the kernel signing loop (`slhWotsSign`)
          applies all 15 F steps and keeps `select(digit == step + 1, nodes, selected)`;
          the captured value is chain(sk, 0, d) for every d <= 15 (also the
          capture-then-step variant over step = 0..15).
  Part C  WOTS+ keygen / sign / pkFromSig and sign-then-verify completeness: finishing
          the remaining 15 - d steps from chain(sk, 0, d) recovers chain(sk, 0, 15).
  Part D  the verifier's sorted, lane-refilling batch scheduler (`slhWotsFromSig`):
          jobs in any order (in particular sorted by start digit), refilled into idle
          lanes, stepped in lockstep and scattered back by original chain id, produce
          exactly the scalar chain endpoints, hence the identical T_len input; the
          1020-tick budget always suffices.
-/
import PqProofs.SlhDsaEncoding

namespace PqProofs.SlhDsaWots

set_option linter.unusedVariables false

/-! ### Part A: chains -/

section Chain

variable {α : Type} (F : Nat → α → α)

/-- FIPS 205 Alg. 5 chain(X, i, s): F at hash addresses i, i + 1, ..., i + s - 1. -/
def chain (x : α) (i : Nat) : Nat → α
  | 0 => x
  | s + 1 => F (i + s) (chain x i s)

theorem chain_zero (x : α) (i : Nat) : chain F x i 0 = x := rfl

theorem chain_succ (x : α) (i s : Nat) : chain F x i (s + 1) = F (i + s) (chain F x i s) := rfl

/-- Chain composition (unconditional). -/
theorem chain_add (x : α) (i s1 s2 : Nat) :
    chain F (chain F x i s1) (i + s1) s2 = chain F x i (s1 + s2) := by
  induction s2 with
  | zero => rfl
  | succ s2 ih =>
    rw [chain_succ, ih, ← Nat.add_assoc s1 s2 1, chain_succ, Nat.add_assoc]

/-- **WOTS+ chain composition** in the FIPS 205 range i + s1 + s2 <= w - 1 = 15. -/
theorem chain_compose (x : α) (i s1 s2 : Nat) (h : i + s1 + s2 ≤ 15) :
    chain F (chain F x i s1) (i + s1) s2 = chain F x i (s1 + s2) := chain_add F x i s1 s2

/-- One more step at the end of a chain. -/
theorem chain_snoc (x : α) (i s : Nat) : F (i + s) (chain F x i s) = chain F x i (s + 1) := rfl

end Chain

/-! ### Part B: constant-time masked capture -/

section Masked

variable {α : Type} (F : Nat → α → α)

/-- Branch-free select. -/
def select (b : Bool) (x y : α) : α := if b then x else y

/-- Kernel signing loop of `slhWotsSign` for one lane: starting from
    nodes = selected = sk, for step = 0 .. k - 1: nodes := F step nodes;
    selected := select(digit == step + 1, nodes, selected). -/
def maskedLoop (d : Nat) : Nat → α × α → α × α
  | 0, st => st
  | k + 1, st =>
    let st' := maskedLoop d k st
    let nodes := F k st'.1
    (nodes, select (d == k + 1) nodes st'.2)

theorem maskedLoop_spec (sk : α) (d k : Nat) :
    (maskedLoop F d k (sk, sk)).1 = chain F sk 0 k ∧
    (maskedLoop F d k (sk, sk)).2 = chain F sk 0 (if d ≤ k then d else 0) := by
  induction k with
  | zero =>
    refine ⟨rfl, ?_⟩
    simp only [maskedLoop]
    split <;> rename_i h
    · have : d = 0 := by omega
      subst this; rfl
    · rfl
  | succ k ih =>
    obtain ⟨h1, h2⟩ := ih
    simp only [maskedLoop]
    refine ⟨by rw [h1, chain_succ, Nat.zero_add], ?_⟩
    simp only [select]
    by_cases hd : d = k + 1
    · subst hd
      simp only [beq_self_eq_true, ↓reduceIte, Nat.le_refl]
      rw [h1, ← chain_snoc, Nat.zero_add]
    · have hb : (d == k + 1) = false := by simp [hd]
      simp only [hb, Bool.false_eq_true, ↓reduceIte]
      rw [h2]
      by_cases hk : d ≤ k
      · have : d ≤ k + 1 := by omega
        simp [hk, this]
      · have : ¬ d ≤ k + 1 := by omega
        simp [hk, this]

/-- **Masked capture.**  After the fixed 15-step loop the selected value is exactly
    chain(sk, 0, d) for every digit d <= 15, and the running value is the public
    chain endpoint chain(sk, 0, 15). -/
theorem masked_capture (sk : α) (d : Nat) (hd : d ≤ 15) :
    (maskedLoop F d 15 (sk, sk)).2 = chain F sk 0 d ∧
    (maskedLoop F d 15 (sk, sk)).1 = chain F sk 0 15 := by
  obtain ⟨h1, h2⟩ := maskedLoop_spec F sk d 15
  refine ⟨?_, h1⟩
  rw [h2]; simp only [hd, ↓reduceIte]

/-- Capture-then-step variant: for step = 0 .. k - 1:
    saved := select(step == d, val, saved); val := F step val. -/
def captureLoop (d : Nat) : Nat → α × α → α × α
  | 0, st => st
  | k + 1, st =>
    let st' := captureLoop d k st
    (F k st'.1, select (k == d) st'.1 st'.2)

theorem captureLoop_spec (sk dflt : α) (d k : Nat) :
    (captureLoop F d k (sk, dflt)).1 = chain F sk 0 k ∧
    (captureLoop F d k (sk, dflt)).2 = if d < k then chain F sk 0 d else dflt := by
  induction k with
  | zero => exact ⟨rfl, by simp [captureLoop]⟩
  | succ k ih =>
    obtain ⟨h1, h2⟩ := ih
    simp only [captureLoop]
    refine ⟨by rw [h1, chain_succ, Nat.zero_add], ?_⟩
    simp only [select]
    by_cases hd : k = d
    · subst hd
      simp [h1]
    · have hb : (k == d) = false := by simp [hd]
      simp only [hb, Bool.false_eq_true, ↓reduceIte, h2]
      by_cases hk : d < k
      · have : d < k + 1 := by omega
        simp [hk, this]
      · have : ¬ d < k + 1 := by omega
        simp [hk, this]

/-- **Masked capture over step = 0..15** (16 capture points): saved = chain(sk, 0, d)
    for every d <= 15, independent of the initial saved value. -/
theorem capture_16 (sk dflt : α) (d : Nat) (hd : d ≤ 15) :
    (captureLoop F d 16 (sk, dflt)).2 = chain F sk 0 d := by
  have hlt : d < 16 := by omega
  rw [(captureLoop_spec F sk dflt d 16).2]; simp only [hlt, ↓reduceIte]

end Masked

/-! ### Part C: WOTS+ keygen / sign / verify -/

section Wots

variable {α : Type} (len : Nat) (F : Nat → Nat → α → α) (T : List α → α)

/-- Remaining-step completion: chain(chain(sk, 0, d), d, 15 - d) = chain(sk, 0, 15). -/
theorem chain_complete (G : Nat → α → α) (sk : α) (d : Nat) (hd : d ≤ 15) :
    chain G (chain G sk 0 d) d (15 - d) = chain G sk 0 15 := by
  have h := chain_add G sk 0 d (15 - d)
  rw [Nat.zero_add] at h
  rw [h, Nat.add_sub_cancel' hd]

/-- FIPS 205 Alg. 6 wots_pkGen: T_len of all chain endpoints. -/
def wotsPkGen (sk : Nat → α) : α :=
  T ((List.range len).map (fun c => chain (F c) (sk c) 0 15))

/-- FIPS 205 Alg. 7 wots_sign (digits already computed). -/
def wotsSign (sk : Nat → α) (msg : Nat → Nat) : Nat → α :=
  fun c => chain (F c) (sk c) 0 (msg c)

/-- Scalar chain endpoints recomputed from a signature. -/
def wotsEndpoints (sig : Nat → α) (msg : Nat → Nat) (c : Nat) : α :=
  chain (F c) (sig c) (msg c) (15 - msg c)

/-- FIPS 205 Alg. 8 wots_pkFromSig. -/
def wotsPkFromSig (sig : Nat → α) (msg : Nat → Nat) : α :=
  T ((List.range len).map (wotsEndpoints F sig msg))

/-- **WOTS+ sign-then-verify completeness** for every digit vector with digits <= 15. -/
theorem wots_sign_verify (sk : Nat → α) (msg : Nat → Nat) (hmsg : ∀ c, c < len → msg c ≤ 15) :
    wotsPkFromSig len F T (wotsSign F sk msg) msg = wotsPkGen len F T sk := by
  unfold wotsPkFromSig wotsPkGen
  congr 1
  apply List.map_congr_left
  intro c hc
  rw [List.mem_range] at hc
  exact chain_complete (F c) (sk c) (msg c) (hmsg c hc)

/-- Same, with the FIPS 205 digit vector (message base_2b || checksum) of any n-byte
    message: its digits are always <= 15, so no hypothesis is needed. -/
theorem wots_sign_verify_digits (n : Nat) (M : Nat → Nat) (sk : Nat → α) :
    wotsPkFromSig len F T (wotsSign F sk (PqProofs.SlhDsaEncoding.wotsDigits n M))
        (PqProofs.SlhDsaEncoding.wotsDigits n M) =
      wotsPkGen len F T sk :=
  wots_sign_verify len F T sk _ (fun c _ => PqProofs.SlhDsaEncoding.wotsDigits_le_15 n M c)

end Wots

/-! ### Part D: sorted, lane-refilling batch verifier -/

section Batch

variable {α : Type} (F : Nat → Nat → α → α) (start : Nat → Nat) (sig : Nat → α)

/-- A busy lane: chain id, current step (hash address), current value. -/
structure Lane (α : Type) where
  chain : Nat
  step : Nat
  val : α

def upd (e : Nat → α) (k : Nat) (v : α) : Nat → α := fun j => if j = k then v else e j

/-- Refill: every idle lane (in lane order) takes the next queued job (chain c starts at
    its digit with the signature value). -/
def refillLanes : List (Option (Lane α)) → List Nat → List (Option (Lane α)) × List Nat
  | [], q => ([], q)
  | none :: ls, [] => ((refillLanes ls []).1.cons none, (refillLanes ls []).2)
  | none :: ls, c :: q => ((refillLanes ls q).1.cons (some ⟨c, start c, sig c⟩), (refillLanes ls q).2)
  | some l :: ls, q => ((refillLanes ls q).1.cons (some l), (refillLanes ls q).2)

/-- One lockstep batch hash: every busy lane applies F at its own (chain, step); a lane
    reaching step 15 writes its endpoint to `ends[chain]` and goes idle. -/
def stepLanes : List (Option (Lane α)) → (Nat → α) → List (Option (Lane α)) × (Nat → α)
  | [], e => ([], e)
  | none :: ls, e => ((stepLanes ls e).1.cons none, (stepLanes ls e).2)
  | some l :: ls, e =>
    if l.step + 1 = 15 then
      ((stepLanes ls (upd e l.chain (F l.chain l.step l.val))).1.cons none,
       (stepLanes ls (upd e l.chain (F l.chain l.step l.val))).2)
    else
      ((stepLanes ls e).1.cons (some ⟨l.chain, l.step + 1, F l.chain l.step l.val⟩),
       (stepLanes ls e).2)

structure BState (α : Type) where
  lanes : List (Option (Lane α))
  queue : List Nat
  ends : Nat → α

/-- One tick of the scheduler: refill, break if no lane is active, else hash and scatter. -/
def tick (st : BState α) : Option (BState α) :=
  let r := refillLanes start sig st.lanes st.queue
  if r.1.all (fun l => l.isNone) then none
  else some ⟨(stepLanes F r.1 st.ends).1, r.2, (stepLanes F r.1 st.ends).2⟩

/-- `for (tick in 0 until fuel)` with `break` when no lane is active. -/
def runBatch : Nat → BState α → BState α
  | 0, st => st
  | n + 1, st =>
    match tick F start sig st with
    | none => st
    | some st' => runBatch n st'

/-- Scalar endpoint of chain c (the value the scalar verifier feeds to T_len). -/
def endp (c : Nat) : α := chain (F c) (sig c) (start c) (15 - start c)

/-- Lane invariant: done + remaining = target and the value is the partial chain. -/
def LaneOK (l : Lane α) : Prop :=
  start l.chain ≤ l.step ∧ l.step < 15 ∧
  l.val = chain (F l.chain) (sig l.chain) (start l.chain) (l.step - start l.chain)

def inLanes (c : Nat) (ls : List (Option (Lane α))) : Prop := ∃ l, some l ∈ ls ∧ l.chain = c

/-- Remaining work of the lanes. -/
def laneW : List (Option (Lane α)) → Nat
  | [] => 0
  | none :: ls => laneW ls
  | some l :: ls => (15 - l.step) + laneW ls

/-- Remaining work of the queue. -/
def queueW : List Nat → Nat
  | [] => 0
  | c :: q => (15 - start c) + queueW q

def activeN : List (Option (Lane α)) → Nat
  | [] => 0
  | none :: ls => activeN ls
  | some _ :: ls => 1 + activeN ls

/-! #### Refill lemmas -/

theorem refill_W (ls : List (Option (Lane α))) (q : List Nat) :
    laneW (refillLanes start sig ls q).1 + queueW start (refillLanes start sig ls q).2 =
      laneW ls + queueW start q := by
  induction ls generalizing q with
  | nil => rfl
  | cons l ls ih =>
    cases l with
    | none =>
      cases q with
      | nil => simp only [refillLanes, laneW]; exact ih []
      | cons c q => simp only [refillLanes, laneW, queueW]; have := ih q; omega
    | some l => simp only [refillLanes, laneW]; have := ih q; omega

theorem refill_ok (ls : List (Option (Lane α))) (q : List Nat)
    (hl : ∀ l, some l ∈ ls → LaneOK F start sig l) (hq : ∀ c ∈ q, start c < 15) :
    (∀ l, some l ∈ (refillLanes start sig ls q).1 → LaneOK F start sig l) ∧
    (∀ c ∈ (refillLanes start sig ls q).2, start c < 15) := by
  induction ls generalizing q with
  | nil => exact ⟨fun l h => by simp [refillLanes] at h, hq⟩
  | cons x ls ih =>
    have hl' : ∀ l, some l ∈ ls → LaneOK F start sig l := fun l h => hl l (List.mem_cons_of_mem _ h)
    cases x with
    | none =>
      cases q with
      | nil =>
        obtain ⟨h1, h2⟩ := ih [] hl' hq
        refine ⟨fun l h => ?_, h2⟩
        simp only [refillLanes, List.mem_cons] at h
        rcases h with h | h
        · cases h
        · exact h1 l h
      | cons c q =>
        obtain ⟨h1, h2⟩ := ih q hl' (fun c' h => hq c' (List.mem_cons_of_mem _ h))
        refine ⟨fun l h => ?_, h2⟩
        simp only [refillLanes, List.mem_cons] at h
        rcases h with h | h
        · cases h
          refine ⟨Nat.le_refl _, hq c (List.mem_cons_self), ?_⟩
          simp [chain]
        · exact h1 l h
    | some l0 =>
      obtain ⟨h1, h2⟩ := ih q hl' hq
      refine ⟨fun l h => ?_, h2⟩
      simp only [refillLanes, List.mem_cons] at h
      rcases h with h | h
      · cases h; exact hl l0 List.mem_cons_self
      · exact h1 l h

theorem refill_cover (ls : List (Option (Lane α))) (q : List Nat) (c : Nat)
    (h : c ∈ q ∨ inLanes c ls) :
    c ∈ (refillLanes start sig ls q).2 ∨ inLanes c (refillLanes start sig ls q).1 := by
  induction ls generalizing q with
  | nil =>
    rcases h with h | ⟨l, hl, _⟩
    · exact Or.inl h
    · simp at hl
  | cons x ls ih =>
    cases x with
    | none =>
      cases q with
      | nil =>
        have h' : c ∈ ([] : List Nat) ∨ inLanes c ls := by
          rcases h with h | ⟨l, hl, hc⟩
          · exact Or.inl h
          · simp only [List.mem_cons] at hl
            rcases hl with hl | hl
            · cases hl
            · exact Or.inr ⟨l, hl, hc⟩
        rcases ih [] h' with h2 | ⟨l, hl, hc⟩
        · exact Or.inl h2
        · exact Or.inr ⟨l, by simp only [refillLanes, List.mem_cons]; exact Or.inr hl, hc⟩
      | cons c0 q =>
        by_cases hc0 : c = c0
        · subst hc0
          exact Or.inr ⟨⟨c, start c, sig c⟩, by simp [refillLanes], rfl⟩
        · have h' : c ∈ q ∨ inLanes c ls := by
            rcases h with h | ⟨l, hl, hc⟩
            · simp only [List.mem_cons] at h
              rcases h with h | h
              · exact absurd h hc0
              · exact Or.inl h
            · simp only [List.mem_cons] at hl
              rcases hl with hl | hl
              · cases hl
              · exact Or.inr ⟨l, hl, hc⟩
          rcases ih q h' with h2 | ⟨l, hl, hc⟩
          · exact Or.inl h2
          · exact Or.inr ⟨l, by simp only [refillLanes, List.mem_cons]; exact Or.inr hl, hc⟩
    | some l0 =>
      by_cases hc0 : l0.chain = c
      · exact Or.inr ⟨l0, by simp [refillLanes], hc0⟩
      · have h' : c ∈ q ∨ inLanes c ls := by
          rcases h with h | ⟨l, hl, hc⟩
          · exact Or.inl h
          · simp only [List.mem_cons] at hl
            rcases hl with hl | hl
            · cases hl; exact absurd hc hc0
            · exact Or.inr ⟨l, hl, hc⟩
        rcases ih q h' with h2 | ⟨l, hl, hc⟩
        · exact Or.inl h2
        · exact Or.inr ⟨l, by simp only [refillLanes, List.mem_cons]; exact Or.inr hl, hc⟩

/-- If no lane is busy after refilling a non-empty lane set, the queue was exhausted and
    every lane was already idle. -/
theorem refill_idle (ls : List (Option (Lane α))) (q : List Nat) (hne : ls ≠ [])
    (h : (refillLanes start sig ls q).1.all (fun l => l.isNone) = true) :
    q = [] ∧ ∀ x ∈ ls, x = none := by
  induction ls generalizing q with
  | nil => exact absurd rfl hne
  | cons x ls ih =>
    cases x with
    | none =>
      cases q with
      | nil =>
        refine ⟨rfl, ?_⟩
        intro y hy
        simp only [List.mem_cons] at hy
        rcases hy with hy | hy
        · exact hy
        · simp only [refillLanes, List.all_cons, Option.isNone_none, Bool.true_and] at h
          by_cases hls : ls = []
          · subst hls; simp at hy
          · exact (ih [] hls h).2 y hy
      | cons c q => simp [refillLanes] at h
    | some l => simp [refillLanes] at h

/-! #### Step lemmas -/

theorem step_W (ls : List (Option (Lane α))) (e : Nat → α)
    (hl : ∀ l, some l ∈ ls → LaneOK F start sig l) :
    laneW (stepLanes F ls e).1 + activeN ls = laneW ls := by
  induction ls generalizing e with
  | nil => rfl
  | cons x ls ih =>
    have hl' : ∀ l, some l ∈ ls → LaneOK F start sig l := fun l h => hl l (List.mem_cons_of_mem _ h)
    cases x with
    | none => simp only [stepLanes, laneW, activeN]; exact ih e hl'
    | some l =>
      have hs := (hl l List.mem_cons_self).2.1
      simp only [stepLanes]
      split
      · simp only [laneW, activeN]; have := ih (upd e l.chain (F l.chain l.step l.val)) hl'; omega
      · simp only [laneW, activeN]; have := ih e hl'; omega

theorem step_ok (ls : List (Option (Lane α))) (e : Nat → α)
    (hl : ∀ l, some l ∈ ls → LaneOK F start sig l) :
    ∀ l, some l ∈ (stepLanes F ls e).1 → LaneOK F start sig l := by
  induction ls generalizing e with
  | nil => intro l h; simp [stepLanes] at h
  | cons x ls ih =>
    have hl' : ∀ l, some l ∈ ls → LaneOK F start sig l := fun l h => hl l (List.mem_cons_of_mem _ h)
    intro l h
    cases x with
    | none =>
      simp only [stepLanes, List.mem_cons] at h
      rcases h with h | h
      · cases h
      · exact ih e hl' l h
    | some l0 =>
      obtain ⟨hs0, hs1, hv⟩ := hl l0 List.mem_cons_self
      simp only [stepLanes] at h
      split at h
      · simp only [List.mem_cons] at h
        rcases h with h | h
        · cases h
        · exact ih _ hl' l h
      · rename_i hne
        simp only [List.mem_cons] at h
        rcases h with h | h
        · cases h
          refine ⟨by simp only; omega, by simp only; omega, ?_⟩
          simp only
          rw [hv, show l0.step + 1 - start l0.chain = (l0.step - start l0.chain) + 1 by omega,
            chain_succ, show start l0.chain + (l0.step - start l0.chain) = l0.step by omega]
        · exact ih e hl' l h

/-- A good chain id either already holds its scalar endpoint or is still in a lane;
    stepping preserves this, and every endpoint write is the scalar endpoint. -/
theorem step_good (ls : List (Option (Lane α))) (e : Nat → α)
    (hl : ∀ l, some l ∈ ls → LaneOK F start sig l) (c : Nat)
    (h : e c = endp F start sig c ∨ inLanes c ls) :
    (stepLanes F ls e).2 c = endp F start sig c ∨ inLanes c (stepLanes F ls e).1 := by
  induction ls generalizing e with
  | nil =>
    rcases h with h | ⟨l, hl, _⟩
    · exact Or.inl h
    · simp at hl
  | cons x ls ih =>
    have hl' : ∀ l, some l ∈ ls → LaneOK F start sig l := fun l h => hl l (List.mem_cons_of_mem _ h)
    cases x with
    | none =>
      have h' : e c = endp F start sig c ∨ inLanes c ls := by
        rcases h with h | ⟨l, hm, hc⟩
        · exact Or.inl h
        · simp only [List.mem_cons] at hm
          rcases hm with hm | hm
          · cases hm
          · exact Or.inr ⟨l, hm, hc⟩
      rcases ih e hl' h' with h2 | ⟨l, hm, hc⟩
      · exact Or.inl h2
      · exact Or.inr ⟨l, by simp only [stepLanes, List.mem_cons]; exact Or.inr hm, hc⟩
    | some l0 =>
      obtain ⟨hs0, hs1, hv⟩ := hl l0 List.mem_cons_self
      simp only [stepLanes]
      split
      · rename_i h15
        have h' : upd e l0.chain (F l0.chain l0.step l0.val) c = endp F start sig c ∨
            inLanes c ls := by
          by_cases hc : c = l0.chain
          · left
            subst hc
            simp only [upd, ↓reduceIte, endp]
            rw [hv, show 15 - start l0.chain = (l0.step - start l0.chain) + 1 by omega,
              chain_succ, show start l0.chain + (l0.step - start l0.chain) = l0.step by omega]
          · simp only [upd, hc, ↓reduceIte]
            rcases h with h | ⟨l, hm, hlc⟩
            · exact Or.inl h
            · simp only [List.mem_cons] at hm
              rcases hm with hm | hm
              · cases hm; exact absurd hlc.symm hc
              · exact Or.inr ⟨l, hm, hlc⟩
        rcases ih _ hl' h' with h2 | ⟨l, hm, hc⟩
        · exact Or.inl h2
        · exact Or.inr ⟨l, List.mem_cons_of_mem _ hm, hc⟩
      · by_cases hc : c = l0.chain
        · exact Or.inr ⟨_, List.mem_cons_self, hc.symm⟩
        · have h' : e c = endp F start sig c ∨ inLanes c ls := by
            rcases h with h | ⟨l, hm, hlc⟩
            · exact Or.inl h
            · simp only [List.mem_cons] at hm
              rcases hm with hm | hm
              · cases hm; exact absurd hlc.symm hc
              · exact Or.inr ⟨l, hm, hlc⟩
          rcases ih e hl' h' with h2 | ⟨l, hm, hlc⟩
          · exact Or.inl h2
          · exact Or.inr ⟨l, List.mem_cons_of_mem _ hm, hlc⟩

theorem activeN_pos (ls : List (Option (Lane α)))
    (h : ls.all (fun l => l.isNone) = false) : 1 ≤ activeN ls := by
  induction ls with
  | nil => simp at h
  | cons x ls ih =>
    cases x with
    | none =>
      simp only [List.all_cons, Option.isNone_none, Bool.true_and] at h
      simp only [activeN]; exact ih h
    | some l => simp only [activeN]; omega

theorem stepLanes_length (ls : List (Option (Lane α))) (e : Nat → α) :
    (stepLanes F ls e).1.length = ls.length := by
  induction ls generalizing e with
  | nil => rfl
  | cons x ls ih =>
    cases x with
    | none => simp [stepLanes, ih]
    | some l => simp only [stepLanes]; split <;> simp [ih]

theorem refillLanes_length (ls : List (Option (Lane α))) (q : List Nat) :
    (refillLanes start sig ls q).1.length = ls.length := by
  induction ls generalizing q with
  | nil => rfl
  | cons x ls ih =>
    cases x with
    | none => cases q <;> simp [refillLanes, ih]
    | some l => simp [refillLanes, ih]

/-! #### Scheduler invariant and termination measure -/

/-- Scheduler invariant for the target chain set `J`. -/
def Inv (J : Nat → Prop) (st : BState α) : Prop :=
  st.lanes ≠ [] ∧
  (∀ l, some l ∈ st.lanes → LaneOK F start sig l) ∧
  (∀ c ∈ st.queue, start c < 15) ∧
  (∀ c, J c → c ∈ st.queue ∨ st.ends c = endp F start sig c ∨ inLanes c st.lanes)

def W (st : BState α) : Nat := laneW st.lanes + queueW start st.queue

theorem tick_some (J : Nat → Prop) (st st' : BState α) (hI : Inv F start sig J st)
    (ht : tick F start sig st = some st') :
    Inv F start sig J st' ∧ W start st' < W start st := by
  obtain ⟨hne, hl, hq, hc⟩ := hI
  unfold tick at ht
  by_cases hact : ((refillLanes start sig st.lanes st.queue).1.all (fun l => l.isNone)) = true
  · simp only [hact, ↓reduceIte] at ht; cases ht
  · simp only [hact, ↓reduceIte, Bool.false_eq_true, Option.some.injEq] at ht
    subst ht
    obtain ⟨hl1, hq1⟩ := refill_ok F start sig st.lanes st.queue hl hq
    have hW1 := refill_W start sig st.lanes st.queue
    have hW2 := step_W F start sig (refillLanes start sig st.lanes st.queue).1 st.ends hl1
    have hA := activeN_pos (refillLanes start sig st.lanes st.queue).1 (by simpa using hact)
    refine ⟨⟨?_, step_ok F start sig _ _ hl1, hq1, ?_⟩, ?_⟩
    · intro hnil
      have := congrArg List.length hnil
      rw [stepLanes_length, refillLanes_length] at this
      exact hne (List.eq_nil_of_length_eq_zero this)
    · intro c hJ
      have h0 : c ∈ st.queue ∨ inLanes c st.lanes ∨ st.ends c = endp F start sig c := by
        rcases hc c hJ with h | h | h
        · exact Or.inl h
        · exact Or.inr (Or.inr h)
        · exact Or.inr (Or.inl h)
      rcases h0 with h | h | h
      · rcases refill_cover start sig st.lanes st.queue c (Or.inl h) with h2 | h2
        · exact Or.inl h2
        · exact Or.inr (step_good F start sig _ _ hl1 c (Or.inr h2))
      · rcases refill_cover start sig st.lanes st.queue c (Or.inr h) with h2 | h2
        · exact Or.inl h2
        · exact Or.inr (step_good F start sig _ _ hl1 c (Or.inr h2))
      · exact Or.inr (step_good F start sig _ _ hl1 c (Or.inl h))
    · unfold W; simp only; omega

theorem tick_none (J : Nat → Prop) (st : BState α) (hI : Inv F start sig J st)
    (ht : tick F start sig st = none) : ∀ c, J c → st.ends c = endp F start sig c := by
  obtain ⟨hne, hl, hq, hc⟩ := hI
  unfold tick at ht
  by_cases hall : ((refillLanes start sig st.lanes st.queue).1.all (fun l => l.isNone)) = true
  · obtain ⟨hq0, hls⟩ := refill_idle start sig st.lanes st.queue hne hall
    intro c hJ
    rcases hc c hJ with h | h | ⟨l, hm, _⟩
    · rw [hq0] at h; simp at h
    · exact h
    · cases hls _ hm
  · simp only [hall, ↓reduceIte, Bool.false_eq_true] at ht
    cases ht

theorem laneW_zero (ls : List (Option (Lane α))) (hl : ∀ l, some l ∈ ls → LaneOK F start sig l)
    (h0 : laneW ls = 0) : ∀ l, some l ∉ ls := by
  induction ls with
  | nil => intro l h; simp at h
  | cons x ls ih =>
    have hl' : ∀ l, some l ∈ ls → LaneOK F start sig l := fun l h => hl l (List.mem_cons_of_mem _ h)
    intro l h
    cases x with
    | none =>
      simp only [laneW] at h0
      simp only [List.mem_cons] at h
      rcases h with h | h
      · cases h
      · exact ih hl' h0 l h
    | some l0 =>
      have := (hl l0 List.mem_cons_self).2.1
      simp only [laneW] at h0; omega

theorem queueW_zero (q : List Nat) (hq : ∀ c ∈ q, start c < 15) (h0 : queueW start q = 0) :
    q = [] := by
  cases q with
  | nil => rfl
  | cons c q =>
    have := hq c List.mem_cons_self
    simp only [queueW] at h0; omega

/-- **Scheduler correctness.**  From any state satisfying the invariant, a tick budget at
    least the remaining work W suffices: every target chain id holds its scalar endpoint. -/
theorem runBatch_correct (J : Nat → Prop) (n : Nat) (st : BState α)
    (hI : Inv F start sig J st) (hW : W start st ≤ n) :
    ∀ c, J c → (runBatch F start sig n st).ends c = endp F start sig c := by
  induction n generalizing st with
  | zero =>
    obtain ⟨hne, hl, hq, hc⟩ := hI
    have h0 : laneW st.lanes = 0 ∧ queueW start st.queue = 0 := by unfold W at hW; omega
    have hq0 := queueW_zero start st.queue hq h0.2
    have hl0 := laneW_zero F start sig st.lanes hl h0.1
    intro c hJ
    rcases hc c hJ with h | h | ⟨l, hm, _⟩
    · rw [hq0] at h; simp at h
    · exact h
    · exact absurd hm (hl0 l)
  | succ n ih =>
    intro c hJ
    simp only [runBatch]
    split
    · rename_i hnone
      exact tick_none F start sig J st hI hnone c hJ
    · rename_i st' hsome
      obtain ⟨hI', hlt⟩ := tick_some F start sig J st st' hI hsome
      exact ih st' hI' (by omega) c hJ

theorem queueW_le (q : List Nat) : queueW start q ≤ 15 * q.length := by
  induction q with
  | nil => simp [queueW]
  | cons c q ih => simp only [queueW, List.length_cons]; omega

theorem laneW_replicate_none (L : Nat) : laneW (List.replicate L (none : Option (Lane α))) = 0 := by
  induction L with
  | zero => rfl
  | succ L ih => simp only [List.replicate_succ, laneW]; exact ih

/-- **Sorted / refilled batching equivalence.**  Let `jobs` list (in any order, e.g. sorted
    by start digit as in `slhWotsFromSig`) every chain c < count with digit < 15, and let
    `ends` initially hold the signature value of every digit-15 chain.  Running at least
    15 |jobs| ticks of the lane scheduler on L >= 1 lanes leaves exactly the scalar
    endpoint chain(sig_c, d_c, 15 - d_c) at slot c for every chain c < count. -/
theorem batch_endpoints (count L fuel : Nat) (jobs : List Nat) (init : Nat → α)
    (hd : ∀ c, c < count → start c ≤ 15)
    (hjobs : ∀ c ∈ jobs, start c < 15)
    (hcover : ∀ c, c < count → start c < 15 → c ∈ jobs)
    (hinit : ∀ c, c < count → start c = 15 → init c = sig c)
    (hL : 1 ≤ L) (hfuel : 15 * jobs.length ≤ fuel) :
    ∀ c, c < count →
      (runBatch F start sig fuel ⟨List.replicate L none, jobs, init⟩).ends c = endp F start sig c := by
  apply runBatch_correct F start sig (fun c => c < count) fuel
  · refine ⟨?_, ?_, hjobs, ?_⟩
    · intro h
      have := congrArg List.length h
      simp at this; omega
    · intro l hl; simp at hl
    · intro c hc
      by_cases h15 : start c = 15
      · right; left
        simp only [endp, h15, Nat.sub_self, chain_zero]
        exact hinit c hc h15
      · left; exact hcover c hc (by have := hd c hc; omega)
  · unfold W
    simp only [laneW_replicate_none, Nat.zero_add]
    exact Nat.le_trans (queueW_le start jobs) hfuel

/-- The batched verifier feeds T_len exactly the scalar wots_pkFromSig input. -/
theorem batch_pkFromSig (len L fuel : Nat) (T : List α → α) (jobs : List Nat) (init : Nat → α)
    (hd : ∀ c, c < len → start c ≤ 15)
    (hjobs : ∀ c ∈ jobs, start c < 15)
    (hcover : ∀ c, c < len → start c < 15 → c ∈ jobs)
    (hinit : ∀ c, c < len → start c = 15 → init c = sig c)
    (hL : 1 ≤ L) (hfuel : 15 * jobs.length ≤ fuel) :
    T ((List.range len).map (runBatch F start sig fuel ⟨List.replicate L none, jobs, init⟩).ends) =
      wotsPkFromSig len F T sig start := by
  unfold wotsPkFromSig
  congr 1
  apply List.map_congr_left
  intro c hc
  rw [List.mem_range] at hc
  exact batch_endpoints F start sig len L fuel jobs init hd hjobs hcover hinit hL hfuel c hc

/-- The kernel's fixed budget of 1020 ticks covers all 67 chains of every parameter set. -/
theorem tick_budget (jobs : List Nat) (h : jobs.length ≤ 67) : 15 * jobs.length ≤ 1020 := by
  omega

/-- **Permuted jobs, kernel configuration.**  For every approved parameter set, any job
    list that is a permutation of the digit-<15 chain ids (in particular the counting-sort
    order of `slhWotsFromSig`), run on the kernel's 4 lanes for its 1020 ticks, scatters
    exactly the scalar endpoint of every chain c < len. -/
theorem batch_endpoints_perm (r : PqProofs.SlhDsaParams.Row) (jobs : List Nat) (init : Nat → α)
    (hperm : jobs.Perm ((List.range r.geom.len).filter (fun c => decide (start c < 15))))
    (hd : ∀ c, c < r.geom.len → start c ≤ 15)
    (hinit : ∀ c, c < r.geom.len → start c = 15 → init c = sig c) :
    ∀ c, c < r.geom.len →
      (runBatch F start sig 1020 ⟨List.replicate 4 none, jobs, init⟩).ends c = endp F start sig c := by
  have hlen : jobs.length ≤ 67 := by
    rw [hperm.length_eq]
    exact Nat.le_trans (List.length_filter_le _ _)
      (by rw [List.length_range]; exact PqProofs.SlhDsaParams.len_le_67 r)
  apply batch_endpoints F start sig r.geom.len 4 1020 jobs init hd
  · intro c hc
    have := (hperm.mem_iff).1 hc
    rw [List.mem_filter] at this
    exact of_decide_eq_true this.2
  · intro c hc h15
    apply (hperm.mem_iff).2
    rw [List.mem_filter, List.mem_range]
    exact ⟨hc, decide_eq_true h15⟩
  · exact hinit
  · decide
  · exact tick_budget jobs hlen

end Batch

end PqProofs.SlhDsaWots
