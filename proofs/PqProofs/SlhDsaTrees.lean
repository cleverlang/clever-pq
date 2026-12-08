/-
  PqProofs/SlhDsaTrees.lean

  Parametric Merkle / XMSS / FORS trees for FIPS 205 (SLH-DSA).

  Hashes are abstract: a tree is given by a leaf function and a tweakable node
  hash `H height index left right` (FIPS 205 sets ADRS tree height/index before
  every H call).  Correctness of signing/verification never needs collision
  resistance, so every theorem holds for *any* deterministic H.

  Part A  recursive node spec (FIPS 205 Alg. 9 xmss_node / Alg. 15 fors_node),
          authentication path, `rootFromAuth` (Alg. 11 / Alg. 17 loop, exactly as
          `slhRootFromAuth` in `src/slhdsa/trees.clvr`) and its completeness:
          rootFromAuth(leaf idx, authPath idx, idx, z) = node z (idx / 2^z) for ALL idx.
  Part B  single-pass streaming treehash: the frontier-array climb of
          `slhTreeHash` (one slot per level, `level == height` emits the root,
          `(index ^ 1) == target >> level` captures the auth node, even index
          parks the node, odd index hashes with the parked sibling).  We prove it
          emits exactly the recursive root and the recursive authentication path,
          for any base level `lo` (0 for XMSS, 1 for the paired FORS leaves).
  Part C  d-layer hypertree sign-then-verify completeness and equivalence of a
          cached-top-layers signer with the uncached signer.
  Part D  the hypertree instantiated with WOTS+ leaves (SlhDsaWots) and FIPS 205 digit
          vectors (SlhDsaEncoding): completeness with no remaining hypotheses, for the
          geometry of every approved parameter set.
-/

import PqProofs.SlhDsaWots

namespace PqProofs.SlhDsaTrees

set_option linter.unusedVariables false

/-! ### Arithmetic helpers -/

theorem xor_one_even (m : Nat) : (2 * m) ^^^ 1 = 2 * m + 1 := by
  have hd : ((2 * m) ^^^ 1) / 2 = m := by
    rw [Nat.xor_div_two]; simp
  have hm : ((2 * m) ^^^ 1) % 2 = 1 := by
    rw [Nat.xor_mod_two_eq_one]; omega
  have := Nat.div_add_mod ((2 * m) ^^^ 1) 2
  omega

theorem xor_one_odd (m : Nat) : (2 * m + 1) ^^^ 1 = 2 * m := by
  have hd : ((2 * m + 1) ^^^ 1) / 2 = m := by
    rw [Nat.xor_div_two]
    have h1 : (2 * m + 1) / 2 = m := by omega
    simp [h1]
  have hm : ((2 * m + 1) ^^^ 1) % 2 = 0 := by
    have h := (@Nat.xor_mod_two_eq_one (2 * m + 1) 1)
    have : ¬ (((2 * m + 1) ^^^ 1) % 2 = 1) := by rw [h]; omega
    omega
  have := Nat.div_add_mod ((2 * m + 1) ^^^ 1) 2
  omega

/-- Sibling index: `q ^^^ 1` flips the low bit. -/
theorem xor_one_eq (q : Nat) : q ^^^ 1 = if q % 2 = 0 then q + 1 else q - 1 := by
  have hq := Nat.div_add_mod q 2
  split
  · have : q = 2 * (q / 2) := by omega
    conv => lhs; rw [this]
    rw [xor_one_even]; omega
  · have : q = 2 * (q / 2) + 1 := by omega
    conv => lhs; rw [this]
    rw [xor_one_odd]; omega

theorem div_two_pow_succ (x l : Nat) : x / 2 ^ (l + 1) = x / 2 ^ l / 2 := by
  rw [Nat.div_div_eq_div_mul, Nat.pow_succ]

/-! ### Part A: recursive Merkle node and authentication paths -/

section Merkle

variable {α : Type} (leaf : Nat → α) (H : Nat → Nat → α → α → α)

/-- FIPS 205 xmss_node / fors_node: node at height z and index i. -/
def node : Nat → Nat → α
  | 0, i => leaf i
  | z + 1, i => H (z + 1) i (node z (2 * i)) (node z (2 * i + 1))

/-- Authentication path entry at height j for leaf `idx`: the sibling node. -/
def authPath (idx j : Nat) : α := node leaf H j ((idx / 2 ^ j) ^^^ 1)

/-- `slhRootFromAuth`: climb l levels from `start` (leaf index `idx`) using `auth`. -/
def rootFromAuth (auth : Nat → α) (start : α) (idx : Nat) : Nat → α
  | 0 => start
  | l + 1 =>
    let nd := rootFromAuth auth start idx l
    let index := idx / 2 ^ l
    if index % 2 = 0 then H (l + 1) (index / 2) nd (auth l)
    else H (l + 1) (index / 2) (auth l) nd

theorem node_succ (z i : Nat) :
    node leaf H (z + 1) i = H (z + 1) i (node leaf H z (2 * i)) (node leaf H z (2 * i + 1)) := rfl

/-- Authentication-path completeness at every intermediate level, for every leaf index. -/
theorem rootFromAuth_authPath (idx l : Nat) :
    rootFromAuth H (authPath leaf H idx) (leaf idx) idx l = node leaf H l (idx / 2 ^ l) := by
  induction l with
  | zero => simp [rootFromAuth, node]
  | succ l ih =>
    simp only [rootFromAuth, ih, authPath]
    rw [div_two_pow_succ]
    generalize idx / 2 ^ l = q
    obtain ⟨m, hm⟩ : ∃ m, q = 2 * m ∨ q = 2 * m + 1 := ⟨q / 2, by omega⟩
    rcases hm with rfl | rfl
    · have h1 : 2 * m / 2 = m := by omega
      have h2 : 2 * m % 2 = 0 := by omega
      simp only [h1, h2, xor_one_even, ↓reduceIte]
      rfl
    · have h1 : (2 * m + 1) / 2 = m := by omega
      have h2 : ¬ ((2 * m + 1) % 2 = 0) := by omega
      simp only [h1, h2, xor_one_odd, ↓reduceIte]
      rfl

/-- XMSS completeness: for idx < 2^h the recovered root is the tree root node h 0. -/
theorem xmss_rootFromAuth_complete (h idx : Nat) (hidx : idx < 2 ^ h) :
    rootFromAuth H (authPath leaf H idx) (leaf idx) idx h = node leaf H h 0 := by
  rw [rootFromAuth_authPath, Nat.div_eq_of_lt hidx]

/-- FORS completeness: leaf `t * 2^a + i` of the global forest recovers root of tree t. -/
theorem fors_rootFromAuth_complete (a t i : Nat) (hi : i < 2 ^ a) :
    rootFromAuth H (authPath leaf H (t * 2 ^ a + i)) (leaf (t * 2 ^ a + i)) (t * 2 ^ a + i) a =
      node leaf H a t := by
  rw [rootFromAuth_authPath]
  have hp : 0 < 2 ^ a := Nat.two_pow_pos a
  rw [Nat.mul_comm, Nat.mul_add_div hp, Nat.div_eq_of_lt hi, Nat.add_zero]

/-- The authentication path of any leaf, verified against any candidate, is unique:
    a mismatched root can only come from a mismatched leaf/auth/H input. -/
theorem rootFromAuth_congr (auth1 auth2 : Nat → α) (s : α) (idx l : Nat)
    (h : ∀ j, j < l → auth1 j = auth2 j) :
    rootFromAuth H auth1 s idx l = rootFromAuth H auth2 s idx l := by
  induction l with
  | zero => rfl
  | succ l ih =>
    simp only [rootFromAuth]
    rw [ih (fun j hj => h j (by omega)), h l (by omega)]

end Merkle

/-! ### Part B: single-pass streaming treehash (frontier array, `slhTreeHash`) -/

section Treehash

variable {α : Type}

/-- Treehash state: frontier slots (one per level), captured auth nodes, emitted root. -/
structure THState (α : Type) where
  stack : Nat → α
  auth : Nat → α
  root : α

def upd (f : Nat → α) (k : Nat) (v : α) : Nat → α := fun j => if j = k then v else f j

variable (H : Nat → Nat → α → α → α) (h target : Nat)

/-- One climb of the inner `for level in low ..= height` loop of `slhTreeHash`:
    emit at the top, capture an auth node, park an even node, or hash an odd
    node with its parked left sibling and continue one level up. -/
def climb : Nat → Nat → Nat → α → THState α → THState α
  | 0, _, _, _, st => st
  | f + 1, level, index, nd, st =>
    if level = h then { st with root := nd }
    else
      let st1 := if index ^^^ 1 = target >>> level then { st with auth := upd st.auth level nd }
                 else st
      if index &&& 1 = 0 then { st1 with stack := upd st1.stack level nd }
      else climb f (level + 1) (index >>> 1) (H (level + 1) (index >>> 1) (st1.stack level) nd) st1

/-- Climb from `level` with exactly the fuel of the code's level loop. -/
def climbFrom (level index : Nat) (nd : α) (st : THState α) : THState α :=
  climb H h target (h + 1 - level) level index nd st

variable (leaf : Nat → α) (lo : Nat)

/-- Linear single pass: feed `count` consecutive base nodes (level `lo`) from `base`. -/
def runLinear (base : Nat) : Nat → THState α → THState α
  | 0, st => st
  | c + 1, st =>
    climbFrom H h target lo (base + c) (node leaf H lo (base + c)) (runLinear base c st)

/-- The same pass, grouped by aligned subtree of height `lo + z` and index s. -/
def runTree : Nat → Nat → THState α → THState α
  | 0, s, st => climbFrom H h target lo s (node leaf H lo s) st
  | z + 1, s, st => runTree z (2 * s + 1) (runTree z (2 * s) st)

/-- Capture the spec auth path on levels [lo, z) iff target lies in subtree (z, s). -/
def authFill (z s : Nat) (st : THState α) : THState α :=
  { st with auth := fun b =>
      if lo ≤ b ∧ b < z ∧ target / 2 ^ z = s then node leaf H b ((target / 2 ^ b) ^^^ 1)
      else st.auth b }

/-- States agree except possibly on dead frontier slots strictly below level z. -/
def Agree (z : Nat) (s1 s2 : THState α) : Prop :=
  (∀ b, z ≤ b → s1.stack b = s2.stack b) ∧ s1.auth = s2.auth ∧ s1.root = s2.root

theorem Agree.refl (z : Nat) (s : THState α) : Agree z s s := ⟨fun _ _ => rfl, rfl, rfl⟩

theorem Agree.trans {z : Nat} {s1 s2 s3 : THState α} (h1 : Agree z s1 s2) (h2 : Agree z s2 s3) :
    Agree z s1 s3 :=
  ⟨fun b hb => (h1.1 b hb).trans (h2.1 b hb), h1.2.1.trans h2.2.1, h1.2.2.trans h2.2.2⟩

theorem Agree.mono {z z' : Nat} {s1 s2 : THState α} (h1 : Agree z s1 s2) (hz : z ≤ z') :
    Agree z' s1 s2 :=
  ⟨fun b hb => h1.1 b (by omega), h1.2.1, h1.2.2⟩

theorem climb_congr (f level index : Nat) (nd : α) (z : Nat) (s1 s2 : THState α)
    (hz : z ≤ level) (hs : Agree z s1 s2) :
    Agree z (climb H h target f level index nd s1) (climb H h target f level index nd s2) := by
  induction f generalizing level index nd s1 s2 with
  | zero => exact hs
  | succ f ih =>
    obtain ⟨hst, hau, hro⟩ := hs
    by_cases hl : level = h
    · simp only [climb, hl, ↓reduceIte]; exact ⟨hst, hau, rfl⟩
    · have hstu : ∀ b, z ≤ b → upd s1.stack level nd b = upd s2.stack level nd b := by
        intro b hb; simp only [upd]; split
        · rfl
        · exact hst b hb
      by_cases hc : index ^^^ 1 = target >>> level
      · by_cases he : index &&& 1 = 0
        · simp only [climb, hl, hc, he, ↓reduceIte]
          exact ⟨hstu, by rw [hau], hro⟩
        · simp only [climb, hl, hc, he, ↓reduceIte]
          rw [hst level hz]
          exact ih _ _ _ _ _ (by omega) ⟨hst, by rw [hau], hro⟩
      · by_cases he : index &&& 1 = 0
        · simp only [climb, hl, hc, he, ↓reduceIte]
          exact ⟨hstu, hau, hro⟩
        · simp only [climb, hl, hc, he, ↓reduceIte]
          rw [hst level hz]
          exact ih _ _ _ _ _ (by omega) ⟨hst, hau, hro⟩

theorem authFill_congr (z s : Nat) (zz : Nat) (s1 s2 : THState α) (hs : Agree zz s1 s2) :
    Agree zz (authFill H target leaf lo z s s1) (authFill H target leaf lo z s s2) := by
  obtain ⟨hst, hau, hro⟩ := hs
  refine ⟨hst, ?_, hro⟩
  simp only [authFill, hau]

theorem runLinear_add (base a b : Nat) (st : THState α) :
    runLinear H h target leaf lo base (a + b) st =
      runLinear H h target leaf lo (base + a) b (runLinear H h target leaf lo base a st) := by
  induction b with
  | zero => rfl
  | succ b ih =>
    rw [← Nat.add_assoc, runLinear, ih, runLinear, Nat.add_assoc]

/-- The linear single pass over 2^z base nodes equals the grouped subtree pass. -/
theorem runLinear_eq_runTree (z s : Nat) (st : THState α) :
    runLinear H h target leaf lo (s * 2 ^ z) (2 ^ z) st = runTree H h target leaf lo z s st := by
  induction z generalizing s st with
  | zero => simp [runLinear, runTree]
  | succ z ih =>
    have h2 : 2 ^ (z + 1) = 2 ^ z + 2 ^ z := by rw [Nat.pow_succ]; omega
    rw [h2, runLinear_add]
    have hb1 : s * (2 ^ z + 2 ^ z) = 2 * s * 2 ^ z := by
      rw [Nat.mul_add, Nat.two_mul, Nat.add_mul]
    have hb2 : s * (2 ^ z + 2 ^ z) + 2 ^ z = (2 * s + 1) * 2 ^ z := by
      rw [hb1, Nat.add_mul, Nat.one_mul]
    rw [hb2, hb1, ih, ih]
    rfl

/-- Auth capture performed by one climb step. -/
def capture (Z q : Nat) (nd : α) (S : THState α) : THState α :=
  { S with auth := if q ^^^ 1 = target / 2 ^ Z then upd S.auth Z nd else S.auth }

theorem climbFrom_even (Z q : Nat) (nd : α) (S : THState α) (hZ : Z < h) (hq : q % 2 = 0) :
    climbFrom H h target Z q nd S =
      { stack := upd S.stack Z nd, auth := (capture target Z q nd S).auth, root := S.root } := by
  have hf : h + 1 - Z = (h - Z) + 1 := by omega
  have hZne : ¬ Z = h := by omega
  have hev : q &&& 1 = 0 := by rw [Nat.and_one_is_mod]; exact hq
  unfold climbFrom capture
  rw [hf]
  simp only [climb, hZne, hev, ↓reduceIte, Nat.shiftRight_eq_div_pow]
  by_cases hc : q ^^^ 1 = target / 2 ^ Z <;> simp [hc]

theorem climbFrom_odd (Z q : Nat) (nd : α) (S : THState α) (hZ : Z < h) (hq : q % 2 = 1) :
    climbFrom H h target Z q nd S =
      climbFrom H h target (Z + 1) (q / 2) (H (Z + 1) (q / 2) (S.stack Z) nd)
        (capture target Z q nd S) := by
  have hf : h + 1 - Z = (h - Z) + 1 := by omega
  have hf' : h + 1 - (Z + 1) = h - Z := by omega
  have hZne : ¬ Z = h := by omega
  have hod : ¬ q &&& 1 = 0 := by rw [Nat.and_one_is_mod]; omega
  unfold climbFrom capture
  rw [hf, hf']
  simp only [climb, hZne, hod, ↓reduceIte, Nat.shiftRight_eq_div_pow, Nat.pow_one]
  by_cases hc : q ^^^ 1 = target / 2 ^ Z <;> simp [hc]

/-- One parked-even then hashed-odd step: the two children of (Z+1, s) at level Z
    combine into the parent and continue as a single climb from level Z+1. -/
theorem climb_pair (Z s : Nat) (st : THState α) (hZ : Z < h) (hlo : lo ≤ Z) :
    Agree (Z + 1)
      (climbFrom H h target Z (2 * s + 1) (node leaf H Z (2 * s + 1))
        (authFill H target leaf lo Z (2 * s + 1)
          (climbFrom H h target Z (2 * s) (node leaf H Z (2 * s))
            (authFill H target leaf lo Z (2 * s) st))))
      (climbFrom H h target (Z + 1) s (node leaf H (Z + 1) s)
        (authFill H target leaf lo (Z + 1) s st)) := by
  rw [climbFrom_even H h target Z (2 * s) _ _ hZ (by omega)]
  rw [climbFrom_odd H h target Z (2 * s + 1) _ _ hZ (by omega)]
  have hs2 : (2 * s + 1) / 2 = s := by omega
  rw [hs2]
  have hpar : H (Z + 1) s
      ((authFill H target leaf lo Z (2 * s + 1)
        { stack := upd (authFill H target leaf lo Z (2 * s) st).stack Z (node leaf H Z (2 * s)),
          auth := (capture target Z (2 * s) (node leaf H Z (2 * s))
            (authFill H target leaf lo Z (2 * s) st)).auth,
          root := (authFill H target leaf lo Z (2 * s) st).root }).stack Z)
      (node leaf H Z (2 * s + 1)) = node leaf H (Z + 1) s := by
    simp only [authFill, upd, ↓reduceIte]; rfl
  rw [hpar]
  apply climb_congr H h target _ (Z + 1) s _ (Z + 1) _ _ (Nat.le_refl _)
  refine ⟨?_, ?_, rfl⟩
  · intro b hb
    have hbZ : ¬ b = Z := by omega
    simp only [capture, authFill, upd, hbZ, ↓reduceIte]
  · funext b
    have hdiv : target / 2 ^ (Z + 1) = target / 2 ^ Z / 2 := div_two_pow_succ target Z
    simp only [capture, authFill, hdiv, xor_one_even, xor_one_odd]
    by_cases hbZ : b = Z
    · subst hbZ
      have hlt : ¬ b < b := Nat.lt_irrefl b
      have hlt1 : b < b + 1 := by omega
      by_cases h1 : target / 2 ^ b = 2 * s + 1
      · have hq : (2 * s + 1) / 2 = s := by omega
        simp [upd, xor_one_odd, h1, hq, hlo, hlt]
      · have h1' : ¬ 2 * s + 1 = target / 2 ^ b := fun e => h1 e.symm
        by_cases h0 : target / 2 ^ b = 2 * s
        · have hq : 2 * s / 2 = s := by omega
          simp [upd, xor_one_even, h0, hq, hlo]
        · have h0' : ¬ 2 * s = target / 2 ^ b := fun e => h0 e.symm
          have hq : ¬ target / 2 ^ b / 2 = s := by omega
          simp [h0, h1, h0', h1', hq, hlt]
    · by_cases hbl : lo ≤ b ∧ b < Z
      · have hlt : b < Z + 1 := by omega
        by_cases h1 : target / 2 ^ Z = 2 * s + 1
        · have hq : (2 * s + 1) / 2 = s := by omega
          simp [hbl, h1, hq, hlt]
        · have h1' : ¬ 2 * s + 1 = target / 2 ^ Z := fun e => h1 e.symm
          by_cases h0 : target / 2 ^ Z = 2 * s
          · have hq : 2 * s / 2 = s := by omega
            simp [upd, hbZ, hbl, h0, hq, hlt]
          · have h0' : ¬ 2 * s = target / 2 ^ Z := fun e => h0 e.symm
            have hq : ¬ target / 2 ^ Z / 2 = s := by omega
            simp [hbl, h0, h1, h0', h1', hq]
      · have hc0 : ∀ P : Prop, ¬ (lo ≤ b ∧ b < Z ∧ P) := fun P hh => hbl ⟨hh.1, hh.2.1⟩
        have hc1 : ∀ P : Prop, ¬ (lo ≤ b ∧ b < Z + 1 ∧ P) := fun P hh => hbl ⟨hh.1, by omega⟩
        simp only [hc1, ↓reduceIte]
        split <;> split <;> simp [upd, hbZ, hc0]

/-- Subtree induction: streaming all base nodes of the aligned subtree (lo + z, s)
    is, up to dead frontier slots below level lo + z, the same as capturing that
    subtree's auth nodes and climbing its root as a single node. -/
theorem runTree_agree (z s : Nat) (st : THState α) (hz : lo + z ≤ h) :
    Agree (lo + z) (runTree H h target leaf lo z s st)
      (climbFrom H h target (lo + z) s (node leaf H (lo + z) s)
        (authFill H target leaf lo (lo + z) s st)) := by
  induction z generalizing s st with
  | zero =>
    have hfill : authFill H target leaf lo (lo + 0) s st = st := by
      have hc : ∀ b, ¬ (lo ≤ b ∧ b < lo + 0 ∧ target / 2 ^ (lo + 0) = s) := by
        intro b hb; omega
      cases st
      simp only [authFill, hc, ↓reduceIte]
    rw [hfill]
    exact Agree.refl _ _
  | succ z ih =>
    have h1 := ih (2 * s) st (by omega)
    have h2 := ih (2 * s + 1) (runTree H h target leaf lo z (2 * s) st) (by omega)
    have hc := climb_congr H h target (h + 1 - (lo + z)) (lo + z) (2 * s + 1)
      (node leaf H (lo + z) (2 * s + 1)) (lo + z) _ _ (Nat.le_refl _)
      (authFill_congr H target leaf lo (lo + z) (2 * s + 1) (lo + z) _ _ h1)
    have hp := climb_pair H h target leaf lo (lo + z) s st (by omega) (by omega)
    exact ((h2.trans hc).mono (by omega)).trans hp

theorem climbFrom_top (s : Nat) (nd : α) (S : THState α) :
    climbFrom H h target h s nd S = { S with root := nd } := by
  unfold climbFrom
  rw [show h + 1 - h = 0 + 1 by omega]
  simp [climb]

/-- **Single-pass treehash theorem.**  Streaming the 2^(h - lo) base nodes of the
    aligned subtree (h, s) through the frontier climb of `slhTreeHash` emits the
    recursive Merkle root `node h s`, and, when the target leaf lies in that
    subtree, captures exactly the recursive authentication path on every level
    lo <= b < h.  The frontier uses one slot per level (O(h) memory). -/
theorem treehash_spec (s : Nat) (st0 : THState α) (hlo : lo ≤ h) :
    (runLinear H h target leaf lo (s * 2 ^ (h - lo)) (2 ^ (h - lo)) st0).root = node leaf H h s ∧
    (target / 2 ^ h = s → ∀ b, lo ≤ b → b < h →
      (runLinear H h target leaf lo (s * 2 ^ (h - lo)) (2 ^ (h - lo)) st0).auth b =
        authPath leaf H target b) := by
  rw [runLinear_eq_runTree]
  have hA := runTree_agree H h target leaf lo (h - lo) s st0 (by omega)
  have hh : lo + (h - lo) = h := by omega
  rw [hh, climbFrom_top] at hA
  obtain ⟨_, hau, hro⟩ := hA
  refine ⟨hro, ?_⟩
  intro hts b hb1 hb2
  rw [hau]
  simp [authFill, hb1, hb2, hts, authPath]

/-- The frontier never writes a slot above level h - 1: one slot per level suffices. -/
theorem climb_stack_above (f level index : Nat) (nd : α) (st : THState α) (b : Nat)
    (hlv : level ≤ h) (hb : h < b) :
    (climb H h target f level index nd st).stack b = st.stack b := by
  induction f generalizing level index nd st with
  | zero => rfl
  | succ f ih =>
    have hne : ¬ b = level := by omega
    by_cases hl : level = h
    · simp only [climb, hl, ↓reduceIte]
    · by_cases hc : index ^^^ 1 = target >>> level <;> by_cases he : index &&& 1 = 0
      · simp only [climb, hl, hc, he, ↓reduceIte, upd, hne]
      · simp only [climb, hl, hc, he, ↓reduceIte]
        rw [ih (level + 1) _ _ _ (by omega)]
      · simp only [climb, hl, hc, he, ↓reduceIte, upd, hne]
      · simp only [climb, hl, hc, he, ↓reduceIte]
        rw [ih (level + 1) _ _ _ (by omega)]

end Treehash

/-! ### XMSS / FORS instances of the streaming theorem -/

section Instances

variable {α : Type} (leaf : Nat → α) (H : Nat → Nat → α → α → α)

/-- XMSS (lo = 0): the streamed root is node h 0 and the streamed auth path for any
    leaf idx < 2^h verifies back to that same root. -/
theorem xmss_treehash_sign_verify (h idx : Nat) (st0 : THState α) (hidx : idx < 2 ^ h) :
    let st := runLinear H h idx leaf 0 0 (2 ^ h) st0
    st.root = node leaf H h 0 ∧
    rootFromAuth H st.auth (leaf idx) idx h = st.root := by
  have hs := treehash_spec H h idx leaf 0 0 st0 (Nat.zero_le h)
  simp only [Nat.zero_mul, Nat.sub_zero] at hs
  obtain ⟨hroot, hauth⟩ := hs
  refine ⟨hroot, ?_⟩
  have hts : idx / 2 ^ h = 0 := Nat.div_eq_of_lt hidx
  rw [hroot, rootFromAuth_congr H _ (authPath leaf H idx) (leaf idx) idx h
    (fun j hj => hauth hts j (Nat.zero_le j) hj)]
  exact xmss_rootFromAuth_complete leaf H h idx hidx

/-- FORS tree t (lo = 1, the code hashes leaf pairs in the batch step): the streamed
    root is node a t of the global forest; together with the level-0 sibling leaf the
    captured nodes form the full auth path of leaf t * 2^a + i. -/
theorem fors_treehash_sign_verify (a t i : Nat) (st0 : THState α) (ha : 1 ≤ a) (hi : i < 2 ^ a) :
    let st := runLinear H a (t * 2 ^ a + i) leaf 1 (t * 2 ^ (a - 1)) (2 ^ (a - 1)) st0
    st.root = node leaf H a t ∧
    rootFromAuth H (fun b => if b = 0 then leaf ((t * 2 ^ a + i) ^^^ 1) else st.auth b)
      (leaf (t * 2 ^ a + i)) (t * 2 ^ a + i) a = st.root := by
  have hs := treehash_spec H a (t * 2 ^ a + i) leaf 1 t st0 ha
  obtain ⟨hroot, hauth⟩ := hs
  refine ⟨hroot, ?_⟩
  have hp : 0 < 2 ^ a := Nat.two_pow_pos a
  have hts : (t * 2 ^ a + i) / 2 ^ a = t := by
    rw [Nat.mul_comm, Nat.mul_add_div hp, Nat.div_eq_of_lt hi, Nat.add_zero]
  rw [hroot, rootFromAuth_congr H _ (authPath leaf H (t * 2 ^ a + i))]
  · exact fors_rootFromAuth_complete leaf H a t i hi
  · intro j hj
    by_cases hj0 : j = 0
    · subst hj0; simp [authPath, node]
    · simp only [hj0, ↓reduceIte]
      exact hauth hts j (by omega) hj

end Instances

/-! ### Part C: d-layer hypertree -/

section Hypertree

variable {α σ : Type}

/-- Hypertree data: XMSS height h', WOTS+ public keys and node hash for every
    (layer, tree), and a WOTS+ sign / public-key-from-signature pair. -/
structure HTScheme (α σ : Type) where
  hp : Nat
  wpk : Nat → Nat → Nat → α
  HL : Nat → Nat → Nat → Nat → α → α → α
  wsign : Nat → Nat → Nat → α → σ
  wverify : Nat → Nat → Nat → σ → α → α

/-- WOTS+ sign-then-recover completeness of the scheme's one-time signatures. -/
def HTScheme.WotsComplete (S : HTScheme α σ) : Prop :=
  ∀ L t i M, S.wverify L t i (S.wsign L t i M) M = S.wpk L t i

/-- Root of XMSS tree `t` on layer `L` (leaves are WOTS+ public keys). -/
def xmssRoot (S : HTScheme α σ) (L t : Nat) : α := node (S.wpk L t) (S.HL L t) S.hp 0

/-- XMSS signature: WOTS+ signature and authentication path. -/
structure XmssSig (α σ : Type) where
  wots : σ
  auth : Nat → α

/-- FIPS 205 Alg. 10 xmss_sign. -/
def xmssSign (S : HTScheme α σ) (L t i : Nat) (M : α) : XmssSig α σ :=
  ⟨S.wsign L t i M, authPath (S.wpk L t) (S.HL L t) i⟩

/-- FIPS 205 Alg. 11 xmss_pkFromSig. -/
def xmssPkFromSig (S : HTScheme α σ) (L t i : Nat) (sig : XmssSig α σ) (M : α) : α :=
  rootFromAuth (S.HL L t) sig.auth (S.wverify L t i sig.wots M) i S.hp

/-- FIPS 205 Alg. 12 ht_sign, from layer L for c layers. -/
def htSignAux (S : HTScheme α σ) : Nat → Nat → α → Nat → Nat → List (XmssSig α σ)
  | 0, _, _, _, _ => []
  | c + 1, L, M, tree, leaf =>
    let sig := xmssSign S L tree leaf M
    sig :: htSignAux S c (L + 1) (xmssPkFromSig S L tree leaf sig M)
      (tree / 2 ^ S.hp) (tree % 2 ^ S.hp)

/-- FIPS 205 Alg. 13 ht_verify (returns the recomputed top root). -/
def htVerifyAux (S : HTScheme α σ) : List (XmssSig α σ) → Nat → α → Nat → Nat → α
  | [], _, M, _, _ => M
  | sig :: rest, L, M, tree, leaf =>
    htVerifyAux S rest (L + 1) (xmssPkFromSig S L tree leaf sig M)
      (tree / 2 ^ S.hp) (tree % 2 ^ S.hp)

def htSign (S : HTScheme α σ) (d : Nat) (M : α) (tree leaf : Nat) : List (XmssSig α σ) :=
  htSignAux S d 0 M tree leaf

/-- ht_verify accepts iff the recomputed top root equals PK.root. -/
def htVerify (S : HTScheme α σ) (M : α) (sig : List (XmssSig α σ)) (tree leaf : Nat)
    (pkRoot : α) : Prop :=
  htVerifyAux S sig 0 M tree leaf = pkRoot

theorem tree_decomp (tree P : Nat) : tree / P * P + tree % P = tree := by
  rw [Nat.mul_comm]; exact Nat.div_add_mod tree P

/-- XMSS sign-then-verify completeness on every layer and tree. -/
theorem xmss_sign_verify (S : HTScheme α σ) (hw : S.WotsComplete) (L t i : Nat) (M : α)
    (hi : i < 2 ^ S.hp) :
    xmssPkFromSig S L t i (xmssSign S L t i M) M = xmssRoot S L t := by
  unfold xmssPkFromSig xmssSign xmssRoot
  simp only [hw L t i M]
  exact xmss_rootFromAuth_complete (S.wpk L t) (S.HL L t) S.hp i hi

theorem htVerify_htSignAux (S : HTScheme α σ) (hw : S.WotsComplete) (c L : Nat) (M : α)
    (tree leaf : Nat) (hl : leaf < 2 ^ S.hp) :
    htVerifyAux S (htSignAux S (c + 1) L M tree leaf) L M tree leaf =
      xmssRoot S (L + c) (tree / 2 ^ (S.hp * c)) := by
  induction c generalizing L M tree leaf with
  | zero =>
    simp only [htSignAux, htVerifyAux, Nat.mul_zero, Nat.pow_zero, Nat.div_one, Nat.add_zero]
    exact xmss_sign_verify S hw L tree leaf M hl
  | succ c ih =>
    have hmod : tree % 2 ^ S.hp < 2 ^ S.hp := Nat.mod_lt _ (Nat.two_pow_pos S.hp)
    rw [htSignAux, htVerifyAux]
    rw [ih (L + 1) _ (tree / 2 ^ S.hp) (tree % 2 ^ S.hp) hmod]
    rw [Nat.div_div_eq_div_mul, ← Nat.pow_add]
    have e1 : L + 1 + c = L + (c + 1) := by omega
    have e2 : S.hp + S.hp * c = S.hp * (c + 1) := by rw [Nat.mul_succ]; omega
    rw [e1, e2]

/-- **Hypertree completeness.**  For every message node M, tree index < 2^(h - h'),
    leaf index < 2^h' and d >= 1 layers, ht_verify accepts ht_sign against
    PK.root = root of the single top-layer tree. -/
theorem ht_sign_verify (S : HTScheme α σ) (hw : S.WotsComplete) (d : Nat) (M : α)
    (tree leaf : Nat) (hd : 1 ≤ d) (htree : tree < 2 ^ (S.hp * (d - 1))) (hl : leaf < 2 ^ S.hp) :
    htVerify S M (htSign S d M tree leaf) tree leaf (xmssRoot S (d - 1) 0) := by
  unfold htVerify htSign
  obtain ⟨c, rfl⟩ : ∃ c, d = c + 1 := ⟨d - 1, by omega⟩
  rw [htVerify_htSignAux S hw c 0 M tree leaf hl]
  simp only [Nat.add_sub_cancel, Nat.zero_add] at htree ⊢
  rw [Nat.div_eq_of_lt htree]

/-- Each intermediate layer signs the true root of the child XMSS tree below it. -/
theorem htSign_layer_message (S : HTScheme α σ) (hw : S.WotsComplete) (c L : Nat) (M : α)
    (tree leaf : Nat) (hl : leaf < 2 ^ S.hp) :
    htSignAux S (c + 1) L M tree leaf =
      xmssSign S L tree leaf M ::
        htSignAux S c (L + 1) (xmssRoot S L tree) (tree / 2 ^ S.hp) (tree % 2 ^ S.hp) := by
  rw [htSignAux, xmss_sign_verify S hw L tree leaf M hl]

/-- Signer that serves layers >= c0 from a precomputed cache of XMSS signatures and
    roots (top layers depend only on high bits of the tree index). -/
def htSignCachedAux (S : HTScheme α σ) (c0 : Nat) (cache : Nat → Nat → Nat → XmssSig α σ)
    (croot : Nat → Nat → α) : Nat → Nat → α → Nat → Nat → List (XmssSig α σ)
  | 0, _, _, _, _ => []
  | c + 1, L, M, tree, leaf =>
    if c0 ≤ L then
      cache L tree leaf :: htSignCachedAux S c0 cache croot c (L + 1) (croot L tree)
        (tree / 2 ^ S.hp) (tree % 2 ^ S.hp)
    else
      let sig := xmssSign S L tree leaf M
      sig :: htSignCachedAux S c0 cache croot c (L + 1) (xmssPkFromSig S L tree leaf sig M)
        (tree / 2 ^ S.hp) (tree % 2 ^ S.hp)

/-- A cache is valid if each cached layer-L entry is the XMSS signature of the root of
    the child tree t 2^h' + i on layer L - 1, and cached roots are the true roots. -/
def CacheValid (S : HTScheme α σ) (c0 : Nat) (cache : Nat → Nat → Nat → XmssSig α σ)
    (croot : Nat → Nat → α) : Prop :=
  (∀ L t i, c0 ≤ L → i < 2 ^ S.hp →
    cache L t i = xmssSign S L t i (xmssRoot S (L - 1) (t * 2 ^ S.hp + i))) ∧
  (∀ L t, c0 ≤ L → croot L t = xmssRoot S L t)

theorem htSignCachedAux_eq (S : HTScheme α σ) (hw : S.WotsComplete) (c0 : Nat)
    (cache : Nat → Nat → Nat → XmssSig α σ) (croot : Nat → Nat → α)
    (hv : CacheValid S c0 cache croot) (c L : Nat) (M : α) (tree leaf : Nat)
    (hl : leaf < 2 ^ S.hp) (hM : 1 ≤ L → M = xmssRoot S (L - 1) (tree * 2 ^ S.hp + leaf))
    (hc0 : 1 ≤ c0) :
    htSignCachedAux S c0 cache croot c L M tree leaf = htSignAux S c L M tree leaf := by
  induction c generalizing L M tree leaf with
  | zero => rfl
  | succ c ih =>
    have hmod : tree % 2 ^ S.hp < 2 ^ S.hp := Nat.mod_lt _ (Nat.two_pow_pos S.hp)
    have hnext : 1 ≤ L + 1 → xmssRoot S L tree =
        xmssRoot S (L + 1 - 1) (tree / 2 ^ S.hp * 2 ^ S.hp + tree % 2 ^ S.hp) := by
      intro _; rw [tree_decomp, Nat.add_sub_cancel]
    rw [htSignCachedAux, htSignAux]
    by_cases hL : c0 ≤ L
    · simp only [hL, ↓reduceIte]
      rw [xmss_sign_verify S hw L tree leaf M hl, hv.2 L tree hL,
        hv.1 L tree leaf hL hl, ← hM (by omega)]
      rw [ih (L + 1) _ (tree / 2 ^ S.hp) (tree % 2 ^ S.hp) hmod hnext]
    · simp only [hL, ↓reduceIte]
      rw [xmss_sign_verify S hw L tree leaf M hl]
      rw [ih (L + 1) _ (tree / 2 ^ S.hp) (tree % 2 ^ S.hp) hmod hnext]

/-- **Cached-top-layers equivalence.**  With any valid cache of layers >= c0 >= 1, the
    cached signer outputs exactly the uncached ht_sign, for every message and index. -/
theorem htSignCached_eq_htSign (S : HTScheme α σ) (hw : S.WotsComplete) (c0 d : Nat)
    (cache : Nat → Nat → Nat → XmssSig α σ) (croot : Nat → Nat → α)
    (hc0 : 1 ≤ c0) (hv : CacheValid S c0 cache croot) (M : α) (tree leaf : Nat)
    (hl : leaf < 2 ^ S.hp) :
    htSignCachedAux S c0 cache croot d 0 M tree leaf = htSign S d M tree leaf :=
  htSignCachedAux_eq S hw c0 cache croot hv d 0 M tree leaf hl
    (fun h0 => absurd h0 (by omega)) hc0

/-- Cached signatures verify exactly like uncached ones. -/
theorem htSignCached_verify (S : HTScheme α σ) (hw : S.WotsComplete) (c0 d : Nat)
    (cache : Nat → Nat → Nat → XmssSig α σ) (croot : Nat → Nat → α)
    (hc0 : 1 ≤ c0) (hv : CacheValid S c0 cache croot) (M : α) (tree leaf : Nat)
    (hd : 1 ≤ d) (htree : tree < 2 ^ (S.hp * (d - 1))) (hl : leaf < 2 ^ S.hp) :
    htVerify S M (htSignCachedAux S c0 cache croot d 0 M tree leaf) tree leaf
      (xmssRoot S (d - 1) 0) := by
  rw [htSignCached_eq_htSign S hw c0 d cache croot hc0 hv M tree leaf hl]
  exact ht_sign_verify S hw d M tree leaf hd htree hl

/-- PK.root produced by the single-pass streaming treehash over the top layer equals
    the hypertree root that ht_verify checks against. -/
theorem keygen_streaming_root (S : HTScheme α σ) (d target : Nat) (st0 : THState α) :
    (runLinear (S.HL (d - 1) 0) S.hp target (S.wpk (d - 1) 0) 0 0 (2 ^ S.hp) st0).root =
      xmssRoot S (d - 1) 0 := by
  have hs := (treehash_spec (S.HL (d - 1) 0) S.hp target (S.wpk (d - 1) 0) 0 0 st0
    (Nat.zero_le _)).1
  simp only [Nat.zero_mul, Nat.sub_zero] at hs
  exact hs

end Hypertree


/-! ### Part D: hypertree with concrete WOTS+ leaves -/

section WotsHypertree

variable {α : Type}

/-- Hypertree whose leaves are WOTS+ key pairs: chain hash `F L t i c j`, secret chain
    starts `sk L t i c`, compression `T L t i`, and message nodes turned into the
    FIPS 205 WOTS+ digit vector of their n-byte encoding `toBytes`. -/
def wotsScheme (hp len n : Nat) (F : Nat → Nat → Nat → Nat → Nat → α → α)
    (T : Nat → Nat → Nat → List α → α) (sk : Nat → Nat → Nat → Nat → α)
    (HL : Nat → Nat → Nat → Nat → α → α → α) (toBytes : α → Nat → Nat) :
    HTScheme α (Nat → α) where
  hp := hp
  wpk L t i := PqProofs.SlhDsaWots.wotsPkGen len (F L t i) (T L t i) (sk L t i)
  HL := HL
  wsign L t i M :=
    PqProofs.SlhDsaWots.wotsSign (F L t i) (sk L t i)
      (PqProofs.SlhDsaEncoding.wotsDigits n (toBytes M))
  wverify L t i σ M :=
    PqProofs.SlhDsaWots.wotsPkFromSig len (F L t i) (T L t i) σ
      (PqProofs.SlhDsaEncoding.wotsDigits n (toBytes M))

theorem wotsScheme_complete (hp len n : Nat) (F : Nat → Nat → Nat → Nat → Nat → α → α)
    (T : Nat → Nat → Nat → List α → α) (sk : Nat → Nat → Nat → Nat → α)
    (HL : Nat → Nat → Nat → Nat → α → α → α) (toBytes : α → Nat → Nat) :
    (wotsScheme hp len n F T sk HL toBytes).WotsComplete := by
  intro L t i M
  exact PqProofs.SlhDsaWots.wots_sign_verify_digits len (F L t i) (T L t i) n (toBytes M) (sk L t i)

/-- Tree-index width h - h' = h' (d - 1) for every approved parameter set. -/
theorem treeBits_eq (r : PqProofs.SlhDsaParams.Row) :
    r.geom.h - r.geom.hp = r.geom.hp * (r.geom.d - 1) := by
  cases r <;> decide

theorem d_pos (r : PqProofs.SlhDsaParams.Row) : 1 ≤ r.geom.d := by cases r <;> decide

/-- **SLH-DSA hypertree completeness with WOTS+ leaves.**  For every approved parameter
    set geometry, every message node, every idx_tree < 2^(h - h') and idx_leaf < 2^h',
    ht_verify accepts ht_sign under PK.root (no hypotheses on the hash functions). -/
theorem slh_ht_sign_verify (r : PqProofs.SlhDsaParams.Row) (F : Nat → Nat → Nat → Nat → Nat → α → α)
    (T : Nat → Nat → Nat → List α → α) (sk : Nat → Nat → Nat → Nat → α)
    (HL : Nat → Nat → Nat → Nat → α → α → α) (toBytes : α → Nat → Nat) (M : α) (tree leaf : Nat)
    (htree : tree < 2 ^ (r.geom.h - r.geom.hp)) (hl : leaf < 2 ^ r.geom.hp) :
    let S := wotsScheme r.geom.hp r.geom.len r.geom.n F T sk HL toBytes
    htVerify S M (htSign S r.geom.d M tree leaf) tree leaf (xmssRoot S (r.geom.d - 1) 0) := by
  intro S
  rw [treeBits_eq] at htree
  exact ht_sign_verify S (wotsScheme_complete _ _ _ F T sk HL toBytes) r.geom.d M tree leaf
    (d_pos r) htree hl

/-- Cached top layers produce byte-identical hypertree signatures with WOTS+ leaves. -/
theorem slh_htSignCached_eq (r : PqProofs.SlhDsaParams.Row) (F : Nat → Nat → Nat → Nat → Nat → α → α)
    (T : Nat → Nat → Nat → List α → α) (sk : Nat → Nat → Nat → Nat → α)
    (HL : Nat → Nat → Nat → Nat → α → α → α) (toBytes : α → Nat → Nat) (c0 : Nat)
    (cache : Nat → Nat → Nat → XmssSig α (Nat → α)) (croot : Nat → Nat → α) (hc0 : 1 ≤ c0)
    (hv : CacheValid (wotsScheme r.geom.hp r.geom.len r.geom.n F T sk HL toBytes) c0 cache croot)
    (M : α) (tree leaf : Nat) (hl : leaf < 2 ^ r.geom.hp) :
    htSignCachedAux (wotsScheme r.geom.hp r.geom.len r.geom.n F T sk HL toBytes) c0 cache croot
        r.geom.d 0 M tree leaf =
      htSign (wotsScheme r.geom.hp r.geom.len r.geom.n F T sk HL toBytes) r.geom.d M tree leaf :=
  htSignCached_eq_htSign _ (wotsScheme_complete _ _ _ F T sk HL toBytes) c0 r.geom.d cache croot
    hc0 hv M tree leaf hl

end WotsHypertree

end PqProofs.SlhDsaTrees
