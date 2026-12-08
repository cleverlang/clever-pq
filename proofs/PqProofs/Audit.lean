/-
  PqProofs/Audit.lean

  Exhaustive kernel-level axiom audit for all theorems across:
    - PqProofs.MlKemArith
    - PqProofs.MlDsaArith
    - PqProofs.MlDsaRounding
    - PqProofs.BitPacking
    - PqProofs.SlhDsaParams
    - PqProofs.SlhDsaAddress
    - PqProofs.SlhDsaEncoding
    - PqProofs.SlhDsaWots
    - PqProofs.SlhDsaTrees

  Fails compilation if ANY theorem in ANY module uses sorryAx, Lean.ofReduceBool,
  Lean.trustCompiler, or any custom axiom outside {propext, Classical.choice, Quot.sound},
  if any audited module declares an axiom, or if any audited module has fewer theorems
  than its pinned minimum (so a module cannot silently drop out of the audit).
-/
import Lean
import PqProofs.MlKemArith
import PqProofs.MlDsaArith
import PqProofs.MlDsaRounding
import PqProofs.BitPacking
import PqProofs.SlhDsaParams
import PqProofs.SlhDsaAddress
import PqProofs.SlhDsaEncoding
import PqProofs.SlhDsaWots
import PqProofs.SlhDsaTrees

open Lean

private def allowedAxioms : List Name :=
  [``propext, ``Classical.choice, ``Quot.sound]

/-- Audited namespaces and the minimum number of theorems each must contain. -/
private def auditedModules : List (Name × Nat) := [
  (`PqProofs.MlKemArith, 78),
  (`PqProofs.MlDsaArith, 48),
  (`PqProofs.MlDsaRounding, 23),
  (`PqProofs.BitPacking, 54),
  (`PqProofs.SlhDsaParams, 87),
  (`PqProofs.SlhDsaAddress, 47),
  (`PqProofs.SlhDsaEncoding, 52),
  (`PqProofs.SlhDsaWots, 48),
  (`PqProofs.SlhDsaTrees, 56)
]

#eval show MetaM Unit from do
  let env ← getEnv
  let mut total := 0
  for (pfx, minCount) in auditedModules do
    let mut modCount := 0
    for (name, cinfo) in env.constants.map₁.toList do
      if pfx.isPrefixOf name && !name.isInternalDetail then
        match cinfo with
        | .thmInfo _ =>
          modCount := modCount + 1
          total := total + 1
          let axs ← Lean.collectAxioms name
          for ax in axs do
            if !allowedAxioms.contains ax then
              throwError s!"FORBIDDEN AXIOM {ax} used by theorem {name}"
        | .axiomInfo _ =>
          throwError s!"FORBIDDEN USER AXIOM declared: {name}"
        | .defnInfo _ =>
          let axs ← Lean.collectAxioms name
          for ax in axs do
            if !allowedAxioms.contains ax then
              throwError s!"FORBIDDEN AXIOM {ax} used by definition {name}"
        | _ => pure ()
    if modCount == 0 then
      throwError s!"AUDIT FAILURE: {pfx} contributes 0 theorems (module not audited)"
    if modCount < minCount then
      throwError s!"AUDIT FAILURE: {pfx} has {modCount} theorems, expected at least {minCount}"
    IO.println s!"[AUDIT PASS] {pfx}: {modCount} theorems, 0 forbidden axioms"
  IO.println s!"[AUDIT PASS] TOTAL: {total} theorems verified clean (standard axioms only)"

-- Explicit #print axioms checks on headline theorems from each module
#print axioms PqProofs.MlKemArith.montReduceUnsigned_congr
#print axioms PqProofs.MlKemArith.montReduceSigned_bound
#print axioms PqProofs.MlKemArith.barrettReduceSigned_bound_i16
#print axioms PqProofs.MlKemArith.shoupMulUnsigned_bound
#print axioms PqProofs.MlKemArith.compress_decompress
#print axioms PqProofs.MlKemArith.decompress_compress_error
#print axioms PqProofs.MlKemArith.sampleNtt_buffer_index_safe
#print axioms PqProofs.MlKemArith.intt_ntt_roundtrip

#print axioms PqProofs.MlDsaArith.montgomeryReduce_bound
#print axioms PqProofs.MlDsaArith.reduce32_bound_sharp
#print axioms PqProofs.MlDsaArith.barrett32_bound_2pow22
#print axioms PqProofs.MlDsaArith.caddq_bounds
#print axioms PqProofs.MlDsaArith.intt_ntt_roundtrip
#print axioms PqProofs.MlDsaArith.sampleInBall_sound

#print axioms PqProofs.MlDsaRounding.power2Round_spec
#print axioms PqProofs.MlDsaRounding.decompose_spec_44
#print axioms PqProofs.MlDsaRounding.decompose_spec_65_87
#print axioms PqProofs.MlDsaRounding.useHint_makeHint_44
#print axioms PqProofs.MlDsaRounding.useHint_makeHint_65_87
#print axioms PqProofs.MlDsaRounding.makeHint_false_of_small_44
#print axioms PqProofs.MlDsaRounding.makeHint_false_of_small_65_87

#print axioms PqProofs.BitPacking.byteDecode_byteEncode
#print axioms PqProofs.BitPacking.byteEncode_byteDecode
#print axioms PqProofs.BitPacking.unpack11_pack11
#print axioms PqProofs.BitPacking.unpack13_pack13
#print axioms PqProofs.BitPacking.unpackT0_packT0
#print axioms PqProofs.BitPacking.unpackGamma1_17_packGamma1_17
#print axioms PqProofs.BitPacking.unpackGamma1_19_packGamma1_19

#print axioms PqProofs.SlhDsaParams.paramSet_d_mul_hp
#print axioms PqProofs.SlhDsaParams.paramSet_len2
#print axioms PqProofs.SlhDsaParams.paramSet_sig
#print axioms PqProofs.SlhDsaParams.paramSet_digest_split
#print axioms PqProofs.SlhDsaParams.fors_leaves_lt_2pow20
#print axioms PqProofs.SlhDsaParams.treeMask_exact
#print axioms PqProofs.SlhDsaParams.sha256_F_single_block
#print axioms PqProofs.SlhDsaParams.sha512_H_single_block

#print axioms PqProofs.SlhDsaAddress.decode32_toBytes
#print axioms PqProofs.SlhDsaAddress.toBytes_injective
#print axioms PqProofs.SlhDsaAddress.codeBytes32_eq_toBytes
#print axioms PqProofs.SlhDsaAddress.setTypeAndClear_trailing_zero
#print axioms PqProofs.SlhDsaAddress.compress_toBytes
#print axioms PqProofs.SlhDsaAddress.compress_injective
#print axioms PqProofs.SlhDsaAddress.funnel32
#print axioms PqProofs.SlhDsaAddress.funnel32_boundary
#print axioms PqProofs.SlhDsaAddress.funnel64

#print axioms PqProofs.SlhDsaEncoding.base2b_spec
#print axioms PqProofs.SlhDsaEncoding.base2b_lt
#print axioms PqProofs.SlhDsaEncoding.slhForsIndex_eq_window
#print axioms PqProofs.SlhDsaEncoding.slhForsIndex_eq_base2b
#print axioms PqProofs.SlhDsaEncoding.wotsCsum_lt_4096
#print axioms PqProofs.SlhDsaEncoding.csum_digits
#print axioms PqProofs.SlhDsaEncoding.codeDigit_eq_wotsDigits
#print axioms PqProofs.SlhDsaEncoding.index_extract

#print axioms PqProofs.SlhDsaWots.chain_compose
#print axioms PqProofs.SlhDsaWots.masked_capture
#print axioms PqProofs.SlhDsaWots.capture_16
#print axioms PqProofs.SlhDsaWots.wots_sign_verify
#print axioms PqProofs.SlhDsaWots.wots_sign_verify_digits
#print axioms PqProofs.SlhDsaWots.batch_endpoints
#print axioms PqProofs.SlhDsaWots.batch_pkFromSig
#print axioms PqProofs.SlhDsaWots.batch_endpoints_perm

#print axioms PqProofs.SlhDsaTrees.rootFromAuth_authPath
#print axioms PqProofs.SlhDsaTrees.xmss_rootFromAuth_complete
#print axioms PqProofs.SlhDsaTrees.fors_rootFromAuth_complete
#print axioms PqProofs.SlhDsaTrees.treehash_spec
#print axioms PqProofs.SlhDsaTrees.xmss_treehash_sign_verify
#print axioms PqProofs.SlhDsaTrees.fors_treehash_sign_verify
#print axioms PqProofs.SlhDsaTrees.ht_sign_verify
#print axioms PqProofs.SlhDsaTrees.htSignCached_eq_htSign
#print axioms PqProofs.SlhDsaTrees.slh_ht_sign_verify
#print axioms PqProofs.SlhDsaTrees.slh_htSignCached_eq
