/-
  PqProofs/Audit.lean

  Exhaustive kernel-level axiom audit for all theorems across:
    - PqProofs.MlKemArith
    - PqProofs.MlDsaArith
    - PqProofs.MlDsaRounding
    - PqProofs.BitPacking

  Fails compilation if ANY theorem in ANY module uses sorryAx, Lean.ofReduceBool,
  Lean.trustCompiler, or any custom axiom outside {propext, Classical.choice, Quot.sound}.
-/
import Lean
import PqProofs.MlKemArith
import PqProofs.MlDsaArith
import PqProofs.MlDsaRounding
import PqProofs.BitPacking

open Lean

private def allowedAxioms : List Name :=
  [``propext, ``Classical.choice, ``Quot.sound]

#eval show MetaM Unit from do
  let env ← getEnv
  let prefixes := [
    `PqProofs.MlKemArith,
    `PqProofs.MlDsaArith,
    `PqProofs.MlDsaRounding,
    `PqProofs.BitPacking
  ]
  let mut total := 0
  for pfx in prefixes do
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
        | _ => pure ()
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
