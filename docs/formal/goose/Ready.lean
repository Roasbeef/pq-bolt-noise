import PkgInit

/-!
What the error paths read from pqnoise's package variables. Go's initializer
sets each error variable to `errors.New` of its message and `stepNames` to
the six step names, and nothing writes them afterwards. That the initializer
establishes `noiseReady` is not proved here: it is an explicit precondition
of every specification that needs it, as libp521 states `curveReady`.
-/

namespace Perennial
noncomputable section
open Iris Iris.BI Iris.ProgramLogic Iris.Std Iris.ProofMode
open github_com.roasbeef.pq_bolt_noise

variable [GooseExts] [GooseSemantics] [GooseInterp] [go_gctx : GoGlobalContext]
variable {hlc : HasLC} {GF : BundledGFunctors} [hG : HeapGS hlc GF]
variable [sem : go.Semantics] [package_sem : github_com.roasbeef.pq_bolt_noise.Assumptions]

/-- The step names, as `stepNames` in machine.go holds them. -/
def stepNameList : List GoString :=
  [go!"act one", go!"act two", go!"act three", go!"act four", go!"transport", go!"failed"]

/-- The error variables and the step names, each as its initializer leaves it. -/
def noiseReady : IProp GF :=
  iprop(errors.newVar ErrState go!"pqnoise: call out of order" ∗
    errors.newVar ErrActSize go!"pqnoise: wrong act length" ∗
    errors.newVar ErrVersion go!"pqnoise: unknown handshake version" ∗
    globalAddr stepNames ↦□ (array.mk 6 stepNameList : GoArray GoString 6))

instance noiseReady_persistent : Persistent (noiseReady (GF := GF)) := by
  unfold noiseReady
  infer_instance

end
end Perennial
