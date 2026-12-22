import Step
import Advance
import NonceModel
import Lean

/-!
The axiom audit. Every theorem listed here may depend on `propext`,
`Classical.choice` and `Quot.sound` and on nothing else, so in particular
not on `sorryAx`. The file fails to build otherwise.
-/

open Lean Elab Command in
run_cmd do
  for name in [``Perennial.wp_finish, ``Perennial.wp_expect, ``Perennial.wp_checkAct,
      ``Perennial.wp_nonceBytes, ``Perennial.nonceBytes_model, ``Perennial.split_model,
      ``Perennial.wp_advance, ``Perennial.checkAct_args, ``Perennial.expect_args,
      ``Perennial.errorString_method, ``Perennial.stepName_at] do
    let deps ← liftCoreM (collectAxioms name)
    let extra := deps.filter fun ax => ![``propext, ``Classical.choice, ``Quot.sound].contains ax
    unless extra.isEmpty do
      throwError "{name} uses unexpected axioms {extra}"
