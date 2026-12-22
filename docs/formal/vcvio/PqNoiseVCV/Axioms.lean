import PqNoiseVCV.Statement

/-!
# Axiom check

Fails the build if a listed theorem depends on any axiom other than
`propext`, `Classical.choice` and `Quot.sound`. A `sorry` shows up here as
`sorryAx`, so it fails the build too.
-/

open Lean Elab Command in
run_cmd do
  for name in [
      ``PqNoise.VCV.fresh_pick,
      ``PqNoise.VCV.idealImpl_query,
      ``PqNoise.VCV.hop_final,
      ``PqNoise.VCV.hop_final_pr,
      ``PqNoise.VCV.ksx_real,
      ``PqNoise.VCV.hopA,
      ``PqNoise.VCV.compose_B,
      ``PqNoise.VCV.cca_eq,
      ``PqNoise.VCV.ksg_eq,
      ``PqNoise.VCV.hop_sched,
      ``PqNoise.VCV.chain5,
      ``PqNoise.VCV.kx_le_ideal,
      ``PqNoise.VCV.initiator_key_secrecy_of_hops] do
    let deps ← liftCoreM (collectAxioms name)
    let extra := deps.filter fun ax => !([``propext, ``Classical.choice, ``Quot.sound].contains ax)
    unless extra.isEmpty do
      throwError "{name} uses unexpected axioms: {extra}"
    logInfo m!"{name}: {deps}"
