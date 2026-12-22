import GeneratedProof.github_com.roasbeef.pq_bolt_noise
import Perennial.Proof.crypto.sha256.Base
import Perennial.Proof.crypto.rand.Base
import Perennial.Proof.strings.Base
import Perennial.Proof.fmt.Base
import Perennial.Proof.io.Base
import Perennial.Proof.encoding.binary.Base
import Perennial.Proof.math.Base
import Perennial.Proof.hash.Base
import Perennial.Proof.errors.Base

/-!
The package predicates. Perennial supplies those of the standard library
packages. The four packages translated as declarations only have no
initializer to reason about, so their predicate is `True`, as libp521 does
for crypto/sha3. The proofs here read no package variable of pqnoise, so
its predicate is `True` as well. A proof that reads one, such as the error
paths that load `ErrActSize`, will need a richer predicate and a proof of
the initializer.
-/

namespace Perennial
noncomputable section
open Iris Iris.BI Iris.ProgramLogic Iris.Std Iris.ProofMode

variable [GooseExts] [GooseSemantics] [GooseInterp] [go_gctx : GoGlobalContext]
variable {hlc : HasLC} {GF : BundledGFunctors} [hG : HeapGS hlc GF]
variable [sem : go.Semantics] [package_sem : github_com.roasbeef.pq_bolt_noise.Assumptions]

instance : IsPkgInit (IProp GF) pkg_id.crypto.cipher :=
  define_is_pkg_init iprop(True)
instance : GetIsPkgInitWf (IProp GF) pkg_id.crypto.cipher :=
  build_get_is_pkg_init_wf

instance : IsPkgInit (IProp GF) pkg_id.golang_org.x.crypto.chacha20poly1305 :=
  define_is_pkg_init iprop(True)
instance : GetIsPkgInitWf (IProp GF) pkg_id.golang_org.x.crypto.chacha20poly1305 :=
  build_get_is_pkg_init_wf

instance : IsPkgInit (IProp GF) pkg_id.golang_org.x.crypto.hkdf :=
  define_is_pkg_init iprop(True)
instance : GetIsPkgInitWf (IProp GF) pkg_id.golang_org.x.crypto.hkdf :=
  build_get_is_pkg_init_wf

instance : IsPkgInit (IProp GF) pkg_id.github_com.roasbeef.pq_sphinx.kem :=
  define_is_pkg_init iprop(True)
instance : GetIsPkgInitWf (IProp GF) pkg_id.github_com.roasbeef.pq_sphinx.kem :=
  build_get_is_pkg_init_wf

instance : IsPkgInit (IProp GF) pkg_id.github_com.roasbeef.pq_bolt_noise :=
  define_is_pkg_init iprop(True)
instance : GetIsPkgInitWf (IProp GF) pkg_id.github_com.roasbeef.pq_bolt_noise :=
  build_get_is_pkg_init_wf

end
end Perennial
