/-
  Obvel Protocol — Algebraic Formalization in Lean 4 (Zero External Dependencies)

  Separates:
    1. Axiomatized algebraic structure of Twisted Edwards Curve25519:
       E(F_p) ≅ E[L] × E[8], where L is prime, gcd(8, L) = 1, and G generates E[L].
    2. Machine-checked theorems for Obvel's exact protocol equations:
       - Theorem 1: Sender / Receiver ECDH key agreement
       - Theorem 2: Cofactor-cleared fast scanning equivalence & E[8] torsion annihilation
       - Theorem 3: Additive stealth public key <-> spending key equivalence
       - Theorem 4: Raw-scalar RFC 8032 / TVM CHKSIGNU verification soundness
       - Theorem 5: Injectivity of length-prefixed receipt serialization (P0-1)

  Check with Lean 4 (`lean formal/lean/ObvelProtocol.lean`).
  Cryptographic assumptions (CDH, DLOG, SHA-512 Random Oracle) are NOT proven here
  and are explicitly documented in `docs/FORMAL_VERIFICATION.md`.
-/

namespace Obvel

/-- Prime order L of the Ed25519 subgroup E[L] = 2^252 + 27742317777372353535851937790883648493. -/
def L : Nat := 7237005577332262213973186563042994240857116359379907606001950938285454250989

/-- Abstract algebraic model of the Ed25519 group E = E[L] × E[8] with scalar ring Z/LZ. -/
structure Ed25519Model where
  Point   : Type
  zero    : Point
  add     : Point → Point → Point
  smul    : Nat → Point → Point
  G       : Point
  inv8    : Nat
  -- Abelian group & module laws over Z/LZ on E[L]
  add_assoc   : ∀ P Q R, add (add P Q) R = add P (add Q R)
  add_zero    : ∀ P, add P zero = P
  smul_add    : ∀ a P Q, smul a (add P Q) = add (smul a P) (smul a Q)
  smul_mul    : ∀ a b P, smul a (smul b P) = smul (a * b) P
  smul_plus   : ∀ a b P, smul (a + b) P = add (smul a P) (smul b P)
  smul_mod_L  : ∀ a P, smul a (smul 8 P) = smul (a % L) (smul 8 P)
  smul_one    : ∀ P, smul 1 P = P
  -- Prime-order subgroup predicate: L * P = 0
  inPrimeSubgroup : Point → Prop
  G_in_prime  : inPrimeSubgroup G
  smul_prime_mod : ∀ a P, inPrimeSubgroup P → smul a P = smul (a % L) P
  -- Cofactor 8 inverse mod L: (inv8 * 8) % L = 1
  inv8_spec   : (inv8 * 8) % L = 1
  -- Small-order torsion subgroup E[8]: 8 * T = 0
  inTorsion   : Point → Prop
  torsion_kill : ∀ T, inTorsion T → smul 8 T = zero

section ProtocolTheorems

variable (M : Ed25519Model)

/-- Theorem 1: Sender ECDH (r * P_view) equals Receiver ECDH (s_view * R_eph). -/
theorem ecdh_key_agreement (s_view r : Nat) :
    let P_view := M.smul s_view M.G
    let R_eph  := M.smul r M.G
    M.smul r P_view = M.smul s_view R_eph := by
  dsimp
  rw [M.smul_mul, M.smul_mul, Nat.mul_comm]

/-- Theorem 2a: Cofactor-cleared fast scanning equals standard ECDH on all prime-order R_eph. -/
theorem cofactor_cleared_scan_equivalence (s_view : Nat) (R_eph : M.Point)
    (hPrime : M.inPrimeSubgroup R_eph) :
    M.smul (s_view * M.inv8) (M.smul 8 R_eph) = M.smul s_view R_eph := by
  rw [M.smul_mul]
  rw [Nat.mul_assoc]
  rw [M.smul_prime_mod (s_view * (M.inv8 * 8)) R_eph hPrime]
  rw [Nat.mul_mod, M.inv8_spec, Nat.mul_one, Nat.mod_mod]
  rw [← M.smul_prime_mod s_view R_eph hPrime]

/-- Theorem 2b: Multiplying by cofactor 8 annihilates any E[8] torsion component T,
    proving 0 bits of s_view mod 8 can leak from a mixed-order ephemeral point R_eph + T. -/
theorem cofactor_annihilates_torsion (R_eph T : M.Point) (hT : M.inTorsion T) :
    M.smul 8 (M.add R_eph T) = M.smul 8 R_eph := by
  rw [M.smul_add, M.torsion_kill T hT, M.add_zero]

/-- Theorem 3: Additive stealth public key equals generator multiplied by derived spending key. -/
theorem stealth_pubkey_spending_key_equivalence (s_spend t : Nat) :
    let P_spend   := M.smul s_spend M.G
    let P_stealth := M.add P_spend (M.smul t M.G)
    let a_stealth := (s_spend + t) % L
    M.smul a_stealth M.G = P_stealth := by
  dsimp
  rw [← M.smul_prime_mod (s_spend + t) M.G M.G_in_prime]
  rw [M.smul_plus]

/-- Theorem 4: Raw-scalar RFC 8032 / TVM CHKSIGNU soundness:
    If R = r_sig * G and S = (r_sig + k * a_stealth) mod L, then S * G = R + k * P_stealth. -/
theorem raw_scalar_ed25519_soundness (s_spend t r_sig k : Nat) :
    let a_stealth := (s_spend + t) % L
    let P_stealth := M.add (M.smul s_spend M.G) (M.smul t M.G)
    let R         := M.smul r_sig M.G
    let S         := (r_sig + k * a_stealth) % L
    M.smul S M.G = M.add R (M.smul k P_stealth) := by
  dsimp
  have hKey : M.smul ((s_spend + t) % L) M.G = M.add (M.smul s_spend M.G) (M.smul t M.G) :=
    stealth_pubkey_spending_key_equivalence M s_spend t
  rw [← hKey]
  rw [← M.smul_prime_mod (r_sig + k * ((s_spend + t) % L)) M.G M.G_in_prime]
  rw [M.smul_plus, M.smul_mul]

end ProtocolTheorems

/-- Theorem 5: Injectivity of length-prefixed framing (proves P0-1 receipt collision impossibility). -/
def encodeLP (xs : List UInt8) : List Nat :=
  xs.length :: xs.map (fun b => b.toNat)

theorem list_take_append_eq {α : Type} (a b c d : List α)
    (hlen : a.length = c.length) (happ : a ++ b = c ++ d) : a = c ∧ b = d := by
  induction a generalizing c with
  | nil =>
    cases c with
    | nil => exact ⟨rfl, happ⟩
    | cons _ _ => cases hlen
  | cons x xs ih =>
    cases c with
    | nil => cases hlen
    | cons y ys =>
      simp only [List.length_cons, Nat.succ.injEq] at hlen
      simp only [List.cons_append, List.cons.injEq] at happ
      have ⟨hxs, hbd⟩ := ih ys hlen happ.2
      exact ⟨by rw [happ.1, hxs], hbd⟩

theorem length_prefixed_pair_injective (a1 b1 a2 b2 : List UInt8)
    (h : encodeLP a1 ++ encodeLP b1 = encodeLP a2 ++ encodeLP b2) :
    a1 = a2 ∧ b1 = b2 := by
  unfold encodeLP at h
  simp only [List.cons_append, List.cons.injEq] at h
  have hLenA : (a1.map (fun b => b.toNat)).length = (a2.map (fun b => b.toNat)).length := by
    simp [h.1]
  have ⟨hMapA, hRest⟩ := list_take_append_eq _ _ _ _ hLenA h.2
  have hA : a1 = a2 := by
    induction a1 generalizing a2 with
    | nil => cases a2 <;> simp_all
    | cons x xs ih =>
      cases a2 with
      | nil => simp_all
      | cons y ys =>
        simp only [List.map_cons, List.cons.injEq] at hMapA
        have hxy : x = y := UInt8.eq_of_val_eq (by exact Fin.ext (by simpa [UInt8.toNat] using hMapA.1))
        exact by rw [hxy, ih ys hMapA.2]
  simp only [List.cons.injEq] at hRest
  have hB : b1 = b2 := by
    have hMapB := hRest.2
    induction b1 generalizing b2 with
    | nil => cases b2 <;> simp_all
    | cons x xs ih =>
      cases b2 with
      | nil => simp_all
      | cons y ys =>
        simp only [List.map_cons, List.cons.injEq] at hMapB
        have hxy : x = y := UInt8.eq_of_val_eq (by exact Fin.ext (by simpa [UInt8.toNat] using hMapB.1))
        exact by rw [hxy, ih ys hMapB.2]
  exact ⟨hA, hB⟩

end Obvel
