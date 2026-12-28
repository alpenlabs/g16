//! BLS12-381 M-twist lines, the signed three-pair Miller loop and final exponentiation.

use ark_bls12_381::{Config, Fq2 as NativeFq2, G2Affine};
use ark_ec::bls12::{Bls12Config, G2Prepared};
use ark_ff::{AdditiveGroup, BigInteger, BitIteratorBE, Field, PrimeField};

use super::{Fq, Fq2, Fq6, Fq12, G1Projective, G2Projective, subgroup_g2};
use crate::{
    CircuitContext, Gate, WireId,
    circuit::{OffCircuitParam, WiresObject},
    component,
};

mod final_exponentiation;
mod homogeneous;
pub use final_exponentiation::final_exponentiation_montgomery;
pub use homogeneous::G2HomProjective;

/// Three native Fq2 coefficients in arkworks order, before Montgomery encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EllCoeff(pub [NativeFq2; 3]);

impl OffCircuitParam for EllCoeff {
    fn to_key_bytes(&self) -> Vec<u8> {
        // Six fixed-width 48-byte integers, c0 then c1 for each Fq2.
        self.0
            .iter()
            .flat_map(|c| [c.c0, c.c1])
            .flat_map(|c| c.into_bigint().to_bytes_le())
            .collect()
    }
}

/// Prepare a trusted finite G2 constant. The 63 doublings and 5 additions
/// occur in arkworks order. Each line (c0, c1, c2) is normalized on the host
/// by c0⁻¹ so c0 = 1; scaling a line by a nonzero Fq2 element is invariant
/// under final exponentiation since s^(p⁶ − 1) = 1. Returns `None` for the
/// identity or if any line has c0 = 0.
pub fn ell_coeffs(q: G2Affine) -> Option<[EllCoeff; 68]> {
    let prepared = G2Prepared::<Config>::from(q);
    if prepared.infinity || prepared.ell_coeffs.len() != 68 {
        return None;
    }
    let mut coeffs = [EllCoeff([NativeFq2::ZERO; 3]); 68];
    for (slot, &(c0, c1, c2)) in coeffs.iter_mut().zip(&prepared.ell_coeffs) {
        let c0_inv = c0.inverse()?;
        *slot = EllCoeff([NativeFq2::ONE, c1 * c0_inv, c2 * c0_inv]);
    }
    Some(coeffs)
}

/// Multiply f by an M-type line at a finite affine G1 point (Z = 1).
/// All wires are Montgomery residues. The three Fq6 coefficients represent
/// the line triple, with c1 scaled by P.x and c2 by P.y in slots 1 and 4.
pub fn ell_montgomery(
    circuit: &mut impl CircuitContext,
    f: &Fq12,
    coeffs: &Fq6,
    p: &G1Projective,
) -> Fq12 {
    let [c0, c1, c2] = &coeffs.0;
    let c1 = Fq2(c1
        .0
        .each_ref()
        .map(|c| Fq::mul_montgomery(circuit, c, &p.x)));
    let c4 = Fq2(c2
        .0
        .each_ref()
        .map(|c| Fq::mul_montgomery(circuit, c, &p.y)));
    Fq12::mul_by_014_montgomery(circuit, f, c0, &c1, &c4)
}

// The constant line component has only the accumulator and G1 point as inputs.
impl WiresObject for (Fq12, G1Projective) {
    fn to_wires_vec(&self) -> Vec<WireId> {
        let mut wires = self.0.to_wires_vec();
        wires.extend(self.1.to_wires_vec());
        wires
    }

    fn clone_from(&self, wire_gen: &mut impl FnMut() -> WireId) -> Self {
        (
            WiresObject::clone_from(&self.0, wire_gen),
            WiresObject::clone_from(&self.1, wire_gen),
        )
    }
}

/// As in [`ell_montgomery`], with a native line from [`ell_coeffs`].
#[component(offcircuit_args = "coeffs")]
pub fn ell_by_constant_montgomery(
    circuit: &mut impl CircuitContext,
    f: &Fq12,
    coeffs: &EllCoeff,
    p: &G1Projective,
) -> Fq12 {
    let [c0, c1, c2] = coeffs.0.map(Fq2::as_montgomery);
    let c1 = Fq2([c1.c0, c1.c1].map(|c| Fq::mul_by_constant_montgomery(circuit, &p.x, &c)));
    let c4 = Fq2([c2.c0, c2.c1].map(|c| Fq::mul_by_constant_montgomery(circuit, &p.y, &c)));
    Fq12::mul_by_014_constant0_montgomery(circuit, f, &c0, &c1, &c4)
}

/// Raw Miller product for (A, B), (prepared input, −γ) and (C, −δ), fused
/// with the G2 subgroup check `ψ(B) = [x]B` on the loop's homogeneous G2 accumulator.
///
/// Supply finite points in affine form (Z = 1) on Montgomery wires and the two
/// trusted c0-normalized tables from [`ell_coeffs`]. The output Fq12 differs from
/// arkworks' raw Miller output by a nonzero Fq2 scalar eliminated by
/// [`final_exponentiation_montgomery`]. The returned wire is true iff `B` has
/// `Z = 1`, encountered no homogeneous exception (`r.z != 0`), and satisfies
/// `ψ(B) = [x]B`.
#[allow(clippy::too_many_arguments)]
fn multi_miller_loop_core<C: CircuitContext>(
    circuit: &mut C,
    a: &G1Projective,
    b: &G2Projective,
    prepared: &G1Projective,
    neg_gamma: &[EllCoeff; 68],
    c: &G1Projective,
    neg_delta: &[EllCoeff; 68],
) -> (Fq12, G2HomProjective) {
    let mut r = G2HomProjective::from_affine(b);
    let mut rows = neg_gamma.iter().zip(neg_delta);
    let mut three_lines =
        |ctx: &mut C, line: &Fq6| {
            let (gamma, delta) = rows.next().expect("missing prepared line");
            assert_eq!(
                gamma.0[0],
                NativeFq2::ONE,
                "prepared gamma line must be c0-normalized"
            );
            assert_eq!(
                delta.0[0],
                NativeFq2::ONE,
                "prepared delta line must be c0-normalized"
            );
            let [l1_c0, l1_c1_raw, l1_c2_raw] = &line.0;
            let l1_c1 = Fq2(l1_c1_raw
                .0
                .each_ref()
                .map(|coeff| Fq::mul_montgomery(ctx, coeff, &a.x)));
            let l1_c4 = Fq2(l1_c2_raw
                .0
                .each_ref()
                .map(|coeff| Fq::mul_montgomery(ctx, coeff, &a.y)));

            let [_, g1, g2] = gamma.0.map(Fq2::as_montgomery);
            let l2_c1 = Fq2([g1.c0, g1.c1]
                .map(|coeff| Fq::mul_by_constant_montgomery(ctx, &prepared.x, &coeff)));
            let l2_c4 = Fq2([g2.c0, g2.c1]
                .map(|coeff| Fq::mul_by_constant_montgomery(ctx, &prepared.y, &coeff)));

            let [_, d1, d2] = delta.0.map(Fq2::as_montgomery);
            let l3_c1 =
                Fq2([d1.c0, d1.c1].map(|coeff| Fq::mul_by_constant_montgomery(ctx, &c.x, &coeff)));
            let l3_c4 =
                Fq2([d2.c0, d2.c1].map(|coeff| Fq::mul_by_constant_montgomery(ctx, &c.y, &coeff)));

            Fq12::mul_three_lines_014_montgomery(
                ctx, l1_c0, &l1_c1, &l1_c4, &l2_c1, &l2_c4, &l3_c1, &l3_c4,
            )
        };

    let mut f: Option<Fq12> = None;
    for bit in BitIteratorBE::without_leading_zeros(Config::X).skip(1) {
        let squared = f.map(|prev| Fq12::square_montgomery(circuit, &prev));
        let double = r.double_in_place(circuit);
        let t_double = three_lines(circuit, &double);
        let acc = match squared {
            None => t_double,
            Some(sq) => Fq12::mul_montgomery(circuit, &sq, &t_double),
        };
        f = Some(if bit {
            let add = r.add_in_place(circuit, b);
            let t_add = three_lines(circuit, &add);
            Fq12::mul_montgomery(circuit, &acc, &t_add)
        } else {
            acc
        });
    }
    assert!(rows.next().is_none(), "unused prepared line");
    let f = f.expect("Config::X has at least two bits");

    // BLS12-381 has negative x. Conjugate the entire product exactly once.
    let output = if Config::X_IS_NEGATIVE {
        Fq12::conjugate(circuit, &f)
    } else {
        f
    };
    (output, r)
}

pub fn multi_miller_loop_with_subgroup_check_montgomery<C: CircuitContext>(
    circuit: &mut C,
    a: &G1Projective,
    b: &G2Projective,
    prepared: &G1Projective,
    neg_gamma: &[EllCoeff; 68],
    c: &G1Projective,
    neg_delta: &[EllCoeff; 68],
) -> (Fq12, WireId) {
    let (output, r) = multi_miller_loop_core(circuit, a, b, prepared, neg_gamma, c, neg_delta);

    // Fused G2 subgroup check: r holds [|x|]B in homogeneous coordinates (X/Z, Y/Z).
    // Both double_in_place and add_in_place preserve Z = 0 as an absorbing state, so
    // r.z != 0 implies no intermediate exception and exact [|x|]B = (r.x/r.z, r.y/r.z).
    let (rx, ry, rz) = r.coords();
    let (psi_x, psi_y) = subgroup_g2::psi(circuit, b);
    let expected_y = if Config::X_IS_NEGATIVE {
        Fq2::neg(circuit, &psi_y)
    } else {
        psi_y
    };
    let scaled_x = Fq2::mul_montgomery(circuit, &psi_x, rz);
    let scaled_y = Fq2::mul_montgomery(circuit, &expected_y, rz);
    let same_x = Fq2::equal(circuit, rx, &scaled_x);
    let same_y = Fq2::equal(circuit, ry, &scaled_y);
    let z_is_zero = Fq2::equal(circuit, rz, &Fq2::montgomery_constant(NativeFq2::ZERO));
    let b_affine = Fq2::equal(circuit, &b.z, &Fq2::montgomery_constant(NativeFq2::ONE));

    let [same_xy, non_inf_affine, b_in_subgroup] = std::array::from_fn(|_| circuit.issue_wire());
    circuit.add_gate(Gate::and(same_x, same_y, same_xy));
    circuit.add_gate(Gate::nimp(b_affine, z_is_zero, non_inf_affine));
    circuit.add_gate(Gate::and(same_xy, non_inf_affine, b_in_subgroup));

    (output, b_in_subgroup)
}

/// Raw Miller product for (A, B), (prepared input, −γ) and (C, −δ).
///
/// Supply finite subgroup points in affine form (Z = 1) on Montgomery wires
/// and the two trusted c0-normalized tables from [`ell_coeffs`]. The caller
/// checks validity and handles any identity before this loop. The output Fq12
/// differs from arkworks' raw Miller output by a nonzero Fq2 scalar eliminated
/// by [`final_exponentiation_montgomery`], and is still Montgomery.
pub fn multi_miller_loop_montgomery<C: CircuitContext>(
    circuit: &mut C,
    a: &G1Projective,
    b: &G2Projective,
    prepared: &G1Projective,
    neg_gamma: &[EllCoeff; 68],
    c: &G1Projective,
    neg_delta: &[EllCoeff; 68],
) -> Fq12 {
    multi_miller_loop_core(circuit, a, b, prepared, neg_gamma, c, neg_delta).0
}

#[cfg(test)]
mod tests {
    use ark_bls12_381::{Bls12_381, Fq6 as NativeFq6, Fq12 as NativeFq12, G1Affine};
    use ark_ec::{
        AffineRepr,
        pairing::{MillerLoopOutput, Pairing},
    };
    use ark_ff::UniformRand;
    use ark_groth16::{VerifyingKey, prepare_verifying_key};
    use ark_serialize::CanonicalDeserialize;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;
    use crate::circuit::{CircuitBuilder, FromWires};

    #[test]
    fn constant_tables_preserve_all_arkworks_lines_and_reject_infinity() {
        assert!(ell_coeffs(G2Affine::zero()).is_none());
        let mut rng = ChaCha20Rng::seed_from_u64(381);
        for q in [-G2Affine::generator(), -G2Affine::rand(&mut rng)] {
            let lines = ell_coeffs(q).unwrap();
            let prepared = G2Prepared::<Config>::from(q);
            assert_eq!(prepared.ell_coeffs.len(), 68);
            for (line, (c0, c1, c2)) in lines.iter().zip(prepared.ell_coeffs) {
                assert_ne!(c0, NativeFq2::ZERO);
                assert_eq!(line.0[0], NativeFq2::ONE);
                assert_eq!(line.0[1] * c0, c1);
                assert_eq!(line.0[2] * c0, c2);
            }
        }
    }

    #[test]
    fn line_key_encodes_six_fixed_width_coefficients_in_order() {
        let line = EllCoeff(std::array::from_fn(|i| {
            let a = 256 + 2 * i as u16;
            NativeFq2::new(a.into(), (a + 1).into())
        }));
        let mut expected = [0; 6 * 48];
        for (i, bytes) in expected.chunks_exact_mut(48).enumerate() {
            bytes[..2].copy_from_slice(&(256 + i as u16).to_le_bytes());
        }
        assert_eq!(line.to_key_bytes(), expected);
    }

    fn dense_line(line: EllCoeff, p: G1Affine) -> NativeFq12 {
        let [c0, mut c1, mut c2] = line.0;
        c1.mul_assign_by_fp(&p.x);
        c2.mul_assign_by_fp(&p.y);
        let zero = NativeFq2::ZERO;
        NativeFq12::new(NativeFq6::new(c0, c1, zero), NativeFq6::new(zero, c2, zero))
    }

    #[test]
    fn variable_and_alternating_constant_lines_match_dense_products() {
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        let f = NativeFq12::rand(&mut rng);
        let p = G1Affine::rand(&mut rng);
        // The first two entries are a doubling and an addition.
        let lines = ell_coeffs(-G2Affine::generator()).unwrap();
        let [c0, c1, c2] = lines[0].0;
        let coeff = NativeFq6::new(c0, c1, c2);

        let mut input = [false; Fq12::N_BITS + G1Projective::N_BITS + Fq6::N_BITS];
        let (a, rest) = input.split_at_mut(Fq12::N_BITS);
        let (b, c) = rest.split_at_mut(G1Projective::N_BITS);
        a.copy_from_slice(&Fq12::to_bits(Fq12::as_montgomery(f)));
        b.copy_from_slice(&G1Projective::to_montgomery_bits(&p.into_group()));
        c.copy_from_slice(&Fq6::to_bits(Fq6::as_montgomery(coeff)));

        let result =
            CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 65536, |ctx, wires| {
                let (a, rest) = wires.split_at(Fq12::N_BITS);
                let (b, c) = rest.split_at(G1Projective::N_BITS);
                let f = Fq12::from_wires(a).unwrap();
                let p = G1Projective::from_wires(b).unwrap();
                let coeff = Fq6::from_wires(c).unwrap();
                let mut output = ell_montgomery(ctx, &f, &coeff, &p).to_wires_vec();
                for index in [0, 1, 0] {
                    let product = ell_by_constant_montgomery(ctx, &f, &lines[index], &p);
                    output.extend(product.to_wires_vec());
                }
                output
            });
        assert_eq!(result.output_value.len(), 4 * Fq12::N_BITS);
        for (raw, i) in result
            .output_value
            .chunks_exact(Fq12::N_BITS)
            .zip([0, 0, 1, 0])
        {
            let expected = f * dense_line(lines[i], p);
            assert_eq!(Fq12::from_bits(raw), Some(Fq12::as_montgomery(expected)));
        }
    }

    fn fixture_key() -> VerifyingKey<Bls12_381> {
        let key = include_bytes!("../../../../g16fixtures/fixtures/measurement.vk");
        VerifyingKey::deserialize_compressed(key.as_slice()).unwrap()
    }

    #[test]
    #[ignore = "run the three-pair Miller loop and final exponentiation with --release"]
    fn signed_multi_miller_loop_matches_arkworks() {
        let vk = fixture_key();
        let pvk = prepare_verifying_key(&vk);
        let gamma = ell_coeffs(-vk.gamma_g2).unwrap();
        let delta = ell_coeffs(-vk.delta_g2).unwrap();
        for (table, expected) in [(&gamma, pvk.gamma_g2_neg_pc), (&delta, pvk.delta_g2_neg_pc)] {
            assert_eq!(expected.ell_coeffs.len(), 68);
            for (line, (c0, c1, c2)) in table.iter().zip(expected.ell_coeffs) {
                assert_ne!(c0, NativeFq2::ZERO);
                assert_eq!(line.0[0], NativeFq2::ONE);
                assert_eq!(line.0[1] * c0, c1);
                assert_eq!(line.0[2] * c0, c2);
            }
        }

        let mut rng = ChaCha20Rng::seed_from_u64(381);
        let [a, prepared, c] = std::array::from_fn(|_| G1Affine::rand(&mut rng));
        let b = G2Affine::rand(&mut rng);
        assert!([a, prepared, c].iter().all(|p| !p.is_zero()) && !b.is_zero());
        let expected =
            Bls12_381::multi_miller_loop([a, prepared, c], [b, -vk.gamma_g2, -vk.delta_g2]).0;
        // The comparison must detect an omitted or doubled final conjugation.
        assert_ne!(expected.c1, NativeFq6::ZERO);

        let mut input = [false; 3 * G1Projective::N_BITS + G2Projective::N_BITS];
        let (g1, g2) = input.split_at_mut(3 * G1Projective::N_BITS);
        for (raw, p) in g1
            .chunks_exact_mut(G1Projective::N_BITS)
            .zip([a, prepared, c])
        {
            raw.copy_from_slice(&G1Projective::to_montgomery_bits(&p.into_group()));
        }
        g2.copy_from_slice(&G2Projective::to_montgomery_bits(&b.into_group()));
        let result =
            CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 131072, |ctx, wires| {
                let (g1, g2) = wires.split_at(3 * G1Projective::N_BITS);
                let mut points = g1.chunks_exact(G1Projective::N_BITS);
                let [a, prepared, c] = std::array::from_fn(|_| {
                    G1Projective::from_wires(points.next().unwrap()).unwrap()
                });
                let b = G2Projective::from_wires(g2).unwrap();
                let (raw, b_in_subgroup) = multi_miller_loop_with_subgroup_check_montgomery(
                    ctx, &a, &b, &prepared, &gamma, &c, &delta,
                );
                let (pairing, valid) = final_exponentiation_montgomery(ctx, &raw);
                let mut output = raw.to_wires_vec();
                output.extend(pairing.to_wires_vec());
                output.push(b_in_subgroup);
                output.push(valid);
                output
            });
        let (valid, rest) = result.output_value.split_last().unwrap();
        let (b_in_subgroup, values) = rest.split_last().unwrap();
        assert!(*valid);
        assert!(*b_in_subgroup);
        let (raw, pairing) = values.split_at(Fq12::N_BITS);
        // Host c0 normalization scales raw Miller output by a nonzero Fq2 element.
        let raw_native = Fq12::from_montgomery(Fq12::from_bits(raw).unwrap());
        let ratio = raw_native * expected.inverse().unwrap();
        assert_ne!(ratio.c0.c0, NativeFq2::ZERO);
        assert_eq!(ratio.c0.c1, NativeFq2::ZERO);
        assert_eq!(ratio.c0.c2, NativeFq2::ZERO);
        assert_eq!(ratio.c1, NativeFq6::ZERO);
        let product = Bls12_381::multi_pairing([a, prepared, c], [b, -vk.gamma_g2, -vk.delta_g2]);
        assert_eq!(
            Fq12::from_bits(pairing),
            Some(Fq12::as_montgomery(product.0))
        );
    }

    #[test]
    #[ignore = "run the fused G2 subgroup check with --release"]
    fn fused_g2_subgroup_check_rejects_nonmember() {
        let vk = fixture_key();
        let gamma = ell_coeffs(-vk.gamma_g2).unwrap();
        let delta = ell_coeffs(-vk.delta_g2).unwrap();
        let g1 = G1Affine::generator();
        // On-curve G2 twist point outside the prime-order subgroup: (2 + u)² = (−1)³ + 4(1 + u).
        let nonmember =
            G2Affine::new_unchecked(-NativeFq2::ONE, NativeFq2::new(2u8.into(), 1u8.into()));
        assert!(nonmember.is_on_curve());
        assert!(!nonmember.is_in_correct_subgroup_assuming_on_curve());

        let mut input = [false; 3 * G1Projective::N_BITS + G2Projective::N_BITS];
        let (g1_bits, g2_bits) = input.split_at_mut(3 * G1Projective::N_BITS);
        for raw in g1_bits.chunks_exact_mut(G1Projective::N_BITS) {
            raw.copy_from_slice(&G1Projective::to_montgomery_bits(&g1.into_group()));
        }
        g2_bits.copy_from_slice(&G2Projective::to_montgomery_bits(&nonmember.into_group()));

        let result =
            CircuitBuilder::streaming_execute::<_, _, bool>(input, 131072, |ctx, wires| {
                let (g1_w, g2_w) = wires.split_at(3 * G1Projective::N_BITS);
                let mut points = g1_w.chunks_exact(G1Projective::N_BITS);
                let [a, prepared, c] = std::array::from_fn(|_| {
                    G1Projective::from_wires(points.next().unwrap()).unwrap()
                });
                let b = G2Projective::from_wires(g2_w).unwrap();
                multi_miller_loop_with_subgroup_check_montgomery(
                    ctx, &a, &b, &prepared, &gamma, &c, &delta,
                )
                .1
            });
        assert!(!result.output_value);
    }

    #[test]
    #[ignore = "run final exponentiation with --release"]
    fn final_exponentiation_matches_arkworks() {
        let vk = fixture_key();
        let alpha_beta = Bls12_381::multi_miller_loop([vk.alpha_g1], [vk.beta_g2]);
        let target = prepare_verifying_key(&vk).alpha_g1_beta_g2;
        let sample = NativeFq12::rand(&mut ChaCha20Rng::seed_from_u64(12));
        for f in [NativeFq12::ZERO, sample, alpha_beta.0] {
            let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
                Fq12::to_bits(Fq12::as_montgomery(f)),
                65536,
                |ctx, wires| {
                    let f = Fq12::from_wires(wires).unwrap();
                    let (out, valid) = final_exponentiation_montgomery(ctx, &f);
                    let mut output = out.to_wires_vec();
                    output.push(valid);
                    output
                },
            );
            let (valid, raw) = result.output_value.split_last().unwrap();
            assert_eq!(*valid, f != NativeFq12::ZERO);
            let expected = Bls12_381::final_exponentiation(MillerLoopOutput(f));
            assert_eq!(*valid, expected.is_some());
            if let Some(value) = expected {
                assert_eq!(Fq12::from_bits(raw), Some(Fq12::as_montgomery(value.0)));
                if f == alpha_beta.0 {
                    assert_eq!(value.0, target);
                }
            }
        }
    }
}
