use ark_bls12_381::{Config, Fq2 as NativeFq2, Fq6Config, Fq12Config};
use ark_ec::bls12::Bls12Config;
use ark_ff::{AdditiveGroup, BitIteratorBE, Field, Fp6Config, Fp12Config};

use super::{Fq2, G2Projective};
use crate::{CircuitContext, Gate, WireId, circuit::FALSE_WIRE, component};

// Affine ψ on the M-twist, as in ark_bls12_381::g2::p_power_endomorphism.
// For ξ = 1 + u the two factors are ξ^((1−p)/3) and ξ^((1−p)/2).
pub(super) fn psi(circuit: &mut impl CircuitContext, q: &G2Projective) -> (Fq2, Fq2) {
    let psi_x = Fq6Config::FROBENIUS_COEFF_FP6_C1[1].inverse().unwrap();
    let psi_y = Fq12Config::FROBENIUS_COEFF_FP12_C1[3];
    let x = Fq2::conjugate(circuit, &q.x);
    let y = Fq2::conjugate(circuit, &q.y);
    (
        Fq2::mul_by_constant_montgomery(circuit, &x, &Fq2::as_montgomery(psi_x)),
        Fq2::mul_by_constant_montgomery(circuit, &y, &Fq2::as_montgomery(psi_y)),
    )
}

// Standalone signed multiplication. Discard the point if any addition failed.
fn mul_by_x(circuit: &mut impl CircuitContext, q: &G2Projective) -> (G2Projective, WireId) {
    let mut acc = q.clone();
    let mut exception = FALSE_WIRE;
    for bit in BitIteratorBE::without_leading_zeros(Config::X).skip(1) {
        acc = G2Projective::double_montgomery(circuit, &acc);
        if bit {
            let (sum, bad) = G2Projective::add_montgomery_flagged(circuit, &acc, q);
            let next = circuit.issue_wire();
            circuit.add_gate(Gate::or(exception, bad, next));
            exception = next;
            acc = sum;
        }
    }
    if Config::X_IS_NEGATIVE {
        acc = G2Projective::neg(circuit, &acc);
    }
    (acc, exception)
}

fn matches_affine(
    circuit: &mut impl CircuitContext,
    r: &G2Projective,
    exception: WireId,
    x: &Fq2,
    y: &Fq2,
) -> WireId {
    let z2 = Fq2::square_montgomery(circuit, &r.z);
    let z3 = Fq2::mul_montgomery(circuit, &z2, &r.z);
    let scaled_x = Fq2::mul_montgomery(circuit, x, &z2);
    let scaled_y = Fq2::mul_montgomery(circuit, y, &z3);
    let same_x = Fq2::equal(circuit, &r.x, &scaled_x);
    let same_y = Fq2::equal(circuit, &r.y, &scaled_y);
    let infinity = Fq2::equal(circuit, &r.z, &Fq2::montgomery_constant(NativeFq2::ZERO));
    let [same, usable, valid] = std::array::from_fn(|_| circuit.issue_wire());
    circuit.add_gate(Gate::and(same_x, same_y, same));
    circuit.add_gate(Gate::nor(infinity, exception, usable));
    circuit.add_gate(Gate::and(same, usable, valid));
    valid
}

impl G2Projective {
    /// Check ψ(Q) = `[x]Q` for a finite proof point. Supply canonical
    /// Montgomery coordinates on the twist, normalized to Z = 1.
    ///
    /// Follows `ark_bls12_381::g2::Config::is_in_correct_subgroup_assuming_on_curve`
    /// and [ePrint 2021/1130, §4](https://eprint.iacr.org/2021/1130).
    #[component]
    pub fn is_in_correct_subgroup_assuming_on_curve(
        circuit: &mut impl CircuitContext,
        q: &Self,
    ) -> WireId {
        let (r, exception) = mul_by_x(circuit, q);
        let (x, y) = psi(circuit, q);
        let relation = matches_affine(circuit, &r, exception, &x, &y);
        let affine = Fq2::equal(circuit, &q.z, &Fq2::montgomery_constant(NativeFq2::ONE));
        let valid = circuit.issue_wire();
        circuit.add_gate(Gate::and(affine, relation, valid));
        valid
    }
}

#[cfg(test)]
mod tests {
    use ark_bls12_381::{Fq as NativeFq, G2Affine, G2Projective as NativeG2};
    use ark_ec::{AffineRepr, CurveGroup};
    use ark_ff::{PrimeField, UniformRand};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;
    use crate::{
        circuit::{CircuitBuilder, FromWires, TRUE_WIRE, WiresObject},
        gadgets::bigint::BigUint,
    };

    fn nonmember() -> G2Affine {
        // (2 + u)² = (−1)³ + 4(1 + u).
        G2Affine::new_unchecked(-NativeFq2::ONE, NativeFq2::new(2u8.into(), 1u8.into()))
    }

    fn decode(bits: &[bool]) -> NativeFq2 {
        Fq2::from_montgomery(Fq2::from_bits(bits).unwrap())
    }

    #[test]
    fn psi_matches_independent_field_powers() {
        // Compute the untwist factors directly, without the Frobenius tables.
        let xi = NativeFq2::new(1u8.into(), 1u8.into());
        let p_minus_one = BigUint::from(NativeFq::MODULUS) - 1u8;
        let scale = |d: u8| xi.pow((&p_minus_one / d).to_u64_digits());
        for q in [G2Affine::generator(), nonmember()] {
            let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
                G2Projective::to_montgomery_bits(&q.into_group()),
                32768,
                |ctx, wires| {
                    let point = G2Projective::from_wires(wires).unwrap();
                    let (x, y) = psi(ctx, &point);
                    let mut output = x.to_wires_vec();
                    output.extend(y.to_wires_vec());
                    output
                },
            );
            let (x, y) = result.output_value.split_at(Fq2::N_BITS);
            assert_eq!(decode(x), q.x.pow(NativeFq::MODULUS) / scale(3));
            assert_eq!(decode(y), q.y.pow(NativeFq::MODULUS) / scale(2));
        }
    }

    #[test]
    fn comparison_requires_a_finite_result_without_exceptions() {
        let q = G2Affine::generator();
        let zero = NativeFq2::ZERO;
        let all_zero = NativeG2::new_unchecked(zero, zero, zero);
        let point = q.into_group();
        let wrong_x = NativeG2::new_unchecked(-q.x, q.y, NativeFq2::ONE);
        for (r, exception, expected) in [
            (point, FALSE_WIRE, true),
            (point, TRUE_WIRE, false),
            (wrong_x, FALSE_WIRE, false),
            (-point, FALSE_WIRE, false),
            (all_zero, FALSE_WIRE, false),
        ] {
            let result = CircuitBuilder::streaming_execute::<_, _, bool>(
                G2Projective::to_montgomery_bits(&r),
                32768,
                |ctx, wires| {
                    let r = G2Projective::from_wires(wires).unwrap();
                    let x = Fq2::montgomery_constant(q.x);
                    let y = Fq2::montgomery_constant(q.y);
                    matches_affine(ctx, &r, exception, &x, &y)
                },
            );
            assert_eq!(result.output_value, expected);
        }
    }

    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "run the full multiplication with --release"
    )]
    fn signed_multiplication_matches_arkworks_and_flags_exceptions() {
        // Exercise the multiplier alone at x = 0, where doubling leaves X = 0
        // and the first addition is exceptional. This fixture is off the twist.
        let exceptional = G2Affine::new_unchecked(NativeFq2::ZERO, NativeFq2::ONE);
        assert!(!exceptional.is_on_curve());
        for q in [G2Affine::generator(), nonmember(), exceptional] {
            let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
                G2Projective::to_montgomery_bits(&q.into_group()),
                65536,
                |ctx, wires| {
                    let point = G2Projective::from_wires(wires).unwrap();
                    let (r, bad) = mul_by_x(ctx, &point);
                    let mut output = r.to_wires_vec();
                    output.push(bad);
                    output
                },
            );
            let (bad, bits) = result.output_value.split_last().unwrap();
            assert_eq!(*bad, q == exceptional);
            if !bad {
                let [x, y, z] = std::array::from_fn(|i| decode(&bits[762 * i..762 * (i + 1)]));
                let actual = NativeG2::new_unchecked(x, y, z);
                assert_eq!(
                    actual.into_affine(),
                    (-q.mul_bigint(Config::X)).into_affine()
                );
            }
        }
    }

    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "run the full subgroup check with --release"
    )]
    fn membership_matches_arkworks_for_finite_points_and_rejects_infinity() {
        let mut rng = ChaCha20Rng::seed_from_u64(381);
        for (q, expected) in [
            (G2Affine::generator(), true),
            (G2Affine::rand(&mut rng), true),
            (nonmember(), false),
            (-nonmember(), false),
            (G2Affine::zero(), false),
        ] {
            assert!(q.is_on_curve());
            assert_eq!(
                !q.infinity && q.is_in_correct_subgroup_assuming_on_curve(),
                expected
            );
            let result = CircuitBuilder::streaming_execute::<_, _, bool>(
                G2Projective::to_montgomery_bits(&q.into_group()),
                65536,
                |ctx, wires| {
                    let point = G2Projective::from_wires(wires).unwrap();
                    G2Projective::is_in_correct_subgroup_assuming_on_curve(ctx, &point)
                },
            );
            assert_eq!(result.output_value, expected);
        }
    }
}
