use ark_bls12_381::{Config, g1};
use ark_ec::bls12::Bls12Config;
use ark_ff::BitIteratorBE;

use super::{Fq, G1Projective};
use crate::{CircuitContext, Gate, WireId, circuit::FALSE_WIRE, component};

// Multiply an affine point (Z = 1) by |x| using mixed additions.
fn mul_by_abs_x_affine(
    circuit: &mut impl CircuitContext,
    p: &G1Projective,
    mut exception: WireId,
) -> (G1Projective, WireId) {
    let mut acc = G1Projective {
        x: p.x.clone(),
        y: p.y.clone(),
        z: Fq::montgomery_constant(1u8.into()),
    };
    for bit in BitIteratorBE::without_leading_zeros(Config::X).skip(1) {
        acc = G1Projective::double_montgomery(circuit, &acc);
        if bit {
            let (sum, bad) = G1Projective::add_mixed_montgomery_flagged(circuit, &acc, &p.x, &p.y);
            let next = circuit.issue_wire();
            circuit.add_gate(Gate::or(exception, bad, next));
            exception = next;
            acc = sum;
        }
    }
    (acc, exception)
}

// Start at the leading one of |x|. Carry any exceptional addition across
// both multiplications, even if a later addition produces a finite point.
fn mul_by_abs_x(
    circuit: &mut impl CircuitContext,
    p: &G1Projective,
    mut exception: WireId,
) -> (G1Projective, WireId) {
    let mut acc = p.clone();
    for bit in BitIteratorBE::without_leading_zeros(Config::X).skip(1) {
        acc = G1Projective::double_montgomery(circuit, &acc);
        if bit {
            let (sum, bad) = G1Projective::add_montgomery_flagged(circuit, &acc, p);
            let next = circuit.issue_wire();
            circuit.add_gate(Gate::or(exception, bad, next));
            exception = next;
            acc = sum;
        }
    }
    (acc, exception)
}

// Compare finite Jacobian and affine coordinates without normalizing.
fn matches_affine(circuit: &mut impl CircuitContext, p: &G1Projective, x: &Fq, y: &Fq) -> WireId {
    let z2 = Fq::square_montgomery(circuit, &p.z);
    let z3 = Fq::mul_montgomery(circuit, &z2, &p.z);
    let scaled_x = Fq::mul_montgomery(circuit, x, &z2);
    let scaled_y = Fq::mul_montgomery(circuit, y, &z3);
    let same_x = Fq::equal(circuit, &p.x, &scaled_x);
    let same_y = Fq::equal(circuit, &p.y, &scaled_y);
    let infinity = Fq::equal(circuit, &p.z, &Fq::montgomery_constant(0u8.into()));
    let [same, finite_match] = std::array::from_fn(|_| circuit.issue_wire());
    circuit.add_gate(Gate::and(same_x, same_y, same));
    circuit.add_gate(Gate::nimp(same, infinity, finite_match));
    finite_match
}

impl G1Projective {
    /// Check subgroup membership for a finite proof point. Supply canonical
    /// Montgomery coordinates on the curve, normalized to Z = 1.
    ///
    /// Follows `ark_bls12_381::g1::Config::is_in_correct_subgroup_assuming_on_curve`
    /// and [ePrint 2021/1130, §6](https://eprint.iacr.org/2021/1130).
    #[component]
    pub fn is_in_correct_subgroup_assuming_on_curve(
        circuit: &mut impl CircuitContext,
        p: &Self,
    ) -> WireId {
        let (u, first_exception) = mul_by_abs_x_affine(circuit, p, FALSE_WIRE);
        let (t, exception) = mul_by_abs_x(circuit, &u, first_exception);
        let fixed = matches_affine(circuit, &u, &p.x, &p.y);

        // φ(P) = (βx, y) must equal −T, where T = [x²]P.
        let beta = Fq::as_montgomery(g1::BETA);
        let phi_x = Fq::mul_by_constant_montgomery(circuit, &p.x, &beta);
        let neg_y = Fq::neg(circuit, &p.y);
        let relation = matches_affine(circuit, &t, &phi_x, &neg_y);

        let affine = Fq::equal(circuit, &p.z, &Fq::montgomery_constant(1u8.into()));
        let [ordinary, matches, valid] = std::array::from_fn(|_| circuit.issue_wire());
        circuit.add_gate(Gate::nor(fixed, exception, ordinary));
        circuit.add_gate(Gate::and(relation, affine, matches));
        circuit.add_gate(Gate::and(ordinary, matches, valid));
        valid
    }
}

#[cfg(test)]
mod tests {
    use ark_bls12_381::{Fq as NativeFq, G1Affine, G1Projective as NativeG1};
    use ark_ec::{AffineRepr, CurveGroup};
    use ark_ff::{AdditiveGroup, Field, UniformRand};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;
    use crate::circuit::{CircuitBuilder, FromWires};

    #[test]
    fn comparison_checks_both_coordinates_and_finiteness() {
        let p = G1Affine::generator();
        let z = NativeFq::from(7u8);
        let z2 = z.square();
        let scaled = NativeG1::new_unchecked(p.x * z2, p.y * z2 * z, z);
        let zero = NativeFq::ZERO;
        let all_zero = NativeG1::new_unchecked(zero, zero, zero);
        for (q, expected) in [(scaled, true), (-scaled, false), (all_zero, false)] {
            let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
                G1Projective::to_montgomery_bits(&q),
                32768,
                |ctx, wires| {
                    let q = G1Projective::from_wires(wires).unwrap();
                    let x = Fq::montgomery_constant(p.x);
                    let y = Fq::montgomery_constant(p.y);
                    let other = Fq::montgomery_constant(g1::BETA * p.x);
                    vec![
                        matches_affine(ctx, &q, &x, &y),
                        matches_affine(ctx, &q, &other, &y),
                    ]
                },
            );
            assert_eq!(result.output_value, [expected, false]);
        }
    }

    fn order_three() -> G1Affine {
        let p = G1Affine::new_unchecked(NativeFq::ZERO, 2u8.into());
        assert!(p.is_on_curve());
        assert_eq!(p.into_group().double(), -p.into_group());
        p
    }

    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "run the full subgroup check with --release"
    )]
    fn membership_matches_arkworks_for_finite_points_and_rejects_infinity() {
        let mut rng = ChaCha20Rng::seed_from_u64(381);
        let generator = G1Affine::generator();
        let torsion = order_three();
        let nonmember = (generator + torsion).into_affine();
        for (p, expected) in [
            (generator, true),
            (G1Affine::rand(&mut rng), true),
            (G1Affine::rand(&mut rng), true),
            (nonmember, false),
            (torsion, false),
            (-torsion, false),
            (G1Affine::zero(), false),
        ] {
            assert!(p.is_on_curve());
            assert_eq!(
                !p.infinity && p.is_in_correct_subgroup_assuming_on_curve(),
                expected
            );
            let result = CircuitBuilder::streaming_execute::<_, _, bool>(
                G1Projective::to_montgomery_bits(&p.into_group()),
                65536,
                |ctx, wires| {
                    let point = G1Projective::from_wires(wires).unwrap();
                    G1Projective::is_in_correct_subgroup_assuming_on_curve(ctx, &point)
                },
            );
            assert_eq!(result.output_value, expected);
        }
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "run both multiplications with --release")]
    fn exceptions_in_either_multiplication_are_retained() {
        // Supply each base independently so the second pass can encounter an
        // exception even when the first pass completed normally.
        let g = G1Affine::generator();
        let t = order_three();
        for (p, q, first_bad) in [(t, g, true), (g, -t, false)] {
            let mut input = [false; 2 * G1Projective::N_BITS];
            let (a, b) = input.split_at_mut(G1Projective::N_BITS);
            a.copy_from_slice(&G1Projective::to_montgomery_bits(&p.into_group()));
            b.copy_from_slice(&G1Projective::to_montgomery_bits(&q.into_group()));
            let result =
                CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 65536, |ctx, wires| {
                    let (a, b) = wires.split_at(G1Projective::N_BITS);
                    let p = G1Projective::from_wires(a).unwrap();
                    let q = G1Projective::from_wires(b).unwrap();
                    let (_, first) = mul_by_abs_x(ctx, &p, FALSE_WIRE);
                    let (_, either) = mul_by_abs_x(ctx, &q, first);
                    vec![first, either]
                });
            assert_eq!(result.output_value, [first_bad, true]);
        }
    }
}
