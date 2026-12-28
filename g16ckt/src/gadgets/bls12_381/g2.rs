use ark_ff::{AdditiveGroup, Field};

use super::Fq2;
use crate::{
    CircuitContext, Gate, WireId,
    ark::bls12_381::{Fq2 as NativeFq2, G2Projective as NativeG2},
    circuit::{FromWires, WiresArity, WiresObject},
    component,
};

/// BLS12-381 G2 Jacobian coordinates in X, Y, Z order. Each Fq2 holds
/// c0 then c1 as canonical Montgomery residues. Construction checks width only.
#[derive(Clone, Debug)]
pub struct G2Projective {
    pub x: Fq2,
    pub y: Fq2,
    pub z: Fq2,
}

impl WiresArity for G2Projective {
    const ARITY: usize = Self::N_BITS;
}

impl WiresObject for G2Projective {
    fn to_wires_vec(&self) -> Vec<WireId> {
        [&self.x, &self.y, &self.z]
            .into_iter()
            .flat_map(Fq2::to_wires_vec)
            .collect()
    }

    fn clone_from(&self, wire_gen: &mut impl FnMut() -> WireId) -> Self {
        Self {
            x: WiresObject::clone_from(&self.x, wire_gen),
            y: WiresObject::clone_from(&self.y, wire_gen),
            z: WiresObject::clone_from(&self.z, wire_gen),
        }
    }
}

impl FromWires for G2Projective {
    fn from_wires(wires: &[WireId]) -> Option<Self> {
        let (x, yz) = wires.split_at_checked(Fq2::N_BITS)?;
        let (y, z) = yz.split_at_checked(Fq2::N_BITS)?;
        Some(Self {
            x: Fq2::from_wires(x)?,
            y: Fq2::from_wires(y)?,
            z: Fq2::from_wires(z)?,
        })
    }
}

impl G2Projective {
    pub const N_BITS: usize = 3 * Fq2::N_BITS;

    /// Encode each native coordinate on the host without normalizing the point.
    pub fn to_montgomery_bits(p: &NativeG2) -> [bool; Self::N_BITS] {
        let mut bits = [false; Self::N_BITS];
        for (chunk, coordinate) in bits.chunks_mut(Fq2::N_BITS).zip([p.x, p.y, p.z]) {
            chunk.copy_from_slice(&Fq2::to_bits(Fq2::as_montgomery(coordinate)));
        }
        bits
    }

    pub fn select(
        circuit: &mut impl CircuitContext,
        yes: &Self,
        no: &Self,
        condition: WireId,
    ) -> Self {
        Self {
            x: Fq2::select(circuit, &yes.x, &no.x, condition),
            y: Fq2::select(circuit, &yes.y, &no.y, condition),
            z: Fq2::select(circuit, &yes.z, &no.z, condition),
        }
    }

    pub fn neg(circuit: &mut impl CircuitContext, p: &Self) -> Self {
        Self {
            x: p.x.clone(),
            y: Fq2::neg(circuit, &p.y),
            z: p.z.clone(),
        }
    }

    /// Check only the twist equation Y² = X³ + 4(1 + u)Z⁶.
    /// Finiteness and subgroup membership are separate.
    pub fn satisfies_curve_equation(circuit: &mut impl CircuitContext, p: &Self) -> WireId {
        let x2 = Fq2::square_montgomery(circuit, &p.x);
        let x3 = Fq2::mul_montgomery(circuit, &p.x, &x2);
        let y2 = Fq2::square_montgomery(circuit, &p.y);
        let z2 = Fq2::square_montgomery(circuit, &p.z);
        let z4 = Fq2::square_montgomery(circuit, &z2);
        let z6 = Fq2::mul_montgomery(circuit, &z2, &z4);
        let xi_z6 = Fq2::mul_by_nonresidue(circuit, &z6);
        let two_xi_z6 = Fq2::double(circuit, &xi_z6);
        let bz6 = Fq2::double(circuit, &two_xi_z6);
        let rhs = Fq2::add(circuit, &x3, &bz6);
        Fq2::equal(circuit, &y2, &rhs)
    }

    /// Jacobian doubling for a = 0, as in ark_ec 0.5 Projective::double_in_place.
    /// The output Z = 2YZ remains zero for the identity.
    #[component]
    pub fn double_montgomery(circuit: &mut impl CircuitContext, p: &Self) -> Self {
        let x2 = Fq2::square_montgomery(circuit, &p.x);
        let y2 = Fq2::square_montgomery(circuit, &p.y);
        let y4 = Fq2::square_montgomery(circuit, &y2);
        let xy2 = Fq2::mul_montgomery(circuit, &p.x, &y2);
        let twice_xy2 = Fq2::double(circuit, &xy2);
        let d = Fq2::double(circuit, &twice_xy2);
        let e = Fq2::triple(circuit, &x2);

        let e2 = Fq2::square_montgomery(circuit, &e);
        let twice_d = Fq2::double(circuit, &d);
        let x = Fq2::sub(circuit, &e2, &twice_d);
        let difference = Fq2::sub(circuit, &d, &x);
        let product = Fq2::mul_montgomery(circuit, &e, &difference);
        let twice_y4 = Fq2::double(circuit, &y4);
        let four_y4 = Fq2::double(circuit, &twice_y4);
        let eight_y4 = Fq2::double(circuit, &four_y4);
        let y = Fq2::sub(circuit, &product, &eight_y4);
        let yz = Fq2::mul_montgomery(circuit, &p.y, &p.z);
        let z = Fq2::double(circuit, &yz);
        Self { x, y, z }
    }

    /// Jacobian addition as in ark_ec 0.5 Projective::add_assign.
    /// Either operand may be the identity. The exception flag is set for
    /// equal or opposite finite points. Discard the sum when the flag is set.
    pub fn add_montgomery_flagged(
        circuit: &mut impl CircuitContext,
        p: &Self,
        q: &Self,
    ) -> (Self, WireId) {
        let z1_squared = Fq2::square_montgomery(circuit, &p.z);
        let z2_squared = Fq2::square_montgomery(circuit, &q.z);
        let u1 = Fq2::mul_montgomery(circuit, &p.x, &z2_squared);
        let u2 = Fq2::mul_montgomery(circuit, &q.x, &z1_squared);
        let z1_cubed = Fq2::mul_montgomery(circuit, &z1_squared, &p.z);
        let z2_cubed = Fq2::mul_montgomery(circuit, &z2_squared, &q.z);
        let s1 = Fq2::mul_montgomery(circuit, &p.y, &z2_cubed);
        let s2 = Fq2::mul_montgomery(circuit, &q.y, &z1_cubed);

        let h = Fq2::sub(circuit, &u2, &u1);
        let twice_h = Fq2::double(circuit, &h);
        let i = Fq2::square_montgomery(circuit, &twice_h);
        let j = Fq2::mul_montgomery(circuit, &h, &i);
        let delta = Fq2::sub(circuit, &s2, &s1);
        let r = Fq2::double(circuit, &delta);
        let v = Fq2::mul_montgomery(circuit, &u1, &i);

        let r2 = Fq2::square_montgomery(circuit, &r);
        let difference = Fq2::sub(circuit, &r2, &j);
        let twice_v = Fq2::double(circuit, &v);
        let x = Fq2::sub(circuit, &difference, &twice_v);
        let vx = Fq2::sub(circuit, &v, &x);
        let product = Fq2::mul_montgomery(circuit, &r, &vx);
        let s1j = Fq2::mul_montgomery(circuit, &s1, &j);
        let twice_s1j = Fq2::double(circuit, &s1j);
        let y = Fq2::sub(circuit, &product, &twice_s1j);
        let z1z2 = Fq2::mul_montgomery(circuit, &p.z, &q.z);
        let z = Fq2::mul_montgomery(circuit, &twice_h, &z1z2);

        let zero = Fq2::montgomery_constant(NativeFq2::ZERO);
        let p_infinity = Fq2::equal(circuit, &p.z, &zero);
        let q_infinity = Fq2::equal(circuit, &q.z, &zero);
        let sum = Self::select(circuit, p, &Self { x, y, z }, q_infinity);
        let sum = Self::select(circuit, q, &sum, p_infinity);

        // H vanishes exactly when finite operands have the same affine X.
        let same_x = Fq2::equal(circuit, &h, &zero);
        let [finite, exception] = std::array::from_fn(|_| circuit.issue_wire());
        circuit.add_gate(Gate::nor(p_infinity, q_infinity, finite));
        circuit.add_gate(Gate::and(finite, same_x, exception));
        (sum, exception)
    }

    /// Normalize to (X/Z², Y/Z³, 1) and return the original Z ≠ 0 flag.
    /// For Z = 0, preserve the input and clear the flag. Callers requiring
    /// a finite point must check the flag separately from the curve equation.
    pub fn to_affine_montgomery(circuit: &mut impl CircuitContext, p: &Self) -> (Self, WireId) {
        let zero = Fq2::montgomery_constant(NativeFq2::ZERO);
        let one = Fq2::montgomery_constant(NativeFq2::ONE);
        let infinity = Fq2::equal(circuit, &p.z, &zero);
        let finite = circuit.issue_wire();
        circuit.add_gate(Gate::not(infinity, finite));
        let denominator = Fq2::select(circuit, &p.z, &one, finite);
        let inverse = Fq2::inverse_montgomery(circuit, &denominator);
        let inverse2 = Fq2::square_montgomery(circuit, &inverse);
        let inverse3 = Fq2::mul_montgomery(circuit, &inverse2, &inverse);
        let x = Fq2::mul_montgomery(circuit, &p.x, &inverse2);
        let y = Fq2::mul_montgomery(circuit, &p.y, &inverse3);
        let z = Fq2::select(circuit, &one, &zero, finite);
        (Self { x, y, z }, finite)
    }
}

#[cfg(test)]
mod tests {
    use ark_bls12_381::{Fq as NativeFq, g2};
    use ark_ec::{CurveGroup, PrimeGroup, short_weierstrass::SWCurveConfig};
    use ark_ff::{BigInteger, PrimeField};

    use super::*;
    use crate::{circuit::CircuitBuilder, gadgets::bigint::BigUint};

    fn fq2(c0: u8, c1: u8) -> NativeFq2 {
        NativeFq2::new(c0.into(), c1.into())
    }

    fn rescaled(z: NativeFq2) -> NativeG2 {
        let p = NativeG2::generator().double().into_affine();
        let z2 = z.square();
        NativeG2::new_unchecked(p.x * z2, p.y * z2 * z, z)
    }

    // Compare each raw Montgomery coefficient before decoding, including Z.
    fn assert_coordinates(bits: &[bool], p: NativeG2) {
        assert_eq!(bits.len(), 2286);
        let r = NativeFq::from(BigUint::from(1u8) << 381usize);
        for (raw, coordinate) in bits.chunks_exact(762).zip([p.x, p.y, p.z]) {
            assert_eq!(
                &raw[..381],
                &(coordinate.c0 * r).into_bigint().to_bits_le()[..381]
            );
            assert_eq!(
                &raw[381..],
                &(coordinate.c1 * r).into_bigint().to_bits_le()[..381]
            );
            assert_eq!(
                Fq2::from_montgomery(Fq2::from_bits(raw).unwrap()),
                coordinate
            );
        }
    }

    #[test]
    fn exact_width_and_coefficient_order() {
        assert_eq!(G2Projective::ARITY, 2286);
        let ids: Vec<_> = (2..2289).map(WireId).collect();
        assert!(G2Projective::from_wires(&ids[..2285]).is_none());
        assert!(G2Projective::from_wires(&ids).is_none());
        let p = G2Projective::from_wires(&ids[..2286]).unwrap();
        for (wires, coordinate) in ids.chunks_exact(762).zip([&p.x, &p.y, &p.z]) {
            assert_eq!(coordinate.0[0].to_wires_vec(), wires[..381]);
            assert_eq!(coordinate.0[1].to_wires_vec(), wires[381..]);
        }
        assert_eq!(p.to_wires_vec(), ids[..2286]);
        let mut next = ids[1..].iter().copied();
        let copy = WiresObject::clone_from(&p, &mut || next.next().unwrap());
        assert_eq!(copy.to_wires_vec(), ids[1..]);
    }

    #[test]
    fn twist_equation_is_independent_of_finiteness_and_membership() {
        assert_eq!(g2::Config::COEFF_B, fq2(4, 4));
        let (zero, one) = (NativeFq2::ZERO, NativeFq2::ONE);
        // (2 + u)² = 3 + 4u = (−1)³ + 4(1 + u).
        let nonmember = NativeG2::new_unchecked(-one, fq2(2, 1), one);
        let affine = nonmember.into_affine();
        assert!(affine.is_on_curve());
        assert!(!affine.is_in_correct_subgroup_assuming_on_curve());
        for (p, expected) in [
            (rescaled(fq2(5, 7)), true),
            (NativeG2::ZERO, true),
            (nonmember, true),
            // At x = 0, fail just c0 or just c1.
            (NativeG2::new_unchecked(zero, fq2(2, 1), one), false),
            (NativeG2::new_unchecked(zero, fq2(2, 0), one), false),
        ] {
            let result = CircuitBuilder::streaming_execute::<_, _, bool>(
                G2Projective::to_montgomery_bits(&p),
                32768,
                |ctx, wires| {
                    let a = G2Projective::from_wires(wires).unwrap();
                    G2Projective::satisfies_curve_equation(ctx, &a)
                },
            );
            assert_eq!(result.output_value, expected);
        }
    }

    #[test]
    fn streaming_negation_doubling_and_selection_match_arkworks() {
        for (p, choose_p) in [
            (NativeG2::generator(), true),
            (rescaled(fq2(5, 7)), false),
            (NativeG2::ZERO, false),
        ] {
            let mut input = [false; 2287];
            input[..2286].copy_from_slice(&G2Projective::to_montgomery_bits(&p));
            input[2286] = choose_p;
            let result =
                CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 32768, |ctx, wires| {
                    let a = G2Projective::from_wires(&wires[..2286]).unwrap();
                    let neg = G2Projective::neg(ctx, &a);
                    let double = G2Projective::double_montgomery(ctx, &a);
                    let selected = G2Projective::select(ctx, &a, &double, wires[2286]);
                    [a, neg, double, selected]
                        .iter()
                        .flat_map(G2Projective::to_wires_vec)
                        .collect()
                });
            let double = p.double();
            let expected = [p, -p, double, if choose_p { p } else { double }];
            assert_eq!(result.output_value.len(), 4 * 2286);
            for (bits, expected) in result.output_value.chunks_exact(2286).zip(expected) {
                assert_coordinates(bits, expected);
            }
        }
    }

    #[test]
    fn flagged_addition_matches_arkworks_and_marks_finite_exceptions() {
        let p = rescaled(fq2(5, 7));
        let same = rescaled(fq2(0, 3));
        let q = NativeG2::generator().double().double();
        let infinity = NativeG2::new_unchecked(fq2(4, 0), fq2(8, 0), NativeFq2::ZERO);
        assert_eq!(p, same);
        assert_ne!(p.z, same.z);
        for (a, b, exceptional) in [
            (p, q, false),
            (q, p, false),
            (same, NativeG2::generator(), false),
            (p, p, true),
            (p, same, true),
            (p, -same, true),
            (infinity, p, false),
            (p, infinity, false),
            (infinity, NativeG2::ZERO, false),
        ] {
            let mut input = [false; 4572];
            input[..2286].copy_from_slice(&G2Projective::to_montgomery_bits(&a));
            input[2286..].copy_from_slice(&G2Projective::to_montgomery_bits(&b));
            let result =
                CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 32768, |ctx, wires| {
                    let lhs = G2Projective::from_wires(&wires[..2286]).unwrap();
                    let rhs = G2Projective::from_wires(&wires[2286..]).unwrap();
                    let (sum, flag) = G2Projective::add_montgomery_flagged(ctx, &lhs, &rhs);
                    let mut output = sum.to_wires_vec();
                    output.push(flag);
                    output
                });
            let (flag, bits) = result.output_value.split_last().unwrap();
            assert_eq!(*flag, exceptional);
            if !exceptional {
                assert_coordinates(bits, a + b);
            }
        }
    }

    #[test]
    fn affine_conversion_checks_both_coefficients_of_z() {
        let scaled_infinity = NativeG2::new_unchecked(fq2(4, 0), fq2(8, 0), NativeFq2::ZERO);
        for p in [
            NativeG2::generator(),
            rescaled(fq2(5, 7)),
            rescaled(fq2(0, 3)),
            scaled_infinity,
        ] {
            let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
                G2Projective::to_montgomery_bits(&p),
                32768,
                |ctx, wires| {
                    let a = G2Projective::from_wires(wires).unwrap();
                    let (normalized, finite) = G2Projective::to_affine_montgomery(ctx, &a);
                    let mut output = normalized.to_wires_vec();
                    output.push(finite);
                    output
                },
            );
            let (finite, bits) = result.output_value.split_last().unwrap();
            assert_eq!(*finite, p.z != NativeFq2::ZERO);
            let expected = if p.z == NativeFq2::ZERO {
                p
            } else {
                p.into_affine().into()
            };
            assert_coordinates(bits, expected);
        }
    }
}
