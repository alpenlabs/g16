use ark_bls12_381::g1;
use ark_ec::short_weierstrass::SWCurveConfig;

use super::Fq;
use crate::{
    CircuitContext, Gate, WireId,
    ark::bls12_381::G1Projective as NativeG1,
    circuit::{FromWires, WiresArity, WiresObject},
    component,
};

/// BLS12-381 G1 Jacobian coordinates in X, Y, Z order. Each coordinate
/// must be a canonical Montgomery residue. Wire construction checks width only.
#[derive(Clone, Debug)]
pub struct G1Projective {
    pub x: Fq,
    pub y: Fq,
    pub z: Fq,
}

impl WiresArity for G1Projective {
    const ARITY: usize = Self::N_BITS;
}

impl WiresObject for G1Projective {
    fn to_wires_vec(&self) -> Vec<WireId> {
        [&self.x, &self.y, &self.z]
            .into_iter()
            .flat_map(Fq::to_wires_vec)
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

impl FromWires for G1Projective {
    fn from_wires(wires: &[WireId]) -> Option<Self> {
        let (x, yz) = wires.split_at_checked(Fq::N_BITS)?;
        let (y, z) = yz.split_at_checked(Fq::N_BITS)?;
        Some(Self {
            x: Fq::from_wires(x)?,
            y: Fq::from_wires(y)?,
            z: Fq::from_wires(z)?,
        })
    }
}

impl G1Projective {
    pub const N_BITS: usize = 3 * Fq::N_BITS;

    /// Encode each native coordinate on the host without normalizing the point.
    pub fn to_montgomery_bits(p: &NativeG1) -> [bool; Self::N_BITS] {
        let mut bits = [false; Self::N_BITS];
        for (chunk, coordinate) in bits.chunks_mut(Fq::N_BITS).zip([p.x, p.y, p.z]) {
            chunk.copy_from_slice(&Fq::to_bits(Fq::as_montgomery(coordinate)));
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
            x: Fq::select(circuit, &yes.x, &no.x, condition),
            y: Fq::select(circuit, &yes.y, &no.y, condition),
            z: Fq::select(circuit, &yes.z, &no.z, condition),
        }
    }

    pub fn neg(circuit: &mut impl CircuitContext, p: &Self) -> Self {
        Self {
            x: p.x.clone(),
            y: Fq::neg(circuit, &p.y),
            z: p.z.clone(),
        }
    }

    /// Check only Y² = X³ + bZ⁶. Finiteness and subgroup membership are separate.
    pub fn satisfies_curve_equation(circuit: &mut impl CircuitContext, p: &Self) -> WireId {
        let x2 = Fq::square_montgomery(circuit, &p.x);
        let x3 = Fq::mul_montgomery(circuit, &p.x, &x2);
        let y2 = Fq::square_montgomery(circuit, &p.y);
        let z2 = Fq::square_montgomery(circuit, &p.z);
        let z4 = Fq::square_montgomery(circuit, &z2);
        let z6 = Fq::mul_montgomery(circuit, &z2, &z4);
        let b = Fq::as_montgomery(g1::Config::COEFF_B);
        let bz6 = Fq::mul_by_constant_montgomery(circuit, &z6, &b);
        let rhs = Fq::add(circuit, &x3, &bz6);
        Fq::equal(circuit, &y2, &rhs)
    }

    /// Jacobian doubling for a = 0, as in ark_ec 0.5 Projective::double_in_place.
    /// The output Z = 2YZ remains zero for the identity.
    #[component]
    pub fn double_montgomery(circuit: &mut impl CircuitContext, p: &Self) -> Self {
        let x2 = Fq::square_montgomery(circuit, &p.x);
        let y2 = Fq::square_montgomery(circuit, &p.y);
        let y4 = Fq::square_montgomery(circuit, &y2);
        let xy2 = Fq::mul_montgomery(circuit, &p.x, &y2);
        let twice_xy2 = Fq::double(circuit, &xy2);
        let d = Fq::double(circuit, &twice_xy2);
        let twice_x2 = Fq::double(circuit, &x2);
        let e = Fq::add(circuit, &twice_x2, &x2);

        let e2 = Fq::square_montgomery(circuit, &e);
        let twice_d = Fq::double(circuit, &d);
        let x = Fq::sub(circuit, &e2, &twice_d);
        let difference = Fq::sub(circuit, &d, &x);
        let product = Fq::mul_montgomery(circuit, &e, &difference);
        let twice_y4 = Fq::double(circuit, &y4);
        let four_y4 = Fq::double(circuit, &twice_y4);
        let eight_y4 = Fq::double(circuit, &four_y4);
        let y = Fq::sub(circuit, &product, &eight_y4);
        let yz = Fq::mul_montgomery(circuit, &p.y, &p.z);
        let z = Fq::double(circuit, &yz);
        Self { x, y, z }
    }

    /// Normalize to (X/Z², Y/Z³, 1) and return the original Z ≠ 0 flag.
    /// For Z = 0, preserve the input and clear the flag. Callers requiring
    /// a finite point must check the flag separately from the curve equation.
    pub fn to_affine_montgomery(circuit: &mut impl CircuitContext, p: &Self) -> (Self, WireId) {
        let zero = Fq::montgomery_constant(0u8.into());
        let one = Fq::montgomery_constant(1u8.into());
        let infinity = Fq::equal(circuit, &p.z, &zero);
        let finite = circuit.issue_wire();
        circuit.add_gate(Gate::not(infinity, finite));
        let denominator = Fq::select(circuit, &p.z, &one, finite);
        let inverse = Fq::inverse_montgomery(circuit, &denominator);
        let inverse2 = Fq::square_montgomery(circuit, &inverse);
        let inverse3 = Fq::mul_montgomery(circuit, &inverse2, &inverse);
        let x = Fq::mul_montgomery(circuit, &p.x, &inverse2);
        let y = Fq::mul_montgomery(circuit, &p.y, &inverse3);
        let z = Fq::select(circuit, &one, &zero, finite);
        (Self { x, y, z }, finite)
    }
}

#[cfg(test)]
mod tests {
    use ark_bls12_381::Fq as NativeFq;
    use ark_ec::{CurveGroup, PrimeGroup};
    use ark_ff::{AdditiveGroup, BigInteger, Field, PrimeField};

    use super::*;
    use crate::{circuit::CircuitBuilder, gadgets::bigint::BigUint};

    #[test]
    fn exact_width_and_coordinate_order() {
        assert_eq!(G1Projective::ARITY, 1143);
        let ids: Vec<_> = (2..1146).map(WireId).collect();
        assert!(G1Projective::from_wires(&ids[..1142]).is_none());
        assert!(G1Projective::from_wires(&ids).is_none());
        let p = G1Projective::from_wires(&ids[..1143]).unwrap();
        assert_eq!(p.x.to_wires_vec(), ids[..381]);
        assert_eq!(p.y.to_wires_vec(), ids[381..762]);
        assert_eq!(p.z.to_wires_vec(), ids[762..1143]);
        assert_eq!(p.to_wires_vec(), ids[..1143]);
        let mut next = ids[1..].iter().copied();
        let copy = WiresObject::clone_from(&p, &mut || next.next().unwrap());
        assert_eq!(copy.to_wires_vec(), ids[1..]);
    }

    fn rescaled() -> NativeG1 {
        let p = NativeG1::generator().double().into_affine();
        let z = NativeFq::from(7u8);
        let z2 = z.square();
        NativeG1::new_unchecked(p.x * z2, p.y * z2 * z, z)
    }

    // Projective equality alone would hide a rescaling or a wrong output Z.
    fn assert_coordinates(bits: &[bool], p: NativeG1) {
        assert_eq!(bits.len(), 1143);
        let r = NativeFq::from(BigUint::from(1u8) << 381usize);
        for (raw, expected) in bits.chunks_exact(381).zip([p.x, p.y, p.z]) {
            assert_eq!(raw, &(expected * r).into_bigint().to_bits_le()[..381]);
            assert_eq!(Fq::from_montgomery(Fq::from_bits(raw).unwrap()), expected);
        }
    }

    #[test]
    fn equation_is_independent_of_finiteness_and_membership() {
        assert_eq!(g1::Config::COEFF_B, NativeFq::from(4u8));
        let point = |x: u8, y: u8, z: u8| NativeG1::new_unchecked(x.into(), y.into(), z.into());
        let nonmember = point(0, 2, 1).into_affine();
        assert!(nonmember.is_on_curve());
        assert!(!nonmember.is_in_correct_subgroup_assuming_on_curve());
        for (p, expected) in [
            (rescaled(), true),
            (NativeG1::ZERO, true),
            (nonmember.into(), true),
            (point(1, 2, 1), false),
            (point(0, 1, 1), false),
            (point(0, 2, 2), false),
        ] {
            let result = CircuitBuilder::streaming_execute::<_, _, bool>(
                G1Projective::to_montgomery_bits(&p),
                32768,
                |ctx, wires| {
                    let a = G1Projective::from_wires(wires).unwrap();
                    G1Projective::satisfies_curve_equation(ctx, &a)
                },
            );
            assert_eq!(result.output_value, expected);
        }
    }

    #[test]
    fn streaming_negation_doubling_and_selection_match_arkworks() {
        for (p, choose_p) in [
            (NativeG1::generator(), true),
            (rescaled(), false),
            (NativeG1::ZERO, false),
        ] {
            let mut input = [false; 1144];
            input[..1143].copy_from_slice(&G1Projective::to_montgomery_bits(&p));
            input[1143] = choose_p;
            let result =
                CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 32768, |ctx, wires| {
                    let a = G1Projective::from_wires(&wires[..1143]).unwrap();
                    let neg = G1Projective::neg(ctx, &a);
                    let double = G1Projective::double_montgomery(ctx, &a);
                    let selected = G1Projective::select(ctx, &a, &double, wires[1143]);
                    [a, neg, double, selected]
                        .iter()
                        .flat_map(G1Projective::to_wires_vec)
                        .collect()
                });
            let double = p.double();
            let expected = [p, -p, double, if choose_p { p } else { double }];
            assert_eq!(result.output_value.len(), 4 * 1143);
            for (bits, expected) in result.output_value.chunks_exact(1143).zip(expected) {
                assert_coordinates(bits, expected);
            }
        }
    }

    #[test]
    fn affine_conversion_checks_the_original_z() {
        let scaled_infinity = NativeG1::new_unchecked(4u8.into(), 8u8.into(), NativeFq::ZERO);
        for p in [rescaled(), NativeG1::ZERO, scaled_infinity] {
            let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
                G1Projective::to_montgomery_bits(&p),
                32768,
                |ctx, wires| {
                    let a = G1Projective::from_wires(wires).unwrap();
                    let (normalized, finite) = G1Projective::to_affine_montgomery(ctx, &a);
                    let mut output = normalized.to_wires_vec();
                    output.push(finite);
                    output
                },
            );
            let (finite, bits) = result.output_value.split_last().unwrap();
            assert_eq!(*finite, p.z != NativeFq::ZERO);
            // An affine round trip would replace (4, 8, 0) with (1, 1, 0).
            let expected = if p.z == NativeFq::ZERO {
                p
            } else {
                p.into_affine().into()
            };
            assert_coordinates(bits, expected);
        }
    }
}
