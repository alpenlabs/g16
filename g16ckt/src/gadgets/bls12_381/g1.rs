use super::Fq;
use crate::{
    CircuitContext, Gate, WireId,
    ark::bls12_381::G1Projective as NativeG1,
    circuit::{FromWires, WiresArity, WiresObject},
    component,
};

mod msm;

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
        let two_z6 = Fq::double(circuit, &z6);
        let bz6 = Fq::double(circuit, &two_z6);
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

    /// Jacobian addition as in ark_ec 0.5 Projective::add_assign.
    /// Either operand may be the identity. Finite operands must be distinct
    /// and nonopposite. Use [`Self::add_montgomery_complete`] otherwise.
    pub fn add_montgomery(circuit: &mut impl CircuitContext, p: &Self, q: &Self) -> Self {
        let z1_squared = Fq::square_montgomery(circuit, &p.z);
        let z2_squared = Fq::square_montgomery(circuit, &q.z);
        let u1 = Fq::mul_montgomery(circuit, &p.x, &z2_squared);
        let u2 = Fq::mul_montgomery(circuit, &q.x, &z1_squared);
        let z1_cubed = Fq::mul_montgomery(circuit, &z1_squared, &p.z);
        let z2_cubed = Fq::mul_montgomery(circuit, &z2_squared, &q.z);
        let s1 = Fq::mul_montgomery(circuit, &p.y, &z2_cubed);
        let s2 = Fq::mul_montgomery(circuit, &q.y, &z1_cubed);

        let h = Fq::sub(circuit, &u2, &u1);
        let twice_h = Fq::double(circuit, &h);
        let i = Fq::square_montgomery(circuit, &twice_h);
        let j = Fq::mul_montgomery(circuit, &h, &i);
        let delta = Fq::sub(circuit, &s2, &s1);
        let r = Fq::double(circuit, &delta);
        let v = Fq::mul_montgomery(circuit, &u1, &i);

        let r2 = Fq::square_montgomery(circuit, &r);
        let difference = Fq::sub(circuit, &r2, &j);
        let twice_v = Fq::double(circuit, &v);
        let x = Fq::sub(circuit, &difference, &twice_v);
        let vx = Fq::sub(circuit, &v, &x);
        let product = Fq::mul_montgomery(circuit, &r, &vx);
        let s1j = Fq::mul_montgomery(circuit, &s1, &j);
        let twice_s1j = Fq::double(circuit, &s1j);
        let y = Fq::sub(circuit, &product, &twice_s1j);
        let z1z2 = Fq::mul_montgomery(circuit, &p.z, &q.z);
        let z = Fq::mul_montgomery(circuit, &twice_h, &z1z2);

        let zero = Fq::montgomery_constant(0u8.into());
        let p_infinity = Fq::equal(circuit, &p.z, &zero);
        let q_infinity = Fq::equal(circuit, &q.z, &zero);
        let sum = Self::select(circuit, p, &Self { x, y, z }, q_infinity);
        Self::select(circuit, q, &sum, p_infinity)
    }

    /// Return the ordinary sum and an exception flag. Discard the sum when
    /// the flag is set, i.e. both operands are finite and equal or opposite.
    pub fn add_montgomery_flagged(
        circuit: &mut impl CircuitContext,
        p: &Self,
        q: &Self,
    ) -> (Self, WireId) {
        let sum = Self::add_montgomery(circuit, p, q);
        let zero = Fq::montgomery_constant(0u8.into());
        let p_infinity = Fq::equal(circuit, &p.z, &zero);
        let q_infinity = Fq::equal(circuit, &q.z, &zero);
        // For finite operands Z3 = 2·H·Z1·Z2 vanishes exactly when H = U2 − U1 = 0.
        let z_zero = Fq::equal(circuit, &sum.z, &zero);
        let [finite, exception] = std::array::from_fn(|_| circuit.issue_wire());
        circuit.add_gate(Gate::nor(p_infinity, q_infinity, finite));
        circuit.add_gate(Gate::and(finite, z_zero, exception));
        (sum, exception)
    }

    /// Add any two curve points, including equal and opposite representatives.
    pub fn add_montgomery_complete(circuit: &mut impl CircuitContext, p: &Self, q: &Self) -> Self {
        let (sum, exception) = Self::add_montgomery_flagged(circuit, p, q);
        let zero = Fq::montgomery_constant(0u8.into());
        // When H = 0, X3 = r² = 4·(S2 − S1)². Only equal points need doubling.
        let same_y = Fq::equal(circuit, &sum.x, &zero);
        let doubled = Self::double_montgomery(circuit, p);
        let one = Fq::montgomery_constant(1u8.into());
        let identity = Self {
            x: one.clone(),
            y: one,
            z: zero,
        };
        let corrected = Self::select(circuit, &doubled, &identity, same_y);
        Self::select(circuit, &corrected, &sum, exception)
    }

    fn add_mixed_montgomery_inner(
        circuit: &mut impl CircuitContext,
        a: &Self,
        bx: &Fq,
        by: &Fq,
    ) -> (Self, WireId) {
        let z1_squared = Fq::square_montgomery(circuit, &a.z);
        let u2 = Fq::mul_montgomery(circuit, bx, &z1_squared);
        let z1_cubed = Fq::mul_montgomery(circuit, &z1_squared, &a.z);
        let s2 = Fq::mul_montgomery(circuit, by, &z1_cubed);

        let h = Fq::sub(circuit, &u2, &a.x);
        let hh = Fq::square_montgomery(circuit, &h);
        let two_hh = Fq::double(circuit, &hh);
        let i = Fq::double(circuit, &two_hh);
        let j = Fq::mul_montgomery(circuit, &h, &i);
        let delta = Fq::sub(circuit, &s2, &a.y);
        let r = Fq::double(circuit, &delta);
        let v = Fq::mul_montgomery(circuit, &a.x, &i);

        let r2 = Fq::square_montgomery(circuit, &r);
        let difference = Fq::sub(circuit, &r2, &j);
        let twice_v = Fq::double(circuit, &v);
        let x = Fq::sub(circuit, &difference, &twice_v);
        let vx = Fq::sub(circuit, &v, &x);
        let product = Fq::mul_montgomery(circuit, &r, &vx);
        let y1j = Fq::mul_montgomery(circuit, &a.y, &j);
        let twice_y1j = Fq::double(circuit, &y1j);
        let y = Fq::sub(circuit, &product, &twice_y1j);
        let z1_plus_h = Fq::add(circuit, &a.z, &h);
        let z1_plus_h_sq = Fq::square_montgomery(circuit, &z1_plus_h);
        let z_sub = Fq::sub(circuit, &z1_plus_h_sq, &z1_squared);
        let z = Fq::sub(circuit, &z_sub, &hh);

        let zero = Fq::montgomery_constant(0u8.into());
        let one = Fq::montgomery_constant(1u8.into());
        let a_infinity = Fq::equal(circuit, &a.z, &zero);
        let b_proj = Self {
            x: bx.clone(),
            y: by.clone(),
            z: one,
        };
        let sum = Self::select(circuit, &b_proj, &Self { x, y, z }, a_infinity);
        (sum, a_infinity)
    }

    /// Mixed Jacobian + affine addition for `a = (X1, Y1, Z1)` and finite
    /// affine `b = (bx, by, 1)`. The first operand may be the identity.
    /// Finite operands must be distinct and nonopposite.
    pub fn add_mixed_montgomery(
        circuit: &mut impl CircuitContext,
        a: &Self,
        bx: &Fq,
        by: &Fq,
    ) -> Self {
        Self::add_mixed_montgomery_inner(circuit, a, bx, by).0
    }

    /// Mixed Jacobian + affine addition with an exception flag. Discard the
    /// sum when the flag is set, i.e. `a` is finite and equal or opposite to `b`.
    pub fn add_mixed_montgomery_flagged(
        circuit: &mut impl CircuitContext,
        a: &Self,
        bx: &Fq,
        by: &Fq,
    ) -> (Self, WireId) {
        let (sum, a_infinity) = Self::add_mixed_montgomery_inner(circuit, a, bx, by);
        let zero = Fq::montgomery_constant(0u8.into());
        // For finite `a`, Z3 = 2·Z1·H vanishes exactly when H = U2 − X1 = 0.
        let z_zero = Fq::equal(circuit, &sum.z, &zero);
        let exception = circuit.issue_wire();
        circuit.add_gate(Gate::nimp(z_zero, a_infinity, exception));
        (sum, exception)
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
    use ark_bls12_381::{Fq as NativeFq, Fr as NativeFr, g1};
    use ark_ec::{CurveGroup, PrimeGroup, short_weierstrass::SWCurveConfig};
    use ark_ff::{AdditiveGroup, BigInteger, Field, PrimeField};

    use super::*;
    use crate::{
        circuit::CircuitBuilder,
        gadgets::{bigint::BigUint, bls12_381::Fr},
    };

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

    fn addition_inputs(p: NativeG1, q: NativeG1) -> [bool; 2286] {
        let mut input = [false; 2286];
        input[..1143].copy_from_slice(&G1Projective::to_montgomery_bits(&p));
        input[1143..].copy_from_slice(&G1Projective::to_montgomery_bits(&q));
        input
    }

    #[test]
    fn flagged_and_complete_addition_match_arkworks() {
        let p = rescaled();
        let same = NativeG1::generator().double();
        assert_eq!(p, same);
        assert_ne!(p.z, same.z);
        let q = same.double();
        let infinity = NativeG1::new_unchecked(4u8.into(), 8u8.into(), NativeFq::ZERO);
        for (a, b, exceptional) in [
            (p, q, false),
            (q, p, false),
            (p, p, true),
            (p, same, true),
            (p, -same, true),
            (infinity, p, false),
            (p, infinity, false),
            (infinity, NativeG1::ZERO, false),
        ] {
            let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
                addition_inputs(a, b),
                32768,
                |ctx, wires| {
                    let lhs = G1Projective::from_wires(&wires[..1143]).unwrap();
                    let rhs = G1Projective::from_wires(&wires[1143..]).unwrap();
                    let (sum, flag) = G1Projective::add_montgomery_flagged(ctx, &lhs, &rhs);
                    let complete = G1Projective::add_montgomery_complete(ctx, &lhs, &rhs);
                    let mut output = complete.to_wires_vec();
                    output.extend(sum.to_wires_vec());
                    output.push(flag);
                    output
                },
            );
            let (flag, bits) = result.output_value.split_last().unwrap();
            assert_eq!(*flag, exceptional);
            let (complete, ordinary) = bits.split_at(1143);
            assert_coordinates(complete, a + b);
            if !exceptional {
                assert_coordinates(ordinary, a + b);
            }
        }
    }

    #[test]
    fn mixed_addition_matches_arkworks_and_flags_exceptions() {
        let p = rescaled();
        let p_aff: NativeG1 = p.into_affine().into();
        let q_aff: NativeG1 = NativeG1::generator().double().double().into_affine().into();
        let infinity = NativeG1::new_unchecked(4u8.into(), 8u8.into(), NativeFq::ZERO);
        for (a, b, exceptional) in [
            (p, q_aff, false),
            (infinity, q_aff, false),
            (NativeG1::ZERO, q_aff, false),
            (p, p_aff, true),
            (p, -p_aff, true),
        ] {
            let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
                addition_inputs(a, b),
                32768,
                |ctx, wires| {
                    let lhs = G1Projective::from_wires(&wires[..1143]).unwrap();
                    let rhs = G1Projective::from_wires(&wires[1143..]).unwrap();
                    let (sum, flag) =
                        G1Projective::add_mixed_montgomery_flagged(ctx, &lhs, &rhs.x, &rhs.y);
                    let mut output = sum.to_wires_vec();
                    output.push(flag);
                    output
                },
            );
            let (flag, bits) = result.output_value.split_last().unwrap();
            assert_eq!(*flag, exceptional);
            if !exceptional {
                assert_coordinates(bits, a + b);
            }
        }
    }

    #[test]
    fn complete_addition_resumes_after_cancellation() {
        let q = NativeG1::generator();
        let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
            addition_inputs(rescaled(), q),
            32768,
            |ctx, wires| {
                let p = G1Projective::from_wires(&wires[..1143]).unwrap();
                let other = G1Projective::from_wires(&wires[1143..]).unwrap();
                let neg = G1Projective::neg(ctx, &p);
                let cancelled = G1Projective::add_montgomery_complete(ctx, &p, &neg);
                let sum = G1Projective::add_montgomery_complete(ctx, &cancelled, &other);
                let mut output = cancelled.to_wires_vec();
                output.extend(sum.to_wires_vec());
                output
            },
        );
        let (cancelled, sum) = result.output_value.split_at(1143);
        assert_coordinates(cancelled, NativeG1::ZERO);
        assert_coordinates(sum, q);
    }

    #[test]
    fn empty_msm_and_zero_bases_retain_the_bias() {
        let bias = rescaled();
        let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
            Fr::to_bits(-NativeFr::ONE),
            4096,
            |ctx, wires| {
                let scalar = Fr::from_wires(wires).unwrap();
                let msm = G1Projective::msm_with_constant_bases_montgomery;
                let empty = msm(ctx, &[], &[], &bias);
                let skipped = msm(ctx, &[scalar], &[NativeG1::ZERO], &bias);
                let identity = msm(ctx, &[], &[], &NativeG1::ZERO);
                [empty, skipped, identity]
                    .iter()
                    .flat_map(G1Projective::to_wires_vec)
                    .collect()
            },
        );
        let expected = [bias, bias, NativeG1::ZERO];
        assert_eq!(result.output_value.len(), 3 * 1143);
        for (bits, expected) in result.output_value.chunks_exact(1143).zip(expected) {
            assert_coordinates(bits, expected);
        }
    }

    #[test]
    #[should_panic(expected = "one base per scalar required")]
    fn msm_rejects_a_missing_scalar() {
        CircuitBuilder::streaming_execute::<_, _, Vec<bool>>([], 1, |ctx, _| {
            G1Projective::msm_with_constant_bases_montgomery(
                ctx,
                &[],
                &[NativeG1::generator()],
                &NativeG1::ZERO,
            )
            .to_wires_vec()
        });
    }

    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "run the full fixed-base MSM with --release"
    )]
    fn streaming_msm_handles_the_short_window_and_exceptional_sums() {
        let p = NativeG1::generator();
        let q = p.double();
        // The two high scalars have complementary final windows, 00011 and 11100.
        let values = [
            NativeFr::ZERO,
            NativeFr::ONE,
            NativeFr::from((BigUint::from(3u8) << 250usize) + 1u8),
            -NativeFr::ONE,
        ];
        let mut input = [false; 4 * 255];
        for (chunk, value) in input.chunks_exact_mut(255).zip(values) {
            chunk.copy_from_slice(&Fr::to_bits(value));
        }
        let result =
            CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 65536, |ctx, wires| {
                let [zero, one, high, max] = std::array::from_fn(|i| {
                    Fr::from_wires(&wires[i * 255..(i + 1) * 255]).unwrap()
                });
                let msm = G1Projective::msm_with_constant_bases_montgomery;
                let unchanged = msm(ctx, &[zero], &[p], &q);
                let cancelled = msm(ctx, std::slice::from_ref(&max), &[q], &q);
                // Starting from p, double to q, cancel with −q, then resume with a high scalar.
                let resumed = msm(ctx, &[one, max, high], &[p, q, p], &p);
                [unchanged, cancelled, resumed]
                    .iter()
                    .flat_map(G1Projective::to_wires_vec)
                    .collect()
            });
        let [zero, one, high, max] = values;
        assert_eq!(result.output_value.len(), 3 * 1143);
        let (unchanged, rest) = result.output_value.split_at(1143);
        let (cancelled, resumed) = rest.split_at(1143);
        assert_coordinates(unchanged, q + p * zero);
        assert_coordinates(cancelled, q + q * max);

        // Scalar multiplication may choose a different Jacobian scale.
        let [x, y, z] = std::array::from_fn(|i| {
            let raw = Fq::from_bits(&resumed[i * 381..(i + 1) * 381]).unwrap();
            Fq::from_montgomery(raw)
        });
        let actual = NativeG1::new_unchecked(x, y, z);
        let expected = p + p * one + q * max + p * high;
        assert_eq!(actual.into_affine(), expected.into_affine());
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
