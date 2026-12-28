use ark_bls12_381::Fq as NativeFq;
use ark_ff::{Field, Zero};

use super::Fq;
use crate::{
    CircuitContext, Gate, WireId,
    ark::bls12_381::Fq2 as NativeFq2,
    circuit::{FromWires, WiresArity, WiresObject},
    component,
    gadgets::bigint::{self, BigIntWires},
};

/// BLS12-381 quadratic extension c0 + c1·u with u² = −1.
/// Wires hold c0 then c1, each a canonical little-endian Fq element.
/// Wire construction checks only the width. Both coefficients must use the same representation.
#[derive(Clone, Debug)]
pub struct Fq2(pub [Fq; 2]);

impl WiresArity for Fq2 {
    const ARITY: usize = Self::N_BITS;
}

impl WiresObject for Fq2 {
    fn to_wires_vec(&self) -> Vec<WireId> {
        self.0.iter().flat_map(Fq::to_wires_vec).collect()
    }

    fn clone_from(&self, wire_gen: &mut impl FnMut() -> WireId) -> Self {
        Self(
            self.0
                .each_ref()
                .map(|c| WiresObject::clone_from(c, wire_gen)),
        )
    }
}

impl FromWires for Fq2 {
    fn from_wires(wires: &[WireId]) -> Option<Self> {
        let (c0, c1) = wires.split_at_checked(Fq::N_BITS)?;
        Some(Self([Fq::from_wires(c0)?, Fq::from_wires(c1)?]))
    }
}

impl Fq2 {
    pub const N_BITS: usize = 2 * Fq::N_BITS;

    /// Encode both native coefficients in wire order on the host.
    pub fn to_bits(value: NativeFq2) -> [bool; Self::N_BITS] {
        let mut bits = [false; Self::N_BITS];
        bits[..Fq::N_BITS].copy_from_slice(&Fq::to_bits(value.c0));
        bits[Fq::N_BITS..].copy_from_slice(&Fq::to_bits(value.c1));
        bits
    }

    /// Decode on the host, rejecting wrong widths and noncanonical coefficients.
    pub fn from_bits(bits: &[bool]) -> Option<NativeFq2> {
        let (c0, c1) = bits.split_at_checked(Fq::N_BITS)?;
        Some(NativeFq2::new(Fq::from_bits(c0)?, Fq::from_bits(c1)?))
    }

    /// Encode each coefficient with the circuit radix R = 2^381 on the host.
    pub fn as_montgomery(a: NativeFq2) -> NativeFq2 {
        NativeFq2::new(Fq::as_montgomery(a.c0), Fq::as_montgomery(a.c1))
    }

    /// Decode both circuit Montgomery residues on the host.
    pub fn from_montgomery(a: NativeFq2) -> NativeFq2 {
        NativeFq2::new(Fq::from_montgomery(a.c0), Fq::from_montgomery(a.c1))
    }

    pub(super) fn montgomery_constant(a: NativeFq2) -> Self {
        Self([Fq::montgomery_constant(a.c0), Fq::montgomery_constant(a.c1)])
    }

    pub(super) fn equal(circuit: &mut impl CircuitContext, a: &Self, b: &Self) -> WireId {
        let c0 = Fq::equal(circuit, &a.0[0], &b.0[0]);
        let c1 = Fq::equal(circuit, &a.0[1], &b.0[1]);
        let both = circuit.issue_wire();
        circuit.add_gate(Gate::and(c0, c1, both));
        both
    }

    pub(super) fn select(
        circuit: &mut impl CircuitContext,
        yes: &Self,
        no: &Self,
        condition: WireId,
    ) -> Self {
        Self(std::array::from_fn(|i| {
            Fq::select(circuit, &yes.0[i], &no.0[i], condition)
        }))
    }

    pub fn add(circuit: &mut impl CircuitContext, a: &Self, b: &Self) -> Self {
        Self(std::array::from_fn(|i| Fq::add(circuit, &a.0[i], &b.0[i])))
    }

    pub(super) fn add_constant(circuit: &mut impl CircuitContext, a: &Self, b: &NativeFq2) -> Self {
        Self([
            Fq::add_constant(circuit, &a.0[0], &b.c0),
            Fq::add_constant(circuit, &a.0[1], &b.c1),
        ])
    }

    pub fn sub(circuit: &mut impl CircuitContext, a: &Self, b: &Self) -> Self {
        Self(std::array::from_fn(|i| Fq::sub(circuit, &a.0[i], &b.0[i])))
    }

    pub(super) fn neg(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        Self(a.0.each_ref().map(|c| Fq::neg(circuit, c)))
    }

    pub(super) fn double(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        Self(a.0.each_ref().map(|c| Fq::double(circuit, c)))
    }

    pub(super) fn triple(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let twice = Self::double(circuit, a);
        Self::add(circuit, &twice, a)
    }

    pub(super) fn half(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        Self(a.0.each_ref().map(|c| Fq::half(circuit, c)))
    }

    pub(super) fn div6(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        Self(a.0.each_ref().map(|c| Fq::div6(circuit, c)))
    }

    pub fn conjugate(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let [a0, a1] = &a.0;
        Self([a0.clone(), Fq::neg(circuit, a1)])
    }

    /// Multiply by the Fq6 tower nonresidue ξ = 1 + u.
    pub fn mul_by_nonresidue(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let [a0, a1] = &a.0;
        Self([Fq::sub(circuit, a0, a1), Fq::add(circuit, a0, a1)])
    }

    pub fn mul_montgomery(circuit: &mut impl CircuitContext, a: &Self, b: &Self) -> Self {
        let [a0, a1] = &a.0;
        let [b0, b1] = &b.0;
        let a0b0 = Fq::mul_montgomery(circuit, a0, b0);
        let a1b1 = Fq::mul_montgomery(circuit, a1, b1);
        let a_sum = Fq::add(circuit, a0, a1);
        let b_sum = Fq::add(circuit, b0, b1);
        let product = Fq::mul_montgomery(circuit, &a_sum, &b_sum);
        let diagonal = Fq::add(circuit, &a0b0, &a1b1);
        Self([
            Fq::sub(circuit, &a0b0, &a1b1),
            Fq::sub(circuit, &product, &diagonal),
        ])
    }

    /// Both the wires and the host constant are in circuit Montgomery form.
    pub(super) fn mul_by_constant_montgomery(
        circuit: &mut impl CircuitContext,
        a: &Self,
        b: &NativeFq2,
    ) -> Self {
        let [a0, a1] = &a.0;
        let a0b0 = Fq::mul_by_constant_montgomery(circuit, a0, &b.c0);
        if b.c1.is_zero() {
            return Self([a0b0, Fq::mul_by_constant_montgomery(circuit, a1, &b.c0)]);
        }
        let a1b1 = Fq::mul_by_constant_montgomery(circuit, a1, &b.c1);
        let sum = Fq::add(circuit, a0, a1);
        let product = Fq::mul_by_constant_montgomery(circuit, &sum, &(b.c0 + b.c1));
        let diagonal = Fq::add(circuit, &a0b0, &a1b1);
        Self([
            Fq::sub(circuit, &a0b0, &a1b1),
            Fq::sub(circuit, &product, &diagonal),
        ])
    }

    pub fn square_montgomery(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let [a0, a1] = &a.0;
        let sum = Fq::add(circuit, a0, a1);
        let difference = Fq::sub(circuit, a0, a1);
        let product = Fq::mul_montgomery(circuit, a0, a1);
        Self([
            Fq::mul_montgomery(circuit, &sum, &difference),
            Fq::double(circuit, &product),
        ])
    }

    fn norm_montgomery(circuit: &mut impl CircuitContext, a: &Self) -> Fq {
        let [a0, a1] = &a.0;
        let a0_squared = Fq::square_montgomery(circuit, a0);
        let a1_squared = Fq::square_montgomery(circuit, a1);
        Fq::add(circuit, &a0_squared, &a1_squared)
    }

    /// Invert a nonzero Montgomery element by dividing its conjugate by its norm.
    /// Callers must establish nonzero separately. There is no validity wire.
    #[component]
    pub fn inverse_montgomery(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let [a0, a1] = &a.0;
        let norm = Self::norm_montgomery(circuit, a);
        let scale = Fq::inverse_montgomery(circuit, &norm);
        let neg = Fq::neg(circuit, a1);
        Self([
            Fq::mul_montgomery(circuit, a0, &scale),
            Fq::mul_montgomery(circuit, &neg, &scale),
        ])
    }

    /// Since p ≡ 3 mod 4, Frobenius sends u to −u and has period two.
    pub fn frobenius_montgomery(circuit: &mut impl CircuitContext, a: &Self, power: usize) -> Self {
        if power.is_multiple_of(2) {
            a.clone()
        } else {
            Self::conjugate(circuit, a)
        }
    }

    /// Return a checked Montgomery square root for any element of Fq2,
    /// including zero, real residues, real nonresidues, and purely imaginary
    /// elements. Discard the candidate when the validity flag is false.
    pub fn sqrt_montgomery(circuit: &mut impl CircuitContext, a: &Self) -> (Self, WireId) {
        let [c0, c1] = &a.0;
        let norm = Self::norm_montgomery(circuit, a);
        let s = Fq::pow_p_minus_3_over_4_montgomery(circuit, &norm);
        let alpha = Fq::mul_montgomery(circuit, &norm, &s);

        // For (x + yu)² = a, one of (c0 ± sqrt(norm)) / 2 is x² and the other is −y².
        let sum = Fq::add(circuit, c0, &alpha);
        let diff = Fq::sub(circuit, c0, &alpha);
        let delta_plus = Fq::half(circuit, &sum);
        let delta_minus = Fq::half(circuit, &diff);
        let delta_plus_zero =
            bigint::equal_zero(circuit, &BigIntWires::from_bits(delta_plus.to_wires_vec()));
        let delta = Fq::select(circuit, &delta_minus, &delta_plus, delta_plus_zero);

        // With p ≡ 3 mod 4, t = delta^((p−3)/4) gives leg = delta·t² ∈ {0, +1, −1}.
        // When leg = +1, dt = ±x and t = 1/dt so ht = (c1/2)·t = ±y.
        // When leg = −1, dt = ±y and t = −1/dt so −ht = ±x.
        let t = Fq::pow_p_minus_3_over_4_montgomery(circuit, &delta);
        let t_sq = Fq::square_montgomery(circuit, &t);
        let leg = Fq::mul_montgomery(circuit, &delta, &t_sq);
        let dt = Fq::mul_montgomery(circuit, &delta, &t);
        let half_c1 = Fq::half(circuit, c1);
        let ht = Fq::mul_montgomery(circuit, &half_c1, &t);

        let neg_one = Fq::montgomery_constant(-NativeFq::ONE);
        let is_neg_one = Fq::equal(circuit, &leg, &neg_one);
        let neg_ht = Fq::neg(circuit, &ht);
        let x = Fq::select(circuit, &neg_ht, &dt, is_neg_one);
        let y = Fq::select(circuit, &dt, &ht, is_neg_one);

        let root = Self([x, y]);
        let square = Self::square_montgomery(circuit, &root);
        let valid = Self::equal(circuit, &square, a);
        (root, valid)
    }
}

#[cfg(test)]
mod tests {
    use ark_bls12_381::Fq6Config;
    use ark_ff::{AdditiveGroup, BigInteger, Fp6Config, PrimeField, UniformRand};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;
    use crate::{circuit::CircuitBuilder, gadgets::bigint::BigUint};

    const U: NativeFq2 = NativeFq2::new(NativeFq::ZERO, NativeFq::ONE);

    #[test]
    fn exact_width_and_coefficient_order() {
        assert_eq!(Fq2::ARITY, 762);
        let ids: Vec<_> = (2..765).map(WireId).collect();
        assert!(Fq2::from_wires(&ids[..761]).is_none());
        assert!(Fq2::from_wires(&ids).is_none());
        let value = Fq2::from_wires(&ids[..762]).unwrap();
        assert_eq!(value.0[0].to_wires_vec(), ids[..381]);
        assert_eq!(value.0[1].to_wires_vec(), ids[381..762]);
        assert_eq!(value.to_wires_vec(), ids[..762]);
        let mut next = ids[1..].iter().copied();
        let copy = WiresObject::clone_from(&value, &mut || next.next().unwrap());
        assert_eq!(copy.to_wires_vec(), ids[1..]);

        let high = NativeFq::from(BigUint::from(1u8) << 380usize);
        let x = NativeFq2::new(high, -NativeFq::ONE);
        let bits = Fq2::to_bits(x);
        assert_eq!(&bits[..381], &high.into_bigint().to_bits_le()[..381]);
        assert_eq!(&bits[381..], &x.c1.into_bigint().to_bits_le()[..381]);
        assert_eq!(Fq2::from_bits(&bits), Some(x));
        assert_eq!(Fq2::from_bits(&bits[..761]), None);
        assert_eq!(Fq2::from_bits(&[false; 763]), None);
        for offset in [0, 381] {
            let mut invalid = bits;
            invalid[offset..offset + 381].copy_from_slice(&NativeFq::MODULUS.to_bits_le()[..381]);
            assert_eq!(Fq2::from_bits(&invalid), None);
        }
    }

    fn encoded(x: NativeFq2) -> [bool; 762] {
        let residue = Fq2::as_montgomery(x);
        assert_eq!(Fq2::from_montgomery(residue), x);
        Fq2::to_bits(residue)
    }

    // Compare raw wires before decoding so reduction cannot hide a noncanonical result.
    fn assert_montgomery(bits: &[bool], expected: &[NativeFq2]) {
        let r = NativeFq::from(BigUint::from(1u8) << 381usize);
        assert_eq!(bits.len(), 762 * expected.len());
        let coefficients = expected.iter().flat_map(|x| [x.c0, x.c1]);
        for (actual, c) in bits.chunks_exact(381).zip(coefficients) {
            assert_eq!(actual, &(c * r).into_bigint().to_bits_le()[..381]);
        }
    }

    #[test]
    fn streaming_arithmetic_matches_arkworks() {
        let mut rng = ChaCha20Rng::seed_from_u64(381);
        let (zero, one) = (NativeFq2::ZERO, NativeFq2::ONE);
        assert_eq!(Fq6Config::NONRESIDUE, one + U);
        // Exercise carries with two full-width Montgomery residues.
        let high = Fq2::from_montgomery(NativeFq2::new(-NativeFq::ONE, -NativeFq::from(2u8)));
        for (x, y) in [
            (zero, one),
            (one, one),
            (one, U),
            (U, one),
            (U, U),
            (high, high),
            (NativeFq2::rand(&mut rng), NativeFq2::rand(&mut rng)),
        ] {
            let mut input = [false; 1524];
            input[..762].copy_from_slice(&encoded(x));
            input[762..].copy_from_slice(&encoded(y));
            let result =
                CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 32768, |ctx, wires| {
                    let a = Fq2::from_wires(&wires[..762]).unwrap();
                    let b = Fq2::from_wires(&wires[762..]).unwrap();
                    [
                        a.clone(),
                        Fq2::add(ctx, &a, &b),
                        Fq2::sub(ctx, &a, &b),
                        Fq2::conjugate(ctx, &a),
                        Fq2::mul_by_nonresidue(ctx, &a),
                        Fq2::mul_montgomery(ctx, &a, &b),
                        Fq2::square_montgomery(ctx, &a),
                    ]
                    .iter()
                    .flat_map(Fq2::to_wires_vec)
                    .collect()
                });
            let mut conjugate = x;
            conjugate.conjugate_in_place();
            assert_montgomery(
                &result.output_value,
                &[
                    x,
                    x + y,
                    x - y,
                    conjugate,
                    x * Fq6Config::NONRESIDUE,
                    x * y,
                    x.square(),
                ],
            );
        }
    }

    #[test]
    fn frobenius_powers_wrap_after_two() {
        let x = NativeFq2::new(-NativeFq::ONE, NativeFq::from(17u8));
        let powers = [0, 1, 2, 3];
        let result =
            CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(encoded(x), 8192, |ctx, wires| {
                let a = Fq2::from_wires(wires).unwrap();
                powers
                    .into_iter()
                    .flat_map(|i| Fq2::frobenius_montgomery(ctx, &a, i).to_wires_vec())
                    .collect()
            });
        assert_montgomery(&result.output_value, &powers.map(|i| x.frobenius_map(i)));
    }

    #[test]
    fn nonzero_inverse_matches_arkworks() {
        let x = NativeFq2::rand(&mut ChaCha20Rng::seed_from_u64(42));
        let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
            encoded(x),
            32768,
            |ctx, wires| {
                let a = Fq2::from_wires(wires).unwrap();
                let inverse = Fq2::inverse_montgomery(ctx, &a);
                let product = Fq2::mul_montgomery(ctx, &a, &inverse);
                [inverse, product]
                    .iter()
                    .flat_map(Fq2::to_wires_vec)
                    .collect()
            },
        );
        assert_montgomery(
            &result.output_value,
            &[x.inverse().unwrap(), NativeFq2::ONE],
        );
    }

    fn check_sqrt(x: NativeFq2) {
        let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
            encoded(x),
            32768,
            |ctx, wires| {
                let a = Fq2::from_wires(wires).unwrap();
                let (root, valid) = Fq2::sqrt_montgomery(ctx, &a);
                let mut out = root.to_wires_vec();
                out.push(valid);
                out
            },
        );
        let (bits, flag) = result.output_value.split_at(762);
        let expected = x.sqrt();
        assert_eq!(flag, [expected.is_some()]);
        if flag[0] {
            let root = Fq2::from_montgomery(Fq2::from_bits(bits).unwrap());
            let reference = expected.unwrap();
            assert!(root == reference || root == -reference);
            assert_eq!(root.square(), x);
            assert_montgomery(bits, &[root]);
        }
    }

    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "run the full square-root circuit with --release"
    )]
    fn sqrt_handles_zero_real_imaginary_squares_and_nonsquares() {
        let square = NativeFq2::new(4u8.into(), NativeFq::ZERO);
        let a = NativeFq2::new(3u8.into(), 4u8.into());
        let b = NativeFq2::ONE + U;
        assert!(b.sqrt().is_none());
        let mut rng = ChaCha20Rng::seed_from_u64(381);
        let rand_sq = NativeFq2::rand(&mut rng).square();
        let rand_nonsq = std::iter::repeat_with(|| NativeFq2::rand(&mut rng))
            .find(|v| v.sqrt().is_none())
            .unwrap();
        for x in [
            NativeFq2::ZERO,
            square,
            -square,
            U,
            a.square(),
            b.square(),
            b,
            rand_sq,
            rand_nonsq,
        ] {
            check_sqrt(x);
        }
    }
}
