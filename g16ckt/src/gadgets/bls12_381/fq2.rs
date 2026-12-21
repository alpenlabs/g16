use ark_ff::Zero;

use super::Fq;
use crate::{
    CircuitContext, Gate, WireId,
    ark::bls12_381::Fq2 as NativeFq2,
    circuit::{FromWires, WiresArity, WiresObject},
    component,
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

    fn checked_root(
        circuit: &mut impl CircuitContext,
        a: &Self,
        root: Self,
        mut valid: WireId,
    ) -> (Self, WireId) {
        let square = Self::square_montgomery(circuit, &root);
        for (actual, expected) in square.0.iter().zip(&a.0) {
            let matches = Fq::equal(circuit, actual, expected);
            let ok = circuit.issue_wire();
            circuit.add_gate(Gate::and(valid, matches, ok));
            valid = ok;
        }
        (root, valid)
    }

    /// Return a checked Montgomery root for c1 = 0, including zero.
    /// A nonsquare c0 has a purely imaginary root. Discard the result if the flag is false.
    pub fn sqrt_c1_zero_montgomery(circuit: &mut impl CircuitContext, a: &Self) -> (Self, WireId) {
        let c0 = &a.0[0];
        let (real, real_ok) = Fq::sqrt_montgomery(circuit, c0);
        let neg = Fq::neg(circuit, c0);
        let (imag, imag_ok) = Fq::sqrt_montgomery(circuit, &neg);
        let zero = Fq::montgomery_constant(0u8.into());
        let root = Self([
            Fq::select(circuit, &real, &zero, real_ok),
            Fq::select(circuit, &zero, &imag, real_ok),
        ]);
        let valid = circuit.issue_wire();
        circuit.add_gate(Gate::or(real_ok, imag_ok, valid));
        Self::checked_root(circuit, a, root, valid)
    }

    // Both paths execute in a selector. Never invert zero or let a substitute enable acceptance.
    fn sqrt_denominator(
        circuit: &mut impl CircuitContext,
        real: &Fq,
        c1: &Fq,
        eligible: WireId,
    ) -> (Fq, WireId) {
        let zero = Fq::montgomery_constant(0u8.into());
        let inactive = Fq::equal(circuit, c1, &zero);
        let singular = Fq::equal(circuit, real, &zero);
        let [skip, valid] = std::array::from_fn(|_| circuit.issue_wire());
        circuit.add_gate(Gate::or(inactive, singular, skip));
        circuit.add_gate(Gate::nimp(eligible, skip, valid));
        let one = Fq::montgomery_constant(1u8.into());
        (Fq::select(circuit, real, &one, valid), valid)
    }

    /// Return a checked Montgomery root for c1 ≠ 0. The flag is false for real
    /// inputs or nonsquares. Callers must discard the candidate in either case.
    pub fn sqrt_general_montgomery(circuit: &mut impl CircuitContext, a: &Self) -> (Self, WireId) {
        let [c0, c1] = &a.0;
        let norm = Self::norm_montgomery(circuit, a);
        let (alpha, norm_ok) = Fq::sqrt_montgomery(circuit, &norm);

        // For (x + yu)² = a, x² is one of (c0 ± sqrt(norm)) / 2.
        let sum = Fq::add(circuit, c0, &alpha);
        let plus = Fq::half(circuit, &sum);
        let minus = Fq::sub(circuit, &plus, &alpha);
        let (x_plus, plus_ok) = Fq::sqrt_montgomery(circuit, &plus);
        let (x_minus, minus_ok) = Fq::sqrt_montgomery(circuit, &minus);
        let x = Fq::select(circuit, &x_plus, &x_minus, plus_ok);

        // Recover y = (c1 / 2) / x only on the eligible path.
        let [has_root, eligible] = std::array::from_fn(|_| circuit.issue_wire());
        circuit.add_gate(Gate::or(plus_ok, minus_ok, has_root));
        circuit.add_gate(Gate::and(norm_ok, has_root, eligible));
        let (denominator, valid) = Self::sqrt_denominator(circuit, &x, c1, eligible);
        let inverse = Fq::inverse_montgomery(circuit, &denominator);
        let half = Fq::half(circuit, c1);
        let y = Fq::mul_montgomery(circuit, &half, &inverse);
        Self::checked_root(circuit, a, Self([x, y]), valid)
    }
}

#[cfg(test)]
mod tests {
    use ark_bls12_381::{Fq as NativeFq, Fq6Config};
    use ark_ff::{AdditiveGroup, BigInteger, Field, Fp6Config, PrimeField, UniformRand};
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

    #[test]
    fn sqrt_denominator_substitutes_one_without_accepting() {
        for (real, c1, eligible, valid) in [
            (0u8, 0u8, true, false),
            (2, 0, true, false),
            (0, 3, true, false),
            (2, 3, false, false),
            (2, 3, true, true),
        ] {
            let mut bits = [false; 763];
            bits[..762].copy_from_slice(&encoded(NativeFq2::new(real.into(), c1.into())));
            bits[762] = eligible;
            let result =
                CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(bits, 4096, |ctx, wires| {
                    let Fq2([x, c1]) = Fq2::from_wires(&wires[..762]).unwrap();
                    let (denom, ok) = Fq2::sqrt_denominator(ctx, &x, &c1, wires[762]);
                    let mut out = denom.to_wires_vec();
                    out.push(ok);
                    out
                });
            let expected = if valid { real } else { 1 };
            let (raw, flag) = result.output_value.split_at(381);
            assert_eq!(raw, Fq::to_bits(Fq::as_montgomery(expected.into())));
            assert_eq!(flag, [valid]);
        }
    }

    #[test]
    fn sqrt_check_requires_both_coefficients_and_the_path_flag() {
        let root = NativeFq2::new(3u8.into(), 4u8.into());
        let x = root.square();
        for (input, enabled, expected) in [
            (x, true, true),
            (x + NativeFq2::ONE, true, false),
            (x + U, true, false),
            (x, false, false),
        ] {
            let mut bits = [false; 1525];
            bits[..762].copy_from_slice(&encoded(input));
            bits[762..1524].copy_from_slice(&encoded(root));
            bits[1524] = enabled;
            let result =
                CircuitBuilder::streaming_execute::<_, _, bool>(bits, 16384, |ctx, wires| {
                    let value = Fq2::from_wires(&wires[..762]).unwrap();
                    let root = Fq2::from_wires(&wires[762..1524]).unwrap();
                    Fq2::checked_root(ctx, &value, root, wires[1524]).1
                });
            assert_eq!(result.output_value, expected);
        }
    }

    fn check_sqrt(x: NativeFq2, real_path: bool) {
        let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
            encoded(x),
            32768,
            |ctx, wires| {
                let a = Fq2::from_wires(wires).unwrap();
                let (root, valid) = if real_path {
                    Fq2::sqrt_c1_zero_montgomery(ctx, &a)
                } else {
                    Fq2::sqrt_general_montgomery(ctx, &a)
                };
                let mut out = root.to_wires_vec();
                out.push(valid);
                out
            },
        );
        let (bits, flag) = result.output_value.split_at(762);
        let expected = x.sqrt();
        let in_domain = real_path == (x.c1 == NativeFq::ZERO);
        assert_eq!(flag, [in_domain && expected.is_some()]);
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
    fn sqrt_c1_zero_checks_real_and_imaginary_roots() {
        let square = NativeFq2::new(4u8.into(), NativeFq::ZERO);
        // −4 is a nonsquare in Fq, with roots ±2u in Fq2. U is outside this path.
        for x in [NativeFq2::ZERO, square, -square, U] {
            check_sqrt(x, true);
        }
    }

    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "run the full square-root circuit with --release"
    )]
    fn sqrt_general_checks_both_signs_and_rejects_nonsquares() {
        let a = NativeFq2::new(3u8.into(), 4u8.into());
        let b = NativeFq2::ONE + U;
        // The fixed Fq exponent maps the norms of a² and b² to +25 and −2,
        // respectively, exercising opposite choices of the real part.
        assert!(b.sqrt().is_none());
        for x in [a.square(), b.square(), b, NativeFq2::ZERO] {
            check_sqrt(x, false);
        }
    }
}
