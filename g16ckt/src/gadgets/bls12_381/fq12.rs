use ark_bls12_381::Fq12Config;
use ark_ff::Fp12Config;

use super::{Fq, Fq2, Fq6};
use crate::{
    CircuitContext, Gate, WireId,
    ark::bls12_381::{Fq2 as NativeFq2, Fq12 as NativeFq12},
    circuit::{FromWires, WiresArity, WiresObject},
    component,
    gadgets::bigint::{self, BigIntWires},
};

/// BLS12-381 quadratic extension c0 + c1·w with w² = v.
/// Wires hold c0 then c1, each in Fq6 wire order. Construction checks only
/// the width. Arithmetic requires canonical coefficients in the same representation.
#[derive(Clone, Debug)]
pub struct Fq12(pub [Fq6; 2]);

impl WiresArity for Fq12 {
    const ARITY: usize = Self::N_BITS;
}

impl WiresObject for Fq12 {
    fn to_wires_vec(&self) -> Vec<WireId> {
        self.0.iter().flat_map(Fq6::to_wires_vec).collect()
    }

    fn clone_from(&self, wire_gen: &mut impl FnMut() -> WireId) -> Self {
        Self(
            self.0
                .each_ref()
                .map(|c| WiresObject::clone_from(c, wire_gen)),
        )
    }
}

impl FromWires for Fq12 {
    fn from_wires(wires: &[WireId]) -> Option<Self> {
        let (c0, c1) = wires.split_at_checked(Fq6::N_BITS)?;
        Some(Self([Fq6::from_wires(c0)?, Fq6::from_wires(c1)?]))
    }
}

impl Fq12 {
    pub const N_BITS: usize = 2 * Fq6::N_BITS;

    /// Encode the native coefficients in wire order without changing the representation.
    pub fn to_bits(value: NativeFq12) -> [bool; Self::N_BITS] {
        let mut bits = [false; Self::N_BITS];
        bits[..Fq6::N_BITS].copy_from_slice(&Fq6::to_bits(value.c0));
        bits[Fq6::N_BITS..].copy_from_slice(&Fq6::to_bits(value.c1));
        bits
    }

    /// Decode on the host, rejecting wrong widths and noncanonical coefficients.
    pub fn from_bits(bits: &[bool]) -> Option<NativeFq12> {
        let (c0, c1) = bits.split_at_checked(Fq6::N_BITS)?;
        Some(NativeFq12::new(Fq6::from_bits(c0)?, Fq6::from_bits(c1)?))
    }

    /// Encode each coefficient with the circuit radix R = 2^381 on the host.
    pub fn as_montgomery(a: NativeFq12) -> NativeFq12 {
        NativeFq12::new(Fq6::as_montgomery(a.c0), Fq6::as_montgomery(a.c1))
    }

    pub fn from_montgomery(a: NativeFq12) -> NativeFq12 {
        NativeFq12::new(Fq6::from_montgomery(a.c0), Fq6::from_montgomery(a.c1))
    }

    pub fn conjugate(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let [a0, a1] = &a.0;
        Self([a0.clone(), Fq6::neg(circuit, a1)])
    }

    /// Apply p^power to the two Fq6 coefficients and scale the w term.
    pub fn frobenius_montgomery(circuit: &mut impl CircuitContext, a: &Self, power: usize) -> Self {
        let i = power % Fq12Config::FROBENIUS_COEFF_FP12_C1.len();
        let [c0, c1] =
            a.0.each_ref()
                .map(|c| Fq6::frobenius_montgomery(circuit, c, i));
        let w = Fq2::as_montgomery(Fq12Config::FROBENIUS_COEFF_FP12_C1[i]);
        let scaled =
            c1.0.each_ref()
                .map(|c| Fq2::mul_by_constant_montgomery(circuit, c, &w));
        Self([c0, Fq6(scaled)])
    }

    /// Karatsuba product in the quadratic extension, as in ark_ff's QuadExtField.
    pub fn mul_montgomery(circuit: &mut impl CircuitContext, a: &Self, b: &Self) -> Self {
        let [a0, a1] = &a.0;
        let [b0, b1] = &b.0;
        let a0b0 = Fq6::mul_montgomery(circuit, a0, b0);
        let a1b1 = Fq6::mul_montgomery(circuit, a1, b1);
        let a_sum = Fq6::add(circuit, a0, a1);
        let b_sum = Fq6::add(circuit, b0, b1);
        let product = Fq6::mul_montgomery(circuit, &a_sum, &b_sum);
        let diagonal = Fq6::add(circuit, &a0b0, &a1b1);
        let high = Fq6::mul_by_nonresidue(circuit, &a1b1);
        Self([
            Fq6::add(circuit, &a0b0, &high),
            Fq6::sub(circuit, &product, &diagonal),
        ])
    }

    /// Multiply by c0 + c1·v + c4·v·w, the M-type line shape in Montgomery form.
    pub fn mul_by_014_montgomery(
        circuit: &mut impl CircuitContext,
        a: &Self,
        c0: &Fq2,
        c1: &Fq2,
        c4: &Fq2,
    ) -> Self {
        Self::mul_by_014_with(circuit, a, c1, c4, |ctx, x, y| {
            Fq6::mul_by_01_montgomery(ctx, x, c0, y)
        })
    }

    /// As in [`Self::mul_by_014_montgomery`], with a host c0 encoded by [`Fq2::as_montgomery`].
    pub fn mul_by_014_constant0_montgomery(
        circuit: &mut impl CircuitContext,
        a: &Self,
        c0: &NativeFq2,
        c1: &Fq2,
        c4: &Fq2,
    ) -> Self {
        Self::mul_by_014_with(circuit, a, c1, c4, |ctx, x, y| {
            Fq6::mul_by_01_constant0_montgomery(ctx, x, c0, y)
        })
    }

    // As in ark_ff's Fp12::mul_by_014, the two 01 products share c0.
    fn mul_by_014_with<C: CircuitContext>(
        circuit: &mut C,
        a: &Self,
        c1: &Fq2,
        c4: &Fq2,
        mul_by_01: impl Fn(&mut C, &Fq6, &Fq2) -> Fq6,
    ) -> Self {
        let [a0, a1] = &a.0;
        let low = mul_by_01(circuit, a0, c1);
        let high = Fq6::mul_by_1_montgomery(circuit, a1, c4);
        let a_sum = Fq6::add(circuit, a0, a1);
        let c_sum = Fq2::add(circuit, c1, c4);
        let product = mul_by_01(circuit, &a_sum, &c_sum);
        let diagonal = Fq6::add(circuit, &low, &high);
        let reduced = Fq6::mul_by_nonresidue(circuit, &high);
        Self([
            Fq6::add(circuit, &low, &reduced),
            Fq6::sub(circuit, &product, &diagonal),
        ])
    }

    #[component]
    pub fn square_montgomery(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let [a0, a1] = &a.0;
        // (a0 + a1)(a0 + v·a1) − (1 + v)·a0·a1 = a0² + v·a1².
        let sum = Fq6::add(circuit, a0, a1);
        let high = Fq6::mul_by_nonresidue(circuit, a1);
        let weighted = Fq6::add(circuit, a0, &high);
        let product = Fq6::mul_montgomery(circuit, &sum, &weighted);
        let cross = Fq6::mul_montgomery(circuit, a0, a1);
        let high_cross = Fq6::mul_by_nonresidue(circuit, &cross);
        let correction = Fq6::add(circuit, &cross, &high_cross);
        Self([
            Fq6::sub(circuit, &product, &correction),
            Fq6::double(circuit, &cross),
        ])
    }

    // Square x + y·s with s² = ξ using two Fq2 products.
    fn square_pair(circuit: &mut impl CircuitContext, x: &Fq2, y: &Fq2) -> [Fq2; 2] {
        let xy = Fq2::mul_montgomery(circuit, x, y);
        let sum = Fq2::add(circuit, x, y);
        let high = Fq2::mul_by_nonresidue(circuit, y);
        let weighted = Fq2::add(circuit, x, &high);
        let product = Fq2::mul_montgomery(circuit, &sum, &weighted);
        let high_xy = Fq2::mul_by_nonresidue(circuit, &xy);
        let correction = Fq2::add(circuit, &xy, &high_xy);
        [
            Fq2::sub(circuit, &product, &correction),
            Fq2::double(circuit, &xy),
        ]
    }

    /// Granger–Scott squaring as in ark_ff's Fp12::cyclotomic_square_in_place.
    /// Callers must establish cyclotomic subgroup membership before using this formula.
    #[component]
    pub fn cyclotomic_square_montgomery(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let [r0, r4, r3] = &a.0[0].0;
        let [r2, r1, r5] = &a.0[1].0;
        let [t0, t1] = Self::square_pair(circuit, r0, r1);
        let [t2, t3] = Self::square_pair(circuit, r2, r3);
        let [t4, t5] = Self::square_pair(circuit, r4, r5);
        let high = Fq2::mul_by_nonresidue(circuit, &t5);

        // c0 uses 3t − 2r and c1 uses 3t + 2r in the original wire order.
        let c0 = [(t0, r0), (t2, r4), (t4, r3)].map(|(t, r)| {
            let diff = Fq2::sub(circuit, &t, r);
            let twice = Fq2::double(circuit, &diff);
            Fq2::add(circuit, &t, &twice)
        });
        let c1 = [(high, r2), (t1, r1), (t3, r5)].map(|(t, r)| {
            let sum = Fq2::add(circuit, &t, r);
            let twice = Fq2::double(circuit, &sum);
            Fq2::add(circuit, &t, &twice)
        });
        Self([Fq6(c0), Fq6(c1)])
    }

    fn checked_denominator(circuit: &mut impl CircuitContext, mut norm: Fq6) -> (Fq6, WireId) {
        let bits = BigIntWires::from_bits(norm.to_wires_vec());
        let zero = bigint::equal_zero(circuit, &bits);
        let valid = circuit.issue_wire();
        circuit.add_gate(Gate::not(zero, valid));

        // When the whole norm is zero, replacing its constant term gives Montgomery one.
        let constant = &mut norm.0[0].0[0];
        let one = Fq::montgomery_constant(1u8.into());
        *constant = Fq::select(circuit, constant, &one, valid);
        (norm, valid)
    }

    /// Return the Montgomery inverse and a nonzero flag. For zero, the flag is
    /// false and callers must discard the result.
    pub fn inverse_montgomery(circuit: &mut impl CircuitContext, a: &Self) -> (Self, WireId) {
        let [a0, a1] = &a.0;
        // The norm a0² − v·a1² is zero exactly when a is zero.
        let a0_squared = Fq6::square_montgomery(circuit, a0);
        let a1_squared = Fq6::square_montgomery(circuit, a1);
        let high = Fq6::mul_by_nonresidue(circuit, &a1_squared);
        let norm = Fq6::sub(circuit, &a0_squared, &high);
        let (denominator, valid) = Self::checked_denominator(circuit, norm);
        let scale = Fq6::inverse_montgomery(circuit, &denominator);
        let conjugate = Self::conjugate(circuit, a);
        let inverse = Self(
            conjugate
                .0
                .each_ref()
                .map(|c| Fq6::mul_montgomery(circuit, c, &scale)),
        );
        (inverse, valid)
    }
}

#[cfg(test)]
mod tests {
    use ark_bls12_381::{Fq as NativeFq, Fq6 as NativeFq6};
    use ark_ff::{
        AdditiveGroup, BigInteger, CyclotomicMultSubgroup, Field, PrimeField, UniformRand,
    };
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;
    use crate::{circuit::CircuitBuilder, gadgets::bigint::BigUint};

    fn coefficients(x: NativeFq12) -> impl Iterator<Item = NativeFq> {
        [x.c0, x.c1]
            .into_iter()
            .flat_map(|c| [c.c0, c.c1, c.c2])
            .flat_map(|c| [c.c0, c.c1])
    }

    #[test]
    fn exact_width_and_coefficient_order() {
        assert_eq!(Fq12::ARITY, 4572);
        let ids: Vec<_> = (2..4575).map(WireId).collect();
        assert!(Fq12::from_wires(&ids[..4571]).is_none());
        assert!(Fq12::from_wires(&ids).is_none());
        let value = Fq12::from_wires(&ids[..4572]).unwrap();
        assert_eq!(value.0[0].to_wires_vec(), ids[..2286]);
        assert_eq!(value.0[1].to_wires_vec(), ids[2286..4572]);
        assert_eq!(value.to_wires_vec(), ids[..4572]);
        let mut next = ids[1..].iter().copied();
        let copy = WiresObject::clone_from(&value, &mut || next.next().unwrap());
        assert_eq!(copy.to_wires_vec(), ids[1..]);

        let x = NativeFq12::rand(&mut ChaCha20Rng::seed_from_u64(42));
        let bits = Fq12::to_bits(x);
        for (actual, c) in bits.chunks_exact(381).zip(coefficients(x)) {
            assert_eq!(actual, &c.into_bigint().to_bits_le()[..381]);
        }
        assert_eq!(Fq12::from_bits(&bits), Some(x));
        assert_eq!(Fq12::from_bits(&bits[..4571]), None);
        assert_eq!(Fq12::from_bits(&[false; 4573]), None);
        for offset in (0..4572).step_by(381) {
            let mut invalid = bits;
            invalid[offset..offset + 381].copy_from_slice(&NativeFq::MODULUS.to_bits_le()[..381]);
            assert_eq!(Fq12::from_bits(&invalid), None);
        }
    }

    fn encoded(x: NativeFq12) -> [bool; 4572] {
        let residue = Fq12::as_montgomery(x);
        assert_eq!(Fq12::from_montgomery(residue), x);
        Fq12::to_bits(residue)
    }

    // Compare raw wires to each native coefficient times exactly one circuit radix.
    fn assert_montgomery(bits: &[bool], expected: &[NativeFq12]) {
        let r = NativeFq::from(BigUint::from(1u8) << 381usize);
        assert_eq!(bits.len(), 4572 * expected.len());
        let coeffs = expected.iter().copied().flat_map(coefficients);
        for (actual, c) in bits.chunks_exact(381).zip(coeffs) {
            assert_eq!(actual, &(c * r).into_bigint().to_bits_le()[..381]);
        }
    }

    #[test]
    fn streaming_arithmetic_matches_arkworks() {
        let mut rng = ChaCha20Rng::seed_from_u64(381);
        let w = NativeFq12::new(NativeFq6::ZERO, NativeFq6::ONE);
        for (x, y) in [
            (w, w),
            (NativeFq12::rand(&mut rng), NativeFq12::rand(&mut rng)),
        ] {
            let mut input = [false; 9144];
            input[..4572].copy_from_slice(&encoded(x));
            input[4572..].copy_from_slice(&encoded(y));
            let result =
                CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 32768, |ctx, wires| {
                    let a = Fq12::from_wires(&wires[..4572]).unwrap();
                    let b = Fq12::from_wires(&wires[4572..]).unwrap();
                    [
                        a.clone(),
                        Fq12::conjugate(ctx, &a),
                        Fq12::mul_montgomery(ctx, &a, &b),
                        Fq12::square_montgomery(ctx, &a),
                    ]
                    .iter()
                    .flat_map(Fq12::to_wires_vec)
                    .collect()
                });
            let mut conjugate = x;
            conjugate.conjugate_in_place();
            assert_montgomery(&result.output_value, &[x, conjugate, x * y, x.square()]);
        }
    }

    #[test]
    fn sparse_products_match_dense() {
        let mut rng = ChaCha20Rng::seed_from_u64(381);
        let x = NativeFq12::rand(&mut rng);
        let (zero, one) = (NativeFq2::ZERO, NativeFq2::ONE);
        let alternate = NativeFq2::rand(&mut rng);
        let second = Fq2::as_montgomery(alternate);
        for [c0, c1, c4] in [
            [zero, zero, zero],
            [one, zero, zero],
            [zero, one, zero],
            [zero, zero, one],
            std::array::from_fn(|_| NativeFq2::rand(&mut rng)),
        ] {
            let line =
                |c| NativeFq12::new(NativeFq6::new(c, c1, zero), NativeFq6::new(zero, c4, zero));
            let y = line(c0);
            let constant = Fq2::as_montgomery(c0);
            let mut input = [false; 9144];
            input[..4572].copy_from_slice(&encoded(x));
            input[4572..].copy_from_slice(&encoded(y));
            let result =
                CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 65536, |ctx, wires| {
                    let a = Fq12::from_wires(&wires[..4572]).unwrap();
                    let b = Fq12::from_wires(&wires[4572..]).unwrap();
                    let [b0, b1, _] = &b.0[0].0;
                    let b4 = &b.0[1].0[1];
                    [
                        Fq12::mul_by_014_montgomery(ctx, &a, b0, b1, b4),
                        Fq12::mul_by_014_constant0_montgomery(ctx, &a, &constant, b1, b4),
                        Fq12::mul_by_014_constant0_montgomery(ctx, &a, &second, b1, b4),
                        Fq12::mul_montgomery(ctx, &a, &b),
                    ]
                    .iter()
                    .flat_map(Fq12::to_wires_vec)
                    .collect()
                });
            assert_montgomery(
                &result.output_value,
                &[x * y, x * y, x * line(alternate), x * y],
            );
        }
    }

    #[test]
    fn frobenius_powers_wrap_after_twelve() {
        let x = NativeFq12::rand(&mut ChaCha20Rng::seed_from_u64(381));
        let powers = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 1];
        let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
            encoded(x),
            powers.len() * Fq12::N_BITS,
            |ctx, wires| {
                let a = Fq12::from_wires(wires).unwrap();
                powers
                    .into_iter()
                    .flat_map(|i| Fq12::frobenius_montgomery(ctx, &a, i).to_wires_vec())
                    .collect()
            },
        );
        assert_montgomery(&result.output_value, &powers.map(|i| x.frobenius_map(i)));
    }

    #[test]
    fn cyclotomic_squares_match_dense_and_native() {
        let p = BigUint::from(NativeFq::MODULUS);
        let exponent = (p.pow(6) - 1u8) * (p.pow(2) + 1u8);
        let order = p.pow(4) - p.pow(2) + 1u8;
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        for _ in 0..2 {
            let x = NativeFq12::rand(&mut rng).pow(exponent.to_u64_digits());
            assert_ne!(x, NativeFq12::ONE);
            assert_eq!(x.pow(order.to_u64_digits()), NativeFq12::ONE);
            assert_eq!(x.cyclotomic_square(), x.square());
            let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
                encoded(x),
                32768,
                |ctx, wires| {
                    let a = Fq12::from_wires(wires).unwrap();
                    [
                        Fq12::cyclotomic_square_montgomery(ctx, &a),
                        Fq12::square_montgomery(ctx, &a),
                    ]
                    .iter()
                    .flat_map(Fq12::to_wires_vec)
                    .collect()
                },
            );
            assert_montgomery(&result.output_value, &[x.square(); 2]);
        }
    }

    #[test]
    fn denominator_substitutes_one_only_for_zero() {
        let mut high = [false; 2286];
        high[2285] = true;
        let one = Fq6::to_bits(Fq6::as_montgomery(NativeFq6::ONE));
        for (input, expected, valid) in [([false; 2286], one, false), (high, high, true)] {
            let result =
                CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 8192, |ctx, wires| {
                    let norm = Fq6::from_wires(wires).unwrap();
                    let (safe, ok) = Fq12::checked_denominator(ctx, norm);
                    let mut output = safe.to_wires_vec();
                    output.push(ok);
                    output
                });
            let (denominator, flag) = result.output_value.split_at(2286);
            assert_eq!(denominator, expected);
            assert_eq!(flag, [valid]);
        }
    }

    #[test]
    fn checked_inverse_matches_arkworks() {
        let dense = NativeFq12::rand(&mut ChaCha20Rng::seed_from_u64(42));
        for x in [NativeFq12::ZERO, dense] {
            let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
                encoded(x),
                32768,
                |ctx, wires| {
                    let a = Fq12::from_wires(wires).unwrap();
                    let (inverse, valid) = Fq12::inverse_montgomery(ctx, &a);
                    let mut output = inverse.to_wires_vec();
                    output.push(valid);
                    output
                },
            );
            let (inverse, flag) = result.output_value.split_at(4572);
            let expected = x.inverse();
            assert_eq!(flag, [expected.is_some()]);
            if let Some(value) = expected {
                assert_montgomery(inverse, &[value]);
            }
        }
    }
}
