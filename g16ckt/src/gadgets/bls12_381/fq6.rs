use ark_bls12_381::Fq6Config;
use ark_ff::Fp6Config;

use super::Fq2;
use crate::{
    CircuitContext, WireId,
    ark::bls12_381::{Fq2 as NativeFq2, Fq6 as NativeFq6},
    circuit::{FromWires, WiresArity, WiresObject},
    component,
};

/// BLS12-381 cubic extension c0 + c1·v + c2·v² with v³ = ξ = 1 + u.
/// Wire construction checks width only. Each Fq2 coefficient must be canonical
/// and use the same representation, in order c0, c1, c2.
#[derive(Clone, Debug)]
pub struct Fq6(pub [Fq2; 3]);

impl WiresArity for Fq6 {
    const ARITY: usize = Self::N_BITS;
}

impl WiresObject for Fq6 {
    fn to_wires_vec(&self) -> Vec<WireId> {
        self.0.iter().flat_map(Fq2::to_wires_vec).collect()
    }

    fn clone_from(&self, wire_gen: &mut impl FnMut() -> WireId) -> Self {
        Self(
            self.0
                .each_ref()
                .map(|c| WiresObject::clone_from(c, wire_gen)),
        )
    }
}

impl FromWires for Fq6 {
    fn from_wires(wires: &[WireId]) -> Option<Self> {
        let (c0, rest) = wires.split_at_checked(Fq2::N_BITS)?;
        let (c1, c2) = rest.split_at_checked(Fq2::N_BITS)?;
        Some(Self([
            Fq2::from_wires(c0)?,
            Fq2::from_wires(c1)?,
            Fq2::from_wires(c2)?,
        ]))
    }
}

impl Fq6 {
    pub const N_BITS: usize = 3 * Fq2::N_BITS;

    /// Encode all three native coefficients in wire order on the host.
    pub fn to_bits(value: NativeFq6) -> [bool; Self::N_BITS] {
        let mut bits = [false; Self::N_BITS];
        for (chunk, c) in bits
            .chunks_exact_mut(Fq2::N_BITS)
            .zip([value.c0, value.c1, value.c2])
        {
            chunk.copy_from_slice(&Fq2::to_bits(c));
        }
        bits
    }

    /// Decode on the host, rejecting wrong widths and noncanonical coefficients.
    pub fn from_bits(bits: &[bool]) -> Option<NativeFq6> {
        let (c0, rest) = bits.split_at_checked(Fq2::N_BITS)?;
        let (c1, c2) = rest.split_at_checked(Fq2::N_BITS)?;
        Some(NativeFq6::new(
            Fq2::from_bits(c0)?,
            Fq2::from_bits(c1)?,
            Fq2::from_bits(c2)?,
        ))
    }

    pub fn as_montgomery(a: NativeFq6) -> NativeFq6 {
        NativeFq6::new(
            Fq2::as_montgomery(a.c0),
            Fq2::as_montgomery(a.c1),
            Fq2::as_montgomery(a.c2),
        )
    }

    pub fn from_montgomery(a: NativeFq6) -> NativeFq6 {
        NativeFq6::new(
            Fq2::from_montgomery(a.c0),
            Fq2::from_montgomery(a.c1),
            Fq2::from_montgomery(a.c2),
        )
    }

    pub fn add(circuit: &mut impl CircuitContext, a: &Self, b: &Self) -> Self {
        Self(std::array::from_fn(|i| Fq2::add(circuit, &a.0[i], &b.0[i])))
    }

    pub fn sub(circuit: &mut impl CircuitContext, a: &Self, b: &Self) -> Self {
        Self(std::array::from_fn(|i| Fq2::sub(circuit, &a.0[i], &b.0[i])))
    }

    pub fn neg(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        Self(a.0.each_ref().map(|c| Fq2::neg(circuit, c)))
    }

    pub(super) fn double(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        Self(a.0.each_ref().map(|c| Fq2::double(circuit, c)))
    }

    /// Multiply by the Fq12 tower nonresidue v, reducing v³ to ξ.
    pub fn mul_by_nonresidue(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let [a0, a1, a2] = &a.0;
        Self([Fq2::mul_by_nonresidue(circuit, a2), a0.clone(), a1.clone()])
    }

    /// Multiply by c1·v in Montgomery form.
    pub fn mul_by_1_montgomery(circuit: &mut impl CircuitContext, a: &Self, c1: &Fq2) -> Self {
        let scaled = Self(a.0.each_ref().map(|c| Fq2::mul_montgomery(circuit, c, c1)));
        Self::mul_by_nonresidue(circuit, &scaled)
    }

    /// Multiply by c0 + c1·v in Montgomery form using five Fq2 products.
    pub fn mul_by_01_montgomery(
        circuit: &mut impl CircuitContext,
        a: &Self,
        c0: &Fq2,
        c1: &Fq2,
    ) -> Self {
        let a0c0 = Fq2::mul_montgomery(circuit, &a.0[0], c0);
        let a2c0 = Fq2::mul_montgomery(circuit, &a.0[2], c0);
        let sum = Fq2::add(circuit, c0, c1);
        Self::finish_mul_by_01(circuit, a, c1, &sum, &a0c0, &a2c0)
    }

    /// As in [`Self::mul_by_01_montgomery`], with a host c0 encoded by [`Fq2::as_montgomery`].
    pub fn mul_by_01_constant0_montgomery(
        circuit: &mut impl CircuitContext,
        a: &Self,
        c0: &NativeFq2,
        c1: &Fq2,
    ) -> Self {
        let a0c0 = Fq2::mul_by_constant_montgomery(circuit, &a.0[0], c0);
        let a2c0 = Fq2::mul_by_constant_montgomery(circuit, &a.0[2], c0);
        let sum = Fq2::add_constant(circuit, c1, c0);
        Self::finish_mul_by_01(circuit, a, c1, &sum, &a0c0, &a2c0)
    }

    fn finish_mul_by_01(
        circuit: &mut impl CircuitContext,
        a: &Self,
        c1: &Fq2,
        c0_plus_c1: &Fq2,
        a0c0: &Fq2,
        a2c0: &Fq2,
    ) -> Self {
        let [a0, a1, a2] = &a.0;
        let a1c1 = Fq2::mul_montgomery(circuit, a1, c1);
        let a2c1 = Fq2::mul_montgomery(circuit, a2, c1);
        let high = Fq2::mul_by_nonresidue(circuit, &a2c1);
        // Recover a0·c1 + a1·c0 from (a0 + a1)(c0 + c1).
        let sum = Fq2::add(circuit, a0, a1);
        let product = Fq2::mul_montgomery(circuit, &sum, c0_plus_c1);
        let diagonal = Fq2::add(circuit, a0c0, &a1c1);
        Self([
            Fq2::add(circuit, a0c0, &high),
            Fq2::sub(circuit, &product, &diagonal),
            Fq2::add(circuit, a2c0, &a1c1),
        ])
    }

    /// Apply p^power to each coefficient, then scale v and v² using the arkworks table.
    pub fn frobenius_montgomery(circuit: &mut impl CircuitContext, a: &Self, power: usize) -> Self {
        let i = power % Fq6Config::FROBENIUS_COEFF_FP6_C1.len();
        let [c0, c1, c2] =
            a.0.each_ref()
                .map(|c| Fq2::frobenius_montgomery(circuit, c, i));
        let v = Fq2::as_montgomery(Fq6Config::FROBENIUS_COEFF_FP6_C1[i]);
        let v2 = Fq2::as_montgomery(Fq6Config::FROBENIUS_COEFF_FP6_C2[i]);
        Self([
            c0,
            Fq2::mul_by_constant_montgomery(circuit, &c1, &v),
            Fq2::mul_by_constant_montgomery(circuit, &c2, &v2),
        ])
    }

    // Evaluate a(t) at 1, −1 and 2. The values at zero and infinity are a0 and a2.
    fn evaluate(circuit: &mut impl CircuitContext, a: &Self) -> [Fq2; 3] {
        let [a0, a1, a2] = &a.0;
        let even = Fq2::add(circuit, a0, a2);
        let twice = Fq2::double(circuit, a2);
        let inner = Fq2::add(circuit, a1, &twice);
        let twice_inner = Fq2::double(circuit, &inner);
        [
            Fq2::add(circuit, &even, a1),
            Fq2::sub(circuit, &even, a1),
            Fq2::add(circuit, a0, &twice_inner),
        ]
    }

    // Reduce a degree-four polynomial modulo v³ − ξ.
    fn reduce(circuit: &mut impl CircuitContext, [d0, d1, d2, d3, d4]: [Fq2; 5]) -> Self {
        let high3 = Fq2::mul_by_nonresidue(circuit, &d3);
        let high4 = Fq2::mul_by_nonresidue(circuit, &d4);
        Self([
            Fq2::add(circuit, &d0, &high3),
            Fq2::add(circuit, &d1, &high4),
            d2,
        ])
    }

    /// Multiply using five Fq2 products and polynomial interpolation.
    pub fn mul_montgomery(circuit: &mut impl CircuitContext, a: &Self, b: &Self) -> Self {
        let [a1, a_neg1, a2] = Self::evaluate(circuit, a);
        let [b1, b_neg1, b2] = Self::evaluate(circuit, b);
        let p0 = Fq2::mul_montgomery(circuit, &a.0[0], &b.0[0]);
        let p1 = Fq2::mul_montgomery(circuit, &a1, &b1);
        let p_neg1 = Fq2::mul_montgomery(circuit, &a_neg1, &b_neg1);
        let p2 = Fq2::mul_montgomery(circuit, &a2, &b2);
        let p_inf = Fq2::mul_montgomery(circuit, &a.0[2], &b.0[2]);

        // Interpolate six times the coefficients d0…d4 of p(t) = a(t)b(t).
        // 6d3 = p(2) − p(−1) − 3(p(1) − p(0)) − 12d4.
        let [d0, d4] = [&p0, &p_inf].map(|p| {
            let triple = Fq2::triple(circuit, p);
            Fq2::double(circuit, &triple)
        });
        let twice_d4 = Fq2::double(circuit, &d4);
        let diff = Fq2::sub(circuit, &p1, &p0);
        let adjustment = Fq2::triple(circuit, &diff);
        let d3 = Fq2::sub(circuit, &p2, &p_neg1);
        let d3 = Fq2::sub(circuit, &d3, &adjustment);
        let d3 = Fq2::sub(circuit, &d3, &twice_d4);
        let odd = Fq2::sub(circuit, &p1, &p_neg1);
        let odd = Fq2::triple(circuit, &odd);
        let d1 = Fq2::sub(circuit, &odd, &d3);
        let even = Fq2::add(circuit, &p1, &p_neg1);
        let even = Fq2::triple(circuit, &even);
        let d2 = Fq2::sub(circuit, &even, &d0);
        let d2 = Fq2::sub(circuit, &d2, &d4);

        let scaled = Self::reduce(circuit, [d0, d1, d2, d3, d4]);
        Self(scaled.0.each_ref().map(|c| Fq2::div6(circuit, c)))
    }

    pub fn square_montgomery(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let [a0, a1, a2] = &a.0;
        let d0 = Fq2::square_montgomery(circuit, a0);
        let d4 = Fq2::square_montgomery(circuit, a2);
        let product = Fq2::mul_montgomery(circuit, a1, a2);
        let d3 = Fq2::double(circuit, &product);
        // The average of a(1)² and a(−1)² is d0 + d2 + d4.
        let sum = Fq2::add(circuit, a0, a2);
        let plus = Fq2::add(circuit, &sum, a1);
        let minus = Fq2::sub(circuit, &sum, a1);
        let p1 = Fq2::square_montgomery(circuit, &plus);
        let p_neg1 = Fq2::square_montgomery(circuit, &minus);
        let both = Fq2::add(circuit, &p1, &p_neg1);
        let even = Fq2::half(circuit, &both);
        let odd = Fq2::sub(circuit, &p1, &even);
        let d1 = Fq2::sub(circuit, &odd, &d3);
        let d2 = Fq2::sub(circuit, &even, &d0);
        let d2 = Fq2::sub(circuit, &d2, &d4);
        Self::reduce(circuit, [d0, d1, d2, d3, d4])
    }

    /// Invert a nonzero Montgomery element via its norm, as in ark_ff's CubicExtField.
    /// Callers must establish nonzero separately. There is no validity wire.
    #[component]
    pub fn inverse_montgomery(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let [a0, a1, a2] = &a.0;
        let [s0, s1, s2] = a.0.each_ref().map(|c| Fq2::square_montgomery(circuit, c));
        let a0a1 = Fq2::mul_montgomery(circuit, a0, a1);
        let a0a2 = Fq2::mul_montgomery(circuit, a0, a2);
        let a1a2 = Fq2::mul_montgomery(circuit, a1, a2);
        let high = Fq2::mul_by_nonresidue(circuit, &a1a2);
        let high_square = Fq2::mul_by_nonresidue(circuit, &s2);
        let c0 = Fq2::sub(circuit, &s0, &high);
        let c1 = Fq2::sub(circuit, &high_square, &a0a1);
        let c2 = Fq2::sub(circuit, &s1, &a0a2);

        // a · (c0 + c1·v + c2·v²) = a0·c0 + ξ(a1·c2 + a2·c1) in Fq2.
        let t0 = Fq2::mul_montgomery(circuit, a0, &c0);
        let t1 = Fq2::mul_montgomery(circuit, a1, &c2);
        let t2 = Fq2::mul_montgomery(circuit, a2, &c1);
        let cross = Fq2::add(circuit, &t1, &t2);
        let high = Fq2::mul_by_nonresidue(circuit, &cross);
        let norm = Fq2::add(circuit, &t0, &high);
        let scale = Fq2::inverse_montgomery(circuit, &norm);
        Self(
            [c0, c1, c2]
                .each_ref()
                .map(|c| Fq2::mul_montgomery(circuit, c, &scale)),
        )
    }
}

#[cfg(test)]
mod tests {
    use ark_bls12_381::{Fq as NativeFq, Fq12Config};
    use ark_ff::{AdditiveGroup, BigInteger, Field, Fp12Config, PrimeField, UniformRand};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;
    use crate::{circuit::CircuitBuilder, gadgets::bigint::BigUint};

    fn coefficients(x: NativeFq6) -> [NativeFq; 6] {
        [x.c0.c0, x.c0.c1, x.c1.c0, x.c1.c1, x.c2.c0, x.c2.c1]
    }

    #[test]
    fn exact_width_and_coefficient_order() {
        assert_eq!(Fq6::ARITY, 2286);
        let ids: Vec<_> = (2..2289).map(WireId).collect();
        assert!(Fq6::from_wires(&ids[..2285]).is_none());
        assert!(Fq6::from_wires(&ids).is_none());
        let value = Fq6::from_wires(&ids[..2286]).unwrap();
        for (c, wires) in value.0.iter().zip(ids.chunks_exact(762)) {
            assert_eq!(c.to_wires_vec(), wires);
        }
        assert_eq!(value.to_wires_vec(), ids[..2286]);
        let mut next = ids[1..].iter().copied();
        let copy = WiresObject::clone_from(&value, &mut || next.next().unwrap());
        assert_eq!(copy.to_wires_vec(), ids[1..]);

        let x = NativeFq6::rand(&mut ChaCha20Rng::seed_from_u64(42));
        let bits = Fq6::to_bits(x);
        for (actual, c) in bits.chunks_exact(381).zip(coefficients(x)) {
            assert_eq!(actual, &c.into_bigint().to_bits_le()[..381]);
        }
        assert_eq!(Fq6::from_bits(&bits), Some(x));
        assert_eq!(Fq6::from_bits(&bits[..2285]), None);
        assert_eq!(Fq6::from_bits(&[false; 2287]), None);
        for offset in (0..2286).step_by(381) {
            let mut invalid = bits;
            invalid[offset..offset + 381].copy_from_slice(&NativeFq::MODULUS.to_bits_le()[..381]);
            assert_eq!(Fq6::from_bits(&invalid), None);
        }
    }

    fn encoded(x: NativeFq6) -> [bool; 2286] {
        let residue = Fq6::as_montgomery(x);
        assert_eq!(Fq6::from_montgomery(residue), x);
        Fq6::to_bits(residue)
    }

    // Compare raw wires before decoding so reduction cannot mask a noncanonical result.
    fn assert_montgomery(bits: &[bool], expected: &[NativeFq6]) {
        let r = NativeFq::from(BigUint::from(1u8) << 381usize);
        assert_eq!(bits.len(), 2286 * expected.len());
        let coeffs = expected.iter().copied().flat_map(coefficients);
        for (actual, c) in bits.chunks_exact(381).zip(coeffs) {
            assert_eq!(actual, &(c * r).into_bigint().to_bits_le()[..381]);
        }
    }

    #[test]
    fn streaming_arithmetic_matches_arkworks() {
        let mut rng = ChaCha20Rng::seed_from_u64(381);
        let v = Fq12Config::NONRESIDUE;
        for (x, y) in [
            (NativeFq6::ZERO, NativeFq6::ONE),
            (NativeFq6::ONE, v),
            (v, v.square()),
            (v.square(), v.square()),
            (NativeFq6::rand(&mut rng), NativeFq6::rand(&mut rng)),
        ] {
            let mut input = [false; 4572];
            input[..2286].copy_from_slice(&encoded(x));
            input[2286..].copy_from_slice(&encoded(y));
            let result =
                CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 32768, |ctx, wires| {
                    let a = Fq6::from_wires(&wires[..2286]).unwrap();
                    let b = Fq6::from_wires(&wires[2286..]).unwrap();
                    [
                        a.clone(),
                        Fq6::add(ctx, &a, &b),
                        Fq6::sub(ctx, &a, &b),
                        Fq6::neg(ctx, &a),
                        Fq6::mul_by_nonresidue(ctx, &a),
                        Fq6::mul_montgomery(ctx, &a, &b),
                        Fq6::square_montgomery(ctx, &a),
                    ]
                    .iter()
                    .flat_map(Fq6::to_wires_vec)
                    .collect()
                });
            assert_montgomery(
                &result.output_value,
                &[x, x + y, x - y, -x, x * v, x * y, x.square()],
            );
        }
    }

    #[test]
    fn sparse_products_match_dense() {
        let mut rng = ChaCha20Rng::seed_from_u64(381);
        let x = NativeFq6::rand(&mut rng);
        let (zero, one) = (NativeFq2::ZERO, NativeFq2::ONE);
        for (c0, c1) in [
            (zero, one),
            (one, zero),
            (NativeFq2::rand(&mut rng), NativeFq2::rand(&mut rng)),
        ] {
            let y = NativeFq6::new(c0, c1, zero);
            let constant = Fq2::as_montgomery(c0);
            let mut input = [false; 4572];
            input[..2286].copy_from_slice(&encoded(x));
            input[2286..].copy_from_slice(&encoded(y));
            let result =
                CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 32768, |ctx, wires| {
                    let a = Fq6::from_wires(&wires[..2286]).unwrap();
                    let b = Fq6::from_wires(&wires[2286..]).unwrap();
                    let [b0, b1, _] = &b.0;
                    [
                        Fq6::mul_by_1_montgomery(ctx, &a, b1),
                        Fq6::mul_by_01_montgomery(ctx, &a, b0, b1),
                        Fq6::mul_by_01_constant0_montgomery(ctx, &a, &constant, b1),
                        Fq6::mul_montgomery(ctx, &a, &b),
                    ]
                    .iter()
                    .flat_map(Fq6::to_wires_vec)
                    .collect()
                });
            let slot1 = NativeFq6::new(zero, c1, zero);
            assert_montgomery(&result.output_value, &[x * slot1, x * y, x * y, x * y]);
        }
    }

    #[test]
    fn frobenius_powers_wrap_after_six() {
        let x = NativeFq6::rand(&mut ChaCha20Rng::seed_from_u64(381));
        let powers = [0, 1, 2, 3, 4, 5, 6, 7, 1];
        let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
            encoded(x),
            32768,
            |ctx, wires| {
                let a = Fq6::from_wires(wires).unwrap();
                powers
                    .into_iter()
                    .flat_map(|i| Fq6::frobenius_montgomery(ctx, &a, i).to_wires_vec())
                    .collect()
            },
        );
        assert_montgomery(&result.output_value, &powers.map(|i| x.frobenius_map(i)));
    }

    #[test]
    fn nonzero_inverse_matches_arkworks() {
        let x = NativeFq6::rand(&mut ChaCha20Rng::seed_from_u64(42));
        let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
            encoded(x),
            32768,
            |ctx, wires| {
                let a = Fq6::from_wires(wires).unwrap();
                let inverse = Fq6::inverse_montgomery(ctx, &a);
                let product = Fq6::mul_montgomery(ctx, &a, &inverse);
                [inverse, product]
                    .iter()
                    .flat_map(Fq6::to_wires_vec)
                    .collect()
            },
        );
        assert_montgomery(
            &result.output_value,
            &[x.inverse().unwrap(), NativeFq6::ONE],
        );
    }
}
