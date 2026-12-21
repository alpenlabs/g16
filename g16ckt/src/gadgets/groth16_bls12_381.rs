//! Typed BLS12-381 proof inputs for the streaming circuit.

use ark_ec::PrimeGroup;
use ark_ff::PrimeField;

use crate::{
    CircuitContext, Gate, WireId,
    ark::bls12_381::{
        Fq as NativeFq, Fr as NativeFr, G1Projective as NativeG1, G2Projective as NativeG2,
    },
    circuit::{
        CircuitInput, CircuitMode, EncodeInput, FALSE_WIRE, FromWires, TRUE_WIRE, WiresObject,
    },
    gadgets::{
        bigint::{self, BigIntWires},
        bls12_381::{Fq, Fr, G1Projective, G2Projective},
    },
};

/// Public scalars followed by proof points A, B and C in Jacobian coordinates.
#[derive(Debug, Clone)]
pub struct Groth16VerifyInput {
    pub public: Vec<NativeFr>,
    pub a: NativeG1,
    pub b: NativeG2,
    pub c: NativeG1,
}

/// Ordinary little-endian scalars and Montgomery point coordinates.
/// Use [`Self::validate_and_normalize`] before consuming untrusted wires.
#[derive(Debug, Clone)]
pub struct Groth16VerifyInputWires {
    pub public: Vec<Fr>,
    pub a: G1Projective,
    pub b: G2Projective,
    pub c: G1Projective,
}

impl CircuitInput for Groth16VerifyInput {
    type WireRepr = Groth16VerifyInputWires;

    fn allocate(&self, issue: impl FnMut() -> WireId) -> Self::WireRepr {
        let n = self.public.len();
        let width = n * Fr::N_BITS + 2 * G1Projective::N_BITS + G2Projective::N_BITS;
        let ids: Vec<_> = std::iter::repeat_with(issue).take(width).collect();
        Self::WireRepr::from_wires(&ids, n).unwrap()
    }

    fn collect_wire_ids(repr: &Self::WireRepr) -> Vec<WireId> {
        repr.public
            .iter()
            .flat_map(Fr::to_wires_vec)
            .chain(repr.a.to_wires_vec())
            .chain(repr.b.to_wires_vec())
            .chain(repr.c.to_wires_vec())
            .collect()
    }
}

impl<M: CircuitMode<WireValue = bool>> EncodeInput<M> for Groth16VerifyInput {
    fn encode(&self, repr: &Self::WireRepr, cache: &mut M) {
        assert_eq!(self.public.len(), repr.public.len());
        let bits = self
            .public
            .iter()
            .flat_map(|&s| Fr::to_bits(s))
            .chain(G1Projective::to_montgomery_bits(&self.a))
            .chain(G2Projective::to_montgomery_bits(&self.b))
            .chain(G1Projective::to_montgomery_bits(&self.c));
        for (id, bit) in Self::collect_wire_ids(repr).into_iter().zip(bits) {
            cache.feed_wire(id, bit);
        }
    }
}

impl Groth16VerifyInputWires {
    /// Check the exact width for the expected number of public inputs.
    pub fn from_wires(wires: &[WireId], public_len: usize) -> Option<Self> {
        let (public, proof) = wires.split_at_checked(public_len.checked_mul(Fr::N_BITS)?)?;
        let (a, bc) = proof.split_at_checked(G1Projective::N_BITS)?;
        let (b, c) = bc.split_at_checked(G2Projective::N_BITS)?;
        Some(Self {
            public: public
                .chunks_exact(Fr::N_BITS)
                .map(Fr::from_wires)
                .collect::<Option<_>>()?,
            a: G1Projective::from_wires(a)?,
            b: G2Projective::from_wires(b)?,
            c: G1Projective::from_wires(c)?,
        })
    }

    // Check each raw integer before field arithmetic. Substitute zero for any
    // noncanonical value and retain its failure in the combined flag.
    fn checked_ranges(&self, circuit: &mut impl CircuitContext) -> (Self, WireId) {
        let mut wires = Groth16VerifyInput::collect_wire_ids(self);
        let (scalars, coordinates) = wires.split_at_mut(self.public.len() * Fr::N_BITS);
        let mut valid = TRUE_WIRE;
        for (bits, width, modulus) in [
            (scalars, Fr::N_BITS, NativeFr::MODULUS.into()),
            (coordinates, Fq::N_BITS, NativeFq::MODULUS.into()),
        ] {
            for chunk in bits.chunks_exact_mut(width) {
                let raw = BigIntWires::from_bits(chunk.iter().copied());
                let canonical = bigint::less_than_constant(circuit, &raw, &modulus);
                let next = circuit.issue_wire();
                circuit.add_gate(Gate::and(valid, canonical, next));
                valid = next;
                chunk.copy_from_slice(&bigint::self_or_zero(circuit, &raw, canonical).bits);
            }
        }
        (Self::from_wires(&wires, self.public.len()).unwrap(), valid)
    }

    /// Check canonical scalars and coordinates, curve equations and nonzero Z.
    /// Return affine Montgomery points with Z = 1. On failure substitute finite
    /// generators so subsequent arithmetic is defined. Callers must require the
    /// returned validity wire and check subgroup membership separately.
    pub fn validate_and_normalize(&self, circuit: &mut impl CircuitContext) -> (Self, WireId) {
        let (safe, mut valid) = self.checked_ranges(circuit);
        let (a, finite_a) = G1Projective::to_affine_montgomery(circuit, &safe.a);
        let (b, finite_b) = G2Projective::to_affine_montgomery(circuit, &safe.b);
        let (c, finite_c) = G1Projective::to_affine_montgomery(circuit, &safe.c);
        for check in [
            finite_a,
            finite_b,
            finite_c,
            G1Projective::satisfies_curve_equation(circuit, &safe.a),
            G2Projective::satisfies_curve_equation(circuit, &safe.b),
            G1Projective::satisfies_curve_equation(circuit, &safe.c),
        ] {
            let next = circuit.issue_wire();
            circuit.add_gate(Gate::and(valid, check, next));
            valid = next;
        }

        let constant = |bit| if bit { TRUE_WIRE } else { FALSE_WIRE };
        let g1 = G1Projective::from_wires(
            &G1Projective::to_montgomery_bits(&NativeG1::generator()).map(constant),
        )
        .unwrap();
        let g2 = G2Projective::from_wires(
            &G2Projective::to_montgomery_bits(&NativeG2::generator()).map(constant),
        )
        .unwrap();
        let normalized = Self {
            public: safe.public,
            a: G1Projective::select(circuit, &a, &g1, valid),
            b: G2Projective::select(circuit, &b, &g2, valid),
            c: G1Projective::select(circuit, &c, &g1, valid),
        };
        (normalized, valid)
    }
}

#[cfg(test)]
mod tests {
    use ark_bls12_381::Fq2 as NativeFq2;
    use ark_ec::CurveGroup;
    use ark_ff::{AdditiveGroup, BigInteger, Field};

    use super::*;
    use crate::{circuit::CircuitBuilder, gadgets::bigint::BigUint};

    const WIDTH: usize = 2 * 255 + 12 * 381;

    fn sample() -> Groth16VerifyInput {
        let g1 = NativeG1::generator().double().into_affine();
        let g2 = NativeG2::generator().double().into_affine();
        let c = -NativeG1::generator();
        let t = NativeFq::from(11u8);
        let z = NativeFq::from(5u8);
        let w = NativeFq2::new(3u8.into(), 7u8.into());
        Groth16VerifyInput {
            public: vec![NativeFr::ONE, -NativeFr::ONE],
            a: NativeG1::new_unchecked(g1.x * z.square(), g1.y * z.square() * z, z),
            b: NativeG2::new_unchecked(g2.x * w.square(), g2.y * w.square() * w, w),
            c: NativeG1::new_unchecked(c.x * t.square(), c.y * t.square() * t, t),
        }
    }

    fn expected(input: &Groth16VerifyInput) -> Vec<bool> {
        let Groth16VerifyInput { public, a, b, c } = input;
        let mut bits = Vec::new();
        for scalar in public {
            bits.extend_from_slice(&scalar.into_bigint().to_bits_le()[..255]);
        }
        let r = NativeFq::from(BigUint::from(1u8) << 381usize);
        for value in [
            a.x, a.y, a.z, b.x.c0, b.x.c1, b.y.c0, b.y.c1, b.z.c0, b.z.c1, c.x, c.y, c.z,
        ] {
            bits.extend_from_slice(&(value * r).into_bigint().to_bits_le()[..381]);
        }
        bits
    }

    #[test]
    fn typed_inputs_preserve_wire_order_and_exact_width() {
        let mut input = sample();
        for n in [2, 0] {
            input.public.truncate(n);
            let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
                input.clone(),
                8192,
                |_, wires| Groth16VerifyInput::collect_wire_ids(wires),
            );
            assert_eq!(result.output_value, expected(&input));
            let mut ids = result.output_wires_ids;
            let len = 12 * 381 + n * 255;
            assert_eq!(ids.len(), len);
            assert!(ids.windows(2).all(|pair| pair[0].0 + 1 == pair[1].0));
            assert!(Groth16VerifyInputWires::from_wires(&ids[..len - 1], n).is_none());
            assert!(Groth16VerifyInputWires::from_wires(&ids, n + 1).is_none());
            assert!(Groth16VerifyInputWires::from_wires(&ids, usize::MAX).is_none());
            ids.push(TRUE_WIRE);
            assert!(Groth16VerifyInputWires::from_wires(&ids, n).is_none());
        }
    }

    #[test]
    fn every_raw_scalar_and_coordinate_is_checked_before_arithmetic() {
        let run = |bits: [bool; WIDTH]| {
            CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(bits, 16384, |ctx, ids| {
                let wires = Groth16VerifyInputWires::from_wires(ids, 2).unwrap();
                let (safe, valid) = wires.checked_ranges(ctx);
                let mut result = Groth16VerifyInput::collect_wire_ids(&safe);
                result.push(valid);
                result
            })
            .output_value
        };
        let mut upper = [false; WIDTH];
        for chunk in upper[..510].chunks_mut(255) {
            chunk.copy_from_slice(&Fr::to_bits(-NativeFr::ONE));
        }
        for chunk in upper[510..].chunks_mut(381) {
            chunk.copy_from_slice(&Fq::to_bits(-NativeFq::ONE));
        }
        let result = run(upper);
        assert_eq!(result[..WIDTH], upper);
        assert!(result[WIDTH]);

        let mut offset = 0;
        for (count, width, modulus) in [
            (2, 255, NativeFr::MODULUS.to_bits_le()),
            (12, 381, NativeFq::MODULUS.to_bits_le()),
        ] {
            for _ in 0..count {
                let mut bits = upper;
                bits[offset..offset + width].copy_from_slice(&modulus[..width]);
                let result = run(bits);
                assert!(!result[WIDTH]);
                bits[offset..offset + width].fill(false);
                assert_eq!(result[..WIDTH], bits);
                offset += width;
            }
        }
    }

    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "run proof point normalization with --release"
    )]
    fn normalizes_finite_points_and_retains_all_validation_failures() {
        let run = |bits: Vec<bool>| {
            let raw: [bool; WIDTH] = bits.try_into().unwrap();
            CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(raw, 65536, |ctx, ids| {
                let wires = Groth16VerifyInputWires::from_wires(ids, 2).unwrap();
                let (normalized, valid) = wires.validate_and_normalize(ctx);
                let mut result = Groth16VerifyInput::collect_wire_ids(&normalized);
                result.push(valid);
                result
            })
            .output_value
        };
        let input = sample();
        let affine = Groth16VerifyInput {
            public: input.public.clone(),
            a: input.a.into_affine().into(),
            b: input.b.into_affine().into(),
            c: input.c.into_affine().into(),
        };
        let result = run(expected(&input));
        assert!(result[WIDTH]);
        assert_eq!(result[..WIDTH], expected(&affine));

        let fallback = Groth16VerifyInput {
            public: input.public.clone(),
            a: NativeG1::generator(),
            b: NativeG2::generator(),
            c: NativeG1::generator(),
        };
        for case in 0..6 {
            let mut invalid = input.clone();
            match case {
                0 => invalid.a.y = NativeFq::ZERO,
                1 => invalid.b.y = NativeFq2::ZERO,
                2 => invalid.c.y = NativeFq::ZERO,
                3 => invalid.a = NativeG1::ZERO,
                4 => invalid.b = NativeG2::ZERO,
                _ => invalid.c = NativeG1::ZERO,
            }
            let result = run(expected(&invalid));
            assert!(!result[WIDTH]);
            assert_eq!(result[..WIDTH], expected(&fallback));
        }

        // Both substitutions produce otherwise valid inputs. The point (0, 2)
        // is on the curve, independent of its subgroup membership.
        let mut bits = expected(&input);
        bits[..255].copy_from_slice(&NativeFr::MODULUS.to_bits_le()[..255]);
        assert!(!run(bits)[WIDTH]);
        let mut torsion = input;
        torsion.a = NativeG1::new_unchecked(NativeFq::ZERO, 2u8.into(), NativeFq::ONE);
        let mut bits = expected(&torsion);
        assert!(run(bits.clone())[WIDTH]);
        bits[510..891].copy_from_slice(&NativeFq::MODULUS.to_bits_le()[..381]);
        assert!(!run(bits)[WIDTH]);
    }
}
