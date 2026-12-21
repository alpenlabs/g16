use ark_bls12_381::{Fq as NativeFq, Fq2 as NativeFq2, g1, g2};
use ark_ec::short_weierstrass::SWCurveConfig;
use ark_ff::{AdditiveGroup, Field, PrimeField};

use super::{Fq, Fq2, G1Projective, G2Projective};
use crate::{
    CircuitContext, Gate, WireId,
    circuit::{FromWires, WiresArity, WiresObject},
    component,
    gadgets::{
        basic,
        bigint::{self, BigIntWires},
    },
};

/// Point encoding used by ark-bls12-381 0.5.
#[derive(Clone, Copy, Debug)]
pub enum ProofEncoding {
    ZcashCompressed,
}

pub type DecompressedG1Wires = DecompressedPoint<G1Projective>;
pub type DecompressedG2Wires = DecompressedPoint<G2Projective>;

/// Use the point only when `is_valid` is true. Subgroup membership is separate.
#[derive(Clone, Debug)]
pub struct DecompressedPoint<P> {
    pub point: P,
    pub is_valid: WireId,
}

impl<P: WiresArity> WiresArity for DecompressedPoint<P> {
    const ARITY: usize = P::ARITY + 1;
}

impl<P: WiresObject> WiresObject for DecompressedPoint<P> {
    fn to_wires_vec(&self) -> Vec<WireId> {
        let mut wires = self.point.to_wires_vec();
        wires.push(self.is_valid);
        wires
    }

    fn clone_from(&self, wire_gen: &mut impl FnMut() -> WireId) -> Self {
        Self {
            point: WiresObject::clone_from(&self.point, wire_gen),
            is_valid: wire_gen(),
        }
    }
}

impl<P: FromWires> FromWires for DecompressedPoint<P> {
    fn from_wires(wires: &[WireId]) -> Option<Self> {
        let (&is_valid, point) = wires.split_last()?;
        Some(Self {
            point: P::from_wires(point)?,
            is_valid,
        })
    }
}

impl G1Projective {
    /// Decode a finite proof point into Montgomery (x, y, 1). Supply the 48
    /// bytes in serialized order with the least significant bit of each byte
    /// first. Check the returned validity wire and subgroup membership separately.
    pub fn deserialize_checked(
        circuit: &mut impl CircuitContext,
        bits: [WireId; 384],
        encoding: ProofEncoding,
    ) -> DecompressedG1Wires {
        match encoding {
            ProofEncoding::ZcashCompressed => decode_g1(circuit, &bits),
        }
    }
}

impl G2Projective {
    /// Decode a finite G2 proof point into Montgomery (x, y, 1). The 96 bytes
    /// encode x.c1 then x.c0, with the least significant bit of each byte first.
    /// Check the returned validity wire and subgroup membership separately.
    pub fn deserialize_checked(
        circuit: &mut impl CircuitContext,
        bits: [WireId; 768],
        encoding: ProofEncoding,
    ) -> DecompressedG2Wires {
        match encoding {
            ProofEncoding::ZcashCompressed => decode_g2(circuit, &bits),
        }
    }
}

// As in ark-bls12-381's compressed readers, the first byte holds the
// compression, infinity and sort flags. Proof points must be finite.
fn parse_first_coordinate(
    circuit: &mut impl CircuitContext,
    bits: &[WireId; 384],
) -> (Fq, WireId, WireId) {
    let [compressed, infinity, sort] = [bits[7], bits[6], bits[5]];
    let flags_ok = circuit.issue_wire();
    circuit.add_gate(Gate::nimp(compressed, infinity, flags_ok));

    let (coordinate, valid) = parse_coordinate(circuit, bits, flags_ok);
    (coordinate, sort, valid)
}

fn parse_coordinate(
    circuit: &mut impl CircuitContext,
    bits: &[WireId; 384],
    prefix_ok: WireId,
) -> (Fq, WireId) {
    // Reverse byte order only. The caller checks the high three bits of the first byte.
    let raw = BigIntWires::from_bits(bits.rchunks_exact(8).flatten().copied().take(Fq::N_BITS));
    let canonical = bigint::less_than_constant(circuit, &raw, &NativeFq::MODULUS.into());
    let valid = circuit.issue_wire();
    circuit.add_gate(Gate::and(prefix_ok, canonical, valid));
    // Keep invalid coordinates out of field arithmetic without losing the flag.
    let safe = bigint::self_or_zero(circuit, &raw, valid);
    (Fq::from_wires(&safe.bits).unwrap(), valid)
}

fn sign_flip(circuit: &mut impl CircuitContext, coefficient: &Fq, sort: WireId) -> WireId {
    // Compare y and −y in standard form as required by the sort bit.
    let standard = Fq::from_montgomery_wires(circuit, coefficient);
    let negative = Fq::neg(circuit, &standard);
    let larger = bigint::greater_than(
        circuit,
        &BigIntWires::from_bits(standard.to_wires_vec()),
        &BigIntWires::from_bits(negative.to_wires_vec()),
    );
    let flip = circuit.issue_wire();
    circuit.add_gate(Gate::xor(larger, sort, flip));
    flip
}

#[component]
fn decode_g1(circuit: &mut impl CircuitContext, bits: &[WireId; 384]) -> DecompressedG1Wires {
    let (coordinate, sort, encoding_ok) = parse_first_coordinate(circuit, bits);
    let x = Fq::to_montgomery_wires(circuit, &coordinate);
    let square = Fq::square_montgomery(circuit, &x);
    let cube = Fq::mul_montgomery(circuit, &x, &square);
    let b = Fq::as_montgomery(g1::Config::COEFF_B);
    let rhs = Fq::add_constant(circuit, &cube, &b);
    let (root, has_root) = Fq::sqrt_montgomery(circuit, &rhs);

    let flip = sign_flip(circuit, &root, sort);
    let is_valid = circuit.issue_wire();
    circuit.add_gate(Gate::and(encoding_ok, has_root, is_valid));
    let other = Fq::neg(circuit, &root);
    let y = Fq::select(circuit, &other, &root, flip);
    let z = Fq::montgomery_constant(NativeFq::ONE);
    DecompressedG1Wires {
        point: G1Projective { x, y, z },
        is_valid,
    }
}

fn parse_g2_x(circuit: &mut impl CircuitContext, bits: &[WireId; 768]) -> (Fq2, WireId, WireId) {
    // ark-bls12-381 read_g2_compressed puts the flags on c1 only.
    let (first, second) = bits.split_at(384);
    let (c1, sort, c1_ok) = parse_first_coordinate(circuit, first.try_into().unwrap());
    let padding = BigIntWires::from_bits(second[5..8].iter().copied());
    let padding_ok = bigint::equal_zero(circuit, &padding);
    let (c0, c0_ok) = parse_coordinate(circuit, second.try_into().unwrap(), padding_ok);
    let valid = circuit.issue_wire();
    circuit.add_gate(Gate::and(c1_ok, c0_ok, valid));
    (Fq2([c0, c1]), sort, valid)
}

#[component]
fn decode_g2(circuit: &mut impl CircuitContext, bits: &[WireId; 768]) -> DecompressedG2Wires {
    let (coordinate, sort, encoding_ok) = parse_g2_x(circuit, bits);
    let x = Fq2(coordinate
        .0
        .each_ref()
        .map(|c| Fq::to_montgomery_wires(circuit, c)));
    let square = Fq2::square_montgomery(circuit, &x);
    let cube = Fq2::mul_montgomery(circuit, &x, &square);
    let b = Fq2::as_montgomery(g2::Config::COEFF_B);
    let rhs = Fq2::add_constant(circuit, &cube, &b);

    // Each path verifies its candidate by squaring. Select its flag with the same wire.
    let zero = Fq::montgomery_constant(NativeFq::ZERO);
    let real_rhs = Fq::equal(circuit, &rhs.0[1], &zero);
    let (real, real_ok) = Fq2::sqrt_c1_zero_montgomery(circuit, &rhs);
    let (general, general_ok) = Fq2::sqrt_general_montgomery(circuit, &rhs);
    let root = Fq2::select(circuit, &real, &general, real_rhs);
    let has_root = basic::selector(circuit, real_ok, general_ok, real_rhs);

    // ark_ff orders Fq2 by c1 first, falling back to c0 on a tie.
    let [c0, c1] = &root.0;
    let real_root = Fq::equal(circuit, c1, &zero);
    let coefficient = Fq::select(circuit, c0, c1, real_root);
    let flip = sign_flip(circuit, &coefficient, sort);
    let other = Fq2::neg(circuit, &root);
    let y = Fq2::select(circuit, &other, &root, flip);
    let z = Fq2::montgomery_constant(NativeFq2::ONE);
    let is_valid = circuit.issue_wire();
    circuit.add_gate(Gate::and(encoding_ok, has_root, is_valid));
    DecompressedG2Wires {
        point: G2Projective { x, y, z },
        is_valid,
    }
}

#[cfg(test)]
mod tests {
    use ark_bls12_381::{G1Affine, G2Affine};
    use ark_ec::{AffineRepr, CurveGroup};
    use ark_ff::BigInteger;
    use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};

    use super::*;
    use crate::{circuit::CircuitBuilder, gadgets::bigint::BigUint};

    fn bits<const N: usize>(bytes: &[u8]) -> [bool; N] {
        assert_eq!(bytes.len() * 8, N);
        std::array::from_fn(|i| bytes[i / 8] & (1 << (i % 8)) != 0)
    }

    fn encode(p: G1Affine) -> [u8; 48] {
        let mut bytes = [0u8; 48];
        p.serialize_compressed(&mut bytes[..]).unwrap();
        bytes
    }

    #[test]
    fn decompressed_wires_end_with_the_validity_flag() {
        fn check<P: FromWires + WiresArity>(width: usize) {
            assert_eq!(DecompressedPoint::<P>::ARITY, width + 1);
            let ids: Vec<_> = (2..width + 4).map(WireId).collect();
            assert!(DecompressedPoint::<P>::from_wires(&ids[..width]).is_none());
            assert!(DecompressedPoint::<P>::from_wires(&ids).is_none());
            let decoded = DecompressedPoint::<P>::from_wires(&ids[..=width]).unwrap();
            assert_eq!(decoded.point.to_wires_vec(), ids[..width]);
            assert_eq!(decoded.is_valid, ids[width]);
            assert_eq!(decoded.to_wires_vec(), ids[..=width]);
            let mut next = ids[1..].iter().copied();
            let copy = WiresObject::clone_from(&decoded, &mut || next.next().unwrap());
            assert_eq!(copy.to_wires_vec(), ids[1..]);
        }
        check::<G1Projective>(1143);
        check::<G2Projective>(2286);
    }

    #[test]
    fn first_coordinate_checks_all_eight_flag_patterns() {
        let x = -NativeFq::ONE;
        for flags in 0..8 {
            let mut bytes: [u8; 48] = x.into_bigint().to_bytes_be().try_into().unwrap();
            bytes[0] |= flags << 5;
            let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
                bits::<384>(&bytes),
                4096,
                |ctx, wires| {
                    let (x, sort, valid) = parse_first_coordinate(ctx, wires);
                    let mut output = x.to_wires_vec();
                    output.extend([sort, valid]);
                    output
                },
            );
            let (raw, status) = result.output_value.split_at(381);
            let valid = matches!(flags, 4 | 5);
            assert_eq!(status, [flags & 1 != 0, valid]);
            assert_eq!(
                Fq::from_bits(raw),
                Some(if valid { x } else { NativeFq::ZERO })
            );
        }
    }

    fn check_decoder(bytes: [u8; 48], expected: Option<G1Affine>) {
        let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
            bits::<384>(&bytes),
            32768,
            |ctx, wires| {
                G1Projective::deserialize_checked(ctx, *wires, ProofEncoding::ZcashCompressed)
                    .to_wires_vec()
            },
        );
        let (point, valid) = result.output_value.split_at(1143);
        assert_eq!(valid, [expected.is_some()]);
        if let Some(p) = expected {
            let r = NativeFq::from(BigUint::from(1u8) << 381usize);
            for (raw, coordinate) in point.chunks_exact(381).zip([p.x, p.y, NativeFq::ONE]) {
                assert_eq!(raw, &(coordinate * r).into_bigint().to_bits_le()[..381]);
            }
        }
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "run the full decoder with --release")]
    fn round_trip_and_sort_flip_match_arkworks() {
        let p = G1Affine::generator();
        let residue = Fq::as_montgomery(p.y);
        assert_ne!(p.y > -p.y, residue > -residue);
        let bytes = encode(p);
        let mut flipped = bytes;
        flipped[0] ^= 0x20;
        assert_eq!(flipped, encode(-p));
        for encoded in [bytes, flipped] {
            let expected = G1Affine::deserialize_compressed(&encoded[..]).unwrap();
            check_decoder(encoded, Some(expected));
        }
        // x = 0 has a root on the curve but outside the prime-order subgroup.
        let nonmember = G1Affine::new_unchecked(NativeFq::ZERO, 2u8.into());
        assert!(nonmember.is_on_curve());
        assert!(!nonmember.is_in_correct_subgroup_assuming_on_curve());
        check_decoder(encode(nonmember), Some(nonmember));
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "run the full decoder with --release")]
    fn rejects_invalid_flags_infinity_modulus_and_missing_root() {
        let mut uncompressed = encode(G1Affine::generator());
        uncompressed[0] &= !0x80;
        let infinity = encode(G1Affine::zero());
        let mut modulus: [u8; 48] = NativeFq::MODULUS.to_bytes_be().try_into().unwrap();
        modulus[0] |= 0x80;
        let mut no_root = [0u8; 48];
        no_root[0] = 0x80;
        no_root[47] = 1;
        assert!(G1Affine::get_point_from_x_unchecked(NativeFq::ONE, false).is_none());
        for bytes in [uncompressed, infinity, modulus, no_root] {
            check_decoder(bytes, None);
        }
    }

    fn encode_g2(p: G2Affine) -> [u8; 96] {
        let mut bytes = [0u8; 96];
        p.serialize_compressed(&mut bytes[..]).unwrap();
        bytes
    }

    fn check_g2_x(bytes: [u8; 96], expected: Option<NativeFq2>) {
        let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
            bits::<768>(&bytes),
            8192,
            |ctx, wires| {
                let (x, sort, valid) = parse_g2_x(ctx, wires);
                let mut output = x.to_wires_vec();
                output.extend([sort, valid]);
                output
            },
        );
        let (raw, status) = result.output_value.split_at(762);
        assert_eq!(status, [bytes[0] & 0x20 != 0, expected.is_some()]);
        if let Some(x) = expected {
            assert_eq!(Fq2::from_bits(raw), Some(x));
        }
    }

    #[test]
    fn g2_checks_each_bound_and_the_second_prefix() {
        let p = G2Affine::generator();
        let bytes = encode_g2(p);
        for flags in 0..8 {
            let mut input = bytes;
            input[0] = (input[0] & 0x1f) | (flags << 5);
            check_g2_x(input, matches!(flags, 4 | 5).then_some(p.x));
        }
        for offset in [0, 48] {
            let mut input = bytes;
            input[offset..offset + 48].copy_from_slice(&NativeFq::MODULUS.to_bytes_be());
            input[0] |= 0x80;
            check_g2_x(input, None);
            assert!(G2Affine::deserialize_compressed_unchecked(&input[..]).is_err());
        }
        for bit in 5..8 {
            let mut input = bytes;
            input[48] |= 1 << bit;
            check_g2_x(input, None);
            assert!(G2Affine::deserialize_compressed_unchecked(&input[..]).is_err());
        }
    }

    fn check_g2_decoder(bytes: [u8; 96], expected: Option<G2Affine>) {
        let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
            bits::<768>(&bytes),
            65536,
            |ctx, wires| {
                G2Projective::deserialize_checked(ctx, *wires, ProofEncoding::ZcashCompressed)
                    .to_wires_vec()
            },
        );
        let (point, valid) = result.output_value.split_at(2286);
        assert_eq!(valid, [expected.is_some()]);
        if let Some(p) = expected {
            let r = NativeFq::from(BigUint::from(1u8) << 381usize);
            let coefficients = [p.x, p.y, NativeFq2::ONE]
                .into_iter()
                .flat_map(|x| [x.c0, x.c1]);
            for (raw, coefficient) in point.chunks_exact(381).zip(coefficients) {
                assert_eq!(raw, &(coefficient * r).into_bigint().to_bits_le()[..381]);
            }
        }
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "run the full decoder with --release")]
    fn g2_sort_and_swapped_coefficients_match_arkworks() {
        let p = G2Affine::generator().into_group().double().into_affine();
        assert_ne!(p.y.c1 > -p.y.c1, p.y.c0 > -p.y.c0);
        let bytes = encode_g2(p);
        let mut flipped = bytes;
        flipped[0] ^= 0x20;
        assert_eq!(flipped, encode_g2(-p));
        for encoded in [bytes, flipped] {
            let expected = G2Affine::deserialize_compressed(&encoded[..]).unwrap();
            check_g2_decoder(encoded, Some(expected));
        }

        // Swap the field elements while keeping the flags on the first byte.
        let mut swapped = bytes;
        swapped[0] &= 0x1f;
        swapped.rotate_left(48);
        swapped[0] |= bytes[0] & 0xe0;
        assert!(G2Affine::deserialize_compressed_unchecked(&swapped[..]).is_err());
        check_g2_decoder(swapped, None);
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "run the full decoder with --release")]
    fn g2_real_rhs_supports_real_and_imaginary_roots() {
        // For x = ±a + 5u the imaginary part of x³ + b is 15a² − 121.
        // The real candidate rhs.c0^((p+1)/4) is larger than its negation,
        // so comparing only c1 would pick the wrong sign.
        let a = (NativeFq::from(121u8) / NativeFq::from(15u8))
            .sqrt()
            .unwrap();
        let mut real = 0;
        for c0 in [a, -a] {
            let x = NativeFq2::new(c0, 5u8.into());
            let rhs = x.square() * x + g2::Config::COEFF_B;
            assert_eq!(rhs.c1, NativeFq::ZERO);
            let p = G2Affine::get_point_from_x_unchecked(x, true).unwrap();
            assert_ne!(p.y.c0 == NativeFq::ZERO, p.y.c1 == NativeFq::ZERO);
            real += usize::from(p.y.c1 == NativeFq::ZERO);
            check_g2_decoder(encode_g2(p), Some(p));
        }
        assert_eq!(real, 1);
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "run the full decoder with --release")]
    fn g2_rejects_infinity_and_padding_even_with_a_valid_substitute() {
        check_g2_decoder(encode_g2(G2Affine::zero()), None);
        // x = u is valid, so masking the forbidden c0 bit alone would accept.
        let x = NativeFq2::new(NativeFq::ZERO, NativeFq::ONE);
        let p = G2Affine::get_point_from_x_unchecked(x, false).unwrap();
        let mut invalid = encode_g2(p);
        invalid[48] |= 0x80;
        check_g2_decoder(invalid, None);
    }
}
