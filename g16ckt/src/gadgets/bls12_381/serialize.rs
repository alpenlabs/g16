use ark_bls12_381::{Fq as NativeFq, g1};
use ark_ec::short_weierstrass::SWCurveConfig;
use ark_ff::{Field, PrimeField};

use super::{Fq, G1Projective};
use crate::{
    CircuitContext, Gate, WireId,
    circuit::{FromWires, WiresArity, WiresObject},
    component,
    gadgets::bigint::{self, BigIntWires},
};

/// Point encoding used by ark-bls12-381 0.5.
#[derive(Clone, Copy, Debug)]
pub enum ProofEncoding {
    ZcashCompressed,
}

/// Use the point only when `is_valid` is true. Subgroup membership is separate.
#[derive(Clone, Debug)]
pub struct DecompressedG1Wires {
    pub point: G1Projective,
    pub is_valid: WireId,
}

impl WiresArity for DecompressedG1Wires {
    const ARITY: usize = G1Projective::N_BITS + 1;
}

impl WiresObject for DecompressedG1Wires {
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

impl FromWires for DecompressedG1Wires {
    fn from_wires(wires: &[WireId]) -> Option<Self> {
        let (&is_valid, point) = wires.split_last()?;
        Some(Self {
            point: G1Projective::from_wires(point)?,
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

// As in ark-bls12-381's read_g1_compressed, the first byte holds the
// compression, infinity and sort flags. Proof points must be finite.
fn parse_first_coordinate(
    circuit: &mut impl CircuitContext,
    bits: &[WireId; 384],
) -> (Fq, WireId, WireId) {
    let [compressed, infinity, sort] = [bits[7], bits[6], bits[5]];
    let flags_ok = circuit.issue_wire();
    circuit.add_gate(Gate::nimp(compressed, infinity, flags_ok));

    // Reverse byte order only. The top three bits are flags, leaving 381 bits.
    let raw = BigIntWires::from_bits(bits.rchunks_exact(8).flatten().copied().take(Fq::N_BITS));
    let canonical = bigint::less_than_constant(circuit, &raw, &NativeFq::MODULUS.into());
    let valid = circuit.issue_wire();
    circuit.add_gate(Gate::and(flags_ok, canonical, valid));
    // Keep invalid coordinates out of field arithmetic without losing the flag.
    let safe = bigint::self_or_zero(circuit, &raw, valid);
    (Fq::from_wires(&safe.bits).unwrap(), sort, valid)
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

    // Compare y and −y in standard form as required by the sort bit.
    let standard = Fq::from_montgomery_wires(circuit, &root);
    let negative = Fq::neg(circuit, &standard);
    let larger = bigint::greater_than(
        circuit,
        &BigIntWires::from_bits(standard.to_wires_vec()),
        &BigIntWires::from_bits(negative.to_wires_vec()),
    );
    let [flip, is_valid] = std::array::from_fn(|_| circuit.issue_wire());
    circuit.add_gate(Gate::xor(larger, sort, flip));
    circuit.add_gate(Gate::and(encoding_ok, has_root, is_valid));
    let other = Fq::neg(circuit, &root);
    let y = Fq::select(circuit, &other, &root, flip);
    let z = Fq::montgomery_constant(NativeFq::ONE);
    DecompressedG1Wires {
        point: G1Projective { x, y, z },
        is_valid,
    }
}

#[cfg(test)]
mod tests {
    use ark_bls12_381::G1Affine;
    use ark_ec::AffineRepr;
    use ark_ff::{AdditiveGroup, BigInteger};
    use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};

    use super::*;
    use crate::{circuit::CircuitBuilder, gadgets::bigint::BigUint};

    fn bits(bytes: [u8; 48]) -> [bool; 384] {
        std::array::from_fn(|i| bytes[i / 8] & (1 << (i % 8)) != 0)
    }

    fn encode(p: G1Affine) -> [u8; 48] {
        let mut bytes = [0u8; 48];
        p.serialize_compressed(&mut bytes[..]).unwrap();
        bytes
    }

    #[test]
    fn decompressed_wires_end_with_the_validity_flag() {
        assert_eq!(DecompressedG1Wires::ARITY, 1144);
        let ids: Vec<_> = (2..1147).map(WireId).collect();
        assert!(DecompressedG1Wires::from_wires(&ids[..1143]).is_none());
        assert!(DecompressedG1Wires::from_wires(&ids).is_none());
        let decoded = DecompressedG1Wires::from_wires(&ids[..1144]).unwrap();
        assert_eq!(decoded.point.to_wires_vec(), ids[..1143]);
        assert_eq!(decoded.is_valid, ids[1143]);
        assert_eq!(decoded.to_wires_vec(), ids[..1144]);
        let mut next = ids[1..].iter().copied();
        let copy = WiresObject::clone_from(&decoded, &mut || next.next().unwrap());
        assert_eq!(copy.to_wires_vec(), ids[1..]);
    }

    #[test]
    fn first_coordinate_checks_all_eight_flag_patterns() {
        let x = -NativeFq::ONE;
        for flags in 0..8 {
            let mut bytes: [u8; 48] = x.into_bigint().to_bytes_be().try_into().unwrap();
            bytes[0] |= flags << 5;
            let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
                bits(bytes),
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
            bits(bytes),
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
}
