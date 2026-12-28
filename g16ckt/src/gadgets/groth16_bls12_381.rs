//! Typed and compressed BLS12-381 Groth16 verification in the streaming circuit.

use ark_ec::{PrimeGroup, pairing::Pairing};
use ark_ff::PrimeField;
use ark_groth16::VerifyingKey;
use ark_relations::r1cs::SynthesisError;
use ark_serialize::CanonicalSerialize;

use crate::{
    CircuitContext, Gate, WireId,
    ark::bls12_381::{
        Bls12_381, Fq as NativeFq, Fr as NativeFr, G1Projective as NativeG1,
        G2Projective as NativeG2,
    },
    circuit::{
        CircuitInput, CircuitMode, EncodeInput, FALSE_WIRE, FromWires, OffCircuitParam, TRUE_WIRE,
        WiresObject,
    },
    component,
    gadgets::{
        bigint::{self, BigIntWires},
        bls12_381::{Fq, Fq12, Fr, G1Projective, G2Projective, ProofEncoding, pairing},
        hash::blake3::{InputMessageWires, U8, blake3_hash},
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
                valid = and(circuit, valid, canonical);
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
            valid = and(circuit, valid, check);
        }

        let normalized = Self {
            public: safe.public,
            a,
            b,
            c,
        };
        (normalized.or_generators(circuit, valid), valid)
    }

    // Guard both the on-curve precondition of subgroup checks and the
    // subgroup precondition of the Miller loop. Keep each failure flag.
    fn or_generators(self, circuit: &mut impl CircuitContext, valid: WireId) -> Self {
        let g1 = generator_g1();
        let g2 = G2Projective::from_wires(
            &G2Projective::to_montgomery_bits(&NativeG2::generator()).map(constant),
        )
        .unwrap();
        Self {
            public: self.public,
            a: G1Projective::select(circuit, &self.a, &g1, valid),
            b: G2Projective::select(circuit, &self.b, &g2, valid),
            c: G1Projective::select(circuit, &self.c, &g1, valid),
        }
    }

    // Enforce G1 subgroup membership on A and C for finite affine on-curve
    // proof points already guarded by `or_generators`. G2 subgroup membership
    // for B is checked inside `pairing_matches`.
    fn check_g1_subgroups(
        self,
        circuit: &mut impl CircuitContext,
        mut valid: WireId,
    ) -> (Self, WireId) {
        for member in [
            G1Projective::is_in_correct_subgroup_assuming_on_curve(circuit, &self.a),
            G1Projective::is_in_correct_subgroup_assuming_on_curve(circuit, &self.c),
        ] {
            valid = and(circuit, valid, member);
        }
        (self.or_generators(circuit, valid), valid)
    }

    fn checked_proof(&self, circuit: &mut impl CircuitContext) -> (Self, WireId) {
        let (proof, valid) = self.validate_and_normalize(circuit);
        proof.check_g1_subgroups(circuit, valid)
    }
}

fn constant(bit: bool) -> WireId {
    if bit { TRUE_WIRE } else { FALSE_WIRE }
}

fn generator_g1() -> G1Projective {
    G1Projective::from_wires(
        &G1Projective::to_montgomery_bits(&NativeG1::generator()).map(constant),
    )
    .unwrap()
}

fn and(circuit: &mut impl CircuitContext, a: WireId, b: WireId) -> WireId {
    let out = circuit.issue_wire();
    circuit.add_gate(Gate::and(a, b, out));
    out
}

impl OffCircuitParam for VerifyingKey<Bls12_381> {
    fn to_key_bytes(&self) -> Vec<u8> {
        // Canonical encoding includes the vector length and every coefficient.
        let mut bytes = Vec::with_capacity(self.compressed_size());
        self.serialize_compressed(&mut bytes)
            .expect("write VK to memory");
        bytes
    }
}

struct PreparedInput {
    point: G1Projective,
    is_invertible_msm: WireId,
}

impl PreparedInput {
    // As in ark_groth16::Groth16::prepare_inputs, include the bias even
    // when the public vector is empty. Only the final sum must be finite.
    fn new(circuit: &mut impl CircuitContext, public: &[Fr], vk: &VerifyingKey<Bls12_381>) -> Self {
        let bases: Vec<_> = vk.gamma_abc_g1[1..]
            .iter()
            .copied()
            .map(NativeG1::from)
            .collect();
        let bias = NativeG1::from(vk.gamma_abc_g1[0]);
        let sum = G1Projective::msm_with_constant_bases_montgomery(circuit, public, &bases, &bias);
        let infinity = bigint::equal_zero(circuit, &BigIntWires::from_bits(sum.z.to_wires_vec()));
        let is_invertible_msm = circuit.issue_wire();
        circuit.add_gate(Gate::not(infinity, is_invertible_msm));

        // Keep the original flag while supplying a finite point to both
        // normalization and the unconditional three-pair loop.
        let safe = G1Projective::select(circuit, &sum, &generator_g1(), is_invertible_msm);
        let (point, _) = G1Projective::to_affine_montgomery(circuit, &safe);
        Self {
            point,
            is_invertible_msm,
        }
    }

    fn accept(
        &self,
        circuit: &mut impl CircuitContext,
        proof_valid: WireId,
        pairing_matches: WireId,
    ) -> WireId {
        let valid = and(circuit, proof_valid, pairing_matches);
        and(circuit, valid, self.is_invertible_msm)
    }
}

// Follow ark_groth16::Groth16::verify_proof_with_prepared_inputs and enforce
// G2 subgroup membership for B directly on the Miller-loop accumulator. The
// constant target and all twelve output coefficients use the circuit radix.
#[component(offcircuit_args = "vk")]
fn pairing_matches(
    circuit: &mut impl CircuitContext,
    a: &G1Projective,
    b: &G2Projective,
    prepared: &G1Projective,
    c: &G1Projective,
    vk: &VerifyingKey<Bls12_381>,
) -> WireId {
    let gamma = pairing::ell_coeffs(-vk.gamma_g2).expect("finite gamma");
    let delta = pairing::ell_coeffs(-vk.delta_g2).expect("finite delta");
    let (raw, b_in_subgroup) = pairing::multi_miller_loop_with_subgroup_check_montgomery(
        circuit, a, b, prepared, &gamma, c, &delta,
    );
    let (result, nonzero) = pairing::final_exponentiation_montgomery(circuit, &raw);
    let target = Bls12_381::pairing(vk.alpha_g1, vk.beta_g2).0;
    let expected = Fq12::to_bits(Fq12::as_montgomery(target));
    let equal = bigint::equal(
        circuit,
        &BigIntWires::from_bits(result.to_wires_vec()),
        &BigIntWires::from_bits(expected.map(constant)),
    );
    let pairing_ok = and(circuit, nonzero, equal);
    and(circuit, b_in_subgroup, pairing_ok)
}

fn verify_checked_proof(
    circuit: &mut impl CircuitContext,
    proof: &Groth16VerifyInputWires,
    valid: WireId,
    vk: &VerifyingKey<Bls12_381>,
) -> WireId {
    let prepared = PreparedInput::new(circuit, &proof.public, vk);
    let matches = pairing_matches(circuit, &proof.a, &proof.b, &prepared.point, &proof.c, vk);
    prepared.accept(circuit, valid, matches)
}

fn check_key(vk: &VerifyingKey<Bls12_381>, public_len: usize) -> Result<(), SynthesisError> {
    if vk.gamma_abc_g1.len() != public_len + 1
        || pairing::ell_coeffs(-vk.gamma_g2).is_none()
        || pairing::ell_coeffs(-vk.delta_g2).is_none()
    {
        return Err(SynthesisError::MalformedVerifyingKey);
    }
    Ok(())
}

/// Verify a typed BLS12-381 Groth16 proof against a trusted native key.
///
/// Reject an incorrect coefficient count or an identity γ or δ before
/// emitting any gates. Invalid proof inputs yield a false wire. In addition
/// to the pairing equation, require finite proof points and a finite final
/// prepared input, including when there are no public scalars.
pub fn groth16_verify(
    circuit: &mut impl CircuitContext,
    input: &Groth16VerifyInputWires,
    vk: &VerifyingKey<Bls12_381>,
) -> Result<WireId, SynthesisError> {
    check_key(vk, input.public.len())?;
    let (proof, valid) = input.checked_proof(circuit);
    Ok(verify_checked_proof(circuit, &proof, valid, vk))
}

fn digest_wire(ctx: &mut impl CircuitContext, message: &[WireId; 288]) -> Fr {
    let (bytes, _) = message.as_chunks::<8>();
    let input = InputMessageWires::<36> {
        byte_arr: std::array::from_fn(|i| U8(bytes[i])),
    };
    let hash = blake3_hash(ctx, input);
    // SP1 masks byte zero with 0x1f, then reads the digest as a big-endian
    // integer. Keep bit 252 and zero the two remaining high Fr wires.
    let mut bits = [FALSE_WIRE; Fr::N_BITS];
    for (i, bit) in bits[..253].iter_mut().enumerate() {
        *bit = hash.value[31 - i / 8].0[i % 8];
    }
    Fr::from_wires(&bits).unwrap()
}

/// Verify 36 raw public bytes followed by the 48/96/48-byte compressed
/// proof A/B/C. Each serialized byte is supplied least-significant bit first.
/// The key must already have the four constant SP1 inputs folded into its bias.
pub fn groth16_verify_compressed_over_raw_public_input(
    ctx: &mut impl CircuitContext,
    wires: &[WireId; 1824],
    vk: &VerifyingKey<Bls12_381>,
) -> Result<WireId, SynthesisError> {
    check_key(vk, 1)?;
    let (message, proof) = wires.split_first_chunk::<288>().unwrap();
    let scalar = digest_wire(ctx, message);
    let (a, rest) = proof.split_first_chunk::<384>().unwrap();
    let (b, c) = rest.split_first_chunk::<768>().unwrap();
    let encoding = ProofEncoding::ZcashCompressed;
    let a = G1Projective::deserialize_checked(ctx, *a, encoding);
    let b = G2Projective::deserialize_checked(ctx, *b, encoding);
    let c = G1Projective::deserialize_checked(ctx, c.try_into().unwrap(), encoding);
    // `deserialize_checked` already verifies canonical coordinates, curve
    // equations and Z = 1, and `digest_wire` masks the scalar below `r`.
    let ab_valid = and(ctx, a.is_valid, b.is_valid);
    let decoded_valid = and(ctx, ab_valid, c.is_valid);
    let decoded = Groth16VerifyInputWires {
        public: vec![scalar],
        a: a.point,
        b: b.point,
        c: c.point,
    }
    .or_generators(ctx, decoded_valid);
    let (proof, valid) = decoded.check_g1_subgroups(ctx, decoded_valid);
    Ok(verify_checked_proof(ctx, &proof, valid, vk))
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

    fn test_key() -> VerifyingKey<Bls12_381> {
        let p = NativeG1::generator().into_affine();
        let q = NativeG2::generator().into_affine();
        VerifyingKey {
            alpha_g1: p,
            beta_g2: q,
            gamma_g2: q,
            delta_g2: -q,
            gamma_abc_g1: vec![p, p, -p],
        }
    }

    #[test]
    fn key_encoding_retains_the_ordered_coefficients() {
        use ark_serialize::CanonicalDeserialize;

        let mut key = test_key();
        let encoded = key.to_key_bytes();
        let decoded = VerifyingKey::deserialize_compressed(encoded.as_slice()).unwrap();
        assert_eq!(key, decoded);
        key.gamma_abc_g1.swap(1, 2);
        assert_ne!(key.to_key_bytes(), encoded);
    }

    #[test]
    fn sp1_digest_preserves_bit_252_and_drops_three_high_bits() {
        let top = (0u8..=255)
            .map(|b| [b; 36])
            .find(|m| blake3::hash(m).as_bytes()[0] & 0x10 != 0)
            .unwrap();
        for message in [top, [2; 36], std::array::from_fn(|i| i as u8)] {
            let bits: [bool; 288] = std::array::from_fn(|i| message[i / 8] & (1 << (i % 8)) != 0);
            let result =
                CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(bits, 4096, |ctx, ids| {
                    digest_wire(ctx, ids).to_wires_vec()
                });
            let mut bytes = *blake3::hash(&message).as_bytes();
            bytes[0] &= 0x1f;
            if message == [2; 36] {
                assert_eq!(bytes[0], 0x0d);
            }
            let expected = NativeFr::from(BigUint::from_bytes_be(&bytes));
            assert_eq!(result.output_value, Fr::to_bits(expected));
            assert_eq!(result.output_value[253..], [false, false]);
            if message == top {
                assert!(result.output_value[252]);
            }
        }
    }

    #[test]
    fn sp1_invalid_key_fails_before_hashing_or_decoding() {
        for case in 0..4 {
            let mut vk = test_key();
            match case {
                0 => vk.gamma_abc_g1.clear(),
                1 => (), // The original key still expects two public inputs.
                2 => {
                    vk.gamma_abc_g1.truncate(2);
                    vk.gamma_g2 = NativeG2::ZERO.into_affine();
                }
                _ => {
                    vk.gamma_abc_g1.truncate(2);
                    vk.delta_g2 = NativeG2::ZERO.into_affine();
                }
            }
            let result = CircuitBuilder::streaming_execute::<_, _, bool>(
                [false; 1824],
                4096,
                |ctx, wires| {
                    assert_eq!(
                        groth16_verify_compressed_over_raw_public_input(ctx, wires, &vk),
                        Err(SynthesisError::MalformedVerifyingKey)
                    );
                    FALSE_WIRE
                },
            );
            assert_eq!(result.gate_count.total_gate_count(), 0);
        }
    }

    #[test]
    fn invalid_key_shape_fails_before_emitting_gates() {
        for case in 0..5 {
            let mut vk = test_key();
            match case {
                0 => vk.gamma_abc_g1.clear(),
                1 => vk.gamma_abc_g1.truncate(2),
                2 => vk.gamma_abc_g1.push(vk.alpha_g1),
                3 => vk.gamma_g2 = NativeG2::ZERO.into_affine(),
                _ => vk.delta_g2 = NativeG2::ZERO.into_affine(),
            }
            let result =
                CircuitBuilder::streaming_execute::<_, _, bool>(sample(), 8192, |ctx, input| {
                    assert_eq!(
                        groth16_verify(ctx, input, &vk),
                        Err(SynthesisError::MalformedVerifyingKey)
                    );
                    FALSE_WIRE
                });
            assert_eq!(result.gate_count.total_gate_count(), 0);
        }
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "run the complete MSM with --release")]
    fn final_identity_rejects_even_with_valid_proof_and_matching_pairing() {
        let g = NativeG1::generator();
        let p = g.double();
        let o = NativeG1::ZERO;
        for (public, coefficients, sum) in [
            (vec![], vec![p], p),
            (vec![], vec![o], o),
            (vec![NativeFr::ZERO], vec![p, -p], p),
            (vec![NativeFr::ONE], vec![p, -p], o),
            (vec![NativeFr::ONE; 2], vec![p, -p, p], p),
        ] {
            let mut vk = test_key();
            vk.gamma_abc_g1 = NativeG1::normalize_batch(&coefficients);
            let input = Groth16VerifyInput { public, ..sample() };
            let result =
                CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 65536, |ctx, wires| {
                    let prepared = PreparedInput::new(ctx, &wires.public, &vk);
                    // Isolate the final sum from every other reason for rejection.
                    let accept = prepared.accept(ctx, TRUE_WIRE, TRUE_WIRE);
                    let mut output = prepared.point.to_wires_vec();
                    output.extend([prepared.is_invertible_msm, accept]);
                    output
                });
            let (point, flags) = result.output_value.split_at(G1Projective::N_BITS);
            let finite = sum != o;
            let expected = if finite { sum.into_affine().into() } else { g };
            assert_eq!(point, G1Projective::to_montgomery_bits(&expected));
            assert_eq!(flags, [finite, finite]);
        }
    }

    #[test]
    #[ignore = "run all three subgroup checks with --release"]
    fn each_proof_position_must_be_in_the_correct_subgroup() {
        let g1 = NativeG1::new_unchecked(NativeFq::ZERO, 2u8.into(), NativeFq::ONE);
        let g2 = NativeG2::new_unchecked(
            -NativeFq2::ONE,
            NativeFq2::new(2u8.into(), 1u8.into()),
            NativeFq2::ONE,
        );
        for member in [
            g1.into_affine().is_in_correct_subgroup_assuming_on_curve(),
            g2.into_affine().is_in_correct_subgroup_assuming_on_curve(),
        ] {
            assert!(!member);
        }
        assert!(g1.into_affine().is_on_curve() && g2.into_affine().is_on_curve());
        let mut vk = test_key();
        vk.gamma_abc_g1.truncate(1);
        let gamma = pairing::ell_coeffs(-vk.gamma_g2).unwrap();
        let delta = pairing::ell_coeffs(-vk.delta_g2).unwrap();
        for case in 0..4 {
            let mut input = sample();
            input.public.clear();
            match case {
                0 => input.a = g1,
                1 => input.b = g2,
                2 => input.c = g1,
                // Even after substitution with subgroup generators, retain
                // the earlier proof validation failure.
                _ => input.a = NativeG1::ZERO,
            }
            let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
                input,
                131072,
                |ctx, wires| {
                    let (proof, valid) = wires.checked_proof(ctx);
                    let prepared = PreparedInput::new(ctx, &[], &vk);
                    let b_ok = if case == 1 {
                        pairing::multi_miller_loop_with_subgroup_check_montgomery(
                            ctx,
                            &proof.a,
                            &proof.b,
                            &prepared.point,
                            &gamma,
                            &proof.c,
                            &delta,
                        )
                        .1
                    } else {
                        TRUE_WIRE
                    };
                    let overall = and(ctx, valid, b_ok);
                    vec![
                        overall,
                        prepared.is_invertible_msm,
                        prepared.accept(ctx, valid, b_ok),
                    ]
                },
            );
            assert_eq!(result.output_value, [false, true, false]);
        }
    }

    #[test]
    fn check_key_rejects_finite_g2_key_with_zero_c0_line() {
        let mut vk = test_key();
        // A finite point with y = 0 yields a vertical tangent line (c0 = 0) on the first
        // doubling step; check_key must reject it before emitting any gates.
        let degenerate = ark_bls12_381::G2Affine::new_unchecked(
            ark_bls12_381::Fq2::ONE,
            ark_bls12_381::Fq2::ZERO,
        );
        assert!(!degenerate.infinity);
        assert!(pairing::ell_coeffs(-degenerate).is_none());

        vk.gamma_g2 = degenerate;
        assert!(matches!(
            check_key(&vk, vk.gamma_abc_g1.len() - 1),
            Err(SynthesisError::MalformedVerifyingKey)
        ));

        let mut vk_delta = test_key();
        vk_delta.delta_g2 = degenerate;
        assert!(matches!(
            check_key(&vk_delta, vk_delta.gamma_abc_g1.len() - 1),
            Err(SynthesisError::MalformedVerifyingKey)
        ));
    }
}
