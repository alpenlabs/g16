use ark_bls12_381::{G1Affine, G2Affine};
use ark_ec::{CurveGroup, PrimeGroup, short_weierstrass::Affine};
use ark_ff::{Field, UniformRand};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use num_bigint::BigUint;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

use super::*;
use crate::{
    circuit::{CircuitBuilder, StreamingResult},
    gadgets::bls12_381::{g1::ArkG1, g2::ArkG2, sample::SampleProof, test_utils::run_bits},
};

fn compressed<T: CanonicalSerialize>(p: &T) -> Vec<u8> {
    let mut out = Vec::new();
    p.serialize_compressed(&mut out).unwrap();
    out
}

fn biguint(bits: &[bool]) -> BigUint {
    bits.iter()
        .rev()
        .fold(BigUint::ZERO, |acc, &b| (acc << 1) + u32::from(b))
}

fn fp_from_bits(bits: &[bool]) -> ArkFp {
    fp::from_biguint(&biguint(bits))
}

/// Run a decompressor over `bytes`; returns the standard-form coordinates and the flag.
fn run_decompress(
    bytes: &[u8],
    f: impl Fn(&mut crate::gadgets::bls12_381::test_utils::Ctx, &[WireId]) -> (Vec<BigIntWires>, WireId),
) -> (Vec<ArkFp>, bool) {
    let input = vec![(BigUint::from_bytes_le(bytes), bytes.len() * 8)];
    let out = run_bits(input, |c, w| {
        let (coords, ok) = f(c, &w[0].bits);
        coords
            .iter()
            .flat_map(|x| fp::from_montgomery_wires(c, x).bits)
            .chain([ok])
            .collect()
    });
    let (flag, coords) = out.split_last().unwrap();
    let coords = coords.chunks(fp::N_BITS).map(fp_from_bits).collect();
    (coords, *flag)
}

fn decode_g1(bytes: &[u8]) -> (Vec<ArkFp>, bool) {
    run_decompress(bytes, |c, w| {
        let (p, ok) = decompress_g1(c, w);
        (vec![p.x, p.y], ok)
    })
}

fn decode_g2(bytes: &[u8]) -> (Vec<ArkFp>, bool) {
    run_decompress(bytes, |c, w| {
        let (p, ok) = decompress_g2(c, w);
        (vec![p.x.c0, p.x.c1, p.y.c0, p.y.c1], ok)
    })
}

#[test]
fn test_decompress_g1_matches_arkworks() {
    let mut rng = ChaCha20Rng::seed_from_u64(81);
    let p = (ArkG1::generator() * ArkFr::rand(&mut rng)).into_affine();
    // both sort-flag values
    for q in [p, -p] {
        let (coords, ok) = decode_g1(&compressed(&q));
        assert!(ok);
        assert_eq!(coords, vec![q.x, q.y]);
    }
}

#[test]
fn test_decompress_g1_rejects() {
    let mut rng = ChaCha20Rng::seed_from_u64(82);
    let good = compressed(&(ArkG1::generator() * ArkFr::rand(&mut rng)).into_affine());

    let mut uncompressed_flag = good.clone();
    uncompressed_flag[0] &= 0x7f;

    let infinity = compressed(&G1Affine::identity());

    // smallest x that is not on the curve
    let off_curve = (1u64..)
        .map(ArkFp::from)
        .find(|x| (x.square() * x + ArkFp::from(4u32)).sqrt().is_none())
        .unwrap();
    let mut off_curve_bytes = fp::to_biguint(&off_curve).to_bytes_be();
    off_curve_bytes.splice(0..0, vec![0; G1_BYTES - off_curve_bytes.len()]);
    off_curve_bytes[0] |= 0x80;

    // on the curve, outside G1
    let off_subgroup = loop {
        let x = ArkFp::rand(&mut rng);
        if let Some(y) = (x.square() * x + ArkFp::from(4u32)).sqrt() {
            let p = Affine::<ark_bls12_381::g1::Config>::new_unchecked(x, y);
            if !p.is_in_correct_subgroup_assuming_on_curve() {
                break p;
            }
        }
    };

    // x + p still fits in 381 bits
    let non_canonical = {
        let limit = (BigUint::from(1u32) << fp::N_BITS) - fp::modulus();
        let p = loop {
            let p = (ArkG1::generator() * ArkFr::rand(&mut rng)).into_affine();
            if fp::to_biguint(&p.x) < limit {
                break p;
            }
        };
        let mut bytes = compressed(&p);
        let x = BigUint::from_bytes_be(&bytes) & ((BigUint::from(1u32) << fp::N_BITS) - 1u32);
        let mut shifted = (x + fp::modulus()).to_bytes_be();
        shifted.splice(0..0, vec![0; G1_BYTES - shifted.len()]);
        shifted[0] |= bytes[0] & 0xe0;
        bytes.copy_from_slice(&shifted);
        bytes
    };

    for (name, bytes) in [
        ("uncompressed flag", uncompressed_flag),
        ("infinity", infinity),
        ("off curve", off_curve_bytes),
        ("off subgroup", compressed(&off_subgroup)),
        ("non-canonical", non_canonical),
    ] {
        assert!(!decode_g1(&bytes).1, "{name} accepted");
    }
}

#[test]
fn test_decompress_g2_matches_arkworks() {
    let mut rng = ChaCha20Rng::seed_from_u64(83);
    let p = (ArkG2::generator() * ArkFr::rand(&mut rng)).into_affine();
    for q in [p, -p] {
        let (coords, ok) = decode_g2(&compressed(&q));
        assert!(ok);
        assert_eq!(coords, vec![q.x.c0, q.x.c1, q.y.c0, q.y.c1]);
    }
}

#[test]
fn test_decompress_g2_rejects() {
    let mut rng = ChaCha20Rng::seed_from_u64(84);
    let good = compressed(&(ArkG2::generator() * ArkFr::rand(&mut rng)).into_affine());

    let mut flag_on_low_half = good.clone();
    flag_on_low_half[G1_BYTES] |= 0x20;

    let b = ArkFp2::new(ArkFp::from(4u32), ArkFp::from(4u32));
    let off_subgroup = loop {
        let x = ArkFp2::rand(&mut rng);
        if let Some(y) = (x.square() * x + b).sqrt() {
            let p = Affine::<ark_bls12_381::g2::Config>::new_unchecked(x, y);
            if !p.is_in_correct_subgroup_assuming_on_curve() {
                break p;
            }
        }
    };
    let off_curve = loop {
        let x = ArkFp2::rand(&mut rng);
        if (x.square() * x + b).sqrt().is_none() {
            let p = Affine::<ark_bls12_381::g2::Config>::new_unchecked(x, ArkFp2::ONE);
            break compressed(&p);
        }
    };

    for (name, bytes) in [
        ("flag on x.c0", flag_on_low_half),
        ("infinity", compressed(&G2Affine::identity())),
        ("off curve", off_curve),
        ("off subgroup", compressed(&off_subgroup)),
    ] {
        assert!(!decode_g2(&bytes).1, "{name} accepted");
    }
}

const MESSAGE: [u8; 36] = *b"bls12-381 raw public input sample!!!";

fn run_raw(input: Groth16Bls12RawInput<36>) -> bool {
    let out: StreamingResult<_, _, bool> = CircuitBuilder::streaming_execute(
        input,
        40_000,
        groth16_verify_compressed_over_raw_public_input,
    );
    println!("bls12-381 raw-input groth16 gate count: {}", out.gate_count);
    out.output_value
}

fn raw_input(seed: u64) -> Groth16Bls12RawInput<36> {
    let sample = SampleProof::for_message(&MESSAGE, seed);
    Groth16Bls12RawInput {
        public: InputMessage { byte_arr: MESSAGE },
        proof: sample.compressed_proof(),
        vk: sample.vk,
    }
}

#[test]
fn test_sample_proof_native() {
    let sample = SampleProof::for_message(&MESSAGE, 91);
    let proof =
        ark_groth16::Proof::<Bls12_381>::deserialize_compressed(&sample.compressed_proof()[..])
            .unwrap();
    assert!(
        ark_groth16::Groth16::<Bls12_381>::verify_proof(
            &ark_groth16::prepare_verifying_key(&sample.vk),
            &proof,
            &[raw_public_input_scalar(&MESSAGE)],
        )
        .unwrap()
    );
}

#[test]
fn test_raw_input_accepts() {
    assert!(run_raw(raw_input(92)));
}

#[test]
fn test_raw_input_rejects_changed_message() {
    let mut input = raw_input(93);
    input.public.byte_arr[0] ^= 1;
    assert!(!run_raw(input));
}

#[test]
fn test_raw_input_rejects_changed_proof() {
    // flip a low bit of C.x: still canonical, almost surely an invalid or different point
    let mut input = raw_input(94);
    input.proof[PROOF_BYTES - 1] ^= 1;
    assert!(!run_raw(input));
}

#[test]
fn test_compressed_aptos_vector_accepts() {
    let json: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../testdata/bls12_381/aptos_bls12381_groth16.json"
    ))
    .unwrap();
    let hex = |k: &str| {
        let s = json[k]["hex"].as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect::<Vec<u8>>()
    };
    let g1 = |k: &str| G1Affine::deserialize_compressed(&hex(k)[..]).unwrap();
    let g2 = |k: &str| G2Affine::deserialize_compressed(&hex(k)[..]).unwrap();
    let vk = VerifyingKey::<Bls12_381> {
        alpha_g1: g1("vk_alpha_g1"),
        beta_g2: g2("vk_beta_g2"),
        gamma_g2: g2("vk_gamma_g2"),
        delta_g2: g2("vk_delta_g2"),
        gamma_abc_g1: json["vk_gamma_abc_g1"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| {
                let s = v["hex"].as_str().unwrap();
                let bytes: Vec<u8> = (0..s.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                    .collect();
                G1Affine::deserialize_compressed(&bytes[..]).unwrap()
            })
            .collect(),
    };
    // the Aptos proof is stored point by point in the same compressed encoding
    let proof: Vec<u8> = [hex("proof_a"), hex("proof_b"), hex("proof_c")].concat();
    let public = json["public_inputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            let s = v["hex"].as_str().unwrap();
            let bytes: Vec<u8> = (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect();
            ArkFr::deserialize_compressed(&bytes[..]).unwrap()
        })
        .collect();
    let input = Groth16Bls12CompressedInput {
        public,
        proof: proof.try_into().unwrap(),
        vk,
    };
    let out: StreamingResult<_, _, bool> =
        CircuitBuilder::streaming_execute(input, 40_000, groth16_verify_compressed);
    println!(
        "bls12-381 compressed groth16 gate count: {}",
        out.gate_count
    );
    assert!(out.output_value);
}

/// Records the value fed to each wire, to compare `input_bits` with `EncodeInput`.
#[derive(Debug, Default)]
struct FedWires(std::collections::HashMap<WireId, bool>);

impl crate::circuit::CircuitMode for FedWires {
    type WireValue = bool;
    type CiphertextAcc = ();

    fn false_value(&self) -> bool {
        false
    }

    fn true_value(&self) -> bool {
        true
    }

    fn evaluate_gate(&mut self, _gate: &crate::Gate) {
        unreachable!()
    }

    fn allocate_wire(&mut self, _credits: crate::storage::Credits) -> WireId {
        unreachable!()
    }

    fn lookup_wire(&mut self, wire: WireId) -> Option<bool> {
        self.0.get(&wire).copied()
    }

    fn feed_wire(&mut self, wire: WireId, value: bool) {
        assert!(self.0.insert(wire, value).is_none(), "{wire:?} fed twice");
    }

    fn add_credits(
        &mut self,
        _wires: &[WireId],
        _credits: std::num::NonZero<crate::storage::Credits>,
    ) {
    }
}

/// `input_bits` is what `encode` feeds, in wire allocation order.
fn assert_input_bits_match_encoding<I>(input: &I, input_bits: Vec<bool>)
where
    I: crate::circuit::CircuitInput + crate::circuit::EncodeInput<FedWires>,
{
    let mut next = 2;
    let repr = input.allocate(|| {
        next += 1;
        WireId(next)
    });
    let mut fed = FedWires::default();
    input.encode(&repr, &mut fed);
    let ids = I::collect_wire_ids(&repr);
    assert_eq!(fed.0.len(), ids.len());
    let encoded: Vec<bool> = ids.iter().map(|w| fed.0[w]).collect();
    assert_eq!(input_bits, encoded);
}

#[test]
fn test_input_bits_follow_allocation_order() {
    let raw = raw_input(95);
    assert_input_bits_match_encoding(&raw, raw.input_bits());

    let mut rng = ChaCha20Rng::seed_from_u64(96);
    let scalars = Groth16Bls12CompressedInput {
        public: (0..3).map(|_| ArkFr::rand(&mut rng)).collect(),
        proof: raw.proof,
        vk: raw.vk.clone(),
    };
    assert_input_bits_match_encoding(&scalars, scalars.input_bits());
}

#[test]
fn test_message_bit_stub_follows_selector_bit() {
    let run = |message: [u8; 36], proof: [u8; PROOF_BYTES]| -> bool {
        let input = Groth16Bls12RawInput {
            public: InputMessage { byte_arr: message },
            proof,
            vk: VerifyingKey::default(),
        };
        let out: StreamingResult<_, _, bool> =
            CircuitBuilder::streaming_execute(input, 10_000, |c, w| message_bit_stub(c, w, 32));
        out.output_value
    };
    let mut message = [0xa5u8; 36];
    for proof in [[0u8; PROOF_BYTES], [0xffu8; PROOF_BYTES]] {
        message[32] = 0xfe;
        assert!(!run(message, proof));
        message[32] = 0x01;
        assert!(run(message, proof));
    }
    assert!(run([0xff; 36], [0xff; PROOF_BYTES]));
}
