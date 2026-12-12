//! Groth16 test vectors published by other BLS12-381 implementations: bellman (Waves),
//! snarkjs (Chia), arkworks (Plutus) and an undocumented prover (Sui). Each vector must
//! give the source's own result under arkworks, under `blst`, and in the circuit.
//!
//! Sources that publish no failing case get two derived ones: the first public input
//! plus one, and the proof with A and C swapped.

use ark_bls12_381::{Bls12_381, G1Affine, G2Affine};
use ark_ff::PrimeField;
use ark_groth16::{Groth16, Proof, VerifyingKey, prepare_verifying_key};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};

use num_bigint::BigUint;

use super::{
    blst_crosscheck::blst_groth16_verify,
    compressed::{
        G1_BYTES, G2_BYTES, Groth16Bls12CompressedInput, Groth16Bls12CompressedInputWires,
        PROOF_BYTES, bytes_to_bits, groth16_verify_compressed,
    },
    g1::{ArkFr, FR_BITS},
    sample::SampleProof,
};
use crate::{
    WireId,
    circuit::{CircuitBuilder, CircuitInput, CircuitMode, EncodeInput, StreamingResult},
    gadgets::bigint::bits_from_biguint_with_len,
};

struct Vector {
    name: String,
    /// arkworks compressed `VerifyingKey` layout
    vk: Vec<u8>,
    proof: [u8; PROOF_BYTES],
    /// big-endian, as published
    public: Vec<[u8; 32]>,
    expect: bool,
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn vectors() -> Vec<Vector> {
    let json: serde_json::Value = serde_json::from_str(include_str!(
        "../../../testdata/bls12_381/external_groth16_vectors.json"
    ))
    .unwrap();
    let mut out = Vec::new();
    for v in json["vectors"].as_array().unwrap() {
        let hex = |k: &str| unhex(v[k].as_str().unwrap());
        let abc: Vec<_> = v["gamma_abc"].as_array().unwrap().iter().collect();
        let mut vk = [hex("alpha"), hex("beta"), hex("gamma"), hex("delta")].concat();
        vk.extend((abc.len() as u64).to_le_bytes());
        for p in &abc {
            vk.extend(unhex(p.as_str().unwrap()));
        }
        let vector = Vector {
            name: v["name"].as_str().unwrap().to_string(),
            vk,
            proof: [hex("a"), hex("b"), hex("c")].concat().try_into().unwrap(),
            public: v["public_inputs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| unhex(s.as_str().unwrap()).try_into().unwrap())
                .collect(),
            expect: v["expect"].as_bool().unwrap(),
        };
        if !vector.name.starts_with("waves") {
            out.extend(derived_failures(&vector));
        }
        out.push(vector);
    }
    out
}

fn derived_failures(v: &Vector) -> [Vector; 2] {
    let mut public = v.public.clone();
    let bumped = ArkFr::from_be_bytes_mod_order(&public[0]) + ArkFr::from(1u64);
    public[0] = be_bytes(&bumped);

    let mut swapped = v.proof;
    swapped[..G1_BYTES].copy_from_slice(&v.proof[G1_BYTES + G2_BYTES..]);
    swapped[G1_BYTES + G2_BYTES..].copy_from_slice(&v.proof[..G1_BYTES]);

    [
        Vector {
            name: format!("{} input+1", v.name),
            vk: v.vk.clone(),
            proof: v.proof,
            public,
            expect: false,
        },
        Vector {
            name: format!("{} A,C swapped", v.name),
            vk: v.vk.clone(),
            proof: swapped,
            public: v.public.clone(),
            expect: false,
        },
    ]
}

fn be_bytes(s: &ArkFr) -> [u8; 32] {
    let mut le = Vec::new();
    s.serialize_compressed(&mut le).unwrap();
    le.reverse();
    le.try_into().unwrap()
}

/// The public inputs as scalars, or `None` if one is not canonical.
fn scalars(v: &Vector) -> Option<Vec<ArkFr>> {
    v.public
        .iter()
        .map(|be| {
            let mut le = *be;
            le.reverse();
            ArkFr::deserialize_compressed(&le[..]).ok()
        })
        .collect()
}

fn ark_verify(v: &Vector) -> bool {
    let vk = VerifyingKey::<Bls12_381>::deserialize_compressed(&v.vk[..]).unwrap();
    let points = (
        G1Affine::deserialize_compressed(&v.proof[..G1_BYTES]),
        G2Affine::deserialize_compressed(&v.proof[G1_BYTES..G1_BYTES + G2_BYTES]),
        G1Affine::deserialize_compressed(&v.proof[G1_BYTES + G2_BYTES..]),
    );
    let ((Ok(a), Ok(b), Ok(c)), Some(public)) = (points, scalars(v)) else {
        return false;
    };
    Groth16::<Bls12_381>::verify_proof(&prepare_verifying_key(&vk), &Proof { a, b, c }, &public)
        .unwrap()
}

fn blst_verify(v: &Vector) -> bool {
    if scalars(v).is_none() {
        return false;
    }
    let public_le: Vec<[u8; 32]> = v
        .public
        .iter()
        .map(|be| {
            let mut le = *be;
            le.reverse();
            le
        })
        .collect();
    blst_groth16_verify(&v.vk, &v.proof, &public_le)
}

fn circuit_verify(v: &Vector) -> bool {
    let input = Groth16Bls12CompressedInput {
        public: v
            .public
            .iter()
            .map(|be| ArkFr::from_be_bytes_mod_order(be))
            .collect(),
        proof: v.proof,
        vk: VerifyingKey::deserialize_compressed(&v.vk[..]).unwrap(),
    };
    let out: StreamingResult<_, _, bool> =
        CircuitBuilder::streaming_execute(input, 40_000, groth16_verify_compressed);
    out.output_value
}

#[test]
fn test_external_vectors_native() {
    let vectors = vectors();
    assert_eq!(vectors.len(), 21);
    for v in &vectors {
        assert_eq!(ark_verify(v), v.expect, "arkworks: {}", v.name);
        assert_eq!(blst_verify(v), v.expect, "blst: {}", v.name);
    }
}

fn check_in_circuit(prefix: &str) {
    let vectors: Vec<_> = vectors()
        .into_iter()
        .filter(|v| v.name == prefix || v.name.starts_with(&format!("{prefix} ")))
        .collect();
    assert!(!vectors.is_empty());
    for v in &vectors {
        assert_eq!(circuit_verify(v), v.expect, "circuit: {}", v.name);
    }
}

macro_rules! in_circuit {
    ($($test:ident => $prefix:literal),* $(,)?) => {
        $(
            #[test]
            fn $test() {
                check_in_circuit($prefix);
            }
        )*
    };
}

in_circuit! {
    test_external_waves_0_in_circuit => "waves_0",
    test_external_waves_1_in_circuit => "waves_1",
    test_external_waves_2_in_circuit => "waves_2",
    test_external_waves_3_in_circuit => "waves_3",
    test_external_waves_4_in_circuit => "waves_4",
    test_external_waves_5_in_circuit => "waves_5",
    test_external_waves_6_in_circuit => "waves_6",
    test_external_waves_7_in_circuit => "waves_7",
    test_external_waves_8_in_circuit => "waves_8",
    test_external_waves_9_in_circuit => "waves_9",
    test_external_waves_10_in_circuit => "waves_10",
    test_external_waves_11_in_circuit => "waves_11",
    test_external_chia_in_circuit => "chia",
    test_external_plutus_in_circuit => "plutus",
    test_external_sui_in_circuit => "sui",
}

/// A compressed-proof input whose public inputs are fed as arbitrary 255-bit integers,
/// which `Groth16Bls12CompressedInput` cannot hold once they reach the scalar modulus.
struct UncheckedScalars {
    values: Vec<BigUint>,
    input: Groth16Bls12CompressedInput,
}

impl CircuitInput for UncheckedScalars {
    type WireRepr = Groth16Bls12CompressedInputWires;

    fn allocate(&self, issue: impl FnMut() -> WireId) -> Self::WireRepr {
        self.input.allocate(issue)
    }

    fn collect_wire_ids(repr: &Self::WireRepr) -> Vec<WireId> {
        Groth16Bls12CompressedInput::collect_wire_ids(repr)
    }
}

impl<M: CircuitMode<WireValue = bool>> EncodeInput<M> for UncheckedScalars {
    fn encode(&self, repr: &Self::WireRepr, cache: &mut M) {
        for (wires, value) in repr.public.iter().zip(&self.values) {
            let bits = bits_from_biguint_with_len(value, FR_BITS).unwrap();
            for (w, b) in wires.bits.iter().zip(bits.iter()) {
                cache.feed_wire(*w, *b);
            }
        }
        for (w, b) in repr.proof.0.iter().zip(bytes_to_bits(&self.input.proof)) {
            cache.feed_wire(*w, b);
        }
    }
}

/// No external vector has a public input small enough that adding the modulus stays
/// within 255 bits, so this uses a sample proof for one that does.
#[test]
fn test_public_input_plus_modulus_rejected_in_circuit() {
    let public = ArkFr::from(33u64);
    let sample = SampleProof::for_public_input(public, 7);
    let s = BigUint::from(33u32);
    let r = BigUint::from_bytes_le(&ark_ff::BigInteger::to_bytes_le(&ArkFr::MODULUS));
    assert!(&s + &r < BigUint::from(1u32) << FR_BITS);

    let run = |value: BigUint| {
        let input = UncheckedScalars {
            values: vec![value],
            input: Groth16Bls12CompressedInput {
                public: vec![public],
                proof: sample.compressed_proof(),
                vk: sample.vk.clone(),
            },
        };
        let out: StreamingResult<_, _, bool> =
            CircuitBuilder::streaming_execute(input, 40_000, groth16_verify_compressed);
        out.output_value
    };
    assert!(run(s.clone()));
    assert!(!run(s + r));
}
