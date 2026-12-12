use ark_bls12_381::{Bls12_381, Fq12, G1Affine, G2Affine};
use ark_ff::{Field, UniformRand};
use ark_groth16::{Groth16, Proof, VerifyingKey};
use ark_relations::{
    lc,
    r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError},
};
use ark_serialize::CanonicalDeserialize;
use ark_snark::SNARK;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

use super::*;
use crate::circuit::{CircuitBuilder, StreamingResult};

/// Groth16 BLS12-381 vector from aptos-core
/// `aptos-move/move-examples/groth16_example/sources/groth16.move`
/// (`test_verify_proof_with_bls12381`) at commit af40f4b67ff4dcb3335695dfa819b6f63b30b674.
/// Points are Zcash-compressed; the public input is a 32-byte little-endian scalar.
const APTOS_VECTOR: &str =
    include_str!("../../../../testdata/bls12_381/aptos_bls12381_groth16.json");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct AptosVector {
    vk: VerifyingKey<Bls12_381>,
    proof: Proof<Bls12_381>,
    public: Vec<ArkFr>,
    alpha_beta: Fq12,
    gamma_neg: G2Affine,
    delta_neg: G2Affine,
}

fn aptos_vector() -> AptosVector {
    let json: serde_json::Value = serde_json::from_str(APTOS_VECTOR).unwrap();
    let bytes = |v: &serde_json::Value| unhex(v["hex"].as_str().unwrap());
    let g1 = |v: &serde_json::Value| G1Affine::deserialize_compressed(&bytes(v)[..]).unwrap();
    let g2 = |v: &serde_json::Value| G2Affine::deserialize_compressed(&bytes(v)[..]).unwrap();
    AptosVector {
        vk: VerifyingKey {
            alpha_g1: g1(&json["vk_alpha_g1"]),
            beta_g2: g2(&json["vk_beta_g2"]),
            gamma_g2: g2(&json["vk_gamma_g2"]),
            delta_g2: g2(&json["vk_delta_g2"]),
            gamma_abc_g1: json["vk_gamma_abc_g1"]
                .as_array()
                .unwrap()
                .iter()
                .map(g1)
                .collect(),
        },
        proof: Proof {
            a: g1(&json["proof_a"]),
            b: g2(&json["proof_b"]),
            c: g1(&json["proof_c"]),
        },
        public: json["public_inputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| ArkFr::deserialize_compressed(&bytes(v)[..]).unwrap())
            .collect(),
        alpha_beta: Fq12::deserialize_uncompressed(&bytes(&json["pvk_alpha_g1_beta_g2"])[..])
            .unwrap(),
        gamma_neg: g2(&json["pvk_gamma_g2_neg"]),
        delta_neg: g2(&json["pvk_delta_g2_neg"]),
    }
}

fn run(input: Groth16Bls12Input) -> bool {
    let out: StreamingResult<_, _, bool> =
        CircuitBuilder::streaming_execute(input, 40_000, groth16_verify);
    tracing::info!("bls12-381 groth16 gate count: {}", out.gate_count);
    println!("bls12-381 groth16 gate count: {}", out.gate_count);
    out.output_value
}

#[test]
fn test_aptos_vector_native() {
    let v = aptos_vector();
    assert!(Groth16::<Bls12_381>::verify(&v.vk, &v.public, &v.proof).unwrap());
    assert_eq!(alpha_beta(&v.vk), v.alpha_beta);
    assert_eq!(v.gamma_neg, -v.vk.gamma_g2);
    assert_eq!(v.delta_neg, -v.vk.delta_g2);

    let mut public = v.public.clone();
    public[0] += ArkFr::ONE;
    assert!(!Groth16::<Bls12_381>::verify(&v.vk, &public, &v.proof).unwrap());
}

#[test]
fn test_aptos_vector_circuit_accepts() {
    let v = aptos_vector();
    assert!(run(Groth16Bls12Input {
        public: v.public,
        proof: v.proof,
        vk: v.vk,
    }));
}

#[test]
fn test_aptos_vector_circuit_rejects_changed_public_input() {
    let v = aptos_vector();
    let mut public = v.public;
    public[0] += ArkFr::ONE;
    assert!(!run(Groth16Bls12Input {
        public,
        proof: v.proof,
        vk: v.vk,
    }));
}

/// `a * b = c` repeated, with `c` and `a + b` public.
#[derive(Clone, Copy)]
struct ToyCircuit {
    a: ArkFr,
    b: ArkFr,
}

impl ConstraintSynthesizer<ArkFr> for ToyCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<ArkFr>) -> Result<(), SynthesisError> {
        let a = cs.new_witness_variable(|| Ok(self.a))?;
        let b = cs.new_witness_variable(|| Ok(self.b))?;
        let c = cs.new_input_variable(|| Ok(self.a * self.b))?;
        let s = cs.new_input_variable(|| Ok(self.a + self.b))?;
        for _ in 0..8 {
            cs.enforce_constraint(lc!() + a, lc!() + b, lc!() + c)?;
        }
        cs.enforce_constraint(
            lc!() + a + b,
            lc!() + ark_relations::r1cs::Variable::One,
            lc!() + s,
        )?;
        Ok(())
    }
}

fn toy_input(seed: u64) -> Groth16Bls12Input {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let circuit = ToyCircuit {
        a: ArkFr::rand(&mut rng),
        b: ArkFr::rand(&mut rng),
    };
    let (pk, vk) = Groth16::<Bls12_381>::circuit_specific_setup(circuit, &mut rng).unwrap();
    let proof = Groth16::<Bls12_381>::prove(&pk, circuit, &mut rng).unwrap();
    let public = vec![circuit.a * circuit.b, circuit.a + circuit.b];
    assert!(Groth16::<Bls12_381>::verify(&vk, &public, &proof).unwrap());
    Groth16Bls12Input { public, proof, vk }
}

#[test]
fn test_generated_proof_two_inputs_accepts() {
    assert!(run(toy_input(71)));
}

#[test]
fn test_generated_proof_swapped_points_rejects() {
    // A and C are valid subgroup points, so only the pairing equation can reject.
    let mut input = toy_input(72);
    std::mem::swap(&mut input.proof.a, &mut input.proof.c);
    assert!(!run(input));
}

#[test]
fn test_generated_proof_wrong_b_rejects() {
    // A valid G2 subgroup point that is not the proof's B.
    let mut input = toy_input(73);
    input.proof.b = (input.proof.b + input.vk.beta_g2).into_affine();
    assert!(!run(input));
}

#[test]
#[should_panic(expected = "gamma and delta must not be the identity")]
fn test_identity_delta_is_refused() {
    let mut input = toy_input(74);
    input.vk.delta_g2 = G2Affine::identity();
    run(input);
}
