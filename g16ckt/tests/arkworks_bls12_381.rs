//! Shared native and circuit tests for BLS12-381 Groth16.

use ark_bls12_381::{Bls12_381, Fq, Fq2, Fr};
use ark_ff::Field;
use ark_groth16::{Groth16, Proof, VerifyingKey, prepare_verifying_key};
use ark_relations::{
    lc,
    r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError},
};
use ark_snark::SNARK;
use g16ckt::{
    circuit::CircuitBuilder,
    gadgets::groth16_bls12_381::{Groth16VerifyInput, groth16_verify},
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

struct Product {
    left: Fr,
    right: Fr,
}

impl ConstraintSynthesizer<Fr> for Product {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let left = cs.new_witness_variable(|| Ok(self.left))?;
        let right = cs.new_witness_variable(|| Ok(self.right))?;
        let product = cs.new_input_variable(|| Ok(self.left * self.right))?;
        cs.enforce_constraint(lc!() + left, lc!() + right, lc!() + product)
    }
}

fn product_proof() -> (VerifyingKey<Bls12_381>, Proof<Bls12_381>, Fr) {
    // This reproducible setup is for tests only.
    let mut rng = ChaCha20Rng::seed_from_u64(42);
    let left = Fr::from(6u64);
    let right = Fr::from(7u64);
    let product = left * right;
    let (pk, vk) = Groth16::<Bls12_381>::circuit_specific_setup(Product { left, right }, &mut rng)
        .expect("set up BLS12-381 Groth16");
    let proof =
        Groth16::<Bls12_381>::prove(&pk, Product { left, right }, &mut rng).expect("prove product");
    (vk, proof, product)
}

#[test]
fn verifies_bls12_381_groth16_and_binds_public_input() {
    let (vk, mut proof, product) = product_proof();
    let vk = prepare_verifying_key(&vk);

    assert!(Groth16::<Bls12_381>::verify_proof(&vk, &proof, &[product]).unwrap());
    assert!(!Groth16::<Bls12_381>::verify_proof(&vk, &proof, &[product + Fr::from(1u64)]).unwrap());

    // Negation changes the proof while retaining a valid subgroup point.
    proof.a = -proof.a;
    assert!(!Groth16::<Bls12_381>::verify_proof(&vk, &proof, &[product]).unwrap());
}

fn run_typed(vk: &VerifyingKey<Bls12_381>, input: Groth16VerifyInput) -> bool {
    CircuitBuilder::streaming_execute::<_, _, bool>(input, 131072, |ctx, wires| {
        groth16_verify(ctx, wires, vk).unwrap()
    })
    .output_value
}

fn typed_input(proof: Proof<Bls12_381>, product: Fr) -> Groth16VerifyInput {
    Groth16VerifyInput {
        public: vec![product],
        a: proof.a.into(),
        b: proof.b.into(),
        c: proof.c.into(),
    }
}

#[test]
#[ignore = "run typed Groth16 verification with --release"]
fn typed_accepts_product_proof() {
    let (vk, proof, product) = product_proof();
    assert!(run_typed(&vk, typed_input(proof, product)));
}

#[test]
#[ignore = "run typed Groth16 verification with --release"]
fn typed_accepts_rescaled_proof() {
    let (vk, proof, product) = product_proof();
    let mut input = typed_input(proof, product);
    // Rescale A, B and C independently to exercise all three normalizations.
    for (point, z) in [(&mut input.a, Fq::from(3u8)), (&mut input.c, Fq::from(5u8))] {
        point.x *= z.square();
        point.y *= z.square() * z;
        point.z = z;
    }
    let z = Fq2::new(7u8.into(), 11u8.into());
    input.b.x *= z.square();
    input.b.y *= z.square() * z;
    input.b.z = z;
    assert!(run_typed(&vk, input));
}

#[test]
#[ignore = "run typed Groth16 verification with --release"]
fn typed_rejects_changed_scalar() {
    let (vk, proof, product) = product_proof();
    assert!(!run_typed(&vk, typed_input(proof, product + Fr::ONE)));
}

#[test]
#[ignore = "run typed Groth16 verification with --release"]
fn typed_rejects_negated_a() {
    let (vk, mut proof, product) = product_proof();
    proof.a = -proof.a;
    assert!(!run_typed(&vk, typed_input(proof, product)));
}
