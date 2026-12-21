//! Native Groth16 reference for the BLS12-381 circuit migration.

use ark_bls12_381::{Bls12_381, Fr};
use ark_groth16::{Groth16, prepare_verifying_key};
use ark_relations::{
    lc,
    r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError},
};
use ark_snark::SNARK;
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

#[test]
fn verifies_bls12_381_groth16_and_binds_public_input() {
    // This reproducible setup is only used inside this test.
    let mut rng = ChaCha20Rng::seed_from_u64(42);
    let left = Fr::from(6u64);
    let right = Fr::from(7u64);
    let product = left * right;
    let (pk, vk) = Groth16::<Bls12_381>::circuit_specific_setup(Product { left, right }, &mut rng)
        .expect("set up BLS12-381 Groth16");
    let mut proof =
        Groth16::<Bls12_381>::prove(&pk, Product { left, right }, &mut rng).expect("prove product");
    let vk = prepare_verifying_key(&vk);

    assert!(Groth16::<Bls12_381>::verify_proof(&vk, &proof, &[product]).unwrap());
    assert!(!Groth16::<Bls12_381>::verify_proof(&vk, &proof, &[product + Fr::from(1u64)]).unwrap());

    // Negation changes the proof while retaining a valid subgroup point.
    proof.a = -proof.a;
    assert!(!Groth16::<Bls12_381>::verify_proof(&vk, &proof, &[product]).unwrap());
}
