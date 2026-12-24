//! Deterministic BLS12-381 Groth16 fixtures for tests and circuit measurements.
//! The setup seed is public. Never use these parameters in production.

use ark_bls12_381::{Bls12_381, Fr};
use ark_groth16::{Groth16, ProvingKey, VerifyingKey};
use ark_relations::{
    lc,
    r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError, Variable},
};
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};

const TEST_SETUP_SEED: u64 = 42;

struct FiveInputs([Fr; 5]);

impl ConstraintSynthesizer<Fr> for FiveInputs {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        for value in self.0 {
            let input = cs.new_input_variable(|| Ok(value))?;
            let witness = cs.new_witness_variable(|| Ok(value))?;
            cs.enforce_constraint(lc!() + witness, lc!() + Variable::One, lc!() + input)?;
        }
        Ok(())
    }
}

fn setup() -> Result<ProvingKey<Bls12_381>, SynthesisError> {
    let mut rng = ChaCha20Rng::seed_from_u64(TEST_SETUP_SEED);
    Groth16::<Bls12_381>::generate_random_parameters_with_reduction(
        FiveInputs([Fr::default(); 5]),
        &mut rng,
    )
}

/// Generate the test-only verifying key for five public inputs.
pub fn measurement_verifying_key() -> Result<VerifyingKey<Bls12_381>, SynthesisError> {
    Ok(setup()?.vk)
}

#[cfg(test)]
mod tests {
    use ark_groth16::prepare_verifying_key;
    use ark_relations::r1cs::ConstraintSystem;
    use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};

    use super::*;

    #[test]
    fn each_public_value_must_equal_its_witness() {
        let public = [1u8, 2, 3, 4, 5].map(Fr::from);
        let cs = ConstraintSystem::new_ref();
        FiveInputs(public).generate_constraints(cs.clone()).unwrap();
        assert!(cs.is_satisfied().unwrap());
        for (i, value) in public.into_iter().enumerate() {
            cs.borrow_mut().unwrap().witness_assignment[i] = value + Fr::from(1u8);
            assert!(!cs.is_satisfied().unwrap(), "unconstrained witness {i}");
            cs.borrow_mut().unwrap().witness_assignment[i] = value;
        }
    }

    #[test]
    fn regenerated_key_verifies_the_proof_and_binds_every_input() {
        let pk = setup().unwrap();
        let vk = measurement_verifying_key().unwrap();
        assert_eq!(vk.gamma_abc_g1.len(), 6);

        let mut original = Vec::new();
        pk.vk.serialize_compressed(&mut original).unwrap();
        let mut regenerated = Vec::new();
        vk.serialize_compressed(&mut regenerated).unwrap();
        assert_eq!(regenerated.len(), 632);
        assert_eq!(regenerated, original);
        assert_eq!(
            VerifyingKey::deserialize_compressed(regenerated.as_slice()).unwrap(),
            vk
        );

        let public = [1u8, 2, 3, 4, 5].map(Fr::from);
        let mut rng = ChaCha20Rng::seed_from_u64(43);
        let proof = Groth16::<Bls12_381>::create_random_proof_with_reduction(
            FiveInputs(public),
            &pk,
            &mut rng,
        )
        .unwrap();
        let prepared = prepare_verifying_key(&vk);
        assert!(Groth16::<Bls12_381>::verify_proof(&prepared, &proof, &public).unwrap());
        for i in 0..public.len() {
            let mut changed = public;
            changed[i] += Fr::from(1u8);
            assert!(
                !Groth16::<Bls12_381>::verify_proof(&prepared, &proof, &changed).unwrap(),
                "accepted a change to public input {i}"
            );
        }
    }
}
