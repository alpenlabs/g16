//! A sample BLS12-381 Groth16 statement with one public input, for tests and pipeline runs.
//!
//! The relation knows `a, b` with `a * b = h`, where `h` is the public input. Binding `h` to
//! [`raw_public_input_scalar`] of a message gives a proof the raw-input verifier accepts.

use ark_bls12_381::Bls12_381;
use ark_ff::{Field, UniformRand};
use ark_groth16::{Groth16, Proof, VerifyingKey};
use ark_relations::{
    lc,
    r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError},
};
use ark_serialize::CanonicalSerialize;
use ark_snark::SNARK;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

use super::{
    compressed::{PROOF_BYTES, raw_public_input_scalar},
    g1::ArkFr,
};

#[derive(Clone, Copy)]
struct Product {
    a: ArkFr,
    b: ArkFr,
}

impl ConstraintSynthesizer<ArkFr> for Product {
    fn generate_constraints(self, cs: ConstraintSystemRef<ArkFr>) -> Result<(), SynthesisError> {
        let h = cs.new_input_variable(|| Ok(self.a * self.b))?;
        let a = cs.new_witness_variable(|| Ok(self.a))?;
        let b = cs.new_witness_variable(|| Ok(self.b))?;
        for _ in 0..8 {
            cs.enforce_constraint(lc!() + a, lc!() + b, lc!() + h)?;
        }
        Ok(())
    }
}

/// A sample proof for the given public input.
pub struct SampleProof {
    pub vk: VerifyingKey<Bls12_381>,
    pub proof: Proof<Bls12_381>,
    pub public: ArkFr,
}

impl SampleProof {
    /// Setup and prove `a * b = public` with randomness derived from `seed`.
    pub fn for_public_input(public: ArkFr, seed: u64) -> Self {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let a = loop {
            let a = ArkFr::rand(&mut rng);
            if let Some(inv) = a.inverse() {
                break (a, inv);
            }
        };
        let circuit = Product {
            a: a.0,
            b: public * a.1,
        };
        let (pk, vk) = Groth16::<Bls12_381>::circuit_specific_setup(circuit, &mut rng)
            .expect("setup of the sample relation");
        let proof = Groth16::<Bls12_381>::prove(&pk, circuit, &mut rng).expect("sample proof");
        Self { vk, proof, public }
    }

    /// A proof whose public input is the hash of `message`.
    pub fn for_message(message: &[u8], seed: u64) -> Self {
        Self::for_public_input(raw_public_input_scalar(message), seed)
    }

    pub fn compressed_proof(&self) -> [u8; PROOF_BYTES] {
        let mut out = Vec::with_capacity(PROOF_BYTES);
        self.proof.serialize_compressed(&mut out).unwrap();
        out.try_into().expect("compressed proof is 192 bytes")
    }

    pub fn compressed_vk(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.vk.serialize_compressed(&mut out).unwrap();
        out
    }
}
