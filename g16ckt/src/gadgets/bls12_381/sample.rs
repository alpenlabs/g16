//! A sample BLS12-381 Groth16 statement with one public input, for tests and pipeline runs.
//!
//! The relation knows `a, b` with `a * b = h`, where `h` is the public input. Binding `h` to
//! [`raw_public_input_scalar`] of a message gives a proof the raw-input verifier accepts.

use ark_bls12_381::Bls12_381;
use ark_ff::{BigInteger, Field, PrimeField, UniformRand};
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

/// Number of public inputs of an SP1 v6 Groth16 proof.
pub const SP1_PUBLIC_INPUTS: usize = 5;
/// Position of `committed_values_digest` among the SP1 public inputs.
pub const SP1_DIGEST_INDEX: usize = 1;

/// A relation with the public inputs of an SP1 v6 Groth16 proof:
/// `[sp1_vkey_hash, committed_values_digest, exit_code, vk_root, proof_nonce]`.
///
/// It knows `a, b` with `a * b = committed_values_digest`, and ties the other four inputs
/// into a second constraint so that each of them has a non-trivial verifying key term.
#[derive(Clone, Copy)]
struct Sp1Shaped {
    public: [ArkFr; SP1_PUBLIC_INPUTS],
    a: ArkFr,
    b: ArkFr,
}

impl ConstraintSynthesizer<ArkFr> for Sp1Shaped {
    fn generate_constraints(self, cs: ConstraintSystemRef<ArkFr>) -> Result<(), SynthesisError> {
        let x = self
            .public
            .iter()
            .map(|v| cs.new_input_variable(|| Ok(*v)))
            .collect::<Result<Vec<_>, _>>()?;
        let a = cs.new_witness_variable(|| Ok(self.a))?;
        let b = cs.new_witness_variable(|| Ok(self.b))?;
        let sum = self.public[0] + self.public[2] + self.public[3] + self.public[4];
        let s = cs.new_witness_variable(|| Ok(sum))?;
        cs.enforce_constraint(lc!() + a, lc!() + b, lc!() + x[SP1_DIGEST_INDEX])?;
        cs.enforce_constraint(
            lc!() + x[0] + x[2] + x[3] + x[4],
            lc!() + ark_relations::r1cs::Variable::One,
            lc!() + s,
        )?;
        Ok(())
    }
}

/// The public inputs of an SP1 v6 Groth16 proof that are fixed per program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sp1Constants {
    pub sp1_vkey_hash: ArkFr,
    pub exit_code: ArkFr,
    pub vk_root: ArkFr,
    pub proof_nonce: ArkFr,
}

impl Sp1Constants {
    /// SP1 v6 constants for a program: `sp1_vkey_hash` and `vk_root` as 32 big-endian bytes,
    /// zero exit code and proof nonce.
    ///
    /// Panics if either value is not below the scalar field modulus.
    pub fn sp1_v6(sp1_vkey_hash: &[u8; 32], vk_root: &[u8; 32]) -> Self {
        let scalar = |bytes: &[u8; 32]| {
            let s = ArkFr::from_be_bytes_mod_order(bytes);
            assert_eq!(
                s.into_bigint().to_bytes_be(),
                bytes,
                "value is not a canonical BLS12-381 scalar"
            );
            s
        };
        Self {
            sp1_vkey_hash: scalar(sp1_vkey_hash),
            exit_code: ArkFr::from(0u64),
            vk_root: scalar(vk_root),
            proof_nonce: ArkFr::from(0u64),
        }
    }

    /// All five public inputs, in SP1 order, for the given `committed_values_digest`.
    pub fn public_inputs(&self, digest: ArkFr) -> [ArkFr; SP1_PUBLIC_INPUTS] {
        [
            self.sp1_vkey_hash,
            digest,
            self.exit_code,
            self.vk_root,
            self.proof_nonce,
        ]
    }
}

/// Fold the fixed public inputs of an SP1-shaped verifying key into its constant term.
///
/// The result has `committed_values_digest` as its only public input and accepts exactly
/// the proofs `vk` accepts with the other four inputs equal to `constants`.
pub fn fold_sp1_constants(
    vk: &VerifyingKey<Bls12_381>,
    constants: &Sp1Constants,
) -> VerifyingKey<Bls12_381> {
    use ark_ec::CurveGroup;

    assert_eq!(
        vk.gamma_abc_g1.len(),
        SP1_PUBLIC_INPUTS + 1,
        "expected a verifying key with {SP1_PUBLIC_INPUTS} public inputs"
    );
    let g = &vk.gamma_abc_g1;
    let folded = g[0]
        + g[1] * constants.sp1_vkey_hash
        + g[3] * constants.exit_code
        + g[4] * constants.vk_root
        + g[5] * constants.proof_nonce;
    let mut out = vk.clone();
    out.gamma_abc_g1 = vec![folded.into_affine(), g[1 + SP1_DIGEST_INDEX]];
    out
}

/// A sample proof with the public inputs of an SP1 v6 Groth16 proof.
pub struct Sp1ShapedSampleProof {
    /// Verifying key over all five public inputs
    pub vk: VerifyingKey<Bls12_381>,
    pub proof: Proof<Bls12_381>,
    pub constants: Sp1Constants,
    /// `committed_values_digest`
    pub digest: ArkFr,
}

impl Sp1ShapedSampleProof {
    /// Setup and prove with randomness derived from `seed`; the digest is the hash of
    /// `message` as the raw-input verifier computes it.
    pub fn for_message(constants: Sp1Constants, message: &[u8], seed: u64) -> Self {
        let digest = raw_public_input_scalar(message);
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let (a, a_inv) = loop {
            let a = ArkFr::rand(&mut rng);
            if let Some(inv) = a.inverse() {
                break (a, inv);
            }
        };
        let circuit = Sp1Shaped {
            public: constants.public_inputs(digest),
            a,
            b: digest * a_inv,
        };
        let (pk, vk) = Groth16::<Bls12_381>::circuit_specific_setup(circuit, &mut rng)
            .expect("setup of the sample relation");
        let proof = Groth16::<Bls12_381>::prove(&pk, circuit, &mut rng).expect("sample proof");
        Self {
            vk,
            proof,
            constants,
            digest,
        }
    }

    /// The verifying key the raw-input verifier circuit is built for.
    pub fn folded_vk(&self) -> VerifyingKey<Bls12_381> {
        fold_sp1_constants(&self.vk, &self.constants)
    }

    /// Whether arkworks accepts the compressed `proof` for the raw public input `message`
    /// under [`Self::folded_vk`]. A proof that does not decode is not accepted.
    pub fn accepts(&self, proof: &[u8], message: &[u8]) -> bool {
        use ark_serialize::CanonicalDeserialize;

        let Ok(proof) = Proof::<Bls12_381>::deserialize_compressed(proof) else {
            return false;
        };
        let pvk = ark_groth16::prepare_verifying_key(&self.folded_vk());
        Groth16::<Bls12_381>::verify_with_processed_vk(
            &pvk,
            &[raw_public_input_scalar(message)],
            &proof,
        )
        .unwrap_or(false)
    }

    pub fn compressed_proof(&self) -> [u8; PROOF_BYTES] {
        compress(&self.proof)
            .try_into()
            .expect("compressed proof is 192 bytes")
    }

    /// The proof with `A` and `C` exchanged: well-formed points that fail the pairing check.
    pub fn compressed_proof_swapped_a_c(&self) -> [u8; PROOF_BYTES] {
        let swapped = Proof::<Bls12_381> {
            a: self.proof.c,
            b: self.proof.b,
            c: self.proof.a,
        };
        compress(&swapped)
            .try_into()
            .expect("compressed proof is 192 bytes")
    }
}

/// arkworks-compressed serialization.
pub fn compress(value: &impl CanonicalSerialize) -> Vec<u8> {
    let mut out = Vec::new();
    value.serialize_compressed(&mut out).unwrap();
    out
}

#[cfg(test)]
mod tests {
    use ark_groth16::prepare_verifying_key;

    use super::*;
    use crate::{
        circuit::{CircuitBuilder, StreamingResult},
        gadgets::{
            bls12_381::compressed::{
                Groth16Bls12RawInput, groth16_verify_compressed_over_raw_public_input,
            },
            hash::blake3::InputMessage,
        },
    };

    fn constants() -> Sp1Constants {
        Sp1Constants {
            sp1_vkey_hash: ArkFr::from(0x1234_5678_9abc_def0u64),
            exit_code: ArkFr::from(3u64),
            vk_root: ArkFr::from(0x0fed_cba9_8765_4321u64),
            proof_nonce: ArkFr::from(5u64),
        }
    }

    fn verify(vk: &VerifyingKey<Bls12_381>, public: &[ArkFr], proof: &Proof<Bls12_381>) -> bool {
        Groth16::<Bls12_381>::verify_with_processed_vk(&prepare_verifying_key(vk), public, proof)
            .unwrap()
    }

    #[test]
    fn test_folded_vk_accepts_what_the_full_vk_accepts() {
        let message = [7u8; 36];
        let sample = Sp1ShapedSampleProof::for_message(constants(), &message, 1);
        let folded = sample.folded_vk();

        let full_inputs = sample.constants.public_inputs(sample.digest);
        assert!(verify(&sample.vk, &full_inputs, &sample.proof));
        assert!(verify(&folded, &[sample.digest], &sample.proof));

        let other_digest = raw_public_input_scalar(&[8u8; 36]);
        assert!(!verify(&folded, &[other_digest], &sample.proof));

        // A verifying key folded over another program's vkey hash rejects the proof.
        let other = Sp1Constants {
            sp1_vkey_hash: ArkFr::from(1u64),
            ..sample.constants
        };
        assert!(!verify(
            &fold_sp1_constants(&sample.vk, &other),
            &[sample.digest],
            &sample.proof
        ));
    }

    /// A file of the checked-in SP1-shaped sample.
    fn sample_file(name: &str) -> Vec<u8> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/bls12_381/sp1_shaped_sample")
            .join(name);
        std::fs::read(&path).unwrap_or_else(|e| panic!("failed to read {path:?}: {e}"))
    }

    #[test]
    fn test_checked_in_sp1_shaped_sample() {
        use ark_serialize::CanonicalDeserialize;

        let read_vk = |name: &str| {
            VerifyingKey::<Bls12_381>::deserialize_compressed(&sample_file(name)[..]).unwrap()
        };
        let vk = read_vk("vk.bin");
        let vk_folded = read_vk("vk_folded.bin");

        let summary: serde_json::Value =
            serde_json::from_slice(&sample_file("sample.json")).unwrap();
        let hex32 = |field: &str| -> [u8; 32] {
            let hex = summary[field].as_str().unwrap();
            std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        };
        assert_eq!(summary["exit_code"], 0);
        assert_eq!(summary["proof_nonce"], 0);
        let constants = Sp1Constants::sp1_v6(&hex32("sp1_vkey_hash"), &hex32("vk_root"));
        assert_eq!(fold_sp1_constants(&vk, &constants), vk_folded);

        // Whether the folded key accepts the proof and raw public input of a run-time file.
        let accepts = |name: &str| -> bool {
            let run: serde_json::Value = serde_json::from_slice(&sample_file(name)).unwrap();
            let bytes =
                |field: &str| -> Vec<u8> { serde_json::from_value(run[field].clone()).unwrap() };
            let Ok(proof) = Proof::<Bls12_381>::deserialize_compressed(&bytes("groth16_proof")[..])
            else {
                return false;
            };
            let message = bytes("raw_public_input");
            assert_eq!(message.len(), 36);
            verify(&vk_folded, &[raw_public_input_scalar(&message)], &proof)
        };
        assert!(accepts("valid.json"));
        for rejected in [
            "wrong_game_idx.json",
            "wrong_operator.json",
            "swapped_a_c.json",
            "flipped_proof_bit.json",
        ] {
            assert!(!accepts(rejected), "{rejected} is accepted");
        }
    }

    #[test]
    fn test_raw_input_circuit_verifies_sp1_shaped_sample() {
        let message = [7u8; 36];
        let sample = Sp1ShapedSampleProof::for_message(constants(), &message, 1);
        let run = |message: [u8; 36]| -> bool {
            let input = Groth16Bls12RawInput {
                public: InputMessage { byte_arr: message },
                proof: sample.compressed_proof(),
                vk: sample.folded_vk(),
            };
            let out: StreamingResult<_, _, bool> = CircuitBuilder::streaming_execute(
                input,
                40_000,
                groth16_verify_compressed_over_raw_public_input,
            );
            out.output_value
        };
        assert!(run(message));
        assert!(!run([8u8; 36]));
    }
}
