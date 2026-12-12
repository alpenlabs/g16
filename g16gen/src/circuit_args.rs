use std::{fs, path::PathBuf};

use g16ckt::{
    ark::{CurveGroup, ark_serialize::CanonicalDeserialize},
    gadgets::{
        bigint::BigUint,
        bls12_381::{
            compressed::{
                Groth16Bls12CompressedInput, Groth16Bls12RawInput,
                PROOF_BYTES as BLS12_381_PROOF_BYTES,
            },
            g1::ArkFr,
        },
        groth16::{Groth16VerifyCompressedRawInput, ProofType},
        hash::blake3::InputMessage,
    },
};
use serde::{Deserialize, de::DeserializeOwned};

/// Size of raw input message
/// Raw input is concatenation of multiple serialized fields (say deposit index and operator pub key)
/// How the values are serialized and ordered depends upon the host program
/// For SP1, `SP1ProofWithPublicValues::public_values` holds this value from which we can obtain it
pub(crate) const INPUT_MESSAGE_LEN: usize = 36;
/// Size of Compressed Groth16 Proof
/// SP1 represents groth16 proof in gnark format (128 bytes total) with an extra 4 bytes of groth16 vkey hash prepended.
/// We do not require the 4 bytes of prepended vkey hash and as such do not consider it.
const COMPRESSED_PROOF_SIZE: usize = 128;
/// We use default proof type of GNARK
/// This dictates how the `RunTimeData::groth16_proof` is deserialized
const DEFAULT_PROOF_TYPE: ProofType = ProofType::GNARK;

/// Pairing curve of the Groth16 verifier, read from the `curve` field of either config.
#[derive(Debug, Default, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Curve {
    /// SP1 v6 Groth16 proofs
    #[default]
    Bn254,
    /// Groth16 proofs over BLS12-381, public input form set by `public_input`
    Bls12_381,
}

#[derive(Deserialize)]
struct CurveTag {
    #[serde(default)]
    curve: Curve,
}

fn parse_json<T: DeserializeOwned>(path: &PathBuf) -> Result<T, Box<dyn std::error::Error>> {
    Ok(serde_json::from_str(&fs::read_to_string(path)?)?)
}

impl Curve {
    pub(crate) fn of_config(path: &PathBuf) -> Result<Self, Box<dyn std::error::Error>> {
        Ok(parse_json::<CurveTag>(path)?.curve)
    }
}

/// Parameters required to generate binary circuit
/// Example in example_config/compile_time.json
#[derive(Debug, Deserialize)]
pub(crate) struct CompileTimeData {
    /// Groth16 Verification Key
    /// We use `ark_groth16::VerifyingKey` to deserialize the byte array,
    /// so the byte array should be in matching serialized format.
    /// In the context of proof generated from zkvm, groth16_vk remains same
    /// irrespective of any changes to host program
    groth16_vk_bytes: Vec<u8>,
    /// SP1 Verification Key Hash (public input index 1)
    /// Represents commitment of host program
    /// This field is specific to SP1 ZKVM, other zkvm's could use one or more
    /// of such fields which are known in compile time.
    /// This field is used as input by sp1's groth16 verifier, which is host program agnostic
    sp1_vkey_hash: String,
    /// Exit code (public input index 3) - SP1 v6 constant, typically "0"
    exit_code: String,
    /// VK root (public input index 4) - SP1 v6 constant
    vk_root: String,
    /// Proof nonce (public input index 5) - SP1 v6 constant, typically "0"
    proof_nonce: String,
}

impl CompileTimeData {
    /// parse file
    pub(crate) fn parse(path: PathBuf) -> Result<Self, Box<dyn std::error::Error>> {
        let contents = fs::read_to_string(path)?;
        let raw: CompileTimeData = serde_json::from_str(&contents)?;
        Ok(raw)
    }

    /// Convert into Groth16VerifyCompressedRawInput.
    /// Runtime params are filled with empty values as their value doesn't dictate the
    /// configuration of binary circuit for which this function is used.
    pub(crate) fn into_compiletime_input(
        self,
    ) -> Groth16VerifyCompressedRawInput<INPUT_MESSAGE_LEN> {
        let raw_public_input: [u8; INPUT_MESSAGE_LEN] = [0; INPUT_MESSAGE_LEN];
        let proof_bytes: [u8; COMPRESSED_PROOF_SIZE] = [0; COMPRESSED_PROOF_SIZE];

        let mut vk: ark_groth16::VerifyingKey<ark_bn254::Bn254> =
            ark_groth16::VerifyingKey::deserialize_compressed_unchecked(&self.groth16_vk_bytes[..])
                .unwrap();

        // SP1 v6 has 5 public inputs with gamma_abc_g1 having 6 elements:
        // [0]: constant term (bias)
        // [1]: sp1_vkey_hash (compile-time constant)
        // [2]: committed_values_digest (runtime variable - kept)
        // [3]: exit_code (compile-time constant)
        // [4]: vk_root (compile-time constant)
        // [5]: proof_nonce (compile-time constant)
        //
        // Effect of raw public inputs known in compile time (e.g. SP1_VKEY_HASH) can be embedded into the circuit
        // through vk_y0 of groth16 verification key.
        // Given:
        // vk_y = (vk_y0, vk_y1, ..., vk_yn)
        // ks = (1, k1,...,kn)
        // For n scalars, you have n+1 verification key, with vk_y0 being something like a bias
        // if k1 is a hardcoded constant, obtain vk_y0' = vk_y0 + vk_y1 * k1.
        // Run msm with this vk_y0' and the rest of the n-1 variable scalars.
        // Since, vk_y0' will be a part of compile time constants, it will be embedded in binary circuit and as such be verifiable
        assert_eq!(
            vk.gamma_abc_g1.len(),
            6,
            "expected gamma_abc_g1 to contain 1 constant term plus 5 public input coefficients"
        );

        let sp1_vkey_hash: ark_bn254::Fr = self.sp1_vkey_hash.parse::<BigUint>().unwrap().into();
        let truncated_sp1_vkey_hash_bytes =
            self.sp1_vkey_hash.parse::<BigUint>().unwrap().to_bytes_be();
        let mut sp1_vkey_hash_bytes = vec![0u8; 32 - truncated_sp1_vkey_hash_bytes.len()];
        sp1_vkey_hash_bytes.extend_from_slice(&truncated_sp1_vkey_hash_bytes);
        let exit_code: ark_bn254::Fr = self.exit_code.parse::<BigUint>().unwrap().into();
        let vk_root: ark_bn254::Fr = self.vk_root.parse::<BigUint>().unwrap().into();
        let proof_nonce: ark_bn254::Fr = self.proof_nonce.parse::<BigUint>().unwrap().into();

        // Fold constant public inputs into gamma_abc_g1[0], keep committed_values_digest coefficient
        let committed_values_gamma = vk.gamma_abc_g1[2];
        let folded_gamma0 = vk.gamma_abc_g1[0]
            + vk.gamma_abc_g1[1] * sp1_vkey_hash
            + vk.gamma_abc_g1[3] * exit_code
            + vk.gamma_abc_g1[4] * vk_root
            + vk.gamma_abc_g1[5] * proof_nonce;

        // After folding, only committed_values_digest remains as the live public input
        vk.gamma_abc_g1 = vec![folded_gamma0.into_affine(), committed_values_gamma];

        let gnark_proof_bits: Vec<bool> = {
            let gnark_proof_bits: Vec<bool> = proof_bytes
                .iter()
                .flat_map(|&b| (0..8).map(move |i| ((b >> i) & 1) == 1))
                .collect();
            gnark_proof_bits
        };

        Groth16VerifyCompressedRawInput {
            public: InputMessage {
                byte_arr: raw_public_input,
            },
            proof: gnark_proof_bits.try_into().unwrap(),
            vk,
            vk_hash_bytes: sp1_vkey_hash_bytes.try_into().unwrap(),
            proof_type: DEFAULT_PROOF_TYPE,
        }
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct RunTimeData {
    /// SP1 Groth16 Proof
    /// Proof in compressed gnark format
    groth16_proof: Vec<u8>,
    /// Public input committed by zkvm's host program
    /// It's called `raw` here because it is processed (hashed and converted to Fr)
    /// before feeding as an input to groth16 verifier
    raw_public_input: Vec<u8>,
}

impl RunTimeData {
    pub(crate) fn parse(path: PathBuf) -> Result<Self, Box<dyn std::error::Error>> {
        let contents = fs::read_to_string(path)?;
        let raw: RunTimeData = serde_json::from_str(&contents)?;
        Ok(raw)
    }

    /// Convert into Groth16VerifyCompressedRawInput.
    /// Compile-time params are filled with empty values as their value doesn't dictate the
    /// representation or use of runtime data for which this function is used.
    pub(crate) fn into_runtime_input(self) -> Groth16VerifyCompressedRawInput<INPUT_MESSAGE_LEN> {
        let raw_public_input: [u8; INPUT_MESSAGE_LEN] = self.raw_public_input.try_into().unwrap();
        let proof_bytes: [u8; COMPRESSED_PROOF_SIZE] = self.groth16_proof.try_into().unwrap();
        let vk = ark_groth16::VerifyingKey::default();
        let vk_hash_bytes = [0u8; 32];
        let gnark_proof_bits: Vec<bool> = {
            let gnark_proof_bits: Vec<bool> = proof_bytes
                .iter()
                .flat_map(|&b| (0..8).map(move |i| ((b >> i) & 1) == 1))
                .collect();
            gnark_proof_bits
        };
        Groth16VerifyCompressedRawInput {
            public: InputMessage {
                byte_arr: raw_public_input,
            },
            proof: gnark_proof_bits.try_into().unwrap(),
            vk,
            vk_hash_bytes,
            proof_type: DEFAULT_PROOF_TYPE,
        }
    }
}

/// How the BLS12-381 circuit receives its public inputs, read from `public_input`.
#[derive(Debug, Default, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Bls12PublicInput {
    /// One public input, `BLAKE3` of a 36-byte raw message
    #[default]
    RawMessage,
    /// The public inputs themselves, as scalars
    Scalars,
}

/// A BLS12-381 verifier input in either public input form, or the input of the stub circuit.
pub(crate) enum Bls12Input {
    RawMessage(Groth16Bls12RawInput<INPUT_MESSAGE_LEN>),
    Scalars(Groth16Bls12CompressedInput),
    MessageBitStub(MessageBitStub),
}

/// Circuits with the verifier's input wires and a trivial function, read from `stub`.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Bls12Stub {
    /// Outputs the least significant bit of message byte [`STUB_SELECTOR_BYTE`]
    MessageBit,
}

/// Message byte whose least significant bit the stub circuit outputs: the first byte after
/// a 32-byte key, which is the low byte of a little-endian index stored after it.
pub(crate) const STUB_SELECTOR_BYTE: usize = 32;

/// The raw-message verifier input, built into the stub circuit instead of the verifier.
pub(crate) struct MessageBitStub(pub(crate) Groth16Bls12RawInput<INPUT_MESSAGE_LEN>);

/// BLS12-381 compile-time parameters.
#[derive(Debug, Deserialize)]
pub(crate) struct Bls12CompileTimeData {
    #[serde(default)]
    public_input: Bls12PublicInput,
    /// arkworks-compressed `VerifyingKey<Bls12_381>`; with `raw_message`, exactly one public input
    #[serde(default)]
    groth16_vk_bytes: Vec<u8>,
    /// Build a stub circuit over the `raw_message` input wires; no verifying key is read
    #[serde(default)]
    stub: Option<Bls12Stub>,
}

impl Bls12CompileTimeData {
    pub(crate) fn parse(path: PathBuf) -> Result<Self, Box<dyn std::error::Error>> {
        parse_json(&path)
    }

    /// Runtime fields are zero; they do not change the circuit.
    pub(crate) fn into_compiletime_input(self) -> Bls12Input {
        let proof = [0; BLS12_381_PROOF_BYTES];
        if let Some(Bls12Stub::MessageBit) = self.stub {
            assert!(
                matches!(self.public_input, Bls12PublicInput::RawMessage),
                "the stub circuit takes the raw_message inputs"
            );
            return Bls12Input::MessageBitStub(MessageBitStub(Groth16Bls12RawInput {
                public: InputMessage {
                    byte_arr: [0; INPUT_MESSAGE_LEN],
                },
                proof,
                vk: ark_groth16::VerifyingKey::default(),
            }));
        }
        let vk = ark_groth16::VerifyingKey::deserialize_compressed(&self.groth16_vk_bytes[..])
            .expect("BLS12-381 verifying key");
        match self.public_input {
            Bls12PublicInput::RawMessage => {
                assert_eq!(
                    vk.gamma_abc_g1.len(),
                    2,
                    "expected a verifying key with one public input"
                );
                Bls12Input::RawMessage(Groth16Bls12RawInput {
                    public: InputMessage {
                        byte_arr: [0; INPUT_MESSAGE_LEN],
                    },
                    proof,
                    vk,
                })
            }
            Bls12PublicInput::Scalars => {
                assert!(
                    !vk.gamma_abc_g1.is_empty(),
                    "verifying key has no gamma_abc_g1 entries"
                );
                Bls12Input::Scalars(Groth16Bls12CompressedInput {
                    public: vec![Default::default(); vk.gamma_abc_g1.len() - 1],
                    proof,
                    vk,
                })
            }
        }
    }
}

/// BLS12-381 runtime data: a 192-byte compressed proof, and either the raw public input
/// or the public inputs as 32-byte little-endian scalars.
#[derive(Debug, Deserialize)]
pub(crate) struct Bls12RunTimeData {
    #[serde(default)]
    public_input: Bls12PublicInput,
    groth16_proof: Vec<u8>,
    #[serde(default)]
    raw_public_input: Vec<u8>,
    #[serde(default)]
    public_inputs: Vec<Vec<u8>>,
}

impl Bls12RunTimeData {
    pub(crate) fn parse(path: PathBuf) -> Result<Self, Box<dyn std::error::Error>> {
        parse_json(&path)
    }

    /// The verifying key is a placeholder; it does not change the input bits.
    pub(crate) fn into_runtime_input(self) -> Bls12Input {
        let proof = self
            .groth16_proof
            .try_into()
            .expect("192-byte compressed proof");
        let vk = ark_groth16::VerifyingKey::default();
        match self.public_input {
            Bls12PublicInput::RawMessage => assert!(
                self.public_inputs.is_empty(),
                "public_inputs is only read with \"public_input\": \"scalars\""
            ),
            Bls12PublicInput::Scalars => assert!(
                self.raw_public_input.is_empty(),
                "raw_public_input is not read with \"public_input\": \"scalars\""
            ),
        }
        match self.public_input {
            Bls12PublicInput::RawMessage => Bls12Input::RawMessage(Groth16Bls12RawInput {
                public: InputMessage {
                    byte_arr: self
                        .raw_public_input
                        .try_into()
                        .expect("36-byte raw public input"),
                },
                proof,
                vk,
            }),
            Bls12PublicInput::Scalars => Bls12Input::Scalars(Groth16Bls12CompressedInput {
                public: self
                    .public_inputs
                    .iter()
                    .map(|b| {
                        assert_eq!(b.len(), 32, "public input must be 32 bytes");
                        ArkFr::deserialize_compressed(&b[..]).expect("canonical BLS12-381 scalar")
                    })
                    .collect(),
                proof,
                vk,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The BLS12-381 scalar field modulus, little-endian.
    fn modulus_le() -> Vec<u8> {
        let mut be = (0..64)
            .step_by(2)
            .map(|i| {
                u8::from_str_radix(
                    &"73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001"[i..i + 2],
                    16,
                )
                .unwrap()
            })
            .collect::<Vec<u8>>();
        be.reverse();
        be
    }

    fn runtime(json: serde_json::Value) -> Bls12Input {
        serde_json::from_value::<Bls12RunTimeData>(json)
            .unwrap()
            .into_runtime_input()
    }

    #[test]
    fn test_bls12_runtime_public_input_forms() {
        let proof: Vec<u8> = (0..BLS12_381_PROOF_BYTES as u8).collect();

        let Bls12Input::RawMessage(raw) = runtime(serde_json::json!({
            "curve": "bls12_381",
            "groth16_proof": proof,
            "raw_public_input": vec![7u8; INPUT_MESSAGE_LEN],
        })) else {
            panic!("raw_message is the default");
        };
        assert_eq!(raw.public.byte_arr, [7u8; INPUT_MESSAGE_LEN]);
        assert_eq!(raw.proof.to_vec(), proof);

        let (mut one, mut two) = ([0u8; 32], [0u8; 32]);
        one[0] = 1;
        two[0] = 2;
        let Bls12Input::Scalars(scalars) = runtime(serde_json::json!({
            "curve": "bls12_381",
            "public_input": "scalars",
            "groth16_proof": proof,
            "public_inputs": [one, two],
        })) else {
            panic!("expected scalars");
        };
        assert_eq!(scalars.public, vec![ArkFr::from(1u64), ArkFr::from(2u64)]);
        assert_eq!(scalars.proof.to_vec(), proof);
    }

    #[test]
    fn test_bls12_example_configs_parse() {
        let config = |name: &str| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("example_config")
                .join(name)
        };

        let path = config("bls12_381_compile_time.json");
        assert!(matches!(Curve::of_config(&path).unwrap(), Curve::Bls12_381));
        let Bls12Input::RawMessage(input) = Bls12CompileTimeData::parse(path)
            .unwrap()
            .into_compiletime_input()
        else {
            panic!("expected the raw_message verifier");
        };
        assert_eq!(input.vk.gamma_abc_g1.len(), 2);

        let path = config("bls12_381_stub_compile_time.json");
        assert!(matches!(Curve::of_config(&path).unwrap(), Curve::Bls12_381));
        assert!(matches!(
            Bls12CompileTimeData::parse(path)
                .unwrap()
                .into_compiletime_input(),
            Bls12Input::MessageBitStub(_)
        ));

        let path = config("bls12_381_run_time.json");
        assert!(matches!(Curve::of_config(&path).unwrap(), Curve::Bls12_381));
        let Bls12Input::RawMessage(input) =
            Bls12RunTimeData::parse(path).unwrap().into_runtime_input()
        else {
            panic!("expected the raw_message input");
        };
        assert_eq!(input.proof.len(), BLS12_381_PROOF_BYTES);
    }

    #[test]
    #[should_panic(expected = "raw_public_input is not read")]
    fn test_bls12_runtime_rejects_mixed_forms() {
        runtime(serde_json::json!({
            "curve": "bls12_381",
            "public_input": "scalars",
            "groth16_proof": vec![0u8; BLS12_381_PROOF_BYTES],
            "raw_public_input": vec![0u8; INPUT_MESSAGE_LEN],
            "public_inputs": [],
        }));
    }

    #[test]
    #[should_panic(expected = "canonical BLS12-381 scalar")]
    fn test_bls12_runtime_rejects_non_canonical_scalar() {
        runtime(serde_json::json!({
            "curve": "bls12_381",
            "public_input": "scalars",
            "groth16_proof": vec![0u8; BLS12_381_PROOF_BYTES],
            "public_inputs": [modulus_le()],
        }));
    }
}
