//! Host conversion for the non-TEE SP1 BLS12-381 Groth16 envelope.
//! The guest commits exactly 36 bytes. Its BLAKE3 digest is the sole live scalar.
use ark_groth16::{Groth16, Proof, VerifyingKey, prepare_verifying_key};
use g16ckt::{
    ark::{
        AffineRepr, CurveGroup, PrimeField,
        ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Compress, Validate},
        bls12_381::{Bls12_381, Fr, G1Projective},
    },
    gadgets::bigint::BigUint,
};
use sha2::{Digest, Sha256};

use super::INPUT_MESSAGE_LEN;

const COMPRESSED_PROOF_SIZE: usize = 192;
type G1Affine = <G1Projective as CurveGroup>::Affine;
type Key = VerifyingKey<Bls12_381>;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn scalar(bytes: &[u8; 32]) -> Result<Fr> {
    let integer = <Fr as PrimeField>::BigInt::try_from(BigUint::from_bytes_be(bytes))
        .expect("32 bytes fit in four limbs");
    Fr::from_bigint(integer).ok_or_else(|| "invalid SP1 scalar".into())
}

fn digest(message: &[u8; INPUT_MESSAGE_LEN]) -> Fr {
    let mut bytes = *blake3::hash(message).as_bytes();
    bytes[0] &= 0x1f;
    scalar(&bytes).expect("253 bits fit in Fr")
}

fn encode(value: &impl CanonicalSerialize, mode: Compress) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(value.serialized_size(mode));
    value.serialize_with_mode(&mut bytes, mode)?;
    Ok(bytes)
}

fn decode<T: CanonicalDeserialize + CanonicalSerialize>(bytes: &[u8], mode: Compress) -> Result<T> {
    let mut reader = bytes;
    // The BLS12-381 decoder in arkworks 0.5 assumes points are on the
    // curve during its subgroup check. Validate every point once with
    // Valid::check, which checks the curve equation before membership.
    let value = T::deserialize_with_mode(&mut reader, mode, Validate::No)?;
    value.check()?;
    if !reader.is_empty() || encode(&value, mode)? != bytes {
        return Err("noncanonical SP1 encoding".into());
    }
    Ok(value)
}

fn proof(bytes: &[u8], mode: Compress) -> Result<Proof<Bls12_381>> {
    let proof: Proof<Bls12_381> = decode(bytes, mode)?;
    if proof.a.is_zero() || proof.b.is_zero() || proof.c.is_zero() {
        return Err("SP1 proof point at infinity".into());
    }
    Ok(proof)
}

fn canonical_key(bytes: &[u8]) -> Result<Key> {
    // Check the vector count before handing the input to arkworks.
    if bytes.len() != 632 || bytes[336..344] != 6u64.to_le_bytes() {
        return Err("invalid SP1 canonical key framing".into());
    }
    let key: Key = decode(bytes, Compress::Yes)?;
    if key.gamma_g2.is_zero() || key.delta_g2.is_zero() {
        return Err("SP1 key has identity gamma or delta".into());
    }
    Ok(key)
}

// gnark has two extra G1 points and two empty commitment tables.
// See SP1 crates/verifier/src/groth16/ark_converter.rs.
fn gnark_key(bytes: &[u8]) -> Result<Key> {
    if bytes.len() != 732 || bytes[432..436] != 6u32.to_be_bytes() || bytes[724..] != [0; 8] {
        return Err("invalid SP1 gnark key framing".into());
    }
    for point in [&bytes[48..96], &bytes[288..336]] {
        let _ = decode::<G1Affine>(point, Compress::Yes)?;
    }
    canonical_key(
        &[
            &bytes[..48],
            &bytes[96..288],
            &bytes[336..432],
            &6u64.to_le_bytes(),
            &bytes[436..724],
        ]
        .concat(),
    )
}

fn fold(key: &Key, [program, exit, root, nonce]: [Fr; 4]) -> Key {
    let k = &key.gamma_abc_g1;
    let bias = k[0] + k[1] * program + k[3] * exit + k[4] * root + k[5] * nonce;
    Key {
        gamma_abc_g1: vec![bias.into_affine(), k[2]],
        ..key.clone()
    }
}

fn verify(key: &Key, proof: &Proof<Bls12_381>, public: &[Fr]) -> Result<bool> {
    let vk = prepare_verifying_key(key);
    let prepared = Groth16::<Bls12_381>::prepare_inputs(&vk, public)?;
    Ok(!prepared.into_affine().is_zero()
        && Groth16::<Bls12_381>::verify_proof_with_prepared_inputs(&vk, proof, &prepared)?)
}

// Pin wrapper keys separately from the guest and recursion root.
// Production parameters are not enabled.
struct Profile {
    gnark_sha256: [u8; 32],
    ark_sha256: [u8; 32],
    program: [u8; 32],
    root: [u8; 32],
}

// Development-only odd-popcount guest. The SDK prefix alone cannot identify a key.
const FIXTURES: &[Profile] = &[Profile {
    gnark_sha256: [
        162, 91, 15, 232, 104, 60, 244, 186, 149, 157, 52, 80, 162, 53, 75, 115, 133, 223, 75, 1,
        54, 251, 141, 151, 116, 142, 154, 176, 180, 208, 170, 56,
    ],
    ark_sha256: [
        154, 116, 230, 135, 82, 86, 69, 161, 161, 95, 161, 135, 113, 88, 92, 48, 148, 42, 116, 51,
        108, 176, 70, 168, 28, 135, 203, 91, 108, 167, 188, 119,
    ],
    program: [
        0, 212, 74, 41, 101, 151, 240, 176, 180, 118, 1, 189, 161, 75, 190, 238, 247, 125, 44, 199,
        145, 56, 117, 207, 118, 91, 78, 4, 126, 85, 23, 207,
    ],
    root: [
        0, 47, 133, 14, 233, 152, 151, 77, 108, 192, 14, 80, 205, 8, 20, 176, 152, 192, 91, 250,
        222, 70, 109, 40, 87, 50, 64, 208, 87, 242, 83, 82,
    ],
}];

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CompileConfig {
    groth16_vk_bytes: Vec<u8>,
    sp1_vkey_hash: [u8; 32],
    exit_code: [u8; 32],
    vk_root: [u8; 32],
    proof_nonce: [u8; 32],
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeConfig {
    raw_public_input: Vec<u8>,
    groth16_proof: Vec<u8>,
}

fn config<T: serde::de::DeserializeOwned>(reader: impl std::io::Read) -> Result<T> {
    use std::io::Read;
    let mut bytes = Vec::new();
    reader.take(4097).read_to_end(&mut bytes)?;
    if bytes.len() > 4096 {
        return Err("invalid SP1 oversized config".into());
    }
    Ok(serde_json::from_slice(&bytes)?)
}

/// Trusted key and four fixed inputs, including the required zero exit and nonce.
pub(crate) struct CompileTimeData {
    key: Key,
    profile: &'static Profile,
    fixed: [Fr; 4],
}

/// Bytes supplied to the circuit, in wire order. These are untrusted inputs.
pub(crate) struct RunTimeData {
    message: [u8; INPUT_MESSAGE_LEN],
    proof: [u8; COMPRESSED_PROOF_SIZE],
}

impl CompileTimeData {
    /// Import the original gnark VK, 32-byte program hash and recursion root.
    pub(crate) fn from_gnark(
        vk: &[u8],
        program: &[u8],
        root: &[u8],
        allow_fixtures: bool,
    ) -> Result<Self> {
        let key = gnark_key(vk)?;
        let parameters = Self::checked(key, program, root, allow_fixtures)?;
        if Sha256::digest(vk)[..] != parameters.profile.gnark_sha256 {
            return Err("unknown SP1 gnark key".into());
        }
        Ok(parameters)
    }

    fn checked(key: Key, program: &[u8], root: &[u8], allow_fixtures: bool) -> Result<Self> {
        if !allow_fixtures {
            return Err("SP1 fixture requires explicit consent".into());
        }
        let digest = Sha256::digest(encode(&key, Compress::Yes)?);
        let profile = FIXTURES
            .iter()
            .find(|p| p.program == program && p.root == root && p.ark_sha256 == digest[..])
            .ok_or("unknown SP1 fixture parameters")?;
        let fixed = [
            scalar(&profile.program)?,
            Fr::from(0u8),
            scalar(&profile.root)?,
            Fr::from(0u8),
        ];
        Ok(Self {
            key,
            profile,
            fixed,
        })
    }

    pub(crate) fn from_json(reader: impl std::io::Read, allow_fixtures: bool) -> Result<Self> {
        let cfg: CompileConfig = config(reader)?;
        if cfg.exit_code != [0; 32] || cfg.proof_nonce != [0; 32] {
            return Err("invalid SP1 exit code or nonce".into());
        }
        Self::checked(
            canonical_key(&cfg.groth16_vk_bytes)?,
            &cfg.sp1_vkey_hash,
            &cfg.vk_root,
            allow_fixtures,
        )
    }

    pub(crate) fn to_json(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&CompileConfig {
            groth16_vk_bytes: encode(&self.key, Compress::Yes)?,
            sp1_vkey_hash: self.profile.program,
            exit_code: [0; 32],
            vk_root: self.profile.root,
            proof_nonce: [0; 32],
        })?)
    }

    /// Return the 32-byte big-endian program hash, retaining leading zeros.
    pub(crate) fn memo(&self) -> [u8; 32] {
        self.profile.program
    }

    /// Fold the four fixed inputs into the bias, leaving only the digest.
    pub(crate) fn folded_key(&self) -> Key {
        fold(&self.key, self.fixed)
    }

    fn public_inputs(&self, message: &[u8; INPUT_MESSAGE_LEN]) -> [Fr; 5] {
        let [program, exit, root, nonce] = self.fixed;
        [program, digest(message), exit, root, nonce]
    }

    /// Validate the SDK's non-TEE proof bytes and separate public values before export.
    pub(crate) fn import(&self, envelope: &[u8], values: &[u8]) -> Result<RunTimeData> {
        if envelope.len() != 484
            || envelope[..4] != self.profile.gnark_sha256[..4]
            || envelope[4..36] != [0; 32]
            || envelope[36..68] != self.profile.root
            || envelope[68..100] != [0; 32]
        {
            return Err("invalid SP1 proof header".into());
        }
        let message = values
            .try_into()
            .map_err(|_| "invalid SP1 public values length")?;
        let proof = proof(&envelope[100..], Compress::No)?;
        if !verify(&self.key, &proof, &self.public_inputs(&message))? {
            return Err("invalid SP1 proof for these public values".into());
        }
        let compressed = encode(&proof, Compress::Yes)?;
        RunTimeData::new(message, &compressed)
    }

    /// Native all-five-input oracle with the same final identity rule as the circuit.
    #[cfg(test)]
    fn verify(&self, input: &RunTimeData) -> Result<bool> {
        verify(
            &self.key,
            &proof(&input.proof, Compress::Yes)?,
            &self.public_inputs(&input.message),
        )
    }
}

impl RunTimeData {
    const N_BITS: usize = (INPUT_MESSAGE_LEN + COMPRESSED_PROOF_SIZE) * 8;

    /// Emit the 36 raw bytes, then A, B and C, least-significant bit first per byte.
    pub(crate) fn to_bits(&self) -> [bool; Self::N_BITS] {
        let mut bits = [false; Self::N_BITS];
        let bytes = self.message.iter().chain(&self.proof);
        for (chunk, byte) in bits.chunks_exact_mut(8).zip(bytes) {
            for (i, bit) in chunk.iter_mut().enumerate() {
                *bit = byte & (1 << i) != 0;
            }
        }
        bits
    }

    fn new(message: [u8; INPUT_MESSAGE_LEN], bytes: &[u8]) -> Result<Self> {
        let compressed = bytes.try_into().map_err(|_| "invalid SP1 proof length")?;
        proof(bytes, Compress::Yes)?;
        Ok(Self {
            message,
            proof: compressed,
        })
    }

    /// Parse a runtime input. A well-formed proof still needs verification.
    pub(crate) fn from_json(reader: impl std::io::Read) -> Result<Self> {
        let cfg: RuntimeConfig = config(reader)?;
        let message = cfg
            .raw_public_input
            .try_into()
            .map_err(|_| "invalid SP1 public values length")?;
        Self::new(message, &cfg.groth16_proof)
    }

    pub(crate) fn to_json(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&RuntimeConfig {
            raw_public_input: self.message.to_vec(),
            groth16_proof: self.proof.to_vec(),
        })?)
    }
}

#[cfg(test)]
mod tests;
