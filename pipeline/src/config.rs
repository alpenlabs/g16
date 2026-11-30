use std::{fs, path::Path};

use anyhow::{Context, Result};
use g16ckt::ark::ark_serialize::CanonicalSerialize;
use serde_json::json;
use sp1_verifier::GROTH16_VK_BYTES;

use crate::{gnark_vk, proof::CompileTimeInputs};

/// Compressed arkworks serialization of SP1's Groth16 verifying key, in the format
/// `g16gen` deserializes from `compile_time.json`.
fn groth16_vk_bytes() -> Result<Vec<u8>> {
    let vk = gnark_vk::parse_verifying_key(&GROTH16_VK_BYTES)
        .context("failed to parse SP1 Groth16 VK")?;
    let mut vk_bytes = Vec::with_capacity(vk.compressed_size());
    vk.serialize_compressed(&mut vk_bytes)
        .context("failed to ark-serialize Groth16 VK")?;
    Ok(vk_bytes)
}

pub fn write_compile_time_json(out_path: &Path, compile: &CompileTimeInputs) -> Result<()> {
    let json = json!({
        "groth16_vk_bytes": groth16_vk_bytes()?,
        "sp1_vkey_hash": compile.sp1_vkey_hash,
        "exit_code": compile.exit_code,
        "vk_root": compile.vk_root,
        "proof_nonce": compile.proof_nonce,
    });

    fs::write(out_path, serde_json::to_vec_pretty(&json)?)
        .with_context(|| format!("failed to write {:?}", out_path))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `groth16_vk_bytes` as produced by `sp1-verifier` 6.9.0's own arkworks converter
    /// (`load_ark_groth16_verifying_key_from_bytes`, serialized with arkworks 0.5),
    /// which the pipeline used before converting the key itself.
    ///
    /// These bytes are embedded in `compile_time.json` and determine the generated
    /// circuit. If an `sp1-verifier` update changes this test's result, the circuit
    /// changes too: regenerate the fixture only after confirming the new key with an
    /// independent converter, such as `sp1-verifier`'s.
    const EXPECTED_VK_HEX: &str = include_str!("../testdata/sp1_groth16_vk.ark.hex");

    #[test]
    fn groth16_vk_bytes_match_sp1_converter() {
        let expected: String = EXPECTED_VK_HEX.split_whitespace().collect();
        let actual: String = groth16_vk_bytes()
            .expect("VK bytes are produced")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(actual, expected);
    }
}
