use std::{fs, path::Path};

use anyhow::{Context, Result, anyhow};
use ark_serialize::CanonicalSerialize;
use serde_json::json;
use sp1_verifier::{GROTH16_VK_BYTES, load_ark_groth16_verifying_key_from_bytes};

use crate::proof::CompileTimeInputs;

pub fn write_compile_time_json(out_path: &Path, compile: &CompileTimeInputs) -> Result<()> {
    let ark_vk = load_ark_groth16_verifying_key_from_bytes(&GROTH16_VK_BYTES)
        .map_err(|e| anyhow!("failed to parse SP1 Groth16 VK: {e:?}"))?;
    let mut vk_bytes = Vec::with_capacity(ark_vk.serialized_size(ark_serialize::Compress::Yes));
    ark_vk
        .serialize_compressed(&mut vk_bytes)
        .context("failed to ark-serialize Groth16 VK")?;

    let json = json!({
        "groth16_vk_bytes": vk_bytes,
        "sp1_vkey_hash": compile.sp1_vkey_hash,
        "exit_code": compile.exit_code,
        "vk_root": compile.vk_root,
        "proof_nonce": compile.proof_nonce,
    });

    fs::write(out_path, serde_json::to_vec_pretty(&json)?)
        .with_context(|| format!("failed to write {:?}", out_path))?;
    Ok(())
}

/// How the BLS12-381 circuit receives its public inputs.
#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum Bls12PublicInput {
    /// One public input, `BLAKE3` of a 36-byte raw message
    RawMessage,
    /// The public inputs themselves, as scalars
    Scalars,
}

/// `compile_time.json` for the BLS12-381 verifier: the arkworks-compressed VK.
pub fn write_bls12_381_compile_time_json(
    out_path: &Path,
    vk_bytes: &[u8],
    public_input: Bls12PublicInput,
) -> Result<()> {
    let public_input = match public_input {
        Bls12PublicInput::RawMessage => "raw_message",
        Bls12PublicInput::Scalars => "scalars",
    };
    let json = json!({
        "curve": "bls12_381",
        "public_input": public_input,
        "groth16_vk_bytes": vk_bytes,
    });
    fs::write(out_path, serde_json::to_vec_pretty(&json)?)
        .with_context(|| format!("failed to write {:?}", out_path))?;
    Ok(())
}
