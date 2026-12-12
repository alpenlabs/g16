use std::{fs, path::Path};

use anyhow::{Context, Result, bail};
use g16ckt::gadgets::bls12_381::sample::SampleProof;
use serde_json::json;
use tracing::info;

const DEFAULT_MESSAGE: &[u8; 36] = b"g16 bls12-381 sample raw public in!!";

fn unhex(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        bail!("odd-length hex");
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).context("invalid hex"))
        .collect()
}

/// Write `vk.bin` (for `gen-bls12-381 --vk`) and `run_time.json` (for
/// `g16gen write-input-bits`) for a sample proof over `message`.
pub fn write_bls12_381_sample(out: &Path, message: Option<&str>, seed: u64) -> Result<()> {
    let message = match message {
        Some(hex) => unhex(hex)?,
        None => DEFAULT_MESSAGE.to_vec(),
    };
    if message.len() != 36 {
        bail!("raw public input must be 36 bytes, got {}", message.len());
    }

    let sample = SampleProof::for_message(&message, seed);
    fs::create_dir_all(out).with_context(|| format!("failed to create {:?}", out))?;
    fs::write(out.join("vk.bin"), sample.compressed_vk()).context("failed to write vk.bin")?;
    let run_time = json!({
        "curve": "bls12_381",
        "groth16_proof": sample.compressed_proof().to_vec(),
        "raw_public_input": message,
    });
    fs::write(
        out.join("run_time.json"),
        serde_json::to_vec_pretty(&run_time)?,
    )
    .context("failed to write run_time.json")?;
    info!(dir = ?out, "wrote vk.bin and run_time.json");
    Ok(())
}
