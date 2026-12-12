use std::{fs, path::Path};

use anyhow::{Context, Result, bail};
use g16ckt::gadgets::bls12_381::sample::{
    SampleProof, Sp1Constants, Sp1ShapedSampleProof, compress,
};
use serde_json::json;
use sp1_verifier::VK_ROOT_BYTES;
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

fn unhex32(name: &str, s: &str) -> Result<[u8; 32]> {
    unhex(s)?
        .try_into()
        .map_err(|v: Vec<u8>| anyhow::anyhow!("{name} must be 32 bytes, got {}", v.len()))
}

fn raw_message_run_time(proof: &[u8], message: &[u8]) -> serde_json::Value {
    json!({
        "curve": "bls12_381",
        "groth16_proof": proof,
        "raw_public_input": message,
    })
}

/// Write a sample proof with the public inputs of an SP1 v6 counterproof.
///
/// The raw public input is `operator_pubkey || game_idx` (little-endian), 36 bytes. The
/// files are:
/// - `vk.bin`: verifying key over the five SP1 public inputs
/// - `vk_folded.bin`: the same key with the four fixed inputs folded in, for `gen-bls12-381 --vk`
/// - `valid.json`: `run_time.json` of the accepted proof
/// - `wrong_game_idx.json`, `wrong_operator.json`, `swapped_a_c.json`, `flipped_proof_bit.json`:
///   `run_time.json` of inputs the circuit rejects
/// - `sample.json`: the inputs above in hex, for consumers that do not read `run_time.json`
pub fn write_sp1_shaped_sample(
    out: &Path,
    sp1_vkey_hash: &str,
    operator_pubkey: &str,
    game_idx: u32,
    seed: u64,
) -> Result<()> {
    let sp1_vkey_hash = unhex32("sp1 vkey hash", sp1_vkey_hash)?;
    let operator = unhex32("operator pubkey", operator_pubkey)?;
    let vk_root: [u8; 32] = VK_ROOT_BYTES
        .as_slice()
        .try_into()
        .context("SP1 vk root is not 32 bytes")?;
    let message = |operator: &[u8; 32], game_idx: u32| -> Vec<u8> {
        [&operator[..], &game_idx.to_le_bytes()].concat()
    };

    let constants = Sp1Constants::sp1_v6(&sp1_vkey_hash, &vk_root);
    let valid_message = message(&operator, game_idx);
    let sample = Sp1ShapedSampleProof::for_message(constants, &valid_message, seed);
    let proof = sample.compressed_proof();

    let mut other_operator = operator;
    other_operator[31] ^= 1;
    let swapped = sample.compressed_proof_swapped_a_c();
    let mut flipped = proof;
    flipped[100] ^= 0x04;

    fs::create_dir_all(out).with_context(|| format!("failed to create {:?}", out))?;
    let write = |name: &str, bytes: &[u8]| {
        fs::write(out.join(name), bytes).with_context(|| format!("failed to write {name}"))
    };
    write("vk.bin", &compress(&sample.vk))?;
    write("vk_folded.bin", &compress(&sample.folded_vk()))?;
    for (name, proof, message, accepted) in [
        ("valid", &proof[..], valid_message.clone(), true),
        (
            "wrong_game_idx",
            &proof[..],
            message(&operator, game_idx.wrapping_add(1)),
            false,
        ),
        (
            "wrong_operator",
            &proof[..],
            message(&other_operator, game_idx),
            false,
        ),
        ("swapped_a_c", &swapped[..], valid_message.clone(), false),
        (
            "flipped_proof_bit",
            &flipped[..],
            valid_message.clone(),
            false,
        ),
    ] {
        if sample.accepts(proof, &message) != accepted {
            bail!("arkworks verification of {name} is not {accepted}");
        }
        write(
            &format!("{name}.json"),
            &serde_json::to_vec_pretty(&raw_message_run_time(proof, &message))?,
        )?;
    }

    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let summary = json!({
        "curve": "bls12_381",
        "seed": seed,
        "sp1_vkey_hash": hex(&sp1_vkey_hash),
        "exit_code": 0,
        "vk_root": hex(&vk_root),
        "proof_nonce": 0,
        "operator_pubkey": hex(&operator),
        "game_idx": game_idx,
        "raw_public_input": hex(&valid_message),
        "committed_values_digest_le": hex(&compress(&sample.digest)),
        "groth16_proof": hex(&proof),
        "groth16_proof_swapped_a_c": hex(&swapped),
        "groth16_proof_flipped_bit": hex(&flipped),
    });
    write("sample.json", &serde_json::to_vec_pretty(&summary)?)?;
    info!(dir = ?out, "wrote SP1-shaped sample");
    Ok(())
}
