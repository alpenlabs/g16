//! The pipeline and standalone verifier derive the same compact, sorted JSON.
//! Only independently reproduced manifest digests are suitable for verification.
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use ckt_fmtv5_types::v5::{a, c};
use serde_json::{Value, json};

pub const NAME: &str = "manifest.json";
pub const INPUTS: u64 = 1824;
pub const LAYOUT: &str = "36 raw bytes + 48/96/48 compressed A/B/C, LSB first";
pub const CONFIG: &str = "e558f072656ac2b7dc7d67704123db964df0b93db10d00ac875e0a858cfb4b53";

/// Check the physical file as well as the CKT checksum. The latter synthesizes
/// zeros for header padding and only reads the declared gate blocks.
pub async fn checked(path: &Path, program: &[u8], report: Option<&Value>) -> Result<Vec<u8>> {
    let fixture: Value = serde_json::from_slice(include_bytes!(
        "../../g16fixtures/fixtures/odd-popcount/vectors.json"
    ))?;
    ensure!(
        fixture["program_vk_hash"] == json!(program),
        "unknown program key"
    );

    let mut file = File::open(path)?;
    let mut block = vec![0; c::BLOCK_SIZE];
    file.read_exact(&mut block)?;
    let header = c::HeaderV5c::from_bytes(&block)?;
    let gates = header
        .and_gates
        .checked_add(header.xor_gates)
        .context("gate count overflow")?;
    ensure!(
        header.memo == program
            && header.primary_inputs == INPUTS
            && header.num_outputs == 1
            && (1..=a::MAX_WIRE_ID).contains(&gates)
            && (INPUTS + 3..=u32::MAX.into()).contains(&header.scratch_space)
            && block[c::HEADER_SIZE..].iter().all(|&b| b == 0)
            && file.metadata()?.len() == (2 + header.total_blocks()) * c::BLOCK_SIZE as u64,
        "invalid v5c dimensions, memo or padding"
    );
    header.validate().map_err(anyhow::Error::msg)?;
    if let Some(measured) = report {
        ensure!(
            measured["and_gates"] == header.and_gates
                && measured["xor_gates"] == header.xor_gates
                && measured["peak_scratch_slots"] == header.scratch_space,
            "v5c differs from the measured circuit"
        );
    }
    // CKT validates the upper bound. A verifier output cannot be an input or constant.
    let reader = c::ReaderV5c::open(path)?;
    let output = reader.outputs()[0];
    ensure!(
        u64::from(output) >= INPUTS + 2,
        "invalid verifier output slot"
    );
    drop(reader);

    // This verifier emits its verdict as the final AND. Preallocation preserves
    // gate order but remaps wire IDs to reusable slots.
    file.seek(SeekFrom::End(-(c::BLOCK_SIZE as i64)))?;
    file.read_exact(&mut block)?;
    let last = ((gates - 1) % c::GATES_PER_BLOCK as u64) as usize;
    let gate = c::GateV5c::from_bytes(&block[last * c::GATE_SIZE..]);
    ensure!(
        gate.out == output
            && c::get_gate_type(&block[c::TYPES_OFFSET..], last) == ckt_fmtv5_types::GateType::AND,
        "v5c output does not identify the final verdict"
    );
    ensure!(c::verify_v5c_checksum(path).await?, "v5c checksum mismatch");
    file.rewind()?;
    let mut digest = blake3::Hasher::new();
    digest.update_reader(file)?;
    let mut manifest = json!({
        "version": 1,
        "curve": "BLS12-381",
        "fixture": "odd-popcount",
        "sp1_revision": "fed63f14ba62814255f3d1a111afc4ff8abf2be1",
        // SHA-256 of the external guest entry point and the ELF used for both proofs.
        "guest_source_sha256": "dbf9d1af8a6051a94e2ff4017c570852daf510efe3ec9a7b71cafb825a7d3fc0",
        "guest_elf_sha256": "8f8c15168f76ba73d484e7f6dc59f32d5b3a59843aafb8f247afbc98f7a6158d",
        "program_vk_hash": header.memo,
        "gnark_vk_sha256": fixture["gnark_sha256"],
        "ark_vk_sha256": fixture["ark_sha256"],
        "vk_root": fixture["vk_root"],
        "exit_code": 0,
        "proof_nonce": 0,
        "digest": "BLAKE3, clear top 3 bits, big-endian",
        "framing": "non-TEE 484 bytes, 100-byte prefix, uncompressed A/B/C",
        "input_layout": LAYOUT,
        "config_blake3": CONFIG,
        "v5a_version": a::VERSION,
        "v5c_version": c::VERSION,
        "and_gates": header.and_gates,
        "xor_gates": header.xor_gates,
        "scratch_slots": header.scratch_space,
        "output_slot": output,
        "v5c_blake3": digest.finalize().to_string(),
    });
    manifest.sort_all_objects();
    Ok(serde_json::to_vec(&manifest)?)
}
