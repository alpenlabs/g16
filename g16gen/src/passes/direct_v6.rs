use std::path::Path;

use g16ckt::gadgets::groth16::{
    Groth16VerifyCompressedRawInput, groth16_verify_compressed_over_raw_public_input,
};
use tracing::info;

use g16gen::modes::direct_v6::{
    DirectV6Error, DirectV6Options, DirectV6Summary, emit_v6_with_options,
};

/// Compile the Groth16 verifier circuit directly to CKT v6 (`ckt-Zk2u`) in a single streaming pass.
pub fn run_direct_v6_pass<const N: usize>(
    inputs: &Groth16VerifyCompressedRawInput<N>,
    output_path: &Path,
    zstd_level: i32,
    enable_gadgets: bool,
) -> Result<DirectV6Summary, DirectV6Error> {
    let options = DirectV6Options {
        zstd_level,
        show_progress: true,
        enable_gadgets,
        ..DirectV6Options::default()
    };

    let summary = emit_v6_with_options(
        inputs,
        output_path,
        inputs.vk_hash_bytes,
        options,
        |ctx, allocated_inputs| {
            let ok = groth16_verify_compressed_over_raw_public_input(ctx, allocated_inputs);
            vec![ok]
        },
    )?;

    info!(
        "Direct CKT v6 pass complete: metadata={:?}, emit={:?}, source_gates={}, emitted_gates={} (xor={}, and={}), dead_source_gates={}, gadgets={}, gadget_calls={}, scratch_space={}",
        summary.metadata_elapsed,
        summary.emit_elapsed,
        summary.source_gates,
        summary.meta.xor_gates + summary.meta.and_gates,
        summary.meta.xor_gates,
        summary.meta.and_gates,
        summary.dead_source_gates,
        summary.gadget_count,
        summary.gadget_call_count,
        summary.scratch_space,
    );

    Ok(summary)
}
