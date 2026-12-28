use std::time::Instant;

use g16ckt::{
    WireId,
    circuit::{StreamingMode, component_meta::ComponentMetaBuilder},
    gadgets::groth16::{
        Groth16VerifyCompressedRawInput, groth16_verify_compressed_over_raw_public_input,
    },
};
use tracing::info;

use g16gen::modes::translate::TranslationMode;

const OUTPUT_FILE: &str = "g16.ckt";

/// Run the translation pass to generate the circuit file
pub async fn run_translation_pass<const N: usize>(
    inputs: &Groth16VerifyCompressedRawInput<N>,
    primary_input_count: usize,
    credits: Vec<u32>,
    output_wires: Vec<WireId>,
) {
    let (allocated_inputs, root_meta) = ComponentMetaBuilder::new_with_input(inputs);
    let mut metadata_mode = StreamingMode::<TranslationMode>::MetadataPass(root_meta);

    let metadata_start = Instant::now();
    // Run circuit construction in metadata mode
    let meta_output_wires = {
        let ok =
            groth16_verify_compressed_over_raw_public_input(&mut metadata_mode, &allocated_inputs);
        vec![ok]
    };
    let metadata_time = metadata_start.elapsed();
    println!("Translation metadata time: {:?}", metadata_time);

    let meta_output_wires = meta_output_wires.to_vec();

    let (mut ctx, allocated_inputs) = metadata_mode.to_root_ctx(
        TranslationMode::new(
            credits,
            OUTPUT_FILE,
            primary_input_count as u64,
            output_wires.clone(),
            inputs.vk_hash_bytes,
        )
        .await,
        inputs,
        &meta_output_wires,
    );

    let translation_start = Instant::now();
    // Run the translation pass
    let translation_output_wires = {
        let ok = groth16_verify_compressed_over_raw_public_input(&mut ctx, &allocated_inputs);
        vec![ok]
    };

    assert_eq!(translation_output_wires, output_wires);

    let elapsed_translation = translation_start.elapsed();
    info!(
        "Completed translation pass ({} inputs) in {:?}",
        N * 8,
        elapsed_translation
    );
    ctx.get_mut_mode().unwrap().finish();
}
