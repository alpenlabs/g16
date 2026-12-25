use std::{env, fs};

use ckt_fmtv5_types::{
    GateType,
    v5::a::reader::{CircuitReaderV5a, verify_v5a_checksum},
};
use g16ckt::{
    FqWire, WireId,
    ark::Fq,
    circuit::{
        CircuitMode, FromWires, StreamingMode, WiresObject, component_meta::ComponentMetaBuilder,
    },
};

use super::{fanout_ctr::FanoutCounter, translate::TranslationMode};

const FQ_BITS: usize = FqWire::N_BITS;

fn double_fq<M: CircuitMode<WireValue = bool>>(mode: M) -> (M, Vec<WireId>) {
    let input = [false; FQ_BITS];
    let (bits, meta) = ComponentMetaBuilder::new_with_input(&input);
    let mut meta = StreamingMode::MetadataPass(meta);
    let out = FqWire::double(&mut meta, &FqWire::from_wires(&bits).unwrap());
    let (mut ctx, bits) = meta.to_root_ctx(mode, &input, &out.to_wires_vec());
    let out = FqWire::double(&mut ctx, &FqWire::from_wires(&bits).unwrap());
    let StreamingMode::ExecutionPass(ctx) = ctx else {
        unreachable!()
    };
    assert_eq!(ctx.gate_count.total_gate_count(), 1_906);
    (ctx.mode, out.to_wires_vec())
}

#[monoio::test]
async fn bls_doubling_gate_trace() {
    let measured = crate::measure::run("bls12-381-fq-double", true, false).unwrap();
    let (mut counter, outputs) = double_fq(FanoutCounter::new(FQ_BITS));
    let credits = counter.finish();
    assert_eq!(credits.len(), 2_742);
    assert_eq!(measured["max_fanout"], *credits.iter().max().unwrap());
    let mut wires = vec![false; credits.len()];

    let dir = env::temp_dir().join(format!("g16gen-double-{}", rand::random::<u64>()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("double.ckt");
    let mode = TranslationMode::new(
        credits,
        path.to_str().unwrap(),
        FQ_BITS as u64,
        outputs.clone(),
        [0; 32],
    )
    .await;
    let (mut writer, translated) = double_fq(mode);
    writer.finish();
    assert!(verify_v5a_checksum(&path).await.unwrap());
    let mut reader = CircuitReaderV5a::open(&path).unwrap();
    let header = reader.header();
    assert_eq!(measured["output_ids"], serde_json::json!(reader.outputs()));

    // A high input exercises modular reduction. Evaluate the actual AND/XOR trace.
    let x = -Fq::from(42u64);
    wires[1] = true;
    wires[2..2 + FQ_BITS].copy_from_slice(&FqWire::to_bits(x));
    while let Some(block) = reader.next_block().await.unwrap() {
        for gate in block {
            let a = wires[gate.in1 as usize];
            let b = wires[gate.in2 as usize];
            wires[gate.out as usize] = match gate.gate_type {
                GateType::XOR => a ^ b,
                GateType::AND => a & b,
            };
        }
    }
    let actual: Vec<_> = reader
        .outputs()
        .iter()
        .map(|&id| wires[id as usize])
        .collect();
    drop(reader);
    let converted = dir.join("double.v5c");
    ckt_lvl::prealloc::prealloc(path.to_str().unwrap(), converted.to_str().unwrap()).await;
    let scratch = ckt_fmtv5_types::v5::c::ReaderV5c::open(converted)
        .unwrap()
        .header()
        .scratch_space;
    assert_eq!(measured["peak_scratch_slots"], scratch);
    fs::remove_dir_all(dir).unwrap();

    assert_eq!(translated, outputs);
    assert_eq!(actual, FqWire::to_bits(x + x));
    assert_eq!((header.and_gates, header.xor_gates), (762, 1_597));
    // The 36-bit v5a checksum pins the ordered gates, wire IDs, credits and output order.
    assert_eq!(
        header.checksum,
        [
            0x8b, 0xa5, 0x88, 0xbe, 0x5a, 0x95, 0xc6, 0x31, 0x40, 0xc1, 0xed, 0x60, 0x7c, 0x76,
            0x7f, 0x1e, 0x13, 0x5f, 0x71, 0xd2, 0x6c, 0xe7, 0x32, 0xc8, 0x3a, 0x32, 0x89, 0x57,
            0x42, 0xe0, 0x06, 0x6d
        ]
    );
}
