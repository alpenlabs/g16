use std::{
    env, fs,
    panic::{AssertUnwindSafe, catch_unwind},
};

use ckt_fmtv5_types::{
    GateType,
    v5::a::{
        MAX_CREDITS,
        reader::{CircuitReaderV5a, verify_v5a_checksum},
    },
};
use g16ckt::{
    CircuitContext, Gate,
    circuit::{CircuitMode, component_meta::ComponentMetaBuilder},
};

use super::*;

fn folder() -> std::path::PathBuf {
    let dir = env::temp_dir().join(format!("g16gen-bounded-{}", rand::random::<u64>()));
    fs::create_dir(&dir).unwrap();
    dir
}

#[test]
fn checked_component_credit_boundaries() {
    let max = NonZero::new(Credits::MAX).unwrap();
    let almost = NonZero::new(Credits::MAX - 1).unwrap();
    let mut meta = ComponentMetaBuilder::new(0);
    let out = meta.issue_wire();
    meta.add_credits(&[out], max);
    assert_eq!(meta.credits_stack, [Credits::MAX]);
    assert!(catch_unwind(move || meta.increment_credits(&[out])).is_err());

    // Repeated output aliases route their remaining reads to the same slot.
    let mut meta = ComponentMetaBuilder::new(0);
    let out = meta.issue_wire();
    let t = meta.build(&[out, out]);
    assert_eq!(
        t.to_instance(&[almost.get(), 1], |_, _| unreachable!())
            .next_credit(),
        Some(max.get())
    );
    assert!(catch_unwind(|| t.to_instance(&[max.get(), 1], |_, _| unreachable!())).is_err());

    let root = |credits| {
        let input = [false];
        let (wires, mut builder) = ComponentMetaBuilder::new_with_input(&input);
        builder.add_credits(&wires, credits);
        let mode = Counter {
            components: Some(Box::default()),
            ..Counter::new()
        };
        let (ctx, _) = StreamingMode::MetadataPass(builder).to_root_ctx(mode, &input, &[]);
        ctx.get_mode().unwrap().components.as_ref().unwrap().peak
    };
    assert_eq!(root(almost), max.get());
    assert!(catch_unwind(|| root(max)).is_err());

    // Input aliases forwarded to children increment an already live counter.
    let mut mode = Counter {
        components: Some(Box::default()),
        ..Counter::new()
    };
    let id = mode.allocate_wire(Credits::MAX - 2);
    mode.add_credits(&[id, id], NonZero::<Credits>::MIN);
    assert_eq!(mode.components.as_ref().unwrap().peak, Credits::MAX);
    assert!(
        catch_unwind(AssertUnwindSafe(
            move || mode.add_credits(&[id], NonZero::<Credits>::MIN)
        ))
        .is_err()
    );
}

#[test]
fn packed_spills_and_checks_unknown_or_exhausted_inputs() {
    let mut table = Packed::new(5, 254).unwrap();
    for n in [0, 253, 254, 255, MAX_CREDITS, 254, 253, 0] {
        table.set(2, n);
        assert_eq!(table.get(2), n);
    }
    assert!(table.high.is_empty());
    let mut state = Exact::bounded(0, table);
    assert!(
        catch_unwind(AssertUnwindSafe(move || state.gate(
            GateType::AND,
            WireId(3),
            WireId(3),
            WireId(4)
        )))
        .is_err()
    );
    let mut state = Exact::bounded(0, Packed::new(4, 1).unwrap());
    assert!(catch_unwind(AssertUnwindSafe(move || state.start_replay(&[WireId(2)]))).is_err());
    let mut state = Exact::bounded(0, Packed::new(4, 1).unwrap());
    state.gate(GateType::AND, WireId(0), WireId(1), WireId(2));
    state.start_replay(&[WireId(2)]);
    assert!(
        catch_unwind(AssertUnwindSafe(move || state.gate(
            GateType::AND,
            WireId(2),
            WireId(2),
            WireId(3)
        )))
        .is_err()
    );
}

#[test]
fn spool_never_truncates_or_overwrites() {
    let dir = folder();
    let path = dir.join("credits");
    let mut spool = Spool::new(&path).unwrap();
    spool.push(MAX_CREDITS);
    spool.finish(1).unwrap();
    assert_eq!(fs::read(&path).unwrap(), [255; 3]);
    assert!(Spool::new(&path).is_err());
    let mut spool = Spool::new(&dir.join("overflow")).unwrap();
    assert!(catch_unwind(move || spool.push(MAX_CREDITS + 1)).is_err());
    let spool = Spool::new(&dir.join("short")).unwrap();
    assert!(spool.finish(1).is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn incompatible_size_hints_fail_before_allocation() {
    let identity = json!({"generator_blake3":blake3::hash(b"build").to_string(),"config_blake3":"config","primary_inputs":2});
    let mut hint = json!({"source_gates":3,"and_gates":2,"xor_gates":2,"emitted_gates":4,"normalized_ids":8,"max_normalized_id":7,"wire_ids_fit_v5a":true,"output_ids":[7]});
    hint.as_object_mut()
        .unwrap()
        .extend(identity.as_object().unwrap().clone());
    check_hint(&hint, &identity, true).unwrap();
    hint["output_ids"] = json!([6]);
    check_hint(&hint, &identity, true).unwrap();
    for (name, value) in [
        ("primary_inputs", json!(1)),
        ("config_blake3", json!("other")),
        (
            "generator_blake3",
            json!(blake3::hash(b"stale").to_string()),
        ),
        ("output_ids", json!([])),
        ("wire_ids_fit_v5a", json!(false)),
        ("normalized_ids", json!(MAX_WIRE_ID + 2)),
        ("source_gates", Value::Null),
        ("xor_gates", json!(u64::MAX)),
    ] {
        let mut bad = hint.clone();
        bad[name] = value;
        assert!(check_hint(&bad, &identity, true).is_err(), "{name}");
    }
}

#[monoio::test]
async fn bounded_replay_and_writer_round_trip() {
    let dir = folder();
    let input = [false, true];
    let circuit = |ctx: &mut StreamingMode<Counter>, wires: &[WireId; 2]| {
        let a = ctx.issue_wire();
        ctx.add_gate(Gate::nand(wires[0], wires[1], a));
        let out = ctx.issue_wire();
        ctx.add_gate(Gate::and(a, wires[0], out));
        let dead = ctx.issue_wire();
        ctx.add_gate(Gate::xor(a, a, dead));
        vec![out]
    };
    let dense = super::super::count(&input, true, circuit).unwrap();
    let report = checked(&input, circuit, &dense, [5; 32], &dir, true)
        .await
        .unwrap();
    for field in [
        "max_fanout",
        "zero_credit_outputs",
        "peak_scratch_slots",
        "output_ids",
        "emitted_gates",
    ] {
        assert_eq!(report[field], dense[field], "{field}");
    }
    assert_eq!(report["max_component_credits"], 3);
    let path = dir.join("g16.ckt");
    assert!(verify_v5a_checksum(&path).await.unwrap());
    let mut reader = CircuitReaderV5a::open(&path).unwrap();
    assert_eq!(reader.outputs(), [6]);
    let gates = reader
        .next_block()
        .await
        .unwrap()
        .unwrap()
        .into_iter()
        .map(|g| (g.in1, g.in2, g.out, g.credits))
        .collect::<Vec<_>>();
    assert_eq!(
        gates,
        [(2, 3, 5, 1), (5, 1, 4, 3), (4, 2, 6, 0), (4, 4, 7, 0)]
    );
    assert!(reader.next_block().await.unwrap().is_none());
    assert!(
        checked(&input, circuit, &dense, [5; 32], &dir, true)
            .await
            .is_err()
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
#[should_panic(expected = "v5a writer stopped")]
fn a_failed_writer_cannot_leave_a_full_queue_spinning() {
    let missing = env::temp_dir()
        .join(format!("g16gen-missing-{}", rand::random::<u64>()))
        .join("file");
    let mut writer = crate::modes::translate::GateWriter::new(missing, 0, vec![WireId(2)], [0; 32]);
    let gate = ckt_fmtv5_types::v5::a::GateV5a {
        gate_type: GateType::AND,
        in1: 0,
        in2: 1,
        out: 2,
        credits: 0,
    };
    for _ in 0..=(1 << 16) {
        writer.push(gate);
    }
}

#[monoio::test]
async fn inflated_count_is_rejected_before_the_fanout_pass() {
    let dir = folder();
    let input = [false, true];
    // Model inflated unused allocations with a valid output and gate counts.
    // Use 32 instead of 2^36 to keep this test bounded even on regression.
    let hint = json!({"primary_inputs":2,"source_gates":1,"and_gates":1,"xor_gates":0,"emitted_gates":1,"normalized_ids":32,"max_normalized_id":31,"wire_ids_fit_v5a":true,"output_ids":[4]});
    let outcome = checked(
        &input,
        |ctx, wires| {
            if let Some(mode) = ctx.get_mode() {
                assert!(
                    mode.components.is_none(),
                    "started fanout before verifying count"
                );
            }
            let out = ctx.issue_wire();
            ctx.add_gate(Gate::and(wires[0], wires[1], out));
            vec![out]
        },
        &hint,
        [5; 32],
        &dir,
        true,
    )
    .await;
    assert!(
        outcome
            .unwrap_err()
            .to_string()
            .contains("normalized counts")
    );
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    fs::remove_dir_all(dir).unwrap();
}

#[monoio::test]
async fn stop_preserves_the_last_gate_on_a_short_final_block() {
    let dir = folder();
    let path = dir.join("tail.ckt");
    let mut writer =
        crate::modes::translate::GateWriter::new(path.clone(), 0, vec![WireId(258)], [0; 32]);
    for out in 2..=258 {
        writer.push(ckt_fmtv5_types::v5::a::GateV5a {
            gate_type: GateType::AND,
            in1: 0,
            in2: 1,
            out,
            credits: 0,
        });
    }
    writer.finish();
    let mut reader = CircuitReaderV5a::open(&path).unwrap();
    assert_eq!(reader.next_block().await.unwrap().unwrap().len(), 256);
    let tail = reader.next_block().await.unwrap().unwrap();
    assert_eq!(tail.len(), 1);
    assert_eq!(tail[0].out, 258);
    assert!(reader.next_block().await.unwrap().is_none());
    fs::remove_dir_all(dir).unwrap();
}
