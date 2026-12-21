//! Measure circuit size, optionally replaying the normalized gates to size scratch space.

use std::{env, error::Error, fs, num::NonZero};

use ckt_fmtv5_types::{GateType as Op, v5::a::MAX_WIRE_ID};
use g16ckt::{
    FqWire, Gate, GateType, WireId,
    circuit::{
        CircuitMode, EncodeInput, FromWires, StreamingMode, TRUE_WIRE,
        component_meta::ComponentMetaBuilder,
    },
    gadgets::groth16::groth16_verify_compressed_over_raw_public_input,
    storage::Credits,
};
use serde_json::{Value, json};

use crate::circuit_args::CompileTimeData;

mod exact;
use exact::Exact;

#[derive(Debug)]
struct Counter {
    ids: u64,
    source: u64,
    and: u64,
    xor: u64,
    exact: Option<Box<Exact>>,
}

impl Counter {
    fn new() -> Self {
        Self {
            ids: WireId::MIN.0 as u64,
            source: 0,
            and: 0,
            xor: 0,
            exact: None,
        }
    }

    fn emit(&mut self, op: Op, a: WireId, b: WireId, out: WireId) {
        let total = match op {
            Op::AND => &mut self.and,
            Op::XOR => &mut self.xor,
        };
        *total = total.checked_add(1).expect("emitted gate count overflow");
        if let Some(exact) = &mut self.exact {
            exact.gate(op, a, b, out);
        }
    }

    fn report(&self, primary_inputs: usize, outputs: &[WireId]) -> Value {
        let max_id = self.ids - 1; // IDs 0 and 1 are always reserved.
        json!({
            "primary_inputs": primary_inputs,
            "output_ids": outputs.iter().map(|id| id.0).collect::<Vec<_>>(),
            "source_gates": self.source,
            "and_gates": self.and,
            "xor_gates": self.xor,
            "emitted_gates": self.and.checked_add(self.xor).expect("emitted gate count overflow"),
            "normalized_ids": self.ids,
            "max_normalized_id": max_id,
            "wire_ids_fit_v5a": max_id <= MAX_WIRE_ID,
            "estimated_fanout_bytes": self.ids.checked_mul(4).expect("fanout byte count overflow"),
            "max_fanout": null,
            "peak_scratch_slots": null,
        })
    }
}

impl CircuitMode for Counter {
    type WireValue = bool;
    type CiphertextAcc = ();

    fn allocate_wire(&mut self, _: Credits) -> WireId {
        let id = self.ids;
        self.ids = self
            .ids
            .checked_add(1)
            .expect("normalized wire ID overflow");
        WireId(usize::try_from(id).expect("wire ID exceeds usize"))
    }

    fn evaluate_gate(&mut self, gate: &Gate) {
        use GateType::*;
        use Op::{AND, XOR};
        self.source = self
            .source
            .checked_add(1)
            .expect("source gate count overflow");

        // Mirror TranslationMode's temporary IDs and emission order, without packing IDs.
        let (a, b, out) = (gate.wire_a, gate.wire_b, gate.wire_c);
        match gate.gate_type {
            And => self.emit(AND, a, b, out),
            Xor => self.emit(XOR, a, b, out),
            Not => self.emit(XOR, a, TRUE_WIRE, out),
            Nand | Xnor => {
                let temp = self.allocate_wire(0);
                self.emit(if gate.gate_type == Nand { AND } else { XOR }, a, b, temp);
                self.emit(XOR, temp, TRUE_WIRE, out);
            }
            Nimp | Ncimp => {
                let temp = self.allocate_wire(0);
                if gate.gate_type == Nimp {
                    self.emit(XOR, b, TRUE_WIRE, temp);
                    self.emit(AND, a, temp, out);
                } else {
                    self.emit(XOR, a, TRUE_WIRE, temp);
                    self.emit(AND, temp, b, out);
                }
            }
            Or | Nor | Imp | Cimp => {
                let (mut a, b) = if gate.gate_type == Cimp {
                    (b, a)
                } else {
                    (a, b)
                };
                if matches!(gate.gate_type, Imp | Cimp) {
                    let inverted = self.allocate_wire(0);
                    self.emit(XOR, a, TRUE_WIRE, inverted);
                    a = inverted;
                }
                let product = self.allocate_wire(0);
                let partial = self.allocate_wire(0);
                self.emit(AND, a, b, product);
                self.emit(XOR, product, a, partial);
                if gate.gate_type == Nor {
                    let sum = self.allocate_wire(0);
                    self.emit(XOR, partial, b, sum);
                    self.emit(XOR, sum, TRUE_WIRE, out);
                } else {
                    self.emit(XOR, partial, b, out);
                }
            }
        }
    }

    fn false_value(&self) -> bool {
        false
    }
    fn true_value(&self) -> bool {
        true
    }
    fn lookup_wire(&mut self, _: WireId) -> Option<bool> {
        Some(false)
    }
    fn feed_wire(&mut self, _: WireId, _: bool) {}
    fn add_credits(&mut self, _: &[WireId], _: NonZero<Credits>) {}
}

fn count<I: EncodeInput<Counter>>(
    input: &I,
    exact: bool,
    circuit: impl Fn(&mut StreamingMode<Counter>, &I::WireRepr) -> Vec<WireId>,
) -> Result<Value, Box<dyn Error>> {
    let pass = |exact| {
        let (wires, meta) = ComponentMetaBuilder::new_with_input(input);
        let primary = meta.get_input_len();
        let mut meta = StreamingMode::MetadataPass(meta);
        let outputs = circuit(&mut meta, &wires);
        let mode = Counter {
            exact,
            ..Counter::new()
        };
        let (mut ctx, wires) = meta.to_root_ctx(mode, input, &outputs);
        let outputs = circuit(&mut ctx, &wires);
        let StreamingMode::ExecutionPass(ctx) = ctx else {
            unreachable!()
        };
        (ctx.mode, primary, outputs)
    };

    let (mut counts, primary, outputs) = pass(exact.then(Box::<Exact>::default));
    let mut report = counts.report(primary, &outputs);
    if let Some(mut state) = counts.exact.take() {
        let expected = state.trace();
        let checked_pass = |state| {
            let (mode, inputs, ids) = pass(Some(state));
            assert_eq!(
                mode.report(inputs, &ids),
                report,
                "measurement counts or outputs changed"
            );
            let state = mode.exact.unwrap();
            assert_eq!(
                state.trace(),
                expected,
                "normalized gates changed between passes"
            );
            state
        };
        state.start_fanout(primary, counts.ids)?;
        state = checked_pass(state);
        state.start_replay(&outputs);
        state = checked_pass(state);
        state.finish(&mut report);
    }
    Ok(report)
}

pub fn run(target: &str, exact: bool) -> Result<Value, Box<dyn Error>> {
    let primitive = target == "bn254-fq-double";
    let config = if primitive {
        target.to_owned()
    } else {
        fs::read_to_string(target)?
    };
    let generator = if exact {
        let mut binary = blake3::Hasher::new();
        binary.update_reader(fs::File::open(env::current_exe()?)?)?;
        Some(binary.finalize())
    } else {
        None
    };
    let mut report = if primitive {
        count(&[false; 254], exact, |ctx, wires| {
            FqWire::double(ctx, &FqWire::from_wires(wires).unwrap())
                .0
                .bits
        })?
    } else {
        let input = serde_json::from_str::<CompileTimeData>(&config)?.into_compiletime_input();
        count(&input, exact, |ctx, wires| {
            vec![groth16_verify_compressed_over_raw_public_input(ctx, wires)]
        })?
    };
    if let Some(hash) = generator {
        report["generator_blake3"] = json!(hash.to_string());
        report["config_blake3"] = json!(blake3::hash(config.as_bytes()).to_string());
        report["target"] = json!(if primitive { target } else { "bn254-verifier" });
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, env, fs};

    use ckt_fmtv5_types::v5::a::reader::CircuitReaderV5a;
    use g16ckt::{
        CircuitContext,
        circuit::{FALSE_WIRE, TRUE_WIRE},
    };

    use super::*;
    use crate::modes::translate::TranslationMode;

    #[monoio::test]
    async fn counts_and_ordered_gates_match_translation_for_every_gate_type() {
        use GateType::*;
        let dir = env::temp_dir().join(format!("g16gen-gates-{}", rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("gate.ckt");
        for kind in [And, Nand, Nimp, Imp, Ncimp, Cimp, Nor, Or, Xor, Xnor, Not] {
            let mut counter = Counter::new();
            counter.exact = Some(Box::default());
            let a = counter.allocate_wire(0);
            let b = counter.allocate_wire(0);
            let out = counter.allocate_wire(0);
            let gate = Gate::new(kind, a, b, out);
            counter.evaluate_gate(&gate);

            // Two constants, two inputs, one output and at most three temporaries.
            let mut writer =
                TranslationMode::new(vec![0; 8], path.to_str().unwrap(), 2, vec![out], [0; 32])
                    .await;
            assert_eq!(writer.allocate_wire(0), a);
            assert_eq!(writer.allocate_wire(0), b);
            assert_eq!(writer.allocate_wire(0), out);
            writer.evaluate_gate(&gate);
            let next_id = writer.allocate_wire(0);
            writer.finish();
            let mut reader = CircuitReaderV5a::open(&path).unwrap();
            let header = reader.header();
            assert_eq!(
                (counter.and, counter.xor, counter.ids),
                (header.and_gates, header.xor_gates, next_id.0 as u64),
                "{kind:?}"
            );
            let mut actual = Exact::default();
            for gate in reader.next_block().await.unwrap().unwrap() {
                actual.gate(
                    gate.gate_type,
                    WireId(gate.in1 as usize),
                    WireId(gate.in2 as usize),
                    WireId(gate.out as usize),
                );
            }
            assert_eq!(counter.exact.unwrap().trace(), actual.trace(), "{kind:?}");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[monoio::test]
    async fn duplicate_reads_release_before_output_and_dead_results_stay_live() {
        let gates = [
            Gate::and(WireId(2), TRUE_WIRE, WireId(3)), // Dead
            Gate::xor(WireId(2), FALSE_WIRE, WireId(4)),
            Gate::xor(WireId(4), WireId(4), WireId(5)),
        ];
        let report = count(&[false], true, |ctx, _| {
            for gate in &gates {
                assert_eq!(ctx.issue_wire(), gate.wire_c);
                ctx.add_gate(gate.clone());
            }
            vec![WireId(5)]
        })
        .unwrap();
        assert_eq!(report["max_fanout"], 2);
        assert_eq!(report["peak_scratch_slots"], 5);

        let dir = env::temp_dir().join(format!("g16gen-replay-{}", rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("gates.ckt");
        let path = path.to_str().unwrap();
        let mut writer =
            TranslationMode::new(vec![0, 0, 0, 0, 2, 0], path, 1, vec![WireId(5)], [0; 32]).await;
        assert_eq!(writer.allocate_wire(0), WireId(2));
        for gate in gates {
            assert_eq!(writer.allocate_wire(0), gate.wire_c);
            writer.evaluate_gate(&gate);
        }
        writer.finish();
        let converted = dir.join("gates.v5c");
        ckt_lvl::prealloc::prealloc(path, converted.to_str().unwrap()).await;
        let scratch = ckt_fmtv5_types::v5::c::ReaderV5c::open(converted)
            .unwrap()
            .header()
            .scratch_space;
        assert_eq!(report["peak_scratch_slots"], scratch);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[should_panic(expected = "normalized gates changed between passes")]
    fn rejects_changed_operands_with_identical_counts() {
        let seen = Cell::new(false);
        count(&[false; 2], true, |ctx, inputs| {
            let out = ctx.issue_wire();
            let swap = ctx.get_mode().is_some() && seen.replace(true);
            let i = usize::from(swap);
            ctx.add_gate(Gate::and(inputs[i], inputs[1 - i], out));
            vec![out]
        })
        .unwrap();
    }

    #[test]
    #[should_panic(expected = "measurement counts or outputs changed")]
    fn rejects_changed_primary_output() {
        let seen = Cell::new(false);
        count(&[false; 2], true, |ctx, inputs| {
            let second = ctx.get_mode().is_some() && seen.replace(true);
            vec![inputs[usize::from(second)]]
        })
        .unwrap();
    }

    #[test]
    fn counts_past_the_v5a_wire_limit() {
        let mut counter = Counter::new();
        counter.ids = MAX_WIRE_ID;
        let out = counter.allocate_wire(0);
        assert_eq!(counter.report(0, &[out])["wire_ids_fit_v5a"], true);
        counter.evaluate_gate(&Gate::nand(FALSE_WIRE, TRUE_WIRE, out));
        let report = counter.report(0, &[out]);
        assert_eq!(report["max_normalized_id"], 1_u64 << 34);
        assert_eq!(report["wire_ids_fit_v5a"], false);
        assert_eq!(counter.allocate_wire(0).0 as u64, MAX_WIRE_ID + 2);
    }

    #[test]
    #[should_panic(expected = "normalized wire ID overflow")]
    fn rejects_id_counter_overflow() {
        let mut counter = Counter::new();
        counter.ids = u64::MAX;
        counter.allocate_wire(0);
    }
}
