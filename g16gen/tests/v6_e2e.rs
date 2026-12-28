//! End-to-end integration tests compiling real BN254 `Fq::mul_montgomery` and
//! `Fq2::mul_montgomery` gadgets directly through `DirectV6Emitter` -> `WriterV6` ->
//! `ReaderV6` -> `ckt-gobble` (`GarblingInstanceImpl`, `EvaluationInstanceImpl`, and
//! `LockstepGarbler<4>`), verifying bit-exact `arkworks` output parity and reporting
//! empirical CKT6 compression, working-space, and throughput metrics.

use std::{array, fs, path::Path, time::Instant};

use ark_bn254::Fq6 as ArkFq6;
use bitvec::vec::BitVec;
use ckt_fmtv6::{DEFAULT_ZSTD_LEVEL, ReaderV6};
use ckt_gobble::{
    eval::EvaluationInstanceImpl,
    garb::GarblingInstanceImpl,
    lockstep::LockstepGarbler,
    traits::{
        EvaluationInstance, EvaluationInstanceConfig, GarblingInstance, GarblingInstanceConfig,
    },
    types::expand_seed,
};
use ckt_lvl::prealloc::try_prealloc_v6;
use g16ckt::{
    CircuitContext, Fp254Impl, Fq2Wire, FqWire, Gate, WireId,
    ark::{Fq as ArkFq, Fq2 as ArkFq2, Fq12 as ArkFq12},
    circuit::{
        CircuitInput, CircuitMode, EncodeInput, StreamingMode, WiresObject,
        component_meta::ComponentMetaBuilder,
    },
    gadgets::bn254::fq12::Fq12 as Fq12Wire,
};
use g16gen::modes::{
    direct_v6::{DirectV6Options, DirectV6Summary, emit_v6, emit_v6_with_options},
    fanout_ctr::FanoutCounter,
    translate::TranslationMode,
};
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use tempfile::tempdir;

const V5C_BYTES_PER_GATE: f64 = 12.125;

struct FqPairInput([ArkFq; 2]);

impl CircuitInput for FqPairInput {
    type WireRepr = [FqWire; 2];

    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Self::WireRepr {
        array::from_fn(|_| FqWire::new(&mut issue))
    }

    fn collect_wire_ids(repr: &Self::WireRepr) -> Vec<WireId> {
        repr.iter().flat_map(|fq| fq.0.iter().copied()).collect()
    }
}

impl<M: CircuitMode<WireValue = bool>> EncodeInput<M> for FqPairInput {
    fn encode(&self, repr: &Self::WireRepr, cache: &mut M) {
        for (val, fq_wires) in self.0.iter().zip(repr.iter()) {
            let bits = FqWire::to_bits(*val);
            for (w, b) in fq_wires.0.iter().zip(bits) {
                cache.feed_wire(*w, b);
            }
        }
    }
}

struct Fq2PairInput([ArkFq2; 2]);

impl CircuitInput for Fq2PairInput {
    type WireRepr = [Fq2Wire; 2];

    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Self::WireRepr {
        array::from_fn(|_| Fq2Wire::new(&mut issue))
    }

    fn collect_wire_ids(repr: &Self::WireRepr) -> Vec<WireId> {
        repr.iter()
            .flat_map(|fq2| fq2.0.iter().flat_map(|fq| fq.0.iter().copied()))
            .collect()
    }
}

impl<M: CircuitMode<WireValue = bool>> EncodeInput<M> for Fq2PairInput {
    fn encode(&self, repr: &Self::WireRepr, cache: &mut M) {
        for (val, fq2_wires) in self.0.iter().zip(repr.iter()) {
            let (c0_bits, c1_bits) = Fq2Wire::to_bits(*val);
            for (w, b) in fq2_wires.c0().0.iter().zip(c0_bits) {
                cache.feed_wire(*w, b);
            }
            for (w, b) in fq2_wires.c1().0.iter().zip(c1_bits) {
                cache.feed_wire(*w, b);
            }
        }
    }
}

fn fq12_to_flat_bits(u: ArkFq12) -> Vec<bool> {
    let elems = [
        u.c0.c0.c0, u.c0.c0.c1, u.c0.c1.c0, u.c0.c1.c1, u.c0.c2.c0, u.c0.c2.c1, u.c1.c0.c0,
        u.c1.c0.c1, u.c1.c1.c0, u.c1.c1.c1, u.c1.c2.c0, u.c1.c2.c1,
    ];
    let mut bits = Vec::with_capacity(Fq12Wire::N_BITS);
    for e in elems {
        bits.extend(FqWire::to_bits(e));
    }
    bits
}

fn fq12_from_flat_bits(bits: &[bool]) -> ArkFq12 {
    assert_eq!(bits.len(), Fq12Wire::N_BITS);
    let mut chunks = bits.chunks_exact(FqWire::N_BITS);
    let mut next_fq = || FqWire::from_bits(chunks.next().unwrap().to_vec());
    let c0 = ArkFq6::new(
        ArkFq2::new(next_fq(), next_fq()),
        ArkFq2::new(next_fq(), next_fq()),
        ArkFq2::new(next_fq(), next_fq()),
    );
    let c1 = ArkFq6::new(
        ArkFq2::new(next_fq(), next_fq()),
        ArkFq2::new(next_fq(), next_fq()),
        ArkFq2::new(next_fq(), next_fq()),
    );
    ArkFq12::new(c0, c1)
}

struct Fq12PairInput([ArkFq12; 2]);

impl CircuitInput for Fq12PairInput {
    type WireRepr = [Fq12Wire; 2];

    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Self::WireRepr {
        array::from_fn(|_| Fq12Wire::new(&mut issue))
    }

    fn collect_wire_ids(repr: &Self::WireRepr) -> Vec<WireId> {
        repr.iter().flat_map(|fq12| fq12.to_wires_vec()).collect()
    }
}

impl<M: CircuitMode<WireValue = bool>> EncodeInput<M> for Fq12PairInput {
    fn encode(&self, repr: &Self::WireRepr, cache: &mut M) {
        for (val, fq12_wires) in self.0.iter().zip(repr.iter()) {
            let bits = fq12_to_flat_bits(*val);
            for (w, b) in fq12_wires.to_wires_vec().into_iter().zip(bits) {
                cache.feed_wire(w, b);
            }
        }
    }
}

struct SessionParams {
    delta: [u8; 16],
    aes128_key: [u8; 16],
    public_s: [u8; 16],
    constant_zero_label: [u8; 16],
    constant_one_label: [u8; 16],
    primary_input_false_labels: Vec<[u8; 16]>,
}

impl SessionParams {
    fn deterministic(tag: u8, num_inputs: usize) -> Self {
        let mut seed = [0u8; 32];
        seed[0] = tag;
        seed[31] = tag.wrapping_mul(29).wrapping_add(7);
        let (labels, delta) = expand_seed(seed, num_inputs as u32);

        let mut rng = ChaCha20Rng::from_seed([tag.wrapping_add(0x41); 32]);
        let mut aes128_key = [0u8; 16];
        let mut public_s = [0u8; 16];
        let mut constant_zero_label = [0u8; 16];
        let mut constant_one_label = [0u8; 16];
        rng.fill_bytes(&mut aes128_key);
        rng.fill_bytes(&mut public_s);
        rng.fill_bytes(&mut constant_zero_label);
        rng.fill_bytes(&mut constant_one_label);

        Self {
            delta: delta.into(),
            aes128_key,
            public_s,
            constant_zero_label,
            constant_one_label,
            primary_input_false_labels: labels.into_iter().map(Into::into).collect(),
        }
    }

    fn garble_config(&self, scratch_space: u32) -> GarblingInstanceConfig<'_> {
        GarblingInstanceConfig {
            scratch_space,
            delta: self.delta,
            primary_input_false_labels: &self.primary_input_false_labels,
            aes128_key: self.aes128_key,
            public_s: self.public_s,
            constant_zero_label: self.constant_zero_label,
            constant_one_label: self.constant_one_label,
        }
    }

    fn select_input_labels(&self, input_bits: &[bool]) -> Vec<[u8; 16]> {
        self.primary_input_false_labels
            .iter()
            .zip(input_bits.iter())
            .map(|(&fl, &bit)| {
                if bit {
                    array::from_fn(|j| fl[j] ^ self.delta[j])
                } else {
                    fl
                }
            })
            .collect()
    }
}

/// Runs full `ReaderV6` decode + single-session garble + 4-wide lockstep garble + evaluation
/// on the `CKT6` file at `path`, asserts bit-exactness across all sessions, prints empirical
/// metrics, and returns `(evaluated_output_bits, lane_0_ciphertexts)`.
fn run_v6_e2e_and_measure(
    label: &str,
    path: &Path,
    summary: &DirectV6Summary,
    input_bits: &[bool],
) -> (Vec<bool>, Vec<u8>) {
    let file_bytes = fs::metadata(path).expect("stat CKT6 file").len();
    let total_gates = summary.meta.xor_gates + summary.meta.and_gates;
    let v5c_equiv_bytes = (total_gates as f64 * V5C_BYTES_PER_GATE) as u64;
    let bytes_per_gate = file_bytes as f64 / total_gates as f64;
    let compression_ratio = V5C_BYTES_PER_GATE / bytes_per_gate;
    let scratch_mib = (summary.scratch_space as f64 * 16.0) / (1024.0 * 1024.0);

    // 1. Stream-decode all validated Tier-3 batches once and measure pure decode throughput.
    let decode_start = Instant::now();
    let mut reader = ReaderV6::open(path).expect("open ReaderV6");
    let meta = *reader.meta();
    let outputs_u64: Vec<u64> = reader.outputs().iter().map(|&w| u64::from(w)).collect();
    assert_eq!(meta.xor_gates + meta.and_gates, total_gates);
    assert_eq!(meta.primary_inputs as usize, input_bits.len());

    let mut batches = Vec::new();
    let mut decoded_gates = 0usize;
    let mut decoded_ands = 0usize;
    while let Some(batch) = reader.next_batch().expect("next_batch") {
        decoded_gates += batch.total_gates;
        decoded_ands += batch.total_and_gates;
        batches.push(batch);
    }
    let decode_elapsed = decode_start.elapsed();
    assert_eq!(decoded_gates as u64, total_gates);
    assert_eq!(decoded_ands as u64, meta.and_gates);

    let scratch_space = u32::try_from(meta.scratch_space).expect("scratch_space fits u32");
    let params: [SessionParams; 4] =
        array::from_fn(|l| SessionParams::deterministic((l + 1) as u8, input_bits.len()));
    let configs: [GarblingInstanceConfig<'_>; 4] =
        array::from_fn(|l| params[l].garble_config(scratch_space));

    let mut input_bv = BitVec::with_capacity(input_bits.len());
    for &b in input_bits {
        input_bv.push(b);
    }

    // 2. Single-session garble via `GarblingInstanceImpl::garble_soa_block_prevalidated`.
    let mut garbler = GarblingInstanceImpl::new(configs[0]);
    let mut single_cts = Vec::with_capacity((meta.and_gates as usize) * 16);
    let garb_start = Instant::now();
    for batch in &batches {
        for chunk in &batch.chunks {
            let n_ands = garbler
                .garble_soa_block_prevalidated(
                    chunk.in1(),
                    chunk.in2(),
                    chunk.out(),
                    chunk.types(),
                    chunk.and_count() as usize,
                    chunk.scratch_space(),
                    &mut single_cts,
                )
                .expect("garble_soa_block_prevalidated");
            assert_eq!(n_ands, chunk.and_count() as usize);
        }
    }
    let garb_elapsed = garb_start.elapsed();
    assert_eq!(single_cts.len(), (meta.and_gates as usize) * 16);

    // 3. 4-wide lockstep garble via `LockstepGarbler<4>::garble_soa_block_prevalidated`.
    let mut lockstep = LockstepGarbler::<4>::new(&configs);
    let mut lockstep_cts: [Vec<u8>; 4] =
        array::from_fn(|_| Vec::with_capacity((meta.and_gates as usize) * 16));
    let lock_start = Instant::now();
    for batch in &batches {
        for chunk in &batch.chunks {
            let n_ands = lockstep
                .garble_soa_block_prevalidated(
                    chunk.in1(),
                    chunk.in2(),
                    chunk.out(),
                    chunk.types(),
                    chunk.and_count() as usize,
                    chunk.scratch_space(),
                    &mut lockstep_cts,
                )
                .expect("lockstep garble_soa_block_prevalidated");
            assert_eq!(n_ands, chunk.and_count() as usize);
        }
    }
    let lock_elapsed = lock_start.elapsed();

    // Lane 0 of LockstepGarbler<4> MUST be bit-exact with single-session GarblingInstanceImpl.
    assert_eq!(
        lockstep_cts[0], single_cts,
        "LockstepGarbler<4> lane 0 ciphertext mismatch vs single-session GarblingInstanceImpl"
    );

    // 4. Evaluate lane 0 via `EvaluationInstanceImpl::eval_soa_block_prevalidated` and measure eval throughput.
    let selected_input_labels_0 = params[0].select_input_labels(input_bits);
    let mut evaluator = EvaluationInstanceImpl::new(EvaluationInstanceConfig {
        scratch_space,
        selected_primary_input_labels: &selected_input_labels_0,
        selected_primary_input_values: &input_bv,
        aes128_key: params[0].aes128_key,
        public_s: params[0].public_s,
        constant_zero_label: params[0].constant_zero_label,
        constant_one_label: params[0].constant_one_label,
    });

    let mut ct_cursor = 0usize;
    let eval_start = Instant::now();
    for batch in &batches {
        for chunk in &batch.chunks {
            let ct_bytes = (chunk.and_count() as usize) * 16;
            let n_ands = evaluator
                .eval_soa_block_prevalidated(
                    chunk.in1(),
                    chunk.in2(),
                    chunk.out(),
                    chunk.types(),
                    chunk.and_count() as usize,
                    chunk.scratch_space(),
                    &single_cts[ct_cursor..ct_cursor + ct_bytes],
                )
                .expect("eval_soa_block_prevalidated");
            assert_eq!(n_ands, chunk.and_count() as usize);
            ct_cursor += ct_bytes;
        }
    }
    let eval_elapsed = eval_start.elapsed();
    assert_eq!(ct_cursor, single_cts.len());

    let mut eval_values = vec![false; outputs_u64.len()];
    evaluator.get_values(&outputs_u64, &mut eval_values);
    let mut eval_labels = vec![[0u8; 16]; outputs_u64.len()];
    evaluator.get_labels(&outputs_u64, &mut eval_labels);

    let mut out_bv = BitVec::with_capacity(eval_values.len());
    for &v in &eval_values {
        out_bv.push(v);
    }

    let mut single_garb_labels = vec![[0u8; 16]; outputs_u64.len()];
    garbler.get_selected_labels(&outputs_u64, &out_bv, &mut single_garb_labels);
    assert_eq!(
        single_garb_labels, eval_labels,
        "garbler and evaluator output labels must match"
    );

    // Also verify all 4 lockstep lanes evaluate to the exact same cleartext values and matching labels.
    for lane in 0..4usize {
        let mut lock_labels = vec![[0u8; 16]; outputs_u64.len()];
        lockstep.get_selected_labels(lane, &outputs_u64, &out_bv, &mut lock_labels);

        if lane == 0 {
            assert_eq!(lock_labels, eval_labels);
        } else {
            let sel_inputs = params[lane].select_input_labels(input_bits);
            let mut lane_eval = EvaluationInstanceImpl::new(EvaluationInstanceConfig {
                scratch_space,
                selected_primary_input_labels: &sel_inputs,
                selected_primary_input_values: &input_bv,
                aes128_key: params[lane].aes128_key,
                public_s: params[lane].public_s,
                constant_zero_label: params[lane].constant_zero_label,
                constant_one_label: params[lane].constant_one_label,
            });
            let mut pos = 0usize;
            for batch in &batches {
                for chunk in &batch.chunks {
                    let ct_bytes = (chunk.and_count() as usize) * 16;
                    lane_eval
                        .eval_soa_block_prevalidated(
                            chunk.in1(),
                            chunk.in2(),
                            chunk.out(),
                            chunk.types(),
                            chunk.and_count() as usize,
                            chunk.scratch_space(),
                            &lockstep_cts[lane][pos..pos + ct_bytes],
                        )
                        .expect("lane eval_soa_block_prevalidated");
                    pos += ct_bytes;
                }
            }
            let mut lane_vals = vec![false; outputs_u64.len()];
            let mut lane_lbls = vec![[0u8; 16]; outputs_u64.len()];
            lane_eval.get_values(&outputs_u64, &mut lane_vals);
            lane_eval.get_labels(&outputs_u64, &mut lane_lbls);
            assert_eq!(lane_vals, eval_values);
            assert_eq!(lane_lbls, lock_labels);
        }
    }

    let decode_mgps = (total_gates as f64 / decode_elapsed.as_secs_f64()) / 1e6;
    let garb_mgps = (total_gates as f64 / garb_elapsed.as_secs_f64()) / 1e6;
    let lock_eff_mgps = ((total_gates as f64 * 4.0) / lock_elapsed.as_secs_f64()) / 1e6;
    let eval_mgps = (total_gates as f64 / eval_elapsed.as_secs_f64()) / 1e6;

    println!();
    println!("=== CKT6 E2E Measurement: {label} ===");
    println!(
        "  Gates:          {} total ({} XOR, {} AND; {} source, {} dead -> sink_slot={})",
        total_gates,
        meta.xor_gates,
        meta.and_gates,
        summary.source_gates,
        summary.dead_source_gates,
        meta.sink_slot,
    );
    println!(
        "  GDGT:           gadgets={}, gadget_calls={}, gdgt_decompressed={} bytes",
        summary.gadget_count, summary.gadget_call_count, summary.gadget_decompressed_bytes,
    );
    println!(
        "  CKT6 size:      {} bytes vs {} bytes v5c equiv ({:.4} B/gate; {:.2}x smaller vs v5c 12.125 B/gate)",
        file_bytes, v5c_equiv_bytes, bytes_per_gate, compression_ratio,
    );
    println!(
        "  scratch_space:  {} peak slots ({:.3} MiB @ 16 B/label; peak concurrent={})",
        summary.scratch_space, scratch_mib, summary.peak_concurrent_slots,
    );
    println!(
        "  Emit timings:   metadata={:?}, direct_emit={:?}",
        summary.metadata_elapsed, summary.emit_elapsed,
    );
    println!(
        "  Throughput:     decode={:.2} M g/s | garble_1x={:.2} M g/s | lockstep_4x={:.2} M eff g/s | eval={:.2} M g/s",
        decode_mgps, garb_mgps, lock_eff_mgps, eval_mgps,
    );

    (eval_values, single_cts)
}

#[test]
fn e2e_fq_mul_montgomery_direct_v6_and_gobble() {
    let mut rng = ChaCha20Rng::seed_from_u64(0xF00D_0001);
    let a = FqWire::random(&mut rng);
    let b = FqWire::random(&mut rng);
    let expected = a * b;

    let a_mont = FqWire::as_montgomery(a);
    let b_mont = FqWire::as_montgomery(b);

    let mut input_bits = FqWire::to_bits(a_mont);
    input_bits.extend(FqWire::to_bits(b_mont));
    assert_eq!(input_bits.len(), 2 * FqWire::N_BITS);

    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("fq_mul_montgomery.v6");
    let inputs = FqPairInput([a_mont, b_mont]);

    let summary = emit_v6(
        &inputs,
        &path,
        [0x11; 32],
        DEFAULT_ZSTD_LEVEL,
        false,
        |ctx, wires| {
            let [wa, wb] = wires;
            FqWire::mul_montgomery(ctx, wa, wb)
        },
    )
    .expect("emit Fq::mul_montgomery CKT6");

    let (eval_bits, _) =
        run_v6_e2e_and_measure("BN254 Fq::mul_montgomery", &path, &summary, &input_bits);
    assert_eq!(eval_bits.len(), FqWire::N_BITS);

    let actual = FqWire::from_montgomery(FqWire::from_bits(eval_bits));
    assert_eq!(
        actual, expected,
        "Fq::mul_montgomery CKT6 output must match ark_bn254::Fq multiplication bit-for-bit"
    );
}

#[test]
fn e2e_fq2_mul_montgomery_direct_v6_and_gobble() {
    let mut rng = ChaCha20Rng::seed_from_u64(0xF00D_0002);
    let a = Fq2Wire::random(&mut rng);
    let b = Fq2Wire::random(&mut rng);
    let expected = a * b;

    let a_mont = Fq2Wire::as_montgomery(a);
    let b_mont = Fq2Wire::as_montgomery(b);

    let (a0, a1) = Fq2Wire::to_bits(a_mont);
    let (b0, b1) = Fq2Wire::to_bits(b_mont);
    let mut input_bits = Vec::with_capacity(2 * Fq2Wire::N_BITS);
    input_bits.extend(a0);
    input_bits.extend(a1);
    input_bits.extend(b0);
    input_bits.extend(b1);
    assert_eq!(input_bits.len(), 2 * Fq2Wire::N_BITS);

    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("fq2_mul_montgomery.v6");
    let inputs = Fq2PairInput([a_mont, b_mont]);

    let summary = emit_v6(
        &inputs,
        &path,
        [0x22; 32],
        DEFAULT_ZSTD_LEVEL,
        false,
        |ctx, wires| {
            let [wa, wb] = wires;
            Fq2Wire::mul_montgomery(ctx, wa, wb)
        },
    )
    .expect("emit Fq2::mul_montgomery CKT6");

    let (eval_bits, _) =
        run_v6_e2e_and_measure("BN254 Fq2::mul_montgomery", &path, &summary, &input_bits);
    assert_eq!(eval_bits.len(), Fq2Wire::N_BITS);

    let (c0_bits, c1_bits) = eval_bits.split_at(FqWire::N_BITS);
    let actual = Fq2Wire::from_montgomery(Fq2Wire::from_bits((c0_bits.to_vec(), c1_bits.to_vec())));
    assert_eq!(
        actual, expected,
        "Fq2::mul_montgomery CKT6 output must match ark_bn254::Fq2 multiplication bit-for-bit"
    );
}

#[test]
fn e2e_semantic_id_parity_direct_v6_vs_v5a_prealloc_v6() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x5EED_0118);
    let a = FqWire::random(&mut rng);
    let b = FqWire::random(&mut rng);
    let inputs = FqPairInput([a, b]);
    let primary_inputs = 2 * FqWire::N_BITS;
    let vk_hash = [0x42u8; 32];

    // Real BN254 `Fq::add` plus explicit dead gates and non-trivial gate types so the two
    // compilation paths assign different physical slab slots while emitting the exact same
    // canonical SSA DAG.
    fn build_circuit<M: CircuitMode<WireValue = bool>>(
        ctx: &mut StreamingMode<M>,
        wires: &[FqWire; 2],
    ) -> FqWire {
        let [wa, wb] = wires;
        let dead_and = ctx.issue_wire();
        ctx.add_gate(Gate::and(wa.0.bits[0], wb.0.bits[0], dead_and));
        let dead_or = ctx.issue_wire();
        ctx.add_gate(Gate::or(wa.0.bits[1], wb.0.bits[1], dead_or));
        FqWire::add(ctx, wa, wb)
    }

    let dir = tempdir().expect("tempdir");
    let direct_v6_path = dir.path().join("direct.v6");
    let v5a_path = dir.path().join("via_v5a.v5a");
    let prealloc_v6_path = dir.path().join("via_prealloc.v6");

    // Path A: DirectV6Emitter (`emit_v6`).
    let direct_summary = emit_v6(
        &inputs,
        &direct_v6_path,
        vk_hash,
        DEFAULT_ZSTD_LEVEL,
        false,
        build_circuit,
    )
    .expect("emit direct v6");

    // Path B: FanoutCounter -> TranslationMode (v5a) -> ckt_lvl::prealloc::try_prealloc_v6.
    let (credits, v5a_outputs) = {
        let (meta_inputs, root_meta) = ComponentMetaBuilder::new_with_input(&inputs);
        let mut metadata_mode = StreamingMode::<FanoutCounter>::MetadataPass(root_meta);
        let meta_outputs = build_circuit(&mut metadata_mode, &meta_inputs).to_wires_vec();
        let (mut ctx, allocated_inputs) =
            metadata_mode.to_root_ctx(FanoutCounter::new(primary_inputs), &inputs, &meta_outputs);
        let outputs = build_circuit(&mut ctx, &allocated_inputs).to_wires_vec();
        let mut fanout = ctx.get_mut_mode().unwrap().finish();
        for &w in &outputs {
            fanout[w.0] = 0;
        }
        (fanout, outputs)
    };

    let mut rt = monoio::RuntimeBuilder::<monoio::FusionDriver>::new()
        .enable_all()
        .build()
        .expect("build monoio runtime");
    let prealloc_meta = rt.block_on(async {
        let (meta_inputs, root_meta) = ComponentMetaBuilder::new_with_input(&inputs);
        let mut metadata_mode = StreamingMode::<TranslationMode>::MetadataPass(root_meta);
        let meta_outputs = build_circuit(&mut metadata_mode, &meta_inputs).to_wires_vec();

        let mode = TranslationMode::new(
            credits,
            v5a_path.to_str().expect("utf8 v5a path"),
            primary_inputs as u64,
            v5a_outputs.clone(),
            vk_hash,
        )
        .await;
        let (mut ctx, allocated_inputs) = metadata_mode.to_root_ctx(mode, &inputs, &meta_outputs);
        let translated_outputs = build_circuit(&mut ctx, &allocated_inputs).to_wires_vec();
        assert_eq!(translated_outputs, v5a_outputs);
        ctx.get_mut_mode().unwrap().finish();

        try_prealloc_v6(&v5a_path, &prealloc_v6_path, DEFAULT_ZSTD_LEVEL)
            .await
            .expect("try_prealloc_v6")
    });

    // Gate counts and canonical SSA `circuit_semantic_id` MUST match bit-for-bit across both paths!
    assert_eq!(
        direct_summary.meta.primary_inputs,
        prealloc_meta.primary_inputs
    );
    assert_eq!(direct_summary.meta.num_outputs, prealloc_meta.num_outputs);
    assert_eq!(direct_summary.meta.xor_gates, prealloc_meta.xor_gates);
    assert_eq!(direct_summary.meta.and_gates, prealloc_meta.and_gates);
    assert_eq!(
        direct_summary.meta.circuit_semantic_id, prealloc_meta.circuit_semantic_id,
        "DirectV6Emitter and TranslationMode->try_prealloc_v6 must produce identical circuit_semantic_id"
    );

    // Confirm physical slot allocations actually differ (proving allocator invariance, not coincidence).
    let mut r_direct = ReaderV6::open(&direct_v6_path).expect("open direct.v6");
    let mut r_prealloc = ReaderV6::open(&prealloc_v6_path).expect("open via_prealloc.v6");
    let mut direct_outs = Vec::new();
    while let Some(b) = r_direct.next_batch().expect("direct batch") {
        for c in &b.chunks {
            direct_outs.extend_from_slice(c.out());
        }
    }
    let mut prealloc_outs = Vec::new();
    while let Some(b) = r_prealloc.next_batch().expect("prealloc batch") {
        for c in &b.chunks {
            prealloc_outs.extend_from_slice(c.out());
        }
    }
    assert_ne!(
        direct_outs, prealloc_outs,
        "expected distinct physical slot layouts between DirectV6Emitter and v5a->try_prealloc_v6"
    );
}

#[test]
fn e2e_fq2_mul_montgomery_gadgets_vs_flat_parity() {
    let mut rng = ChaCha20Rng::seed_from_u64(0xF00D_0003);
    let a = Fq2Wire::random(&mut rng);
    let b = Fq2Wire::random(&mut rng);
    let expected = a * b;

    let a_mont = Fq2Wire::as_montgomery(a);
    let b_mont = Fq2Wire::as_montgomery(b);

    let (a0, a1) = Fq2Wire::to_bits(a_mont);
    let (b0, b1) = Fq2Wire::to_bits(b_mont);
    let mut input_bits = Vec::with_capacity(2 * Fq2Wire::N_BITS);
    input_bits.extend(a0);
    input_bits.extend(a1);
    input_bits.extend(b0);
    input_bits.extend(b1);

    let dir = tempdir().expect("tempdir");
    let flat_path = dir.path().join("fq2_flat.v6");
    let gadget_path = dir.path().join("fq2_gdgt.v6");
    let inputs = Fq2PairInput([a_mont, b_mont]);

    let flat_opts = DirectV6Options {
        enable_gadgets: false,
        ..DirectV6Options::default()
    };
    let gadget_opts = DirectV6Options {
        enable_gadgets: true,
        min_reuse_small: 1,
        min_reuse_large: 1,
        ..DirectV6Options::default()
    };

    let flat_summary =
        emit_v6_with_options(&inputs, &flat_path, [0x31; 32], flat_opts, |ctx, wires| {
            let [wa, wb] = wires;
            Fq2Wire::mul_montgomery(ctx, wa, wb)
        })
        .expect("emit flat Fq2::mul_montgomery");

    let gadget_summary = emit_v6_with_options(
        &inputs,
        &gadget_path,
        [0x31; 32],
        gadget_opts,
        |ctx, wires| {
            let [wa, wb] = wires;
            Fq2Wire::mul_montgomery(ctx, wa, wb)
        },
    )
    .expect("emit GDGT Fq2::mul_montgomery");

    assert_eq!(flat_summary.gadget_count, 0);
    assert!(
        gadget_summary.gadget_count > 0 && gadget_summary.gadget_call_count > 0,
        "expected GDGT emission for Fq2::mul_montgomery"
    );
    assert_eq!(gadget_summary.meta.xor_gates, flat_summary.meta.xor_gates);
    assert_eq!(gadget_summary.meta.and_gates, flat_summary.meta.and_gates);
    assert_eq!(
        gadget_summary.meta.circuit_semantic_id, flat_summary.meta.circuit_semantic_id,
        "GDGT and flat must produce identical canonical circuit_semantic_id"
    );

    let (flat_bits, flat_cts) = run_v6_e2e_and_measure(
        "BN254 Fq2::mul_montgomery (flat)",
        &flat_path,
        &flat_summary,
        &input_bits,
    );
    let (gadget_bits, gadget_cts) = run_v6_e2e_and_measure(
        "BN254 Fq2::mul_montgomery (GDGT)",
        &gadget_path,
        &gadget_summary,
        &input_bits,
    );

    // Mode-A bit-exactness: garbled AND ciphertexts and outputs must match bit-for-bit!
    assert_eq!(
        gadget_cts, flat_cts,
        "GDGT garbled AND ciphertexts must be bit-identical to flat"
    );
    assert_eq!(gadget_bits, flat_bits);

    let (c0_bits, c1_bits) = gadget_bits.split_at(FqWire::N_BITS);
    let actual = Fq2Wire::from_montgomery(Fq2Wire::from_bits((c0_bits.to_vec(), c1_bits.to_vec())));
    assert_eq!(actual, expected);
}

#[test]
fn e2e_fq12_mul_montgomery_chained_gadgets_compression_and_gobble() {
    let mut rng = ChaCha20Rng::seed_from_u64(0xF00D_0012);
    let a = Fq12Wire::random(&mut rng);
    let b = Fq12Wire::random(&mut rng);

    // 4x chained Fq12::mul_montgomery (~83.5M gates) mirrors repeated pairing tower arithmetic.
    const ROUNDS: usize = 4;
    let mut expected = a;
    for _ in 0..ROUNDS {
        expected *= b;
    }

    let a_mont = Fq12Wire::as_montgomery(a);
    let b_mont = Fq12Wire::as_montgomery(b);
    let mut input_bits = fq12_to_flat_bits(a_mont);
    input_bits.extend(fq12_to_flat_bits(b_mont));
    assert_eq!(input_bits.len(), 2 * Fq12Wire::N_BITS);

    let dir = tempdir().expect("tempdir");
    let path = dir.path().join("fq12_mul_4x_gdgt.v6");
    let inputs = Fq12PairInput([a_mont, b_mont]);

    let summary = emit_v6(
        &inputs,
        &path,
        [0x12; 32],
        DEFAULT_ZSTD_LEVEL,
        false,
        |ctx, wires| {
            let [wa, wb] = wires;
            let mut acc = wa.clone();
            for _ in 0..ROUNDS {
                acc = Fq12Wire::mul_montgomery(ctx, &acc, wb);
            }
            acc
        },
    )
    .expect("emit 4x Fq12::mul_montgomery CKT v6 GDGT");

    assert!(summary.gadget_count > 0);
    assert!(summary.gadget_call_count >= 72);

    let (eval_bits, _) = run_v6_e2e_and_measure(
        "BN254 4x Fq12::mul_montgomery (GDGT default reuse)",
        &path,
        &summary,
        &input_bits,
    );
    let actual = Fq12Wire::from_montgomery(fq12_from_flat_bits(&eval_bits));
    assert_eq!(
        actual, expected,
        "4x Fq12::mul_montgomery GDGT output must match ark_bn254::Fq12 bit-for-bit"
    );
}
