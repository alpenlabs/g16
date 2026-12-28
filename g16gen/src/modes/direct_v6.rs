//! Single-pass streaming CKT v6 (`ckt-Zk2u`) emitter backed by `g16ckt::StreamingMode`.
//!
//! Uses `g16ckt`'s built-in per-component credit accounting together with an online
//! stride-preserving slab allocator (`FakeSlabAllocator`), a reserved dead-gate sink
//! slot (`SINK_SLOT = 2 + primary_inputs`), and Mode-A `GDGT` gadget instancing to
//! emit directly into `ckt_fmtv6::WriterV6` in one sequential pass with zero `v5a`
//! intermediate file and zero `fanout.cache`.

use std::{
    num::NonZero,
    path::Path,
    time::{Duration, Instant},
};

use ahash::{HashMap, HashMapExt, HashSet, HashSetExt};
use ckt_fmtv6::{
    DEFAULT_ZSTD_LEVEL, GadgetCall, GadgetDef, LOCAL_SINK_SLOT, MAX_GADGET_DECOMPRESSED_BYTES,
    MAX_GADGET_GATES, MAX_GADGET_LOCAL_SLOTS, MetaV6, NO_SINK_SLOT, V6Error, WireBinding, WriterV6,
};
use ckt_lvl::slab::FakeSlabAllocator;
use g16ckt::{
    CircuitContext, Gate as SourceGate, GateCount, GateType as SourceGateType, WireId,
    circuit::{
        CircuitInput, CircuitMode, ComponentKey, EncodeInput, FALSE_WIRE, StreamingMode, TRUE_WIRE,
        WiresObject, component_meta::ComponentMetaBuilder,
    },
    storage::Credits as SourceCredits,
};
use indicatif::{ProgressBar, ProgressStyle};
use thiserror::Error;

const TRUE_SLOT: u32 = 1;

/// Default minimum emitted `{AND, XOR}` gates for a component to be registered in `GDGT`.
pub const DEFAULT_MIN_GADGET_GATES: u32 = 256;

/// Default maximum emitted `{AND, XOR}` gates for a single `GDGT` leaf gadget.
pub const DEFAULT_MAX_GADGET_GATES: u32 = 2_000_000;

/// Default decompressed byte budget for `GDGT` (matches `MAX_GADGET_DECOMPRESSED_BYTES = 512 MiB`).
pub const DEFAULT_MAX_GADGET_DECOMPRESSED_BUDGET: usize = MAX_GADGET_DECOMPRESSED_BYTES;

/// Default maximum number of unique gadgets registered in `GDGT`.
pub const DEFAULT_MAX_GADGET_COUNT: usize = 65_535;

/// Default gate threshold separating small gadgets from large gadgets for reuse admission.
pub const DEFAULT_LARGE_GADGET_GATE_THRESHOLD: u32 = 100_000;

/// Default minimum call count before admitting small gadgets (`<= 100,000` gates) into `GDGT`.
pub const DEFAULT_MIN_REUSE_SMALL: u32 = 2;

/// Default minimum call count before admitting large gadgets (`> 100,000` gates) into `GDGT`.
pub const DEFAULT_MIN_REUSE_LARGE: u32 = 5;

/// Configuration for [`DirectV6Emitter`] and [`emit_v6_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectV6Options {
    /// Zstd compression level for flat chunks and the `GDGT` section.
    pub zstd_level: i32,
    /// Display a CLI progress spinner during emission.
    pub show_progress: bool,
    /// Enable Mode-A `GDGT` subcircuit gadget instancing (default: `true`).
    pub enable_gadgets: bool,
    /// Minimum emitted `{AND, XOR}` gates required to register a component in `GDGT`.
    pub min_gadget_gates: u32,
    /// Maximum emitted `{AND, XOR}` gates for a single gadget; larger outer components run inline.
    pub max_gadget_gates: u32,
    /// Maximum decompressed byte budget for `GDGT` (`<= MAX_GADGET_DECOMPRESSED_BYTES`).
    pub max_gadget_decompressed_budget: usize,
    /// Maximum number of unique gadgets registered in `GDGT`.
    pub max_gadget_count: usize,
    /// Gate threshold above which `min_reuse_large` applies instead of `min_reuse_small`.
    pub large_gadget_gate_threshold: u32,
    /// Minimum call count required before admitting small gadgets (`<= large_gadget_gate_threshold`).
    pub min_reuse_small: u32,
    /// Minimum call count required before admitting large gadgets (`> large_gadget_gate_threshold`).
    pub min_reuse_large: u32,
}

impl Default for DirectV6Options {
    fn default() -> Self {
        Self {
            zstd_level: DEFAULT_ZSTD_LEVEL,
            show_progress: false,
            enable_gadgets: true,
            min_gadget_gates: DEFAULT_MIN_GADGET_GATES,
            max_gadget_gates: DEFAULT_MAX_GADGET_GATES,
            max_gadget_decompressed_budget: DEFAULT_MAX_GADGET_DECOMPRESSED_BUDGET,
            max_gadget_count: DEFAULT_MAX_GADGET_COUNT,
            large_gadget_gate_threshold: DEFAULT_LARGE_GADGET_GATE_THRESHOLD,
            min_reuse_small: DEFAULT_MIN_REUSE_SMALL,
            min_reuse_large: DEFAULT_MIN_REUSE_LARGE,
        }
    }
}

/// Errors returned while emitting a circuit directly to CKT v6.
#[derive(Debug, Error)]
pub enum DirectV6Error {
    /// Primary input count leaves no room for constants, the reserved sink slot, and dynamic slots.
    #[error("primary input count {primary_inputs} exceeds 32-bit wire address space")]
    PrimaryInputsOverflow { primary_inputs: u64 },

    /// Caller allocated fewer primary inputs than declared when constructing the emitter.
    #[error(
        "allocated {allocated} primary input wires, expected {expected} before finalizing circuit"
    )]
    PrimaryInputsMismatch { expected: u64, allocated: u64 },

    /// Dynamic slab allocation exhausted the 32-bit v6 wire address space.
    #[error("allocated wire slots exceeded 32-bit address space")]
    AddressSpaceOverflow,

    /// Remaining-use credit counter overflowed `u32`.
    #[error("credit counter overflow for wire slot {wire}")]
    CreditsOverflow { wire: usize },

    /// A gate or lookup consumed a wire whose remaining credit count was already zero.
    #[error("credits underflow while consuming wire slot {wire}")]
    CreditsUnderflow { wire: usize },

    /// A gate or credit update referenced a wire that is not currently allocated.
    #[error("wire slot {wire} is not live")]
    UnknownWire { wire: usize },

    /// A gate attempted to read the reserved dead-gate sink slot.
    #[error("reserved sink slot {sink_slot} cannot be read or credited")]
    SinkSlotReferenced { sink_slot: u32 },

    /// A gate attempted to write to a constant or primary-input slot.
    #[error("gate output wire {wire} overlaps reserved permanent wires (< {permanent_wires})")]
    ReservedWireOutput { wire: usize, permanent_wires: u64 },

    /// A declared circuit output wire is unreachable, points to `sink_slot`, or is not live.
    #[error("invalid circuit output wire at index {index}: wire {wire}")]
    InvalidOutputWire { index: usize, wire: usize },

    /// One or more dynamically allocated wire slots remained live after releasing outputs.
    #[error("{count} dynamic wire slot(s) leaked after finalizing circuit")]
    LeakedSlots { count: usize },

    /// Underlying `ckt-fmtv6` writer error.
    #[error("ckt-fmtv6 writer error: {0}")]
    Writer(#[from] V6Error),
}

/// Summary statistics returned by [`emit_v6`], [`emit_v6_with_options`], and [`DirectV6Emitter::finalize`].
#[derive(Debug, Clone)]
pub struct DirectV6Summary {
    /// Finalized `META` section written into the v6 container.
    pub meta: MetaV6,
    /// Resolved 32-bit output wire slot indices written into `OUTS`.
    pub outputs: Vec<u32>,
    /// Number of high-level `g16ckt` source gates processed (including instantiated gadgets).
    pub source_gates: u64,
    /// Number of dead (`credits == 0`) source gates routed to `sink_slot`.
    pub dead_source_gates: u64,
    /// Number of unique gadgets registered in the `GDGT` section.
    pub gadget_count: usize,
    /// Number of `GadgetCall` records emitted into `CHKS`.
    pub gadget_call_count: u64,
    /// Decompressed byte size of the `GDGT` section (`0` when no gadgets were registered).
    pub gadget_decompressed_bytes: usize,
    /// Peak concurrent live slots (including constants, primary inputs, and `sink_slot`).
    pub peak_concurrent_slots: usize,
    /// High-water-mark `scratch_space` written to `META` (exclusive slot count).
    pub scratch_space: u64,
    /// Wall-clock time spent in the metadata pass (`Duration::ZERO` if finalized directly).
    pub metadata_elapsed: Duration,
    /// Wall-clock time spent in the execution/emission pass.
    pub emit_elapsed: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputMapping {
    ConstFalse,
    ConstTrue,
    PassThroughInput(usize),
    GadgetOutput(u16),
}

#[derive(Debug, Clone)]
struct CachedGadget {
    gadget_idx: u32,
    num_gadget_outputs: u16,
    local_internal_slots: u16,
    output_is_read: Vec<bool>,
    output_map: Vec<OutputMapping>,
    source_gates: u64,
    dead_source_gates: u64,
    source_gate_count: GateCount,
}

struct FileSink {
    writer: WriterV6,
    options: DirectV6Options,
    gadget_cache: HashMap<ComponentKey, CachedGadget>,
    key_seen_count: HashMap<ComponentKey, u32>,
    deferred_large_keys: HashSet<ComponentKey>,
    inline_only_keys: HashSet<ComponentKey>,
    id_to_gadget_idx: HashMap<[u8; 32], u32>,
    gadget_decompressed_bytes: usize,
    registered_gadget_count: usize,
    gadget_call_count: u64,
}

struct CaptureSink {
    max_gates: u32,
    aborted: bool,
    in1: Vec<u32>,
    in2: Vec<u32>,
    out: Vec<u32>,
    types: Vec<u8>,
}

impl CaptureSink {
    fn new(max_gates: u32) -> Self {
        Self {
            max_gates,
            aborted: false,
            in1: Vec::new(),
            in2: Vec::new(),
            out: Vec::new(),
            types: Vec::new(),
        }
    }

    #[inline]
    fn push_gate(&mut self, in1: u32, in2: u32, out: u32, is_and: bool, cur_scratch: usize) {
        if self.aborted {
            return;
        }
        // `local_scratch_space = capture_scratch_space - 1`, so `cur_scratch > MAX_GADGET_LOCAL_SLOTS + 1`
        // can never fit in a valid `GadgetDef`.
        if self.in1.len() >= self.max_gates as usize
            || cur_scratch > (MAX_GADGET_LOCAL_SLOTS as usize) + 1
        {
            self.aborted = true;
            return;
        }
        let idx = self.in1.len();
        if (idx & 7) == 0 {
            self.types.push(0);
        }
        if is_and {
            self.types[idx >> 3] |= 1u8 << (idx & 7);
        }
        self.in1.push(in1);
        self.in2.push(in2);
        self.out.push(out);
    }
}

enum EmitSink {
    File(Box<FileSink>),
    Capture(CaptureSink),
}

/// Online single-pass CKT v6 (`ckt-Zk2u`) emitter implementing [`CircuitMode`].
///
/// Slot layout matches `ckt-lvl` and `ckt-fmtv6`:
/// - `0`, `1`: constant `FALSE` and `TRUE`
/// - `2 .. 2 + primary_inputs`: permanent primary input wires
/// - `2 + primary_inputs`: reserved `sink_slot` for dead (`credits == 0`) non-output gates
/// - `3 + primary_inputs ..`: dynamically allocated and recycled stride-preserving slab slots
pub struct DirectV6Emitter {
    primary_inputs: u64,
    primary_inputs_allocated: u64,
    permanent_wires: u64,
    sink_slot: u32,
    dynamic_base: u64,

    slab: FakeSlabAllocator,
    peak_scratch_space: u64,
    slot_credits: Vec<u32>,
    sink: EmitSink,
    error: Option<DirectV6Error>,

    source_gates: u64,
    dead_source_gates: u64,
    progress: Option<ProgressBar>,
    progress_batch: u64,
}

impl std::fmt::Debug for DirectV6Emitter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectV6Emitter")
            .field("primary_inputs", &self.primary_inputs)
            .field("sink_slot", &self.sink_slot)
            .field("source_gates", &self.source_gates)
            .field("dead_source_gates", &self.dead_source_gates)
            .field("scratch_space_hwm", &self.scratch_space())
            .field("live_slots", &self.slab.allocated_count())
            .field("has_error", &self.error.is_some())
            .finish()
    }
}

impl DirectV6Emitter {
    /// Creates a new streaming CKT v6 emitter writing directly to `output_path` with default
    /// `GDGT` gadget instancing enabled.
    pub fn new(
        output_path: impl AsRef<Path>,
        primary_inputs: u64,
        vk_hash: [u8; 32],
        zstd_level: i32,
        show_progress: bool,
    ) -> Result<Self, DirectV6Error> {
        let options = DirectV6Options {
            zstd_level,
            show_progress,
            ..DirectV6Options::default()
        };
        Self::with_options(output_path, primary_inputs, vk_hash, options)
    }

    /// Creates a new streaming CKT v6 emitter writing directly to `output_path` with explicit
    /// [`DirectV6Options`].
    pub fn with_options(
        output_path: impl AsRef<Path>,
        primary_inputs: u64,
        vk_hash: [u8; 32],
        mut options: DirectV6Options,
    ) -> Result<Self, DirectV6Error> {
        options.max_gadget_gates = options.max_gadget_gates.min(MAX_GADGET_GATES);
        options.max_gadget_decompressed_budget = options
            .max_gadget_decompressed_budget
            .min(MAX_GADGET_DECOMPRESSED_BYTES);
        options.min_reuse_small = options.min_reuse_small.max(1);
        options.min_reuse_large = options.min_reuse_large.max(options.min_reuse_small);

        let permanent_wires = primary_inputs
            .checked_add(2)
            .ok_or(DirectV6Error::PrimaryInputsOverflow { primary_inputs })?;
        let sink_slot = u32::try_from(permanent_wires)
            .map_err(|_| DirectV6Error::PrimaryInputsOverflow { primary_inputs })?;
        // v6 reserves `NO_SINK_SLOT` (`u32::MAX`) and requires `scratch_space <= u32::MAX`,
        // so `sink_slot` must stay strictly below `NO_SINK_SLOT` (`primary_inputs <= u32::MAX - 3`).
        if sink_slot == NO_SINK_SLOT {
            return Err(DirectV6Error::PrimaryInputsOverflow { primary_inputs });
        }
        let dynamic_base = permanent_wires
            .checked_add(1)
            .ok_or(DirectV6Error::PrimaryInputsOverflow { primary_inputs })?;
        if u32::try_from(dynamic_base).is_err() || usize::try_from(dynamic_base).is_err() {
            return Err(DirectV6Error::PrimaryInputsOverflow { primary_inputs });
        }

        let mut writer =
            WriterV6::create(output_path, primary_inputs, vk_hash, options.zstd_level)?;
        // Must declare `sink_slot` before writing any gates so canonical SSA hashing and
        // input validation know which slot is the reserved dead-gate sink.
        writer.set_sink_slot(sink_slot)?;

        let progress = if options.show_progress {
            let pb = ProgressBar::no_length();
            if let Ok(style) = ProgressStyle::with_template(
                "{spinner} [{elapsed_precise}] {human_pos} source gates ({per_sec:0})",
            ) {
                pb.set_style(style);
            }
            Some(pb)
        } else {
            None
        };

        Ok(Self {
            primary_inputs,
            primary_inputs_allocated: 0,
            permanent_wires,
            sink_slot,
            dynamic_base,
            slab: FakeSlabAllocator::with_starting_index(dynamic_base as usize),
            peak_scratch_space: dynamic_base,
            slot_credits: Vec::new(),
            sink: EmitSink::File(Box::new(FileSink {
                writer,
                options,
                gadget_cache: HashMap::new(),
                key_seen_count: HashMap::new(),
                deferred_large_keys: HashSet::new(),
                inline_only_keys: HashSet::new(),
                id_to_gadget_idx: HashMap::new(),
                gadget_decompressed_bytes: 4, // 4-byte `gadget_count` header in `GDGT`
                registered_gadget_count: 0,
                gadget_call_count: 0,
            })),
            error: None,
            source_gates: 0,
            dead_source_gates: 0,
            progress,
            progress_batch: 0,
        })
    }

    /// Creates an isolated in-memory capture emitter for probing a single component.
    fn new_capture(num_inputs: usize, max_gates: u32) -> Self {
        let primary_inputs = num_inputs as u64;
        let permanent_wires = primary_inputs + 2;
        let sink_slot = permanent_wires as u32;
        let dynamic_base = permanent_wires + 1;

        Self {
            primary_inputs,
            primary_inputs_allocated: 0,
            permanent_wires,
            sink_slot,
            dynamic_base,
            slab: FakeSlabAllocator::with_starting_index(dynamic_base as usize),
            peak_scratch_space: dynamic_base,
            slot_credits: Vec::new(),
            sink: EmitSink::Capture(CaptureSink::new(max_gates)),
            error: None,
            source_gates: 0,
            dead_source_gates: 0,
            progress: None,
            progress_batch: 0,
        }
    }

    /// Returns the reserved dead-gate sink slot index (`2 + primary_inputs`).
    #[inline]
    pub fn sink_slot(&self) -> u32 {
        self.sink_slot
    }

    /// Returns the current exclusive high-water-mark `scratch_space`.
    #[inline]
    pub fn scratch_space(&self) -> u64 {
        self.peak_scratch_space
            .max(self.slab.total_allocated() as u64)
    }

    /// Finalizes the v6 file after circuit emission completes and verifies zero leaked slots.
    pub fn finalize(mut self, output_wires: &[WireId]) -> Result<DirectV6Summary, DirectV6Error> {
        if let Some(pb) = self.progress.take() {
            if self.progress_batch > 0 {
                pb.inc(self.progress_batch);
                self.progress_batch = 0;
            }
            pb.finish();
        }

        if let Some(err) = self.error.take() {
            return Err(err);
        }

        if self.primary_inputs_allocated != self.primary_inputs {
            return Err(DirectV6Error::PrimaryInputsMismatch {
                expected: self.primary_inputs,
                allocated: self.primary_inputs_allocated,
            });
        }

        let mut outputs = Vec::with_capacity(output_wires.len());
        for (index, &wire) in output_wires.iter().enumerate() {
            let slot = self.consume_output_wire(index, wire)?;
            outputs.push(slot);
        }

        let leaked = self
            .slab
            .allocated_count()
            .saturating_sub(self.dynamic_base as usize);
        if leaked != 0 {
            return Err(DirectV6Error::LeakedSlots { count: leaked });
        }

        let scratch_space = self
            .peak_scratch_space
            .max(self.slab.total_allocated() as u64);
        let peak_concurrent_slots = self.slab.max_allocated_concurrently();

        let EmitSink::File(file) = self.sink else {
            unreachable!("finalize is only called on File-backed DirectV6Emitter");
        };
        let gadget_count = file.registered_gadget_count;
        let gadget_call_count = file.gadget_call_count;
        let gadget_decompressed_bytes = if gadget_count > 0 {
            file.gadget_decompressed_bytes
        } else {
            0
        };
        let meta = file
            .writer
            .finalize(scratch_space, self.sink_slot, &outputs)?;

        Ok(DirectV6Summary {
            meta,
            outputs,
            source_gates: self.source_gates,
            dead_source_gates: self.dead_source_gates,
            gadget_count,
            gadget_call_count,
            gadget_decompressed_bytes,
            peak_concurrent_slots,
            scratch_space,
            metadata_elapsed: Duration::ZERO,
            emit_elapsed: Duration::ZERO,
        })
    }

    #[inline]
    fn latch_error(&mut self, err: DirectV6Error) {
        if self.error.is_none() {
            self.error = Some(err);
        }
    }

    #[inline]
    fn alloc_slab_slot(&mut self) -> Result<u32, DirectV6Error> {
        let slot = self
            .slab
            .try_allocate_below(NO_SINK_SLOT)
            .ok_or(DirectV6Error::AddressSpaceOverflow)?;
        self.peak_scratch_space = self
            .peak_scratch_space
            .max(self.slab.total_allocated() as u64);
        Ok(slot)
    }

    #[inline]
    fn dynamic_index(&self, wire: WireId) -> Result<usize, DirectV6Error> {
        let w = wire.0 as u64;
        if w == self.sink_slot as u64 {
            return Err(DirectV6Error::SinkSlotReferenced {
                sink_slot: self.sink_slot,
            });
        }
        let Some(rel) = w.checked_sub(self.dynamic_base) else {
            return Err(DirectV6Error::UnknownWire { wire: wire.0 });
        };
        let idx = rel as usize;
        if idx >= self.slot_credits.len() {
            return Err(DirectV6Error::UnknownWire { wire: wire.0 });
        }
        Ok(idx)
    }

    /// Resolves a gate input wire and decrements its credit count without deallocating yet.
    ///
    /// Returns `(slot_u32, Some(slot_u32))` when the wire's remaining credits hit zero so the
    /// caller can free the slot after all translated `{AND, XOR}` gates finish reading it.
    #[inline]
    fn consume_input_deferred(
        &mut self,
        wire: WireId,
    ) -> Result<(u32, Option<u32>), DirectV6Error> {
        if wire == FALSE_WIRE {
            return Ok((0, None));
        }
        if wire == TRUE_WIRE {
            return Ok((1, None));
        }
        if wire == WireId::UNREACHABLE {
            return Err(DirectV6Error::UnknownWire { wire: wire.0 });
        }
        let w = wire.0 as u64;
        if w < self.permanent_wires {
            return Ok((w as u32, None));
        }

        let idx = self.dynamic_index(wire)?;
        let rem = self.slot_credits[idx]
            .checked_sub(1)
            .ok_or(DirectV6Error::CreditsUnderflow { wire: wire.0 })?;
        self.slot_credits[idx] = rem;
        let slot = w as u32;
        if rem == 0 {
            Ok((slot, Some(slot)))
        } else {
            Ok((slot, None))
        }
    }

    fn add_credit_checked(&mut self, wire: WireId, add: u32) -> Result<(), DirectV6Error> {
        if matches!(wire, FALSE_WIRE | TRUE_WIRE | WireId::UNREACHABLE)
            || (wire.0 as u64) < self.permanent_wires
        {
            return Ok(());
        }
        let idx = self.dynamic_index(wire)?;
        if self.slot_credits[idx] == 0 {
            return Err(DirectV6Error::UnknownWire { wire: wire.0 });
        }
        self.slot_credits[idx] = self.slot_credits[idx]
            .checked_add(add)
            .ok_or(DirectV6Error::CreditsOverflow { wire: wire.0 })?;
        Ok(())
    }

    fn consume_output_wire(&mut self, index: usize, wire: WireId) -> Result<u32, DirectV6Error> {
        if wire == FALSE_WIRE {
            return Ok(0);
        }
        if wire == TRUE_WIRE {
            return Ok(1);
        }
        if wire == WireId::UNREACHABLE {
            return Err(DirectV6Error::InvalidOutputWire {
                index,
                wire: wire.0,
            });
        }
        let w = wire.0 as u64;
        if w == self.sink_slot as u64 {
            return Err(DirectV6Error::InvalidOutputWire {
                index,
                wire: wire.0,
            });
        }
        if w < self.permanent_wires {
            return Ok(w as u32);
        }

        let idx = self
            .dynamic_index(wire)
            .map_err(|_| DirectV6Error::InvalidOutputWire {
                index,
                wire: wire.0,
            })?;
        let rem =
            self.slot_credits[idx]
                .checked_sub(1)
                .ok_or(DirectV6Error::InvalidOutputWire {
                    index,
                    wire: wire.0,
                })?;
        self.slot_credits[idx] = rem;
        if rem == 0 {
            self.slab.deallocate(wire.0);
        }
        Ok(w as u32)
    }

    #[inline]
    fn write_gate_raw(
        &mut self,
        in1: u32,
        in2: u32,
        out: u32,
        is_and: bool,
    ) -> Result<(), DirectV6Error> {
        let cur_scratch = self.slab.total_allocated();
        match &mut self.sink {
            EmitSink::File(file) => {
                file.writer.write_gate(in1, in2, out, is_and)?;
            }
            EmitSink::Capture(cap) => {
                cap.push_gate(in1, in2, out, is_and, cur_scratch);
            }
        }
        Ok(())
    }

    fn bump_progress(&mut self, delta: u64) {
        if let Some(pb) = &self.progress {
            self.progress_batch += delta;
            if self.progress_batch >= 1_000_000 {
                pb.inc(self.progress_batch);
                self.progress_batch = 0;
            }
        }
    }

    fn translate_and_write(&mut self, gate: &SourceGate) -> Result<(), DirectV6Error> {
        if self.is_capture_aborted() {
            return Ok(());
        }

        let (in1, free_a) = self.consume_input_deferred(gate.wire_a)?;
        let (in2, free_b) = self.consume_input_deferred(gate.wire_b)?;

        let out = if gate.wire_c == WireId::UNREACHABLE {
            self.dead_source_gates += 1;
            self.sink_slot
        } else {
            let w = gate.wire_c.0 as u64;
            if w < self.permanent_wires {
                return Err(DirectV6Error::ReservedWireOutput {
                    wire: gate.wire_c.0,
                    permanent_wires: self.permanent_wires,
                });
            }
            let idx = self.dynamic_index(gate.wire_c)?;
            if self.slot_credits[idx] == 0 {
                return Err(DirectV6Error::UnknownWire {
                    wire: gate.wire_c.0,
                });
            }
            w as u32
        };

        // Because `free_a` and `free_b` have not been returned to `slab` yet, every temporary
        // slot allocated below is disjoint from `in1`, `in2`, `out`, and `sink_slot`.
        let emit_res: Result<(), DirectV6Error> = (|| {
            use SourceGateType::*;
            match gate.gate_type {
                And => self.write_gate_raw(in1, in2, out, true),
                Xor => self.write_gate_raw(in1, in2, out, false),
                Not => self.write_gate_raw(in1, TRUE_SLOT, out, false),
                Nand => {
                    let temp = self.alloc_slab_slot()?;
                    let res = self
                        .write_gate_raw(in1, in2, temp, true)
                        .and_then(|()| self.write_gate_raw(temp, TRUE_SLOT, out, false));
                    self.slab.deallocate(temp as usize);
                    res
                }
                Xnor => {
                    let temp = self.alloc_slab_slot()?;
                    let res = self
                        .write_gate_raw(in1, in2, temp, false)
                        .and_then(|()| self.write_gate_raw(temp, TRUE_SLOT, out, false));
                    self.slab.deallocate(temp as usize);
                    res
                }
                // OR(a, b) = XOR(XOR(AND(a, b), a), b)
                Or => {
                    let temp = self.alloc_slab_slot()?;
                    let res = self
                        .write_gate_raw(in1, in2, temp, true)
                        .and_then(|()| self.write_gate_raw(temp, in1, temp, false))
                        .and_then(|()| self.write_gate_raw(temp, in2, out, false));
                    self.slab.deallocate(temp as usize);
                    res
                }
                // NOR(a, b) = XOR(OR(a, b), 1)
                Nor => {
                    let temp = self.alloc_slab_slot()?;
                    let res = self
                        .write_gate_raw(in1, in2, temp, true)
                        .and_then(|()| self.write_gate_raw(temp, in1, temp, false))
                        .and_then(|()| self.write_gate_raw(temp, in2, temp, false))
                        .and_then(|()| self.write_gate_raw(temp, TRUE_SLOT, out, false));
                    self.slab.deallocate(temp as usize);
                    res
                }
                // NIMP(a, b) = a AND (NOT b) = AND(a, XOR(b, 1))
                Nimp => {
                    let temp = self.alloc_slab_slot()?;
                    let res = self
                        .write_gate_raw(in2, TRUE_SLOT, temp, false)
                        .and_then(|()| self.write_gate_raw(in1, temp, out, true));
                    self.slab.deallocate(temp as usize);
                    res
                }
                // NCIMP(a, b) = (NOT a) AND b = AND(XOR(a, 1), b)
                Ncimp => {
                    let temp = self.alloc_slab_slot()?;
                    let res = self
                        .write_gate_raw(in1, TRUE_SLOT, temp, false)
                        .and_then(|()| self.write_gate_raw(temp, in2, out, true));
                    self.slab.deallocate(temp as usize);
                    res
                }
                // IMP(a, b) = (NOT a) OR b
                Imp => {
                    let temp1 = self.alloc_slab_slot()?;
                    let temp2 = match self.alloc_slab_slot() {
                        Ok(t) => t,
                        Err(e) => {
                            self.slab.deallocate(temp1 as usize);
                            return Err(e);
                        }
                    };
                    let res = self
                        .write_gate_raw(in1, TRUE_SLOT, temp1, false)
                        .and_then(|()| self.write_gate_raw(temp1, in2, temp2, true))
                        .and_then(|()| self.write_gate_raw(temp2, temp1, temp2, false))
                        .and_then(|()| self.write_gate_raw(temp2, in2, out, false));
                    self.slab.deallocate(temp2 as usize);
                    self.slab.deallocate(temp1 as usize);
                    res
                }
                // CIMP(a, b) = (NOT b) OR a
                Cimp => {
                    let temp1 = self.alloc_slab_slot()?;
                    let temp2 = match self.alloc_slab_slot() {
                        Ok(t) => t,
                        Err(e) => {
                            self.slab.deallocate(temp1 as usize);
                            return Err(e);
                        }
                    };
                    let res = self
                        .write_gate_raw(in2, TRUE_SLOT, temp1, false)
                        .and_then(|()| self.write_gate_raw(temp1, in1, temp2, true))
                        .and_then(|()| self.write_gate_raw(temp2, temp1, temp2, false))
                        .and_then(|()| self.write_gate_raw(temp2, in1, out, false));
                    self.slab.deallocate(temp2 as usize);
                    self.slab.deallocate(temp1 as usize);
                    res
                }
            }
        })();

        // Release consumed input slots now that all translated gates have read them.
        if let Some(slot) = free_a {
            self.slab.deallocate(slot as usize);
        }
        if let Some(slot) = free_b {
            self.slab.deallocate(slot as usize);
        }

        emit_res?;

        self.source_gates += 1;
        self.bump_progress(1);
        Ok(())
    }

    /// Runs an isolated capture probe for a `ComponentKey`, returning a validated
    /// `GadgetDef` and output mapping if the component is eligible for `GDGT`.
    fn capture_gadget<I, O, F>(
        options: DirectV6Options,
        inputs: &I,
        num_inputs: usize,
        arity: usize,
        build: &F,
    ) -> Option<(GadgetDef, Vec<OutputMapping>, u64, u64, GateCount)>
    where
        I: WiresObject,
        O: WiresObject,
        F: Fn(&mut StreamingMode<Self>, &I) -> O,
    {
        if num_inputs > (MAX_GADGET_LOCAL_SLOTS as usize).saturating_sub(2) {
            return None;
        }

        // 1. Isolated metadata pass over mock inputs.
        let mut child_meta = ComponentMetaBuilder::new(num_inputs);
        let mock_inputs = inputs.clone_from(&mut || child_meta.issue_wire());
        let mut meta_mode = StreamingMode::<Self>::MetadataPass(child_meta);
        let meta_outputs = build(&mut meta_mode, &mock_inputs).to_wires_vec();
        if meta_outputs.len() != arity {
            return None;
        }

        // 2. Isolated execution pass into CaptureSink (nested children execute inline).
        let cap_emitter = Self::new_capture(num_inputs, options.max_gadget_gates);
        let (mut cap_ctx, cap_inputs) =
            meta_mode.into_capture_ctx(cap_emitter, inputs, &meta_outputs);
        let captured_outputs = build(&mut cap_ctx, &cap_inputs).to_wires_vec();

        let (cap_emitter, source_gate_count) = match cap_ctx {
            StreamingMode::ExecutionPass(exec) => (exec.mode, exec.gate_count),
            StreamingMode::MetadataPass(_) => {
                unreachable!("into_capture_ctx returns ExecutionPass")
            }
        };

        if cap_emitter.error.is_some() || cap_emitter.is_capture_aborted() {
            return None;
        }
        if captured_outputs.len() != arity {
            return None;
        }

        let source_gates = cap_emitter.source_gates;
        let dead_source_gates = cap_emitter.dead_source_gates;
        let capture_permanent = cap_emitter.permanent_wires as usize;
        let capture_sink = cap_emitter.sink_slot as usize;
        let capture_dynamic_base = cap_emitter.dynamic_base as usize;
        let capture_scratch = cap_emitter.slab.total_allocated();

        let EmitSink::Capture(cap) = cap_emitter.sink else {
            unreachable!("new_capture always uses EmitSink::Capture");
        };

        let gate_count = cap.in1.len();
        if gate_count < options.min_gadget_gates as usize
            || gate_count > options.max_gadget_gates as usize
        {
            return None;
        }

        // 3. Classify component outputs and assign compact `GadgetDef` output indices.
        let mut dyn_slot_to_gadget_out: HashMap<usize, u16> = HashMap::new();
        let mut num_gadget_outputs: u16 = 0;
        let mut output_map = Vec::with_capacity(arity);

        for &w in &captured_outputs {
            if w == FALSE_WIRE {
                output_map.push(OutputMapping::ConstFalse);
            } else if w == TRUE_WIRE {
                output_map.push(OutputMapping::ConstTrue);
            } else if w == WireId::UNREACHABLE || w.0 == capture_sink {
                return None;
            } else if w.0 < capture_permanent {
                output_map.push(OutputMapping::PassThroughInput(w.0 - 2));
            } else {
                if w.0 >= capture_scratch {
                    return None;
                }
                let g_idx = match dyn_slot_to_gadget_out.get(&w.0) {
                    Some(&existing) => existing,
                    None => {
                        let next = num_gadget_outputs;
                        num_gadget_outputs = num_gadget_outputs.checked_add(1)?;
                        dyn_slot_to_gadget_out.insert(w.0, next);
                        next
                    }
                };
                output_map.push(OutputMapping::GadgetOutput(g_idx));
            }
        }

        let output_base = 2usize.checked_add(num_inputs)?;
        let internal_base = output_base.checked_add(num_gadget_outputs as usize)?;
        if internal_base > MAX_GADGET_LOCAL_SLOTS as usize {
            return None;
        }

        // 4. Build bijective local slot remap: capture slots -> `GadgetDef` u16 slots.
        let mut slot_remap = vec![u16::MAX; capture_scratch];
        slot_remap[0] = 0;
        slot_remap[1] = 1;
        for i in 0..num_inputs {
            slot_remap[2 + i] = (2 + i) as u16;
        }
        slot_remap[capture_sink] = LOCAL_SINK_SLOT;

        let mut next_internal = internal_base;
        for (s, dst) in slot_remap.iter_mut().enumerate().skip(capture_dynamic_base) {
            if let Some(&g_idx) = dyn_slot_to_gadget_out.get(&s) {
                *dst = (output_base + g_idx as usize) as u16;
            } else {
                if next_internal >= MAX_GADGET_LOCAL_SLOTS as usize {
                    return None;
                }
                *dst = next_internal as u16;
                next_internal += 1;
            }
        }

        let local_scratch_space = u16::try_from(next_internal).ok()?;
        if local_scratch_space > MAX_GADGET_LOCAL_SLOTS {
            return None;
        }

        let mut local_in1 = Vec::with_capacity(gate_count);
        let mut local_in2 = Vec::with_capacity(gate_count);
        let mut local_out = Vec::with_capacity(gate_count);

        for i in 0..gate_count {
            let a = slot_remap[cap.in1[i] as usize];
            let b = slot_remap[cap.in2[i] as usize];
            let o = slot_remap[cap.out[i] as usize];
            if a == LOCAL_SINK_SLOT || b == LOCAL_SINK_SLOT {
                return None;
            }
            local_in1.push(a);
            local_in2.push(b);
            local_out.push(o);
        }

        let gadget = GadgetDef::new(
            u16::try_from(num_inputs).ok()?,
            num_gadget_outputs,
            local_scratch_space,
            local_in1,
            local_in2,
            local_out,
            cap.types,
        )
        .ok()?;

        Some((
            gadget,
            output_map,
            source_gates,
            dead_source_gates,
            source_gate_count,
        ))
    }

    /// Emits a validated `GadgetCall` for `cached`, updates credits/slab, and returns output wires.
    fn emit_cached_gadget_call(
        &mut self,
        cached: &CachedGadget,
        input_wires: &[WireId],
        pre_alloc_output_credits: &[SourceCredits],
    ) -> Result<(Vec<WireId>, GateCount), DirectV6Error> {
        // 1. Validate live global inputs (allowing constants 0/1 and primary inputs) without
        //    unpinning yet so newly allocated outputs stay strictly disjoint from inputs.
        let mut global_inputs = Vec::with_capacity(input_wires.len());
        for &w in input_wires {
            if w == FALSE_WIRE {
                global_inputs.push(0);
            } else if w == TRUE_WIRE {
                global_inputs.push(1);
            } else {
                let w_u64 = w.0 as u64;
                if w_u64 >= self.permanent_wires {
                    let idx = self.dynamic_index(w)?;
                    if self.slot_credits[idx] == 0 {
                        return Err(DirectV6Error::UnknownWire { wire: w.0 });
                    }
                }
                global_inputs.push(w_u64 as u32);
            }
        }

        // 2. Aggregate caller credits per unique `GadgetDef` output slot.
        let mut gadget_out_credits = vec![0u32; cached.num_gadget_outputs as usize];
        for (j, mapping) in cached.output_map.iter().enumerate() {
            if let OutputMapping::GadgetOutput(g_idx) = *mapping {
                gadget_out_credits[g_idx as usize] = gadget_out_credits[g_idx as usize]
                    .checked_add(u32::from(pre_alloc_output_credits[j]))
                    .ok_or(DirectV6Error::CreditsOverflow { wire: j })?;
            }
        }

        // 3. Allocate global slots for live gadget outputs and internally-read dead outputs.
        let mut global_outputs = Vec::with_capacity(cached.num_gadget_outputs as usize);
        let mut live_allocs: Vec<u32> = Vec::new();
        let mut temp_dead_outputs: Vec<u32> = Vec::new();

        for (g_idx, &credit) in gadget_out_credits.iter().enumerate() {
            if credit > 0 {
                let slot = match self.alloc_slab_slot() {
                    Ok(s) => s,
                    Err(e) => {
                        for s in temp_dead_outputs {
                            self.slab.deallocate(s as usize);
                        }
                        for s in live_allocs {
                            let idx = (s as u64 - self.dynamic_base) as usize;
                            self.slot_credits[idx] = 0;
                            self.slab.deallocate(s as usize);
                        }
                        return Err(e);
                    }
                };
                let idx = (slot as u64 - self.dynamic_base) as usize;
                if idx >= self.slot_credits.len() {
                    self.slot_credits.resize(idx + 1, 0);
                }
                debug_assert_eq!(self.slot_credits[idx], 0);
                self.slot_credits[idx] = credit;
                live_allocs.push(slot);
                global_outputs.push(slot);
            } else if cached.output_is_read[g_idx] {
                let slot = match self.alloc_slab_slot() {
                    Ok(s) => s,
                    Err(e) => {
                        for s in temp_dead_outputs {
                            self.slab.deallocate(s as usize);
                        }
                        for s in live_allocs {
                            let idx = (s as u64 - self.dynamic_base) as usize;
                            self.slot_credits[idx] = 0;
                            self.slab.deallocate(s as usize);
                        }
                        return Err(e);
                    }
                };
                temp_dead_outputs.push(slot);
                global_outputs.push(slot);
            } else {
                global_outputs.push(self.sink_slot);
            }
        }

        // 4. Transfer credits for pass-through inputs BEFORE unpinning inputs, and build output wires.
        //    Constants (`FALSE_WIRE`/`TRUE_WIRE`) pass through directly with zero credit ops.
        let mut returned_wires = Vec::with_capacity(cached.output_map.len());
        for (j, mapping) in cached.output_map.iter().enumerate() {
            match *mapping {
                OutputMapping::ConstFalse => returned_wires.push(FALSE_WIRE),
                OutputMapping::ConstTrue => returned_wires.push(TRUE_WIRE),
                OutputMapping::PassThroughInput(in_idx) => {
                    let w = input_wires[in_idx];
                    if !matches!(w, FALSE_WIRE | TRUE_WIRE) {
                        let credit = u32::from(pre_alloc_output_credits[j]);
                        if credit > 0 {
                            self.add_credit_checked(w, credit)?;
                        }
                    }
                    returned_wires.push(w);
                }
                OutputMapping::GadgetOutput(g_idx) => {
                    if gadget_out_credits[g_idx as usize] > 0 {
                        returned_wires.push(WireId(global_outputs[g_idx as usize] as usize));
                    } else {
                        returned_wires.push(WireId::UNREACHABLE);
                    }
                }
            }
        }

        // 5. Place internal gadget scratch strictly above all live slab slots.
        let internal_slots = u64::from(cached.local_internal_slots);
        let local_scratch_base_u64 = self.slab.total_allocated() as u64;
        let scratch_end = local_scratch_base_u64
            .checked_add(internal_slots)
            .ok_or(DirectV6Error::AddressSpaceOverflow)?;
        if scratch_end > u64::from(NO_SINK_SLOT) {
            for s in temp_dead_outputs {
                self.slab.deallocate(s as usize);
            }
            return Err(DirectV6Error::AddressSpaceOverflow);
        }
        let local_scratch_base = local_scratch_base_u64 as u32;
        self.peak_scratch_space = self.peak_scratch_space.max(scratch_end);

        // 6. Emit the compact `GadgetCall` into `WriterV6`.
        let call = GadgetCall {
            gadget_idx: cached.gadget_idx,
            local_scratch_base,
            inputs: compress_wire_bindings(&global_inputs),
            outputs: compress_wire_bindings(&global_outputs),
        };
        let write_res = match &mut self.sink {
            EmitSink::File(file) => {
                let res = file.writer.write_gadget_call(call);
                if res.is_ok() {
                    file.gadget_call_count += 1;
                }
                res
            }
            EmitSink::Capture(_) => unreachable!("emit_cached_gadget_call only runs on File sink"),
        };

        // 7. Release temporary dead outputs back to the slab immediately.
        for s in temp_dead_outputs {
            self.slab.deallocate(s as usize);
        }
        write_res?;

        // 8. Unpin every non-constant caller input wire once (mirroring `StreamingMode::with_named_child`).
        for &w in input_wires {
            if matches!(w, FALSE_WIRE | TRUE_WIRE) {
                continue;
            }
            let (_, free_slot) = self.consume_input_deferred(w)?;
            if let Some(slot) = free_slot {
                self.slab.deallocate(slot as usize);
            }
        }

        self.source_gates += cached.source_gates;
        self.dead_source_gates += cached.dead_source_gates;
        self.bump_progress(cached.source_gates);

        Ok((returned_wires, cached.source_gate_count.clone()))
    }
}

/// Estimates the serialized uncompressed byte size of one `GadgetDef` inside `GDGT`.
fn gadget_decompressed_bytes(gadget: &GadgetDef) -> usize {
    let g = gadget.gate_count() as usize;
    46usize
        .saturating_add(g.saturating_mul(6))
        .saturating_add(g.div_ceil(8))
}

/// Packs a slice of global wire addresses into compact `WireBinding::ConstBits` / `Span` / `Scatter` entries.
fn compress_wire_bindings(wires: &[u32]) -> Vec<WireBinding> {
    ckt_fmtv6::compress_wire_bindings(wires)
}

impl CircuitMode for DirectV6Emitter {
    type WireValue = bool;
    type CiphertextAcc = ();

    #[inline]
    fn false_value(&self) -> Self::WireValue {
        false
    }

    #[inline]
    fn true_value(&self) -> Self::WireValue {
        true
    }

    #[inline]
    fn is_capture_aborted(&self) -> bool {
        self.error.is_some() || matches!(&self.sink, EmitSink::Capture(cap) if cap.aborted)
    }

    #[inline]
    fn allocate_wire(&mut self, credits: SourceCredits) -> WireId {
        if self.primary_inputs_allocated < self.primary_inputs {
            let slot = 2 + self.primary_inputs_allocated;
            self.primary_inputs_allocated += 1;
            return WireId(slot as usize);
        }

        if credits == 0 || self.is_capture_aborted() {
            return WireId::UNREACHABLE;
        }

        if self.error.is_some() {
            return WireId(self.sink_slot as usize);
        }

        let slot = match self.alloc_slab_slot() {
            Ok(s) => s,
            Err(e) => {
                self.latch_error(e);
                return WireId(self.sink_slot as usize);
            }
        };

        let idx = (slot as u64 - self.dynamic_base) as usize;
        if idx >= self.slot_credits.len() {
            self.slot_credits.resize(idx + 1, 0);
        }
        debug_assert_eq!(self.slot_credits[idx], 0);
        self.slot_credits[idx] = u32::from(credits);

        WireId(slot as usize)
    }

    #[inline]
    fn lookup_wire(&mut self, wire: WireId) -> Option<Self::WireValue> {
        match wire {
            FALSE_WIRE => return Some(false),
            TRUE_WIRE => return Some(true),
            WireId::UNREACHABLE => return None,
            _ => {}
        }

        let w = wire.0 as u64;
        if w < self.permanent_wires {
            return Some(false);
        }
        if self.error.is_some() || self.is_capture_aborted() {
            return Some(false);
        }

        match self.consume_input_deferred(wire) {
            Ok((_, free_slot)) => {
                if let Some(slot) = free_slot {
                    self.slab.deallocate(slot as usize);
                }
                Some(false)
            }
            Err(e) => {
                self.latch_error(e);
                Some(false)
            }
        }
    }

    #[inline]
    fn feed_wire(&mut self, _wire: WireId, _value: Self::WireValue) {}

    #[inline]
    fn add_credits(&mut self, wires: &[WireId], credits: NonZero<SourceCredits>) {
        if self.error.is_some() || self.is_capture_aborted() {
            return;
        }
        let add = u32::from(credits.get());
        for &wire in wires {
            if let Err(e) = self.add_credit_checked(wire, add) {
                self.latch_error(e);
                return;
            }
        }
    }

    #[inline]
    fn evaluate_gate(&mut self, gate: &SourceGate) {
        if self.error.is_some() || self.is_capture_aborted() {
            return;
        }
        if let Err(e) = self.translate_and_write(gate) {
            self.latch_error(e);
        }
    }

    fn try_intercept_child<I, O, F>(
        &mut self,
        key: ComponentKey,
        inputs: &I,
        input_wires: &[WireId],
        pre_alloc_output_credits: &[SourceCredits],
        arity: usize,
        build: &F,
    ) -> Option<(Vec<WireId>, GateCount)>
    where
        I: WiresObject,
        O: WiresObject,
        F: Fn(&mut StreamingMode<Self>, &I) -> O,
    {
        if self.error.is_some() || input_wires.is_empty() || arity == 0 {
            return None;
        }
        // Reject unreachable inputs; `FALSE_WIRE` (0) and `TRUE_WIRE` (1) are natively supported
        // in `GadgetCall::inputs` because zero `g16ckt` components branch on constant wire IDs.
        if input_wires.contains(&WireId::UNREACHABLE) {
            return None;
        }

        // Fast path: already cached or permanently inline-only.
        let (options, cached_opt, seen_count) = match &mut self.sink {
            EmitSink::File(file) => {
                if !file.options.enable_gadgets || file.inline_only_keys.contains(&key) {
                    return None;
                }
                if let Some(cached) = file.gadget_cache.get(&key).cloned() {
                    (file.options, Some(cached), 0)
                } else {
                    let seen = file
                        .key_seen_count
                        .entry(key)
                        .and_modify(|c| *c = c.saturating_add(1))
                        .or_insert(1);
                    let seen_val = *seen;
                    if file.deferred_large_keys.contains(&key) {
                        if seen_val < file.options.min_reuse_large {
                            return None;
                        }
                        file.deferred_large_keys.remove(&key);
                    } else if seen_val < file.options.min_reuse_small {
                        return None;
                    }
                    (file.options, None, seen_val)
                }
            }
            EmitSink::Capture(_) => return None,
        };

        let cached = if let Some(cached) = cached_opt {
            cached
        } else {
            // Isolated probe without mutating live emitter state.
            let Some((gadget, output_map, source_gates, dead_source_gates, source_gate_count)) =
                Self::capture_gadget(options, inputs, input_wires.len(), arity, build)
            else {
                if let EmitSink::File(file) = &mut self.sink {
                    file.inline_only_keys.insert(key);
                }
                return None;
            };

            // Large gadgets require proven reuse (`seen_count >= min_reuse_large`) before
            // consuming `GDGT` budget, avoiding 1..4-call constant-multiplier budget exhaustion.
            if gadget.gate_count() > options.large_gadget_gate_threshold
                && seen_count < options.min_reuse_large
            {
                if let EmitSink::File(file) = &mut self.sink {
                    file.deferred_large_keys.insert(key);
                }
                return None;
            }

            let num_gadget_outputs = gadget.num_outputs;
            let local_internal_slots = gadget.local_internal_slots();
            let output_is_read = gadget.output_is_read().to_vec();
            let gadget_id = gadget.id;
            let est_bytes = gadget_decompressed_bytes(&gadget);

            let gadget_idx = match &mut self.sink {
                EmitSink::File(file) => {
                    if let Some(&existing_idx) = file.id_to_gadget_idx.get(&gadget_id) {
                        existing_idx
                    } else {
                        if file.registered_gadget_count >= file.options.max_gadget_count
                            || file.gadget_decompressed_bytes.saturating_add(est_bytes)
                                > file.options.max_gadget_decompressed_budget
                        {
                            file.inline_only_keys.insert(key);
                            return None;
                        }
                        let idx = match file.writer.register_gadget(gadget) {
                            Ok(idx) => idx,
                            Err(_) => {
                                file.inline_only_keys.insert(key);
                                return None;
                            }
                        };
                        file.id_to_gadget_idx.insert(gadget_id, idx);
                        file.registered_gadget_count += 1;
                        file.gadget_decompressed_bytes += est_bytes;
                        idx
                    }
                }
                EmitSink::Capture(_) => unreachable!(),
            };

            let entry = CachedGadget {
                gadget_idx,
                num_gadget_outputs,
                local_internal_slots,
                output_is_read,
                output_map,
                source_gates,
                dead_source_gates,
                source_gate_count,
            };
            if let EmitSink::File(file) = &mut self.sink {
                file.gadget_cache.insert(key, entry.clone());
            }
            entry
        };

        match self.emit_cached_gadget_call(&cached, input_wires, pre_alloc_output_credits) {
            Ok(result) => Some(result),
            Err(e) => {
                self.latch_error(e);
                Some((
                    vec![WireId(self.sink_slot as usize); arity],
                    GateCount::default(),
                ))
            }
        }
    }
}

/// Compiles any `g16ckt` circuit directly to a CKT v6 (`ckt-Zk2u`) file in one streaming pass
/// with default `GDGT` gadget instancing enabled.
pub fn emit_v6<I, F, O>(
    inputs: &I,
    output_path: impl AsRef<Path>,
    vk_hash: [u8; 32],
    zstd_level: i32,
    show_progress: bool,
    build: F,
) -> Result<DirectV6Summary, DirectV6Error>
where
    I: CircuitInput + EncodeInput<DirectV6Emitter>,
    O: WiresObject,
    F: Fn(&mut StreamingMode<DirectV6Emitter>, &I::WireRepr) -> O,
{
    let options = DirectV6Options {
        zstd_level,
        show_progress,
        ..DirectV6Options::default()
    };
    emit_v6_with_options(inputs, output_path, vk_hash, options, build)
}

/// Compiles any `g16ckt` circuit directly to a CKT v6 file using explicit [`DirectV6Options`].
///
/// Runs `g16ckt`'s `MetadataPass` to compute exact per-component wire credits in bounded RAM,
/// then streams execution directly through [`DirectV6Emitter`] into `WriterV6`.
pub fn emit_v6_with_options<I, F, O>(
    inputs: &I,
    output_path: impl AsRef<Path>,
    vk_hash: [u8; 32],
    options: DirectV6Options,
    build: F,
) -> Result<DirectV6Summary, DirectV6Error>
where
    I: CircuitInput + EncodeInput<DirectV6Emitter>,
    O: WiresObject,
    F: Fn(&mut StreamingMode<DirectV6Emitter>, &I::WireRepr) -> O,
{
    let meta_start = Instant::now();
    let (meta_inputs, root_meta) = ComponentMetaBuilder::new_with_input(inputs);
    let primary_inputs = root_meta.get_input_len() as u64;
    let mut metadata_mode = StreamingMode::<DirectV6Emitter>::MetadataPass(root_meta);
    let meta_outputs = build(&mut metadata_mode, &meta_inputs).to_wires_vec();
    let metadata_elapsed = meta_start.elapsed();

    let emitter = DirectV6Emitter::with_options(output_path, primary_inputs, vk_hash, options)?;

    let emit_start = Instant::now();
    let (mut ctx, allocated_inputs) = metadata_mode.to_root_ctx(emitter, inputs, &meta_outputs);
    let output_wires = build(&mut ctx, &allocated_inputs).to_wires_vec();

    let emitter = match ctx {
        StreamingMode::ExecutionPass(exec) => exec.mode,
        StreamingMode::MetadataPass(_) => unreachable!("to_root_ctx returns ExecutionPass"),
    };
    let mut summary = emitter.finalize(&output_wires)?;
    summary.metadata_elapsed = metadata_elapsed;
    summary.emit_elapsed = emit_start.elapsed();
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use bitvec::vec::BitVec;
    use ckt_fmtv6::{DEFAULT_ZSTD_LEVEL, ReaderV6};
    use ckt_gobble::{
        eval::EvaluationInstanceImpl,
        exec::CleartextExecutionInstance,
        garb::GarblingInstanceImpl,
        traits::{
            EvaluationInstance, EvaluationInstanceConfig, ExecutionInstance,
            ExecutionInstanceConfig, GarblingInstance, GarblingInstanceConfig,
        },
    };
    use g16ckt::{
        CircuitContext, Gate, GateType, WireId,
        circuit::{CircuitBuilder, FALSE_WIRE, TRUE_WIRE},
    };
    use tempfile::tempdir;

    use super::*;

    fn eval_v6_cleartext(path: &Path, input_bits: &[bool]) -> Vec<bool> {
        let mut reader = ReaderV6::open(path).expect("open v6 reader");
        let meta = *reader.meta();
        let outputs: Vec<u64> = reader.outputs().iter().map(|&w| u64::from(w)).collect();

        let mut bits = BitVec::with_capacity(input_bits.len());
        for &b in input_bits {
            bits.push(b);
        }

        let mut exec = CleartextExecutionInstance::new(ExecutionInstanceConfig {
            input_values: &bits,
            scratch_space: meta.scratch_space as u32,
        });

        while let Some(batch) = reader.next_batch().expect("read v6 batch") {
            for chunk in &batch.chunks {
                let in1 = chunk.in1();
                let in2 = chunk.in2();
                let out = chunk.out();
                for i in 0..chunk.gate_count() as usize {
                    if chunk.is_and(i) {
                        exec.feed_and_gate(in1[i] as usize, in2[i] as usize, out[i] as usize);
                    } else {
                        exec.feed_xor_gate(in1[i] as usize, in2[i] as usize, out[i] as usize);
                    }
                }
            }
        }

        let mut values = vec![false; outputs.len()];
        exec.get_values(&outputs, &mut values);
        values
    }

    fn garble_and_eval_v6(path: &Path, input_bits: &[bool]) -> (Vec<bool>, Vec<[u8; 16]>) {
        let mut reader = ReaderV6::open(path).expect("open v6 reader");
        let meta = *reader.meta();
        let outputs: Vec<u64> = reader.outputs().iter().map(|&w| u64::from(w)).collect();

        let delta = [0x11u8; 16];
        let aes128_key = [0x22u8; 16];
        let public_s = [0x33u8; 16];
        let constant_zero_label = [0x44u8; 16];
        let constant_one_label = [0x55u8; 16];
        let primary_input_false_labels: Vec<[u8; 16]> = (0..input_bits.len())
            .map(|i| [0x70u8.wrapping_add(i as u8); 16])
            .collect();
        let selected_primary_input_labels: Vec<[u8; 16]> = input_bits
            .iter()
            .zip(&primary_input_false_labels)
            .map(|(&bit, &false_lbl)| {
                if bit {
                    std::array::from_fn(|j| false_lbl[j] ^ delta[j])
                } else {
                    false_lbl
                }
            })
            .collect();

        let mut bits = BitVec::with_capacity(input_bits.len());
        for &b in input_bits {
            bits.push(b);
        }

        let mut garbler = GarblingInstanceImpl::new(GarblingInstanceConfig {
            delta,
            aes128_key,
            public_s,
            constant_zero_label,
            constant_one_label,
            primary_input_false_labels: &primary_input_false_labels,
            scratch_space: meta.scratch_space as u32,
        });
        let mut evaluator = EvaluationInstanceImpl::new(EvaluationInstanceConfig {
            aes128_key,
            public_s,
            constant_zero_label,
            constant_one_label,
            selected_primary_input_labels: &selected_primary_input_labels,
            selected_primary_input_values: &bits,
            scratch_space: meta.scratch_space as u32,
        });

        let mut ct_buf = Vec::new();
        while let Some(batch) = reader.next_batch().expect("read v6 batch") {
            for chunk in &batch.chunks {
                ct_buf.clear();
                let g_ands = garbler
                    .garble_soa_block_prevalidated(
                        chunk.in1(),
                        chunk.in2(),
                        chunk.out(),
                        chunk.types(),
                        chunk.and_count() as usize,
                        chunk.scratch_space(),
                        &mut ct_buf,
                    )
                    .expect("garble_soa_block_prevalidated");
                let e_ands = evaluator
                    .eval_soa_block_prevalidated(
                        chunk.in1(),
                        chunk.in2(),
                        chunk.out(),
                        chunk.types(),
                        chunk.and_count() as usize,
                        chunk.scratch_space(),
                        &ct_buf,
                    )
                    .expect("eval_soa_block_prevalidated");
                assert_eq!(g_ands, chunk.and_count() as usize);
                assert_eq!(e_ands, chunk.and_count() as usize);
            }
        }

        let mut eval_values = vec![false; outputs.len()];
        evaluator.get_values(&outputs, &mut eval_values);
        let mut eval_labels = vec![[0u8; 16]; outputs.len()];
        evaluator.get_labels(&outputs, &mut eval_labels);

        let mut out_bits = BitVec::with_capacity(outputs.len());
        for &v in &eval_values {
            out_bits.push(v);
        }
        let mut garb_labels = vec![[0u8; 16]; outputs.len()];
        garbler.get_selected_labels(&outputs, &out_bits, &mut garb_labels);
        assert_eq!(garb_labels, eval_labels);

        (eval_values, eval_labels)
    }

    #[test]
    fn compress_wire_bindings_packs_spans_and_scatters() {
        assert!(compress_wire_bindings(&[]).is_empty());
        assert_eq!(
            compress_wire_bindings(&[5]),
            vec![WireBinding::Scatter(vec![5])]
        );
        assert_eq!(
            compress_wire_bindings(&[10, 11, 12, 13]),
            vec![WireBinding::Span { start: 10, len: 4 }]
        );
        assert_eq!(
            compress_wire_bindings(&[2, 9, 10, 11, 20, 25, 30, 31]),
            vec![
                WireBinding::Scatter(vec![2]),
                WireBinding::Span { start: 9, len: 3 },
                WireBinding::Scatter(vec![20, 25]),
                WireBinding::Span { start: 30, len: 2 },
            ]
        );
    }

    #[test]
    fn all_eleven_gate_types_and_aliased_inputs_match_execute_mode() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("all_gates.v6");

        let all_types = [
            GateType::And,
            GateType::Nand,
            GateType::Nimp,
            GateType::Imp,
            GateType::Ncimp,
            GateType::Cimp,
            GateType::Nor,
            GateType::Or,
            GateType::Xor,
            GateType::Xnor,
            GateType::Not,
        ];

        let build_circuit = |ctx: &mut StreamingMode<_>, wires: &[WireId; 2]| -> Vec<WireId> {
            let [a, b] = *wires;
            // Create two dynamic intermediate wires that die inside multi-gate translations
            // to exercise deferred input deallocation and non-overlapping temp slots.
            let mut outs = Vec::new();
            for &gty in &all_types {
                let da = ctx.issue_wire();
                let db = ctx.issue_wire();
                ctx.add_gate(Gate::xor(a, FALSE_WIRE, da));
                ctx.add_gate(Gate::xor(b, FALSE_WIRE, db));
                let out = ctx.issue_wire();
                ctx.add_gate(Gate::new(gty, da, db, out));
                outs.push(out);

                // Also test aliased inputs (da2 == da2) dying on the same gate.
                let da2 = ctx.issue_wire();
                ctx.add_gate(Gate::xor(a, b, da2));
                let out_alias = ctx.issue_wire();
                ctx.add_gate(Gate::new(gty, da2, da2, out_alias));
                outs.push(out_alias);
            }
            // Include pass-through constant, primary input, and duplicate output wire.
            let multi_use = outs[0];
            let derived = ctx.issue_wire();
            ctx.add_gate(Gate::and(multi_use, b, derived));
            outs.push(multi_use);
            outs.push(derived);
            outs.push(FALSE_WIRE);
            outs.push(TRUE_WIRE);
            outs.push(a);
            outs
        };

        let summary = emit_v6(
            &[false, false],
            &path,
            [0xAB; 32],
            DEFAULT_ZSTD_LEVEL,
            false,
            build_circuit,
        )
        .expect("emit all_gates v6");
        assert_eq!(summary.dead_source_gates, 0);

        for a in [false, true] {
            for b in [false, true] {
                let expected = CircuitBuilder::streaming_execute::<[bool; 2], _, Vec<bool>>(
                    [a, b],
                    10_000,
                    |ctx, wires| {
                        let [wa, wb] = *wires;
                        let mut outs = Vec::new();
                        for &gty in &all_types {
                            let da = ctx.issue_wire();
                            let db = ctx.issue_wire();
                            ctx.add_gate(Gate::xor(wa, FALSE_WIRE, da));
                            ctx.add_gate(Gate::xor(wb, FALSE_WIRE, db));
                            let out = ctx.issue_wire();
                            ctx.add_gate(Gate::new(gty, da, db, out));
                            outs.push(out);

                            let da2 = ctx.issue_wire();
                            ctx.add_gate(Gate::xor(wa, wb, da2));
                            let out_alias = ctx.issue_wire();
                            ctx.add_gate(Gate::new(gty, da2, da2, out_alias));
                            outs.push(out_alias);
                        }
                        let multi_use = outs[0];
                        let derived = ctx.issue_wire();
                        ctx.add_gate(Gate::and(multi_use, wb, derived));
                        outs.push(multi_use);
                        outs.push(derived);
                        outs.push(FALSE_WIRE);
                        outs.push(TRUE_WIRE);
                        outs.push(wa);
                        outs
                    },
                )
                .output_value;

                let clear = eval_v6_cleartext(&path, &[a, b]);
                assert_eq!(clear, expected);

                let (garb_eval, _) = garble_and_eval_v6(&path, &[a, b]);
                assert_eq!(garb_eval, expected);
            }
        }
    }

    #[test]
    fn dead_gates_reclaim_via_sink_slot_with_o1_scratch_space() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("dead_sink.v6");

        let summary = emit_v6(
            &[false, false, false],
            &path,
            [0xCD; 32],
            DEFAULT_ZSTD_LEVEL,
            false,
            |ctx, wires| {
                let [a, b, c] = *wires;
                // Emit 5,000 dead non-output gates across both single-op and multi-op gate types.
                for i in 0..5_000usize {
                    let dead = ctx.issue_wire();
                    let gty = match i % 5 {
                        0 => GateType::And,
                        1 => GateType::Xor,
                        2 => GateType::Or,
                        3 => GateType::Imp,
                        _ => GateType::Nand,
                    };
                    ctx.add_gate(Gate::new(gty, a, b, dead));
                }
                let t = ctx.issue_wire();
                ctx.add_gate(Gate::xor(a, b, t));
                let out = ctx.issue_wire();
                ctx.add_gate(Gate::and(t, c, out));
                vec![out]
            },
        )
        .expect("emit dead_sink v6");

        assert_eq!(summary.dead_source_gates, 5_000);
        // 2 constants + 3 primary inputs + 1 sink_slot + at most ~4 live/temp slots!
        assert!(
            summary.scratch_space <= 12,
            "dead gates leaked slots: scratch_space = {}",
            summary.scratch_space
        );
        assert_eq!(summary.meta.sink_slot, 5);

        for mask in 0..8u8 {
            let a = (mask & 1) != 0;
            let b = (mask & 2) != 0;
            let c = (mask & 4) != 0;
            let (vals, _) = garble_and_eval_v6(&path, &[a, b, c]);
            assert_eq!(vals, vec![(a ^ b) & c]);
        }
    }

    #[test]
    fn gadgets_handle_passthrough_duplicate_const_and_internally_read_dead_outputs() {
        let dir = tempdir().expect("tempdir");
        let flat_path = dir.path().join("child_flat.v6");
        let gadget_path = dir.path().join("child_gadget.v6");

        let child_key = g16ckt::component_key!("test::edge_outputs_child", 6, 3);

        let run_build = |ctx: &mut StreamingMode<DirectV6Emitter>, wires: &[WireId; 3]| {
            let mut cur = *wires;
            let mut final_outs = Vec::new();
            for step in 0..4usize {
                let res: Vec<WireId> = ctx.with_named_child(
                    child_key,
                    cur.to_vec(),
                    |c, inp| {
                        let [a, b, d] = [inp[0], inp[1], inp[2]];
                        // Dead local gate -> LOCAL_SINK_SLOT
                        let local_dead = c.issue_wire();
                        c.add_gate(Gate::nand(a, b, local_dead));
                        // Output 0: read internally by later gate (tests output_is_read when dead)
                        let out0 = c.issue_wire();
                        c.add_gate(Gate::and(a, b, out0));
                        // Output 1: depends on out0 and d
                        let out1 = c.issue_wire();
                        c.add_gate(Gate::xor(out0, d, out1));
                        // Return: [out0, out1, duplicate(out1), passthrough(a), TRUE, FALSE]
                        vec![out0, out1, out1, a, TRUE_WIRE, FALSE_WIRE]
                    },
                    6,
                );
                // On steps 0..3 leave res[0] (internally read!) DEAD in caller (`credits == 0`),
                // while consuming res[1], res[2] (duplicate), res[3] (passthrough), res[4], res[5].
                let mix = ctx.issue_wire();
                ctx.add_gate(Gate::xor(res[1], res[2], mix));
                let mix2 = ctx.issue_wire();
                ctx.add_gate(Gate::and(res[3], res[4], mix2));
                let next_a = ctx.issue_wire();
                ctx.add_gate(Gate::xor(mix, mix2, next_a));
                let next_c = ctx.issue_wire();
                ctx.add_gate(Gate::xor(res[5], res[3], next_c));
                cur = [next_a, res[1], next_c];
                if step == 3 {
                    final_outs = vec![res[0], res[1], res[2], res[3], res[4], res[5], next_a];
                }
            }
            final_outs
        };

        let flat_opts = DirectV6Options {
            enable_gadgets: false,
            ..DirectV6Options::default()
        };
        let gadget_opts = DirectV6Options {
            enable_gadgets: true,
            min_gadget_gates: 1,
            min_reuse_small: 1,
            min_reuse_large: 1,
            ..DirectV6Options::default()
        };

        let flat_sum =
            emit_v6_with_options(&[false; 3], &flat_path, [0x77; 32], flat_opts, run_build)
                .expect("emit flat");
        let gadget_sum = emit_v6_with_options(
            &[false; 3],
            &gadget_path,
            [0x77; 32],
            gadget_opts,
            run_build,
        )
        .expect("emit gadget");

        assert_eq!(flat_sum.gadget_count, 0);
        assert_eq!(gadget_sum.gadget_count, 1);
        assert_eq!(gadget_sum.gadget_call_count, 4);
        assert_eq!(gadget_sum.meta.xor_gates, flat_sum.meta.xor_gates);
        assert_eq!(gadget_sum.meta.and_gates, flat_sum.meta.and_gates);
        assert_eq!(
            gadget_sum.meta.circuit_semantic_id,
            flat_sum.meta.circuit_semantic_id
        );

        for mask in 0..8u8 {
            let inp = [(mask & 1) != 0, (mask & 2) != 0, (mask & 4) != 0];
            let (flat_vals, flat_lbls) = garble_and_eval_v6(&flat_path, &inp);
            let (gadget_vals, gadget_lbls) = garble_and_eval_v6(&gadget_path, &inp);
            assert_eq!(gadget_vals, flat_vals);
            assert_eq!(gadget_lbls, flat_lbls);
        }
    }

    #[test]
    fn gadget_calls_with_true_and_false_constant_inputs_match_flat() {
        let dir = tempdir().expect("tempdir");
        let flat_path = dir.path().join("const_inputs_flat.v6");
        let gadget_path = dir.path().join("const_inputs_gadget.v6");

        let child_key = g16ckt::component_key!("test::const_input_gadget", 3, 3);

        let build = |ctx: &mut StreamingMode<DirectV6Emitter>, wires: &[WireId; 2]| {
            let [a, b] = *wires;
            let body = |c: &mut StreamingMode<DirectV6Emitter>, inp: &Vec<WireId>| {
                let [x, y, z] = [inp[0], inp[1], inp[2]];
                let t = c.issue_wire();
                c.add_gate(Gate::and(x, y, t));
                let out = c.issue_wire();
                c.add_gate(Gate::xor(t, z, out));
                // Include pass-through of both `x` and `z` (which may be TRUE_WIRE / FALSE_WIRE).
                vec![out, x, z]
            };

            // Call #1: all dynamic; Call #2: TRUE_WIRE & FALSE_WIRE inputs; Call #3: all constants.
            let r1 = ctx.with_named_child(child_key, vec![a, b, a], body, 3);
            let r2 = ctx.with_named_child(child_key, vec![TRUE_WIRE, r1[0], FALSE_WIRE], body, 3);
            let r3 = ctx.with_named_child(child_key, vec![FALSE_WIRE, TRUE_WIRE, b], body, 3);
            let r4 =
                ctx.with_named_child(child_key, vec![TRUE_WIRE, TRUE_WIRE, FALSE_WIRE], body, 3);
            vec![
                r1[0], r1[1], r1[2], r2[0], r2[1], r2[2], r3[0], r3[1], r3[2], r4[0], r4[1], r4[2],
            ]
        };

        let flat_opts = DirectV6Options {
            enable_gadgets: false,
            ..DirectV6Options::default()
        };
        let gadget_opts = DirectV6Options {
            enable_gadgets: true,
            min_gadget_gates: 1,
            min_reuse_small: 2,
            min_reuse_large: 2,
            ..DirectV6Options::default()
        };

        let flat_sum =
            emit_v6_with_options(&[false, false], &flat_path, [0x51; 32], flat_opts, build)
                .expect("emit flat const inputs");
        let gadget_sum = emit_v6_with_options(
            &[false, false],
            &gadget_path,
            [0x51; 32],
            gadget_opts,
            build,
        )
        .expect("emit gadget const inputs");

        // Call #1 runs inline (min_reuse_small = 2); calls #2, #3, #4 (with TRUE/FALSE inputs!)
        // all emit `GadgetCall`s against the single registered gadget.
        assert_eq!(gadget_sum.gadget_count, 1);
        assert_eq!(gadget_sum.gadget_call_count, 3);
        assert_eq!(
            gadget_sum.meta.circuit_semantic_id, flat_sum.meta.circuit_semantic_id,
            "GadgetCall with TRUE_WIRE/FALSE_WIRE inputs must match flat circuit_semantic_id"
        );
        assert_eq!(gadget_sum.meta.xor_gates, flat_sum.meta.xor_gates);
        assert_eq!(gadget_sum.meta.and_gates, flat_sum.meta.and_gates);

        for a in [false, true] {
            for b in [false, true] {
                let (flat_vals, flat_lbls) = garble_and_eval_v6(&flat_path, &[a, b]);
                let (gadget_vals, gadget_lbls) = garble_and_eval_v6(&gadget_path, &[a, b]);
                assert_eq!(gadget_vals, flat_vals);
                assert_eq!(gadget_lbls, flat_lbls);
            }
        }
    }

    #[test]
    fn proven_reuse_admission_filters_single_use_and_low_reuse_large_gadgets() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("reuse_admission.v6");

        let one_call_key = g16ckt::component_key!("test::one_call_small", 1, 2);
        let small_key = g16ckt::component_key!("test::reused_small", 1, 2);
        let large_4call_key = g16ckt::component_key!("test::large_4call", 1, 2);
        let large_6call_key = g16ckt::component_key!("test::large_6call", 1, 2);

        let opts = DirectV6Options {
            enable_gadgets: true,
            min_gadget_gates: 2,
            max_gadget_gates: 100,
            large_gadget_gate_threshold: 10,
            min_reuse_small: 2,
            min_reuse_large: 5,
            ..DirectV6Options::default()
        };

        let small_body = |c: &mut StreamingMode<DirectV6Emitter>, inp: &Vec<WireId>| {
            let t = c.issue_wire();
            c.add_gate(Gate::xor(inp[0], inp[1], t));
            let o = c.issue_wire();
            c.add_gate(Gate::and(t, inp[0], o));
            vec![o]
        };
        let large_body = |c: &mut StreamingMode<DirectV6Emitter>, inp: &Vec<WireId>| {
            let mut acc = inp[0];
            for _ in 0..12 {
                let next = c.issue_wire();
                c.add_gate(Gate::xor(acc, inp[1], next));
                acc = next;
            }
            vec![acc]
        };

        let summary =
            emit_v6_with_options(&[false, false], &path, [0x61; 32], opts, |ctx, wires| {
                let [a, b] = *wires;
                let mut outs = Vec::new();
                // 1 call to small gadget -> never admitted (seen < 2).
                outs.extend(ctx.with_named_child(one_call_key, vec![a, b], small_body, 1));
                // 3 calls to small gadget -> admitted at call #2 -> 2 GadgetCalls (#2, #3).
                for _ in 0..3 {
                    outs.extend(ctx.with_named_child(small_key, vec![a, b], small_body, 1));
                }
                // 4 calls to large gadget (>10 gates) -> deferred at call #2, never admitted (< 5).
                for _ in 0..4 {
                    outs.extend(ctx.with_named_child(large_4call_key, vec![a, b], large_body, 1));
                }
                // 6 calls to large gadget (>10 gates) -> admitted at call #5 -> 2 GadgetCalls (#5, #6).
                for _ in 0..6 {
                    outs.extend(ctx.with_named_child(large_6call_key, vec![a, b], large_body, 1));
                }
                outs
            })
            .expect("emit reuse admission test");

        // Only `small_key` (calls #2,#3) and `large_6call_key` (calls #5,#6) are admitted!
        assert_eq!(summary.gadget_count, 2);
        assert_eq!(summary.gadget_call_count, 4);
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn u32_max_slot_boundary_prevents_no_sink_slot_collision() {
        let dir = tempdir().expect("tempdir");

        // `primary_inputs = u32::MAX - 2` would place `sink_slot == u32::MAX == NO_SINK_SLOT`.
        let rejected_path = dir.path().join("overflow_inputs.v6");
        let err = DirectV6Emitter::new(
            &rejected_path,
            u64::from(u32::MAX) - 2,
            [0x11; 32],
            DEFAULT_ZSTD_LEVEL,
            false,
        )
        .expect_err("primary_inputs = u32::MAX - 2 must be rejected upfront");
        assert!(matches!(err, DirectV6Error::PrimaryInputsOverflow { .. }));

        // `primary_inputs = u32::MAX - 3` places `sink_slot = u32::MAX - 1` and `dynamic_base = u32::MAX`.
        // With 0 live dynamic gates (only dead gate writing to `sink_slot`), finalizing succeeds
        // with `scratch_space == u32::MAX` and `sink_slot == u32::MAX - 1`.
        let boundary_ok_path = dir.path().join("boundary_dead_only.v6");
        let mut emitter_ok = DirectV6Emitter::new(
            &boundary_ok_path,
            u64::from(u32::MAX) - 3,
            [0x22; 32],
            DEFAULT_ZSTD_LEVEL,
            false,
        )
        .expect("primary_inputs = u32::MAX - 3 should initialize");
        emitter_ok.primary_inputs_allocated = emitter_ok.primary_inputs;
        emitter_ok.evaluate_gate(&Gate::and(WireId(2), WireId(3), WireId::UNREACHABLE));
        let summary = emitter_ok
            .finalize(&[WireId(2)])
            .expect("dead-only boundary circuit should finalize cleanly");
        assert_eq!(summary.scratch_space, u64::from(u32::MAX));
        assert_eq!(summary.meta.sink_slot, u32::MAX - 1);
        assert_eq!(summary.dead_source_gates, 1);

        // Attempting to allocate even 1 live dynamic slot at `dynamic_base == u32::MAX` must
        // immediately fail with `AddressSpaceOverflow` rather than emitting slot `u32::MAX`.
        let boundary_err_path = dir.path().join("boundary_live_overflow.v6");
        let mut emitter_err = DirectV6Emitter::new(
            &boundary_err_path,
            u64::from(u32::MAX) - 3,
            [0x33; 32],
            DEFAULT_ZSTD_LEVEL,
            false,
        )
        .expect("primary_inputs = u32::MAX - 3 should initialize");
        emitter_err.primary_inputs_allocated = emitter_err.primary_inputs;
        let _ = emitter_err.allocate_wire(1);
        let err = emitter_err
            .finalize(&[WireId(2)])
            .expect_err("1 live dynamic wire at dynamic_base == u32::MAX must overflow");
        assert!(matches!(err, DirectV6Error::AddressSpaceOverflow));
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn gadget_call_error_in_non_final_child_returns_typed_error_without_panicking() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("gadget_call_overflow_non_final.v6");

        let child_key = g16ckt::component_key!("test::gadget_overflow_child", 1, 2);
        let opts = DirectV6Options {
            enable_gadgets: true,
            min_gadget_gates: 1,
            min_reuse_small: 1,
            min_reuse_large: 1,
            ..DirectV6Options::default()
        };

        // Call #1 succeeds and caches a gadget with internal scratch slots.
        // Before call #2 (non-final!), advance `slab` to `u32::MAX` so call #2 fails inside
        // `emit_cached_gadget_call` with `AddressSpaceOverflow`. Its returned wire feeds a
        // subsequent parent gate AND a subsequent sibling child call; `emit_v6_with_options` must
        // unwind cleanly without panicking in `StreamingMode::add_gate` or `with_named_child`.
        let err = emit_v6_with_options(&[false, false], &path, [0x99; 32], opts, |ctx, wires| {
            let [a, b] = *wires;

            let run_child = |c: &mut StreamingMode<DirectV6Emitter>, inp: &Vec<WireId>| {
                let t1 = c.issue_wire();
                c.add_gate(Gate::xor(inp[0], inp[1], t1));
                let t2 = c.issue_wire();
                c.add_gate(Gate::and(t1, inp[0], t2));
                let out = c.issue_wire();
                c.add_gate(Gate::xor(t2, inp[1], out));
                vec![out]
            };

            let r1 = ctx.with_named_child(child_key, vec![a, b], run_child, 1);

            // Simulate slab hitting `NO_SINK_SLOT` (`u32::MAX`) right before call #2 so
            // `emit_cached_gadget_call` immediately fails with `AddressSpaceOverflow`.
            if let Some(mode) = ctx.get_mut_mode() {
                mode.slab = FakeSlabAllocator::with_starting_index(u32::MAX as usize);
            }

            // Non-final intercepted child call: fails inside `emit_cached_gadget_call`.
            let r2 = ctx.with_named_child(child_key, vec![r1[0], b], run_child, 1);

            // Subsequent parent gate consuming `r2[0]` (must NOT panic on `WireId::UNREACHABLE`).
            let combined = ctx.issue_wire();
            ctx.add_gate(Gate::and(r2[0], a, combined));

            // Subsequent sibling child call (must short-circuit cleanly).
            ctx.with_named_child(child_key, vec![combined, b], run_child, 1)
        })
        .expect_err("overflow in non-final GadgetCall must surface as DirectV6Error");

        assert!(matches!(err, DirectV6Error::AddressSpaceOverflow));

        // Also test Step 5 (`local_scratch_base + local_internal_slots > NO_SINK_SLOT`) when the
        // intercepted child's output is dead (`sink_slot`, zero output slab allocation).
        let path2 = dir.path().join("gadget_call_scratch_overflow.v6");
        let err2 = emit_v6_with_options(&[false, false], &path2, [0x9A; 32], opts, |ctx, wires| {
            let [a, b] = *wires;
            let run_child = |c: &mut StreamingMode<DirectV6Emitter>, inp: &Vec<WireId>| {
                let t1 = c.issue_wire();
                c.add_gate(Gate::xor(inp[0], inp[1], t1));
                let t2 = c.issue_wire();
                c.add_gate(Gate::and(t1, inp[0], t2));
                let out = c.issue_wire();
                c.add_gate(Gate::xor(t2, inp[1], out));
                vec![out]
            };

            let r1 = ctx.with_named_child(child_key, vec![a, b], run_child, 1);
            if let Some(mode) = ctx.get_mut_mode() {
                mode.slab = FakeSlabAllocator::with_starting_index(u32::MAX as usize);
            }
            // Output is unused -> bound to `sink_slot`, so failure occurs specifically at
            // `local_scratch_base + local_internal_slots > NO_SINK_SLOT`.
            let _unused = ctx.with_named_child(child_key, vec![a, b], run_child, 1);
            let out = ctx.issue_wire();
            ctx.add_gate(Gate::xor(r1[0], a, out));
            vec![out]
        })
        .expect_err(
            "local_scratch_base + internal_slots overflow must return AddressSpaceOverflow",
        );

        assert!(matches!(err2, DirectV6Error::AddressSpaceOverflow));
    }
}
