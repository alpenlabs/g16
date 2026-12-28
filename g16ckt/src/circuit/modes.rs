use std::{fmt, num::NonZero};

use crate::{
    Gate, GateCount, WireId,
    circuit::{ComponentKey, StreamingMode, WiresObject},
    storage::Credits,
};

mod execute_mode;
pub use execute_mode::{ExecuteMode, OptionalBoolean};
// Back-compat alias used widely in tests/gadgets
pub type Execute = crate::circuit::StreamingMode<ExecuteMode>;

/// Execution backends for the streaming circuit.
///
/// Credits vs fanout
/// - Fanout is computed during the metadata pass as the total number of downstream reads of a wire.
/// - At runtime, backends receive and manage "credits" — the remaining read budget — to allocate
///   storage and reclaim it precisely when the final read occurs.
pub trait CircuitMode: Sized + fmt::Debug {
    type WireValue: Clone;
    type CiphertextAcc: Default;

    fn false_value(&self) -> Self::WireValue;

    fn true_value(&self) -> Self::WireValue;

    // Evaluate a single gate by performing: lookup A, lookup B, optional evaluate, and feed C.
    // Implementations must mirror existing behavior:
    // - Always consume input credits via lookups of A and B.
    // - If C is UNREACHABLE, skip evaluation/feeding and do not advance gate-index/progress.
    fn evaluate_gate(&mut self, gate: &Gate);

    fn allocate_wire(&mut self, credits: Credits) -> WireId;

    fn lookup_wire(&mut self, _wire: WireId) -> Option<Self::WireValue>;

    fn feed_wire(&mut self, _wire: WireId, _value: Self::WireValue);

    fn add_credits(&mut self, wires: &[WireId], credits: NonZero<Credits>);

    fn finalize_ciphertext_accumulator(self) -> Self::CiphertextAcc {
        Self::CiphertextAcc::default()
    }

    /// Returns `true` if an isolated gadget-capture pass hit a configured bound and
    /// wants `StreamingMode` to unwind child traversals immediately without executing gates.
    #[inline]
    fn is_capture_aborted(&self) -> bool {
        false
    }

    /// Optional hook allowing a streaming mode to intercept a named child component
    /// (for example, to emit a `GDGT` gadget call instead of re-executing `build`).
    ///
    /// Returns `Some((output_wires, gate_count_delta))` when handled directly, or `None` to
    /// execute the component inline as usual.
    #[inline]
    fn try_intercept_child<I, O, F>(
        &mut self,
        _key: ComponentKey,
        _inputs: &I,
        _input_wires: &[WireId],
        _pre_alloc_output_credits: &[Credits],
        _arity: usize,
        _build: &F,
    ) -> Option<(Vec<WireId>, GateCount)>
    where
        I: WiresObject,
        O: WiresObject,
        F: Fn(&mut StreamingMode<Self>, &I) -> O,
    {
        None
    }
}

// Old Garble struct replaced by new streaming implementation in garble.rs and garble_mode.rs
// Old Evaluate struct replaced by new streaming implementation in evaluate.rs and evaluate_mode.rs
