use std::error::Error;

use super::preflight::{Packed, Spool, Writer};

use ckt_fmtv5_types::{
    GateType,
    v5::a::{MAX_CREDITS, MAX_WIRE_ID},
};
use g16ckt::{WireId, storage::Credits};
use serde_json::{Value, json};

#[derive(Debug, Default)]
enum Pass {
    #[default]
    Size,
    Fanout,
    Replay,
    Emit(Box<Writer>),
}

#[derive(Debug, Default)]
pub(super) struct Exact {
    pass: Pass,
    trace: blake3::Hasher,
    trace_buffer: Vec<u8>,
    fanout: Vec<u32>,
    packed: Option<Packed>,
    spool: Option<Spool>,
    pinned: usize,
    remaining_reads: u64,
    max_fanout: u32,
    live: u64,
    peak: u64,
    zero_credit_outputs: u64,
    peak_transient: u64,
}

impl Exact {
    pub fn trace(&self) -> blake3::Hash {
        self.trace.clone().update(&self.trace_buffer).finalize()
    }

    fn reset_trace(&mut self) {
        self.trace.reset();
        self.trace_buffer.clear();
    }

    pub(super) fn bounded(primary: usize, packed: Packed) -> Self {
        Self {
            pass: Pass::Fanout,
            pinned: primary + WireId::MIN.0,
            packed: Some(packed),
            ..Self::default()
        }
    }

    fn get(&self, id: usize) -> u32 {
        match &self.packed {
            Some(table) => table.get(id),
            None => self.fanout[id],
        }
    }

    fn set(&mut self, id: usize, n: u32) {
        match &mut self.packed {
            Some(table) => table.set(id, n),
            None => self.fanout[id] = n,
        }
    }

    pub(super) fn spool(&mut self, spool: Spool) {
        assert!(self.max_fanout <= MAX_CREDITS, "24-bit gate credit limit");
        self.spool = Some(spool);
    }

    pub(super) fn take_spool(&mut self) -> Spool {
        self.packed = None;
        self.spool.take().unwrap()
    }

    pub(super) fn emit(&mut self, writer: Writer) {
        self.reset_trace();
        self.pass = Pass::Emit(Box::new(writer));
    }

    pub(super) fn into_writer(self) -> Writer {
        let Pass::Emit(writer) = self.pass else {
            unreachable!()
        };
        *writer
    }

    pub fn start_fanout(&mut self, primary: usize, ids: u64) -> Result<(), Box<dyn Error>> {
        self.pass = Pass::Fanout;
        self.reset_trace();
        self.pinned = primary
            .checked_add(WireId::MIN.0)
            .expect("input count overflow");
        let len = usize::try_from(ids)?;
        self.fanout.try_reserve_exact(len)?;
        // Unproduced wires fail on first read. Only an emitted gate starts at zero.
        self.fanout.resize(len, u32::MAX);
        Ok(())
    }

    pub fn start_replay(&mut self, outputs: &[WireId]) {
        for &WireId(id) in outputs {
            if id >= self.pinned {
                assert_eq!(self.get(id), 0, "output {id} must be produced and terminal");
            }
        }
        self.pass = Pass::Replay;
        self.reset_trace();
        self.live = self.pinned as u64;
        self.peak = self.live;
    }

    pub fn gate(&mut self, op: GateType, a: WireId, b: WireId, out: WireId) {
        // Include the operation and all ordered IDs, even when counts are unchanged.
        self.trace_buffer.push(op as u8);
        for id in [a, b, out] {
            self.trace_buffer
                .extend_from_slice(&(id.0 as u64).to_le_bytes());
        }
        if self.trace_buffer.len() >= 25 * 16384 {
            self.trace.update(&self.trace_buffer);
            self.trace_buffer.clear();
        }
        let pinned = self.pinned;
        let operands = [a.0, b.0].into_iter().filter(|&id| id >= pinned);
        match self.pass {
            Pass::Size => {}
            Pass::Fanout => {
                for id in operands {
                    let reads = self
                        .get(id)
                        .checked_add(1)
                        .expect("missing producer or fanout overflow");
                    self.set(id, reads);
                    self.max_fanout = self.max_fanout.max(reads);
                    self.remaining_reads =
                        self.remaining_reads.checked_add(1).expect("read overflow");
                }
                assert!(
                    out.0 >= self.pinned && self.get(out.0) == u32::MAX,
                    "duplicate producer"
                );
                self.set(out.0, 0);
            }
            Pass::Replay => {
                // prealloc recycles each operand's slot at last use, before allocating out.
                for id in operands {
                    let reads = self.get(id).checked_sub(1).expect("fanout underflow");
                    self.set(id, reads);
                    self.remaining_reads =
                        self.remaining_reads.checked_sub(1).expect("read underflow");
                    if reads == 0 {
                        self.live = self.live.checked_sub(1).expect("scratch slot underflow");
                    }
                }
                // Even a dead result takes a slot. No later read will release it.
                self.live = self.live.checked_add(1).expect("scratch slot overflow");
                self.peak = self.peak.max(self.live);
                // At production a zero credit means this slot will never be released.
                let credits = self.get(out.0);
                if let Some(spool) = &mut self.spool {
                    spool.push(credits);
                }
                if credits == 0 {
                    self.zero_credit_outputs += 1;
                }
                let transient = self.live - self.pinned as u64 - self.zero_credit_outputs;
                self.peak_transient = self.peak_transient.max(transient);
            }
            Pass::Emit(ref mut writer) => writer.push(op, a, b, out),
        }
    }

    pub fn finish(&self, report: &mut Value) {
        assert_eq!(self.remaining_reads, 0, "unmatched fanout reads");
        if self.packed.is_some() {
            assert_eq!(
                self.live,
                self.pinned as u64 + self.zero_credit_outputs,
                "live transient slots remain"
            );
        }
        report["max_fanout"] = json!(self.max_fanout);
        report["peak_scratch_slots"] = json!(self.peak);
        report["zero_credit_outputs"] = json!(self.zero_credit_outputs);
        report["peak_transient_slots"] = json!(self.peak_transient);
        report["fanout_fits_v5a"] = json!(self.max_fanout <= MAX_CREDITS);
        report["scratch_fits_runner"] = json!(self.peak <= u64::from(u32::MAX));
        report["limits"] = json!({
            "v5a_wire_id": MAX_WIRE_ID,
            "v5a_credits": MAX_CREDITS,
            "runner_scratch_slots": u32::MAX,
            "component_credits": Credits::MAX,
        });
        report["max_component_credits"] = Value::Null;
    }
}

#[cfg(test)]
mod tests {
    use g16ckt::circuit::{FALSE_WIRE, TRUE_WIRE};

    use super::*;

    fn one_read() -> Exact {
        let mut exact = Exact::default();
        exact.start_fanout(0, 5).unwrap();
        exact.gate(GateType::XOR, FALSE_WIRE, TRUE_WIRE, WireId(2));
        exact.gate(GateType::AND, WireId(2), TRUE_WIRE, WireId(3));
        exact
    }

    #[test]
    #[should_panic(expected = "must be produced and terminal")]
    fn rejects_output_with_a_consumer() {
        one_read().start_replay(&[WireId(2)]);
    }

    #[test]
    #[should_panic(expected = "unmatched fanout reads")]
    fn rejects_missing_read() {
        let mut exact = one_read();
        exact.start_replay(&[WireId(3)]);
        exact.finish(&mut json!({}));
    }

    #[test]
    #[should_panic(expected = "fanout underflow")]
    fn rejects_extra_read() {
        let mut exact = one_read();
        exact.start_replay(&[WireId(3)]);
        exact.gate(GateType::XOR, FALSE_WIRE, TRUE_WIRE, WireId(2));
        exact.gate(GateType::AND, WireId(2), WireId(2), WireId(3));
    }

    #[test]
    fn handles_last_valid_fanout() {
        let mut exact = one_read();
        exact.fanout[2] = u32::MAX - 1;
        exact.gate(GateType::AND, WireId(2), TRUE_WIRE, WireId(4));
        assert_eq!(exact.max_fanout, u32::MAX);
    }

    #[test]
    #[should_panic(expected = "fanout overflow")]
    fn rejects_fanout_overflow() {
        let mut exact = one_read();
        exact.fanout[2] = u32::MAX;
        exact.gate(GateType::AND, WireId(2), TRUE_WIRE, WireId(4));
    }

    #[test]
    fn checks_inclusive_fanout_and_scratch_limits() {
        let mut exact = Exact {
            max_fanout: MAX_CREDITS,
            peak: u64::from(u32::MAX),
            ..Exact::default()
        };
        let mut report = json!({});
        exact.finish(&mut report);
        assert_eq!(report["fanout_fits_v5a"], true);
        assert_eq!(report["scratch_fits_runner"], true);
        exact.max_fanout += 1;
        exact.peak += 1;
        exact.finish(&mut report);
        assert_eq!(report["fanout_fits_v5a"], false);
        assert_eq!(report["scratch_fits_runner"], false);
    }
}
