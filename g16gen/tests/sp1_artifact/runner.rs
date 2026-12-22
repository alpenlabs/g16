//! Feed each block to six independent stock cleartext tasks in input order.
use std::{io, path::Path};

use anyhow::{Result, ensure};
use bitvec::vec::BitVec;
use ckt_fmtv5_types::v5::c::{HeaderV5c, ReaderV5c};
use ckt_gobble::traits::ExecutionInstanceConfig;
use ckt_runner_exec::{ExecState, ExecTask, ReaderV5cWrapper, process_task};
use ckt_runner_types::{CircuitTask, GateBlock};
use rayon::prelude::*;

struct Cases<'a>([ExecTask<'a>; 6]);

impl CircuitTask for Cases<'_> {
    type InitInput = ();
    type State = (Vec<ExecState>, u64);
    type Error = io::Error;
    type Output = Vec<bool>;

    fn initialize(&self, header: &HeaderV5c, _: ()) -> io::Result<Self::State> {
        let states = self
            .0
            .iter()
            .map(|task| task.initialize(header, ()))
            .collect::<io::Result<_>>()?;
        Ok((states, header.total_gates()))
    }

    fn on_block(&self, (states, left): &mut Self::State, block: &GateBlock<'_>) -> io::Result<()> {
        *left = left
            .checked_sub(block.num_gates() as u64)
            .ok_or_else(|| io::Error::other("extra gates"))?;
        self.0
            .par_iter()
            .zip_eq(states.par_iter_mut())
            .try_for_each(|(task, state)| task.on_block(state, block))
    }

    fn on_after_chunk(&self, (states, _): &mut Self::State) -> io::Result<()> {
        for (task, state) in self.0.iter().zip(states) {
            task.on_after_chunk(state)?;
        }
        Ok(())
    }

    fn finish(&self, (states, left): Self::State, outputs: &[u64]) -> io::Result<Vec<bool>> {
        if left != 0 || outputs.len() != 1 {
            return Err(io::Error::other("incomplete circuit or missing verdict"));
        }
        self.0
            .iter()
            .zip(states)
            .map(
                |(task, state)| match task.finish(state, outputs)?.output_values.as_slice() {
                    [value] => Ok(*value),
                    _ => Err(io::Error::other("expected one verdict")),
                },
            )
            .collect()
    }

    fn on_abort(&self, (states, _): Self::State) {
        for (task, state) in self.0.iter().zip(states) {
            task.on_abort(state);
        }
    }
}

pub(super) async fn run(path: &Path, inputs: &[BitVec; 6]) -> Result<Vec<bool>> {
    let reader = ReaderV5c::open(path)?;
    let h = reader.header();
    ensure!(h.primary_inputs == 1824 && h.num_outputs == 1 && h.scratch_space >= 1827);
    let scratch_space = u32::try_from(h.scratch_space)?;
    let cases = Cases(inputs.each_ref().map(|input_values| {
        ExecTask::new(ExecutionInstanceConfig {
            scratch_space,
            input_values,
        })
    }));
    process_task(&cases, (), &mut ReaderV5cWrapper::new(reader)).await
}

#[monoio::test]
async fn matches_six_independent_runs_and_propagates_errors() {
    use ckt_fmtv5_types::{
        GateType,
        v5::c::{GateV5c, WriterV5c, verify_v5c_checksum},
    };
    let dir = super::scratch();
    let path = dir.join("tiny.ckt");
    let mut writer = WriterV5c::new(&path, 1824, 1, [0; 32]).await.unwrap();
    writer
        .write_gate(GateV5c::new(2, 1825, 1826), GateType::XOR)
        .await
        .unwrap();
    writer.finalize(1827, vec![1826]).await.unwrap();
    assert!(verify_v5c_checksum(&path).await.unwrap());

    let mut inputs = std::array::from_fn(|i| {
        let mut bits = BitVec::repeat(false, 1824);
        bits.set(0, i & 1 != 0);
        bits.set(1823, i & 2 != 0);
        bits
    });
    let results = run(&path, &inputs).await.unwrap();
    assert_eq!(results, [false, true, true, false, false, true]);
    for (i, input_values) in inputs.iter().enumerate() {
        let mut reader = ReaderV5cWrapper::new(ReaderV5c::open(&path).unwrap());
        let task = ExecTask::new(ExecutionInstanceConfig {
            scratch_space: 1827,
            input_values,
        });
        let stock = process_task(&task, (), &mut reader).await.unwrap();
        assert_eq!(stock.output_values, [results[i]]);
    }
    // Case four normally returns false. A real ExecTask input error must still fail.
    inputs[3].pop();
    let error = run(&path, &inputs).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("expected 1824 primary input bits")
    );
    std::fs::remove_dir_all(dir).unwrap();
}
