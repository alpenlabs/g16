//! Bounded exact replay of the raw SP1 circuit. Each invocation checks fresh
//! passes. A counts-only report supplies sizing and expected totals, never credits.

use std::{error::Error, fs::File, io::Read, num::NonZero, path::Path};

use ahash::AHashMap;
use ckt_fmtv5_types::v5::a::MAX_WIRE_ID;
use g16ckt::{
    WireId,
    circuit::{EncodeInput, StreamingMode},
    gadgets::groth16_bls12_381,
    storage::Credits,
};
use serde_json::{Value, json};

use super::{Counter, Exact, SP1, generator_hash, pass, sp1_fixture};
use crate::circuit_args::bls12_381::CompileTimeData;

mod writer;
pub(super) use writer::{Spool, Writer};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

// Count remaining uses in the source circuit independently of normalized
// fanout. Forwarded child inputs can add credits to an already live wire.
#[derive(Debug, Default)]
pub(super) struct Components {
    live: AHashMap<WireId, Credits>,
    peak: Credits,
}

impl Components {
    pub(super) fn allocate(&mut self, wire: WireId, credits: Credits) {
        if credits != 0 {
            assert!(self.live.insert(wire, credits).is_none());
            self.peak = self.peak.max(credits);
        }
    }

    pub(super) fn consume(&mut self, wire: WireId) {
        if wire >= WireId::MIN {
            let n = self
                .live
                .get_mut(&wire)
                .expect("unknown or exhausted component wire");
            *n -= 1;
            if *n == 0 {
                self.live.remove(&wire);
            }
        }
    }

    pub(super) fn add(&mut self, wire: WireId, credits: NonZero<Credits>) {
        let n = self.live.get_mut(&wire).expect("unknown component input");
        *n = n
            .checked_add(credits.get())
            .expect("component credit overflow");
        self.peak = self.peak.max(*n);
    }

    pub(super) fn is_empty(&self) -> bool {
        self.live.is_empty()
    }
}

const HIGH: u8 = 254;
const UNSEEN: u8 = 255;

#[derive(Debug)]
pub(super) struct Packed {
    counts: Vec<u8>,
    high: AHashMap<usize, u32>,
    limit: usize,
}

impl Packed {
    fn new(ids: u64, gates: u64) -> Result<Self> {
        let n = usize::try_from(ids)?;
        // Each large counter accounts for >= 254 of the 2G operands.
        // Reserve once to prevent a temporary memory spike from rehashing.
        let limit =
            usize::try_from(gates.checked_mul(2).ok_or("operand overflow")? / u64::from(HIGH))?;
        let mut counts = Vec::new();
        counts.try_reserve_exact(n)?;
        let mut high = AHashMap::new();
        high.try_reserve(limit)?;
        counts.resize(n, UNSEEN);
        Ok(Self {
            counts,
            high,
            limit,
        })
    }

    pub(super) fn get(&self, id: usize) -> u32 {
        match self.counts[id] {
            UNSEEN => u32::MAX,
            HIGH => self.high[&id],
            n => u32::from(n),
        }
    }

    pub(super) fn set(&mut self, id: usize, n: u32) {
        if n >= u32::from(HIGH) {
            assert!(
                self.counts[id] == HIGH || self.high.len() < self.limit,
                "spill bound exceeded"
            );
            self.high.insert(id, n);
            self.counts[id] = HIGH;
        } else {
            if self.counts[id] == HIGH {
                self.high.remove(&id).unwrap();
            }
            self.counts[id] = n as u8;
        }
    }
}

/// Recompute all counts with this binary and reject any disagreement.
/// A writer additionally requires a counts file from this same executable.
fn check_hint(hint: &Value, identity: &Value, generate: bool) -> Result<()> {
    for (field, expected) in identity.as_object().unwrap() {
        if (field != "generator_blake3" || generate) && hint.get(field) != Some(expected) {
            return Err(format!("missing or incompatible {field}").into());
        }
    }
    let get = |key: &str| hint[key].as_u64().ok_or_else(|| format!("missing {key}"));
    let ids = get("normalized_ids")?;
    let gates = get("emitted_gates")?;
    let pinned = get("primary_inputs")? + WireId::MIN.0 as u64;
    let outputs: Vec<u64> = serde_json::from_value(hint["output_ids"].clone())?;
    if !(gates.div_ceil(4)..=gates).contains(&get("source_gates")?)
        || get("and_gates")?.checked_add(get("xor_gates")?) != Some(gates)
        || gates
            .checked_add(pinned)
            .is_none_or(|allocated| allocated > ids)
        || ids > MAX_WIRE_ID + 1
        || get("max_normalized_id")? != ids - 1
        || !matches!(outputs.as_slice(),[out] if (pinned..ids).contains(out))
        || hint["wire_ids_fit_v5a"] != true
        || hint["generator_blake3"]
            .as_str()
            .and_then(|s| blake3::Hash::from_hex(s).ok())
            .is_none()
    {
        return Err("invalid SP1 counts or wire IDs".into());
    }
    Ok(())
}

pub(crate) async fn run(compile: Option<&Path>, counts: &Path) -> Result<Value> {
    let (fixture, input) = sp1_fixture(true)?;
    let params = match compile {
        Some(path) => CompileTimeData::from_json(File::open(path)?, true)?,
        None => fixture,
    };
    let bits = input.to_bits();
    let identity = json!({
        "target": SP1,
        "fixture": "odd-popcount/m",
        "primary_inputs": bits.len(),
        "program_vk_hash": params.memo(),
        "config_blake3": blake3::hash(&params.to_json()?).to_string(),
        "runtime_blake3": blake3::hash(&input.to_json()?).to_string(),
        "generator_blake3": generator_hash()?.to_string(),
    });
    let file = File::open(counts)?;
    if file.metadata()?.len() > 4096 {
        return Err("oversized SP1 counts".into());
    }
    let hint: Value = serde_json::from_reader(file.take(4097))?;
    check_hint(&hint, &identity, compile.is_some())?;
    let key = params.folded_key();
    let mut report = checked(
        &bits,
        |ctx, wires| {
            vec![
                groth16_bls12_381::groth16_verify_compressed_over_raw_public_input(
                    ctx, wires, &key,
                )
                .expect("validated folded key"),
            ]
        },
        &hint,
        params.memo(),
        Path::new("."),
        compile.is_some(),
    )
    .await?;
    report
        .as_object_mut()
        .unwrap()
        .extend(identity.as_object().unwrap().clone());
    report["lock_blake3"] = json!(blake3::hash(include_bytes!("../../../Cargo.lock")).to_string());
    report["input_layout"] = json!("36 raw bytes + 48/96/48 compressed A/B/C, LSB first");
    Ok(report)
}

async fn checked<I: EncodeInput<Counter>>(
    input: &I,
    circuit: impl Fn(&mut StreamingMode<Counter>, &I::WireRepr) -> Vec<WireId>,
    hint: &Value,
    memo: [u8; 32],
    dir: &Path,
    generate: bool,
) -> Result<Value> {
    let ids = hint["normalized_ids"].as_u64().unwrap();
    let gates = hint["emitted_gates"].as_u64().unwrap();
    let primary = hint["primary_inputs"].as_u64().unwrap() as usize;
    let output = [WireId(hint["output_ids"][0].as_u64().unwrap() as usize)];
    let spool_path = dir.join("credits.u24");
    let path = dir.join("g16.ckt");
    if spool_path.try_exists()?
        || path.try_exists()?
        || path.with_extension("ckt.partial").try_exists()?
    {
        return Err("use a fresh directory for SP1 preflight".into());
    }
    let checked_pass = |state, components| -> Result<Counter> {
        let mode = Counter {
            exact: Some(state),
            components,
            ..Counter::new()
        };
        let (mode, n, outputs) = pass(input, &circuit, mode);
        if n != primary
            || outputs != output
            || mode.ids != ids
            || hint["source_gates"] != mode.source
            || hint["and_gates"] != mode.and
            || hint["xor_gates"] != mode.xor
        {
            return Err("normalized counts or output IDs changed".into());
        }
        Ok(mode)
    };
    // Verify even a self-consistent hint against this build and key before
    // allocating anything proportional to the claimed circuit size.
    eprintln!("Counting normalized gates and IDs");
    let mut size = checked_pass(Box::default(), None)?;
    let mut report = size.report(primary, &output);
    let trace = size.exact.take().unwrap().trace();
    let recheck = |state, components| -> Result<Counter> {
        let mode = checked_pass(state, components)?;
        if mode.exact.as_ref().unwrap().trace() != trace {
            return Err("normalized trace changed".into());
        }
        Ok(mode)
    };
    eprintln!("Checking fanout and component credits");
    let state = Box::new(Exact::bounded(primary, Packed::new(size.ids, gates)?));
    let mut mode = recheck(state, Some(Box::default()))?;
    let mut state = mode.exact.take().unwrap();
    state.start_replay(&output);
    state.spool(Spool::new(&spool_path)?);
    eprintln!("Replaying {gates} gates, ordered BLAKE3 {trace}");
    state = recheck(state, None)?.exact.unwrap();
    state.finish(&mut report);
    report["max_component_credits"] = json!(mode.components.unwrap().peak);
    report["trace_blake3"] = json!(trace.to_string());
    let (credits, digest) = state.take_spool().finish(gates)?;
    report["credits_blake3"] = json!(digest.to_string());
    if report["scratch_fits_runner"] != true
        || report["fanout_fits_v5a"] != true
        || report["wire_ids_fit_v5a"] != true
    {
        return Err(format!("preflight failed {report}").into());
    }
    for (name, limit) in [
        ("normalized_ids", MAX_WIRE_ID + 1),
        ("max_fanout", u64::from(ckt_fmtv5_types::v5::a::MAX_CREDITS)),
        ("max_component_credits", u64::from(Credits::MAX)),
        ("peak_scratch_slots", u64::from(u32::MAX)),
    ] {
        if report[name].as_u64().unwrap() * 5 >= limit * 4 {
            eprintln!("Warning: {name} at or above 80% of {limit}");
        }
    }
    if generate {
        let writer = Writer::new(&path, credits, primary as u64, output[0], memo)?;
        state.emit(writer);
        let writer = recheck(state, None)?.exact.unwrap().into_writer();
        writer.finish(digest, &path, &report, memo).await?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests;
