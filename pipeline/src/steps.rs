use std::{
    fs::File,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use anyhow::{Context, Result, ensure};
use ckt_fmtv5_types::v5::a::{self, reader::CircuitReaderV5a};
use serde_json::{Value, json};

use crate::manifest;

// Resolve the locked binary once in the workspace. Only the executable
// runs from the external output directory, independent of its Cargo config.
pub fn build_g16gen() -> Result<PathBuf> {
    let build = Command::new("cargo")
        .args([
            "build",
            "--locked",
            "--release",
            "-p",
            "g16gen",
            "--message-format=json-render-diagnostics",
        ])
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap())
        .stderr(Stdio::inherit())
        .output()
        .context("failed to build g16gen")?;
    ensure!(
        build.status.success(),
        "cargo build exited with {}",
        build.status
    );
    for line in std::str::from_utf8(&build.stdout)?.lines() {
        let msg: Value = serde_json::from_str(line)?;
        if msg["reason"] == "compiler-artifact"
            && msg["target"]["name"] == "g16gen"
            && let Some(path) = msg["executable"].as_str()
        {
            return Ok(PathBuf::from(path));
        }
    }
    anyhow::bail!("cargo did not report the g16gen executable")
}

pub fn run_g16gen(bin: &Path, cwd: &Path, args: &[&str], report: Option<&str>) -> Result<()> {
    let stdout = match report {
        Some(name) => Stdio::from(File::create_new(cwd.join(name))?),
        None => Stdio::inherit(),
    };
    let status = Command::new(bin)
        .args(args)
        .current_dir(cwd)
        .stdout(stdout)
        .status()
        .context("failed to spawn g16gen")?;
    ensure!(status.success(), "g16gen {} exited with {status}", args[0]);
    Ok(())
}

pub async fn prealloc_v5c(v5a: &Path, v5c: &Path) -> Result<()> {
    let v5a_s = v5a.to_str().context("v5a path is not valid UTF-8")?;
    let v5c_s = v5c.to_str().context("v5c path is not valid UTF-8")?;
    ckt_lvl::prealloc::prealloc(v5a_s, v5c_s).await;
    Ok(())
}

pub async fn verify(v5a: &Path) -> Result<()> {
    ensure!(
        a::reader::verify_v5a_checksum(v5a).await?,
        "v5a checksum mismatch"
    );
    Ok(())
}

// Only the fresh generate child may supply credits and a preflight report.
// Recheck its counts, identity and all limits against this run before prealloc.
pub fn check_preflight(v5a: &Path, counts: &Value, report: &Value, program: &[u8]) -> Result<()> {
    let number = |key: &str| {
        report[key]
            .as_u64()
            .with_context(|| format!("missing {key}"))
    };
    let ids = number("normalized_ids")?;
    let gates = number("emitted_gates")?;
    let measured = [
        "target",
        "fixture",
        "primary_inputs",
        "program_vk_hash",
        "generator_blake3",
        "config_blake3",
        "runtime_blake3",
        "source_gates",
        "emitted_gates",
        "and_gates",
        "xor_gates",
        "normalized_ids",
        "max_normalized_id",
        "output_ids",
        "wire_ids_fit_v5a",
    ];
    ensure!(
        measured
            .iter()
            .all(|&k| !counts[k].is_null() && counts[k] == report[k])
            && report["target"] == "bls12-381-sp1"
            && report["fixture"] == "odd-popcount/m"
            && report["config_blake3"] == manifest::CONFIG
            && report["input_layout"] == manifest::LAYOUT
            && report["program_vk_hash"] == json!(program)
            && report["lock_blake3"]
                == blake3::hash(include_bytes!("../../Cargo.lock")).to_string()
            && report["primary_inputs"] == manifest::INPUTS,
        "stale counts or incompatible build, config or program"
    );
    for key in [
        "generator_blake3",
        "runtime_blake3",
        "trace_blake3",
        "credits_blake3",
    ] {
        blake3::Hash::from_hex(report[key].as_str().context("missing digest")?)?;
    }
    let outputs: Vec<u64> = serde_json::from_value(report["output_ids"].clone())?;
    ensure!(
        (1..=a::MAX_WIRE_ID + 1).contains(&ids)
            && gates > 0
            && (gates.div_ceil(4)..=gates).contains(&number("source_gates")?)
            && number("max_normalized_id")? == ids - 1
            && matches!(outputs.as_slice(), [id] if (manifest::INPUTS + 2..ids).contains(id))
            && number("and_gates")?.checked_add(number("xor_gates")?) == Some(gates)
            && gates
                .checked_add(manifest::INPUTS + 2)
                .is_some_and(|n| n <= ids)
            && number("max_fanout")? <= u64::from(a::MAX_CREDITS)
            && number("max_component_credits")? <= u64::from(u16::MAX)
            && (manifest::INPUTS + 3..=u64::from(u32::MAX))
                .contains(&number("peak_scratch_slots")?)
            && ["wire_ids_fit_v5a", "fanout_fits_v5a", "scratch_fits_runner"]
                .iter()
                .all(|k| report[*k] == true),
        "invalid circuit counts or capacity"
    );
    let reader = CircuitReaderV5a::open(v5a)?;
    let header = reader.header();
    ensure!(
        header.memo == program
            && header.primary_inputs == manifest::INPUTS
            && header.and_gates == number("and_gates")?
            && header.xor_gates == number("xor_gates")?
            && reader.outputs() == outputs,
        "v5a differs from the measured circuit"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ckt_fmtv5_types::{
        GateType,
        v5::a::{GateV5a, writer::CircuitWriterV5a},
    };
    use std::fs;

    #[monoio::test]
    async fn check_conversion_against_preflight() {
        let dir = std::env::temp_dir().join(format!("g16-prealloc-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let v5a = dir.join("g16.ckt");
        let v5c = dir.join("v5c.ckt");
        let fixture: Value = serde_json::from_slice(include_bytes!(
            "../../g16fixtures/fixtures/odd-popcount/vectors.json"
        ))
        .unwrap();
        let memo: [u8; 32] = serde_json::from_value(fixture["program_vk_hash"].clone()).unwrap();
        let mut writer = CircuitWriterV5a::new(&v5a, manifest::INPUTS, vec![1826], memo)
            .await
            .unwrap();
        writer
            .write_gate(GateV5a {
                gate_type: GateType::AND,
                in1: 2,
                in2: 3,
                out: 1826,
                credits: 0,
            })
            .await
            .unwrap();
        writer.finalize().await.unwrap();
        let digest = blake3::hash(b"test").to_string();
        let counts = json!({
            "target": "bls12-381-sp1", "fixture": "odd-popcount/m", "primary_inputs": 1824,
            "source_gates": 1, "and_gates": 1, "xor_gates": 0, "emitted_gates": 1,
            "normalized_ids": 1827, "max_normalized_id": 1826, "output_ids": [1826],
            "wire_ids_fit_v5a": true, "generator_blake3": digest, "program_vk_hash": memo,
            "config_blake3": manifest::CONFIG, "runtime_blake3": digest,
        });
        let mut report = counts.clone();
        report.as_object_mut().unwrap().extend(
            json!({
                "trace_blake3": digest, "credits_blake3": digest, "max_component_credits": 1,
                "input_layout": manifest::LAYOUT, "max_fanout": 0, "peak_scratch_slots": 1827,
                "fanout_fits_v5a": true, "scratch_fits_runner": true,
                "lock_blake3": blake3::hash(include_bytes!("../../Cargo.lock")).to_string()
            })
            .as_object()
            .unwrap()
            .clone(),
        );
        check_preflight(&v5a, &counts, &report, &memo).unwrap();
        assert!(check_preflight(&v5a, &json!({}), &report, &memo).is_err());
        for (key, bad) in [
            ("input_layout", json!("different")),
            ("generator_blake3", json!("changed")),
            ("max_component_credits", json!(1 << 16)),
            ("max_fanout", json!(1 << 24)),
            ("peak_scratch_slots", json!(1u64 << 32)),
            ("output_ids", json!([1825])),
        ] {
            let mut other = report.clone();
            other[key] = bad;
            assert!(
                check_preflight(&v5a, &counts, &other, &memo).is_err(),
                "{key}"
            );
        }
        verify(&v5a).await.unwrap();
        prealloc_v5c(&v5a, &v5c).await.unwrap();
        let bytes = manifest::checked(&v5c, &memo, Some(&report)).await.unwrap();
        assert_eq!(bytes, manifest::checked(&v5c, &memo, None).await.unwrap());
        let manifest: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(manifest["output_slot"], 1826);
        report["peak_scratch_slots"] = json!(1828);
        assert!(manifest::checked(&v5c, &memo, Some(&report)).await.is_err());
        let original = fs::read(&v5c).unwrap();
        for index in [120, original.len() - 1] {
            let mut changed = original.clone();
            changed[index] ^= 1;
            fs::write(&v5c, changed).unwrap();
            assert!(manifest::checked(&v5c, &memo, None).await.is_err());
        }
        fs::write(&v5c, &original[..original.len() - 1]).unwrap();
        assert!(manifest::checked(&v5c, &memo, None).await.is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
