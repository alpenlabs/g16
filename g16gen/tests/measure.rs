use std::{env, fs, process::Command};

use serde_json::{Value, json};

fn measure_without_writing_files(flag: &str) -> Value {
    let dir = env::temp_dir().join(format!("g16gen-counts-{}", rand::random::<u64>()));
    fs::create_dir(&dir).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_g16gen"))
        .current_dir(&dir)
        .args(["measure", flag, "bn254-fq-double"])
        .env("RUST_LOG", "info")
        .output()
        .unwrap();
    let files = fs::read_dir(&dir).unwrap().count();
    fs::remove_dir_all(dir).unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(files, 0);
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn counts_bn254_doubling_without_writing_files() {
    let report = measure_without_writing_files("--counts-only");
    assert_eq!(
        report,
        json!({
            "primary_inputs": 254,
            "output_ids": (2287..=4311).step_by(8).collect::<Vec<_>>(),
            "source_gates": 2031,
            "and_gates": 1269,
            "xor_gates": 2792,
            "emitted_gates": 4061,
            "normalized_ids": 4317,
            "max_normalized_id": 4316,
            "wire_ids_fit_v5a": true,
            "estimated_fanout_bytes": 17_268,
            "max_fanout": null,
            "peak_scratch_slots": null,
        })
    );
}

#[test]
fn exact_bn254_doubling_identifies_config_and_build() {
    let report = measure_without_writing_files("--exact");
    let mut hash = blake3::Hasher::new();
    hash.update_reader(fs::File::open(env!("CARGO_BIN_EXE_g16gen")).unwrap())
        .unwrap();
    assert_eq!(report["generator_blake3"], hash.finalize().to_string());
    assert_eq!(
        report["config_blake3"],
        blake3::hash(b"bn254-fq-double").to_string()
    );
    assert_eq!(report["target"], "bn254-fq-double");
    assert_eq!(report["max_fanout"], 762);
    assert_eq!(report["peak_scratch_slots"], 768);
    assert_eq!(report["fanout_fits_v5a"], true);
    assert_eq!(report["scratch_fits_runner"], true);
    assert_eq!(report.get("max_component_credits"), Some(&Value::Null));
}

#[test]
fn invalid_measure_syntax_fails() {
    for args in [
        "measure",
        "measure --counts-only",
        "measure --exact",
        "measure --counts-only --exact bn254-fq-double",
        "measure --unknown bn254-fq-double",
        "measure --counts-only bn254-fq-double extra",
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_g16gen"))
            .args(args.split_whitespace())
            .output()
            .unwrap();
        assert!(!output.status.success(), "{args}");
        assert!(output.stdout.is_empty());
    }
}
