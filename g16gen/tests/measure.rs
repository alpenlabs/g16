use std::{env, fs, process::Command};

use serde_json::{Value, json};

fn measure_without_writing_files(flag: &str, target: &str) -> Value {
    let dir = env::temp_dir().join(format!("g16gen-counts-{}", rand::random::<u64>()));
    fs::create_dir(&dir).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_g16gen"))
        .current_dir(&dir)
        .args(["measure", flag, target])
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
    let report = measure_without_writing_files("--counts-only", "bn254-fq-double");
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
    let report = measure_without_writing_files("--exact", "bn254-fq-double");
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
fn bls_doubling_keeps_input_and_output_widths() {
    let target = "bls12-381-fq-double";
    let counts = measure_without_writing_files("--counts-only", target);
    let exact = measure_without_writing_files("--exact", target);
    assert_eq!(exact["target"], target);
    assert_eq!(exact["primary_inputs"], 381);
    assert_eq!(exact["output_ids"].as_array().unwrap().len(), 381);
    assert_eq!(exact["zero_credit_outputs"], 382);
    assert_eq!(exact["peak_transient_slots"], 384);
    for (key, value) in counts.as_object().unwrap() {
        if !value.is_null() {
            assert_eq!(&exact[key], value, "{key}");
        }
    }
}

#[test]
fn line_products_use_the_recorded_fixture() {
    let key = include_bytes!("../../g16fixtures/fixtures/measurement.vk");
    let gamma = measure_without_writing_files("--counts-only", "bls12-381-fq-mul-gamma");
    let delta = measure_without_writing_files("--counts-only", "bls12-381-fq-mul-delta");
    assert_eq!(gamma["key_source_blake3"], blake3::hash(key).to_string());
    assert_eq!(gamma["key_source_blake3"], delta["key_source_blake3"]);
    assert_ne!(gamma["source_gates"], delta["source_gates"]);
}

#[test]
fn fq12_conjugate_passes_through_the_first_half() {
    let report = measure_without_writing_files("--exact", "bls12-381-fq12-conjugate");
    let outputs: Vec<u64> = serde_json::from_value(report["output_ids"].clone()).unwrap();
    assert_eq!(report["primary_inputs"], 4572);
    assert_eq!(outputs.len(), 4572);
    assert!(outputs[..2286].iter().copied().eq(2..2288));
    assert!(outputs[2286..].iter().all(|&id| id >= 4574));
    // Only the six negations produce gate outputs, each with one extra dead result.
    assert_eq!(report["zero_credit_outputs"], 6 * 382);
}

#[test]
#[cfg_attr(debug_assertions, ignore = "run sparse Fq12 products in release")]
fn fq12_lines_replace_only_c0_with_a_fixture_constant() {
    let key = include_bytes!("../../g16fixtures/fixtures/measurement.vk");
    let line = |suffix: &str, inputs: usize| {
        let target = format!("bls12-381-fq12-mul-by-014{suffix}");
        let report = measure_without_writing_files("--counts-only", &target);
        assert_eq!(report["primary_inputs"], inputs);
        assert_eq!(report["output_ids"].as_array().unwrap().len(), 4572);
        report
    };
    let variable = line("", 4572 + 3 * 762);
    let gamma = line("-gamma", 4572 + 2 * 762);
    let delta = line("-delta", 4572 + 2 * 762);
    assert!(variable.get("key_source_blake3").is_none());
    assert_eq!(gamma["key_source_blake3"], blake3::hash(key).to_string());
    assert_eq!(gamma["key_source_blake3"], delta["key_source_blake3"]);
    assert_ne!(gamma["source_gates"], delta["source_gates"]);
}

#[test]
#[cfg_attr(debug_assertions, ignore = "run full streaming inversions in release")]
fn inverse_counts_match_streaming_execution() {
    use g16ckt::{
        FqWire as Bn,
        ark::{self, Field},
        circuit::{CircuitBuilder, FromWires, WiresObject},
        gadgets::bls12_381::Fq as Bls,
    };

    let x = ark::Fq::from(7u8);
    let input: [bool; 254] = Bn::to_bits(Bn::as_montgomery(x)).try_into().unwrap();
    let out = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 65_536, |ctx, bits| {
        Bn::inverse_montgomery(ctx, &Bn::from_wires(bits).unwrap()).to_wires_vec()
    });
    let report = measure_without_writing_files("--counts-only", "bn254-fq-inverse");
    assert_eq!(report["source_gates"], out.gate_count.total_gate_count());
    assert_eq!(
        out.output_value,
        Bn::to_bits(Bn::as_montgomery(x.inverse().unwrap()))
    );

    let x = ark::bls12_381::Fq::from(7u8);
    let input = Bls::to_bits(Bls::as_montgomery(x));
    let out = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 65_536, |ctx, bits| {
        Bls::inverse_montgomery(ctx, &Bls::from_wires(bits).unwrap()).to_wires_vec()
    });
    let report = measure_without_writing_files("--counts-only", "bls12-381-fq-inverse");
    assert_eq!(report["source_gates"], out.gate_count.total_gate_count());
    assert_eq!(
        out.output_value,
        Bls::to_bits(Bls::as_montgomery(x.inverse().unwrap()))
    );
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
        "measure --counts-only bn254-fq-double --allow-fixtures",
        "measure --counts-only bls12-381-sp1",
        "measure --exact bls12-381-sp1 --allow-fixtures",
        "measure --counts-only bls12-381-sp1 --allow-fixtures extra",
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_g16gen"))
            .args(args.split_whitespace())
            .output()
            .unwrap();
        assert!(!output.status.success(), "{args}");
        assert!(output.stdout.is_empty());
    }
}
