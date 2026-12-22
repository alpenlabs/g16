use std::{env, fs, path::Path, process::Command};

#[test]
fn writes_bn254_message_then_proof_lsb_first() {
    #[derive(serde::Deserialize)]
    struct Runtime {
        raw_public_input: Vec<u8>,
        groth16_proof: Vec<u8>,
    }

    // At 8d19ca2, inputs.txt differs from the runtime JSON in 555 of 1,312 bits.
    // Derive the expected order from the message and proof bytes directly.
    let config = Path::new(env!("CARGO_MANIFEST_DIR")).join("example_config/run_time.json");
    let data: Runtime = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    assert_eq!(data.raw_public_input.len(), 36);
    assert_eq!(data.groth16_proof.len(), 128);

    let dir = env::temp_dir().join(format!("g16gen-inputs-{}", rand::random::<u64>()));
    fs::create_dir(&dir).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_g16gen"))
        .current_dir(&dir)
        .args(["write-input-bits", "--bn254"])
        .arg(config)
        .output()
        .unwrap();
    let bits = fs::read_to_string(dir.join("inputs.txt"));
    fs::remove_dir_all(dir).unwrap();
    assert!(output.status.success(), "{output:?}");

    let bits = bits.unwrap();
    assert_eq!(bits.len(), 1_312);
    let bytes = data.raw_public_input.iter().chain(&data.groth16_proof);
    for (i, byte) in bytes.enumerate() {
        let expected = format!("{:08b}", byte.reverse_bits());
        assert_eq!(&bits[8 * i..8 * (i + 1)], expected, "runtime byte {i}");
    }
}

#[test]
fn writes_all_sp1_message_and_compressed_proof_bits() {
    use ark_groth16::Proof;
    use g16ckt::ark::{
        ark_serialize::{CanonicalDeserialize, CanonicalSerialize},
        bls12_381::Bls12_381,
    };
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};

    let dir = env::temp_dir().join(format!("g16gen-bls-inputs-{}", rand::random::<u64>()));
    fs::create_dir(&dir).unwrap();
    let run = |args: &str| {
        Command::new(env!("CARGO_BIN_EXE_g16gen"))
            .args(args.split_whitespace())
            .current_dir(&dir)
            .output()
            .unwrap()
    };
    let public = Path::new(env!("CARGO_MANIFEST_DIR")).join("../g16fixtures/fixtures/odd-popcount");
    let vectors: Value =
        serde_json::from_slice(&fs::read(public.join("vectors.json")).unwrap()).unwrap();
    for name in ["m", "n"] {
        let envelope = fs::read(public.join(format!("{name}.proof"))).unwrap();
        let proof = Proof::<Bls12_381>::deserialize_uncompressed(&envelope[100..]).unwrap();
        let mut compressed = Vec::new();
        proof.serialize_compressed(&mut compressed).unwrap();
        let message: Vec<u8> = serde_json::from_value(vectors[name]["values"].clone()).unwrap();
        let runtime = json!({"raw_public_input":message,"groth16_proof":compressed});
        fs::write(dir.join("runtime.json"), runtime.to_string()).unwrap();

        assert!(
            !run("write-input-bits --bls12-381 runtime.json")
                .status
                .success()
        );
        let output = run("write-input-bits --bls12-381 --allow-fixtures runtime.json");
        assert!(output.status.success(), "{output:?}");
        let bits = fs::read_to_string(dir.join("inputs.txt")).unwrap();
        assert_eq!(bits.len(), 1824);
        for (i, byte) in message.iter().chain(&compressed).enumerate() {
            assert_eq!(
                &bits[8 * i..8 * i + 8],
                format!("{:08b}", byte.reverse_bits()),
                "{name} byte {i}"
            );
        }
        assert_eq!(
            format!("{:x}", Sha256::digest(bits.as_bytes())),
            vectors[name]["bits_sha256"]
        );
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn sp1_cli_rejects_missing_or_bad_inputs_before_writing() {
    let dir = env::temp_dir().join(format!("g16gen-bls-invalid-{}", rand::random::<u64>()));
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("bad.json"), b"{}").unwrap();
    for args in [
        "write-input-bits bad.json",
        "generate bad.json",
        "sp1-config bad.json bad.json bad.json",
        "sp1-config --allow-fixtures bad.json bad.json bad.json",
        "write-input-bits --bls12-381 --allow-fixtures bad.json",
        "generate --bls12-381 bad.json counts.json",
        "generate --bls12-381 --allow-fixtures bad.json",
        "generate --bls12-381 --allow-fixtures bad.json bad.json",
        "measure --exact bls12-381-sp1 --allow-fixtures missing.json",
        "measure --exact bls12-381-sp1 --allow-fixtures bad.json",
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_g16gen"))
            .args(args.split_whitespace())
            .current_dir(&dir)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{args}");
    }
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn exports_only_the_checked_sp1_parameters_and_message() {
    use serde_json::Value;
    use sha2::{Digest, Sha256};
    let public = Path::new(env!("CARGO_MANIFEST_DIR")).join("../g16fixtures/fixtures/odd-popcount");
    let v: Value = serde_json::from_slice(&fs::read(public.join("vectors.json")).unwrap()).unwrap();
    let dir = env::temp_dir().join(format!("g16gen-export-{}", rand::random::<u64>()));
    fs::create_dir(&dir).unwrap();
    let bytes = |value: &Value| serde_json::from_value::<Vec<u8>>(value.clone()).unwrap();
    let export = || {
        Command::new(env!("CARGO_BIN_EXE_g16gen"))
            .current_dir(&dir)
            .args(["sp1-config", "--allow-fixtures", "program"])
            .arg(public.join("groth16_vk.bin"))
            .arg("root")
            .arg(public.join("n.proof"))
            .arg("values")
            .output()
            .unwrap()
    };

    fs::write(dir.join("program"), bytes(&v["program_vk_hash"])).unwrap();
    fs::write(dir.join("root"), bytes(&v["vk_root"])).unwrap();
    fs::write(dir.join("values"), bytes(&v["m"]["values"])).unwrap();
    assert!(!export().status.success());
    assert!(!dir.join("compile_time.json").exists());
    fs::write(dir.join("values"), bytes(&v["n"]["values"])).unwrap();
    let result = export();
    assert!(result.status.success(), "{result:?}");
    let sha = |name| format!("{:x}", Sha256::digest(fs::read(dir.join(name)).unwrap()));
    assert_eq!(sha("compile_time.json"), v["compile_time_sha256"]);
    assert_eq!(sha("run_time.json"), v["n"]["runtime_sha256"]);
    assert!(!export().status.success()); // Preserve a previous export.
    fs::remove_dir_all(dir).unwrap();
}
