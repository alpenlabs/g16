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
        .arg("write-input-bits")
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
