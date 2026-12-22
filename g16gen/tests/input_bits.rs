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

#[path = "sp1_artifact/runner.rs"]
mod runner;

const EXPECTED: [bool; 6] = [true, true, false, false, false, false];

fn scratch() -> std::path::PathBuf {
    let dir = env::temp_dir().join(format!("g16gen-sp1-{}", rand::random::<u64>()));
    fs::create_dir(&dir).unwrap();
    dir
}

// Keep the native oracle on the complete five-input key. Check both SDK proofs
// before mutating runtime bytes, then feed the CLI output to the actual runner.
fn sp1_inputs(dir: &Path) -> [bitvec::vec::BitVec; 6] {
    use ark_groth16::{Groth16, Proof, VerifyingKey, prepare_verifying_key};
    use g16ckt::ark::{
        AffineRepr, CurveGroup, PrimeField,
        ark_serialize::CanonicalDeserialize,
        bls12_381::{Bls12_381, Fr},
    };
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};

    let public = Path::new(env!("CARGO_MANIFEST_DIR")).join("../g16fixtures/fixtures/odd-popcount");
    let v: Value = serde_json::from_slice(&fs::read(public.join("vectors.json")).unwrap()).unwrap();
    let bytes = |value: &Value| serde_json::from_value::<Vec<u8>>(value.clone()).unwrap();
    let sha = |bytes: &[u8]| format!("{:x}", Sha256::digest(bytes));
    let program = bytes(&v["program_vk_hash"]);
    let root = bytes(&v["vk_root"]);
    fs::write(dir.join("program.bin"), &program).unwrap();
    fs::write(dir.join("root.bin"), &root).unwrap();
    let [(m, a), (n, b)] = ["m", "n"].map(|name| {
        let cwd = dir.join(name);
        fs::create_dir(&cwd).unwrap();
        let message = bytes(&v[name]["values"]);
        fs::write(cwd.join("values.bin"), &message).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_g16gen"))
            .current_dir(&cwd)
            .args(["sp1-config", "--allow-fixtures", "../program.bin"])
            .arg(public.join("groth16_vk.bin"))
            .arg("../root.bin")
            .arg(public.join(format!("{name}.proof")))
            .arg("values.bin")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert_eq!(
            sha(&fs::read(cwd.join("compile_time.json")).unwrap()),
            v["compile_time_sha256"]
        );
        let runtime = fs::read(cwd.join("run_time.json")).unwrap();
        assert_eq!(sha(&runtime), v[name]["runtime_sha256"]);
        let runtime: Value = serde_json::from_slice(&runtime).unwrap();
        assert_eq!(bytes(&runtime["raw_public_input"]), message);
        let compressed = bytes(&runtime["groth16_proof"]);
        assert_eq!(sha(&compressed), v[name]["canonical_sha256"]);
        (message, compressed)
    });
    let config: Value =
        serde_json::from_slice(&fs::read(dir.join("m/compile_time.json")).unwrap()).unwrap();
    let vk =
        VerifyingKey::<Bls12_381>::deserialize_compressed(&bytes(&config["groth16_vk_bytes"])[..])
            .unwrap();
    let vk = prepare_verifying_key(&vk);

    let write = |case: &str, message: &[u8], proof: &[u8]| {
        let cwd = dir.join(case);
        fs::create_dir(&cwd).unwrap();
        let runtime = json!({"raw_public_input":message, "groth16_proof":proof});
        fs::write(cwd.join("runtime.json"), runtime.to_string()).unwrap();
        let run = |flags: &[&str]| {
            Command::new(env!("CARGO_BIN_EXE_g16gen"))
                .current_dir(&cwd)
                .args(["write-input-bits", "--bls12-381"])
                .args(flags)
                .arg("runtime.json")
                .output()
                .unwrap()
        };
        if case == "0" {
            assert!(!run(&[]).status.success());
            assert!(!cwd.join("inputs.txt").exists());
        }
        let out = run(&["--allow-fixtures"]);
        let path = cwd.join("inputs.txt");
        if (message.len(), proof.len()) != (36, 192) {
            assert_eq!(out.status.code(), Some(1), "{case}");
            let error = if message.len() != 36 {
                "invalid SP1 public values length"
            } else {
                "invalid SP1 proof length"
            };
            assert!(
                String::from_utf8_lossy(&out.stderr).contains(error) && !path.exists(),
                "{case}"
            );
            return Vec::new();
        }
        assert!(out.status.success(), "{case}: {out:?}");
        let bits = fs::read(path).unwrap();
        assert_eq!(bits.len(), 1824);
        for (i, byte) in message.iter().chain(proof).enumerate() {
            assert_eq!(
                &bits[8 * i..8 * i + 8],
                format!("{:08b}", byte.reverse_bits()).as_bytes(),
                "{case} byte {i}"
            );
        }
        bits
    };
    write("short-message", &m[..35], &a);
    write("long-message", &[&m[..], &[0]].concat(), &a);
    write("short-proof", &m, &a[..191]);
    write("long-proof", &m, &[&a[..], &[0]].concat());
    write("prefixed-proof", &m, &[&[0; 4][..], &a].concat());

    let mut even = m.clone();
    even[0] ^= 1;
    let mut negated = a.clone();
    negated[0] ^= 0x20;
    let cases = [
        (&m, &a),
        (&n, &b),
        (&n, &a),
        (&m, &b),
        (&even, &a),
        (&m, &negated),
    ];
    let inputs: [bitvec::vec::BitVec; 6] = std::array::from_fn(|i| {
        let (message, encoded) = cases[i];
        let mut digest = *blake3::hash(message).as_bytes();
        digest[0] &= 0x1f;
        let fields =
            [&program[..], &digest, &[0; 32], &root, &[0; 32]].map(Fr::from_be_bytes_mod_order);
        let prepared = Groth16::<Bls12_381>::prepare_inputs(&vk, &fields).unwrap();
        assert!(!prepared.into_affine().is_zero());
        let proof = Proof::<Bls12_381>::deserialize_compressed(&encoded[..]).unwrap();
        let verdict =
            Groth16::<Bls12_381>::verify_proof_with_prepared_inputs(&vk, &proof, &prepared)
                .unwrap();
        assert_eq!(verdict, EXPECTED[i], "native case {i}");
        let bits = write(&i.to_string(), message, encoded);
        if i < 2 {
            assert_eq!(sha(&bits), v[["m", "n"][i]]["bits_sha256"]);
        }
        bits.iter().map(|&x| x == b'1').collect()
    });
    let delta = |a: usize, b: usize| {
        (0..1824)
            .filter(|&i| inputs[a][i] != inputs[b][i])
            .collect::<Vec<_>>()
    };
    assert_eq!(delta(0, 2), [7, 282]);
    assert_eq!(delta(1, 3), [7, 282]);
    assert_eq!(delta(0, 4), [0]);
    assert_eq!(delta(0, 5), [288 + 5]);
    inputs
}

#[test]
fn writes_all_sp1_message_and_compressed_proof_bits() {
    let dir = scratch();
    sp1_inputs(&dir);
    fs::remove_dir_all(dir).unwrap();
}

// This test reads hundreds of GiB. An independently reproduced manifest and
// explicit development-fixture consent are required, even for a local run.
#[monoio::test]
#[ignore = "requires an independently pinned SP1 pipeline run with --keep-intermediate"]
async fn verified_sp1_artifact() {
    assert_eq!(env::var("G16_ALLOW_FIXTURES").unwrap(), "1");
    let run = fs::canonicalize(env::var_os("G16_RUN_DIR").unwrap()).unwrap();
    let expected = env::var("G16_EXPECTED_MANIFEST").unwrap();
    let v5c = run.join("v5c.ckt");
    let dir = scratch();
    let inputs = sp1_inputs(&dir);

    let cargo = |package: &str| {
        let mut cmd = Command::new(env!("CARGO"));
        cmd.current_dir(env!("CARGO_MANIFEST_DIR")).args([
            "run",
            "--offline",
            "--locked",
            "--release",
            "-p",
            package,
            "--",
        ]);
        cmd
    };
    let before = fs::metadata(&v5c).unwrap();
    let status = cargo("verify")
        .args(["--allow-fixtures", "--expected-manifest", &expected])
        .arg(&v5c)
        .arg(dir.join("program.bin"))
        .status()
        .unwrap();
    assert!(status.success(), "v5c identity or checksum failed");
    // Bind the intermediate dimensions and output to this run before g16check.
    let json = |name: &str| {
        let file = fs::File::open(run.join(name)).unwrap();
        assert!(file.metadata().unwrap().len() <= 4096);
        serde_json::from_reader::<_, serde_json::Value>(file).unwrap()
    };
    let manifest = json("manifest.json");
    let preflight = json("preflight.json");
    let v5a = run.join("g16.ckt");
    let reader = ckt_fmtv5_types::v5::a::reader::CircuitReaderV5a::open(&v5a).unwrap();
    let header = reader.header();
    assert_eq!(header.primary_inputs, 1824);
    assert_eq!(manifest["program_vk_hash"], serde_json::json!(header.memo));
    assert_eq!(manifest["and_gates"], header.and_gates);
    assert_eq!(manifest["xor_gates"], header.xor_gates);
    assert_eq!(manifest["scratch_slots"], preflight["peak_scratch_slots"]);
    assert_eq!(reader.outputs().len(), 1);
    assert_eq!(preflight["output_ids"], serde_json::json!(reader.outputs()));
    drop(reader);
    let status = cargo("g16check").arg(&v5a).status().unwrap();
    assert!(status.success(), "v5a checksum or credit check failed");

    let results = runner::run(&v5c, &inputs).await.unwrap();
    let after = fs::metadata(&v5c).unwrap();
    assert_eq!(before.len(), after.len());
    assert_eq!(before.modified().unwrap(), after.modified().unwrap());
    assert_eq!(results, EXPECTED);
    println!("SP1 fixture verdicts {results:?}");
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
