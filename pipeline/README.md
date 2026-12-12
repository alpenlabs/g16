# g16-pipeline

Generates a v5c boolean circuit (`v5c.ckt`) for the SP1 Groth16 verifier of a specific program, given the program's 32-byte vkey hash.

The pipeline does, in order:

1. Synthesize `compile_time.json` from the vkey hash + SP1 v6 standard constants.
2. `g16gen generate` → v5a circuit (subprocess).
3. `ckt-lvl::prealloc` → v5c circuit (in-process lib call).

The resulting v5c is unvalidated by this tool — exercising it against a real proof is the responsibility of the downstream consumer.

## Usage

From the `g16/` workspace:

```sh
cargo run -p g16-pipeline --release -- gen --vkey /path/to/vk.bin
```

Outputs land in `./pipeline-runs/run-YYYYMMDD-HHMMSS/`. A `pipeline-runs/latest` symlink (unix) points to the most recent successful run.

### Flags

| Flag                  | Default         | Notes                                                                                     |
| --------------------- | --------------- | ----------------------------------------------------------------------------------------- |
| `--vkey <path>`       | required        | Binary file containing the 32-byte SP1 program vkey hash (raw output of `bytes32_raw()`). |
| `--runs-dir <path>`   | `pipeline-runs` | Parent directory for run folders. Env: `G16_PIPELINE_RUNS`.                               |
| `--keep-intermediate` | off             | Keep `g16.ckt` (large v5a). Other files are kept regardless.                              |

### Run directory layout

```
pipeline-runs/run-20260513-152412/
├── v5c.ckt              ← the deliverable
├── compile_time.json
├── g16.ckt              ← deleted on success unless --keep-intermediate
└── summary.txt          ← per-step durations
```

On failure: nothing is cleaned, `latest` is not updated.

**Note**: Runs should not be done in parallel in the same `runs_dir` in order to avoid unexpected behavior or failed runs.

## BLS12-381

`gen-bls12-381` generates the same v5c circuit shape for a Groth16 verifier over BLS12-381. It takes an arkworks-compressed `VerifyingKey<Bls12_381>` with exactly one public input instead of an SP1 vkey hash:

```sh
cargo run -p g16-pipeline --release -- gen-bls12-381 --vk /path/to/vk.bin
```

The BLS12-381 circuit has about 30.3 billion wires, more than the 34-bit wire IDs of the v5a format in ckt v0.4.0 can address. This workspace builds against the ckt branch `feat/proof-migrate`, which has 40-bit v5a wire IDs (v5a version 0x07), so v5a files written by ckt v0.4.0 are not readable here. The v5c format is the same.

The circuit's inputs are a 36-byte raw public input followed by a 192-byte compressed proof (`A || B || C`, Zcash encoding as written by arkworks `serialize_compressed`). The circuit decompresses and subgroup-checks the points, and uses `BLAKE3(raw_public_input)` read big-endian with the top 3 bits cleared as the public input. The v5a memo is `BLAKE3` of the compressed verifying key.

There is no SP1 BLS12-381 proof format yet. `sample-bls12-381` writes a verifying key and proof for a small sample relation so the circuit can be exercised end to end:

```sh
cargo run -p g16-pipeline --release -- sample-bls12-381 --out sample
cargo run -p g16-pipeline --release -- gen-bls12-381 --vk sample/vk.bin
cd pipeline-runs/latest && ../../target/release/g16gen write-input-bits ../../sample/run_time.json
```

`write-input-bits` writes `inputs.txt`, which `gobbletest e2e v5c.ckt inputs.txt` from [alpenlabs/ckt](https://github.com/alpenlabs/ckt) runs through execution, garbling and evaluation.

### SP1-shaped sample

An SP1 v6 Groth16 proof has five public inputs: `sp1_vkey_hash`, `committed_values_digest`, `exit_code`, `vk_root` and `proof_nonce`. All but the digest are fixed per program, so the BN254 circuit folds them into the constant term of the verifying key and keeps the digest, `BLAKE3` of the 36-byte public values, as its only public input. `sample-sp1-bls12-381` writes a BLS12-381 proof of a small relation with the same five public inputs, and the verifying key with the four fixed inputs folded in the same way:

```sh
cargo run -p g16-pipeline --release -- sample-sp1-bls12-381 --out sample-sp1
cargo run -p g16-pipeline --release -- gen-bls12-381 --vk sample-sp1/vk_folded.bin
cd pipeline-runs/latest && ../../target/release/g16gen write-input-bits ../../sample-sp1/valid.json
```

The raw public input is a 32-byte operator key followed by a little-endian `u32` game index. Besides `valid.json` the command writes `run_time.json` files the circuit rejects (`wrong_game_idx`, `wrong_operator`, `swapped_a_c`, `flipped_proof_bit`), the unfolded `vk.bin`, and `sample.json` with every value in hex. Each file is checked against arkworks before it is written, and the output is deterministic in `--seed`. The output of the default arguments is checked in at `g16ckt/testdata/bls12_381/sp1_shaped_sample`.

### Public inputs as scalars

`--public-input scalars` builds the circuit over the verifying key's public inputs themselves, for any number of them, instead of `BLAKE3` of a raw message. The circuit's inputs are then each public input as 255 little-endian bits followed by the compressed proof, and the circuit rejects a public input that is not below the scalar field modulus. Its `run_time.json` carries the public inputs as 32-byte little-endian scalars:

```json
{ "curve": "bls12_381", "public_input": "scalars", "groth16_proof": [...], "public_inputs": [[...]] }
```

This form can take the Groth16 test vectors published by other implementations, listed in `g16ckt/testdata/bls12_381/external_groth16_vectors.json` (public inputs there are big-endian, as their sources publish them). The g16ckt tests run every one of them through the verifier gadget in execute mode; building a circuit for one of them and running it through `gobbletest e2e` exercises g16gen, `prealloc` and garbling as well.

## Requirements on the SP1 program

These are properties of the verifier circuit (baked in by `g16gen`), not of the pipeline. The pipeline does not check them; the constraints surface downstream when proofs are run against the resulting circuit.

### `sp1-zkvm` must be built with the `blake3` feature

The g16 verifier circuit hashes `public_values` with blake3 (`g16ckt/src/gadgets/groth16.rs`). By default `sp1-zkvm` hashes them with SHA-256, so any proof generated without the blake3 feature will be rejected by the circuit.

Enable the feature in the **SP1 program's** `Cargo.toml` (the guest, not the host/script):

```toml
[dependencies]
sp1-zkvm = { ..., features = ["blake3"] }
```

This is a feature on `sp1-zkvm` (the guest entrypoint). At guest init it sets `PUBLIC_VALUES_HASHER = blake3::Hasher::new()` instead of `Sha256::new()` (`sp1-zkvm/src/lib.rs`).

### `public_values` must be exactly 36 bytes

`g16gen` hard-codes `INPUT_MESSAGE_LEN = 36` (`g16gen/src/circuit_args.rs`). Programs committing a different number of bytes need a g16gen change to parameterize the input length, or the circuit they produce will not match the proof shape.

## Producing `vk.bin`

A binary file containing the 32 raw bytes of the SP1 program's verifying-key hash. This is what `sp1_sdk::HashableKey::bytes32_raw()` returns — see the [sp1-sdk docs](https://docs.rs/sp1-sdk) and the SP1 [getting-started guide](https://docs.succinct.xyz/) for setting up a prover client and `setup`-ing your ELF.

```rust
use sp1_sdk::{HashableKey, Prover, ProverClient, ProvingKey};

let prover = ProverClient::from_env().await;
let pk = prover.setup(MY_PROGRAM_ELF).await.unwrap();
std::fs::write("vk.bin", pk.verifying_key().bytes32_raw()).unwrap();
```

`setup` does not generate a proof — only deriving the verifying key — so this is fast even for large programs.
