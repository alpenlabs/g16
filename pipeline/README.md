# g16-pipeline

The integration default is the BLS12-381 SP1 verifier for the [odd-popcount development fixture](../g16fixtures/fixtures/odd-popcount/). It requires explicit `--allow-fixtures` consent. Production keys are disabled. The external guest commits 36 raw bytes and uses BLAKE3. The program key, recursion root and Groth16 wrapper key have distinct roles.

## Prepare the public example

Run from the workspace root. Use a fresh directory on the intended volume. These commands extract public inputs and verify the supplied SDK proof natively. They do not generate a circuit.

```sh
export FIXTURE="$PWD/g16fixtures/fixtures/odd-popcount"
export OUT=/path/to/fresh-directory
mkdir "$OUT"
python3 - <<'PY'
import json, os, pathlib
out = pathlib.Path(os.environ['OUT'])
v = json.loads((pathlib.Path(os.environ['FIXTURE']) / 'vectors.json').read_text())
(out / 'program.bin').write_bytes(bytes(v['program_vk_hash']))
(out / 'root.bin').write_bytes(bytes(v['vk_root']))
(out / 'values.bin').write_bytes(bytes(v['m']['values']))
PY
cargo build --locked --release -p g16gen
GEN="$PWD/target/release/g16gen"
(
    cd "$OUT" &&
    "$GEN" sp1-config --allow-fixtures program.bin "$FIXTURE/groth16_vk.bin" root.bin "$FIXTURE/m.proof" values.bin &&
    "$GEN" write-input-bits --allow-fixtures run_time.json
)
```

Use case `n` and `n.proof` together in a second fresh directory for the other proof. Both produce the same canonical `compile_time.json`. The runtime JSON holds the message and compressed proof in the [generator's wire order](../g16gen/README.md#bls12-381-sp1-preflight-and-generation).

## Generate

**Large run.** The measured 27,553,164,541 emitted gates imply about 77 GiB for the credit file, 427 GiB for v5a and 312 GiB for v5c. Allow at least 815 GiB plus free space for overhead. The preflight alone needs tens of GiB of memory. The pipeline never accepts an earlier run's credit file.

```sh
cargo run --locked --release -p g16-pipeline -- gen --allow-fixtures \
  --vkey "$OUT/program.bin" --groth16-vk "$FIXTURE/groth16_vk.bin" \
  --vk-root "$OUT/root.bin" --runs-dir "$OUT/runs" --keep-intermediate
```

The generator validates the original gnark key and its canonical conversion, the 32-byte program key and the 32-byte recursion root. The exit code and nonce are zero. The pipeline builds the locked release generator once in the workspace and runs that executable in a new directory, records `counts.json`, then calls `generate` once. Generation performs its own exact preflight, writes one credit file and checks every pass. The pipeline checks `preflight.json`, v5a header, terminal wire and checksum before preallocation. It checks v5c, including the scratch peak and the final AND’s remapped output, before updating `latest` on Unix.

The default output is `pipeline-runs/run-YYYYMMDD-HHMMSS/`. Set `--runs-dir` or `G16_PIPELINE_RUNS` to change the parent. Keep one job per parent. On success `--keep-intermediate` retains `g16.ckt` and `credits.u24`. On failure the run directory retains diagnostics and partial outputs. Timings and paths belong to `summary.txt`.

## Verify

An independent clean build with pinned inputs must reproduce the manifest digest before acceptance. Supply the trusted BLAKE3 digest from that comparison as `EXPECTED`. A digest from the untrusted run itself cannot establish the circuit's identity.

```sh
cargo run --locked --release -p verify -- --allow-fixtures --expected-manifest "$EXPECTED" \
  "$OUT/runs/latest/v5c.ckt" "$OUT/program.bin"
```

`manifest.json` is compact UTF-8 JSON with lexicographically sorted keys and no trailing newline. It binds the fixture and SP1 revision, SHA-256 of the external guest entry point and its ELF, both VK encodings, program key, recursion root, fixed fields, framing, digest convention, input order, canonical configuration, CKT revisions, dimensions, output slot and a streamed BLAKE3 digest of the whole v5c file. Verification checks the supplied pin, regenerates these bytes from the fixture pins and the checked file, and compares them exactly. The checks establish artifact identity. Proof evaluation remains a separate step.

## Reproduce and execute the fixture

Use two independent, clean generation directories and the same locked source, toolchain and pinned public parameters. Run them sequentially. Before reusing disk space, retain the small configs, reports and manifest outside the run directory. Record the command, revision, time, peak memory and file sizes for each run. Require byte-identical manifests and matching whole-file `v5c_blake3` values. Use the first trusted manifest's BLAKE3 digest as `EXPECTED` for the second run. Never take the pin from the file under test.

For the retained second run, use a stable directory with no concurrent writes. This manual test rechecks the manifest and v5c via `verify`, checks the retained v5a with `g16check` and feeds one pass over v5c to six independent CKT cleartext tasks. All checks use public development parameters. The test reads hundreds of GiB and does not generate a new circuit.

```bash
set -eo pipefail
G16_ALLOW_FIXTURES=1 G16_RUN_DIR="$OUT/runs/latest" G16_EXPECTED_MANIFEST="$EXPECTED" \
  cargo test --locked --release -p g16gen --test input_bits -- \
  --ignored --exact verified_sp1_artifact --color never --nocapture | tee "$OUT/acceptance.log"
grep -F 'test result: ok. 1 passed' "$OUT/acceptance.log"
```

Expect `true, true, false, false, false, false` for M, N, M's proof on N, N's proof on M, M with its first message bit flipped, and M with A's sort bit flipped. The normal `input_bits` tests check those six native verdicts, all 1,824 bits per CLI output and the cleartext runner on a tiny circuit. The [raw circuit checks](../g16gen/measurements/README.md) run separately. An error at any stage fails acceptance.

## Legacy BN254

Use `gen --bn254 --vkey program.bin` for the original BN254 pipeline and `verify --bn254 v5c.ckt program.bin` for its memo and checksum check. The legacy path keeps the original SP1 v6 constants and 1,312-input layout.
