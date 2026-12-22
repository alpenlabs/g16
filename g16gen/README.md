# g16gen - Groth16 Boolean Circuit Generator

A tool for generating boolean circuits that encode a Groth16 proof verifier, and for extracting the boolean input bits needed to evaluate those circuits.

## Overview

`g16gen` generates a **boolean circuit** that encodes the logic of a **Groth16 proof verifier**. The circuit consists of boolean gates (AND, XOR, NOT) that implement all operations needed to verify a Groth16 proof: field arithmetic, elliptic curve operations, and pairing computations over BLS12-381 or BN254.

1. **Circuit Generation**: Creates a complete boolean gate-level circuit file (`.ckt`) encoding a Groth16 proof verifier, with optimized wire ordering based on usage credits
2. **Input Bits Extraction**: Extracts the boolean input bits that encode a specific Groth16 proof (proof points A, B, C) and its public inputs
3. **Measurement** reports circuit size and optionally replays fanout to predict scratch space. Both modes bypass caches and write no circuit.

## Project Structure

```
g16gen/
├── example_config           # Legacy BN254 compile and runtime configs
├── src/
│   ├── main.rs              # CLI entry point and command handling
│   ├── measure.rs           # Count gates and normalized wire IDs
│   ├── measure/exact.rs     # Replay fanout and measure peak scratch slots
│   ├── cache.rs             # Credits and output wires caching
│   ├── circuit_args.rs      # Arguments to compile and run circuit
│   ├── modes/               # Circuit evaluation modes
│   │   ├── fanout_ctr.rs    # Fanout counter collection mode
│   │   └── translate.rs     # Circuit translation mode
│   └── passes/              # Circuit generation passes
│       ├── credits.rs       # Credits computation pass
│       ├── translation.rs   # Circuit translation pass
│       └── input_bits.rs    # Input bits extraction
```

## Commands

### `measure --counts-only`

Count a field primitive, a BLS12-381 subgroup check, a pairing stage, the SP1 fixture verifier or the configured BN254 verifier. Large targets can take several minutes.

```bash
g16gen measure --counts-only bn254-fq-double
g16gen measure --counts-only bls12-381-fq-mul
g16gen measure --counts-only bls12-381-g1-subgroup
g16gen measure --counts-only bls12-381-g2-subgroup
g16gen measure --counts-only bls12-381-miller-loop
g16gen measure --counts-only bls12-381-final-exponentiation
g16gen measure --counts-only bls12-381-pairing
g16gen measure --counts-only bls12-381-sp1 --allow-fixtures
g16gen measure --counts-only example_config/compile_time.json
```

The JSON report distinguishes source gates, emitted AND/XOR gates and allocated wire IDs. The estimated fanout size is four bytes per ID. The v5a fit check covers wire IDs only. Maximum fanout and peak scratch slots remain unknown (`null`).

The SP1 target requires explicit consent to use the [odd-popcount development fixture](../g16fixtures/fixtures/odd-popcount/).
It reconstructs both configs from the embedded public key, SDK proof M and its 36 public bytes.
The report identifies the executable and both canonical JSON configs by BLAKE3 digest.
It covers one complete verifier with 1,824 inputs and one output. Generation and input writing require explicit fixture consent or the legacy `--bn254` flag.

### `measure --exact`

```bash
g16gen measure --exact bn254-fq-double
g16gen measure --exact bls12-381-fq12-mul-by-014-gamma
```

For targets other than `bls12-381-sp1`, run `--counts-only` first and check `estimated_fanout_bytes`. Exact mode traverses the circuit three times and needs a single fanout vector of that size, plus working memory. The example verifier and the three-pair BLS loop each need over 44 GiB for the vector alone. The composed pairing needs about 72 GiB.

The JSON adds maximum gate fanout, peak scratch slots and fit checks for v5a credits and the runner's slot count. Component credits are a separate check and remain unknown (`null`). `generator_blake3` identifies the executable. `config_blake3` hashes the exact compile-time file bytes or the literal primitive name. Constant products also report `key_source_blake3`.

Use `bn254-fq-` or `bls12-381-fq-` with `add`, `sub`, `double`, `neg`, `half`, `div6`, `mul`, `square`, `inverse`, `sqrt`, `mul-gamma` or `mul-delta`.

Use `bls12-381-fq12-` with `mul`, `square`, `cyclotomic-square`, `inverse`, `conjugate`, `frobenius-1`, `frobenius-2`, `mul-by-014`, `mul-by-014-gamma` or `mul-by-014-delta`. See the [measurements and capacity estimate](measurements/README.md) for operation definitions, replay memory and instructions to reproduce the CSV.

### BLS12-381 SP1 preflight and generation

Use a locked release build and the pinned odd-popcount test key. The
[public example](../pipeline/README.md#prepare-the-public-example) creates
the default BLS configs from the original SDK bytes. Each BLS command
requires explicit fixture consent. Reserve a fresh directory for each exact
measurement or generation.

```sh
g16gen measure --counts-only bls12-381-sp1 --allow-fixtures > counts.json
g16gen measure --exact bls12-381-sp1 --allow-fixtures counts.json
```

The SP1 exact pass uses one byte per normalized ID plus a table for counts
of 254 and above. It measures component credits independently during fanout,
checks every ID, and replays the same ordered gates to measure scratch.
It writes and verifies `credits.u24` in gate order (three bytes per emitted
gate, about 77 GiB for this fixture). A previous build's counts can be
used as a cross-check. The current binary recounts before allocating any
fanout table and compares the ordered gate trace across all passes.

To write a circuit in **another fresh directory**, pass the pinned compile-time
JSON and counts from the same executable. Generation repeats the preflight,
including all four capacity checks. It ignores BN254 caches and checks the
gate trace and credit digest again during emission. The final `g16.ckt`
appears only after the checksum, header and output IDs match. Allow space
for both the credits and [v5a file](measurements/README.md).

```sh
g16gen generate --allow-fixtures compile_time.json counts.json
g16gen write-input-bits --allow-fixtures run_time.json
```

The compile-time JSON holds byte arrays for `groth16_vk_bytes` (632-byte
canonical key), `sp1_vkey_hash`, `exit_code`, `vk_root` and `proof_nonce`
(each 32 bytes). The runtime JSON holds `raw_public_input` (36 bytes) and
`groth16_proof` (192 compressed bytes). The 1,824 ASCII digits in `inputs.txt`
encode the message followed by A, B and C, least-significant bit first within
each byte. Writing inputs checks framing and points. The circuit checks
proof acceptance.

### Legacy `generate --bn254 [path_to_config_file]`

Generates boolean circuit file encoding a SP1 Groth16 proof verifier as a sequence of boolean gates.

**Arguments:**
- `path_to_config_file` : File which includes parameters necessary to generate a groth16 verifier boolean circuit

**Output:**
- `g16.ckt` - The boolean circuit file containing the gate-level encoding of the Groth16 verifier
- `fanout.cache` - Wire fanout cache (for future runs)
- `outputs.cache` - Output wires cache (for future runs)

**Example:**
```bash
g16gen generate --bn254 example_config/compile_time.json
```

**Process:**
1. Reads and decodes compile time constants passed through json file
2. Runs the credits pass to compute wire credits (cached for reuse)
3. Runs the translation pass to generate the boolean circuit file with gate encodings

### Legacy `write-input-bits --bn254 [path_to_config_file]`

Extracts the boolean input values from a Groth16 proof and writes them to a file.

**Arguments:**
- `path_to_config_file` : File includes parameters that form Groth16 verifier input

**Output:**
- `inputs.txt` - UTF-8 file containing '0' and '1' characters representing the boolean inputs

**Example:**
```bash
g16gen write-input-bits --bn254 example_config/run_time.json
```

### `help`

Displays usage information.

```bash
g16gen help
```

## BN254 implementation details

### Caching

The circuit generation process uses caching to avoid redundant computation:

- **fanout.cache**: Stores per-wire fanout counts (4 bytes / u32 per wire)
- **outputs.cache**: Stores output wire IDs (8 bytes per wire)

If these files exist, the credits pass is skipped and cached values are used instead.

### Input Bits Extraction

The `write-input-bits` command extracts boolean values by:

1. Allocating wire IDs for the compressed Groth16 inputs
2. Converting field elements and curve points to their bit representations
3. Write the combined bit representations to file

The extraction process mirrors the encoding logic used during circuit evaluation, ensuring the bits match what the boolean gates expect as inputs.

### Passes

The circuit generation happens in two passes:

1. **Credits Pass**: Computes the number of "credits" (future references) for each wire in the boolean circuit
2. **Translation Pass**: Translates the high-level circuit representation into a boolean gate-level format (`.ckt` file), using credits to optimize wire ordering

## Development

Build the project:
```bash
cargo build --release -p g16gen
```

Run with logging:
```bash
RUST_LOG=info ./target/release/g16gen generate --bn254 example_config/compile_time.json
```

## Circuit Format

The generated `.ckt` file contains:
- **Header**: Number of input wires, output wires, total wires, and gates
- **Gate definitions**: Each gate specifies its type (AND/XOR/NOT), input wire IDs, and output wire ID
- **Wire ordering**: Optimized based on credits to minimize memory usage during evaluation

The file format is designed for efficient evaluation in garbled circuit protocols.

## Notes

- Groth16 verifier has been written based on SP1 v6 zkvm
- The BN254 path uses gnark compression. The BLS12-381 path uses arkworks compression.
- The circuit encodes all arithmetic in binary (bit-level) representation
- Both monitors default to 27,553,164,541 emitted gates for this BLS fixture. Use `--target` in billions for other circuits. See the [BN254 source and emitted gate counts](measurements/README.md#run-identity-and-calibration).
