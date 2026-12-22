# g16gen - Groth16 Boolean Circuit Generator

A tool for generating boolean circuits that encode a Groth16 proof verifier, and for extracting the boolean input bits needed to evaluate those circuits.

## Overview

`g16gen` generates a **boolean circuit** that encodes the logic of a **Groth16 proof verifier**. The circuit consists of boolean gates (AND, XOR, NOT) that implement all operations needed to verify a Groth16 proof: field arithmetic, elliptic curve operations, and pairing computations over the BN254 curve.

1. **Circuit Generation**: Creates a complete boolean gate-level circuit file (`.ckt`) encoding a Groth16 proof verifier, with optimized wire ordering based on usage credits
2. **Input Bits Extraction**: Extracts the boolean input bits that encode a specific Groth16 proof (proof points A, B, C) and its public inputs
3. **Measurement** reports circuit size and optionally replays fanout to predict scratch space. Both modes bypass caches and write no circuit.

## Project Structure

```
g16gen/
├── example_config           # Example config file that holds params to create and run ckt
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
It covers one complete verifier with 1,824 inputs and one output. BN254 remains the default for generation.

### `measure --exact`

```bash
g16gen measure --exact bn254-fq-double
g16gen measure --exact bls12-381-fq12-mul-by-014-gamma
```

All targets except `bls12-381-sp1` accept `--exact`. Run `--counts-only` first and check `estimated_fanout_bytes`. Exact mode traverses the circuit three times and needs a single fanout vector of that size, plus working memory. The example verifier and the three-pair BLS loop each need over 44 GiB for the vector alone. The composed pairing needs about 72 GiB.

The JSON adds maximum gate fanout, peak scratch slots and fit checks for v5a credits and the runner's slot count. Component credits are a separate check and remain unknown (`null`). `generator_blake3` identifies the executable. `config_blake3` hashes the exact compile-time file bytes or the literal primitive name. Constant products also report `key_source_blake3`.

Use `bn254-fq-` or `bls12-381-fq-` with `add`, `sub`, `double`, `neg`, `half`, `div6`, `mul`, `square`, `inverse`, `sqrt`, `mul-gamma` or `mul-delta`.

Use `bls12-381-fq12-` with `mul`, `square`, `cyclotomic-square`, `inverse`, `conjugate`, `frobenius-1`, `frobenius-2`, `mul-by-014`, `mul-by-014-gamma` or `mul-by-014-delta`. See the [measurements and capacity estimate](measurements/README.md) for operation definitions, replay memory and instructions to reproduce the CSV.

### `generate [path_to_config_file]`

Generates boolean circuit file encoding a SP1 Groth16 proof verifier as a sequence of boolean gates.

**Arguments:**
- `path_to_config_file` : File which includes parameters necessary to generate a groth16 verifier boolean circuit

**Output:**
- `g16.ckt` - The boolean circuit file containing the gate-level encoding of the Groth16 verifier
- `fanout.cache` - Wire fanout cache (for future runs)
- `outputs.cache` - Output wires cache (for future runs)

**Example:**
```bash
g16gen generate example_config/compile_time.json
```

**Process:**
1. Reads and decodes compile time constants passed through json file
2. Runs the credits pass to compute wire credits (cached for reuse)
3. Runs the translation pass to generate the boolean circuit file with gate encodings

### `write-input-bits [path_to_config_file]`

Extracts the boolean input values from a Groth16 proof and writes them to a file.

**Arguments:**
- `path_to_config_file` : File includes parameters that form Groth16 verifier input

**Output:**
- `inputs.txt` - UTF-8 file containing '0' and '1' characters representing the boolean inputs

**Example:**
```bash
g16gen write-input-bits example_config/run_time.json
```

### `help`

Displays usage information.

```bash
g16gen help
```

## Implementation Details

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
RUST_LOG=info ./target/release/g16gen generate example_config/compile_time.json
```

## Circuit Format

The generated `.ckt` file contains:
- **Header**: Number of input wires, output wires, total wires, and gates
- **Gate definitions**: Each gate specifies its type (AND/XOR/NOT), input wire IDs, and output wire ID
- **Wire ordering**: Optimized based on credits to minimize memory usage during evaluation

The file format is designed for efficient evaluation in garbled circuit protocols.

## Notes

- Groth16 verifier has been written based on SP1 v6 zkvm
- All inputs use the BN254 elliptic curve (254-bit prime field) and its associated scalar field Fr
- Compressed points use a standard compression format which is gnark's compression format
- The circuit encodes all arithmetic in binary (bit-level) representation
- `.scripts/gates_monitor.py` uses a historical progress target of 11.17 billion source gates. See the [current BN254 source and emitted gate counts](measurements/README.md#run-identity-and-calibration).
