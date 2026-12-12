# g16gen - Groth16 Boolean Circuit Generator

A tool for generating boolean circuits that encode a Groth16 proof verifier, and for extracting the boolean input bits needed to evaluate those circuits.

## Overview

`g16gen` generates a **boolean circuit** that encodes the logic of a **Groth16 proof verifier**. The circuit consists of boolean gates (AND, XOR, NOT) that implement all operations needed to verify a Groth16 proof: field arithmetic, elliptic curve operations, and pairing computations over the BN254 curve.

The tool supports two main operations:

1. **Circuit Generation**: Creates a complete boolean gate-level circuit file (`.ckt`) encoding a Groth16 proof verifier, with optimized wire ordering based on usage credits
2. **Input Bits Extraction**: Extracts the boolean input bits that encode a specific Groth16 proof (proof points A, B, C) and its public inputs

## Project Structure

```
g16gen/
├── example_config           # Example config file that holds params to create and run ckt
├── src/
│   ├── main.rs              # CLI entry point and command handling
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

## Curves

Both config files take an optional `curve` field: `bn254` (default, the SP1 v6 verifier) or `bls12_381`. A BLS12-381 compile-time config holds `groth16_vk_bytes`, an arkworks-compressed verifying key, and an optional `public_input` field that picks how the circuit receives the public inputs:

- `raw_message` (default): the key has one public input, `BLAKE3` of a 36-byte message. The run-time config holds a 192-byte compressed `groth16_proof` and the 36-byte `raw_public_input`. See `example_config/bls12_381_*.json`.
- `scalars`: the key may have any number of public inputs, each fed as a 255-bit scalar. The run-time config holds `groth16_proof` and `public_inputs`, one 32-byte little-endian scalar per input, and also sets `"public_input": "scalars"`. The v5a memo is `BLAKE3("scalars" || verifying key)`, so it differs from the `raw_message` circuit of the same key.

A BLS12-381 compile-time config with `"stub": "message_bit"` and no verifying key builds a stand-in circuit over the `raw_message` input wires (36-byte message, 192-byte proof). Its output is the least significant bit of message byte 32, and every input wire feeds a gate. It is meant for tests of circuit consumers that must not pay for the full verifier. See `example_config/bls12_381_stub_compile_time.json`.

## Commands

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
- Typical circuit size: ~11.17 billion gates for a single SP1 Groth16 verification (exact target in `.scripts/gates_monitor.py`)
