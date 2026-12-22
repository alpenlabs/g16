# g16gen - Groth16 Boolean Circuit Generator

A tool for generating boolean circuits that encode a Groth16 proof verifier, and for extracting the boolean input bits needed to evaluate those circuits.

## Overview

`g16gen` measures BLS12-381 verifier operations, generates a v5a circuit from the pinned SP1 development profile and exports inputs for cleartext or garbled evaluation. The circuit verifies the proof and the public values. Writing input bits only checks their encoding.

## Commands

### `measure --counts-only`

Count a field primitive, a BLS12-381 subgroup check, a pairing stage or the SP1 fixture verifier. Large targets can take several minutes.

```bash
g16gen measure --counts-only bls12-381-fq-mul
g16gen measure --counts-only bls12-381-g1-subgroup
g16gen measure --counts-only bls12-381-g2-subgroup
g16gen measure --counts-only bls12-381-miller-loop
g16gen measure --counts-only bls12-381-final-exponentiation
g16gen measure --counts-only bls12-381-pairing
g16gen measure --counts-only bls12-381-sp1 --allow-fixtures
```

The JSON report distinguishes source gates, emitted AND/XOR gates and allocated wire IDs. The estimated fanout size is four bytes per ID. The v5a fit check covers wire IDs only. Maximum fanout and peak scratch slots remain unknown (`null`).

The SP1 target requires explicit consent to use the [odd-popcount development fixture](../g16fixtures/fixtures/odd-popcount/).
It reconstructs both configs from the embedded public key, SDK proof M and its 36 public bytes.
The report identifies the executable and both canonical JSON configs by BLAKE3 digest.
It covers one complete verifier with 1,824 inputs and one output. Generation and input writing require explicit fixture consent.

### `measure --exact`

```bash
g16gen measure --exact bls12-381-fq-double
g16gen measure --exact bls12-381-fq12-mul-by-014-gamma
```

For targets other than `bls12-381-sp1`, run `--counts-only` first and check `estimated_fanout_bytes`. Exact mode traverses the circuit three times and needs a single fanout vector of that size, plus working memory. The three-pair BLS loop needs over 44 GiB for the vector alone. The composed pairing needs about 72 GiB.

The JSON adds maximum gate fanout, peak scratch slots and fit checks for v5a credits and the runner's slot count. Component credits are a separate check and remain unknown (`null`). `generator_blake3` identifies the executable. `config_blake3` hashes the literal primitive name or the canonical SP1 compile-time JSON. Constant products also report `key_source_blake3`.

Use `bls12-381-fq-` with `add`, `sub`, `double`, `neg`, `half`, `div6`, `mul`, `square`, `inverse`, `sqrt`, `mul-gamma` or `mul-delta`.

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
including all four capacity checks. It checks the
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

## Development

Build with `cargo build --locked --release -p g16gen`. Run
`cargo test --locked --release -p g16gen --test input_bits` to check
the six native fixture verdicts, wire order and a tiny cleartext circuit.
The [full-file test](../pipeline/README.md#reproduce-and-execute-the-fixture)
also requires the independently pinned manifest and the retained circuit files.

The v5a writer lowers the source gates to AND and XOR, records 36-bit wire
IDs and writes a 24-bit fanout for each gate output. Both monitors default
to 27,553,164,541 emitted gates for this fixture. Use `--target` in billions
for other circuits.
