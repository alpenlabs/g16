# Groth16 Boolean Verifier Circuit

This repository represents the **SP1 v6** Groth16 proof verifier as a boolean circuit. A `pipeline` crate drives the end-to-end flow from pinned SP1 parameters to a v5c boolean circuit ready for downstream use. The v5a/v5c circuit formats are defined in the [alpenlabs/ckt](https://github.com/alpenlabs/ckt) repository.

The CKT revision in `Cargo.lock` uses 36-bit wire IDs for v5a (version `0x07`).
Regenerate older v5a files and use the same CKT revision for generation,
validation and preallocation. The v5c format is unchanged.

## Project Structure

pipeline - End-to-end driver: SP1 parameters → v5c boolean circuit (the entry point)

circuit_component_macro - macro component used by g16ckt

g16ckt - Binary circuit implementation of groth16 verifier

g16gen - Represent binary circuit as in v5a format

verify - Verify the v5c file and the BLS12-381 manifest

g16check - Walk a v5a circuit and validate wire lifetimes

## Getting Started

The [pipeline guide](pipeline/README.md) shows how to prepare BLS12-381 inputs from the public SP1 odd-popcount example, generate the circuit and check its manifest. The integration default requires `--allow-fixtures` and accepts only the pinned development parameters. Use `--bn254` for the original path.

Start with the small input example. A full generation needs about 815 GiB plus disk headroom and tens of GiB of memory. See the [lower-level generator commands](g16gen/README.md) for sizing and input order.

## Acknowledgements

The g16ckt crate is a snapshot of [BitVM/garbled-snark-verifier](https://github.com/BitVM/garbled-snark-verifier) from the BitVM Alliance with audit fixes and SP1 verifier integration added on top.
