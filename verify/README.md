# Verify a BLS12-381 circuit artifact

Run the verifier from the workspace root with an independently reproduced
manifest digest, the retained v5c file and the 32-byte SP1 program key hash.

```sh
cargo run --locked --release -p verify -- --allow-fixtures --expected-manifest "$EXPECTED" \
  "$OUT/runs/latest/v5c.ckt" "$OUT/program.bin"
```

Only the pinned development fixture is enabled. The verifier checks the
manifest, circuit dimensions, program memo, output slot, checksum and
whole-file digest. See the [pipeline guide](../pipeline/README.md#reproduce-and-execute-the-fixture)
to reproduce the manifest and execute the six proof cases.
