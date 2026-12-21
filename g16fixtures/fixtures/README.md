# BLS12-381 measurement key

**For tests and measurements only.** Setup uses the public seed
`ChaCha20Rng::seed_from_u64(42)`. Never use these parameters in production.

`measurement.vk` is an arkworks 0.5 Groth16 `VerifyingKey<Bls12_381>` in
canonical compressed form. Its 632 bytes include six `gamma_abc_g1` points
for the constant term and five public inputs.

SHA-256 `4c29bc1b0284bc4759060b8fd8075ce9f6f1e8be195e871db61f6fa330355687`

From the workspace root, check the recorded file without changing it.
The test compares independent runs with one and four Rayon threads.

```sh
cargo test --locked -p g16fixtures --test measurement_key
shasum -a 256 g16fixtures/fixtures/measurement.vk
```

Only if the file is missing or you intend to replace it, regenerate it in
place and repeat the checks above.

```sh
cargo run --locked -p g16fixtures --example measurement_key
```

A key change invalidates the capacity projection. Repeat the measurements
and update the projection before relying on it.
