# Field costs, pairing and BLS12-381 capacity

## SP1 odd-popcount verifier

To count the complete folded circuit, use a locked release build from the workspace root.

```sh
cargo run --locked --release -p g16gen -- measure --counts-only bls12-381-sp1 --allow-fixtures
```

The odd-popcount fixture uses one live public scalar. This count includes
the message hash, A/B/C decoders, typed verifier and final validity gates.
It replaces the entire projection below for this guest.

| Measured quantity | Count |
|---|---:|
| Primary inputs | 1,824 |
| Source gates | 26,947,582,797 |
| AND gates | 6,540,326,361 |
| XOR gates | 21,012,838,180 |
| Emitted gates | 27,553,164,541 |
| Normalized IDs, including the two constants | 27,553,166,367 |
| Highest ID and sole output | 27,553,166,366 |

The count leaves 41,166,310,369 IDs free in the 36-bit format. Using the
packing formulas below gives 426.61 GiB for v5a and 311.14 GiB for v5c.
Dense fanout alone would need 102.64 GiB of RAM. A separate bounded
preflight for this configuration measured 1,755,648 maximum gate credits,
2,167 maximum component credits and 27,861,384 peak scratch slots. It
took 3,371.5 seconds and 30.40 GiB peak RSS. The 76.98 GiB credit file
passed full readback. No circuit files were written. Each new generation
must repeat preflight and check the actual v5c scratch count.

The Rust 1.91.0 release run reported these BLAKE3 identities. The executable
hash can differ across builds.

| Input | BLAKE3 |
|---|---|
| Canonical compile-time JSON | `e558f072656ac2b7dc7d67704123db964df0b93db10d00ac875e0a858cfb4b53` |
| Canonical runtime JSON for M | `573bbba64077fd3b5f37b68dc4683a8e1c481adcb837d7a78463b388d365e3a8` |
| Preflight executable | `b1910175265e71ebf8306735b1fb5eb9259b9873943e8eac0bca7297ecddb0c3` |
| Counts-only executable | `3e0e829bf3278ae20b043dca9c6a830fc661711f941fd698ac0f0e3b46fb5a87` |

Use a separate command for all twelve long streaming checks. They
cover both valid proofs, both cross-pairings, an even message, negated
A, B and C, invalid G2 padding, G1 and G2 nonmembers and a synthetic
case where the pairing holds but the prepared input is the identity.

```sh
cargo test --locked --release -p g16gen --bin g16gen circuit_args::bls12_381::tests::stream:: -- --ignored
```

To tune concurrency for available CPU and RAM, append `--test-threads=N` with a positive integer.

## Historical projection

**The five-input projection fits the 36-bit v5a wire-ID range.**
It leaves 41.16 billion IDs free. Gate credits, component credits and
scratch usage still need verification on the complete configuration.
Keep full generation for this configuration blocked until those checks pass.

## Reproduce the measurements

From the workspace root, use a 64-bit release build. The script runs
the 34 field replays serially, then counts five larger circuits without
replay. The largest field replay vector takes 2.15 GiB for the BLS
square-root check. Exact replay of the full pairing alone would require
71.96 GiB plus working memory.

```sh
cargo build --locked --release -p g16gen
bin="${CARGO_TARGET_DIR:-target}/release/g16gen"
csv=$(mktemp)
python3 g16gen/measurements/collect.py "$bin" > "$csv"
diff -u g16gen/measurements/fields.csv "$csv"
"$bin" measure --counts-only g16gen/example_config/compile_time.json
cargo test --locked --release -p g16gen --all-targets --all-features
cargo test --locked --release -p g16ckt --lib --all-features -- --ignored --exact \
  gadgets::bls12_381::pairing::tests::signed_multi_miller_loop_matches_arkworks
cargo test --locked --release -p g16ckt --lib --all-features -- --ignored --exact \
  gadgets::bls12_381::pairing::tests::final_exponentiation_matches_arkworks
```

[fields.csv](fields.csv) records twelve matched operations on two curves,
ten BLS Fq12 operations, three pairing targets and two subgroup checks.
The original 35 rows are unchanged. Inputs specify the wire shape.
Products, squares, inverses and roots use circuit Montgomery residues.
`sqrt` includes a square and equality test on both curves. Its only terminal
output is the validity bit since the square reads the candidate. The release
test `inverse_counts_match_streaming_execution` inverted Montgomery 7 on
both curves. The raw results matched arkworks and the source counts matched
the two Fq inverse rows.

`mul-gamma` and `mul-delta` measure the Montgomery product by the real
component of the first prepared line's c1 coefficient for −γ and −δ.
These are samples of the x-coordinate scaling cost. `key_source_blake3`
identifies the embedded BN configuration or BLS key. Changing the key
invalidates this projection. Rebuild before remeasuring.

Each `bls12-381-fq12-` target returns 4,572 wires. The checked inverse
includes the validity check and denominator selection. Only the inverse is
terminal. Cyclotomic squaring assumes a cyclotomic operand. For
`mul-by-014`, the accumulator precedes the three Fq2 coefficients in slot
order. The `-gamma` and `-delta` variants fix c0 to the **whole** first
prepared coefficient for −γ or −δ, converted to Montgomery form. Both c1
and c4 are already scaled variable inputs. Budget scaling separately.

`zero_credit_outputs` counts pinned gate results, including terminal gate
outputs. The collector checks distinct output IDs and their input aliases.
Conjugation passes through the leading 2,286 inputs. Frobenius powers 1
and 2 pass through 381 and 762 respectively. All other outputs are terminal
gate results.

`peak_transient_slots` counts the maximum simultaneously live gate results
with future reads. These peaks can occur before the last pinned allocation.
`peak_scratch_slots` measures their actual combined peak including primary
inputs and two constants. `max_fanout` excludes constants and primary inputs.

### Measured pairing and subgroup checks

`bls12-381-miller-loop` consumes 5,715 primary bits in A, prepared input,
C, B order. The point layouts include all four Z coordinates, unused for
these affine inputs. The embedded public key supplies all 68 prepared
lines for each of −γ and −δ. Every step also generates a variable line
for B. The three pairs share 63 squares and one final conjugation.
The slow release test checks both complete tables and compares the
4,572-bit Montgomery result with arkworks before and after final
exponentiation.

`bls12-381-final-exponentiation` takes one Fq12 input. The combined
`bls12-381-pairing` feeds the three-pair Miller result directly into
that operation. Each returns the 4,572 result bits. The nonzero flag
already feeds the safe selector. The eventual verifier must also require
this flag when checking the result. These targets exclude point validation
and the comparison with the prepared key.

`bls12-381-g1-subgroup` and `bls12-381-g2-subgroup` each return one
membership bit on an affine point assumed on-curve. The standalone
measurements include X, Y and Z inputs. Use two G1 checks and one G2 check.

| Counts-only target suffix | Source gates | Emitted gates | Standalone IDs | v5a ID margin |
|---|---:|---:|---:|---:|
| `miller-loop` | 11,863,235,109 | 12,011,941,834 | 12,011,947,551 | 56,707,529,185 |
| `final-exponentiation` | 7,142,820,911 | 7,303,436,891 | 7,303,441,465 | 61,416,035,271 |
| `pairing` | 19,006,056,020 | 19,315,378,725 | 19,315,384,442 | 49,404,092,294 |
| `g1-subgroup` | 998,379,440 | 1,005,274,424 | 1,005,275,569 | 67,714,201,167 |
| `g2-subgroup` | 1,247,027,574 | 1,259,719,459 | 1,259,721,747 | 67,459,754,989 |

The collector checks that the pairing's source, AND and XOR counts equal
the sums of the loop and final-exponentiation counts. It also checks the
key digest and removes the local Fq12 inputs and two shared constants
when comparing IDs. The margins use the 36-bit v5a layout. Blank maximum
fanout, scratch, zero-credit and transient cells remain unknown for all five rows.

### Run identity and calibration

The original measurements used the older 34-bit v5a layout, Rust 1.91.0,
macOS 26.4.1 arm64, 64 GiB RAM and ckt v0.4.0 at
`8d598f2`. The cold BN254 run used a local SSD with 1.33 TiB free.
The following identities use SHA-256.

| Input or executable | Digest |
|---|---|
| [Public measurement key](../../g16fixtures/fixtures/README.md) | `4c29bc1b0284bc4759060b8fd8075ce9f6f1e8be195e871db61f6fa330355687` |
| [BN254 configuration](../example_config/compile_time.json) | `4598a43489ad955a072490c236565be47bc23e522678b72c4ceb8ddfba74ff33` |
| 39-row sweep executable | `d130cc97edabb1187a82b6aeb4a69b821bf180bbbb899641c52e3493ba5abf4b` |
| Prior 35-row executable | `33120e59c8f36396ba374e59111f7598aeb903b2a35a229c244f86294d7f96c6` |
| Prior 34-row executable | `ac4911072b495e2c8c13864190dc7da32415d0aea5be3e5809c2d2d1aa007663` |
| BN254 calibration executable before adding Fq12 targets | `eef0386017e838e12b27627c1cef8032245a9fbd1603fe9524951b028be85035` |
| `lvl` | `2c375c86eb05e769aa8ba3dff73a8ae713759f32b6d11df6a2bbccc50d212030` |

The BN254 doubling test checked 2,031 source gates, 1,269 ANDs, 2,792 XORs,
4,317 IDs, fanout 762, output order and the translated checksum. The pinned
`prealloc` reported the same 768 slots as replay. A separate trace with a
duplicate read and dead output also agreed.

For the production BN254 configuration, run `measure --counts-only`,
`measure --exact` and `generate` with the same release executable and
absolute configuration path. Use a fresh directory without caches. Then
run `lvl prealloc g16.ckt g16.v5c`. Allow space for both files and caches.

| Local BN254 stage | Elapsed seconds | Peak RSS in bytes |
|---|---:|---:|
| Counts only | 117.10 | 389,627,904 |
| Independent streaming source tally | 196.24 | 376,815,616 |
| Exact replay | 2,892.47 | 33,563,443,200 |
| Cold generation | 1,439.61 | 27,933,655,040 |
| `lvl prealloc` | 2,713.33 | 5,112,168,448 |

Both measurement modes agreed on **11,247,959,321 source gates**.
An independent `CircuitBuilder::streaming_execute` of
`groth16_verify_compressed_over_raw_public_input` with compile-time
placeholders confirmed `gate_count.total_gate_count()`. The old
11,174,708,821 monitor figure is a historical source count. The source
difference of 73,250,500 is unresolved. Lowering added 580,997,321 gates.

The v5a header confirmed 1,312 primary bits (288 message and 1,024 proof),
the expected memo and 11,828,956,642 emitted gates (2,956,113,401 AND
and 8,872,843,241 XOR). `CircuitReaderV5a::outputs()` returned one ID,
11,829,555,363. The 11,829,555,364 allocated IDs left 5,350,313,820
free in that layout. Replay measured maximum gate fanout 1,170,433, leaving 15,606,782
credits. Component credits remain unknown.

The v5c header matched the counts and memo. Its `scratch_space` matched
replay exactly at **65,110,537 slots**, leaving 4,229,856,758 slots below
the runner limit. The final AND wrote v5a ID 11,829,555,363 with zero
credits. The corresponding v5c gate wrote slot 1,606, the single output
reported by `ReaderV5c::outputs()`.

The pinned readers verified both BLAKE3 format checksums. This calibration
checks sizing and file structure for this BN254 configuration. It did not
execute the generated circuits on proof inputs.

| File | Bytes | Whole-file SHA-256 |
|---|---:|---|
| `g16.ckt` (v5a) | 187,784,687,277 | `e37b1fd8b4263aa6ff2885fac6ee8154ce3238b53f827df8a8065bb39d662443` |
| `g16.v5c` | 143,427,633,152 | `a865094b2011e4f9cc92d4a77530e50c6ef36ee6f076919917c2b3c878090beb` |

## Provisional BLS model

Multiply the call counts by the BLS rows in the CSV. M is an Fq multiply
or square, C the mean of the two Fq constant products, I an inverse, R a
checked root and L a subtraction used as a proxy for light arithmetic,
small selections and comparisons. Apply the same weights to source and
emitted gates. For dead results in the replayed rows use
`zero_credit_outputs − outputs + passed-through inputs` per call.

| Layer | M | C | I | R | L | Emitted gates |
|---|---:|---:|---:|---:|---:|---:|
| Unit price | 948,582 | 962,354 | 44,705,658 | 575,790,417 | 6,399 | |
| Decode A, B, C | 16 | 12 | 1 | 7 | 38 | 4,102,207,299 |
| Curve equations | 26 | 3 | 0 | 0 | 42 | 27,818,952 |
| Normalize A, B, C and prepared input | 27 | 0 | 4 | 0 | 20 | 204,562,326 |
| Folded MSM, table and bias | 423 | 0 | 0 | 0 | 482 | 638,475,768 |
| Two G1 subgroup checks (measured) | — | — | — | — | — | 2,010,548,848 |
| G2 subgroup check (measured) | — | — | — | — | — | 1,259,719,459 |
| Composed pairing (measured) | — | — | — | — | — | 19,315,378,725 |
| Hash, ranges and validity logic | 0 | 0 | 0 | 0 | 64 | 471,264 |
| Total | 492 | 15 | 5 | 7 | 646 | 27,559,182,641 |

The MSM total includes 234,141,264 emitted gates for selectors. The hash
includes 61,728. For source counts use 87,802,974 and 61,536 respectively.
Assume all selector results are consumed. The 36-byte BLAKE3 trace leaves
336 unused carries (7 × 8 × 6) and 256 unused compression bits. Discarding
bits 7 and 6 of digest byte 0 leaves 594 dead hash results in total.

Use the full pairing row once. Its individual Miller loop and final
exponentiation rows serve as cross-checks. Together with the three
subgroup checks this accounts for 22,249,842,474 measured source gates
and 22,585,647,032 emitted gates. The remaining layers project
4,703,398,613 source gates and 4,973,535,609 emitted gates.

The measured final exponentiation adds 3,048 emitted gates to the
previous estimate for the safe 381-bit selector (`381 × 8`). The two
G1 checks together cost 8,379,756 fewer gates than estimated and G2
costs 7,005,182 fewer. That reduces the projection by 15,381,890 gates.

### Remaining call assumptions

Use Fq2 proxies `M2 = 3M + 5L`, `S2 = 2M + 3L`, `C2 = 3C + 4L` and
`I2 = I + 4M + 2L` for product, square, constant product and inverse.

- Decode budgets four M for the G1 cubes and `S2 + M2` for the G2 cube.
  The general G2 root adds three M for norm and recovery, one I and three
  R. The real-only path adds two R. Both paths square their candidate
  (`2S2` total), bringing the estimate from 14 to 16 M. Add two G1 roots,
  twelve C for encoding and sign conversions and 24 L for remaining logic.
- Recheck curve equations with `2(6M + 4L) + 4S2 + 2M2 + C2 + 8L` and
  normalize using `3(I + 4M) + I2 + S2 + 3M2`. Reject a final prepared
  identity even if the pairing succeeds.
- Budget Jacobian double and add in the G1 MSM as `7M + 14L` and
  `16M + 18L`.
- With one folded scalar, 25 ten-bit windows and one five-bit window need
  25 adds. The complete bias add evaluates an add and a double. The
  selection trees cost `(25 × 1023 + 31) × 3 × 381` bit selectors, each
  three source gates and eight emitted (NAND, CIMP, NAND). Allow 64 L for
  hash, range and validity logic beyond the measured BLAKE3 trace,
  including the final pairing comparison and nonzero check.

## Limits and resource decisions

The model yields 26,953,241,087 source gates. Each measured pairing and
subgroup row uses one ID per emitted gate after subtracting its primary
inputs and two constants. Count 22,585,647,032 IDs for these gates. Allow
one ID per emitted gate for the other layers plus the BN254 verifier's
observed allocation gap on that portion. Round up
`4,973,535,609 × 597,408 / 11,828,956,642` to 251,183 extra IDs.
Count 1,824 primary bits and two constants once, giving 27,559,435,650
projected IDs.

| Quantity | Inclusive maximum | 80% warning | Provisional demand and margin |
|---|---:|---:|---|
| v5a max ID | 68,719,476,735 | 54,975,581,388 | 27,559,435,649 leaves 41,160,041,086 |
| v5a gate credits | 16,777,215 | 13,421,772 | A low window bit has an estimated 1,755,648 selector reads, leaving 15,021,567 for that wire. Global maximum unknown. |
| Component credits | 65,535 | 52,428 | Unknown demand and margin. Measure metadata, root and execution credits separately. |
| v5c scratch slots | 4,294,967,295 | 3,435,973,836 | Scenario of 6,177,182 + D slots leaves 4,288,790,113 − D. Actual peak unknown. |

The selector estimate is `512 × 3 × 3 × 381` gate reads. After lowering,
NAND reads the control once and CIMP reads it twice. Simultaneous component
credits depend on child execution. Local maxima do not bound the full circuit.

Let D be the unknown number of dead gate results in the pairing, two G1
checks and one G2 check, assuming all terminal outputs are consumed.
Outside these circuits the model counts 6,082,757 dead results, including
594 from the hash. Add 1,826 pinned inputs and constants plus one final
output bit separately.
Allow 92,598 transient slots for one variable triple at a
time, eight Fq12 registers, four six-limb points, 26 G1 windows and the
largest measured local transient peak, from Fq12 multiplication. This
gives `(6 + 8 × 12 + 4 × 6 + 26 × 3) × 381 + 14,874`. Scheduling and
unused flags could change this scenario. Measure D, peak scratch and
maximum fanout with exact replay on a suitably provisioned host.

| Estimated GiB | Fanout payload | v5a | v5c | Files and cache |
|---|---:|---:|---:|---:|
| BN254 from measured counts | 44.07 | 183.15 | 133.58 | 360.80 |
| BLS at projected counts | 102.67 | 426.71 | 311.21 | 840.58 |

For W IDs and G emitted gates, budget `4W` bytes of fanout, `109 + 4256 ×
ceil(G / 256)` bytes for v5a and `262144 × (2 + ceil(G / 21620))` for
v5c with one output. Disk includes both circuits, the retained fanout cache
and eight output-cache bytes. Both rows use 36-bit packing. The historical
BN254 file above used 34-bit packing.

The BLS fanout payload exceeds the calibration host's RAM by 38.67 GiB.
Allow extra generation RAM for vector growth, metadata and buffers. RSS
can be lower than payload size on a host with memory compression. During
conversion the fanout cache stays on disk. At 64 bytes per live entry the
modeled BLS conversion map takes about 0.37 GiB plus `64 × D` bytes before
resizing, the free list and I/O buffers. Measure actual stage peaks separately.

Require measured compliance on the actual configuration before writing
or converting it. The wire-ID check alone cannot establish that gate
credits, component credits or runner scratch slots fit.
