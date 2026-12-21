# Field costs, the Miller loop and BLS12-381 capacity

**The current projection exceeds the v5a wire-ID limit by 10.40 billion.**
Keep full BLS generation blocked. This is a planning estimate for the
five-input test key. The complete BLS verifier and its scratch trace have
yet to be measured.

## Reproduce the measurements

From the workspace root, use a 64-bit release build. The script runs
the 34 field replays serially, then counts the three-pair Miller loop
without replay. The largest replay vector takes 2.15 GiB for the BLS
square-root check. Exact replay of the loop alone would require
44.75 GiB plus working memory.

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
```

[fields.csv](fields.csv) records twelve matched operations on two curves,
ten BLS Fq12 operations and one BLS Miller loop. The original 34 field
rows are unchanged. Inputs specify the wire shape.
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

### Measured three-pair loop

`bls12-381-miller-loop` consumes 5,715 primary bits in A, prepared input,
C, B order. The point layouts include all four Z coordinates, unused for
these affine inputs. The embedded public key supplies all 68 prepared
lines for each of −γ and −δ. Every step also generates a variable line
for B. The three pairs share 63 squares and one final conjugation.
The slow release test checks both complete tables and compares the
4,572-bit Montgomery result with arkworks before final exponentiation.

Counts-only measured **11,863,235,109 source gates** and
**12,011,941,834 emitted gates**. The standalone loop's
12,011,947,551 IDs leave 5,167,921,633 free in v5a. Its maximum ID is
below the 80% warning threshold. Blank maximum fanout, scratch, zero-credit
and transient cells are unknown. The collector skips replay for this row.

### Run identity and calibration

Rust 1.91.0, macOS 26.4.1 arm64, 64 GiB RAM, locked ckt v0.4.0 at
`8d598f2`. The cold BN254 run used a local SSD with 1.33 TiB free.
The following identities use SHA-256.

| Input or executable | Digest |
|---|---|
| [Public measurement key](../../g16fixtures/fixtures/README.md) | `4c29bc1b0284bc4759060b8fd8075ce9f6f1e8be195e871db61f6fa330355687` |
| [BN254 configuration](../example_config/compile_time.json) | `4598a43489ad955a072490c236565be47bc23e522678b72c4ceb8ddfba74ff33` |
| 35-row sweep executable | `33120e59c8f36396ba374e59111f7598aeb903b2a35a229c244f86294d7f96c6` |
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
11,829,555,363. The 11,829,555,364 allocated IDs leave 5,350,313,820
free. Replay measured maximum gate fanout 1,170,433, leaving 15,606,782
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
| Both G1 subgroup checks | 2,100 | 2 | 0 | 0 | 3,904 | 2,018,928,604 |
| Standalone G2 subgroup check | 1,302 | 6 | 0 | 0 | 4,047 | 1,266,724,641 |
| Three-pair Miller loop (measured) | — | — | — | — | — | 12,011,941,834 |
| Final exponentiation (Fq12 calls below) | — | — | — | — | — | 7,303,433,843 |
| Hash, ranges and validity logic | 0 | 0 | 0 | 0 | 64 | 471,264 |
| Total | 3,894 | 23 | 5 | 7 | 8,597 | 27,574,564,531 |

The MSM total includes 234,141,264 emitted gates for selectors. The hash
includes 61,728. For source counts use 87,802,974 and 61,536 respectively.
Assume all selector results are consumed. The 36-byte BLAKE3 trace leaves
336 unused carries (7 × 8 × 6) and 256 unused compression bits. Discarding
bits 7 and 6 of digest byte 0 leaves 594 dead hash results in total.

The loop measurement replaces the entire previous estimate of
12,032,689,574 emitted gates, including all line generation, scaling
and Fq12 operations. The measurement is 20,747,740 gates lower than
the estimate. The remaining layers project 15,102,000,911 source gates
and 15,562,622,697 emitted gates.

### Estimated final exponentiation

| Fq12 target suffix | Emitted per call | Calls |
|---|---:|---:|
| `conjugate` | 38,394 | 9 |
| `inverse` | 131,607,251 | 1 |
| `mul` | 44,987,455 | 34 |
| `cyclotomic-square` | 17,725,723 | 316 |
| `frobenius-1` | 13,617,980 | 1 |
| `frobenius-2` | 13,480,564 | 2 |

The arkworks 0.5 BLS12 chain with five binary exp-by-x calls budgets
`5 × 5 + 9` products and `5 × 63 + 1` cyclotomic squares. The measured
inverse, three Frobenius maps and nine conjugations cover the rest of
that row. Remeasure final exponentiation once implemented.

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
- Budget Jacobian double and add as `7M + 14L` and `16M + 18L` over G1,
  `4S2 + 3M2 + 28L` and `4S2 + 12M2 + 36L` over G2. For each G1 check
  use 126 doubles, ten adds and `8M + C + 8L` for comparison and the
  endomorphism. For G2 use 63 doubles, five adds and `2C2 + S2 + 3M2 + 16L`
  for ψ and a projective comparison.
- With one folded scalar, 25 ten-bit windows and one five-bit window need
  25 adds. The complete bias add evaluates an add and a double. The
  selection trees cost `(25 × 1023 + 31) × 3 × 381` bit selectors, each
  three source gates and eight emitted (NAND, CIMP, NAND). Allow 64 L for
  hash, range and validity logic beyond the measured BLAKE3 trace.

## Limits and resource decisions

The model yields 26,965,236,020 source gates. The measured loop adds
`12,011,947,551 − 5,715 − 2 = 12,011,941,834` IDs after removing
its local inputs and constants. Allow one ID per emitted gate for the
remaining layers plus the BN254 verifier's observed allocation gap on
that portion. Round up `15,562,622,697 × 597,408 / 11,828,956,642` to
785,973 extra IDs. Count 1,824 primary bits and two constants once,
giving 27,575,352,330 projected IDs.

| Quantity | Inclusive maximum | 80% warning | Provisional demand and margin |
|---|---:|---:|---|
| v5a max ID | 17,179,869,183 | 13,743,895,347 | 27,575,352,329 exceeds by 10,395,483,146 |
| v5a gate credits | 16,777,215 | 13,421,772 | A low window bit has an estimated 1,755,648 selector reads, leaving 15,021,567 for that wire. Global maximum unknown. |
| Component credits | 65,535 | 52,428 | Unknown demand and margin. Measure metadata, root and execution credits separately. |
| v5c scratch slots | 4,294,967,295 | 3,435,973,836 | Scenario of 16,916,160 + D slots leaves 4,278,051,135 − D. Actual peak unknown. |

The selector estimate is `512 × 3 × 3 × 381` gate reads. After lowering,
NAND reads the control once and CIMP reads it twice. Simultaneous component
credits depend on child execution. Local maxima do not bound the full circuit.

Let D be the unknown number of dead Miller gate results when all 4,572
outputs are consumed. Outside the loop the model counts 16,821,735 dead
results including 594 from the hash, 1,826 pinned inputs/constants and
one final bit. Allow 92,598 transient slots for one variable triple at a
time, eight Fq12 registers, four six-limb points, 26 G1 windows and the
largest measured local transient peak, from Fq12 multiplication. This
gives `(6 + 8 × 12 + 4 × 6 + 26 × 3) × 381 + 14,874`. Scheduling and
unused flags could change this scenario. Measure D, peak scratch and
maximum fanout with exact replay on a suitably provisioned host.

| Estimated GiB | Fanout payload | v5a | v5c | Files and cache |
|---|---:|---:|---:|---:|
| BN254 from measured counts | 44.07 | 174.89 | 133.58 | 352.53 |
| BLS at projected counts | 102.73 | 407.68 | 311.38 | 821.79 |

For W IDs and G emitted gates, budget `4W` bytes of fanout, `109 + 4064 ×
ceil(G / 256)` bytes for v5a and `262144 × (2 + ceil(G / 21620))` for
v5c with one output. Disk includes both circuits, the retained fanout cache
and eight output-cache bytes. BLS sizes extrapolate current packing beyond
its supported range. A format change requires recalculation.

The BLS fanout payload exceeds the calibration host's RAM by 38.73 GiB.
Allow extra generation RAM for vector growth, metadata and buffers. RSS
can be lower than payload size on a host with memory compression. During
conversion the fanout cache stays on disk. At 64 bytes per live entry the
modeled BLS conversion map takes about 1.01 GiB plus `64 × D` bytes before
resizing, the free list and I/O buffers. Measure actual stage peaks separately.

The ID warning is already crossed. Circuit owners should measure reductions
against the roughly 38% cut needed to fit. Even the Miller and final rows
alone project 19.32 billion gates. In parallel, format owners should cost
wider IDs across packing, readers and writers. A wider v5a would still
require separate checks for credits and runner slots. Require measured
compliance on the actual configuration before writing or converting it.
