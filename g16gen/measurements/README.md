# Base-field costs and BLS12-381 capacity

**The current projection exceeds the v5a wire-ID limit by 10.53 billion.**
Keep full BLS generation blocked. This is a planning estimate for the
five-input test key. The complete BLS verifier and its scratch trace have
yet to be measured.

## Reproduce the measurements

From the workspace root, use a 64-bit release build. The script runs one
exact replay at a time. The largest fanout vector takes 2.15 GiB for the
BLS square-root check. Allow extra memory for metadata and buffers.

```sh
cargo build --locked --release -p g16gen
bin="${CARGO_TARGET_DIR:-target}/release/g16gen"
csv=$(mktemp)
python3 g16gen/measurements/collect.py "$bin" > "$csv"
diff -u g16gen/measurements/fields.csv "$csv"
"$bin" measure --counts-only g16gen/example_config/compile_time.json
cargo test --locked --release -p g16gen --all-targets --all-features
```

[fields.csv](fields.csv) records two curves and twelve matched operations.
Two release sweeps agreed byte for byte. Inputs specify the wire shape.
Products, squares, inverses and roots use circuit Montgomery residues.
`sqrt` includes a square and equality test on both curves. Its only terminal
output is the validity bit since the square reads the candidate. The release
test `inverse_counts_match_streaming_execution` inverted Montgomery 7 on both curves. The raw results
matched arkworks and the source counts matched the two inverse rows.

`mul-gamma` and `mul-delta` measure the Montgomery product by the real
component of the first prepared line's c1 coefficient for −γ and −δ.
These are samples of the x-coordinate scaling cost. `key_source_blake3`
identifies the embedded BN configuration or BLS key. Changing the key
invalidates this projection. Rebuild before remeasuring.

`zero_credit_outputs` counts gate results that remain pinned, including the
declared outputs. All CSV outputs are distinct terminal gate results.
`peak_transient_slots` counts the maximum simultaneously live gate results
with future reads. These peaks can occur before the last pinned allocation.
`peak_scratch_slots` measures their actual combined peak including primary
inputs and two constants. `max_fanout` excludes constants and primary inputs.

### Run identity and calibration

Rust 1.91.0, macOS 26.4.1 arm64, 64 GiB RAM, approximately 116 GiB free
disk, locked ckt v0.4.0 at `8d598f2`. The following identities use SHA-256.

| Input or executable | Digest |
|---|---|
| [Public measurement key](../../g16fixtures/fixtures/README.md) | `4c29bc1b0284bc4759060b8fd8075ce9f6f1e8be195e871db61f6fa330355687` |
| [BN254 configuration](../example_config/compile_time.json) | `4598a43489ad955a072490c236565be47bc23e522678b72c4ceb8ddfba74ff33` |
| Primitive sweep executable | `eef0386017e838e12b27627c1cef8032245a9fbd1603fe9524951b028be85035` |
| BN254 verifier executable at `40ea196` | `ed862a4d07ded33a2da09aaa75ee3ace2df9133fdaec66cf032f2e1c9e207067` |

The BN254 doubling test checked 2,031 source gates, 1,269 ANDs, 2,792 XORs,
4,317 IDs, fanout 762, output order and the translated checksum. The pinned
`prealloc` reported the same 768 slots as replay. A separate trace with a
duplicate read and dead output also agreed.

The production BN254 configuration ran **counts only** in an empty directory
in 120 s including throttling, with 379 MB peak RSS. It wrote no files.
For 1,312 inputs it used 11,247,959,321 source gates and 11,828,956,642
emitted gates (2,956,113,401 AND and 8,872,843,241 XOR). The single
output was ID 11,829,555,363, leaving 5,350,313,820 IDs free. The old
11,174,708,821 monitor figure is a historical source count. The source
difference of 73,250,500 is unresolved. Lowering added 580,997,321 gates.

**Large-host calibration remains open.** On a machine with room for the
BN254 budgets below plus working space, use the same release binary and
absolute configuration path in a fresh directory. Run `measure --exact`,
then `generate` with cold caches and `lvl prealloc g16.ckt g16.v5c`.
Compare the source count with the execution context's
`gate_count.total_gate_count()`, emitted count with the v5a header's
`total_gates()`, output IDs with `CircuitReaderV5a::outputs()` and peak
slots with v5c `scratch_space`. Record both file digests and stage peak
RSS. Investigate any difference before relying on replay for a full run.

## Provisional BLS model

Use the BLS rows as unit prices. M is a multiply or square, C the mean
of the two sampled constant products, I an inverse, R a checked root,
L a subtraction used as a proxy for light arithmetic and D a division
by six. L also budgets small selections and comparisons. The prices below
are emitted gates. Apply the same call counts to source gates and to
`zero_credit_outputs − outputs` for the pinned dead-result estimate.

| Layer | M | C | I | R | L | D | Estimated emitted gates |
|---|---:|---:|---:|---:|---:|---:|---:|
| Unit price | 948,582 | 962,354 | 44,705,658 | 575,790,417 | 6,399 | 15,256 | |
| Decode A, B, C | 14 | 12 | 1 | 7 | 35 | 0 | 4,100,290,938 |
| Curve equations | 26 | 3 | 0 | 0 | 42 | 0 | 27,818,952 |
| Normalize A, B, C and prepared input | 27 | 0 | 4 | 0 | 20 | 0 | 204,562,326 |
| Folded MSM, table and bias | 423 | 0 | 0 | 0 | 482 | 0 | 638,475,768 |
| Both G1 subgroup checks | 2,100 | 2 | 0 | 0 | 3,904 | 0 | 2,018,928,604 |
| Standalone G2 subgroup check | 1,302 | 6 | 0 | 0 | 4,047 | 0 | 1,266,724,641 |
| Three-pair Miller loop | 9,994 | 2,365 | 0 | 0 | 51,484 | 756 | 12,097,075,370 |
| Final exponentiation | 7,307 | 63 | 1 | 0 | 47,932 | 624 | 7,352,859,246 |
| Hash, ranges and validity logic | 0 | 0 | 0 | 0 | 64 | 0 | 471,264 |
| Total | 21,193 | 2,451 | 6 | 7 | 108,010 | 1,380 | 27,707,207,109 |

Multiply each row by the unit prices, then add 234,141,264 emitted gates
for the MSM selectors and 61,728 for the hash. For source counts, use
87,802,974 selector gates and 61,536 hash gates. Assume all selector
results are consumed. The hash leaves 336 unused carries (7 × 8 × 6)
and 256 unused compression bits. The provisional mask discards bits 7 and 6
of digest byte 0, leaving 594 dead hash results in total.

### Call assumptions

- Decode uses one R for each G1 point. The general G2 path budgets three
  R for the norm and two candidate branches, and one I. The real-only
  path budgets two R. Both paths execute. Allow twelve C for encoding and
  sign conversions. Recheck the curve equations and normalize all four
  points. Reject a final prepared identity even if the pairing succeeds.
- Budget a Jacobian double as four squares and three products, and an add
  as four squares and twelve products over the coordinate field. For each
  G1 check use two chains of 63 doubles and 5 adds plus comparisons and the
  endomorphism. For G2 use one such chain over Fq2, two constant Fq2
  products for ψ and a projective comparison.
- With one folded scalar, 25 ten-bit windows and one five-bit window need
  25 adds. The complete bias add evaluates an add and a double. The
  selection trees cost `(25 × 1023 + 31) × 3 × 381` bit selectors, each
  three source gates and eight emitted (NAND, CIMP, NAND). The hash row
  adds 61,536 source and 61,728 emitted gates from a 36-byte BLAKE3
  streaming check. Its 64 L allowance covers remaining flags and ranges.
- Model Fq2 multiplication as `3M + 5L`, square as `2M + 3L`, constant
  product as `3C + 4L`. Follow the existing five-product Fq6 method with
  88 L and six D, then use three Fq6 products for Fq12 multiplication and
  two for squaring. A cyclotomic square uses six Fq2 products plus 80 L.
- Share 63 Fq12 squares across three pairs. Prepare 63 doubles and 5 adds
  in circuit for B only. Each variable line uses 13 Fq2 products and four
  M for scaling. Each constant line replaces four of the 13 with constant
  Fq2 products and scales with four C. Count 68 variable and 136 constant
  lines, a final conjugation and no BN tail.
- Use the arkworks 0.5 BLS12 chain with one Fq12 inverse, 34 dense
  multiplications, 316 cyclotomic squares, three Frobenius maps and nine
  conjugations. Five binary exp-by-x calls contribute 25 of the products
  and 315 of the squares. Replace each layer's estimates with actual counts
  as the tower, pairing and complete verifier become available.

## Limits and resource decisions

The model yields 27,063,788,659 source gates. Every BLS primitive used one
normalized ID per emitted gate in addition to its inputs and constants.
The BN254 verifier allocated 597,408 extra IDs. Allow for this gap at the
same rate, rounding up to 1,399,321 extra IDs. Count 1,824 primary bits
and two constants once, giving 27,708,608,256 projected IDs.

| Quantity | Inclusive maximum | 80% warning | Provisional demand and margin |
|---|---:|---:|---|
| v5a max ID | 17,179,869,183 | 13,743,895,347 | 27,708,608,255 exceeds by 10,528,739,072 |
| v5a gate credits | 16,777,215 | 13,421,772 | A low window bit has an estimated 1,755,648 selector reads, leaving 15,021,567 for that wire. Global maximum unknown. |
| Component credits | 65,535 | 52,428 | Unknown demand and margin. Measure metadata, root and execution credits separately. |
| v5c scratch slots | 4,294,967,295 | 3,435,973,836 | Scenario of 28,092,740 slots leaves 4,266,874,555. Actual peak unknown. |

The selector estimate is `512 × 3 × 3 × 381` gate reads. After lowering,
NAND reads the control once and CIMP reads it twice. Simultaneous component
credits depend on child execution. Local maxima do not bound the full circuit.
The scratch scenario counts 27,856,971 pinned dead results (27,856,377 from
field calls and 594 from the hash), 1,826 pinned inputs/constants and one final bit.
Allow 233,942 transient slots for 68 triples of six limbs, eight Fq12
registers, four six-limb points, 26 G1 windows and 3,056 local temporaries.
This assumes all intermediate field outputs get consumed. Scheduling,
unused flags and additional retained data can change the peak.

| Estimated GiB | Fanout payload | v5a | v5c | Files and cache |
|---|---:|---:|---:|---:|
| BN254 from measured counts | 44.07 | 174.89 | 133.58 | 352.53 |
| BLS at projected counts | 103.22 | 409.64 | 312.88 | 825.75 |

For W IDs and G emitted gates, budget `4W` bytes of fanout, `109 + 4064 ×
ceil(G / 256)` bytes for v5a and `262144 × (2 + ceil(G / 21620))` for
v5c with one output. Disk includes both circuits, the retained fanout cache
and eight output-cache bytes. BLS sizes extrapolate current packing beyond
its supported range. A format change requires recalculation.

Allow extra generation RAM for vector growth, metadata and buffers. During
conversion the fanout cache stays on disk. At 64 bytes per live entry the
modeled BLS conversion map alone takes about 1.67 GiB, before resizing,
the free list and I/O buffers. Measure actual stage peaks separately.

The ID warning is already crossed. Circuit owners should measure reductions
against the roughly 38% cut needed to fit. Even the Miller and final rows
alone project 19.45 billion gates. In parallel, format owners should cost
wider IDs across packing, readers and writers. A wider v5a would still
require separate checks for credits and runner slots. Require measured
compliance on the actual configuration before writing or converting it.
