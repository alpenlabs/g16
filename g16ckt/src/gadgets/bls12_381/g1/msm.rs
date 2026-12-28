use ark_ec::CurveGroup;
use ark_ff::{AdditiveGroup, BigInteger, PrimeField, Zero};
use circuit_component_macro::bn_component;

use super::{Fq, G1Projective, NativeG1};
use crate::{
    CircuitContext, Gate, WireId,
    circuit::{FALSE_WIRE, FromWires, OffCircuitParam, WiresObject},
    component,
    gadgets::bls12_381::Fr,
};

const AFFINE_ENTRY_BITS: usize = 2 * Fq::N_BITS + 1;

// The table normalizes every nonzero entry to affine coordinates, so key on the
// canonical affine base (plus infinity flag) rather than arbitrary projective Z.
struct ConstantBase(NativeG1);

impl OffCircuitParam for ConstantBase {
    fn to_key_bytes(&self) -> Vec<u8> {
        let affine = self.0.into_affine();
        let mut bytes = Vec::with_capacity(1 + 2 * 48);
        bytes.push(u8::from(affine.infinity));
        if !affine.infinity {
            bytes.extend(affine.x.into_bigint().to_bytes_le());
            bytes.extend(affine.y.into_bigint().to_bytes_le());
        }
        bytes
    }
}

/// Expand a `w`-bit little-endian selector into `2^w` one-hot indicator wires.
#[bn_component(arity = "1usize << sel.len()")]
fn demux(circuit: &mut impl CircuitContext, sel: &[WireId]) -> Vec<WireId> {
    assert!(!sel.is_empty());
    let not_s0 = circuit.issue_wire();
    circuit.add_gate(Gate::not(sel[0], not_s0));
    let mut one_hot = vec![not_s0, sel[0]];

    for &s in &sel[1..] {
        let m = one_hot.len();
        let mut hi = Vec::with_capacity(m);
        let mut acc = s;
        for &e in &one_hot[..m - 1] {
            let h = circuit.issue_wire();
            circuit.add_gate(Gate::and(e, s, h));
            let next_acc = circuit.issue_wire();
            circuit.add_gate(Gate::xor(acc, h, next_acc));
            acc = next_acc;
            hi.push(h);
        }
        hi.push(acc);

        let mut next = Vec::with_capacity(2 * m);
        for (&e, &h) in one_hot.iter().zip(&hi) {
            let lo = circuit.issue_wire();
            circuit.add_gate(Gate::xor(e, h, lo));
            next.push(lo);
        }
        next.extend(hi);
        one_hot = next;
    }

    one_hot
}

impl G1Projective {
    // Select a native multiple of the shifted base as Montgomery affine (x, y)
    // plus an `is_zero` flag, using a shared one-hot demux and Four-Russians
    // 8-bit XOR blocks.
    fn select_multiple_affine(
        circuit: &mut impl CircuitContext,
        base: NativeG1,
        bits: &[WireId],
    ) -> (Fq, Fq, WireId) {
        let n = 1usize << bits.len();
        let mut proj_table = Vec::with_capacity(n);
        let mut multiple = NativeG1::ZERO;
        for _ in 0..n {
            proj_table.push(multiple);
            multiple += base;
        }
        let affine_table = NativeG1::normalize_batch(&proj_table);
        let table: Vec<[bool; AFFINE_ENTRY_BITS]> = affine_table
            .into_iter()
            .map(|p| {
                let mut row = [false; AFFINE_ENTRY_BITS];
                if p.infinity {
                    row[2 * Fq::N_BITS] = true;
                } else {
                    row[..Fq::N_BITS].copy_from_slice(&Fq::to_bits(Fq::as_montgomery(p.x)));
                    row[Fq::N_BITS..2 * Fq::N_BITS]
                        .copy_from_slice(&Fq::to_bits(Fq::as_montgomery(p.y)));
                }
                row
            })
            .collect();

        let one_hot = demux(circuit, bits);
        let mut acc: [Option<WireId>; AFFINE_ENTRY_BITS] = [None; AFFINE_ENTRY_BITS];

        // Stream one 8-bit block at a time so subset XOR temporaries recycle immediately.
        for blk_start in (0..n).step_by(8) {
            let blk_len = (n - blk_start).min(8);
            let max_mask = 1usize << blk_len;
            let mut needed = [false; 256];
            let mut masks = [0u8; AFFINE_ENTRY_BITS];

            for (i, mask_slot) in masks.iter_mut().enumerate() {
                let mut m = 0u8;
                for (b, row) in table[blk_start..blk_start + blk_len].iter().enumerate() {
                    if row[i] {
                        m |= 1u8 << b;
                    }
                }
                *mask_slot = m;
                if m != 0 {
                    needed[m as usize] = true;
                }
            }

            for m in (1..max_mask).rev() {
                if needed[m] && (m & (m - 1)) != 0 {
                    let lsb = m & m.wrapping_neg();
                    needed[m ^ lsb] = true;
                }
            }

            let mut block_xor: [Option<WireId>; 256] = [None; 256];
            for m in 1..max_mask {
                if !needed[m] {
                    continue;
                }
                let lsb = m & m.wrapping_neg();
                let bit_idx = lsb.trailing_zeros() as usize;
                let rest = m ^ lsb;
                if rest == 0 {
                    block_xor[m] = Some(one_hot[blk_start + bit_idx]);
                } else {
                    let prev = block_xor[rest].unwrap();
                    let out = circuit.issue_wire();
                    circuit.add_gate(Gate::xor(prev, one_hot[blk_start + bit_idx], out));
                    block_xor[m] = Some(out);
                }
            }

            for (acc_slot, &m) in acc.iter_mut().zip(&masks) {
                if m != 0 {
                    let w = block_xor[m as usize].unwrap();
                    *acc_slot = match *acc_slot {
                        None => Some(w),
                        Some(prev) => {
                            let out = circuit.issue_wire();
                            circuit.add_gate(Gate::xor(prev, w, out));
                            Some(out)
                        }
                    };
                }
            }
        }

        let selected: [WireId; AFFINE_ENTRY_BITS] = acc.map(|w| w.unwrap_or(FALSE_WIRE));
        let x = Fq::from_wires(&selected[..Fq::N_BITS]).unwrap();
        let y = Fq::from_wires(&selected[Fq::N_BITS..2 * Fq::N_BITS]).unwrap();
        let is_zero = selected[2 * Fq::N_BITS];
        (x, y, is_zero)
    }

    // Fixed-base windows summed sequentially via mixed Jacobian + affine addition.
    // At 255 bits the last selector has only five bits.
    #[component(offcircuit_args = "base")]
    fn scalar_mul_by_constant_base_montgomery(
        circuit: &mut impl CircuitContext,
        scalar: &Fr,
        base: &ConstantBase,
    ) -> Self {
        const WINDOW: usize = 10;
        let bits = scalar.to_wires_vec();
        let mut windows = bits.chunks(WINDOW);
        let mut shifted = base.0;
        let (x0, y0, z0_is_zero) =
            Self::select_multiple_affine(circuit, shifted, windows.next().unwrap());
        let zero = Fq::montgomery_constant(0u8.into());
        let one = Fq::montgomery_constant(1u8.into());
        let identity = Self {
            x: one.clone(),
            y: one.clone(),
            z: zero,
        };
        let mut sum = Self::select(
            circuit,
            &identity,
            &Self {
                x: x0,
                y: y0,
                z: one,
            },
            z0_is_zero,
        );
        for window in windows {
            for _ in 0..WINDOW {
                shifted.double_in_place();
            }
            let (bx, by, term_is_zero) = Self::select_multiple_affine(circuit, shifted, window);
            // Nonzero window values exceed the prefix, and their sum is below
            // the subgroup order for a canonical scalar. They cannot equal or cancel.
            let added = Self::add_mixed_montgomery(circuit, &sum, &bx, &by);
            sum = Self::select(circuit, &sum, &added, term_is_zero);
        }
        sum
    }

    /// Compute `bias + Σ scalars[i] · bases[i]` in Montgomery form.
    /// Supply trusted native subgroup points and canonical scalar wires.
    /// The result can be the identity. Verifier callers must check its Z.
    pub fn msm_with_constant_bases_montgomery(
        circuit: &mut impl CircuitContext,
        scalars: &[Fr],
        bases: &[NativeG1],
        bias: &NativeG1,
    ) -> Self {
        assert_eq!(scalars.len(), bases.len(), "one base per scalar required");
        let mut sum = Self {
            x: Fq::montgomery_constant(bias.x),
            y: Fq::montgomery_constant(bias.y),
            z: Fq::montgomery_constant(bias.z),
        };
        for (scalar, &base) in scalars.iter().zip(bases) {
            if base.is_zero() {
                continue;
            }
            let term =
                Self::scalar_mul_by_constant_base_montgomery(circuit, scalar, &ConstantBase(base));
            sum = Self::add_montgomery_complete(circuit, &sum, &term);
        }
        sum
    }
}
