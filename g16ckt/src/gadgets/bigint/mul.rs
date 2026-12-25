use std::collections::BTreeMap;

use circuit_component_macro::bn_component;
use tracing::{debug, trace};

use super::{
    BigIntWires, BigUint, add,
    bitheap::{
        BitHeap, HeapBit, add_full_bits, add_mod2n_bits, cond_neg_mod2n, div_2k_plus_1_exact,
        hb_not, heap_add_sub_mod2n, sub_with_borrow_bits,
    },
};
use crate::{CircuitContext, Gate, GateType, WireId, circuit::FALSE_WIRE, gadgets::basic};

/// Optimal Karatsuba vs Naive cutoff for `mul` (minimizing AND gates).
const fn is_use_karatsuba(len: usize) -> bool {
    len == 14 || len >= 16
}

/// Pre-computed Karatsuba vs Naive algorithm decisions for legacy `square_karatsuba`.
const fn is_use_karatsuba_sq(len: usize) -> bool {
    len >= 22
}

/// Toom-Cook 4-way thresholds for `mul` and `square`.
const TOOM4_MUL_THRESHOLD: usize = 160;
const TOOM4_SQ_THRESHOLD: usize = 160;

fn extend_with_zero<C: CircuitContext>(_circuit: &mut C, bits: &mut Vec<WireId>) {
    bits.push(FALSE_WIRE);
}

fn ripple_carry<C: CircuitContext>(
    circuit: &mut C,
    bits: &mut [WireId],
    mut carry: WireId,
) -> WireId {
    for bit in bits.iter_mut() {
        let (sum, next_carry) = basic::half_adder(circuit, *bit, carry);
        *bit = sum;
        carry = next_carry;
    }
    carry
}

fn add_into<C: CircuitContext>(circuit: &mut C, acc: &mut [WireId], term: &[WireId]) {
    let n = term.len();
    let sum = add::add(
        circuit,
        &BigIntWires {
            bits: acc[..n].to_vec(),
        },
        &BigIntWires {
            bits: term.to_vec(),
        },
    );
    acc[..n].copy_from_slice(&sum.bits[..n]);
    let carry = sum.bits[n];
    if n < acc.len() {
        let _ = ripple_carry(circuit, &mut acc[n..], carry);
    }
}

#[bn_component(arity = "a.len() * 2")]
pub fn mul_naive<C: CircuitContext>(
    circuit: &mut C,
    a: &BigIntWires,
    b: &BigIntWires,
) -> BigIntWires {
    assert_eq!(a.len(), b.len());
    let len = a.len();

    let mut result_bits = vec![FALSE_WIRE; len * 2];

    for (i, &current_bit) in b.iter().enumerate() {
        let mut partial = Vec::with_capacity(len);
        for &a_bit in a.iter() {
            let wire = circuit.issue_wire();
            circuit.add_gate(Gate::new(GateType::And, a_bit, current_bit, wire));
            partial.push(wire);
        }

        if i == 0 {
            result_bits[..len].copy_from_slice(&partial);
        } else {
            let addition_result = add::add(
                circuit,
                &BigIntWires {
                    bits: result_bits[i..i + len].to_vec(),
                },
                &BigIntWires { bits: partial },
            );
            result_bits[i..i + len + 1].copy_from_slice(&addition_result.bits);
        }
    }

    BigIntWires { bits: result_bits }
}

#[bn_component(arity = "a.len() * 2")]
pub fn mul_karatsuba<C: CircuitContext>(
    circuit: &mut C,
    a: &BigIntWires,
    b: &BigIntWires,
) -> BigIntWires {
    assert_eq!(a.len(), b.len());
    let len = a.len();

    if len < 5 {
        return mul_naive(circuit, a, b);
    }

    let len_0 = len / 2;
    let len_1 = len.div_ceil(2);

    let (a_0, a_1) = (*a).clone().split_at(len_0);
    let (b_0, b_1) = (*b).clone().split_at(len_0);

    // Use optimal algorithm choice for recursive calls
    debug!(
        "  Computing sq_0: len_0={}, use_karatsuba={}",
        len_0,
        is_use_karatsuba(len_0)
    );

    let sq_0 = if is_use_karatsuba(len_0) {
        mul_karatsuba(circuit, &a_0, &b_0)
    } else {
        mul_naive(circuit, &a_0, &b_0)
    };

    trace!(
        "  sq_0 result (first 8): {:?}",
        &sq_0.bits[0..sq_0.bits.len().min(8)]
    );

    debug!(
        "  Computing sq_1: len_1={}, use_karatsuba={}",
        len_1,
        is_use_karatsuba(len_1)
    );

    let sq_1 = if is_use_karatsuba(len_1) {
        mul_karatsuba(circuit, &a_1, &b_1)
    } else {
        mul_naive(circuit, &a_1, &b_1)
    };

    trace!(
        "  sq_1 result (first 8): {:?}",
        &sq_1.bits[0..sq_1.bits.len().min(8)]
    );

    let mut extended_a_0 = a_0.bits.clone();
    let mut extended_b_0 = b_0.bits.clone();
    if len_0 < len_1 {
        extend_with_zero(circuit, &mut extended_a_0);
        extend_with_zero(circuit, &mut extended_b_0);
    }

    let sum_a = add::add(circuit, &BigIntWires { bits: extended_a_0 }, &a_1);
    let sum_b = add::add(circuit, &BigIntWires { bits: extended_b_0 }, &b_1);

    // Use optimal algorithm choice for sum multiplication
    let sum_mul = if is_use_karatsuba(sum_a.len()) {
        mul_karatsuba(circuit, &sum_a, &sum_b)
    } else {
        mul_naive(circuit, &sum_a, &sum_b)
    };

    // Only the low len + 1 bits of cross_term = sum_mul - (sq_0 + sq_1) are nonzero.
    let cross_len = len + 1;
    let mut sq_sum_bits = sq_1.bits[..cross_len.min(sq_1.len())].to_vec();
    sq_sum_bits.resize(cross_len, FALSE_WIRE);
    add_into(circuit, &mut sq_sum_bits, &sq_0.bits);

    let cross_term = add::sub_without_borrow(
        circuit,
        &BigIntWires {
            bits: sum_mul.bits[..cross_len].to_vec(),
        },
        &BigIntWires { bits: sq_sum_bits },
    );

    // Place sq_0 and sq_1 directly (disjoint ranges), then add cross_term once at len_0.
    let mut result_bits = Vec::with_capacity(len * 2);
    result_bits.extend_from_slice(&sq_0.bits);
    result_bits.extend_from_slice(&sq_1.bits);
    add_into(circuit, &mut result_bits[len_0..], &cross_term.bits);

    BigIntWires { bits: result_bits }
}

struct Toom4Eval {
    p0: Vec<WireId>,
    p1: Vec<WireId>,
    pm1_abs: Vec<WireId>,
    neg_m1: WireId,
    p2: Vec<WireId>,
    pm2_abs: Vec<WireId>,
    neg_m2: WireId,
    ph: Vec<WireId>,
    pinf: Vec<WireId>,
}

/// Evaluate 4-limb polynomial `(a0, a1, a2, a3)` at `{0, +1, -1, +2, -2, +1/2, inf}`.
fn toom4_eval<C: CircuitContext>(ctx: &mut C, a: &[WireId], k: usize) -> Toom4Eval {
    let mut limbs_hb = [
        vec![HeapBit::Zero; k],
        vec![HeapBit::Zero; k],
        vec![HeapBit::Zero; k],
        vec![HeapBit::Zero; k],
    ];
    for (li, limb) in limbs_hb.iter_mut().enumerate() {
        for (i, slot) in limb.iter_mut().enumerate() {
            let idx = li * k + i;
            if idx < a.len() {
                *slot = HeapBit::Wire(a[idx]);
            }
        }
    }
    let [a0_hb, a1_hb, a2_hb, a3_hb] = limbs_hb;
    let a0: Vec<WireId> = a0_hb.iter().map(|b| b.to_wire()).collect();
    let w_inf = a.len() - 3 * k;
    let a3: Vec<WireId> = a3_hb[..w_inf].iter().map(|b| b.to_wire()).collect();

    let mut p_even = add_full_bits(ctx, &a0_hb, &a2_hb);
    p_even.resize(k + 1, HeapBit::Zero);
    let mut p_odd = add_full_bits(ctx, &a1_hb, &a3_hb);
    p_odd.resize(k + 1, HeapBit::Zero);

    let mut p1: Vec<WireId> = add_full_bits(ctx, &p_even, &p_odd)
        .into_iter()
        .map(HeapBit::to_wire)
        .collect();
    p1.resize(k + 2, FALSE_WIRE);

    let (d1, neg_m1_hb) = sub_with_borrow_bits(ctx, &p_even, &p_odd);
    let d1_w: Vec<WireId> = d1.into_iter().map(HeapBit::to_wire).collect();
    let neg_m1 = neg_m1_hb.to_wire();
    let pm1_abs = cond_neg_mod2n(ctx, neg_m1, &d1_w, k + 1);

    let mut h2e = BitHeap::unbounded();
    h2e.push_heap_bits(&a0_hb, 0);
    h2e.push_heap_bits(&a2_hb, 2);
    let mut p2_even: Vec<HeapBit> = h2e.compress(ctx).into_iter().map(HeapBit::Wire).collect();
    p2_even.resize(k + 4, HeapBit::Zero);

    let mut h2o = BitHeap::unbounded();
    h2o.push_heap_bits(&a1_hb, 1);
    h2o.push_heap_bits(&a3_hb, 3);
    let mut p2_odd: Vec<HeapBit> = h2o.compress(ctx).into_iter().map(HeapBit::Wire).collect();
    p2_odd.resize(k + 4, HeapBit::Zero);

    let mut p2: Vec<WireId> = add_full_bits(ctx, &p2_even, &p2_odd)
        .into_iter()
        .map(HeapBit::to_wire)
        .collect();
    p2.resize(k + 4, FALSE_WIRE);

    let (d2, neg_m2_hb) = sub_with_borrow_bits(ctx, &p2_even, &p2_odd);
    let d2_w: Vec<WireId> = d2.into_iter().map(HeapBit::to_wire).collect();
    let neg_m2 = neg_m2_hb.to_wire();
    let pm2_abs = cond_neg_mod2n(ctx, neg_m2, &d2_w, k + 4);

    let mut hh = BitHeap::unbounded();
    hh.push_heap_bits(&a0_hb, 3);
    hh.push_heap_bits(&a1_hb, 2);
    hh.push_heap_bits(&a2_hb, 1);
    hh.push_heap_bits(&a3_hb, 0);
    let mut ph = hh.compress(ctx);
    ph.resize(k + 4, FALSE_WIRE);

    Toom4Eval {
        p0: a0,
        p1,
        pm1_abs,
        neg_m1,
        p2,
        pm2_abs,
        neg_m2,
        ph,
        pinf: a3,
    }
}

/// Bodrato exact non-negative interpolation for Toom-Cook 4-way (only div3, div5, shifts).
fn toom4_interp<C: CircuitContext>(
    ctx: &mut C,
    k: usize,
    n: usize,
    vals: [&[WireId]; 7],
) -> Vec<WireId> {
    let [v0, v1, vm1_tc, v2, vm2_tc, vh, vinf] = vals;
    let e1_2 = heap_add_sub_mod2n(ctx, 2 * k + 6, &[(v1, 0), (vm1_tc, 0)], &[]);
    let e1 = &e1_2[1..];
    let e2_2 = heap_add_sub_mod2n(ctx, 2 * k + 10, &[(v2, 0), (vm2_tc, 0)], &[]);
    let e2 = &e2_2[1..];

    let a_even = heap_add_sub_mod2n(ctx, 2 * k + 3, &[(e1, 0)], &[(v0, 0), (vinf, 0)]);
    let b_even_4 = heap_add_sub_mod2n(ctx, 2 * k + 8, &[(e2, 0)], &[(v0, 0), (vinf, 6)]);
    let b_even = &b_even_4[2..];

    let three_c4 = heap_add_sub_mod2n(ctx, 2 * k + 4, &[(b_even, 0)], &[(&a_even, 0)]);
    let c4 = div_2k_plus_1_exact(ctx, &three_c4, 2 * k + 2, 1);
    let c2 = heap_add_sub_mod2n(ctx, 2 * k + 2, &[(&a_even, 0)], &[(&c4, 0)]);

    let o1_2 = heap_add_sub_mod2n(ctx, 2 * k + 6, &[(v1, 0)], &[(vm1_tc, 0)]);
    let o1 = &o1_2[1..];
    let o2_4 = heap_add_sub_mod2n(ctx, 2 * k + 10, &[(v2, 0)], &[(vm2_tc, 0)]);
    let o2 = &o2_4[2..];

    let oh_2 = heap_add_sub_mod2n(
        ctx,
        2 * k + 8,
        &[(vh, 0)],
        &[(v0, 6), (&c2, 4), (&c4, 2), (vinf, 0)],
    );
    let oh = &oh_2[1..];

    let three_d1 = heap_add_sub_mod2n(ctx, 2 * k + 6, &[(o2, 0)], &[(o1, 0)]);
    let d1 = div_2k_plus_1_exact(ctx, &three_d1, 2 * k + 4, 1);

    let three_d2 = heap_add_sub_mod2n(ctx, 2 * k + 8, &[(o1, 4)], &[(oh, 0)]);
    let d2 = div_2k_plus_1_exact(ctx, &three_d2, 2 * k + 5, 1);

    let three_c3 = heap_add_sub_mod2n(ctx, 2 * k + 4, &[(&d2, 0)], &[(&d1, 0)]);
    let c3 = div_2k_plus_1_exact(ctx, &three_c3, 2 * k + 2, 1);

    let five_c5 = heap_add_sub_mod2n(ctx, 2 * k + 4, &[(&d1, 0)], &[(&c3, 0)]);
    let c5 = div_2k_plus_1_exact(ctx, &five_c5, 2 * k + 1, 2);

    let c1 = heap_add_sub_mod2n(ctx, 2 * k + 1, &[(o1, 0)], &[(&c3, 0), (&c5, 0)]);

    let mut out_heap = BitHeap::unbounded();
    out_heap.push_wires(v0, 0);
    out_heap.push_wires(&c1, k);
    out_heap.push_wires(&c2, 2 * k);
    out_heap.push_wires(&c3, 3 * k);
    out_heap.push_wires(&c4, 4 * k);
    out_heap.push_wires(&c5, 5 * k);
    out_heap.push_wires(vinf, 6 * k);
    let mut res = out_heap.compress(ctx);
    res.resize(2 * n, FALSE_WIRE);
    res
}

#[bn_component(arity = "a.len() * 2")]
pub fn mul_toom4<C: CircuitContext>(
    circuit: &mut C,
    a: &BigIntWires,
    b: &BigIntWires,
) -> BigIntWires {
    let n = a.len();
    assert_eq!(n, b.len());
    let k = n.div_ceil(4);
    let ea = toom4_eval(circuit, &a.bits, k);
    let eb = toom4_eval(circuit, &b.bits, k);

    let v0 = mul(
        circuit,
        &BigIntWires { bits: ea.p0 },
        &BigIntWires { bits: eb.p0 },
    )
    .bits;
    let v1 = mul(
        circuit,
        &BigIntWires { bits: ea.p1 },
        &BigIntWires { bits: eb.p1 },
    )
    .bits;
    let vm1_abs = mul(
        circuit,
        &BigIntWires { bits: ea.pm1_abs },
        &BigIntWires { bits: eb.pm1_abs },
    )
    .bits;
    let v2 = mul(
        circuit,
        &BigIntWires { bits: ea.p2 },
        &BigIntWires { bits: eb.p2 },
    )
    .bits;
    let vm2_abs = mul(
        circuit,
        &BigIntWires { bits: ea.pm2_abs },
        &BigIntWires { bits: eb.pm2_abs },
    )
    .bits;
    let vh = mul(
        circuit,
        &BigIntWires { bits: ea.ph },
        &BigIntWires { bits: eb.ph },
    )
    .bits;
    let vinf = mul(
        circuit,
        &BigIntWires { bits: ea.pinf },
        &BigIntWires { bits: eb.pinf },
    )
    .bits;

    let neg_m1 = circuit.issue_wire();
    circuit.add_gate(Gate::xor(ea.neg_m1, eb.neg_m1, neg_m1));
    let vm1_tc = cond_neg_mod2n(circuit, neg_m1, &vm1_abs, 2 * k + 6);
    let neg_m2 = circuit.issue_wire();
    circuit.add_gate(Gate::xor(ea.neg_m2, eb.neg_m2, neg_m2));
    let vm2_tc = cond_neg_mod2n(circuit, neg_m2, &vm2_abs, 2 * k + 10);
    BigIntWires {
        bits: toom4_interp(circuit, k, n, [&v0, &v1, &vm1_tc, &v2, &vm2_tc, &vh, &vinf]),
    }
}

#[bn_component(arity = "a.len() * 2")]
pub fn square_toom4<C: CircuitContext>(circuit: &mut C, a: &BigIntWires) -> BigIntWires {
    let n = a.len();
    let k = n.div_ceil(4);
    let ea = toom4_eval(circuit, &a.bits, k);

    let v0 = square(circuit, &BigIntWires { bits: ea.p0 }).bits;
    let v1 = square(circuit, &BigIntWires { bits: ea.p1 }).bits;
    let vm1 = square(circuit, &BigIntWires { bits: ea.pm1_abs }).bits;
    let v2 = square(circuit, &BigIntWires { bits: ea.p2 }).bits;
    let vm2 = square(circuit, &BigIntWires { bits: ea.pm2_abs }).bits;
    let vh = square(circuit, &BigIntWires { bits: ea.ph }).bits;
    let vinf = square(circuit, &BigIntWires { bits: ea.pinf }).bits;

    BigIntWires {
        bits: toom4_interp(circuit, k, n, [&v0, &v1, &vm1, &v2, &vm2, &vh, &vinf]),
    }
}

pub fn mul<C: CircuitContext>(circuit: &mut C, a: &BigIntWires, b: &BigIntWires) -> BigIntWires {
    assert_eq!(a.len(), b.len());
    let len = a.len();
    assert!(
        len <= 4000,
        "Bit length {len} exceeds maximum supported 4000",
    );
    if len >= TOOM4_MUL_THRESHOLD {
        mul_toom4(circuit, a, b)
    } else if is_use_karatsuba(len) {
        mul_karatsuba(circuit, a, b)
    } else {
        mul_naive(circuit, a, b)
    }
}

#[bn_component(arity = "a.len() * 2")]
pub fn square_naive<C: CircuitContext>(circuit: &mut C, a: &BigIntWires) -> BigIntWires {
    let len = a.len();
    if len == 1 {
        return BigIntWires {
            bits: vec![a.bits[0], FALSE_WIRE],
        };
    }

    // Accumulate cross = sum_{0 <= i < j < len} a_i * a_j * 2^(i+j).
    // At step i, partial terms span [2*i + 1 .. len + i - 1], and bit len + i
    // has never been written before step i, so the carry lands there directly.
    let mut cross = vec![FALSE_WIRE; len * 2 - 1];
    for i in 0..len - 1 {
        let a_i = a.bits[i];
        let m = len - 1 - i;
        let mut row = Vec::with_capacity(m);
        for &a_j in &a.bits[i + 1..len] {
            let wire = circuit.issue_wire();
            circuit.add_gate(Gate::new(GateType::And, a_i, a_j, wire));
            row.push(wire);
        }
        let start = 2 * i + 1;
        if i == 0 {
            cross[start..start + m].copy_from_slice(&row);
        } else {
            let sum = add::add(
                circuit,
                &BigIntWires {
                    bits: cross[start..start + m].to_vec(),
                },
                &BigIntWires { bits: row },
            );
            cross[start..start + m + 1].copy_from_slice(&sum.bits);
        }
    }

    // Shift cross left by 1 (2 * cross sits at bits 2..2*len) and add diagonal a_i at bit 2*i.
    let mut result_bits = Vec::with_capacity(len * 2);
    result_bits.push(a.bits[0]);
    result_bits.push(FALSE_WIRE);
    let (sum0, mut carry) = basic::half_adder(circuit, cross[1], a.bits[1]);
    result_bits.push(sum0);
    for i in 2..len {
        let (odd_sum, odd_carry) = basic::half_adder(circuit, cross[2 * i - 2], carry);
        result_bits.push(odd_sum);
        let (even_sum, even_carry) =
            basic::full_adder(circuit, cross[2 * i - 1], a.bits[i], odd_carry);
        result_bits.push(even_sum);
        carry = even_carry;
    }
    let (last_sum, _) = basic::half_adder(circuit, cross[2 * len - 2], carry);
    result_bits.push(last_sum);

    BigIntWires { bits: result_bits }
}

#[bn_component(arity = "a.len() * 2")]
pub fn square_karatsuba<C: CircuitContext>(circuit: &mut C, a: &BigIntWires) -> BigIntWires {
    let len = a.len();
    if len < 5 {
        return square_naive(circuit, a);
    }

    let len_0 = len / 2;
    let len_1 = len.div_ceil(2);
    let (a_0, a_1) = a.clone().split_at(len_0);

    let sq_0 = square(circuit, &a_0);
    let sq_1 = square(circuit, &a_1);

    let mut extended_a_0 = a_0.bits.clone();
    if len_0 < len_1 {
        extend_with_zero(circuit, &mut extended_a_0);
    }
    let sum_a = add::add(circuit, &BigIntWires { bits: extended_a_0 }, &a_1);
    let sum_sq = square(circuit, &sum_a);

    // cross_term = (a_0 + a_1)^2 - (a_0^2 + a_1^2) fits strictly in len + 1 bits.
    let cross_len = len + 1;
    let mut sq_sum_bits = sq_1.bits[..cross_len.min(sq_1.len())].to_vec();
    sq_sum_bits.resize(cross_len, FALSE_WIRE);
    add_into(circuit, &mut sq_sum_bits, &sq_0.bits);

    let cross_term = add::sub_without_borrow(
        circuit,
        &BigIntWires {
            bits: sum_sq.bits[..cross_len].to_vec(),
        },
        &BigIntWires { bits: sq_sum_bits },
    );

    let mut result_bits = Vec::with_capacity(len * 2);
    result_bits.extend_from_slice(&sq_0.bits);
    result_bits.extend_from_slice(&sq_1.bits);
    add_into(circuit, &mut result_bits[len_0..], &cross_term.bits);

    BigIntWires { bits: result_bits }
}

pub fn square<C: CircuitContext>(circuit: &mut C, a: &BigIntWires) -> BigIntWires {
    let len = a.len();
    assert!(
        len <= 4000,
        "Bit length {len} exceeds maximum supported 4000",
    );
    if len >= TOOM4_SQ_THRESHOLD {
        square_toom4(circuit, a)
    } else if is_use_karatsuba_sq(len) {
        square_karatsuba(circuit, a)
    } else {
        square_naive(circuit, a)
    }
}

/// Decompose `c` into signed 2-NAF terms `(shift, sign)` sorted by ascending `shift`.
pub(crate) fn compute_naf(c: &BigUint) -> Vec<(usize, i8)> {
    let mut u = c.clone();
    let mut terms = Vec::new();
    let mut shift = 0usize;
    while u != BigUint::ZERO {
        if u.bit(0) {
            let low2 = u.iter_u64_digits().next().unwrap_or(0) & 3;
            if low2 == 1 {
                terms.push((shift, 1i8));
                u -= BigUint::from(1u8);
            } else {
                terms.push((shift, -1i8));
                u += BigUint::from(1u8);
            }
        }
        u >>= 1;
        shift += 1;
    }
    terms
}

/// Compute `(a * c) mod 2^width` via deterministic Lefèvre greedy signed-pair CSE
/// over 2-NAF, accumulating all remaining signed terms into a single `BitHeap::mod2n`.
///
/// Every extracted CSE sub-expression is strictly non-negative, and negative terms
/// enter the heap in two's complement with a single precomputed `corr mod 2^width`.
/// For `mul_by_constant` (`width = 2 * len`), `a * c < 2^(2 * len)`, so the modular
/// result equals the exact `2 * len`-bit product even when intermediate terms wrap.
fn mul_by_constant_cse<C: CircuitContext>(
    circuit: &mut C,
    a: &BigIntWires,
    c: &BigUint,
    width: usize,
) -> BigIntWires {
    let mut terms: Vec<(usize, i8, usize)> = compute_naf(c)
        .into_iter()
        .filter(|&(shift, _)| shift < width)
        .map(|(shift, sign)| (shift, sign, 0usize))
        .collect();
    if terms.is_empty() {
        return BigIntWires {
            bits: vec![FALSE_WIRE; width],
        };
    }

    let term_w = |pos: usize| -> f64 { (width.saturating_sub(pos) as f64) / (width as f64) };

    // Each created var: (v1, v2, delta, mode)
    // mode 0: (v2 << delta) + v1
    // mode 1: (v2 << delta) - v1   (guaranteed >= 0)
    // mode 2: v1 - (v2 << delta)   (guaranteed >= 0)
    let mut mults: Vec<BigUint> = vec![BigUint::from(1u8)];
    let mut defs: Vec<(usize, usize, usize, u8)> = Vec::new();
    let mut min_pos_used: Vec<usize> = vec![0];

    loop {
        type PairKey = (usize, usize, usize, i8);
        type PairList = Vec<(usize, usize)>;
        let mut cands: BTreeMap<PairKey, PairList> = BTreeMap::new();
        let n = terms.len();
        for i in 0..n {
            let (p1, s1, v1) = terms[i];
            for (j, &(p2, s2, v2)) in terms.iter().enumerate().skip(i + 1) {
                let delta = p2 - p1;
                if delta > 32 {
                    break;
                }
                if delta == 0 {
                    continue;
                }
                cands
                    .entry((v1, v2, delta, s1 * s2))
                    .or_default()
                    .push((i, j));
            }
        }
        let mut best_gain = 0.05f64;
        let mut best_key = (0, 0, 0, 0i8);
        let mut best_chosen: Vec<(usize, usize)> = Vec::new();
        for (key, pairs) in cands {
            let mut used = vec![false; n];
            let mut chosen = Vec::new();
            for (i, j) in pairs {
                if !used[i] && !used[j] {
                    used[i] = true;
                    used[j] = true;
                    chosen.push((i, j));
                }
            }
            if chosen.len() < 2 {
                continue;
            }
            let saved: f64 = chosen.iter().map(|&(_, j)| term_w(terms[j].0)).sum();
            let create_cost: f64 = chosen
                .iter()
                .map(|&(i, _)| term_w(terms[i].0))
                .fold(0.0f64, f64::max);
            let gain = saved - create_cost;
            if gain > best_gain {
                best_gain = gain;
                best_key = key;
                best_chosen = chosen;
            }
        }
        if best_chosen.is_empty() {
            break;
        }
        let (v1, v2, delta, rsign) = best_key;
        let m1 = &mults[v1];
        let m2s = &mults[v2] << delta;
        let (new_mult, mode, flip_sign) = if rsign > 0 {
            (&m2s + m1, 0u8, false)
        } else if m2s >= *m1 {
            (&m2s - m1, 1u8, false)
        } else {
            (m1 - &m2s, 2u8, true)
        };
        let new_vid = mults.len();
        mults.push(new_mult);
        defs.push((v1, v2, delta, mode));
        let mp = best_chosen
            .iter()
            .map(|&(i, _)| terms[i].0)
            .min()
            .unwrap_or(0);
        min_pos_used.push(mp);

        let mut used = vec![false; n];
        let mut next_terms = Vec::with_capacity(n - best_chosen.len());
        for (i, j) in best_chosen {
            used[i] = true;
            used[j] = true;
            let (p1, s1, _) = terms[i];
            let s_new = if flip_sign { s1 } else { terms[j].1 };
            next_terms.push((p1, s_new, new_vid));
        }
        for (idx, &t) in terms.iter().enumerate() {
            if !used[idx] {
                next_terms.push(t);
            }
        }
        next_terms.sort_unstable_by_key(|t| t.0);
        terms = next_terms;
    }

    let mut vars: Vec<Vec<HeapBit>> = Vec::with_capacity(mults.len());
    let base_len = a.len().min(width);
    vars.push(
        a.bits[..base_len]
            .iter()
            .copied()
            .map(HeapBit::Wire)
            .collect(),
    );
    for (idx, &(v1, v2, delta, mode)) in defs.iter().enumerate() {
        let vid = idx + 1;
        let cap = width.saturating_sub(min_pos_used[vid]);
        let a_w = &vars[v1];
        let mut b_sh = vec![HeapBit::Zero; delta];
        b_sh.extend_from_slice(&vars[v2]);
        let w = (a_w.len().max(b_sh.len()) + usize::from(mode == 0)).min(cap);
        let mut ae = a_w.clone();
        ae.resize(w, HeapBit::Zero);
        b_sh.resize(w, HeapBit::Zero);
        let res = match mode {
            0 => {
                if w == cap {
                    add_mod2n_bits(circuit, &ae, &b_sh)
                } else {
                    let mut s = add_full_bits(circuit, &ae, &b_sh);
                    s.truncate(cap);
                    s
                }
            }
            1 => sub_with_borrow_bits(circuit, &b_sh, &ae).0,
            2 => sub_with_borrow_bits(circuit, &ae, &b_sh).0,
            _ => unreachable!(),
        };
        vars.push(res);
    }

    let mut heap = BitHeap::mod2n(width);
    let modulus = BigUint::from(1u8) << width;
    let mut corr = BigUint::ZERO;
    for (shift, s, vid) in terms {
        let m = &vars[vid];
        if shift >= width {
            continue;
        }
        if s > 0 {
            heap.push_heap_bits(m, shift);
        } else {
            let avail = m.len().min(width - shift);
            for (i, &b) in m.iter().enumerate().take(avail) {
                heap.push(shift + i, hb_not(circuit, b));
            }
            corr += BigUint::from(1u8) << shift;
            if shift + avail < width {
                corr += &modulus - (BigUint::from(1u8) << (shift + avail));
            }
        }
    }
    corr %= &modulus;
    heap.push_const_biguint(&corr, 0);
    let mut bits = heap.compress(circuit);
    bits.resize(width, FALSE_WIRE);
    BigIntWires { bits }
}

#[bn_component(arity = "a.len() * 2", offcircuit_args = "c")]
pub fn mul_by_constant<C: CircuitContext>(
    circuit: &mut C,
    a: &BigIntWires,
    c: &BigUint,
) -> BigIntWires {
    let len = a.len();
    assert!(
        c.bits() as usize <= len,
        "constant must fit into `len` bits"
    );
    mul_by_constant_cse(circuit, a, c, len * 2)
}

#[bn_component(arity = "power", offcircuit_args = "c,power")]
pub fn mul_by_constant_modulo_power_two<C: CircuitContext>(
    circuit: &mut C,
    a: &BigIntWires,
    c: &BigUint,
    power: usize,
) -> BigIntWires {
    let len = a.len();
    assert!(power < 2 * len, "power must be < 2*len");
    assert!(
        c.bits() as usize <= len,
        "constant must fit into `len` bits"
    );
    let mask = (BigUint::from(1u8) << power) - 1u8;
    let c_mod = c & mask;
    mul_by_constant_cse(circuit, a, &c_mod, power)
}

#[cfg(test)]
mod tests {
    use std::{array, collections::HashMap};

    use test_log::test;

    use super::*;
    use crate::{
        circuit::{
            CircuitBuilder, CircuitInput, EncodeInput, StreamingResult, WiresObject,
            modes::{CircuitMode, Execute, ExecuteMode},
        },
        gadgets::bigint::bits_from_biguint_with_len,
    };

    struct Input<const N: usize> {
        len: usize,
        bns: [BigUint; N],
    }

    impl<const N: usize> Input<N> {
        fn new(n_bits: usize, bns: [u64; N]) -> Self {
            Self {
                len: n_bits,
                bns: bns.map(BigUint::from),
            }
        }
    }

    impl<const N: usize> CircuitInput for Input<N> {
        type WireRepr = [BigIntWires; N];

        fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Self::WireRepr {
            array::from_fn(|_| BigIntWires::new(&mut issue, self.len))
        }

        fn collect_wire_ids(repr: &Self::WireRepr) -> Vec<WireId> {
            repr.iter().flat_map(|a| a.iter().copied()).collect()
        }
    }

    impl<const N: usize, M: CircuitMode<WireValue = bool>> EncodeInput<M> for Input<N> {
        fn encode(&self, repr: &Self::WireRepr, cache: &mut M) {
            self.bns.iter().zip(repr.iter()).for_each(|(bn, bn_wires)| {
                let bits = bits_from_biguint_with_len(bn, self.len).unwrap();
                bn_wires.iter().zip(bits).for_each(|(w, b)| {
                    cache.feed_wire(*w, b);
                });
            });
        }
    }

    fn test_mul_operation(
        n_bits: usize,
        a_val: u64,
        b_val: u64,
        expected: u128,
        operation: impl Fn(&mut Execute, &BigIntWires, &BigIntWires) -> BigIntWires,
    ) {
        debug!(
            "test_mul_operation: {} * {} = {} (n_bits={})",
            a_val, b_val, expected, n_bits
        );

        let input = Input::new(n_bits, [a_val, b_val]);

        let StreamingResult {
            output_value: output_wires,
            output_wires_ids,
            ..
        }: crate::circuit::StreamingResult<ExecuteMode, _, Vec<bool>> =
            CircuitBuilder::streaming_execute(input, 10_000, |root, input| {
                let [a, b] = input;
                trace!("Input A wire IDs: {:?}", &a.bits);
                trace!("Input B wire IDs: {:?}", &b.bits);

                let result = operation(root, a, b);

                debug!(
                    "Result wire IDs (first 16): {:?}",
                    &result.bits[0..result.bits.len().min(16)]
                );
                // ARITY CHECK: Verify that mul operations return n_bits * 2 wires
                assert_eq!(
                    result.bits.len(),
                    n_bits * 2,
                    "Arity check failed: expected {} wires, got {}",
                    n_bits * 2,
                    result.bits.len()
                );

                result.to_wires_vec()
            });

        let actual_fn = output_wires_ids
            .iter()
            .zip(output_wires.iter())
            .map(|(w, v)| (*w, *v))
            .collect::<HashMap<WireId, bool>>();

        let res = BigIntWires {
            bits: output_wires_ids,
        };

        let expected_big = BigUint::from(expected);
        let expected_fn = res.get_wire_bits_fn(&expected_big).unwrap();

        let actual = res.to_bitmask(|w| actual_fn.get(&w).copied().unwrap());
        let expected = res.to_bitmask(|w| expected_fn(w).unwrap());

        debug!("Expected bitmask: {}", expected);
        debug!("Actual bitmask:   {}", actual);

        // Log individual wire values for debugging
        for (i, wire_id) in res.bits.iter().enumerate().take(16) {
            let actual_val = actual_fn.get(wire_id).copied().unwrap_or(false);
            let expected_val = expected_fn(*wire_id).unwrap_or(false);
            trace!(
                "Wire[{}] (ID: {:?}): actual={}, expected={}",
                i, wire_id, actual_val, expected_val
            );
        }

        assert_eq!(expected, actual);
    }

    struct SingleInput {
        len: usize,
        bn: BigUint,
    }

    impl SingleInput {
        fn new(n_bits: usize, bn: u64) -> Self {
            Self {
                len: n_bits,
                bn: BigUint::from(bn),
            }
        }
    }

    impl CircuitInput for SingleInput {
        type WireRepr = BigIntWires;

        fn allocate(&self, issue: impl FnMut() -> WireId) -> Self::WireRepr {
            BigIntWires::new(issue, self.len)
        }

        fn collect_wire_ids(repr: &Self::WireRepr) -> Vec<WireId> {
            repr.iter().copied().collect()
        }
    }

    impl<M: CircuitMode<WireValue = bool>> EncodeInput<M> for SingleInput {
        fn encode(&self, repr: &Self::WireRepr, cache: &mut M) {
            let bits = bits_from_biguint_with_len(&self.bn, self.len).unwrap();
            repr.iter().zip(bits).for_each(|(w, b)| {
                cache.feed_wire(*w, b);
            });
        }
    }

    fn test_mul_by_constant_operation(
        n_bits: usize,
        a_val: u64,
        c_val: u64,
        expected: u128,
        operation: impl Fn(&mut Execute, &BigIntWires, &BigUint) -> BigIntWires,
    ) {
        let input = SingleInput::new(n_bits, a_val);
        let c_big = BigUint::from(c_val);

        let StreamingResult {
            output_value: output_wires,
            output_wires_ids,
            ..
        }: crate::circuit::StreamingResult<ExecuteMode, _, Vec<bool>> =
            CircuitBuilder::streaming_execute(input, 10_000, |root, a| {
                let result = operation(root, a, &c_big);
                result.to_wires_vec()
            });

        let actual_fn = output_wires_ids
            .iter()
            .zip(output_wires.iter())
            .map(|(w, v)| (*w, *v))
            .collect::<HashMap<WireId, bool>>();

        let res = BigIntWires {
            bits: output_wires_ids,
        };

        let expected_big = BigUint::from(expected);
        let expected_fn = res.get_wire_bits_fn(&expected_big).unwrap();

        let actual = res.to_bitmask(|w| actual_fn.get(&w).copied().unwrap());
        let expected = res.to_bitmask(|w| expected_fn(w).unwrap());

        debug!("Expected bitmask: {}", expected);
        debug!("Actual bitmask:   {}", actual);

        // Log individual wire values for debugging
        for (i, wire_id) in res.bits.iter().enumerate().take(16) {
            let actual_val = actual_fn.get(wire_id).copied().unwrap_or(false);
            let expected_val = expected_fn(*wire_id).unwrap_or(false);
            trace!(
                "Wire[{}] (ID: {:?}): actual={}, expected={}",
                i, wire_id, actual_val, expected_val
            );
        }

        assert_eq!(expected, actual);
    }

    const NUM_BITS: usize = 8;

    // Basic multiplication tests
    #[test]
    fn test_mul_naive_basic() {
        test_mul_operation(100, 5, 3, 15, mul_naive);
    }

    #[test]
    fn test_mul_naive_larger() {
        test_mul_operation(NUM_BITS, 15, 17, 255, mul_naive);
    }

    #[test]
    fn test_mul_naive_zero() {
        test_mul_operation(NUM_BITS, 0, 42, 0, mul_naive);
        test_mul_operation(NUM_BITS, 42, 0, 0, mul_naive);
    }

    #[test]
    fn test_mul_naive_one() {
        test_mul_operation(NUM_BITS, 1, 42, 42, mul_naive);
        test_mul_operation(NUM_BITS, 42, 1, 42, mul_naive);
    }

    #[test]
    fn test_mul_naive_max_values() {
        // Test with maximum values for given bit size
        let max_val = (1u64 << NUM_BITS) - 1; // 255 for 8 bits
        test_mul_operation(NUM_BITS, max_val, 1, max_val as u128, |c, a, b| {
            mul_naive(c, a, b)
        });
        test_mul_operation(
            NUM_BITS,
            max_val,
            max_val,
            (max_val as u128) * (max_val as u128),
            mul_naive,
        );
    }

    #[test]
    fn test_mul_naive_powers_of_two() {
        test_mul_operation(NUM_BITS, 2, 2, 4, mul_naive);
        test_mul_operation(NUM_BITS, 4, 4, 16, mul_naive);
        test_mul_operation(NUM_BITS, 8, 8, 64, mul_naive);
        test_mul_operation(NUM_BITS, 16, 16, 256, mul_naive);
    }

    #[test]
    fn test_mul_naive_commutative() {
        // Test that a * b == b * a
        let test_cases = [(5, 7), (13, 19), (1, 255), (17, 23)];
        for (a, b) in test_cases {
            test_mul_operation(NUM_BITS, a, b, (a as u128) * (b as u128), |c, x, y| {
                mul_naive(c, x, y)
            });
            test_mul_operation(NUM_BITS, b, a, (a as u128) * (b as u128), |c, x, y| {
                mul_naive(c, x, y)
            });
        }
    }

    // Karatsuba multiplication tests
    #[test]
    fn test_mul_karatsuba_basic() {
        test_mul_operation(NUM_BITS, 5, 5, 25, mul_karatsuba);
    }

    #[test]
    fn test_mul_karatsuba_larger() {
        test_mul_operation(NUM_BITS, 15, 17, 255, mul_karatsuba);
    }

    #[test]
    fn test_mul_karatsuba_zero() {
        test_mul_operation(NUM_BITS, 0, 42, 0, mul_karatsuba);
        test_mul_operation(NUM_BITS, 42, 0, 0, mul_karatsuba);
    }

    #[test]
    fn test_mul_karatsuba_one() {
        test_mul_operation(NUM_BITS, 1, 42, 42, mul_karatsuba);
        test_mul_operation(NUM_BITS, 42, 1, 42, mul_karatsuba);
    }

    #[test]
    fn test_mul_karatsuba_minimal() {
        // Minimal size that triggers Karatsuba (needs >= 5 bits)
        test_mul_operation(5, 1, 1, 1, mul_karatsuba);
        test_mul_operation(5, 1, 2, 2, mul_karatsuba);
        test_mul_operation(6, 1, 3, 3, mul_karatsuba);
        test_mul_operation(8, 1, 42, 42, mul_karatsuba);
    }

    #[test]
    fn test_mul_karatsuba_max_values() {
        let max_val = (1u64 << NUM_BITS) - 1;
        test_mul_operation(NUM_BITS, max_val, 1, max_val as u128, |c, a, b| {
            mul_karatsuba(c, a, b)
        });
        test_mul_operation(
            NUM_BITS,
            max_val,
            max_val,
            (max_val as u128) * (max_val as u128),
            mul_karatsuba,
        );
    }

    #[test]
    fn test_mul_karatsuba_powers_of_two() {
        test_mul_operation(NUM_BITS, 2, 2, 4, mul_karatsuba);
        test_mul_operation(NUM_BITS, 4, 4, 16, mul_karatsuba);
        test_mul_operation(NUM_BITS, 8, 8, 64, mul_karatsuba);
        test_mul_operation(NUM_BITS, 16, 16, 256, mul_karatsuba);
    }

    #[test]
    fn test_mul_karatsuba_commutative() {
        let test_cases = [(5, 7), (13, 19), (1, 255), (17, 23)];
        for (a, b) in test_cases {
            test_mul_operation(NUM_BITS, a, b, (a as u128) * (b as u128), |c, x, y| {
                mul_karatsuba(c, x, y)
            });
            test_mul_operation(NUM_BITS, b, a, (a as u128) * (b as u128), |c, x, y| {
                mul_karatsuba(c, x, y)
            });
        }
    }

    // Test that naive and karatsuba produce same results
    #[test]
    fn test_mul_algorithms_equivalence() {
        let test_cases = [
            (0, 0),
            (0, 1),
            (1, 0),
            (1, 1),
            (2, 3),
            (5, 7),
            (13, 19),
            (23, 29),
            (255, 1),
            (1, 255),
            (127, 2),
            (64, 4),
        ];

        for (a, b) in test_cases {
            // Test with same inputs
            let expected = (a as u128) * (b as u128);
            test_mul_operation(NUM_BITS, a, b, expected, mul_naive);
            test_mul_operation(NUM_BITS, a, b, expected, mul_karatsuba);
        }
    }

    // Multiplication by constant tests
    #[test]
    fn test_mul_by_constant_basic() {
        test_mul_by_constant_operation(NUM_BITS, 5, 3, 15, mul_by_constant);
    }

    #[test]
    fn test_mul_by_constant_larger() {
        test_mul_by_constant_operation(NUM_BITS, 15, 17, 255, mul_by_constant);
    }

    #[test]
    fn test_mul_by_constant_zero() {
        test_mul_by_constant_operation(NUM_BITS, 0, 42, 0, mul_by_constant);
    }

    #[test]
    fn test_mul_by_constant_one() {
        test_mul_by_constant_operation(NUM_BITS, 42, 1, 42, mul_by_constant);
    }

    #[test]
    fn test_mul_by_constant_max_values() {
        let max_val = (1u64 << NUM_BITS) - 1;
        test_mul_by_constant_operation(NUM_BITS, max_val, 1, max_val as u128, |c, a, b| {
            mul_by_constant(c, a, b)
        });
        test_mul_by_constant_operation(NUM_BITS, 1, max_val, max_val as u128, |c, a, b| {
            mul_by_constant(c, a, b)
        });
    }

    #[test]
    fn test_mul_by_constant_powers_of_two() {
        test_mul_by_constant_operation(NUM_BITS, 17, 2, 34, mul_by_constant);
        test_mul_by_constant_operation(NUM_BITS, 17, 4, 68, mul_by_constant);
        test_mul_by_constant_operation(NUM_BITS, 17, 8, 136, mul_by_constant);
        test_mul_by_constant_operation(NUM_BITS, 17, 16, 272, mul_by_constant);
    }

    // Modular multiplication tests
    #[test]
    fn test_mul_by_constant_modulo_power_two_basic() {
        let input = SingleInput::new(NUM_BITS, 15);
        let c = BigUint::from(17u64);
        let power = 12;

        let StreamingResult {
            output_value,
            output_wires_ids,
            ..
        }: crate::circuit::StreamingResult<ExecuteMode, _, Vec<bool>> =
            CircuitBuilder::streaming_execute(input, 10_000, |root, a| {
                let result = mul_by_constant_modulo_power_two(root, a, &c, power);
                assert_eq!(result.bits.len(), power);
                result.to_wires_vec()
            });

        let actual_fn = output_wires_ids
            .iter()
            .zip(output_value.iter())
            .map(|(w, v)| (*w, *v))
            .collect::<HashMap<WireId, bool>>();

        let res = BigIntWires {
            bits: output_wires_ids,
        };

        let expected = (15u64 * 17) % (2u64.pow(power as u32));
        let expected_big = BigUint::from(expected);
        let expected_fn = res.get_wire_bits_fn(&expected_big).unwrap();

        let actual = res.to_bitmask(|w| actual_fn.get(&w).copied().unwrap());
        let expected = res.to_bitmask(|w| expected_fn(w).unwrap());

        debug!("Expected bitmask: {}", expected);
        debug!("Actual bitmask:   {}", actual);

        // Log individual wire values for debugging
        for (i, wire_id) in res.bits.iter().enumerate().take(16) {
            let actual_val = actual_fn.get(wire_id).copied().unwrap_or(false);
            let expected_val = expected_fn(*wire_id).unwrap_or(false);
            trace!(
                "Wire[{}] (ID: {:?}): actual={}, expected={}",
                i, wire_id, actual_val, expected_val
            );
        }

        assert_eq!(expected, actual);
    }

    #[test]
    fn test_mul_by_constant_modulo_power_two_simple() {
        let input = SingleInput::new(NUM_BITS, 100);
        let c = BigUint::from(3u64);
        let power = 8;

        let StreamingResult {
            output_value,
            output_wires_ids,
            ..
        }: crate::circuit::StreamingResult<ExecuteMode, _, Vec<bool>> =
            CircuitBuilder::streaming_execute(input, 10_000, |root, a| {
                let result = mul_by_constant_modulo_power_two(root, a, &c, power);
                assert_eq!(result.bits.len(), power);
                result.to_wires_vec()
            });

        let actual_fn = output_wires_ids
            .iter()
            .zip(output_value.iter())
            .map(|(w, v)| (*w, *v))
            .collect::<HashMap<WireId, bool>>();

        let res = BigIntWires {
            bits: output_wires_ids,
        };

        let expected = (100u64 * 3) % 256u64; // 300 % 256 = 44
        let expected_big = BigUint::from(expected);
        let expected_fn = res.get_wire_bits_fn(&expected_big).unwrap();

        let actual = res.to_bitmask(|w| actual_fn.get(&w).copied().unwrap());
        let expected = res.to_bitmask(|w| expected_fn(w).unwrap());

        debug!("Expected bitmask: {}", expected);
        debug!("Actual bitmask:   {}", actual);

        // Log individual wire values for debugging
        for (i, wire_id) in res.bits.iter().enumerate().take(16) {
            let actual_val = actual_fn.get(wire_id).copied().unwrap_or(false);
            let expected_val = expected_fn(*wire_id).unwrap_or(false);
            trace!(
                "Wire[{}] (ID: {:?}): actual={}, expected={}",
                i, wire_id, actual_val, expected_val
            );
        }

        assert_eq!(expected, actual);
    }

    #[test]
    fn test_mul_by_constant_modulo_power_two_overflow() {
        // Test cases where multiplication would overflow without modulo
        let input = SingleInput::new(NUM_BITS, 100);
        let c = BigUint::from(5u64);
        let power = 8; // mod 256

        let StreamingResult {
            output_value,
            output_wires_ids,
            ..
        }: crate::circuit::StreamingResult<ExecuteMode, _, Vec<bool>> =
            CircuitBuilder::streaming_execute(input, 10_000, |root, a| {
                let result = mul_by_constant_modulo_power_two(root, a, &c, power);
                result.to_wires_vec()
            });

        let actual_fn = output_wires_ids
            .iter()
            .zip(output_value.iter())
            .map(|(w, v)| (*w, *v))
            .collect::<HashMap<WireId, bool>>();

        let res = BigIntWires {
            bits: output_wires_ids,
        };

        let expected = (100u64 * 5) % 256; // 500 % 256 = 244
        let expected_big = BigUint::from(expected);
        let expected_fn = res.get_wire_bits_fn(&expected_big).unwrap();

        let actual = res.to_bitmask(|w| actual_fn.get(&w).copied().unwrap());
        let expected = res.to_bitmask(|w| expected_fn(w).unwrap());

        debug!("Expected bitmask: {}", expected);
        debug!("Actual bitmask:   {}", actual);

        // Log individual wire values for debugging
        for (i, wire_id) in res.bits.iter().enumerate().take(16) {
            let actual_val = actual_fn.get(wire_id).copied().unwrap_or(false);
            let expected_val = expected_fn(*wire_id).unwrap_or(false);
            trace!(
                "Wire[{}] (ID: {:?}): actual={}, expected={}",
                i, wire_id, actual_val, expected_val
            );
        }

        assert_eq!(expected, actual);
    }

    // Test with different bit sizes
    #[test]
    fn test_mul_naive_different_bit_sizes() {
        const SMALL_BITS: usize = 4;
        const LARGE_BITS: usize = 16;

        // Test with 4-bit inputs
        test_mul_operation(SMALL_BITS, 7, 5, 35, mul_naive);
        test_mul_operation(SMALL_BITS, 15, 15, 225, mul_naive); // max 4-bit value

        // Test with 16-bit inputs (if supported)
        test_mul_operation(LARGE_BITS, 255, 255, 65025, mul_naive);
        test_mul_operation(LARGE_BITS, 1000, 1000, 1000000, |c, a, b| {
            mul_naive(c, a, b)
        });
    }

    // Random property-based tests
    #[test]
    fn test_mul_naive_random_properties() {
        // Test multiplicative identity: a * 1 = a
        for a in [0, 1, 7, 15, 42, 100, 255] {
            test_mul_operation(NUM_BITS, a, 1, a as u128, mul_naive);
        }

        // Test zero property: a * 0 = 0
        for a in [1, 7, 15, 42, 100, 255] {
            test_mul_operation(NUM_BITS, a, 0, 0, mul_naive);
        }

        // Test distributive property: a * (b + c) = a * b + a * c (where results fit in range)
        let test_cases = [(2, 3, 4), (5, 1, 2), (7, 8, 9)];
        for (a, b, c) in test_cases {
            if b + c <= 255 && a * (b + c) <= 65535 {
                let left = a * (b + c);
                let right = a * b + a * c;
                assert_eq!(left, right);
            }
        }
    }

    /// Verify that `mul` matches or beats legacy `mul_naive` and
    /// `mul_karatsuba` on non-free (AND) gates across widths `1..=300` and `381`.
    #[test]
    fn karatsuba_policy_chooses_min_gate_count_up_to_300() {
        use crate::circuit::StreamingResult;

        fn and_count_for<F>(n_bits: usize, op: F) -> u64
        where
            F: Fn(&mut Execute, &BigIntWires, &BigIntWires) -> BigIntWires,
        {
            let input = Input::<2>::new(n_bits, [1, 1]);

            let result: StreamingResult<ExecuteMode, _, Vec<bool>> =
                CircuitBuilder::streaming_execute(input, 200_000, |root, input| {
                    let [a, b] = input;
                    let out = op(root, a, b);
                    out.to_wires_vec()
                });

            result.gate_count.nonfree_gate_count()
        }

        for len in (1..=300).chain(std::iter::once(381)) {
            let naive_and = and_count_for(len, super::mul_naive);
            let karatsuba_and = and_count_for(len, super::mul_karatsuba);
            let selected_and = and_count_for(len, super::mul);

            let best_legacy = naive_and.min(karatsuba_and);
            assert!(
                selected_and <= best_legacy,
                "len={}: selected={} naive={} karatsuba={}",
                len,
                selected_and,
                naive_and,
                karatsuba_and
            );
            if len == 381 {
                assert!(
                    selected_and < best_legacy,
                    "len=381: selected={selected_and} should strictly beat best_legacy={best_legacy}"
                );
            }
        }
    }

    /// Verify that `square` matches or beats legacy `square_naive` and
    /// `square_karatsuba` on non-free (AND) gates across widths `1..=300` and `381`.
    #[test]
    fn karatsuba_square_policy_chooses_min_and_gates_up_to_300() {
        use crate::circuit::StreamingResult;

        fn and_count_for<F>(n_bits: usize, op: F) -> u64
        where
            F: Fn(&mut Execute, &BigIntWires) -> BigIntWires,
        {
            let input = Input::<1>::new(n_bits, [1]);

            let result: StreamingResult<ExecuteMode, _, Vec<bool>> =
                CircuitBuilder::streaming_execute(input, 200_000, |root, input| {
                    let [a] = input;
                    op(root, a).to_wires_vec()
                });

            result.gate_count.nonfree_gate_count()
        }

        for len in (1..=300).chain(std::iter::once(381)) {
            let naive_and = and_count_for(len, super::square_naive);
            let karatsuba_and = and_count_for(len, super::square_karatsuba);
            let selected_and = and_count_for(len, super::square);

            let best_legacy = naive_and.min(karatsuba_and);
            assert!(
                selected_and <= best_legacy,
                "len={}: selected={} naive={} karatsuba={}",
                len,
                selected_and,
                naive_and,
                karatsuba_and
            );
            if len == 381 {
                assert!(
                    selected_and < best_legacy,
                    "len=381: selected={selected_and} should strictly beat best_legacy={best_legacy}"
                );
            }
        }
    }

    fn decode_le(bits: &[bool]) -> BigUint {
        BigUint::from_bytes_le(
            &bits
                .chunks(8)
                .map(|c| {
                    c.iter()
                        .enumerate()
                        .fold(0u8, |acc, (i, &b)| acc | ((b as u8) << i))
                })
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn test_mul_and_square_bitheap_toom4_across_widths() {
        use crate::circuit::StreamingResult;

        for n_bits in [
            1usize, 2, 3, 11, 12, 13, 19, 20, 21, 64, 96, 159, 160, 161, 255, 381,
        ] {
            let max = (BigUint::from(1u8) << n_bits) - 1u8;
            let alt = (BigUint::from(1u8) << (n_bits - 1)) | BigUint::from(1u8);
            for (a_val, b_val) in [
                (BigUint::ZERO, max.clone()),
                (BigUint::from(1u8), max.clone()),
                (max.clone(), max.clone()),
                (alt.clone(), max.clone() - BigUint::from(1u8)),
            ] {
                let expected_mul = &a_val * &b_val;
                let res_m: StreamingResult<ExecuteMode, _, Vec<bool>> =
                    CircuitBuilder::streaming_execute(
                        Input {
                            len: n_bits,
                            bns: [a_val.clone(), b_val.clone()],
                        },
                        200_000,
                        |root, input| {
                            let [a, b] = input;
                            super::mul(root, a, b).to_wires_vec()
                        },
                    );
                assert_eq!(
                    decode_le(&res_m.output_value),
                    expected_mul,
                    "mul n={n_bits}"
                );

                let expected_sq = &a_val * &a_val;
                let res_s: StreamingResult<ExecuteMode, _, Vec<bool>> =
                    CircuitBuilder::streaming_execute(
                        Input {
                            len: n_bits,
                            bns: [a_val.clone()],
                        },
                        200_000,
                        |root, input| {
                            let [a] = input;
                            super::square(root, a).to_wires_vec()
                        },
                    );
                assert_eq!(decode_le(&res_s.output_value), expected_sq, "sq n={n_bits}");
            }
        }
    }

    #[test]
    fn test_div3_and_div5_exact() {
        use crate::circuit::{StreamingResult, TRUE_WIRE};

        let n = 64usize;
        for q_val in [
            0u64,
            1,
            2,
            3,
            5,
            17,
            (1u64 << 60) - 1,
            0x0555_5555_5555_5555,
        ] {
            let x3 = BigUint::from(q_val * 3);
            let res3: StreamingResult<ExecuteMode, _, Vec<bool>> =
                CircuitBuilder::streaming_execute(
                    Input { len: n, bns: [x3] },
                    65536,
                    |root, input| {
                        let [x] = input;
                        super::div_2k_plus_1_exact(root, &x.bits, n, 1)
                    },
                );
            assert_eq!(decode_le(&res3.output_value), BigUint::from(q_val));

            let x5 = BigUint::from(q_val * 5);
            let res5: StreamingResult<ExecuteMode, _, Vec<bool>> =
                CircuitBuilder::streaming_execute(
                    Input { len: n, bns: [x5] },
                    65536,
                    |root, input| {
                        let [x] = input;
                        super::div_2k_plus_1_exact(root, &x.bits, n, 2)
                    },
                );
            assert_eq!(decode_le(&res5.output_value), BigUint::from(q_val));
        }

        for width in [1usize, 8, 64] {
            let modulus = BigUint::from(1u8) << width;
            let max = &modulus - 1u8;
            for x_val in [BigUint::ZERO, BigUint::from(1u8), max] {
                for neg in [false, true] {
                    let neg_wire = if neg { TRUE_WIRE } else { FALSE_WIRE };
                    let expected = if neg && x_val != BigUint::ZERO {
                        &modulus - &x_val
                    } else {
                        x_val.clone()
                    };
                    let res: StreamingResult<ExecuteMode, _, Vec<bool>> =
                        CircuitBuilder::streaming_execute(
                            Input {
                                len: width,
                                bns: [x_val.clone()],
                            },
                            65536,
                            |root, input| {
                                let [x] = input;
                                super::cond_neg_mod2n(root, neg_wire, &x.bits, width)
                            },
                        );
                    assert_eq!(
                        decode_le(&res.output_value),
                        expected,
                        "cond_neg width={width} neg={neg} x={x_val}"
                    );
                }
            }
        }
    }

    #[test]
    fn test_square_matches_exact_product() {
        use crate::circuit::StreamingResult;

        for n_bits in [1, 2, 3, 4, 5, 15, 21, 22, 31, 48] {
            let max = (BigUint::from(1u8) << n_bits) - 1u8;
            let mid = (BigUint::from(1u8) << (n_bits - 1)) | BigUint::from(1u8);
            for a_val in [BigUint::ZERO, BigUint::from(1u8), mid, max] {
                let input = Input {
                    len: n_bits,
                    bns: [a_val.clone()],
                };
                let expected = &a_val * &a_val;
                let res: StreamingResult<ExecuteMode, _, Vec<bool>> =
                    CircuitBuilder::streaming_execute(input, 200_000, |root, input| {
                        let [a] = input;
                        super::square(root, a).to_wires_vec()
                    });
                let got = decode_le(&res.output_value);
                assert_eq!(got, expected, "square mismatch for n={n_bits}, a={a_val}");
            }
        }
    }

    #[test]
    fn test_mul_by_constant_wnaf_overhang_edge_cases() {
        use ark_bls12_381::Fq as NativeFq;
        use ark_ff::PrimeField;

        use crate::circuit::StreamingResult;

        let n_bits = 381usize;
        let max_a = (BigUint::from(1u8) << n_bits) - 1u8;
        let overhang_c = &max_a - (BigUint::from(1u8) << 374usize);
        let modulus = BigUint::from(NativeFq::MODULUS);
        let mask = max_a.clone();
        for (a_val, c_val) in [
            (max_a.clone(), max_a.clone()),
            (max_a.clone(), overhang_c.clone()),
            (BigUint::from(0u8), overhang_c.clone()),
            (BigUint::from(1u8), max_a.clone()),
        ] {
            let input = Input {
                len: n_bits,
                bns: [a_val.clone()],
            };
            let expected = &a_val * &c_val;
            let res: StreamingResult<ExecuteMode, _, Vec<bool>> =
                CircuitBuilder::streaming_execute(input, 200_000, |root, input| {
                    let [a] = input;
                    super::mul_by_constant(root, a, &c_val).to_wires_vec()
                });
            assert_eq!(decode_le(&res.output_value), expected);
        }

        for (a_val, c_val) in [
            (max_a.clone(), max_a.clone()),
            (max_a.clone(), overhang_c.clone()),
            (max_a.clone(), modulus.clone()),
            (modulus.clone() - 1u8, modulus.clone()),
        ] {
            let input = Input {
                len: n_bits,
                bns: [a_val.clone()],
            };
            let expected = (&a_val * &c_val) & &mask;
            let res: StreamingResult<ExecuteMode, _, Vec<bool>> =
                CircuitBuilder::streaming_execute(input, 200_000, |root, input| {
                    let [a] = input;
                    super::mul_by_constant_modulo_power_two(root, a, &c_val, n_bits).to_wires_vec()
                });
            assert_eq!(decode_le(&res.output_value), expected);
        }
    }
}
