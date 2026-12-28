use std::collections::VecDeque;

use circuit_component_macro::bn_component;

use super::{BigIntWires, BigUint, add};
use crate::{
    CircuitContext, Gate, GateType, WireId,
    circuit::{FALSE_WIRE, TRUE_WIRE},
    gadgets::basic,
};

const MUL_KARATSUBA_CUTOFF: usize = 13;
const MUL_TOOM3_CUTOFF: usize = 90;
const SQ_KARATSUBA_CUTOFF: usize = 15;
const SQ_TOOM3_CUTOFF: usize = 95;
const MUL_NAIVE_CSA_MAX_WIDTH: usize = 24;

fn add_bits<C: CircuitContext>(circuit: &mut C, a: &[WireId], b: &[WireId]) -> Vec<WireId> {
    debug_assert_eq!(a.len(), b.len());
    let len = a.len();
    debug_assert!(len > 0);

    let mut out = Vec::with_capacity(len + 1);
    let (s0, mut carry) = basic::half_adder(circuit, a[0], b[0]);
    out.push(s0);
    for i in 1..len {
        let (si, next_carry) = basic::full_adder(circuit, a[i], b[i], carry);
        out.push(si);
        carry = next_carry;
    }
    out.push(carry);
    out
}

fn add_bits_nc<C: CircuitContext>(circuit: &mut C, a: &[WireId], b: &[WireId]) -> Vec<WireId> {
    debug_assert_eq!(a.len(), b.len());
    let len = a.len();
    debug_assert!(len > 0);

    if len == 1 {
        let out = circuit.issue_wire();
        circuit.add_gate(Gate::xor(a[0], b[0], out));
        return vec![out];
    }

    let mut out = Vec::with_capacity(len);
    let (s0, mut carry) = basic::half_adder(circuit, a[0], b[0]);
    out.push(s0);
    for i in 1..(len - 1) {
        let (si, next_carry) = basic::full_adder(circuit, a[i], b[i], carry);
        out.push(si);
        carry = next_carry;
    }
    let axb = circuit.issue_wire();
    let msb = circuit.issue_wire();
    circuit.add_gate(Gate::xor(a[len - 1], b[len - 1], axb));
    circuit.add_gate(Gate::xor(axb, carry, msb));
    out.push(msb);
    out
}

fn sub_bits<C: CircuitContext>(circuit: &mut C, a: &[WireId], b: &[WireId]) -> Vec<WireId> {
    debug_assert_eq!(a.len(), b.len());
    let len = a.len();
    debug_assert!(len > 0);

    let mut out = Vec::with_capacity(len + 1);
    let (d0, mut borrow) = basic::half_subtracter(circuit, a[0], b[0]);
    out.push(d0);
    for i in 1..len {
        let (di, next_borrow) = basic::full_subtracter(circuit, a[i], b[i], borrow);
        out.push(di);
        borrow = next_borrow;
    }
    out.push(borrow);
    out
}

fn sub_bits_nb<C: CircuitContext>(circuit: &mut C, a: &[WireId], b: &[WireId]) -> Vec<WireId> {
    debug_assert_eq!(a.len(), b.len());
    let len = a.len();
    debug_assert!(len > 0);

    if len == 1 {
        let out = circuit.issue_wire();
        circuit.add_gate(Gate::xor(a[0], b[0], out));
        return vec![out];
    }

    let mut out = Vec::with_capacity(len);
    let (d0, mut borrow) = basic::half_subtracter(circuit, a[0], b[0]);
    out.push(d0);
    for i in 1..(len - 1) {
        let (di, next_borrow) = basic::full_subtracter(circuit, a[i], b[i], borrow);
        out.push(di);
        borrow = next_borrow;
    }
    let axb = circuit.issue_wire();
    let msb = circuit.issue_wire();
    circuit.add_gate(Gate::xor(a[len - 1], b[len - 1], axb));
    circuit.add_gate(Gate::xor(axb, borrow, msb));
    out.push(msb);
    out
}

fn add_carry_prop<C: CircuitContext>(
    circuit: &mut C,
    a: &[WireId],
    mut carry: WireId,
) -> Vec<WireId> {
    let mut out = Vec::with_capacity(a.len() + 1);
    for &bit in a {
        let (s, next_c) = basic::half_adder(circuit, bit, carry);
        out.push(s);
        carry = next_c;
    }
    out.push(carry);
    out
}

fn add_carry_prop_nc<C: CircuitContext>(
    circuit: &mut C,
    a: &[WireId],
    mut carry: WireId,
) -> Vec<WireId> {
    if a.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(a.len());
    for &bit in &a[..(a.len() - 1)] {
        let (s, next_c) = basic::half_adder(circuit, bit, carry);
        out.push(s);
        carry = next_c;
    }
    let msb = circuit.issue_wire();
    circuit.add_gate(Gate::xor(a[a.len() - 1], carry, msb));
    out.push(msb);
    out
}

fn add_shifted_nc<C: CircuitContext>(
    circuit: &mut C,
    base: &[WireId],
    offset: usize,
    addend: &[WireId],
) -> Vec<WireId> {
    let n = base.len();
    let m = addend.len();
    debug_assert!(offset + m <= n);

    let mut out = Vec::with_capacity(n);
    out.extend_from_slice(&base[..offset]);
    if offset + m == n {
        out.extend(add_bits_nc(circuit, &base[offset..n], addend));
    } else {
        let sum = add_bits(circuit, &base[offset..(offset + m)], addend);
        out.extend_from_slice(&sum[..m]);
        out.extend(add_carry_prop_nc(circuit, &base[(offset + m)..n], sum[m]));
    }
    out
}

/// Computes `(a ^ sign) + sign mod 2^a.len()`.
fn cond_neg_nc<C: CircuitContext>(circuit: &mut C, a: &[WireId], sign: WireId) -> Vec<WireId> {
    let flipped: Vec<WireId> = a
        .iter()
        .map(|&bit| {
            let w = circuit.issue_wire();
            circuit.add_gate(Gate::xor(bit, sign, w));
            w
        })
        .collect();
    add_carry_prop_nc(circuit, &flipped, sign)
}

fn zero_pad(bits: &[WireId], width: usize) -> Vec<WireId> {
    let mut out = Vec::with_capacity(width);
    let take = bits.len().min(width);
    out.extend_from_slice(&bits[..take]);
    out.resize(width, FALSE_WIRE);
    out
}

/// Exact 2-adic division by 3 modulo `2^w`, using `w - 2` AND gates.
fn div3_exact<C: CircuitContext>(circuit: &mut C, x: &[WireId], w: usize) -> Vec<WireId> {
    debug_assert!(w >= 1 && x.len() >= w);
    if w == 1 {
        return vec![x[0]];
    }

    let mut q = Vec::with_capacity(w);
    q.push(x[0]);

    let q1 = circuit.issue_wire();
    circuit.add_gate(Gate::xor(x[1], q[0], q1));
    q.push(q1);
    if w == 2 {
        return q;
    }

    let mut carry = circuit.issue_wire();
    circuit.add_gate(Gate::and(q1, q[0], carry));

    for k in 2..(w - 1) {
        let prev_q = q[k - 1];
        let u = circuit.issue_wire();
        let qk = circuit.issue_wire();
        let v = circuit.issue_wire();
        let t = circuit.issue_wire();
        let next_c = circuit.issue_wire();

        circuit.add_gate(Gate::xor(prev_q, carry, u));
        circuit.add_gate(Gate::xor(x[k], u, qk));
        circuit.add_gate(Gate::xor(qk, prev_q, v));
        circuit.add_gate(Gate::and(v, u, t));
        circuit.add_gate(Gate::xor(prev_q, t, next_c));

        q.push(qk);
        carry = next_c;
    }

    let u = circuit.issue_wire();
    let q_last = circuit.issue_wire();
    circuit.add_gate(Gate::xor(q[w - 2], carry, u));
    circuit.add_gate(Gate::xor(x[w - 1], u, q_last));
    q.push(q_last);

    q
}

/// Wave-by-wave full-adder-only CSA compression followed by ripple-carry final addition.
fn fa_only_reduce<C: CircuitContext>(
    circuit: &mut C,
    cols: &mut [VecDeque<WireId>],
    out_len: usize,
) -> Vec<WireId> {
    let mut changed = true;
    while changed {
        changed = false;
        for k in 0..(out_len - 1) {
            let n_triples = cols[k].len() / 3;
            if n_triples > 0 {
                changed = true;
                for _ in 0..n_triples {
                    let x = cols[k].pop_front().unwrap();
                    let y = cols[k].pop_front().unwrap();
                    let z = cols[k].pop_front().unwrap();
                    let (s, c) = basic::full_adder(circuit, x, y, z);
                    cols[k].push_back(s);
                    cols[k + 1].push_back(c);
                }
            }
        }
    }

    let mut out = Vec::with_capacity(out_len);
    let mut carry: Option<WireId> = None;

    for (k, col) in cols.iter().take(out_len).enumerate() {
        let is_last = k == out_len - 1;
        if is_last {
            let mut acc = carry;
            for &w in col {
                acc = Some(match acc {
                    None => w,
                    Some(prev) => {
                        let next = circuit.issue_wire();
                        circuit.add_gate(Gate::xor(prev, w, next));
                        next
                    }
                });
            }
            out.push(acc.unwrap_or(FALSE_WIRE));
            carry = None;
        } else if let Some(cur_c) = carry {
            match col.len() {
                0 => {
                    out.push(cur_c);
                    carry = None;
                }
                1 => {
                    let (s, next_c) = basic::half_adder(circuit, col[0], cur_c);
                    out.push(s);
                    carry = Some(next_c);
                }
                2 => {
                    let (s, next_c) = basic::full_adder(circuit, col[0], col[1], cur_c);
                    out.push(s);
                    carry = Some(next_c);
                }
                len => unreachable!("CSA column {k} exceeded height 2: {len}"),
            }
        } else {
            match col.len() {
                0 => out.push(FALSE_WIRE),
                1 => out.push(col[0]),
                2 => {
                    let (s, next_c) = basic::half_adder(circuit, col[0], col[1]);
                    out.push(s);
                    carry = Some(next_c);
                }
                len => unreachable!("CSA column {k} exceeded height 2: {len}"),
            }
        }
    }

    out
}

fn mul_naive_csa_impl<C: CircuitContext>(
    circuit: &mut C,
    a: &[WireId],
    b: &[WireId],
) -> Vec<WireId> {
    let n = a.len();
    debug_assert_eq!(n, b.len());
    debug_assert!(n > 0);

    if n == 1 {
        let p = circuit.issue_wire();
        circuit.add_gate(Gate::and(a[0], b[0], p));
        return vec![p, FALSE_WIRE];
    }

    let mut cols = vec![VecDeque::new(); 2 * n];
    for (i, &ai) in a.iter().enumerate() {
        for (j, &bj) in b.iter().enumerate() {
            let p = circuit.issue_wire();
            circuit.add_gate(Gate::and(ai, bj, p));
            cols[i + j].push_back(p);
        }
    }

    fa_only_reduce(circuit, &mut cols, 2 * n)
}

fn mul_naive_schoolbook_impl<C: CircuitContext>(
    circuit: &mut C,
    a: &[WireId],
    b: &[WireId],
) -> Vec<WireId> {
    let len = a.len();
    let mut result_bits = vec![FALSE_WIRE; len * 2];

    for (i, &current_bit) in b.iter().enumerate() {
        let mut partial = Vec::with_capacity(len);
        for &a_bit in a {
            let wire = circuit.issue_wire();
            circuit.add_gate(Gate::new(GateType::And, a_bit, current_bit, wire));
            partial.push(wire);
        }
        let sum = add_bits(circuit, &result_bits[i..(i + len)], &partial);
        result_bits[i..(i + len + 1)].copy_from_slice(&sum);
    }

    result_bits
}

fn sq_naive_csa_impl<C: CircuitContext>(circuit: &mut C, a: &[WireId]) -> Vec<WireId> {
    let n = a.len();
    debug_assert!(n > 0);

    if n == 1 {
        return vec![a[0], FALSE_WIRE];
    }

    let mut cols = vec![VecDeque::new(); 2 * n];
    for (i, &ai) in a.iter().enumerate() {
        cols[2 * i].push_back(ai);
    }
    for i in 0..n {
        for j in (i + 1)..n {
            let p = circuit.issue_wire();
            circuit.add_gate(Gate::and(a[i], a[j], p));
            cols[i + j + 1].push_back(p);
        }
    }

    fa_only_reduce(circuit, &mut cols, 2 * n)
}

fn mul_karatsuba_step<C: CircuitContext>(
    circuit: &mut C,
    a: &[WireId],
    b: &[WireId],
    recurse: fn(&mut C, &[WireId], &[WireId]) -> Vec<WireId>,
) -> Vec<WireId> {
    let n = a.len();
    let l0 = n / 2;
    let l1 = n - l0;

    let (a0, a1) = a.split_at(l0);
    let (b0, b1) = b.split_at(l0);

    let p0 = recurse(circuit, a0, b0);
    let p1 = recurse(circuit, a1, b1);

    let a0_ext = zero_pad(a0, l1);
    let b0_ext = zero_pad(b0, l1);
    let sa = add_bits(circuit, &a0_ext, a1);
    let sb = add_bits(circuit, &b0_ext, b1);
    let pm = recurse(circuit, &sa, &sb);

    let p01 = if l0 == l1 {
        add_bits(circuit, &p0, &p1)
    } else {
        let p0_ext = zero_pad(&p0, n + 1);
        add_bits_nc(circuit, &p0_ext, &p1)
    };
    let cross = sub_bits_nb(circuit, &pm[..(n + 1)], &p01);

    let mut base = Vec::with_capacity(2 * n);
    base.extend_from_slice(&p0);
    base.extend_from_slice(&p1);
    add_shifted_nc(circuit, &base, l0, &cross)
}

fn sq_karatsuba_step<C: CircuitContext>(
    circuit: &mut C,
    a: &[WireId],
    recurse: fn(&mut C, &[WireId]) -> Vec<WireId>,
) -> Vec<WireId> {
    let n = a.len();
    let l0 = n / 2;
    let l1 = n - l0;

    let (a0, a1) = a.split_at(l0);
    let s0 = recurse(circuit, a0);
    let s1 = recurse(circuit, a1);

    let a0_ext = zero_pad(a0, l1);
    let sa = add_bits(circuit, &a0_ext, a1);
    let sm = recurse(circuit, &sa);

    // Bit 1 of s0, s1, and sm is always 0, so (sm - s0 - s1) >> 1 has LSB b0 = a0[0] & a1[0]
    // and borrow b0 into bit 2.
    let b0 = circuit.issue_wire();
    circuit.add_gate(Gate::and(a0[0], a1[0], b0));

    let s01_hi = if l0 == l1 {
        if n >= 4 {
            add_bits(circuit, &s0[2..], &s1[2..])
        } else {
            vec![FALSE_WIRE; n - 1]
        }
    } else {
        let s0_hi_ext = zero_pad(&s0[2..], n - 1);
        add_bits_nc(circuit, &s0_hi_ext, &s1[2..])
    };

    let mut cross_half = Vec::with_capacity(n);
    cross_half.push(b0);
    let mut borrow = b0;
    let sm_hi = &sm[2..(n + 1)];
    for i in 0..(n - 2) {
        let (di, next_borrow) = basic::full_subtracter(circuit, sm_hi[i], s01_hi[i], borrow);
        cross_half.push(di);
        borrow = next_borrow;
    }
    let axb = circuit.issue_wire();
    let msb = circuit.issue_wire();
    circuit.add_gate(Gate::xor(sm_hi[n - 2], s01_hi[n - 2], axb));
    circuit.add_gate(Gate::xor(axb, borrow, msb));
    cross_half.push(msb);

    let mut base = Vec::with_capacity(2 * n);
    base.extend_from_slice(&s0);
    base.extend_from_slice(&s1);
    add_shifted_nc(circuit, &base, l0 + 1, &cross_half)
}

struct Toom3Eval<'a> {
    a0: &'a [WireId],
    a2: &'a [WireId],
    a_pos1: Vec<WireId>,
    abs_a: Vec<WireId>,
    sign_a: WireId,
    a_2: Vec<WireId>,
}

struct Toom3Products {
    p0: Vec<WireId>,
    pinf: Vec<WireId>,
    p1: Vec<WireId>,
    pm1_tc: Vec<WireId>,
    p2: Vec<WireId>,
}

fn eval_toom3_operand<'a, C: CircuitContext>(
    circuit: &mut C,
    a: &'a [WireId],
    chunk: usize,
) -> Toom3Eval<'a> {
    let a0 = &a[..chunk];
    let a1 = &a[chunk..(2 * chunk)];
    let a2 = &a[(2 * chunk)..];
    let h = a2.len();

    let a_02 = if h == chunk {
        add_bits(circuit, a0, a2)
    } else {
        let low = add_bits(circuit, &a0[..h], a2);
        let hi = add_carry_prop(circuit, &a0[h..], low[h]);
        let mut combined = Vec::with_capacity(chunk + 1);
        combined.extend_from_slice(&low[..h]);
        combined.extend(hi);
        combined
    };

    let a1_ext = zero_pad(a1, chunk + 1);
    let a_pos1 = add_bits(circuit, &a_02, &a1_ext);

    let diff_a = sub_bits(circuit, &a_02, &a1_ext);
    let sign_a = diff_a[chunk + 1];
    let abs_a = cond_neg_nc(circuit, &diff_a[..(chunk + 1)], sign_a);

    // t_a = a1 + 2 * a2 (chunk + 2 bits)
    let mut t_a = Vec::with_capacity(chunk + 2);
    t_a.push(a1[0]);
    if h == chunk {
        let t_low = add_bits(circuit, &a1[1..], &a2[..(chunk - 1)]);
        let (s_top, c_top) = basic::half_adder(circuit, a2[chunk - 1], t_low[chunk - 1]);
        t_a.extend_from_slice(&t_low[..(chunk - 1)]);
        t_a.push(s_top);
        t_a.push(c_top);
    } else {
        let t_low = add_bits(circuit, &a1[1..(1 + h)], a2);
        let t_hi = add_carry_prop(circuit, &a1[(1 + h)..], t_low[h]);
        t_a.extend_from_slice(&t_low[..h]);
        t_a.extend(t_hi);
        t_a.push(FALSE_WIRE);
    }
    debug_assert_eq!(t_a.len(), chunk + 2);

    // a_2 = a0 + 2 * t_a (chunk + 3 bits)
    let a2_low = add_bits(circuit, &a0[1..], &t_a[..(chunk - 1)]);
    let a2_hi = add_carry_prop_nc(circuit, &t_a[(chunk - 1)..(chunk + 2)], a2_low[chunk - 1]);
    let mut a_2 = Vec::with_capacity(chunk + 3);
    a_2.push(a0[0]);
    a_2.extend_from_slice(&a2_low[..(chunk - 1)]);
    a_2.extend(a2_hi);

    Toom3Eval {
        a0,
        a2,
        a_pos1,
        abs_a,
        sign_a,
        a_2,
    }
}

fn toom3_recombine<C: CircuitContext>(
    circuit: &mut C,
    n: usize,
    chunk: usize,
    prods: Toom3Products,
) -> Vec<WireId> {
    let w = 2 * chunk + 3;

    // Bodrato 8-subtraction non-negative interpolation modulo 2^(2*chunk + 3).
    let diff_p2_pm1 = sub_bits_nb(circuit, &prods.p2[..w], &prods.pm1_tc[..w]);
    let t1 = div3_exact(circuit, &diff_p2_pm1, w);

    let diff_p1_pm1 = sub_bits_nb(circuit, &prods.p1[..w], &prods.pm1_tc[..w]);
    let r1 = &diff_p1_pm1[1..]; // 2*chunk + 2 bits

    let p0_w = zero_pad(&prods.p0, w);
    let w2 = sub_bits_nb(circuit, &prods.p1[..w], &p0_w);

    // t1 - w2 is guaranteed even, so bit 0 cancels with zero borrow.
    let t2 = sub_bits_nb(circuit, &t1[1..], &w2[1..]);

    let pinf_2b = zero_pad(&prods.pinf, 2 * chunk);
    let c3_hi = sub_bits_nb(circuit, &t2[1..(2 * chunk + 1)], &pinf_2b);
    let mut c3 = Vec::with_capacity(2 * chunk + 1);
    c3.push(t2[0]);
    c3.extend(c3_hi);

    let s = sub_bits_nb(circuit, &w2[..(2 * chunk + 2)], r1);
    let pinf_2b2 = zero_pad(&prods.pinf, 2 * chunk + 2);
    let c2 = sub_bits_nb(circuit, &s, &pinf_2b2);

    let c1 = sub_bits_nb(circuit, &r1[..(2 * chunk + 1)], &c3);

    // Even polynomial: c0 + c2 * 2^(2*chunk) + pinf * 2^(4*chunk)
    let mut even = Vec::with_capacity(2 * n);
    even.extend_from_slice(&prods.p0);
    even.extend_from_slice(&c2[..(2 * chunk)]);

    let rem_len = 2 * n - 4 * chunk;
    debug_assert_eq!(rem_len, prods.pinf.len());
    if rem_len == 2 {
        even.extend(add_bits_nc(circuit, &prods.pinf, &c2[(2 * chunk)..]));
    } else {
        let top_lo = add_bits(circuit, &prods.pinf[..2], &c2[(2 * chunk)..]);
        let top_hi = add_carry_prop_nc(circuit, &prods.pinf[2..], top_lo[2]);
        even.extend_from_slice(&top_lo[..2]);
        even.extend(top_hi);
    }

    // Odd polynomial: c1 + c3 * 2^(2*chunk)
    let c3_need = c3.len().min(2 * n - 3 * chunk);
    let mut odd = Vec::with_capacity(2 * chunk + c3_need);
    odd.extend_from_slice(&c1[..(2 * chunk)]);
    odd.extend(add_carry_prop_nc(circuit, &c3[..c3_need], c1[2 * chunk]));

    add_shifted_nc(circuit, &even, chunk, &odd)
}

fn mul_toom3_impl<C: CircuitContext>(circuit: &mut C, a: &[WireId], b: &[WireId]) -> Vec<WireId> {
    let n = a.len();
    let chunk = n.div_ceil(3);

    let ea = eval_toom3_operand(circuit, a, chunk);
    let eb = eval_toom3_operand(circuit, b, chunk);

    let p0 = mul_dispatch(circuit, ea.a0, eb.a0);
    let pinf = mul_dispatch(circuit, ea.a2, eb.a2);
    let p1 = mul_dispatch(circuit, &ea.a_pos1, &eb.a_pos1);
    let pm1_abs = mul_dispatch(circuit, &ea.abs_a, &eb.abs_a);
    let p2 = mul_dispatch(circuit, &ea.a_2, &eb.a_2);

    let sign_pm1 = circuit.issue_wire();
    circuit.add_gate(Gate::xor(ea.sign_a, eb.sign_a, sign_pm1));
    let pm1_abs_ext = zero_pad(&pm1_abs, 2 * chunk + 3);
    let pm1_tc = cond_neg_nc(circuit, &pm1_abs_ext, sign_pm1);

    toom3_recombine(
        circuit,
        n,
        chunk,
        Toom3Products {
            p0,
            pinf,
            p1,
            pm1_tc,
            p2,
        },
    )
}

fn sq_toom3_impl<C: CircuitContext>(circuit: &mut C, a: &[WireId]) -> Vec<WireId> {
    let n = a.len();
    let chunk = n.div_ceil(3);

    let ea = eval_toom3_operand(circuit, a, chunk);

    let p0 = square_dispatch(circuit, ea.a0);
    let pinf = square_dispatch(circuit, ea.a2);
    let p1 = square_dispatch(circuit, &ea.a_pos1);
    let pm1 = square_dispatch(circuit, &ea.abs_a);
    let p2 = square_dispatch(circuit, &ea.a_2);

    let pm1_tc = zero_pad(&pm1, 2 * chunk + 3);

    toom3_recombine(
        circuit,
        n,
        chunk,
        Toom3Products {
            p0,
            pinf,
            p1,
            pm1_tc,
            p2,
        },
    )
}

fn mul_karatsuba_only<C: CircuitContext>(
    circuit: &mut C,
    a: &[WireId],
    b: &[WireId],
) -> Vec<WireId> {
    if a.len() <= MUL_KARATSUBA_CUTOFF {
        mul_naive_csa_impl(circuit, a, b)
    } else {
        mul_karatsuba_step(circuit, a, b, mul_karatsuba_only)
    }
}

fn mul_dispatch<C: CircuitContext>(circuit: &mut C, a: &[WireId], b: &[WireId]) -> Vec<WireId> {
    let n = a.len();
    if n <= MUL_KARATSUBA_CUTOFF {
        mul_naive_csa_impl(circuit, a, b)
    } else if n >= MUL_TOOM3_CUTOFF {
        mul_toom3_impl(circuit, a, b)
    } else {
        mul_karatsuba_step(circuit, a, b, mul_dispatch)
    }
}

fn square_dispatch<C: CircuitContext>(circuit: &mut C, a: &[WireId]) -> Vec<WireId> {
    let n = a.len();
    if n <= SQ_KARATSUBA_CUTOFF {
        sq_naive_csa_impl(circuit, a)
    } else if n >= SQ_TOOM3_CUTOFF {
        sq_toom3_impl(circuit, a)
    } else {
        sq_karatsuba_step(circuit, a, square_dispatch)
    }
}

#[bn_component(arity = "a.len() * 2")]
pub fn mul_naive<C: CircuitContext>(
    circuit: &mut C,
    a: &BigIntWires,
    b: &BigIntWires,
) -> BigIntWires {
    assert_eq!(a.len(), b.len());
    assert!(!a.is_empty());

    let bits = if a.len() <= MUL_NAIVE_CSA_MAX_WIDTH {
        mul_naive_csa_impl(circuit, &a.bits, &b.bits)
    } else {
        mul_naive_schoolbook_impl(circuit, &a.bits, &b.bits)
    };

    BigIntWires { bits }
}

#[bn_component(arity = "a.len() * 2")]
pub fn mul_karatsuba<C: CircuitContext>(
    circuit: &mut C,
    a: &BigIntWires,
    b: &BigIntWires,
) -> BigIntWires {
    assert_eq!(a.len(), b.len());
    assert!(!a.is_empty());

    BigIntWires {
        bits: mul_karatsuba_only(circuit, &a.bits, &b.bits),
    }
}

#[bn_component(arity = "a.len() * 2")]
pub fn mul<C: CircuitContext>(circuit: &mut C, a: &BigIntWires, b: &BigIntWires) -> BigIntWires {
    assert_eq!(a.len(), b.len());
    let len = a.len();
    assert!(len > 0);
    assert!(
        len <= 4000,
        "Bit length {len} exceeds maximum supported 4000",
    );

    BigIntWires {
        bits: mul_dispatch(circuit, &a.bits, &b.bits),
    }
}

/// Computes `a * a` as a `2 * a.len()`-bit product using 2-level Toom-3, 3-square Karatsuba,
/// and symmetric carry-save adder leaves.
#[bn_component(arity = "a.len() * 2")]
pub fn square<C: CircuitContext>(circuit: &mut C, a: &BigIntWires) -> BigIntWires {
    let len = a.len();
    assert!(len > 0);
    assert!(
        len <= 4000,
        "Bit length {len} exceeds maximum supported 4000",
    );

    BigIntWires {
        bits: square_dispatch(circuit, &a.bits),
    }
}

/// Parallel 3-to-2 carry-save adder step over three equal-width vectors.
///
/// Returns `(sum, carry)` each of width `inputs[0].len()`, where `carry[i]` has weight `2^(i + 1)`.
#[bn_component(arity = "inputs[0].len() * 2")]
pub fn csa_step_3to2<C: CircuitContext>(
    circuit: &mut C,
    inputs: &[BigIntWires; 3],
) -> (BigIntWires, BigIntWires) {
    let n = inputs[0].len();
    assert_eq!(inputs[1].len(), n);
    assert_eq!(inputs[2].len(), n);

    let mut sum = Vec::with_capacity(n);
    let mut carry = Vec::with_capacity(n);
    for i in 0..n {
        let (s, c) = basic::full_adder(
            circuit,
            inputs[0].bits[i],
            inputs[1].bits[i],
            inputs[2].bits[i],
        );
        sum.push(s);
        carry.push(c);
    }

    (BigIntWires { bits: sum }, BigIntWires { bits: carry })
}

fn compute_wnaf(c: &BigUint, w: usize) -> Vec<(usize, i32)> {
    debug_assert!((2..=5).contains(&w));
    let mut terms = Vec::new();
    let mut k = c.clone();
    let mut pos = 0usize;
    let half = 1i32 << (w - 1);
    let modulus = 1i32 << w;
    let mask = (modulus - 1) as u64;

    while k != BigUint::ZERO {
        if k.bit(0) {
            let low = (k.iter_u64_digits().next().unwrap_or(0) & mask) as i32;
            let d = if low >= half { low - modulus } else { low };
            if d > 0 {
                k -= d as u64;
            } else {
                k += (-d) as u64;
            }
            terms.push((pos, d));
        }
        k >>= 1usize;
        pos += 1;
    }

    terms
}

fn add_shifted_const_width<C: CircuitContext>(
    circuit: &mut C,
    base: &[WireId],
    shift: usize,
    addend: &[WireId],
    width: usize,
) -> Vec<WireId> {
    let mut out = Vec::with_capacity(width);
    out.extend_from_slice(&base[..shift]);
    let rem = width - shift;
    let base_hi = zero_pad(&base[shift..], rem);
    let add_pad = zero_pad(addend, rem);
    out.extend(add_bits_nc(circuit, &base_hi, &add_pad));
    out
}

fn invert_bits<C: CircuitContext>(circuit: &mut C, bits: &[WireId]) -> Vec<WireId> {
    bits.iter()
        .map(|&w| {
            let inv = circuit.issue_wire();
            circuit.add_gate(Gate::not(w, inv));
            inv
        })
        .collect()
}

#[bn_component(arity = "a.len() * 2", offcircuit_args = "c")]
pub fn mul_by_constant<C: CircuitContext>(
    circuit: &mut C,
    a: &BigIntWires,
    c: &BigUint,
) -> BigIntWires {
    let len = a.len();
    assert!(len > 0);
    let _ = super::bits_from_biguint_with_len(c, len).expect("constant must fit into `len` bits");

    let out_len = len * 2;
    if c == &BigUint::ZERO {
        return BigIntWires {
            bits: vec![FALSE_WIRE; out_len],
        };
    }

    if c.count_ones() == 1 {
        let shift = c.trailing_zeros().unwrap() as usize;
        let mut bits = Vec::with_capacity(out_len);
        bits.resize(shift, FALSE_WIRE);
        bits.extend_from_slice(&a.bits);
        bits.resize(out_len, FALSE_WIRE);
        return BigIntWires { bits };
    }

    let w = if len >= 32 {
        5
    } else if len >= 16 {
        4
    } else {
        2
    };
    let terms = compute_wnaf(c, w);
    let max_abs_d = terms.iter().map(|&(_, d)| d.unsigned_abs()).max().unwrap();
    let extra = if max_abs_d == 1 { 0 } else { w - 1 };
    let row_width = len + extra;

    // Precompute only odd multiples needed by the w-NAF digits (index = (d - 1) / 2).
    let mut needed = [false; 8];
    needed[0] = true;
    for &(_, d) in &terms {
        let idx = ((d.unsigned_abs() - 1) / 2) as usize;
        needed[idx] = true;
    }
    if needed[5] {
        needed[1] = true; // 11 = 3 + 8
    }
    if needed[6] {
        needed[2] = true; // 13 = 5 + 8
    }

    let mut mults: [Option<Vec<WireId>>; 8] = Default::default();
    mults[0] = Some(zero_pad(&a.bits, row_width));
    if needed[1] {
        mults[1] = Some(add_shifted_const_width(
            circuit, &a.bits, 1, &a.bits, row_width,
        ));
    }
    if needed[2] {
        mults[2] = Some(add_shifted_const_width(
            circuit, &a.bits, 2, &a.bits, row_width,
        ));
    }
    if needed[3] {
        let mut a_sh3 = vec![FALSE_WIRE; 3];
        a_sh3.extend_from_slice(&a.bits);
        let a_sh3_pad = zero_pad(&a_sh3, row_width);
        let a_pad = mults[0].as_ref().unwrap();
        mults[3] = Some(sub_bits_nb(circuit, &a_sh3_pad, a_pad));
    }
    if needed[4] {
        mults[4] = Some(add_shifted_const_width(
            circuit, &a.bits, 3, &a.bits, row_width,
        ));
    }
    if needed[5] {
        let m3 = mults[1].as_ref().unwrap();
        mults[5] = Some(add_shifted_const_width(circuit, m3, 3, &a.bits, row_width));
    }
    if needed[6] {
        let m5 = mults[2].as_ref().unwrap();
        mults[6] = Some(add_shifted_const_width(circuit, m5, 3, &a.bits, row_width));
    }
    if needed[7] {
        let mut a_sh4 = vec![FALSE_WIRE; 4];
        a_sh4.extend_from_slice(&a.bits);
        let a_sh4_pad = zero_pad(&a_sh4, row_width);
        let a_pad = mults[0].as_ref().unwrap();
        mults[7] = Some(sub_bits_nb(circuit, &a_sh4_pad, a_pad));
    }

    // Fold two's-complement +1s and upper 1-fills of all negative digits into one constant.
    let modulus = BigUint::from(1u8) << out_len;
    let mod_mask = &modulus - 1u8;
    let mut c_fix = BigUint::ZERO;
    for &(pos, d) in &terms {
        if d < 0 {
            if pos < out_len {
                c_fix += BigUint::from(1u8) << pos;
            }
            if pos + row_width < out_len {
                c_fix += &modulus - (BigUint::from(1u8) << (pos + row_width));
            }
            c_fix &= &mod_mask;
        }
    }

    if c_fix == BigUint::ZERO && terms.len() == 1 {
        let (pos, d) = terms[0];
        let idx = ((d.unsigned_abs() - 1) / 2) as usize;
        let row = mults[idx].as_ref().unwrap();
        let mut bits = Vec::with_capacity(out_len);
        bits.resize(pos, FALSE_WIRE);
        let take = row_width.min(out_len - pos);
        bits.extend_from_slice(&row[..take]);
        bits.resize(out_len, FALSE_WIRE);
        return BigIntWires { bits };
    }

    let mut acc_sum: Vec<WireId> = (0..out_len)
        .map(|i| {
            if c_fix.bit(i as u64) {
                TRUE_WIRE
            } else {
                FALSE_WIRE
            }
        })
        .collect();
    let mut acc_carry = vec![FALSE_WIRE; out_len];

    let get_row = |circuit: &mut C, d: i32| -> Vec<WireId> {
        let idx = ((d.unsigned_abs() - 1) / 2) as usize;
        let base = mults[idx].as_ref().unwrap();
        if d < 0 {
            invert_bits(circuit, base)
        } else {
            base.clone()
        }
    };

    let start_idx = if c_fix == BigUint::ZERO {
        let (pos0, d0) = terms[0];
        let row0 = get_row(circuit, d0);
        let take0 = row_width.min(out_len.saturating_sub(pos0));
        acc_sum[pos0..(pos0 + take0)].copy_from_slice(&row0[..take0]);

        if terms.len() >= 2 {
            let (pos1, d1) = terms[1];
            let row1 = get_row(circuit, d1);
            let take1 = row_width.min(out_len.saturating_sub(pos1));
            acc_carry[pos1..(pos1 + take1)].copy_from_slice(&row1[..take1]);
            2
        } else {
            1
        }
    } else {
        let (pos0, d0) = terms[0];
        let row0 = get_row(circuit, d0);
        let take0 = row_width.min(out_len.saturating_sub(pos0));
        acc_carry[pos0..(pos0 + take0)].copy_from_slice(&row0[..take0]);
        1
    };

    // Strict 2-row streaming CSA in ascending bit-position order using reusable `csa_step_3to2`.
    for &(pos, d) in &terms[start_idx..] {
        let row = get_row(circuit, d);
        let s_win: Vec<WireId> = (0..row_width)
            .map(|i| acc_sum.get(pos + i).copied().unwrap_or(FALSE_WIRE))
            .collect();
        let c_win: Vec<WireId> = (0..row_width)
            .map(|i| acc_carry.get(pos + i).copied().unwrap_or(FALSE_WIRE))
            .collect();

        let (sum_w, carry_w) = csa_step_3to2(
            circuit,
            &[
                BigIntWires { bits: s_win },
                BigIntWires { bits: c_win },
                BigIntWires { bits: row },
            ],
        );

        if pos < out_len {
            acc_carry[pos] = FALSE_WIRE;
        }
        let s_take = row_width.min(out_len.saturating_sub(pos));
        acc_sum[pos..(pos + s_take)].copy_from_slice(&sum_w.bits[..s_take]);
        let c_take = row_width.min(out_len.saturating_sub(pos + 1));
        acc_carry[(pos + 1)..(pos + 1 + c_take)].copy_from_slice(&carry_w.bits[..c_take]);
    }

    add::add_without_carry(
        circuit,
        &BigIntWires { bits: acc_sum },
        &BigIntWires { bits: acc_carry },
    )
}

#[bn_component(arity = "power", offcircuit_args = "c,power")]
pub fn mul_by_constant_modulo_power_two<C: CircuitContext>(
    circuit: &mut C,
    a: &BigIntWires,
    c: &BigUint,
    power: usize,
) -> BigIntWires {
    const PER_CHUNK: usize = 8;

    let len = a.len();
    assert!(power < 2 * len, "power must be < 2*len");

    let ones: Vec<usize> = super::bits_from_biguint_with_len(c, len)
        .expect("constant must fit into `len` bits")
        .into_iter()
        .enumerate()
        .filter_map(|(i, bit)| (i < power && bit).then_some(i))
        .collect();

    let mut result_bits = vec![FALSE_WIRE; power];

    if ones.is_empty() {
        return BigIntWires { bits: result_bits };
    }

    for (chunk_idx, chunk) in ones.chunks(PER_CHUNK).enumerate() {
        let prev = result_bits;
        let chunk_indices: Vec<usize> = chunk.to_vec();

        let input_wires_len = a.len() + prev.len();
        let a_len_bytes = (a.len() as u64).to_le_bytes();
        let c_bytes = c.to_bytes_le();
        let power_bytes = (power as u64).to_le_bytes();
        let chunk_idx_bytes = (chunk_idx as u64).to_le_bytes();

        result_bits = circuit.with_named_child(
            crate::component_key!(
                "mul_by_const_mod_2p",
                a_len = &a_len_bytes[..],
                c = &c_bytes[..],
                power = &power_bytes[..],
                chunk_idx = &chunk_idx_bytes[..];
                power,
                input_wires_len
            ),
            (a.bits.clone(), prev),
            move |ctx, inputs| {
                let (a, mut res) = inputs.clone();
                let a = BigIntWires { bits: a };

                for &i in &chunk_indices {
                    let number_of_bits = (power - i).min(len);
                    if number_of_bits == 0 {
                        continue;
                    }

                    let a_slice = BigIntWires {
                        bits: a.bits[0..number_of_bits].to_vec(),
                    };
                    let addition_wires = BigIntWires {
                        bits: res[i..(i + number_of_bits)].to_vec(),
                    };

                    let new_bits = add::add(ctx, &a_slice, &addition_wires);

                    if i + number_of_bits < power {
                        res[i..(i + number_of_bits + 1)].copy_from_slice(&new_bits.bits);
                    } else {
                        res[i..(i + number_of_bits)]
                            .copy_from_slice(&new_bits.bits[..number_of_bits]);
                    }
                }

                res
            },
            power,
        );
    }

    BigIntWires { bits: result_bits }
}

#[cfg(test)]
mod tests {
    use std::{array, collections::HashMap};

    use num_bigint::RandBigInt;
    use rand::{SeedableRng, rngs::StdRng};
    use test_log::test;
    use tracing::{debug, trace};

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

        fn from_biguints(n_bits: usize, bns: [BigUint; N]) -> Self {
            Self { len: n_bits, bns }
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

        fn from_biguint(n_bits: usize, bn: BigUint) -> Self {
            Self { len: n_bits, bn }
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

        assert_eq!(expected, actual);
    }

    const NUM_BITS: usize = 8;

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
        let max_val = (1u64 << NUM_BITS) - 1;
        test_mul_operation(NUM_BITS, max_val, 1, max_val as u128, mul_naive);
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
        let test_cases = [(5, 7), (13, 19), (1, 255), (17, 23)];
        for (a, b) in test_cases {
            test_mul_operation(NUM_BITS, a, b, (a as u128) * (b as u128), mul_naive);
            test_mul_operation(NUM_BITS, b, a, (a as u128) * (b as u128), mul_naive);
        }
    }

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
        test_mul_operation(5, 1, 1, 1, mul_karatsuba);
        test_mul_operation(5, 1, 2, 2, mul_karatsuba);
        test_mul_operation(6, 1, 3, 3, mul_karatsuba);
        test_mul_operation(8, 1, 42, 42, mul_karatsuba);
    }

    #[test]
    fn test_mul_karatsuba_max_values() {
        let max_val = (1u64 << NUM_BITS) - 1;
        test_mul_operation(NUM_BITS, max_val, 1, max_val as u128, mul_karatsuba);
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
            test_mul_operation(NUM_BITS, a, b, (a as u128) * (b as u128), mul_karatsuba);
            test_mul_operation(NUM_BITS, b, a, (a as u128) * (b as u128), mul_karatsuba);
        }
    }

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
            let expected = (a as u128) * (b as u128);
            test_mul_operation(NUM_BITS, a, b, expected, mul_naive);
            test_mul_operation(NUM_BITS, a, b, expected, mul_karatsuba);
            test_mul_operation(NUM_BITS, a, b, expected, mul);
        }
    }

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
        test_mul_by_constant_operation(NUM_BITS, 42, 0, 0, mul_by_constant);
    }

    #[test]
    fn test_mul_by_constant_one() {
        test_mul_by_constant_operation(NUM_BITS, 42, 1, 42, mul_by_constant);
    }

    #[test]
    fn test_mul_by_constant_max_values() {
        let max_val = (1u64 << NUM_BITS) - 1;
        test_mul_by_constant_operation(NUM_BITS, max_val, 1, max_val as u128, mul_by_constant);
        test_mul_by_constant_operation(NUM_BITS, 1, max_val, max_val as u128, mul_by_constant);
        test_mul_by_constant_operation(
            NUM_BITS,
            max_val,
            max_val,
            (max_val as u128) * (max_val as u128),
            mul_by_constant,
        );
    }

    #[test]
    fn test_mul_by_constant_powers_of_two() {
        test_mul_by_constant_operation(NUM_BITS, 17, 2, 34, mul_by_constant);
        test_mul_by_constant_operation(NUM_BITS, 17, 4, 68, mul_by_constant);
        test_mul_by_constant_operation(NUM_BITS, 17, 8, 136, mul_by_constant);
        test_mul_by_constant_operation(NUM_BITS, 17, 16, 272, mul_by_constant);
    }

    #[test]
    fn test_mul_by_constant_381_edges_and_random() {
        let mut rng = StdRng::seed_from_u64(0x5eed_0381);
        let max_381 = (BigUint::from(1u8) << 381usize) - 1u8;
        let bls_p = BigUint::parse_bytes(
            b"1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab",
            16,
        )
        .unwrap();

        let constants = [
            BigUint::ZERO,
            BigUint::from(1u8),
            BigUint::from(2u8),
            BigUint::from(1u8) << 380usize,
            max_381.clone(),
            bls_p.clone(),
            rng.gen_biguint(381),
        ];

        for c in &constants {
            for a in [
                BigUint::ZERO,
                BigUint::from(1u8),
                max_381.clone(),
                rng.gen_biguint(381),
            ] {
                let expected = &a * c;
                let input = SingleInput::from_biguint(381, a);
                let res: StreamingResult<ExecuteMode, _, BigUint> =
                    CircuitBuilder::streaming_execute(input, 200_000, |root, aw| {
                        let out = mul_by_constant(root, aw, c);
                        assert_eq!(out.len(), 762);
                        out
                    });
                assert_eq!(res.output_value, expected);
            }
        }
    }

    #[test]
    fn test_mul_381_toom3_edges_and_random() {
        let mut rng = StdRng::seed_from_u64(0x1003_0381);
        let max_381 = (BigUint::from(1u8) << 381usize) - 1u8;
        let chunk_max = (BigUint::from(1u8) << 127usize) - 1u8;
        let max_neg_a_m1 = &chunk_max << 127usize;
        let max_pos_a_m1 = &chunk_max | (&chunk_max << 254usize);

        let pairs = [
            (BigUint::ZERO, BigUint::ZERO),
            (BigUint::from(1u8), max_381.clone()),
            (max_381.clone(), max_381.clone()),
            (max_neg_a_m1.clone(), max_neg_a_m1.clone()),
            (max_neg_a_m1.clone(), max_pos_a_m1.clone()),
            (max_pos_a_m1, max_neg_a_m1),
            (rng.gen_biguint(381), rng.gen_biguint(381)),
            (rng.gen_biguint(381), rng.gen_biguint(381)),
        ];

        for (a, b) in pairs {
            let expected = &a * &b;
            let input = Input::from_biguints(381, [a, b]);
            let res: StreamingResult<ExecuteMode, _, BigUint> =
                CircuitBuilder::streaming_execute(input, 400_000, |root, inp| {
                    let [aw, bw] = inp;
                    let out = mul(root, aw, bw);
                    assert_eq!(out.len(), 762);
                    out
                });
            assert_eq!(res.output_value, expected);
        }
    }

    #[test]
    fn test_square_small_and_381() {
        let mut rng = StdRng::seed_from_u64(0x5a00_0381);

        for width in [1usize, 2, 5, 13, 15, 16, 43, 94, 95, 127] {
            let max_v = (BigUint::from(1u8) << width) - 1u8;
            for a in [
                BigUint::ZERO,
                BigUint::from(1u8),
                max_v,
                rng.gen_biguint(width as u64),
            ] {
                let expected = &a * &a;
                let input = SingleInput::from_biguint(width, a);
                let res: StreamingResult<ExecuteMode, _, BigUint> =
                    CircuitBuilder::streaming_execute(input, 200_000, |root, aw| {
                        let out = square(root, aw);
                        assert_eq!(out.len(), width * 2);
                        out
                    });
                assert_eq!(res.output_value, expected);
            }
        }

        let max_381 = (BigUint::from(1u8) << 381usize) - 1u8;
        let chunk_max = (BigUint::from(1u8) << 127usize) - 1u8;
        for a in [
            BigUint::ZERO,
            BigUint::from(1u8),
            BigUint::from(2u8),
            &chunk_max << 127usize,
            max_381,
            rng.gen_biguint(381),
        ] {
            let expected = &a * &a;
            let input = SingleInput::from_biguint(381, a);
            let res: StreamingResult<ExecuteMode, _, BigUint> =
                CircuitBuilder::streaming_execute(input, 300_000, |root, aw| {
                    let out = square(root, aw);
                    assert_eq!(out.len(), 762);
                    out
                });
            assert_eq!(res.output_value, expected);
        }
    }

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

        let expected = (100u64 * 3) % 256u64;
        let expected_big = BigUint::from(expected);
        let expected_fn = res.get_wire_bits_fn(&expected_big).unwrap();

        let actual = res.to_bitmask(|w| actual_fn.get(&w).copied().unwrap());
        let expected = res.to_bitmask(|w| expected_fn(w).unwrap());

        assert_eq!(expected, actual);
    }

    #[test]
    fn test_mul_by_constant_modulo_power_two_overflow() {
        let input = SingleInput::new(NUM_BITS, 100);
        let c = BigUint::from(5u64);
        let power = 8;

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

        let expected = (100u64 * 5) % 256;
        let expected_big = BigUint::from(expected);
        let expected_fn = res.get_wire_bits_fn(&expected_big).unwrap();

        let actual = res.to_bitmask(|w| actual_fn.get(&w).copied().unwrap());
        let expected = res.to_bitmask(|w| expected_fn(w).unwrap());

        assert_eq!(expected, actual);
    }

    #[test]
    fn test_mul_naive_different_bit_sizes() {
        const SMALL_BITS: usize = 4;
        const LARGE_BITS: usize = 16;

        test_mul_operation(SMALL_BITS, 7, 5, 35, mul_naive);
        test_mul_operation(SMALL_BITS, 15, 15, 225, mul_naive);

        test_mul_operation(LARGE_BITS, 255, 255, 65025, mul_naive);
        test_mul_operation(LARGE_BITS, 1000, 1000, 1_000_000, mul_naive);
    }

    #[test]
    fn test_mul_naive_random_properties() {
        for a in [0, 1, 7, 15, 42, 100, 255] {
            test_mul_operation(NUM_BITS, a, 1, a as u128, mul_naive);
        }

        for a in [1, 7, 15, 42, 100, 255] {
            test_mul_operation(NUM_BITS, a, 0, 0, mul_naive);
        }
    }

    /// Verify that `mul` uses no more non-free (AND) gates than either `mul_naive`
    /// or `mul_karatsuba` across representative bit widths up to 381.
    #[test]
    fn mul_policy_beats_naive_and_karatsuba_nonfree_gates() {
        fn and_count_for<F>(n_bits: usize, op: F) -> u64
        where
            F: Fn(&mut Execute, &BigIntWires, &BigIntWires) -> BigIntWires,
        {
            let input = Input::<2>::new(n_bits, [1, 1]);
            let result: StreamingResult<ExecuteMode, _, Vec<bool>> =
                CircuitBuilder::streaming_execute(input, 400_000, |root, input| {
                    let [a, b] = input;
                    op(root, a, b).to_wires_vec()
                });
            result.gate_count.nonfree_gate_count()
        }

        for len in [1usize, 2, 5, 13, 14, 24, 43, 89, 90, 127, 254, 381] {
            let karatsuba_and = and_count_for(len, super::mul_karatsuba);
            let selected_and = and_count_for(len, super::mul);
            assert!(
                selected_and <= karatsuba_and,
                "len={len}: mul ANDs ({selected_and}) exceeded karatsuba ({karatsuba_and})"
            );
            if len <= 64 {
                let naive_and = and_count_for(len, super::mul_naive);
                assert!(
                    selected_and <= naive_and,
                    "len={len}: mul ANDs ({selected_and}) exceeded naive ({naive_and})"
                );
            }
        }
    }
}
