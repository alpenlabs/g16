//! Weight-indexed 3:2 carry-save `BitHeap` compressor and exact-integer helpers.
//!
//! Static constants are represented explicitly with [`HeapBit::Zero`] and
//! [`HeapBit::One`]. Caller wires are always wrapped in [`HeapBit::Wire`]
//! without inspecting whether they equal `FALSE_WIRE` or `TRUE_WIRE`, keeping
//! `ComponentTemplatePool` metadata caching invariant across executions.

use num_bigint::BigUint;

use crate::{
    CircuitContext, Gate, WireId,
    circuit::{FALSE_WIRE, TRUE_WIRE},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeapBit {
    Zero,
    One,
    Wire(WireId),
}

impl HeapBit {
    #[inline]
    pub(crate) fn to_wire(self) -> WireId {
        match self {
            Self::Zero => FALSE_WIRE,
            Self::One => TRUE_WIRE,
            Self::Wire(w) => w,
        }
    }

    #[inline]
    pub(crate) fn is_one(self) -> bool {
        matches!(self, Self::One)
    }

    #[inline]
    pub(crate) fn is_zero(self) -> bool {
        matches!(self, Self::Zero)
    }
}

#[inline]
pub(crate) fn hb_not<C: CircuitContext>(ctx: &mut C, a: HeapBit) -> HeapBit {
    match a {
        HeapBit::Zero => HeapBit::One,
        HeapBit::One => HeapBit::Zero,
        HeapBit::Wire(w) => {
            let out = ctx.issue_wire();
            ctx.add_gate(Gate::not(w, out));
            HeapBit::Wire(out)
        }
    }
}

#[inline]
pub(crate) fn hb_xor<C: CircuitContext>(ctx: &mut C, a: HeapBit, b: HeapBit) -> HeapBit {
    match (a, b) {
        (HeapBit::Zero, x) | (x, HeapBit::Zero) => x,
        (HeapBit::One, x) | (x, HeapBit::One) => hb_not(ctx, x),
        (HeapBit::Wire(x), HeapBit::Wire(y)) => {
            let out = ctx.issue_wire();
            ctx.add_gate(Gate::xor(x, y, out));
            HeapBit::Wire(out)
        }
    }
}

#[inline]
pub(crate) fn hb_and<C: CircuitContext>(ctx: &mut C, a: HeapBit, b: HeapBit) -> HeapBit {
    match (a, b) {
        (HeapBit::Zero, _) | (_, HeapBit::Zero) => HeapBit::Zero,
        (HeapBit::One, x) | (x, HeapBit::One) => x,
        (HeapBit::Wire(x), HeapBit::Wire(y)) => {
            let out = ctx.issue_wire();
            ctx.add_gate(Gate::and(x, y, out));
            HeapBit::Wire(out)
        }
    }
}

#[inline]
fn split_three(a: HeapBit, b: HeapBit, c: HeapBit) -> ([WireId; 3], usize, usize) {
    let mut wires = [FALSE_WIRE; 3];
    let mut n_wires = 0;
    let mut ones = 0;
    for bit in [a, b, c] {
        match bit {
            HeapBit::Zero => {}
            HeapBit::One => ones += 1,
            HeapBit::Wire(w) => {
                wires[n_wires] = w;
                n_wires += 1;
            }
        }
    }
    (wires, n_wires, ones)
}

/// 1-AND majority: `d ^ ((a ^ d) & (b ^ d))`.
#[inline]
pub(crate) fn hb_maj1<C: CircuitContext>(
    ctx: &mut C,
    a: HeapBit,
    b: HeapBit,
    d: HeapBit,
) -> HeapBit {
    let (w, n, ones) = split_three(a, b, d);
    match (ones, n) {
        (2..=3, _) => HeapBit::One,
        (0, 0..=1) | (1, 0) => HeapBit::Zero,
        (1, 1) => HeapBit::Wire(w[0]),
        (0, 2) => hb_and(ctx, HeapBit::Wire(w[0]), HeapBit::Wire(w[1])),
        (1, 2) => {
            let (x, y) = (HeapBit::Wire(w[0]), HeapBit::Wire(w[1]));
            let xy = hb_xor(ctx, x, y);
            let and_xy = hb_and(ctx, x, y);
            hb_xor(ctx, xy, and_xy)
        }
        (0, 3) => {
            let (x, y, z) = (
                HeapBit::Wire(w[0]),
                HeapBit::Wire(w[1]),
                HeapBit::Wire(w[2]),
            );
            let xz = hb_xor(ctx, x, z);
            let yz = hb_xor(ctx, y, z);
            let t = hb_and(ctx, xz, yz);
            hb_xor(ctx, z, t)
        }
        _ => unreachable!("at most 3 inputs"),
    }
}

#[inline]
pub(crate) fn hb_half_adder<C: CircuitContext>(
    ctx: &mut C,
    a: HeapBit,
    b: HeapBit,
) -> (HeapBit, HeapBit) {
    match (a, b) {
        (HeapBit::Zero, x) | (x, HeapBit::Zero) => (x, HeapBit::Zero),
        (HeapBit::One, HeapBit::One) => (HeapBit::Zero, HeapBit::One),
        (HeapBit::One, HeapBit::Wire(x)) | (HeapBit::Wire(x), HeapBit::One) => {
            (hb_not(ctx, HeapBit::Wire(x)), HeapBit::Wire(x))
        }
        (HeapBit::Wire(x), HeapBit::Wire(y)) => (
            hb_xor(ctx, HeapBit::Wire(x), HeapBit::Wire(y)),
            hb_and(ctx, HeapBit::Wire(x), HeapBit::Wire(y)),
        ),
    }
}

#[inline]
pub(crate) fn hb_full_adder<C: CircuitContext>(
    ctx: &mut C,
    a: HeapBit,
    b: HeapBit,
    c: HeapBit,
) -> (HeapBit, HeapBit) {
    let (w, n, ones) = split_three(a, b, c);
    match (ones, n) {
        (0, 0) => (HeapBit::Zero, HeapBit::Zero),
        (0, 1) => (HeapBit::Wire(w[0]), HeapBit::Zero),
        (0, 2) => hb_half_adder(ctx, HeapBit::Wire(w[0]), HeapBit::Wire(w[1])),
        (1, 0) => (HeapBit::One, HeapBit::Zero),
        (1, 1) => hb_half_adder(ctx, HeapBit::One, HeapBit::Wire(w[0])),
        (2, 0) => (HeapBit::Zero, HeapBit::One),
        (2, 1) => (HeapBit::Wire(w[0]), HeapBit::One),
        (3, 0) => (HeapBit::One, HeapBit::One),
        (1, 2) => {
            let (x, y) = (HeapBit::Wire(w[0]), HeapBit::Wire(w[1]));
            let xy = hb_xor(ctx, x, y);
            let sum = hb_not(ctx, xy);
            let and_xy = hb_and(ctx, x, y);
            let carry = hb_xor(ctx, xy, and_xy);
            (sum, carry)
        }
        (0, 3) => {
            let (x, y, z) = (
                HeapBit::Wire(w[0]),
                HeapBit::Wire(w[1]),
                HeapBit::Wire(w[2]),
            );
            let xz = hb_xor(ctx, x, z);
            let yz = hb_xor(ctx, y, z);
            let sum = hb_xor(ctx, x, yz);
            let t = hb_and(ctx, xz, yz);
            let carry = hb_xor(ctx, z, t);
            (sum, carry)
        }
        _ => unreachable!("at most 3 inputs"),
    }
}

/// Full `(n + 1)`-bit adder over `HeapBit` slices (LSB first).
pub(crate) fn add_full_bits<C: CircuitContext>(
    ctx: &mut C,
    a: &[HeapBit],
    b: &[HeapBit],
) -> Vec<HeapBit> {
    let n = a.len();
    assert_eq!(n, b.len());
    if n == 0 {
        return vec![HeapBit::Zero];
    }
    let mut out = Vec::with_capacity(n + 1);
    let (s0, mut carry) = hb_half_adder(ctx, a[0], b[0]);
    out.push(s0);
    for i in 1..n {
        let (s, nc) = hb_full_adder(ctx, a[i], b[i], carry);
        out.push(s);
        carry = nc;
    }
    out.push(carry);
    out
}

/// `n`-bit adder modulo `2^n` (drops final carry without computing it).
pub(crate) fn add_mod2n_bits<C: CircuitContext>(
    ctx: &mut C,
    a: &[HeapBit],
    b: &[HeapBit],
) -> Vec<HeapBit> {
    let n = a.len();
    assert_eq!(n, b.len());
    if n == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(n);
    if n == 1 {
        out.push(hb_xor(ctx, a[0], b[0]));
        return out;
    }
    let (s0, mut carry) = hb_half_adder(ctx, a[0], b[0]);
    out.push(s0);
    for i in 1..n - 1 {
        let (s, nc) = hb_full_adder(ctx, a[i], b[i], carry);
        out.push(s);
        carry = nc;
    }
    let ab = hb_xor(ctx, a[n - 1], b[n - 1]);
    out.push(hb_xor(ctx, ab, carry));
    out
}

/// Subtract equal-width `b` from `a`, returning `(diff_mod_2n, borrow_out)`.
pub(crate) fn sub_with_borrow_bits<C: CircuitContext>(
    ctx: &mut C,
    a: &[HeapBit],
    b: &[HeapBit],
) -> (Vec<HeapBit>, HeapBit) {
    let n = a.len();
    assert_eq!(n, b.len());
    let mut out = Vec::with_capacity(n);
    let mut carry = HeapBit::One;
    for i in 0..n {
        let nb = hb_not(ctx, b[i]);
        let (s, nc) = hb_full_adder(ctx, a[i], nb, carry);
        out.push(s);
        carry = nc;
    }
    (out, hb_not(ctx, carry))
}

#[derive(Clone, Debug)]
pub(crate) struct BitHeap {
    cols: Vec<Vec<HeapBit>>,
    max_width: Option<usize>,
}

impl BitHeap {
    pub(crate) fn unbounded() -> Self {
        Self {
            cols: Vec::new(),
            max_width: None,
        }
    }

    pub(crate) fn mod2n(width: usize) -> Self {
        Self {
            cols: vec![Vec::new(); width],
            max_width: Some(width),
        }
    }

    #[inline]
    pub(crate) fn push(&mut self, weight: usize, b: HeapBit) {
        if b.is_zero() {
            return;
        }
        if let Some(mw) = self.max_width
            && weight >= mw
        {
            return;
        }
        if self.cols.len() <= weight {
            self.cols.resize(weight + 1, Vec::new());
        }
        self.cols[weight].push(b);
    }

    pub(crate) fn push_wires(&mut self, bits: &[WireId], shift: usize) {
        for (i, &w) in bits.iter().enumerate() {
            self.push(shift + i, HeapBit::Wire(w));
        }
    }

    pub(crate) fn push_heap_bits(&mut self, bits: &[HeapBit], shift: usize) {
        for (i, &b) in bits.iter().enumerate() {
            self.push(shift + i, b);
        }
    }

    pub(crate) fn push_const_biguint(&mut self, val: &BigUint, shift: usize) {
        let n_bits = val.bits() as usize;
        for i in 0..n_bits {
            if val.bit(i as u64) {
                self.push(shift + i, HeapBit::One);
            }
        }
    }

    /// Compress all columns using 3:2 CSA reduction followed by a minimal-AND ripple pass.
    pub(crate) fn compress<C: CircuitContext>(mut self, ctx: &mut C) -> Vec<WireId> {
        let top_col = self.max_width.map(|mw| mw.saturating_sub(1));

        let mut j = 0;
        while j < self.cols.len() {
            if Some(j) == top_col {
                let mut parity = HeapBit::Zero;
                let col = std::mem::take(&mut self.cols[j]);
                for b in col {
                    parity = hb_xor(ctx, parity, b);
                }
                self.cols[j].push(parity);
                j += 1;
                continue;
            }

            let mut ones = 0usize;
            let col = std::mem::take(&mut self.cols[j]);
            let mut vars = Vec::with_capacity(col.len());
            for b in col {
                match b {
                    HeapBit::Zero => {}
                    HeapBit::One => ones += 1,
                    HeapBit::Wire(w) => vars.push(HeapBit::Wire(w)),
                }
            }
            for _ in 0..(ones / 2) {
                self.push(j + 1, HeapBit::One);
            }
            if (ones & 1) == 1 {
                vars.push(HeapBit::One);
            }

            while vars.len() >= 3 {
                let x = vars.pop().unwrap();
                let y = vars.pop().unwrap();
                let z = vars.pop().unwrap();
                let (s, co) = hb_full_adder(ctx, x, y, z);
                vars.push(s);
                self.push(j + 1, co);
            }

            if vars.len() == 2 && vars.iter().any(|b| b.is_one()) {
                let x = vars.pop().unwrap();
                let y = vars.pop().unwrap();
                let (s, co) = hb_half_adder(ctx, x, y);
                vars.push(s);
                self.push(j + 1, co);
            }

            self.cols[j] = vars;
            j += 1;
        }

        if self.max_width.is_none() {
            while self.cols.last().is_some_and(Vec::is_empty) {
                self.cols.pop();
            }
        }

        let mut out = Vec::with_capacity(self.cols.len() + usize::from(self.max_width.is_none()));
        let mut carry = HeapBit::Zero;
        for (col_idx, col) in self.cols.iter().enumerate() {
            let is_top = Some(col_idx) == top_col;
            match col.as_slice() {
                [] => {
                    out.push(carry.to_wire());
                    carry = HeapBit::Zero;
                }
                [x] => {
                    if is_top {
                        out.push(hb_xor(ctx, *x, carry).to_wire());
                        carry = HeapBit::Zero;
                    } else {
                        let (s, nc) = hb_half_adder(ctx, *x, carry);
                        out.push(s.to_wire());
                        carry = nc;
                    }
                }
                [x, y] => {
                    if is_top {
                        let xy = hb_xor(ctx, *x, *y);
                        out.push(hb_xor(ctx, xy, carry).to_wire());
                        carry = HeapBit::Zero;
                    } else {
                        let (s, nc) = hb_full_adder(ctx, *x, *y, carry);
                        out.push(s.to_wire());
                        carry = nc;
                    }
                }
                _ => unreachable!("phase 1 guarantees <= 2 entries per column"),
            }
        }
        if self.max_width.is_none() && !carry.is_zero() {
            out.push(carry.to_wire());
        }
        out
    }
}

/// Compute `sum(pos) - sum(subs) mod 2^width` in a single `BitHeap` via two's complement.
pub(crate) fn heap_add_sub_mod2n<C: CircuitContext>(
    ctx: &mut C,
    width: usize,
    pos: &[(&[WireId], usize)],
    subs: &[(&[WireId], usize)],
) -> Vec<WireId> {
    let mut heap = BitHeap::mod2n(width);
    for &(bits, shift) in pos {
        heap.push_wires(bits, shift);
    }
    let modulus = BigUint::from(1u8) << width;
    let mut corr = BigUint::ZERO;
    for &(bits, shift) in subs {
        if shift >= width {
            continue;
        }
        let avail = (width - shift).min(bits.len());
        for (i, &w) in bits.iter().enumerate().take(avail) {
            heap.push(shift + i, hb_not(ctx, HeapBit::Wire(w)));
        }
        corr += BigUint::from(1u8) << shift;
        if shift + avail < width {
            let sub_hi = BigUint::from(1u8) << (shift + avail);
            corr += &modulus - sub_hi;
        }
    }
    corr %= &modulus;
    heap.push_const_biguint(&corr, 0);
    let mut res = heap.compress(ctx);
    res.resize(width, FALSE_WIRE);
    res
}

/// Return `neg ? (-x mod 2^width) : x` (zero-extended to `width` bits).
pub(crate) fn cond_neg_mod2n<C: CircuitContext>(
    ctx: &mut C,
    neg: WireId,
    x: &[WireId],
    width: usize,
) -> Vec<WireId> {
    if width == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(width);
    let x0 = x.first().copied().map_or(HeapBit::Zero, HeapBit::Wire);
    out.push(x0.to_wire());
    if width == 1 {
        return out;
    }
    let neg_hb = HeapBit::Wire(neg);
    let nx0 = hb_not(ctx, x0);
    let mut carry = hb_and(ctx, nx0, neg_hb);
    for i in 1..width {
        let xi = x.get(i).copied().map_or(HeapBit::Zero, HeapBit::Wire);
        let inv = hb_xor(ctx, xi, neg_hb);
        if i + 1 == width {
            out.push(hb_xor(ctx, inv, carry).to_wire());
        } else {
            let (s, nc) = hb_half_adder(ctx, inv, carry);
            out.push(s.to_wire());
            carry = nc;
        }
    }
    out
}

/// Exact division by `2^k + 1` on unsigned `x` guaranteed to satisfy `x = (2^k + 1) * q`,
/// emitting only the lowest `out_len` quotient bits (`k = 1` for 3, `k = 2` for 5).
pub(crate) fn div_2k_plus_1_exact<C: CircuitContext>(
    ctx: &mut C,
    x: &[WireId],
    out_len: usize,
    k: usize,
) -> Vec<WireId> {
    let w = out_len.min(x.len());
    if w == 0 {
        return Vec::new();
    }
    let mut q = Vec::with_capacity(w);
    for &xi in x.iter().take(k.min(w)) {
        q.push(HeapBit::Wire(xi));
    }
    let mut carry = HeapBit::Zero;
    for (i, &xi) in x.iter().enumerate().take(w).skip(k) {
        let t = hb_xor(ctx, HeapBit::Wire(xi), q[i - k]);
        let qi = hb_xor(ctx, t, carry);
        q.push(qi);
        if i + 1 < w {
            carry = hb_maj1(ctx, qi, q[i - k], carry);
        }
    }
    q.into_iter().map(HeapBit::to_wire).collect()
}
