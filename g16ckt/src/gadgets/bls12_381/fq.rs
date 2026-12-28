use std::sync::LazyLock;

use ark_bls12_381::Fq as NativeFq;
use ark_ff::{AdditiveGroup, BigInteger, Field, PrimeField};

use crate::{
    CircuitContext, Gate, WireId,
    circuit::{FALSE_WIRE, FromWires, WiresArity, WiresObject},
    component,
    gadgets::{
        basic,
        bigint::{self, BigIntWires, BigUint},
    },
};

mod inverse;

/// A BLS12-381 base-field element on 381 wires, least significant bit first.
/// Constructing wires checks their count only. Arithmetic assumes a canonical input.
#[derive(Clone, Debug)]
pub struct Fq(BigIntWires);

#[derive(Clone, Copy)]
struct U0StageSpec {
    w_in: usize,
    w_a: usize,
    w_b: usize,
    w_c: usize,
    w_out: usize,
}

// Tight bit widths for r_k = q * u0^k with 0 <= q < 2^381 and u0 = 0xd201_0000_0001.
// Each stage computes a = r + (r << 32), b = 7r, c = 15b = 105r, r_next = a + (c << 41).
const U0_STAGES: [U0StageSpec; 6] = [
    U0StageSpec {
        w_in: 381,
        w_a: 414,
        w_b: 384,
        w_c: 388,
        w_out: 429,
    },
    U0StageSpec {
        w_in: 429,
        w_a: 461,
        w_b: 432,
        w_c: 436,
        w_out: 477,
    },
    U0StageSpec {
        w_in: 477,
        w_a: 509,
        w_b: 480,
        w_c: 484,
        w_out: 525,
    },
    U0StageSpec {
        w_in: 525,
        w_a: 557,
        w_b: 527,
        w_c: 531,
        w_out: 572,
    },
    U0StageSpec {
        w_in: 572,
        w_a: 604,
        w_b: 575,
        w_c: 579,
        w_out: 620,
    },
    U0StageSpec {
        w_in: 620,
        w_a: 652,
        w_b: 623,
        w_c: 627,
        w_out: 668,
    },
];

const THREE_P_WIDTH: usize = 764;
const STAGE_OFFSETS: [usize; 6] = [16, 32, 49, 65, 81, 96];
const STAGE_BUF_SIZES: [usize; 6] = [16, 16, 17, 16, 16, 15];

#[derive(Clone, Copy)]
enum WindowOp {
    Square(usize),
    MulOdd(usize),
}

struct PowSchedule {
    init_odd: usize,
    ops: Vec<WindowOp>,
}

struct MontgomeryConstants {
    r: NativeFq,
    r_inverse: NativeFq,
    offset_p: BigUint,
    offset_2p: BigUint,
    three_p_offset: [bool; THREE_P_WIDTH],
    pow_p_minus_3_over_4: PowSchedule,
}

fn build_pow_schedule(exponent: &BigUint, window_bits: usize) -> PowSchedule {
    let n_bits = exponent.bits() as usize;
    assert!(n_bits > 0);
    let mut i = n_bits;
    let mut init_odd = None;
    let mut ops = Vec::new();

    while i > 0 {
        i -= 1;
        if !exponent.bit(i as u64) {
            ops.push(WindowOp::Square(1));
            continue;
        }
        let low = i.saturating_sub(window_bits - 1);
        let mut j = low;
        while !exponent.bit(j as u64) {
            j += 1;
        }
        let win_len = i - j + 1;
        let mut val = 0usize;
        for k in (j..=i).rev() {
            val = (val << 1) | usize::from(exponent.bit(k as u64));
        }
        debug_assert!(val & 1 == 1 && val < (1 << window_bits));
        let odd_idx = val >> 1;
        if init_odd.is_none() {
            init_odd = Some(odd_idx);
        } else {
            ops.push(WindowOp::Square(win_len));
            ops.push(WindowOp::MulOdd(odd_idx));
        }
        i = j;
    }

    PowSchedule {
        init_odd: init_odd.expect("exponent is nonzero"),
        ops,
    }
}

// The circuit radix is fixed by the wire width, independently of arkworks' limb count.
static MONTGOMERY: LazyLock<MontgomeryConstants> = LazyLock::new(|| {
    let p = BigUint::from(NativeFq::MODULUS);
    let r_big = BigUint::from(1u8) << Fq::N_BITS;
    let r = NativeFq::from(r_big);
    let r_inverse = r.inverse().expect("R is invertible mod p");

    let offset_p = (BigUint::from(1u8) << Fq::N_BITS) - &p;
    let offset_2p = (BigUint::from(1u8) << (Fq::N_BITS + 1)) - (&p << 1usize);

    // Fold 3p*R and the two's-complement corrections for -(r_5 << 81) and -(r_6 << 96)
    // modulo 2^764 into one compile-time constant. Since 96 + W6 == 764, 2^(96 + W6) = 0 mod 2^764.
    let mod_764 = BigUint::from(1u8) << THREE_P_WIDTH;
    let c_const = (((&p * 3u8) << Fq::N_BITS)
        + (BigUint::from(1u8) << 81usize)
        + (BigUint::from(1u8) << 96usize)
        + (&mod_764 - (BigUint::from(1u8) << (81 + U0_STAGES[4].w_out))))
        % &mod_764;
    let three_p_offset = std::array::from_fn(|i| c_const.bit(i as u64));

    let exp_p_minus_3_over_4 = (&p - 3u8) >> 2usize;
    let pow_p_minus_3_over_4 = build_pow_schedule(&exp_p_minus_3_over_4, 5);

    MontgomeryConstants {
        r,
        r_inverse,
        offset_p,
        offset_2p,
        three_p_offset,
        pow_p_minus_3_over_4,
    }
});

struct U0Stage {
    spec: U0StageSpec,
    r_ring: [WireId; 32],
    b_ring: [WireId; 4],
    c_ring: [WireId; 41],
    carry_a: WireId,
    borrow_b: WireId,
    borrow_c: WireId,
    carry_r: WireId,
}

impl U0Stage {
    fn new(spec: U0StageSpec) -> Self {
        Self {
            spec,
            r_ring: [FALSE_WIRE; 32],
            b_ring: [FALSE_WIRE; 4],
            c_ring: [FALSE_WIRE; 41],
            carry_a: FALSE_WIRE,
            borrow_b: FALSE_WIRE,
            borrow_c: FALSE_WIRE,
            carry_r: FALSE_WIRE,
        }
    }

    fn step_a(
        &mut self,
        circuit: &mut impl CircuitContext,
        i: usize,
        r_bit: Option<WireId>,
    ) -> Option<WireId> {
        if i >= self.spec.w_a {
            return None;
        }
        if i < 32 {
            return r_bit;
        }
        let r_prev = self.r_ring[i % 32];
        if i == 32 {
            let (s, c) = basic::half_adder(circuit, r_bit.unwrap(), r_prev);
            self.carry_a = c;
            Some(s)
        } else if i < self.spec.w_in {
            let (s, c) = basic::full_adder(circuit, r_bit.unwrap(), r_prev, self.carry_a);
            self.carry_a = c;
            Some(s)
        } else if i < self.spec.w_in + 32 {
            if i == self.spec.w_a - 1 {
                let s = circuit.issue_wire();
                circuit.add_gate(Gate::xor(r_prev, self.carry_a, s));
                Some(s)
            } else {
                let (s, c) = basic::half_adder(circuit, r_prev, self.carry_a);
                self.carry_a = c;
                Some(s)
            }
        } else {
            Some(self.carry_a)
        }
    }

    fn step_b(
        &mut self,
        circuit: &mut impl CircuitContext,
        i: usize,
        r_bit: Option<WireId>,
    ) -> Option<WireId> {
        if i >= self.spec.w_b {
            return None;
        }
        if i == 0 {
            let r0 = r_bit.unwrap();
            self.borrow_b = r0;
            return Some(r0);
        }
        if i < 3 {
            let ri = r_bit.unwrap();
            let diff = circuit.issue_wire();
            let borrow = circuit.issue_wire();
            circuit.add_gate(Gate::xor(ri, self.borrow_b, diff));
            circuit.add_gate(Gate::or(ri, self.borrow_b, borrow));
            self.borrow_b = borrow;
            return Some(diff);
        }
        let r_prev3 = self.r_ring[(i - 3) % 32];
        if i < self.spec.w_in {
            let (d, br) = basic::full_subtracter(circuit, r_prev3, r_bit.unwrap(), self.borrow_b);
            self.borrow_b = br;
            Some(d)
        } else if i == self.spec.w_b - 1 {
            let d = circuit.issue_wire();
            circuit.add_gate(Gate::xor(r_prev3, self.borrow_b, d));
            Some(d)
        } else {
            let (d, br) = basic::half_subtracter(circuit, r_prev3, self.borrow_b);
            self.borrow_b = br;
            Some(d)
        }
    }

    fn commit_r(&mut self, i: usize, r_bit: Option<WireId>) {
        if i < self.spec.w_in {
            self.r_ring[i % 32] = r_bit.unwrap();
        }
    }

    fn step_c(
        &mut self,
        circuit: &mut impl CircuitContext,
        i: usize,
        b_bit: Option<WireId>,
    ) -> Option<WireId> {
        if i >= self.spec.w_c {
            return None;
        }
        if i == 0 {
            let b0 = b_bit.unwrap();
            self.borrow_c = b0;
            return Some(b0);
        }
        if i < 4 {
            let bi = b_bit.unwrap();
            let diff = circuit.issue_wire();
            let borrow = circuit.issue_wire();
            circuit.add_gate(Gate::xor(bi, self.borrow_c, diff));
            circuit.add_gate(Gate::or(bi, self.borrow_c, borrow));
            self.borrow_c = borrow;
            return Some(diff);
        }
        let b_prev4 = self.b_ring[i % 4];
        if i < self.spec.w_b {
            let (d, br) = basic::full_subtracter(circuit, b_prev4, b_bit.unwrap(), self.borrow_c);
            self.borrow_c = br;
            Some(d)
        } else if i == self.spec.w_c - 1 {
            let d = circuit.issue_wire();
            circuit.add_gate(Gate::xor(b_prev4, self.borrow_c, d));
            Some(d)
        } else {
            let (d, br) = basic::half_subtracter(circuit, b_prev4, self.borrow_c);
            self.borrow_c = br;
            Some(d)
        }
    }

    fn commit_b(&mut self, i: usize, b_bit: Option<WireId>) {
        if i < self.spec.w_b {
            self.b_ring[i % 4] = b_bit.unwrap();
        }
    }

    fn step_r_next(
        &mut self,
        circuit: &mut impl CircuitContext,
        i: usize,
        a_bit: Option<WireId>,
    ) -> Option<WireId> {
        if i >= self.spec.w_out {
            return None;
        }
        if i < 41 {
            return a_bit;
        }
        let c_prev = self.c_ring[i % 41];
        if i == 41 {
            let (s, c) = basic::half_adder(circuit, a_bit.unwrap(), c_prev);
            self.carry_r = c;
            Some(s)
        } else if i < self.spec.w_a {
            if i - 41 < self.spec.w_c {
                let (s, c) = basic::full_adder(circuit, a_bit.unwrap(), c_prev, self.carry_r);
                self.carry_r = c;
                Some(s)
            } else {
                let (s, c) = basic::half_adder(circuit, a_bit.unwrap(), self.carry_r);
                self.carry_r = c;
                Some(s)
            }
        } else if i == self.spec.w_out - 1 {
            let s = circuit.issue_wire();
            circuit.add_gate(Gate::xor(c_prev, self.carry_r, s));
            Some(s)
        } else {
            let (s, c) = basic::half_adder(circuit, c_prev, self.carry_r);
            self.carry_r = c;
            Some(s)
        }
    }

    fn commit_c(&mut self, i: usize, c_bit: Option<WireId>) {
        if i < self.spec.w_c {
            self.c_ring[i % 41] = c_bit.unwrap();
        }
    }
}

fn xor_combo(
    circuit: &mut impl CircuitContext,
    combos: &mut [Option<WireId>; 16],
    mask: usize,
) -> WireId {
    if let Some(wire) = combos[mask] {
        return wire;
    }
    let lsb = mask & mask.wrapping_neg();
    let base = xor_combo(circuit, combos, mask ^ lsb);
    let bit = combos[lsb].expect("single-bit indicator is initialized");
    let out = circuit.issue_wire();
    circuit.add_gate(Gate::xor(base, bit, out));
    combos[mask] = Some(out);
    out
}

impl WiresArity for Fq {
    const ARITY: usize = Self::N_BITS;
}

impl WiresObject for Fq {
    fn to_wires_vec(&self) -> Vec<WireId> {
        self.0.to_wires_vec()
    }

    fn clone_from(&self, wire_gen: &mut impl FnMut() -> WireId) -> Self {
        Self(self.0.clone_from(wire_gen))
    }
}

impl FromWires for Fq {
    fn from_wires(wires: &[WireId]) -> Option<Self> {
        (wires.len() == Self::N_BITS).then(|| Self(BigIntWires::from_bits(wires.iter().copied())))
    }
}

impl Fq {
    pub const N_BITS: usize = NativeFq::MODULUS_BIT_SIZE as usize;

    /// Encode a native field element as canonical little-endian bits on the host.
    pub fn to_bits(value: NativeFq) -> [bool; Self::N_BITS] {
        let integer = value.into_bigint();
        std::array::from_fn(|i| integer.get_bit(i))
    }

    /// Decode little-endian bits into a native field element on the host.
    /// Reject the wrong width and integers at or above the modulus.
    pub fn from_bits(bits: &[bool]) -> Option<NativeFq> {
        if bits.len() != Self::N_BITS {
            return None;
        }
        NativeFq::from_bigint(BigInteger::from_bits_le(bits))
    }

    // Keep the full 382-bit sum s, including the carry. For R = 2^381 and s < 2p,
    // s + R - p is below 2R and its high bit is set exactly when s >= p.
    fn reduce_sum(circuit: &mut impl CircuitContext, mut sum: BigIntWires) -> Self {
        let mut reduced = bigint::add_constant_without_carry(circuit, &sum, &MONTGOMERY.offset_p);
        let reduce = reduced.pop().unwrap();
        sum.pop();
        Self(bigint::select(circuit, &reduced, &sum, reduce))
    }

    /// Compute 2a mod p for 0 <= a < p.
    pub fn double(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let twice = bigint::double(circuit, &a.0);
        Self::reduce_sum(circuit, twice)
    }

    /// Compute (a + b) mod p.
    pub fn add(circuit: &mut impl CircuitContext, a: &Self, b: &Self) -> Self {
        let sum = bigint::add(circuit, &a.0, &b.0);
        Self::reduce_sum(circuit, sum)
    }

    /// Add a constant modulo p. Adding zero reuses the input wires.
    pub fn add_constant(circuit: &mut impl CircuitContext, a: &Self, b: &NativeFq) -> Self {
        if *b == NativeFq::ZERO {
            return a.clone();
        }
        let sum = bigint::add_constant(circuit, &a.0, &BigUint::from(*b));
        Self::reduce_sum(circuit, sum)
    }

    /// Compute (a - b) mod p.
    pub fn sub(circuit: &mut impl CircuitContext, a: &Self, b: &Self) -> Self {
        let mut difference = bigint::sub(circuit, &a.0, &b.0);
        let borrow = difference.pop().unwrap();
        // On borrow the low bits hold 2^381 + a - b. Adding p drops that extra 2^381.
        let corrected = bigint::add_constant_without_carry(
            circuit,
            &difference,
            &BigUint::from(NativeFq::MODULUS),
        );
        Self(bigint::select(circuit, &corrected, &difference, borrow))
    }

    /// Compute the additive inverse, keeping zero canonical.
    pub fn neg(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let zero = Self(BigIntWires::new(|| FALSE_WIRE, Self::N_BITS));
        Self::sub(circuit, &zero, a)
    }

    /// Divide by two in the field.
    pub fn half(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let floor = bigint::half(circuit, &a.0);
        // For odd a, (a + p)/2 = floor(a/2) + (p + 1)/2.
        let offset = (BigUint::from(NativeFq::MODULUS) + 1u8) >> 1;
        let corrected = bigint::add_constant_without_carry(circuit, &floor, &offset);
        Self(bigint::select(circuit, &corrected, &floor, a.0.bits[0]))
    }

    /// Divide a canonical field element by three.
    #[component]
    pub fn div3(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let mut quotient = a.0.clone();
        let (mut low, mut high) = (FALSE_WIRE, FALSE_WIRE);
        for bit in quotient.bits.iter_mut().rev() {
            // Long division with remainder r = 2*high + low in {0, 1, 2}.
            // For t = 2r + bit, the two cases giving t >= 3 are disjoint.
            let [low_and_bit, q, next_high] = std::array::from_fn(|_| circuit.issue_wire());
            circuit.add_gate(Gate::and(low, *bit, low_and_bit));
            circuit.add_gate(Gate::xor(high, low_and_bit, q));

            // The next remainder t - 3q fits in two bits, so use (t + q) mod 4.
            let (next_low, carry) = basic::half_adder(circuit, *bit, q);
            circuit.add_gate(Gate::xor(low, carry, next_high));
            (low, high) = (next_low, next_high);
            *bit = q;
        }

        // For p = 3k + 1, the field corrections for remainders 1 and 2 are
        // (2p + 1)/3 = 2k + 1 and (p + 2)/3 = k + 1, respectively.
        // Because low and high are mutually exclusive, select the correction bit
        // per position via Free-XOR and add once without overflow.
        let k = BigUint::from(NativeFq::MODULUS) / 3u8;
        let c1 = &k * 2u8 + 1u8;
        let c2 = k + 1u8;
        let both = circuit.issue_wire();
        circuit.add_gate(Gate::xor(low, high, both));
        let correction = BigIntWires::from_bits((0..Self::N_BITS).map(|i| {
            match (c1.bit(i as u64), c2.bit(i as u64)) {
                (false, false) => FALSE_WIRE,
                (true, false) => low,
                (false, true) => high,
                (true, true) => both,
            }
        }));
        Self(bigint::add_without_carry(circuit, &quotient, &correction))
    }

    /// Divide a canonical field element by five.
    #[component]
    pub fn div5(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let mut quotient = a.0.clone();
        let (mut r0, mut r1, mut r2) = (FALSE_WIRE, FALSE_WIRE, FALSE_WIRE);
        for bit in quotient.bits.iter_mut().rev() {
            // Long division with remainder r = 4*r2 + 2*r1 + r0 in {0..4}.
            // For t = 2r + bit in {0..9}, t >= 5 iff r2 == 1 or (r1 == 1 and (r0 | bit)).
            // Next remainder t - 5q == (4*r1 + 2*r0 + bit + 3q) mod 8, where the
            // carry out of bit 1 simplifies to q & (r0 | bit).
            let [r0_or_b, r1_and, q, nr0, c0, c1, r0_xor_q, nr1, nr2] =
                std::array::from_fn(|_| circuit.issue_wire());
            circuit.add_gate(Gate::or(r0, *bit, r0_or_b));
            circuit.add_gate(Gate::and(r1, r0_or_b, r1_and));
            circuit.add_gate(Gate::xor(r2, r1_and, q));
            circuit.add_gate(Gate::xor(*bit, q, nr0));
            circuit.add_gate(Gate::and(*bit, q, c0));
            circuit.add_gate(Gate::and(q, r0_or_b, c1));
            circuit.add_gate(Gate::xor(r0, q, r0_xor_q));
            circuit.add_gate(Gate::xor(r0_xor_q, c0, nr1));
            circuit.add_gate(Gate::xor(r1, c1, nr2));
            (r0, r1, r2) = (nr0, nr1, nr2);
            *bit = q;
        }

        // For p = 5k + 2, the field corrections r * 5^-1 mod p for r = 1..4 are
        // 2k + 1, 4k + 2, k + 1, and 3k + 2. Each satisfies quotient + c_r < p.
        let k = BigUint::from(NativeFq::MODULUS) / 5u8;
        let corrections = [&k * 2u8 + 1u8, &k * 4u8 + 2u8, &k + 1u8, &k * 3u8 + 2u8];

        // Since r in {0..4}, r2 == 1 implies r1 == r0 == 0, so one-hot indicators
        // for r = 1..4 require only a single AND gate.
        let [is_3, is_2, is_1] = std::array::from_fn(|_| circuit.issue_wire());
        circuit.add_gate(Gate::and(r1, r0, is_3));
        circuit.add_gate(Gate::xor(r1, is_3, is_2));
        circuit.add_gate(Gate::xor(r0, is_3, is_1));
        let is_4 = r2;

        let mut combos = [None; 16];
        combos[0] = Some(FALSE_WIRE);
        combos[1] = Some(is_1);
        combos[2] = Some(is_2);
        combos[4] = Some(is_3);
        combos[8] = Some(is_4);

        let corr_bits = (0..Self::N_BITS)
            .map(|i| {
                let mut mask = 0usize;
                for (j, c) in corrections.iter().enumerate() {
                    if c.bit(i as u64) {
                        mask |= 1 << j;
                    }
                }
                xor_combo(circuit, &mut combos, mask)
            })
            .collect();
        let correction = BigIntWires { bits: corr_bits };
        Self(bigint::add_without_carry(circuit, &quotient, &correction))
    }

    /// Halve in the field, then divide the canonical result by three.
    #[component]
    pub fn div6(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let half = Self::half(circuit, a);
        Self::div3(circuit, &half)
    }

    /// Encode a native value as the circuit residue aR mod p, where R = 2^381.
    pub fn as_montgomery(a: NativeFq) -> NativeFq {
        a * MONTGOMERY.r
    }

    /// Decode a circuit Montgomery residue on the host.
    pub fn from_montgomery(a: NativeFq) -> NativeFq {
        a * MONTGOMERY.r_inverse
    }

    pub(super) fn montgomery_constant(a: NativeFq) -> Self {
        let residue = BigUint::from(Self::as_montgomery(a));
        Self(BigIntWires::new_constant(Self::N_BITS, &residue).unwrap())
    }

    pub(super) fn equal(circuit: &mut impl CircuitContext, a: &Self, b: &Self) -> WireId {
        bigint::equal(circuit, &a.0, &b.0)
    }

    pub(super) fn select(
        circuit: &mut impl CircuitContext,
        yes: &Self,
        no: &Self,
        condition: WireId,
    ) -> Self {
        Self(bigint::select(circuit, &yes.0, &no.0, condition))
    }

    /// Compute x/R mod p for a double-width integer `0 <= x < pR`.
    ///
    /// Exploits BLS12-381's sparse cyclotomic identity `3p = u^6 + 2u^5 - 2u^3 - u + 1`
    /// with `u = 2^16 * u0`, `u0 = 1 + 2^32 + 105 * 2^41`, `105 = 7 * 15`.
    /// Evaluating
    /// `T = X + 3p*R + (r_1 << 16) + (r_3 << 49) - (r_5 << 81) - (r_6 << 96) mod 2^764`
    /// bit-sliced column by column feeds `q[i] = T[i]` for `i < 381` acyclically
    /// (every `r_k` term is shifted by >= 16 bits), yielding `Q = T[381..764] < 4p`
    /// with `Q*R = X + (R - q)*3p = X (mod p)`. Two conditional subtractions
    /// canonicalize `Q` to `[0, p)`.
    #[component]
    fn montgomery_reduce(circuit: &mut impl CircuitContext, x: BigIntWires) -> Self {
        assert_eq!(x.len(), 2 * Self::N_BITS);

        let mut stages = U0_STAGES.map(U0Stage::new);
        let mut bufs: [Vec<WireId>; 6] = STAGE_BUF_SIZES.map(|sz| vec![FALSE_WIRE; sz]);
        let mut col_carries: Vec<WireId> = Vec::with_capacity(8);
        let mut next_carries: Vec<WireId> = Vec::with_capacity(8);
        let mut q_bits = Vec::with_capacity(THREE_P_WIDTH - Self::N_BITS);
        let mut col_bits: Vec<WireId> = Vec::with_capacity(12);

        for i in 0..THREE_P_WIDTH {
            let mut active = [false; 6];
            let mut js = [0usize; 6];
            let mut r_ins = [None; 6];
            for k in 0..6 {
                if i >= STAGE_OFFSETS[k] {
                    let j = i - STAGE_OFFSETS[k];
                    if j < U0_STAGES[k].w_out {
                        active[k] = true;
                        js[k] = j;
                        if j < U0_STAGES[k].w_in {
                            r_ins[k] = Some(bufs[k][j % STAGE_BUF_SIZES[k]]);
                        }
                    }
                }
            }

            // Interleave the four sub-operations across all active stages in column i
            // so carry/borrow chains are separated across stages in gate stream order.
            let mut a_bits = [None; 6];
            let mut b_bits = [None; 6];
            let mut c_bits = [None; 6];
            let mut stage_outs = [None; 6];

            for k in 0..6 {
                if active[k] {
                    a_bits[k] = stages[k].step_a(circuit, js[k], r_ins[k]);
                }
            }
            for k in 0..6 {
                if active[k] {
                    b_bits[k] = stages[k].step_b(circuit, js[k], r_ins[k]);
                    stages[k].commit_r(js[k], r_ins[k]);
                }
            }
            for k in 0..6 {
                if active[k] {
                    c_bits[k] = stages[k].step_c(circuit, js[k], b_bits[k]);
                    stages[k].commit_b(js[k], b_bits[k]);
                }
            }
            for k in 0..6 {
                if active[k] {
                    stage_outs[k] = stages[k].step_r_next(circuit, js[k], a_bits[k]);
                    stages[k].commit_c(js[k], c_bits[k]);
                }
            }

            for k in 0..5 {
                if active[k] && js[k] < U0_STAGES[k + 1].w_in {
                    bufs[k + 1][js[k] % STAGE_BUF_SIZES[k + 1]] = stage_outs[k].unwrap();
                }
            }

            col_bits.clear();
            col_bits.extend_from_slice(&col_carries);
            col_carries.clear();
            if i < x.len() {
                col_bits.push(x.bits[i]);
            }
            if let Some(w) = stage_outs[0] {
                col_bits.push(w);
            }
            if let Some(w) = stage_outs[2] {
                col_bits.push(w);
            }
            if let Some(w) = stage_outs[4] {
                let inv = circuit.issue_wire();
                circuit.add_gate(Gate::not(w, inv));
                col_bits.push(inv);
            }
            if let Some(w) = stage_outs[5] {
                let inv = circuit.issue_wire();
                circuit.add_gate(Gate::not(w, inv));
                col_bits.push(inv);
            }

            let const_one = MONTGOMERY.three_p_offset[i];
            let t_bit = if i + 1 == THREE_P_WIDTH {
                // Top column mod 2^764 needs parity only, with no carry out.
                let mut acc = col_bits[0];
                for &w in &col_bits[1..] {
                    let next = circuit.issue_wire();
                    circuit.add_gate(Gate::xor(acc, w, next));
                    acc = next;
                }
                if const_one {
                    let inv = circuit.issue_wire();
                    circuit.add_gate(Gate::not(acc, inv));
                    inv
                } else {
                    acc
                }
            } else {
                let mut head = 0usize;
                while col_bits.len() - head >= 3 {
                    let (s, cout) = basic::full_adder(
                        circuit,
                        col_bits[head],
                        col_bits[head + 1],
                        col_bits[head + 2],
                    );
                    head += 3;
                    col_bits.push(s);
                    next_carries.push(cout);
                }
                let rem = &col_bits[head..];
                match (rem.len(), const_one) {
                    (2, true) => {
                        let [s, cout] = std::array::from_fn(|_| circuit.issue_wire());
                        circuit.add_gate(Gate::xnor(rem[0], rem[1], s));
                        circuit.add_gate(Gate::or(rem[0], rem[1], cout));
                        next_carries.push(cout);
                        s
                    }
                    (1, true) => {
                        let s = circuit.issue_wire();
                        circuit.add_gate(Gate::not(rem[0], s));
                        next_carries.push(rem[0]);
                        s
                    }
                    (2, false) => {
                        let (s, cout) = basic::half_adder(circuit, rem[0], rem[1]);
                        next_carries.push(cout);
                        s
                    }
                    (1, false) => rem[0],
                    _ => unreachable!("every column in 0..764 has at least one input wire"),
                }
            };

            std::mem::swap(&mut col_carries, &mut next_carries);
            if i < Self::N_BITS {
                bufs[0][i % STAGE_BUF_SIZES[0]] = t_bit;
            } else {
                q_bits.push(t_bit);
            }
        }

        // Canonicalize 383-bit Q < 4p to [0, p): subtract 2p if Q >= 2p, then p if Q1 >= p.
        let mut q = BigIntWires { bits: q_bits };
        let mut reduced_2p = bigint::add_constant_without_carry(circuit, &q, &MONTGOMERY.offset_2p);
        let ge_2p = reduced_2p.pop().unwrap();
        q.pop();
        let q1 = bigint::select(circuit, &reduced_2p, &q, ge_2p);
        Self::reduce_sum(circuit, q1)
    }

    /// Encode standard wires by multiplying by R² and reducing once.
    pub fn to_montgomery_wires(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        Self::mul_by_constant_montgomery(circuit, a, &MONTGOMERY.r.square())
    }

    /// Decode Montgomery wires to a standard canonical integer.
    pub fn from_montgomery_wires(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let mut x = a.0.clone();
        x.bits.resize(2 * Self::N_BITS, FALSE_WIRE);
        Self::montgomery_reduce(circuit, x)
    }

    /// Multiply two Montgomery residues and retain one factor of R.
    pub fn mul_montgomery(circuit: &mut impl CircuitContext, a: &Self, b: &Self) -> Self {
        let product = bigint::mul(circuit, &a.0, &b.0);
        Self::montgomery_reduce(circuit, product)
    }

    /// Square a Montgomery residue and retain one factor of R.
    pub fn square_montgomery(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let product = bigint::square(circuit, &a.0);
        Self::montgomery_reduce(circuit, product)
    }

    /// Raise a Montgomery residue to `(p - 3) / 4` using a `w = 5` sliding-window chain.
    pub(super) fn pow_p_minus_3_over_4_montgomery(
        circuit: &mut impl CircuitContext,
        a: &Self,
    ) -> Self {
        let schedule = &MONTGOMERY.pow_p_minus_3_over_4;
        let a2 = Self::square_montgomery(circuit, a);
        let mut odd_powers = Vec::with_capacity(16);
        odd_powers.push(a.clone());
        for _ in 1..16 {
            let next = Self::mul_montgomery(circuit, odd_powers.last().unwrap(), &a2);
            odd_powers.push(next);
        }

        let mut acc = odd_powers[schedule.init_odd].clone();
        for &op in &schedule.ops {
            match op {
                WindowOp::Square(n) => {
                    for _ in 0..n {
                        acc = Self::square_montgomery(circuit, &acc);
                    }
                }
                WindowOp::MulOdd(idx) => {
                    acc = Self::mul_montgomery(circuit, &acc, &odd_powers[idx]);
                }
            }
        }
        acc
    }

    fn sqrt_candidate_montgomery(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        // Since p = 3 mod 4, a * a^((p-3)/4) = a^((p+1)/4) is a root whenever a is a square.
        let pow = Self::pow_p_minus_3_over_4_montgomery(circuit, a);
        Self::mul_montgomery(circuit, a, &pow)
    }

    /// Return a Montgomery root candidate and a wire indicating whether its
    /// square equals the canonical Montgomery input. Zero is valid. Callers
    /// must discard the candidate when the wire is false.
    pub fn sqrt_montgomery(circuit: &mut impl CircuitContext, a: &Self) -> (Self, WireId) {
        let root = Self::sqrt_candidate_montgomery(circuit, a);
        let square = Self::square_montgomery(circuit, &root);
        let valid = bigint::equal(circuit, &square.0, &a.0);
        (root, valid)
    }

    /// Compute ab/R mod p. For a Montgomery product, encode b with [`Self::as_montgomery`].
    pub fn mul_by_constant_montgomery(
        circuit: &mut impl CircuitContext,
        a: &Self,
        b: &NativeFq,
    ) -> Self {
        if *b == NativeFq::ZERO {
            return Self(BigIntWires::new(|| FALSE_WIRE, Self::N_BITS));
        }
        if *b == MONTGOMERY.r {
            return a.clone();
        }
        let product = bigint::mul_by_constant(circuit, &a.0, &BigUint::from(*b));
        Self::montgomery_reduce(circuit, product)
    }
}

#[cfg(test)]
mod tests {
    use ark_ff::UniformRand;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;
    use crate::circuit::CircuitBuilder;

    // Compare the raw bits so accidental reduction during decoding cannot hide a bug.
    pub(super) fn assert_outputs(bits: &[bool], expected: &[NativeFq]) {
        assert_eq!(bits.len(), expected.len() * 381);
        for (actual, value) in bits.chunks_exact(381).zip(expected) {
            assert_eq!(actual, &value.into_bigint().to_bits_le()[..381]);
        }
    }

    #[test]
    fn canonical_little_endian_bits() {
        let mut bits = [false; 381];
        let mut integer = BigUint::ZERO;
        for i in [0, 7, 8, 127, 255, 380] {
            bits[i] = true;
            integer.set_bit(i as u64, true);
        }
        let value = NativeFq::from(integer);
        assert_eq!(Fq::to_bits(value), bits);
        assert_eq!(Fq::from_bits(&bits), Some(value));
        assert_eq!(Fq::from_bits(&[false; 380]), None);
        assert_eq!(Fq::from_bits(&[false; 382]), None);
        assert_eq!(Fq::from_bits(&NativeFq::MODULUS.to_bits_le()[..381]), None);
        assert_eq!(Fq::from_bits(&[true; 381]), None);
    }

    #[test]
    fn wire_count_and_order_are_exact() {
        assert_eq!(Fq::ARITY, 381);
        let ids: Vec<_> = (2..384).map(WireId).collect();
        assert!(Fq::from_wires(&ids[..380]).is_none());
        assert!(Fq::from_wires(&ids).is_none());
        let value = Fq::from_wires(&ids[..381]).unwrap();
        assert_eq!(value.to_wires_vec(), ids[..381]);
        let mut next = ids[1..].iter().copied();
        let copy = WiresObject::clone_from(&value, &mut || next.next().unwrap());
        assert_eq!(copy.to_wires_vec(), ids[1..]);
    }

    #[test]
    fn streaming_double_matches_canonical_arkworks_bits() {
        let half = NativeFq::from_bigint(NativeFq::MODULUS_MINUS_ONE_DIV_TWO).unwrap();
        let high = NativeFq::from(BigUint::from(1u8) << 380usize);
        for x in [
            NativeFq::ZERO,
            NativeFq::ONE,
            half,
            half + NativeFq::ONE,
            high,
            -NativeFq::ONE,
        ] {
            let bits = Fq::to_bits(x);
            assert_eq!(Fq::from_bits(&bits), Some(x));
            let result =
                CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(bits, 4096, |ctx, wires| {
                    Fq::double(ctx, &Fq::from_wires(wires).unwrap()).to_wires_vec()
                });
            assert_outputs(&result.output_value, &[x + x]);
        }
    }

    #[test]
    fn sums_and_differences_handle_carry_borrow_and_zero() {
        let (zero, one) = (NativeFq::ZERO, NativeFq::ONE);
        let high = NativeFq::from(BigUint::from(1u8) << 380usize);
        for (x, y) in [
            (zero, zero),
            (zero, one),
            (one, one),
            (-one, zero),
            (-one, one),
            (one, -one),
            (high - one, high),
            (high, high),
            (-one, -one),
        ] {
            let mut input = [false; 2 * Fq::N_BITS];
            input[..Fq::N_BITS].copy_from_slice(&Fq::to_bits(x));
            input[Fq::N_BITS..].copy_from_slice(&Fq::to_bits(y));
            let result =
                CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 8192, |ctx, wires| {
                    let (left, right) = wires.split_at(Fq::N_BITS);
                    let a = Fq::from_wires(left).unwrap();
                    let b = Fq::from_wires(right).unwrap();
                    (
                        Fq::add(ctx, &a, &b),
                        Fq::add_constant(ctx, &a, &y),
                        Fq::sub(ctx, &a, &b),
                        Fq::neg(ctx, &a),
                    )
                        .to_wires_vec()
                });
            assert_outputs(&result.output_value, &[x + y, x + y, x - y, -x]);
        }
    }

    #[test]
    fn same_width_constants_work_in_one_streaming_context() {
        let high = NativeFq::from(BigUint::from(1u8) << 380usize);
        let constants = [high, high + NativeFq::ONE, high];
        let x = high - NativeFq::ONE;
        let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
            Fq::to_bits(x),
            8192,
            |ctx, wires| {
                let a = Fq::from_wires(wires).unwrap();
                constants
                    .iter()
                    .flat_map(|b| Fq::add_constant(ctx, &a, b).to_wires_vec())
                    .collect()
            },
        );
        assert_outputs(&result.output_value, &constants.map(|b| x + b));
    }

    #[test]
    fn division_handles_both_parities_and_all_remainders() {
        let three = NativeFq::from(3u8);
        let five = NativeFq::from(5u8);
        let six = NativeFq::from(6u8);
        let mut rng = ChaCha20Rng::seed_from_u64(77);
        let random_samples = std::iter::repeat_with(|| NativeFq::rand(&mut rng)).take(12);
        for x in (0..=6u8)
            .map(NativeFq::from)
            .chain((1..=6u8).map(|i| -NativeFq::from(i)))
            .chain(random_samples)
        {
            let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
                Fq::to_bits(x),
                8192,
                |ctx, wires| {
                    let a = Fq::from_wires(wires).unwrap();
                    let half = Fq::half(ctx, &a);
                    let third = Fq::div3(ctx, &a);
                    let fifth = Fq::div5(ctx, &a);
                    let sixth = Fq::div6(ctx, &a);
                    let repeated = Fq::div6(ctx, &sixth);
                    [half, third, fifth, sixth, repeated]
                        .iter()
                        .flat_map(Fq::to_wires_vec)
                        .collect()
                },
            );
            assert_outputs(
                &result.output_value,
                &[
                    x / NativeFq::from(2u8),
                    x / three,
                    x / five,
                    x / six,
                    x / six / six,
                ],
            );
        }
    }

    fn checked_montgomery_radix() -> NativeFq {
        let p = BigUint::parse_bytes(
            b"1a0111ea397fe69a4b1ba7b6434bacd7\
              64774b84f38512bf6730d2a0f6b0f624\
              1eabfffeb153ffffb9feffffffffaaab",
            16,
        )
        .unwrap();
        let r = BigUint::from(1u8) << 381usize;
        assert_eq!(BigUint::from(NativeFq::MODULUS), p);
        assert_eq!(BigUint::from(MONTGOMERY.r), &r % &p);
        assert_eq!(BigUint::from(MONTGOMERY.r_inverse), r.modinv(&p).unwrap());

        let u = BigUint::from(0xd201_0000_0001_0000u64);
        let u0 = &u >> 16usize;
        let u2 = &u * &u;
        let u3 = &u2 * &u;
        let u5 = &u3 * &u2;
        let u6 = &u3 * &u3;
        assert_eq!(&p * 3u8 + (&u3 << 1usize) + &u, u6 + (&u5 << 1usize) + 1u8);

        let mut r_max = &r - 1u8;
        for spec in U0_STAGES {
            assert_eq!(r_max.bits() as usize, spec.w_in);
            assert_eq!((&r_max + (&r_max << 32usize)).bits() as usize, spec.w_a);
            assert_eq!((&r_max * 7u8).bits() as usize, spec.w_b);
            assert_eq!((&r_max * 105u8).bits() as usize, spec.w_c);
            r_max *= &u0;
            assert_eq!(r_max.bits() as usize, spec.w_out);
        }
        NativeFq::from(r)
    }

    #[test]
    fn montgomery_constants_match_integer_arithmetic() {
        checked_montgomery_radix();
    }

    #[test]
    fn montgomery_conversion_matches_the_circuit_radix() {
        let r = NativeFq::from(BigUint::from(1u8) << 381usize);
        for x in [NativeFq::ZERO, NativeFq::ONE, -NativeFq::ONE] {
            let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
                Fq::to_bits(x),
                16384,
                |ctx, wires| {
                    let a = Fq::from_wires(wires).unwrap();
                    let encoded = Fq::to_montgomery_wires(ctx, &a);
                    let decoded = Fq::from_montgomery_wires(ctx, &encoded);
                    [encoded, decoded]
                        .iter()
                        .flat_map(Fq::to_wires_vec)
                        .collect()
                },
            );
            assert_outputs(&result.output_value, &[x * r, x]);
            assert_eq!(Fq::as_montgomery(x), x * r);
            assert_eq!(Fq::from_montgomery(x * r), x);
        }
    }

    #[test]
    fn montgomery_reduction_handles_borrow_and_upper_bound() {
        let p = BigUint::from(NativeFq::MODULUS);
        let r = BigUint::from(1u8) << 381usize;
        let r_inverse = r.modinv(&p).unwrap();
        let max_q_low = ((&r - 1u8) * (&p * 3u8)) % &r;
        let mut rng = ChaCha20Rng::seed_from_u64(2026);
        let random_cases = (0..16).map(|_| {
            let a = BigUint::from(NativeFq::rand(&mut rng));
            let b = BigUint::from(NativeFq::rand(&mut rng));
            a * b
        });
        let cases = [
            BigUint::ZERO,
            BigUint::from(1u8),
            BigUint::from(2u8),
            &p - 1u8,
            p.clone(),
            &p + 1u8,
            &r - 1u8,
            r.clone(),
            &r + 1u8,
            (&p - 1u8) * (&p - 1u8),
            max_q_low.clone(),
            max_q_low + (&p - 1u8) * &r,
            &p * &r - 1u8,
        ]
        .into_iter()
        .chain(random_cases);
        for x in cases {
            let bits: [bool; 2 * Fq::N_BITS] = std::array::from_fn(|i| x.bit(i as u64));
            let result =
                CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(bits, 16384, |ctx, wires| {
                    Fq::montgomery_reduce(ctx, BigIntWires::from_bits(*wires)).to_wires_vec()
                });
            assert_outputs(&result.output_value, &[NativeFq::from(x * &r_inverse % &p)]);
        }
    }

    #[test]
    fn montgomery_products_cover_the_odd_width_split() {
        let r_inverse = NativeFq::from(BigUint::from(1u8) << 381usize)
            .inverse()
            .unwrap();
        let dense = |byte| {
            NativeFq::from((BigUint::from(1u8) << 380usize) + BigUint::from_bytes_le(&[byte; 47]))
        };
        // Choose the encoded operands directly to exercise the highest product bits.
        for (x, y) in [
            (NativeFq::ZERO, NativeFq::ONE),
            (NativeFq::ONE, NativeFq::ONE),
            (-NativeFq::ONE, -NativeFq::ONE),
            (dense(0xa5), dense(0x5a)),
        ] {
            let mut input = [false; 2 * Fq::N_BITS];
            input[..Fq::N_BITS].copy_from_slice(&Fq::to_bits(x));
            input[Fq::N_BITS..].copy_from_slice(&Fq::to_bits(y));
            let result =
                CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 16384, |ctx, wires| {
                    let (left, right) = wires.split_at(Fq::N_BITS);
                    let a = Fq::from_wires(left).unwrap();
                    let b = Fq::from_wires(right).unwrap();
                    let product = Fq::mul_montgomery(ctx, &a, &b);
                    let square = Fq::square_montgomery(ctx, &a);
                    let decoded = Fq::from_montgomery_wires(ctx, &product);
                    [product, square, decoded]
                        .iter()
                        .flat_map(Fq::to_wires_vec)
                        .collect()
                });
            assert_outputs(
                &result.output_value,
                &[
                    x * y * r_inverse,
                    x.square() * r_inverse,
                    (x * r_inverse) * (y * r_inverse),
                ],
            );
        }
    }

    #[test]
    fn montgomery_products_distinguish_constants_in_one_stream() {
        let x = NativeFq::from(7u8);
        let max = -NativeFq::ONE;
        let constants = [
            NativeFq::ZERO,
            Fq::as_montgomery(NativeFq::ONE),
            NativeFq::ONE,
            max,
            max - NativeFq::ONE,
            max,
        ];
        let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
            Fq::to_bits(Fq::as_montgomery(x)),
            16384,
            |ctx, wires| {
                let a = Fq::from_wires(wires).unwrap();
                constants
                    .iter()
                    .flat_map(|c| Fq::mul_by_constant_montgomery(ctx, &a, c).to_wires_vec())
                    .collect()
            },
        );
        assert_outputs(&result.output_value, &constants.map(|c| x * c));
    }

    fn sqrt_inputs() -> [NativeFq; 5] {
        let dense =
            NativeFq::from((BigUint::from(1u8) << 380usize) + BigUint::from_bytes_le(&[0x5a; 47]))
                .square();
        assert!(dense.into_bigint().get_bit(380));
        assert!(Fq::as_montgomery(dense).into_bigint().get_bit(380));
        // Negating a nonzero square gives a nonresidue because p = 3 mod 4.
        [NativeFq::ZERO, NativeFq::ONE, dense, -NativeFq::ONE, -dense]
    }

    #[test]
    fn sqrt_exponent_schedule_is_exact() {
        let p = BigUint::from(NativeFq::MODULUS);
        let exp = (&p - 3u8) >> 2usize;
        assert_eq!(&exp * 4u8 + 3u8, p);

        let schedule = &MONTGOMERY.pow_p_minus_3_over_4;
        let mut reconstructed = BigUint::from(2 * schedule.init_odd + 1);
        let mut squares = 1usize; // a^2 precomputation
        let mut muls = 15usize; // a^3..a^31 precomputation
        for &op in &schedule.ops {
            match op {
                WindowOp::Square(n) => {
                    reconstructed <<= n;
                    squares += n;
                }
                WindowOp::MulOdd(idx) => {
                    reconstructed += 2 * idx + 1;
                    muls += 1;
                }
            }
        }
        assert_eq!(reconstructed, exp);
        assert_eq!(squares, 376);
        assert_eq!(muls, 81);

        for x in sqrt_inputs() {
            let pow = x.pow(exp.to_u64_digits());
            let candidate = x * pow;
            assert_eq!(candidate.square() == x, x.sqrt().is_some());
        }
    }

    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "run the full square-root circuit with --release"
    )]
    fn streaming_pow_and_square_roots_match_arkworks() {
        let exp = (BigUint::from(NativeFq::MODULUS) - 3u8) >> 2usize;
        for x in sqrt_inputs() {
            let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
                Fq::to_bits(Fq::as_montgomery(x)),
                16384,
                |ctx, wires| {
                    let a = Fq::from_wires(wires).unwrap();
                    let pow = Fq::pow_p_minus_3_over_4_montgomery(ctx, &a);
                    let (root, valid) = Fq::sqrt_montgomery(ctx, &a);
                    let mut output = pow.to_wires_vec();
                    output.extend(root.to_wires_vec());
                    output.push(valid);
                    output
                },
            );
            let (pow_bits, rest) = result.output_value.split_at(Fq::N_BITS);
            let (root_bits, flag) = rest.split_at(Fq::N_BITS);
            assert_outputs(pow_bits, &[Fq::as_montgomery(x.pow(exp.to_u64_digits()))]);
            assert_eq!(flag, &[x.sqrt().is_some()]);
            if flag[0] {
                let root = Fq::from_montgomery(Fq::from_bits(root_bits).unwrap());
                assert_eq!(root.square(), x);
            }
        }
    }

    #[test]
    #[ignore = "run the composed field circuit explicitly in release mode"]
    fn composed_field_operations_in_one_stream() {
        let r = checked_montgomery_radix();
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        let mut sample = |square| {
            std::iter::repeat_with(|| NativeFq::rand(&mut rng))
                .find(|x| x.into_bigint().get_bit(380) && x.sqrt().is_some() == square)
                .unwrap()
        };
        let (a, b) = (sample(true), sample(false));
        let values = [NativeFq::ZERO, NativeFq::ONE, -NativeFq::ONE, a, b];
        let constants = [a, b, a, b, a];
        let bits = values.map(Fq::to_bits);
        let input: [bool; 5 * Fq::N_BITS] =
            std::array::from_fn(|i| bits[i / Fq::N_BITS][i % Fq::N_BITS]);

        let result =
            CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 65_536, |ctx, wires| {
                let mut outputs = Vec::new();
                for (bits, c) in wires.chunks_exact(Fq::N_BITS).zip(constants) {
                    let x = Fq::from_wires(bits).unwrap();
                    let twice = Fq::double(ctx, &x);
                    let shifted = Fq::add_constant(ctx, &twice, &c);
                    let difference = Fq::sub(ctx, &x, &shifted);
                    let term = Fq::neg(ctx, &difference);
                    let sum = Fq::add(ctx, &twice, &term);
                    let half = Fq::half(ctx, &sum);
                    let sixth = Fq::div6(ctx, &half);
                    let factor = Fq::to_montgomery_wires(ctx, &term);
                    let quotient = Fq::to_montgomery_wires(ctx, &sixth);
                    let product = Fq::mul_montgomery(ctx, &factor, &quotient);
                    let square = Fq::square_montgomery(ctx, &product);
                    // The unencoded constant removes the remaining factor of R.
                    let scaled = Fq::mul_by_constant_montgomery(ctx, &square, &c);
                    let inverse = Fq::inverse(ctx, &term);
                    let inverse_mont = Fq::inverse_montgomery(ctx, &factor);
                    let recovered = Fq::mul_montgomery(ctx, &product, &inverse_mont);
                    let decoded = Fq::from_montgomery_wires(ctx, &recovered);
                    let encoded = Fq::to_montgomery_wires(ctx, &x);
                    let (root, valid) = Fq::sqrt_montgomery(ctx, &encoded);
                    for value in [
                        twice,
                        shifted,
                        difference,
                        term,
                        sum,
                        half,
                        sixth,
                        factor,
                        quotient,
                        product,
                        square,
                        scaled,
                        inverse,
                        inverse_mont,
                        recovered,
                        decoded,
                        encoded,
                        root,
                    ] {
                        outputs.extend(value.to_wires_vec());
                    }
                    outputs.push(valid);
                }
                outputs
            });

        let mut remaining = result.output_value.as_slice();
        for (x, c) in values.into_iter().zip(constants) {
            let twice = x + x;
            let term = x + c;
            let inverse = term.inverse().expect("all five x + c values are nonzero");
            let sum = twice + term;
            let half = sum / NativeFq::from(2u8);
            let sixth = half / NativeFq::from(6u8);
            let product = term * sixth;
            let expected = [
                twice,
                twice + c,
                -term,
                term,
                sum,
                half,
                sixth,
                term * r,
                sixth * r,
                product * r,
                product.square() * r,
                product.square() * c,
                inverse,
                inverse * r,
                sixth * r,
                sixth,
                x * r,
            ];
            let (actual, rest) = remaining.split_at(expected.len() * Fq::N_BITS);
            assert_outputs(actual, &expected);
            let (root, rest) = rest.split_at(Fq::N_BITS);
            let (&valid, rest) = rest.split_first().unwrap();
            assert_eq!(valid, x.sqrt().is_some());
            if valid {
                let root = NativeFq::from_bigint(BigInteger::from_bits_le(root)).unwrap();
                assert_eq!(root.square(), x * r.square());
            }
            remaining = rest;
        }
        assert!(remaining.is_empty());
    }
}
