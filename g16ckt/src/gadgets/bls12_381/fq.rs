use ark_bls12_381::Fq as NativeFq;
use ark_ff::{AdditiveGroup, BigInteger, PrimeField};

use crate::{
    CircuitContext, Gate, WireId,
    circuit::{FALSE_WIRE, FromWires, WiresArity, WiresObject},
    component,
    gadgets::{
        basic,
        bigint::{self, BigIntWires, BigUint},
    },
};

/// A BLS12-381 base-field element on 381 wires, least significant bit first.
/// Constructing wires checks their count only. Arithmetic assumes a canonical input.
#[derive(Clone, Debug)]
pub struct Fq(BigIntWires);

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

    /// Encode the canonical integer in little-endian bit order.
    pub fn to_bits(value: NativeFq) -> [bool; Self::N_BITS] {
        let integer = value.into_bigint();
        std::array::from_fn(|i| integer.get_bit(i))
    }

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
        let offset = (BigUint::from(1u8) << Self::N_BITS) - BigUint::from(NativeFq::MODULUS);
        let mut reduced = bigint::add_constant_without_carry(circuit, &sum, &offset);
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

    /// Halve in the field, then divide the canonical result by three.
    #[component]
    pub fn div6(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let mut quotient = Self::half(circuit, a).0;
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
        // A nonzero remainder implies quotient < k, so the selected sum is below p.
        let k = BigUint::from(NativeFq::MODULUS) / 3u8;
        let rem_one = bigint::add_constant_without_carry(circuit, &quotient, &(&k * 2u8 + 1u8));
        let rem_two = bigint::add_constant_without_carry(circuit, &quotient, &(k + 1u8));
        let result = bigint::select(circuit, &rem_one, &quotient, low);
        Self(bigint::select(circuit, &rem_two, &result, high))
    }
}

#[cfg(test)]
mod tests {
    use ark_ff::Field;

    use super::*;
    use crate::circuit::CircuitBuilder;

    // Compare the raw bits so accidental reduction during decoding cannot hide a bug.
    fn assert_outputs(bits: &[bool], expected: &[NativeFq]) {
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
        let six = NativeFq::from(6u8);
        for x in (0..=6u8)
            .map(NativeFq::from)
            .chain((1..=6u8).map(|i| -NativeFq::from(i)))
        {
            let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
                Fq::to_bits(x),
                8192,
                |ctx, wires| {
                    let a = Fq::from_wires(wires).unwrap();
                    let half = Fq::half(ctx, &a);
                    let sixth = Fq::div6(ctx, &a);
                    let repeated = Fq::div6(ctx, &sixth);
                    [half, sixth, repeated]
                        .iter()
                        .flat_map(Fq::to_wires_vec)
                        .collect()
                },
            );
            assert_outputs(
                &result.output_value,
                &[x / NativeFq::from(2u8), x / six, x / six / six],
            );
        }
    }
}
