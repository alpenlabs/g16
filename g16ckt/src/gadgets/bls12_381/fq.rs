use std::sync::LazyLock;

use ark_bls12_381::Fq as NativeFq;
use ark_ff::{AdditiveGroup, BigInteger, Field, PrimeField};

use crate::{
    CircuitContext, Gate, WireId, calculate_montgomery_constants,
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

struct MontgomeryConstants {
    r: NativeFq,
    r_inverse: NativeFq,
    p_inverse: BigUint,
}

// The circuit radix is fixed by the wire width, independently of arkworks' limb count.
static MONTGOMERY: LazyLock<MontgomeryConstants> = LazyLock::new(|| {
    let r = BigUint::from(1u8) << Fq::N_BITS;
    let (r_inverse, p_inverse) =
        calculate_montgomery_constants(BigUint::from(NativeFq::MODULUS), r.clone());
    MontgomeryConstants {
        r: NativeFq::from(r),
        r_inverse: NativeFq::from(r_inverse),
        p_inverse,
    }
});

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
    #[component]
    fn montgomery_reduce(circuit: &mut impl CircuitContext, x: BigIntWires) -> Self {
        assert_eq!(x.len(), 2 * Self::N_BITS);
        let (low, high) = x.split_at(Self::N_BITS);
        let q = bigint::mul_by_constant_modulo_power_two(
            circuit,
            &low,
            &MONTGOMERY.p_inverse,
            Self::N_BITS,
        );
        let qp = bigint::mul_by_constant(circuit, &q, &BigUint::from(NativeFq::MODULUS));
        // qp and x have identical low halves. Both are below pR, so their high
        // halves are canonical and field subtraction handles any borrow.
        let (_, qp_high) = qp.split_at(Self::N_BITS);
        Self::sub(circuit, &Self(high), &Self(qp_high))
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

    fn sqrt_exponent() -> BigUint {
        (BigUint::from(NativeFq::MODULUS) + 1u8) >> 2
    }

    #[component]
    fn sqrt_candidate_montgomery(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        // Since p = 3 mod 4, a^((p+1)/4) is a root whenever a is a square.
        // Start with the leading one of the fixed exponent.
        let exponent = Self::sqrt_exponent();
        let mut root = a.clone();
        for i in (0..exponent.bits() - 1).rev() {
            root = Self::square_montgomery(circuit, &root);
            if exponent.bit(i) {
                root = Self::mul_montgomery(circuit, &root, a);
            }
        }
        root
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
        assert_eq!(MONTGOMERY.p_inverse, p.modinv(&r).unwrap());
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
        for x in [BigUint::from(1u8), p.clone(), &p * &r - 1u8] {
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
    fn sqrt_exponent_is_exact() {
        let exponent = Fq::sqrt_exponent();
        assert_eq!(&exponent * 4u8, BigUint::from(NativeFq::MODULUS) + 1u8);
        for x in sqrt_inputs() {
            let candidate = x.pow(exponent.to_u64_digits());
            assert_eq!(candidate.square() == x, x.sqrt().is_some());
        }
    }

    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "run the full square-root circuit with --release"
    )]
    fn streaming_square_roots_check_validity_in_montgomery_form() {
        for x in sqrt_inputs() {
            let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
                Fq::to_bits(Fq::as_montgomery(x)),
                16384,
                |ctx, wires| {
                    let a = Fq::from_wires(wires).unwrap();
                    let (root, valid) = Fq::sqrt_montgomery(ctx, &a);
                    let mut output = root.to_wires_vec();
                    output.push(valid);
                    output
                },
            );
            let (bits, flag) = result.output_value.split_at(Fq::N_BITS);
            assert_eq!(flag, &[x.sqrt().is_some()]);
            if flag[0] {
                let root = Fq::from_montgomery(Fq::from_bits(bits).unwrap());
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
