use ark_ff::Field;

use super::{Fq, MONTGOMERY};
use crate::{
    CircuitContext, Gate, WireId,
    circuit::{FromWires, WiresArity, WiresObject},
    component,
    gadgets::bigint::{self, BigIntWires, BigUint},
};

// Every register has the field width, including the integer counters.
// k starts at one and increments at most once per step, so k <= 1 + 2 * Fq::N_BITS.
#[derive(Clone)]
struct Registers<const N: usize>([BigIntWires; N]);

impl<const N: usize> WiresArity for Registers<N> {
    const ARITY: usize = N * Fq::N_BITS;
}

impl<const N: usize> WiresObject for Registers<N> {
    fn to_wires_vec(&self) -> Vec<WireId> {
        self.0.to_wires_vec()
    }

    fn clone_from(&self, wire_gen: &mut impl FnMut() -> WireId) -> Self {
        Self(WiresObject::clone_from(&self.0, wire_gen))
    }
}

impl<const N: usize> FromWires for Registers<N> {
    fn from_wires(wires: &[WireId]) -> Option<Self> {
        if wires.len() != Self::ARITY {
            return None;
        }
        Some(Self(std::array::from_fn(|i| {
            let start = i * Fq::N_BITS;
            BigIntWires::from_bits(wires[start..start + Fq::N_BITS].iter().copied())
        })))
    }
}

// Include the actual length in each component key. At 381 bits the final
// chunks have two steps for the long loops and one for the middle loop.
fn chunk_lengths(rounds: usize) -> impl Iterator<Item = usize> {
    (0..rounds).step_by(4).map(move |i| (rounds - i).min(4))
}

impl Fq {
    /// Invert a nonzero canonical element in standard form.
    /// Zero produces a zero placeholder without a validity signal.
    /// Callers must establish the nonzero precondition separately.
    #[component]
    pub fn inverse(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let [odd, even] = bigint::odd_part(circuit, &a.0);
        let v = Self(odd);
        let neg = Self::neg(circuit, &v);
        let u = bigint::half(circuit, &neg.0);
        let constant = |x: u8| BigIntWires::new_constant(Self::N_BITS, &BigUint::from(x)).unwrap();

        // For nonzero a, binary extended GCD maintains u*s + v*r = p and
        // odd*s = v*2^k mod p. Positive u and v keep r and s below p.
        // Each active step drops at least one bit from u or v. Stop at v = 1.
        let mut state = Registers([u, v.0, constant(1), constant(2), constant(1)]);
        for steps in chunk_lengths(2 * Self::N_BITS) {
            state = inverse_chunk(circuit, state, steps);
        }
        let [_, _, _, s, k] = state.0;

        // Recover 1/a from s = 2^k / odd by removing both powers of two.
        let mut pair = Registers([s, even]);
        for steps in chunk_lengths(Self::N_BITS) {
            pair = divide_even_chunk(circuit, pair, steps);
        }
        let [s, _] = pair.0;
        let mut pair = Registers([s, k]);
        for steps in chunk_lengths(2 * Self::N_BITS) {
            pair = divide_exponent_chunk(circuit, pair, steps);
        }
        let [s, _] = pair.0;
        Self(s)
    }

    /// Invert a nonzero Montgomery residue xR, returning x⁻¹R.
    /// As in [`Self::inverse`], callers must check nonzero separately.
    pub fn inverse_montgomery(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let raw = Self::inverse(circuit, a);
        // (xR)⁻¹ * R³ / R = x⁻¹R.
        Self::mul_by_constant_montgomery(circuit, &raw, &(MONTGOMERY.r.square() * MONTGOMERY.r))
    }
}

#[component(offcircuit_args = "steps")]
fn inverse_chunk(
    circuit: &mut impl CircuitContext,
    state: Registers<5>,
    steps: usize,
) -> Registers<5> {
    let [mut u, mut v, mut r, mut s, mut k] = state.0;
    let one = BigUint::from(1u8);
    for _ in 0..steps {
        let done = bigint::equal_constant(circuit, &v, &one);
        let greater = bigint::greater_than(circuit, &u, &v);

        // Halve the even operand. If both are odd, first subtract the
        // smaller operand from the larger and add the corresponding coefficients.
        let [
            both_odd,
            larger_odd_u,
            choose_u,
            shift_u,
            shift_v,
            add_r,
            add_s,
        ] = std::array::from_fn(|_| circuit.issue_wire());
        circuit.add_gate(Gate::and(u.bits[0], v.bits[0], both_odd));
        circuit.add_gate(Gate::and(both_odd, greater, larger_odd_u));
        circuit.add_gate(Gate::imp(u.bits[0], larger_odd_u, choose_u));
        circuit.add_gate(Gate::nimp(choose_u, done, shift_u));
        circuit.add_gate(Gate::nor(choose_u, done, shift_v));
        circuit.add_gate(Gate::and(shift_u, both_odd, add_r));
        circuit.add_gate(Gate::and(shift_v, both_odd, add_s));

        let uh = bigint::half(circuit, &u);
        let vh = bigint::half(circuit, &v);
        let du = bigint::sub_without_borrow(circuit, &uh, &vh);
        let dv = bigint::sub_without_borrow(circuit, &vh, &uh);
        let next_u = bigint::select(circuit, &du, &uh, both_odd);
        let next_v = bigint::select(circuit, &dv, &vh, both_odd);
        u = bigint::select(circuit, &next_u, &u, shift_u);
        v = bigint::select(circuit, &next_v, &v, shift_v);

        let sum = bigint::add_without_carry(circuit, &r, &s);
        let twice_r = bigint::double_without_overflow(circuit, &r);
        let twice_s = bigint::double_without_overflow(circuit, &s);
        let next_r = bigint::select(circuit, &sum, &r, add_r);
        let next_s = bigint::select(circuit, &sum, &s, add_s);
        r = bigint::select(circuit, &twice_r, &next_r, shift_v);
        s = bigint::select(circuit, &twice_s, &next_s, shift_u);

        let incremented = bigint::add_constant_without_carry(circuit, &k, &one);
        k = bigint::select(circuit, &k, &incremented, done);
    }
    Registers([u, v, r, s, k])
}

#[component(offcircuit_args = "steps")]
fn divide_even_chunk(
    circuit: &mut impl CircuitContext,
    state: Registers<2>,
    steps: usize,
) -> Registers<2> {
    let [s, mut even] = state.0;
    let mut s = Fq(s);
    for _ in 0..steps {
        let done = bigint::equal_constant(circuit, &even, &BigUint::from(1u8));
        let half = Fq::half(circuit, &s);
        let shifted = bigint::half(circuit, &even);
        s.0 = bigint::select(circuit, &s.0, &half.0, done);
        even = bigint::select(circuit, &even, &shifted, done);
    }
    Registers([s.0, even])
}

#[component(offcircuit_args = "steps")]
fn divide_exponent_chunk(
    circuit: &mut impl CircuitContext,
    state: Registers<2>,
    steps: usize,
) -> Registers<2> {
    let [s, mut k] = state.0;
    let mut s = Fq(s);
    let one = BigIntWires::new_constant(Fq::N_BITS, &BigUint::from(1u8)).unwrap();
    for _ in 0..steps {
        let done = bigint::equal_zero(circuit, &k);
        let half = Fq::half(circuit, &s);
        let decremented = bigint::sub_without_borrow(circuit, &k, &one);
        s.0 = bigint::select(circuit, &s.0, &half.0, done);
        k = bigint::select(circuit, &k, &decremented, done);
    }
    Registers([s.0, k])
}

#[cfg(test)]
mod tests {
    use ark_ff::{AdditiveGroup, BigInteger, PrimeField, UniformRand};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;
    use crate::{
        circuit::CircuitBuilder,
        gadgets::bls12_381::fq::{NativeFq, tests::assert_outputs},
    };

    #[test]
    fn chunk_lengths_include_both_remainders() {
        let mut long = chunk_lengths(2 * Fq::N_BITS);
        assert!(long.by_ref().take(190).eq([4; 190]));
        assert!(long.eq([2]));
        let mut short = chunk_lengths(Fq::N_BITS);
        assert!(short.by_ref().take(95).eq([4; 95]));
        assert!(short.eq([1]));
    }

    #[test]
    fn short_chunks_match_fresh_execution_after_full_chunks() {
        // Initial GCD state for p - 32. Use (s, u) = (2, 16) for both corrections
        // so all four steps of each full chunk are active.
        let one = NativeFq::ONE;
        let state = [
            NativeFq::from(16u8),
            -NativeFq::from(32u8),
            one,
            one + one,
            one,
        ]
        .map(Fq::to_bits);
        let input: [bool; 5 * Fq::N_BITS] =
            std::array::from_fn(|i| state[i / Fq::N_BITS][i % Fq::N_BITS]);
        let run = |warm: bool| {
            CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 16_384, |ctx, wires| {
                let gcd = Registers::<5>::from_wires(wires).unwrap();
                let [u, _, _, s, _] = &gcd.0;
                let pair = Registers([s.clone(), u.clone()]);
                if warm {
                    inverse_chunk(ctx, gcd.clone(), 4);
                    divide_even_chunk(ctx, pair.clone(), 4);
                    divide_exponent_chunk(ctx, pair.clone(), 4);
                }
                [
                    inverse_chunk(ctx, gcd, 2).to_wires_vec(),
                    divide_even_chunk(ctx, pair.clone(), 1).to_wires_vec(),
                    divide_exponent_chunk(ctx, pair, 2).to_wires_vec(),
                ]
                .concat()
            })
            .output_value
        };
        assert_eq!(run(false), run(true));
    }

    #[test]
    fn streaming_inverses_match_arkworks_and_preserve_zero() {
        let high = NativeFq::from(BigUint::from(1u8) << 380usize);
        let dense = high + NativeFq::from(BigUint::from_bytes_le(&[0xa5; 47]));
        let zero = NativeFq::ZERO;
        assert!(zero.inverse().is_none());
        let values = [-NativeFq::ONE, high, Fq::as_montgomery(dense), zero].map(Fq::to_bits);
        let input: [bool; 4 * Fq::N_BITS] =
            std::array::from_fn(|i| values[i / Fq::N_BITS][i % Fq::N_BITS]);
        let result =
            CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 32_768, |ctx, wires| {
                let mut parts = wires
                    .chunks_exact(Fq::N_BITS)
                    .map(|w| Fq::from_wires(w).unwrap());
                let first = Fq::inverse(ctx, &parts.next().unwrap());
                let repeated = Fq::inverse(ctx, &parts.next().unwrap());
                let encoded = Fq::inverse_montgomery(ctx, &parts.next().unwrap());
                let recovered = Fq::inverse_montgomery(ctx, &encoded);
                let zero = parts.next().unwrap();
                (
                    first,
                    repeated,
                    encoded,
                    recovered,
                    Fq::inverse(ctx, &zero),
                    Fq::inverse_montgomery(ctx, &zero),
                )
                    .to_wires_vec()
            });
        assert_outputs(
            &result.output_value,
            &[
                (-NativeFq::ONE).inverse().unwrap(),
                high.inverse().unwrap(),
                Fq::as_montgomery(dense.inverse().unwrap()),
                Fq::as_montgomery(dense),
                zero,
                zero,
            ],
        );
    }

    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "run the full inversion batch with --release"
    )]
    fn streaming_inverses_cover_one_and_full_width_inputs() {
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        let samples = std::iter::repeat_with(|| NativeFq::rand(&mut rng))
            .filter(|x| x.into_bigint().get_bit(380))
            .take(8);
        let r = NativeFq::from(BigUint::from(1u8) << Fq::N_BITS);
        // Standard one starts at v = 1. Montgomery -1 takes 758 active GCD steps.
        for x in [NativeFq::ONE, -NativeFq::ONE].into_iter().chain(samples) {
            let mut input = [false; 2 * Fq::N_BITS];
            input[..Fq::N_BITS].copy_from_slice(&Fq::to_bits(x));
            input[Fq::N_BITS..].copy_from_slice(&Fq::to_bits(x * r));
            let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
                input,
                32_768,
                |ctx, wires| {
                    let (standard, encoded) = wires.split_at(Fq::N_BITS);
                    let inverse = Fq::inverse(ctx, &Fq::from_wires(standard).unwrap());
                    let mont = Fq::inverse_montgomery(ctx, &Fq::from_wires(encoded).unwrap());
                    [inverse.to_wires_vec(), mont.to_wires_vec()].concat()
                },
            );
            let inverse = x.inverse().unwrap();
            assert_outputs(&result.output_value, &[inverse, inverse * r]);
        }
    }
}
