use ark_ff::Field;

use super::{Fq, MONTGOMERY};
use crate::{
    CircuitContext, Gate, WireId,
    circuit::{FALSE_WIRE, FromWires, WiresArity, WiresObject},
    component,
    gadgets::bigint::{self, BigIntWires, BigUint},
};

// The exponent counter k starts at 1 + ctz(a) and increments at most once per
// GCD step: k <= 761 for nonzero canonical inputs and k <= 763 < 2^10 for zero.
const K_BITS: usize = 10;

#[derive(Clone)]
struct GcdState {
    u: BigIntWires,
    v: BigIntWires,
    r: BigIntWires,
    s: BigIntWires,
    k: BigIntWires,
}

impl WiresArity for GcdState {
    const ARITY: usize = 4 * Fq::N_BITS + K_BITS;
}

impl WiresObject for GcdState {
    fn to_wires_vec(&self) -> Vec<WireId> {
        let mut wires = Vec::with_capacity(Self::ARITY);
        wires.extend(self.u.iter().copied());
        wires.extend(self.v.iter().copied());
        wires.extend(self.r.iter().copied());
        wires.extend(self.s.iter().copied());
        wires.extend(self.k.iter().copied());
        wires
    }

    fn clone_from(&self, wire_gen: &mut impl FnMut() -> WireId) -> Self {
        Self {
            u: self.u.clone_from(wire_gen),
            v: self.v.clone_from(wire_gen),
            r: self.r.clone_from(wire_gen),
            s: self.s.clone_from(wire_gen),
            k: self.k.clone_from(wire_gen),
        }
    }
}

impl FromWires for GcdState {
    fn from_wires(wires: &[WireId]) -> Option<Self> {
        if wires.len() != Self::ARITY {
            return None;
        }
        let n = Fq::N_BITS;
        Some(Self {
            u: BigIntWires::from_bits(wires[0..n].iter().copied()),
            v: BigIntWires::from_bits(wires[n..2 * n].iter().copied()),
            r: BigIntWires::from_bits(wires[2 * n..3 * n].iter().copied()),
            s: BigIntWires::from_bits(wires[3 * n..4 * n].iter().copied()),
            k: BigIntWires::from_bits(wires[4 * n..4 * n + K_BITS].iter().copied()),
        })
    }
}

#[derive(Clone)]
struct DivideState {
    s: BigIntWires,
    k: BigIntWires,
}

impl WiresArity for DivideState {
    const ARITY: usize = Fq::N_BITS + K_BITS;
}

impl WiresObject for DivideState {
    fn to_wires_vec(&self) -> Vec<WireId> {
        let mut wires = Vec::with_capacity(Self::ARITY);
        wires.extend(self.s.iter().copied());
        wires.extend(self.k.iter().copied());
        wires
    }

    fn clone_from(&self, wire_gen: &mut impl FnMut() -> WireId) -> Self {
        Self {
            s: self.s.clone_from(wire_gen),
            k: self.k.clone_from(wire_gen),
        }
    }
}

impl FromWires for DivideState {
    fn from_wires(wires: &[WireId]) -> Option<Self> {
        if wires.len() != Self::ARITY {
            return None;
        }
        Some(Self {
            s: BigIntWires::from_bits(wires[..Fq::N_BITS].iter().copied()),
            k: BigIntWires::from_bits(wires[Fq::N_BITS..].iter().copied()),
        })
    }
}

// Include the actual length in each component key. At 381 bits the final
// chunk has two steps for the 762-round loops.
fn chunk_lengths(rounds: usize) -> impl Iterator<Item = usize> {
    (0..rounds).step_by(4).map(move |i| (rounds - i).min(4))
}

impl Fq {
    /// Invert a nonzero canonical element in standard form.
    /// Zero produces a zero placeholder without a validity signal.
    /// Callers must establish the nonzero precondition separately.
    #[component]
    pub fn inverse(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let (odd, mut e_bits) = bigint::odd_part_ctz(circuit, &a.0);
        debug_assert_eq!(e_bits.len(), K_BITS - 1);
        e_bits.bits.push(FALSE_WIRE);
        let k = bigint::add_constant_without_carry(circuit, &e_bits, &BigUint::from(1u8));

        let v = Self(odd);
        let neg = Self::neg(circuit, &v);
        let u = bigint::half(circuit, &neg.0);
        let constant = |x: u8| BigIntWires::new_constant(Self::N_BITS, &BigUint::from(x)).unwrap();

        // For nonzero a = odd * 2^e, binary extended GCD maintains u*s + v*r = p and
        // odd*s = v*2^(k - e) mod p with initial k = 1 + e. Each active step drops
        // at least one bit from u*v < 2^(761 - e), so termination at v = 1 takes at
        // most 760 - e steps and final k <= 761 <= 2 * Fq::N_BITS.
        let mut state = GcdState {
            u,
            v: v.0,
            r: constant(1),
            s: constant(2),
            k,
        };
        for steps in chunk_lengths(2 * Self::N_BITS) {
            state = inverse_chunk(circuit, state, steps);
        }

        // Recover 1/a from s = 2^k / a by removing k factors of two in one loop.
        let mut pair = DivideState {
            s: state.s,
            k: state.k,
        };
        for steps in chunk_lengths(2 * Self::N_BITS) {
            pair = divide_exponent_chunk(circuit, pair, steps);
        }
        Self(pair.s)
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
fn inverse_chunk(circuit: &mut impl CircuitContext, state: GcdState, steps: usize) -> GcdState {
    let mut state = state;
    let one = BigUint::from(1u8);
    for _ in 0..steps {
        let done = bigint::equal_constant(circuit, &state.v, &one);

        let uh = bigint::half(circuit, &state.u);
        let vh = bigint::half(circuit, &state.v);
        let mut du = bigint::sub(circuit, &uh, &vh);
        let borrow_du = du.pop().unwrap();
        let dv = bigint::sub_without_borrow(circuit, &vh, &uh);

        // Halve the even operand. If both are odd, u == v implies gcd(u, v) = 1 = v
        // (so done is already true) for nonzero inputs, while zero has both_odd == false.
        // Thus when both are odd and active, u > v iff uh >= vh iff !borrow_du.
        let [
            both_odd,
            larger_odd_u,
            choose_u,
            shift_u,
            shift_v,
            add_r,
            add_s,
        ] = std::array::from_fn(|_| circuit.issue_wire());
        circuit.add_gate(Gate::and(state.u.bits[0], state.v.bits[0], both_odd));
        circuit.add_gate(Gate::nimp(both_odd, borrow_du, larger_odd_u));
        circuit.add_gate(Gate::imp(state.u.bits[0], larger_odd_u, choose_u));
        circuit.add_gate(Gate::nimp(choose_u, done, shift_u));
        circuit.add_gate(Gate::nor(choose_u, done, shift_v));
        circuit.add_gate(Gate::and(shift_u, both_odd, add_r));
        circuit.add_gate(Gate::and(shift_v, both_odd, add_s));

        let next_u = bigint::select(circuit, &du, &uh, both_odd);
        let next_v = bigint::select(circuit, &dv, &vh, both_odd);
        state.u = bigint::select(circuit, &next_u, &state.u, shift_u);
        state.v = bigint::select(circuit, &next_v, &state.v, shift_v);

        let sum = bigint::add_without_carry(circuit, &state.r, &state.s);
        let twice_r = bigint::double_without_overflow(circuit, &state.r);
        let twice_s = bigint::double_without_overflow(circuit, &state.s);
        let next_r = bigint::select(circuit, &sum, &state.r, add_r);
        let next_s = bigint::select(circuit, &sum, &state.s, add_s);
        state.r = bigint::select(circuit, &twice_r, &next_r, shift_v);
        state.s = bigint::select(circuit, &twice_s, &next_s, shift_u);

        let incremented = bigint::add_constant_without_carry(circuit, &state.k, &one);
        state.k = bigint::select(circuit, &state.k, &incremented, done);
    }
    state
}

#[component(offcircuit_args = "steps")]
fn divide_exponent_chunk(
    circuit: &mut impl CircuitContext,
    state: DivideState,
    steps: usize,
) -> DivideState {
    let mut state = state;
    let mut s = Fq(state.s);
    let one = BigIntWires::new_constant(K_BITS, &BigUint::from(1u8)).unwrap();
    for _ in 0..steps {
        let done = bigint::equal_zero(circuit, &state.k);
        let half = Fq::half(circuit, &s);
        let decremented = bigint::sub_without_borrow(circuit, &state.k, &one);
        s.0 = bigint::select(circuit, &s.0, &half.0, done);
        state.k = bigint::select(circuit, &state.k, &decremented, done);
    }
    DivideState { s: s.0, k: state.k }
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
    fn chunk_lengths_include_trailing_remainder() {
        let mut long = chunk_lengths(2 * Fq::N_BITS);
        assert!(long.by_ref().take(190).eq([4; 190]));
        assert!(long.eq([2]));
    }

    #[test]
    fn short_chunks_match_fresh_execution_after_full_chunks() {
        // Initial GCD state for p - 32. Use (s, k) = (2, 16) for the exponent
        // division check so all four steps of the full chunk are active.
        let one = NativeFq::ONE;
        let fields = [NativeFq::from(16u8), -NativeFq::from(32u8), one, one + one].map(Fq::to_bits);
        let k_val = 16u16;
        let mut input = [false; GcdState::ARITY];
        for (i, bits) in fields.iter().enumerate() {
            input[i * Fq::N_BITS..(i + 1) * Fq::N_BITS].copy_from_slice(bits);
        }
        for (i, bit) in input[4 * Fq::N_BITS..].iter_mut().enumerate() {
            *bit = ((k_val >> i) & 1) == 1;
        }
        let run = |warm: bool| {
            CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 16_384, |ctx, wires| {
                let gcd = GcdState::from_wires(wires).unwrap();
                let pair = DivideState {
                    s: gcd.s.clone(),
                    k: gcd.k.clone(),
                };
                if warm {
                    inverse_chunk(ctx, gcd.clone(), 4);
                    divide_exponent_chunk(ctx, pair.clone(), 4);
                }
                [
                    inverse_chunk(ctx, gcd, 2).to_wires_vec(),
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
        let values = [
            -NativeFq::ONE,
            high,
            NativeFq::from(BigUint::from(1u8) << 100usize),
            Fq::as_montgomery(dense),
            zero,
        ]
        .map(Fq::to_bits);
        let input: [bool; 5 * Fq::N_BITS] =
            std::array::from_fn(|i| values[i / Fq::N_BITS][i % Fq::N_BITS]);
        let result =
            CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 32_768, |ctx, wires| {
                let mut parts = wires
                    .chunks_exact(Fq::N_BITS)
                    .map(|w| Fq::from_wires(w).unwrap());
                let first = Fq::inverse(ctx, &parts.next().unwrap());
                let repeated = Fq::inverse(ctx, &parts.next().unwrap());
                let power_of_two = Fq::inverse(ctx, &parts.next().unwrap());
                let encoded = Fq::inverse_montgomery(ctx, &parts.next().unwrap());
                let recovered = Fq::inverse_montgomery(ctx, &encoded);
                let zero = parts.next().unwrap();
                (
                    first,
                    repeated,
                    power_of_two,
                    encoded,
                    recovered,
                    Fq::inverse(ctx, &zero),
                    Fq::inverse_montgomery(ctx, &zero),
                )
                    .to_wires_vec()
            });
        let pow100 = NativeFq::from(BigUint::from(1u8) << 100usize);
        assert_outputs(
            &result.output_value,
            &[
                (-NativeFq::ONE).inverse().unwrap(),
                high.inverse().unwrap(),
                pow100.inverse().unwrap(),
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
        for x in [
            NativeFq::ONE,
            NativeFq::from(2u8),
            NativeFq::from(3u8),
            NativeFq::from(4u8),
            -NativeFq::ONE,
            -NativeFq::from(2u8),
        ]
        .into_iter()
        .chain(samples)
        {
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
