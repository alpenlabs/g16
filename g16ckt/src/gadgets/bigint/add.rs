use std::iter;

use circuit_component_macro::bn_component;

use super::{BigIntWires, BigUint, equal_zero, select};
use crate::{CircuitContext, Gate, WireId, circuit::FALSE_WIRE, gadgets::basic};

#[bn_component(arity = "a.len() + 1")]
pub fn add<C: CircuitContext>(circuit: &mut C, a: &BigIntWires, b: &BigIntWires) -> BigIntWires {
    assert_eq!(a.len(), b.len());
    let len = a.len();
    assert!(len > 0);

    let mut bits = Vec::with_capacity(len + 1);

    let (result, mut carry) = basic::half_adder(circuit, a.bits[0], b.bits[0]);
    bits.push(result);

    for i in 1..len {
        let (result, new_carry) = basic::full_adder(circuit, a.bits[i], b.bits[i], carry);
        bits.push(result);
        carry = new_carry;
    }

    bits.push(carry);
    BigIntWires { bits }
}

#[bn_component(arity = "a.len()")]
pub fn add_without_carry<C: CircuitContext>(
    circuit: &mut C,
    a: &BigIntWires,
    b: &BigIntWires,
) -> BigIntWires {
    assert_eq!(a.len(), b.len());
    let len = a.len();
    assert!(len > 0);

    if len == 1 {
        let out = circuit.issue_wire();
        circuit.add_gate(Gate::xor(a.bits[0], b.bits[0], out));
        return BigIntWires { bits: vec![out] };
    }

    let mut bits = Vec::with_capacity(len);

    let (result, mut carry) = basic::half_adder(circuit, a.bits[0], b.bits[0]);
    bits.push(result);

    for i in 1..(len - 1) {
        let (result, new_carry) = basic::full_adder(circuit, a.bits[i], b.bits[i], carry);
        bits.push(result);
        carry = new_carry;
    }

    let axb = circuit.issue_wire();
    let msb = circuit.issue_wire();
    circuit.add_gate(Gate::xor(a.bits[len - 1], b.bits[len - 1], axb));
    circuit.add_gate(Gate::xor(axb, carry, msb));
    bits.push(msb);

    BigIntWires { bits }
}

fn add_constant_impl<C: CircuitContext>(
    circuit: &mut C,
    a: &BigIntWires,
    b: &BigUint,
    need_carry: bool,
) -> BigIntWires {
    let len = a.len();
    assert!(len > 0);

    if b == &BigUint::ZERO {
        let mut bits = Vec::with_capacity(len + usize::from(need_carry));
        bits.extend_from_slice(&a.bits);
        if need_carry {
            bits.push(FALSE_WIRE);
        }
        return BigIntWires { bits };
    }

    let b_bits = super::bits_from_biguint_with_len(b, len).unwrap();
    let first_one = b_bits.first_one().unwrap();

    let mut bits = Vec::with_capacity(len + usize::from(need_carry));
    let mut c_wire: Option<WireId> = None;
    let mut carry_is_inv = false;

    for i in 0..len {
        let a_i = a.bits[i];
        let is_last = i == len - 1;

        if i < first_one {
            bits.push(a_i);
        } else if i == first_one {
            let not_a = circuit.issue_wire();
            circuit.add_gate(Gate::not(a_i, not_a));
            bits.push(not_a);
            if !is_last && b_bits[i + 1] {
                c_wire = Some(not_a);
                carry_is_inv = true;
            } else {
                c_wire = Some(a_i);
                carry_is_inv = false;
            }
        } else if is_last && !need_carry {
            let cur_c = c_wire.unwrap();
            let sum = circuit.issue_wire();
            if b_bits[i] == carry_is_inv {
                circuit.add_gate(Gate::xor(a_i, cur_c, sum));
            } else {
                circuit.add_gate(Gate::xnor(a_i, cur_c, sum));
            }
            bits.push(sum);
        } else if b_bits[i] {
            let mut cur_c = c_wire.unwrap();
            if !carry_is_inv {
                let flipped = circuit.issue_wire();
                circuit.add_gate(Gate::not(cur_c, flipped));
                cur_c = flipped;
                carry_is_inv = true;
            }
            // `cur_c` holds `c_bar = !c`.
            let sum = circuit.issue_wire();
            let t = circuit.issue_wire();
            let next_c_bar = circuit.issue_wire();
            circuit.add_gate(Gate::xor(a_i, cur_c, sum));
            circuit.add_gate(Gate::and(a_i, cur_c, t));
            circuit.add_gate(Gate::xor(cur_c, t, next_c_bar));
            bits.push(sum);
            c_wire = Some(next_c_bar);
        } else {
            let mut cur_c = c_wire.unwrap();
            if carry_is_inv {
                let flipped = circuit.issue_wire();
                circuit.add_gate(Gate::not(cur_c, flipped));
                cur_c = flipped;
                carry_is_inv = false;
            }
            // `cur_c` holds `c`.
            let sum = circuit.issue_wire();
            let next_c = circuit.issue_wire();
            circuit.add_gate(Gate::xor(a_i, cur_c, sum));
            circuit.add_gate(Gate::and(a_i, cur_c, next_c));
            bits.push(sum);
            c_wire = Some(next_c);
        }
    }

    if need_carry {
        let mut final_c = c_wire.unwrap();
        if carry_is_inv {
            let unflipped = circuit.issue_wire();
            circuit.add_gate(Gate::not(final_c, unflipped));
            final_c = unflipped;
        }
        bits.push(final_c);
    }

    BigIntWires { bits }
}

#[bn_component(arity = "a.len() + 1", offcircuit_args = "b")]
pub fn add_constant<C: CircuitContext>(
    circuit: &mut C,
    a: &BigIntWires,
    b: &BigUint,
) -> BigIntWires {
    add_constant_impl(circuit, a, b, true)
}

#[bn_component(arity = "a.len()", offcircuit_args = "b")]
pub fn add_constant_without_carry<C: CircuitContext>(
    circuit: &mut C,
    a: &BigIntWires,
    b: &BigUint,
) -> BigIntWires {
    add_constant_impl(circuit, a, b, false)
}

#[bn_component(arity = "a.len() + 1")]
pub fn sub<C: CircuitContext>(circuit: &mut C, a: &BigIntWires, b: &BigIntWires) -> BigIntWires {
    assert_eq!(a.len(), b.len());
    let len = a.len();
    assert!(len > 0);

    let mut bits = Vec::with_capacity(len + 1);

    let (result, mut borrow) = basic::half_subtracter(circuit, a.bits[0], b.bits[0]);
    bits.push(result);

    for i in 1..len {
        let (result, new_borrow) = basic::full_subtracter(circuit, a.bits[i], b.bits[i], borrow);
        borrow = new_borrow;
        bits.push(result);
    }

    bits.push(borrow);

    BigIntWires { bits }
}

#[bn_component(arity = "a.len()")]
pub fn sub_without_borrow<C: CircuitContext>(
    circuit: &mut C,
    a: &BigIntWires,
    b: &BigIntWires,
) -> BigIntWires {
    assert_eq!(a.len(), b.len());
    let len = a.len();
    assert!(len > 0);

    if len == 1 {
        let out = circuit.issue_wire();
        circuit.add_gate(Gate::xor(a.bits[0], b.bits[0], out));
        return BigIntWires { bits: vec![out] };
    }

    let mut bits = Vec::with_capacity(len);

    let (result, mut borrow) = basic::half_subtracter(circuit, a.bits[0], b.bits[0]);
    bits.push(result);

    for i in 1..(len - 1) {
        let (result, new_borrow) = basic::full_subtracter(circuit, a.bits[i], b.bits[i], borrow);
        borrow = new_borrow;
        bits.push(result);
    }

    let axb = circuit.issue_wire();
    let msb = circuit.issue_wire();
    circuit.add_gate(Gate::xor(a.bits[len - 1], b.bits[len - 1], axb));
    circuit.add_gate(Gate::xor(axb, borrow, msb));
    bits.push(msb);

    BigIntWires { bits }
}

#[bn_component(arity = "a.len() + 1")]
pub fn double<C: CircuitContext>(circuit: &mut C, a: &BigIntWires) -> BigIntWires {
    BigIntWires {
        bits: iter::once(FALSE_WIRE).chain(a.iter().copied()).collect(),
    }
}

#[bn_component(arity = "a.len()")]
pub fn double_without_overflow<C: CircuitContext>(circuit: &mut C, a: &BigIntWires) -> BigIntWires {
    BigIntWires {
        bits: iter::once(FALSE_WIRE)
            .chain(a.iter().take(a.len() - 1).copied())
            .collect(),
    }
}

pub fn half<C: CircuitContext>(_circuit: &mut C, a: &BigIntWires) -> BigIntWires {
    BigIntWires {
        bits: a
            .bits
            .iter()
            .skip(1)
            .copied()
            .chain(iter::once(FALSE_WIRE))
            .collect(),
    }
}

pub fn odd_part<C: CircuitContext>(circuit: &mut C, a: &BigIntWires) -> [BigIntWires; 2] {
    let mut select_bn = BigIntWires::from_ctx(circuit, a.len() - 1);

    select_bn.insert(0, a.get(0).unwrap());

    for i in 1..a.len() {
        circuit.add_gate(Gate::or(
            select_bn.get(i - 1).unwrap(),
            a.get(i).unwrap(),
            select_bn.get(i).unwrap(),
        ));
    }

    let mut k = BigIntWires::from_ctx(circuit, a.len() - 1);

    k.insert(0, a.get(0).unwrap());

    for i in 1..a.len() {
        circuit.add_gate(Gate::and_variant(
            select_bn.get(i - 1).unwrap(),
            a.get(i).unwrap(),
            k.get(i).unwrap(),
            [true, false, false],
        ));
    }

    let mut odd_acc = a.clone();

    for i in 0..a.len() {
        let half_res = half(circuit, &odd_acc);

        odd_acc = select(circuit, &odd_acc, &half_res, select_bn.get(i).unwrap());
    }

    [odd_acc, k]
}

/// Computes `(odd_part, e_bits)` via a logarithmic barrel shifter.
///
/// For input `a` of width `n`, `odd_part` has width `n` and holds `a >> ctz(a)`
/// (or `0` when `a == 0`). `e_bits` has width `k_bits = (usize::BITS - n.leading_zeros()) as usize`
/// and holds the little-endian unsigned binary trailing-zero count `ctz(a)` (or `0` when `a == 0`).
pub fn odd_part_ctz<C: CircuitContext>(
    circuit: &mut C,
    a: &BigIntWires,
) -> (BigIntWires, BigIntWires) {
    let n = a.len();
    assert!(n > 0);

    let k_bits = (usize::BITS - n.leading_zeros()) as usize;
    let mut acc = a.clone();
    let mut e_raw = vec![FALSE_WIRE; k_bits];

    for j in (0..k_bits).rev() {
        let shift = 1usize << j;
        if shift >= n {
            continue;
        }
        let low = BigIntWires {
            bits: acc.bits[..shift].to_vec(),
        };
        let all_zero = equal_zero(circuit, &low);
        e_raw[j] = all_zero;

        let mut shifted_bits = Vec::with_capacity(n);
        shifted_bits.extend_from_slice(&acc.bits[shift..]);
        shifted_bits.resize(n, FALSE_WIRE);
        let shifted = BigIntWires { bits: shifted_bits };

        acc = select(circuit, &shifted, &acc, all_zero);
    }

    // After shifting out all trailing zeros, bit 0 of `acc` is 1 iff `a != 0`.
    let nonzero = acc.bits[0];
    let mut e_bits = Vec::with_capacity(k_bits);
    for (j, &raw_bit) in e_raw.iter().enumerate() {
        if (1usize << j) >= n {
            e_bits.push(FALSE_WIRE);
        } else {
            let masked = circuit.issue_wire();
            circuit.add_gate(Gate::and(raw_bit, nonzero, masked));
            e_bits.push(masked);
        }
    }

    (acc, BigIntWires { bits: e_bits })
}

#[cfg(test)]
mod tests {

    use std::{array, collections::HashMap};

    use test_log::test;

    use super::*;
    use crate::{
        circuit::{
            CircuitBuilder, CircuitInput, CircuitMode, CircuitOutput, EncodeInput, StreamingResult,
            WiresObject,
            modes::{Execute, ExecuteMode},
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

    fn test_two_input_operation(
        n_bits: usize,
        a_val: u64,
        b_val: u64,
        expected: u64,
        operation: impl Fn(&mut Execute, &BigIntWires, &BigIntWires) -> BigIntWires,
    ) {
        let input = Input::new(n_bits, [a_val, b_val]);

        let StreamingResult {
            output_value: output_wires,
            output_wires_ids,
            ..
        }: crate::circuit::StreamingResult<ExecuteMode, _, Vec<bool>> =
            CircuitBuilder::streaming_execute(input, 10_000, |root, input| {
                let [a, b] = input;
                let result = operation(root, a, b);
                assert_eq!(
                    result.bits.len(),
                    n_bits + 1,
                    "Arity check failed: expected {} wires, got {}",
                    n_bits + 1,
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

        let expected_fn = res.get_wire_bits_fn(&BigUint::from(expected)).unwrap();

        let actual = res.to_bitmask(|w| actual_fn.get(&w).copied().unwrap());
        let expected = res.to_bitmask(|w| expected_fn(w).unwrap());

        assert_eq!(expected, actual);
    }

    fn test_constant_operation(
        n_bits: usize,
        a_val: u64,
        b_val: u64,
        expected: u64,
        operation: impl Fn(&mut Execute, &BigIntWires, &BigUint) -> BigIntWires,
    ) {
        let input = Input::new(n_bits, [a_val]);
        let b_big = BigUint::from(b_val);

        let StreamingResult {
            output_value: output_wires,
            output_wires_ids,
            ..
        }: crate::circuit::StreamingResult<ExecuteMode, _, Vec<bool>> =
            CircuitBuilder::streaming_execute(input, 10_000, |root, input| {
                let [a] = input;
                let result = operation(root, a, &b_big);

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

        let expected_fn = res.get_wire_bits_fn(&BigUint::from(expected)).unwrap();

        let actual = res.to_bitmask(|w| actual_fn.get(&w).copied().unwrap());
        let expected = res.to_bitmask(|w| expected_fn(w).unwrap());

        assert_eq!(expected, actual)
    }

    const NUM_BITS: usize = 4;

    #[test]
    fn test_add_basic() {
        test_two_input_operation(NUM_BITS, 5, 3, 8, add);
    }

    #[test]
    fn test_add_with_carry() {
        test_two_input_operation(NUM_BITS, 7, 9, 16, add);
    }

    #[test]
    fn test_add_max_plus_one() {
        test_two_input_operation(NUM_BITS, 15, 1, 16, add);
    }

    #[test]
    fn test_add_zero_zero() {
        test_two_input_operation(NUM_BITS, 0, 0, 0, add);
    }

    #[test]
    fn test_add_one_one() {
        test_two_input_operation(NUM_BITS, 1, 1, 2, add);
    }

    #[test]
    fn test_add_without_carry_edges() {
        for (n_bits, a, b, exp) in [
            (1, 0u64, 0u64, 0u64),
            (1, 1, 1, 0),
            (4, 5, 3, 8),
            (4, 15, 1, 0),
            (4, 15, 15, 14),
        ] {
            let input = Input::new(n_bits, [a, b]);
            let res: StreamingResult<ExecuteMode, _, BigUint> =
                CircuitBuilder::streaming_execute(input, 10_000, |root, inp| {
                    let [aw, bw] = inp;
                    let out = add_without_carry(root, aw, bw);
                    assert_eq!(out.len(), n_bits);
                    out
                });
            assert_eq!(res.output_value, BigUint::from(exp));
        }
    }

    #[test]
    fn test_add_constant_basic() {
        test_constant_operation(NUM_BITS, 5, 3, 8, add_constant);
    }

    #[test]
    fn test_add_constant_with_carry() {
        test_constant_operation(NUM_BITS, 7, 9, 16, add_constant);
    }

    #[test]
    fn test_add_constant_max_plus_one() {
        test_constant_operation(NUM_BITS, 15, 1, 16, add_constant);
    }

    #[test]
    fn test_add_constant_zero_one() {
        test_constant_operation(NUM_BITS, 0, 1, 1, add_constant);
    }

    #[test]
    fn test_add_constant_one_one() {
        test_constant_operation(NUM_BITS, 1, 1, 2, add_constant);
    }

    #[test]
    fn test_add_constant_exhaustive_4bit() {
        for a in 0u64..16 {
            for b in 0u64..16 {
                test_constant_operation(4, a, b, a + b, add_constant);
                test_constant_operation(4, a, b, (a + b) & 15, add_constant_without_carry);
            }
        }
    }

    #[test]
    fn test_sub_basic() {
        test_two_input_operation(NUM_BITS, 8, 3, 5, sub);
    }

    #[test]
    fn test_sub_zero_zero() {
        test_two_input_operation(NUM_BITS, 0, 0, 0, sub);
    }

    #[test]
    fn test_sub_max_minus_one() {
        test_two_input_operation(NUM_BITS, 15, 1, 14, sub);
    }

    #[test]
    fn test_sub_same_values() {
        test_two_input_operation(NUM_BITS, 7, 7, 0, sub);
    }

    #[test]
    fn test_sub_without_borrow_edges() {
        for (n_bits, a, b, exp) in [
            (1, 0u64, 0u64, 0u64),
            (1, 1, 0, 1),
            (1, 0, 1, 1),
            (4, 8, 3, 5),
            (4, 3, 8, 11),
            (4, 15, 15, 0),
        ] {
            let input = Input::new(n_bits, [a, b]);
            let res: StreamingResult<ExecuteMode, _, BigUint> =
                CircuitBuilder::streaming_execute(input, 10_000, |root, inp| {
                    let [aw, bw] = inp;
                    let out = sub_without_borrow(root, aw, bw);
                    assert_eq!(out.len(), n_bits);
                    out
                });
            assert_eq!(res.output_value, BigUint::from(exp));
        }
    }

    fn test_single_input_operation(
        n_bits: usize,
        a_val: u64,
        expected: u64,
        operation: impl Fn(&mut Execute, &BigIntWires) -> BigIntWires,
    ) {
        let input = Input::new(n_bits, [a_val]);

        let StreamingResult {
            output_value: output_wires,
            output_wires_ids,
            ..
        }: crate::circuit::StreamingResult<ExecuteMode, _, Vec<bool>> =
            CircuitBuilder::streaming_execute(input, 10_000, |root, input| {
                let [a] = input;

                let result = operation(root, a);
                assert_eq!(
                    result.bits.len(),
                    n_bits,
                    "Arity check failed: expected {} wires, got {}",
                    n_bits,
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

        let expected_fn = res.get_wire_bits_fn(&BigUint::from(expected)).unwrap();

        let actual = res.to_bitmask(|w| actual_fn.get(&w).copied().unwrap());
        let expected = res.to_bitmask(|w| expected_fn(w).unwrap());

        assert_eq!(expected, actual);
    }

    #[test]
    fn test_half_even_number() {
        test_single_input_operation(NUM_BITS, 8, 4, half);
    }

    #[test]
    fn test_half_odd_number() {
        test_single_input_operation(NUM_BITS, 9, 4, half);
    }

    #[test]
    fn test_half_zero() {
        test_single_input_operation(NUM_BITS, 0, 0, half);
    }

    #[test]
    fn test_half_one() {
        test_single_input_operation(NUM_BITS, 1, 0, half);
    }

    #[test]
    fn test_half_max_value() {
        test_single_input_operation(NUM_BITS, 15, 7, half);
    }

    #[test]
    fn test_odd_part_power_of_two() {
        let expected_odd = BigUint::from(1u64); // 8 >> 3
        let expected_k = BigUint::from(8u64); // 1 << 3

        let input = Input::new(8, [8]);

        struct DivOut {
            odd: BigUint,
            k: BigUint,
        }

        impl CircuitOutput<ExecuteMode> for DivOut {
            type WireRepr = [BigIntWires; 2];

            fn decode(wires: Self::WireRepr, cache: &mut ExecuteMode) -> Self {
                let [odd, k] = wires;

                let odd = BigUint::decode(odd, cache);
                let k = BigUint::decode(k, cache);

                Self { odd, k }
            }
        }

        let result: StreamingResult<_, _, DivOut> =
            CircuitBuilder::streaming_execute::<_, _, DivOut>(input, 100, |root, input| {
                let [a] = input;

                odd_part(root, a)
            });

        assert_eq!(result.output_value.odd, expected_odd);
        assert_eq!(result.output_value.k, expected_k);
    }

    #[test]
    fn test_odd_part_ctz_edges_and_381() {
        struct CtzOut {
            odd: BigUint,
            e: BigUint,
            odd_len: usize,
            e_len: usize,
        }

        impl CircuitOutput<ExecuteMode> for CtzOut {
            type WireRepr = (BigIntWires, BigIntWires);

            fn decode(wires: Self::WireRepr, cache: &mut ExecuteMode) -> Self {
                let (odd_w, e_w) = wires;
                let odd_len = odd_w.len();
                let e_len = e_w.len();
                let odd = BigUint::decode(odd_w, cache);
                let e = BigUint::decode(e_w, cache);
                Self {
                    odd,
                    e,
                    odd_len,
                    e_len,
                }
            }
        }

        let check = |n: usize, val: BigUint| {
            let expected_k_bits = (usize::BITS - n.leading_zeros()) as usize;
            let (exp_odd, exp_e) = if val == BigUint::ZERO {
                (BigUint::ZERO, BigUint::ZERO)
            } else {
                let tz = val.trailing_zeros().unwrap();
                (&val >> (tz as usize), BigUint::from(tz))
            };
            let input = Input::from_biguints(n, [val]);
            let res: StreamingResult<_, _, CtzOut> =
                CircuitBuilder::streaming_execute(input, 20_000, |root, inp| {
                    let [a] = inp;
                    odd_part_ctz(root, a)
                });
            assert_eq!(res.output_value.odd_len, n);
            assert_eq!(res.output_value.e_len, expected_k_bits);
            assert_eq!(res.output_value.odd, exp_odd);
            assert_eq!(res.output_value.e, exp_e);
        };

        for val in 0u64..16 {
            check(4, BigUint::from(val));
        }
        check(1, BigUint::ZERO);
        check(1, BigUint::from(1u64));
        check(8, BigUint::from(128u64));

        // BLS12-381 width (381 bits -> k_bits = 9)
        let max_381 = (BigUint::from(1u8) << 381usize) - 1u8;
        for val in [
            BigUint::ZERO,
            BigUint::from(1u8),
            BigUint::from(2u8),
            BigUint::from(1u8) << 380usize,
            BigUint::from(0xabcd_u64) << 257usize,
            max_381,
        ] {
            check(381, val);
        }
    }
}
