use circuit_component_macro::{bn_component, component};
use num_bigint::BigUint;

use super::BigIntWires;
use crate::{
    CircuitContext, Gate, WireId,
    circuit::FALSE_WIRE,
    gadgets::{basic, bigint::bits_from_biguint_with_len},
};

#[bn_component(arity = "a.len()")]
pub fn self_or_zero<C: CircuitContext>(circuit: &mut C, a: &BigIntWires, s: WireId) -> BigIntWires {
    BigIntWires {
        bits: a
            .iter()
            .map(|a_i| {
                let w = circuit.issue_wire();
                circuit.add_gate(Gate::and(*a_i, s, w));
                w
            })
            .collect(),
    }
}

// s is inverted
#[bn_component(arity = "a.len()")]
pub fn self_or_zero_inv<C: CircuitContext>(
    circuit: &mut C,
    a: &BigIntWires,
    s: WireId,
) -> BigIntWires {
    BigIntWires {
        bits: a
            .iter()
            .map(|a_i| {
                let w = circuit.issue_wire();
                circuit.add_gate(Gate::and_variant(*a_i, s, w, [false, true, false]));
                w
            })
            .collect(),
    }
}

fn and_tree<C: CircuitContext>(circuit: &mut C, mut level: Vec<WireId>) -> WireId {
    assert!(!level.is_empty());
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            if pair.len() == 2 {
                let out = circuit.issue_wire();
                circuit.add_gate(Gate::and(pair[0], pair[1], out));
                next.push(out);
            } else {
                next.push(pair[0]);
            }
        }
        level = next;
    }
    level[0]
}

#[component]
pub fn equal<C: CircuitContext>(circuit: &mut C, a: &BigIntWires, b: &BigIntWires) -> WireId {
    assert_eq!(a.len(), b.len());

    let xor_bits = a
        .iter()
        .zip(b.iter())
        .map(|(a_i, b_i)| {
            let c_i = circuit.issue_wire();
            circuit.add_gate(Gate::xor(*a_i, *b_i, c_i));
            c_i
        })
        .collect::<Vec<_>>();

    equal_zero(circuit, &BigIntWires { bits: xor_bits })
}

#[component(offcircuit_args = "b")]
pub fn equal_constant<C: CircuitContext>(circuit: &mut C, a: &BigIntWires, b: &BigUint) -> WireId {
    assert!(!a.is_empty());
    if b == &BigUint::ZERO {
        return equal_zero(circuit, a);
    }

    let b_bits = bits_from_biguint_with_len(b, a.len()).unwrap();
    if a.len() == 1 {
        if b_bits[0] {
            return a.bits[0];
        }
        let out = circuit.issue_wire();
        circuit.add_gate(Gate::not(a.bits[0], out));
        return out;
    }

    let mut level = Vec::with_capacity(a.len().div_ceil(2));
    let mut i = 0;
    while i + 1 < a.len() {
        let x = if b_bits[i] {
            a.bits[i]
        } else {
            let nx = circuit.issue_wire();
            circuit.add_gate(Gate::not(a.bits[i], nx));
            nx
        };
        let y = if b_bits[i + 1] {
            a.bits[i + 1]
        } else {
            let ny = circuit.issue_wire();
            circuit.add_gate(Gate::not(a.bits[i + 1], ny));
            ny
        };
        let out = circuit.issue_wire();
        circuit.add_gate(Gate::and(x, y, out));
        level.push(out);
        i += 2;
    }
    if i < a.len() {
        let last = if b_bits[i] {
            a.bits[i]
        } else {
            let nx = circuit.issue_wire();
            circuit.add_gate(Gate::not(a.bits[i], nx));
            nx
        };
        level.push(last);
    }

    and_tree(circuit, level)
}

#[component]
pub fn equal_zero<C: CircuitContext>(circuit: &mut C, a: &BigIntWires) -> WireId {
    assert!(!a.is_empty());
    if a.len() == 1 {
        let is_bit_zero = circuit.issue_wire();
        circuit.add_gate(Gate::not(a.bits[0], is_bit_zero));
        return is_bit_zero;
    }

    let mut level = Vec::with_capacity(a.len().div_ceil(2));
    for pair in a.bits.chunks(2) {
        if pair.len() == 2 {
            let nx = circuit.issue_wire();
            let ny = circuit.issue_wire();
            let out = circuit.issue_wire();
            circuit.add_gate(Gate::not(pair[0], nx));
            circuit.add_gate(Gate::not(pair[1], ny));
            circuit.add_gate(Gate::and(nx, ny, out));
            level.push(out);
        } else {
            let nx = circuit.issue_wire();
            circuit.add_gate(Gate::not(pair[0], nx));
            level.push(nx);
        }
    }

    and_tree(circuit, level)
}

#[component]
pub fn greater_than<C: CircuitContext>(
    circuit: &mut C,
    a: &BigIntWires,
    b: &BigIntWires,
) -> WireId {
    assert_eq!(a.len(), b.len());
    assert!(!a.is_empty());

    let mut c = circuit.issue_wire();
    circuit.add_gate(Gate::nimp(a.bits[0], b.bits[0], c));

    for i in 1..a.len() {
        let a_i = a.bits[i];
        let b_i = b.bits[i];
        let axb = circuit.issue_wire();
        let axc = circuit.issue_wire();
        let t = circuit.issue_wire();
        let next_c = circuit.issue_wire();
        circuit.add_gate(Gate::xor(a_i, b_i, axb));
        circuit.add_gate(Gate::xor(a_i, c, axc));
        circuit.add_gate(Gate::and(axb, axc, t));
        circuit.add_gate(Gate::xor(c, t, next_c));
        c = next_c;
    }

    c
}

#[component(offcircuit_args = "b")]
pub fn less_than_constant<C: CircuitContext>(
    circuit: &mut C,
    a: &BigIntWires,
    b: &BigUint,
) -> WireId {
    let n = a.len();
    assert!(n > 0);
    if b == &BigUint::ZERO {
        return FALSE_WIRE;
    }

    let b_bits = bits_from_biguint_with_len(b, n).unwrap();
    let first_one = b_bits.first_one().unwrap();
    if first_one == n - 1 {
        let out = circuit.issue_wire();
        circuit.add_gate(Gate::not(a.bits[first_one], out));
        return out;
    }

    let (mut w, mut is_ge) = if b_bits[first_one + 1] {
        (a.bits[first_one], true)
    } else {
        let lt0 = circuit.issue_wire();
        circuit.add_gate(Gate::not(a.bits[first_one], lt0));
        (lt0, false)
    };

    for i in (first_one + 1)..n {
        let a_i = a.bits[i];
        if b_bits[i] {
            if !is_ge {
                let ge_prev = circuit.issue_wire();
                circuit.add_gate(Gate::not(w, ge_prev));
                w = ge_prev;
                is_ge = true;
            }
            let next = circuit.issue_wire();
            circuit.add_gate(Gate::and(a_i, w, next));
            w = next;
        } else {
            if is_ge {
                let lt_prev = circuit.issue_wire();
                circuit.add_gate(Gate::not(w, lt_prev));
                w = lt_prev;
                is_ge = false;
            }
            let t = circuit.issue_wire();
            let next = circuit.issue_wire();
            circuit.add_gate(Gate::and(a_i, w, t));
            circuit.add_gate(Gate::xor(w, t, next));
            w = next;
        }
    }

    if is_ge {
        let out = circuit.issue_wire();
        circuit.add_gate(Gate::not(w, out));
        return out;
    }

    w
}

#[bn_component(arity = "a.len()")]
pub fn select<C: CircuitContext>(
    circuit: &mut C,
    a: &BigIntWires,
    b: &BigIntWires,
    s: WireId,
) -> BigIntWires {
    assert_eq!(a.len(), b.len());

    BigIntWires {
        bits: a
            .iter()
            .zip(b.iter())
            .map(|(a_i, b_i)| basic::selector(circuit, *a_i, *b_i, s))
            .collect(),
    }
}

#[bn_component(arity = "a[0].len()", offcircuit_args = "w")]
pub fn multiplexer<C: CircuitContext>(
    circuit: &mut C,
    a: &[BigIntWires],
    s: &[WireId],
    w: usize,
) -> BigIntWires {
    let n = 2_usize.pow(w as u32);
    assert_eq!(a.len(), n);
    let n_bits = a.first().map(|a_i| a_i.len()).unwrap();
    assert!(
        a.iter().skip(1).all(|a_i| a_i.len() == n_bits),
        "not all a consistent: {a:?}"
    );

    BigIntWires {
        bits: (0..n_bits)
            .map(|i| {
                let ith_wires = a.iter().map(|a_i| a_i.get(i).unwrap()).collect::<Vec<_>>();
                crate::gadgets::basic::multiplexer(circuit, &ith_wires, s, w)
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use std::array;

    use test_log::test;

    use super::*;
    use crate::circuit::{
        CircuitBuilder, CircuitInput, CircuitMode, EncodeInput, StreamingResult,
        modes::{Execute, ExecuteMode},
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

    fn eval_cmp_pair(
        n_bits: usize,
        a: BigUint,
        b: BigUint,
        op: impl Fn(&mut Execute, &BigIntWires, &BigIntWires) -> WireId,
    ) -> bool {
        let input = Input::from_biguints(n_bits, [a, b]);
        let res: StreamingResult<ExecuteMode, _, Vec<bool>> =
            CircuitBuilder::streaming_execute(input, 10_000, |root, inp| {
                let [aw, bw] = inp;
                vec![op(root, aw, bw)]
            });
        res.output_value[0]
    }

    fn eval_cmp_single(
        n_bits: usize,
        a: BigUint,
        op: impl Fn(&mut Execute, &BigIntWires) -> WireId,
    ) -> bool {
        let input = Input::from_biguints(n_bits, [a]);
        let res: StreamingResult<ExecuteMode, _, Vec<bool>> =
            CircuitBuilder::streaming_execute(input, 10_000, |root, inp| {
                let [aw] = inp;
                vec![op(root, aw)]
            });
        res.output_value[0]
    }

    #[test]
    fn test_equal_zero_exhaustive_and_381() {
        for a in 0u64..16 {
            assert_eq!(eval_cmp_single(4, BigUint::from(a), equal_zero), a == 0);
        }
        assert!(eval_cmp_single(1, BigUint::ZERO, equal_zero));
        assert!(!eval_cmp_single(1, BigUint::from(1u8), equal_zero));
        assert!(eval_cmp_single(381, BigUint::ZERO, equal_zero));
        assert!(!eval_cmp_single(381, BigUint::from(1u8), equal_zero));
        assert!(!eval_cmp_single(
            381,
            BigUint::from(1u8) << 380usize,
            equal_zero
        ));
    }

    #[test]
    fn test_equal_and_equal_constant_exhaustive() {
        for a in 0u64..16 {
            for b in 0u64..16 {
                let ab = BigUint::from(a);
                let bb = BigUint::from(b);
                assert_eq!(eval_cmp_pair(4, ab.clone(), bb.clone(), equal), a == b);
                assert_eq!(
                    eval_cmp_single(4, ab, |c, x| equal_constant(c, x, &bb)),
                    a == b
                );
            }
        }
        assert!(eval_cmp_single(1, BigUint::from(1u8), |c, x| {
            equal_constant(c, x, &BigUint::from(1u8))
        }));
    }

    #[test]
    fn test_greater_than_exhaustive_and_381() {
        for a in 0u64..16 {
            for b in 0u64..16 {
                assert_eq!(
                    eval_cmp_pair(4, BigUint::from(a), BigUint::from(b), greater_than),
                    a > b
                );
            }
        }
        let max_381 = (BigUint::from(1u8) << 381usize) - 1u8;
        let mid = BigUint::from(1u8) << 380usize;
        for (a, b) in [
            (BigUint::ZERO, BigUint::ZERO),
            (BigUint::from(1u8), BigUint::ZERO),
            (BigUint::ZERO, BigUint::from(1u8)),
            (max_381.clone(), max_381.clone()),
            (max_381.clone(), &max_381 - 1u8),
            (&max_381 - 1u8, max_381.clone()),
            (mid.clone(), &mid - 1u8),
        ] {
            let expected = a > b;
            assert_eq!(eval_cmp_pair(381, a, b, greater_than), expected);
        }
    }

    #[test]
    fn test_less_than_constant_exhaustive_and_381() {
        for a in 0u64..16 {
            for b in 0u64..16 {
                let bb = BigUint::from(b);
                assert_eq!(
                    eval_cmp_single(4, BigUint::from(a), |c, x| less_than_constant(c, x, &bb)),
                    a < b
                );
            }
        }
        let max_381 = (BigUint::from(1u8) << 381usize) - 1u8;
        let msb_only = BigUint::from(1u8) << 380usize;
        for b in [
            BigUint::ZERO,
            BigUint::from(1u8),
            msb_only.clone(),
            max_381.clone(),
        ] {
            for a in [
                BigUint::ZERO,
                BigUint::from(1u8),
                &msb_only - 1u8,
                msb_only.clone(),
                &max_381 - 1u8,
                max_381.clone(),
            ] {
                let expected = a < b;
                assert_eq!(
                    eval_cmp_single(381, a, |c, x| less_than_constant(c, x, &b)),
                    expected
                );
            }
        }
    }

    #[test]
    fn test_select_basic() {
        let input = Input::new(4, [5, 3]);
        let out: StreamingResult<ExecuteMode, _, BigUint> =
            CircuitBuilder::streaming_execute(input, 10_000, |root, inp| {
                let [a, b] = inp;
                select(root, a, b, crate::circuit::TRUE_WIRE)
            });
        assert_eq!(out.output_value, BigUint::from(5u8));
    }
}
