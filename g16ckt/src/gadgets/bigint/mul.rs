use circuit_component_macro::bn_component;
use tracing::{debug, trace};

use super::{BigIntWires, BigUint, add};
use crate::{CircuitContext, Gate, GateType, WireId, circuit::FALSE_WIRE, gadgets::basic};

/// Pre-computed Karatsuba vs Naive algorithm decisions
const fn is_use_karatsuba(len: usize) -> bool {
    len == 16 || len >= 18
}

/// Optimal Karatsuba vs Naive cutoff for `square` (minimizing AND gates).
const fn is_use_karatsuba_sq(len: usize) -> bool {
    len >= 22
}

/// Signed w-NAF window width for constant multiplication.
const WNAF_WINDOW: usize = 5;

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

pub fn mul<C: CircuitContext>(circuit: &mut C, a: &BigIntWires, b: &BigIntWires) -> BigIntWires {
    assert_eq!(a.len(), b.len());
    let len = a.len();

    if len < 5 {
        debug!("mul: <5 case");
        return mul_naive(circuit, a, b);
    }

    assert!(
        len <= 4000,
        "Bit length {len} exceeds maximum supported 4000",
    );

    if is_use_karatsuba(len) {
        debug!("use karatsuba (pre-computed)");
        mul_karatsuba(circuit, a, b)
    } else {
        debug!("use naive (pre-computed)");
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
    if is_use_karatsuba_sq(len) {
        square_karatsuba(circuit, a)
    } else {
        square_naive(circuit, a)
    }
}

/// Decompose `c` into signed w-NAF terms `(shift, is_neg, odd_mag)` sorted by ascending `shift`.
fn compute_wnaf(c: &BigUint, w: usize) -> Vec<(usize, bool, usize)> {
    assert!((2..=8).contains(&w));
    let modulus = 1u64 << w;
    let half = 1u64 << (w - 1);
    let mask = modulus - 1;
    let mut u = c.clone();
    let mut terms = Vec::new();
    let mut shift = 0usize;

    while u != BigUint::ZERO {
        if u.bit(0) {
            let low = u.iter_u64_digits().next().unwrap_or(0) & mask;
            if low >= half {
                let mag = modulus - low;
                terms.push((shift, true, mag as usize));
                u += BigUint::from(mag);
            } else {
                terms.push((shift, false, low as usize));
                u -= BigUint::from(low);
            }
        }
        u >>= 1;
        shift += 1;
    }

    terms
}

/// Build odd multiples `1*a, 3*a, ..., max_odd*a`, truncated to `max_width` bits.
fn build_odd_multiples<C: CircuitContext>(
    circuit: &mut C,
    a: &BigIntWires,
    max_odd: usize,
    max_width: usize,
) -> Vec<BigIntWires> {
    let a_trunc = if a.len() > max_width {
        BigIntWires {
            bits: a.bits[..max_width].to_vec(),
        }
    } else {
        a.clone()
    };
    let mut multiples = vec![a_trunc.clone()];
    if max_odd <= 1 {
        return multiples;
    }

    // 2*a, keeping at most max_width bits.
    let mut two_a_bits = Vec::with_capacity((a_trunc.len() + 1).min(max_width));
    two_a_bits.push(FALSE_WIRE);
    let copy_len = a_trunc.len().min(max_width.saturating_sub(1));
    two_a_bits.extend_from_slice(&a_trunc.bits[..copy_len]);
    let two_a = BigIntWires { bits: two_a_bits };

    let mut cur = a_trunc;
    for _ in (3..=max_odd).step_by(2) {
        let target_len = cur.len().max(two_a.len());
        let mut lhs = cur.bits.clone();
        lhs.resize(target_len, FALSE_WIRE);
        let mut rhs = two_a.bits.clone();
        rhs.resize(target_len, FALSE_WIRE);
        let mut next = add::add(
            circuit,
            &BigIntWires { bits: lhs },
            &BigIntWires { bits: rhs },
        );
        if next.len() > max_width {
            next.bits.truncate(max_width);
        }
        cur = next.clone();
        multiples.push(next);
    }

    multiples
}

/// Accumulate `sum_{(shift, mag)} (multiples[(mag-1)/2] << shift)` modulo `2^width`.
fn accumulate_shifted_terms<C: CircuitContext>(
    circuit: &mut C,
    terms: &[(usize, usize)],
    multiples: &[BigIntWires],
    width: usize,
) -> BigIntWires {
    let mut acc = vec![FALSE_WIRE; width];
    let mut acc_len = 0usize;

    for &(shift, mag) in terms {
        if shift >= width {
            continue;
        }
        let m = &multiples[(mag - 1) / 2];
        let term_len = m.len().min(width - shift);
        if term_len == 0 {
            continue;
        }
        if shift >= acc_len {
            acc[shift..shift + term_len].copy_from_slice(&m.bits[..term_len]);
            acc_len = shift + term_len;
        } else {
            let overlap = (acc_len - shift).min(term_len);
            let sum = add::add(
                circuit,
                &BigIntWires {
                    bits: acc[shift..shift + overlap].to_vec(),
                },
                &BigIntWires {
                    bits: m.bits[..overlap].to_vec(),
                },
            );
            acc[shift..shift + overlap].copy_from_slice(&sum.bits[..overlap]);
            let mut carry = sum.bits[overlap];
            if term_len > overlap {
                let mut tail = m.bits[overlap..term_len].to_vec();
                carry = ripple_carry(circuit, &mut tail, carry);
                acc[shift + overlap..shift + term_len].copy_from_slice(&tail);
                if shift + term_len < width {
                    acc[shift + term_len] = carry;
                    acc_len = shift + term_len + 1;
                } else {
                    acc_len = width;
                }
            } else {
                let end = acc_len;
                let final_carry = ripple_carry(circuit, &mut acc[shift + overlap..end], carry);
                if end < width {
                    acc[end] = final_carry;
                    acc_len = end + 1;
                }
            }
        }
    }

    BigIntWires { bits: acc }
}

/// Compute `(a * c) mod 2^width` using signed w-NAF.
///
/// `pos` and `neg` are accumulated modulo `2^width`. Because
/// `c = sum(pos_terms) - sum(neg_terms)` holds exactly in `Z`,
/// `(pos - neg) mod 2^width == (a * c) mod 2^width`. For `mul_by_constant`
/// (`width = 2 * len`), `a * c < 2^(2 * len)`, so `sub_without_borrow`
/// yields the exact `2 * len`-bit product even when `pos` wraps past
/// `2^(2 * len)` on overhang constants.
fn mul_by_constant_wnaf<C: CircuitContext>(
    circuit: &mut C,
    a: &BigIntWires,
    c: &BigUint,
    width: usize,
) -> BigIntWires {
    let wnaf = compute_wnaf(c, WNAF_WINDOW);
    if wnaf.is_empty() {
        return BigIntWires {
            bits: vec![FALSE_WIRE; width],
        };
    }

    let mut pos_terms = Vec::new();
    let mut neg_terms = Vec::new();
    let mut max_odd = 1usize;
    for (shift, is_neg, mag) in wnaf {
        if shift >= width {
            continue;
        }
        max_odd = max_odd.max(mag);
        if is_neg {
            neg_terms.push((shift, mag));
        } else {
            pos_terms.push((shift, mag));
        }
    }
    if pos_terms.is_empty() && neg_terms.is_empty() {
        return BigIntWires {
            bits: vec![FALSE_WIRE; width],
        };
    }

    let multiples = build_odd_multiples(circuit, a, max_odd, width);
    let pos = accumulate_shifted_terms(circuit, &pos_terms, &multiples, width);
    if neg_terms.is_empty() {
        return pos;
    }
    let neg = accumulate_shifted_terms(circuit, &neg_terms, &multiples, width);
    add::sub_without_borrow(circuit, &pos, &neg)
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
    mul_by_constant_wnaf(circuit, a, c, len * 2)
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
    mul_by_constant_wnaf(circuit, a, &c_mod, power)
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

    /// Verify that the policy in `mul` selects the minimal total gate count
    /// compared to pure naive vs pure karatsuba implementations for lengths
    /// 1..=300. Length 0 is intentionally skipped because adders require at
    /// least 1 bit and would panic.
    #[test]
    fn karatsuba_policy_chooses_min_gate_count_up_to_300() {
        use crate::circuit::StreamingResult;

        fn gate_count_for<F>(n_bits: usize, op: F) -> u64
        where
            F: Fn(&mut Execute, &BigIntWires, &BigIntWires) -> BigIntWires,
        {
            // Input values don't affect gate count; fixed small numbers are fine.
            let input = Input::<2>::new(n_bits, [1, 1]);

            let result: StreamingResult<ExecuteMode, _, Vec<bool>> =
                CircuitBuilder::streaming_execute(input, 200_000, |root, input| {
                    let [a, b] = input;
                    let out = op(root, a, b);
                    out.to_wires_vec()
                });

            result.gate_count.total_gate_count()
        }

        for len in 1..=300 {
            let naive_gc = gate_count_for(len, super::mul_naive);
            let karatsuba_gc = gate_count_for(len, super::mul_karatsuba);
            let selected_gc = gate_count_for(len, super::mul);

            let best = naive_gc.min(karatsuba_gc);
            assert!(
                selected_gc == best,
                "len={}: selected={} naive={} karatsuba={}",
                len,
                selected_gc,
                naive_gc,
                karatsuba_gc
            );
        }
    }

    /// Verify that the policy in `square` selects the minimal non-free (AND)
    /// gate count compared to pure naive vs pure karatsuba for lengths
    /// 1..=300.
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

        for len in 1..=300 {
            let naive_and = and_count_for(len, super::square_naive);
            let karatsuba_and = and_count_for(len, super::square_karatsuba);
            let selected_and = and_count_for(len, super::square);

            let best = naive_and.min(karatsuba_and);
            assert!(
                selected_and == best,
                "len={}: selected={} naive={} karatsuba={}",
                len,
                selected_and,
                naive_and,
                karatsuba_and
            );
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
                let got = BigUint::from_bytes_le(
                    &res.output_value
                        .chunks(8)
                        .map(|c| {
                            c.iter()
                                .enumerate()
                                .fold(0u8, |acc, (i, &b)| acc | ((b as u8) << i))
                        })
                        .collect::<Vec<_>>(),
                );
                assert_eq!(got, expected, "square mismatch for n={n_bits}, a={a_val}");
            }
        }
    }

    #[test]
    fn test_mul_by_constant_wnaf_overhang_edge_cases() {
        use ark_bls12_381::Fq as NativeFq;
        use ark_ff::PrimeField;

        use crate::circuit::StreamingResult;

        fn decode_le_bits(bits: &[bool]) -> BigUint {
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
            assert_eq!(decode_le_bits(&res.output_value), expected);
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
            assert_eq!(decode_le_bits(&res.output_value), expected);
        }
    }
}
