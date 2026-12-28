use std::array;

use circuit_component_macro::component;

use crate::{CircuitContext, Gate, GateType, WireId};

pub fn half_adder<C: CircuitContext>(circuit: &mut C, a: WireId, b: WireId) -> (WireId, WireId) {
    let result = circuit.issue_wire();
    let carry = circuit.issue_wire();

    circuit.add_gate(Gate::new(GateType::Xor, a, b, result));
    circuit.add_gate(Gate::new(GateType::And, a, b, carry));

    (result, carry)
}

pub fn full_adder<C: CircuitContext>(
    circuit: &mut C,
    a: WireId,
    b: WireId,
    c: WireId,
) -> (WireId, WireId) {
    let [axc, bxc, result, t, carry] = array::from_fn(|_| circuit.issue_wire());

    circuit.add_gate(Gate::new(GateType::Xor, a, c, axc));
    circuit.add_gate(Gate::new(GateType::Xor, b, c, bxc));
    circuit.add_gate(Gate::new(GateType::Xor, a, bxc, result));
    circuit.add_gate(Gate::new(GateType::And, axc, bxc, t));
    circuit.add_gate(Gate::new(GateType::Xor, c, t, carry));

    (result, carry)
}

pub fn half_subtracter<C: CircuitContext>(
    circuit: &mut C,
    a: WireId,
    b: WireId,
) -> (WireId, WireId) {
    let result = circuit.issue_wire();
    let borrow = circuit.issue_wire();

    circuit.add_gate(Gate::new(GateType::Xor, a, b, result));
    circuit.add_gate(Gate::and_variant(a, b, borrow, [true, false, false]));

    (result, borrow)
}

pub fn full_subtracter<C: CircuitContext>(
    circuit: &mut C,
    a: WireId,
    b: WireId,
    c: WireId,
) -> (WireId, WireId) {
    let [bxa, bxc, result, t, carry] = array::from_fn(|_| circuit.issue_wire());

    circuit.add_gate(Gate::new(GateType::Xor, a, b, bxa));
    circuit.add_gate(Gate::new(GateType::Xor, b, c, bxc));
    circuit.add_gate(Gate::new(GateType::Xor, bxa, c, result));
    circuit.add_gate(Gate::new(GateType::And, bxa, bxc, t));
    circuit.add_gate(Gate::new(GateType::Xor, c, t, carry));

    (result, carry)
}

/// Selects `a` when `c` is true and `b` when `c` is false (`c ? a : b`).
///
/// Computes `b ^ (c & (a ^ b))` using 1 AND gate and 2 XOR gates.
pub fn selector<C: CircuitContext>(circuit: &mut C, a: WireId, b: WireId, c: WireId) -> WireId {
    let [axb, masked, out] = array::from_fn(|_| circuit.issue_wire());

    circuit.add_gate(Gate::new(GateType::Xor, a, b, axb));
    circuit.add_gate(Gate::new(GateType::And, c, axb, masked));
    circuit.add_gate(Gate::new(GateType::Xor, b, masked, out));

    out
}

#[component(offcircuit_args = "w")]
pub fn multiplexer<C: CircuitContext>(
    circuit: &mut C,
    a: &[WireId],
    s: &[WireId],
    w: usize,
) -> WireId {
    let n = 2_usize.pow(w.try_into().unwrap());
    assert_eq!(a.len(), n);
    assert_eq!(s.len(), w);

    // Iteratively reduce pairs controlled by selector bits from LSB to MSB.
    // Use an in-place reduction to avoid allocating a new Vec each level.
    let mut cur: Vec<WireId> = a.to_vec();
    let mut cur_len = cur.len();
    for &sel in s.iter() {
        // For each adjacent pair, write the selected result into the front half.
        let mut i = 0;
        let mut j = 0;
        while i < cur_len {
            let low = cur[i];
            let high = cur[i + 1];
            cur[j] = selector(circuit, high, low, sel);
            i += 2;
            j += 1;
        }
        cur_len /= 2;
        cur.truncate(cur_len);
    }

    debug_assert_eq!(cur_len, 1);
    cur[0]
}

#[cfg(test)]
mod tests {
    use rand::rngs::OsRng;
    use test_log::test;

    use super::*;
    use crate::circuit::{CircuitBuilder, FALSE_WIRE, TRUE_WIRE};

    #[test]
    fn not_not() {
        let not_not = CircuitBuilder::streaming_execute::<[bool; 1], _, Vec<bool>>(
            [true],
            10_000,
            |circuit, wire| {
                let [wire] = *wire;
                let wire_not = circuit.issue_wire();
                circuit.add_gate(Gate::not(wire, wire_not));
                let wire_not_not = circuit.issue_wire();
                circuit.add_gate(Gate::not(wire_not, wire_not_not));
                vec![wire_not_not]
            },
        )
        .output_value[0];
        assert!(not_not);

        let not_not_not = CircuitBuilder::streaming_execute::<[bool; 1], _, Vec<bool>>(
            [true],
            10_000,
            |circuit, wire| {
                let [wire] = *wire;
                let wire_not = circuit.issue_wire();
                circuit.add_gate(Gate::not(wire, wire_not));
                let wire_not_not = circuit.issue_wire();
                circuit.add_gate(Gate::not(wire_not, wire_not_not));
                let wire_not_not_not = circuit.issue_wire();
                circuit.add_gate(Gate::not(wire_not_not, wire_not_not_not));
                vec![wire_not_not_not]
            },
        )
        .output_value[0];

        assert!(!not_not_not);
    }

    #[test]
    fn xnor_connection_test() {
        let result = CircuitBuilder::streaming_execute::<[bool; 2], _, Vec<bool>>(
            [true, true],
            10_000,
            |circuit, wires| {
                let [a_wire, b_wire] = *wires;

                let a_wire_not = circuit.issue_wire();
                circuit.add_gate(Gate::not(a_wire, a_wire_not));
                let a_wire_not2 = circuit.issue_wire();
                circuit.add_gate(Gate::not(a_wire_not, a_wire_not2));

                let b_wire_not = circuit.issue_wire();
                circuit.add_gate(Gate::not(b_wire, b_wire_not));
                let b_wire_not2 = circuit.issue_wire();
                circuit.add_gate(Gate::not(b_wire_not, b_wire_not2));

                let res = circuit.issue_wire();
                circuit.add_gate(Gate::and(a_wire, b_wire, res));

                vec![res]
            },
        )
        .output_value[0];

        assert!(result);
    }

    #[test]
    fn test_half_adder() {
        let test_cases = [
            ((false, false), (false, false)),
            ((false, true), (true, false)),
            ((true, false), (true, false)),
            ((true, true), (false, true)),
        ];

        for ((a, b), (expected_result, expected_carry)) in test_cases {
            let outputs: Vec<bool> = CircuitBuilder::streaming_execute::<[bool; 2], _, Vec<bool>>(
                [a, b],
                10_000,
                |circuit, wires| {
                    let [a_wire, b_wire] = *wires;
                    let (result_wire, carry_wire) = half_adder(circuit, a_wire, b_wire);
                    vec![result_wire, carry_wire]
                },
            )
            .output_value;

            assert_eq!(outputs[0], expected_result);
            assert_eq!(outputs[1], expected_carry);
        }
    }

    #[test]
    fn test_full_adder() {
        let test_cases = [
            ((false, false, false), (false, false)),
            ((false, false, true), (true, false)),
            ((false, true, false), (true, false)),
            ((false, true, true), (false, true)),
            ((true, false, false), (true, false)),
            ((true, false, true), (false, true)),
            ((true, true, false), (false, true)),
            ((true, true, true), (true, true)),
        ];

        for ((a, b, c), (expected_result, expected_carry)) in test_cases {
            let outputs: Vec<bool> = CircuitBuilder::streaming_execute::<[bool; 3], _, Vec<bool>>(
                [a, b, c],
                10_000,
                |circuit, wires| {
                    let [a_wire, b_wire, c_wire] = *wires;
                    let (result_wire, carry_wire) = full_adder(circuit, a_wire, b_wire, c_wire);
                    vec![result_wire, carry_wire]
                },
            )
            .output_value;

            assert_eq!(outputs[0], expected_result);
            assert_eq!(outputs[1], expected_carry);
        }
    }

    #[test]
    fn test_half_subtracter() {
        let test_cases = [
            ((false, false), (false, false)),
            ((false, true), (true, true)),
            ((true, false), (true, false)),
            ((true, true), (false, false)),
        ];

        for ((a, b), (expected_result, expected_borrow)) in test_cases {
            let outputs: Vec<bool> = CircuitBuilder::streaming_execute::<[bool; 2], _, Vec<bool>>(
                [a, b],
                10_000,
                |circuit, wires| {
                    let [a_wire, b_wire] = *wires;
                    let (result_wire, borrow_wire) = half_subtracter(circuit, a_wire, b_wire);
                    vec![result_wire, borrow_wire]
                },
            )
            .output_value;

            assert_eq!(outputs[0], expected_result);
            assert_eq!(outputs[1], expected_borrow);
        }
    }

    #[test]
    fn test_full_subtracter() {
        let test_cases = [
            ((false, false, false), (false, false)),
            ((false, false, true), (true, true)),
            ((false, true, false), (true, true)),
            ((false, true, true), (false, true)),
            ((true, false, false), (true, false)),
            ((true, false, true), (false, false)),
            ((true, true, false), (false, false)),
            ((true, true, true), (true, true)),
        ];

        for ((a, b, c), (expected_result, expected_carry)) in test_cases {
            let outputs: Vec<bool> = CircuitBuilder::streaming_execute::<[bool; 3], _, Vec<bool>>(
                [a, b, c],
                10_000,
                |circuit, wires| {
                    let [a_wire, b_wire, c_wire] = *wires;
                    let (result_wire, carry_wire) =
                        full_subtracter(circuit, a_wire, b_wire, c_wire);
                    vec![result_wire, carry_wire]
                },
            )
            .output_value;

            assert_eq!(outputs[0], expected_result);
            assert_eq!(outputs[1], expected_carry);
        }
    }

    #[test]
    fn test_selector() {
        let test_cases = [
            ((false, false, false), false),
            ((false, false, true), false),
            ((false, true, false), true),
            ((false, true, true), false),
            ((true, false, false), false),
            ((true, false, true), true),
            ((true, true, false), true),
            ((true, true, true), true),
        ];

        for ((a, b, c), expected_result) in test_cases {
            assert_eq!(expected_result, if c { a } else { b });

            let result = CircuitBuilder::streaming_execute::<[bool; 3], _, Vec<bool>>(
                [a, b, c],
                10_000,
                |circuit, wires| {
                    let [a_wire, b_wire, c_wire] = *wires;
                    let result_wire = selector(circuit, a_wire, b_wire, c_wire);
                    vec![result_wire]
                },
            );

            assert_eq!(result.output_value[0], expected_result);
            assert_eq!(result.gate_count.nonfree_gate_count(), 1);
            assert_eq!(result.gate_count.total_gate_count(), 3);
            assert_eq!(result.gate_count.0[GateType::And as usize], 1);
            assert_eq!(result.gate_count.0[GateType::Xor as usize], 2);
        }

        // Aliased wire combinations: a == b, a == c, b == c, and a == b == c.
        for x in [false, true] {
            for y in [false, true] {
                // a == b: c ? x : x == x
                let ab_alias = CircuitBuilder::streaming_execute::<[bool; 2], _, Vec<bool>>(
                    [x, y],
                    10_000,
                    |circuit, wires| {
                        let [x_w, c_w] = *wires;
                        vec![selector(circuit, x_w, x_w, c_w)]
                    },
                );
                assert_eq!(ab_alias.output_value[0], x);
                assert_eq!(ab_alias.gate_count.nonfree_gate_count(), 1);
                assert_eq!(ab_alias.gate_count.total_gate_count(), 3);

                // a == c: x ? x : y == x | y
                let ac_alias = CircuitBuilder::streaming_execute::<[bool; 2], _, Vec<bool>>(
                    [x, y],
                    10_000,
                    |circuit, wires| {
                        let [x_w, b_w] = *wires;
                        vec![selector(circuit, x_w, b_w, x_w)]
                    },
                );
                assert_eq!(ac_alias.output_value[0], if x { x } else { y });
                assert_eq!(ac_alias.gate_count.nonfree_gate_count(), 1);
                assert_eq!(ac_alias.gate_count.total_gate_count(), 3);

                // b == c: y ? x : y == x & y
                let bc_alias = CircuitBuilder::streaming_execute::<[bool; 2], _, Vec<bool>>(
                    [x, y],
                    10_000,
                    |circuit, wires| {
                        let [a_w, y_w] = *wires;
                        vec![selector(circuit, a_w, y_w, y_w)]
                    },
                );
                assert_eq!(bc_alias.output_value[0], if y { x } else { y });
                assert_eq!(bc_alias.gate_count.nonfree_gate_count(), 1);
                assert_eq!(bc_alias.gate_count.total_gate_count(), 3);
            }

            // a == b == c: x ? x : x == x
            let abc_alias = CircuitBuilder::streaming_execute::<[bool; 1], _, Vec<bool>>(
                [x],
                10_000,
                |circuit, wires| {
                    let [x_w] = *wires;
                    vec![selector(circuit, x_w, x_w, x_w)]
                },
            );
            assert_eq!(abc_alias.output_value[0], x);
            assert_eq!(abc_alias.gate_count.nonfree_gate_count(), 1);
            assert_eq!(abc_alias.gate_count.total_gate_count(), 3);
        }

        // Constant wire combinations (TRUE_WIRE / FALSE_WIRE in any subset of a, b, c).
        #[derive(Clone, Copy)]
        enum WireSource {
            Dynamic(usize),
            ConstFalse,
            ConstTrue,
        }

        let sources = [
            WireSource::Dynamic(0),
            WireSource::ConstFalse,
            WireSource::ConstTrue,
        ];
        for src_a in sources {
            for src_b in [
                WireSource::Dynamic(1),
                WireSource::ConstFalse,
                WireSource::ConstTrue,
            ] {
                for src_c in [
                    WireSource::Dynamic(2),
                    WireSource::ConstFalse,
                    WireSource::ConstTrue,
                ] {
                    // Pure dynamic triple was already covered above; exercise every constant combo.
                    if matches!(
                        (src_a, src_b, src_c),
                        (
                            WireSource::Dynamic(_),
                            WireSource::Dynamic(_),
                            WireSource::Dynamic(_)
                        )
                    ) {
                        continue;
                    }

                    for ((a, b, c), _) in test_cases {
                        let resolve_val = |src: WireSource| match src {
                            WireSource::Dynamic(0) => a,
                            WireSource::Dynamic(1) => b,
                            WireSource::Dynamic(2) => c,
                            WireSource::ConstFalse => false,
                            WireSource::ConstTrue => true,
                            WireSource::Dynamic(_) => unreachable!(),
                        };
                        let resolve_wire = |src: WireSource, wires: &[WireId; 3]| match src {
                            WireSource::Dynamic(idx) => wires[idx],
                            WireSource::ConstFalse => FALSE_WIRE,
                            WireSource::ConstTrue => TRUE_WIRE,
                        };

                        let expected = if resolve_val(src_c) {
                            resolve_val(src_a)
                        } else {
                            resolve_val(src_b)
                        };

                        let result = CircuitBuilder::streaming_execute::<[bool; 3], _, Vec<bool>>(
                            [a, b, c],
                            10_000,
                            |circuit, wires| {
                                let wa = resolve_wire(src_a, wires);
                                let wb = resolve_wire(src_b, wires);
                                let wc = resolve_wire(src_c, wires);
                                vec![selector(circuit, wa, wb, wc)]
                            },
                        );

                        assert_eq!(result.output_value[0], expected);
                        assert_eq!(result.gate_count.nonfree_gate_count(), 1);
                        assert_eq!(result.gate_count.total_gate_count(), 3);
                    }
                }
            }
        }
    }

    #[test]
    fn test_multiplexer() {
        use rand::Rng;

        use crate::circuit::{CircuitInput, EncodeInput, modes::CircuitMode};

        let mut rng = OsRng;

        // Test with w=3, which means 8 inputs and 3 selector bits
        // Ad-hoc structure for this test
        struct MuxInputs {
            data: [bool; 8],
            select: [bool; 3],
        }

        struct MuxWires {
            data: [WireId; 8],
            select: [WireId; 3],
        }

        impl CircuitInput for MuxInputs {
            type WireRepr = MuxWires;

            fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Self::WireRepr {
                MuxWires {
                    data: array::from_fn(|_| (issue)()),
                    select: array::from_fn(|_| (issue)()),
                }
            }

            fn collect_wire_ids(repr: &Self::WireRepr) -> Vec<WireId> {
                let mut wires = Vec::new();
                wires.extend(repr.data.iter().copied());
                wires.extend(repr.select.iter().copied());
                wires
            }
        }

        impl<M: CircuitMode<WireValue = bool>> EncodeInput<M> for MuxInputs {
            fn encode(&self, repr: &Self::WireRepr, cache: &mut M) {
                for (i, &value) in self.data.iter().enumerate() {
                    cache.feed_wire(repr.data[i], value);
                }
                for (i, &value) in self.select.iter().enumerate() {
                    cache.feed_wire(repr.select[i], value);
                }
            }
        }

        // Generate random test values using array::from_fn
        let data_values: [bool; 8] = array::from_fn(|_| rng.r#gen());
        let select_values: [bool; 3] = array::from_fn(|_| rng.r#gen());

        // Calculate expected output index
        let mut u = 0;
        for &value in select_values.iter().rev() {
            u = u * 2 + if value { 1 } else { 0 };
        }
        let expected = data_values[u];

        let inputs = MuxInputs {
            data: data_values,
            select: select_values,
        };

        let result = CircuitBuilder::streaming_execute::<MuxInputs, _, Vec<bool>>(
            inputs,
            10_000,
            |circuit, wires| {
                let data_wires = wires.data.to_vec();
                let select_wires = wires.select.to_vec();

                let result_wire = multiplexer(circuit, &data_wires, &select_wires, 3);
                vec![result_wire]
            },
        );

        assert_eq!(result.output_value[0], expected);
        assert_eq!(result.gate_count.nonfree_gate_count(), 7);
        assert_eq!(result.gate_count.total_gate_count(), 21);
    }
}
