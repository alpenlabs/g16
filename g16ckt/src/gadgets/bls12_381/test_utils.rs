//! Execute-mode helpers for differential tests against arkworks.

use num_bigint::BigUint;

use super::fp::{self, ArkFp};
use crate::{
    WireId,
    circuit::{
        CircuitBuilder, CircuitInput, CircuitMode, EncodeInput, StreamingMode, StreamingResult,
        modes::ExecuteMode,
    },
    gadgets::bigint::{BigIntWires, bits_from_biguint_with_len},
};

pub type Ctx = StreamingMode<ExecuteMode>;

/// Raw unsigned integers, each fed into its own run of wires.
pub struct BitsInput(pub Vec<(BigUint, usize)>);

impl CircuitInput for BitsInput {
    type WireRepr = Vec<BigIntWires>;

    fn allocate(&self, mut issue: impl FnMut() -> WireId) -> Self::WireRepr {
        self.0
            .iter()
            .map(|(_, len)| BigIntWires::new(&mut issue, *len))
            .collect()
    }

    fn collect_wire_ids(repr: &Self::WireRepr) -> Vec<WireId> {
        repr.iter().flat_map(|w| w.bits.iter().copied()).collect()
    }
}

impl<M: CircuitMode<WireValue = bool>> EncodeInput<M> for BitsInput {
    fn encode(&self, repr: &Self::WireRepr, cache: &mut M) {
        for ((value, len), wires) in self.0.iter().zip(repr) {
            let bits = bits_from_biguint_with_len(value, *len).unwrap();
            for (w, b) in wires.bits.iter().zip(bits.iter()) {
                cache.feed_wire(*w, *b);
            }
        }
    }
}

/// Run `f` over raw inputs and return the values of the wires it outputs.
pub fn run_bits(
    inputs: Vec<(BigUint, usize)>,
    f: impl Fn(&mut Ctx, &[BigIntWires]) -> Vec<WireId>,
) -> Vec<bool> {
    let out: StreamingResult<_, _, Vec<bool>> = CircuitBuilder::streaming_execute(
        BitsInput(inputs),
        10_000,
        |ctx, w: &Vec<BigIntWires>| f(ctx, w),
    );
    out.output_value
}

fn bits_to_fp(bits: &[bool]) -> ArkFp {
    let mut bytes = vec![0u8; bits.len().div_ceil(8)];
    for (i, b) in bits.iter().enumerate() {
        if *b {
            bytes[i / 8] |= 1 << (i % 8);
        }
    }
    fp::from_montgomery(fp::from_biguint(&BigUint::from_bytes_le(&bytes)))
}

/// Feed raw inputs; decode output field elements (Montgomery) and output bits.
pub fn run_fp_circuit_bits(
    inputs: &[BigUint],
    f: impl Fn(&mut Ctx, &[BigIntWires]) -> (Vec<BigIntWires>, Vec<WireId>),
) -> (Vec<ArkFp>, Vec<bool>) {
    let n_fp = std::cell::Cell::new(0usize);
    let bits = run_bits(
        inputs.iter().map(|x| (x.clone(), fp::N_BITS)).collect(),
        |ctx, w| {
            let (elems, flags) = f(ctx, w);
            n_fp.set(elems.len());
            elems
                .iter()
                .flat_map(|e| e.bits.iter().copied())
                .chain(flags)
                .collect()
        },
    );
    let split = n_fp.get() * fp::N_BITS;
    let elems = bits[..split].chunks(fp::N_BITS).map(bits_to_fp).collect();
    (elems, bits[split..].to_vec())
}

/// Feed field elements in Montgomery form; decode outputs back to standard form.
pub fn run_fp_circuit(
    inputs: &[ArkFp],
    f: impl Fn(&mut Ctx, &[BigIntWires]) -> Vec<BigIntWires>,
) -> Vec<ArkFp> {
    let raw: Vec<BigUint> = inputs
        .iter()
        .map(|x| fp::to_biguint(&fp::as_montgomery(*x)))
        .collect();
    run_fp_circuit_bits(&raw, |ctx, w| (f(ctx, w), vec![])).0
}

use super::{
    fp2::{ArkFp2, Fp2},
    fp6::{ArkFp6, Fp6},
    fp12::{ArkFp12, Fp12},
};

pub fn flatten_fp2(xs: &[ArkFp2]) -> Vec<ArkFp> {
    xs.iter().flat_map(|x| [x.c0, x.c1]).collect()
}

pub fn flatten_fp6(xs: &[ArkFp6]) -> Vec<ArkFp> {
    xs.iter()
        .flat_map(|x| flatten_fp2(&[x.c0, x.c1, x.c2]))
        .collect()
}

pub fn flatten_fp12(xs: &[ArkFp12]) -> Vec<ArkFp> {
    xs.iter().flat_map(|x| flatten_fp6(&[x.c0, x.c1])).collect()
}

pub fn unflatten_fp2(xs: &[ArkFp]) -> Vec<ArkFp2> {
    xs.chunks(2).map(|c| ArkFp2::new(c[0], c[1])).collect()
}

pub fn unflatten_fp6(xs: &[ArkFp]) -> Vec<ArkFp6> {
    unflatten_fp2(xs)
        .chunks(3)
        .map(|c| ArkFp6::new(c[0], c[1], c[2]))
        .collect()
}

pub fn unflatten_fp12(xs: &[ArkFp]) -> Vec<ArkFp12> {
    unflatten_fp6(xs)
        .chunks(2)
        .map(|c| ArkFp12::new(c[0], c[1]))
        .collect()
}

pub fn wires_fp2(w: &[BigIntWires]) -> Vec<Fp2> {
    w.chunks(2)
        .map(|c| Fp2 {
            c0: c[0].clone(),
            c1: c[1].clone(),
        })
        .collect()
}

pub fn wires_fp6(w: &[BigIntWires]) -> Vec<Fp6> {
    wires_fp2(w)
        .chunks(3)
        .map(|c| Fp6 {
            c0: c[0].clone(),
            c1: c[1].clone(),
            c2: c[2].clone(),
        })
        .collect()
}

pub fn wires_fp12(w: &[BigIntWires]) -> Vec<Fp12> {
    wires_fp6(w)
        .chunks(2)
        .map(|c| Fp12 {
            c0: c[0].clone(),
            c1: c[1].clone(),
        })
        .collect()
}

pub fn fp2_limbs(x: &Fp2) -> [BigIntWires; 2] {
    [x.c0.clone(), x.c1.clone()]
}

pub fn fp6_limbs(x: &Fp6) -> Vec<BigIntWires> {
    [&x.c0, &x.c1, &x.c2]
        .into_iter()
        .flat_map(fp2_limbs)
        .collect()
}

pub fn fp12_limbs(x: &Fp12) -> Vec<BigIntWires> {
    [fp6_limbs(&x.c0), fp6_limbs(&x.c1)].concat()
}
