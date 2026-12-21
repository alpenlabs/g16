//! Matched base-field measurements. The public inputs specify widths, not witnesses.

use std::error::Error;

use ark_groth16::{VerifyingKey, prepare_verifying_key};
use g16ckt::{
    FqWire as Bn,
    ark::{ark_serialize::CanonicalDeserialize, bls12_381::Bls12_381},
    circuit::{FromWires, StreamingMode, WiresArity, WiresObject},
    gadgets::{bigint, bls12_381::Fq as Bls},
};
use serde_json::{Value, json};

use super::{CompileTimeData, Counter, count};

type Report = Result<Value, Box<dyn Error>>;
const BN: usize = Bn::ARITY;
const BLS: usize = Bls::ARITY;

fn unary<const N: usize, F: FromWires, O: WiresObject>(
    exact: bool,
    op: impl Fn(&mut StreamingMode<Counter>, &F) -> O,
) -> Report {
    count(&[false; N], exact, |ctx, bits| {
        op(ctx, &F::from_wires(bits).unwrap()).to_wires_vec()
    })
}

fn binary<const N: usize, F: FromWires>(
    exact: bool,
    op: impl Fn(&mut StreamingMode<Counter>, &F, &F) -> F,
) -> Report {
    count(&[false; N], exact, |ctx, bits| {
        let (a, b) = bits.split_at(N / 2);
        op(ctx, &F::from_wires(a).unwrap(), &F::from_wires(b).unwrap()).to_wires_vec()
    })
}

// Sample the real part of the first line's c1, which multiplies the G1 x-coordinate
// for either twist. Each measurement uses just one Montgomery-encoded constant.
fn line_product(target: &str, exact: bool) -> Report {
    const KEY: &[u8; 632] = include_bytes!("../../../g16fixtures/fixtures/measurement.vk");
    const CONFIG: &[u8] = include_bytes!("../../example_config/compile_time.json");
    let gamma = target.ends_with("-gamma");
    let (mut report, source) = if target.starts_with("bls12-381-") {
        if KEY[336..344] != 6u64.to_le_bytes() {
            return Err("expected six BLS fixture coefficients".into());
        }
        let vk = VerifyingKey::<Bls12_381>::deserialize_compressed(KEY.as_slice())?;
        let prepared = prepare_verifying_key(&vk);
        let q = if gamma {
            prepared.gamma_g2_neg_pc
        } else {
            prepared.delta_g2_neg_pc
        };
        assert_eq!(q.ell_coeffs.len(), 68);
        let c = Bls::as_montgomery(q.ell_coeffs[0].1.c0);
        (
            unary::<BLS, _, _>(exact, |ctx, a| Bls::mul_by_constant_montgomery(ctx, a, &c))?,
            KEY.as_slice(),
        )
    } else {
        let input = serde_json::from_slice::<CompileTimeData>(CONFIG)?.into_compiletime_input();
        let prepared = prepare_verifying_key(&input.vk);
        let q = if gamma {
            prepared.gamma_g2_neg_pc
        } else {
            prepared.delta_g2_neg_pc
        };
        let c = Bn::as_montgomery(q.ell_coeffs[0].1.c0);
        (
            unary::<BN, _, _>(exact, |ctx, a| Bn::mul_by_constant_montgomery(ctx, a, &c))?,
            CONFIG,
        )
    };
    report["key_source_blake3"] = json!(blake3::hash(source).to_string());
    Ok(report)
}

pub(super) fn measure(target: &str, exact: bool) -> Result<Option<Value>, Box<dyn Error>> {
    let report = match target {
        "bn254-fq-double" => unary::<BN, _, _>(exact, Bn::double),
        "bls12-381-fq-double" => unary::<BLS, _, _>(exact, Bls::double),
        "bn254-fq-add" => binary::<{ 2 * BN }, _>(exact, Bn::add),
        "bls12-381-fq-add" => binary::<{ 2 * BLS }, _>(exact, Bls::add),
        "bn254-fq-sub" => binary::<{ 2 * BN }, _>(exact, Bn::sub),
        "bls12-381-fq-sub" => binary::<{ 2 * BLS }, _>(exact, Bls::sub),
        "bn254-fq-neg" => unary::<BN, _, _>(exact, Bn::neg),
        "bls12-381-fq-neg" => unary::<BLS, _, _>(exact, Bls::neg),
        "bn254-fq-half" => unary::<BN, _, _>(exact, Bn::half),
        "bls12-381-fq-half" => unary::<BLS, _, _>(exact, Bls::half),
        "bn254-fq-div6" => unary::<BN, _, _>(exact, Bn::div6),
        "bls12-381-fq-div6" => unary::<BLS, _, _>(exact, Bls::div6),
        "bn254-fq-mul" => binary::<{ 2 * BN }, _>(exact, Bn::mul_montgomery),
        "bls12-381-fq-mul" => binary::<{ 2 * BLS }, _>(exact, Bls::mul_montgomery),
        "bn254-fq-square" => unary::<BN, _, _>(exact, Bn::square_montgomery),
        "bls12-381-fq-square" => unary::<BLS, _, _>(exact, Bls::square_montgomery),
        "bn254-fq-inverse" => unary::<BN, _, _>(exact, Bn::inverse_montgomery),
        "bls12-381-fq-inverse" => unary::<BLS, _, _>(exact, Bls::inverse_montgomery),
        // Only the validity bit is terminal. The candidate is consumed by its square.
        "bn254-fq-sqrt" => unary::<BN, _, _>(exact, |ctx, a| {
            let root = Bn::sqrt_montgomery(ctx, a);
            let square = Bn::square_montgomery(ctx, &root);
            bigint::equal(ctx, &square.0, &a.0)
        }),
        "bls12-381-fq-sqrt" => unary::<BLS, _, _>(exact, |ctx, a| Bls::sqrt_montgomery(ctx, a).1),
        "bn254-fq-mul-gamma"
        | "bn254-fq-mul-delta"
        | "bls12-381-fq-mul-gamma"
        | "bls12-381-fq-mul-delta" => line_product(target, exact),
        _ => return Ok(None),
    };
    Ok(Some(report?))
}
