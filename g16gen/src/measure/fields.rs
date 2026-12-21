//! Field, subgroup and pairing measurements. Primary inputs specify the wire shape.

use std::error::Error;

use ark_groth16::{VerifyingKey, prepare_verifying_key};
use g16ckt::{
    FqWire as Bn,
    ark::{
        ark_serialize::CanonicalDeserialize,
        bls12_381::{Bls12_381, Fq2 as NativeFq2},
    },
    circuit::{FromWires, StreamingMode, WiresArity, WiresObject},
    gadgets::{
        bigint,
        bls12_381::{Fq as Bls, Fq2, Fq12, G1Projective, G2Projective, pairing},
    },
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

// The accumulator comes first, then the variable Fq2 coefficients in slot order.
fn sparse_line<const N: usize>(exact: bool, fixed_c0: Option<NativeFq2>) -> Report {
    count(&[false; N], exact, |ctx, bits| {
        let (a, line) = bits.split_at(Fq12::ARITY);
        let a = Fq12::from_wires(a).unwrap();
        let (c0, rest) = line.split_at(line.len() - 2 * Fq2::ARITY);
        let (c1, c4) = rest.split_at(Fq2::ARITY);
        let c1 = Fq2::from_wires(c1).unwrap();
        let c4 = Fq2::from_wires(c4).unwrap();
        match &fixed_c0 {
            Some(k) => Fq12::mul_by_014_constant0_montgomery(ctx, &a, k, &c1, &c4),
            None => Fq12::mul_by_014_montgomery(ctx, &a, &Fq2::from_wires(c0).unwrap(), &c1, &c4),
        }
        .to_wires_vec()
    })
}

const KEY: &[u8; 632] = include_bytes!("../../../g16fixtures/fixtures/measurement.vk");

fn fixture_key() -> Result<VerifyingKey<Bls12_381>, Box<dyn Error>> {
    if KEY[336..344] != 6u64.to_le_bytes() {
        return Err("expected six BLS fixture coefficients".into());
    }
    Ok(VerifyingKey::deserialize_compressed(KEY.as_slice())?)
}

// The safe selector reads the nonzero flag, so only the value is terminal.
fn final_exponentiation(ctx: &mut StreamingMode<Counter>, f: &Fq12) -> Fq12 {
    pairing::final_exponentiation_montgomery(ctx, f).0
}

fn pairing_product(target: &str, exact: bool) -> Report {
    let vk = fixture_key()?;
    let gamma = pairing::ell_coeffs(-vk.gamma_g2).ok_or("missing −γ lines")?;
    let delta = pairing::ell_coeffs(-vk.delta_g2).ok_or("missing −δ lines")?;
    const G1_BITS: usize = 3 * G1Projective::ARITY;
    let mut report = count(
        &[false; G1_BITS + G2Projective::ARITY],
        exact,
        |ctx, wires| {
            let (g1, g2) = wires.split_at(G1_BITS);
            let mut points = g1.chunks_exact(G1Projective::ARITY);
            let [a, prepared, c] =
                std::array::from_fn(|_| G1Projective::from_wires(points.next().unwrap()).unwrap());
            let b = G2Projective::from_wires(g2).unwrap();
            let raw =
                pairing::multi_miller_loop_montgomery(ctx, &a, &b, &prepared, &gamma, &c, &delta);
            if target == "bls12-381-pairing" {
                final_exponentiation(ctx, &raw).to_wires_vec()
            } else {
                raw.to_wires_vec()
            }
        },
    )?;
    report["key_source_blake3"] = json!(blake3::hash(KEY).to_string());
    Ok(report)
}

// Sample the first prepared line. Fq scales x by the real part of c1.
// The M-type sparse product uses all of c0 with variable, already scaled c1 and c4.
fn line_product(target: &str, exact: bool) -> Report {
    const CONFIG: &[u8] = include_bytes!("../../example_config/compile_time.json");
    let gamma = target.ends_with("-gamma");
    let (mut report, source) = if target.starts_with("bls12-381-") {
        let vk = fixture_key()?;
        let prepared = prepare_verifying_key(&vk);
        let q = if gamma {
            prepared.gamma_g2_neg_pc
        } else {
            prepared.delta_g2_neg_pc
        };
        assert_eq!(q.ell_coeffs.len(), 68);
        let report = if target.starts_with("bls12-381-fq12-") {
            let c0 = Fq2::as_montgomery(q.ell_coeffs[0].0);
            sparse_line::<{ Fq12::ARITY + 2 * Fq2::ARITY }>(exact, Some(c0))?
        } else {
            let c = Bls::as_montgomery(q.ell_coeffs[0].1.c0);
            unary::<BLS, _, _>(exact, |ctx, a| Bls::mul_by_constant_montgomery(ctx, a, &c))?
        };
        (report, KEY.as_slice())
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
        "bls12-381-g1-subgroup" => unary::<{ G1Projective::ARITY }, _, _>(
            exact,
            G1Projective::is_in_correct_subgroup_assuming_on_curve,
        ),
        "bls12-381-g2-subgroup" => unary::<{ G2Projective::ARITY }, _, _>(
            exact,
            G2Projective::is_in_correct_subgroup_assuming_on_curve,
        ),
        "bls12-381-final-exponentiation" => {
            unary::<{ Fq12::ARITY }, _, _>(exact, final_exponentiation)
        }
        "bls12-381-miller-loop" | "bls12-381-pairing" => pairing_product(target, exact),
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
        "bls12-381-fq12-mul" => binary::<{ 2 * Fq12::ARITY }, _>(exact, Fq12::mul_montgomery),
        "bls12-381-fq12-square" => unary::<{ Fq12::ARITY }, _, _>(exact, Fq12::square_montgomery),
        "bls12-381-fq12-cyclotomic-square" => {
            unary::<{ Fq12::ARITY }, _, _>(exact, Fq12::cyclotomic_square_montgomery)
        }
        // The denominator selector consumes the validity bit. Only the inverse is terminal.
        "bls12-381-fq12-inverse" => {
            unary::<{ Fq12::ARITY }, _, _>(exact, |ctx, a| Fq12::inverse_montgomery(ctx, a).0)
        }
        "bls12-381-fq12-conjugate" => unary::<{ Fq12::ARITY }, _, _>(exact, Fq12::conjugate),
        "bls12-381-fq12-frobenius-1" => {
            unary::<{ Fq12::ARITY }, _, _>(exact, |ctx, a| Fq12::frobenius_montgomery(ctx, a, 1))
        }
        "bls12-381-fq12-frobenius-2" => {
            unary::<{ Fq12::ARITY }, _, _>(exact, |ctx, a| Fq12::frobenius_montgomery(ctx, a, 2))
        }
        "bls12-381-fq12-mul-by-014" => sparse_line::<{ Fq12::ARITY + 3 * Fq2::ARITY }>(exact, None),
        "bn254-fq-mul-gamma"
        | "bn254-fq-mul-delta"
        | "bls12-381-fq-mul-gamma"
        | "bls12-381-fq-mul-delta"
        | "bls12-381-fq12-mul-by-014-gamma"
        | "bls12-381-fq12-mul-by-014-delta" => line_product(target, exact),
        _ => return Ok(None),
    };
    Ok(Some(report?))
}
