//! G1: `y^2 = x^3 + 4` over Fp.

use ark_ec::{AffineRepr, CurveGroup, PrimeGroup};
use ark_ff::{BigInteger, Field, PrimeField};
use circuit_component_macro::component;

use super::{
    curve::{FpField, Projective},
    fp::{self, ArkFp},
    fp2::{and, and_all, not},
    fp12::X_ABS,
};
use crate::{
    CircuitContext, WireId,
    circuit::FALSE_WIRE,
    gadgets::bigint::{self, BigIntWires},
};

pub type G1 = Projective<FpField>;
pub type ArkG1 = ark_bls12_381::G1Projective;
pub type ArkFr = ark_bls12_381::Fr;

/// Bit width of a scalar field element.
pub const FR_BITS: usize = 255;

/// Window width of the fixed-base multi-scalar multiplication.
pub const MSM_WINDOW: usize = 4;

/// Cube root of unity used by the GLV endomorphism `(x, y) -> (BETA x, y)`.
pub fn beta() -> ArkFp {
    ark_bls12_381::g1::BETA
}

pub fn constant(p: &ArkG1) -> G1 {
    match p.into_affine().xy() {
        Some((x, y)) => G1::constant(&x, &y),
        None => G1::identity(),
    }
}

#[component]
pub fn g1_add<C: CircuitContext>(circuit: &mut C, p: &G1, q: &G1) -> G1 {
    G1::add_complete(circuit, p, q)
}

#[component]
pub fn g1_double<C: CircuitContext>(circuit: &mut C, p: &G1) -> G1 {
    G1::double_complete(circuit, p)
}

/// `[|x|] p` for the BLS parameter `x`.
#[component]
pub fn g1_mul_by_x_abs<C: CircuitContext>(circuit: &mut C, p: &G1) -> G1 {
    let mut acc = p.clone();
    for i in (0..63).rev() {
        acc = g1_double(circuit, &acc);
        if (X_ABS >> i) & 1 == 1 {
            acc = g1_add(circuit, &acc, p);
        }
    }
    acc
}

/// Subgroup membership of an on-curve affine point (eprint 2021/1130, section 6):
/// `[x]P != P` and `BETA * P.x, P.y` equals `-[x^2] P`.
#[component]
pub fn g1_is_in_subgroup<C: CircuitContext>(circuit: &mut C, p: &G1) -> WireId {
    let x_p = g1_mul_by_x_abs(circuit, p);
    // x < 0, so [x]P = -[|x|]P
    let x_p_signed = G1::neg(circuit, &x_p);
    let fixed = G1::equal(circuit, &x_p_signed, p);
    let not_fixed = not(circuit, fixed);

    let x2_p = g1_mul_by_x_abs(circuit, &x_p);
    let minus_x2_p = G1::neg(circuit, &x2_p);
    let endo = G1 {
        x: fp::mul_by_constant(circuit, &p.x, &beta()),
        y: p.y.clone(),
        z: p.z.clone(),
    };
    let ok = G1::equal(circuit, &minus_x2_p, &endo);
    and(circuit, not_fixed, ok)
}

/// `[2^(MSM_WINDOW * window) * k] base` for every `k` in the window.
fn window_table(base: &ArkG1, window: usize) -> Vec<G1> {
    let shifted = *base * ArkFr::from(2u32).pow([(MSM_WINDOW * window) as u64]);
    let mut acc = ArkG1::default();
    (0..1 << MSM_WINDOW)
        .map(|_| {
            let entry = constant(&acc);
            acc += shifted;
            entry
        })
        .collect()
}

fn lookup<C: CircuitContext>(circuit: &mut C, table: &[G1], selector: &[WireId]) -> G1 {
    let coord = |circuit: &mut C, f: fn(&G1) -> &BigIntWires| {
        let column: Vec<BigIntWires> = table.iter().map(|p| f(p).clone()).collect();
        bigint::multiplexer(circuit, &column, selector, MSM_WINDOW)
    };
    G1 {
        x: coord(circuit, |p| &p.x),
        y: coord(circuit, |p| &p.y),
        z: coord(circuit, |p| &p.z),
    }
}

/// `base0 + sum_i scalars[i] * bases[i]` for constant bases, scalars as little-endian bits.
pub fn msm_with_constant_bases<C: CircuitContext>(
    circuit: &mut C,
    base0: &ArkG1,
    scalars: &[BigIntWires],
    bases: &[ArkG1],
) -> G1 {
    assert_eq!(scalars.len(), bases.len());
    let mut acc = constant(base0);
    for (scalar, base) in scalars.iter().zip(bases) {
        let bits: Vec<WireId> = scalar
            .iter()
            .copied()
            .chain(std::iter::repeat(FALSE_WIRE))
            .take(FR_BITS.div_ceil(MSM_WINDOW) * MSM_WINDOW)
            .collect();
        for (window, chunk) in bits.chunks(MSM_WINDOW).enumerate() {
            let table = window_table(base, window);
            let term = lookup(circuit, &table, chunk);
            acc = g1_add(circuit, &acc, &term);
        }
    }
    acc
}

/// Whether raw little-endian scalar bits encode an integer below the group order.
pub fn is_canonical_scalar<C: CircuitContext>(circuit: &mut C, s: &BigIntWires) -> WireId {
    let r = num_bigint::BigUint::from_bytes_le(&ArkFr::MODULUS.to_bytes_le());
    bigint::less_than_constant(circuit, s, &r)
}

/// Parse raw standard-form affine coordinates into a subgroup point.
///
/// The flag is set iff both coordinates are canonical, the point is on the curve and in G1.
pub fn from_raw_affine<C: CircuitContext>(
    circuit: &mut C,
    x: &BigIntWires,
    y: &BigIntWires,
) -> (G1, WireId) {
    let canonical = [fp::is_canonical(circuit, x), fp::is_canonical(circuit, y)];
    let x = fp::to_montgomery(circuit, x);
    let y = fp::to_montgomery(circuit, y);
    let on_curve = G1::is_on_curve_affine(circuit, &x, &y);
    let p = G1::from_affine(x, y);
    let in_subgroup = g1_is_in_subgroup(circuit, &p);
    let valid = and_all(
        circuit,
        canonical.into_iter().chain([on_curve, in_subgroup]),
    );
    (p, valid)
}

/// Generator-based helper for tests and fixtures.
pub fn generator() -> ArkG1 {
    ArkG1::generator()
}

#[cfg(test)]
mod tests {
    use ark_ec::short_weierstrass::Affine;
    use ark_ff::{AdditiveGroup, Field, UniformRand};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;
    use crate::gadgets::bls12_381::test_utils::run_fp_circuit_bits;

    type ArkG1Affine = ark_bls12_381::G1Affine;

    fn affine_out(c: &mut crate::gadgets::bls12_381::test_utils::Ctx, p: &G1) -> Vec<BigIntWires> {
        let (x, y, _) = G1::to_affine(c, p);
        vec![x, y]
    }

    #[test]
    fn test_g1_add_double_msm() {
        let mut rng = ChaCha20Rng::seed_from_u64(41);
        let p = ArkG1::rand(&mut rng).into_affine();
        let q = ArkG1::rand(&mut rng).into_affine();
        let bases = [ArkG1::rand(&mut rng), ArkG1::rand(&mut rng)];
        let base0 = ArkG1::rand(&mut rng);
        let scalars = [ArkFr::rand(&mut rng), ArkFr::rand(&mut rng)];

        let inputs: Vec<_> = [p.x, p.y, q.x, q.y]
            .iter()
            .map(|v| fp::to_biguint(&fp::as_montgomery(*v)))
            .collect();
        let (out, flags) = run_fp_circuit_bits(&inputs, |c, w| {
            let p = G1::from_affine(w[0].clone(), w[1].clone());
            let q = G1::from_affine(w[2].clone(), w[3].clone());
            let neg_p = G1::neg(c, &p);
            let s = g1_add(c, &p, &q);
            let d = g1_double(c, &p);
            let same = g1_add(c, &p, &p);
            let scalar_wires: Vec<BigIntWires> = scalars
                .iter()
                .map(|s| {
                    BigIntWires::new_constant(
                        FR_BITS,
                        &num_bigint::BigUint::from_bytes_le(&s.into_bigint().to_bytes_le()),
                    )
                    .unwrap()
                })
                .collect();
            let msm = msm_with_constant_bases(c, &base0, &scalar_wires, &bases);
            let x_p = g1_mul_by_x_abs(c, &p);
            let zero = g1_add(c, &p, &neg_p);
            let (_, _, nonzero) = G1::to_affine(c, &zero);
            let (_, _, p_nonzero) = G1::to_affine(c, &p);
            let out = [s, d, same, msm, x_p]
                .iter()
                .flat_map(|e| affine_out(c, e))
                .collect::<Vec<_>>();
            (out, vec![nonzero, p_nonzero])
        });
        let expect = |e: ArkG1| {
            let a = e.into_affine();
            [a.x, a.y]
        };
        let msm = base0 + bases[0] * scalars[0] + bases[1] * scalars[1];
        let x_p = ArkG1::from(p) * ArkFr::from(X_ABS);
        let want: Vec<ArkFp> = [
            p + q,
            ArkG1::from(p).double(),
            ArkG1::from(p).double(),
            msm,
            x_p,
        ]
        .into_iter()
        .flat_map(expect)
        .collect();
        assert_eq!(out, want);
        assert_eq!(flags, vec![false, true]);
    }

    /// Points on the curve outside G1, from random x with a square right-hand side.
    fn off_subgroup(rng: &mut ChaCha20Rng) -> ArkG1Affine {
        loop {
            let x = ArkFp::rand(rng);
            if let Some(y) = (x * x * x + ArkFp::from(4u32)).sqrt() {
                let p = Affine::new_unchecked(x, y);
                if !p.is_in_correct_subgroup_assuming_on_curve() {
                    return p;
                }
            }
        }
    }

    #[test]
    fn test_g1_from_raw_affine() {
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        let good = ArkG1::rand(&mut rng).into_affine();
        let bad_subgroup = off_subgroup(&mut rng);
        let bad_curve = ArkG1Affine::new_unchecked(good.x, good.y + ArkFp::ONE);
        for (p, expected) in [(good, true), (bad_subgroup, false), (bad_curve, false)] {
            let (_, flags) =
                run_fp_circuit_bits(&[fp::to_biguint(&p.x), fp::to_biguint(&p.y)], |c, w| {
                    let (_, ok) = from_raw_affine(c, &w[0], &w[1]);
                    (vec![], vec![ok])
                });
            assert_eq!(flags, vec![expected], "point {p:?}");
        }
        // non-canonical x = x + p
        let x_plus_p = fp::to_biguint(&good.x) + fp::modulus();
        if x_plus_p.bits() as usize <= fp::N_BITS {
            let (_, flags) = run_fp_circuit_bits(&[x_plus_p, fp::to_biguint(&good.y)], |c, w| {
                let (_, ok) = from_raw_affine(c, &w[0], &w[1]);
                (vec![], vec![ok])
            });
            assert_eq!(flags, vec![false]);
        }
    }
}
