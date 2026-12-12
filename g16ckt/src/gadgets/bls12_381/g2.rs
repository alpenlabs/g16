//! G2: `y^2 = x^3 + 4(1 + u)` over Fp2 (M-type twist).

use std::str::FromStr;

use ark_ec::{AffineRepr, CurveGroup};
use circuit_component_macro::component;

use super::{
    curve::{Fp2Field, Projective},
    fp::{self, ArkFp},
    fp2::{ArkFp2, Fp2, and_all},
    fp12::X_ABS,
};
use crate::{CircuitContext, WireId, gadgets::bigint::BigIntWires};

pub type G2 = Projective<Fp2Field>;
pub type ArkG2 = ark_bls12_381::G2Projective;
pub type ArkG2Affine = ark_bls12_381::G2Affine;

pub fn constant(p: &ArkG2) -> G2 {
    match p.into_affine().xy() {
        Some((x, y)) => G2::constant(&x, &y),
        None => G2::identity(),
    }
}

/// Coefficients of the untwist-Frobenius-twist endomorphism
/// `psi(x, y) = (conj(x) * PSI_X, conj(y) * PSI_Y)`.
fn psi_coeffs() -> (ArkFp2, ArkFp2) {
    let f = |s: &str| ArkFp::from_str(s).unwrap();
    // PSI_X = 1 / (u + 1)^((p - 1) / 3)
    let psi_x = ArkFp2::new(
        f("0"),
        f(
            "4002409555221667392624310435006688643935503118305586438271171395842971157480381377015405980053539358417135540939437",
        ),
    );
    // PSI_Y = 1 / (u + 1)^((p - 1) / 2)
    let psi_y = ArkFp2::new(
        f(
            "2973677408986561043442465346520108879172042883009249989176415018091420807192182638567116318576472649347015917690530",
        ),
        f(
            "1028732146235106349975324479215795277384839936929757896155643118032610843298655225875571310552543014690878354869257",
        ),
    );
    (psi_x, psi_y)
}

#[component]
pub fn g2_add<C: CircuitContext>(circuit: &mut C, p: &G2, q: &G2) -> G2 {
    G2::add_complete(circuit, p, q)
}

#[component]
pub fn g2_double<C: CircuitContext>(circuit: &mut C, p: &G2) -> G2 {
    G2::double_complete(circuit, p)
}

/// `[|x|] p` for the BLS parameter `x`.
#[component]
pub fn g2_mul_by_x_abs<C: CircuitContext>(circuit: &mut C, p: &G2) -> G2 {
    let mut acc = p.clone();
    for i in (0..63).rev() {
        acc = g2_double(circuit, &acc);
        if (X_ABS >> i) & 1 == 1 {
            acc = g2_add(circuit, &acc, p);
        }
    }
    acc
}

/// `psi` of an affine point.
pub fn psi<C: CircuitContext>(circuit: &mut C, x: &Fp2, y: &Fp2) -> G2 {
    let (psi_x, psi_y) = psi_coeffs();
    let cx = Fp2::conjugate(circuit, x);
    let cy = Fp2::conjugate(circuit, y);
    G2::from_affine(
        Fp2::mul_by_constant(circuit, &cx, &psi_x),
        Fp2::mul_by_constant(circuit, &cy, &psi_y),
    )
}

/// Subgroup membership of an on-curve affine point (eprint 2021/1130, section 4):
/// `psi(P) = [x] P`.
#[component]
pub fn g2_is_in_subgroup<C: CircuitContext>(circuit: &mut C, p: &G2) -> WireId {
    let x_p = g2_mul_by_x_abs(circuit, p);
    let x_p_signed = G2::neg(circuit, &x_p);
    let psi_p = psi(circuit, &p.x, &p.y);
    G2::equal(circuit, &x_p_signed, &psi_p)
}

/// Parse raw standard-form affine coordinates `(x.c0, x.c1, y.c0, y.c1)` into a subgroup point.
///
/// The flag is set iff all coordinates are canonical, the point is on the curve and in G2.
pub fn from_raw_affine<C: CircuitContext>(
    circuit: &mut C,
    coords: &[BigIntWires; 4],
) -> (G2, WireId) {
    let canonical: Vec<WireId> = coords
        .iter()
        .map(|c| fp::is_canonical(circuit, c))
        .collect();
    let [x0, x1, y0, y1] = coords.each_ref().map(|c| fp::to_montgomery(circuit, c));
    let x = Fp2 { c0: x0, c1: x1 };
    let y = Fp2 { c0: y0, c1: y1 };
    let on_curve = G2::is_on_curve_affine(circuit, &x, &y);
    let p = G2::from_affine(x, y);
    let in_subgroup = g2_is_in_subgroup(circuit, &p);
    let valid = and_all(
        circuit,
        canonical.into_iter().chain([on_curve, in_subgroup]),
    );
    (p, valid)
}

#[cfg(test)]
mod tests {
    use ark_ec::{PrimeGroup, short_weierstrass::Affine};
    use ark_ff::{AdditiveGroup, Field, UniformRand};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;
    use crate::gadgets::bls12_381::{
        g1::ArkFr,
        test_utils::{flatten_fp2, run_fp_circuit_bits, unflatten_fp2},
    };

    fn raw(p: &ArkG2Affine) -> Vec<num_bigint::BigUint> {
        [p.x.c0, p.x.c1, p.y.c0, p.y.c1]
            .iter()
            .map(fp::to_biguint)
            .collect()
    }

    fn off_subgroup(rng: &mut ChaCha20Rng) -> ArkG2Affine {
        let b = ArkFp2::new(ArkFp::from(4u32), ArkFp::from(4u32));
        loop {
            let x = ArkFp2::rand(rng);
            if let Some(y) = (x * x * x + b).sqrt() {
                let p = Affine::new_unchecked(x, y);
                if !p.is_in_correct_subgroup_assuming_on_curve() {
                    return p;
                }
            }
        }
    }

    #[test]
    fn test_g2_arith() {
        let mut rng = ChaCha20Rng::seed_from_u64(51);
        let p = ArkG2::rand(&mut rng).into_affine();
        let q = ArkG2::rand(&mut rng).into_affine();
        let inputs: Vec<_> = flatten_fp2(&[p.x, p.y, q.x, q.y])
            .iter()
            .map(|v| fp::to_biguint(&fp::as_montgomery(*v)))
            .collect();
        let (out, _) = run_fp_circuit_bits(&inputs, |c, w| {
            let fp2 = |i: usize| Fp2 {
                c0: w[i].clone(),
                c1: w[i + 1].clone(),
            };
            let p = G2::from_affine(fp2(0), fp2(2));
            let q = G2::from_affine(fp2(4), fp2(6));
            let s = g2_add(c, &p, &q);
            let d = g2_double(c, &p);
            let x_p = g2_mul_by_x_abs(c, &p);
            let psi_p = psi(c, &p.x, &p.y);
            let out = [s, d, x_p, psi_p]
                .iter()
                .flat_map(|e| {
                    let (x, y, _) = G2::to_affine(c, e);
                    [x.c0, x.c1, y.c0, y.c1]
                })
                .collect();
            (out, vec![])
        });
        // psi(P) = [x]P on G2 with x negative
        let x_p = ArkG2::from(p) * ArkFr::from(X_ABS);
        let want: Vec<ArkFp2> = [p + q, ArkG2::from(p).double(), x_p, -x_p]
            .into_iter()
            .flat_map(|e| {
                let a = e.into_affine();
                [a.x, a.y]
            })
            .collect();
        assert_eq!(unflatten_fp2(&out), want);
    }

    #[test]
    fn test_g2_from_raw_affine() {
        let mut rng = ChaCha20Rng::seed_from_u64(52);
        let good = (ArkG2::generator() * ArkFr::rand(&mut rng)).into_affine();
        let bad_subgroup = off_subgroup(&mut rng);
        let bad_curve = ArkG2Affine::new_unchecked(good.x, good.y + ArkFp2::ONE);
        for (p, expected) in [(good, true), (bad_subgroup, false), (bad_curve, false)] {
            let (_, flags) = run_fp_circuit_bits(&raw(&p), |c, w| {
                let coords = [w[0].clone(), w[1].clone(), w[2].clone(), w[3].clone()];
                let (_, ok) = from_raw_affine(c, &coords);
                (vec![], vec![ok])
            });
            assert_eq!(flags, vec![expected], "point {p:?}");
        }
    }
}
