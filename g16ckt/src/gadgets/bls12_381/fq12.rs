use ark_bls12_381::Fq12Config;
use ark_ff::{AdditiveGroup, Field, Fp12Config};

use super::{Fq, Fq2, Fq6};
use crate::{
    CircuitContext, Gate, WireId,
    ark::bls12_381::{Fq2 as NativeFq2, Fq12 as NativeFq12},
    circuit::{FromWires, WiresArity, WiresObject},
    component,
    gadgets::bigint::{self, BigIntWires},
};

fn fq2_div3(circuit: &mut impl CircuitContext, a: &Fq2) -> Fq2 {
    Fq2(a.0.each_ref().map(|x| Fq::div3(circuit, x)))
}

fn fq2_div5(circuit: &mut impl CircuitContext, a: &Fq2) -> Fq2 {
    Fq2(a.0.each_ref().map(|x| Fq::div5(circuit, x)))
}

// Multiply by u (u² = −1): (a0 + a1·u)·u = −a1 + a0·u.
fn fq2_mul_by_u(circuit: &mut impl CircuitContext, a: &Fq2) -> Fq2 {
    let [a0, a1] = &a.0;
    Fq2([Fq::neg(circuit, a1), a0.clone()])
}

// Divide by u (multiply by −u): (a0 + a1·u)·(−u) = a1 − a0·u.
fn fq2_div_by_u(circuit: &mut impl CircuitContext, a: &Fq2) -> Fq2 {
    let [a0, a1] = &a.0;
    Fq2([a1.clone(), Fq::neg(circuit, a0)])
}

// Multiply by 1 − u: (a0 + a1·u)(1 − u) = (a0 + a1) + (a1 − a0)·u.
fn fq2_mul_by_1_minus_u(circuit: &mut impl CircuitContext, a: &Fq2) -> Fq2 {
    let [a0, a1] = &a.0;
    Fq2([Fq::add(circuit, a0, a1), Fq::sub(circuit, a1, a0)])
}

fn fq2_norm_montgomery(circuit: &mut impl CircuitContext, a: &Fq2) -> Fq {
    let [a0, a1] = &a.0;
    let a0_sq = Fq::square_montgomery(circuit, a0);
    let a1_sq = Fq::square_montgomery(circuit, a1);
    Fq::add(circuit, &a0_sq, &a1_sq)
}

/// Karabina compressed cyclotomic element (g2, g3, g4, g5) = (c1.c0, c0.c2, c0.c1, c1.c2)
/// in Montgomery form.
#[derive(Clone, Debug)]
pub struct CompressedFq12(pub [Fq2; 4]);

impl CompressedFq12 {
    /// Karabina compressed cyclotomic squaring using 6 Fq2 squares (12 Fq muls).
    /// Callers must establish cyclotomic subgroup membership before compressing.
    pub fn square_montgomery(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let [g2, g3, g4, g5] = &a.0;
        let s2 = Fq2::square_montgomery(circuit, g2);
        let s3 = Fq2::square_montgomery(circuit, g3);
        let g2_plus_g3 = Fq2::add(circuit, g2, g3);
        let s23 = Fq2::square_montgomery(circuit, &g2_plus_g3);

        let s3_xi = Fq2::mul_by_nonresidue(circuit, &s3);
        let t2 = Fq2::add(circuit, &s2, &s3_xi);
        let s2_plus_s3 = Fq2::add(circuit, &s2, &s3);
        let t3 = Fq2::sub(circuit, &s23, &s2_plus_s3);

        let s4 = Fq2::square_montgomery(circuit, g4);
        let s5 = Fq2::square_montgomery(circuit, g5);
        let g4_plus_g5 = Fq2::add(circuit, g4, g5);
        let s45 = Fq2::square_montgomery(circuit, &g4_plus_g5);

        let s5_xi = Fq2::mul_by_nonresidue(circuit, &s5);
        let t4 = Fq2::add(circuit, &s4, &s5_xi);
        let s4_plus_s5 = Fq2::add(circuit, &s4, &s5);
        let t5 = Fq2::sub(circuit, &s45, &s4_plus_s5);

        let xi_t5 = Fq2::mul_by_nonresidue(circuit, &t5);
        let h2_sum = Fq2::add(circuit, &xi_t5, g2);
        let h2_twice = Fq2::double(circuit, &h2_sum);
        let h2 = Fq2::add(circuit, &xi_t5, &h2_twice);

        let h3_diff = Fq2::sub(circuit, &t4, g3);
        let h3_twice = Fq2::double(circuit, &h3_diff);
        let h3 = Fq2::add(circuit, &t4, &h3_twice);

        let h4_diff = Fq2::sub(circuit, &t2, g4);
        let h4_twice = Fq2::double(circuit, &h4_diff);
        let h4 = Fq2::add(circuit, &t2, &h4_twice);

        let h5_sum = Fq2::add(circuit, &t3, g5);
        let h5_twice = Fq2::double(circuit, &h5_sum);
        let h5 = Fq2::add(circuit, &t3, &h5_twice);

        Self([h2, h3, h4, h5])
    }
}

/// BLS12-381 quadratic extension c0 + c1·w with w² = v.
/// Wires hold c0 then c1, each in Fq6 wire order. Construction checks only
/// the width. Arithmetic requires canonical coefficients in the same representation.
#[derive(Clone, Debug)]
pub struct Fq12(pub [Fq6; 2]);

impl WiresArity for Fq12 {
    const ARITY: usize = Self::N_BITS;
}

impl WiresObject for Fq12 {
    fn to_wires_vec(&self) -> Vec<WireId> {
        self.0.iter().flat_map(Fq6::to_wires_vec).collect()
    }

    fn clone_from(&self, wire_gen: &mut impl FnMut() -> WireId) -> Self {
        Self(
            self.0
                .each_ref()
                .map(|c| WiresObject::clone_from(c, wire_gen)),
        )
    }
}

impl FromWires for Fq12 {
    fn from_wires(wires: &[WireId]) -> Option<Self> {
        let (c0, c1) = wires.split_at_checked(Fq6::N_BITS)?;
        Some(Self([Fq6::from_wires(c0)?, Fq6::from_wires(c1)?]))
    }
}

impl Fq12 {
    pub const N_BITS: usize = 2 * Fq6::N_BITS;

    /// Encode the native coefficients in wire order without changing the representation.
    pub fn to_bits(value: NativeFq12) -> [bool; Self::N_BITS] {
        let mut bits = [false; Self::N_BITS];
        bits[..Fq6::N_BITS].copy_from_slice(&Fq6::to_bits(value.c0));
        bits[Fq6::N_BITS..].copy_from_slice(&Fq6::to_bits(value.c1));
        bits
    }

    /// Decode on the host, rejecting wrong widths and noncanonical coefficients.
    pub fn from_bits(bits: &[bool]) -> Option<NativeFq12> {
        let (c0, c1) = bits.split_at_checked(Fq6::N_BITS)?;
        Some(NativeFq12::new(Fq6::from_bits(c0)?, Fq6::from_bits(c1)?))
    }

    /// Encode each coefficient with the circuit radix R = 2^381 on the host.
    pub fn as_montgomery(a: NativeFq12) -> NativeFq12 {
        NativeFq12::new(Fq6::as_montgomery(a.c0), Fq6::as_montgomery(a.c1))
    }

    pub fn from_montgomery(a: NativeFq12) -> NativeFq12 {
        NativeFq12::new(Fq6::from_montgomery(a.c0), Fq6::from_montgomery(a.c1))
    }

    pub fn conjugate(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let [a0, a1] = &a.0;
        Self([a0.clone(), Fq6::neg(circuit, a1)])
    }

    /// Apply p^power to the two Fq6 coefficients and scale the w term.
    pub fn frobenius_montgomery(circuit: &mut impl CircuitContext, a: &Self, power: usize) -> Self {
        let i = power % Fq12Config::FROBENIUS_COEFF_FP12_C1.len();
        let [c0, c1] =
            a.0.each_ref()
                .map(|c| Fq6::frobenius_montgomery(circuit, c, i));
        let w = Fq2::as_montgomery(Fq12Config::FROBENIUS_COEFF_FP12_C1[i]);
        let scaled =
            c1.0.each_ref()
                .map(|c| Fq2::mul_by_constant_montgomery(circuit, c, &w));
        Self([c0, Fq6(scaled)])
    }

    // View Fq12 = Fq6[w]/(w² − v) as a degree-5 polynomial in Fq2[w]/(w⁶ − ξ):
    // a0 + a1·w + a2·w² + a3·w³ + a4·w⁴ + a5·w⁵.
    fn to_poly(&self) -> [&Fq2; 6] {
        let [c00, c01, c02] = &self.0[0].0;
        let [c10, c11, c12] = &self.0[1].0;
        [c00, c10, c01, c11, c02, c12]
    }

    fn from_poly([a0, a1, a2, a3, a4, a5]: [Fq2; 6]) -> Self {
        Self([Fq6([a0, a2, a4]), Fq6([a1, a3, a5])])
    }

    // Evaluate A(w) = sum_{i=0}^5 a_i w^i at the 11 DFT-4 Toom-Cook points:
    // {0, inf, 1, -1, u, -u, 1+u, -(1+u), 1-u, -(1-u), 2}.
    fn eval_toom11(circuit: &mut impl CircuitContext, a: &Self) -> [Fq2; 11] {
        let [a0, a1, a2, a3, a4, a5] = a.to_poly();

        // 4-cycle {1, −1, u, −u}.
        let e0 = Fq2::add(circuit, a0, a4);
        let o1 = Fq2::add(circuit, a1, a5);
        let pe = Fq2::add(circuit, &e0, a2);
        let me = Fq2::sub(circuit, &e0, a2);
        let po = Fq2::add(circuit, &o1, a3);
        let mo = Fq2::sub(circuit, &o1, a3);
        let u_mo = fq2_mul_by_u(circuit, &mo);
        let v1 = Fq2::add(circuit, &pe, &po);
        let vm1 = Fq2::sub(circuit, &pe, &po);
        let vu = Fq2::add(circuit, &me, &u_mo);
        let vmu = Fq2::sub(circuit, &me, &u_mo);

        // 4-cycle {1+u, −(1+u), 1−u, −(1−u)} where (1+u)² = 2u and (1+u)⁴ = −4.
        let twice_a4 = Fq2::double(circuit, a4);
        let four_a4 = Fq2::double(circuit, &twice_a4);
        let twice_a5 = Fq2::double(circuit, a5);
        let four_a5 = Fq2::double(circuit, &twice_a5);
        let te0 = Fq2::sub(circuit, a0, &four_a4);
        let twice_a2 = Fq2::double(circuit, a2);
        let t2 = fq2_mul_by_u(circuit, &twice_a2);
        let twice_a3 = Fq2::double(circuit, a3);
        let t3 = fq2_mul_by_u(circuit, &twice_a3);
        let t1 = Fq2::sub(circuit, a1, &four_a5);
        let tpe = Fq2::add(circuit, &te0, &t2);
        let tme = Fq2::sub(circuit, &te0, &t2);
        let t1_plus_t3 = Fq2::add(circuit, &t1, &t3);
        let tpo = Fq2::mul_by_nonresidue(circuit, &t1_plus_t3);
        let t1_minus_t3 = Fq2::sub(circuit, &t1, &t3);
        let tmo = fq2_mul_by_1_minus_u(circuit, &t1_minus_t3);
        let v1pu = Fq2::add(circuit, &tpe, &tpo);
        let vm1pu = Fq2::sub(circuit, &tpe, &tpo);
        let v1mu = Fq2::add(circuit, &tme, &tmo);
        let vm1mu = Fq2::sub(circuit, &tme, &tmo);

        // Point 2 via Horner's rule.
        let h = Fq2::add(circuit, &twice_a5, a4);
        let h = Fq2::double(circuit, &h);
        let h = Fq2::add(circuit, &h, a3);
        let h = Fq2::double(circuit, &h);
        let h = Fq2::add(circuit, &h, a2);
        let h = Fq2::double(circuit, &h);
        let h = Fq2::add(circuit, &h, a1);
        let h = Fq2::double(circuit, &h);
        let v2 = Fq2::add(circuit, &h, a0);

        [
            a0.clone(),
            a5.clone(),
            v1,
            vm1,
            vu,
            vmu,
            v1pu,
            vm1pu,
            v1mu,
            vm1mu,
            v2,
        ]
    }

    // Interpolate degree-10 product from the 11 DFT-4 Toom-Cook evaluations and reduce mod w⁶ − ξ.
    fn interp_toom11_and_reduce(circuit: &mut impl CircuitContext, v: [Fq2; 11]) -> Self {
        let [v0, vinf, v1, vm1, vu, vmu, v1pu, vm1pu, v1mu, vm1mu, v2] = v;

        // Inverse DFT-4 on {1, −1, u, −u}.
        let e1_sum = Fq2::add(circuit, &v1, &vm1);
        let e1 = Fq2::half(circuit, &e1_sum);
        let o1_diff = Fq2::sub(circuit, &v1, &vm1);
        let o1 = Fq2::half(circuit, &o1_diff);
        let eu_sum = Fq2::add(circuit, &vu, &vmu);
        let eu = Fq2::half(circuit, &eu_sum);
        let ou_diff = Fq2::sub(circuit, &vu, &vmu);
        let ou_half = Fq2::half(circuit, &ou_diff);
        let ou = fq2_div_by_u(circuit, &ou_half);

        let s0_sum = Fq2::add(circuit, &e1, &eu);
        let s0 = Fq2::half(circuit, &s0_sum);
        let s2_diff = Fq2::sub(circuit, &e1, &eu);
        let s2 = Fq2::half(circuit, &s2_diff);
        let s1_sum = Fq2::add(circuit, &o1, &ou);
        let s1 = Fq2::half(circuit, &s1_sum);
        let s3_diff = Fq2::sub(circuit, &o1, &ou);
        let s3 = Fq2::half(circuit, &s3_diff);

        // Inverse DFT-4 on {α, −α, −u·α, u·α} where α = 1 + u.
        let te1_sum = Fq2::add(circuit, &v1pu, &vm1pu);
        let te1 = Fq2::half(circuit, &te1_sum);
        let to1_diff = Fq2::sub(circuit, &v1pu, &vm1pu);
        let to1 = Fq2::half(circuit, &to1_diff);
        let teu_sum = Fq2::add(circuit, &vm1mu, &v1mu);
        let teu = Fq2::half(circuit, &teu_sum);
        let tou_diff = Fq2::sub(circuit, &vm1mu, &v1mu);
        let tou_half = Fq2::half(circuit, &tou_diff);
        let tou = fq2_div_by_u(circuit, &tou_half);

        let ts0_sum = Fq2::add(circuit, &te1, &teu);
        let ts0 = Fq2::half(circuit, &ts0_sum);
        let ts2_diff = Fq2::sub(circuit, &te1, &teu);
        let ts2 = Fq2::half(circuit, &ts2_diff);
        let ts1_sum = Fq2::add(circuit, &to1, &tou);
        let ts1 = Fq2::half(circuit, &ts1_sum);
        let ts3_diff = Fq2::sub(circuit, &to1, &tou);
        let ts3 = Fq2::half(circuit, &ts3_diff);

        // Unscale residue classes: 1/(2u) = −u/2, 1/(1+u) = (1−u)/2, −1/(2u(1+u)) = (1+u)/4.
        let ts2_half = Fq2::half(circuit, &ts2);
        let t2 = fq2_div_by_u(circuit, &ts2_half);
        let ts1_un = fq2_mul_by_1_minus_u(circuit, &ts1);
        let t1 = Fq2::half(circuit, &ts1_un);
        let ts3_xi = Fq2::mul_by_nonresidue(circuit, &ts3);
        let ts3_half = Fq2::half(circuit, &ts3_xi);
        let neg_t3 = Fq2::half(circuit, &ts3_half);

        let d0 = v0;
        let d10 = vinf;

        // Class r = 0: d4 + d8 = s0 − d0, −d4 + 4·d8 = (ts0 − d0)/4.
        let a0_sum = Fq2::sub(circuit, &s0, &d0);
        let ts0_minus_d0 = Fq2::sub(circuit, &ts0, &d0);
        let b0_half = Fq2::half(circuit, &ts0_minus_d0);
        let b0_diff = Fq2::half(circuit, &b0_half);
        let five_d8 = Fq2::add(circuit, &a0_sum, &b0_diff);
        let d8 = fq2_div5(circuit, &five_d8);
        let d4 = Fq2::sub(circuit, &a0_sum, &d8);

        // Class r = 2: d2 + d6 = s2 − d10, d2 − 4·d6 = t2 − 16·d10.
        let a2_sum = Fq2::sub(circuit, &s2, &d10);
        let d10_2 = Fq2::double(circuit, &d10);
        let d10_4 = Fq2::double(circuit, &d10_2);
        let d10_8 = Fq2::double(circuit, &d10_4);
        let d10_16 = Fq2::double(circuit, &d10_8);
        let b2_diff = Fq2::sub(circuit, &t2, &d10_16);
        let five_d6 = Fq2::sub(circuit, &a2_sum, &b2_diff);
        let d6 = fq2_div5(circuit, &five_d6);
        let d2 = Fq2::sub(circuit, &a2_sum, &d6);

        // Class r = 3: d3 + d7 = s3, d3 − 4·d7 = −neg_t3.
        let five_d7 = Fq2::add(circuit, &s3, &neg_t3);
        let d7 = fq2_div5(circuit, &five_d7);
        let d3 = Fq2::sub(circuit, &s3, &d7);

        // Class r = 1: subtract all known terms from D(2) to isolate 2·(d1 + 16·d5 + 256·d9).
        let known = Fq2::add(circuit, &d10_4, &d8);
        let known = Fq2::double(circuit, &known);
        let known = Fq2::add(circuit, &known, &d7);
        let known = Fq2::double(circuit, &known);
        let known = Fq2::add(circuit, &known, &d6);
        let known = Fq2::double(circuit, &known);
        let known = Fq2::double(circuit, &known);
        let known = Fq2::add(circuit, &known, &d4);
        let known = Fq2::double(circuit, &known);
        let known = Fq2::add(circuit, &known, &d3);
        let known = Fq2::double(circuit, &known);
        let known = Fq2::add(circuit, &known, &d2);
        let known = Fq2::double(circuit, &known);
        let known = Fq2::double(circuit, &known);
        let known = Fq2::add(circuit, &known, &d0);
        let v2_rem = Fq2::sub(circuit, &v2, &known);
        let r1 = Fq2::half(circuit, &v2_rem);

        // st = 5·d5 − 15·d9, rt4 = 5·d5 + 60·d9, rt4 − st = 75·d9.
        let st = Fq2::sub(circuit, &s1, &t1);
        let r1_minus_t1 = Fq2::sub(circuit, &r1, &t1);
        let rt2 = Fq2::half(circuit, &r1_minus_t1);
        let rt4 = Fq2::half(circuit, &rt2);
        let d9_75 = Fq2::sub(circuit, &rt4, &st);
        let q15 = fq2_div5(circuit, &d9_75);
        let q3 = fq2_div5(circuit, &q15);
        let d9 = fq2_div3(circuit, &q3);
        let five_d5 = Fq2::add(circuit, &st, &q15);
        let d5 = fq2_div5(circuit, &five_d5);
        let d5_plus_d9 = Fq2::add(circuit, &d5, &d9);
        let d1 = Fq2::sub(circuit, &s1, &d5_plus_d9);

        // Reduce modulo w⁶ − ξ.
        let d6_xi = Fq2::mul_by_nonresidue(circuit, &d6);
        let d7_xi = Fq2::mul_by_nonresidue(circuit, &d7);
        let d8_xi = Fq2::mul_by_nonresidue(circuit, &d8);
        let d9_xi = Fq2::mul_by_nonresidue(circuit, &d9);
        let d10_xi = Fq2::mul_by_nonresidue(circuit, &d10);
        Self::from_poly([
            Fq2::add(circuit, &d0, &d6_xi),
            Fq2::add(circuit, &d1, &d7_xi),
            Fq2::add(circuit, &d2, &d8_xi),
            Fq2::add(circuit, &d3, &d9_xi),
            Fq2::add(circuit, &d4, &d10_xi),
            d5,
        ])
    }

    /// 11-point DFT-4 Toom-Cook product over Fq2[w]/(w⁶ − ξ) using 11 Fq2 products (33 Fq muls).
    pub fn mul_montgomery(circuit: &mut impl CircuitContext, a: &Self, b: &Self) -> Self {
        let ea = Self::eval_toom11(circuit, a);
        let eb = Self::eval_toom11(circuit, b);
        let products = std::array::from_fn(|i| Fq2::mul_montgomery(circuit, &ea[i], &eb[i]));
        Self::interp_toom11_and_reduce(circuit, products)
    }

    /// Multiply three M-twist lines L1 · (L2 · L3) in Montgomery form, where
    /// L1 = l1_c0 + l1_c1·v + l1_c4·v·w and L2, L3 have c0 = 1 (1 + c1·v + c4·v·w).
    ///
    /// Computes P = L2 · L3 in 3 Fq2 products, then L1 · P via 8-point DFT-4 Toom-Cook
    /// in 8 Fq2 products (11 Fq2 products = 33 Fq muls total).
    #[allow(clippy::too_many_arguments)]
    pub fn mul_three_lines_014_montgomery(
        circuit: &mut impl CircuitContext,
        l1_c0: &Fq2,
        l1_c1: &Fq2,
        l1_c4: &Fq2,
        l2_c1: &Fq2,
        l2_c4: &Fq2,
        l3_c1: &Fq2,
        l3_c4: &Fq2,
    ) -> Self {
        // Step 1: P = L2 · L3 mod (w⁶ − ξ) in 3 Fq2 products.
        // In w-basis: L = c0 + c1·w² + c4·w³, so P has zero w¹ coefficient.
        let m2 = Fq2::mul_montgomery(circuit, l2_c1, l3_c1);
        let m3 = Fq2::mul_montgomery(circuit, l2_c4, l3_c4);
        let l2_sum = Fq2::add(circuit, l2_c1, l2_c4);
        let l3_sum = Fq2::add(circuit, l3_c1, l3_c4);
        let m_both = Fq2::mul_montgomery(circuit, &l2_sum, &l3_sum);
        let m_diag = Fq2::add(circuit, &m2, &m3);
        let m23 = Fq2::sub(circuit, &m_both, &m_diag);

        let m3_xi = Fq2::mul_by_nonresidue(circuit, &m3);
        let p0 = Fq2::add_constant(circuit, &m3_xi, &Fq2::as_montgomery(NativeFq2::ONE));
        let p2 = Fq2::add(circuit, l2_c1, l3_c1);
        let p3 = Fq2::add(circuit, l2_c4, l3_c4);
        let p4 = m2;
        let p5 = m23;

        // Step 2: 8-point DFT-4 Toom-Cook for L1 · P on {0, inf, 1, −1, u, −u, 1+u, 1−u}.
        let (a0, a2, a3) = (l1_c0, l1_c1, l1_c4);

        // Evaluate L1(w) = a0 + a2·w² + a3·w³.
        let l_pe = Fq2::add(circuit, a0, a2);
        let l_me = Fq2::sub(circuit, a0, a2);
        let l_ua3 = fq2_mul_by_u(circuit, a3);
        let l_1 = Fq2::add(circuit, &l_pe, a3);
        let l_m1 = Fq2::sub(circuit, &l_pe, a3);
        let l_u = Fq2::sub(circuit, &l_me, &l_ua3);
        let l_mu = Fq2::add(circuit, &l_me, &l_ua3);
        let twice_a2 = Fq2::double(circuit, a2);
        let l_t2 = fq2_mul_by_u(circuit, &twice_a2);
        let l_t3 = Fq2::double(circuit, &l_ua3);
        let a0_plus_lt2 = Fq2::add(circuit, a0, &l_t2);
        let l_t3_xi = Fq2::mul_by_nonresidue(circuit, &l_t3);
        let l_1pu = Fq2::add(circuit, &a0_plus_lt2, &l_t3_xi);
        let a0_minus_lt2 = Fq2::sub(circuit, a0, &l_t2);
        let l_t3_1mu = fq2_mul_by_1_minus_u(circuit, &l_t3);
        let l_1mu = Fq2::sub(circuit, &a0_minus_lt2, &l_t3_1mu);

        // Evaluate P(w) = p0 + p2·w² + p3·w³ + p4·w⁴ + p5·w⁵.
        let p_e0 = Fq2::add(circuit, &p0, &p4);
        let p_pe = Fq2::add(circuit, &p_e0, &p2);
        let p_me = Fq2::sub(circuit, &p_e0, &p2);
        let p_po = Fq2::add(circuit, &p5, &p3);
        let p_mo = Fq2::sub(circuit, &p5, &p3);
        let p_umo = fq2_mul_by_u(circuit, &p_mo);
        let p_1 = Fq2::add(circuit, &p_pe, &p_po);
        let p_m1 = Fq2::sub(circuit, &p_pe, &p_po);
        let p_u = Fq2::add(circuit, &p_me, &p_umo);
        let p_mu = Fq2::sub(circuit, &p_me, &p_umo);
        let twice_p4 = Fq2::double(circuit, &p4);
        let four_p4 = Fq2::double(circuit, &twice_p4);
        let p_te0 = Fq2::sub(circuit, &p0, &four_p4);
        let twice_p2 = Fq2::double(circuit, &p2);
        let p_t2 = fq2_mul_by_u(circuit, &twice_p2);
        let twice_p3 = Fq2::double(circuit, &p3);
        let p_t3 = fq2_mul_by_u(circuit, &twice_p3);
        let twice_p5 = Fq2::double(circuit, &p5);
        let four_p5 = Fq2::double(circuit, &twice_p5);
        let p_te0_plus_t2 = Fq2::add(circuit, &p_te0, &p_t2);
        let p_t3_minus_4p5 = Fq2::sub(circuit, &p_t3, &four_p5);
        let p_odd_1pu = Fq2::mul_by_nonresidue(circuit, &p_t3_minus_4p5);
        let p_1pu = Fq2::add(circuit, &p_te0_plus_t2, &p_odd_1pu);
        let p_te0_minus_t2 = Fq2::sub(circuit, &p_te0, &p_t2);
        let p_t3_plus_4p5 = Fq2::add(circuit, &p_t3, &four_p5);
        let p_odd_1mu = fq2_mul_by_1_minus_u(circuit, &p_t3_plus_4p5);
        let p_1mu = Fq2::sub(circuit, &p_te0_minus_t2, &p_odd_1mu);

        // 8 pointwise Fq2 products.
        let v0 = Fq2::mul_montgomery(circuit, a0, &p0);
        let vinf = Fq2::mul_montgomery(circuit, a3, &p5);
        let v1 = Fq2::mul_montgomery(circuit, &l_1, &p_1);
        let vm1 = Fq2::mul_montgomery(circuit, &l_m1, &p_m1);
        let vu = Fq2::mul_montgomery(circuit, &l_u, &p_u);
        let vmu = Fq2::mul_montgomery(circuit, &l_mu, &p_mu);
        let v1pu = Fq2::mul_montgomery(circuit, &l_1pu, &p_1pu);
        let v1mu = Fq2::mul_montgomery(circuit, &l_1mu, &p_1mu);

        // Interpolate degree-8 product with d1 = 0.
        let e1_sum = Fq2::add(circuit, &v1, &vm1);
        let e1 = Fq2::half(circuit, &e1_sum);
        let o1_diff = Fq2::sub(circuit, &v1, &vm1);
        let o1 = Fq2::half(circuit, &o1_diff);
        let eu_sum = Fq2::add(circuit, &vu, &vmu);
        let eu = Fq2::half(circuit, &eu_sum);
        let ou_diff = Fq2::sub(circuit, &vu, &vmu);
        let ou_half = Fq2::half(circuit, &ou_diff);
        let ou = fq2_div_by_u(circuit, &ou_half);

        let s0_sum = Fq2::add(circuit, &e1, &eu);
        let s0 = Fq2::half(circuit, &s0_sum);
        let s2_diff = Fq2::sub(circuit, &e1, &eu);
        let s2 = Fq2::half(circuit, &s2_diff);
        let s1_sum = Fq2::add(circuit, &o1, &ou);
        let s1 = Fq2::half(circuit, &s1_sum);
        let s3_diff = Fq2::sub(circuit, &o1, &ou);
        let s3 = Fq2::half(circuit, &s3_diff);

        let d0 = v0;
        let d8 = vinf;
        let d0_plus_d8 = Fq2::add(circuit, &d0, &d8);
        let d4 = Fq2::sub(circuit, &s0, &d0_plus_d8);
        let d5 = s1;

        let d4_2 = Fq2::double(circuit, &d4);
        let d4_4 = Fq2::double(circuit, &d4_2);
        let d8_2 = Fq2::double(circuit, &d8);
        let d8_4 = Fq2::double(circuit, &d8_2);
        let d8_8 = Fq2::double(circuit, &d8_4);
        let d8_16 = Fq2::double(circuit, &d8_8);
        let d0_minus_4d4 = Fq2::sub(circuit, &d0, &d4_4);
        let k0 = Fq2::add(circuit, &d0_minus_4d4, &d8_16);

        let sum_p = Fq2::add(circuit, &v1pu, &v1mu);
        let diff_p = Fq2::sub(circuit, &v1pu, &v1mu);
        let d5_2 = Fq2::double(circuit, &d5);
        let d5_4 = Fq2::double(circuit, &d5_2);
        let half_sum_p = Fq2::half(circuit, &sum_p);
        let x_num = Fq2::sub(circuit, &k0, &d5_4);
        let x_num = Fq2::sub(circuit, &x_num, &half_sum_p);
        let x_val = Fq2::half(circuit, &x_num);

        let diff_p_half = Fq2::half(circuit, &diff_p);
        let diff_p_quarter = Fq2::half(circuit, &diff_p_half);
        let diff_p_over_4u = fq2_div_by_u(circuit, &diff_p_quarter);
        let y_plus = Fq2::add(circuit, &diff_p_over_4u, &d5_2);
        let y_val = Fq2::sub(circuit, &y_plus, &x_val);

        let five_d7 = Fq2::sub(circuit, &s3, &x_val);
        let d7 = fq2_div5(circuit, &five_d7);
        let d3 = Fq2::sub(circuit, &s3, &d7);

        let five_d6 = Fq2::sub(circuit, &s2, &y_val);
        let d6 = fq2_div5(circuit, &five_d6);
        let d2 = Fq2::sub(circuit, &s2, &d6);

        // Reduce modulo w⁶ − ξ (d1 = d9 = d10 = 0).
        let d6_xi = Fq2::mul_by_nonresidue(circuit, &d6);
        let d7_xi = Fq2::mul_by_nonresidue(circuit, &d7);
        let d8_xi = Fq2::mul_by_nonresidue(circuit, &d8);
        Self::from_poly([
            Fq2::add(circuit, &d0, &d6_xi),
            d7_xi,
            Fq2::add(circuit, &d2, &d8_xi),
            d3,
            d4,
            d5,
        ])
    }

    /// Multiply by c0 + c1·v + c4·v·w, the M-type line shape in Montgomery form.
    pub fn mul_by_014_montgomery(
        circuit: &mut impl CircuitContext,
        a: &Self,
        c0: &Fq2,
        c1: &Fq2,
        c4: &Fq2,
    ) -> Self {
        Self::mul_by_014_with(circuit, a, c1, c4, |ctx, x, y| {
            Fq6::mul_by_01_montgomery(ctx, x, c0, y)
        })
    }

    /// As in [`Self::mul_by_014_montgomery`], with a host c0 encoded by [`Fq2::as_montgomery`].
    pub fn mul_by_014_constant0_montgomery(
        circuit: &mut impl CircuitContext,
        a: &Self,
        c0: &NativeFq2,
        c1: &Fq2,
        c4: &Fq2,
    ) -> Self {
        Self::mul_by_014_with(circuit, a, c1, c4, |ctx, x, y| {
            Fq6::mul_by_01_constant0_montgomery(ctx, x, c0, y)
        })
    }

    // As in ark_ff's Fp12::mul_by_014, the two 01 products share c0.
    fn mul_by_014_with<C: CircuitContext>(
        circuit: &mut C,
        a: &Self,
        c1: &Fq2,
        c4: &Fq2,
        mul_by_01: impl Fn(&mut C, &Fq6, &Fq2) -> Fq6,
    ) -> Self {
        let [a0, a1] = &a.0;
        let low = mul_by_01(circuit, a0, c1);
        let high = Fq6::mul_by_1_montgomery(circuit, a1, c4);
        let a_sum = Fq6::add(circuit, a0, a1);
        let c_sum = Fq2::add(circuit, c1, c4);
        let product = mul_by_01(circuit, &a_sum, &c_sum);
        let diagonal = Fq6::add(circuit, &low, &high);
        let reduced = Fq6::mul_by_nonresidue(circuit, &high);
        Self([
            Fq6::add(circuit, &low, &reduced),
            Fq6::sub(circuit, &product, &diagonal),
        ])
    }

    /// 11-point DFT-4 Toom-Cook squaring over Fq2[w]/(w⁶ − ξ) using 11 Fq2 squares (22 Fq muls).
    pub fn square_montgomery(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let ea = Self::eval_toom11(circuit, a);
        let squares = ea.each_ref().map(|x| Fq2::square_montgomery(circuit, x));
        Self::interp_toom11_and_reduce(circuit, squares)
    }

    /// Compress a cyclotomic Fq12 element to (g2, g3, g4, g5) = (c1.c0, c0.c2, c0.c1, c1.c2).
    pub fn compress_karabina(&self) -> CompressedFq12 {
        CompressedFq12([
            self.0[1].0[0].clone(),
            self.0[0].0[2].clone(),
            self.0[0].0[1].clone(),
            self.0[1].0[2].clone(),
        ])
    }

    /// Batch-decompress three Karabina-compressed cyclotomic elements using one Fq inverse
    /// via Montgomery's trick, with a branchless 3-way guard for g = 1 (g2 = g3 = 0).
    pub fn batch_decompress_karabina_montgomery(
        circuit: &mut impl CircuitContext,
        inputs: &[CompressedFq12; 3],
    ) -> [Self; 3] {
        let zero = Fq2::montgomery_constant(NativeFq2::ZERO);
        let one = Fq2::montgomery_constant(NativeFq2::ONE);
        let one_mont = Fq2::as_montgomery(NativeFq2::ONE);

        let prepared: [(Fq2, Fq2, WireId, Fq); 3] = std::array::from_fn(|i| {
            let [g2, g3, g4, g5] = &inputs[i].0;
            let g4_sq = Fq2::square_montgomery(circuit, g4);
            let g5_sq = Fq2::square_montgomery(circuit, g5);
            let g4_plus_g5 = Fq2::add(circuit, g4, g5);
            let g45_sq = Fq2::square_montgomery(circuit, &g4_plus_g5);
            let diag = Fq2::add(circuit, &g4_sq, &g5_sq);
            let num_b = Fq2::sub(circuit, &g45_sq, &diag);

            let three_g4_sq = Fq2::triple(circuit, &g4_sq);
            let xi_g5_sq = Fq2::mul_by_nonresidue(circuit, &g5_sq);
            let two_g3 = Fq2::double(circuit, g3);
            let num_a_sum = Fq2::add(circuit, &three_g4_sq, &xi_g5_sq);
            let num_a = Fq2::sub(circuit, &num_a_sum, &two_g3);

            let two_g2 = Fq2::double(circuit, g2);
            let den_a = Fq2::double(circuit, &two_g2);

            let is_g2_zero = Fq2::equal(circuit, g2, &zero);
            let is_g3_zero = Fq2::equal(circuit, g3, &zero);
            let is_both_zero = circuit.issue_wire();
            circuit.add_gate(Gate::and(is_g2_zero, is_g3_zero, is_both_zero));

            let num = Fq2::select(circuit, &num_b, &num_a, is_g2_zero);
            let raw_den = Fq2::select(circuit, g3, &den_a, is_g2_zero);
            let safe_den = Fq2::select(circuit, &one, &raw_den, is_both_zero);
            let norm = fq2_norm_montgomery(circuit, &safe_den);
            (num, safe_den, is_both_zero, norm)
        });

        // Montgomery batch inversion of the three nonzero Fq norms using one Fq inverse.
        let p01 = Fq::mul_montgomery(circuit, &prepared[0].3, &prepared[1].3);
        let p012 = Fq::mul_montgomery(circuit, &p01, &prepared[2].3);
        let inv_all = Fq::inverse_montgomery(circuit, &p012);
        let inv_n2 = Fq::mul_montgomery(circuit, &inv_all, &p01);
        let inv_p01 = Fq::mul_montgomery(circuit, &inv_all, &prepared[2].3);
        let inv_n0 = Fq::mul_montgomery(circuit, &inv_p01, &prepared[1].3);
        let inv_n1 = Fq::mul_montgomery(circuit, &inv_p01, &prepared[0].3);
        let inv_norms = [inv_n0, inv_n1, inv_n2];

        std::array::from_fn(|i| {
            let [g2, g3, g4, g5] = &inputs[i].0;
            let (num, safe_den, is_both_zero, _) = &prepared[i];
            let conj_den = Fq2::conjugate(circuit, safe_den);
            let num_conj = Fq2::mul_montgomery(circuit, num, &conj_den);
            let raw_g1 = Fq2(num_conj
                .0
                .each_ref()
                .map(|c| Fq::mul_montgomery(circuit, c, &inv_norms[i])));
            let g1 = Fq2::select(circuit, &zero, &raw_g1, *is_both_zero);

            let g1_sq = Fq2::square_montgomery(circuit, &g1);
            let two_g1_sq = Fq2::double(circuit, &g1_sq);
            let g2_g5 = Fq2::mul_montgomery(circuit, g2, g5);
            let g3_g4 = Fq2::mul_montgomery(circuit, g3, g4);
            let three_g3_g4 = Fq2::triple(circuit, &g3_g4);
            let inner_sum = Fq2::add(circuit, &two_g1_sq, &g2_g5);
            let inner = Fq2::sub(circuit, &inner_sum, &three_g3_g4);
            let inner_xi = Fq2::mul_by_nonresidue(circuit, &inner);
            let g0 = Fq2::add_constant(circuit, &inner_xi, &one_mont);

            Self([
                Fq6([g0, g4.clone(), g3.clone()]),
                Fq6([g2.clone(), g1, g5.clone()]),
            ])
        })
    }

    // Square x + y·s with s² = ξ using two Fq2 products.
    fn square_pair(circuit: &mut impl CircuitContext, x: &Fq2, y: &Fq2) -> [Fq2; 2] {
        let xy = Fq2::mul_montgomery(circuit, x, y);
        let sum = Fq2::add(circuit, x, y);
        let high = Fq2::mul_by_nonresidue(circuit, y);
        let weighted = Fq2::add(circuit, x, &high);
        let product = Fq2::mul_montgomery(circuit, &sum, &weighted);
        let high_xy = Fq2::mul_by_nonresidue(circuit, &xy);
        let correction = Fq2::add(circuit, &xy, &high_xy);
        [
            Fq2::sub(circuit, &product, &correction),
            Fq2::double(circuit, &xy),
        ]
    }

    /// Granger–Scott squaring as in ark_ff's Fp12::cyclotomic_square_in_place.
    /// Callers must establish cyclotomic subgroup membership before using this formula.
    #[component]
    pub fn cyclotomic_square_montgomery(circuit: &mut impl CircuitContext, a: &Self) -> Self {
        let [r0, r4, r3] = &a.0[0].0;
        let [r2, r1, r5] = &a.0[1].0;
        let [t0, t1] = Self::square_pair(circuit, r0, r1);
        let [t2, t3] = Self::square_pair(circuit, r2, r3);
        let [t4, t5] = Self::square_pair(circuit, r4, r5);
        let high = Fq2::mul_by_nonresidue(circuit, &t5);

        // c0 uses 3t − 2r and c1 uses 3t + 2r in the original wire order.
        let c0 = [(t0, r0), (t2, r4), (t4, r3)].map(|(t, r)| {
            let diff = Fq2::sub(circuit, &t, r);
            let twice = Fq2::double(circuit, &diff);
            Fq2::add(circuit, &t, &twice)
        });
        let c1 = [(high, r2), (t1, r1), (t3, r5)].map(|(t, r)| {
            let sum = Fq2::add(circuit, &t, r);
            let twice = Fq2::double(circuit, &sum);
            Fq2::add(circuit, &t, &twice)
        });
        Self([Fq6(c0), Fq6(c1)])
    }

    fn checked_denominator(circuit: &mut impl CircuitContext, mut norm: Fq6) -> (Fq6, WireId) {
        let bits = BigIntWires::from_bits(norm.to_wires_vec());
        let zero = bigint::equal_zero(circuit, &bits);
        let valid = circuit.issue_wire();
        circuit.add_gate(Gate::not(zero, valid));

        // When the whole norm is zero, replacing its constant term gives Montgomery one.
        let constant = &mut norm.0[0].0[0];
        let one = Fq::montgomery_constant(1u8.into());
        *constant = Fq::select(circuit, constant, &one, valid);
        (norm, valid)
    }

    /// Return the Montgomery inverse and a nonzero flag. For zero, the flag is
    /// false and callers must discard the result.
    pub fn inverse_montgomery(circuit: &mut impl CircuitContext, a: &Self) -> (Self, WireId) {
        let [a0, a1] = &a.0;
        // The norm a0² − v·a1² is zero exactly when a is zero.
        let a0_squared = Fq6::square_montgomery(circuit, a0);
        let a1_squared = Fq6::square_montgomery(circuit, a1);
        let high = Fq6::mul_by_nonresidue(circuit, &a1_squared);
        let norm = Fq6::sub(circuit, &a0_squared, &high);
        let (denominator, valid) = Self::checked_denominator(circuit, norm);
        let scale = Fq6::inverse_montgomery(circuit, &denominator);
        let conjugate = Self::conjugate(circuit, a);
        let inverse = Self(
            conjugate
                .0
                .each_ref()
                .map(|c| Fq6::mul_montgomery(circuit, c, &scale)),
        );
        (inverse, valid)
    }
}

#[cfg(test)]
mod tests {
    use ark_bls12_381::{Fq as NativeFq, Fq6 as NativeFq6};
    use ark_ff::{
        AdditiveGroup, BigInteger, CyclotomicMultSubgroup, Field, PrimeField, UniformRand,
    };
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;
    use crate::{circuit::CircuitBuilder, gadgets::bigint::BigUint};

    fn coefficients(x: NativeFq12) -> impl Iterator<Item = NativeFq> {
        [x.c0, x.c1]
            .into_iter()
            .flat_map(|c| [c.c0, c.c1, c.c2])
            .flat_map(|c| [c.c0, c.c1])
    }

    #[test]
    fn exact_width_and_coefficient_order() {
        assert_eq!(Fq12::ARITY, 4572);
        let ids: Vec<_> = (2..4575).map(WireId).collect();
        assert!(Fq12::from_wires(&ids[..4571]).is_none());
        assert!(Fq12::from_wires(&ids).is_none());
        let value = Fq12::from_wires(&ids[..4572]).unwrap();
        assert_eq!(value.0[0].to_wires_vec(), ids[..2286]);
        assert_eq!(value.0[1].to_wires_vec(), ids[2286..4572]);
        assert_eq!(value.to_wires_vec(), ids[..4572]);
        let mut next = ids[1..].iter().copied();
        let copy = WiresObject::clone_from(&value, &mut || next.next().unwrap());
        assert_eq!(copy.to_wires_vec(), ids[1..]);

        let x = NativeFq12::rand(&mut ChaCha20Rng::seed_from_u64(42));
        let bits = Fq12::to_bits(x);
        for (actual, c) in bits.chunks_exact(381).zip(coefficients(x)) {
            assert_eq!(actual, &c.into_bigint().to_bits_le()[..381]);
        }
        assert_eq!(Fq12::from_bits(&bits), Some(x));
        assert_eq!(Fq12::from_bits(&bits[..4571]), None);
        assert_eq!(Fq12::from_bits(&[false; 4573]), None);
        for offset in (0..4572).step_by(381) {
            let mut invalid = bits;
            invalid[offset..offset + 381].copy_from_slice(&NativeFq::MODULUS.to_bits_le()[..381]);
            assert_eq!(Fq12::from_bits(&invalid), None);
        }
    }

    fn encoded(x: NativeFq12) -> [bool; 4572] {
        let residue = Fq12::as_montgomery(x);
        assert_eq!(Fq12::from_montgomery(residue), x);
        Fq12::to_bits(residue)
    }

    // Compare raw wires to each native coefficient times exactly one circuit radix.
    fn assert_montgomery(bits: &[bool], expected: &[NativeFq12]) {
        let r = NativeFq::from(BigUint::from(1u8) << 381usize);
        assert_eq!(bits.len(), 4572 * expected.len());
        let coeffs = expected.iter().copied().flat_map(coefficients);
        for (actual, c) in bits.chunks_exact(381).zip(coeffs) {
            assert_eq!(actual, &(c * r).into_bigint().to_bits_le()[..381]);
        }
    }

    #[test]
    fn streaming_arithmetic_matches_arkworks() {
        let mut rng = ChaCha20Rng::seed_from_u64(381);
        let w = NativeFq12::new(NativeFq6::ZERO, NativeFq6::ONE);
        for (x, y) in [
            (w, w),
            (NativeFq12::rand(&mut rng), NativeFq12::rand(&mut rng)),
        ] {
            let mut input = [false; 9144];
            input[..4572].copy_from_slice(&encoded(x));
            input[4572..].copy_from_slice(&encoded(y));
            let result =
                CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 32768, |ctx, wires| {
                    let a = Fq12::from_wires(&wires[..4572]).unwrap();
                    let b = Fq12::from_wires(&wires[4572..]).unwrap();
                    [
                        a.clone(),
                        Fq12::conjugate(ctx, &a),
                        Fq12::mul_montgomery(ctx, &a, &b),
                        Fq12::square_montgomery(ctx, &a),
                    ]
                    .iter()
                    .flat_map(Fq12::to_wires_vec)
                    .collect()
                });
            let mut conjugate = x;
            conjugate.conjugate_in_place();
            assert_montgomery(&result.output_value, &[x, conjugate, x * y, x.square()]);
        }
    }

    #[test]
    fn sparse_products_match_dense() {
        let mut rng = ChaCha20Rng::seed_from_u64(381);
        let x = NativeFq12::rand(&mut rng);
        let (zero, one) = (NativeFq2::ZERO, NativeFq2::ONE);
        let alternate = NativeFq2::rand(&mut rng);
        let second = Fq2::as_montgomery(alternate);
        for [c0, c1, c4] in [
            [zero, zero, zero],
            [one, zero, zero],
            [zero, one, zero],
            [zero, zero, one],
            std::array::from_fn(|_| NativeFq2::rand(&mut rng)),
        ] {
            let line =
                |c| NativeFq12::new(NativeFq6::new(c, c1, zero), NativeFq6::new(zero, c4, zero));
            let y = line(c0);
            let constant = Fq2::as_montgomery(c0);
            let mut input = [false; 9144];
            input[..4572].copy_from_slice(&encoded(x));
            input[4572..].copy_from_slice(&encoded(y));
            let result =
                CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 65536, |ctx, wires| {
                    let a = Fq12::from_wires(&wires[..4572]).unwrap();
                    let b = Fq12::from_wires(&wires[4572..]).unwrap();
                    let [b0, b1, _] = &b.0[0].0;
                    let b4 = &b.0[1].0[1];
                    [
                        Fq12::mul_by_014_montgomery(ctx, &a, b0, b1, b4),
                        Fq12::mul_by_014_constant0_montgomery(ctx, &a, &constant, b1, b4),
                        Fq12::mul_by_014_constant0_montgomery(ctx, &a, &second, b1, b4),
                        Fq12::mul_montgomery(ctx, &a, &b),
                    ]
                    .iter()
                    .flat_map(Fq12::to_wires_vec)
                    .collect()
                });
            assert_montgomery(
                &result.output_value,
                &[x * y, x * y, x * line(alternate), x * y],
            );
        }
    }

    #[test]
    fn frobenius_powers_wrap_after_twelve() {
        let x = NativeFq12::rand(&mut ChaCha20Rng::seed_from_u64(381));
        let powers = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 1];
        let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
            encoded(x),
            powers.len() * Fq12::N_BITS,
            |ctx, wires| {
                let a = Fq12::from_wires(wires).unwrap();
                powers
                    .into_iter()
                    .flat_map(|i| Fq12::frobenius_montgomery(ctx, &a, i).to_wires_vec())
                    .collect()
            },
        );
        assert_montgomery(&result.output_value, &powers.map(|i| x.frobenius_map(i)));
    }

    #[test]
    fn cyclotomic_squares_match_dense_and_native() {
        let p = BigUint::from(NativeFq::MODULUS);
        let exponent = (p.pow(6) - 1u8) * (p.pow(2) + 1u8);
        let order = p.pow(4) - p.pow(2) + 1u8;
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        for _ in 0..2 {
            let x = NativeFq12::rand(&mut rng).pow(exponent.to_u64_digits());
            assert_ne!(x, NativeFq12::ONE);
            assert_eq!(x.pow(order.to_u64_digits()), NativeFq12::ONE);
            assert_eq!(x.cyclotomic_square(), x.square());
            let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
                encoded(x),
                32768,
                |ctx, wires| {
                    let a = Fq12::from_wires(wires).unwrap();
                    [
                        Fq12::cyclotomic_square_montgomery(ctx, &a),
                        Fq12::square_montgomery(ctx, &a),
                    ]
                    .iter()
                    .flat_map(Fq12::to_wires_vec)
                    .collect()
                },
            );
            assert_montgomery(&result.output_value, &[x.square(); 2]);
        }
    }

    #[test]
    fn denominator_substitutes_one_only_for_zero() {
        let mut high = [false; 2286];
        high[2285] = true;
        let one = Fq6::to_bits(Fq6::as_montgomery(NativeFq6::ONE));
        for (input, expected, valid) in [([false; 2286], one, false), (high, high, true)] {
            let result =
                CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(input, 8192, |ctx, wires| {
                    let norm = Fq6::from_wires(wires).unwrap();
                    let (safe, ok) = Fq12::checked_denominator(ctx, norm);
                    let mut output = safe.to_wires_vec();
                    output.push(ok);
                    output
                });
            let (denominator, flag) = result.output_value.split_at(2286);
            assert_eq!(denominator, expected);
            assert_eq!(flag, [valid]);
        }
    }

    #[test]
    fn three_line_product_matches_dense() {
        let mut rng = ChaCha20Rng::seed_from_u64(381);
        let (zero, one) = (NativeFq2::ZERO, NativeFq2::ONE);
        let line = |c0, c1, c4| {
            NativeFq12::new(NativeFq6::new(c0, c1, zero), NativeFq6::new(zero, c4, zero))
        };
        for [l1_c0, l1_c1, l1_c4, l2_c1, l2_c4, l3_c1, l3_c4] in [
            [one, zero, zero, zero, zero, zero, zero],
            [zero, one, zero, one, zero, zero, one],
            std::array::from_fn(|_| NativeFq2::rand(&mut rng)),
        ] {
            let l1 = line(l1_c0, l1_c1, l1_c4);
            let l2 = line(one, l2_c1, l2_c4);
            let l3 = line(one, l3_c1, l3_c4);
            let expected = l1 * (l2 * l3);

            let inputs = [l1_c0, l1_c1, l1_c4, l2_c1, l2_c4, l3_c1, l3_c4];
            let mut bits = [false; 7 * Fq2::N_BITS];
            for (chunk, val) in bits.chunks_exact_mut(Fq2::N_BITS).zip(inputs) {
                chunk.copy_from_slice(&Fq2::to_bits(Fq2::as_montgomery(val)));
            }
            let result =
                CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(bits, 65536, |ctx, wires| {
                    let mut iter = wires.chunks_exact(Fq2::N_BITS);
                    let [a0, a1, a4, b1, b4, c1, c4] =
                        std::array::from_fn(|_| Fq2::from_wires(iter.next().unwrap()).unwrap());
                    Fq12::mul_three_lines_014_montgomery(ctx, &a0, &a1, &a4, &b1, &b4, &c1, &c4)
                        .to_wires_vec()
                });
            assert_montgomery(&result.output_value, &[expected]);
        }
    }

    #[test]
    fn karabina_square_and_batch_decompress_match_native() {
        let p = BigUint::from(NativeFq::MODULUS);
        let exponent = (p.pow(6) - 1u8) * (p.pow(2) + 1u8);
        let mut rng = ChaCha20Rng::seed_from_u64(381);
        let g1 = NativeFq12::ONE;
        let g2 = NativeFq12::rand(&mut rng).pow(exponent.to_u64_digits());
        let g3 = NativeFq12::rand(&mut rng).pow(exponent.to_u64_digits());

        let mut bits = [false; 3 * Fq12::N_BITS];
        for (chunk, val) in bits.chunks_exact_mut(Fq12::N_BITS).zip([g1, g2, g3]) {
            chunk.copy_from_slice(&encoded(val));
        }
        let result =
            CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(bits, 131072, |ctx, wires| {
                let mut iter = wires.chunks_exact(Fq12::N_BITS);
                let elems: [Fq12; 3] =
                    std::array::from_fn(|_| Fq12::from_wires(iter.next().unwrap()).unwrap());
                let compressed = elems.each_ref().map(|e| {
                    let c = e.compress_karabina();
                    CompressedFq12::square_montgomery(ctx, &c)
                });
                let decompressed = Fq12::batch_decompress_karabina_montgomery(ctx, &compressed);
                decompressed.iter().flat_map(Fq12::to_wires_vec).collect()
            });
        assert_montgomery(
            &result.output_value,
            &[g1.square(), g2.square(), g3.square()],
        );
    }

    #[test]
    fn checked_inverse_matches_arkworks() {
        let dense = NativeFq12::rand(&mut ChaCha20Rng::seed_from_u64(42));
        for x in [NativeFq12::ZERO, dense] {
            let result = CircuitBuilder::streaming_execute::<_, _, Vec<bool>>(
                encoded(x),
                32768,
                |ctx, wires| {
                    let a = Fq12::from_wires(wires).unwrap();
                    let (inverse, valid) = Fq12::inverse_montgomery(ctx, &a);
                    let mut output = inverse.to_wires_vec();
                    output.push(valid);
                    output
                },
            );
            let (inverse, flag) = result.output_value.split_at(4572);
            let expected = x.inverse();
            assert_eq!(flag, [expected.is_some()]);
            if let Some(value) = expected {
                assert_montgomery(inverse, &[value]);
            }
        }
    }
}
