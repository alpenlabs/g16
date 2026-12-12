//! Short Weierstrass `y^2 = x^3 + b` arithmetic in homogeneous projective coordinates.
//!
//! Addition and doubling use the complete formulas of Renes, Costello and Batina
//! (eprint 2015/1060, algorithms 7 and 9 for `a = 0`), so the identity `(0 : 1 : 0)`
//! and equal operands need no special casing.

use super::{
    fp::{self, ArkFp},
    fp2::{ArkFp2, Fp2, and, not},
};
use crate::{
    CircuitContext, WireId,
    circuit::{FromWires, WiresArity, WiresObject},
    gadgets::bigint::BigIntWires,
};

/// Field over which a curve is defined, together with its `3b` constant.
pub trait CurveField {
    type W: Clone + std::fmt::Debug + WiresObject;
    type Ark: Copy;
    const ARITY: usize;

    fn from_wires(wires: &[WireId]) -> Self::W;
    fn constant(a: &Self::Ark) -> Self::W;
    fn zero() -> Self::W;
    fn one() -> Self::W;
    fn add<C: CircuitContext>(c: &mut C, a: &Self::W, b: &Self::W) -> Self::W;
    fn sub<C: CircuitContext>(c: &mut C, a: &Self::W, b: &Self::W) -> Self::W;
    fn neg<C: CircuitContext>(c: &mut C, a: &Self::W) -> Self::W;
    fn double<C: CircuitContext>(c: &mut C, a: &Self::W) -> Self::W;
    fn mul<C: CircuitContext>(c: &mut C, a: &Self::W, b: &Self::W) -> Self::W;
    fn square<C: CircuitContext>(c: &mut C, a: &Self::W) -> Self::W;
    fn mul_by_constant<C: CircuitContext>(c: &mut C, a: &Self::W, b: &Self::Ark) -> Self::W;
    fn add_constant<C: CircuitContext>(c: &mut C, a: &Self::W, b: &Self::Ark) -> Self::W;
    fn inverse<C: CircuitContext>(c: &mut C, a: &Self::W) -> Self::W;
    fn select<C: CircuitContext>(c: &mut C, a: &Self::W, b: &Self::W, s: WireId) -> Self::W;
    fn is_zero<C: CircuitContext>(c: &mut C, a: &Self::W) -> WireId;
    fn equal<C: CircuitContext>(c: &mut C, a: &Self::W, b: &Self::W) -> WireId;
    /// Curve coefficient `b`.
    fn coeff_b() -> Self::Ark;
    /// `3b`.
    fn coeff_b3() -> Self::Ark;
}

#[derive(Clone, Copy, Debug)]
pub struct FpField;

impl CurveField for FpField {
    type W = BigIntWires;
    type Ark = ArkFp;
    const ARITY: usize = fp::N_BITS;

    fn from_wires(wires: &[WireId]) -> Self::W {
        BigIntWires::from_bits(wires[..fp::N_BITS].iter().copied())
    }
    fn constant(a: &ArkFp) -> Self::W {
        fp::constant(a)
    }
    fn zero() -> Self::W {
        fp::zero()
    }
    fn one() -> Self::W {
        fp::one()
    }
    fn add<C: CircuitContext>(c: &mut C, a: &Self::W, b: &Self::W) -> Self::W {
        fp::add(c, a, b)
    }
    fn sub<C: CircuitContext>(c: &mut C, a: &Self::W, b: &Self::W) -> Self::W {
        fp::sub(c, a, b)
    }
    fn neg<C: CircuitContext>(c: &mut C, a: &Self::W) -> Self::W {
        fp::neg(c, a)
    }
    fn double<C: CircuitContext>(c: &mut C, a: &Self::W) -> Self::W {
        fp::double(c, a)
    }
    fn mul<C: CircuitContext>(c: &mut C, a: &Self::W, b: &Self::W) -> Self::W {
        fp::mul(c, a, b)
    }
    fn square<C: CircuitContext>(c: &mut C, a: &Self::W) -> Self::W {
        fp::square(c, a)
    }
    fn mul_by_constant<C: CircuitContext>(c: &mut C, a: &Self::W, b: &ArkFp) -> Self::W {
        fp::mul_by_constant(c, a, b)
    }
    fn add_constant<C: CircuitContext>(c: &mut C, a: &Self::W, b: &ArkFp) -> Self::W {
        fp::add_constant(c, a, b)
    }
    fn inverse<C: CircuitContext>(c: &mut C, a: &Self::W) -> Self::W {
        fp::inverse(c, a)
    }
    fn select<C: CircuitContext>(c: &mut C, a: &Self::W, b: &Self::W, s: WireId) -> Self::W {
        fp::select(c, a, b, s)
    }
    fn is_zero<C: CircuitContext>(c: &mut C, a: &Self::W) -> WireId {
        fp::is_zero(c, a)
    }
    fn equal<C: CircuitContext>(c: &mut C, a: &Self::W, b: &Self::W) -> WireId {
        fp::equal(c, a, b)
    }
    fn coeff_b() -> ArkFp {
        ArkFp::from(4u32)
    }
    fn coeff_b3() -> ArkFp {
        ArkFp::from(12u32)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Fp2Field;

impl CurveField for Fp2Field {
    type W = Fp2;
    type Ark = ArkFp2;
    const ARITY: usize = <Fp2 as WiresArity>::ARITY;

    fn from_wires(wires: &[WireId]) -> Self::W {
        <Fp2 as FromWires>::from_wires(wires).unwrap()
    }
    fn constant(a: &ArkFp2) -> Self::W {
        Fp2::constant(a)
    }
    fn zero() -> Self::W {
        Fp2::zero()
    }
    fn one() -> Self::W {
        Fp2::one()
    }
    fn add<C: CircuitContext>(c: &mut C, a: &Self::W, b: &Self::W) -> Self::W {
        Fp2::add(c, a, b)
    }
    fn sub<C: CircuitContext>(c: &mut C, a: &Self::W, b: &Self::W) -> Self::W {
        Fp2::sub(c, a, b)
    }
    fn neg<C: CircuitContext>(c: &mut C, a: &Self::W) -> Self::W {
        Fp2::neg(c, a)
    }
    fn double<C: CircuitContext>(c: &mut C, a: &Self::W) -> Self::W {
        Fp2::double(c, a)
    }
    fn mul<C: CircuitContext>(c: &mut C, a: &Self::W, b: &Self::W) -> Self::W {
        Fp2::mul(c, a, b)
    }
    fn square<C: CircuitContext>(c: &mut C, a: &Self::W) -> Self::W {
        Fp2::square(c, a)
    }
    fn mul_by_constant<C: CircuitContext>(c: &mut C, a: &Self::W, b: &ArkFp2) -> Self::W {
        Fp2::mul_by_constant(c, a, b)
    }
    fn add_constant<C: CircuitContext>(c: &mut C, a: &Self::W, b: &ArkFp2) -> Self::W {
        Fp2::add_constant(c, a, b)
    }
    fn inverse<C: CircuitContext>(c: &mut C, a: &Self::W) -> Self::W {
        Fp2::inverse(c, a)
    }
    fn select<C: CircuitContext>(c: &mut C, a: &Self::W, b: &Self::W, s: WireId) -> Self::W {
        Fp2::select(c, a, b, s)
    }
    fn is_zero<C: CircuitContext>(c: &mut C, a: &Self::W) -> WireId {
        Fp2::is_zero(c, a)
    }
    fn equal<C: CircuitContext>(c: &mut C, a: &Self::W, b: &Self::W) -> WireId {
        Fp2::equal(c, a, b)
    }
    fn coeff_b() -> ArkFp2 {
        ArkFp2::new(ArkFp::from(4u32), ArkFp::from(4u32))
    }
    fn coeff_b3() -> ArkFp2 {
        ArkFp2::new(ArkFp::from(12u32), ArkFp::from(12u32))
    }
}

#[derive(Clone, Debug)]
pub struct Projective<F: CurveField> {
    pub x: F::W,
    pub y: F::W,
    pub z: F::W,
}

impl<F: CurveField> WiresObject for Projective<F> {
    fn to_wires_vec(&self) -> Vec<WireId> {
        [
            self.x.to_wires_vec(),
            self.y.to_wires_vec(),
            self.z.to_wires_vec(),
        ]
        .concat()
    }

    fn clone_from(&self, wire_gen: &mut impl FnMut() -> WireId) -> Self {
        Self {
            x: self.x.clone_from(wire_gen),
            y: self.y.clone_from(wire_gen),
            z: self.z.clone_from(wire_gen),
        }
    }
}

impl<F: CurveField> FromWires for Projective<F> {
    fn from_wires(wires: &[WireId]) -> Option<Self> {
        let n = F::ARITY;
        (wires.len() >= 3 * n).then(|| Self {
            x: F::from_wires(&wires[..n]),
            y: F::from_wires(&wires[n..2 * n]),
            z: F::from_wires(&wires[2 * n..3 * n]),
        })
    }
}

impl<F: CurveField> WiresArity for Projective<F> {
    const ARITY: usize = 3 * F::ARITY;
}

impl<F: CurveField> Projective<F> {
    pub fn identity() -> Self {
        Self {
            x: F::zero(),
            y: F::one(),
            z: F::zero(),
        }
    }

    pub fn from_affine(x: F::W, y: F::W) -> Self {
        Self { x, y, z: F::one() }
    }

    pub fn constant(x: &F::Ark, y: &F::Ark) -> Self {
        Self::from_affine(F::constant(x), F::constant(y))
    }

    pub fn neg<C: CircuitContext>(c: &mut C, p: &Self) -> Self {
        Self {
            x: p.x.clone(),
            y: F::neg(c, &p.y),
            z: p.z.clone(),
        }
    }

    /// Complete addition (RCB algorithm 7, `a = 0`).
    pub fn add_complete<C: CircuitContext>(c: &mut C, p: &Self, q: &Self) -> Self {
        let b3 = F::coeff_b3();
        let t0 = F::mul(c, &p.x, &q.x);
        let t1 = F::mul(c, &p.y, &q.y);
        let t2 = F::mul(c, &p.z, &q.z);
        let t3 = {
            let l = F::add(c, &p.x, &p.y);
            let r = F::add(c, &q.x, &q.y);
            let m = F::mul(c, &l, &r);
            let s = F::add(c, &t0, &t1);
            F::sub(c, &m, &s)
        };
        let t4 = {
            let l = F::add(c, &p.y, &p.z);
            let r = F::add(c, &q.y, &q.z);
            let m = F::mul(c, &l, &r);
            let s = F::add(c, &t1, &t2);
            F::sub(c, &m, &s)
        };
        let y3 = {
            let l = F::add(c, &p.x, &p.z);
            let r = F::add(c, &q.x, &q.z);
            let m = F::mul(c, &l, &r);
            let s = F::add(c, &t0, &t2);
            F::sub(c, &m, &s)
        };
        let x3 = F::double(c, &t0);
        let t0 = F::add(c, &x3, &t0);
        let t2 = F::mul_by_constant(c, &t2, &b3);
        let z3 = F::add(c, &t1, &t2);
        let t1 = F::sub(c, &t1, &t2);
        let y3 = F::mul_by_constant(c, &y3, &b3);
        let x3 = {
            let a = F::mul(c, &t4, &y3);
            let b = F::mul(c, &t3, &t1);
            F::sub(c, &b, &a)
        };
        let y3 = {
            let a = F::mul(c, &y3, &t0);
            let b = F::mul(c, &t1, &z3);
            F::add(c, &b, &a)
        };
        let z3 = {
            let a = F::mul(c, &t0, &t3);
            let b = F::mul(c, &z3, &t4);
            F::add(c, &b, &a)
        };
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Complete doubling (RCB algorithm 9, `a = 0`).
    pub fn double_complete<C: CircuitContext>(c: &mut C, p: &Self) -> Self {
        let b3 = F::coeff_b3();
        let t0 = F::square(c, &p.y);
        let z3 = F::double(c, &t0);
        let z3 = F::double(c, &z3);
        let z3 = F::double(c, &z3);
        let t1 = F::mul(c, &p.y, &p.z);
        let t2 = F::square(c, &p.z);
        let t2 = F::mul_by_constant(c, &t2, &b3);
        let x3 = F::mul(c, &t2, &z3);
        let y3 = F::add(c, &t0, &t2);
        let z3 = F::mul(c, &t1, &z3);
        let t1 = F::double(c, &t2);
        let t2 = F::add(c, &t1, &t2);
        let t0 = F::sub(c, &t0, &t2);
        let y3 = F::mul(c, &t0, &y3);
        let y3 = F::add(c, &x3, &y3);
        let t1 = F::mul(c, &p.x, &p.y);
        let x3 = F::mul(c, &t0, &t1);
        let x3 = F::double(c, &x3);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Projective equality: `X1 Z2 = X2 Z1` and `Y1 Z2 = Y2 Z1`.
    pub fn equal<C: CircuitContext>(c: &mut C, p: &Self, q: &Self) -> WireId {
        let a = F::mul(c, &p.x, &q.z);
        let b = F::mul(c, &q.x, &p.z);
        let d = F::mul(c, &p.y, &q.z);
        let e = F::mul(c, &q.y, &p.z);
        let ex = F::equal(c, &a, &b);
        let ey = F::equal(c, &d, &e);
        and(c, ex, ey)
    }

    pub fn is_identity<C: CircuitContext>(c: &mut C, p: &Self) -> WireId {
        F::is_zero(c, &p.z)
    }

    /// Affine coordinates and a flag that is set iff the point is not the identity.
    pub fn to_affine<C: CircuitContext>(c: &mut C, p: &Self) -> (F::W, F::W, WireId) {
        let z_inv = F::inverse(c, &p.z);
        let x = F::mul(c, &p.x, &z_inv);
        let y = F::mul(c, &p.y, &z_inv);
        let is_identity = F::is_zero(c, &p.z);
        (x, y, not(c, is_identity))
    }

    /// Whether affine `(x, y)` satisfies `y^2 = x^3 + b`.
    pub fn is_on_curve_affine<C: CircuitContext>(c: &mut C, x: &F::W, y: &F::W) -> WireId {
        let y2 = F::square(c, y);
        let x2 = F::square(c, x);
        let x3 = F::mul(c, &x2, x);
        let rhs = F::add_constant(c, &x3, &F::coeff_b());
        F::equal(c, &y2, &rhs)
    }
}
