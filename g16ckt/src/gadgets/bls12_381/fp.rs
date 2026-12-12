//! BLS12-381 base field Fp (381-bit prime) in Montgomery form.
//!
//! Elements are `BigIntWires` of length [`N_BITS`] holding `a * R mod p` with `R = 2^381`.
//! Every operation expects canonical inputs (`< p`) and returns canonical outputs.

use std::sync::LazyLock;

use ark_ff::{BigInteger, Field, PrimeField};
use circuit_component_macro::bn_component;
use num_bigint::BigUint;
use num_traits::{One, Zero};

use crate::{
    CircuitContext, Gate, WireId,
    circuit::FALSE_WIRE,
    gadgets::bigint::{self, BigIntWires},
};

pub type ArkFp = ark_bls12_381::Fq;

pub const N_BITS: usize = 381;

struct Constants {
    modulus: BigUint,
    /// `2^N_BITS - p`
    not_modulus: BigUint,
    /// `(p + 1) / 2`
    half_modulus: BigUint,
    /// `p^-1 mod 2^N_BITS`
    modulus_inverse_mod_r: BigUint,
    /// `R mod p`
    r_mod_p: ArkFp,
}

static CONSTANTS: LazyLock<Constants> = LazyLock::new(|| {
    let modulus: BigUint = ArkFp::MODULUS.into();
    let r = BigUint::one() << N_BITS;
    let modulus_inverse_mod_r = modulus
        .modinv(&r)
        .expect("modulus is odd, hence invertible mod 2^N");
    Constants {
        not_modulus: &r - &modulus,
        half_modulus: (&modulus + 1u32) >> 1,
        modulus_inverse_mod_r,
        r_mod_p: ArkFp::from(r),
        modulus,
    }
});

pub fn modulus() -> &'static BigUint {
    &CONSTANTS.modulus
}

/// `a * R mod p`
pub fn as_montgomery(a: ArkFp) -> ArkFp {
    a * CONSTANTS.r_mod_p
}

/// `a * R^-1 mod p`
pub fn from_montgomery(a: ArkFp) -> ArkFp {
    a * CONSTANTS.r_mod_p.inverse().unwrap()
}

pub fn to_biguint(a: &ArkFp) -> BigUint {
    BigUint::from_bytes_le(&a.into_bigint().to_bytes_le())
}

pub fn from_biguint(a: &BigUint) -> ArkFp {
    ArkFp::from(a.clone())
}

/// Wires holding the constant `a` in Montgomery form.
pub fn constant(a: &ArkFp) -> BigIntWires {
    BigIntWires::new_constant(N_BITS, &to_biguint(&as_montgomery(*a))).unwrap()
}

pub fn zero() -> BigIntWires {
    BigIntWires::new_constant(N_BITS, &BigUint::zero()).unwrap()
}

pub fn one() -> BigIntWires {
    constant(&ArkFp::ONE)
}

pub fn new(issue: impl FnMut() -> WireId) -> BigIntWires {
    BigIntWires::new(issue, N_BITS)
}

/// Reduce an `N_BITS + 1`-bit sum `s < 2p` into `[0, p)`.
fn reduce_once<C: CircuitContext>(circuit: &mut C, mut sum: BigIntWires) -> BigIntWires {
    let carry = sum.pop().unwrap();
    let mut minus_p = bigint::add_constant(circuit, &sum, &CONSTANTS.not_modulus);
    minus_p.pop();
    let below_p = bigint::less_than_constant(circuit, &sum, &CONSTANTS.modulus);
    let keep = circuit.issue_wire();
    circuit.add_gate(crate::Gate::and_variant(
        carry,
        below_p,
        keep,
        [true, false, false],
    ));
    bigint::select(circuit, &sum, &minus_p, keep)
}

#[bn_component(arity = "N_BITS")]
pub fn add<C: CircuitContext>(circuit: &mut C, a: &BigIntWires, b: &BigIntWires) -> BigIntWires {
    let sum = bigint::add(circuit, a, b);
    reduce_once(circuit, sum)
}

/// `a + b` for a constant `b` given in standard form.
#[bn_component(arity = "N_BITS", offcircuit_args = "b")]
pub fn add_constant<C: CircuitContext>(circuit: &mut C, a: &BigIntWires, b: &ArkFp) -> BigIntWires {
    let b = to_biguint(&as_montgomery(*b));
    if b.is_zero() {
        return a.clone();
    }
    let sum = bigint::add_constant(circuit, a, &b);
    reduce_once(circuit, sum)
}

#[bn_component(arity = "N_BITS")]
pub fn sub<C: CircuitContext>(circuit: &mut C, a: &BigIntWires, b: &BigIntWires) -> BigIntWires {
    let mut diff = bigint::sub(circuit, a, b);
    let borrow = diff.pop().unwrap();
    let wrapped = bigint::add_constant_without_carry(circuit, &diff, &CONSTANTS.modulus);
    bigint::select(circuit, &wrapped, &diff, borrow)
}

pub fn neg<C: CircuitContext>(circuit: &mut C, a: &BigIntWires) -> BigIntWires {
    sub(circuit, &zero(), a)
}

#[bn_component(arity = "N_BITS")]
pub fn double<C: CircuitContext>(circuit: &mut C, a: &BigIntWires) -> BigIntWires {
    let shifted = bigint::double(circuit, a);
    reduce_once(circuit, shifted)
}

pub fn triple<C: CircuitContext>(circuit: &mut C, a: &BigIntWires) -> BigIntWires {
    let d = double(circuit, a);
    add(circuit, &d, a)
}

/// `a / 2 mod p`
#[bn_component(arity = "N_BITS")]
pub fn half<C: CircuitContext>(circuit: &mut C, a: &BigIntWires) -> BigIntWires {
    let odd = a.get(0).unwrap();
    let shifted = bigint::half(circuit, a);
    let shifted_plus =
        bigint::add_constant_without_carry(circuit, &shifted, &CONSTANTS.half_modulus);
    bigint::select(circuit, &shifted_plus, &shifted, odd)
}

/// Montgomery reduction of a `2 * N_BITS` product `x < p * R`: returns `x * R^-1 mod p`.
#[bn_component(arity = "N_BITS")]
pub fn montgomery_reduce<C: CircuitContext>(circuit: &mut C, x: &BigIntWires) -> BigIntWires {
    assert_eq!(x.len(), 2 * N_BITS);
    let (x_low, x_high) = x.clone().split_at(N_BITS);

    let q = bigint::mul_by_constant_modulo_power_two(
        circuit,
        &x_low,
        &CONSTANTS.modulus_inverse_mod_r,
        N_BITS,
    );
    let q_times_p_high = bigint::mul_by_constant(circuit, &q, &CONSTANTS.modulus)
        .split_at(N_BITS)
        .1
        .truncate(N_BITS);

    let too_big = bigint::greater_than(circuit, &q_times_p_high, &x_high);
    let modulus = BigIntWires::new_constant(N_BITS, &CONSTANTS.modulus).unwrap();
    let correction = bigint::self_or_zero(circuit, &modulus, too_big);
    let subtrahend = bigint::sub_without_borrow(circuit, &q_times_p_high, &correction);
    bigint::sub_without_borrow(circuit, &x_high, &subtrahend)
}

/// Montgomery product: `a * b * R^-1 mod p`.
#[bn_component(arity = "N_BITS")]
pub fn mul<C: CircuitContext>(circuit: &mut C, a: &BigIntWires, b: &BigIntWires) -> BigIntWires {
    let product = bigint::mul(circuit, a, b);
    montgomery_reduce(circuit, &product)
}

pub fn square<C: CircuitContext>(circuit: &mut C, a: &BigIntWires) -> BigIntWires {
    mul(circuit, a, a)
}

/// `a * b` for a constant `b` given in standard form.
#[bn_component(arity = "N_BITS", offcircuit_args = "b")]
pub fn mul_by_constant<C: CircuitContext>(
    circuit: &mut C,
    a: &BigIntWires,
    b: &ArkFp,
) -> BigIntWires {
    if b.is_zero() {
        return zero();
    }
    if *b == ArkFp::ONE {
        return a.clone();
    }
    // Montgomery-reducing `a_mont * (b * R)` yields `(a * b)_mont`.
    let b_mont = to_biguint(&as_montgomery(*b));
    let product = bigint::mul_by_constant(circuit, a, &b_mont);
    montgomery_reduce(circuit, &product)
}

/// `a^e` for a constant exponent, by left-to-right square and multiply.
pub fn pow_by_constant<C: CircuitContext>(
    circuit: &mut C,
    a: &BigIntWires,
    exponent: &BigUint,
) -> BigIntWires {
    if exponent.is_zero() {
        return one();
    }
    let bits = exponent.bits();
    let mut acc = a.clone();
    for i in (0..bits - 1).rev() {
        acc = square(circuit, &acc);
        if exponent.bit(i) {
            acc = mul(circuit, &acc, a);
        }
    }
    acc
}

/// `a^-1` by Fermat's little theorem; maps zero to zero.
#[bn_component(arity = "N_BITS")]
pub fn inverse<C: CircuitContext>(circuit: &mut C, a: &BigIntWires) -> BigIntWires {
    let exponent = &CONSTANTS.modulus - 2u32;
    pow_by_constant(circuit, a, &exponent)
}

pub fn is_zero<C: CircuitContext>(circuit: &mut C, a: &BigIntWires) -> WireId {
    bigint::equal_zero(circuit, a)
}

pub fn equal<C: CircuitContext>(circuit: &mut C, a: &BigIntWires, b: &BigIntWires) -> WireId {
    bigint::equal(circuit, a, b)
}

pub fn equal_constant<C: CircuitContext>(circuit: &mut C, a: &BigIntWires, b: &ArkFp) -> WireId {
    bigint::equal_constant(circuit, a, &to_biguint(&as_montgomery(*b)))
}

/// `s ? a : b`
pub fn select<C: CircuitContext>(
    circuit: &mut C,
    a: &BigIntWires,
    b: &BigIntWires,
    s: WireId,
) -> BigIntWires {
    bigint::select(circuit, a, b, s)
}

/// Whether the raw bits `a` (any width) encode an integer `< p`.
pub fn is_canonical<C: CircuitContext>(circuit: &mut C, a: &BigIntWires) -> WireId {
    bigint::less_than_constant(circuit, a, &CONSTANTS.modulus)
}

/// Convert canonical standard-form wires into Montgomery form.
pub fn to_montgomery<C: CircuitContext>(circuit: &mut C, a: &BigIntWires) -> BigIntWires {
    // Montgomery-reducing `a * R^2` yields `a * R`.
    let r2 = to_biguint(&(CONSTANTS.r_mod_p * CONSTANTS.r_mod_p));
    let product = bigint::mul_by_constant(circuit, a, &r2);
    montgomery_reduce(circuit, &product)
}

/// Convert Montgomery-form wires back to standard form.
pub fn from_montgomery_wires<C: CircuitContext>(circuit: &mut C, a: &BigIntWires) -> BigIntWires {
    let wide = a
        .iter()
        .copied()
        .chain(std::iter::repeat_n(FALSE_WIRE, N_BITS));
    montgomery_reduce(circuit, &BigIntWires::from_bits(wide))
}

/// `(a^((p + 1) / 4), a is a square)`; the root is correct whenever the flag is set.
pub fn sqrt<C: CircuitContext>(circuit: &mut C, a: &BigIntWires) -> (BigIntWires, WireId) {
    let root = pow_by_constant(circuit, a, &((&CONSTANTS.modulus + 1u32) >> 2));
    let root_squared = square(circuit, &root);
    let is_square = equal(circuit, &root_squared, a);
    (root, is_square)
}

/// Whether `a > -a`, i.e. `a > (p - 1) / 2` in standard form.
pub fn is_lexicographically_largest<C: CircuitContext>(circuit: &mut C, a: &BigIntWires) -> WireId {
    let standard = from_montgomery_wires(circuit, a);
    let small = bigint::less_than_constant(circuit, &standard, &CONSTANTS.half_modulus);
    let largest = circuit.issue_wire();
    circuit.add_gate(Gate::not(small, largest));
    largest
}

#[cfg(test)]
mod tests {
    use ark_ff::{AdditiveGroup, UniformRand};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;
    use crate::gadgets::bls12_381::test_utils::{run_fp_circuit, run_fp_circuit_bits};

    fn rnd(seed: u64, n: usize) -> Vec<ArkFp> {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let mut v: Vec<ArkFp> = (0..n).map(|_| ArkFp::rand(&mut rng)).collect();
        v.extend([ArkFp::ZERO, ArkFp::ONE, -ArkFp::ONE]);
        v
    }

    #[test]
    fn test_fp_add_sub_neg_double_half() {
        let xs = rnd(1, 4);
        for a in &xs {
            for b in &xs {
                let out = run_fp_circuit(&[*a, *b], |c, w| {
                    vec![
                        add(c, &w[0], &w[1]),
                        sub(c, &w[0], &w[1]),
                        neg(c, &w[0]),
                        double(c, &w[0]),
                        half(c, &w[0]),
                        triple(c, &w[1]),
                        add_constant(c, &w[0], b),
                    ]
                });
                assert_eq!(
                    out,
                    vec![
                        *a + b,
                        *a - b,
                        -*a,
                        a.double(),
                        *a / ArkFp::from(2u32),
                        *b * ArkFp::from(3u32),
                        *a + b
                    ]
                );
            }
        }
    }

    #[test]
    fn test_fp_mul_square_constant() {
        let xs = rnd(2, 4);
        for a in &xs {
            for b in &xs {
                let out = run_fp_circuit(&[*a, *b], |c, w| {
                    vec![
                        mul(c, &w[0], &w[1]),
                        square(c, &w[0]),
                        mul_by_constant(c, &w[0], b),
                    ]
                });
                assert_eq!(out, vec![*a * b, a.square(), *a * b]);
            }
        }
    }

    #[test]
    fn test_fp_inverse() {
        for a in rnd(3, 2) {
            let out = run_fp_circuit(&[a], |c, w| vec![inverse(c, &w[0])]);
            assert_eq!(out[0], a.inverse().unwrap_or(ArkFp::ZERO));
        }
    }

    #[test]
    fn test_fp_to_montgomery_and_predicates() {
        for a in rnd(4, 3) {
            // feed the standard-form bits; the gadget must produce the Montgomery form
            let bits = run_fp_circuit_bits(&[to_biguint(&a)], |c, w| {
                let m = to_montgomery(c, &w[0]);
                let z = is_zero(c, &m);
                let canon = is_canonical(c, &w[0]);
                let eq = equal_constant(c, &m, &a);
                (vec![m], vec![z, canon, eq])
            });
            assert_eq!(bits.0[0], a);
            assert_eq!(bits.1, vec![a.is_zero(), true, true]);
        }
        let bits = run_fp_circuit_bits(&[modulus().clone()], |c, w| {
            (vec![], vec![is_canonical(c, &w[0])])
        });
        assert_eq!(bits.1, vec![false]);
    }
}
