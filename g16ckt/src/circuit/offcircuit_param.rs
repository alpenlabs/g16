use num_bigint::BigUint;

/// Trait for types that can be used as off-circuit parameters.
/// These parameters affect component structure but are not circuit wires.
pub trait OffCircuitParam {
    /// Convert the parameter to canonical platform-independent bytes for key generation.
    fn to_key_bytes(&self) -> Vec<u8>;
}

// Basic types (fixed-width u64 for 32/64-bit invariance)
impl OffCircuitParam for usize {
    fn to_key_bytes(&self) -> Vec<u8> {
        (*self as u64).to_le_bytes().to_vec()
    }
}

impl OffCircuitParam for u64 {
    fn to_key_bytes(&self) -> Vec<u8> {
        self.to_le_bytes().to_vec()
    }
}

impl OffCircuitParam for bool {
    fn to_key_bytes(&self) -> Vec<u8> {
        vec![if *self { 1 } else { 0 }]
    }
}

impl OffCircuitParam for str {
    fn to_key_bytes(&self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }
}

// BigUint
impl OffCircuitParam for BigUint {
    fn to_key_bytes(&self) -> Vec<u8> {
        self.to_bytes_le()
    }
}

// Field elements
impl OffCircuitParam for ark_bn254::Fq {
    fn to_key_bytes(&self) -> Vec<u8> {
        use ark_ff::{BigInteger, PrimeField};
        self.into_bigint().to_bytes_le()
    }
}

impl OffCircuitParam for ark_bn254::Fr {
    fn to_key_bytes(&self) -> Vec<u8> {
        use ark_ff::{BigInteger, PrimeField};
        self.into_bigint().to_bytes_le()
    }
}

impl OffCircuitParam for ark_bn254::Fq2 {
    fn to_key_bytes(&self) -> Vec<u8> {
        use ark_ff::{BigInteger, PrimeField};
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&self.c0.into_bigint().to_bytes_le());
        bytes.extend_from_slice(&self.c1.into_bigint().to_bytes_le());
        bytes
    }
}

// Canonical affine serialization for Short Weierstrass Projective points (G1 and G2).
// Equivalent projective scalings `(X, Y, Z)` and `(k^2 X, k^3 Y, k Z)` serialize identically
// with zero unsafe code and zero uninitialized struct padding bytes.
impl<P: ark_ec::short_weierstrass::SWCurveConfig> OffCircuitParam
    for ark_ec::short_weierstrass::Projective<P>
{
    fn to_key_bytes(&self) -> Vec<u8> {
        use ark_ec::CurveGroup;
        use ark_serialize::CanonicalSerialize;

        let affine = self.into_affine();
        let mut bytes = Vec::with_capacity(affine.compressed_size());
        affine
            .serialize_compressed(&mut bytes)
            .expect("in-memory CanonicalSerialize of affine point is infallible");
        bytes
    }
}

impl OffCircuitParam for ark_bn254::G2Affine {
    fn to_key_bytes(&self) -> Vec<u8> {
        use ark_ff::{BigInteger, PrimeField};
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&self.x.c0.into_bigint().to_bytes_le());
        bytes.extend_from_slice(&self.x.c1.into_bigint().to_bytes_le());
        bytes.extend_from_slice(&self.y.c0.into_bigint().to_bytes_le());
        bytes.extend_from_slice(&self.y.c1.into_bigint().to_bytes_le());
        bytes.push(if self.infinity { 1 } else { 0 });
        bytes
    }
}

// Groth16 verifying key
impl OffCircuitParam for ark_groth16::VerifyingKey<ark_bn254::Bn254> {
    fn to_key_bytes(&self) -> Vec<u8> {
        use ark_ec::AffineRepr;
        use ark_ff::{BigInteger, PrimeField};

        let mut bytes = Vec::new();

        // Alpha G1
        bytes.push(if self.alpha_g1.is_zero() { 1 } else { 0 });
        if !self.alpha_g1.is_zero() {
            bytes.extend_from_slice(&self.alpha_g1.x.into_bigint().to_bytes_le());
            bytes.extend_from_slice(&self.alpha_g1.y.into_bigint().to_bytes_le());
        }

        // Beta G2
        bytes.push(if self.beta_g2.is_zero() { 1 } else { 0 });
        if !self.beta_g2.is_zero() {
            bytes.extend_from_slice(&self.beta_g2.x.c0.into_bigint().to_bytes_le());
            bytes.extend_from_slice(&self.beta_g2.x.c1.into_bigint().to_bytes_le());
            bytes.extend_from_slice(&self.beta_g2.y.c0.into_bigint().to_bytes_le());
            bytes.extend_from_slice(&self.beta_g2.y.c1.into_bigint().to_bytes_le());
        }

        // Gamma G2
        bytes.push(if self.gamma_g2.is_zero() { 1 } else { 0 });
        if !self.gamma_g2.is_zero() {
            bytes.extend_from_slice(&self.gamma_g2.x.c0.into_bigint().to_bytes_le());
            bytes.extend_from_slice(&self.gamma_g2.x.c1.into_bigint().to_bytes_le());
            bytes.extend_from_slice(&self.gamma_g2.y.c0.into_bigint().to_bytes_le());
            bytes.extend_from_slice(&self.gamma_g2.y.c1.into_bigint().to_bytes_le());
        }

        // Delta G2
        bytes.push(if self.delta_g2.is_zero() { 1 } else { 0 });
        if !self.delta_g2.is_zero() {
            bytes.extend_from_slice(&self.delta_g2.x.c0.into_bigint().to_bytes_le());
            bytes.extend_from_slice(&self.delta_g2.x.c1.into_bigint().to_bytes_le());
            bytes.extend_from_slice(&self.delta_g2.y.c0.into_bigint().to_bytes_le());
            bytes.extend_from_slice(&self.delta_g2.y.c1.into_bigint().to_bytes_le());
        }

        // Gamma ABC G1 (vector of points)
        bytes.extend_from_slice(&(self.gamma_abc_g1.len() as u64).to_le_bytes());
        for point in &self.gamma_abc_g1 {
            bytes.push(if point.is_zero() { 1 } else { 0 });
            if !point.is_zero() {
                bytes.extend_from_slice(&point.x.into_bigint().to_bytes_le());
                bytes.extend_from_slice(&point.y.into_bigint().to_bytes_le());
            }
        }

        bytes
    }
}

// Slices of types that implement OffCircuitParam (length-prefixed per item with fixed-width u64)
impl<T: OffCircuitParam> OffCircuitParam for [T] {
    fn to_key_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(self.len() as u64).to_le_bytes());
        for item in self {
            let item_bytes = item.to_key_bytes();
            bytes.extend_from_slice(&(item_bytes.len() as u64).to_le_bytes());
            bytes.extend_from_slice(&item_bytes);
        }
        bytes
    }
}

// References to types that implement OffCircuitParam
impl<T: OffCircuitParam + ?Sized> OffCircuitParam for &T {
    fn to_key_bytes(&self) -> Vec<u8> {
        (*self).to_key_bytes()
    }
}

#[cfg(test)]
mod tests {
    use ark_ec::PrimeGroup;
    use ark_ff::Field;

    use super::*;

    #[test]
    fn projective_point_canonical_across_equivalent_scalings() {
        let g = ark_bn254::G1Projective::generator();
        let k = ark_bn254::Fq::from(7u64);
        let k2 = k.square();
        let k3 = k2 * k;

        // Manually scale Jacobian coordinates (X, Y, Z) -> (k^2 X, k^3 Y, k Z) representing the same point.
        let scaled = ark_bn254::G1Projective::new_unchecked(g.x * k2, g.y * k3, g.z * k);
        assert_eq!(g, scaled);
        assert_ne!(g.z, scaled.z);

        assert_eq!(g.to_key_bytes(), scaled.to_key_bytes());

        // Distinct point must produce distinct bytes.
        let doubled = g + g;
        assert_ne!(g.to_key_bytes(), doubled.to_key_bytes());
    }

    #[test]
    fn usize_uses_fixed_width_u64_le_bytes() {
        let v: usize = 0x1234_5678;
        assert_eq!(v.to_key_bytes(), 0x1234_5678u64.to_le_bytes().to_vec());
    }
}
