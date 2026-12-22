use num_bigint::BigUint;

/// Trait for types that can be used as off-circuit parameters.
/// These parameters affect component structure but are not circuit wires.
pub trait OffCircuitParam {
    /// Convert the parameter to bytes for key generation
    fn to_key_bytes(&self) -> Vec<u8>;
}

// Basic types
impl OffCircuitParam for usize {
    fn to_key_bytes(&self) -> Vec<u8> {
        self.to_le_bytes().to_vec()
    }
}

impl OffCircuitParam for bool {
    fn to_key_bytes(&self) -> Vec<u8> {
        vec![if *self { 1 } else { 0 }]
    }
}

// BigUint
impl OffCircuitParam for BigUint {
    fn to_key_bytes(&self) -> Vec<u8> {
        self.to_bytes_le()
    }
}

// Generic implementation for Projective points
// Works for both G1 and G2 since they have different coordinate representations
impl<P: ark_ec::short_weierstrass::SWCurveConfig> OffCircuitParam
    for ark_ec::short_weierstrass::Projective<P>
{
    fn to_key_bytes(&self) -> Vec<u8> {
        // Use the projective coordinates directly as bytes
        // This gives unique representation for each point
        // We use std::ptr to get raw bytes from the coordinates
        unsafe {
            let ptr = self as *const _ as *const u8;
            let size = std::mem::size_of_val(self);
            std::slice::from_raw_parts(ptr, size).to_vec()
        }
    }
}

// Slices of types that implement OffCircuitParam
impl<T: OffCircuitParam> OffCircuitParam for [T] {
    fn to_key_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&self.len().to_le_bytes());
        for item in self {
            bytes.extend_from_slice(&item.to_key_bytes());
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
