pub mod circuit;
mod core;
pub mod gadgets;
pub mod logging;
mod math;
pub mod storage;

// Re-export the procedural macro
pub use core::{gate::Gate, gate_type::GateType, wire::WireId};

pub use circuit::CircuitContext;
pub use circuit_component_macro::component;
// Publicly re-export commonly used BN254 wire types for examples/binaries
pub use gadgets::{
    bits_from_biguint_with_len,
    bn254::{
        Fp254Impl, fq::Fq as FqWire, fq2::Fq2 as Fq2Wire, fr::Fr as FrWire,
        g1::G1Projective as G1Wire, g2::G2Projective as G2Wire,
    },
    groth16::{Groth16VerifyInput, Groth16VerifyInputWires},
    groth16_verify, groth16_verify_compressed,
};
// BLS12-381 Groth16 verifier entry points
pub use gadgets::bls12_381::{
    compressed::{
        Groth16Bls12CompressedInput, Groth16Bls12CompressedInputWires, Groth16Bls12RawInput,
        Groth16Bls12RawInputWires, groth16_verify_compressed as groth16_bls12_verify_compressed,
        groth16_verify_compressed_over_raw_public_input as groth16_bls12_verify_compressed_over_raw_public_input,
        raw_public_input_scalar as bls12_raw_public_input_scalar,
    },
    groth16::{Groth16Bls12Input, Groth16Bls12InputWires, groth16_verify as groth16_bls12_verify},
};
pub use logging::init_tracing;
pub use math::*;

// All ark-* related items live under this module for clarity
pub mod ark {
    // Field traits and RNG utilities
    // Curve types and configs used by examples
    pub use ark_bn254::{Bn254, Fq, Fq2, Fq12, Fr, G1Projective, G2Affine, G2Projective, g1, g2};
    // EC traits
    pub use ark_ec::{AffineRepr, CurveGroup, PrimeGroup, short_weierstrass::SWCurveConfig};
    pub use ark_ff::{PrimeField, UniformRand, fields::Field};
    // SNARK traits and Groth16 scheme
    pub use ark_groth16::{Groth16, Proof, ProvingKey, VerifyingKey};
    // R1CS interfaces and lc! macro
    pub use ark_relations::{
        lc,
        r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError},
    };
    pub use ark_serialize;
    pub use ark_snark::{CircuitSpecificSetupSNARK, SNARK};
}
