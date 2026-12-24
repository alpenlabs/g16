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
// Publicly re-export commonly used BLS12-381 wires and verifier entry points.
pub use gadgets::{
    bits_from_biguint_with_len,
    bls12_381::{
        Fq as FqWire, Fq2 as Fq2Wire, Fr as FrWire, G1Projective as G1Wire, G2Projective as G2Wire,
    },
    groth16::{Groth16VerifyInput, Groth16VerifyInputWires},
    groth16_verify, groth16_verify_compressed_over_raw_public_input,
};
pub use logging::init_tracing;
pub use math::*;

// All ark-* related items live under this module for clarity
pub mod ark {
    pub mod bls12_381 {
        pub use ark_bls12_381::{Bls12_381, Fq, Fq2, Fq6, Fq12, Fr, G1Projective, G2Projective};
    }

    pub use ark_bls12_381::{G2Affine, g1, g2};
    pub use bls12_381::{Bls12_381, Fq, Fq2, Fq12, Fr, G1Projective, G2Projective};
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
