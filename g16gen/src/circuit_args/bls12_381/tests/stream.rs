use g16ckt::{
    circuit::CircuitBuilder,
    gadgets::groth16_bls12_381::groth16_verify_compressed_over_raw_public_input,
};

use super::*;

fn fixtures() -> (CompileTimeData, RunTimeData, RunTimeData) {
    let v = vectors();
    let params =
        CompileTimeData::from_gnark(&raw_key(), &v.program_vk_hash, &v.vk_root, true).unwrap();
    let params = CompileTimeData::from_json(&params.to_json().unwrap()[..], true).unwrap();
    let load = |name, message: &[u8]| {
        let input = params.import(&read_fixed::<484>(name), message).unwrap();
        RunTimeData::from_json(&input.to_json().unwrap()[..]).unwrap()
    };
    let m = load("m.proof", &v.m.values);
    let n = load("n.proof", &v.n.values);
    (params, m, n)
}

fn stream(params: &CompileTimeData, input: &RunTimeData) -> bool {
    let bits = input.to_bits();
    let key = params.folded_key();
    let result = CircuitBuilder::streaming_execute::<_, _, bool>(bits, 131072, |ctx, wires| {
        groth16_verify_compressed_over_raw_public_input(ctx, wires, &key).unwrap()
    });
    assert_eq!(result.input_wire_values, bits);
    assert_eq!(result.output_wires_ids.len(), 1);
    result.output_value
}

fn compare(input: impl FnOnce(RunTimeData, RunTimeData) -> RunTimeData, expected: bool) {
    let (params, m, n) = fixtures();
    let input = input(m, n);
    assert_eq!(params.verify(&input).unwrap(), expected);
    assert_eq!(stream(&params, &input), expected);
}

#[test]
#[ignore = "run the full SP1 verifier with --release"]
fn raw_fixture_m() {
    compare(|m, _| m, true);
}

#[test]
#[ignore = "run the full SP1 verifier with --release"]
fn raw_fixture_n() {
    compare(|_, n| n, true);
}

#[test]
#[ignore = "run the full SP1 verifier with --release"]
fn raw_fixture_m_proof_on_n() {
    compare(
        |m, n| RunTimeData {
            proof: m.proof,
            ..n
        },
        false,
    );
}

#[test]
#[ignore = "run the full SP1 verifier with --release"]
fn raw_fixture_n_proof_on_m() {
    compare(
        |m, n| RunTimeData {
            proof: n.proof,
            ..m
        },
        false,
    );
}

#[test]
#[ignore = "run the full SP1 verifier with --release"]
fn raw_fixture_even_message() {
    compare(
        |mut m, _| {
            m.message[0] ^= 1;
            m
        },
        false,
    );
}

fn flipped_sort(offset: usize) {
    compare(
        |mut m, _| {
            m.proof[offset] ^= 0x20;
            m
        },
        false,
    );
}

#[test]
#[ignore = "run the full SP1 verifier with --release"]
fn raw_fixture_negated_a() {
    flipped_sort(0);
}

#[test]
#[ignore = "run the full SP1 verifier with --release"]
fn negated_b() {
    flipped_sort(48);
}

#[test]
#[ignore = "run the full SP1 verifier with --release"]
fn negated_c() {
    flipped_sort(144);
}

// Invalid encodings cannot enter through the checked JSON parser. Mutate
// the actual runtime bytes to test the circuit boundary independently.
fn reject(change: impl FnOnce(&mut [u8; 192])) {
    let (params, mut input, _) = fixtures();
    change(&mut input.proof);
    assert!(params.verify(&input).is_err());
    assert!(!stream(&params, &input));
}

#[test]
#[ignore = "run the full SP1 verifier with --release"]
fn rejects_g2_padding() {
    reject(|proof| proof[96] |= 0x80);
}

#[test]
#[ignore = "run the full SP1 verifier with --release"]
fn rejects_g1_nonmember() {
    let p = G1Affine::new_unchecked(Fq::from(0u8), 2u8.into());
    reject(|proof| proof[..48].copy_from_slice(&encode(&p, Compress::Yes).unwrap()));
}

#[test]
#[ignore = "run the full SP1 verifier with --release"]
fn rejects_g2_nonmember() {
    let q = G2Affine::new_unchecked(-Fq2::ONE, Fq2::new(2u8.into(), 1u8.into()));
    reject(|proof| proof[48..144].copy_from_slice(&encode(&q, Compress::Yes).unwrap()));
}

#[test]
#[ignore = "run the full SP1 verifier with --release"]
fn rejects_final_identity_even_when_the_pairing_matches() {
    // Synthetic test-only key. The real message digest cancels the bias.
    let (mut params, mut input, _) = fixtures();
    let g = G1Affine::generator();
    let h = G2Affine::generator();
    let bias = -(g * digest(&input.message)).into_affine();
    let o = G1Affine::zero();
    params.key = Key {
        alpha_g1: g,
        beta_g2: h,
        gamma_g2: h,
        delta_g2: h,
        gamma_abc_g1: vec![bias, o, g, o, o, o],
    };
    let proof = Proof::<Bls12_381> {
        a: g,
        b: (h + h).into_affine(),
        c: g,
    };
    let vk = prepare_verifying_key(&params.key);
    let public = params.public_inputs(&input.message);
    assert!(
        Groth16::<Bls12_381>::prepare_inputs(&vk, &public)
            .unwrap()
            .into_affine()
            .is_zero()
    );
    assert!(Groth16::<Bls12_381>::verify_proof(&vk, &proof, &public).unwrap());
    input
        .proof
        .copy_from_slice(&encode(&proof, Compress::Yes).unwrap());
    assert!(!params.verify(&input).unwrap());
    assert!(!stream(&params, &input));
}
