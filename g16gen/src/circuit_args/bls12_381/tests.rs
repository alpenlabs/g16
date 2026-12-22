use g16ckt::ark::{
    Field,
    bls12_381::{Fq, Fq2, G2Projective},
};

use super::*;

type G2Affine = <G2Projective as CurveGroup>::Affine;

#[test]
fn canonical_scalars_and_message_bits() {
    let mut bytes: [u8; 32] = BigUint::from(Fr::MODULUS).to_bytes_be().try_into().unwrap();
    assert!(scalar(&bytes).is_err());
    bytes[31] -= 1;
    assert_eq!(scalar(&bytes).unwrap(), -Fr::from(1u8));
    bytes = [0; 32];
    bytes[31] = 1;
    assert_eq!(scalar(&bytes).unwrap(), Fr::from(1u8));
    let message = [2; 36];
    let mut raw = *blake3::hash(&message).as_bytes();
    assert_eq!(raw[0], 0xed);
    raw[0] = 0x0d;
    assert_eq!(digest(&message), scalar(&raw).unwrap());
    let message = (0u8..=255)
        .map(|b| [b; 36])
        .find(|m| blake3::hash(m).as_bytes()[0] & 0x10 != 0)
        .unwrap();
    assert!(BigUint::from(digest(&message).into_bigint()).bit(252));
}

#[test]
fn all_four_fixed_scalars_are_folded_in_order() {
    let key = canonical_key(include_bytes!(
        "../../../../g16fixtures/fixtures/measurement.vk"
    ))
    .unwrap();
    let full = prepare_verifying_key(&key);
    let public = [2u8, 3, 5, 7, 11].map(Fr::from);
    let [program, digest, exit, root, nonce] = public;
    let reduced = prepare_verifying_key(&fold(&key, [program, exit, root, nonce]));
    let prepare = Groth16::<Bls12_381>::prepare_inputs;
    let expected = prepare(&reduced, &[digest]).unwrap();
    assert_eq!(prepare(&full, &public).unwrap(), expected);
    let mut swapped = public;
    swapped.swap(0, 3);
    assert_ne!(prepare(&full, &swapped).unwrap(), expected);
    for i in 0..5 {
        let mut changed = public;
        changed[i] += Fr::from(1u8);
        assert_ne!(prepare(&full, &changed).unwrap(), expected);
    }
}

#[test]
fn identity_is_rejected_even_when_the_pairing_matches() {
    let g1 = G1Affine::generator();
    let g2 = G2Affine::generator();
    let key = Key {
        alpha_g1: g1,
        beta_g2: g2,
        gamma_g2: g2,
        delta_g2: g2,
        gamma_abc_g1: vec![-g1, g1],
    };
    let proof = Proof {
        a: g1,
        b: (g2 + g2).into_affine(),
        c: g1,
    };
    let public = [Fr::from(1u8)];
    let vk = prepare_verifying_key(&key);
    let prepared = Groth16::<Bls12_381>::prepare_inputs(&vk, &public).unwrap();
    assert!(prepared.into_affine().is_zero());
    assert!(Groth16::<Bls12_381>::verify_proof(&vk, &proof, &public).unwrap());
    assert!(!verify(&key, &proof, &public).unwrap());
}

#[test]
fn reject_bad_key_framing_and_infinity() {
    let mut bytes = *include_bytes!("../../../../g16fixtures/fixtures/measurement.vk");
    assert!(canonical_key(&bytes[..631]).is_err());
    assert!(canonical_key(&[bytes.as_slice(), &[0]].concat()).is_err());
    for start in [144, 240] {
        let mut bad = bytes;
        bad[start..start + 96].fill(0);
        bad[start] = 0xc0;
        assert!(canonical_key(&bad).is_err());
    }
    bytes[336..344].fill(0xff);
    assert!(canonical_key(&bytes).is_err());
}

#[test]
fn reject_nonmembers_in_both_encodings() {
    let g1 = G1Affine::new_unchecked(Fq::from(0u8), 2u8.into());
    let g2 = G2Affine::new_unchecked(-Fq2::ONE, Fq2::new(2u8.into(), 1u8.into()));
    assert!(g1.is_on_curve() && !g1.is_in_correct_subgroup_assuming_on_curve());
    assert!(g2.is_on_curve() && !g2.is_in_correct_subgroup_assuming_on_curve());
    let valid = Proof::<Bls12_381> {
        a: G1Affine::generator(),
        b: G2Affine::generator(),
        c: G1Affine::generator(),
    };
    for mode in [Compress::Yes, Compress::No] {
        for bad in [
            Proof {
                a: g1,
                ..valid.clone()
            },
            Proof {
                b: g2,
                ..valid.clone()
            },
            Proof {
                c: g1,
                ..valid.clone()
            },
        ] {
            assert!(proof(&encode(&bad, mode).unwrap(), mode).is_err());
        }
    }
    let mut key = canonical_key(include_bytes!(
        "../../../../g16fixtures/fixtures/measurement.vk"
    ))
    .unwrap();
    key.gamma_abc_g1[2] = g1;
    assert!(canonical_key(&encode(&key, Compress::Yes).unwrap()).is_err());
}

// Development-only fixtures from succinctlabs/sp1 branch tobias/bls12-381-groth16-plonk
// at fed63f14ba62814255f3d1a111afc4ff8abf2be1. The external custom guest
// commits 36 bytes with odd total popcount and uses BLAKE3.
fn fixture(name: &str) -> std::fs::File {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../g16fixtures/fixtures/odd-popcount");
    std::fs::File::open(dir.join(name)).unwrap()
}

fn read_fixed<const N: usize>(name: &str) -> [u8; N] {
    use std::io::Read;
    let mut file = fixture(name);
    let mut bytes = [0; N];
    file.read_exact(&mut bytes).unwrap();
    assert_eq!(file.read(&mut [0]).unwrap(), 0);
    bytes
}

fn raw_key() -> [u8; 732] {
    read_fixed("groth16_vk.bin")
}

fn m_envelope() -> [u8; 484] {
    read_fixed("m.proof")
}

#[derive(serde::Deserialize)]
struct Vectors {
    program_vk_hash: [u8; 32],
    vk_root: [u8; 32],
    gnark_sha256: String,
    ark_sha256: String,
    compile_time_sha256: String,
    m: Case,
    n: Case,
}

#[derive(serde::Deserialize)]
struct Case {
    values: Vec<u8>,
    public_inputs: [String; 5],
    sdk_sha256: String,
    canonical_sha256: String,
    runtime_sha256: String,
    bits_sha256: String,
}

fn sha(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn vectors() -> Vectors {
    config(fixture("vectors.json")).unwrap()
}

#[test]
fn both_sdk_proofs_match_their_five_inputs_and_folded_key() {
    let v = vectors();
    let original = raw_key();
    let m = m_envelope();
    let n: [u8; 484] = read_fixed("n.proof");
    let params =
        CompileTimeData::from_gnark(&original, &v.program_vk_hash, &v.vk_root, true).unwrap();
    assert_eq!(params.memo(), v.program_vk_hash);
    assert_eq!(sha(&original), v.gnark_sha256);
    assert_eq!(
        sha(&encode(&params.key, Compress::Yes).unwrap()),
        v.ark_sha256
    );
    let config = params.to_json().unwrap();
    let mut m_expected = [0; 36];
    m_expected[0] = 1;
    m_expected[35] = 3;
    let mut n_expected = m_expected;
    n_expected[0] ^= 0x80;
    n_expected[35] ^= 4;
    assert_eq!(v.m.values, m_expected);
    assert_eq!(v.n.values, n_expected);
    assert_eq!(sha(&config), v.compile_time_sha256);
    let params = CompileTimeData::from_json(&config[..], true).unwrap();
    let folded = params.folded_key();
    let full_vk = prepare_verifying_key(&params.key);
    let folded_vk = prepare_verifying_key(&folded);
    for (sdk, case, other) in [(&m, &v.m, &v.n), (&n, &v.n, &v.m)] {
        assert_eq!(sha(sdk), case.sdk_sha256);
        let input = params.import(sdk, &case.values).unwrap();
        assert_eq!(sha(&input.proof), case.canonical_sha256);
        let public = params.public_inputs(&input.message);
        assert_eq!(
            public.map(|f| BigUint::from(f.into_bigint()).to_string()),
            case.public_inputs
        );
        assert_eq!(
            Groth16::<Bls12_381>::prepare_inputs(&full_vk, &public).unwrap(),
            Groth16::<Bls12_381>::prepare_inputs(&folded_vk, &[public[1]]).unwrap()
        );
        let runtime = input.to_json().unwrap();
        assert_eq!(sha(&runtime), case.runtime_sha256);
        let mut input = RunTimeData::from_json(&runtime[..]).unwrap();
        let bits: Vec<_> = input
            .message
            .iter()
            .chain(&input.proof)
            .flat_map(|&b| (0..8).map(move |i| b'0' + ((b >> i) & 1)))
            .collect();
        assert_eq!(bits.len(), 1824);
        assert_eq!(sha(&bits), case.bits_sha256);
        assert_eq!(bits, input.to_bits().map(|bit| b'0' + u8::from(bit)));
        let check = |input: &RunTimeData, expected| {
            assert_eq!(params.verify(input).unwrap(), expected);
            let proof = proof(&input.proof, Compress::Yes).unwrap();
            assert_eq!(
                verify(&folded, &proof, &[digest(&input.message)]).unwrap(),
                expected
            );
        };
        check(&input, true);
        for i in [0, 48, 144] {
            input.proof[i] ^= 0x20;
            check(&input, false);
            input.proof[i] ^= 0x20;
        }
        input.message[0] ^= 1;
        check(&input, false);
        assert!(params.import(sdk, &input.message).is_err());
        input.message.copy_from_slice(&other.values);
        check(&input, false);
        assert!(params.import(sdk, &input.message).is_err());
    }
}

#[test]
fn fixture_consent_and_parameters_are_bound() {
    let v = vectors();
    let bytes = raw_key();
    let import = |key: &[u8], program: &[u8], root: &[u8], allow| {
        CompileTimeData::from_gnark(key, program, root, allow)
    };
    assert!(import(&bytes, &v.program_vk_hash, &v.vk_root, false).is_err());
    assert!(import(&bytes, &v.program_vk_hash[1..], &v.vk_root, true).is_err());
    assert!(import(&bytes, &v.vk_root, &v.program_vk_hash, true).is_err());
    let mut changed = bytes;
    changed[48] ^= 0x20;
    assert_eq!(gnark_key(&changed).unwrap(), gnark_key(&bytes).unwrap());
    assert!(import(&changed, &v.program_vk_hash, &v.vk_root, true).is_err());
    assert!(gnark_key(&[bytes.as_slice(), &[0]].concat()).is_err());
    for offset in [432, 724, 728] {
        let mut changed = bytes;
        changed[offset..offset + 4].fill(0xff);
        assert!(gnark_key(&changed).is_err());
    }
    let params = import(&bytes, &v.program_vk_hash, &v.vk_root, true).unwrap();
    let config = params.to_json().unwrap();
    assert!(CompileTimeData::from_json(&config[..], false).is_err());
    let reloaded = CompileTimeData::from_json(&config[..], true).unwrap();
    assert_eq!(reloaded.key, params.key);
    let mut raw: CompileConfig = super::config(&config[..]).unwrap();
    raw.vk_root[31] ^= 1;
    assert!(CompileTimeData::from_json(&serde_json::to_vec(&raw).unwrap()[..], true).is_err());
    raw.vk_root = v.vk_root;
    raw.groth16_vk_bytes[0] ^= 0x20;
    assert!(CompileTimeData::from_json(&serde_json::to_vec(&raw).unwrap()[..], true).is_err());
    for field in ["exit_code", "proof_nonce"] {
        let mut bad: serde_json::Value = serde_json::from_slice(&config).unwrap();
        bad[field][31] = 1.into();
        assert!(CompileTimeData::from_json(&serde_json::to_vec(&bad).unwrap()[..], true).is_err());
    }
    let mut relabeled: serde_json::Value = serde_json::from_slice(&config).unwrap();
    relabeled["production"] = true.into();
    assert!(
        CompileTimeData::from_json(&serde_json::to_vec(&relabeled).unwrap()[..], true).is_err()
    );
    let mut padded = config;
    padded.resize(4096, b' ');
    assert!(CompileTimeData::from_json(&padded[..], true).is_ok());
    padded.push(b' ');
    assert!(matches!(
        CompileTimeData::from_json(&padded[..], true),
        Err(e) if e.to_string() == "invalid SP1 oversized config"
    ));
}

#[test]
fn exact_envelope_and_finite_points() {
    let v = vectors();
    let params =
        CompileTimeData::from_gnark(&raw_key(), &v.program_vk_hash, &v.vk_root, true).unwrap();
    let bytes = m_envelope();
    let message = &v.m.values;
    for i in [0, 4, 36, 68] {
        let mut changed = bytes;
        changed[i] ^= 1;
        assert!(matches!(
            params.import(&changed, message),
            Err(e) if e.to_string() == "invalid SP1 proof header"
        ));
    }
    for data in [
        &bytes[..0],
        &bytes[4..],
        &bytes[100..],
        &bytes[..483],
        &[&bytes[..], &[0]].concat(),
    ] {
        assert!(matches!(
            params.import(data, message),
            Err(e) if e.to_string() == "invalid SP1 proof header"
        ));
    }
    for values in [&message[..35], &[&message[..], &[0]].concat()] {
        assert!(matches!(
            params.import(&bytes, values),
            Err(e) if e.to_string() == "invalid SP1 public values length"
        ));
    }
    let payload = &bytes[100..];
    for range in [0..96, 96..288, 288..384] {
        let mut bad = payload.to_vec();
        bad[range.clone()].fill(0);
        assert!(proof(&bad, Compress::No).is_err());
        bad[range.start] = 0x40;
        assert!(proof(&bad, Compress::No).is_err());
        bad[range].fill(0xff);
        assert!(proof(&bad, Compress::No).is_err());
    }
    // Finite (0,2) has order three on G1.
    let mut bad = payload.to_vec();
    bad[..96].fill(0);
    bad[95] = 2;
    assert!(proof(&bad, Compress::No).is_err());
}

#[test]
fn exact_runtime_widths() {
    for (message, proof) in [(35, 192), (37, 192), (36, 191), (36, 193), (36, 484)] {
        let input = RuntimeConfig {
            raw_public_input: vec![0; message],
            groth16_proof: vec![0; proof],
        };
        let expected = if message == 36 {
            "invalid SP1 proof length"
        } else {
            "invalid SP1 public values length"
        };
        assert!(matches!(
            RunTimeData::from_json(&serde_json::to_vec(&input).unwrap()[..]),
            Err(e) if e.to_string() == expected
        ));
    }
}

mod stream;
