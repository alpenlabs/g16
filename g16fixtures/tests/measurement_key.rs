use ark_serialize::CanonicalSerialize;
use g16fixtures::measurement_verifying_key;

fn regenerate(threads: usize) -> Vec<u8> {
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .unwrap();
    pool.install(|| {
        assert_eq!(rayon::current_num_threads(), threads);
        let mut bytes = Vec::new();
        measurement_verifying_key()
            .unwrap()
            .serialize_compressed(&mut bytes)
            .unwrap();
        bytes
    })
}

#[test]
fn measurement_key_matches_fixture_across_thread_counts() {
    let one = regenerate(1);
    let four = regenerate(4);
    assert_eq!(one, four);
    let recorded: &[u8; 632] = include_bytes!("../fixtures/measurement.vk");
    assert_eq!(one.as_slice(), recorded);
}
