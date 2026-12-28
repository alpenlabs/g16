const DOMAIN_COMPONENT_KEY: &[u8] = b"g16ckt::ComponentKey::v2\0";

/// Collision-resistant 256-bit BLAKE3 component identifier.
pub type ComponentKey = [u8; 32];

/// Generate a canonical 32-byte BLAKE3 key from component name, arity, input count,
/// and optional off-circuit parameters using fixed-width `u64` length-prefixed framing.
pub fn generate_component_key<'a>(
    name: &str,
    params: impl IntoIterator<Item = (&'a str, &'a [u8])>,
    output_arity: usize,
    input_wires_len: usize,
) -> ComponentKey {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_COMPONENT_KEY);

    hasher.update(&(name.len() as u64).to_le_bytes());
    hasher.update(name.as_bytes());
    hasher.update(&(output_arity as u64).to_le_bytes());
    hasher.update(&(input_wires_len as u64).to_le_bytes());

    let params_vec: Vec<(&'a str, &'a [u8])> = params.into_iter().collect();
    hasher.update(&(params_vec.len() as u64).to_le_bytes());
    for (param_name, param_bytes) in params_vec {
        hasher.update(&(param_name.len() as u64).to_le_bytes());
        hasher.update(param_name.as_bytes());
        hasher.update(&(param_bytes.len() as u64).to_le_bytes());
        hasher.update(param_bytes);
    }

    *hasher.finalize().as_bytes()
}

/// Helper function to hash a single parameter value.
pub fn hash_param(
    name: &str,
    param_name: &str,
    param_bytes: &[u8],
    output_arity: usize,
    input_wires_len: usize,
) -> ComponentKey {
    generate_component_key(
        name,
        [(param_name, param_bytes)],
        output_arity,
        input_wires_len,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_generation_deterministic() {
        let key1 = generate_component_key("test::component", [], 0, 0);
        let key2 = generate_component_key("test::component", [], 0, 0);
        assert_eq!(key1, key2);
        assert_eq!(key1.len(), 32);
    }

    #[test]
    fn test_key_generation_with_params() {
        let param_bytes = 10u64.to_le_bytes();
        let key1 = generate_component_key("test::component", [("w", &param_bytes[..])], 100, 50);
        let key2 = generate_component_key("test::component", [("w", &param_bytes[..])], 100, 50);
        let param_bytes2 = 11u64.to_le_bytes();
        let key3 = generate_component_key("test::component", [("w", &param_bytes2[..])], 100, 50);

        assert_eq!(key1, key2);
        assert_ne!(key1, key3);
    }

    #[test]
    fn test_different_names_different_keys() {
        let key1 = generate_component_key("test::component1", [] as [(&str, &[u8]); 0], 0, 0);
        let key2 = generate_component_key("test::component2", [] as [(&str, &[u8]); 0], 0, 0);
        assert_ne!(key1, key2);
    }

    #[test]
    fn test_length_prefixed_framing_prevents_delimiter_collisions() {
        // Previously unframed `|` and `=` delimiters allowed ("a|b", "c") vs ("a", "b=c") aliases.
        let k1 = generate_component_key("comp", [("a|b", b"c".as_slice())], 1, 1);
        let k2 = generate_component_key("comp", [("a", b"b|c".as_slice())], 1, 1);
        assert_ne!(k1, k2);

        let k3 = generate_component_key("comp", [("a=b", b"c".as_slice())], 1, 1);
        let k4 = generate_component_key("comp", [("a", b"b=c".as_slice())], 1, 1);
        assert_ne!(k3, k4);

        let k5 = generate_component_key("comp", [("k", b"v1|k2=v2".as_slice())], 1, 1);
        let k6 = generate_component_key(
            "comp",
            [("k", b"v1".as_slice()), ("k2", b"v2".as_slice())],
            1,
            1,
        );
        assert_ne!(k5, k6);
    }

    #[test]
    fn test_discriminators_for_chunk_len_const_generic_and_modulus() {
        let len4 = 4u64.to_le_bytes();
        let len2 = 2u64.to_le_bytes();
        let mod_q =
            b"21888242871839275222246405745257275088696311157297823662689037894645226208583";
        let mod_r =
            b"21888242871839275222246405745257275088548364400416034343698204186575808495617";

        let full_chunk = generate_component_key(
            "inverse_iteration",
            [("modulus", &mod_q[..]), ("chunk_len", &len4[..])],
            1270,
            1270,
        );
        let tail_chunk = generate_component_key(
            "inverse_iteration",
            [("modulus", &mod_q[..]), ("chunk_len", &len2[..])],
            1270,
            1270,
        );
        assert_ne!(full_chunk, tail_chunk);

        let fq_add =
            generate_component_key("fp254impl::add", [("discriminator", &mod_q[..])], 254, 508);
        let fr_add =
            generate_component_key("fp254impl::add", [("discriminator", &mod_r[..])], 254, 508);
        assert_ne!(fq_add, fr_add);

        let w4 = 4u64.to_le_bytes();
        let w8 = 8u64.to_le_bytes();
        let msm_w4 = generate_component_key("g1::msm", [("const::W", &w4[..])], 762, 254);
        let msm_w8 = generate_component_key("g1::msm", [("const::W", &w8[..])], 762, 254);
        assert_ne!(msm_w4, msm_w8);
    }
}
