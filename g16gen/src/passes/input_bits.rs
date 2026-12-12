use std::{
    fs::OpenOptions,
    io::{BufWriter, Write},
};

use g16ckt::WireId;

use crate::verifier::VerifierCircuit;

const INPUT_BITS_FILE: &str = "inputs.txt";

/// Write the primary input bits of a verifier input to `inputs.txt`.
pub fn write_input_bits<V: VerifierCircuit>(inputs: &V) -> std::io::Result<()> {
    let mut next_wire = 2;
    let input_wires = inputs.allocate(|| {
        let w = WireId(next_wire);
        next_wire += 1;
        w
    });
    let wire_ids = V::collect_wire_ids(&input_wires);
    let bits = inputs.input_bits();
    // Verify we extracted the expected number of bits
    assert_eq!(
        bits.len(),
        wire_ids.len(),
        "Extracted {} bits but expected {} wire IDs",
        bits.len(),
        wire_ids.len()
    );

    // Write bits to file as '0' and '1' characters
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(INPUT_BITS_FILE)?;

    let mut writer = BufWriter::new(file);
    for bit in bits {
        writer.write_all(if bit { b"1" } else { b"0" })?;
    }
    writer.flush()?;

    println!("Wrote {} input bits to {}", wire_ids.len(), INPUT_BITS_FILE);

    Ok(())
}
