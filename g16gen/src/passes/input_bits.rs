use std::{
    fs::OpenOptions,
    io::{BufWriter, Write},
};

const INPUT_BITS_FILE: &str = "inputs.txt";

pub fn write_bits(bits: &[bool]) -> std::io::Result<()> {
    // Write bits to file as '0' and '1' characters
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(INPUT_BITS_FILE)?;

    let mut writer = BufWriter::new(file);
    for &bit in bits {
        writer.write_all(if bit { b"1" } else { b"0" })?;
    }
    writer.flush()?;

    println!("Wrote {} input bits to {}", bits.len(), INPUT_BITS_FILE);

    Ok(())
}
