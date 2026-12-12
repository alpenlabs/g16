use std::{
    fs::OpenOptions,
    io::{BufReader, BufWriter, Read, Write},
};

use g16ckt::WireId;
use memmap2::Mmap;

const FANOUT_FILE: &str = "fanout.cache";
const OUTPUT_WIRES_FILE: &str = "outputs.cache";
const KEY_FILE: &str = "cache.key";

/// Identifies the circuit the cache files were computed for.
pub fn cache_key(memo: &[u8; 32], primary_input_count: usize) -> Vec<u8> {
    [&memo[..], &(primary_input_count as u64).to_le_bytes()].concat()
}

/// Per-wire credits, computed in memory or mapped from the cache file.
pub enum Credits {
    Owned(Vec<u32>),
    /// Little-endian `u32`s; the cache can exceed RAM, and is read in wire order.
    Mapped(Mmap),
}

impl std::ops::Deref for Credits {
    type Target = [u32];

    fn deref(&self) -> &[u32] {
        match self {
            Credits::Owned(v) => v,
            Credits::Mapped(m) => {
                // SAFETY: the mapping is page aligned and read-only; every 4 bytes are a
                // little-endian u32 written by `save_fanout`, and this target is little-endian.
                unsafe { std::slice::from_raw_parts(m.as_ptr().cast(), m.len() / 4) }
            }
        }
    }
}

/// Try to load cached fanout and output wires from files written for `key`
pub fn try_load_cache(key: &[u8]) -> Option<(Credits, Vec<WireId>)> {
    if std::fs::read(KEY_FILE).ok()? != key {
        return None;
    }
    let fanout = load_fanout()?;
    let output_wires = load_output_wires()?;
    Some((fanout, output_wires))
}

/// Map the fanout cache file
fn load_fanout() -> Option<Credits> {
    assert!(cfg!(target_endian = "little"));
    let file = OpenOptions::new().read(true).open(FANOUT_FILE).ok()?;
    // SAFETY: g16gen replaces cache files by rename and never writes them in place.
    let map = unsafe { Mmap::map(&file) }.ok()?;
    map.advise(memmap2::Advice::Sequential).ok()?;
    Some(Credits::Mapped(map))
}

/// Load output wires from cache file
fn load_output_wires() -> Option<Vec<WireId>> {
    let file = OpenOptions::new().read(true).open(OUTPUT_WIRES_FILE).ok()?;
    let mut reader = BufReader::new(file);
    let mut output_wires = Vec::new();

    loop {
        let mut buf = [0u8; 8];
        if reader.read_exact(&mut buf).is_err() {
            break;
        }
        output_wires.push(WireId(usize::from_le_bytes(buf)));
    }

    Some(output_wires)
}

/// Save fanout to cache file
pub fn save_fanout(fanout: &[u32]) -> std::io::Result<()> {
    write_replacing(FANOUT_FILE, |w| {
        for fanout in fanout {
            w.write_all(&fanout.to_le_bytes())?;
        }
        Ok(())
    })
}

/// Save output wires to cache file
pub fn save_output_wires(output_wires: &[WireId]) -> std::io::Result<()> {
    write_replacing(OUTPUT_WIRES_FILE, |w| {
        for output_wire in output_wires {
            w.write_all(&output_wire.0.to_le_bytes())?;
        }
        Ok(())
    })
}

/// Write `path` through a temporary file and rename it into place, so an existing
/// mapping of `path` keeps its old contents.
fn write_replacing(
    path: &str,
    write: impl FnOnce(&mut BufWriter<std::fs::File>) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let tmp = format!("{path}.tmp");
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)?;
    let mut writer = BufWriter::new(file);
    write(&mut writer)?;
    writer.flush()?;
    std::fs::rename(tmp, path)
}

/// Save both credits and output wires to cache files, keyed by `key`
pub fn save_cache(key: &[u8], credits: &[u32], output_wires: &[WireId]) -> std::io::Result<()> {
    let _ = std::fs::remove_file(KEY_FILE);
    save_fanout(credits)?;
    save_output_wires(output_wires)?;
    std::fs::write(KEY_FILE, key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cache_only_loads_for_its_key() {
        let dir = std::env::temp_dir().join(format!("g16gen-cache-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_current_dir(&dir).unwrap();

        let key = cache_key(&[1; 32], 10);
        assert!(try_load_cache(&key).is_none());

        save_cache(&key, &[3, 1, 4], &[WireId(7)]).unwrap();
        let (credits, outputs) = try_load_cache(&key).unwrap();
        assert_eq!(&credits[..], &[3, 1, 4]);
        assert_eq!(outputs, vec![WireId(7)]);

        assert!(try_load_cache(&cache_key(&[2; 32], 10)).is_none());
        assert!(try_load_cache(&cache_key(&[1; 32], 11)).is_none());

        // a mapping taken before the cache is rewritten keeps its contents
        let (old, _) = try_load_cache(&key).unwrap();
        save_cache(&key, &[9, 9, 9, 9], &[WireId(8)]).unwrap();
        assert_eq!(&old[..], &[3, 1, 4]);
        assert_eq!(&try_load_cache(&key).unwrap().0[..], &[9, 9, 9, 9]);

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
