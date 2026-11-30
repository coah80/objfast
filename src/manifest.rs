use std::path::Path;

use anyhow::{Context, Result};

pub struct Entry {
    pub name: String,
    pub size: u64,
    pub function: bool,
}

pub fn read(dir: &Path) -> Result<Vec<Entry>> {
    let path = dir.join("manifest.tsv");
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    Ok(text
        .lines()
        .filter_map(|line| {
            let mut parts = line.split('\t');
            let name = parts.next()?.to_string();
            let size = u64::from_str_radix(parts.next()?.trim_start_matches("0x"), 16).ok()?;
            let function = parts.nth(1).is_none_or(|kind| kind == "function");
            Some(Entry { name, size, function })
        })
        .collect())
}

pub fn address_of(name: &str) -> Option<u64> {
    let tail = name.rsplit('_').next()?;
    if tail.len() < 6 || tail.len() > 16 || name.len() == tail.len() {
        return None;
    }
    u64::from_str_radix(tail, 16).ok()
}
