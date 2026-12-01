use std::collections::{HashMap, HashSet};
use std::path::Path;

use anyhow::{Context, Result, bail};

const PAIR: u16 = 0x0012;
const CODE: u32 = 0x20;
const CLASS_EXTERNAL: u8 = 2;
const CLASS_STATIC: u8 = 3;

struct Section {
    name: Vec<u8>,
    characteristics: u32,
    data: (usize, usize),
    relocs: (usize, usize),
}

struct RawSymbol {
    name: Vec<u8>,
    value: u32,
    section: i32,
    kind: u16,
    class: u8,
    aux: Vec<u8>,
}

fn u16_at(d: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([d[o], d[o + 1]])
}

fn u32_at(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]])
}

fn read_name(raw: &[u8], strings: &[u8]) -> Vec<u8> {
    if raw[..4] == [0, 0, 0, 0] {
        let off = u32_at(raw, 4) as usize;
        let end = strings[off..].iter().position(|&b| b == 0).map_or(strings.len(), |p| off + p);
        strings[off..end].to_vec()
    } else {
        let end = raw.iter().position(|&b| b == 0).unwrap_or(8);
        raw[..end].to_vec()
    }
}

struct Coff<'a> {
    data: &'a [u8],
    machine: u16,
    sections: Vec<Section>,
    symbols: Vec<Option<RawSymbol>>,
}

fn parse(data: &[u8]) -> Result<Coff<'_>> {
    if data.len() < 20 {
        bail!("too short for COFF");
    }
    let machine = u16_at(data, 0);
    let nsec = u16_at(data, 2) as usize;
    let symptr = u32_at(data, 8) as usize;
    let nsym = u32_at(data, 12) as usize;
    let opt = u16_at(data, 16) as usize;
    let strings = &data[symptr + 18 * nsym..];
    let mut sections = Vec::with_capacity(nsec);
    for i in 0..nsec {
        let o = 20 + opt + 40 * i;
        let size = u32_at(data, o + 16) as usize;
        let raw = u32_at(data, o + 20) as usize;
        let rel = u32_at(data, o + 24) as usize;
        let nrel = u16_at(data, o + 32) as usize;
        let raw_name = &data[o..o + 8];
        let short = &raw_name[..raw_name.iter().position(|&b| b == 0).unwrap_or(8)];
        let name = match short
            .strip_prefix(b"/")
            .and_then(|n| std::str::from_utf8(n).ok()?.parse::<usize>().ok())
        {
            Some(off) => strings[off..].iter().take_while(|&&b| b != 0).copied().collect(),
            None => short.to_vec(),
        };
        sections.push(Section {
            name,
            characteristics: u32_at(data, o + 36),
            data: (raw, size),
            relocs: (rel, nrel),
        });
    }
    let mut symbols = Vec::with_capacity(nsym);
    let mut i = 0;
    while i < nsym {
        let o = symptr + 18 * i;
        let naux = data[o + 17] as usize;
        symbols.push(Some(RawSymbol {
            name: read_name(&data[o..o + 8], strings),
            value: u32_at(data, o + 8),
            section: match u16_at(data, o + 12) {
                n @ 0xFFFE.. => n as i16 as i32,
                n => n as i32,
            },
            kind: u16_at(data, o + 14),
            class: data[o + 16],
            aux: data[o + 18..o + 18 + 18 * naux].to_vec(),
        }));
        for _ in 0..naux {
            symbols.push(None);
        }
        i += 1 + naux;
    }
    Ok(Coff { data, machine, sections, symbols })
}

struct Writer {
    symbols: Vec<u8>,
    count: u32,
    strings: Vec<u8>,
}

impl Writer {
    fn section_name(&mut self, name: &[u8]) -> [u8; 8] {
        let mut out = [0u8; 8];
        if name.len() <= 8 {
            out[..name.len()].copy_from_slice(name);
        } else {
            let tag = format!("/{}", self.strings.len() + 4);
            out[..tag.len()].copy_from_slice(tag.as_bytes());
            self.strings.extend_from_slice(name);
            self.strings.push(0);
        }
        out
    }

    fn symbol(
        &mut self,
        name: &[u8],
        value: u32,
        section: i32,
        kind: u16,
        class: u8,
        aux: &[u8],
    ) -> u32 {
        let index = self.count;
        if name.len() <= 8 {
            let mut short = [0u8; 8];
            short[..name.len()].copy_from_slice(name);
            self.symbols.extend_from_slice(&short);
        } else {
            self.symbols.extend_from_slice(&[0, 0, 0, 0]);
            self.symbols.extend_from_slice(&(self.strings.len() as u32 + 4).to_le_bytes());
            self.strings.extend_from_slice(name);
            self.strings.push(0);
        }
        self.symbols.extend_from_slice(&value.to_le_bytes());
        self.symbols.extend_from_slice(&(section as u16).to_le_bytes());
        self.symbols.extend_from_slice(&kind.to_le_bytes());
        self.symbols.push(class);
        self.symbols.push((aux.len() / 18) as u8);
        self.symbols.extend_from_slice(aux);
        self.count += 1 + (aux.len() / 18) as u32;
        index
    }
}

pub struct Table {
    section: Vec<u8>,
    characteristics: u32,
    bytes: Vec<u8>,
}

pub type Tables = HashMap<Vec<u8>, Table>;

pub fn load_tables(objects: &[&Path], symbols: &Path) -> Result<Tables> {
    let text = std::fs::read_to_string(symbols)
        .with_context(|| format!("reading {}", symbols.display()))?;
    let mut sizes = HashMap::new();
    for line in text.lines() {
        let Some((name, rest)) = line.split_once(" = ") else { continue };
        if !name.starts_with("jumptable_") {
            continue;
        }
        let Some(size) = rest.split_whitespace().find_map(|w| w.strip_prefix("size:0x")) else {
            continue;
        };
        sizes.insert(name.as_bytes().to_vec(), usize::from_str_radix(size, 16)?);
    }
    let mut tables = HashMap::new();
    for path in objects {
        let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let coff = parse(&data)?;
        for s in coff.symbols.iter().flatten() {
            let Some(&size) = sizes.get(&s.name) else { continue };
            let Some(section) =
                usize::try_from(s.section - 1).ok().and_then(|i| coff.sections.get(i))
            else {
                continue;
            };
            let (raw, len) = section.data;
            let start = s.value as usize;
            if raw == 0 || start + size > len {
                continue;
            }
            let group = section.name.split(|&b| b == b'$').next().unwrap_or(&section.name);
            tables.insert(
                s.name.clone(),
                Table {
                    section: group.to_vec(),
                    characteristics: section.characteristics,
                    bytes: data[raw + start..raw + start + size].to_vec(),
                },
            );
        }
    }
    Ok(tables)
}

fn carve_section(
    coff: &Coff<'_>,
    index: usize,
    function: &RawSymbol,
    by_section: &HashMap<i32, Vec<usize>>,
    hosts: &HashSet<i32>,
    tables: &Tables,
) -> Vec<u8> {
    let section = &coff.sections[index];
    let number = (index + 1) as i32;
    let empty = Vec::new();
    let defined = |n: i32| by_section.get(&n).unwrap_or(&empty);
    let mut included = vec![number];
    for k in 0..section.relocs.1 {
        let o = section.relocs.0 + 10 * k;
        let sym = u32_at(coff.data, o + 4) as usize;
        if u16_at(coff.data, o + 8) == PAIR {
            continue;
        }
        if let Some(Some(s)) = coff.symbols.get(sym)
            && s.section > 0
            && s.section != number
            && !included.contains(&s.section)
            && s.kind & 0x30 != 0x20
            && s.class != CLASS_STATIC
            && !hosts.contains(&s.section)
        {
            included.push(s.section);
        }
    }
    let mut w = Writer { symbols: Vec::new(), count: 0, strings: Vec::new() };
    let mut mapped: HashMap<usize, u32> = HashMap::new();
    for (slot, &n) in included.iter().enumerate() {
        let new = slot as i32 + 1;
        let section_symbol = defined(n).iter().copied().find(|&i| {
            coff.symbols[i].as_ref().is_some_and(|s| s.class == CLASS_STATIC && !s.aux.is_empty())
        });
        let t = match section_symbol {
            Some(i) => {
                let s = coff.symbols[i].as_ref().unwrap();
                w.symbol(&s.name, 0, new, 0, CLASS_STATIC, &s.aux)
            }
            None => {
                w.symbol(&coff.sections[(n - 1) as usize].name, 0, new, 0, CLASS_STATIC, &[0; 18])
            }
        };
        if let Some(i) = section_symbol {
            mapped.insert(i, t);
        }
        for &i in defined(n) {
            if Some(i) == section_symbol {
                continue;
            }
            let s = coff.symbols[i].as_ref().unwrap();
            let t = w.symbol(&s.name, s.value, new, s.kind, s.class, &[]);
            mapped.insert(i, t);
        }
    }
    let own = defined(number)
        .iter()
        .find(|&&i| coff.symbols[i].as_ref().is_some_and(|s| s.name == function.name))
        .and_then(|i| mapped.get(i).copied())
        .unwrap_or_else(|| {
            w.symbol(&function.name, function.value, 1, function.kind, function.class, &[])
        });
    let mut extras: Vec<&Table> = Vec::new();
    let mut relocs = Vec::with_capacity(section.relocs.1 * 10);
    for k in 0..section.relocs.1 {
        let o = section.relocs.0 + 10 * k;
        let va = u32_at(coff.data, o);
        let sym = u32_at(coff.data, o + 4) as usize;
        let kind = u16_at(coff.data, o + 8);
        let target = if kind == PAIR {
            sym as u32
        } else if let Some(&t) = mapped.get(&sym) {
            t
        } else {
            let t = match coff.symbols.get(sym).and_then(|s| s.as_ref()) {
                Some(s) if s.name == function.name => own,
                Some(s) if s.section <= 0 && tables.contains_key(&s.name) => {
                    extras.push(&tables[&s.name]);
                    let slot = (included.len() + extras.len()) as i32;
                    w.symbol(&s.name, 0, slot, 0, CLASS_STATIC, &[])
                }
                Some(s) => w.symbol(&s.name, 0, 0, s.kind, CLASS_EXTERNAL, &[]),
                None => w.symbol(format!("sym_{sym}").as_bytes(), 0, 0, 0, CLASS_EXTERNAL, &[]),
            };
            mapped.insert(sym, t);
            t
        };
        relocs.extend_from_slice(&va.to_le_bytes());
        relocs.extend_from_slice(&target.to_le_bytes());
        relocs.extend_from_slice(&kind.to_le_bytes());
    }
    let headers = 20 + 40 * (included.len() + extras.len());
    let mut body = Vec::new();
    let mut table = Vec::new();
    let place = |bytes: &[u8], body: &mut Vec<u8>| {
        let at = headers + body.len();
        body.extend_from_slice(bytes);
        at
    };
    for (slot, &n) in included.iter().enumerate() {
        let original = &coff.sections[(n - 1) as usize];
        let bytes = &coff.data[original.data.0..original.data.0 + original.data.1];
        let data_at = place(bytes, &mut body);
        let (relocs_at, count) = if slot == 0 && !relocs.is_empty() {
            (place(&relocs, &mut body) as u32, (relocs.len() / 10) as u16)
        } else {
            (0, 0)
        };
        table.extend_from_slice(&w.section_name(&original.name));
        table.extend_from_slice(&0u32.to_le_bytes());
        table.extend_from_slice(&0u32.to_le_bytes());
        table.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        table.extend_from_slice(&(data_at as u32).to_le_bytes());
        table.extend_from_slice(&relocs_at.to_le_bytes());
        table.extend_from_slice(&0u32.to_le_bytes());
        table.extend_from_slice(&count.to_le_bytes());
        table.extend_from_slice(&0u16.to_le_bytes());
        table.extend_from_slice(&original.characteristics.to_le_bytes());
    }
    for extra in &extras {
        let data_at = place(&extra.bytes, &mut body);
        table.extend_from_slice(&w.section_name(&extra.section));
        table.extend_from_slice(&0u32.to_le_bytes());
        table.extend_from_slice(&0u32.to_le_bytes());
        table.extend_from_slice(&(extra.bytes.len() as u32).to_le_bytes());
        table.extend_from_slice(&(data_at as u32).to_le_bytes());
        table.extend_from_slice(&0u32.to_le_bytes());
        table.extend_from_slice(&0u32.to_le_bytes());
        table.extend_from_slice(&0u16.to_le_bytes());
        table.extend_from_slice(&0u16.to_le_bytes());
        table.extend_from_slice(&extra.characteristics.to_le_bytes());
    }
    let symbols_at = headers + body.len();
    let mut out = Vec::with_capacity(symbols_at + w.symbols.len() + w.strings.len() + 4);
    out.extend_from_slice(&coff.machine.to_le_bytes());
    out.extend_from_slice(&((included.len() + extras.len()) as u16).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(symbols_at as u32).to_le_bytes());
    out.extend_from_slice(&w.count.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&table);
    out.extend_from_slice(&body);
    out.extend_from_slice(&w.symbols);
    out.extend_from_slice(&(w.strings.len() as u32 + 4).to_le_bytes());
    out.extend_from_slice(&w.strings);
    out
}

pub type Names = HashMap<Vec<u8>, Vec<u8>>;

pub fn load_names(path: &Path) -> Result<Names> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut names = HashMap::new();
    for (n, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let Some((old, new)) = line.split_once('\t') else {
            bail!("{}:{}: expected OLD<tab>NEW", path.display(), n + 1);
        };
        names.insert(old.as_bytes().to_vec(), new.as_bytes().to_vec());
    }
    Ok(names)
}

pub fn read_target(input: &Path, names: Option<&Names>) -> Result<Vec<u8>> {
    let data = std::fs::read(input).with_context(|| format!("reading {}", input.display()))?;
    match names {
        Some(names) if !names.is_empty() => rename(&data, names),
        _ => Ok(data),
    }
}

pub fn rename(data: &[u8], names: &Names) -> Result<Vec<u8>> {
    rename_with(data, |_, name| names.get(name).cloned())
}

pub fn rename_with(data: &[u8], pick: impl Fn(usize, &[u8]) -> Option<Vec<u8>>) -> Result<Vec<u8>> {
    if data.len() < 20 {
        bail!("too short for COFF");
    }
    let symptr = u32_at(data, 8) as usize;
    let nsym = u32_at(data, 12) as usize;
    let table = symptr + 18 * nsym;
    if table + 4 > data.len() {
        bail!("symbol table runs past the end of the file");
    }
    let size = u32_at(data, table) as usize;
    let strings_end = (table + size).min(data.len());
    let mut strings = data[table..strings_end].to_vec();
    let mut out = data[..table].to_vec();
    let mut i = 0;
    while i < nsym {
        let o = symptr + 18 * i;
        let name = read_name(&data[o..o + 8], &data[table..strings_end]);
        if let Some(new) = pick(i, &name) {
            let new = new.as_slice();
            let mut raw = [0u8; 8];
            if new.len() <= 8 {
                raw[..new.len()].copy_from_slice(new);
            } else {
                raw[4..].copy_from_slice(&(strings.len() as u32).to_le_bytes());
                strings.extend_from_slice(new);
                strings.push(0);
            }
            out[o..o + 8].copy_from_slice(&raw);
        }
        i += 1 + data[o + 17] as usize;
    }
    let total = strings.len() as u32;
    strings[..4].copy_from_slice(&total.to_le_bytes());
    out.extend_from_slice(&strings);
    out.extend_from_slice(&data[strings_end..]);
    Ok(out)
}

pub fn carve(
    input: &Path,
    out_dir: &Path,
    names: Option<&Names>,
    tables: &Tables,
) -> Result<usize> {
    let data = read_target(input, names)?;
    let coff = parse(&data)?;
    std::fs::create_dir_all(out_dir)?;
    let mut defined: HashMap<i32, Vec<usize>> = HashMap::new();
    for (i, s) in coff.symbols.iter().enumerate() {
        if let Some(s) = s
            && s.section > 0
        {
            defined.entry(s.section).or_default().push(i);
        }
    }
    let hosts: HashSet<i32> = coff
        .symbols
        .iter()
        .flatten()
        .filter(|s| s.section > 0 && s.kind & 0x30 == 0x20)
        .map(|s| s.section)
        .collect();
    let mut by_section: HashMap<i32, &RawSymbol> = HashMap::new();
    for s in coff.symbols.iter().flatten() {
        let function = s.kind & 0x30 == 0x20 || s.class == CLASS_EXTERNAL;
        if s.section > 0 && s.value == 0 && s.aux.is_empty() && function {
            by_section.entry(s.section).or_insert(s);
        }
    }
    let mut manifest = String::new();
    let mut written = 0;
    for (index, section) in coff.sections.iter().enumerate() {
        if section.characteristics & CODE == 0 {
            continue;
        }
        let Some(function) = by_section.get(&((index + 1) as i32)) else { continue };
        let name = String::from_utf8_lossy(&function.name).into_owned();
        if name.starts_with("__comdat_gap") {
            continue;
        }
        let bytes = carve_section(&coff, index, function, &defined, &hosts, tables);
        let file = out_dir.join(format!("{name}.obj"));
        std::fs::write(&file, bytes)?;
        let kind = if function.kind & 0x30 == 0x20 { "function" } else { "label" };
        manifest.push_str(&format!("{name}\t{:#x}\t{}\t{kind}\n", section.data.1, file.display()));
        written += 1;
    }
    std::fs::write(out_dir.join("manifest.tsv"), manifest)?;
    Ok(written)
}
