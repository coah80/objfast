const ADDR32: u16 = 0x2;
const REFHI: u16 = 0x10;
const REFLO: u16 = 0x11;
const PAIR: u16 = 0x12;

struct Header {
    sections: usize,
    symtab: usize,
    symbols: usize,
    first_section: usize,
}

struct Section {
    header: usize,
    raw: usize,
    size: usize,
    relocs: usize,
    count: usize,
}

struct Symbol {
    name: String,
    value: u32,
    section: i32,
}

fn u16_at(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?))
}

fn header(d: &[u8]) -> Option<Header> {
    let optional = u16_at(d, 16)? as usize;
    Some(Header {
        sections: u16_at(d, 2)? as usize,
        symtab: u32_at(d, 8)? as usize,
        symbols: u32_at(d, 12)? as usize,
        first_section: 20 + optional,
    })
}

fn section(d: &[u8], h: &Header, number: usize) -> Option<Section> {
    let at = h.first_section + (number - 1) * 40;
    Some(Section {
        header: at,
        size: u32_at(d, at + 16)? as usize,
        raw: u32_at(d, at + 20)? as usize,
        relocs: u32_at(d, at + 24)? as usize,
        count: u16_at(d, at + 32)? as usize,
    })
}

fn symbols(d: &[u8], h: &Header) -> Option<Vec<Option<Symbol>>> {
    let strings = h.symtab + h.symbols * 18;
    let mut out = Vec::with_capacity(h.symbols);
    let mut i = 0;
    while i < h.symbols {
        let at = h.symtab + i * 18;
        let raw = d.get(at..at + 8)?;
        let name = if raw[..4] == [0; 4] {
            let start = strings + u32::from_le_bytes(raw[4..8].try_into().ok()?) as usize;
            let end = start + d.get(start..)?.iter().position(|&b| b == 0)?;
            String::from_utf8_lossy(&d[start..end]).into_owned()
        } else {
            let end = raw.iter().position(|&b| b == 0).unwrap_or(8);
            String::from_utf8_lossy(&raw[..end]).into_owned()
        };
        let value = u32_at(d, at + 8)?;
        let section = match u16_at(d, at + 12)? {
            n @ 0xfffe.. => n as i16 as i32,
            n => n as i32,
        };
        let aux = *d.get(at + 17)? as usize;
        out.push(Some(Symbol { name, value, section }));
        out.extend((0..aux).map(|_| None));
        i += 1 + aux;
    }
    Some(out)
}

pub fn address_in_name(name: &str) -> Option<u32> {
    let hex = name.rsplit('_').next()?;
    (hex.len() == 8).then(|| u32::from_str_radix(hex, 16).ok()).flatten()
}

fn word(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(d.get(at..at + 4)?.try_into().ok()?))
}

fn put(d: &mut [u8], at: usize, value: u32) {
    d[at..at + 4].copy_from_slice(&value.to_be_bytes());
}

pub fn link_local(data: &[u8], symbol: &str) -> Vec<u8> {
    let mut out = data.to_vec();
    let _ = (|| {
        let h = header(&out)?;
        let syms = symbols(&out, &h)?;
        let function = syms.iter().flatten().find(|s| s.name == symbol)?;
        resolve(&mut out, &h, &syms, function)
    })();
    out
}

pub fn link_all(data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    let Some(h) = header(&out) else { return out };
    let Some(syms) = symbols(&out, &h) else { return out };
    let mut done = std::collections::HashSet::new();
    for function in syms.iter().flatten() {
        if function.value == 0
            && function.section >= 1
            && address_in_name(&function.name).is_some()
            && done.insert(function.section)
        {
            let _ = resolve(&mut out, &h, &syms, function);
        }
    }
    out
}

fn resolve(d: &mut [u8], h: &Header, syms: &[Option<Symbol>], function: &Symbol) -> Option<()> {
    let base = address_in_name(&function.name)?;
    let number = usize::try_from(function.section).ok().filter(|&n| n >= 1 && n <= h.sections)?;
    let s = section(d, h, number)?;
    let start = function.value;
    let end = base.wrapping_add(s.size as u32 - start);
    let address = |index: u32| -> Option<u32> {
        let sym = syms.get(index as usize)?.as_ref()?;
        let va = if sym.section as usize == number {
            base.wrapping_add(sym.value.wrapping_sub(start))
        } else {
            address_in_name(&sym.name)?
        };
        (base..end).contains(&va).then_some(va)
    };
    let mut keep: Vec<[u8; 10]> = Vec::with_capacity(s.count);
    let mut k = 0;
    while k < s.count {
        let at = s.relocs + k * 10;
        let entry: [u8; 10] = d.get(at..at + 10)?.try_into().ok()?;
        let offset = u32::from_le_bytes(entry[0..4].try_into().ok()?) as usize;
        let index = u32::from_le_bytes(entry[4..8].try_into().ok()?);
        let kind = u16::from_le_bytes(entry[8..10].try_into().ok()?);
        let pair = (kind == REFHI)
            .then(|| d.get(at + 10..at + 20))
            .flatten()
            .filter(|next| u16::from_le_bytes([next[8], next[9]]) == PAIR)
            .map(|next| u32::from_le_bytes(next[4..8].try_into().unwrap()));
        let place = s.raw + offset;
        let resolved = match (kind, address(index)) {
            (ADDR32, Some(va)) if offset + 4 <= s.size => {
                let w = word(d, place)?;
                put(d, place, w.wrapping_add(va));
                true
            }
            (REFHI, Some(va)) if pair.is_some() && offset + 4 <= s.size => {
                let w = word(d, place)?;
                let low = pair.unwrap_or(0) as u16 as i16 as i32;
                let target = va.wrapping_add(((w & 0xffff) << 16).wrapping_add(low as u32));
                put(d, place, (w & 0xffff_0000) | (target.wrapping_add(0x8000) >> 16));
                true
            }
            (REFLO, Some(va)) if offset + 4 <= s.size => {
                let w = word(d, place)?;
                let target = va.wrapping_add((w & 0xffff) as u16 as i16 as i32 as u32);
                put(d, place, (w & 0xffff_0000) | (target & 0xffff));
                true
            }
            _ => false,
        };
        let step = if kind == REFHI && pair.is_some() { 2 } else { 1 };
        if !resolved {
            for j in 0..step {
                let at = s.relocs + (k + j) * 10;
                keep.push(d.get(at..at + 10)?.try_into().ok()?);
            }
        }
        k += step;
    }
    if keep.len() == s.count {
        return Some(());
    }
    for (j, entry) in keep.iter().enumerate() {
        let at = s.relocs + j * 10;
        d[at..at + 10].copy_from_slice(entry);
    }
    let count = keep.len() as u16;
    d[s.header + 32..s.header + 34].copy_from_slice(&count.to_le_bytes());
    if keep.is_empty() {
        d[s.header + 24..s.header + 28].copy_from_slice(&0u32.to_le_bytes());
    }
    Some(())
}

fn section_name(d: &[u8], h: &Header, number: usize) -> Option<String> {
    let at = h.first_section + (number - 1) * 40;
    let raw = d.get(at..at + 8)?;
    let end = raw.iter().position(|&b| b == 0).unwrap_or(8);
    Some(String::from_utf8_lossy(&raw[..end]).into_owned())
}

fn first_word(d: &[u8], symbol: &str) -> Option<u32> {
    let h = header(d)?;
    let syms = symbols(d, &h)?;
    let sym = syms.iter().flatten().find(|s| s.name == symbol)?;
    let number = usize::try_from(sym.section).ok().filter(|&n| n >= 1 && n <= h.sections)?;
    let s = section(d, &h, number)?;
    word(d, s.raw + sym.value as usize)
}

pub fn is_funclet(d: &[u8], symbol: &str) -> bool {
    first_word(d, symbol).is_some_and(|w| w >> 16 == 0x3bec && w & 0x8000 != 0)
}

fn aliases(d: &[u8]) -> crate::carve::Names {
    let mut names = crate::carve::Names::new();
    let Some(h) = header(d) else { return names };
    for number in 1..=h.sections {
        if section_name(d, &h, number).as_deref() != Some(".drectve") {
            continue;
        }
        let Some(s) = section(d, &h, number) else { continue };
        let Some(text) = d.get(s.raw..s.raw + s.size) else { continue };
        let text = String::from_utf8_lossy(text);
        for part in text.split_whitespace() {
            let part = part.trim_matches('"');
            let Some(at) = part.find(':') else { continue };
            if !part[..at].eq_ignore_ascii_case("/alternatename") {
                continue;
            }
            if let Some((from, to)) = part[at + 1..].trim_matches('"').split_once('=') {
                names.insert(from.as_bytes().to_vec(), to.as_bytes().to_vec());
            }
        }
    }
    names
}

fn is_code(d: &[u8], h: &Header, number: i32) -> bool {
    let Ok(number) = usize::try_from(number) else { return false };
    if number < 1 || number > h.sections {
        return false;
    }
    u32_at(d, h.first_section + (number - 1) * 40 + 36).is_some_and(|flags| flags & 0x20 != 0)
}

pub fn folded(d: &[u8]) -> Vec<(String, String)> {
    let Some(h) = header(d) else { return Vec::new() };
    let Some(syms) = symbols(d, &h) else { return Vec::new() };
    let mut out: Vec<(String, String)> = aliases(d)
        .into_iter()
        .map(|(from, to)| {
            (String::from_utf8_lossy(&from).into_owned(), String::from_utf8_lossy(&to).into_owned())
        })
        .filter(|(from, _)| {
            syms.iter().flatten().any(|s| &s.name == from && is_code(d, &h, s.section))
        })
        .collect();
    out.sort();
    out
}

fn unwinds(d: &[u8], parent: &str) -> Vec<String> {
    let Some(h) = header(d) else { return Vec::new() };
    let Some(syms) = symbols(d, &h) else { return Vec::new() };
    let Some(owner) = syms.iter().flatten().find(|s| s.name == parent) else { return Vec::new() };
    let mut found: Vec<(u32, String)> = syms
        .iter()
        .flatten()
        .filter(|s| s.section == owner.section && s.name.starts_with("__unwind$"))
        .map(|s| (s.value, s.name.clone()))
        .collect();
    found.sort();
    found.into_iter().map(|(_, n)| n).collect()
}

pub fn has_unwinds(d: &[u8]) -> bool {
    let Some(h) = header(d) else { return false };
    symbols(d, &h)
        .is_some_and(|syms| syms.iter().flatten().any(|s| s.name.starts_with("__unwind$")))
}

fn make_functions(d: &mut [u8], names: &[String]) {
    let Some(h) = header(d) else { return };
    let mut i = 0;
    while i < h.symbols {
        let at = h.symtab + i * 18;
        let Some(aux) = d.get(at + 17).copied() else { return };
        let strings = h.symtab + h.symbols * 18;
        let raw = &d[at..at + 8];
        let name = if raw[..4] == [0; 4] {
            let start = strings + u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize;
            let end = d[start..].iter().position(|&b| b == 0).map_or(start, |p| start + p);
            String::from_utf8_lossy(&d[start..end]).into_owned()
        } else {
            let end = raw.iter().position(|&b| b == 0).unwrap_or(8);
            String::from_utf8_lossy(&raw[..end]).into_owned()
        };
        if names.contains(&name) {
            d[at + 14..at + 16].copy_from_slice(&0x20u16.to_le_bytes());
            d[at + 16] = 2;
        }
        i += 1 + aux as usize;
    }
}

fn seh_chunks(d: &[u8], parent: &str) -> Vec<Option<usize>> {
    let Some(h) = header(d) else { return Vec::new() };
    let Some(syms) = symbols(d, &h) else { return Vec::new() };
    let Some((index, owner)) = syms.iter().enumerate().find_map(|(i, s)| {
        s.as_ref().filter(|s| s.name == parent && s.section >= 1).map(|s| (i, s))
    }) else {
        return Vec::new();
    };
    let mut starts = Vec::new();
    for number in 1..=h.sections {
        if section_name(d, &h, number).as_deref() != Some(".pdata") {
            continue;
        }
        let Some(s) = section(d, &h, number) else { continue };
        for k in 0..s.count {
            let at = s.relocs + k * 10;
            let (Some(offset), Some(target), Some(kind)) =
                (u32_at(d, at), u32_at(d, at + 4), u16_at(d, at + 8))
            else {
                continue;
            };
            if kind != ADDR32 || target as usize != index {
                continue;
            }
            match word(d, s.raw + offset as usize) {
                Some(addend) if addend != 0 => starts.push(owner.value.wrapping_add(addend)),
                _ => {}
            }
        }
    }
    starts.sort_unstable();
    starts.dedup();
    starts
        .into_iter()
        .map(|start| {
            syms.iter().enumerate().find_map(|(i, s)| {
                s.as_ref()
                    .filter(|s| {
                        s.section == owner.section && s.value == start && s.name.starts_with('$')
                    })
                    .map(|_| i)
            })
        })
        .collect()
}

pub fn seh_layout(
    dir: &std::path::Path,
    base: &[u8],
    symbol: &str,
) -> Option<(String, Vec<String>)> {
    let h = header(base)?;
    let syms = symbols(base, &h)?;
    syms.iter().flatten().filter(|s| s.section >= 1).find_map(|owner| {
        let address = address_in_name(&owner.name)?;
        let count = seh_chunks(base, &owner.name).len();
        if count == 0 {
            return None;
        }
        let all = functions_in(dir);
        let at = all.binary_search(&address).ok()?;
        let funclets: Vec<String> =
            all[at + 1..].iter().take(count).map(|a| format!("fn_{a:08X}")).collect();
        (owner.name == symbol || funclets.iter().any(|f| f == symbol))
            .then(|| (owner.name.clone(), funclets))
    })
}

pub fn prepare_base(base: &[u8], parent: Option<&str>, funclets: &[String]) -> Vec<u8> {
    let mut names = aliases(base);
    let mut renamed = Vec::new();
    let mut labels: Vec<(usize, String)> = Vec::new();
    if let Some(parent) = parent {
        let own = names
            .iter()
            .find(|(_, to)| to.as_slice() == parent.as_bytes())
            .map(|(from, _)| String::from_utf8_lossy(from).into_owned())
            .unwrap_or_else(|| parent.to_string());
        let unwound = unwinds(base, &own);
        if unwound.is_empty() {
            for (at, to) in seh_chunks(base, &own).into_iter().zip(funclets) {
                if let Some(at) = at {
                    labels.push((at, to.clone()));
                    renamed.push(to.clone());
                }
            }
        }
        for (from, to) in unwound.into_iter().zip(funclets) {
            names.insert(from.into_bytes(), to.as_bytes().to_vec());
            renamed.push(to.clone());
        }
    }
    if names.is_empty() && labels.is_empty() {
        return base.to_vec();
    }
    let mut out = crate::carve::rename_with(base, |i, name| {
        labels
            .iter()
            .find(|(at, _)| *at == i)
            .map(|(_, to)| to.as_bytes().to_vec())
            .or_else(|| names.get(name).cloned())
    })
    .unwrap_or_else(|_| base.to_vec());
    make_functions(&mut out, &renamed);
    out
}

static LAYOUT: std::sync::OnceLock<Vec<u32>> = std::sync::OnceLock::new();

fn functions_in(dir: &std::path::Path) -> &'static [u32] {
    LAYOUT.get_or_init(|| {
        let mut all: Vec<u32> = std::fs::read_dir(dir)
            .map(|entries| {
                entries
                    .flatten()
                    .filter_map(|e| {
                        let name = e.file_name().into_string().ok()?;
                        let stem = name.strip_suffix(".obj")?;
                        stem.starts_with("fn_").then(|| address_in_name(stem)).flatten()
                    })
                    .collect()
            })
            .unwrap_or_default();
        all.sort_unstable();
        all
    })
}

fn target_is_funclet(dir: &std::path::Path, address: u32) -> bool {
    let name = format!("fn_{address:08X}");
    std::fs::read(dir.join(format!("{name}.obj"))).is_ok_and(|d| is_funclet(&d, &name))
}

pub fn eh_layout(dir: &std::path::Path, symbol: &str) -> Option<(String, Vec<String>)> {
    let all = functions_in(dir);
    let address = address_in_name(symbol)?;
    let mut at = all.binary_search(&address).ok()?;
    while target_is_funclet(dir, all[at]) {
        at = at.checked_sub(1)?;
    }
    let parent = format!("fn_{:08X}", all[at]);
    let funclets = all[at + 1..]
        .iter()
        .take_while(|&&a| target_is_funclet(dir, a))
        .map(|a| format!("fn_{a:08X}"))
        .collect();
    Some((parent, funclets))
}

struct Linked {
    syms: Vec<Option<Symbol>>,
    number: usize,
    relocs: Vec<(usize, u16, usize)>,
    sections: Vec<Section>,
}

fn linked(d: &[u8], symbol: &str) -> Option<Linked> {
    let h = header(d)?;
    let syms = symbols(d, &h)?;
    let function = syms.iter().flatten().find(|s| s.name == symbol)?;
    let number = usize::try_from(function.section).ok().filter(|&n| n >= 1 && n <= h.sections)?;
    let sections = (1..=h.sections).map(|n| section(d, &h, n)).collect::<Option<Vec<_>>>()?;
    let s = &sections[number - 1];
    let mut relocs = Vec::with_capacity(s.count);
    for k in 0..s.count {
        let at = s.relocs + k * 10;
        let kind = u16_at(d, at + 8)?;
        if kind != PAIR {
            relocs.push((u32_at(d, at)? as usize, kind, u32_at(d, at + 4)? as usize));
        }
    }
    Some(Linked { syms, number, relocs, sections })
}

fn object_bytes<'a>(d: &'a [u8], l: &Linked, index: usize) -> Option<&'a [u8]> {
    let sym = l.syms.get(index)?.as_ref()?;
    let number = usize::try_from(sym.section).ok().filter(|&n| n >= 1 && n != l.number)?;
    let s = l.sections.get(number - 1)?;
    let end = l
        .syms
        .iter()
        .flatten()
        .filter(|o| o.section == sym.section && o.value > sym.value)
        .map(|o| o.value as usize)
        .min()
        .unwrap_or(s.size)
        .min(s.size);
    d.get(s.raw + sym.value as usize..s.raw + end)
}

fn compiler_table(name: &str) -> bool {
    name.strip_prefix("$T").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

pub struct Paired {
    pub data: Vec<u8>,
    pub differ: Vec<String>,
}

pub fn pair_tables(target: &[u8], symbol: &str, base: &[u8], base_symbol: &str) -> Paired {
    let (names, differ) = table_names(target, symbol, base, base_symbol).unwrap_or_default();
    let data = if names.is_empty() {
        base.to_vec()
    } else {
        crate::carve::rename(base, &names).unwrap_or_else(|_| base.to_vec())
    };
    Paired { data, differ }
}

fn table_names(
    target: &[u8],
    symbol: &str,
    base: &[u8],
    base_symbol: &str,
) -> Option<(crate::carve::Names, Vec<String>)> {
    let t = linked(target, symbol)?;
    let b = linked(base, base_symbol)?;
    let mut names = crate::carve::Names::new();
    let mut differ = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for &(offset, kind, other) in &t.relocs {
        let Some(theirs) = t.syms.get(other).and_then(|s| s.as_ref()) else { continue };
        let Some(expected) = object_bytes(target, &t, other) else { continue };
        let Some(&(_, _, index)) = b.relocs.iter().find(|r| r.0 == offset && r.1 == kind) else {
            continue;
        };
        if !seen.insert((index, other)) {
            continue;
        }
        let Some(ours) = b.syms.get(index).and_then(|s| s.as_ref()) else { continue };
        if !compiler_table(&ours.name) {
            differ.push(format!("{} referenced where the target has {}", ours.name, theirs.name));
            continue;
        }
        match object_bytes(base, &b, index) {
            Some(x) if x == expected => {
                names.insert(ours.name.as_bytes().to_vec(), theirs.name.as_bytes().to_vec());
            }
            Some(x) => {
                let at = x
                    .iter()
                    .zip(expected)
                    .position(|(p, q)| p != q)
                    .unwrap_or(x.len().min(expected.len()));
                differ.push(format!(
                    "{} ({:#x} bytes) differs from {} ({:#x} bytes) at byte {at:#x}",
                    ours.name,
                    x.len(),
                    theirs.name,
                    expected.len()
                ));
            }
            None => {
                differ.push(format!("{} has no data to compare with {}", ours.name, theirs.name))
            }
        }
    }
    Some((names, differ))
}

#[cfg(test)]
mod tests {
    use super::address_in_name;

    #[test]
    fn names_that_end_in_an_address_give_it() {
        assert_eq!(address_in_name("jumptable_8282F0F4"), Some(0x8282_f0f4));
        assert_eq!(address_in_name("fn_8282F0D0"), Some(0x8282_f0d0));
        assert_eq!(address_in_name("$LN10"), None);
        assert_eq!(address_in_name("lbl_short"), None);
    }
}
