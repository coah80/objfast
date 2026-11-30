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
    section: i16,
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
        let section = u16_at(d, at + 12)? as i16;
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
    let _ = resolve(&mut out, symbol);
    out
}

fn resolve(d: &mut [u8], symbol: &str) -> Option<()> {
    let h = header(d)?;
    let syms = symbols(d, &h)?;
    let function = syms.iter().flatten().find(|s| s.name == symbol)?;
    let base = address_in_name(symbol)?;
    let number = usize::try_from(function.section).ok().filter(|&n| n >= 1 && n <= h.sections)?;
    let s = section(d, &h, number)?;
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
