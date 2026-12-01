use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, Result, anyhow, bail};
use regex::Regex;

use crate::diff::{self, Options};
use crate::lower;
use crate::manifest::{self, address_of};
use crate::project::Project;

pub struct Seeds {
    dir: PathBuf,
    by_address: HashMap<u64, (String, PathBuf)>,
}

impl Seeds {
    pub fn load(dir: &Path) -> Result<Seeds> {
        let index = dir.join("index.tsv");
        let text = std::fs::read_to_string(&index).with_context(|| {
            format!("reading {} (seeds must be a fast-decomp export directory)", index.display())
        })?;
        let mut lines = text.lines();
        let header: Vec<&str> = lines.next().unwrap_or("").split('\t').collect();
        let column = |name: &str| {
            header
                .iter()
                .position(|h| *h == name)
                .ok_or_else(|| anyhow!("index.tsv has no {name} column"))
        };
        let (address, file, c_name) = (column("address")?, column("file")?, column("c_name")?);
        let mut by_address = HashMap::new();
        for line in lines {
            let fields: Vec<&str> = line.split('\t').collect();
            let (Some(a), Some(f), Some(c)) =
                (fields.get(address), fields.get(file), fields.get(c_name))
            else {
                continue;
            };
            let Ok(a) = u64::from_str_radix(a.trim_start_matches("0x"), 16) else { continue };
            by_address.insert(a, (c.to_string(), dir.join(f)));
        }
        Ok(Seeds { dir: dir.to_path_buf(), by_address })
    }

    pub fn file_for(&self, target: &str) -> Option<&Path> {
        let (_, path) = self.by_address.get(&address_of(target)?)?;
        path.is_file().then_some(path.as_path())
    }
}

pub fn body(text: &str) -> &str {
    let start = text.find("*/").map_or(0, |i| i + 2);
    text[start..].trim_start_matches('\n')
}

pub fn signature(text: &str) -> Option<String> {
    let line = text.lines().find(|l| l.contains("signature:"))?;
    Some(line.split("signature:").nth(1)?.trim().to_string())
}

struct Global {
    address: u64,
    kind: String,
    array: bool,
}

struct Translator {
    names: HashMap<String, String>,
    by_address: HashMap<u64, String>,
    globals: HashMap<String, Global>,
    symbols: Vec<(u64, u64, String)>,
    header: Option<String>,
    prototypes: HashMap<String, String>,
    thunks: HashMap<String, Vec<String>>,
    strings: HashMap<String, Vec<u64>>,
    literals: HashMap<u64, String>,
    symbol_at: HashMap<String, u64>,
}

fn load_strings(file: &Path, out: &mut HashMap<String, Vec<u64>>) {
    let Ok(text) = std::fs::read_to_string(file) else { return };
    let mut lines = text.lines();
    let header: Vec<&str> = lines.next().unwrap_or("").split('\t').collect();
    let (Some(address), Some(literal)) =
        (header.iter().position(|h| *h == "address"), header.iter().position(|h| *h == "text"))
    else {
        return;
    };
    for line in lines {
        let fields: Vec<&str> = line.split('\t').collect();
        if let (Some(a), Some(t)) = (fields.get(address), fields.get(literal))
            && let Ok(a) = u64::from_str_radix(a.trim_start_matches("0x"), 16)
        {
            out.entry(t.to_string()).or_default().push(a);
        }
    }
}

fn references(obj: &Path) -> HashSet<String> {
    references_and_anchors(obj).0
}

fn references_and_anchors(obj: &Path) -> (HashSet<String>, HashSet<String>) {
    use object::{Object as _, ObjectSection as _, ObjectSymbol as _};
    let mut out = HashSet::new();
    let mut anchors = HashSet::new();
    let Ok(data) = std::fs::read(obj) else { return (out, anchors) };
    let Ok(file) = object::File::parse(&*data) else { return (out, anchors) };
    for section in file.sections() {
        let bytes = section.data().unwrap_or(&[]);
        for (offset, reloc) in section.relocations() {
            if let object::RelocationTarget::Symbol(i) = reloc.target()
                && let Ok(sym) = file.symbol_by_index(i)
                && let Ok(name) = sym.name()
            {
                let at = (offset & !3) as usize;
                if bytes.get(at).is_some_and(|b| b >> 2 == ADDI) {
                    anchors.insert(name.to_string());
                }
                out.insert(name.to_string());
            }
        }
    }
    (out, anchors)
}

const ADDI: u8 = 14;
const ANCHOR_REACH: i64 = 0x1000;

fn load_thunks(project: &Project, entries: &[manifest::Entry]) -> HashMap<String, Vec<String>> {
    let mut thunks: HashMap<String, Vec<String>> = HashMap::new();
    for e in entries.iter().filter(|e| e.size == 4) {
        let refs = references(&project.targets.join(format!("{}.obj", e.name)));
        if let [to] = refs.into_iter().collect::<Vec<_>>().as_slice() {
            thunks.entry(to.clone()).or_default().push(e.name.clone());
        }
    }
    thunks
}

static RECORD_POINTER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:struct|union) \w+ \*+").unwrap());

pub fn definition(text: &str) -> Option<&str> {
    let mut previous = None;
    for line in body(text).lines() {
        if line == "{" {
            return previous;
        }
        previous = Some(line);
    }
    None
}

fn prototype(text: &str, c_name: &str, target: &str) -> Option<String> {
    let line = definition(text)?;
    if !(line.contains("float") || line.contains("double")) || line.contains("...") {
        return None;
    }
    let line = RECORD_POINTER.replace_all(line, "void *");
    let at = line.find(&format!("{c_name}("))?;
    Some(format!("{}{target}{};", &line[..at], &line[at + c_name.len()..]))
}

fn load_prototypes(
    seeds: &Seeds,
    names: &HashMap<String, String>,
    jobs: usize,
) -> HashMap<String, String> {
    let files: Vec<_> = seeds.by_address.values().collect();
    let chunk = files.len().div_ceil(jobs.max(1)).max(1);
    let found = Mutex::new(HashMap::new());
    std::thread::scope(|scope| {
        for part in files.chunks(chunk) {
            let found = &found;
            scope.spawn(move || {
                let mut local = Vec::new();
                for (c_name, path) in part {
                    let Some(target) = names.get(c_name) else { continue };
                    let Ok(text) = std::fs::read_to_string(path) else { continue };
                    if let Some(p) = prototype(&text, c_name, target) {
                        local.push((target.clone(), p));
                    }
                }
                found.lock().unwrap().extend(local);
            });
        }
    });
    found.into_inner().unwrap()
}

fn load_globals(seeds: &Path) -> HashMap<String, Global> {
    let mut addresses = HashMap::new();
    if let Ok(text) = std::fs::read_to_string(seeds.join("globals.tsv")) {
        for line in text.lines().skip(1) {
            let mut parts = line.split('\t');
            if let (Some(a), Some(name)) = (parts.next(), parts.next())
                && let Ok(a) = u64::from_str_radix(a.trim_start_matches("0x"), 16)
            {
                addresses.insert(name.to_string(), a);
            }
        }
    }
    let mut globals = HashMap::new();
    let Ok(text) = std::fs::read_to_string(seeds.join("globals.h")) else { return globals };
    for line in text.lines() {
        let Some(decl) = line.strip_prefix("extern ") else { continue };
        let Some(decl) = decl.split(';').next() else { continue };
        let decl = decl.trim_start_matches("const ");
        let Some((kind, name)) = decl.rsplit_once(' ') else { continue };
        let (name, array) = match name.strip_suffix("[]") {
            Some(n) => (n, true),
            None => (name, false),
        };
        if let Some(&address) = addresses.get(name) {
            globals.insert(name.to_string(), Global { address, kind: kind.to_string(), array });
        }
    }
    globals
}

type DataSymbols = Vec<(u64, u64, String)>;

fn load_symbols(path: &Path) -> Result<(DataSymbols, HashMap<u64, String>)> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut out = Vec::new();
    let mut functions = HashMap::new();
    for line in text.lines() {
        let Some((name, rest)) = line.split_once(" = ") else { continue };
        let Some(at) = rest.split(':').nth(1).and_then(|a| a.split(';').next()) else { continue };
        let Ok(address) = u64::from_str_radix(at.trim_start_matches("0x"), 16) else { continue };
        if rest.contains("type:function") {
            functions.insert(address, name.trim().to_string());
            continue;
        }
        if !name.trim().chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        let size = rest
            .split_whitespace()
            .find_map(|w| w.strip_prefix("size:0x"))
            .and_then(|s| u64::from_str_radix(s, 16).ok())
            .unwrap_or(0);
        out.push((address, size, name.trim().to_string()));
    }
    out.sort();
    Ok((out, functions))
}

impl Translator {
    fn containing(&self, address: u64) -> Option<(u64, &str)> {
        let i = self.symbols.partition_point(|s| s.0 <= address).checked_sub(1)?;
        let (base, size, name) = &self.symbols[i];
        (address < base + size.max(&1)).then_some((*base, name.as_str()))
    }

    fn anchored<'a>(
        &'a self,
        address: u64,
        refs: &HashSet<String>,
        anchors: &'a HashSet<String>,
    ) -> Option<(i64, &'a str)> {
        let (base, symbol) = self.containing(address)?;
        let own = ((address - base) as i64, symbol);
        if anchors.is_empty() || refs.contains(symbol) {
            return Some(own);
        }
        let nearest = anchors
            .iter()
            .filter_map(|a| {
                let distance = address as i64 - *self.symbol_at.get(a)? as i64;
                (distance.abs() < ANCHOR_REACH).then_some((distance.abs(), distance, a.as_str()))
            })
            .min();
        Some(nearest.map_or(own, |(_, distance, a)| (distance, a)))
    }

    fn address_constant(
        &self,
        token: &str,
        own: &str,
        refs: &HashSet<String>,
        anchors: &HashSet<String>,
    ) -> Option<(String, Reference)> {
        let hex = token.strip_prefix("0x")?.trim_end_matches(['u', 'U', 'l', 'L']);
        let address = u64::from_str_radix(hex, 16).ok()?;
        if !(IMAGE_START..IMAGE_END).contains(&address) {
            return None;
        }
        if let Some(name) = self.by_address.get(&address) {
            let text = format!("(uint32_t){name}");
            if name == own {
                return Some((text, Reference::Own));
            }
            return Some((text, Reference::Function(name.clone())));
        }
        let (offset, symbol) = self.anchored(address, refs, anchors)?;
        let text = match offset {
            0 => format!("(uint32_t){symbol}"),
            offset if offset < 0 => format!("(uint32_t)({symbol} - {:#x})", -offset),
            offset => format!("(uint32_t)({symbol} + {offset:#x})"),
        };
        Some((text, Reference::Data(symbol.to_string())))
    }

    fn string_label(&self, literal: &str, refs: &HashSet<String>) -> Option<(String, String)> {
        let mut found: Option<(String, u64)> = None;
        for &address in self.strings.get(literal)? {
            let Some((base, symbol)) = self.containing(address) else { continue };
            if !symbol.starts_with("lbl_") || !refs.contains(symbol) {
                continue;
            }
            match &found {
                Some((s, off)) if (s.as_str(), *off) != (symbol, address - base) => return None,
                _ => found = Some((symbol.to_string(), address - base)),
            }
        }
        let (symbol, offset) = found?;
        let text = match offset {
            0 => format!("(char *){symbol}"),
            offset => format!("(char *)({symbol} + {offset:#x})"),
        };
        Some((text, symbol))
    }

    fn literal_at(&self, token: &str, refs: &HashSet<String>) -> Option<String> {
        let hex = token.strip_prefix("0x")?.trim_end_matches(['u', 'U', 'l', 'L']);
        let text = self.literals.get(&u64::from_str_radix(hex, 16).ok()?)?;
        if !refs.iter().any(|r| r.starts_with("??_C@")) {
            return None;
        }
        let address = u64::from_str_radix(hex, 16).ok()?;
        if self.containing(address).is_some_and(|(_, symbol)| refs.contains(symbol)) {
            return None;
        }
        Some(format!("(uint32_t){text}"))
    }

    fn callee<'a>(&'a self, target: &'a str, refs: &HashSet<String>) -> &'a str {
        if refs.is_empty() || refs.contains(target) {
            return target;
        }
        self.thunks
            .get(target)
            .and_then(|list| list.iter().find(|t| refs.contains(*t)))
            .map_or(target, String::as_str)
    }

    fn translate(
        &self,
        text: &str,
        own: &str,
        refs: &HashSet<String>,
        anchors: &HashSet<String>,
    ) -> Translated {
        let lowered = lower::lower_equalities(body(text));
        let source = lowered.as_str();
        let mut out = String::with_capacity(source.len());
        let mut used = BTreeSet::new();
        let mut called = BTreeSet::new();
        let mut addressed = BTreeSet::new();
        let mut bases = BTreeSet::new();
        let bytes = source.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let c = bytes[i];
            if c == b'/' && bytes.get(i + 1) == Some(&b'/') {
                let start = i;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                out.push_str(&source[start..i]);
            } else if c == b'/' && bytes.get(i + 1) == Some(&b'*') {
                let start = i;
                i = source[i + 2..].find("*/").map_or(bytes.len(), |e| i + 2 + e + 2);
                out.push_str(&source[start..i]);
            } else if c == b'"' || c == b'\'' {
                let start = i;
                i += 1;
                while i < bytes.len() && bytes[i] != c {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
                i = (i + 1).min(bytes.len());
                match self.string_label(&source[start..i], refs).filter(|_| c == b'"') {
                    Some((text, symbol)) => {
                        bases.insert(symbol);
                        out.push_str(&text);
                    }
                    None => out.push_str(&source[start..i]),
                }
            } else if c.is_ascii_alphabetic() || c == b'_' {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = &source[start..i];
                let by_address = || {
                    let hex = word.strip_prefix("sub_")?;
                    self.by_address.get(&u64::from_str_radix(hex, 16).ok()?)
                };
                if let Some(target) = self.names.get(word).or_else(by_address) {
                    let target = self.callee(target, refs);
                    if target != own && self.prototypes.contains_key(target) {
                        called.insert(target.to_string());
                    } else if target != own && bytes.get(i) != Some(&b'(') {
                        addressed.insert(target.to_string());
                    }
                    out.push_str(target);
                } else {
                    if self.globals.contains_key(word) {
                        used.insert(word.to_string());
                    }
                    out.push_str(word);
                }
            } else if c.is_ascii_digit() {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let token = &source[start..i];
                if let Some(text) = self.literal_at(token, refs) {
                    out.push_str(&text);
                    continue;
                }
                match self.address_constant(token, own, refs, anchors) {
                    Some((text, Reference::Data(symbol))) => {
                        bases.insert(symbol);
                        out.push_str(&text);
                    }
                    Some((text, Reference::Function(name))) => {
                        if self.prototypes.contains_key(&name) {
                            called.insert(name);
                        } else {
                            addressed.insert(name);
                        }
                        out.push_str(&text);
                    }
                    Some((text, Reference::Own)) => out.push_str(&text),
                    None => out.push_str(token),
                }
            } else {
                let start = i;
                i += 1;
                while i < bytes.len()
                    && !bytes[i].is_ascii_alphanumeric()
                    && bytes[i] != b'_'
                    && bytes[i] != b'"'
                    && bytes[i] != b'\''
                    && bytes[i] != b'/'
                {
                    i += 1;
                }
                out.push_str(&source[start..i]);
            }
        }
        let mut head = String::new();
        if let Some(header) = &self.header {
            let _ = writeln!(head, "#include \"{header}\"");
        }
        let mut defines = String::new();
        for name in &used {
            let global = &self.globals[name];
            match self.anchored(global.address, refs, anchors).filter(|_| !self.symbols.is_empty())
            {
                Some((offset, symbol)) => {
                    bases.insert(symbol.to_string());
                    let at = match offset {
                        offset if offset < 0 => format!("{symbol} - {:#x}", -offset),
                        offset => format!("{symbol} + {offset:#x}"),
                    };
                    let kind = &global.kind;
                    if global.array {
                        let _ = writeln!(defines, "#define {name} (*({kind} (*)[1])({at}))");
                    } else {
                        let _ = writeln!(defines, "#define {name} (*({kind} *)({at}))");
                    }
                }
                None => {
                    let suffix = if global.array { "[]" } else { "" };
                    let _ = writeln!(defines, "extern {} {name}{suffix};", global.kind);
                }
            }
        }
        for symbol in &bases {
            let _ = writeln!(head, "extern unsigned char {symbol}[];");
        }
        for name in addressed.difference(&called) {
            let _ = writeln!(head, "int {name}();");
        }
        head.push_str(&defines);
        let mut prototypes = String::new();
        for name in &called {
            let _ = writeln!(prototypes, "{}", self.prototypes[name]);
        }
        Translated { head, prototypes, body: out }
    }
}

const IMAGE_START: u64 = 0x8000_0000;
const IMAGE_END: u64 = 0x1_0000_0000;

enum Reference {
    Data(String),
    Function(String),
    Own,
}

struct Translated {
    head: String,
    prototypes: String,
    body: String,
}

impl Translated {
    fn text(&self, transforms: &[String]) -> Result<String> {
        let with_prototypes = transforms.iter().any(|t| t == "prototypes");
        let rest: Vec<String> =
            transforms.iter().filter(|t| *t != "prototypes" && *t != "tu").cloned().collect();
        let mut text = self.head.clone();
        if with_prototypes {
            text.push_str(&self.prototypes);
        }
        text.push_str(&self.body);
        lower::apply(&lower::lower(&text), &rest)
    }
}

static CALLED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(fn_[0-9A-F]{8})\(").unwrap());
static INCLUDED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)^#include "(?:[\w./]*/)?(fn_[0-9A-F]{8})\.c""#).unwrap());

fn same_tu(text: &str, own: &str, dir: &Path) -> String {
    let mut called: Vec<String> =
        CALLED.captures_iter(text).map(|c| c[1].to_string()).filter(|n| n != own).collect();
    called.sort();
    called.dedup();
    let mut covered = BTreeSet::new();
    let mut direct = Vec::new();
    for name in &called {
        let Ok(source) = std::fs::read_to_string(dir.join(format!("{name}.c"))) else { continue };
        if source.trim_start().starts_with("#include \"fn_") {
            continue;
        }
        covered.extend(INCLUDED.captures_iter(&source).map(|c| c[1].to_string()));
        direct.push(name.clone());
    }
    direct.retain(|n| !covered.contains(n));
    if direct.is_empty() || covered.contains(own) {
        return text.to_string();
    }
    covered.extend(direct.iter().cloned());
    let mut head = String::new();
    for name in &direct {
        let _ = write!(
            head,
            "#pragma auto_inline(off)\n#include \"{name}.c\"\n#pragma auto_inline(on)\n"
        );
    }
    let mut out = String::with_capacity(text.len() + head.len());
    let mut placed = false;
    for line in text.split_inclusive('\n') {
        let prototype = !line.starts_with([' ', '\t'])
            && line.trim_end().ends_with(");")
            && CALLED.captures_iter(line).any(|c| covered.contains(&c[1]));
        if prototype {
            continue;
        }
        out.push_str(line);
        if !placed && line.starts_with("#include") {
            out.push_str(&head);
            placed = true;
        }
    }
    if placed { out } else { head + &out }
}

pub fn run(project: &Project, args: &[String]) -> Result<i32> {
    let mut jobs = std::thread::available_parallelism().map_or(8, |n| n.get());
    let mut limit = usize::MAX;
    let mut seeds_dir = project.seeds.clone();
    let mut resume_from = None;
    let mut from = HashMap::new();
    let mut only: Option<std::collections::HashSet<String>> = None;
    let mut moves = project.seed_moves.clone();
    let mut i = 0;
    while i < args.len() {
        let value = args.get(i + 1).ok_or_else(|| anyhow!("{} needs a value", args[i]))?;
        match args[i].as_str() {
            "--jobs" => jobs = value.parse()?,
            "--limit" => limit = value.parse()?,
            "--seeds" => seeds_dir = Some(PathBuf::from(value)),
            "--resume" => resume_from = Some(PathBuf::from(value)),
            "--from" => ready_sources(Path::new(value), &mut from)?,
            "--only" => {
                let text =
                    std::fs::read_to_string(value).with_context(|| format!("reading {value}"))?;
                only = Some(text.split_whitespace().map(String::from).collect());
            }
            "--moves" => {
                moves = value.split(',').filter(|m| !m.is_empty()).map(String::from).collect()
            }
            other => bail!("unknown option {other}"),
        }
        i += 2;
    }
    let seeds_dir = seeds_dir
        .ok_or_else(|| anyhow!("objfast.json: \"seeds\" must name a fast-decomp export"))?;
    let seeds = Seeds::load(&seeds_dir)?;
    let mut entries: Vec<_> =
        manifest::read(&project.targets)?.into_iter().filter(|e| e.function).collect();
    entries.sort_by(|a, b| a.size.cmp(&b.size).then_with(|| a.name.cmp(&b.name)));
    let (symbols, functions) = match &project.symbols {
        Some(path) => load_symbols(path)?,
        None => (Vec::new(), HashMap::new()),
    };
    let mut by_address = functions.clone();
    for e in &entries {
        if let Some(a) = address_of(&e.name) {
            by_address.insert(a, e.name.clone());
        }
    }
    let mut names = HashMap::new();
    for (address, (c_name, _)) in &seeds.by_address {
        if let Some(target) = functions.get(address) {
            names.insert(c_name.clone(), target.clone());
        }
    }
    for e in &entries {
        if let Some((c_name, _)) = address_of(&e.name).and_then(|a| seeds.by_address.get(&a)) {
            names.insert(c_name.clone(), e.name.clone());
        }
    }
    let wants_prototypes = project.seed_variants.iter().flatten().any(|t| t == "prototypes");
    let prototypes =
        if wants_prototypes { load_prototypes(&seeds, &names, jobs) } else { HashMap::new() };
    let mut strings = HashMap::new();
    load_strings(&seeds.dir.join("strings.tsv"), &mut strings);
    if let Some(file) = &project.seed_strings {
        load_strings(file, &mut strings);
    }
    let symbol_at = symbols.iter().map(|(address, _, name)| (name.clone(), *address)).collect();
    let translator = Translator {
        names,
        by_address,
        globals: load_globals(&seeds.dir),
        symbols,
        header: project.seed_header.clone(),
        prototypes,
        thunks: load_thunks(project, &entries),
        literals: strings
            .iter()
            .filter(|(text, _)| text.is_ascii())
            .flat_map(|(text, list)| list.iter().map(move |a| (*a, text.clone())))
            .collect(),
        strings,
        symbol_at,
    };
    std::fs::create_dir_all(&project.seed_work)?;
    for (dir, _) in &project.variants {
        std::fs::create_dir_all(dir)?;
    }
    let todo: Vec<_> = entries
        .iter()
        .filter(|e| project.matched_source(&e.name).is_none())
        .filter(|e| from.is_empty() || from.contains_key(&e.name))
        .filter(|e| only.as_ref().is_none_or(|names| names.contains(&e.name)))
        .take(limit)
        .collect();
    let resume = match &resume_from {
        Some(path) => load_resume(project, path)?,
        None => HashMap::new(),
    };
    let idle = AtomicUsize::new(0);
    let workers = jobs.max(1);
    let plan = Plan { moves: &moves, resume: &resume, from: &from, idle: &idle, workers };
    let next = AtomicUsize::new(0);
    let results = Mutex::new(Vec::with_capacity(todo.len()));
    std::thread::scope(|scope| -> Result<()> {
        let mut handles = Vec::new();
        for worker in 0..workers {
            let (next, results, todo, translator, seeds, plan) =
                (&next, &results, &todo, &translator, &seeds, &plan);
            handles.push(scope.spawn(move || -> Result<()> {
                let size = |start: usize| ((todo.len() - start) / (2 * workers)).clamp(1, BATCH);
                loop {
                    let claimed =
                        next.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |start| {
                            (start < todo.len()).then(|| start + size(start))
                        });
                    let Ok(start) = claimed else {
                        plan.idle.fetch_add(1, Ordering::Relaxed);
                        return Ok(());
                    };
                    let chunk = &todo[start..start + size(start)];
                    let rows = seed_batch(project, translator, seeds, chunk, worker, plan)?;
                    results.lock().unwrap().extend(rows);
                }
            }));
        }
        for h in handles {
            h.join().map_err(|_| anyhow!("a seed worker panicked"))??;
        }
        Ok(())
    })?;
    let mut results = results.into_inner().unwrap();
    let old = std::fs::read_to_string(project.seed_work.join("results.tsv")).unwrap_or_default();
    let mut earlier: HashMap<&str, (&str, &str)> = HashMap::new();
    for line in old.lines() {
        let mut cols = line.splitn(3, '\t');
        if let (Some(name), Some(status)) = (cols.next(), cols.next()) {
            earlier.insert(name, (status, cols.next().unwrap_or("")));
        }
    }
    let mut kept = String::new();
    let done: HashSet<String> = results.iter().map(|(name, _, _)| name.clone()).collect();
    for line in old.lines() {
        let mut cols = line.split('\t');
        let (name, status) = (cols.next().unwrap_or(""), cols.next().unwrap_or(""));
        let stale = status != "match" && project.matched_source(name).is_some();
        if !done.contains(name) && !stale {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    for (name, status, info) in results.iter_mut() {
        if let Some((was, was_info)) =
            earlier.get(name.as_str()).filter(|(was, _)| *was != "noseed")
        {
            if *status == "noseed" {
                *status = STATUSES.iter().find(|s| *s == was).copied().unwrap_or("diff");
                *info = was_info.to_string();
            }
        }
    }
    results.sort();
    let mut tsv = String::new();
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for (name, status, info) in &results {
        *counts.entry(status).or_default() += 1;
        let _ = writeln!(tsv, "{name}\t{status}\t{info}");
    }
    kept.push_str(&tsv);
    std::fs::write(project.seed_work.join("results.tsv"), kept)?;
    let summary: Vec<String> = counts.iter().map(|(k, v)| format!("{k} {v}")).collect();
    crate::emit(&format!(
        "{} functions tried: {}; matched sources in {}, attempts in {}\n",
        results.len(),
        summary.join(", "),
        project.matched.display(),
        project.seed_work.display()
    ));
    Ok(0)
}

const BATCH: usize = 32;
const PER_COMPILE: usize = 96;

struct Best {
    percent: f32,
    transforms: Vec<String>,
    flags: usize,
    text: String,
}

struct Job<'a> {
    name: &'a str,
    size: u64,
    translated: Translated,
    tried: HashSet<(usize, String)>,
    best: Option<Best>,
    first_error: Option<String>,
    matched: Option<String>,
}

struct Attempt {
    job: usize,
    transforms: Vec<String>,
}

struct Batch<'p> {
    project: &'p Project,
    worker: usize,
    work: PathBuf,
    idle: &'p AtomicUsize,
    workers: usize,
}

impl Batch<'_> {
    fn run(&self, jobs: &mut [Job<'_>], attempts: Vec<Attempt>, flags: usize) -> Result<bool> {
        let project = self.project;
        let (dir, flag_list) = &project.variants[flags];
        let mut queued: Vec<(usize, Vec<String>, String)> = Vec::new();
        for a in attempts {
            let job = &mut jobs[a.job];
            if job.matched.is_some() {
                continue;
            }
            let mut text = job.translated.text(&a.transforms)?;
            if a.transforms.iter().any(|t| t == "tu") {
                text = same_tu(&text, job.name, dir);
            }
            if !job.tried.insert((flags, text.clone())) {
                continue;
            }
            queued.push((a.job, a.transforms, text));
        }
        if queued.is_empty() {
            return Ok(false);
        }
        let src_dir = self.work.join("try");
        std::fs::create_dir_all(&src_dir)?;
        let mut srcs = Vec::with_capacity(queued.len());
        for (k, (j, _, text)) in queued.iter().enumerate() {
            let src = src_dir.join(format!("{}_{k}.c", jobs[*j].name));
            std::fs::write(&src, text)?;
            srcs.push(src);
        }
        let mut used_flags = flag_list.clone();
        if queued.iter().any(|(_, t, _)| t.iter().any(|x| x == "tu"))
            && let Ok(rel) = dir.strip_prefix(&project.root)
        {
            used_flags.push(format!("/I{}", rel.display()));
        }
        let objs = self.compile_spread(&srcs, &used_flags)?;
        let quiet = Options { context: None, json: false };
        let mut improved = false;
        for (((j, transforms, text), obj), src) in queued.into_iter().zip(objs).zip(&srcs) {
            let _ = std::fs::remove_file(src);
            let job = &mut jobs[j];
            let obj = match obj {
                Ok(obj) => obj,
                Err(log) => {
                    job.first_error.get_or_insert(log);
                    continue;
                }
            };
            if job.matched.is_some() {
                let _ = std::fs::remove_file(&obj);
                continue;
            }
            let target = project.targets.join(format!("{}.obj", job.name));
            let result = diff::diff(&target, &obj, job.name, None, &quiet);
            let _ = std::fs::remove_file(&obj);
            let result = match result {
                Ok(result) => result,
                Err(error) => {
                    job.first_error.get_or_insert(format!("{error:#}"));
                    continue;
                }
            };
            let label = format!("{}\t{}", flag_list.join(" "), lower::label(&transforms));
            if result.exact {
                std::fs::write(dir.join(format!("{}.c", job.name)), &text)?;
                job.matched = Some(format!("100.00\t{label}"));
                improved = true;
            } else if job.best.as_ref().is_none_or(|b| result.percent > b.percent) {
                job.best = Some(Best { percent: result.percent, transforms, flags, text });
                improved = true;
            }
        }
        Ok(improved)
    }

    fn compile_spread(
        &self,
        srcs: &[PathBuf],
        flags: &[String],
    ) -> Result<Vec<std::result::Result<PathBuf, String>>> {
        let threads = (1 + self.idle.load(Ordering::Relaxed)).min(srcs.len()).max(1);
        let parts = srcs.len().div_ceil(PER_COMPILE).max(threads);
        let chunks: Vec<&[PathBuf]> = srcs.chunks(srcs.len().div_ceil(parts)).collect();
        let out = self.work.join("obj");
        let mut objs = vec![Vec::new(); chunks.len()];
        std::thread::scope(|scope| -> Result<()> {
            let handles: Vec<_> = (0..threads)
                .map(|t| {
                    let (chunks, out) = (&chunks, &out);
                    scope.spawn(move || -> Result<Vec<(usize, Vec<_>)>> {
                        let id = self.worker + t * self.workers;
                        let mut done = Vec::new();
                        for (c, chunk) in chunks.iter().enumerate().skip(t).step_by(threads) {
                            done.push((c, self.project.compile_many(chunk, out, id, flags)?));
                        }
                        Ok(done)
                    })
                })
                .collect();
            for h in handles {
                for (c, r) in h.join().map_err(|_| anyhow!("a compile thread panicked"))?? {
                    objs[c] = r;
                }
            }
            Ok(())
        })?;
        Ok(objs.into_iter().flatten().collect())
    }
}

struct Plan<'a> {
    moves: &'a [String],
    resume: &'a HashMap<String, (usize, Vec<String>)>,
    from: &'a HashMap<String, PathBuf>,
    idle: &'a AtomicUsize,
    workers: usize,
}

fn ready_sources(dir: &Path, out: &mut HashMap<String, PathBuf>) -> Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let path = entry?.path();
        if path.is_dir() {
            ready_sources(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "c")
            && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
        {
            out.insert(stem.to_string(), path);
        }
    }
    Ok(())
}

fn load_resume(project: &Project, path: &Path) -> Result<HashMap<String, (usize, Vec<String>)>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut out = HashMap::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        let [name, "diff", _, flags, label] = cols.as_slice() else { continue };
        let Some(index) = project.variants.iter().position(|(_, list)| list.join(" ") == *flags)
        else {
            continue;
        };
        let transforms = if *label == "as-is" {
            Vec::new()
        } else {
            label.split('+').map(String::from).collect()
        };
        out.insert(name.to_string(), (index, transforms));
    }
    Ok(out)
}

const STATUSES: [&str; 4] = ["match", "diff", "error", "noseed"];

fn seed_batch(
    project: &Project,
    translator: &Translator,
    seeds: &Seeds,
    chunk: &[&manifest::Entry],
    worker: usize,
    plan: &Plan<'_>,
) -> Result<Vec<(String, &'static str, String)>> {
    let mut rows = Vec::new();
    let mut jobs = Vec::new();
    for entry in chunk {
        let name = entry.name.as_str();
        let translated = if let Some(ready) = plan.from.get(name) {
            Translated {
                head: std::fs::read_to_string(ready)?,
                prototypes: String::new(),
                body: String::new(),
            }
        } else {
            let Some(path) = seeds.file_for(name) else {
                rows.push((name.to_string(), "noseed", String::new()));
                continue;
            };
            let (refs, anchors) =
                references_and_anchors(&project.targets.join(format!("{name}.obj")));
            translator.translate(&std::fs::read_to_string(path)?, name, &refs, &anchors)
        };
        jobs.push(Job {
            name,
            size: entry.size,
            translated,
            tried: HashSet::new(),
            best: None,
            first_error: None,
            matched: None,
        });
    }
    let batch = Batch {
        project,
        worker,
        work: project.seed_work.join(format!(".batch-{worker}")),
        idle: plan.idle,
        workers: plan.workers,
    };
    let mut first: BTreeMap<usize, Vec<Attempt>> = BTreeMap::new();
    for (job, j) in jobs.iter().enumerate() {
        let resumed = plan.resume.get(j.name).map(|(_, transforms)| transforms);
        for flags in 0..project.variants.len() {
            let starts = project.seed_variants.iter().chain(resumed);
            let mut seen = HashSet::new();
            for transforms in starts.filter(|t| seen.insert(*t)) {
                first
                    .entry(flags)
                    .or_default()
                    .push(Attempt { job, transforms: transforms.clone() });
            }
        }
    }
    for (flags, attempts) in first {
        batch.run(&mut jobs, attempts, flags)?;
    }
    let mut climbing: Vec<bool> = jobs
        .iter()
        .map(|job| {
            job.size <= project.seed_climb_bytes
                || job.best.as_ref().is_some_and(|b| b.percent >= project.seed_climb_percent)
        })
        .collect();
    for round in 0..project.seed_rounds {
        let round_moves = if round == 0 { plan.moves } else { project.seed_moves.as_slice() };
        let mut by_flags: BTreeMap<usize, Vec<Attempt>> = BTreeMap::new();
        for (j, job) in jobs.iter().enumerate() {
            let Some(best) = job.best.as_ref().filter(|_| job.matched.is_none() && climbing[j])
            else {
                continue;
            };
            for other in (0..project.variants.len()).filter(|f| *f != best.flags) {
                let transforms = best.transforms.clone();
                by_flags.entry(other).or_default().push(Attempt { job: j, transforms });
            }
            let mut moves: Vec<String> = Vec::new();
            for m in round_moves {
                if m == "sites" {
                    if best.percent >= project.seed_site_min {
                        moves.extend(
                            lower::sites(&best.text).into_iter().take(project.seed_site_limit),
                        );
                    }
                } else if m == "fpad" {
                    moves.extend(lower::float_tail_moves(&best.text));
                } else if m == "remat" {
                    moves.extend(lower::remat_moves(&best.text));
                } else if m == "lift" {
                    moves.extend(lower::lift_moves(&best.text));
                } else if m == "wide64" {
                    moves.extend(lower::wide64_moves(&best.text));
                } else if m == "sbit" {
                    moves.extend(lower::sign_bit_moves(&best.text));
                } else if m == "subcmp" {
                    moves.extend(lower::sub_compare_moves(&best.text));
                } else if m == "early" {
                    moves.extend(crate::idioms::early_moves(&best.text));
                } else if m == "unalias" {
                    moves.extend(crate::idioms::unalias_moves(&best.text));
                } else if m == "hcall" {
                    moves.extend(lower::nested_call_moves(&best.text));
                } else if m == "vre" {
                    moves.extend(crate::idioms::reread_moves(&best.text));
                } else if m == "sret" {
                    moves.extend(crate::idioms::struct_out_moves(&best.text));
                } else if m == "nullofs" {
                    moves.extend(crate::idioms::offset_null_moves(&best.text));
                } else if m == "recv" {
                    moves.extend(crate::idioms::recv_moves(&best.text));
                    moves.extend(crate::idioms::reread_moves(&best.text));
                    moves.extend(crate::idioms::struct_out_moves(&best.text));
                    moves.extend(crate::idioms::offset_null_moves(&best.text));
                    moves.extend(lower::nested_call_moves(&best.text));
                } else if m == "idioms" {
                    moves.extend(
                        [
                            "undef32",
                            "sgn",
                            "mod",
                            "forbreak",
                            "outr3",
                            "outr3i",
                            "ctorret",
                            "ctorsplit",
                        ]
                        .map(String::from),
                    );
                    moves.extend(crate::idioms::early_moves(&best.text));
                    moves.extend(crate::idioms::unalias_moves(&best.text));
                    moves.extend(crate::idioms::recv_moves(&best.text));
                } else if m == "order" {
                    if best.percent >= project.seed_site_min {
                        moves.extend(
                            lower::order_sites(&best.text)
                                .into_iter()
                                .take(project.seed_move_limit),
                        );
                    }
                } else {
                    moves.push(m.clone());
                }
            }
            for m in moves {
                if best.transforms.contains(&m) {
                    continue;
                }
                let mut transforms = best.transforms.clone();
                transforms.push(m);
                by_flags.entry(best.flags).or_default().push(Attempt { job: j, transforms });
            }
        }
        if by_flags.is_empty() {
            break;
        }
        let before: Vec<Option<f32>> =
            jobs.iter().map(|j| j.best.as_ref().map(|b| b.percent)).collect();
        for (flags, attempts) in by_flags {
            batch.run(&mut jobs, attempts, flags)?;
        }
        for (j, job) in jobs.iter().enumerate() {
            climbing[j] =
                job.matched.is_none() && job.best.as_ref().map(|b| b.percent) != before[j];
        }
    }
    for job in jobs {
        let src = project.seed_work.join(format!("{}.c", job.name));
        let err = project.seed_work.join(format!("{}.err", job.name));
        if let Some(info) = job.matched {
            let _ = std::fs::remove_file(&err);
            rows.push((job.name.to_string(), "match", info));
        } else if let Some(best) = job.best {
            std::fs::write(&src, &best.text)?;
            let _ = std::fs::remove_file(&err);
            let flags = project.variants[best.flags].1.join(" ");
            let label = lower::label(&best.transforms);
            rows.push((
                job.name.to_string(),
                "diff",
                format!("{:.2}\t{flags}\t{label}", best.percent),
            ));
        } else {
            std::fs::write(&src, job.translated.text(&[])?)?;
            std::fs::write(&err, job.first_error.unwrap_or_default())?;
            rows.push((job.name.to_string(), "error", String::new()));
        }
    }
    Ok(rows)
}

pub fn load_for(project: &Project) -> Option<Seeds> {
    Seeds::load(project.seeds.as_ref()?).ok()
}
