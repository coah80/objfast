use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, Result, anyhow, bail};

use crate::diff::{self, Options};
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

    fn translate(&self, text: &str) -> String {
        let source = body(text);
        let mut out = String::with_capacity(source.len());
        let mut used = BTreeSet::new();
        let bytes = source.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let c = bytes[i];
            if c == b'"' || c == b'\'' {
                let start = i;
                i += 1;
                while i < bytes.len() && bytes[i] != c {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
                i = (i + 1).min(bytes.len());
                out.push_str(&source[start..i]);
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
                    out.push_str(target);
                } else {
                    if self.globals.contains_key(word) {
                        used.insert(word.to_string());
                    }
                    out.push_str(word);
                }
            } else {
                let start = i;
                i += 1;
                while i < bytes.len()
                    && !bytes[i].is_ascii_alphanumeric()
                    && bytes[i] != b'_'
                    && bytes[i] != b'"'
                    && bytes[i] != b'\''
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
        let mut bases = BTreeMap::new();
        let mut defines = String::new();
        for name in &used {
            let global = &self.globals[name];
            match self.containing(global.address).filter(|_| !self.symbols.is_empty()) {
                Some((base, symbol)) => {
                    bases.insert(symbol.to_string(), ());
                    let offset = global.address - base;
                    let kind = &global.kind;
                    if global.array {
                        let _ = writeln!(
                            defines,
                            "#define {name} (({kind} *)({symbol} + {offset:#x}))"
                        );
                    } else {
                        let _ = writeln!(
                            defines,
                            "#define {name} (*({kind} *)({symbol} + {offset:#x}))"
                        );
                    }
                }
                None => {
                    let suffix = if global.array { "[]" } else { "" };
                    let _ = writeln!(defines, "extern {} {name}{suffix};", global.kind);
                }
            }
        }
        for symbol in bases.keys() {
            let _ = writeln!(head, "extern unsigned char {symbol}[];");
        }
        head.push_str(&defines);
        head.push_str(&out);
        head
    }
}

pub fn run(project: &Project, args: &[String]) -> Result<i32> {
    let mut jobs = std::thread::available_parallelism().map_or(8, |n| n.get());
    let mut limit = usize::MAX;
    let mut i = 0;
    while i < args.len() {
        let value = args.get(i + 1).ok_or_else(|| anyhow!("{} needs a value", args[i]))?;
        match args[i].as_str() {
            "--jobs" => jobs = value.parse()?,
            "--limit" => limit = value.parse()?,
            other => bail!("unknown option {other}"),
        }
        i += 2;
    }
    let seeds_dir = project
        .seeds
        .as_ref()
        .ok_or_else(|| anyhow!("objfast.json: \"seeds\" must name a fast-decomp export"))?;
    let seeds = Seeds::load(seeds_dir)?;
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
    let translator = Translator {
        names,
        by_address,
        globals: load_globals(&seeds.dir),
        symbols,
        header: project.seed_header.clone(),
    };
    std::fs::create_dir_all(&project.seed_work)?;
    std::fs::create_dir_all(&project.matched)?;
    let todo: Vec<_> = entries
        .iter()
        .filter(|e| !project.matched.join(format!("{}.c", e.name)).is_file())
        .take(limit)
        .collect();
    let next = AtomicUsize::new(0);
    let results = Mutex::new(Vec::with_capacity(todo.len()));
    let quiet = Options { context: None, json: false };
    std::thread::scope(|scope| {
        for worker in 0..jobs.max(1) {
            let (next, results, todo, translator, seeds, quiet) =
                (&next, &results, &todo, &translator, &seeds, &quiet);
            scope.spawn(move || {
                loop {
                    let k = next.fetch_add(1, Ordering::Relaxed);
                    let Some(entry) = todo.get(k) else { break };
                    let name = &entry.name;
                    let outcome = (|| -> Result<(&'static str, String)> {
                        let Some(path) = seeds.file_for(name) else {
                            return Ok(("noseed", String::new()));
                        };
                        let src = project.seed_work.join(format!("{name}.c"));
                        let text = translator.translate(&std::fs::read_to_string(path)?);
                        std::fs::write(&src, &text)?;
                        let obj = match project.compile(&src, worker)? {
                            Ok(obj) => obj,
                            Err(log) => {
                                std::fs::write(
                                    project.seed_work.join(format!("{name}.err")),
                                    &log,
                                )?;
                                return Ok(("error", String::new()));
                            }
                        };
                        let target = project.targets.join(format!("{name}.obj"));
                        let result = diff::diff(&target, &obj, name, None, quiet);
                        let _ = std::fs::remove_file(&obj);
                        let result = result?;
                        if result.exact {
                            std::fs::write(project.matched.join(format!("{name}.c")), &text)?;
                            return Ok(("match", "100.00".into()));
                        }
                        Ok(("diff", format!("{:.2}", result.percent)))
                    })();
                    let row = match outcome {
                        Ok((status, percent)) => (name.clone(), status, percent),
                        Err(e) => (name.clone(), "error", format!("{e:#}")),
                    };
                    results.lock().unwrap().push(row);
                }
            });
        }
    });
    let mut results = results.into_inner().unwrap();
    results.sort();
    let mut tsv = String::new();
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for (name, status, info) in &results {
        *counts.entry(status).or_default() += 1;
        let _ = writeln!(tsv, "{name}\t{status}\t{info}");
    }
    std::fs::write(project.seed_work.join("results.tsv"), tsv)?;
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

pub fn load_for(project: &Project) -> Option<Seeds> {
    Seeds::load(project.seeds.as_ref()?).ok()
}
