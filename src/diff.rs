use std::cmp::Ordering;
use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use objdiff_core::diff::display::{DiffText, display_row};
use objdiff_core::diff::{
    DiffObjConfig, DiffSide, InstructionDiffKind, InstructionDiffRow, MappingConfig, diff_objs,
};
use objdiff_core::obj::{Object, read};

pub struct Options {
    pub context: Option<usize>,
    pub json: bool,
}

pub struct Outcome {
    pub exact: bool,
    pub percent: f32,
    pub text: String,
}

fn config() -> DiffObjConfig {
    DiffObjConfig::default()
}

fn render(obj: &Object, symbol: usize, row: &InstructionDiffRow, config: &DiffObjConfig) -> String {
    let mut out = String::new();
    let _ = display_row(obj, symbol, row, config, |segment| {
        match segment.text {
            DiffText::Basic(text) => out.push_str(text),
            DiffText::Line(_) | DiffText::Address(_) | DiffText::Eol => {}
            DiffText::Opcode(mnemonic, _) => {
                out.push_str(mnemonic);
                out.push(' ');
            }
            DiffText::Argument(arg) => out.push_str(&arg.to_string()),
            DiffText::BranchDest(addr) => {
                let _ = write!(out, "{addr:x}");
            }
            DiffText::BranchArrow(_) => out.push_str(" ~> "),
            DiffText::Symbol(sym) => out.push_str(sym.demangled_name.as_ref().unwrap_or(&sym.name)),
            DiffText::Addend(addend) => match addend.cmp(&0) {
                Ordering::Greater => {
                    let _ = write!(out, "+{addend:#x}");
                }
                Ordering::Less => {
                    let _ = write!(out, "-{:#x}", -addend);
                }
                Ordering::Equal => {}
            },
            DiffText::Spacing(_) => out.push(' '),
        }
        Ok(())
    });
    out.trim_end().to_string()
}

fn marker(kind: InstructionDiffKind) -> char {
    match kind {
        InstructionDiffKind::None => ' ',
        InstructionDiffKind::OpMismatch => '|',
        InstructionDiffKind::ArgMismatch => '~',
        InstructionDiffKind::Replace => 'r',
        InstructionDiffKind::Delete => '-',
        InstructionDiffKind::Insert => '+',
    }
}

thread_local! {
    static FOLDING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn folds(target: &Path, base: &Path, base_raw: &[u8]) -> Vec<String> {
    if FOLDING.with(|f| f.get()) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (from, to) in crate::link::folded(base_raw) {
        let path = target.parent().map(|d| d.join(format!("{to}.obj"))).filter(|p| p.is_file());
        let Some(path) = path else {
            out.push(format!("{from} has no target {to}"));
            continue;
        };
        FOLDING.with(|f| f.set(true));
        let quiet = Options { context: None, json: false };
        let result = diff(&path, base, &to, Some(&to), &quiet);
        FOLDING.with(|f| f.set(false));
        match result {
            Ok(o) if o.exact => {}
            Ok(o) => out.push(format!("{from} is {:.2}% of {to}", o.percent)),
            Err(e) => out.push(format!("{from} vs {to}: {e}")),
        }
    }
    out
}

pub fn diff(
    target: &Path,
    base: &Path,
    symbol: &str,
    base_symbol: Option<&str>,
    options: &Options,
) -> Result<Outcome> {
    let config = config();
    let base_name = base_symbol.unwrap_or(symbol);
    let read = |path: &Path| -> Result<Vec<u8>> {
        std::fs::read(path).with_context(|| format!("reading {}", path.display()))
    };
    let target_raw = read(target)?;
    let mut base_raw = read(base)?;
    let folds = folds(target, base, &base_raw);
    let funclet = crate::link::is_funclet(&target_raw, symbol);
    let unwinds = crate::link::has_unwinds(&base_raw);
    let seh = target
        .parent()
        .filter(|_| !unwinds)
        .and_then(|dir| crate::link::seh_layout(dir, &base_raw, symbol));
    if let Some((parent, funclets)) = seh {
        base_raw = crate::link::prepare_base(&base_raw, Some(&parent), &funclets);
    } else if funclet || unwinds {
        let layout = target.parent().and_then(|dir| crate::link::eh_layout(dir, symbol));
        let (parent, funclets) = layout.unwrap_or_default();
        base_raw = crate::link::prepare_base(&base_raw, Some(&parent), &funclets);
    } else {
        base_raw = crate::link::prepare_base(&base_raw, None, &[]);
    }
    let target_data = crate::link::link_local(&target_raw, symbol);
    let base_data = crate::link::link_local(&base_raw, base_name);
    let paired = crate::link::pair_tables(&target_data, symbol, &base_data, base_name);
    let base_data = paired.data;
    let target_obj = read::parse(&target_data, &config, DiffSide::Target)
        .with_context(|| format!("reading {}", target.display()))?;
    let mut base_obj = read::parse(&base_data, &config, DiffSide::Base)
        .with_context(|| format!("reading {}", base.display()))?;
    let target_index =
        target_obj.symbol_by_name(symbol).ok_or_else(|| anyhow!("{symbol} not in target"))?;
    let base_index = base_obj
        .symbol_by_name(base_name)
        .ok_or_else(|| anyhow!("{base_name} not in {}", base.display()))?;
    if base_name != symbol {
        base_obj.symbols[base_index].name = symbol.to_string();
    }
    let result =
        diff_objs(Some(&target_obj), Some(&base_obj), None, &config, &MappingConfig::default())?;
    let left = result.left.ok_or_else(|| anyhow!("no target diff"))?;
    let right = result.right.ok_or_else(|| anyhow!("no base diff"))?;
    let ldiff = &left.symbols[target_index];
    let rdiff = &right.symbols[base_index];
    if ldiff.target_symbol.is_none() {
        bail!("{symbol} was not paired with a base symbol");
    }
    let mut percent = ldiff.match_percent.unwrap_or(0.0);
    if !paired.differ.is_empty() || !folds.is_empty() {
        percent = percent.min(99.99);
    }
    let rows = ldiff.instruction_rows.len().min(rdiff.instruction_rows.len());
    let changed: Vec<usize> = (0..rows)
        .filter(|&i| ldiff.instruction_rows[i].kind != InstructionDiffKind::None)
        .collect();
    let target_size = target_obj.symbols[target_index].size;
    let base_size = base_obj.symbols[base_index].size;
    let exact = changed.is_empty()
        && target_size == base_size
        && paired.differ.is_empty()
        && folds.is_empty();
    let mut text = String::new();
    if options.json {
        let lines: Vec<serde_json::Value> = changed
            .iter()
            .map(|&i| {
                serde_json::json!({
                    "row": i,
                    "kind": format!("{:?}", ldiff.instruction_rows[i].kind),
                    "target": render(&target_obj, target_index, &ldiff.instruction_rows[i], &config),
                    "base": render(&base_obj, base_index, &rdiff.instruction_rows[i], &config),
                })
            })
            .collect();
        let out = serde_json::json!({
            "symbol": symbol,
            "match": percent,
            "matched": exact,
            "rows": rows,
            "target_size": target_size,
            "base_size": base_size,
            "diffs": lines,
            "tables": paired.differ,
            "folds": folds,
        });
        let _ = writeln!(text, "{out}");
        return Ok(Outcome { exact, percent, text });
    }
    let _ = writeln!(
        text,
        "{symbol} {} {percent:.2}% rows {rows} changed {} size {target_size:#x}/{base_size:#x}",
        if exact { "MATCH" } else { "DIFF" },
        changed.len(),
    );
    for table in &paired.differ {
        let _ = writeln!(text, "~ table {table}");
    }
    for fold in &folds {
        let _ = writeln!(text, "~ folded {fold}");
    }
    let show = |i: usize| match options.context {
        None => true,
        Some(n) => changed.iter().any(|&c| c.abs_diff(i) <= n),
    };
    let mut last = None;
    for i in 0..rows {
        if !show(i) {
            continue;
        }
        if last.is_some_and(|l: usize| l + 1 != i) {
            let _ = writeln!(text, "   ...");
        }
        last = Some(i);
        let l = render(&target_obj, target_index, &ldiff.instruction_rows[i], &config);
        let r = render(&base_obj, base_index, &rdiff.instruction_rows[i], &config);
        let _ = writeln!(text, "{} {:4} {:40} {}", marker(ldiff.instruction_rows[i].kind), i, l, r);
    }
    Ok(Outcome { exact, percent, text })
}

pub fn rows_text(obj: &Object, symbol: usize) -> Result<Vec<String>> {
    let config = config();
    let diff = objdiff_core::diff::code::no_diff_code(obj, symbol, &config)?;
    Ok(diff.instruction_rows.iter().map(|row| render(obj, symbol, row, &config)).collect())
}

pub fn load(path: &Path, side: DiffSide) -> Result<Object> {
    read::read(path, &config(), side).with_context(|| format!("reading {}", path.display()))
}

struct Shared<'a>(&'a Object);

unsafe impl Sync for Shared<'_> {}

fn verify_one(
    big: &Object,
    dir: &Path,
    name: &str,
    config: &DiffObjConfig,
) -> Result<Option<String>> {
    let Some(bi) = big.symbol_by_name(name) else {
        return Ok(Some("missing in full object".into()));
    };
    let path = dir.join(format!("{name}.obj"));
    let bytes = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    let small = read::parse(&crate::link::link_local(&bytes, name), config, DiffSide::Base)
        .with_context(|| format!("reading {}", path.display()))?;
    let si = small.symbol_by_name(name).ok_or_else(|| anyhow!("missing in carved"))?;
    let size = big.symbols[bi].size;
    if size != small.symbols[si].size {
        return Ok(Some(format!("size {size:#x} vs {:#x}", small.symbols[si].size)));
    }
    let a = rows_text(big, bi)?;
    let b = rows_text(&small, si)?;
    if a.len() != b.len() {
        return Ok(Some(format!("{} rows vs {}", a.len(), b.len())));
    }
    if let Some(k) = a.iter().zip(&b).position(|(x, y)| x != y) {
        return Ok(Some(format!("row {k}: `{}` vs `{}`", a[k], b[k])));
    }
    let (left, _) = objdiff_core::diff::code::diff_code(big, &small, bi, si, config)?;
    if let Some(k) = left.instruction_rows.iter().position(|r| r.kind != InstructionDiffKind::None)
    {
        return Ok(Some(format!("scores {:?} at row {k}", left.match_percent)));
    }
    Ok(None)
}

pub fn verify_carve(
    big: &Path,
    dir: &Path,
    names: Option<&crate::carve::Names>,
) -> Result<(usize, Vec<String>)> {
    let entries = crate::manifest::read(dir)?;
    let config = config();
    let data = crate::link::link_all(&crate::carve::read_target(big, names)?);
    let big_obj = read::parse(&data, &config, DiffSide::Target)
        .with_context(|| format!("reading {}", big.display()))?;
    let shared = Shared(&big_obj);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let bad = std::sync::Mutex::new(Vec::new());
    let threads = std::thread::available_parallelism().map_or(8, |n| n.get());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            let (shared, next, bad, entries, config) = (&shared, &next, &bad, &entries, &config);
            scope.spawn(move || {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(entry) = entries.get(i) else { break };
                    match verify_one(shared.0, dir, &entry.name, config) {
                        Ok(None) => {}
                        Ok(Some(why)) => bad.lock().unwrap().push(format!("{}: {why}", entry.name)),
                        Err(e) => bad.lock().unwrap().push(format!("{}: {e:#}", entry.name)),
                    }
                }
            });
        }
    });
    Ok((entries.len(), bad.into_inner().unwrap()))
}
