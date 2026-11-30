use std::io::Write as _;

mod carve;
mod diff;
mod idioms;
mod link;
mod loops;
mod lower;
mod manifest;
mod project;
mod queue;
mod seed;

const USAGE: &str = "usage:
  objfast diff TARGET.obj BASE.obj SYMBOL [--base-symbol NAME] [--changed [N]] [--json]
  objfast carve TARGET.obj OUT_DIR [--names NAMES.tsv] [--data DATA.obj --symbols SYMBOLS.txt]
  objfast check SRC.c [SYMBOL] [--changed [N]] [--json] [--keep] [--flags \"/O2 ...\"]
  objfast report [--jobs N] [--json]
  objfast seed [--jobs N] [--limit N] [--seeds DIR] [--resume RESULTS.tsv] [--moves a,b,...] [--from DIR] [--only NAMES.txt]
  objfast ctx FN
  objfast next [--claim AGENT] [--count N] [--min-size N] [--max-size N]
  objfast giveup FN [NOTE...]
  objfast verify-carve TARGET.obj CARVED_DIR [--names NAMES.tsv]\n  objfast apply SRC.c [MOVE...]";

pub fn emit(text: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
}

pub type Extra = Vec<(String, Option<String>)>;

struct CarveArgs<'a> {
    paths: [&'a String; 2],
    names: Option<carve::Names>,
    tables: carve::Tables,
}

fn carve_args(args: &[String]) -> anyhow::Result<Option<CarveArgs<'_>>> {
    let mut paths = Vec::new();
    let mut names = None;
    let mut data: Vec<&std::path::Path> = Vec::new();
    let mut symbols = None;
    let mut i = 0;
    while i < args.len() {
        let value = args.get(i + 1);
        match (args[i].as_str(), value) {
            ("--names", Some(file)) => names = Some(carve::load_names(file.as_ref())?),
            ("--data", Some(file)) => data.push(file.as_ref()),
            ("--symbols", Some(file)) => symbols = Some(file),
            ("--names" | "--data" | "--symbols", None) => return Ok(None),
            _ => {
                paths.push(&args[i]);
                i += 1;
                continue;
            }
        }
        i += 2;
    }
    let tables = match (data.is_empty(), symbols) {
        (true, _) => carve::Tables::new(),
        (false, Some(symbols)) => carve::load_tables(&data, symbols.as_ref())?,
        (false, None) => anyhow::bail!("--data needs --symbols for the table sizes"),
    };
    Ok(<[&String; 2]>::try_from(paths).ok().map(|paths| CarveArgs { paths, names, tables }))
}

pub fn options(rest: &[String]) -> (Vec<String>, diff::Options, Extra) {
    let mut positional = Vec::new();
    let mut opts = diff::Options { context: None, json: false };
    let mut extra = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--changed" => {
                let n = rest.get(i + 1).and_then(|s| s.parse().ok());
                if n.is_some() {
                    i += 1;
                }
                opts.context = Some(n.unwrap_or(2));
            }
            "--json" => opts.json = true,
            "--keep" => extra.push(("keep".to_string(), None)),
            "--base-symbol" | "--jobs" | "--flags" => {
                extra.push((rest[i][2..].to_string(), rest.get(i + 1).cloned()));
                i += 1;
            }
            other if other.starts_with("--") => {
                eprintln!("unknown option {other}\n{USAGE}");
                std::process::exit(2);
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }
    (positional, opts, extra)
}

fn run(args: &[String]) -> anyhow::Result<i32> {
    let Some(command) = args.first() else {
        eprintln!("{USAGE}");
        return Ok(2);
    };
    match command.as_str() {
        "diff" => {
            let (pos, opts, extra) = options(&args[1..]);
            let [target, base, symbol] = pos.as_slice() else {
                eprintln!("{USAGE}");
                return Ok(2);
            };
            let base_symbol =
                extra.iter().find(|(k, _)| k == "base-symbol").and_then(|(_, v)| v.as_deref());
            let outcome = diff::diff(target.as_ref(), base.as_ref(), symbol, base_symbol, &opts)?;
            emit(&outcome.text);
            Ok(if outcome.exact { 0 } else { 1 })
        }
        "carve" => {
            let Some(CarveArgs { paths: [input, out], names, tables }) = carve_args(&args[1..])?
            else {
                eprintln!("{USAGE}");
                return Ok(2);
            };
            let n = carve::carve(input.as_ref(), out.as_ref(), names.as_ref(), &tables)?;
            emit(&format!("carved {n} functions into {out}\n"));
            Ok(0)
        }
        "check" | "report" | "ctx" | "next" | "giveup" | "seed" => project::main(args),
        "apply" => {
            let Some(path) = args.get(1) else {
                eprintln!("{USAGE}");
                return Ok(2);
            };
            let text = std::fs::read_to_string(path)?;
            print!("{}", lower::apply(&text, &args[2..])?);
            Ok(0)
        }
        "verify-carve" => {
            let Some(CarveArgs { paths: [big, dir], names, .. }) = carve_args(&args[1..])? else {
                eprintln!("{USAGE}");
                return Ok(2);
            };
            let (total, bad) = diff::verify_carve(big.as_ref(), dir.as_ref(), names.as_ref())?;
            let mut text = format!(
                "{} of {total} carved functions identical to the full object\n",
                total - bad.len()
            );
            for b in bad.iter().take(50) {
                text.push_str(&format!("  {b}\n"));
            }
            emit(&text);
            Ok(if bad.is_empty() { 0 } else { 1 })
        }
        _ => {
            eprintln!("{USAGE}");
            Ok(2)
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match run(&args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("objfast: {e:#}");
            2
        }
    };
    std::process::exit(code);
}
