use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, Result, anyhow, bail};
use serde_json::Value;

use crate::diff::{self, Options};

pub struct Project {
    pub root: PathBuf,
    compile: Vec<String>,
    env: Vec<(String, String)>,
    flags: Vec<String>,
    overrides: HashMap<String, Vec<String>>,
    pub targets: PathBuf,
    out: PathBuf,
    pub src: PathBuf,
    pub matched: PathBuf,
    tmp: PathBuf,
    progress: PathBuf,
    pub claims: PathBuf,
    pub seeds: Option<PathBuf>,
    pub symbols: Option<PathBuf>,
    pub seed_header: Option<String>,
    pub seed_work: PathBuf,
}

fn find_root() -> Result<PathBuf> {
    let mut dir = std::env::current_dir()?;
    loop {
        if dir.join("objfast.json").is_file() {
            return Ok(dir);
        }
        if !dir.pop() {
            bail!("no objfast.json in this directory or any parent");
        }
    }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| a.iter().filter_map(|s| s.as_str().map(String::from)).collect())
        .unwrap_or_default()
}

impl Project {
    pub fn load() -> Result<Project> {
        let root = find_root()?;
        let text = std::fs::read_to_string(root.join("objfast.json"))?;
        let v: Value = serde_json::from_str(&text).context("objfast.json")?;
        let path = |key: &str, default: Option<&str>| -> Result<PathBuf> {
            let s = v[key]
                .as_str()
                .or(default)
                .ok_or_else(|| anyhow!("objfast.json: missing \"{key}\""))?;
            Ok(root.join(s))
        };
        let optional = |key: &str| v[key].as_str().map(|s| root.join(s));
        let compile = strings(&v["compile"]);
        if compile.is_empty() {
            bail!(
                "objfast.json: \"compile\" must be a command, e.g. [\"cc\", \"-c\", \"{{flags}}\", \"-o\", \"{{obj}}\", \"{{src}}\"]"
            );
        }
        let mut overrides = HashMap::new();
        if let Some(map) = v["overrides"].as_object() {
            for (k, flags) in map {
                overrides.insert(k.clone(), strings(flags));
            }
        }
        let env = v["env"]
            .as_object()
            .map(|m| {
                m.iter()
                    .filter_map(|(k, val)| Some((k.clone(), val.as_str()?.to_string())))
                    .collect()
            })
            .unwrap_or_default();
        let src = path("src", Some("src"))?;
        Ok(Project {
            compile,
            env,
            flags: strings(&v["flags"]),
            overrides,
            targets: path("targets", None)?,
            out: path("out", Some("build/objfast/obj"))?,
            matched: v["matched"].as_str().map_or_else(|| src.join("fn"), |s| root.join(s)),
            src,
            tmp: path("tmp", Some("build/objfast/tmp"))?,
            progress: path("progress", Some("build/objfast/progress.json"))?,
            claims: path("claims", Some("build/objfast/claims"))?,
            seeds: optional("seeds"),
            symbols: optional("symbols"),
            seed_header: v["seed_header"].as_str().map(String::from),
            seed_work: path("seed_work", Some("build/objfast/seed"))?,
            root,
        })
    }

    fn relative(&self, p: &Path) -> Result<String> {
        let abs = if p.is_absolute() { p.to_path_buf() } else { std::env::current_dir()?.join(p) };
        let rel = abs
            .strip_prefix(&self.root)
            .map_err(|_| anyhow!("{} is outside the project", p.display()))?;
        Ok(rel.to_string_lossy().into_owned())
    }

    pub fn compile(
        &self,
        src: &Path,
        worker: usize,
    ) -> Result<std::result::Result<PathBuf, String>> {
        let stem =
            src.file_stem().and_then(|s| s.to_str()).ok_or_else(|| anyhow!("bad source name"))?;
        std::fs::create_dir_all(&self.out)?;
        let obj = self.out.join(format!("{stem}.obj"));
        let tmp = self.tmp.join(format!("{}-{worker}", std::process::id()));
        std::fs::create_dir_all(&tmp)?;
        let _ = std::fs::remove_file(&obj);
        let flags = self.overrides.get(stem).unwrap_or(&self.flags);
        let (obj_rel, src_rel, tmp_rel) =
            (self.relative(&obj)?, self.relative(src)?, self.relative(&tmp)?);
        let fill = |arg: &str| {
            arg.replace("{obj}", &obj_rel).replace("{src}", &src_rel).replace("{tmp}", &tmp_rel)
        };
        let mut args: Vec<String> = Vec::new();
        for arg in &self.compile[1..] {
            if arg == "{flags}" {
                args.extend(flags.iter().map(|f| fill(f)));
            } else {
                args.push(fill(arg));
            }
        }
        let program = &self.compile[0];
        let program = if program.contains('/') && !program.starts_with('/') {
            self.root.join(program)
        } else {
            PathBuf::from(program)
        };
        let mut command = Command::new(program);
        command.args(&args).current_dir(&self.root);
        for (k, val) in &self.env {
            command.env(k, fill(val));
        }
        let output = command.output().context("running the compiler")?;
        let _ = std::fs::remove_dir_all(&tmp);
        if output.status.success() && obj.is_file() {
            return Ok(Ok(obj));
        }
        let mut log = String::from_utf8_lossy(&output.stdout).into_owned();
        log.push_str(&String::from_utf8_lossy(&output.stderr));
        let log: String = log
            .lines()
            .filter(|l| {
                !l.trim().is_empty()
                    && l.trim() != src.file_name().and_then(|n| n.to_str()).unwrap_or("")
            })
            .collect::<Vec<_>>()
            .join("\n");
        Ok(Err(log))
    }

    fn functions_in(&self, obj: &Path) -> Result<Vec<String>> {
        use object::{Object as _, ObjectSymbol as _};
        let data = std::fs::read(obj)?;
        let file = object::File::parse(&*data)?;
        let mut names = Vec::new();
        for sym in file.symbols() {
            if sym.kind() == object::SymbolKind::Text && sym.is_definition() {
                let name = sym.name()?.to_string();
                if self.targets.join(format!("{name}.obj")).is_file() {
                    names.push(name);
                }
            }
        }
        Ok(names)
    }
}

fn check(project: &Project, args: &[String]) -> Result<i32> {
    let (pos, opts, extra) = crate::options(args);
    let Some(src) = pos.first() else { bail!("check needs a source file") };
    let src = PathBuf::from(src);
    let obj = match project.compile(&src, 0)? {
        Ok(obj) => obj,
        Err(log) => {
            crate::emit(&format!("COMPILE ERROR {}\n{log}\n", src.display()));
            return Ok(2);
        }
    };
    let symbols = match pos.get(1) {
        Some(s) => vec![s.clone()],
        None => project.functions_in(&obj)?,
    };
    if symbols.is_empty() {
        crate::emit("no function in the object has a target\n");
        return Ok(1);
    }
    let mut all = true;
    for symbol in &symbols {
        let target = project.targets.join(format!("{symbol}.obj"));
        let outcome = diff::diff(&target, &obj, symbol, None, &opts)?;
        all &= outcome.exact;
        crate::emit(&outcome.text);
    }
    if !extra.iter().any(|(k, _)| k == "keep") {
        let _ = std::fs::remove_file(&obj);
    }
    Ok(if all { 0 } else { 1 })
}

fn sources(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            sources(&path, out)?;
        } else if matches!(path.extension().and_then(|e| e.to_str()), Some("c" | "cpp")) {
            out.push(path);
        }
    }
    Ok(())
}

fn report(project: &Project, args: &[String]) -> Result<i32> {
    let (_, opts, extra) = crate::options(args);
    let jobs = extra
        .iter()
        .find(|(k, _)| k == "jobs")
        .and_then(|(_, v)| v.as_deref()?.parse().ok())
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(8, |n| n.get()));
    let sizes: HashMap<String, u64> = crate::manifest::read(&project.targets)?
        .into_iter()
        .filter(|e| e.function)
        .map(|e| (e.name, e.size))
        .collect();
    let total_bytes: u64 = sizes.values().sum();
    let mut files = Vec::new();
    if project.src.is_dir() {
        sources(&project.src, &mut files)?;
    }
    files.sort();
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<(String, String, bool, f32)>> = Mutex::new(Vec::new());
    let failures: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());
    let quiet = Options { context: None, json: false };
    std::thread::scope(|scope| {
        for worker in 0..jobs.max(1) {
            let (next, results, failures, files, quiet) =
                (&next, &results, &failures, &files, &quiet);
            scope.spawn(move || {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(src) = files.get(i) else { break };
                    let name = src.display().to_string();
                    let obj = match project.compile(src, worker + 1) {
                        Ok(Ok(obj)) => obj,
                        Ok(Err(log)) => {
                            failures.lock().unwrap().push((name, log));
                            continue;
                        }
                        Err(e) => {
                            failures.lock().unwrap().push((name, format!("{e:#}")));
                            continue;
                        }
                    };
                    let symbols = project.functions_in(&obj).unwrap_or_default();
                    for symbol in symbols {
                        let target = project.targets.join(format!("{symbol}.obj"));
                        match diff::diff(&target, &obj, &symbol, None, quiet) {
                            Ok(o) => results.lock().unwrap().push((
                                symbol,
                                name.clone(),
                                o.exact,
                                o.percent,
                            )),
                            Err(e) => failures
                                .lock()
                                .unwrap()
                                .push((name.clone(), format!("{symbol}: {e:#}"))),
                        }
                    }
                }
            });
        }
    });
    let mut results = results.into_inner().unwrap();
    results.sort_by(|a, b| a.0.cmp(&b.0).then(b.2.cmp(&a.2)));
    results.dedup_by(|a, b| a.0 == b.0);
    let failures = failures.into_inner().unwrap();
    let matched: Vec<&(String, String, bool, f32)> = results.iter().filter(|r| r.2).collect();
    let matched_bytes: u64 = matched.iter().map(|r| sizes.get(&r.0).copied().unwrap_or(0)).sum();
    let summary = serde_json::json!({
        "functions_total": sizes.len(),
        "functions_matched": matched.len(),
        "functions_attempted": results.len(),
        "code_bytes_total": total_bytes,
        "code_bytes_matched": matched_bytes,
        "code_percent": if total_bytes == 0 { 0.0 } else { 100.0 * matched_bytes as f64 / total_bytes as f64 },
        "compile_failures": failures.len(),
        "functions": results.iter().map(|r| serde_json::json!({"symbol": r.0, "source": r.1, "matched": r.2, "percent": r.3})).collect::<Vec<_>>(),
        "failures": failures.iter().map(|f| serde_json::json!({"source": f.0, "error": f.1})).collect::<Vec<_>>(),
    });
    if let Some(parent) = project.progress.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&project.progress, serde_json::to_string_pretty(&summary)?)?;
    if opts.json {
        crate::emit(&format!("{summary}\n"));
    } else {
        let mut text = format!(
            "code {:.3}% ({} / {} bytes), functions {} / {} matched, {} attempted, {} compile failures\n",
            summary["code_percent"].as_f64().unwrap_or(0.0),
            matched_bytes,
            total_bytes,
            matched.len(),
            sizes.len(),
            results.len(),
            failures.len()
        );
        for r in results.iter().filter(|r| !r.2) {
            text.push_str(&format!("  {:6.2}% {} ({})\n", r.3, r.0, r.1));
        }
        for f in &failures {
            text.push_str(&format!(
                "  COMPILE ERROR {}: {}\n",
                f.0,
                f.1.lines().next().unwrap_or("")
            ));
        }
        crate::emit(&text);
    }
    Ok(0)
}

pub fn main(args: &[String]) -> Result<i32> {
    let project = Project::load()?;
    match args[0].as_str() {
        "check" => check(&project, &args[1..]),
        "seed" => crate::seed::run(&project, &args[1..]),
        "ctx" => match &args[1..] {
            [name] => crate::queue::ctx(&project, name),
            _ => Err(anyhow!("usage: objfast ctx FN")),
        },
        "next" => crate::queue::next(&project, &args[1..]),
        "giveup" => crate::queue::close(&project, &args[1..]),
        _ => report(&project, &args[1..]),
    }
}
