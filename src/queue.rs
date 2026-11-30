use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use anyhow::{Result, anyhow};
use objdiff_core::diff::DiffSide;

use crate::diff;
use crate::project::Project;

const CLAIM_LIFETIME: Duration = Duration::from_secs(45 * 60);

fn source_for(project: &Project, name: &str) -> Option<PathBuf> {
    project.matched_source(name)
}

pub fn ctx(project: &Project, name: &str) -> Result<i32> {
    let target = project.targets.join(format!("{name}.obj"));
    let obj = diff::load(&target, DiffSide::Target)?;
    let index =
        obj.symbol_by_name(name).ok_or_else(|| anyhow!("{name} not in {}", target.display()))?;
    let rows = diff::rows_text(&obj, index)?;
    let mut text = format!("{name} size {:#x} rows {}\n", obj.symbols[index].size, rows.len());
    let seeds = crate::seed::load_for(project);
    let seed_text =
        |n: &str| seeds.as_ref()?.file_for(n).and_then(|p| std::fs::read_to_string(p).ok());
    let mut callees = BTreeSet::new();
    text.push_str("\n== target asm ==\n");
    for (i, row) in rows.iter().enumerate() {
        text.push_str(&format!("{i:4}  {row}\n"));
        if let Some(callee) =
            row.trim_start().strip_prefix("bl ").or_else(|| row.trim_start().strip_prefix("b "))
        {
            let callee = callee.split_whitespace().next().unwrap_or("");
            if !callee.is_empty()
                && callee != name
                && !callee.chars().all(|c| c.is_ascii_hexdigit())
            {
                callees.insert(callee.to_string());
            }
        }
    }
    if !callees.is_empty() {
        text.push_str("\n== callees ==\n");
        for callee in &callees {
            let sig = seed_text(callee)
                .and_then(|t| crate::seed::signature(&t))
                .unwrap_or_else(|| "unknown".into());
            text.push_str(&format!("{callee}: {sig}\n"));
        }
    }
    match seed_text(name) {
        Some(seed) => {
            text.push_str(
                "\n== fast-decomp C (behaviour verified; types and names are guesses) ==\n",
            );
            text.push_str(crate::seed::body(&seed));
        }
        None => text.push_str("\n== no fast-decomp seed ==\n"),
    }
    let src = source_for(project, name);
    let attempt = project.seed_work.join(format!("{name}.c"));
    if let Some(src) = src {
        text.push_str(&format!("\n== matched source: {} ==\n", src.display()));
    } else if attempt.is_file() {
        text.push_str(&format!("\n== seed attempt to start from: {} ==\n", attempt.display()));
    }
    crate::emit(&text);
    Ok(0)
}

enum Claim {
    Free,
    Held,
    Closed,
}

fn claim_state(path: &PathBuf) -> Claim {
    let Ok(text) = std::fs::read_to_string(path) else { return Claim::Free };
    if !text.starts_with("claimed") {
        return Claim::Closed;
    }
    let age = std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .unwrap_or_default();
    if age < CLAIM_LIFETIME { Claim::Held } else { Claim::Free }
}

fn manifest(project: &Project) -> Result<Vec<(String, u64)>> {
    let mut list: Vec<(String, u64)> = crate::manifest::read(&project.targets)?
        .into_iter()
        .filter(|e| e.function)
        .map(|e| (e.name, e.size))
        .collect();
    list.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    Ok(list)
}

pub fn next(project: &Project, rest: &[String]) -> Result<i32> {
    let mut agent = None;
    let mut count = 1usize;
    let mut min = 0u64;
    let mut max = u64::MAX;
    let mut i = 0;
    while i < rest.len() {
        let value = rest.get(i + 1).cloned().unwrap_or_default();
        match rest[i].as_str() {
            "--claim" => agent = Some(value),
            "--count" => count = value.parse()?,
            "--min-size" => min = parse_size(&value)?,
            "--max-size" => max = parse_size(&value)?,
            other => return Err(anyhow!("unknown option {other}")),
        }
        i += 2;
    }
    let claims = project.claims.clone();
    std::fs::create_dir_all(&claims)?;
    let mut picked = Vec::new();
    for (name, size) in manifest(project)? {
        if picked.len() >= count {
            break;
        }
        if size < min || size > max || source_for(project, &name).is_some() {
            continue;
        }
        let path = claims.join(&name);
        match claim_state(&path) {
            Claim::Held | Claim::Closed => continue,
            Claim::Free => {}
        }
        if let Some(agent) = &agent {
            let stamp = format!("claimed {agent}\n");
            if path.exists() {
                std::fs::write(&path, stamp)?;
            } else {
                match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
                    Ok(mut f) => f.write_all(stamp.as_bytes())?,
                    Err(_) => continue,
                }
            }
        }
        picked.push(format!("{name}\t{size:#x}"));
    }
    let mut text = picked.join("\n");
    text.push('\n');
    crate::emit(&text);
    Ok(if picked.is_empty() { 1 } else { 0 })
}

fn parse_size(s: &str) -> Result<u64> {
    Ok(match s.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16)?,
        None => s.parse()?,
    })
}

pub fn close(project: &Project, rest: &[String]) -> Result<i32> {
    let [name, note @ ..] = rest else { return Err(anyhow!("usage: objfast giveup FN [NOTE...]")) };
    std::fs::create_dir_all(&project.claims)?;
    std::fs::write(project.claims.join(name), format!("gave up: {}\n", note.join(" ")))?;
    Ok(0)
}
