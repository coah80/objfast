use std::sync::LazyLock;

use regex::Regex;

static WHILE_NONZERO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\} while \((?:\((?:u?int(?:32|64)_t)\))?(\w+) != 0\);$").unwrap()
});
static STEP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(\w+) = (?:\((?:const )?\w+ \*+\)\(\(u?int32_t\)(\w+) ([+-]) (\d+)\)|(?:\(u?int32_t\))?(\w+) ([+-]) (\d+));$",
    )
    .unwrap()
});
static FILL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\*\((u?int(?:8|16|32|64)_[tu]|float_u|double_u) \*\)(?:\(u?int32_t\))?(\w+) = (0|0x0|0\.0f?|-1|0xff|0xffff|0xffffffff|0xffffffffffffffff);$")
        .unwrap()
});
const MEMSET: &str = "void *memset(void *, int, unsigned int);";
static ASSIGNED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*(\w+) (?:[-+*/&|^]|<<|>>)?= ").unwrap());
static COPY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\*\((u?int(?:8|16|32|64)_[tu]) \*\)(\w+) = \*\((u?int(?:8|16|32|64)_[tu]) \*\)(\w+);$",
    )
    .unwrap()
});
static WHILE_BELOW: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\} while \(\((u?int32_t)\)(\w+) < (0x[0-9a-f]+|\d+)\);$").unwrap()
});
static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[A-Za-z_]\w*\b").unwrap());

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn mentions(line: &str, name: &str) -> bool {
    WORD.find_iter(line).any(|w| w.as_str() == name)
}

fn assigns(line: &str, name: &str) -> bool {
    ASSIGNED.captures(line).is_some_and(|c| &c[1] == name)
        || line.contains(&format!("{name}++"))
        || line.contains(&format!("{name}--"))
        || line.contains(&format!("&{name}"))
}

struct Step {
    line: usize,
    name: String,
    delta: i64,
}

struct Counted {
    init: usize,
    open: usize,
    close: usize,
    count: String,
    steps: Vec<Step>,
}

fn find_counted(lines: &[String], open: usize) -> Option<Counted> {
    let ind = indent(&lines[open]);
    if lines[open].trim() != "do {" {
        return None;
    }
    let close = (open + 1..lines.len())
        .find(|&i| !lines[i].trim().is_empty() && indent(&lines[i]) <= ind)?;
    if indent(&lines[close]) != ind {
        return None;
    }
    let counter = WHILE_NONZERO.captures(lines[close].trim())?[1].to_string();
    let dec = close - 1;
    if lines[dec].trim() != format!("{counter} = {counter} - 1;") || indent(&lines[dec]) != ind + 4
    {
        return None;
    }
    let body = &lines[open + 1..dec];
    if body.iter().any(|l| mentions(l, &counter)) {
        return None;
    }
    let mut init = None;
    for i in (0..open).rev() {
        let line = &lines[i];
        if line.trim().is_empty() {
            continue;
        }
        if indent(line) < ind {
            return None;
        }
        if indent(line) == ind && line.trim().starts_with(&format!("{counter} = ")) {
            init = Some(i);
            break;
        }
        if mentions(line, &counter) {
            return None;
        }
    }
    let init = init?;
    let count = lines[init].trim()[counter.len() + 3..].strip_suffix(';')?.to_string();
    let count_words: Vec<&str> = WORD.find_iter(&count).map(|w| w.as_str()).collect();
    if count_words.iter().any(|w| lines[init + 1..dec].iter().any(|l| assigns(l, w))) {
        return None;
    }
    if count.contains('(') && !count.starts_with('(') && count.contains("fn_") {
        return None;
    }
    let after = lines[close + 1..].iter().take_while(|l| indent(l) >= ind || l.trim().is_empty());
    if after.clone().any(|l| mentions(l, &counter)) {
        return None;
    }
    let steps = steps_in(lines, open, close, &[dec]);
    Some(Counted { init, open, close, count, steps })
}

fn steps_in(lines: &[String], open: usize, close: usize, skip: &[usize]) -> Vec<Step> {
    let ind = indent(&lines[open]);
    let mut steps = Vec::new();
    for at in open + 1..close {
        let line = &lines[at];
        if skip.contains(&at) || indent(line) != ind + 4 {
            continue;
        }
        let Some(c) = STEP.captures(line.trim()) else { continue };
        let name = c[1].to_string();
        let (src, sign, n) = match c.get(2) {
            Some(src) => (src.as_str(), &c[3], &c[4]),
            None => (&c[5], &c[6], &c[7]),
        };
        if src != name {
            continue;
        }
        let Ok(n) = n.parse::<i64>() else { continue };
        let delta = if sign == "-" { -n } else { n };
        if (open + 1..close).any(|j| j != at && assigns(&lines[j], &name)) {
            continue;
        }
        if lines[close + 1..].iter().any(|l| mentions(l, &name)) {
            continue;
        }
        steps.push(Step { line: at, name, delta });
    }
    steps
}

fn apply_steps(lines: &mut [String], open: usize, close: usize, steps: &[Step], index: &str) {
    for step in steps {
        for j in open + 1..close {
            if j == step.line {
                continue;
            }
            let by = shift_by(index, step.delta, j > step.line);
            lines[j] = shifted(&lines[j], &step.name, &by);
        }
    }
}

fn fresh_name(text: &str, base: &str) -> String {
    (1..).map(|n| format!("{base}{n}")).find(|n| !mentions(text, n)).unwrap()
}

fn shifted(line: &str, name: &str, by: &str) -> String {
    const CAST: &str = "(uint32_t)";
    let mut out = String::with_capacity(line.len() + 32);
    let mut last = 0;
    for w in WORD.find_iter(line) {
        if w.as_str() != name {
            continue;
        }
        let start =
            if line[..w.start()].ends_with(CAST) { w.start() - CAST.len() } else { w.start() };
        if start < last {
            continue;
        }
        out.push_str(&line[last..start]);
        out.push_str(&format!("((uint32_t){name} {by})"));
        last = w.end();
    }
    out.push_str(&line[last..]);
    out
}

fn shift_by(index: &str, delta: i64, stepped: bool) -> String {
    let k = delta.unsigned_abs();
    let sign = if delta < 0 { "-" } else { "+" };
    let scaled = if k == 1 { index.to_string() } else { format!("{index} * {k}") };
    if stepped { format!("{sign} {k} {sign} {scaled}") } else { format!("{sign} {scaled}") }
}

fn insert_local(lines: &mut Vec<String>, decl: String) {
    if let Some(at) = lines.iter().position(|l| l.trim_end() == "{") {
        lines.insert(at + 1, decl);
    }
}

pub fn counted(text: &str, unsigned: bool) -> String {
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    let mut declared = Vec::new();
    let mut open = lines.len();
    while open > 0 {
        open -= 1;
        let Some(found) = find_counted(&lines, open) else { continue };
        let joined = lines.join("\n");
        let index = fresh_name(&format!("{joined}\n{}", declared.join("\n")), "i");
        let ind = " ".repeat(indent(&lines[open]));
        apply_steps(&mut lines, found.open, found.close - 1, &found.steps, &index);
        let drop: Vec<usize> =
            found.steps.iter().map(|s| s.line).chain([found.close - 1]).collect();
        lines[found.close] = format!("{ind}}}");
        lines[found.open] =
            format!("{ind}for ({index} = 0; {index} < {}; {index}++) {{", found.count);
        for &d in drop.iter().rev() {
            lines.remove(d);
        }
        lines.remove(found.init);
        declared.push(format!("    {} {index};", if unsigned { "uint32_t" } else { "int32_t" }));
        open = open.min(lines.len());
    }
    if declared.is_empty() {
        return text.to_string();
    }
    for decl in declared {
        insert_local(&mut lines, decl);
    }
    let mut out = lines.join("\n");
    if text.ends_with('\n') {
        out.push('\n');
    }
    out
}

pub fn copy_structs(text: &str) -> String {
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    let mut types = Vec::new();
    let mut open = lines.len();
    while open > 0 {
        open -= 1;
        let Some(found) = find_counted(&lines, open) else { continue };
        let Ok(count) = found.count.parse::<u64>() else { continue };
        let body: Vec<usize> = (found.open + 1..found.close - 1).collect();
        if body.len() != 3 || found.steps.len() != 2 {
            continue;
        }
        let Some(copy) = body.iter().find(|j| !found.steps.iter().any(|s| s.line == **j)) else {
            continue;
        };
        let Some(c) = COPY.captures(lines[*copy].trim()) else { continue };
        let (ty, dst, src_ty, src) = (c[1].to_string(), c[2].to_string(), &c[3], c[4].to_string());
        if ty.trim_end_matches(['t', 'u']) != src_ty.trim_end_matches(['t', 'u']) {
            continue;
        }
        let word = format!("{}_t", ty.trim_end_matches(['t', 'u']).trim_end_matches('_'));
        let bits: i64 = word
            .trim_start_matches('u')
            .trim_start_matches("int")
            .trim_end_matches("_t")
            .parse()
            .unwrap_or(0);
        let width = bits / 8;
        let step_of = |n: &str| found.steps.iter().find(|s| s.name == n);
        let (Some(ds), Some(ss)) = (step_of(&dst), step_of(&src)) else { continue };
        if ds.delta != width || ss.delta != width {
            continue;
        }
        let first = |s: &Step| if s.line < *copy { width } else { 0 };
        let name = format!("copy_{}_{count}", word.trim_end_matches("_t"));
        let at = |v: &str, off: i64| {
            if off == 0 { format!("(uint32_t){v}") } else { format!("(uint32_t){v} + {off}") }
        };
        let ind = " ".repeat(indent(&lines[found.open]));
        let stmt = format!(
            "{ind}*({name} *)({}) = *({name} *)({});",
            at(&dst, first(ds)),
            at(&src, first(ss))
        );
        lines.splice(found.open..=found.close, [stmt]);
        lines.remove(found.init);
        let decl = format!("typedef struct {{ {word} w[{count}]; }} {name};");
        if !types.contains(&decl) {
            types.push(decl);
        }
        open = open.min(lines.len());
    }
    if types.is_empty() {
        return text.to_string();
    }
    let body = lines.iter().position(|l| l.trim_end() == "{").unwrap_or(0);
    let signature = body.saturating_sub(1);
    for decl in types {
        lines.insert(signature, decl);
    }
    let mut out = lines.join("\n");
    if text.ends_with('\n') {
        out.push('\n');
    }
    out
}

pub fn fill(text: &str) -> String {
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    let mut used = false;
    let mut open = lines.len();
    while open > 0 {
        open -= 1;
        let Some(found) = find_counted(&lines, open) else { continue };
        let Some(count) = number(&found.count) else { continue };
        let body: Vec<usize> = (found.open + 1..found.close - 1).collect();
        if body.len() != 2 || found.steps.len() != 1 {
            continue;
        }
        let step = &found.steps[0];
        let Some(store) = body.iter().find(|j| **j != step.line) else { continue };
        let Some(c) = FILL.captures(lines[*store].trim()) else { continue };
        if c[2] != step.name {
            continue;
        }
        let ty = &c[1];
        let width: i64 = match ty {
            "float_u" => 4,
            "double_u" => 8,
            _ => {
                let digits: String = ty.chars().filter(char::is_ascii_digit).collect();
                digits.parse::<i64>().unwrap_or(0) / 8
            }
        };
        if width == 0 || step.delta != width {
            continue;
        }
        let word = match width {
            1 => "uint8_t",
            2 => "uint16_t",
            4 => "uint32_t",
            _ => "uint64_t",
        };
        let byte = if c[3].starts_with("-1") || c[3].starts_with("0xff") { "0xff" } else { "0" };
        let first = if step.line < *store { width } else { 0 };
        let at = if first == 0 {
            format!("({word} *){}", step.name)
        } else {
            format!("({word} *)((uint8_t *){} + {first})", step.name)
        };
        let ind = " ".repeat(indent(&lines[found.open]));
        let bytes = count * width as u64;
        lines.splice(found.open..=found.close, [format!("{ind}memset({at}, {byte}, {bytes});")]);
        lines.remove(found.init);
        used = true;
        open = open.min(lines.len());
    }
    if !used {
        return text.to_string();
    }
    if !lines.iter().any(|l| l.contains("memset(void *")) {
        let body = lines.iter().position(|l| l.trim_end() == "{").unwrap_or(0);
        lines.insert(body.saturating_sub(1), MEMSET.to_string());
    }
    let mut out = lines.join("\n");
    if text.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn number(text: &str) -> Option<u64> {
    match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

struct UpCount {
    init: usize,
    open: usize,
    close: usize,
    at: usize,
    step: u64,
    bound: u64,
    ty: String,
    var: String,
}

fn find_upcount(lines: &[String], open: usize) -> Option<UpCount> {
    let ind = indent(&lines[open]);
    if lines[open].trim() != "do {" {
        return None;
    }
    let close = (open + 1..lines.len())
        .find(|&i| !lines[i].trim().is_empty() && indent(&lines[i]) <= ind)?;
    if indent(&lines[close]) != ind {
        return None;
    }
    let c = WHILE_BELOW.captures(lines[close].trim())?;
    let (ty, var, bound) = (c[1].to_string(), c[2].to_string(), number(&c[3])?);
    let prefix = format!("{var} = {var} + ");
    let at = (open + 1..close)
        .rev()
        .find(|&j| indent(&lines[j]) == ind + 4 && lines[j].trim().starts_with(&prefix))?;
    let step = number(lines[at].trim()[prefix.len()..].strip_suffix(';')?)?;
    if step == 0 || bound == 0 || bound % step != 0 {
        return None;
    }
    if (open + 1..close).any(|j| j != at && assigns(&lines[j], &var))
        || (at + 1..close).any(|j| mentions(&lines[j], &var))
    {
        return None;
    }
    let mut init = None;
    for i in (0..open).rev() {
        let line = &lines[i];
        if line.trim().is_empty() {
            continue;
        }
        if indent(line) < ind {
            return None;
        }
        if indent(line) == ind && line.trim() == format!("{var} = 0;") {
            init = Some(i);
            break;
        }
        if mentions(line, &var) {
            return None;
        }
    }
    let init = init?;
    if lines[close + 1..].iter().any(|l| mentions(l, &var)) {
        return None;
    }
    Some(UpCount { init, open, close, at, step, bound, ty, var })
}

pub fn upcount(text: &str, all: bool) -> String {
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    let mut declared = Vec::new();
    let mut open = lines.len();
    while open > 0 {
        open -= 1;
        let Some(found) = find_upcount(&lines, open) else { continue };
        let joined = lines.join("\n");
        let index = fresh_name(&format!("{joined}\n{}", declared.join("\n")), "i");
        let ind = " ".repeat(indent(&lines[open]));
        let scaled =
            if found.step == 1 { index.clone() } else { format!("({index} * {})", found.step) };
        let cast = format!("({}){}", found.ty, found.var);
        let plain = format!("(uint32_t){}", found.var);
        for j in found.open + 1..found.at {
            let line = lines[j].replace(&cast, &found.var).replace(&plain, &found.var);
            let mut out = String::with_capacity(line.len());
            let mut last = 0;
            for w in WORD.find_iter(&line) {
                if w.as_str() == found.var {
                    out.push_str(&line[last..w.start()]);
                    out.push_str(&scaled);
                    last = w.end();
                }
            }
            out.push_str(&line[last..]);
            lines[j] = out;
        }
        let steps =
            if all { steps_in(&lines, found.open, found.close, &[found.at]) } else { Vec::new() };
        apply_steps(&mut lines, found.open, found.close, &steps, &index);
        let mut drop: Vec<usize> = steps.iter().map(|s| s.line).chain([found.at]).collect();
        drop.sort_unstable();
        lines[found.close] = format!("{ind}}}");
        lines[found.open] =
            format!("{ind}for ({index} = 0; {index} < {}; {index}++) {{", found.bound / found.step);
        for &d in drop.iter().rev() {
            lines.remove(d);
        }
        lines.remove(found.init);
        declared.push(format!("    {} {index};", found.ty));
        open = open.min(lines.len());
    }
    if declared.is_empty() {
        return text.to_string();
    }
    for decl in declared {
        insert_local(&mut lines, decl);
    }
    let mut out = lines.join("\n");
    if text.ends_with('\n') {
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZERO: &str = "int32_t f(void *a1)\n{\n    void *v2;\n    uint64_t v3;\n\n    if (a1 != NULL) {\n        v2 = (void *)((uint32_t)a1 - 4);\n        v3 = 7;\n        do {\n            v2 = (void *)((uint32_t)v2 + 4);\n            *(uint32_u *)v2 = 0;\n            v3 = v3 - 1;\n        } while (v3 != 0);\n    }\n    return 0;\n}\n";

    #[test]
    fn down_counters_become_indexed_fors() {
        assert_eq!(
            counted(ZERO, false),
            "int32_t f(void *a1)\n{\n    int32_t i1;\n    void *v2;\n    uint64_t v3;\n\n    if (a1 != NULL) {\n        v2 = (void *)((uint32_t)a1 - 4);\n        for (i1 = 0; i1 < 7; i1++) {\n            *(uint32_u *)((uint32_t)v2 + 4 + i1 * 4) = 0;\n        }\n    }\n    return 0;\n}\n"
        );
    }

    #[test]
    fn post_steps_index_from_zero() {
        let text = "void f(uint32_t a1, uint32_t a2)\n{\n    uint32_t v1, v2;\n\n    v1 = a1;\n    v2 = a2;\n    do {\n        *(uint16_u *)v1 = 0;\n        v1 = v1 + 2;\n        v2 = v2 - 1;\n    } while (v2 != 0);\n}\n";
        assert_eq!(
            counted(text, true),
            "void f(uint32_t a1, uint32_t a2)\n{\n    uint32_t i1;\n    uint32_t v1, v2;\n\n    v1 = a1;\n    for (i1 = 0; i1 < a2; i1++) {\n        *(uint16_u *)((uint32_t)v1 + i1 * 2) = 0;\n    }\n}\n"
        );
    }

    #[test]
    fn word_copies_become_struct_assignments() {
        let text = "uint32_t f(void *a1, uint32_t v1)\n{\n    void *v2, *v3;\n    uint32_t v4;\n\n    v2 = a1;\n    v3 = (void *)(uint32_t)v1;\n    v4 = 6;\n    do {\n        v2 = (void *)((uint32_t)v2 + 4);\n        v3 = (void *)((uint32_t)v3 + 4);\n        *(uint32_u *)v3 = *(uint32_u *)v2;\n        v4 = v4 - 1;\n    } while (v4 != 0);\n    return v1;\n}\n";
        assert_eq!(
            copy_structs(text),
            "typedef struct { uint32_t w[6]; } copy_uint32_6;\nuint32_t f(void *a1, uint32_t v1)\n{\n    void *v2, *v3;\n    uint32_t v4;\n\n    v2 = a1;\n    v3 = (void *)(uint32_t)v1;\n    *(copy_uint32_6 *)((uint32_t)v3 + 4) = *(copy_uint32_6 *)((uint32_t)v2 + 4);\n    return v1;\n}\n"
        );
    }

    #[test]
    fn word_fills_become_memsets() {
        let text = "void f(void *a1)\n{\n    void *v1;\n    uint64_t v2;\n\n    v1 = (uint8_t *)((uint32_t)a1 - 8);\n    v2 = 6;\n    do {\n        v1 = (uint8_t *)((uint32_t)v1 + 8);\n        *(uint64_u *)v1 = 0;\n        v2 = v2 - 1;\n    } while (v2 != 0);\n    return;\n}\n";
        assert_eq!(
            fill(text),
            "void *memset(void *, int, unsigned int);\nvoid f(void *a1)\n{\n    void *v1;\n    uint64_t v2;\n\n    v1 = (uint8_t *)((uint32_t)a1 - 8);\n    memset((uint64_t *)((uint8_t *)v1 + 8), 0, 48);\n    return;\n}\n"
        );
    }

    #[test]
    fn typed_pointer_steps_index_too() {
        let text = "void f(void *a1)\n{\n    void *v2;\n    uint64_t v3;\n\n    v2 = (uint8_t *)((uint32_t)a1 - 4);\n    v3 = 11;\n    do {\n        v2 = (uint8_t *)((uint32_t)v2 + 4);\n        *(uint32_u *)v2 = 0;\n        v3 = v3 - 1;\n    } while (v3 != 0);\n}\n";
        assert_eq!(
            counted(text, false),
            "void f(void *a1)\n{\n    int32_t i1;\n    void *v2;\n    uint64_t v3;\n\n    v2 = (uint8_t *)((uint32_t)a1 - 4);\n    for (i1 = 0; i1 < 11; i1++) {\n        *(uint32_u *)((uint32_t)v2 + 4 + i1 * 4) = 0;\n    }\n}\n"
        );
    }

    #[test]
    fn scaled_up_counters_become_indices() {
        let text = "void f(void)\n{\n    uint32_t v1;\n\n    v1 = 0;\n    do {\n        g((uint32_t)v1 + *(uint32_u *)&h);\n        v1 = v1 + 1280;\n    } while ((uint32_t)v1 < 7680);\n    return;\n}\n";
        assert_eq!(
            upcount(text, false),
            "void f(void)\n{\n    uint32_t i1;\n    uint32_t v1;\n\n    for (i1 = 0; i1 < 6; i1++) {\n        g((i1 * 1280) + *(uint32_u *)&h);\n    }\n    return;\n}\n"
        );
    }

    #[test]
    fn mid_body_counters_and_their_pointers_fold() {
        let text = "void f(uint32_t a1)\n{\n    uint32_t v6, v8;\n\n    v6 = a1;\n    v8 = 0;\n    do {\n        *(uint32_u *)v6 = v8;\n        v6 = v6 + 16;\n        v8 = v8 + 1;\n        r5 = __clobbered_r5;\n    } while ((uint32_t)v8 < 31);\n}\n";
        assert_eq!(
            upcount(text, true),
            "void f(uint32_t a1)\n{\n    uint32_t i1;\n    uint32_t v6, v8;\n\n    v6 = a1;\n    for (i1 = 0; i1 < 31; i1++) {\n        *(uint32_u *)((uint32_t)v6 + i1 * 16) = i1;\n        r5 = __clobbered_r5;\n    }\n}\n"
        );
        assert!(upcount(text, false).contains("        v6 = v6 + 16;\n        r5"));
    }

    #[test]
    fn loops_with_live_pointers_stay() {
        let text = "uint32_t f(uint32_t a1)\n{\n    uint32_t v1, v2;\n\n    v1 = a1;\n    v2 = 4;\n    do {\n        v1 = v1 + 4;\n        *(uint32_u *)v1 = 0;\n        v2 = v2 - 1;\n    } while (v2 != 0);\n    return v1;\n}\n";
        assert!(
            counted(text, false).contains("for (i1 = 0; i1 < 4; i1++) {\n        v1 = v1 + 4;")
        );
    }
}
