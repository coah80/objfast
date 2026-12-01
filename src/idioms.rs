use std::sync::LazyLock;

use regex::{Captures, Regex};

static UNDEF_HIGH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\(\((?:uint32_t|uint64_t)\)__undef32\(\) << 32\) \| (?:\(uint32_t\))?(\w+)")
        .unwrap()
});
static UNDEF_STORE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^[ \t]+[^\n;=]+ = __undef32\(\);\n").unwrap());
static SIGN_SHIFT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r" >> 31\) \^ 1\b").unwrap());
static CAST_BEFORE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\((?:u?int(?:32|64)_t)\)$").unwrap());
static DIVISION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^[ \t]+(\w+) = (\w+) / \(?(\w+)\)?;\n").unwrap());
static IF_OPEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([ \t]*)if \(.*\) \{$").unwrap());
static ASSIGN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(v\d+) = (.+);$").unwrap());
static ELSE_IF: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\} else (if \(.*\) \{)$").unwrap());
static RETURN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^return (\((?:[\w ]+\*?)\))?(\w+);$").unwrap());
static ALIAS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^    (v\d+) = (a\d+);$").unwrap());
static DECL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^    ((?:(?:const|volatile|struct|union|unsigned|signed) )*\w+) ([^=;()]+);$")
        .unwrap()
});
static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[A-Za-z_]\w*\b").unwrap());
static RECEIVER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\(\(fn_t\)\*\(u?int32_u \*\)(?:",
        r"\((?P<field>\w+)->f0x0_32(?: \+ (?:0x[0-9a-f]+|\d+))?\)",
        r"|\(\*\(uint32_u \*\)\(uint32_t\)(?P<deref>\w+)(?: \+ (?:0x[0-9a-f]+|\d+))?\)",
        r"|\*\(uint32_u \*\)\(uint32_t\)(?P<slot>\w+)",
        r")\)\(\)"
    ))
    .unwrap()
});
static STEP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\w+) = (\w+) \+ (\d+);$").unwrap());

fn body_start(text: &str) -> usize {
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        at += line.len();
        if line.trim_end() == "{" {
            return at;
        }
    }
    text.len()
}

fn mentions(text: &str, name: &str) -> usize {
    WORD.find_iter(text).filter(|w| w.as_str() == name).count()
}

fn assigned(text: &str, name: &str) -> usize {
    let pattern = format!(
        r"(?m)(?:^[ \t]*{0} (?:[-+*/%&|^]|<<|>>)?= |&{0}\b|\b{0}\+\+|\b{0}--|\+\+{0}\b|--{0}\b)",
        regex::escape(name)
    );
    Regex::new(&pattern).unwrap().find_iter(text).count()
}

fn matching_back(bytes: &[u8], close: usize) -> Option<usize> {
    let mut depth = 0usize;
    for i in (0..=close).rev() {
        match bytes[i] {
            b')' => depth += 1,
            b'(' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

pub fn undef32(text: &str) -> String {
    let text = UNDEF_HIGH.replace_all(text, "$1");
    UNDEF_STORE.replace_all(&text, "").into_owned()
}

pub fn sign_shift(text: &str) -> String {
    let mut out = text.to_string();
    let sites: Vec<(usize, usize)> =
        SIGN_SHIFT.find_iter(text).map(|m| (m.start(), m.end())).collect();
    for (start, end) in sites.into_iter().rev() {
        let close = start + " >> 31".len();
        let Some(open) = matching_back(out.as_bytes(), close) else { continue };
        let inner = out[open + 1..start].to_string();
        let from = CAST_BEFORE.find(&out[..open]).map_or(open, |m| m.start());
        out.replace_range(from..end, &format!("((int32_t)({inner}) >= 0)"));
    }
    out
}

pub fn modulo(text: &str) -> String {
    let mut out = text.to_string();
    let divisions: Vec<(String, String, String, String)> = DIVISION
        .captures_iter(text)
        .map(|c| (c[0].to_string(), c[1].to_string(), c[2].to_string(), c[3].to_string()))
        .collect();
    for (line, quotient, dividend, divisor) in divisions {
        let use_site = Regex::new(&format!(
            r"\b{d} - (?:\({q}\)|{q}\b) \* (?:\({v}\)|{v}\b)",
            d = regex::escape(&dividend),
            q = regex::escape(&quotient),
            v = regex::escape(&divisor)
        ))
        .unwrap();
        if !use_site.is_match(&out) {
            continue;
        }
        out = use_site.replace_all(&out, format!("{dividend} % {divisor}")).into_owned();
        let without = out.replacen(&line, "", 1);
        let body = body_start(&without);
        let used = without[body..]
            .lines()
            .filter(|l| !DECL.is_match(l))
            .any(|l| mentions(l, &quotient) > 0);
        if !used {
            out = without;
        }
    }
    out
}

pub fn for_break(text: &str) -> String {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        if let Some(rewritten) = rewrite_for_break(&lines, i) {
            out.extend(rewritten.0);
            i = rewritten.1;
        } else {
            out.push(lines[i].to_string());
            i += 1;
        }
    }
    out.concat()
}

fn rewrite_for_break(lines: &[&str], at: usize) -> Option<(Vec<String>, usize)> {
    let head = lines[at].trim_end();
    let indent = &head[..head.len() - head.trim_start().len()];
    if head.trim_start() != "for (;;) {" {
        return None;
    }
    let close = (at + 1..lines.len()).find(|&j| lines[j].trim_end() == format!("{indent}}}"))?;
    let inner = format!("{indent}    ");
    let deeper = format!("{indent}        ");
    if close < at + 7 {
        return None;
    }
    let tail: Vec<&str> = lines[close - 6..close].iter().map(|l| l.trim_end()).collect();
    let mut k = 0;
    let cond = tail[k].strip_prefix(&inner)?.strip_prefix("if (")?.strip_suffix(") {")?;
    k += 1;
    let step_line = tail[k].strip_prefix(&deeper)?;
    let step = STEP.captures(step_line)?;
    if step[1] != step[2] {
        return None;
    }
    let (var, amount) = (step[1].to_string(), step[3].to_string());
    k += 1;
    if tail[k] != format!("{inner}}} else {{") {
        return None;
    }
    k += 1;
    let after = tail[k].strip_prefix(&deeper)?;
    k += 1;
    if tail[k] != format!("{deeper}break;") || tail[k + 1] != format!("{inner}}}") {
        return None;
    }
    let body_end = close - 6;
    if lines[at + 1..body_end].iter().any(|l| {
        let t = l.trim();
        t == "break;" || t == "continue;"
    }) {
        return None;
    }
    let advanced = Regex::new(&format!(
        r"^(\(uint32_t\))?{v} \+ {n} != (.+)$",
        v = regex::escape(&var),
        n = regex::escape(&amount)
    ))
    .unwrap();
    let c = advanced.captures(cond)?;
    let test = format!("{}{} != {}", c.get(1).map_or("", |m| m.as_str()), var, &c[2]);
    let mut out = vec![format!("{indent}do {{\n")];
    out.extend(lines[at + 1..body_end].iter().map(|l| l.to_string()));
    out.push(format!("{inner}{var} = {var} + {amount};\n"));
    out.push(format!("{indent}}} while ({test});\n"));
    out.push(format!("{indent}{after}\n"));
    Some((out, close + 1))
}

fn early_sites(text: &str) -> Vec<usize> {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    (0..lines.len()).filter(|&i| early_plan(&lines, i).is_some()).collect()
}

struct Early {
    indent: String,
    value: String,
    cast: String,
    else_if: Option<String>,
    close: usize,
}

fn early_plan(lines: &[&str], i: usize) -> Option<Early> {
    let head = lines.get(i)?.trim_end();
    let indent = IF_OPEN.captures(head)?[1].to_string();
    let inner = format!("{indent}    ");
    let assign = ASSIGN.captures(lines.get(i + 1)?.trim_end().strip_prefix(&inner)?)?;
    let var = assign[1].to_string();
    let value = assign[2].to_string();
    let joint = lines.get(i + 2)?.trim_end().strip_prefix(&indent)?;
    let else_if =
        if joint == "} else {" { None } else { Some(ELSE_IF.captures(joint)?[1].to_string()) };
    let closing = format!("{indent}}}");
    let close = (i + 3..lines.len()).find(|&j| lines[j].trim_end() == closing)?;
    let next = (close + 1..lines.len()).find(|&j| !lines[j].trim().is_empty())?;
    let ret = RETURN.captures(lines[next].trim_end().strip_prefix(&indent)?)?;
    if ret[2] != var {
        return None;
    }
    let cast = ret.get(1).map_or(String::new(), |m| m.as_str().to_string());
    Some(Early { indent, value, cast, else_if, close })
}

pub fn early_moves(text: &str) -> Vec<String> {
    (0..early_sites(text).len()).map(|i| format!("early@{i}")).collect()
}

pub fn early(text: &str, site: usize) -> String {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let Some(&i) = early_sites(text).get(site) else { return text.to_string() };
    let Some(plan) = early_plan(&lines, i) else { return text.to_string() };
    let indent = &plan.indent;
    let value = if plan.cast.is_empty() {
        plan.value.clone()
    } else {
        format!("{}({})", plan.cast, plan.value)
    };
    let mut out: Vec<String> = lines[..=i].iter().map(|l| l.to_string()).collect();
    out.push(format!("{indent}    return {value};\n"));
    out.push(format!("{indent}}}\n"));
    match &plan.else_if {
        Some(cond) => {
            out.push(format!("{indent}{cond}\n"));
            out.extend(lines[i + 3..].iter().map(|l| l.to_string()));
        }
        None => {
            let inner = format!("{indent}    ");
            for line in &lines[i + 3..plan.close] {
                out.push(match line.strip_prefix(&inner) {
                    Some(rest) => format!("{indent}{rest}"),
                    None => line.to_string(),
                });
            }
            out.extend(lines[plan.close + 1..].iter().map(|l| l.to_string()));
        }
    }
    out.concat()
}

fn param_type(text: &str, name: &str) -> Option<String> {
    let head = text[..body_start(text)].trim_end_matches(['{', '\n', ' ']);
    let close = head.rfind(')')?;
    let open = matching_back(head.as_bytes(), close)?;
    head[open + 1..close].split(',').map(str::trim).find_map(|p| {
        let ty = p.strip_suffix(name)?;
        ty.ends_with([' ', '*']).then(|| ty.trim_end().to_string())
    })
}

fn local_type(text: &str, name: &str) -> Option<(usize, String, String)> {
    let body = body_start(text);
    let mut at = body;
    for line in text[body..].split_inclusive('\n') {
        if let Some(c) = DECL.captures(line.trim_end()) {
            let items: Vec<&str> = c[2].split(", ").collect();
            if let Some(item) = items.iter().find(|it| it.trim_start_matches('*') == name) {
                let stars = &item[..item.len() - name.len()];
                let ty =
                    if stars.is_empty() { c[1].to_string() } else { format!("{} {stars}", &c[1]) };
                let rest: Vec<&str> =
                    items.into_iter().filter(|it| it.trim_start_matches('*') != name).collect();
                let replacement = if rest.is_empty() {
                    String::new()
                } else {
                    format!("    {} {};\n", &c[1], rest.join(", "))
                };
                return Some((at, line.to_string(), format!("{ty}\u{0}{replacement}")));
            }
        } else if !line.trim().is_empty() {
            return None;
        }
        at += line.len();
    }
    None
}

fn alias_sites(text: &str) -> Vec<(String, String)> {
    let body = body_start(text);
    let rest = &text[body..];
    rest.lines()
        .filter_map(|l| ALIAS.captures(l).map(|c| (c[1].to_string(), c[2].to_string())))
        .filter(|(v, a)| {
            assigned(rest, v) == 1
                && assigned(rest, a) == 0
                && param_type(text, a).is_some()
                && local_type(text, v).is_some()
        })
        .collect()
}

pub fn unalias_moves(text: &str) -> Vec<String> {
    (0..alias_sites(text).len()).map(|i| format!("unalias@{i}")).collect()
}

fn normal(ty: &str) -> String {
    ty.replace(" *", "*").replace(' ', "")
}

pub fn unalias(text: &str, site: usize) -> String {
    let Some((var, param)) = alias_sites(text).into_iter().nth(site) else {
        return text.to_string();
    };
    let (Some(pty), Some((decl_at, decl_line, packed))) =
        (param_type(text, &param), local_type(text, &var))
    else {
        return text.to_string();
    };
    let (vty, replacement_decl) = packed.split_once('\u{0}').unwrap();
    let with =
        if normal(vty) == normal(&pty) { param.clone() } else { format!("(({vty}){param})") };
    let mut out = String::with_capacity(text.len());
    out.push_str(&text[..decl_at]);
    out.push_str(replacement_decl);
    let after = &text[decl_at + decl_line.len()..];
    let assignment = format!("    {var} = {param};\n");
    let after = after.replacen(&assignment, "", 1);
    let word = Regex::new(&format!(r"\b{}\b", regex::escape(&var))).unwrap();
    out.push_str(&word.replace_all(&after, |_: &Captures| with.clone()));
    out
}

static TEMP_LOAD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^[ \t]+(v\d+) = ([^;=\n]+);\n").unwrap());
static CALL_PAREN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\w\(").unwrap());

fn pure_load(expr: &str) -> bool {
    (expr.contains("->") || expr.starts_with('*'))
        && !expr.contains("fn_")
        && !expr.contains("fn_t")
        && !CALL_PAREN.is_match(expr)
}

fn arg_uses(text: &str, name: &str) -> Vec<(usize, usize, bool)> {
    let word = Regex::new(&format!(r"\b{}\b", regex::escape(name))).unwrap();
    word.find_iter(text)
        .map(|m| {
            let before = text[..m.start()].trim_end();
            let after = text[m.end()..].trim_start();
            let opened = before.ends_with('(') && {
                let b = before[..before.len() - 1].trim_end();
                b.ends_with(|c: char| c.is_alphanumeric() || c == '_' || c == ')')
            };
            let arg = (before.ends_with(',') || opened)
                && (after.starts_with(',') || after.starts_with(')'));
            (m.start(), m.end(), arg)
        })
        .collect()
}

fn reread_sites(text: &str) -> Vec<(String, String, String)> {
    let body = body_start(text);
    let rest = &text[body..];
    TEMP_LOAD
        .captures_iter(rest)
        .filter(|c| pure_load(&c[2]) && assigned(rest, &c[1]) == 1)
        .filter(|c| arg_uses(rest, &c[1]).iter().any(|u| u.2))
        .map(|c| (c[0].to_string(), c[1].to_string(), c[2].to_string()))
        .collect()
}

pub fn reread_moves(text: &str) -> Vec<String> {
    (0..reread_sites(text).len()).map(|i| format!("vre@{i}")).collect()
}

pub fn reread(text: &str, site: usize) -> String {
    let Some((line, var, expr)) = reread_sites(text).into_iter().nth(site) else {
        return text.to_string();
    };
    let body = body_start(text);
    let Some(at) = text[body..].find(&line).map(|i| body + i) else { return text.to_string() };
    let after = &text[at + line.len()..];
    let mut out = String::with_capacity(text.len() + 64);
    out.push_str(&text[..at]);
    let mut last = 0;
    for (s, e, arg) in arg_uses(after, &var) {
        out.push_str(&after[last..s]);
        if arg {
            out.push_str(&format!("(void *){expr}"));
        } else {
            out.push_str(&format!("({expr})"));
        }
        last = e;
    }
    out.push_str(&after[last..]);
    out
}

static STRUCT_OUT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^([ \t]+)(fn_[0-9A-F]{8}\(\(uint32_t\)&(\w+)\.f([0-9a-f]+), [^;\n]*\))((?: /\* likely \*/)?;)\n")
        .unwrap()
});

pub fn struct_out_moves(text: &str) -> Vec<String> {
    let body = body_start(text);
    (0..STRUCT_OUT.find_iter(&text[body..]).count()).map(|i| format!("sret@{i}")).collect()
}

pub fn struct_out(text: &str, site: usize) -> String {
    let body = body_start(text);
    let Some(c) = STRUCT_OUT.captures_iter(&text[body..]).nth(site) else {
        return text.to_string();
    };
    let whole = c.get(0).unwrap();
    let (at, end) = (body + whole.start(), body + whole.end());
    let (local, field) = (c[3].to_string(), c[4].to_string());
    let Ok(high) = u32::from_str_radix(&field, 16) else { return text.to_string() };
    let Some(low) = high.checked_sub(8) else { return text.to_string() };
    let name = (1..).map(|i| format!("pv{i}")).find(|n| mentions(text, n) == 0).unwrap();
    let first = Regex::new(&format!(r"\b{}\.f{}\b", regex::escape(&local), field)).unwrap();
    let rotated =
        Regex::new(&format!(r"rol64\(\(u?int32_t\){}\.f{:x}, 32\)", regex::escape(&local), low))
            .unwrap();
    let second = Regex::new(&format!(r"\b{}\.f{:x}\b", regex::escape(&local), low)).unwrap();
    let rest = first.replace_all(&text[end..], format!("{name}->f0"));
    let rest = rotated.replace_all(&rest, format!("rol64((uint64_t){name}->f8, 32)"));
    let rest = second.replace_all(&rest, format!("{name}->f8"));
    format!(
        "{}    struct {{ uint64_t f0; uint32_t f8; }} *{name};\n{}{}{name} = (void *){}{}\n{}",
        &text[..body],
        &text[body..at],
        &c[1],
        &c[2],
        &c[5],
        rest
    )
}

static OFFSET_NULL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^([ \t]*)if \((\(?(?:\(\w+\))?)(v\d+)(\)?) != -(\d+|0x[0-9a-f]+)\) \{$")
        .unwrap()
});

fn offset_null_sites(text: &str) -> Vec<(usize, usize, String, String)> {
    OFFSET_NULL
        .captures_iter(text)
        .filter_map(|c| {
            let m = c.get(0).unwrap();
            let (var, k) = (c[3].to_string(), c[5].to_string());
            let shifted =
                Regex::new(&format!(r"\b{} \+ {}\b", regex::escape(&var), regex::escape(&k)))
                    .unwrap();
            shifted.is_match(&text[m.end()..]).then(|| (m.start(), m.end(), var, k))
        })
        .collect()
}

pub fn offset_null_moves(text: &str) -> Vec<String> {
    (0..offset_null_sites(text).len()).map(|i| format!("nullofs@{i}")).collect()
}

pub fn offset_null(text: &str, site: usize) -> String {
    let Some((start, end, var, k)) = offset_null_sites(text).into_iter().nth(site) else {
        return text.to_string();
    };
    let c = OFFSET_NULL.captures(&text[start..end]).unwrap();
    let indent = &c[1];
    let shifted =
        Regex::new(&format!(r"\b{} \+ {}\b", regex::escape(&var), regex::escape(&k))).unwrap();
    format!(
        "{}{indent}{var} = {var} + {k};\n{indent}if ({}{var}{} != 0) {{{}",
        &text[..start],
        &c[2],
        &c[4],
        shifted.replace_all(&text[end..], var.as_str())
    )
}

pub fn recv_moves(text: &str) -> Vec<String> {
    (0..RECEIVER.find_iter(text).count()).map(|i| format!("recv@{i}")).collect()
}

pub fn recv(text: &str, site: usize) -> String {
    let Some(c) = RECEIVER.captures_iter(text).nth(site) else { return text.to_string() };
    let whole = c.get(0).unwrap();
    let arg = if let Some(m) = c.name("field") {
        format!("(int32_t){}", m.as_str())
    } else {
        c.name("deref").or_else(|| c.name("slot")).unwrap().as_str().to_string()
    };
    let end = whole.end() - 1;
    format!("{}{}{}", &text[..end], arg, &text[end..])
}

static OUT_R3: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([ \t]*)(\S.*?)(?:, )?/\*out r3\*/ &(v\d+)\)((?: /\* likely \*/)?;)$").unwrap()
});

fn indent_of(line: &str) -> &str {
    &line[..line.len() - line.trim_start().len()]
}

fn plain_statement(line: &str) -> bool {
    let t = line.trim();
    t.ends_with(';') && !t.contains('{') && !t.contains('}') && !t.starts_with("return")
}

pub fn out_result(text: &str, inline: bool) -> String {
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    let mut i = 0;
    while i < lines.len() {
        let Some(c) = OUT_R3.captures(&lines[i]) else {
            i += 1;
            continue;
        };
        let (indent, call, var, tail) =
            (c[1].to_string(), c[2].to_string(), c[3].to_string(), c[4].to_string());
        if call.contains(" = ") && !call.starts_with('(') {
            i += 1;
            continue;
        }
        lines[i] = format!("{indent}{var} = {call}){tail}");
        let mut moved = Vec::new();
        let mut j = i;
        while j > 0 && i - j < 3 {
            let prev = &lines[j - 1];
            if indent_of(prev) != indent || !plain_statement(prev) {
                break;
            }
            j -= 1;
            if mentions(prev, &var) > 0 && assigned(prev, &var) == 0 {
                moved.push(j);
            }
        }
        let mut at = i;
        for &k in &moved {
            let line = lines.remove(k);
            at -= 1;
            lines.insert(at + 1, line);
        }
        i = at + 1;
    }
    let mut out = lines.join("\n");
    if text.ends_with('\n') {
        out.push('\n');
    }
    if inline { inline_results(&out) } else { out }
}

fn inline_results(text: &str) -> String {
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    let body = text[..body_start(text)].lines().count();
    let mut i = body;
    while i + 1 < lines.len() {
        let Some(c) = ASSIGN.captures(lines[i].trim()) else {
            i += 1;
            continue;
        };
        let (var, value) = (c[1].to_string(), c[2].to_string());
        let next = lines[i + 1].trim().to_string();
        let use_at = next.rfind(&format!(" = {var};"));
        let total: usize =
            lines[body..].iter().filter(|l| !DECL.is_match(l)).map(|l| mentions(l, &var)).sum();
        if !value.contains('(') || use_at.is_none() || total != 2 || mentions(&next, &var) != 1 {
            i += 1;
            continue;
        }
        let indent = indent_of(&lines[i]).to_string();
        let lhs = &next[..use_at.unwrap()];
        lines[i] = format!("{indent}{lhs} = {value};");
        lines.remove(i + 1);
        i += 1;
    }
    let mut out = lines.join("\n");
    if text.ends_with('\n') {
        out.push('\n');
    }
    out
}

static CTOR_SITE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?m)^([ \t]*)if \(\(uint32_t\)(v\d+) != 0\) \{\n([ \t]+)(fn_[0-9A-F]{8})\((v\d+)((?:, [^;\n]*)?)\)",
        r"((?: /\* likely \*/)?);\n((?:[ \t]+\*\(uint32_u \*\)\(uint32_t\)(v\d+) = [^;\n]+;\n)?)",
        r"[ \t]*\} else \{\n[ \t]+(v\d+) = 0;\n[ \t]*\}\n"
    ))
    .unwrap()
});

pub fn ctor_result(text: &str, returned: bool) -> String {
    let sites: Vec<(usize, usize)> = CTOR_SITE
        .captures_iter(text)
        .filter(|c| c[5] == c[2] && c[10] == c[2] && c.get(9).is_none_or(|s| s.as_str() == &c[2]))
        .map(|c| (c.get(0).unwrap().start(), c.get(0).unwrap().end()))
        .collect();
    let mut out = text.to_string();
    let mut decls = String::new();
    let mut taken: Vec<String> = Vec::new();
    for (start, end) in sites.into_iter().rev() {
        let c = CTOR_SITE.captures(&out[start..end]).unwrap();
        let (ind, var, inner, call, args, likely, store) =
            (&c[1], &c[2], &c[3], &c[4], &c[6], &c[7], &c[8]);
        let name = (1..)
            .map(|i| format!("p{i}"))
            .find(|n| mentions(&out, n) == 0 && !taken.contains(n))
            .unwrap();
        taken.push(name.clone());
        let ty = local_type(&out, var)
            .map(|(_, _, t)| t.split('\0').next().unwrap_or("uint32_t").to_string())
            .unwrap_or_else(|| "uint32_t".to_string());
        let body = if returned {
            format!("{inner}{name} = {call}({var}{args}){likely};\n{store}")
        } else {
            format!("{inner}{call}({var}{args}){likely};\n{store}{inner}{name} = {var};\n")
        };
        let block = format!(
            "{ind}if ((uint32_t){var} != 0) {{\n{body}{ind}}} else {{\n{inner}{name} = 0;\n{ind}}}\n"
        );
        let use_re = Regex::new(&format!(r"\b{}\b", regex::escape(var))).unwrap();
        let rest = use_re.replace_all(&out[end..], name.as_str()).into_owned();
        out = format!("{}{}{}", &out[..start], block, rest);
        let sep = if ty.ends_with('*') { "" } else { " " };
        decls.push_str(&format!("    {ty}{sep}{name};\n"));
    }
    if decls.is_empty() {
        return out;
    }
    let body = body_start(&out);
    format!("{}{}{}", &out[..body], decls, &out[body..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn undef32_drops_the_fake_high_word() {
        let text = "void f(uint32_t a1)\n{\n    uint32_t v4, v8;\n\n    v8 = ((uint32_t)__undef32() << 32) | (uint32_t)v4;\n    *(uint32_u *)&local_30[4] = __undef32();\n    g(v8);\n}\n";
        let out = undef32(text);
        assert!(out.contains("    v8 = v4;\n"));
        assert!(!out.contains("__undef32"));
    }

    #[test]
    fn sign_shift_becomes_a_compare() {
        let text = "uint32_t f(uint32_t a1)\n{\n    return (uint32_t)(v3 >> 31) ^ 1;\n}\n";
        assert!(sign_shift(text).contains("return ((int32_t)(v3) >= 0);"));
        let call = "    v3 = (uint32_t)((uint32_t)g(a2, a3) >> 31) ^ 1;\n";
        assert_eq!(sign_shift(call), "    v3 = ((int32_t)((uint32_t)g(a2, a3)) >= 0);\n");
    }

    #[test]
    fn modulo_replaces_divide_multiply_subtract() {
        let text = "void f(uint32_t a1)\n{\n    uint32_t v3, v4, v6, v7;\n\n    v7 = v6 / (v3);\n    if (v4 == v6 - (v7) * v3) {\n        g();\n    }\n}\n";
        let out = modulo(text);
        assert!(out.contains("if (v4 == v6 % v3) {"));
        assert!(!out.contains("v7 = v6 /"));
    }

    #[test]
    fn for_break_becomes_do_while() {
        let text = "void f(uint32_t a1, uint32_t a2)\n{\n    uint32_t v1;\n\n    if ((uint32_t)a2 != (uint32_t)a1) {\n        for (;;) {\n            v1 = g(a1, 0);\n            if ((uint32_t)a1 + 72 != (uint32_t)a2) {\n                a1 = a1 + 72;\n            } else {\n                a1 = v1;\n                break;\n            }\n        }\n    }\n    return;\n}\n";
        let out = for_break(text);
        assert!(out.contains("        do {\n            v1 = g(a1, 0);\n            a1 = a1 + 72;\n        } while ((uint32_t)a1 != (uint32_t)a2);\n        a1 = v1;\n    }\n"), "{out}");
    }

    #[test]
    fn early_returns_the_guard_value() {
        let text = "uint32_t f(uint32_t a1, uint32_t a3)\n{\n    uint32_t v1;\n\n    if (a3 > 0x3ffffffe) {\n        v1 = 0x8007000e;\n    } else {\n        v1 = g(a1, a3);\n        if (v1 >= 0) {\n            h(a1);\n        }\n    }\n    return v1;\n}\n";
        assert_eq!(early_moves(text), vec!["early@0"]);
        let out = early(text, 0);
        assert!(out.contains("    if (a3 > 0x3ffffffe) {\n        return 0x8007000e;\n    }\n    v1 = g(a1, a3);\n    if (v1 >= 0) {\n        h(a1);\n    }\n    return v1;\n"), "{out}");
        let chain = "int32_t f(uint32_t a1)\n{\n    int32_t v1;\n\n    if (v1 == -1) {\n        v1 = 0xffffffff;\n    } else if (g(a1) == 0) {\n        h();\n    }\n    return (int32_t)v1;\n}\n";
        let out = early(chain, 0);
        assert!(out.contains("    if (v1 == -1) {\n        return (int32_t)(0xffffffff);\n    }\n    if (g(a1) == 0) {\n        h();\n    }\n"), "{out}");
    }

    #[test]
    fn unalias_uses_the_parameter() {
        let text = "void f(struct s_x *a1)\n{\n    struct s_x *v1;\n\n    v1 = a1;\n    v1->f0x8_32 = 0;\n    g(v1);\n}\n";
        assert_eq!(unalias_moves(text), vec!["unalias@0"]);
        assert_eq!(
            unalias(text, 0),
            "void f(struct s_x *a1)\n{\n\n    a1->f0x8_32 = 0;\n    g(a1);\n}\n"
        );
        let mixed = "void f(uint32_t a1)\n{\n    struct s_x *v1;\n    uint32_t v2;\n\n    v1 = a1;\n    v2 = v1->f0x4_32;\n}\n";
        assert!(unalias(mixed, 0).contains("v2 = ((struct s_x *)a1)->f0x4_32;"));
        let reassigned = "void f(uint32_t a1)\n{\n    uint32_t v1;\n\n    v1 = a1;\n    a1 = 3;\n    g(v1);\n}\n";
        assert!(unalias_moves(reassigned).is_empty());
    }

    #[test]
    fn reread_drops_the_temp_and_passes_a_pointer() {
        let text = "void f(uint32_t a1, uint32_t a2)\n{\n    uint32_t v2;\n\n    if (v1->f0x4_32 <= 1) {\n        v2 = v1->f0x44_32;\n        if (v2 != 0) {\n            ((fn_t)*(uint32_u *)(*(uint32_u *)v2 + 16))(v2, a2);\n        }\n    }\n}\n";
        assert_eq!(reread_moves(text), vec!["vre@0"]);
        let out = reread(text, 0);
        assert!(out.contains("        if ((v1->f0x44_32) != 0) {\n            ((fn_t)*(uint32_u *)(*(uint32_u *)(v1->f0x44_32) + 16))((void *)v1->f0x44_32, a2);\n"), "{out}");
    }

    #[test]
    fn sret_reads_through_the_returned_pointer() {
        let text = "void f(uint32_t a1)\n{\n    uint32_t local_40;\n\n    if (a1 != 1) {\n        fn_82AC08A0((uint32_t)&local_38.f38, (uint32_t)&local_40);\n        fn_82AC0488((uint32_t)a1, local_38.f38, rol64((int32_t)local_38.f30, 32));\n    }\n}\n";
        assert_eq!(struct_out_moves(text), vec!["sret@0"]);
        let out = struct_out(text, 0);
        assert!(
            out.contains(
                "{\n    struct { uint64_t f0; uint32_t f8; } *pv1;\n    uint32_t local_40;"
            ),
            "{out}"
        );
        assert!(out.contains("        pv1 = (void *)fn_82AC08A0((uint32_t)&local_38.f38, (uint32_t)&local_40);\n        fn_82AC0488((uint32_t)a1, pv1->f0, rol64((uint64_t)pv1->f8, 32));\n"), "{out}");
    }

    #[test]
    fn nullofs_tests_the_shifted_pointer() {
        let text = "uint32_t f(uint32_t a1)\n{\n    *(uint32_u *)(uint32_t)v3 = v2;\n    if (v3 != -4) {\n        v4 = g((uint32_t)v3 + 4, a1);\n    } else {\n        v4 = 0;\n    }\n    return v4;\n}\n";
        assert_eq!(offset_null_moves(text), vec!["nullofs@0"]);
        let out = offset_null(text, 0);
        assert!(
            out.contains(
                "    v3 = v3 + 4;\n    if (v3 != 0) {\n        v4 = g((uint32_t)v3, a1);\n"
            ),
            "{out}"
        );
    }

    #[test]
    fn recv_passes_the_object() {
        let text = "    if ((int32_t)((fn_t)*(int32_u *)(v3->f0x0_32 + 504))() /* likely */ != 0) {\n    ((fn_t)*(uint32_u *)(*(uint32_u *)(uint32_t)a1 + 8))();\n";
        assert_eq!(recv_moves(text), vec!["recv@0", "recv@1"]);
        assert!(recv(text, 0).contains("(v3->f0x0_32 + 504))((int32_t)v3)"));
        assert!(recv(text, 1).contains("(uint32_t)a1 + 8))(a1);"));
    }

    #[test]
    fn out_result_assigns_and_reorders() {
        let text = "void f(struct s *a1)\n{\n    uint32_t v6, v7;\n\n    v6 = g();\n    if (v6 != 0) {\n        a1->f0x24_32 = v7;\n        a1->f0x24_32 = v6;\n        h(v6, 1, 0, /*out r3*/ &v7);\n    }\n}\n";
        let out = out_result(text, false);
        assert!(out.contains(
            "        a1->f0x24_32 = v6;\n        v7 = h(v6, 1, 0);\n        a1->f0x24_32 = v7;\n"
        ));
        let out = out_result(text, true);
        assert!(
            out.contains("        a1->f0x24_32 = v6;\n        a1->f0x24_32 = h(v6, 1, 0);\n    }")
        );
        let lone = "    k(/*out r3*/ &v2) /* likely */;\n";
        assert_eq!(out_result(lone, false), "    v2 = k() /* likely */;\n");
    }

    #[test]
    fn ctor_result_keeps_the_new_object() {
        let text = "uint32_t f(uint32_t a1)\n{\n    uint32_t v2;\n\n    v2 = alloc(8);\n    if ((uint32_t)v2 != 0) {\n        fn_8263A510(v2, 18, a1);\n        *(uint32_u *)(uint32_t)v2 = (uint32_t)lbl_X;\n    } else {\n        v2 = 0;\n    }\n    use(v2);\n    return v2;\n}\n";
        let out = ctor_result(text, true);
        assert!(out.contains("    uint32_t p1;\n"));
        assert!(out.contains("        p1 = fn_8263A510(v2, 18, a1);\n"));
        assert!(out.contains("        p1 = 0;\n    }\n    use(p1);\n    return p1;\n"));
        let out = ctor_result(text, false);
        assert!(
            out.contains(
                "        *(uint32_u *)(uint32_t)v2 = (uint32_t)lbl_X;\n        p1 = v2;\n"
            )
        );
    }
}
