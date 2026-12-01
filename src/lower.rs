use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::sync::LazyLock;

use anyhow::{Result, bail};
use regex::{Captures, NoExpand, Regex};

static FLOAT_TO_INT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"f(?:32|64)_unordered\(([A-Za-z_]\w*), ([A-Za-z_]\w*)\) \? 0x80000000(?:00000000)? : f(?:32|64)_to_i(32|64)_trunc_sat\(([A-Za-z_]\w*)\)",
    )
    .unwrap()
});

static ZERO_DIVISOR_TRAP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^[ \t]*if \(([A-Za-z_]\w*)\) __trap\("other"\);[ \t]*\n"#).unwrap()
});

const TERM: &str = r"(?:\(\w+\))?\w+";
const COND: &str = r"[^()]*(?:\([^()]*(?:\([^()]*\)[^()]*)*\)[^()]*)*";

static CARRY_MASK_AND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"\(~({TERM}) \+ ({TERM}) \+ \(({COND})\)\) & ")).unwrap()
});
static AND_CARRY_MASK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r" & \(~({TERM}) \+ ({TERM}) \+ \(({COND})\)\)")).unwrap()
});
static CARRY_MASK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"~({TERM}) \+ ({TERM}) \+ ")).unwrap());

static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b\w+\b").unwrap());

const SIGNED_TERM: &str = r"(?:\((?:u?int(?:8|16|32|64)_t)\))*[A-Za-z_]\w*(?:->\w+)*";

static SIGNS_EQUAL_PAIR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"\(\((?:\(uint32_t\))?~\(({SIGNED_TERM}) \^ ({SIGNED_TERM})\) >> 31\) \+ \(({SIGNED_TERM}) (>=|<=) ({SIGNED_TERM})\)\) & 1"
    ))
    .unwrap()
});

static SIGNS_EQUAL_CONSTANT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"\(\((?:\(uint32_t\))?\(({SIGNED_TERM}) \^ (0x[0-9a-f]+|\d+)\) >> 31\) \+ \(({SIGNED_TERM}) (<|<=|>|>=) (0x[0-9a-f]+|\d+)\)\) & 1"
    ))
    .unwrap()
});

static LEADING_CASTS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:\((?:u?int(?:8|16|32|64)_t)\))+").unwrap());

fn bare(term: &str) -> &str {
    LEADING_CASTS.find(term).map_or(term, |m| &term[m.end()..])
}

fn lower_signed_compares(text: &str) -> String {
    if !text.contains(">> 31) + (") {
        return text.to_string();
    }
    let text = SIGNS_EQUAL_PAIR.replace_all(text, |c: &Captures| {
        let (p, q) = (bare(&c[1]), bare(&c[2]));
        let (l, r) =
            if &c[4] == ">=" { (bare(&c[3]), bare(&c[5])) } else { (bare(&c[5]), bare(&c[3])) };
        if (p == l && q == r) || (p == r && q == l) {
            format!("((int32_t){l} < (int32_t){r})")
        } else {
            c[0].to_string()
        }
    });
    SIGNS_EQUAL_CONSTANT
        .replace_all(&text, |c: &Captures| {
            let (x, y) = (bare(&c[1]), bare(&c[3]));
            let (Some(flip), Some(k)) = (number(&c[2]), number(&c[5])) else {
                return c[0].to_string();
            };
            let (pivot, op, edge) = match &c[4] {
                "<" => (k.wrapping_sub(1), ">", k.wrapping_sub(1)),
                "<=" => (k, ">", k),
                ">" => (k.wrapping_add(1), "<=", k),
                _ => (k, "<", k),
            };
            if x != y || (flip ^ !pivot) & 0xffff_ffff != 0 {
                return c[0].to_string();
            }
            format!("((int32_t){x} {op} {})", edge as u32 as i32)
        })
        .into_owned()
}

pub fn lower(text: &str) -> String {
    let text = FLOAT_TO_INT.replace_all(text, |c: &Captures| {
        if c[1] == c[2] && c[1] == c[4] {
            format!("(uint{w}_t)(int{w}_t)({x})", w = &c[3], x = &c[1])
        } else {
            c[0].to_string()
        }
    });
    let text = lower_zero_divisor_traps(&text).into_owned();
    let text = lower_signed_compares(&text);
    let text = VOID_ARITHMETIC.replace_all(&text, "(uint8_t *)").into_owned();
    lower_vectors(&lower_word_masks(&lower_doubled_words(&lower_carry_masks(&text))))
}

static VOID_ARITHMETIC: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\(void \*\)").unwrap());

const VECTOR_DEREF: &str = "*(uint128_u *)(";
const LVX_MASK: &str = " & 0xfffffff0";

fn top_level_args(inner: &str) -> Vec<&str> {
    let (mut args, mut depth, mut start) = (Vec::new(), 0i32, 0);
    for (i, b) in inner.bytes().enumerate() {
        match b {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            b',' if depth == 0 => {
                args.push(inner[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    args.push(inner[start..].trim());
    args
}

fn rewrite_calls(text: &str, name: &str, rewrite: impl Fn(&[&str]) -> Option<String>) -> String {
    let needle = format!("{name}(");
    let mut out = String::with_capacity(text.len());
    let mut rest = 0;
    let mut from = 0;
    while let Some(found) = text[from..].find(&needle) {
        let at = from + found;
        from = at + needle.len();
        if at > 0 && is_word(text.as_bytes()[at - 1]) {
            continue;
        }
        let open = at + name.len();
        let Some(close) = matching(text.as_bytes(), open) else { continue };
        let Some(new) = rewrite(&top_level_args(&text[open + 1..close])) else { continue };
        out.push_str(&text[rest..at]);
        out.push_str(&new);
        rest = close + 1;
        from = rest;
    }
    out.push_str(&text[rest..]);
    out
}

fn lvx_address(deref: &str) -> Option<&str> {
    let inner = deref.strip_prefix(VECTOR_DEREF)?.strip_suffix(')')?;
    let address = inner.strip_suffix(LVX_MASK)?;
    (matching(deref.as_bytes(), VECTOR_DEREF.len() - 1) == Some(deref.len() - 1)).then_some(address)
}

fn vector_store(line: &str) -> Option<String> {
    let body = line.trim_start();
    let indent = &line[..line.len() - body.len()];
    if !body.starts_with("*(") {
        return None;
    }
    let call = &body[body.find(" = __stv")? + 3..];
    let open = call.find('(')?;
    let name = &call[..open];
    let skip = match name {
        "__stvewx_e" | "__stvehx_e" | "__stvebx_e" => 0,
        "__stvlx_m" | "__stvrx_m" => 1,
        _ => return None,
    };
    let close = matching(call.as_bytes(), open)?;
    if call[close + 1..].trim_end() != ";" {
        return None;
    }
    let args = top_level_args(&call[open + 1..close]);
    let [value, base, index] = args.get(skip..)? else { return None };
    let intrinsic = &name[..name.len() - 2];
    Some(format!("{indent}{intrinsic}({value}, (void *)({base}), {index});\n"))
}

fn lower_vectors(text: &str) -> String {
    if !text.contains("uint128") {
        return text.to_string();
    }
    let text = rewrite_calls(text, "shl128", |args| {
        let [load, shift] = args else { return None };
        let address = lvx_address(load)?;
        let offset = shift.strip_prefix("(uint128_t)(")?.strip_suffix(" & 0xf) << 3")?;
        (offset == address).then(|| format!("__lvlx((void *)({address}), 0)"))
    });
    let text = rewrite_calls(&text, "__lvlx_q", |args| {
        let [_, base, index] = args else { return None };
        Some(format!("__lvlx((void *)({base}), {index})"))
    });
    let text = rewrite_calls(&text, "__lvrx_q", |args| {
        let [_, base, index] = args else { return None };
        Some(format!("__lvrx((void *)({base}), {index})"))
    });
    let text = text
        .split_inclusive('\n')
        .map(|line| vector_store(line).unwrap_or_else(|| line.to_string()))
        .collect::<String>();
    let text = rewrite_calls(&text, "v_shuffle32x4", |args| {
        let [a, b, lanes @ ..] = args else { return None };
        let lane: u32 = lanes.first()?.parse().ok()?;
        (a == b && lanes.len() == 4 && lane < 4 && lanes.iter().all(|l| *l == lanes[0]))
            .then(|| format!("__vspltw({a}, {})", 3 - lane))
    });
    let mut out = String::with_capacity(text.len());
    let mut rest = 0;
    let mut from = 0;
    while let Some(found) = text[from..].find(VECTOR_DEREF) {
        let open = from + found + VECTOR_DEREF.len() - 1;
        from = open + 1;
        let Some(close) = matching(text.as_bytes(), open) else { continue };
        if text[open + 1..close].ends_with(LVX_MASK) {
            out.push_str(&text[rest..close - LVX_MASK.len()]);
            rest = close;
        }
    }
    out.push_str(&text[rest..]);
    out
}

const DOUBLED: &str = "(((uint64_t)";
const DOUBLED_SHIFT: &str = " << 32) | ";

static HIGH_ONES_MASK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\(uint64_t\)([\w>.-]+) & 0xffffffff([0-9a-f]{8})\b").unwrap());

fn lower_doubled_words(text: &str) -> String {
    let mut text = text.to_string();
    let mut from = 0;
    while let Some(found) = text[from..].find(DOUBLED) {
        let start = from + found;
        from = start + 1;
        let bytes = text.as_bytes();
        let first = start + DOUBLED.len();
        let Some(first_end) = scan_right(bytes, first, &text) else { continue };
        if !text[first_end..].starts_with(DOUBLED_SHIFT) {
            continue;
        }
        let second = first_end + DOUBLED_SHIFT.len();
        let Some(second_end) = scan_right(bytes, second, &text) else { continue };
        if text[first..first_end] != text[second..second_end]
            || !text[second_end..].starts_with(") & ")
        {
            continue;
        }
        let digits = second_end + ") & ".len();
        let len = text[digits..].bytes().take_while(|b| b.is_ascii_alphanumeric()).count();
        let Some(mask) = number(&text[digits..digits + len]) else { continue };
        let new = format!("({} & {:#x})", &text[first..first_end], mask & 0xffff_ffff);
        text.replace_range(start..digits + len, &new);
    }
    text
}

fn number(text: &str) -> Option<u64> {
    match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

fn lower_word_masks(text: &str) -> String {
    HIGH_ONES_MASK.replace_all(text, "$1 & 0x$2").into_owned()
}

const ZERO_TEST: &str = "rol32(clz32(";
const ZERO_TEST_END: &str = "), 27) & 1";
const NEGATED: &str = ") ^ 1";

pub fn lower_equalities(text: &str) -> String {
    let mut text = text.to_string();
    let mut from = 0;
    while let Some(found) = text[from..].find(ZERO_TEST) {
        let start = from + found;
        let open = start + ZERO_TEST.len() - 1;
        let Some(close) = matching(text.as_bytes(), open) else { break };
        if !text[close..].starts_with(ZERO_TEST_END) {
            from = close;
            continue;
        }
        let mut end = close + ZERO_TEST_END.len();
        let negated =
            start > 0 && text.as_bytes()[start - 1] == b'(' && text[end..].starts_with(NEGATED);
        let start = if negated {
            end += NEGATED.len();
            start - 1
        } else {
            start
        };
        let new =
            format!("({})", equality(&text[open + 1..close], if negated { "!=" } else { "==" }));
        text.replace_range(start..end, &new);
        from = start + new.len();
    }
    text
}

fn top_level_operators(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            b' ' if depth == 0 => {
                let len =
                    bytes[i + 1..].iter().take_while(|b| b"+-*/%<>=!&|^?:".contains(b)).count();
                if len > 0 && bytes.get(i + 1 + len) == Some(&b' ') {
                    out.push((i + 1, i + 1 + len));
                    i += len;
                }
            }
            _ => {}
        }
        i += 1;
    }
    out
}

fn constant(text: &str) -> Option<u32> {
    match text.strip_prefix("0x") {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

fn negated_constant(k: u32) -> String {
    let n = k.wrapping_neg() as i32;
    if (-0x8000..0).contains(&n) { n.to_string() } else { format!("{:#x}", n as u32) }
}

fn equality(inner: &str, op: &str) -> String {
    let ops = top_level_operators(inner);
    let additive = !ops.is_empty() && ops.iter().all(|&(s, e)| matches!(&inner[s..e], "+" | "-"));
    let Some(&(s, e)) = ops.last().filter(|_| additive) else {
        return if ops.is_empty() {
            format!("{inner} {op} 0")
        } else {
            format!("({inner}) {op} 0")
        };
    };
    let (left, right) = (inner[..s].trim_end(), inner[e..].trim_start());
    match (&inner[s..e], constant(left), constant(right)) {
        ("+", _, Some(k)) => format!("{} {op} {left}", negated_constant(k)),
        ("-", Some(_), None) if ops.len() == 1 => format!("{right} {op} {left}"),
        ("-", _, _) if ops.len() == 1 => format!("{right} {op} {left}"),
        ("-", _, _) => format!("{left} {op} {right}"),
        _ => format!("{inner} {op} 0"),
    }
}

fn lower_carry_masks(text: &str) -> String {
    let mut text = text.to_string();
    loop {
        let bytes = text.as_bytes();
        let head = CARRY_MASK_AND.captures_iter(&text).find_map(|c| {
            let m = c.get(0)?;
            let end = scan_right(bytes, m.end(), &text)?;
            (c[1] == c[2])
                .then(|| (m.start(), end, format!("(({}) ? 0 : {})", &c[3], &text[m.end()..end])))
        });
        let tail = head.clone().or_else(|| {
            AND_CARRY_MASK.captures_iter(&text).find_map(|c| {
                let m = c.get(0)?;
                let start = scan_left(bytes, m.start(), &text)?;
                (c[1] == c[2]).then(|| {
                    (start, m.end(), format!("(({}) ? 0 : {})", &c[3], &text[start..m.start()]))
                })
            })
        });
        let Some((start, end, new)) = tail else { break };
        text.replace_range(start..end, &new);
    }
    CARRY_MASK
        .replace_all(
            &text,
            |c: &Captures| {
                if c[1] == c[2] { "-1 + ".to_string() } else { c[0].to_string() }
            },
        )
        .into_owned()
}

fn lower_zero_divisor_traps(text: &str) -> Cow<'_, str> {
    let traps: BTreeSet<String> = ZERO_DIVISOR_TRAP
        .captures_iter(text)
        .map(|c| c[1].to_string())
        .filter(|v| {
            let definition = format!(r"\b{} = [^;]* == 0;", regex::escape(v));
            Regex::new(&definition).is_ok_and(|r| r.is_match(text))
        })
        .collect();
    if traps.is_empty() {
        return Cow::Borrowed(text);
    }
    let mut out = ZERO_DIVISOR_TRAP
        .replace_all(
            text,
            |c: &Captures| {
                if traps.contains(&c[1]) { String::new() } else { c[0].to_string() }
            },
        )
        .into_owned();
    for v in &traps {
        let v = regex::escape(v);
        let divisor = Regex::new(&format!(r"\({v} \? 1 : ([^()?:;]+)\)")).unwrap();
        out = divisor.replace_all(&out, "($1)").into_owned();
    }
    let chain = Regex::new(r"\b(\w+(?: \| \w+)*) \? __undef(?:8|16|32|64)\(\) : ").unwrap();
    chain
        .replace_all(&out, |c: &Captures| {
            let all_traps = WORD.find_iter(&c[1]).all(|w| traps.contains(w.as_str()));
            if all_traps { String::new() } else { c[0].to_string() }
        })
        .into_owned()
        .into()
}

static WIDE_INT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(u?)int64_([tu])\b").unwrap());
static UNSIGNED_WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\buint32_([tu])\b").unwrap());
static COMPARE_CONSTANT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?P<op> (?:<=|>=|<|>) )(?P<neg>-?)(?P<k>0x[0-9a-fA-F]+|[0-9]+)(?P<end>[^.\w]|$)")
        .unwrap()
});

fn shift_compare(text: &str, up: bool) -> String {
    COMPARE_CONSTANT
        .replace_all(text, |c: &Captures| {
            let k = &c["k"];
            let value = match k.strip_prefix("0x").or_else(|| k.strip_prefix("0X")) {
                Some(hex) => i128::from_str_radix(hex, 16).ok(),
                None => k.parse::<i128>().ok(),
            };
            let Some(mut value) = value else { return c[0].to_string() };
            if !c["neg"].is_empty() {
                value = -value;
            }
            let (op, delta) = match (c["op"].trim(), up) {
                (">", true) => (">=", 1),
                ("<=", true) => ("<", 1),
                (">=", false) => (">", -1),
                ("<", false) => ("<=", -1),
                _ => return c[0].to_string(),
            };
            let shifted = value + delta;
            if !(-(1i128 << 63)..(1i128 << 64)).contains(&shifted) {
                return c[0].to_string();
            }
            let number = if k.starts_with("0x") && shifted >= 0 {
                format!("{shifted:#x}")
            } else {
                shifted.to_string()
            };
            format!(" {op} {number}{}", &c["end"])
        })
        .into_owned()
}

fn flip_compare(text: &str, site: usize) -> String {
    let mut n = 0;
    COMPARE_CONSTANT
        .replace_all(text, |c: &Captures| {
            let here = n == site;
            n += 1;
            if !here {
                return c[0].to_string();
            }
            let up = matches!(c["op"].trim(), ">" | "<=");
            shift_compare(&c[0], up)
        })
        .into_owned()
}

static FIELD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\buint32_t (\w+);").unwrap());
static LOCALS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^([ \t]*)uint32_t (\w+(?:, \w+)*);$").unwrap());
static PARAM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[(,] ?uint32_t (a\d+)\b").unwrap());

static WORD_TYPE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(u?)int32_([tu])\b").unwrap());

fn flip_type(text: &str, site: usize) -> String {
    let mut n = 0;
    WORD_TYPE
        .replace_all(text, |c: &Captures| {
            let here = n == site;
            n += 1;
            match (here, c[1].is_empty()) {
                (false, _) => c[0].to_string(),
                (true, true) => format!("uint32_{}", &c[2]),
                (true, false) => format!("int32_{}", &c[2]),
            }
        })
        .into_owned()
}

static NARROWED_FIELD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(u?)int32_t (f0x[0-9a-f]+_64);").unwrap());

pub fn wide64_moves(text: &str) -> Vec<String> {
    let count = NARROWED_FIELD.find_iter(text).count();
    if count == 0 {
        return Vec::new();
    }
    std::iter::once("wide64".to_string())
        .chain((0..count).filter(|_| count > 1).map(|i| format!("wide64@{i}")))
        .collect()
}

fn widen_field(text: &str, site: Option<usize>) -> String {
    let mut n = 0;
    NARROWED_FIELD
        .replace_all(text, |c: &Captures| {
            let here = site.is_none_or(|s| s == n);
            n += 1;
            if here { format!("{}int64_t {};", &c[1], &c[2]) } else { c[0].to_string() }
        })
        .into_owned()
}

fn narrow_type(text: &str, site: usize) -> String {
    let mut n = 0;
    WIDE_INT
        .replace_all(text, |c: &Captures| {
            let here = n == site;
            n += 1;
            if here { format!("{}int32_{}", &c[1], &c[2]) } else { c[0].to_string() }
        })
        .into_owned()
}

static SHADOW: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*\w+ (shadow_\d+); // in the caller's frame: entry sp \+ \d+\n").unwrap()
});

static STACK_ARG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*(\w+) (stack_arg_\d+); // in the caller's frame: entry sp \+ (\d+)\n")
        .unwrap()
});

fn stack_params(text: &str) -> String {
    let body = body_start(text);
    let head = text[..body].trim_end_matches(['{', '\n']);
    let line = head.rfind('\n').map_or(0, |i| i + 1);
    let (Some(open), true) = (head[line..].find('('), head.ends_with(')')) else {
        return text.to_string();
    };
    let inner = &head[line + open + 1..head.len() - 1];
    let mut params: Vec<String> = match inner.trim() {
        "" | "void" => Vec::new(),
        list if list.contains('(') => return text.to_string(),
        list => list.split(", ").map(String::from).collect(),
    };
    for (i, p) in params.iter().enumerate() {
        if !p.ends_with(&format!(" a{}", i + 1)) && !p.ends_with(&format!("*a{}", i + 1)) {
            return text.to_string();
        }
    }
    let mut renames = Vec::new();
    for c in STACK_ARG.captures_iter(text) {
        let Ok(offset) = c[3].parse::<usize>() else { return text.to_string() };
        let wide = c[1].contains("64");
        let base = if wide { 80 } else { 84 };
        if offset < base || (offset - base) % 8 != 0 {
            return text.to_string();
        }
        renames.push((c[1].to_string(), c[2].to_string(), 9 + (offset - base) / 8));
    }
    let Some(last) = renames.iter().map(|r| r.2).max() else { return text.to_string() };
    for position in params.len() + 1..=last {
        match renames.iter().find(|r| r.2 == position) {
            Some((kind, _, _)) => params.push(format!("{kind} a{position}")),
            None => params.push(format!("uint32_t a{position}")),
        }
    }
    let mut out =
        format!("{}{}){}", &text[..line + open + 1], params.join(", "), &text[head.len()..body]);
    let rest = STACK_ARG.replace_all(&text[body..], "").into_owned();
    out.push_str(&rest);
    for (_, name, position) in &renames {
        out = Regex::new(&format!(r"\b{name}\b"))
            .unwrap()
            .replace_all(&out, format!("a{position}"))
            .into_owned();
    }
    out
}

static ENTRY_REG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*(u?int(?:32|64)_t) (r(\d+)); // = r\d+ at entry\n").unwrap()
});

fn entry_params(text: &str) -> String {
    let body = body_start(text);
    let head = text[..body].trim_end_matches(['{', '\n']);
    let line = head.rfind('\n').map_or(0, |i| i + 1);
    let (Some(open), true) = (head[line..].find('('), head.ends_with(')')) else {
        return text.to_string();
    };
    let inner = &head[line + open + 1..head.len() - 1];
    let mut params: Vec<String> = match inner.trim() {
        "" | "void" => Vec::new(),
        list if list.contains('(') => return text.to_string(),
        list => list.split(", ").map(String::from).collect(),
    };
    for (i, p) in params.iter().enumerate() {
        if !p.ends_with(&format!(" a{}", i + 1)) && !p.ends_with(&format!("*a{}", i + 1)) {
            return text.to_string();
        }
    }
    let mut renames = Vec::new();
    for c in ENTRY_REG.captures_iter(&text[body..]) {
        let Ok(reg) = c[3].parse::<usize>() else { continue };
        if (3..=10).contains(&reg) {
            renames.push((c[1].to_string(), c[2].to_string(), reg - 2));
        }
    }
    let Some(last) = renames.iter().map(|r| r.2).max() else { return text.to_string() };
    for position in params.len() + 1..=last {
        match renames.iter().find(|r| r.2 == position) {
            Some((kind, _, _)) => params.push(format!("{kind} a{position}")),
            None => params.push(format!("uint32_t a{position}")),
        }
    }
    let mut out =
        format!("{}{}){}", &text[..line + open + 1], params.join(", "), &text[head.len()..body]);
    let rest = ENTRY_REG
        .replace_all(&text[body..], |c: &Captures| {
            if c[3].parse::<usize>().is_ok_and(|r| (3..=10).contains(&r)) {
                String::new()
            } else {
                c[0].to_string()
            }
        })
        .into_owned();
    out.push_str(&rest);
    for (_, name, position) in &renames {
        out = Regex::new(&format!(r"\b{name}\b"))
            .unwrap()
            .replace_all(&out, format!("a{position}"))
            .into_owned();
    }
    out
}

fn shadow_param(text: &str) -> String {
    let names: Vec<String> = SHADOW.captures_iter(text).map(|c| c[1].to_string()).collect();
    let mut text = text.to_string();
    for name in names {
        let assign =
            Regex::new(&format!(r"(?m)^[ \t]*{name} = (\(u?int32_t\))?(a\d+);\n")).unwrap();
        let Some(c) = assign.captures(&text) else { continue };
        let (param, cast) = (c[2].to_string(), c.get(1).is_some());
        let line = c.get(0).unwrap().range();
        text.replace_range(line, "");
        let decl = Regex::new(&format!(
            r"(?m)^[ \t]*\w+ {name}; // in the caller's frame: entry sp \+ \d+\n"
        ))
        .unwrap();
        text = decl.replace(&text, "").into_owned();
        text = Regex::new(&format!(r"\b{name}\b"))
            .unwrap()
            .replace_all(&text, param.as_str())
            .into_owned();
        if cast {
            let wide = Regex::new(&format!(r"\bu?int64_t {param}\b")).unwrap();
            text = wide.replace_all(&text, format!("uint32_t {param}")).into_owned();
        }
    }
    text
}

const MOVE_DISTANCE: usize = 4;
const NOT_SIMPLE: [&str; 12] = [
    "return", "goto ", "break", "continue", "case ", "default", "if ", "for ", "while ", "do ",
    "else", "switch ",
];

fn is_simple(line: &str) -> bool {
    let t = line.trim();
    t.ends_with(';')
        && t.matches(';').count() == 1
        && (t.contains(" = ") || t.contains('('))
        && !t.contains(['{', '}'])
        && !NOT_SIMPLE.iter().any(|k| t.starts_with(k))
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

static ASSIGNMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^[ \t]*(v\d+) = ([^;=]+);[ \t]*\n").unwrap());
static CALL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(\w+)\(").unwrap());

fn inlinable(expr: &str) -> bool {
    !expr.contains("++")
        && !expr.contains("--")
        && CALL
            .captures_iter(expr)
            .all(|c| matches!(&c[1], "as_u32" | "as_f32" | "as_u64" | "as_f64"))
}

fn inline_candidates(text: &str) -> Vec<String> {
    let body = body_start(text);
    let mut seen: Vec<(String, usize, bool)> = Vec::new();
    for c in ASSIGNMENT.captures_iter(&text[body..]) {
        let name = c[1].to_string();
        let ok = inlinable(&c[2]) && !Regex::new(&format!(r"\b{name}\b")).unwrap().is_match(&c[2]);
        match seen.iter_mut().find(|s| s.0 == name) {
            Some(entry) => entry.1 += 1,
            None => seen.push((name, 1, ok)),
        }
    }
    let assigned_elsewhere = |name: &str| {
        Regex::new(&format!(r"\b{name} (?:[-+*/&|^]|<<|>>)?= "))
            .unwrap()
            .find_iter(&text[body..])
            .count()
            > 1
    };
    seen.into_iter()
        .filter(|(name, count, ok)| *count == 1 && *ok && !assigned_elsewhere(name))
        .filter(|(name, _, _)| {
            Regex::new(&format!(r"\b{name}\b")).unwrap().find_iter(&text[body..]).count() > 1
        })
        .map(|(name, _, _)| name)
        .collect()
}

fn inline_name(text: &str, name: &str) -> String {
    let body = body_start(text);
    let assign = Regex::new(&format!(r"(?m)^[ \t]*{name} = ([^;=]+);[ \t]*\n")).unwrap();
    let Some(c) = assign.captures(&text[body..]) else { return text.to_string() };
    let expr = format!("({})", c[1].trim());
    let range = c.get(0).unwrap().range();
    let mut out = text[..body].to_string();
    out.push_str(&text[body..body + range.start]);
    let rest = &text[body + range.end..];
    out.push_str(&Regex::new(&format!(r"\b{name}\b")).unwrap().replace_all(rest, expr.as_str()));
    out
}

static COPY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([ \t]+)(v\d+) = ([^;=]+);[ \t]*\n?$").unwrap());

fn remat_sites(lines: &[&str], first: usize) -> Vec<(usize, usize)> {
    let set = |line: &str| ASSIGNED.captures(line).map(|c| c[1].to_string());
    let mut out = Vec::new();
    for copy in first..lines.len() {
        let Some(c) = COPY.captures(lines[copy]) else { continue };
        let (name, expr) = (&c[2], c[3].trim());
        if !inlinable(expr) || mentions(expr, name) || !expr.contains(['>', '*', '[']) {
            continue;
        }
        let inputs: Vec<&str> = WORD.find_iter(expr).map(|m| m.as_str()).collect();
        for user in copy + 1..lines.len().min(copy + 1 + MOVE_DISTANCE) {
            let line = lines[user];
            if !is_simple(line) || indent(line) != indent(lines[copy]) {
                break;
            }
            if !mentions(line, name) {
                continue;
            }
            let target = set(line);
            let crossed = &lines[copy..user];
            let clear = target.as_deref() != Some(name)
                && !target.as_deref().is_some_and(|t| inputs.contains(&t))
                && crossed.iter().all(|l| {
                    !target.as_deref().is_some_and(|t| mentions(l, t))
                        && !set(l).is_some_and(|s| s != name && mentions(line, &s))
                        && !set(l).is_some_and(|s| s != name && inputs.contains(&s.as_str()))
                });
            if clear {
                out.push((copy, user));
            }
            break;
        }
    }
    out
}

fn remat_all_copies(lines: &[&str], first: usize, user: usize) -> Vec<(usize, String, String)> {
    let assigned_once = |name: &str| {
        let pattern = Regex::new(&format!(r"\b{name} (?:[-+*/&|^]|<<|>>)?= ")).unwrap();
        lines[first..].iter().filter(|l| pattern.is_match(l)).count() == 1
    };
    let mut found: Vec<(usize, String, String)> = Vec::new();
    let mut at = user;
    while at > first {
        at -= 1;
        let Some(c) = COPY.captures(lines[at]) else { break };
        if indent(lines[at]) != indent(lines[user]) {
            break;
        }
        let (name, expr) = (c[2].to_string(), c[3].trim().to_string());
        if !inlinable(&expr) || mentions(&expr, &name) || !expr.contains(['>', '*', '[']) {
            continue;
        }
        let declaration = |l: &str| {
            let t = l.trim();
            t.ends_with(';')
                && !t.contains(['=', '('])
                && !["return", "goto", "break", "continue"].iter().any(|k| t.starts_with(k))
        };
        let elsewhere = lines[first..].iter().enumerate().any(|(i, l)| {
            let i = i + first;
            i != at && i != user && !declaration(l) && mentions(l, &name)
        });
        if elsewhere || !assigned_once(&name) {
            continue;
        }
        let inputs: Vec<&str> = WORD.find_iter(&expr).map(|m| m.as_str()).collect();
        let crossed = lines[at + 1..user]
            .iter()
            .any(|l| ASSIGNED.captures(l).is_some_and(|a| inputs.contains(&&a[1])));
        if !crossed {
            found.push((at, name, expr));
        }
    }
    let names: Vec<String> = found.iter().map(|f| f.1.clone()).collect();
    found.retain(|(_, _, expr)| !names.iter().any(|n| mentions(expr, n)));
    found
}

fn remat_all_sites(lines: &[&str], first: usize) -> Vec<usize> {
    (first + 1..lines.len())
        .filter(|&user| is_simple(lines[user]) && COPY.is_match(lines[user - 1]))
        .filter(|&user| {
            let copies = remat_all_copies(lines, first, user);
            copies.len() >= 2
                || copies.iter().any(|(_, name, _)| {
                    Regex::new(&format!(r"\b{name}\b")).unwrap().find_iter(lines[user]).count() >= 2
                })
        })
        .collect()
}

fn remat_all(text: &str, user: usize) -> String {
    let first = text[..body_start(text)].split_inclusive('\n').count();
    let mut lines: Vec<String> = text.split_inclusive('\n').map(String::from).collect();
    if user >= lines.len() {
        return text.to_string();
    }
    let copies = {
        let view: Vec<&str> = lines.iter().map(String::as_str).collect();
        remat_all_copies(&view, first, user)
    };
    let mut line = lines[user].clone();
    for (_, name, expr) in &copies {
        let plain = expr.chars().all(|ch| ch.is_ascii_alphanumeric() || "_->.[]".contains(ch));
        let value = if plain { expr.clone() } else { format!("({expr})") };
        line = Regex::new(&format!(r"\b{name}\b"))
            .unwrap()
            .replace_all(&line, NoExpand(&value))
            .into_owned();
    }
    lines[user] = line;
    let mut drop: Vec<usize> = copies.iter().map(|c| c.0).collect();
    drop.sort_unstable_by(|a, b| b.cmp(a));
    for at in drop {
        lines.remove(at);
    }
    lines.concat()
}

fn remat(text: &str, copy: usize, user: usize) -> String {
    let mut lines: Vec<String> = text.split_inclusive('\n').map(String::from).collect();
    if copy >= user || user >= lines.len() {
        return text.to_string();
    }
    let Some(c) = COPY.captures(&lines[copy]) else { return text.to_string() };
    let (name, expr) = (c[2].to_string(), c[3].trim().to_string());
    let plain = expr.chars().all(|ch| ch.is_ascii_alphanumeric() || "_->.[]".contains(ch));
    let value = if plain { expr } else { format!("({expr})") };
    let rewritten = Regex::new(&format!(r"\b{name}\b"))
        .unwrap()
        .replace_all(&lines[user], NoExpand(&value))
        .into_owned();
    lines.remove(user);
    lines.insert(copy, rewritten);
    lines.concat()
}

static DIRECT_CALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(fn_[0-9A-Fa-f]{8})\(").unwrap());

fn eight_arg_callees(text: &str) -> Vec<String> {
    let body = body_start(text);
    let bytes = text.as_bytes();
    let mut out: Vec<String> = Vec::new();
    for c in DIRECT_CALL.captures_iter(&text[body..]) {
        let name = c.get(1).unwrap();
        let open = body + name.end();
        let Some(close) = matching(bytes, open) else { continue };
        if top_level_args(&text[open + 1..close]).len() == 8
            && !out.iter().any(|n| n == name.as_str())
        {
            out.push(name.as_str().to_string());
        }
    }
    out
}

pub fn float_tail_moves(text: &str) -> Vec<String> {
    if eight_arg_callees(text).is_empty() {
        return Vec::new();
    }
    [2, 4, 6].iter().map(|k| format!("fpad@{k}")).collect()
}

fn float_tail(text: &str, count: usize) -> String {
    let body = body_start(text);
    let head = text[..body].trim_end_matches(['{', '\n']);
    let line = head.rfind('\n').map_or(0, |i| i + 1);
    let (Some(open), true) = (head[line..].find('('), head.ends_with(')')) else {
        return text.to_string();
    };
    let own = head[line..line + open].rsplit([' ', '*']).next().unwrap_or("");
    let inner = &head[line + open + 1..head.len() - 1];
    let mut params: Vec<String> = match inner.trim() {
        "" | "void" => Vec::new(),
        list if list.contains('(') => return text.to_string(),
        list => list.split(", ").map(String::from).collect(),
    };
    if params.len() > 8 {
        return text.to_string();
    }
    let mut types: HashMap<String, String> = HashMap::new();
    for (i, p) in params.iter().enumerate() {
        let name = format!("a{}", i + 1);
        let Some(kind) = p.strip_suffix(&name) else { return text.to_string() };
        if !kind.ends_with([' ', '*']) {
            return text.to_string();
        }
        types.insert(name, kind.trim_end().to_string());
    }
    let callees: Vec<String> = eight_arg_callees(text).into_iter().filter(|c| c != own).collect();
    if callees.is_empty() {
        return text.to_string();
    }
    while params.len() < 8 {
        params.push(format!("uint32_t a{}", params.len() + 1));
    }
    let extra: Vec<String> = (9..9 + count).map(|i| format!("a{i}")).collect();
    params.extend(extra.iter().map(|e| format!("double {e}")));
    let mut out_head =
        format!("{}{}){}", &text[..line + open + 1], params.join(", "), &text[head.len()..body]);
    let mut out_body = text[body..].to_string();
    let mut prototypes = Vec::new();
    for callee in &callees {
        let used = Regex::new(&format!(r"(?:=|return|\()\s*(?:\([^()]*\)\s*)?\b{callee}\("))
            .unwrap()
            .is_match(&out_body);
        let ret = if used { "uint32_t" } else { "void" };
        let kinds = std::cell::RefCell::new(None::<Vec<String>>);
        out_body = rewrite_calls(&out_body, callee, |args| {
            if args.len() == 8 {
                let mut found = kinds.borrow_mut();
                if found.is_none() {
                    *found = Some(
                        args.iter()
                            .map(|a| {
                                types.get(*a).cloned().unwrap_or_else(|| "uint32_t".to_string())
                            })
                            .collect(),
                    );
                }
                Some(format!("{callee}({}, {})", args.join(", "), extra.join(", ")))
            } else {
                let list = if args.len() == 1 && args[0].is_empty() {
                    "void".to_string()
                } else {
                    vec!["uint32_t"; args.len()].join(", ")
                };
                Some(format!("(({ret} (*)({list})){callee})({})", args.join(", ")))
            }
        });
        let mut list = kinds.into_inner().unwrap_or_default();
        list.extend(std::iter::repeat_n("double".to_string(), count));
        prototypes.push(format!("{ret} {callee}({});\n", list.join(", ")));
        out_head = Regex::new(&format!(r"(?m)^[^\n]*\b{callee}\([^;{{]*\);[ \t]*\n"))
            .unwrap()
            .replace_all(&out_head, "")
            .into_owned();
    }
    let include = "#include \"seed.h\"\n";
    let at = out_head.find(include).map_or(0, |i| i + include.len());
    out_head.insert_str(at, &prototypes.concat());
    out_head + &out_body
}

pub fn remat_moves(text: &str) -> Vec<String> {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let first = text[..body_start(text)].split_inclusive('\n').count();
    remat_sites(&lines, first).into_iter().map(|(a, b)| format!("remat@{a}:{b}")).collect()
}

pub fn order_sites(text: &str) -> Vec<String> {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let first = text[..body_start(text)].split_inclusive('\n').count();
    let mut out = remat_moves(text);
    out.extend(remat_all_sites(&lines, first).into_iter().map(|u| format!("rematall@{u}")));
    out.extend(inline_candidates(text).into_iter().map(|n| format!("inline@{n}")));
    let mut run: Vec<usize> = Vec::new();
    let mut flush = |run: &mut Vec<usize>| {
        for &a in run.iter() {
            for &b in run.iter() {
                if a != b && a.abs_diff(b) <= MOVE_DISTANCE && independent(&lines, a, b) {
                    out.push(format!("move@{a}:{b}"));
                }
            }
        }
        run.clear();
    };
    for (i, line) in lines.iter().enumerate().skip(first) {
        let joins = run.last().is_some_and(|&p| p + 1 == i && indent(lines[p]) == indent(line));
        if !joins {
            flush(&mut run);
        }
        if is_simple(line) {
            run.push(i);
        }
    }
    flush(&mut run);
    out
}

fn independent(lines: &[&str], from: usize, to: usize) -> bool {
    let set = |line: &str| ASSIGNED.captures(line).map(|c| c[1].to_string());
    let moved = lines[from];
    let crossed = if to < from { to..from } else { from + 1..to + 1 };
    lines[crossed].iter().all(|line| {
        !set(moved).is_some_and(|name| mentions(line, &name))
            && !set(line).is_some_and(|name| mentions(moved, &name))
    })
}

fn move_line(text: &str, from: usize, to: usize) -> String {
    let mut lines: Vec<&str> = text.split_inclusive('\n').collect();
    if from >= lines.len() || to >= lines.len() || !independent(&lines, from, to) {
        return text.to_string();
    }
    let line = lines.remove(from);
    lines.insert(to, line);
    lines.concat()
}

pub fn sites(text: &str) -> Vec<String> {
    let mut out: Vec<String> =
        (0..COMPARE_CONSTANT.find_iter(text).count()).map(|i| format!("cmp@{i}")).collect();
    out.extend((0..swaps(text).len()).map(|i| format!("swap@{i}")));
    let compares = compares(text).len();
    out.extend((0..compares).flat_map(|i| [format!("scmp@{i}"), format!("ucmp@{i}")]));
    out.extend((0..zero_tests(text).len()).flat_map(|i| [format!("nz@{i}"), format!("one@{i}")]));
    out.extend((0..masks(text).len()).map(|i| format!("mask@{i}")));
    out.extend((0..arms(text).len()).map(|i| format!("arm@{i}")));
    out.extend(hoist_sites(text, true).into_iter().map(|i| format!("hoist@{i}")));
    out.extend(hoist_sites(text, false).into_iter().map(|i| format!("hoistelse@{i}")));
    out.extend((0..lift_sites(text).len()).map(|i| format!("lift@{i}")));
    out.extend((0..NARROWED_FIELD.find_iter(text).count()).map(|i| format!("wide64@{i}")));
    out.extend(sign_bit_moves(text));
    out.extend(sub_compare_moves(text));
    out.extend(crate::idioms::early_moves(text));
    out.extend(crate::idioms::unalias_moves(text));
    out.extend(crate::idioms::recv_moves(text));
    out.extend(crate::idioms::reread_moves(text));
    out.extend(crate::idioms::struct_out_moves(text));
    out.extend(crate::idioms::offset_null_moves(text));
    out.extend(nested_call_moves(text));
    out.extend((0..load_args(text).len()).flat_map(|i| [format!("pre@{i}"), format!("pre2@{i}")]));
    out.extend((0..likely_calls(text).len()).map(|i| format!("cut@{i}")));
    out.extend((0..growable(text).len()).flat_map(|i| [format!("grow@{i}"), format!("grow2@{i}")]));
    let mut names = BTreeSet::new();
    for c in FIELD.captures_iter(text) {
        names.insert(c[1].to_string());
    }
    for c in LOCALS.captures_iter(text) {
        names.extend(c[2].split(", ").map(String::from));
    }
    for c in PARAM.captures_iter(text) {
        names.insert(c[1].to_string());
    }
    out.extend(names.into_iter().map(|n| format!("sign@{n}")));
    let body = body_start(text);
    let signature = text[..body].trim_end_matches(['{', '\n']).rfind('\n').map_or(0, |i| i + 1);
    out.extend(
        WORD_TYPE
            .find_iter(text)
            .enumerate()
            .filter(|(_, m)| m.start() >= signature)
            .map(|(i, _)| format!("flip@{i}")),
    );
    out.extend(
        WIDE_INT
            .find_iter(text)
            .enumerate()
            .filter(|(_, m)| m.start() >= signature)
            .map(|(i, _)| format!("nar@{i}")),
    );
    out
}

fn sign_name(text: &str, name: &str) -> String {
    let field = Regex::new(&format!(r"\buint32_t {}\b", regex::escape(name))).unwrap();
    let text = LOCALS.replace_all(text, |c: &Captures| {
        let list: Vec<&str> = c[2].split(", ").collect();
        if !list.contains(&name) {
            return c[0].to_string();
        }
        let rest: Vec<&str> = list.into_iter().filter(|n| *n != name).collect();
        let indent = &c[1];
        if rest.is_empty() {
            format!("{indent}int32_t {name};")
        } else {
            format!("{indent}uint32_t {};\n{indent}int32_t {name};", rest.join(", "))
        }
    });
    field.replace_all(&text, format!("int32_t {name}")).into_owned()
}

static VOID_RETURN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\breturn;").unwrap());

fn return_this(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let Some(open) = lines.iter().position(|l| *l == "{") else { return text.to_string() };
    let Some(definition) = open.checked_sub(1).map(|i| lines[i]) else {
        return text.to_string();
    };
    let takes_a1 =
        definition.contains(" a1,") || definition.contains(" a1)") || definition.contains("*a1");
    if !definition.starts_with("void ") || !takes_a1 {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len() + 64);
    for (i, line) in lines.iter().enumerate() {
        if i == open - 1 {
            out.push_str("void *");
            out.push_str(&line["void ".len()..]);
        } else if i > open {
            out.push_str(&VOID_RETURN.replace_all(line, "return (void *)a1;"));
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}

static CHAINED_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)^([ \t]*)(fn_\w+)\(((?:\(uint32_t\))?a1)((?:, [^;\n]*)?)\);\n[ \t]*(v\d+) = a1;",
    )
    .unwrap()
});

fn chain_this(text: &str) -> String {
    CHAINED_CALL.replace_all(text, "$1$5 = (void *)$2($3$4);").into_owned()
}

static BIG_EQUALITY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(==|!=) (0x[89a-fA-F][0-9a-fA-F]{7})\b").unwrap());

fn definition(text: &str) -> Option<&str> {
    let lines: Vec<&str> = text.lines().collect();
    let open = lines.iter().position(|l| *l == "{")?;
    lines.get(open.checked_sub(1)?).copied()
}

fn argument_index(text: &str, at: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let (mut depth, mut commas) = (0usize, 0usize);
    let mut i = at;
    while i > 0 {
        i -= 1;
        match bytes[i] {
            b')' | b']' => depth += 1,
            b'(' | b'[' if depth > 0 => depth -= 1,
            b'(' => {
                let called =
                    i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
                return called.then_some(commas);
            }
            b'[' | b';' | b'{' | b'}' => return None,
            b',' if depth == 0 => commas += 1,
            _ => {}
        }
    }
    None
}

fn noarg_param(text: &str) -> String {
    let Some(definition) = definition(text) else { return text.to_string() };
    let Some(params) = definition.find('(').map(|i| &definition[i..]) else {
        return text.to_string();
    };
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for (at, _) in text.match_indices("__noarg") {
        let Some(index) = argument_index(text, at) else { continue };
        let name = format!("a{}", index + 1);
        let declared = Regex::new(&format!(r"\b{name}\b")).is_ok_and(|r| r.is_match(params));
        if declared {
            out.push_str(&text[last..at]);
            out.push_str(&name);
            last = at + "__noarg".len();
        }
    }
    out.push_str(&text[last..]);
    out
}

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

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn matching(bytes: &[u8], open: usize) -> Option<usize> {
    let (o, c) = (bytes[open], if bytes[open] == b'(' { b')' } else { b']' });
    let mut depth = 0usize;
    for (i, &b) in bytes.iter().enumerate().skip(open) {
        if b == o {
            depth += 1;
        } else if b == c {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}

fn matching_back(bytes: &[u8], close: usize) -> Option<usize> {
    let (c, o) = (bytes[close], if bytes[close] == b')' { b'(' } else { b'[' });
    let mut depth = 0usize;
    for i in (0..=close).rev() {
        if bytes[i] == c {
            depth += 1;
        } else if bytes[i] == o {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}

static CAST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:const )?(?:struct |union )?(?:\w+_[tu]|int|char|short|long|float|double|void|bool|unsigned(?: \w+)?)(?: ?\*+)?$")
        .unwrap()
});

fn is_cast(inner: &str) -> bool {
    CAST.is_match(inner)
}

fn scan_right(bytes: &[u8], mut i: usize, text: &str) -> Option<usize> {
    loop {
        let &b = bytes.get(i)?;
        if matches!(b, b'*' | b'~' | b'!' | b'-' | b'&')
            && bytes.get(i + 1).is_some_and(|&n| n != b' ')
        {
            i += 1;
            continue;
        }
        if b == b'(' {
            let close = matching(bytes, i)?;
            if is_cast(&text[i + 1..close]) {
                i = close + 1;
                continue;
            }
            i = close + 1;
            break;
        }
        if is_word(b) {
            while bytes.get(i).is_some_and(|&b| is_word(b) || b == b'.') {
                i += 1;
            }
            break;
        }
        return None;
    }
    loop {
        match bytes.get(i) {
            Some(b'(') | Some(b'[') => i = matching(bytes, i)? + 1,
            Some(b'-') if bytes.get(i + 1) == Some(&b'>') => {
                i += 2;
                while bytes.get(i).is_some_and(|&b| is_word(b)) {
                    i += 1;
                }
            }
            _ => return Some(i),
        }
    }
}

fn scan_left(bytes: &[u8], end: usize, text: &str) -> Option<usize> {
    let mut i = end;
    loop {
        let b = *bytes.get(i.checked_sub(1)?)?;
        if b == b')' || b == b']' {
            i = matching_back(bytes, i - 1)?;
            while i > 0 && is_word(bytes[i - 1]) {
                i -= 1;
            }
        } else if is_word(b) || b == b'.' {
            while i > 0 && (is_word(bytes[i - 1]) || bytes[i - 1] == b'.') {
                i -= 1;
            }
        } else {
            return None;
        }
        if i >= 2 && &bytes[i - 2..i] == b"->" {
            i -= 2;
            continue;
        }
        break;
    }
    loop {
        if i == 0 {
            return Some(i);
        }
        let b = bytes[i - 1];
        if b == b')' {
            let open = matching_back(bytes, i - 1)?;
            if !is_cast(&text[open + 1..i - 1]) {
                return None;
            }
            i = open;
        } else if matches!(b, b'*' | b'~' | b'!' | b'-' | b'&')
            && (i < 2 || !is_word(bytes[i - 2]) && bytes[i - 2] != b')')
        {
            i -= 1;
        } else {
            return Some(i);
        }
    }
}

fn precedence(op: &str) -> Option<u8> {
    Some(match op {
        "*" | "/" | "%" => 13,
        "+" | "-" => 12,
        "<<" | ">>" => 11,
        "<" | ">" | "<=" | ">=" => 10,
        "==" | "!=" => 9,
        "&" => 8,
        "^" => 7,
        "|" => 6,
        "&&" => 5,
        "||" => 4,
        "?" | ":" => 3,
        "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^=" | "<<=" | ">>=" => 2,
        "," => 1,
        "(" | "[" | "{" | ";" | ")" | "]" | "return" => 0,
        _ => return None,
    })
}

fn operator_before(text: &str, at: usize) -> Option<(u8, usize)> {
    let head = text[..at].trim_end_matches(' ');
    if head.ends_with("return")
        && !head[..head.len() - 6].ends_with(|c: char| c.is_alphanumeric() || c == '_')
    {
        return Some((0, head.len() - 6));
    }
    for n in [3, 2, 1] {
        if head.len() >= n && head.is_char_boundary(head.len() - n) {
            let op = &head[head.len() - n..];
            if let Some(p) = precedence(op) {
                if n == 1 && op == ">" && head.ends_with("->") {
                    return None;
                }
                return Some((p, head.len() - n));
            }
        }
    }
    None
}

fn operator_after(text: &str, at: usize) -> Option<(u8, usize)> {
    let tail = text[at..].trim_start_matches(' ');
    let skipped = text.len() - at - tail.len();
    for n in [3, 2, 1] {
        if tail.len() >= n
            && tail.is_char_boundary(n)
            && let Some(p) = precedence(&tail[..n])
        {
            return Some((p, at + skipped + n));
        }
    }
    None
}

fn binary_at(bytes: &[u8], op_start: usize, op_end: usize) -> bool {
    op_start > 0 && bytes[op_start - 1] == b' ' && bytes.get(op_end) == Some(&b' ')
}

fn operands(
    text: &str,
    start: usize,
    p: usize,
    len: usize,
) -> Option<(usize, usize, usize, usize)> {
    let bytes = text.as_bytes();
    if bytes[p - 1] != b' ' || bytes.get(p + len) != Some(&b' ') {
        return None;
    }
    let own = precedence(&text[p..p + len]).unwrap_or(0);
    let mut left = scan_left(bytes, p - 1, text)?;
    let before = loop {
        match operator_before(text, left) {
            Some((prec, at)) if prec > own && prec >= 10 && binary_at(bytes, at, at + 1) => {
                match scan_left(bytes, at - 1, text) {
                    Some(next) => left = next,
                    None => break None,
                }
            }
            other => break other.map(|(prec, _)| prec),
        }
    };
    let mut right = scan_right(bytes, p + len + 1, text)?;
    let after = loop {
        match operator_after(text, right) {
            Some((prec, end)) if prec > own && prec >= 10 && binary_at(bytes, end - 1, end) => {
                match scan_right(bytes, end + 1, text) {
                    Some(next) => right = next,
                    None => break None,
                }
            }
            other => break other.map(|(prec, _)| prec),
        }
    };
    (left >= start && before.is_some_and(|b| b < own) && after.is_some_and(|a| a <= own))
        .then_some((left, p - 1, p + len + 1, right))
}

fn binary_sites(text: &str, two: &[&[u8]], one: &[u8]) -> Vec<(usize, usize, usize, usize)> {
    let bytes = text.as_bytes();
    let start = body_start(text);
    let mut out = Vec::new();
    for p in start + 1..bytes.len().saturating_sub(2) {
        let len = if two.contains(&&bytes[p..p + 2]) {
            2
        } else if one.contains(&bytes[p]) {
            1
        } else {
            continue;
        };
        out.extend(operands(text, start, p, len));
    }
    out
}

fn swaps(text: &str) -> Vec<(usize, usize, usize, usize)> {
    binary_sites(text, &[b"==", b"!="], b"+*&|^")
}

fn compares(text: &str) -> Vec<(usize, usize, usize, usize)> {
    binary_sites(text, &[b"==", b"!=", b"<=", b">="], b"<>")
}

fn is_number(text: &str) -> bool {
    number(text.trim_start_matches('-')).is_some()
}

fn cast_compare(text: &str, site: usize, kind: &str) -> String {
    let Some(&(ls, le, rs, re)) = compares(text).get(site) else { return text.to_string() };
    let cast = |operand: &str| {
        if is_number(operand) { operand.to_string() } else { format!("({kind})({operand})") }
    };
    format!(
        "{}{}{}{}{}",
        &text[..ls],
        cast(&text[ls..le]),
        &text[le..rs],
        cast(&text[rs..re]),
        &text[re..]
    )
}

fn sign_tests(text: &str) -> Vec<(usize, usize, usize, usize)> {
    compares(text)
        .into_iter()
        .filter(|&(_, le, rs, re)| match &text[rs..re] {
            "0" => matches!(text[le..rs].trim(), ">=" | "<"),
            "-1" => matches!(text[le..rs].trim(), ">" | "<="),
            _ => false,
        })
        .collect()
}

pub fn sign_bit_moves(text: &str) -> Vec<String> {
    (0..sign_tests(text).len()).map(|i| format!("sbit@{i}")).collect()
}

fn sign_bit(text: &str, site: usize) -> String {
    let Some(&(ls, le, rs, re)) = sign_tests(text).get(site) else { return text.to_string() };
    let op = if matches!(text[le..rs].trim(), ">=" | ">") { "==" } else { "!=" };
    format!("{}(({}) & 0x80000000) {op} 0{}", &text[..ls], &text[ls..le], &text[re..])
}

fn equality_tests(text: &str) -> Vec<(usize, usize, usize, usize)> {
    compares(text)
        .into_iter()
        .filter(|&(ls, le, rs, re)| {
            matches!(text[le..rs].trim(), "==" | "!=")
                && &text[rs..re] != "0"
                && &text[ls..le] != "0"
        })
        .collect()
}

pub fn sub_compare_moves(text: &str) -> Vec<String> {
    (0..equality_tests(text).len()).flat_map(|i| [format!("sub@{i}"), format!("bus@{i}")]).collect()
}

fn grouped(operand: &str) -> String {
    if operand.contains(char::is_whitespace) { format!("({operand})") } else { operand.to_string() }
}

fn sub_compare(text: &str, site: usize, reversed: bool) -> String {
    let Some(&(ls, le, rs, re)) = equality_tests(text).get(site) else { return text.to_string() };
    let op = text[le..rs].trim();
    let (a, b) = (grouped(&text[ls..le]), grouped(&text[rs..re]));
    let (a, b) = if reversed { (b, a) } else { (a, b) };
    format!("{}({a} - {b}) {op} 0{}", &text[..ls], &text[re..])
}

fn zero_tests(text: &str) -> Vec<(usize, usize)> {
    compares(text)
        .into_iter()
        .filter(|&(_, le, rs, re)| {
            &text[rs..re] == "0" && matches!(text[le + 1..rs - 1].trim(), "!=" | ">" | "==" | "<=")
        })
        .map(|(_, le, rs, _)| (le + 1, rs - 1))
        .collect()
}

fn flip_zero_test(text: &str, site: usize) -> String {
    let Some(&(start, end)) = zero_tests(text).get(site) else { return text.to_string() };
    let op = match &text[start..end] {
        "!=" => ">",
        ">" => "!=",
        "==" => "<=",
        _ => "==",
    };
    format!("{}{op}{}", &text[..start], &text[end..])
}

fn one_test(text: &str, site: usize) -> String {
    let Some(&(start, end)) = zero_tests(text).get(site) else { return text.to_string() };
    let Some(rest) = text[end..].strip_prefix(" 0") else { return text.to_string() };
    let op = if matches!(&text[start..end], "==" | "<=") { "< 1" } else { ">= 1" };
    format!("{}{op}{rest}", &text[..start])
}

static NARROW_ARG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(\w\(|, )\(u?int(?:8|16)_t\)").unwrap());

fn wide_args(text: &str) -> String {
    let body = body_start(text);
    format!("{}{}", &text[..body], NARROW_ARG.replace_all(&text[body..], "$1"))
}

static FLOAT_STORE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^([ \t]+)((?:\w+->\w+|\*\([^;=]+\)|local_\w+(?:\[\d+\])?(?:\.\w+)?)) = (0x[0-9a-f]{8});$").unwrap()
});

fn float_literal(bits: u32) -> Option<String> {
    let f = f32::from_bits(bits);
    if !f.is_normal() || !(1e-6..=1e9).contains(&f.abs()) {
        return None;
    }
    let text = format!("{f:?}");
    let digits =
        text.trim_start_matches('-').split('e').next()?.chars().filter(char::is_ascii_digit);
    let significant = digits.skip_while(|c| *c == '0').count();
    (significant <= 7).then(|| format!("{text}f"))
}

fn float_stores(text: &str) -> String {
    let body = body_start(text);
    let rest = FLOAT_STORE.replace_all(&text[body..], |c: &Captures| {
        let bits = u32::from_str_radix(&c[3][2..], 16).ok();
        match bits.and_then(float_literal) {
            Some(literal) => format!("{}*(float *)&{} = {literal};", &c[1], &c[2]),
            None => c[0].to_string(),
        }
    });
    format!("{}{rest}", &text[..body])
}

static CALL_THEN_RETURN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^([ \t]+)((?:fn_\w+|\(\(fn_t\)[^;\n]+\))\(((?:\([\w *]+\))?([av]\d+))(?:, [^;\n]*)?\))(?: /\* likely \*/)?;\n[ \t]+return (\([\w *]+\))?([av]\d+);").unwrap()
});

fn return_call(text: &str) -> String {
    let body = body_start(text);
    if text[..body]
        .trim_end_matches(['{', '\n'])
        .rsplit('\n')
        .next()
        .is_some_and(|l| l.starts_with("void ") && !l.starts_with("void *"))
    {
        return text.to_string();
    }
    let rest = CALL_THEN_RETURN.replace_all(&text[body..], |c: &Captures| {
        if c[4] != c[6] {
            return c[0].to_string();
        }
        format!("{}return {}{};", &c[1], c.get(5).map_or("", |m| m.as_str()), &c[2])
    });
    format!("{}{rest}", &text[..body])
}

fn plain_params(text: &str) -> String {
    let body = body_start(text);
    let head = &text[..body];
    let signature = head.trim_end_matches(['{', '\n']).rfind('\n').map_or(0, |i| i + 1);
    let line = NARROW_PARAM.replace_all(&head[signature..], "${1}uint32_t $3");
    format!("{}{line}{}", &head[..signature], &text[body..])
}

static NARROW_PARAM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([(,] ?)(u?int(?:8|16)_t) (a\d+)\b").unwrap());

fn widen_params(text: &str) -> String {
    let body = body_start(text);
    let head = &text[..body];
    let signature = head.trim_end_matches(['{', '\n']).rfind('\n').map_or(0, |i| i + 1);
    let mut casts = Vec::new();
    let line = NARROW_PARAM.replace_all(&head[signature..], |c: &Captures| {
        casts.push((c[3].to_string(), c[2].to_string()));
        format!("{}uint32_t {}", &c[1], &c[3])
    });
    if casts.is_empty() {
        return text.to_string();
    }
    let mut rest = text[body..].to_string();
    for (name, ty) in casts {
        let word = Regex::new(&format!(r"\b{}\b", regex::escape(&name))).unwrap();
        rest = word.replace_all(&rest, format!("(({ty}){name})").as_str()).into_owned();
    }
    format!("{}{line}{rest}", &head[..signature])
}

static INDEX_USE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\((a\d+) << \d+\)|\[(a\d+)\]").unwrap());
static WORD_PARAM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([(,] ?)(u?)int32_t (a\d+)\b").unwrap());

fn index64(text: &str) -> String {
    let body = body_start(text);
    let head = &text[..body];
    let signature = head.trim_end_matches(['{', '\n']).rfind('\n').map_or(0, |i| i + 1);
    let used: Vec<&str> = INDEX_USE
        .captures_iter(&text[body..])
        .filter_map(|c| c.get(1).or(c.get(2)))
        .map(|m| m.as_str())
        .collect();
    if used.is_empty() {
        return text.to_string();
    }
    let line = WORD_PARAM.replace_all(&head[signature..], |c: &Captures| {
        if used.contains(&&c[3]) {
            format!("{}{}int64_t {}", &c[1], &c[2], &c[3])
        } else {
            c[0].to_string()
        }
    });
    format!("{}{line}{}", &head[..signature], &text[body..])
}

fn swap(text: &str, site: usize) -> String {
    let Some(&(ls, le, rs, re)) = swaps(text).get(site) else { return text.to_string() };
    format!("{}{}{}{}{}", &text[..ls], &text[rs..re], &text[le..rs], &text[ls..le], &text[re..])
}

static UNUSED_ARRAY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^[ \t]+[\w ]+?\*? ?(\w+)\[\d+\];\n").unwrap());

fn drop_unused(text: &str) -> String {
    let (head, body) = text.split_at(body_start(text));
    let mut out = body.to_string();
    for c in UNUSED_ARRAY.captures_iter(body) {
        let name = Regex::new(&format!(r"\b{}\b", regex::escape(&c[1]))).unwrap();
        if name.find_iter(text).count() == 1 {
            out = out.replacen(&c[0], "", 1);
        }
    }
    format!("{head}{out}")
}

fn reverse_locals(text: &str) -> String {
    let (head, body) = text.split_at(body_start(text));
    let found: Vec<_> = UNUSED_ARRAY.find_iter(body).collect();
    if found.len() < 2 {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    out.push_str(head);
    let mut last = 0;
    for (i, m) in found.iter().enumerate() {
        out.push_str(&body[last..m.start()]);
        out.push_str(found[found.len() - 1 - i].as_str());
        last = m.end();
    }
    out.push_str(&body[last..]);
    out
}

fn masks(text: &str) -> Vec<(usize, usize, usize, usize)> {
    binary_sites(text, &[], b"&")
        .into_iter()
        .filter(|&(_, _, rs, re)| matches!(&text[rs..re], "0xffff" | "0xff"))
        .collect()
}

fn mask_cast(text: &str, site: usize) -> String {
    let Some(&(ls, le, rs, re)) = masks(text).get(site) else { return text.to_string() };
    let kind = if &text[rs..re] == "0xff" { "uint8_t" } else { "uint16_t" };
    format!("{}({kind})({}){}", &text[..ls], &text[ls..le], &text[re..])
}

static BRANCH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([ \t]*)((?:\} else )?if \()(.*)(\) \{)$").unwrap());

fn negate(cond: &str) -> String {
    let ops = top_level_operators(cond);
    let compare: Vec<_> = ops
        .iter()
        .filter(|&&(s, e)| matches!(&cond[s..e], "==" | "!=" | "<" | ">" | "<=" | ">="))
        .collect();
    let arithmetic = ops.iter().all(|&(s, e)| {
        matches!(
            &cond[s..e],
            "==" | "!=" | "<" | ">" | "<=" | ">=" | "+" | "-" | "*" | "/" | "%" | "<<" | ">>"
        )
    });
    if arithmetic && compare.len() == 1 {
        let (s, e) = *compare[0];
        let flipped = match &cond[s..e] {
            "==" => "!=",
            "!=" => "==",
            "<" => ">=",
            ">=" => "<",
            ">" => "<=",
            _ => ">",
        };
        return format!("{}{flipped}{}", &cond[..s], &cond[e..]);
    }
    format!("!({cond})")
}

fn arms(text: &str) -> Vec<(usize, usize, usize)> {
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let Some(c) = BRANCH.captures(line) else { continue };
        let indent = &c[1];
        let close = |from: usize| {
            (from..lines.len())
                .find(|&j| lines[j].strip_prefix(indent).is_some_and(|rest| rest.starts_with('}')))
        };
        let Some(middle) = close(i + 1) else { continue };
        if lines[middle] != format!("{indent}}} else {{") {
            continue;
        }
        let Some(end) = close(middle + 1) else { continue };
        if lines[end] == format!("{indent}}}") {
            out.push((i, middle, end));
        }
    }
    out
}

fn swap_arms(text: &str, site: usize) -> String {
    let Some(&(head, middle, end)) = arms(text).get(site) else { return text.to_string() };
    let lines: Vec<&str> = text.split('\n').collect();
    let Some(c) = BRANCH.captures(lines[head]) else { return text.to_string() };
    let mut out: Vec<String> = lines[..head].iter().map(|l| l.to_string()).collect();
    out.push(format!("{}{}{}{}", &c[1], &c[2], negate(&c[3]), &c[4]));
    out.extend(lines[middle + 1..end].iter().map(|l| l.to_string()));
    out.push(lines[middle].to_string());
    out.extend(lines[head + 1..middle].iter().map(|l| l.to_string()));
    out.extend(lines[end..].iter().map(|l| l.to_string()));
    out.join("\n")
}

static ARM_SET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([ \t]+)(\w+) = ((?:\(\w+\) ?)*(?:0x[0-9a-fA-F]+[uUlL]*|-?\d+[uUlL]*|\w+));$")
        .unwrap()
});

fn mentions(line: &str, name: &str) -> bool {
    line.match_indices(name).any(|(i, _)| {
        let before = line[..i].chars().next_back();
        let after = line[i + name.len()..].chars().next();
        !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            && !after.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

fn hoistable(lines: &[&str], (head, middle, end): (usize, usize, usize), from_then: bool) -> bool {
    let Some(c) = BRANCH.captures(lines[head]) else { return false };
    if c[2].starts_with('}') || middle < head + 2 || end < middle + 2 {
        return false;
    }
    let inner = format!("{}    ", &c[1]);
    let (Some(a), Some(b)) =
        (ARM_SET.captures(lines[middle - 1]), ARM_SET.captures(lines[end - 1]))
    else {
        return false;
    };
    if a[1] != *inner || b[1] != *inner || a[2] != b[2] {
        return false;
    }
    let name = &a[2];
    let moved = if from_then { &a[3] } else { &b[3] };
    let source = moved
        .trim_start_matches(|ch: char| ch == '(' || ch == ' ')
        .rsplit([')', ' '])
        .next()
        .unwrap_or("");
    let plain = source.starts_with(|ch: char| ch.is_ascii_alphabetic() || ch == '_');
    if plain && source == name {
        return false;
    }
    (head..=end).filter(|&j| j != middle - 1 && j != end - 1).all(|j| {
        !mentions(lines[j], name)
            && !(plain && ARM_SET.captures(lines[j]).is_some_and(|s| &s[2] == source))
            && !(plain && lines[j].contains(&format!("{source} =")))
    })
}

static CONST_INIT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[ \t]*(\w+) = (?:\(\w+\))?(?:0x[0-9a-fA-F]+|-?\d+)[uUlL]*;$").unwrap()
});

fn lift_sites(text: &str) -> Vec<(usize, usize)> {
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let Some(c) = BRANCH.captures(line) else { continue };
        if c[2].starts_with('}') {
            continue;
        }
        let cond = &c[3];
        for (j, next) in lines.iter().enumerate().skip(i + 1) {
            let Some(init) = CONST_INIT.captures(next) else { break };
            let name = Regex::new(&format!(r"\b{}\b", regex::escape(&init[1]))).unwrap();
            if !name.is_match(cond) {
                out.push((i, j));
            }
        }
    }
    out
}

pub fn lift_moves(text: &str) -> Vec<String> {
    (0..lift_sites(text).len()).map(|i| format!("lift@{i}")).collect()
}

fn lift(text: &str, site: usize) -> String {
    let Some(&(head, moved)) = lift_sites(text).get(site) else { return text.to_string() };
    let lines: Vec<&str> = text.split('\n').collect();
    let Some(c) = BRANCH.captures(lines[head]) else { return text.to_string() };
    let mut out: Vec<String> = lines[..head].iter().map(|l| l.to_string()).collect();
    out.push(format!("{}{}", &c[1], lines[moved].trim_start()));
    out.extend((head..lines.len()).filter(|&j| j != moved).map(|j| lines[j].to_string()));
    out.join("\n")
}

fn hoist_sites(text: &str, from_then: bool) -> Vec<usize> {
    let lines: Vec<&str> = text.split('\n').collect();
    arms(text)
        .into_iter()
        .enumerate()
        .filter(|&(_, site)| hoistable(&lines, site, from_then))
        .map(|(i, _)| i)
        .collect()
}

fn hoist(text: &str, site: usize, from_then: bool) -> String {
    let Some(&(head, middle, end)) = arms(text).get(site) else { return text.to_string() };
    let lines: Vec<&str> = text.split('\n').collect();
    if !hoistable(&lines, (head, middle, end), from_then) {
        return text.to_string();
    }
    let Some(c) = BRANCH.captures(lines[head]) else { return text.to_string() };
    let indent = &c[1];
    let moved = if from_then { middle - 1 } else { end - 1 };
    let mut out: Vec<String> = lines[..head].iter().map(|l| l.to_string()).collect();
    out.push(format!("{indent}{}", lines[moved].trim_start()));
    let then_arm: Vec<&str> =
        (head + 1..middle).filter(|&j| j != moved).map(|j| lines[j]).collect();
    let else_arm: Vec<&str> = (middle + 1..end).filter(|&j| j != moved).map(|j| lines[j]).collect();
    if then_arm.is_empty() {
        out.push(format!("{}{}{}{}", indent, &c[2], negate(&c[3]), &c[4]));
        out.extend(else_arm.iter().map(|l| l.to_string()));
    } else {
        out.push(lines[head].to_string());
        out.extend(then_arm.iter().map(|l| l.to_string()));
        if !else_arm.is_empty() {
            out.push(lines[middle].to_string());
            out.extend(else_arm.iter().map(|l| l.to_string()));
        }
    }
    out.extend(lines[end..].iter().map(|l| l.to_string()));
    out.join("\n")
}

fn hoist_all(text: &str, from_then: bool) -> String {
    let mut text = text.to_string();
    for _ in 0..16 {
        let Some(&site) = hoist_sites(&text, from_then).first() else { break };
        let next = hoist(&text, site, from_then);
        if next == text {
            break;
        }
        text = next;
    }
    text
}

static CALL_OPEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bfn_[0-9A-F]{8}\(").unwrap());
static LOAD_ARG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:\(uint32_t\))?(?:\w+->f0x[0-9a-f]+_32|\*\(uint32_u \*\)(?:\w+|\(\w+ \+ \d+\)))$",
    )
    .unwrap()
});
static STATEMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([ \t]+)([^ \t}].*;|if \(.*\) \{)$").unwrap());
static ASSIGNED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[ \t]+(\w+) = ").unwrap());
static V_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bv(\d+)\b").unwrap());

fn load_args(text: &str) -> Vec<(usize, usize)> {
    call_args(text, |arg| LOAD_ARG.is_match(arg))
}

static NARROW_CAST: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\((?:u?int(?:8|16|32)_t)\)").unwrap());
static CALLEE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^fn_[0-9A-F]{8}\(").unwrap());

fn is_call(arg: &str) -> bool {
    let rest = NARROW_CAST.find(arg).map_or(arg, |m| &arg[m.end()..]);
    let bytes = rest.as_bytes();
    let open = if CALLEE.is_match(rest) {
        rest.find('(').unwrap()
    } else if rest.starts_with("((fn_t)") {
        match matching(bytes, 0) {
            Some(close) if bytes.get(close + 1) == Some(&b'(') => close + 1,
            _ => return false,
        }
    } else {
        return false;
    };
    matching(bytes, open) == Some(rest.len() - 1)
}

fn nested_calls(text: &str) -> Vec<(usize, usize)> {
    call_args(text, is_call)
}

pub fn nested_call_moves(text: &str) -> Vec<String> {
    (0..nested_calls(text).len()).map(|i| format!("hcall@{i}")).collect()
}

fn call_args(text: &str, wanted: impl Fn(&str) -> bool) -> Vec<(usize, usize)> {
    let body = body_start(text);
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    for m in CALL_OPEN.find_iter(&text[body..]) {
        let open = body + m.end() - 1;
        let Some(close) = matching(bytes, open) else { continue };
        let line_start = text[..open].rfind('\n').map_or(0, |i| i + 1);
        let line_end = text[open..].find('\n').map_or(text.len(), |i| open + i);
        if !STATEMENT.is_match(&text[line_start..line_end]) {
            continue;
        }
        let mut depth = 0usize;
        let mut start = open + 1;
        for i in open + 1..=close {
            match bytes[i] {
                b'(' => depth += 1,
                b')' if depth > 0 => depth -= 1,
                b',' | b')' if depth == 0 => {
                    let arg = &text[start..i];
                    let lead = arg.len() - arg.trim_start().len();
                    if wanted(arg.trim()) {
                        out.push((start + lead, start + lead + arg.trim().len()));
                    }
                    start = i + 1;
                }
                _ => {}
            }
        }
    }
    out
}

fn preload(text: &str, site: usize, earlier: bool) -> String {
    preload_from(text, &load_args(text), site, earlier)
}

fn preload_from(text: &str, sites: &[(usize, usize)], site: usize, earlier: bool) -> String {
    let Some(&(s, e)) = sites.get(site) else { return text.to_string() };
    let arg = &text[s..e];
    let line_start = text[..s].rfind('\n').map_or(0, |i| i + 1);
    let Some(c) =
        STATEMENT.captures(&text[line_start..text[s..].find('\n').map_or(text.len(), |i| s + i)])
    else {
        return text.to_string();
    };
    let indent = c[1].to_string();
    let mut at = line_start;
    if earlier {
        let Some(prev_end) = line_start.checked_sub(1) else { return text.to_string() };
        let prev_start = text[..prev_end].rfind('\n').map_or(0, |i| i + 1);
        let prev = &text[prev_start..prev_end];
        let same_indent =
            prev.strip_prefix(indent.as_str()).is_some_and(|r| !r.starts_with([' ', '\t', '}']));
        if !same_indent || !prev.ends_with(';') || prev.trim_start().starts_with("return") {
            return text.to_string();
        }
        if ASSIGNED.captures(prev).is_some_and(|a| mentions(arg, &a[1])) {
            return text.to_string();
        }
        at = prev_start;
    }
    let next = V_NAME
        .captures_iter(text)
        .filter_map(|c| c[1].parse::<u32>().ok())
        .max()
        .map_or(1, |n| n + 1);
    let name = format!("v{next}");
    let mut out = String::with_capacity(text.len() + 64);
    let body = body_start(text);
    out.push_str(&text[..body]);
    let _ = writeln!(out, "    uint32_t {name};");
    out.push_str(&text[body..at]);
    let _ = writeln!(out, "{indent}{name} = {arg};");
    out.push_str(&text[at..s]);
    out.push_str(&name);
    out.push_str(&text[e..]);
    out
}

fn preload_all(text: &str) -> String {
    let mut text = text.to_string();
    for site in (0..load_args(&text).len()).rev() {
        text = preload(&text, site, false);
    }
    text
}

static TEMP_SET: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([ \t]+)(v\d+) = (.+);$").unwrap());
static TEMP_STORE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([ \t]+)(.+) = (v\d+);$").unwrap());
static STORE_PLACE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"local_([0-9a-f]+)(?:\.f([0-9a-f]+))?\b|->f0x([0-9a-f]+)_").unwrap()
});

fn store_place(target: &str) -> Option<i64> {
    let c = STORE_PLACE.captures(target)?;
    let hex = |m: Option<regex::Match>| m.and_then(|m| i64::from_str_radix(m.as_str(), 16).ok());
    match (hex(c.get(1)), hex(c.get(2)), hex(c.get(3))) {
        (_, _, Some(field)) => Some(field),
        (_, Some(depth), _) | (Some(depth), None, _) => Some(-depth),
        _ => None,
    }
}

fn arm_assignments<'a>(lines: &[&'a str]) -> Option<Vec<(&'a str, &'a str, &'a str)>> {
    lines
        .iter()
        .map(|l| {
            TEMP_SET.captures(l).map(|c| {
                (c.get(1).unwrap().as_str(), c.get(2).unwrap().as_str(), c.get(3).unwrap().as_str())
            })
        })
        .collect()
}

fn sink_site(text: &str, sorted: bool) -> Option<String> {
    let lines: Vec<&str> = text.split('\n').collect();
    for (head, middle, end) in arms(text) {
        let (Some(then), Some(other)) =
            (arm_assignments(&lines[head + 1..middle]), arm_assignments(&lines[middle + 1..end]))
        else {
            continue;
        };
        if then.len() < 2 || then.len() != other.len() {
            continue;
        }
        let temps: BTreeSet<&str> = then.iter().map(|t| t.1).collect();
        if temps.len() != then.len() || other.iter().map(|t| t.1).collect::<BTreeSet<_>>() != temps
        {
            continue;
        }
        let mut stores = Vec::new();
        for line in &lines[end + 1..] {
            let Some(c) = TEMP_STORE.captures(line) else { break };
            let temp = c.get(3).unwrap().as_str();
            if !temps.contains(temp) || stores.iter().any(|(_, t)| *t == temp) {
                break;
            }
            stores.push((c.get(2).unwrap().as_str(), temp));
            if stores.len() == temps.len() {
                break;
            }
        }
        if stores.len() != temps.len() {
            continue;
        }
        let word = |t: &str| Regex::new(&format!(r"\b{t}\b")).unwrap();
        let clean = temps.iter().all(|t| {
            let w = word(t);
            w.find_iter(text).count() == 4
                && then.iter().chain(&other).all(|a| !w.is_match(a.2))
                && stores.iter().all(|s| !w.is_match(s.0))
        });
        if !clean {
            continue;
        }
        if sorted {
            if stores.iter().any(|s| store_place(s.0).is_none()) {
                continue;
            }
            stores.sort_by_key(|s| store_place(s.0));
        }
        let arm = |list: &[(&str, &str, &str)]| -> Vec<String> {
            let indent = list[0].0;
            stores
                .iter()
                .map(|(target, temp)| {
                    let expr = list.iter().find(|a| a.1 == *temp).unwrap().2;
                    format!("{indent}{target} = {expr};")
                })
                .collect()
        };
        let mut out: Vec<String> = lines[..=head].iter().map(|l| l.to_string()).collect();
        out.extend(arm(&then));
        out.push(lines[middle].to_string());
        out.extend(arm(&other));
        out.push(lines[end].to_string());
        out.extend(lines[end + 1 + stores.len()..].iter().map(|l| l.to_string()));
        return Some(out.join("\n"));
    }
    None
}

fn arm_stores(text: &str, sorted: bool) -> String {
    let mut text = text.to_string();
    for _ in 0..16 {
        match sink_site(&text, sorted) {
            Some(next) => text = next,
            None => break,
        }
    }
    text
}

static GROWABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^([ \t]*)(?:struct \{ (.*) \} (local_\w+)|(u?int(?:8|16|32|64)_t|float|double) (local_(\w+))(?:\[(\d+)\])?);$").unwrap()
});

fn growable(text: &str) -> Vec<regex::Captures<'_>> {
    let body = body_start(text);
    GROWABLE
        .captures_iter(text)
        .filter(|c| c.get(0).unwrap().start() >= body)
        .filter(|c| {
            c.get(2).is_some() || c.get(7).is_some() || text.contains(&format!("&{}", &c[5]))
        })
        .collect()
}

fn grow(text: &str, site: usize, bytes: u64) -> String {
    let Some(c) = growable(text).into_iter().nth(site) else { return text.to_string() };
    let whole = c.get(0).unwrap();
    let indent = &c[1];
    let pad = format!("uint8_t _g{site}[{bytes}];");
    if let (Some(fields), Some(name)) = (c.get(2), c.get(3)) {
        let decl = format!("{indent}struct {{ {} {pad} }} {};", fields.as_str(), name.as_str());
        return format!("{}{decl}{}", &text[..whole.start()], &text[whole.end()..]);
    }
    let (kind, name, tag) = (&c[4], &c[5], &c[6]);
    let unit = match kind {
        "uint8_t" | "int8_t" => 1,
        "uint16_t" | "int16_t" => 2,
        "uint32_t" | "int32_t" | "float" => 4,
        _ => 8,
    };
    if let Some(count) = c.get(7).and_then(|n| n.as_str().parse::<u64>().ok()) {
        let decl = format!("{indent}{kind} {name}[{}];", count + bytes / unit);
        return format!("{}{decl}{}", &text[..whole.start()], &text[whole.end()..]);
    }
    let decl = format!("{indent}struct {{ {kind} f{tag}; {pad} }} {name};");
    let word = Regex::new(&format!(r"\b{name}\b")).unwrap();
    let field = format!("{name}.f{tag}");
    format!(
        "{}{decl}{}",
        word.replace_all(&text[..whole.start()], field.as_str()),
        word.replace_all(&text[whole.end()..], field.as_str())
    )
}

static LOCAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)^[ \t]+(u?int(?:8|16|32|64)_t|float|double) local_([0-9a-f]+)(?:\[(\d+)\])?;\n",
    )
    .unwrap()
});
static LOCAL_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\blocal_([0-9a-f]+)\b").unwrap());

struct Local {
    kind: String,
    name: String,
    depth: u64,
    unit: u64,
    count: Option<u64>,
    start: usize,
    end: usize,
    taken: bool,
}

fn stack_locals(text: &str) -> Vec<Local> {
    let mut out: Vec<Local> = LOCAL
        .captures_iter(text)
        .filter_map(|c| {
            let unit = match &c[1] {
                "uint8_t" | "int8_t" => 1,
                "uint16_t" | "int16_t" => 2,
                "uint32_t" | "int32_t" | "float" => 4,
                _ => 8,
            };
            let count = c.get(3).and_then(|n| n.as_str().parse().ok());
            let whole = c.get(0)?;
            let name = c[2].to_string();
            let taken = count.is_some() || text.contains(&format!("&local_{name}"));
            Some(Local {
                kind: c[1].to_string(),
                depth: u64::from_str_radix(&name, 16).ok()?,
                name,
                unit,
                count,
                start: whole.start(),
                end: whole.end(),
                taken,
            })
        })
        .collect();
    out.sort_by_key(|l| std::cmp::Reverse(l.depth));
    out
}

fn layout(group: &[&Local]) -> Option<String> {
    let base = group[0].depth;
    let mut at = 0;
    let mut fields = Vec::new();
    for l in group {
        let offset = base.checked_sub(l.depth)?;
        if offset < at || offset % l.unit != 0 {
            return None;
        }
        if offset > at {
            fields.push(format!("uint8_t _p{offset:x}[{}];", offset - at));
        }
        let size = l.unit * l.count.unwrap_or(1);
        match l.count {
            Some(n) => fields.push(format!("{} f{}[{n}];", l.kind, l.name)),
            None => fields.push(format!("{} f{};", l.kind, l.name)),
        }
        at = offset + size;
    }
    Some(format!("    struct {{ {} }} local_{};\n", fields.join(" "), group[0].name))
}

fn merge_locals(text: &str, all: bool) -> String {
    let locals = stack_locals(text);
    let mut groups: Vec<Vec<&Local>> = Vec::new();
    for l in &locals {
        match groups.last_mut() {
            Some(group) if all || !l.taken => group.push(l),
            _ if l.taken || all => groups.push(vec![l]),
            _ => {}
        }
    }
    groups.retain(|g| g.len() > 1 && g.iter().any(|l| l.taken));
    if groups.is_empty() {
        return text.to_string();
    }
    let mut owner = HashMap::new();
    let mut edits = Vec::new();
    for group in &groups {
        let Some(decl) = layout(group) else { return text.to_string() };
        for (i, l) in group.iter().enumerate() {
            owner.insert(l.name.clone(), group[0].name.clone());
            edits.push((l.start, l.end, if i == 0 { decl.clone() } else { String::new() }));
        }
    }
    edits.sort_by_key(|e| e.0);
    let mut out = String::with_capacity(text.len() + 64);
    let mut last = 0;
    for (start, end, decl) in edits {
        out.push_str(&rename_locals(&text[last..start], &owner));
        out.push_str(&decl);
        last = end;
    }
    out.push_str(&rename_locals(&text[last..], &owner));
    out
}

fn rename_locals(text: &str, owner: &HashMap<String, String>) -> String {
    LOCAL_NAME
        .replace_all(text, |c: &Captures| match owner.get(&c[1]) {
            Some(root) => format!("local_{root}.f{}", &c[1]),
            None => c[0].to_string(),
        })
        .into_owned()
}

static PASSED_THROUGH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:, (?:r(?:[3-9]|10)|f(?:[1-9]|1[0-3])|__noarg|__clobbered_\w+|0x8[0-9a-f]{3}0000))+\)",
    )
    .unwrap()
});

fn trim_args(text: &str) -> String {
    let body = body_start(text);
    let trimmed = PASSED_THROUGH.replace_all(&text[body..], |c: &Captures| {
        if c[0].contains("0x80000000") { c[0].to_string() } else { ")".to_string() }
    });
    format!("{}{}", &text[..body], trimmed)
}

static LEFTOVER_ARG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:\(uint32_t\))?(?:a(\d+)|r(?:[3-9]|10)|__noarg|__clobbered_\w+)$").unwrap()
});

static HOLE_ARG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:__noarg|__clobbered_\w+)$").unwrap());

fn trim_params(text: &str) -> String {
    trim_likely(text, false)
}

fn cut_holes(text: &str) -> String {
    trim_likely(text, true)
}

fn trim_likely(text: &str, holes: bool) -> String {
    let body = body_start(text);
    let bytes = text.as_bytes();
    let mut cuts = Vec::new();
    for (at, _) in text[body..].match_indices(") /* likely */") {
        let close = body + at;
        let Some(open) = matching_back(bytes, close) else { continue };
        if open == 0 || bytes[open - 1] != b')' {
            continue;
        }
        let mut args = Vec::new();
        let (mut depth, mut start) = (0usize, open + 1);
        for i in open + 1..=close {
            match bytes[i] {
                b'(' => depth += 1,
                b')' if depth > 0 => depth -= 1,
                b',' | b')' if depth == 0 => {
                    args.push((start, i));
                    start = i + 1;
                }
                _ => {}
            }
        }
        let mut keep = args.len();
        if holes {
            let first =
                args.iter().skip(1).position(|&(s, e)| HOLE_ARG.is_match(text[s..e].trim()));
            match first {
                Some(at) => keep = at + 1,
                None => continue,
            }
        }
        while keep > 1 {
            let (s, e) = args[keep - 1];
            let Some(c) = LEFTOVER_ARG.captures(text[s..e].trim()) else { break };
            if c.get(1).is_some_and(|k| k.as_str().parse::<usize>().ok() != Some(keep)) {
                break;
            }
            keep -= 1;
        }
        if keep < args.len() {
            cuts.push((args[keep - 1].1, close));
        }
    }
    let mut out = text.to_string();
    for (s, e) in cuts.into_iter().rev() {
        out.replace_range(s..e, "");
    }
    out
}

fn likely_calls(text: &str) -> Vec<(usize, usize)> {
    let body = body_start(text);
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    for (at, _) in text[body..].match_indices(") /* likely */") {
        let close = body + at;
        let Some(open) = matching_back(bytes, close) else { continue };
        if open > 0 && bytes[open - 1] == b')' || open > 0 && is_word(bytes[open - 1]) {
            out.push((open, close));
        }
    }
    out
}

fn cut_last_arg(text: &str, site: usize) -> String {
    let Some(&(open, close)) = likely_calls(text).get(site) else { return text.to_string() };
    let inner = &text[open + 1..close];
    let args = top_level_args(inner);
    if args.len() < 2 {
        return text.to_string();
    }
    let keep = args[..args.len() - 1].join(", ");
    format!("{}{keep}{}", &text[..open + 1], &text[close..])
}

static VALUE_RETURN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)\breturn ([^;]+);").unwrap());
static PURE_VALUE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[\w\s()*&+\-<>|^~!=.,]*$").unwrap());

fn void_result(text: &str) -> String {
    let body = body_start(text);
    let head = &text[..body];
    let Some(signature) = head.trim_end_matches(['{', '\n']).rfind('\n').map(|i| i + 1) else {
        return text.to_string();
    };
    let line = &head[signature..];
    let Some(open) = line.find('(') else { return text.to_string() };
    let Some(name) = line[..open].rsplit(' ').next() else { return text.to_string() };
    if line.starts_with("void ") {
        return text.to_string();
    }
    let returns = VALUE_RETURN.replace_all(&text[body..], |c: &Captures| {
        let value = c[1].trim();
        if value.contains('(') && !PURE_VALUE.is_match(value) || value.contains("fn_") {
            format!("{value}; return;")
        } else {
            "return;".to_string()
        }
    });
    format!("{}void {name}{}{returns}", &head[..signature], &head[signature + open..])
}

static DOUBLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bdouble(_u)?\b").unwrap());

const ORDER: [&str; 38] = [
    "shadow-param",
    "entry-params",
    "stack-params",
    "wide-args",
    "widen-params",
    "index64",
    "float-stores",
    "plain-params",
    "copy-struct",
    "fill",
    "counted",
    "counted-u",
    "upcount",
    "upcount-all",
    "narrow",
    "float",
    "signed",
    "cmp-up",
    "cmp-down",
    "return-this",
    "chain-this",
    "return-call",
    "neg-const",
    "noarg-param",
    "merge-locals",
    "merge-all-locals",
    "arm-stores",
    "arm-stores-keep",
    "hoist-then",
    "hoist-else",
    "pre-args",
    "drop-unused",
    "reverse-locals",
    "trim-args",
    "trim-params",
    "cut-holes",
    "void-ret",
    "prototypes",
];

pub fn apply(text: &str, transforms: &[String]) -> Result<String> {
    let mut text = text.to_string();
    let mut ordered: Vec<&String> = transforms.iter().collect();
    ordered.sort_by_key(|t| ORDER.iter().position(|o| o == t).unwrap_or(ORDER.len()));
    for t in ordered {
        text = match t.as_str() {
            "narrow" => WIDE_INT.replace_all(&text, "${1}int32_$2").into_owned(),
            "wide64" => widen_field(&text, None),
            "float" => DOUBLE.replace_all(&text, "float$1").into_owned(),
            "signed" => UNSIGNED_WORD.replace_all(&text, "int32_$1").into_owned(),
            "cmp-up" => shift_compare(&text, true),
            "cmp-down" => shift_compare(&text, false),
            "return-this" => return_this(&text),
            "chain-this" => chain_this(&text),
            "neg-const" => BIG_EQUALITY.replace_all(&text, "$1 (int32_t)$2").into_owned(),
            "noarg-param" => noarg_param(&text),
            "drop-unused" => drop_unused(&text),
            "merge-locals" => merge_locals(&text, false),
            "merge-all-locals" => merge_locals(&text, true),
            "arm-stores" => arm_stores(&text, true),
            "arm-stores-keep" => arm_stores(&text, false),
            "hoist-then" => hoist_all(&text, true),
            "hoist-else" => hoist_all(&text, false),
            "pre-args" => preload_all(&text),
            "trim-args" => trim_args(&text),
            "trim-params" => trim_params(&text),
            "cut-holes" => cut_holes(&text),
            "void-ret" => void_result(&text),
            "shadow-param" => shadow_param(&text),
            "stack-params" => stack_params(&text),
            "entry-params" => entry_params(&text),
            "wide-args" => wide_args(&text),
            "widen-params" => widen_params(&text),
            "index64" => index64(&text),
            "float-stores" => float_stores(&text),
            "plain-params" => plain_params(&text),
            "return-call" => return_call(&text),
            "copy-struct" => crate::loops::copy_structs(&text),
            "fill" => crate::loops::fill(&text),
            "undef32" => crate::idioms::undef32(&text),
            "sgn" => crate::idioms::sign_shift(&text),
            "mod" => crate::idioms::modulo(&text),
            "forbreak" => crate::idioms::for_break(&text),
            "outr3" => crate::idioms::out_result(&text, false),
            "ctorret" => crate::idioms::ctor_result(&text, true),
            "ctorsplit" => crate::idioms::ctor_result(&text, false),
            "outr3i" => crate::idioms::out_result(&text, true),
            "counted" => crate::loops::counted(&text, false),
            "counted-u" => crate::loops::counted(&text, true),
            "upcount" => crate::loops::upcount(&text, false),
            "upcount-all" => crate::loops::upcount(&text, true),
            other if other.starts_with("scmp@") => match other[5..].parse() {
                Ok(site) => cast_compare(&text, site, "int32_t"),
                Err(_) => bail!("bad compare site {other:?}"),
            },
            other if other.starts_with("mask@") => match other[5..].parse() {
                Ok(site) => mask_cast(&text, site),
                Err(_) => bail!("bad mask site {other:?}"),
            },
            other if other.starts_with("grow2@") => match other[6..].parse() {
                Ok(site) => grow(&text, site, 32),
                Err(_) => bail!("bad grow site {other:?}"),
            },
            other if other.starts_with("grow@") => match other[5..].parse() {
                Ok(site) => grow(&text, site, 16),
                Err(_) => bail!("bad grow site {other:?}"),
            },
            other if other.starts_with("pre2@") => match other[5..].parse() {
                Ok(site) => preload(&text, site, true),
                Err(_) => bail!("bad preload site {other:?}"),
            },
            other if other.starts_with("pre@") => match other[4..].parse() {
                Ok(site) => preload(&text, site, false),
                Err(_) => bail!("bad preload site {other:?}"),
            },
            other if other.starts_with("hcall@") => match other[6..].parse() {
                Ok(i) => preload_from(&text, &nested_calls(&text), i, false),
                Err(_) => bail!("bad hcall site {other:?}"),
            },
            other if other.starts_with("early@") => match other[6..].parse() {
                Ok(i) => crate::idioms::early(&text, i),
                Err(_) => bail!("bad early site {other:?}"),
            },
            other if other.starts_with("unalias@") => match other[8..].parse() {
                Ok(i) => crate::idioms::unalias(&text, i),
                Err(_) => bail!("bad unalias site {other:?}"),
            },
            other if other.starts_with("vre@") => match other[4..].parse() {
                Ok(i) => crate::idioms::reread(&text, i),
                Err(_) => bail!("bad vre site {other:?}"),
            },
            other if other.starts_with("sret@") => match other[5..].parse() {
                Ok(i) => crate::idioms::struct_out(&text, i),
                Err(_) => bail!("bad sret site {other:?}"),
            },
            other if other.starts_with("nullofs@") => match other[8..].parse() {
                Ok(i) => crate::idioms::offset_null(&text, i),
                Err(_) => bail!("bad nullofs site {other:?}"),
            },
            other if other.starts_with("recv@") => match other[5..].parse() {
                Ok(i) => crate::idioms::recv(&text, i),
                Err(_) => bail!("bad recv site {other:?}"),
            },
            other if other.starts_with("sub@") => match other[4..].parse() {
                Ok(i) => sub_compare(&text, i, false),
                Err(_) => bail!("bad sub site {other:?}"),
            },
            other if other.starts_with("bus@") => match other[4..].parse() {
                Ok(i) => sub_compare(&text, i, true),
                Err(_) => bail!("bad bus site {other:?}"),
            },
            other if other.starts_with("sbit@") => match other[5..].parse() {
                Ok(i) => sign_bit(&text, i),
                Err(_) => bail!("bad sbit site {other:?}"),
            },
            other if other.starts_with("wide64@") => match other[7..].parse() {
                Ok(i) => widen_field(&text, Some(i)),
                Err(_) => bail!("bad wide64 site {other:?}"),
            },
            other if other.starts_with("lift@") => match other[5..].parse() {
                Ok(i) => lift(&text, i),
                Err(_) => bail!("bad lift site {other:?}"),
            },
            other if other.starts_with("hoistelse@") => match other[10..].parse() {
                Ok(site) => hoist(&text, site, false),
                Err(_) => bail!("bad hoist site {other:?}"),
            },
            other if other.starts_with("hoist@") => match other[6..].parse() {
                Ok(site) => hoist(&text, site, true),
                Err(_) => bail!("bad hoist site {other:?}"),
            },
            other if other.starts_with("arm@") => match other[4..].parse() {
                Ok(site) => swap_arms(&text, site),
                Err(_) => bail!("bad arm site {other:?}"),
            },
            other if other.starts_with("one@") => match other[4..].parse() {
                Ok(site) => one_test(&text, site),
                Err(_) => bail!("bad zero test site {other:?}"),
            },
            other if other.starts_with("nz@") => match other[3..].parse() {
                Ok(site) => flip_zero_test(&text, site),
                Err(_) => bail!("bad zero test site {other:?}"),
            },
            other if other.starts_with("ucmp@") => match other[5..].parse() {
                Ok(site) => cast_compare(&text, site, "uint32_t"),
                Err(_) => bail!("bad compare site {other:?}"),
            },
            other if other.starts_with("inline@") => inline_name(&text, &other[7..]),
            other if other.starts_with("cut@") => match other[4..].parse() {
                Ok(site) => cut_last_arg(&text, site),
                Err(_) => bail!("bad cut site {other:?}"),
            },
            other if other.starts_with("fpad@") => match other[5..].parse() {
                Ok(count) if (1..=12).contains(&count) => float_tail(&text, count),
                _ => bail!("bad float pad {other:?}"),
            },
            other if other.starts_with("rematall@") => match other[9..].parse() {
                Ok(user) => remat_all(&text, user),
                Err(_) => bail!("bad rematall site {other:?}"),
            },
            other if other.starts_with("remat@") => match other[6..].split_once(':') {
                Some((copy, user)) => match (copy.parse(), user.parse()) {
                    (Ok(copy), Ok(user)) => remat(&text, copy, user),
                    _ => bail!("bad remat site {other:?}"),
                },
                None => bail!("bad remat site {other:?}"),
            },
            "reverse-locals" => reverse_locals(&text),
            other if other.starts_with("swap@") => match other[5..].parse() {
                Ok(site) => swap(&text, site),
                Err(_) => bail!("bad swap site {other:?}"),
            },
            other if other.starts_with("cmp@") => match other[4..].parse() {
                Ok(site) => flip_compare(&text, site),
                Err(_) => bail!("bad compare site {other:?}"),
            },
            other if other.starts_with("sign@") => sign_name(&text, &other[5..]),
            other if other.starts_with("move@") => match other[5..].split_once(':') {
                Some((from, to)) => match (from.parse(), to.parse()) {
                    (Ok(from), Ok(to)) => move_line(&text, from, to),
                    _ => bail!("bad move site {other:?}"),
                },
                None => bail!("bad move site {other:?}"),
            },
            other if other.starts_with("nar@") => match other[4..].parse() {
                Ok(site) => narrow_type(&text, site),
                Err(_) => bail!("bad width site {other:?}"),
            },
            other if other.starts_with("flip@") => match other[5..].parse() {
                Ok(site) => flip_type(&text, site),
                Err(_) => bail!("bad type site {other:?}"),
            },
            other => bail!(
                "unknown seed variant {other:?} (known: prototypes, copy-struct, counted, counted-u, upcount, upcount-all, widen-params, float-stores, plain-params, return-call, narrow, float, signed, cmp-up, cmp-down, return-this, chain-this, neg-const, noarg-param, drop-unused, reverse-locals, trim-args, void-ret, shadow-param, wide-args, cmp@N, scmp@N, ucmp@N, nz@N, swap@N, flip@N, nar@N, sign@NAME, move@A:B, inline@NAME, remat@A:B, rematall@N, fpad@K, cut@N)"
            ),
        };
    }
    Ok(text)
}

pub fn label(transforms: &[String]) -> String {
    if transforms.is_empty() { "as-is".to_string() } else { transforms.join("+") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_free_signed_compares_become_compares() {
        assert_eq!(
            lower("    return (((uint32_t)(a2 ^ 0xfffffffffffffffb) >> 31) + (a2 < 5)) & 1;\n"),
            "    return ((int32_t)a2 > 4);\n"
        );
        assert_eq!(
            lower("    return (((v2 ^ 0xffffffeb) >> 31) + (v2 <= 20)) & 1;\n"),
            "    return ((int32_t)v2 > 20);\n"
        );
        assert_eq!(
            lower("    return (((uint32_t)~(v2 ^ (uint64_t)v1) >> 31) + (v1 >= v2)) & 1;\n"),
            "    return ((int32_t)v1 < (int32_t)v2);\n"
        );
        assert_eq!(
            lower("    return (((uint32_t)(x ^ 0xfffffffe) >> 31) + (x > 0)) & 1;\n"),
            "    return ((int32_t)x <= 0);\n"
        );
        assert_eq!(
            lower("    return (((uint32_t)(x ^ 0x7) >> 31) + (x < 5)) & 1;\n"),
            "    return (((uint32_t)(x ^ 0x7) >> 31) + (x < 5)) & 1;\n"
        );
    }

    #[test]
    fn doubled_words_become_word_masks() {
        assert_eq!(
            lower("    v1->f0x0_32 = (((uint64_t)v10 << 32) | v10) & 0xfffffffffffeffff;\n"),
            "    v1->f0x0_32 = (v10 & 0xfffeffff);\n"
        );
        assert_eq!(
            lower(
                "    x = ((((uint64_t)v3 << 32) | v3) & 0x80000000) | ((uint64_t)v1->f0x20_32 & 0xffffffff7fffffff);\n"
            ),
            "    x = ((v3 & 0x80000000)) | (v1->f0x20_32 & 0x7fffffff);\n"
        );
        assert_eq!(
            lower("    x = (((uint64_t)a << 32) | b) & 0xff;\n"),
            "    x = (((uint64_t)a << 32) | b) & 0xff;\n"
        );
        assert_eq!(
            lower("    x = ((((uint64_t)v31 << 32) | v31) & 8) | y;\n"),
            "    x = ((v31 & 0x8)) | y;\n"
        );
    }

    #[test]
    fn calls_returning_their_first_argument_return_the_call() {
        assert_eq!(
            return_call(
                "void *f(struct s *a1, uint64_t a2)\n{\n    fn_82AF98F0((uint32_t)a1, 78, a2) /* likely */;\n    return (void *)a1;\n}\n"
            ),
            "void *f(struct s *a1, uint64_t a2)\n{\n    return (void *)fn_82AF98F0((uint32_t)a1, 78, a2);\n}\n"
        );
        let other = "void *f(void *a1, void *a2)\n{\n    g(a2);\n    return (void *)a1;\n}\n";
        assert_eq!(return_call(other), other);
        assert_eq!(
            plain_params("uint32_t f(uint16_t a1, uint8_t a2)\n{\n    return g(a1, a2);\n}\n"),
            "uint32_t f(uint32_t a1, uint32_t a2)\n{\n    return g(a1, a2);\n}\n"
        );
    }

    #[test]
    fn float_bit_stores_become_float_literals() {
        assert_eq!(
            float_stores(
                "void f(void *a1)\n{\n    v1->f0x20_32 = 0x3e4ccccd;\n    local_10 = 0x3f800000;\n    *(uint32_u *)(v2 + 4) = 0xbf000000;\n    v1->f0x24_32 = 0x80045001;\n    v3 = 0x3f800000;\n}\n"
            ),
            "void f(void *a1)\n{\n    *(float *)&v1->f0x20_32 = 0.2f;\n    *(float *)&local_10 = 1.0f;\n    *(float *)&*(uint32_u *)(v2 + 4) = -0.5f;\n    v1->f0x24_32 = 0x80045001;\n    v3 = 0x3f800000;\n}\n"
        );
    }

    #[test]
    fn narrow_params_widen_with_casts() {
        assert_eq!(
            widen_params(
                "int f(void *a1, uint8_t a2, int16_t a3)\n{\n    if (a2 != 0) {\n        g(a1, a3, a2);\n    }\n}\n"
            ),
            "int f(void *a1, uint32_t a2, uint32_t a3)\n{\n    if (((uint8_t)a2) != 0) {\n        g(a1, ((int16_t)a3), ((uint8_t)a2));\n    }\n}\n"
        );
    }

    #[test]
    fn vector_idioms_become_intrinsics() {
        assert_eq!(
            lower(
                "    v1 = shl128(*(uint128_u *)(v30 & 0xfffffff0), (uint128_t)(v30 & 0xf) << 3);\n"
            ),
            "    v1 = __lvlx((void *)(v30), 0);\n"
        );
        assert_eq!(
            lower(
                "    v2 = v_fmul32x4(v_shuffle32x4(v4, v4, 3, 3, 3, 3), v_shuffle32x4(v5, v5, 0, 0, 0, 0));\n    v3 = (uint128_t)0;\n"
            ),
            "    v2 = v_fmul32x4(__vspltw(v4, 0), __vspltw(v5, 3));\n    v3 = (uint128_t)0;\n"
        );
        assert_eq!(
            lower(
                "    *(uint128_u *)((v2 + 16) & 0xfffffff0) = *(uint128_u *)(a1 & 0xfffffff0);\n"
            ),
            "    *(uint128_u *)((v2 + 16)) = *(uint128_u *)(a1);\n"
        );
        assert_eq!(
            lower(
                "    v1 = shl128(*(uint128_u *)(v30 & 0xfffffff0), (uint128_t)(v31 & 0xf) << 3);\n    x = v_shuffle32x4(v55, v55, 2, 3, 2, 3);\n"
            ),
            "    v1 = shl128(*(uint128_u *)(v30), (uint128_t)(v31 & 0xf) << 3);\n    x = v_shuffle32x4(v55, v55, 2, 3, 2, 3);\n"
        );
    }

    #[test]
    fn simple_statements_move() {
        let text = "int f(int a1)\n{\n    int v1;\n\n    g(a1);\n    v1->f0xc_32 = 1;\n    v1->f0x14_32 = 2;\n    if (a1) {\n        h();\n    }\n    return 0;\n}\n";
        let sites = order_sites(text);
        assert_eq!(sites, ["move@4:5", "move@4:6", "move@5:4", "move@5:6", "move@6:4", "move@6:5"]);
        let moved = apply(text, &["move@5:6".to_string()]).unwrap();
        assert!(moved.contains("    v1->f0x14_32 = 2;\n    v1->f0xc_32 = 1;\n    if"));
        assert_eq!(
            apply(text, &["move@6:4".to_string()]).unwrap().lines().nth(4),
            Some("    v1->f0x14_32 = 2;")
        );
    }

    #[test]
    fn shadow_homes_become_parameters() {
        let text = "uint32_t f(uint32_t a1, uint64_t a2)\n{\n    uint32_t shadow_7; // in the caller's frame: entry sp + 28\n\n    shadow_7 = (uint32_t)a2;\n    return g(a1, (uint32_t)&shadow_7);\n}\n";
        assert_eq!(
            shadow_param(text),
            "uint32_t f(uint32_t a1, uint32_t a2)\n{\n\n    return g(a1, (uint32_t)&a2);\n}\n"
        );
    }

    #[test]
    fn single_assignments_inline() {
        let text = "int f(int a1)\n{\n    int v1, v2;\n\n    v1 = a1 + 8;\n    g(v1);\n    v2 = h();\n    v2 = v2 + 1;\n    k(v1, v2);\n    return 0;\n}\n";
        assert_eq!(inline_candidates(text), ["v1"]);
        assert_eq!(
            inline_name(text, "v1"),
            "int f(int a1)\n{\n    int v1, v2;\n\n    g((a1 + 8));\n    v2 = h();\n    v2 = v2 + 1;\n    k((a1 + 8), v2);\n    return 0;\n}\n"
        );
    }

    #[test]
    fn compares_take_casts_and_args_widen() {
        let head = "int f(int a1)\n{\n";
        let t = |body: &str, site: usize, kind: &str| {
            cast_compare(&format!("{head}{body}"), site, kind)[head.len()..].to_string()
        };
        assert_eq!(
            t("    if (v1->f0x8_32 - a1 < 5) {\n", 0, "int32_t"),
            "    if ((int32_t)(v1->f0x8_32 - a1) < 5) {\n"
        );
        assert_eq!(
            t("    if (a1 >= v2 && x != 0) {\n", 1, "uint32_t"),
            "    if (a1 >= v2 && (uint32_t)(x) != 0) {\n"
        );
        assert_eq!(compares(&format!("{head}    x = a << 2;\n    y = p->q;\n")).len(), 0);
        assert_eq!(
            wide_args(&format!("{head}    g((uint8_t)*(uint32_u *)&g_1, (uint16_t)a1);\n"))
                [head.len()..]
                .to_string(),
            "    g(*(uint32_u *)&g_1, a1);\n"
        );
    }

    #[test]
    fn one_wide_type_narrows() {
        let text = "int f(uint64_t a1, uint64_t a2)\n{\n    uint64_t v1;\n";
        assert_eq!(narrow_type(text, 1), "int f(uint64_t a1, uint32_t a2)\n{\n    uint64_t v1;\n");
        assert!(sites(text).contains(&"nar@2".to_string()));
    }

    #[test]
    fn stack_params_become_parameters() {
        let text = "// x\nuint32_t f(uint32_t a1, float a2)\n{\n    uint32_t v1;\n    uint32_t stack_arg_1; // in the caller's frame: entry sp + 84\n    int32_t stack_arg_3; // in the caller's frame: entry sp + 100\n\n    v1 = stack_arg_1 + stack_arg_3;\n    return v1;\n}\n";
        let out = stack_params(text);
        assert_eq!(
            out,
            "// x\nuint32_t f(uint32_t a1, float a2, uint32_t a3, uint32_t a4, uint32_t a5, uint32_t a6, uint32_t a7, uint32_t a8, uint32_t a9, uint32_t a10, int32_t a11)\n{\n    uint32_t v1;\n\n    v1 = a9 + a11;\n    return v1;\n}\n"
        );
        let known = "uint32_t f(uint32_t a1, uint32_t a2, uint32_t a3, uint32_t a4, uint32_t a5, uint32_t a6, uint32_t a7, uint32_t a8, uint32_t a9)\n{\n    uint32_t stack_arg_1; // in the caller's frame: entry sp + 84\n\n    return stack_arg_1;\n}\n";
        assert!(stack_params(known).ends_with("uint32_t a9)\n{\n\n    return a9;\n}\n"));
    }

    #[test]
    fn entry_registers_become_parameters() {
        let text = "uint32_t f(uint32_t a1)\n{\n    uint32_t r4; // = r4 at entry\n    uint64_t r6; // = r6 at entry\n    uint32_t r12; // = r12 at entry\n    uint32_t v1;\n\n    v1 = g(a1, r4, r6, r12);\n    return v1;\n}\n";
        let out = entry_params(text);
        assert_eq!(
            out,
            "uint32_t f(uint32_t a1, uint32_t a2, uint32_t a3, uint64_t a4)\n{\n    uint32_t r12; // = r12 at entry\n    uint32_t v1;\n\n    v1 = g(a1, a2, a4, r12);\n    return v1;\n}\n"
        );
    }

    #[test]
    fn cut_holes_ends_likely_calls_at_the_first_unset_register() {
        let text = "void f(int a1, int a2, int a3)\n{\n    ((fn_t)g)(a1, 1, a3, __noarg, v2) /* likely */;\n    ((fn_t)h)(a1, v2) /* likely */;\n}\n";
        let out = apply(text, &["cut-holes".to_string()]).unwrap();
        assert!(out.contains("((fn_t)g)(a1, 1) /* likely */;"), "{out}");
        assert!(out.contains("((fn_t)h)(a1, v2) /* likely */;"), "{out}");
    }

    #[test]
    fn trim_params_drops_leftover_registers_from_likely_calls() {
        let text = "uint32_t f(uint32_t a1, uint32_t a2)\n{\n    ((fn_t)*(uint32_u *)(*(uint32_u *)v3 + 4))(v3, a2, r5, r6) /* likely */;\n    ((fn_t)*(uint32_u *)v4)(v4, a1) /* likely */;\n    return a1;\n}\n";
        let out = trim_params(text);
        assert!(
            out.contains("((fn_t)*(uint32_u *)(*(uint32_u *)v3 + 4))(v3) /* likely */;"),
            "{out}"
        );
        assert!(out.contains("((fn_t)*(uint32_u *)v4)(v4, a1) /* likely */;"), "{out}");
    }

    #[test]
    fn arm_stores_sink_into_both_arms() {
        let text = "int f(struct s *a4)\n{\n    uint32_t v2, v5;\n    struct { uint32_t f20; uint32_t fc; } local_20;\n\n    if (a4 != NULL) {\n        v2 = a4->f0x14_32;\n        v5 = a4->f0x0_32;\n    } else {\n        v2 = g_b;\n        v5 = g_a;\n    }\n    local_20.fc = v2;\n    local_20.f20 = v5;\n    return g(&local_20.f20);\n}\n";
        let out = arm_stores(text, true);
        assert!(out.contains("    if (a4 != NULL) {\n        local_20.f20 = a4->f0x0_32;\n        local_20.fc = a4->f0x14_32;\n    } else {\n        local_20.f20 = g_a;\n        local_20.fc = g_b;\n    }\n    return g("), "{out}");
        assert!(arm_stores(text, false).contains(
            "        local_20.fc = a4->f0x14_32;\n        local_20.f20 = a4->f0x0_32;\n"
        ));
    }

    #[test]
    fn grow_pads_locals() {
        let text = "int f(void)\n{\n    struct { uint32_t f40; uint32_t f3c; } local_40;\n    uint8_t local_30[8];\n    uint32_t local_20;\n    uint32_t local_1c;\n\n    g(&local_40.f40, local_30, &local_20);\n    return local_20 + local_1c;\n}\n";
        assert_eq!(growable(text).len(), 3);
        assert!(
            grow(text, 0, 16).contains(
                "    struct { uint32_t f40; uint32_t f3c; uint8_t _g0[16]; } local_40;\n"
            )
        );
        assert!(grow(text, 1, 32).contains("    uint8_t local_30[40];\n"));
        let scalar = grow(text, 2, 16);
        assert!(
            scalar.contains("    struct { uint32_t f20; uint8_t _g2[16]; } local_20;\n"),
            "{scalar}"
        );
        assert!(scalar.contains(
            "g(&local_40.f40, local_30, &local_20.f20);\n    return local_20.f20 + local_1c;"
        ));
    }

    #[test]
    fn local_moves_leave_struct_pads() {
        let text = "struct a {\n    uint8_t _pad_0x0[4];\n    uint32_t f0x4_32;\n};\nstruct b {\n    uint8_t _pad_0x0[2000];\n    uint32_t f0x7d0_32;\n};\nint f(void)\n{\n    uint8_t local_40[8];\n    uint8_t local_30[16];\n\n    return g(local_30);\n}\n";
        let reversed = reverse_locals(text);
        assert!(reversed.starts_with(&text[..text.find("int f").unwrap()]));
        assert!(reversed.contains("    uint8_t local_30[16];\n    uint8_t local_40[8];\n"));
        let dropped = drop_unused(text);
        assert!(dropped.contains("_pad_0x0[2000]") && !dropped.contains("local_40"));
    }

    #[test]
    fn hoist_moves_one_arm_assignment_above_the_if() {
        let text = "uint32_t f(uint32_t a1, uint32_t *a2)\n{\n    uint32_t v3;\n\n    if (a2 != 0) {\n        *a2 = a1;\n        v3 = 0;\n    } else {\n        v3 = 0x80004003;\n    }\n    return v3;\n}\n";
        let then = apply(text, &["hoist-then".to_string()]).unwrap();
        assert!(then.contains("    v3 = 0;\n    if (a2 != 0) {\n        *a2 = a1;\n    } else {\n        v3 = 0x80004003;\n    }\n"), "{then}");
        let other = apply(text, &["hoist-else".to_string()]).unwrap();
        assert!(other.contains("    v3 = 0x80004003;\n    if (a2 != 0) {\n        *a2 = a1;\n        v3 = 0;\n    }\n    return"), "{other}");
        let reads = text.replace("*a2 = a1;", "*a2 = v3;");
        assert_eq!(
            apply(&reads, &["hoist-then".to_string()]).unwrap(),
            apply(&reads, &[]).unwrap()
        );
        assert!(sites(text).contains(&"hoist@0".to_string()));
        assert!(sites(text).contains(&"hoistelse@0".to_string()));
    }

    #[test]
    fn preload_moves_a_load_argument_into_a_temp() {
        let text = "void f(struct s *a1, uint32_t a3)\n{\n    struct s *v1;\n    uint32_t v2, v3;\n\n    v1 = a1;\n    v2 = v1->f0x19e8_32;\n    v3 = fn_8258FBE8(v1->f0x19b4_32, (uint32_t)a3);\n    fn_82582238(v2, v3);\n}\n";
        let here = apply(text, &["pre@0".to_string()]).unwrap();
        assert!(here.contains("{\n    uint32_t v4;\n"), "{here}");
        assert!(here.contains("    v2 = v1->f0x19e8_32;\n    v4 = v1->f0x19b4_32;\n    v3 = fn_8258FBE8(v4, (uint32_t)a3);\n"), "{here}");
        let earlier = apply(text, &["pre2@0".to_string()]).unwrap();
        assert!(
            earlier.contains("    v1 = a1;\n    v4 = v1->f0x19b4_32;\n    v2 = v1->f0x19e8_32;\n"),
            "{earlier}"
        );
        let blocked = text.replace("    v2 = v1->f0x19e8_32;\n", "");
        assert_eq!(
            apply(&blocked, &["pre2@0".to_string()]).unwrap(),
            apply(&blocked, &[]).unwrap()
        );
        assert!(
            apply(text, &["pre-args".to_string()])
                .unwrap()
                .contains("v3 = fn_8258FBE8(v4, (uint32_t)a3);")
        );
    }

    #[test]
    fn hcall_hoists_a_nested_call() {
        let text = "void f(uint32_t a2)\n{\n    uint32_t v2;\n\n    v3->f0x30_32 = (uint32_t)fn_829C51C0(a2, fn_82995498(a2), 0);\n}\n";
        assert_eq!(nested_call_moves(text), vec!["hcall@0"]);
        let out = apply(text, &["hcall@0".to_string()]).unwrap();
        assert!(
            out.contains(
                "    v4 = fn_82995498(a2);\n    v3->f0x30_32 = (uint32_t)fn_829C51C0(a2, v4, 0);"
            ),
            "{out}"
        );
    }

    #[test]
    fn sub_compares_against_zero() {
        let text = "void f(int a1, int a2)\n{\n    if (a1 != 4) {\n        g(1);\n    }\n    if (a1 + 1 == a2) {\n        g(2);\n    }\n    if (a2 == 0) {\n        g(3);\n    }\n}\n";
        assert_eq!(sub_compare_moves(text), vec!["sub@0", "bus@0", "sub@1", "bus@1"]);
        assert!(apply(text, &["sub@0".to_string()]).unwrap().contains("if ((a1 - 4) != 0) {"));
        assert!(apply(text, &["bus@0".to_string()]).unwrap().contains("if ((4 - a1) != 0) {"));
        assert!(
            apply(text, &["sub@1".to_string()]).unwrap().contains("if (((a1 + 1) - a2) == 0) {")
        );
        assert!(
            apply(text, &["bus@1".to_string()]).unwrap().contains("if ((a2 - (a1 + 1)) == 0) {")
        );
    }

    #[test]
    fn sbit_tests_the_sign_bit_with_a_mask() {
        let text = "void f(int a1, int a2)\n{\n    if ((int32_t)a1 >= 0) {\n        g(1);\n    }\n    if (a1 + a2 < 0) {\n        g(2);\n    }\n}\n";
        assert_eq!(sign_bit_moves(text), vec!["sbit@0", "sbit@1"]);
        assert!(
            apply(text, &["sbit@0".to_string()])
                .unwrap()
                .contains("if ((((int32_t)a1) & 0x80000000) == 0) {")
        );
        assert!(
            apply(text, &["sbit@1".to_string()])
                .unwrap()
                .contains("if (((a1 + a2) & 0x80000000) != 0) {")
        );
    }

    #[test]
    fn sbit_reads_minus_one_bounds_as_sign_tests() {
        let text = "void f(int a1)\n{\n    if (a1 <= -1) {\n        g(1);\n    }\n    if (a1 > -1) {\n        g(2);\n    }\n}\n";
        assert!(
            apply(text, &["sbit@0".to_string()])
                .unwrap()
                .contains("if (((a1) & 0x80000000) != 0) {")
        );
        assert!(
            apply(text, &["sbit@1".to_string()])
                .unwrap()
                .contains("if (((a1) & 0x80000000) == 0) {")
        );
    }

    #[test]
    fn index64_widens_parameters_used_as_indexes() {
        let text = "void f(struct s *a1, uint32_t a2, int32_t a3, uint32_t a4)\n{\n    *(uint32_u *)((a2 << 2) + a1->f4) = a4;\n    a1->g[a3] = 0;\n}\n";
        let out = apply(text, &["index64".to_string()]).unwrap();
        assert!(out.starts_with("void f(struct s *a1, uint64_t a2, int64_t a3, uint32_t a4)\n"));
    }

    #[test]
    fn rematall_inlines_load_temps_into_their_user() {
        let text = "#include \"seed.h\"\nfloat f(struct s *v2)\n{\n    float v6, v7, v8, v9;\n\n    v6 = v2->y;\n    v7 = v2->x;\n    v8 = v2->z;\n    v9 = f32_sqrt(v7 * v7 + v6 * v6 + v8 * v8);\n    return v9;\n}\n";
        let user = text.split_inclusive('\n').position(|l| l.contains("f32_sqrt")).unwrap();
        assert!(order_sites(text).contains(&format!("rematall@{user}")));
        let out = remat_all(text, user);
        assert!(
            out.contains("    v9 = f32_sqrt(v2->x * v2->x + v2->y * v2->y + v2->z * v2->z);\n"),
            "{out}"
        );
        assert!(!out.contains("v6 = "), "{out}");
    }

    #[test]
    fn vector_memory_intrinsics_lower_to_msvc_forms() {
        let text = "void f(uint32_t a1)\n{\n    uint128_t v1;\n\n    v1 = __lvrx_q(*(uint128_u *)((a1 + 16) & 0xfffffff0), a1, 16);\n    *(uint32_u *)((a1 + 4) & 0xfffffffc) = __stvewx_e(v1, a1, 4);\n    *(uint128_u *)(a1 & 0xfffffff0) = __stvlx_m(*(uint128_u *)(a1 & 0xfffffff0), v1, a1, 0);\n}\n";
        let out = lower_vectors(text);
        assert!(out.contains("    v1 = __lvrx((void *)(a1), 16);\n"));
        assert!(out.contains("    __stvewx(v1, (void *)(a1), 4);\n"));
        assert!(out.contains("    __stvlx(v1, (void *)(a1), 0);\n"));
    }

    #[test]
    fn wide64_restores_narrowed_fields() {
        let text = "struct s {\n    uint32_t f0x0_64;\n    uint32_t f0x8_32;\n    int32_t f0x10_64;\n};\nvoid f(struct s *a1)\n{\n}\n";
        assert_eq!(
            apply(text, &["wide64@1".to_string()]).unwrap(),
            "struct s {\n    uint32_t f0x0_64;\n    uint32_t f0x8_32;\n    int64_t f0x10_64;\n};\nvoid f(struct s *a1)\n{\n}\n"
        );
        assert!(apply(text, &["wide64".to_string()]).unwrap().contains("uint64_t f0x0_64;"));
    }

    #[test]
    fn lift_takes_a_leading_init_out_of_its_guard() {
        let text = "void f(int *a1)\n{\n    int v2, v3;\n\n    if (a1[3] > 0) {\n        v2 = 0;\n        v3 = 0;\n        do {\n            v3 = v3 + 1;\n        } while (v3 < a1[3]);\n    }\n}\n";
        assert_eq!(lift_sites(text), vec![(4, 5), (4, 6)]);
        assert_eq!(
            apply(text, &["lift@1".to_string()]).unwrap(),
            "void f(int *a1)\n{\n    int v2, v3;\n\n    v3 = 0;\n    if (a1[3] > 0) {\n        v2 = 0;\n        do {\n            v3 = v3 + 1;\n        } while (v3 < a1[3]);\n    }\n}\n"
        );
    }

    #[test]
    fn arms_swap_and_masks_cast() {
        let text = "int f(int a1)\n{\n    if (a1 + 1 == 4) {\n        g(1);\n    } else {\n        if (a1) {\n            g(3);\n        }\n        g(2);\n    }\n    return a1 & 0xffff;\n}\n";
        assert_eq!(arms(text).len(), 1);
        assert_eq!(
            swap_arms(text, 0),
            "int f(int a1)\n{\n    if (a1 + 1 != 4) {\n        if (a1) {\n            g(3);\n        }\n        g(2);\n    } else {\n        g(1);\n    }\n    return a1 & 0xffff;\n}\n"
        );
        assert_eq!(masks(text).len(), 1);
        assert!(mask_cast(text, 0).contains("return (uint16_t)(a1);"));
        assert_eq!(negate("a && b"), "!(a && b)");
    }

    #[test]
    fn merge_locals_rebuilds_the_struct() {
        let text = "int f(int a2)\n{\n    uint32_t v1;\n    uint32_t local_30;\n    uint32_t local_2c;\n    uint8_t local_24;\n    uint32_t local_20;\n\n    local_30 = 1;\n    local_2c = 2;\n    local_24 = 3;\n    local_20 = 4;\n    return g(&local_30);\n}\n";
        let out = merge_locals(text, false);
        assert!(out.contains("    struct { uint32_t f30; uint32_t f2c; uint8_t _pc[4]; uint8_t f24; uint8_t _p10[3]; uint32_t f20; } local_30;\n"), "{out}");
        assert!(out.contains("local_30.f2c = 2;"));
        assert!(out.contains("g(&local_30.f30)"));
        assert!(!out.contains("uint32_t local_2c;"));
        assert_eq!(
            merge_locals("int f()\n{\n    uint32_t local_30;\n    return local_30;\n}\n", true),
            "int f()\n{\n    uint32_t local_30;\n    return local_30;\n}\n"
        );
    }

    #[test]
    fn zero_tests_flip() {
        let text = "int f(int a1)\n{\n    if (v1->f0x7c_32 != 0 && a1 == 0) {\n";
        assert_eq!(zero_tests(text).len(), 2);
        assert!(flip_zero_test(text, 0).contains("v1->f0x7c_32 > 0 && a1 == 0"));
        assert!(flip_zero_test(text, 1).contains("v1->f0x7c_32 != 0 && a1 <= 0"));
        assert!(one_test(text, 0).contains("v1->f0x7c_32 >= 1 && a1 == 0"));
        assert!(one_test(text, 1).contains("v1->f0x7c_32 != 0 && a1 < 1)"));
    }

    #[test]
    fn zero_tests_become_equalities() {
        assert_eq!(
            lower_equalities("return rol32(clz32(a2 + 0x7cdcadf8), 27) & 1;"),
            "return (0x83235208 == a2);"
        );
        assert_eq!(lower_equalities("x = rol32(clz32(v1 - 2), 27) & 1;"), "x = (2 == v1);");
        assert_eq!(lower_equalities("x = rol32(clz32(0x10 - a2), 27) & 1;"), "x = (a2 == 0x10);");
        assert_eq!(lower_equalities("x = rol32(clz32(a + 1), 27) & 1;"), "x = (-1 == a);");
        assert_eq!(
            lower_equalities("x = (rol32(clz32(v->f0x4_32), 27) & 1) ^ 1;"),
            "x = (v->f0x4_32 != 0);"
        );
        assert_eq!(
            lower_equalities("x = rol32(clz32(v1 & 0x4), 27) & 1;"),
            "x = ((v1 & 0x4) == 0);"
        );
        assert_eq!(
            lower_equalities("x = rol32(clz32(f(a, b) - g(c)), 27) & 1;"),
            "x = (g(c) == f(a, b));"
        );
        assert_eq!(lower_equalities("x = rol32(clz32(a - b - 4), 27) & 1;"), "x = (a - b == 4);");
        assert_eq!(lower_equalities("x = rol32(clz32(a), 3);"), "x = rol32(clz32(a), 3);");
    }

    #[test]
    fn commutative_operands_swap() {
        let head = "int f(int a1)\n{\n";
        let t = |body: &str, site: usize| {
            swap(&format!("{head}{body}"), site)[head.len()..].to_string()
        };
        assert_eq!(t("    v2 = a2 + v1->f0x8_32;\n", 0), "    v2 = v1->f0x8_32 + a2;\n");
        assert_eq!(t("    x = a * b + c;\n", 0), "    x = b * a + c;\n");
        assert_eq!(t("    x = a * b + c;\n", 1), "    x = c + a * b;\n");
        assert_eq!(
            t("    x = (uint32_t)a1 + 12 & g(3, 4);\n", 0),
            "    x = 12 + (uint32_t)a1 & g(3, 4);\n"
        );
        assert_eq!(swaps(&format!("{head}    x = a - b + c;\n")).len(), 0);
        assert_eq!(
            t("    return (a2 == (uint32_t)lbl_1 + 4);\n", 0),
            "    return ((uint32_t)lbl_1 + 4 == a2);\n"
        );
        assert_eq!(t("    if (v1->f0x4_32 != a1) {\n", 0), "    if (a1 != v1->f0x4_32) {\n");
        assert_eq!(swaps(&format!("{head}    if (*(uint32_u *)v1 + 4 == x) {{\n")).len(), 2);
        assert_eq!(
            t("    if (*(uint32_u *)v1 + 4 == x) {\n", 1),
            "    if (x == *(uint32_u *)v1 + 4) {\n"
        );
        assert_eq!(
            t("    if (*(uint32_u *)v1 + 4 == x) {\n", 0),
            "    if (4 + *(uint32_u *)v1 == x) {\n"
        );
    }

    #[test]
    fn unused_arrays_drop_and_locals_reverse() {
        let s = "int f(void)\n{\n    uint8_t local_280[80];\n    uint8_t local_120[264];\n    g(local_120);\n}\n";
        assert_eq!(
            drop_unused(s),
            "int f(void)\n{\n    uint8_t local_120[264];\n    g(local_120);\n}\n"
        );
        let s = "int f(void)\n{\n    uint8_t a[1];\n    uint8_t b[2];\n    g(a, b);\n}\n";
        assert_eq!(
            reverse_locals(s),
            "int f(void)\n{\n    uint8_t b[2];\n    uint8_t a[1];\n    g(a, b);\n}\n"
        );
    }

    #[test]
    fn results_drop_but_calls_stay() {
        let s = "int g(void);\nuint64_t f(uint32_t a1)\n{\n    if (a1) {\n        return fn_1(a1);\n    }\n    return a1 + 1;\n}\n";
        let want = "int g(void);\nvoid f(uint32_t a1)\n{\n    if (a1) {\n        fn_1(a1); return;\n    }\n    return;\n}\n";
        assert_eq!(void_result(s), want);
    }

    #[test]
    fn passed_through_arguments_trim() {
        let s = "int f(void)\n{\n    g(a2, 0x8208d9ec, a1, r6, r7, r8, r9, 0x82090000) /* likely */;\n    h(a1, 0x80000000);\n}\n";
        let want =
            "int f(void)\n{\n    g(a2, 0x8208d9ec, a1) /* likely */;\n    h(a1, 0x80000000);\n}\n";
        assert_eq!(trim_args(s), want);
    }

    #[test]
    fn noarg_takes_the_callers_parameter() {
        let s =
            "void f(void *a1, uint64_t a2)\n{\n    g((int32_t)a1, __noarg, h(1, __noarg));\n}\n";
        let want = "void f(void *a1, uint64_t a2)\n{\n    g((int32_t)a1, a2, h(1, a2));\n}\n";
        assert_eq!(noarg_param(s), want);
        let s = "void f(void *a1)\n{\n    g(a1, __noarg);\n}\n";
        assert_eq!(noarg_param(s), s);
    }

    #[test]
    fn big_equality_constants_turn_signed() {
        let t =
            apply("if (a2 == 0x9018662d || a2 != 0x12345678)", &["neg-const".to_string()]).unwrap();
        assert_eq!(t, "if (a2 == (int32_t)0x9018662d || a2 != 0x12345678)");
    }

    #[test]
    fn float_to_int_becomes_a_cast() {
        let s = "return f64_unordered(v1, v1) ? 0x80000000 : f64_to_i32_trunc_sat(v1);";
        assert_eq!(lower(s), "return (uint32_t)(int32_t)(v1);");
        let s = "x = f64_unordered(v2, v2) ? 0x8000000000000000 : f64_to_i64_trunc_sat(v2);";
        assert_eq!(lower(s), "x = (uint64_t)(int64_t)(v2);");
        let s = "f64_unordered(v1, v2) ? 0x80000000 : f64_to_i32_trunc_sat(v1)";
        assert_eq!(lower(s), s);
    }

    #[test]
    fn zero_divisor_trap_becomes_a_plain_division() {
        let s = "    v1 = a1 == 0;\n    if (v1) __trap(\"other\");\n    v2 = 7 / (v1 ? 1 : a1);\n    *p = v1 ? __undef32() : v2;\n";
        assert_eq!(lower(s), "    v1 = a1 == 0;\n    v2 = 7 / (a1);\n    *p = v2;\n");
    }

    #[test]
    fn carry_mask_operand_with_cast() {
        let s = "v3 = (~a5 + a5 + (local_46c == 0)) & (uint64_t)&local_46c;";
        assert_eq!(lower(s), "v3 = ((local_46c == 0) ? 0 : (uint64_t)&local_46c);");
    }

    #[test]
    fn carry_masks_become_selects() {
        let s = "return (~__clobbered_r5 + __clobbered_r5 + (v2 == -1)) & v2;";
        assert_eq!(lower(s), "return ((v2 == -1) ? 0 : v2);");
        let s = "x = v1->f0x8_32 & (~v3 + v3 + (*(uint8_t *)&g_1 != 0));";
        assert_eq!(lower(s), "x = ((*(uint8_t *)&g_1 != 0) ? 0 : v1->f0x8_32);");
        let s = "x = (~v3 + v3 + (a1 > 4)) | 1;";
        assert_eq!(lower(s), "x = (-1 + (a1 > 4)) | 1;");
        let s = "x = ~v3 + v4 + 1;";
        assert_eq!(lower(s), s);
        let s =
            "f(2, (~(uint32_t)v2 + (uint32_t)v2 + (v2->f0x18_32 == 0)) & ((uint32_t)v2 + 24), 0);";
        assert_eq!(lower(s), "f(2, ((v2->f0x18_32 == 0) ? 0 : ((uint32_t)v2 + 24)), 0);");
    }

    #[test]
    fn compares_shift_their_constant() {
        let s = "if (v1 > 4 && v2 <= 0x10 && v3 >= 7 && v4 < 2 && v5 > 1.5 && v6 > a1) {";
        assert_eq!(
            apply(s, &["cmp-up".into()]).unwrap(),
            "if (v1 >= 5 && v2 < 0x11 && v3 >= 7 && v4 < 2 && v5 > 1.5 && v6 > a1) {"
        );
        assert_eq!(
            apply(s, &["cmp-down".into()]).unwrap(),
            "if (v1 > 4 && v2 <= 0x10 && v3 > 6 && v4 <= 1 && v5 > 1.5 && v6 > a1) {"
        );
        assert_eq!(apply("x = v1 < -3;", &["cmp-down".into()]).unwrap(), "x = v1 <= -4;");
    }

    #[test]
    fn sites_flip_one_place() {
        let s = "struct s { uint32_t f0x4_32; };\nvoid f(uint32_t a1)\n{\n    uint32_t v1, v2;\n\n    if (v1 > 4 && v2 < 9) {\n";
        assert_eq!(
            sites(s),
            [
                "cmp@0",
                "cmp@1",
                "scmp@0",
                "ucmp@0",
                "scmp@1",
                "ucmp@1",
                "sign@a1",
                "sign@f0x4_32",
                "sign@v1",
                "sign@v2",
                "flip@1",
                "flip@2"
            ]
        );
        assert_eq!(
            apply(s, &["flip@1".into()]).unwrap().lines().nth(1),
            Some("void f(int32_t a1)")
        );
        assert_eq!(
            apply(&apply(s, &["signed".into()]).unwrap(), &["flip@2".into()])
                .unwrap()
                .lines()
                .nth(3),
            Some("    uint32_t v1, v2;")
        );
        assert_eq!(
            apply(s, &["cmp@1".into()]).unwrap(),
            "struct s { uint32_t f0x4_32; };\nvoid f(uint32_t a1)\n{\n    uint32_t v1, v2;\n\n    if (v1 > 4 && v2 <= 8) {\n"
        );
        assert_eq!(
            apply(s, &["sign@v1".into(), "sign@f0x4_32".into()]).unwrap(),
            "struct s { int32_t f0x4_32; };\nvoid f(uint32_t a1)\n{\n    uint32_t v2;\n    int32_t v1;\n\n    if (v1 > 4 && v2 < 9) {\n"
        );
        assert_eq!(
            apply(s, &["sign@a1".into()]).unwrap().lines().nth(1),
            Some("void f(int32_t a1)")
        );
    }

    #[test]
    fn constructors_return_this() {
        let s = "struct s;\nvoid fn_1(struct s *a1)\n{\n    if (x) {\n        return;\n    }\n    return;\n}\n";
        assert_eq!(
            apply(s, &["return-this".into()]).unwrap(),
            "struct s;\nvoid *fn_1(struct s *a1)\n{\n    if (x) {\n        return (void *)a1;\n    }\n    return (void *)a1;\n}\n"
        );
        let s = "uint32_t fn_1(uint32_t a1)\n{\n    return a1;\n}\n";
        assert_eq!(apply(s, &["return-this".into()]).unwrap(), s);
    }

    #[test]
    fn base_constructor_result_becomes_this() {
        let s = "    fn_82D32AA0((uint32_t)a1, a2, (uint32_t)a3);\n    v1 = a1;\n    v1->f0xa8_32 = 0;\n";
        assert_eq!(
            apply(s, &["chain-this".into()]).unwrap(),
            "    v1 = (void *)fn_82D32AA0((uint32_t)a1, a2, (uint32_t)a3);\n    v1->f0xa8_32 = 0;\n"
        );
    }

    #[test]
    fn other_traps_stay() {
        let s = "    v1 = a1 == 1;\n    if (v1) __trap(\"other\");\n";
        assert_eq!(lower(s), s);
    }

    #[test]
    fn variants_rewrite_types() {
        let s = "uint64_t a; int64_u b; double c; double_u d; uint64_tx e;";
        let narrow = apply(s, &["narrow".into()]).unwrap();
        assert_eq!(narrow, "uint32_t a; int32_u b; double c; double_u d; uint64_tx e;");
        let both = apply(s, &["narrow".into(), "float".into()]).unwrap();
        assert_eq!(both, "uint32_t a; int32_u b; float c; float_u d; uint64_tx e;");
        let signed = apply(s, &["narrow".into(), "signed".into()]).unwrap();
        assert_eq!(signed, "int32_t a; int32_u b; double c; double_u d; uint64_tx e;");
    }

    #[test]
    fn remat_reloads_a_field_ahead_of_its_copy() {
        let s = "void fn_1(struct s *a1)\n{\n    uint32_t v2, v3;\n\n    v1 = a1;\n    v2 = v1->f0x4_32;\n    v3 = (int32_t)(v1->f0x8_32 - v2) >> 2;\n    fn_2(v2, v3);\n}\n";
        let sites = order_sites(s);
        assert_eq!(sites.first().map(String::as_str), Some("remat@5:6"));
        assert_eq!(
            apply(s, &["remat@5:6".into()]).unwrap(),
            "void fn_1(struct s *a1)\n{\n    uint32_t v2, v3;\n\n    v1 = a1;\n    v3 = (int32_t)(v1->f0x8_32 - v1->f0x4_32) >> 2;\n    v2 = v1->f0x4_32;\n    fn_2(v2, v3);\n}\n"
        );
    }

    #[test]
    fn remat_refuses_to_cross_a_write_to_its_inputs() {
        let t = "void fn_1(struct s *a1)\n{\n    uint32_t v1, v2;\n\n    v2 = a1->f0x4_32;\n    a1 = fn_3();\n    v1 = v2 + 1;\n}\n";
        assert!(order_sites(t).iter().all(|m| !m.starts_with("remat@")));
    }

    #[test]
    fn fpad_passes_untouched_doubles_after_eight_arguments() {
        let s = "#include \"seed.h\"\nvoid fn_82847DC8(uint32_t a1);\nvoid fn_8284A5E0(uint32_t a1, uint32_t a2, uint32_t a3, uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7)\n{\n    fn_82847DC8(a1, 0, 2, a4, a5, a6, a7, a2) /* likely */;\n    v1 = fn_82847DC8(a3);\n}\n";
        assert_eq!(float_tail_moves(s), ["fpad@2", "fpad@4", "fpad@6"]);
        assert_eq!(
            apply(s, &["fpad@2".into()]).unwrap(),
            "#include \"seed.h\"\nuint32_t fn_82847DC8(uint32_t, uint32_t, uint32_t, uint64_t, uint64_t, uint64_t, uint64_t, uint32_t, double, double);\nvoid fn_8284A5E0(uint32_t a1, uint32_t a2, uint32_t a3, uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7, uint32_t a8, double a9, double a10)\n{\n    fn_82847DC8(a1, 0, 2, a4, a5, a6, a7, a2, a9, a10) /* likely */;\n    v1 = ((uint32_t (*)(uint32_t))fn_82847DC8)(a3);\n}\n"
        );
    }

    #[test]
    fn cut_drops_the_last_argument_of_a_likely_call() {
        let s = "void fn_82ACDA08(uint32_t a1)\n{\n    ((fn_t)v4)(v2, a2, v4, (uint32_t)lbl_82238E88) /* likely */;\n    fn_82847DC8(a1, 2) /* likely */;\n}\n";
        assert_eq!(
            apply(s, &["cut@0".into()]).unwrap(),
            "void fn_82ACDA08(uint32_t a1)\n{\n    ((fn_t)v4)(v2, a2, v4) /* likely */;\n    fn_82847DC8(a1, 2) /* likely */;\n}\n"
        );
        assert_eq!(
            apply(s, &["cut@1".into()]).unwrap(),
            "void fn_82ACDA08(uint32_t a1)\n{\n    ((fn_t)v4)(v2, a2, v4, (uint32_t)lbl_82238E88) /* likely */;\n    fn_82847DC8(a1) /* likely */;\n}\n"
        );
    }

    #[test]
    fn return_call_takes_a_local_the_call_was_given() {
        let s = "uint32_t fn_824BF5A8(uint32_t a1)\n{\n    if (v7 != NULL) {\n        fn_824BF488(v6);\n        return v6;\n    }\n    return 0;\n}\n";
        assert_eq!(
            apply(s, &["return-call".into()]).unwrap(),
            "uint32_t fn_824BF5A8(uint32_t a1)\n{\n    if (v7 != NULL) {\n        return fn_824BF488(v6);\n    }\n    return 0;\n}\n"
        );
    }
}
