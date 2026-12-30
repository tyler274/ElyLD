#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const VALID_BINDINGS: &[&str] = &["direct", "extracted", "model-bound"];
const HOOK_MARKER: &str = "# managed-by: elyld-xtask";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofStats {
    pub proofs_on_disk: usize,
    pub manifests_loaded: usize,
    pub manifest_entries: usize,
    pub unbound_proofs: usize,
    pub orphan_crates: usize,
    pub symbols_checked: usize,
    pub constants_checked: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RatchetCounts {
    pub verus_proof_fns: usize,
    pub kani_harnesses: usize,
    pub loom_tests: usize,
    pub verus_escapes: usize,
    pub kani_assumes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RatchetFloors {
    verus_proof_fns: usize,
    kani_harnesses: usize,
    loom_tests: usize,
    max_verus_escapes: usize,
    max_kani_assumes: usize,
}

#[derive(Debug, Default)]
struct ParsedManifest {
    max_unbound: Option<usize>,
    max_orphans: Option<usize>,
    entries: Vec<ManifestEntry>,
}

#[derive(Debug, Default)]
struct ManifestEntry {
    proof: Option<String>,
    binding: Option<String>,
    targets: Vec<String>,
    symbols: Vec<String>,
    constants: BTreeMap<String, i128>,
    parse_errors: Vec<String>,
}

pub fn find_repo_root(start: &Path) -> Option<PathBuf> {
    let mut cur = start.to_path_buf();
    loop {
        if cur.join("Cargo.toml").is_file() && cur.join("formal").is_dir() {
            return Some(cur);
        }
        if !cur.pop() {
            return None;
        }
    }
}

pub fn normalize_rel(repo_root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(repo_root).unwrap_or(path);
    rel.to_string_lossy().replace('\\', "/")
}

pub fn strip_rust_comments(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        let ch = bytes[i];
        let nxt = bytes.get(i + 1).copied().unwrap_or(0);
        if depth > 0 {
            if ch == b'/' && nxt == b'*' {
                depth += 1;
                i += 2;
            } else if ch == b'*' && nxt == b'/' {
                depth -= 1;
                i += 2;
            } else if ch == b'\n' {
                out.push('\n');
                i += 1;
            } else {
                i += 1;
            }
            continue;
        }
        if in_str {
            let c = text[i..].chars().next().unwrap_or(' ');
            out.push(c);
            i += c.len_utf8();
            if c == '\\' && i < bytes.len() {
                let esc = text[i..].chars().next().unwrap_or(' ');
                out.push(esc);
                i += esc.len_utf8();
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        if ch == b'/' && nxt == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if ch == b'/' && nxt == b'*' {
            depth = 1;
            i += 2;
            continue;
        }
        if ch == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
            continue;
        }
        let c = text[i..].chars().next().unwrap_or(' ');
        out.push(c);
        i += c.len_utf8();
    }
    out
}

pub fn strip_lean_comments(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < bytes.len() {
        let ch = bytes[i];
        let nxt = bytes.get(i + 1).copied().unwrap_or(0);
        if depth > 0 {
            if ch == b'/' && nxt == b'-' {
                depth += 1;
                i += 2;
            } else if ch == b'-' && nxt == b'/' {
                depth -= 1;
                i += 2;
            } else if ch == b'\n' {
                out.push('\n');
                i += 1;
            } else {
                i += 1;
            }
            continue;
        }
        if ch == b'-' && nxt == b'-' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if ch == b'/' && nxt == b'-' {
            depth = 1;
            i += 2;
            continue;
        }
        let c = text[i..].chars().next().unwrap_or(' ');
        out.push(c);
        i += c.len_utf8();
    }
    out
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_str = false;
    let mut esc = false;
    for (idx, ch) in line.char_indices() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else if ch == '"' {
            in_str = true;
        } else if ch == '#' {
            return &line[..idx];
        }
    }
    line
}

fn parse_quoted_strings(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '"' {
            i += 1;
            let mut item = String::new();
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 1;
                }
                item.push(chars[i]);
                i += 1;
            }
            if i < chars.len() {
                i += 1;
            }
            out.push(item);
        } else {
            i += 1;
        }
    }
    out
}

fn parse_inline_int_table(rhs: &str, out: &mut BTreeMap<String, i128>) -> Result<(), String> {
    let trimmed = rhs.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err(format!("invalid inline constants table: {trimmed}"));
    }
    let inner = trimmed[1..trimmed.len() - 1].trim();
    if inner.is_empty() {
        return Ok(());
    }
    for pair in inner.split(',') {
        let Some((k, v)) = pair.split_once('=') else {
            return Err(format!("invalid constant entry: {pair}"));
        };
        let key = k.trim();
        let val_s = v.trim().replace('_', "");
        let val = val_s
            .parse::<i128>()
            .map_err(|_| format!("constant '{key}' must be an integer, got '{}'", v.trim()))?;
        out.insert(key.to_string(), val);
    }
    Ok(())
}

fn parse_manifest_toml(text: &str) -> Result<ParsedManifest, String> {
    let mut parsed = ParsedManifest::default();
    let mut section = String::new();
    let mut cur_entry: Option<ManifestEntry> = None;
    let mut pending_list_key: Option<String> = None;
    let mut pending_buf = String::new();

    let flush_entry = |cur: &mut Option<ManifestEntry>, dst: &mut Vec<ManifestEntry>| {
        if let Some(e) = cur.take() {
            dst.push(e);
        }
    };

    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(key) = pending_list_key.clone() {
            pending_buf.push(' ');
            pending_buf.push_str(line);
            if line.contains(']') {
                let items = parse_quoted_strings(&pending_buf);
                if let Some(e) = cur_entry.as_mut() {
                    if key == "targets" {
                        e.targets = items;
                    } else if key == "symbols" {
                        e.symbols = items;
                    }
                }
                pending_list_key = None;
                pending_buf.clear();
            }
            continue;
        }
        if line == "[[entry]]" {
            flush_entry(&mut cur_entry, &mut parsed.entries);
            section = "entry".to_string();
            cur_entry = Some(ManifestEntry::default());
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            flush_entry(&mut cur_entry, &mut parsed.entries);
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let key = lhs.trim();
        let val = rhs.trim();
        if section == "ratchet" {
            if let Ok(n) = val.replace('_', "").parse::<usize>() {
                if key == "max_unbound_proofs" {
                    parsed.max_unbound = Some(n);
                } else if key == "max_orphan_crates" {
                    parsed.max_orphans = Some(n);
                }
            }
        } else if section == "entry"
            && let Some(e) = cur_entry.as_mut()
        {
            match key {
                "proof" => e.proof = parse_quoted_strings(val).into_iter().next(),
                "binding" => e.binding = parse_quoted_strings(val).into_iter().next(),
                "targets" | "symbols" => {
                    if val.contains(']') {
                        let items = parse_quoted_strings(val);
                        if key == "targets" {
                            e.targets = items;
                        } else {
                            e.symbols = items;
                        }
                    } else {
                        pending_list_key = Some(key.to_string());
                        pending_buf = val.to_string();
                    }
                }
                "constants" => {
                    if let Err(err) = parse_inline_int_table(val, &mut e.constants) {
                        e.parse_errors.push(err);
                    }
                }
                _ => {}
            }
        }
    }
    flush_entry(&mut cur_entry, &mut parsed.entries);
    Ok(parsed)
}

fn walk_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let p = entry.path();
        let name = entry.file_name();
        if name == ".git" || name == "target" {
            continue;
        }
        if p.is_dir() {
            walk_files(&p, out);
        } else if p.is_file() {
            out.push(p);
        }
    }
}

pub fn discover_proof_files(repo_root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut found = BTreeSet::new();
    for base in [repo_root.join("formal"), repo_root.join("crates")] {
        files.clear();
        walk_files(&base, &mut files);
        for p in &files {
            let rel = normalize_rel(repo_root, p);
            let ext = p.extension().and_then(|e| e.to_str());
            let is_verus = ext == Some("rs")
                && (rel.starts_with("formal/verus/")
                    || rel.contains("/proofs/verus/")
                    || rel.contains("/verus/"));
            let is_lean = ext == Some("lean")
                && (rel.starts_with("formal/lean/") || rel.contains("/proofs/lean/"));
            if is_verus || is_lean {
                found.insert(p.clone());
            }
        }
    }
    found.into_iter().collect()
}

pub fn discover_manifest_paths(repo_root: &Path) -> Vec<PathBuf> {
    let mut out = BTreeSet::new();
    let root_manifest = repo_root.join("formal/proof-manifest.toml");
    if root_manifest.is_file() {
        out.insert(root_manifest);
    }
    let mut files = Vec::new();
    walk_files(&repo_root.join("crates"), &mut files);
    for p in files {
        let rel = normalize_rel(repo_root, &p);
        if rel.ends_with("/proofs/manifest.toml") {
            out.insert(p);
        }
    }
    out.into_iter().collect()
}

fn tokenize_int_expr(raw: &str) -> Option<Vec<String>> {
    let mut s = raw.split("--").next().unwrap_or(raw).trim();
    if let Some((head, _)) = s.split_once(" as ") {
        s = head.trim();
    }
    let bytes = s.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if matches!(ch, b'(' | b')' | b'+' | b'-' | b'*') {
            tokens.push((ch as char).to_string());
            i += 1;
            continue;
        }
        if i + 1 < bytes.len() && (&bytes[i..i + 2] == b"<<" || &bytes[i..i + 2] == b">>") {
            tokens.push(String::from_utf8_lossy(&bytes[i..i + 2]).into_owned());
            i += 2;
            continue;
        }
        if ch.is_ascii_digit() {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_hexdigit()
                    || matches!(bytes[i], b'_' | b'x' | b'X' | b'b' | b'B' | b'o' | b'O'))
            {
                i += 1;
            }
            let lit = &s[start..i];
            tokens.push(lit.replace('_', ""));
            let rest = &s[i..];
            for suffix in [
                "usize", "isize", "u128", "i128", "u64", "i64", "u32", "i32", "u16", "i16", "u8",
                "i8",
            ] {
                if rest.starts_with(suffix) {
                    i += suffix.len();
                    break;
                }
            }
            continue;
        }
        return None;
    }
    if tokens.is_empty() {
        None
    } else {
        Some(tokens)
    }
}

fn parse_simple_int(raw: &str) -> Option<i128> {
    let tokens = tokenize_int_expr(raw)?;
    let mut pos = 0usize;

    fn parse_shift(tokens: &[String], pos: &mut usize) -> Option<i128> {
        let mut val = parse_add(tokens, pos)?;
        while *pos < tokens.len() && matches!(tokens[*pos].as_str(), "<<" | ">>") {
            let op = tokens[*pos].as_str();
            *pos += 1;
            let rhs = parse_add(tokens, pos)?;
            let shift = u32::try_from(rhs).ok()?;
            val = if op == "<<" {
                val.checked_shl(shift)?
            } else {
                val.checked_shr(shift)?
            };
        }
        Some(val)
    }

    fn parse_add(tokens: &[String], pos: &mut usize) -> Option<i128> {
        let mut val = parse_mul(tokens, pos)?;
        while *pos < tokens.len() && matches!(tokens[*pos].as_str(), "+" | "-") {
            let op = tokens[*pos].as_str();
            *pos += 1;
            let rhs = parse_mul(tokens, pos)?;
            val = if op == "+" {
                val.checked_add(rhs)?
            } else {
                val.checked_sub(rhs)?
            };
        }
        Some(val)
    }

    fn parse_mul(tokens: &[String], pos: &mut usize) -> Option<i128> {
        let mut val = parse_unary(tokens, pos)?;
        while *pos < tokens.len() && tokens[*pos] == "*" {
            *pos += 1;
            let rhs = parse_unary(tokens, pos)?;
            val = val.checked_mul(rhs)?;
        }
        Some(val)
    }

    fn parse_unary(tokens: &[String], pos: &mut usize) -> Option<i128> {
        if *pos < tokens.len() && tokens[*pos] == "-" {
            *pos += 1;
            return parse_unary(tokens, pos)?.checked_neg();
        }
        if *pos < tokens.len() && tokens[*pos] == "+" {
            *pos += 1;
            return parse_unary(tokens, pos);
        }
        if *pos < tokens.len() && tokens[*pos] == "(" {
            *pos += 1;
            let val = parse_shift(tokens, pos)?;
            if tokens.get(*pos).map(String::as_str) != Some(")") {
                return None;
            }
            *pos += 1;
            return Some(val);
        }
        let lit = tokens.get(*pos)?;
        *pos += 1;
        i128::try_from(parse_unsigned_literal(lit)?).ok()
    }

    let val = parse_shift(&tokens, &mut pos)?;
    if pos == tokens.len() { Some(val) } else { None }
}

fn parse_unsigned_literal(s: &str) -> Option<u128> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u128::from_str_radix(hex, 16).ok();
    }
    if let Some(bin) = t.strip_prefix("0b").or_else(|| t.strip_prefix("0B")) {
        return u128::from_str_radix(bin, 2).ok();
    }
    if let Some(oct) = t.strip_prefix("0o").or_else(|| t.strip_prefix("0O")) {
        return u128::from_str_radix(oct, 8).ok();
    }
    t.parse::<u128>().ok()
}

fn extract_consts(path: &Path) -> BTreeMap<String, Vec<i128>> {
    let Ok(text) = fs::read_to_string(path) else {
        return BTreeMap::new();
    };
    let mut map: BTreeMap<String, Vec<i128>> = BTreeMap::new();
    if path.extension().and_then(|e| e.to_str()) == Some("lean") {
        let clean = strip_lean_comments(&text);
        for line in clean.lines() {
            let t = line.trim();
            let rest = t
                .strip_prefix("private ")
                .or_else(|| t.strip_prefix("protected "))
                .unwrap_or(t);
            if let Some(after_def) = rest.strip_prefix("def ")
                && let Some((lhs, rhs)) = after_def.split_once(":=")
            {
                let name = lhs.split(':').next().unwrap_or("").trim();
                if let Some(val) = parse_simple_int(rhs) {
                    map.entry(name.to_string()).or_default().push(val);
                }
            }
        }
    } else {
        let clean = strip_rust_comments(&text);
        for stmt in clean.split(';') {
            if let Some(pos) = stmt.find("const ") {
                let after = stmt[pos + 6..].trim();
                if let Some((lhs, rhs)) = after.split_once('=') {
                    let name = lhs.split(':').next().unwrap_or("").trim();
                    if !name.is_empty()
                        && name
                            .chars()
                            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                        && let Some(val) = parse_simple_int(rhs)
                    {
                        map.entry(name.to_string()).or_default().push(val);
                    }
                }
            }
        }
    }
    map
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn has_rust_symbol(cleaned: &str, sym: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "fn ",
        "struct ",
        "enum ",
        "trait ",
        "type ",
        "const ",
        "static ",
        "mod ",
        "macro_rules! ",
    ];
    for pfx in PREFIXES {
        let needle = format!("{pfx}{sym}");
        let mut from = 0usize;
        while let Some(rel_idx) = cleaned[from..].find(&needle) {
            let start = from + rel_idx;
            let end = start + needle.len();
            let left_ok = start == 0 || !is_ident_char(cleaned.as_bytes()[start - 1]);
            let right_ok = end == cleaned.len() || !is_ident_char(cleaned.as_bytes()[end]);
            if left_ok && right_ok {
                return true;
            }
            from = end;
        }
    }
    false
}

fn glob_match(pat: &str, text: &str) -> bool {
    if pat == text {
        return true;
    }
    if let Some((a, b)) = pat.split_once('*') {
        return text.starts_with(a) && text.ends_with(b) && text.len() >= a.len() + b.len();
    }
    false
}

pub fn discover_orphan_crates(repo_root: &Path) -> Vec<String> {
    let cargo_path = repo_root.join("Cargo.toml");
    let Ok(raw) = fs::read_to_string(&cargo_path) else {
        return Vec::new();
    };
    let mut members = Vec::new();
    let mut excludes = Vec::new();
    let mut section = String::new();
    let mut list_key: Option<String> = None;
    let mut buf = String::new();
    for raw_line in raw.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(k) = list_key.clone() {
            buf.push(' ');
            buf.push_str(line);
            if line.contains(']') {
                let items = parse_quoted_strings(&buf);
                if k == "members" {
                    members = items;
                } else {
                    excludes = items;
                }
                list_key = None;
                buf.clear();
            }
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        if section == "workspace"
            && let Some((lhs, rhs)) = line.split_once('=')
        {
            let k = lhs.trim();
            let v = rhs.trim();
            if k == "members" || k == "exclude" {
                if v.contains(']') {
                    let items = parse_quoted_strings(v);
                    if k == "members" {
                        members = items;
                    } else {
                        excludes = items;
                    }
                } else {
                    list_key = Some(k.to_string());
                    buf = v.to_string();
                }
            }
        }
    }

    let mut files = Vec::new();
    walk_files(&repo_root.join("crates"), &mut files);
    let mut orphans = BTreeSet::new();
    for f in files {
        if f.file_name().and_then(|n| n.to_str()) == Some("Cargo.toml")
            && let Some(parent) = f.parent()
        {
            let rel = normalize_rel(repo_root, parent);
            if members.iter().any(|p| glob_match(p, &rel))
                || excludes.iter().any(|p| glob_match(p, &rel))
            {
                continue;
            }
            orphans.insert(rel);
        }
    }
    orphans.into_iter().collect()
}

pub fn check_all_manifests(repo_root: &Path) -> Result<ProofStats, Vec<String>> {
    let manifest_paths = discover_manifest_paths(repo_root);
    if manifest_paths.is_empty() {
        return Err(vec!["no proof manifest files found".to_string()]);
    }
    let mut errors = Vec::new();
    let mut max_unbound: Option<usize> = None;
    let mut max_orphans: Option<usize> = None;
    let mut entries = Vec::new();

    for mp in &manifest_paths {
        let raw = match fs::read_to_string(mp) {
            Ok(s) => s,
            Err(e) => {
                errors.push(format!(
                    "failed reading {}: {e}",
                    normalize_rel(repo_root, mp)
                ));
                continue;
            }
        };
        match parse_manifest_toml(&raw) {
            Ok(m) => {
                if max_unbound.is_none() {
                    max_unbound = m.max_unbound;
                }
                if max_orphans.is_none() {
                    max_orphans = m.max_orphans;
                }
                entries.extend(m.entries);
            }
            Err(e) => errors.push(format!(
                "invalid manifest {}: {e}",
                normalize_rel(repo_root, mp)
            )),
        }
    }

    let on_disk: BTreeSet<String> = discover_proof_files(repo_root)
        .into_iter()
        .map(|p| normalize_rel(repo_root, &p))
        .collect();
    let mut seen = BTreeSet::new();
    let mut unbound = 0usize;
    let mut symbols_checked = 0usize;
    let mut constants_checked = 0usize;

    let mut clean_cache: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut const_cache: BTreeMap<PathBuf, BTreeMap<String, Vec<i128>>> = BTreeMap::new();

    for entry in &entries {
        errors.extend(entry.parse_errors.iter().cloned());
        let Some(ref proof_rel) = entry.proof else {
            errors.push("manifest entry missing proof path".to_string());
            continue;
        };
        if !seen.insert(proof_rel.clone()) {
            errors.push(format!("duplicate manifest entry: {proof_rel}"));
            continue;
        }
        let proof_path = repo_root.join(proof_rel);
        if !proof_path.is_file() {
            errors.push(format!("stale manifest entry (missing file): {proof_rel}"));
            continue;
        }
        if !entry
            .binding
            .as_deref()
            .is_some_and(|b| VALID_BINDINGS.contains(&b))
        {
            errors.push(format!("{proof_rel}: invalid binding {:?}", entry.binding));
        }
        let mut target_paths = Vec::new();
        for t in &entry.targets {
            let tp = repo_root.join(t);
            if !tp.is_file() {
                errors.push(format!("{proof_rel}: target missing: {t}"));
            } else {
                target_paths.push(tp);
            }
        }
        if entry.targets.is_empty() {
            unbound += 1;
            continue;
        }
        for sym in &entry.symbols {
            symbols_checked += 1;
            let found = target_paths.iter().any(|tp| {
                let clean = clean_cache.entry(tp.clone()).or_insert_with(|| {
                    fs::read_to_string(tp)
                        .map(|s| strip_rust_comments(&s))
                        .unwrap_or_default()
                });
                has_rust_symbol(clean, sym)
            });
            if !found {
                errors.push(format!(
                    "{proof_rel}: symbol '{sym}' not found in targets {:?}",
                    entry.targets
                ));
            }
        }
        let p_consts = const_cache
            .entry(proof_path.clone())
            .or_insert_with(|| extract_consts(&proof_path))
            .clone();
        for (cname, expected) in &entry.constants {
            constants_checked += 1;
            match p_consts.get(cname) {
                Some(vals) if vals.contains(expected) => {}
                Some(vals) => errors.push(format!(
                    "{proof_rel}: constant '{cname}' drift in proof: expected {expected}, found {vals:?}"
                )),
                None => errors.push(format!(
                    "{proof_rel}: constant '{cname}' missing in proof file"
                )),
            }
            let target_match = target_paths.iter().any(|tp| {
                const_cache
                    .entry(tp.clone())
                    .or_insert_with(|| extract_consts(tp))
                    .get(cname)
                    .is_some_and(|vals| vals.contains(expected))
            });
            if !target_match {
                errors.push(format!(
                    "{proof_rel}: constant '{cname}' ({expected}) missing/drifted in targets {:?}",
                    entry.targets
                ));
            }
        }
    }

    for rel in on_disk.difference(&seen) {
        errors.push(format!(
            "uncovered proof file (missing from manifest): {rel}"
        ));
    }

    if let Some(cap) = max_unbound
        && unbound > cap
    {
        errors.push(format!(
            "unbound proofs {unbound} exceed max_unbound_proofs {cap}"
        ));
    }
    let orphans = discover_orphan_crates(repo_root);
    if let Some(cap) = max_orphans
        && orphans.len() > cap
    {
        errors.push(format!(
            "orphan crates {} exceed max_orphan_crates {cap}: {orphans:?}",
            orphans.len()
        ));
    }

    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(ProofStats {
        proofs_on_disk: on_disk.len(),
        manifests_loaded: manifest_paths.len(),
        manifest_entries: entries.len(),
        unbound_proofs: unbound,
        orphan_crates: orphans.len(),
        symbols_checked,
        constants_checked,
    })
}

fn parse_ratchet_json(text: &str) -> Result<RatchetFloors, String> {
    let mut vals: BTreeMap<String, usize> = BTreeMap::new();
    for line in text.lines() {
        let t = line.trim().trim_end_matches(',');
        if let Some((k, v)) = t.split_once(':') {
            let key = k.trim().trim_matches('"');
            if let Ok(n) = v.trim().parse::<usize>() {
                vals.insert(key.to_string(), n);
            }
        }
    }
    let get = |k: &str| {
        vals.get(k)
            .copied()
            .ok_or_else(|| format!("missing key '{k}' in formal/proof-ratchet.json"))
    };
    Ok(RatchetFloors {
        verus_proof_fns: get("verus_proof_fns")?,
        kani_harnesses: get("kani_harnesses")?,
        loom_tests: get("loom_tests")?,
        max_verus_escapes: get("max_verus_escapes")?,
        max_kani_assumes: get("max_kani_assumes")?,
    })
}

fn count_token_with_ws(src: &str, first: &str, second: &str) -> usize {
    let mut count = 0usize;
    let mut from = 0usize;
    while let Some(idx) = src[from..].find(first) {
        let start = from + idx;
        let left_ok = start == 0 || !is_ident_char(src.as_bytes()[start - 1]);
        let after_first = src[start + first.len()..].trim_start();
        if left_ok && after_first.starts_with(second) {
            let end_char = after_first
                .as_bytes()
                .get(second.len())
                .copied()
                .unwrap_or(0);
            if !is_ident_char(end_char) {
                count += 1;
            }
        }
        from = start + first.len();
    }
    count
}

fn count_kani_attrs(src: &str) -> usize {
    let mut count = 0usize;
    let mut from = 0usize;
    while let Some(rel) = src[from..].find("#[") {
        let start = from + rel + 2;
        if src[start..].trim_start().starts_with("kani::proof") {
            count += 1;
        }
        from = start;
    }
    count
}

fn count_substr(src: &str, needle: &str) -> usize {
    src.matches(needle).count()
}

pub fn scan_ratchet_counts(repo_root: &Path) -> RatchetCounts {
    let mut files = Vec::new();
    walk_files(repo_root, &mut files);
    let mut counts = RatchetCounts::default();
    for path in files {
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let rel = normalize_rel(repo_root, &path);
        if rel.starts_with("crates/xtask/") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let clean = strip_rust_comments(&raw);
        counts.verus_proof_fns += count_token_with_ws(&clean, "proof", "fn");
        counts.kani_harnesses += count_kani_attrs(&clean);
        counts.loom_tests += count_substr(&clean, "loom::model(");
        counts.kani_assumes += count_substr(&clean, "kani::assume(");
        if rel.contains("/verus/") {
            counts.verus_escapes += count_substr(&clean, "assume(")
                + count_substr(&clean, "admit(")
                + count_substr(&clean, "#[verifier::external_body")
                + count_substr(&clean, "#[verifier::external")
                + count_substr(&clean, "#[verifier::axiom")
                + count_token_with_ws(&clean, "unsafe", "");
        }
    }
    counts
}

pub fn check_proof_ratchet(repo_root: &Path) -> Result<RatchetCounts, Vec<String>> {
    let rpath = repo_root.join("formal/proof-ratchet.json");
    let raw = fs::read_to_string(&rpath)
        .map_err(|e| vec![format!("failed reading {}: {e}", rpath.display())])?;
    let floors = parse_ratchet_json(&raw).map_err(|e| vec![e])?;
    let counts = scan_ratchet_counts(repo_root);
    let mut errs = Vec::new();
    if counts.verus_proof_fns < floors.verus_proof_fns {
        errs.push(format!(
            "verus_proof_fns regressed: {} < {}",
            counts.verus_proof_fns, floors.verus_proof_fns
        ));
    }
    if counts.kani_harnesses < floors.kani_harnesses {
        errs.push(format!(
            "kani_harnesses regressed: {} < {}",
            counts.kani_harnesses, floors.kani_harnesses
        ));
    }
    if counts.loom_tests < floors.loom_tests {
        errs.push(format!(
            "loom_tests regressed: {} < {}",
            counts.loom_tests, floors.loom_tests
        ));
    }
    if counts.verus_escapes > floors.max_verus_escapes {
        errs.push(format!(
            "verus_escapes exceeded: {} > {}",
            counts.verus_escapes, floors.max_verus_escapes
        ));
    }
    if counts.kani_assumes > floors.max_kani_assumes {
        errs.push(format!(
            "kani_assumes exceeded: {} > {}",
            counts.kani_assumes, floors.max_kani_assumes
        ));
    }
    if errs.is_empty() {
        Ok(counts)
    } else {
        Err(errs)
    }
}

pub fn install_pre_commit_hook(
    repo_root: &Path,
    dry_run: bool,
    force: bool,
) -> Result<PathBuf, String> {
    let hook_dir = repo_root.join(".git/hooks");
    let hook_path = hook_dir.join("pre-commit");
    if hook_path.exists() && !force {
        let existing = fs::read_to_string(&hook_path).unwrap_or_default();
        if !existing.contains(HOOK_MARKER) {
            return Err(format!(
                "refusing to overwrite existing hook {} (pass --force)",
                hook_path.display()
            ));
        }
    }
    if dry_run {
        return Ok(hook_path);
    }
    fs::create_dir_all(&hook_dir).map_err(|e| format!("mkdir {}: {e}", hook_dir.display()))?;
    let body =
        format!("#!/bin/sh\n{HOOK_MARKER}\nset -eu\nexec cargo run --offline -p xtask -- check\n");
    fs::write(&hook_path, body).map_err(|e| format!("write {}: {e}", hook_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod {}: {e}", hook_path.display()))?;
    }
    Ok(hook_path)
}

pub fn run_command(mut cmd: Command, label: &str) -> Result<(), String> {
    let status = cmd
        .status()
        .map_err(|e| format!("{label}: failed to spawn: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{label}: exited with {status}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn mk_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("elyld-xtask-{tag}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn dual_mode_manifest_and_constant_parity() {
        let root = mk_temp_dir("dual");
        fs::create_dir_all(root.join("formal/verus")).unwrap();
        fs::create_dir_all(root.join("crates/demo/src")).unwrap();
        fs::create_dir_all(root.join("crates/demo/proofs/verus")).unwrap();
        fs::create_dir_all(root.join("crates/demo/proofs/lean")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/demo\"]\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/demo/Cargo.toml"),
            "[package]\nname = \"demo\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/demo/src/lib.rs"),
            "pub const LIMIT: u32 = 42;\npub fn check_it() -> bool { true }\n",
        )
        .unwrap();
        fs::write(
            root.join("formal/verus/legacy.rs"),
            "pub const LIMIT: u32 = 42;\nproof fn ok() {}\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/demo/proofs/verus/local.rs"),
            "pub const LIMIT: u32 = 42;\nproof fn ok2() {}\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/demo/proofs/lean/Local.lean"),
            "def LIMIT : Nat := 42\n",
        )
        .unwrap();
        fs::write(
            root.join("formal/proof-manifest.toml"),
            "[ratchet]\nmax_unbound_proofs = 0\nmax_orphan_crates = 0\n\n\
             [[entry]]\nproof = \"formal/verus/legacy.rs\"\ntargets = [\"crates/demo/src/lib.rs\"]\n\
             symbols = [\"check_it\"]\nconstants = { LIMIT = 42 }\nbinding = \"model-bound\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/demo/proofs/manifest.toml"),
            "[[entry]]\nproof = \"crates/demo/proofs/verus/local.rs\"\ntargets = [\"crates/demo/src/lib.rs\"]\n\
             symbols = [\"LIMIT\"]\nconstants = { LIMIT = 42 }\nbinding = \"model-bound\"\n\n\
             [[entry]]\nproof = \"crates/demo/proofs/lean/Local.lean\"\ntargets = [\"crates/demo/src/lib.rs\"]\n\
             symbols = [\"LIMIT\"]\nconstants = { LIMIT = 42 }\nbinding = \"model-bound\"\n",
        )
        .unwrap();

        let stats = check_all_manifests(&root).expect("dual-mode manifest should pass");
        assert_eq!(stats.proofs_on_disk, 3);
        assert_eq!(stats.manifests_loaded, 2);
        assert_eq!(stats.manifest_entries, 3);
        assert_eq!(stats.orphan_crates, 0);

        fs::write(
            root.join("crates/demo/proofs/verus/local.rs"),
            "pub const LIMIT: u32 = 99;\n",
        )
        .unwrap();
        assert!(check_all_manifests(&root).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ratchet_excludes_xtask_self_matches() {
        let root = mk_temp_dir("ratchet");
        fs::create_dir_all(root.join("crates/xtask/src")).unwrap();
        fs::create_dir_all(root.join("crates/demo/proofs/verus")).unwrap();
        fs::create_dir_all(root.join("formal")).unwrap();
        fs::write(
            root.join("crates/xtask/src/lib.rs"),
            "fn fixture() { let _ = \"proof fn fake() {} #[kani::proof]\"; }\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/demo/proofs/verus/real.rs"),
            "proof fn real_proof() {}\n",
        )
        .unwrap();
        fs::write(
            root.join("formal/proof-ratchet.json"),
            "{\n  \"verus_proof_fns\": 1,\n  \"kani_harnesses\": 0,\n  \"loom_tests\": 0,\n  \"max_verus_escapes\": 0,\n  \"max_kani_assumes\": 0\n}\n",
        )
        .unwrap();
        let rep = check_proof_ratchet(&root).expect("ratchet should pass");
        assert_eq!(rep.verus_proof_fns, 1);
        assert_eq!(rep.kani_harnesses, 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn hook_install_dry_run_and_force_guard() {
        let root = mk_temp_dir("hooks");
        fs::create_dir_all(root.join(".git/hooks")).unwrap();
        let hook = install_pre_commit_hook(&root, true, false).unwrap();
        assert!(!hook.exists());
        fs::write(&hook, "#!/bin/sh\necho custom\n").unwrap();
        assert!(install_pre_commit_hook(&root, false, false).is_err());
        install_pre_commit_hook(&root, false, true).unwrap();
        let body = fs::read_to_string(&hook).unwrap();
        assert!(body.contains(HOOK_MARKER));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parses_parenthesized_shift_expressions() {
        assert_eq!(parse_simple_int("-(1i64 << 20)"), Some(-1_048_576));
        assert_eq!(parse_simple_int("(1i64 << 20) - 2"), Some(1_048_574));
        assert_eq!(parse_simple_int("-(1i64 << 11)"), Some(-2_048));
        assert_eq!(parse_simple_int("(1i64 << 11) - 2"), Some(2_046));
        assert_eq!(parse_simple_int("-0x8000_0800"), Some(-2_147_485_696));
    }
}
