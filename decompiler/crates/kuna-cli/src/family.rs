//! `kuna family` — find every body of one shape from a single exemplar, and
//! report the addresses each copy names.
//!
//! ```text
//!   kuna family <binary> --exemplar <0xaddr|name> --define-function S-E|@FILE..
//!               [--min-bytes N] [--max-bytes N] [--json]
//! ```
//!
//! # Why this exists
//!
//! Repetition in a real image is not rare: a compiler emits one skeleton — a TLS
//! epoch gate, a flag pair, a locked counter bump — once per site, and only the
//! absolute addresses move. `kuna twins` answers the *identical* case (bytes
//! equal once addresses are masked); this answers the case where the copies name
//! different globals, which is the one a porter meets every batch and the one
//! twin grouping splits into singletons.
//!
//! Chasing those copies by hand costs a decompile, a disassembly and a written
//! file each. What the copies actually share is a **shape**, and a shape is data:
//! take it once, from one body the caller vouches for, and compare against it.
//!
//! # The comparison
//!
//! Rows come from the engine's own decoder, never from a byte walk: an
//! instruction is its mnemonic plus its operand text, and every `0x` token whose
//! value is at least `0x1000` is a **wildcard**. Instruction lengths,
//! displacement widths and junk interleavings can then move without the shape
//! changing — a byte-offset matcher has to be re-debugged the first time a
//! displacement grows a byte, and mis-matches silently when it is not.
//!
//! Small immediates (`1`, `-1`, `0xff`) stay literal, so a skeleton keeps the
//! structure that distinguishes one idiom from its neighbour: the epoch family
//! below the sentinel really does use `1`, and a variant that bumps with an
//! `add` instead of a locked exchange does not match.
//!
//! Every wildcard is also a **capture**: the address is carried out, in operand
//! order, so the caller can write one file per site without reading it again.
//! Addresses are reported as the image spells them.
//!
//! # The exemplar is part of the family
//!
//! A run that does not match its own exemplar is an error, not an empty report:
//! it means the extent, the decode or the size window is wrong, and an empty
//! answer would otherwise read as "nothing repeats".
//!
//! Bodies come from `--define-function` extents only, the same boundaries the
//! decompile is given. When an exemplar is named by address, the extent is
//! resolved from the caller's declarations and a miss is an error, so a family
//! cannot be manufactured by two bodies being clipped into one range.
//!
//! # Not an engine change
//!
//! Like `twins` and `xrefs` this is a query: it loads, decodes and prints. It
//! writes no C, commits no analysis and changes no emitted file.

use kuna_console::engine::ConsoleProgram;

use crate::args::take_value as take;
use crate::decompile_all::{Args as LoadArgs, DriverDefaults};
use crate::jsonfmt::Json;

/// A displacement or absolute below this is structure, not an address.
const ADDRESS_FLOOR: u64 = 0x1000;
/// Rows per body; a runaway decode stops here rather than in the allocator.
const MAX_ROWS: usize = 4096;
const MAX_INSN: u16 = 16;

struct Args {
    binary: String,
    exemplar: u64,
    decls: Vec<crate::funcdecl::FuncDecl>,
    min_bytes: u64,
    max_bytes: u64,
    json: bool,
}

/// One body, reduced to what the family compares.
struct Shape {
    addr: u64,
    size: u64,
    /// `(mnemonic, operand text with every address replaced by `*`)`.
    rows: Vec<(String, String)>,
    /// Addresses the body names, in operand order.
    captures: Vec<u64>,
}

impl Shape {
    fn same_as(&self, other: &Shape) -> bool {
        self.rows == other.rows
    }
}

pub fn run(argv: &[String]) -> i32 {
    let args = match parse_args(argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            usage();
            return 2;
        }
    };
    match report(&args) {
        Ok(text) => crate::output::emit_with_status(&text, 0),
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

fn usage() {
    eprintln!(
        "usage: kuna family <binary> --exemplar <0xaddr|name> \\
         --define-function <start-end | @file>.. [--min-bytes N] [--max-bytes N] [--json]\n\
         \n\
         Reduces the exemplar body to its shapes (mnemonic plus operand text with\n\
         every address wildcarded) and reports the declared bodies that match, with\n\
         the addresses each one names in operand order. A run that does not match\n\
         its own exemplar is an error.\n\
         Windows default to the exemplar's size, so the caller must widen them to\n\
         see a larger copy. --json is {{exemplar, size, rows, captures, matches}}."
    );
}

fn parse_args(argv: &[String]) -> Result<Args, String> {
    let mut binary: Option<String> = None;
    let mut exemplar: Option<u64> = None;
    let mut decls = Vec::new();
    let mut min_bytes: Option<u64> = None;
    let mut max_bytes: Option<u64> = None;
    let mut json = false;
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "--help" | "-h" => {
                usage();
                std::process::exit(0);
            }
            "--json" => {
                json = true;
                i += 1;
            }
            "--exemplar" => {
                let value = take(argv, &mut i, "--exemplar")?;
                exemplar = Some(parse_hex(&value)?);
                i += 1;
            }
            "--define-function" | "--functions" => {
                let value = take(argv, &mut i, "--define-function")?;
                decls.extend(crate::funcdecl::parse_flag(&value)?);
                i += 1;
            }
            "--min-bytes" => {
                let value = take(argv, &mut i, "--min-bytes")?;
                min_bytes = Some(parse_hex(&value)?);
                i += 1;
            }
            "--max-bytes" => {
                let value = take(argv, &mut i, "--max-bytes")?;
                max_bytes = Some(parse_hex(&value)?);
                i += 1;
            }
            flag if flag.starts_with('-') => return Err(format!("unknown flag {flag}")),
            other => {
                if binary.replace(other.to_string()).is_some() {
                    return Err(format!("second binary {other}"));
                }
                i += 1;
            }
        }
    }
    let binary = binary.ok_or("no binary given")?;
    let exemplar = exemplar.ok_or("no --exemplar given: a family is taken from one body")?;
    if decls.is_empty() {
        return Err("no --define-function extents: bodies come from the caller's bounds".into());
    }
    Ok(Args {
        binary,
        exemplar,
        decls,
        min_bytes: min_bytes.unwrap_or(0),
        max_bytes: max_bytes.unwrap_or(u64::MAX),
        json,
    })
}

/// Addresses are hex by convention; a bare count may be decimal, so `--min-bytes`
/// and friends parse by prefix rather than by flag.
fn parse_hex(s: &str) -> Result<u64, String> {
    let t = s.trim();
    let (digits, base) = match t.strip_prefix("0x") {
        Some(rest) => (rest, 16),
        None => (t, 10),
    };
    u64::from_str_radix(digits, base).map_err(|_| format!("`{s}` is not a number"))
}

fn load(binary: &str) -> Result<ConsoleProgram, String> {
    let args = LoadArgs {
        binary: binary.to_string(),
        no_vars: true,
        max_fn_seconds: 0,
        options: Vec::new(),
        ..LoadArgs::serial()
    };
    crate::decompile_all::load_program(&args, DriverDefaults::Inventory)
}

fn report(args: &Args) -> Result<String, String> {
    let prog = load(&args.binary)?;
    let exemplar = enclosing(&args.decls, args.exemplar)
        .ok_or_else(|| format!("0x{:x} is in no --define-function extent", args.exemplar))?;
    let end = args
        .decls
        .iter()
        .find(|d| d.start == exemplar)
        .and_then(|d| d.end)
        .ok_or("the exemplar's extent has no end")?;
    let want = shape_at(&prog, exemplar, end)?.ok_or_else(|| {
        format!("exemplar 0x{exemplar:x} decodes to nothing at a declared boundary")
    })?;

    let mut matches: Vec<Shape> = Vec::new();
    for decl in &args.decls {
        let Some(end) = decl.end else { continue };
        let size = end.saturating_sub(decl.start);
        if size < args.min_bytes || size > args.max_bytes {
            continue;
        }
        let Some(shape) = shape_at(&prog, decl.start, end)? else {
            continue;
        };
        if shape.same_as(&want) {
            matches.push(shape);
        }
    }
    matches.sort_by_key(|m| m.addr);
    matches.dedup_by_key(|m| m.addr);

    if !matches.iter().any(|m| m.addr == exemplar) {
        return Err(format!(
            "exemplar 0x{exemplar:x} does not match itself ({} rows); the extent or the window is wrong",
            want.rows.len()
        ));
    }
    Ok(render(&want, exemplar, &matches, args.json))
}

/// The declared extent holding `addr`.
fn enclosing(decls: &[crate::funcdecl::FuncDecl], addr: u64) -> Option<u64> {
    decls
        .iter()
        .find(|d| addr >= d.start && d.end.is_some_and(|e| addr < e))
        .map(|d| d.start)
}

fn shape_at(prog: &ConsoleProgram, start: u64, end: u64) -> Result<Option<Shape>, String> {
    let mut rows = Vec::new();
    let mut captures = Vec::new();
    let mut at = start;
    while rows.len() < MAX_ROWS && at < end {
        let mut bytes = Vec::new();
        if !prog.read_bytes_into(at, MAX_INSN as usize, &mut bytes) || bytes.is_empty() {
            break;
        }
        let mut mnem = String::new();
        let mut body = String::new();
        let Ok(len) = prog.disassemble_at_into(at, &mut mnem, &mut body) else {
            break;
        };
        let len = len as usize;
        if len == 0 || len > MAX_INSN as usize || len > bytes.len() {
            break;
        }
        let (masked, found) = mask_addresses(&body);
        captures.extend(found);
        rows.push((mnem.to_ascii_lowercase(), masked));
        at += len as u64;
    }
    if rows.is_empty() {
        return Ok(None);
    }
    Ok(Some(Shape {
        addr: start,
        size: at.saturating_sub(start),
        rows,
        captures,
    }))
}

/// Replace every address in an operand text with `*` and collect it.
fn mask_addresses(body: &str) -> (String, Vec<u64>) {
    let mut out = String::with_capacity(body.len());
    let mut found = Vec::new();
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // A body can *start* with its address (a branch target), so only a
        // preceding character disqualifies the token, not the position.
        let at_hex = bytes[i] == b'0'
            && bytes.get(i + 1) == Some(&b'x')
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric());
        if at_hex {
            let from = i + 2;
            let mut to = from;
            while to < bytes.len() && bytes[to].is_ascii_hexdigit() {
                to += 1;
            }
            if to > from {
                if let Ok(value) = u64::from_str_radix(&body[from..to], 16) {
                    if value >= ADDRESS_FLOOR {
                        out.push('*');
                        found.push(value);
                        i = to;
                        continue;
                    }
                }
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    (out, found)
}

fn hex(v: u64) -> String {
    format!("0x{v:x}")
}

fn render(want: &Shape, exemplar: u64, matches: &[Shape], json: bool) -> String {
    use std::fmt::Write as _;
    if json {
        let rows = Json::Array(
            want.rows
                .iter()
                .map(|(m, b)| {
                    Json::Object(vec![
                        ("mnem".into(), Json::Str(m.clone())),
                        ("operands".into(), Json::Str(b.clone())),
                    ])
                })
                .collect(),
        );
        let caps = Json::Array(
            want.captures
                .iter()
                .map(|v| Json::Number(v.to_string()))
                .collect(),
        );
        let sites = Json::Array(
            matches
                .iter()
                .map(|m| {
                    Json::Object(vec![
                        ("addr".into(), Json::Number(m.addr.to_string())),
                        ("size".into(), Json::Number(m.size.to_string())),
                        (
                            "captures".into(),
                            Json::Array(
                                m.captures
                                    .iter()
                                    .map(|v| Json::Number(v.to_string()))
                                    .collect(),
                            ),
                        ),
                    ])
                })
                .collect(),
        );
        let doc = Json::Object(vec![
            ("exemplar".into(), Json::Number(exemplar.to_string())),
            ("size".into(), Json::Number(want.size.to_string())),
            ("captures".into(), caps),
            ("rows".into(), rows),
            ("matches".into(), sites),
        ]);
        return crate::jsonfmt::dumps_indent2(&doc);
    }
    let mut out = format!(
        "# exemplar {:#x} {} bytes, {} rows, {} addresses\n",
        exemplar,
        want.size,
        want.rows.len(),
        want.captures.len()
    );
    for (m, b) in &want.rows {
        let _ = writeln!(out, "  {m} {b}");
    }
    for m in matches {
        let caps: Vec<String> = m.captures.iter().map(|v| hex(*v)).collect();
        let _ = writeln!(out, "{:#x}\t{}\t{}", m.addr, m.size, caps.join(" "));
    }
    out.trim_end().to_string()
}
