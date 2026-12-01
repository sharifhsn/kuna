//! `kuna extent`, `kuna insns`, `kuna callers` — the address-level queries an
//! oracle session actually asks.
//!
//! ```text
//!   kuna extent  <binary> ADDR...  [--snap] [--json]
//!   kuna insns   <binary> --range LO-HI [--imm V] [--call T] [--str S]
//!                                  [--limit N] [--json] [--mode MODE] [--option N V]..
//!   kuna callers <binary> ADDR...  [--limit N] [--json]
//! ```
//!
//! # Why these three, and why together
//!
//! Debugging against a live process spends its time on a small set of
//! questions, and until now every one was answered by a throwaway `python3`
//! heredoc that re-parsed the PE: *where does this address live* (`extent`),
//! *which instruction stores this constant / names this string / calls this
//! target* (`insns`), and *who reaches this function* (`callers`). Those are
//! queries over the image, so they belong in the image tool and not in the
//! session.
//!
//! `extent` also settles the two silent failures a stop-point harness has. A
//! stop written at the base-plus-RVA (`0x180014030` for an image based at
//! `0x180000000`) lands six gigabytes outside it and never fires; a stop written
//! mid-instruction is never decoded, so `int3` sits inside a `LEA` and also
//! never fires. Neither says anything. `extent` says both, and `--snap` walks
//! back to the instruction boundary so the caller can use the answer.
//!
//! # Exit status
//!
//! `extent` exits `1` when any address is not an instruction boundary and not
//! snap-able, so it can gate a probe run. `--snap` exits `0` and reports what it
//! moved to. `insns` and `callers` exit `1` only on a load or argument error.
//!
//! Decoding is [`ConsoleProgram::disassemble_at_into`] — the same seam
//! `kuna disassemble` prints — and a boundary is *proved* by decoding from each
//! of the 14 preceding bytes and taking the one whose length lands exactly on
//! the address. Bytes that do not decode are `.byte` rows, never skipped.


use crate::args::take_value as take;
use crate::decompile_all::{Args, DriverDefaults};
use crate::jsonfmt::Json;

const MAX_INSN: u64 = 15;

struct ExtentArgs {
    binary: String,
    addrs: Vec<u64>,
    snap: bool,
    json: bool,
}

struct InsnsArgs {
    binary: String,
    range: (u64, u64),
    imm: Option<String>,
    call: Option<u64>,
    text: Option<String>,
    limit: usize,
    json: bool,
    mode: Option<String>,
    options: Vec<(String, String)>,
}

struct CallersArgs {
    binary: String,
    addrs: Vec<u64>,
    limit: usize,
    json: bool,
}

/// JSON numbers carry no `0x`, so addresses go out in decimal and only the
/// text view is hex.
fn num(v: u64) -> Json {
    Json::Number(v.to_string())
}

fn parse_hex(s: &str) -> Result<u64, String> {
    u64::from_str_radix(s.trim().trim_start_matches("0x"), 16)
        .map_err(|_| format!("`{s}` is not a hex address"))
}

fn load(binary: &str, mode: Option<&str>, options: Vec<(String, String)>) -> Result<kuna_console::engine::ConsoleProgram, String> {
    let options = crate::decompile_all::mode_options_for_binary(mode, binary, options)?;

    // The import-thunk naming scan is two thirds of a load and these verbs never
    // read a name; `--option iatthunks on` cannot reach load time, so state the
    // gate directly.
    std::env::set_var(kuna_analysis::loader::pe_iat::IAT_THUNKS_ENV, "off");
    let args = Args {
        binary: binary.to_string(),
        no_vars: true,
        max_fn_seconds: 0,
        options,
        ..Args::serial()
    };
    crate::decompile_all::load_program(&args, DriverDefaults::Address)
}

/// Decode one instruction at `vma`; `None` where the bytes are not an
/// instruction. The engine's own decoder, so a `.byte` row and a real one are
/// never confused.
pub(crate) fn decode_at(prog: &kuna_console::engine::ConsoleProgram, vma: u64) -> Option<(String, String, usize)> {
    let mut bytes = Vec::new();
    if !prog.read_bytes_into(vma, MAX_INSN as usize, &mut bytes) || bytes.is_empty() {
        return None;
    }
    let mut mnem = String::new();
    let mut body = String::new();
    let len = prog.disassemble_at_into(vma, &mut mnem, &mut body).ok()?;
    let len = len as usize;
    if len == 0 || len > MAX_INSN as usize || len > bytes.len() {
        return None;
    }
    Some((mnem, body, len))
}

/// Is `vma` the first byte of an instruction the CPU can reach?
///
/// Proved from the containing function's own start: the walk steps instruction
/// by instruction and only a row that *begins* here is a boundary. The
/// predecessor test alone is too generous — `48 8d a8 98 f9 ff ff` at `i` has a
/// two-byte decode starting at `i+2` that also lands on `i+4`, so `i+4` looks
/// like a boundary although the CPU never starts there. Without an extent (a
/// data blob) the predecessor test is the only answer there is.
pub(crate) fn is_boundary(prog: &kuna_console::engine::ConsoleProgram, vma: u64, extent: Option<u64>) -> bool {
    if let Some(start) = extent {
        let mut at = start;
        for _ in 0..0x10000 {
            if at == vma {
                return true;
            }
            if at > vma {
                return false;
            }
            let Some((_, _, len)) = decode_at(prog, at) else { return false };
            at += len as u64;
        }
        return false;
    }
    for back in 1..=MAX_INSN {
        let Some(start) = vma.checked_sub(back) else { break };
        if let Some((_, _, len)) = decode_at(prog, start) {
            if len as u64 == back {
                return true;
            }
        }
    }
    false
}

/// The nearest instruction start at or below `vma`, from the extent start.
pub(crate) fn snap_back(
    prog: &kuna_console::engine::ConsoleProgram,
    vma: u64,
    extent: Option<u64>,
) -> Option<u64> {
    let start = extent?;
    let mut at = start;
    let mut last = None;
    for _ in 0..0x10000 {
        if at >= vma {
            return Some(last.unwrap_or(at));
        }
        last = Some(at);
        let (_, _, len) = decode_at(prog, at)?;
        at += len as u64;
    }
    None
}

/// `.pdata` extents of the file, sorted — the declaration the compiler emitted.
fn extents_of(path: &str) -> Vec<(u64, u64, u64)> {
    let Ok(bytes) = std::fs::read(path) else { return Vec::new() };
    kuna_analysis::entry::pe64_pdata_extents(&bytes)
        .into_iter()
        .map(|(start, end)| (start, end, 0))
        .collect()
}

fn containing(extents: &[(u64, u64, u64)], addr: u64) -> Option<(u64, u64)> {
    let i = extents.partition_point(|(start, _, _)| *start <= addr);
    let (start, end, _) = *extents.get(i.checked_sub(1)?)?;
    (addr < end).then_some((start, end))
}

pub(crate) use kuna_sleigh::loadimage::section_flags;

/// Load a program for a session: same defaults as the address verbs.
pub(crate) fn load_for_session(
    binary: &str,
    options: Vec<(String, String)>,
) -> Result<kuna_console::engine::ConsoleProgram, String> {
    load(binary, None, options)
}

pub(crate) fn section_at(prog: &kuna_console::engine::ConsoleProgram, vma: u64) -> Option<(u64, u64, u32)> {
    prog.sections().into_iter().find(|(start, size, _)| vma >= *start && vma - start < *size)
}

// --- extent ------------------------------------------------------------------

pub fn extent_run(argv: &[String]) -> i32 {
    let args = match parse_extent(argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };
    let prog = match load(&args.binary, None, Vec::new()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let extents = extents_of(&args.binary);
    let mut rows = Vec::new();
    let mut bad = 0;
    for addr in &args.addrs {
        let addr = *addr;
        let section = section_at(&prog, addr);
        let code = section.is_some_and(|(_, _, flags)| flags & section_flags::CODE != 0);
        let extent = containing(&extents, addr);
        let boundary = code && is_boundary(&prog, addr, extent.map(|(s, _)| s));
        let snapped = if boundary { None } else { snap_back(&prog, addr, extent.map(|(s, _)| s)) };
        if !boundary && snapped.is_none() {
            bad += 1;
        }
        if args.json {
            let mut fields = vec![
                ("addr".to_string(), num(addr)),
                ("boundary".to_string(), Json::Bool(boundary)),
                ("code".to_string(), Json::Bool(code)),
                (
                    "section".to_string(),
                    match section {
                        Some((start, size, flags)) => Json::Object(vec![
                            ("start".to_string(), num(start)),
                            ("size".to_string(), num(size)),
                            ("flags".to_string(), num(flags.into())),
                        ]),
                        None => Json::Null,
                    },
                ),
            ];
            if let Some(at) = snapped {
                fields.push(("snapped".to_string(), num(at)));
            }
            if let Some((start, end)) = extent {
                fields.push((
                    "extent".to_string(),
                    Json::Object(vec![
                        ("start".to_string(), num(start)),
                        ("end".to_string(), num(end)),
                    ]),
                ));
            }
            rows.push(Json::Object(fields));
        } else {
            let section = section.map_or("-".to_string(), |(s, _, _)| format!("{s:#x}"));
            let extent = extent.map_or("-".to_string(), |(s, e)| format!("{s:#x}..{e:#x}"));
            let snapped = snapped.map_or("-".to_string(), |a| format!("{a:#x}"));
            println!("{addr:#x}\tcode {code}\tboundary {boundary}\tsnap {snapped}\tsection {section}\textent {extent}");
        }
    }
    if args.json {
        let doc = Json::Object(vec![
            ("image".to_string(), Json::Str(args.binary.clone())),
            ("query".to_string(), Json::Array(rows)),
            ("all_boundaries".to_string(), Json::Bool(bad == 0)),
        ]);
        println!("{}", crate::jsonfmt::dumps_indent2(&doc));
    }
    i32::from(bad != 0)
}

// --- insns -------------------------------------------------------------------

/// Fold an operand to a comparable form: lowercase, `0x` dropped, so
/// `0x8007000E`, `8007000e` and `-0x7ff8fff2` are one token each.
fn norm(text: &str) -> String {
    text.to_ascii_lowercase().replace("0x", "")
}

fn mentions(haystack: &str, needle: &str) -> bool {
    let hay = norm(haystack);
    let needle = norm(needle);
    !needle.is_empty()
        && hay
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|token| token == needle)
}

pub fn insns_run(argv: &[String]) -> i32 {
    let args = match parse_insns(argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };
    let prog = match load(&args.binary, args.mode.as_deref(), args.options.clone()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let (mut at, end) = args.range;
    let mut rows = Vec::new();
    while at < end && rows.len() < args.limit {
        let Some((mnem, body, len)) = decode_at(&prog, at) else {
            at += 1;
            continue;
        };
        let line = format!("{mnem} {body}");
        let hit = args
            .imm
            .as_deref()
            .is_none_or(|v| mentions(&line, v))
            && args.text.as_deref().is_none_or(|v| body.contains(v))
            && args.call.is_none_or(|t| {
                let target = body.trim().trim_start_matches('[').split(']').next().unwrap_or("");
                u64::from_str_radix(target.trim().trim_start_matches("0x"), 16) == Ok(t)
            });
        if hit {
            let mut bytes = Vec::new();
            prog.read_bytes_into(at, len, &mut bytes);
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            if args.json {
                rows.push(Json::Object(vec![
                    ("addr".to_string(), num(at)),
                    ("bytes".to_string(), Json::Str(hex)),
                    ("mnem".to_string(), Json::Str(mnem)),
                    ("body".to_string(), Json::Str(body)),
                ]));
            } else {
                println!("{at:#x}  {hex:<30}  {mnem} {body}");
            }
        }
        at += len as u64;
    }
    if args.json {
        let doc = Json::Object(vec![
            ("image".to_string(), Json::Str(args.binary.clone())),
            ("rows".to_string(), Json::Array(rows)),
        ]);
        println!("{}", crate::jsonfmt::dumps_indent2(&doc));
    }
    0
}

// --- callers -----------------------------------------------------------------

pub fn callers_run(argv: &[String]) -> i32 {
    let args = match parse_callers(argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let prog = match load(&args.binary, None, Vec::new()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let mut rows: Vec<(u64, u64, bool)> = Vec::new();
    for (start, size, flags) in prog.sections() {
        if flags & section_flags::CODE == 0 {
            continue;
        }
        let mut bytes = Vec::new();
        if !prog.read_bytes_into(start, size as usize, &mut bytes) {
            continue;
        }
        for i in 0..bytes.len().saturating_sub(4) {
            if bytes[i] != 0xe8 && bytes[i] != 0xe9 {
                continue;
            }
            let rel = i32::from_le_bytes([bytes[i + 1], bytes[i + 2], bytes[i + 3], bytes[i + 4]]);
            let at = start + i as u64;
            let target = at.wrapping_add(5).wrapping_add_signed(rel as i64);
            if args.addrs.contains(&target) {
                rows.push((target, at, bytes[i] == 0xe9));
            }
        }
    }
    rows.sort();
    let mut by = std::collections::BTreeMap::new();
    for (target, at, tail) in rows {
        by.entry(target).or_insert_with(Vec::new).push((at, tail));
    }
    if args.json {
        let doc = Json::Array(
            by.iter()
                .map(|(target, sites)| {
                    Json::Object(vec![
                        ("target".to_string(), num(*target)),
                        (
                            "sites".to_string(),
                            Json::Array(
                                sites
                                    .iter()
                                    .take(args.limit)
                                    .map(|(at, tail)| {
                                        Json::Object(vec![
                                            ("addr".to_string(), num(*at)),
                                            ("tail".to_string(), Json::Bool(*tail)),
                                        ])
                                    })
                                    .collect(),
                            ),
                        ),
                        ("count".to_string(), Json::Number(sites.len().to_string())),
                    ])
                })
                .collect(),
        );
        println!("{}", crate::jsonfmt::dumps_indent2(&doc));
    } else {
        for (target, sites) in &by {
            println!("{target:#x}\t{} site(s)", sites.len());
            for (at, tail) in sites.iter().take(args.limit) {
                println!("\t{at:#x}{}", if *tail { " (tail)" } else { "" });
            }
        }
    }
    0
}

// --- parsing -----------------------------------------------------------------

fn parse_extent(argv: &[String]) -> Result<ExtentArgs, String> {
    let mut binary = None;
    let mut addrs = Vec::new();
    let mut snap = false;
    let mut json = false;
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "--snap" => snap = true,
            "--json" => json = true,
            a if a.starts_with("--") => return Err(format!("unknown flag {a}")),
            a if binary.is_none() => binary = Some(a.to_string()),
            a => addrs.push(parse_hex(a)?),
        }
        i += 1;
    }
    Ok(ExtentArgs { binary: binary.ok_or("no binary")?, addrs, snap, json })
}

fn parse_insns(argv: &[String]) -> Result<InsnsArgs, String> {
    let mut a = InsnsArgs {
        binary: String::new(),
        range: (0, 0),
        imm: None,
        call: None,
        text: None,
        limit: 256,
        json: false,
        mode: None,
        options: Vec::new(),
    };
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "--range" => {
                let v = take(argv, &mut i, "--range")?;
                let (lo, hi) = v.split_once('-').ok_or("--range wants LO-HI")?;
                a.range = (parse_hex(lo)?, parse_hex(hi)?);
            }
            "--imm" => a.imm = Some(take(argv, &mut i, "--imm")?),
            "--call" => a.call = Some(parse_hex(&take(argv, &mut i, "--call")?)?),
            "--str" => a.text = Some(take(argv, &mut i, "--str")?),
            "--limit" => a.limit = take(argv, &mut i, "--limit")?.parse().map_err(|_| "bad --limit")?,
            "--json" => a.json = true,
            "--mode" => a.mode = Some(take(argv, &mut i, "--mode")?),
            "--option" => {
                let n = take(argv, &mut i, "--option")?;
                let v = take(argv, &mut i, "--option")?;
                a.options.push((n.replace('_', " "), v));
            }
            f if f.starts_with("--") => return Err(format!("unknown flag {f}")),
            f => a.binary = f.to_string(),
        }
        i += 1;
    }
    if a.binary.is_empty() || a.range.1 == 0 {
        return Err("usage: insns <binary> --range LO-HI".into());
    }
    Ok(a)
}

fn parse_callers(argv: &[String]) -> Result<CallersArgs, String> {
    let mut binary = None;
    let mut addrs = Vec::new();
    let mut limit = 8;
    let mut json = false;
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "--limit" => limit = take(argv, &mut i, "--limit")?.parse().map_err(|_| "bad --limit")?,
            "--json" => json = true,
            f if f.starts_with("--") => return Err(format!("unknown flag {f}")),
            a if binary.is_none() => binary = Some(a.to_string()),
            a => addrs.push(parse_hex(a)?),
        }
        i += 1;
    }
    Ok(CallersArgs { binary: binary.ok_or("no binary")?, addrs, limit, json })
}
