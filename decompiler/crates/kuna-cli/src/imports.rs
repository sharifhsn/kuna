//! `kuna imports` — inventory a PE's imports, say what each one is, and count
//! the sites that call it.
//!
//! ```text
//!   kuna imports <binary> [--callers] [--module SUBSTR] [--class C] [--undocumented] [--limit N] [--json]
//! ```
//!
//! # Why this exists
//!
//! The import table is the cheapest map of a Windows image's outside world, and
//! for one class of image it is also the only map: a stripped shipping binary
//! names its APIs but not its own functions. Reading it by hand through
//! `objdump -p` does not scale past a few dozen entries, and it buries the two
//! things that actually change the work — which imports are *documented* (so a
//! signature can be taken from public headers) and which are called from
//! everywhere (so their absence blocks the most code).
//!
//! This is a report, not an engine change: nothing is loaded as a program, no
//! analysis pass runs, no emitted C changes.
//!
//! # Classes
//!
//! `crt` (msvcp/msvcrt/vcruntime/ucrtbase/api-ms-win-crt), `win32` (kernel32,
//! ntdll, user32, `api-ms-win-core`), `sdk` (d3d12*, xbox*, xmem, XCurl,
//! libHttpClient, fidelityfx), `thirdparty` (Bink2 and the like) and `unknown`.
//! The class is by module family, so it says where a signature comes from, not
//! how a call behaves; `--undocumented` is the unknown set and is the list that
//! has to be read by hand.
//!
//! # Callers
//!
//! `--callers` scans executable sections for `FF 15`/`FF 25` RIP-relative
//! disp32 and resolves each to its slot, so a row can say how many sites reach
//! it and where the first of them are. Only those two encodings are counted:
//! `call [rip+disp]` and `jmp [rip+disp]`. A slot reached through a register
//! (a copied pointer, a tail-call thunk's data) is not counted, and the count is
//! a floor for that reason.

use std::collections::BTreeMap;

use crate::args::take_value as take;
use crate::jsonfmt::Json;

struct Args {
    binary: String,
    json: bool,
    callers: bool,
    modules: Vec<String>,
    class: Option<String>,
    undocumented: bool,
    demangle: bool,
    limit: Option<usize>,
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
        Ok((text, status)) => crate::output::emit_with_status(&text, status),
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

fn usage() {
    eprintln!(
        "usage: kuna imports <binary> [--callers] [--module SUBSTR].. [--class crt,win32,sdk,thirdparty,unknown] [--undocumented] [--limit N] [--json]\n\
         \n\
         One row per import: module, symbol, IAT slot RVA, class and, with\n\
         --callers, how many sites call it and the first few. `--undocumented` is\n\
         the unknown class; --demangle adds the readable MSVC name for C++ imports.
         Rows are by module then symbol.\n\
         --json is {{imports, modules, documented, undocumented, callers, rows}}."
    );
}

fn parse_args(argv: &[String]) -> Result<Args, String> {
    let mut binary: Option<String> = None;
    let mut json = false;
    let mut callers = false;
    let mut modules = Vec::new();
    let mut class = None;
    let mut undocumented = false;
    let mut demangle = false;
    let mut limit = None;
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
            "--callers" => {
                callers = true;
                i += 1;
            }
            "--undocumented" => {
                undocumented = true;
                i += 1;
            }
            "--demangle" => {
                demangle = true;
                i += 1;
            }
            "--module" => {
                modules.push(take(argv, &mut i, "--module")?.to_ascii_lowercase());
                i += 1;
            }
            "--class" => {
                let value = take(argv, &mut i, "--class")?;
                for c in value.split(',') {
                    if class_of(c.trim()).is_none() && c.trim() != "all" {
                        return Err(format!("--class: unknown class {c:?}"));
                    }
                }
                class = Some(value.to_ascii_lowercase());
                i += 1;
            }
            "--limit" => {
                let value = take(argv, &mut i, "--limit")?;
                limit = Some(
                    value
                        .parse()
                        .map_err(|_| format!("--limit: {value} is not a number"))?,
                );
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
    Ok(Args {
        binary: binary.ok_or("no binary given")?,
        json,
        callers,
        modules,
        class,
        undocumented,
        demangle,
        limit,
    })
}

fn class_of(name: &str) -> Option<()> {
    match name {
        "crt" | "win32" | "sdk" | "thirdparty" | "unknown" => Some(()),
        _ => None,
    }
}

/// Where a module family's documentation lives; never how a call behaves.
fn classify(module: &str) -> &'static str {
    let dll = module.to_ascii_lowercase();
    let stem = dll.strip_suffix(".dll").unwrap_or(&dll);
    if stem.starts_with("api-ms-win-crt")
        || matches!(
            stem,
            "msvcrt" | "ucrtbase" | "vcruntime140" | "vcruntime140_1"
        )
        || stem.starts_with("msvcp")
        || stem.starts_with("concrt")
    {
        return "crt";
    }
    if matches!(
        stem,
        "kernel32"
            | "kernelbase"
            | "ntdll"
            | "user32"
            | "advapi32"
            | "oleaut32"
            | "ws2_32"
            | "wsock32"
            | "winhttp"
            | "bcrypt"
            | "mfplat"
            | "mfreadwrite"
            | "gameinput"
    ) || stem.starts_with("api-ms-win-core")
        || stem.starts_with("ext-ms-win")
    {
        return "win32";
    }
    if stem.starts_with("d3d12")
        || stem.starts_with("xbox")
        || stem.starts_with("xg_")
        || stem.starts_with("apu")
        || stem.starts_with("amd_fidelityfx")
        || matches!(
            stem,
            "xmem"
                | "xcurl"
                | "xcrdapi"
                | "xapu"
                | "chad"
                | "libhttpclient.gdk"
                | "libhttpclient"
                | "acphal"
        )
    {
        return "sdk";
    }
    if stem.starts_with("bink") {
        return "thirdparty";
    }
    "unknown"
}

struct Row {
    module: String,
    symbol: String,
    demangled: Option<String>,
    slot: u32,
    class: &'static str,
    callers: Vec<u32>,
}

fn report(args: &Args) -> Result<(String, i32), String> {
    let bytes = std::fs::read(&args.binary).map_err(|e| format!("{}: {e}", args.binary))?;
    let entries = crate::seh::import_entries(&bytes)?;
    let mut rows: Vec<Row> = entries
        .into_iter()
        .map(|(slot, full)| {
            let (module, symbol) = full.split_once('!').unwrap_or(("?", full.as_str()));
            Row {
                module: module.to_string(),
                symbol: if symbol.is_empty() {
                    "?".to_string()
                } else {
                    symbol.to_string()
                },
                slot,
                demangled: None,
                class: classify(module),
                callers: Vec::new(),
            }
        })
        .filter(|r| {
            args.modules.is_empty()
                || args
                    .modules
                    .iter()
                    .any(|m| r.module.to_ascii_lowercase().contains(m))
        })
        .filter(|r| {
            if args.undocumented {
                return r.class == "unknown";
            }
            match &args.class {
                None => true,
                Some(c) => c
                    .split(',')
                    .any(|w| w.trim() == "all" || w.trim() == r.class),
            }
        })
        .collect();

    if args.demangle {
        for r in &mut rows {
            r.demangled = kuna_analysis::analyzers::demangle::demangle_name(&r.symbol);
        }
    }

    if args.callers {
        let slots: BTreeMap<u32, usize> =
            rows.iter().enumerate().map(|(i, r)| (r.slot, i)).collect();
        for (slot, site) in call_sites(&bytes, &slots) {
            if let Some(&at) = slots.get(&slot) {
                rows[at].callers.push(site);
            }
        }
    }

    rows.sort_by(|a, b| {
        (a.module.to_ascii_lowercase(), &a.symbol).cmp(&(b.module.to_ascii_lowercase(), &b.symbol))
    });
    let total = rows.len();
    if let Some(limit) = args.limit {
        rows.truncate(limit);
    }

    let documented = rows.iter().filter(|r| r.class != "unknown").count();
    let undocumented = rows.len() - documented;
    let modules = {
        let mut m: Vec<&str> = rows.iter().map(|r| r.module.as_str()).collect();
        m.sort_unstable();
        m.dedup();
        m.len()
    };

    if args.json {
        let list: Vec<Json> = rows
            .iter()
            .map(|r| {
                let mut fields = vec![
                    ("module".to_string(), Json::Str(r.module.clone())),
                    ("symbol".to_string(), Json::Str(r.symbol.clone())),
                    ("slot".to_string(), Json::Number(r.slot.to_string())),
                    ("class".to_string(), Json::Str(r.class.to_string())),
                ];
                if let Some(d) = &r.demangled {
                    fields.push(("demangled".to_string(), Json::Str(d.clone())));
                }
                if args.callers {
                    fields.push((
                        "callers".to_string(),
                        Json::Array(
                            r.callers
                                .iter()
                                .map(|s| Json::Number(s.to_string()))
                                .collect(),
                        ),
                    ));
                }
                Json::Object(fields)
            })
            .collect();
        let out = Json::Object(vec![
            ("imports".to_string(), Json::Number(total.to_string())),
            ("modules".to_string(), Json::Number(modules.to_string())),
            (
                "documented".to_string(),
                Json::Number(documented.to_string()),
            ),
            (
                "undocumented".to_string(),
                Json::Number(undocumented.to_string()),
            ),
            ("callers".to_string(), Json::Bool(args.callers)),
            ("rows".to_string(), Json::Array(list)),
        ]);
        return Ok((crate::jsonfmt::dumps_indent2(&out), 0));
    }

    let mut text = String::new();
    text.push_str("# module\tsymbol\tslot\tclass");
    if args.demangle {
        text.push_str("\tdemangled");
    }
    if args.callers {
        text.push_str("\tcallers");
    }
    text.push('\n');
    for r in &rows {
        text.push_str(&format!(
            "{}\t{}\t{:#x}\t{}",
            r.module, r.symbol, r.slot, r.class
        ));
        if args.demangle {
            text.push_str(&format!("\t{}", r.demangled.as_deref().unwrap_or("-")));
        }
        if args.callers {
            text.push_str(&format!("\t{}", r.callers.len()));
            for site in r.callers.iter().take(4) {
                text.push_str(&format!(" {:#x}", site));
            }
        }
        text.push('\n');
    }
    let status = if rows.is_empty() && total == 0 { 1 } else { 0 };
    Ok((text, status))
}

/// `(slot, site)` for every `call [rip+disp]` / `jmp [rip+disp]` that names a
/// slot in `slots`. Sorted by slot then site.
fn call_sites(bytes: &[u8], slots: &BTreeMap<u32, usize>) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    for (va, raw, size) in exec_sections(bytes) {
        let code = &bytes[raw..raw + size];
        for i in 0..code.len().saturating_sub(6) {
            if code[i] != 0xFF || !matches!(code[i + 1], 0x15 | 0x25) {
                continue;
            }
            let rel = i32::from_le_bytes(code[i + 2..i + 6].try_into().expect("4"));
            let site = va as i64 + i as i64 + 6 + rel as i64;
            if site < 0 {
                continue;
            }
            let site = site as u32;
            if slots.contains_key(&site) {
                out.push((site, va + i as u32));
            }
        }
    }
    out.sort_unstable();
    out
}

/// `(va, file offset, size)` of sections marked code and executable.
fn exec_sections(bytes: &[u8]) -> Vec<(u32, usize, usize)> {
    let mut out = Vec::new();
    let Some(raw_pe) = bytes.get(0x3c..0x40).and_then(|b| b.try_into().ok()) else {
        return out;
    };
    let pe_at = u32::from_le_bytes(raw_pe) as usize;
    let Some(nsec) = bytes
        .get(pe_at + 6..pe_at + 8)
        .and_then(|b| b.try_into().ok())
        .map(u16::from_le_bytes)
    else {
        return out;
    };
    let Some(opt_size) = bytes
        .get(pe_at + 20..pe_at + 22)
        .and_then(|b| b.try_into().ok())
        .map(u16::from_le_bytes)
    else {
        return out;
    };
    let sec = pe_at + 24 + opt_size as usize;
    for i in 0..nsec as usize {
        let at = sec + i * 40;
        let Some(fields) = bytes.get(at + 8..at + 40) else {
            break;
        };
        let field =
            |off: usize| u32::from_le_bytes(fields[off - 8..off - 4].try_into().expect("4"));
        let chars = field(36);
        if chars & 0x2000_0000 == 0 || chars & 0x20 == 0 {
            continue;
        }
        let va = field(12);
        let raw_size = field(16) as usize;
        let raw = field(20) as usize;
        let size = raw_size.min(bytes.len().saturating_sub(raw));
        if size > 0 {
            out.push((va, raw, size));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::classify;

    #[test]
    fn classes_follow_the_module_family() {
        assert_eq!(classify("api-ms-win-crt-runtime-l1-1-0.dll"), "crt");
        assert_eq!(classify("msvcp140.dll"), "crt");
        assert_eq!(classify("KERNEL32.dll"), "win32");
        assert_eq!(classify("ntdll.dll"), "win32");
        assert_eq!(classify("d3d12_xs.dll"), "sdk");
        assert_eq!(classify("libHttpClient.GDK.dll"), "sdk");
        assert_eq!(classify("AcpHal.dll"), "sdk");
        assert_eq!(classify("bcrypt.dll"), "win32");
        assert_eq!(
            classify("ext-ms-win-rtcore-ntuser-window-l1-1-0.dll"),
            "win32"
        );
        assert_eq!(classify("Bink2Scarlett.dll"), "thirdparty");
        assert_eq!(classify("something_else.dll"), "unknown");
    }
}

#[cfg(test)]
mod ranges_tests {
    use super::exec_sections;

    #[test]
    fn executable_ranges_cover_the_code_section() {
        let b = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/msvc_seh_x64.exe"
        ))
        .unwrap();
        let r = exec_sections(&b);
        assert!(!r.is_empty(), "no executable ranges");
        assert!(r.iter().any(|(_, _, size)| *size > 0x1000), "{r:?}");
    }
}
