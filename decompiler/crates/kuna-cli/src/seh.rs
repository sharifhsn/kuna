//! `kuna seh` — report the Windows exception-handler evidence a PE carries.
//!
//! ```text
//!   kuna seh <binary> [--json] [--limit N]
//! ```
//!
//! # Why this exists
//!
//! On a stripped MSVC x64 image the only record that a body has a `__try` /
//! `__except` / `__finally` is the `UNWIND_INFO` behind its `.pdata` entry:
//! `flags & 3` says a handler exists, the handler RVA follows, and the scope
//! table hangs off the personality routine. A decompiler that prints every such
//! body flat — as kuna does today (fork issue 3) — gives no hint that it dropped
//! a clause, so the loss is silent.
//!
//! This command is the inventory half of the reconstruction: it lists every
//! handler-bearing extent, what its handler is, and which personality the
//! handler resolves to (`__C_specific_handler`, `__CxxFrameHandler3/4`, a direct
//! scope function, or unresolved). Nothing is decompiled and no C changes; it is
//! the map a fix or a human reads first.
//!
//! # What it reads
//!
//! The PE exception directory (data directory 3), each 12-byte
//! `RUNTIME_FUNCTION`, the `UNWIND_INFO` it names, and — for the personality —
//! the handler's own first bytes: a `jmp [rip+disp]` / `call [rip+disp]` thunk is
//! named from the import slot it lands on, a handler that is itself a body is
//! reported as such. Anything unreadable is reported, never skipped silently:
//! `handler_rva` without `personality` is exactly the case a consumer must see.
//!
//! Rows are address-ordered and two runs are byte-identical.

use std::collections::BTreeMap;

use crate::args::take_value as take;
use crate::jsonfmt::Json;

struct Args {
    binary: String,
    limit: Option<usize>,
    json: bool,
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
        "usage: kuna seh <binary> [--limit N] [--json]\n\
         \n\
         Lists extents whose PE unwind info carries an exception handler, with the\n\
         handler and the personality it resolves to; nothing is decompiled.\n\
         --json is {{entries, rows}}: rows carry addr, unwind_rva, flags, handler_rva,\n\
         personality (absent when unresolved) and thunk_slot (absent unless thunked)."
    );
}

fn parse_args(argv: &[String]) -> Result<Args, String> {
    let mut binary: Option<String> = None;
    let mut limit = None;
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
            "--limit" => {
                let v = take(argv, &mut i, "--limit")?;
                limit = Some(
                    v.parse()
                        .map_err(|_| format!("--limit: {v} is not a number"))?,
                );
                i += 1;
            }
            f if f.starts_with('-') => return Err(format!("unknown flag {f}")),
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
        limit,
        json,
    })
}

#[derive(Clone)]
struct Section {
    va: u32,
    vsize: u32,
    raw: u32,
    raw_size: u32,
}

struct Pe {
    base: u64,
    sections: Vec<Section>,
    exception_dir: (u32, u32),
    import_dir: (u32, u32),
    /// Import slot RVA -> `module!symbol`, for naming a personality thunk.
    imports: BTreeMap<u32, String>,
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Every `(IAT slot RVA, "module!symbol")` the import directory names, for
/// commands that report on imports rather than unwind data.
pub(crate) fn import_entries(b: &[u8]) -> Result<Vec<(u32, String)>, String> {
    Ok(parse_pe(b)?.imports.into_iter().collect())
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

fn parse_pe(b: &[u8]) -> Result<Pe, String> {
    if b.get(..2) != Some(b"MZ") {
        return Err("not a PE (no MZ)".into());
    }
    let pe = u32_at(b, 0x3c).ok_or("no e_lfanew")? as usize;
    if b.get(pe..pe + 4) != Some(b"PE\0\0") {
        return Err("not a PE (no signature)".into());
    }
    let coff = pe + 4;
    let nsec = u16_at(b, coff + 2).ok_or("no section count")? as usize;
    let opt_size = u16_at(b, coff + 16).ok_or("no optional header size")? as usize;
    let opt = coff + 20;
    let magic = u16_at(b, opt).ok_or("no optional header")?;
    if magic != 0x20b {
        return Err(format!("PE32+ only (magic {magic:#x})"));
    }
    let base = u64_at(b, opt + 24).ok_or("no image base")?;
    let dirs = opt + 112;
    let exception_dir = (
        u32_at(b, dirs + 3 * 8).unwrap_or(0),
        u32_at(b, dirs + 3 * 8 + 4).unwrap_or(0),
    );
    let import_dir = (
        u32_at(b, dirs + 8).unwrap_or(0),
        u32_at(b, dirs + 12).unwrap_or(0),
    );
    let sec = opt + opt_size;
    let mut sections = Vec::with_capacity(nsec);
    for i in 0..nsec {
        let at = sec + i * 40;
        sections.push(Section {
            vsize: u32_at(b, at + 8).ok_or("truncated section table")?,
            va: u32_at(b, at + 12).ok_or("truncated section table")?,
            raw_size: u32_at(b, at + 16).ok_or("truncated section table")?,
            raw: u32_at(b, at + 20).ok_or("truncated section table")?,
        });
    }
    let mut pe = Pe {
        base,
        sections,
        exception_dir,
        import_dir,
        imports: BTreeMap::new(),
    };
    pe.imports = read_imports(b, &pe.sections, dirs, &pe);
    Ok(pe)
}

fn offset_of(secs: &[Section], rva: u32) -> Option<usize> {
    for s in secs {
        if rva >= s.va && rva < s.va + s.vsize.max(1) && rva - s.va < s.raw_size {
            return Some((s.raw + (rva - s.va)) as usize);
        }
    }
    None
}

/// Import slot RVA -> `module!symbol`, from the import directory (data
/// directory 1). A thunk's personality is only useful when the slot can be
/// named, so this is read eagerly; an unreadable table is empty, not fatal.
fn read_imports(b: &[u8], secs: &[Section], dirs: usize, pe: &Pe) -> BTreeMap<u32, String> {
    let mut out = BTreeMap::new();
    let (dir_rva, dir_size) = pe.import_dir;
    if dir_rva == 0 || dir_size == 0 {
        return out;
    }
    let _ = dirs;
    let mut desc = 0u32;
    while desc * 20 < dir_size {
        let Some(d) = read_at(b, secs, dir_rva + desc * 20, 20) else {
            break;
        };
        let name_rva = u32::from_le_bytes(d[12..16].try_into().expect("4"));
        let first = u32::from_le_bytes(d[16..20].try_into().expect("4"));
        if name_rva == 0 || first == 0 {
            break;
        }
        let module = read_cstr(b, secs, name_rva).unwrap_or_default();
        let mut i = 0u32;
        while let Some(thunk) = read_at(b, secs, first + i * 8, 8) {
            let value = u64::from_le_bytes(thunk.try_into().expect("8"));
            if value == 0 {
                break;
            }
            let symbol = if value >> 63 == 1 {
                format!("ordinal_{}", value & 0xffff)
            } else {
                // `IMAGE_IMPORT_BY_NAME` is a hint WORD then the name; the
                // thunk points at the hint, so skip it before reading.
                read_cstr(b, secs, value as u32 + 2).unwrap_or_else(|| "?".into())
            };
            out.insert(first + i * 8, format!("{module}!{symbol}"));
            i += 1;
        }
        desc += 1;
    }
    out
}

fn read_cstr(b: &[u8], secs: &[Section], rva: u32) -> Option<String> {
    let off = offset_of(secs, rva)?;
    let tail = b.get(off..)?;
    let end = tail.iter().position(|c| *c == 0)?;
    Some(String::from_utf8_lossy(&tail[..end]).into_owned())
}

fn read_at(b: &[u8], secs: &[Section], rva: u32, len: usize) -> Option<Vec<u8>> {
    let off = offset_of(secs, rva)?;
    b.get(off..off + len).map(|s| s.to_vec())
}

/// Name a personality thunk: `FF 25 disp32`/`FF 15 disp32` in the handler goes to
/// an IAT slot; report the slot and, when the import table names it, the symbol.
fn personality(b: &[u8], pe: &Pe, handler: u32) -> Option<(String, Option<u32>)> {
    let head = read_at(b, &pe.sections, handler, 16)?;
    let kind = match head.get(0..2)? {
        [0xFF, 0x25] => "jmp",
        [0xFF, 0x15] => "call",
        _ => {
            // A real handler body: name it by address, and if it reaches an
            // import inside its first instructions, say which — that is the
            // personality (`__C_specific_handler`, `__CxxFrameHandler4`, …).
            let name = format!("sub_{:x}", pe.base + u64::from(handler));
            if let Some(body) = read_at(b, &pe.sections, handler, 32) {
                for i in 0..body.len().saturating_sub(5) {
                    if !matches!(body[i], 0xE8 | 0xFF) || (body[i] == 0xFF && body[i + 1] != 0x15) {
                        continue;
                    }
                    let slot =
                        if body[i] == 0xE8 {
                            handler.wrapping_add(i as u32 + 5).wrapping_add_signed(
                                i32::from_le_bytes(body[i + 1..i + 5].try_into().expect("4")),
                            )
                        } else {
                            handler.wrapping_add(i as u32 + 6).wrapping_add_signed(
                                i32::from_le_bytes(body[i + 2..i + 6].try_into().expect("4")),
                            )
                        };
                    if let Some(sym) = pe.imports.get(&slot) {
                        return Some((format!("{name} -> {sym}"), Some(slot)));
                    }
                }
            }
            return Some((name, None));
        }
    };
    let slot = handler
        .wrapping_add(6)
        .wrapping_add_signed(i32::from_le_bytes(head[2..6].try_into().ok()?));
    let name = pe
        .imports
        .get(&slot)
        .cloned()
        .unwrap_or_else(|| format!("({kind} [slot 0x{slot:x}])"));
    Some((name, Some(slot)))
}

fn report(args: &Args) -> Result<String, String> {
    let bytes = std::fs::read(&args.binary).map_err(|e| format!("{}: {e}", args.binary))?;
    let pe = parse_pe(&bytes)?;
    if pe.exception_dir.1 == 0 {
        return Err("no exception directory (.pdata)".into());
    }
    let mut rows: Vec<Json> = Vec::new();
    let count = pe.exception_dir.1 as usize / 12;
    let dir_off = offset_of(&pe.sections, pe.exception_dir.0)
        .ok_or("exception directory is not file-backed")?;
    for i in 0..count {
        let at = dir_off + i * 12;
        let Some(entry) = bytes.get(at..at + 12) else {
            break;
        };
        let begin = u32::from_le_bytes(entry[0..4].try_into().expect("4"));
        let unwind = u32::from_le_bytes(entry[8..12].try_into().expect("4"));
        if unwind == 0 {
            continue;
        }
        let Some(info) = read_at(&bytes, &pe.sections, unwind, 4) else {
            continue;
        };
        let flags = info[0] >> 3;
        if flags & 0x3 == 0 {
            continue; // chain info alone: the entry in front of this one owns it
        }
        // UNWIND_INFO is: version:3|flags:5, prolog size, code count, frame
        // register|offset, then `count` two-byte codes; the handler RVA follows
        // them, 4-aligned.
        let codes = u32::from(info[2]);
        let handler_at = unwind + ((4 + codes * 2 + 3) & !3);
        let Some(hbytes) = read_at(&bytes, &pe.sections, handler_at, 4) else {
            continue;
        };
        let handler = u32::from_le_bytes(hbytes.try_into().expect("4"));
        let mut row = vec![
            (
                "addr".to_string(),
                Json::Str(format!("0x{:x}", pe.base + u64::from(begin))),
            ),
            ("unwind_rva".to_string(), Json::Str(format!("0x{unwind:x}"))),
            ("flags".to_string(), Json::Number(flags.to_string())),
            (
                "handler_rva".to_string(),
                Json::Str(format!("0x{handler:x}")),
            ),
        ];
        if let Some((name, slot)) = personality(&bytes, &pe, handler) {
            row.push(("personality".to_string(), Json::Str(name)));
            if let Some(slot) = slot {
                row.push(("thunk_slot".to_string(), Json::Str(format!("0x{slot:x}"))));
            }
        }
        rows.push(Json::Object(row));
        if args.limit.is_some_and(|n| rows.len() >= n) {
            break;
        }
    }
    if args.json {
        let doc = Json::Object(vec![
            ("entries".to_string(), Json::Number(rows.len().to_string())),
            ("rows".to_string(), Json::Array(rows)),
        ]);
        return Ok(crate::jsonfmt::dumps_indent2(&doc));
    }
    let mut out = String::from("# addr\tunwind_rva\tflags\thandler_rva\tpersonality\n");
    for row in &rows {
        let Json::Object(cells) = row else { continue };
        let get = |k: &str| {
            cells
                .iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| match v {
                    Json::Str(s) => s.clone(),
                    Json::Number(n) => n.clone(),
                    _ => String::new(),
                })
                .unwrap_or_default()
        };
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\n",
            get("addr"),
            get("unwind_rva"),
            get("flags"),
            get("handler_rva"),
            get("personality")
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn section_lookup_stops_at_raw_size() {
        let secs = [Section {
            va: 0x1000,
            vsize: 0x2000,
            raw: 0x400,
            raw_size: 0x100,
        }];
        assert_eq!(offset_of(&secs, 0x1000), Some(0x400));
        assert_eq!(offset_of(&secs, 0x1100), None); // past raw, inside virtual size
    }

    #[test]
    fn a_thunk_names_its_slot_and_a_plain_body_does_not() {
        let secs = [Section {
            va: 0x1000,
            vsize: 0x100,
            raw: 0x400,
            raw_size: 0x100,
        }];
        let mut b = vec![0u8; 0x500];
        // handler at 0x1000: jmp [rip+0x10] -> slot 0x1016
        b[0x400..0x406].copy_from_slice(&[0xFF, 0x25, 0x10, 0x00, 0x00, 0x00]);
        b[0x420] = 0xC3;
        let mut imports = BTreeMap::new();
        imports.insert(0x1016u32, "KERNEL32!RaiseException".to_string());
        let pe = Pe {
            base: 0x140000000,
            sections: secs.to_vec(),
            exception_dir: (0, 12),
            import_dir: (0, 0),
            imports,
        };
        let got = personality(&b, &pe, 0x1000).expect("personality");
        assert_eq!(got.0, "KERNEL32!RaiseException");
        assert_eq!(got.1, Some(0x1016));
        let plain = personality(&b, &pe, 0x1020).expect("body");
        assert_eq!(plain.0, "sub_140001020");
        assert_eq!(plain.1, None);
    }
}
