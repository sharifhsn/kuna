//! `kuna serve` — one load, many address questions.
//!
//! An iteration asks the same image a dozen questions in a row (`extent` at a
//! candidate, `insns` over its bytes, `callers` at its address), and every one
//! of them paid a fresh load: 3.4 s of mmap, section walk and `.pdata`, on a
//! 120 MB image, before the first byte of the answer. Loading is a session
//! property, not a question property, so the session holds it.
//!
//! Text protocol, one request per line, one answer block per request:
//!
//! ```text
//! extent 0x56a2090 0x56a1ec8     ->  one tab-separated row per address
//! insns 0x56a2090 0x56a209d      ->  addr  bytes  mnemonic  body
//! callers 0x5613878              ->  target  site  (tail)
//! quit
//! ```
//!
//! Every block ends with `ok <rows>` or `error: <why>`, so a client reads to a
//! terminator instead of guessing from silence. `--socket` puts it on a Unix
//! socket (the port loop's shape); without one it speaks on stdin/stdout.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};

use kuna_console::engine::ConsoleProgram;

use crate::addr;

/// The option bundle a one-function decompile runs under: declared boundaries,
/// no whole-image sweep. This is `--only-declared` spelled as the script does.
const DECOMPILE_OPTIONS: &[(&str, &str)] = &[
    ("entry_disc", "off"),
    ("fast_funcdisc", "off"),
    ("funcstart_patterns", "off"),
    ("aif", "off"),
    ("listing", "off"),
    ("rtti", "off"),
    ("strings", "off"),
    ("widestrings", "off"),
    ("ptrentry", "off"),
    ("addrtakenentry", "off"),
    ("unwindstarts", "off"),
    ("elfmain", "off"),
    ("poolentry", "off"),
    ("blobs", "off"),
];

struct Session {
    prog: ConsoleProgram,
    binary: String,
    /// Built on the first `decompile`, never for an address-only session.
    decompiler: Option<(ConsoleProgram, crate::decompile_all::Args)>,
    /// Every direct call/jump site, sorted by target: built once, because the
    /// scan is 99 MB and a session asks it repeatedly.
    sites: Option<Vec<(u64, u64, bool)>>,
}

impl Session {
    /// The same columns `kuna extent` prints, minus the flags: a session is
    /// asked the bare question and the caller formats.
    fn extent(&self, addr: u64, out: &mut dyn Write) -> Result<usize, String> {
        let section = addr::section_at(&self.prog, addr);
        let code = section.is_some_and(|(_, _, flags)| flags & addr::section_flags::CODE != 0);
        // A session's declared extents are fixed at load, so this is a lookup.
        let extent = self.prog.declared_extent_containing(addr);
        let boundary = code && addr::is_boundary(&self.prog, addr, extent.map(|(s, _)| s));
        let snapped = if boundary { None } else { addr::snap_back(&self.prog, addr, extent.map(|(s, _)| s)) };
        let section_txt = section.map_or("-".to_string(), |(s, _, _)| format!("{s:#x}"));
        // The table stores a size; report the end like the CLI does.
        let extent_txt = extent.map_or("-".to_string(), |(s, n)| format!("{s:#x}..{:#x}", s + n));
        let snap_txt = snapped.map_or("-".to_string(), |a| format!("{a:#x}"));
        writeln!(
            out,
            "{addr:#x}\tcode {code}\tboundary {boundary}\tsnap {snap_txt}\tsection {section_txt}\textent {extent_txt}"
        )
        .map_err(|e| e.to_string())?;
        Ok(1)
    }

    fn insns(&self, at: u64, end: u64, out: &mut dyn Write) -> Result<usize, String> {
        let mut rows = 0usize;
        let mut cursor = at;
        while cursor < end {
            let Some((mnem, body, len)) = addr::decode_at(&self.prog, cursor) else {
                cursor += 1;
                continue;
            };
            let mut bytes = Vec::new();
            self.prog.read_bytes_into(cursor, len, &mut bytes);
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            writeln!(out, "{cursor:#x}\t{hex}\t{mnem}\t{body}").map_err(|e| e.to_string())?;
            rows += 1;
            cursor += len as u64;
        }
        Ok(rows)
    }

    fn callers(&mut self, target: u64, out: &mut dyn Write) -> Result<usize, String> {
        if self.sites.is_none() {
            // ~2.2M sites in a 99 MB `.text`; preallocating skips the doubling
            // memcpy over 56 MB.
            let mut sites: Vec<(u64, u64, bool)> = Vec::with_capacity(2_400_000);
            for (start, size, flags) in self.prog.sections() {
                if flags & addr::section_flags::CODE == 0 {
                    continue;
                }
                let mut bytes = Vec::with_capacity(size as usize);
                if !self.prog.read_bytes_into(start, size as usize, &mut bytes) {
                    continue;
                }
                // SIMD over the opcode byte: the section is 99 MB and only
                // `e8`/`e9` matter, so AVX2 finds them instead of every byte.
                for i in memchr::memchr2_iter(0xe8, 0xe9, &bytes) {
                    if i + 4 >= bytes.len() {
                        break;
                    }
                    let rel = i32::from_le_bytes([bytes[i + 1], bytes[i + 2], bytes[i + 3], bytes[i + 4]]);
                    let at = start + i as u64;
                    let dest = at.wrapping_add(5).wrapping_add_signed(rel as i64);
                    sites.push((dest, at, bytes[i] == 0xe9));
                }
            }
            if std::env::var_os("KUNA_DBG").is_some() {
                eprintln!("[serve] sites {}", sites.len());
            }
            sites.sort_unstable();
            self.sites = Some(sites);
        }
        let sites = self.sites.as_ref().unwrap();
        let from = sites.partition_point(|s| s.0 < target);
        let mut rows = 0usize;
        for (dest, at, tail) in &sites[from..] {
            if *dest != target {
                break;
            }
            writeln!(out, "{dest:#x}\t{at:#x}\t{}", if *tail { "tail" } else { "call" })
                .map_err(|e| e.to_string())?;
            rows += 1;
        }
        Ok(rows)
    }

    fn decompile(&mut self, target: &str, out: &mut dyn Write) -> Result<usize, String> {
        if self.decompiler.is_none() {
            std::env::set_var(kuna_analysis::loader::pe_iat::ONE_FN_ENV, "1");
            std::env::set_var(kuna_analysis::loader::pe_iat::IAT_THUNKS_ENV, "off");
            let options: Vec<(String, String)> =
                DECOMPILE_OPTIONS.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            let args = crate::decompile_all::Args {
                binary: self.binary.clone(),
                options,
                ..crate::decompile_all::Args::serial()
            };
            let prog = crate::decompile_all::load_program(&args, crate::decompile_all::DriverDefaults::Decompile)?;
            self.decompiler = Some((prog, args));
        }
        let (prog, args) = self.decompiler.as_mut().unwrap();
        // The target is always an address here: a session is asked about
        // addresses, and a numeric `--addr` keeps `resolve_targets` from needing
        // a discovered entry (a declared-only load has almost none).
        let value = u64::from_str_radix(target.trim_start_matches("0x"), 16)
            .map_err(|_| format!("`{target}` is not a hex address"))?;
        args.addrs = vec![kuna_console::engine::EntrySelector::Numeric(value)];
        let target = target.to_string();
        match crate::decompile::decompile_on(prog, args, &target) {
            Ok((text, failure)) => {
                let mut lines = 0;
                for l in text.lines() {
                    writeln!(out, "{l}").map_err(|e| e.to_string())?;
                    lines += 1;
                }
                if let Some(f) = failure {
                    writeln!(out, "# {f}").map_err(|e| e.to_string())?;
                }
                Ok(lines)
            }
            Err((message, _)) => Err(message),
        }
    }

    fn answer(&mut self, line: &str, out: &mut dyn Write) -> Result<bool, String> {
        let mut parts = line.split_whitespace();
        let Some(verb) = parts.next() else { return Ok(true) };
        let hex = |s: Option<&str>| -> Result<u64, String> {
            let s = s.ok_or("missing address")?;
            u64::from_str_radix(s.trim_start_matches("0x"), 16).map_err(|_| format!("`{s}` is not a hex address"))
        };
        let rows = match verb {
            "quit" | "q" => return Ok(false),
            "extent" => {
                let mut n = 0;
                for a in parts {
                    n += self.extent(hex(Some(a))?, out)?;
                }
                n
            }
            "insns" => {
                let at = hex(parts.next())?;
                let end = hex(parts.next())?;
                self.insns(at, end, out)?
            }
            "decompile" => {
                let target = parts.next().ok_or("missing address")?;
                self.decompile(target, out)?
            }
            "callers" => {
                let mut n = 0;
                for a in parts {
                    n += self.callers(hex(Some(a))?, out)?;
                }
                n
            }
            other => return Err(format!("unknown verb `{other}`")),
        };
        writeln!(out, "ok {rows}").map_err(|e| e.to_string())?;
        Ok(true)
    }
}

fn load(binary: &str) -> Result<Session, String> {
    // The same option bundle the one-function decompile runs under: a session
    // answers about addresses and bodies, so the whole-image sweeps buy nothing.
    let options: Vec<(String, String)> =
        DECOMPILE_OPTIONS.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    let prog = crate::addr::load_for_session(binary, options)?;
    Ok(Session { prog, binary: binary.to_string(), decompiler: None, sites: None })
}


fn serve(stream: UnixStream, session: &mut Session) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut out = stream;
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            return Ok(());
        }
        match session.answer(line.trim(), &mut out) {
            Ok(true) => {}
            Ok(false) => return Ok(()),
            Err(e) => {
                writeln!(out, "error: {e}")?;
            }
        }
        out.flush()?;
    }
}

pub fn serve_run(argv: &[String]) -> i32 {
    let mut binary = None;
    let mut socket = None;
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "--socket" => {
                socket = Some(argv.get(i + 1).cloned().unwrap_or_default());
                i += 1;
            }
            a if a.starts_with("--") => {
                eprintln!("error: unknown flag {a}");
                return 2;
            }
            a if binary.is_none() => binary = Some(a.to_string()),
            a => {
                eprintln!("error: unexpected argument {a}");
                return 2;
            }
        }
        i += 1;
    }
    let Some(binary) = binary else {
        eprintln!("error: no binary");
        return 2;
    };
    let session = match load(&binary) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    match socket {
        None => {
            let mut session = session;
            let stdin = std::io::stdin();
            let mut out = std::io::stdout();
            for line in stdin.lock().lines() {
                let Ok(line) = line else { return 0 };
                match session.answer(line.trim(), &mut out) {
                    Ok(true) => {}
                    Ok(false) => return 0,
                    Err(e) => {
                        let _ = writeln!(out, "error: {e}");
                    }
                }
                let _ = out.flush();
            }
            0
        }
        Some(path) => {
            let _ = std::fs::remove_file(&path);
            let listener = match UnixListener::bind(&path) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("error: bind {path}: {e}");
                    return 1;
                }
            };
            let mut session = session;
            for stream in listener.incoming() {
                match stream {
                    Ok(s) => {
                        let _ = serve(s, &mut session);
                    }
                    Err(e) => eprintln!("# serve: {e}"),
                }
            }
            0
        }
    }
}
