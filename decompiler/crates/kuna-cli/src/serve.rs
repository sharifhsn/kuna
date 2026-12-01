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

struct Session {
    prog: ConsoleProgram,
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

    fn callers(&self, target: u64, out: &mut dyn Write) -> Result<usize, String> {
        let mut rows = 0usize;
        for (start, size, flags) in self.prog.sections() {
            if flags & addr::section_flags::CODE == 0 {
                continue;
            }
            let mut bytes = Vec::new();
            if !self.prog.read_bytes_into(start, size as usize, &mut bytes) {
                continue;
            }
            for i in 0..bytes.len().saturating_sub(4) {
                if bytes[i] != 0xe8 && bytes[i] != 0xe9 {
                    continue;
                }
                let rel = i32::from_le_bytes([bytes[i + 1], bytes[i + 2], bytes[i + 3], bytes[i + 4]]);
                let at = start + i as u64;
                if at.wrapping_add(5).wrapping_add_signed(rel as i64) == target {
                    writeln!(out, "{target:#x}\t{at:#x}\t{}", if bytes[i] == 0xe9 { "tail" } else { "call" })
                        .map_err(|e| e.to_string())?;
                    rows += 1;
                }
            }
        }
        Ok(rows)
    }

    fn answer(&self, line: &str, out: &mut dyn Write) -> Result<bool, String> {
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
    let args = vec![binary.to_string()];
    let prog = crate::addr::load_for_session(&args)?;
    Ok(Session { prog })
}

fn serve(stream: UnixStream, session: &Session) -> std::io::Result<()> {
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
            for stream in listener.incoming() {
                match stream {
                    Ok(s) => {
                        let _ = serve(s, &session);
                    }
                    Err(e) => eprintln!("# serve: {e}"),
                }
            }
            0
        }
    }
}
