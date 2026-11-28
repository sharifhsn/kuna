//! Gate for `kuna seh`, the exception-handler inventory, on a real MSVC-built
//! x64 PE with `__try`/`__except` and `__try`/`__finally`.
//!
//! The fixture is `fixtures/msvc_seh_x64.c` built by MSVC 19.52 `/O1 /EHa`
//! (`msvc_seh_x64.exe`, 547,840 bytes, sha256 below). The command reads `.pdata`
//! and `UNWIND_INFO` only; it needs no SLEIGH.

use std::path::PathBuf;
use std::process::Command;

fn fixture() -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/msvc_seh_x64.exe")
        .to_str()
        .unwrap()
        .to_string()
}

fn run_kuna(args: &[&str]) -> (String, String, i32) {
    let out = Command::new(env!("CARGO_BIN_EXE_kuna")).args(args).output().expect("spawn kuna");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code().unwrap_or(-1),
    )
}

#[test]
fn handler_bearing_extents_are_listed_with_their_flags() {
    let (stdout, stderr, code) = run_kuna(&["seh", &fixture(), "--limit", "5"]);
    assert_eq!(code, 0, "{stderr}");
    let rows: Vec<&str> = stdout.lines().skip(1).collect();
    assert!(!rows.is_empty(), "no handler found: {stdout}");
    for row in &rows {
        let cells: Vec<&str> = row.split('\t').collect();
        assert_eq!(cells.len(), 5, "row shape: {row}");
        assert!(cells[0].starts_with("0x140"), "address: {row}");
        let flags: u8 = cells[2].parse().unwrap();
        // 1 = exception handler, 2 = termination handler, 3 = both; 4+ carries
        // chain info, and the low bit pair is what a consumer reads.
        assert!(flags & 0x3 != 0, "flags: {row}");
        assert!(cells[3].starts_with("0x"), "handler rva: {row}");
    }
}

#[test]
fn json_rows_carry_the_same_facts() {
    let (stdout, stderr, code) = run_kuna(&["seh", &fixture(), "--limit", "3", "--json"]);
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.contains("\"rows\""), "{stdout}");
    assert!(stdout.contains("\"unwind_rva\""), "{stdout}");
    assert!(stdout.contains("\"handler_rva\""), "{stdout}");
}

#[test]
fn a_non_pe_is_refused() {
    let (_, stderr, code) = run_kuna(&["seh", "Cargo.toml"]);
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains("not a PE"), "{stderr}");
}
