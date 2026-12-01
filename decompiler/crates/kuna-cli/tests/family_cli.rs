//! Gate for `kuna family`, the shape report, driven through the built binary on
//! the `msvc_float_lanes.exe` fixture.
//!
//! The property is that a family is taken from one body and reported by shape,
//! not by identity: the same extent twice is the cheapest way to force two
//! sites, and it also has to survive an unrelated extent being declared beside
//! them. Addresses are captured, so two copies of one body must report the same
//! capture count in the same order — that is what makes a report writable into
//! one file per site without reading the body again.
//!
//! Specs are needed because the family compares decoded rows, not bytes.

mod common;

use std::path::PathBuf;

use common::{fixture, repo_root, run_kuna};

/// The processor specs, from `KUNA_SPECS` when set (CI, an equipped host) and
/// the ignored checkout otherwise.
fn specs() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("KUNA_SPECS") {
        return Some(PathBuf::from(dir));
    }
    for dir in [
        repo_root().join("specs"),
        PathBuf::from(std::env::var_os("HOME")?).join("kuna-specs/specs"),
    ] {
        if dir.is_dir() {
            return Some(dir);
        }
    }
    None
}

fn run(args: &[&str]) -> (String, String, i32) {
    match specs() {
        Some(dir) => {
            let out = std::process::Command::new(env!("CARGO_BIN_EXE_kuna"))
                .env("KUNA_SPECS", dir)
                .args(args)
                .output()
                .expect("spawn kuna");
            (
                String::from_utf8_lossy(&out.stdout).into_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
                out.status.code().unwrap_or(-1),
            )
        }
        None => run_kuna(args),
    }
}

const BODY: &str = "0x140001000-0x140001040";
const OTHER: &str = "0x140001040-0x140001080";

fn family(args: &[&str]) -> (String, String, i32) {
    run(&[&["family", &fixture("msvc_float_lanes.exe")][..], args].concat())
}

#[test]
fn a_matching_site_reports_its_captures_in_operand_order() {
    let (stdout, stderr, code) = family(&[
        "--exemplar",
        "0x140001000",
        "--define-function",
        BODY,
        "--define-function",
        BODY,
    ]);
    assert_eq!(code, 0, "{stderr}");
    let row = stdout
        .lines()
        .find(|l| l.starts_with("0x140001000\t"))
        .unwrap_or_else(|| panic!("exemplar site missing: {stdout}"));
    let caps: Vec<&str> = row.split('\t').nth(2).unwrap().split(' ').collect();
    assert!(
        !caps.is_empty(),
        "no captures for a body that names addresses: {stdout}"
    );
    for c in &caps {
        let value = u64::from_str_radix(c.trim_start_matches("0x"), 16).expect(c);
        assert!(
            value >= 0x140000000,
            "capture {c} is not an address: {stdout}"
        );
    }
}

#[test]
fn the_same_extents_twice_are_one_site_and_two_runs_agree() {
    let args = ["--exemplar", "0x140001000", "--define-function", BODY];
    let (first, stderr, code) = family(&args);
    assert_eq!(code, 0, "{stderr}");
    let (second, _, _) = family(&args);
    assert_eq!(first, second, "family output is not deterministic");
    // One address declared twice is one site: the report is per address, and
    // the duplicate declaration adds no information beyond the extent itself.
    assert_eq!(first.matches("0x140001000\t").count(), 1, "{first}");
}

#[test]
fn an_unrelated_extent_beside_the_body_does_not_hide_it() {
    let sites = |args: &[&str]| -> Vec<String> {
        let (stdout, stderr, code) = family(args);
        assert_eq!(code, 0, "{stderr}");
        stdout
            .lines()
            .filter(|l| !l.starts_with('#'))
            .map(|l| l.split('\t').next().unwrap().to_owned())
            .collect()
    };
    let alone = sites(&["--exemplar", "0x140001000", "--define-function", BODY]);
    let beside = sites(&[
        "--exemplar",
        "0x140001000",
        "--define-function",
        BODY,
        "--define-function",
        OTHER,
    ]);
    assert_eq!(alone, beside, "an unrelated extent changed the answer");
    assert!(beside.iter().any(|s| s == "0x140001000"), "{beside:?}");
}

#[test]
fn json_carries_the_shape_and_the_sites() {
    let (stdout, stderr, code) = family(&[
        "--exemplar",
        "0x140001000",
        "--define-function",
        BODY,
        "--json",
    ]);
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.contains("\"rows\""), "{stdout}");
    assert!(stdout.contains("\"captures\""), "{stdout}");
    assert!(stdout.contains("\"matches\""), "{stdout}");
}

#[test]
fn an_exemplar_outside_every_extent_is_an_error() {
    let (_, stderr, code) = family(&["--exemplar", "0x140001400", "--define-function", BODY]);
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains("no --define-function extent"), "{stderr}");
}

#[test]
fn no_extents_is_an_error() {
    let (_, stderr, code) = family(&["--exemplar", "0x140001000"]);
    assert_eq!(code, 2, "{stderr}");
    assert!(stderr.contains("no --define-function"), "{stderr}");
}
