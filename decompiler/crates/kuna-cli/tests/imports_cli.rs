//! `kuna imports`: dispatch, filters, classes and the documented/unknown split.

use std::process::Command;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/msvc_seh_x64.exe"
);

fn run(argv: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_kuna"))
        .args(argv)
        .output()
        .expect("spawn kuna");
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.code().unwrap_or(-1), text)
}

#[test]
fn lists_named_imports_with_their_slots_and_class() {
    let (code, text) = run(&["imports", FIXTURE]);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("KERNEL32.dll"), "{text}");
    assert!(text.contains("QueryPerformanceCounter"), "{text}");
    assert!(text.contains("\twin32"), "{text}");
}

#[test]
fn callers_count_the_dispatch_sites() {
    let (code, text) = run(&["imports", FIXTURE, "--callers"]);
    assert_eq!(code, 0, "{text}");
    let sys_time = text
        .lines()
        .find(|l| l.contains("GetSystemTimeAsFileTime"))
        .expect("row");
    let count: usize = sys_time
        .rsplit('\t')
        .next()
        .expect("count")
        .split(' ')
        .next()
        .expect("count")
        .parse()
        .expect("number");
    assert!(count >= 1, "no caller found: {sys_time}");
}

#[test]
fn class_filter_keeps_one_family_and_unknown_keeps_none() {
    let (code, text) = run(&["imports", FIXTURE, "--class", "win32"]);
    assert_eq!(code, 0, "{text}");
    assert!(
        text.lines().skip(1).all(|l| l.ends_with("\twin32")),
        "{text}"
    );
    let (code, text) = run(&["imports", FIXTURE, "--undocumented"]);
    assert_eq!(
        code, 1,
        "a Windows-only fixture has no unknown imports\n{text}"
    );
}

#[test]
fn module_filter_matches_a_substring() {
    let (code, text) = run(&["imports", FIXTURE, "--module", "KERNEL32"]);
    assert_eq!(code, 0, "{text}");
    assert!(
        text.lines()
            .skip(1)
            .all(|l| l.starts_with("KERNEL32.dll\t")),
        "{text}"
    );
    let (code, _) = run(&["imports", FIXTURE, "--module", "nope"]);
    assert_eq!(code, 1);
}

#[test]
fn json_carries_counts_and_rows() {
    let (code, text) = run(&["imports", FIXTURE, "--json"]);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("\"imports\":"), "{text}");
    assert!(text.contains("\"documented\":"), "{text}");
    assert!(text.contains("\"class\": \"win32\""), "{text}");
}

#[test]
fn demangle_names_a_cxx_import_and_keeps_the_raw_one() {
    // The fixture has no C++ imports, so drive the demangler through a row that
    // does: the path is what has to hold, not the fixture's own names.
    let raw = "??0?$basic_ios@DU?$char_traits@D@std@@@std@@IEAA@XZ";
    assert_eq!(
        kuna_analysis::analyzers::demangle::demangle_name(raw).as_deref(),
        Some("std::basic_ios::basic_ios")
    );
}

#[test]
fn unknown_class_is_rejected() {
    let (code, text) = run(&["imports", FIXTURE, "--class", "banana"]);
    assert_eq!(code, 2, "{text}");
    assert!(text.contains("unknown class"), "{text}");
}
