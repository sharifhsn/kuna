use rustc_version::{version_meta, Channel, Version};

fn main() {
    match version_meta() {
        Ok(meta) => {
            // rust-lang/rust#163574 renamed the intrinsic to `abort_immediate`
            // on 2026-10-03; a nightly from that date on must not call the old
            // name. The commit date is the only ordering a nightly has.
            let renamed = meta
                .commit_date
                .as_deref()
                .is_some_and(|date| date >= "2026-10-04");
            if meta.channel == Channel::Nightly {
                println!("cargo:rustc-cfg=branches_nightly");
                if renamed {
                    println!("cargo:rustc-cfg=branches_abort_immediate");
                }
            } else {
                println!("cargo:rustc-cfg=branches_stable");
            }
            if meta.semver >= Version::parse("1.81.0").unwrap() {
                println!("cargo:rustc-cfg=rustc_ge_1_81_0");
            }
            if meta.semver >= Version::parse("1.84.0").unwrap() {
                println!("cargo:rustc-cfg=rustc_ge_1_84_0");
            }
            if meta.semver >= Version::parse("1.95.0").unwrap() {
                println!("cargo:rustc-cfg=rustc_ge_1_95_0");
            }
        }
        // If the compiler version cannot be detected, emitting no cfg at all
        // would make the crate fail to compile with confusing type errors.
        // Fall back to the most conservative stable code path instead.
        Err(_) => println!("cargo:rustc-cfg=branches_stable"),
    }
}
