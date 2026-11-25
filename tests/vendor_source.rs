//! The vendored key generation and signer cannot reach hardware floating point
//! or CPU-specific code: the files that hold it are gone and the predicates
//! that selected it are constant false. `scripts/vendor.sh` makes the edits;
//! this test fails if a later change undoes one.
#![cfg(not(target_family = "wasm"))]

use std::fs;
use std::path::Path;

fn src(krate: &str) -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("vendor").join(krate).join("src");
    let mut v = Vec::new();
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_str().unwrap().to_string();
        v.push((name, fs::read_to_string(&p).unwrap()));
    }
    v.sort();
    v
}

#[test]
fn file_sets() {
    let names = |k| src(k).into_iter().map(|(n, _)| n).collect::<Vec<_>>();
    assert_eq!(
        names("yugen-fn-dsa-kgen"),
        ["fxp.rs", "gauss.rs", "lib.rs", "mp31.rs", "ntru.rs", "poly.rs", "vect.rs", "zint31.rs"]
    );
    assert_eq!(
        names("yugen-fn-dsa-sign"),
        ["flr.rs", "flr_emu.rs", "lib.rs", "poly.rs", "sampler.rs"]
    );
}

#[test]
fn no_live_predicate_selects_avx2_shake256x4_or_native_floats() {
    for krate in ["yugen-fn-dsa-kgen", "yugen-fn-dsa-sign"] {
        for (name, text) in src(krate) {
            assert!(!text.contains("not(feature = \"no_avx2\")"), "{krate}/{name}");
            assert!(!text.contains("feature = \"shake256x4\""), "{krate}/{name}");
        }
    }
    let mut narrowed: Vec<(String, String)> = src("yugen-fn-dsa-sign")
        .into_iter()
        .filter(|(n, _)| n != "flr_emu.rs" && n != "lib.rs")
        .collect();
    // Key generation's fixed-point type: the 32-bit multiplication on every target.
    narrowed.extend(src("yugen-fn-dsa-kgen").into_iter().filter(|(n, _)| n == "fxp.rs"));
    assert_eq!(narrowed.len(), 4);
    for (name, text) in narrowed {
        // flr.rs, poly.rs, sampler.rs: no predicate names a 64-bit
        // architecture or SSE2 any more, so only the generic branches compile.
        for needle in [
            "target_arch = \"x86_64\"",
            "target_arch = \"aarch64\"",
            "target_arch = \"arm64ec\"",
            "target_arch = \"riscv64\"",
            "target_feature",
        ] {
            assert!(!text.contains(needle), "{name}: {needle}");
        }
    }
}

/// The emulated float type and the key generation's fixed-point type are
/// integers, and the files that define them never name a float type or a CPU
/// intrinsic outside comments.
#[test]
fn number_types_are_integers() {
    let find = |krate: &str, file: &str| {
        src(krate).into_iter().find(|(n, _)| n == file).unwrap().1
    };
    let flr = find("yugen-fn-dsa-sign", "flr_emu.rs");
    assert!(flr.contains("pub(crate) struct FLR(u64);"));
    let fxp = find("yugen-fn-dsa-kgen", "fxp.rs");
    assert!(fxp.contains("pub(crate) struct FXR(pub(crate) u64);"));

    // `needle` as a whole word, outside `//` comments.
    let code_mentions = |text: &str, needle: &str| {
        text.lines().map(|l| l.split("//").next().unwrap()).any(|l| {
            l.match_indices(needle).any(|(at, _)| {
                let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
                !word(l[..at].chars().next_back()) && !word(l[at + needle.len()..].chars().next())
            })
        })
    };
    let mut checked = vec![("flr_emu.rs".to_string(), flr)];
    checked.extend(src("yugen-fn-dsa-kgen"));
    for (name, text) in checked {
        for needle in ["f64", "f32"] {
            assert!(!code_mentions(&text, needle), "{name}: {needle}");
        }
        // The one mention of CPU intrinsics left in the key generation is the
        // body of its AVX2 entry point, which is behind a constant-false
        // predicate (checked below).
        if name != "lib.rs" {
            assert!(!code_mentions(&text, "core::arch"), "{name}: core::arch");
        }
    }
    let kgen = find("yugen-fn-dsa-kgen", "lib.rs");
    assert_eq!(kgen.matches("core::arch").count(), 2);
    assert!(kgen.contains(concat!(
        "#[cfg(all(any(),\n",
        "    any(target_arch = \"x86_64\", target_arch = \"x86\")))]\n",
        "#[target_feature(enable = \"avx2\")]\n",
        "unsafe fn keygen_from_seed_avx2("
    )));
}
