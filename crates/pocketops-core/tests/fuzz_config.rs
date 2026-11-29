//! Property-based fuzz tests for the config parser (SECURITY.md threat T6).
//!
//! The config file is local but untrusted input: it may be hand-edited,
//! generated, or copied from elsewhere. Whatever the bytes, loading must
//! return `Ok` or a `ConfigError`, never panic, hang or blow up memory.

use std::fmt::Write as _;

use pocketops_core::config::{Config, ConfigError};
use proptest::prelude::*;

const EXAMPLES: [&str; 2] = [
    include_str!("../../../examples/config/minimal-proxmox.yaml"),
    include_str!("../../../examples/config/full-stack.yaml"),
];

/// Load and classify; panics propagate and fail the test.
fn load(yaml: &str) -> Result<(), ConfigError> {
    Config::from_yaml(yaml).map(|_| ())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_text_never_panics(s in "\\PC{0,512}") {
        let _ = load(&s);
    }

    #[test]
    fn yaml_shaped_text_never_panics(
        s in "(unlock: (pin|none)\n)?(sources:\n( +[a-z]{1,6}: \\{ type: [a-z_]{1,12}, url: [a-z:/.]{0,30} \\}\n){0,4})?(screens: \\[[a-z, ]{0,40}\\]\n)?(home:\n  layout: [a-z]{0,10}\n)?"
    ) {
        let _ = load(&s);
    }

    #[test]
    fn mutated_examples_never_panic(
        which in 0..EXAMPLES.len(),
        edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8),
    ) {
        let mut bytes = EXAMPLES[which].as_bytes().to_vec();
        for (at, byte) in edits {
            let i = at.index(bytes.len());
            bytes[i] = byte;
        }
        // Mutations may break UTF-8; the loader only takes &str, so mirror
        // what reading a file does: lossy conversion.
        let _ = load(&String::from_utf8_lossy(&bytes));
    }

    #[test]
    fn truncated_examples_never_panic(which in 0..EXAMPLES.len(), cut in any::<prop::sample::Index>()) {
        let text = EXAMPLES[which];
        let end = text.char_indices().map(|(i, _)| i).nth(cut.index(text.chars().count())).unwrap_or(text.len());
        let _ = load(&text[..end]);
    }
}

#[test]
fn deeply_nested_yaml_is_rejected_not_a_stack_overflow() {
    let nested = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
    let _ = load(&format!(
        "unlock: none\nsources: {nested}\nscreens: [home]\n"
    ));
}

#[test]
fn huge_yaml_alias_expansion_does_not_explode() {
    // "Billion laughs": each alias doubles the size. A naive loader would
    // try to build gigabytes; serde-saphyr must reject or bound it.
    let mut doc = String::from("a0: &a0 [x, x]\n");
    for i in 1..30 {
        let p = i - 1;
        writeln!(doc, "a{i}: &a{i} [*a{p}, *a{p}]").unwrap();
    }
    let started = std::time::Instant::now();
    let _ = load(&doc);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "alias expansion took too long"
    );
}
