//! Every complete config.json example in the documentation loads.
//!
//! Extracts each ```json fenced block from docs/**/*.md. A block that is a whole config file
//! (a JSON object with a "keys" member) must pass `Config::load`, the same parsing and
//! validation the provider and `secotron-akv-ksp status` run. Fragments (not valid JSON on
//! their own, or without "keys") are skipped. Offline: nothing talks to Key Vault.
//!
//! The docs write placeholders such as `<version>`; each known one is replaced by a value of
//! the right shape first. An unknown placeholder fails the test: add it to `PLACEHOLDERS`.

use secotron_akv_ksp::config::Config;
use std::fs;
use std::path::{Path, PathBuf};

/// Documentation placeholders and a well-formed stand-in for each.
const PLACEHOLDERS: &[(&str, &str)] = &[
    ("<version>", "0123456789abcdef0123456789abcdef"),
    ("<tenant guid>", "00000000-0000-0000-0000-000000000001"),
    ("<app id>", "00000000-0000-0000-0000-000000000002"),
    ("<client id>", "00000000-0000-0000-0000-000000000002"),
    (
        "<user-assigned identity client id>",
        "00000000-0000-0000-0000-000000000003",
    ),
    ("<id>", "00000000-0000-0000-0000-000000000004"),
    (
        "<vm-identity-principal-id>",
        "00000000-0000-0000-0000-000000000005",
    ),
    ("<40 hex chars>", "0123456789abcdef0123456789abcdef01234567"),
    ("<thumbprint>", "0123456789abcdef0123456789abcdef01234567"),
    (
        "<gMSA SID>",
        "S-1-5-21-1111111111-2222222222-3333333333-1105",
    ),
    ("<vault>", "kv-example"),
    ("<hsm>", "hsm-example"),
    ("<name>", "example-key"),
    (
        "<key URI>",
        "https://kv-example.vault.azure.net/keys/example-key/0123456789abcdef0123456789abcdef",
    ),
    (
        "<new key URI>",
        "https://kv-example.vault.azure.net/keys/example-key-2/0123456789abcdef0123456789abcdef",
    ),
];

/// The block with every known placeholder replaced; `Err` names one that is not known.
fn fill_placeholders(body: &str) -> Result<String, String> {
    let mut out = body.to_string();
    for (from, to) in PLACEHOLDERS {
        out = out.replace(from, to);
    }
    // Anything still shaped like <word ...> is a placeholder this test does not know.
    if let Some(start) = out.find('<') {
        if let Some(len) = out[start..].find('>') {
            let candidate = &out[start..=start + len];
            if candidate.len() > 2 && candidate[1..2].chars().all(|c| c.is_ascii_alphabetic()) {
                return Err(format!(
                    "unknown placeholder {candidate}: add it to PLACEHOLDERS"
                ));
            }
        }
    }
    Ok(out)
}

#[test]
fn placeholders_are_filled_and_unknown_ones_reported() {
    assert_eq!(
        fill_placeholders(r#""https://kv.vault.azure.net/keys/k/<version>""#).unwrap(),
        r#""https://kv.vault.azure.net/keys/k/0123456789abcdef0123456789abcdef""#
    );
    assert!(fill_placeholders(r#""<something new>""#).is_err());
    assert!(fill_placeholders("{}").is_ok());
}

fn markdown_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.expect("directory entry").path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            markdown_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "md") {
            out.push(p);
        }
    }
}

/// The ```json blocks of a Markdown text, with the line each starts on (1-based).
fn json_blocks(text: &str) -> Vec<(usize, String)> {
    let mut blocks = Vec::new();
    let mut current: Option<(usize, String, String)> = None; // start line, fence, body
    for (i, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        match &mut current {
            None => {
                let fence_len = trimmed.chars().take_while(|&c| c == '`').count();
                if fence_len >= 3 {
                    let info = trimmed[fence_len..].trim();
                    if info.split_whitespace().next() == Some("json") {
                        current = Some((i + 1, "`".repeat(fence_len), String::new()));
                    }
                }
            }
            Some((start, fence, body)) => {
                if trimmed.starts_with(fence.as_str()) && trimmed.trim_matches('`').is_empty() {
                    blocks.push((*start, std::mem::take(body)));
                    current = None;
                } else {
                    body.push_str(line);
                    body.push('\n');
                }
            }
        }
    }
    blocks
}

#[test]
fn json_block_extraction_handles_fences() {
    let md =
        "x\n```json\n{\"keys\": {}}\n```\n```jsonc\n{}\n```\n  ````json title=\"a\"\n{}\n  ````\n";
    let b = json_blocks(md);
    assert_eq!(b.len(), 2);
    assert_eq!(b[0], (2, "{\"keys\": {}}\n".to_string()));
    assert_eq!(b[1].0, 8);
}

#[test]
fn every_full_config_example_in_the_docs_loads() {
    let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs");
    let mut files = Vec::new();
    markdown_files(&docs, &mut files);
    assert!(
        !files.is_empty(),
        "no Markdown files under {}",
        docs.display()
    );

    let (mut checked, mut skipped, mut failures) = (0, 0, Vec::new());
    for file in &files {
        let text = fs::read_to_string(file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
        for (line, body) in json_blocks(&text) {
            let is_config = serde_json::from_str::<serde_json::Value>(&body)
                .ok()
                .is_some_and(|v| v.get("keys").is_some());
            if !is_config {
                skipped += 1;
                continue;
            }
            checked += 1;
            let rel = file
                .strip_prefix(env!("CARGO_MANIFEST_DIR"))
                .unwrap_or(file);
            if let Err(e) = fill_placeholders(&body).and_then(|json| Config::load(&json)) {
                failures.push(format!("{}:{line}: {e}", rel.display()));
            }
        }
    }
    println!("{checked} config examples loaded, {skipped} other JSON blocks skipped");
    assert!(
        failures.is_empty(),
        "config examples in the docs that the provider rejects:\n{}",
        failures.join("\n")
    );
    assert!(checked > 0, "no full config.json example found under docs/");
}
