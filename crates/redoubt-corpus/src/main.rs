//! Generate the Redoubt Reasoner training corpus and write it as JSONL.
//!
//!   cargo run -p redoubt-corpus                 # writes the default dataset path
//!   cargo run -p redoubt-corpus -- <out.jsonl>  # custom output path
//!
//! Pure Rust, no ML, fully deterministic. See docs/09-ondevice-model.md.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufWriter, Write};
use std::path::Path;

use redoubt_corpus::generate;

const DEFAULT_OUT: &str = "crates/redoubt-reason/data/dataset.jsonl";

fn main() -> std::io::Result<()> {
    let out_path = std::env::args().nth(1).unwrap_or_else(|| DEFAULT_OUT.to_string());
    let examples = generate();

    if let Some(parent) = Path::new(&out_path).parent() {
        fs::create_dir_all(parent)?;
    }
    let file = fs::File::create(&out_path)?;
    let mut w = BufWriter::new(file);
    for ex in &examples {
        // One JSON object per line (JSONL) — the format the Stage-4 trainer will stream.
        serde_json::to_writer(&mut w, ex)?;
        w.write_all(b"\n")?;
    }
    w.flush()?;

    // Summary stats so a human can sanity-check coverage without opening the file.
    let mut patterns: BTreeMap<String, u32> = BTreeMap::new();
    let mut priorities: BTreeMap<String, u32> = BTreeMap::new();
    for ex in &examples {
        if let Some(p) = field(&ex.target, "pattern:") {
            *patterns.entry(p).or_default() += 1;
        }
        if let Some(p) = field(&ex.target, "prio:") {
            *priorities.entry(p).or_default() += 1;
        }
    }

    println!("wrote {} examples -> {out_path}", examples.len());
    println!("\ndistinct attack patterns: {}", patterns.len());
    for (p, n) in &patterns {
        println!("  {n:>5}  {p}");
    }
    println!("\npriority distribution:");
    for (p, n) in &priorities {
        println!("  {n:>5}  {p}");
    }
    println!("\nsample examples:");
    for ex in examples.iter().take(3) {
        println!("  ctx: {}", ex.context);
        println!("  tgt: {}\n", ex.target);
    }
    Ok(())
}

/// Extract the value that follows a ` key ` in a ` | `-delimited target string.
fn field(target: &str, key: &str) -> Option<String> {
    target.split('|').find_map(|seg| {
        let seg = seg.trim();
        seg.strip_prefix(key).map(|v| v.trim().to_string())
    })
}
