//! Reproducible labeled-corpus evaluation for Redoubt's decision engine.
//!
//! This deliberately measures the decision/model layer separately from sensor coverage and live
//! response. `redoubt-redteam` measures composed campaign behavior; native VM tests measure what
//! the polling sensor actually observes. Keeping those numbers separate prevents a fast scorer
//! benchmark from being misrepresented as end-to-end prevention latency.

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::time::Instant;

use anyhow::{Context, Result};
use clap::{Parser, ValueEnum};
use redoubt_brain::{Brain, HostBaseline, LinearModel};
use redoubt_core::{Event, Policy, Verdict};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Parser)]
#[command(name = "redoubt-eval", about = "Evaluate Redoubt on a labeled JSONL corpus")]
struct Args {
    /// JSONL corpus; each line contains case_id, benign/malicious label, and an Event.
    #[arg(long)]
    input: PathBuf,
    /// Optional JSON report path. Human-readable metrics are always printed.
    #[arg(long)]
    output: Option<PathBuf>,
    /// Cold keeps the baseline fixed; adaptive permits normal online learning in corpus order.
    #[arg(long, value_enum, default_value_t = Mode::Cold)]
    mode: Mode,
}

#[derive(Debug, Clone, Copy, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Cold,
    Adaptive,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Label {
    Benign,
    Malicious,
}

#[derive(Deserialize)]
struct Case {
    case_id: String,
    label: Label,
    event: Event,
}

#[derive(Serialize)]
struct Miss {
    case_id: String,
    expected: String,
    actual: String,
    score: f32,
}

#[derive(Serialize)]
struct LatencyReport {
    unit: &'static str,
    p50: u64,
    p95: u64,
    p99: u64,
    max: u64,
}

#[derive(Serialize)]
struct Report {
    schema_version: u32,
    dataset_path: String,
    dataset_sha256: String,
    mode: Mode,
    model_id: String,
    cases: usize,
    true_positives: usize,
    true_negatives: usize,
    false_positives: usize,
    false_negatives: usize,
    true_positive_rate: f64,
    false_positive_rate: f64,
    accuracy: f64,
    decision_latency: LatencyReport,
    elapsed_ms: u128,
    resident_memory_bytes: Option<u64>,
    misses: Vec<Miss>,
    limitations: Vec<&'static str>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let bytes = std::fs::read(&args.input)
        .with_context(|| format!("reading corpus {}", args.input.display()))?;
    let dataset_sha256 = hex::encode(Sha256::digest(&bytes));
    let cases = read_cases(&bytes)?;
    anyhow::ensure!(!cases.is_empty(), "evaluation corpus is empty");

    let mut policy = Policy::default();
    for path in [
        "/tmp",
        "/private/tmp",
        "/var/tmp",
        "C:\\Windows\\Temp",
        "C:\\Users\\Public\\Downloads",
    ] {
        if !policy.suspicious_dirs.iter().any(|entry| entry == path) {
            policy.suspicious_dirs.push(path.into());
        }
    }
    let model = LinearModel::embedded();
    let model_id = model.id.clone();
    let mut brain = Brain::new(policy, HostBaseline::default()).with_model(model);
    brain.set_baseline_frozen(matches!(args.mode, Mode::Cold));

    let started = Instant::now();
    let mut latencies = Vec::with_capacity(cases.len());
    let mut tp = 0usize;
    let mut tn = 0usize;
    let mut fp = 0usize;
    let mut fn_count = 0usize;
    let mut misses = Vec::new();
    for case in cases {
        let decision_started = Instant::now();
        let decision = brain.assess(&case.event);
        latencies.push(decision_started.elapsed().as_nanos().min(u64::MAX as u128) as u64);
        let predicted_malicious = decision.verdict == Verdict::Deny;
        match (case.label, predicted_malicious) {
            (Label::Malicious, true) => tp += 1,
            (Label::Benign, false) => tn += 1,
            (Label::Benign, true) => {
                fp += 1;
                misses.push(Miss {
                    case_id: case.case_id,
                    expected: "allow".into(),
                    actual: "deny".into(),
                    score: decision.score,
                });
            }
            (Label::Malicious, false) => {
                fn_count += 1;
                misses.push(Miss {
                    case_id: case.case_id,
                    expected: "deny".into(),
                    actual: "allow".into(),
                    score: decision.score,
                });
            }
        }
    }
    latencies.sort_unstable();
    let total = tp + tn + fp + fn_count;
    let malicious = tp + fn_count;
    let benign = tn + fp;
    let report = Report {
        schema_version: 1,
        dataset_path: args.input.display().to_string(),
        dataset_sha256,
        mode: args.mode,
        model_id,
        cases: total,
        true_positives: tp,
        true_negatives: tn,
        false_positives: fp,
        false_negatives: fn_count,
        true_positive_rate: ratio(tp, malicious),
        false_positive_rate: ratio(fp, benign),
        accuracy: ratio(tp + tn, total),
        decision_latency: LatencyReport {
            unit: "nanoseconds",
            p50: percentile(&latencies, 0.50),
            p95: percentile(&latencies, 0.95),
            p99: percentile(&latencies, 0.99),
            max: *latencies.last().unwrap_or(&0),
        },
        elapsed_ms: started.elapsed().as_millis(),
        resident_memory_bytes: resident_memory_bytes(),
        misses,
        limitations: vec![
            "Decision/model timing only; it excludes the 400 ms polling interval, enrichment, and response.",
            "Results describe only the supplied corpus; the bundled smoke fixture is not independent proof.",
            "Corpus order affects adaptive mode and must be preserved with the dataset hash.",
        ],
    };

    println!("Redoubt evaluation: {} cases ({:?})", report.cases, args.mode);
    println!("  TPR             {:.2}%", report.true_positive_rate * 100.0);
    println!("  FPR             {:.2}%", report.false_positive_rate * 100.0);
    println!("  accuracy        {:.2}%", report.accuracy * 100.0);
    println!(
        "  decision p50/95/99  {}/{}/{} ns",
        report.decision_latency.p50, report.decision_latency.p95, report.decision_latency.p99
    );
    println!("  false positives {}  false negatives {}", fp, fn_count);
    println!("  dataset sha256 {}", report.dataset_sha256);

    if let Some(output) = args.output {
        let json = serde_json::to_vec_pretty(&report)?;
        std::fs::write(&output, json)
            .with_context(|| format!("writing report {}", output.display()))?;
        println!("wrote {}", output.display());
    }
    Ok(())
}

fn read_cases(bytes: &[u8]) -> Result<Vec<Case>> {
    let reader = BufReader::new(bytes);
    let mut cases = Vec::new();
    for (index, line) in reader.lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let case: Case = serde_json::from_str(&line)
            .with_context(|| format!("parsing JSONL line {}", index + 1))?;
        anyhow::ensure!(!case.case_id.trim().is_empty(), "line {} has no case_id", index + 1);
        cases.push(case);
    }
    Ok(cases)
}

fn ratio(numerator: usize, denominator: usize) -> f64 {
    if denominator == 0 {
        0.0
    } else {
        numerator as f64 / denominator as f64
    }
}

fn percentile(sorted: &[u64], quantile: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let index = ((sorted.len() - 1) as f64 * quantile).ceil() as usize;
    sorted[index.min(sorted.len() - 1)]
}

fn resident_memory_bytes() -> Option<u64> {
    let pid = sysinfo::Pid::from_u32(std::process::id());
    let mut system = sysinfo::System::new();
    system.refresh_process(pid);
    system.process(pid).map(|process| process.memory())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_jsonl_and_skips_comments() {
        let input = br#"# smoke
{"case_id":"one","label":"benign","event":{"ts_ms":1,"kind":{"type":"process_launched","pid":2,"ppid":1,"name":"ls","exe":"/bin/ls","cmd":[],"parent_name":null,"signature":"apple","signer":"apple"}}}
"#;
        let cases = read_cases(input).unwrap();
        assert_eq!(cases.len(), 1);
        assert_eq!(cases[0].case_id, "one");
    }

    #[test]
    fn percentile_is_deterministic() {
        assert_eq!(percentile(&[1, 2, 3, 4], 0.50), 3);
        assert_eq!(percentile(&[1, 2, 3, 4], 0.99), 4);
    }
}
