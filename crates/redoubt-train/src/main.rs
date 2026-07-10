//! `redoubt-train` — trains the Decision Brain's model and regenerates the shipped model file.
//!
//! This is the offline half of "our own model, trained by us, shipped in the installer." It builds
//! a labeled dataset, fits the logistic-linear scorer by gradient descent, reports how well it
//! separates malicious from benign, and writes the weights to `redoubt-brain`'s committed
//! `models/redoubt-model.json` — which the next `cargo build` bakes into the binary.
//!
//! **On the data.** Phase 0 has no real host telemetry yet, so training uses a *synthetic* dataset
//! whose class-conditional feature distributions encode domain knowledge (malicious things tend to
//! run unsigned, from `/tmp`, spawned by a downloader, rare and high-entropy; benign things do not),
//! with deliberate overlap and noise so the problem is non-trivial. This is an honest bootstrap: it
//! yields a real, tested model today, and the same pipeline retrains on genuine `Event` telemetry
//! once the ESF sensor is collecting it (see docs/04-roadmap.md). The generator is a seeded LCG, so
//! a given seed always produces the same model — the committed weights are reproducible.

use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use redoubt_brain::model::{sigmoid, LinearModel};
use redoubt_core::Features;

#[derive(Parser)]
#[command(name = "redoubt-train", about = "Train the Redoubt Decision Brain model")]
struct Args {
    /// Number of synthetic examples to generate.
    #[arg(long, default_value_t = 20_000)]
    examples: usize,
    /// Training epochs (full passes over the dataset).
    #[arg(long, default_value_t = 300)]
    epochs: usize,
    /// Learning rate.
    #[arg(long, default_value_t = 0.05)]
    lr: f32,
    /// L2 regularization strength.
    #[arg(long, default_value_t = 0.0002)]
    l2: f32,
    /// RNG seed — the same seed reproduces the same model.
    #[arg(long, default_value_t = 0x5EED_1234_ABCD_0001)]
    seed: u64,
    /// Where to write the model. Defaults to redoubt-brain's committed model file.
    #[arg(long)]
    out: Option<PathBuf>,
}

/// One labeled training example.
struct Sample {
    x: Vec<f32>,
    y: f32,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let out = args.out.unwrap_or_else(default_model_path);

    let mut rng = Lcg::new(args.seed);
    let data = generate_dataset(args.examples, &mut rng);
    let positives = data.iter().filter(|s| s.y > 0.5).count();
    println!(
        "generated {} examples ({} malicious / {} benign)",
        data.len(),
        positives,
        data.len() - positives
    );

    let (weights, bias, acc) = train(&data, args.epochs, args.lr, args.l2);

    let model = LinearModel {
        id: "redoubt-linear-v1".to_string(),
        kind: "logistic-linear".to_string(),
        feature_names: Features::NAMES.iter().map(|s| s.to_string()).collect(),
        weights,
        bias,
        trained_examples: data.len() as u64,
        train_accuracy: Some(acc),
        notes: "Trained on synthetic priors by redoubt-train; retrain on real host telemetry."
            .to_string(),
    };
    model
        .validate()
        .map_err(|e| anyhow::anyhow!("trained model failed validation: {e}"))?;

    println!("train accuracy: {:.1}%", acc * 100.0);
    print_weights(&model);
    model.save(&out)?;
    println!("wrote model → {}", out.display());
    Ok(())
}

/// Path to redoubt-brain's committed model file, relative to this crate.
fn default_model_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../redoubt-brain/models/redoubt-model.json")
}

/// Build a labeled dataset by sampling class-conditional feature distributions.
fn generate_dataset(n: usize, rng: &mut Lcg) -> Vec<Sample> {
    (0..n)
        .map(|_| {
            // Balanced-ish classes.
            let y = if rng.uniform() < 0.5 { 1.0 } else { 0.0 };
            let f = if y > 0.5 {
                malicious_features(rng)
            } else {
                benign_features(rng)
            };
            Sample { x: f.to_vec(), y }
        })
        .collect()
}

/// Feature distribution for malicious examples — overlapping, not separable by any single feature.
fn malicious_features(rng: &mut Lcg) -> Features {
    Features {
        from_suspicious_dir: rng.bernoulli(0.70),
        unsigned_or_unknown: rng.bernoulli(0.85),
        parent_is_downloader: rng.bernoulli(0.50),
        path_rarity: rng.range(0.55, 1.0),
        name_entropy: rng.range(0.35, 0.9),
        launch_hour_norm: rng.uniform(),
        is_persistence_write: rng.bernoulli(0.30),
    }
}

/// Feature distribution for benign examples.
fn benign_features(rng: &mut Lcg) -> Features {
    Features {
        from_suspicious_dir: rng.bernoulli(0.05),
        unsigned_or_unknown: rng.bernoulli(0.15),
        parent_is_downloader: rng.bernoulli(0.03),
        path_rarity: rng.range(0.0, 0.5),
        name_entropy: rng.range(0.0, 0.5),
        launch_hour_norm: rng.uniform(),
        is_persistence_write: rng.bernoulli(0.02),
    }
}

/// Fit logistic regression by full-batch gradient descent; returns (weights, bias, accuracy).
fn train(data: &[Sample], epochs: usize, lr: f32, l2: f32) -> (Vec<f32>, f32, f32) {
    let dim = Features::DIM;
    let mut w = vec![0.0f32; dim];
    let mut b = 0.0f32;
    let n = data.len() as f32;

    for _ in 0..epochs {
        let mut grad_w = vec![0.0f32; dim];
        let mut grad_b = 0.0f32;
        for s in data {
            let p = predict(&w, b, &s.x);
            let err = p - s.y;
            for (g, xi) in grad_w.iter_mut().zip(s.x.iter()) {
                *g += err * xi;
            }
            grad_b += err;
        }
        for (wi, g) in w.iter_mut().zip(grad_w.iter()) {
            // Mean gradient + L2 shrinkage (bias is left unregularized).
            *wi -= lr * (g / n + l2 * *wi);
        }
        b -= lr * (grad_b / n);
    }

    let correct = data
        .iter()
        .filter(|s| (predict(&w, b, &s.x) >= 0.5) == (s.y >= 0.5))
        .count();
    (w, b, correct as f32 / n)
}

fn predict(w: &[f32], b: f32, x: &[f32]) -> f32 {
    let mut z = b;
    for (wi, xi) in w.iter().zip(x.iter()) {
        z += wi * xi;
    }
    sigmoid(z)
}

fn print_weights(m: &LinearModel) {
    println!("learned weights:");
    for (name, w) in m.feature_names.iter().zip(m.weights.iter()) {
        println!("  {name:<22} {w:+.3}");
    }
    println!("  {:<22} {:+.3}", "bias", m.bias);
}

/// A tiny seeded linear-congruential RNG (Knuth MMIX constants). Deterministic on purpose so the
/// committed model is reproducible — no external `rand` dependency.
struct Lcg(u64);

impl Lcg {
    fn new(seed: u64) -> Self {
        // Avoid a zero state, which would stick.
        Lcg(seed | 1)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }

    /// Uniform in [0, 1).
    fn uniform(&mut self) -> f32 {
        // Top 24 bits → a float with 24 bits of mantissa precision.
        (self.next_u64() >> 40) as f32 / (1u64 << 24) as f32
    }

    /// 1.0 with probability `p`, else 0.0.
    fn bernoulli(&mut self, p: f32) -> f32 {
        if self.uniform() < p {
            1.0
        } else {
            0.0
        }
    }

    /// Uniform in [lo, hi).
    fn range(&mut self, lo: f32, hi: f32) -> f32 {
        lo + (hi - lo) * self.uniform()
    }
}
