//! Stage 4 driver: build the corpus + vocab, train the from-scratch model, evaluate by greedy
//! generation on a hold-out split, and export weights the runtime bakes in.
//!
//!   cargo run -p redoubt-reason-train --release -- [epochs] [lr]
//!
//! Exports to crates/redoubt-reason/models/: reasoner.bin (weights), reasoner.json (config),
//! vocab.json.

use std::fs;
use std::path::Path;

use redoubt_corpus::generate;
use redoubt_reason::{Config, Model, Vocab};
use redoubt_reason_train::Net;

/// One prepared training example.
struct Sample {
    tokens: Vec<usize>,
    targets: Vec<usize>,
    mask: Vec<bool>,
    assess_idx: usize,
}

fn argmax(v: &[f32]) -> usize {
    let mut best = 0;
    for i in 1..v.len() {
        if v[i] > v[best] {
            best = i;
        }
    }
    best
}

/// Deterministic in-place Fisher–Yates shuffle (LCG), so runs are reproducible.
fn shuffle(idx: &mut [usize], seed: u64) {
    let mut s = seed | 1;
    for i in (1..idx.len()).rev() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        let j = (s as usize) % (i + 1);
        idx.swap(i, j);
    }
}

/// Greedily generate the assessment tokens (after `ASSESS`, up to `<eos>`) from a context.
fn greedy(model: &Model, ctx: &[usize], eos: usize, block_size: usize) -> Vec<usize> {
    let mut seq = ctx.to_vec();
    let mut out = Vec::new();
    while seq.len() < block_size {
        let logits = model.forward_last(&seq);
        let next = argmax(&logits);
        if next == eos {
            break;
        }
        out.push(next);
        seq.push(next);
    }
    out
}

fn main() -> std::io::Result<()> {
    let epochs: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(20);
    let lr: f32 = std::env::args().nth(2).and_then(|s| s.parse().ok()).unwrap_or(1e-3);

    // Corpus + vocab (Stages 1–2).
    let examples = generate();
    let seqs: Vec<String> = examples.iter().map(|e| e.seq.clone()).collect();
    let vocab = Vocab::build(&seqs);
    let eos = vocab.id("<eos>") as usize;
    let assess_tok = vocab.id("ASSESS");

    // Prepare samples: next-token targets, masked to the assessment span.
    let mut samples: Vec<Sample> = Vec::with_capacity(examples.len());
    let mut max_len = 0usize;
    for seq in &seqs {
        let toks: Vec<usize> = vocab.encode(seq).into_iter().map(|i| i as usize).collect();
        let len = toks.len();
        max_len = max_len.max(len);
        let assess_idx = toks.iter().position(|&t| t as u32 == assess_tok).unwrap_or(0);
        let mut targets = vec![0usize; len];
        let mut mask = vec![false; len];
        for i in 0..len - 1 {
            targets[i] = toks[i + 1];
            mask[i] = i >= assess_idx; // predict only the assessment span
        }
        samples.push(Sample { tokens: toks, targets, mask, assess_idx });
    }

    let cfg = Config {
        vocab_size: vocab.len(),
        block_size: max_len,
        n_layer: 2,
        n_head: 4,
        n_embd: 64,
    };
    println!(
        "corpus: {} examples | vocab: {} | max_len: {} | params: {} | epochs: {epochs} | lr: {lr}",
        samples.len(),
        vocab.len(),
        max_len,
        cfg.num_params()
    );

    // 90/10 train/hold-out split (shuffled first so the split isn't structured).
    let mut order: Vec<usize> = (0..samples.len()).collect();
    shuffle(&mut order, 0xC0FFEE);
    let n_hold = samples.len() / 10;
    let holdout: Vec<usize> = order[..n_hold].to_vec();
    let train: Vec<usize> = order[n_hold..].to_vec();

    // Train (per-example Adam, reshuffled each epoch).
    let mut net = Net::seeded(cfg, 1234);
    for epoch in 0..epochs {
        let mut ep = train.clone();
        shuffle(&mut ep, 100 + epoch as u64);
        let mut sum = 0.0f32;
        for &i in &ep {
            let s = &samples[i];
            let (loss, grad) = net.loss_and_grad(&s.tokens, &s.targets, &s.mask);
            net.adam_step(&grad, lr);
            sum += loss;
        }
        let train_loss = sum / ep.len() as f32;
        // Cheap hold-out loss each epoch.
        let hl: f32 = holdout
            .iter()
            .map(|&i| net.loss(&samples[i].tokens, &samples[i].targets, &samples[i].mask))
            .sum::<f32>()
            / n_hold as f32;
        println!("epoch {epoch:>2}: train_loss {train_loss:.4}  holdout_loss {hl:.4}");
    }

    // Evaluate by greedy generation on the hold-out set (the real metric: does it reproduce the
    // assessment?). Exact match = generated assessment tokens equal the gold ones.
    let model = Model::from_flat(cfg, &net.w);
    let mut exact = 0usize;
    let mut shown = 0usize;
    for &i in &holdout {
        let s = &samples[i];
        let ctx = &s.tokens[..=s.assess_idx]; // context including ASSESS
        let gold = &s.tokens[s.assess_idx + 1..s.tokens.len() - 1]; // assessment, minus <eos>
        let gen = greedy(&model, ctx, eos, cfg.block_size);
        if gen == gold {
            exact += 1;
        } else if shown < 3 {
            shown += 1;
            println!("\n[miss] ctx:  {}", vocab.decode(&ids(ctx)));
            println!("       gold: {}", vocab.decode(&ids(gold)));
            println!("       gen:  {}", vocab.decode(&ids(&gen)));
        }
    }
    let acc = 100.0 * exact as f32 / n_hold as f32;
    println!("\nhold-out exact-match: {exact}/{n_hold} = {acc:.1}%");

    // Export weights + config + vocab for the runtime (Stage 5).
    let dir = "crates/redoubt-reason/models";
    fs::create_dir_all(dir)?;
    fs::write(Path::new(dir).join("reasoner.bin"), model.to_bytes())?;
    fs::write(Path::new(dir).join("reasoner.json"), serde_json::to_string_pretty(&cfg).unwrap())?;
    fs::write(Path::new(dir).join("vocab.json"), vocab.to_json())?;
    println!("exported reasoner.bin ({} params), reasoner.json, vocab.json -> {dir}", cfg.num_params());
    Ok(())
}

/// Helper: `&[usize]` → `Vec<u32>` for `Vocab::decode`.
fn ids(t: &[usize]) -> Vec<u32> {
    t.iter().map(|&x| x as u32).collect()
}
