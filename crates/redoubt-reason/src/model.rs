//! Stage 3 — a small decoder-only transformer with a hand-written forward pass.
//!
//! This is the runtime model: pure Rust, no ML framework, weights loaded from a flat little-endian
//! blob (baked into the binary via `include_bytes!` in Stage 5). The Stage-4 trainer (candle)
//! produces weights in exactly this layout; a parity test there checks the two forward passes agree.
//!
//! Shape conventions (row-major throughout):
//! - a linear layer is `y = x·W + b` with `W` stored `[in, out]`
//! - `C = n_embd`, `H = n_head`, `hd = C/H`; the output head is tied to the token embedding.

use serde::{Deserialize, Serialize};

const LN_EPS: f32 = 1e-5;

/// Model shape. Small by design — a few hundred K to a few M params.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct Config {
    pub vocab_size: usize,
    pub block_size: usize,
    pub n_layer: usize,
    pub n_head: usize,
    pub n_embd: usize,
}

impl Config {
    /// Total parameter count for this shape (must match the weight blob length).
    pub fn num_params(&self) -> usize {
        let (v, c, t) = (self.vocab_size, self.n_embd, self.block_size);
        let per_block = 2 * c            // ln1 g,b
            + c * 3 * c + 3 * c          // attn qkv w,b
            + c * c + c                  // attn proj w,b
            + 2 * c                      // ln2 g,b
            + c * 4 * c + 4 * c          // mlp fc w,b
            + 4 * c * c + c; // mlp proj w,b
        v * c + t * c + self.n_layer * per_block + 2 * c
    }
}

#[derive(Debug, Clone)]
struct Block {
    ln1_g: Vec<f32>,
    ln1_b: Vec<f32>,
    attn_w: Vec<f32>,      // [C, 3C]
    attn_b: Vec<f32>,      // [3C]
    attn_proj_w: Vec<f32>, // [C, C]
    attn_proj_b: Vec<f32>, // [C]
    ln2_g: Vec<f32>,
    ln2_b: Vec<f32>,
    fc_w: Vec<f32>,   // [C, 4C]
    fc_b: Vec<f32>,   // [4C]
    proj_w: Vec<f32>, // [4C, C]
    proj_b: Vec<f32>, // [C]
}

/// The transformer. Weights are owned `Vec<f32>`; construct via [`Model::from_flat`] (trained
/// weights) or [`Model::seeded`] (deterministic init, for tests).
#[derive(Debug, Clone)]
pub struct Model {
    pub config: Config,
    wte: Vec<f32>, // [V, C]
    wpe: Vec<f32>, // [T, C]
    blocks: Vec<Block>,
    lnf_g: Vec<f32>,
    lnf_b: Vec<f32>,
}

impl Model {
    /// Build a model of the given shape from a flat parameter vector (canonical order).
    pub fn from_flat(config: Config, data: &[f32]) -> Self {
        assert_eq!(data.len(), config.num_params(), "weight blob length mismatch");
        let (v, c, t) = (config.vocab_size, config.n_embd, config.block_size);
        let mut cur = 0;
        let mut take = |n: usize| {
            let s = data[cur..cur + n].to_vec();
            cur += n;
            s
        };
        let wte = take(v * c);
        let wpe = take(t * c);
        let mut blocks = Vec::with_capacity(config.n_layer);
        for _ in 0..config.n_layer {
            blocks.push(Block {
                ln1_g: take(c),
                ln1_b: take(c),
                attn_w: take(c * 3 * c),
                attn_b: take(3 * c),
                attn_proj_w: take(c * c),
                attn_proj_b: take(c),
                ln2_g: take(c),
                ln2_b: take(c),
                fc_w: take(c * 4 * c),
                fc_b: take(4 * c),
                proj_w: take(4 * c * c),
                proj_b: take(c),
            });
        }
        let lnf_g = take(c);
        let lnf_b = take(c);
        Model { config, wte, wpe, blocks, lnf_g, lnf_b }
    }

    /// Flatten all parameters back into canonical order (inverse of [`Model::from_flat`]).
    pub fn to_flat(&self) -> Vec<f32> {
        let mut v = Vec::with_capacity(self.config.num_params());
        v.extend_from_slice(&self.wte);
        v.extend_from_slice(&self.wpe);
        for b in &self.blocks {
            for part in [
                &b.ln1_g, &b.ln1_b, &b.attn_w, &b.attn_b, &b.attn_proj_w, &b.attn_proj_b, &b.ln2_g,
                &b.ln2_b, &b.fc_w, &b.fc_b, &b.proj_w, &b.proj_b,
            ] {
                v.extend_from_slice(part);
            }
        }
        v.extend_from_slice(&self.lnf_g);
        v.extend_from_slice(&self.lnf_b);
        v
    }

    /// Serialize weights to a little-endian f32 byte blob.
    pub fn to_bytes(&self) -> Vec<u8> {
        let flat = self.to_flat();
        let mut out = Vec::with_capacity(flat.len() * 4);
        for x in flat {
            out.extend_from_slice(&x.to_le_bytes());
        }
        out
    }

    /// Load weights from a little-endian f32 byte blob (the inverse of [`Model::to_bytes`]).
    pub fn from_bytes(config: Config, bytes: &[u8]) -> Self {
        assert_eq!(bytes.len(), config.num_params() * 4, "weight byte length mismatch");
        let flat: Vec<f32> = bytes
            .chunks_exact(4)
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        Self::from_flat(config, &flat)
    }

    /// Deterministic small-random init — used by tests (and as a training fallback).
    pub fn seeded(config: Config, seed: u64) -> Self {
        let n = config.num_params();
        let mut state = seed | 1;
        let mut data = Vec::with_capacity(n);
        for _ in 0..n {
            // xorshift64 → uniform in [-0.02, 0.02]
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let u = (state >> 40) as f32 / (1u32 << 24) as f32; // [0,1)
            data.push((u - 0.5) * 0.04);
        }
        Self::from_flat(config, &data)
    }

    /// Forward pass over a token sequence, returning logits for **every** position: a flat
    /// `[seq_len * vocab_size]` row-major vector.
    pub fn forward(&self, tokens: &[usize]) -> Vec<f32> {
        let c = self.config.n_embd;
        let t = tokens.len();
        assert!(t <= self.config.block_size, "sequence longer than block_size");

        // Token + positional embedding.
        let mut x = vec![0.0f32; t * c];
        for (pos, &tok) in tokens.iter().enumerate() {
            for k in 0..c {
                x[pos * c + k] = self.wte[tok * c + k] + self.wpe[pos * c + k];
            }
        }

        for b in &self.blocks {
            let a = layernorm(&x, &b.ln1_g, &b.ln1_b, c);
            let attn = self.attention(&a, b, t);
            let proj = linear(&attn, &b.attn_proj_w, &b.attn_proj_b, c, c);
            for i in 0..x.len() {
                x[i] += proj[i]; // residual
            }
            let m = layernorm(&x, &b.ln2_g, &b.ln2_b, c);
            let mut ff = linear(&m, &b.fc_w, &b.fc_b, c, 4 * c);
            for v in ff.iter_mut() {
                *v = gelu(*v);
            }
            let ff2 = linear(&ff, &b.proj_w, &b.proj_b, 4 * c, c);
            for i in 0..x.len() {
                x[i] += ff2[i]; // residual
            }
        }

        let xf = layernorm(&x, &self.lnf_g, &self.lnf_b, c);
        // Tied output head: logits = xf · wteᵀ.
        let v = self.config.vocab_size;
        let mut logits = vec![0.0f32; t * v];
        for pos in 0..t {
            for row in 0..v {
                let mut acc = 0.0f32;
                for k in 0..c {
                    acc += xf[pos * c + k] * self.wte[row * c + k];
                }
                logits[pos * v + row] = acc;
            }
        }
        logits
    }

    /// Logits for the final position only — what generation samples from.
    pub fn forward_last(&self, tokens: &[usize]) -> Vec<f32> {
        let v = self.config.vocab_size;
        let logits = self.forward(tokens);
        logits[(tokens.len() - 1) * v..].to_vec()
    }

    /// Multi-head causal self-attention. `a` is the pre-normalized input `[t, C]`.
    fn attention(&self, a: &[f32], b: &Block, t: usize) -> Vec<f32> {
        let c = self.config.n_embd;
        let h = self.config.n_head;
        let hd = c / h;
        let scale = 1.0 / (hd as f32).sqrt();
        // qkv: [t, 3C] — first C is Q, next C is K, next C is V.
        let qkv = linear(a, &b.attn_w, &b.attn_b, c, 3 * c);
        let mut out = vec![0.0f32; t * c];
        for head in 0..h {
            let base = head * hd;
            for tq in 0..t {
                // scores over keys 0..=tq (causal), then softmax.
                let mut scores = vec![0.0f32; tq + 1];
                for (tk, s) in scores.iter_mut().enumerate() {
                    let mut dot = 0.0f32;
                    for d in 0..hd {
                        let q = qkv[tq * 3 * c + base + d];
                        let k = qkv[tk * 3 * c + c + base + d];
                        dot += q * k;
                    }
                    *s = dot * scale;
                }
                softmax(&mut scores);
                for d in 0..hd {
                    let mut acc = 0.0f32;
                    for (tk, &p) in scores.iter().enumerate() {
                        acc += p * qkv[tk * 3 * c + 2 * c + base + d];
                    }
                    out[tq * c + base + d] = acc;
                }
            }
        }
        out
    }
}

/// `y = x·W + b`, with `x` `[rows, in]`, `W` `[in, out]`, `b` `[out]` → `[rows, out]`.
fn linear(x: &[f32], w: &[f32], b: &[f32], in_dim: usize, out_dim: usize) -> Vec<f32> {
    let rows = x.len() / in_dim;
    let mut y = vec![0.0f32; rows * out_dim];
    for r in 0..rows {
        for o in 0..out_dim {
            let mut acc = b[o];
            for i in 0..in_dim {
                acc += x[r * in_dim + i] * w[i * out_dim + o];
            }
            y[r * out_dim + o] = acc;
        }
    }
    y
}

/// Row-wise layer normalization with per-feature gain/bias.
fn layernorm(x: &[f32], g: &[f32], b: &[f32], c: usize) -> Vec<f32> {
    let rows = x.len() / c;
    let mut y = vec![0.0f32; x.len()];
    for r in 0..rows {
        let row = &x[r * c..r * c + c];
        let mean = row.iter().sum::<f32>() / c as f32;
        let var = row.iter().map(|v| (v - mean) * (v - mean)).sum::<f32>() / c as f32;
        let inv = 1.0 / (var + LN_EPS).sqrt();
        for k in 0..c {
            y[r * c + k] = (row[k] - mean) * inv * g[k] + b[k];
        }
    }
    y
}

/// GELU (tanh approximation) — must match the trainer's activation exactly.
fn gelu(x: f32) -> f32 {
    let c = (2.0f32 / std::f32::consts::PI).sqrt();
    0.5 * x * (1.0 + (c * (x + 0.044715 * x * x * x)).tanh())
}

/// In-place numerically-stable softmax over a slice.
fn softmax(v: &mut [f32]) {
    let max = v.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    let mut sum = 0.0f32;
    for x in v.iter_mut() {
        *x = (*x - max).exp();
        sum += *x;
    }
    for x in v.iter_mut() {
        *x /= sum;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        Config { vocab_size: 17, block_size: 8, n_layer: 2, n_head: 2, n_embd: 8 }
    }

    #[test]
    fn num_params_matches_flat_length() {
        let m = Model::seeded(cfg(), 42);
        assert_eq!(m.to_flat().len(), cfg().num_params());
    }

    #[test]
    fn weights_round_trip_through_bytes() {
        let m = Model::seeded(cfg(), 7);
        let back = Model::from_bytes(cfg(), &m.to_bytes());
        assert_eq!(m.to_flat(), back.to_flat());
    }

    #[test]
    fn forward_has_right_shape_and_is_deterministic() {
        let m = Model::seeded(cfg(), 1);
        let toks = [1usize, 5, 3, 9];
        let a = m.forward(&toks);
        let b = m.forward(&toks);
        assert_eq!(a.len(), toks.len() * cfg().vocab_size);
        assert_eq!(a, b);
        assert!(a.iter().all(|v| v.is_finite()));
    }

    #[test]
    fn attention_is_causal() {
        // Changing a token at position k must not alter logits at earlier positions.
        let m = Model::seeded(cfg(), 99);
        let base = [1usize, 4, 2, 7, 3];
        let mut changed = base;
        changed[3] = 6; // change position 3

        let v = cfg().vocab_size;
        let lb = m.forward(&base);
        let lc = m.forward(&changed);
        for pos in 0..3 {
            assert_eq!(
                &lb[pos * v..pos * v + v],
                &lc[pos * v..pos * v + v],
                "position {pos} changed after editing a later token — mask is not causal"
            );
        }
        // And the edited position's logits *should* differ.
        assert_ne!(&lb[3 * v..4 * v], &lc[3 * v..4 * v]);
    }

    #[test]
    fn forward_last_matches_final_row() {
        let m = Model::seeded(cfg(), 3);
        let toks = [2usize, 2, 8, 1];
        let full = m.forward(&toks);
        let last = m.forward_last(&toks);
        let v = cfg().vocab_size;
        assert_eq!(&full[3 * v..], &last[..]);
    }
}
