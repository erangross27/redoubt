//! Stage 4 — a from-scratch, hand-written trainer for the Redoubt Reasoner (pure Rust, no ML
//! framework). It works on the **same flat weight layout** as [`redoubt_reason::Model`], so trained
//! weights load straight into the runtime forward pass — a parity test checks the two agree.
//!
//! The math is deliberately explicit: a forward pass that caches every activation backward needs,
//! then a matching backward pass. Correctness is not assumed — [`tests::gradient_check`] compares the
//! analytic gradients against central finite differences.

use redoubt_reason::Config;

const LN_EPS: f32 = 1e-5;

// ------------------------------------------------------------------------------------------------
// Flat-weight layout (identical order to redoubt_reason::Model::to_flat / from_flat).
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Range {
    off: usize,
    len: usize,
}

/// Byte-for-byte offsets of every parameter tensor inside the flat weight vector.
struct Layout {
    wte: Range,
    wpe: Range,
    blocks: Vec<BlockRanges>,
    lnf_g: Range,
    lnf_b: Range,
}

struct BlockRanges {
    ln1_g: Range,
    ln1_b: Range,
    attn_w: Range,
    attn_b: Range,
    attn_proj_w: Range,
    attn_proj_b: Range,
    ln2_g: Range,
    ln2_b: Range,
    fc_w: Range,
    fc_b: Range,
    proj_w: Range,
    proj_b: Range,
}

impl Layout {
    fn new(cfg: &Config) -> Self {
        let (v, c, t) = (cfg.vocab_size, cfg.n_embd, cfg.block_size);
        let mut off = 0usize;
        let mut next = |len: usize| {
            let r = Range { off, len };
            off += len;
            r
        };
        let wte = next(v * c);
        let wpe = next(t * c);
        let mut blocks = Vec::with_capacity(cfg.n_layer);
        for _ in 0..cfg.n_layer {
            blocks.push(BlockRanges {
                ln1_g: next(c),
                ln1_b: next(c),
                attn_w: next(c * 3 * c),
                attn_b: next(3 * c),
                attn_proj_w: next(c * c),
                attn_proj_b: next(c),
                ln2_g: next(c),
                ln2_b: next(c),
                fc_w: next(c * 4 * c),
                fc_b: next(4 * c),
                proj_w: next(4 * c * c),
                proj_b: next(c),
            });
        }
        let lnf_g = next(c);
        let lnf_b = next(c);
        Layout { wte, wpe, blocks, lnf_g, lnf_b }
    }
}

fn sl(w: &[f32], r: Range) -> &[f32] {
    &w[r.off..r.off + r.len]
}

// ------------------------------------------------------------------------------------------------
// Elementary ops (forward + backward). Conventions match redoubt_reason::model.
// ------------------------------------------------------------------------------------------------

fn gelu(x: f32) -> f32 {
    let c = (2.0f32 / std::f32::consts::PI).sqrt();
    0.5 * x * (1.0 + (c * (x + 0.044715 * x * x * x)).tanh())
}

fn gelu_grad(x: f32) -> f32 {
    let c = (2.0f32 / std::f32::consts::PI).sqrt();
    let inner = c * (x + 0.044715 * x * x * x);
    let th = inner.tanh();
    let d_inner = c * (1.0 + 3.0 * 0.044715 * x * x);
    0.5 * (1.0 + th) + 0.5 * x * (1.0 - th * th) * d_inner
}

/// `y = x·W + b`; x `[rows,in]`, W `[in,out]`, b `[out]`.
fn linear_fwd(x: &[f32], w: &[f32], b: &[f32], in_dim: usize, out_dim: usize) -> Vec<f32> {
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

/// Backward of `linear_fwd`. Accumulates weight/bias grads into the flat `grad` at the given bases;
/// accumulates input grad into `dx`.
#[allow(clippy::too_many_arguments)]
fn linear_bwd(
    x: &[f32],
    w: &[f32],
    dy: &[f32],
    in_dim: usize,
    out_dim: usize,
    dx: &mut [f32],
    gw_base: usize,
    gb_base: usize,
    grad: &mut [f32],
) {
    let rows = x.len() / in_dim;
    for r in 0..rows {
        for o in 0..out_dim {
            let g = dy[r * out_dim + o];
            grad[gb_base + o] += g;
            for i in 0..in_dim {
                grad[gw_base + i * out_dim + o] += x[r * in_dim + i] * g;
                dx[r * in_dim + i] += w[i * out_dim + o] * g;
            }
        }
    }
}

/// Row-wise layernorm; returns (y, xhat, rstd) with the caches backward needs.
fn ln_fwd(x: &[f32], g: &[f32], b: &[f32], c: usize) -> (Vec<f32>, Vec<f32>, Vec<f32>) {
    let rows = x.len() / c;
    let mut y = vec![0.0f32; x.len()];
    let mut xhat = vec![0.0f32; x.len()];
    let mut rstd = vec![0.0f32; rows];
    for r in 0..rows {
        let row = &x[r * c..r * c + c];
        let mean = row.iter().sum::<f32>() / c as f32;
        let var = row.iter().map(|v| (v - mean) * (v - mean)).sum::<f32>() / c as f32;
        let rs = 1.0 / (var + LN_EPS).sqrt();
        rstd[r] = rs;
        for k in 0..c {
            let xh = (row[k] - mean) * rs;
            xhat[r * c + k] = xh;
            y[r * c + k] = xh * g[k] + b[k];
        }
    }
    (y, xhat, rstd)
}

#[allow(clippy::too_many_arguments)]
fn ln_bwd(
    dy: &[f32],
    xhat: &[f32],
    rstd: &[f32],
    g: &[f32],
    c: usize,
    dx: &mut [f32],
    gg_base: usize,
    gb_base: usize,
    grad: &mut [f32],
) {
    let rows = dy.len() / c;
    for r in 0..rows {
        // dxhat and reductions for this row.
        let mut sum_dxhat = 0.0f32;
        let mut sum_dxhat_xhat = 0.0f32;
        let mut dxhat = vec![0.0f32; c];
        for k in 0..c {
            let d = dy[r * c + k];
            grad[gg_base + k] += d * xhat[r * c + k];
            grad[gb_base + k] += d;
            let dh = d * g[k];
            dxhat[k] = dh;
            sum_dxhat += dh;
            sum_dxhat_xhat += dh * xhat[r * c + k];
        }
        let rs = rstd[r];
        let inv_c = 1.0 / c as f32;
        for k in 0..c {
            dx[r * c + k] +=
                rs * inv_c * (c as f32 * dxhat[k] - sum_dxhat - xhat[r * c + k] * sum_dxhat_xhat);
        }
    }
}

fn softmax_inplace(v: &mut [f32]) {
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

// ------------------------------------------------------------------------------------------------
// Forward with activation cache.
// ------------------------------------------------------------------------------------------------

struct LayerCache {
    a: Vec<f32>,         // ln1 output [T,C]
    a_xhat: Vec<f32>,
    a_rstd: Vec<f32>,
    qkv: Vec<f32>,       // [T,3C]
    probs: Vec<Vec<f32>>, // [head*T + tq] -> softmax over keys 0..=tq
    attn_out: Vec<f32>,  // [T,C]
    m: Vec<f32>,         // ln2 output [T,C]
    m_xhat: Vec<f32>,
    m_rstd: Vec<f32>,
    fc_pre: Vec<f32>,    // [T,4C]
    fc_post: Vec<f32>,   // [T,4C]
}

struct Cache {
    layers: Vec<LayerCache>,
    xf: Vec<f32>, // final layernorm output [T,C]
    xf_xhat: Vec<f32>,
    xf_rstd: Vec<f32>,
    logits: Vec<f32>, // [T,V]
}

/// Forward pass that records every activation. Returns logits inside the cache.
fn forward_cache(cfg: &Config, lay: &Layout, w: &[f32], tokens: &[usize]) -> Cache {
    let c = cfg.n_embd;
    let h = cfg.n_head;
    let hd = c / h;
    let t = tokens.len();
    let scale = 1.0 / (hd as f32).sqrt();

    let mut res = vec![0.0f32; t * c];
    for (pos, &tok) in tokens.iter().enumerate() {
        for k in 0..c {
            res[pos * c + k] = w[lay.wte.off + tok * c + k] + w[lay.wpe.off + pos * c + k];
        }
    }

    let mut layers = Vec::with_capacity(cfg.n_layer);
    for b in &lay.blocks {
        let (a, a_xhat, a_rstd) = ln_fwd(&res, sl(w, b.ln1_g), sl(w, b.ln1_b), c);
        let qkv = linear_fwd(&a, sl(w, b.attn_w), sl(w, b.attn_b), c, 3 * c);

        let mut attn_out = vec![0.0f32; t * c];
        let mut probs: Vec<Vec<f32>> = vec![Vec::new(); h * t];
        for head in 0..h {
            let base = head * hd;
            for tq in 0..t {
                let mut scores = vec![0.0f32; tq + 1];
                for (tk, s) in scores.iter_mut().enumerate() {
                    let mut dot = 0.0f32;
                    for d in 0..hd {
                        dot += qkv[tq * 3 * c + base + d] * qkv[tk * 3 * c + c + base + d];
                    }
                    *s = dot * scale;
                }
                softmax_inplace(&mut scores);
                for d in 0..hd {
                    let mut acc = 0.0f32;
                    for (tk, &p) in scores.iter().enumerate() {
                        acc += p * qkv[tk * 3 * c + 2 * c + base + d];
                    }
                    attn_out[tq * c + base + d] = acc;
                }
                probs[head * t + tq] = scores;
            }
        }

        let proj = linear_fwd(&attn_out, sl(w, b.attn_proj_w), sl(w, b.attn_proj_b), c, c);
        let mut res1 = res.clone();
        for i in 0..res1.len() {
            res1[i] += proj[i];
        }

        let (m, m_xhat, m_rstd) = ln_fwd(&res1, sl(w, b.ln2_g), sl(w, b.ln2_b), c);
        let fc_pre = linear_fwd(&m, sl(w, b.fc_w), sl(w, b.fc_b), c, 4 * c);
        let fc_post: Vec<f32> = fc_pre.iter().map(|&x| gelu(x)).collect();
        let proj2 = linear_fwd(&fc_post, sl(w, b.proj_w), sl(w, b.proj_b), 4 * c, c);
        let mut res2 = res1.clone();
        for i in 0..res2.len() {
            res2[i] += proj2[i];
        }

        layers.push(LayerCache {
            a,
            a_xhat,
            a_rstd,
            qkv,
            probs,
            attn_out,
            m,
            m_xhat,
            m_rstd,
            fc_pre,
            fc_post,
        });
        res = res2;
    }

    let (xf, xf_xhat, xf_rstd) = ln_fwd(&res, sl(w, lay.lnf_g), sl(w, lay.lnf_b), c);
    let v = cfg.vocab_size;
    let mut logits = vec![0.0f32; t * v];
    for pos in 0..t {
        for row in 0..v {
            let mut acc = 0.0f32;
            for k in 0..c {
                acc += xf[pos * c + k] * w[lay.wte.off + row * c + k];
            }
            logits[pos * v + row] = acc;
        }
    }
    Cache { layers, xf, xf_xhat, xf_rstd, logits }
}

// ------------------------------------------------------------------------------------------------
// Loss + backward.
// ------------------------------------------------------------------------------------------------

/// Cross-entropy over the masked next-token targets. `targets[pos]` is the gold next token for input
/// position `pos`; `mask[pos]` selects which positions count (the assessment span). Returns
/// (mean loss, dlogits `[T,V]`).
pub fn loss_and_dlogits(
    logits: &[f32],
    targets: &[usize],
    mask: &[bool],
    vocab: usize,
) -> (f32, Vec<f32>) {
    let t = targets.len();
    let mut dlogits = vec![0.0f32; t * vocab];
    let mut loss = 0.0f32;
    let n = mask.iter().filter(|&&m| m).count().max(1) as f32;
    for pos in 0..t {
        if !mask[pos] {
            continue;
        }
        let row = &logits[pos * vocab..pos * vocab + vocab];
        let max = row.iter().copied().fold(f32::NEG_INFINITY, f32::max);
        let mut sum = 0.0f32;
        let mut probs = vec![0.0f32; vocab];
        for (i, &l) in row.iter().enumerate() {
            let e = (l - max).exp();
            probs[i] = e;
            sum += e;
        }
        for p in probs.iter_mut() {
            *p /= sum;
        }
        let tgt = targets[pos];
        loss += -(probs[tgt].max(1e-9)).ln();
        for i in 0..vocab {
            dlogits[pos * vocab + i] = (probs[i] - if i == tgt { 1.0 } else { 0.0 }) / n;
        }
    }
    (loss / n, dlogits)
}

/// Full backward pass. Returns the flat weight gradient (same layout as the weights).
fn backward(cfg: &Config, lay: &Layout, w: &[f32], tokens: &[usize], cache: &Cache, dlogits: &[f32]) -> Vec<f32> {
    let c = cfg.n_embd;
    let h = cfg.n_head;
    let hd = c / h;
    let v = cfg.vocab_size;
    let t = tokens.len();
    let scale = 1.0 / (hd as f32).sqrt();
    let mut grad = vec![0.0f32; cfg.num_params()];

    // Tied output head: logits = xf · wteᵀ.
    let mut d_xf = vec![0.0f32; t * c];
    for pos in 0..t {
        for row in 0..v {
            let g = dlogits[pos * v + row];
            if g == 0.0 {
                continue;
            }
            for k in 0..c {
                d_xf[pos * c + k] += g * w[lay.wte.off + row * c + k];
                grad[lay.wte.off + row * c + k] += g * cache.xf[pos * c + k];
            }
        }
    }

    // Final layernorm.
    let mut d_res = vec![0.0f32; t * c];
    ln_bwd(&d_xf, &cache.xf_xhat, &cache.xf_rstd, sl(w, lay.lnf_g), c, &mut d_res, lay.lnf_g.off, lay.lnf_b.off, &mut grad);

    // Blocks, in reverse.
    for (li, b) in lay.blocks.iter().enumerate().rev() {
        let lc = &cache.layers[li];

        // res2 = res1 + proj2  →  d_res1 += d_res ; d_proj2 = d_res
        let d_proj2 = d_res.clone();
        let mut d_res1 = d_res.clone();

        // mlp proj2 = fc_post · proj_w + proj_b
        let mut d_fc_post = vec![0.0f32; t * 4 * c];
        linear_bwd(&lc.fc_post, sl(w, b.proj_w), &d_proj2, 4 * c, c, &mut d_fc_post, b.proj_w.off, b.proj_b.off, &mut grad);

        // gelu
        let mut d_fc_pre = vec![0.0f32; t * 4 * c];
        for i in 0..d_fc_pre.len() {
            d_fc_pre[i] = d_fc_post[i] * gelu_grad(lc.fc_pre[i]);
        }

        // fc = m · fc_w + fc_b
        let mut d_m = vec![0.0f32; t * c];
        linear_bwd(&lc.m, sl(w, b.fc_w), &d_fc_pre, c, 4 * c, &mut d_m, b.fc_w.off, b.fc_b.off, &mut grad);

        // ln2 (over res1)
        ln_bwd(&d_m, &lc.m_xhat, &lc.m_rstd, sl(w, b.ln2_g), c, &mut d_res1, b.ln2_g.off, b.ln2_b.off, &mut grad);

        // res1 = inp + attn_proj  →  d_inp += d_res1 ; d_attn_proj = d_res1
        let d_attn_proj = d_res1.clone();
        let mut d_inp = d_res1.clone();

        // attn proj = attn_out · attn_proj_w + attn_proj_b
        let mut d_attn_out = vec![0.0f32; t * c];
        linear_bwd(&lc.attn_out, sl(w, b.attn_proj_w), &d_attn_proj, c, c, &mut d_attn_out, b.attn_proj_w.off, b.attn_proj_b.off, &mut grad);

        // Attention backward → d_qkv.
        let mut d_qkv = vec![0.0f32; t * 3 * c];
        for head in 0..h {
            let base = head * hd;
            for tq in 0..t {
                let probs = &lc.probs[head * t + tq];
                // d_probs and d_v from the weighted sum.
                let mut d_probs = vec![0.0f32; tq + 1];
                for d in 0..hd {
                    let go = d_attn_out[tq * c + base + d];
                    for (tk, &p) in probs.iter().enumerate() {
                        d_probs[tk] += go * lc.qkv[tk * 3 * c + 2 * c + base + d];
                        d_qkv[tk * 3 * c + 2 * c + base + d] += p * go; // d_v
                    }
                }
                // softmax backward.
                let dot: f32 = probs.iter().zip(&d_probs).map(|(p, dp)| p * dp).sum();
                let mut d_scores = vec![0.0f32; tq + 1];
                for tk in 0..=tq {
                    d_scores[tk] = probs[tk] * (d_probs[tk] - dot);
                }
                // scores = scale * q·k
                for tk in 0..=tq {
                    let ds = d_scores[tk] * scale;
                    for d in 0..hd {
                        let q = lc.qkv[tq * 3 * c + base + d];
                        let k = lc.qkv[tk * 3 * c + c + base + d];
                        d_qkv[tq * 3 * c + base + d] += ds * k; // d_q
                        d_qkv[tk * 3 * c + c + base + d] += ds * q; // d_k
                    }
                }
            }
        }

        // qkv = a · attn_w + attn_b
        let mut d_a = vec![0.0f32; t * c];
        linear_bwd(&lc.a, sl(w, b.attn_w), &d_qkv, c, 3 * c, &mut d_a, b.attn_w.off, b.attn_b.off, &mut grad);

        // ln1 (over inp)
        ln_bwd(&d_a, &lc.a_xhat, &lc.a_rstd, sl(w, b.ln1_g), c, &mut d_inp, b.ln1_g.off, b.ln1_b.off, &mut grad);

        d_res = d_inp;
    }

    // Embedding backward: d_res flows to wte rows (tokens) and wpe positions.
    for (pos, &tok) in tokens.iter().enumerate() {
        for k in 0..c {
            grad[lay.wte.off + tok * c + k] += d_res[pos * c + k];
            grad[lay.wpe.off + pos * c + k] += d_res[pos * c + k];
        }
    }

    grad
}

// ------------------------------------------------------------------------------------------------
// The trainable net: flat weights + Adam.
// ------------------------------------------------------------------------------------------------

/// A trainable model: flat weights over the runtime layout, plus Adam optimizer state.
pub struct Net {
    pub cfg: Config,
    lay: Layout,
    pub w: Vec<f32>,
    m: Vec<f32>,
    v: Vec<f32>,
    step: u64,
}

impl Net {
    /// Random small init (deterministic given `seed`).
    pub fn seeded(cfg: Config, seed: u64) -> Self {
        let w = redoubt_reason::Model::seeded(cfg, seed).to_flat();
        let n = w.len();
        Net { cfg, lay: Layout::new(&cfg), w, m: vec![0.0; n], v: vec![0.0; n], step: 0 }
    }

    /// Forward + loss + backward for one sequence; applies no update. Returns (loss, grad).
    pub fn loss_and_grad(&self, tokens: &[usize], targets: &[usize], mask: &[bool]) -> (f32, Vec<f32>) {
        let cache = forward_cache(&self.cfg, &self.lay, &self.w, tokens);
        let (loss, dlogits) = loss_and_dlogits(&cache.logits, targets, mask, self.cfg.vocab_size);
        let grad = backward(&self.cfg, &self.lay, &self.w, tokens, &cache, &dlogits);
        (loss, grad)
    }

    /// Apply one Adam step from an (already averaged) gradient.
    pub fn adam_step(&mut self, grad: &[f32], lr: f32) {
        const B1: f32 = 0.9;
        const B2: f32 = 0.999;
        const EPS: f32 = 1e-8;
        self.step += 1;
        let bc1 = 1.0 - B1.powi(self.step as i32);
        let bc2 = 1.0 - B2.powi(self.step as i32);
        for (((w, m), v), &g) in self
            .w
            .iter_mut()
            .zip(self.m.iter_mut())
            .zip(self.v.iter_mut())
            .zip(grad.iter())
        {
            *m = B1 * *m + (1.0 - B1) * g;
            *v = B2 * *v + (1.0 - B2) * g * g;
            let mhat = *m / bc1;
            let vhat = *v / bc2;
            *w -= lr * mhat / (vhat.sqrt() + EPS);
        }
    }

    /// Loss only (no grad) — for evaluation.
    pub fn loss(&self, tokens: &[usize], targets: &[usize], mask: &[bool]) -> f32 {
        let cache = forward_cache(&self.cfg, &self.lay, &self.w, tokens);
        loss_and_dlogits(&cache.logits, targets, mask, self.cfg.vocab_size).0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use redoubt_reason::Model;

    fn tiny() -> Config {
        Config { vocab_size: 17, block_size: 8, n_layer: 2, n_head: 2, n_embd: 8 }
    }

    #[test]
    fn forward_matches_runtime_model() {
        // Parity: the trainer's cached forward must produce the same logits as the runtime model.
        let cfg = tiny();
        let net = Net::seeded(cfg, 5);
        let toks = [1usize, 4, 2, 7];
        let cache = forward_cache(&cfg, &net.lay, &net.w, &toks);
        let model = Model::from_flat(cfg, &net.w);
        let ref_logits = model.forward(&toks);
        assert_eq!(cache.logits.len(), ref_logits.len());
        for (a, b) in cache.logits.iter().zip(&ref_logits) {
            assert!((a - b).abs() < 1e-5, "logit mismatch {a} vs {b}");
        }
    }

    #[test]
    fn gradient_check() {
        // Analytic gradient vs. central finite differences on a random subset of parameters.
        let cfg = tiny();
        let mut net = Net::seeded(cfg, 11);
        let toks = [1usize, 5, 3, 9, 2];
        let targets = [5usize, 3, 9, 2, 0];
        let mask = [false, false, true, true, true];

        let (_loss, grad) = net.loss_and_grad(&toks, &targets, &mask);

        // Deterministic pseudo-random indices to probe. Each analytic gradient must match central
        // finite differences either *relatively* (for meaningful gradients) or *absolutely* (tiny
        // gradients are dominated by f32 finite-difference rounding noise — a wrong gradient fails
        // both criteria, so this still catches real bugs).
        let n = net.w.len();
        let mut state = 0x1234_5678u64;
        let eps = 1e-2f32;
        let mut worst_effective: f32 = 0.0;
        for _ in 0..200 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let idx = (state as usize) % n;

            let orig = net.w[idx];
            net.w[idx] = orig + eps;
            let lp = net.loss(&toks, &targets, &mask);
            net.w[idx] = orig - eps;
            let lm = net.loss(&toks, &targets, &mask);
            net.w[idx] = orig;

            let num = (lp - lm) / (2.0 * eps);
            let ana = grad[idx];
            let abs_err = (num - ana).abs();
            let rel = abs_err / num.abs().max(ana.abs()).max(1e-6);
            let effective = rel.min(abs_err / 2e-3); // passes if either is small
            worst_effective = worst_effective.max(effective);
            assert!(
                rel < 3e-2 || abs_err < 2e-3,
                "gradient mismatch at {idx}: numeric={num} analytic={ana} rel={rel} abs={abs_err}"
            );
        }
        assert!(worst_effective < 1.0, "unreachable: assertion above would have fired");
    }

    #[test]
    fn adam_reduces_loss_on_one_example() {
        let cfg = tiny();
        let mut net = Net::seeded(cfg, 3);
        let toks = [1usize, 5, 3, 9, 2];
        let targets = [5usize, 3, 9, 2, 0];
        let mask = [false, false, true, true, true];
        let before = net.loss(&toks, &targets, &mask);
        for _ in 0..50 {
            let (_l, g) = net.loss_and_grad(&toks, &targets, &mask);
            net.adam_step(&g, 1e-2);
        }
        let after = net.loss(&toks, &targets, &mask);
        assert!(after < before * 0.5, "loss did not drop: {before} -> {after}");
    }
}
