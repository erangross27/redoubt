//! Stage 2 — the Reasoner's own tokenizer.
//!
//! Word-level over the corpus DSL: every token in the training sequences is whitespace-delimited
//! (`<bos>`, `INC`, `tech:`, `T1204`, `|`, `critical`, `0.9`, `pattern:`, action codes, `<eos>` …),
//! so tokenization is a whitespace split and a lookup. Small by construction — low hundreds of
//! tokens — which is exactly what lets a tiny from-scratch model be reliable. No external vocab, no
//! pretrained anything.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Reserved token ids, always at the front of the vocab so they are stable across rebuilds.
pub const PAD: u32 = 0;
pub const UNK: u32 = 1;
const RESERVED: [&str; 2] = ["<pad>", "<unk>"];

/// A word-level vocabulary: token string ↔ id.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Vocab {
    /// id → token, index-aligned (index 0 = `<pad>`, 1 = `<unk>`).
    tokens: Vec<String>,
    #[serde(skip)]
    index: HashMap<String, u32>,
}

impl Vocab {
    /// Build a vocabulary from training sequences. Reserved tokens come first; the rest are the
    /// distinct whitespace tokens across all sequences, sorted for a deterministic id assignment.
    pub fn build(sequences: &[String]) -> Self {
        let mut seen: Vec<String> = Vec::new();
        let mut set: HashMap<String, ()> = HashMap::new();
        for seq in sequences {
            for tok in seq.split_whitespace() {
                if !RESERVED.contains(&tok) && set.insert(tok.to_string(), ()).is_none() {
                    seen.push(tok.to_string());
                }
            }
        }
        seen.sort();
        let mut tokens: Vec<String> = RESERVED.iter().map(|s| s.to_string()).collect();
        tokens.extend(seen);
        Self::from_tokens(tokens)
    }

    fn from_tokens(tokens: Vec<String>) -> Self {
        let index = tokens
            .iter()
            .enumerate()
            .map(|(i, t)| (t.clone(), i as u32))
            .collect();
        Vocab { tokens, index }
    }

    /// Number of distinct tokens (the model's vocab_size).
    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// Id for a token, or `UNK` if unseen.
    pub fn id(&self, token: &str) -> u32 {
        self.index.get(token).copied().unwrap_or(UNK)
    }

    /// Token for an id, or `<unk>` if out of range.
    pub fn token(&self, id: u32) -> &str {
        self.tokens.get(id as usize).map(|s| s.as_str()).unwrap_or("<unk>")
    }

    /// Encode text into token ids (whitespace split, unseen → `UNK`).
    pub fn encode(&self, text: &str) -> Vec<u32> {
        text.split_whitespace().map(|t| self.id(t)).collect()
    }

    /// Decode ids back to a space-joined string.
    pub fn decode(&self, ids: &[u32]) -> String {
        ids.iter().map(|&i| self.token(i)).collect::<Vec<_>>().join(" ")
    }

    /// Serialize to JSON (the reserved-first token list is all that's needed; the index rebuilds).
    pub fn to_json(&self) -> String {
        serde_json::to_string(&self.tokens).expect("vocab tokens serialize")
    }

    /// Rebuild from JSON produced by [`Vocab::to_json`].
    pub fn from_json(json: &str) -> serde_json::Result<Self> {
        let tokens: Vec<String> = serde_json::from_str(json)?;
        Ok(Self::from_tokens(tokens))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn corpus() -> Vec<String> {
        vec![
            "<bos> INC tech: T1204 | sev: critical ASSESS pattern: dropper prio: p1 <eos>".to_string(),
            "<bos> INC tech: T1552 | sev: high ASSESS pattern: cred_access prio: p1 <eos>".to_string(),
        ]
    }

    #[test]
    fn reserved_tokens_are_stable_at_the_front() {
        let v = Vocab::build(&corpus());
        assert_eq!(v.id("<pad>"), PAD);
        assert_eq!(v.id("<unk>"), UNK);
        assert_eq!(v.token(PAD), "<pad>");
        assert_eq!(v.token(UNK), "<unk>");
    }

    #[test]
    fn encode_decode_round_trips_known_tokens() {
        let v = Vocab::build(&corpus());
        let text = "<bos> INC tech: T1204 ASSESS pattern: dropper <eos>";
        let ids = v.encode(text);
        assert_eq!(v.decode(&ids), text);
        assert!(!ids.contains(&UNK), "all tokens should be known: {ids:?}");
    }

    #[test]
    fn unseen_tokens_map_to_unk() {
        let v = Vocab::build(&corpus());
        assert_eq!(v.encode("T9999"), vec![UNK]);
    }

    #[test]
    fn vocab_survives_json_round_trip() {
        let v = Vocab::build(&corpus());
        let back = Vocab::from_json(&v.to_json()).unwrap();
        assert_eq!(v.len(), back.len());
        assert_eq!(back.id("T1552"), v.id("T1552"));
        assert_eq!(back.decode(&back.encode("tech: T1204")), "tech: T1204");
    }

    #[test]
    fn build_is_deterministic() {
        assert_eq!(Vocab::build(&corpus()).to_json(), Vocab::build(&corpus()).to_json());
    }
}
