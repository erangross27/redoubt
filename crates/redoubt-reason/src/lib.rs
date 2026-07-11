//! # redoubt-reason — the Redoubt Reasoner runtime
//!
//! Our from-scratch, on-device security-reasoning model. This crate holds the parts that ship in the
//! binary: the tokenizer ([`tokenizer`]) and the transformer with its hand-written forward pass
//! ([`model`]). Training lives out-of-tree in `redoubt-reason-train` (candle) so nothing here depends
//! on an ML framework. See `docs/09-ondevice-model.md` and the build checkpoint beside it.

pub mod dsl;
pub mod model;
pub mod reasoner;
pub mod tokenizer;

pub use model::{Config, Model};
pub use reasoner::{ModelRead, Reasoner};
pub use tokenizer::Vocab;
