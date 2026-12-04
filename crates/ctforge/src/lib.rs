//! `ctforge` — AI-free, local-first CTF reconnaissance orchestrator.
//!
//! This library is the control plane. Specialist analysis stays in external
//! tools invoked through bounded, argument-vector process execution.

pub mod adapters;
pub mod analysis;
pub mod app;
pub mod cache;
pub mod cli;
pub mod diagnostics;
pub mod domain;
pub mod exit;
pub mod fingerprint;
pub mod logging;
pub mod repl;
pub mod reporting;
pub mod rules;
pub mod run;
pub mod runtime;
pub mod sanitize;
pub mod storage;
pub mod tools;
pub mod workflow;

pub use domain::SCHEMA_VERSION;
