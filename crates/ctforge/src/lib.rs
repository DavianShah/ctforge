//! `ctforge` — AI-free, local-first CTF reconnaissance orchestrator.
//!
//! This library is the control plane. Specialist analysis stays in external
//! tools invoked through bounded, argument-vector process execution.

pub mod domain;
pub mod storage;

pub use domain::SCHEMA_VERSION;
